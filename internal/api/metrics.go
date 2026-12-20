package api

import (
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	registry             *prometheus.Registry
	inFlight             prometheus.Gauge
	requestTotal         *prometheus.CounterVec
	requestDuration      *prometheus.HistogramVec
	totpEnrollmentTotal  *prometheus.CounterVec
	totpChallengeTotal   *prometheus.CounterVec
	totpPreviousKeyTotal *prometheus.CounterVec
}

func NewMetrics() *Metrics {
	registry := prometheus.NewRegistry()
	inFlight := prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "ovumcy",
		Subsystem: "sync_community",
		Name:      "http_in_flight_requests",
		Help:      "Current in-flight HTTP requests.",
	})
	requestTotal := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "ovumcy",
			Subsystem: "sync_community",
			Name:      "http_requests_total",
			Help:      "Total HTTP requests handled by the sync community server.",
		},
		[]string{"route", "method", "code"},
	)
	requestDuration := prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "ovumcy",
			Subsystem: "sync_community",
			Name:      "http_request_duration_seconds",
			Help:      "HTTP request duration by route, method, and status code.",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"route", "method", "code"},
	)
	// Domain-level counters complement the HTTP histograms by distinguishing
	// TOTP outcomes that all share the same 401 status code (`invalid_code`
	// vs `replayed` vs `challenge_invalid` vs `burnt`). Operators use the
	// `burnt` rate as an early signal that an attacker is brute-forcing a
	// stolen challenge id.
	totpEnrollmentTotal := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "ovumcy",
			Subsystem: "sync_community",
			Name:      "totp_enrollment_completion_total",
			Help:      "TOTP enrollment verify outcomes (`ok`, `invalid_code`, `replayed`, `locked`, `secret_failed`).",
		},
		[]string{"result"},
	)
	totpChallengeTotal := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "ovumcy",
			Subsystem: "sync_community",
			Name:      "totp_challenge_completion_total",
			Help:      "TOTP login challenge outcomes (`ok`, `invalid_code`, `replayed`, `challenge_invalid`, `burnt`, `locked`, `secret_failed`).",
		},
		[]string{"result"},
	)
	// A stored TOTP secret opened by a FIELD_ENCRYPTION_KEY_PREVIOUS key:
	// while `read` still grows, dropping the previous key would lock owners
	// out of their second factor.
	totpPreviousKeyTotal := prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "ovumcy",
			Subsystem: "sync_community",
			Name:      "totp_secret_previous_key_total",
			Help:      "TOTP secrets opened by a previous field-encryption key (`read`) and their re-encryption under the current key (`reencrypted`, `reencrypt_failed`).",
		},
		[]string{"result"},
	)

	registry.MustRegister(
		collectors.NewGoCollector(),
		inFlight,
		requestTotal,
		requestDuration,
		totpEnrollmentTotal,
		totpChallengeTotal,
		totpPreviousKeyTotal,
	)

	return &Metrics{
		registry:             registry,
		inFlight:             inFlight,
		requestTotal:         requestTotal,
		requestDuration:      requestDuration,
		totpEnrollmentTotal:  totpEnrollmentTotal,
		totpChallengeTotal:   totpChallengeTotal,
		totpPreviousKeyTotal: totpPreviousKeyTotal,
	}
}

// ObserveTOTPEnrollmentCompletion records the outcome of a single
// `POST /auth/totp/verify` call. `result` must be one of: `ok`,
// `invalid_code`, `replayed`, `locked`, `secret_failed`. Any other value is
// recorded under the literal label, which surfaces label leakage as a
// visible metrics anomaly rather than silently dropping the sample.
func (m *Metrics) ObserveTOTPEnrollmentCompletion(result string) {
	if m == nil {
		return
	}
	m.totpEnrollmentTotal.WithLabelValues(result).Inc()
}

// ObserveTOTPChallengeCompletion records the outcome of a single
// `POST /auth/totp/challenge` call. `result` must be one of: `ok`,
// `invalid_code`, `replayed`, `challenge_invalid`, `burnt`, `locked`,
// `secret_failed`. The `burnt` label fires when the per-challenge
// attempt counter crossed `maxTOTPChallengeFailedAttempts` and the
// challenge id was destroyed; `locked` fires when the sign-in TOTP budget
// is spent. Both are alerting signals for an online
// brute-force attempt.
func (m *Metrics) ObserveTOTPChallengeCompletion(result string) {
	if m == nil {
		return
	}
	m.totpChallengeTotal.WithLabelValues(result).Inc()
}

// ObserveTOTPPreviousKey records a stored TOTP secret opened by a previous
// field-encryption key (`read`) and the outcome of its re-encryption under the
// current key (`reencrypted`, `reencrypt_failed`).
func (m *Metrics) ObserveTOTPPreviousKey(result string) {
	if m == nil {
		return
	}
	m.totpPreviousKeyTotal.WithLabelValues(result).Inc()
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func (m *Metrics) Instrument(route string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		m.inFlight.Inc()
		defer m.inFlight.Dec()

		start := time.Now()
		recorder := &statusCapturingResponseWriter{
			ResponseWriter: writer,
			status:         http.StatusOK,
		}

		// Recorded in a defer so a panicking handler is still counted: the
		// recovery wrapper sits outside the mux and answers the client itself.
		returned := false
		defer func() {
			status := recorder.status
			if !returned && !recorder.wroteHeader {
				// The panic reaches the recovery wrapper, which answers 500.
				status = http.StatusInternalServerError
			}
			code := strconv.Itoa(status)
			m.requestTotal.WithLabelValues(route, request.Method, code).Inc()
			m.requestDuration.WithLabelValues(route, request.Method, code).Observe(time.Since(start).Seconds())
		}()

		next.ServeHTTP(recorder, request)
		returned = true
	})
}

type statusCapturingResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

// Unwrap lets the audit note helpers reach the writer underneath.
func (w *statusCapturingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *statusCapturingResponseWriter) WriteHeader(status int) {
	if !w.wroteHeader {
		w.status = status
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusCapturingResponseWriter) Write(payload []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}

	return w.ResponseWriter.Write(payload)
}
