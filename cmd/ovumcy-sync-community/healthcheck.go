package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
)

const (
	defaultHealthcheckHost    = "127.0.0.1"
	defaultHealthcheckPort    = "8080"
	defaultHealthcheckTimeout = 5 * time.Second
	healthcheckPath           = "/readyz"
)

// runHealthcheck probes the local server's /readyz endpoint and returns nil
// on a 2xx response. It backs the container HEALTHCHECK so the distroless
// runtime image does not need curl or wget.
//
// It deliberately probes readiness rather than /healthz. /healthz is a
// constant answer that consults nothing, so a container whose database has
// become unusable — deleted, corrupt, permission-locked, or migrated past
// this build by a newer image — reported healthy to the runtime forever. The
// container health signal is worth having only if it can go red for the most
// likely failure, and readiness is the probe that touches the store.
// /healthz stays as the constant liveness answer for a proxy or uptime check
// that wants to know the HTTP loop is alive and nothing more.
func runHealthcheck(bindAddr string, timeout time.Duration) error {
	return runHealthcheckTLS(bindAddr, timeout, nil)
}

// runHealthcheckTLS is runHealthcheck against a TLS listener when tlsConfig is
// set: the probe speaks https to its own loopback listener.
func runHealthcheckTLS(bindAddr string, timeout time.Duration, tlsConfig *tls.Config) error {
	if timeout <= 0 {
		timeout = defaultHealthcheckTimeout
	}
	hosts, port := healthcheckTargets(bindAddr)
	// No proxy: HTTP_PROXY exempts loopback only, and the probe must reach the bound address directly.
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: nil, TLSClientConfig: tlsConfig}}
	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
	}
	var err error
	for _, host := range hosts {
		// url.URL escapes an IPv6 zone ("fe80::1%eth0") that a concatenated string would leave unparseable.
		target := url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: healthcheckPath}
		request := &http.Request{Method: http.MethodGet, URL: &target, Header: make(http.Header), Host: healthcheckHostHeader(host)}
		var resp *http.Response
		resp, err = client.Do(request)
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			continue
		}
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			return fmt.Errorf("healthcheck: unexpected status %d", resp.StatusCode)
		}
		return nil
	}
	return err
}

// healthcheckTLSConfig is the client side of the container probe when the
// listener serves TLS; nil when it does not. The probe only ever dials the
// server's own bound address, so it trusts exactly the certificate the server
// is serving (read through the same reloader) and verifies the handshake
// against it: the expected name is the certificate's first DNS name, or the
// dialed IP when it has none. An expired certificate, or one naming neither a
// host nor the dialed address, fails the probe. When the listener demands a
// client certificate the probe presents the server's own pair, which must
// then be signed by the client CA and carry the clientAuth extended key usage
// (a serverAuth-only certificate is refused; override the container
// healthcheck then, see docs/self-hosting.md).
func healthcheckTLSConfig(cfg config.Config) (*tls.Config, error) {
	serverTLS, err := cfg.TLSConfig()
	if err != nil || serverTLS == nil {
		return nil, err
	}
	pair, err := serverTLS.GetCertificate(nil)
	if err != nil { // codecov:ignore -- the reloader never returns an error; TLSConfig already loaded a pair.
		return nil, err // codecov:ignore -- see above.
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil { // codecov:ignore -- LoadX509KeyPair already parsed this leaf.
		return nil, fmt.Errorf("healthcheck: parse the served certificate: %w", err) // codecov:ignore -- see above.
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	probe := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	if len(leaf.DNSNames) > 0 {
		probe.ServerName = leaf.DNSNames[0]
	}
	if cfg.TLSClientCAFile != "" {
		probe.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return serverTLS.GetCertificate(nil)
		}
	}
	return probe, nil
}

// healthcheckHostHeader is the Host the probe sends: a BIND_ADDR name need
// not be in ALLOWED_HOSTS, while an IP literal or localhost always passes it.
// Empty keeps the dialed IP as the Host.
func healthcheckHostHeader(dialHost string) string {
	if net.ParseIP(dialHost) != nil {
		return ""
	}
	return "localhost"
}

// healthcheckTargets returns the hosts to probe, in order, and the port the
// server listens on per BIND_ADDR, from one parse. A server bound to one
// address does not answer on loopback, so that address is probed. ":8080" and
// "0.0.0.0:8080" probe 127.0.0.1. "[::]:8080" listens dual-stack, or IPv6-only
// where net.ipv6.bindv6only=1, and ::1 is absent where IPv6 is disabled on
// loopback, so it probes 127.0.0.1 and then, if that cannot connect, ::1. An
// unset or unparseable BIND_ADDR falls back to the image default.
func healthcheckTargets(bindAddr string) (hosts []string, port string) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(bindAddr))
	if err != nil {
		return []string{defaultHealthcheckHost}, defaultHealthcheckPort
	}
	if port = strings.TrimSpace(port); port == "" {
		port = defaultHealthcheckPort
	}
	host = strings.TrimSpace(host)
	ip := net.ParseIP(host)
	switch {
	case host == "":
		return []string{defaultHealthcheckHost}, port
	case ip != nil && ip.IsUnspecified() && ip.To4() == nil:
		return []string{defaultHealthcheckHost, net.IPv6loopback.String()}, port
	case ip != nil && ip.IsUnspecified():
		return []string{defaultHealthcheckHost}, port
	}
	return []string{host}, port
}
