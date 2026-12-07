package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A "name:port" entry admits that port only; a bare entry admits any port.
func TestAllowedHostsWithAPortCompareHostAndPort(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		allowedHosts: []string{"sync.example.com:8443", "open.example.com"},
	})

	for host, want := range map[string]int{
		"sync.example.com:8443": http.StatusOK,
		"SYNC.example.com:8443": http.StatusOK,
		"sync.example.com:9999": http.StatusForbidden,
		"sync.example.com":      http.StatusForbidden,
		"open.example.com":      http.StatusOK,
		"open.example.com:9999": http.StatusOK,
		"evil.example:8443":     http.StatusForbidden,
		"127.0.0.1:9999":        http.StatusOK,
	} {
		if code := serveWithHost(handler, http.MethodGet, "/healthz", host, nil).Code; code != want {
			t.Errorf("Host %q: status %d, want %d", host, code, want)
		}
	}
}

// The bridge token is compared as fixed-length digests, so a presented token
// of any length is judged the same way; only the exact token passes.
func TestManagedBridgeTokenComparisonIgnoresLength(t *testing.T) {
	const configured = "bridge-token-for-the-length-test"
	server := &Server{managedBridgeToken: configured}
	handler := server.withManagedBridge(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusNoContent)
	})

	for _, tc := range []struct {
		header string
		want   int
	}{
		{"Bearer " + configured, http.StatusNoContent},
		{"Bearer " + configured + "x", http.StatusUnauthorized},
		{"Bearer " + configured[:len(configured)-1], http.StatusUnauthorized},
		{"Bearer " + strings.Repeat("a", 4096), http.StatusUnauthorized},
		{"Bearer ", http.StatusUnauthorized},
		{"", http.StatusUnauthorized},
	} {
		request := httptest.NewRequest(http.MethodPost, "/managed/session", nil)
		if tc.header != "" {
			request.Header.Set("Authorization", tc.header)
		}
		recorder := httptest.NewRecorder()
		handler(recorder, request)
		if recorder.Code != tc.want {
			t.Errorf("Authorization length %d: status %d, want %d", len(tc.header), recorder.Code, tc.want)
		}
	}
}

func TestManagedBridgeDisabledAnswers503(t *testing.T) {
	handler := (&Server{}).withManagedBridge(func(http.ResponseWriter, *http.Request) {
		t.Fatal("the bridge handler ran with the bridge off")
	})
	recorder := httptest.NewRecorder()
	handler(recorder, httptest.NewRequest(http.MethodPost, "/managed/session", nil))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503", recorder.Code)
	}
}
