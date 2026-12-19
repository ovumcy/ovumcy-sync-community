package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestStrictTransportSecurityFollowsHSTSMaxAge(t *testing.T) {
	cases := []struct {
		name   string
		maxAge int
		want   string
	}{
		{name: "unset sends no header", maxAge: 0, want: ""},
		{name: "set sends max-age", maxAge: 31536000, want: "max-age=31536000"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := newTestServerWithOptions(t, serverTestOptions{hstsMaxAge: tc.maxAge})
			// An answered route, a refused route and a probe all carry it alike.
			for _, path := range []string{"/healthz", "/sync/blob", "/no-such-route"} {
				recorder := httptest.NewRecorder()
				handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, path, nil))
				if got := recorder.Header().Get("Strict-Transport-Security"); got != tc.want {
					t.Fatalf("%s: Strict-Transport-Security = %q, want %q", path, got, tc.want)
				}
			}
		})
	}
}
