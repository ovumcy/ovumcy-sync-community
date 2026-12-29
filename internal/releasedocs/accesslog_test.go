package releasedocs

import (
	"regexp"
	"strings"
	"testing"
)

// An access log records the address and time of every call, which the server
// itself never stores. nginx writes one unless told not to; Caddy and Traefik
// write one only when told to.
func TestProxyExamplesKeepNoAccessLog(t *testing.T) {
	nginx := mustRead(t, "../../docs/examples/reverse-proxy/nginx/nginx.conf")
	blocks := strings.Split(nginx, "\nserver {\n")[1:]
	if len(blocks) == 0 {
		t.Fatal("nginx.conf has no server block")
	}
	for i, block := range blocks {
		// The stock error_log level also names the client of every upload.
		for _, line := range []string{"\n    access_log off;\n", "\n    error_log /var/log/nginx/error.log error;\n"} {
			if !strings.Contains(block, line) {
				t.Errorf("nginx.conf: server block %d lacks %q", i+1, strings.TrimSpace(line))
			}
		}
	}
	if n := strings.Count(nginx, "access_log"); n != len(blocks) {
		t.Errorf("nginx.conf: access_log appears %d times for %d server blocks", n, len(blocks))
	}

	if regexp.MustCompile(`(?m)^\s*log\b`).MatchString(mustRead(t, "../../deploy/caddy/Caddyfile")) {
		t.Error("Caddyfile: a log directive turns the access log on")
	}
	traefik := mustRead(t, "../../docs/examples/reverse-proxy/traefik/docker-compose.traefik.yml")
	if regexp.MustCompile(`(?mi)^\s*- .*accesslog`).MatchString(traefik) {
		t.Error("docker-compose.traefik.yml: --accesslog turns the access log on")
	}
}
