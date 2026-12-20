package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/config"
)

func writeListenerCert(t *testing.T) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sync.test"},
		DNSNames:              []string{"sync.test"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	dir := t.TempDir()
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

// serveTLSForTest starts newHTTPServer with the config's TLS settings the way
// runServe wires them and returns the listener address.
func serveTLSForTest(t *testing.T, cfg config.Config) string {
	t.Helper()
	tlsConfig, err := cfg.TLSConfig()
	if err != nil {
		t.Fatalf("TLSConfig: %v", err)
	}
	server := newHTTPServer(cfg, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.TLSConfig = tlsConfig
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() { _ = server.Shutdown(context.Background()) })
	return listener.Addr().String()
}

func trustPool(t *testing.T, certPath string) *x509.CertPool {
	t.Helper()
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pemBytes)
	return pool
}

func TestTLSListenerServesHTTPSAndRefusesTLS11AndPlainHTTP(t *testing.T) {
	certPath, keyPath := writeListenerCert(t)
	cfg := config.Config{TLSCertFile: certPath, TLSKeyFile: keyPath}
	addr := serveTLSForTest(t, cfg)

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trustPool(t, certPath), ServerName: "sync.test", MinVersion: tls.VersionTLS12},
	}}
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("https request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	old := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: trustPool(t, certPath), ServerName: "sync.test", MaxVersion: tls.VersionTLS11}, //nolint:gosec // proving the floor refuses it
	}}
	if resp, err := old.Get("https://" + addr + "/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a TLS 1.1 client was served")
	}

	plain, err := (&http.Client{Timeout: 5 * time.Second}).Get("http://" + addr + "/")
	if err == nil {
		defer func() { _ = plain.Body.Close() }()
		if plain.StatusCode == http.StatusOK {
			t.Fatal("plain HTTP was served on the TLS listener")
		}
	}
}

// dialNoSNI handshakes with the address as an IP literal, so no server name is
// sent, verifies the served certificate against certPath through its IP
// address, and returns the leaf certificate and negotiated protocol.
func dialNoSNI(t *testing.T, addr, certPath string, protos []string) (leaf []byte, negotiated string) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: trustPool(t, certPath), NextProtos: protos, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	state := conn.ConnectionState()
	return state.PeerCertificates[0].Raw, state.NegotiatedProtocol
}

func TestTLSListenerServesTheRenewedCertificateToAClientWithoutSNI(t *testing.T) {
	certPath, keyPath := writeListenerCert(t)
	addr := serveTLSForTest(t, config.Config{TLSCertFile: certPath, TLSKeyFile: keyPath})

	// Renew on disk after startup: a new pair under the same paths, later mtime.
	newCert, newKey := writeListenerCert(t)
	later := time.Now().Add(time.Hour)
	for from, to := range map[string]string{newCert: certPath, newKey: keyPath} {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatalf("read renewed file: %v", err)
		}
		if err := os.WriteFile(to, data, 0o600); err != nil {
			t.Fatalf("write renewed file: %v", err)
		}
		if err := os.Chtimes(to, later, later); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
	}
	want, err := tls.LoadX509KeyPair(newCert, newKey)
	if err != nil {
		t.Fatalf("load renewed pair: %v", err)
	}
	got, _ := dialNoSNI(t, addr, newCert, nil)
	if string(got) != string(want.Certificate[0]) {
		t.Fatal("a client sending no SNI was served the startup certificate after a renewal")
	}
}

func TestTLSListenerDoesNotNegotiateHTTP2(t *testing.T) {
	certPath, keyPath := writeListenerCert(t)
	addr := serveTLSForTest(t, config.Config{TLSCertFile: certPath, TLSKeyFile: keyPath})
	_, proto := dialNoSNI(t, addr, certPath, []string{"h2", "http/1.1"})
	if proto != "http/1.1" {
		t.Fatalf("negotiated protocol = %q, want http/1.1", proto)
	}
}

func TestTLSListenerWithAClientCARequiresAClientCertificate(t *testing.T) {
	certPath, keyPath := writeListenerCert(t)
	cfg := config.Config{TLSCertFile: certPath, TLSKeyFile: keyPath, TLSClientCAFile: certPath}
	addr := serveTLSForTest(t, cfg)

	base := &tls.Config{RootCAs: trustPool(t, certPath), ServerName: "sync.test", MinVersion: tls.VersionTLS12}
	without := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: base}}
	if resp, err := without.Get("https://" + addr + "/"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("a client with no certificate was served")
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load pair: %v", err)
	}
	with := base.Clone()
	with.Certificates = []tls.Certificate{pair}
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: with}}).Get("https://" + addr + "/")
	if err != nil {
		t.Fatalf("client with a certificate: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestHealthcheckProbesATLSListener(t *testing.T) {
	certPath, keyPath := writeListenerCert(t)
	for name, cfg := range map[string]config.Config{
		"tls":  {TLSCertFile: certPath, TLSKeyFile: keyPath},
		"mtls": {TLSCertFile: certPath, TLSKeyFile: keyPath, TLSClientCAFile: certPath},
	} {
		t.Run(name, func(t *testing.T) {
			addr := serveTLSForTest(t, cfg)
			probe, err := healthcheckTLSConfig(cfg)
			if err != nil || probe == nil {
				t.Fatalf("healthcheckTLSConfig = %v, %v", probe, err)
			}
			if err := runHealthcheckTLS(addr, time.Second, probe); err != nil {
				t.Fatalf("probe of the TLS listener: %v", err)
			}
			if err := runHealthcheck(addr, time.Second); err == nil {
				t.Fatal("a plain-HTTP probe succeeded against the TLS listener")
			}
		})
	}
}

func TestHealthcheckTLSConfigIsNilWithoutTLSAndRefusesBadFiles(t *testing.T) {
	if probe, err := healthcheckTLSConfig(config.Config{}); probe != nil || err != nil {
		t.Fatalf("no TLS: %v, %v", probe, err)
	}
	missing := filepath.Join(t.TempDir(), "absent")
	if _, err := healthcheckTLSConfig(config.Config{TLSCertFile: missing, TLSKeyFile: missing}); err == nil {
		t.Fatal("unreadable files accepted")
	}
}

func TestRunServeRefusesUnreadableTLSFilesBeforeOpeningTheDatabase(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	dbPath := filepath.Join(t.TempDir(), "never.sqlite")
	err := runServe(config.Config{DBPath: dbPath, TLSCertFile: missing, TLSKeyFile: missing})
	if err == nil {
		t.Fatal("runServe started with unreadable TLS files")
	}
	if _, statErr := os.Stat(dbPath); statErr == nil {
		t.Fatal("the database was opened before the TLS refusal")
	}
}
