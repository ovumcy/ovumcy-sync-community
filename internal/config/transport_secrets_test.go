package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeTestCertPair writes a self-signed certificate and its key into dir and
// returns both paths.
func writeTestCertPair(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sync.test"},
		DNSNames:              []string{"sync.test"},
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
	certPath = filepath.Join(dir, "cert.pem")
	keyPath = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestTLSCertificateIsReloadedAfterRenewalAndKeptOnABrokenOne(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir)
	tlsCfg, err := Config{TLSCertFile: certPath, TLSKeyFile: keyPath}.TLSConfig()
	if err != nil || tlsCfg.GetCertificate == nil {
		t.Fatalf("TLSConfig() = %v, %v; want a reloading GetCertificate", tlsCfg, err)
	}
	first, err := tlsCfg.GetCertificate(nil)
	if err != nil || first == nil {
		t.Fatalf("GetCertificate() = %v, %v", first, err)
	}

	// A renewal on disk: a new pair, with a later modification time.
	writeTestCertPair(t, dir)
	later := time.Now().Add(time.Hour)
	for _, path := range []string{certPath, keyPath} {
		if err := os.Chtimes(path, later, later); err != nil {
			t.Fatalf("chtimes: %v", err)
		}
	}
	reloader := &certReloader{certFile: certPath, keyFile: keyPath, current: first, stamp: "stale"}
	renewed, _ := reloader.get(nil)
	if string(renewed.Certificate[0]) == string(first.Certificate[0]) {
		t.Fatal("the renewed certificate was not loaded")
	}

	// A half-written renewal keeps serving the last good pair.
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	reloader.checked = time.Time{}
	if kept, _ := reloader.get(nil); kept != renewed {
		t.Fatal("a broken certificate file replaced the last good pair")
	}

	// Within the check interval the files are not looked at.
	reloader.stamp, reloader.checked = "stale", time.Now()
	if same, _ := reloader.get(nil); same != renewed {
		t.Fatal("the files were re-read inside the check interval")
	}
}

func writeSecretFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	return path
}

func TestLoadReadsSecretsFromFilesAndTrimsTheTrailingNewline(t *testing.T) {
	clearLoadEnv(t)
	t.Setenv("MANAGED_BRIDGE_TOKEN_FILE", writeSecretFile(t, bridgeTokenFixture+"\n"))
	t.Setenv("METRICS_ENABLED", "true")
	t.Setenv("METRICS_BEARER_TOKEN_FILE", writeSecretFile(t, metricsTokenFixture+"\r\n"))
	keySum := sha256.Sum256([]byte("transport-secrets-test-field-key"))
	keyHex := hex.EncodeToString(keySum[:])
	t.Setenv("FIELD_ENCRYPTION_KEY_FILE", writeSecretFile(t, keyHex+"\n"))

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.ManagedBridgeToken != bridgeTokenFixture {
		t.Fatalf("bridge token = %q, want the file content without its newline", cfg.ManagedBridgeToken)
	}
	if cfg.MetricsBearerToken != metricsTokenFixture {
		t.Fatalf("metrics token = %q, want the file content without its newline", cfg.MetricsBearerToken)
	}
	if len(cfg.FieldEncryptionKey) != 32 {
		t.Fatalf("field key length = %d, want 32", len(cfg.FieldEncryptionKey))
	}
}

func TestLoadRefusesASecretSetBothDirectlyAndByFile(t *testing.T) {
	for _, name := range []string{"MANAGED_BRIDGE_TOKEN", "METRICS_BEARER_TOKEN", "FIELD_ENCRYPTION_KEY"} {
		t.Run(name, func(t *testing.T) {
			clearLoadEnv(t)
			t.Setenv(name, "value-that-must-not-be-echoed-"+name)
			t.Setenv(name+"_FILE", writeSecretFile(t, "other-value-that-must-not-be-echoed"))
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), name+" and "+name+"_FILE are both set") {
				t.Fatalf("Load() error = %v, want the both-set refusal naming %s", err, name)
			}
			if strings.Contains(err.Error(), "must-not-be-echoed") {
				t.Fatalf("error echoes a secret: %v", err)
			}
		})
	}
}

func TestLoadRefusesAnUnreadableOrEmptySecretFile(t *testing.T) {
	for _, name := range []string{"MANAGED_BRIDGE_TOKEN", "METRICS_BEARER_TOKEN", "FIELD_ENCRYPTION_KEY"} {
		t.Run(name+" missing", func(t *testing.T) {
			clearLoadEnv(t)
			t.Setenv(name+"_FILE", filepath.Join(t.TempDir(), "absent"))
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), name+"_FILE cannot be read") {
				t.Fatalf("Load() error = %v, want an unreadable-file refusal", err)
			}
		})
		t.Run(name+" empty", func(t *testing.T) {
			clearLoadEnv(t)
			t.Setenv(name+"_FILE", writeSecretFile(t, "\n"))
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), name+"_FILE is empty") {
				t.Fatalf("Load() error = %v, want an empty-file refusal", err)
			}
		})
	}
}

func TestSecretFileContentIsNeverEchoedByAValidationError(t *testing.T) {
	clearLoadEnv(t)
	t.Setenv("FIELD_ENCRYPTION_KEY_FILE", writeSecretFile(t, "zz-not-hex-secret-body\n"))
	_, err := Load()
	if err == nil {
		t.Fatal("Load() accepted a non-hex key file")
	}
	if strings.Contains(err.Error(), "zz-not-hex") {
		t.Fatalf("error echoes the file content: %v", err)
	}
}

func TestValidateRefusesHalfAConfiguredTLSListener(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir)
	cases := map[string]Config{
		"cert without key":      {TLSCertFile: certPath},
		"key without cert":      {TLSKeyFile: keyPath},
		"client CA without TLS": {TLSClientCAFile: certPath},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validBase()
			cfg.TLSCertFile, cfg.TLSKeyFile, cfg.TLSClientCAFile = mutate.TLSCertFile, mutate.TLSKeyFile, mutate.TLSClientCAFile
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "TLS_") {
				t.Fatalf("Validate() error = %v, want a TLS_* refusal", err)
			}
		})
	}
}

func TestTLSConfigLoadsAPairAndRequiresAClientCertWithAClientCA(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir)

	off, err := Config{}.TLSConfig()
	if off != nil || err != nil {
		t.Fatalf("TLSConfig() with no files = %v, %v; want nil, nil", off, err)
	}

	cfg := Config{TLSCertFile: certPath, TLSKeyFile: keyPath}
	tlsCfg, err := cfg.TLSConfig()
	if err != nil {
		t.Fatalf("TLSConfig() error: %v", err)
	}
	if tlsCfg.MinVersion != tls.VersionTLS12 || len(tlsCfg.Certificates) != 0 || tlsCfg.GetCertificate == nil || tlsCfg.ClientAuth != tls.NoClientCert {
		t.Fatalf("TLSConfig() = min %x certs %d clientAuth %v", tlsCfg.MinVersion, len(tlsCfg.Certificates), tlsCfg.ClientAuth)
	}

	cfg.TLSClientCAFile = certPath
	mtls, err := cfg.TLSConfig()
	if err != nil {
		t.Fatalf("TLSConfig() with a client CA: %v", err)
	}
	if mtls.ClientAuth != tls.RequireAndVerifyClientCert || mtls.ClientCAs == nil {
		t.Fatalf("client CA must demand and verify a client certificate, got %v", mtls.ClientAuth)
	}
}

func TestTLSConfigRefusesUnreadableFiles(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir)
	garbage := writeSecretFile(t, "not pem")
	absent := filepath.Join(dir, "absent")
	cases := map[string]Config{
		"missing cert":      {TLSCertFile: absent, TLSKeyFile: keyPath},
		"missing key":       {TLSCertFile: certPath, TLSKeyFile: absent},
		"garbage cert":      {TLSCertFile: garbage, TLSKeyFile: keyPath},
		"missing client CA": {TLSCertFile: certPath, TLSKeyFile: keyPath, TLSClientCAFile: absent},
		"garbage client CA": {TLSCertFile: certPath, TLSKeyFile: keyPath, TLSClientCAFile: garbage},
	}
	for name, cfg := range cases {
		t.Run(name, func(t *testing.T) {
			if tlsCfg, err := cfg.TLSConfig(); err == nil || tlsCfg != nil {
				t.Fatalf("TLSConfig() = %v, %v; want a refusal", tlsCfg, err)
			}
		})
	}
}

func TestHSTSMaxAgeNeedsTLSOrAnUpstreamStatement(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir)

	cfg := validBase()
	cfg.HSTSMaxAge = 31536000
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "HSTS_MAX_AGE requires") {
		t.Fatalf("Validate() with no TLS statement = %v, want the HSTS refusal", err)
	}

	cfg.TLSTerminatedUpstream = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() with TLS_TERMINATED_UPSTREAM: %v", err)
	}

	cfg = validBase()
	cfg.HSTSMaxAge = 31536000
	cfg.TLSCertFile, cfg.TLSKeyFile = certPath, keyPath
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() with the TLS listener: %v", err)
	}

	for _, bad := range []int{-1, MaxHSTSMaxAge + 1} {
		cfg.HSTSMaxAge = bad
		if err := cfg.Validate(); err == nil {
			t.Fatalf("Validate() accepted HSTSMaxAge %d", bad)
		}
	}
}

func TestLoadParsesTheTransportKnobs(t *testing.T) {
	clearLoadEnv(t)
	t.Setenv("TLS_TERMINATED_UPSTREAM", "true")
	t.Setenv("HSTS_MAX_AGE", "600")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if !cfg.TLSTerminatedUpstream || cfg.HSTSMaxAge != 600 || cfg.TLSEnabled() {
		t.Fatalf("cfg = upstream %v hsts %d tls %v", cfg.TLSTerminatedUpstream, cfg.HSTSMaxAge, cfg.TLSEnabled())
	}

	t.Setenv("TLS_TERMINATED_UPSTREAM", "")
	if _, err := Load(); err == nil {
		t.Fatal("Load() accepted HSTS_MAX_AGE with no TLS statement")
	}
}

func TestLoadRefusesAHalfTLSPairFromTheEnvironment(t *testing.T) {
	clearLoadEnv(t)
	t.Setenv("TLS_CERT_FILE", "/run/secrets/cert.pem")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), "TLS_CERT_FILE and TLS_KEY_FILE must be set together") {
		t.Fatalf("Load() error = %v, want the pairing refusal", err)
	}
}

func TestLoadRefusesUnparseableTransportKnobs(t *testing.T) {
	for name, value := range map[string]string{"TLS_TERMINATED_UPSTREAM": "maybe", "HSTS_MAX_AGE": "a-year"} {
		t.Run(name, func(t *testing.T) {
			clearLoadEnv(t)
			t.Setenv(name, value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("Load() error = %v, want a %s parse refusal", err, name)
			}
		})
	}
}

func TestTLSCertificateReloadFailureIsLoggedOncePerRenewal(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTestCertPair(t, dir)
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		t.Fatalf("load pair: %v", err)
	}
	var logged strings.Builder
	previous := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(previous) })

	if err := os.WriteFile(certPath, []byte("not a certificate"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	reloader := &certReloader{certFile: certPath, keyFile: keyPath, current: &pair, stamp: "stale"}
	for range 2 {
		reloader.checked = time.Time{}
		if got, _ := reloader.get(nil); got != &pair {
			t.Fatal("a broken renewal replaced the served certificate")
		}
	}
	if n := strings.Count(logged.String(), "cannot be loaded"); n != 1 {
		t.Fatalf("reload failure logged %d times, want once: %q", n, logged.String())
	}
	if strings.Contains(logged.String(), dir) {
		t.Fatal("the log line carries the file path")
	}

	// Both files gone (an unmounted secret volume) is a change too.
	logged.Reset()
	for _, path := range []string{certPath, keyPath} {
		if err := os.Remove(path); err != nil {
			t.Fatalf("remove: %v", err)
		}
	}
	reloader = &certReloader{certFile: certPath, keyFile: keyPath, current: &pair, stamp: "stale"}
	if got, _ := reloader.get(nil); got != &pair {
		t.Fatal("vanished files replaced the served certificate")
	}
	if !strings.Contains(logged.String(), "cannot be loaded") {
		t.Fatal("a vanished certificate pair was not logged")
	}
}

func TestLoadAcceptsAnExplicitZeroHSTSMaxAge(t *testing.T) {
	clearLoadEnv(t)
	t.Setenv("HSTS_MAX_AGE", "0")
	cfg, err := Load()
	if err != nil || cfg.HSTSMaxAge != 0 {
		t.Fatalf("Load() = %d, %v; want 0 (no header) and no error", cfg.HSTSMaxAge, err)
	}
}
