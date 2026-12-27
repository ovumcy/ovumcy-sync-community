package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenToEveryUserReadsTheOtherBits(t *testing.T) {
	for _, testCase := range []struct {
		goos string
		mode fs.FileMode
		want bool
	}{
		{"linux", 0o400, false},
		{"linux", 0o600, false},
		{"linux", 0o440, false},
		{"linux", 0o444, true},
		{"linux", 0o644, true},
		{"linux", 0o602, true},
		// Windows reports no per-user bits, so a mode there says nothing.
		{"windows", 0o666, false},
	} {
		if got := openToEveryUser(testCase.goos, testCase.mode); got != testCase.want {
			t.Errorf("%s %o: got %v, want %v", testCase.goos, testCase.mode, got, testCase.want)
		}
	}
}

// The warning names the variables whose file every user can open, and neither
// the path nor what the file holds. A missing file is not its concern.
func TestExposedSecretFilesWarningNamesOnlyTheVariables(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes carry no per-user bits on Windows")
	}
	dir := t.TempDir()
	write := func(name string, mode fs.FileMode) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("secret-file-content"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatalf("chmod %s: %v", name, err)
		}
		return path
	}
	t.Setenv("FIELD_ENCRYPTION_KEY_FILE", write("open-field-key", 0o644))
	t.Setenv("TLS_KEY_FILE", write("open-tls-key", 0o604))
	t.Setenv("MANAGED_BRIDGE_TOKEN_FILE", write("closed-token", 0o400))
	t.Setenv("METRICS_BEARER_TOKEN_FILE", filepath.Join(dir, "missing"))

	warning := ExposedSecretFilesWarning()
	for _, want := range []string{"FIELD_ENCRYPTION_KEY_FILE", "TLS_KEY_FILE"} {
		if !strings.Contains(warning, want) {
			t.Errorf("warning does not name %s: %q", want, warning)
		}
	}
	for _, forbidden := range []string{"MANAGED_BRIDGE_TOKEN_FILE", "METRICS_BEARER_TOKEN_FILE", dir, "secret-file-content"} {
		if strings.Contains(warning, forbidden) {
			t.Errorf("warning carries %q: %q", forbidden, warning)
		}
	}
}

func TestExposedSecretFilesWarningIsEmptyWithoutSecretFiles(t *testing.T) {
	for _, name := range secretFileVariables {
		t.Setenv(name, "")
	}
	if warning := ExposedSecretFilesWarning(); warning != "" {
		t.Fatalf("unexpected warning %q", warning)
	}
}
