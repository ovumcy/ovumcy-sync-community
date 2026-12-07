package releasedocs

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const appTLSRequirement = "The Android app accepts only `https://` sync addresses"

func TestSelfHostGuidesStateTheAppTLSRequirement(t *testing.T) {
	for _, path := range []string{"../../README.md", "../../docs/self-hosting.md"} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		if !strings.Contains(string(data), appTLSRequirement) {
			t.Errorf("%s: missing the sentence %q", path, appTLSRequirement)
		}
	}
}

// The app refuses plain-HTTP addresses, LAN ones included, so no doc may
// show one as a sync endpoint.
func TestNoDocShowsAPrivateHTTPAddress(t *testing.T) {
	private := regexp.MustCompile(`http://(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)`)
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == ".claude" || d.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".md") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if loc := private.FindIndex(data); loc != nil {
			t.Errorf("%s: plain-HTTP private address %q", path, data[loc[0]:min(loc[1]+8, len(data))])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
