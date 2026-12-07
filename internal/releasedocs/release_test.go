package releasedocs

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

var releaseHeading = regexp.MustCompile(`(?m)^## \[(\d+)\.(\d+)\.(\d+)\] - \d{4}-\d{2}-\d{2}$`)

type release struct {
	version string
	body    string
	legacy  bool
}

// Releases up to v0.3.0 predate the Compatibility block.
func isLegacy(major, minor string) bool {
	return major == "0" && (minor == "1" || minor == "2" || minor == "3")
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.ReplaceAll(string(data), "\r", "")
}

func releasedSections(t *testing.T) []release {
	t.Helper()
	changelog := mustRead(t, "../../CHANGELOG.md")
	locs := releaseHeading.FindAllStringSubmatchIndex(changelog, -1)
	if len(locs) == 0 {
		t.Fatal("CHANGELOG.md has no released section")
	}
	out := make([]release, 0, len(locs))
	for i, loc := range locs {
		end := len(changelog)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		major, minor, patch := changelog[loc[2]:loc[3]], changelog[loc[4]:loc[5]], changelog[loc[6]:loc[7]]
		out = append(out, release{
			version: major + "." + minor + "." + patch,
			body:    changelog[loc[1]:end],
			legacy:  isLegacy(major, minor),
		})
	}
	return out
}

func TestEveryReleaseAfterV030OpensWithACompatibilityBlock(t *testing.T) {
	for _, r := range releasedSections(t) {
		if r.legacy {
			continue
		}
		first := strings.Index(r.body, "\n### ")
		if first < 0 || !strings.HasPrefix(r.body[first:], "\n### Compatibility\n") {
			t.Errorf("CHANGELOG.md [%s]: the first subsection must be ### Compatibility", r.version)
		}
	}
}

func TestOpenAPIVersionMatchesTheNewestRelease(t *testing.T) {
	spec := mustRead(t, "../../openapi.yaml")
	m := regexp.MustCompile(`(?m)^  version: "([^"]+)"$`).FindStringSubmatch(spec)
	if m == nil {
		t.Fatal("openapi.yaml: no info.version")
	}
	if newest := releasedSections(t)[0].version; m[1] != newest {
		t.Fatalf("openapi.yaml info.version = %q, newest CHANGELOG release = %q", m[1], newest)
	}
}
