package releasedocs

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

func readRepoFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// A self-hoster's rebuild matches the published digest only with the BuildKit
// that CI built it with, so the builder pinned in the rebuild instructions
// must be the one docker-image.yml pins.
func TestRebuildInstructionsPinTheBuildKitCIUses(t *testing.T) {
	workflow := readRepoFile(t, "../../.github/workflows/docker-image.yml")
	m := regexp.MustCompile(`(?m)^  BUILDKIT_IMAGE: (moby/buildkit:\S+@sha256:[0-9a-f]{64})\r?$`).FindStringSubmatch(workflow)
	if m == nil {
		t.Fatal("docker-image.yml: no digest-pinned BUILDKIT_IMAGE")
	}
	doc := readRepoFile(t, "../../docs/self-hosting.md")
	if !strings.Contains(doc, "--driver-opt image="+m[1]) {
		t.Errorf("docs/self-hosting.md: the rebuild builder is not pinned to %s", m[1])
	}
}

// Release verification proves what an image is; the docs must not let it
// read as proof of what a remote operator runs.
func TestVerificationDocsStateTheRemoteOperatorLimit(t *testing.T) {
	const limit = "Nothing lets you attest what a remote operator actually runs"
	if doc := readRepoFile(t, "../../docs/self-hosting.md"); !strings.Contains(doc, limit) {
		t.Errorf("docs/self-hosting.md: missing the sentence %q", limit)
	}
	const readme = "Verification covers the image, not what a remote operator actually runs."
	if doc := readRepoFile(t, "../../README.md"); !strings.Contains(doc, readme) {
		t.Errorf("README.md: missing the sentence %q", readme)
	}
}
