package opaque

import (
	"strings"
	"testing"
)

func TestServerNamesHaveOneForm(t *testing.T) {
	label := strings.Repeat("a", 63)
	for typed, want := range map[string]string{
		"Sync.Example.org.":                 "sync.example.org",
		"ovumcy_sync":                       "ovumcy_sync",
		"localhost":                         "localhost",
		"192.168.1.5":                       "192.168.1.5",
		"2001:DB8:0:0::5":                   "[2001:db8::5]",
		"[2001:0db8::0005]":                 "[2001:db8::5]",
		"::ffff:192.168.1.5":                "[::ffff:c0a8:105]",
		"[::FFFF:0:5]":                      "[::ffff:0:5]",
		strings.Repeat(label+".", 3) + "ab": strings.Repeat(label+".", 3) + "ab",
	} {
		got, err := CanonicalServerName(typed)
		if err != nil || string(got) != want {
			t.Errorf("%q: got %q, %v, want %q", typed, got, err, want)
		}
		if again, err := ParseServerName(want); err != nil || again != got {
			t.Errorf("%q is not taken as it is: %q, %v", want, again, err)
		}
		if typed != want {
			_, err := ParseServerName(typed)
			wantError(t, typed, err, ErrServerName)
		}
	}
	for _, text := range []string{
		"", ".", "a..b", ".a", "a b", "a/b", "a:1", "a@b", "*.a", "a\n", "bücher.example",
		"\u212aexample.org", // KELVIN SIGN lowercases to an ASCII k.
		"[", "[]", "[::1", "::1]", "[::1]:8443", "[::1].", "[1.2.3.4]", "[a]", "fe80::1%eth0", "[fe80::1%eth0]",
		strings.Repeat(label+".", 4) + "a",
	} {
		_, err := CanonicalServerName(text)
		wantError(t, text, err, ErrServerName)
		_, err = ParseServerName(text)
		wantError(t, text, err, ErrServerName)
	}
}
