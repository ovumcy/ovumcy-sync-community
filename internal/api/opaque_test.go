package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// The server has no service here, so a header that got past the checks would end
// in a panic: none of these costs the work of opening it.
func TestAMalformedProofHeaderIsRefusedUnopened(t *testing.T) {
	for name, header := range map[string]http.Header{
		"none":       {},
		"two":        {proofHeader: {"a.b.c", "a.b.c"}},
		"too long":   {proofHeader: {strings.Repeat("x", maxProofHeaderBytes+1)}},
		"compressed": {proofHeader: {"a.b.c"}, "Content-Encoding": {"gzip"}},
	} {
		request := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
		request.Header = header
		if proof, err := new(Server).openProof(request, opaque.SignIn); proof != nil || !errors.Is(err, services.ErrProofMalformed) {
			t.Errorf("%s: got %v, want ErrProofMalformed", name, err)
		}
	}
}

func TestAStartsChargesAreGivenBackOnce(t *testing.T) {
	var charges startCharges
	given := 0
	charges.keep("ticket", startCharge{address: func() { given++ }, name: func() { given += 10 }})
	for range 2 {
		charge := charges.take("ticket")
		charge.address()
		charge.name()
	}
	charges.take("unknown").address()
	if given != 11 {
		t.Fatalf("given back %d", given)
	}
}

func TestChargesOfOldStartsAreForgotten(t *testing.T) {
	var charges startCharges
	for i := range startChargesSweepMinimum {
		charges.keep(fmt.Sprint("old", i), startCharge{})
	}
	for key, entry := range charges.entries {
		if key != security.HashToken("old0") {
			entry.expires = time.Now().Add(-time.Second)
			charges.entries[key] = entry
		}
	}
	charges.keep("new", startCharge{})
	if len(charges.entries) != 2 {
		t.Fatalf("%d entries are left", len(charges.entries))
	}
}
