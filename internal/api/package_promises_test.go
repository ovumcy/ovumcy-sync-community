package api

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/registry/registrytest"
)

// heldState is the registry, sealed keys, recovery package and backup stored,
// without the times.
func (f *stateFixture) heldState(t *testing.T) string {
	t.Helper()
	raw, err := sql.Open("sqlite", f.dbPath)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	defer func() { _ = raw.Close() }()
	var held strings.Builder
	for _, query := range []string{
		`SELECT seq, epoch, entry_hash, sig, cosig, body FROM device_registry_entries ORDER BY seq`,
		`SELECT recipient_id, epoch, sig, body FROM epoch_key_deliveries ORDER BY recipient_id`,
		`SELECT recovery_key_id, epoch, sig, body FROM recovery_packages_v2`,
		`SELECT schema_version, generation, checksum_sha256, ciphertext FROM encrypted_blobs`,
	} {
		rows, err := raw.Query(query)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		columns, err := rows.Columns()
		if err != nil {
			t.Fatalf("columns: %v", err)
		}
		for rows.Next() {
			values, into := make([]any, len(columns)), make([]any, len(columns))
			for i := range values {
				into[i] = &values[i]
			}
			if err := rows.Scan(into...); err != nil {
				t.Fatalf("scan: %v", err)
			}
			fmt.Fprintln(&held, values...)
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("rows: %v", err)
		}
		if err := rows.Close(); err != nil {
			t.Fatalf("close rows: %v", err)
		}
	}
	return held.String()
}

func TestAnEarlierStateReturnsByTwoStartOversWithThePassword(t *testing.T) {
	f := newStateFixture(t, serverTestOptions{})
	first := stateChange(f.ledger, f.device, 1, f.ledger.Entries...)
	f.post(t, first, http.StatusOK)
	earlier := f.heldState(t)
	// The same list, with a package sealed again since.
	f.post(t, f.replacePackage(f.device, f.storedPackage(t)), http.StatusOK)
	later := f.heldState(t)
	head := f.ledger.Newest().HashHex()
	stored := f.checksum(t)

	// Under the same list the earlier state goes back neither way.
	f.refuse(t, http.MethodPost, "/sync/state",
		with(first, map[string]any{"expected_registry_hash": head, "expected_generation": 1, "expected_checksum_sha256": stored}),
		http.StatusBadRequest, "invalid_registry_entry")
	f.refuse(t, http.MethodPost, "/sync/state", startOver(first, head, 1, stored, ownerPassword), http.StatusBadRequest, "invalid_registry_entry")
	if f.heldState(t) != later || later == earlier {
		t.Fatal("the later package is not what is stored")
	}

	other := registrytest.NewLedger(registrytest.NewPhrase(), f.device)
	away := stateChange(other, f.device, 1, other.Entries...)
	f.refuse(t, http.MethodPost, "/sync/state", startOver(away, head, 1, stored, ""), http.StatusUnauthorized, "invalid_current_password")
	f.post(t, startOver(away, head, 1, stored, ownerPassword), http.StatusOK)
	if held := f.heldState(t); !strings.Contains(held, other.Newest().HashHex()) || strings.Contains(held, head) {
		t.Fatalf("the other list is not what is stored: %s", held)
	}

	head = other.Newest().HashHex()
	stored = f.checksum(t)
	f.refuse(t, http.MethodPost, "/sync/state", startOver(first, head, 1, stored, ""), http.StatusUnauthorized, "invalid_current_password")
	f.post(t, startOver(first, head, 1, stored, ownerPassword), http.StatusOK)
	if held := f.heldState(t); held != earlier {
		t.Fatalf("the earlier state is not what is stored\n%s\n%s", held, earlier)
	}

	// The account holds nothing: the same objects need no password.
	f.loseSyncState(t)
	f.post(t, first, http.StatusOK)
	if held := f.heldState(t); held != earlier {
		t.Fatalf("the earlier state is not what is stored\n%s\n%s", held, earlier)
	}
}
