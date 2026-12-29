package db

import (
	"context"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

// allowedColumns is every column the server may have. A column that holds an
// instant says how fine it is; a new one is stored no finer than the rule
// that reads it needs.
//
// Never list a column for a client address, a user agent or another trait of
// the device or network a request came from: the server does not keep them.
var allowedColumns = map[string][]string{
	"accounts": {
		"id", "login", "password_hash", "created_at (instant)", "mode", "premium_active",
		"recovery_code_hash", "totp_secret_encrypted", "totp_enabled", "totp_last_used_step (30 s)",
		"lapsed_at (instant)", "entitlement_signal_as_of (instant)", "sessions_revoked_as_of (instant)",
		"last_active_at (hour)", "bridge_state_writes",
	},
	"sessions": {
		"id", "account_id", "token_hash", "created_at (instant)", "last_seen_at (instant)",
		"expires_at (instant)", "device_id", "expected_phrase_fingerprint_hex",
	},
	"devices": {
		"account_id", "device_id", "device_label", "created_at (instant)", "last_seen_at (instant)",
	},
	"encrypted_blobs": {
		"account_id", "schema_version", "generation", "checksum_sha256", "ciphertext", "ciphertext_size",
		"created_at (instant)", "updated_at (instant)",
	},
	"recovery_key_packages": {
		"account_id", "algorithm", "kdf", "mnemonic_word_count", "wrap_nonce_hex", "wrapped_master_key_hex",
		"phrase_fingerprint_hex", "updated_at (instant)",
	},
	"device_registry_entries":   {"account_id", "seq", "epoch", "entry_hash", "sig", "cosig", "body"},
	"epoch_key_deliveries":      {"account_id", "recipient_id", "epoch", "sig", "body"},
	"recovery_packages_v2":      {"account_id", "recovery_key_id", "epoch", "sig", "body"},
	"managed_expected_entries":  {"account_id", "seq", "entry_hash", "named_as_of (instant)"},
	"replaced_registry_entries": {"account_id", "entry_hash"},
	"managed_state_permissions": {"account_id", "token_hash", "operation", "recovery_key_id", "valid_until (instant)"},
	"backup_headers":            {"account_id", "counter", "record"},
	"password_reset_tokens": {
		"account_id", "token_hash", "created_at (instant)", "expires_at (instant)", "consumed_at (instant)",
	},
	"pending_password_resets": {
		"account_id", "new_password_hash", "new_recovery_code_hash", "posture_digest",
		"requested_at (instant)", "effective_at (instant)",
	},
	"totp_challenges": {
		"challenge_id_hash", "account_id", "created_at (instant)", "expires_at (instant)", "failed_attempts",
	},
	"totp_failure_windows":      {"account_id", "window_started_unix (second)", "failed_attempts"},
	"managed_revoke_tombstones": {"account_id", "revoked_as_of (instant)"},
	"inactive_sweep_heartbeat":  {"id", "seen_at (instant)"},
	"opaque_server_keys":        {"seq", "key_id", "sealed", "keys"},
	"opaque_used_tickets":       {"ticket_id", "expires_unix (hour)"},
	"schema_migrations":         {"version", "applied_at (second)"},
}

// migratedColumns reads the tables and columns of a migrated database.
func migratedColumns(t *testing.T) map[string][]string {
	t.Helper()
	rows, err := openTestStore(t).db.QueryContext(
		context.Background(),
		`SELECT m.name, c.name FROM sqlite_master AS m, pragma_table_info(m.name) AS c
		 WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite\_%' ESCAPE '\'`,
	)
	if err != nil {
		t.Fatalf("list columns: %v", err)
	}
	defer func() {
		_ = rows.Close()
	}()

	columns := map[string][]string{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		columns[table] = append(columns[table], column)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("columns rows: %v", err)
	}
	return columns
}

func columnName(allowed string) string {
	name, _, _ := strings.Cut(allowed, " (")
	return name
}

// TestSchemaHoldsOnlyAllowedColumns fails for every column a migration adds
// until it is listed above, so that an address, a user agent or a finer time
// cannot arrive unnoticed.
func TestSchemaHoldsOnlyAllowedColumns(t *testing.T) {
	columns := migratedColumns(t)
	for _, table := range slices.Sorted(maps.Keys(columns)) {
		for _, column := range columns[table] {
			if !slices.ContainsFunc(allowedColumns[table], func(allowed string) bool { return columnName(allowed) == column }) {
				t.Errorf("%s.%s is not in allowedColumns: say there what it holds and, for a time, how fine it is; an address or a user agent is never stored", table, column)
			}
		}
	}
	for table, allowed := range allowedColumns {
		for _, column := range allowed {
			if !slices.Contains(columns[table], columnName(column)) {
				t.Errorf("allowedColumns lists %s.%s, which the schema does not have", table, columnName(column))
			}
		}
	}
}

// TestColumnsNamedLikeATimeSayHowFineTheyAre keeps the note about precision
// from being left out of the list.
func TestColumnsNamedLikeATimeSayHowFineTheyAre(t *testing.T) {
	timeNames := []string{"_at", "_as_of", "_unix", "_until", "_step"}
	for table, allowed := range allowedColumns {
		for _, column := range allowed {
			named := slices.ContainsFunc(timeNames, func(suffix string) bool { return strings.HasSuffix(columnName(column), suffix) })
			if named && !strings.HasSuffix(column, ")") {
				t.Errorf("%s.%s is named like a time: say how fine it is", table, column)
			}
		}
	}
}

// TestDataHandlingNamesEveryColumn holds the published table to the schema.
func TestDataHandlingNamesEveryColumn(t *testing.T) {
	document, err := os.ReadFile("../../docs/security/data-handling.md")
	if err != nil {
		t.Fatalf("read data-handling.md: %v", err)
	}
	documented := map[string]string{}
	for line := range strings.Lines(string(document)) {
		cells := strings.Split(line, "|")
		if len(cells) > 3 {
			documented[strings.Trim(cells[1], " `")] += cells[2]
		}
	}
	for table, columns := range migratedColumns(t) {
		for _, column := range columns {
			if !strings.Contains(documented[table], "`"+column+"`") {
				t.Errorf("docs/security/data-handling.md does not name %s.%s", table, column)
			}
		}
	}
}
