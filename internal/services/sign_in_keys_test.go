package services

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/elliptic"
	"database/sql"
	"encoding/base64"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

func signInFieldKey(seed byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = seed + byte(i)
	}
	return key
}

func openKeys(t *testing.T, store *db.Store, fieldKey []byte, previous ...[]byte) SignInKeys {
	t.Helper()
	keys, err := OpenSignInKeys(context.Background(), store, fieldKey, previous)
	if err != nil {
		t.Fatalf("open sign-in keys: %v", err)
	}
	return keys
}

func storedKeyRows(t *testing.T, store *db.Store) []models.OpaqueServerKeys {
	t.Helper()
	var rows []models.OpaqueServerKeys
	if err := store.RewriteOpaqueServerKeys(context.Background(), func(stored []models.OpaqueServerKeys) ([]models.OpaqueServerKeys, error) {
		rows = stored
		return stored, nil
	}); err != nil {
		t.Fatalf("read rows: %v", err)
	}
	return rows
}

func writeKeyRows(t *testing.T, store *db.Store, rows ...models.OpaqueServerKeys) {
	t.Helper()
	if err := store.RewriteOpaqueServerKeys(context.Background(), func([]models.OpaqueServerKeys) ([]models.OpaqueServerKeys, error) {
		return rows, nil
	}); err != nil {
		t.Fatalf("write rows: %v", err)
	}
}

// refusesToOpen checks that a start fails with want and changes no row.
func refusesToOpen(t *testing.T, store *db.Store, want error, fieldKey []byte, previous ...[]byte) {
	t.Helper()
	before := storedKeyRows(t, store)
	keys, err := OpenSignInKeys(context.Background(), store, fieldKey, previous)
	if !errors.Is(err, want) || keys.Sets != nil {
		t.Fatalf("got %d key sets and %v, want %v", len(keys.Sets), err, want)
	}
	if after := storedKeyRows(t, store); !reflect.DeepEqual(before, after) {
		t.Fatal("a refused start changed the stored keys")
	}
}

func TestTheFirstStartMakesSignInKeys(t *testing.T) {
	store := openTestStore(t)
	keys := openKeys(t, store, signInFieldKey(1))
	if !keys.Encrypted || len(keys.Sets) != 1 {
		t.Fatalf("got %d sets, encrypted %v", len(keys.Sets), keys.Encrypted)
	}
	set := keys.Sets[0]
	if len(set.ID) != 16 || len(set.OPRFSeed) != 32 || len(set.PrivateKey) != 32 || len(set.UnknownNameRecord) != 129 {
		t.Fatalf("sizes: id %d, seed %d, private key %d, record %d", len(set.ID), len(set.OPRFSeed), len(set.PrivateKey), len(set.UnknownNameRecord))
	}
	if _, err := ecdh.P256().NewPrivateKey(set.PrivateKey); err != nil {
		t.Fatalf("private key: %v", err)
	}
	// RFC 9807, 6.3.2.2: a real point, a random masking key, an envelope of zeros.
	if x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), set.UnknownNameRecord[:33]); x == nil {
		t.Fatal("the client key of the record is not a point of the curve")
	}
	if masking := set.UnknownNameRecord[33:65]; bytes.Equal(masking, make([]byte, 32)) || bytes.Equal(masking, set.OPRFSeed) {
		t.Fatal("the masking key is not a random value of its own")
	}
	if !bytes.Equal(set.UnknownNameRecord[65:], make([]byte, 64)) {
		t.Fatal("the envelope is not all zeros")
	}

	if again := openKeys(t, store, signInFieldKey(1)); !reflect.DeepEqual(again, keys) {
		t.Fatal("the second start has other keys")
	}
	if other := openKeys(t, openTestStore(t), signInFieldKey(1)); other.Sets[0].ID == set.ID || bytes.Equal(other.Sets[0].OPRFSeed, set.OPRFSeed) || bytes.Equal(other.Sets[0].PrivateKey, set.PrivateKey) {
		t.Fatal("two servers have the same keys")
	}
	// An append to one value must not reach the next one in the same array.
	for _, value := range [][]byte{set.OPRFSeed, set.PrivateKey} {
		_ = append(value, 0xff)
	}
	if !reflect.DeepEqual(openKeys(t, store, signInFieldKey(1)).Sets[0], set) {
		t.Fatal("an append to one key changed another")
	}
}

// databaseBytes is everything a copy of the database files gives away.
func databaseBytes(t *testing.T, dbPath string) []byte {
	t.Helper()
	var all []byte
	for _, path := range []string{dbPath, dbPath + "-wal"} {
		content, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read %s: %v", path, err)
		}
		all = append(all, content...)
	}
	return all
}

func TestKeysMadeWithoutTheVariableAreEncryptedOnceItIsSet(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	first := openKeys(t, store, nil)
	if first.Encrypted || len(first.Sets) != 1 {
		t.Fatalf("got %d sets, encrypted %v", len(first.Sets), first.Encrypted)
	}
	readable := storedKeyRows(t, store)[0].Keys
	raw, err := base64.StdEncoding.DecodeString(readable)
	if err != nil || !bytes.HasPrefix(raw, first.Sets[0].OPRFSeed) {
		t.Fatalf("the row without a field key is not readable: %v", err)
	}
	if !bytes.Contains(databaseBytes(t, dbPath), []byte(readable)) {
		t.Fatal("the test cannot see the readable keys in the files, so it proves nothing below")
	}
	if again := openKeys(t, store, nil); again.Encrypted || !reflect.DeepEqual(again.Sets, first.Sets) {
		t.Fatal("a second start without the variable has other keys")
	}

	encrypted := openKeys(t, store, signInFieldKey(1))
	if !encrypted.Encrypted || !encrypted.WereReadable || !reflect.DeepEqual(encrypted.Sets, first.Sets) {
		t.Fatal("setting the variable changed the keys")
	}
	if row := storedKeyRows(t, store)[0]; !row.Sealed || row.Keys == readable {
		t.Fatal("the row is still readable")
	}
	if bytes.Contains(databaseBytes(t, dbPath), []byte(readable)) {
		t.Fatal("the readable keys are still in the database files")
	}
	refusesToOpen(t, store, ErrSignInKeysLocked, nil)
}

func TestARotatedFieldKeyReencryptsTheSignInKeys(t *testing.T) {
	store := openTestStore(t)
	oldest, old, current := signInFieldKey(1), signInFieldKey(2), signInFieldKey(3)
	first := openKeys(t, store, oldest)

	refusesToOpen(t, store, ErrSignInKeysLocked, current)
	refusesToOpen(t, store, ErrSignInKeysLocked, current, old)
	if rotated := openKeys(t, store, current, old, oldest); !reflect.DeepEqual(rotated, first) {
		t.Fatal("the rotation changed the keys")
	}
	if alone := openKeys(t, store, current); !reflect.DeepEqual(alone, first) {
		t.Fatal("the new key alone does not open the keys after one start")
	}
	refusesToOpen(t, store, ErrSignInKeysLocked, oldest)
}

func TestARowOfAnotherKeySetDoesNotOpen(t *testing.T) {
	store := openTestStore(t)
	openKeys(t, store, signInFieldKey(1))
	row := storedKeyRows(t, store)[0]
	row.KeyID = strings.Repeat("0", 16)
	writeKeyRows(t, store, row)
	refusesToOpen(t, store, ErrSignInKeysLocked, signInFieldKey(1))
}

// An encrypted set opens at its own place only: an older one cannot be moved
// behind the newest, under which new records are made. Sets that were readable
// get their place bound when they are encrypted.
func TestAKeySetAtAnotherPlaceStopsTheStart(t *testing.T) {
	for name, first := range map[string][]byte{"encrypted from the first start": signInFieldKey(1), "readable at first": nil} {
		t.Run(name, func(t *testing.T) {
			store := openTestStore(t)
			openKeys(t, store, first)
			if _, err := ReplaceSignInKeys(context.Background(), store, first, nil, true, false); err != nil {
				t.Fatal(err)
			}
			own := openKeys(t, store, signInFieldKey(1))
			rows := storedKeyRows(t, store)
			if len(rows) != 2 || rows[0].Seq != 1 || rows[1].Seq != 2 {
				t.Fatalf("the sets are not at the places 1 and 2: %d sets", len(rows))
			}
			at := func(row models.OpaqueServerKeys, seq int64) models.OpaqueServerKeys {
				row.Seq = seq
				return row
			}
			for name, moved := range map[string][]models.OpaqueServerKeys{
				"places exchanged":         {at(rows[1], 1), at(rows[0], 2)},
				"the older one at the end": {rows[1], at(rows[0], 3)},
				"the older one alone":      {at(rows[0], 2)},
			} {
				t.Run(name, func(t *testing.T) {
					writeKeyRows(t, store, moved...)
					refusesToOpen(t, store, ErrSignInKeysLocked, signInFieldKey(1))
					refusesToOpen(t, store, ErrSignInKeysLocked, signInFieldKey(2), signInFieldKey(1))
				})
			}
			writeKeyRows(t, store, rows...)
			if again := openKeys(t, store, signInFieldKey(1)); !reflect.DeepEqual(again.Sets, own.Sets) {
				t.Fatal("the sets at their own places are other keys")
			}
		})
	}
}

func TestADamagedKeySetStopsTheStart(t *testing.T) {
	store := openTestStore(t)
	good := openKeys(t, store, nil).Sets[0]
	raw, err := base64.StdEncoding.DecodeString(storedKeyRows(t, store)[0].Keys)
	if err != nil {
		t.Fatal(err)
	}
	zeroKey := bytes.Clone(raw)
	clear(zeroKey[32:64])
	for name, readable := range map[string]string{
		"empty":               "",
		"not base64":          "?",
		"one byte short":      base64.StdEncoding.EncodeToString(raw[1:]),
		"one byte long":       base64.StdEncoding.EncodeToString(append(bytes.Clone(raw), 0)),
		"private key of 0":    base64.StdEncoding.EncodeToString(zeroKey),
		"private key too big": base64.StdEncoding.EncodeToString(append(append(bytes.Clone(raw[:32]), bytes.Repeat([]byte{0xff}, 32)...), raw[64:]...)),
	} {
		t.Run(name, func(t *testing.T) {
			writeKeyRows(t, store, models.OpaqueServerKeys{Seq: 1, KeyID: good.ID, Keys: readable})
			refusesToOpen(t, store, ErrSignInKeysDamaged, nil)
			refusesToOpen(t, store, ErrSignInKeysDamaged, signInFieldKey(1))

			sealed, err := security.EncryptField(readable, signInFieldKey(1), signInKeySetAAD(1, good.ID))
			if err != nil {
				t.Fatal(err)
			}
			writeKeyRows(t, store, models.OpaqueServerKeys{Seq: 1, KeyID: good.ID, Sealed: true, Keys: sealed})
			refusesToOpen(t, store, ErrSignInKeysDamaged, signInFieldKey(1))
		})
	}
}

// One set that does not open stops the start even when another one does, and
// the one that does is not encrypted anew halfway.
func TestOneLostKeySetStopsTheStart(t *testing.T) {
	store := openTestStore(t)
	writeKeyRows(t, store, newKeyRow(t, 1, signInFieldKey(2)), newKeyRow(t, 2, signInFieldKey(1)))
	refusesToOpen(t, store, ErrSignInKeysLocked, signInFieldKey(3), signInFieldKey(2))
}

func newKeyRow(t *testing.T, seq int64, fieldKey []byte) models.OpaqueServerKeys {
	t.Helper()
	_, row, err := newSignInKeySet(seq, fieldKey)
	if err != nil {
		t.Fatal(err)
	}
	return row
}

// A known limit: each set is bound to its id and its place, and nothing says how
// many there are. Without the newest one the one before it is the newest. The
// start warns when a record needs a set that is gone
// (TestAStartWarnsOfRecordsWhoseKeysAreGone).
func TestAMissingSetAloneDoesNotStopTheStart(t *testing.T) {
	store := openTestStore(t)
	openKeys(t, store, signInFieldKey(1))
	if _, err := ReplaceSignInKeys(context.Background(), store, signInFieldKey(1), nil, true, false); err != nil {
		t.Fatal(err)
	}
	rows, both := storedKeyRows(t, store), openKeys(t, store, signInFieldKey(1))
	for i := range rows {
		writeKeyRows(t, store, rows[i])
		if left := openKeys(t, store, signInFieldKey(1)); !reflect.DeepEqual(left.Sets, both.Sets[i:i+1]) {
			t.Fatalf("set %d does not open alone", i)
		}
	}
}

// Records without any key set are no first start: the keys were lost, and new
// ones made silently would shut out every account with a record. The operator's
// command makes them on purpose, and the next start goes on.
func TestRecordsWithoutKeysStopTheStart(t *testing.T) {
	for name, storeRecord := range map[string]func(t *testing.T, e enrolledForReset){
		"an account's record": func(t *testing.T, e enrolledForReset) { storeOpaqueRecord(t, e.auth, e.accountID) },
		"a held reset's record": func(t *testing.T, e enrolledForReset) {
			now := e.auth.now()
			if err := e.auth.store.HoldPasswordReset(context.Background(), security.HashToken(e.resetToken(t)), now, e.accountID,
				opaqueRecordInColumn, "new-recovery", now.Add(DefaultPasswordResetTOTPDelay)); err != nil {
				t.Fatalf("hold: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := enrollForReset(t)
			store := e.auth.store
			// A record is stored only beside its key set.
			writeKeyRows(t, store, models.OpaqueServerKeys{Seq: 1, KeyID: "00112233445566aa", Keys: "lost later"})
			storeRecord(t, e)
			writeKeyRows(t, store)
			refusesToOpen(t, store, ErrSignInKeysMissing, signInFieldKey(1))

			if _, err := ReplaceSignInKeys(context.Background(), store, signInFieldKey(1), nil, true, false); err != nil {
				t.Fatalf("new keys on purpose: %v", err)
			}
			openKeys(t, store, signInFieldKey(1))
		})
	}
}

func TestAFailedLookForRecordsStopsTheStart(t *testing.T) {
	store := openTestStore(t)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenSignInKeys(context.Background(), store, nil, nil); err == nil || !strings.Contains(err.Error(), "look for opaque records") {
		t.Fatalf("got %v, want the failed read", err)
	}
}

// The database and the field key are one backup: a copy opens on another server
// with the same key and not without it.
func TestRestoredKeysOpenWithTheSameFieldKeyOnly(t *testing.T) {
	store, dbPath := openFileBackedTestStore(t)
	keys := openKeys(t, store, signInFieldKey(1))

	backup := filepath.Join(t.TempDir(), "backup.sqlite")
	raw, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`VACUUM INTO ?`, backup); err != nil {
		t.Fatalf("back up: %v", err)
	}
	_ = raw.Close()

	restored, err := db.Open(backup)
	if err != nil {
		t.Fatalf("open the copy: %v", err)
	}
	t.Cleanup(func() { _ = restored.Close() })
	refusesToOpen(t, restored, ErrSignInKeysLocked, nil)
	refusesToOpen(t, restored, ErrSignInKeysLocked, signInFieldKey(2))
	if again := openKeys(t, restored, signInFieldKey(1)); !reflect.DeepEqual(again, keys) {
		t.Fatal("the restored server has other keys")
	}
}

func TestServersThatStartAtOnceShareOneKeySet(t *testing.T) {
	const starts = 6
	_, dbPath := openFileBackedTestStore(t)
	results := make([]SignInKeys, starts)
	failures := make([]error, starts)
	var ready, done sync.WaitGroup
	begin := make(chan struct{})
	for i := range starts {
		// A connection of its own, as another process has.
		store, err := db.Open(dbPath)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })
		ready.Add(1)
		done.Go(func() {
			ready.Done()
			<-begin
			results[i], failures[i] = OpenSignInKeys(context.Background(), store, signInFieldKey(1), nil)
		})
	}
	ready.Wait()
	close(begin)
	done.Wait()
	for i := range starts {
		if failures[i] != nil || !reflect.DeepEqual(results[i], results[0]) {
			t.Fatalf("start %d: %v, or other keys than start 0", i, failures[i])
		}
	}
	if store, err := db.Open(dbPath); err != nil {
		t.Fatal(err)
	} else {
		t.Cleanup(func() { _ = store.Close() })
		if rows := storedKeyRows(t, store); len(rows) != 1 {
			t.Fatalf("%d key sets are stored, want 1", len(rows))
		}
	}
}

func TestReplacingKeysDropsOnlyTheLostOnes(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	lost := openKeys(t, store, signInFieldKey(1)).Sets[0]
	before := storedKeyRows(t, store)

	for _, step := range []struct {
		name                  string
		fieldKey              []byte
		confirmed, deleteLost bool
		want                  error
	}{
		{"unconfirmed", signInFieldKey(2), false, true, nil},
		{"a wrong key, the loss not accepted", signInFieldKey(2), true, false, ErrSignInKeysLocked},
		{"a forgotten key", nil, true, true, ErrSignInKeysLocked},
	} {
		found, err := ReplaceSignInKeys(ctx, store, step.fieldKey, nil, step.confirmed, step.deleteLost)
		if !errors.Is(err, step.want) || found != (SignInKeysReplacement{Lost: 1}) {
			t.Fatalf("%s: %+v, %v, want %v", step.name, found, err, step.want)
		}
		if !reflect.DeepEqual(storedKeyRows(t, store), before) {
			t.Fatalf("%s: the keys changed", step.name)
		}
	}

	// A report encrypts nothing anew, also when a previous key opens the set.
	found, err := ReplaceSignInKeys(ctx, store, signInFieldKey(2), [][]byte{signInFieldKey(1)}, false, true)
	if err != nil || found != (SignInKeysReplacement{Opened: 1}) || !reflect.DeepEqual(storedKeyRows(t, store), before) {
		t.Fatalf("unconfirmed, under a previous key: %+v, %v, or the keys changed", found, err)
	}

	found, err = ReplaceSignInKeys(ctx, store, signInFieldKey(2), nil, true, true)
	if err != nil || found != (SignInKeysReplacement{Lost: 1}) {
		t.Fatalf("confirmed: %+v, %v", found, err)
	}
	second := openKeys(t, store, signInFieldKey(2))
	if len(second.Sets) != 1 || second.Sets[0].ID == lost.ID {
		t.Fatalf("got %d sets, or the lost set's id", len(second.Sets))
	}

	// A set that opens stays, first in order: records made under it still work.
	found, err = ReplaceSignInKeys(ctx, store, signInFieldKey(3), [][]byte{signInFieldKey(2)}, true, false)
	if err != nil || found != (SignInKeysReplacement{Opened: 1}) {
		t.Fatalf("with an open set: %+v, %v", found, err)
	}
	both := openKeys(t, store, signInFieldKey(3))
	if len(both.Sets) != 2 || !reflect.DeepEqual(both.Sets[0], second.Sets[0]) {
		t.Fatalf("got %d sets, or the older one is not first", len(both.Sets))
	}

	// Lost and open sets together: the open ones stay as they are and in order,
	// the lost ones around them go. The new set comes after every set there was,
	// the lost ones too, so that no place is given twice.
	rows := storedKeyRows(t, store)
	if len(rows) != 2 || rows[0].Seq != 2 || rows[1].Seq != 3 {
		t.Fatalf("the kept set and the new one are not at the places 2 and 3: %d sets", len(rows))
	}
	writeKeyRows(t, store, before[0], rows[0], rows[1], newKeyRow(t, 4, signInFieldKey(9)))
	if _, err = ReplaceSignInKeys(ctx, store, signInFieldKey(3), nil, true, false); !errors.Is(err, ErrSignInKeysLocked) {
		t.Fatalf("a lost set among open ones, the loss not accepted: %v", err)
	}
	found, err = ReplaceSignInKeys(ctx, store, signInFieldKey(3), nil, true, true)
	if err != nil || found != (SignInKeysReplacement{Opened: 2, Lost: 2}) {
		t.Fatalf("lost sets among open ones: %+v, %v", found, err)
	}
	if left := storedKeyRows(t, store); len(left) != 3 || !reflect.DeepEqual(left[:2], rows) || left[2].Seq != 5 {
		t.Fatalf("got %d sets, or the open ones changed, or the new one is not the fifth", len(left))
	}
	if keys := openKeys(t, store, signInFieldKey(3)); !reflect.DeepEqual(keys.Sets[:2], both.Sets) || keys.Sets[2].ID == lost.ID {
		t.Fatal("the open sets are not the same keys in the same order, or the lost one came back")
	}
}

// After the last place there is none, and a new set at any other would not be
// the newest: the command must not report it as made.
func TestNoKeySetIsAddedAfterTheLastPlace(t *testing.T) {
	store := openTestStore(t)
	openKeys(t, store, signInFieldKey(1))
	writeKeyRows(t, store, storedKeyRows(t, store)[0], newKeyRow(t, math.MaxInt64, signInFieldKey(1)))
	before := storedKeyRows(t, store)
	if _, err := ReplaceSignInKeys(context.Background(), store, signInFieldKey(1), nil, true, true); !errors.Is(err, ErrSignInKeysDamaged) {
		t.Fatalf("got %v, want %v", err, ErrSignInKeysDamaged)
	}
	if !reflect.DeepEqual(storedKeyRows(t, store), before) {
		t.Fatal("a refused command changed the keys")
	}
}

// A set that does not open, at a place the server never gives, is deleted with
// the other lost ones. If it counted, the command would refuse, or put the new
// set where no later one has a place.
func TestALostSetAtAnImpossiblePlaceDoesNotBlockNewKeys(t *testing.T) {
	for name, place := range map[string]int64{"the last": math.MaxInt64, "the one before it": math.MaxInt64 - 1} {
		t.Run(name, func(t *testing.T) {
			store := openTestStore(t)
			openKeys(t, store, signInFieldKey(1))
			own := storedKeyRows(t, store)[0]
			writeKeyRows(t, store, own, newKeyRow(t, place, signInFieldKey(9)))
			refusesToOpen(t, store, ErrSignInKeysLocked, signInFieldKey(1))

			found, err := ReplaceSignInKeys(context.Background(), store, signInFieldKey(1), nil, true, true)
			if err != nil || found != (SignInKeysReplacement{Opened: 1, Lost: 1}) {
				t.Fatalf("got %+v, %v", found, err)
			}
			if rows := storedKeyRows(t, store); len(rows) != 2 || rows[0] != own || rows[1].Seq != 2 {
				t.Fatalf("got %d sets, or the open one changed, or the new one is not the second", len(rows))
			}
			openKeys(t, store, signInFieldKey(1))
		})
	}
}

// The start goes by the numbers of the places, not by the order in which a
// changed table returns its rows.
func TestSetsOutOfTheOrderOfTheirPlacesStopTheStart(t *testing.T) {
	for name, tc := range map[string]struct {
		fieldKey []byte
		place    string
	}{
		"the older one last":      {signInFieldKey(1), `iif(seq = 1, '1', seq)`},
		"two at one place, plain": {nil, `1`},
	} {
		t.Run(name, func(t *testing.T) {
			store, dbPath := openFileBackedTestStore(t)
			openKeys(t, store, tc.fieldKey)
			if _, err := ReplaceSignInKeys(context.Background(), store, tc.fieldKey, nil, true, false); err != nil {
				t.Fatal(err)
			}
			own := openKeys(t, store, tc.fieldKey)
			execRawSQL(t, dbPath, `CREATE TABLE changed AS SELECT `+tc.place+` AS seq, key_id, sealed, keys FROM opaque_server_keys`)
			execRawSQL(t, dbPath, `DROP TABLE opaque_server_keys`)
			execRawSQL(t, dbPath, `ALTER TABLE changed RENAME TO opaque_server_keys`)
			refusesToOpen(t, store, ErrSignInKeysDamaged, tc.fieldKey)
			if tc.fieldKey == nil {
				return
			}

			if _, err := ReplaceSignInKeys(context.Background(), store, tc.fieldKey, nil, true, false); err != nil {
				t.Fatalf("new keys on purpose: %v", err)
			}
			if again := openKeys(t, store, tc.fieldKey); len(again.Sets) != 3 || !reflect.DeepEqual(again.Sets[:2], own.Sets) {
				t.Fatalf("got %d sets, or the kept ones are not in their order", len(again.Sets))
			}
		})
	}
}

// Whoever can write to the database once must not get a key set of their own
// encrypted and used for new records.
func TestAReadableKeySetBesideAnEncryptedOneIsRefused(t *testing.T) {
	store := openTestStore(t)
	openKeys(t, store, nil)
	slipped := storedKeyRows(t, store)[0]
	slipped.Seq = 2
	writeKeyRows(t, store)
	own := openKeys(t, store, signInFieldKey(1))
	if own.WereReadable {
		t.Fatal("a first start says that the keys were readable")
	}
	writeKeyRows(t, store, storedKeyRows(t, store)[0], slipped)

	refusesToOpen(t, store, ErrSignInKeysDamaged, signInFieldKey(1))
	refusesToOpen(t, store, ErrSignInKeysDamaged, nil)
	found, err := ReplaceSignInKeys(context.Background(), store, signInFieldKey(1), nil, true, true)
	if err != nil || found != (SignInKeysReplacement{Opened: 1, Lost: 1}) {
		t.Fatalf("replacement: %+v, %v", found, err)
	}
	after := openKeys(t, store, signInFieldKey(1))
	if len(after.Sets) != 2 || !reflect.DeepEqual(after.Sets[0], own.Sets[0]) || after.Sets[1].ID == slipped.KeyID {
		t.Fatalf("got %d sets, or the slipped one among them", len(after.Sets))
	}
}

// The error that stops the start goes into the log with the stored id of the key
// set, and stays one line whatever the id holds.
func TestTheErrorOfAKeySetIsOneLine(t *testing.T) {
	store := openTestStore(t)
	openKeys(t, store, nil)
	readable := storedKeyRows(t, store)[0]
	writeKeyRows(t, store)
	openKeys(t, store, signInFieldKey(1))
	sealed := storedKeyRows(t, store)[0]
	sealed.KeyID, readable.KeyID, readable.Seq = "one\nline", "another\nline", 2

	for quoted, rows := range map[string][]models.OpaqueServerKeys{
		`"one\nline"`:     {sealed},
		`"another\nline"`: {sealed, readable},
	} {
		writeKeyRows(t, store, rows...)
		_, err := OpenSignInKeys(context.Background(), store, signInFieldKey(1), nil)
		if err == nil || strings.Contains(err.Error(), "\n") || !strings.Contains(err.Error(), quoted) {
			t.Errorf("want %s in one line, got %v", quoted, err)
		}
	}
}
