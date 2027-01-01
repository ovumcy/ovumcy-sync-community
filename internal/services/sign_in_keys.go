package services

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

var (
	// ErrSignInKeysLocked: a stored key set is encrypted and none of the given
	// field keys opens it.
	ErrSignInKeysLocked = errors.New("sign_in_keys_locked")
	// ErrSignInKeysDamaged: a stored key set was read but is not one.
	ErrSignInKeysDamaged = errors.New("sign_in_keys_damaged")
	// ErrSignInKeysMissing: no key set is stored, but registration records are,
	// so this is no first start and the keys were lost.
	ErrSignInKeysMissing = errors.New("sign_in_keys_missing")
)

// Sizes of the suite P256-SHA256 (RFC 9807): a registration record is the
// client's public key, the masking key and an envelope of a nonce and a tag.
const (
	signInSecretBytes    = 32
	signInPublicKeyBytes = 33
	signInEnvelopeBytes  = 64
	signInRecordBytes    = signInPublicKeyBytes + signInSecretBytes + signInEnvelopeBytes
	signInKeySetBytes    = 2*signInSecretBytes + signInRecordBytes
)

// SignInKeySet is one set of the server's OPAQUE keys. Whoever holds it and the
// stored records can guess passwords offline, so it is never logged.
type SignInKeySet struct {
	ID         string
	OPRFSeed   []byte
	PrivateKey []byte
	// UnknownNameRecord answers for a name without an account (RFC 9807,
	// 6.3.2.2). It is kept beside the keys: with it one could tell such a name
	// from a real one.
	UnknownNameRecord []byte
}

// SignInKeys are all key sets of the server, oldest first. The newest one makes
// new records and answers for unknown names.
type SignInKeys struct {
	Sets []SignInKeySet
	// Encrypted is false when FIELD_ENCRYPTION_KEY is not set and the database
	// alone gives the keys away.
	Encrypted bool
	// WereReadable: this start found the keys unencrypted and encrypted them.
	WereReadable bool
}

func isSealed(row models.OpaqueServerKeys) bool   { return row.Sealed }
func isReadable(row models.OpaqueServerKeys) bool { return !row.Sealed }

// OpenSignInKeys reads the server's sign-in keys at startup, and makes the first
// set in a database that has none. Sets stored unencrypted or under a previous
// field key are encrypted under the current one in the same transaction. A set
// that cannot be opened is an error and nothing is written: new keys in its
// place would shut out every account with a password. So are registration
// records without any key set, sets read in another order than that of their
// places, and a readable set beside an encrypted one: the server never stores
// the two together, and whoever slipped it in would know the keys of every new
// record.
func OpenSignInKeys(ctx context.Context, store *db.Store, fieldKey []byte, previousFieldKeys [][]byte) (SignInKeys, error) {
	// Read before the keys: a record is written only while its key set is
	// stored, so of two servers that start at once none takes the records of the
	// other for a loss.
	records, err := store.HasOpaqueRecords(ctx)
	if err != nil {
		return SignInKeys{}, err
	}
	keys := SignInKeys{Encrypted: len(fieldKey) > 0}
	err = store.RewriteOpaqueServerKeys(ctx, func(stored []models.OpaqueServerKeys) ([]models.OpaqueServerKeys, error) {
		if i := slices.IndexFunc(stored, isReadable); i >= 0 {
			if slices.ContainsFunc(stored, isSealed) {
				return nil, fmt.Errorf("sign-in key set %s is readable beside an encrypted one: %w", stored[i].KeyID, ErrSignInKeysDamaged)
			}
			keys.WereReadable = keys.Encrypted
		}
		if len(stored) == 0 {
			if records {
				return nil, ErrSignInKeysMissing
			}
			set, row, err := newSignInKeySet(1, fieldKey)
			if err != nil {
				return nil, err // codecov:ignore -- only a failing crypto primitive gets here (see newSignInKeySet).
			}
			keys.Sets = append(keys.Sets, set)
			return []models.OpaqueServerKeys{row}, nil
		}
		for i, row := range stored {
			// The last set makes new records, so its place is checked here and
			// not left to the order in which the rows come.
			if i > 0 && row.Seq <= stored[i-1].Seq {
				return nil, fmt.Errorf("the sign-in key sets are not in the order of their places: %w", ErrSignInKeysDamaged)
			}
			set, current, err := openSignInKeySet(row, fieldKey, previousFieldKeys)
			if err != nil {
				return nil, fmt.Errorf("sign-in key set %s: %w", row.KeyID, err)
			}
			stored[i] = current
			keys.Sets = append(keys.Sets, set)
		}
		return stored, nil
	})
	if err != nil {
		return SignInKeys{}, err
	}
	return keys, nil
}

// lastCountedPlace is beyond every place the server gives, one per replacement.
// A lost set after it was put there by somebody else, and counting it would
// leave no place for the new set or for the one after that.
const lastCountedPlace = 1 << 32

// SignInKeysReplacement counts the key sets ReplaceSignInKeys found.
type SignInKeysReplacement struct {
	Opened, Lost int
}

// ReplaceSignInKeys adds a new key set for an operator who asked for it. Sets
// that still open stay, so the records that name them go on working. Sets that
// do not open, a readable one beside an encrypted one included, are deleted with
// deleteLost only: the accounts with a record under them have to reset their
// password with the recovery code. Otherwise they are ErrSignInKeysLocked, and
// so is an encrypted set without a field key in any case: that is a forgotten
// variable, and the new set would be stored readable. Kept sets stay at their
// places, and the new one comes after every set the server made, so that no
// place is given twice. After a kept set at the last possible place there is
// none, which is ErrSignInKeysDamaged. Without confirmed it only counts.
func ReplaceSignInKeys(ctx context.Context, store *db.Store, fieldKey []byte, previousFieldKeys [][]byte, confirmed, deleteLost bool) (SignInKeysReplacement, error) {
	var found SignInKeysReplacement
	err := store.RewriteOpaqueServerKeys(ctx, func(stored []models.OpaqueServerKeys) ([]models.OpaqueServerKeys, error) {
		var kept []models.OpaqueServerKeys
		encrypted := slices.ContainsFunc(stored, isSealed)
		newest := int64(0)
		for _, row := range stored {
			_, current, err := openSignInKeySet(row, fieldKey, previousFieldKeys)
			opens := err == nil && row.Sealed == encrypted
			if opens {
				kept = append(kept, current)
			}
			if opens || row.Seq <= lastCountedPlace {
				newest = max(newest, row.Seq)
			}
		}
		found = SignInKeysReplacement{Opened: len(kept), Lost: len(stored) - len(kept)}
		if !confirmed {
			return stored, nil
		}
		if (found.Lost > 0 && !deleteLost) || (encrypted && len(fieldKey) == 0) {
			return nil, ErrSignInKeysLocked
		}
		if newest == math.MaxInt64 {
			return nil, fmt.Errorf("a key set is stored at the last possible place, which the server never does: %w", ErrSignInKeysDamaged)
		}
		_, row, err := newSignInKeySet(newest+1, fieldKey)
		if err != nil {
			return nil, err // codecov:ignore -- only a failing crypto primitive gets here (see newSignInKeySet).
		}
		return append(kept, row), nil
	})
	return found, err
}

// signInKeySetAAD binds a set to its place in the order too: whoever can write
// to the database and holds a leaked older set cannot make it the newest one,
// under which new records are made, by giving its row another seq. A set that is
// stored readable has no such bond.
func signInKeySetAAD(seq int64, keyID string) []byte {
	return []byte("ovumcy/v2/opaque-server-key/" + strconv.FormatInt(seq, 10) + "/" + keyID)
}

// newSignInKeySet draws a key set and returns it with the row that stores it at
// seq.
func newSignInKeySet(seq int64, fieldKey []byte) (SignInKeySet, models.OpaqueServerKeys, error) {
	server, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return SignInKeySet{}, models.OpaqueServerKeys{}, fmt.Errorf("make sign-in keys: %w", err) // codecov:ignore -- crypto/rand.Reader does not fail (the program ends first).
	}
	// Only the public half is kept: nobody can sign in with this record.
	nobody, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return SignInKeySet{}, models.OpaqueServerKeys{}, fmt.Errorf("make sign-in keys: %w", err) // codecov:ignore -- as above.
	}
	random := make([]byte, 8+2*signInSecretBytes)
	if _, err := rand.Read(random); err != nil {
		return SignInKeySet{}, models.OpaqueServerKeys{}, fmt.Errorf("make sign-in keys: %w", err) // codecov:ignore -- as above.
	}
	// Capacities end with each value here and below, so that an append to one
	// never writes into the next.
	keyID, seed, maskingKey := random[:8], random[8:8+signInSecretBytes:8+signInSecretBytes], random[8+signInSecretBytes:]

	// The compressed form: the parity of y, then x. The uncompressed one is
	// 0x04, x, y.
	point := nobody.PublicKey().Bytes()
	record := make([]byte, 0, signInRecordBytes)
	record = append(record, 2|point[len(point)-1]&1)
	record = append(record, point[1:signInPublicKeyBytes]...)
	record = append(record, maskingKey...)
	record = append(record, make([]byte, signInEnvelopeBytes)...)

	set := SignInKeySet{ID: hex.EncodeToString(keyID), OPRFSeed: seed, PrivateKey: server.Bytes(), UnknownNameRecord: record}
	row, err := storeSignInKeySet(set, seq, fieldKey)
	return set, row, err
}

// storeSignInKeySet is the row that stores set at seq: encrypted under fieldKey,
// or readable when there is none.
func storeSignInKeySet(set SignInKeySet, seq int64, fieldKey []byte) (models.OpaqueServerKeys, error) {
	raw := make([]byte, 0, signInKeySetBytes)
	raw = append(raw, set.OPRFSeed...)
	raw = append(raw, set.PrivateKey...)
	raw = append(raw, set.UnknownNameRecord...)
	row := models.OpaqueServerKeys{Seq: seq, KeyID: set.ID, Keys: base64.StdEncoding.EncodeToString(raw)}
	if len(fieldKey) == 0 {
		return row, nil
	}
	sealed, err := security.EncryptField(row.Keys, fieldKey, signInKeySetAAD(seq, set.ID))
	if err != nil {
		return models.OpaqueServerKeys{}, fmt.Errorf("encrypt sign-in keys: %w", err) // codecov:ignore -- EncryptField cannot fail with a key and an AAD (see its own annotations).
	}
	row.Sealed, row.Keys = true, sealed
	return row, nil
}

// openSignInKeySet reads a stored row and returns the row as it should be
// stored now: unchanged, or encrypted under fieldKey when it was not.
func openSignInKeySet(row models.OpaqueServerKeys, fieldKey []byte, previousFieldKeys [][]byte) (SignInKeySet, models.OpaqueServerKeys, error) {
	readable, underCurrent := row.Keys, len(fieldKey) == 0
	if row.Sealed {
		var err error
		aad := signInKeySetAAD(row.Seq, row.KeyID)
		readable, err = security.DecryptField(row.Keys, fieldKey, aad)
		underCurrent = err == nil
		for i := 0; err != nil && i < len(previousFieldKeys); i++ {
			readable, err = security.DecryptField(row.Keys, previousFieldKeys[i], aad)
		}
		if err != nil {
			return SignInKeySet{}, models.OpaqueServerKeys{}, ErrSignInKeysLocked
		}
	}
	raw, err := base64.StdEncoding.DecodeString(readable)
	if err != nil || len(raw) != signInKeySetBytes {
		return SignInKeySet{}, models.OpaqueServerKeys{}, ErrSignInKeysDamaged
	}
	set := SignInKeySet{
		ID:                row.KeyID,
		OPRFSeed:          raw[:signInSecretBytes:signInSecretBytes],
		PrivateKey:        raw[signInSecretBytes : 2*signInSecretBytes : 2*signInSecretBytes],
		UnknownNameRecord: raw[2*signInSecretBytes:],
	}
	if _, err := ecdh.P256().NewPrivateKey(set.PrivateKey); err != nil {
		return SignInKeySet{}, models.OpaqueServerKeys{}, ErrSignInKeysDamaged
	}
	if !underCurrent {
		row, err = storeSignInKeySet(set, row.Seq, fieldKey)
	}
	return set, row, err
}
