package services

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

var (
	// ErrInvalidExpectedEntry: a mint names no possible registry entry, or
	// names one without saying that its caller issues state permissions.
	ErrInvalidExpectedEntry = errors.New("invalid_expected_entry")
	// ErrInvalidStatePermission: a permission request for no known operation or
	// recovery key.
	ErrInvalidStatePermission = errors.New("invalid_state_permission")
	// ErrStatePermissionRequired refuses a managed account's phrase change or
	// start-over. Missing, expired, used, and issued for something else are one
	// answer.
	ErrStatePermissionRequired = errors.New("state_permission_required")
	// ErrNamedEntryMissing refuses a managed account's write while its chain
	// lacks the entry ovumcy-managed remembers and would still lack it after.
	ErrNamedEntryMissing = errors.New("named_entry_missing")
)

// StatePermissionTTL is how long a state permission may be used, and the oldest
// authorized_at one may be requested with.
const StatePermissionTTL = 10 * time.Minute

// ManagedMintInput is POST /managed/session's body. AuthorizedAt is required.
type ManagedMintInput struct {
	AccountID    string
	AuthorizedAt *time.Time
	// ExpectedFingerprint is ovumcy-managed's record of the account's protocol 1
	// phrase fingerprint; a first package stored through the session must carry
	// it.
	ExpectedFingerprint *string
	// StatePermissions says that the caller issues state permissions, which
	// opens the account's protocol 2 writes. Without it they close again unless
	// the account has a registry.
	StatePermissions bool
	// ExpectedEntry is the newest registry entry the caller remembers.
	ExpectedEntry *models.RegistryHead
}

// normalized returns the input with its account id and fingerprint in stored
// form, or the refusal of the first field that is not acceptable at now.
func (input ManagedMintInput) normalized(now time.Time) (ManagedMintInput, error) {
	accountID, err := NormalizeManagedAccountID(input.AccountID)
	if err != nil {
		return ManagedMintInput{}, err
	}
	input.AccountID = accountID
	if input.ExpectedFingerprint != nil {
		fingerprint := strings.TrimSpace(strings.ToLower(*input.ExpectedFingerprint))
		if len(fingerprint) != 16 || !lowercaseHexPattern.MatchString(fingerprint) {
			return ManagedMintInput{}, ErrInvalidRecoveryPackage
		}
		input.ExpectedFingerprint = &fingerprint
	}
	if entry := input.ExpectedEntry; entry != nil &&
		(!input.StatePermissions || entry.Seq < 0 || entry.Seq >= registry.MaxChainEntries || !checksumPattern.MatchString(entry.EntryHashHex)) {
		return ManagedMintInput{}, ErrInvalidExpectedEntry
	}
	if !validManagedInstant(input.AuthorizedAt, now) || input.AuthorizedAt.Before(now.Add(-ManagedAuthorizationMaxAge)) {
		return ManagedMintInput{}, ErrInvalidManagedInstant
	}
	return input, nil
}

// ManagedSession is a minted session with what the account holds, so
// ovumcy-managed can bring its record up to date.
type ManagedSession struct {
	AuthResult
	State models.ManagedState
}

// StatePermissionInput asks for one permission. RecoveryKeyID names the
// recovery key the account is to end up with.
type StatePermissionInput struct {
	Operation     string
	RecoveryKeyID string
	AuthorizedAt  *time.Time
}

// GrantStatePermission lets a managed account make one phrase change or
// start-over that ends in the named recovery key, after ovumcy-managed's own
// re-authentication of the owner, and returns the token with its expiry. A new
// permission replaces the account's earlier one; only its hash is stored. An
// unknown account and a self-hosted one both answer ErrManagedAccountNotFound.
func (s *ManagedBridgeService) GrantStatePermission(
	ctx context.Context,
	accountID string,
	input StatePermissionInput,
) (string, time.Time, error) {
	accountID, err := NormalizeManagedAccountID(accountID)
	if err != nil {
		return "", time.Time{}, err
	}
	if input.Operation != db.PermitPhraseChange && input.Operation != db.PermitStartOver ||
		len(input.RecoveryKeyID) != 32 || !lowercaseHexPattern.MatchString(input.RecoveryKeyID) {
		return "", time.Time{}, ErrInvalidStatePermission
	}
	now := s.now().UTC()
	if !validManagedInstant(input.AuthorizedAt, now) || input.AuthorizedAt.Before(now.Add(-StatePermissionTTL)) {
		return "", time.Time{}, ErrInvalidManagedInstant
	}

	token, tokenHash, err := security.NewOpaqueToken()
	if err != nil {
		return "", time.Time{}, err // codecov:ignore -- crypto-primitive error that cannot occur in practice (see internal/security/token.go).
	}
	expiresAt := now.Add(StatePermissionTTL)
	err = s.store.GrantStatePermission(ctx, models.StatePermission{
		AccountID:     accountID,
		TokenHash:     tokenHash,
		Operation:     input.Operation,
		RecoveryKeyID: input.RecoveryKeyID,
		ExpiresAt:     expiresAt,
	}, *input.AuthorizedAt)
	switch {
	case errors.Is(err, db.ErrNotFound):
		return "", time.Time{}, ErrManagedAccountNotFound
	case errors.Is(err, db.ErrAccountLapsed):
		return "", time.Time{}, ErrManagedAccountLapsed
	case errors.Is(err, db.ErrManagedAuthorizationRevoked):
		return "", time.Time{}, ErrManagedAuthorizationRevoked
	case err != nil:
		return "", time.Time{}, err
	}
	return token, expiresAt, nil
}
