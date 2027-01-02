package services

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/db"
	"github.com/ovumcy/ovumcy-sync-community/internal/logging"
	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

var (
	// ErrProofMalformed: a message of the OPAQUE sign-in has the wrong form or
	// length.
	ErrProofMalformed = opaque.ErrMessage
	// ErrProofExpired: the ticket is too old, of another process, of an account
	// or credential that is no longer the present one, or could not be marked as
	// used. The app starts again by itself once.
	ErrProofExpired = opaque.ErrTicket
	// ErrProofUsed: the ticket was used before. The first request with it may
	// still be running, so the app does not start again by itself.
	ErrProofUsed = db.ErrTicketUsed
	// ErrProofRefused: KE3 or the confirmation is wrong. A route answers it as
	// its own wrong password.
	ErrProofRefused = opaque.ErrProof
	// ErrStartDeviceRefused: a start past the name's budget named no device of
	// the account, or the account's device budget is spent. Nothing was
	// evaluated under the name's key.
	ErrStartDeviceRefused = errors.New("start_device_refused")
)

// NewSignInServer makes the server's half of the OPAQUE sign-in from the stored
// key sets.
func NewSignInServer(keys SignInKeys) (*opaque.Server, error) {
	sets := make([]opaque.KeySet, 0, len(keys.Sets))
	for _, set := range keys.Sets {
		sets = append(sets, opaque.KeySet(set))
	}
	return opaque.NewServer(opaque.KindSync, sets)
}

// AttachOpaque wires the server's half of the OPAQUE sign-in. It has to run
// before the first request.
func (s *AuthService) AttachOpaque(server *opaque.Server) {
	s.opaque = server
}

// StartRegistration answers a request for the record of a new account. Whether
// the name is taken shows at the registration itself, as with a password. The
// caller has charged the name's sign-in budget.
func (s *AuthService) StartRegistration(login string, registrationRequest string) (opaque.RecordStart, error) {
	name := security.NormalizeLogin(login)
	if !security.ValidateLogin(name) {
		return opaque.RecordStart{}, ErrInvalidRegistrationInput
	}
	return s.opaque.StartRecord(opaque.Register, name, "", registrationRequest)
}

// RegisterWithRecord is Register with a registration record in the place of the
// password. The server never sees the password, so its rules are the app's to
// check.
func (s *AuthService) RegisterWithRecord(ctx context.Context, login string, ticket string, record string) (AuthResult, error) {
	name := security.NormalizeLogin(login)
	if !security.ValidateLogin(name) {
		return AuthResult{}, ErrInvalidRegistrationInput
	}
	return s.createAccount(ctx, name, func() (string, error) {
		return s.opaque.FinishRecord(opaque.Register, name, "", ticket, record)
	})
}

// StartResetRecord answers a request for the new record of a reset. account is
// that of resetToken (ResetTokenAccount), and only a reset with the same token
// takes the record. The answer tests a guess at the present password too, so the
// caller has charged the sign-in budget of the account's name.
func (s *AuthService) StartResetRecord(account models.Account, resetToken string, registrationRequest string) (opaque.RecordStart, error) {
	return s.opaque.StartRecord(opaque.Reset, account.Login, resetToken, registrationRequest)
}

// signInAccount is the account that can sign in under login, or the zero value,
// which stands for a name without one. An account that only the managed bridge
// signs in is answered like such a name.
func (s *AuthService) signInAccount(ctx context.Context, login string) (models.Account, error) {
	account, err := s.store.FindAccountByLogin(ctx, security.NormalizeLogin(login))
	if errors.Is(err, db.ErrNotFound) || (err == nil && bridgeOnly(account)) {
		return models.Account{}, nil
	}
	return account, err
}

func bridgeOnly(account models.Account) bool {
	return account.Mode == "managed" || security.IsReservedManagedLogin(account.Login)
}

// StartSignIn answers the first message of a sign-in. The app learns from the
// answer whether its password was right, so the caller has charged the name's
// budget before. Every name gets an answer of the same form: one without an
// account, with a bcrypt hash or with a lost key set is no exception.
//
// requiredDeviceID is set when the name's budget is spent. The start then goes
// on only for a device attached to the account and within the account's device
// budget; otherwise ErrStartDeviceRefused, before anything is evaluated: an
// answer to an invented device id would be one more guess at the password. The
// refund is never nil and gives the device budget back.
//
// A held reset that is due takes effect at the sign-in (LoginWithProof). The
// start answers for its password already, and applies nothing: whoever asks has
// proved nothing yet.
//
// serverName is the name the app connected to; whether it is one of this
// server's is the caller's check.
func (s *AuthService) StartSignIn(ctx context.Context, serverName opaque.ServerName, login string, ke1 string, requiredDeviceID string) (opaque.ProofStart, func(), error) {
	refund := func() {}
	account, err := s.signInAccount(ctx, login)
	if err != nil {
		return opaque.ProofStart{}, refund, err
	}
	if requiredDeviceID != "" {
		if _, err := s.store.FindDevice(ctx, account.ID, requiredDeviceID); err != nil {
			if errors.Is(err, db.ErrNotFound) {
				err = ErrStartDeviceRefused
			}
			return opaque.ProofStart{}, refund, err
		}
		if s.deviceLoginGate != nil {
			giveBack, ok := s.deviceLoginGate(account.ID)
			if !ok {
				return opaque.ProofStart{}, refund, ErrStartDeviceRefused
			}
			if giveBack != nil {
				refund = giveBack
			}
		}
	}
	// A name without an account costs the same query.
	due, err := s.store.DueHeldCredential(ctx, account, s.now().UTC())
	if err != nil {
		return opaque.ProofStart{}, refund, err
	}
	if due != "" {
		account.PasswordHash = due
	}
	start, err := s.opaque.StartProof(opaque.SignIn, serverName, security.NormalizeLogin(login), opaqueAccount(account), ke1, "")
	return start, refund, err
}

func opaqueAccount(account models.Account) opaque.Account {
	return opaque.Account{ID: account.ID, Name: account.Login, Stored: account.PasswordHash}
}

// OpenProof checks the text of the proof header and marks its ticket as used,
// for good and before anything else happens: whatever comes of the request, the
// proof is spent, and of two requests with one ticket exactly one gets it. It
// needs no body. Only a right KE3 causes a write.
func (s *AuthService) OpenProof(ctx context.Context, purpose opaque.Purpose, text string) (*opaque.OpenedProof, error) {
	return s.opaque.OpenProof(purpose, text, func(ticketID []byte, expires time.Time) error {
		err := s.store.UseOpaqueTicket(ctx, ticketID, expires)
		if err != nil && !errors.Is(err, db.ErrTicketUsed) {
			logging.Failuref(ctx, "a password proof was refused because its ticket could not be marked as used: %T", innermostError(err))
			return ErrProofExpired
		}
		return err
	})
}

// CanProvePassword reports whether a signed-in account can prove its password
// here: ErrManagedStepUp for one without a password, ErrPasswordResetRequired
// for one without a record that this server can use. It is the account's own
// session that asks, so unlike at a sign-in the answer is no secret.
//
// The cancel of a held reset is not gated by the account's budget, so without a
// reset to cancel it would be a second budget of guesses:
// ErrNoPendingPasswordReset, as from the cancel itself.
func (s *AuthService) CanProvePassword(ctx context.Context, purpose opaque.Purpose, account models.Account) error {
	switch {
	case bridgeOnly(account):
		return ErrManagedStepUp
	case !s.opaque.Usable(opaqueAccount(account)):
		return ErrPasswordResetRequired
	case purpose == opaque.CancelReset:
		_, found, err := s.GetPendingPasswordReset(ctx, account.ID)
		if err == nil && !found {
			err = ErrNoPendingPasswordReset
		}
		return err
	}
	return nil
}

// StartStepUp answers the first message of a proof for an action of the
// signed-in account. As at a sign-in the app learns from the answer whether its
// password was right, so the caller has charged the account's budget before,
// twice for a password change: its answer evaluates the new password too, for
// which registrationRequest comes with it and with no other purpose.
func (s *AuthService) StartStepUp(purpose opaque.Purpose, serverName opaque.ServerName, account models.Account, ke1, registrationRequest string) (opaque.ProofStart, error) {
	if purpose == opaque.SignIn {
		return opaque.ProofStart{}, opaque.ErrPurpose
	}
	return s.opaque.StartProof(purpose, serverName, account.Login, opaqueAccount(account), ke1, registrationRequest)
}

// ProvesPassword checks a proof against account as it was read, so that the
// caller can give back what the start had charged. The action checks the proof
// again itself, against the row it reads.
func (s *AuthService) ProvesPassword(purpose opaque.Purpose, confirmed *opaque.ConfirmedProof, account models.Account) error {
	_, err := proveFor(purpose, confirmed, account)
	return err
}

// proveFor checks that a proof made for the bytes that came is one of the
// present password of account, for purpose and nothing else. The write it
// allows still depends on the same credential.
func proveFor(purpose opaque.Purpose, confirmed *opaque.ConfirmedProof, account models.Account) (*opaque.Proof, error) {
	proof, err := confirmed.For(opaqueAccount(account))
	if err != nil {
		return nil, err
	}
	if _, err := proof.Allows(purpose); err != nil {
		return nil, err
	}
	return proof, nil
}

// LoginWithProof is Login for an account that signs in with OPAQUE. A held
// reset that has become due is applied first, so a proof begun before it is of
// a credential that is gone. A second factor is asked for as after a password.
func (s *AuthService) LoginWithProof(ctx context.Context, login string, confirmed *opaque.ConfirmedProof) (AuthResult, error) {
	account, err := s.signInAccount(ctx, login)
	if err != nil {
		return AuthResult{}, err
	}
	account, err = s.completeDuePendingReset(ctx, account)
	if err != nil {
		return AuthResult{}, err
	}
	if _, err := proveFor(opaque.SignIn, confirmed, account); err != nil {
		return AuthResult{}, err
	}
	if s.sessionIssueBudgetFull(account.ID) {
		return AuthResult{}, ErrInvalidCredentials
	}
	result, err := s.signInVerified(ctx, account, account.PasswordHash)
	if errors.Is(err, errLoginStateMoved) {
		return AuthResult{}, ErrProofExpired
	}
	return result, err
}

// ProofTicket is the ticket's part of the proof header's text.
func ProofTicket(text string) string {
	ticket, _, _ := strings.Cut(text, ".")
	return ticket
}
