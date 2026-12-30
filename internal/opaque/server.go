// Package opaque is the server's half of a sign-in in which the server never
// sees the password: OPAQUE-3DH (RFC 9807) with P256-SHA256, and the ticket and
// the confirmation that tie a proof of the password to one action. It follows
// section 2.6.1 of the protocol specification in ovumcy/ovumcy-app.
//
// The project wrote this code itself, on curve and hash libraries. Nobody
// outside the project has reviewed it.
//
// The package knows neither HTTP nor a database. A caller has three duties that
// it cannot check: it counts every StartProof and StartRecord in the limits of
// the name (StartProof for a password change twice), the mark it hands to
// OpenProof succeeds once for a ticket, and it stores a record only while the
// key set it names is still stored. An action takes its account from
// Proof.Allows: only For says whose password it was.
package opaque

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

// Kind is the kind of server. It is part of every label, so that an answer of
// one kind is worth nothing at the other.
type Kind string

const (
	KindSync    Kind = "sync"
	KindAccount Kind = "account"
)

// Purpose is what a ticket is for.
type Purpose string

// The purposes of a proof of the password.
const (
	SignIn          Purpose = "sign-in"
	ChangePassword  Purpose = "change-password"
	RecoveryCode    Purpose = "recovery-code"
	TOTPEnroll      Purpose = "totp-enroll"
	TOTPDisable     Purpose = "totp-disable"
	DeleteAccount   Purpose = "delete-account"
	RecoveryKey     Purpose = "recovery-key"
	RemoveDevice    Purpose = "remove-device"
	StateWrite      Purpose = "state-write"
	Rekey           Purpose = "rekey"
	CancelReset     Purpose = "cancel-reset"
	StatePermission Purpose = "state-permission"
)

// The purposes of a ticket for a new record, which proves nothing.
const (
	Register Purpose = "register"
	Reset    Purpose = "reset"
	Upgrade  Purpose = "upgrade"
)

var proofPurposes = map[Kind][]Purpose{
	KindSync: {
		SignIn, ChangePassword, RecoveryCode, TOTPEnroll, TOTPDisable, DeleteAccount, RecoveryKey,
		CancelReset, RemoveDevice, StateWrite, Rekey,
	},
	KindAccount: {
		SignIn, ChangePassword, RecoveryCode, TOTPEnroll, TOTPDisable, DeleteAccount, RecoveryKey,
		CancelReset, StatePermission,
	},
}

var recordPurposes = map[Kind][]Purpose{
	KindSync:    {Register, Reset},
	KindAccount: {Register, Reset, Upgrade},
}

var (
	// ErrTicket: the ticket does not open here, has expired, or belongs to
	// another purpose, account, credential, name or holder. The app starts again.
	ErrTicket = errors.New("opaque: ticket not valid")
	// ErrProof: KE3 or the confirmation is wrong.
	ErrProof = errors.New("opaque: proof refused")
	// ErrPurpose: this kind of server has no such purpose, or the proof is for
	// another one.
	ErrPurpose = errors.New("opaque: unknown purpose")
	// ErrAccount: the account given to StartProof has another name.
	ErrAccount = errors.New("opaque: account of another name")
	// ErrKeys: the key sets given to NewServer are not usable.
	ErrKeys = errors.New("opaque: unusable server keys")
)

// KeySet is one set of the server's long-term keys.
type KeySet struct {
	ID         string
	OPRFSeed   []byte
	PrivateKey []byte
	// UnknownNameRecord answers for a name without an account (RFC 9807, 6.3.2.2).
	UnknownNameRecord []byte
}

// Server answers the requests of the app. It is safe for concurrent use.
type Server struct {
	kind    Kind
	keys    map[string]serverKeys
	newest  string
	unknown string // The stored form of the record for unknown names.
	tickets ticketSealer
	random  func() signInRandom
	now     func() time.Time
}

// NewServer takes the key sets oldest first. The newest one makes new records
// and answers for unknown names. The server's tickets open in it alone, so none
// outlives the process.
func NewServer(kind Kind, sets []KeySet) (*Server, error) {
	if _, ok := proofPurposes[kind]; !ok || len(sets) == 0 {
		return nil, ErrKeys
	}
	s := &Server{
		kind: kind, keys: make(map[string]serverKeys, len(sets)),
		tickets: newTicketSealer(), random: newSignInRandom, now: time.Now,
	}
	for _, set := range sets {
		private, err := decodeScalar(set.PrivateKey)
		_, repeated := s.keys[set.ID]
		if err != nil || repeated || !validKeyID(set.ID) || len(set.OPRFSeed) != hashBytes || checkRecord(set.UnknownNameRecord) != nil {
			return nil, fmt.Errorf("key set %q: %w", set.ID, ErrKeys)
		}
		public, err := publicKey(private)
		if err != nil {
			return nil, fmt.Errorf("key set %q: %w", set.ID, ErrKeys)
		}
		s.keys[set.ID] = serverKeys{oprfSeed: slices.Clone(set.OPRFSeed), private: private, public: public}
		s.newest = set.ID
		s.unknown = storedRecord{keyID: set.ID, record: set.UnknownNameRecord}.String()
	}
	return s, nil
}

// Account is an account as the database has it now. The zero value stands for a
// name without an account.
type Account struct {
	ID     string
	Name   string // The name of the same row, after the server's normalisation.
	Stored string // The credential column, whatever it holds.
}

// ProofStart is the answer to the first request of a proof. The last two fields
// are set for a password change only.
type ProofStart struct {
	KE2                  string
	Profile              int
	Ticket               string
	RegistrationResponse string
	RegistrationMAC      string
}

// StartProof answers KE1. A name without an account, an account without a
// usable record and one whose key set is gone are answered alike, from the
// record for unknown names. For a password change, and only then, the request
// for the new record comes with it. An account of another name is refused: the
// answer would test a password under the key of name. The proof is good only for
// an app that connected to serverName.
func (s *Server) StartProof(purpose Purpose, serverName ServerName, name string, account Account, ke1, registrationRequest string) (ProofStart, error) {
	if !slices.Contains(proofPurposes[s.kind], purpose) {
		return ProofStart{}, ErrPurpose
	}
	if _, err := ParseServerName(string(serverName)); err != nil {
		return ProofStart{}, err
	}
	if account.ID != "" && account.Name != name {
		return ProofStart{}, ErrAccount
	}
	if (purpose == ChangePassword) != (registrationRequest != "") {
		return ProofStart{}, ErrMessage
	}
	message, err := decodeText(ke1, ke1Bytes)
	if err != nil {
		return ProofStart{}, err
	}
	record, known := s.usableRecord(account)
	names := transcriptNames{context: []byte(s.contextLabel(purpose, serverName))}
	ke2, state, err := s.keys[record.keyID].answerSignIn(names, credentialIdentifier(name), record.record, message, s.random())
	if err != nil {
		return ProofStart{}, err
	}
	ticket := proofTicket{
		id: randomBytes(ticketIDBytes), ke3: state.ke3, sessionKey: state.sessionKey,
		account: randomBytes(hashBytes), credential: randomBytes(hashBytes),
	}
	if known {
		ticket.account, ticket.credential = digest(account.ID), digest(account.Stored)
	}
	start := ProofStart{KE2: encodeText(ke2), Profile: profile1}
	if purpose == ChangePassword {
		request, err := decodeText(registrationRequest, requestBytes)
		if err != nil {
			return ProofStart{}, err
		}
		response, err := s.keys[s.newest].answerRegistration(credentialIdentifier(name), request)
		if err != nil {
			return ProofStart{}, err
		}
		ticket.newKeyID = s.newest
		start.RegistrationResponse = encodeText(response)
		start.RegistrationMAC = encodeText(registrationMAC(state.sessionKey, profile1, request, response))
	}
	start.Ticket = s.tickets.seal(ticket.encode(s.expiry()), s.ticketLabel(purpose))
	return start, nil
}

// Usable reports whether the account can prove its password here. It is for a
// request with a session, where an account that cannot gets a fixed code. At
// sign-in the answer is a secret: StartProof answers such an account like an
// unknown name.
func (s *Server) Usable(account Account) bool {
	_, known := s.usableRecord(account)
	return known
}

// usableRecord is the record that answers for account, and whether it is the
// account's own. The key set is looked up before the record is decoded, so that
// an account whose set is gone takes no more work than an unknown name.
func (s *Server) usableRecord(account Account) (storedRecord, bool) {
	if _, ok := s.keys[namedKeySet(account.Stored)]; ok && account.ID != "" {
		if record, err := parseStoredRecord(account.Stored); err == nil {
			return record, true
		}
	}
	record, err := parseStoredRecord(s.unknown)
	if err != nil {
		panic("opaque: record for unknown names: " + err.Error()) // codecov:ignore -- NewServer checked it.
	}
	return record, false
}

// OpenedProof is a ticket that opened, with the right KE3 beside it, and is
// marked as used: whoever sent it knows the password of some name. That alone
// allows no action yet.
type OpenedProof struct {
	purpose      Purpose
	ticket       proofTicket
	confirmation []byte
}

// OpenProof checks the text <ticket>.<KE3>.<confirm>. It needs no body, so a
// caller runs it before it reads one. When KE3 is right, and only then, it calls
// mark, which stores for good that the ticket is used and fails when it was
// before. Without that there is no proof: an error of mark comes back as it is.
func (s *Server) OpenProof(purpose Purpose, text string, mark func(ticketID []byte, expires time.Time) error) (*OpenedProof, error) {
	if !slices.Contains(proofPurposes[s.kind], purpose) {
		return nil, ErrPurpose
	}
	sealed, ke3, confirmation, err := splitProof(text)
	if err != nil {
		return nil, err
	}
	plain, err := s.tickets.open(sealed, s.ticketLabel(purpose), proofTicketBytes)
	if err != nil {
		return nil, err
	}
	ticket, expires := decodeProofTicket(plain)
	if !s.now().Before(expires) {
		return nil, ErrTicket
	}
	if !equal(ticket.ke3, ke3) {
		return nil, ErrProof
	}
	if err := mark(ticket.id, expires); err != nil {
		return nil, err
	}
	return &OpenedProof{purpose: purpose, ticket: ticket, confirmation: confirmation}, nil
}

// ConfirmedProof is a proof whose target and body are the ones the app meant.
type ConfirmedProof struct{ opened *OpenedProof }

// Confirm checks that the app made the proof for this target and for exactly
// these bytes. A caller runs it before it reads anything out of the body.
// target is the identifier in the path where the path names one, otherwise empty.
func (p *OpenedProof) Confirm(target string, body []byte) (*ConfirmedProof, error) {
	if !equal(confirmation(p.ticket.sessionKey, p.purpose, target, body), p.confirmation) {
		return nil, ErrProof
	}
	return &ConfirmedProof{opened: p}, nil
}

// Proof allows one action for one account.
type Proof struct {
	opened    *OpenedProof
	accountID string
}

// Allows returns the id of the account whose password was proved for purpose.
// An action asks for its own purpose and acts on that account and no other. A
// nil or an empty proof allows nothing.
func (p *Proof) Allows(purpose Purpose) (accountID string, err error) {
	if p == nil || p.opened == nil || p.opened.purpose != purpose {
		return "", ErrPurpose
	}
	return p.accountID, nil
}

// For checks that the proof is of this account and of the credential it has
// now. With a session the account is the session's. The caller makes the write
// conditional on the same credential, or reads it in the same transaction.
func (p *ConfirmedProof) For(account Account) (*Proof, error) {
	if !equal(p.opened.ticket.account, digest(account.ID)) {
		return nil, ErrTicket
	}
	if !equal(p.opened.ticket.credential, digest(account.Stored)) {
		return nil, ErrTicket
	}
	return &Proof{opened: p.opened, accountID: account.ID}, nil
}

// NewStored checks the new record of a password change and returns the
// credential to store.
func (p *Proof) NewStored(record string) (string, error) {
	if _, err := p.Allows(ChangePassword); err != nil {
		return "", err
	}
	return newStored(p.opened.ticket.newKeyID, record)
}

// RecordStart is the answer to a request for a new record.
type RecordStart struct {
	RegistrationResponse string
	Profile              int
	Ticket               string
}

// StartRecord answers a registration request outside a password change. holder
// is the reset token for Reset, the session for Upgrade and empty for Register,
// where the name alone holds the ticket.
func (s *Server) StartRecord(purpose Purpose, name, holder, registrationRequest string) (RecordStart, error) {
	if err := s.checkRecordPurpose(purpose, holder); err != nil {
		return RecordStart{}, err
	}
	request, err := decodeText(registrationRequest, requestBytes)
	if err != nil {
		return RecordStart{}, err
	}
	response, err := s.keys[s.newest].answerRegistration(credentialIdentifier(name), request)
	if err != nil {
		return RecordStart{}, err
	}
	ticket := recordTicket{claim: claimDigest(name, holder), keyID: s.newest}
	return RecordStart{
		RegistrationResponse: encodeText(response),
		Profile:              profile1,
		Ticket:               s.tickets.seal(ticket.encode(s.expiry()), s.ticketLabel(purpose)),
	}, nil
}

// FinishRecord checks a ticket of StartRecord, for the same purpose, name and
// holder, and the record made with it. It returns the credential to store.
func (s *Server) FinishRecord(purpose Purpose, name, holder, ticket, record string) (string, error) {
	if err := s.checkRecordPurpose(purpose, holder); err != nil {
		return "", err
	}
	plain, err := s.tickets.open(ticket, s.ticketLabel(purpose), recordTicketBytes)
	if err != nil {
		return "", err
	}
	opened, expires := decodeRecordTicket(plain)
	if !s.now().Before(expires) {
		return "", ErrTicket
	}
	if !equal(opened.claim, claimDigest(name, holder)) {
		return "", ErrTicket
	}
	return newStored(opened.keyID, record)
}

func (s *Server) checkRecordPurpose(purpose Purpose, holder string) error {
	if !slices.Contains(recordPurposes[s.kind], purpose) {
		return ErrPurpose
	}
	if (purpose == Register) != (holder == "") {
		return ErrTicket
	}
	return nil
}

func newStored(keyID, record string) (string, error) {
	raw, err := decodeText(record, recordBytes)
	if err != nil {
		return "", err
	}
	if err := checkRecord(raw); err != nil {
		return "", err
	}
	return storedRecord{keyID: keyID, record: raw}.String(), nil
}

func (s *Server) expiry() time.Time { return s.now().Add(ticketLifetime) }

func (s *Server) label(what string) string { return "ovumcy/v2/opaque-" + what + "/" + string(s.kind) }

func (s *Server) contextLabel(purpose Purpose, serverName ServerName) string {
	return s.label("context") + "/" + profile1Text + "/" + string(purpose) + "/" + string(serverName)
}

func (s *Server) ticketLabel(purpose Purpose) string {
	return s.label("ticket") + "/" + string(purpose)
}

// credentialIdentifier takes the name after the server's normalisation, or the
// account id where the server uses that as the name.
func credentialIdentifier(name string) []byte { return []byte("ovumcy/v2/opaque-name/" + name) }
