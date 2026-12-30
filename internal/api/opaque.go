package api

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// The sign-in with OPAQUE takes two requests. The first gets the server's
// message and a ticket, the second is the action itself with a proof in a
// header. The app knows from the first answer whether its password was right,
// so the first request is the one that counts as a failed attempt, and a valid
// proof gives the attempt back.

// proofHeader carries <ticket>.<KE3>.<confirm>. It is a credential: it is never
// logged.
const proofHeader = "Ovumcy-Proof"

// maxProofHeaderBytes leaves room above the length a proof has.
const maxProofHeaderBytes = 512

type opaqueRegisterRequest struct {
	Login               string `json:"login"`
	RegistrationRequest string `json:"registration_request"`
}

type opaqueRegisterResponse struct {
	RegistrationResponse string `json:"registration_response"`
	KSFProfile           int    `json:"ksf_profile"`
	Ticket               string `json:"ticket"`
}

type opaqueStartRequest struct {
	Login      string `json:"login"`
	Purpose    string `json:"purpose"`
	KE1        string `json:"ke1"`
	ServerName string `json:"server_name"`
	DeviceID   string `json:"device_id,omitempty"`
}

type opaqueStartResponse struct {
	KE2        string `json:"ke2"`
	KSFProfile int    `json:"ksf_profile"`
	Ticket     string `json:"ticket"`
}

// handleOpaqueRegister answers a request for the record of a new account. The
// answer tests one guess at the password of the name, so it counts in the
// name's sign-in budget, taken or not, until the record is stored. It never
// says whether the name is taken.
func (s *Server) handleOpaqueRegister(writer http.ResponseWriter, request *http.Request) {
	if s.registrationOff {
		writeError(writer, http.StatusForbidden, "registration_disabled")
		return
	}
	if !s.allowAuthRequest(writer, request) {
		return
	}
	var payload opaqueRegisterRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}
	nameSlot, ok := s.reserveLoginIdentifier(payload.Login)
	if !ok {
		noteAuditLimiter(writer, s.authLimiter)
		writeRateLimited(s.authLimiter, writer, nameSlot)
		return
	}
	start, err := s.auth.StartRegistration(payload.Login, payload.RegistrationRequest)
	switch {
	case errors.Is(err, services.ErrInvalidRegistrationInput), errors.Is(err, services.ErrProofMalformed):
		writeError(writer, http.StatusBadRequest, "invalid_registration_input")
		return
	case err != nil: // codecov:ignore:start -- nothing else can fail here: the message was decoded and the keys were checked at the start of the server.
		internalError(writer, err)
		return
	} // codecov:ignore:end
	s.startCharges.keep(start.Ticket, startCharge{name: func() { s.authLimiter.Refund(nameSlot) }})
	writeJSON(writer, http.StatusOK, opaqueRegisterResponse{
		RegistrationResponse: start.RegistrationResponse, KSFProfile: start.Profile, Ticket: start.Ticket,
	})
}

// parseServerNames gives the names in ALLOWED_HOSTS, without their ports, or nil
// for an empty list.
func parseServerNames(values []string) map[opaque.ServerName]struct{} {
	if len(values) == 0 {
		return nil
	}
	names := make(map[opaque.ServerName]struct{}, len(values))
	for key := range parseAllowedHosts(values) {
		host := key
		if name, _, err := net.SplitHostPort(key); err == nil {
			host = name
		}
		if name, err := opaque.CanonicalServerName(host); err == nil {
			names[name] = struct{}{}
		}
	}
	return names
}

// answersAs reports whether the server signs in under name. Unlike the Host
// check it lets no address and no localhost pass that is not listed: an app says
// here which server it believes to talk to. Without a list any name passes.
func (s *Server) answersAs(name opaque.ServerName) bool {
	_, listed := s.serverNames[name]
	return listed || s.serverNames == nil
}

// handleOpaqueStart answers the first message of a sign-in. It spends the
// budgets of POST /auth/login: the client address, then the name, or past the
// name's budget the device that is named and the account's device budget.
//
// A request that names a session is one of a signed-in account. A session that
// is not valid is refused, never taken for a request without one.
func (s *Server) handleOpaqueStart(writer http.ResponseWriter, request *http.Request) {
	if len(request.Header.Values("Authorization")) > 0 {
		s.withAuth(handleOpaqueStartWithSession)(writer, request)
		return
	}
	ipSlot, ok := reserveUnderLimiter(s.authLimiter, writer, s.loginAddressKey(request))
	if !ok {
		return
	}
	var payload opaqueStartRequest
	if !decodeJSON(writer, request, &payload, 4<<10) {
		return
	}
	serverName, err := opaque.ParseServerName(payload.ServerName)
	if err != nil || payload.Purpose != string(opaque.SignIn) || security.NormalizeLogin(payload.Login) == "" {
		writeError(writer, http.StatusBadRequest, "invalid_proof")
		return
	}
	if !s.answersAs(serverName) {
		writeError(writer, http.StatusForbidden, "server_name_not_allowed")
		return
	}
	budget, ok := s.reserveLogin(writer, payload.Login, payload.DeviceID)
	if !ok {
		return
	}
	start, refundDevice, err := s.auth.StartSignIn(request.Context(), serverName, payload.Login, payload.KE1, budget.deviceID)
	switch {
	case errors.Is(err, services.ErrStartDeviceRefused):
		// The answer a request without a device gets.
		noteAuditLimiter(writer, s.authLimiter)
		writeRateLimited(s.authLimiter, writer, budget.identifierSlot)
		return
	case errors.Is(err, services.ErrProofMalformed):
		writeError(writer, http.StatusBadRequest, "invalid_proof")
		return
	case err != nil:
		internalError(writer, err)
		return
	}
	s.startCharges.keep(start.Ticket, startCharge{
		address: func() { s.authLimiter.Refund(ipSlot) },
		name: func() {
			s.authLimiter.Refund(budget.charged())
			refundDevice()
		},
	})
	writeJSON(writer, http.StatusOK, opaqueStartResponse{KE2: start.KE2, KSFProfile: start.Profile, Ticket: start.Ticket})
}

// handleOpaqueStartWithSession refuses the request: a sign-in needs no session,
// and no action of a signed-in account takes a proof yet.
func handleOpaqueStartWithSession(writer http.ResponseWriter, _ *http.Request, _ models.Account) {
	writeError(writer, http.StatusBadRequest, "invalid_proof")
}

// openProof opens the proof of a request that carries the header, and marks its
// ticket as used. It reads no body.
func (s *Server) openProof(request *http.Request, purpose opaque.Purpose) (*opaque.OpenedProof, error) {
	values := request.Header.Values(proofHeader)
	if len(values) != 1 || len(values[0]) > maxProofHeaderBytes || len(request.Header.Values("Content-Encoding")) > 0 {
		return nil, services.ErrProofMalformed
	}
	return s.auth.OpenProof(request.Context(), purpose, values[0])
}

// readProvenBody reads the body whole, checks the proof against its bytes, and
// only then decodes it into payload.
func readProvenBody(writer http.ResponseWriter, request *http.Request, proof *opaque.OpenedProof, target string, payload any, maxBytes int64) (*opaque.ConfirmedProof, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxBytes))
	_ = request.Body.Close()
	if err != nil {
		return nil, bodyReadError(err)
	}
	confirmed, err := proof.Confirm(target, raw)
	if err != nil {
		return nil, err
	}
	request.Body = io.NopCloser(bytes.NewReader(raw))
	return confirmed, readJSONBody(writer, request, payload, maxBytes)
}

// handleLoginWithProof is POST /auth/login with a proof in the place of the
// password.
func (s *Server) handleLoginWithProof(writer http.ResponseWriter, request *http.Request) {
	// Reserved before the proof costs any work, and given back when it opens:
	// a used one must not reach the database without a limit. The bucket is not
	// the one of the starts, so that spent starts do not refuse a good proof.
	proofSlot, ok := reserveUnderLimiter(s.authLimiter, writer, "proof:"+s.clientIPForRateLimit(request))
	if !ok {
		return
	}
	proof, err := s.openProof(request, opaque.SignIn)
	if err != nil {
		writeLoginProofError(writer, err)
		return
	}
	s.authLimiter.Refund(proofSlot)
	var payload loginRequest
	confirmed, err := readProvenBody(writer, request, proof, "", &payload, 4<<10)
	if err != nil {
		writeLoginProofError(writer, err)
		return
	}
	if payload.Password != "" {
		writeLoginProofError(writer, services.ErrProofMalformed)
		return
	}
	result, err := s.auth.LoginWithProof(withPendingResetAudit(writer, request), payload.Login, confirmed)
	if err != nil {
		writeLoginProofError(writer, err)
		return
	}
	charge := s.startCharges.take(services.ProofTicket(request.Header.Get(proofHeader)))
	charge.address()
	if result.TOTPChallenge == nil {
		charge.name()
	}
	writeLoginResult(writer, result)
}

func writeLoginProofError(writer http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	switch {
	case errors.Is(err, services.ErrProofMalformed):
		writeError(writer, http.StatusBadRequest, "invalid_proof")
	case errors.Is(err, services.ErrProofExpired):
		writeError(writer, http.StatusConflict, "proof_expired")
	case errors.Is(err, services.ErrProofUsed):
		writeError(writer, http.StatusConflict, "proof_used")
	case errors.Is(err, services.ErrProofRefused):
		writeError(writer, http.StatusUnauthorized, "invalid_credentials")
	case errors.Is(err, errInvalidJSONBody), errors.As(err, &tooLarge):
		writeBodyError(writer, err)
	default:
		writeLoginError(writer, err)
	}
}

// startCharge gives back what a start has spent. address and name are separate
// because a sign-in that stops at a second factor keeps the name's charge.
type startCharge struct {
	address, name func()
	expires       time.Time
}

// startCharges remembers the budgets a start has charged until its ticket comes
// back with a valid proof. It only gives attempts back: a start that is missing
// here, after a restart for example, stays charged. The limiters bound how many
// starts there are.
type startCharges struct {
	mu      sync.Mutex
	entries map[string]startCharge
	sweepAt int
}

// startChargeLifetime is a little more than a ticket's two minutes.
const startChargeLifetime = 3 * time.Minute

const startChargesSweepMinimum = 256

func (c *startCharges) keep(ticket string, charge startCharge) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if len(c.entries) >= max(c.sweepAt, startChargesSweepMinimum) {
		for key, entry := range c.entries {
			if now.After(entry.expires) {
				delete(c.entries, key)
			}
		}
		// Twice what is left, so that a sweep costs each start a constant.
		c.sweepAt = 2 * len(c.entries)
	}
	if c.entries == nil {
		c.entries = make(map[string]startCharge)
	}
	charge.expires = now.Add(startChargeLifetime)
	c.entries[security.HashToken(ticket)] = charge
}

// take returns the charge of ticket and forgets it, so that it is given back
// once. Its functions are never nil.
func (c *startCharges) take(ticket string) startCharge {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := security.HashToken(ticket)
	charge := c.entries[key]
	delete(c.entries, key)
	if charge.address == nil {
		charge.address = func() {}
	}
	if charge.name == nil {
		charge.name = func() {}
	}
	return charge
}

// loginBudget is the bucket that pays for a sign-in past the client address: the
// name's, or the named device's when the name's is spent.
type loginBudget struct {
	identifierSlot, deviceSlot security.Reservation
	// deviceID is set when the device pays; the sign-in has to come from it.
	deviceID string
}

func (b loginBudget) charged() security.Reservation {
	if b.deviceID != "" {
		return b.deviceSlot
	}
	return b.identifierSlot
}

// reserveLogin charges the per-identifier ceiling on top of the per-IP one. The
// per-IP limit alone is bypassable by a distributed attacker brute-forcing one
// victim's password or second factor across many source addresses: all of them
// share one quota for the name.
//
// Anyone who knows a login can spend that quota, so a spent bucket must not
// shut the owner out. A request that names a device still proceeds, charged to
// its own bucket keyed on the login and that device at the same budget; the
// service lets it on only for a device attached to the account. On false the
// 429 is written.
func (s *Server) reserveLogin(writer http.ResponseWriter, login string, deviceID string) (loginBudget, bool) {
	slot, ok := s.reserveLoginIdentifier(login)
	if ok {
		return loginBudget{identifierSlot: slot}, true
	}
	// Trimmed like the attach path, so the stored id and the one named here
	// compare equal and key one bucket.
	deviceID = strings.TrimSpace(deviceID)
	key, usable := loginDeviceKey(login, deviceID)
	if !usable {
		writeRateLimited(s.authLimiter, writer, slot)
		return loginBudget{}, false
	}
	deviceSlot, ok := reserveUnderLimiter(s.authLimiter, writer, key)
	return loginBudget{identifierSlot: slot, deviceSlot: deviceSlot, deviceID: deviceID}, ok
}

// loginAddressKey is the client address's bucket for sign-ins, shared by the
// password and by both requests of the OPAQUE sign-in.
func (s *Server) loginAddressKey(request *http.Request) string {
	return "/auth/login:" + s.clientIPForRateLimit(request)
}
