package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// expectedEntryRequest is the registry entry a mint names, held to exact keys
// like the bridge body around it. Seq is a pointer, so an absent one is not
// read as the first entry.
type expectedEntryRequest struct {
	Seq       *int64 `json:"seq"`
	EntryHash string `json:"entry_hash"`
}

func (r *expectedEntryRequest) UnmarshalJSON(data []byte) error {
	type plain expectedEntryRequest
	if !hasExactKeys(data, jsonFieldNames(r)) {
		return errInvalidJSONBody
	}
	return json.Unmarshal(data, (*plain)(r))
}

func (r *expectedEntryRequest) head() *models.RegistryHead {
	if r == nil {
		return nil
	}
	if r.Seq == nil {
		return &models.RegistryHead{Seq: -1}
	}
	return &models.RegistryHead{Seq: *r.Seq, EntryHashHex: r.EntryHash}
}

// managedSessionResponse is the mint's answer: the session, then what the
// account holds after it.
type managedSessionResponse struct {
	services.AuthResult
	RecoveryKeyID     *string           `json:"recovery_key_id"`
	NewestEntry       *registryHeadView `json:"newest_entry"`
	NamedEntryMissing bool              `json:"named_entry_missing"`
}

func newManagedSessionResponse(session services.ManagedSession) managedSessionResponse {
	response := managedSessionResponse{
		AuthResult:        session.AuthResult,
		RecoveryKeyID:     session.State.RecoveryKeyID,
		NamedEntryMissing: session.State.NamedEntryMissing,
	}
	if newest := session.State.NewestEntry; newest != nil {
		response.NewestEntry = &registryHeadView{Seq: newest.Seq, EntryHash: newest.EntryHashHex}
	}
	return response
}

// statePermissionRequest is the POST /managed/accounts/{account_id}
// /state-permission body; all three fields are required.
type statePermissionRequest struct {
	Operation     string         `json:"operation"`
	RecoveryKeyID string         `json:"recovery_key_id"`
	AuthorizedAt  *bridgeInstant `json:"authorized_at"`
}

type statePermissionResponse struct {
	Permission string    `json:"permission"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// handleManagedStatePermission implements POST /managed/accounts/{account_id}
// /state-permission: after ovumcy-managed re-authenticated the owner, it lets
// the account make one phrase change or start-over
// (services.ManagedBridgeService.GrantStatePermission). The token is in this
// answer only; the store keeps its hash and no log line carries it.
func (s *Server) handleManagedStatePermission(writer http.ResponseWriter, request *http.Request) {
	noteAuditManagedAccount(writer, request.PathValue("account_id"))
	var payload statePermissionRequest
	if !decodeBridgeJSON(writer, request, &payload, 4<<10) {
		return
	}

	token, expiresAt, err := s.managedBridge.GrantStatePermission(request.Context(), request.PathValue("account_id"), services.StatePermissionInput{
		Operation:     payload.Operation,
		RecoveryKeyID: payload.RecoveryKeyID,
		AuthorizedAt:  payload.AuthorizedAt.timePtr(),
	})
	if err != nil {
		switch {
		case errors.Is(err, services.ErrInvalidManagedAccount):
			writeError(writer, http.StatusBadRequest, "invalid_managed_account")
		case errors.Is(err, services.ErrInvalidStatePermission):
			writeError(writer, http.StatusBadRequest, "invalid_state_permission")
		case errors.Is(err, services.ErrInvalidManagedInstant):
			writeError(writer, http.StatusBadRequest, "invalid_managed_instant")
		case errors.Is(err, services.ErrManagedAccountNotFound):
			writeError(writer, http.StatusNotFound, "managed_account_not_found")
		case errors.Is(err, services.ErrManagedAccountLapsed):
			writeError(writer, http.StatusConflict, "managed_account_lapsed")
		case errors.Is(err, services.ErrManagedAuthorizationRevoked):
			writeError(writer, http.StatusConflict, "managed_authorization_revoked")
		default:
			internalError(writer, err)
		}
		return
	}
	writeJSON(writer, http.StatusOK, statePermissionResponse{Permission: token, ExpiresAt: expiresAt})
}
