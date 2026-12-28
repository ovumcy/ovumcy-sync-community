package api

import (
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/security"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

const (
	// stateObjectsRequestBytes is what a state write may carry beside its blob:
	// an ordinary change is one entry of at most 64 KB and about 30 deliveries.
	stateObjectsRequestBytes = 4 << 20
	// chainRequestBytes takes a whole chain sent again: 512 entries of 64 KB in
	// base64 with their signatures. Such a request holds the one chain slot.
	chainRequestBytes = 44 << 20
)

// signedObjectRequest is signedObject as a request carries it: the decoder
// turns the base64 body into the exact signed bytes.
type signedObjectRequest struct {
	Body  []byte `json:"body"`
	Sig   string `json:"sig"`
	Cosig string `json:"cosig"`
}

func (r signedObjectRequest) signed() services.SignedObject {
	return services.SignedObject{Body: r.Body, Sig: r.Sig, Cosig: r.Cosig}
}

func signedObjects(requests []signedObjectRequest) []services.SignedObject {
	objects := make([]services.SignedObject, 0, len(requests))
	for _, request := range requests {
		objects = append(objects, request.signed())
	}
	return objects
}

// stateWriteRequest is POST /sync/state's body. A null or absent
// expected_registry_hash says that the client saw no registry;
// expected_generation is required (0 = no blob).
type stateWriteRequest struct {
	Operation            string                `json:"operation"`
	Entries              []signedObjectRequest `json:"entries"`
	Deliveries           []signedObjectRequest `json:"deliveries"`
	RecoveryPackage      *signedObjectRequest  `json:"recovery_package"`
	Blob                 *rekeyBlobRequest     `json:"blob"`
	ExpectedRegistryHash *string               `json:"expected_registry_hash"`
	ExpectedGeneration   *int64                `json:"expected_generation"`
	CurrentPassword      string                `json:"current_password"`
	Code                 string                `json:"code"`
	Permission           string                `json:"permission"`
}

func (r stateWriteRequest) input() (services.StateWriteInput, error) {
	input := services.StateWriteInput{
		Operation:               r.Operation,
		Entries:                 signedObjects(r.Entries),
		Deliveries:              signedObjects(r.Deliveries),
		ExpectedRegistryHashHex: r.ExpectedRegistryHash,
		ExpectedGeneration:      r.ExpectedGeneration,
		Permission:              r.Permission,
	}
	if r.RecoveryPackage != nil {
		recoveryPackage := r.RecoveryPackage.signed()
		input.RecoveryPackage = &recoveryPackage
	}
	if r.Blob != nil {
		ciphertext, err := base64.StdEncoding.DecodeString(r.Blob.CiphertextBase64)
		if err != nil {
			return services.StateWriteInput{}, err
		}
		input.Blob = &services.PutBlobInput{
			SchemaVersion:  r.Blob.SchemaVersion,
			Generation:     r.Blob.Generation,
			ChecksumSHA256: r.Blob.ChecksumSHA256,
			Ciphertext:     ciphertext,
		}
	}
	return input, nil
}

// stateWriteResponse names what is stored now.
type stateWriteResponse struct {
	Newest     registryHeadView `json:"newest"`
	Generation int64            `json:"generation"`
}

// handlePostState implements POST /sync/state: registry entries, deliveries,
// the recovery package and the blob in one transaction
// (services.SyncService.WriteState). The blob slot is held from before the
// decode, as on PUT /sync/blob; the step-up bucket is charged only for a write
// that needs the password, a managed account having none to check.
func (s *Server) handlePostState(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	if !s.acquireBlobSlot(request.Context(), writer, account.ID) {
		return
	}
	defer s.releaseBlobSlot(account.ID)

	limit := s.maxBlobRequestBytes + stateObjectsRequestBytes
	if request.ContentLength < 0 || request.ContentLength > limit {
		select {
		case s.chainSlot <- struct{}{}:
			defer func() { <-s.chainSlot }()
		default:
			s.writeBlobTransferBusy(writer)
			return
		}
		limit = s.maxBlobRequestBytes + chainRequestBytes
	}

	var payload stateWriteRequest
	if !decodeJSON(writer, request, &payload, limit) {
		return
	}
	input, err := payload.input()
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_ciphertext")
		return
	}
	noteAuditOperation(writer, stateOperationWord(input))

	stepUp := stepUpFromRequest(request, payload.CurrentPassword)
	stepUp.TOTPCode = payload.Code
	checksPassword := input.NeedsStepUp() && account.Mode != "managed"
	var stepUpSlot security.Reservation
	if checksPassword {
		var ok bool
		if stepUpSlot, ok = s.allowStepUpAttempt(writer, account.ID); !ok {
			return
		}
	}
	newest, generation, err := s.sync.WriteState(request.Context(), account, stepUp, input)
	if checksPassword {
		s.settleStepUpAttempt(stepUpSlot, err)
	}
	if err != nil {
		writeStateError(writer, err)
		return
	}

	writeJSON(writer, http.StatusOK, stateWriteResponse{
		Newest:     registryHeadView{Seq: newest.Seq, EntryHash: newest.EntryHashHex},
		Generation: generation,
	})
}

// stateOperationWord names the write for the log, from fixed words only.
func stateOperationWord(input services.StateWriteInput) string {
	switch {
	case input.Operation == services.StateStartOver:
		return "start_over"
	case input.Operation != services.StateAppend:
		return ""
	case input.ChangesPhrase():
		return "phrase_change"
	}
	return "append"
}

func writeStateError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, services.ErrInvalidStateWrite):
		writeError(writer, http.StatusBadRequest, "invalid_state_write")
	case errors.Is(err, services.ErrInvalidRegistryEntry):
		writeError(writer, http.StatusBadRequest, "invalid_registry_entry")
	case errors.Is(err, services.ErrRegistryEntryTooLarge):
		writeError(writer, http.StatusRequestEntityTooLarge, "registry_entry_too_large")
	case errors.Is(err, services.ErrRegistryFull):
		writeError(writer, http.StatusConflict, "registry_full")
	case errors.Is(err, services.ErrInvalidDelivery):
		writeError(writer, http.StatusBadRequest, "invalid_delivery")
	case errors.Is(err, services.ErrInvalidRecoveryPackage):
		writeError(writer, http.StatusBadRequest, "invalid_recovery_package")
	case errors.Is(err, services.ErrStartOverRequired):
		writeError(writer, http.StatusConflict, "start_over_required")
	case errors.Is(err, services.ErrStatePermissionRequired):
		writeError(writer, http.StatusForbidden, "state_permission_required")
	default:
		writeBlobPutError(writer, err)
	}
}

// writeBlobPutError answers a refused blob, on PUT /sync/blob and in a state
// write.
func writeBlobPutError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, services.ErrInvalidBlob):
		writeError(writer, http.StatusBadRequest, "invalid_blob")
	case errors.Is(err, services.ErrBlobRegistryMismatch):
		writeError(writer, http.StatusConflict, "blob_registry_mismatch")
	case errors.Is(err, services.ErrRegistryConflict):
		writeError(writer, http.StatusConflict, "registry_conflict")
	case errors.Is(err, services.ErrStaleGeneration):
		writeError(writer, http.StatusConflict, "stale_generation")
	case errors.Is(err, services.ErrNamedEntryMissing):
		writeError(writer, http.StatusConflict, "named_entry_missing")
	default:
		mapTOTPError(writer, err)
	}
}
