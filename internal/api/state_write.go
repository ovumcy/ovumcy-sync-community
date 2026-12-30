package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/opaque"
	"github.com/ovumcy/ovumcy-sync-community/internal/registry"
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
	// maxStateDeliveries is one delivery for each device that fits into an entry
	// (registry.MaxEntryBytes).
	maxStateDeliveries = 32
)

// signedList is a JSON array of at most limit signed objects. The array is
// counted before any object is built: an empty object takes 3 bytes of the
// request and many times that in memory. encoding/json calls UnmarshalJSON for
// every repeat of a member, so a second list counts as too many as well.
// tooMany is a field and no decode error, which would reach the client as
// invalid_json.
type signedList struct {
	limit   int
	read    bool
	objects []services.SignedObject
	tooMany bool
}

func (l *signedList) UnmarshalJSON(data []byte) error {
	if l.read || arrayIsLonger(data, l.limit) {
		l.objects, l.tooMany = nil, true
		return nil
	}
	l.read = true
	return json.Unmarshal(data, &l.objects)
}

// arrayIsLonger reports whether data, one valid JSON value, is an array of more
// than limit elements. It reads no further than the first one past the limit.
func arrayIsLonger(data []byte, limit int) bool {
	if len(data) == 0 || data[0] != '[' {
		return false
	}
	depth, commas, inText := 0, 0, false
	for i := 0; i < len(data); i++ {
		switch c := data[i]; {
		case inText && c == '\\':
			i++
		case c == '"':
			inText = !inText
		case inText:
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
		case c == ',' && depth == 1:
			if commas++; commas >= limit {
				return true
			}
		}
	}
	return false
}

// stateWriteRequest is POST /sync/state's body. A null or absent
// expected_registry_hash says that the client saw no registry;
// expected_generation is required (0 = no blob), and expected_checksum_sha256
// comes with a blob and only then. A signed object decodes itself and passes
// over members it does not know, unlike the rest of the request: the app reads
// one the same way, and an entry of a later format can carry others.
type stateWriteRequest struct {
	Operation            string                    `json:"operation"`
	Entries              signedList                `json:"entries"`
	Deliveries           signedList                `json:"deliveries"`
	RecoveryPackage      *services.SignedObject    `json:"recovery_package"`
	PackageReplacement   *packageReplacement       `json:"package_replacement"`
	Blob                 *rekeyBlobRequest         `json:"blob"`
	ExpectedRegistryHash *string                   `json:"expected_registry_hash"`
	ExpectedGeneration   *int64                    `json:"expected_generation"`
	ExpectedChecksum     services.ExpectedChecksum `json:"expected_checksum_sha256"`
	CurrentPassword      string                    `json:"current_password"`
	Code                 string                    `json:"code"`
	Permission           string                    `json:"permission"`
}

// packageReplacement is the one form without an entry: it replaces the recovery
// package whose body has the SHA-256 Replaces.
type packageReplacement struct {
	Replaces string `json:"replaces"`
	Sig      string `json:"sig"`
}

// newStateWriteRequest returns a request to decode into, with its limits set.
func newStateWriteRequest() stateWriteRequest {
	return stateWriteRequest{
		Entries:    signedList{limit: registry.MaxChainEntries},
		Deliveries: signedList{limit: maxStateDeliveries},
	}
}

func (r stateWriteRequest) input() (services.StateWriteInput, error) {
	input := services.StateWriteInput{
		Operation:               r.Operation,
		Entries:                 r.Entries.objects,
		Deliveries:              r.Deliveries.objects,
		RecoveryPackage:         r.RecoveryPackage,
		ExpectedRegistryHashHex: r.ExpectedRegistryHash,
		ExpectedGeneration:      r.ExpectedGeneration,
		ExpectedChecksum:        r.ExpectedChecksum,
		Permission:              r.Permission,
	}
	if r.PackageReplacement != nil {
		input.PackageReplacement = &services.PackageReplacement{
			ReplacesHex: r.PackageReplacement.Replaces,
			SigHex:      r.PackageReplacement.Sig,
		}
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

	payload := newStateWriteRequest()
	stepUp, ok := s.readStepUp(writer, request, account, opaque.StateWrite, "", &payload, &payload.CurrentPassword, limit)
	if !ok {
		return
	}
	if payload.Entries.tooMany || payload.Deliveries.tooMany {
		writeStateError(writer, services.ErrInvalidStateWrite)
		return
	}
	input, err := payload.input()
	if err != nil {
		writeError(writer, http.StatusBadRequest, "invalid_ciphertext")
		return
	}
	noteAuditOperation(writer, stateOperationWord(input))

	stepUp.TOTPCode = payload.Code
	checksPassword := input.NeedsStepUp() && account.Mode != "managed"
	var stepUpSlot security.Reservation
	if checksPassword {
		if stepUpSlot, ok = s.allowStepUpAttempt(writer, account.ID, stepUp); !ok {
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
	case input.PackageReplacement != nil:
		return "package_replacement"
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
	case errors.Is(err, services.ErrRegistryEntryUnsupported):
		writeError(writer, http.StatusBadRequest, "registry_entry_unsupported")
	case errors.Is(err, services.ErrRegistryLastPlaces):
		writeError(writer, http.StatusConflict, "registry_last_places")
	case errors.Is(err, services.ErrRegistryFull):
		writeError(writer, http.StatusConflict, "registry_full")
	case errors.Is(err, services.ErrInvalidDelivery):
		writeError(writer, http.StatusBadRequest, "invalid_delivery")
	case errors.Is(err, services.ErrInvalidRecoveryPackage):
		writeError(writer, http.StatusBadRequest, "invalid_recovery_package")
	case errors.Is(err, services.ErrRecoveryPackageConflict):
		writeError(writer, http.StatusConflict, "recovery_package_conflict")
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
