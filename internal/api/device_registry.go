package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"

	"github.com/ovumcy/ovumcy-sync-community/internal/models"
	"github.com/ovumcy/ovumcy-sync-community/internal/services"
)

// signedObject is how every signed object of protocol 2 travels: the exact
// signed bytes in base64, with lowercase hex signatures.
type signedObject struct {
	Body  string `json:"body"`
	Sig   string `json:"sig"`
	Cosig string `json:"cosig,omitempty"`
}

type registryHeadView struct {
	Seq       int64  `json:"seq"`
	EntryHash string `json:"entry_hash"`
}

// registryResponse is GET /sync/registry's answer. Newest is null when no
// registry is stored. A page that ends before Newest is continued with the
// next from_seq.
type registryResponse struct {
	Newest  *registryHeadView `json:"newest"`
	Entries []signedObject    `json:"entries"`
}

type recoveryPackageV2Response struct {
	RecoveryKeyID string       `json:"recovery_key_id"`
	Package       signedObject `json:"package"`
}

func (s *Server) handleGetRegistry(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	fromSeq := int64(0)
	if query := request.URL.Query(); query.Has("from_seq") {
		var err error
		if fromSeq, err = strconv.ParseInt(query.Get("from_seq"), 10, 64); err != nil {
			writeError(writer, http.StatusBadRequest, "invalid_registry_query")
			return
		}
	}

	page, err := s.sync.RegistryEntries(request.Context(), account.ID, fromSeq)
	if err != nil {
		writeRegistryError(writer, err)
		return
	}

	response := registryResponse{Entries: make([]signedObject, 0, len(page.Entries))}
	if page.Newest != nil {
		response.Newest = &registryHeadView{Seq: page.Newest.Seq, EntryHash: page.Newest.EntryHashHex}
	}
	for _, entry := range page.Entries {
		response.Entries = append(response.Entries, newSignedObject(entry.Body, entry.SigHex, entry.CosigHex))
	}
	writeJSON(writer, http.StatusOK, response)
}

func (s *Server) handleGetEpochDelivery(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	delivery, err := s.sync.EpochDelivery(request.Context(), account.ID, request.URL.Query().Get("device_id"))
	if err != nil {
		writeRegistryError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, newSignedObject(delivery.Body, delivery.SigHex, ""))
}

func (s *Server) handleGetRecoveryPackageV2(
	writer http.ResponseWriter,
	request *http.Request,
	account models.Account,
) {
	recoveryPackage, err := s.sync.RecoveryPackageV2(request.Context(), account.ID)
	if err != nil {
		writeRegistryError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, recoveryPackageV2Response{
		RecoveryKeyID: recoveryPackage.RecoveryKeyID,
		Package:       newSignedObject(recoveryPackage.Body, recoveryPackage.SigHex, ""),
	})
}

func newSignedObject(body []byte, sigHex, cosigHex string) signedObject {
	return signedObject{Body: base64.StdEncoding.EncodeToString(body), Sig: sigHex, Cosig: cosigHex}
}

func writeRegistryError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, services.ErrInvalidRegistryQuery):
		writeError(writer, http.StatusBadRequest, "invalid_registry_query")
	case errors.Is(err, services.ErrDeliveryNotFound):
		writeError(writer, http.StatusNotFound, "delivery_not_found")
	case errors.Is(err, services.ErrRecoveryPackageNotFound):
		writeError(writer, http.StatusNotFound, "recovery_package_not_found")
	default:
		internalError(writer, err)
	}
}
