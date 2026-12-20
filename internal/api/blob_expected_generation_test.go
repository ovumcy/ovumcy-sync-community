package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"testing"
)

func TestServerPutBlobExpectedGeneration(t *testing.T) {
	handler := newTestServer(t)

	registerResponse := performJSONRequest(t, handler, http.MethodPost, "/auth/register", map[string]string{
		"login":    "owner@example.com",
		"password": "correct horse battery staple",
	}, "", http.StatusCreated)
	var registered struct {
		SessionToken string `json:"session_token"`
	}
	decodeResponse(t, registerResponse.Body.Bytes(), &registered)
	token := registered.SessionToken

	blobBody := func(generation int64, ciphertext string, expected any) map[string]any {
		sum := sha256.Sum256([]byte(ciphertext))
		body := map[string]any{
			"schema_version":    1,
			"generation":        generation,
			"checksum_sha256":   hex.EncodeToString(sum[:]),
			"ciphertext_base64": base64.StdEncoding.EncodeToString([]byte(ciphertext)),
		}
		if expected != nil {
			body["expected_generation"] = expected
		}
		return body
	}
	errorKey := func(t *testing.T, body []byte) string {
		t.Helper()
		var payload map[string]string
		decodeResponse(t, body, &payload)
		return payload["error"]
	}
	storedGeneration := func(t *testing.T) (int64, string) {
		t.Helper()
		response := performJSONRequest(t, handler, http.MethodGet, "/sync/blob", nil, token, http.StatusOK)
		var payload struct {
			Generation       int64  `json:"generation"`
			CiphertextBase64 string `json:"ciphertext_base64"`
		}
		decodeResponse(t, response.Body.Bytes(), &payload)
		return payload.Generation, payload.CiphertextBase64
	}

	// An absent field is refused; 0 is a first write at any positive generation.
	response := performJSONRequest(t, handler, http.MethodPut, "/sync/blob", blobBody(1, "first", nil), token, http.StatusBadRequest)
	if key := errorKey(t, response.Body.Bytes()); key != "invalid_blob" {
		t.Fatalf("absent expected_generation: error = %q, want invalid_blob", key)
	}
	performJSONRequest(t, handler, http.MethodGet, "/sync/blob", nil, token, http.StatusNotFound)
	performJSONRequest(t, handler, http.MethodPut, "/sync/blob", blobBody(1, "first", 0), token, http.StatusOK)

	response = performJSONRequest(t, handler, http.MethodPut, "/sync/blob", blobBody(3, "lost-update", -1), token, http.StatusBadRequest)
	if key := errorKey(t, response.Body.Bytes()); key != "invalid_blob" {
		t.Fatalf("negative expected_generation: error = %q, want invalid_blob", key)
	}

	response = performJSONRequest(t, handler, http.MethodPut, "/sync/blob", blobBody(3, "lost-update", 0), token, http.StatusConflict)
	if key := errorKey(t, response.Body.Bytes()); key != "stale_generation" {
		t.Fatalf("expected_generation 0 over a stored blob: error = %q, want stale_generation", key)
	}

	response = performJSONRequest(t, handler, http.MethodPut, "/sync/blob", blobBody(3, "lost-update", 2), token, http.StatusConflict)
	if key := errorKey(t, response.Body.Bytes()); key != "stale_generation" {
		t.Fatalf("mismatched expected_generation: error = %q, want stale_generation", key)
	}
	if generation, ciphertext := storedGeneration(t); generation != 1 || ciphertext != base64.StdEncoding.EncodeToString([]byte("first")) {
		t.Fatalf("refused write changed the blob: generation %d ciphertext %q", generation, ciphertext)
	}

	performJSONRequest(t, handler, http.MethodPut, "/sync/blob", blobBody(2, "second", 1), token, http.StatusOK)
	if generation, _ := storedGeneration(t); generation != 2 {
		t.Fatalf("matching expected_generation did not commit: generation %d", generation)
	}
}

// Two devices that both saw 404 on a fresh account: expected_generation 0
// lets the first upload in and answers the second 409, whatever its
// generation, instead of letting the later timestamp replace the first.
func TestServerPutBlobExpectedGenerationZeroCreatesOnlyOnce(t *testing.T) {
	handler := newTestServer(t)

	registerResponse := performJSONRequest(t, handler, http.MethodPost, "/auth/register", map[string]string{
		"login":    "owner@example.com",
		"password": "correct horse battery staple",
	}, "", http.StatusCreated)
	var registered struct {
		SessionToken string `json:"session_token"`
	}
	decodeResponse(t, registerResponse.Body.Bytes(), &registered)
	token := registered.SessionToken

	capabilities := performJSONRequest(t, handler, http.MethodGet, "/sync/capabilities", nil, token, http.StatusOK)
	var document struct {
		BlobCreateIfAbsent bool `json:"blob_create_if_absent"`
	}
	decodeResponse(t, capabilities.Body.Bytes(), &document)
	if !document.BlobCreateIfAbsent {
		t.Fatalf("capabilities must report blob_create_if_absent: %s", capabilities.Body.String())
	}

	body := func(generation int64, ciphertext string) map[string]any {
		sum := sha256.Sum256([]byte(ciphertext))
		return map[string]any{
			"schema_version":      1,
			"generation":          generation,
			"checksum_sha256":     hex.EncodeToString(sum[:]),
			"ciphertext_base64":   base64.StdEncoding.EncodeToString([]byte(ciphertext)),
			"expected_generation": 0,
		}
	}
	performJSONRequest(t, handler, http.MethodGet, "/sync/blob", nil, token, http.StatusNotFound)
	performJSONRequest(t, handler, http.MethodPut, "/sync/blob", body(100, "device-a"), token, http.StatusOK)
	response := performJSONRequest(t, handler, http.MethodPut, "/sync/blob", body(200, "device-b"), token, http.StatusConflict)
	var refused map[string]string
	decodeResponse(t, response.Body.Bytes(), &refused)
	if refused["error"] != "stale_generation" {
		t.Fatalf("second first-write: error = %q, want stale_generation", refused["error"])
	}

	stored := performJSONRequest(t, handler, http.MethodGet, "/sync/blob", nil, token, http.StatusOK)
	var blob struct {
		Generation       int64  `json:"generation"`
		CiphertextBase64 string `json:"ciphertext_base64"`
	}
	decodeResponse(t, stored.Body.Bytes(), &blob)
	if blob.Generation != 100 || blob.CiphertextBase64 != base64.StdEncoding.EncodeToString([]byte("device-a")) {
		t.Fatalf("the refused write replaced the first: generation %d", blob.Generation)
	}
}
