package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"testing"
)

// PUT /sync/blob requires expected_generation: an absent or null field is
// 400 invalid_blob, a value of the wrong type is 400 invalid_json, a
// negative one 400 invalid_blob, and nothing is written by any of them.
func TestServerPutBlobRequiresExpectedGeneration(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{syncRateLimitCount: 100})

	registerResponse := performJSONRequest(t, handler, http.MethodPost, "/auth/register", map[string]string{
		"login":    "owner@example.com",
		"password": "correct horse battery staple",
	}, "", http.StatusCreated)
	var registered struct {
		SessionToken string `json:"session_token"`
	}
	decodeResponse(t, registerResponse.Body.Bytes(), &registered)
	token := registered.SessionToken

	sum := sha256.Sum256([]byte("ciphertext"))
	body := func(generation int64, withField bool, expected any) map[string]any {
		payload := map[string]any{
			"schema_version":    1,
			"generation":        generation,
			"checksum_sha256":   hex.EncodeToString(sum[:]),
			"ciphertext_base64": base64.StdEncoding.EncodeToString([]byte("ciphertext")),
		}
		if withField {
			payload["expected_generation"] = expected
		}
		return payload
	}

	refusals := []struct {
		name     string
		withs    bool
		expected any
		status   int
		key      string
	}{
		{"absent", false, nil, http.StatusBadRequest, "invalid_blob"},
		{"null", true, nil, http.StatusBadRequest, "invalid_blob"},
		{"negative", true, -1, http.StatusBadRequest, "invalid_blob"},
		{"string", true, "0", http.StatusBadRequest, "invalid_json"},
		{"float", true, 0.5, http.StatusBadRequest, "invalid_json"},
		{"bool", true, false, http.StatusBadRequest, "invalid_json"},
	}
	for _, refusal := range refusals {
		response := performJSONRequest(t, handler, http.MethodPut, "/sync/blob", body(1, refusal.withs, refusal.expected), token, refusal.status)
		var payload map[string]string
		decodeResponse(t, response.Body.Bytes(), &payload)
		if payload["error"] != refusal.key {
			t.Fatalf("%s: error = %q, want %q", refusal.name, payload["error"], refusal.key)
		}
		performJSONRequest(t, handler, http.MethodGet, "/sync/blob", nil, token, http.StatusNotFound)
	}

	// 0 on an empty account writes; the correct generation advances; 0 over
	// a stored blob is the usual stale-generation conflict.
	performJSONRequest(t, handler, http.MethodPut, "/sync/blob", body(1, true, 0), token, http.StatusOK)
	response := performJSONRequest(t, handler, http.MethodPut, "/sync/blob", body(2, true, 0), token, http.StatusConflict)
	var payload map[string]string
	decodeResponse(t, response.Body.Bytes(), &payload)
	if payload["error"] != "stale_generation" {
		t.Fatalf("0 over a stored blob: error = %q, want stale_generation", payload["error"])
	}
	performJSONRequest(t, handler, http.MethodPut, "/sync/blob", body(2, true, 1), token, http.StatusOK)
}
