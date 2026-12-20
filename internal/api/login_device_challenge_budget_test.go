package api

import (
	"net/http"
	"testing"
	"time"

	"github.com/ovumcy/ovumcy-sync-community/internal/security"
)

// TestDeviceLoginStoppedAtAChallengeKeepsBothDeviceSlotsCharged documents the
// intent: a device-path login that only reaches the second factor has not
// issued a session, so neither the per-device slot nor the account-wide device
// slot comes back. Only a session refunds them.
func TestDeviceLoginStoppedAtAChallengeKeepsBothDeviceSlotsCharged(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{
		enableTOTP:          true,
		authRateLimitCount:  1,
		authRateLimitWindow: 15 * time.Minute,
	})
	server := handler.(*Server)
	const login = "mfa-device@example.com"
	const deviceID = "mfa-device-0001"

	register := performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/register",
		body:           map[string]string{"login": login, "password": totpTestPassword},
		remoteAddr:     "198.51.100.1:4000",
		expectedStatus: http.StatusCreated,
	})
	var owner registerPayload
	decodeResponse(t, register.Body.Bytes(), &owner)

	enrollResp := performJSONRequest(t, handler, http.MethodPost, "/auth/totp/enroll",
		map[string]string{"current_password": totpTestPassword}, owner.SessionToken, http.StatusOK)
	var enrollBody struct {
		SecretBase32 string `json:"secret_base32"`
	}
	decodeResponse(t, enrollResp.Body.Bytes(), &enrollBody)
	secret, err := security.DecodeTOTPSecretBase32(enrollBody.SecretBase32)
	if err != nil {
		t.Fatalf("decode secret: %v", err)
	}
	performJSONRequest(t, handler, http.MethodPost, "/auth/totp/verify",
		map[string]string{"code": security.GenerateTOTPCode(secret, time.Now().Unix()/security.TOTPStepSeconds)},
		owner.SessionToken, http.StatusOK)
	performJSONRequest(t, handler, http.MethodPost, "/sync/devices", map[string]string{
		"device_id": deviceID, "device_label": "Pixel 7",
	}, owner.SessionToken, http.StatusOK)

	// One wrong password spends the login's identifier budget (limit 1).
	performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/login",
		body:           map[string]string{"login": login, "password": "wrong password"},
		remoteAddr:     "203.0.113.10:4000",
		expectedStatus: http.StatusUnauthorized,
	})

	deviceKey, keyed := loginDeviceKey(login, deviceID)
	if !keyed {
		t.Fatal("the device id must key a bucket")
	}
	accountKey := "login_device_account:" + owner.AccountID
	if server.authLimiter.Full(deviceKey) || server.authLimiter.Full(accountKey) {
		t.Fatal("no device slot may be spent before the device-path login")
	}

	response := performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/login",
		body:           map[string]string{"login": login, "password": totpTestPassword, "device_id": deviceID},
		remoteAddr:     "203.0.113.11:4000",
		expectedStatus: http.StatusOK,
	})
	var body struct {
		SessionToken  string `json:"session_token"`
		TOTPChallenge *struct {
			ChallengeID string `json:"challenge_id"`
		} `json:"totp_challenge"`
	}
	decodeResponse(t, response.Body.Bytes(), &body)
	if body.SessionToken != "" || body.TOTPChallenge == nil || body.TOTPChallenge.ChallengeID == "" {
		t.Fatalf("expected a challenge and no session: %s", response.Body.String())
	}
	if !server.authLimiter.Full(deviceKey) {
		t.Fatal("a challenge must leave the per-device slot charged")
	}
	if !server.authLimiter.Full(accountKey) {
		t.Fatal("a challenge must leave the account-wide device slot charged")
	}
}
