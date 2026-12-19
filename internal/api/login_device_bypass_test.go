package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	deviceBypassPassword = "correct horse battery staple"
	ownerDeviceID        = "owner-device-0001"
)

// attachOwnerDevice registers the lockout victim and attaches ownerDeviceID.
func attachOwnerDevice(t *testing.T, handler http.Handler) {
	t.Helper()

	owner := registerLockoutVictim(t, handler)
	performJSONRequest(t, handler, http.MethodPost, "/sync/devices", map[string]string{
		"device_id":    ownerDeviceID,
		"device_label": "Pixel 7",
	}, owner.SessionToken, http.StatusOK)
}

func loginWithDevice(
	t *testing.T,
	handler http.Handler,
	sourceIndex int,
	password string,
	deviceID string,
	expectedStatus int,
) string {
	t.Helper()

	response := performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/login",
		body:           map[string]string{"login": lockoutVictimLogin, "password": password, "device_id": deviceID},
		remoteAddr:     fmt.Sprintf("203.0.113.%d:4000", sourceIndex),
		expectedStatus: expectedStatus,
	})
	return response.Body.String()
}

// fillIdentifierBucket spends the victim's login-identifier budget with wrong
// passwords from distinct addresses, as a stranger who knows the login can.
func fillIdentifierBucket(t *testing.T, handler http.Handler, count int) {
	t.Helper()

	for i := 1; i <= count; i++ {
		loginAs(t, handler, 100+i, "wrong password", http.StatusUnauthorized)
	}
	loginAs(t, handler, 150, deviceBypassPassword, http.StatusTooManyRequests)
}

func TestOwnerDeviceSignsInWhileTheIdentifierBucketIsFull(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	attachOwnerDevice(t, handler)
	fillIdentifierBucket(t, handler, 2)

	body := loginWithDevice(t, handler, 1, deviceBypassPassword, ownerDeviceID, http.StatusOK)
	if !strings.Contains(body, "session_token") {
		t.Fatalf("owner device sign-in carried no session: %s", body)
	}
	// A success refunds its device slot, so the owner is not metered by it.
	for i := 2; i <= 5; i++ {
		loginWithDevice(t, handler, i, deviceBypassPassword, ownerDeviceID, http.StatusOK)
	}
}

func TestUnknownDeviceWithTheRightPasswordAnswersAsAWrongPassword(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	attachOwnerDevice(t, handler)
	fillIdentifierBucket(t, handler, 2)

	wrong := loginWithDevice(t, handler, 1, "wrong password entirely", ownerDeviceID, http.StatusUnauthorized)
	for i := 2; i <= 12; i++ {
		randomDevice := fmt.Sprintf("random-device-%04d", i)
		right := loginWithDevice(t, handler, i, deviceBypassPassword, randomDevice, http.StatusUnauthorized)
		if right != wrong {
			t.Fatalf("right password from an unattached device answered %q, wrong password %q", right, wrong)
		}
	}
}

func TestSpentIdentifierBucketStillRefusesAClientWithoutAnAttachedDevice(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	attachOwnerDevice(t, handler)
	fillIdentifierBucket(t, handler, 2)

	for _, deviceID := range []string{"", strings.Repeat("d", 129)} {
		response := performJSONRequestWithOptions(t, requestOptions{
			handler: handler,
			method:  http.MethodPost,
			path:    "/auth/login",
			body: map[string]string{
				"login": lockoutVictimLogin, "password": deviceBypassPassword, "device_id": deviceID,
			},
			remoteAddr:     "203.0.113.30:4000",
			expectedStatus: http.StatusTooManyRequests,
		})
		if response.Header().Get("Retry-After") == "" {
			t.Fatalf("429 for device %q carried no Retry-After", deviceID)
		}
	}
	loginAs(t, handler, 31, deviceBypassPassword, http.StatusTooManyRequests)
}

func TestDeviceBucketCapsGuessesFromAnAttachedDevice(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	attachOwnerDevice(t, handler)
	fillIdentifierBucket(t, handler, 2)

	loginWithDevice(t, handler, 1, "wrong password", ownerDeviceID, http.StatusUnauthorized)
	loginWithDevice(t, handler, 2, "wrong password", ownerDeviceID, http.StatusUnauthorized)
	loginWithDevice(t, handler, 3, deviceBypassPassword, ownerDeviceID, http.StatusTooManyRequests)
}

func TestDeviceIDChangesNothingWhileTheIdentifierBucketHasRoom(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	attachOwnerDevice(t, handler)

	// Room left: the plain path decides, as for a client that omits the field.
	loginWithDevice(t, handler, 1, deviceBypassPassword, "never-attached-id", http.StatusOK)
	loginWithDevice(t, handler, 2, "wrong password", "never-attached-id", http.StatusUnauthorized)
}

func TestLoginBodyStillRefusesUnknownFields(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 5})
	registerLockoutVictim(t, handler)

	performJSONRequestWithOptions(t, requestOptions{
		handler: handler,
		method:  http.MethodPost,
		path:    "/auth/login",
		body: map[string]string{
			"login": lockoutVictimLogin, "password": deviceBypassPassword, "extra": "x",
		},
		remoteAddr:     "203.0.113.40:4000",
		expectedStatus: http.StatusBadRequest,
	})
	// Register keeps its own strict shape: it does not take a device id.
	performJSONRequestWithOptions(t, requestOptions{
		handler: handler,
		method:  http.MethodPost,
		path:    "/auth/register",
		body: map[string]string{
			"login": "other@example.com", "password": deviceBypassPassword, "device_id": ownerDeviceID,
		},
		remoteAddr:     "203.0.113.41:4000",
		expectedStatus: http.StatusBadRequest,
	})
}

func TestCapabilitiesAdvertiseLoginDeviceID(t *testing.T) {
	handler := newTestServer(t)
	owner := registerLockoutVictim(t, handler)

	response := performJSONRequest(t, handler, http.MethodGet, "/sync/capabilities", nil, owner.SessionToken, http.StatusOK)
	var document struct {
		LoginDeviceID bool `json:"login_device_id"`
	}
	decodeResponse(t, response.Body.Bytes(), &document)
	if !document.LoginDeviceID {
		t.Fatalf("capabilities must report login_device_id: %s", response.Body.String())
	}
}

func registerFromAddress(t *testing.T, handler http.Handler, remoteAddr, login string, expectedStatus int) {
	t.Helper()

	performJSONRequestWithOptions(t, requestOptions{
		handler:        handler,
		method:         http.MethodPost,
		path:           "/auth/register",
		body:           map[string]string{"login": login, "password": deviceBypassPassword},
		remoteAddr:     remoteAddr,
		expectedStatus: expectedStatus,
	})
}

func TestRegistrationCapsTakenLoginRefusalsPerClientAddress(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 100})
	server := handler.(*Server)
	const prober = "198.51.100.77"
	key := registerFailureKeyPrefix + prober

	registerFromAddress(t, handler, "198.51.100.1:1000", "taken@example.com", http.StatusCreated)

	// Successful and malformed registrations spend nothing.
	registerFromAddress(t, handler, prober+":1000", "fresh@example.com", http.StatusCreated)
	registerFromAddress(t, handler, prober+":1000", "x", http.StatusBadRequest)
	if server.registerFailLimiter.Full(key) {
		t.Fatal("successful or malformed registrations must not spend the refusal budget")
	}

	// Spend all but one slot, as earlier refusals would have.
	limit := registerFailureRateLimitCount(100)
	for i := 0; i < limit-1; i++ {
		server.registerFailLimiter.Reserve(key)
	}
	registerFromAddress(t, handler, prober+":1000", "taken@example.com", http.StatusBadRequest)
	if !server.registerFailLimiter.Full(key) {
		t.Fatal("a taken-login refusal must spend the budget")
	}

	// Spent: the address is refused whatever the login, and the refusal is
	// the same for a taken and a free one.
	registerFromAddress(t, handler, prober+":1000", "taken@example.com", http.StatusTooManyRequests)
	registerFromAddress(t, handler, prober+":1000", "free-login@example.com", http.StatusTooManyRequests)

	// Another address is untouched.
	registerFromAddress(t, handler, "198.51.100.78:1000", "free-login@example.com", http.StatusCreated)
}

func attachExtraDevice(t *testing.T, handler http.Handler, sessionToken, deviceID string) {
	t.Helper()

	performJSONRequest(t, handler, http.MethodPost, "/sync/devices", map[string]string{
		"device_id":    deviceID,
		"device_label": "Extra",
	}, sessionToken, http.StatusOK)
}

func TestRotatingAttachedDevicesCannotExceedOneBudgetPerWindow(t *testing.T) {
	const budget = 3
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: budget, syncRateLimitCount: 100})
	registerLockoutVictim(t, handler)
	devices := []string{"rot-device-0001", "rot-device-0002", "rot-device-0003", "rot-device-0004"}
	for i, deviceID := range devices {
		// A session binds to its first device, so each device attaches from
		// a session of its own.
		var session registerPayload
		decodeResponse(t, []byte(loginWithDevice(t, handler, 50+i, deviceBypassPassword, "", http.StatusOK)), &session)
		attachExtraDevice(t, handler, session.SessionToken, deviceID)
	}
	fillIdentifierBucket(t, handler, budget)

	// Each device has its own (login, device) bucket with room, yet the whole
	// device path holds one budget: the guesses past it are refused.
	for i := 0; i < budget; i++ {
		loginWithDevice(t, handler, 1+i, "wrong password", devices[i], http.StatusUnauthorized)
	}
	// The right password from a fresh attached device now answers as a wrong
	// one, without any compare.
	loginWithDevice(t, handler, 10, deviceBypassPassword, devices[3], http.StatusUnauthorized)
	loginWithDevice(t, handler, 11, deviceBypassPassword, devices[0], http.StatusUnauthorized)
}

func TestUnknownDeviceIDsDoNotSpendTheAccountDeviceBudget(t *testing.T) {
	const budget = 2
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: budget})
	attachOwnerDevice(t, handler)
	fillIdentifierBucket(t, handler, budget)

	for i := 1; i <= 3*budget; i++ {
		loginWithDevice(t, handler, i, "wrong password", fmt.Sprintf("invented-device-%04d", i), http.StatusUnauthorized)
	}
	loginWithDevice(t, handler, 20, deviceBypassPassword, ownerDeviceID, http.StatusOK)
}

func TestAttachedDeviceStillSignsInPastASpentIdentifierBucketWithinBudget(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 3})
	attachOwnerDevice(t, handler)
	fillIdentifierBucket(t, handler, 3)

	loginWithDevice(t, handler, 1, "wrong password", ownerDeviceID, http.StatusUnauthorized)
	loginWithDevice(t, handler, 2, deviceBypassPassword, ownerDeviceID, http.StatusOK)
}

func TestLoginTrimsTheDeviceID(t *testing.T) {
	handler := newTestServerWithOptions(t, serverTestOptions{authRateLimitCount: 2})
	attachOwnerDevice(t, handler)
	fillIdentifierBucket(t, handler, 2)

	loginWithDevice(t, handler, 1, deviceBypassPassword, "  "+ownerDeviceID+"\t", http.StatusOK)

	// A padded and a bare id are one device bucket, not two.
	loginWithDevice(t, handler, 2, "wrong password", ownerDeviceID, http.StatusUnauthorized)
	loginWithDevice(t, handler, 3, "wrong password", " "+ownerDeviceID+" ", http.StatusUnauthorized)
	loginWithDevice(t, handler, 4, "wrong password", ownerDeviceID+"  ", http.StatusTooManyRequests)
}
