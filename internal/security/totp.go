package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 TOTP is defined over HMAC-SHA1; authenticator apps interoperate on SHA1 and HMAC-SHA1 is unaffected by SHA1 collision attacks
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
)

const (
	// TOTPStepSeconds is the standard RFC 6238 time step. Matches the default
	// most authenticator apps (Google Authenticator, Authy, 1Password) expect.
	TOTPStepSeconds = 30
	totpDigits      = 6
	totpSecretBytes = 20 // 160 bits = HMAC-SHA1 block, standard authenticator size
)

// NewTOTPSecret generates a fresh 160-bit TOTP secret. The returned plain
// value is the raw byte slice the authenticator app will share with us
// (typically base32-encoded for QR/manual entry).
func NewTOTPSecret() ([]byte, error) {
	raw := make([]byte, totpSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("totp: generate secret: %w", err) // codecov:ignore -- crypto/rand.Read failing is not deterministically injectable in-process without swapping the package-level Reader, a global-state hack that would risk polluting concurrent tests; a crypto-primitive error that cannot occur in practice.
	}
	return raw, nil
}

// EncodeTOTPSecretBase32 returns the unpadded base32 representation an
// authenticator app accepts as manual entry.
func EncodeTOTPSecretBase32(secret []byte) string {
	return strings.TrimRight(base32.StdEncoding.EncodeToString(secret), "=")
}

// DecodeTOTPSecretBase32 is the inverse of EncodeTOTPSecretBase32. Accepts
// both padded and unpadded inputs and is case-insensitive.
func DecodeTOTPSecretBase32(encoded string) ([]byte, error) {
	clean := strings.ToUpper(strings.ReplaceAll(encoded, " ", ""))
	clean = strings.TrimRight(clean, "=")
	padded := clean
	if remainder := len(padded) % 8; remainder != 0 {
		padded += strings.Repeat("=", 8-remainder)
	}
	return base32.StdEncoding.DecodeString(padded)
}

// BuildTOTPProvisioningURI constructs the standard otpauth:// URI for
// importing the secret into an authenticator app. Issuer and accountName
// are URL-escaped; the secret is base32-encoded.
func BuildTOTPProvisioningURI(secret []byte, issuer, accountName string) string {
	values := url.Values{}
	values.Set("secret", EncodeTOTPSecretBase32(secret))
	values.Set("issuer", issuer)
	values.Set("algorithm", "SHA1")
	values.Set("digits", fmt.Sprintf("%d", totpDigits))
	values.Set("period", fmt.Sprintf("%d", TOTPStepSeconds))

	label := fmt.Sprintf("%s:%s", issuer, accountName)
	return fmt.Sprintf(
		"otpauth://totp/%s?%s",
		url.PathEscape(label),
		values.Encode(),
	)
}

// GenerateTOTPCode computes the 6-digit RFC 6238 code for the given step
// (counter value). Used by tests and the verifier; production verification
// uses VerifyTOTPCode which accepts the current and the previous step.
func GenerateTOTPCode(secret []byte, step int64) string {
	if step < 0 {
		step = 0
	}
	counter := make([]byte, 8)
	binary.BigEndian.PutUint64(counter, uint64(step)) // #nosec G115 -- step is clamped to >= 0 just above, so the int64->uint64 conversion cannot overflow

	mac := hmac.New(sha1.New, secret)
	mac.Write(counter)
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	value := binCode % 1_000_000
	return fmt.Sprintf("%06d", value)
}

// VerifyTOTPCode checks whether code matches the secret at the current step
// or the previous one. The previous step covers an authenticator whose clock
// runs slightly behind and a code typed as a step rolls over, so a code stays
// valid for at most about 60 seconds. A future step is never accepted: that
// keeps the window two steps wide instead of the three (about 90 seconds) a
// symmetric skew gives. The trade-off is that a device clock running ahead of
// the server's by more than a few seconds is refused until it is resynced.
// Returns the matching step and true on success;
// 0 and false on mismatch or malformed input. Each per-step comparison is
// constant-time, so a wrong digit position leaks nothing. The loop returns at
// the first matching step, so which step matched can show as a difference of
// a couple of HMACs in latency; that is not exploitable over the network.
//
// The caller MUST follow up with an atomic "claim this step" database
// update to prevent replay within the same step's lifetime — see
// `ClaimTOTPStep` on the DB layer.
func VerifyTOTPCode(secret []byte, code string, nowUnixSeconds int64) (int64, bool) {
	// Exact digits after dropping outer ASCII whitespace (a pasted or
	// autofilled code); an inner space never verifies, so a client strips the
	// spaces authenticator apps display ("123 456") before sending.
	code = strings.Trim(code, " \t\r\n")
	if len(code) != totpDigits {
		return 0, false
	}

	currentStep := nowUnixSeconds / TOTPStepSeconds
	for _, delta := range []int64{0, -1} {
		step := currentStep + delta
		candidate := GenerateTOTPCode(secret, step)
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}
