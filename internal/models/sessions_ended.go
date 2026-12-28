package models

// The reasons a store write ends sessions no request asked to end by name.
const (
	// SessionsEndedByDeviceRoom: a new device took the place of the device rows
	// unused for longest.
	SessionsEndedByDeviceRoom = "device_dropped"
	// SessionsEndedByRemoval: the owner removed the device.
	SessionsEndedByRemoval = "device_removed"
	// SessionsEndedByCap: a sign-in went past the account's session limit.
	SessionsEndedByCap = "session_cap"
)

// SessionsEnded tells the operator's log that a device row or sessions of an
// account ended. It names no device, session or login. Sessions counts the
// ones that could still sign in, which is zero for an idle device.
type SessionsEnded struct {
	AccountID string
	Reason    string
	Sessions  int
}
