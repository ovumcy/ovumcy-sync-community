package models

// OpaqueServerKeys is one stored key set of the OPAQUE sign-in. Keys is
// readable text, or encrypted under FIELD_ENCRYPTION_KEY when Sealed.
type OpaqueServerKeys struct {
	KeyID  string
	Sealed bool
	Keys   string
}
