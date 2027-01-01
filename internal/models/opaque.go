package models

// OpaqueServerKeys is one stored key set of the OPAQUE sign-in. Seq is its place
// in the order, the newest with the highest. Keys is readable text, or encrypted
// under FIELD_ENCRYPTION_KEY when Sealed.
type OpaqueServerKeys struct {
	Seq    int64
	KeyID  string
	Sealed bool
	Keys   string
}
