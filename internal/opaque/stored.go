package opaque

import (
	"encoding/base64"
	"strings"
)

const (
	storedPrefix = "opaque1"
	maxKeyID     = 32

	// profile1 is the one key-stretching profile there is: scrypt with
	// N = 2^15, r = 8, p = 3. The app runs it; the server only names it.
	profile1     = 1
	profile1Text = "1"
)

// storedRecord is a registration record as the database holds it, in the place
// of the bcrypt hash: opaque1$<key id>$<profile>$<base64 of the record>.
type storedRecord struct {
	keyID  string
	record []byte
}

func (r storedRecord) String() string {
	return strings.Join([]string{storedPrefix, r.keyID, profile1Text, base64.StdEncoding.EncodeToString(r.record)}, "$")
}

func parseStoredRecord(text string) (storedRecord, error) {
	fields := strings.Split(text, "$")
	if len(fields) != 4 || fields[0] != storedPrefix || !validKeyID(fields[1]) || fields[2] != profile1Text {
		return storedRecord{}, ErrMessage
	}
	record, err := decodeText(fields[3], recordBytes)
	if err != nil {
		return storedRecord{}, err
	}
	if err := checkRecord(record); err != nil {
		return storedRecord{}, err
	}
	return storedRecord{keyID: fields[1], record: record}, nil
}

// namedKeySet is what stands in the place of the key id, read without checking
// the rest. For a bcrypt hash it is empty, which is no key set's id.
func namedKeySet(text string) string {
	rest, _ := strings.CutPrefix(text, storedPrefix+"$")
	id, _, _ := strings.Cut(rest, "$")
	return id
}

func validKeyID(id string) bool {
	return id != "" && len(id) <= maxKeyID && strings.Trim(id, "0123456789abcdefghijklmnopqrstuvwxyz") == ""
}

// StoredKeyID is the id of the key set that a stored credential needs, and
// false for a value that is no registration record, such as a bcrypt hash.
func StoredKeyID(stored string) (string, bool) {
	parsed, err := parseStoredRecord(stored)
	return parsed.keyID, err == nil
}
