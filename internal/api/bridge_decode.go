package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// strictRFC3339 is RFC 3339 as ovumcy-managed emits it. Go's parser alone also
// takes a comma decimal separator and an empty fraction.
var strictRFC3339 = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]([01]\d|2[0-3]):[0-5]\d)$`)

var errNonStrictInstant = errors.New("instant is not strict RFC 3339")

// bridgeInstant is a managed-bridge instant; JSON null leaves it unset.
type bridgeInstant struct{ time.Time }

func (b *bridgeInstant) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		return nil
	}
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	// Compared with the raw string too: JSON escapes can spell a strict instant.
	if !strictRFC3339.MatchString(text) || string(data) != `"`+text+`"` {
		return errNonStrictInstant
	}
	parsed, err := time.Parse(time.RFC3339Nano, text)
	if err != nil {
		return err
	}
	b.Time = parsed
	return nil
}

func (b *bridgeInstant) timePtr() *time.Time {
	if b == nil {
		return nil
	}
	return &b.Time
}

// decodeBridgeJSON is decodeJSON for a managed-bridge body, held to exact keys.
func decodeBridgeJSON(writer http.ResponseWriter, request *http.Request, target any, maxBytes int64) bool {
	if err := readBridgeJSONBody(writer, request, target, maxBytes, false); err != nil {
		writeBodyError(writer, err)
		return false
	}
	return true
}

// readBridgeJSONBody reads a bridge body whose object keys must match the
// target's json tags exactly, each at most once: encoding/json alone folds
// case and keeps the last of repeated keys. A body that is not an object is
// refused: null would decode as an all-zero payload. An empty body (JSON's own
// four blanks count as empty) is accepted only when optional. On a non-nil
// error, target must not be used.
func readBridgeJSONBody(writer http.ResponseWriter, request *http.Request, target any, maxBytes int64, optional bool) error {
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, maxBytes))
	_ = request.Body.Close()
	if err != nil {
		return bodyReadError(err)
	}
	if len(bytes.Trim(raw, " \t\r\n")) == 0 {
		if optional {
			return nil
		}
		return errInvalidJSONBody
	}
	if !hasExactKeys(raw, jsonFieldNames(target)) {
		return errInvalidJSONBody
	}
	request.Body = io.NopCloser(bytes.NewReader(raw))
	return readJSONBody(writer, request, target, maxBytes)
}

// hasExactKeys reports a top-level object whose keys are all in allowed and
// none repeated.
func hasExactKeys(raw []byte, allowed map[string]struct{}) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return false
	}
	seen := make(map[string]struct{}, len(allowed))
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		key, ok := token.(string)
		// codecov:ignore:start Decoder.Token yields only a string or an error in key position.
		if !ok {
			return false
		}
		// codecov:ignore:end
		if _, known := allowed[key]; !known {
			return false
		}
		if _, repeated := seen[key]; repeated {
			return false
		}
		seen[key] = struct{}{}
		if err := decoder.Decode(&json.RawMessage{}); err != nil {
			return false
		}
	}
	return true
}

func jsonFieldNames(target any) map[string]struct{} {
	structType := reflect.TypeOf(target).Elem()
	names := make(map[string]struct{}, structType.NumField())
	for index := range structType.NumField() {
		name, _, _ := strings.Cut(structType.Field(index).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names[name] = struct{}{}
		}
	}
	return names
}
