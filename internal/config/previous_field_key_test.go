package config

import (
	"bytes"
	"strings"
	"testing"
)

const (
	currentFieldKeyHex  = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	previousFieldKeyHex = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	olderFieldKeyHex    = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
)

func TestLoadParsesPreviousFieldKeysNewestFirst(t *testing.T) {
	cfg, err := loadWith(t, map[string]string{
		"FIELD_ENCRYPTION_KEY":          currentFieldKeyHex,
		"FIELD_ENCRYPTION_KEY_PREVIOUS": " " + previousFieldKeyHex + " , " + olderFieldKeyHex,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.FieldEncryptionKeyPrevious) != 2 {
		t.Fatalf("got %d previous keys, want 2", len(cfg.FieldEncryptionKeyPrevious))
	}
	if cfg.FieldEncryptionKeyPrevious[0][0] != 0x20 || cfg.FieldEncryptionKeyPrevious[1][0] != 0x40 {
		t.Fatal("previous keys are not kept in the order given")
	}
	if bytes.Equal(cfg.FieldEncryptionKeyPrevious[0], cfg.FieldEncryptionKey) {
		t.Fatal("a previous key must not alias the current key")
	}

	unset, err := loadWith(t, map[string]string{"FIELD_ENCRYPTION_KEY": currentFieldKeyHex})
	if err != nil || len(unset.FieldEncryptionKeyPrevious) != 0 {
		t.Fatalf("unset must load with no previous keys: %v", err)
	}
}

// The previous keys are a secret like the current one, so they load from
// FIELD_ENCRYPTION_KEY_PREVIOUS_FILE too.
func TestLoadReadsPreviousFieldKeysFromAFile(t *testing.T) {
	clearLoadEnv(t)
	t.Setenv("FIELD_ENCRYPTION_KEY", currentFieldKeyHex)
	t.Setenv("FIELD_ENCRYPTION_KEY_PREVIOUS_FILE", writeSecretFile(t, previousFieldKeyHex+","+olderFieldKeyHex+"\n"))
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.FieldEncryptionKeyPrevious) != 2 || cfg.FieldEncryptionKeyPrevious[1][0] != 0x40 {
		t.Fatalf("previous keys from the file not loaded: %d keys", len(cfg.FieldEncryptionKeyPrevious))
	}
}

func TestLoadRefusesABadPreviousFieldKeyWithoutEchoingIt(t *testing.T) {
	bad := map[string]string{
		"all zero":          strings.Repeat("00", 32),
		"repeating pattern": strings.Repeat("ab", 32),
		"too short":         strings.Repeat("ab", 16),
		"not hex":           "not-hex-at-all-zz",
	}
	for name, key := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := loadWith(t, map[string]string{
				"FIELD_ENCRYPTION_KEY":          currentFieldKeyHex,
				"FIELD_ENCRYPTION_KEY_PREVIOUS": previousFieldKeyHex + "," + key,
			})
			requireRefusal(t, err, "FIELD_ENCRYPTION_KEY_PREVIOUS", key)
		})
	}

	_, err := loadWith(t, map[string]string{
		"FIELD_ENCRYPTION_KEY":          currentFieldKeyHex,
		"FIELD_ENCRYPTION_KEY_PREVIOUS": previousFieldKeyHex + ",",
	})
	requireRefusal(t, err, "FIELD_ENCRYPTION_KEY_PREVIOUS")
}

func TestLoadRefusesTheCurrentOrARepeatedPreviousFieldKey(t *testing.T) {
	cases := map[string]struct{ list, key string }{
		"current key as previous": {previousFieldKeyHex + "," + currentFieldKeyHex, currentFieldKeyHex},
		"repeated entry":          {previousFieldKeyHex + "," + olderFieldKeyHex + "," + previousFieldKeyHex, previousFieldKeyHex},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadWith(t, map[string]string{
				"FIELD_ENCRYPTION_KEY":          currentFieldKeyHex,
				"FIELD_ENCRYPTION_KEY_PREVIOUS": tc.list,
			})
			requireRefusal(t, err, "FIELD_ENCRYPTION_KEY_PREVIOUS", tc.key)
		})
	}
}

func TestLoadRefusesPreviousFieldKeysWithoutACurrentKey(t *testing.T) {
	_, err := loadWith(t, map[string]string{"FIELD_ENCRYPTION_KEY_PREVIOUS": previousFieldKeyHex})
	requireRefusal(t, err, "FIELD_ENCRYPTION_KEY_PREVIOUS", previousFieldKeyHex)
}

// Both forms set at once is the same refusal every *_FILE secret gets.
func TestLoadRefusesPreviousFieldKeysSetTwice(t *testing.T) {
	_, err := loadWith(t, map[string]string{
		"FIELD_ENCRYPTION_KEY":               currentFieldKeyHex,
		"FIELD_ENCRYPTION_KEY_PREVIOUS":      previousFieldKeyHex,
		"FIELD_ENCRYPTION_KEY_PREVIOUS_FILE": t.TempDir() + "/previous",
	})
	if err == nil || !strings.Contains(err.Error(), "both set") {
		t.Fatalf("err = %v, want the both-set refusal", err)
	}
}
