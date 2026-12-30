package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

// One error per broken rule. None carries a value from the entry.
var (
	ErrChainFull     = errors.New("registry: chain is full")
	ErrScope         = errors.New("registry: another scope_id")
	ErrSequence      = errors.New("registry: seq or prev does not follow the newest entry")
	ErrGenesis       = errors.New("registry: invalid first entry")
	ErrSigner        = errors.New("registry: signer may not sign this object")
	ErrSignature     = errors.New("registry: invalid signature")
	ErrCosignature   = errors.New("registry: missing, unexpected or invalid co-signature")
	ErrUnusableKey   = errors.New("registry: unusable public key")
	ErrDevices       = errors.New("registry: device list changed in a way no entry may")
	ErrLastPlaces    = errors.New("registry: in the last places a device may only remove devices")
	ErrKnownDevice   = errors.New("registry: added device id or key stands in the chain already")
	ErrRecoveryKeys  = errors.New("registry: only one of the two recovery keys changed")
	ErrKnownRecovery = errors.New("registry: new recovery key stands in the chain already")
	ErrEpoch         = errors.New("registry: epoch must stay or advance by one, and advance on a removal or phrase change")
	ErrEpochKey      = errors.New("registry: epoch_key_commit must change exactly when the epoch does")
	ErrNoChange      = errors.New("registry: entry changes nothing")
	ErrStoredChain   = errors.New("registry: stored chain is damaged")
	ErrDelivery      = errors.New("registry: delivery does not belong to the newest entry")
)

// Chain is what a new entry is judged against: the newest entry, and every
// device id and every key, of a device or a phrase, that any entry ever named.
type Chain struct {
	newest *Entry
	known  map[string]struct{}
}

// Restore rebuilds a chain from its stored bodies, oldest first; no bodies
// give an empty chain. Signatures were checked before the entries were stored
// and are not checked again, but the bodies must still parse and link.
func Restore(bodies [][]byte) (*Chain, error) {
	chain := &Chain{known: map[string]struct{}{}}
	for seq, body := range bodies {
		entry, err := ParseEntry(body)
		if err != nil || entry.Seq != int64(seq) || entry.Prev != chain.newestHash() {
			return nil, ErrStoredChain
		}
		chain.advance(entry)
	}
	return chain, nil
}

// Newest returns the newest entry; ok is false for an empty chain.
func (c *Chain) Newest() (entry Entry, ok bool) {
	if c.newest == nil {
		return Entry{}, false
	}
	return *c.newest, true
}

// Append checks signed as the next entry and moves the chain to it. A refused
// entry leaves the chain as it was. The checks run in the app's order, so an
// entry that breaks two rules gets the same answer there and here.
func (c *Chain) Append(signed Signed) (Entry, error) {
	if c.nextSeq() >= MaxChainEntries {
		return Entry{}, ErrChainFull
	}
	entry, err := readSigned(signed)
	if err != nil {
		return Entry{}, err
	}
	if c.newest != nil && entry.ScopeID != c.newest.ScopeID {
		return Entry{}, ErrScope
	}
	if entry.Seq != c.nextSeq() || entry.Prev != c.newestHash() {
		return Entry{}, ErrSequence
	}
	// The signature comes before the costlier checks of the new keys, so only
	// a key holder can make the server do them.
	key, err := c.signerKey(entry)
	if err != nil {
		return Entry{}, err
	}
	if !verifyEntrySignature(key, entry.Hash, signed.Sig) {
		return Entry{}, ErrSignature
	}
	if err := c.checkContent(entry.EntryBody); err != nil {
		return Entry{}, err
	}
	if entry.Cosigner == nil && signed.Cosig != "" ||
		entry.Cosigner != nil && !verifyEntrySignature(entry.RecoverySigPK, entry.Hash, signed.Cosig) {
		return Entry{}, ErrCosignature
	}
	c.advance(entry)
	return entry, nil
}

// VerifyDelivery checks a sealed epoch key, or the recovery package, against
// the entry it was made for, which has to be the newest one.
func VerifyDelivery(newest Entry, signed Signed) (DeliveryBody, error) {
	delivery, err := ParseDelivery(signed.Body)
	if err != nil {
		return DeliveryBody{}, err
	}
	if delivery.ScopeID != newest.ScopeID || delivery.Epoch != newest.Epoch || delivery.RegistryHash != newest.HashHex() {
		return DeliveryBody{}, ErrDelivery
	}
	if _, listed := findDevice(newest.Devices, delivery.RecipientID); !listed && delivery.RecipientID != Recovery {
		return DeliveryBody{}, ErrDelivery
	}
	sender, listed := findDevice(newest.Devices, delivery.SenderID)
	if !listed {
		return DeliveryBody{}, ErrSigner
	}
	if signed.Cosig != "" {
		return DeliveryBody{}, ErrCosignature
	}
	if !verifyDeliverySignature(sender.SigPK, signed.Body, signed.Sig) {
		return DeliveryBody{}, ErrSignature
	}
	return delivery, nil
}

// PackageHashHex names a stored recovery package in the replacement of it.
func PackageHashHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// VerifyPackageReplacement checks the signature that lets a recovery package
// replace a stored one without a new entry. next is the body of a package that
// VerifyDelivery accepted for newest, senderID its sender, and replacesHex the
// PackageHashHex of the package it is to replace. Whether that one is stored is
// for the caller to compare.
func VerifyPackageReplacement(newest Entry, senderID, replacesHex string, next []byte, sigHex string) error {
	sender, listed := findDevice(newest.Devices, senderID)
	if !listed {
		return ErrSigner
	}
	scope, scopeErr := hex.DecodeString(newest.ScopeID)
	replaces, replacesErr := hex.DecodeString(replacesHex)
	// The message carries no lengths, so every part has to have its own.
	if scopeErr != nil || replacesErr != nil || len(scope) != idBytes || len(replaces) != hashBytes {
		return ErrMalformed
	}
	nextHash := sha256.Sum256(next)
	message := slices.Concat(scope, newest.Hash[:], replaces, nextHash[:])
	if !verifySignature(sender.SigPK, "ovumcy/v2/package-replace-sig", message, sigHex) {
		return ErrSignature
	}
	return nil
}

func (c *Chain) nextSeq() int64 {
	if c.newest == nil {
		return 0
	}
	return c.newest.Seq + 1
}

func (c *Chain) newestHash() string {
	if c.newest == nil {
		return strings.Repeat("0", 2*hashBytes)
	}
	return c.newest.HashHex()
}

func (c *Chain) advance(entry Entry) {
	for _, name := range recoveryNames(entry.EntryBody) {
		c.known[name] = struct{}{}
	}
	for _, device := range entry.Devices {
		for _, name := range identity(device) {
			c.known[name] = struct{}{}
		}
	}
	c.newest = &entry
}

// signerKey returns the key the entry must be signed with: the entry's own
// recovery key at genesis, otherwise a key of the newest stored entry.
func (c *Chain) signerKey(entry Entry) (string, error) {
	if c.newest == nil {
		if entry.Signer != Recovery {
			return "", ErrSigner
		}
		return entry.RecoverySigPK, nil
	}
	if entry.Signer == Recovery {
		return c.newest.RecoverySigPK, nil
	}
	device, listed := findDevice(c.newest.Devices, entry.Signer)
	if !listed {
		return "", ErrSigner
	}
	return device.SigPK, nil
}

func (c *Chain) checkContent(next EntryBody) error {
	if c.newest == nil {
		return c.checkGenesis(next)
	}
	return c.checkChanges(c.newest.EntryBody, next)
}

func (c *Chain) checkGenesis(first EntryBody) error {
	if first.Epoch != 1 || len(first.Devices) != 1 || first.Cosigner != nil {
		return ErrGenesis
	}
	if !usableSealingKey(first.RecoveryKEMPK) {
		return ErrUnusableKey
	}
	return c.checkAdded(first.Devices, first)
}

func (c *Chain) checkChanges(prev, next EntryBody) error {
	// A device that next no longer names has left. The others come first, in
	// order; what follows them is added.
	kept, relabelled := 0, false
	for _, device := range prev.Devices {
		if _, stays := findDevice(next.Devices, device.DeviceID); !stays {
			continue
		}
		if kept == len(next.Devices) || !slices.Equal(identity(next.Devices[kept]), identity(device)) {
			return ErrDevices
		}
		relabelled = relabelled || !bytes.Equal(next.Devices[kept].LabelCT, device.LabelCT)
		kept++
	}
	if len(next.Devices) == 0 {
		return ErrDevices
	}
	if next.Signer != Recovery {
		if _, listed := findDevice(next.Devices, next.Signer); !listed {
			return ErrSigner
		}
	}
	added, removes := next.Devices[kept:], kept < len(prev.Devices)
	if next.Seq >= firstOfLastPlaces && next.Signer != Recovery && (!removes || len(added) > 0) {
		return ErrLastPlaces
	}
	if err := c.checkAdded(added, next); err != nil {
		return err
	}

	newPhrase, err := c.checkRecoveryKeys(prev, next)
	if err != nil {
		return err
	}
	advanced := uint64(next.Epoch) == uint64(prev.Epoch)+1
	if !advanced && (next.Epoch != prev.Epoch || newPhrase || removes) {
		return ErrEpoch
	}
	if advanced == (next.EpochKeyCommit == prev.EpochKeyCommit) {
		return ErrEpochKey
	}
	if !advanced && !relabelled && len(added) == 0 {
		return ErrNoChange
	}
	return nil
}

// checkRecoveryKeys reports whether the entry changes the recovery keys. Both
// change or neither: recovery_key_id covers the sealing key alone, so a changed
// signing key on its own would go unnoticed. The new ones stand nowhere in the
// chain, so a replaced phrase never returns.
func (c *Chain) checkRecoveryKeys(prev, next EntryBody) (changed bool, err error) {
	changed = next.RecoverySigPK != prev.RecoverySigPK
	if changed == bytes.Equal(next.RecoveryKEMPK, prev.RecoveryKEMPK) {
		return false, ErrRecoveryKeys
	}
	if changed != (next.Cosigner != nil) {
		return false, ErrCosignature
	}
	if !changed {
		return false, nil
	}
	for _, name := range recoveryNames(next) {
		if _, known := c.known[name]; known {
			return false, ErrKnownRecovery
		}
	}
	if !usableSigningKey(next.RecoverySigPK) || !usableSealingKey(next.RecoveryKEMPK) {
		return false, ErrUnusableKey
	}
	return true, nil
}

// checkAdded checks the devices an entry adds. Their ids and keys must be new
// to the whole chain and no recovery keys of the entry itself, so neither a
// removed device nor its keys return and no two holders share a key. Every
// device passes that before any key is judged.
func (c *Chain) checkAdded(added []Device, entry EntryBody) error {
	inEntry := map[string]struct{}{}
	for _, name := range recoveryNames(entry) {
		inEntry[name] = struct{}{}
	}
	for _, device := range added {
		for _, name := range identity(device) {
			_, known := c.known[name]
			_, twice := inEntry[name]
			if known || twice {
				return ErrKnownDevice
			}
			inEntry[name] = struct{}{}
		}
	}
	for _, device := range added {
		if !usableSigningKey(device.SigPK) || !usableSealingKey(device.KEMPK) {
			return ErrUnusableKey
		}
	}
	return nil
}

// identity is what must never change, repeat or return: id and both keys.
func identity(device Device) []string {
	return append(keyNames(device.SigPK, device.KEMPK), "id:"+device.DeviceID)
}

func recoveryNames(entry EntryBody) []string {
	return keyNames(entry.RecoverySigPK, entry.RecoveryKEMPK)
}

// keyNames gives a key one name whoever holds it, a device or a phrase.
func keyNames(sigPK string, kemPK []byte) []string {
	kem := sha256.Sum256(kemPK)
	return []string{"sig:" + sigPK, "kem:" + string(kem[:])}
}

func findDevice(devices []Device, id string) (Device, bool) {
	index := slices.IndexFunc(devices, func(device Device) bool { return device.DeviceID == id })
	if index < 0 {
		return Device{}, false
	}
	return devices[index], true
}
