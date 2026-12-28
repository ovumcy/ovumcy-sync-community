package registry

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
)

// One error per broken rule. None carries a value from the entry.
var (
	ErrChainFull    = errors.New("registry: chain is full")
	ErrScope        = errors.New("registry: another scope_id")
	ErrSequence     = errors.New("registry: seq or prev does not follow the newest entry")
	ErrGenesis      = errors.New("registry: invalid first entry")
	ErrSigner       = errors.New("registry: signer may not sign this object")
	ErrSignature    = errors.New("registry: invalid signature")
	ErrCosignature  = errors.New("registry: missing, unexpected or invalid co-signature")
	ErrUnusableKey  = errors.New("registry: unusable public key")
	ErrDevices      = errors.New("registry: device list changed in a way no entry may")
	ErrRevoked      = errors.New("registry: revoked list changed in a way no entry may")
	ErrKnownDevice  = errors.New("registry: added device id or key was listed before")
	ErrRecoveryKeys = errors.New("registry: only one of the two recovery keys changed")
	ErrEpoch        = errors.New("registry: epoch must stay or advance by one, and advance on a removal or phrase change")
	ErrNoChange     = errors.New("registry: entry changes nothing")
	ErrStoredChain  = errors.New("registry: stored chain is damaged")
	ErrDelivery     = errors.New("registry: delivery does not belong to the newest entry")
)

// Chain is what a new entry is judged against: the newest entry, and every
// device id and device key any entry ever listed.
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
// entry leaves the chain as it was.
func (c *Chain) Append(signed Signed) (Entry, error) {
	entry, err := ParseEntry(signed.Body)
	if err != nil {
		return Entry{}, err
	}
	if entry.Seq >= MaxChainEntries {
		return Entry{}, ErrChainFull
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
	if first.Epoch != 1 || len(first.Devices) != 1 || len(first.Revoked) != 0 || first.Cosigner != nil {
		return ErrGenesis
	}
	if !usableSealingKey(first.RecoveryKEMPK) {
		return ErrUnusableKey
	}
	return c.checkAdded(first.Seq, first.Devices)
}

func (c *Chain) checkChanges(prev, next EntryBody) error {
	if len(next.Revoked) < len(prev.Revoked) || !slices.Equal(next.Revoked[:len(prev.Revoked)], prev.Revoked) {
		return ErrRevoked
	}
	revoked := next.Revoked[len(prev.Revoked):]

	// Devices that stay keep their order and come first.
	kept, relabelled := 0, false
	for _, device := range prev.Devices {
		if kept < len(next.Devices) && next.Devices[kept].DeviceID == device.DeviceID {
			now := next.Devices[kept]
			if now.AddedSeq != device.AddedSeq || !slices.Equal(identity(now), identity(device)) {
				return ErrDevices
			}
			relabelled = relabelled || !bytes.Equal(now.LabelCT, device.LabelCT)
			kept++
			continue
		}
		if !slices.Contains(revoked, device.DeviceID) {
			return ErrDevices
		}
	}
	// Every device that left is in revoked; equal counts mean nothing else is.
	if len(revoked) != len(prev.Devices)-kept {
		return ErrRevoked
	}
	if len(next.Devices) == 0 {
		return ErrDevices
	}
	if next.Signer != Recovery {
		if _, listed := findDevice(next.Devices, next.Signer); !listed {
			return ErrSigner
		}
	}
	added := next.Devices[kept:]
	if err := c.checkAdded(next.Seq, added); err != nil {
		return err
	}

	newPhrase, err := checkRecoveryKeys(prev, next)
	if err != nil {
		return err
	}
	advanced := uint64(next.Epoch) == uint64(prev.Epoch)+1
	if !advanced && (next.Epoch != prev.Epoch || newPhrase || len(revoked) > 0) {
		return ErrEpoch
	}
	if !advanced && !relabelled && len(added) == 0 {
		return ErrNoChange
	}
	return nil
}

// checkRecoveryKeys reports whether the entry changes the recovery keys. Both
// change or neither: recovery_key_id covers the sealing key alone, so a changed
// signing key on its own would go unnoticed.
func checkRecoveryKeys(prev, next EntryBody) (changed bool, err error) {
	changed = next.RecoverySigPK != prev.RecoverySigPK
	if changed == bytes.Equal(next.RecoveryKEMPK, prev.RecoveryKEMPK) {
		return false, ErrRecoveryKeys
	}
	if changed != (next.Cosigner != nil) {
		return false, ErrCosignature
	}
	if changed && (!usableSigningKey(next.RecoverySigPK) || !usableSealingKey(next.RecoveryKEMPK)) {
		return false, ErrUnusableKey
	}
	return changed, nil
}

// checkAdded checks the devices an entry adds. Their ids and keys must be new
// to the whole chain, so neither a revoked device nor its keys return and no
// two devices share a key.
func (c *Chain) checkAdded(seq int64, added []Device) error {
	inEntry := map[string]struct{}{}
	for _, device := range added {
		if device.AddedSeq != seq {
			return ErrDevices
		}
		for _, name := range identity(device) {
			_, listedBefore := c.known[name]
			_, twice := inEntry[name]
			if listedBefore || twice {
				return ErrKnownDevice
			}
			inEntry[name] = struct{}{}
		}
		if !usableSigningKey(device.SigPK) || !usableSealingKey(device.KEMPK) {
			return ErrUnusableKey
		}
	}
	return nil
}

// identity is what must never change, repeat or return: id and both keys.
func identity(device Device) []string {
	kem := sha256.Sum256(device.KEMPK)
	return []string{"id:" + device.DeviceID, "sig:" + device.SigPK, "kem:" + string(kem[:])}
}

func findDevice(devices []Device, id string) (Device, bool) {
	index := slices.IndexFunc(devices, func(device Device) bool { return device.DeviceID == id })
	if index < 0 {
		return Device{}, false
	}
	return devices[index], true
}
