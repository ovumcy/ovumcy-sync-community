package opaque

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// ErrServerName: the name of the server is empty or not in its one form.
var ErrServerName = errors.New("opaque: server name not valid")

// maxServerName is above the length of a DNS name.
const maxServerName = 255

// ServerName is the name of the server that the app connected to, in the form in
// which both sides compute with it: a lower-case ASCII name, an IPv4 address, or
// an IPv6 address in brackets, without a port and without a final dot. Whether
// the name is one of the server's own is for the caller to check.
type ServerName string

// ParseServerName takes a name only in its one form, as the app sends it.
func ParseServerName(text string) (ServerName, error) {
	name, err := CanonicalServerName(text)
	if err != nil || string(name) != text {
		return "", ErrServerName
	}
	return name, nil
}

// CanonicalServerName gives the one form of a host that somebody typed: in any
// case, with a final dot, an IPv6 address in any spelling and without brackets.
func CanonicalServerName(host string) (ServerName, error) {
	address := host
	inner, bracketed := strings.CutPrefix(host, "[")
	if bracketed {
		var closed bool
		if address, closed = strings.CutSuffix(inner, "]"); !closed {
			return "", ErrServerName
		}
	}
	if ip, err := netip.ParseAddr(address); err == nil && ip.Is6() {
		if ip.Zone() != "" {
			return "", ErrServerName
		}
		return ServerName("[" + formatIPv6(ip) + "]"), nil
	}
	name := strings.TrimSuffix(host, ".")
	if bracketed || len(name) > maxServerName {
		return "", ErrServerName
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || strings.ContainsFunc(label, notInName) {
			return "", ErrServerName
		}
	}
	return ServerName(strings.ToLower(name)), nil
}

func notInName(r rune) bool {
	lower := r | 0x20
	return (lower < 'a' || lower > 'z') && (r < '0' || r > '9') && r != '-' && r != '_'
}

// formatIPv6 writes an address as the URL standard does: like Go, but for an
// IPv4 address inside, which has no dots there.
func formatIPv6(ip netip.Addr) string {
	if !ip.Is4In6() {
		return ip.String()
	}
	raw := ip.As16()
	return fmt.Sprintf("::ffff:%x:%x", uint16(raw[12])<<8|uint16(raw[13]), uint16(raw[14])<<8|uint16(raw[15]))
}
