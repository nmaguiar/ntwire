package wgnet

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
)

// PresharedKey holds a nonzero WireGuard symmetric key. Use nil to preserve
// the key installed on an existing peer.
type PresharedKey struct{ key [32]byte }

func GeneratePresharedKey() *PresharedKey {
	var p PresharedKey
	for !p.Valid() {
		rand.Read(p.key[:])
	}
	return &p
}

func (p *PresharedKey) Valid() bool { return p != nil && p.key != [32]byte{} }

// Equal compares the optional PSK that would be installed for two peers.
func (p *PresharedKey) Equal(other *PresharedKey) bool {
	if p == nil || other == nil {
		return p == other
	}
	return subtle.ConstantTimeCompare(p.key[:], other.key[:]) == 1
}

func (p *PresharedKey) UnmarshalText(text []byte) error {
	var raw [32]byte
	if len(text) != base64.StdEncoding.EncodedLen(len(raw)) {
		return errors.New("expected a canonical nonzero 32-byte WireGuard preshared key")
	}
	// DecodeString tolerates embedded line breaks. The exact length and
	// decoded size together exclude them. Strict rejects nonzero padding bits.
	decoded, err := base64.StdEncoding.Strict().DecodeString(string(text))
	defer clear(decoded)
	if err != nil || len(decoded) != len(raw) {
		return errors.New("invalid WireGuard preshared key")
	}
	copy(raw[:], decoded)
	if raw == [32]byte{} {
		return errors.New("all-zero WireGuard preshared key is disabled")
	}
	p.key = raw
	return nil
}

// Bytes exposes secret material for backend installation and explicit provisioning.
func (p PresharedKey) Bytes() [32]byte               { return p.key }
func (p PresharedKey) Format(s fmt.State, verb rune) { fmt.Fprint(s, "[redacted]") }
func (p PresharedKey) MarshalText() ([]byte, error)  { return []byte("[redacted]"), nil }
func (p PresharedKey) ProvisioningText() string      { return base64.StdEncoding.EncodeToString(p.key[:]) }

// PresharedKeyFromBytes constructs a key from cryptographic key material.
func PresharedKeyFromBytes(raw [32]byte) (*PresharedKey, error) {
	if raw == [32]byte{} {
		return nil, errors.New("all-zero WireGuard preshared key is disabled")
	}
	return &PresharedKey{key: raw}, nil
}
