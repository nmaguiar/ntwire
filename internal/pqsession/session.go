// Package pqsession binds managed WireGuard keys to a completed hybrid TLS
// handshake. Certificate trust and authorization are checked by the callers.
package pqsession

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/nmaguiar/ntwire/pkg/wgnet"
)

const Suite = "pq-wg-exporter-v1"
const Header = "Ntwire-Key-Confirmation"

func Eligible(cs *tls.ConnectionState) bool {
	if cs == nil || cs.Version != tls.VersionTLS13 || !cs.HandshakeComplete || cs.DidResume {
		return false
	}
	switch cs.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	}
	return false
}

func fields(values ...string) []byte {
	var b []byte
	for _, v := range values {
		b = binary.BigEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	return b
}

func clientProof(cs *tls.ConnectionState, path string, body []byte) ([]byte, error) {
	if !Eligible(cs) {
		return nil, errors.New("fresh hybrid TLS 1.3 handshake required")
	}
	sum := sha256.Sum256(body)
	return cs.ExportKeyingMaterial("EXPORTER-ntwire-client-auth-v1", fields(Suite, path, string(sum[:])), 32)
}

func ClientProof(cs *tls.ConnectionState, path string, body []byte) (string, error) {
	proof, err := clientProof(cs, path, body)
	if err != nil {
		return "", err
	}
	defer clear(proof)
	return base64.RawStdEncoding.EncodeToString(proof), nil
}

func VerifyClient(cs *tls.ConnectionState, path string, body []byte, encoded string) bool {
	proof, err := clientProof(cs, path, body)
	defer clear(proof)
	return err == nil && verify(proof, encoded)
}
func verify(expected []byte, encoded string) bool {
	if len(encoded) != base64.RawStdEncoding.EncodedLen(len(expected)) {
		return false
	}
	got, err := base64.RawStdEncoding.Strict().DecodeString(encoded)
	return err == nil && hmac.Equal(got, expected)
}

type Scope struct {
	Session, Principal, Method, ClientKey, ServerKey, Lane string
	ClientPolicy, ServerPolicy                             string
	Capabilities                                           []string
	// PinnedOrigin is locally verified channel metadata, outside the shared KDF.
	PinnedOrigin bool
}

type Keys struct {
	root                  [32]byte
	group                 string
	peerIdentityAlgorithm string
	at                    time.Time
	pinnedOrigin          bool
}

func (k *Keys) PeerIdentityAlgorithm() string { return k.peerIdentityAlgorithm }
func (k *Keys) Group() string                 { return k.group }
func (k *Keys) EstablishedAt() time.Time      { return k.at }
func (k *Keys) PinnedOrigin() bool            { return k.pinnedOrigin }

const MaxKeyAge = 1 * time.Hour

// RenewalTTL never extends a root past its original lifetime. The final
// minute is reserved for reauthentication on a new hybrid TLS connection.
func (k *Keys) RenewalTTL(now time.Time, requested time.Duration) (time.Duration, bool) {
	remaining := k.at.Add(MaxKeyAge).Sub(now)
	return min(requested, remaining), remaining > time.Minute
}

func (Keys) Format(s fmt.State, verb rune) { fmt.Fprint(s, "[redacted]") }

func Establish(cs *tls.ConnectionState, s Scope) (*Keys, string, error) {
	if !ManagedPolicy(s.ClientPolicy) || !ManagedPolicy(s.ServerPolicy) || !Eligible(cs) || s.Session == "" || s.Principal == "" || s.Method == "" || s.ClientKey == "" || s.ServerKey == "" || s.Lane == "" {
		return nil, "", errors.New("invalid managed WireGuard key context")
	}
	caps := slices.Clone(s.Capabilities)
	slices.Sort(caps)
	context := fields(Suite, cs.CurveID.String(), s.ClientPolicy, s.ServerPolicy, s.Session, s.Principal, s.Method, s.ClientKey, s.ServerKey, s.Lane, "1", string(fields(caps...)))
	b, err := cs.ExportKeyingMaterial("EXPORTER-ntwire-session-root-v1", context, 32)
	if err != nil {
		return nil, "", err
	}
	defer clear(b)
	proof, err := cs.ExportKeyingMaterial("EXPORTER-ntwire-server-confirm-v1", context, 32)
	if err != nil {
		return nil, "", err
	}
	defer clear(proof)
	keys := &Keys{root: [32]byte(b), group: cs.CurveID.String(), at: time.Now(), pinnedOrigin: s.PinnedOrigin}
	if len(cs.PeerCertificates) != 0 {
		keys.peerIdentityAlgorithm = cs.PeerCertificates[0].PublicKeyAlgorithm.String()
	}
	return keys, base64.RawStdEncoding.EncodeToString(proof), nil
}

func (k *Keys) Peer(lane, public string) (*wgnet.PresharedKey, error) {
	if k == nil || lane == "" || public == "" {
		return nil, errors.New("missing managed WireGuard key context")
	}
	b, err := hkdf.Key(sha256.New, k.root[:], nil, string(fields("ntwire-wg-psk-v1", lane, public)), 32)
	if err != nil {
		return nil, err
	}
	defer clear(b)
	return wgnet.PresharedKeyFromBytes([32]byte(b))
}

// LaneProof authorizes a particular lane mutation even if the outer carrier
// exposes the session bearer at an ingress. The mutation handler checks the
// existing ownership, request-id replay window and authorization generation.
func (k *Keys) LaneProof(id string, generation uint64, peer, retire string) string {
	h := hmac.New(sha256.New, k.root[:])
	h.Write(fields("ntwire-lane-mutation-v1", id, string(binary.BigEndian.AppendUint64(nil, generation)), peer, retire))
	return base64.RawStdEncoding.EncodeToString(h.Sum(nil))
}

// SSHBinding commits a signed SSH request to this one TLS handshake.
func SSHBinding(cs *tls.ConnectionState, nonce, key string) (string, error) {
	if !Eligible(cs) {
		return "", errors.New("fresh hybrid TLS 1.3 required")
	}
	b, err := cs.ExportKeyingMaterial("EXPORTER-ntwire-ssh-binding-v1", fields(nonce, key), 32)
	defer clear(b)
	return base64.RawStdEncoding.EncodeToString(b), err
}

func ManagedPolicy(mode string) bool { return mode == "auto" || mode == "required" }
func EffectivePolicy(mode string) string {
	if mode == "" {
		return "auto"
	}
	return mode
}

const RenewalHeader = "Ntwire-Renewal-Confirmation"
const RenewalRequest = "ntwire-renew-request-v1"
const RenewalResponse = "ntwire-renew-response-v1"

// RenewalProof binds the authorized state change to its single-use bearer.
// The bearer selects the transaction. Only the authenticated session root
// can authorize it or confirm the server's new grants.
func (k *Keys) RenewalProof(role, token string, payload []byte) string {
	digest := sha256.Sum256(payload)
	h := hmac.New(sha256.New, k.root[:])
	h.Write(fields(role, token, string(digest[:])))
	return base64.RawStdEncoding.EncodeToString(h.Sum(nil))
}
