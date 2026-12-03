package updater

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// PQPublicKey is embedded by release builds. Any nonempty value requires
// hybrid verification, including when that value is malformed.
var PQPublicKey string

const PQSignatureFile = "update-manifest.mldsa65-v1.sig"
const maxPQSignature = 8192
const updateContext = "ntwire-client-update-manifest-v1"

func signatureHeader(key *mldsa.PublicKey) []byte {
	id := sha256.Sum256(key.Bytes())
	return []byte("ntwire-update-signature-v1 ML-DSA-65 " + hex.EncodeToString(id[:]) + "\n")
}

// SignPQManifest signs the distributed manifest bytes with a purpose-bound key.
func SignPQManifest(raw []byte, key *mldsa.PrivateKey) ([]byte, error) {
	if key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("expected an ML-DSA-65 signing key")
	}
	sig, err := key.Sign(rand.Reader, raw, &mldsa.Options{Context: updateContext})
	if err != nil {
		return nil, err
	}
	return append(signatureHeader(key.PublicKey()), sig...), nil
}

// VerifyRelease verifies all signatures required by this client's build.
func (c *Client) VerifyRelease(r *Release) (Manifest, error) {
	m, err := Verify(r.Raw, r.Signature, c.Key)
	if err != nil || c.PQKey == "" {
		return m, err
	}
	if len(r.PQSignature) > maxPQSignature {
		return Manifest{}, errors.New("oversized PQ signature")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(c.PQKey)
	if err != nil {
		return Manifest{}, errors.New("invalid PQ update trust anchor")
	}
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
	if err != nil {
		return Manifest{}, errors.New("invalid PQ update trust anchor")
	}
	sig, ok := bytes.CutPrefix(r.PQSignature, signatureHeader(pk))
	if !ok || len(sig) != mldsa.MLDSA65SignatureSize || mldsa.Verify(pk, r.Raw, sig, &mldsa.Options{Context: updateContext}) != nil {
		return Manifest{}, errors.New("missing or invalid ML-DSA-65 update signature")
	}
	return m, nil
}
