// Package pqidentity handles the separately enrolled ML-DSA-65 companion
// identities used for SSH-authorized sessions and relay registration.
package pqidentity

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"os"

	"github.com/nmaguiar/ntwire/internal/privatepath"
)

const SSH = "ntwire-ssh-auth-v2"
const Relay = "ntwire-relay-register-v2"

func Generate(path string) (string, error) {
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", err
	}
	raw := k.Bytes()
	defer clear(raw)
	if err := privatepath.WriteNewSecret(path, raw); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}
func Load(path string) (*mldsa.PrivateKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 33))
	defer clear(raw)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA65(), raw)
}
func Public(text string) (*mldsa.PublicKey, error) {
	if len(text) != base64.StdEncoding.EncodedLen(mldsa.MLDSA65PublicKeySize) {
		return nil, errors.New("invalid enrolled ML-DSA-65 public key")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(text)
	if err != nil {
		return nil, errors.New("invalid enrolled ML-DSA-65 public key")
	}
	return mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
}
func ID(k *mldsa.PublicKey) string {
	sum := sha256.Sum256(k.Bytes())
	return base64.RawStdEncoding.EncodeToString(sum[:])
}
func Sign(k *mldsa.PrivateKey, role string, payload []byte) (string, error) {
	sig, err := k.Sign(rand.Reader, payload, &mldsa.Options{Context: role})
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}
func Verify(enrolled, id, proof, role string, payload []byte) bool {
	if enrolled == "" {
		return id == "" && proof == ""
	}
	k, err := Public(enrolled)
	if err != nil || ID(k) != id || len(proof) != base64.StdEncoding.EncodedLen(mldsa.MLDSA65SignatureSize) {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(proof)
	return err == nil && len(sig) == mldsa.MLDSA65SignatureSize && mldsa.Verify(k, payload, sig, &mldsa.Options{Context: role}) == nil
}
