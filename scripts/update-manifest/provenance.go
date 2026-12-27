package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
)

// Keep release evidence separate from the updater wire format and signing domain.
const evidenceContext = "ntwire-release-provenance-v1"

func provenance(dir string, verify bool) error {
	raw, err := readBounded(filepath.Join(dir, "release-provenance.json"), 1<<20)
	if err != nil {
		return err
	}
	message := append([]byte(evidenceContext+"\x00"), raw...)
	options := &mldsa.Options{Context: evidenceContext}
	path := filepath.Join(dir, "release-provenance.sig")
	public := os.Getenv("NTWIRE_UPDATE_PUBLIC_KEY")
	if !verify {
		key, pq, _, err := signingKeys(os.Getenv("NTWIRE_UPDATE_SIGNING_KEY"), public)
		if err != nil {
			return err
		}
		defer clear(key)
		sig, err := pq.Sign(rand.Reader, message, options)
		if err != nil {
			return err
		}
		return os.WriteFile(path, append(ed25519.Sign(key, message), sig...), 0644)
	}
	keys, err := verificationKeys(public, os.Getenv("NTWIRE_UPDATE_PQ_PUBLIC_KEY"))
	if err != nil {
		return err
	}
	pqBytes, err := base64.StdEncoding.DecodeString(keys.PQKey)
	if err != nil {
		return err
	}
	pq, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pqBytes)
	if err != nil {
		return err
	}
	const size = ed25519.SignatureSize + mldsa.MLDSA65SignatureSize
	sig, err := readBounded(path, size)
	if err != nil {
		return err
	}
	if len(sig) != size || !ed25519.Verify(keys.Key, message, sig[:ed25519.SignatureSize]) ||
		mldsa.Verify(pq, message, sig[ed25519.SignatureSize:], options) != nil {
		return errors.New("invalid release provenance signatures")
	}
	return nil
}
