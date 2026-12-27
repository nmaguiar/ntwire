package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/nmaguiar/ntwire/pkg/updater"
)

func TestSignRequiresCompleteArchivesAndMatchingKey(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	private := base64.StdEncoding.EncodeToString(key)
	public := base64.StdEncoding.EncodeToString(pub)
	pq, e := mldsa.GenerateKey(mldsa.MLDSA65())
	if e != nil {
		t.Fatal(e)
	}
	t.Setenv("NTWIRE_UPDATE_SIGNING_KEY", private)
	t.Setenv("NTWIRE_UPDATE_PQ_SIGNING_KEY", base64.StdEncoding.EncodeToString(pq.Bytes()))
	t.Setenv("NTWIRE_UPDATE_PQ_PUBLIC_KEY", base64.StdEncoding.EncodeToString(pq.PublicKey().Bytes()))
	t.Setenv("NTWIRE_UPDATE_PUBLIC_KEY", public)
	dir := t.TempDir()
	if e := sign("1.2.3", dir, private, public); e == nil {
		t.Fatal("signed incomplete release")
	}
	for _, p := range []string{"ntwire", "ntwire-gui"} {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			for _, arch := range []string{"amd64", "arm64"} {
				name, e := updater.AssetName(p, "1.2.3", goos, arch)
				if e == nil {
					os.WriteFile(filepath.Join(dir, name), []byte("fixture archive"), 0600)
				}
			}
		}
	}
	if e := sign("1.2.3", dir, private, "wrong key"); e == nil {
		t.Fatal("signed with mismatched public key")
	}
	for _, name := range []string{"NTWIRE_UPDATE_SIGNING_KEY", "NTWIRE_UPDATE_PUBLIC_KEY", "NTWIRE_UPDATE_PQ_SIGNING_KEY", "NTWIRE_UPDATE_PQ_PUBLIC_KEY"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "")
			if _, _, _, err := signingKeys(os.Getenv("NTWIRE_UPDATE_SIGNING_KEY"), os.Getenv("NTWIRE_UPDATE_PUBLIC_KEY")); err == nil {
				t.Fatal("accepted missing signing configuration")
			}
		})
	}
	t.Run("mismatched PQ seed", func(t *testing.T) {
		other, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("NTWIRE_UPDATE_PQ_SIGNING_KEY", base64.StdEncoding.EncodeToString(other.Bytes()))
		if _, _, _, err := signingKeys(private, public); err == nil {
			t.Fatal("accepted unrelated PQ private key")
		}
	})
	if e := sign("1.2.3", dir, private, public); e != nil {
		t.Fatal(e)
	}
	if err := verifyPublished(dir, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, updater.PQSignatureFile)); err != nil {
		t.Fatal(err)
	}
	if err := verifyPublished(dir, "1.2.3"); err == nil {
		t.Fatal("promoted a release without its PQ signature")
	}
	b, _ := os.ReadFile(filepath.Join(dir, "update-manifest.json"))
	encoded, _ := os.ReadFile(filepath.Join(dir, "update-manifest.sig"))
	sig, e := base64.StdEncoding.DecodeString(string(encoded))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = updater.Verify(b, sig, pub); e != nil {
		t.Fatal(e)
	}
}

func TestProvenanceRequiresBothSignatures(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NTWIRE_UPDATE_PUBLIC_KEY", base64.StdEncoding.EncodeToString(pub))
	t.Setenv("NTWIRE_UPDATE_SIGNING_KEY", base64.StdEncoding.EncodeToString(key))
	t.Setenv("NTWIRE_UPDATE_PQ_PUBLIC_KEY", base64.StdEncoding.EncodeToString(pq.PublicKey().Bytes()))
	t.Setenv("NTWIRE_UPDATE_PQ_SIGNING_KEY", base64.StdEncoding.EncodeToString(pq.Bytes()))
	dir := t.TempDir()
	path := filepath.Join(dir, "release-provenance.json")
	if err := os.WriteFile(path, []byte(`{"tag":"v1.2.3"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := provenance(dir, false); err != nil {
		t.Fatal(err)
	}
	if err := provenance(dir, true); err != nil {
		t.Fatal(err)
	}
	sigPath := filepath.Join(dir, "release-provenance.sig")
	sig, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, offset := range []int{0, ed25519.SignatureSize} {
		sig[offset] ^= 1
		if err := os.WriteFile(sigPath, sig, 0600); err != nil {
			t.Fatal(err)
		}
		if err := provenance(dir, true); err == nil {
			t.Fatalf("accepted corrupted signature at offset %d", offset)
		}
		sig[offset] ^= 1
	}
}
