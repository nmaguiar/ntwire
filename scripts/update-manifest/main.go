// Command update-manifest signs the complete set of client release archives.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/nmaguiar/ntwire/internal/privatepath"
	"github.com/nmaguiar/ntwire/pkg/updater"
)

func main() {
	version := flag.String("version", "", "stable release version")
	dir := flag.String("dir", "dist", "directory containing all published client archives")
	generate := flag.String("generate-key", "", "create a private signing key at this path and print only its public key")
	generatePQ := flag.String("generate-pq-key", "", "create a private ML-DSA-65 seed file and print its public key")
	verifyDir := flag.Bool("verify", false, "verify signatures and all signed archives in dir")
	checkKeys := flag.Bool("check-signing-config", false, "validate both update signing key pairs")
	evidence := flag.Bool("provenance", false, "sign or verify separate release provenance")
	flag.Parse()
	if *evidence {
		if err := provenance(*dir, *verifyDir); err != nil {
			fail(err)
		}
		return
	}
	if *checkKeys {
		keys, _, _, err := signingKeys(os.Getenv("NTWIRE_UPDATE_SIGNING_KEY"), os.Getenv("NTWIRE_UPDATE_PUBLIC_KEY"))
		clear(keys)
		if err != nil {
			fail(err)
		}
		return
	}
	if *verifyDir {
		if err := verifyPublished(*dir, *version); err != nil {
			fail(err)
		}
		return
	}
	if *generatePQ != "" {
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			fail(err)
		}
		if err := privatepath.WriteNewSecret(*generatePQ, []byte(base64.StdEncoding.EncodeToString(key.Bytes())+"\n")); err != nil {
			fail(err)
		}
		fmt.Println(base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
		return
	}
	if *generate != "" {
		pub, key, e := ed25519.GenerateKey(rand.Reader)
		if e == nil {
			e = privatepath.WriteNewSecret(*generate, []byte(base64.StdEncoding.EncodeToString(key)+"\n"))
		}
		if e != nil {
			fail(e)
		}
		fmt.Println(base64.StdEncoding.EncodeToString(pub))
		return
	}
	if e := sign(*version, *dir, os.Getenv("NTWIRE_UPDATE_SIGNING_KEY"), os.Getenv("NTWIRE_UPDATE_PUBLIC_KEY")); e != nil {
		fail(e)
	}
}
func fail(e error) { fmt.Fprintln(os.Stderr, "update manifest:", e); os.Exit(1) }
func verificationKeys(public, pqPublic string) (updater.Client, error) {
	pub, err := base64.StdEncoding.Strict().DecodeString(public)
	if err != nil || len(pub) != ed25519.PublicKeySize || base64.StdEncoding.EncodeToString(pub) != public {
		return updater.Client{}, errors.New("NTWIRE_UPDATE_PUBLIC_KEY must contain a base64 Ed25519 public key")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(pqPublic)
	if err != nil || len(raw) != mldsa.MLDSA65PublicKeySize || base64.StdEncoding.EncodeToString(raw) != pqPublic {
		return updater.Client{}, errors.New("NTWIRE_UPDATE_PQ_PUBLIC_KEY must contain a base64 ML-DSA-65 public key")
	}
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw); err != nil {
		return updater.Client{}, errors.New("NTWIRE_UPDATE_PQ_PUBLIC_KEY is not a valid ML-DSA-65 public key")
	}
	return updater.Client{Key: pub, PQKey: pqPublic}, nil
}

func signingKeys(encoded, public string) (ed25519.PrivateKey, *mldsa.PrivateKey, updater.Client, error) {
	verifier, err := verificationKeys(public, os.Getenv("NTWIRE_UPDATE_PQ_PUBLIC_KEY"))
	if err != nil {
		return nil, nil, verifier, err
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(encoded)
	defer clear(raw)
	if err != nil || len(raw) != ed25519.PrivateKeySize || len(encoded) != base64.StdEncoding.EncodedLen(ed25519.PrivateKeySize) {
		return nil, nil, verifier, errors.New("NTWIRE_UPDATE_SIGNING_KEY must contain a base64 Ed25519 private key")
	}
	key := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
	if subtle.ConstantTimeCompare(key, raw) != 1 || !key.Public().(ed25519.PublicKey).Equal(verifier.Key) {
		clear(key)
		return nil, nil, verifier, errors.New("NTWIRE_UPDATE_SIGNING_KEY does not match NTWIRE_UPDATE_PUBLIC_KEY")
	}
	encodedPQ := os.Getenv("NTWIRE_UPDATE_PQ_SIGNING_KEY")
	seed, err := base64.StdEncoding.Strict().DecodeString(encodedPQ)
	defer clear(seed)
	if err != nil || len(seed) != 32 || len(encodedPQ) != base64.StdEncoding.EncodedLen(32) {
		clear(key)
		return nil, nil, verifier, errors.New("NTWIRE_UPDATE_PQ_SIGNING_KEY must contain a base64 ML-DSA-65 seed")
	}
	pq, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil || base64.StdEncoding.EncodeToString(pq.PublicKey().Bytes()) != verifier.PQKey {
		clear(key)
		return nil, nil, verifier, errors.New("NTWIRE_UPDATE_PQ_SIGNING_KEY does not match NTWIRE_UPDATE_PQ_PUBLIC_KEY")
	}
	return key, pq, verifier, nil
}

func sign(version, dir, encoded, public string) error {
	key, pq, verifier, err := signingKeys(encoded, public)
	if err != nil {
		return err
	}
	defer clear(key)
	m := updater.Manifest{Version: version}
	for _, p := range []string{"ntwire", "ntwire-gui"} {
		for _, goos := range []string{"linux", "darwin", "windows"} {
			for _, arch := range []string{"amd64", "arm64"} {
				name, e := updater.AssetName(p, version, goos, arch)
				if e != nil {
					continue
				}
				f, e := os.Open(filepath.Join(dir, name))
				if e != nil {
					return e
				}
				h := sha256.New()
				n, e := io.Copy(h, f)
				f.Close()
				if e != nil {
					return e
				}
				m.Assets = append(m.Assets, updater.Asset{Product: p, OS: goos, Arch: arch, Name: name, Size: n, SHA256: hex.EncodeToString(h.Sum(nil))})
			}
		}
	}
	b, e := json.MarshalIndent(m, "", "  ")
	if e != nil {
		return e
	}
	signature := ed25519.Sign(key, b)
	companion, err := updater.SignPQManifest(b, pq)
	if err != nil {
		return err
	}
	if _, err = verifier.VerifyRelease(&updater.Release{Raw: b, Signature: signature, PQSignature: companion}); err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(dir, updater.PQSignatureFile), companion, 0644); err != nil {
		return err
	}
	if e = os.WriteFile(filepath.Join(dir, "update-manifest.json"), b, 0644); e != nil {
		return e
	}
	return os.WriteFile(filepath.Join(dir, "update-manifest.sig"), []byte(base64.StdEncoding.EncodeToString(signature)+"\n"), 0644)
}

func verifyPublished(dir, version string) error {
	c, err := verificationKeys(os.Getenv("NTWIRE_UPDATE_PUBLIC_KEY"), os.Getenv("NTWIRE_UPDATE_PQ_PUBLIC_KEY"))
	if err != nil {
		return err
	}
	var r updater.Release
	if r.Raw, err = readBounded(filepath.Join(dir, "update-manifest.json"), 2<<20); err != nil {
		return err
	}
	text, err := readBounded(filepath.Join(dir, "update-manifest.sig"), 1024)
	if err != nil {
		return err
	}
	if r.Signature, err = base64.StdEncoding.DecodeString(string(text)); err != nil {
		return err
	}
	if r.PQSignature, err = readBounded(filepath.Join(dir, updater.PQSignatureFile), 8192); err != nil {
		return err
	}
	m, err := c.VerifyRelease(&r)
	if err != nil {
		return err
	}
	if m.Version != version {
		return errors.New("signed manifest version differs from release tag")
	}
	for _, asset := range m.Assets {
		r.Asset = asset
		if err = c.VerifyArchive(&r, filepath.Join(dir, asset.Name)); err != nil {
			return err
		}
	}
	return nil
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("release metadata exceeds size limit")
	}
	return b, err
}
