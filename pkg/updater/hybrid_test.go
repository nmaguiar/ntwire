package updater

import (
	"crypto/mldsa"
	"encoding/base64"
	"path/filepath"
	"testing"
)

func TestHybridReleaseRequiresBothSignatures(t *testing.T) {
	c, r := signedRelease(t, []byte("archive"))
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	c.PQKey = base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	if _, err = c.VerifyRelease(r); err == nil {
		t.Fatal("accepted stripped signature")
	}
	r.PQSignature, err = SignPQManifest(r.Raw, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.VerifyRelease(r); err != nil {
		t.Fatal(err)
	}
	for _, part := range [][]byte{r.PQSignature[:1], r.PQSignature[len(r.PQSignature)-1:], r.Signature, r.Raw} {
		part[0] ^= 1
		if _, err = c.VerifyRelease(r); err == nil {
			t.Fatal("accepted modified evidence")
		}
		part[0] ^= 1
	}
	c.PQKey = "malformed"
	if _, err = c.VerifyRelease(r); err == nil {
		t.Fatal("invalid build anchor disabled hybrid verification")
	}
}

func TestInstalledHybridPolicySurvivesReplacement(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "ntwire")
	c, r := signedRelease(t, []byte("archive"))
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	if err := storeUpdateFloor(target, dir, updateFloor{Key: pub, Version: "3.0.0"}); err != nil {
		t.Fatal(err)
	}
	verifier, floor, err := c.withUpdateFloor(target)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyRelease(r); err == nil {
		t.Fatal("accepted stripped signature after replacement")
	}
	if floor.allow("2.0.0") == nil || floor.allow("3.0.0") != nil {
		t.Fatal("unexpected install version floor")
	}
	c.PQKey = "other"
	if _, _, err := c.withUpdateFloor(target); err == nil {
		t.Fatal("accepted implicit anchor change")
	}
}
