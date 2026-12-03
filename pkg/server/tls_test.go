package server

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRequiredOriginCertificateStartupAndReload(t *testing.T) {
	var cfg Config
	cfg.Security.PostQuantum.Mode = "required"
	cfg.TLS.Ephemeral = true
	if _, err := NewTLSManager(cfg); err == nil {
		t.Fatal("started without an inner identity")
	}
	auto := cfg
	auto.Security.PostQuantum.Mode = "auto"
	s := New(auto, nil)
	t.Cleanup(s.Close)
	noOrigin, err := NewTLSManager(auto)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTLSManager(noOrigin)
	if s.reload(cfg) || s.Config.Security.PostQuantum.Mode != "auto" {
		t.Fatal("accepted a required policy reload without an inner identity")
	}
	dir := t.TempDir()
	cfg.TLS.OriginKeyFile = filepath.Join(dir, "origin.key")
	if _, err := GenerateOriginIdentity(cfg.TLS.OriginKeyFile); err != nil {
		t.Fatal(err)
	}
	cfg.TLS.OriginCertFile = cfg.TLS.OriginKeyFile + ".crt"
	cfg.TLS.CertFile, cfg.TLS.KeyFile = cfg.TLS.OriginCertFile, cfg.TLS.OriginKeyFile
	if _, err := NewTLSManager(cfg); err == nil {
		t.Fatal("started with a shared inner and outer identity")
	}
	cfg.TLS.CertFile, cfg.TLS.KeyFile = "", ""
	manager, err := NewTLSManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	old := manager.cert.Load().inner
	leaf, err := x509.ParseCertificate(old.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	leaf.NotBefore = time.Now().Add(-2 * time.Hour)
	leaf.NotAfter = time.Now().Add(-time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, leaf.PublicKey, old.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.TLS.OriginCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := manager.reload(true); err == nil || manager.cert.Load().inner != old {
		t.Fatal("expired origin replaced the active certificate")
	}
	newKey := filepath.Join(dir, "replacement.key")
	newPin, err := GenerateOriginIdentity(newKey)
	if err != nil {
		t.Fatal(err)
	}
	for from, to := range map[string]string{newKey: cfg.TLS.OriginKeyFile, newKey + ".crt": cfg.TLS.OriginCertFile} {
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	if err := manager.reload(true); err != nil {
		t.Fatal(err)
	}
	pair, err := manager.innerCertificate(nil)
	if err != nil || certPin(pair) != newPin {
		t.Fatalf("replacement origin was not activated: %v", err)
	}
}

// genCertFiles writes a freshly generated self-signed cert/key PEM pair to
// dir and returns their paths. Each call produces distinct DER bytes (the
// certificate's random serial number differs), which lets tests tell two
// generated certificates apart.
func genCertFiles(t *testing.T, dir, name string) (certPath, keyPath string) {
	t.Helper()
	pair, err := generateSelfSigned()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	certPath = filepath.Join(dir, name+"-cert.pem")
	keyPath = filepath.Join(dir, name+"-key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestTLSManagerReloadsFileBackedCertificate(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := genCertFiles(t, dir, "first")

	cfg := Config{}
	cfg.TLS.CertFile = certPath
	cfg.TLS.KeyFile = keyPath
	m, err := NewTLSManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	before, err := m.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate a certificate renewal: write a new pair over the same paths.
	newCertPath, newKeyPath := genCertFiles(t, dir, "second")
	if err := os.Rename(newCertPath, certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(newKeyPath, keyPath); err != nil {
		t.Fatal(err)
	}

	if err := m.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	after, err := m.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(before.Certificate[0], after.Certificate[0]) {
		t.Fatal("expected Reload to swap in the renewed certificate")
	}
}

func TestTLSManagerReloadKeepsServingOldCertOnError(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := genCertFiles(t, dir, "only")

	cfg := Config{}
	cfg.TLS.CertFile = certPath
	cfg.TLS.KeyFile = keyPath
	m, err := NewTLSManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := m.getCertificate(nil)

	// Corrupt the key file so the next Reload fails to parse it.
	if err := os.WriteFile(keyPath, []byte("not a key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err == nil {
		t.Fatal("expected Reload to fail on a corrupted key file")
	}

	after, _ := m.getCertificate(nil)
	if !bytes.Equal(before.Certificate[0], after.Certificate[0]) {
		t.Fatal("a failed Reload should keep serving the previously loaded certificate")
	}
}

func TestTLSManagerSelfSignedNeverReloads(t *testing.T) {
	m, err := NewTLSManager(Config{})
	if err != nil {
		t.Fatal(err)
	}
	before, err := m.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Reload(); err != nil {
		t.Fatalf("Reload on a self-signed manager should be a no-op, got error: %v", err)
	}
	after, err := m.getCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if before != after {
		t.Fatal("self-signed certificate must never be swapped by Reload (it would break TOFU-pinned clients)")
	}
}

func TestTLSManagerPersistsSelfSignedCertificate(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{}
	cfg.TLS.StateDir = dir
	first, err := NewTLSManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewTLSManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if first.Fingerprint() != second.Fingerprint() {
		t.Fatal("persisted certificate fingerprint changed")
	}
	info, err := os.Stat(filepath.Join(dir, "selfsigned-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("key mode = %o, want 0600", info.Mode().Perm())
	}
}

// Confirm the manager actually plugs into tls.Config the way main.go uses it.
func TestTLSManagerConfigUsesGetCertificate(t *testing.T) {
	m, err := NewTLSManager(Config{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := m.Config()
	if cfg.GetCertificate == nil {
		t.Fatal("expected Config() to set GetCertificate")
	}
	if len(cfg.Certificates) != 0 {
		t.Fatal("expected Config() not to set a static Certificates list")
	}
	if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{}); err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
}
