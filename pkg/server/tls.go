package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/nmaguiar/ntwire/internal/tlspolicy"
)

type certificateSet struct{ outer, inner *tls.Certificate }
type TLSManager struct {
	originCertFile, originKeyFile string
	certFile, keyFile             string
	selfSigned                    bool
	cert                          atomic.Pointer[certificateSet]
}

func NewTLSManager(c Config) (*TLSManager, error) {
	m := &TLSManager{certFile: c.TLS.CertFile, keyFile: c.TLS.KeyFile, originCertFile: c.TLS.OriginCertFile, originKeyFile: c.TLS.OriginKeyFile}
	inner, err := m.loadOrigin()
	if err != nil {
		return nil, err
	}
	if c.TLS.CertFile != "" || c.TLS.KeyFile != "" {
		pair, err := tls.LoadX509KeyPair(c.TLS.CertFile, c.TLS.KeyFile)
		if err != nil {
			return nil, err
		}
		if err := m.setCertificates(&certificateSet{outer: &pair, inner: inner}, c.Security.PostQuantum.Mode == "required"); err != nil {
			return nil, err
		}
		return m, nil
	}
	m.selfSigned = true
	var pair tls.Certificate
	if c.TLS.Ephemeral || c.TLS.StateDir == "" {
		pair, err = generateSelfSigned()
	} else {
		pair, err = loadOrCreateSelfSigned(c.TLS.StateDir)
		if err != nil {
			slog.Warn("cannot persist self-signed TLS certificate; using ephemeral certificate", "dir", c.TLS.StateDir, "error", err)
			pair, err = generateSelfSigned()
		}
	}
	if err != nil {
		return nil, err
	}
	if err := m.setCertificates(&certificateSet{outer: &pair, inner: inner}, c.Security.PostQuantum.Mode == "required"); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *TLSManager) Config() *tls.Config {
	return &tls.Config{CurvePreferences: tlspolicy.Groups(), MinVersion: tls.VersionTLS13, GetCertificate: m.getCertificate}
}
func (m *TLSManager) getCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.cert.Load().outer, nil
}
func (m *TLSManager) innerCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	set := m.cert.Load()
	if err := set.validateOrigin(); err != nil {
		return nil, err
	}
	return set.inner, nil
}

func (set *certificateSet) validateOrigin() error {
	if set.inner == nil {
		return errors.New("independent origin requires tls.origin_cert_file and tls.origin_key_file")
	}
	origin, err := x509.ParseCertificate(set.inner.Certificate[0])
	if err != nil {
		return err
	}
	outer, err := x509.ParseCertificate(set.outer.Certificate[0])
	if err != nil {
		return err
	}
	if bytes.Equal(origin.RawSubjectPublicKeyInfo, outer.RawSubjectPublicKeyInfo) {
		return errors.New("inner origin and outer TLS must use distinct keys")
	}
	now := time.Now()
	if now.Before(origin.NotBefore) || now.After(origin.NotAfter) {
		return errors.New("inner origin TLS certificate is outside its validity interval")
	}
	return nil
}

func (m *TLSManager) setCertificates(set *certificateSet, required bool) error {
	if required || set.inner != nil {
		if err := set.validateOrigin(); err != nil {
			return err
		}
	}
	m.cert.Store(set)
	return nil
}

func (m *TLSManager) Reload() error {
	return m.reload(false)
}

func (m *TLSManager) reload(required bool) error {
	inner, err := m.loadOrigin()
	if err != nil {
		return err
	}
	outer := m.cert.Load().outer
	if !m.selfSigned {
		pair, err := tls.LoadX509KeyPair(m.certFile, m.keyFile)
		if err != nil {
			return err
		}
		outer = &pair
	}
	return m.setCertificates(&certificateSet{outer: outer, inner: inner}, required)
}
func (m *TLSManager) Fingerprint() string { return certPin(m.cert.Load().outer) }
func certPin(pair *tls.Certificate) string {
	if pair == nil || len(pair.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(pair.Certificate[0])
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

func loadOrCreateSelfSigned(dir string) (tls.Certificate, error) {
	certPath, keyPath := filepath.Join(dir, "selfsigned-cert.pem"), filepath.Join(dir, "selfsigned-key.pem")
	if pair, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil && len(pair.Certificate) > 0 {
		cert, parseErr := x509.ParseCertificate(pair.Certificate[0])
		if parseErr == nil && time.Until(cert.NotAfter) > 30*24*time.Hour {
			return pair, nil
		}
		slog.Warn("stored self-signed TLS certificate is expiring or invalid; regenerating", "dir", dir)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return tls.Certificate{}, err
	}
	pair, err := generateSelfSigned()
	if err != nil {
		return tls.Certificate{}, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err = atomicWrite(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600); err != nil {
		return tls.Certificate{}, err
	}
	if err = atomicWrite(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600); err != nil {
		return tls.Certificate{}, err
	}
	return pair, nil
}

func atomicWrite(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ntwire-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}

func generateSelfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	host, _ := os.Hostname()
	dns := []string{"localhost"}
	if host != "" {
		dns = append(dns, host)
	}
	t := x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "ntwire"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: dns, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}
	b, err := x509.CreateCertificate(rand.Reader, &t, &t, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair, err := tls.X509KeyPair(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create self-signed TLS pair: %w", err)
	}
	return pair, nil
}
