package server

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"time"

	"github.com/nmaguiar/ntwire/internal/privatepath"
)

// GenerateOriginIdentity provisions a certificate for clients that pin the
// inner ntwire endpoint. Public browser-facing identities have a separate
// lifecycle. Neither output may overwrite an existing file.
func GenerateOriginIdentity(keyPath string) (string, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "ntwire origin"}, NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(1, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return "", err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	defer clear(pkcs8)
	secret := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	defer clear(secret)
	if err := privatepath.WriteNewSecret(keyPath, secret); err != nil {
		return "", err
	}
	if err := privatepath.WriteNewSecret(keyPath+".crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		os.Remove(keyPath)
		return "", err
	}
	return certPin(&tls.Certificate{Certificate: [][]byte{der}}), nil
}

func (m *TLSManager) loadOrigin() (*tls.Certificate, error) {
	if m.originCertFile == "" && m.originKeyFile == "" {
		return nil, nil
	}
	pair, err := tls.LoadX509KeyPair(m.originCertFile, m.originKeyFile)
	if err != nil {
		return nil, err
	}
	key, ok := pair.PrivateKey.(*mldsa.PrivateKey)
	if !ok || key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, errors.New("inner origin identity requires ML-DSA-65")
	}
	return &pair, nil
}
