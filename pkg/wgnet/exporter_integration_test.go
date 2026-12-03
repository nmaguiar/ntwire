package wgnet

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Exercise the independent channel in the architecture brief. The proxy
// terminates outer HTTPS and forwards a WebSocket upgrade to a plain HTTP
// origin. Only the ntwire processes terminate the inner hybrid TLS stream.
// This fixture uses an explicitly provisioned origin trust anchor.
func TestInnerHybridTLSExporterAcrossTerminatingProxy(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{"ntwire.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	const label = "EXPORTER-ntwire-integration-test"
	scope := []byte("synthetic-session/parent/epoch-1")
	type result struct {
		secret []byte
		err    error
	}
	originSecret := make(chan result, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			originSecret <- result{err: err}
			return
		}
		defer ws.CloseNow()
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		stream := websocket.NetConn(ctx, ws, websocket.MessageBinary)
		inner := tls.Server(stream, &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
		if err := inner.HandshakeContext(ctx); err != nil {
			originSecret <- result{err: err}
			return
		}
		state := inner.ConnectionState()
		secret, err := state.ExportKeyingMaterial(label, scope, 32)
		originSecret <- result{secret, err}
	}))
	defer origin.Close()
	target, err := url.Parse(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	reverse := httputil.NewSingleHostReverseProxy(target)
	proxySecret := make(chan result, 1)
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret, err := r.TLS.ExportKeyingMaterial(label, scope, 32)
		proxySecret <- result{secret, err}
		reverse.ServeHTTP(w, r)
	}))
	defer proxy.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, proxy.URL, &websocket.DialOptions{HTTPClient: proxy.Client()})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	stream := websocket.NetConn(ctx, ws, websocket.MessageBinary)
	inner := tls.Client(stream, &tls.Config{ServerName: "ntwire.test", RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if err := inner.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	state := inner.ConnectionState()
	if state.CurveID != tls.X25519MLKEM768 || len(state.VerifiedChains) == 0 {
		t.Fatal("inner handshake did not authenticate the expected origin and group")
	}
	secret, err := state.ExportKeyingMaterial(label, scope, 32)
	if err != nil {
		t.Fatal(err)
	}
	var server result
	select {
	case server = <-originSecret:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	outer := <-proxySecret
	if server.err != nil || outer.err != nil || !bytes.Equal(secret, server.secret) || bytes.Equal(secret, outer.secret) {
		t.Fatal("unexpected exporter agreement")
	}
	var c, s PresharedKey
	if err := c.UnmarshalText([]byte(base64.StdEncoding.EncodeToString(secret))); err != nil {
		t.Fatal(err)
	}
	if err := s.UnmarshalText([]byte(base64.StdEncoding.EncodeToString(server.secret))); err != nil {
		t.Fatal(err)
	}
	roundTrip(t, &s, &c, false)
}
