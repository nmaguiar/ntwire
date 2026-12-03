package pqsession

import (
	"crypto/tls"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestManagedSessionBinding(t *testing.T) {
	states := make(chan tls.ConnectionState, 1)
	h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { states <- *r.TLS }))
	defer h.Close()
	resp, err := h.Client().Get(h.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	server := <-states
	body := []byte("signed request")
	proof, err := ClientProof(resp.TLS, "/auth", body)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyClient(&server, "/auth", body, proof) || VerifyClient(&server, "/other", body, proof) || VerifyClient(&server, "/auth", []byte("different"), proof) {
		t.Fatal("incorrect request binding")
	}
	scope := Scope{Session: "session-1", Principal: "alice", Method: "ssh", ClientKey: "client", ServerKey: "server", Lane: "parent", ClientPolicy: "auto", ServerPolicy: "required", Capabilities: []string{"a", "b"}}
	clientKeys, clientProof, err := Establish(resp.TLS, scope)
	if err != nil {
		t.Fatal(err)
	}
	serverKeys, serverProof, err := Establish(&server, scope)
	if err != nil || clientProof != serverProof {
		t.Fatal("server confirmation mismatch")
	}
	parent, _ := clientKeys.Peer("parent", "client")
	remote, _ := serverKeys.Peer("parent", "client")
	child, _ := clientKeys.Peer("child", "client")
	if *parent != *remote || *child == *parent {
		t.Fatal("unexpected lane key agreement")
	}
	altered := scope
	altered.Session = "session-2"
	changed, proof2, err := Establish(&server, altered)
	if err != nil {
		t.Fatal(err)
	}
	other, _ := changed.Peer("parent", "client")
	if *parent == *other || proof2 == serverProof {
		t.Fatal("session separation failed")
	}
	altered = scope
	altered.ClientPolicy = "required"
	if _, proof, err := Establish(&server, altered); err != nil || proof == serverProof {
		t.Fatal("policy missing from confirmation")
	}
	if clientKeys.LaneProof("one", 1, "key", "") == clientKeys.LaneProof("one", 2, "key", "") {
		t.Fatal("authorization generation missing from lane proof")
	}
	server.DidResume = true
	if _, err := ClientProof(&server, "/auth", body); err == nil {
		t.Fatal("resumed TLS accepted")
	}
	server.DidResume = false
	server.CurveID = tls.X25519
	if Eligible(&server) {
		t.Fatal("classical TLS accepted")
	}
}

func FuzzContextSeparatesFields(f *testing.F) {
	f.Add("ab", "c")
	f.Add("", "abc")
	f.Fuzz(func(t *testing.T, left, right string) {
		if string(fields(left, right)) == string(fields(left+right)) {
			t.Fatal("ambiguous context boundaries")
		}
	})
}

func TestManagedRenewalLifetime(t *testing.T) {
	start := time.Unix(1000000000, 0)
	keys := Keys{at: start}
	if ttl, ok := keys.RenewalTTL(start.Add(50*time.Minute), MaxKeyAge); !ok || ttl != 10*time.Minute {
		t.Fatal("renewal extended root lifetime")
	}
	for _, age := range []time.Duration{MaxKeyAge - time.Minute, MaxKeyAge, MaxKeyAge + time.Second} {
		if _, ok := keys.RenewalTTL(start.Add(age), time.Hour); ok {
			t.Fatal("accepted renewal near or after expiry")
		}
	}
}

func TestCanonicalFieldEncoding(t *testing.T) {
	if hex.EncodeToString(fields("", "a", "\x00")) != "0000000000000001610000000100" {
		t.Fatal("canonical context changed")
	}
}
