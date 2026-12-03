package client

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"

	"time"

	"github.com/coder/websocket"
	"github.com/nmaguiar/ntwire/internal/pqsession"
	"github.com/nmaguiar/ntwire/internal/tlspolicy"
	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/wgnet"
	"golang.org/x/net/http2"
)

type managedAttempt struct {
	companionProperty string
	policy            string
	floors            managedFloors
	inner             bool
	origin            string
	keys              *pqsession.Keys
}

// A dedicated ClientConn is a single, fresh handshake even with HTTP/2 or
// a configured CONNECT proxy. OIDC browser login finishes before we dial.
func postAuthentication(h *http.Client, base, path string, encode func(*tls.ConnectionState) ([]byte, error), a *managedAttempt) (*http.Response, func(), error) {
	noop := func() {}
	if a == nil {
		body, err := encode(nil)
		if err != nil {
			return nil, noop, err
		}
		resp, err := h.Post(base+path, "application/json", bytes.NewReader(body))
		return resp, noop, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	cc, state, closeConn, err := a.open(ctx, h, base)
	if err != nil {
		cancel()
		return nil, noop, err
	}
	cleanup := func() { closeConn(); cancel() }
	if path == "/v1/auth" {
		path = "/v1/auth/pq/ssh"
	} else {
		path = "/v1/auth/pq/oidc"
	}
	body, err := encode(&state)
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	proof, err := pqsession.ClientProof(&state, path, body)
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(body))
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(pqsession.Header, proof)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		cleanup()
		return nil, noop, err
	}
	return resp, cleanup, nil
}
func (a *managedAttempt) discover(h *http.Client, base string) (protocol.InfoResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cc, _, closeConn, err := a.open(ctx, h, base)
	if err != nil {
		return protocol.InfoResponse{}, err
	}
	defer closeConn()
	return fetchInfo(&http.Client{Transport: cc, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, base)
}
func (a *managedAttempt) open(ctx context.Context, h *http.Client, base string) (http.RoundTripper, tls.ConnectionState, func(), error) {
	var state tls.ConnectionState
	t, ok := h.Transport.(*secureControlTransport)
	if !ok {
		return nil, state, nil, errors.New("managed authentication requires the verified control transport")
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || t.TLSClientConfig == nil {
		return nil, state, nil, errors.New("managed authentication requires verified HTTPS")
	}
	if a.inner {
		ws, _, err := websocket.Dial(ctx, base+"/v1/security/channel", &websocket.DialOptions{HTTPClient: h})
		if err != nil {
			return nil, state, nil, err
		}
		cfg := &tls.Config{ServerName: u.Hostname(), NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS13, CurvePreferences: tlspolicy.HybridGroups(), InsecureSkipVerify: true, VerifyConnection: func(cs tls.ConnectionState) error { // verified by independently provisioned leaf fingerprint
			if len(cs.PeerCertificates) == 0 || certificateFingerprint(cs.PeerCertificates[0]) != a.origin {
				return errors.New("inner ntwire origin pin mismatch")
			}
			leaf := cs.PeerCertificates[0]
			key, ok := leaf.PublicKey.(*mldsa.PublicKey)
			if !ok || key.Parameters() != mldsa.MLDSA65() {
				return errors.New("inner ntwire origin requires an ML-DSA-65 certificate")
			}
			now := time.Now()
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return errors.New("inner ntwire origin certificate is outside its validity interval")
			}
			return nil
		}}
		inner := tls.Client(websocket.NetConn(ctx, ws, websocket.MessageBinary), cfg)
		if err := inner.HandshakeContext(ctx); err != nil {
			ws.CloseNow()
			return nil, state, nil, err
		}
		state = inner.ConnectionState()
		if !pqsession.Eligible(&state) || state.NegotiatedProtocol != "h2" {
			ws.CloseNow()
			return nil, state, nil, errors.New("ineligible inner TLS handshake")
		}
		cc, err := new(http2.Transport).NewClientConn(inner)
		if err != nil {
			ws.CloseNow()
			return nil, state, nil, err
		}
		return cc, state, func() { ws.CloseNow(); cc.Close() }, nil
	}
	tr := t.Transport.Clone()
	tr.TLSClientConfig = tr.TLSClientConfig.Clone()
	tr.TLSClientConfig.ClientSessionCache = nil
	tr.TLSClientConfig.CurvePreferences = tlspolicy.HybridGroups()

	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{TLSHandshakeDone: func(cs tls.ConnectionState, err error) {
		if err == nil {
			state = cs
		}
	}})
	port := u.Port()
	if port == "" {
		port = "443"
	}
	cc, err := tr.NewClientConn(ctx, "https", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, state, nil, err
	}
	closeConn := func() { cc.Close() }
	// VerifyConnection can be invoked during the handshake before Finished.
	// Check the completed connection via the handshake trace instead.
	if len(state.PeerCertificates) == 0 || certificateFingerprint(state.PeerCertificates[0]) != a.origin {
		closeConn()
		return nil, state, nil, errors.New("managed origin identity changed")
	}
	return cc, state, closeConn, nil
}

func (a *managedAttempt) finish(resp *http.Response, r protocol.AuthResponse, key string) error {
	if a == nil {
		if r.ManagedSecurity != nil {
			return errors.New("unexpected managed security response")
		}
		return nil
	}
	if r.ManagedSecurity == nil {
		return errors.New("server omitted managed security confirmation")
	}
	lane := "parent"
	if r.Adaptive != nil {
		lane = r.Adaptive.LaneID
	}
	keys, proof, err := pqsession.Establish(resp.TLS, pqsession.Scope{ClientPolicy: a.policy, ServerPolicy: r.ManagedSecurity.ServerPolicy, Session: r.SessionID, Principal: r.ManagedSecurity.Principal, Method: r.Method, ClientKey: key, ServerKey: r.ServerPublicKey, Lane: lane, Capabilities: r.TransportCapabilities, PinnedOrigin: a.inner})
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(proof), []byte(r.ManagedSecurity.Confirmation)) {
		return errors.New("server key confirmation failed")
	}
	pin := ""
	if a.inner {
		pin = a.origin
	}
	if err := a.floors.remember(pin, a.companionProperty, r.VerifiedCompanion); err != nil {
		return err
	}
	a.keys = keys

	return nil
}
func managedPeerKey(keys *pqsession.Keys, lane, public string) (*wgnet.PresharedKey, error) {
	if keys == nil {
		return nil, nil
	}
	return keys.Peer(lane, public)
}
