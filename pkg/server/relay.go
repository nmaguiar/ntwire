package server

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/nmaguiar/ntwire/internal/pqidentity"
	"github.com/nmaguiar/ntwire/internal/tlspolicy"
	"github.com/nmaguiar/ntwire/pkg/buildinfo"
	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
	"github.com/nmaguiar/ntwire/pkg/tcptune"
)

// relayListener is a net.Listener whose connections all arrive through a
// RelayAgent's dial-back data connections instead of a normal accept loop.
// It lets cmd/ntwire-server pass an unchanged Handler() to
// http.Server.ServeTLS regardless of whether the server is listening
// directly or relaying.
type relayListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newRelayListener() *relayListener {
	return &relayListener{ch: make(chan net.Conn), closed: make(chan struct{})}
}

// push delivers c to a pending Accept, or closes c if the listener has
// already been closed.
func (l *relayListener) push(c net.Conn) {
	select {
	case l.ch <- c:
	case <-l.closed:
		_ = c.Close()
	}
}
func (l *relayListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *relayListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}
func (l *relayListener) Addr() net.Addr { return relayAddr{} }

type relayAddr struct{}

func (relayAddr) Network() string { return "relay" }
func (relayAddr) String() string  { return "relay" }

// relayConn substitutes RemoteAddr with the real client address the relay
// reported in RelayOpen. This is the detail that keeps allowSource's
// per-source-IP rate limiting and audit logging correct across a relay hop
// instead of collapsing every relayed client into one bucket keyed by the
// relay itself (see docs/SECURITY.md).
type relayConn struct {
	net.Conn
	remoteAddr net.Addr
}

func (c *relayConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *relayConn) SetReadDeadline(t time.Time) error {
	// net/http uses time.Unix(1, 0) internally while hijacking a connection
	// to abort a possible background read. websocket.NetConn implements a
	// deadline by cancelling its read context permanently, so forwarding that
	// sentinel makes the WebSocket that was just upgraded unusable. There is
	// no background read for a request being upgraded, so it is safe to leave
	// this sentinel unforwarded; normal deadlines still reach the transport.
	if t.Equal(time.Unix(1, 0)) {
		return nil
	}
	return c.Conn.SetReadDeadline(t)
}

type stringAddr string

func (a stringAddr) Network() string { return "tcp" }
func (a stringAddr) String() string  { return string(a) }

// RelayAgent maintains the outbound control connection to an ntwire-relay
// and feeds inbound data connections into a relayListener for
// http.Server.ServeTLS to consume exactly as it would connections from a
// normal net.Listener.
type RelayAgent struct {
	cfg      RelayConfig
	listener *relayListener
	log      *slog.Logger
	client   *http.Client

	// OnReflectAddr, if set, is called with RelayRegisterResponse.ReflectAddr
	// after each successful registration (including re-registration after a
	// reconnect), and with "" if the relay reports none. Set only when the
	// caller wants the opportunistic direct-UDP upgrade (relay.advertise_direct);
	// see EnableDirectUpgrade for why that gate matters.
	OnReflectAddr func(addr string)
	// OnUDPRelayAddr, if set, is called with
	// RelayRegisterResponse.UDPRelayAddr after each successful registration,
	// and with "" if the relay reports none. Unlike OnReflectAddr this is
	// wired unconditionally by cmd/ntwire-server: the UDP-relay tier never
	// reveals the server's real address, so it carries no advertise_direct-
	// style trust step-change to opt into. See pkg/server/udprelay.go.
	OnUDPRelayAddr func(addr string)
	// OnRegistration/OnDisconnected expose control-plane membership to
	// RelayPool. They must not block; both run from the agent's Run goroutine.
	OnRegistration func(protocol.RelayRegisterResponse)
	OnDisconnected func()
	// OnUDPStats receives the relay's best-effort, tenant-scoped UDP
	// forwarding counters. It must return promptly: the control reader
	// remains responsible for allocation responses and RelayOpen pushes.
	OnUDPStats func(protocol.RelayUDPStatsReport)

	mu           sync.Mutex
	closed       bool
	socksTargets []protocol.SocksTarget

	// wsMu guards ws (the live control connection, nil while disconnected)
	// and serializes every write to it -- registration, the keepalive ping,
	// and now AllocateUDPSession/ReleaseUDPSession calls originating from
	// concurrent /v1/udp-relay HTTP handler goroutines, not just runOnce's
	// own loop.
	wsMu sync.Mutex
	ws   *websocket.Conn

	pendingMu     sync.Mutex
	pendingAllocs map[string]chan protocol.RelayUDPAllocateResponse

	// allocSuccess/allocFailure count AllocateUDPSession outcomes across
	// this agent's whole lifetime (including across control-connection
	// reconnects). Best-effort, diagnostic-only availability signal for
	// RelayPool's preferred-member scoring (see relaypool.go's
	// relayPoolMember.score) -- never used for billing or security
	// decisions, matching every other counter in this codebase.
	allocSuccess atomic.Uint64
	allocFailure atomic.Uint64
}

// AllocationStats returns this agent's cumulative UDP-relay allocation
// outcome counts. A member with zero total attempts has no availability
// history yet and must be treated as neutral by a caller scoring it, never
// as if it had already failed -- see relayPoolMember.score.
func (a *RelayAgent) AllocationStats() (success, failure uint64) {
	return a.allocSuccess.Load(), a.allocFailure.Load()
}

func NewRelayAgent(cfg RelayConfig, log *slog.Logger) (*RelayAgent, error) {
	return newRelayAgent(cfg, log, nil)
}

// newRelayAgent optionally attaches an agent to a shared listener. RelayPool
// uses this so several independent relays feed the one http.Server instance.
func newRelayAgent(cfg RelayConfig, log *slog.Logger, listener *relayListener) (*RelayAgent, error) {
	if log == nil {
		log = slog.Default()
	}
	if cfg.postQuantumMode == "required" {
		u, err := url.Parse(cfg.URL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "wss") || u.Host == "" {
			return nil, errors.New("required relay security needs a TLS endpoint")
		}
	}
	client, err := relayHTTPClient(cfg)
	if err != nil {
		return nil, err
	}
	if listener == nil {
		listener = newRelayListener()
	}
	if cfg.postQuantumMode == "required" {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &RelayAgent{cfg: cfg, listener: listener, log: log, client: client, pendingAllocs: map[string]chan protocol.RelayUDPAllocateResponse{}}, nil
}

// Listener returns the net.Listener to pass to http.Server.ServeTLS.
func (a *RelayAgent) Listener() net.Listener { return a.listener }

// Run dials, registers, and maintains the control connection until ctx is
// canceled, reconnecting with exponential backoff between
// cfg.ReconnectMin and cfg.ReconnectMax. A connection that completed
// registration resets the backoff, so a brief outage does not leave the
// server waiting at cfg.ReconnectMax indefinitely.
func (a *RelayAgent) Run(ctx context.Context) {
	delay := a.cfg.ReconnectMin
	for {
		a.log.Debug("relay control connection dialing", "url", a.cfg.URL)
		registered, err := a.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			a.log.Warn("relay control connection error; reconnecting", "error", err, "retry_in", delay)
		}
		if registered {
			delay = a.cfg.ReconnectMin
		} else {
			delay = min(delay*2, a.cfg.ReconnectMax)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

func (a *RelayAgent) runOnce(ctx context.Context) (registered bool, err error) {
	controlURL, err := relayEndpointURL(a.cfg.URL, "/v1/relay/control")
	if err != nil {
		return false, err
	}
	ws, _, err := websocket.Dial(ctx, controlURL, &websocket.DialOptions{HTTPClient: a.client})
	if err != nil {
		return false, fmt.Errorf("dial control: %w", err)
	}
	defer ws.Close(websocket.StatusNormalClosure, "")

	req, err := a.registerRequest()
	if err != nil {
		return false, err
	}
	b, err := json.Marshal(req)
	if err != nil {
		return false, err
	}
	if err := ws.Write(ctx, websocket.MessageText, b); err != nil {
		return false, fmt.Errorf("write registration: %w", err)
	}
	_, data, err := ws.Read(ctx)
	if err != nil {
		return false, fmt.Errorf("read registration response: %w", err)
	}
	var resp protocol.RelayRegisterResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return false, fmt.Errorf("unmarshal registration response: %w", err)
	}
	if resp.Error != "" {
		return false, fmt.Errorf("relay registration rejected: %s (%s)", resp.Error, resp.Code)
	}
	if resp.VerifiedCompanion != req.PQKeyID {
		return false, fmt.Errorf("relay companion verification was not confirmed")
	}
	if resp.Version != protocol.Version {
		return false, fmt.Errorf("relay uses unsupported protocol version %d", resp.Version)
	}
	if err := protocol.ValidateRequiredCapabilities(relayAgentCapabilities(), resp.RequiredCapabilities); err != nil {
		return false, fmt.Errorf("relay requires an unsupported capability: %w", err)
	}
	a.log.Info("relay registered", "name", resp.Name, "domain", resp.Domain)
	if a.OnReflectAddr != nil {
		a.OnReflectAddr(resp.ReflectAddr)
	}
	if a.OnUDPRelayAddr != nil {
		a.OnUDPRelayAddr(resp.UDPRelayAddr)
	}

	// Publish ws for AllocateUDPSession/ReleaseUDPSession to use, and clear
	// it (and fail anything still waiting on a reply) on the way out --
	// those calls can originate from concurrent /v1/udp-relay HTTP handler
	// goroutines with no other way to know a reconnect is in progress.
	a.wsMu.Lock()
	a.ws = ws
	a.wsMu.Unlock()
	// Publish only after ws is available: a RelayPool callback can enable the
	// UDP-relay tier immediately, and its first allocation must not observe a
	// transient nil control connection.
	if a.OnRegistration != nil {
		a.OnRegistration(resp)
	}
	defer func() {
		a.wsMu.Lock()
		a.ws = nil
		a.wsMu.Unlock()
		a.failPendingAllocs()
		if a.OnDisconnected != nil {
			a.OnDisconnected()
		}
	}()

	// Mirror the relay's own keepalive (pkg/relay/agent.go): without a ping
	// of our own, a dead path (relay process gone, NAT rebinding) is only
	// ever caught by whatever the OS's default TCP keepalive happens to
	// notice, rather than promptly triggering Run's reconnect.
	readErr := make(chan error, 1)
	go func() {
		var stats *udpStatsAssembly
		if slices.Contains(resp.Capabilities, protocol.CapabilityRelayUDPStatsChunks) {
			stats = &udpStatsAssembly{}
		}
		for {
			_, data, err := ws.Read(ctx)
			if err != nil {
				readErr <- err
				return
			}
			a.handleControlMessage(ctx, data, stats)
		}
	}()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			a.wsMu.Lock()
			err := ws.Ping(pctx)
			a.wsMu.Unlock()
			cancel()
			if err != nil {
				return true, fmt.Errorf("ping: %w", err)
			}
		case err := <-readErr:
			return true, err
		case <-ctx.Done():
			return true, ctx.Err()
		}
	}
}

func relayAgentCapabilities() []string {
	return []string{protocol.CapabilityMultipathV3, protocol.CapabilityNativeWireGuardRelay, protocol.CapabilityRelayUDPStatsChunks}
}

// udpStatsAssembly belongs to a single control reader. Keep the last snapshot
// ID after completion or rejection so a replay cannot count as another report.
type udpStatsAssembly struct {
	snapshot uint64
	next     uint32
	sessions []protocol.RelayUDPStats
}

func (a *udpStatsAssembly) add(chunk protocol.RelayUDPStatsChunk) (protocol.RelayUDPStatsReport, bool) {
	if chunk.Index == 0 && chunk.Snapshot > a.snapshot {
		a.snapshot, a.next, a.sessions = chunk.Snapshot, 0, []protocol.RelayUDPStats{}
	}
	if a.sessions == nil || chunk.Snapshot != a.snapshot || chunk.Index != a.next ||
		len(chunk.Sessions) > protocol.MaxRelayUDPStatsSessions-len(a.sessions) ||
		(len(chunk.Sessions) == 0 && (!chunk.Final || chunk.Index != 0)) {
		a.sessions = nil
		return protocol.RelayUDPStatsReport{}, false
	}
	for _, sample := range chunk.Sessions {
		// Allocation tokens encode 32 bytes as unpadded base64url.
		if len(sample.Token) != base64.RawURLEncoding.EncodedLen(32) {
			a.sessions = nil
			return protocol.RelayUDPStatsReport{}, false
		}
	}
	a.sessions = append(a.sessions, chunk.Sessions...)
	a.next++
	if !chunk.Final {
		return protocol.RelayUDPStatsReport{}, false
	}
	report := protocol.RelayUDPStatsReport{Type: "udp_stats", Sessions: a.sessions}
	a.sessions = nil
	return report, true
}

// handleControlMessage dispatches one message read from the relay's control
// connection. A typed "udp_allocate_reply" is delivered to the matching
// AllocateUDPSession call; anything else is dispatched as an untyped
// RelayOpen push, exactly as before this feature existed -- RelayOpen
// carries no "type" field by design, see docs/PROTOCOL.md.
func (a *RelayAgent) handleControlMessage(ctx context.Context, data []byte, stats *udpStatsAssembly) {
	var msg struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(data, &msg) != nil {
		return
	}
	switch msg.Type {
	case "udp_allocate_reply":
		var resp protocol.RelayUDPAllocateResponse
		if json.Unmarshal(data, &resp) != nil {
			return
		}
		a.pendingMu.Lock()
		ch := a.pendingAllocs[resp.RequestID]
		delete(a.pendingAllocs, resp.RequestID)
		a.pendingMu.Unlock()
		if ch != nil {
			ch <- resp
		}
		return
	case "udp_stats":
		if stats != nil {
			return
		}
		var report protocol.RelayUDPStatsReport
		if json.Unmarshal(data, &report) == nil && a.OnUDPStats != nil {
			a.OnUDPStats(report)
		}
		return
	case "udp_stats_chunk":
		if stats != nil {
			var chunk protocol.RelayUDPStatsChunk
			if json.Unmarshal(data, &chunk) != nil {
				stats.sessions = nil
				return
			}
			if report, ok := stats.add(chunk); ok && a.OnUDPStats != nil {
				a.OnUDPStats(report)
			}
		}
		return
	}
	var open protocol.RelayOpen
	if json.Unmarshal(data, &open) != nil {
		return
	}
	a.log.Debug("relay open received", "conn_id", open.ConnID, "client_addr", open.ClientAddr)
	go a.handleOpen(ctx, open)
}

// failPendingAllocs unblocks every AllocateUDPSession call still waiting on
// a reply when the control connection drops, so a reconnect in progress
// doesn't leave an HTTP handler goroutine hanging until its own timeout. A
// closed channel delivers a zero-value RelayUDPAllocateResponse to the
// waiting call, which -- empty Token, empty ServerAddr, empty Error --
// AllocateUDPSession reports the same way it would report the tier being
// simply unavailable, not a hard error.
func (a *RelayAgent) failPendingAllocs() {
	a.pendingMu.Lock()
	pending := a.pendingAllocs
	a.pendingAllocs = map[string]chan protocol.RelayUDPAllocateResponse{}
	a.pendingMu.Unlock()
	for _, ch := range pending {
		close(ch)
	}
}

// AllocateUDPSession requests a new UDP-relay session from the relay over
// the live control connection, blocking until the relay replies or ctx is
// canceled. An empty token/serverAddr with a nil error means the tier is
// unavailable right now (no live control connection, the relay declined, or
// the connection dropped mid-request) -- the caller (the server's
// /v1/udp-relay HTTP handler, via udpRelay.sessionFor) treats that exactly
// like PunchResponse's empty case, not a hard failure.
func (a *RelayAgent) AllocateUDPSession(ctx context.Context) (token, serverAddr string, err error) {
	return a.allocateUDPSession(ctx, nil)
}

func (a *RelayAgent) controlConnection() *websocket.Conn {
	a.wsMu.Lock()
	defer a.wsMu.Unlock()
	return a.ws
}

func (a *RelayAgent) allocateUDPSession(ctx context.Context, expected *websocket.Conn) (token, serverAddr string, err error) {
	defer func() {
		if expected != nil {
			return // adaptive trials must not affect legacy preferred-relay scoring
		}
		switch {
		case token != "" && serverAddr != "":
			a.allocSuccess.Add(1)
		case errors.Is(err, context.Canceled):
			// The caller's own context ended the request (e.g. an HTTP
			// client that disconnected mid-/v1/udp-relay call) -- not
			// something the relay or its control connection did, so it
			// must not count against this member's observed availability.
		default:
			a.allocFailure.Add(1)
		}
	}()
	ws := a.controlConnection()
	if ws == nil || (expected != nil && ws != expected) {
		return "", "", nil
	}

	reqID, err := randomRequestID()
	if err != nil {
		return "", "", err
	}
	ch := make(chan protocol.RelayUDPAllocateResponse, 1)
	a.pendingMu.Lock()
	a.pendingAllocs[reqID] = ch
	a.pendingMu.Unlock()
	defer func() {
		a.pendingMu.Lock()
		delete(a.pendingAllocs, reqID)
		a.pendingMu.Unlock()
	}()

	b, err := json.Marshal(protocol.RelayUDPAllocateRequest{Type: "udp_allocate", RequestID: reqID})
	if err != nil {
		return "", "", err
	}
	a.wsMu.Lock()
	if a.ws != ws {
		a.wsMu.Unlock()
		return "", "", nil
	}
	writeErr := ws.Write(ctx, websocket.MessageText, b)
	a.wsMu.Unlock()
	if writeErr != nil {
		return "", "", nil
	}

	select {
	case resp, ok := <-ch:
		if !ok || resp.Error != "" {
			return "", "", nil
		}
		return resp.Token, resp.ServerAddr, nil
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}

// ReleaseUDPSession sends a best-effort, fire-and-forget hint that a
// UDP-relay session is done. If there is no live control connection, this is
// a silent no-op: the relay's own idle timeout is the backstop.
func (a *RelayAgent) ReleaseUDPSession(token string) {
	a.releaseUDPSession(token, nil)
}

func (a *RelayAgent) releaseUDPSession(token string, expected *websocket.Conn) {
	ws := a.controlConnection()
	if ws == nil || (expected != nil && ws != expected) {
		return
	}
	b, err := json.Marshal(protocol.RelayUDPRelease{Type: "udp_release", Token: token})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a.wsMu.Lock()
	if a.ws == ws {
		_ = ws.Write(ctx, websocket.MessageText, b)
	}
	a.wsMu.Unlock()
}

func randomRequestID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// handleOpen dials the relay's data endpoint for one RelayOpen and pushes
// the resulting connection into the listener that http.Server.ServeTLS is
// Accept-ing from.
func (a *RelayAgent) handleOpen(ctx context.Context, open protocol.RelayOpen) {
	dataURL, err := relayEndpointURL(a.cfg.URL, "/v1/relay/data")
	if err != nil {
		a.log.Warn("relay data endpoint URL invalid", "error", err)
		return
	}
	u, err := url.Parse(dataURL)
	if err != nil {
		a.log.Warn("relay data endpoint URL invalid", "error", err)
		return
	}
	q := u.Query()
	q.Set("conn_id", open.ConnID)
	u.RawQuery = q.Encode()

	// Bound the HTTP upgrade, including a relay that accepts TCP but never
	// sends its upgrade response. The established carrier uses the independent
	// NetConn context below; its lifetime must not inherit this dial deadline.
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(dialCtx, u.String(), &websocket.DialOptions{HTTPClient: a.client})
	if err != nil {
		a.log.Warn("relay data dial failed", "error", err)
		return
	}
	conn := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	a.log.Debug("relay data connection opened", "conn_id", open.ConnID, "client_addr", open.ClientAddr)
	a.listener.push(&relayConn{Conn: conn, remoteAddr: stringAddr(open.ClientAddr)})
}

func (a *RelayAgent) SetSocksTargets(targets []protocol.SocksTarget) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.socksTargets = append([]protocol.SocksTarget(nil), targets...)
}

func (a *RelayAgent) getSocksTargets() []protocol.SocksTarget {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]protocol.SocksTarget(nil), a.socksTargets...)
}

func (a *RelayAgent) registerRequest() (protocol.RelayRegisterRequest, error) {
	pub, err := sshkey.PublicFromPrivate(a.cfg.IdentityFile)
	if err != nil {
		return protocol.RelayRegisterRequest{}, err
	}
	n := make([]byte, 32)
	if _, err := rand.Read(n); err != nil {
		return protocol.RelayRegisterRequest{}, err
	}
	req := protocol.RelayRegisterRequest{
		Version: protocol.Version, PublicKey: pub, Name: a.cfg.Name,
		Timestamp: time.Now().UTC().Format(time.RFC3339), Nonce: base64.RawURLEncoding.EncodeToString(n),
		ServerVersion: buildinfo.String(), Capabilities: relayAgentCapabilities(),
		SocksTargets: a.getSocksTargets(),
	}
	var companion *mldsa.PrivateKey
	if a.cfg.PQIdentityFile != "" {
		companion, err = pqidentity.Load(a.cfg.PQIdentityFile)
		if err != nil {
			return req, err
		}
		req.PQKeyID = pqidentity.ID(companion.PublicKey())
	}
	payload, err := protocol.RelayRegisterPayload(req)
	if err != nil {
		return protocol.RelayRegisterRequest{}, err
	}
	if companion != nil {
		req.PQSignature, err = pqidentity.Sign(companion, pqidentity.Relay, payload)
		if err != nil {
			return req, err
		}
	}
	req.Signature, err = sshkey.SignFile(a.cfg.IdentityFile, payload)
	if err != nil {
		return protocol.RelayRegisterRequest{}, err
	}
	return req, nil
}

// Close shuts down the relay listener; an in-progress or future control
// connection will fail to push further data connections and Run will keep
// retrying until ctx (passed to Run) is itself canceled by the caller.
func (a *RelayAgent) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	return a.listener.Close()
}

// relayHTTPClient builds the HTTP client used for both the control and data
// connections to the relay, pinning its TLS certificate by SHA256
// fingerprint (the identical representation as TLSManager.Fingerprint and
// pkg/client's VerifyConnection hook) when relay.fingerprint is configured,
// or falling back to normal PKI verification when it is empty.
func relayHTTPClient(cfg RelayConfig) (*http.Client, error) {
	dial := tcptune.DialContext(cfg.TCP) // nil (the default dialer) unless relay.tcp is set
	if cfg.Fingerprint == "" {
		return &http.Client{Transport: &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{CurvePreferences: tlspolicy.ForMode(cfg.postQuantumMode), MinVersion: tls.VersionTLS13}}}, nil
	}
	fp := cfg.Fingerprint
	return &http.Client{Transport: &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{ // #nosec G402 -- verification is the pin below
		InsecureSkipVerify: true, CurvePreferences: tlspolicy.ForMode(cfg.postQuantumMode), MinVersion: tls.VersionTLS13,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return fmt.Errorf("relay presented no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			got := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
			if got != fp {
				return fmt.Errorf("relay certificate fingerprint mismatch: got %s want %s", got, fp)
			}
			return nil
		},
	}}}, nil
}

func relayEndpointURL(base, path string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String(), nil
}
