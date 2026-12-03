package relay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/nmaguiar/ntwire/pkg/buildinfo"
	"github.com/nmaguiar/ntwire/pkg/pac"
	"github.com/nmaguiar/ntwire/pkg/protocol"
)

// agentServer implements the relay's agents-facing HTTP endpoints: the
// long-lived control connection ntwire-servers register on, and the
// on-demand data connections that carry spliced client TLS bytes.
type agentServer struct {
	registry *Registry
	domain   string
	limits   Limits
	log      *slog.Logger

	// rate caps registration attempts per source address, and pending counts
	// control connections accepted but not yet registered. listen.agents is
	// internet-facing by necessity (a NAT'd server must be able to dial out to
	// it), so both are needed: without them anyone who can reach the port can
	// upgrade to a WebSocket, never send a registration, and hold a goroutine
	// and an fd for the life of the process.
	rate    *rateLimiter
	pending atomic.Int64

	mu           sync.Mutex
	reflectAddr  string
	udpRelayAddr string
	sessions     *udpSessionTable // nil until Relay.Start wires it (or forever, if listen.udp_relay is unset)
	native       map[string]*nativeWGRelay
	socksOwners  map[string]*Agent
	socksTargets map[string][]protocol.SocksTarget
}

// setReflectAddr records the relay's bound UDP reflector address (or ""),
// echoed back to each server as it registers over its control connection.
func (a *agentServer) setReflectAddr(addr string) {
	a.mu.Lock()
	a.reflectAddr = addr
	a.mu.Unlock()
}

func (a *agentServer) getReflectAddr() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.reflectAddr
}

// setUDPRelayAddr records the relay's shared client-facing UDP-relay address
// (or ""), echoed back to each server as it registers, mirroring
// setReflectAddr.
func (a *agentServer) setUDPRelayAddr(addr string) {
	a.mu.Lock()
	a.udpRelayAddr = addr
	a.mu.Unlock()
}

func (a *agentServer) getUDPRelayAddr() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.udpRelayAddr
}

// setUDPSessions wires the UDP-relay tier's session table, once Relay.Start
// has bound its port pool. Registrations completed before this call (there
// should be none in practice -- Start finishes wiring before the agents
// listener serves any traffic) simply see no UDP-relay tier available, the
// same as a relay with listen.udp_relay unset.
func (a *agentServer) setUDPSessions(sessions *udpSessionTable) {
	a.mu.Lock()
	a.sessions = sessions
	a.mu.Unlock()
}

func (a *agentServer) getUDPSessions() *udpSessionTable {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions
}
func (a *agentServer) setNative(native map[string]*nativeWGRelay) {
	a.mu.Lock()
	a.native = native
	a.mu.Unlock()
}
func (a *agentServer) nativeFor(name string) *nativeWGRelay {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.native[name]
}

// handoffConn lets handleData keep its hijacked HTTP handler alive until the
// public relay side finishes splicing the connection. Returning immediately
// after websocket.Accept can let net/http clean up request state underneath a
// still-live WebSocket-backed net.Conn.
type handoffConn struct {
	net.Conn
	done chan struct{}
	once sync.Once
}

func (c *handoffConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

func newAgentServer(registry *Registry, domain string, limits Limits, log *slog.Logger) *agentServer {
	if log == nil {
		log = slog.Default()
	}
	return &agentServer{registry: registry, domain: domain, limits: limits, log: log, rate: newRateLimiter(limits.MaxRegistrationsPerMinute), socksTargets: make(map[string][]protocol.SocksTarget), socksOwners: make(map[string]*Agent)}
}

func (a *agentServer) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/relay/control", a.handleControl)
	m.HandleFunc("GET /v1/relay/data", a.handleData)
	m.HandleFunc("GET /proxy.pac", func(w http.ResponseWriter, r *http.Request) {
		a.servePAC(w, r, "", false)
	})
	m.HandleFunc("GET /proxy-ios.pac", func(w http.ResponseWriter, r *http.Request) {
		a.servePAC(w, r, "", true)
	})
	m.HandleFunc("GET /proxy.ios.pac", func(w http.ResponseWriter, r *http.Request) {
		a.servePAC(w, r, "", true)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path != "/proxy.pac" && r.URL.Path != "/proxy-ios.pac" && r.URL.Path != "/proxy.ios.pac" && strings.HasPrefix(r.URL.Path, "/proxy") && strings.HasSuffix(r.URL.Path, ".pac") {
			a.handleNamedPAC(w, r)
			return
		}
		m.ServeHTTP(w, r)
	})
}

// Legacy unscoped URLs are safe only for a single configured tenant. Shared
// deployments must select their namespace explicitly with ?tenant=<name>.
func (a *agentServer) pacTargets(tenant string) ([]protocol.SocksTarget, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if tenant == "" {
		a.registry.mu.Lock()
		configured := len(a.registry.byFingerprint)
		a.registry.mu.Unlock()
		if configured > 1 || len(a.socksTargets) != 1 {
			return nil, false
		}
		for name := range a.socksTargets {
			tenant = name
		}
	}
	targets, ok := a.socksTargets[tenant]
	return targets, ok
}

func validateSocksTargets(targets []protocol.SocksTarget) bool {
	names := map[string]bool{}
	for i := range targets {
		t := &targets[i]
		if t.Name == "" || names[t.Name] || t.LocalPort < 0 || t.LocalPort > 65535 || t.VirtualPort < 0 || t.VirtualPort > 65535 {
			return false
		}
		names[t.Name] = true
		if t.TunnelIP != "" {
			ip, err := netip.ParseAddr(t.TunnelIP)
			if err != nil || ip.IsUnspecified() {
				return false
			}
			t.TunnelIP = ip.String()
		}
	}
	return true
}

func (a *agentServer) handleNamedPAC(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if !strings.HasSuffix(path, ".pac") {
		http.NotFound(w, r)
		return
	}
	raw := strings.TrimSuffix(path, ".pac")
	var name string
	isIOS := false
	if strings.HasPrefix(raw, "/proxy-ios-") {
		isIOS = true
		name = strings.TrimPrefix(raw, "/proxy-ios-")
	} else if strings.HasPrefix(raw, "/proxy.ios-") {
		isIOS = true
		name = strings.TrimPrefix(raw, "/proxy.ios-")
	} else if strings.HasPrefix(raw, "/proxy-") {
		name = strings.TrimPrefix(raw, "/proxy-")
	} else {
		http.NotFound(w, r)
		return
	}

	if name == "" {
		http.NotFound(w, r)
		return
	}
	a.servePAC(w, r, name, isIOS)
}

func (a *agentServer) servePAC(w http.ResponseWriter, r *http.Request, targetName string, isIOS bool) {
	if !isIOS && (r.URL.Query().Has("ios") || r.URL.Query().Get("platform") == "ios") {
		isIOS = true
	}

	targets, scoped := a.pacTargets(r.URL.Query().Get("tenant"))
	if !scoped || len(targets) == 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("no socks egress tunnels configured\n"))
		return
	}

	var target protocol.SocksTarget
	if targetName == "" {
		target = targets[0]
	} else {
		var found protocol.SocksTarget
		ok := false
		for _, candidate := range targets {
			if candidate.Name == targetName {
				found, ok = candidate, true
				break
			}
		}
		if !ok {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, "socks target %q not found\n", targetName)
			return
		}
		target = found
	}

	var host string
	var port int
	if isIOS {
		host = target.TunnelIP
		if host == "" {
			host = "100.64.0.1"
		}
		port = target.VirtualPort
		if port <= 0 {
			port = target.LocalPort
		}
	} else {
		host = "127.0.0.1"
		port = target.LocalPort
		if port <= 0 {
			port = target.VirtualPort
		}
	}
	if port <= 0 {
		port = 10080
	}

	pacScript := pac.Generate(host, port, target.DomainFilters, target.Filters)
	w.Header().Set("Content-Type", pac.ContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pacScript))
}

// handleControl upgrades to a WebSocket, expects exactly one
// RelayRegisterRequest as the first message, and — on success — keeps the
// connection open as the tenant's live agent, pushing RelayOpen messages and
// pinging for NAT keepalive until the connection drops.
func (a *agentServer) handleControl(w http.ResponseWriter, r *http.Request) {
	// Both gates run before the WebSocket upgrade: once the connection is
	// hijacked, net/http's ReadHeaderTimeout no longer applies and the cost of
	// an abusive connection is ours to bound.
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if !a.rate.Allow(host) {
		a.log.Debug("relay registration rate limit exceeded", "remote", r.RemoteAddr)
		http.Error(w, "too many registration attempts", http.StatusTooManyRequests)
		return
	}
	if max := a.limits.MaxPendingRegistrations; max > 0 && a.pending.Add(1) > int64(max) {
		a.pending.Add(-1)
		a.log.Warn("relay registration refused: too many unregistered control connections", "remote", r.RemoteAddr, "limit", max)
		http.Error(w, "too many pending registrations", http.StatusServiceUnavailable)
		return
	}
	// Released once registration completes or fails; a registered agent no
	// longer occupies a pending slot, since it is bounded by the tenant set.
	releasePending := sync.OnceFunc(func() {
		if a.limits.MaxPendingRegistrations > 0 {
			a.pending.Add(-1)
		}
	})
	defer releasePending()

	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	// The ping-failure, read-error, and ctx.Done exits below all return
	// without closing ws explicitly, leaking its fd on every agent
	// disconnect and reconnect. CloseNow is a no-op after an explicit Close
	// (registration failure, or agent.Close on eviction/Push failure), so
	// this is safe to defer unconditionally.
	defer ws.CloseNow()
	ctx := r.Context()

	remote := r.RemoteAddr
	// The registration message must arrive within the handshake window. The
	// request context alone has no deadline, so an upgraded-but-silent
	// connection would otherwise block here for the life of the process.
	regCtx, cancelReg := context.WithTimeout(ctx, a.registrationTimeout())
	_, data, err := ws.Read(regCtx)
	cancelReg()
	if err != nil {
		ws.Close(websocket.StatusPolicyViolation, "expected registration message")
		return
	}
	var req protocol.RelayRegisterRequest
	if json.Unmarshal(data, &req) != nil {
		// Reachable by anyone who can open a TCP connection to listen.agents,
		// authenticated or not -- Debug, not Warn, so an internet-facing
		// relay doesn't fill its logs from arbitrary scanners.
		a.log.Debug("relay registration rejected", "code", "invalid_message", "remote", remote)
		ws.Close(websocket.StatusPolicyViolation, "invalid registration message")
		return
	}
	name, fingerprint, regErr := a.registry.Register(req)
	if regErr != nil {
		// ErrorReplayedNonce and ErrorRelayNameNotAllowed are only reachable
		// with a valid signature over a known key -- an authenticated client
		// misbehaving or misconfigured, worth Warn. Everything else (bad
		// signature, unknown key, clock skew, wrong protocol version) needs
		// no authentication to trigger and gets the same Debug treatment as
		// invalid_message above.
		level := slog.LevelDebug
		if regErr.Code == protocol.ErrorReplayedNonce || regErr.Code == protocol.ErrorRelayNameNotAllowed {
			level = slog.LevelWarn
		}
		a.log.Log(ctx, level, "relay registration rejected", "name", req.Name, "code", regErr.Code, "remote", remote)
		b, _ := json.Marshal(protocol.RelayRegisterResponse{Version: protocol.Version, Error: regErr.Message, Code: regErr.Code})
		_ = ws.Write(ctx, websocket.MessageText, b)
		ws.Close(websocket.StatusPolicyViolation, regErr.Code)
		return
	}

	var writeMu sync.Mutex
	if !validateSocksTargets(req.SocksTargets) {
		ws.Close(websocket.StatusPolicyViolation, "invalid SOCKS target metadata")
		return
	}
	var closeOnce sync.Once
	agent := &Agent{Name: name, Fingerprint: fingerprint, Companion: req.PQKeyID}
	agent.Push = func(open protocol.RelayOpen) error {
		b, err := json.Marshal(open)
		if err != nil {
			return err
		}
		// Bound the write so a stalled agent socket cannot block the
		// public-listener goroutine calling Push, nor hold writeMu long
		// enough to starve the keepalive ping below. Released before Close
		// is invoked on failure, since Close itself writes a close frame.
		pctx, cancel := context.WithTimeout(context.Background(), a.limits.DialBackTimeout)
		defer cancel()
		writeMu.Lock()
		err = ws.Write(pctx, websocket.MessageText, b)
		writeMu.Unlock()
		if err != nil {
			agent.Close()
		}
		return err
	}
	agent.Close = func() {
		closeOnce.Do(func() { ws.Close(websocket.StatusNormalClosure, "replaced") })
	}

	if !a.registry.publishAgent(name, agent, true) {
		agent.Close()
		return
	}
	defer a.registry.DeregisterAgent(name, agent)
	releasePending()
	a.mu.Lock()
	a.registry.mu.Lock()
	if current := a.registry.tenants[name]; current != nil && current.agent == agent {
		a.socksTargets[name] = req.SocksTargets
		a.socksOwners[name] = agent
	}
	a.registry.mu.Unlock()
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		if a.socksOwners[name] == agent {
			delete(a.socksTargets, name)
			delete(a.socksOwners, name)
		}
		a.mu.Unlock()
	}()
	reflectAddr := a.getReflectAddr()
	udpRelayAddr := a.getUDPRelayAddr()
	native := a.nativeFor(name)
	nativeAddr, nativeToken := "", ""
	if native != nil {
		nativeAddr, nativeToken = native.advertise, native.issue(name)
		defer native.remove(name, nativeToken)
	}
	// reflect_addr records this tenant's wss-vs-direct-UDP posture at
	// registration time: "" means every client of this tenant rides the wss
	// tunnel exclusively; non-empty means the server also has the option to
	// offer clients the opportunistic direct-UDP upgrade (see docs/RELAY.md).
	// udp_relay_addr is independent of that: it never leaks the server's
	// real address, so it is acted on unconditionally rather than needing an
	// advertise_direct-style opt-in.
	a.log.Info("server registered", "name", name, "fingerprint", fingerprint, "remote", remote, "reflect_addr", reflectAddr, "udp_relay_addr", udpRelayAddr)
	defer a.log.Info("server disconnected", "name", name, "fingerprint", fingerprint)

	capabilities := protocol.IntersectCapabilities(req.Capabilities, relayCapabilities())
	b, _ := json.Marshal(protocol.RelayRegisterResponse{VerifiedCompanion: req.PQKeyID, Version: protocol.Version, Name: name, Domain: a.domain, ReflectAddr: reflectAddr, UDPRelayAddr: udpRelayAddr, NativeWireGuardAddr: nativeAddr, NativeWireGuardToken: nativeToken, RelayVersion: buildinfo.String(), Capabilities: capabilities})
	writeMu.Lock()
	err = ws.Write(ctx, websocket.MessageText, b)
	writeMu.Unlock()
	if err != nil {
		return
	}

	readErr := make(chan error, 1)
	go func() {
		for {
			_, data, err := ws.Read(ctx)
			if err != nil {
				readErr <- err
				return
			}
			a.handleControlMessage(ctx, name, &writeMu, ws, data)
		}
	}()

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var snapshot uint64
	chunkedStats := slices.Contains(capabilities, protocol.CapabilityRelayUDPStatsChunks)
	for {
		select {
		case <-ticker.C:
			pctx, cancel := context.WithTimeout(ctx, 5*time.Second)
			writeMu.Lock()
			err := ws.Ping(pctx)
			writeMu.Unlock()
			cancel()
			if err != nil {
				return
			}
			// Send complete snapshots, including empty ones, so the server can
			// eventually recover allocations removed by the idle sweep.
			if sessions := a.getUDPSessions(); sessions != nil {
				snapshot++
				err := writeUDPStats(sessions.StatsForTenant(name), chunkedStats, snapshot, func(data []byte) error {
					writeMu.Lock()
					defer writeMu.Unlock()
					rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
					defer cancel()
					return ws.Write(rctx, websocket.MessageText, data)
				})
				if err != nil {
					return
				}
			}
		case <-readErr:
			return
		case <-ctx.Done():
			return
		}
	}
}

func writeUDPStats(stats []protocol.RelayUDPStats, chunked bool, snapshot uint64, write func([]byte) error) error {
	if !chunked {
		data, err := json.Marshal(protocol.RelayUDPStatsReport{Type: "udp_stats", Sessions: stats})
		if err != nil || len(data) > protocol.RelayUDPStatsMessageLimit {
			return err
		}
		return write(data)
	}
	// A record has a fixed-length token and eight uint64 counters. Even
	// at full counter width, 64 records leave room for the envelope.
	const batchSize = 64
	for index := uint32(0); ; index++ {
		n := min(batchSize, len(stats))
		final := n == len(stats)
		data, err := json.Marshal(protocol.RelayUDPStatsChunk{
			Type: "udp_stats_chunk", Snapshot: snapshot, Index: index, Final: final, Sessions: stats[:n],
		})
		if err != nil {
			return err
		}
		if len(data) > protocol.RelayUDPStatsMessageLimit {
			return errors.New("relay UDP statistics chunk exceeds control message limit")
		}
		if err := write(data); err != nil || final {
			return err
		}
		stats = stats[n:]
	}
}

// defaultRegistrationTimeout applies when Limits carries no HandshakeTimeout.
// LoadConfig always sets one, but Limits is also constructed directly (tests,
// embedding callers), and a zero there must not mean "expire immediately".
const defaultRegistrationTimeout = 5 * time.Second

func (a *agentServer) registrationTimeout() time.Duration {
	if a.limits.HandshakeTimeout > 0 {
		return a.limits.HandshakeTimeout
	}
	return defaultRegistrationTimeout
}

// controlMessageType sniffs the "type" discriminator on a message read from
// a tenant's live control connection after registration.
type controlMessageType struct {
	Type string `json:"type"`
}

// handleControlMessage dispatches one message read from a tenant's live
// control connection after registration. A message with no "type" field, or
// one this relay version does not recognize, is silently ignored: RelayOpen
// predates this dispatch convention and is a one-way push from the relay to
// the server, never something the relay itself reads back, so an untyped or
// unrecognized message here has never carried meaning and stays that way --
// a relay/server version mismatch degrades gracefully rather than erroring.
// See docs/PROTOCOL.md.
func (a *agentServer) handleControlMessage(ctx context.Context, name string, writeMu *sync.Mutex, ws *websocket.Conn, data []byte) {
	var msg controlMessageType
	if json.Unmarshal(data, &msg) != nil {
		return
	}
	switch msg.Type {
	case "udp_allocate":
		a.handleUDPAllocate(ctx, name, writeMu, ws, data)
	case "udp_release":
		var req protocol.RelayUDPRelease
		if json.Unmarshal(data, &req) == nil {
			if sessions := a.getUDPSessions(); sessions != nil {
				sessions.Release(req.Token)
			}
		}
	}
}

// handleUDPAllocate answers a RelayUDPAllocateRequest by minting a UDP-relay
// session for the requesting tenant and replying over the same control
// connection, correlated by RequestID. An empty Token/ServerAddr with a
// non-empty Error means the tier is unavailable or this tenant is at
// capacity -- the server treats that exactly like PunchResponse's empty
// case, not as a hard failure.
func (a *agentServer) handleUDPAllocate(ctx context.Context, name string, writeMu *sync.Mutex, ws *websocket.Conn, data []byte) {
	var req protocol.RelayUDPAllocateRequest
	if json.Unmarshal(data, &req) != nil {
		return
	}
	resp := protocol.RelayUDPAllocateResponse{Type: "udp_allocate_reply", RequestID: req.RequestID}
	sessions := a.getUDPSessions()
	switch {
	case sessions == nil:
		resp.Error = "udp relay tier not configured on this relay"
	default:
		token, serverAddr, err := sessions.Allocate(name)
		switch {
		case errors.Is(err, ErrPoolExhausted):
			resp.Error, resp.Code = err.Error(), protocol.ErrorUDPRelayPoolExhausted
		case errors.Is(err, ErrUDPRelayTenantAtCapacity):
			resp.Error, resp.Code = err.Error(), protocol.ErrorUDPRelayTenantAtCapacity
		case err != nil:
			resp.Error = err.Error()
		default:
			resp.Token, resp.ServerAddr = token, serverAddr
		}
	}
	b, _ := json.Marshal(resp)
	pctx, cancel := context.WithTimeout(ctx, a.limits.DialBackTimeout)
	defer cancel()
	writeMu.Lock()
	_ = ws.Write(pctx, websocket.MessageText, b)
	writeMu.Unlock()
}

// handleData redeems a conn_id minted by Registry.Open and, on success,
// delivers the newly accepted WebSocket (wrapped as a net.Conn) to the
// public-listener goroutine awaiting it. conn_id is a bearer capability
// handed out only over an already-authenticated control connection, so no
// further authentication happens here.
func (a *agentServer) handleData(w http.ResponseWriter, r *http.Request) {
	connID := r.URL.Query().Get("conn_id")
	if connID == "" {
		a.log.Debug("relay data request missing conn_id", "remote", r.RemoteAddr)
		http.Error(w, "missing conn_id", http.StatusBadRequest)
		return
	}
	handoff, ok := a.registry.Redeem(connID)
	if !ok {
		a.log.Debug("relay data request: unknown or expired conn_id", "conn_id", connID, "remote", r.RemoteAddr)
		http.Error(w, "unknown or expired conn_id", http.StatusNotFound)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	a.log.Debug("relay data connection established", "conn_id", connID, "remote", r.RemoteAddr)
	conn := &handoffConn{Conn: websocket.NetConn(context.Background(), ws, websocket.MessageBinary), done: make(chan struct{})}

	// Open may have already abandoned this conn_id (dial-back timeout or a
	// canceled context) while the handshake above was in flight. Check
	// first, non-blocking: Deliver's one-slot buffer would otherwise accept
	// the send even with nobody left to ever read and close it, leaking the
	// connection's fd for the life of the process.
	select {
	case <-handoff.Done:
		conn.Close()
		return
	default:
	}
	select {
	case handoff.Deliver <- conn:
	case <-handoff.Done:
		conn.Close()
		return
	}

	// websocket.Accept hijacks the HTTP connection. Keep this handler alive
	// for that connection's lifetime; its peer calls conn.Close when the
	// public splice ends, which releases this goroutine too.
	<-conn.done
}
