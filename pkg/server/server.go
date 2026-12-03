package server

import (
	"context"
	"crypto/hmac"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nmaguiar/ntwire/internal/pqidentity"
	"github.com/nmaguiar/ntwire/internal/pqsession"
	"github.com/nmaguiar/ntwire/pkg/authlimit"
	"github.com/nmaguiar/ntwire/pkg/oidcauth"
	"github.com/nmaguiar/ntwire/pkg/pac"
	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/socks"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
	"github.com/nmaguiar/ntwire/pkg/wgnet"
	"github.com/nmaguiar/ntwire/pkg/wstransport"
	"golang.org/x/crypto/ssh"
)

const (
	// nonceTTL matches the replay window docs/PROTOCOL.md documents.
	nonceTTL = 5 * time.Minute
	// maxAuthAttemptsPerMinute caps /v1/auth and /v1/auth/oidc per source.
	maxAuthAttemptsPerMinute = 20
	// maxAdminRequestsPerMinute caps the metrics listener's routes per source.
	// It is well above the dashboard's own ~12/minute poll rate, and low enough
	// that guessing an operator token is not a line-speed exercise.
	maxAdminRequestsPerMinute = 120
	// minAdminTokenLength is the shortest admin.web_ui_token accepted. The
	// token guards live identities and a session-revocation endpoint, and there
	// is no second factor behind it.
	minAdminTokenLength = 32
)

type Server struct {
	innerSlots   chan struct{}
	innerRates   *authlimit.SourceLimiter
	acceleration atomic.Pointer[accelerationStatus]
	Config       Config
	sessions     *Sessions
	// nonces and rates bound what an unauthenticated caller can allocate; see
	// pkg/authlimit for why both are shared with pkg/relay rather than
	// open-coded here.
	nonces *authlimit.NonceCache
	mu     sync.Mutex
	// operationMu serializes control-plane operations that combine config,
	// authorization, session allocation, and data-plane peer ownership.
	// Sessions has its own map lock, but that alone cannot make a reload and a
	// concurrent renewal atomic as a policy decision.
	operationMu      sync.Mutex
	relayLifecycleMu sync.Mutex // serializes relay replacement and shutdown
	log              *slog.Logger
	data             *dataPlane
	adaptive         *adaptiveServerPlane
	rates            *authlimit.SourceLimiter
	adminRates       *authlimit.SourceLimiter
	tunnelStats      sync.Map // map[string]*serverTunnelStats, keyed by tunnel IP and name
	oidc             *oidcauth.Verifiers
	tlsManager       *TLSManager
	auditLog         *slog.Logger
	lifecycle        *lifecycleCounters
	promotions       promoteLimiter
	// transportSwitches is non-nil only when transport.metrics is enabled.
	transportSwitches  atomic.Pointer[transportSwitchCounters]
	direct             *directUDP
	udpr               atomic.Pointer[udpRelay]
	relayPool          atomic.Pointer[RelayPool]
	nativeRelayMu      sync.Mutex
	nativeRelayStop    chan struct{}
	nativePeerLifetime string // guarded by mu and rotated when native peers are rebuilt
	policies           map[string]*compiledPolicy
	asn                *socks.ASNIndex
	dnsForwardSlots    chan struct{}
	dnsForward         func([]byte, []string) ([]byte, error)
}

func New(c Config, l *slog.Logger) *Server {
	if l == nil {
		l = slog.Default()
	}
	s := &Server{innerSlots: make(chan struct{}, 32), innerRates: authlimit.NewSourceLimiter(maxAuthAttemptsPerMinute, time.Minute, 0), Config: c, sessions: NewSessions(), nonces: authlimit.NewNonceCache(nonceTTL, 0), log: l, rates: authlimit.NewSourceLimiter(maxAuthAttemptsPerMinute, time.Minute, 0), adminRates: authlimit.NewSourceLimiter(maxAdminRequestsPerMinute, time.Minute, 0), lifecycle: newLifecycleCounters(), policies: map[string]*compiledPolicy{}, asn: socks.NewASNIndex(), dnsForwardSlots: make(chan struct{}, 64)}
	s.dnsForward = s.forwardDNS
	s.nativePeerLifetime = token()
	for name, policy := range c.DestinationPolicies {
		if compiled, err := compilePolicy(policy, s.asn); err == nil {
			s.policies[name] = compiled
		}
	}
	if len(c.Auth.OIDC.Issuers) > 0 {
		s.oidc = newVerifiers(c, l)
	}
	s.logSecurityCapabilities(c)
	return s
}

// SetTLSManager attaches the TLS certificate manager whose Config() the
// caller is serving with, so a later Reload picks up a cert/key file change
// (e.g. a renewed certificate) without restarting the listener.
func (s *Server) SetTLSManager(m *TLSManager) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tlsManager = m
}

// SetAuditLog attaches the logger audit() uses instead of the main log,
// e.g. one built over logging.NewMultiHandler so an audit event still
// reaches the main log while also landing in a dedicated audit sink. A nil
// logger (the default) makes audit() fall back to the main log alone.
func (s *Server) SetAuditLog(l *slog.Logger) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.auditLog = l
}
func newVerifiers(c Config, l *slog.Logger) *oidcauth.Verifiers {
	cfgs := make([]oidcauth.IssuerConfig, 0, len(c.Auth.OIDC.Issuers))
	for _, iss := range c.Auth.OIDC.Issuers {
		cfgs = append(cfgs, oidcauth.IssuerConfig{Name: iss.Name, Issuer: iss.Issuer, ClientID: iss.ClientID, GroupsClaim: iss.GroupsClaim, RequireVerifiedEmail: iss.RequireVerified()})
	}
	return oidcauth.NewVerifiers(cfgs, l)
}
func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /v1/security/channel", s.innerControl)
	m.HandleFunc("GET /v1/info", s.info)
	m.HandleFunc("POST "+managedSSHPath, s.managedAuth)
	m.HandleFunc("POST "+managedOIDCPath, s.managedAuth)
	m.HandleFunc("POST /v1/auth", s.auth)
	m.HandleFunc("POST /v1/auth/oidc", s.authOIDC)
	m.HandleFunc("POST /v1/renew", s.renew)
	m.HandleFunc("POST /v1/disconnect", s.disconnect)
	m.HandleFunc("GET /v1/wg", s.websocket)
	m.HandleFunc("GET /v1/transport/lanes/{lane}/candidates", s.carrierCandidates)
	m.HandleFunc("GET /v1/transport/lanes/{lane}/relay-candidates", s.carrierRelayCandidates)
	m.HandleFunc("POST /v1/transport/lanes/{lane}/relay/prepare", s.carrierRelayPrepare)
	m.HandleFunc("POST /v1/transport/lanes/{lane}/relay/qualify", s.carrierRelayQualify)
	m.HandleFunc("GET /v1/transport/lanes/{lane}/performance", s.carrierPerformance)
	m.HandleFunc("PUT /v1/transport/lanes/{lane}/primary", s.carrierPrimary)
	m.HandleFunc("POST /v1/transport/lanes/{lane}/attach", s.carrierAttach)
	m.HandleFunc("POST /v1/transport/lanes/{lane}/http2", s.carrierHTTP2)
	m.HandleFunc("POST /v1/transport/lanes/{lane}/udp/prepare", s.carrierUDPPrepare)
	m.HandleFunc("POST /v1/transport/lanes/{lane}/udp/qualify", s.carrierUDPQualify)
	m.HandleFunc("GET "+protocol.CarrierWSSPath, s.carrierWebSocket)
	m.HandleFunc("GET /v1/transport/lanes/{lane}/wg", s.carrierWebSocket)
	m.HandleFunc("GET /v1/session/lanes", s.listLanes)
	m.HandleFunc("POST /v1/session/lanes", s.createLane)
	m.HandleFunc("DELETE /v1/session/lanes/{lane}", s.retireLane)
	m.HandleFunc("POST /v1/punch", s.punch)
	m.HandleFunc("POST /v1/transport/direct", s.registerDirectTransport)
	m.HandleFunc("POST /v1/transport/primary", s.promoteTransport)
	m.HandleFunc("POST /v1/udp-relay", s.udpRelayHandler)
	m.HandleFunc("POST /v1/masque/certificate", s.masqueCertificate)
	m.HandleFunc("GET /v1/portal", s.portalHandler)
	m.HandleFunc("POST /v1/portal/action", s.portalActionHandler)
	m.HandleFunc("GET /proxy.pac", func(w http.ResponseWriter, r *http.Request) {
		s.servePAC(w, r, "", false)
	})
	m.HandleFunc("GET /proxy-ios.pac", func(w http.ResponseWriter, r *http.Request) {
		s.servePAC(w, r, "", true)
	})
	m.HandleFunc("GET /proxy.ios.pac", func(w http.ResponseWriter, r *http.Request) {
		s.servePAC(w, r, "", true)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path != "/proxy.pac" && r.URL.Path != "/proxy-ios.pac" && r.URL.Path != "/proxy.ios.pac" && strings.HasPrefix(r.URL.Path, "/proxy") && strings.HasSuffix(r.URL.Path, ".pac") {
			s.handleNamedPAC(w, r)
			return
		}
		m.ServeHTTP(w, r)
	})
}

// ServerTunnelIP returns the server's netstack IPv4 address within network.tunnel_cidr.
func (s *Server) ServerTunnelIP() string {
	s.mu.Lock()
	cidr := s.Config.Network.TunnelCIDR
	s.mu.Unlock()
	if cidr == "" {
		cidr = "100.64.0.0/16"
	}
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "100.64.0.1"
	}
	return prefix.Masked().Addr().Next().String()
}

func (s *Server) socksTunnels() []TunnelConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []TunnelConfig
	for _, t := range s.Config.Tunnels {
		if t.IsSocks() {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) findSocksTunnel(name string) (TunnelConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.Config.Tunnels {
		if t.IsSocks() && t.Name == name {
			return t, true
		}
	}
	return TunnelConfig{}, false
}

// SocksTargets returns protocol descriptor objects for all configured SOCKS egress tunnels.
func (s *Server) SocksTargets() []protocol.SocksTarget {
	s.mu.Lock()
	defer s.mu.Unlock()
	tunnelIP := s.ServerTunnelIP()
	var out []protocol.SocksTarget
	for _, t := range s.Config.Tunnels {
		if t.IsSocks() {
			st := protocol.SocksTarget{
				Name:        t.Name,
				LocalPort:   t.LocalPort,
				VirtualPort: t.VirtualPort,
				TunnelIP:    tunnelIP,
			}
			if t.Socks != nil {
				st.DomainFilters = append([]string(nil), t.Socks.DomainFilters...)
				st.Filters = append([]string(nil), t.Socks.Filters...)
			}
			out = append(out, st)
		}
	}
	return out
}

func (s *Server) handleNamedPAC(w http.ResponseWriter, r *http.Request) {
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
	s.servePAC(w, r, name, isIOS)
}

func (s *Server) servePAC(w http.ResponseWriter, r *http.Request, targetName string, isIOS bool) {
	if !isIOS && (r.URL.Query().Has("ios") || r.URL.Query().Get("platform") == "ios") {
		isIOS = true
	}
	platform := "desktop"
	if isIOS {
		platform = "ios"
	}
	s.observe("pac_served", platform)

	socksTunnels := s.socksTunnels()
	if len(socksTunnels) == 0 {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("no socks egress tunnels configured\n"))
		return
	}

	var target TunnelConfig
	if targetName == "" {
		target = socksTunnels[0]
	} else {
		found, ok := s.findSocksTunnel(targetName)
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
		host = s.ServerTunnelIP()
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

	var domainFilters []string
	var ipFilters []string
	if target.Socks != nil {
		domainFilters = target.Socks.DomainFilters
		ipFilters = target.Socks.Filters
	}

	pacScript := pac.Generate(host, port, domainFilters, ipFilters)
	w.Header().Set("Content-Type", pac.ContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(pacScript))
}

// adminCookie carries the operator token for the dashboard page's own fetches
// once GET / has exchanged the one-time query parameter for it.
const adminCookie = "ntwire_admin"

func (s *Server) adminToken() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Config.Admin.WebUIToken
}

func matchesAdminToken(presented, configured string) bool {
	return configured != "" && subtle.ConstantTimeCompare([]byte(presented), []byte(configured)) == 1
}

// dashboardHeaderAllowed accepts only Authorization: Bearer.
//
// It gates the state-changing admin routes. A browser attaches the cookie
// below to a cross-site form post but cannot attach this header, so requiring
// it is what keeps the cookie from becoming a CSRF vector.
func (s *Server) dashboardHeaderAllowed(r *http.Request) bool {
	return matchesAdminToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), s.adminToken())
}

// dashboardAllowed accepts the Authorization header or the session cookie set
// by GET /.
//
// The token is deliberately no longer read from the query string: it was
// written into access logs, proxy logs, and browser history on every dashboard
// poll. GET / still accepts it once, as the operator's way in, and immediately
// redirects to drop it from the address bar.
func (s *Server) dashboardAllowed(r *http.Request) bool {
	token := s.adminToken()
	if matchesAdminToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), token) {
		return true
	}
	c, err := r.Cookie(adminCookie)
	return err == nil && matchesAdminToken(c.Value, token)
}

type dashboardTunnelStats struct {
	BytesToTarget   uint64 `json:"bytes_to_target"`
	BytesFromTarget uint64 `json:"bytes_from_target"`
	Connections     uint64 `json:"connections"`
	Active          int64  `json:"active_connections"`
}

type dashboardTunnel struct {
	ManagedPSKInstalled bool                 `json:"managed_psk_installed"`
	KeyExchangeGroup    string               `json:"psk_key_exchange_group,omitempty"`
	SessionID           string               `json:"session_id"`
	Name                string               `json:"name"`
	Description         string               `json:"description"`
	Target              string               `json:"target"`
	VirtualPort         int                  `json:"virtual_port"`
	Identity            string               `json:"identity"`
	Method              string               `json:"method"`
	TunnelIP            string               `json:"tunnel_ip"`
	Expires             time.Time            `json:"expires"`
	LatencyMillis       uint64               `json:"latency_millis"`
	Reconnections       uint64               `json:"reconnections"`
	Stats               dashboardTunnelStats `json:"stats"`
	// RelayUDP is present only when this session has a live UDP-relay
	// allocation and the relay has sent a diagnostic counter report. It is a
	// token-free hop summary; see relayUDPStatsSummary.
	RelayUDP  *relayUDPStatsSummary `json:"relay_udp,omitempty"`
	PACURL    string                `json:"pac_url,omitempty"`
	PACURLiOS string                `json:"pac_url_ios,omitempty"`
}

func (s *Server) dashboardStatus(w http.ResponseWriter, r *http.Request) {
	if !s.dashboardAllowed(r) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	sessions := s.sessions.All()
	out := make([]dashboardTunnel, 0)
	for _, session := range sessions {
		for _, tunnel := range session.Tunnels {
			config, ok := s.tunnelConfig(tunnel.Name)
			if !ok {
				continue
			}
			dt := dashboardTunnel{SessionID: session.ID, Name: tunnel.Name, Description: config.Description, Target: config.Target, VirtualPort: tunnel.VirtualPort, Identity: session.Identity, Method: session.Method, TunnelIP: session.TunnelIP, Expires: session.Expires, LatencyMillis: session.LatencyMillis, Reconnections: session.Reconnections, Stats: s.statsFor(session.TunnelIP, tunnel.Name).snapshot()}
			if session.managed != nil {
				dt.ManagedPSKInstalled = true
				dt.KeyExchangeGroup = session.managed.Group()
			}
			if relayStats, ok := s.udpRelayStatsFor(session.WireGuardPublicKey); ok {
				dt.RelayUDP = &relayStats
			}
			if config.IsSocks() {
				dt.PACURL = pac.PathForPlatform(tunnel.Name, false)
				dt.PACURLiOS = pac.PathForPlatform(tunnel.Name, true)
			}
			out = append(out, dt)
		}
	}
	var pacURLs []string
	socksT := s.socksTunnels()
	if len(socksT) > 0 {
		pacURLs = append(pacURLs, pac.PathForPlatform("", false), pac.PathForPlatform("", true))
		if len(socksT) > 1 {
			for _, st := range socksT {
				pacURLs = append(pacURLs, pac.PathForPlatform(st.Name, false), pac.PathForPlatform(st.Name, true))
			}
		}
	}
	write(w, http.StatusOK, struct {
		Sessions             int               `json:"sessions"`
		Tunnels              []dashboardTunnel `json:"tunnels"`
		SecurityCapabilities []string          `json:"security_capabilities"`
		PACURLs              []string          `json:"pac_urls,omitempty"`
	}{Sessions: len(sessions), Tunnels: out, SecurityCapabilities: s.SecurityCapabilities(), PACURLs: pacURLs})
}

func (s *Server) tunnelConfig(name string) (TunnelConfig, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tunnelConfigLocked(name)
}

func (s *Server) tunnelConfigLocked(name string) (TunnelConfig, bool) {
	for _, tunnel := range s.Config.Tunnels {
		if tunnel.Name == name {
			return tunnel, true
		}
	}
	return TunnelConfig{}, false
}

type serverTunnelStats struct {
	toTarget, fromTarget, connections atomic.Uint64
	active                            atomic.Int64
}

func (v *serverTunnelStats) snapshot() dashboardTunnelStats {
	return dashboardTunnelStats{BytesToTarget: v.toTarget.Load(), BytesFromTarget: v.fromTarget.Load(), Connections: v.connections.Load(), Active: v.active.Load()}
}
func statsKey(ip, name string) string { return ip + "\x00" + name }
func (s *Server) statsFor(ip, name string) *serverTunnelStats {
	v, _ := s.tunnelStats.LoadOrStore(statsKey(ip, name), &serverTunnelStats{})
	return v.(*serverTunnelStats)
}
func (s *Server) info(w http.ResponseWriter, r *http.Request) {
	caps := []string{"tcp"}
	s.mu.Lock()
	adaptive := s.adaptive != nil
	adaptiveUDP := adaptive && s.adaptive.udp != nil
	adaptiveUDPAlt := adaptive && s.adaptive.alternateUDP != nil
	adaptiveQUIC := adaptive && s.adaptive.quic != nil
	adaptiveHTTP2 := adaptive && s.adaptive.http2 != nil
	adaptiveHTTP3 := adaptive && s.adaptive.http3 != nil
	multiLane := adaptive && s.adaptive.maxLanes > 1
	config := s.Config
	origin := ""
	if s.Config.Security.PostQuantum.Mode != "disabled" && s.tlsManager != nil && s.data != nil {
		origin = s.tlsManager.Fingerprint()
	}
	s.mu.Unlock()
	if adaptive && r.TLS != nil {
		caps = append(caps, protocol.CapabilityAdaptiveCarrierV1, protocol.CapabilityAdaptiveMTUV1, protocol.CapabilityAdaptivePerformanceV1)
		if config.Relay.PerformanceRouting && s.relayPool.Load() != nil {
			caps = append(caps, protocol.CapabilityRelayPerformanceV1)
		}
		if adaptiveUDP {
			caps = append(caps, protocol.CapabilityAdaptiveUDPV1, protocol.CapabilityAdaptiveUDPSelectV1)
		}
		if adaptiveUDPAlt {
			caps = append(caps, protocol.CapabilityAdaptiveUDPAltV1)
		}
		if adaptiveQUIC {
			caps = append(caps, protocol.CapabilityQUICDatagramV1)
		}
		if adaptiveHTTP3 {
			caps = append(caps, protocol.CapabilityMASQUECarrierV1)
		}
		if adaptiveHTTP2 {
			caps = append(caps, protocol.CapabilityHTTP2CarrierV1)
		}
		if adaptiveUDP || adaptiveQUIC {
			caps = append(caps, protocol.CapabilityAdaptivePathSelectV1)
		}
		if multiLane {
			caps = append(caps, protocol.CapabilityMultiLaneV1)
			if adaptiveUDP || adaptiveQUIC {
				caps = append(caps, protocol.CapabilityLaneCarriersV1)
			}
		}
	}
	if config.Relay.Enabled {
		caps = append(caps, "multipath")
	}
	var issuers []protocol.OIDCIssuerInfo
	if config.Auth.AuthorizedKeysDir != "" {
		caps = append(caps, "ssh-auth")
	}
	if len(config.Auth.OIDC.Issuers) > 0 {
		caps = append(caps, "oidc-auth")
		for _, iss := range config.Auth.OIDC.Issuers {
			issuers = append(issuers, protocol.OIDCIssuerInfo{Name: iss.Name, Issuer: iss.Issuer, ClientID: iss.ClientID, Scopes: iss.Scopes, GroupsClaim: iss.GroupsClaim})
		}
	}
	info := protocol.InfoResponse{ManagedOrigin: origin, Version: protocol.Version, Capabilities: caps, OIDCIssuers: issuers}
	if config.MASQUE.Enabled {
		info.Capabilities = append(info.Capabilities, protocol.CapabilityMASQUERelayV1)
		info.MASQUE = &protocol.MASQUEInfo{HTTP2URL: config.MASQUE.HTTP2URL, HTTP3URL: config.MASQUE.HTTP3URL, MatchDomains: append([]string(nil), config.MASQUE.MatchDomains...)}
	}
	write(w, http.StatusOK, info)
}

// transportCapabilitiesAvailable describes transport features this server can
// actually negotiate now. It intentionally depends on the live data plane,
// not just relay.enabled, so a required capability fails during authentication
// instead of producing a session that later fails in the data plane.
func (s *Server) transportCapabilitiesAvailable() []string {
	var caps []string
	if s.adaptive != nil {
		caps = append(caps, protocol.CapabilityAdaptiveCarrierV1, protocol.CapabilityAdaptiveMTUV1, protocol.CapabilityAdaptivePerformanceV1)
		if s.adaptive.udp != nil {
			caps = append(caps, protocol.CapabilityAdaptiveUDPV1, protocol.CapabilityAdaptiveUDPSelectV1)
		}
		if s.adaptive.alternateUDP != nil {
			caps = append(caps, protocol.CapabilityAdaptiveUDPAltV1)
		}
		if s.adaptive.quic != nil {
			caps = append(caps, protocol.CapabilityQUICDatagramV1)
		}
		if s.adaptive.http3 != nil {
			caps = append(caps, protocol.CapabilityMASQUECarrierV1)
		}
		if s.adaptive.http2 != nil {
			caps = append(caps, protocol.CapabilityHTTP2CarrierV1)
		}
		if s.adaptive.maxLanes > 1 {
			caps = append(caps, protocol.CapabilityMultiLaneV1)
			if s.adaptive.udp != nil || s.adaptive.quic != nil {
				caps = append(caps, protocol.CapabilityLaneCarriersV1)
			}
		}
		if s.relayPool.Load() != nil {
			caps = append(caps, protocol.CapabilityAdaptiveRelayCatalogV1)
			if s.adaptive.relayUDP != nil {
				caps = append(caps, protocol.CapabilityAdaptiveRelayUDPV1, protocol.CapabilityAdaptiveRelaySelectV1)
				if s.Config.Relay.PerformanceRouting {
					caps = append(caps, protocol.CapabilityRelayPerformanceV1)
				}
			}
		}
		if s.adaptive.udp != nil || s.adaptive.quic != nil || protocol.HasCapability(caps, protocol.CapabilityAdaptiveRelaySelectV1) {
			caps = append(caps, protocol.CapabilityAdaptivePathSelectV1)
		}
	}
	if s.Config.MultipathEnabled() && s.data != nil && s.data.multipath != nil && s.multipathAlternateAvailable() {
		// v1/v2 are deliberately retired. A peer either negotiates the complete
		// v3 contract or stays on the legacy single-path data plane.
		caps = append(caps, protocol.CapabilityMultipathV3, protocol.CapabilityPathMTUV1)
		if s.Config.Transport.Promotion {
			caps = append(caps, protocol.CapabilityPathPromoteV1)
		}
	}
	return caps
}

// multipathAlternateAvailable prevents v3 from adding health/control traffic
// to a session that has only WSS and therefore nothing to fail over to. Direct
// servers need a currently resolvable advertised UDP endpoint. Relay-mode
// servers need either a live UDP-relay tier or a live reflected-direct service.
func (s *Server) multipathAlternateAvailable() bool {
	if s.Config.Relay.Enabled {
		if s.udpr.Load() != nil {
			return true
		}
		s.mu.Lock()
		direct := s.direct != nil
		s.mu.Unlock()
		return direct
	}
	return s.advertisedUDPEndpoint() != ""
}
func (s *Server) auth(w http.ResponseWriter, r *http.Request) {
	succeeded := false
	defer func() {
		if !succeeded {
			s.observe("authentication_failed", "ssh")
			s.auditLifecycle("authentication_failed", "ssh", "rejected")
		}
	}()
	if !managedPath(r.URL.Path) && !s.allowSource(r.RemoteAddr) {
		fail(w, http.StatusTooManyRequests, protocol.ErrorRateLimited, "too many authentication attempts")
		return
	}

	var a protocol.AuthRequest
	if err := decodeControlBody(w, r, 1<<20, &a); err != nil {
		fail(w, 400, protocol.ErrorInvalidRequest, "invalid request")
		return
	}
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	// SSH authentication used to omit this check even though OIDC and relay
	// registration enforce it. Reject an incompatible signed envelope before
	// nonce use or authorization, rather than failing later unpredictably.
	if a.Version != protocol.Version {
		fail(w, 400, protocol.ErrorInvalidRequest, "unsupported protocol version")
		return
	}
	if err := protocol.ValidateRequiredCapabilities(s.transportCapabilitiesAvailable(), a.RequiredTransportCapabilities); err != nil {
		fail(w, http.StatusBadRequest, protocol.ErrorUnsupportedCapability, err.Error())
		return
	}
	at, err := protocol.ParseTimestamp(a.Timestamp)
	if err != nil || time.Since(at) > 2*time.Minute || time.Until(at) > 2*time.Minute {
		fail(w, 401, protocol.ErrorClockSkew, "timestamp outside permitted window")
		return
	}
	if managedPath(r.URL.Path) {
		binding, err := pqsession.SSHBinding(r.TLS, a.Nonce, a.WireGuardPublicKey)
		if err != nil || !hmac.Equal([]byte(binding), []byte(a.ChannelBinding)) {
			fail(w, 403, "pq_binding_required", "invalid SSH channel binding")
			return
		}
	}
	if managedNonce(a.Nonce) != managedPath(r.URL.Path) || (a.ChannelBinding != "" && !managedPath(r.URL.Path)) {
		fail(w, 403, "pq_binding_required", "inconsistent SSH authentication channel")
		return
	}
	key, _, err := sshkey.ParsePublicString(a.PublicKey)
	if err != nil {
		fail(w, 401, protocol.ErrorUnknownKey, "unknown public key")
		return
	}
	// The comment used for grant matching comes from the matching
	// authorized_keys entry, never from a.PublicKey. A client puts whatever
	// comment it likes on the key it presents, so trusting the request's
	// comment would let the holder of any authorized key claim any
	// comment-based grant -- including an allow entry an operator wrote as an
	// OIDC email (see docs/PROTOCOL.md, "Grant matching and the SSH/OIDC
	// namespace"). a.PublicKey stays in the signed payload unchanged: the
	// signature covers what was sent; only the authorization decision moves.
	comment, known := s.authorizedEntry(key)
	if !known {
		fail(w, 401, protocol.ErrorUnknownKey, "unknown public key")
		return
	}
	p, err := protocol.SigningPayload(a)
	fp := sshkey.Fingerprint(key)
	enrolled := s.Config.Auth.CompanionKeys[fp]
	if err != nil || sshkey.Verify(key, p, a.Signature) != nil || (s.Config.Auth.RequireHybridSSH && enrolled == "") || !pqidentity.Verify(enrolled, a.PQKeyID, a.PQSignature, pqidentity.SSH, p) {
		fail(w, 401, protocol.ErrorBadSignature, "invalid signature")
		return
	}
	// Replay is checked only after the signature verifies, matching the relay's
	// registration order (pkg/relay/registry.go): consuming a nonce slot for an
	// unauthenticated request would let anyone who can merely reach this
	// endpoint churn the cache without ever presenting a valid key.
	if !s.nonces.Use(a.Nonce) {
		fail(w, 401, protocol.ErrorReplayedNonce, "replayed nonce")
		return
	}
	grants := s.grants(grantSubject{Method: "ssh", Fingerprint: fp, Comment: comment})
	succeeded = s.establishSession(w, r, sessionRequest{
		Method: "ssh", Identity: fp, Fingerprint: fp, Comment: comment, Companion: a.PQKeyID,
		SecurityPolicy: a.SecurityPolicy, WireGuardPublicKey: a.WireGuardPublicKey, Info: a.Info, TransportCapabilities: a.TransportCapabilities, RequiredTransportCapabilities: a.RequiredTransportCapabilities, QueryOnly: a.QueryOnly, TunnelMTU: a.TunnelMTU,
	}, grants)
}

// authOIDC authenticates with a verified ID token in place of an SSH
// signature. There is no nonce cache: the ID token's own exp/iat bound
// replay, and allowSource rate-limits repeated attempts per source IP.
func (s *Server) authOIDC(w http.ResponseWriter, r *http.Request) {
	succeeded := false
	defer func() {
		if !succeeded {
			s.observe("authentication_failed", "oidc")
			s.auditLifecycle("authentication_failed", "oidc", "rejected")
		}
	}()
	if !managedPath(r.URL.Path) && !s.allowSource(r.RemoteAddr) {
		fail(w, http.StatusTooManyRequests, protocol.ErrorRateLimited, "too many authentication attempts")
		return
	}

	var a protocol.OIDCAuthRequest
	if err := decodeControlBody(w, r, 1<<20, &a); err != nil {
		fail(w, 400, protocol.ErrorInvalidRequest, "invalid request")
		return
	}
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	if a.Version != protocol.Version {
		fail(w, 400, protocol.ErrorInvalidRequest, "unsupported protocol version")
		return
	}
	if err := protocol.ValidateRequiredCapabilities(s.transportCapabilitiesAvailable(), a.RequiredTransportCapabilities); err != nil {
		fail(w, http.StatusBadRequest, protocol.ErrorUnsupportedCapability, err.Error())
		return
	}
	at, err := protocol.ParseTimestamp(a.Timestamp)
	if err != nil || time.Since(at) > 2*time.Minute || time.Until(at) > 2*time.Minute {
		fail(w, 401, protocol.ErrorClockSkew, "timestamp outside permitted window")
		return
	}
	s.mu.Lock()
	verifiers := s.oidc
	s.mu.Unlock()
	if verifiers == nil {
		fail(w, 400, protocol.ErrorInvalidRequest, "oidc authentication is not configured")
		return
	}
	identity, err := verifiers.Verify(r.Context(), a.IssuerName, a.IDToken)
	if err != nil {
		s.log.Warn("oidc verification failed", "event", "authentication_failed", "method", "oidc", "reason_category", "invalid_token")
		fail(w, 401, protocol.ErrorOIDCInvalidToken, "invalid id token")
		return
	}
	grants := s.grants(grantSubject{Method: "oidc", Email: identity.Email, Domain: identity.Domain, Groups: identity.Groups})
	succeeded = s.establishSession(w, r, sessionRequest{
		Method: "oidc", Identity: identity.Email, Issuer: identity.IssuerName, Groups: identity.Groups, OIDCIssuer: identity.Issuer, OIDCSubject: identity.Subject,
		SecurityPolicy: a.SecurityPolicy, WireGuardPublicKey: a.WireGuardPublicKey, Info: a.Info, TransportCapabilities: a.TransportCapabilities, RequiredTransportCapabilities: a.RequiredTransportCapabilities, QueryOnly: a.QueryOnly, TunnelMTU: a.TunnelMTU,
	}, grants)
}

// sessionRequest carries the method-specific fields establishSession needs
// once a request has already been authenticated (SSH signature verified, or
// OIDC ID token verified).
type sessionRequest struct {
	SecurityPolicy                string
	Companion                     string
	Method                        string
	Identity                      string
	Fingerprint                   string   // ssh only
	Comment                       string   // ssh only
	Issuer                        string   // oidc configured alias
	OIDCIssuer, OIDCSubject       string   // verified oidc quota identity
	Groups                        []string // oidc only
	WireGuardPublicKey            string
	Info                          protocol.ClientInfo
	TransportCapabilities         []string
	RequiredTransportCapabilities []string
	// QueryOnly: see protocol.AuthRequest.QueryOnly.
	QueryOnly bool
	// TunnelMTU: see protocol.AuthRequest.TunnelMTU.
	TunnelMTU int
}

// establishSession is the common tail shared by SSH and OIDC authentication:
// session cap check, authorizer hook, IP allocation, WireGuard peer add, and
// session creation. A QueryOnly request stops after the authorizer hook and
// returns just the allowed tunnel list, so a caller that only wants to look
// (e.g. `ntwire list`) never occupies a max_sessions_per_key slot or a
// WireGuard peer/IP.
func (s *Server) establishSession(w http.ResponseWriter, r *http.Request, req sessionRequest, grants []TunnelConfig) bool {
	protected := managedPath(r.URL.Path)
	mode := s.Config.Security.PostQuantum.Mode
	inner := authenticatedInnerOrigin(r)
	if protected && !inner && (mode == "required" || req.SecurityPolicy == "required") {
		fail(w, 403, "pq_origin_required", "managed authentication requires the pinned inner origin channel")
		return false
	}
	if !req.QueryOnly && ((mode == "required" && !protected) || (mode == "disabled" && protected)) {
		s.observe("pq_policy_rejected", req.Method)
		fail(w, 403, "pq_policy", "authentication does not satisfy server post-quantum policy")
		return false
	}
	if protected && !req.QueryOnly && s.data == nil {
		fail(w, 403, "pq_unavailable", "managed WireGuard data plane required")
		return false
	}
	if !req.QueryOnly && s.Config.Auth.MaxSessionsPerKey > 0 && s.sessions.CountIdentity(req.Method, req.Identity, req.OIDCIssuer, req.OIDCSubject) >= s.Config.Auth.MaxSessionsPerKey {
		existing, ok := s.sessions.FindWireGuardPublicKey(req.WireGuardPublicKey)
		if !protected || !ok || existing.managed == nil || existing.Method != req.Method || existing.Identity != req.Identity || existing.OIDCIssuer != req.OIDCIssuer || existing.OIDCSubject != req.OIDCSubject {
			fail(w, 429, protocol.ErrorMaxSessions, "maximum sessions for key reached")
			return false
		}
	}
	grants, ttl, err := s.authorize(r, authContext{
		Method: req.Method, Identity: req.Identity, Fingerprint: req.Fingerprint, Comment: req.Comment,
		Issuer: req.Issuer, Groups: req.Groups,
	}, req.Info, grants)
	if err != nil {
		s.observe("authorization_denied", req.Method)
		// Authorizer errors may originate outside ntwire (and can therefore
		// signal while logging only a stable category.
		s.log.Warn("authorization denied", "event", "authorization_denied", "method", req.Method, "reason_category", "authorization_failed")
		fail(w, 403, protocol.ErrorNotAllowed, "authorization denied")
		return false
	}
	v := make([]protocol.Tunnel, 0, len(grants))
	for _, t := range grants {
		v = append(v, protocol.Tunnel{Name: t.Name, Description: t.Description, VirtualPort: t.VirtualPort, Protocol: t.Protocol, UDPIdleTimeout: t.UDPIdleTimeout, LocalPort: t.LocalPort, LocalHost: t.LocalHost, TargetHint: t.Target, EgressClass: t.egressClass(), EgressUDP: t.nativeSOCKSEgress(), EgressNumericDomain: t.nativeSOCKSEgress(), EgressDestinationBind: t.nativeSOCKSEgress() && t.Socks.AllowDestinationBinding,
			Instructions: t.Instructions, DocsURL: t.DocsURL})
	}
	if req.QueryOnly {
		s.observe("authentication_success", req.Method)
		s.log.Info("query-only authentication allowed", "method", req.Method, "identity", req.Identity)
		write(w, 200, protocol.AuthResponse{VerifiedCompanion: req.Companion, Tunnels: v, Identity: req.Identity, Method: req.Method, PortalEnabled: s.Config.Portal.Enabled})
		return true
	}
	// Authentication holds operationMu. Retire expired peers before reusing
	// a WireGuard key, so the reaper cannot later remove its replacement.
	s.reapSessionsLocked()
	negotiated := protocol.IntersectCapabilities(req.TransportCapabilities, s.transportCapabilitiesAvailable())
	adaptive := s.negotiateAdaptiveTransport(r.TLS != nil, req, negotiated)
	legacyMultipath := protocol.HasCapability(negotiated, protocol.CapabilityMultipathV3)
	if adaptive != nil && s.adaptive.full() {
		legacyCaps := transportCapabilities(legacyMultipath,
			protocol.HasCapability(negotiated, protocol.CapabilityPathMTUV1),
			protocol.HasCapability(negotiated, protocol.CapabilityPathPromoteV1))
		canonical, keyErr := wgnet.CanonicalPublicKey(req.WireGuardPublicKey)
		old, _ := s.sessions.FindWireGuardPublicKey(canonical)
		if keyErr == nil && old.Adaptive == nil && protocol.ValidateRequiredCapabilities(legacyCaps, req.RequiredTransportCapabilities) == nil {
			adaptive = nil
		}
	}
	useAdaptive := adaptive != nil
	multipath := !useAdaptive && legacyMultipath
	pathMTU := multipath && protocol.HasCapability(negotiated, protocol.CapabilityPathMTUV1)
	promote := multipath && protocol.HasCapability(negotiated, protocol.CapabilityPathPromoteV1)
	caps := transportCapabilities(multipath, pathMTU, promote)
	if useAdaptive {
		caps = adaptive.Capabilities()
	} else {
		for _, capability := range []string{protocol.CapabilityAdaptiveCarrierV1, protocol.CapabilityAdaptiveUDPV1, protocol.CapabilityAdaptiveUDPSelectV1, protocol.CapabilityAdaptiveUDPAltV1, protocol.CapabilityAdaptiveMTUV1, protocol.CapabilityAdaptivePerformanceV1, protocol.CapabilityQUICDatagramV1, protocol.CapabilityHTTP2CarrierV1, protocol.CapabilityMASQUECarrierV1, protocol.CapabilityAdaptivePathSelectV1, protocol.CapabilityMultiLaneV1, protocol.CapabilityLaneCarriersV1, protocol.CapabilityRelayPerformanceV1} {
			if protocol.HasCapability(req.RequiredTransportCapabilities, capability) {
				fail(w, 400, protocol.ErrorUnsupportedCapability, "adaptive carrier cannot be negotiated")
				return false
			}
		}
	}
	var flowLifetime context.Context
	var managed *pqsession.Keys
	if protected {
		ttl = min(ttl, pqsession.MaxKeyAge)
	}
	var receipt *protocol.ManagedPeerSecurity
	var peerPSK *wgnet.PresharedKey
	sessionID := ""
	tunnelIP := ""
	serverKey := ""
	serverTunnelIP := ""
	if s.data != nil {
		if req.WireGuardPublicKey == "" {
			fail(w, 400, protocol.ErrorInvalidRequest, "wireguard_public_key is required")
			return false
		}
		canonical, keyErr := wgnet.CanonicalPublicKey(req.WireGuardPublicKey)
		if keyErr != nil {
			fail(w, 400, protocol.ErrorInvalidWireGuardKey, "invalid wireguard key")
			return false
		}
		req.WireGuardPublicKey = canonical
		if s.sessions.childKeyInUse(canonical) || (s.adaptive != nil && s.adaptive.isQuarantinedKey(canonical)) {
			fail(w, 403, protocol.ErrorNotAllowed, "wireguard key belongs to a child or retired peer")
			return false
		}
		if s.Config.NativeWireGuard.Enabled {
			for _, peer := range s.Config.NativeWireGuard.Peers {
				key, _ := wgnet.CanonicalPublicKey(peer.PublicKey)
				if key == canonical {
					fail(w, 403, protocol.ErrorNotAllowed, "wireguard key belongs to a native peer")
					return false
				}
			}
		}
		if protected {
			lane := "parent"
			serverKey = s.data.stack.PublicKey()
			if useAdaptive {
				lane = adaptive.LaneID
				serverKey = s.adaptive.data.stack.PublicKey()
			}
			sessionID = token()
			principal := principalBinding(req)
			var proof string
			managed, proof, err = pqsession.Establish(r.TLS, pqsession.Scope{ClientPolicy: req.SecurityPolicy, ServerPolicy: pqsession.EffectivePolicy(mode), Session: sessionID, Principal: principal, Method: req.Method, ClientKey: canonical, ServerKey: serverKey, Lane: lane, Capabilities: caps, PinnedOrigin: inner})
			if err == nil {
				peerPSK, err = managed.Peer(lane, canonical)
			}
			if err != nil {
				fail(w, 403, "pq_unavailable", "managed key derivation failed")
				return false
			}
			receipt = &protocol.ManagedPeerSecurity{ServerPolicy: pqsession.EffectivePolicy(mode), Principal: principal, Confirmation: proof}
		}
		if old, ok := s.sessions.FindWireGuardPublicKey(req.WireGuardPublicKey); ok {
			if old.managed != nil && !protected {
				s.observe("pq_downgrade_rejected", req.Method)
				fail(w, 403, "pq_downgrade", "protected peer requires managed authentication")
				return false
			}
			if old.Method != req.Method || old.Identity != req.Identity || old.Issuer != req.Issuer || old.OIDCIssuer != req.OIDCIssuer || old.OIDCSubject != req.OIDCSubject {
				fail(w, 403, protocol.ErrorNotAllowed, "wireguard key belongs to another principal")
				return false
			}
			if useAdaptive && old.Adaptive == nil && s.adaptive.full() {
				fail(w, 429, protocol.ErrorNoCapacity, "adaptive carrier capacity reached")
				return false
			}
			tunnelIP = old.TunnelIP
			s.sessions.Delete(old.Token)
			if old.Adaptive != nil || useAdaptive || old.managed != nil || protected {
				if !s.dropSession(old) {
					fail(w, 503, "pq_peer_cleanup", "could not retire previous WireGuard association")
					return false
				}
			}
		} else {
			if useAdaptive && s.adaptive.full() {
				fail(w, 429, protocol.ErrorNoCapacity, "adaptive carrier capacity reached")
				return false
			}
			// A session may have expired since the first reap above.
			s.reapSessionsLocked()
			tunnelIP, err = s.allocateIP()
			if err != nil {
				fail(w, 503, protocol.ErrorNoCapacity, err.Error())
				return false
			}
		}
		if s.adaptive != nil && s.adaptive.isQuarantinedKey(canonical) {
			fail(w, 503, protocol.ErrorNoCapacity, "wireguard peer cleanup incomplete")
			return false
		}
		if useAdaptive {
			flowLifetime, err = s.adaptive.addWithPSK(adaptive, req.WireGuardPublicKey, tunnelIP, peerPSK)
			serverKey = s.adaptive.data.stack.PublicKey()
		} else {
			err = addDataPlanePeer(s.data, req.WireGuardPublicKey, tunnelIP, "", peerPSK)
			serverKey = s.data.stack.PublicKey()
		}
		if err != nil {
			fail(w, 400, protocol.ErrorInvalidWireGuardKey, "could not register wireguard peer")
			return false
		}
		serverTunnelIP = s.data.serverIP.String()
	}
	session := s.sessions.Create(CreateParams{sessionID: sessionID, managed: managed, companion: req.Companion,
		Method: req.Method, Identity: req.Identity, Fingerprint: req.Fingerprint, Issuer: req.Issuer, Groups: req.Groups, OIDCIssuer: req.OIDCIssuer, OIDCSubject: req.OIDCSubject,
		WireGuardPublicKey: req.WireGuardPublicKey, TunnelIP: tunnelIP, Tunnels: v, TTL: ttl,
		LatencyMillis: req.Info.LatencyMillis, Reconnections: req.Info.Reconnections,
		Multipath: multipath, PathMTU: pathMTU, Promote: promote, Adaptive: adaptive, FlowLifetime: flowLifetime, ClientInfo: req.Info,
	})
	if multipath && pathMTU && s.data != nil && s.data.multipath != nil {
		// Out-of-range values are ignored by SetPeerTunnelMTU, so a client
		// can only lower its own peer's required probe size.
		s.data.multipath.SetPeerTunnelMTU(req.WireGuardPublicKey, req.TunnelMTU)
	}
	s.log.Info("authentication allowed", "method", session.Method, "identity", session.Identity, "session", session.ID)
	s.log.Debug("session established", "session", session.ID, "wireguard_public_key", req.WireGuardPublicKey, "tunnel_ip", tunnelIP, "tunnels", tunnelNames(v), "ttl_seconds", int(ttl.Seconds()))
	if managed != nil {
		s.observe("pq_managed_session_established", session.Method)
	} else if mode != "disabled" {
		s.observe("pq_classical_compatibility", session.Method)
	}
	s.observe("authentication_success", session.Method)
	s.observe("session_created", session.Method)
	s.audit("auth_allowed", session, "", 0)
	response := protocol.AuthResponse{VerifiedCompanion: req.Companion, ManagedSecurity: receipt, SessionID: session.ID, Token: session.Token, TunnelIP: tunnelIP, ServerTunnelIP: serverTunnelIP, ServerPublicKey: serverKey, TTLSeconds: int(ttl.Seconds()), Tunnels: v, Identity: session.Identity, Method: session.Method, ServerName: s.Config.Listen.Name, PortalEnabled: s.Config.Portal.Enabled, Multipath: multipath, TransportCapabilities: caps, Adaptive: adaptive}
	if !useAdaptive {
		response.UDP = s.advertisedUDPEndpoint()
		response.UDPAlt = s.alternateUDPEndpoint(response.UDP)
		response.WebSocket = websocketURL(r)
	}
	write(w, 200, response)
	return true
}

// transportCapabilities echoes the sole supported multipath contract.
func transportCapabilities(multipath, pathMTU, promote bool) []string {
	if !multipath {
		return nil
	}
	caps := []string{protocol.CapabilityMultipathV3}
	if pathMTU {
		caps = append(caps, protocol.CapabilityPathMTUV1)
	}
	if promote {
		caps = append(caps, protocol.CapabilityPathPromoteV1)
	}
	return caps
}

// tunnelNames extracts the tunnel names granted in a session, for compact
// debug-level logging (the full protocol.Tunnel slice is verbose).
func tunnelNames(v []protocol.Tunnel) []string {
	names := make([]string, len(v))
	for i, t := range v {
		names[i] = t.Name
	}
	return names
}
func websocketURL(r *http.Request) string {
	scheme := "wss"
	if r.TLS == nil {
		scheme = "ws"
	}
	return (&url.URL{Scheme: scheme, Host: r.Host, Path: "/v1/wg"}).String()
}

// advertisedUDPEndpoint resolves network.advertised_endpoint's host to a
// literal IP. It is sent to clients as AuthResponse.UDP and, on the client,
// passed straight into wireguard-go's "endpoint=" UAPI line (see
// wgnet.Stack.AddPeer), which is parsed with netip.ParseAddr and never does
// DNS resolution itself -- a hostname there fails with an opaque IPC error
// instead of connecting. Resolved on every call rather than once at startup
// so dynamic DNS (e.g. a home server behind a changing IP) stays usable
// across reconnects without a server restart.
// alternateUDPEndpoint returns udp with its port replaced by the opt-in
// listen.wireguard_alt port, or "" when either is unset.
func (s *Server) alternateUDPEndpoint(udp string) string {
	if udp == "" || s.Config.Listen.WireGuardAlt == "" {
		return ""
	}
	host, _, err := net.SplitHostPort(udp)
	if err != nil {
		return ""
	}
	_, port, err := net.SplitHostPort(s.Config.Listen.WireGuardAlt)
	if err != nil {
		return ""
	}
	return net.JoinHostPort(host, port)
}

func (s *Server) advertisedUDPEndpoint() string {
	hostport := s.Config.Network.AdvertisedEndpoint
	if hostport == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		s.log.Warn("network.advertised_endpoint is not a valid host:port", "value", hostport, "error", err)
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return hostport // already a literal IP; skip the DNS round trip
	}
	ips, err := net.DefaultResolver.LookupIPAddr(context.Background(), host)
	if err != nil || len(ips) == 0 {
		s.log.Warn("failed to resolve network.advertised_endpoint", "host", host, "error", err)
		return ""
	}
	ip := ips[0].IP
	for _, addr := range ips {
		if v4 := addr.IP.To4(); v4 != nil {
			ip = v4
			break
		}
	}
	return net.JoinHostPort(ip.String(), port)
}
func (s *Server) websocket(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	data := s.data
	s.mu.Unlock()
	if data == nil || data.ws == nil {
		http.Error(w, "data plane unavailable", http.StatusServiceUnavailable)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	v, ok := s.sessions.Get(token)
	if !ok {
		s.log.Debug("WebSocket fallback rejected: invalid session")
		http.Error(w, "invalid session", http.StatusUnauthorized)
		return
	}
	if v.Adaptive != nil {
		http.NotFound(w, r)
		return
	}
	// Keyed by WireGuardPublicKey, not session ID: the key is stable across a
	// renewal (which mints a new session ID) so the fallback connection the
	// client opened once at Connect time keeps working after renewal instead
	// of being torn down (see dropSession / renew).
	s.log.Debug("WebSocket fallback connected", "session", v.ID, "wireguard_public_key", v.WireGuardPublicKey)
	if err := data.ws.WebSocket.ServeHTTP(w, r, v.WireGuardPublicKey); err != nil {
		s.log.Warn("WebSocket fallback rejected", "error", err)
	}
}

// punch answers the opportunistic direct-UDP upgrade's candidate exchange
// (see directudp.go). It always requires a valid session, even on a caller's
// first, addr-less request that only wants RelayReflectAddr: an
// unauthenticated caller has no business learning either the server's own
// NAT-mapped candidate or the relay's reflector address.
func (s *Server) punch(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	sess, ok := s.sessions.Get(token)
	if !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}
	if sess.Adaptive != nil {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	d := s.direct
	s.mu.Unlock()
	if d == nil {
		http.Error(w, "direct-connection upgrade not available", http.StatusNotFound)
		return
	}
	var body protocol.PunchRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body) != nil {
		fail(w, 400, protocol.ErrorInvalidRequest, "invalid request")
		return
	}
	if body.ClientAddr != "" {
		if addr, err := netip.ParseAddrPort(body.ClientAddr); err == nil {
			go d.primeClient(addr.String())
			if s.data != nil && s.data.multipath != nil && sess.Multipath && s.data.ws != nil {
				if ep, err := s.data.ws.UDP.ParseEndpoint(addr.String()); err == nil {
					s.data.multipath.RegisterPath(sess.WireGuardPublicKey, "direct-udp", wstransport.PathDirect, ep, sess.PathMTU)
				}
			}
		}
	}
	candidate := protocol.DirectCandidate{ServerAddr: d.selfCandidate(), RelayReflectAddr: d.relayReflect}
	// Preserve scalar fields for clients that predate relay pools while making
	// the pairing explicit for newer clients. RelayPool can later publish more
	// than one matching mapping without another wire-format change.
	write(w, 200, protocol.PunchResponse{ServerAddr: candidate.ServerAddr, RelayReflectAddr: candidate.RelayReflectAddr, Candidates: []protocol.DirectCandidate{candidate}})
}

// registerDirectTransport associates an authenticated client's reflected UDP
// source address with its stable server-side multipath peer. This makes the
// direct and WSS candidates usable in both directions for ordinary servers;
// relay-mode direct upgrades keep using /v1/punch as before.
func (s *Server) registerDirectTransport(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessions.Get(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}
	var body protocol.TransportPathRequest
	if decodeControlBody(w, r, 1<<16, &body) != nil {
		fail(w, 400, protocol.ErrorInvalidRequest, "invalid request")
		return
	}
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	sess, ok := s.sessions.Get(token)
	if !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}
	if !sess.Multipath || s.data == nil || s.data.multipath == nil || s.data.ws == nil {
		http.Error(w, "multipath transport is not active", http.StatusConflict)
		return
	}

	if _, err := netip.ParseAddrPort(body.Address); err != nil {
		fail(w, 400, protocol.ErrorInvalidRequest, "invalid UDP address")
		return
	}
	ep, err := s.data.ws.UDP.ParseEndpoint(body.Address)
	if err != nil || ep == nil {
		fail(w, 400, protocol.ErrorInvalidRequest, "invalid UDP address")
		return
	}
	s.data.multipath.RegisterPath(sess.WireGuardPublicKey, "direct-udp", wstransport.PathDirect, ep, sess.PathMTU)
	w.WriteHeader(http.StatusNoContent)
}

// udpRelayHandler answers a client's request for a session on the relay's
// UDP-relay forwarding tier (see pkg/server/udprelay.go) -- the middle rung
// between the WebSocket fallback and the full direct-UDP escape /v1/punch
// answers. Like punch, it always requires a valid session: an
// unauthenticated caller has no business obtaining a forwarding session. A
// 404 (tier not available, or this server isn't relaying at all) is the
// expected steady state when relay.enabled is false or the relay hasn't
// enabled listen.udp_relay -- postUDPRelay on the client side treats it
// exactly like a 404 from /v1/punch, not an error worth logging.
func (s *Server) udpRelayHandler(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessions.Get(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}
	var body protocol.UDPRelayRequest
	_ = decodeControlBody(w, r, 4096, &body)

	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	// Keep session validation and allocation in the same lifecycle operation
	// as renewal/revocation, so a late request cannot resurrect a dropped peer.
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	sess, ok := s.sessions.Get(token)
	if !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}
	u := s.udpr.Load()
	if u == nil || sess.Adaptive != nil || sess.WireGuardPublicKey == "" {
		http.Error(w, "udp relay tier not available", http.StatusNotFound)
		return
	}
	// A malformed or empty body just means no client-observed stats this
	// call -- the same "missing telemetry is normal" tolerance every other
	// best-effort counter in this codebase gets, not a request error.
	write(w, 200, u.sessionFor(r.Context(), sess.WireGuardPublicKey, sess.Multipath, sess.PathMTU, body.Stats))
}

func (s *Server) renew(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.sessions.Get(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")); !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}
	var body protocol.RenewRequest
	if decodeControlBody(w, r, 1<<20, &body) != nil {
		fail(w, 400, protocol.ErrorInvalidRequest, "invalid request")
		return
	}
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	old, ok := s.sessions.Get(t)
	if !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}

	if old.managed != nil {
		payload, err := json.Marshal(body)
		if err != nil || !hmac.Equal([]byte(old.managed.RenewalProof(pqsession.RenewalRequest, t, payload)), []byte(r.Header.Get(pqsession.RenewalHeader))) {
			s.observe("pq_renewal_confirmation_failed", old.Method)
			fail(w, 403, "pq_confirmation_failed", "managed renewal authorization failed")
			return
		}
	}
	grants := make([]TunnelConfig, 0)
	for _, p := range old.Tunnels {
		for _, c := range s.Config.Tunnels {
			if c.Name == p.Name {
				grants = append(grants, c)
			}
		}
	}
	grants, ttl, err := s.authorize(r, authContext{
		Method: old.Method, Identity: old.Identity, Fingerprint: old.Fingerprint, Issuer: old.Issuer, Groups: old.Groups, SessionID: old.ID,
	}, body.Info, grants)
	if err != nil {
		s.sessions.Delete(t)
		s.dropSession(old)
		s.observe("authorization_denied", old.Method)
		s.audit("authorization_denied", old, "renewal authorization denied", 0)
		fail(w, 403, protocol.ErrorNotAllowed, "authorization denied")
		return
	}
	if old.managed != nil {
		bounded, renew := old.managed.RenewalTTL(time.Now(), ttl)
		if !renew {
			s.observe("pq_fresh_exchange_required", old.Method)
			fail(w, 409, "pq_reauthentication_required", "fresh managed authentication required")
			return
		}
		ttl = bounded
	}
	v := make([]protocol.Tunnel, 0, len(grants))
	for _, g := range grants {
		v = append(v, protocol.Tunnel{Name: g.Name, Description: g.Description, VirtualPort: g.VirtualPort, Protocol: g.Protocol, UDPIdleTimeout: g.UDPIdleTimeout, LocalPort: g.LocalPort, LocalHost: g.LocalHost, TargetHint: g.Target, EgressClass: g.egressClass(), EgressUDP: g.nativeSOCKSEgress(), EgressNumericDomain: g.nativeSOCKSEgress(), EgressDestinationBind: g.nativeSOCKSEgress() && g.Socks.AllowDestinationBinding,
			Instructions: g.Instructions, DocsURL: g.DocsURL})
	}
	// Deliberately not dropSession here: WireGuardPublicKey and TunnelIP carry
	// over unchanged into the renewed session below, and both the WireGuard
	// device peer and the WebSocket fallback connection are keyed by that
	// public key (not the session ID/token that just changed), so they stay
	// valid across renewal without being torn down and reopened.
	n, ok := s.sessions.renew(t, v, ttl, body.Info, s.adaptive.resetFlows)
	if !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}
	if old.managed == nil && old.Adaptive == nil && old.WireGuardPublicKey != "" {
		_ = s.addPeer(old.WireGuardPublicKey, old.TunnelIP)
	}
	s.log.Debug("session renewed", "old_session", old.ID, "session", n.ID, "identity", n.Identity, "tunnels", tunnelNames(v), "ttl_seconds", int(ttl.Seconds()))
	s.observe("session_renewed", n.Method)
	s.audit("session_renewed", n, "", 0)
	response := protocol.AuthResponse{VerifiedCompanion: n.companion, SessionID: n.ID, Token: n.Token, TTLSeconds: int(ttl.Seconds()), Tunnels: v, Identity: n.Identity, Method: n.Method, ServerName: s.Config.Listen.Name, PortalEnabled: s.Config.Portal.Enabled, Multipath: n.Multipath, TransportCapabilities: transportCapabilities(n.Multipath, n.PathMTU, n.Promote)}
	if n.Adaptive == nil {
		response.UDP = s.advertisedUDPEndpoint()
		response.UDPAlt = s.alternateUDPEndpoint(response.UDP)
	} else {
		response.Adaptive = s.adaptive.renew(n)
		if response.Adaptive == nil {
			s.sessions.Delete(n.Token)
			s.dropSession(n)
			fail(w, 503, protocol.ErrorNoCapacity, "adaptive carrier unavailable")
			return
		}
		response.TransportCapabilities = n.Adaptive.Capabilities()
	}
	if n.managed != nil {
		payload, err := json.Marshal(response)
		if err != nil {
			fail(w, 500, protocol.ErrorInvalidRequest, "could not encode renewal")
			return
		}
		w.Header().Set(pqsession.RenewalHeader, n.managed.RenewalProof(pqsession.RenewalResponse, t, payload))
		w.Header().Set("Content-Type", "application/json")
		w.Write(payload)
		return
	}
	write(w, 200, response)
}
func (s *Server) disconnect(w http.ResponseWriter, r *http.Request) {
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	old, ok := s.sessions.Get(t)
	if !ok {
		fail(w, 401, protocol.ErrorInvalidRequest, "invalid session")
		return
	}
	s.sessions.Delete(t)
	s.dropSession(old)
	s.log.Debug("session disconnected", "session", old.ID, "identity", old.Identity)
	s.observe("session_disconnected", old.Method)
	s.audit("session_disconnected", old, "", 0)
	w.WriteHeader(http.StatusNoContent)
}

// authorizedEntry reports whether k is present in the authorized-key
// directory and returns the comment recorded on the matching entry. The
// comment is sourced here, from the server's own files, rather than from the
// client's request, because it participates in grant matching (matchesAllow)
// and a client controls the comment on the key it presents.
//
// It scans every entry without an early exit so a match's position in the
// directory is not observable in the response time, matching the intent of the
// constant-time digest comparison it already used.
func (s *Server) authorizedEntry(k interface{ Marshal() []byte }) (string, bool) {
	return s.scanAuthorizedKeys(func(p ssh.PublicKey) bool {
		return subtle.ConstantTimeCompare([]byte(sshkey.Digest(k.Marshal())), []byte(sshkey.Digest(p.Marshal()))) == 1
	})
}

// authorizedFingerprintEntry is authorizedEntry keyed by an already-known
// fingerprint, for re-evaluating a live session on configuration reload.
func (s *Server) authorizedFingerprintEntry(fp string) (string, bool) {
	return s.scanAuthorizedKeys(func(p ssh.PublicKey) bool {
		return subtle.ConstantTimeCompare([]byte(fp), []byte(sshkey.Fingerprint(p))) == 1
	})
}

// scanAuthorizedKeys reads every readable file in the authorized-key
// directory and returns the comment on the first entry match accepts. It
// deliberately keeps scanning after a match; see authorizedEntry.
//
// The directory is read on every call rather than cached: a cache invalidated
// by the config watcher would keep authenticating a key whose file was
// deleted if the watcher ever misses the event, which is a worse failure than
// the read cost (see docs/SECURITY.md).
func (s *Server) scanAuthorizedKeys(match func(ssh.PublicKey) bool) (string, bool) {
	entries, err := os.ReadDir(s.Config.Auth.AuthorizedKeysDir)
	if err != nil {
		return "", false
	}
	comment, found := "", false
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, er := os.ReadFile(filepath.Join(s.Config.Auth.AuthorizedKeysDir, e.Name()))
		if er != nil {
			continue
		}
		p, c, er := sshkey.ParsePublic(b)
		if er != nil {
			continue
		}
		if match(p) && !found {
			comment, found = c, true
		}
	}
	return comment, found
}

// grantSubject is the principal a tunnel's allow list is matched against.
// Matching stays scoped to Method so an SSH key comment can never be
// confused for an OIDC email, and vice versa (see docs/PROTOCOL.md).
type grantSubject struct {
	Method      string // "ssh" or "oidc"
	Fingerprint string
	Comment     string
	Email       string
	Domain      string // includes the leading "@"
	Groups      []string
}

func matchesAllow(sub grantSubject, entry string) bool {
	if entry == "*" {
		return true
	}
	switch sub.Method {
	case "ssh":
		return entry == sub.Fingerprint || (sub.Comment != "" && entry == sub.Comment)
	case "oidc":
		if entry == sub.Email || (sub.Domain != "" && entry == sub.Domain) {
			return true
		}
		if group, ok := strings.CutPrefix(entry, "group:"); ok {
			for _, g := range sub.Groups {
				if g == group {
					return true
				}
			}
		}
	}
	return false
}

func (s *Server) grants(sub grantSubject) []TunnelConfig {
	var out []TunnelConfig
	for _, t := range s.Config.Tunnels {
		for _, a := range t.Allow {
			if matchesAllow(sub, a) {
				out = append(out, t)
				break
			}
		}
	}
	return out
}

// authContext carries the identity fields authorize() forwards to the
// authorizer hook; method-specific fields are zero for the other method.
type authContext struct {
	Method      string
	Identity    string
	Fingerprint string
	Comment     string
	Issuer      string
	Groups      []string
	SessionID   string
}

func (s *Server) authorize(r *http.Request, ac authContext, info protocol.ClientInfo, grants []TunnelConfig) ([]TunnelConfig, time.Duration, error) {
	names := make([]string, len(grants))
	for i, g := range grants {
		names[i] = g.Name
	}
	extra := map[string]string{"os": info.OS, "arch": info.Arch, "hostname": info.Hostname, "username": info.Username, "client_version": info.ClientVersion}
	for k, v := range info.Extra {
		extra[k] = v
	}
	result, err := Authorize(r.Context(), s.Config.Authorizer, AuthorizationInput{
		SourceIP: r.RemoteAddr, KeyFingerprint: ac.Fingerprint, KeyComment: ac.Comment,
		AuthMethod: ac.Method, Identity: ac.Identity, Issuer: ac.Issuer, Groups: ac.Groups,
		SessionID: ac.SessionID, ClientInfo: extra, GrantedTunnels: names, RequestedAt: time.Now(),
	})
	if err != nil {
		if s.Config.Authorizer.WebhookURL != "" || s.Config.Authorizer.Exec != "" {
			s.observe("authorization_hook_denied", ac.Method)
			s.auditLifecycle("authorization_hook_denied", ac.Method, "hook_error")
			s.log.Warn("authorization hook denied request", "event", "authorization_hook_denied", "method", ac.Method, "reason_category", "hook_error")
		}
		return nil, 0, err
	}
	if !result.Allow {
		if s.Config.Authorizer.WebhookURL != "" || s.Config.Authorizer.Exec != "" {
			s.observe("authorization_hook_denied", ac.Method)
			s.auditLifecycle("authorization_hook_denied", ac.Method, "hook_denied")
			s.log.Info("authorization hook denied request", "event", "authorization_hook_denied", "method", ac.Method, "reason_category", "hook_denied")
		}
		return nil, 0, fmt.Errorf("authorizer denied")
	}
	if result.AllowedTunnels != "*" {
		allowed := map[string]bool{}
		if a, ok := result.AllowedTunnels.([]any); ok {
			for _, x := range a {
				if n, ok := x.(string); ok {
					allowed[n] = true
				}
			}
		}
		f := grants[:0]
		for _, g := range grants {
			if allowed[g.Name] {
				f = append(f, g)
			}
		}
		grants = f
	}
	ttl := s.Config.Auth.SessionTTL
	if result.TTLSeconds > 0 && time.Duration(result.TTLSeconds)*time.Second < ttl {
		ttl = time.Duration(result.TTLSeconds) * time.Second
	}
	return grants, ttl, nil
}

// Reload safely replaces runtime configuration. Tunnel additions, removals,
// and target/virtual_port changes take effect immediately by recycling the
// affected data-plane listeners, and an explicit TLS cert_file/key_file pair
// is re-read from disk so a renewed certificate is served without a
// restart. Listener address, cert_file/key_file *paths*, tunnel-CIDR, and
// relay changes are intentionally ignored until restart: relay mode changes
// which net.Listener cmd/ntwire-server passes to ServeTLS, which Handler()
// never sees, so there is nothing here for it to hot-reload. The opt-in
// listen.wireguard_alt and listen.tcp (part of Listen), relay.tcp, and
// transport.metrics/transport.mtu_aware (read when the data plane starts)
// are likewise restart-only; transport.promotion applies to sessions
// created after the reload.
func (s *Server) Reload(c Config) {
	s.reload(c)
}

func (s *Server) reload(c Config) bool {
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	c.Listen = s.Config.Listen
	c.TLS = s.Config.TLS
	c.Relay = s.Config.Relay
	c.Network.TunnelCIDR = s.Config.Network.TunnelCIDR
	c.Network.WireGuardPrivateKeyFile = s.Config.Network.WireGuardPrivateKeyFile
	c.Transport.Metrics = s.Config.Transport.Metrics
	c.Transport.MTUAware = s.Config.Transport.MTUAware
	c.Transport.Adaptive = s.Config.Transport.Adaptive
	c.Transport.AdaptiveMaxLanes = s.Config.Transport.AdaptiveMaxLanes
	c.Transport.AdaptiveUDPPort = s.Config.Transport.AdaptiveUDPPort
	c.Transport.AdaptiveUDPAltPort = s.Config.Transport.AdaptiveUDPAltPort
	c.Transport.AdaptiveTunnelMTU = s.Config.Transport.AdaptiveTunnelMTU
	c.Transport.QUICListen = s.Config.Transport.QUICListen
	c.Transport.AdaptiveHTTP2 = s.Config.Transport.AdaptiveHTTP2
	c.Transport.HTTP3Listen = s.Config.Transport.HTTP3Listen
	c.Acceleration.override = s.Config.Acceleration.override
	if s.Config.Acceleration.effective() != c.Acceleration.effective() {
		s.log.Info("acceleration configuration changes require restart")
	}
	c.Acceleration = s.Config.Acceleration
	oldNative := s.Config.NativeWireGuard.Peers
	oldNativeEnabled := s.Config.NativeWireGuard.Enabled
	oldIssuers := s.Config.Auth.OIDC.Issuers
	required := c.Security.PostQuantum.Mode == "required"
	if s.tlsManager != nil {
		if err := s.tlsManager.reload(required); err != nil {
			if required && s.Config.Security.PostQuantum.Mode != "required" {
				s.log.Error("configuration reload rejected; required mode needs an independent origin", "error", err)
				return false
			}
			s.log.Warn("TLS certificate reload failed, keeping previous certificate", "error", err)
		}
	} else if required {
		s.log.Error("configuration reload rejected; required mode needs an independent origin")
		return false
	}
	s.Config = c
	s.policies = map[string]*compiledPolicy{}
	for name, policy := range c.DestinationPolicies {
		if compiled, err := compilePolicy(policy, s.asn); err == nil {
			s.policies[name] = compiled
		}
	}
	if !reflect.DeepEqual(oldIssuers, c.Auth.OIDC.Issuers) {
		s.oidc = newVerifiers(c, s.log)
	}
	// Retire conflicting dynamic identities before installing native AllowedIPs.
	// Dropping after installation could remove the replacement peer itself.
	if c.NativeWireGuard.Enabled {
		for _, session := range s.sessions.All() {
			for _, peer := range c.NativeWireGuard.Peers {
				key, _ := wgnet.CanonicalPublicKey(peer.PublicKey)
				ip, _ := netip.ParseAddr(peer.TunnelIP)
				if sessionConflictsNative(session, key, ip) {
					s.sessions.Delete(session.Token)
					s.dropSession(session)
					break
				}
			}
		}
	}
	s.reloadTunnels(c.Tunnels)
	if oldNativeEnabled != c.NativeWireGuard.Enabled || !reflect.DeepEqual(oldNative, c.NativeWireGuard.Peers) {
		s.nativePeerLifetime = token()
		if !oldNativeEnabled {
			oldNative = nil
		}
		nextNative := c.NativeWireGuard.Peers
		if !c.NativeWireGuard.Enabled {
			nextNative = nil
		}
		if err := s.reconcileNativePeers(oldNative, nextNative); err != nil {
			// A failed device mutation leaves peer identity and AllowedIPs uncertain.
			// Fence this device before releasing the configuration lock.
			closeErr := s.data.stack.Close()
			s.log.Error("native peer reconciliation failed; data plane requires restart", "error", err, "close_error", closeErr)
		}
	}
	validIssuers := map[string]bool{}
	for _, iss := range c.Auth.OIDC.Issuers {
		validIssuers[iss.Name] = true
	}
	for _, v := range s.sessions.All() {
		if required && (v.managed == nil || !v.managed.PinnedOrigin()) {
			s.sessions.Delete(v.Token)
			s.dropSession(v)
			continue
		}
		if v.Method == "ssh" {
			enrolled := c.Auth.CompanionKeys[v.Fingerprint]
			current := ""
			if key, err := pqidentity.Public(enrolled); err == nil {
				current = pqidentity.ID(key)
			}
			if current != v.companion || c.Auth.RequireHybridSSH && current == "" {
				s.sessions.Delete(v.Token)
				s.dropSession(v)
				continue
			}
		}
		if v.Method == "oidc" {
			if !validIssuers[v.Issuer] {
				s.sessions.Delete(v.Token)
				s.dropSession(v)
				s.observe("authorization_revoked", v.Method)
				auditRecord(s.auditLog, s.log, "authorization_revoked", v, "issuer removed on configuration reload", 0)
				continue
			}
			allowed := map[string]TunnelConfig{}
			for _, g := range s.grants(grantSubject{Method: "oidc", Email: v.Identity, Domain: emailDomain(v.Identity), Groups: v.Groups}) {
				allowed[g.Name] = g
			}
			s.reconcileTunnels(v, allowed)
			continue
		}
		comment, known := s.authorizedFingerprintEntry(v.Fingerprint)
		if !known {
			s.sessions.Delete(v.Token)
			s.dropSession(v)
			s.observe("authorization_revoked", v.Method)
			auditRecord(s.auditLog, s.log, "authorization_revoked", v, "SSH authorization removed on configuration reload", 0)
			continue
		}
		// Same comment source as auth(), so a comment-granted session is
		// re-evaluated against the grant it actually holds instead of being
		// dropped for lack of a comment on every reload.
		allowed := map[string]TunnelConfig{}
		for _, g := range s.grants(grantSubject{Method: "ssh", Fingerprint: v.Fingerprint, Comment: comment}) {
			allowed[g.Name] = g
		}
		s.reconcileTunnels(v, allowed)
	}
	s.log.Info("lifecycle event", "event", "configuration_reloaded")
	s.observe("configuration_reloaded", "")
	s.logSecurityCapabilities(c)
	return true
}

func (s *Server) reconcileTunnels(v Session, allowed map[string]TunnelConfig) {
	for _, old := range v.Tunnels {
		current, ok := allowed[old.Name]
		// A cached capability must never reach a replacement service that
		// can process the literal with different authorization semantics.
		if ok && (!old.EgressNumericDomain || current.nativeSOCKSEgress() && old.VirtualPort == current.VirtualPort) {
			continue
		}
		s.sessions.Delete(v.Token)
		s.dropSession(v)
		s.observe("tunnel_grant_revoked", v.Method)
		auditRecord(s.auditLog, s.log, "tunnel_grant_revoked", v, "tunnel grant changed on configuration reload", 0)
		return
	}
}

func emailDomain(email string) string {
	if i := strings.LastIndex(email, "@"); i >= 0 {
		return email[i:]
	}
	return ""
}

// allowSource caps authentication attempts per source address. In relay mode
// the address comes from RelayOpen.client_addr, which docs/SECURITY.md already
// documents as relay-controlled, so this bounds honest load rather than a
// determined attacker behind a hostile relay.
func (s *Server) allowSource(remote string) bool { return s.rates.Allow(sourceHost(remote)) }
func sourceHost(remote string) string {
	host, _, _ := net.SplitHostPort(remote)
	if host == "" {
		host = remote
	}
	return host
}
func (s *Server) audit(event string, session Session, reason string, risk int) {
	s.mu.Lock()
	l := s.auditLog
	s.mu.Unlock()
	auditRecord(l, s.log, event, session, reason, risk)
}

func auditRecord(l, fallback *slog.Logger, event string, session Session, reason string, risk int) {
	if l == nil {
		l = fallback
	}
	l.Info("audit", "event", event, "session_id", session.ID, "method", session.Method, "fingerprint", session.Fingerprint, "reason", reason, "risk_score", risk)
}
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, code, msg string) {
	write(w, status, protocol.Error{Error: msg, Code: code})
}

// decodeControlBody never runs under operationMu. A byte cap alone cannot
// bound a peer that stops sending halfway through its request body.
func decodeControlBody(w http.ResponseWriter, r *http.Request, limit int64, value any) error {
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	defer controller.SetReadDeadline(time.Time{})
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(value)
}
