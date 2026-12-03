package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/nmaguiar/ntwire/pkg/server/webui"
)

// MetricsHandler exposes the Prometheus snapshot and optional operator
// dashboard on the metrics listener, keeping them off the public control API.
func (s *Server) MetricsHandler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /metrics", s.metrics)
	m.HandleFunc("GET /", s.dashboard)
	m.HandleFunc("GET /v1/dashboard", s.dashboardStatus)
	m.HandleFunc("GET "+AdminClientsPath, s.adminClients)
	m.HandleFunc("POST /v1/admin/sessions/{id}/revoke", s.revokeSession)
	// Per-source cap on the whole admin surface. The operator token is the only
	// thing guarding live identities and session revocation, and it is chosen by
	// hand, so guessing it must not be a line-speed exercise.
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		if !s.adminRates.Allow(host) {
			http.Error(w, "too many requests", http.StatusTooManyRequests)
			return
		}
		m.ServeHTTP(w, r)
	})
}

// revokeSession lets an operator force-end a specific session immediately,
// by the session_id dashboardStatus reports, rather than waiting for the
// session's own TTL or the next config reload to drop it (see "Revocation
// is YAML/groups change + session TTL, not instantaneous" in
// docs/SECURITY.md). It shares dashboardAllowed's gate since it is exposed
// only on the metrics listener alongside the rest of the admin surface, not
// the public control API.
func (s *Server) revokeSession(w http.ResponseWriter, r *http.Request) {
	// Header only, never the dashboard cookie: a browser will attach a cookie
	// to a cross-site POST but cannot attach an Authorization header, so this
	// is what stops a page the operator visits from revoking sessions.
	if !s.dashboardHeaderAllowed(r) {
		http.NotFound(w, r)
		return
	}
	s.operationMu.Lock()
	defer s.operationMu.Unlock()
	old, ok := s.sessions.DeleteByID(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	s.dropSession(old)
	s.log.Debug("session revoked", "session", old.ID, "identity", old.Identity)
	s.observe("session_revoked", old.Method)
	s.audit("session_revoked", old, "admin revoke", 0)
	w.WriteHeader(http.StatusNoContent)
}

// dashboard serves the optional operator console. It is deliberately opt-in:
// its data includes authenticated identities and tunnel addresses.
//
// This is the one route that still accepts ?token=, as the operator's way in.
// It exchanges the parameter for a cookie and redirects, so the token leaves
// the address bar (and therefore browser history and any Referer) before the
// page loads, and the page's own polling never carries it in a URL again.
func (s *Server) dashboard(w http.ResponseWriter, r *http.Request) {
	if token := r.URL.Query().Get("token"); token != "" {
		if !matchesAdminToken(token, s.adminToken()) {
			http.NotFound(w, r)
			return
		}
		// SameSite=Lax, not Strict: an operator commonly reaches this URL from a
		// link elsewhere (a runbook, a chat message), and Strict withholds a
		// cookie set mid-redirect on a cross-site-initiated navigation, leaving
		// them on a 404 until they reload. Lax still withholds it from
		// cross-site POSTs -- and revoke requires the Authorization header
		// regardless, so the CSRF defense does not rest on this attribute.
		http.SetCookie(w, &http.Cookie{
			Name:     adminCookie,
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   r.TLS != nil,
		})
		stripped := *r.URL
		q := stripped.Query()
		q.Del("token")
		stripped.RawQuery = q.Encode()
		http.Redirect(w, r, stripped.RequestURI(), http.StatusSeeOther)
		return
	}
	if !s.dashboardAllowed(r) {
		http.NotFound(w, r)
		return
	}
	// The console lists live identities; never let a shared cache hold it.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	fsys, err := webui.Files()
	if err != nil {
		http.Error(w, "dashboard unavailable", http.StatusInternalServerError)
		return
	}
	http.FileServer(http.FS(fsys)).ServeHTTP(w, r)
}

func (s *Server) metrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	s.writeAccelerationMetrics(w)
	sessions := s.sessions.All()
	s.mu.Lock()
	tunnelCount := len(s.Config.Tunnels)
	s.mu.Unlock()
	var managedPeers, managedLanes int
	for _, v := range sessions {
		if v.managed != nil && time.Now().Before(v.Expires) {
			managedPeers++
			managedLanes += len(v.children)
			if v.Adaptive != nil {
				managedLanes++
			}
		}
	}
	fmt.Fprintf(w, "# TYPE ntwire_wireguard_managed_psk_sessions gauge\nntwire_wireguard_managed_psk_sessions %d\n# TYPE ntwire_wireguard_managed_psk_lanes gauge\nntwire_wireguard_managed_psk_lanes %d\n", managedPeers, managedLanes)
	fmt.Fprintln(w, "# HELP ntwire_sessions Active ntwire sessions.")
	fmt.Fprintln(w, "# TYPE ntwire_sessions gauge")
	fmt.Fprintf(w, "ntwire_sessions %d\n", len(sessions))
	fmt.Fprintln(w, "# HELP ntwire_tunnels_configured Configured server tunnels.")
	fmt.Fprintln(w, "# TYPE ntwire_tunnels_configured gauge")
	fmt.Fprintf(w, "ntwire_tunnels_configured %d\n", tunnelCount)
	fmt.Fprintln(w, "# HELP ntwire_session_tunnels Granted tunnels per active session.")
	fmt.Fprintln(w, "# TYPE ntwire_session_tunnels gauge")
	fmt.Fprintln(w, "# HELP ntwire_session_latency_milliseconds Aggregate client-observed control-plane round-trip latency for active sessions.")
	fmt.Fprintln(w, "# TYPE ntwire_session_latency_milliseconds summary")
	fmt.Fprintln(w, "# HELP ntwire_session_reconnections Client control-plane reconnections reported by active sessions.")
	fmt.Fprintln(w, "# TYPE ntwire_session_reconnections gauge")
	// Metrics must not turn an authenticated identity (email, SSH fingerprint,
	// or arbitrary external subject) into a Prometheus label: it is both
	// sensitive and unbounded. Aggregate the session snapshot by the stable,
	// low-cardinality authentication method instead.
	type sessionTotals struct{ count, tunnels, latency, reconnections uint64 }
	byMethod := map[string]sessionTotals{}
	for _, session := range sessions {
		t := byMethod[session.Method]
		t.count++
		t.tunnels += uint64(len(session.Tunnels))
		t.latency += session.LatencyMillis
		t.reconnections += session.Reconnections
		byMethod[session.Method] = t
	}
	for method, totals := range byMethod {
		label := promLabel(method)
		fmt.Fprintf(w, "ntwire_session_tunnels{method=\"%s\"} %d\n", label, totals.tunnels)
		fmt.Fprintf(w, "ntwire_session_latency_milliseconds_sum{method=\"%s\"} %d\n", label, totals.latency)
		fmt.Fprintf(w, "ntwire_session_latency_milliseconds_count{method=\"%s\"} %d\n", label, totals.count)
		fmt.Fprintf(w, "ntwire_session_reconnections{method=\"%s\"} %d\n", label, totals.reconnections)
	}
	fmt.Fprintln(w, "# HELP ntwire_lifecycle_events_total Completed server lifecycle events since process start.")
	fmt.Fprintln(w, "# TYPE ntwire_lifecycle_events_total counter")
	for _, counter := range s.lifecycle.snapshot() {
		fmt.Fprintf(w, "ntwire_lifecycle_events_total{event=\"%s\",method=\"%s\"} %d\n", promLabel(counter.event), promLabel(counter.method), counter.total)
	}
	fmt.Fprintln(w, "# HELP ntwire_tunnel_bytes_to_target_total Bytes forwarded from a tunnel's client side to its target.")
	fmt.Fprintln(w, "# TYPE ntwire_tunnel_bytes_to_target_total counter")
	fmt.Fprintln(w, "# HELP ntwire_tunnel_bytes_from_target_total Bytes forwarded from a tunnel's target back to the client.")
	fmt.Fprintln(w, "# TYPE ntwire_tunnel_bytes_from_target_total counter")
	fmt.Fprintln(w, "# HELP ntwire_tunnel_connections_active Open forwarded connections for a tunnel.")
	fmt.Fprintln(w, "# TYPE ntwire_tunnel_connections_active gauge")
	type tunnelTotals struct {
		toTarget, fromTarget uint64
		active               int64
	}
	byTunnel := map[string]tunnelTotals{}
	for _, session := range sessions {
		for _, tunnel := range session.Tunnels {
			stats := s.statsFor(session.TunnelIP, tunnel.Name).snapshot()
			key := session.Method + "\x00" + tunnel.Name
			t := byTunnel[key]
			t.toTarget += stats.BytesToTarget
			t.fromTarget += stats.BytesFromTarget
			t.active += stats.Active
			byTunnel[key] = t
		}
	}
	for key, totals := range byTunnel {
		method, tunnel, _ := strings.Cut(key, "\x00")
		labels := fmt.Sprintf("tunnel=\"%s\",method=\"%s\"", promLabel(tunnel), promLabel(method))
		fmt.Fprintf(w, "ntwire_tunnel_bytes_to_target_total{%s} %d\n", labels, totals.toTarget)
		fmt.Fprintf(w, "ntwire_tunnel_bytes_from_target_total{%s} %d\n", labels, totals.fromTarget)
		fmt.Fprintf(w, "ntwire_tunnel_connections_active{%s} %d\n", labels, totals.active)
	}
	s.writeTransportMetrics(w)
}

// writeTransportMetrics emits the opt-in transport.metrics series. It writes
// nothing unless transport.metrics enabled the counters at data-plane start.
func (s *Server) writeTransportMetrics(w io.Writer) {
	counters := s.transportSwitches.Load()
	if counters == nil {
		return
	}
	fmt.Fprintln(w, "# HELP ntwire_transport_switches_total Committed multipath primary-path changes since process start.")
	fmt.Fprintln(w, "# TYPE ntwire_transport_switches_total counter")
	for _, c := range counters.snapshot() {
		fmt.Fprintf(w, "ntwire_transport_switches_total{from=\"%s\",to=\"%s\",reason=\"%s\"} %d\n", promLabel(c.from), promLabel(c.to), promLabel(c.reason), c.total)
	}
	fmt.Fprintln(w, "# HELP ntwire_sessions_by_path Multipath peers by current primary path.")
	fmt.Fprintln(w, "# TYPE ntwire_sessions_by_path gauge")
	if s.data == nil || s.data.multipath == nil {
		return
	}
	counts := s.data.multipath.PrimaryCounts()
	names := make([]string, 0, len(counts))
	for name := range counts {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		label := name
		if label == "" {
			label = "none"
		}
		fmt.Fprintf(w, "ntwire_sessions_by_path{path=\"%s\"} %d\n", promLabel(label), counts[name])
	}
}

func promLabel(v string) string {
	v = strings.ReplaceAll(v, `\`, `\\`)
	v = strings.ReplaceAll(v, "\n", `\n`)
	return strings.ReplaceAll(v, `"`, `\"`)
}
