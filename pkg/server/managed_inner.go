package server

import (
	"context"
	"crypto/tls"
	"net/http"
	"time"

	"github.com/coder/websocket"
	"github.com/nmaguiar/ntwire/internal/tlspolicy"
	"golang.org/x/net/http2"
)

type innerOriginContextKey struct{}

func authenticatedInnerOrigin(r *http.Request) bool {
	return r.Context().Value(innerOriginContextKey{}) == true
}

// Only discovery and managed authentication are reachable over an inner
// channel. It has a bounded lifetime independent of a WireGuard session.
func (s *Server) innerControl(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	m := s.tlsManager
	disabled := s.Config.Security.PostQuantum.Mode == "disabled"
	s.mu.Unlock()
	if m == nil || disabled {
		http.NotFound(w, r)
		return
	}
	if !s.innerRates.Allow(sourceHost(r.RemoteAddr)) {
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	select {
	case s.innerSlots <- struct{}{}:
		defer func() { <-s.innerSlots }()
	default:
		http.Error(w, "busy", http.StatusTooManyRequests)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	cfg := m.Config()
	cfg.GetCertificate = m.innerCertificate
	cfg.NextProtos = []string{"h2"}
	cfg.CurvePreferences = tlspolicy.HybridGroups()
	cfg.SessionTicketsDisabled = true
	inner := tls.Server(websocket.NetConn(ctx, ws, websocket.MessageBinary), cfg)
	if err := inner.HandshakeContext(ctx); err != nil || inner.ConnectionState().NegotiatedProtocol != "h2" {
		return
	}
	origin := http.HandlerFunc(func(out http.ResponseWriter, req *http.Request) {
		req.RemoteAddr = r.RemoteAddr
		if req.Method == "GET" && req.URL.Path == "/v1/info" {
			s.info(out, req)
			return
		}
		if req.Method == "POST" && managedPath(req.URL.Path) {
			ctx := context.WithValue(req.Context(), innerOriginContextKey{}, true)
			s.managedAuth(out, req.WithContext(ctx))
			return
		}
		http.NotFound(out, req)
	})
	h2 := http2.Server{MaxConcurrentStreams: 1, IdleTimeout: 10 * time.Second}
	h2.ServeConn(inner, &http2.ServeConnOpts{Context: ctx, Handler: origin, BaseConfig: &http.Server{MaxHeaderBytes: 16 << 10}})
}
