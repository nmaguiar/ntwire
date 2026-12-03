package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// MASQUEGateway serves the initial HTTP/2 CONNECT data path. It exposes only
// configured synthetic FQDNs, maps each to an authenticated session grant,
// and never accepts a raw ntwire target from a client.
type MASQUEGateway struct {
	server *Server
	config MASQUEConfig
	http   *http.Server
}

func NewMASQUEGateway(server *Server, baseTLS *tls.Config) (*MASQUEGateway, error) {
	b, err := os.ReadFile(server.Config.MASQUE.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read MASQUE client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("MASQUE client CA contains no certificates")
	}
	tlsConfig := baseTLS.Clone()
	tlsConfig.ClientAuth, tlsConfig.ClientCAs = tls.RequireAndVerifyClientCert, pool
	tlsConfig.NextProtos = []string{"h2"}
	g := &MASQUEGateway{server: server, config: server.Config.MASQUE}
	g.http = &http.Server{Handler: http.HandlerFunc(g.connect), TLSConfig: tlsConfig, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	return g, nil
}

func (g *MASQUEGateway) ListenAndServe() error {
	l, err := net.Listen("tcp", g.config.Listen)
	if err != nil {
		return err
	}
	return g.http.ServeTLS(l, "", "")
}

func (g *MASQUEGateway) connect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "relay request rejected", http.StatusBadRequest)
		return
	}
	session, ok := g.server.sessions.FindID(string(r.TLS.PeerCertificates[0].SubjectKeyId))
	if !ok || !g.server.permitsNativeMASQUE(session) {
		http.Error(w, "relay request rejected", http.StatusForbidden)
		return
	}
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		http.Error(w, "relay request rejected", http.StatusBadRequest)
		return
	}
	tunnelName, ok := g.config.Tunnels[strings.TrimSuffix(strings.ToLower(host), ".")]
	if !ok || !sessionHasTunnel(session, tunnelName) {
		http.Error(w, "relay request rejected", http.StatusForbidden)
		return
	}
	tunnel, ok := g.server.tunnelConfig(tunnelName)
	if !ok || tunnel.IsSocks() || port != fmt.Sprint(tunnel.VirtualPort) {
		http.Error(w, "relay request rejected", http.StatusForbidden)
		return
	}
	g.server.observe("masque_connect", session.Method)
	g.server.audit("masque_connect", session, "allowed", 0)
	out, err := g.server.dialFixedTargetContext(r.Context(), DataPlanePrincipal{Method: session.Method, Identity: session.Identity}, tunnel)
	if err != nil {
		http.Error(w, "relay target unavailable", http.StatusBadGateway)
		return
	}
	defer out.Close()
	controller := http.NewResponseController(w)
	if err := controller.EnableFullDuplex(); err != nil {
		http.Error(w, "relay request rejected", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	if err := controller.Flush(); err != nil {
		return
	}

	stop := context.AfterFunc(r.Context(), func() { _ = out.Close() })
	defer stop()
	stopUpload := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(out, r.Body); err != nil {
			_ = out.Close()
			select {
			case <-stopUpload:
				// Download completion already unblocked the writer.
			default:
				_ = controller.SetWriteDeadline(time.Now())
			}
			return
		}
		// Keep the download open after a clean upload EOF.
		if closer, ok := out.(interface{ CloseWrite() error }); ok {
			if err := closer.CloseWrite(); err == nil {
				return
			}
		}
		_ = out.Close()
	}()
	_, _ = io.Copy(masqueFlushWriter{w, controller}, out)
	close(stopUpload)
	_ = out.Close()
	_ = r.Body.Close()
	<-done
}

type masqueFlushWriter struct {
	writer     http.ResponseWriter
	controller *http.ResponseController
}

func (w masqueFlushWriter) Write(p []byte) (int, error) {
	n, err := w.writer.Write(p)
	if err == nil {
		err = w.controller.Flush()
	}
	return n, err
}

func sessionHasTunnel(session Session, name string) bool {
	for _, tunnel := range session.Tunnels {
		if tunnel.Name == name {
			return true
		}
	}
	return false
}
