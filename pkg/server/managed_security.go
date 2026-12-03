package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/nmaguiar/ntwire/internal/pqsession"
	"github.com/nmaguiar/ntwire/pkg/protocol"
)

const managedSSHPath = "/v1/auth/pq/ssh"
const managedOIDCPath = "/v1/auth/pq/oidc"

// Verify possession of the actual request connection's exporter before
// dispatching to the ordinary authentication and authorization handlers.
func (s *Server) managedAuth(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	required := s.Config.Security.PostQuantum.Mode == "required"
	s.mu.Unlock()
	if required && !authenticatedInnerOrigin(r) {
		fail(w, 403, "pq_origin_required", "managed authentication requires the pinned inner origin channel")
		return
	}
	if !s.allowSource(r.RemoteAddr) {
		fail(w, 429, protocol.ErrorRateLimited, "too many authentication attempts")
		return
	}
	if !pqsession.Eligible(r.TLS) {
		fail(w, 403, "pq_unavailable", "fresh hybrid TLS 1.3 required")
		return
	}
	controller := http.NewResponseController(w)
	if err := controller.SetReadDeadline(time.Now().Add(15 * time.Second)); err == nil {
		defer controller.SetReadDeadline(time.Time{})
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	defer clear(body)
	if err != nil || !pqsession.VerifyClient(r.TLS, r.URL.Path, body, r.Header.Get(pqsession.Header)) {
		s.observe("pq_client_confirmation_failed", "")
		fail(w, 403, "pq_confirmation_failed", "managed authentication channel confirmation failed")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if r.URL.Path == managedSSHPath {
		s.auth(w, r)
	} else {
		s.authOIDC(w, r)
	}
}
func managedPath(path string) bool { return path == managedSSHPath || path == managedOIDCPath }

func principalBinding(r sessionRequest) string {
	if r.Method == "ssh" {
		return r.Fingerprint
	}
	// OIDC subjects are scoped to a verified issuer. Quoting each component
	// avoids collisions even when the subject contains punctuation.
	h := sha256.New()
	for _, v := range []string{r.OIDCIssuer, r.OIDCSubject} {
		io.WriteString(h, base64.RawStdEncoding.EncodeToString([]byte(v)))
		io.WriteString(h, ".")
	}
	return base64.RawStdEncoding.EncodeToString(h.Sum(nil))
}
func managedNonce(n string) bool { return strings.HasPrefix(n, pqsession.Suite+".") }
