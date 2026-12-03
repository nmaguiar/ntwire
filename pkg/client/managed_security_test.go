package client

import (
	"crypto/tls"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nmaguiar/ntwire/internal/pqidentity"
	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/server"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
)

func TestManagedWireGuardThroughOriginAndIngress(t *testing.T) {
	for _, tc := range []struct {
		name, mode string
		proxied    bool
	}{{"direct_auto", "auto", false}, {"direct_required", "required", false}, {"terminating_ingress", "required", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newReconnectFixture(t)
			cfg := f.serverConfig("100.77.9.0/24", 18320, true, server.TransportConfig{Adaptive: true, AdaptiveMaxLanes: 2})
			cfg.Auth.MaxSessionsPerKey = 1
			companion := filepath.Join(f.dir, "pq.key")
			pub, err := pqidentity.Generate(companion)
			if err != nil {
				t.Fatal(err)
			}
			line, err := sshkey.PublicFromPrivate(f.key)
			if err != nil {
				t.Fatal(err)
			}
			key, _, err := sshkey.ParsePublicString(line)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Auth.CompanionKeys = map[string]string{sshkey.Fingerprint(key): pub}
			cfg.Auth.RequireHybridSSH = true
			originPin := ""
			if tc.mode == "required" {
				cfg.TLS.OriginKeyFile = filepath.Join(f.dir, "origin.key")
				originPin, err = server.GenerateOriginIdentity(cfg.TLS.OriginKeyFile)
				if err != nil {
					t.Fatal(err)
				}
				cfg.TLS.OriginCertFile = cfg.TLS.OriginKeyFile + ".crt"
			}
			cfg.TLS.Ephemeral = true
			cfg.Security.PostQuantum.Mode = tc.mode
			manager, err := server.NewTLSManager(cfg)
			if err != nil {
				t.Fatal(err)
			}
			s := server.New(cfg, slog.New(slog.DiscardHandler))
			s.SetTLSManager(manager)
			if err := s.StartUserspaceDataPlane(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			var loseConfirmation atomic.Bool
			var discoveryRequests atomic.Int64
			handler := s.Handler()
			h := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/info" {
					discoveryRequests.Add(1)
				}
				if r.URL.Path == "/v1/auth/pq/ssh" && loseConfirmation.Swap(false) {
					committed := httptest.NewRecorder()
					handler.ServeHTTP(committed, r)
					if committed.Code != http.StatusOK {
						t.Errorf("could not exercise lost response after server commit: %d", committed.Code)
					}
					http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
					return
				}
				handler.ServeHTTP(w, r)
			}))
			h.TLS = manager.Config()
			pair, err := h.TLS.GetCertificate(nil)
			if err != nil {
				t.Fatal(err)
			}
			h.TLS.Certificates = []tls.Certificate{*pair}
			h.EnableHTTP2 = true
			h.StartTLS()
			t.Cleanup(h.Close)
			if tc.proxied {
				target, _ := url.Parse(h.URL)
				reverse := httputil.NewSingleHostReverseProxy(target)
				reverse.Transport = h.Client().Transport
				h = httptest.NewTLSServer(reverse)
				t.Cleanup(h.Close)
				if originPin == manager.Fingerprint() {
					t.Fatal("origin and outer TLS pins unexpectedly equal")
				}
			}
			ca := filepath.Join(f.dir, "server.pem")
			if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.Certificate().Raw}), 0600); err != nil {
				t.Fatal(err)
			}
			o := Options{CompanionKeyFile: companion, CAFile: ca, OriginPin: originPin, PostQuantumMode: tc.mode, AdaptiveCarrier: true, NoDirectUpgrade: true, NoWebUI: true, NoSystemProxy: true, KnownServersFile: filepath.Join(f.dir, "known"), StatusFile: filepath.Join(f.dir, "status"), renewInterval: time.Hour, Logger: slog.New(slog.DiscardHandler)}
			if originPin != "" {
				missing := o
				missing.OriginPin = ""
				_, err := ConnectWithOptions(h.URL, f.key, protocol.ClientInfo{}, missing)
				if err == nil || !strings.Contains(err.Error(), "independently verified --origin-pin") {
					t.Fatalf("required client accepted an outer origin advertisement: %v", err)
				}
				if discoveryRequests.Load() != 0 {
					t.Fatal("required client consulted unpinned discovery")
				}
				direct, err := h.Client().Post(h.URL+"/v1/auth/pq/ssh", "application/json", strings.NewReader("{}"))
				if err != nil {
					t.Fatal(err)
				}
				direct.Body.Close()
				if direct.StatusCode != http.StatusForbidden {
					t.Fatalf("direct managed authentication returned %d", direct.StatusCode)
				}
			}
			c, err := ConnectWithOptions(h.URL, f.key, protocol.ClientInfo{}, o)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(c.Close)
			if c.Response.VerifiedCompanion == "" || !c.State().Security.ManagedPSKInstalled {
				t.Fatal("missing installed parent PSK")
			}
			wantTrust := "outer-tls"
			if originPin != "" {
				wantTrust = "pinned-inner-tls"
				remembered := o
				remembered.OriginPin, remembered.QueryOnly = "", true
				if _, err := authenticateAny(c.http, h.URL, f.key, protocol.ClientInfo{}, c.Stack.PublicKey(), remembered, "ssh", ""); err != nil {
					t.Fatalf("previously verified pin could not be reused: %v", err)
				}
			}
			if got := c.State().Security.OriginTrust; got != wantTrust {
				t.Fatalf("origin trust = %q, want %q", got, wantTrust)
			}
			tcp := dialLaneTest(t, "tcp", c.LocalAddresses[0])
			echoLaneTest(t, tcp, "parent")
			child, err := c.openAdaptiveLane(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			childTCP := dialLaneTest(t, "tcp", c.LocalAddresses[0])
			echoLaneTest(t, childTCP, "child")
			assertLaneFlows(t, c, child, 1, 1)
			req, err := http.NewRequest(http.MethodPost, h.URL+"/v1/renew", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+c.token)
			denied, err := c.http.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			denied.Body.Close()
			if denied.StatusCode != http.StatusForbidden {
				t.Fatal("bearer-only renewal accepted on a protected session")
			}
			if err := c.renew(); err != nil {
				t.Fatal(err)
			}
			echoLaneTest(t, childTCP, "renewed child")
			if tc.mode == "auto" {
				loseConfirmation.Store(true)
				if err := c.reconnect(); err == nil {
					t.Fatal("accepted a replacement without server confirmation")
				}
			}
			if err := c.reconnect(); err != nil {
				t.Fatal(err)
			}
			tcp = dialLaneTest(t, "tcp", c.LocalAddresses[0])
			echoLaneTest(t, tcp, "fresh session")
			if originPin != "" {
				o.OriginPin = "SHA256:incorrect"
				o.KnownServersFile = filepath.Join(f.dir, "first-contact")
				if extra, err := ConnectWithOptions(h.URL, f.key, protocol.ClientInfo{}, o); err == nil {
					extra.Close()
					t.Fatal("wrong origin pin accepted")
				}
			}
			o.OriginPin = ""
			if tc.mode == "required" {
				o.PostQuantumMode = "disabled"
				if extra, err := ConnectWithOptions(h.URL, f.key, protocol.ClientInfo{}, o); err == nil {
					extra.Close()
					t.Fatal("required server accepted a disabled client")
				}
			}
			cfg.Security.PostQuantum.Mode = "disabled"
			s.Reload(cfg)
			o.KnownServersFile = filepath.Join(f.dir, "known")
			o.PostQuantumMode = "auto"
			if extra, err := ConnectWithOptions(h.URL, f.key, protocol.ClientInfo{}, o); err == nil {
				extra.Close()
				t.Fatal("auto forgot previous protection after server rollback")
			}
		})
	}
}

func TestManagedFloorNormalizesAuthority(t *testing.T) {
	root := filepath.Join(t.TempDir(), "known")
	a, err := managedFloorPath(root, "https://VPN.Example.:443")
	if err != nil {
		t.Fatal(err)
	}
	b, err := managedFloorPath(root, "https://vpn.example")
	if err != nil || a != b {
		t.Fatal("authority alias lost floor")
	}
	different, err := managedFloorPath(root, "https://vpn.example:8443")
	if err != nil || different == a {
		t.Fatal("distinct origin shares floor")
	}
	if err := os.MkdirAll(a, 0700); err != nil {
		t.Fatal(err)
	}
	if retained, err := hasManagedFloor(b); err != nil || !retained {
		t.Fatal("floor not retained")
	}
}

func TestManagedOIDCWithRequiredOrigin(t *testing.T) {
	f := newReconnectFixture(t)
	idp := newFakeIdP(t, "alice@corp.com")
	cfg := f.serverConfig("100.77.9.0/24", 18320, true, server.TransportConfig{Adaptive: true})
	cfg.Auth.OIDC.Issuers = []server.OIDCIssuerConfig{{Name: "test", Issuer: idp.server.URL, ClientID: "client-1"}}
	cfg.Security.PostQuantum.Mode = "required"
	cfg.TLS.Ephemeral = true
	cfg.TLS.OriginKeyFile = filepath.Join(f.dir, "origin.key")
	pin, err := server.GenerateOriginIdentity(cfg.TLS.OriginKeyFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLS.OriginCertFile = cfg.TLS.OriginKeyFile + ".crt"
	c, _ := connectMultiLaneFixture(t, f, cfg, func(o *Options) {
		o.PostQuantumMode, o.OriginPin = "required", pin
		o.SSO, o.NoBrowser, o.TokenCacheFile = true, true, filepath.Join(f.dir, "tokens")
	})
	if security := c.State().Security; security.Identity != "oidc" || security.OriginTrust != "pinned-inner-tls" {
		t.Fatalf("unexpected OIDC security state: %+v", security)
	}
	conn := dialLaneTest(t, "tcp", c.LocalAddresses[0])
	echoLaneTest(t, conn, "OIDC through pinned origin")
}

func TestRememberedOriginPinAndReset(t *testing.T) {
	root := filepath.Join(t.TempDir(), "known")
	const base = "https://vpn.example"
	floor, err := managedFloorPath(root, base)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(floor, 0700); err != nil {
		t.Fatal(err)
	}
	if err := enforceFloorProperty(floor, "origin-pin", "pinned", true); err != nil {
		t.Fatal(err)
	}
	if err := enforceFloorProperty(floor, "origin-pin", "", false); err == nil {
		t.Fatal("implicitly lost origin binding")
	}
	if err := enforceFloorProperty(floor, "origin-pin", "replacement", true); err == nil {
		t.Fatal("implicitly replaced pin")
	}
	archived, err := ArchiveManagedFloor(root, base)
	if err != nil {
		t.Fatal(err)
	}
	if err := enforceFloorProperty(archived, "origin-pin", "pinned", false); err != nil {
		t.Fatal(err)
	}
	if found, err := hasManagedFloor(floor); err != nil || found {
		t.Fatal("reset failed")
	}
}

func TestManagedFloorWithReadOnlyProvisionedTrust(t *testing.T) {
	root := t.TempDir()
	mount := filepath.Join(root, "provisioned")
	if err := os.Mkdir(mount, 0500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(mount, 0700)
	floors := managedFloors{filepath.Join(mount, "trust", "origin"), filepath.Join(root, "state", "origin")}
	if err := floors.remember("pin", "", ""); err != nil {
		t.Fatal(err)
	}
	if seen, err := floors.established(); !seen || err != nil {
		t.Fatal("missing protected state")
	}
	if err := floors.check("origin-pin", ""); err == nil {
		t.Fatal("lost remembered pin with a read-only trust mount")
	}
}
