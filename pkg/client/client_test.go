package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/nmaguiar/ntwire/internal/localproxy"
	"github.com/nmaguiar/ntwire/pkg/browseropen"
	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/wgnet"
	"github.com/nmaguiar/ntwire/pkg/wstransport"
)

func TestSelectTransport(t *testing.T) {
	cases := []struct {
		name      string
		explicit  bool
		multipath bool
		udp       string
		ws        string
		wantWS    bool
		wantErr   bool
	}{
		{"direct server, UDP only", false, false, "vpn.example:51820", "", false, false},
		{"direct server, both endpoints, UDP preferred", false, false, "vpn.example:51820", "wss://vpn.example/v1/wg", false, false},
		{"multipath direct server retains WSS and UDP candidates", false, true, "vpn.example:51820", "wss://vpn.example/v1/wg", true, false},
		{"relay-only server auto-selects websocket", false, true, "", "wss://home.relay.example/v1/wg", true, false},
		{"explicit --websocket overrides UDP availability", true, false, "vpn.example:51820", "wss://vpn.example/v1/wg", true, false},
		{"explicit --websocket with no websocket endpoint errors", true, false, "vpn.example:51820", "", false, true},
		{"neither endpoint advertised errors", false, false, "", "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectTransport(tc.explicit, "", tc.multipath, tc.udp, tc.ws)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.wantWS {
				t.Fatalf("useWS = %v, want %v", got, tc.wantWS)
			}
		})
	}
}

func TestSelectTransportPreference(t *testing.T) {
	for _, tc := range []struct {
		name, transport, udp, ws   string
		multipath, wantWS, wantErr bool
	}{
		{"wss with both", "wss", "vpn.example:51820", "wss://vpn.example/v1/wg", false, true, false},
		{"wss without websocket", "wss", "vpn.example:51820", "", false, false, true},
		{"direct with both without multipath", "direct-udp", "vpn.example:51820", "wss://vpn.example/v1/wg", false, false, false},
		{"direct with both is a single-path request", "direct-udp", "vpn.example:51820", "wss://vpn.example/v1/wg", true, false, false},
		{"direct without udp", "direct-udp", "", "wss://vpn.example/v1/wg", false, false, true},
		{"relay with multipath", "udp-relay", "vpn.example:51820", "wss://vpn.example/v1/wg", true, true, false},
		{"relay without multipath", "udp-relay", "vpn.example:51820", "wss://vpn.example/v1/wg", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectTransport(false, tc.transport, tc.multipath, tc.udp, tc.ws)
			if (err != nil) != tc.wantErr || (!tc.wantErr && got != tc.wantWS) {
				t.Fatalf("selectTransport() = %v, %v", got, err)
			}
		})
	}
}

func TestShouldBootstrapDirectMultipath(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		multipathV3, forcedWS bool
		udp                   string
		want                  bool
	}{
		{"v3 direct endpoint", true, false, "203.0.113.10:51820", true},
		{"legacy peer does not bootstrap multipath", false, false, "203.0.113.10:51820", false},
		{"missing endpoint", true, false, "", false},
		{"explicit websocket", true, true, "203.0.113.10:51820", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := shouldBootstrapDirectMultipath(tc.multipathV3, tc.udp, tc.forcedWS); got != tc.want {
				t.Fatalf("shouldBootstrapDirectMultipath(%t, %q, %t) = %t, want %t", tc.multipathV3, tc.udp, tc.forcedWS, got, tc.want)
			}
		})
	}
}

func TestNormalizeTransportPreference(t *testing.T) {
	if _, err := normalizeTransportPreference(false, "wsss"); err == nil {
		t.Fatal("invalid transport accepted")
	}
	if _, err := normalizeTransportPreference(true, "direct-udp"); err == nil {
		t.Fatal("conflicting websocket and transport accepted")
	}
}

func TestMatchesIPVersion(t *testing.T) {
	cases := []struct {
		hostport, ipVersion string
		want                bool
	}{
		{"1.2.3.4:51820", "", true},
		{"[::1]:51820", "", true},
		{"1.2.3.4:51820", "4", true},
		{"1.2.3.4:51820", "6", false},
		{"[::1]:51820", "6", true},
		{"[::1]:51820", "4", false},
		{"vpn.example:51820", "4", false}, // hostname, not a literal IP
		{"", "4", false},
	}
	for _, tc := range cases {
		if got := matchesIPVersion(tc.hostport, tc.ipVersion); got != tc.want {
			t.Errorf("matchesIPVersion(%q, %q) = %v, want %v", tc.hostport, tc.ipVersion, got, tc.want)
		}
	}
}

func TestValidateAuthResponseCapabilities(t *testing.T) {
	if got, want := clientCapabilities(), []string{protocol.CapabilityMultipathV3, protocol.CapabilityPathMTUV1}; !reflect.DeepEqual(got, want) {
		t.Fatalf("clientCapabilities() = %v, want v3-only %v", got, want)
	}
	if err := validateAuthResponseCapabilities(protocol.AuthResponse{TransportCapabilities: []string{"future-transport"}}, Options{}); err != nil {
		t.Fatalf("unknown optional transport capability should be ignored: %v", err)
	}
	if err := validateAuthResponseCapabilities(protocol.AuthResponse{RequiredTransportCapabilities: []string{"future-transport"}}, Options{}); err == nil {
		t.Fatal("unknown required transport capability should fail")
	}
}

func TestInitialTransport(t *testing.T) {
	cases := []struct {
		name  string
		useWS bool
		udp   string
		want  string
	}{
		{"direct UDP", false, "vpn.example:51820", "UDP direct"},
		{"WebSocket fallback", true, "vpn.example:51820", "WSS fallback"},
		{"WebSocket without direct UDP", true, "", "WSS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := initialTransport(tc.useWS, tc.udp).String(); got != tc.want {
				t.Fatalf("initialTransport(%t, %q) = %q, want %q", tc.useWS, tc.udp, got, tc.want)
			}
		})
	}
}

func TestMultipathDescriptionDoesNotAssumeRelayForWSS(t *testing.T) {
	if got := multipathDescription(string(wstransport.PathWSS)); got != "WSS" {
		t.Fatalf("multipathDescription(WSS) = %q, want route-neutral WSS label", got)
	}
}

func TestInitialTransportState(t *testing.T) {
	cases := []struct {
		name  string
		useWS bool
		udp   string
		want  transportState
	}{
		{"direct UDP", false, "vpn.example:51820", transportStateDirect},
		{"WebSocket fallback", true, "vpn.example:51820", transportStateWSSFallback},
		{"relay WebSocket", true, "", transportStateWSSRelay},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := initialTransportState(tc.useWS, tc.udp); got != tc.want {
				t.Fatalf("initialTransportState(%t, %q) = %v, want %v", tc.useWS, tc.udp, got, tc.want)
			}
		})
	}
}

func TestTransportStateTransitions(t *testing.T) {
	cases := []struct {
		name           string
		current        transportState
		event          transportTransition
		relayAvailable bool
		want           transportState
	}{
		{"upgrade WSS to UDP relay", transportStateWSSRelay, transportUDPRelayEstablished, false, transportStateUDPRelay},
		{"upgrade WSS directly when relay tier unavailable", transportStateWSSRelay, transportDirectEstablished, false, transportStateDirectViaRelayReflector},
		{"upgrade UDP relay to direct", transportStateUDPRelay, transportDirectEstablished, true, transportStateDirectViaRelayReflector},
		{"UDP relay loss falls back to WSS", transportStateUDPRelay, transportUDPRelayLost, false, transportStateWSSRelay},
		{"direct loss steps down to warm UDP relay", transportStateDirectViaRelayReflector, transportDirectLost, true, transportStateUDPRelay},
		{"direct loss falls back to WSS", transportStateDirectViaRelayReflector, transportDirectLost, false, transportStateWSSRelay},
		{"control reconnect preserves direct route", transportStateDirect, transportControlReconnected, true, transportStateDirect},
		{"shutdown clears route", transportStateUDPRelay, transportShutdown, true, transportStateStopped},
		{"invalid direct loss from WSS is ignored", transportStateWSSRelay, transportDirectLost, false, transportStateWSSRelay},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := nextTransportState(tc.current, tc.event, tc.relayAvailable); got != tc.want {
				t.Fatalf("nextTransportState(%v, %v, %t) = %v, want %v", tc.current, tc.event, tc.relayAvailable, got, tc.want)
			}
		})
	}
}

func TestProxyFunc(t *testing.T) {
	req, err := http.NewRequest(http.MethodGet, "https://server.example/v1/info", nil)
	if err != nil {
		t.Fatal(err)
	}
	proxy, err := proxyFunc(Options{HTTPSProxy: "https://proxy.example:8443"})
	if err != nil {
		t.Fatalf("proxyFunc() error = %v", err)
	}
	u, err := proxy(req)
	if err != nil || u.String() != "https://proxy.example:8443" {
		t.Fatalf("explicit proxy = %v, %v", u, err)
	}

	proxy, err = proxyFunc(Options{HTTPSProxy: "https://proxy.example:8443", NoSystemProxy: true})
	if err != nil {
		t.Fatalf("proxyFunc(explicit, no system) error = %v", err)
	}
	u, err = proxy(req)
	if err != nil || u == nil {
		t.Fatalf("explicit proxy did not take precedence: %v, %v", u, err)
	}

	proxy, err = proxyFunc(Options{NoSystemProxy: true})
	if err != nil {
		t.Fatalf("proxyFunc(no system) error = %v", err)
	}
	if proxy != nil {
		t.Fatal("no-system-proxy returned a proxy function")
	}
}

func TestProxyFuncRejectsInvalidProxyURL(t *testing.T) {
	for _, proxy := range []string{"proxy.example:8080", "socks4://proxy.example:1080", "ftp://proxy.example:21", "https:///missing-host", "://invalid"} {
		if _, err := proxyFunc(Options{HTTPSProxy: proxy}); err == nil {
			t.Errorf("proxyFunc(%q) accepted an invalid proxy URL", proxy)
		}
	}
}

func TestProxyFuncAcceptsSOCKSURL(t *testing.T) {
	for _, proxy := range []string{"socks5://proxy.example:1080", "socks5h://proxy.example:1080", "socks5://user:pass@proxy.example:1080", "socks5h://user:pass@proxy.example:1080"} {
		if _, err := proxyFunc(Options{HTTPSProxy: proxy}); err != nil {
			t.Errorf("proxyFunc(%q) rejected a valid SOCKS proxy URL: %v", proxy, err)
		}
	}
}

func TestResolveServerTunnelIP(t *testing.T) {
	cases := []struct {
		name           string
		serverTunnelIP string
		clientIP       string
		want           string
		wantErr        bool
	}{
		{"field present, IPv4", "100.64.0.1", "100.64.0.5", "100.64.0.1", false},
		{"field present, IPv6", "fd00:ac1d::1", "fd00:ac1d::5", "fd00:ac1d::1", false},
		{"field present but invalid", "not-an-ip", "100.64.0.5", "", true},
		{"field absent, IPv4 falls back to legacy host-.1 derivation", "", "100.64.0.5", "100.64.0.1", false},
		{"field absent, IPv6 has no legacy fallback", "", "fd00:ac1d::5", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clientIP, err := netip.ParseAddr(tc.clientIP)
			if err != nil {
				t.Fatalf("test setup: invalid clientIP %q: %v", tc.clientIP, err)
			}
			got, err := resolveServerTunnelIP(tc.serverTunnelIP, clientIP)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.String() != tc.want {
				t.Fatalf("resolveServerTunnelIP() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAllowedIPsForFamily(t *testing.T) {
	cases := []struct {
		clientIP string
		want     string
	}{
		{"100.64.0.5", "0.0.0.0/0"},
		{"fd00:ac1d::5", "::/0"},
	}
	for _, tc := range cases {
		clientIP, err := netip.ParseAddr(tc.clientIP)
		if err != nil {
			t.Fatalf("test setup: invalid clientIP %q: %v", tc.clientIP, err)
		}
		if got := allowedIPsForFamily(clientIP); got != tc.want {
			t.Fatalf("allowedIPsForFamily(%q) = %q, want %q", tc.clientIP, got, tc.want)
		}
	}
}

func TestTrustServerPersistsPin(t *testing.T) {
	path := t.TempDir() + "/known_servers"
	if err := TrustServer(path, "server.example:8443", "SHA256:example"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "server.example:8443") || !strings.Contains(string(b), "SHA256:example") {
		t.Fatalf("pin was not persisted: %s", b)
	}
}

func TestReplacePortSwitchesLocalListener(t *testing.T) {
	old, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skip("sandbox does not permit loopback listeners")
		}
		t.Fatal(err)
	}
	defer old.Close()
	c := &Connection{
		Stack:          &wgnet.Stack{},
		tunnels:        []*localTunnel{{name: "database", listener: old, localAddr: old.Addr().String()}},
		LocalAddresses: []string{old.Addr().String()},
		statusFile:     t.TempDir() + "/status.json",
		bindAddr:       "127.0.0.1",
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	got, err := c.ReplacePort("database", port)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(got, ":"+strconv.Itoa(port)) || c.LocalAddresses[0] != got {
		t.Fatalf("replacement address = %q, addresses = %#v", got, c.LocalAddresses)
	}
	if _, err := net.Dial("tcp", got); err != nil {
		t.Fatalf("new listener is not accepting: %v", err)
	}
	if _, err := net.Dial("tcp", old.Addr().String()); err == nil {
		t.Fatal("old listener still accepts connections")
	}
	_ = c.tunnels[0].listener.Close()
}

// TestReplaceListenerHostOnlyChangeIsNotANoOp guards against ReplaceListener
// treating a host-only change as a no-op because it only compared ports:
// an empty host must default to the tunnel's *current* bound host, not
// c.bindAddr, and a same-port different-host request must actually rebind.
func TestReplaceListenerHostOnlyChangeIsNotANoOp(t *testing.T) {
	old, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skip("sandbox does not permit loopback listeners")
		}
		t.Fatal(err)
	}
	defer old.Close()
	port := old.Addr().(*net.TCPAddr).Port
	c := &Connection{
		Stack:          &wgnet.Stack{},
		tunnels:        []*localTunnel{{name: "database", listener: old, localAddr: old.Addr().String()}},
		LocalAddresses: []string{old.Addr().String()},
		statusFile:     t.TempDir() + "/status.json",
		// A non-loopback bindAddr that must NOT leak into the replacement
		// when host is left empty -- otherwise a port-only change would
		// silently relocate the tunnel back to this address.
		bindAddr: "0.0.0.0",
	}

	// Same port, no host given: must be a true no-op against the tunnel's
	// actual current host (127.0.0.1), not bindAddr.
	got, err := c.ReplaceListener("database", "", port)
	if err != nil {
		t.Fatal(err)
	}
	if got != old.Addr().String() {
		t.Fatalf("no-op replacement = %q, want unchanged %q", got, old.Addr().String())
	}

	// Same port number, different address family (::1 instead of
	// 127.0.0.1): must actually rebind, not be mistaken for a no-op
	// because the port half of localAddr matches.
	got, err = c.ReplaceListener("database", "::1", port)
	if err != nil {
		t.Fatal(err)
	}
	want := net.JoinHostPort("::1", strconv.Itoa(port))
	if got != want {
		t.Fatalf("host-only replacement = %q, want %q", got, want)
	}
	if _, err := net.Dial("tcp", got); err != nil {
		t.Fatalf("new listener is not accepting after host-only replacement: %v", err)
	}
	if _, err := net.Dial("tcp", old.Addr().String()); err == nil {
		t.Fatal("old 127.0.0.1 listener still accepts connections after a host-only replacement")
	}
	_ = c.tunnels[0].listener.Close()
}

func TestResolveBindAddress(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "empty defaults to loopback", in: "", want: "127.0.0.1"},
		{name: "wildcard", in: "0.0.0.0", want: "0.0.0.0"},
		{name: "specific interface", in: "192.168.1.5", want: "192.168.1.5"},
		{name: "ipv6 loopback", in: "::1", want: "::1"},
		{name: "ipv6 wildcard", in: "::", want: "::"},
		{name: "hostname rejected", in: "localhost", wantErr: true},
		{name: "garbage rejected", in: "not-an-ip", wantErr: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := resolveBindAddress(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("resolveBindAddress(%q) = %q, nil; want an error", c.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("resolveBindAddress(%q) unexpected error: %v", c.in, err)
			}
			if got != c.want {
				t.Fatalf("resolveBindAddress(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

func TestFilterIPVersion(t *testing.T) {
	v4a := net.IPAddr{IP: net.ParseIP("192.0.2.1")}
	v4b := net.IPAddr{IP: net.ParseIP("192.0.2.2")}
	v6a := net.IPAddr{IP: net.ParseIP("2001:db8::1")}
	v6b := net.IPAddr{IP: net.ParseIP("2001:db8::2")}
	mixed := []net.IPAddr{v4a, v6a, v4b, v6b}
	v6Only := []net.IPAddr{v6a, v6b}

	cases := []struct {
		name      string
		in        []net.IPAddr
		ipVersion string
		want      []net.IPAddr
	}{
		{name: "empty keeps every address", in: mixed, ipVersion: "", want: mixed},
		{name: "4 excludes ipv6, preserving resolver order", in: mixed, ipVersion: "4", want: []net.IPAddr{v4a, v4b}},
		{name: "6 excludes ipv4, preserving resolver order", in: mixed, ipVersion: "6", want: []net.IPAddr{v6a, v6b}},
		{name: "4 with no ipv4 addresses returns empty", in: v6Only, ipVersion: "4", want: []net.IPAddr{}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := filterIPVersion(append([]net.IPAddr(nil), c.in...), c.ipVersion)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("filterIPVersion(%q) = %v, want %v", c.ipVersion, got, c.want)
			}
		})
	}
}

// TestRaceResolvedDialExcludesOtherFamily is a regression test for the bug
// the advisor caught in review: dialing a single surviving candidate by
// re-handing the (still-family-ambiguous) hostname to net.Dialer would let
// the OS resolver silently reintroduce the excluded family. localhost
// resolves to both 127.0.0.1 and ::1 on every CI platform this runs on, so
// filtering to "6" here must connect over ::1, never 127.0.0.1.
func TestRaceResolvedDialExcludesOtherFamily(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback available: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	conn, err := raceResolvedDial(context.Background(), "tcp", net.JoinHostPort("localhost", port), "6")
	if err != nil {
		t.Fatalf("raceResolvedDial: %v", err)
	}
	defer conn.Close()
	if host, _, _ := net.SplitHostPort(conn.RemoteAddr().String()); host != "::1" {
		t.Fatalf("connected to %s, want ::1", host)
	}
}

func TestHTTPClientRejectsInvalidIPVersion(t *testing.T) {
	_, err := httpClient("https://example.com", Options{IPVersion: "5"})
	if err == nil {
		t.Fatal("httpClient with IPVersion \"5\" = nil error, want an error")
	}
}

func TestResolveTunnelHost(t *testing.T) {
	cases := []struct {
		name            string
		serverLocalHost string
		hosts           map[string]string
		explicitBind    bool
		bindAddr        string
		wantHost        string
		wantSoft        bool
		wantRejected    string
	}{
		{
			name:     "no overrides, no server suggestion: bindAddr default",
			bindAddr: "127.0.0.1",
			wantHost: "127.0.0.1", wantSoft: true,
		},
		{
			name:            "server local_host wins over bindAddr default",
			serverLocalHost: "127.70.0.1",
			bindAddr:        "127.0.0.1",
			wantHost:        "127.70.0.1", wantSoft: true,
		},
		{
			name:         "explicit --bind wins over server local_host",
			explicitBind: true,
			bindAddr:     "0.0.0.0",
			wantHost:     "0.0.0.0", wantSoft: false,
		},
		{
			name:            "explicit client host wins over --bind and server local_host",
			hosts:           map[string]string{"db": "127.71.0.1"},
			serverLocalHost: "127.70.0.1",
			explicitBind:    true,
			bindAddr:        "0.0.0.0",
			wantHost:        "127.71.0.1", wantSoft: true,
		},
		{
			name:            "non-loopback server local_host is rejected and falls back to bindAddr",
			serverLocalHost: "10.0.0.5",
			bindAddr:        "127.0.0.1",
			wantHost:        "127.0.0.1", wantSoft: true,
			wantRejected: "10.0.0.5",
		},
		{
			name:            "server local_host that fails to parse is rejected",
			serverLocalHost: "not-an-ip",
			bindAddr:        "127.0.0.1",
			wantHost:        "127.0.0.1", wantSoft: true,
			wantRejected: "not-an-ip",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			host, soft, rejected := resolveTunnelHost("db", c.serverLocalHost, c.hosts, c.explicitBind, c.bindAddr)
			if host != c.wantHost || soft != c.wantSoft || rejected != c.wantRejected {
				t.Fatalf("resolveTunnelHost() = (%q, %v, %q), want (%q, %v, %q)",
					host, soft, rejected, c.wantHost, c.wantSoft, c.wantRejected)
			}
		})
	}
}

func TestListenLocalUsesConfiguredPortAndFallsBackWhenOccupied(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skip("sandbox does not permit loopback listeners")
		}
		t.Fatal(err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}

	l, firstErr, err := listenLocal("127.0.0.1", port, false, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if firstErr != nil {
		t.Fatalf("firstErr = %v, want nil for an unoccupied configured port", firstErr)
	}
	if got := l.Addr().(*net.TCPAddr).Port; got != port {
		t.Fatalf("configured port = %d, want %d", got, port)
	}
	_ = l.Close()

	occupied, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	l, firstErr, err = listenLocal("127.0.0.1", port, false, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if firstErr == nil {
		t.Fatal("firstErr = nil, want the occupied-port error to be reported for logging")
	}
	if got := l.Addr().(*net.TCPAddr).Port; got == port {
		t.Fatalf("fallback retained occupied port %d", port)
	}
}

// TestListenLocalHardPortDoesNotFallBack checks that a strict (client
// --port) port mapping never falls back to an ephemeral port: its failure
// must abort the connect, not silently move the tunnel.
func TestListenLocalHardPortDoesNotFallBack(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skip("sandbox does not permit loopback listeners")
		}
		t.Fatal(err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port

	l, _, err := listenLocal("127.0.0.1", port, false, false, nil)
	if err == nil {
		_ = l.Close()
		t.Fatal("listenLocal(softPort=false) on an occupied port = nil error, want the bind error returned as-is")
	}
}

// TestListenLocalSoftHostFallsBackToLoopback exercises the platform-
// independent half of the fallback chain that a real CI machine can't:
// binding a non-127.0.0.1 loopback alias (e.g. 127.70.0.1) only works on
// Linux, so this injects a listen func that rejects any other address and
// delegates to the real net.Listen for 127.0.0.1, letting each step of the
// chain be forced deterministically by occupying (or freeing) real ports.
func TestListenLocalSoftHostFallsBackToLoopback(t *testing.T) {
	onlyLoopback := func(network, address string) (net.Listener, error) {
		host, _, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if host != "127.0.0.1" {
			return nil, fmt.Errorf("simulated: cannot assign requested address")
		}
		return net.Listen(network, address)
	}

	t.Run("soft host, soft port falls back past an occupied fallback port to 127.0.0.1:0", func(t *testing.T) {
		occupied, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			if errors.Is(err, syscall.EPERM) {
				t.Skip("sandbox does not permit loopback listeners")
			}
			t.Fatal(err)
		}
		defer occupied.Close()
		port := occupied.Addr().(*net.TCPAddr).Port

		l, firstErr, err := listenLocal("127.70.0.1", port, true, true, onlyLoopback)
		if err != nil {
			t.Fatalf("listenLocal() error = %v", err)
		}
		defer l.Close()
		if firstErr == nil {
			t.Fatal("firstErr = nil, want the initial 127.70.0.1 failure reported")
		}
		addr := l.Addr().(*net.TCPAddr)
		if addr.IP.String() != "127.0.0.1" {
			t.Fatalf("bound host = %q, want 127.0.0.1", addr.IP)
		}
		if addr.Port == port {
			t.Fatalf("bound port = %d, want a different (ephemeral) port since %d was occupied on 127.0.0.1 too", addr.Port, port)
		}
	})

	t.Run("soft host, hard port keeps the exact port on the fallback host", func(t *testing.T) {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := probe.Addr().(*net.TCPAddr).Port
		_ = probe.Close()

		l, firstErr, err := listenLocal("127.70.0.1", port, true, false, onlyLoopback)
		if err != nil {
			t.Fatalf("listenLocal() error = %v", err)
		}
		defer l.Close()
		if firstErr == nil {
			t.Fatal("firstErr = nil, want the initial 127.70.0.1 failure reported")
		}
		addr := l.Addr().(*net.TCPAddr)
		if addr.IP.String() != "127.0.0.1" || addr.Port != port {
			t.Fatalf("bound = %s, want 127.0.0.1:%d (host softened, port held exact)", addr, port)
		}
	})

	t.Run("hard port with no free fallback host:port fails outright", func(t *testing.T) {
		occupied, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer occupied.Close()
		port := occupied.Addr().(*net.TCPAddr).Port

		_, _, err = listenLocal("127.70.0.1", port, true, false, onlyLoopback)
		if err == nil {
			t.Fatal("listenLocal() = nil error, want failure: the hard port is occupied on the only fallback host too")
		}
	})

	t.Run("hard host does not fall back", func(t *testing.T) {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := probe.Addr().(*net.TCPAddr).Port
		_ = probe.Close()

		_, _, err = listenLocal("127.70.0.1", port, false, true, onlyLoopback)
		if err == nil {
			t.Fatal("listenLocal(softHost=false) = nil error, want the 127.70.0.1 failure returned as-is")
		}
	})
}

func TestStatusRoundTrip(t *testing.T) {
	path := t.TempDir() + "/status.json"
	want := Status{PID: 42, Server: "https://server.example", UIURL: "http://127.0.0.1:1234/?token=x", LocalAddresses: []string{"127.0.0.1:2345"}}
	if err := writeStatus(path, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadStatus(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.PID != want.PID || got.Server != want.Server || len(got.LocalAddresses) != 1 {
		t.Fatalf("unexpected status: %#v", got)
	}
}

func TestCountedCopyUpdatesTunnelStats(t *testing.T) {
	tunnel := &localTunnel{}
	var outgoing, incoming bytes.Buffer
	if _, err := localproxy.CopyCounted(&outgoing, strings.NewReader("request"), &tunnel.toTunnel); err != nil {
		t.Fatal(err)
	}
	if _, err := localproxy.CopyCounted(&incoming, strings.NewReader("response"), &tunnel.fromTunnel); err != nil {
		t.Fatal(err)
	}
	got := tunnel.stats()
	if got.BytesToTunnel != uint64(len("request")) || got.BytesFromTunnel != uint64(len("response")) {
		t.Fatalf("stats = %#v, want request and response byte counts", got)
	}
}

// Local listeners keep their creation order while Connection.Response is
// replaced wholesale on renew, so status and instructions must be paired with
// their grant by name: pairing by position would show one tunnel the setup
// commands -- and the loopback port -- of another.
func TestWebViewsPairGrantsByNameNotPosition(t *testing.T) {
	c := &Connection{
		Response: protocol.AuthResponse{
			TunnelIP:       "10.90.0.7",
			ServerTunnelIP: "10.90.0.1",
			// Reverse order, as a renew that dropped and re-added a grant leaves it.
			Tunnels: []protocol.Tunnel{
				{Name: "reports", Description: "reporting", DocsURL: "https://example.com/reports",
					Instructions: "run `curl http://{{.LocalHost}}:{{.LocalPort}}/`"},
				{Name: "database", Description: "postgres", DocsURL: "javascript:alert(1)"},
			},
		},
		tunnels: []*localTunnel{
			{name: "database", virtualPort: 15432, localAddr: "127.0.0.1:55432"},
			{name: "reports", virtualPort: 18080, localAddr: "127.0.0.1:58080"},
		},
		base: "https://ntwire.example:8443",
	}
	status := c.webStatus()
	if status.Tunnels[0].Description != "postgres" || status.Tunnels[1].Description != "reporting" {
		t.Fatalf("descriptions paired by position: %+v", status.Tunnels)
	}

	got := c.webInstructions().Tunnels
	// database has no instructions and an unusable docs_url, so it is omitted.
	if len(got) != 1 || got[0].Name != "reports" {
		t.Fatalf("instructions = %+v, want only reports", got)
	}
	if got[0].DocsURL != "https://example.com/reports" {
		t.Fatalf("docs URL = %q", got[0].DocsURL)
	}
	if len(got[0].Blocks) != 1 || len(got[0].Blocks[0].Spans) != 2 {
		t.Fatalf("blocks = %+v", got[0].Blocks)
	}
	if code := got[0].Blocks[0].Spans[1]; code.Text != "curl http://127.0.0.1:58080/" {
		t.Fatalf("rendered command = %q, want the reports listener's port", code.Text)
	}
}

// A tunnel started with --bind pointed at a wildcard address reports that
// literal address (e.g. 0.0.0.0:58080) in its status, but instructions must
// still render a dialable loopback address -- 0.0.0.0 is not something a
// copy-pasted curl command can connect to, and is an outright invalid
// connect target on Windows.
func TestWebInstructionsSubstituteLoopbackForWildcardBind(t *testing.T) {
	c := &Connection{
		Response: protocol.AuthResponse{
			Tunnels: []protocol.Tunnel{
				{Name: "reports", Instructions: "run `curl http://{{.LocalHost}}:{{.LocalPort}}/ via {{.LocalAddress}}`"},
			},
		},
		tunnels: []*localTunnel{{name: "reports", virtualPort: 18080, localAddr: "0.0.0.0:58080"}},
		base:    "https://ntwire.example:8443",
	}
	got := c.webInstructions().Tunnels
	if len(got) != 1 {
		t.Fatalf("instructions = %+v, want one tunnel", got)
	}
	if len(got[0].Blocks) != 1 || len(got[0].Blocks[0].Spans) != 2 {
		t.Fatalf("blocks = %+v", got[0].Blocks)
	}
	want := "curl http://127.0.0.1:58080/ via 127.0.0.1:58080"
	if code := got[0].Blocks[0].Spans[1]; code.Text != want {
		t.Fatalf("rendered command = %q, want %q (wildcard bind substituted with loopback)", code.Text, want)
	}
}

// A renewal response repeats neither the tunnel address nor the server key --
// the session keeps the ones it already has -- so renew() must not zero them
// out of Connection.Response, which the status UI and instruction templates
// read the client's addressing from.
func TestRenewKeepsAddressingFromPreviousResponse(t *testing.T) {
	renewed := protocol.AuthResponse{SessionID: "s2", Token: "t2", TTLSeconds: 900,
		Tunnels: []protocol.Tunnel{{Name: "reports", VirtualPort: 18080}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/renew" {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(renewed)
	}))
	defer srv.Close()

	c := &Connection{
		Response: protocol.AuthResponse{SessionID: "s1", Token: "t1",
			TunnelIP: "10.90.0.7", ServerTunnelIP: "10.90.0.1", ServerPublicKey: "abc=",
			TransportCapabilities: []string{protocol.CapabilityMultipathV3}},
		base: srv.URL, http: srv.Client(),
	}
	if err := c.renew(); err != nil {
		t.Fatal(err)
	}
	if c.Response.SessionID != "s2" || c.token != "t2" {
		t.Fatalf("renewal not applied: %+v", c.Response)
	}
	if c.Response.TunnelIP != "10.90.0.7" || c.Response.ServerTunnelIP != "10.90.0.1" || c.Response.ServerPublicKey != "abc=" {
		t.Fatalf("addressing lost on renew: %+v", c.Response)
	}
	if !reflect.DeepEqual(c.State().Security.TransportCapabilities, []string{protocol.CapabilityMultipathV3}) {
		t.Fatalf("State().Security.TransportCapabilities = %v, want negotiated capability preserved", c.State().Security.TransportCapabilities)
	}
}

func TestDisplayNameFallsBackToHostPortWhenServerNameUnset(t *testing.T) {
	c := &Connection{base: "https://localhost:8443"}
	if got := c.DisplayName(); got != "localhost:8443" {
		t.Fatalf("DisplayName() = %q, want host:port fallback", got)
	}
	c.Response.ServerName = "home"
	if got := c.DisplayName(); got != "home" {
		t.Fatalf("DisplayName() = %q, want configured server name", got)
	}
}

// TestStatusMatchesWebStatus checks that the exported Status accessor --
// added so a caller on another goroutine, such as a GUI, has a race-free way
// to read a Connection's live state instead of reading Response/
// LocalAddresses directly -- returns exactly what the unexported webStatus
// (served at GET /status) does.
func TestStatusMatchesWebStatus(t *testing.T) {
	c := &Connection{
		Response: protocol.AuthResponse{TTLSeconds: 42},
		base:     "https://ntwire.example:8443",
	}
	if got, want := c.Status(), c.webStatus(); !reflect.DeepEqual(got, want) {
		t.Fatalf("Status() = %+v, want %+v (webStatus())", got, want)
	}
}

func TestStateReportsTypedGUIConnectionState(t *testing.T) {
	c := &Connection{
		Response: protocol.AuthResponse{
			TTLSeconds:                    42,
			TransportCapabilities:         []string{protocol.CapabilityMultipathV3},
			RequiredTransportCapabilities: []string{protocol.CapabilityMultipathV3},
			Tunnels:                       []protocol.Tunnel{{Name: "reports", Description: "Reports"}},
		},
		base:            "https://ntwire.example:8443",
		method:          "oidc",
		issuer:          "example",
		bindAddr:        "127.0.0.1",
		options:         Options{Insecure: true},
		transportReason: "server did not advertise a direct UDP WireGuard endpoint",
		expiresAt:       time.Now().Add(42 * time.Second),
		tunnels:         []*localTunnel{{name: "reports", virtualPort: 443, localAddr: "127.0.0.1:8443"}},
	}
	c.transport.Store(uint32(transportWSSRelay))
	retryAt := time.Now().Add(time.Second)
	c.reconnectState = ReconnectState{Reconnecting: true, Attempts: 2, RetryAt: &retryAt, LastError: "temporary network failure"}

	got := c.State()
	if got.Authentication != (AuthenticationState{Method: "oidc", Issuer: "example"}) {
		t.Fatalf("Authentication = %+v", got.Authentication)
	}
	if got.Transport.Mode != TransportWebSocketRelay || got.Transport.Description != "WSS" || got.Transport.Reason == "" {
		t.Fatalf("Transport = %+v", got.Transport)
	}
	if got.Reconnect.Attempts != 2 || !got.Reconnect.Reconnecting || got.Reconnect.LastError == "" || got.Reconnect.RetryAt == nil {
		t.Fatalf("Reconnect = %+v", got.Reconnect)
	}
	if got.Expiration.TTLSeconds != 42 || got.Expiration.ExpiresAt == nil {
		t.Fatalf("Expiration = %+v", got.Expiration)
	}
	if !got.Security.InsecureTLS || !reflect.DeepEqual(got.Security.TransportCapabilities, []string{protocol.CapabilityMultipathV3}) {
		t.Fatalf("Security = %+v", got.Security)
	}
	if len(got.Tunnels) != 1 || got.Tunnels[0].Name != "reports" || got.Tunnels[0].LocalAddress != "127.0.0.1:8443" {
		t.Fatalf("Tunnels = %+v", got.Tunnels)
	}
}

func TestWebStatusReportsLiveConnectionTransport(t *testing.T) {
	c := &Connection{}
	c.transport.Store(uint32(transportUDPRelayReflector))
	if got := c.webStatus().ConnectionType; got != "UDP direct via relay reflector" {
		t.Fatalf("ConnectionType = %q", got)
	}
}

func TestStateReportsSelectedMultipathTransport(t *testing.T) {
	tests := []struct {
		name        string
		primary     wstransport.PathKind
		ladder      connectionTransport
		udpEndpoint string
		mode        TransportMode
		description string
	}{
		{"direct after WSS bootstrap", wstransport.PathDirect, transportWSSFallback, "server.example:51820", TransportUDPDirect, "UDP direct"},
		{"direct via reflector", wstransport.PathDirect, transportUDPRelayReflector, "", TransportUDPRelayReflector, "UDP direct"},
		{"UDP relay", wstransport.PathUDPRelay, transportUDPRelayReflector, "", TransportUDPRelay, "UDP via relay"},
		{"WSS with direct endpoint", wstransport.PathWSS, transportUDPDirect, "server.example:51820", TransportWebSocketFallback, "WSS"},
		{"WSS with relay-only endpoint", wstransport.PathWSS, transportUDPRelay, "", TransportWebSocketRelay, "WSS"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bind := wstransport.NewMultipathBind(nil, "test", false, wstransport.MultipathOptions{})
			bind.Scheduler().Register(string(tt.primary), tt.primary)
			bind.Scheduler().ActivateCarrier(string(tt.primary), time.Now())
			c := &Connection{multipath: bind, Response: protocol.AuthResponse{UDP: tt.udpEndpoint}}
			c.transport.Store(uint32(tt.ladder))

			got := c.State().Transport
			if got.Mode != tt.mode || got.Description != tt.description {
				t.Fatalf("transport = %q / %q, want %q / %q", got.Mode, got.Description, tt.mode, tt.description)
			}
		})
	}
}

// TestInstructionsMatchesWebInstructions is Instructions' equivalent of
// TestStatusMatchesWebStatus.
func TestInstructionsMatchesWebInstructions(t *testing.T) {
	c := &Connection{
		Response: protocol.AuthResponse{Tunnels: []protocol.Tunnel{
			{Name: "reports", DocsURL: "https://example.com/reports"},
		}},
		tunnels: []*localTunnel{{name: "reports", virtualPort: 18080, localAddr: "127.0.0.1:58080"}},
	}
	got, want := c.Instructions(), c.webInstructions()
	if len(got.Tunnels) != len(want.Tunnels) || len(got.Tunnels) != 1 || got.Tunnels[0].Name != want.Tunnels[0].Name {
		t.Fatalf("Instructions() = %+v, want %+v (webInstructions())", got, want)
	}
}

// TestRenewLoopFiresEvents drives a real renewLoop against a mock control
// plane that fails once, then succeeds, and checks that Options.OnEvent
// observes exactly the transitions a subscriber (a GUI connection manager)
// needs to render "reconnecting" -> "reconnected" state: a failed renewal
// enters backoff (EventReconnecting), the retry that recovers announces both
// that it recovered (EventReconnected) and that the session was renewed
// (EventRenewed, which also fires on every routine renewal with no failures
// at all -- not exercised by the failure path alone).
func TestRenewLoopFiresEvents(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.AuthResponse{Token: "t2", TTLSeconds: 900})
	}))
	defer srv.Close()

	events := make(chan Event, 8)
	c := &Connection{
		Response: protocol.AuthResponse{Token: "t1", TTLSeconds: 1},
		base:     srv.URL,
		http:     srv.Client(),
		stop:     make(chan struct{}),
		log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		options:  Options{OnEvent: func(e Event) { events <- e }},
	}
	go c.renewLoop()
	defer close(c.stop)

	var got []EventKind
	deadline := time.After(10 * time.Second)
	for len(got) < 3 {
		select {
		case e := <-events:
			got = append(got, e.Kind)
		case <-deadline:
			t.Fatalf("timed out waiting for events; got so far: %v", got)
		}
	}
	want := []EventKind{EventReconnecting, EventReconnected, EventRenewed}
	if len(got) != len(want) {
		t.Fatalf("event sequence = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("event sequence = %v, want %v", got, want)
		}
	}
}

// TestFireEventWithNilOnEventDoesNotPanic checks the documented contract
// that OnEvent is optional: a Connection built without one (every existing
// caller, since this field is new) must not panic when a lifecycle
// transition occurs.
func TestFireEventWithNilOnEventDoesNotPanic(t *testing.T) {
	c := &Connection{}
	c.fireEvent(Event{Kind: EventRenewed})
}

func TestCloseBoundsDisconnectAndIsIdempotent(t *testing.T) {
	oldTimeout := closeDisconnectTimeout
	closeDisconnectTimeout = 20 * time.Millisecond
	t.Cleanup(func() { closeDisconnectTimeout = oldTimeout })

	started := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer srv.Close()
	c := &Connection{base: srv.URL, token: "token", http: srv.Client(), stop: make(chan struct{})}
	startedAt := time.Now()
	c.Close()
	if elapsed := time.Since(startedAt); elapsed > time.Second {
		t.Fatalf("Close blocked for %s", elapsed)
	}
	c.Close() // idempotent even after all owned state has been released
}

func TestRenewCannotRestoreStateAfterClose(t *testing.T) {
	renewStarted := make(chan struct{})
	allowRenew := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/renew":
			close(renewStarted)
			<-allowRenew
			_ = json.NewEncoder(w).Encode(protocol.AuthResponse{Token: "new-token", TTLSeconds: 60})
		case "/v1/disconnect":
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()
	c := &Connection{Response: protocol.AuthResponse{Token: "old-token", TTLSeconds: 60}, base: srv.URL, token: "old-token", http: srv.Client(), stop: make(chan struct{})}
	errCh := make(chan error, 1)
	go func() { errCh <- c.renew() }()
	<-renewStarted
	c.Close()
	close(allowRenew)
	if err := <-errCh; err == nil {
		t.Fatal("renew succeeded after Close")
	}
	if c.Response.Token != "old-token" || c.token != "old-token" {
		t.Fatalf("closed connection state was restored: response=%q token=%q", c.Response.Token, c.token)
	}
}

func newSocksTestConnection() *Connection {
	return &Connection{
		Response: protocol.AuthResponse{Tunnels: []protocol.Tunnel{
			{Name: "egress", TargetHint: "socks"},
			{Name: "database", TargetHint: "postgres.internal:5432"},
		}},
		tunnels: []*localTunnel{
			{name: "egress", virtualPort: 11080, localAddr: "127.0.0.1:51080"},
			{name: "database", virtualPort: 15432, localAddr: "127.0.0.1:55432"},
		},
	}
}

func TestSocksTunnelLocalAddr(t *testing.T) {
	c := newSocksTestConnection()
	addr, err := c.socksTunnelLocalAddr("egress")
	if err != nil || addr != "127.0.0.1:51080" {
		t.Fatalf("socksTunnelLocalAddr(egress) = (%q, %v)", addr, err)
	}
	if _, err := c.socksTunnelLocalAddr("database"); err == nil {
		t.Fatal("socksTunnelLocalAddr(database) should reject a non-SOCKS tunnel")
	}
	if _, err := c.socksTunnelLocalAddr("nope"); err == nil {
		t.Fatal("socksTunnelLocalAddr(nope) should reject an unknown tunnel")
	}
}

// openTunnelBrowser's guard clauses must reject before it ever reaches
// browseropen.OpenSocks: this test only exercises the rejecting paths,
// since the success path launches a real browser process.
func TestOpenTunnelBrowserRejectsNonSocksOrUnknown(t *testing.T) {
	c := newSocksTestConnection()
	for _, name := range []string{"database", "nope"} {
		w := httptest.NewRecorder()
		c.openTunnelBrowser(w, name)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("openTunnelBrowser(%q) status = %d, want 400", name, w.Code)
		}
	}
}

func TestResetTunnelBrowserProfileRejectsNonSocksOrUnknown(t *testing.T) {
	c := newSocksTestConnection()
	for _, name := range []string{"database", "nope"} {
		w := httptest.NewRecorder()
		c.resetTunnelBrowserProfile(w, name)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("resetTunnelBrowserProfile(%q) status = %d, want 400", name, w.Code)
		}
	}
}

// TestTunnelBrowserRouteRejectsDotDotTunnelName guards the actual HTTP route
// (not just socksTunnelLocalAddr) against a server-supplied tunnel named
// ".." -- browserProfileKey(name) feeds name into browseropen's profile-key
// sanitizer as a path component, so unless the route itself rejects it,
// POST /tunnels/../browser/reset would depend solely on that sanitizer to
// avoid resolving outside ~/.ntwire/browser-profiles.
func TestTunnelBrowserRouteRejectsDotDotTunnelName(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	marker := filepath.Join(home, ".ntwire", "id_ed25519")
	if err := os.MkdirAll(filepath.Dir(marker), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, []byte("private key"), 0o600); err != nil {
		t.Fatal(err)
	}

	c := &Connection{Response: protocol.AuthResponse{Tunnels: []protocol.Tunnel{{Name: "..", TargetHint: "socks"}}}}
	c.startWebUI()
	defer c.Close()

	u, err := url.Parse(c.UIURL)
	if err != nil {
		t.Fatal(err)
	}
	// net/http.Client follows a POST redirect as a converted GET, which
	// would mask what actually happened here (net/http.ServeMux itself
	// 301s any unclean path, ".." included, before any handler runs) --
	// stop at the first response instead of following it, so a pass
	// reflects this server's own behavior rather than the client's.
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, action := range []string{"open", "reset"} {
		u.Path = "/tunnels/../browser/" + action
		resp, err := client.Post(u.String(), "", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusNoContent {
			t.Fatalf("%s: status = %d, want anything but success", action, resp.StatusCode)
		}
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("identity key was removed: %v", err)
	}
}

// TestResetTunnelBrowserProfileRemovesProfileDir exercises the real deletion
// path (unlike "open", it does not launch anything), pointed at a temp home
// so it never touches the real ~/.ntwire/browser-profiles.
func TestResetTunnelBrowserProfileRemovesProfileDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	c := newSocksTestConnection()
	dir, err := browseropen.ProfileDir(c.browserProfileKey("egress"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "Default"), 0o700); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	c.resetTunnelBrowserProfile(w, "egress")
	if w.Code != http.StatusNoContent {
		t.Fatalf("resetTunnelBrowserProfile(egress) status = %d, body = %s", w.Code, w.Body)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("profile dir still exists after reset: err=%v", err)
	}
}

func TestBrowserProfileKey(t *testing.T) {
	var nilConn *Connection
	if got, want := nilConn.browserProfileKey("socks"), "client-socks"; got != want {
		t.Errorf("nilConn.browserProfileKey() = %q, want %q", got, want)
	}

	cDefault := &Connection{}
	if got, want := cDefault.browserProfileKey("socks"), "client-socks"; got != want {
		t.Errorf("cDefault.browserProfileKey() = %q, want %q", got, want)
	}

	cProfile := &Connection{options: Options{Profile: "profile-123"}}
	if got, want := cProfile.browserProfileKey("socks"), "profile-123-socks"; got != want {
		t.Errorf("cProfile.browserProfileKey() = %q, want %q", got, want)
	}
}

// echoingSOCKS5Stub is a minimal SOCKS5 server: it completes the no-auth
// greeting and a CONNECT handshake with a synthetic success reply, then
// echoes exactly payloadLen bytes back before closing the connection. It
// stands in for the real SOCKS5 server a "socks" tunnel's target normally
// points at, letting the CONNECT passthrough branch of
// forwardSocksUDPAssociate be exercised end-to-end over a real peered wgnet
// stack. Closing after the echo (rather than copying forever) is what lets
// out.Read on the client side observe EOF and unblock forwardSocksUDPAssociate's
// passthrough copy -- exactly as a real remote server closing its end would.
func echoingSOCKS5Stub(t *testing.T, ln net.Listener, payloadLen int) {
	t.Helper()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		if ver, err := br.ReadByte(); err != nil || ver != 5 {
			return
		}
		n, err := br.ReadByte()
		if err != nil {
			return
		}
		methods := make([]byte, n)
		if _, err := io.ReadFull(br, methods); err != nil {
			return
		}
		if _, err := conn.Write([]byte{5, 0}); err != nil {
			return
		}
		h := make([]byte, 4)
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		rest := make([]byte, 4+2) // IPv4 address + port
		if _, err := io.ReadFull(br, rest); err != nil {
			return
		}
		if _, err := conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(br, payload); err != nil {
			return
		}
		_, _ = conn.Write(payload)
	}()
}

// TestForwardSocksUDPAssociateCountsCONNECTTraffic guards against a
// regression where forward() started routing every connection on a "socks"
// tunnel through forwardSocksUDPAssociate, but that function never fed bytes
// to tunnel.toTunnel/fromTunnel: the web UI's traffic-rate chart and stats
// read zero for such a tunnel even while data actively flowed through it.
// Most traffic through a SOCKS tunnel is an ordinary CONNECT rather than a
// UDP ASSOCIATE, so this exercises that passthrough branch specifically.
func TestForwardSocksUDPAssociateCountsCONNECTTraffic(t *testing.T) {
	serverStack, clientStack, serverIP := peeredClientServerStacks(t)
	target := serverIP.String() + ":9100"
	ln, err := serverStack.Listen("tcp", target)
	if err != nil {
		t.Fatalf("server Listen() = %v", err)
	}
	defer ln.Close()
	payload := []byte("hello through the tunnel")
	echoingSOCKS5Stub(t, ln, len(payload))

	c := &Connection{Stack: clientStack}
	tunnel := &localTunnel{name: "egress", socks: true}
	app, in := net.Pipe()
	defer app.Close()

	done := make(chan struct{})
	go func() {
		c.forwardSocksUDPAssociate(tunnel, in, target)
		close(done)
	}()

	if _, err := app.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	greetReply := make([]byte, 2)
	if _, err := io.ReadFull(app, greetReply); err != nil || greetReply[1] != 0 {
		t.Fatalf("greeting reply = %v, err = %v", greetReply, err)
	}
	// CONNECT to an arbitrary IPv4 address; the stub ignores the value.
	if _, err := app.Write([]byte{5, 1, 0, 1, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatalf("write CONNECT request: %v", err)
	}
	connectReply := make([]byte, 10)
	if _, err := io.ReadFull(app, connectReply); err != nil || connectReply[1] != 0 {
		t.Fatalf("CONNECT reply = %v, err = %v", connectReply, err)
	}

	if _, err := app.Write(payload); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(app, echoed); err != nil || !bytes.Equal(echoed, payload) {
		t.Fatalf("echoed payload = %q, err = %v", echoed, err)
	}

	app.Close()
	<-done

	stats := tunnel.stats()
	if stats.BytesToTunnel == 0 || stats.BytesFromTunnel == 0 {
		t.Fatalf("stats = %#v, want nonzero bytes in both directions", stats)
	}
}

func TestControlHTTPClientBoundsStalledResponses(t *testing.T) {
	for _, flushHeaders := range []bool{false, true} {
		t.Run(fmt.Sprintf("headers_flushed_%v", flushHeaders), func(t *testing.T) {
			h := resilientHTTPClient(nil, nil, nil)
			if h.Timeout <= 0 || h.Timeout > 30*time.Second {
				t.Fatalf("control requests must have a bounded timeout, got %v", h.Timeout)
			}
			h.Timeout = 50 * time.Millisecond
			defer h.CloseIdleConnections()
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				if attempts.Add(1) == 1 {
					if flushHeaders {
						w.WriteHeader(http.StatusOK)
						w.(http.Flusher).Flush()
					}
					<-r.Context().Done()
					return
				}
				_ = json.NewEncoder(w).Encode(protocol.AuthResponse{Token: "recovered", TTLSeconds: 900})
			}))
			defer srv.Close()
			c := &Connection{http: h, base: srv.URL, token: "original"}
			started := time.Now()
			if err := c.renew(); err == nil {
				t.Fatal("stalled renewal succeeded")
			}
			if time.Since(started) > time.Second {
				t.Fatal("stalled renewal did not return promptly")
			}
			if err := c.renew(); err != nil {
				t.Fatalf("renewal after network recovery: %v", err)
			}
			if c.token != "recovered" {
				t.Fatal("recovered renewal did not update token")
			}
		})
	}
}
