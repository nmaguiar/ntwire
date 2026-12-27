package server

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/socks"
)

func waitSOCKS(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestLifetimePlaneShutdown(t *testing.T) {
	tunnel := TunnelConfig{Name: "egress", Target: "socks", VirtualPort: 11090, Allow: []string{"*"}, Socks: &SocksConfig{AllowAll: true, AllowLocalEgress: true, AllowBind: true}}
	s, _, _ := newTestServer(t, []TunnelConfig{tunnel})
	s.Config.Network.TunnelCIDR = "100.64.0.0/16"
	s.Config.Listen.WireGuard = fmt.Sprintf("127.0.0.1:%d", freeUDPPort(t))
	if err := startTransportFixture(s); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const host = "100.64.0.5"
	s.sessions.Create(CreateParams{Method: "ssh", Identity: "id", TunnelIP: host, Tunnels: []protocol.Tunnel{{Name: tunnel.Name}}, TTL: time.Minute})
	if p, ok := s.principalForIP(host); !ok || p.flowLifetime != nil {
		t.Fatal("expected principal without flow lifetime")
	}
	tl := s.data.listeners[tunnel.Name]
	client, in := net.Pipe()
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	done := make(chan struct{})
	go func() { defer close(done); s.proxy(tl, &relayConn{Conn: in, remoteAddr: stringAddr(host + ":9999")}) }()
	if _, err := client.Write([]byte{4, 2, 0, 80, 127, 0, 0, 1, 0}); err != nil {
		t.Fatal(err)
	}
	var reply [8]byte
	if _, err := io.ReadFull(client, reply[:]); err != nil || reply[1] != 0x5a {
		t.Fatalf("BIND %v: %v", reply, err)
	}
	addr := fmt.Sprintf("127.0.0.1:%d", binary.BigEndian.Uint16(reply[2:]))
	s.Close()
	waitSOCKS(t, done, "proxy exit")
	if peer, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
		peer.Close()
		t.Error("host listener survived shutdown")
	}
	if _, err := client.Read(reply[:]); err != io.EOF {
		t.Fatalf("control socket: %v", err)
	}
}

// Return EOF only once the other copy is stuck writing to this socket.
type blockedSOCKSTarget struct {
	net.Conn
	writing chan struct{}
	eof     bool
}

func (c blockedSOCKSTarget) Read(p []byte) (int, error) {
	if c.eof {
		<-c.writing
		return 0, io.EOF
	}
	return c.Conn.Read(p)
}
func (c blockedSOCKSTarget) Write(p []byte) (int, error) { close(c.writing); return c.Conn.Write(p) }
func TestLifetimeCountingConn(t *testing.T) {
	for _, phase := range []string{"unsupported", "cancel"} {
		t.Run(phase, func(t *testing.T) {
			s := New(Config{}, nil)
			out, peer := net.Pipe()
			defer out.Close()
			defer peer.Close()
			writing := make(chan struct{})
			sv, err := socks.New(socks.Config{Filter: socks.FilterConfig{AllowAll: true, AllowLocalEgress: true}, Dial: func(context.Context, string, string) (net.Conn, error) {
				return blockedSOCKSTarget{out, writing, phase == "unsupported"}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			tl := &tunnelListener{config: TunnelConfig{Name: "test", Target: "socks", Socks: &SocksConfig{}}, socks: &socksRuntime{server: sv}}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			client, in := net.Pipe()
			defer client.Close()
			done := make(chan struct{})
			go func() { defer close(done); s.proxySocks(tl, DataPlanePrincipal{flowLifetime: ctx}, "100.64.0.5", in) }()
			setup, stop := context.WithTimeout(t.Context(), 5*time.Second)
			defer stop()
			if err := socks.Connect(setup, client, "127.0.0.1:80"); err != nil {
				t.Fatal(err)
			}
			_ = client.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := client.Write([]byte("blocked")); err != nil {
				t.Fatal(err)
			}
			waitSOCKS(t, writing, "target write")
			if phase == "cancel" {
				cancel()
			}
			waitSOCKS(t, done, "counted relay exit")
			_ = peer.SetReadDeadline(time.Now().Add(time.Second))
			if _, err := peer.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("target socket: %v", err)
			}
		})
	}
}

func TestLifetimeUDPResolution(t *testing.T) {
	for _, phase := range []string{"dns", "lateAuthorization"} {
		t.Run(phase, func(t *testing.T) {
			loop := netip.MustParseAddr("127.0.0.1")
			tunnel := TunnelConfig{Name: "egress", Target: "socks", Socks: &SocksConfig{AllowAll: true, AllowLocalEgress: true}}
			s := New(Config{Tunnels: []TunnelConfig{tunnel}}, nil)
			s.sessions.Create(CreateParams{Identity: "test", Method: "ssh", TunnelIP: loop.String(), TTL: time.Minute, Tunnels: []protocol.Tunnel{{Name: tunnel.Name}}})
			principal, ok := s.principalForIP(loop.String())
			if !ok {
				t.Fatal("missing principal")
			}
			relay, origin := listenSOCKSUDP(t), listenSOCKSUDP(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			signal := sync.OnceFunc(func() { close(entered) })
			cfg := socks.Config{Filter: socks.FilterConfig{AllowAll: true, AllowLocalEgress: true}}
			dst := origin.LocalAddr().(*net.UDPAddr).AddrPort()
			packet := socksUDPFrame(dst, []byte("late"))
			if phase == "dns" {
				cfg.Resolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
					signal()
					select {
					case <-ctx.Done():
					case <-release:
					}
					return nil, io.ErrClosedPipe
				}}
				const host = "pending.test."
				packet = append([]byte{0, 0, 0, 3, byte(len(host))}, host...)
				packet = append(binary.BigEndian.AppendUint16(packet, dst.Port()), "late"...)
			} else {
				cfg.Authorize = func(context.Context, string, netip.Addr, uint16, string) bool { signal(); <-release; return true }
			}
			sv, err := socks.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			go func() { defer close(done); s.proxySocksUDP(relay, principal, tunnel, sv, ctx) }()
			if _, err := origin.WriteToUDP(packet, relay.LocalAddr().(*net.UDPAddr)); err != nil {
				t.Fatal(err)
			}
			waitSOCKS(t, entered, "destination lookup")
			cancel()
			if phase == "lateAuthorization" {
				unblock()
			}
			waitSOCKS(t, done, "UDP relay exit")
			_ = origin.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
			if _, _, err := origin.ReadFromUDP(make([]byte, 32)); !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("expected no datagram after cancellation, got %v", err)
			}
		})
	}
}
