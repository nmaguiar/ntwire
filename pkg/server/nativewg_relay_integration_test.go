package server

import (
	"context"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nmaguiar/ntwire/pkg/client"
	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/relay"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
	"github.com/nmaguiar/ntwire/pkg/wgnet"
	"github.com/nmaguiar/ntwire/pkg/wstransport"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/dns/dnsmessage"
	"golang.zx2c4.com/wireguard/conn"
)

func TestNativeWireGuardRelayDNSOnly(t *testing.T) {
	identity, publicKey := genTestKey(t, t.TempDir(), "dns-only")
	var relayCfg relay.Config
	relayCfg.Domain = "relay.test"
	relayCfg.Registrations = []relay.RegistrationConfig{{Name: "home", PublicKey: publicKey}}
	relayCfg.Registrations[0].NativeWireGuard.Listen = "127.0.0.1:0"
	relayCfg.Listen.Public = "127.0.0.1:0"
	relayCfg.Listen.Agents = "127.0.0.1:0"
	relayCfg.TLS.Ephemeral = true
	r, err := relay.New(relayCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })

	var cfg Config
	cfg.Network.TunnelCIDR = "100.64.0.0/24"
	cfg.Network.DNS.Forwarding = DNSForwardingConfig{Enabled: true, Upstreams: []string{"192.0.2.53:53"}}
	cfg.Listen.WireGuard = "127.0.0.1:0"
	cfg.NativeWireGuard.Enabled = true
	var stacks []*wgnet.Stack
	for i, addr := range []string{"100.64.0.10", "100.64.0.11"} {
		stack, err := wgnet.New(wgnet.Config{Addresses: []netip.Addr{netip.MustParseAddr(addr)}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = stack.Close() })
		stacks = append(stacks, stack)
		cfg.NativeWireGuard.Peers = append(cfg.NativeWireGuard.Peers, NativeWireGuardPeer{
			Name: fmt.Sprintf("peer-%d", i), PublicKey: stack.PublicKey(), TunnelIP: addr,
		})
	}
	s := New(cfg, nil)
	// Exercise the live DNS listener and authorization without an external DNS dependency.
	s.dnsForward = func(raw []byte, _ []string) ([]byte, error) {
		var msg dnsmessage.Message
		if err := msg.Unpack(raw); err != nil {
			return nil, err
		}
		msg.Response, msg.RecursionAvailable = true, true
		msg.Answers = []dnsmessage.Resource{dnsARecord(msg.Questions[0].Name, netip.MustParseAddr("192.0.2.1"))}
		return msg.Pack()
	}
	if err := startTransportFixture(s); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	agent, err := NewRelayAgent(RelayConfig{Enabled: true, URL: "wss://" + r.AgentsAddr().String(), Name: "home", IdentityFile: identity, Fingerprint: r.Fingerprint()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close() })
	registered := make(chan string, 1)
	agent.OnRegistration = func(resp protocol.RelayRegisterResponse) {
		s.EnableNativeWireGuardRelay(resp.NativeWireGuardAddr, resp.NativeWireGuardToken)
		select {
		case registered <- resp.NativeWireGuardAddr:
		default:
		}
	}
	go agent.Run(t.Context())
	select {
	case endpoint := <-registered:
		if endpoint == "" {
			t.Fatal("registration did not advertise a native WireGuard endpoint")
		}
		for _, stack := range stacks {
			if err := stack.AddPeer(wgnet.Endpoint{PublicKey: s.data.stack.PublicKey(), Address: "100.64.0.1/32@" + endpoint}); err != nil {
				t.Fatal(err)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server agent did not register with relay")
	}

	checkDNS := func(t *testing.T, id uint16, stack *wgnet.Stack) {
		t.Helper()
		for _, query := range []struct{ name, address string }{
			{"server.ntwire.", "100.64.0.1"},
			{"public.example.", "192.0.2.1"},
		} {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			c, err := stack.DialContext(ctx, "udp", "100.64.0.1:53")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			deadline, _ := ctx.Deadline()
			if err := c.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if _, err := c.Write(buildDNSQuery(id, query.name, dnsmessage.TypeA)); err != nil {
				t.Fatalf("write DNS query for %s: %v", query.name, err)
			}
			var buf [512]byte
			n, err := c.Read(buf[:])
			if err != nil {
				t.Fatalf("read DNS response for %s: %v", query.name, err)
			}
			msg := unpackDNSResponse(t, buf[:n])
			if !msg.Response || msg.ID != id || msg.RCode != dnsmessage.RCodeSuccess || len(msg.Answers) != 1 {
				t.Fatalf("DNS response for %s: %+v", query.name, msg)
			}
			if a, ok := msg.Answers[0].Body.(*dnsmessage.AResource); !ok || netip.AddrFrom4(a.A).String() != query.address {
				t.Fatalf("DNS answer for %s = %v, want %s", query.name, msg.Answers[0].Body, query.address)
			}
		}
	}
	checkDNS(t, 1, stacks[0])
	checkDNS(t, 2, stacks[1])
	t.Run("AfterIdle", func(t *testing.T) {
		if os.Getenv("NTWIRE_TEST_NATIVE_WG_IDLE") != "1" {
			t.Skip("set NTWIRE_TEST_NATIVE_WG_IDLE=1 to run past relay route and WireGuard key expiry")
		}
		before, err := s.data.stack.LastHandshakes()
		if err != nil {
			t.Fatal(err)
		}
		// Leave the clients silent, as when a sleeping device stops sending keepalives.
		time.Sleep(3*time.Minute + 15*time.Second)
		checkDNS(t, 3, stacks[0])
		checkDNS(t, 4, stacks[1])
		after, err := s.data.stack.LastHandshakes()
		if err != nil {
			t.Fatal(err)
		}
		for _, stack := range stacks {
			key := stack.PublicKey()
			if !after[key].After(before[key]) || before[key].IsZero() {
				t.Fatalf("peer did not complete a new handshake after idle: before=%v after=%v", before[key], after[key])
			}
		}
	})
}

// TestNativeWireGuardRelayHostnameEndToEnd covers the path an ordinary
// WireGuard client uses: a real relay registration advertises a hostname-bound
// native listener, the server-side UDP bind associates with it, and opaque
// WireGuard packets cross the relay in both directions. In particular, the
// response must not advertise 0.0.0.0 or [::] when the listener was bound
// with a hostname or an ephemeral port.
func TestNativeWireGuardRelayHostnameEndToEnd(t *testing.T) {
	signer, _, err := sshkey.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	idPath := t.TempDir() + "/relay-id"
	if err := os.WriteFile(idPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	relayCfg := relay.Config{
		Domain: "relay.test",
		Registrations: []relay.RegistrationConfig{{
			Name: "home", PublicKey: string(ssh.MarshalAuthorizedKey(pub)),
		}},
	}
	relayCfg.Registrations[0].NativeWireGuard.Listen = "localhost:0"
	relayCfg.Listen.Public = "127.0.0.1:0"
	relayCfg.Listen.Agents = "127.0.0.1:0"
	relayCfg.TLS.Ephemeral = true
	r, err := relay.New(relayCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	agent, err := NewRelayAgent(RelayConfig{Enabled: true, URL: "wss://" + r.AgentsAddr().String(), Name: "home", IdentityFile: idPath, Fingerprint: r.Fingerprint()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	registered := make(chan protocol.RelayRegisterResponse, 1)
	agent.OnRegistration = func(resp protocol.RelayRegisterResponse) { registered <- resp }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.Run(ctx)
	defer agent.Close()

	var registration protocol.RelayRegisterResponse
	select {
	case registration = <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("server agent did not register with relay")
	}
	if registration.NativeWireGuardAddr == "" || registration.NativeWireGuardToken == "" {
		t.Fatalf("native WireGuard registration = %+v, want address and token", registration)
	}
	advertised, err := net.ResolveUDPAddr("udp", registration.NativeWireGuardAddr)
	if err != nil {
		t.Fatalf("advertised native address %q is not resolvable: %v", registration.NativeWireGuardAddr, err)
	}
	if advertised.IP.IsUnspecified() {
		t.Fatalf("advertised native address = %q, must not be unspecified", registration.NativeWireGuardAddr)
	}

	serverBind := wstransport.NewFilterBind(conn.NewStdNetBind())
	recvFns, _, err := serverBind.Open(0)
	if err != nil {
		t.Skipf("server UDP bind unavailable: %v", err)
	}
	defer serverBind.Close()

	stopAssociate := make(chan struct{})
	defer close(stopAssociate)
	go func() {
		for {
			_ = serverBind.SendControl(wstransport.FrameNativeWireGuardAssociate, []byte(registration.NativeWireGuardToken), registration.NativeWireGuardAddr)
			select {
			case <-stopAssociate:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()

	clientHost := "127.0.0.1"
	if advertised.IP.To4() == nil {
		clientHost = "::1"
	}
	client, err := net.ListenPacket("udp", net.JoinHostPort(clientHost, "0"))
	if err != nil {
		t.Skipf("client UDP bind unavailable: %v", err)
	}
	defer client.Close()
	init := make([]byte, 148)
	binary.LittleEndian.PutUint32(init, 1)
	binary.LittleEndian.PutUint32(init[4:8], 77)

	stopInit := make(chan struct{})
	defer close(stopInit)
	go func() {
		for {
			_, _ = client.WriteTo(init, advertised)
			select {
			case <-stopInit:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()

	if got := receiveNativeWGPacket(t, serverBind, recvFns); string(got) != string(init) {
		t.Fatalf("relay forwarded %d bytes to server, want initiation %d bytes", len(got), len(init))
	}

	response := make([]byte, 92)
	binary.LittleEndian.PutUint32(response, 2)
	binary.LittleEndian.PutUint32(response[4:8], 99)
	binary.LittleEndian.PutUint32(response[8:12], 77)
	ep, err := serverBind.ParseEndpoint(registration.NativeWireGuardAddr)
	if err != nil {
		t.Fatal(err)
	}
	stopResp := make(chan struct{})
	defer close(stopResp)
	go func() {
		for {
			_ = serverBind.Send([][]byte{response}, ep)
			select {
			case <-stopResp:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	buf := make([]byte, 256)
	_ = client.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _, err := client.ReadFrom(buf)
	if err != nil {
		t.Fatalf("client did not receive relayed server response: %v", err)
	}
	if string(buf[:n]) != string(response) {
		t.Fatalf("client received %x, want %x", buf[:n], response)
	}
}

func receiveNativeWGPacket(t *testing.T, bind conn.Bind, fns []conn.ReceiveFunc) []byte {
	t.Helper()
	type result struct {
		packet []byte
		err    error
	}
	batch := bind.BatchSize()
	got := make(chan result, len(fns))
	for _, fn := range fns {
		go func(fn conn.ReceiveFunc) {
			bufs := make([][]byte, batch)
			for i := range bufs {
				bufs[i] = make([]byte, 2048)
			}
			sizes := make([]int, batch)
			eps := make([]conn.Endpoint, batch)
			for {
				n, err := fn(bufs, sizes, eps)
				if err != nil {
					got <- result{err: err}
					return
				}
				for i := 0; i < n; i++ {
					if sizes[i] > 0 {
						got <- result{packet: append([]byte(nil), bufs[i][:sizes[i]]...)}
						return
					}
				}
			}
		}(fn)
	}
	select {
	case result := <-got:
		if result.err != nil {
			t.Fatal(result.err)
		}
		return result.packet
	case <-time.After(3 * time.Second):
		t.Fatal("relay did not forward client initiation to associated server")
		return nil
	}
}

// TestUnchangedWireGuardClient_ThroughRelay_ToNTWireServer covers the complete
// scenario: an unmodified, official WireGuard client (modelled via wgnet.Stack)
// connecting through an ntwire relay to an ntwire server behind NAT.
//
// It validates:
// 1. Automatic relay-native-wireguard association handshake.
// 2. Full WireGuard Noise cryptographic handshake through the relay.
// 3. Bidirectional data transfer over a fixed-target tunnel.
// 4. Bidirectional data transfer over an embedded SOCKS proxy tunnel.
// 5. Native peer destination policy / tunnel grant enforcement (unauthorized tunnel rejected).
// 6. Unknown WireGuard key rejection.
func TestUnchangedWireGuardClient_ThroughRelay_ToNTWireServerWithPortal(t *testing.T) {
	signer, _, err := sshkey.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(t.TempDir(), "relay-id")
	if err := os.WriteFile(idPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	relayCfg := relay.Config{
		Domain: "relay.test",
		Registrations: []relay.RegistrationConfig{{
			Name:      "home",
			PublicKey: string(ssh.MarshalAuthorizedKey(pub)),
		}},
	}
	relayCfg.Registrations[0].NativeWireGuard.Listen = "127.0.0.1:0"
	relayCfg.Listen.Public = "127.0.0.1:0"
	relayCfg.Listen.Agents = "127.0.0.1:0"
	relayCfg.TLS.Ephemeral = true
	r, err := relay.New(relayCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	upstream := echoUpstream(t)

	serverWGKey, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverWGKeyPath := filepath.Join(t.TempDir(), "server_wg.key")
	if err := os.WriteFile(serverWGKeyPath, []byte(serverWGKey.Private+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	clientWGKey, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientTunnelIP := "100.64.0.10"

	laptopWGKey, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	laptopTunnelIP := "100.64.0.20"

	serverCfg := Config{
		DestinationPolicies: map[string]DestinationPolicy{
			"corp-only": {
				Filters: []string{"192.0.2.0/24"},
			},
		},
		Tunnels: []TunnelConfig{
			{Name: "echo-svc", Target: upstream.String(), VirtualPort: 18080, Allow: []string{"*"}},
			{Name: "socks-svc", Target: "socks", VirtualPort: 11080, Allow: []string{"*"}, Socks: &SocksConfig{AllowAll: true, AllowLocalEgress: true}},
			{Name: "restricted-svc", Target: upstream.String(), VirtualPort: 19090, Allow: []string{"*"}},
		},
		NativeWireGuard: NativeWireGuardConfig{
			Enabled: true,
			Peers: []NativeWireGuardPeer{
				{
					Name:      "phone",
					PublicKey: clientWGKey.Public,
					TunnelIP:  clientTunnelIP,
					Tunnels:   []string{"echo-svc", "socks-svc"},
				},
				{
					Name:              "laptop",
					PublicKey:         laptopWGKey.Public,
					TunnelIP:          laptopTunnelIP,
					Tunnels:           []string{"echo-svc"},
					DestinationPolicy: "corp-only",
				},
			},
		},
	}
	serverCfg.Network.TunnelCIDR = "100.64.0.0/16"
	serverCfg.Network.WireGuardPrivateKeyFile = serverWGKeyPath
	serverCfg.Listen.WireGuard = "127.0.0.1:0"
	serverCfg.Portal.Enabled = true
	serverCfg.Portal.Web.Enabled = true
	serverCfg.Portal.Web.Listen = "100.64.0.1:8080"
	serverCfg.Relay.Enabled = true
	serverCfg.Relay.URL = "wss://" + r.AgentsAddr().String()
	serverCfg.Relay.Name = "home"
	serverCfg.Relay.IdentityFile = idPath
	serverCfg.Relay.Fingerprint = r.Fingerprint()

	s := New(serverCfg, nil)
	if err := startTransportFixture(s); err != nil {
		t.Fatalf("StartDataPlane: %v", err)
	}
	defer s.Close()

	agent, err := NewRelayAgent(s.Config.Relay, nil)
	if err != nil {
		t.Fatalf("NewRelayAgent: %v", err)
	}
	registered := make(chan protocol.RelayRegisterResponse, 1)
	agent.OnRegistration = func(resp protocol.RelayRegisterResponse) {
		s.EnableNativeWireGuardRelay(resp.NativeWireGuardAddr, resp.NativeWireGuardToken)
		registered <- resp
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.Run(ctx)
	defer agent.Close()

	var registration protocol.RelayRegisterResponse
	select {
	case registration = <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("server agent did not register with relay")
	}
	if registration.NativeWireGuardAddr == "" || registration.NativeWireGuardToken == "" {
		t.Fatalf("native WireGuard registration = %+v, want address and token", registration)
	}
	time.Sleep(50 * time.Millisecond) // allow association frame to reach relay

	// 1. Unchanged official WireGuard client setup
	clientIP := netip.MustParseAddr(clientTunnelIP)
	clientStack, err := wgnet.New(wgnet.Config{
		PrivateKey: clientWGKey.Private,
		Addresses:  []netip.Addr{clientIP},
	})
	if err != nil {
		t.Fatalf("client wgnet.New: %v", err)
	}
	defer clientStack.Close()

	if err := clientStack.AddPeer(wgnet.Endpoint{
		PublicKey: serverWGKey.Public,
		Address:   "100.64.0.0/16@" + registration.NativeWireGuardAddr,
	}); err != nil {
		t.Fatalf("client AddPeer: %v", err)
	}

	serverTunnelIP := s.data.serverIP.String()
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer dialCancel()

	// The in-tunnel portal shares the userspace stack with the native
	// WireGuard relay path. Exercise it before the regular tunnel so a
	// listener at the server tunnel address cannot leave an unchanged client
	// able to upload packets while relay replies are lost.
	portalConn, err := clientStack.DialContext(dialCtx, "tcp", net.JoinHostPort(serverTunnelIP, "8080"))
	if err != nil {
		t.Fatalf("client failed to dial in-tunnel portal through relay: %v", err)
	}
	_, err = fmt.Fprintf(portalConn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", serverTunnelIP)
	if err != nil {
		portalConn.Close()
		t.Fatalf("write portal request: %v", err)
	}
	portalResponse, err := io.ReadAll(portalConn)
	portalConn.Close()
	if err != nil {
		t.Fatalf("read portal response: %v", err)
	}
	if !strings.Contains(string(portalResponse), "200 OK") {
		t.Fatalf("portal response = %q, want HTTP 200", portalResponse)
	}

	// 2. Reach fixed-target tunnel after the portal response has travelled
	// back through the relay.
	conn, err := clientStack.DialContext(dialCtx, "tcp", net.JoinHostPort(serverTunnelIP, "18080"))
	if err != nil {
		t.Fatalf("client failed to dial fixed-target tunnel through relay: %v", err)
	}
	defer conn.Close()

	msg := []byte("hello from unchanged wireguard client through relay")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("write to tunnel: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("read from tunnel: %v", err)
	}
	if string(got) != string(msg) {
		t.Fatalf("fixed-target tunnel echo = %q, want %q", string(got), string(msg))
	}

	// 3. Reach SOCKS tunnel
	socksConn, err := clientStack.DialContext(dialCtx, "tcp", net.JoinHostPort(serverTunnelIP, "11080"))
	if err != nil {
		t.Fatalf("client failed to dial socks tunnel through relay: %v", err)
	}
	defer socksConn.Close()

	if _, err := socksConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	sbuf := make([]byte, 2)
	if _, err := io.ReadFull(socksConn, sbuf); err != nil || sbuf[1] != 0x00 {
		t.Fatalf("socks method reply = %v, err = %v", sbuf, err)
	}

	sreq := []byte{0x05, 0x01, 0x00, 0x01}
	ip4 := upstream.Addr().As4()
	sreq = append(sreq, ip4[:]...)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], upstream.Port())
	sreq = append(sreq, portBuf[:]...)
	if _, err := socksConn.Write(sreq); err != nil {
		t.Fatal(err)
	}
	sreply := make([]byte, 10)
	if _, err := io.ReadFull(socksConn, sreply); err != nil || sreply[1] != 0x00 {
		t.Fatalf("socks connect failed: reply=%v, err=%v", sreply, err)
	}

	socksMsg := []byte("hello over socks via native wireguard relay")
	if _, err := socksConn.Write(socksMsg); err != nil {
		t.Fatal(err)
	}
	socksGot := make([]byte, len(socksMsg))
	if _, err := io.ReadFull(socksConn, socksGot); err != nil {
		t.Fatal(err)
	}
	if string(socksGot) != string(socksMsg) {
		t.Fatalf("socks echo = %q, want %q", string(socksGot), string(socksMsg))
	}

	// 4. Unauthorized tunnel is rejected for this native peer
	restrConn, err := clientStack.DialContext(dialCtx, "tcp", net.JoinHostPort(serverTunnelIP, "19090"))
	if err == nil {
		_ = restrConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		rbuf := make([]byte, 1)
		_, rerr := restrConn.Read(rbuf)
		if rerr == nil {
			t.Fatal("expected connection to restricted tunnel to be closed by server, but read succeeded")
		}
		restrConn.Close()
	}

	// 5. Destination policy enforcement on native peer (laptop has corp-only policy denying 127.0.0.1)
	laptopIP := netip.MustParseAddr(laptopTunnelIP)
	laptopStack, err := wgnet.New(wgnet.Config{
		PrivateKey: laptopWGKey.Private,
		Addresses:  []netip.Addr{laptopIP},
	})
	if err != nil {
		t.Fatalf("laptop wgnet.New: %v", err)
	}
	defer laptopStack.Close()

	if err := laptopStack.AddPeer(wgnet.Endpoint{
		PublicKey: serverWGKey.Public,
		Address:   "100.64.0.0/16@" + registration.NativeWireGuardAddr,
	}); err != nil {
		t.Fatalf("laptop AddPeer: %v", err)
	}

	laptopConn, err := laptopStack.DialContext(dialCtx, "tcp", net.JoinHostPort(serverTunnelIP, "18080"))
	if err == nil {
		_ = laptopConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		rbuf := make([]byte, 1)
		_, rerr := laptopConn.Read(rbuf)
		if rerr == nil {
			t.Fatal("expected connection denied by destination policy to be closed, but read succeeded")
		}
		laptopConn.Close()
	}

	// 6. Unknown WireGuard peer key is rejected
	unknownWGKey, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	unknownStack, err := wgnet.New(wgnet.Config{
		PrivateKey: unknownWGKey.Private,
		Addresses:  []netip.Addr{netip.MustParseAddr("100.64.0.99")},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unknownStack.Close()

	if err := unknownStack.AddPeer(wgnet.Endpoint{
		PublicKey: serverWGKey.Public,
		Address:   "100.64.0.0/16@" + registration.NativeWireGuardAddr,
	}); err != nil {
		t.Fatal(err)
	}

	uctx, ucancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer ucancel()
	_, uerr := unknownStack.DialContext(uctx, "tcp", net.JoinHostPort(serverTunnelIP, "18080"))
	if uerr == nil {
		t.Fatal("expected dial from unknown wireguard peer to fail")
	}

	// 7. Dynamic peer revocation on config reload
	reloadedCfg := serverCfg
	reloadedCfg.NativeWireGuard.Peers = []NativeWireGuardPeer{
		{
			Name:      "laptop",
			PublicKey: laptopWGKey.Public,
			TunnelIP:  laptopTunnelIP,
			Tunnels:   []string{"echo-svc"},
		},
	}
	s.Reload(reloadedCfg)

	revokedCtx, revokedCancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer revokedCancel()
	_, rerr := clientStack.DialContext(revokedCtx, "tcp", net.JoinHostPort(serverTunnelIP, "18080"))
	if rerr == nil {
		t.Fatal("expected dial from revoked peer to fail after reload")
	}
}

type renewalResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *renewalResponseWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *renewalResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// TestUnchangedWireGuardClient_MultiClientThroughRelay verifies that multiple
// unmodified WireGuard clients can concurrently establish independent tunnels
// through one relay UDP port while an existing WebSocket client renews.
func TestUnchangedWireGuardClient_MultiClientThroughRelay(t *testing.T) {
	signer, _, err := sshkey.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(signer.Public())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	idPath := filepath.Join(t.TempDir(), "relay-id")
	if err := os.WriteFile(idPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	relayCfg := relay.Config{
		Domain: "relay.test",
		Registrations: []relay.RegistrationConfig{{
			Name:      "home",
			PublicKey: string(ssh.MarshalAuthorizedKey(pub)),
		}},
	}
	relayCfg.Registrations[0].NativeWireGuard.Listen = "127.0.0.1:0"
	relayCfg.Listen.Public = "127.0.0.1:0"
	relayCfg.Listen.Agents = "127.0.0.1:0"
	relayCfg.TLS.Ephemeral = true
	r, err := relay.New(relayCfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	upstream := echoUpstream(t)

	serverWGKey, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	serverWGKeyPath := filepath.Join(t.TempDir(), "server_wg.key")
	if err := os.WriteFile(serverWGKeyPath, []byte(serverWGKey.Private+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	client1WGKey, _ := wgnet.GenerateKey()
	client2WGKey, _ := wgnet.GenerateKey()

	serverCfg := Config{
		Tunnels: []TunnelConfig{
			{Name: "echo-svc", Target: upstream.String(), VirtualPort: 18080, Allow: []string{"*"}},
		},
		NativeWireGuard: NativeWireGuardConfig{
			Enabled: true,
			Peers: []NativeWireGuardPeer{
				{Name: "client-1", PublicKey: client1WGKey.Public, TunnelIP: "100.64.0.11", Tunnels: []string{"echo-svc"}},
				{Name: "client-2", PublicKey: client2WGKey.Public, TunnelIP: "100.64.0.12", Tunnels: []string{"echo-svc"}},
			},
		},
	}
	serverCfg.Network.TunnelCIDR = "100.64.0.0/16"
	serverCfg.Network.WireGuardPrivateKeyFile = serverWGKeyPath
	serverCfg.Listen.WireGuard = "127.0.0.1:0"
	serverCfg.Relay.Enabled = true
	serverCfg.Relay.URL = "wss://" + r.AgentsAddr().String()
	serverCfg.Relay.Name = "home"
	serverCfg.Relay.IdentityFile = idPath
	serverCfg.Relay.Fingerprint = r.Fingerprint()
	clientIdentity, clientAuthorizedKey := genTestKey(t, t.TempDir(), "")
	serverCfg.Auth.AuthorizedKeysDir = t.TempDir()
	serverCfg.Auth.SessionTTL = time.Minute
	if err := os.WriteFile(filepath.Join(serverCfg.Auth.AuthorizedKeysDir, "client.pub"), []byte(clientAuthorizedKey+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	s := New(serverCfg, nil)
	if err := startTransportFixture(s); err != nil {
		t.Fatalf("StartDataPlane: %v", err)
	}
	defer s.Close()

	agent, err := NewRelayAgent(s.Config.Relay, nil)
	if err != nil {
		t.Fatalf("NewRelayAgent: %v", err)
	}
	registered := make(chan protocol.RelayRegisterResponse, 1)
	agent.OnRegistration = func(resp protocol.RelayRegisterResponse) {
		s.EnableNativeWireGuardRelay(resp.NativeWireGuardAddr, resp.NativeWireGuardToken)
		registered <- resp
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go agent.Run(ctx)
	defer agent.Close()

	var registration protocol.RelayRegisterResponse
	select {
	case registration = <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("server agent did not register with relay")
	}
	time.Sleep(50 * time.Millisecond)
	connectionsReady := make(chan struct{})
	renewed := make(chan struct{}, 1)
	handler := s.Handler()
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/renew" {
			handler.ServeHTTP(w, r)
			return
		}
		select {
		case <-connectionsReady:
			response := &renewalResponseWriter{ResponseWriter: w}
			handler.ServeHTTP(response, r)
			if response.status == http.StatusOK {
				select {
				case renewed <- struct{}{}:
				default:
				}
			}
		default:
			handler.ServeHTTP(w, r)
		}
	}))
	defer tlsServer.Close()
	local, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	localPort := local.Addr().(*net.TCPAddr).Port
	_ = local.Close()
	control, err := client.ConnectWithOptions(tlsServer.URL, clientIdentity, protocol.ClientInfo{OS: "linux"}, client.Options{
		Insecure: true, NoWebUI: true, UseWebSocket: true, Ports: map[string]int{"echo-svc": localPort},
		StatusFile: filepath.Join(t.TempDir(), "status.json"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	wss, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", localPort), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer wss.Close()
	_ = wss.SetDeadline(time.Now().Add(12 * time.Second))
	checkWSS := func() {
		t.Helper()
		const message = "echo over the original WebSocket tunnel"
		if _, err := io.WriteString(wss, message); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(message))
		if _, err := io.ReadFull(wss, got); err != nil || string(got) != message {
			t.Fatalf("WebSocket echo = %q, err = %v", got, err)
		}
	}
	checkWSS()

	startClient := func(key wgnet.Key, ipStr string) *wgnet.Stack {
		ip := netip.MustParseAddr(ipStr)
		stack, err := wgnet.New(wgnet.Config{
			PrivateKey: key.Private,
			Addresses:  []netip.Addr{ip},
		})
		if err != nil {
			t.Fatalf("wgnet.New: %v", err)
		}
		if err := stack.AddPeer(wgnet.Endpoint{
			PublicKey: serverWGKey.Public,
			Address:   "100.64.0.0/16@" + registration.NativeWireGuardAddr,
		}); err != nil {
			t.Fatalf("AddPeer: %v", err)
		}
		return stack
	}

	c1 := startClient(client1WGKey, "100.64.0.11")
	defer c1.Close()
	c2 := startClient(client2WGKey, "100.64.0.12")
	defer c2.Close()

	address := net.JoinHostPort(s.data.serverIP.String(), "18080")
	dialCtx, cancelDial := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancelDial()
	type nativeConnection struct {
		number int
		socket net.Conn
		err    error
	}
	connected := make(chan nativeConnection, 2)
	for i, stack := range []*wgnet.Stack{c1, c2} {
		go func() {
			socket, err := stack.DialContext(dialCtx, "tcp", address)
			connected <- nativeConnection{number: i + 1, socket: socket, err: err}
		}()
	}
	var native []nativeConnection
	for range 2 {
		connection := <-connected
		if connection.err != nil {
			t.Errorf("client-%d failed to dial: %v", connection.number, connection.err)
			continue
		}
		defer connection.socket.Close()
		native = append(native, connection)
	}
	if t.Failed() {
		return
	}
	echoNative := func(phase string) {
		t.Helper()
		for _, connection := range native {
			if err := connection.socket.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
				t.Fatal(err)
			}
			message := fmt.Sprintf("client-%d %s", connection.number, phase)
			if _, err := io.WriteString(connection.socket, message); err != nil {
				t.Fatalf("%s write: %v", message, err)
			}
			got := make([]byte, len(message))
			if _, err := io.ReadFull(connection.socket, got); err != nil || string(got) != message {
				t.Fatalf("%s echo = %q, err = %v", message, got, err)
			}
		}
	}
	echoNative("before renewal")
	close(connectionsReady)
	select {
	case <-renewed:
	case <-time.After(40 * time.Second):
		t.Fatal("WebSocket client did not complete /v1/renew after all connections were ready")
	}
	_ = wss.SetDeadline(time.Now().Add(15 * time.Second))
	checkWSS()
	echoNative("after renewal")
}
