package quickconfig_test

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nmaguiar/ntwire/pkg/client"
	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/quickconfig/relayinit"
	"github.com/nmaguiar/ntwire/pkg/quickconfig/serverinit"
	"github.com/nmaguiar/ntwire/pkg/relay"
	"github.com/nmaguiar/ntwire/pkg/server"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
	"github.com/nmaguiar/ntwire/pkg/ui"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func key(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "id")
	_, err := sshkey.GenerateIdentityFile(path)
	check(t, err)
	return path
}
func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	check(t, err)
	return string(b)
}
func generate(t *testing.T, path, input string, args ...string) string {
	t.Helper()
	var out bytes.Buffer
	run := serverinit.Run
	if strings.HasSuffix(path, "relay.yaml") {
		run = relayinit.Run
	}
	if input == "" {
		args = append(args, "-non-interactive")
	}
	err := run(append([]string{"-config", path}, args...), strings.NewReader(input), ui.New(&out, &out, true))
	check(t, err)
	if !strings.Contains(out.String(), path) || !strings.Contains(out.String(), "-check-config") {
		t.Fatal("missing instructions")
	}
	return out.String()
}

func TestDirectSSH(t *testing.T) {
	id := key(t)
	for _, count := range []int{1, 2} {
		path := filepath.Join(t.TempDir(), "server.yaml")
		input := "\n\ninvalid\nlocalhost:8443\n" + id + ".pub\nlocalhost:22\n\n\n\n\n"
		if count == 2 {
			input += "y\nlocalhost:22\n\n\n\nnone\n"
		}
		out := generate(t, path, input+"\n")
		c, err := server.LoadConfig(path)
		check(t, err)
		pub, _, err := sshkey.ParsePublicString(read(t, id+".pub"))
		check(t, err)
		if len(c.Tunnels) != count || c.Tunnels[0].Allow[0] != sshkey.Fingerprint(pub) || !strings.Contains(out, "ntwire connect -i id_ed25519 https://localhost:8443") {
			t.Fatal("SSH setup")
		}
		if count == 2 {
			a, b := c.Tunnels[0], c.Tunnels[1]
			if a.Name == b.Name || a.VirtualPort == b.VirtualPort || a.LocalPort == b.LocalPort || len(b.Allow) != 0 {
				t.Fatal("unsafe or duplicate defaults")
			}
		}
		yaml := read(t, path)
		for _, bad := range []string{"relay:", "security:", "listen:", "transport:", "PRIVATE KEY", "oidc:"} {
			if strings.Contains(yaml+out, bad) {
				t.Fatalf("unexpected %s", bad)
			}
		}
	}
}

func TestOIDC(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.yaml")
	out := generate(t, path, "", "-endpoint", "office.test:9443", "-auth", "oidc", "-issuer", "https://id.test/tenant", "-client-id", "desktop", "-allow", "user@example.org", "-target", "socks:10.0.0.0/8", "-target", "socks5://proxy.test:1080,office,10101,12001,admin@example.org")
	c, err := server.LoadConfig(path)
	check(t, err)
	if !c.Auth.OIDC.Issuers[0].RequireVerified() || c.Listen.HTTPS != ":9443" || c.Tunnels[0].Allow[0] != "user@example.org" || c.Tunnels[0].Socks.Filters[0] != "10.0.0.0/8" || !c.Tunnels[1].Socks.Transparent || c.Tunnels[1].Allow[0] != "admin@example.org" || !strings.Contains(out, "--sso") {
		t.Fatal("OIDC or SOCKS setup")
	}
}

func TestWireGuard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.yaml")
	out := generate(t, path, "", "-mode", "both", "-endpoint", "vpn.test:51820", "-auth", "wireguard", "-domain", "relay.test", "-tenant", "office", "-fingerprint", "pki", "-target", "localhost:22,ssh", "-target", "localhost:80,web,,,none")
	c, err := server.LoadConfig(path)
	check(t, err)
	p := c.NativeWireGuard.Peers[0]
	if !c.Relay.DirectClients || len(p.Tunnels) != 1 || p.Tunnels[0] != "ssh" || p.PresharedKeyFile == "" || c.Tunnels[0].LocalPort != 0 {
		t.Fatal("native grants")
	}
	for suffix, host := range map[string]string{"direct": "vpn.test:51820", "relay": "office.relay.test:51821"} {
		profile := path + "." + suffix + ".conf"
		text := read(t, profile)
		if !strings.Contains(text, "Endpoint = "+host) || !strings.Contains(text, "PresharedKey = "+read(t, p.PresharedKeyFile)) {
			t.Fatal("invalid profile")
		}
		for _, file := range []string{profile, c.Network.WireGuardPrivateKeyFile, p.PresharedKeyFile, c.Relay.IdentityFile, path} {
			info, err := os.Stat(file)
			check(t, err)
			if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
				t.Fatal("insecure file")
			}
		}
		for _, secret := range []string{read(t, p.PresharedKeyFile), read(t, c.Network.WireGuardPrivateKeyFile), strings.Split(strings.Split(text, "PrivateKey = ")[1], "\n")[0], "PRIVATE KEY"} {
			if strings.Contains(out+read(t, path), secret) {
				t.Fatal("secret leaked")
			}
		}
	}
}

func TestFailure(t *testing.T) {
	id := key(t)
	for _, extra := range [][]string{
		{"-target", "localhost:65536"},
		{"-target", "socks5://user:SECRET@host:1080"},
		{"-target", "a:1,a", "-target", "b:1,a"},
		{"-target", "a:1,a,99", "-target", "a:1,b,99"},
		{"-target", "a:1,a,90,99", "-target", "a:1,b,91,99"},
		{"-target", "a:1", "-allow", "*"},
		{"-target", "a:1", "-ssh-key", id},
		{"-target", "a:1", "-endpoint", "https://user:SECRET@bad:99"}, nil,
	} {
		path := filepath.Join(t.TempDir(), "s.yaml")
		var out bytes.Buffer
		args := append([]string{"-non-interactive", "-config", path, "-endpoint", "localhost:8443", "-ssh-key", id + ".pub"}, extra...)
		err := serverinit.Run(args, strings.NewReader(""), ui.New(&out, &out, true))
		if err == nil || strings.Contains(out.String()+err.Error(), "SECRET") {
			t.Fatal("unsafe failure")
		}
		if _, err = os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("saved invalid config")
		}
	}
	for _, input := range []string{"/cancel\n", "", "\n\nlocalhost:8443\n" + id + ".pub\nhost:22\n\n\n\n\n/cancel\n"} {
		path := filepath.Join(t.TempDir(), "s.yaml")
		if err := serverinit.Run([]string{"-config", path}, strings.NewReader(input), ui.New(io.Discard, io.Discard, true)); err == nil {
			t.Fatal("ignored cancellation")
		}
	}
	for _, suffix := range []string{"", ".psk", ".direct.conf"} {
		path := filepath.Join(t.TempDir(), "s.yaml")
		check(t, os.WriteFile(path+suffix, []byte("existing"), 0600))
		err := serverinit.Run([]string{"-config", path, "-non-interactive", "-endpoint", "a:51820", "-auth", "wireguard", "-target", "a:1"}, strings.NewReader(""), ui.New(io.Discard, io.Discard, true))
		files, _ := os.ReadDir(filepath.Dir(path))
		if err == nil || read(t, path+suffix) != "existing" || len(files) != 1 {
			t.Fatal("failed rollback or overwrite")
		}
	}
}

func TestRelayConnectivity(t *testing.T) {
	dir := t.TempDir()
	id, other, ssh := key(t), key(t), key(t)
	path := filepath.Join(dir, "relay.yaml")
	generate(t, path, "relay.test\nhome\n"+id+".pub\n\ny\nwork\n"+other+".pub\n51821\nn\n")
	rc, err := relay.LoadConfig(path)
	check(t, err)
	if len(rc.Registrations) != 2 || rc.Registrations[1].NativeWireGuard.Listen != ":51821" || rc.Listen.Public != ":443" || rc.Listen.Agents != ":8444" {
		t.Fatal("registration defaults")
	}
	rc.Listen.Public, rc.Listen.Agents = "127.0.0.1:0", "127.0.0.1:0"
	rc.Registrations[1].NativeWireGuard.Listen = "127.0.0.1:0"
	r, err := relay.New(rc, nil)
	check(t, err)
	check(t, r.Start())
	defer r.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "via relay") }))
	defer target.Close()
	path = filepath.Join(dir, "server.yaml")
	generate(t, path, "", "-mode", "relay", "-tenant", "home", "-domain", rc.Domain, "-identity", id, "-fingerprint", r.Fingerprint(), "-ssh-key", ssh+".pub", "-target", target.Listener.Addr().String())
	sc, err := server.LoadConfig(path)
	check(t, err)
	if sc.Relay.URL != "wss://relay.test:8444" || sc.Relay.DirectClients || sc.Network.AdvertisedEndpoint != "" {
		t.Fatal("relay mode")
	}
	sc.Relay.URL = "wss://" + r.AgentsAddr().String()
	sc.Listen.WireGuard = "127.0.0.1:0"
	manager, err := server.NewTLSManager(sc)
	check(t, err)
	s := server.New(sc, nil)
	s.SetTLSManager(manager)
	check(t, s.StartUserspaceDataPlane())
	defer s.Close()
	agent, err := server.NewRelayAgent(sc.Relay, nil)
	check(t, err)
	defer agent.Close()
	ready := make(chan struct{}, 1)
	agent.OnRegistration = func(protocol.RelayRegisterResponse) {
		select {
		case ready <- struct{}{}:
		default:
		}
	}
	origin := &http.Server{Handler: s.Handler(), TLSConfig: manager.Config()}
	go origin.ServeTLS(agent.Listener(), "", "")
	defer origin.Close()
	go agent.Run(t.Context())
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
		t.Fatal("registration timeout")
	}

	// Route the tenant hostname to loopback without DNS or privileged ports.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "CONNECT" || req.Host != "home.relay.test:443" {
			http.Error(w, "bad CONNECT", 400)
			return
		}
		upstream, err := net.DialTimeout("tcp", r.PublicAddr().String(), time.Second)
		if err != nil {
			http.Error(w, "dial", 502)
			return
		}
		defer upstream.Close()
		down, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer down.Close()
		io.WriteString(down, "HTTP/1.1 200 OK\r\n\r\n")
		go io.Copy(upstream, down)
		io.Copy(down, upstream)
	}))
	defer proxy.Close()
	known := filepath.Join(dir, "known")
	check(t, client.TrustServer(known, "home.relay.test:443", manager.Fingerprint()))
	conn, err := client.ConnectWithOptions("https://home.relay.test:443", ssh, protocol.ClientInfo{}, client.Options{KnownServersFile: known, HTTPSProxy: proxy.URL, NoWebUI: true, UseWebSocket: true, StatusFile: filepath.Join(dir, "status"), Ports: map[string]int{"target": 0}})
	check(t, err)
	defer conn.Close()
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + conn.LocalAddresses[0])
	check(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	check(t, err)
	if string(data) != "via relay" {
		t.Fatal("target unreachable")
	}
}

func TestBatchRelay(t *testing.T) {
	id := key(t)
	other := key(t)
	path := filepath.Join(t.TempDir(), "relay.yaml")
	generate(t, path, "", "-domain", "relay.example.org", "-registration", "lab="+id+".pub", "-registration", "work:51822="+other+".pub")
	c, err := relay.LoadConfig(path)
	check(t, err)
	if len(c.Registrations) != 2 || c.Registrations[1].Name != "work" || strings.Contains(read(t, path), "limits:") {
		t.Fatal("relay output")
	}
	for _, args := range [][]string{
		{"-registration", "lab=" + id + ".pub", "-registration", "lab=" + other + ".pub"},
		{"-registration", "lab:51821=" + id + ".pub", "-registration", "work:51821=" + other + ".pub"},
		{"-registration", "bad_name=" + id + ".pub"},
		{"-registration", "work=" + id},
		{"-registration", "work=" + id + ".pub", "-domain", "bad..test"},
		nil,
	} {
		path := filepath.Join(t.TempDir(), "relay.yaml")
		args = append([]string{"-config", path, "-non-interactive", "-domain", "relay.example.org"}, args...)
		var out bytes.Buffer
		err := relayinit.Run(args, strings.NewReader(""), ui.New(&out, &out, true))
		if err == nil || strings.Contains(out.String()+err.Error(), "PRIVATE KEY") {
			t.Fatal("unsafe registration")
		}
		if _, err = os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("saved invalid relay")
		}
	}
}

func TestDirectWireGuard(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vpn.yaml")
	generate(t, path, "", "-endpoint", "[::1]:51822", "-auth", "wireguard", "-target", "localhost:8080")
	c, err := server.LoadConfig(path)
	check(t, err)
	if c.Listen.WireGuard != ":51822" || c.Network.AdvertisedEndpoint != "[::1]:51822" || !strings.Contains(read(t, path+".direct.conf"), "Endpoint = [::1]:51822") {
		t.Fatal("incorrect endpoint")
	}
}

func TestExistingSetup(t *testing.T) {
	dir := t.TempDir()
	id := filepath.Join(dir, "relay_id_ed25519")
	_, err := sshkey.GenerateIdentityFile(id)
	check(t, err)
	clientKey := filepath.Join(dir, "id_ed25519")
	_, err = sshkey.GenerateIdentityFile(clientKey)
	check(t, err)
	relayPath := filepath.Join(dir, "ntwire-relay.yaml")
	serverPath := filepath.Join(dir, "ntwire.yaml")
	before := read(t, id)
	out := generate(t, relayPath, "relay.test\nhome\n\n\n")
	if strings.Contains(out, "Server public key file") || strings.Contains(out, "-generate-relay-key") {
		t.Fatal("repeated relay setup")
	}
	pin := "SHA256:PWw/DwtGO1hJVkXPoivfvbKF7zeQJ1ae1p4xiKgFOTs"
	out = generate(t, serverPath, "both\n\nvpn.test:8443\n"+pin+"\nlocalhost:22\n\n\n\n\n\n")
	for _, bad := range []string{"-generate-relay-key", "ntwire-relay init", "ntwire keygen", "Client SSH public key file", "Existing server relay identity file", "Public relay domain", "Registered tenant name", "PRIVATE KEY"} {
		if strings.Contains(out, bad) {
			t.Errorf("unexpected prompt: %s", bad)
		}
	}
	for _, want := range []string{"Trusted relay tls_fingerprint", "https://home.relay.test", "https://vpn.test:8443"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	c, err := server.LoadConfig(serverPath)
	check(t, err)
	if c.Relay.Name != "home" || c.Relay.IdentityFile != id || c.Relay.Fingerprint != pin || before != read(t, id) {
		t.Fatal("identity or registration changed")
	}
	for _, path := range []string{serverPath, relayPath} {
		old := read(t, path)
		out = generate(t, path, "/cancel\n")
		if !strings.Contains(out, "unchanged") || strings.Contains(out, "keygen") || old != read(t, path) {
			t.Fatal("interactive rerun should be read-only")
		}
	}
}

func TestRegistrationSelection(t *testing.T) {
	dir := t.TempDir()
	id := key(t)
	file := filepath.Join(dir, "other-relay.yaml")
	generate(t, file, "", "-domain", "relay.test", "-registration", "work:51823="+id+".pub", "-registration", "home="+id+".pub")
	args := []string{"-mode", "relay", "-identity", id, "-relay-config", file, "-auth", "wireguard", "-fingerprint", "pki", "-target", "localhost:8080"}
	path := filepath.Join(dir, "server.yaml")
	out := generate(t, path, "work\n\n\n\n", args...)
	if !strings.Contains(out, "Registered tenant name") || strings.Contains(out, "Registered relay UDP port") || !strings.Contains(read(t, path+".relay.conf"), "work.relay.test:51823") {
		t.Fatal("ambiguous registration or wrong UDP port")
	}
	for _, extra := range [][]string{nil, {"-tenant", "missing"}, {"-tenant", "work", "-relay-udp", "1234"}, {"-identity", key(t)}, {"-domain", "other.test"}, {"-relay-config", "missing.yaml"}} {
		dest := filepath.Join(dir, "bad.yaml")
		flags := append([]string{"-non-interactive", "-config", dest}, args...)
		err := serverinit.Run(append(flags, extra...), strings.NewReader(""), ui.New(io.Discard, io.Discard, true))
		if err == nil {
			t.Fatal("invalid or ambiguous registration accepted")
		}
		if _, err = os.Stat(dest); !os.IsNotExist(err) {
			t.Fatal("unexpected output")
		}
	}
}

func TestDiscoveryOverridesAndMultipleServers(t *testing.T) {
	dir := t.TempDir()
	id := filepath.Join(dir, "relay_id_ed25519")
	_, err := sshkey.GenerateIdentityFile(id)
	check(t, err)
	other := key(t)
	path := filepath.Join(dir, "ntwire-relay.yaml")
	out := generate(t, path, "relay.test\nfirst\n\ny\nsecond\n"+other+".pub\n\nn\n")
	c, err := relay.LoadConfig(path)
	check(t, err)
	if strings.Count(out, "Server public key file") != 1 || strings.Contains(out, "generate-relay-key") || len(c.Registrations) != 2 || c.Registrations[0].PublicKey == c.Registrations[1].PublicKey {
		t.Fatal("default identity reused for another tenant")
	}
	_, err = sshkey.GenerateIdentityFile(filepath.Join(dir, "id_ed25519"))
	check(t, err)
	clientID := key(t)
	serverPath := filepath.Join(dir, "ntwire.yaml")
	out = generate(t, serverPath, "\n\n\n\n\n", "-mode", "relay", "-identity", other, "-ssh-key", clientID+".pub", "-fingerprint", "pki", "-target", "localhost:8080")
	sc, err := server.LoadConfig(serverPath)
	check(t, err)
	if sc.Relay.Name != "second" || sc.Relay.IdentityFile != other || read(t, filepath.Join(sc.Auth.AuthorizedKeysDir, "client.pub")) != read(t, clientID+".pub") || strings.Contains(out, "ntwire keygen") {
		t.Fatal("explicit identity overridden")
	}
}

func TestRemoteSetupSkipsPreparation(t *testing.T) {
	dir := t.TempDir()
	id := filepath.Join(dir, "relay_id_ed25519")
	_, err := sshkey.GenerateIdentityFile(id)
	check(t, err)
	out := generate(t, filepath.Join(dir, "s.yaml"), "relay\n\nrelay.test\nhome\npki\nlocalhost:22\n\n\n\n\n\n", "-ssh-key", key(t)+".pub")
	for _, bad := range []string{"ntwire-relay init", "generate-relay-key", "ntwire keygen", "Existing server relay identity file", "ssh-ed25519 "} {
		if strings.Contains(out, bad) {
			t.Errorf("repeated setup: %s", bad)
		}
	}
	if !strings.Contains(out, "Trusted relay tls_fingerprint") || !strings.Contains(out, "https://home.relay.test") {
		t.Fatal("remote TLS or connection step missing")
	}
}
