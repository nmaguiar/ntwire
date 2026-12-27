package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nmaguiar/ntwire/pkg/server"
	"github.com/nmaguiar/ntwire/pkg/ui"
	"github.com/nmaguiar/ntwire/pkg/wgnet"
)

func TestPrintWireGuardConfig_Conf(t *testing.T) {
	var stdout, stderr bytes.Buffer
	u := ui.New(&stdout, &stderr, true)

	c := server.Config{}
	c.Network.TunnelCIDR = "100.64.0.0/16"
	c.Listen.WireGuard = ":51820"

	code := printWireGuardConfig(c, "conf", server.WireGuardClientOptions{}, u)
	if code != 0 {
		t.Fatalf("printWireGuardConfig returned code %d, stderr: %s", code, stderr.String())
	}

	out := stdout.String()
	if !strings.Contains(out, "[Interface]") || !strings.Contains(out, "[Peer]") {
		t.Errorf("expected WireGuard conf output, got:\n%s", out)
	}
	if !strings.Contains(out, "Address = 100.64.0.2/32") {
		t.Errorf("expected client address 100.64.0.2/32, got:\n%s", out)
	}
	if !strings.Contains(out, "AllowedIPs = 100.64.0.0/16") {
		t.Errorf("expected allowed IPs 100.64.0.0/16, got:\n%s", out)
	}
}

func TestPrintWireGuardConfig_QR(t *testing.T) {
	var stdout, stderr bytes.Buffer
	u := ui.New(&stdout, &stderr, true)

	c := server.Config{}
	c.Network.TunnelCIDR = "100.64.0.0/16"
	c.Listen.WireGuard = ":51820"

	code := printWireGuardConfig(c, "qr", server.WireGuardClientOptions{}, u)
	if code != 0 {
		t.Fatalf("printWireGuardConfig returned code %d, stderr: %s", code, stderr.String())
	}

	out := stdout.String()
	if len(strings.TrimSpace(out)) == 0 {
		t.Errorf("expected non-empty QR code output")
	}
}

func TestPrintWireGuardConfig_All(t *testing.T) {
	var stdout, stderr bytes.Buffer
	u := ui.New(&stdout, &stderr, true)

	c := server.Config{}
	c.Network.TunnelCIDR = "100.64.0.0/16"
	c.Listen.WireGuard = ":51820"

	code := printWireGuardConfig(c, "all", server.WireGuardClientOptions{}, u)
	if code != 0 {
		t.Fatalf("printWireGuardConfig returned code %d, stderr: %s", code, stderr.String())
	}

	out := stdout.String()
	if !strings.Contains(out, "[Interface]") || !strings.Contains(out, "[Peer]") {
		t.Errorf("expected .conf in 'all' output, got:\n%s", out)
	}
	if !strings.Contains(out, "QR code") {
		t.Errorf("expected QR code section in 'all' output, got:\n%s", out)
	}
}

func TestPrintWireGuardConfig_KeyWarnings(t *testing.T) {
	serverKey, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	clientKey, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	goodFile := filepath.Join(dir, "server.key")
	badFile := filepath.Join(dir, "bad.key")
	missingFile := filepath.Join(dir, "missing.key")
	for path, content := range map[string]string{goodFile: serverKey.Private, badFile: "not-a-key"} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	const (
		sample      = "server public key in this profile is a sample"
		mismatch    = "does not match the public key enrolled"
		placeholder = "is a placeholder"
		unenrolled  = "not for an enrolled native WireGuard peer"
		steps       = "To produce a working one"
		reprint     = `-print-wireguard-qr -wireguard-peer "iphone" -wireguard-client-key-file client.key`
		generate    = "-generate-wireguard-key client.key"
	)
	enrolled := []server.NativeWireGuardPeer{{Name: "iphone", PublicKey: clientKey.Public, TunnelIP: "100.64.0.10"}}
	keyed := []server.NativeWireGuardPeer{{Name: "iphone", PublicKey: clientKey.Public, TunnelIP: "100.64.0.10", PresharedKey: wgnet.GeneratePresharedKey()}}
	const endpoint = "vpn.test:51820"
	for _, tc := range []struct {
		name, keyFile, endpoint, clientKey string
		relay                              bool
		peers                              []server.NativeWireGuardPeer
		code                               int
		want, notWant                      []string
	}{
		{name: "matching keys", keyFile: goodFile, endpoint: endpoint, clientKey: clientKey.Private, peers: enrolled},
		{name: "matching keyed peer", keyFile: goodFile, endpoint: endpoint, clientKey: clientKey.Private, peers: keyed},
		{name: "no server key file", endpoint: endpoint, clientKey: clientKey.Private, peers: enrolled,
			want: []string{sample, steps, "Set network.wireguard_private_key_file", reprint}, notWant: []string{mismatch, placeholder, generate}},
		{name: "missing server key file", keyFile: missingFile, endpoint: endpoint, clientKey: clientKey.Private, peers: enrolled,
			want: []string{sample, "Make sure " + missingFile, reprint}, notWant: []string{mismatch}},
		{name: "invalid server key file", keyFile: badFile, endpoint: endpoint, clientKey: clientKey.Private, peers: enrolled,
			want: []string{sample, badFile, reprint}, notWant: []string{mismatch, "not-a-key"}},
		{name: "generated client key", keyFile: goodFile, endpoint: endpoint, peers: enrolled,
			want: []string{mismatch, steps, generate, reprint}, notWant: []string{sample, placeholder}},
		{name: "placeholder endpoint", keyFile: goodFile, clientKey: clientKey.Private, peers: enrolled,
			want: []string{placeholder, "Set network.advertised_endpoint", reprint}, notWant: []string{sample, mismatch}},
		{name: "placeholder relay endpoint", keyFile: goodFile, clientKey: clientKey.Private, relay: true, peers: enrolled,
			want: []string{placeholder, "Set relay.url", reprint}, notWant: []string{"network.advertised_endpoint"}},
		{name: "no peers", keyFile: goodFile, endpoint: endpoint,
			want: []string{unenrolled, "native_wireguard.peers", generate, reprint}, notWant: []string{sample, mismatch}},
		{name: "keyed peer without client key", keyFile: goodFile, endpoint: endpoint, peers: keyed, code: 1,
			want: []string{"provisioning a keyed peer", steps, generate, reprint}},
	} {
		for _, format := range []string{"conf", "qr", "all"} {
			t.Run(tc.name+"/"+format, func(t *testing.T) {
				c := server.Config{}
				c.Network.TunnelCIDR = "100.64.0.0/16"
				c.Network.WireGuardPrivateKeyFile = tc.keyFile
				c.Network.AdvertisedEndpoint = tc.endpoint
				c.Relay.Enabled = tc.relay
				c.NativeWireGuard.Enabled = len(tc.peers) > 0
				c.NativeWireGuard.Peers = tc.peers

				var stdout, stderr bytes.Buffer
				u := ui.New(&stdout, &stderr, true)
				if code := printWireGuardConfig(c, format, server.WireGuardClientOptions{PeerName: "iphone", ClientPrivateKey: tc.clientKey}, u); code != tc.code {
					t.Fatalf("code = %d, want %d, stderr: %s", code, tc.code, stderr.String())
				}
				if len(tc.want) == 0 && stderr.Len() > 0 {
					t.Errorf("unexpected stderr: %s", stderr.String())
				}
				for _, s := range tc.want {
					if !strings.Contains(stderr.String(), s) {
						t.Errorf("stderr missing %q: %s", s, stderr.String())
					}
				}
				for _, s := range tc.notWant {
					if strings.Contains(stderr.String(), s) {
						t.Errorf("stderr unexpectedly contains %q: %s", s, stderr.String())
					}
				}
				if strings.Contains(stdout.String(), steps) {
					t.Errorf("guidance leaked to stdout: %s", stdout.String())
				}
			})
		}
	}
}

func TestPrintWireGuardConfig_InvalidFormat(t *testing.T) {
	var stdout, stderr bytes.Buffer
	u := ui.New(&stdout, &stderr, true)

	c := server.Config{}
	code := printWireGuardConfig(c, "invalid", server.WireGuardClientOptions{}, u)
	if code != 2 {
		t.Errorf("expected code 2 for invalid format, got %d", code)
	}
}

func TestServerCompletion(t *testing.T) {
	for _, sh := range []string{"bash", "zsh", "fish", "powershell"} {
		t.Run(sh, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			u := ui.New(&stdout, &stderr, true)
			runCompletion([]string{sh}, u)
			if stderr.Len() > 0 {
				t.Fatalf("runCompletion(%q) unexpected stderr: %s", sh, stderr.String())
			}
			if !strings.Contains(stdout.String(), "ntwire-server") {
				t.Errorf("runCompletion(%q) stdout does not contain ntwire-server", sh)
			}
		})
	}
}

func TestPrintServerList_TableAndJSON(t *testing.T) {
	c := server.Config{
		Tunnels: []server.TunnelConfig{
			{
				Name:        "reports",
				Target:      "127.0.0.1:8080",
				VirtualPort: 18080,
				LocalPort:   8080,
				Allow:       []string{"*"},
				Description: "Reports UI",
			},
			{
				Name:        "egress",
				Target:      "socks",
				VirtualPort: 10080,
				LocalPort:   10080,
				Allow:       []string{"group:eng"},
				Description: "Internal SOCKS",
				Socks:       &server.SocksConfig{},
			},
			{
				Name:        "mytarget",
				Target:      "socks",
				VirtualPort: 10081,
				LocalPort:   10081,
				Allow:       []string{"group:eng"},
				Description: "Custom SOCKS",
				Socks:       &server.SocksConfig{},
			},
		},
	}

	// 1. Table format
	var stdoutTable, stderrTable bytes.Buffer
	uTable := ui.New(&stdoutTable, &stderrTable, true)
	printServerList(c, false, uTable)

	outTable := stdoutTable.String()
	if !strings.Contains(outTable, "reports") || !strings.Contains(outTable, "egress") || !strings.Contains(outTable, "mytarget") {
		t.Errorf("table output missing tunnels: %s", outTable)
	}
	if !strings.Contains(outTable, "Proxy PAC URLs (Desktop):") || !strings.Contains(outTable, "Proxy PAC URLs (iOS):") {
		t.Errorf("table output missing Proxy PAC URLs: %s", outTable)
	}
	if !strings.Contains(outTable, "/proxy.pac") || !strings.Contains(outTable, "/proxy-mytarget.pac") || !strings.Contains(outTable, "/proxy-ios.pac") {
		t.Errorf("table output missing PAC paths: %s", outTable)
	}

	// 2. JSON format
	var stdoutJSON, stderrJSON bytes.Buffer
	uJSON := ui.New(&stdoutJSON, &stderrJSON, true)
	printServerList(c, true, uJSON)

	outJSON := stdoutJSON.String()
	if !strings.Contains(outJSON, `"pac_url": "/proxy-egress.pac"`) {
		t.Errorf("JSON output missing egress pac_url: %s", outJSON)
	}
	if !strings.Contains(outJSON, `"pac_url_ios": "/proxy-ios-egress.pac"`) {
		t.Errorf("JSON output missing egress pac_url_ios: %s", outJSON)
	}
	if !strings.Contains(outJSON, `"pac_url": "/proxy-mytarget.pac"`) {
		t.Errorf("JSON output missing mytarget pac_url: %s", outJSON)
	}
	if !strings.Contains(outJSON, `"/proxy.pac"`) || !strings.Contains(outJSON, `"/proxy-ios.pac"`) {
		t.Errorf("JSON output missing pac_urls list: %s", outJSON)
	}
}

func TestPortalHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	u := ui.New(&stdout, &stderr, true)
	printPortalHelp(u)
	out := stderr.String()
	for _, cmd := range []string{"describe", "prompt", "validate", "render"} {
		if !strings.Contains(out, cmd) {
			t.Errorf("expected portal help to mention %q, got:\n%s", cmd, out)
		}
	}
	if !strings.Contains(out, "COMMANDS") {
		t.Errorf("expected portal help to include COMMANDS section, got:\n%s", out)
	}
}
