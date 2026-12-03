package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nmaguiar/ntwire/pkg/wgnet"
)

func TestNativePSKProvisioning(t *testing.T) {
	dir := t.TempDir()
	psk := wgnet.GeneratePresharedKey().ProvisioningText()
	client, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	server, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	peer := NativeWireGuardPeer{Name: "phone", PublicKey: client.Public, TunnelIP: "100.64.0.2", PresharedKeyFile: "phone.psk"}
	if err = os.WriteFile(filepath.Join(dir, peer.PresharedKeyFile), []byte(psk+"\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = peer.loadPresharedKey(dir); err != nil {
		t.Fatal(err)
	}
	c := Config{NativeWireGuard: NativeWireGuardConfig{Enabled: true, Peers: []NativeWireGuardPeer{peer}}}
	opts := WireGuardClientOptions{PeerName: "phone", ClientPrivateKey: client.Private, ServerPublicKey: server.Public}
	for range 2 {
		out, err := GenerateWireGuardClientConfig(c, opts)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.Conf(), "PresharedKey = "+psk+"\n") {
			t.Fatal("provisioned secret mismatch")
		}
	}
	opts.ClientPrivateKey = ""
	if _, err = GenerateWireGuardClientConfig(c, opts); err == nil {
		t.Fatal("rendered a keyed profile for a sample client")
	}
	peer.PresharedKey = wgnet.GeneratePresharedKey()
	if err = peer.loadPresharedKey(dir); err == nil {
		t.Fatal("accepted ambiguous secret source")
	}
}

func TestNativePSKGrantChangePreservesDevicePeer(t *testing.T) {
	key, err := wgnet.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	old := NativeWireGuardPeer{PublicKey: key.Public, TunnelIP: "100.64.0.2", PresharedKey: wgnet.GeneratePresharedKey(), Tunnels: []string{"old"}}
	next := old
	next.Tunnels = []string{"new"}
	next.fileKey, next.PresharedKey, next.PresharedKeyFile = old.PresharedKey, nil, "mounted-key"
	// A metadata-only reconciliation succeeds without consulting a backend.
	s := &Server{data: &dataPlane{}}
	if err := s.reconcileNativePeers([]NativeWireGuardPeer{old}, []NativeWireGuardPeer{next}); err != nil {
		t.Fatal(err)
	}
}
