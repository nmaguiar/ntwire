// Package serverinit implements ntwire-server init.
package serverinit

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/mail"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	q "github.com/nmaguiar/ntwire/pkg/quickconfig"
	"github.com/nmaguiar/ntwire/pkg/server"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
	"github.com/nmaguiar/ntwire/pkg/ui"
	"github.com/nmaguiar/ntwire/pkg/wgnet"
)

func validPin(s string) bool {
	if s == "pki" {
		return true
	}
	raw, ok := strings.CutPrefix(s, "SHA256:")
	b, err := base64.RawStdEncoding.Strict().DecodeString(raw)
	return ok && err == nil && len(b) == 32
}

func issuerURL(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(s, "?#") && (u.Port() == "" || q.Port(u.Port()))
}

func email(s string) bool {
	a, e := mail.ParseAddress(s)
	return e == nil && a.Address == s && !strings.ContainsAny(s, "*:,")
}

func Run(args []string, in io.Reader, u *ui.UI) error {
	w := q.New("ntwire-server", "ntwire.yaml", in, u)
	f := w.Flags
	mode := f.String("mode", "", "direct, relay or both")
	endpoint := f.String("endpoint", "", "direct host:port (HTTPS or native UDP)")
	domain := f.String("domain", "", "relay DNS domain")
	tenant := f.String("tenant", "", "relay registration name")
	pin := f.String("fingerprint", "", "relay TLS SHA256 pin or pki for a trusted certificate")
	relayConfig := f.String("relay-config", "", "local relay YAML for matching the server identity")
	identity := f.String("identity", "", "existing relay private key file (default generate)")
	udp := f.String("relay-udp", "", "native relay UDP port (default 51821)")
	auth := f.String("auth", "", "ssh, oidc or wireguard")
	key := f.String("ssh-key", "", "client OpenSSH public key file")
	issuer := f.String("issuer", "", "HTTPS OIDC issuer URL")
	clientID := f.String("client-id", "", "public OIDC client ID")
	allow := f.String("allow", "", "default grant (key, verified email, peer or none)")
	targets := w.Repeat("target", "host:port, socks:CIDR or socks5://host:port with optional ,name,virtual,local,grant")
	if err := w.Parse(args); err != nil {
		return err
	}
	if w.Existing {
		return q.ShowExisting(w, server.LoadConfig)
	}
	defer w.Rollback()
	base, err := filepath.Abs(w.Path)
	if err != nil {
		return err
	}
	var c server.Config
	m := w.Ask(*mode, "Deployment (direct/relay/both)", "direct", q.OneOf("direct", "relay", "both"))
	a := w.Ask(*auth, "Authentication (ssh/oidc/wireguard)", "ssh", q.OneOf("ssh", "oidc", "wireguard"))
	if w.Err() != nil {
		return w.Err()
	}
	native := a == "wireguard"
	relayFlags := *relayConfig != "" || *domain != "" || *tenant != "" || *pin != "" || *identity != ""
	if (m == "direct" && relayFlags) || (m == "relay" && *endpoint != "") ||
		(*udp != "" && (!native || m == "direct")) || (a != "ssh" && *key != "") ||
		(a != "oidc" && (*issuer != "" || *clientID != "")) {
		return errors.New("flags do not match deployment or authentication method")
	}
	var direct, relayed, relayPort string
	if m != "relay" {
		label := "Reachable HTTPS host:port (e.g. vpn.example.com:8443)"
		if native {
			label = "Reachable WireGuard UDP host:port (e.g. vpn.example.com:51820)"
		}
		direct = w.Ask(*endpoint, label, "", q.Endpoint)
		if w.Err() != nil {
			return w.Err()
		}
		_, port, _ := net.SplitHostPort(direct)
		if native {
			if port != "51820" {
				c.Listen.WireGuard = ":" + port
			}
			if m == "direct" {
				c.Network.AdvertisedEndpoint = direct
			}
		} else if port != "8443" {
			c.Listen.HTTPS = ":" + port
		}
	}
	var public string
	var registered, localRelay bool
	if m != "direct" {
		if !w.Batch && *identity == "" {
			*identity = w.Nearby("relay_id_ed25519")
			if *identity == "" {
				*identity = w.Nearby(filepath.Join(filepath.Base(base)+".relay", "id"))
			}
			if *identity != "" {
				w.Info("Using relay identity %s", *identity)
			}
		}
		localRelay = *relayConfig != "" || (!w.Batch && w.Nearby("ntwire-relay.yaml") != "")
		if !w.Batch && *pin == "" && *identity == "" && !localRelay {
			w.Info("For a new relay, first run ntwire-server -generate-relay-key relay_id_ed25519 here. Copy only the .pub file to the relay, run ntwire-relay init there and start it to obtain tls_fingerprint.")
		}
		if *relayConfig != "" {
			*identity = w.Ask(*identity, "Existing server relay identity file", "", nil)
		} else {
			*identity = w.Ask(*identity, "Existing server relay identity file or generate", "generate", nil)
		}
		if w.Err() != nil {
			return w.Err()
		}
		if *relayConfig != "" && *identity == "generate" {
			return errors.New("-relay-config requires an existing relay identity")
		}
		if *identity != "generate" {
			public, err = sshkey.PublicFromPrivate(*identity)
			if err != nil {
				return errors.New("cannot load relay identity, use an unencrypted server key file")
			}
		}
		if localRelay && public != "" {
			match, err := findRegistration(w, *relayConfig, public, *domain, *tenant)
			if err != nil {
				return err
			}
			if match != nil {
				registered = true
				*domain, *tenant = match.domain, match.name
				if native {
					if !q.Port(match.port) || (*udp != "" && *udp != match.port) {
						return errors.New("native UDP port missing or inconsistent with the relay registration")
					}
					*udp = match.port
				}
				w.Info("Using relay registration %s.%s", *tenant, *domain)
			}
		}
		*domain = w.Ask(*domain, "Public relay domain", "", q.Domain)
		*tenant = w.Ask(*tenant, "Registered tenant name", "", q.Label)
		*pin = w.Ask(*pin, "Trusted relay tls_fingerprint (SHA256:... or pki for CA trust)", "", validPin)
		if native {
			relayPort = w.Ask(*udp, "Registered relay UDP port", "51821", q.Port)
		}
		if w.Err() != nil {
			return w.Err()
		}
		if len(*tenant+"."+*domain) > 253 {
			return errors.New("relay hostname too long")
		}
		c.Relay = server.RelayConfig{Enabled: true, DirectClients: m == "both", Name: *tenant, URL: "wss://" + *domain + ":8444"}
		if *pin != "pki" {
			c.Relay.Fingerprint = *pin
		}
		relayed = *tenant + "." + *domain
		if *identity == "generate" {
			c.Relay.IdentityFile = filepath.Join(base+".relay", "id")
		} else {
			c.Relay.IdentityFile, err = filepath.Abs(*identity)
			if err != nil {
				return err
			}
		}
	}
	var pub, principal string
	switch a {
	case "ssh":
		pub, err = w.AskPublicKey(*key, "Client SSH public key file", "id_ed25519.pub",
			"On the client run ntwire keygen -o id_ed25519 and copy only id_ed25519.pub here.")
		if err != nil {
			return err
		}
		k, _, err := sshkey.ParsePublicString(pub)
		if err != nil {
			return err
		}
		principal = sshkey.Fingerprint(k)
		c.Auth.AuthorizedKeysDir = base + ".keys"
	case "oidc":
		iss := w.Ask(*issuer, "OIDC issuer URL (https://...)", "", issuerURL)
		id := w.Ask(*clientID, "Public OIDC client ID", "", nil)
		c.Auth.OIDC.Issuers = []server.OIDCIssuerConfig{{Name: "sso", Issuer: iss, ClientID: id}}
	case "wireguard":
		c.NativeWireGuard.Enabled = true
		c.Network.WireGuardPrivateKeyFile = base + ".wg"
		c.NativeWireGuard.Peers = []server.NativeWireGuardPeer{{Name: "client", TunnelIP: "100.64.0.2", PresharedKeyFile: base + ".psk"}}
	}
	if w.Err() != nil {
		return w.Err()
	}
	if err = addTargets(w, &c, *targets, a, principal, *allow); err != nil {
		return err
	}
	if a == "ssh" {
		if err = w.Mkdir(c.Auth.AuthorizedKeysDir); err != nil {
			return err
		}
		if err = w.Write(filepath.Join(c.Auth.AuthorizedKeysDir, "client.pub"), pub+"\n"); err != nil {
			return err
		}
	}
	if c.Relay.Enabled && *identity == "generate" {
		if err = w.GenerateIdentity(c.Relay.IdentityFile); err != nil {
			return err
		}
		public, err = sshkey.PublicFromPrivate(c.Relay.IdentityFile)
		if err != nil {
			return errors.New("cannot load generated relay identity")
		}
	}
	var clientKey string
	if native {
		clientKey, err = provision(w, &c)
		if err != nil {
			return err
		}
	}
	if err = w.Save(c, func(path string) error {
		loaded, err := server.LoadConfig(path)
		if err != nil || !native {
			return err
		}
		endpoints := map[string]string{"direct": direct}
		if relayed != "" {
			endpoints["relay"] = net.JoinHostPort(relayed, relayPort)
		}
		for route, endpoint := range endpoints {
			if endpoint == "" {
				continue
			}
			profile, err := server.GenerateWireGuardClientConfig(loaded, server.WireGuardClientOptions{ClientPrivateKey: clientKey, Endpoint: endpoint})
			if err != nil {
				return err
			}
			if err = w.Write(base+"."+route+".conf", profile.Conf()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if c.Relay.Enabled && *identity == "generate" && !localRelay {
		name := *tenant
		if native {
			name += ":" + relayPort
		}

		fmt.Fprintf(w.Out, "Verify the registered public key for %s on the relay. Save only this line as server.pub for a new relay:\n%s\n\nntwire-relay init -domain %s -registration %s=server.pub\nntwire-relay -config ntwire-relay.yaml\n", *tenant, public, *domain, name)
	} else if c.Relay.Enabled && !registered {
		k, _, err := sshkey.ParsePublicString(public)
		if err != nil {
			return err
		}
		if *identity == "generate" {
			w.Info("Register %s.pub for tenant %s on the existing relay.", c.Relay.IdentityFile, *tenant)
		} else {
			w.Info("Relay identity for %s: %s", *tenant, sshkey.Fingerprint(k))
		}
	}
	if native {
		fmt.Fprintln(w.Out, "Securely transfer the private client profile(s) below and import one in WireGuard. Remove the server copy after transfer.")
		if direct != "" {
			fmt.Fprintln(w.Out, base+".direct.conf")
		}
		if relayed != "" {
			fmt.Fprintln(w.Out, base+".relay.conf")
		}
		fmt.Fprintln(w.Out, "On Linux, transfer the selected profile as ntwire.conf (mode 0600), then run sudo wg-quick up ./ntwire.conf")
		for _, t := range c.Tunnels {
			if slices.Contains(c.NativeWireGuard.Peers[0].Tunnels, t.Name) {
				fmt.Fprintf(w.Out, "%s at 100.64.0.1:%d\n", t.Name, t.VirtualPort)
			}
		}
	} else {
		fmt.Fprintln(w.Out, "On the client, verify the server fingerprint before accepting it.")
		opts := "-i id_ed25519"
		if a == "oidc" {
			opts = "--sso --provider sso"
		}
		for _, host := range []string{direct, relayed} {
			if host != "" {
				if strings.HasPrefix(host, "[") {
					host = "'https://" + host + "'"
				} else {
					host = "https://" + host
				}
				fmt.Fprintf(w.Out, "ntwire connect %s %s\n", opts, host)
			}
		}
	}
	return nil
}

func provision(w *q.Wizard, c *server.Config) (string, error) {
	host, err := wgnet.GenerateKey()
	if err != nil {
		return "", err
	}
	client, err := wgnet.GenerateKey()
	if err != nil {
		return "", err
	}
	peer := &c.NativeWireGuard.Peers[0]
	peer.PublicKey = client.Public
	if err = w.Write(c.Network.WireGuardPrivateKeyFile, host.Private); err != nil {
		return "", err
	}
	if err = w.Write(peer.PresharedKeyFile, wgnet.GeneratePresharedKey().ProvisioningText()); err != nil {
		return "", err
	}
	return client.Private, nil
}
