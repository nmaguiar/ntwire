// Package relayinit implements ntwire-relay init.
package relayinit

import (
	"errors"
	"fmt"
	"io"
	"strings"

	q "github.com/nmaguiar/ntwire/pkg/quickconfig"
	"github.com/nmaguiar/ntwire/pkg/relay"
	"github.com/nmaguiar/ntwire/pkg/ui"
)

func Run(args []string, in io.Reader, u *ui.UI) error {
	w := q.New("ntwire-relay", "ntwire-relay.yaml", in, u)
	domain := w.Flags.String("domain", "", "public relay DNS domain")
	entries := w.Repeat("registration", "tenant[:native-udp-port]=identity.pub")
	if err := w.Parse(args); err != nil {
		return err
	}
	if w.Existing {
		return q.ShowExisting(w, relay.LoadConfig)
	}
	var c relay.Config
	c.Domain = w.Ask(*domain, "Public relay domain (e.g. relay.example.com)", "", q.Domain)
	if w.Err() != nil {
		return w.Err()
	}
	const keyHint = "On the server run ntwire-server -generate-relay-key relay_id_ed25519 and copy only relay_id_ed25519.pub to the relay."
	seen := map[string]bool{}
	for _, entry := range w.Entries("server", *entries) {
		var name, path, port string
		if entry != "" {
			left, right, ok := strings.Cut(entry, "=")
			if !ok || right == "" || strings.HasSuffix(left, ":") {
				return errors.New("expected tenant[:port]=identity.pub")
			}
			name, port, _ = strings.Cut(left, ":")
			path = right
		} else {
			name = w.Ask("", "Unique tenant name", "", func(s string) bool { return q.Label(s) && !seen[s] })
		}
		if w.Err() != nil {
			return w.Err()
		}
		def, hint := "relay_id_ed25519.pub", keyHint
		if len(c.Registrations) > 0 {
			def, hint = "", ""
		}
		pub, err := w.AskPublicKey(path, "Server public key file", def, hint)
		if err != nil {
			return err
		}
		if entry == "" {
			port = w.Ask("", "Native WireGuard UDP port, or off", "off", func(s string) bool { return s == "off" || q.Port(s) })
			if port == "off" {
				port = ""
			}
		}
		if w.Err() != nil {
			return w.Err()
		}
		if !q.Label(name) || seen[name] || len(name+"."+c.Domain) > 253 {
			return errors.New("invalid or duplicate tenant")
		}
		seen[name] = true
		r := relay.RegistrationConfig{Name: name, PublicKey: pub}
		if port != "" {
			if !q.Port(port) {
				return errors.New("invalid native port")
			}
			r.NativeWireGuard.Listen = ":" + port
		}
		c.Registrations = append(c.Registrations, r)
	}
	if err := w.Save(c, func(path string) error { _, err := relay.LoadConfig(path); return err }); err != nil {
		return err
	}
	fmt.Fprintf(w.Out, "Point %s and *.%s at this relay. Open TCP 443 and 8444. Copy tls_fingerprint from the startup log over a trusted channel. On each server run:\n", c.Domain, c.Domain)
	for _, r := range c.Registrations {
		opts := ""
		if addr := r.NativeWireGuard.Listen; addr != "" {
			opts = " -auth wireguard -relay-udp " + addr[1:]
			fmt.Fprintf(w.Out, "Open UDP %s for %s.\n", addr[1:], r.Name)
		}
		fmt.Fprintf(w.Out, "ntwire-server init -mode relay -domain %s -tenant %s -identity relay_id_ed25519%s\n", c.Domain, r.Name, opts)
	}
	return nil
}
