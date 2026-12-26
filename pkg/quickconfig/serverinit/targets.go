package serverinit

import (
	"errors"
	"net/netip"
	"strconv"
	"strings"

	q "github.com/nmaguiar/ntwire/pkg/quickconfig"
	"github.com/nmaguiar/ntwire/pkg/server"
)

func destination(s string) bool {
	if cidr, ok := strings.CutPrefix(s, "socks:"); ok {
		p, e := netip.ParsePrefix(cidr)
		return e == nil && p == p.Masked()
	}
	return q.Endpoint(strings.TrimPrefix(s, "socks5://"))
}

func addTargets(w *q.Wizard, c *server.Config, entries []string, auth, principal, grant string) error {
	names := map[string]bool{}
	virtual, local := map[string]bool{}, map[string]bool{}
	native := auth == "wireguard"
	label := "Allow SSH key (key/none)"
	valid := q.OneOf("key", "none")
	fallback := "key"
	switch auth {
	case "wireguard":
		label, valid, fallback = "Allow generated client (peer/none)", q.OneOf("peer", "none"), "peer"
	case "oidc":
		label, valid, fallback = "Allow verified email or none", func(s string) bool { return s == "none" || email(s) }, ""
	}
	if grant != "" {
		if !valid(grant) {
			return errors.New("invalid default grant")
		}
		fallback = grant
	}
	for i, entry := range w.Entries("target", entries) {
		var fields [5]string
		if entry != "" {
			parts := strings.Split(entry, ",")
			if len(parts) > 5 || parts[0] == "" {
				return errors.New("expected destination[,name,virtual,local,grant]")
			}
			copy(fields[:], parts)
		}
		dest := w.Ask(fields[0], "Target (host:port, embedded socks:10.0.0.0/8 or external socks5://host:port)", "", destination)
		if w.Err() != nil {
			return w.Err()
		}
		t := server.TunnelConfig{Target: dest}
		stem := "target"
		if cidr, ok := strings.CutPrefix(dest, "socks:"); ok {
			stem, t.Target, t.Socks = "socks", "socks", &server.SocksConfig{Filters: []string{cidr}}
		} else if strings.HasPrefix(dest, "socks5://") {
			stem, t.Target, t.Socks = "proxy", "socks", &server.SocksConfig{Transparent: true, Upstream: dest}
		}
		name := stem
		for n := 2; names[name]; n++ {
			name = stem + strconv.Itoa(n)
		}
		t.Name = w.Ask(fields[1], "Unique target name", name, func(s string) bool { return q.Label(s) && !names[s] })
		names[t.Name] = true
		port := func(value, label string, start int, used map[string]bool) int {
			for used[strconv.Itoa(start)] {
				start = start%65535 + 1
			}
			v := w.Ask(value, label, strconv.Itoa(start), func(s string) bool { return q.Port(s) && !used[s] })
			used[v] = true
			n, _ := strconv.Atoi(v)
			return n
		}
		if i >= 65535 {
			return errors.New("too many targets")
		}
		t.VirtualPort = port(fields[2], "Unique virtual port", (9999+i)%65535+1, virtual)
		if !native {
			t.LocalPort = port(fields[3], "Unique local port", (10999+i)%65535+1, local)
		} else if fields[3] != "" {
			return errors.New("native WireGuard uses the virtual port directly")
		}
		access := w.Ask(fields[4], label, fallback, valid)
		if w.Err() != nil {
			return w.Err()
		}
		if access != "none" {
			if native {
				peer := &c.NativeWireGuard.Peers[0]
				peer.Tunnels = append(peer.Tunnels, t.Name)
			} else {
				if auth == "ssh" {
					access = principal
				}
				t.Allow = []string{access}
			}
		}
		c.Tunnels = append(c.Tunnels, t)

	}
	return w.Err()
}
