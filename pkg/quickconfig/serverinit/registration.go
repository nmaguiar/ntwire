package serverinit

import (
	"errors"
	"net"
	"os"
	"strings"

	q "github.com/nmaguiar/ntwire/pkg/quickconfig"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"
)

type registration struct{ domain, name, port string }

// Read only wizard-compatible registration hints. Importing the relay daemon
// here would link its Kubernetes discovery dependencies into ntwire-server.
// A registration never supplies a trusted TLS pin or a private key path.
func findRegistration(w *q.Wizard, path, public, domain, tenant string) (*registration, error) {
	explicit := path != ""
	if !explicit {
		path = w.Nearby("ntwire-relay.yaml")
		if path == "" {
			return nil, nil
		}
	}
	var cfg struct {
		Domain        string
		Listen        struct{ Public, Agents string }
		Registrations []struct {
			Name      string
			PublicKey string                  `yaml:"public_key"`
			Native    struct{ Listen string } `yaml:"native_wireguard"`
		}
	}
	data, err := os.ReadFile(path)
	if err != nil || yaml.Unmarshal(data, &cfg) != nil || !q.Domain(cfg.Domain) {
		if !explicit {
			return nil, nil
		}
		return nil, errors.New("cannot read relay domain and registrations from -relay-config")
	}
	if domain != "" && domain != cfg.Domain {
		if !explicit {
			return nil, nil
		}
		return nil, errors.New("relay domain differs from -relay-config")
	}
	var matches []registration
	seen := map[string]bool{}
	for _, r := range cfg.Registrations {
		if !q.Label(r.Name) || seen[r.Name] {
			return nil, errors.New("invalid or duplicate tenant in relay configuration")
		}
		seen[r.Name] = true
		if tenant != "" && r.Name != tenant {
			continue
		}
		key, _, err := sshkey.ParsePublicString(r.PublicKey)
		if err != nil || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) != public {
			continue
		}
		_, port, _ := net.SplitHostPort(r.Native.Listen)
		matches = append(matches, registration{cfg.Domain, r.Name, port})
	}
	if len(matches) == 0 {
		if !explicit && domain == "" && tenant == "" {
			return nil, nil
		}
		return nil, errors.New("relay registration does not match the selected server identity and tenant")
	}
	compatible := func(addr, expected string) bool {
		_, port, e := net.SplitHostPort(addr)
		return addr == "" || (e == nil && port == expected)
	}
	if !compatible(cfg.Listen.Public, "443") || !compatible(cfg.Listen.Agents, "8444") {
		return nil, errors.New("quick setup requires relay ports 443 and 8444")
	}
	if len(matches) == 1 {
		return &matches[0], nil
	}
	var names []string
	for _, r := range matches {
		names = append(names, r.name)
	}
	selected := w.Ask("", "Registered tenant name ("+strings.Join(names, "/")+")", "", q.OneOf(names...))
	for _, r := range matches {
		if r.name == selected {
			return &r, nil
		}
	}
	return nil, w.Err()
}
