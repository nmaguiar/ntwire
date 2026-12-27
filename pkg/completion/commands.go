package completion

import (
	"github.com/nmaguiar/ntwire/pkg/clientopts"
)

// ClientCommand builds the completion Command specification for ntwire.
func ClientCommand() Command {
	subcmdDefs := []struct {
		name    string
		summary string
	}{
		{"keygen", "create an SSH identity"},
		{"connect", "connect tunnels"},
		{"list", "show allowed tunnels"},
		{"status", "show the running connection"},
		{"disconnect", "stop the running connection"},
		{"port", "replace a tunnel's local port"},
		{"browser", "open a browser configured for a SOCKS tunnel"},
		{"logout", "clear cached SSO tokens"},
	}

	var subcmds []Command
	for _, sc := range subcmdDefs {
		var flags []Flag
		for _, o := range clientopts.For(sc.name) {
			flags = append(flags, Flag{
				Name:       o.Name,
				Usage:      clientopts.Usage(o, sc.name),
				TakesValue: o.Kind != clientopts.KindBool,
				IsFilePath: o.Widget == clientopts.WidgetPath,
			})
		}
		subcmds = append(subcmds,
			Command{Name: "update", Summary: "check for or install a signed stable client update", Flags: []Flag{{Name: "check", Usage: "check without downloading"}, {Name: "yes", Usage: "install without confirmation"}}}, Command{
				Name:    sc.name,
				Summary: sc.summary,
				Flags:   flags,
			})
	}

	proxyConfig := Flag{Name: "config", Usage: "router YAML configuration", TakesValue: true, IsFilePath: true}
	proxyJSON := Flag{Name: "json", Usage: "print JSON status"}
	proxyGroup := Flag{Name: "group", Usage: "proxy group", TakesValue: true}
	proxyFlags := []Flag{proxyConfig, proxyJSON}
	memberFlags := []Flag{
		proxyConfig, proxyJSON, proxyGroup,
		{Name: "profile", Usage: "egress profile ID", TakesValue: true},
		{Name: "tunnel", Usage: "egress tunnel name", TakesValue: true},
	}
	subcmds = append(subcmds,
		Command{Name: "benchmark", Summary: "measure ntwire using a disposable local fixture", Flags: []Flag{
			{Name: "fixture", Usage: "benchmark fixture", TakesValue: true, Choices: []string{"loopback"}},
			{Name: "transport", Usage: "requested transport", TakesValue: true, Choices: []string{"direct", "direct-udp", "wss", "multipath"}},
			{Name: "compare-transports", Usage: "run all applicable local transports"},
			{Name: "workload", Usage: "benchmark workload", TakesValue: true, Choices: []string{"interactive", "bulk", "mixed", "setup", "udp", "socks5", "http-connect"}},
			{Name: "bulk-rate-mbps", Usage: "limit bulk writes per worker in Mbit/s", TakesValue: true},
			{Name: "connections", Usage: "parallel workers", TakesValue: true},
			{Name: "duration", Usage: "measured duration", TakesValue: true},
			{Name: "warmup", Usage: "warm-up duration", TakesValue: true},
			{Name: "max-bytes", Usage: "echo bytes per direction and interval", TakesValue: true},
			{Name: "sample-wss", Usage: "sample WSS queue residence"},
			{Name: "profiles", Usage: "new directory for pprof profiles", TakesValue: true, IsFilePath: true},
			{Name: "json", Usage: "emit JSON"},
		}},
		Command{Name: "proxy", Summary: "run the aggregate SOCKS5/HTTP proxy", Flags: proxyFlags,
			Subcommands: []Command{
				{Name: "status", Summary: "show router status", Flags: proxyFlags},
				{Name: "reload", Summary: "apply router configuration", Flags: proxyFlags},
				{Name: "pac", Summary: "print a group PAC script", Flags: []Flag{proxyConfig, proxyGroup}},
				{Name: "prefer", Summary: "prefer an approved egress", Flags: memberFlags},
				{Name: "exclude", Summary: "temporarily exclude an egress", Flags: memberFlags},
				{Name: "include", Summary: "remove an egress exclusion", Flags: memberFlags},
				{Name: "clear-preference", Summary: "clear the group's preferred egress", Flags: []Flag{proxyConfig, proxyJSON, proxyGroup}},
			}},
		Command{Name: "cert", Summary: "inspect TLS certificates and manage remembered protection", Subcommands: []Command{{Name: "reset-pq", Summary: "archive the managed security floor for one server", Flags: []Flag{{Name: "known-servers", TakesValue: true, IsFilePath: true}}}, {Name: "inspect", Summary: "inspect without trusting or authenticating", Flags: []Flag{
			{Name: "json", Usage: "emit JSON"},
			{Name: "known-servers", Usage: "known_servers file (read only)", TakesValue: true, IsFilePath: true},
			{Name: "https-proxy", Usage: "proxy URL", TakesValue: true},
			{Name: "no-system-proxy", Usage: "ignore system proxy environment"},
			{Name: "ip-version", Usage: "IP version", TakesValue: true, Choices: []string{"4", "6"}},
		}}}},
		Command{
			Name:       "completion",
			Summary:    "generate shell completion script",
			ArgChoices: SupportedShells,
		},
		Command{
			Name:    "version",
			Summary: "print the build version",
		},
		Command{
			Name:       "help",
			Summary:    "show help for a command",
			ArgChoices: []string{"cert", "keygen", "connect", "benchmark", "list", "proxy", "status", "disconnect", "port", "browser", "logout", "update", "completion", "version"},
		},
	)

	return Command{
		Name:    "ntwire",
		Summary: "connect to tunnels published by an ntwire-server",
		Flags: []Flag{
			{Name: "no-color", Usage: "disable ANSI colors (or set NO_COLOR)", TakesValue: false},
		},
		Subcommands: subcmds,
	}
}

// ServerCommand builds the completion Command specification for ntwire-server.
func ServerCommand() Command {
	subcmds := []Command{
		{Name: "init", Summary: "create a minimal configuration", Flags: []Flag{
			{Name: "config", Usage: "new YAML file", TakesValue: true, IsFilePath: true},
			{Name: "non-interactive", Usage: "use flags and defaults"},
			{Name: "mode", Usage: "mode", TakesValue: true, Choices: []string{"direct", "relay", "both"}},
			{Name: "endpoint", Usage: "endpoint", TakesValue: true},
			{Name: "domain", Usage: "domain", TakesValue: true},
			{Name: "tenant", Usage: "tenant", TakesValue: true},
			{Name: "fingerprint", Usage: "relay TLS pin or pki", TakesValue: true},
			{Name: "identity", Usage: "server relay private key file", TakesValue: true, IsFilePath: true},
			{Name: "relay-config", Usage: "local relay YAML", TakesValue: true, IsFilePath: true},
			{Name: "relay-udp", Usage: "native relay UDP port", TakesValue: true},
			{Name: "auth", Usage: "auth", TakesValue: true, Choices: []string{"ssh", "oidc", "wireguard"}},
			{Name: "ssh-key", Usage: "client public key file", TakesValue: true, IsFilePath: true},
			{Name: "issuer", Usage: "issuer", TakesValue: true},
			{Name: "client-id", Usage: "client-id", TakesValue: true},
			{Name: "allow", Usage: "default target grant", TakesValue: true},
			{Name: "target", Usage: "target with optional name, ports and grant (repeatable)", TakesValue: true},
		}},
		{
			Name:    "portal",
			Summary: "portal template inspection, prompt generation, validation, and rendering",
			Flags: []Flag{
				{Name: "config", Usage: "server configuration file", TakesValue: true, IsFilePath: true},
				{Name: "template", Usage: "template file path", TakesValue: true, IsFilePath: true},
				{Name: "user", Usage: "username for portal context", TakesValue: true},
				{Name: "mode", Usage: "portal mode: native or wireguard", TakesValue: true, Choices: []string{"native", "wireguard"}},
				{Name: "format", Usage: "output format: markdown, html, full-html, or json", TakesValue: true, Choices: []string{"markdown", "html", "full-html", "json"}},
				{Name: "indent", Usage: "pretty-print JSON output", TakesValue: false},
			},
			ArgChoices: []string{"describe", "prompt", "validate", "render"},
		},
		{
			Name:    "list",
			Summary: "show configured server tunnels and proxy PAC endpoints",
			Flags: []Flag{
				{Name: "config", Usage: "server configuration file", TakesValue: true, IsFilePath: true},
				{Name: "json", Usage: "output in JSON format", TakesValue: false},
				{Name: "no-color", Usage: "disable ANSI colors (or set NO_COLOR)", TakesValue: false},
			},
		},
		{
			Name:    "clients",
			Summary: "show live sessions and native WireGuard peers",
			Flags: []Flag{
				{Name: "config", Usage: "server configuration file", TakesValue: true, IsFilePath: true},
				{Name: "json", Usage: "output in JSON format"},
			},
		},
		{
			Name:       "completion",
			Summary:    "generate shell completion script",
			ArgChoices: SupportedShells,
		},
	}

	return Command{
		Name:    "ntwire-server",
		Summary: "ntwire tunnel server",
		Flags: []Flag{
			{Name: "config", Usage: "server configuration file", TakesValue: true, IsFilePath: true},
			{Name: "acceleration", Usage: "override the configured acceleration mode", TakesValue: true, Choices: []string{"auto", "off", "required"}},
			{Name: "list", Usage: "list configured server tunnels and proxy PAC endpoints and exit", TakesValue: false},
			{Name: "json", Usage: "output in JSON format (used with -list)", TakesValue: false},
			{Name: "print-sample-config", Usage: "print a fully commented sample YAML configuration and exit", TakesValue: false},
			{Name: "print-config-guide", Usage: "print a self-contained configuration guide and exit", TakesValue: false},
			{Name: "config-guide-format", Usage: "format for -print-config-guide", TakesValue: true, Choices: []string{"markdown", "json-schema"}},
			{Name: "write-config-skill", Usage: "create a self-contained Agent Skill folder at this new directory and exit", TakesValue: true, IsFilePath: true},
			{Name: "check-config", Usage: "validate the configuration and exit without starting listeners", TakesValue: false},
			{Name: "version", Usage: "print the build version and exit", TakesValue: false},
			{Name: "generate-relay-key", Usage: "generate an Ed25519 identity for relay.identity_file at this path, print setup instructions, and exit", TakesValue: true, IsFilePath: true},
			{Name: "generate-pq-origin", Usage: "write a new ML-DSA origin identity to this private file and exit", TakesValue: true, IsFilePath: true}, {Name: "generate-wireguard-psk", Usage: "write a new WireGuard preshared key to this private file and exit", TakesValue: true, IsFilePath: true},
			{Name: "generate-wireguard-key", Usage: "create a native WireGuard private key, path.pub and unique path.psk, and print enrollment instructions", TakesValue: true, IsFilePath: true},
			{Name: "print-wireguard-config", Usage: "print sample official WireGuard client configuration (.conf and QR code text) and exit", TakesValue: false},
			{Name: "print-wireguard-client-config", Usage: "alias for -print-wireguard-config", TakesValue: false},
			{Name: "print-wireguard-conf", Usage: "print sample official WireGuard client configuration in .conf format and exit", TakesValue: false},
			{Name: "print-wireguard-qr", Usage: "print sample official WireGuard client configuration as a QR code in text format and exit", TakesValue: false},
			{Name: "wireguard-format", Usage: "output format for -print-wireguard-config: conf, qr, or all", TakesValue: true, Choices: []string{"conf", "qr", "all"}},
			{Name: "wireguard-peer", Usage: "peer name from native_wireguard.peers to use", TakesValue: true},
			{Name: "wireguard-server-public-key", Usage: "server WireGuard public key to embed when its private key file is not readable here", TakesValue: true},
			{Name: "wireguard-client-key-file", Usage: "load the client private key for explicit WireGuard profile export from a file", TakesValue: true, IsFilePath: true},
			{Name: "wireguard-client-key", Usage: "client WireGuard private key to embed in the generated configuration", TakesValue: true},
			{Name: "log-format", Usage: "log output format: text or json", TakesValue: true, Choices: []string{"text", "json"}},
			{Name: "log-level", Usage: "log level: debug, info, warn, error", TakesValue: true, Choices: []string{"debug", "info", "warn", "error"}},
			{Name: "no-color", Usage: "disable ANSI colors in text-format logs (or set NO_COLOR)", TakesValue: false},
			{Name: "completion", Usage: "generate shell completion script (bash, zsh, fish, powershell) and exit", TakesValue: true, Choices: SupportedShells},
		},
		Subcommands: subcmds,
	}
}

// RelayCommand builds the completion Command specification for ntwire-relay.
func RelayCommand() Command {
	subcmds := []Command{
		{Name: "init", Summary: "create a minimal configuration", Flags: []Flag{
			{Name: "config", Usage: "new YAML file", TakesValue: true, IsFilePath: true},
			{Name: "non-interactive", Usage: "use flags and defaults"},
			{Name: "domain", Usage: "domain", TakesValue: true},
			{Name: "registration", Usage: "tenant[:port]=identity.pub (repeatable)", TakesValue: true},
		}},
		{
			Name:       "completion",
			Summary:    "generate shell completion script",
			ArgChoices: SupportedShells,
		},
	}

	return Command{
		Name:    "ntwire-relay",
		Summary: "NAT-traversal relay for ntwire-server",
		Flags: []Flag{
			{Name: "config", Usage: "relay configuration file", TakesValue: true, IsFilePath: true},
			{Name: "print-sample-config", Usage: "print a fully commented sample YAML configuration and exit", TakesValue: false},
			{Name: "print-config-guide", Usage: "print a self-contained configuration guide and exit", TakesValue: false},
			{Name: "config-guide-format", Usage: "format for -print-config-guide", TakesValue: true, Choices: []string{"markdown", "json-schema"}},
			{Name: "write-config-skill", Usage: "create a self-contained Agent Skill folder at this new directory and exit", TakesValue: true, IsFilePath: true},
			{Name: "check-config", Usage: "validate the configuration and exit without starting listeners", TakesValue: false},
			{Name: "version", Usage: "print the build version and exit", TakesValue: false},
			{Name: "log-format", Usage: "log output format: text or json", TakesValue: true, Choices: []string{"text", "json"}},
			{Name: "log-level", Usage: "log level: debug, info, warn, error", TakesValue: true, Choices: []string{"debug", "info", "warn", "error"}},
			{Name: "no-color", Usage: "disable ANSI colors in text-format logs (or set NO_COLOR)", TakesValue: false},
			{Name: "completion", Usage: "generate shell completion script (bash, zsh, fish, powershell) and exit", TakesValue: true, Choices: SupportedShells},
		},
		Subcommands: subcmds,
	}
}

// GUICommand builds the completion Command specification for ntwire-gui.
func GUICommand() Command {
	subcmds := []Command{
		{
			Name:       "completion",
			Summary:    "generate shell completion script",
			ArgChoices: SupportedShells,
		},
	}

	return Command{
		Name:    "ntwire-gui",
		Summary: "ntwire tray/menu-bar GUI client",
		Flags: []Flag{
			{Name: "headless", Usage: "run the connection manager and settings API without a tray icon", TakesValue: false},
			{Name: "window", Usage: "internal: host a native settings window at this URL", TakesValue: true},
			{Name: "version", Usage: "print the version and exit", TakesValue: false},
			{Name: "gui-config", Usage: "path to gui.yaml (default ~/.ntwire/gui.yaml)", TakesValue: true, IsFilePath: true},
			{Name: "cli-config", Usage: "path to the CLI's config.yaml, imported once on first run (default ~/.ntwire/config.yaml)", TakesValue: true, IsFilePath: true},
			{Name: "autostart", Usage: "the process was launched by the OS's own login-item mechanism", TakesValue: false},
			{Name: "completion", Usage: "generate shell completion script (bash, zsh, fish, powershell) and exit", TakesValue: true, Choices: SupportedShells},
		},
		Subcommands: subcmds,
	}
}
