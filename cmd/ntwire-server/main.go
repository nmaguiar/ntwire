package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/nmaguiar/ntwire/internal/privatepath"
	"github.com/nmaguiar/ntwire/pkg/buildinfo"
	"github.com/nmaguiar/ntwire/pkg/completion"
	"github.com/nmaguiar/ntwire/pkg/logging"
	"github.com/nmaguiar/ntwire/pkg/pac"
	"github.com/nmaguiar/ntwire/pkg/protocol"
	"github.com/nmaguiar/ntwire/pkg/quickconfig"
	"github.com/nmaguiar/ntwire/pkg/quickconfig/serverinit"
	"github.com/nmaguiar/ntwire/pkg/server"
	"github.com/nmaguiar/ntwire/pkg/sshkey"
	"github.com/nmaguiar/ntwire/pkg/tcptune"
	"github.com/nmaguiar/ntwire/pkg/ui"
	"github.com/nmaguiar/ntwire/pkg/wgnet"
)

func main() {
	if quickconfig.Dispatch(os.Args[1:], serverinit.Run) {
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "completion" {
		runCompletion(os.Args[2:], ui.New(os.Stdout, os.Stderr, false))
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "list" {
		runList(os.Args[2:], ui.New(os.Stdout, os.Stderr, false))
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "clients" {
		os.Exit(runClients(os.Args[2:], ui.New(os.Stdout, os.Stderr, false)))
	}
	if len(os.Args) > 1 && os.Args[1] == "portal" {
		runPortal(os.Args[2:], ui.New(os.Stdout, os.Stderr, false))
		return
	}
	config := flag.String("config", "ntwire.yaml", "server configuration file")
	acceleration := flag.String("acceleration", "", "override acceleration.mode: auto, off, or required")
	listFlag := flag.Bool("list", false, "list configured server tunnels and proxy PAC endpoints and exit")
	jsonFlag := flag.Bool("json", false, "output in JSON format (used with -list)")
	printSampleConfig := flag.Bool("print-sample-config", false, "print a fully commented sample YAML configuration and exit")
	printConfigGuide := flag.Bool("print-config-guide", false, "print the self-contained Markdown configuration guide and exit")
	configGuideFormat := flag.String("config-guide-format", "markdown", "format for -print-config-guide: markdown or json-schema")
	writeConfigSkill := flag.String("write-config-skill", "", "create a self-contained Agent Skill folder at this new directory and exit")
	checkConfig := flag.Bool("check-config", false, "validate the configuration and exit without starting listeners")
	printVersion := flag.Bool("version", false, "print the build version and exit")
	generateRelayKey := flag.String("generate-relay-key", "", "generate an Ed25519 identity for relay.identity_file at this path, print setup instructions, and exit")
	generateOrigin := flag.String("generate-pq-origin", "", "create an ML-DSA-65 private key and .crt for inner TLS, and print the public pin")
	generatePSK := flag.String("generate-wireguard-psk", "", "write a new WireGuard preshared key to this private file and exit")
	generateWireGuardKey := flag.String("generate-wireguard-key", "", "create a native WireGuard private key, path.pub and unique path.psk, and print enrollment instructions")
	printWGConfig := flag.Bool("print-wireguard-config", false, "print sample official WireGuard client configuration (.conf and QR code text) and exit")
	printWGClientConfig := flag.Bool("print-wireguard-client-config", false, "alias for -print-wireguard-config")
	printWGConf := flag.Bool("print-wireguard-conf", false, "print sample official WireGuard client configuration in .conf format and exit")
	printWGQR := flag.Bool("print-wireguard-qr", false, "print sample official WireGuard client configuration as a QR code in text format and exit")
	wireguardFormat := flag.String("wireguard-format", "all", "output format for -print-wireguard-config: conf, qr, or all")
	wireguardPeer := flag.String("wireguard-peer", "", "peer name from native_wireguard.peers to use (default: first peer or sample)")
	wireguardServerPublicKey := flag.String("wireguard-server-public-key", "", "server WireGuard public key to embed in the generated configuration when network.wireguard_private_key_file is not readable here; must match that file if it is")
	wireguardClientKeyFile := flag.String("wireguard-client-key-file", "", "load the client private key for explicit WireGuard profile export from a file")
	wireguardClientKey := flag.String("wireguard-client-key", "", "client WireGuard private key to embed in the generated configuration (default: generated sample key)")
	logFormat := flag.String("log-format", "", "log output format: text or json (default: config file, then NTWIRE_LOG_FORMAT, then text)")
	logLevel := flag.String("log-level", "", "log level: debug, info, warn, error (default: config file, then NTWIRE_LOG_LEVEL, then info)")
	noColor := flag.Bool("no-color", false, "disable ANSI colors in text-format logs (or set NO_COLOR)")
	completionShell := flag.String("completion", "", "generate shell completion script (bash, zsh, fish, powershell) and exit")
	flag.Usage = func() {
		ui.Spec{
			Tool:    "ntwire-server",
			Tagline: "ntwire tunnel server",
			Commands: []ui.Command{
				{Name: "init", Summary: "create a minimal configuration interactively or from flags"},
				{Name: "portal", Summary: "portal template inspection, prompt generation, validation, and rendering"},
				{Name: "list", Summary: "show configured server tunnels and proxy PAC endpoints"},
				{Name: "clients", Summary: "show live sessions and native WireGuard peers"},
				{Name: "completion", Summary: "generate shell completion script"},
			},
			Flags: ui.FlagsOf(flag.CommandLine),
			Examples: []string{
				"ntwire-server init",
				"ntwire-server -config ntwire.yaml",
				"ntwire-server portal -h",
				"ntwire-server portal describe",
				"ntwire-server portal prompt -config ntwire.yaml",
				"ntwire-server portal validate -config ntwire.yaml",
				"ntwire-server portal render -config ntwire.yaml",
				"ntwire-server list -config ntwire.yaml",
				"ntwire-server clients -config ntwire.yaml",
				"ntwire-server -print-sample-config > ntwire.yaml",
				"ntwire-server -print-config-guide > docs/server-config-guide.md",
				"ntwire-server -print-config-guide -config-guide-format=json-schema > server-config.schema.json",
				"ntwire-server -write-config-skill .github/skills/ntwire-server-config",
				"ntwire-server -check-config -config ntwire.yaml",
				"ntwire-server -print-wireguard-config -config ntwire.yaml",
				"ntwire-server -print-wireguard-conf -config ntwire.yaml > client.conf",
				"ntwire-server -print-wireguard-qr -config ntwire.yaml",
				"ntwire-server -generate-relay-key relay_id_ed25519",
				"ntwire-server -generate-wireguard-key client_wg",
				"ntwire-server completion bash > /etc/bash_completion.d/ntwire-server",
				"ntwire-server -version",
			},
		}.Fprint(os.Stderr, ui.New(os.Stdout, os.Stderr, false))
	}
	if len(os.Args) > 1 && os.Args[1] == "help" {
		if len(os.Args) > 2 {
			switch os.Args[2] {
			case "portal":
				runPortal([]string{"-h"}, ui.New(os.Stdout, os.Stderr, false))
			case "list":
				runList([]string{"-h"}, ui.New(os.Stdout, os.Stderr, false))
			case "clients":
				runClients([]string{"-h"}, ui.New(os.Stdout, os.Stderr, false))
			case "completion":
				runCompletion([]string{"-h"}, ui.New(os.Stdout, os.Stderr, false))
			default:
				flag.Usage()
				os.Exit(2)
			}
			return
		}
		flag.Usage()
		return
	}

	flag.Parse()
	var accelerationOverride server.AccelerationConfig
	if err := accelerationOverride.OverrideMode(*acceleration); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if *printVersion {
		fmt.Println(buildinfo.String())
		return
	}
	if *checkConfig {
		if _, err := server.LoadConfig(*config); err != nil {
			fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("configuration is valid: %s\n", *config)
		return
	}
	if *listFlag {
		u := ui.New(os.Stdout, os.Stderr, *noColor)
		c, err := server.LoadConfig(*config)
		if err != nil {
			u.Errorf("configuration error: %v", err)
			os.Exit(2)
		}
		printServerList(c, *jsonFlag, u)
		return
	}
	if *completionShell != "" {
		runCompletion([]string{*completionShell}, ui.New(os.Stdout, os.Stderr, *noColor))
		return
	}
	if *printSampleConfig {
		fmt.Print(server.SampleConfig())
		return
	}
	if *printConfigGuide {
		var out string
		var err error
		switch *configGuideFormat {
		case "markdown":
			out, err = server.ConfigGuide()
		case "json-schema":
			var schema []byte
			schema, err = server.ConfigJSONSchema()
			out = string(schema) + "\n"
		default:
			fmt.Fprintf(os.Stderr, "configuration guide format must be markdown or json-schema, got %q\n", *configGuideFormat)
			os.Exit(2)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "configuration guide error: %v\n", err)
			os.Exit(2)
		}
		fmt.Print(out)
		return
	}
	if *writeConfigSkill != "" {
		if err := server.WriteConfigSkill(*writeConfigSkill); err != nil {
			fmt.Fprintf(os.Stderr, "configuration skill error: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("wrote configuration skill: %s\n", *writeConfigSkill)
		return
	}
	if *generateRelayKey != "" {
		generateRelayKeyAndExit(*generateRelayKey, ui.New(os.Stdout, os.Stderr, *noColor))
	}
	if *generateOrigin != "" {
		pin, err := server.GenerateOriginIdentity(*generateOrigin)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(pin)
		return
	}
	if *generatePSK != "" {
		if err := writeNewKeyFile(*generatePSK, wgnet.GeneratePresharedKey().ProvisioningText(), 0600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if *generateWireGuardKey != "" {
		generateWireGuardKeyAndExit(*generateWireGuardKey, ui.New(os.Stdout, os.Stderr, *noColor))
	}
	if *printWGConf {
		*printWGConfig = true
		*wireguardFormat = "conf"
	}
	if *printWGQR {
		*printWGConfig = true
		*wireguardFormat = "qr"
	}
	if *printWGClientConfig {
		*printWGConfig = true
	}
	if *printWGConfig {
		u := ui.New(os.Stdout, os.Stderr, *noColor)
		var c server.Config
		var err error
		c, err = server.LoadConfig(*config)
		if err != nil {
			if *config == "ntwire.yaml" && os.IsNotExist(err) {
				c, err = server.ParseConfig([]byte(server.SampleConfig()), "")
			}
			if err != nil {
				u.Errorf("configuration error: %v", err)
				os.Exit(2)
			}
		}
		if *wireguardClientKeyFile != "" {
			if *wireguardClientKey != "" {
				u.Errorf("choose either wireguard-client-key or wireguard-client-key-file")
				os.Exit(2)
			}
			raw, err := os.ReadFile(*wireguardClientKeyFile)
			if err != nil {
				u.Errorf("read client key: %v", err)
				os.Exit(2)
			}
			*wireguardClientKey = strings.TrimSpace(string(raw))
			clear(raw)
		}
		printWireGuardConfigAndExit(c, *wireguardFormat, server.WireGuardClientOptions{
			PeerName:         *wireguardPeer,
			ClientPrivateKey: *wireguardClientKey,
			ServerPublicKey:  strings.TrimSpace(*wireguardServerPublicKey),
		}, u)
	}

	caps := ui.Detect(os.Stderr, *noColor)
	flagLogOpts := logging.Options{Format: *logFormat, Level: *logLevel}
	bootstrap := logging.Resolve(flagLogOpts, logging.Options{}, logging.EnvOptions("NTWIRE"))
	slog.SetDefault(slog.New(logging.NewHandler(os.Stderr, bootstrap, caps)))

	c, err := server.LoadConfig(*config)
	if err != nil {
		slog.Error("configuration error", "error", err)
		os.Exit(2)
	}
	_ = c.Acceleration.OverrideMode(*acceleration) // validated immediately after parsing flags
	final := logging.Resolve(flagLogOpts, c.Log.Options(), logging.EnvOptions("NTWIRE"))
	mainHandler := logging.NewHandler(os.Stderr, final, caps)
	slog.SetDefault(slog.New(mainHandler))

	tlsManager, err := server.NewTLSManager(c)
	if err != nil {
		slog.Error("TLS configuration error", "error", err)
		os.Exit(2)
	}
	s := server.New(c, slog.Default())
	s.SetTLSManager(tlsManager)
	var startMASQUE func()
	if c.MASQUE.Enabled {
		gateway, gatewayErr := server.NewMASQUEGateway(s, tlsManager.Config())
		if gatewayErr != nil {
			slog.Error("MASQUE gateway configuration error", "error", gatewayErr)
			os.Exit(2)
		}
		startMASQUE = func() {
			slog.Info("ntwire MASQUE gateway listening", "https", c.MASQUE.Listen)
			if e := gateway.ListenAndServe(); e != nil && !errors.Is(e, http.ErrServerClosed) {
				slog.Error("MASQUE gateway stopped", "error", e)
			}
		}
	}
	if c.Audit.LogFile != "" {
		f, err := os.OpenFile(c.Audit.LogFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			slog.Error("audit log file error", "error", err)
			os.Exit(2)
		}
		defer f.Close()
		s.SetAuditLog(slog.New(logging.NewMultiHandler(mainHandler, logging.NewLogstashHandler(f, slog.LevelInfo))))
	}
	if err = s.StartDataPlane(); err != nil {
		slog.Error("data plane error", "error", err)
		os.Exit(2)
	}
	defer s.Close()
	if startMASQUE != nil {
		go startMASQUE()
	}
	if _, err = server.WatchConfig(*config, s, slog.Default()); err != nil {
		slog.Warn("config watch disabled", "error", err)
	}
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGHUP)
		for range ch {
			next, e := server.LoadConfig(*config)
			if e != nil {
				slog.Warn("SIGHUP reload rejected", "error", e)
				continue
			}
			s.Reload(next)
		}
	}()
	// IdleTimeout only bounds idle keep-alive connections between requests; it
	// does not apply once /v1/wg's WebSocket has hijacked the connection, so
	// long-running data-plane sessions are unaffected. ReadTimeout/WriteTimeout
	// are deliberately not set: they would also cut off that hijacked stream.
	if c.Listen.Metrics != "" {
		mh := &http.Server{Addr: c.Listen.Metrics, Handler: s.MetricsHandler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
		go func() {
			slog.Info("ntwire metrics listening", "metrics", c.Listen.Metrics, "endpoint", "/metrics")
			if e := mh.ListenAndServe(); e != nil && !errors.Is(e, http.ErrServerClosed) {
				slog.Error("metrics server stopped", "error", e)
			}
		}()
	}
	h := &http.Server{Addr: c.Listen.HTTPS, Handler: s.Handler(), TLSConfig: tlsManager.Config(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	if c.Relay.Enabled {
		pool, err := server.NewRelayPool(c.Relay, slog.Default())
		if err != nil {
			slog.Error("relay configuration error", "error", err)
			os.Exit(2)
		}
		s.SetRelayPool(pool)
		if c.Relay.AdvertiseDirect {
			pool.OnReflectAddr = s.EnableDirectUpgrade
		}
		// Unconditional, unlike AdvertiseDirect above: the UDP-relay
		// forwarding tier never reveals this server's real address (the
		// relay stays in the data path throughout), so there is no matching
		// trust step-change to opt into. See RelayConfig.AdvertiseDirect's
		// doc comment.
		pool.OnUDPRelayAddr = func(agent *server.RelayAgent, addr string) {
			s.EnableUDPRelay(agent, addr)
		}
		for _, agent := range pool.Agents() {
			agent.OnUDPStats = func(report protocol.RelayUDPStatsReport) { s.RecordUDPRelayStatsFrom(agent, report) }
		}
		pool.OnNativeWireGuardSet = s.EnableNativeWireGuardRelays
		go pool.Run(context.Background())
		defer pool.Close()
		if c.Relay.DirectClients {
			directListener, listenErr := tcptune.Listen(c.Listen.TCP, c.Listen.HTTPS)
			if listenErr != nil {
				slog.Error("direct client listener error", "https", c.Listen.HTTPS, "error", listenErr)
				os.Exit(2)
			}
			defer directListener.Close()
			go func() {
				slog.Info("ntwire server listening for direct clients alongside relay", "https", c.Listen.HTTPS)
				if serveErr := h.ServeTLS(directListener, "", ""); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
					slog.Error("direct client listener stopped", "error", serveErr)
				}
			}()
		}
		slog.Info("ntwire server relaying", "relay_url", c.Relay.URL, "relay_endpoints", len(c.Relay.Endpoints), "relay_name", c.Relay.Name, "version", buildinfo.String(), "tls_fingerprint", tlsManager.Fingerprint())
		if err = h.ServeTLS(pool.Listener(), "", ""); err != nil {
			slog.Error("server stopped", "error", err)
			os.Exit(1)
		}
		return
	}
	slog.Info("ntwire server listening", "https", c.Listen.HTTPS, "wireguard", c.Listen.WireGuard, "version", buildinfo.String(), "tls_fingerprint", tlsManager.Fingerprint())
	if !c.Listen.TCP.Enabled() {
		err = h.ListenAndServeTLS("", "")
	} else {
		// Same address resolution as ListenAndServeTLS, plus opt-in tuning.
		addr := h.Addr
		if addr == "" {
			addr = ":https"
		}
		var ln net.Listener
		if ln, err = tcptune.Listen(c.Listen.TCP, addr); err == nil {
			err = h.ServeTLS(ln, "", "")
		}
	}
	if err != nil {
		slog.Error("server stopped", "error", err)
		os.Exit(1)
	}
}

// generateRelayKeyAndExit creates the Ed25519 identity relay.identity_file
// points at -- a key separate from auth.authorized_keys_dir, used only to
// sign this server's registration with an ntwire-relay (see PLAN-RELAY.md
// and docs/RELAY.md) -- and prints the two follow-up edits an operator needs
// to wire it in: a registrations[] entry on the relay, and the relay: block
// here. It never touches *config, since relay.enabled with no
// identity_file yet is exactly the state LoadConfig rejects.
func generateRelayKeyAndExit(path string, u *ui.UI) {
	fingerprint, err := sshkey.GenerateIdentityFile(path)
	if err != nil {
		u.Errorf("generate-relay-key: %v", err)
		os.Exit(1)
	}
	pub, err := os.ReadFile(path + ".pub")
	if err != nil {
		u.Errorf("generate-relay-key: %v", err)
		os.Exit(1)
	}
	u.Success("Relay identity created: %s (fingerprint %s)", path, fingerprint)
	fmt.Fprintf(u.Out, `
This key only authenticates this server's registration with an
ntwire-relay; it is unrelated to auth.authorized_keys_dir and this
server's own TLS certificate (which is generated automatically).

1. Give the relay operator this authorized_keys line to add as a
   registrations[] entry in ntwire-relay.yaml, choosing <name> as the
   first DNS label this server will be reached at (<name>.<relay domain>):

     - name: <name>
       public_key: "%s"

2. In this server's config, add:

     relay:
       enabled: true
       url: "wss://<relay-host>:<relay listen.agents port>"
       name: <name>                 # must match the registrations[] entry above
       identity_file: %s
       fingerprint: ""              # optional SHA256:... pin of the relay's own
                                     # cert, obtained from the relay operator

See docs/RELAY.md for the full walkthrough.
`, strings.TrimSpace(string(pub)), path)
	os.Exit(0)
}

func writeNewKeyFile(path, contents string, mode os.FileMode) error {
	if mode == 0600 {
		return privatepath.WriteNewSecret(path, []byte(contents))
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(contents)
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		os.Remove(path)
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	return nil
}

func writeNativeKeyFiles(path string, key wgnet.Key) error {
	if err := writeNewKeyFile(path, key.Private, 0600); err != nil {
		return err
	}
	if err := writeNewKeyFile(path+".psk", wgnet.GeneratePresharedKey().ProvisioningText(), 0600); err != nil {
		os.Remove(path)
		return err
	}
	if err := writeNewKeyFile(path+".pub", key.Public, 0644); err != nil {
		os.Remove(path + ".psk")
		os.Remove(path)
		return err
	}
	return nil
}

// generateWireGuardKeyAndExit creates an ordinary WireGuard key pair for a
// client that will be admitted as a native peer (see docs/NATIVE-WIREGUARD.md),
// so an operator never needs "wg genkey"/"wg pubkey" from wireguard-tools
// installed anywhere. It never touches *config or this server's own
// persistent key (network.wireguard_private_key_file): the two keys are
// unrelated, and this one is meant to leave the server for the client.
func generateWireGuardKeyAndExit(path string, u *ui.UI) {
	key, err := wgnet.GenerateKey()
	if err != nil {
		u.Errorf("generate-wireguard-key: %v", err)
		os.Exit(1)
	}
	if err := writeNativeKeyFiles(path, key); err != nil {
		u.Errorf("generate-wireguard-key: %v", err)
		os.Exit(1)
	}
	u.Success("WireGuard key pair created: %s (public key %s)", path, key.Public)
	fmt.Fprintf(u.Out, `
This is an ordinary WireGuard key pair, unrelated to auth.authorized_keys_dir
and this server's own persistent key (network.wireguard_private_key_file).
It's meant for a client that will be admitted as a native WireGuard peer.

1. %s (mode 0600) holds the private key. It belongs on the client, not here:
   move or copy it there, delete it from this server once transferred, and
   treat it as sensitive from that point on. On the client, it goes into the
   profile's [Interface] PrivateKey:

     [Interface]
     PrivateKey = <contents of %s>
     Address = <tunnel_ip>/32

     [Peer]
     PublicKey = <this server's public key, from network.wireguard_private_key_file>
     PresharedKey = <contents of %s.psk>
     Endpoint = <this server's address>:<listen.wireguard port, default 51820>
     AllowedIPs = <network.tunnel_cidr>
     PersistentKeepalive = 25

2. Add the public key (%s, also saved to %s.pub) to this server's config:

     native_wireguard:
       enabled: true
       peers:
         - name: <name>
           public_key: "%s"
           preshared_key_file: %q
           tunnel_ip: <tunnel_ip from step 1>
           tunnels: [<tunnel name>]

See docs/NATIVE-WIREGUARD.md for the full walkthrough, and
docs/RELAY.md#native-wireguard-udp-endpoints if this server is reached
through ntwire-relay instead of directly.
`, path, path, path, key.Public, path, key.Public, path+".psk")
	os.Exit(0)
}

// warnWireGuardConfig warns on stderr, keeping stdout redirectable, when the
// generated profile will not connect to this server, and explains how to
// produce one that does.
func warnWireGuardConfig(c server.Config, cfg *server.WireGuardClientConfig, u *ui.UI) {
	if cfg.ServerPublicKeySample {
		if cfg.ServerKeyError != nil {
			u.Warn("The server public key in this profile is a sample: cannot use network.wireguard_private_key_file: %v", cfg.ServerKeyError)
		} else {
			u.Warn("The server public key in this profile is a sample: network.wireguard_private_key_file is not set.")
		}
	}
	if cfg.EndpointSample {
		u.Warn("The endpoint in this profile (%s) is a placeholder.", cfg.Endpoint)
	}
	clientProblem := true
	switch {
	case !cfg.PeerEnrolled:
		u.Warn("This profile is not for an enrolled native WireGuard peer.")
	case cfg.ClientKeyMismatch:
		u.Warn("The client private key in this profile does not match the public key enrolled for native peer %q.", cfg.PeerName)
	default:
		clientProblem = false
	}
	if cfg.ServerPublicKeySample || cfg.EndpointSample || clientProblem {
		printWireGuardFixSteps(c, cfg.PeerName, cfg.PeerEnrolled, cfg.ServerPublicKeySample, cfg.EndpointSample, clientProblem, u)
	}
}

// printWireGuardFixSteps prints to stderr only the steps still needed to
// produce a client profile or QR code that connects.
func printWireGuardFixSteps(c server.Config, peer string, enrolled, serverKey, endpoint, clientKey bool, u *ui.UI) {
	if peer == "" {
		peer = "iphone"
	}
	var steps []string
	if serverKey {
		if path := c.Network.WireGuardPrivateKeyFile; path != "" {
			steps = append(steps, fmt.Sprintf("Make sure %s holds a valid key and is readable by the user running this command. If it does not exist yet, start ntwire-server once to create it. If you cannot read it here, pass the server's public key with -wireguard-server-public-key.", path))
		} else {
			steps = append(steps, "Set network.wireguard_private_key_file in the server config to a persistent path, then restart ntwire-server. It creates the key if the file does not exist.")
		}
	}
	if endpoint {
		if c.Relay.Enabled {
			steps = append(steps, "Set relay.url in the server config to the address of your relay.")
		} else {
			steps = append(steps, "Set network.advertised_endpoint in the server config to the host:port that clients can reach over UDP.")
		}
	}
	if clientKey {
		if enrolled {
			steps = append(steps, fmt.Sprintf(`Find the private key that belongs to the public_key enrolled for peer %q. If you no longer have it, create a new one:
       ntwire-server -generate-wireguard-key client.key
     then update that peer's public_key and preshared_key_file as instructed, and restart ntwire-server.`, peer))
		} else {
			steps = append(steps, `Create the client's keys:
       ntwire-server -generate-wireguard-key client.key
     then add the peer under native_wireguard.peers as instructed, with native_wireguard.enabled: true, and restart ntwire-server.`)
		}
	}
	steps = append(steps, fmt.Sprintf(`Print the QR code again with the peer's private key, and scan it:
       ntwire-server -config <config file> -print-wireguard-qr -wireguard-peer %q -wireguard-client-key-file client.key`, peer))

	fmt.Fprintln(u.Err, "\nThis profile or QR code will not connect as it is. To produce a working one:")
	for i, step := range steps {
		fmt.Fprintf(u.Err, "  %d. %s\n", i+1, step)
	}
}

// printWireGuardConfig formats and prints the official WireGuard client
// configuration and/or QR code for a native WireGuard peer based on this
// server's configuration. It returns the process exit code (0 on success).
func printWireGuardConfig(c server.Config, format string, opts server.WireGuardClientOptions, u *ui.UI) int {
	cfg, err := server.GenerateWireGuardClientConfig(c, opts)
	if err != nil {
		u.Errorf("generate-wireguard-config: %v", err)
		if errors.Is(err, server.ErrKeyedPeerProvisioning) {
			printWireGuardFixSteps(c, opts.PeerName, true, true, false, true, u)
		}
		return 1
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "conf", "ini":
		fmt.Fprint(u.Out, cfg.Conf())
		warnWireGuardConfig(c, cfg, u)
		return 0
	case "qr", "qrcode":
		qr, err := cfg.QRCodeText()
		if err != nil {
			u.Errorf("generate-wireguard-config QR code: %v", err)
			return 1
		}
		fmt.Fprintln(u.Out, qr)
		warnWireGuardConfig(c, cfg, u)
		return 0
	case "all", "text", "both", "":
		qr, err := cfg.QRCodeText()
		if err != nil {
			u.Errorf("generate-wireguard-config QR code: %v", err)
			return 1
		}
		u.Success("Official WireGuard client configuration (.conf format):")
		fmt.Fprintln(u.Out)
		fmt.Fprint(u.Out, cfg.Conf())
		fmt.Fprintln(u.Out)
		u.Success("Official WireGuard client QR code (scan with official WireGuard app):")
		fmt.Fprintln(u.Out)
		fmt.Fprintln(u.Out, qr)
		warnWireGuardConfig(c, cfg, u)
		if cfg.PeerName != "" {
			u.Info("Configuration generated for native peer %q (tunnel IP: %s).", cfg.PeerName, cfg.ClientAddress)
		} else {
			ip := strings.TrimSuffix(strings.TrimSuffix(cfg.ClientAddress, "/32"), "/128")
			fmt.Fprintf(u.Out, `To admit this client as a native peer, add its public key (%s) to this server's config:

  native_wireguard:
    enabled: true
    peers:
      - name: client
        public_key: "%s"
        tunnel_ip: %s
        tunnels: [<tunnel name>]

See docs/NATIVE-WIREGUARD.md for details.
`, cfg.ClientPublicKey, cfg.ClientPublicKey, ip)
		}
		return 0
	default:
		u.Errorf("unknown wireguard format %q; use 'conf', 'qr', or 'all'", format)
		return 2
	}
}

func printWireGuardConfigAndExit(c server.Config, format string, opts server.WireGuardClientOptions, u *ui.UI) {
	os.Exit(printWireGuardConfig(c, format, opts, u))
}

func runCompletion(args []string, u *ui.UI) {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		ui.Spec{
			Tool:    "ntwire-server completion",
			Tagline: "generate shell completion script for bash, zsh, fish, or powershell",
			Commands: []ui.Command{
				{Name: "bash", Summary: "generate completion script for bash"},
				{Name: "zsh", Summary: "generate completion script for zsh"},
				{Name: "fish", Summary: "generate completion script for fish"},
				{Name: "powershell", Summary: "generate completion script for powershell"},
			},
			Examples: []string{
				"ntwire-server completion bash > /etc/bash_completion.d/ntwire-server",
				"source <(ntwire-server completion zsh)",
				"ntwire-server -completion fish | source",
			},
		}.Fprint(u.Err, u)
		if len(args) == 0 {
			os.Exit(2)
		}
		return
	}
	sh, err := completion.ParseShell(args[0])
	if err != nil {
		u.Errorf("%v", err)
		os.Exit(2)
	}
	if err := completion.Generate(sh, completion.ServerCommand(), u.Out); err != nil {
		u.Errorf("completion: %v", err)
		os.Exit(1)
	}
}

type serverListEntry struct {
	Name        string   `json:"name"`
	Target      string   `json:"target"`
	VirtualPort int      `json:"virtual_port"`
	LocalPort   int      `json:"local_port,omitempty"`
	Allow       []string `json:"allow,omitempty"`
	Description string   `json:"description,omitempty"`
	PACURL      string   `json:"pac_url,omitempty"`
	PACURLiOS   string   `json:"pac_url_ios,omitempty"`
}

type serverListOutput struct {
	Tunnels []serverListEntry `json:"tunnels"`
	PACURLs []string          `json:"pac_urls,omitempty"`
}

func runList(args []string, u *ui.UI) {
	fs := flag.NewFlagSet("list", flag.ExitOnError)
	config := fs.String("config", "ntwire.yaml", "server configuration file")
	jsonOut := fs.Bool("json", false, "output in JSON format")
	noColor := fs.Bool("no-color", false, "disable ANSI colors (or set NO_COLOR)")
	fs.Usage = func() {
		ui.Spec{
			Tool:     "ntwire-server list",
			Tagline:  "show configured server tunnels and proxy PAC endpoints",
			Flags:    ui.FlagsOf(fs),
			Examples: []string{"ntwire-server list", "ntwire-server list -config ntwire.yaml", "ntwire-server list --json"},
		}.Fprint(u.Err, u)
	}
	_ = fs.Parse(args)
	if *noColor {
		u = ui.New(os.Stdout, os.Stderr, true)
	}

	c, err := server.LoadConfig(*config)
	if err != nil {
		u.Errorf("configuration error: %v", err)
		os.Exit(2)
	}
	printServerList(c, *jsonOut, u)
}

func printServerList(c server.Config, jsonOut bool, u *ui.UI) {
	if len(c.Tunnels) == 0 {
		if jsonOut {
			fmt.Fprintln(u.Out, `{"tunnels":[]}`)
			return
		}
		u.WarnOut("no tunnels configured in server configuration")
		return
	}

	var socksTunnels []server.TunnelConfig
	for _, t := range c.Tunnels {
		if t.IsSocks() {
			socksTunnels = append(socksTunnels, t)
		}
	}

	var pacURLs []string
	if len(socksTunnels) > 0 {
		pacURLs = append(pacURLs, pac.PathForPlatform("", false), pac.PathForPlatform("", true))
		if len(socksTunnels) > 1 {
			for _, st := range socksTunnels {
				pacURLs = append(pacURLs, pac.PathForPlatform(st.Name, false), pac.PathForPlatform(st.Name, true))
			}
		}
	}

	if jsonOut {
		entries := make([]serverListEntry, 0, len(c.Tunnels))
		for _, t := range c.Tunnels {
			e := serverListEntry{
				Name:        t.Name,
				Target:      t.Target,
				VirtualPort: t.VirtualPort,
				LocalPort:   t.LocalPort,
				Allow:       t.Allow,
				Description: t.Description,
			}
			if t.IsSocks() {
				e.PACURL = pac.PathForPlatform(t.Name, false)
				e.PACURLiOS = pac.PathForPlatform(t.Name, true)
			}
			entries = append(entries, e)
		}
		enc := json.NewEncoder(u.Out)
		enc.SetIndent("", "  ")
		_ = enc.Encode(serverListOutput{Tunnels: entries, PACURLs: pacURLs})
		return
	}

	t := ui.Table{
		Columns: []ui.Column{
			{Header: "NAME", Width: 20, Align: "left"},
			{Header: "TARGET", Width: 22, Align: "left"},
			{Header: "PORT", Width: 6, Align: "right"},
			{Header: "LOCAL", Width: 6, Align: "right"},
			{Header: "ALLOW", Width: 22, Align: "left"},
			{Header: "DESCRIPTION", Sep: "  "},
		},
	}
	for _, tunnel := range c.Tunnels {
		localPort := "-"
		if tunnel.LocalPort != 0 {
			localPort = fmt.Sprintf("%d", tunnel.LocalPort)
		}
		allowStr := "-"
		if len(tunnel.Allow) > 0 {
			allowStr = strings.Join(tunnel.Allow, ", ")
		}
		t.Rows = append(t.Rows, []string{
			tunnel.Name,
			tunnel.Target,
			fmt.Sprintf("%d", tunnel.VirtualPort),
			localPort,
			allowStr,
			tunnel.Description,
		})
	}
	fmt.Fprint(u.Out, t.Render(u))

	if len(socksTunnels) > 0 {
		fmt.Fprintln(u.Out)
		if len(socksTunnels) == 1 {
			u.Info("Proxy PAC (Desktop): %s (or %s)", pac.PathForPlatform("", false), pac.PathForPlatform(socksTunnels[0].Name, false))
			u.Info("Proxy PAC (iOS):     %s (or %s)", pac.PathForPlatform("", true), pac.PathForPlatform(socksTunnels[0].Name, true))
		} else {
			u.Info("Proxy PAC URLs (Desktop):")
			u.Info("  default: %s", pac.PathForPlatform("", false))
			for _, st := range socksTunnels {
				u.Info("  %s: %s", st.Name, pac.PathForPlatform(st.Name, false))
			}
			u.Info("Proxy PAC URLs (iOS):")
			u.Info("  default: %s", pac.PathForPlatform("", true))
			for _, st := range socksTunnels {
				u.Info("  %s: %s", st.Name, pac.PathForPlatform(st.Name, true))
			}
		}
	}
}
