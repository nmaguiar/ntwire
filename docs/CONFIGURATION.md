# Server configuration reference

## Quick configuration

Run `ntwire-server init` in a private directory. Use `-config PATH` for a new
file in an existing directory (default `ntwire.yaml`). Press Enter for a
suggestion or type `/cancel` to stop. EOF also cancels. The wizard checks
the YAML with the normal loader before saving. Keep the generated files
together at their original paths. Key references are absolute.

### Reusing an existing setup

Interactive setup looks beside the output YAML for `id_ed25519.pub` and,
in relay modes, `relay_id_ed25519` or the previously generated
`<config>.relay/id`. Use a trusted directory. Check the displayed SSH
fingerprint before granting access. Use `-ssh-key` or `-identity` to choose
other files, or `-identity generate` for a new relay key pair.

If `ntwire-relay.yaml` is alongside the output, the server wizard matches
the identity's public key against its registrations. A unique match fills
in the domain, tenant and native UDP port when applicable. Multiple matches
require a tenant choice. Use `-relay-config PATH` for a different file.
The wizard still needs the trusted relay TLS fingerprint or explicit `pki`.
A remote relay needs no local YAML copy. Enter the domain and tenant when
prompted.

Running `init` again with only an optional `-config PATH` validates the
existing file and shows the check and start commands. Setup flags and batch
mode continue to reject existing output files.

### Automation

For automation add `-non-interactive`. To reuse a relay registration in
batch mode, supply both `-relay-config PATH` and `-identity PATH`. Missing required values fail without
reading stdin. For example, after copying the client's public key to the server,
run the following commands.

```sh
ntwire-server init -non-interactive -endpoint vpn.example.com:8443 \
  -ssh-key id_ed25519.pub -target 127.0.0.1:8080,web,10080,18080 \
  -target socks:10.20.0.0/16 -target socks5://proxy.internal:1080
ntwire-server -check-config -config ntwire.yaml
ntwire-server -config ntwire.yaml
```

From the client run `ntwire connect -i id_ed25519 https://vpn.example.com:8443`.
The first target is available at `127.0.0.1:18080`.

* `-mode direct` uses the port in `-endpoint host:port` for the HTTPS
  listener (UDP for native WireGuard). The hostname goes into the connection
  instructions. Forward that port to this machine. SSH and OIDC work over
  HTTPS/WebSocket without advertising a public UDP endpoint.
* `-mode relay` uses [an outbound registration](RELAY.md#quick-setup).
  `-mode both` adds `-endpoint` and enables `relay.direct_clients`.
  Neither relay mode sets `network.advertised_endpoint`.
* Repeat `-target destination[,name,virtual,local,grant]`. Empty fields use
  suggestions. Names are lowercase DNS labels. Virtual ports and local ports
  must each be unique. Use a TCP `host:port`, `socks:CIDR` for an embedded
  proxy limited to one network, or `socks5://host:port` for transparent
  forwarding to an external SOCKS proxy. The external proxy controls its
  destination policy. Supply no credentials in URLs.
* `-allow` sets the default grant. Override it per target, or use `none`
  to leave a target inaccessible. SSH defaults to `key`, the fingerprint of
  the single public key copied into a new authorized keys directory.
  The wizard never adds wildcard grants.

### Other authentication methods

For [OIDC](OIDC-SETUP.md), supply a public client ID and an exact verified
email for each grant. Keep client secrets off the command line and server.

```sh
ntwire-server init -non-interactive -config oidc.yaml -endpoint vpn.example.com:8443 \
  -auth oidc -issuer https://login.example.com/realms/team -client-id ntwire \
  -allow user@example.com -target db.internal:5432
ntwire connect --sso --provider sso https://vpn.example.com:8443
```

For [native WireGuard](NATIVE-WIREGUARD.md), the wizard generates a persistent
server key, one client, and a unique PSK. It grants the client (`peer`) only
the selected tunnels. Skip the local port field. The client accesses the
virtual port directly on `100.64.0.1`.

```sh
ntwire-server init -non-interactive -config vpn.yaml -auth wireguard \
  -endpoint vpn.example.com:51820 -target db.internal:5432,db,15432
ntwire-server -config vpn.yaml
```

Transfer `vpn.yaml.direct.conf` privately to the client and import it in
WireGuard. For relay deployments use `-relay-udp` matching the registration
(default 51821) and import `vpn.yaml.relay.conf`. Combined mode writes both
profiles for the same peer. Activate just one at a time. Remove the server's
copies of the client profiles after transfer. Keep the server key and PSK.

## Client proxy settings

The `ntwire` client uses `HTTPS_PROXY`/`HTTP_PROXY` and `NO_PROXY` environment variables by default
for HTTPS control traffic. Set `https_proxy: URL` in `~/.ntwire/config.yaml`, or pass `--https-proxy URL`,
to route outbound traffic through an explicit HTTP(S) or SOCKS5 proxy instead. Set `no_system_proxy: true`
or pass `--no-system-proxy` to connect directly and ignore environment variables. An explicit `https_proxy`
takes precedence over `no_system_proxy`.

### Supported proxy schemes

The client supports the following proxy URL schemes:

* `http://proxy:8080` — standard HTTP forward proxy.
* `https://proxy:8443` — HTTPS forward proxy (TLS to proxy).
* `socks5://proxy:1080` — SOCKS5 proxy with **local destination DNS resolution**.
* `socks5h://proxy:1080` — SOCKS5 proxy with **remote/proxy-side destination DNS resolution**.

Proxy URLs support optional authentication credentials (e.g. `socks5://user:password@proxy:1080`). Passwords are never logged or surfaced in error messages.

### SOCKS5 vs SOCKS5h DNS semantics

* `socks5://` — ntwire resolves the destination server or relay hostname locally on the client before asking the SOCKS server to connect (sending the resolved IP address). This respects `--ip-version 4` and `--ip-version 6` filters and participates in multi-address racing.
* `socks5h://` — ntwire sends the destination hostname directly through SOCKS for DNS resolution on the proxy side. This is essential for Tor-like environments, private domains accessible only from the proxy, and avoiding local DNS leakage.

### Traffic scope

When a proxy is configured, it transports both:

* **HTTPS control plane** (authentication, info, session renewal, and reconnection)
* **WSS data plane** (WireGuard transport over WebSocket and automatic redials)

### CLI examples

Connect through a SOCKS5 proxy with local DNS resolution:

```bash
ntwire connect \
  --https-proxy socks5://127.0.0.1:1080 \
  server.example.com
```

Connect through a SOCKS5 proxy with remote proxy-side DNS resolution:

```bash
ntwire connect \
  --https-proxy socks5h://127.0.0.1:1080 \
  server.internal.example
```

Authenticated SOCKS5 proxy:

```bash
ntwire connect \
  --https-proxy socks5h://alice:secret@proxy.corp.internal:1080 \
  server.internal.example
```

### GUI profile proxy configuration

The GUI offers Environment (empty `https_proxy`, false `no_system_proxy`),
Custom (nonempty `https_proxy`), and Direct (empty `https_proxy`, true
`no_system_proxy`) per profile in `~/.ntwire/gui.yaml`. An explicit proxy wins
even in older profiles with both fields set. Saving affects the next connection;
reconnect active profiles to apply it. Inherited environment values are read-only
and are never persisted. Resolution uses the client's Go HTTP selector against
the actual server URL, including variable precedence, NO_PROXY and loopback
bypass. Restart the GUI core after changing its launch environment.

Custom URL passwords remain in the private profile store but are masked in API
responses. Leave the GUI replacement field blank to keep saved credentials;
enter a complete URL to replace them or a URL without userinfo to clear them.
See [GUI proxy settings](GUI.md#outbound-proxy-settings) for transport scope,
corporate network guidance and configured-versus-active status.


Run `ntwire-server --config path/to/ntwire.yaml`; the default path is
`ntwire.yaml`. Use `ntwire-server --print-sample-config > ntwire.yaml` to
write a complete, extensively commented template for every available option.
For LLM-assisted configuration, generate the compact, portable Agent Skill
folder with `ntwire-server -write-config-skill /path/to/ntwire-server-config`.
It keeps Portal, tunnel, relay, native-WireGuard, and MASQUE guidance in
on-demand references, with the complete reference and Draft 2020-12 schema as
fallbacks. Move that one folder to the relevant VS Code, Claude Code, Codex,
Google Antigravity, or mini-a skills directory listed in the generated
[server configuration guide](SERVER-CONFIG-GUIDE.md). Use
`ntwire-server -check-config -config path/to/ntwire.yaml` to validate generated
YAML without starting listeners. `-print-config-guide` prints the complete
human reference, and `-config-guide-format=json-schema` prints only its schema.
At least one of `auth.authorized_keys_dir`, `auth.oidc.issuers`, or
`native_wireguard.enabled: true` is required.

Before releasing a configuration or protocol-affecting change, run the
repository release gate and retain its result with the deployment record; it
verifies that legacy-compatible configuration and transport paths still build
and pass their Docker smoke test. See [RELEASE.md](RELEASE.md).

See [../README.md](../README.md) for a minimal working example. The
following is the complete currently parsed configuration:

## Client transport selection

`ntwire connect --transport` accepts `auto` (the default), `direct-udp`,
`udp-relay`, and `wss`; `udp`, `relay`, `ws`, and `websocket` are accepted
aliases. A pinned mode fails clearly when the server cannot provide it instead
of silently falling back. `--websocket` remains a compatibility alias for
`--transport wss`; it cannot be combined with a different `--transport` mode.

### Adaptive carrier pilot

Set `transport.adaptive: true` on the server and restart it to allow
adaptive sessions. Clients now offer adaptive capabilities in a standard
`ntwire connect https://server.example.com` over verified HTTPS. Existing
servers without adaptive support or servers whose optional adaptive lane
quota is full can negotiate their existing WireGuard carriers. Explicit
legacy transport and path options still take precedence.

Use `ntwire connect --adaptive-carrier=false https://server.example.com` for
a single connection, or save `adaptive_carrier: false` in client settings for
a persistent opt-out. GUI profiles expose the same control under Advanced.
When the verified adaptive WebSocket upgrade is unavailable, the client
tries the permitted adaptive bootstrap carriers. If those are also
unreachable, the client can authenticate once more for a legacy WireGuard
session. Denials, invalid control replies and required capabilities fence
that retry.

`transport.adaptive_max_lanes` caps peers per adaptive parent, including
the anchor. Zero or one keeps the single-lane default. With
`transport.adaptive: true`, setting two through eight opts into the
multi-lane pilot after a server restart. Start with two when qualifying a
high-concurrency WSS deployment. This configuration permits one additional lane.

```yaml
transport:
  adaptive: true
  adaptive_max_lanes: 2
```

Each connection begins on one lane and can try one new lane at
a time under sustained concurrent demand and WSS queue pressure. An
advertised UDP or QUIC standby still permits a trial while WSS is active.
Keeping each new lane requires improved aggregate delivery across the
parent at similar offered load. Child lanes share the parent's grants and
local listeners. Each child has its own carrier; native UDP and QUIC
require negotiation and separate path qualification for that peer.

Set the cap to one and restart to roll back to one lane. The restart can
interrupt active sockets. Existing client settings and WireGuard
credentials continue to work. Older ntwire peers and official WireGuard
clients use the capabilities they already support.

To qualify a direct UDP standby, set `transport.adaptive_udp_port` to a
separate UDP port and expose that port on the server. Its advertised host
comes from `network.advertised_endpoint`. The port must differ from both
legacy WireGuard listen ports. Change the setting with a server restart.
The client probes after application traffic and continues using the WSS
primary. It skips the standby when an outbound proxy or direct-upgrade
restriction applies, the advertised family is excluded, or the local
socket cannot disable fragmentation. `ntwire transport -v` shows a qualified
standby and its most recent qualification RTT.

Set `transport.adaptive_udp_alt_port` to expose a second adaptive UDP
candidate on the same advertised IP. It requires `adaptive_udp_port` and
a restart. Use a distinct port from adaptive primary UDP, both legacy
WireGuard listeners, and QUIC. This listener is independent of
`listen.wireguard_alt`. A peer negotiates the alternate capability
automatically when adaptive mode and direct carriers are permitted.

`relay.adaptive_udp: true` enables the adaptive relay UDP qualification
pilot on servers with `relay.enabled` and `transport.adaptive`. Restart
the server to enable its separate UDP socket. The pilot accepts a literal
IP address on the relay's shared client endpoint and uses the same IP for
the allocated server-facing port. Allow outbound UDP to those ports.
With adaptive carriers enabled, the client qualifies a relay after lane
traffic begins. A qualified relay can recover a lane after WebSocket
loss. The client skips relay UDP when an outbound proxy or direct-upgrade
restriction applies. [Relay qualification protocol](PROTOCOL.md#adaptive-relay-udp-qualification)

`relay.performance_routing: true` opts into measured relay routing on
servers with adaptive UDP relay enabled. Each negotiated lane can hold
two qualified relay paths on distinct configured members. A new client
automatically tries one path at a time under demand. The client prefers
comparable direct paths and can select an authorized relay with sustained
better delivery. A server's effective policy and tunnel grants apply on
every carrier.

Use `relay.performance_max_allocations_per_relay` (1–32, default 16) to
limit pending and active performance allocations per configured member.
The total adaptive relay budget is 32 allocations per server.
`disable_performance_routing: true` on an entry in `relay.endpoints`
excludes that member from this pilot. Set `performance_routing: false`
and restart to roll back. Older peers and the existing preferred relay
use their existing limits and selection rules.

`transport.adaptive_tunnel_mtu` optionally sets a fixed MTU from 1,280 to
1,420 bytes on the adaptive server device. The default is 1,420. The server
negotiates this value before creating a client lane and keeps it through
renewal. Clients that lack adaptive MTU support or request a different
explicit MTU use the legacy WireGuard path when available. Changing the
server setting requires a restart.

To pilot direct QUIC DATAGRAM, set `transport.quic_listen: ":8443"` and
expose UDP 8443 on the server. Use the server's verified TLS certificate
and configure `network.advertised_endpoint` for the reachable host. The
QUIC port must differ from the ordinary WireGuard, alternate WireGuard
and adaptive UDP ports. The server accepts a literal bind address or a
wildcard bind. An opted-in client tries WSS first. If WSS succeeds, the
client can qualify QUIC in the background. If the upgrade is unavailable,
the client can qualify QUIC before opening local listeners. Explicit
authentication and authorization denials stop startup. With coordinated
selection, a qualified QUIC standby can take over after WSS disconnects
while the HTTPS control origin is still reachable. A recovered WSS
connection joins the same lane as a standby and can take over when QUIC
closes. A client with continuing forwarded traffic retries a transient
QUIC qualification failure with bounded backoff. The client honors its
IP family, direct-upgrade and proxy settings.
Use `ntwire transport -v` to see the active carrier, qualified path
limits, available carrier RTT samples, and recent switches.

QUIC adds overhead beyond native UDP. For an opt-in Ethernet-MTU pilot,
start with `transport.adaptive_tunnel_mtu: 1280` and test both directions.
The path must carry the lane's largest encrypted datagram in each
direction before the client switches. If the size check fails, the lane
continues on WSS. These settings require a server restart.

To roll back only QUIC, remove `transport.quic_listen` and restart. To
disable the adaptive pilot, turn off the client opt-in and remove its
server settings before restart. Remove settings added by newer releases
before starting an older server with strict YAML validation.

### HTTP carrier pilots

The optional HTTP carriers extend adaptive bootstrap when WSS is unavailable.
Set either or both on an adaptive server and restart.

```yaml
transport:
  adaptive: true
  adaptive_http2: true
  h3_carrier_listen: ":9443"
  adaptive_tunnel_mtu: 1280
```

`adaptive_http2` uses the existing HTTPS origin and requires HTTP/2 on the
server side of any load balancer. The route requires full-duplex streaming
without request buffering. It uses the same proxy settings as HTTPS control.
An HTTP/2 carrier shares its outer TCP connection's loss and flow control.

`h3_carrier_listen` opens a dedicated UDP port at the configured
`network.advertised_endpoint` host. Use the server's verified TLS certificate.
The port must differ from raw QUIC, native WireGuard and adaptive UDP ports.
The client requires permitted UDP, compatible IP family and a complete
encrypted datagram in both directions. Start at a fixed lane MTU of 1,280
when testing on an Ethernet path. Use the mode reported by `ntwire transport -v`
to verify selection.

A client using adaptive carriers tries WSS, then configured raw QUIC,
then HTTP/3 and HTTP/2 when available. These HTTP pilots attach the
initial lane only. An active HTTP carrier stays selected for that lane.
If it is lost, the ordinary control renewal and reconnect cycle rebuilds
the transport. Active application streams can close during that recovery.
Authentication or authorization denial stops alternate startup.

Unset `h3_carrier_listen` or set `adaptive_http2: false` and restart to
disable a pilot. Before downgrading to a strict older YAML parser, remove
the new keys. Existing WireGuard ports, credentials and grants stay usable.

### Legacy transport selection

`auto` can switch only after the server and client negotiate multipath. On a
server with both UDP and WebSocket endpoints, `transport.multipath: true`
(the default) negotiates `multipath-v3` and bootstraps over WSS. Direct UDP is
registered as a probe-qualified standby. The established WSS carrier is the
explicit initial incumbent on both peers, so independent probe timing cannot
split the two directions across different startup paths. Automatic mode keeps
its healthy incumbent and switches only after native WSS carrier failure or
UDP probe health fails; a faster tiny UDP probe does not move or duplicate an
active flow. WSS is not actively probed on its ordered payload stream:
connect, disconnect/read failure, bounded write failure, and redial provide
its health signals without injecting control traffic ahead of payload. During the first two
consecutive missed probes, encrypted payload may be duplicated to one healthy
standby under the configured byte-rate cap; the third miss changes the primary.
Retired v1/v2 peers use the legacy single-path data plane.
`--transport direct-udp` remains an explicit single-path UDP connection. Set
`transport.multipath: false` to force legacy single-path behavior.

The opt-in transport keys are all off by default. `transport.promotion`
takes effect for sessions created after a configuration reload.
`transport.metrics`, `transport.mtu_aware`, `listen.wireguard_alt`,
`listen.tcp`, and `relay.tcp` are read at startup and need a restart. The
matching client opt-ins are listed in
[CLIENT.md](CLIENT.md#opt-in-transport-settings).

V3 is advertised only while a second carrier is actually available. A relay
that offers WSS but no UDP-relay or reflected-direct tier stays on the simpler
single-path WSS data plane even when `transport.multipath` is enabled; probing
a lone carrier cannot improve failover and only adds control traffic.

```yaml
listen:
  https: ":8443"                        # TLS control API (auth, renew, disconnect) and WebSocket fallback
  wireguard: ":51820"                   # UDP listener for the userspace WireGuard data plane; default shown
  metrics: "127.0.0.1:9090"              # optional plaintext metrics and token-protected dashboard listener; empty disables it
  name: ""                              # friendly label shown in the client's local status UI and logs, to tell apart several ntwire clients running locally; empty falls back to the host:port the client connected to
tls:
  cert_file: ""                         # PEM certificate; empty generates an in-memory self-signed cert (see SECURITY.md)
  key_file: ""                          # PEM private key; required together with cert_file
  state_dir: ""                         # directory for a generated self-signed certificate and key; empty uses this YAML file's directory
  ephemeral: false                       # generate a new in-memory self-signed certificate on every start instead of persisting it in state_dir
auth:
  authorized_keys_dir: /etc/ntwire/keys  # one public key per file; optional if oidc.issuers is set
  oidc:
    issuers:
      - name: google                    # stable id; shown to clients and selected with --provider
        issuer: https://accounts.google.com  # OIDC issuer URL; its /.well-known/openid-configuration and JWKS are fetched
        client_id: 1234-abc.apps.googleusercontent.com  # public OAuth client id registered at the issuer (PKCE; most IdPs need no client_secret)
        scopes: [openid, email, profile] # requested OAuth scopes; default shown
        groups_claim: ""                 # ID-token claim holding group membership, e.g. "groups"; empty disables group: grants
        require_verified_email: true     # reject tokens without email_verified=true; default true, see SECURITY.md
  session_ttl: 15m                       # bearer-token session lifetime before renewal is required; default: 15m
  max_sessions_per_key: 5                # concurrent-session cap per identity (ssh fingerprint or oidc issuer+subject); 0 = unlimited
admin:
  web_ui_token: ""                       # optional secret, min 32 chars: enables the server dashboard on listen.metrics at http://server:9090/?token=... (exchanged once for a cookie); leave empty to disable it
network:
  tunnel_cidr: 100.64.0.0/16             # private IPv4 range or an IPv6 prefix peer addresses are allocated from (pick one; a deployment is single-family); default shown; host bits are masked; at least four addresses are required
  advertised_endpoint: ""                # host:port returned to clients as udp_endpoint, for when it differs from listen.wireguard (e.g. NAT/port-forward); host may be a hostname, resolved fresh on every client connect/renew
  wireguard_private_key_file: ""         # optional persistent server WireGuard key; needed for stable official-client profiles

  # Userspace WireGuard UDP sockets request 4 MiB read/write buffers. The
  # operating system may cap them; ntwire continues safely and reports the
  # accepted capacities through its transport bind diagnostics.
  dns:
    enabled: true                        # run an in-tunnel DNS server on UDP port 53 for service discovery; default: true
    forwarding:                          # opt-in forwarding for non-ntwire names; disabled by default
      enabled: true
      upstreams:
      - 1.1.1.1                          # literal IPv4/IPv6 address; port defaults to 53
      - 8.8.8.8
    domain: ntwire                       # top-level domain suffix for tunnel resolution and discovery (e.g. <tunnel>.ntwire); default: ntwire
transport:
  # V3 keeps the healthy incumbent and changes carrier only on proven failure.
  multipath: true                        # negotiate WebSocket/UDP scheduling when both legs are available; default: true; set false for legacy single-path behavior
  force: auto                             # optional server-side preference: auto, wss, udp-relay, or direct-udp; falls back automatically if unavailable
  metrics: false                          # opt-in transport switch/path series on the metrics listener; see LOGGING.md
  mtu_aware: false                        # opt-in MTU-aware probing with retries and mtu_state; see PROTOCOL.md
  promotion: false                        # opt-in, experimental: accept client-led promotion from WSS to a proven UDP path (path-promote-v1); see PROTOCOL.md
authorizer:
  webhook_url: ""                        # POST request JSON to this URL for a per-connection allow/deny decision; takes precedence when both hook options are set
  exec: ""                               # path to an executable that reads the same JSON on stdin and returns a decision when webhook_url is empty
  timeout: 5s                            # deadline for the webhook call or executable run; a timeout denies the request; default: 5s
destination_policies:                    # named CIDR/ASN/domain/protocol/port rules a tunnel or native peer can reference; see DESTINATION-POLICIES.md
  mobile:
    filters: ["10.0.0.0/8"]              # destination CIDR allow-list
    domain_filters: []                   # destination hostname-suffix allow-list
    asn_filters: []                      # destination ASN allow-list (IPv4 only)
    only_local: false                    # true restricts to private ranges only and ignores every other filter here
    reverse_filters: false               # invert the above into a deny-list
    allow_all: false                     # required to permit every destination when no filters above are set
    protocols: []                        # e.g. ["tcp"]; empty allows any
    ports: []                            # e.g. [443]; empty allows any
native_wireguard:                        # admits unmodified official WireGuard clients into the same tunnel device; see NATIVE-WIREGUARD.md
  enabled: false
  peers: []
relay:                                   # dial out to an ntwire-relay for a server with no inbound connectivity; see RELAY.md
  enabled: false
  url: ""
  name: ""
  identity_file: ""
  fingerprint: ""
  advertise_direct: false
  direct_clients: false                  # also bind listen.https for direct ntwire clients; default false so relay mode does not expose an inbound listener unexpectedly. The TLS certificate must cover the direct hostname.
masque:                                  # optional HTTP/2 CONNECT gateway for the (currently archived) iOS/iPadOS Network Relay client; see IOS.md and SECURITY.md
  enabled: false
  listen: ""
  http2_url: ""
  client_ca_file: ""
  issuer_cert_file: ""
  issuer_key_file: ""
  certificate_ttl: 0s
  tunnels: {}
tunnels:
  - name: reports                       # unique identifier; shown to clients in grant listings
    target: reports.internal:8080       # host:port the server proxies to over the ordinary network, once a client's WireGuard traffic reaches it
    description: Reporting service      # free-text, shown to clients; optional
    virtual_port: 18080                 # port the server listens on inside the WireGuard tunnel for this target; required, 1-65535
    local_port: 58080                   # loopback port ntwire connect prefers for this tunnel's local listener; optional, falls back to any free port if occupied
    destination_policy: mobile          # optional; names a destination_policies entry above, ANDed with any native-peer policy; see DESTINATION-POLICIES.md
    local_host: ""                      # loopback address ntwire connect prefers for this tunnel's local listener, e.g. "127.70.0.1"; optional, must be 127.0.0.0/8 or ::1, falls back to 127.0.0.1 if it can't be bound -- see "Tunnel local address and port" below

  - name: syslog-udp
    target: "[2001:db8::53]:514"        # IPv4, bracketed IPv6, and DNS hostnames are accepted
    protocol: udp                         # tcp is the default when omitted
    virtual_port: 1514
    local_port: 1514
    udp_idle_timeout: 2m                 # optional; inactive source mappings expire after 2m
    docs_url: https://wiki/reports      # absolute http(s) link offered as "See more" in the client status UI; optional
    instructions: |                     # Markdown setup guidance shown in the client status UI; optional, see "Tunnel instructions" below
      Fetch the latest report:

      ```sh
      curl -sS http://{{.LocalHost}}:{{.LocalPort}}/reports/latest
      ```
    allow:
      - "*"                             # any authenticated identity, either method
      - "SHA256:..."                    # ssh: key fingerprint (preferred; see grant-matching note below)
      - "alice@laptop"                  # ssh: authorized_keys comment (the bundled client never sends one; see note below)
      - "alice@corp.com"                # oidc: exact verified email
      - "@corp.com"                     # oidc: email domain
      - "group:engineering"             # oidc: groups_claim membership
  - name: egress                        # a tunnel can instead be an embedded SOCKS4/5 proxy; see "SOCKS proxy tunnels" below
    target: socks                       # sentinel value that selects the SOCKS target type instead of a fixed host:port
    virtual_port: 11080
    allow: ["group:engineering"]
    socks:
      only_local: false                 # true restricts to private ranges only and ignores every other socks.* filter
      filters: []                       # destination CIDR allow-list, e.g. ["10.0.0.0/8", "fc00::/7"]
      domain_filters: []                # destination hostname-suffix allow-list, e.g. [".svc.cluster.local"]
      asn_filters: []                   # destination ASN allow-list (IPv4 only), e.g. [15169]
      reverse_filters: false            # invert the above from an allow-list into a deny-list
      dns_timeout: 10s                  # timeout for resolving SOCKS5 domain requests

      udp_idle_timeout: 2m              # inactive SOCKS5 UDP ASSOCIATE flows (when enabled)
      allow_destination_binding: false  # authorized exact-address hostname offers on native SOCKS
      upstream: socks5h://proxy.example:1080 # optional TCP CONNECT pass-through via an external SOCKS5 proxy
      allow_all: false                  # required to permit every destination when no filters above are set
      allow_bind: false                 # explicitly allow SOCKS4/5 BIND (opens a temporary inbound server listener)
      allow_local_egress: false         # explicitly allow the server's own loopback/link-local (incl. cloud metadata) as destinations
log:
  format: text                          # text or json (Logstash-format); container images default to json
  level: info                           # debug, info, warn, or error
audit:
  log_file: ""                          # optional path for a dedicated JSON-lines audit log; events also still go to the main log
```

See [LOGGING.md](LOGGING.md) for the full `log:` reference, including the
`-log-format`/`-log-level` flags and env vars, and their precedence.

`audit.log_file`, when set, additionally writes every `audit` event
(`auth_allowed`, `authentication_failed`, `session_renewed`, `session_disconnected`, `session_expired`,
`session_revoked`, `authorization_denied`, `authorization_revoked`,
`tunnel_grant_revoked`, `authorization_hook_denied`, `masque_certificate_issued`,
`masque_connect`)
as a Logstash-format JSON line to that file, regardless of `log.format`. This
is additive: audit events keep appearing in the main log too, so existing
log-based monitoring is unaffected. The file is opened append-only with mode
`0600` and is not rotated by ntwire-server; pair it with `logrotate` or an
equivalent if it needs to be bounded.

Every readable non-directory file in `authorized_keys_dir` is treated as a
public key. Tunnel names must be unique and each tunnel requires `name` and
`target`. ntwire-server never authenticates itself to an IdP. A
`client_secret` is not supported in server configuration and is never exposed
by `/v1/info`; if a provider requires it for a public client, configure it in
that client's `NTWIRE_OIDC_CLIENT_SECRET` environment variable. See the
Google/Entra/Keycloak registration notes in [OIDC-SETUP.md](OIDC-SETUP.md).

## DNS read recovery

The in-tunnel DNS listener retries read errors with exponential backoff from
10 milliseconds to one second. A successful read resets the delay. Closing
the socket or stopping the data plane ends the loop; shutdown interrupts a
pending retry. This recovery does not change upstream DNS forwarding timeouts
or the authorization checks on DNS queries.

## SOCKS proxy tunnels

Setting a tunnel's `target: socks` turns it into an embedded SOCKS4/SOCKS5
CONNECT proxy instead of a fixed-destination forward: once a client's traffic
reaches the tunnel's `virtual_port`, the server speaks the SOCKS protocol on
that connection and dials whatever destination the client's SOCKS request
names, gated by the tunnel's `socks:` block. This re-implements the
filter/feature set of [socksd](https://github.com/nmaguiar/socksd) natively
(socksd is a JVM/OpenAF stack, not a Go library, so nothing is vendored) —
same CIDR/domain/ASN/only-local/reverse filter semantics, but see the default
below, which intentionally differs. Session auth, grant matching (`allow:`),
the `authorizer:` webhook/exec hook, per-source rate limiting, and
`audit.log_file` all still apply exactly as they do to a fixed-target tunnel;
`socks:` only adds a second, per-destination filtering layer inside it.

### HTTP proxy on the client port

The local client listener for a browser-capable `target: socks` tunnel accepts
SOCKS5 and HTTP/1.x proxy connections automatically on the same port. No new
configuration is required. Ordinary HTTP requests use absolute `http://` URLs;
HTTPS uses `CONNECT host:port` and retains end-to-end TLS to the destination.
For example, with local port 1080:

```sh
curl --proxy http://127.0.0.1:1080 http://internal.example/
curl --proxy http://127.0.0.1:1080 https://internal.example/
```

Every HTTP destination is reached through the existing WireGuard SOCKS tunnel,
with hostnames resolved remotely and the same server-side destination policy.
The bind address (loopback by default), browser launch behavior, and server
protocol are unchanged. Fixed-target and transparent upstream tunnels do not
perform HTTP proxy dispatch. The server's virtual port still speaks SOCKS.

Streaming bodies, trailers, keep-alive, and WebSocket upgrades are supported.
Proxy credentials are stripped; no local HTTP authentication is introduced.
Initial input and request headers have a 10-second timeout; upstream setup and
response headers have a 30-second timeout. Idle HTTP connections expire after
90 seconds, and request headers are limited to 64 KiB (plus Go HTTP parser
buffer allowance). Established streams have no whole-request timeout.
Disconnect/reconnect closes existing proxy connections and their upstream pools.

TLS-to-proxy, HTTP/2 proxy requests, and HTTP/3 or UDP over HTTP are unsupported.
Existing SOCKS UDP ASSOCIATE support remains available.

For a client-side proxy over several SOCKS grants, configure [Smart Egress Proxy](SMART-EGRESS-PROXY.md) in the GUI or standalone router configuration.

For automatic enrollment, a governed SOCKS tunnel can declare `egress_class: internet-v1` at the tunnel level. Use the same label only for equivalent destination policies. The client must separately approve the server and class. Transparent tunnels use explicit membership. See [automatic enrollment](SMART-EGRESS-PROXY.md#automatic-enrollment).

### Transparent upstream SOCKS5 tunnels

Use `target: socks` with `socks.transparent: true` when the SOCKS5 server
already exists elsewhere and ntwire should only carry the client's SOCKS
stream. The client or browser performs the SOCKS5 handshake directly with
that endpoint:

```yaml
- name: corporate-egress
  target: socks
  virtual_port: 11080
  socks:
    transparent: true
    upstream: socks5h://proxy.example:1080
```

`socks.upstream` accepts `socks5://` and `socks5h://` URLs. Transparent mode
is TCP-only and cannot be combined with ntwire SOCKS filters, DNS, BIND, or
UDP ASSOCIATE options. ntwire applies tunnel grants and destination policy
when it connects to the configured upstream endpoint, but it cannot inspect
or filter destinations in the transparent SOCKS stream. The upstream is
therefore responsible for destination and authentication policy. `socks5h://`
is supported so clients can ask that upstream to resolve destination names.

A SOCKS tunnel is a general-purpose egress proxy: whatever it's allowed to
reach, every session holding its grant can reach. **Unlike socksd, which
defaults to allowing every destination when no filters are configured, an
ntwire SOCKS tunnel with no `socks.filters`/`domain_filters`/`asn_filters`/
`only_local`/`reverse_filters` denies every destination** — set
`allow_all: true` to opt into socksd's original behavior. A tunnel that would
otherwise silently deny everything logs a warning at startup.

`socks.filters` (CIDR) and `socks.asn_filters` gate the *resolved* destination
IP. `socks.domain_filters` gates the hostname the client asked to connect to.
Binary IP literals have no hostname to match. For CONNECT and UDP datagrams,
an IP literal sent in the SOCKS5 domain field must pass both the numeric
policy and the legacy suffix check against its original text. This also
applies to inverted filters and named destination policies. CIDR and ASN
entries form a network gate that either kind of entry can satisfy. When a
network gate and domain filter are both configured, both must match before
any inversion is applied. `socks.only_local` (a
hardcoded private-range allow-list: `10.0.0.0/8`, `172.16.0.0/12`,
`192.168.0.0/16`, `fc00::/7`) overrides every other `socks.*` filter when
set. `socks.reverse_filters` inverts the whole result, turning the configured
filters from an allow-list into a deny-list.

Governed SOCKS tunnels without an upstream advertise numeric-domain support
automatically. No configuration setting is required. Keep HTTP enabled in a
Smart Proxy group that includes older servers or proxy chains if Chromium
needs numeric URLs. Existing routing rules apply their CIDRs to canonical IPs.

`socks.asn_filters` and periodic ASN index refresh require the server itself
to reach the internet (default index: `https://openaf.io/asnidx.json.gz`,
overridable with `socks.asn_url`); the index is IPv4-only, so ASN filters
never match an IPv6 destination. Both the CONNECT and BIND commands are
proxied (SOCKS4 and SOCKS5), with the same destination filtering applied to
a BIND request's target address as to a CONNECT one. BIND opens a real,
unfiltered-by-NAT listener on the server host and is a best-effort
implementation with no NAT traversal, matching upstream: it exists for
legacy protocols like active-mode FTP and is rarely needed otherwise. UDP
ASSOCIATE is supported for SOCKS5 tunnels. ntwire creates a private virtual
UDP relay for the control connection and the client exposes it on loopback to
the application. Inactive mappings expire after `socks.udp_idle_timeout`.

For governed SOCKS TCP upstreams, `socks5://` sends the locally resolved
destination IP to the upstream proxy. `socks5h://` still resolves locally for
ntwire's filters and destination policy, but sends the original hostname to
the trusted upstream proxy for its final DNS resolution. In transparent mode,
the client and upstream negotiate destination resolution directly.

SOCKS BIND is separately disabled by default even when CONNECT and
`allow_all` are enabled. Set `socks.allow_bind: true` only for a tunnel that
needs legacy active-mode behavior: BIND opens a temporary host-network
listener, so the peer is not limited to the WireGuard tunnel.

### Proxy Auto-Configuration (PAC)

When one or more `target: socks` tunnels are configured, `ntwire-server` and
`ntwire-relay` serve unauthenticated Proxy Auto-Configuration (.pac) files:

- **Desktop (Localhost):**
  - `/proxy.pac` — default PAC script targeting `127.0.0.1:<local_port>` for the primary SOCKS tunnel.
  - `/proxy-<target>.pac` — PAC script targeting `127.0.0.1:<local_port>` for a specific named SOCKS tunnel (e.g. `/proxy-egress.pac`).
- **iOS & Mobile (WireGuard Netstack):**
  - `/proxy-ios.pac` (or `/proxy.ios.pac`, or `/proxy.pac?ios`) — default PAC script targeting the server's WireGuard netstack IP (e.g. `100.64.0.1:<virtual_port>`).
  - `/proxy-ios-<target>.pac` (or `/proxy-<target>.pac?ios`) — PAC script for a specific named SOCKS tunnel on iOS.

These endpoints require no authentication so that OS proxy auto-config settings
(iOS, macOS, Windows, Linux, Android) and browsers can fetch them directly.
On iOS, because the official WireGuard app routes network traffic through the WireGuard
VPN tunnel interface rather than binding local listeners on `127.0.0.1`, the iOS PAC
variant routes proxied traffic directly to the server's WireGuard netstack IP (`network.tunnel_cidr`,
default `100.64.0.1`) on the tunnel's virtual port.

**These endpoints need a trusted `tls.cert_file`/`tls.key_file`, not the default
self-signed certificate.** Unlike the `ntwire` client, which pins a self-signed
certificate by fingerprint on first connect (see
[SECURITY.md](SECURITY.md#tls-trust-model-and-avoiding-repeated-re-trust-prompts)),
an OS proxy-auto-config fetcher or a browser does ordinary system certificate
validation with no trust-on-first-use step — it fails the handshake silently
(no prompt) against a self-signed certificate. Configure a CA-issued
certificate for the exact hostname the device connects to before relying on
`/proxy.pac`/`/proxy-ios.pac`; see [LETSENCRYPT.md](LETSENCRYPT.md). Behind
`ntwire-relay`, this certificate belongs on the origin `ntwire-server`, not
the relay — see
[RELAY.md](RELAY.md#tls-certificates-for-the-public-listener-pac-and-browser-clients).

The generated PAC files include pattern matching for Kubernetes internal services
(`*.svc`, `*.svc.cluster.local`, `*.cluster.local`), local domain extensions
(`*.local`, `*.internal`, `*.lan`, `*.home`, `*.corp`), plain hostnames, and RFC 1918 /
CGNAT private address ranges, routing matched destinations through SOCKS and sending
other traffic `DIRECT`.

PAC URLs can be viewed via `ntwire-server list`, `ntwire list`, and the server
web dashboard. The client status UI no longer displays them automatically;
a tunnel's `instructions` can surface them with the `{{.PACURL}}` /
`{{.PACURLiOS}}` template fields (see "Tunnel instructions" below). Instead,
for `target: socks` tunnels, the client status UI offers **Open in browser**
(launches an isolated Chromium-family browser profile pre-configured to use
the tunnel's local SOCKS proxy) and **Reset browser profile** (clears that
isolated profile) buttons.

## Tunnel local address and port

`local_port` and `local_host` are preferences for the loopback listener
`ntwire connect` opens for a tunnel, not guarantees: ntwire is entirely
user-space, so it can only ask the OS for an address, never reserve one in
advance. Both fall back independently when the preferred value can't be
used:

- `local_port` (optional, `0`-`65535`, default any free port): if occupied,
  the client falls back to an ephemeral port on the same host.
- `local_host` (optional, must be `127.0.0.0/8` or `::1`, default
  `127.0.0.1`): if it can't be bound, the client falls back to `127.0.0.1`.
  A value outside `127.0.0.0/8`/`::1` fails config validation at the server
  and is additionally ignored by the client if it somehow arrives anyway —
  a server operator cannot use `local_host` to move a client's listener
  onto a LAN-reachable interface; only the client's own `--bind` can do
  that (see [SECURITY.md](SECURITY.md)).

`local_host` exists so distinct tunnels can share a memorable port instead
of colliding on `127.0.0.1`, e.g.:

```yaml
tunnels:
  - name: primary-db
    local_port: 5432
    local_host: 127.70.0.1
  - name: replica-db
    local_port: 5432
    local_host: 127.71.0.1
```

**Linux** binds every address in `127.0.0.0/8` by default, so this works with
no extra setup. **macOS** assigns only `127.0.0.1` to the loopback interface
(`lo0`); any other address in `127.0.0.0/8` needs an alias added first, or
the client silently falls back to `127.0.0.1` (logging a warning that names
the requested and actual address):

```sh
sudo ifconfig lo0 alias 127.70.0.1 up
sudo ifconfig lo0 alias 127.71.0.1 up
```

The alias does not survive a reboot; add it to a login script or
`launchd` job if it needs to persist.

A user can always override either value from the client side: `--port
name=local-port` or `--port name=host:local-port` (repeatable; IPv6 as
`name=[::1]:local-port`) on `ntwire connect`, a same-shaped `hosts:`/`ports:`
pair in `~/.ntwire/config.yaml`, or `ntwire port name=host:local-port`
against a running connection. An explicit client override is itself a soft
preference for the host (it still falls back to `127.0.0.1` if unbindable)
but a strict requirement for the port (an occupied explicit port fails the
command rather than silently moving to another one) — `--bind` remains the
one setting that is strict for the host too, since choosing it is a
deliberate decision to expose tunnels beyond loopback.

## Tunnel instructions

`instructions` is optional Markdown that `ntwire connect` shows under each
tunnel in its local status UI, so users are told how to point their tools at a
tunnel instead of having to work it out from a port number. `docs_url` adds a
"See more" link beside it, and must be an absolute `http(s)` URL — the server
refuses to start otherwise.

The text is expanded as a [Go template](https://pkg.go.dev/text/template) **on
the client**, because only the client knows which loopback address it
actually bound: the server's `local_port`/`local_host` are preferences (see
"Tunnel local address and port" above), an unusable one falls back to
another, and the user can change either at runtime from the status UI. These
fields are available:

| Field | Value |
| --- | --- |
| `{{.Name}}` | tunnel name |
| `{{.Description}}` | the `description` above |
| `{{.LocalAddress}}` | bound loopback address, e.g. `127.0.0.1:58080` |
| `{{.LocalHost}}` | host part of `LocalAddress` |
| `{{.LocalPort}}` | bound loopback port |
| `{{.VirtualPort}}` | the `virtual_port` above |
| `{{.TargetHint}}` | the `target` above |
| `{{.TunnelIP}}` | the client's address inside the tunnel |
| `{{.ServerTunnelIP}}` | the server's address inside the tunnel |
| `{{.Server}}` | control-plane URL the client is connected to |
| `{{.PACURL}}` | Desktop Proxy Auto-Configuration URL (`target: socks` tunnels only; empty otherwise) |
| `{{.PACURLiOS}}` | iOS/mobile Proxy Auto-Configuration URL (`target: socks` tunnels only; empty otherwise) |

Supported Markdown is headings, paragraphs, bullet and numbered lists, fenced
code blocks, inline code, emphasis, and `http(s)` links. Fenced code blocks get
a copy-to-clipboard button, which is the point of templating the port into
them. Anything outside that subset is shown verbatim rather than interpreted,
as is the raw text of a template that fails to parse or execute — a typo in
`instructions` degrades to unrendered text rather than an empty card.

Instructions never become markup: the client parses them into a block tree and
the status UI builds DOM nodes from it, and links whose target is not an
absolute `http(s)` URL stay literal text.

### Loading instructions from a file

A single-line `instructions` value (no `\n`) that names an existing, readable
file is read at config-load time and its content used in place of the
literal string, resolved the same way as `auth.authorized_keys_dir` (relative
to the current working directory `ntwire-server` was started from, or
absolute). This is a convenience for longer instructions, so they can live in
their own Markdown file instead of an inline YAML block scalar:

```yaml
tunnels:
  - name: reports
    target: reports.internal:8080
    virtual_port: 18080
    instructions: examples/instructions/socks-client.md
```

A multi-line value is always used as literal Markdown, since a real file path
cannot contain a newline — the short inline form keeps working unchanged. A
single-line value that does not name a real file (the common case: a short
sentence like `See the team wiki.`) is likewise kept as literal text, and a
file larger than 64KiB is skipped the same way, as a guard against
accidentally naming the wrong file. Editing the instructions file takes
effect on the next config reload, which requires touching the YAML file
itself — [hot reload](#hot-reload) only watches the config file (and
`authorized_keys_dir`), not files named by `instructions`.

[`examples/instructions/`](../examples/instructions/) has ready-to-adapt
files, all using the template fields above:

| File | For a tunnel that... |
| --- | --- |
| [`ssh.md`](../examples/instructions/ssh.md) | forwards to an SSH server |
| [`kubectl.md`](../examples/instructions/kubectl.md) | forwards directly to a Kubernetes API server |
| [`socks-client.md`](../examples/instructions/socks-client.md) | is a `target: socks` proxy (curl, browsers, database clients incl. Oracle, and `kubectl`/other tools via `HTTPS_PROXY`) |

## Grant matching

Grant matching stays scoped to how the caller authenticated: an SSH request is
only ever matched against `allow` entries by fingerprint or `authorized_keys`
comment, and an OIDC request only by email, `@domain`, or `group:`. `alice@laptop`
and `alice@corp.com` can therefore share one `allow` list without one method
ever being able to satisfy the other's grant — an SSH key commented
`alice@corp.com` cannot pass as the OIDC identity `alice@corp.com`, and vice
versa. In practice the bundled `ntwire` client never sends a key comment (a
private key file has none), so comment-based SSH `allow` entries only match
requests built to include one; prefer fingerprints for SSH grants.

## Hot reload

Linux backend settings are applied at startup. `acceleration.mode: required` selects kernel WireGuard for the legacy device or fails startup. On Linux, `auto` with `acceleration.allow_auto: true` tries kernel setup and allows userspace fallback after clean teardown. `--acceleration=off` overrides YAML mode and selects the portable backend. [Linux acceleration](LINUX-ACCELERATION.md)

The server watches the configuration file's directory (and, when set, the
authorized-keys directory). Writing, replacing, or renaming the file reloads
runtime configuration; sending `SIGHUP` does the same. Atomic projected-volume
symlink swaps are detected even on watcher backends that omit those events.
Reload bursts are debounced, invalid configurations leave the last valid one
active, and changing `auth.authorized_keys_dir` moves the key watch to the new
directory. The listener address
and tunnel CIDR stay unchanged until restart. Existing sessions are
re-evaluated against their authentication method — SSH sessions against
authorized keys, OIDC sessions against the configured issuers — and current
YAML grants; sessions that lose access are terminated. Changing
`auth.oidc.issuers` rebuilds OIDC verification in the background without
dropping unrelated sessions.

Adding, removing, or changing a tunnel's `target` takes effect immediately on
the server, on the same virtual port, so an already-connected client picks it
up transparently: the affected data-plane listener is recycled without a
restart, and a session keeps its existing grant across the change. A
connection already in flight keeps proxying to its original target until it
closes; only new connections observe the new one. Changing a tunnel's
`virtual_port` also recycles the server-side listener immediately, but an
already-connected client resolved that port once at connect time and will not
pick up the new one until it reauthenticates or is restarted. Automatic
reauthentication reconciles tunnel targets and grants while preserving local
listener addresses for retained tunnels. New client connections after the
reload use the new port right away. When
`tls.cert_file`/`tls.key_file` are set, the files are re-read from disk on
every reload, so a renewed certificate is served without a restart — an
in-memory self-signed certificate is never regenerated this way, since that
would invalidate every client's TOFU pin.

### Loopback and link-local destinations

Regardless of `socks.filters`, `allow_all`, or `reverse_filters`, a SOCKS
tunnel may not reach the server's own `127.0.0.0/8`/`::1`, the link-local
range that carries cloud instance metadata (`169.254.169.254`, `fe80::/10`),
or the unspecified address. Those destinations trust the server's network
position rather than the requester's, so reaching them through a tunnel is
request forgery, and the check runs before every filter so no configuration
can invert its way past it.

Set `socks.allow_local_egress: true` for the legitimate case — proxying to a
service that runs on the server host. It is independent of `allow_all`, and
enabling it adds `socks_local_egress` to the `security_capabilities` array so
an operator can see it from the dashboard. Fixed `target:` tunnels are
unaffected: their destination comes from configuration, not from the
requester.

## Server dashboard

Run `ntwire-server clients -config ntwire.yaml` on the server host or in the
server container or pod to list unexpired sessions and native WireGuard
peers. The command uses the configured metrics port over loopback and sends
the configured token as a bearer header to `GET /v1/admin/clients`. See
[deployment examples](DEPLOYMENT.md#3-viewing-server-status-metrics-and-logs-status).

Set a long random `admin.web_ui_token` (at least 32 characters; the server
refuses to start with a shorter one) to enable the operator dashboard on the
metrics listener. Open `http://server:9090/?token=TOKEN` (using the address in
`listen.metrics`) to see every
currently granted tunnel, its authenticated identity, tunnel address, expiry,
target, live connection/traffic counters, client-observed control-plane
latency, and reconnect counts.

`?token=` works **only** on that root URL, which exchanges it for an
`HttpOnly; SameSite=Lax` cookie and redirects, so the token leaves the
address bar before the page loads and the dashboard's own polling never
carries it in a URL. Every other route takes the token as a header:

```sh
curl -H "Authorization: Bearer $TOKEN" http://server:9090/v1/dashboard
curl -X POST -H "Authorization: Bearer $TOKEN" \
  http://server:9090/v1/admin/sessions/$SESSION_ID/revoke
```

Revoking immediately ends that session — the one way to revoke a live session
without waiting for its `session_ttl` or a config reload; see
[SECURITY.md](SECURITY.md#oidc-threat-model) for why that matters for OIDC
deprovisioning specifically. Revoke accepts the header only, never the cookie,
so a page an operator visits cannot forge it. The dashboard and revoke
endpoint are disabled by default and return 404 without the exact token
because they expose operational and identity data (and, for revoke, session
control); the whole listener is rate-limited per source address, but still
bind it to loopback or place it behind a trusted TLS reverse proxy.

The JSON form at `GET /v1/dashboard` also includes a `security_capabilities`
array, listing enabled high-risk configuration classes without exposing tunnel
names or credentials. See
[SECURITY.md](SECURITY.md#operator-visible-risk-capabilities) for the stable
values and their meaning.

## Portal

Configure the optional internal services portal with the top-level `portal:` block and per-tunnel `portal:` metadata:

```yaml
portal:
  enabled: true
  title: "Internal Services Portal"
  template: "portal.md"             # Candidate file path or inline markdown template
  variables:
    environment: "Production"
  web:
    enabled: true
    listen: "100.64.0.1:8080"        # In-tunnel WireGuard web portal listener

tunnels:
  - name: grafana
    target: grafana.internal:3000
    virtual_port: 3000
    local_port: 3000
    portal:
      name: "Grafana Dashboards"
      description: "Metrics and observability dashboards"
      category: "Observability"
      icon: "chart"
      url: "http://grafana.internal:3000"
      applications:
        - "grafana"
```

See [PORTAL.md](PORTAL.md) for full details on template syntax, variables, capabilities, and the `ntwire-server portal` CLI tools.

Portal templates can also use the normalized `.Client` presentation context
(detected OS/browser, native ntwire versus generic WireGuard, and conservative
capabilities). This metadata is documentation-only; it cannot grant access or
alter any tunnel, policy, hook, or SOCKS restriction. See the Client-aware
templates section in [PORTAL.md](PORTAL.md) for the complete template API.

## See also

- [../README.md](../README.md) — quick start and everyday client/server usage
- [PORTAL.md](PORTAL.md) — the `portal:` block, template syntax, and WireGuard web portal
- [SECURITY.md](SECURITY.md) — TLS trust model and OIDC threat model
- [OIDC-SETUP.md](OIDC-SETUP.md) — per-IdP registration steps
- [RELAY.md](RELAY.md) — the `relay:` block for servers behind NAT
- [AUTHORIZATION.md](AUTHORIZATION.md) — the `authorizer:` block
- [NATIVE-WIREGUARD.md](NATIVE-WIREGUARD.md) — the `native_wireguard:` block
- [DESTINATION-POLICIES.md](DESTINATION-POLICIES.md) — the `destination_policies:` block and per-tunnel `destination_policy`
- [IOS.md](IOS.md) — the `masque:` block and the archived iOS client it serves

## Reconnection and tunnel addresses

After session expiry or a server restart, the client reauthenticates with the
same WireGuard identity. If its assigned address, server key, advertised
endpoints, or transport capabilities change, it replaces the data plane and
registers fresh transport candidates. Compatible local listeners retain their
addresses; applications can open new connections without restarting ntwire.
Streams using the replaced data plane are closed and must reconnect. UDP flows
are recreated for the new address and target. An unchanged network keeps its
existing data plane across reauthentication.

Tunnel prefixes are normalized to their network address. Dynamic allocation
reserves the network address, the server address (network plus one), native-peer
addresses, active-session addresses, and the IPv4 broadcast address. Allocation
wraps within the configured IPv4 or IPv6 prefix; exhausted pools reject new
sessions rather than issuing a reserved or duplicate address.

## Extra browser arguments

SOCKS browser launches accept locally configured Chromium switches. In the GUI,
open **Browser settings (advanced)** for global arguments, or a saved profile's
advanced Connection fields for its arguments and effective preview. Add one
literal `--flag` or `--flag=value` per row. Empty rows are ignored. Profile mode
**inherit** (the default) uses global arguments, **append** adds profile arguments
after globals, and **replace** uses only profile arguments. An empty replacement
clears global extras for that profile. Settings apply to tunnel buttons, tray
launches and SOCKS portal actions, including changes saved while connected.

The CLI uses its separate `~/.ntwire/config.yaml` store:

```yaml
browser_args:
  - --lang=en-GB
  - --window-size=1200,800
```

```sh
ntwire connect --browser-arg=--lang=pt-PT https://server.example
ntwire browser --browser-arg='--custom=value with spaces' reports
ntwire browser --no-browser-args reports
```

Repeat `--browser-arg` to supply multiple arguments. Explicit arguments replace
the configured list; `--no-browser-args` clears it. These flags cannot be combined.
The CLI settings page also provides an argument row editor. GUI profile YAML uses
`browser_args` and `browser_args_mode: inherit|append|replace`; GUI globals live
under `settings.browser_args` in `gui.yaml`.

Values are literal process arguments: spaces are preserved, with no shell
execution, quoting interpretation, variable expansion or tilde expansion. Order
and duplicates are preserved. Arguments follow ntwire defaults and precede the
URL separator and validated URLs. Close the existing isolated browser profile
before relaunching for new arguments to reliably take effect; ntwire does not
terminate it. SSO and dashboard browser launches are unaffected.

Positional URLs, bare `--`, malformed switch names, NUL/newline characters and
ntwire-managed proxy/profile switches are rejected at save and launch. Managed
names are `proxy-server`, `proxy-pac-url`, `proxy-auto-detect`, `no-proxy-server`,
`proxy-bypass-list`, `user-data-dir` and `profile-directory`. Unknown switches
are allowed; support and duplicate interpretation depend on the browser. No
extra switches are enabled by default.

## SOCKS browser profiles

Both clients use separate Chromium-family browser data for SOCKS tunnels. In
`ntwire-gui`, set the optional **Browser profiles folder** in the app's browser
settings. On a connected SOCKS tunnel, open **Browser profile settings** to set a
friendly name or a folder override and copy the resulting path. In `ntwire`, use
the dashboard's **Settings** tab and add a row under **SOCKS tunnel profiles**
using the tunnel name shown on the dashboard. Reconnect to apply saved CLI
settings.

The tunnel's folder override takes precedence over the client-wide folder. Leave
both blank to use the built-in location under `~/.ntwire/browser-profiles`.
Folder values must be absolute paths. ntwire creates a dedicated child directory
for each tunnel in the selected folder. A profile's name is a label. Renaming it
keeps its data in place. Changing the storage folder leaves the previous profile
where it was. Review existing and previous locations in **Browser profile
cleanup** or with `ntwire browser --list`.

For the CLI, the equivalent settings in `~/.ntwire/config.yaml` are:

```yaml
browser_profiles_dir: /Users/alex/Browser Profiles
browser_profiles:
  reports:
    name: Work reports
    folder: /Users/alex/Private Browser Profiles
```

Use `--browser-profiles-dir PATH` to set the default for a command.
`--browser-profile-dir TUNNEL=PATH` and `--browser-profile-name TUNNEL=NAME` are
repeatable on `connect` and `browser`. Quote values that contain spaces.

```sh
ntwire connect --browser-profile-name 'reports=Work reports' \
  --browser-profile-dir 'reports=/Users/alex/Private Browser Profiles' server.example
ntwire browser reports
ntwire browser --list
```

When no browser profile settings are supplied, standalone `ntwire browser`
retains its historical `cli-<tunnel>` directory. Opting into a named or custom
profile makes the command use the same profile as the dashboard.

### Copy an existing browser profile once

Use the same browser product and release channel, on the same machine and OS
account. The browser may require you to sign in again. Extensions and
browser-protected data can depend on the installation and OS account.

1. Open the everyday profile and visit `chrome://version` in Chrome, Chromium,
   or Brave. Use `edge://version` in Edge. Record **Profile Path**. The last
   component is the individual profile (often `Default`). Its parent is the
   browser's user-data directory. For another Chromium-compatible executable,
   use its version page to identify the same field.
2. Launch a fresh SOCKS profile once with the same browser. Visit its version
   page to confirm its **Profile Path** is beneath the ntwire path shown in
   settings or by `ntwire browser --list`. Quit both browser instances
   completely, including background processes.
3. Move the fresh tunnel's individual profile folder out of its user-data
   directory and keep it as a backup. Copy the source profile to the exact individual
   profile path you recorded for the tunnel, using the destination's original
   folder name. Keep the tunnel's outer directory, its ntwire marker if present,
   and its root browser state. Copy only into a fresh tunnel profile and keep
   the source intact.
4. Reopen the tunnel browser and verify that your bookmarks appear. If the
   browser cannot use the copied data, close it and restore the backup.

For bookmarks or favorites alone, use the browser's HTML export and import
features. ntwire launches SOCKS browsers with account sync disabled. To
refresh bookmarks later, sync your everyday browser using its account settings
where available, then repeat the HTML export and import. Keep each live
browser instance in its own local user-data directory.

[Chromium user-data directory documentation](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/user_data_dir.md) · [Edge sync and privacy](https://learn.microsoft.com/en-us/legal/microsoft-edge/privacy)

### Smart Proxy direct and ASN settings

- `smart_proxy.egress.selection: adaptive` opts a group into performance-aware routing. `smart_proxy.failover.warm_service` defaults to false and requires Adaptive. Other strategies and their saved options continue to work. Use `sticky-fastest` with `routing.affinity_scope: group`.
- Under `smart_proxy.routing`, `rules[].action` accepts `proxy`, `direct`, and `deny`. A rule can contain `asns` with positive 32-bit ASN numbers. Only proxy rules can name `members`. Existing member rules and `deny: true` remain valid.
- `unmatched` can be `allow` (or `proxy`), `direct`, or `deny`. Omitting it preserves automatic behavior. A direct route to private space requires an explicit private CIDR in the matching rule.
- `routing.asn.enabled` defaults to inferring use from ASN rules. Setting it to `false` with ASN rules is invalid. `routing.asn.on_unknown` accepts `deny`. `hostname_resolution` defaults to `disabled`. The `local` and `remote` modes require a `hosts` or `suffixes` scope. Remote mode also requires `resolver_member` referencing an explicitly approved member.
- `smart_proxy.asn_database` is shared across all named groups. `source` defaults to `https://openaf.io/asnidx.json.gz` and must use HTTPS. `refresh_interval` defaults to `72m`, and `max_age` defaults to `24h` since the last successful validation. Optional `cache_dir` must be an absolute path to a private directory. Downloads start only when an enabled group uses ASN rules. A failed refresh retains the last valid index until its advertised local age limit.
- Server tunnel `socks.allow_destination_binding` defaults to `false`. It enables authorized hostname offers for native SOCKS tunnels. Chained and transparent SOCKS configurations cannot enable it.

See [Smart Egress Proxy](SMART-EGRESS-PROXY.md) for examples and precedence.

The server accepts `security.post_quantum.mode` and the client accepts `post_quantum_mode`. [Policy, identity enrollment and examples](POST-QUANTUM-SECURITY.md)
