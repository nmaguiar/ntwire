---
title: Relay Mode (NAT Traversal)
description: Guide to configuring ntwire-relay for servers behind NAT
type: guide
---

# Relay mode (NAT traversal)

## Quick setup

1. On each server run `ntwire-server -generate-relay-key relay_id_ed25519`.
   Keep the private file on that server. Copy only the matching `.pub`
   to the relay, using distinct filenames for different servers.
2. Point the relay domain and its wildcard subdomain at the relay. Allow
   TCP 443 for clients and TCP 8444 for servers. Run `ntwire-relay init`,
   enter the domain, then give each tenant a unique lowercase DNS label
   and its public key file. The first registration automatically uses a valid
   `relay_id_ed25519.pub` beside the output YAML and displays its fingerprint.
   Use `-registration home=other.pub` to select a different key. Additional
   tenants each prompt for a key file. Leave native UDP off unless needed.
3. Start `ntwire-relay -config ntwire-relay.yaml`. Send its startup
   `tls_fingerprint` to each server operator through a trusted channel.
4. On the server run the printed `ntwire-server init` command, enter the
   relay fingerprint and configure client authentication and targets.
   Start the server and verify the **server** fingerprint on the client.

If `ntwire-relay.yaml` already exists, a plain `ntwire-relay init` checks
it and prints the startup commands without repeating enrollment. See
[reusing an existing setup](CONFIGURATION.md#reusing-an-existing-setup)
for server-side registration matching.

For automation the following example registers two servers. The second
also requires UDP 51822 on the relay for native WireGuard.

```sh
ntwire-relay init -non-interactive -domain relay.example.com \
  -registration home=home.pub -registration lab:51822=lab.pub
ntwire-relay -check-config -config ntwire-relay.yaml
ntwire-relay -config ntwire-relay.yaml
```

On the home server set `RELAY_PIN` to the verified SHA256 fingerprint.
The SSH client's public key is independent of the relay identity.

```sh
ntwire-server init -non-interactive -mode relay -domain relay.example.com \
  -tenant home -identity relay_id_ed25519 -fingerprint "$RELAY_PIN" \
  -ssh-key id_ed25519.pub -target 127.0.0.1:8080
ntwire-server -config ntwire.yaml
```

On the client run `ntwire connect -i id_ed25519 https://home.relay.example.com`.
For simultaneous direct access, use `-mode both -endpoint vpn.example.com:8443`
in place of `-mode relay`. For a relay with a CA-trusted agent certificate,
`-fingerprint pki` selects normal certificate verification. Omitting
`-identity` in batch mode generates a new pair. Register its public key
on the relay before starting that server.

Both commands support `-config` for a new path and `-h` for all setup flags.
They retain the default TLS, post-quantum, transport and limit settings.
See [server setup](CONFIGURATION.md#quick-configuration) for grants and profiles.

## Kubernetes Service discovery

`ntwire-relay` can optionally discover tenant origins from Kubernetes
Services. It is disabled unless `kubernetes.enabled: true`; existing relay
registrations and outbound NAT traversal require no changes.

```
Internet ── ALB (HTTPS/WSS) ─┐
Internet ── NLB (UDP) ───────┼── ntwire-relay ── Kubernetes registry
                             │        ├─ customer-a/ntwire-server
                             │        └─ customer-b/ntwire-server
```

The relay watches Services (and Namespaces when a namespace selector is
configured) through Kubernetes shared informers. It does not poll. A selected
Service must match `kubernetes.service.selector`, carry
`ntwire.io/relay-enabled: "true"`, have the hostname annotation, and expose
the configured named port. It is reached through Service DNS, never a cached
Pod IP. The public listener still only reads ClientHello SNI and splices raw
TLS bytes; it does not terminate client TLS.

```yaml
kubernetes:
  enabled: true
  namespaces: {mode: selected, names: [customer-a, customer-b]}
  # Or: {mode: all, selector: "ntwire.io/enabled=true"}
  service: {selector: "app.kubernetes.io/name=ntwire-server", port_name: ntwire-relay}
  registration: {hostname_annotation: ntwire.io/hostname, tenant_annotation: ntwire.io/tenant}
```

Registration precedence is: live authenticated outbound registration, then
an unambiguous Kubernetes Service, then the legacy static registration state.
If two Services claim the same hostname, that hostname fails closed until the
conflict is removed; the relay logs conflict events and never picks one. An
API/watch interruption retains already accepted Service entries and the
informer reconnects with Kubernetes resource versions. Explicit deletion
removes the route promptly. A Service with no ready Pods remains registered
but connection attempts fail normally until its endpoints return.

Kubernetes discovery provides TCP TLS-passthrough routing. It does not turn a
Service into an authenticated outbound relay agent, so native WireGuard UDP
and UDP-relay allocation continue to require the existing live outbound
server registration and capability negotiation. No WireGuard protocol changes.

See `deploy/k8s/relay-discovery-rbac.yaml` and
`deploy/k8s/relay-discovery-example.yaml` for minimal RBAC and a generic
Kubernetes/EKS-shaped deployment.

Today's default topology is strictly one-directional: only `ntwire-server`
listens on a public network, and clients always dial in. A server behind NAT
or on a home/lab network with no inbound connectivity cannot be reached at
all — unless it dials out to an `ntwire-relay`:

```
ntwire-server (behind NAT, no inbound) --outbound--> ntwire-relay (public) <--inbound-- ntwire client
```

The relay never terminates the client's TLS session: it reads only the TLS
ClientHello's SNI to route the connection, then splices raw bytes to the
origin server over an authenticated, outbound-initiated connection. This is
safe because the client already pins the origin server's certificate by
SHA256 fingerprint with no hostname check (see
[SECURITY.md](SECURITY.md#the-relays-trust-model)) — the relay
cannot MITM the session even if compromised. It is trusted only for
availability, and for the client address it reports for rate limiting and
audit logging.

By default WireGuard rides the WebSocket fallback (`/v1/wg`) in relay mode,
since there is no inbound UDP path to the server's real address. `ntwire
connect` detects this automatically — a server that advertises no UDP
endpoint but does advertise a WebSocket one is used over WebSocket with no
extra flag needed. If the relay offers it, the client tries an opportunistic
upgrade to native UDP that stays relayed — see
[below](#relay-mediated-udp-forwarding) — before ever attempting the further
opportunistic upgrade to a fully direct UDP path that bypasses the relay's
data plane entirely — see
[below](#opportunistic-direct-udp-upgrade).

## Multipath relay transport

Relay-mode servers that support it advertise the `multipath` capability. When
both peers support it, WSS stays live for the session while UDP-relay and
direct UDP become candidates for one stable logical WireGuard endpoint. This
prevents native endpoint roaming from selecting whichever duplicate packet
arrived most recently. Handshake and control packets use the selected primary.
Only during the first two consecutive missed probes may encrypted WireGuard
transport packets also go to one healthy alternate, under a byte-rate cap.

`multipath-v3` is negotiated in the authenticated client/server response. The
server also sends its version and supported transport capabilities when it
registers with the relay; the relay returns its own version/capabilities. An
older peer omits the capability and stays on the legacy transport rather than
being placed on a stable endpoint it cannot route.
The server likewise omits v3 when the relay currently offers only WSS and no
UDP-relay or reflected-direct candidate. A one-carrier session has nothing to
fail over to and remains on the simpler WSS data plane.

UDP candidates are probed roughly once a second, over the candidate's own
transport (a tiny fixed-size `FramePathProbe`/`FramePathAck` exchange,
answered immediately by the peer). A UDP candidate starts unhealthy the
moment it's registered and only becomes eligible for selection once its first
probe is acknowledged -- bounding a freshly registered candidate's unusable
window to roughly one round trip, since registration itself fires an
immediate, out-of-band probe rather than waiting for the next tick. WSS is not
actively probed on its ordered payload stream: native connect,
disconnect/read failure, bounded write failure, and redial provide its health
signals without control-message head-of-line interference. The connected WSS
carrier is explicitly committed as the initial primary on both peers;
later UDP probe timing cannot choose a different startup direction. That
primary remains sticky while it is usable; better probe RTT does not move or
duplicate a live flow. One or two consecutive missed probes enable bounded
reactive duplication to a healthy standby; the third UDP miss, a carrier
error, or a bounded WebSocket write timeout changes the primary. Failed UDP
paths remain registered and are re-probed. WSS recovery follows its automatic
redial and connection callback, so neither recovery path requires a new
control-plane session.
Receivers suppress repeated type-4 WireGuard transport packets by receiver
index and counter in a short bounded cache; handshake packets are never
suppressed.

The server schedules its return traffic through the same candidate set and
uses the same sticky failure-only policy, including through an `ntwire-relay`.
Operators can set `transport.force: wss`, `udp-relay`, or `direct-udp` in
`ntwire-server` configuration to prefer one path for every multipath peer;
if that candidate is unhealthy or unavailable, the scheduler safely falls
back to the best healthy path. `transport.force: auto` is the default.

Probe/ack controls have fixed-size payloads, are written asynchronously with a
bounded single-flight worker, and invalid or oversized frames are ignored. A
server without v3 uses the original WSS → UDP-relay → direct-UDP endpoint
upgrade ladder.

### Allocation and replacement lifecycle

Concurrent `/v1/udp-relay` requests for the same WireGuard peer share one
allocation attempt. Different peers can allocate independently. Allocation
has a five-second deadline; canceling a waiting request does not cancel the
request that owns the attempt. If the owning request is canceled, its shared
attempt fails and a later request can retry.

Session teardown cancels pending allocation before removing peer endpoints.
A relay reconnect stops the old tier and cancels its pending attempts. A late
allocation reply is released without installing an endpoint or starting a
keepalive loop. Existing allocations on the disconnected relay are reclaimed
by that relay's idle timeout. Requests to a stopped tier return an empty
allocation response rather than starting another allocation.

Replacing a server candidate's endpoint removes its old source mapping when
no other candidate uses it and clears outstanding health/MTU probe state for
that candidate. Session cleanup removes all its multipath source mappings.
See [the protocol reference](PROTOCOL.md) for the distinction
between diagnostic MTU discovery and automatic packet-size adaptation.

### UDP relay diagnostics and socket capacity

For every active UDP-relay allocation, the relay keeps cumulative opaque
packet and byte counters for client ingress, server egress, server ingress,
and client egress. Every 30 seconds it sends a best-effort, tenant-scoped
snapshot to the registered server over the existing authenticated
`/v1/relay/control` WebSocket. The report contains allocation tokens and
counters only; it never contains WireGuard payloads or peer addresses. It is
also identifies allocations reclaimed by the relay: two consecutive complete
snapshots missing an older allocation let the server discard its cached token
and allocate again on the next client retry. Older relays may omit empty
snapshots. Reports are not delivery acknowledgements: reconnects can skip a
report and duplicate/reordered WireGuard packets remain possible.
Bind keepalives from an already authenticated client address do not consume
the per-source new-bind rate limit; initial binds and address changes remain
rate limited.

When `admin.web_ui_token` enables the server dashboard, its protected JSON
endpoint exposes these counters as each tunnel's optional `relay_udp` field.
That dashboard form deliberately omits the allocation token and all peer
addresses; absent `relay_udp` means the session is not using UDP relay or no
report has arrived yet.

`listen.udp_buffer_bytes` requests the kernel read and write buffer size for
the relay's reflector, shared client-facing UDP socket, per-session pool, and
native-WireGuard relay sockets. It defaults to 4 MiB. The operating system may
clamp the request; ntwire logs the requested and kernel-accepted read/write
values for each relay UDP socket and continues. This makes clamping visible
without turning a performance optimisation into a startup failure.

## Running a relay

Run `ntwire-relay --config path/to/ntwire-relay.yaml`; the default path is
`ntwire-relay.yaml`. Use `ntwire-relay --print-sample-config > ntwire-relay.yaml`
for a complete, commented template. A relay serves multiple tenants under one
wildcard DNS domain, each identified by a first DNS label:

For LLM-assisted configuration, generate the compact, portable Agent Skill
folder with `ntwire-relay -write-config-skill /path/to/ntwire-relay-config`.
It keeps tenant registration, UDP, capacity, and Kubernetes guidance in
on-demand references, with the complete reference and strict schema as
fallbacks. Move that one folder to the relevant VS Code, Claude Code, Codex,
Google Antigravity, or mini-a skills directory listed in the generated
[relay configuration guide](RELAY-CONFIG-GUIDE.md). Use
`ntwire-relay -check-config -config path/to/ntwire-relay.yaml` to validate
generated YAML without starting listeners. `-print-config-guide` prints the
complete human reference, and `-config-guide-format=json-schema` prints only
its schema.

```yaml
listen:
  public: ":443"          # raw TCP; client TLS is spliced through, never terminated here
  agents: ":8444"          # HTTPS endpoint ntwire-servers dial outbound to and register on
domain: relay.example.com # wildcard suffix; a server registered as "home" is reached at home.relay.example.com
registrations:
  - name: home
    public_key: "ssh-ed25519 AAAA... admin@laptop"
    listen: ":8443"       # optional dedicated TCP public listener for this tenant; bypasses wildcard DNS/SNI
```

`listen.reflect` is left out here deliberately: it is optional, off by default,
and only matters to a server that opts into the direct-UDP upgrade — see
[below](#opportunistic-direct-udp-upgrade).

Point wildcard DNS (`*.relay.example.com`) at the host running `listen.public`,
and give each registered server its own key. Alternatively, if `registrations[].listen`
is configured for a tenant, clients can dial that dedicated port directly (e.g.
`https://relay.example.com:8443` or `https://<relay-ip>:8443`) without requiring
wildcard DNS or a specific SNI subdomain.

On that server, run
`ntwire-server -generate-relay-key relay_id_ed25519`: it creates the key pair
and prints the `public_key` line to add above, plus the matching `relay:`
block described next.

The sample config also includes a `log:` section (text/json format, log
level); see [LOGGING.md](LOGGING.md) for the full reference.

## Pointing a server at a relay

On the server side, add a `relay:` block (see the full option list in
[CONFIGURATION.md](CONFIGURATION.md)). By default, `listen.https` is never
bound in relay mode:

```yaml
relay:
  enabled: true
  url: "wss://relay.example.com:8444"
  name: home                                    # must match a registrations[] entry on the relay
  identity_file: /etc/ntwire/relay_id_ed25519    # separate key from auth.authorized_keys_dir
  fingerprint: ""                                # SHA256:... pin of the relay's own cert; empty uses normal PKI
network:
  advertised_endpoint: ""                        # must stay empty when relay.enabled is true
```

Clients connect exactly as before, using the wildcard hostname:

```sh
ntwire connect https://home.relay.example.com
```

### Also accepting direct ntwire clients

Set `relay.direct_clients: true` to serve the same authenticated HTTPS/WebSocket
handler on `listen.https` as well as through the relay. This is opt-in: it
exposes an inbound listener, and the configured TLS certificate must cover the
direct hostname.

```yaml
listen:
  https: ":8443"
relay:
  enabled: true
  direct_clients: true
```

Relay clients continue to use the relay tenant hostname; direct clients use
the server's own reachable hostname and port. This only adds direct HTTPS/WSS
ingress. Direct UDP promotion still requires `relay.advertise_direct: true`
and a reachable WireGuard UDP path.

### TLS certificates for the public listener, PAC, and browser clients

The relay's `tls:` block (`cert_file`/`key_file`) applies only to
`listen.agents` — the port `ntwire-server`s dial into to register (see
[Running a relay](#running-a-relay)). It has no effect on `listen.public` or
a tenant's dedicated `registrations[].listen` port: those never terminate
TLS at all. The relay only reads the ClientHello's SNI to pick a tenant and
splices the raw bytes through (`pkg/relay/sni.go`, `pkg/relay/public.go`), so
the certificate a client actually receives on `wss://<tenant>.<relay-domain>`
is whichever certificate the **origin `ntwire-server`** presents from its own
`tls.cert_file`/`tls.key_file` — self-signed by default.

This is invisible to the `ntwire` CLI/GUI client, which pins that
certificate by SHA-256 fingerprint on first use regardless of hostname (see
[SECURITY.md#the-relays-trust-model](SECURITY.md#the-relays-trust-model)).
It is **not** invisible to anything that does ordinary system certificate
validation instead of ntwire's TOFU pinning — an OS proxy auto-config
fetcher (see [CONFIGURATION.md#proxy-auto-configuration-pac](CONFIGURATION.md#proxy-auto-configuration-pac)
and [NATIVE-WIREGUARD.md](NATIVE-WIREGUARD.md#using-socks-egress-with-proxy-auto-configuration-pac-on-ios)),
a browser, or `relay.direct_clients` traffic hitting the server's plain
hostname. Those fail the handshake against a self-signed certificate
silently, with no trust prompt. To serve them, configure a CA-issued
certificate for the tenant's exact public hostname on the **origin server**,
not the relay — see [LETSENCRYPT.md](LETSENCRYPT.md) for obtaining one when
the server has no direct inbound connectivity of its own.

## High availability and recovery

`relay.url` remains the single-relay configuration. To run an active-active
relay pool, replace it with `relay.endpoints`; the server registers with every
member and accepts dial-backs from any healthy member:

```yaml
relay:
  enabled: true
  name: home
  identity_file: /etc/ntwire/relay_id_ed25519
  endpoints:
    - url: "wss://relay-a.internal.example:8444"
      fingerprint: "SHA256:..."
    - url: "wss://relay-b.internal.example:8444"
      fingerprint: "SHA256:..."
```

All pool members must carry the same `registrations` entry for the tenant and
serve the same wildcard client domain (`home.relay.example.com` in this
guide). Publish multiple A/AAAA records for that hostname, or place replicas
behind an L4 load balancer that preserves the TLS ClientHello. The client
races resolved addresses, keeps the first healthy route, and re-resolves on a
failure; no new `ntwire connect` syntax is needed.

The recovery contract is deliberately practical: local tunnel listeners and
the WireGuard identity remain in place, and new requests recover through a
healthy relay automatically. A relay/server/network failure can reset an
already-open TCP stream; callers must retry idempotent operations. The client
first falls back between direct UDP, UDP via relay, and WebSocket relay, then
re-authenticates through another resolved relay address when necessary.

With the adaptive carrier pilot enabled, a negotiated session can list
short-lived candidates for its own lanes. Candidates reflect the configured
pool members with live UDP registrations. Listing the opaque candidate IDs
leaves the selected path in place. [Relay discovery protocol](PROTOCOL.md#adaptive-relay-discovery)

Servers can opt into UDP relay qualification with `relay.adaptive_udp`.
The server allocates on the selected registration and verifies full-size
datagrams in both directions before admitting the standby. [Relay qualification protocol](PROTOCOL.md#adaptive-relay-udp-qualification)

An adaptive client can move the existing lane to a qualified relay on
WebSocket loss. Session renewal can keep the active UDP allocation on
the same registered relay. The client reconciles back to a qualified
WebSocket when the relay registration disappears.
The client checks a healthy selected relay every five seconds and checks
once per second after a missed reply to confirm a loss.

With adaptive forwarding feedback, a qualified UDP relay can also take part
in a trial while the origin WSS or QUIC path is healthy. The client retains
the UDP relay only after measuring a sustained advantage. A comparable
origin path wins when tested against the UDP relay. The configured origin
may itself be reached through an existing TLS relay. [Performance trials](PERFORMANCE.md#sustained-carrier-observations)

### Kubernetes relay replicas

Run relay replicas as separate failure domains (different nodes/zones where
available), each with the same tenant registrations and a reachable
`listen.agents` service. Expose `listen.public` through a TCP/L4 Service or
LoadBalancer, never a TLS-terminating HTTP Ingress: the relay must inspect and
splice the original ClientHello. Publish the shared wildcard DNS name to all
replicas/load-balancer addresses. Give `listen.udp_relay`, `listen.reflect`,
and the UDP relay port range their own UDP Service/L4 rules on every replica;
UDP forwarding sessions are replica-local and clients reallocate after a
replica loss.

### Kubernetes server replicas

Do not scale one relay tenant by simply running two independent
`ntwire-server` pods with the same relay name: registrations are
last-writer-wins and each pod has separate sessions, WireGuard state, and
tunnel IP allocation. Use one active server replica per tenant today. A
future active-active server deployment requires shared session/IP ownership
and deterministic WireGuard peer routing; until then use Kubernetes restart,
anti-affinity, persistent identity/certificate storage, and a PodDisruption-
Budget to improve availability of the single active server.

## Native WireGuard UDP endpoints

An ordinary official WireGuard client cannot use ntwire's token-bound
per-session UDP relay. Configure a dedicated public UDP listener for a tenant
instead:

```yaml
registrations:
  - name: home
    public_key: "ssh-ed25519 ..."
    native_wireguard:
      listen: ":51821" # or relay.example.com:51821
```

The registered `ntwire-server` receives an authenticated, short-lived relay
association token over its existing control connection and sends it from the
same userspace WireGuard UDP socket. The relay then forwards opaque WireGuard
datagrams only between that associated server address and clients of this one
tenant endpoint. It parses packet type and public receiver indices solely to
route handshake/transport responses to multiple clients; it has no WireGuard
private key and cannot decrypt payloads. Association is invalidated when the
server registration is replaced or disconnects. This listener is opt-in and
does not alter `listen.udp_relay` or its token-binding security model.

`native_wireguard.listen` accepts a numeric local interface or a hostname.
For a hostname, the relay resolves it at startup and binds the resulting IP
address; use this when the relay should bind one explicit interface. A
wildcard listener such as `":51821"` remains supported: its association is
advertised to the server as `home.<domain>:51821`, never as `0.0.0.0` or
`[::]`. Ensure that this tenant hostname resolves to the relay for both
ordinary clients and the registered server.

This tier is opt-in on both sides: the relay needs `registrations[].native_wireguard.listen`
above, and the server needs `native_wireguard.enabled: true` (see
[NATIVE-WIREGUARD.md](NATIVE-WIREGUARD.md)) — the association frame is never
sent otherwise. An official client's profile changes in exactly one field
from the direct-listener case: `Endpoint` becomes the relay's wildcard
hostname and this tenant's `native_wireguard.listen` port, e.g.
`home.relay.example.com:51821`. `PublicKey` still pins the *server's*
WireGuard key, unchanged — the relay only ever forwards opaque datagrams and
never holds a WireGuard key of its own. `Address` and `AllowedIPs` still come
from `network.tunnel_cidr` and the peer's `tunnel_ip` on the server, exactly
as in the direct case:

```ini
[Interface]
PrivateKey = <client private key>
Address = 100.64.0.10/32
[Peer]
PublicKey = <server public key>
Endpoint = home.relay.example.com:51821
AllowedIPs = 100.64.0.0/16
PersistentKeepalive = 25
```

The relay keeps the server→client return route for each client alive from
live traffic: a client transport packet arriving from a new source address
(NAT rebind, Wi-Fi/cellular switch) moves the route, and traffic in either
direction extends its three-minute lifetime. A handshake *initiated by the
server* cannot be routed (the relay has no client address yet), so keep
`PersistentKeepalive` set on official clients. The server associates with
every registered relay in `relay.endpoints`, and resolves a hostname
endpoint (wildcard listener) on every 15-second refresh.

Because this listener is selected by UDP port rather than by the TLS SNI
`listen.public` uses for `wss://name.relay.example.com`, one relay port
serves exactly one tenant — hence the duplicate-listener rejection in the
relay's config validation.

## Relay-mediated UDP forwarding

Relaying WireGuard over `/v1/wg`'s WebSocket fallback works everywhere, but it
means every packet crosses the relay twice (client→relay, relay→server) over
TCP, carrying TLS and WebSocket framing on top of WireGuard's own encryption.
A relay can offer a middle option: it forwards WireGuard's own UDP datagrams
directly between client and server, without the TCP/TLS/WebSocket overhead —
but, unlike the fully direct upgrade described
[below](#opportunistic-direct-udp-upgrade), the relay stays in the data path
the whole time. The server's real address is never revealed to a client, so
this carries none of that upgrade's privacy trade-off — a registered server
uses it automatically whenever the relay offers it, with nothing to configure
on the server side:

```yaml
# ntwire-relay.yaml
listen:
  udp_relay: ":3481"             # shared, client-facing UDP address; empty (default) disables the tier
  udp_relay_ports: "20000-20063" # inclusive range of per-session server-leg ports, bound eagerly at startup
limits:
  udp_relay_idle_timeout: 60s              # default; reclaims a session no client/server has kept alive
  max_udp_relay_sessions_per_server: 64     # default; independent of the pool-wide port count
  udp_relay_bytes_per_second: 0             # zero omits a relay-wide cap; directional limit
```

The relay allocates one dedicated UDP port from `udp_relay_ports` per active
session (TURN-style), so a firewall in front of the relay only ever needs a
static rule for that range — never a rule per session. Size the range to the
number of concurrent sessions you actually expect, not maximally: every port
in it is bound (and costs a listening goroutine plus a firewall-rule slot) the
moment the relay starts, whether or not a session ever uses it. The
client-facing side is different: every client relay-wide shares the single
`listen.udp_relay` socket, since the relay demultiplexes inbound client
datagrams by a token-locked source address once a session is bound, not by
port — a client's NAT only ever needs to reach one address.

The per-server session limit also applies to simultaneous allocation requests.
When `limits.udp_relay_bytes_per_second` is positive, it caps the shared
UDP relay tier independently in each direction. The relay drops excess
datagrams after checking the existing token-bound routes. Bind exchanges
can continue during pressure. Use the ceiling to limit one relay's
bandwidth and operating cost alongside its pooled-port and per-server
allocation limits. It covers UDP relay forwarding across all tenants
on that relay. The native WireGuard listener has its existing limits.

Rebinding replaces the previous client address in the forwarding index, and
release removes that index entry atomically with the session so a concurrent
keepalive cannot restore a released session.

A session is only forwarded once *both* the server's and the client's leg
have completed a token-verified bind; a datagram addressed to a half-bound
session is dropped, never buffered. This is a symmetric pair-relay (a
TURN-style permission model), not an open reflector: nothing is forwarded
anywhere until both ends have proven they hold the same session token. Each
side resends its bind periodically as a keepalive, refreshing both its own
NAT mapping and the relay's idle timer for the session; `udp_relay_idle_timeout`
is the backstop that reclaims a session whose teardown message never arrives
(a crash, or a control-connection drop with no reconnect).

Because this tier never exposes the server's real address, it needs no
`advertise_direct`-style opt-in flag on the server — see that option's doc
comment in [CONFIGURATION.md](CONFIGURATION.md) for the asymmetry versus the
fully direct upgrade below. A client always tries this tier first (if the
relay offers it) and only escalates further to the fully direct path if
`advertise_direct` is also on and that path turns out healthier; falling back
lands on whichever of these two rungs is still warm, not always straight back
to WebSocket.

The client-facing `listen.udp_relay` address can use port 443 alongside the
TCP `listen.public: ":443"` listener (they are separate sockets), which helps
clients on networks that allow only 443 outbound:
`udp_relay: ":443"`.

### UDP receive diagnostics and recovery

Native WireGuard relay traffic and ntwire UDP-relay traffic share the server's
WireGuard UDP receive sockets. WSS has a separate receiver, so it can continue
working if UDP reception fails. Restarting only the relay does not recreate
the server's sockets.

The ntwire WireGuard UDP bind retries temporary errors and recognized network
or resource errors (including connection refused/reset, network/host unreachable,
and exhausted receive resources) with backoff from 10 ms to one second. These
retries continue until reception succeeds or the bind closes, rather than
exhausting wireguard-go's receive retry limit. This applies to IPv4 and IPv6,
including Linux batched reads, on clients and servers.

Look for `WireGuard UDP receive failed; retrying` and
`WireGuard UDP receive recovered` in the normal ntwire logs; retry warnings
are limited to one per socket every 30 seconds, with a recovery message for
an outage that was logged. These diagnostics do not depend on wireguard-go's
internal logger. `WireGuard UDP receiver stopped` indicates an unrecognized
terminal read error; the bind logs it and returns the error without reopening
the socket. Recovery retries preserve the existing socket and do not repair
external firewall rules or replace a permanently broken socket.

## Opportunistic direct-UDP upgrade

A relayed server can also let clients try to punch a direct UDP path straight
to it — bypassing the relay's data plane, not just the TCP/TLS/WebSocket
overhead, entirely. The control plane (auth, session renewal) still goes
through the relay either way; only the WireGuard data plane can escape it.

This only works against a NAT that maps a given local UDP port to the same
public port regardless of destination (true of most home/office routers). A
symmetric NAT breaks it, silently: the client keeps using the WebSocket
fallback and nothing needs configuring differently for that case.

Both sides must opt in — either alone does nothing:

```yaml
# ntwire-relay.yaml
listen:
  reflect: ":3480"        # UDP address-reflection endpoint; empty (default) disables it
```

```yaml
# ntwire-server.yaml
relay:
  enabled: true
  advertise_direct: true  # default false
```

With both set, the server periodically asks the relay's reflector what public
UDP address it is currently mapped to, and caches the answer. An
authenticated client asks the server for that address (`POST /v1/punch`),
reflects its own address off the same relay endpoint, and both sides fire a
short burst of packets at each other to open their NAT mappings before the
client's real WireGuard handshake tries the direct path. If it doesn't
connect within a couple of seconds — most commonly because of a symmetric
NAT on one side — the client just keeps using WebSocket, and retries the
whole exchange periodically in case network conditions change. If it does
connect, WireGuard's own connection migration keeps using it, with a
background health check that reverts back to WebSocket if the direct path
later goes stale (a NAT mapping expiring, a network change).

**This trades away part of what relay mode is otherwise for.** A relayed
server's whole appeal to many operators is that its real network address
never has to be exposed to anyone — the relay is the only thing that sees it.
Turning on `advertise_direct` means every authenticated client learns that
address too (and the relay's reflector logs it, for whoever can read the
relay's logs). That's why it defaults to off and has to be opted into
explicitly on both the relay and the server, not inferred from `relay.enabled`
alone.

One operational note: `listen.wireguard` needs to stay reachable on the
network when `advertise_direct` is on — it's the same UDP socket the server
uses to self-reflect and to receive a punched-through direct connection, so
the older advice to bind it to `127.0.0.1:0` in relay mode (it used to go
unused there) no longer applies once this is enabled.

## Trust model

See [SECURITY.md#the-relays-trust-model](SECURITY.md#the-relays-trust-model)
for what a malicious or compromised relay can and cannot do. In short: the
relay is untrusted for confidentiality and integrity, and trusted only for
availability and for the client addresses it reports.

## Protocol details

The wire protocol between an `ntwire-server` and an `ntwire-relay`
(registration, `RelayOpen`, and data-connection splicing) is specified in
[PROTOCOL.md](PROTOCOL.md#relay-registration-protocol-ntwire-server-ntwire-relay).

## Deployment examples

### Docker Compose

`deploy/docker/Dockerfile.relay` builds the relay image, and
`deploy/docker/ntwire-relay.yaml` is a runnable sample config — see
[DEPLOYMENT.md](DEPLOYMENT.md) for container and Kubernetes deployment.

```sh
# Run relay with Docker Compose
docker compose -f deploy/docker/docker-compose.yml up --build
```

### Kubernetes

To run and inspect `ntwire-relay` in Kubernetes with `kubectl`:

```sh
# Run an ad-hoc relay pod
kubectl run ntwire-relay --image=nmaguiar/ntwire-relay:build --port=8444

# Check relay pod status and logs
kubectl get pods -l app=ntwire-relay
kubectl logs -f deployment/ntwire-relay
```

### Shared relay PAC tenant selection

When fetching PAC from the relay's agents HTTPS listener, select the tenant with
`?tenant=home`, for example `/proxy-ios-egress.pac?tenant=home`. Unscoped legacy
PAC URLs work only when there is one configured tenant and one advertised target
namespace. Multi-tenant unscoped requests fail closed with 404. Target names are
unique within a tenant, and generated JavaScript encodes all string values.
The normal tenant public passthrough URL still serves that origin server's PAC.

The agents listener uses TLS 1.3. Set `security.post_quantum.mode: required` in relay YAML to restrict its groups to hybrid exchanges. A separately enrolled ML-DSA companion can authenticate registration. Origin-to-client WireGuard PSKs stay outside the relay. [Relay and origin identities](POST-QUANTUM-SECURITY.md#provision-independent-identities)
