# ntwire control protocol v1

This is the implemented control-plane protocol. It authenticates a client and
returns tunnel grants and the values needed to establish a WireGuard netstack
session and forward TCP traffic.

[Smart Egress Proxy](SMART-EGRESS-PROXY.md) uses existing SOCKS and authenticated WireGuard sessions. Its local-only client attachment channel is separate from the server and relay interfaces below.

### Smart Egress Proxy grant metadata

An authenticated SOCKS tunnel grant can include the optional `egress_class` string. Servers use the configured label on governed SOCKS tunnels in authentication and renewal responses. Clients require a verified HTTPS connection and explicit approval of the profile, server and class before automatic enrollment. This metadata does not grant additional destinations. An optional `egress_udp: true` advertises native SOCKS UDP handling on a governed tunnel with no upstream proxy. Aggregate clients require this field before starting UDP ASSOCIATE. Older clients continue to use individual tunnels.

The optional `egress_numeric_domain: true` field advertises support for numeric IPv4 and IPv6 literals sent with SOCKS5 `ATYP=0x03`. It is sent on authentication and renewal for governed tunnels with no external SOCKS upstream. The server parses the IP without DNS and checks the ordinary numeric policy and the legacy interpretation of the unchanged literal. The capability adds no SOCKS negotiation round trip. A missing field is treated as unsupported. A reload revokes grants that advertised the capability if the tunnel loses support or changes its virtual port.

The local attachment snapshot carries `numeric_domain: true` for a capable grant. A dial request or prepared dial continuation can include `address_type` in its destination object alongside `Host` and `Port`. For `ATYP=0x03`, `Host` carries the exact received field. Older publishers omit the capability, so a new consumer will send them only hostname or binary numeric requests. Older consumers ignore the optional metadata and retain their previous request behavior. The aggregate SOCKS listener sends reply `0x08` when the selected member lacks support and reserves `0x02` for policy denial. The connection is never retried through another member because of either result.

## Endpoints

The reference server serves HTTPS.

| Method and path | Authentication | Result |
| --- | --- | --- |
| `GET /v1/info` | None | Protocol version, capabilities, and OIDC issuers |
| `POST /v1/auth` | SSH request signature | New session and grants |
| `POST /v1/auth/oidc` | Verified OIDC ID token | New session and grants |
| `POST /v1/renew` | Bearer token | Replacement session and grants |
| `POST /v1/disconnect` | Bearer token | Deletes a session |
| `GET /v1/wg` | Bearer token | WireGuard datagrams over binary WebSocket messages |
| `GET /v1/transport/lanes/{lane}/candidates` | Current adaptive session bearer over TLS | Lane candidate snapshot and path epoch |
| `GET /v1/transport/lanes/{lane}/performance` | Current adaptive session bearer over TLS | Negotiated forwarding counters for the active lane |
| `PUT /v1/transport/lanes/{lane}/primary` | Current adaptive session bearer over TLS | Compare-and-swap selection of a qualified stream carrier |
| `POST /v1/transport/lanes/{lane}/attach` | Current adaptive session bearer over TLS | Single-use ticket for an offered carrier |
| `POST /v1/transport/lanes/{lane}/udp/prepare` | Current adaptive session bearer over TLS | Short-lived proof offer for the dedicated UDP candidate |
| `POST /v1/transport/lanes/{lane}/udp/qualify` | Current adaptive session bearer over TLS | Publish a proven UDP standby |
| `GET /v1/transport/wg` | Current adaptive session bearer and `X-Ntwire-Attach-Ticket` over TLS | Upgrade to a lane-bound WebSocket |
| `GET /v1/session/lanes` | Current negotiated multi-lane bearer over TLS | Anchor and child lane descriptors |
| `POST /v1/session/lanes` | Current negotiated multi-lane bearer over TLS | Reserve a child WireGuard peer and virtual address |
| `DELETE /v1/session/lanes/{lane}` | Current negotiated multi-lane bearer over TLS | Retire an owned child peer |
| `GET /v1/transport/lanes/{lane}/wg` | Current adaptive session bearer and `X-Ntwire-Attach-Ticket` over TLS | Upgrade to the specified child lane's WebSocket |
| `POST /v1/punch` | Bearer token | Candidate exchange for the opportunistic direct-UDP upgrade; `404` unless `relay.advertise_direct` is enabled |
| `POST /v1/transport/direct` | Bearer token | Registers a reflected direct-UDP client candidate for a negotiated multipath session |
| `POST /v1/transport/primary` | Bearer token | Opt-in (`path-promote-v1`): commits a healthy candidate as the session's primary carrier; `404` unless negotiated |
| `GET /v1/portal` | Bearer token | Rendered portal Markdown/HTML and authorized targets |
| `POST /v1/portal/action` | Bearer token | Dispatches and resolves an action against authorized targets |
| `GET /proxy.pac` | None | Proxy Auto-Configuration (PAC) script for the default SOCKS egress tunnel (Desktop / localhost) |
| `GET /proxy-<target>.pac` | None | Proxy Auto-Configuration (PAC) script for a named SOCKS egress tunnel (Desktop / localhost) |
| `GET /proxy-ios.pac` | None | Proxy Auto-Configuration (PAC) script for the default SOCKS egress tunnel on iOS (server tunnel IP) |
| `GET /proxy-ios-<target>.pac` | None | Proxy Auto-Configuration (PAC) script for a named SOCKS egress tunnel on iOS (server tunnel IP) |

`GET /v1/info` returns:

```json
{
  "version": 1,
  "capabilities": ["ssh-auth", "oidc-auth", "tcp", "multipath"],
  "oidc_issuers": [
    {
      "name": "google",
      "issuer": "https://accounts.google.com",
      "client_id": "1234-abc.apps.googleusercontent.com",
      "scopes": ["openid", "email", "profile"],
      "groups_claim": ""
    }
  ]
}
```

`ssh-auth` and `oidc-auth` are present only when the corresponding
`auth.authorized_keys_dir` / `auth.oidc.issuers` configuration is set. Neither
capability is required to start the server: `native_wireguard.enabled: true`
is a third, independent way to satisfy the "at least one auth method"
config-validation rule (see [CONFIGURATION.md](CONFIGURATION.md)), and a
server configured that way advertises neither `ssh-auth` nor `oidc-auth`. The
`tcp` capability indicates TCP tunnel
forwarding support. `oidc_issuers` is omitted (or empty) when `oidc-auth` is
absent, and lets a client run the login flow with zero local configuration:
discovery, scopes, and `client_id` all come from the server. A
`client_secret` is never included: `/v1/info` is unauthenticated and must not
expose credentials. See [OIDC-SETUP.md](OIDC-SETUP.md) if a provider requires
a value on client token requests.

The envelope `version` is validated before authentication for both SSH and
OIDC requests. Compatibility is capability-based, not build-version based:
within a compatible envelope version, peers must ignore unknown optional
capability strings. A peer that cannot safely proceed without a feature puts
it in `required_capabilities` (or `required_transport_capabilities` on an
authentication envelope). The receiver validates those strings before session
establishment and returns `400` with code `unsupported_capability` when one is
not available. Omitted capability fields are the legacy-compatible default.

## Capability negotiation

Every capability list is a set of exact, case-sensitive protocol identifiers.
`capabilities` and `transport_capabilities` are optional offers: the receiver
uses only their intersection with features it implements and ignores unknown
values. `required_capabilities` and `required_transport_capabilities` are an
explicit fail-closed assertion: each listed value must be supported by the
receiver, including no empty values. They are additive JSON fields, so an old
peer still receives the original v1 shape; do not use a binary version or
release version to infer feature support.

For client/server auth, clients offer transport capabilities and the server
returns only the negotiated subset in `transport_capabilities`. A client must
reject any `required_transport_capabilities` in an auth response that it does
not support. For server/relay registration, the server offers `capabilities`,
the relay returns the shared subset, and either side may use
`required_capabilities` to fail registration before the data/control path is
used. `GET /v1/info` can similarly require a client capability before login.

The sole supported multipath identifier is `multipath-v3`. The retired
`multipath-v1` and `multipath-v2` identifiers are not offered or accepted by
current peers; a peer that cannot negotiate v3 uses the legacy single-path
data plane. V3 combines stable logical endpoints, sticky failure-only
selection, and bounded out-of-band UDP carrier health probes. It does not mirror
real tunnel payloads onto standby paths merely to measure them. A healthy
incumbent is never replaced merely because a standby has a better small-probe
score. The scheduler switches only after native WSS carrier failure or UDP
probe health fails, so client and server do not independently flap an active
flow between carriers.
Idle paths are never failed solely for lack of traffic.

Both peers commit the authenticated WSS bootstrap as their initial incumbent
before UDP candidates can compete. This removes a startup race in which the
client and server could select different directions merely because their UDP
probe acknowledgements arrived in a different order.

WSS health follows the stream carrier's native lifecycle: connect,
disconnect/read failure, bounded write failure, and redial. V3 deliberately
does not send path-health or path-MTU probes over that ordered payload stream;
only UDP candidates receive active probes. This avoids turning redundant
health traffic into head-of-line interference for tunnel payload.

After one or two consecutive missed probes, v3 may duplicate encrypted
WireGuard transport packets to one healthy alternate under a byte-rate cap.
This is a short failure-recovery window, not continuous sampling; successful
probe recovery stops duplication and the third consecutive miss changes the
primary. Handshake and control packets remain single-path.

Control-frame type 8 (the retired v2 mirror/report experiment) and type 11
(the retired receive-triggered payload-ACK experiment) remain reserved wire
values. Current peers intercept and ignore them; neither frame participates in
v3 health or selection.

A server advertises v3 only when its multipath bind is active and a second
carrier is currently available. WSS-only servers and relays deliberately omit
v3 and use the legacy single-path data plane; one candidate cannot provide
failover, so running the v3 control loop there has no benefit.

Protocol changes require the bounded protocol-envelope fuzz smoke test in
addition to these compatibility tests. It is included in `ojob tasks.yaml
op=release`; the release record distinguishes a failed test from an
environment where the check could not run ([RELEASE.md](RELEASE.md)).

## Authentication request

`POST /v1/auth` accepts a JSON request no larger than 1 MiB:

```json
{
  "version": 1,
  "public_key": "ssh-ed25519 AAAA...",
  "wireguard_public_key": "",
  "timestamp": "2026-07-17T12:00:00Z",
  "nonce": "base64url-random-value",
  "client_info": {
    "os": "darwin",
    "arch": "arm64",
    "hostname": "laptop",
    "username": "alice",
    "client_version": "dev",
    "latency_millis": 18,
    "reconnections": 1,
    "extra": {"example": "value"}
  },
  "signature": "base64-encoded-ssh-signature"
}
```

`public_key` is OpenSSH `authorized_keys` text. The timestamp must be RFC 3339
and within two minutes of the server clock. A non-empty nonce is accepted only
once; accepted nonces are remembered for five minutes. The key must be in the
configured authorized-key directory.

Any comment on the presented `public_key` is ignored for authorization. The
server matches the key blob against its authorized-key directory and takes the
comment used for grant matching from **the matching file**, never from the
request: a client controls the comment on the key it presents, so trusting it
would let the holder of any authorized key claim any comment-based grant.

### Verification order

The server checks, in this order: envelope version → required transport
capabilities → timestamp window → key present in the authorized-key directory
(else `unknown_key`) → signature valid (else `bad_signature`) → nonce unseen
(5-minute cache, size-capped as a backstop; else `replayed_nonce`) → grants.

Replay is checked only after the signature verifies, mirroring the relay's
[registration order](#verification-order-1): consuming a nonce slot for an
unauthenticated request would let anyone who can merely reach `/v1/auth`
exhaust the cache without ever presenting a valid key.

### Signing payload

The signature is over binary data, never a JSON serialization:

1. Write ASCII `ntwire-auth-v1` followed by a zero byte.
2. For each string below, write its byte length as an unsigned 32-bit
   big-endian integer followed by its UTF-8 bytes.

The strings are, in order: `public_key`, `wireguard_public_key`, `timestamp`,
`nonce`, `client_info.os`, `client_info.arch`, `client_info.hostname`,
`client_info.username`, and `client_info.client_version`. Append each
`client_info.extra` key and value after that, sorted lexicographically by key.
No field may exceed 1 MiB.

`client_info.latency_millis` and `client_info.reconnections` are optional
client telemetry used for operator status and metrics. They are intentionally
not part of the signed payload so servers remain compatible with existing v1
clients; do not use them for authorization decisions.

## OIDC authentication request

`POST /v1/auth/oidc` accepts a JSON request no larger than 1 MiB:

```json
{
  "version": 1,
  "issuer_name": "google",
  "id_token": "eyJhbGciOi...",
  "wireguard_public_key": "",
  "timestamp": "2026-07-17T12:00:00Z",
  "client_info": {"os": "darwin", "arch": "arm64"}
}
```

`issuer_name` selects one of the issuers advertised by `/v1/info`. There is no
signature and no nonce cache: unlike the SSH request, the ID token is not a
value the client can forge, and it carries its own `exp`/`iat`, which bound
replay on their own. `timestamp` still must be RFC 3339 and within two minutes
of the server clock, as an extra freshness check, and the existing
per-source-IP rate limit applies identically to both auth endpoints.

The server verifies `id_token`'s signature against the issuer's JWKS (fetched
and cached via OIDC discovery), checks `aud` equals the issuer's configured
`client_id`, checks expiry, and — unless `require_verified_email: false` — the
`email_verified` claim. The resulting identity is the token's `email` claim;
`groups_claim`, when configured, supplies the `group:` values used for grant
matching. A failure at any step returns `401`.

## Successful response

SSH authentication, OIDC authentication, and renewal all return `200 OK` with
the same shape:

```json
{
  "session_id": "...",
  "token": "...",
  "ttl_seconds": 900,
  "tunnels": [{"name":"reports", "virtual_port":18080, "local_port":58080, "local_host":"127.70.0.1",
               "target_hint":"reports.internal:8080",
               "instructions":"curl http://{{.LocalHost}}:{{.LocalPort}}/", "docs_url":"https://wiki/reports"}],
  "udp_endpoint": "vpn.example:51820",
  "udp_alt_endpoint": "vpn.example:443",
  "websocket_endpoint": "wss://vpn.example:8443/v1/wg"
}
```

`token` is a bearer credential and authenticates the WebSocket endpoint.
Client carriers use native WebSocket ping/pong control frames (15-second ping
interval, 10-second pong timeout) to detect silent network loss and redial.
These are not multipath payload probes and require no new capability.
Each binary WebSocket message is one WireGuard datagram. `target_hint` comes from server configuration;
it is not a request to dial arbitrary targets. `local_port` and `local_host` are the
server's preferred loopback port and address for the client's local listener
(both optional; an absent or zero `local_port` means "any free port", and an
absent `local_host` means `127.0.0.1`). Both are suggestions the client may
override, and both fall back -- to another local port, and to `127.0.0.1`,
respectively -- when the preferred address cannot be bound (see
[CONFIGURATION.md](CONFIGURATION.md#tunnel-local-address-and-port)); a
`local_host` that is not a loopback address is ignored by a conforming
client even if a compromised or misconfigured server sends one. `markdown` and `html` in the `/v1/portal` response both render the portal;
`html` is **deprecated** and the reference client ignores it, parsing
`markdown` itself instead. A client must not insert a server's `html` into its
own DOM: the client's local status UI origin holds that UI's access token, from
which script can rebind a tunnel listener and launch browsers. `instructions`
and `docs_url` are optional per-tunnel setup guidance for the client's status UI:
the client expands `instructions` as a Go template against its own bound
address and port and renders the result as Markdown (see
[CONFIGURATION.md](CONFIGURATION.md#tunnel-instructions)), and ignores a
`docs_url` that is not an absolute `http(s)` URL. `udp_endpoint` mirrors
`network.advertised_endpoint`, which clients use for the WireGuard peer.
`udp_alt_endpoint` is optional and present only when the server sets
`listen.wireguard_alt`: it is `udp_endpoint`'s host with the alternate port.
The same WireGuard device listens on both ports and replies from whichever
socket a peer last used. A client uses it only when its user opted in
(`--udp-alt`), and only after the direct-UDP candidate on `udp_endpoint` fails
to become healthy; it then repeats the ordinary reflection and
`/v1/transport/direct` registration against the alternate address. Clients
that do not know the field ignore it.

Errors are JSON objects of the form `{"error":"message"}`. Malformed input
returns `400`; authentication or session failures return `401`; an authorizer
denial returns `403`.

Authentication failures may include an additive `code` field in the JSON
error: `invalid_request`, `clock_skew`, `replayed_nonce`, `unknown_key`,
`bad_signature`, `rate_limited`, `not_allowed`, `max_sessions`,
`oidc_invalid_token`, `no_capacity`, or `invalid_wireguard_key`. Successful
authentication and renewal responses may include `identity` and `method`
(`ssh` or `oidc`). Older peers may omit all of these fields.

## Renewal and disconnect

`POST /v1/renew` requires `Authorization: Bearer TOKEN` and a body with
`client_info`. It runs the authorizer again against the old session's tunnels,
invalidates the old token, and returns a replacement response — for an OIDC
session this reuses the identity/issuer/groups established at authentication
time; it does not re-verify an ID token or require a fresh one, since renewal
is bound to the opaque session token, not the ID token's own expiry. `POST
/v1/disconnect` needs the same header, has no body, and returns `204 No
Content` after deletion.

The server rejects expired tokens immediately and reaps expired sessions in
the background, removing their WireGuard peers, WebSocket connections,
multipath state, relay allocations, and tunnel counters. Lookup and session
count operations retain expired records until cleanup consumes them.
Authentication also reaps expired sessions before installing a replacement
peer, so delayed cleanup cannot remove the replacement's WireGuard key.

## Grant matching and the SSH/OIDC namespace

A tunnel's `allow` list is matched against the authenticated request's
*method*, never against raw strings alone: an SSH request is compared only to
fingerprint and `authorized_keys`-comment entries, and an OIDC request only to
exact-email, `@domain`, and `group:` entries. `"*"` matches either method.

This means an SSH key commented `alice@corp.com` and an OIDC identity
`alice@corp.com` can appear in the same `allow` list without one being able to
satisfy the other's grant — the SSH request is never compared against the
email-shaped entry as an email, and the OIDC request is never compared against
it as a comment. There is no code path where a party who controls one identity
can be granted access intended for the other.

A comment-based SSH grant matches the comment on the key's own
`authorized_keys` file, so it works regardless of what the client sends (the
reference client sends no comment, since a private key file carries none).
Fingerprints remain the clearer choice for SSH `allow` entries, because a
comment is a mutable annotation on a file rather than a property of the key.

## Authorizer hook additions for OIDC

The authorizer hook input (`POST` body or stdin JSON, see
[AUTHORIZATION.md](AUTHORIZATION.md)) gains:

| Field | SSH | OIDC |
| --- | --- | --- |
| `auth_method` | `"ssh"` | `"oidc"` |
| `key_fingerprint` / `key_comment` | populated | empty |
| `identity` | empty | verified email |
| `issuer` | empty | configured issuer name |
| `groups` | empty | from `groups_claim`, if configured |

## Relay registration protocol (ntwire-server ↔ ntwire-relay)

An ntwire-server behind NAT can dial out to a public `ntwire-relay` instead of
listening for inbound connections. This is a separate protocol from client
authentication above: it runs between an ntwire-server and an ntwire-relay
over the relay's `agents` HTTPS listener, and never involves the ntwire
client. See [SECURITY.md#the-relays-trust-model](SECURITY.md#the-relays-trust-model)
for the trust model — the relay is untrusted for confidentiality and
integrity, trusted only for availability.

`GET /v1/relay/control` upgrades to a long-lived WebSocket. The server sends
one JSON `RelayRegisterRequest` text message to claim a tenant name:

```json
{
  "version": 1,
  "public_key": "ssh-ed25519 AAAA... admin@laptop",
  "name": "home",
  "timestamp": "2026-07-17T12:00:00Z",
  "nonce": "base64url-random-value",
  "signature": "base64-encoded-ssh-signature"
}
```

The relay replies with `RelayRegisterResponse`:

```json
{"version": 1, "name": "home", "domain": "relay.example.com", "reflect_addr": "203.0.113.10:3480", "udp_relay_addr": "203.0.113.10:3481"}
```

or, on failure, `{"version":1,"error":"...","code":"..."}` and closes the
connection. `name` in the response is authoritative from the relay's own
`registrations` config, never an echo of the request. `reflect_addr` is the
relay's `listen.reflect` UDP address, empty when that is not configured; see
[below](#udp-address-reflection-and-v1punch) and
[RELAY.md](RELAY.md#opportunistic-direct-udp-upgrade). `udp_relay_addr` is the
relay's shared client-facing UDP address for the UDP-relay forwarding tier,
empty when `listen.udp_relay` is not configured; see
[below](#relay-mediated-udp-forwarding-and-v1udp-relay) and
[RELAY.md](RELAY.md#relay-mediated-udp-forwarding). Unlike `reflect_addr`,
a registered server acts on a non-empty `udp_relay_addr` unconditionally —
there is no `advertise_direct`-style opt-in to check first.

### Signing payload

Structured identically to `/v1/auth`'s signing payload, but with its own
domain separator, since `name` is a field `/v1/auth`'s payload does not cover:

1. Write ASCII `ntwire-relay-register-v1` followed by a zero byte.
2. Length-prefix (32-bit big-endian) and write, in order: `public_key`,
   `name`, `timestamp`, `nonce`.

A signature produced for `/v1/auth` does not verify as a relay registration,
and vice versa, even when field values overlap.

### Verification order

Timestamp within ±2 minutes of the relay's clock → fingerprint present in the
relay's `registrations` (else `unknown_key`) → signature valid (else
`bad_signature`) → nonce unseen (5-minute cache, size-capped as a backstop;
else `replayed_nonce`) → `name` matches the fingerprint's configured name
(else `relay_name_not_allowed`, a new error code). Nonce replay is checked
only after the signature verifies: consuming a nonce slot for an
unauthenticated request would let anyone who can merely reach `listen.agents`
exhaust the cache without ever presenting a valid key. A successful
registration evicts and closes any prior control
connection already registered under that name (last-writer-wins): this is
both how a duplicate claim is rejected and how a server reconnecting after a
drop replaces its own stale connection, with no separate timeout to tune.

### Data connections and `RelayOpen`

Once registered, the relay pushes a `RelayOpen` message over the control
connection for every inbound public TCP connection whose SNI resolves to that
server's tenant name:

```json
{"conn_id": "base64-random-32-bytes", "client_addr": "203.0.113.5:51422", "sni": "home.relay.example.com"}
```

The server then opens `GET /v1/relay/data?conn_id=...` — a second WebSocket,
one per inbound client connection — and the relay splices the raw TLS bytes
of that client connection into it verbatim, without ever terminating the
client's TLS session. `conn_id` is a single-use, 10-second-TTL bearer
capability minted by the relay and handed out only over the
already-authenticated control connection; it is not itself signed.

The origin ntwire-server observes the relayed connection through its normal
`net.Listener`/`http.Server.ServeTLS` path, with one difference: the
connection's `RemoteAddr()` reports `client_addr` from `RelayOpen`, not the
relay's own address, so per-source-IP rate limiting and audit logging remain
correct across a relay hop.

### Control-message dispatch: the `type`-sniff convention

`RelayOpen` above carries no `"type"` field — it predates every other message
that can arrive on this same control connection. Every message added since
(`RelayUDPAllocateRequest`/`Response`, `RelayUDPRelease`, described next) does
carry one, and the receiving side dispatches by sniffing it: a message with a
recognized `"type"` is handled as that message; a message with no `"type"`
field at all falls through and is unmarshaled as `RelayOpen`, unchanged from
today. This is the general convention for any future control-connection
message type, not just the ones this document currently describes — it lets
a relay and server mismatched by one version keep working for whichever
message shapes they both understand, rather than one side failing to parse
the connection at all.

### Relay-mediated UDP forwarding and `/v1/udp-relay`

When `listen.udp_relay` is configured, the relay also lets a registered
server allocate one UDP-relay session per connecting client over this same
control connection — the middle rung between the WebSocket fallback and the
full direct-UDP escape described next (see
[RELAY.md](RELAY.md#relay-mediated-udp-forwarding) for the design and the
anti-amplification/TURN-style permission model). The server sends
`RelayUDPAllocateRequest`:

```json
{"type": "udp_allocate", "request_id": "base64url-random-value"}
```

and the relay replies `RelayUDPAllocateResponse`, correlated by `request_id`
(the connection can carry more than one concurrent allocation in flight, one
per connecting client):

```json
{"type": "udp_allocate_reply", "request_id": "base64url-random-value", "token": "base64url-random-value", "server_addr": "203.0.113.10:20017"}
```

or, on failure (the pool is exhausted, or this tenant is already at
`limits.max_udp_relay_sessions_per_server`), an error/code pair instead of
`token`/`server_addr`: `{"type":"udp_allocate_reply","request_id":"...","error":"...","code":"udp_relay_pool_exhausted"}`
or `code: "udp_relay_tenant_at_capacity"`. `server_addr` is one of the
relay's pooled `listen.udp_relay_ports` addresses, dedicated to this session
until it is released or idle-swept.

The server then binds its own leg by sending a `FrameRelayBind` datagram (see
the frame table [below](#udp-address-reflection-and-v1punch)) carrying
`token` to `server_addr`, and resends it periodically as a keepalive — this
is the same `send-then-keepalive` shape `FramePrime` uses for the direct-UDP
upgrade, just carrying a token instead of being an empty ping. When the
server's session for a client ends, it sends `RelayUDPRelease` (one-way,
best-effort — the relay's `limits.udp_relay_idle_timeout` sweep is the
backstop if it never arrives):

```json
{"type": "udp_release", "token": "base64url-random-value"}
```

Newer relays send complete tenant-scoped `udp_stats` snapshots every 30
seconds, including an empty list when no allocations remain. A server can
discard an older cached allocation after it is absent from two consecutive
snapshots and allocate again on the client's next retry. Older relays may
omit empty snapshots; an absent report alone is not evidence of expiry.

When registration negotiates `udp-stats-chunks-v1`, the relay sends the
same snapshot as ordered `udp_stats_chunk` messages of at most 32 KiB
each. Every chunk carries `snapshot` (an increasing positive integer
within the control connection), `index` (starting at zero), `final`, and
`sessions` (the same records as in `udp_stats`). An empty snapshot is a
single final chunk with an empty list. Other control messages may
interleave between chunks. The server applies only complete snapshots,
discarding incomplete snapshots on a sequence error, the start of a newer
snapshot, or disconnect. Without the capability, upgraded relays send a
legacy snapshot when it fits and skip oversized reports. Upgrade the
relay first for deployments exceeding the legacy message limit.

`POST /v1/udp-relay` (Bearer token, same session as `/v1/wg`) is the
client-facing endpoint that triggers this allocation — empty request body
(`UDPRelayRequest`), keyed server-side by the client's WireGuard public key
so a repeat call (every retry cycle, every `/v1/renew`) is idempotent and
returns the same session rather than consuming a second one:

```json
// response
{"relay_addr": "203.0.113.10:3481", "token": "base64url-random-value"}
```

All fields empty means the tier isn't available right now — no live relay
connection, the relay doesn't offer `listen.udp_relay`, or this server
predates the feature — and the client treats that exactly like a `404` from
`/v1/punch`, not a hard error. Note that none of this allocation dance
touches raw UDP itself: the server learns its assigned port entirely over
the already-TLS-protected control connection, and the client learns
`relay_addr`/`token` entirely over the already-TLS-protected `/v1/udp-relay`
call — the first UDP datagram either side ever sends is the bind frame
itself, sent only once each already holds a token minted over TLS, which is
also why the port-restricted-NAT "who sends the first packet" ordering
concern that a naive raw-UDP-first design would have to worry about does
not apply here.

Once both the server's and the client's leg have completed a bind for the
same token, the relay forwards ordinary WireGuard datagrams between them
verbatim; a datagram for a session with only one leg bound is dropped, never
buffered.

### UDP address reflection and `/v1/punch`

When `listen.reflect` is configured, the relay also answers a minimal,
stateless UDP address-reflection protocol on that port — used by a server
with `relay.advertise_direct` enabled, and by clients connecting to one, to
learn their own NAT-mapped UDP address for the opportunistic direct-UDP
upgrade (see [RELAY.md](RELAY.md#opportunistic-direct-udp-upgrade)). This is
independent of `/v1/relay/control` and `/v1/relay/data` above: the reflector
never authenticates callers, holds no per-sender state, and never sees
WireGuard traffic.

Every datagram in this protocol shares a 5-byte header: 4 magic bytes
(`0x00 'N' 'T' 'W'`, chosen so byte 0 can never collide with a real
WireGuard packet's first byte, always 1-4) followed by a 1-byte frame type.
The reflector only ever handles two of the six defined frame types:

| Frame type | Value | Direction | Payload |
| --- | --- | --- | --- |
| `FrameReflectRequest` | `1` | caller → reflector | none |
| `FrameReflectResponse` | `2` | reflector → caller | the caller's observed `ip:port`, as text |
| `FramePrime` | `3` | peer → peer, direct | none; a NAT-priming ping, never sent to the reflector |
| `FrameRelayBind` | `4` | server/client → relay | the session `token` |
| `FrameRelayBindAck` | `5` | relay → server/client | none; sent only for a bind with a valid, live token |
| `FrameNativeWireGuardAssociate` | `6` | server → relay's native-WireGuard listener | an opaque, relay-minted association token; see [RELAY.md](RELAY.md#native-wireguard-udp-endpoints) |

`FrameNativeWireGuardAssociate` is sent to a different socket than the other
five (the relay's per-tenant `native_wireguard.listen` port, not
`listen.reflect`/`listen.udp_relay`), which is what lets it safely reuse value
`6` — `pkg/wstransport/multipath.go` separately defines `FramePathProbe` as
value `6` too, for the unrelated multipath candidate-health protocol, which is
demultiplexed on the WireGuard data-plane bind instead. The two never appear
on the same socket today, but they are the same byte in the same
magic-prefixed control-frame format, so this is a fragile invariant to
maintain by convention rather than by construction.

Multipath peers that negotiate `path-mtu-v1` additionally use frame `9`
(`FramePathMTUProbe`) and frame `10` (`FramePathMTUAck`) on an already
registered candidate. A probe contains a random 12-byte nonce, its requested
UDP payload size, and zero padding so the complete control datagram is exactly
1200, 1400, or 1500 bytes. The receiver returns only the nonce and requested
size, so the exchange cannot amplify traffic. Both ends probe UDP candidates
independently only after the ordinary UDP health probe succeeds and cache the largest matching
ack as diagnostic `datagram_mtu` path status. No packet sizing is changed by
this version of the feature: WireGuard continues to use a 1420-byte tunnel
MTU. This is diagnostic probing, not automatic path-MTU
adaptation, and does not guarantee that a path supports every tunnel packet.

By default, MTU discovery has no timeout/retry for an unanswered size probe.
A lost probe or acknowledgement can therefore leave discovery incomplete for
that candidate even while ordinary health probes succeed. Replacing a server
candidate with a different endpoint clears its outstanding probes and MTU
completion state; refreshing the same endpoint retains that state. Automatic
MTU adaptation remains unimplemented.

**Opt-in MTU-aware probing** (client `--mtu-aware`, server
`transport.mtu_aware`; each side decides for its own probes) uses the same
frames, so it needs no new capability: any `path-mtu-v1` peer already answers
any target from 1200 to 1500 bytes. An MTU-aware side:

- probes 1200, 1400 (when below the required size), the **required** size, and
  1500, where required = that side's tunnel MTU + 32 bytes of WireGuard
  transport overhead (1452 for the default 1420; a client can lower its tunnel
  MTU with `--tunnel-mtu`);
- waits 2 seconds for each acknowledgement and sends a step at most 3 times;
- reports `mtu_state` on the candidate: `probing`, then `ok` once the required
  size is acknowledged, or `limited` when a step at or below the required size
  exhausts its retries;
- ranks a `limited` candidate after other healthy candidates when a
  replacement primary must be chosen. A healthy incumbent is never moved
  because of its MTU state, and a forced path is still honored.

Re-registering a candidate with a new endpoint restarts its MTU-aware ladder.

A client that lowered its tunnel MTU reports it in the optional, unsigned
`tunnel_mtu` field of its `/v1/auth` or `/v1/auth/oidc` request (omitted when
the default 1420 is used). An MTU-aware server then derives that peer's
required size from the smaller of the two tunnel MTUs (for example 1372 for
1340), so the server agrees with the client about whether a path is `ok`.
Values outside 1280 up to the server's own tunnel MTU are ignored. The field
can only lower the requirement for the caller's own peer, which is why it is
not part of the signed payload. The server's netstack keeps its 1420 MTU:
TCP through the tunnel follows the client's smaller MSS, but a non-TCP
datagram from a target that is larger than the client's tunnel MTU can still
be dropped on such a path.

Frame `11` is reserved for the retired receive-triggered payload-acknowledgement
experiment and current peers neither emit nor accept it. Direct and relay E2E
testing showed that replying to real payload from inside the receive path could
starve the WebSocket return path. Current v3 health control is therefore
periodic, asynchronous, and bounded; no receive callback waits for a control
write. A future payload-progress signal must also be periodic and out of band
before frame `11` can be assigned new semantics.

A caller (server or client) sends `FrameReflectRequest` to `reflect_addr`
and gets back `FrameReflectResponse` with its own address as the relay
observed it. Once both sides of a connection know each other's candidate —
exchanged via the ordinary, already-authenticated client↔server channel
below, not through the relay — they send a short burst of `FramePrime`
frames directly to each other before attempting a real WireGuard handshake,
to open both NAT mappings first.

`FrameRelayBind`/`FrameRelayBindAck` belong to the UDP-relay forwarding tier
described [above](#relay-mediated-udp-forwarding-and-v1udp-relay), not the
reflector — they carry a session token rather than being addressed by the
reflector's request/response shape, and each is sent to one of the tier's
own sockets (`listen.udp_relay` from the client, or the session's own pooled
`listen.udp_relay_ports` address from the server), never to `reflect_addr`.

`POST /v1/punch` (Bearer token, same session as `/v1/wg`) is the
client↔server exchange that carries those candidates:

```json
// request
{"client_addr": "203.0.113.5:51422"}
// response
{"server_addr": "198.51.100.7:51820", "relay_reflect_addr": "203.0.113.10:3480"}
```

An active-active relay server may additionally return `candidates`, an
ordered array of `{ "server_addr", "relay_reflect_addr" }` pairs. Each pair
must be used together: a symmetric NAT can give the server a different public
mapping for different relay reflectors. The scalar fields remain the first
pair for backwards compatibility.

`client_addr` is empty on a client's first call, made only to learn
`relay_reflect_addr`; it self-reflects off that address and calls again with
`client_addr` filled in. `server_addr` is the server's own most recently
self-reflected candidate, empty if it has none yet. A server without
`relay.advertise_direct` enabled (or predating this feature) answers `404`
to `/v1/punch` entirely.

For a direct server that advertises both UDP and WSS, the client reflects its
UDP source address from the server and submits it over the authenticated
control plane instead:

```json
{"address": "203.0.113.5:51422"}
```

`POST /v1/transport/direct` returns `204 No Content` after parsing and
registering the candidate for that session's WireGuard public key. The server
and client probe it before either scheduler selects it; WSS stays active as a
candidate throughout. The endpoint returns `409 Conflict` when multipath was
not negotiated.

### Opt-in client-led promotion (`path-promote-v1`, experimental)

v3 never leaves a healthy incumbent on its own, so a session that bootstraps
on WSS normally stays on WSS while it is healthy. `path-promote-v1` is an
optional transport capability that changes this, and only for sessions where
**both** sides opt in: a client offers it only with `--promote`, and a server
returns it in `transport_capabilities` only when `transport.promotion: true`.
Without it, behavior is exactly the sticky, failure-driven v3 described above.

Only the client decides, so the two directions cannot drift apart:

1. Once per probe interval the client looks for a non-WSS candidate that is
   healthy, has passed its last 15 consecutive probes, is not MTU-`limited`
   (and is MTU-`ok` when the client is MTU-aware), and is clearly better than
   the healthy incumbent: a higher path rank (`direct-udp` > `udp-relay` >
   `wss`), or the same rank with an RTT at least 25% and 15 ms lower. Nothing
   is promoted while a transport is forced, or within 60 seconds of the last
   non-initial switch.
2. The client sends:

   ```json
   {"path": "direct-udp"}
   ```

   to `POST /v1/transport/primary` with the session bearer token.
3. The server accepts only a path registered for that session's own WireGuard
   peer that is also healthy by the **server's** own probes, is not
   MTU-`limited`, and is not overridden by a healthy `transport.force`. It then
   commits it as the peer's primary and returns `204 No Content`. Otherwise it
   returns `409 Conflict` (unknown, unhealthy, limited, or forced), `400` for
   an invalid path, `429` for more than one attempt per session in 10 seconds,
   and `404` when promotion is not enabled or not negotiated.
4. Only after a `204` does the client commit the same primary locally. Both
   sides record a `promoted` switch event.

Afterwards selection is sticky and failure-driven again; demotion still
happens only on carrier failure or missed probes. If a promoted path fails
within 5 minutes, or a promotion is rejected, the client doubles the required
qualifying probes (up to about 10 minutes) before trying again. A reconnect
starts fresh on WSS.

### Peer ownership and relay PAC metadata

WireGuard public keys are compared by their canonical decoded 32-byte value.
A live dynamic peer may be replaced only by the same authentication method,
identity and OIDC issuer; keys configured for native peers cannot be claimed by
dynamic authentication. Rejected claims preserve the existing session.

Relay registration SOCKS target names must be nonempty and unique within that
tenant, ports must be in range, and a supplied tunnel IP must be a concrete IP.
Shared relay PAC requests select their namespace with `tenant`; ambiguous legacy
requests return 404. Existing PAC platform aliases remain available.

## WSS carrier backpressure

Each WebSocket carrier has a bounded outbound queue and a single writer. When
a peer stops draining, excess WireGuard datagrams are dropped locally (counted
in `Bind.Dropped`) instead of blocking the shared WireGuard device. A write
timeout or sustained overflow closes/fails the carrier and, with multipath,
moves the primary to another healthy path. No wire format change.

### Authenticated destination binding

A native SOCKS tunnel with `socks.allow_destination_binding: true` advertises `egress_destination_bind_v1: true` in the affected authenticated tunnel grant. The public Smart Proxy listener continues accepting standard SOCKS5 and HTTP. Direct routing and numeric ASN selection add no wire traffic to ordinary tunneled CONNECT. An attachment publisher relays the optional `destination_binding` capability in its grant snapshot.

On a capable virtual TCP stream, the client negotiates SOCKS5 and sends private command `0x80` with the original domain-form hostname and port. The server independently resolves and authorizes it under the current grant. A normal successful SOCKS5 reply is followed by one byte of count and up to eight 16-byte addresses in offer order. IPv4 is encoded in IPv4-mapped form. The client sends one zero-based selection byte on that same stream. After checking the grant and destination policy again, the server dials that exact address and emits the final SOCKS5 reply. Application bytes start after the final success reply. An abandoned, expired, or invalid selection closes the stream without a destination connection. Offers are single-use. The extension does not apply to transparent or chained SOCKS, or to SOCKS UDP destination binding.

The authenticated local attachment protocol supports an optional `offer_destination` operation. Its initial success includes the bounded addresses, followed by one selected address frame and the final response on the same TLS stream. Unknown capabilities leave ordinary egress available. A client that requires hostname ASN binding fails that classification when support is missing.

## Adaptive carrier pilot

`pkg/wstransport.AdaptiveBind` is the isolated data path for the adaptive
carrier experiment. It accepts only locally qualified routes. A physical
source is scoped to its carrier socket group. An alternate UDP listener uses
a separate socket group. An authenticated WebSocket path is pinned to one
connection instance, so reconnecting with the same session label requires a
new qualification. The WireGuard device sees one stable lane endpoint
throughout a switch.

The local controller commits one outbound route against the lane's current
epoch. The previous route may receive for up to two seconds, within its
qualification lifetime. Closing the bind discards physical qualifications
and advances the epoch. Reopening preserves the logical lane handle.
An already admitted send is retired before a new socket generation opens.

### Negotiation and attachment

An opted-in client can offer `adaptive-carrier-v1` alongside legacy
capabilities. An opted-in server selects it only over TLS and when it can
satisfy the requested transport restrictions. The response selects the
adaptive capability and omits the legacy UDP and WebSocket endpoints and
legacy multipath flags. It includes an `adaptive` object with `parent_id`,
`anchor_lane_id`, `auth_generation` (initially 1), and `path_epoch`
(initially 0). The identifiers are opaque 128-bit base64url strings without
padding. Ordinary and official WireGuard clients keep their existing
negotiation and device. The pilot shares a separate userspace WireGuard
device among up to 128 adaptive peers. Each parent starts with one pinned
anchor peer.

When both ends support `adaptive-mtu-v1`, the adaptive object includes
`tunnel_mtu` in the range 1,280–1,420. Both ends configure that value before
opening the lane and keep it through renewal. A server configured with a
reduced adaptive MTU uses legacy WireGuard for clients without the capability
or with a conflicting explicit MTU, subject to required capabilities.

The authenticated candidate response repeats the adaptive object fields at
the top level and includes `candidates` and, once attached,
`selected_candidate_id`. The pilot offers `wss` and may also offer `direct-udp` and `quic-datagram`. The client
uses the authenticated epoch for its first attach and fetches current
candidate state before redial. An attach
request carries `request_id` (a canonical 128-bit base64url ID),
`auth_generation`, `expected_path_epoch`, and `candidate_id`. The server
accepts one JSON object up to 8 KiB with no unknown fields. A successful
response supplies `attach_ticket`, `expires_in_ms`, and `datagram_max`.
Tickets expire after 15 seconds or at session expiry, whichever comes first.
The same request reuses an available ticket. A pending ticket, burst rate,
or exhausted 32-request budget can return `429`. The server retains
request IDs for 60 seconds within a generation. Stale generation or path
epoch and consumed request IDs return `409`, invalid or expired credentials
return `401`, and unavailable lane or candidate IDs return `404`.

The WebSocket upgrade presents the bearer and ticket in headers. It cannot
be redirected by the ntwire client. The server consumes the ticket once and
checks the current session generation again after the upgrade and before
publishing the replacement path. Each binary message carries one complete
WireGuard datagram up to 1,500 bytes. A replacement increments the path
epoch and pins the lane to the new WebSocket incarnation. Renewal rotates
the bearer and authorization generation, invalidates pending tickets, and
extends the current route without replacing the WireGuard peer. Disconnect,
expiration, and policy revocation remove the peer and cancel its forwarding
lifetime.

### Multi-lane pilot

An adaptive client can offer `multilane-v1`. The server binds it to the
parent when the configured cap allows child peers, returns `max_lanes`
in the adaptive object, and preserves it through ordinary renewal. The cap
includes the anchor and is at most eight. A child inherits the parent's
tunnel grants, policies, bearer, and expiration. Its descriptor contains
the adaptive object, `tunnel_ip`, `server_tunnel_ip`, `server_public_key`,
`ttl_seconds`, and `state`. Inside a child descriptor, `child: true`
identifies the child and the existing `anchor_lane_id` field carries its
lane identifier. The list response includes `parent_id`,
`auth_generation`, and the `lanes` list.

The separate optional `lane-carriers-v1` capability allows eligible
child peers to use the parent's negotiated native UDP, alternate UDP or
QUIC DATAGRAM candidates. It requires `multilane-v1`, adaptive primary
selection, and an eligible datagram carrier. The parent response echoes
`lane_carriers: true`. Child descriptors carry eligible endpoint fields
and no new parent capability. Without this extension, clients keep the
existing WSS and negotiated relay behavior for children. UDP proofs and
QUIC attach tickets authorize an individual lane and generation. Reusing
the parent's path proof or a sibling's ticket cannot qualify a child.

Create and delete accept a single JSON object up to 4 KiB with no unknown
fields. Both require a canonical `request_id` and the current
`auth_generation`. Only creation includes `wireguard_public_key`.
Successful creation returns the descriptor with HTTP 200. An exact retry
can retrieve it during the bounded one-minute request history. Retirement
returns HTTP 204, including retries with the same ID during that window.
Stale or conflicting operations return HTTP 409. Invalid credentials
return HTTP 401, and a lane outside the authenticated parent returns HTTP
404. Quota or request-budget exhaustion returns HTTP 429. The anchor
remains part of the parent lifetime.

The client normally completes the ticket exchange on a child-specific
WebSocket. An eligible QUIC child can bootstrap through its own QUIC
attach if the upgrade is unavailable. The client proves peer ownership
with an ordinary WireGuard handshake. The
descriptor progresses through `creating`, `qualifying`, and `ready`.
The server reaps unconfirmed children. The client stops admissions when
a child starts draining and sends DELETE after its last flow lease closes.
Session revocation removes the anchor and all children. Renewal keeps the
peers when the current grants are unchanged and invalidates older control
requests. Changes to effective grants can close existing flows for the
parent.

### Adaptive relay discovery

The optional `adaptive-relay-catalog-v1` capability identifies the read-only
relay catalog on an adaptive server with a configured relay pool. The
server echoes `relay_catalog: true` in the negotiated adaptive object.
Child lanes inherit this capability through their parent.

`GET /v1/transport/lanes/{lane}/relay-candidates` requires TLS and the
current parent bearer. It returns `lane_id`, `auth_generation`,
`expires_in_ms`, and a `candidates` array with up to eight opaque
128-bit identifiers. Entries come from configured live registrations
that offer UDP relay service, in pool order. A snapshot can be reused
for up to 15 seconds within the same lane and authorization generation.
Registration changes replace the snapshot. Renewal rotates the bearer
and retires the previous identifiers. The empty catalog expires in
zero milliseconds.

The response is private and uses `Cache-Control: no-store`. The endpoint
returns 401 for missing TLS or invalid credentials and 404 for an
unowned lane or a session without the capability. The catalog contains
only candidate IDs. Qualification, allocation, and promotion have
separate authorization boundaries.

### Adaptive relay UDP qualification

`adaptive-relay-udp-v1` requires relay discovery and the server's
`relay.adaptive_udp` opt-in. The negotiated adaptive object carries
`relay_udp: true` on the parent and its child lanes. Both operations
below require TLS, the current parent bearer, the current authorization
generation and the lane's current path epoch.

`POST /v1/transport/lanes/{lane}/relay/prepare` takes the carrier
attach request with a live relay catalog ID in `candidate_id`. The
existing WireGuard peer must have authenticated within the last three
minutes. The server allocates on that relay's current registered control
connection. The reply contains `relay_addr` and an opaque `bind_token`,
along with the UDP offer fields `offer_id`, `proof_key`, `datagram_max`
and `expires_in_ms`. The offer ID differs from the catalog ID. Repeating
the same request returns the pending proof credential. A competing
allocation receives 429. Stale authorization, epoch, or registration
receives 409, and relay allocation failure receives 503.

The client binds its leg with the existing `FrameRelayBind`. The
server binds its leg on a separate adaptive UDP socket and admits
proofs only from that allocation's server-facing tuple. The ordinary
full-size bidirectional UDP proof rides inside the token-bound relay.
The proof key expires with the offer and the bind token applies to the
relay allocation. Keep both credentials out of diagnostics.

After proof, `POST /v1/transport/lanes/{lane}/relay/qualify` repeats the
prepare request and returns the UDP qualification status. Its
`candidate_id` is the offer ID and the qualification lasts up to
30 seconds. This installs a standby route. Expiry, renewal, revocation,
lane removal and registration loss retire provisional allocations.
The server permits one allocation per lane and 32 pending or active
allocations in total.

`relay-performance-v1` builds on relay selection and adaptive forwarding
feedback. The server echoes `relay_performance: true` only after the
client offers the capability and the operator enables performance
routing. The catalog adds a `members` array parallel to `candidates`.
The entries identify the current registered members with opaque
128-bit values for lane-local candidate rotation. Prepare still takes
the scoped catalog ID. Member IDs convey no allocation authority.

With the capability, a lane may hold up to two allocations on distinct
configured relay members and distinct client-facing UDP tuples. Each
allocation has its own proof key, path ID, token, quota reservation and
registration lifetime. A third pending or active allocation, or a
full member budget, receives 429. A second allocation on an already
attached member or client-facing tuple receives 409. Generation, epoch
and registration checks also apply to both paths. A lane commits one
primary. Demotion keeps the old qualified path for up to 30 seconds so
the client can restore it after an inconclusive trial. Renewal preserves
only the selected live allocation and invalidates pending and standby
state. A lost relay registration can recover via a qualified WebSocket
or, when that socket is unavailable, via the lane's qualified relay
standby. The client reconciles the server's authenticated selection.

The relay still uses the original registration, allocation, bind and
UDP forwarding wire formats. A server can use a mixed relay fleet
with those operations. Clients without the optional capability retain
the original one-allocation behavior.

`adaptive-relay-select-v1` extends the coordinated `/primary` operation
to a qualified relay offer ID. It requires `adaptive-relay-udp-v1` and
`adaptive-path-select-v1`. Selection checks that the registration and
qualification are still live. The selected lease lasts through the
current session expiry and can follow an authenticated renewal on the
same registration. Both legs refresh their binding, and revocation
retires the lease. A lost registration returns the server to its
qualified WebSocket when available. The client rechecks the selected
path through authenticated control and reconciles the same lane.

One client worker per parent qualifies relay standbys for its lanes
after nonempty encrypted WireGuard traffic. It uses the existing
coordinated selection for WebSocket failure recovery. Clients with
performance feedback can also try a qualified relay on the anchor lane
while a direct WebSocket or QUIC path is healthy. The comparison uses
fresh delivery windows and small ICMP echoes addressed to the server's
tunnel IP through the same WireGuard peer. These echoes need no new wire
message or target connection. Relay bind acknowledgements measure only
reachability to the relay.

### Forwarding feedback

Both adaptive participants can negotiate `adaptive-performance-v1`.
The authenticated adaptive object carries `performance: true`. The
lane's `/performance` resource requires the current bearer over TLS.
It returns the authorization generation, committed primary and path
epoch, elapsed microseconds since lane creation, bytes received at the
server forwarding boundary, and bytes that boundary offered toward the
client. The response aggregates only the currently granted tunnels and
includes protocol framing where applicable. It carries no destination
names, tunnel names, addresses, or per-flow identifiers.
An anchor that negotiated `multilane-v1` and uses WSS may also report
`wss_backlogged: true` for a live pressured server send queue. Missing
or false means there is no such pressure signal in that response.

The server accepts at most one request per second per lane and returns
`429` with a one-second retry interval when throttled. A path change
during the snapshot returns `409`. Responses use `Cache-Control: no-store`.
Missing negotiation, unknown lanes, and revoked credentials use the
existing lane admission checks.

The client polls every five seconds during sustained traffic and pairs
peer counters with local forwarding counters. It discards windows with
a changed path, authorization generation, counter reset, or inconsistent
elapsed time. Completed windows may survive bearer rotation when the
forwarding grants are unchanged. A direction with no offered bytes is
omitted. Feedback values grant no tunnel or destination access.

The automatic WSS lane pilot takes another lane's feedback only during
its trial. It combines counters for the same authenticated parent and
discards measurement windows across a path, generation, or lane set
change. The comparisons use total delivery at both forwarding
boundaries. Each underlying congestion controller still governs its
own socket on the shared link.

### Coordinated stream carrier selection

A QUIC-capable adaptive session can also negotiate
`adaptive-path-select-v1`. The authenticated adaptive object then carries
`path_select: true`. Either qualified stream carrier can be selected
with `PUT /v1/transport/lanes/{lane_id}/primary` over the same HTTPS
control connection. It uses the attach operation's strictly decoded
JSON envelope and shared 32-request replay budget. Only `wss` and
`quic-datagram` are eligible for this operation.

The client opens a receive-only window of at most two seconds for the
qualified candidate before sending the request. The server compares the
bearer generation and expected path epoch with its live state. It
commits a live qualified route and returns `selected_candidate_id` and
`path_epoch`. The old route remains available for receive for up to two
seconds. The client confirms the server's committed epoch before sending
over the new route. If the reply is lost, the client can confirm the
selection with the authenticated candidate resource within its
six-second control budget, even after receive overlap expires.

The most recent identical successful request can return its previous
result while that result is current. Reusing a request ID with different
fields fails. Invalid credentials return `401`, unavailable or
unnegotiated resources return `404`, and stale state or unqualified
paths return `409`. The request budget can return `429`. Renewal
fences old requests. Selection changes the carrier for the existing
WireGuard peer and preserves its authorization.

Adaptive clients with negotiated feedback and selection can trial a
qualified WSS or QUIC alternate under sustained demand. The measurement
worker owns the decision. It waits for a stable incumbent, compares
delivery at similar offered load, and keeps the candidate only when
the confidence and improvement gates pass. It attempts to restore
the incumbent if demand ends, evidence is inconclusive, or the
improvement is too small. Each trial shares the lane's existing
traffic and control request budgets.

An observed WSS disconnect can trigger immediate selection of a
qualified QUIC standby through the same authenticated operation.
Recovery still requires a reachable HTTPS control origin and follows
the existing lane and epoch checks. A returning WebSocket can attach
as a standby after recovery. If QUIC qualification fails transiently or a
standby is lost, a client with sustained forwarding demand can qualify
an authorized QUIC standby again. One worker owns qualification and
spaces retries with jittered backoff. Idle lanes do not retry. An
explicit authorization denial stops retrying. Peers that did not
negotiate coordinated selection use their existing recovery behavior.

### HTTP carrier bootstrap

`http2-carrier-v1` and `masque-carrier-v1` are independent optional extensions
of `adaptive-carrier-v1`. The negotiated anchor advertises
`http2_carrier: true` and/or `h3_carrier` as an IP address and port.
HTTP/3 requires the adaptive MTU extension. The corresponding candidate
IDs are `http2-framed` and `h3-connect-udp`. Retain the lane's existing
key, tunnel address and grants. A client tries these candidates when the
WSS upgrade is unavailable and an earlier permitted bootstrap option
fails without a denial. New endpoints do not negotiate with child or
native peers.

Request the selected candidate through the existing authenticated
`/v1/transport/lanes/{lane}/attach` operation with the current generation,
epoch and request ID. The server returns a 15-second one-use ticket that
expires earlier if the session does. Each HTTP candidate has a separate
pending ticket slot. Both compete for one live attachment on the lane.
The server rechecks the owner, generation and epoch when installing the
route. Renewal clears pending tickets and extends a live route. Revocation
removes the receive binding and closes the carrier.

- HTTP/2 uses `POST /v1/transport/lanes/{lane}/http2` on the verified HTTPS
  origin with the current bearer, `X-Ntwire-Attach-Ticket`, and
  `Content-Type: application/vnd.ntwire.wg-datagrams`. TLS must negotiate
  `h2`. A 200 reply with the same media type starts a full-duplex stream.
  Each direction uses a big-endian 16-bit length followed by one full
  encrypted WireGuard datagram. Length is 1–1,500 bytes, checked before
  allocation. Partial records, empty lengths and oversized lengths close
  the attachment. Writes are bounded and use the existing packet queue limits.
- HTTP/3 uses RFC 9298 Extended CONNECT with `:protocol=connect-udp`,
  `Capsule-Protocol: ?1`, and the exact target
  `/.well-known/masque/udp/wireguard.invalid/51820/`. This reserved target
  maps to the authorized lane on the local adaptive bind. The server
  performs no DNS lookup or UDP target dial. Send the lane ID in
  `Ntwire-Carrier-Lane` and the one-use ticket in `X-Ntwire-Attach-Ticket`.
  Use one request per verified TLS connection and discard unregistered
  datagram contexts. After the 200 response, send one encrypted-size
  probe containing the SHA-256 digest of the ticket followed by zero
  padding. The server bounds the probe to the lane's maximum ciphertext
  length and echoes it once. The client checks an exact match before
  admitting WireGuard traffic. Context ID zero prefixes every HTTP
  Datagram. Capsule-only paths are outside this pilot. Early data is
  disabled. [HTTP Datagrams](https://www.rfc-editor.org/rfc/rfc9297.html)
  · [CONNECT-UDP](https://www.rfc-editor.org/rfc/rfc9298.html)

Ordinary WireGuard authenticates all application datagrams. The HTTP
carriers are startup alternatives and use the existing lane lifetime.
The existing multipath wire formats and the Apple Network Relay
application gateway retain their separate contracts.

### QUIC DATAGRAM carrier

The optional `quic-datagram-v1` capability requires an adaptive session
with an agreed tunnel MTU. The authenticated adaptive object includes
`quic_udp` with the dedicated literal address and port. The client
attempts WSS first. An opted-in client that can use direct UDP can
qualify QUIC in the background if WSS opens. When the WSS upgrade is
unavailable, it can instead qualify QUIC before admitting application
flows, including when the server has yet to commit a primary path.
A WSS authentication or authorization denial aborts startup.

The client fetches the authoritative candidate state and requests an
attach ticket for `quic-datagram` using the current bearer, generation,
and server path epoch. Once QUIC is committed, a returning WSS carrier
can attach as a standby. WebSocket retries reuse the attach request ID
within its generation and epoch. A returning standby can replace a stale
pending ticket by requesting one for the current epoch.

The connection uses TLS 1.3 and ALPN `ntwire-wg-dgram/1`. The client uses
its established HTTPS certificate trust configuration and server name.
The server uses its configured TLS certificate manager and requires QUIC
source-address validation for new unvalidated clients. Attach and
application data require completed handshake and DATAGRAM negotiation in
both directions. Each connection has one client-opened bidirectional
control stream with a bounded receive window. The QUIC configuration
disables 0-RTT. The attach exchange has these fixed-size records.

| Direction / channel | Bytes | Fields |
|---|---:|---|
| Client → server / control | 81 | Version byte 1, lane ID (16 raw bytes), single-use attach ticket (32 raw bytes), client nonce (32 bytes) |
| Server → client / control | 35 | Ready byte 1, maximum encrypted datagram length (big-endian u16), server nonce (32 bytes) |
| Client → server / DATAGRAM | Negotiated maximum | Client nonce followed by zeroes |
| Server → client / DATAGRAM | Negotiated maximum | Server nonce followed by zeroes |
| Client → server / control | 32 | Server nonce confirmation |
| Server → client / control | 1 | Committed byte 2 or qualified standby byte 3, then stream FIN |

The server validates the ticket before sending its proof. It checks the
current session, bearer generation and expected path epoch before
publishing the route. With `adaptive-path-select-v1` and an existing
primary, byte 3 denotes a standby. A trial can select it through the
coordinated operation. Cold startup and peers without the extension use
byte 2 and commit during the proof exchange. The client publishes the
route after verifying the result and checking the local generation
and epoch. Failure during attach closes the QUIC connection. Active carrier failure retires
that connection's route and reselects an available qualified WSS standby.
Renewal keeps a committed QUIC path and invalidates pending tickets.
Disconnect and revocation close the associated QUIC connection and
remove its WireGuard peer.

The size proof must fit the maximum complete ciphertext produced at the
fixed lane MTU in both directions. That is 1,312 bytes for a 1,280-byte
lane or 1,452 bytes for a 1,420-byte lane. QUIC's connection MTU discovery
can limit the payload below these values. After commit, one RFC 9221
DATAGRAM payload holds one complete encrypted WireGuard datagram.
WireGuard uses its normal authentication and replay checks. The pilot
limits each carrier to one lane. Sustained performance scoring is
a separate rollout gate. [QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221.html)

### Direct UDP proof

The experimental proof codec carries a reachability challenge. The
candidate owner provisions a separate 32-byte proof key and a scope with
parent, lane, and candidate identifiers, an authentication generation, and
an expected path epoch. The proof codec uses the following layout.

| Bytes | Field |
|---|---|
| 4 | ASCII `NTA` followed by version byte 1 |
| 1 | Operation with probe 1 or ACK 2 |
| 1 | Direction with upload 1 or download 2 |
| 16 | Candidate identifier |
| 16 | Challenge nonce |
| 2 | Big-endian challenged datagram size |
| Variable | Authenticated zero padding on a probe |
| 16 | First 16 bytes of HMAC-SHA-256 |

A probe occupies exactly the challenged UDP payload size, from 64 through
1,500 bytes. An ACK occupies exactly 56 bytes and echoes the size field.
The MAC covers the domain string `ntwire/adaptive-carrier/proof-v1`
followed by a zero byte, the 16-byte parent and lane identifiers, the
big-endian 64-bit generation and epoch, and all frame bytes before the tag.
The sender accepts at most one correct ACK within five seconds from the
same observed local port and remote address and port. Verification includes
the nonce, challenged size, and direction. Loss or elapsed time provide
measurement input to the controller.

`adaptive-udp-v1` is an optional capability within `adaptive-carrier-v1`.
A server with a dedicated adaptive UDP listener includes its configured
literal `direct_udp` address in the authenticated adaptive object. A client
with a compatible address family and direct-routing policy may qualify that
candidate after it observes application demand. Direct UDP qualification alone leaves the primary selection in place.

On both sides opting into `adaptive-udp-alt-v1`, the authenticated response
adds `alternate_udp`, a different port on the primary listener's advertised
IP. It requires `adaptive-udp-select-v1`. The candidates response lists
`alternate-udp` alongside `direct-udp`. The alternate owns a separate
UDP socket, proof registry and qualified endpoint. Older adaptive peers
receive only the direct candidate.

Both UDP operations use the attach request body with `candidate_id` set to
`direct-udp` or the negotiated `alternate-udp`. Prepare requires a recent completed WireGuard handshake on the
existing lane as proof of peer key possession. The response includes a
random `offer_id`, a separate 32-byte `proof_key` (base64url without padding),
`datagram_max` and `expires_in_ms`. At most one offer per lane is live for up
to 15 seconds. The server shares the lane's bounded HTTPS replay window with
WebSocket attachment requests. Retries of a pending request return the same
offer. The client and server bind proofs to the authenticated generation and
path epoch.

The first full-size upload probe returns its shorter ACK. A second upload
probe with a distinct nonce from the same observed tuple returns a full-size
server download challenge instead of an ACK. The client's short download ACK
completes the proof. This exchange bounds each UDP reply by the size of the
request that triggered it. The dedicated sockets disable IP fragmentation.
The pilot proves the whole ciphertext datagram in each direction. It tests
1,452 bytes at the default 1,420-byte WireGuard MTU and 1,312 bytes at a
negotiated 1,280-byte tunnel MTU.

Qualify checks the same request ID, current generation and epoch, both UDP
directions, and the size. It returns `candidate_id`, `datagram_max` and
`expires_in_ms`. The standby expires after 30 seconds or at session expiry,
whichever comes first. Only the selected carrier and its bounded receive
overlap can deliver application datagrams. Renewal invalidates pending
offers and standby proofs. Legacy relay paths keep their existing opaque
packet forwarding protocol.

The versioned managed authentication paths are `POST /v1/auth/pq/ssh` and `POST /v1/auth/pq/oidc`. A separately pinned origin can serve them through `/v1/security/channel`. See [transcript binding, peer derivation and renewal](POST-QUANTUM-SECURITY.md#where-the-secret-originates).
