# Native WireGuard peers

Official WireGuard peers can use the optional Linux kernel backend with their existing configuration. Backend changes take effect at server restart. Preserve the server's WireGuard key, native peer public keys and addresses so clients can reconnect with the same profiles. [Linux acceleration](LINUX-ACCELERATION.md)

ntwire can admit an unmodified official WireGuard client into the same WireGuard backend used by authenticated ntwire clients. Native peers do not call `/v1/auth`, have no ntwire session or TTL, and are removed only by configuration or reload.

This whole mechanism is for one specific case: a device that must use the *official* WireGuard app rather than `ntwire`. Whenever the `ntwire` client is an option, prefer it — it needs no WireGuard key management at all and gets session auth, per-tunnel grants, TTLs, and revocation that a static native peer does not have. See [CONNECTING.md](CONNECTING.md) for a side-by-side of both paths.

```yaml
network:
  tunnel_cidr: 100.64.0.0/16
  wireguard_private_key_file: /etc/ntwire/wireguard.key
native_wireguard:
  enabled: true
  peers:
    - name: iphone
      public_key: "BASE64_WIREGUARD_PUBLIC_KEY"
      tunnel_ip: 100.64.0.10
      tunnels: [reports]
      destination_policy: mobile
```

`wireguard_private_key_file` is created mode `0600` when absent and keeps the server public key stable across restart. Keep it outside source control. Client private keys are generated and retained by the client/operator, never in ordinary server configuration — `wg genkey`/`wg pubkey`, an official app's own key generation on first tunnel creation, or `ntwire-server -generate-wireguard-key path` (a convenience wrapper with no server-config side effect, so the private key never has to touch `wireguard-tools`) all produce an equally valid pair; see [CONNECTING.md](CONNECTING.md#generating-a-wireguard-key-pair-for-an-official-client).

```ini
[Interface]
PrivateKey = <client private key>
Address = 100.64.0.10/32
DNS = 100.64.0.1

[Peer]
PublicKey = <server public key>
Endpoint = vpn.example.com:51820
AllowedIPs = 100.64.0.0/16
PersistentKeepalive = 25
```

Use the narrow netstack/service range required by ntwire; `AllowedIPs` is WireGuard cryptographic routing, not an ntwire destination authorization rule. Do not use `0.0.0.0/0` or `::/0` unless full routing is explicitly intended. iOS, macOS, Windows, Android, and Linux official clients import this ordinary profile.

### Printing client configuration & QR code

To generate the ready-to-use client profile or a scannable QR code directly from your `ntwire-server` configuration:

```sh
# Print both the .conf configuration and a terminal QR code
ntwire-server -config ntwire.yaml -print-wireguard-config

# Print only the .conf file (for redirecting to a file)
ntwire-server -config ntwire.yaml -print-wireguard-conf > client.conf

# Print only the QR code (for quick mobile app scanning)
ntwire-server -config ntwire.yaml -print-wireguard-qr

# Generate configuration for a specific peer
ntwire-server -config ntwire.yaml -print-wireguard-config -wireguard-peer iphone

# From a running Docker container (e.g. ntwire-server):
docker exec -it ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr
docker exec -it ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr -wireguard-peer iphone
docker exec ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-conf > client.conf

# Or via Docker Compose:
docker compose -f deploy/docker/docker-compose.yml exec -it ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr

# Or via Kubernetes (kubectl):
kubectl exec -it deployment/ntwire-server -- /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr
kubectl exec -it deployment/ntwire-server -- /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr -wireguard-peer iphone
kubectl exec deployment/ntwire-server -- /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-conf > client.conf
```

To produce a profile or QR code that connects:

1. Set `network.wireguard_private_key_file` to a persistent path and restart `ntwire-server`, which creates the key if the file does not exist. The user printing the QR code must be able to read it.
2. Set `network.advertised_endpoint` to the `host:port` clients can reach over UDP. With `relay.enabled`, leave it empty; the endpoint is derived from the relay settings.
3. Create the client's keys with `ntwire-server -generate-wireguard-key client.key`, add the peer under `native_wireguard.peers` as instructed, and restart `ntwire-server`.
4. Print the QR code with that peer's private key, then scan it:

```sh
ntwire-server -config ntwire.yaml -print-wireguard-qr -wireguard-peer iphone -wireguard-client-key-file client.key
```

If the server's private key file is not readable where you print the QR code, such as on another machine, add `-wireguard-server-public-key <key>`. The key is the `[Peer] PublicKey` shown by `-print-wireguard-conf` on the server. If the private key file is readable too, the command fails unless the two match.

Without these, the profile contains sample keys or a placeholder endpoint. Every output format then warns on stderr and lists the steps still needed; stdout stays safe to redirect.

### Using SOCKS egress with Proxy Auto-Configuration (PAC) on iOS

When native WireGuard peers have access to a `target: socks` tunnel, iOS devices can route Kubernetes internal services, internal DNS names, and private network ranges through the WireGuard tunnel automatically:

1. **Connect WireGuard:** Import the QR code or `.conf` profile in the official WireGuard app and activate the tunnel.
2. **Configure PAC in iOS Settings:**
   - Open **Settings** → **Wi-Fi** (or **Cellular** / mobile data profile).
   - Tap the **(i)** info icon next to your active network connection.
   - Scroll down to **HTTP Proxy** / **Configure Proxy** and choose **Automatic**.
   - Enter the iOS PAC URL: `https://<server>:8443/proxy-ios.pac` (or `/proxy-ios-<target>.pac`, or via relay `https://<tenant>.<relay-domain>/proxy-ios.pac`).
3. **Browse:** Safari and iOS apps will route internal destinations (e.g. `*.svc`, `*.cluster.local`, `*.internal`, `10.0.0.0/8`) through the SOCKS proxy at `100.64.0.1:<virtual_port>` over the WireGuard tunnel, while standard internet traffic goes direct.

**This requires a CA-trusted certificate on `ntwire-server`.** iOS fetches
the PAC URL with ordinary system certificate validation — there is no
trust-on-first-use prompt like the `ntwire` client's, so the server's
default self-signed certificate is silently rejected and the Automatic proxy
setting quietly stops applying, with no error shown to the user. Set
`tls.cert_file`/`tls.key_file` on the server to a certificate covering the
exact hostname iOS connects to (see [LETSENCRYPT.md](LETSENCRYPT.md)).
Reaching the server through `ntwire-relay` does not change this: `listen.public`
splices the TLS session straight through without terminating it, so the
certificate iOS actually validates is still the origin server's — the relay's
own `listen.agents` certificate is unrelated. See
[RELAY.md](RELAY.md#tls-certificates-for-the-public-listener-pac-and-browser-clients).

### In-tunnel DNS and Target Discovery

`ntwire-server` includes an in-tunnel DNS server listening on UDP port 53 inside the WireGuard netstack (`100.64.0.1:53`). Official WireGuard clients configured with `DNS = 100.64.0.1` can resolve and discover available targets directly over the tunnel:

1. **Discover all available targets (SRV discovery):**
   ```sh
   # Returns SRV records for all tunnels granted to this peer, along with their virtual ports
   dig SRV _ntwire._tcp.ntwire @100.64.0.1
   # (also aliases: _ntwire._tcp.tunnel, _services._dns-sd._udp.ntwire)
   ```

2. **Discover targets via TXT records:**
   ```sh
   # Returns metadata (name, port, backend target, description) for all granted tunnels
   dig TXT _ntwire.ntwire @100.64.0.1
   ```

3. **Resolve tunnel names directly:**
   ```sh
   # Resolves to the server tunnel IP (100.64.0.1)
   dig A reports.ntwire @100.64.0.1
   # (.tunnel and .ntwire.internal are also supported as aliases)
   dig A reports.tunnel @100.64.0.1
   ```

4. **Look up a specific tunnel's port and metadata:**
   ```sh
   # Look up virtual port
   dig SRV _reports._tcp.ntwire @100.64.0.1
   dig SRV reports.ntwire @100.64.0.1

   # Look up target metadata
   dig TXT reports.ntwire @100.64.0.1
   ```

5. **Access control & Zero-trust discovery:**
   Target discovery and name resolution over DNS are strictly filtered by the querying peer's `tunnel_ip`. A native WireGuard peer only discovers and resolves tunnels listed in its `native_wireguard.peers[].tunnels` grant list; queries for ungranted tunnels return `NXDOMAIN`. Queries from unrecognized IP addresses return `REFUSED`.

Native tunnel grants are checked before destination policy. Peer and tunnel policies compose with restrictive AND semantics. Unknown public keys are rejected by WireGuard itself. The direct listener is `listen.wireguard`. Behind a relay (no inbound UDP path to the server), a registered server can still admit native peers via a relay-mediated UDP endpoint — see [RELAY.md](RELAY.md#native-wireguard-udp-endpoints).

### DNS forwarding for official WireGuard clients

The authoritative DNS service is enough for tunnel discovery, but official
WireGuard clients do not provide reliable split-DNS ordering across operating
systems. Do not configure `DNS = 100.64.0.1, 1.1.1.1, 8.8.8.8`: a system may
choose the public resolver for an ntwire name or the ntwire resolver for a
public name. Instead, opt into forwarding on the server and configure only the
server tunnel address on the client:

```yaml
network:
  dns:
    forwarding:
      enabled: true
      upstreams:
        - 1.1.1.1
        - 8.8.8.8
```

```ini
[Interface]
Address = 100.64.0.10/32
DNS = 100.64.0.1
```

`*.ntwire` (and the supported aliases, discovery records, and reverse records)
remain local and principal-filtered. Everything else is forwarded, in order,
to the explicit upstreams. Forwarding is disabled by default; upstreams are
literal IP addresses (with an optional port) and ntwire rejects its own tunnel
DNS address to prevent loops. A UDP upstream truncation is retried over TCP.

DNS is still exposed only on the WireGuard/netstack listener, and unknown
source tunnel IPs receive `REFUSED` before an upstream request is made. Enable
this only when you accept the privacy model: ntwire-server can observe all DNS
queries sent to it, and the configured upstream receives forwarded non-ntwire
queries.

### Diagnose DNS timeouts after an iPhone wakes

Run `ntwire-server clients -config ntwire.yaml` on the server and record the
iPhone peer's last handshake. On the iPhone, use a DNS lookup tool that lets
you specify the resolver. Query `server.ntwire.` and a public name directly
against the tunnel DNS address (usually `100.64.0.1`) while the tunnel is
working. `server.ntwire.` returns the gateway address even for a peer with
no service tunnels. Use your configured DNS suffix if it differs from `ntwire`.

Keep the iPhone on the same network, lock it for five minutes, and repeat
both queries immediately after wake. Before toggling the tunnel, save the
iPhone WireGuard log and check the server's last handshake again. Repeat
with the screen awake for comparison.

For a relayed tunnel, capture UDP on the tenant's native WireGuard port at
the relay and on `listen.wireguard` at the server. On a Linux host, use
`tcpdump -ni any 'udp port <port>'` with the appropriate port on each host.
Start the captures before locking and keep them running through the failed
lookup and reconnect. If the packets stop at the relay, compare arrivals and
departures on its client and server legs. If the handshake succeeds and
both lookups time out, check the tunnel DNS listener and the return traffic.
If the local name resolves and the public name fails, check the forwarding
configuration and upstream. DNS response codes such as `REFUSED` or
`SERVFAIL` show that the resolver is reachable.

To exercise the DNS-only relay path across route and key expiry with local
test clients, run:

```sh
NTWIRE_TEST_NATIVE_WG_IDLE=1 go test ./pkg/server -run '^TestNativeWireGuardRelayDNSOnly$' -count=1 -v
```

## Provision a peer with a preshared key

Run `ntwire-server -generate-wireguard-key iphone` in a private directory. It creates
`iphone`, `iphone.pub` and `iphone.psk`. Existing files cause generation to fail.
For a peer that already has a keypair, use `ntwire-server -generate-wireguard-psk iphone.psk`.

Set the peer's `public_key` to the contents of `iphone.pub` and
`preshared_key_file` to the path to `iphone.psk`. Relative paths resolve beside the
server YAML. Docker secrets and Kubernetes Secret volumes can mount this file
read-only. An inline `preshared_key` accepts the same canonical base64 value.
Configure one source per peer. Put that same secret in the official client's
`[Peer]` section as `PresharedKey`, or use the existing explicit profile/QR
export with the matching client private key and a persistent server identity.
For example, export directly to a private file on a Unix host:

```sh
umask 077
ntwire-server -config /etc/ntwire/server.yaml -wireguard-peer iphone \
  -wireguard-client-key-file ./iphone -print-wireguard-conf > iphone.conf
```

Transfer the client profile through a confidential channel.

This static 256-bit secret protects WireGuard handshakes independently of
the carrier. Official clients use it until an administrator rotates it on
both ends. Coordinate server reload and client reconfiguration during rotation.
A later compromise of the static secret removes its additional protection
for recordings made under that secret. Existing peers can omit both PSK fields.
