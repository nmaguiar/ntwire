# Post-quantum security in ntwire

Two upgraded endpoints can establish a fresh WireGuard preshared key (PSK) on a verified hybrid TLS 1.3 control connection. WireGuard remains responsible for tunneled application traffic over every existing carrier. The additional work happens at authentication and peer configuration. A path change on a live peer retains its WireGuard keys. Linux kernel and userspace backends use the standard WireGuard PSK interface. [WireGuard protocol](https://www.wireguard.com/protocol/)

## Choose a policy

| Mode | Managed tunnel | Official WireGuard peer |
| --- | --- | --- |
| `auto` (default) | On verified HTTPS, negotiate when discovery identifies the origin. First contact with an older endpoint or a terminating ingress without a matching origin can use the existing authentication flow. After protected authentication the client remembers the requirement. | Existing enrollments continue. A configured PSK is installed. |
| `required` | Require fresh hybrid establishment and confirmation over inner TLS to an independently pinned ML-DSA-65 origin. Required servers accept managed authentication only over that channel. | Server configuration requires explicit `allow_native_static: true` and a configured PSK on every native peer. |
| `disabled` | An explicit choice for a new classical-compatible managed session. A server requiring protection refuses it. | Existing static PSKs continue to apply. |

Set the server policy in the existing configuration. Before switching a server to `required`, generate a separate origin identity, deploy it, and distribute its fingerprint to clients over an authenticated channel. The server requires the origin and outer TLS certificates to use distinct keys. Restart the server when adding or changing the origin file paths. Reload can rotate a certificate and key at the existing paths.

```yaml
security:
  post_quantum:
    mode: required
    allow_native_static: false
tls:
  origin_cert_file: /etc/ntwire/keys/origin/origin.key.crt
  origin_key_file: /etc/ntwire/keys/origin/origin.key
```

```sh
ntwire connect --post-quantum auto https://vpn.example.org
ntwire connect --post-quantum required --origin-pin "$ORIGIN_PIN" https://vpn.example.org
ntwire connect --post-quantum disabled https://legacy.example.org
```

The client YAML setting is `post_quantum_mode`. The client also reads `NTWIRE_POST_QUANTUM_MODE` and `NTWIRE_ORIGIN_PIN` when their options are empty. The stronger confidentiality policy still accepts existing authorized SSH identities and OIDC issuers. SSH companion enforcement is a separate server setting. Software update verification has separate embedded trust anchors.

## Where the secret originates

```mermaid
flowchart LR
  C[ntwire client] -->|Verified direct hybrid TLS| S[ntwire server]
  C -->|Outer HTTPS and WebSocket| I[Terminating ingress]
  I -->|Opaque pinned inner TLS to origin| S
  C -->|WireGuard over selected carrier| R[Direct path or relay]
  R -->|WireGuard packets| S
```

* **Outer TLS in `auto`.** The client compares the advertised fingerprint with the TLS leaf and authenticates on a dedicated, fresh hybrid connection to the same TLS identity. The endpoint terminating that TLS connection can derive the PSK. Use an independently verified pin for protection from a terminating intermediary.
* **Terminating ingress.** Provision an independent origin fingerprint with `--origin-pin`. The client opens a WebSocket through the ingress, establishes a second hybrid TLS 1.3 connection, checks its pinned leaf, then runs discovery and authentication over inner HTTP/2. Authentication carries no application traffic. The ingress may block or relay the exchange. Its outer TLS secret cannot produce the inner exporter. The ingress and relay still learn traffic metadata. Session bearer operations outside this channel retain their existing trust model.
* **Trust bootstrap.** Required clients use inner TLS for direct, passthrough and terminating deployments. They accept an explicitly provisioned pin or a remembered pin from a successful pinned exchange at the same authority. They fail before sending authentication credentials when a pin is missing or fails verification. A cluster must route session operations to the owning instance and provision the intended identity on eligible instances. Keep the inner private key accessible only to the origin.
* **Identity.** A hybrid TLS exchange protects against retrospective decryption even when the certificate signature is classical, subject to endpoint and ephemeral-secret security. Active impersonation in a future quantum threat model also requires suitable authentication of the server and client. A pinned ML-DSA origin plus an enrolled SSH companion supplies both capabilities for that path. An ordinary OIDC ID token remains a bearer credential with the issuer's signature and validation rules. Possession of a stolen, still-valid token can authorize a different session.

The managed auth POST contains an exporter proof over the route and a digest of the request. The SSH signature also covers a binding to the same TLS handshake. The endpoints derive a session root and a separate server confirmation using distinct exporter labels. The context includes both configured policy modes, the suite, actual group, new session ID, principal, authentication method, both parent WireGuard public keys, parent lane, initial epoch and selected capabilities. Strings are length-prefixed. The root is scoped to one authenticated session. HKDF-SHA-256 derives separate WireGuard PSKs for each lane ID and public key. An authenticated lane mutation also needs the session-root proof and the existing owner, generation and request checks. The protocol never sends a managed PSK to a peer or relay. [TLS 1.3 exporters](https://www.rfc-editor.org/rfc/rfc8446.html#section-7.5)

## Key lifetime, status and recovery

Peer configuration and proof of an operational WireGuard handshake are distinct. Inspect `ntwire status --json` or the local connection UI to see the negotiated key exchange group, client authentication and WireGuard state. The `psk_origin_trust` field reports `pinned-inner-tls` for the independent origin or `outer-tls` for the endpoint that terminated HTTPS. An installed peer can report `installed-awaiting-handshake` before authenticated traffic produces handshake evidence. The server metrics count installed managed sessions and lanes. Transport changes use the existing path selection and authorization logic.

Ordinary token renewal retains the same key and local listeners. A session-root MAC binds the single-use bearer to the renewal request and a separate MAC covers the returned grants, metadata and replacement token. The server bounds a managed session root to one hour. Near expiry it requests full reauthentication. This uses fresh hybrid TLS and replaces the WireGuard association. Lost confirmation requires a fresh authenticated attempt. An established TCP stream or UDP association can be interrupted at replacement. Applications should reconnect. Each freshly authenticated session starts its own epoch. Derived child keys share the compromise boundary of that session root. Go and operating-system copies preclude a guarantee of complete memory erasure.

The client records the capability in a directory ending in `.pq`, keyed by normalized host and port. It consults both the configured known-servers location and its default per-user state. If the provisioned trust mount is read-only, the client writes its record under the writable per-user state directory. Preserve that directory across container replacements, for example by mounting `/home/nonroot/.ntwire` in the packaged client image. A connection that cannot save its requirement fails closed. A wiped profile, alternate hostname or new client starts without its history. Prefer `required` when first-contact downgrade is unacceptable. For intentional rollback, disconnect, record the affected origin and approval, and explicitly select `disabled` for the compatibility session. Returning to `auto` reuses the saved requirement. Audit the server policy and identity before migrating an existing hostname to a legacy server.

## Provision independent identities

1. On the origin run `ntwire-server -generate-pq-origin /secure/ntwire-origin.key`. Set `tls.origin_key_file` to that file and `tls.origin_cert_file` to the generated `.crt` file. Deliver the printed public fingerprint to the client independently of the ingress. Connect with `ntwire connect --post-quantum required --origin-pin "$ORIGIN_PIN" https://vpn.example.org`. Keep the existing public-facing certificate and renewal configuration. Coordinate origin-pin changes with clients before rotating a pinned leaf.
2. On the client run `ntwire keygen --companion -o /secure/client.pq`. Give the public value to the administrator through the enrollment channel. Map the existing authorized SSH fingerprint to it in `auth.companion_keys` and set `auth.require_hybrid_ssh: true` to enforce both signatures for SSH users. Use `--companion-key /secure/client.pq` on the client. Remove or replace the enrollment when the principal or companion key is revoked. This setting does not impose a new signature algorithm on an OIDC issuer.
3. For relay registration, supply the server's companion seed path in `relay.pq_identity_file` and enroll its public key under that registration's `pq_public_key` on the relay. Existing relay registration expiry, classical identity and tenant checks still apply.
4. For official WireGuard clients, generate a unique PSK and transfer the generated profile or QR privately. File/QR reprints must refer to the same enrolled secrets. A static PSK and a periodically refreshed hybrid session have different compromise lifetimes. [Native provisioning](NATIVE-WIREGUARD.md#provision-a-peer-with-a-preshared-key)
5. For updates, distribute anchored verifiers and provision release signing keys before enabling hybrid publication. [Update signing and rotation](UPDATES.md#hybrid-manifest-verification)

## Deployment examples

The ordinary Docker, Kubernetes and Helm server configurations inherit `auto`. For pinned origin authentication, place the origin TLS file paths above in the server configuration and mount its key material separately. Run the built server image with its normal configuration and ports, for example:

```sh
docker run --rm -p 8443:8443 -p 51820:51820/udp \
  -v "$PWD/ntwire.yaml:/etc/ntwire/ntwire.yaml:ro" \
  -v "$PWD/private:/etc/ntwire/keys:ro" \
  nmaguiar/ntwire-server --config /etc/ntwire/ntwire.yaml
```

For Compose, the repository service already mounts `ntwire.yaml` and `keys/`. Set paths under `/etc/ntwire/keys` in that YAML and start the service with `docker compose -f deploy/docker/docker-compose.yml up ntwire-server`. Match key readability to the container UID. For Kubernetes mount a Secret with the origin cert/key on the origin pod only, for example:

```yaml
# Pod spec fragment
volumes:
  - name: origin
    secret:
      secretName: ntwire-origin
      defaultMode: 0440
# Inside the ntwire-server container
volumeMounts:
  - name: origin
    mountPath: /etc/ntwire/keys/origin
    readOnly: true
```

In Helm values, set the policy under `server.config.security.post_quantum` and mount the Secret using the existing chart interface:

```yaml
secretMounts:
  - name: origin
    secretName: ntwire-origin
    mountPath: /etc/ntwire/keys/origin
    readOnly: true
```

Ensure the runtime UID/GID can read the key and an unrelated ingress cannot. A terminating ingress must forward the WebSocket upgrade to `/v1/security/channel`. A timeout, pin mismatch, disabled TLS verification or failed confirmation on a required connection should be diagnosed at that endpoint. Changing carrier or disabling verification cannot establish the missing identity. Linux acceleration uses the same server policy.

See the [qualification report](POST-QUANTUM-QUALIFICATION.md) for tested environments and release constraints.

The client remembers an independently pinned inner origin and enrolled SSH
companion after successful managed establishment. Companion requirements are
scoped to the principal. For an intentional origin or companion migration,
stop connections to the origin and use `ntwire cert reset-pq URL` with the
appropriate `--known-servers` path. The command archives the previous policy
for audit. Re-enroll with independently verified replacement material and
`required` on the next connection.

The platform-native MASQUE CONNECT gateway forwards application bytes outside
WireGuard. It is unavailable to managed WireGuard sessions and under required
server policy. The HTTP/3 carrier that conveys actual WireGuard packets
remains eligible. Existing platform-native clients can use the separate
gateway on a compatible server.
