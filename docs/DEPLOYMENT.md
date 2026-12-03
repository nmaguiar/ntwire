# Deployment

## Kubernetes discovery deployment

For an ALB/NLB EKS topology, terminate neither client TLS nor WireGuard at
the relay: expose relay TCP 443 through the ALB and the configured UDP relay
ports through the NLB. Run the relay with its ServiceAccount and the minimal
RBAC in `deploy/k8s/relay-discovery-rbac.yaml`; apply the example in
`deploy/k8s/relay-discovery-example.yaml` as a starting point. AWS resources
are optional—the discovery implementation uses standard in-cluster Kubernetes
authentication and Service DNS.

For restricted deployments use `kubernetes.namespaces.mode: selected` with
explicit names and create Role/RoleBinding pairs for Services only in those
namespaces. If `namespaces.selector` is used, namespace list/watch access is
also required. Add NetworkPolicies that allow relay namespace pods to TCP
8443 on selected tenant ntwire-server pods, allow each ntwire-server only its
namespace's workload ports/DNS, and otherwise deny tenant-to-tenant traffic.

## Building from source

```sh
go test ./...
go build ./cmd/...
```

builds and tests the client (`ntwire`), server (`ntwire-server`), relay
(`ntwire-relay`), and GUI client (`ntwire-gui`) together; `go build -o
bin/ntwire ./cmd/ntwire` builds just one of them. See
[AGENTS.md](../AGENTS.md) for the full contributor workflow, including
`ojob tasks.yaml op=check`.

## Release binaries and containers

Each versioned GitHub Release includes direct-download archives for the
`ntwire` client, `ntwire-server`, and `ntwire-relay` executables on Linux,
macOS, and Windows (amd64 and arm64). Download and unpack the archive that
matches the host running that component: the client archive for a
workstation, the server archive for the host that accepts connections, and
the relay archive for a public host relaying servers behind NAT (see
[RELAY.md](RELAY.md)).

`ntwire-gui` archives are published for Linux and Windows (amd64 and
arm64) alongside the others; macOS ships instead as an unsigned
`ntwire-gui.app` bundle (arm64), built separately since its tray
needs cgo there (see [GUI.md](GUI.md)). Being unsigned, macOS shows a
Gatekeeper "unidentified developer" warning on first launch --
right-click -> Open bypasses it; Windows SmartScreen similarly warns on
an unsigned `.exe`. Both are deferred follow-up work pending a paid
developer account.

The installers verify archives against the release's `checksums.txt`. The
macOS GUI job merges its separately built archive's SHA-256 into that manifest
after GoReleaser publishes the other binaries. If the GUI entry is missing,
the installer refuses to proceed; the release manifest must be repaired before
retrying. Keep checksum verification enabled.

Container images for all three components are also published to Docker Hub as
`nmaguiar/ntwire-server`, `nmaguiar/ntwire-client`, and `nmaguiar/ntwire-relay`
(with each tagged release published as both `<version>` and `latest`; `build`
continues to track `main`). The release workflow publishes the same version and
`latest` tags to GitHub Container Registry. They are optional deployment
alternatives and do not replace the release binaries. All three images set
`NTWIRE_LOG_FORMAT=json` by default, so logs are Logstash-format JSON out of
the box; see [LOGGING.md](LOGGING.md) to change or override it.

Every tagged release also publishes its versioned Helm chart to the ntwire
Helm repository at `https://ntwire.io/charts`. Its default image tag matches
the chart release version; use the source-tree chart only when you deliberately
want the source `build` image or override `image.tag`.

## Docker Compose

The Compose example in `deploy/docker` is runnable as-is and exposes HTTPS
and UDP:

```sh
mkdir -p deploy/docker/keys
cp .local/ntwire/id_ed25519.pub deploy/docker/keys/local.pub  # or any authorized .pub key
docker compose -f deploy/docker/docker-compose.yml up --build
```

It starts `ntwire-server` from `deploy/docker/Dockerfile` using
`deploy/docker/ntwire.yaml`, plus an `example` service that the `example`
tunnel forwards to. `ojob tasks.yaml op=compose-up` runs the same thing; use
`op=compose-down` when finished.

For a Linux server with kernel WireGuard, use the acceleration override for Compose or the standalone `docker run` example. [Docker CLI](LINUX-ACCELERATION.md#docker-cli) · [Docker Compose](LINUX-ACCELERATION.md#docker-compose)

### Interacting with a running server container or pod

When `ntwire-server` is running in a Docker container (e.g. named `ntwire-server`) or Kubernetes pod, you can execute server management commands, view status and metrics, print WireGuard QR codes, list tunnels, and reload configuration without stopping the container.

#### 1. WireGuard QR codes & client configuration

If native WireGuard peers are configured (see [NATIVE-WIREGUARD.md](NATIVE-WIREGUARD.md)), you can generate and display QR codes directly in your terminal for instant scanning with official WireGuard mobile apps, or export `.conf` profiles:

```sh
# Display WireGuard QR code in the terminal (for mobile app scanning)
docker exec -it ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr

# Display QR code for a specific configured peer
docker exec -it ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr -wireguard-peer iphone

# Export client .conf configuration file
docker exec ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-conf > client.conf

# Print both .conf configuration and terminal QR code
docker exec -it ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-config
```

When using Docker Compose from `deploy/docker`:

```sh
docker compose -f deploy/docker/docker-compose.yml exec -it ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr
docker compose -f deploy/docker/docker-compose.yml exec ntwire-server /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-conf > client.conf
```

When using Kubernetes (`kubectl`):

```sh
# Display WireGuard QR code in the terminal (for mobile app scanning)
kubectl exec -it deployment/ntwire-server -- /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr

# Display QR code for a specific configured peer
kubectl exec -it deployment/ntwire-server -- /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr -wireguard-peer iphone

# Export client .conf configuration file
kubectl exec deployment/ntwire-server -- /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-conf > client.conf

# Print both .conf configuration and terminal QR code
kubectl exec -it deployment/ntwire-server -- /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-config
```

#### 2. Listing allowed tunnels (`list`)

To check what tunnels are permitted for an identity against the running server:

```sh
# From the host using the ntwire CLI:
ntwire list -i ~/.ntwire/id_ed25519 https://localhost:8443
ntwire list --json -i ~/.ntwire/id_ed25519 https://localhost:8443

# Or using the containerized client with Docker:
docker run --rm -it \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/deploy/docker/keys/local.pub:/keys/id_ed25519.pub:ro" \
  -v "$PWD/.local/ntwire/id_ed25519:/keys/id_ed25519:ro" \
  nmaguiar/ntwire-client:build list -i /keys/id_ed25519 https://host.docker.internal:8443

# Or using the containerized client in Kubernetes:
kubectl run ntwire-client --rm -i --tty --image=nmaguiar/ntwire-client:build --restart=Never -- \
  list -i /keys/id_ed25519 https://ntwire-server:8443
```

#### 3. Viewing server status, metrics, and logs (`status`)

```sh
# Check container status
docker ps --filter "name=ntwire-server"

# Stream live container logs (Logstash JSON by default)
docker logs -f ntwire-server
# Or via Compose:
docker compose -f deploy/docker/docker-compose.yml logs -f ntwire-server

# Or via Kubernetes (kubectl):
kubectl get pods -l app=ntwire-server
kubectl logs -f deployment/ntwire-server
```

To list current clients on a running server, configure `listen.metrics`
(for example, `127.0.0.1:9090`) and `admin.web_ui_token` in the server YAML.
Run the command where the server is running. The CLI reads that YAML and
queries the local metrics listener, so Docker and Kubernetes do not need to
publish the metrics port for this command.

```sh
ntwire-server clients -config ntwire.yaml
docker compose -f deploy/docker/docker-compose.yml exec ntwire-server \
  /ntwire-server clients -config /etc/ntwire/ntwire.yaml
kubectl exec deployment/ntwire-server -c server -- \
  /ntwire-server clients -config /etc/ntwire/ntwire.yaml -json
```

The output includes every unexpired SSH or OIDC session, even with zero
tunnel grants, and every enabled, configured native WireGuard peer.
A peer's handshake status is `recent` within three minutes, `stale`
afterward, `never` before its first handshake, or `unavailable` if the
server cannot read it. The snapshot describes one server process.
Use `-json` for the `sessions` and `wireguard_peers` arrays.

When `listen.metrics` (e.g. `:9090` or `127.0.0.1:9090`) and `admin.web_ui_token` are configured in `ntwire.yaml` and published to the host:

```sh
# Prometheus metrics endpoint
curl http://localhost:9090/metrics

# Live operator dashboard status (JSON format). The token is a bearer header;
# only the root URL below accepts it as a query parameter, and only to exchange
# it for a cookie.
curl -H "Authorization: Bearer $ADMIN_WEB_UI_TOKEN" http://localhost:9090/v1/dashboard

# Or open the web dashboard in a browser:
# http://localhost:9090/?token=YOUR_ADMIN_WEB_UI_TOKEN

# When running in Kubernetes, forward the metrics port to localhost:
kubectl port-forward deployment/ntwire-server 9090:9090
```

To inspect an active client connection's status from the client side:

```sh
ntwire status
ntwire status --json
```

#### 4. Generating keys & reloading configuration

```sh
# Generate a native WireGuard key pair inside the container's keys directory
docker exec ntwire-server /ntwire-server -generate-wireguard-key /etc/ntwire/keys/client_wg

# Generate a relay identity key
docker exec ntwire-server /ntwire-server -generate-relay-key /etc/ntwire/keys/relay_id_ed25519

# Hot reload configuration on SIGHUP without dropping existing connections
docker kill -s HUP ntwire-server
# Or via Compose:
docker compose -f deploy/docker/docker-compose.yml kill -s HUP ntwire-server

# Or via Kubernetes (kubectl):
kubectl exec deployment/ntwire-server -- /ntwire-server -generate-wireguard-key /etc/ntwire/keys/client_wg
kubectl exec deployment/ntwire-server -- /ntwire-server -generate-relay-key /etc/ntwire/keys/relay_id_ed25519
kubectl exec deployment/ntwire-server -- kill -HUP 1
# Or trigger a rolling restart:
kubectl rollout restart deployment/ntwire-server
```

## End-to-end Docker test

Docker Compose is also used for the repository's black-box E2E test:

```sh
ojob tasks.yaml op=e2e
# or: tests/e2e/run.sh
```

It creates disposable keys, certificates, and configuration outside the
working tree, then verifies both a direct UDP/WireGuard connection and a
relayed WebSocket/WireGuard connection. Each path reaches the same dummy HTTP
target through a fixed tunnel and an explicitly domain-filtered SOCKS5
tunnel. The Compose networks isolate clients from the target, so a passing
probe must traverse ntwire. The runner removes its temporary files and Docker
resources automatically; on failure it prints the Compose logs.

For the full release gate, including normal/race tests, bounded fuzzing, and
all command builds before this Docker check, run `ojob tasks.yaml op=release`.
Record a missing Docker daemon, registry access, or platform restriction as an
environment-blocked check rather than a product failure; see
[RELEASE.md](RELEASE.md).

### Client image

The matching client image is built from `deploy/docker/Dockerfile.client` and
published as `nmaguiar/ntwire-client`. It keeps certificate pins,
local status, and the mode-`0600` fallback cache (when no desktop keyring is
available) in `/home/nonroot/.ntwire`; mount a named volume there to preserve
that state. The image runs as an
unprivileged user. When bind-mounting a host private key, run it as your host
UID and bind-mount a host-owned state directory as shown below. Use
`--insecure` only for a disposable development server; for an interactive
first connection, omit it so the client can pin the server certificate. SSO
login inside a container has no browser to open, so pass `--sso --no-browser`
to use the device flow.

```sh
# Running with Docker:
mkdir -p .local/ntwire/client-state
docker run --rm -it \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/.local/ntwire/id_ed25519:/keys/id_ed25519:ro" \
  -v "$PWD/.local/ntwire/client-state:/home/nonroot/.ntwire" \
  nmaguiar/ntwire-client:build connect --no-browser -i /keys/id_ed25519 https://host.docker.internal:8443

# Or running in Kubernetes with kubectl:
kubectl run ntwire-client --rm -i --tty --image=nmaguiar/ntwire-client:build --restart=Never -- \
  connect --no-browser -i /keys/id_ed25519 https://ntwire-server:8443
```

Or build the image locally instead of pulling it:

```sh
docker build -f deploy/docker/Dockerfile.client -t ntwire-client .
```

### Relay image

`deploy/docker/Dockerfile.relay` builds `ntwire-relay`, and
`deploy/docker/ntwire-relay.yaml` is a runnable sample config. See
[RELAY.md](RELAY.md) for how to configure a relay and point a server at it.

## Kubernetes

The standard Docker and Kubernetes deployments use the portable backend. To evaluate kernel WireGuard on Linux nodes, use the Kustomize overlay or merge the acceleration settings into your Helm values. Both examples include startup verification and rollback. [Kustomize acceleration](LINUX-ACCELERATION.md#kubernetes-with-kustomize) · [Helm acceleration](LINUX-ACCELERATION.md#kubernetes-with-helm)

Manifests under `deploy/k8s` mount config and keys and expose both protocols:

| File | Purpose |
| --- | --- |
| `deployment.yaml` | `ntwire-server` Deployment; runs as non-root with a read-only root filesystem |
| `service.yaml` | Exposes the `https` (TCP 8443) and `wireguard` (UDP 51820) ports |
| `configmap.yaml` | `ntwire.yaml` contents; edit `tunnels:` and (optionally) `auth.oidc` here |
| `networkpolicy.yaml` | Restricts ingress to the two exposed ports |
| `kustomization.yaml` | Bundles the four resources above |

Create an `ntwire-authorized-keys` Secret with one key per data entry before
applying:

```sh
# Create authorized keys secret
kubectl create secret generic ntwire-authorized-keys --from-file=local.pub=.local/ntwire/id_ed25519.pub

# Apply Kubernetes manifests
kubectl apply -k deploy/k8s

# Check deployment and service status
kubectl get deployment,pods,svc -l app=ntwire-server

# Stream server logs
kubectl logs -f deployment/ntwire-server

# Forward HTTPS control port for local client testing
kubectl port-forward svc/ntwire-server 8443:8443

# Execute server commands (e.g. generate WireGuard QR code)
kubectl exec -it deployment/ntwire-server -- /ntwire-server -config /etc/ntwire/ntwire.yaml -print-wireguard-qr

# Hot reload configuration on SIGHUP
kubectl exec deployment/ntwire-server -- kill -HUP 1
# Or trigger a rolling restart
kubectl rollout restart deployment/ntwire-server
```

Edit `configmap.yaml`'s `tunnels:` list for real targets, and see
[OIDC-SETUP.md](OIDC-SETUP.md) before uncommenting its `auth.oidc` block.

### Helm chart

`deploy/helm/ntwire` is the configurable alternative to the server-only
Kustomize example. It deploys exactly one component selected with
`component: server`, `component: relay`, or `component: client`. The matching
`server.config`, `relay.config`, or `client.config` values map is rendered
verbatim as that component's ntwire YAML file. This keeps the source of truth
in normal ntwire configuration instead of creating a partial Helm-specific
configuration language.

Use a values file rather than many `--set` flags so lists, nested settings,
and sensitive paths are preserved:

```sh
# Create the public-key Secret separately; it contains no private key.
kubectl -n ntwire create secret generic ntwire-authorized-keys \
  --from-file=authorized_keys="$HOME/.ntwire/id_ed25519.pub"

helm repo add ntwire https://ntwire.io/charts
helm repo update
helm upgrade --install ntwire-server ntwire/ntwire \
  --namespace ntwire --create-namespace \
  --values my-server-values.yaml
```

The repository always selects the newest published chart. For a controlled
upgrade, add `--version <chart-version>` to the `helm upgrade` command. The
source-tree path `deploy/helm/ntwire` remains useful for chart development.

For example, `my-server-values.yaml` can keep the connection configuration and
Secret reference together without embedding the secret itself:

```yaml
component: server
secretMounts:
  - name: authorized-keys
    secretName: ntwire-authorized-keys
    mountPath: /etc/ntwire/keys
server:
  config:
    listen: {https: ":8443", wireguard: ":51820"}
    tls: {state_dir: /var/lib/ntwire/tls}
    auth: {authorized_keys_dir: /etc/ntwire/keys}
    network: {tunnel_cidr: 100.64.0.0/16}
    tunnels: []
```

Set `component: relay` and configure `relay.config` to deploy a public relay,
or `component: client` and configure `client.config` for a persistent
`ntwire connect` workload. The client normally needs no Service; mount its SSH
identity or CA material through `secretMounts`, and set `client.config` to
refer to those files. The default state volume is ephemeral. Enable
`persistence` when generated TLS state, certificate pins, client status, or
other configured files under `/var/lib/ntwire` must survive a replacement pod.

The chart creates a ServiceAccount without an API token by default. If relay
Kubernetes Service discovery is enabled, set
`serviceAccount.automountServiceAccountToken: true` and bind only the RBAC
needed for the selected namespaces and Services; reuse
`deploy/k8s/relay-discovery-rbac.yaml` as the starting point. Do not expose
optional metrics, relay reflector/UDP-relay, or dedicated tenant ports by
accident: add them explicitly through `service.ports`, then match the
configuration, load balancer, and firewall. Full chart settings are documented
in [`deploy/helm/ntwire/README.md`](../deploy/helm/ntwire/README.md).

### Public exposure on EKS: NLB vs ALB

`deploy/k8s/service.yaml`'s Service has no `type`, so it never leaves the
cluster on its own — pick one of the two paths below to reach it from the
internet on AWS. They are not equivalent: one preserves ntwire's end-to-end
TLS model unchanged, the other terminates it at the load balancer and needs
the trade-off understood before you rely on it.

| | NLB, TCP pass-through | ALB, WSS re-encrypted |
| --- | --- | --- |
| **Pros** | Client's TLS reaches `ntwire-server` untouched — the TOFU fingerprint pin matches the real server, exactly the documented trust model. | Reuses ALB Ingress conventions/WAF/access-logging already standard elsewhere in the cluster, if that consistency matters. |
| | Direct-UDP WireGuard data plane (`listen.wireguard`) works alongside WSS, avoiding WebSocket overhead. | ACM issues and renews the public-facing certificate automatically — no operator-run ACME client for that hop. |
| | Nothing to tune: NLB doesn't inspect payload, so there's no idle-timeout or health-check-path configuration to get wrong. | L7 features (WAF, host/path routing, S3 access logs) are available if useful for reasons unrelated to ntwire. |
| **Cons** | No L7 features (WAF, path/host routing) — this Service is exposed on its own. | The client no longer pins `ntwire-server`'s certificate — it pins the ALB's ACM certificate instead, so anything able to reach the ALB↔pod segment inside the VPC now sits inside what was meant to be an end-to-end encrypted, mutually-authenticated channel. |
| | No ACM integration: a real certificate here still means running your own ACME client per [LETSENCRYPT.md](LETSENCRYPT.md), since a TCP listener never terminates TLS for ACM to attach to. | No direct-UDP path at all — ALB is HTTP(S)/gRPC only, so every session is permanently confined to the WSS fallback. |
| | A single mixed TCP+UDP Service needs Kubernetes 1.26+, else two separate NLBs. | Default 60s idle timeout kills a long-lived WSS session unless raised explicitly; ALB also never validates the pod's backend certificate, so self-signed "just works" but gives no assurance on that hop either. |

**Recommendation: use an NLB with a TCP listener** unless you have a
specific reason (an existing ALB-centric platform convention, wanting
ACM-managed renewal, or needing WAF) to accept the trust and UDP trade-offs
of the ALB path.

An ALB is Layer 7 only — it has no raw-TCP or TLS-passthrough listener, so
putting one in front of `ntwire-server` always means it terminates the
client's TLS (the ALB path below). An NLB with a **TCP** listener (not a TLS
listener) is pure L4 pass-through instead: it forwards bytes untouched, so
the certificate the client actually sees and pins is still `ntwire-server`'s
own — self-signed by default, or a real one via
[LETSENCRYPT.md](LETSENCRYPT.md) — exactly as in a non-EKS deployment. This
mirrors why `ntwire-relay`'s SNI-splicing `listen.public` needs the same
kind of pass-through NLB in front of it (see the
[Kubernetes relay replicas](RELAY.md#kubernetes-relay-replicas) note in
RELAY.md).

```yaml
apiVersion: v1
kind: Service
metadata:
  name: ntwire-server
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-type: "external"
    service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: "ip"
    service.beta.kubernetes.io/aws-load-balancer-scheme: "internet-facing"
spec:
  type: LoadBalancer
  selector: {app: ntwire-server}
  ports:
    - {name: https, port: 8443, targetPort: https, protocol: TCP}
    - {name: wireguard, port: 51820, targetPort: wireguard, protocol: UDP}
```

No ALB-style listener/target-group annotations are needed or possible here —
there is nothing for the NLB to inspect. A mixed TCP+UDP Service like this
needs Kubernetes 1.26+ (`MixedProtocolLBService`, GA there); on an older EKS
version split it into two Services (one TCP, one UDP) selecting the same
pods, which the AWS Load Balancer Controller provisions as two NLBs unless
you bind them to a shared one yourself with `TargetGroupBinding`.

**Alternative: ALB in front, WSS end to end, TLS re-encrypted at the pod.**
If you already run everything else in the cluster behind ALB Ingress and
want to keep using it, `ntwire-server`'s HTTPS/WSS control plane can go
through it too — WebSocket upgrades work natively over an ALB HTTPS
listener:

```
client --wss--> ALB (ACM certificate) --wss (re-encrypted)--> ntwire-server pod (self-signed)
```

```yaml
apiVersion: v1
kind: Service
metadata: {name: ntwire-server}
spec:
  type: NodePort
  selector: {app: ntwire-server}
  ports:
    - {name: https, port: 8443, targetPort: https, protocol: TCP}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ntwire-server
  annotations:
    kubernetes.io/ingress.class: alb
    alb.ingress.kubernetes.io/scheme: internet-facing
    alb.ingress.kubernetes.io/target-type: ip
    alb.ingress.kubernetes.io/listen-ports: '[{"HTTPS":443}]'
    alb.ingress.kubernetes.io/certificate-arn: arn:aws:acm:REGION:ACCOUNT:certificate/CERT-ID
    alb.ingress.kubernetes.io/backend-protocol: HTTPS
    alb.ingress.kubernetes.io/healthcheck-protocol: HTTPS
    alb.ingress.kubernetes.io/healthcheck-path: /v1/info
    alb.ingress.kubernetes.io/load-balancer-attributes: idle_timeout.timeout_seconds=4000
spec:
  rules:
    - host: server.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service: {name: ntwire-server, port: {number: 8443}}
```

Notes specific to this path, all consequences of the ALB actually
terminating and re-originating TLS rather than passing it through:

- **The client no longer pins `ntwire-server`'s certificate.** `ntwire`'s
  TOFU fingerprint pin (see
  [SECURITY.md#tls-trust-model-and-avoiding-repeated-re-trust-prompts](SECURITY.md#tls-trust-model-and-avoiding-repeated-re-trust-prompts))
  now pins the ALB's ACM certificate instead — connecting still works, but
  the cryptographic identity the client is actually trusting is the ALB, not
  the pod. `tls.cert_file`/`tls.key_file` on `ntwire-server` only matter for
  the ALB→pod hop now, and cannot be set to the ALB's own certificate: ACM
  never exports the private key for it.
- **The ALB→pod hop needs no real certificate.** ALB's HTTPS target group
  does not validate the backend's certificate chain, so `ntwire-server`'s
  default self-signed certificate satisfies it with no extra configuration.
- **Health check:** `GET /v1/info` is unauthenticated (see
  [PROTOCOL.md](PROTOCOL.md)) and works as the target group's health check
  path against the HTTPS backend.
- **Raise the idle timeout.** ALB's default 60-second idle timeout is far
  shorter than a live WireGuard-over-WebSocket session; without
  `idle_timeout.timeout_seconds` above the client's keepalive interval, the
  ALB silently drops the long-lived WSS connection and forces a redial loop.
- **No direct-UDP path.** ALB is HTTP(S)/gRPC only — it cannot carry
  `listen.wireguard`'s UDP data plane at all. Every session is confined to
  the WSS fallback; there is no direct-UDP upgrade behind this Ingress.
- Only one `ntwire-server` replica should back the target group — see
  [Kubernetes server replicas](RELAY.md#kubernetes-server-replicas) for why
  active-active isn't supported today.

## See also

- [CONFIGURATION.md](CONFIGURATION.md) — full `ntwire.yaml` reference
- [RELAY.md](RELAY.md) — deploying a relay for servers behind NAT
- [SECURITY.md](SECURITY.md) — TLS trust model for a deployed server
- [LETSENCRYPT.md](LETSENCRYPT.md) — obtaining a CA-trusted certificate for `ntwire-server` or `ntwire-relay`
- [LOGGING.md](LOGGING.md) — text vs. JSON logs, and the container default

## Client update policy

Standalone `ntwire` and `ntwire-gui` support independently signed stable updates;
the GUI defaults to daily checks and notifications only. Managed deployments can
set `settings.update_checks_disabled: true` in `gui.yaml`. Package-managed clients
should use their package manager. Server/relay binaries and containers continue
to use operator-managed deployment upgrades. See [UPDATES.md](UPDATES.md).

## Optional QUIC DATAGRAM pilot

For opted-in adaptive servers, expose the configured `transport.quic_listen`
port as UDP alongside HTTPS and the existing WireGuard ports. In Docker use
a separate UDP port mapping. In Kubernetes add a UDP Service port and keep
HTTPS control and QUIC traffic on the same server instance for each session.
Each server instance resolves the single-use lane tickets it issues. The listener uses the server
TLS certificate manager. Keep the control name present in the served
certificate or use the client's existing explicit trust pin. No extra
capabilities or host tuning are required. [Pilot settings](CONFIGURATION.md#adaptive-carrier-pilot)

Expose `transport.adaptive_udp_port` and, when configured,
`transport.adaptive_udp_alt_port` as separate UDP port mappings. Route both
to the same server instance that serves the session's HTTPS control
requests. Preserve the official WireGuard listeners and legacy mappings
for clients that use them.

### Optional HTTP carrier pilots

HTTP/2 uses the existing HTTPS service. For a reverse proxy or ingress,
preserve HTTP/2 to the server and disable buffering for the duplex
`/v1/transport/lanes/{lane}/http2` route. TLS pass-through can preserve
those properties. Verify with a client whose WSS upgrade is unavailable.

For HTTP/3, publish the dedicated UDP listener alongside HTTPS. For
`transport.h3_carrier_listen: ":9443"`, add
`-p 9443:9443/udp` to `docker run`, add `"9443:9443/udp"` to the Compose
server's port list, or add a `protocol: UDP` Service port with
`port: 9443` and `targetPort: 9443` to Kubernetes. Route the HTTP/3 listener
and HTTPS control session to the same server instance. Keep the existing
WireGuard UDP port mappings. This carrier is independent of the Apple
Network Relay gateway. [Pilot settings](CONFIGURATION.md#http-carrier-pilots)

### Performance-aware relay pilot

Upgrade the server and the ntwire clients before enabling
`relay.performance_routing`. Permit the existing UDP relay ports between
each registered relay, its clients, and the server. Server-side bearer and
allocation state stays pinned to the instance that issued it. The relay
allocation wire format works with existing ntwire-relay binaries.

To use the optional relay byte ceiling, upgrade that relay before adding
`limits.udp_relay_bytes_per_second`. For rollback, disable server
performance routing and restart. Before downgrading a binary with a
strict YAML schema, remove the new relay keys it cannot parse. Existing
WireGuard credentials and configured relay endpoints remain valid.

## Optional TCP tuning for the WebSocket carrier (Linux)

The WSS carrier (`/v1/wg`) carries WireGuard over TCP, so packet loss on long or
lossy links hits it harder than UDP. On Linux, `ntwire-server` and
`ntwire-relay` can set per-socket TCP options. This is off by default and
changes nothing unless configured:

```yaml
# ntwire-server: listen.https listener, and (separately) dials to the relay
listen:
  tcp:
    congestion: bbr          # TCP_CONGESTION; needs the tcp_bbr kernel module
    notsent_lowat: 131072    # TCP_NOTSENT_LOWAT; threshold for unsent TCP data
relay:
  tcp:
    congestion: bbr

# ntwire-relay: public, agents, and registration listeners
listen:
  tcp:
    congestion: bbr
```

BBR works best with the `fq` queueing discipline on the host
(`sysctl -w net.core.default_qdisc=fq`; load the module with `modprobe tcp_bbr`).
In containers the module must be loaded on the host; the per-socket option needs
no extra capability. If the kernel rejects a value, or on a non-Linux host,
ntwire logs one warning and keeps serving untuned sockets. Check what took effect
with `ss -ti` (look for `bbr` and `notsent_lowat`).

The [Phase 1 results](PERFORMANCE.md#phase-1-no-go-decisions) document
the WSS send-buffer comparisons. A smaller threshold can make socket
writes wait earlier and reduce throughput on a higher-RTT path. Use zero to restore the system default for new
connections after restarting the listener.

For TLS passthrough and terminating ingresses, see [origin trust, Secret mounts and deployment examples](POST-QUANTUM-SECURITY.md#deployment-examples).
