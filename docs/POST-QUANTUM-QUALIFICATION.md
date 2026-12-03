# Post-quantum implementation and qualification

## Delivery decision

Two upgraded Go ntwire endpoints can automatically establish a fresh hybrid-derived WireGuard PSK and use it on the existing data path. The most important qualification results are real WireGuard traffic across a terminating ingress, legacy binary interoperability and successful keyed handshakes with the Linux kernel. Release-wide performance, independent cryptographic review and the full race suite have separate acceptance criteria below. There is no production signing or deployment evidence from this work.

The implementation started from local main `a33cd78fa682c1d788ae29ae18339532bf501822`. The comparison checkout of upstream main was `a448f21703ff4ce6db528c322fd0a93fa4e386bc`. The two trees differed only in generated security reports. The implementation is a working-tree change. The toolchain was Go 1.27.3 on darwin/arm64. The existing release guide identifies a patched Go toolchain as a separate requirement for distribution. [Release requirements](RELEASE.md)

## Architecture and changed components

| Component and files | Implemented behavior |
| --- | --- |
| `internal/tlspolicy`, `internal/pqsession`, `internal/pqidentity`, `pkg/protocol` | Actual hybrid TLS group checks, domain-separated TLS exporters, canonical context, per-lane HKDF-SHA-256 keys, authenticated renewals and lane mutations, ML-DSA-65 identities and versioned signing payloads. |
| `pkg/wgnet`, `pkg/server/{acceleration_linux,dataplane,native_psk,wireguard_client}.go` | Strict optional 32-byte PSK, userspace IPC and wgctrl installation, preservation on unrelated updates, native reconciliation, stable configuration and QR generation. Preserve a native handshake on metadata-only reloads and fence the device if failed peer cleanup leaves AllowedIPs uncertain. |
| `pkg/client/{client,managed_security,managed_floor,reconnect,lanes}.go`, `pkg/server/{server,session,managed_security,managed_inner,origin_identity,tls,lanes,carriers}.go` | Fresh dedicated authenticated channel, pinned origin TLS through terminating ingress, independent child keys, protected reconnect, remembered requirements, origin-certificate provisioning and reload. |
| `pkg/server/masque*.go`, `internal/egressattach`, `pkg/relay`, `pkg/server/relay.go` | Fence platform-native CONNECT forwarding for managed sessions, apply hybrid TLS groups to owned hops and support companion signatures for relay registration. |
| `pkg/clientopts`, `cmd/ntwire*`, `pkg/completion`, `internal/gui`, `pkg/configguide`, client and server web UIs, inventory and metrics | Policy controls, CLI enrollment and explicit trust reset, profile fields, effective peer and lane status, operator inventory and bounded lifecycle events. |
| `pkg/updater`, `scripts/update-manifest`, release asset/promotion scripts, GoReleaser, release and promotion workflows | Ed25519 plus ML-DSA-65 over the same manifest, separate versioned companion artifact, embedded anchor, persisted minimum policy/version, archive verification and protected signing inputs. |
| `docs/`, README and package tests | Operator configuration, trust model, independent review of the plan, migration and recovery, interoperability and measured performance. |

The independent channel reuses TLS 1.3 over WebSocket. The application defines the binding between that channel, its authenticated grant and its WireGuard peers. That composition still merits independent review. An ordinary token renewal preserves a live peer. A full protected reauthentication creates a fresh session and a new WireGuard association. This avoids ambiguity about which PSK protected an existing keypair. A full replacement can interrupt established flows. The implementation has no claim of seamless in-place rekey or independent forward secrecy for each lane within the lifetime of a compromised session root.

## Security review

| Priority | Risk in the original plan | Implementation decision and residual exposure |
| --- | --- | --- |
| Release-critical | A TLS-terminating intermediary owns the outer exporter. A capability advertisement over that connection cannot establish origin identity. | Require independent provisioning of the inner origin pin for protection against that intermediary. Run inner TLS, discovery and authentication to the origin and use its exporter. Without a trusted match, required mode denies the tunnel. A compromised origin or stolen origin private key remains in scope for incident response. |
| High | Negotiating a hybrid group can be mistaken for quantum-resistant authentication. | Report the negotiated group, origin leaf public-key algorithm, and client authentication independently. SSH can require both SSH and ML-DSA signatures. OIDC retains the IdP's validation and bearer-token exposure. A TLS certificate offered according to client capabilities is a single certificate choice. |
| High | A valid bearer, previously observed capabilities or an old WireGuard handshake may be mistaken for proof of the new peer key. | Use connection-bound authentication proofs, independently derived lane keys, authenticated lane changes and renewal, and new peer/device state on replacement. Distinguish an installed PSK from a fresh handshake. Native platform CONNECT has its own data path and is denied for managed sessions. |
| High | Network failure, lost confirmation, a stale replica or a replaced server could induce fallback. | Consult the provisioned trust location and writable client state for the origin floor, strengthen it after independently pinned origin/companion enrollment, and archive it on explicit administrative reset. A failed protected exchange cannot enter the classical retry path. Fresh client state and alternate hostnames require an explicit policy or independent trust bootstrap. The server enforces its own required policy. Mixed clusters need owner routing. |
| High | Stripping the PQ update signature or rolling back the verifier could undo update trust. | A provisioned verifier requires both signatures. The installer stores the anchor and minimum version beside the installation. Recovery and rotation require independent administrative trust. An older binary predating this mechanism, a local administrator replacing both trust state and verifier, or compromise of both signing keys is outside this guarantee. |
| Operational | Rekey failure can interrupt traffic. Large handshakes or arbitrary unauthenticated exchanges can exhaust resources. | Bound key age and inner-channel lifetime, concurrency and request size. Keep relay SNI parsing bounded. A fresh authorized retry recovers from loss of the server confirmation. Reauthentication interrupts streams and needs workload qualification under real loss, scale and latency. |

Native PSK theft removes the additional symmetric protection for recordings under that static key. Endpoint compromise exposes the live session root and its derived lane keys. Relays can observe or disrupt traffic. An active terminating ingress can still interfere with traffic or operations that use existing carrier bearers. Revocation, destination policy and tenant ownership remain server responsibilities. [Trust boundaries and operator procedures](POST-QUANTUM-SECURITY.md)

## Compatibility and operational behavior

| Client or agent | Peer/deployment | Result |
| --- | --- | --- |
| Upgraded Go client, `auto` | Upgraded server, verified direct origin | Protected authentication by default. Local binary pair successfully carried TCP application data. |
| Upgraded Go client, `auto` | Unchanged upstream server, new client state | Classical-compatible connection. Local binary pair carried TCP application data. |
| Upgraded Go client, `required` | Unchanged upstream server | Confirmed policy rejection. |
| Unchanged upstream client | Upgraded server, `auto` | Local binary pair carried TCP application data. Required server rejects classical establishment. |
| Upgraded relay with unchanged server and unchanged relay with upgraded server | Dedicated passthrough listener | Both mixed-version combinations carried application data. Optional companion registration also passed a focused verification test. |
| Upgraded Go endpoints, `required` | Terminating TLS reverse proxy, independent pinned origin | SSH plus companion admission, parent and child traffic, renewal and full reauthentication exercised. Wrong origin pin rejected. Unprovisioned ingress cannot provide this guarantee. |
| Official Linux WireGuard tools and kernel client | ntwire userspace server | Exported keyed profile under required/static policy and existing unkeyed profile under auto each completed a handshake and fetched the expected HTTP response. Tests used a disposable Docker network namespace. An initial startup attempt timed out for each profile before retry succeeded. |
| Linux kernel ntwire server | Keyed WireGuard peer | Isolated IPv4 and IPv6 lifecycle tests passed. Backend selection and tuning remain independent of PSK establishment. |
| Windows amd64 CLI/server/relay | Cross-build only | Compiled. Live Windows networking, official mobile applications, native desktop credential storage and GUI update replacement were not exercised. |
| Platform-native MASQUE CONNECT client | Managed or required session | Denied. This gateway carries raw application streams outside WireGuard. The adaptive HTTP/3 WireGuard carrier remains available. |

New and upgraded configurations default to `auto`. Existing native peers can continue unkeyed. Generating a new native keypair creates a matching PSK file and prints the server configuration reference. An operator must enroll and securely distribute the matching profile. Existing pinned certificates retain their identity. ML-DSA origin, companion and update signing credentials require deliberate provisioning. See the [examples for all modes and Docker, Compose, Kubernetes and Helm](POST-QUANTUM-SECURITY.md), [native profile/QR provisioning](NATIVE-WIREGUARD.md#provision-a-peer-with-a-preshared-key), and [update signing and anchor rotation](UPDATES.md#hybrid-manifest-verification).

## Performance measurements

The measurements below predate mandatory pinned inner TLS in `required` mode.
A follow-up on Darwin arm64 (Apple M2 Pro, three sets of four loopback
reconnects) measured median mean reauthentication and time to first echo at
3.37 and 5.74 ms with protection disabled, 5.01 and 7.56 ms with outer TLS
in `auto`, and 14.10 and 16.66 ms with a pinned origin in `required`.
A longer burst hit the existing inner channel rate limit. These measurements
do not establish remote setup times or release-wide performance.

The steady-state benchmark warmed eight persistent TCP echo streams on a single userspace WSS lane. Each iteration validated 64 KiB per flow, measured in one direction. macOS used five samples per setting on an Apple M2 Pro. The Linux arm64 Docker VM used six interleaved samples per setting, three fixed vCPUs and all six orderings of baseline, disabled and required. Both are local loopback environments with other activity on the physical host. The baseline uses the unchanged repository's equivalent one-lane fan-out fixture. Disabled and required use the same new fixture and assert the installed-PSK state before timing.

| Environment | Setting | Median MB/s | Range MB/s |
| --- | --- | ---: | ---: |
| Darwin | Disabled | 59.61 | 8.21–71.80 |
| Darwin | Required | 25.03 | 9.84–52.73 |
| Linux VM | Unchanged upstream | 10.14 | 5.25–21.06 |
| Linux VM | New disabled | 11.09 | 4.53–21.28 |
| Linux VM | New required | 14.22 | 9.85–25.52 |

The Darwin required median was 58% lower than disabled. The Linux required median was higher. Queue/backpressure warnings and substantial run-to-run variance prevent attributing either result to cryptography. The 2% steady-state throughput and latency criterion remains unqualified. The separate WebSocket copy microbenchmark medians were 308.2 ns and 8,545 ns at baseline for batches of 1 and 64 packets, and 269.6 ns and 7,893 ns after the change. These measure copying alone.

On Darwin, three samples of four reconnects each gave median mean reauthentication times of 1.699 ms disabled and 2.389 ms required. Median mean time from reconnect start to the first application echo was 3.120 ms disabled and 3.562 ms required. These loopback samples do not predict remote users' setup times. The independent ingress channel adds handshakes and its cost depends on RTT.

Relevant entry points are `BenchmarkManagedWireGuardWSS`, `BenchmarkAdaptiveWSSLaneFanout/1-lane`, `BenchmarkManagedReauthentication` and `BenchmarkWebSocketBindSendCopy`. Qualification on isolated physical hosts still needs throughput and latency distributions for direct and relay UDP, HTTP streaming, QUIC/HTTP3, multiple lanes/clients, restrictive proxies, concurrent rekeys, high RTT, CPU/RSS and loss/jitter. [Performance methodology](PERFORMANCE.md)

The repository's built-in loopback benchmark also compared the unchanged binary with a required-mode implementation build. Each setting ran three times with four workers, a 250 ms warmup and a one-second measurement interval. The table shows medians across runs. CPU is process CPU seconds during the sample. RSS is the process-lifetime peak in MiB. Failures are counts across all three runs. Each cell gives baseline / required. In these runs multipath selected WSS. `setup` measures application connection setup inside an existing tunnel. The implementation build for this comparison preceded the final authenticated-renewal and grant-cleanup changes.

| Workload and requested transport | Goodput Mbit/s | Response p95 ms | CPU seconds | RSS MiB | Failures |
| --- | ---: | ---: | ---: | ---: | ---: |
| Mixed, direct UDP | 335.91 / 313.79 | 53.25 / 81.92 | 4.85 / 4.28 | 320 / 333 | 0 / 0 |
| Mixed, WSS | 431.23 / 337.65 | 15.87 / 29.70 | 4.17 / 3.33 | 408 / 490 | 2 / 3 |
| Mixed, multipath | 413.02 / 273.51 | 17.41 / 12.29 | 4.70 / 3.40 | 415 / 504 | 2 / 3 |
| UDP, direct UDP | 0.20 / 0.20 | 11.78 / 11.78 | 0.06 / 0.06 | 30 / 30 | 0 / 0 |
| UDP, WSS | 0.20 / 0.20 | 10.75 / 10.75 | 0.05 / 0.05 | 34 / 35 | 0 / 0 |
| UDP, multipath | 0.20 / 0.20 | 9.73 / 10.24 | 0.06 / 0.06 | 36 / 36 | 0 / 0 |
| Setup, direct UDP | 0.20 / 0.20 | 17.41 / 20.48 | 0.22 / 0.22 | 37 / 38 | 0 / 0 |
| Setup, WSS | 0.20 / 0.20 | 15.36 / 11.78 | 0.20 / 0.20 | 41 / 41 | 2 / 0 |
| Setup, multipath | 0.20 / 0.20 | 15.87 / 15.36 | 0.22 / 0.20 | 42 / 43 | 0 / 0 |

## Verification and release gates

| Acceptance condition | Status | Evidence or remaining work |
| --- | --- | --- |
| Default protection and automatic peer key establishment | Pass | Verified direct HTTPS plus matched origin negotiates without user-managed keys. Ineligible first-contact connections report compatibility. |
| Verified actual negotiation and independent trust behind terminating ingress | Pass for tested topology | Real completed hybrid TLS, dedicated request binding, authenticated managed endpoints and independent pinned-origin integration test. Production ingress/inspection and multi-replica configurations require operator-specific verification. |
| Unchanged WireGuard protocol and carrier-independent peer security | Pass for implemented paths | Standard optional WireGuard PSK. Existing carrier changes reuse the peer. QUIC/HTTP3 and multi-lane regression tests are included in the repository suite. |
| Kernel and userspace support | Pass for tested platforms | Real Linux kernel IPv4/IPv6 PSK and userspace data tests. Automatic backend selection retained. |
| Official client compatibility, new native PSKs, existing unkeyed peers | Pass on Linux | Official WireGuard tooling, exported profile and live HTTP. Static PSKs require coordinated enrollment. Mobile OS application checks remain external. |
| Independent adaptive lane keys, ownership, rekey and recovery | Pass for tested paths | Independent HKDF inputs, proof-bound lane mutation, parent/child traffic, renewal, lost authentication confirmation, fresh replacement, bounded root lifetime. Continuity of open TCP sessions during full reauthentication is outside this guarantee. |
| No silent downgrade across transport changes, reload or reconnect | Pass for tested policy paths | Protected reauthentication, remembered floor, pinned origin and companion checks, failed confirmation and legacy denial. Only an explicit operator reset archives the remembered requirement. The server's peer history after restart depends on enforced configuration. |
| Relay cannot obtain the WireGuard PSK | Pass within stated trust model | Passthrough relay receives WireGuard packets or opaque TLS. A terminating intermediary needs a separately trusted origin channel for this guarantee. |
| SSH, OIDC, authorization, destination policy and revocation | Pass for automated coverage | Existing tests, companion enforcement, verified OIDC issuer/subject confirmation and cleanup of flows after a grant change. A bearer-only renewal is rejected for managed sessions. |
| PQ identity support | Pass for provisioned Go components | ML-DSA-65 origin certificate and optional dual signatures for SSH and relay registration. Production PKI/OIDC signatures depend on external providers. |
| Hybrid update verification and production trust | Pass with test credentials. Production blocked. | Signer, verifier, helper, persistent install floor, promotion checks and workflow validation. Secure out-of-band bootstrap and protected production credentials are required. No releases or signing credentials were modified. |
| Fail closed under required policy | Pass for tested entry points | Legacy server/disabled client denial, wrong pin and confirmation rejection, native PSK checks, native MASQUE fence and closure on uncertain peer cleanup. |
| Secret handling and visibility of effective security | Pass for inspected implementation. External review pending. | Redacted key types, private file creation, sanitized status, bounded metrics, explicit provisioning only. Status labels distinguish pending handshake, managed PSK and native configuration. No guarantee of memory erasure. |
| Deployment compatibility and documentation | Pass for static validation and tested topologies | Existing configuration defaults, generated guides, CLI/profile options, Docker Compose and Helm render. Live Kubernetes ingress, desktop GUI interaction, production identity enrollment and update installation remain unqualified. |
| No material steady-state regression | Blocked | Results above exceed the 2% uncertainty budget. Darwin mixed-load results include lower throughput, higher peak RSS and failed requests. Investigate on dedicated hosts before a release-wide claim. |
| Independent cryptographic review | Blocked | Obtain review of exporter context, authorization binding, downgrade persistence, renewal proofs, lifecycle and the update trust transition. Unit and integration results do not substitute for that review. |
| All relevant tests pass | Fail | The complete ordinary Go suite passed. The full race suite had one Smart Proxy datagram-loss failover failure. The same test also failed on unchanged upstream. Focused security race tests passed. |

### Executed checks

| Check | Observed result |
| --- | --- |
| `go test -timeout 30m ./...` | Passed on the corrected tree. 49 packages reported passing tests. |
| `go vet ./...`, `go build ./cmd/...`, `git diff --check` | Passed. CLI, server and relay also cross-built for Windows amd64. |
| Full `go test -race -p 4 -timeout 35m ./...` | One failing test, `TestSmartProxyFailoverWithDatagramLoss`, reporting upstream SOCKS5 setup failure. No race detector warning in that run. It started before the read-only-mount correction. Three isolated retries also failed on the candidate. A comparison run reproduced the same SOCKS5 setup failure on unchanged upstream. An earlier two-CPU run had additional timing failures and overlapped source edits. Its server compilation result was superseded by subsequent successful build, unit and focused race runs. |
| Focused race runs | Protected SSH sessions with parent/child lanes, lost confirmation, authenticated renewal, terminating ingress, OIDC, upgrade floors, identity/update checks and grant cleanup passed in the corresponding package runs. The client managed tests also passed after the read-only-mount correction. |
| Three-second context-encoding fuzz run, two workers | Passed, 72,939 executions. The seed regression and fixed encoding vector also run as normal tests. |
| `sh tests/e2e/run.sh` | The first run exposed a read-only pin-mount failure. After the state storage fix, the complete direct and relay Compose scenarios passed. |
| Two-revision process matrix | All six cases passed, including new required client through an unchanged passthrough relay, unchanged client to new server, and fail-closed legacy denial. |
| Linux kernel-specific tests in isolated Docker VM | `TestKernelAcceleration_HybridPeerIsolation` passed with required policy on the kernel and adaptive userspace planes, including successful echo and denied target. `TestKernelAcceleration_IsolationAndLifecycle` passed for IPv4 and IPv6 with a PSK. |
| Official client tooling | Alpine WireGuard tools, a kernel WireGuard interface, generated client config and actual HTTP transfers passed for both native policies above. |
| Deployment and release automation | Compose config checked, Kubernetes base and acceleration overlays rendered, and Helm 3.16.4 rendered required mode plus the origin Secret mount. Both changed workflows passed actionlint. Release scripts passed shell syntax checks. No live cluster, hosted release or production signing operation was used. |

To repeat the mixed-version binary matrix, build `./cmd/ntwire`, `./cmd/ntwire-server` and `./cmd/ntwire-relay` from the two revisions into separate directories. Run `python3 tests/e2e/mixed_versions.py /path/to/baseline /path/to/candidate`. The fixture uses Python, OpenSSL and ssh-keygen, private loopback endpoints and ephemeral key files.

## Operational prerequisites and release notes

* Ship a patched, scanned Go toolchain and qualify native platforms. Obtain independent review of the authentication/exporter composition. Use controlled hosts to resolve the throughput and tail-latency findings.
* Provision an origin identity independently of any terminating ingress. Coordinate pin migration, SSH companion enrollment and relay registration keys with the affected administrators. Route session operations to their owning server. Test a rolling mixed-version upgrade in the deployment.
* Distribute the initial hybrid update verifier through an independently trusted channel, install protected release credentials, and exercise an actual signed test release on disposable CLI and desktop installations. Verify both signatures on the distributed files before promotion.
* Suggested release note — Compatible Go ntwire endpoints automatically add a hybrid-derived PSK to standard WireGuard peers. Operators can require it, provision a pinned origin behind an ingress, or retain legacy compatibility. Official WireGuard clients can use an exported static PSK. Full managed reauthentication can interrupt established flows. Release binaries enforce hybrid update verification when the corresponding trust anchor is provisioned.
