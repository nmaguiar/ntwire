# Release readiness

Run the release gate from a clean checkout after reviewing the intended
version and generated release metadata:

```sh
ojob tasks.yaml op=release
```

It runs dependency and formatting checks, `go vet ./...`, the complete normal
and race suites, a bounded five-second smoke fuzz of every public-input fuzz
target, builds every command, and then runs the disposable Docker Compose E2E
scenario. Set `FUZZ_TIME=30s` (or another Go duration) to lengthen the fuzz
smoke; keep an unbounded fuzz campaign separate from a release gate.

The CI workflow independently enforces normal tests, race tests, the same
fuzz smoke, cross-platform command builds, native macOS GUI verification, and
the Docker E2E scenario. The local gate is the operator-facing counterpart,
not a replacement for required CI status checks.

For a performance change, attach the raw results and paired comparison from
the [performance harness](PERFORMANCE.md). Record the measured topology and
workload limits. The scheduled loopback workflow checks fixture operation on
a shared runner. Release throughput and latency claims need controlled runs.
Keep WSS queue sampling opt-in unless paired runs meet the documented
sampling margin. An inconclusive overhead result can still support baseline
comparisons with sampling disabled.

For the [Phase 0 handoff](PERFORMANCE-BASELINE.md), retain one set of raw and
paired baseline reports for direct networking, native WireGuard, native and
alternate ntwire UDP, WSS, relay UDP, and multipath. Include proxy setup,
single-flow and loaded goodput, concurrent flows, and an isolated recovery run.
Record which modes were exercised only as functional smoke tests. For Phase 1,
compare each optimization against these fixture settings with diagnostic
sampling off unless the comparison specifically needs queue data. Record any
platform or hardware limits alongside the results.

Build release artifacts with Go 1.27.5 or later. Go 1.27.5 fixes the
standard-library IDNA and HTTP trailer issues, and `golang.org/x/net` v0.64.0
fixes the corresponding module findings. Run the release scan on the same
toolchain and binaries intended for distribution.
[GO-2026-7051](https://pkg.go.dev/vuln/GO-2026-7051),
[GO-2026-7052](https://pkg.go.dev/vuln/GO-2026-7052)

Verify `LICENSE-QUIC-GO` is included in archives, images, and the
macOS app bundle. Refresh it from the pinned module when upgrading
quic-go and record the revision reviewed in the dependency sign-off.
[quic-go v0.66.0 license](https://github.com/quic-go/quic-go/blob/v0.66.0/LICENSE)

Adaptive negotiation is offered by default over verified HTTPS for
operator-enabled servers. Qualify a standard client against both an
adaptive and a legacy server, and test the explicit client rollback and a
denied adaptive upgrade. Qualify a stable lane across normal and interrupted carrier changes, exercise
reduced outer MTU with the Linux peer workflow, and verify previous
client and server binaries in both orders. Report QUIC reachability,
goodput, tail latency and client CPU separately. A reachability win does
not establish a performance gain on paths that already work.

Deploy the updated server before advertising the adaptive alternate
port. Disable new negotiation and reconnect clients on a legacy WireGuard
path before downgrading. Remove adaptive-only listener fields from the
configuration used by binaries that predate them. Keep the original
WireGuard keys and existing listener mappings through rollback.

## Sign-off record

Record each check with its command, commit, platform, result, and any useful
log/artifact link. Classify results precisely:

| Result | Meaning | Required follow-up |
| --- | --- | --- |
| Passed | The command completed successfully. | Record the command and platform. |
| Product failure | A build, assertion, race, fuzz finding, or E2E behavior failed. | Fix or explicitly defer before release. |
| Environment blocked | The check could not start or complete because of an external dependency, such as no Docker daemon, restricted loopback, unavailable credentials, or network/module outage. | Record the exact blocker and rerun in a suitable environment; do not call the check passed. |
| Not run | The check was intentionally skipped. | State why and obtain release-owner acceptance. |

Do not include private keys, bearer tokens, OIDC tokens, generated credentials,
or unredacted configuration in the record. Docker E2E diagnostics can contain
deployment detail; review them before attaching them to a ticket or release.

## Signed client update manifest

Provision the Ed25519 and ML-DSA-65 private keys as Actions secrets and their
public keys as Actions variables. The release workflow checks both pairs before
building any release artifacts. Publication and stable promotion verify both
signatures against the downloaded manifest and client archives, including the
native macOS GUI bundle. See [key provisioning and rotation](UPDATES.md#release-signing-setup).

Verify production signing configuration and the locally qualified platforms before promoting a hybrid release. [Hybrid release signing](UPDATES.md#hybrid-manifest-verification) · [Qualification status](POST-QUANTUM-QUALIFICATION.md)

## Release security evidence

Daily Security Reports rebuilds development targets and publishes Markdown
and badges under `.github/security/`. Docker Images CI maintains its development
tags. Neither workflow qualifies a release. Findings remain informational.
Go counts unique advisories with findings, and Trivy retains its severity counts.

The Release workflow stages the following outputs in Actions before signing
or uploading GitHub release assets.

- GoReleaser produces 22 archives and `checksums.txt`. A native ARM64 macOS
  runner supplies the checksum and ZIP for the GUI. Qualification verifies the
  native checksum, merges it into the manifest, verifies archive hashes and
  reads each executable directly, including
  `ntwire-gui.app/Contents/MacOS/ntwire-gui`. It runs
  `govulncheck -mode binary` on all 23 extracted files.
- Each Buildx push writes the version tag to Docker Hub and GHCR. Qualification
  resolves the immutable build index and requires both tags to match it,
  including distinct Linux AMD64 and ARM64 child digests. Trivy scans the six
  platform manifests by digest. A divergent registry fails qualification.
  The single push supplies no independent build identity for a second index.
- The packaged Helm chart is staged with the archives. The chart and checksum
  manifest are hashed separately in the evidence.

Each release includes `release-reports.zip` with the 29 Markdown reports and
raw scanner output. `release-provenance.json` binds the tag, commit, archive
names and hashes, executable paths and hashes, registry indexes, platform
digests and report hashes. `release-provenance.sig` holds Ed25519 followed by
ML-DSA-65 signatures using the existing keys and a separate signing domain.
The client update manifest and both of its signatures retain their existing
formats.

Publication compares staging with the qualification job's provenance hash,
then downloads and verifies the uploaded assets before opening the draft.
Stable promotion and current-stable alias repair repeat verification against
the live Git tag, signed evidence and both registries before changing aliases.
They copy only verified index digests. Versioned images are visible during
qualification. Registry and GitHub updates are separate operations.

To repeat the remote checks from the repository root, authenticate `gh` and
Docker, set `GITHUB_REPOSITORY=nmaguiar/ntwire` and export both trusted update
public keys as described above. Run `bash scripts/verify-release-update.sh v1.2.3`
with the intended tag. Success prints six registry repositories and their
verified index digests. Missing or stale evidence blocks promotion, including
for older releases. Retry failed jobs with their staged artifacts or rerun
Release for an incomplete mutable prerelease. Never substitute daily reports.
