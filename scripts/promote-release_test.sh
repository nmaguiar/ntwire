#!/usr/bin/env bash
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export PATH="$tmp:$PATH"
export GITHUB_REPOSITORY=example/ntwire
cd "$root"
export FIXTURE_DIR="$tmp/assets"
mkdir "$FIXTURE_DIR"
PYTHONPATH=scripts/security python3 -c 'from test_release import fixture, Path, sys; fixture(Path(sys.argv[1]))' "$FIXTURE_DIR"
go build -o "$tmp/manifest" ./scripts/update-manifest
NTWIRE_UPDATE_PUBLIC_KEY=$("$tmp/manifest" -generate-key "$tmp/ed")
NTWIRE_UPDATE_PQ_PUBLIC_KEY=$("$tmp/manifest" -generate-pq-key "$tmp/pq")
export NTWIRE_UPDATE_PUBLIC_KEY NTWIRE_UPDATE_PQ_PUBLIC_KEY
(
  NTWIRE_UPDATE_SIGNING_KEY=$(cat "$tmp/ed")
  NTWIRE_UPDATE_PQ_SIGNING_KEY=$(cat "$tmp/pq")
  export NTWIRE_UPDATE_SIGNING_KEY NTWIRE_UPDATE_PQ_SIGNING_KEY
  manifest -version 1.2.3 -dir "$FIXTURE_DIR"
  manifest -provenance -dir "$FIXTURE_DIR"
)
export CALL_LOG="$tmp/calls" RELEASE_FIXTURE="$tmp/release.json" LATEST=v1.2.3
export IMAGE_DIGEST="sha256:$(printf '%064d' 1)"
export OLD_DIGEST="sha256:$(printf '%064d' 2)"
export LATEST_SELECTOR="$tmp/latest-selector"

cat > "$tmp/gh" <<'EOF'
#!/usr/bin/env bash
case "$*" in
  "api repos/example/ntwire/commits/refs/tags/v1.2.3 --jq .sha") echo "${TAG_COMMIT:-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}" ;;
  "api repos/example/ntwire/releases/tags/v1.2.3") cat "$RELEASE_FIXTURE" ;;
  "api repos/example/ntwire/releases/latest --jq .tag_name")
    if [[ -n "${LATEST_AFTER_PREFLIGHT:-}" && -f "$LATEST_SELECTOR" ]]; then
      echo "$LATEST_AFTER_PREFLIGHT"
    else
      touch "$LATEST_SELECTOR"
      echo "$LATEST"
    fi ;;
  "release edit v1.2.3 --repo example/ntwire --prerelease=false --latest --verify-tag")
    echo "promote release" >> "$CALL_LOG" ;;
  "release download v1.2.3 --repo example/ntwire --dir "*)
    [[ "$*" == *"release-provenance.*"* && "$*" == *"checksums.txt"* && "$*" == *"*.zip"* && "$*" == *"*.tar.gz"* ]] || exit 1
    cp "$FIXTURE_DIR"/*.* "$7/"
    if [[ -n "${SUBSTITUTE:-}" ]]; then echo changed >> "$7/$SUBSTITUTE"; fi ;;
  *) echo "Unexpected gh call: $*" >&2; exit 1 ;;
esac
EOF
cat > "$tmp/go" <<'EOF'
#!/usr/bin/env bash
[[ "$1 $2 $3" == "run ./scripts/update-manifest -verify" && "${INVALID_SIGNATURE:-}" != true ]] || exit 1
shift 2
exec manifest "$@"
EOF
cat > "$tmp/docker" <<'EOF'
#!/usr/bin/env bash
case "$3" in
  inspect)
    echo "inspect $4" >> "$CALL_LOG"
    if [[ "$4" == "${MISSING_IMAGE:-}" ]]; then
      exit 1
    fi
    digest=${VERSION_DIGEST:-$IMAGE_DIGEST}
    if [[ "$4" == *:latest ]]; then
      if [[ "$4" == "${UNVERIFIABLE_ALIAS:-}" ]]; then
        digest=$OLD_DIGEST
      elif grep -Fxq "retag $4" "$CALL_LOG"; then
        digest=$IMAGE_DIGEST
      elif [[ "$4" == "${STALE_ALIAS:-}" || "${ALL_STALE:-}" == true ]]; then
        digest=$OLD_DIGEST
      elif [[ "${ALIASES_PRESENT:-}" != true ]]; then
        exit 1
      fi
    fi
    jq -n --arg digest "$digest" --arg amd "sha256:$(printf '%064d' 3)" --arg arm "sha256:$(printf '%064d' 4)" '{
      $digest, manifests: [
        {digest: $amd, platform: {os: "linux", architecture: "amd64"}},
        {digest: $arm, platform: {os: "linux", architecture: "arm64"}}
      ]
    }' ;;
  create)
    [[ "$4" == --tag && "$5" == *:latest && "$6" == "${5%:latest}@$IMAGE_DIGEST" ]] || exit 1
    echo "retag $5" >> "$CALL_LOG" ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$tmp/gh" "$tmp/docker" "$tmp/go"

jq -n '{
  tag_name: "v1.2.3", draft: false, prerelease: true,
  assets: ([
    ("ntwire", "ntwire-server", "ntwire-relay", "ntwire-gui") as $product
    | ("linux", "darwin", "windows") as $os
    | ("amd64", "arm64") as $arch
    | select($product != "ntwire-gui" or $os != "darwin")
    | "\($product)_1.2.3_\($os)_\($arch).\(if $os == "windows" then "zip" else "tar.gz" end)"
  ] + [
    "release-provenance.json", "release-provenance.sig", "release-reports.zip",
    "checksums.txt", "ntwire-1.2.3.tgz", "ntwire-gui_v1.2.3_darwin_arm64.zip",
    "update-manifest.json", "update-manifest.sig", "update-manifest.mldsa65-v1.sig"
  ] | map({name: ., state: "uploaded", size: 100}))
}' > "$tmp/complete.json"

build_needed() {
  bash "$root/scripts/release-build-needed.sh" v1.2.3
}

# New tags, drafts and incomplete prereleases can build. Stable and complete
# prereleases are skipped, even when a duplicate release event arrives.
test "$(build_needed <<< 'null')" = true
test "$(jq '.draft = true' "$tmp/complete.json" | build_needed)" = true
test "$(jq '.assets = []' "$tmp/complete.json" | build_needed)" = true
test "$(jq '.assets[] |= if .name == "checksums.txt" then .size = 0 else . end' "$tmp/complete.json" | build_needed)" = true
test "$(build_needed < "$tmp/complete.json")" = false
test "$(jq '.prerelease = false | .assets = []' "$tmp/complete.json" | build_needed)" = false
if jq '.immutable = true | .assets = []' "$tmp/complete.json" | build_needed > "$tmp/output" 2>&1; then
  echo 'Expected immutable prerelease with missing assets to fail' >&2
  exit 1
fi
grep -Fq 'Cannot upload missing assets to immutable prerelease' "$tmp/output"

promote() {
  bash "$root/scripts/promote-release.sh" "${1:-v1.2.3}" > "$tmp/output" 2>&1
}

expect_failure() {
  if promote "${1:-v1.2.3}"; then
    echo "Expected promotion to fail at line ${BASH_LINENO[0]}" >&2
    exit 1
  fi
  if grep -Eq '^(retag|promote release)' "$CALL_LOG"; then
    echo 'Failed preflight changed stable release state' >&2
    exit 1
  fi
}

# Publication also pins the precise output of this run's qualification job.
(
  export EXPECTED_COMMIT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  EXPECTED_PROVENANCE=$(shasum -a 256 "$FIXTURE_DIR/release-provenance.json" | cut -d ' ' -f 1)
  export EXPECTED_PROVENANCE
  bash scripts/verify-release-update.sh v1.2.3 > "$tmp/verified"
  test "$(wc -l < "$tmp/verified")" -eq 6
)
: > "$CALL_LOG"
# All six images are resolved before any stable tag changes.
cp "$tmp/complete.json" "$RELEASE_FIXTURE"
promote || { cat "$tmp/output" >&2; exit 1; }
test "$(head -n 6 "$CALL_LOG" | grep -c '^inspect ')" = 6
test "$(grep -c '^retag ' "$CALL_LOG")" = 6
test "$(tail -n 1 "$CALL_LOG")" = 'promote release'

# Reject RC tags, drafts, missing signing files and unavailable images.
: > "$CALL_LOG"
expect_failure v1.2.3-rc.1
jq '.draft = true' "$tmp/complete.json" > "$RELEASE_FIXTURE"
expect_failure
jq '.assets |= map(select(.name != "update-manifest.sig"))' "$tmp/complete.json" > "$RELEASE_FIXTURE"
expect_failure
grep -Fxq 'update-manifest.sig' "$tmp/output"
jq '.assets[] |= if .name == "ntwire-1.2.3.tgz" then .size = 0 else . end' "$tmp/complete.json" > "$RELEASE_FIXTURE"
expect_failure
grep -Fxq 'ntwire-1.2.3.tgz' "$tmp/output"
cp "$tmp/complete.json" "$RELEASE_FIXTURE"
MISSING_IMAGE=ghcr.io/example/ntwire-relay:1.2.3 expect_failure

# The shared publication and promotion preflight rejects changed release bytes.
TAG_COMMIT=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb expect_failure
VERSION_DIGEST="$OLD_DIGEST" expect_failure
for asset in release-provenance.json release-provenance.sig release-reports.zip ntwire-server_1.2.3_linux_amd64.tar.gz; do
  SUBSTITUTE="$asset" expect_failure
done
jq '.assets |= map(select(.name != "release-provenance.json"))' "$tmp/complete.json" > "$RELEASE_FIXTURE"
test "$(build_needed < "$RELEASE_FIXTURE")" = true
expect_failure
cp "$tmp/complete.json" "$RELEASE_FIXTURE"
EXPECTED_COMMIT=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa EXPECTED_PROVENANCE=stale expect_failure

# Both anchors and verified signatures are required before promotion.
: > "$CALL_LOG"
jq '.assets |= map(select(.name != "update-manifest.mldsa65-v1.sig"))' "$tmp/complete.json" > "$RELEASE_FIXTURE"
expect_failure
cp "$tmp/complete.json" "$RELEASE_FIXTURE"
NTWIRE_UPDATE_PUBLIC_KEY= expect_failure
NTWIRE_UPDATE_PQ_PUBLIC_KEY= expect_failure
INVALID_SIGNATURE=true expect_failure

# Current stable reruns repair drift on both registries without release edits.
: > "$CALL_LOG"
jq '.prerelease = false' "$tmp/complete.json" > "$RELEASE_FIXTURE"
ALL_STALE=true ALIASES_PRESENT=true promote
test "$(head -n 6 "$CALL_LOG" | grep -c '^inspect .*:1.2.3$')" = 6
test "$(grep -c '^retag ' "$CALL_LOG")" = 6
test "$(grep -Fc 'promote release' "$CALL_LOG" || true)" = 0

# Reuse matching aliases, repair just the one that differs, and verify it.
: > "$CALL_LOG"
ALIASES_PRESENT=true STALE_ALIAS=ghcr.io/example/ntwire-relay:latest promote
test "$(grep '^retag ' "$CALL_LOG")" = 'retag ghcr.io/example/ntwire-relay:latest'
test "$(grep -c '^inspect ghcr.io/example/ntwire-relay:latest$' "$CALL_LOG")" = 2
test "$(grep -Fc 'promote release' "$CALL_LOG" || true)" = 0

# A fully reconciled rerun is read-only; old stable tags and failed preflights cannot write.
: > "$CALL_LOG"
ALIASES_PRESENT=true promote
test "$(grep -c '^inspect ' "$CALL_LOG")" = 12
test "$(grep -Ec '^(retag|promote release)' "$CALL_LOG" || true)" = 0
: > "$CALL_LOG"
LATEST=v1.2.4 expect_failure
INVALID_SIGNATURE=true expect_failure
MISSING_IMAGE=ghcr.io/example/ntwire-relay:1.2.3 expect_failure
rm -f "$LATEST_SELECTOR"
LATEST_AFTER_PREFLIGHT=v1.2.4 expect_failure
grep -Fq 'no longer the latest stable release' "$tmp/output"

# Fail visibly if the registry never returns the intended alias, without a new GitHub promotion.
: > "$CALL_LOG"
cp "$tmp/complete.json" "$RELEASE_FIXTURE"
if UNVERIFIABLE_ALIAS=docker.io/nmaguiar/ntwire-server:latest promote; then
  echo 'Expected unverifiable alias to fail promotion' >&2
  exit 1
fi
grep -Fq 'did not resolve to' "$tmp/output"
test "$(grep -Fc 'promote release' "$CALL_LOG" || true)" = 0
