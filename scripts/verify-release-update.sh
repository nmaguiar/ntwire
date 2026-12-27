#!/usr/bin/env bash
set -euo pipefail

tag=${1:?Usage: bash scripts/verify-release-update.sh TAG}
repository=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
: "${NTWIRE_UPDATE_PUBLIC_KEY:?Ed25519 update verification key is required}"
: "${NTWIRE_UPDATE_PQ_PUBLIC_KEY:?ML-DSA-65 update verification key is required}"
verify_dir=$(mktemp -d)
trap 'rm -rf "$verify_dir"' EXIT

gh release download "$tag" --repo "$repository" --dir "$verify_dir" \
  --pattern 'update-manifest.*' --pattern '*.tar.gz' --pattern '*.zip' \
  --pattern 'release-provenance.*' --pattern 'checksums.txt' --pattern '*.tgz'
commit=$(gh api "repos/$repository/commits/refs/tags/$tag" --jq .sha)
if [[ -n "${EXPECTED_COMMIT:-}" ]]; then
  [[ "$commit" == "$EXPECTED_COMMIT" ]] || exit 1
  [[ "$(shasum -a 256 "$verify_dir/release-provenance.json" | cut -d ' ' -f 1)" == "${EXPECTED_PROVENANCE:?}" ]] || exit 1
fi
go run ./scripts/update-manifest -verify -version "${tag#v}" -dir "$verify_dir"
go run ./scripts/update-manifest -verify -provenance -dir "$verify_dir"
# Emit only the verified immutable promotion inputs, never a second tag lookup.
python3 scripts/security/release.py "$verify_dir" "$tag" "$commit" "${repository%%/*}"
