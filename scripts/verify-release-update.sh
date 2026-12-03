#!/usr/bin/env bash
set -euo pipefail

tag=${1:?Usage: bash scripts/verify-release-update.sh TAG}
repository=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
: "${NTWIRE_UPDATE_PUBLIC_KEY:?Ed25519 update verification key is required}"
: "${NTWIRE_UPDATE_PQ_PUBLIC_KEY:?ML-DSA-65 update verification key is required}"
verify_dir=$(mktemp -d)
trap 'rm -rf "$verify_dir"' EXIT

gh release download "$tag" --repo "$repository" --dir "$verify_dir" \
  --pattern 'update-manifest.*' --pattern 'ntwire_*.tar.gz' --pattern 'ntwire_*.zip' \
  --pattern 'ntwire-gui_*.tar.gz' --pattern 'ntwire-gui_*.zip'
go run ./scripts/update-manifest -verify -version "${tag#v}" -dir "$verify_dir"
