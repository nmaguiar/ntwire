#!/usr/bin/env bash
set -euo pipefail

tag=${1:?Usage: bash scripts/promote-release.sh vMAJOR.MINOR.PATCH}
repository=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
if [[ ! "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "Expected a release tag such as v1.2.3. Got $tag." >&2
  exit 1
fi
version=${tag#v}
release=$(gh api "repos/$repository/releases/tags/$tag")
if ! jq -e --arg tag "$tag" '.tag_name == $tag and .draft == false' <<< "$release" >/dev/null; then
  echo "Publish $tag as a prerelease before promoting it." >&2
  exit 1
fi
already_stable=false
if jq -e '.prerelease == false' <<< "$release" >/dev/null; then
  latest=$(gh api "repos/$repository/releases/latest" --jq '.tag_name')
  if [[ "$latest" != "$tag" ]]; then
    echo "$tag is already stable and $latest is the current latest release." >&2
    exit 1
  fi
  already_stable=true
  echo "$tag is already the latest stable release. Reconciling image tags."
else
  missing=$(bash "$(dirname "$0")/missing-release-assets.sh" "$tag" <<< "$release")
  if [[ -n "$missing" ]]; then
    printf 'Missing or incomplete release assets for %s\n%s\n' "$tag" "$missing" >&2
    exit 1
  fi
fi

bash "$(dirname "$0")/verify-release-update.sh" "$tag"

# Resolve all versioned images before changing any latest tags. Copy each index
# from its digest so the new tag points at the same multi-platform image.
images=()
digests=()
owner=$(printf '%s' "${repository%%/*}" | LC_ALL=C tr '[:upper:]' '[:lower:]')
for registry in docker.io/nmaguiar "ghcr.io/$owner"; do
  for product in ntwire-server ntwire-client ntwire-relay; do
    image="$registry/$product"
    manifest=$(docker buildx imagetools inspect "$image:$version" --format '{{json .Manifest}}')
    if ! digest=$(jq -er '
      [.manifests[].platform | select(.os == "linux") | .architecture] as $arches
      | select(($arches | index("amd64")) != null and ($arches | index("arm64")) != null)
      | .digest | select(test("^sha256:[0-9a-f]{64}$"))' <<< "$manifest"); then
      echo "$image:$version is missing a valid linux/amd64 and linux/arm64 image index." >&2
      exit 1
    fi
    images+=("$image")
    digests+=("$digest")
  done
done
alias_digest() {
  local manifest
  manifest=$(docker buildx imagetools inspect "$1:latest" --format '{{json .Manifest}}') || return 1
  jq -er '.digest | select(test("^sha256:[0-9a-f]{64}$"))' <<< "$manifest"
}

# A repair must not roll aliases back if another release became latest during preflight.
if [[ "$already_stable" == true ]]; then
  latest=$(gh api "repos/$repository/releases/latest" --jq '.tag_name')
  if [[ "$latest" != "$tag" ]]; then
    echo "$tag is no longer the latest stable release ($latest); not changing image tags." >&2
    exit 1
  fi
fi

for i in "${!images[@]}"; do
  image=${images[i]}
  digest=${digests[i]}
  if current=$(alias_digest "$image" 2>/dev/null) && [[ "$current" == "$digest" ]]; then
    echo "$image:latest already points to $digest."
    continue
  fi
  docker buildx imagetools create --tag "$image:latest" "$image@$digest"
  # Registries can briefly return the old alias immediately after a write.
  verified=false
  for attempt in 1 2 3; do
    if current=$(alias_digest "$image" 2>/dev/null) && [[ "$current" == "$digest" ]]; then
      verified=true
      break
    fi
    if [[ "$attempt" != 3 ]]; then sleep 2; fi
  done
  if [[ "$verified" != true ]]; then
    echo "$image:latest did not resolve to $digest after retagging." >&2
    exit 1
  fi
done

if [[ "$already_stable" == false ]]; then
  gh release edit "$tag" --repo "$repository" --prerelease=false --latest --verify-tag
fi
