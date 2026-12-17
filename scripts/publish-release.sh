#!/usr/bin/env bash
set -euo pipefail

# Called only after CI and the merged-PR checks pass on this SHA.
repo="$1" remote="$2" tag="$3" commit="$4" notes="$5"
ref="refs/tags/$tag"
[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && "$commit" =~ ^[0-9a-f]{40}$ ]]

remote_target() {
  local refs
  refs="$(git ls-remote --tags "$remote" "$ref" "$ref^{}")" || return
  # Use the peeled commit for annotated tags, or the direct lightweight ref.
  awk -v ref="$ref" '
    $2 == ref { direct = $1 }
    $2 == ref "^{}" { peeled = $1 }
    END { if (peeled != "") print peeled; else if (direct != "") print direct }
  ' <<< "$refs"
}

require_target() {
  local actual
  actual="$(remote_target)" || return
  if [[ "$actual" != "$commit" ]]; then
    printf 'Refusing release: remote %s does not resolve to the CI-verified commit (found %s, expected %s).\n' \
      "$tag" "${actual:-no tag}" "$commit" >&2
    return 1
  fi
}

actual="$(remote_target)"
if [[ -z "$actual" ]]; then
  # Atomic create, never update. A concurrent writer may win; verify its
  # result independently even if GitHub reports that our create failed.
  if ! gh api --method POST "repos/$repo/git/refs" -f "ref=$ref" -f "sha=$commit" >/dev/null; then
    printf 'Could not claim %s; checking the current remote target.\n' "$tag" >&2
  fi
fi
require_target

if draft="$(gh release view "$tag" --repo "$repo" --json isDraft --jq .isDraft 2>/dev/null)"; then
  if [[ "$draft" != false ]]; then
    printf 'Refusing release: %s already has a draft or an unknown release state.\n' "$tag" >&2
    exit 1
  fi
  require_target
  printf '%s already has a release on the verified commit; no changes.\n' "$tag"
  exit 0
fi

require_target
gh release create "$tag" --repo "$repo" --verify-tag \
  --title "$tag" --generate-notes --notes-file "$notes"
if ! require_target; then
  echo 'The release was created but its tag could not be verified afterward. Inspect it before use.' >&2
  exit 1
fi
