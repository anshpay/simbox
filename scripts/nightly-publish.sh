#!/usr/bin/env bash
# Only called from the protected, explicitly approved dispatch.
set -euo pipefail
export LC_ALL=C
[[ ${GITHUB_EVENT_NAME:-} == workflow_dispatch && ${GITHUB_REF:-} == refs/heads/testing &&
   ${PUBLISH:-} == true && ${GITHUB_SHA:-} =~ ^[0-9a-f]{40}$ &&
   $GITHUB_SHA == "${REVIEWED_SHA:-}" && $GITHUB_SHA == "$(git rev-parse HEAD)" ]] || exit 2
tag=nightly-$GITHUB_SHA
cd "$SIMBOX_HOME/nightly/$tag"
wheels=(simbox-*.whl)
[[ ${#wheels[@]} == 1 && -f ${wheels[0]} ]]
sha256sum "${wheels[0]}" | cmp - SHA256SUMS
repo="repos/$GITHUB_REPOSITORY"
refs=$(gh api "$repo/git/matching-refs/tags/$tag")
if jq -e 'type == "array" and length == 0' <<<"$refs" >/dev/null; then
  gh release create "$tag" --repo "$GITHUB_REPOSITORY" --target "$GITHUB_SHA" \
    --prerelease --latest=false --title "Simbox $tag" --notes-file NOTES.md \
    "${wheels[0]}" SHA256SUMS
else
  jq -e --arg sha "$GITHUB_SHA" --arg tag "refs/tags/$tag" \
    'length == 1 and .[0].ref == $tag and .[0].object.sha == $sha' <<<"$refs"
  # Never replace assets, repair partial releases or move an existing tag.
  gh api "$repo/releases/tags/$tag" | jq -e --arg wheel "${wheels[0]}" \
    --arg hash "sha256:$(cut -d' ' -f1 SHA256SUMS)" \
    --arg sums "sha256:$(sha256sum SHA256SUMS | cut -d' ' -f1)" \
    '.prerelease == true and .draft == false and (.assets | length == 2)
     and any(.assets[]; .name == $wheel and .digest == $hash)
     and any(.assets[]; .name == "SHA256SUMS" and .digest == $sums)'
fi
