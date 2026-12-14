#!/usr/bin/env bash
set -Eeuo pipefail

G_REPO="$GITHUB_REPOSITORY"
G_TOKEN="$GITHUB_TOKEN"
R_REPO="Z0714Y/R"
R_TOKEN="$TOKEN"
FORCE_UPDATE="$FORCE_UPDATE"
SUMMARY_PATH="$GITHUB_STEP_SUMMARY"
CN_REBUILT="$CN_REBUILT"
ASN_REBUILT="$ASN_REBUILT"
test -n "$G_REPO" && test -n "$G_TOKEN" && test -n "$R_TOKEN" && test -n "$SUMMARY_PATH"
[[ -n "$FORCE_UPDATE" ]] || FORCE_UPDATE=false
[[ -n "$CN_REBUILT" ]] || CN_REBUILT=false
[[ -n "$ASN_REBUILT" ]] || ASN_REBUILT=false
WORK_DIR="$(mktemp -d)"
G_DIR="$WORK_DIR/g"
R_DIR="$WORK_DIR/r"
G_OLD_SHA=""
R_OLD_SHA=""
G_NEW_SHA=""
G_TARGET_SHA=""
R_NEW_SHA=""
G_TAG=""
R_TAG=""
G_RELEASE_ID=""
R_RELEASE_ID=""
NOTES=""
G_DRAFT_STATE="$WORK_DIR/g-release-id"
R_DRAFT_STATE="$WORK_DIR/r-release-id"
G_DRAFT_ATTEMPTED=false
R_DRAFT_ATTEMPTED=false
G_PUSHED=false
R_PUSHED=false
COMMITTED=false
G_AUTH="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$G_TOKEN" | base64 -w0)"
R_AUTH="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$R_TOKEN" | base64 -w0)"

gh_g() { GH_TOKEN="$G_TOKEN" gh "$@"; }
gh_r() { GH_TOKEN="$R_TOKEN" gh "$@"; }

remote_sha() {
  local refs
  refs="$(git -C "$1" -c http.extraheader="$2" ls-remote origin "refs/heads/$3")" || return 1
  awk 'NR == 1 { print $1 }' <<<"$refs"
}

verify_branch_head() {
  local repo="$1" auth="$2" dir="$3" branch="$4" expected="$5" actual
  actual="$(remote_sha "$dir" "$auth" "$branch")" || {
    echo "Unable to verify $repo/$branch before completing publication" >&2
    return 1
  }
  [[ "$actual" == "$expected" ]] || {
    echo "Branch head changed during publication: $repo/$branch (expected $expected, found ${actual:-missing})" >&2
    return 1
  }
}

release_id() {
  local repo="$1" token="$2" tag="$3" response id attempt
  for attempt in 1 2 3 4 5; do
    if response="$(GH_TOKEN="$token" gh api --paginate "repos/$repo/releases?per_page=100" --jq ".[] | select(.tag_name == \"$tag\") | .id" 2>&1)"; then
      id="$(awk 'NF { id = $0 } END { print id }' <<<"$response")"
      if [[ "$id" =~ ^[0-9]+$ ]]; then
        printf '%s' "$id"
        return 0
      fi
    else
      echo "Unable to list Releases for $repo: $response" >&2
      return 1
    fi
    [[ "$attempt" == 5 ]] || sleep 2
  done
  echo "Unable to find Draft Release in repository list: $repo/$tag" >&2
  return 1
}

check_tag_available() {
  local repo="$1" token="$2" tag="$3" response
  if response="$(GH_TOKEN="$token" gh api "repos/$repo/git/ref/tags/$tag" 2>&1)"; then
    echo "Release tag already exists: $repo/$tag" >&2
    return 1
  elif [[ "$response" != *"HTTP 404"* ]]; then
    echo "Unable to check Release tag $repo/$tag: $response" >&2
    return 1
  fi
  if response="$(GH_TOKEN="$token" gh api "repos/$repo/releases/tags/$tag" 2>&1)"; then
    echo "Release already exists: $repo/$tag" >&2
    return 1
  elif [[ "$response" != *"HTTP 404"* ]]; then
    echo "Unable to check Release $repo/$tag: $response" >&2
    return 1
  fi
}

verify_assets() {
  local repo="$1" token="$2" id="$3" dir="$4" name expected asset_id digest file path
  local metadata expected_count actual_count
  metadata="$(GH_TOKEN="$token" gh api "repos/$repo/releases/$id")" || return 1
  expected_count="$(find "$dir" -maxdepth 1 -type f -name '*.mmdb' | wc -l)"
  actual_count="$(jq '[.assets[] | select(.state == "uploaded")] | length' <<<"$metadata")"
  [[ "$expected_count" -gt 0 && "$actual_count" == "$expected_count" ]] || {
    echo "Unexpected Release asset count: $repo (expected $expected_count, found $actual_count)" >&2
    return 1
  }
  for path in "$dir"/*.mmdb; do
    name="$(basename "$path")"
    expected="sha256:$(sha256sum "$path" | awk '{print $1}')"
    asset_id="$(jq -r --arg name "$name" '.assets[] | select(.name == $name) | .id' <<<"$metadata")" || return 1
    digest="$(jq -r --arg name "$name" '.assets[] | select(.name == $name) | .digest // ""' <<<"$metadata")" || return 1
    [[ "$asset_id" =~ ^[0-9]+$ ]] || { echo "Missing Release asset: $repo/$name" >&2; return 1; }
    if [[ -n "$digest" ]]; then
      [[ "$digest" == "$expected" ]] || { echo "Release asset digest mismatch: $repo/$name" >&2; return 1; }
      continue
    fi
    file="$WORK_DIR/$(basename "$repo")-$name.verify"
    GH_TOKEN="$token" gh api "repos/$repo/releases/assets/$asset_id" -H "Accept: application/octet-stream" > "$file" || return 1
    [[ "sha256:$(sha256sum "$file" | awk '{print $1}')" == "$expected" ]] || {
      echo "Release asset content mismatch: $repo/$name" >&2
      return 1
    }
  done
}

create_draft() {
  local repo="$1" token="$2" tag="$3" target="$4" notes="$5" dir="$6" state_file="$7" id lookup metadata asset
  if lookup="$(GH_TOKEN="$token" gh api "repos/$repo/git/ref/tags/$tag" 2>&1)"; then
    echo "Release tag already exists: $repo/$tag" >&2
    return 1
  elif [[ "$lookup" != *"HTTP 404"* ]]; then
    echo "Unable to check Release tag $repo/$tag: $lookup" >&2
    return 1
  fi
  GH_TOKEN="$token" gh release create "$tag" --draft --target "$target" --title "$tag" --notes "$notes" --repo "$repo" >/dev/null || {
    echo "Release creation was not confirmed; leaving any possibly created tag untouched: $repo/$tag" >&2
    return 1
  }
  id="$(release_id "$repo" "$token" "$tag")"
  [[ "$id" =~ ^[0-9]+$ ]] || { echo "Unable to confirm Draft Release: $repo/$tag" >&2; return 1; }
  metadata="$(GH_TOKEN="$token" gh api "repos/$repo/releases/$id")"
  jq -e --arg tag "$tag" --arg notes "$notes" --arg target "$target" '.tag_name == $tag and .name == $tag and .target_commitish == $target and (.body | sub("\n+$"; "")) == $notes and .draft == true' <<<"$metadata" >/dev/null || {
    echo "Draft Release does not match this publication: $repo/$tag" >&2
    return 1
  }
  printf '%s' "$id" > "$state_file"
  local -a assets=()
  for asset in "$dir"/*.mmdb; do
    [[ -s "$asset" ]] && assets+=("$asset")
  done
  (( ${#assets[@]} > 0 )) || { echo "No database assets to upload for $repo/$tag" >&2; return 1; }
  GH_TOKEN="$token" gh release upload "$tag" "${assets[@]}" --repo "$repo" >/dev/null || return 1
  verify_assets "$repo" "$token" "$id" "$dir" || return 1
  printf '%s' "$id"
}

publish_draft() {
  local repo="$1" token="$2" id="$3" tag="$4" state
  GH_TOKEN="$token" gh api --method PATCH "repos/$repo/releases/$id" -F draft=false >/dev/null || true
  state="$(GH_TOKEN="$token" gh api "repos/$repo/releases/$id" --jq '.draft')"
  [[ "$state" == "false" ]] || { echo "Release was not published: $repo/$tag" >&2; return 1; }
}

tag_target_sha() {
  local repo="$1" token="$2" tag="$3" ref sha type
  ref="$(GH_TOKEN="$token" gh api "repos/$repo/git/ref/tags/$tag")" || return 1
  sha="$(jq -er '.object.sha' <<<"$ref")" || return 1
  type="$(jq -er '.object.type' <<<"$ref")" || return 1
  while [[ "$type" == "tag" ]]; do
    [[ "$sha" =~ ^[0-9a-f]{40,64}$ ]] || return 1
    ref="$(GH_TOKEN="$token" gh api "repos/$repo/git/tags/$sha")" || return 1
    sha="$(jq -er '.object.sha' <<<"$ref")" || return 1
    type="$(jq -er '.object.type' <<<"$ref")" || return 1
  done
  [[ "$type" == "commit" && "$sha" =~ ^[0-9a-f]{40,64}$ ]] || return 1
  printf "%s" "$sha"
}

cleanup_release() {
  local repo="$1" token="$2" tag="$3" id="$4" notes="$5" target="$6"
  local metadata response actual_target tag_exists=false

  [[ -n "$tag" && -n "$id" ]] || return 0

  if metadata="$(GH_TOKEN="$token" gh api "repos/$repo/releases/$id" 2>&1)"; then
    jq -e --arg tag "$tag" --arg notes "$notes" --arg target "$target" \
      '.tag_name == $tag and .name == $tag and .target_commitish == $target and (.body | sub("\n+$"; "")) == $notes' \
      <<<"$metadata" >/dev/null || {
        echo "Refusing to delete a Release that does not match this transaction: $repo/$tag" >&2
        return 1
      }
  elif [[ "$metadata" != *"HTTP 404"* ]]; then
    echo "Unable to inspect Release before cleanup: $repo/$tag: $metadata" >&2
    return 1
  fi

  if response="$(GH_TOKEN="$token" gh api "repos/$repo/git/ref/tags/$tag" 2>&1)"; then
    tag_exists=true
    actual_target="$(tag_target_sha "$repo" "$token" "$tag")" || {
      echo "Unable to resolve Release tag target: $repo/$tag" >&2
      return 1
    }
    [[ "$actual_target" == "$target" ]] || {
      echo "Refusing to delete a tag that no longer targets this transaction: $repo/$tag" >&2
      return 1
    }
  elif [[ "$response" != *"HTTP 404"* ]]; then
    echo "Unable to inspect Release tag before cleanup: $repo/$tag: $response" >&2
    return 1
  fi

  if metadata="$(GH_TOKEN="$token" gh api "repos/$repo/releases/$id" 2>&1)"; then
    GH_TOKEN="$token" gh api --method DELETE "repos/$repo/releases/$id" >/dev/null || {
      if metadata="$(GH_TOKEN="$token" gh api "repos/$repo/releases/$id" 2>&1)"; then
        echo "Release deletion was not confirmed: $repo/$tag" >&2
        return 1
      elif [[ "$metadata" != *"HTTP 404"* ]]; then
        echo "Unable to verify Release deletion: $repo/$tag: $metadata" >&2
        return 1
      fi
    }
    if metadata="$(GH_TOKEN="$token" gh api "repos/$repo/releases/$id" 2>&1)"; then
      echo "Release cleanup failed: $repo/$tag" >&2
      return 1
    elif [[ "$metadata" != *"HTTP 404"* ]]; then
      echo "Unable to verify Release cleanup: $repo/$tag: $metadata" >&2
      return 1
    fi
  elif [[ "$metadata" != *"HTTP 404"* ]]; then
    echo "Unable to inspect Release before cleanup: $repo/$tag: $metadata" >&2
    return 1
  fi

  if [[ "$tag_exists" == true ]]; then
    # GitHub has no expected-SHA precondition for deleting a ref; this check narrows, but cannot eliminate, a race.
    actual_target="$(tag_target_sha "$repo" "$token" "$tag")" || {
      echo "Unable to recheck Release tag target: $repo/$tag" >&2
      return 1
    }
    [[ "$actual_target" == "$target" ]] || {
      echo "Refusing to delete a tag that no longer targets this transaction: $repo/$tag" >&2
      return 1
    }
    GH_TOKEN="$token" gh api --method DELETE "repos/$repo/git/refs/tags/$tag" >/dev/null || {
      if response="$(GH_TOKEN="$token" gh api "repos/$repo/git/ref/tags/$tag" 2>&1)"; then
        echo "Release tag deletion was not confirmed: $repo/$tag" >&2
        return 1
      elif [[ "$response" != *"HTTP 404"* ]]; then
        echo "Unable to verify Release tag deletion: $repo/$tag: $response" >&2
        return 1
      fi
    }
    if response="$(GH_TOKEN="$token" gh api "repos/$repo/git/ref/tags/$tag" 2>&1)"; then
      echo "Release tag cleanup failed: $repo/$tag" >&2
      return 1
    elif [[ "$response" != *"HTTP 404"* ]]; then
      echo "Unable to verify Release tag cleanup: $repo/$tag: $response" >&2
      return 1
    fi
  fi
}
rollback_branch() {
  local repo="$1" auth="$2" dir="$3" branch="$4" old="$5" new="$6" current current_display
  [[ -n "$new" ]] || return 0
  current="$(remote_sha "$dir" "$auth" "$branch")" || {
    echo "Unable to inspect $repo/$branch before rollback" >&2
    return 1
  }
  if [[ "$current" == "$old" || ( -z "$current" && -z "$old" ) ]]; then
    return 0
  fi
  if [[ "$current" != "$new" ]]; then
    current_display="$current"
    [[ -n "$current_display" ]] || current_display=missing
    echo "Rollback refused: $repo/$branch moved from expected $new to $current_display" >&2
    return 1
  fi
  if [[ -n "$old" ]]; then
    git -C "$dir" -c http.extraheader="$auth" push --force-with-lease="refs/heads/$branch:$new" origin "$old:refs/heads/$branch" || true
  else
    git -C "$dir" -c http.extraheader="$auth" push --force-with-lease="refs/heads/$branch:$new" origin ":refs/heads/$branch" || true
  fi
  current="$(remote_sha "$dir" "$auth" "$branch")" || return 1
  if [[ "$current" != "$old" ]]; then
    echo "Rollback verification failed for $repo/$branch" >&2
    return 1
  fi
}

rollback() {
  local failed=false
  echo "::group::GeoIP transaction rollback"
  if [[ "$R_DRAFT_ATTEMPTED" == true ]]; then
    [[ -n "$R_RELEASE_ID" || ! -s "$R_DRAFT_STATE" ]] || R_RELEASE_ID="$(cat "$R_DRAFT_STATE")"
    cleanup_release "$R_REPO" "$R_TOKEN" "$R_TAG" "$R_RELEASE_ID" "$NOTES" "$R_NEW_SHA" || failed=true
  fi
  if [[ "$G_DRAFT_ATTEMPTED" == true ]]; then
    [[ -n "$G_RELEASE_ID" || ! -s "$G_DRAFT_STATE" ]] || G_RELEASE_ID="$(cat "$G_DRAFT_STATE")"
    cleanup_release "$G_REPO" "$G_TOKEN" "$G_TAG" "$G_RELEASE_ID" "$NOTES" "$G_TARGET_SHA" || failed=true
  fi
  if [[ "$R_PUSHED" == true ]]; then
    rollback_branch "$R_REPO" "$R_AUTH" "$R_DIR" GeoIP "$R_OLD_SHA" "$R_NEW_SHA" || failed=true
  fi
  if [[ "$G_PUSHED" == true ]]; then
    rollback_branch "$G_REPO" "$G_AUTH" "$G_DIR" mmdb "$G_OLD_SHA" "$G_NEW_SHA" || failed=true
  fi
  echo "::endgroup::"
  if [[ "$failed" == true ]]; then
    echo "::error::GeoIP rollback was incomplete. Inspect Release tags and branch heads before retrying."
    return 1
  fi
}

finish() {
  local status=$?
  if [[ "$COMMITTED" != true && "$status" -ne 0 ]]; then
    rollback || status=1
  fi
  rm -rf "$WORK_DIR"
  exit "$status"
}
main() {
  trap finish EXIT

compgen -G "publish/*.mmdb" >/dev/null || {
  echo "No valid database snapshot is available" >&2
  exit 1
}
RELEASE_ASSETS=()
for name in cn-private.mmdb asn.mmdb; do
  case "$name:$CN_REBUILT:$ASN_REBUILT" in
    cn-private.mmdb:true:*) test -s "release/$name" || exit 1; RELEASE_ASSETS+=("$name") ;;
    asn.mmdb:*:true) test -s "release/$name" || exit 1; RELEASE_ASSETS+=("$name") ;;
    *)
      [[ ! -e "release/$name" ]] || {
        echo "Unexpected Release asset for $name" >&2
        exit 1
      }
      ;;
  esac
done
(( ${#RELEASE_ASSETS[@]} > 0 )) || {
  echo "No successfully built database is available for Release publication" >&2
  exit 1
}

VERSION="$(TZ=Asia/Shanghai date +%Y.%m.%d-%H.%M.%S)"
G_COUNT="$(gh_g api --paginate "repos/$G_REPO/releases" --jq '.[] | select(.prerelease == false) | .tag_name' |
  awk -F '[-.]' '{
    if (NF == 7 && $1 ~ /^[0-9][0-9][0-9][0-9]$/ && $7 ~ /^[0-9]+$/ && $7 + 0 > max) max = $7 + 0
  } END { print max + 1 }')"
G_TAG="$VERSION-$G_COUNT"
R_TAG=""
check_tag_available "$G_REPO" "$G_TOKEN" "$G_TAG"

mkdir -p "$G_DIR"
git -C "$G_DIR" init --object-format=sha256
git -C "$G_DIR" config user.name "github-actions[bot]"
git -C "$G_DIR" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git -C "$G_DIR" remote add origin "https://github.com/$G_REPO.git"
G_OLD_SHA="$(remote_sha "$G_DIR" "$G_AUTH" mmdb)"
if [[ -n "$G_OLD_SHA" ]]; then
  git -C "$G_DIR" -c http.extraheader="$G_AUTH" fetch origin refs/heads/mmdb
  [[ "$(git -C "$G_DIR" rev-parse FETCH_HEAD)" == "$G_OLD_SHA" ]] || {
    echo "G/mmdb changed while its original SHA was being recorded" >&2
    exit 1
  }
fi
rm -f "$G_DIR/Country.mmdb" "$G_DIR/cn.mmdb"
cp publish/*.mmdb "$G_DIR/"
git -C "$G_DIR" add -A -- .
git -C "$G_DIR" commit -m "Update MMDB databases"
G_NEW_SHA="$(git -C "$G_DIR" rev-parse HEAD)"

git -c http.extraheader="$R_AUTH" clone --no-checkout "https://github.com/$R_REPO.git" "$R_DIR"
git -C "$R_DIR" config user.name "github-actions[bot]"
git -C "$R_DIR" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
R_OLD_SHA="$(remote_sha "$R_DIR" "$R_AUTH" GeoIP)"
if [[ -n "$R_OLD_SHA" ]]; then
  git -C "$R_DIR" -c http.extraheader="$R_AUTH" fetch origin refs/heads/GeoIP
  [[ "$(git -C "$R_DIR" rev-parse FETCH_HEAD)" == "$R_OLD_SHA" ]] || {
    echo "R/GeoIP changed while its original SHA was being recorded" >&2
    exit 1
  }
fi
# Rebuild the distribution branch as a single root commit; keep the old SHA for lease protection and rollback.
git -C "$R_DIR" checkout --orphan geoip-publication
git -C "$R_DIR" rm -rf --ignore-unmatch .
rm -f "$R_DIR/Country.mmdb" "$R_DIR/cn.mmdb"
cp publish/*.mmdb "$R_DIR/"
git -C "$R_DIR" add -A -- .
R_UPDATED=false
if ! git -C "$R_DIR" diff --cached --quiet || [[ "$FORCE_UPDATE" == true ]]; then
  if git -C "$R_DIR" diff --cached --quiet; then
    git -C "$R_DIR" commit --allow-empty -m "Force sync GeoIP databases"
  else
    git -C "$R_DIR" commit -m "Sync GeoIP databases"
  fi
  R_NEW_SHA="$(git -C "$R_DIR" rev-parse HEAD)"
  R_UPDATED=true
  R_COUNT="$(gh_r api --paginate "repos/$R_REPO/releases" --jq '.[] | select(.tag_name | startswith("GeoIP-")) | .tag_name' |
    awk -F- '{ n = $NF + 0; if (n > max) max = n } END { print max + 1 }')"
  R_TAG="GeoIP-$VERSION-$R_COUNT"
  check_tag_available "$R_REPO" "$R_TOKEN" "$R_TAG"
fi

NOW="$(TZ=Asia/Shanghai date '+%Y-%m-%d %H:%M:%S CST')"
NOTES="Build time: $NOW"
for name in cn-private.mmdb asn.mmdb; do
  if [[ "$name" == cn-private.mmdb && "$CN_REBUILT" == true || "$name" == asn.mmdb && "$ASN_REBUILT" == true ]]; then
    NOTES+=$'\n'"$name SHA-256: $(sha256sum "release/$name" | awk '{print $1}')"
    NOTES+=$'\n'"$name: built in this run"
  elif [[ -s "publish/$name" ]]; then
    NOTES+=$'\n'"$name: retained from previous snapshot; not included in this Release"
  else
    NOTES+=$'\n'"$name: not available"
  fi
done

G_TARGET_SHA="$(git rev-parse HEAD)"
[[ "$G_TARGET_SHA" =~ ^[0-9a-f]{40,64}$ ]] || { echo "Unable to resolve the build commit SHA" >&2; exit 1; }
G_DRAFT_ATTEMPTED=true
G_RELEASE_ID="$(create_draft "$G_REPO" "$G_TOKEN" "$G_TAG" "$G_TARGET_SHA" "$NOTES" release "$G_DRAFT_STATE")"
G_PUSHED=true
git -C "$G_DIR" -c http.extraheader="$G_AUTH" push --force-with-lease="refs/heads/mmdb:$G_OLD_SHA" origin HEAD:refs/heads/mmdb
[[ "$(remote_sha "$G_DIR" "$G_AUTH" mmdb)" == "$G_NEW_SHA" ]] || {
  echo "G/mmdb push was not confirmed" >&2
  exit 1
}

if [[ "$R_UPDATED" == true ]]; then
  R_PUSHED=true
  git -C "$R_DIR" -c http.extraheader="$R_AUTH" push --force-with-lease="refs/heads/GeoIP:$R_OLD_SHA" origin HEAD:refs/heads/GeoIP
  [[ "$(remote_sha "$R_DIR" "$R_AUTH" GeoIP)" == "$R_NEW_SHA" ]] || {
    echo "R/GeoIP push was not confirmed" >&2
    exit 1
  }
  R_DRAFT_ATTEMPTED=true
  R_RELEASE_ID="$(create_draft "$R_REPO" "$R_TOKEN" "$R_TAG" "$R_NEW_SHA" "$NOTES" release "$R_DRAFT_STATE")"
fi

# Confirm both branch refs still point to this transaction before making either Release public.
verify_branch_head "$G_REPO" "$G_AUTH" "$G_DIR" mmdb "$G_NEW_SHA"
if [[ "$R_UPDATED" == true ]]; then
  verify_branch_head "$R_REPO" "$R_AUTH" "$R_DIR" GeoIP "$R_NEW_SHA"
fi

publish_draft "$G_REPO" "$G_TOKEN" "$G_RELEASE_ID" "$G_TAG"
if [[ -n "$R_RELEASE_ID" ]]; then
  publish_draft "$R_REPO" "$R_TOKEN" "$R_RELEASE_ID" "$R_TAG"
fi

# Recheck after publication; a concurrent branch move triggers compensating rollback.
verify_branch_head "$G_REPO" "$G_AUTH" "$G_DIR" mmdb "$G_NEW_SHA"
if [[ "$R_UPDATED" == true ]]; then
  verify_branch_head "$R_REPO" "$R_AUTH" "$R_DIR" GeoIP "$R_NEW_SHA"
fi

COMMITTED=true
{
  echo "## GeoIP publication transaction"
  echo
  printf -- '- G mmdb branch: %s -> %s\n' "$G_OLD_SHA" "$G_NEW_SHA"
  if [[ "$R_UPDATED" == true ]]; then
    printf -- '- R GeoIP branch: %s -> %s\n' "$R_OLD_SHA" "$R_NEW_SHA"
    printf -- '- R Release: %s\n' "$R_TAG"
  else
    echo "- R GeoIP branch: unchanged"
    echo "- R Release: unchanged"
  fi
  printf -- '- G Release: %s\n' "$G_TAG"
  echo "- Both branch updates completed before either Release was published."
} >> "$SUMMARY_PATH"

for name in "${RELEASE_ASSETS[@]}"; do
  curl --fail --silent --show-error "https://purge.jsdelivr.net/gh/$R_REPO@GeoIP/$name" ||
    echo "Warning: jsDelivr purge failed for $name"
done

}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
