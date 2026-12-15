#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
  echo "Usage:"
  echo "  cleanup-history.sh snapshot --repo OWNER/REPO --branch BRANCH [--dir PATH] [--force]"
  echo "  cleanup-history.sh releases --repo OWNER/REPO --project rules|geoip"
  exit 2
}

fail() {
  echo "::error::$*" >&2
  exit 1
}

snapshot() {
  local repo="$1" branch="$2" dir="$3" force="$4"
  local temp="" base tree commit remote auth actual merge_base parents

  : "${GH_TOKEN:?GH_TOKEN is required}"
  auth="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)"

  if [[ -z "$dir" ]]; then
    temp="$(mktemp -d)"
    dir="$temp/repo"
    git -c http.extraheader="$auth" clone --no-checkout "https://github.com/$repo.git" "$dir"
    git -C "$dir" -c http.extraheader="$auth" fetch origin "refs/heads/$branch"
    git -C "$dir" checkout -B "$branch" FETCH_HEAD
    remote="$(git -C "$dir" rev-parse HEAD)"
  else
    [[ -d "$dir/.git" ]] || fail "Not a Git working tree: $dir"
    git -C "$dir" -c http.extraheader="$auth" fetch origin "refs/heads/$branch"
    remote="$(git -C "$dir" rev-parse FETCH_HEAD)"
    base="$(git -C "$dir" rev-parse HEAD)"
    merge_base="$(git -C "$dir" merge-base "$base" "$remote")"
    [[ "$merge_base" == "$remote" ]] || fail "$repo/$branch changed since checkout; refusing to overwrite it."
  fi

  base="$remote"
  git -C "$dir" config user.name "github-actions[bot]"
  git -C "$dir" config user.email "41898282+github-actions[bot]@users.noreply.github.com"
  git -C "$dir" add -A
  parents="$(gh api "repos/$repo/git/commits/$base" --jq '.parents | length')" ||
    fail "Unable to inspect parent commits for $repo/$branch."

  if git -C "$dir" diff --cached "$base" --quiet && [[ "$parents" -eq 0 && "$force" != true ]]; then
    echo "No changes in $repo/$branch; snapshot skipped."
    [[ -z "$temp" ]] || rm -rf "$temp"
    return 0
  fi

  tree="$(git -C "$dir" write-tree)"
  commit="$(printf '%s\n' "Update repository snapshot" | git -C "$dir" commit-tree "$tree")"
  git -C "$dir" -c http.extraheader="$auth" push \
    --force-with-lease="refs/heads/$branch:$base" origin "$commit:refs/heads/$branch"

  move_snapshot_tags "$repo" "$commit"
  actual="$(git -C "$dir" -c http.extraheader="$auth" ls-remote origin "refs/heads/$branch" | awk 'NR == 1 {print $1}')"
  [[ "$actual" == "$commit" ]] || fail "Snapshot verification failed for $repo/$branch."

  if [[ -z "$temp" ]]; then
    git -C "$dir" reset --hard "$commit"
  fi
  echo "Snapshot verified: $repo/$branch $commit"
  [[ -z "$temp" ]] || rm -rf "$temp"
}

move_snapshot_tags() {
  local repo="$1" commit="$2" ref tag releases refs
  local -A release_tags=()
  releases="$(gh api --paginate "repos/$repo/releases?per_page=100" --jq '.[].tag_name')" ||
    fail "Unable to list Release tags in $repo."
  refs="$(gh api --paginate "repos/$repo/git/matching-refs/tags/" --jq '.[].ref')" ||
    fail "Unable to list tags in $repo."
  while IFS= read -r tag; do
    [[ -n "$tag" ]] && release_tags["$tag"]=1
  done <<< "$releases"

  while IFS= read -r ref; do
    [[ -n "$ref" ]] || continue
    tag="${ref#refs/tags/}"
    [[ -n "${release_tags[$tag]:-}" ]] && continue
    gh api --method PATCH "repos/$repo/git/refs/${ref#refs/}" -f sha="$commit" -F force=true >/dev/null ||
      fail "Unable to move non-Release tag: $repo/$tag"
  done <<< "$refs"
}

release_filter() {
  case "$1" in
    rules)
      jq '[.[] | select(
        .draft == false and .prerelease == false and
        (.tag_name | startswith("Rules-")) and
        ([.assets[].name] as $a |
          ($a | length) == 4 and
          ($a | index("Direct.txt") != null) and
          ($a | index("Proxy.txt") != null) and
          all($a[]; . == "Direct.txt" or . == "Proxy.txt" or . == "Direct-loon.txt" or . == "Proxy-loon.txt"))
      )]'
      ;;
    geoip)
      jq '[.[] | select(
        .draft == false and .prerelease == false and
        (.tag_name | startswith("GeoIP-")) and
        ([.assets[].name] as $a |
          ($a | length) > 0 and
          all($a[]; . == "cn-private.mmdb" or . == "asn.mmdb"))
      )]'
      ;;
    *) fail "Unknown Release project: $1" ;;
  esac
}

releases() {
  local repo="$1" project="$2" data filtered count latest entries tag remaining verify
  : "${GH_TOKEN:?GH_TOKEN is required}"

  data="$(gh api --paginate "repos/$repo/releases?per_page=100" | jq -s 'add')" ||
    fail "Unable to list Releases in $repo."
  filtered="$(release_filter "$project" <<< "$data")" ||
    fail "Unable to identify $project Releases in $repo."
  count="$(jq 'length' <<< "$filtered")"

  if [[ "$count" -eq 0 ]]; then
    echo "No matching published $project Release in $repo."
    return 0
  fi

  latest="$(jq -r 'sort_by(.published_at) | reverse | .[0].tag_name' <<< "$filtered")"
  entries="$(jq -r 'sort_by(.published_at) | reverse | .[1:][] | .tag_name' <<< "$filtered")"

  while IFS= read -r tag; do
    [[ -n "$tag" ]] || continue
    echo "Deleting old $project Release: $repo/$tag"
    gh release delete "$tag" --cleanup-tag --yes --repo "$repo" ||
      fail "Failed to delete $repo/$tag."
  done <<< "$entries"

  data="$(gh api --paginate "repos/$repo/releases?per_page=100" | jq -s 'add')" ||
    fail "Unable to recheck Releases in $repo."
  filtered="$(release_filter "$project" <<< "$data")" ||
    fail "Unable to re-identify $project Releases in $repo."
  remaining="$(jq 'length' <<< "$filtered")"
  [[ "$remaining" -eq 1 ]] || fail "Expected one $project Release in $repo; found $remaining."

  verify="$(jq -r '.[0].tag_name' <<< "$filtered")"
  [[ "$verify" == "$latest" ]] || fail "Latest $project Release changed during cleanup in $repo."
  echo "Retained latest $project Release: $repo/$latest"
}

[[ $# -ge 1 ]] || usage
action="$1"
shift

repo=""
branch=""
dir=""
project=""
force=false

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo) repo="${2:?}"; shift 2 ;;
    --branch) branch="${2:?}"; shift 2 ;;
    --dir) dir="${2:?}"; shift 2 ;;
    --project) project="${2:?}"; shift 2 ;;
    --force) force=true; shift ;;
    *) usage ;;
  esac
done

[[ "$repo" == */* ]] || usage
case "$action" in
  snapshot)
    [[ -n "$branch" && -z "$project" ]] || usage
    snapshot "$repo" "$branch" "$dir" "$force"
    ;;
  releases)
    [[ -n "$project" && -z "$branch" && -z "$dir" && "$force" == false ]] || usage
    releases "$repo" "$project"
    ;;
  *) usage ;;
esac
