#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export GITHUB_REPOSITORY="Z0714Y/G"
export GITHUB_TOKEN="test-g"
export TOKEN="test-r"
export GITHUB_STEP_SUMMARY="$(mktemp)"
export FORCE_UPDATE=false CN_REBUILT=false ASN_REBUILT=false
source "$ROOT/scripts/publish.sh"
rm -rf "$WORK_DIR"

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }
eq() { [[ "$1" == "$2" ]] || fail "$3: got '$1', want '$2'"; }

setup_repo() {
  local root="$1" dir="$2"
  mkdir -p "$root"
  git init --bare "$root/remote.git" >/dev/null
  git clone "$root/remote.git" "$dir" >/dev/null 2>&1
  git -C "$dir" config user.name test
  git -C "$dir" config user.email test@example.invalid
  echo old > "$dir/data"
  git -C "$dir" add data
  git -C "$dir" commit -m old >/dev/null
  git -C "$dir" push origin HEAD:main >/dev/null 2>&1
  local old
  old="$(git -C "$dir" rev-parse HEAD)"
  echo new > "$dir/data"
  git -C "$dir" commit -am new >/dev/null
  local new
  new="$(git -C "$dir" rev-parse HEAD)"
  git -C "$dir" push origin HEAD:main >/dev/null 2>&1
  printf '%s %s\n' "$old" "$new"
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp" "$GITHUB_STEP_SUMMARY"' EXIT

# Normal rollback restores only the commit created by this transaction.
read -r old new < <(setup_repo "$tmp/normal" "$tmp/normal-work")
rollback_branch test AUTH "$tmp/normal-work" main "$old" "$new"
eq "$(git -C "$tmp/normal-work" ls-remote origin refs/heads/main | awk '{print $1}')" "$old" "normal rollback"
pass "branch rollback restores the recorded old SHA"

# A concurrent update must never be overwritten.
read -r old new < <(setup_repo "$tmp/race" "$tmp/race-work")
echo concurrent > "$tmp/race-work/data"
git -C "$tmp/race-work" commit -am concurrent >/dev/null
other="$(git -C "$tmp/race-work" rev-parse HEAD)"
git -C "$tmp/race-work" push origin HEAD:main >/dev/null 2>&1
if rollback_branch test AUTH "$tmp/race-work" main "$old" "$new"; then
  fail "rollback accepted a concurrently moved branch"
fi
eq "$(git -C "$tmp/race-work" ls-remote origin refs/heads/main | awk '{print $1}')" "$other" "concurrent branch"
pass "concurrent branch update is preserved and rollback is refused"

# Exercise the rollback coordinator for a successful G push followed by R push failure.
read -r g_old g_new < <(setup_repo "$tmp/g" "$tmp/g-work")
git -C "$tmp/g-work" push origin "$g_old:refs/heads/mmdb" >/dev/null 2>&1
git -C "$tmp/g-work" push origin "$g_new:refs/heads/mmdb" >/dev/null 2>&1
G_DIR="$tmp/g-work" G_OLD_SHA="$g_old" G_NEW_SHA="$g_new"
G_PUSHED=true G_DRAFT_ATTEMPTED=true G_TAG="g-tag" G_RELEASE_ID=1 G_TARGET_SHA="$g_new"
R_PUSHED=false R_DRAFT_ATTEMPTED=false
cleanup_release() { return 0; }
rollback
eq "$(git -C "$tmp/g-work" ls-remote origin refs/heads/mmdb | awk '{print $1}')" "$g_old" "G rollback after R push failure"
pass "G branch is restored when the later R push did not complete"

# R-only rollback after its branch push succeeds but Draft preparation fails.
read -r r_old r_new < <(setup_repo "$tmp/r" "$tmp/r-work")
git -C "$tmp/r-work" push origin "$r_old:refs/heads/GeoIP" >/dev/null 2>&1
git -C "$tmp/r-work" push origin "$r_new:refs/heads/GeoIP" >/dev/null 2>&1
R_DIR="$tmp/r-work" R_OLD_SHA="$r_old" R_NEW_SHA="$r_new"
R_PUSHED=true R_DRAFT_ATTEMPTED=true R_TAG="r-tag" R_RELEASE_ID=2
G_PUSHED=false G_DRAFT_ATTEMPTED=false
rollback
eq "$(git -C "$tmp/r-work" ls-remote origin refs/heads/GeoIP | awk '{print $1}')" "$r_old" "R rollback after Draft failure"
pass "R branch is restored when its Draft preparation fails"

# Both branches are restored when the second Release cannot be published.
read -r g_old g_new < <(setup_repo "$tmp/both-g" "$tmp/both-g-work")
read -r r_old r_new < <(setup_repo "$tmp/both-r" "$tmp/both-r-work")
git -C "$tmp/both-g-work" push origin "$g_old:refs/heads/mmdb" >/dev/null 2>&1
git -C "$tmp/both-g-work" push origin "$g_new:refs/heads/mmdb" >/dev/null 2>&1
git -C "$tmp/both-r-work" push origin "$r_old:refs/heads/GeoIP" >/dev/null 2>&1
git -C "$tmp/both-r-work" push origin "$r_new:refs/heads/GeoIP" >/dev/null 2>&1
G_DIR="$tmp/both-g-work" G_OLD_SHA="$g_old" G_NEW_SHA="$g_new"
R_DIR="$tmp/both-r-work" R_OLD_SHA="$r_old" R_NEW_SHA="$r_new"
G_PUSHED=true R_PUSHED=true
G_DRAFT_ATTEMPTED=true R_DRAFT_ATTEMPTED=true
G_TAG="both-g" R_TAG="both-r" G_RELEASE_ID=3 R_RELEASE_ID=4
rollback
eq "$(git -C "$tmp/both-g-work" ls-remote origin refs/heads/mmdb | awk '{print $1}')" "$g_old" "combined G rollback"
eq "$(git -C "$tmp/both-r-work" ls-remote origin refs/heads/GeoIP | awk '{print $1}')" "$r_old" "combined R rollback"
pass "both branch heads are restored after a later publication failure"

# Without a confirmed Release ID, cleanup must not touch a pre-existing tag.
cleanup_release test token existing-tag "" "" "$g_new"
pass "Release cleanup is skipped without confirmed transaction ownership"

# Existing tags must not be treated as resources created by this transaction.
gh() {
  case "$MOCK_MODE:$*" in
    preexisting:*git/ref/tags*) printf '{"ref":"refs/tags/test-tag"}';;
    create:*git/ref/tags*) echo "HTTP 404" >&2; return 1;;
    create:*releases/tags/test-tag*) printf '{"id":123}';;
    create:*releases/123*) printf '{"tag_name":"test-tag","name":"test-tag","target_commitish":"target","body":"notes","draft":true,"assets":[]}';;
    create:*release\ create*) return 0;;
    create:*release\ upload*) return 1;;
    *) echo "Unexpected mock command: $*" >&2; return 1;;
  esac
}
state="$tmp/preexisting-id"
if MOCK_MODE=preexisting create_draft test token test-tag target notes publish "$state"; then
  fail "create_draft accepted a pre-existing tag"
fi
[[ ! -s "$state" ]] || fail "pre-existing tag was recorded as transaction-owned"
pass "pre-existing tags are not recorded for cleanup"

state="$tmp/created-id"
if MOCK_MODE=create create_draft test token test-tag target notes publish "$state"; then
  fail "mock asset upload unexpectedly succeeded"
fi
eq "$(cat "$state")" "123" "created Draft ownership state"
unset -f gh
pass "a confirmed Draft is recorded before asset upload, allowing safe cleanup after upload failure"

# A publish request can time out after succeeding remotely; inspect remote state before failing.
mock="$tmp/bin"
mkdir -p "$mock"
cat > "$mock/gh" <<'MOCK'
#!/usr/bin/env bash
case "$*" in
  *"--method PATCH"*) exit 1 ;;
  *"--jq .draft"*) printf '%s\n' "${MOCK_DRAFT_STATE:-false}" ;;
  *) exit 1 ;;
esac
MOCK
chmod +x "$mock/gh"
PATH="$mock:$PATH" MOCK_DRAFT_STATE=false publish_draft test token 1 tag
pass "publish timeout is accepted when remote state confirms publication"
if PATH="$mock:$PATH" MOCK_DRAFT_STATE=true publish_draft test token 1 tag; then
  fail "publish_draft accepted a still-draft Release"
fi
pass "publish failure is detected when remote state remains draft"

# Resolve nested annotated tags until the final commit object.
gh() {
  case "$*" in
    *git/ref/tags/nested-tag*)
      printf '{"object":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","type":"tag"}}'
      ;;
    *git/tags/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*)
      printf '{"object":{"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","type":"tag"}}'
      ;;
    *git/tags/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb*)
      printf '{"object":{"sha":"cccccccccccccccccccccccccccccccccccccccc","type":"commit"}}'
      ;;
    *) echo "Unexpected nested-tag mock: $*" >&2; return 1 ;;
  esac
}
eq "$(tag_target_sha test token nested-tag)" "cccccccccccccccccccccccccccccccccccccccc" "nested annotated tag target"
unset -f gh
pass "nested annotated tags resolve to the final commit"

# A timed-out Release DELETE is accepted only when a follow-up read confirms deletion.
MOCK_RELEASE_FILE="$tmp/release-state"
MOCK_TAG_FILE="$tmp/tag-state"
: > "$MOCK_RELEASE_FILE"
: > "$MOCK_TAG_FILE"
gh() {
  case "$*" in
    *"repos/test/releases/123"*)
      if [[ "$*" == *"--method DELETE"* ]]; then
        rm -f "$MOCK_RELEASE_FILE"
        return 1
      fi
      if [[ ! -f "$MOCK_RELEASE_FILE" ]]; then
        echo "HTTP 404" >&2
        return 1
      fi
      printf '{"tag_name":"test-tag","name":"test-tag","target_commitish":"target","body":"notes"}'
      ;;
    *"repos/test/git/ref/tags/test-tag"*)
      if [[ ! -f "$MOCK_TAG_FILE" ]]; then
        echo "HTTP 404" >&2
        return 1
      fi
      printf '{"object":{"sha":"cccccccccccccccccccccccccccccccccccccccc","type":"commit"}}'
      ;;
    *"repos/test/git/refs/tags/test-tag"*)
      rm -f "$MOCK_TAG_FILE"
      ;;
    *) echo "Unexpected cleanup mock: $*" >&2; return 1 ;;
  esac
}
cleanup_release test token test-tag 123 notes target
[[ ! -f "$MOCK_RELEASE_FILE" ]] || fail "ambiguous Release DELETE was not reconciled"
[[ ! -f "$MOCK_TAG_FILE" ]] || fail "tag was not deleted after Release deletion was confirmed"
unset -f gh
pass "ambiguous Release deletion is reconciled against remote state"

# A failed tag DELETE is accepted only when a follow-up read confirms the tag is gone.
: > "$MOCK_RELEASE_FILE"
: > "$MOCK_TAG_FILE"
gh() {
  case "$*" in
    *"repos/test/releases/123"*)
      if [[ "$*" == *"--method DELETE"* ]]; then
        rm -f "$MOCK_RELEASE_FILE"
        return 0
      fi
      if [[ ! -f "$MOCK_RELEASE_FILE" ]]; then
        echo "HTTP 404" >&2
        return 1
      fi
      printf '{"tag_name":"test-tag","name":"test-tag","target_commitish":"target","body":"notes"}'
      ;;
    *"repos/test/git/ref/tags/test-tag"*)
      if [[ ! -f "$MOCK_TAG_FILE" ]]; then
        echo "HTTP 404" >&2
        return 1
      fi
      printf '{"object":{"sha":"cccccccccccccccccccccccccccccccccccccccc","type":"commit"}}'
      ;;
    *"repos/test/git/refs/tags/test-tag"*)
      rm -f "$MOCK_TAG_FILE"
      return 1
      ;;
    *) echo "Unexpected tag cleanup mock: $*" >&2; return 1 ;;
  esac
}
cleanup_release test token test-tag 123 notes target
[[ ! -f "$MOCK_TAG_FILE" ]] || fail "ambiguous tag DELETE was not reconciled"
unset -f gh
pass "ambiguous tag deletion is reconciled against remote state"

echo "All publish transaction tests passed."
