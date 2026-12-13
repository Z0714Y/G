#!/usr/bin/env bash
set -Eeuo pipefail
set -x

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
  git -C "$dir" branch -M main
  local old
  old="$(git -C "$dir" rev-parse HEAD)"
  echo new > "$dir/data"
  git -C "$dir" commit -am new >/dev/null
  local new
  new="$(git -C "$dir" rev-parse HEAD)"
  git -C "$dir" push origin HEAD:main >/dev/null 2>&1
  printf '%s %s' "$old" "$new"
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
git -C "$tmp/g-work" push origin "$g_new:refs/heads/mmdb" >/dev/null 2>&1
G_DIR="$tmp/g-work" G_OLD_SHA="$g_old" G_NEW_SHA="$g_new"
G_PUSHED=true G_DRAFT_ATTEMPTED=true G_TAG="g-tag" G_RELEASE_ID=1 G_TARGET_SHA="$g_new"
R_PUSHED=false R_DRAFT_ATTEMPTED=false
cleanup_release() { return 0; }
rollback
eq "$(git -C "$tmp/g-work" ls-remote origin refs/heads/mmdb | awk '{print $1}')" "$g_old" "G rollback after R push failure"
pass "G branch is restored when the later R push did not complete"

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

echo "All publish transaction tests passed."
