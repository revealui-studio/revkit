#!/usr/bin/env bash
# test-fleet-tidy.sh: fleet-tidy dry run default, park-only and branch -d-only apply,
# report-only findings, refusals and symlink tricks. Uses a fake ~/revealfleet in a temp dir.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOL="$ROOT/shell/bin/fleet-tidy.sh"

pass=0
fail=0
pass() { echo "  PASS  $*"; pass=$((pass + 1)); }
fail() { echo "  FAIL  $*"; fail=$((fail + 1)); }

export GIT_AUTHOR_NAME=fleet-test GIT_AUTHOR_EMAIL=fleet-test@example.invalid
export GIT_COMMITTER_NAME=fleet-test GIT_COMMITTER_EMAIL=fleet-test@example.invalid
export GIT_CONFIG_NOSYSTEM=1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE REVEALFLEET_ROOT || true

TMP="$(mktemp -d)"
trap 'chmod -R u+rwx "$TMP" 2>/dev/null || true; rm -rf "$TMP"' EXIT
REAL_HOME_SAVED="${HOME:-}"

TODAY="$(date +%Y%m%d)"

# Fresh fake home with ~/revealfleet/{shared,_work,_parked}.
new_fleet() {
  T="$(mktemp -d "$TMP/case.XXXXXX")"
  export HOME="$T/home"
  F="$HOME/revealfleet"
  mkdir -p "$F/shared" "$F/_work" "$F/_parked"
}

mkrepo() {
  # $1 path, $2 base branch (default test)
  git init -q "$1"
  git -C "$1" commit -q --allow-empty -m base
  git -C "$1" branch -M "${2:-test}"
}

old() { touch -d '4 days ago' -- "$@"; }

snapshot() {
  # Everything under the temp case dir: type, perms, mtime, path, symlink target, file hash.
  (
    cd "$T"
    find . -printf '%y %m %T@ %p %l\n' | sort
    find . -type f -print0 | sort -z | xargs -0 -r sha256sum --
    find . -name .git -type d -prune -print0 | while IFS= read -r -d '' g; do
      git --git-dir="$g" for-each-ref --format='ref %(refname) %(objectname)'
      git --git-dir="$g" stash list --format='stash %gd %H' 2>/dev/null || true
    done
  )
}

run_tool() {
  set +e
  OUT="$(bash "$TOOL" "$@" 2>&1)"
  RC=$?
  set -e
}

has() { printf '%s\n' "$OUT" | grep -qF -- "$1"; }
hasnt() { ! has "$1"; }

echo "=== test-fleet-tidy.sh ==="

# 1. dry run is the default and changes nothing
new_fleet
mkrepo "$F/revkit"
git -C "$F/revkit" checkout -q -b chore/merged
git -C "$F/revkit" commit -q --allow-empty -m m
git -C "$F/revkit" checkout -q test
git -C "$F/revkit" merge -q --no-ff chore/merged -m merge
mkdir -p "$F/_work/20261201-old" "$F/_work/20261208-fresh" "$F/staging-top-20261201"
echo x > "$F/_work/20261201-old/file"
old "$F/_work/20261201-old" "$F/_work/20261201-old/file" "$F/staging-top-20261201"
before="$(snapshot)"
run_tool
after="$(snapshot)"
if [ "$RC" -eq 0 ] && has "DRY RUN (default)" && [ "$before" = "$after" ]; then
  pass "dry run (no flags) changes nothing"
else
  fail "dry run changed something or rc=$RC"
fi
if has "PARK     _work/20261201-old -> _parked/tidy-$TODAY/20261201-old" \
  && has "PARK     top-level/staging-top-20261201 -> _parked/tidy-$TODAY/staging-top-20261201" \
  && has "DELETE   revkit branch chore/merged"; then
  pass "dry run lists the planned parks and branch delete"
else
  fail "dry run plan lines missing: $OUT"
fi
run_tool --dry-run
if [ "$RC" -eq 0 ] && [ "$before" = "$(snapshot)" ]; then
  pass "--dry-run changes nothing"
else
  fail "--dry-run changed something"
fi

# 2. apply parks idle _work folders and idle stray top-level items, keeps recent
run_tool --apply
if [ "$RC" -eq 0 ] \
  && [ -d "$F/_parked/tidy-$TODAY/20261201-old" ] && [ -f "$F/_parked/tidy-$TODAY/20261201-old/file" ] \
  && [ -d "$F/_parked/tidy-$TODAY/staging-top-20261201" ] \
  && [ ! -e "$F/_work/20261201-old" ] && [ ! -e "$F/staging-top-20261201" ] \
  && [ -d "$F/_work/20261208-fresh" ]; then
  pass "apply parks idle _work and idle stray top-level items; recent _work folder stays"
else
  fail "apply park result wrong rc=$RC: $OUT"
fi
if git -C "$F/revkit" show-ref --verify --quiet refs/heads/chore/merged; then
  fail "merged branch not deleted on apply"
else
  pass "apply deletes a branch merged into local test with git branch -d"
fi

# 3. a folder whose own mtime is old but holds a recent file stays
new_fleet
mkdir -p "$F/_work/20261205-active/sub"
echo y > "$F/_work/20261205-active/sub/recent.txt"
old "$F/_work/20261205-active" "$F/_work/20261205-active/sub"
run_tool --apply
if [ -d "$F/_work/20261205-active" ] && has "KEEP     _work/20261205-active"; then
  pass "folder with a recent file inside stays (newest mtime in the tree)"
else
  fail "recent-inside folder was parked: $OUT"
fi

# 4. branch -d only merged; unmerged reported; stash reported and kept
new_fleet
mkrepo "$F/revkit"
(
  cd "$F/revkit"
  git checkout -q -b feat/merged-a; git commit -q --allow-empty -m a
  git checkout -q test; git merge -q --no-ff feat/merged-a -m ma
  git checkout -q -b feat/unmerged-b; git commit -q --allow-empty -m b
  git checkout -q test
  echo s > stash.txt; git add stash.txt; git stash -q
)
stash_before="$(git -C "$F/revkit" rev-parse refs/stash)"
run_tool --apply
stash_after="$(git -C "$F/revkit" rev-parse refs/stash 2>/dev/null || echo none)"
if ! git -C "$F/revkit" show-ref --verify --quiet refs/heads/feat/merged-a \
  && git -C "$F/revkit" show-ref --verify --quiet refs/heads/feat/unmerged-b; then
  pass "merged branch deleted, unmerged branch kept"
else
  fail "branch handling wrong: $(git -C "$F/revkit" branch)"
fi
if has "FINDING  revkit: branch feat/unmerged-b is not merged into test (report only)"; then
  pass "unmerged branch is reported"
else
  fail "unmerged branch not reported"
fi
if [ "$stash_before" = "$stash_after" ] && has "revkit: 1 stash entry (report only"; then
  pass "stash reported and not dropped"
else
  fail "stash changed or not reported"
fi

# 5. status uses master
new_fleet
mkrepo "$F/status" master
(
  cd "$F/status"
  git checkout -q -b chore/done; git commit -q --allow-empty -m d
  git checkout -q master; git merge -q --no-ff chore/done -m md
)
run_tool --apply
if has "OK       status on master" && ! git -C "$F/status" show-ref --verify --quiet refs/heads/chore/done; then
  pass "status: branch merged into master deleted, checkout master accepted"
else
  fail "status master handling: $OUT"
fi

# 6. clone not on its base branch: no deletion, reported
new_fleet
mkrepo "$F/revkit"
(
  cd "$F/revkit"
  git checkout -q -b wip; git commit -q --allow-empty -m w1
  git branch wip-sub
  git commit -q --allow-empty -m w2
)
run_tool --apply
if git -C "$F/revkit" show-ref --verify --quiet refs/heads/wip-sub \
  && has "revkit: checked out on wip (expected test); no branch deletion"; then
  pass "clone on another branch: branch merged only into HEAD is not deleted"
else
  fail "mismatched checkout deleted a branch: $OUT"
fi

# 7. extra worktree reported, branch checked out there not deleted
new_fleet
mkrepo "$F/revkit"
(
  cd "$F/revkit"
  git checkout -q -b feat/wt; git commit -q --allow-empty -m f
  git checkout -q test; git merge -q --no-ff feat/wt -m mw
  git worktree add -q "$T/extra-wt" feat/wt
)
run_tool --apply
if git -C "$F/revkit" show-ref --verify --quiet refs/heads/feat/wt \
  && has "revkit: 2 worktrees (extra worktrees are report only)" && [ -d "$T/extra-wt" ]; then
  pass "extra worktree reported and kept; its branch kept"
else
  fail "worktree handling: $OUT"
fi

# 8. stray top-level git clone: report only
new_fleet
mkrepo "$F/stray-restored"
old "$F/stray-restored"
run_tool --apply
if [ -d "$F/stray-restored/.git" ] && has "top-level git clone stray-restored is not in the canonical list"; then
  pass "stray top-level git clone reported, not parked"
else
  fail "stray git clone handling: $OUT"
fi

# 9. git clone in _work and folder containing a git repo: report only
new_fleet
mkrepo "$F/_work/20261201-clone"
mkdir -p "$F/_work/20261201-bundle"
mkrepo "$F/_work/20261201-bundle/inner-repo"
find -P "$F/_work" -exec touch -h -d '4 days ago' -- {} +
run_tool --apply
if [ -d "$F/_work/20261201-clone" ] && [ -d "$F/_work/20261201-bundle/inner-repo" ] \
  && has "_work/20261201-clone is a git clone" && has "_work/20261201-bundle contains a git repository"; then
  pass "git clones in _work are report only"
else
  fail "git clone in _work moved: $OUT"
fi

# 10. fleet root that is itself a git repo: dot entry and strays never moved
new_fleet
git init -q "$F"
mkdir -p "$F/stray-top"
old "$F/stray-top" "$F/.git"
run_tool --apply
if [ -d "$F/.git" ] && [ -d "$F/stray-top" ] && has "top-level dot entry .git" \
  && has "the fleet root itself is a git repository"; then
  pass "fleet root git repo: .git and top-level strays never moved"
else
  fail "fleet root git repo handling: $OUT"
fi

# 11. _parked older than 30 days reported with sha256, never moved
new_fleet
mkdir -p "$F/_parked/tidy-20261001"
echo z > "$F/_parked/tidy-20261001/z.txt"
touch -d '40 days ago' "$F/_parked/tidy-20261001" "$F/_parked/tidy-20261001/z.txt"
before="$(snapshot)"
run_tool --apply
if [ "$before" = "$(snapshot)" ] && printf '%s\n' "$OUT" | grep -qE 'archive candidate for E: sha256=[0-9a-f]{64}'; then
  pass "_parked older than 30 days reported with sha256, not moved"
else
  fail "archive report: $OUT"
fi

# 12. refusals: fleet root symlink, missing fleet root, REVEALFLEET_ROOT elsewhere
new_fleet
mv "$F" "$T/real-fleet"
ln -s "$T/real-fleet" "$F"
before="$(snapshot)"
run_tool --apply
if [ "$RC" -eq 2 ] && has "is a symlink" && [ "$before" = "$(snapshot)" ]; then
  pass "refuses when ~/revealfleet is a symlink"
else
  fail "symlinked fleet root rc=$RC: $OUT"
fi

new_fleet
rmdir "$F/shared" "$F/_work" "$F/_parked"; rmdir "$F"
run_tool
if [ "$RC" -eq 2 ] && has "is not a directory"; then
  pass "refuses when ~/revealfleet does not exist"
else
  fail "missing fleet root rc=$RC: $OUT"
fi

new_fleet
mkdir -p "$T/other-root"
before="$(snapshot)"
REVEALFLEET_ROOT="$T/other-root" run_tool --apply
if [ "$RC" -eq 2 ] && has "REVEALFLEET_ROOT=" && [ "$before" = "$(snapshot)" ]; then
  pass "refuses when REVEALFLEET_ROOT points outside ~/revealfleet"
else
  fail "REVEALFLEET_ROOT override rc=$RC: $OUT"
fi

# 13. symlink tricks inside the fleet
new_fleet
mkdir -p "$T/outside/_work-target/20261201-old"
old "$T/outside/_work-target/20261201-old"
rmdir "$F/_work"; ln -s "$T/outside/_work-target" "$F/_work"
before="$(snapshot)"
run_tool --apply
if [ -d "$T/outside/_work-target/20261201-old" ] && [ "$before" = "$(snapshot)" ] \
  && has "_work is a symlink; its contents are not inspected"; then
  pass "_work symlink: contents outside the fleet untouched"
else
  fail "_work symlink: $OUT"
fi

new_fleet
mkdir -p "$T/outside/parked-target" "$F/_work/20261201-old"
old "$F/_work/20261201-old"
rmdir "$F/_parked"; ln -s "$T/outside/parked-target" "$F/_parked"
run_tool --apply
if [ -d "$F/_work/20261201-old" ] && [ -z "$(ls -A "$T/outside/parked-target")" ] \
  && has "_parked is a symlink or not a directory; not parked"; then
  pass "_parked symlink to outside: nothing parked there"
else
  fail "_parked symlink: $OUT"
fi

new_fleet
mkdir -p "$T/outside/sub-target" "$F/_work/20261201-old"
old "$F/_work/20261201-old"
ln -s "$T/outside/sub-target" "$F/_parked/tidy-$TODAY"
run_tool --apply
if [ -d "$F/_work/20261201-old" ] && [ -z "$(ls -A "$T/outside/sub-target")" ] \
  && has "_parked/tidy-$TODAY is a symlink or not a directory; not parked"; then
  pass "_parked/tidy-DATE symlink to outside: nothing parked there"
else
  fail "park subfolder symlink: $OUT"
fi

new_fleet
mkdir -p "$T/outside/victim"
ln -s "$T/outside/victim" "$F/_work/20261201-link"
touch -h -d '4 days ago' "$F/_work/20261201-link"
ln -s "$T/outside/victim" "$F/top-link"
touch -h -d '4 days ago' "$F/top-link"
run_tool --apply
if [ -L "$F/_work/20261201-link" ] && [ -L "$F/top-link" ] && [ -d "$T/outside/victim" ] \
  && has "_work/20261201-link is a symlink (never moved)" && has "top-level symlink top-link"; then
  pass "symlink staging items are reported, never moved"
else
  fail "symlink item: $OUT"
fi

# 14. destination exists: no overwrite
new_fleet
mkdir -p "$F/_work/dup" "$F/_parked/tidy-$TODAY/dup"
echo new > "$F/_work/dup/a"; echo old > "$F/_parked/tidy-$TODAY/dup/a"
old "$F/_work/dup" "$F/_work/dup/a"
run_tool --apply
if [ "$(cat "$F/_parked/tidy-$TODAY/dup/a")" = old ] && [ -f "$F/_work/dup/a" ] && has "already exists; not parked, no overwrite"; then
  pass "existing destination is never overwritten"
else
  fail "overwrite check: $OUT"
fi

# 15. unknown argument
new_fleet
run_tool --force
if [ "$RC" -eq 1 ] && has "unknown argument: --force"; then
  pass "unknown argument rejected"
else
  fail "unknown argument rc=$RC"
fi

# 17. M1: nested bare repositories at any depth are report only
new_fleet
mkdir -p "$F/_work/20261201-nested-bare" "$F/_work/20261201-deep/a/b/c" "$F/top-staging-bare"
git init -q --bare "$F/_work/20261201-nested-bare/inner.git"
git init -q --bare "$F/_work/20261201-deep/a/b/c/deep.git"
git init -q --bare "$F/top-staging-bare/x/y.git"
mkdir -p "$F/_work/20261201-plain-dir"
find -P "$F" -exec touch -h -d '5 days ago' -- {} +
run_tool --apply
if [ -d "$F/_work/20261201-nested-bare/inner.git" ] && [ -d "$F/_work/20261201-deep/a/b/c/deep.git" ] \
  && [ -d "$F/top-staging-bare/x/y.git" ] \
  && has "_work/20261201-nested-bare contains a git repository" \
  && has "_work/20261201-deep contains a git repository" \
  && has "top-staging-bare contains a git repository"; then
  pass "nested bare repos (inner.git, deep, top-level staging) are report only"
else
  fail "nested bare repo moved or not reported: $OUT"
fi
if [ -d "$F/_parked/tidy-$TODAY/20261201-plain-dir" ]; then
  pass "plain idle folder without a git repo is still parked"
else
  fail "plain idle folder not parked: $OUT"
fi

# 18. a bare repo that is itself a _work item, and a top-level bare repo
new_fleet
git init -q --bare "$F/_work/20261201-bare.git"
git init -q --bare "$F/stray-bare.git"
find -P "$F" -exec touch -h -d '5 days ago' -- {} +
run_tool --apply
if [ -d "$F/_work/20261201-bare.git" ] && [ -d "$F/stray-bare.git" ] \
  && has "_work/20261201-bare.git is a git clone" \
  && has "top-level git clone stray-bare.git is not in the canonical list"; then
  pass "bare repo as a _work item or top-level item is report only"
else
  fail "bare repo item handling: $OUT"
fi

# 19. L1: idle threshold parsing
new_fleet
mkdir -p "$F/_work/20261208-30h" "$F/_work/20261208-2h"
find -P "$F/_work/20261208-30h" -exec touch -h -d '30 hours ago' -- {} +
find -P "$F/_work/20261208-2h" -exec touch -h -d '2 hours ago' -- {} +
FLEET_TIDY_IDLE_HOURS=0 run_tool --apply
if [ "$RC" -eq 0 ] && [ -d "$F/_work/20261208-2h" ] && has "below the minimum 24; using 24" && has "idle threshold: 24h"; then
  pass "idle hours 0 is raised to 24 (2h-old item stays)"
else
  fail "idle hours 0: rc=$RC $OUT"
fi
# At the 24h floor the 30h-old item is parked; that is the floor working.
[ -d "$F/_parked/tidy-$TODAY/20261208-30h" ] && pass "30h-old item parked at the 24h floor" || fail "30h item not parked at 24h floor"
new_fleet
mkdir -p "$F/_work/20261208-2h"
find -P "$F/_work/20261208-2h" -exec touch -h -d '2 hours ago' -- {} +
FLEET_TIDY_IDLE_HOURS=08 run_tool --apply
if [ "$RC" -eq 0 ] && [ -d "$F/_work/20261208-2h" ] && has "FLEET_TIDY_IDLE_HOURS=8 is below" && has "idle threshold: 24h"; then
  pass "idle hours 08 read as base 10 (8), raised to 24"
else
  fail "idle hours 08: rc=$RC $OUT"
fi
before="$(snapshot)"
FLEET_TIDY_IDLE_HOURS=99999999999999999999 run_tool --apply
if [ "$RC" -eq 1 ] && [ "$before" = "$(snapshot)" ] && has "too large"; then
  pass "huge idle hours refused, nothing changed"
else
  fail "huge idle hours: rc=$RC $OUT"
fi
FLEET_TIDY_IDLE_HOURS=8761 run_tool --apply
if [ "$RC" -eq 1 ] && [ "$before" = "$(snapshot)" ] && has "above the maximum 8760"; then
  pass "idle hours 8761 refused, nothing changed"
else
  fail "idle hours 8761: rc=$RC $OUT"
fi
FLEET_TIDY_IDLE_HOURS=abc run_tool --apply
if [ "$RC" -eq 1 ] && [ "$before" = "$(snapshot)" ] && has "must be a whole number in digits (got abc)"; then
  pass "non-numeric idle hours refused, nothing changed"
else
  fail "non-numeric idle hours: rc=$RC $OUT"
fi
FLEET_TIDY_IDLE_HOURS=-5 run_tool --apply
if [ "$RC" -eq 1 ] && [ "$before" = "$(snapshot)" ]; then
  pass "negative idle hours refused, nothing changed"
else
  fail "negative idle hours: rc=$RC $OUT"
fi
FLEET_TIDY_IDLE_HOURS=0048 run_tool
if [ "$RC" -eq 0 ] && has "idle threshold: 48h"; then
  pass "leading zeros 0048 read as base 10 (48)"
else
  fail "0048: rc=$RC $OUT"
fi

# 20. extra canonical clones: default none, FLEET_TIDY_EXTRA_CLONES, local config file
new_fleet
unset FLEET_TIDY_EXTRA_CLONES XDG_CONFIG_HOME || true
mkrepo "$F/extra-clone-fixture"
run_tool
if [ "$RC" -eq 0 ] && has "top-level git clone extra-clone-fixture is not in the canonical list" \
  && hasnt "OK       extra-clone-fixture/ (canonical clone)"; then
  pass "default: no extra canonical clones (fixture clone is reported, not canonical)"
else
  fail "default extra clones: rc=$RC $OUT"
fi
run_tool --apply
if [ -d "$F/extra-clone-fixture/.git" ] && [ ! -e "$F/_parked/tidy-$TODAY/extra-clone-fixture" ]; then
  pass "default: unlisted git clone is never moved by apply"
else
  fail "unlisted git clone moved: $OUT"
fi

FLEET_TIDY_EXTRA_CLONES=extra-clone-fixture run_tool
if [ "$RC" -eq 0 ] && has "OK       extra-clone-fixture/ (canonical clone)" \
  && hasnt "top-level git clone extra-clone-fixture is not in the canonical list"; then
  pass "FLEET_TIDY_EXTRA_CLONES adds an extra canonical clone"
else
  fail "env extra clone: rc=$RC $OUT"
fi
FLEET_TIDY_EXTRA_CLONES="other-fixture, extra-clone-fixture" run_tool
if [ "$RC" -eq 0 ] && has "OK       extra-clone-fixture/ (canonical clone)"; then
  pass "FLEET_TIDY_EXTRA_CLONES accepts comma and space separators"
else
  fail "env comma separators: rc=$RC $OUT"
fi

mkdir -p "$HOME/.config/revealfleet"
printf '# local extra clones\n\nextra-clone-fixture\n' > "$HOME/.config/revealfleet/fleet-tidy-extra-clones"
run_tool
if [ "$RC" -eq 0 ] && has "OK       extra-clone-fixture/ (canonical clone)"; then
  pass "local config file adds an extra canonical clone (comments and blank lines ignored)"
else
  fail "local config extra clone: rc=$RC $OUT"
fi
mkdir -p "$T/xdg/revealfleet"
printf 'extra-clone-fixture\n' > "$T/xdg/revealfleet/fleet-tidy-extra-clones"
rm -f "$HOME/.config/revealfleet/fleet-tidy-extra-clones"
XDG_CONFIG_HOME="$T/xdg" run_tool
if [ "$RC" -eq 0 ] && has "OK       extra-clone-fixture/ (canonical clone)"; then
  pass "XDG_CONFIG_HOME selects the local config file"
else
  fail "XDG config extra clone: rc=$RC $OUT"
fi
rm -rf "$T/xdg"

# 21. extra canonical clones: bad names and symlinked config are refused (exit 2)
bad_case() {
  # $1 label, rest: env assignments handled by caller
  local label="$1"
  before="$(snapshot)"
  shift
  "$@"
  if [ "$RC" -eq 2 ] && has "REFUSED: EXTRA_CLONE_" && [ "$before" = "$(snapshot)" ]; then
    pass "bad extra clone refused: $label"
  else
    fail "bad extra clone not refused ($label): rc=$RC $OUT"
  fi
}
bad_env() { FLEET_TIDY_EXTRA_CLONES="$1" run_tool; }
bad_env "../escape";      bad_case "slash and dot-dot"
bad_env "a/b";            bad_case "slash"
bad_env "..";             bad_case "dot-dot"
bad_env "a..b";           bad_case "embedded dot-dot"
bad_env "-lead";          bad_case "leading dash"
bad_env "Upper";          bad_case "uppercase"
mkdir -p "$HOME/.config/revealfleet"
printf 'tab\there\n' > "$HOME/.config/revealfleet/fleet-tidy-extra-clones"
run_tool; bad_case "whitespace inside a name (local config)"
rm -f "$HOME/.config/revealfleet/fleet-tidy-extra-clones"
bad_env "$(printf 'ctl\001x')";  bad_case "control character"
bad_env "$(printf 'a%.0s' $(seq 1 65))"; bad_case "65 characters"
bad_env "_work";          bad_case "layout folder name"
many=""; for i in $(seq 1 21); do many="$many c$i"; done
bad_env "$many";          bad_case "21 extra names"
XDG_CONFIG_HOME="relative/config" run_tool; bad_case "relative XDG_CONFIG_HOME"

mkdir -p "$HOME/.config/revealfleet"
printf 'extra-clone-fixture\n../bad\n' > "$HOME/.config/revealfleet/fleet-tidy-extra-clones"
before="$(snapshot)"
run_tool
if [ "$RC" -eq 2 ] && has "REFUSED: EXTRA_CLONE_NAME_FAIL" && has "local extra-clones config" && [ "$before" = "$(snapshot)" ]; then
  pass "bad name in the local config file refused (exit 2), nothing changed"
else
  fail "bad name in local config: rc=$RC $OUT"
fi
rm -f "$HOME/.config/revealfleet/fleet-tidy-extra-clones"
printf 'extra-clone-fixture\n' > "$T/elsewhere-clones"
ln -s "$T/elsewhere-clones" "$HOME/.config/revealfleet/fleet-tidy-extra-clones"
before="$(snapshot)"
run_tool
if [ "$RC" -eq 2 ] && has "REFUSED: EXTRA_CLONE_CONFIG_SYMLINK_FAIL" && [ "$before" = "$(snapshot)" ]; then
  pass "symlinked local config file refused (exit 2), not followed"
else
  fail "symlinked config: rc=$RC $OUT"
fi
rm -f "$HOME/.config/revealfleet/fleet-tidy-extra-clones"
rmdir "$HOME/.config/revealfleet"
mkdir -p "$T/realcfg"; printf 'extra-clone-fixture\n' > "$T/realcfg/fleet-tidy-extra-clones"
ln -s "$T/realcfg" "$HOME/.config/revealfleet"
run_tool
if [ "$RC" -eq 2 ] && has "REFUSED: EXTRA_CLONE_CONFIG_SYMLINK_FAIL"; then
  pass "symlinked config directory refused (exit 2), not followed"
else
  fail "symlinked config dir: rc=$RC $OUT"
fi
rm -f "$HOME/.config/revealfleet"

# a top-level symlink whose name is an extra clone is not followed
ln -s "$F/extra-clone-fixture" "$F/extra-link"
FLEET_TIDY_EXTRA_CLONES=extra-link run_tool --apply
if [ -L "$F/extra-link" ] && has "top-level symlink extra-link" && hasnt "OK       extra-link/ (canonical clone)"; then
  pass "top-level symlink named as an extra clone is reported, not followed"
else
  fail "symlink extra clone: rc=$RC $OUT"
fi
unset FLEET_TIDY_EXTRA_CLONES || true

# 16. static safety checks on the tool source
if grep -nE '(^|[^[:alnum:]_-])(rm|rmdir|unlink|sudo|shred)([[:space:]]|$)' "$TOOL" | grep -vE '^[0-9]+:[[:space:]]*#' | grep -q .; then
  fail "tool source contains a delete or sudo command"
else
  pass "tool source has no rm, rmdir, unlink, shred or sudo"
fi
if grep -nE 'branch[[:space:]]+(-D|--delete[[:space:]]+--force)|stash[[:space:]]+(drop|clear|pop)|worktree[[:space:]]+(remove|prune)|remote[[:space:]]+(remove|set-url)|push' "$TOOL" | grep -vE '^[0-9]+:[[:space:]]*#' | grep -q .; then
  fail "tool source contains a destructive git command"
else
  pass "tool source has no git branch -D, stash drop, worktree remove, remote change or push"
fi
if grep -n '/mnt/' "$TOOL" | grep -q .; then
  fail "tool references /mnt"
else
  pass "tool never references /mnt (no Windows drive or cloud sync folder path)"
fi

export HOME="$REAL_HOME_SAVED"
echo "--- $pass passed, $fail failed ---"
[ "$fail" -eq 0 ]
