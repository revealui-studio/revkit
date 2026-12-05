#!/usr/bin/env bash
# Tests for scripts/ci/leak-scan-rate-limit.sh. No network, no secrets.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RL="$ROOT/scripts/ci/leak-scan-rate-limit.sh"
PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

SHA1=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
SHA2=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
SHA3=cccccccccccccccccccccccccccccccccccccccc

run() {
  local out=$1
  shift
  set +e
  "$@" >"$out" 2>&1
  echo $? >"${out}.rc"
  set -e
}

base=(bash "$RL" --repo revealui-studio/leak-scan-canary --pr 7 --state-dir "$TMP/state")

# First six admissions of distinct shas succeed.
for i in 1 2 3 4 5 6; do
  sha=$(printf '%040d' "$i")
  run "$TMP/a$i.out" env LEAK_SCAN_NOW=1000 LEAK_SCAN_RATE_LIMIT=6 "${base[@]}" --sha "$sha"
  if [[ "$(cat "$TMP/a$i.out.rc")" == "0" ]] && grep -q "^admit $i/6$" "$TMP/a$i.out"; then
    pass "admission $i of 6"
  else
    fail "admission $i: rc=$(cat "$TMP/a$i.out.rc") out=$(cat "$TMP/a$i.out")"
  fi
done

# Seventh distinct sha is denied.
sha7=$(printf '%040d' 7)
run "$TMP/deny.out" env LEAK_SCAN_NOW=1000 LEAK_SCAN_RATE_LIMIT=6 "${base[@]}" --sha "$sha7"
if [[ "$(cat "$TMP/deny.out.rc")" == "1" ]] && grep -q '^deny 6/6$' "$TMP/deny.out"; then
  pass "seventh distinct sha is denied"
else
  fail "deny: rc=$(cat "$TMP/deny.out.rc") out=$(cat "$TMP/deny.out")"
fi

# Repeat of an already admitted sha is allowed without consuming a slot.
sha1=$(printf '%040d' 1)
run "$TMP/repeat.out" env LEAK_SCAN_NOW=1500 LEAK_SCAN_RATE_LIMIT=6 "${base[@]}" --sha "$sha1"
if [[ "$(cat "$TMP/repeat.out.rc")" == "0" ]] && grep -q "^admit-repeat ${sha1:0:8}$" "$TMP/repeat.out"; then
  pass "repeat sha is admitted without a new slot"
else
  fail "repeat: rc=$(cat "$TMP/repeat.out.rc") out=$(cat "$TMP/repeat.out")"
fi

# After the window, a new sha is admitted.
run "$TMP/window.out" env LEAK_SCAN_NOW=5000 LEAK_SCAN_RATE_WINDOW_SECS=3600 LEAK_SCAN_RATE_LIMIT=6 \
  "${base[@]}" --sha "$SHA1"
if [[ "$(cat "$TMP/window.out.rc")" == "0" ]] && grep -q '^admit 1/6$' "$TMP/window.out"; then
  pass "window expiry admits a new sha"
else
  fail "window: rc=$(cat "$TMP/window.out.rc") out=$(cat "$TMP/window.out")"
fi

# Bad repo, pr, sha.
run "$TMP/bad-repo.out" bash "$RL" --repo '../evil' --pr 1 --state-dir "$TMP/state"
if [[ "$(cat "$TMP/bad-repo.out.rc")" == "2" ]]; then
  pass "invalid repo exits 2"
else
  fail "invalid repo: rc=$(cat "$TMP/bad-repo.out.rc") out=$(cat "$TMP/bad-repo.out")"
fi
run "$TMP/bad-pr.out" bash "$RL" --repo revealui-studio/leak-scan-canary --pr 0 --state-dir "$TMP/state"
if [[ "$(cat "$TMP/bad-pr.out.rc")" == "2" ]]; then
  pass "invalid PR exits 2"
else
  fail "invalid PR: rc=$(cat "$TMP/bad-pr.out.rc")"
fi
run "$TMP/bad-sha.out" bash "$RL" --repo revealui-studio/leak-scan-canary --pr 1 --state-dir "$TMP/state" --sha abc
if [[ "$(cat "$TMP/bad-sha.out.rc")" == "2" ]]; then
  pass "invalid sha exits 2"
else
  fail "invalid sha: rc=$(cat "$TMP/bad-sha.out.rc")"
fi

# Isolation: a different PR is not affected by the first PR's count.
run "$TMP/other-pr.out" env LEAK_SCAN_NOW=1000 LEAK_SCAN_RATE_LIMIT=6 \
  bash "$RL" --repo revealui-studio/leak-scan-canary --pr 8 --state-dir "$TMP/state" --sha "$SHA2"
if [[ "$(cat "$TMP/other-pr.out.rc")" == "0" ]] && grep -q '^admit 1/6$' "$TMP/other-pr.out"; then
  pass "a different PR has its own limit"
else
  fail "other PR: rc=$(cat "$TMP/other-pr.out.rc") out=$(cat "$TMP/other-pr.out")"
fi

# Unused SHA3 keeps the file from looking unused to shellcheck-unaware readers.
: "$SHA3"

# --- per-repository cap: many PRs cannot dodge it ---
REPO2=revealui-studio/other-repo
for i in 1 2 3 4 5; do
  run "$TMP/rc$i.out" env LEAK_SCAN_NOW=2000 LEAK_SCAN_RATE_LIMIT=6 LEAK_SCAN_REPO_RATE_LIMIT=5 \
    bash "$RL" --repo "$REPO2" --pr "$i" --state-dir "$TMP/state" --sha "$(printf '%040d' $((100 + i)))"
done
run "$TMP/rc6.out" env LEAK_SCAN_NOW=2000 LEAK_SCAN_RATE_LIMIT=6 LEAK_SCAN_REPO_RATE_LIMIT=5 \
  bash "$RL" --repo "$REPO2" --pr 6 --state-dir "$TMP/state" --sha "$(printf '%040d' 106)"
if [[ "$(cat "$TMP/rc5.out.rc")" == "0" && "$(cat "$TMP/rc6.out.rc")" == "1" ]] \
  && grep -q '^deny-repo 5/5$' "$TMP/rc6.out"; then
  pass "repository cap denies a sixth PR even though each PR is under its own cap"
else
  fail "repo cap: rc5=$(cat "$TMP/rc5.out.rc") rc6=$(cat "$TMP/rc6.out.rc") out=$(cat "$TMP/rc6.out")"
fi

# --- a repeat sha does not consume the repository cap ---
run "$TMP/rrep.out" env LEAK_SCAN_NOW=2100 LEAK_SCAN_RATE_LIMIT=6 LEAK_SCAN_REPO_RATE_LIMIT=5 \
  bash "$RL" --repo "$REPO2" --pr 1 --state-dir "$TMP/state" --sha "$(printf '%040d' 101)"
if [[ "$(cat "$TMP/rrep.out.rc")" == "0" ]] && grep -q '^admit-repeat ' "$TMP/rrep.out"; then
  pass "repeat sha is admitted even when the repository cap is full"
else
  fail "repeat at repo cap: rc=$(cat "$TMP/rrep.out.rc") out=$(cat "$TMP/rrep.out")"
fi

# --- the repository cap expires with the window ---
run "$TMP/rwin.out" env LEAK_SCAN_NOW=9000 LEAK_SCAN_RATE_LIMIT=6 LEAK_SCAN_REPO_RATE_LIMIT=5 \
  bash "$RL" --repo "$REPO2" --pr 6 --state-dir "$TMP/state" --sha "$(printf '%040d' 106)"
if [[ "$(cat "$TMP/rwin.out.rc")" == "0" ]]; then
  pass "repository cap expires with the window"
else
  fail "repo window: rc=$(cat "$TMP/rwin.out.rc") out=$(cat "$TMP/rwin.out")"
fi

# --- repository keys are case-insensitive and cannot collide through underscores ---
run "$TMP/case1.out" env LEAK_SCAN_NOW=3000 LEAK_SCAN_REPO_RATE_LIMIT=2 \
  bash "$RL" --repo Acme/Widget --pr 1 --state-dir "$TMP/state2" --sha "$(printf '%040d' 201)"
run "$TMP/case2.out" env LEAK_SCAN_NOW=3000 LEAK_SCAN_REPO_RATE_LIMIT=2 \
  bash "$RL" --repo acme/widget --pr 2 --state-dir "$TMP/state2" --sha "$(printf '%040d' 202)"
run "$TMP/case3.out" env LEAK_SCAN_NOW=3000 LEAK_SCAN_REPO_RATE_LIMIT=2 \
  bash "$RL" --repo ACME/WIDGET --pr 3 --state-dir "$TMP/state2" --sha "$(printf '%040d' 203)"
if [[ "$(cat "$TMP/case3.out.rc")" == "1" ]] && grep -q '^deny-repo 2/2$' "$TMP/case3.out"; then
  pass "repository names are matched case-insensitively"
else
  fail "case: out=$(cat "$TMP/case3.out")"
fi
run "$TMP/coll1.out" env LEAK_SCAN_NOW=3000 LEAK_SCAN_REPO_RATE_LIMIT=1 \
  bash "$RL" --repo a__b/c --pr 1 --state-dir "$TMP/state3"
run "$TMP/coll2.out" env LEAK_SCAN_NOW=3000 LEAK_SCAN_REPO_RATE_LIMIT=1 \
  bash "$RL" --repo a/b__c --pr 1 --state-dir "$TMP/state3"
if [[ "$(cat "$TMP/coll1.out.rc")" == "0" && "$(cat "$TMP/coll2.out.rc")" == "0" ]]; then
  pass "a__b/c and a/b__c do not share state"
else
  fail "collision: $(cat "$TMP/coll2.out")"
fi

# --- state directory trust checks ---
mkdir -p "$TMP/real-state"
ln -s "$TMP/real-state" "$TMP/link-state"
run "$TMP/sd-link.out" bash "$RL" --repo revealui-studio/x --pr 1 --state-dir "$TMP/link-state"
if [[ "$(cat "$TMP/sd-link.out.rc")" == "2" ]] && grep -q 'symlink' "$TMP/sd-link.out"; then
  pass "symlink state directory is refused"
else
  fail "state symlink: rc=$(cat "$TMP/sd-link.out.rc") out=$(cat "$TMP/sd-link.out")"
fi
mkdir -p "$TMP/open-state"
chmod 777 "$TMP/open-state"
run "$TMP/sd-open.out" bash "$RL" --repo revealui-studio/x --pr 1 --state-dir "$TMP/open-state"
if [[ "$(cat "$TMP/sd-open.out.rc")" == "2" ]] && grep -q 'writable by group or others' "$TMP/sd-open.out"; then
  pass "group or world writable state directory is refused"
else
  fail "state perms: rc=$(cat "$TMP/sd-open.out.rc") out=$(cat "$TMP/sd-open.out")"
fi
run "$TMP/sd-new.out" bash "$RL" --repo revealui-studio/x --pr 1 --state-dir "$TMP/fresh-state/nested"
if [[ "$(cat "$TMP/sd-new.out.rc")" == "0" ]] && [[ "$(stat -c '%a' "$TMP/fresh-state/nested")" == "700" ]]; then
  pass "a new state directory is created with mode 700"
else
  fail "state create: rc=$(cat "$TMP/sd-new.out.rc") mode=$(stat -c '%a' "$TMP/fresh-state/nested" 2>/dev/null)"
fi

# --- flock is required: fail closed when it is missing ---
FARM="$TMP/farm"
mkdir -p "$FARM"
for tool in dirname mkdir chmod mktemp mv id stat date cat rm; do
  src=$(command -v "$tool" || true)
  [[ -n "$src" ]] && ln -sf "$src" "$FARM/$tool"
done
run "$TMP/noflock.out" env PATH="$FARM" "$(command -v bash)" "$RL" \
  --repo revealui-studio/x --pr 1 --state-dir "$TMP/noflock-state"
if [[ "$(cat "$TMP/noflock.out.rc")" == "2" ]] && grep -q 'flock is required' "$TMP/noflock.out" \
  && [[ ! -e "$TMP/noflock-state" ]]; then
  pass "missing flock exits 2 and records nothing"
else
  fail "no flock: rc=$(cat "$TMP/noflock.out.rc") out=$(cat "$TMP/noflock.out")"
fi

# --- a held lock times out with exit 2 instead of waiting forever ---
mkdir -p "$TMP/lock-state"
chmod 700 "$TMP/lock-state"
run "$TMP/lock-prep.out" bash "$RL" --repo revealui-studio/x --pr 1 --state-dir "$TMP/lock-state"
(
  exec 7>>"$TMP/lock-state/revealui-studio/x/repo.lock"
  flock 7
  sleep 4
) &
holder=$!
sleep 1
run "$TMP/locked.out" env LEAK_SCAN_LOCK_SECS=1 bash "$RL" --repo revealui-studio/x --pr 2 --state-dir "$TMP/lock-state"
wait "$holder" || true
if [[ "$(cat "$TMP/locked.out.rc")" == "2" ]] && grep -q 'could not take the repository lock' "$TMP/locked.out"; then
  pass "lock timeout exits 2"
else
  fail "lock timeout: rc=$(cat "$TMP/locked.out.rc") out=$(cat "$TMP/locked.out")"
fi

# --- concurrent runs are serialised: exactly the cap is admitted ---
mkdir -p "$TMP/conc-state"
chmod 700 "$TMP/conc-state"
for i in $(seq 1 12); do
  ( set +e; env LEAK_SCAN_NOW=5000 LEAK_SCAN_RATE_LIMIT=6 LEAK_SCAN_REPO_RATE_LIMIT=60 \
      bash "$RL" --repo revealui-studio/conc --pr 1 --state-dir "$TMP/conc-state" \
      --sha "$(printf '%040d' $((300 + i)))" >"$TMP/conc-$i.out" 2>&1; echo $? >"$TMP/conc-$i.rc" ) &
done
wait
admitted=0
for i in $(seq 1 12); do
  [[ "$(cat "$TMP/conc-$i.rc")" == "0" ]] && admitted=$((admitted + 1))
done
if [[ "$admitted" == "6" ]]; then
  pass "12 concurrent runs admit exactly 6"
else
  fail "concurrency: admitted=$admitted"
fi

echo "=== test-leak-scan-rate-limit.sh: $PASS passed, $FAIL failed ==="
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
