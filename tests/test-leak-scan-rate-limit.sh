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

echo "=== test-leak-scan-rate-limit.sh: $PASS passed, $FAIL failed ==="
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
