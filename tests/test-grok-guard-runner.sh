#!/usr/bin/env bash
# test-grok-guard-runner.sh - scripts/grok-hooks/guard-runner.js turns every
# hook failure into a deny (exit 2). Temp dir only, needs node.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RUNNER_SRC="$ROOT/scripts/grok-hooks/guard-runner.js"

PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

echo "=== test-grok-guard-runner.sh ==="
if ! command -v node >/dev/null 2>&1; then
  echo "SKIP: node not found"
  exit 0
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
H="$TMP/hooks"
mkdir -p "$H"
cp "$RUNNER_SRC" "$H/guard-runner.js"
EV='{"toolName":"run_terminal_command","toolInput":{"command":"git status"}}'

# run <script body> -> sets OUT and RC
run() {
  printf '%s\n' "$1" > "$H/nonukes.js"
  OUT="$(printf '%s' "$EV" | node "$H/guard-runner.js" "$H/nonukes.js" 2>/dev/null)"; RC=$?
}

run 'process.exit(0);'
[ "$RC" -eq 0 ] && [ -z "$OUT" ] && pass "allow (exit 0, no output) passes through" || fail "allow: rc=$RC out=$OUT"

run 'process.stdout.write(JSON.stringify({decision:"deny",reason:"x"})+"\n"); process.exit(0);'
[ "$RC" -eq 0 ] && grep -q '"deny"' <<<"$OUT" && pass "deny reply on exit 0 passes through" || fail "deny0: rc=$RC out=$OUT"

run 'process.stdout.write(JSON.stringify({decision:"deny",reason:"y"})+"\n"); process.exit(2);'
[ "$RC" -eq 2 ] && grep -q '"reason":"y"' <<<"$OUT" && pass "exit 2 passes through" || fail "exit2: rc=$RC out=$OUT"

run 'const s=require("fs").readFileSync(0,"utf8"); if (JSON.parse(s).toolInput.command!=="git status") process.exit(1); process.exit(0);'
[ "$RC" -eq 0 ] && pass "hook stdin reaches the script" || fail "stdin: rc=$RC out=$OUT"

run 'throw new Error("boom");'
[ "$RC" -eq 2 ] && grep -q 'exited 1' <<<"$OUT" && pass "a crash denies (exit 2)" || fail "crash: rc=$RC out=$OUT"

run 'process.exit(3);'
[ "$RC" -eq 2 ] && pass "an unexpected exit code denies" || fail "exit3: rc=$RC out=$OUT"

run 'process.kill(process.pid, "SIGKILL");'
[ "$RC" -eq 2 ] && grep -q 'SIGKILL' <<<"$OUT" && pass "a signal denies" || fail "signal: rc=$RC out=$OUT"

start=$(date +%s)
run 'const t=Date.now()+20000; while (Date.now()<t) {}'
took=$(( $(date +%s) - start ))
[ "$RC" -eq 2 ] && grep -q 'no answer within 8000 ms' <<<"$OUT" && [ "$took" -lt 10 ] \
  && pass "a hung script is killed and denied under 10 s (${took}s)" || fail "timeout: rc=$RC took=$took out=$OUT"

printf 'process.exit(0);\n' > "$TMP/nonukes.js"
OUT="$(printf '%s' "$EV" | node "$H/guard-runner.js" "$TMP/nonukes.js" 2>/dev/null)"; RC=$?
[ "$RC" -eq 2 ] && grep -q 'refusing' <<<"$OUT" && pass "a script outside the runner directory is refused" || fail "outside: rc=$RC out=$OUT"

printf 'process.exit(0);\n' > "$H/other.js"
OUT="$(printf '%s' "$EV" | node "$H/guard-runner.js" "$H/other.js" 2>/dev/null)"; RC=$?
[ "$RC" -eq 2 ] && pass "an unknown script name is refused" || fail "unknown: rc=$RC out=$OUT"

OUT="$(printf '%s' "$EV" | node "$H/guard-runner.js" "hooks/nonukes.js" 2>/dev/null)"; RC=$?
[ "$RC" -eq 2 ] && pass "a relative script path is refused" || fail "relative: rc=$RC out=$OUT"

rm -f "$H/dirty-checkout-guard.js"
OUT="$(printf '%s' "$EV" | node "$H/guard-runner.js" "$H/dirty-checkout-guard.js" 2>/dev/null)"; RC=$?
[ "$RC" -eq 2 ] && pass "a missing script denies" || fail "missing: rc=$RC out=$OUT"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
