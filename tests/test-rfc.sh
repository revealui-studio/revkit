#!/usr/bin/env bash
# test-rfc.sh — Claude launcher shares rfg launch surface (fleet-root, MCP env, worktrees).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RFC="$ROOT/shell/bin/rfc.sh"
DOCS="$ROOT/docs/rfc-launcher.md"

PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

FAKE_TOKEN="rvui_dev_$(printf 'ab%.0s' {1..32})"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/fleet/revealui"

cat >"$TMP/bin/revvault" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = "get" ]; then
  printf '%s' '$FAKE_TOKEN'
  exit 0
fi
exit 1
EOF
chmod +x "$TMP/bin/revvault"

cat >"$TMP/bin/claude" <<'EOF'
#!/usr/bin/env bash
printf 'CLAUDE_STUB cwd=%s args=%s\n' "$(pwd)" "$*"
exit 0
EOF
chmod +x "$TMP/bin/claude"

export PATH="$TMP/bin:/usr/bin:/bin"
unset REVEALFLEET_ROOT REVFLEET_ROOT REVEALUI_ROOT || true
export REVEALFLEET_ROOT="$TMP/fleet"
export REVEALUI_MCP_ENV_SKIP=1
unset REVEALUI_MCP_TOKEN || true
export GIT_AUTHOR_NAME='rfc-test'
export GIT_AUTHOR_EMAIL='rfc-test@example.com'
export GIT_COMMITTER_NAME='rfc-test'
export GIT_COMMITTER_EMAIL='rfc-test@example.com'

echo "=== test-rfc.sh ==="

# Operator-UID launches must fail before owner vault, vendor or Git execution.
# Positive sessions, env, claims and worktrees run under dedicated principals
# in tests/agent-runtime-native.py; no same-UID test bypass is permitted.
for shape in '' '.' '..' 'revealui --continue' 'env' 'bootstrap .' 'claim list' 'open revealui fixture --no-agent'; do
  read -r -a arguments <<< "$shape"
  out="$(bash "$RFC" "${arguments[@]}" 2>&1)" && rc=0 || rc=$?
  if [ "$rc" -ne 0 ] && [[ "$out" == *revealfleet_agent_runtime_denied* ]] && [[ "$out" != *"$FAKE_TOKEN"* ]] && [[ "$out" != *CLAUDE_STUB* ]]; then
    pass "unprovisioned rfc rejects $shape before owner authority"
  else
    fail "unprovisioned rfc shape $shape: rc=$rc"
  fi
done

echo "--- Static ---"
if grep -q 'rfc open' "$RFC" && grep -q 'fleet-root session' "$RFC"; then
  pass "rfc.sh documents open + fleet-root session"
else
  fail "rfc.sh missing open or fleet-root copy"
fi
if grep -q 'rfc open' "$DOCS" && grep -q 'rfc claim' "$DOCS"; then
  pass "rfc-launcher.md documents claim + open"
else
  fail "rfc-launcher.md missing claim/open"
fi
if grep -nE "printf ['\"]export REVEALUI_MCP_TOKEN=" "$RFC"; then
  fail "rfc.sh prints an export of REVEALUI_MCP_TOKEN"
else
  pass "rfc.sh has no printf export of REVEALUI_MCP_TOKEN"
fi
if grep -q 'rfg_attach_grok' "$RFC"; then
  fail "rfc.sh must not run Grok attach"
else
  pass "rfc.sh does not call Grok attach"
fi

echo
echo "PASS=$PASS FAIL=$FAIL"
[[ $FAIL -eq 0 ]] || exit 1
