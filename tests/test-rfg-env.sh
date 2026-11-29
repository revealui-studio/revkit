#!/usr/bin/env bash
# test-rfg-env.sh: rfg env must never emit REVEALUI_MCP_TOKEN (stdout or stderr).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RFG="$ROOT/shell/bin/rfg.sh"
SMOKE="$ROOT/shell/bin/revealui-mcp-smoke.sh"
MINT="$ROOT/shell/bin/revealui-mcp-mint.sh"
DOCS="$ROOT/docs/rfg-launcher.md"

PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

# Synthetic device-token shape (rvui_dev_ + 64 hex = 73). Not a live secret.
FAKE_TOKEN="rvui_dev_$(printf 'ab%.0s' {1..32})"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin"

cat >"$TMP/bin/revvault" <<EOF
#!/usr/bin/env bash
if [ "\${1:-}" = "get" ]; then
  printf '%s' '$FAKE_TOKEN'
  exit 0
fi
exit 1
EOF
chmod +x "$TMP/bin/revvault"

# Stub first so a real revvault on the runner cannot supply a live token.
export PATH="$TMP/bin:/usr/bin:/bin"
unset REVEALUI_MCP_TOKEN || true
unset REVEALUI_MCP_ENV_SKIP || true

echo "=== test-rfg-env.sh ==="
echo "Source:   $RFG"
echo ""

echo "--- Denial path: checkout rfg is refused at the principal boundary ---"

# Below-guard behavior (MCP env, vault lookup) is covered by the library
# tests and the root-provisioned CI job; a checkout launcher must stop here.
. "$ROOT/tests/lib/launcher-denial.sh"
launcher_denial_setup
trap "launcher_denial_cleanup; rm -rf \"$TMP\"" EXIT
assert_launcher_denied "rfg env" "$RFG" env
LD_PRESET_TOKEN="$FAKE_TOKEN" assert_launcher_denied "rfg env with pre-set token" "$RFG" env
assert_launcher_denied "rfg (no args)" "$RFG"

echo ""
echo "--- Static: no token-print / no eval-the-token teaching ---"

if grep -nE "printf ['\"]export REVEALUI_MCP_TOKEN=|echo .*REVEALUI_MCP_TOKEN=" "$RFG"; then
  fail "rfg.sh still prints an export of REVEALUI_MCP_TOKEN"
else
  pass "rfg.sh has no printf/echo export of REVEALUI_MCP_TOKEN"
fi

if grep -nE 'eval "\$\(rfg(\.sh)? env\)"|eval "\$\("\$HOME/.*/rfg\.sh" env\)"' \
  "$DOCS" "$ROOT/README.md" "$RFG" "$SMOKE" "$MINT" 2>/dev/null; then
  fail "tracked files still teach or eval rfg env for the token"
else
  pass "docs and helpers do not eval rfg env"
fi

if grep -q '_revealui_mcp_env_load' "$SMOKE"; then
  pass "smoke loads MCP env in-process via revealui-mcp-env.sh"
else
  fail "smoke no longer calls _revealui_mcp_env_load"
fi

if grep -q 'Never prints the token' "$MINT"; then
  pass "mint still advertises never-print"
else
  fail "mint lost the never-print contract"
fi

if grep -q 'never prints secrets' "$SMOKE"; then
  pass "smoke still advertises never-print"
else
  fail "smoke lost the never-print contract"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] || exit 1
