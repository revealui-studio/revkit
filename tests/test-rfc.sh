#!/usr/bin/env bash
# test-rfc.sh: Claude launcher shares rfg launch surface (fleet-root, MCP env, worktrees).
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

echo "--- Denial path: checkout rfc is refused at the principal boundary ---"
# Below-guard behavior is covered by the library tests and the
# root-provisioned CI job; a checkout launcher must stop at the boundary.
. "$ROOT/tests/lib/launcher-denial.sh"
launcher_denial_setup
trap "launcher_denial_cleanup; rm -rf \"$TMP\"" EXIT
assert_launcher_denied "rfc (fleet root)" "$RFC"
assert_launcher_denied "rfc ." "$RFC" .
assert_launcher_denied "rfc .." "$RFC" ..
assert_launcher_denied "rfc revealui --continue" "$RFC" revealui --continue
assert_launcher_denied "rfc env" "$RFC" env
LD_PRESET_TOKEN="$FAKE_TOKEN" assert_launcher_denied "rfc env with pre-set token" "$RFC" env
assert_launcher_denied "rfc bootstrap" "$RFC" bootstrap "$TMP/wt-sample" wt-sample
assert_launcher_denied "rfc claim acquire" "$RFC" claim acquire revealui marketing/rfc-test 1
assert_launcher_denied "rfc open" "$RFC" open revealui rfc-open-label --no-agent
assert_launcher_denied "rfc open outside repo" "$RFC" open ../outside rfc-open-label --no-agent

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
