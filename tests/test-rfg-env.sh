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
echo "--- Grok launch PATH: system dirs first ---"

# Literal source text, not expansions.
# shellcheck disable=SC2016
if [ "$(grep -c 'exec "\$grok_bin"' "$RFG")" = 0 ] \
  && [ "$(grep -c '^ *_rfg_exec_grok "\$grok_bin"' "$RFG")" = 2 ]; then
  pass "every grok launch goes through _rfg_exec_grok"
else
  fail "a grok launch bypasses _rfg_exec_grok"
fi
mkdir -p "$TMP/planted" "$TMP/launch"
printf '#!/bin/bash\nprintf "planted\\n" > "%s/launch/planted.log"\n' "$TMP" > "$TMP/planted/sh"
chmod +x "$TMP/planted/sh"
# shellcheck disable=SC2016
printf '#!/bin/bash\nprintf "PATH=%%s\\n" "$PATH"\nsh -c '\''printf "hook ran\\n"'\''\n' > "$TMP/launch/grok"
chmod +x "$TMP/launch/grok"
# The inner script expands its own arguments.
# shellcheck disable=SC2016
# The launch helpers, as rfg defines them.
rfg_launch_helpers() {
  sed -n -e '/^_rfg_root_owned_chain() {/,/^}/p' -e '/^_rfg_trusted_node_dir() {/,/^}/p' \
    -e '/^_rfg_exec_grok() {/,/^}/p' "$RFG"
}
HELPERS="$TMP/launch-helpers.sh"
rfg_launch_helpers > "$HELPERS"
# shellcheck disable=SC2016
host_node_dir="$(/bin/bash --noprofile --norc -c '. "$1"; _rfg_trusted_node_dir' bash "$HELPERS" || true)"
case "$host_node_dir" in
  /usr/bin | /bin | "") want_prefix="/usr/bin:/bin" ;;
  *) want_prefix="/usr/bin:/bin:$host_node_dir" ;;
esac
launch_out="$(PATH="$TMP/planted:/usr/bin:/bin" /bin/bash --noprofile --norc -c '
  . "$1"
  _rfg_exec_grok "$2" arg
' bash "$HELPERS" "$TMP/launch/grok" 2>&1)"
if printf '%s\n' "$launch_out" | grep -qxF "PATH=$want_prefix:$TMP/planted:/usr/bin:/bin" \
  && printf '%s\n' "$launch_out" | grep -qxF 'hook ran' \
  && [ ! -e "$TMP/launch/planted.log" ]; then
  pass "grok launches with PATH starting /usr/bin:/bin; a planted sh earlier on PATH never runs"
else
  fail "grok launch PATH lets a planted sh run"
fi
# Control: without the helper the planted sh does run, so the check is live.
PATH="$TMP/planted:/usr/bin:/bin" "$TMP/launch/grok" >/dev/null 2>&1 || true
if [ -e "$TMP/launch/planted.log" ]; then
  pass "control: a planted sh first on PATH runs without the launch PATH fix"
  rm -f "$TMP/launch/planted.log"
else
  fail "control did not reach the planted sh"
fi


echo ""
echo "--- Grok launch PATH: node from a root-owned toolchain ---"
printf '#!/bin/bash\nprintf "planted node\\n" > "%s/launch/planted-node.log"\n' "$TMP" > "$TMP/planted/node"
chmod +x "$TMP/planted/node"
# shellcheck disable=SC2016
if ! /bin/bash --noprofile --norc -c '. "$1"; _rfg_trusted_node_dir "$2"' bash "$HELPERS" "$TMP/planted/node" >/dev/null 2>&1; then
  pass "an operator-owned node is never trusted as the toolchain"
else
  fail "an operator-owned node passed the root-owned toolchain check"
fi
# shellcheck disable=SC2016
if [ "$(/bin/bash --noprofile --norc -c '. "$1"; _rfg_trusted_node_dir "$2" /bin/sh' bash "$HELPERS" "$TMP/planted/node" 2>/dev/null)" = "$(readlink -f /bin)" ]; then
  pass "the first root-owned candidate wins over an earlier operator-owned one"
else
  fail "root-owned candidate selection is wrong"
fi
# shellcheck disable=SC2016
printf '#!/bin/bash\nprintf "NODE=%%s\\n" "$(command -v node || true)"\n' > "$TMP/launch/grok-node"
chmod +x "$TMP/launch/grok-node"
# shellcheck disable=SC2016
node_out="$(PATH="$TMP/planted:/usr/bin:/bin" /bin/bash --noprofile --norc -c '
  . "$1"
  _rfg_exec_grok "$2"
' bash "$HELPERS" "$TMP/launch/grok-node" 2>&1)"
if [ -n "$host_node_dir" ]; then
  if printf '%s\n' "$node_out" | grep -qxF "NODE=$host_node_dir/node"; then
    pass "grok hooks resolve node from the root-owned toolchain, not a planted node"
  else
    fail "a planted node earlier on PATH wins over the root-owned toolchain"
  fi
else
  if printf '%s\n' "$node_out" | grep -qF 'no root-owned node found'; then
    pass "with no root-owned node on this host, rfg says so before launch"
  else
    fail "rfg did not warn that no root-owned node exists"
  fi
fi
# shellcheck disable=SC2016
if grep -qF '"$node_bin" "$script" --auto' "$RFG" && ! grep -qE '^ +node "\$script"' "$RFG"; then
  pass "integration sync runs the root-owned node when one exists"
else
  fail "integration sync still runs node from the operator PATH"
fi
echo ""
echo "--- Static: no token-print / no eval-the-token teaching ---"

if grep -nE 'bash bootstrap\.sh *$' "$DOCS" "$ROOT/docs/rfx-launcher.md"; then
  fail "launcher docs still show bootstrap without --config"
else
  pass "launcher docs show bootstrap only with an explicit --config"
fi
if grep -q 'RFG_STORM_PREFLIGHT_SKIP' "$ROOT/docs/rfx-launcher.md"; then
  fail "rfx-launcher.md lists the rfg-only RFG_STORM_PREFLIGHT_SKIP"
else
  pass "rfx-launcher.md does not list rfg-only storm preflight overrides"
fi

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
