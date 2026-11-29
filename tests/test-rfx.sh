#!/usr/bin/env bash
# test-rfx.sh: Codex launcher wiring. Does not exec a Codex session.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
RFX="$ROOT/shell/bin/rfx.sh"
RFG="$ROOT/shell/bin/rfg.sh"
BOOT="$ROOT/bootstrap.sh"
DOCS="$ROOT/docs/rfx-launcher.md"
README="$ROOT/README.md"
SHELLRC="$ROOT/shell/shellrc.d/56-rfx.sh"

PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

echo "=== test-rfx.sh ==="

if [ -f "$RFX" ] && [ -x "$RFX" ]; then
  pass "rfx.sh exists and is executable"
else
  fail "rfx.sh missing or not executable"
fi

if bash -n "$RFX" && bash -n "$SHELLRC"; then
  pass "bash -n rfx.sh and 56-rfx.sh"
else
  fail "bash -n failed"
fi

# The checkout launcher is denied before --help; read the usage header from source.
help="$(cat "$RFX")"
for needle in \
  'rfx revealui' \
  'rfx --dry-run' \
  'rfx open <repo> <label>' \
  'rfx -- <codex args>' \
  'rfx -- resume <session-uuid>' \
  'RFX_DRY_RUN'
do
  if [[ "$help" == *"$needle"* ]]; then
    pass "help contains: $needle"
  else
    fail "help missing: $needle"
  fi
done
if [[ "$help" == *"never auto-continues"* ]] && [[ "$help" == *"--last, --all and the picker are refused"* ]]; then
  pass "help says resume is explicit and --last is refused"
else
  fail "help should say resume is explicit and --last is refused"
fi
if grep -F 'die "resume picker requires an explicit target-bound session ID"' "$RFX" >/dev/null \
  && grep -F 'die "explicit UUID session ID required for resume"' "$RFX" >/dev/null; then
  pass "rfx refuses resume --last and non-UUID resume selectors"
else
  fail "rfx must refuse resume --last and non-UUID resume selectors"
fi

# Same lib locations rfg uses: source tree and matched install prefix.
# No environment-selected (REVEALUI_ROOT) candidate after the boundary.
for needle in '/../lib/' '/lib/revkit/'; do
  if grep -F "$needle" "$RFX" >/dev/null && grep -F "$needle" "$RFG" >/dev/null; then
    pass "lib lookup shared with rfg: $needle"
  else
    fail "lib lookup differs from rfg: $needle"
  fi
done
if grep -F "REVEALUI_ROOT" "$RFX" >/dev/null; then
  fail "rfx still selects code from REVEALUI_ROOT"
else
  pass "rfx has no REVEALUI_ROOT candidate"
fi
if grep -F "rfg-storm-preflight.sh" "$RFX" >/dev/null; then
  fail "rfx still runs the storm preflight in-launcher"
else
  pass "rfx leaves storm cleanup to the root sweeper timer"
fi
for lib in fleet-root.sh revealui-mcp-env.sh worktree-env.sh revkit-mode.sh; do
  if grep -F "$lib" "$RFX" >/dev/null; then
    pass "rfx references $lib"
  else
    fail "rfx missing reference to $lib"
  fi
done

# Bound runtime provisioning owns the launcher files; bootstrap installs no
# unsuffixed rfx symlink. The shell function resolves rfx.sh instead.
if grep -F '"$HELPERS_DIR/rfx"' "$BOOT" >/dev/null; then
  fail "bootstrap must not install an unsuffixed rfx symlink"
else
  pass "bootstrap installs no unsuffixed rfx symlink"
fi
if grep -F 'rfc.sh|rfx.sh|rfg.sh)' "$BOOT" >/dev/null \
  && grep -F '[bound-runtime]' "$BOOT" >/dev/null; then
  pass "bootstrap leaves rfx.sh to bound runtime provisioning"
else
  fail "bootstrap must skip rfx.sh when the runtime binding exists"
fi
if grep -E 'CODEX_HOME|/\.codex' "$BOOT" >/dev/null; then
  fail "bootstrap must not write a Codex vendor home"
else
  pass "bootstrap does not write a Codex home"
fi

if [ -f "$SHELLRC" ] && grep -q '^rfx()' "$SHELLRC"; then
  pass "fleet shellrc defines rfx"
else
  fail "missing shell/shellrc.d/56-rfx.sh"
fi
if grep -q '56-rfx.sh' "$ROOT/shell/modes/vibe.list"; then
  fail "vibe list should not load 56-rfx.sh"
else
  pass "vibe list omits 56-rfx.sh"
fi

if grep -q 'rfx <repo>' "$DOCS" && grep -q 'rfx open' "$DOCS" \
  && grep -q -- '--dry-run' "$DOCS" && grep -qF 'rfx -- resume <session-uuid>' "$DOCS" \
  && grep -q 'cursor-agent' "$DOCS" && grep -q 'ancestor' "$DOCS"; then
  pass "rfx-launcher.md covers usage and the ancestor skip"
else
  fail "rfx-launcher.md missing required usage or sweeper notes"
fi
if grep -q 'docs/rfx-launcher.md' "$README" && grep -qF 'rfx -- resume <session-uuid>' "$README"; then
  pass "README points at rfx next to the other launchers"
else
  fail "README missing the rfx section"
fi

if grep -nE 'REVEALUI_MCP_ENV_SKIP|RFG_WORKTREE_REF_SKIP|RFX_MCP_ATTACH_SKIP' \
  "$ROOT/shell/bin/rfg.sh" "$ROOT/shell/bin/rfx.sh" "$ROOT/shell/bin/rfc.sh" >/dev/null; then
  fail "a launcher still honors a same-user MCP or worktree-ref skip variable"
else
  pass "launchers honor no same-user MCP or worktree-ref skip variable"
fi
if grep -q $'\u2014' "$RFX" "$SHELLRC" "$DOCS"; then
  fail "em dash in new rfx files"
else
  pass "new rfx files have no em dash"
fi

user_pat='j''oshu'
if grep -nE "${user_pat}|/home/[A-Za-z0-9_]" "$RFX" "$SHELLRC" "$DOCS" >/dev/null; then
  fail "hardcoded home or account name in rfx files"
else
  pass "rfx files do not hardcode a home directory or account name"
fi

# Synthetic device-token shape. Not a live secret.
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
CODEX_LOG="$TMP/codex.log"
: >"$CODEX_LOG"
cat >"$TMP/bin/codex" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$CODEX_LOG"
if [ "\${1:-}" = "--version" ]; then
  echo "codex-stub 0.0.0"
  exit 0
fi
echo "CODEX_LAUNCHED \$*"
exit 99
EOF
chmod +x "$TMP/bin/codex"

export PATH="$TMP/bin:/usr/bin:/bin"
export REVEALFLEET_ROOT="$TMP/fleet"
unset REVEALUI_MCP_TOKEN || true

echo "--- Denial path: checkout rfx is refused at the principal boundary ---"
# Below-guard behavior is covered by the library tests and the
# root-provisioned CI job; a checkout launcher must stop at the boundary.
. "$ROOT/tests/lib/launcher-denial.sh"
launcher_denial_setup
trap "launcher_denial_cleanup; rm -rf \"$TMP\"" EXIT
assert_launcher_denied "rfx --dry-run" "$RFX" --dry-run revealui -- --search triage
assert_launcher_denied "rfx --dry-run open" "$RFX" --dry-run open revealui my-label
assert_launcher_denied "rfx --dry-run resume" "$RFX" --dry-run -- resume --last
assert_launcher_denied "rfx env" "$RFX" env
LD_PRESET_TOKEN="$FAKE_TOKEN" assert_launcher_denied "rfx env with pre-set token" "$RFX" env
assert_launcher_denied "rfx revealui" "$RFX" revealui

echo
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
