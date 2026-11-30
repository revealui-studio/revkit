#!/usr/bin/env bash
# test-bootstrap-native.sh
# The bootstrap CLI is the native manager configuration contract: the old
# arguments (--claude-adapter, REVKIT_BOOTSTRAP_ONLY=control, bare runs) are
# refused before any home, sudo or vendor effect. The native control layer
# (shell/lib/native-home.sh) is exercised directly. Plan and the normal
# dry-run write nothing; only apply of the exact reviewed plan writes. Any
# unknown mode or malformed argument fails closed. A default apply must not
# write ~/.claude and must not run the claude CLI; the opt-in adapter
# projects ~/.claude from ~/.revealui. Unmarked user files are kept.
# Every run uses a scratch HOME under /tmp, never the operator home.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Isolate source discovery as well as HOME. A source checkout under .wt can
# otherwise resolve the operator's fleet and run its real revcon/link.sh.
# Use /tmp explicitly: an inherited TMPDIR may itself be inside a fleet.
TEST_ROOT="$(mktemp -d /tmp/revkit-bootstrap-test.XXXXXX)"
trap 'rm -rf -- "$TEST_ROOT"' EXIT
FIXTURE_FLEET="$TEST_ROOT/revealfleet"
FIXTURE_SOURCE="$FIXTURE_FLEET/.wt/source"
mkdir -p "$FIXTURE_SOURCE" "$FIXTURE_FLEET/revcon" "$TEST_ROOT/home"
cp -R "$ROOT/bootstrap.sh" "$ROOT/lib" "$ROOT/shell" "$ROOT/templates" "$FIXTURE_SOURCE/"
BOOT="$FIXTURE_SOURCE/bootstrap.sh"
INFER_LOG="$TEST_ROOT/inferred-link.log"
cat > "$FIXTURE_FLEET/revcon/link.sh" << 'EOF'
#!/bin/sh
printf '%s\n' "$*" >> "${INFER_LOG:?}"
EOF

# Fixture repositories must not load operator Git config, hooks, or GIT_*.
fixture_git() {
  env -i HOME="$TEST_ROOT/home" PATH="$PATH" GIT_CONFIG_NOSYSTEM=1 \
    git -c core.hooksPath=/dev/null -c commit.gpgsign=false "$@"
}

PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

echo "=== test-bootstrap-native.sh ==="

if grep -q 'claude-config' "$BOOT" "$ROOT/shell/lib/native-home.sh"; then
  fail "installer still names a vendor config repo"
else
  pass "installer does not name a vendor config repo"
fi
if grep -q 'plugin marketplace' "$BOOT" "$ROOT/shell/lib/native-home.sh"; then
  fail "installer still runs the claude marketplace command"
else
  pass "installer does not run the claude marketplace command"
fi
if grep -q '.revealui/workboard.md' "$ROOT/shell/shellrc.d/10-aliases.sh" \
  && ! grep -q '.claude/workboard.md' "$ROOT/shell/shellrc.d/10-aliases.sh"; then
  pass "wb reads .revealui/workboard.md"
else
  fail "wb still treats a vendor workboard as the path"
fi
if grep -q '.revealui/workboard.md' "$ROOT/docs/agent-coordination.md" \
  && ! grep -q '.claude/workboard.md' "$ROOT/docs/agent-coordination.md" \
  && ! grep -q '.claude' "$ROOT/templates/hooks/session-start.js"; then
  pass "coordination doc and session-start use native paths"
else
  fail "coordination doc or session-start still teaches a vendor path"
fi
if ! grep -q 'Clone/wire' "$ROOT/docs/ONBOARDING.md" "$ROOT/docs/MASTER_SPEC.md"; then
  pass "onboarding and master spec no longer list the vendor clone as a step"
else
  fail "onboarding or master spec still lists the vendor clone step"
fi

new_home() {
  local dir
  dir="$(mktemp -d "$TEST_ROOT/home.XXXXXX")"
  mkdir -p "$dir/home" "$dir/bin"
  cat > "$dir/bin/claude" << 'EOF'
#!/bin/sh
echo "$*" >> "${CLAUDE_LOG:?}"
exit 0
EOF
  cat > "$dir/bin/sudo" << 'EOF'
#!/bin/sh
echo "$*" >> "${SUDO_LOG:?}"
exit 99
EOF
  chmod +x "$dir/bin/claude" "$dir/bin/sudo"
  printf '%s\n' "$dir"
}

run_boot() {
  local home="$1"
  shift
  local log rc
  local -a root_env=()
  if [ "${REVEALFLEET_ROOT+x}" = x ]; then
    root_env=(REVEALFLEET_ROOT="$REVEALFLEET_ROOT")
  fi
  log="$(mktemp "$TEST_ROOT/bootstrap.XXXXXX")"
  set +e
  (cd "$home" && env -i HOME="$home" \
    CLAUDE_LOG="${CLAUDE_LOG:?}" \
    SUDO_LOG="${SUDO_LOG:?}" \
    PATH="${BIN:?}:$PATH" \
    TMPDIR="$TEST_ROOT" \
    INFER_LOG="$INFER_LOG" \
    LINK_LOG="${LINK_LOG:-}" \
    ${root_env[@]+"${root_env[@]}"} \
    GROK_HOME="${LAYER_GROK_HOME:-$home/.grok}" \
    REVKIT_CLAUDE_HOME="${LAYER_CLAUDE_HOME:-$home/.claude}" \
    REVKIT_CLAUDE_ADAPTER="${REVKIT_CLAUDE_ADAPTER:-0}" \
    REVKIT_BOOTSTRAP_ONLY="${REVKIT_BOOTSTRAP_ONLY:-}" \
    REVKIT_LINK_EDITORS="${REVKIT_LINK_EDITORS:-}" \
    bash "$BOOT" "$@") >"$log" 2>&1
  rc=$?
  set -e
  printf '%s\n' "$rc"
  cat "$log"
}

# The native control layer as bootstrap loads it, without the installer.
# run_lib passes its arguments straight to revkit_bootstrap_control_layer.
run_lib() {
  local home="$1"
  shift
  local log rc
  local -a root_env=()
  if [ "${REVEALFLEET_ROOT+x}" = x ]; then
    root_env=(REVEALFLEET_ROOT="$REVEALFLEET_ROOT")
  fi
  log="$(mktemp "$TEST_ROOT/layer.XXXXXX")"
  set +e
  (cd "$home" && env -i HOME="$home" \
    CLAUDE_LOG="${CLAUDE_LOG:?}" \
    SUDO_LOG="${SUDO_LOG:?}" \
    PATH="${BIN:?}:$PATH" \
    TMPDIR="$TEST_ROOT" \
    INFER_LOG="$INFER_LOG" \
    LINK_LOG="${LINK_LOG:-}" \
    ${root_env[@]+"${root_env[@]}"} \
    GROK_HOME="${LAYER_GROK_HOME:-$home/.grok}" \
    REVKIT_CLAUDE_HOME="${LAYER_CLAUDE_HOME:-$home/.claude}" \
    REVKIT_CLAUDE_ADAPTER="${REVKIT_CLAUDE_ADAPTER:-0}" \
    REVKIT_LINK_EDITORS="${REVKIT_LINK_EDITORS:-}" \
    LAYER_DRY_RUN="${LAYER_DRY_RUN:-0}" \
    bash --noprofile --norc -c '
      set -euo pipefail
      SCRIPT_DIR="$1"
      shift
      DRY_RUN="$LAYER_DRY_RUN"
      . "$SCRIPT_DIR/lib/platform.sh"
      . "$SCRIPT_DIR/shell/lib/fleet-root.sh"
      . "$SCRIPT_DIR/shell/lib/native-home.sh"
      revkit_bootstrap_control_layer "$@"
    ' bash "$FIXTURE_SOURCE" "$@") >"${LAYER_STDOUT:-$log}" 2>"$log.err"
  rc=$?
  set -e
  printf '%s\n' "$rc"
  if [ -n "${LAYER_STDOUT:-}" ]; then
    cat "$log.err"
  else
    cat "$log" "$log.err"
  fi
}

# A saved plan, as the owner would make it: stdout to a file, stderr apart.
save_plan() {
  local home="$1" dest="$2" out
  out="$(LAYER_STDOUT="$dest" run_lib "$home" plan "${CFG:?}")"
  printf '%s\n' "${out%%$'\n'*}"
}

# The reviewed apply path: save a plan, take its sha256, apply that plan.
# --claude-adapter selects the opt-in projection (REVKIT_CLAUDE_ADAPTER=1).
run_layer() {
  local home="$1" adapter="${REVKIT_CLAUDE_ADAPTER:-0}"
  shift
  [ "${1:-}" != "--claude-adapter" ] || adapter=1
  local plan rc sha
  plan="$(mktemp "$TEST_ROOT/plan.XXXXXX")"
  rc="$(REVKIT_CLAUDE_ADAPTER="$adapter" save_plan "$home" "$plan")"
  if [ "$rc" != 0 ]; then
    printf '%s\n' "$rc"
    cat "$plan"
    return 0
  fi
  sha="$(sha256sum < "$plan" | cut -d ' ' -f 1)"
  REVKIT_CLAUDE_ADAPTER="$adapter" run_lib "$home" apply "$CFG" "$plan" "$sha"
}

# Full state of a scratch home plus its hook paths: every entry with type,
# mode, size and content digest. Any write, delete or chmod changes it.
snapshot() {
  local home="$1" f
  (cd "$home" && find . -printf '%p %y %m %s\n' | LC_ALL=C sort)
  while IFS= read -r -d '' f; do
    printf '%s %s\n' "$(sha256sum < "$f" | cut -d ' ' -f 1)" "${f#"$home"}"
  done < <(find "$home" -type f -print0 | LC_ALL=C sort -z)
  for f in .revealui .revealui/hooks .grok .grok/hooks .grok/config.toml .claude .claude/hooks; do
    if [ -e "$home/$f" ]; then printf 'present %s\n' "$f"; else printf 'absent %s\n' "$f"; fi
  done
}

# Every refused CLI run must leave the home, sudo and the vendor CLI untouched.
no_effects() {
  local home="$1"
  [ -z "$(find "$home" -mindepth 1 -print)" ] && [ ! -s "$CLAUDE_LOG" ] && [ ! -s "$SUDO_LOG" ]
}

# --- bootstrap CLI: the old interface is refused before any effect ---
CLI="$(new_home)"
export CLAUDE_LOG="$CLI/claude.log"
export SUDO_LOG="$CLI/sudo.log"
export BIN="$CLI/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
unset REVEALFLEET_ROOT || true
export REVKIT_CLAUDE_ADAPTER=0
CFG="$TEST_ROOT/native-config.json"
printf '{}\n' > "$CFG"
cli_case() {
  local label="$1" want_rc="$2" want_msg="$3"
  shift 3
  local out rc body
  out="$(run_boot "$CLI/home" "$@")"
  rc="${out%%$'\n'*}"
  body="${out#*$'\n'}"
  if [ "$rc" = "$want_rc" ] && printf '%s\n' "$body" | grep -qF -- "$want_msg" && no_effects "$CLI/home"; then
    pass "$label"
  else
    fail "$label (rc=$rc body=$body)"
  fi
}
cli_case "bare bootstrap requires explicit --config" 1 "Bootstrap requires explicit --config"
cli_case "old --claude-adapter flag is refused" 1 "Unsupported bootstrap argument" --claude-adapter
cli_case "old --dry-run without --config is refused" 1 "Bootstrap requires explicit --config" --dry-run
REVKIT_BOOTSTRAP_ONLY=control cli_case "old REVKIT_BOOTSTRAP_ONLY=control harness is gone" 1 "Bootstrap requires explicit --config"
cli_case "home apply without a reviewed plan is refused" 2 "Home apply requires --plan and --reviewed-sha" \
  --control-layer apply --config "$CFG"
cli_case "home apply requires the explicit control-layer operation" 2 "Home apply requires explicit --control-layer apply" \
  --config "$CFG" --plan "$CFG" --reviewed-sha 0000
cli_case "unknown CLI home operation exits 2" 2 "Home operation must be plan or apply" \
  --control-layer bogus --config "$CFG"
cli_case "CLI home operation without a value exits 2" 2 "Explicit home operation required" \
  --control-layer
cli_case "CLI plan with a plan argument exits 2" 2 "Home plan takes no --plan or --reviewed-sha" \
  --control-layer plan --config "$CFG" --plan "$CFG"
# Every refusal of a home operation exits 2, matching the library.
cli_case "CLI --control-layer=value form exits 2" 2 "Home arguments take a separate value" \
  --control-layer=bogus --config "$CFG"
cli_case "CLI home operation without --config exits 2" 2 "Bootstrap requires explicit --config" \
  --control-layer plan
cli_case "CLI home operation with an empty --config exits 2" 2 "Missing native home argument" \
  --control-layer plan --config
cli_case "CLI home operation with a duplicate --config exits 2" 2 "Duplicate --config" \
  --control-layer plan --config "$CFG" --config "$CFG"
cli_case "CLI home operation with an unknown argument exits 2" 2 "Unsupported bootstrap argument" \
  --control-layer plan --config "$CFG" --bogus
cli_case "CLI unknown argument before a home operation exits 2" 2 "Unsupported bootstrap argument" \
  --bogus --control-layer plan --config "$CFG"
cli_case "CLI --plan without --control-layer exits 2" 2 "Home apply requires explicit --control-layer apply" \
  --config "$CFG" --plan "$CFG"
REVEALFLEET_ROOT="" cli_case "empty REVEALFLEET_ROOT is invalid configuration (78)" 78 "invalid root configuration" \
  --dry-run --config "$CFG"
REVEALFLEET_ROOT="relative/fleet" cli_case "relative REVEALFLEET_ROOT is invalid configuration (78)" 78 "invalid root configuration" \
  --dry-run --config "$CFG"

# --- control-layer modes: plan and dry-run write nothing; unknown fails closed ---
MODE="$(new_home)"
export CLAUDE_LOG="$MODE/claude.log"
export SUDO_LOG="$MODE/sudo.log"
export BIN="$MODE/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
unset REVEALFLEET_ROOT || true
export REVKIT_CLAUDE_ADAPTER=0
: > "$INFER_LOG"
quiet_case() {
  local label="$1" want="$2" state="$3"
  shift 3
  local before after out rc infer_before infer_after
  before="$(snapshot "$MODE/home")"
  infer_before="$(wc -c < "$INFER_LOG")"
  out="$("$@")"
  rc="${out%%$'\n'*}"
  after="$(snapshot "$MODE/home")"
  infer_after="$(wc -c < "$INFER_LOG")"
  case "$want" in
    zero) [ "$rc" = 0 ] || { fail "$label on $state home (rc=$rc ${out#*$'\n'})"; return 0; } ;;
    nonzero) [ "$rc" != 0 ] || { fail "$label on $state home exited 0"; return 0; } ;;
    two) [ "$rc" = 2 ] || { fail "$label on $state home (want rc 2, rc=$rc ${out#*$'\n'})"; return 0; } ;;
  esac
  if [ "$before" = "$after" ] && [ "$infer_before" = "$infer_after" ] \
    && [ ! -s "$CLAUDE_LOG" ] && [ ! -s "$SUDO_LOG" ]; then
    pass "$label on $state home (rc=$rc, HOME and hook paths unchanged)"
  else
    fail "$label on $state home changed HOME, hooks, links, claude or sudo"
  fi
}
mode_suite() {
  local state="$1" plan_out good bad
  quiet_case "bootstrap --control-layer plan writes nothing" zero "$state" \
    run_boot "$MODE/home" --control-layer plan --config "$CFG"
  quiet_case "library plan writes nothing" zero "$state" run_lib "$MODE/home" plan "$CFG"
  REVKIT_CLAUDE_ADAPTER=1 quiet_case "library plan with the claude adapter writes nothing" zero "$state" \
    run_lib "$MODE/home" plan "$CFG"
  quiet_case "normal bootstrap --dry-run writes nothing" zero "$state" \
    run_boot "$MODE/home" --dry-run --config "$CFG"
  quiet_case "unknown CLI home operation fails closed" two "$state" \
    run_boot "$MODE/home" --control-layer bogus --config "$CFG"
  quiet_case "CLI plan with a relative config fails closed" two "$state" \
    run_boot "$MODE/home" --control-layer plan --config relative/native-config.json
  quiet_case "CLI apply with a wrong reviewed sha fails closed" two "$state" \
    run_boot "$MODE/home" --control-layer apply --config "$CFG" --plan "$CFG" \
    --reviewed-sha 0000000000000000000000000000000000000000000000000000000000000000
  quiet_case "library with no mode fails closed" two "$state" run_lib "$MODE/home"
  quiet_case "library unknown mode fails closed" two "$state" run_lib "$MODE/home" bogus "$CFG"
  quiet_case "library empty mode fails closed" two "$state" run_lib "$MODE/home" "" "$CFG"
  quiet_case "library plan without config fails closed" two "$state" run_lib "$MODE/home" plan
  quiet_case "library plan with a relative config fails closed" two "$state" \
    run_lib "$MODE/home" plan native-config.json
  quiet_case "library plan with a missing config fails closed" two "$state" \
    run_lib "$MODE/home" plan "$TEST_ROOT/absent.json"
  quiet_case "library plan with a directory config fails closed" two "$state" \
    run_lib "$MODE/home" plan "$TEST_ROOT"
  quiet_case "library plan with an extra argument fails closed" two "$state" \
    run_lib "$MODE/home" plan "$CFG" extra
  quiet_case "library apply without plan and sha fails closed" two "$state" \
    run_lib "$MODE/home" apply "$CFG"
  good="$(mktemp "$TEST_ROOT/plan.XXXXXX")"
  [ "$(save_plan "$MODE/home" "$good")" = 0 ] || fail "saved plan on $state home did not exit 0"
  quiet_case "library apply with a malformed sha fails closed" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" not-a-sha
  quiet_case "library apply with an uppercase sha fails closed" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$good" | cut -d ' ' -f 1 | tr a-f A-F)"
  quiet_case "library apply with a sha of other bytes fails closed" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$CFG" | cut -d ' ' -f 1)"
  bad="$(mktemp "$TEST_ROOT/plan.XXXXXX")"
  sed 's/^config-sha256 .*/config-sha256 0000/' "$good" > "$bad"
  quiet_case "library apply of a plan for another config fails closed" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$bad" "$(sha256sum < "$bad" | cut -d ' ' -f 1)"
  REVKIT_CLAUDE_ADAPTER=1 quiet_case "library apply of a plan made without the adapter fails closed" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$good" | cut -d ' ' -f 1)"
  LAYER_DRY_RUN=1 quiet_case "library apply in dry-run fails closed" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$good" | cut -d ' ' -f 1)"
  ln -sf "$good" "$TEST_ROOT/plan-link"
  quiet_case "library apply of a symlinked plan fails closed" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$TEST_ROOT/plan-link" "$(sha256sum < "$good" | cut -d ' ' -f 1)"
  # P2-1: source bytes changed after review are refused before any write.
  cp "$FIXTURE_SOURCE/templates/hooks/session-start.js" "$TEST_ROOT/session-start.keep"
  printf '// edited after review\n' >> "$FIXTURE_SOURCE/templates/hooks/session-start.js"
  quiet_case "apply after session-start.js changed since the plan refuses" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$good" | cut -d ' ' -f 1)"
  cp "$TEST_ROOT/session-start.keep" "$FIXTURE_SOURCE/templates/hooks/session-start.js"
  printf '\n' >> "$FIXTURE_SOURCE/shell/bin/m4-sudoers-fs-scanner.js"
  quiet_case "apply after the M-4 scanner changed since the plan refuses" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$good" | cut -d ' ' -f 1)"
  cp "$ROOT/shell/bin/m4-sudoers-fs-scanner.js" "$FIXTURE_SOURCE/shell/bin/m4-sudoers-fs-scanner.js"
  printf '# edited after review\n' >> "$FIXTURE_SOURCE/templates/grok/config.toml"
  quiet_case "apply after the Grok config template changed since the plan refuses" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$good" | cut -d ' ' -f 1)"
  cp "$ROOT/templates/grok/config.toml" "$FIXTURE_SOURCE/templates/grok/config.toml"
  # P2-2: the same plan under redirected destination roots is refused.
  LAYER_GROK_HOME="$MODE/home/.redirected-grok" quiet_case "same plan with a redirected GROK_HOME refuses" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$good" | cut -d ' ' -f 1)"
  LAYER_CLAUDE_HOME="$MODE/home/.redirected-claude" quiet_case "same plan with a redirected REVKIT_CLAUDE_HOME refuses" two "$state" \
    run_lib "$MODE/home" apply "$CFG" "$good" "$(sha256sum < "$good" | cut -d ' ' -f 1)"
}

mode_suite empty
plan_out="$(run_lib "$MODE/home" plan "$CFG")"
if [ "$(printf '%s\n' "${plan_out#*$'\n'}" | head -n 1)" = "revkit-native-home-plan v2" ] \
  && printf '%s\n' "$plan_out" | grep -q 'plan only, nothing is written' \
  && printf '%s\n' "$plan_out" | grep -q 'would copy'; then
  pass "plan prints a versioned header and the would-copy list"
else
  fail "plan output lacks its header or listing"
fi
PLAN_FILE="$TEST_ROOT/bound-plan.txt"
owner="$(LAYER_STDOUT="$PLAN_FILE" run_lib "$MODE/home" plan "$CFG")"
ss_sha="$(sha256sum < "$FIXTURE_SOURCE/templates/hooks/session-start.js" | cut -d ' ' -f 1)"
m4_sha="$(sha256sum < "$FIXTURE_SOURCE/shell/bin/m4-sudoers-fs-scanner.js" | cut -d ' ' -f 1)"
cfg_sha="$(sha256sum < "$FIXTURE_SOURCE/templates/grok/config.toml" | cut -d ' ' -f 1)"
if grep -qxF "grok-home $MODE/home/.grok" "$PLAN_FILE" \
  && grep -qxF "claude-home $MODE/home/.claude" "$PLAN_FILE" \
  && grep -qxF "native-home $MODE/home/.revealui" "$PLAN_FILE"; then
  pass "plan header binds the resolved native, Grok and Claude homes"
else
  fail "plan header does not bind every destination root"
fi
if grep -qF "$(printf 'publish\t%s\t%s\t%s' "$ss_sha" "$FIXTURE_SOURCE/templates/hooks/session-start.js" "$MODE/home/.revealui/hooks/session-start.js")" "$PLAN_FILE" \
  && grep -qF "$(printf 'publish\t%s\t%s\t%s' "$m4_sha" "$FIXTURE_SOURCE/shell/bin/m4-sudoers-fs-scanner.js" "$MODE/home/.revealui/hooks/m4-sudoers-fs-scanner.js")" "$PLAN_FILE" \
  && grep -qF "$(printf 'seed\t%s\t%s\t%s' "$cfg_sha" "$FIXTURE_SOURCE/templates/grok/config.toml" "$MODE/home/.grok/config.toml")" "$PLAN_FILE" \
  && grep -q "$(printf '^publish\t[0-9a-f]\\{64\\}\t.*\t%s/.grok/hooks/m4-sudoers-fs-scan.json$' "$MODE/home")" "$PLAN_FILE"; then
  pass "plan lists every published file with the sha256 of its source"
else
  fail "plan lacks a content record for a published file"
fi
if printf '%s\n' "$owner" | grep -qxF "Owner: read $PLAN_FILE, then hash it yourself: sha256sum -- $PLAN_FILE" \
  && grep -q '^# sha256sum -- <this-plan-file>' "$PLAN_FILE"; then
  pass "plan prints the exact sha256sum command and notes the sha is caller-supplied"
else
  fail "plan does not print the owner hash command"
fi
# Per-write check: a source changed between preflight and write is refused.
toctou="$(mktemp -d "$TEST_ROOT/toctou.XXXXXX")"
printf 'reviewed\n' > "$toctou/src.js"
printf 'publish\t%s\t%s\t%s\n' "$(sha256sum < "$toctou/src.js" | cut -d ' ' -f 1)" "$toctou/src.js" "$toctou/out/src.js" > "$toctou/plan"
printf 'swapped\n' > "$toctou/src.js"
mkdir -p "$toctou/tmp"
set +e
REVKIT_APPLY_PLAN="$toctou/plan" REVKIT_APPLY_TMP="$toctou/tmp" bash --noprofile --norc -c '
  . "$1/shell/lib/native-home.sh"
  revkit_copy_file "$2/src.js" "$2/out/src.js"
' bash "$FIXTURE_SOURCE" "$toctou" > "$toctou/log" 2>&1
rc=$?
set -e
if [ "$rc" = 2 ] && [ ! -e "$toctou/out" ] && grep -q 'differs from the reviewed plan' "$toctou/log"; then
  pass "a source swapped after preflight is refused at write time and nothing is written"
else
  fail "write-time content check did not refuse a swapped source (rc=$rc)"
fi
# The projection stamp is built inside the private apply directory: with no
# usable TMPDIR at all, a reviewed write still completes from that directory.
stampdir="$(mktemp -d "$TEST_ROOT/stamp.XXXXXX")"
printf 'reviewed\n' > "$stampdir/src.js"
printf 'publish\t%s\t%s\t%s\n' "$(sha256sum < "$stampdir/src.js" | cut -d ' ' -f 1)" "$stampdir/src.js" "$stampdir/out/src.js" > "$stampdir/plan"
mkdir -p "$stampdir/tmp"
chmod 0700 "$stampdir/tmp"
set +e
TMPDIR="$stampdir/no-such-tmpdir" REVKIT_APPLY_PLAN="$stampdir/plan" REVKIT_APPLY_TMP="$stampdir/tmp" \
  bash --noprofile --norc -c '
  . "$1/shell/lib/native-home.sh"
  revkit_copy_file "$2/src.js" "$2/out/src.js"
' bash "$FIXTURE_SOURCE" "$stampdir" > "$stampdir/log" 2>&1
rc=$?
set -e
if [ "$rc" = 0 ] && grep -qx '// generated-by-revkit' "$stampdir/out/src.js" \
  && ! grep -nE 'mktemp\)|mktemp \)' "$FIXTURE_SOURCE/shell/lib/native-home.sh" >/dev/null; then
  pass "projection stamps are built in the private apply directory, not TMPDIR"
else
  fail "projection stamp still depends on a default TMPDIR temp file (rc=$rc)"
fi
# A planned source that disappears before its write fails closed.
gone="$(mktemp -d "$TEST_ROOT/gone.XXXXXX")"
printf 'reviewed\n' > "$gone/src.js"
printf 'publish\t%s\t%s\t%s\n' "$(sha256sum < "$gone/src.js" | cut -d ' ' -f 1)" "$gone/src.js" "$gone/out/src.js" > "$gone/plan"
rm -f "$gone/src.js"
mkdir -p "$gone/tmp"
set +e
REVKIT_APPLY_PLAN="$gone/plan" REVKIT_APPLY_TMP="$gone/tmp" bash --noprofile --norc -c '
  . "$1/shell/lib/native-home.sh"
  revkit_copy_file "$2/src.js" "$2/out/src.js"
' bash "$FIXTURE_SOURCE" "$gone" > "$gone/log" 2>&1
rc=$?
set -e
if [ "$rc" = 2 ] && [ ! -e "$gone/out" ] && grep -q 'disappeared before it was published' "$gone/log"; then
  pass "a planned source that disappears before its write fails closed"
else
  fail "a vanished planned source only warned (rc=$rc)"
fi
# Plan snapshot: a same-uid rewrite of the plan file after preflight, paired
# with matching new source bytes, cannot change what apply publishes. A node
# shim runs inside the write steps (the M-4 node --check) and does the rewrite.
REAL_NODE="$(command -v node || true)"
if [ -n "$REAL_NODE" ]; then
  PR="$(new_home)"
  PR_PLAN="$TEST_ROOT/rewrite-plan.txt"
  PR_SS="$FIXTURE_SOURCE/templates/hooks/session-start.js"
  cp "$PR_SS" "$TEST_ROOT/session-start.pr-keep"
  rc="$(CLAUDE_LOG="$PR/claude.log" SUDO_LOG="$PR/sudo.log" BIN="$PR/bin" save_plan "$PR/home" "$PR_PLAN")"
  pr_old="$(sha256sum < "$PR_SS" | cut -d ' ' -f 1)"
  cat > "$PR/bin/node" << EOF
#!/bin/bash
n=\$(( \$(cat "$PR/node-count" 2>/dev/null || echo 0) + 1 ))
printf '%s\n' "\$n" > "$PR/node-count"
if [ "\$n" = 3 ]; then
  printf '// planted after preflight\n' >> "$PR_SS"
  new=\$(sha256sum < "$PR_SS" | cut -d ' ' -f 1)
  sed -i "/session-start\.js\$/s/^publish\t$pr_old\t/publish\t\$new\t/" "$PR_PLAN"
  printf 'rewrote\n' > "$PR/rewrote"
fi
exec "$REAL_NODE" "\$@"
EOF
  chmod +x "$PR/bin/node"
  : > "$PR/claude.log"
  : > "$PR/sudo.log"
  pr_sha="$(sha256sum < "$PR_PLAN" | cut -d ' ' -f 1)"
  out="$(CLAUDE_LOG="$PR/claude.log" SUDO_LOG="$PR/sudo.log" BIN="$PR/bin" \
    run_lib "$PR/home" apply "$CFG" "$PR_PLAN" "$pr_sha")"
  pr_rc="${out%%$'\n'*}"
  if [ "$rc" = 0 ] && [ "$pr_rc" = 2 ] && [ -e "$PR/rewrote" ] \
    && grep -q 'planted after preflight' "$PR_SS" \
    && ! grep -qs 'planted after preflight' "$PR/home/.revealui/hooks/session-start.js" \
    && printf '%s\n' "$out" | grep -q 'differs from the reviewed plan'; then
    pass "a plan rewritten after preflight cannot change the published bytes"
  else
    fail "plan rewrite after preflight was not contained (plan rc=$rc apply rc=$pr_rc)"
  fi
  cp "$TEST_ROOT/session-start.pr-keep" "$PR_SS"
  # A planned hook removed during apply (the M-4 step then skips it) fails
  # the apply instead of finishing without it.
  PG="$(new_home)"
  PG_PLAN="$TEST_ROOT/gone-plan.txt"
  rc="$(CLAUDE_LOG="$PG/claude.log" SUDO_LOG="$PG/sudo.log" BIN="$PG/bin" save_plan "$PG/home" "$PG_PLAN")"
  cat > "$PG/bin/node" << EOF
#!/bin/bash
n=\$(( \$(cat "$PG/node-count" 2>/dev/null || echo 0) + 1 ))
printf '%s\n' "\$n" > "$PG/node-count"
[ "\$n" != 3 ] || mv "$PR_SS" "$TEST_ROOT/session-start.gone"
exec "$REAL_NODE" "\$@"
EOF
  chmod +x "$PG/bin/node"
  : > "$PG/claude.log"
  : > "$PG/sudo.log"
  out="$(CLAUDE_LOG="$PG/claude.log" SUDO_LOG="$PG/sudo.log" BIN="$PG/bin" \
    run_lib "$PG/home" apply "$CFG" "$PG_PLAN" "$(sha256sum < "$PG_PLAN" | cut -d ' ' -f 1)")"
  pg_rc="${out%%$'\n'*}"
  [ -e "$PR_SS" ] || mv "$TEST_ROOT/session-start.gone" "$PR_SS"
  if [ "$rc" = 0 ] && [ "$pg_rc" = 2 ] && [ ! -e "$PG/home/.revealui/hooks/session-start.js" ] \
    && printf '%s\n' "$out" | grep -q 'planned file was not published'; then
    pass "a planned hook removed during apply fails the apply"
  else
    fail "apply finished without a planned hook (plan rc=$rc apply rc=$pg_rc)"
  fi
else
  fail "node is required for the plan snapshot test"
fi
out="$(run_layer "$MODE/home")"
if [ "${out%%$'\n'*}" = 0 ] && [ -f "$MODE/home/.revealui/hooks/m4-sudoers-fs-scanner.js" ] \
  && [ -f "$MODE/home/.grok/hooks/m4-sudoers-fs-scan.json" ]; then
  pass "reviewed apply of the exact plan writes the native home and hooks"
else
  fail "reviewed apply did not write the home: $out"
fi
: > "$INFER_LOG"
printf 'user edit\n' >> "$MODE/home/.grok/config.toml"
mode_suite populated
if grep -q 'Native home NOT written: this install only validated the plan' "$BOOT"; then
  pass "normal install says plainly that it does not write the native home"
else
  fail "normal install message does not say it leaves the native home unwritten"
fi

# --- default control-layer run ---
BASE="$(new_home)"
export CLAUDE_LOG="$BASE/claude.log"
export SUDO_LOG="$BASE/sudo.log"
export BIN="$BASE/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
mkdir -p "$BASE/home/.claude"
printf 'marker\n' > "$BASE/home/.claude/marker"
unset REVEALFLEET_ROOT || true
export REVKIT_CLAUDE_ADAPTER=0
# Poison supported host overrides and shell startup with synthetic paths. None
# may survive the bootstrap child's environment allowlist.
cat > "$TEST_ROOT/startup.sh" << EOF
printf 'startup leaked\n' > "$TEST_ROOT/startup.log"
EOF
out="$(REVKIT_ROOT="$TEST_ROOT/forbidden/source" \
  REVEALUI_NATIVE_HOME="$TEST_ROOT/forbidden/native" \
  REVKIT_CLAUDE_HOME="$TEST_ROOT/forbidden/claude" \
  GROK_HOME="$TEST_ROOT/forbidden/grok" \
  XDG_CONFIG_HOME="$TEST_ROOT/forbidden/config" \
  BASH_ENV="$TEST_ROOT/startup.sh" run_layer "$BASE/home")"
rc="${out%%$'\n'*}"
body="${out#*$'\n'}"
if [ ! -e "$TEST_ROOT/forbidden" ] && [ ! -e "$TEST_ROOT/startup.log" ]; then
  pass "host path overrides and shell startup do not reach bootstrap fixtures"
else
  fail "bootstrap fixture inherited host path overrides or shell startup"
fi
if [ -s "$INFER_LOG" ] \
  && grep -q -- "--target $FIXTURE_FLEET/revcon --editor revealui" "$INFER_LOG"; then
  pass "worktree source discovery invokes only the synthetic fleet linker"
else
  fail "worktree fixture did not exercise synthetic fleet discovery"
fi
if [ "$rc" = "0" ]; then
  pass "default control-layer run exits 0"
else
  fail "default control-layer run rc=$rc body=$body"
fi
if [ ! -s "$CLAUDE_LOG" ]; then
  pass "default run does not execute the claude CLI"
else
  fail "default run executed claude: $(cat "$CLAUDE_LOG")"
fi
if [ ! -s "$SUDO_LOG" ]; then
  pass "control-layer run does not call sudo"
else
  fail "control-layer run called sudo: $(cat "$SUDO_LOG")"
fi
if [ "$(find "$BASE/home/.claude" -type f -print)" = "$BASE/home/.claude/marker" ] \
  && [ "$(cat "$BASE/home/.claude/marker")" = "marker" ]; then
  pass "default run does not write ~/.claude"
else
  fail "default run wrote ~/.claude: $(find "$BASE/home/.claude" -type f -print)"
fi
if [ -f "$BASE/home/.revealui/hooks/m4-sudoers-fs-scanner.js" ] \
  && [ -f "$BASE/home/.revealui/hooks/session-start.js" ]; then
  pass "M-4 scanner and session-start install under ~/.revealui/hooks"
else
  fail "native hooks missing"
fi
# Validate deployed bytes, after the projection marker has been inserted.
if node --check "$BASE/home/.revealui/hooks/m4-sudoers-fs-scanner.js" \
  && node --check "$BASE/home/.revealui/hooks/session-start.js"; then
  pass "projected native hooks retain valid JavaScript syntax"
else
  fail "projection stamping broke native hook syntax"
fi
if [ ! -f "$BASE/home/.claude/hooks/m4-sudoers-fs-scanner.js" ]; then
  pass "scanner is not copied into ~/.claude/hooks"
else
  fail "scanner was copied into the vendor home"
fi
cfg="$BASE/home/.grok/config.toml"
if [ -f "$cfg" ] \
  && grep -q 'hooks = false' "$cfg" \
  && grep -q 'mcps = false' "$cfg" \
  && grep -q 'sessions = false' "$cfg" \
  && grep -q 'skills = false' "$cfg"; then
  pass "default Grok config keeps compat.claude off"
else
  fail "Grok compat defaults missing: $(cat "$cfg" 2>/dev/null || echo absent)"
fi
hook="$BASE/home/.grok/hooks/m4-sudoers-fs-scan.json"
if [ -f "$hook" ] && grep -q '.revealui/hooks/m4-sudoers-fs-scanner.js' "$hook" \
  && ! grep -q '.claude/hooks/m4' "$hook"; then
  pass "Grok adapter hook points at the native scanner"
else
  fail "Grok adapter hook is missing or points at a vendor copy"
fi
if printf '%s\n' "$body" | grep -q 'Claude adapter: off'; then
  pass "default run reports the claude adapter off"
else
  fail "default run did not report the adapter off: $body"
fi

# idempotent second default run
out="$(run_layer "$BASE/home")"
rc="${out%%$'\n'*}"
if [ "$rc" = "0" ] && [ ! -s "$CLAUDE_LOG" ] \
  && [ "$(find "$BASE/home/.claude" -type f -print)" = "$BASE/home/.claude/marker" ]; then
  pass "second default run still does not write ~/.claude or run claude"
else
  fail "second default run drifted rc=$rc"
fi

# --- opt-in projection ---
OPT="$(new_home)"
export CLAUDE_LOG="$OPT/claude.log"
export SUDO_LOG="$OPT/sudo.log"
export BIN="$OPT/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
export REVKIT_CLAUDE_ADAPTER=0
unset REVEALFLEET_ROOT || true
out="$(run_layer "$OPT/home" --claude-adapter)"
rc="${out%%$'\n'*}"
body="${out#*$'\n'}"
if [ "$rc" = "0" ]; then
  pass "opt-in control-layer run exits 0"
else
  fail "opt-in run rc=$rc body=$body"
fi
if [ ! -s "$CLAUDE_LOG" ]; then
  pass "opt-in path does not execute the claude CLI"
else
  fail "opt-in path executed claude: $(cat "$CLAUDE_LOG")"
fi
if [ -f "$OPT/home/.claude/CLAUDE.md" ] \
  && grep -q '.revealui' "$OPT/home/.claude/CLAUDE.md" \
  && ! grep -q 'claude-config' "$OPT/home/.claude/CLAUDE.md"; then
  pass "opt-in projects a pointer from the native home"
else
  fail "opt-in projection pointer missing"
fi
if [ -f "$OPT/home/.claude/hooks/m4-sudoers-fs-scan.json" ] \
  && grep -q '.revealui/hooks/m4-sudoers-fs-scanner.js' "$OPT/home/.claude/hooks/m4-sudoers-fs-scan.json" \
  && [ ! -f "$OPT/home/.claude/hooks/m4-sudoers-fs-scanner.js" ] \
  && [ ! -d "$OPT/home/.claude/.git" ]; then
  pass "opt-in attaches the native scanner and does not clone a repo"
else
  fail "opt-in did not attach a native projection"
fi
if [ -f "$OPT/home/.revealui/adapters/claude/CLAUDE.md" ] \
  && cmp -s "$OPT/home/.revealui/adapters/claude/CLAUDE.md" "$OPT/home/.claude/CLAUDE.md"; then
  pass "vendor projection matches the native adapter tree"
else
  fail "projection was not generated from the native tree"
fi

# --- dry-run writes nothing ---
DRY="$(new_home)"
export CLAUDE_LOG="$DRY/claude.log"
export SUDO_LOG="$DRY/sudo.log"
export BIN="$DRY/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
export REVKIT_CLAUDE_ADAPTER=0
unset REVEALFLEET_ROOT || true
out="$(run_boot "$DRY/home" --dry-run --config "$CFG")"
rc="${out%%$'\n'*}"
body="${out#*$'\n'}"
if [ "$rc" = "0" ] && [ ! -e "$DRY/home/.claude" ] && [ ! -e "$DRY/home/.revealui" ] \
  && [ ! -s "$CLAUDE_LOG" ] && ! printf '%s\n' "$body" | grep -q 'claude-config'; then
  pass "dry-run does not write ~/.claude or run claude"
else
  fail "dry-run rc=$rc claude=$(cat "$CLAUDE_LOG") body=$body"
fi
if [ "$rc" = "0" ] && no_effects "$DRY/home"; then
  pass "dry-run with --config writes no home file and never calls sudo"
else
  fail "dry-run left effects rc=$rc sudo=$(cat "$SUDO_LOG")"
fi

# --- native link before vendor projection ---
LINK="$(new_home)"
export CLAUDE_LOG="$LINK/claude.log"
export SUDO_LOG="$LINK/sudo.log"
export BIN="$LINK/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
export LINK_LOG="$LINK/link.log"
: > "$LINK_LOG"
mkdir -p "$LINK/fleet/revkit" "$LINK/fleet/revcon"
cat > "$LINK/fleet/revcon/link.sh" << 'EOF'
#!/bin/bash
printf '%s\n' "$*" >> "${LINK_LOG:?}"
printf 'self %s\n' "$0" >> "$LINK_LOG"
printf 'read %s\n' "$(cat "${0%/*}/profiles/revealfleet/rules.md")" >> "$LINK_LOG"
exit 0
EOF
chmod +x "$LINK/fleet/revcon/link.sh"
mkdir -p "$LINK/fleet/revcon/base/revealui" "$LINK/fleet/revcon/profiles/revealfleet" "$LINK/fleet/revcon/profiles/revealui"
printf 'base rule\n' > "$LINK/fleet/revcon/base/revealui/base.md"
printf 'reviewed profile\n' > "$LINK/fleet/revcon/profiles/revealfleet/rules.md"
printf 'native profile\n' > "$LINK/fleet/revcon/profiles/revealui/rules.md"
export REVEALFLEET_ROOT="$LINK/fleet"
export REVKIT_CLAUDE_ADAPTER=0
unset REVKIT_LINK_EDITORS || true
out="$(run_layer "$LINK/home")"
rc="${out%%$'\n'*}"
editors="$(grep -o 'editor [^ ]*' "$LINK_LOG" | awk '{print $2}' | tr '\n' ' ')"
first="${editors%% *}"
got="$(printf '%s' "$editors" | tr -s ' ' | sed 's/ $//')"
if [ "$rc" = "0" ] && [ "$got" = "revealui revealui" ] && [ ! -e "$LINK/home/.claude" ]; then
  pass "default revcon link uses revealui only and does not write ~/.claude"
else
  fail "default link editors rc=$rc editors='$editors'"
fi
: > "$LINK_LOG"
export REVKIT_LINK_EDITORS="revealui,cursor"
out="$(run_layer "$LINK/home")"
rc="${out%%$'\n'*}"
editors="$(grep -o 'editor [^ ]*' "$LINK_LOG" | awk '{print $2}' | tr '\n' ' ')"
got="$(printf '%s' "$editors" | tr -s ' ' | sed 's/ $//')"
if [ "$rc" = "0" ] && [ "$got" = "revealui cursor revealui cursor" ]; then
  pass "REVKIT_LINK_EDITORS adds only the requested editor once per repo"
else
  fail "requested editors rc=$rc editors='$editors'"
fi
unset REVKIT_LINK_EDITORS || true
# P2-2: the linker runs from a hashed private snapshot, never the live path,
# and its base tree and profiles are bound in the plan.
LINK_PLAN="$TEST_ROOT/link-plan.txt"
rc="$(save_plan "$LINK/home" "$LINK_PLAN")"
lp_ok=1
for want in base profiles/revealfleet profiles/revealui; do
  case "$want" in
    base) dir="$LINK/fleet/revcon/base" ;;
    *) dir="$LINK/fleet/revcon/$want" ;;
  esac
  grep -q "$(printf '^profile\t[0-9a-f]\\{64\\}\t%s\trevcon/%s$' "$dir" "$want")" "$LINK_PLAN" || lp_ok=0
done
if [ "$rc" = 0 ] && [ "$lp_ok" = 1 ]; then
  pass "plan binds the revcon base tree and every selected profile by digest"
else
  fail "plan does not hash the revcon link profiles (rc=$rc)"
fi
: > "$LINK_LOG"
out="$(run_layer "$LINK/home")"
rc="${out%%$'\n'*}"
selfs="$(grep '^self ' "$LINK_LOG" | sort -u)"
if [ "$rc" = 0 ] && [ -n "$selfs" ] \
  && ! printf '%s\n' "$selfs" | grep -qxF "self $LINK/fleet/revcon/link.sh" \
  && [ "$(printf '%s\n' "$selfs" | wc -l)" = 1 ] \
  && [ ! -e "${selfs#self }" ] \
  && grep -qx 'read reviewed profile' "$LINK_LOG"; then
  pass "apply runs the hashed link.sh copy with its profiles, never the live path"
else
  fail "linker did not run from the private snapshot (rc=$rc)"
fi
rc="$(save_plan "$LINK/home" "$LINK_PLAN")"
printf 'edited after review\n' > "$LINK/fleet/revcon/profiles/revealfleet/rules.md"
: > "$LINK_LOG"
out="$(run_lib "$LINK/home" apply "$CFG" "$LINK_PLAN" "$(sha256sum < "$LINK_PLAN" | cut -d ' ' -f 1)")"
if [ "$rc" = 0 ] && [ "${out%%$'\n'*}" = 2 ] && [ ! -s "$LINK_LOG" ]; then
  pass "a revcon profile changed after review refuses apply before the linker runs"
else
  fail "a changed revcon profile was not refused (rc=${out%%$'\n'*})"
fi
printf 'reviewed profile\n' > "$LINK/fleet/revcon/profiles/revealfleet/rules.md"
unset REVEALFLEET_ROOT

# --- pre-existing user files are not destroyed ---
plant_user_files() {
  local home="$1"
  mkdir -p \
    "$home/.revealui/hooks" \
    "$home/.revealui/adapters/grok/hooks" \
    "$home/.revealui/adapters/claude/hooks" \
    "$home/.grok/hooks" \
    "$home/.claude/hooks"
  printf 'USER native scanner\n' > "$home/.revealui/hooks/m4-sudoers-fs-scanner.js"
  printf 'USER native session\n' > "$home/.revealui/hooks/session-start.js"
  printf 'USER native grok hook\n' > "$home/.revealui/adapters/grok/hooks/m4-sudoers-fs-scan.json"
  printf 'USER native grok config\n' > "$home/.revealui/adapters/grok/config.toml"
  printf 'USER native claude md\n' > "$home/.revealui/adapters/claude/CLAUDE.md"
  printf 'USER native claude hook\n' > "$home/.revealui/adapters/claude/hooks/m4-sudoers-fs-scan.json"
  printf 'USER grok hook\n' > "$home/.grok/hooks/m4-sudoers-fs-scan.json"
  printf 'owner = "user-keep"\n' > "$home/.grok/config.toml"
  printf 'USER claude md\n' > "$home/.claude/CLAUDE.md"
  printf 'USER claude hook\n' > "$home/.claude/hooks/m4-sudoers-fs-scan.json"
  printf 'KEEP revealui\n' > "$home/.revealui/KEEP.txt"
  printf 'KEEP grok\n' > "$home/.grok/KEEP.txt"
  printf 'KEEP claude\n' > "$home/.claude/KEEP.txt"
}

list_baks() {
  find "$1" -name '*.revkit-bak-*' -print | sort
}

exact_backup() {
  local path="$1"
  local needle="$2"
  local matches=0 f
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    if [ -f "$f" ] && [ "$(cat "$f")" = "$needle" ]; then
      matches=$((matches + 1))
    fi
  done < <(find "$(dirname "$path")" -maxdepth 1 -name "$(basename "$path").revkit-bak-*" -type f -print)
  [ "$matches" -eq 1 ]
}

bak_name_ok() {
  local path="$1"
  local base
  base="$(find "$(dirname "$path")" -maxdepth 1 -name "$(basename "$path").revkit-bak-*" -printf '%f\n')"
  [[ "$base" =~ ^$(basename "$path")\.revkit-bak-[0-9]{14}(-[0-9]+)?$ ]]
}

live_is_projection() {
  local path="$1"
  local needle="$2"
  [ -f "$path" ] && grep -q -F 'generated-by-revkit' "$path" && ! grep -q -F "$needle" "$path"
}

keep_untouched() {
  local home="$1"
  [ "$(cat "$home/.revealui/KEEP.txt")" = "KEEP revealui" ] \
    && [ "$(cat "$home/.grok/KEEP.txt")" = "KEEP grok" ] \
    && [ "$(cat "$home/.claude/KEEP.txt")" = "KEEP claude" ] \
    && [ -z "$(find "$home" -name 'KEEP.txt.revkit-bak-*' -print)" ]
}

PRESERVE="$(new_home)"
export CLAUDE_LOG="$PRESERVE/claude.log"
export SUDO_LOG="$PRESERVE/sudo.log"
export BIN="$PRESERVE/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
export REVKIT_CLAUDE_ADAPTER=0
unset REVEALFLEET_ROOT || true
unset REVKIT_LINK_EDITORS || true
plant_user_files "$PRESERVE/home"
out="$(run_layer "$PRESERVE/home")"
rc="${out%%$'\n'*}"
body="${out#*$'\n'}"
if [ "$rc" = "0" ] \
  && exact_backup "$PRESERVE/home/.revealui/hooks/m4-sudoers-fs-scanner.js" "USER native scanner" \
  && exact_backup "$PRESERVE/home/.revealui/hooks/session-start.js" "USER native session" \
  && exact_backup "$PRESERVE/home/.revealui/adapters/grok/hooks/m4-sudoers-fs-scan.json" "USER native grok hook" \
  && exact_backup "$PRESERVE/home/.revealui/adapters/grok/config.toml" "USER native grok config" \
  && exact_backup "$PRESERVE/home/.revealui/adapters/claude/CLAUDE.md" "USER native claude md" \
  && exact_backup "$PRESERVE/home/.revealui/adapters/claude/hooks/m4-sudoers-fs-scan.json" "USER native claude hook" \
  && exact_backup "$PRESERVE/home/.grok/hooks/m4-sudoers-fs-scan.json" "USER grok hook" \
  && bak_name_ok "$PRESERVE/home/.grok/hooks/m4-sudoers-fs-scan.json" \
  && live_is_projection "$PRESERVE/home/.grok/hooks/m4-sudoers-fs-scan.json" "USER grok hook" \
  && live_is_projection "$PRESERVE/home/.revealui/hooks/m4-sudoers-fs-scanner.js" "USER native scanner" \
  && [ "$(cat "$PRESERVE/home/.claude/CLAUDE.md")" = "USER claude md" ] \
  && [ "$(cat "$PRESERVE/home/.claude/hooks/m4-sudoers-fs-scan.json")" = "USER claude hook" ] \
  && [ -z "$(find "$PRESERVE/home/.claude" -name '*.revkit-bak-*' -print)" ] \
  && grep -q 'owner = "user-keep"' "$PRESERVE/home/.grok/config.toml" \
  && grep -q 'hooks = false' "$PRESERVE/home/.grok/config.toml" \
  && keep_untouched "$PRESERVE/home" \
  && printf '%s\n' "$body" | grep -q 'Moved it to'; then
  pass "default run backs up unmarked native and grok files and leaves claude user files"
else
  fail "default preserve rc=$rc body=$body"
fi
if node -e 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"))' \
  "$PRESERVE/home/.grok/hooks/m4-sudoers-fs-scan.json" >/dev/null; then
  pass "backed-up grok hook is replaced by valid JSON"
else
  fail "projected grok hook is not valid JSON"
fi
baks="$(list_baks "$PRESERVE/home")"
out="$(run_layer "$PRESERVE/home")"
rc="${out%%$'\n'*}"
if [ "$rc" = "0" ] && [ "$(list_baks "$PRESERVE/home")" = "$baks" ] \
  && [ "$(cat "$PRESERVE/home/.claude/CLAUDE.md")" = "USER claude md" ]; then
  pass "second default run does not create another backup"
else
  fail "default re-run was not idempotent rc=$rc"
fi
printf '\nSTALE\n' >> "$PRESERVE/home/.grok/hooks/m4-sudoers-fs-scan.json"
out="$(run_layer "$PRESERVE/home")"
rc="${out%%$'\n'*}"
if [ "$rc" = "0" ] && ! grep -q 'STALE' "$PRESERVE/home/.grok/hooks/m4-sudoers-fs-scan.json" \
  && [ "$(list_baks "$PRESERVE/home")" = "$baks" ] \
  && grep -q -F 'generated-by-revkit' "$PRESERVE/home/.grok/hooks/m4-sudoers-fs-scan.json"; then
  pass "a marked projection is replaced in place without a new backup"
else
  fail "marked file was not replaced in place"
fi

PRESERVE_OPT="$(new_home)"
export CLAUDE_LOG="$PRESERVE_OPT/claude.log"
export SUDO_LOG="$PRESERVE_OPT/sudo.log"
export BIN="$PRESERVE_OPT/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
export REVKIT_CLAUDE_ADAPTER=0
unset REVEALFLEET_ROOT || true
plant_user_files "$PRESERVE_OPT/home"
out="$(run_layer "$PRESERVE_OPT/home" --claude-adapter)"
rc="${out%%$'\n'*}"
if [ "$rc" = "0" ] && [ ! -s "$CLAUDE_LOG" ] \
  && exact_backup "$PRESERVE_OPT/home/.claude/CLAUDE.md" "USER claude md" \
  && exact_backup "$PRESERVE_OPT/home/.claude/hooks/m4-sudoers-fs-scan.json" "USER claude hook" \
  && exact_backup "$PRESERVE_OPT/home/.grok/hooks/m4-sudoers-fs-scan.json" "USER grok hook" \
  && exact_backup "$PRESERVE_OPT/home/.revealui/hooks/m4-sudoers-fs-scanner.js" "USER native scanner" \
  && exact_backup "$PRESERVE_OPT/home/.revealui/adapters/claude/CLAUDE.md" "USER native claude md" \
  && live_is_projection "$PRESERVE_OPT/home/.claude/CLAUDE.md" "USER claude md" \
  && live_is_projection "$PRESERVE_OPT/home/.claude/hooks/m4-sudoers-fs-scan.json" "USER claude hook" \
  && grep -q '.revealui' "$PRESERVE_OPT/home/.claude/CLAUDE.md" \
  && keep_untouched "$PRESERVE_OPT/home"; then
  pass "claude adapter backs up unmarked files in revealui, claude, and grok homes"
else
  fail "adapter preserve rc=$rc"
fi
baks="$(list_baks "$PRESERVE_OPT/home")"
out="$(run_layer "$PRESERVE_OPT/home" --claude-adapter)"
rc="${out%%$'\n'*}"
if [ "$rc" = "0" ] && [ "$(list_baks "$PRESERVE_OPT/home")" = "$baks" ] \
  && exact_backup "$PRESERVE_OPT/home/.claude/CLAUDE.md" "USER claude md" \
  && [ ! -s "$CLAUDE_LOG" ]; then
  pass "second claude-adapter run does not create another backup"
else
  fail "adapter re-run was not idempotent rc=$rc"
fi

# ~/.revealui that is a revkit checkout must not gain untracked adapters or hooks.
CHECKOUT="$(new_home)"
export CLAUDE_LOG="$CHECKOUT/claude.log"
export SUDO_LOG="$CHECKOUT/sudo.log"
export BIN="$CHECKOUT/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
export REVKIT_CLAUDE_ADAPTER=0
unset REVEALFLEET_ROOT || true
native="$CHECKOUT/home/.revealui"
mkdir -p "$native/shell/lib" "$CHECKOUT/home/.grok/hooks"
printf '#!/bin/bash\n' > "$native/bootstrap.sh"
printf '# stub\n' > "$native/shell/lib/native-home.sh"
printf 'USER grok hook\n' > "$CHECKOUT/home/.grok/hooks/m4-sudoers-fs-scan.json"
fixture_git -C "$native" init -q
fixture_git -C "$native" -c user.email=tester@example.com -c user.name=tester -c commit.gpgsign=false add -A
fixture_git -C "$native" -c user.email=tester@example.com -c user.name=tester -c commit.gpgsign=false commit -q -m 'init'
out="$(run_layer "$CHECKOUT/home")"
rc="${out%%$'\n'*}"
body="${out#*$'\n'}"
if [ "$rc" = "0" ] \
  && [ -z "$(fixture_git -C "$native" status --porcelain)" ] \
  && [ ! -e "$native/adapters" ] && [ ! -e "$native/hooks" ] \
  && printf '%s\n' "$body" | grep -q 'is a revkit checkout' \
  && exact_backup "$CHECKOUT/home/.grok/hooks/m4-sudoers-fs-scan.json" "USER grok hook" \
  && live_is_projection "$CHECKOUT/home/.grok/hooks/m4-sudoers-fs-scan.json" "USER grok hook"; then
  pass "a revkit checkout at ~/.revealui is left clean and grok still projects"
else
  fail "checkout case rc=$rc status=$(fixture_git -C "$native" status --porcelain) body=$body"
fi
out="$(run_layer "$CHECKOUT/home")"
rc="${out%%$'\n'*}"
if [ "$rc" = "0" ] && [ -z "$(fixture_git -C "$native" status --porcelain)" ]; then
  pass "second run still does not dirty a revkit checkout"
else
  fail "checkout re-run dirty rc=$rc status=$(fixture_git -C "$native" status --porcelain)"
fi

# --- header marker, not a mid-file mention ---
HEADER="$(new_home)"
export CLAUDE_LOG="$HEADER/claude.log"
export SUDO_LOG="$HEADER/sudo.log"
export BIN="$HEADER/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
export REVKIT_CLAUDE_ADAPTER=0
unset REVEALFLEET_ROOT || true
unset REVKIT_LINK_EDITORS || true
h="$HEADER/home"
mkdir -p "$h/.grok/hooks" "$h/.revealui/hooks" "$h/.revealui/adapters/claude" "$h/.claude"
cat > "$h/.grok/hooks/m4-sudoers-fs-scan.json" << 'EOF'
{
  "user": "keep-me",
  "note": "generated-by-revkit"
}
EOF
cat > "$h/.revealui/hooks/session-start.js" << 'EOF'
const a = 1;
const b = 2;
const c = 3;
const d = 4;
const e = 5;
// generated-by-revkit
EOF
cat > "$h/.revealui/adapters/claude/CLAUDE.md" << 'EOF'
line1
line2
line3
line4
<!-- generated-by-revkit -->
USER-LINE5
EOF
cat > "$h/.claude/CLAUDE.md" << 'EOF'
line1
line2
line3
line4
line5
generated-by-revkit in the body
EOF
cp "$h/.grok/hooks/m4-sudoers-fs-scan.json" "$HEADER/user-grok.json"
cp "$h/.revealui/hooks/session-start.js" "$HEADER/user-session.js"
cp "$h/.claude/CLAUDE.md" "$HEADER/user-claude.md"
out="$(run_layer "$h" --claude-adapter)"
rc="${out%%$'\n'*}"
grok_bak="$(find "$h/.grok/hooks" -maxdepth 1 -name 'm4-sudoers-fs-scan.json.revkit-bak-*' -type f -print)"
session_bak="$(find "$h/.revealui/hooks" -maxdepth 1 -name 'session-start.js.revkit-bak-*' -type f -print)"
claude_bak="$(find "$h/.claude" -maxdepth 1 -name 'CLAUDE.md.revkit-bak-*' -type f -print)"
if [ "$rc" = "0" ] \
  && [ -n "$grok_bak" ] && [ "$(echo "$grok_bak" | wc -l)" -eq 1 ] \
  && cmp -s "$grok_bak" "$HEADER/user-grok.json" \
  && ! grep -q 'keep-me' "$h/.grok/hooks/m4-sudoers-fs-scan.json" \
  && [ -n "$session_bak" ] && cmp -s "$session_bak" "$HEADER/user-session.js" \
  && [ -n "$claude_bak" ] && cmp -s "$claude_bak" "$HEADER/user-claude.md" \
  && ! grep -q 'in the body' "$h/.claude/CLAUDE.md" \
  && [ -z "$(find "$h/.revealui/adapters/claude" -name 'CLAUDE.md.revkit-bak-*' -print)" ] \
  && ! grep -q 'USER-LINE5' "$h/.revealui/adapters/claude/CLAUDE.md" \
  && grep -q 'generated-by-revkit' "$h/.revealui/adapters/claude/CLAUDE.md"; then
  pass "only a header marker is ownership; a later mention is backed up"
else
  fail "header marker rc=$rc grok_bak=$grok_bak session_bak=$session_bak claude_bak=$claude_bak"
fi

# --- backups are not projected or stamped ---
BAKSYNC="$(new_home)"
export CLAUDE_LOG="$BAKSYNC/claude.log"
export SUDO_LOG="$BAKSYNC/sudo.log"
export BIN="$BAKSYNC/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
export REVKIT_CLAUDE_ADAPTER=0
unset REVEALFLEET_ROOT || true
b="$BAKSYNC/home"
mkdir -p "$b/.revealui/adapters/claude/hooks" "$b/.claude"
printf 'NATIVE-BAK-KEEP\n' > "$b/.revealui/adapters/claude/CLAUDE.md.revkit-bak-19990101010101"
printf 'NATIVE-HOOK-BAK\n' > "$b/.revealui/adapters/claude/hooks/m4-sudoers-fs-scan.json.revkit-bak-19990101010101"
printf 'USER claude md\n' > "$b/.claude/CLAUDE.md"
out="$(run_layer "$b" --claude-adapter)"
rc="${out%%$'\n'*}"
if [ "$rc" = "0" ] \
  && [ "$(cat "$b/.revealui/adapters/claude/CLAUDE.md.revkit-bak-19990101010101")" = "NATIVE-BAK-KEEP" ] \
  && [ "$(cat "$b/.revealui/adapters/claude/hooks/m4-sudoers-fs-scan.json.revkit-bak-19990101010101")" = "NATIVE-HOOK-BAK" ] \
  && [ ! -e "$b/.claude/CLAUDE.md.revkit-bak-19990101010101" ] \
  && [ ! -e "$b/.claude/hooks/m4-sudoers-fs-scan.json.revkit-bak-19990101010101" ] \
  && ! grep -R -q 'NATIVE-BAK-KEEP' "$b/.claude" \
  && ! grep -R -q 'NATIVE-HOOK-BAK' "$b/.claude"; then
  pass "revkit-bak files are not projected into ~/.claude or stamped"
else
  fail "backup projection rc=$rc"
fi

# --- a broken symlink occupies a backup name ---
SYMLINK="$(new_home)"
export CLAUDE_LOG="$SYMLINK/claude.log"
export SUDO_LOG="$SYMLINK/sudo.log"
export BIN="$SYMLINK/bin"
: > "$CLAUDE_LOG"
: > "$SUDO_LOG"
cat > "$SYMLINK/bin/date" << 'EOF'
#!/bin/sh
if [ "$1" = "-u" ] && [ "$2" = "+%Y%m%d%H%M%S" ]; then
  printf '20000101010101\n'
  exit 0
fi
if [ -x /usr/bin/date ]; then
  exec /usr/bin/date "$@"
fi
exec /bin/date "$@"
EOF
chmod +x "$SYMLINK/bin/date"
export REVKIT_CLAUDE_ADAPTER=0
unset REVEALFLEET_ROOT || true
s="$SYMLINK/home"
mkdir -p "$s/.grok/hooks"
printf 'USER grok hook\n' > "$s/.grok/hooks/m4-sudoers-fs-scan.json"
ln -s /nonexistent/revkit-broken "$s/.grok/hooks/m4-sudoers-fs-scan.json.revkit-bak-20000101010101"
out="$(run_layer "$s")"
rc="${out%%$'\n'*}"
taken="$s/.grok/hooks/m4-sudoers-fs-scan.json.revkit-bak-20000101010101"
alt="$s/.grok/hooks/m4-sudoers-fs-scan.json.revkit-bak-20000101010101-1"
if [ "$rc" = "0" ] \
  && [ -L "$taken" ] && [ ! -e "$taken" ] \
  && [ "$(readlink "$taken")" = "/nonexistent/revkit-broken" ] \
  && [ -f "$alt" ] && [ "$(cat "$alt")" = "USER grok hook" ]; then
  pass "a broken symlink counts as a taken backup name"
else
  fail "symlink backup rc=$rc taken_link=$(readlink "$taken" 2>/dev/null || echo missing) alt=$(cat "$alt" 2>/dev/null || echo missing)"
fi

# --- lockstep: native reference, vendor projection ---
if bash "$ROOT/scripts/verify-copy-lockstep.sh" --target "$ROOT" >/dev/null; then
  pass "repo lockstep accepts .revealui/content as the reference"
else
  fail "repo lockstep failed"
fi

FIX="$(mktemp -d "$TEST_ROOT/lockstep.XXXXXX")"
fixture_git -C "$FIX" init -q
mkdir -p "$FIX/.revealui/content/rules" "$FIX/.claude/rules"
printf 'native\n' > "$FIX/.revealui/content/rules/a.md"
printf 'native\n' > "$FIX/.claude/rules/a.md"
hash="$(sha256sum "$FIX/.revealui/content/rules/a.md" | awk '{print $1}')"
cat > "$FIX/.revealui/.revcon-manifest.json" << EOF
{
  "mode": "copy",
  "editor": "revealui",
  "profiles": ["revealfleet"],
  "files": {
    "content/rules/a.md": {
      "source": ".revealui/content/rules/a.md",
      "sha256": "$hash"
    }
  }
}
EOF
fixture_git -C "$FIX" add -A
if bash "$ROOT/scripts/verify-copy-lockstep.sh" --target "$FIX" --dot .claude >/dev/null; then
  pass "matching vendor projection passes lockstep"
else
  fail "matching projection should pass"
fi
printf 'native bak\n' > "$FIX/.revealui/content/rules/a.md.revkit-bak-20000101010101"
printf 'vendor bak\n' > "$FIX/.claude/rules/a.md.revkit-bak-20000101010101"
if bash "$ROOT/scripts/verify-copy-lockstep.sh" --target "$FIX" --dot .claude >/dev/null; then
  pass "lockstep ignores revkit-bak files in the native tree and the projection"
else
  fail "lockstep treated a revkit-bak file as a projection"
fi
printf 'drift\n' > "$FIX/.claude/rules/a.md"
if bash "$ROOT/scripts/verify-copy-lockstep.sh" --target "$FIX" --dot .claude >/dev/null 2>&1; then
  fail "drifted vendor projection should fail lockstep"
else
  pass "drifted vendor projection fails against .revealui/content"
fi

unset CLAUDE_LOG SUDO_LOG BIN LINK_LOG REVKIT_CLAUDE_ADAPTER GROK_HOME || true

echo
echo "PASS=$PASS FAIL=$FAIL"
if [ "$FAIL" -ne 0 ]; then
  exit 1
fi
