#!/usr/bin/env bash
# install-grok-policy.sh - install or check the machine-wide Grok Build policy.
#
# Source:  revcon policy/grok/requirements.toml, read from a reviewed git ref
#          (default origin/test) as a git blob, never from the working tree.
# Target:  /etc/grok/requirements.toml, root:root 0644, directory /etc/grok
#          root:root 0755. Grok Build reads this root-owned layer for every
#          account (Grok Build 1.0.92 user guide, 26-config-reference.md).
#
# Modes:
#   --check     (default) compare the installed file with the source. No root.
#               Exit 0 in sync, 1 drift or absent, 2 error.
#   --dry-run   show what --install would do. No root, no writes.
#   --install   validate, then write atomically. Needs root and
#               --expect-sha256. Idempotent: a file already in sync is left
#               alone.
#   --print     print the validated source bytes and exit.
#   --install-hooks
#               install the enforced hook runtime from the manifest below.
#               Needs root, --node, --hooks-src and --expect-hooks-sha256.
#
# Hook runtime manifest (one list, used by --install-hooks and --check;
# everything root:root, never a symlink):
#   /usr/local/lib/revkit, hooks/, bin/          directories, 0755
#   hooks/revkit-guard                           0755 (revcon guards/revkit-guard)
#   hooks/nonukes.js, hooks/dirty-checkout-guard.js   0644
#   bin/node                                     0755, a real ELF copy
#   grok-hooks.record                            0644, written last by
#                                                --install-hooks: the reviewed
#                                                manifest and node sha256 pins
#   /, /usr, /usr/local, /usr/local/lib          root-owned, not group or
#                                                other writable
#   /usr/bin/env, /bin/sh, /usr/bin/find, /usr/bin/timeout (used by the
#   wrapper) root-owned, symlinks followed hop by hop.
#
# When the source carries the enforced [hooks], --check also exits 1 with
# "enforced hooks inactive" when:
#   - the live runtime binding /etc/revealfleet/agents/runtime.json (key
#     policy.agents.grok.executable, the single source for the runtime grok)
#     is missing, not root-owned in a root-owned chain, or unreadable;
#   - the runtime grok is not in a root-owned chain (a user-owned grok never
#     satisfies the floor), or is older than 1.0.92;
#   - a --grok-bin disagrees with the live binding;
#   - any manifest entry is missing or differs (type, owner, exact mode), or
#     the installed files no longer match grok-hooks.record.
# Operator links (PATH grok, ~/.grok/bin/grok) never count toward the floor.
# A root-owned or --expect-grok-sha256 pinned one is version checked (older
# than 1.0.92 fails); a user-owned unpinned one is reported as a WARNING
# status line and its version is not read. As root, a user-owned grok is
# never executed: a pinned one fails closed (run --check without sudo).
#
# Root and --check hardening:
#   - Root is read from bash ($EUID), never from a PATH program.
#   - --check, and every mode as root, run with PATH=/usr/bin:/bin:/usr/sbin:/sbin
#     (as root from the first command) and refuse to start unless python3, git, timeout, sed, sort, readlink,
#     realpath, sha256sum, stat, awk, grep, head and mktemp resolve to
#     root-owned system binaries (symlinks followed hop by hop). Only the
#     operator grok lookup uses the caller PATH, and that grok is never
#     trusted for being on it.
#   - As root, TMPDIR is ignored: the work dir is a private 0700 dir from
#     mktemp in the root-owned sticky /tmp, checked before use.
#
# Options:
#   --revcon DIR        revcon checkout (default: $REVEALFLEET_ROOT/revcon, then
#                       REVEALFLEET_ROOT from /usr/local/lib/revkit/pin.env)
#   --ref REF           full remote-tracking ref to read, under refs/remotes/
#                       (default: refs/remotes/origin/test). Short names are
#                       refused so a local tag or branch cannot shadow it.
#   --source FILE       read this file instead of a git ref (reviewed copies
#                       only; needs --expect-sha256 in every mode)
#   --dest PATH         target path (default: /etc/grok/requirements.toml)
#   --expect-sha256 HEX refuse unless the source bytes hash to HEX. Required
#                       for --install. Take HEX from the Security PASS line
#                       and compare it with the merged blob before use.
#   --replace-foreign   allow replacing an existing target that lacks the
#                       managed-by marker (the old file is kept as .bak-<time>)
#   --grok-bin PATH     assert that the runtime grok is PATH (repeatable).
#                       Fails closed when PATH and the live binding resolve
#                       to different files.
#   --node PATH         node binary to copy for --install-hooks (symlinks are
#                       resolved; the copy is a regular file). The source must
#                       sit in a root-owned chain (every hop root-owned, no
#                       group or other writable directory up to /), so a
#                       user-owned node (nvm, fnm, ~/.local) cannot be copied
#                       in, and must match --expect-node-sha256.
#   --expect-node-sha256 HEX
#                       sha256 of the node binary. Required for
#                       --install-hooks; checked against bin/node by --check
#                       when given.
#   --expect-grok-sha256 HEX
#                       treat a user-owned operator grok link (PATH grok,
#                       ~/.grok/bin/grok) whose target hashes to HEX as
#                       pinned (repeatable, a point-in-time check): its
#                       version is then read and must meet the floor. It
#                       never applies to the runtime grok.
#   --hooks-src DIR     directory with revkit-guard, nonukes.js and
#                       dirty-checkout-guard.js for --install-hooks
#   --expect-hooks-sha256 HEX
#                       sha256 of the hook manifest: the three lines
#                       "<sha256>  <name>" for revkit-guard, nonukes.js,
#                       dirty-checkout-guard.js, in that order (sha256sum
#                       format). Required for --install-hooks; checked by
#                       --check when given. Without the pins, --check uses
#                       the root-owned grok-hooks.record.
#
# Owner step (WSL):
#   bash scripts/install-grok-policy.sh --check --revcon "$REVEALFLEET_ROOT/revcon"
#   sudo bash scripts/install-grok-policy.sh --install --revcon "$REVEALFLEET_ROOT/revcon" \
#     --expect-sha256 <reviewed sha256>
#
# Test knobs (tests only, refused when run as root): REVKIT_GROK_POLICY_ALLOW_NONROOT=1 lets --install
# run without root against a --dest outside /etc and skips root ownership
# checks (modes are still checked). With it, --hook-root DIR moves the hook
# runtime out of /usr/local/lib/revkit (directory walks stop at the parent of
# DIR's parent),
# --runtime-binding FILE reads a test binding instead of the live one,
# REVKIT_GROK_POLICY_NO_DEFAULT_GROK=1 skips the operator links, and
# REVKIT_GROK_POLICY_ENV_BIN points the /usr/bin/env check at a fixture.
# REVKIT_GROK_POLICY_TEST_AS_ROOT=1 (honored only when not root) makes a test
# run take the root-only paths: test knobs refused, TMPDIR ignored, no
# user-owned grok executed. It adds restrictions only and grants nothing.

set -euo pipefail

MARKER='# managed-by: revcon policy/grok/requirements.toml'
POLICY_PATH='policy/grok/requirements.toml'
MODE=check
REVCON=""
REF="refs/remotes/origin/test"
SOURCE_FILE=""
DEST="/etc/grok/requirements.toml"
EXPECT_SHA=""
REPLACE_FOREIGN=0
TEST_NONROOT="${REVKIT_GROK_POLICY_ALLOW_NONROOT:-0}"
HOOK_ROOT=/usr/local/lib/revkit
GROK_BINS=()
RUNTIME_BINDING=/etc/revealfleet/agents/runtime.json
RT_GROK=""
NODE_SRC=""
HOOKS_SRC=""
EXPECT_HOOKS_SHA=""
EXPECT_NODE_SHA=""
EXPECT_GROK_SHAS=()
MIN_GROK=1.0.92
# Hook runtime manifest: kind|path under the hook root|exact mode.
HOOK_MANIFEST=(
  "dir||755"
  "dir|hooks|755"
  "dir|bin|755"
  "file|hooks/revkit-guard|755"
  "file|hooks/nonukes.js|644"
  "file|hooks/dirty-checkout-guard.js|644"
  "node|bin/node|755"
  "record|grok-hooks.record|644"
)
# Files covered by the --expect-hooks-sha256 pin, in pin order.
HOOK_FILES=(revkit-guard nonukes.js dirty-checkout-guard.js)
# Programs the wrapper runs before the helper.
GUARD_TOOLS=(/usr/bin/env /bin/sh /usr/bin/find /usr/bin/timeout)

die() { printf 'install-grok-policy: %s\n' "$*" >&2; exit 2; }
say() { printf '  %s\n' "$*"; }

# Root comes from bash itself, never from a PATH program. Tests act as root
# with REVKIT_GROK_POLICY_TEST_AS_ROOT=1 (honored only when not root, where it
# can only add restrictions: the root-only refusals below).
IS_ROOT=0
[ "$EUID" -eq 0 ] && IS_ROOT=1
[ "$IS_ROOT" = 0 ] && [ "${REVKIT_GROK_POLICY_TEST_AS_ROOT:-0}" = 1 ] && IS_ROOT=1
ORIG_PATH="$PATH"
SYSTEM_PATH=/usr/bin:/bin:/usr/sbin:/sbin
# As root, nothing is ever run from the caller PATH, from the first command on.
if [ "$IS_ROOT" = 1 ]; then PATH="$SYSTEM_PATH"; export PATH; hash -r; fi

# Test knobs come from the environment: never honor them as root.
if [ "$IS_ROOT" = 1 ]; then
  for _k in REVKIT_GROK_POLICY_ALLOW_NONROOT REVKIT_GROK_POLICY_NO_DEFAULT_GROK REVKIT_GROK_POLICY_ENV_BIN; do
    [ -z "${!_k:-}" ] || die "$_k is a test knob; refusing to run as root with it set"
  done
  unset _k
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --check) MODE=check ;;
    --dry-run) MODE=dry-run ;;
    --install) MODE=install ;;
    --print) MODE=print ;;
    --revcon) [ $# -ge 2 ] || die "--revcon needs a value"; REVCON="$2"; shift ;;
    --ref) [ $# -ge 2 ] || die "--ref needs a value"; REF="$2"; shift ;;
    --source) [ $# -ge 2 ] || die "--source needs a value"; SOURCE_FILE="$2"; shift ;;
    --dest) [ $# -ge 2 ] || die "--dest needs a value"; DEST="$2"; shift ;;
    --expect-sha256) [ $# -ge 2 ] || die "--expect-sha256 needs a value"; EXPECT_SHA="$2"; shift ;;
    --replace-foreign) REPLACE_FOREIGN=1 ;;
    --install-hooks) MODE=install-hooks ;;
    --grok-bin) [ $# -ge 2 ] || die "--grok-bin needs a value"; GROK_BINS+=("$2"); shift ;;
    --runtime-binding)
      [ $# -ge 2 ] || die "--runtime-binding needs a value"
      [ "$TEST_NONROOT" = "1" ] || die "--runtime-binding is a test knob (needs REVKIT_GROK_POLICY_ALLOW_NONROOT=1); the live binding is $RUNTIME_BINDING"
      RUNTIME_BINDING="$2"; shift ;;
    --runtime-policy) die "--runtime-policy was removed: the runtime grok comes only from the live binding $RUNTIME_BINDING" ;;
    --node) [ $# -ge 2 ] || die "--node needs a value"; NODE_SRC="$2"; shift ;;
    --hooks-src) [ $# -ge 2 ] || die "--hooks-src needs a value"; HOOKS_SRC="$2"; shift ;;
    --expect-hooks-sha256) [ $# -ge 2 ] || die "--expect-hooks-sha256 needs a value"; EXPECT_HOOKS_SHA="$2"; shift ;;
    --expect-node-sha256) [ $# -ge 2 ] || die "--expect-node-sha256 needs a value"; EXPECT_NODE_SHA="$2"; shift ;;
    --expect-grok-sha256) [ $# -ge 2 ] || die "--expect-grok-sha256 needs a value"; EXPECT_GROK_SHAS+=("$2"); shift ;;
    --hook-root)
      [ $# -ge 2 ] || die "--hook-root needs a value"
      [ "$TEST_NONROOT" = "1" ] || die "--hook-root is a test knob (needs REVKIT_GROK_POLICY_ALLOW_NONROOT=1)"
      HOOK_ROOT="$2"; shift ;;
    -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done
# --check runs only system tools too (bootstrap 1e runs it with the agent PATH).
if [ "$MODE" = check ]; then PATH="$SYSTEM_PATH"; export PATH; hash -r; fi

canon_path() {
  realpath -m -- "$1" 2>/dev/null || python3 -c 'import os,sys;print(os.path.normpath(os.path.abspath(sys.argv[1])))' "$1"
}
# Tests never read the live binding: without --runtime-binding it is absent.
[ "$TEST_NONROOT" = "1" ] && [ "$RUNTIME_BINDING" = /etc/revealfleet/agents/runtime.json ] && RUNTIME_BINDING=""
if [ "$TEST_NONROOT" = "1" ]; then
  case "$(canon_path "$DEST")" in
    /etc | /etc/*) die "test knob set but --dest is under /etc; refusing" ;;
  esac
fi

if [ -n "$EXPECT_SHA" ] && ! printf '%s' "$EXPECT_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  die "--expect-sha256 must be 64 lowercase hex characters"
fi
for _h in "$EXPECT_HOOKS_SHA" "$EXPECT_NODE_SHA" ${EXPECT_GROK_SHAS[@]+"${EXPECT_GROK_SHAS[@]}"}; do
  [ -z "$_h" ] || printf '%s' "$_h" | grep -Eq '^[0-9a-f]{64}$' \
    || die "--expect-hooks-sha256, --expect-node-sha256 and --expect-grok-sha256 take 64 lowercase hex characters"
done
unset _h
if [ "$TEST_NONROOT" = "1" ]; then
  case "$(canon_path "$HOOK_ROOT")" in
    /usr/local/lib/revkit | /usr/local/lib/revkit/*) [ "$MODE" = "install-hooks" ] && die "test knob set but --hook-root is the real hook root; refusing" ;;
  esac
fi
if [ "$MODE" = "install-hooks" ]; then
  [ -n "$NODE_SRC" ] || die "--install-hooks needs --node PATH"
  [ -n "$HOOKS_SRC" ] || die "--install-hooks needs --hooks-src DIR"
  [ -n "$EXPECT_HOOKS_SHA" ] || die "--install-hooks needs --expect-hooks-sha256 <reviewed sha256>"
  [ -n "$EXPECT_NODE_SHA" ] || die "--install-hooks needs --expect-node-sha256 <reviewed sha256>"
fi
if [ "$MODE" = "install" ] && [ -z "$EXPECT_SHA" ]; then
  die "--install needs --expect-sha256 <reviewed sha256> (from the Security PASS line)"
fi
if [ -n "$SOURCE_FILE" ] && [ -z "$EXPECT_SHA" ]; then
  die "--source needs --expect-sha256 <reviewed sha256>"
fi
case "$REF" in
  refs/remotes/*) ;;
  *) die "--ref must be a full remote-tracking ref under refs/remotes/ (got: $REF)" ;;
esac
case "$REF" in
  *..* | *' '* | *'^'* | *'~'* | *':'*) die "--ref has characters a plain ref name does not use: $REF" ;;
esac

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# stat helpers (GNU first, BSD fallback).
stat_uid() { stat -c '%u' "$1" 2>/dev/null || stat -f '%u' "$1"; }
stat_gid() { stat -c '%g' "$1" 2>/dev/null || stat -f '%g' "$1"; }
stat_mode() { stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1"; }

resolve_revcon() {
  [ -n "$REVCON" ] && return 0
  if [ -n "${REVEALFLEET_ROOT:-}" ]; then
    REVCON="$REVEALFLEET_ROOT/revcon"
    return 0
  fi
  local pin=/usr/local/lib/revkit/pin.env root=""
  if [ -r "$pin" ]; then
    root="$(sed -n 's/^REVEALFLEET_ROOT=//p' "$pin" | head -n 1 | tr -d '"'"'"'')"
  fi
  [ -n "$root" ] || die "revcon not found: pass --revcon DIR or set REVEALFLEET_ROOT"
  REVCON="$root/revcon"
}


fetch_source() {
  if [ -n "$SOURCE_FILE" ]; then
    [ -f "$SOURCE_FILE" ] || die "source file not found: $SOURCE_FILE"
    cat -- "$SOURCE_FILE" > "$SRC"
    SRC_DESC="file $SOURCE_FILE"
    return 0
  fi
  resolve_revcon
  [ -d "$REVCON" ] || die "revcon checkout not found: $REVCON"
  # Read the blob from the object store only. cat-file runs no filters,
  # textconv, hooks or pager; the -c flags keep repo config from starting an
  # fsmonitor and allow a root reader on a user-owned checkout.
  local git_ro=(git --no-pager -c core.fsmonitor=false -c "safe.directory=$REVCON" -C "$REVCON")
  local commit
  "${git_ro[@]}" show-ref --verify --quiet "$REF" \
    || die "ref not found in $REVCON: $REF (run git fetch there first)"
  commit="$("${git_ro[@]}" rev-parse --verify --quiet "$REF^{commit}")" \
    || die "ref does not name a commit in $REVCON: $REF"
  "${git_ro[@]}" cat-file blob "$commit:$POLICY_PATH" > "$SRC" 2>/dev/null \
    || die "$POLICY_PATH not found at $REF ($commit)"
  SRC_DESC="revcon $REF @ $commit"
}

validate_source() {
  grep -qxF "$MARKER" "$SRC" || die "source lacks marker line: $MARKER"
  if LC_ALL=C grep -q $'\xe2\x80\x94' "$SRC"; then
    die "source contains an em dash"
  fi
  if LC_ALL=C grep -q $'\xe2\x80\x93' "$SRC"; then
    die "source contains an en dash"
  fi
  command -v python3 >/dev/null 2>&1 || die "python3 (3.11+) is required to validate TOML"
  python3 - "$SRC" <<'PY' || die "source failed validation (see above)"
import sys
try:
    import tomllib
except ModuleNotFoundError:
    print("python3 3.11+ (tomllib) required", file=sys.stderr)
    sys.exit(1)
with open(sys.argv[1], "rb") as fh:
    data = tomllib.load(fh)
errors = []
# The only hooks allowed: enforced from /etc/grok, a literal shell command
# (no $ anywhere: Grok expands $NAME in a hook command) that blocks when the
# root-owned wrapper /usr/local/lib/revkit/hooks/revkit-guard is missing and
# maps every wrapper failure to exit 2, with a Grok timeout of 15 s (above the
# wrapper's 6 s helper limit plus 1 s grace). Keep in step with revcon test/grok-policy.test.py.
def guard_cmd(name):
    return ("[ -x /usr/local/lib/revkit/hooks/revkit-guard ] || { printf '%s\\n' "
            f"'BLOCKED by the {name} guard: /usr/local/lib/revkit/hooks/revkit-guard is missing "
            "or not executable. The RevKit root installer must install it. Shell commands stay "
            "blocked until this is fixed.' >&2; exit 2; }; "
            f"/usr/local/lib/revkit/hooks/revkit-guard {name} || exit 2")
def hook(name):
    return {"matcher": "Bash|run_terminal_command", "hooks": [
        {"type": "command", "command": guard_cmd(name), "timeout": 15}]}
ENFORCED_HOOKS = {"PreToolUse": [hook("nonukes"), hook("dirty-checkout")]}
def same(a, b):
    # Equal values of the same types all the way down (10.0 is not 10).
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b))
    return a == b
if "permission" not in data or not set(data) <= {"permission", "hooks"}:
    errors.append(f"top-level keys must be [permission] and optionally [hooks], got {sorted(data)}")
if "hooks" in data and not same(data["hooks"], ENFORCED_HOOKS):
    errors.append("[hooks] may only hold the nonukes and dirty-checkout revkit-guard PreToolUse hooks, exactly")
if "hooks" in data and "$" in repr(data["hooks"]):
    errors.append("[hooks] must not contain $ (Grok expands it from its own environment)")
perm = data.get("permission", {})
if set(perm) != {"deny"}:
    errors.append(f"[permission] may only set deny, got {sorted(perm)}")
deny = perm.get("deny")
if not isinstance(deny, list) or not deny:
    errors.append("[permission].deny must be a non-empty list")
else:
    for rule in deny:
        if not isinstance(rule, str) or not (rule.startswith("Bash(") and rule.endswith(")")):
            errors.append(f"bad deny rule: {rule!r}")
for e in errors:
    print(e, file=sys.stderr)
sys.exit(1 if errors else 0)
PY
  if [ -n "$EXPECT_SHA" ]; then
    local got
    got="$(sha256_of "$SRC")"
    [ "$got" = "$EXPECT_SHA" ] || die "source sha256 $got does not match --expect-sha256 $EXPECT_SHA"
  fi
}

source_has_hooks() { grep -q '^\[\[hooks\.PreToolUse\]\]' "$SRC"; }

# Version of a Grok binary ("grok 1.0.92 (...)"), empty when unreadable.
grok_version() {
  local out
  out="$(timeout 15 "$1" --version 2>/dev/null | head -n 1)" || true
  printf '%s' "$out" | sed -n 's/^grok \([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p'
}
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n 1)" = "$2" ]; }

# The runtime grok, from the live root-owned binding only. Sets RT_GROK.
# Fails closed: a missing, unsafe or unreadable binding returns 1.
runtime_grok() {
  local f="$RUNTIME_BINDING" exe
  RT_GROK=""
  if [ -z "$f" ] || { [ ! -e "$f" ] && [ ! -L "$f" ]; }; then
    say "enforced hooks inactive: live runtime binding ${f:-/etc/revealfleet/agents/runtime.json} is missing"
    return 1
  fi
  if ! check_system_bin "$f"; then
    say "enforced hooks inactive: live runtime binding $f is not root-owned in a root-owned chain (see above)"
    return 1
  fi
  exe="$(python3 -I -c 'import json,sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
    e = d["policy"]["agents"]["grok"]["executable"]
except Exception:
    sys.exit(1)
if not isinstance(e, str) or not e.startswith("/") or "\n" in e:
    sys.exit(1)
print(e)' "$f")" || exe=""
  if [ -z "$exe" ]; then
    say "enforced hooks inactive: live runtime binding $f has no absolute policy.agents.grok.executable"
    return 1
  fi
  RT_GROK="$exe"
  return 0
}

real_of() { readlink -f -- "$1" 2>/dev/null || canon_path "$1"; }

# Version floor for one binary already known to be trusted.
floor_ok() {
  local label="$1" b="$2" v
  v="$(grok_version "$b")"
  if [ -z "$v" ]; then
    say "enforced hooks inactive: cannot read the version of $label $b"
    return 1
  fi
  if version_ge "$v" "$MIN_GROK"; then
    say "$label grok $v ok: $b"
    return 0
  fi
  say "enforced hooks inactive: $label $b is Grok $v, older than the reviewed floor $MIN_GROK"
  return 1
}

# Returns 0 when the runtime grok (from the live binding, root-owned chain
# only) meets the floor and every trusted operator link does too. User-owned
# unpinned operator links are reported, never trusted, never counted.
check_grok_versions() {
  local b rc=0 rt="" rtreal="" ops=() seen="" real h pin pinned
  if runtime_grok; then
    rt="$RT_GROK"; rtreal="$(real_of "$rt")"
    for b in ${GROK_BINS[@]+"${GROK_BINS[@]}"}; do
      if [ "$(real_of "$b")" != "$rtreal" ]; then
        say "enforced hooks inactive: --grok-bin $b disagrees with the live runtime binding ($rt)"
        rc=1
      fi
    done
    if [ ! -e "$rt" ]; then
      say "enforced hooks inactive: runtime grok $rt (from $RUNTIME_BINDING) is missing"
      rc=1
    elif check_system_bin "$rt"; then
      floor_ok runtime "$rt" || rc=1
    else
      say "enforced hooks inactive: runtime grok $rt is not in a root-owned chain. A user-owned grok never satisfies the $MIN_GROK floor; bind a root-owned grok in $RUNTIME_BINDING"
      rc=1
    fi
  else
    rc=1
  fi
  if [ "$TEST_NONROOT" != "1" ] || [ "${REVKIT_GROK_POLICY_NO_DEFAULT_GROK:-0}" != "1" ]; then
    b="$(PATH="$ORIG_PATH"; command -v grok 2>/dev/null || true)"; [ -n "$b" ] && ops+=("$b")
    { [ -e "$HOME/.grok/bin/grok" ] || [ -L "$HOME/.grok/bin/grok" ]; } && ops+=("$HOME/.grok/bin/grok")
  fi
  for b in ${ops[@]+"${ops[@]}"}; do
    case " $seen " in *" $b "*) continue ;; esac
    seen="$seen $b"
    real="$(real_of "$b")"
    [ -n "$rtreal" ] && [ "$real" = "$rtreal" ] && continue
    if check_system_bin "$b" >/dev/null; then
      floor_ok operator "$b" || rc=1
      continue
    fi
    pinned=0
    if [ -f "$real" ]; then
      h="$(sha256_of "$real")"
      for pin in ${EXPECT_GROK_SHAS[@]+"${EXPECT_GROK_SHAS[@]}"}; do
        [ "$pin" = "$h" ] && pinned=1
      done
    fi
    if [ "$pinned" = 1 ] && [ "$IS_ROOT" = 1 ]; then
      say "enforced hooks inactive: refusing to run user-owned operator grok $b as root (a pin is point in time; the file could change after hashing). Run --check without sudo"
      rc=1
    elif [ "$pinned" = 1 ]; then
      say "operator grok $b is user-owned, pinned by sha256 (point in time, not counted toward the floor)"
      floor_ok operator "$b" || rc=1
    else
      say "WARNING: operator grok $b is user-owned and unpinned: not trusted, version not read, not counted toward the floor (runtime sessions use the runtime grok)"
    fi
  done
  return "$rc"
}

# A path the agent account must not be able to change: a regular file or
# directory, not a symlink, owned by root, not group or world writable.
check_owned() {
  local p="$1" kind="$2" mode
  [ -e "$p" ] || { say "enforced hooks inactive or unsafe: $p missing"; return 1; }
  [ ! -L "$p" ] || { say "enforced hooks inactive or unsafe: $p is a symlink"; return 1; }
  if [ "$kind" = dir ]; then
    [ -d "$p" ] || { say "enforced hooks inactive or unsafe: $p is not a directory"; return 1; }
  else
    [ -f "$p" ] || { say "enforced hooks inactive or unsafe: $p is not a regular file"; return 1; }
  fi
  if [ "$TEST_NONROOT" != "1" ] && [ "$(stat_uid "$p")" != 0 ]; then
    say "enforced hooks inactive or unsafe: $p is not owned by root"; return 1
  fi
  mode="$(stat_mode "$p")"
  if [ $(( 8#$mode & 8#022 )) -ne 0 ]; then
    say "enforced hooks inactive or unsafe: $p is group or world writable (mode $mode)"; return 1
  fi
  return 0
}

# Every parent directory from the file up to and including / (in tests, up
# to the parent of the hook root's parent, exclusive).
check_parents() {
  local d stop="" rc=0
  d="$(dirname "$1")"
  [ "$TEST_NONROOT" = "1" ] && stop="$(dirname "$(dirname "$HOOK_ROOT")")"
  while :; do
    [ -n "$stop" ] && [ "$d" = "$stop" ] && break
    # / and merged-usr links such as /bin -> usr/bin are resolved by dirname
    # of the real path, so walk the canonical path.
    check_owned "$d" dir || rc=1
    [ "$d" = / ] && break
    d="$(dirname "$d")"
  done
  return "$rc"
}

# A system binary such as /usr/bin/env may be a symlink (merged usr, a
# multicall coreutils). Follow every hop: each link must be root-owned in a
# locked-down directory, and the final file must pass check_owned.
check_system_bin() {
  local p="$1" hops=0 t d
  while [ -L "$p" ]; do
    hops=$((hops + 1))
    [ "$hops" -le 40 ] || { say "enforced hooks inactive or unsafe: $1 has too many symlink hops"; return 1; }
    d="$(canon_path "$(dirname "$p")")"
    if [ "$TEST_NONROOT" != "1" ] && [ "$(stat_uid "$p")" != 0 ]; then
      say "enforced hooks inactive or unsafe: symlink $p is not owned by root"; return 1
    fi
    check_owned "$d" dir && check_parents "$d/x" || return 1
    t="$(readlink -- "$p")" || { say "enforced hooks inactive or unsafe: cannot read link $p"; return 1; }
    case "$t" in /*) p="$t" ;; *) p="$d/$t" ;; esac
  done
  p="$(canon_path "$p")"
  check_owned "$p" file && check_parents "$p"
}

hook_manifest() {
  local dir="$1" f
  for f in "${HOOK_FILES[@]}"; do
    printf '%s  %s\n' "$(sha256_of "$dir/$f")" "$f"
  done
}

# One manifest entry: exists, right type, not a symlink, root:root (outside
# the test knob), exact mode.
check_entry() {
  local kind="$1" p="$2" want="$3" mode
  [ -e "$p" ] || [ -L "$p" ] || { say "enforced hooks inactive or unsafe: $p missing"; return 1; }
  [ ! -L "$p" ] || { say "enforced hooks inactive or unsafe: $p is a symlink"; return 1; }
  case "$kind" in
    dir) [ -d "$p" ] || { say "enforced hooks inactive or unsafe: $p is not a directory"; return 1; } ;;
    *) [ -f "$p" ] || { say "enforced hooks inactive or unsafe: $p is not a regular file"; return 1; } ;;
  esac
  if [ "$TEST_NONROOT" != "1" ] && { [ "$(stat_uid "$p")" != 0 ] || [ "$(stat_gid "$p")" != 0 ]; }; then
    say "enforced hooks inactive or unsafe: $p is not owned by root:root"; return 1
  fi
  mode="$(stat_mode "$p")"
  [ "$mode" = "$want" ] || { say "enforced hooks inactive or unsafe: $p mode $mode, want $want"; return 1; }
  if [ "$kind" = node ] && [ "$(head -c 4 "$p" | od -An -tx1 | tr -d ' \n')" != 7f454c46 ]; then
    say "enforced hooks inactive or unsafe: $p is not an ELF binary"; return 1
  fi
  return 0
}

# The root-owned record --install-hooks writes last: exactly three lines,
# schema=1, hooks_sha256=<hex>, node_sha256=<hex>. The installed files must
# still match it, so --check (and bootstrap) need no pins on the command line.
record_body() { printf 'schema=1\nhooks_sha256=%s\nnode_sha256=%s\n' "$1" "$2"; }
check_record() {
  local p="$HOOK_ROOT/grok-hooks.record" have
  [ -f "$p" ] && [ ! -L "$p" ] || return 1
  have="$(cat -- "$p")"
  if [ "$have" != "$(record_body "$1" "$2")" ]; then
    if ! printf '%s\n' "$have" | grep -Eq '^schema=1$' \
      || [ "$(printf '%s\n' "$have" | grep -Ec '^(schema=1|hooks_sha256=[0-9a-f]{64}|node_sha256=[0-9a-f]{64})$')" != 3 ] \
      || [ "$(printf '%s\n' "$have" | wc -l)" != 3 ]; then
      say "enforced hooks inactive or unsafe: $p is malformed"
    else
      say "enforced hooks inactive or unsafe: installed hooks or node differ from $p (manifest $1, node $2)"
    fi
    return 1
  fi
  say "hook runtime: matches $p"
  return 0
}

# Returns 0 when the hook runtime matches the manifest.
check_hook_runtime() {
  local rc=0 e kind rel want p t envbin=/usr/bin/env
  [ "$TEST_NONROOT" = "1" ] && [ -n "${REVKIT_GROK_POLICY_ENV_BIN:-}" ] && envbin="$REVKIT_GROK_POLICY_ENV_BIN"
  for t in "${GUARD_TOOLS[@]}"; do
    [ "$t" = /usr/bin/env ] && t="$envbin"
    check_system_bin "$t" || rc=1
    [ -x "$t" ] || { say "enforced hooks inactive or unsafe: $t is not executable"; rc=1; }
  done
  # Parents of the hook root: /usr/local/lib, /usr/local, /usr and /.
  check_parents "$HOOK_ROOT" || rc=1
  for e in "${HOOK_MANIFEST[@]}"; do
    IFS='|' read -r kind rel want <<<"$e"
    p="$HOOK_ROOT${rel:+/$rel}"
    check_entry "$kind" "$p" "$want" || rc=1
  done
  p="$HOOK_ROOT/hooks/revkit-guard"
  if [ -f "$p" ] && ! grep -qx 'X=' "$p"; then
    say "enforced hooks inactive or unsafe: $p lacks the empty X= root prefix line (a test copy?)"; rc=1
  fi
  if [ "$rc" -eq 0 ]; then
    say "hook runtime: node sha256 $(sha256_of "$HOOK_ROOT/bin/node")"
    if [ -n "$EXPECT_NODE_SHA" ] && [ "$(sha256_of "$HOOK_ROOT/bin/node")" != "$EXPECT_NODE_SHA" ]; then
      say "enforced hooks inactive or unsafe: $HOOK_ROOT/bin/node does not match --expect-node-sha256 $EXPECT_NODE_SHA"
      rc=1
    fi
    local m
    m="$(hook_manifest "$HOOK_ROOT/hooks" | sha256sum | awk '{print $1}')"
    say "hook runtime: manifest sha256 $m"
    if [ -n "$EXPECT_HOOKS_SHA" ] && [ "$m" != "$EXPECT_HOOKS_SHA" ]; then
      say "enforced hooks inactive or unsafe: hook manifest $m does not match --expect-hooks-sha256 $EXPECT_HOOKS_SHA"
      rc=1
    fi
    check_record "$m" "$(sha256_of "$HOOK_ROOT/bin/node")" || rc=1
  fi
  return "$rc"
}

# Returns 0 when the enforced hooks will run (or the source has none).
check_hooks_active() {
  source_has_hooks || return 0
  local rc=0
  check_grok_versions || rc=1
  check_hook_runtime || rc=1
  return "$rc"
}

install_hooks() {
  local real tmp f m e kind rel want p dir="$HOOK_ROOT"
  [ -d "$HOOKS_SRC" ] || die "--hooks-src not found: $HOOKS_SRC"
  for f in "${HOOK_FILES[@]}"; do
    [ -f "$HOOKS_SRC/$f" ] && [ ! -L "$HOOKS_SRC/$f" ] || die "$HOOKS_SRC/$f missing or a symlink"
  done
  grep -qx 'X=' "$HOOKS_SRC/revkit-guard" || die "$HOOKS_SRC/revkit-guard lacks the empty X= line (not the reviewed wrapper)"
  m="$(hook_manifest "$HOOKS_SRC" | sha256sum | awk '{print $1}')"
  [ "$m" = "$EXPECT_HOOKS_SHA" ] || die "hook manifest $m does not match --expect-hooks-sha256 $EXPECT_HOOKS_SHA"
  real="$(readlink -f -- "$NODE_SRC" 2>/dev/null)" || die "--node not found: $NODE_SRC"
  [ -f "$real" ] && [ -x "$real" ] || die "--node is not an executable file: $real"
  [ "$(head -c 4 "$real" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ] || die "--node is not an ELF binary: $real"
  check_system_bin "$NODE_SRC" || die "--node $NODE_SRC is not in a root-owned chain (see above); copy a root-owned node, not a user-owned one"
  [ "$(sha256_of "$real")" = "$EXPECT_NODE_SHA" ] || die "--node sha256 $(sha256_of "$real") does not match --expect-node-sha256 $EXPECT_NODE_SHA"
  if [ "$TEST_NONROOT" != "1" ] && [ "$EUID" -ne 0 ]; then
    die "--install-hooks needs root. Run it with sudo."
  fi
  local own=()
  [ "$TEST_NONROOT" = "1" ] || own=(-o 0 -g 0)
  for e in "${HOOK_MANIFEST[@]}"; do
    IFS='|' read -r kind rel want <<<"$e"
    p="$dir${rel:+/$rel}"
    case "$kind" in
      dir)
        [ ! -L "$p" ] || die "$p is a symlink; refusing"
        install -d -m "0$want" ${own[@]+"${own[@]}"} "$p"
        chmod "0$want" "$p"
        ;;
      node)
        [ ! -L "$p" ] || rm -f -- "$p"
        tmp="$(mktemp "$(dirname "$p")/.node.XXXXXX")"
        install -m "0$want" ${own[@]+"${own[@]}"} "$real" "$tmp"
        mv -f -- "$tmp" "$p"
        say "copied node $real -> $p (sha256 $(sha256_of "$p"))"
        ;;
      record)
        [ ! -L "$p" ] || rm -f -- "$p"
        record_body "$m" "$EXPECT_NODE_SHA" > "$WORK/record"
        tmp="$(mktemp "$(dirname "$p")/.record.XXXXXX")"
        install -m "0$want" ${own[@]+"${own[@]}"} "$WORK/record" "$tmp"
        mv -f -- "$tmp" "$p"
        say "wrote $p (mode $want)"
        ;;
      file)
        f="$(basename "$rel")"
        [ ! -L "$p" ] || rm -f -- "$p"
        tmp="$(mktemp "$(dirname "$p")/.$f.XXXXXX")"
        install -m "0$want" ${own[@]+"${own[@]}"} "$HOOKS_SRC/$f" "$tmp"
        mv -f -- "$tmp" "$p"
        say "wrote $p (mode $want)"
        ;;
    esac
  done
}

# Returns 0 in sync, 1 drift; prints findings.
check_target() {
  local want have rc=0 dir
  want="$(sha256_of "$SRC")"
  dir="$(dirname "$DEST")"
  say "source: $SRC_DESC"
  say "source sha256: $want"
  if [ ! -e "$DEST" ]; then
    say "target: $DEST absent"
    return 1
  fi
  [ -f "$DEST" ] && [ ! -L "$DEST" ] || { say "target: $DEST is not a regular file"; return 1; }
  have="$(sha256_of "$DEST")"
  say "target sha256: $have"
  [ "$have" = "$want" ] || { say "drift: content differs"; rc=1; }
  if [ "$TEST_NONROOT" != "1" ]; then
    [ "$(stat_uid "$DEST")" = 0 ] && [ "$(stat_gid "$DEST")" = 0 ] \
      || { say "drift: $DEST not owned by root:root"; rc=1; }
    [ "$(stat_uid "$dir")" = 0 ] && [ "$(stat_gid "$dir")" = 0 ] \
      || { say "drift: $dir not owned by root:root"; rc=1; }
  fi
  # Exactly 0755: other accounts (the agent account included) must be able
  # to reach the file, and nobody but root may write the directory.
  [ "$(stat_mode "$dir")" = 755 ] || { say "drift: $dir mode $(stat_mode "$dir"), want 755"; rc=1; }
  [ "$(stat_mode "$DEST")" = 644 ] || { say "drift: $DEST mode $(stat_mode "$DEST"), want 644"; rc=1; }
  return "$rc"
}

# Tools --check and root runs use, resolved only from the fixed system PATH.
SYSTEM_TOOLS=(python3 git timeout sed sort readlink realpath sha256sum stat awk grep head mktemp)
if [ "$MODE" = check ] || [ "$IS_ROOT" = 1 ]; then
  for _t in "${SYSTEM_TOOLS[@]}"; do
    _p="$(command -v "$_t" 2>/dev/null || true)"
    case "$_p" in
      /usr/bin/* | /bin/* | /usr/sbin/* | /sbin/*) ;;
      *) die "$_t not found in /usr/bin:/bin:/usr/sbin:/sbin; refusing to take it from PATH" ;;
    esac
    _o="$(check_system_bin "$_p")" || die "$_t at $_p is not a root-owned system binary: ${_o#  }"
  done
  unset _t _p _o
fi

# As root, never trust TMPDIR (it may be a directory the agent account can
# rename under us): a private 0700 dir in the root-owned sticky /tmp.
if [ "$IS_ROOT" = 1 ]; then
  [ -d /tmp ] && [ ! -L /tmp ] && [ -k /tmp ] || die "/tmp is not a sticky directory; refusing to make a work dir as root"
  [ "$TEST_NONROOT" = "1" ] || [ "$(stat_uid /tmp)" = 0 ] || die "/tmp is not owned by root; refusing to make a work dir as root"
  WORK="$(TMPDIR=/tmp mktemp -d /tmp/grok-policy.XXXXXX)" || die "cannot make a private work dir in /tmp"
  [ "$(stat_uid "$WORK")" = "$EUID" ] || die "work dir $WORK is not owned by the running account"
  [ "$(stat_mode "$WORK")" = 700 ] || die "work dir $WORK mode $(stat_mode "$WORK"), want 700"
  unset TMPDIR
else
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/grok-policy.XXXXXX")" || die "cannot make a work dir under ${TMPDIR:-/tmp}"
fi
trap 'rm -rf "$WORK"' EXIT
SRC="$WORK/requirements.toml"
SRC_DESC=""

fetch_source
validate_source

case "$MODE" in
  print)
    cat "$SRC"
    exit 0
    ;;
  check)
    echo "[grok-policy] check"
    rc=0
    if check_target; then
      say "in sync"
    else
      say "not in sync. Owner step: sudo bash $0 --install${REVCON:+ --revcon $REVCON} --expect-sha256 <reviewed sha256>"
      rc=1
    fi
    if source_has_hooks; then
      echo "[grok-policy] enforced hooks"
      if check_hooks_active; then
        say "enforced hooks active"
      else
        say "enforced hooks inactive. Owner steps: bind a root-owned Grok $MIN_GROK or later in $RUNTIME_BINDING (the runtime's reviewed re-provision), and sudo bash $0 --install-hooks --node <node> --hooks-src <dir> --expect-hooks-sha256 <reviewed sha256>"
        rc=1
      fi
    fi
    exit "$rc"
    ;;
  install-hooks)
    echo "[grok-policy] install-hooks"
    install_hooks
    if check_hook_runtime; then
      say "hook runtime in place"
      exit 0
    fi
    die "post-install hook runtime check failed"
    ;;
esac

echo "[grok-policy] $MODE"
if check_target; then
  say "in sync, no change"
  exit 0
fi

FOREIGN=0
if [ -e "$DEST" ] && ! grep -qxF "$MARKER" "$DEST" 2>/dev/null; then
  FOREIGN=1
  if [ "$REPLACE_FOREIGN" -ne 1 ]; then
    say "existing $DEST was not written by this installer; refusing."
    say "Review it, then rerun with --replace-foreign (it is kept as $DEST.bak-<time>)."
    exit 2
  fi
fi

DIR="$(dirname "$DEST")"
if [ "$MODE" = "dry-run" ]; then
  say "[dry-run] would ensure $DIR exists (root:root 0755)"
  [ "$FOREIGN" -eq 1 ] && say "[dry-run] would keep the existing file as $DEST.bak-<time>"
  say "[dry-run] would write $DEST (root:root 0644) atomically"
  exit 0
fi

if [ "$TEST_NONROOT" != "1" ] && [ "$EUID" -ne 0 ]; then
  die "--install needs root. Run: sudo bash $0 --install${REVCON:+ --revcon $REVCON} --expect-sha256 $EXPECT_SHA"
fi

OWN=()
[ "$TEST_NONROOT" = "1" ] || OWN=(-o 0 -g 0)
if [ ! -d "$DIR" ]; then
  install -d -m 0755 ${OWN[@]+"${OWN[@]}"} "$DIR"
fi
[ "$TEST_NONROOT" = "1" ] || chown 0:0 "$DIR"
chmod 0755 "$DIR"
if [ "$FOREIGN" -eq 1 ]; then
  BAK="$(mktemp "$DEST.bak-$(date +%Y%m%d%H%M%S)-XXXXXX")"
  cp -p -- "$DEST" "$BAK"
  say "kept the previous file as $BAK"
fi
TMP_DEST="$(mktemp "$DIR/.requirements.toml.XXXXXX")"
install -m 0644 ${OWN[@]+"${OWN[@]}"} "$SRC" "$TMP_DEST"
sync "$TMP_DEST" 2>/dev/null || sync
mv -f -- "$TMP_DEST" "$DEST"
say "wrote $DEST"

if check_target; then
  say "in sync"
  exit 0
fi
die "post-install check failed"
