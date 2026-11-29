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
#               install the enforced hook runtime: a real node binary (never a
#               symlink) at /usr/local/lib/revkit/bin/node and guard-runner.js,
#               nonukes.js, dirty-checkout-guard.js under
#               /usr/local/lib/revkit/hooks/, all root-owned. Needs root,
#               --node, --hooks-src and --expect-hooks-sha256.
#
# When the source carries the enforced [hooks], --check also exits 1 with
# "enforced hooks inactive" when a Grok binary in use is older than 1.0.92
# (PATH grok, ~/.grok/bin/grok, the agent runtime's bound grok, --grok-bin),
# or when node, the runner or a script is missing, a symlink, not owned by
# root, group or world writable, or under a parent directory that is.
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
#   --grok-bin PATH     also check this Grok binary's version (repeatable)
#   --runtime-policy F  agent runtime policy JSON naming the bound grok
#                       (default: newest /usr/local/lib/revkit/artifacts/*/
#                       agent-runtime-policy.json)
#   --node PATH         node binary to copy for --install-hooks (symlinks are
#                       resolved; the copy is a regular file)
#   --hooks-src DIR     directory with guard-runner.js, nonukes.js and
#                       dirty-checkout-guard.js for --install-hooks
#   --expect-hooks-sha256 HEX
#                       sha256 of the hook manifest: the three lines
#                       "<sha256>  <name>" for guard-runner.js, nonukes.js,
#                       dirty-checkout-guard.js, in that order (sha256sum
#                       format). Required for --install-hooks; checked by
#                       --check when given.
#
# Owner step (WSL):
#   bash scripts/install-grok-policy.sh --check --revcon "$REVEALFLEET_ROOT/revcon"
#   sudo bash scripts/install-grok-policy.sh --install --revcon "$REVEALFLEET_ROOT/revcon" \
#     --expect-sha256 <reviewed sha256>
#
# Test knobs (tests only): REVKIT_GROK_POLICY_ALLOW_NONROOT=1 lets --install
# run without root against a --dest outside /etc and skips root ownership
# checks (modes are still checked). With it, --hook-root DIR moves the hook
# runtime out of /usr/local/lib/revkit (parents above DIR are not walked),
# and REVKIT_GROK_POLICY_NO_DEFAULT_GROK=1 checks only --grok-bin binaries.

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
RUNTIME_POLICY=""
NODE_SRC=""
HOOKS_SRC=""
EXPECT_HOOKS_SHA=""
MIN_GROK=1.0.92
HOOK_FILES=(guard-runner.js nonukes.js dirty-checkout-guard.js)

die() { printf 'install-grok-policy: %s\n' "$*" >&2; exit 2; }
say() { printf '  %s\n' "$*"; }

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
    --runtime-policy) [ $# -ge 2 ] || die "--runtime-policy needs a value"; RUNTIME_POLICY="$2"; shift ;;
    --node) [ $# -ge 2 ] || die "--node needs a value"; NODE_SRC="$2"; shift ;;
    --hooks-src) [ $# -ge 2 ] || die "--hooks-src needs a value"; HOOKS_SRC="$2"; shift ;;
    --expect-hooks-sha256) [ $# -ge 2 ] || die "--expect-hooks-sha256 needs a value"; EXPECT_HOOKS_SHA="$2"; shift ;;
    --hook-root)
      [ $# -ge 2 ] || die "--hook-root needs a value"
      [ "$TEST_NONROOT" = "1" ] || die "--hook-root is a test knob (needs REVKIT_GROK_POLICY_ALLOW_NONROOT=1)"
      HOOK_ROOT="$2"; shift ;;
    -h | --help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done

canon_path() {
  realpath -m -- "$1" 2>/dev/null || python3 -c 'import os,sys;print(os.path.normpath(os.path.abspath(sys.argv[1])))' "$1"
}
if [ "$TEST_NONROOT" = "1" ]; then
  case "$(canon_path "$DEST")" in
    /etc | /etc/*) die "test knob set but --dest is under /etc; refusing" ;;
  esac
fi

if [ -n "$EXPECT_SHA" ] && ! printf '%s' "$EXPECT_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  die "--expect-sha256 must be 64 lowercase hex characters"
fi
if [ -n "$EXPECT_HOOKS_SHA" ] && ! printf '%s' "$EXPECT_HOOKS_SHA" | grep -Eq '^[0-9a-f]{64}$'; then
  die "--expect-hooks-sha256 must be 64 lowercase hex characters"
fi
if [ "$TEST_NONROOT" = "1" ]; then
  case "$(canon_path "$HOOK_ROOT")" in
    /usr/local/lib/revkit | /usr/local/lib/revkit/*) [ "$MODE" = "install-hooks" ] && die "test knob set but --hook-root is the real hook root; refusing" ;;
  esac
fi
if [ "$MODE" = "install-hooks" ]; then
  [ -n "$NODE_SRC" ] || die "--install-hooks needs --node PATH"
  [ -n "$HOOKS_SRC" ] || die "--install-hooks needs --hooks-src DIR"
  [ -n "$EXPECT_HOOKS_SHA" ] || die "--install-hooks needs --expect-hooks-sha256 <reviewed sha256>"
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

WORK="$(mktemp -d "${TMPDIR:-/tmp}/grok-policy.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
SRC="$WORK/requirements.toml"
SRC_DESC=""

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
# The only hooks allowed: enforced from /etc/grok, run through /usr/bin/env -i
# (no inherited NODE_OPTIONS, LD_PRELOAD or other environment), a root-owned
# node and guard-runner.js, on root-owned scripts under /usr/local/lib/revkit.
# Keep in step with revcon test/grok-policy.test.py.
def hook(script):
    return {"matcher": "Bash|run_terminal_command", "hooks": [
        {"type": "command", "command": "/usr/bin/env",
         "args": ["-i", "PATH=/usr/bin:/bin", "/usr/local/lib/revkit/bin/node",
                  "/usr/local/lib/revkit/hooks/guard-runner.js",
                  f"/usr/local/lib/revkit/hooks/{script}"],
         "timeout": 10}]}
ENFORCED_HOOKS = {"PreToolUse": [hook("nonukes.js"), hook("dirty-checkout-guard.js")]}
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
    errors.append("[hooks] may only hold the nonukes and dirty-checkout-guard PreToolUse hooks, exactly")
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

# The grok binary the agent runtime binds launcher sessions to.
runtime_grok() {
  local f="$RUNTIME_POLICY"
  if [ -z "$f" ]; then
    [ "$TEST_NONROOT" = "1" ] && return 0
    f="$(ls -t /usr/local/lib/revkit/artifacts/*/agent-runtime-policy.json 2>/dev/null | head -n 1)" || true
  fi
  [ -n "$f" ] && [ -r "$f" ] || return 0
  python3 -c 'import json,sys
try:
    print(json.load(open(sys.argv[1]))["agents"]["grok"]["executable"])
except Exception:
    pass' "$f"
}

# Returns 0 when every Grok binary in use runs /etc/grok hooks (>= MIN_GROK).
check_grok_versions() {
  local bins=() b v rc=0 seen="" rt
  if [ "$TEST_NONROOT" != "1" ] || [ "${REVKIT_GROK_POLICY_NO_DEFAULT_GROK:-0}" != "1" ]; then
    b="$(command -v grok 2>/dev/null || true)"; [ -n "$b" ] && bins+=("$b")
    [ -x "$HOME/.grok/bin/grok" ] && bins+=("$HOME/.grok/bin/grok")
    rt="$(runtime_grok)"; [ -n "$rt" ] && bins+=("$rt")
  elif [ -n "$RUNTIME_POLICY" ]; then
    rt="$(runtime_grok)"; [ -n "$rt" ] && bins+=("$rt")
  fi
  bins+=(${GROK_BINS[@]+"${GROK_BINS[@]}"})
  if [ "${#bins[@]}" -eq 0 ]; then
    say "enforced hooks inactive: no Grok binary found to check"
    return 1
  fi
  for b in "${bins[@]}"; do
    case " $seen " in *" $b "*) continue ;; esac
    seen="$seen $b"
    v="$(grok_version "$b")"
    if [ -z "$v" ]; then
      say "enforced hooks inactive: cannot read the version of $b"
      rc=1
    elif version_ge "$v" "$MIN_GROK"; then
      say "grok $v ok: $b"
    else
      say "enforced hooks inactive: $b is Grok $v, older than $MIN_GROK (it does not run /etc/grok hooks)"
      rc=1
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

# Every parent directory from the file up to / (to the hook root in tests).
check_parents() {
  local d stop=/ rc=0
  d="$(dirname "$1")"
  [ "$TEST_NONROOT" = "1" ] && stop="$(dirname "$HOOK_ROOT")"
  while :; do
    [ "$d" = "$stop" ] && break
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

# Returns 0 when the hook runtime is present and safe.
check_hook_runtime() {
  local rc=0 f p node="$HOOK_ROOT/bin/node" envbin=/usr/bin/env
  # Test knob only: point the env check at a fixture link.
  [ "$TEST_NONROOT" = "1" ] && [ -n "${REVKIT_GROK_POLICY_ENV_BIN:-}" ] && envbin="$REVKIT_GROK_POLICY_ENV_BIN"
  check_system_bin "$envbin" || rc=1
  [ -x "$envbin" ] || { say "enforced hooks inactive or unsafe: $envbin is not executable"; rc=1; }
  check_owned "$node" file && check_parents "$node" || rc=1
  [ -x "$node" ] || { say "enforced hooks inactive or unsafe: $node is not executable"; rc=1; }
  for f in "${HOOK_FILES[@]}"; do
    p="$HOOK_ROOT/hooks/$f"
    check_owned "$p" file && check_parents "$p" || rc=1
  done
  if [ "$rc" -eq 0 ]; then
    say "hook runtime: node sha256 $(sha256_of "$node")"
    local m
    m="$(hook_manifest "$HOOK_ROOT/hooks" | sha256sum | awk '{print $1}')"
    say "hook runtime: manifest sha256 $m"
    if [ -n "$EXPECT_HOOKS_SHA" ] && [ "$m" != "$EXPECT_HOOKS_SHA" ]; then
      say "enforced hooks inactive or unsafe: hook manifest $m does not match --expect-hooks-sha256 $EXPECT_HOOKS_SHA"
      rc=1
    fi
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
  local real tmp f m dir="$HOOK_ROOT"
  [ -d "$HOOKS_SRC" ] || die "--hooks-src not found: $HOOKS_SRC"
  for f in "${HOOK_FILES[@]}"; do
    [ -f "$HOOKS_SRC/$f" ] && [ ! -L "$HOOKS_SRC/$f" ] || die "$HOOKS_SRC/$f missing or a symlink"
  done
  m="$(hook_manifest "$HOOKS_SRC" | sha256sum | awk '{print $1}')"
  [ "$m" = "$EXPECT_HOOKS_SHA" ] || die "hook manifest $m does not match --expect-hooks-sha256 $EXPECT_HOOKS_SHA"
  real="$(readlink -f -- "$NODE_SRC" 2>/dev/null)" || die "--node not found: $NODE_SRC"
  [ -f "$real" ] && [ -x "$real" ] || die "--node is not an executable file: $real"
  [ "$(head -c 4 "$real" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ] || die "--node is not an ELF binary: $real"
  if [ "$TEST_NONROOT" != "1" ] && [ "$(id -u)" -ne 0 ]; then
    die "--install-hooks needs root. Run it with sudo."
  fi
  local own=()
  [ "$TEST_NONROOT" = "1" ] || own=(-o 0 -g 0)
  [ -d "$dir" ] || install -d -m 0755 ${own[@]+"${own[@]}"} "$dir"
  install -d -m 0755 ${own[@]+"${own[@]}"} "$dir/bin" "$dir/hooks"
  [ ! -L "$dir/bin/node" ] || rm -f -- "$dir/bin/node"
  tmp="$(mktemp "$dir/bin/.node.XXXXXX")"
  install -m 0755 ${own[@]+"${own[@]}"} "$real" "$tmp"
  mv -f -- "$tmp" "$dir/bin/node"
  say "copied node $real -> $dir/bin/node (sha256 $(sha256_of "$dir/bin/node"))"
  for f in "${HOOK_FILES[@]}"; do
    [ ! -L "$dir/hooks/$f" ] || rm -f -- "$dir/hooks/$f"
    tmp="$(mktemp "$dir/hooks/.$f.XXXXXX")"
    install -m 0644 ${own[@]+"${own[@]}"} "$HOOKS_SRC/$f" "$tmp"
    mv -f -- "$tmp" "$dir/hooks/$f"
    say "wrote $dir/hooks/$f"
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
        say "enforced hooks inactive. Owner steps: run Grok $MIN_GROK or later everywhere (bind the agent runtime's grok to it too), and sudo bash $0 --install-hooks --node <node> --hooks-src <dir> --expect-hooks-sha256 <reviewed sha256>"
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

if [ "$TEST_NONROOT" != "1" ] && [ "$(id -u)" -ne 0 ]; then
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
