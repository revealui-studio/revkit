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
#   --install   validate, then write atomically. Needs root. Idempotent: a
#               file already in sync is left alone.
#   --print     print the validated source bytes and exit.
#
# Options:
#   --revcon DIR        revcon checkout (default: $REVEALFLEET_ROOT/revcon, then
#                       REVEALFLEET_ROOT from /usr/local/lib/revkit/pin.env)
#   --ref REF           git ref to read (default: origin/test)
#   --source FILE       read this file instead of a git ref (reviewed copies only)
#   --dest PATH         target path (default: /etc/grok/requirements.toml)
#   --expect-sha256 HEX refuse unless the source bytes hash to HEX
#   --replace-foreign   allow replacing an existing target that lacks the
#                       managed-by marker (the old file is kept as .bak-<time>)
#
# Owner step (WSL):
#   bash scripts/install-grok-policy.sh --check --revcon "$REVEALFLEET_ROOT/revcon"
#   sudo bash scripts/install-grok-policy.sh --install --revcon "$REVEALFLEET_ROOT/revcon"
#
# Test knobs (tests only): REVKIT_GROK_POLICY_ALLOW_NONROOT=1 lets --install
# run without root against a --dest outside /etc and skips ownership checks.

set -euo pipefail

MARKER='# managed-by: revcon policy/grok/requirements.toml'
POLICY_PATH='policy/grok/requirements.toml'
MODE=check
REVCON=""
REF="origin/test"
SOURCE_FILE=""
DEST="/etc/grok/requirements.toml"
EXPECT_SHA=""
REPLACE_FOREIGN=0
TEST_NONROOT="${REVKIT_GROK_POLICY_ALLOW_NONROOT:-0}"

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
    -h | --help) sed -n '2,33p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
  shift
done

if [ "$TEST_NONROOT" = "1" ] && [ "$DEST" = "/etc/grok/requirements.toml" ]; then
  die "test knob set but --dest is the real target; refusing"
fi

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
  commit="$("${git_ro[@]}" rev-parse --verify --quiet "$REF^{commit}")" \
    || die "ref not found in $REVCON: $REF (run git fetch there first)"
  "${git_ro[@]}" cat-file blob "$commit:$POLICY_PATH" > "$SRC" 2>/dev/null \
    || die "$POLICY_PATH not found at $REF ($commit)"
  SRC_DESC="revcon $REF @ $commit"
}

validate_source() {
  grep -qxF "$MARKER" "$SRC" || die "source lacks marker line: $MARKER"
  if LC_ALL=C grep -q $'\xe2\x80\x94' "$SRC"; then
    die "source contains an em dash"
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
if set(data) != {"permission"}:
    errors.append(f"top-level keys must be exactly [permission], got {sorted(data)}")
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
    [ "$(stat_uid "$dir")" = 0 ] || { say "drift: $dir not owned by root"; rc=1; }
    case "$(stat_mode "$dir")" in
      755 | 750 | 700) ;;
      *) say "drift: $dir mode $(stat_mode "$dir"), want 755"; rc=1 ;;
    esac
  fi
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
    if check_target; then
      say "in sync"
      exit 0
    fi
    say "not in sync. Owner step: sudo bash $0 --install${REVCON:+ --revcon $REVCON}"
    exit 1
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
  die "--install needs root. Run: sudo bash $0 --install${REVCON:+ --revcon $REVCON}"
fi

OWN=()
[ "$TEST_NONROOT" = "1" ] || OWN=(-o 0 -g 0)
if [ ! -d "$DIR" ]; then
  install -d -m 0755 ${OWN[@]+"${OWN[@]}"} "$DIR"
fi
if [ "$TEST_NONROOT" != "1" ]; then
  chown 0:0 "$DIR"
  chmod 0755 "$DIR"
fi
if [ "$FOREIGN" -eq 1 ]; then
  cp -p -- "$DEST" "$DEST.bak-$(date +%Y%m%d%H%M%S)"
fi
TMP_DEST="$(mktemp "$DIR/.requirements.toml.XXXXXX")"
install -m 0644 ${OWN[@]+"${OWN[@]}"} "$SRC" "$TMP_DEST"
mv -f -- "$TMP_DEST" "$DEST"
say "wrote $DEST"

if check_target; then
  say "in sync"
  exit 0
fi
die "post-install check failed"
