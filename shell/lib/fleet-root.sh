# shellcheck shell=bash
# Shared revealfleet configuration owner. No HOME or private-folder inference.
# Status: 0 resolved, 1 unavailable, 78 invalid selected configuration.

_rfg_root_invalid() {
  # Do not echo rejected configuration: paths can contain private data.
  printf '%s\n' 'revealfleet: invalid root configuration; use an absolute path (REVEALFLEET_ROOT=~/revealfleet)' >&2
  return 78
}

_rfg_root_spelling() {
  local path="$1" rest part n=0 LC_ALL=C
  [ -n "$path" ] && [ "${#path}" -le 4096 ] || return 78
  case "$path" in
    /) return 78 ;;
    /*) : ;;
    *) return 78 ;;
  esac
  case "$path" in
    *[[:cntrl:]]* | *//* | */./* | */../* | */. | */..) return 78 ;;
  esac
  rest="${path#/}"
  while [ -n "$rest" ]; do
    part="${rest%%/*}"
    n=$((n + 1))
    [ "$n" -le 64 ] || return 78
    case "$part" in
      [rR][eE][vV][fF][lL][eE][eE][tT] | [rR][eE][vV][eE][aA][lL][-_][fF][lL][eE][eE][tT]) return 78 ;;
      [rR][eE][vV][eE][aA][lL][fF][lL][eE][eE][tT]) [ "$part" = revealfleet ] || return 78 ;;
    esac
    case "$rest" in
      */*) rest="${rest#*/}" ;;
      *) rest="" ;;
    esac
  done
  return 0
}

# Preserve the pwd record separator separately from path DATA. Command
# substitution alone would strip trailing newline bytes before validation.
_rfg_physical_directory() {
  local physical CDPATH=''
  physical="$(cd -P -- "$1" 2>/dev/null && pwd -P && printf .)" || return 1
  physical="${physical%.}"
  physical="${physical%$'\n'}"
  if [ "$physical" != / ]; then
    _rfg_root_spelling "$physical" || { _rfg_root_invalid; return 78; }
  fi
  printf '%s\n' "$physical"
}

# Resolve an existing physical prefix while preserving an allowed missing tail.
# This detects links into rejected identities before a nonexistent leaf.
_rfg_absolute_root() {
  local path="$1" prefix tail="" physical part steps=0 CDPATH=
  _rfg_root_spelling "$path" || { _rfg_root_invalid; return 78; }
  path="${path%/}"
  prefix="$path"
  while [ ! -e "$prefix" ] && [ ! -L "$prefix" ]; do
    steps=$((steps + 1))
    [ "$steps" -le 64 ] || { _rfg_root_invalid; return 78; }
    part="${prefix##*/}"
    tail="/$part$tail"
    prefix="${prefix%/*}"
    [ -n "$prefix" ] || prefix=/
  done
  [ -d "$prefix" ] || { _rfg_root_invalid; return 78; }
  physical="$(_rfg_physical_directory "$prefix")" || { _rfg_root_invalid; return 78; }
  if [ "$physical" = / ]; then physical=""; fi
  path="$physical$tail"
  _rfg_root_spelling "$path" || { _rfg_root_invalid; return 78; }
  printf '%s\n' "$path"
}

rfg_infer_fleet_from_path() {
  local start="${1:-}" cur parent base candidate="" wt="" n=0 CDPATH=
  [ -n "$start" ] || return 1
  if [ -f "$start" ]; then
    case "$start" in */*) start="${start%/*}" ;; *) start=. ;; esac
  fi
  [ -d "$start" ] || return 1
  cur="$(_rfg_physical_directory "$start")" || return $?
  while [ "$cur" != / ]; do
    n=$((n + 1))
    [ "$n" -le 64 ] || return 1
    base="${cur##*/}"
    parent="${cur%/*}"
    [ -n "$parent" ] || parent=/
    # A .wt component outranks a nested checkout. Do not match .wt-backup.
    if [ "$base" = .wt ]; then wt="$parent"; fi
    if [ -z "$candidate" ]; then
      if [ "$base" = revkit ] && [ -f "$cur/shell/lib/fleet-root.sh" ]; then
        candidate="$parent"
      elif [ -f "$cur/revkit/shell/lib/fleet-root.sh" ]; then
        candidate="$cur"
      fi
    fi
    cur="$parent"
  done
  if [ -n "$wt" ]; then
    _rfg_absolute_root "$wt"
  elif [ -n "$candidate" ]; then
    _rfg_absolute_root "$candidate"
  else
    return 1
  fi
}

# bootstrap.sh writes literal assignment DATA, not shell syntax. The only
# recognized records are its two keys, comments and blank lines. Never source.
rfg_read_install_pin() {
  local here pin records line fleet_seen=0 got=""
  case "${BASH_SOURCE[0]}" in
    */*) here="${BASH_SOURCE[0]%/*}" ;;
    *) here=. ;;
  esac
  here="$(_rfg_physical_directory "$here")" || return $?
  [ "${here##*/}" = revkit ] && [ "$(basename "$(dirname "$here")")" = lib ] || return 1
  pin="$here/pin.env"
  [ -e "$pin" ] || [ -L "$pin" ] || return 1
  # Python is already required by bootstrap and native launcher verification.
  # One bounded regular descriptor supplies both checks and parsed DATA. No
  # separate shell size/NUL reads or post-validation reopen can select a new file.
  records="$(/usr/bin/python3 -I - "$pin" <<'PY'
import os, stat, sys
try:
    fd = os.open(sys.argv[1], os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 16384:
            raise ValueError()
        data = bytearray()
        while len(data) <= 16384:
            chunk = os.read(fd, 16385 - len(data))
            if not chunk:
                break
            data.extend(chunk)
        after = os.fstat(fd)
        stable = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                                value.st_gid, value.st_size, value.st_mtime_ns, value.st_ctime_ns)
        if len(data) != before.st_size or stable(before) != stable(after):
            raise ValueError()
    finally:
        os.close(fd)
    if any((value < 32 and value != 10) or value == 127 for value in data):
        raise ValueError()
    text = data.decode('utf-8')
    rows = text.split('\n')
    if rows[-1] == '':
        rows.pop()
    if len(rows) > 128:
        raise ValueError()
    fields = {}
    for row in rows:
        if not row or row.startswith('#'):
            continue
        key, separator, value = row.partition('=')
        if not separator or key not in {'REVEALUI_ROOT', 'REVEALFLEET_ROOT'} or key in fields:
            raise ValueError()
        fields[key] = value
    if not fields:
        raise ValueError()
except (OSError, ValueError):
    raise SystemExit(78)
for key, value in fields.items():
    print(key + '=' + value)
PY
  )" || { _rfg_root_invalid; return 78; }
  while IFS= read -r line; do
    case "$line" in
      REVEALUI_ROOT=*) _rfg_absolute_root "${line#*=}" >/dev/null || return 78 ;;
      REVEALFLEET_ROOT=*) fleet_seen=1; got="${line#*=}" ;;
    esac
  done <<< "$records"
  [ "$fleet_seen" -eq 1 ] || return 1
  _rfg_absolute_root "$got"
}

rfg_resolve_fleet_root() {
  local got status
  if [ "${REVEALFLEET_ROOT+x}" = x ]; then
    _rfg_absolute_root "$REVEALFLEET_ROOT"
    return $?
  fi
  # A matched install pin is selected data; malformed data cannot fall through
  # even when the install itself happens to be located under a .wt directory.
  got="$(rfg_read_install_pin)" && { printf '%s\n' "$got"; return 0; }
  status=$?; [ "$status" -eq 1 ] || return "$status"
  got="$(rfg_infer_fleet_from_path "${BASH_SOURCE[0]}")" && { printf '%s\n' "$got"; return 0; }
  status=$?; [ "$status" -eq 1 ] || return "$status"
  if [ "${REVEALUI_ROOT+x}" = x ]; then
    got="$(_rfg_absolute_root "$REVEALUI_ROOT")" || return $?
    rfg_infer_fleet_from_path "$got"
    return $?
  fi
  return 1
}

__rv_planning_root() {
  [ "${REVEALFLEET_PLANNING+x}" = x ] || return 1
  _rfg_absolute_root "$REVEALFLEET_PLANNING"
}

rfg_path_is_in_fleet() {
  local fleet path CDPATH=
  fleet="$(_rfg_absolute_root "${1:-}")" || return $?
  [ -d "$fleet" ] && [ -d "${2:-}" ] || return 1
  path="$(_rfg_physical_directory "$2")" || return $?
  case "$path" in
    "$fleet" | "$fleet"/*) return 0 ;;
    *) return 1 ;;
  esac
}

rfg_wt_root() {
  local fleet status=0
  fleet="$(rfg_resolve_fleet_root)" || status=$?
  [ "$status" -eq 0 ] || [ "$status" -eq 1 ] || return "$status"
  if [ "${RFG_WT_ROOT+x}" = x ]; then
    _rfg_absolute_root "$RFG_WT_ROOT"
    return $?
  fi
  [ "$status" -eq 0 ] || return "$status"
  printf '%s/.wt\n' "$fleet"
}

# Status: 0 resolved, 1 invalid target, 2 no target outside fleet, 78 bad config.
rfg_resolve_launch_target() {
  local fleet repo="${2:-}" here="${3:-$PWD}" target status
  RFG_LAUNCH_KEEP_FLAGS=0
  RFG_LAUNCH_TARGET=""
  export RFG_LAUNCH_KEEP_FLAGS RFG_LAUNCH_TARGET
  fleet="$(_rfg_absolute_root "$1")" || return $?
  case "$repo" in
    '' | . | ./ | -*)
      if rfg_path_is_in_fleet "$fleet" "$here"; then
        RFG_LAUNCH_TARGET="$here"
        case "$repo" in -*) RFG_LAUNCH_KEEP_FLAGS=1 ;; esac
        return 0
      else
        status=$?
        [ "$status" -eq 1 ] || return "$status"
        case "$repo" in -*) return 1 ;; *) return 2 ;; esac
      fi
      ;;
    .. | ../* | */.. | */../* | /* | */*) return 1 ;;
    *)
      target="$fleet/$repo"
      [ -d "$target" ] || return 1
      rfg_path_is_in_fleet "$fleet" "$target" || return $?
      RFG_LAUNCH_TARGET="$target"
      ;;
  esac
}
