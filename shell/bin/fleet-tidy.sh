#!/usr/bin/env bash
# fleet-tidy.sh: check (and on --apply, tidy) the ~/revealfleet tree layout.
#
# Fleet tree layout rule (approved by Joshua, Dec 8 2026, 8:59 PM ET):
#   - The top level of ~/revealfleet holds only canonical clones (one per repo,
#     on test; status on master), plus shared/, _work/ and _parked/.
#   - All staging (patch push folders, owner-block scripts, -rN retries) goes in
#     _work/YYYYMMDD-slug, never at the top level and never in ~.
#   - Anything in _work idle 48 hours is parked; _parked older than 30 days goes
#     to the E: bulk archive with sha256 (this tool only REPORTS those).
#   - Local branches are deleted with git branch -d once merged; no stashes kept.
#
# Default is a dry run: it prints a report and changes nothing.
# --apply does only two kinds of change:
#   1. mv an idle staging item (a child of _work/, or a stray non-git item at the
#      top level) into _parked/tidy-YYYYMMDD/. Rename on the same filesystem,
#      never delete, never overwrite.
#   2. git branch -d (never -D) on a local branch fully merged into the clone's
#      local test (master for status), and only when the clone is checked out on
#      that branch.
# It never deletes files, never touches stashes, worktrees, remotes or
# cloud sync folders, never runs sudo, and never writes outside ~/revealfleet.
# Report only: unmerged branches, stashes, extra worktrees, mismatched
# checkouts, stray git clones, symlinks, _parked items older than 30 days.
#
# Usage:
#   fleet-tidy.sh              # dry run (default)
#   fleet-tidy.sh --dry-run    # same
#   fleet-tidy.sh --apply      # park idle staging and delete merged branches
#   fleet-tidy.sh --help
#
# Environment:
#   FLEET_TIDY_IDLE_HOURS    idle threshold for parking (default 48, min 24,
#                            max 8760, base-10 digits only)
#   FLEET_TIDY_ARCHIVE_DAYS  age for the _parked archive report (default 30)
#   FLEET_TIDY_EXTRA_CLONES  extra canonical clone names, separated by spaces or
#                            commas (default none)
#
# Extra canonical clones can also be listed, one name per line (# comments and
# blank lines ignored), in an untracked local config file:
#   ${XDG_CONFIG_HOME:-$HOME/.config}/revealfleet/fleet-tidy-extra-clones
# A missing file means no extra clones. A symlinked config file or config
# directory is refused. Every extra name must match [a-z0-9][a-z0-9._-]*, must
# not be "." or "..", is at most 64 characters, and at most 20 extra names are
# accepted; anything else is refused (exit 2) before anything is scanned. Extra
# clones get the same checks as the built-in ones, with base branch test.
#
# Exit codes: 0 ok, 1 usage error or an apply action failed, 2 refused
# (fleet root missing, symlinked, or not $HOME/revealfleet).

set -euo pipefail
shopt -s dotglob nullglob

# Never let an inherited GIT_DIR or friends point git at another repo, and never
# take optional locks (keeps the dry run free of index writes).
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_NAMESPACE GIT_CEILING_DIRECTORIES || true
export GIT_OPTIONAL_LOCKS=0
export GIT_TERMINAL_PROMPT=0
export LC_ALL=C

PROG="fleet-tidy"

# Canonical clones, one per repo. status lives on master, the rest on test.
CANONICAL_CLONES=(
  agency
  demo-offline-sync
  revealui
  revcon
  revdev
  revkit
  revskills
  revvault
  status
)
LAYOUT_DIRS=(shared _work _parked)

APPLY=0
usage() {
  sed -n '/^# Usage:/,/^# Exit codes:/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}
refuse() { printf '%s: REFUSED: %s\n' "$PROG" "$*" >&2; exit 2; }
die() { printf '%s: ERROR: %s\n' "$PROG" "$*" >&2; exit 1; }

for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    -h | --help) usage; exit 0 ;;
    *) printf '%s: unknown argument: %s\n' "$PROG" "$arg" >&2; usage >&2; exit 1 ;;
  esac
done

show() { printf '%q' "$1"; }

# Thresholds: base-10 whole numbers only. The idle threshold can never go below
# 24 hours, and neither value may exceed its maximum (no arithmetic overflow).
IDLE_MIN=24
IDLE_MAX=8760        # one year
ARCHIVE_MAX=3650     # ten years
parse_uint() {
  # $1 value, $2 name, $3 max digits. Prints the base-10 value without leading zeros.
  local v="$1" name="$2" maxd="$3"
  case "$v" in
    '' | *[!0-9]*) die "$name must be a whole number in digits (got $(show "$v"))" ;;
  esac
  while [ "${#v}" -gt 1 ] && [ "${v#0}" != "$v" ]; do v="${v#0}"; done
  if [ "${#v}" -gt "$maxd" ]; then
    die "$name is too large (more than $maxd digits)"
  fi
  printf '%s\n' "$((10#$v))"
}
IDLE_HOURS="$(parse_uint "${FLEET_TIDY_IDLE_HOURS:-48}" FLEET_TIDY_IDLE_HOURS 4)" || exit 1
if [ "$IDLE_HOURS" -lt "$IDLE_MIN" ]; then
  printf '%s: NOTE: FLEET_TIDY_IDLE_HOURS=%s is below the minimum %s; using %s\n' "$PROG" "$IDLE_HOURS" "$IDLE_MIN" "$IDLE_MIN" >&2
  IDLE_HOURS=$IDLE_MIN
fi
if [ "$IDLE_HOURS" -gt "$IDLE_MAX" ]; then
  die "FLEET_TIDY_IDLE_HOURS=$IDLE_HOURS is above the maximum $IDLE_MAX"
fi
ARCHIVE_DAYS="$(parse_uint "${FLEET_TIDY_ARCHIVE_DAYS:-30}" FLEET_TIDY_ARCHIVE_DAYS 4)" || exit 1
if [ "$ARCHIVE_DAYS" -gt "$ARCHIVE_MAX" ]; then
  die "FLEET_TIDY_ARCHIVE_DAYS=$ARCHIVE_DAYS is above the maximum $ARCHIVE_MAX"
fi
NOW="$(date +%s)"
IDLE_SECS=$((IDLE_HOURS * 3600))
ARCHIVE_SECS=$((ARCHIVE_DAYS * 86400))

# ---------------------------------------------------------------------------
# Fleet root: always $HOME/revealfleet, never a symlink, never elsewhere.
# ---------------------------------------------------------------------------
[ -n "${HOME:-}" ] || refuse "HOME is not set"
case "$HOME" in /*) ;; *) refuse "HOME is not an absolute path" ;; esac
HOME_REAL="$(cd -P -- "$HOME" 2>/dev/null && pwd -P)" || refuse "HOME does not exist: $HOME"
EXPECT_FLEET="$HOME_REAL/revealfleet"
FLEET="$HOME/revealfleet"
if [ -L "$FLEET" ]; then
  refuse "$FLEET is a symlink (-> $(readlink -- "$FLEET")); refusing"
fi
[ -d "$FLEET" ] || refuse "$FLEET is not a directory"
FLEET_REAL="$(cd -P -- "$FLEET" && pwd -P)"
if [ "$FLEET_REAL" != "$EXPECT_FLEET" ]; then
  refuse "fleet root resolves to $FLEET_REAL, not $EXPECT_FLEET"
fi
if [ -n "${REVEALFLEET_ROOT:-}" ]; then
  rr="$(cd -P -- "$REVEALFLEET_ROOT" 2>/dev/null && pwd -P)" || rr="$REVEALFLEET_ROOT"
  if [ "$rr" != "$FLEET_REAL" ]; then
    refuse "REVEALFLEET_ROOT=$REVEALFLEET_ROOT is not $FLEET_REAL; fleet-tidy only works on ~/revealfleet"
  fi
fi

FLEET_IS_GIT=0
if [ -e "$FLEET_REAL/.git" ] || [ -L "$FLEET_REAL/.git" ]; then
  FLEET_IS_GIT=1
fi

TODAY="$(date -d "@$NOW" +%Y%m%d)"
PARK_SUB="tidy-$TODAY"
PARK_DIR="$FLEET_REAL/_parked/$PARK_SUB"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
GIT=(git -c core.fsmonitor=false -c core.hooksPath=/dev/null)

in_list() {
  local needle="$1" x
  shift
  for x in "$@"; do [ "$x" = "$needle" ] && return 0; done
  return 1
}

# ---------------------------------------------------------------------------
# Extra canonical clones: FLEET_TIDY_EXTRA_CLONES and an untracked local file.
# ---------------------------------------------------------------------------
EXTRA_CLONE_NAME_MAX=64
EXTRA_CLONE_COUNT_MAX=20
EXTRA_CLONE_COUNT=0

add_extra_clone() {
  # $1 candidate name, $2 source label for messages
  local n="$1" src="$2"
  if [ -z "$n" ]; then
    refuse "EXTRA_CLONE_NAME_FAIL empty name in $src"
  fi
  if [ "${#n}" -gt "$EXTRA_CLONE_NAME_MAX" ]; then
    refuse "EXTRA_CLONE_NAME_FAIL name longer than $EXTRA_CLONE_NAME_MAX characters in $src"
  fi
  case "$n" in
    .|..) refuse "EXTRA_CLONE_NAME_FAIL $(show "$n") in $src is not a clone name" ;;
    *..*) refuse "EXTRA_CLONE_NAME_FAIL $(show "$n") in $src contains .." ;;
  esac
  if [[ ! "$n" =~ ^[a-z0-9][a-z0-9._-]*$ ]]; then
    refuse "EXTRA_CLONE_NAME_FAIL $(show "$n") in $src must match [a-z0-9][a-z0-9._-]* (no slash, no uppercase, no spaces)"
  fi
  if in_list "$n" "${LAYOUT_DIRS[@]}"; then
    refuse "EXTRA_CLONE_NAME_FAIL $(show "$n") in $src is a layout folder, not a clone"
  fi
  if in_list "$n" "${CANONICAL_CLONES[@]}"; then
    return 0
  fi
  EXTRA_CLONE_COUNT=$((EXTRA_CLONE_COUNT + 1))
  if [ "$EXTRA_CLONE_COUNT" -gt "$EXTRA_CLONE_COUNT_MAX" ]; then
    refuse "EXTRA_CLONE_COUNT_FAIL more than $EXTRA_CLONE_COUNT_MAX extra clone names"
  fi
  CANONICAL_CLONES+=("$n")
}

# Environment: names separated by spaces, commas, or both.
if [ -n "${FLEET_TIDY_EXTRA_CLONES:-}" ]; then
  extra_env="${FLEET_TIDY_EXTRA_CLONES//,/ }"
  set -f
  # shellcheck disable=SC2086
  for extra_tok in $extra_env; do
    set +f
    add_extra_clone "$extra_tok" "FLEET_TIDY_EXTRA_CLONES"
    set -f
  done
  set +f
  unset extra_env extra_tok
fi

# Local config file (untracked, outside the repo).
if [ -n "${XDG_CONFIG_HOME:-}" ]; then
  case "$XDG_CONFIG_HOME" in
    /*) EXTRA_CFG_DIR="$XDG_CONFIG_HOME/revealfleet" ;;
    *) refuse "EXTRA_CLONE_CONFIG_FAIL XDG_CONFIG_HOME is not an absolute path" ;;
  esac
else
  EXTRA_CFG_DIR="$HOME_REAL/.config/revealfleet"
fi
EXTRA_CFG="$EXTRA_CFG_DIR/fleet-tidy-extra-clones"
if [ -L "$EXTRA_CFG_DIR" ]; then
  refuse "EXTRA_CLONE_CONFIG_SYMLINK_FAIL config directory $EXTRA_CFG_DIR is a symlink"
fi
if [ -L "$EXTRA_CFG" ]; then
  refuse "EXTRA_CLONE_CONFIG_SYMLINK_FAIL config file $EXTRA_CFG is a symlink"
fi
if [ -e "$EXTRA_CFG" ]; then
  [ -f "$EXTRA_CFG" ] || refuse "EXTRA_CLONE_CONFIG_FAIL $EXTRA_CFG is not a regular file"
  [ -r "$EXTRA_CFG" ] || refuse "EXTRA_CLONE_CONFIG_FAIL $EXTRA_CFG is not readable"
  while IFS= read -r extra_line || [ -n "$extra_line" ]; do
    extra_line="${extra_line#"${extra_line%%[![:space:]]*}"}"
    extra_line="${extra_line%"${extra_line##*[![:space:]]}"}"
    [ -z "$extra_line" ] && continue
    case "$extra_line" in '#'*) continue ;; esac
    add_extra_clone "$extra_line" "the local extra-clones config"
  done < "$EXTRA_CFG"
  unset extra_line
fi

# Newest mtime (epoch seconds) in a tree, without following symlinks.
newest_mtime() {
  local p="$1" m
  m="$(find -P "$p" -printf '%T@\n' 2>/dev/null | cut -d. -f1 | sort -n | tail -n 1)"
  printf '%s\n' "$m"
}

# Read-only sha256 over a tree: for each file its relative path and content
# hash, for each symlink its relative path and target. Sorted, so stable.
tree_sha256() {
  local p="$1" parent base
  parent="$(dirname -- "$p")"
  base="$(basename -- "$p")"
  (
    cd -P -- "$parent" || exit 1
    {
      # Every entry (dirs included) so empty trees still differ by name.
      find -P "$base" -printf '%y %p\n' | sort
      find -P "$base" -type f -print0 | sort -z | xargs -0 -r sha256sum --
      find -P "$base" -type l -printf 'symlink %p -> %l\n' | sort
    } | sha256sum | awk '{print $1}'
  )
}

fmt_age() {
  local s="$1"
  if [ "$s" -lt 0 ]; then printf 'future'; return; fi
  if [ "$s" -ge 172800 ]; then printf '%sd' "$((s / 86400))"
  elif [ "$s" -ge 7200 ]; then printf '%sh' "$((s / 3600))"
  else printf '%sm' "$((s / 60))"; fi
}

dev_of() { stat -c %d -- "$1" 2>/dev/null || echo "?"; }

# True if any component from the fleet root down to path is a symlink.
has_symlink_component() {
  local path="$1" rel cur part
  rel="${path#"$FLEET_REAL"/}"
  cur="$FLEET_REAL"
  [ -L "$cur" ] && return 0
  local -a parts=()
  IFS=/ read -r -a parts <<< "$rel"
  for part in "${parts[@]}"; do
    cur="$cur/$part"
    [ -L "$cur" ] && return 0
  done
  return 1
}

is_git_clone() {
  local p="$1"
  [ -d "$p" ] && [ ! -L "$p" ] || return 1
  [ -e "$p/.git" ] && return 0
  is_bare_repo "$p"
}

# Bare repository: a directory holding HEAD, objects/ and refs/.
is_bare_repo() {
  local p="$1"
  [ -d "$p" ] && [ ! -L "$p" ] || return 1
  [ -f "$p/HEAD" ] && [ -d "$p/objects" ] && [ -d "$p/refs" ]
}

# Prints the first git repository found anywhere below $1 (not $1 itself):
# a ".git" entry (normal clone, linked worktree, separate git dir) or a bare
# repository (HEAD, objects/, refs/). Returns 1 if none. Never follows symlinks.
find_nested_git_repo() {
  local src="$1" cand
  while IFS= read -r -d '' cand; do
    if [ "${cand##*/}" = ".git" ]; then
      printf '%s\n' "${cand%/.git}"
      return 0
    fi
    if is_bare_repo "$cand"; then
      printf '%s\n' "$cand"
      return 0
    fi
  done < <(find -P "$src" -mindepth 1 \( -name .git -prune -print0 \) -o \( -type d -print0 \) 2>/dev/null)
  return 1
}

# A path safe to print on one line.

# Counts
n_park_planned=0
n_parked=0
n_keep=0
n_del_planned=0
n_deleted=0
n_findings=0
n_apply_fail=0

say() { printf '%s\n' "$*"; }
finding() { n_findings=$((n_findings + 1)); printf 'FINDING  %s\n' "$*"; }

if [ "$APPLY" -eq 1 ]; then
  say "$PROG: APPLY mode. Only changes: park idle staging into _parked/$PARK_SUB/, git branch -d merged branches."
else
  say "$PROG: DRY RUN (default). Nothing will be changed. Re-run with --apply to act."
fi
say "fleet root: $FLEET_REAL"
if [ "$FLEET_IS_GIT" -eq 1 ]; then
  n_findings=$((n_findings + 1))
  say "FINDING  the fleet root itself is a git repository (.git at the top level); nothing there is moved"
fi
say "idle threshold: ${IDLE_HOURS}h    archive report age: ${ARCHIVE_DAYS}d    park target: _parked/$PARK_SUB/"
say ""

# ---------------------------------------------------------------------------
# Section 1: top level
# ---------------------------------------------------------------------------
say "== Top level of ~/revealfleet"
TOP_STRAYS=()
for p in "$FLEET_REAL"/*; do
  name="${p##*/}"
  if [ -L "$p" ]; then
    finding "top-level symlink $(show "$name") -> $(show "$(readlink -- "$p")") (never moved)"
    continue
  fi
  case "$name" in
    .*)
      finding "top-level dot entry $(show "$name") (never moved; review by hand)"
      continue
      ;;
  esac
  if in_list "$name" "${LAYOUT_DIRS[@]}"; then
    if [ -d "$p" ]; then
      say "OK       $name/ (layout folder)"
    else
      finding "top-level $name is not a directory"
    fi
    continue
  fi
  if in_list "$name" "${CANONICAL_CLONES[@]}"; then
    if is_git_clone "$p"; then
      say "OK       $name/ (canonical clone)"
    else
      finding "top-level $name is not a git clone (expected canonical clone)"
    fi
    continue
  fi
  if is_git_clone "$p"; then
    finding "top-level git clone $(show "$name") is not in the canonical list (report only; may hold local-only commits, bundle before parking)"
    continue
  fi
  TOP_STRAYS+=("$p")
done
if [ "${#TOP_STRAYS[@]}" -eq 0 ]; then
  say "OK       no stray staging items at the top level"
fi

# ---------------------------------------------------------------------------
# Section 2: staging (_work children and stray top-level items)
# ---------------------------------------------------------------------------
say ""
say "== Staging (idle ${IDLE_HOURS}h or more gets parked)"

park_one() {
  # $1 source path, $2 label
  local src="$1" label="$2" base dest srcdev destdev parent newest age cand
  base="${src##*/}"
  case "$base" in
    .*)
      if [ "$label" = "_work" ]; then
        finding "_work/$(show "$base") is a dot entry (never moved; review by hand)"
      fi
      return 0
      ;;
  esac
  if [ "$label" = "top-level" ] && [ "$FLEET_IS_GIT" -eq 1 ]; then
    finding "top-level/$(show "$base"): the fleet root is a git repository, so top-level strays are report only"
    return 0
  fi
  if [ -L "$src" ]; then
    finding "$label/$(show "$base") is a symlink (never moved)"
    return 0
  fi
  newest="$(newest_mtime "$src")"
  if [ -z "$newest" ]; then
    finding "$label/$(show "$base"): could not read mtimes, skipped"
    return 0
  fi
  age=$((NOW - newest))
  if [ "$age" -lt "$IDLE_SECS" ]; then
    n_keep=$((n_keep + 1))
    say "KEEP     $label/$(show "$base") (idle $(fmt_age "$age"), under ${IDLE_HOURS}h)"
    return 0
  fi
  dest="$PARK_DIR/$base"
  # Destination safety: _parked must be a real directory, the park subfolder
  # must not be a symlink, and the destination must not exist.
  if [ -L "$FLEET_REAL/_parked" ] || { [ -e "$FLEET_REAL/_parked" ] && [ ! -d "$FLEET_REAL/_parked" ]; }; then
    finding "$label/$(show "$base"): _parked is a symlink or not a directory; not parked"
    return 0
  fi
  if [ -L "$PARK_DIR" ] || { [ -e "$PARK_DIR" ] && [ ! -d "$PARK_DIR" ]; }; then
    finding "$label/$(show "$base"): _parked/$PARK_SUB is a symlink or not a directory; not parked"
    return 0
  fi
  if [ -e "$dest" ] || [ -L "$dest" ]; then
    finding "$label/$(show "$base"): destination _parked/$PARK_SUB/$(show "$base") already exists; not parked, no overwrite"
    return 0
  fi
  # A git clone in _work may hold commits or stashes that exist nowhere else.
  # Same rule as for stray top-level clones: report only, owner decides.
  if is_git_clone "$src"; then
    finding "$label/$(show "$base") is a git clone (idle $(fmt_age "$age")); report only, bundle anything local-only before parking by hand"
    return 0
  fi
  if [ -d "$src" ] && [ ! -L "$src" ]; then
    if nested="$(find_nested_git_repo "$src")"; then
      finding "$label/$(show "$base") contains a git repository $(show "$nested")/ (report only)"
      return 0
    fi
  fi
  parent="$FLEET_REAL/_parked"
  [ -d "$parent" ] || parent="$FLEET_REAL"
  srcdev="$(dev_of "$src")"
  destdev="$(dev_of "$parent")"
  if [ "$srcdev" != "$destdev" ]; then
    finding "$label/$(show "$base"): _parked is on another filesystem; not parked (mv would copy and delete)"
    return 0
  fi
  if has_symlink_component "$src"; then
    finding "$label/$(show "$base"): a symlink is on its path; not parked"
    return 0
  fi
  n_park_planned=$((n_park_planned + 1))
  if [ "$APPLY" -eq 0 ]; then
    say "PARK     $label/$(show "$base") -> _parked/$PARK_SUB/$(show "$base") (idle $(fmt_age "$age")) [dry run]"
    return 0
  fi
  [ -d "$FLEET_REAL/_parked" ] || mkdir -- "$FLEET_REAL/_parked"
  [ -d "$PARK_DIR" ] || mkdir -- "$PARK_DIR"
  if has_symlink_component "$PARK_DIR" || [ -e "$dest" ] || [ -L "$dest" ]; then
    finding "$label/$(show "$base"): destination changed before the move; not parked"
    n_apply_fail=$((n_apply_fail + 1))
    return 0
  fi
  if mv -nT -- "$src" "$dest" && [ ! -e "$src" ] && [ -e "$dest" ]; then
    n_parked=$((n_parked + 1))
    say "PARKED   $label/$(show "$base") -> _parked/$PARK_SUB/$(show "$base") (idle $(fmt_age "$age"))"
  else
    n_apply_fail=$((n_apply_fail + 1))
    say "FAILED   park $label/$(show "$base")"
  fi
}

for p in "${TOP_STRAYS[@]}"; do
  park_one "$p" "top-level"
done

WORK="$FLEET_REAL/_work"
if [ -L "$WORK" ]; then
  finding "_work is a symlink; its contents are not inspected"
elif [ -d "$WORK" ]; then
  cnt=0
  for p in "$WORK"/*; do
    cnt=$((cnt + 1))
    park_one "$p" "_work"
  done
  [ "$cnt" -eq 0 ] && say "OK       _work/ is empty"
elif [ -e "$WORK" ]; then
  finding "_work exists but is not a directory"
else
  say "NOTE     _work/ does not exist"
fi

# ---------------------------------------------------------------------------
# Section 3: _parked archive report (never moved)
# ---------------------------------------------------------------------------
say ""
say "== _parked archive report (report only; the E: archive move is a separate owner step)"
PARKED="$FLEET_REAL/_parked"
if [ -L "$PARKED" ]; then
  finding "_parked is a symlink; not inspected"
elif [ -d "$PARKED" ]; then
  cnt=0
  for p in "$PARKED"/*; do
    cnt=$((cnt + 1))
    name="${p##*/}"
    if [ -L "$p" ]; then
      finding "_parked/$(show "$name") is a symlink; not inspected"
      continue
    fi
    newest="$(newest_mtime "$p")"
    [ -n "$newest" ] || continue
    age=$((NOW - newest))
    if [ "$age" -ge "$ARCHIVE_SECS" ]; then
      h="$(tree_sha256 "$p")"
      finding "_parked/$(show "$name") idle $(fmt_age "$age") (>= ${ARCHIVE_DAYS}d): archive candidate for E: sha256=$h (report only)"
    else
      say "OK       _parked/$(show "$name") (idle $(fmt_age "$age"))"
    fi
  done
  [ "$cnt" -eq 0 ] && say "OK       _parked/ is empty"
else
  say "NOTE     _parked/ does not exist"
fi

# ---------------------------------------------------------------------------
# Section 4: canonical clones
# ---------------------------------------------------------------------------
say ""
say "== Canonical clones (branches, stashes, worktrees, checkout)"
base_branch_for() {
  case "$1" in
    status) printf 'master' ;;
    *) printf 'test' ;;
  esac
}

for name in "${CANONICAL_CLONES[@]}"; do
  clone="$FLEET_REAL/$name"
  [ -e "$clone" ] || [ -L "$clone" ] || continue
  if [ -L "$clone" ] || ! is_git_clone "$clone"; then
    continue
  fi
  if [ -L "$clone/.git" ]; then
    finding "$name: .git is a symlink (linked or relocated git dir); skipped"
    continue
  fi
  if ! "${GIT[@]}" -C "$clone" rev-parse --git-dir >/dev/null 2>&1; then
    finding "$name: not a readable git repository; skipped"
    continue
  fi
  base="$(base_branch_for "$name")"
  cur="$("${GIT[@]}" -C "$clone" branch --show-current 2>/dev/null || true)"
  on_base=0
  if [ "$cur" = "$base" ]; then
    on_base=1
    say "OK       $name on $base"
  elif [ -z "$cur" ]; then
    finding "$name: detached HEAD (expected $base); no branch deletion in this clone"
  else
    finding "$name: checked out on $(show "$cur") (expected $base); no branch deletion in this clone"
  fi

  if ! "${GIT[@]}" -C "$clone" show-ref --verify --quiet "refs/heads/$base"; then
    finding "$name: no local $base branch; no branch deletion in this clone"
    on_base=0
  fi
  if [ "$("${GIT[@]}" -C "$clone" rev-parse --is-shallow-repository 2>/dev/null || true)" = true ]; then
    finding "$name: shallow clone; no branch deletion in this clone"
    on_base=0
  fi

  if [ "$on_base" -eq 1 ]; then
    head_sha="$("${GIT[@]}" -C "$clone" rev-parse --verify HEAD 2>/dev/null || true)"
    base_sha="$("${GIT[@]}" -C "$clone" rev-parse --verify "refs/heads/$base" 2>/dev/null || true)"
    [ "$head_sha" = "$base_sha" ] || { on_base=0; finding "$name: HEAD is not $base; no branch deletion"; }
  fi

  # Worktrees that have a branch checked out.
  mapfile -t wt_lines < <("${GIT[@]}" -C "$clone" worktree list --porcelain 2>/dev/null || true)
  wt_count=0
  wt_branches=()
  for line in "${wt_lines[@]}"; do
    case "$line" in
      "worktree "*) wt_count=$((wt_count + 1)) ;;
      "branch refs/heads/"*) wt_branches+=("${line#branch refs/heads/}") ;;
    esac
  done
  if [ "$wt_count" -gt 1 ]; then
    finding "$name: $wt_count worktrees (extra worktrees are report only)"
    "${GIT[@]}" -C "$clone" worktree list 2>/dev/null | sed 's/^/           /'
  fi

  while IFS= read -r b; do
    [ -n "$b" ] || continue
    case "$b" in test | main | master | receipts) continue ;; esac
    [ "$b" = "$cur" ] && continue
    if "${GIT[@]}" -C "$clone" merge-base --is-ancestor "refs/heads/$b" "refs/heads/$base" 2>/dev/null; then
      if [ "$on_base" -ne 1 ]; then
        finding "$name: branch $(show "$b") is merged into $base but the clone is not on $base; skipped"
        continue
      fi
      if in_list "$b" "${wt_branches[@]}"; then
        finding "$name: branch $(show "$b") is merged into $base but checked out in a worktree; skipped"
        continue
      fi
      n_del_planned=$((n_del_planned + 1))
      if [ "$APPLY" -eq 0 ]; then
        say "DELETE   $name branch $(show "$b") (merged into $base) [dry run: git branch -d]"
        continue
      fi
      if out="$("${GIT[@]}" -C "$clone" branch -d -- "$b" 2>&1)"; then
        n_deleted=$((n_deleted + 1))
        say "DELETED  $name branch $(show "$b") (git branch -d, merged into $base)"
      else
        n_apply_fail=$((n_apply_fail + 1))
        say "FAILED   $name branch $(show "$b"): ${out//$'\n'/ }"
      fi
    else
      finding "$name: branch $(show "$b") is not merged into $base (report only)"
    fi
  done < <("${GIT[@]}" -C "$clone" for-each-ref --format='%(refname:short)' refs/heads/ 2>/dev/null)

  stash_n="$("${GIT[@]}" -C "$clone" stash list 2>/dev/null | wc -l | tr -d ' ')"
  if [ "${stash_n:-0}" -gt 0 ]; then
    if [ "$stash_n" -eq 1 ]; then word="entry"; else word="entries"; fi
    finding "$name: $stash_n stash $word (report only; fleet-tidy never drops a stash)"
  fi
done

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
say ""
if [ "$APPLY" -eq 0 ]; then
  say "$PROG summary (dry run): park planned=$n_park_planned keep=$n_keep branch-delete planned=$n_del_planned findings=$n_findings. Nothing changed."
  exit 0
fi
say "$PROG summary (apply): parked=$n_parked keep=$n_keep branches deleted=$n_deleted findings=$n_findings apply-failures=$n_apply_fail"
[ "$n_apply_fail" -eq 0 ] || exit 1
exit 0
