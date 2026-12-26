#!/usr/bin/env bash
# check-no-private-leaks.sh
#
# Scans a public-facing directory (default: the revskills repo root) for
# references to private filesystem paths, private repos, or machine-local
# user homes that must not appear in public artifacts.
#
# Exit 0 on clean. Exit 1 on any violation. Exit 2 on tool/setup error.
#
# Usage:
#   bash scripts/check-no-private-leaks.sh                     # scan default (repo root)
#   bash scripts/check-no-private-leaks.sh <path> [<path>...]  # scan explicit paths
#   LEAK_JSON=1 bash scripts/check-no-private-leaks.sh         # machine-readable output
#   LEAK_REPORT=paths bash scripts/check-no-private-leaks.sh   # central-scan log mode
#
# LEAK_REPORT=paths: secret-pattern hits print only the file path (no line,
# no tag, no hash, no matched text). Public-regex hits print path, line and
# the public tag, still with no matched text. Invalid LEAK_REPORT values
# exit 2.
#
# LEAK_SCAN_TREE_UNTRUSTED=1: do not load .leakignore or
# .private-leak-patterns.local from the script repo or the scanned tree.
# Use LEAK_IGNORE_FILE for a trusted allowlist (usually the target repo's
# default-branch .leakignore). LEAK_SCAN_ROOT, if set, is stripped from
# printed paths. Git-ignore filtering is disabled (the tree is a snapshot).
#
# Path handling: grep output is read NUL-delimited (grep -Z), so a file
# name containing a colon is attributed to its true path and the allowlist
# is always keyed on that true path. A scanned path that contains a
# newline or any other control character is refused in every output mode
# with a distinct "NO-GO" line and exit 1; only an escaped form of such a
# name is ever printed. Every attacker-controlled name or line that is
# printed is escaped (control characters and backslashes are written as
# \xHH or doubled backslashes, a leading "::" is neutralised) and
# length-capped, so a name cannot forge a log line or a workflow command.
#
# A grep failure (for example an invalid pattern regex or an unreadable
# file) exits 2 in every mode instead of being read as "no hits".
#
# Uses POSIX grep -rE so it runs anywhere (CI, pre-push, bare shells).
# Safe to rerun; read-only.

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCAN_PATHS=("$@")
[[ ${#SCAN_PATHS[@]} -eq 0 ]] && SCAN_PATHS=("$REPO_ROOT")

# Validate scan paths up front. grep silently treats a missing path as
# "no matches" and the script would otherwise exit 0 on a typo'd path,
# silently skipping the requested scan (Codex P2 finding on revcon#9).
for _path in "${SCAN_PATHS[@]}"; do
  if [[ ! -e "$_path" && ! -L "$_path" ]]; then
    echo "[leak-check] error: scan path not found: $_path" >&2
    exit 2
  fi
done
unset _path

LEAK_REPORT="${LEAK_REPORT:-}"
case "$LEAK_REPORT" in
  ''|paths) ;;
  *)
    echo "[leak-check] error: LEAK_REPORT must be empty or paths." >&2
    exit 2
    ;;
esac

scan_tree_untrusted=0
case "${LEAK_SCAN_TREE_UNTRUSTED:-}" in
  1|true|TRUE|yes|YES) scan_tree_untrusted=1 ;;
esac

# --- Output hygiene helpers ---
#
# leak_sanitize <max-len> <string>: sets SAFE_OUT to a log-safe form of an
# attacker-controlled string. Printable ASCII is kept. Control characters,
# DEL and bytes above 0x7e become \xHH, a backslash becomes two backslashes,
# text over max-len is cut and gets "...", and a leading "::" becomes
# \:\: so the result can never start a workflow command.
leak_sanitize() {
  local LC_ALL=C
  local max="$1" s="$2" out="" ch code esc i trunc=""
  if (( ${#s} > max )); then
    s="${s:0:max}"
    trunc="..."
  fi
  if [[ "$s" =~ [^\ -~] || "$s" == *"\\"* ]]; then
    for (( i = 0; i < ${#s}; i++ )); do
      ch="${s:i:1}"
      if [[ "$ch" == "\\" ]]; then
        out+="\\\\"
      elif [[ "$ch" =~ [\ -~] ]]; then
        out+="$ch"
      else
        printf -v code '%d' "'$ch"
        code=$(( code & 255 ))
        printf -v esc '\\x%02x' "$code"
        out+="$esc"
      fi
    done
  else
    out="$s"
  fi
  if [[ "$out" == "::"* ]]; then
    out="\\:\\:${out:2}"
  fi
  SAFE_OUT="${out}${trunc}"
}

# json_escape_plain <string>: sets JSON_OUT for a string that is already
# printable ASCII (the output of leak_sanitize).
json_escape_plain() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  JSON_OUT="$s"
}

# Refuse any scanned path that contains a control character (a newline
# included). The names are never printed raw.
leak_refuse_control_paths() {
  local LC_ALL=C
  local p rel d
  local -a name_args=() bad=()
  for d in "${EXCLUDE_DIRS[@]}"; do
    [[ ${#name_args[@]} -gt 0 ]] && name_args+=( -o )
    name_args+=( -name "$d" )
  done
  while IFS= read -r -d '' p; do
    if [[ "$p" =~ [[:cntrl:]] ]]; then
      bad+=("$p")
    fi
  done < <(find "${SCAN_PATHS[@]}" -type d \( "${name_args[@]}" \) -prune -o -print0 2>/dev/null)
  if [[ ${#bad[@]} -eq 0 ]]; then
    return 0
  fi
  local shown=0 json_items=""
  for p in "${bad[@]}"; do
    rel="$p"
    if [[ -n "${LEAK_SCAN_ROOT:-}" ]]; then
      rel="${p#"${LEAK_SCAN_ROOT%/}"/}"
    fi
    if (( shown < 20 )); then
      leak_sanitize 200 "$rel"
      echo "[leak-check] NO-GO - scanned path contains a control character, scan refused: $SAFE_OUT" >&2
      json_escape_plain "$SAFE_OUT"
      json_items+="${json_items:+,}\"$JSON_OUT\""
    fi
    shown=$((shown + 1))
  done
  echo "[leak-check] NO-GO - ${#bad[@]} path(s) with control characters. Rename them before scanning." >&2
  if [[ -n "${LEAK_JSON:-}" ]]; then
    printf '{"no_go":[%s],"no_go_count":%d}\n' "$json_items" "${#bad[@]}"
  fi
  exit 1
}

# --- Patterns that must never appear in public content ---
#
# Each entry: tag|ERE_regex|reason
# Anchored where possible to keep false-positive noise low.
PATTERNS=(
  "lit-username|joshua[-]v-dev|literal developer username; use a placeholder"
  # Bare account-name token (the GAP-116 anti-regression target). The CI
  # no-hardcoded-user job only greps scripted types (*.sh/*.ps1/*.psm1/*.psd1)
  # and gitleaks uses the default ruleset, so a bare token in docs/config
  # (*.md/*.yml/*.json/*.toml) slipped all three gates. This scanner runs over
  # ALL file types, closing that blind spot. Quote-split (j""oshu) so the
  # GAP-116 workflow - which greps the literal token over *.sh - does not
  # match this scanner's own source. \b keeps it from matching the full
  # joshua[-]v-dev form caught by lit-username above.
  "bare-username|j""oshu\\b|bare developer account-name token; use a placeholder"
  # Require a literal path boundary. A variable or command substitution followed
  # by /home/... is a parameterized fixture path, not an operator home path.
  "abs-home-path|(^|file://|[^[:alnum:]_}/)])/home/[A-Za-z0-9_][A-Za-z0-9_.-]*|absolute user home path (/home/<username>/...)"
  "abs-windows-user|[Cc]:[\\\\/]Users[\\\\/][A-Za-z0-9_-]+|absolute Windows user path (C:\\\\Users\\\\<name>)"
  "abs-wsl-windows-user|/mnt/[a-z]/Users/[A-Za-z0-9_-]+|WSL mount of a Windows user path (/mnt/c/Users/<name>)"
  "abs-macos-user|(^|file://|[^[:alnum:]_}/)])/Users/[A-Za-z0-9_][A-Za-z0-9_.-]*|absolute macOS user path (/Users/<username>/...)"
  "abs-windows-user-other|[ABD-Zabd-z]:[\\\\/]Users[\\\\/][A-Za-z0-9_-]+|absolute Windows user path on a drive other than C:"
  "pem-private-key|-----BEGIN ([A-Z0-9]+ )*PRIV""ATE KEY-----|PEM private key header"
  "postgres-credentials|postgres(ql)?://[^[:space:]/:@$]+:[^[:space:]/@$]+@|database URL with embedded credentials"
  "github-token-ghp|ghp_[A-Za-z0-9]{20,}|GitHub personal access token"
  "github-token-pat|github_pat_[A-Za-z0-9_]{20,}|GitHub fine-grained personal access token"
  "napi-token|napi_[A-Za-z0-9]{16,}|structured API token with the napi_ prefix"
  "stripe-live-secret|sk_live_[A-Za-z0-9]{16,}|live secret key token"
  "private-jv-repo|[~/][A-Za-z][A-Za-z0-9._-]*/\\.jv|private planning checkout under a named fleet directory"
  # private-jv-name (the exact GitHub repo identifier) is not committed.
  # CI loads it from PRIVATE_LEAK_PATTERNS. See the loader below.
  "lts-drive|/mnt/[Ee]/|LTS drive mount path (WSL /mnt/e or /mnt/E)"
  # Windows face of the LTS drive (E: -> /mnt/e). This is a cross-platform
  # repo with a large PowerShell/docs surface where the WSL mount form never
  # appears; abs-windows-user only covers C:/c:\Users, so E:\ had no fallback.
  # Tuned to the real private subdirs to bound false positives. Matches either
  # path separator (E:\backups or E:/backups), case-insensitive drive letter.
  "lts-drive-win|[Ee]:[\\\\/](backups|projects|professional|media)|LTS drive Windows-form path (E: backups/projects/professional/media)"
  "forge-drive|/mnt/forge/|Forge drive mount path"
  # quote-split below: the literal pattern (j+oshu-devbox) is split by empty
  # quotes so the fleet's GAP-116 anti-regression workflow (which greps the
  # developer's user-account name verbatim) does NOT match this scanner's
  # own source. Bash concatenates the empty-quoted halves into the full
  # pattern at runtime; the array element is unchanged.
  "devbox-host|j""oshu-devbox|internal hostname"
  "license-key|RVUI-[A-Za-z]+-[A-Fa-f0-9]{16,}|RevealUI license key (looks like a real issued key)"
  "vercel-org-id|team_[A-Za-z0-9]{16,}|Vercel org/team identifier"
  "vercel-project-id|prj_[A-Za-z0-9]{16,}|Vercel project identifier"
  "fleet-master-index|MASTER""_INDEX|prose reference to the private fleet index file; use a neutral term"
  "internal-coord-hub|internal coordination ""hub|prose reference to the private planning repo; use a neutral term"
)

# Additional patterns from the org Actions secret PRIVATE_LEAK_PATTERNS, an
# explicit file, or a gitignored local file. Format: one tag|ERE_regex|reason
# line per line. Comments starting with # and blank lines are skipped. The
# committed array above must not contain the private repository identifier.
# That value lives only in the secret or the local file. Do not print the
# loaded lines.
load_private_leak_patterns() {
  local line lineno=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    lineno=$((lineno + 1))
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" || "$line" == \#* ]] && continue
    case "$line" in
      *'|'*'|'*) ;;
      *)
        echo "[leak-check] error: PRIVATE_LEAK_PATTERNS line ${lineno} is not tag|regex|reason." >&2
        exit 2
        ;;
    esac
    PATTERNS+=("$line")
    SECRET_ENTRIES["$line"]=1
    extra_count=$((extra_count + 1))
  done
}

extra_count=0
declare -A SECRET_ENTRIES=()
if [[ -n "${PRIVATE_LEAK_PATTERNS:-}" ]]; then
  load_private_leak_patterns <<< "${PRIVATE_LEAK_PATTERNS}"
fi
if [[ -n "${PRIVATE_LEAK_PATTERNS_FILE:-}" ]]; then
  if [[ ! -f "${PRIVATE_LEAK_PATTERNS_FILE}" ]]; then
    echo "[leak-check] error: PRIVATE_LEAK_PATTERNS_FILE not found." >&2
    exit 2
  fi
  load_private_leak_patterns < "${PRIVATE_LEAK_PATTERNS_FILE}"
fi
if [[ "$scan_tree_untrusted" -eq 0 && -f "$REPO_ROOT/.private-leak-patterns.local" ]]; then
  load_private_leak_patterns < "$REPO_ROOT/.private-leak-patterns.local"
fi

if [[ "${GITHUB_ACTIONS:-}" == "true" && "${PRIVATE_LEAK_ALLOW_EMPTY:-}" != "1" && "$extra_count" -eq 0 ]]; then
  echo "[leak-check] error: PRIVATE_LEAK_PATTERNS is missing or empty." >&2
  echo "[leak-check] CI fails closed until the org Actions secret PRIVATE_LEAK_PATTERNS is set and visible to this repo." >&2
  exit 2
fi

# Directories / file globs to exclude from the scan.
# Includes common gitignored build/dev-shell artifact dirs so the script
# behaves the same locally (pre-push) and on a fresh CI checkout. Rust
# `target/` files (`.d` dep files) embed absolute source paths; Nix
# `.direnv/` activation scripts include the developer's $HOME.
EXCLUDE_DIRS=(node_modules .git dist build .next .turbo .pnpm coverage target .direnv .nyc_output)
EXCLUDE_FILES=(
  pnpm-lock.yaml package-lock.json yarn.lock Cargo.lock
  check-no-private-leaks.sh
  .git
  '*.png' '*.jpg' '*.jpeg' '*.gif' '*.webp' '*.pdf' '*.zip' '*.tar.gz' '*.tgz'
  '*.ico' '*.woff' '*.woff2' '*.ttf' '*.otf'
)

# An untrusted tree (LEAK_SCAN_TREE_UNTRUSTED=1) is a snapshot of tracked
# files, so build and dependency directory names, lockfile names and this
# script's own name are scanned too: otherwise a pull request could hide a
# leak by naming a directory dist/ or a file check-no-private-leaks.sh.
# Only media types that cannot be read as text stay excluded. Archives are
# not excluded either; the central scan fails a tree that contains one
# before this script runs.
if [[ "$scan_tree_untrusted" -eq 1 ]]; then
  EXCLUDE_DIRS=(.git)
  EXCLUDE_FILES=(
    '*.png' '*.jpg' '*.jpeg' '*.gif' '*.webp' '*.pdf'
    '*.ico' '*.woff' '*.woff2' '*.ttf' '*.otf'
  )
fi

# Note: `settings.local.json` and `.leakignore` are intentionally NOT in
# EXCLUDE_FILES - both were flagged in Codex P2 review on revdev#55:
#
#   - settings.local.json: a basename exclusion would silently allow an
#     accidentally-committed local settings file (a likely place for
#     team_/prj_/$HOME/credential leaks) to bypass this gate entirely.
#     An untracked gitignored copy is skipped below. A tracked copy is
#     still scanned.
#
#   - .leakignore: excluding the allowlist file means any private path
#     or credential pasted into an entry or reason comment is never
#     examined, even though the file ships in the public repo. Now
#     scanned - keep .leakignore entries to path-globs + tags only.


if ! command -v grep >/dev/null 2>&1; then
  echo "[leak-check] error: grep not found on PATH" >&2
  exit 2
fi

# Build grep excludes
grep_excludes=()
for d in "${EXCLUDE_DIRS[@]}"; do
  grep_excludes+=(--exclude-dir="$d")
done
for f in "${EXCLUDE_FILES[@]}"; do
  grep_excludes+=(--exclude="$f")
done

# --- Load .leakignore allowlist (optional) ---
#
# Format per line: <path-glob> <tag[,tag...]>  # reason
# Blank lines and lines starting with # are skipped.
#
# The allowlist is keyed by (relative-path, tag). A violation is suppressed
# only if BOTH the path matches the glob AND the emitted tag is listed.
if [[ -n "${LEAK_IGNORE_FILE:-}" ]]; then
  IGNORE_FILE="$LEAK_IGNORE_FILE"
  if [[ ! -f "$IGNORE_FILE" ]]; then
    echo "[leak-check] error: LEAK_IGNORE_FILE not found." >&2
    exit 2
  fi
elif [[ "$scan_tree_untrusted" -eq 1 ]]; then
  IGNORE_FILE=""
else
  IGNORE_FILE="$REPO_ROOT/.leakignore"
fi
declare -a IGNORE_GLOBS=()
declare -a IGNORE_TAGS=()
if [[ -n "$IGNORE_FILE" && -f "$IGNORE_FILE" ]]; then
  while IFS= read -r raw; do
    # Strip comments and whitespace.
    line="${raw%%#*}"
    line="${line#"${line%%[![:space:]]*}"}"
    line="${line%"${line##*[![:space:]]}"}"
    [[ -z "$line" ]] && continue
    glob="${line%%[[:space:]]*}"
    tags="${line#*[[:space:]]}"
    tags="${tags#"${tags%%[![:space:]]*}"}"
    [[ -z "$tags" || "$tags" = "$glob" ]] && continue
    IGNORE_GLOBS+=("$glob")
    IGNORE_TAGS+=("$tags")
  done < "$IGNORE_FILE"
fi

# The tag "@public" in an allowlist entry matches any committed public
# pattern tag, never a tag loaded from PRIVATE_LEAK_PATTERNS, so a trusted
# allowlist can exempt a file from the public patterns without being able
# to hide a secret-pattern hit. Third argument: 1 for a secret-pattern hit.
is_ignored() {
  local rel_path="$1" tag="$2" is_secret="${3:-0}"
  local i glob tagspec t
  for i in "${!IGNORE_GLOBS[@]}"; do
    glob="${IGNORE_GLOBS[$i]}"
    tagspec="${IGNORE_TAGS[$i]}"
    # Simple glob match - bash extglob via == with nocaseglob off.
    # shellcheck disable=SC2053
    if [[ "$rel_path" == $glob ]]; then
      IFS=',' read -ra tagarr <<< "$tagspec"
      for t in "${tagarr[@]}"; do
        t="${t//[[:space:]]/}"
        [[ "$t" = "$tag" ]] && return 0
        [[ "$t" = "@public" && "$is_secret" -eq 0 ]] && return 0
      done
    fi
  done
  return 1
}


# Skip a hit only when the file is gitignored AND untracked. A tracked
# file is public even if a later gitignore rule would match it. When git
# is missing or this directory is not a work tree, scan everything.
git_filter_ready=0
if [[ "$scan_tree_untrusted" -eq 0 ]] && command -v git >/dev/null 2>&1 && git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git_filter_ready=1
fi

skip_untracked_ignored() {
  local path="$1"
  [[ "$git_filter_ready" -eq 1 ]] || return 1
  git -C "$REPO_ROOT" check-ignore -q -- "$path" 2>/dev/null || return 1
  if git -C "$REPO_ROOT" ls-files --error-unmatch -- "$path" >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

leak_refuse_control_paths


# Discover symlinks and UTF-16 text files once. grep -r does not follow
# symlinks that are not command-line arguments, and grep -I skips UTF-16
# because those files contain NUL bytes. Both lists honor EXCLUDE_DIRS and
# EXCLUDE_FILES. .leakignore and gitignore skips happen later, per hit.
leak_path_excluded_file() {
  local base="${1##*/}" pat
  for pat in "${EXCLUDE_FILES[@]}"; do
    # shellcheck disable=SC2053
    if [[ "$base" == $pat ]]; then
      return 0
    fi
  done
  return 1
}

leak_find_print0() {
  local -a prune=()
  local d
  for d in "${EXCLUDE_DIRS[@]}"; do
    [[ ${#prune[@]} -gt 0 ]] && prune+=( -o )
    prune+=( -name "$d" )
  done
  if [[ ${#prune[@]} -gt 0 ]]; then
    find "${SCAN_PATHS[@]}" \( -type d \( "${prune[@]}" \) -prune \) -o -print0
  else
    find "${SCAN_PATHS[@]}" -print0
  fi
}

symlink_paths=()
utf16_paths=()
utf16_decoded=()
utf16_tmp=""

collect_extra_scan_targets() {
  local p sig kind decoded
  local find_out find_rc
  find_out="$(mktemp "${TMPDIR:-/tmp}/leak-find.XXXXXX")" || {
    echo "[leak-check] error: cannot create a temporary file" >&2
    exit 2
  }
  leak_find_print0 >"$find_out" 2>/dev/null
  find_rc=$?
  if (( find_rc != 0 )); then
    rm -f "$find_out"
    echo "[leak-check] error: file discovery failed (find exit $find_rc); refusing to report a clean result." >&2
    exit 2
  fi
  while IFS= read -r -d '' p; do
    if leak_path_excluded_file "$p"; then
      continue
    fi
    if [[ -L "$p" ]]; then
      symlink_paths+=("$p")
      continue
    fi
    [[ -f "$p" ]] || continue
    if ! command -v od >/dev/null 2>&1 || ! command -v head >/dev/null 2>&1; then
      rm -f "$find_out"
      echo "[leak-check] error: od or head is unavailable; cannot inspect files for UTF-16." >&2
      exit 2
    fi
    sig="$(head -c 2 -- "$p" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
    kind=""
    if [[ "$sig" == "fffe" ]]; then
      kind="UTF-16LE"
    elif [[ "$sig" == "feff" ]]; then
      kind="UTF-16BE"
    else
      continue
    fi
    if ! command -v iconv >/dev/null 2>&1; then
      rm -f "$find_out"
      echo "[leak-check] error: UTF-16 file found and iconv is unavailable; refusing to report a clean result." >&2
      exit 2
    fi
    if [[ -z "$utf16_tmp" ]]; then
      utf16_tmp="$(mktemp -d "${TMPDIR:-/tmp}/leak-utf16.XXXXXX")" || {
        rm -f "$find_out"
        echo "[leak-check] error: cannot create a temporary directory" >&2
        exit 2
      }
    fi
    decoded="$(mktemp "$utf16_tmp/decoded.XXXXXX")" || {
      rm -f "$find_out"
      echo "[leak-check] error: cannot create a temporary file" >&2
      exit 2
    }
    if ! iconv -f "$kind" -t UTF-8 -- "$p" >"$decoded" 2>/dev/null; then
      rm -f "$find_out"
      echo "[leak-check] error: UTF-16 conversion failed; refusing to report a clean result." >&2
      exit 2
    fi
    utf16_paths+=("$p")
    utf16_decoded+=("$decoded")
  done <"$find_out"
  rm -f "$find_out"
}

grep_out="$(mktemp "${TMPDIR:-/tmp}/leak-grep.XXXXXX")" || {
  echo "[leak-check] error: cannot create a temporary file" >&2
  exit 2
}
trap 'rm -f "$grep_out" "${grep_out}.match"; [[ -n "${utf16_tmp:-}" ]] && rm -rf "$utf16_tmp"' EXIT

violations=0
json_entries=()
declare -A SECRET_PATHS_SEEN=()
secret_path_list=()
public_hit_count=0

collect_extra_scan_targets

for entry in "${PATTERNS[@]}"; do
  # Parse tag|regex|reason. The regex field may itself contain `|`
  # (ERE alternation, e.g. lts-drive-win), so anchor tag to the FIRST
  # delimiter and reason to the LAST, and treat everything between as the
  # regex. Safe because no tag or reason contains a literal `|`.
  tag="${entry%%|*}"
  reason="${entry##*|}"
  regex="${entry#*|}"
  regex="${regex%|*}"

  # grep -rEInHZ: recursive, extended-regex, skip binary, show line numbers,
  # print the file name, NUL after it. Each record is "<file>\0<line>:<content>\n",
  # so a colon or any other byte in a file name cannot shift the fields.
  # Dangling symlink arguments make grep exit 2 even when the regex is
  # valid. Leave those arguments out of the main grep pass and scan their
  # targets later with readlink. Any grep exit > 1 on this pass is an error.
  grep_paths=()
  for _sp in "${SCAN_PATHS[@]}"; do
    if [[ -L "$_sp" && ! -e "$_sp" ]]; then
      continue
    fi
    grep_paths+=("$_sp")
  done
  if [[ ${#grep_paths[@]} -eq 0 ]]; then
    : >"$grep_out"
    grep_rc=0
  else
    grep -rEInHZ "${grep_excludes[@]}" -- "$regex" "${grep_paths[@]}" >"$grep_out" 2>/dev/null
    grep_rc=$?
  fi
  if (( grep_rc > 1 )); then
    echo "[leak-check] error: pattern scan failed (grep exit $grep_rc); refusing to report a clean result." >&2
    exit 2
  fi
process_grep_records() {
  while IFS= read -r -d '' file && IFS= read -r rest_; do
    line="${rest_%%:*}"
    content="${rest_#*:}"
    if [[ -n "${HIT_PATH_OVERRIDE:-}" ]]; then
      file="$HIT_PATH_OVERRIDE"
    fi

    # Resolve relative path for .leakignore matching. Normalize both the
    # absolute-prefix form (default no-arg invocation, grep reports
    # /home/.../repo/file) AND the explicit-relative-path form (e.g.
    # `bash check-no-private-leaks.sh .`, grep reports ./file). Codex P2
    # finding on revvault#45: without the `./` strip, .leakignore entries
    # like `frontend/src/foo.ts` failed to match `./frontend/src/foo.ts`.
    rel_path="${file#$REPO_ROOT/}"
    rel_path="${rel_path#./}"
    display_path="$rel_path"
    if [[ -n "${LEAK_SCAN_ROOT:-}" ]]; then
      _scan_root="${LEAK_SCAN_ROOT%/}"
      display_path="${file#$_scan_root/}"
      display_path="${display_path#./}"
      unset _scan_root
    fi
    if skip_untracked_ignored "$rel_path"; then
      continue
    fi
    # Allowlist matching uses the path relative to the scanned tree when
    # LEAK_SCAN_ROOT is set, so a trusted default-branch .leakignore can
    # name files the way they appear in that repo.
    ignore_path="$rel_path"
    if [[ -n "${LEAK_SCAN_ROOT:-}" ]]; then
      ignore_path="$display_path"
    fi
    secret_hit=0
    if [[ -n "${SECRET_ENTRIES[$entry]:-}" ]]; then
      secret_hit=1
    fi
    if is_ignored "$ignore_path" "$tag" "$secret_hit"; then
      continue
    fi

    if [[ "$LEAK_REPORT" == "paths" ]]; then
      if [[ "$secret_hit" -eq 1 ]]; then
        if [[ -z "${SECRET_PATHS_SEEN[$display_path]:-}" ]]; then
          SECRET_PATHS_SEEN["$display_path"]=1
          secret_path_list+=("$display_path")
          if [[ -z "${LEAK_JSON:-}" ]]; then
            leak_sanitize 200 "$display_path"
            printf '[LEAK] %s\n' "$SAFE_OUT"
          fi
        fi
      else
        public_hit_count=$((public_hit_count + 1))
        if [[ -z "${LEAK_JSON:-}" ]]; then
          leak_sanitize 200 "$display_path"
          printf '[LEAK:%s] %s:%s\n' "$tag" "$SAFE_OUT" "$line"
        else
          if command -v jq >/dev/null 2>&1; then
            json_entries+=("$(jq -cn --arg tag "$tag" --arg file "$display_path" --arg line "$line" \
              '{tag:$tag, file:$file, line:($line|tonumber)}')")
          else
            json_escape_plain "$tag"
            safe_tag="$JSON_OUT"
            leak_sanitize 400 "$display_path"
            json_escape_plain "$SAFE_OUT"
            safe_file="$JSON_OUT"
            json_entries+=("{\"tag\":\"$safe_tag\",\"file\":\"$safe_file\",\"line\":$line}")
          fi
        fi
      fi
    elif [[ -n "${LEAK_JSON:-}" ]]; then
      if command -v jq >/dev/null 2>&1; then
        json_entries+=("$(jq -cn --arg tag "$tag" --arg file "$file" --arg line "$line" --arg reason "$reason" --arg content "$content" \
          '{tag:$tag, file:$file, line:($line|tonumber), reason:$reason, content:$content}')")
      else
        # Escape control characters and backslashes, then JSON-quote
        leak_sanitize 500 "$content"
        json_escape_plain "$SAFE_OUT"
        safe_content="$JSON_OUT"
        json_escape_plain "$reason"
        safe_reason="$JSON_OUT"
        json_escape_plain "$tag"
        safe_tag="$JSON_OUT"
        leak_sanitize 400 "$file"
        json_escape_plain "$SAFE_OUT"
        safe_file="$JSON_OUT"
        json_entries+=("{\"tag\":\"$safe_tag\",\"file\":\"$safe_file\",\"line\":$line,\"reason\":\"$safe_reason\",\"content\":\"$safe_content\"}")
      fi
    else
      leak_sanitize 200 "$file"
      safe_file_out="$SAFE_OUT"
      leak_sanitize 500 "$content"
      printf '[LEAK:%s] %s:%s - %s\n  → %s\n' "$tag" "$safe_file_out" "$line" "$reason" "$SAFE_OUT"
    fi
    violations=$((violations+1))
  done <"$grep_out"
}

  process_grep_records

  # Symlink targets are not read by grep -r. Match the target string.
  if [[ ${#symlink_paths[@]} -gt 0 ]]; then
    for link_path in "${symlink_paths[@]}"; do
      target="$(readlink -n -- "$link_path" 2>/dev/null || true)"
      printf '%s\n' "$target" >"$grep_out"
      : >"${grep_out}.match"
      grep -EInHZ -a -- "$regex" "$grep_out" >"${grep_out}.match" 2>/dev/null
      grep_rc=$?
      if (( grep_rc > 1 )); then
        echo "[leak-check] error: pattern scan failed (grep exit $grep_rc); refusing to report a clean result." >&2
        exit 2
      fi
      if [[ "$grep_rc" -eq 0 ]]; then
        # Rebuild records so the attributed path is the symlink, line 1.
        : >"$grep_out"
        while IFS= read -r -d '' _tf && IFS= read -r rest_; do
          printf '%s\0%s\n' "$link_path" "$rest_" >>"$grep_out"
        done <"${grep_out}.match"
        HIT_PATH_OVERRIDE="$link_path"
        process_grep_records
        HIT_PATH_OVERRIDE=""
      fi
      rm -f "${grep_out}.match"
    done
  fi

  # UTF-16 files decoded to UTF-8, attributed to the original path.
  if [[ ${#utf16_paths[@]} -gt 0 ]]; then
    for (( ui = 0; ui < ${#utf16_paths[@]}; ui++ )); do
      grep -EInHZ -a -- "$regex" "${utf16_decoded[$ui]}" >"$grep_out" 2>/dev/null
      grep_rc=$?
      if (( grep_rc > 1 )); then
        echo "[leak-check] error: pattern scan failed (grep exit $grep_rc); refusing to report a clean result." >&2
        exit 2
      fi
      HIT_PATH_OVERRIDE="${utf16_paths[$ui]}"
      process_grep_records
      HIT_PATH_OVERRIDE=""
    done
  fi
done

if [[ "$LEAK_REPORT" == "paths" && -n "${LEAK_JSON:-}" ]]; then
  secret_json=""
  if [[ ${#secret_path_list[@]} -gt 0 ]]; then
    if command -v jq >/dev/null 2>&1; then
      secret_json="$(printf '%s\n' "${secret_path_list[@]}" | jq -R . | jq -s -c .)"
    else
      secret_json="["
      sep=""
      for sp in "${secret_path_list[@]}"; do
        leak_sanitize 400 "$sp"
        json_escape_plain "$SAFE_OUT"
        secret_json+="${sep}\"${JSON_OUT}\""
        sep=","
      done
      secret_json+="]"
    fi
  else
    secret_json="[]"
  fi
  printf '{"violations":%d,"secret_paths":%s,"public_hits":[%s]}\n' \
    "$violations" "$secret_json" "$(IFS=,; echo "${json_entries[*]:-}")"
elif [[ -n "${LEAK_JSON:-}" ]]; then
  printf '{"violations":%d,"entries":[%s]}\n' "$violations" "$(IFS=,; echo "${json_entries[*]:-}")"
fi

if (( violations > 0 )); then
  if [[ -z "${LEAK_JSON:-}" ]]; then
    if [[ "$LEAK_REPORT" == "paths" ]]; then
      echo "[leak-check] FAIL - ${#secret_path_list[@]} secret path(s), $public_hit_count public hit(s). Fix before publishing." >&2
    else
      echo "[leak-check] FAIL - $violations violation(s). Fix before publishing." >&2
    fi
  fi
  exit 1
fi

if [[ -z "${LEAK_JSON:-}" ]]; then
  if [[ "$LEAK_REPORT" == "paths" ]]; then
    echo "[leak-check] OK - no private paths detected"
  else
    echo "[leak-check] OK - no private paths detected across: ${SCAN_PATHS[*]}"
  fi
fi
exit 0
