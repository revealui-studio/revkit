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
  if [[ ! -e "$_path" ]]; then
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
  "abs-home-path|/home/[A-Za-z0-9_][A-Za-z0-9_.-]*|absolute user home path (/home/<username>/...)"
  "abs-windows-user|[Cc]:[\\\\/]Users[\\\\/][A-Za-z0-9_-]+|absolute Windows user path (C:\\\\Users\\\\<name>)"
  "abs-wsl-windows-user|/mnt/[a-z]/Users/[A-Za-z0-9_-]+|WSL mount of a Windows user path (/mnt/c/Users/<name>)"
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

is_ignored() {
  local rel_path="$1" tag="$2"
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
  git -C "$REPO_ROOT" check-ignore -q -- "$path" || return 1
  if git -C "$REPO_ROOT" ls-files --error-unmatch -- "$path" >/dev/null 2>&1; then
    return 1
  fi
  return 0
}

violations=0
json_entries=()
declare -A SECRET_PATHS_SEEN=()
secret_path_list=()
public_hit_count=0

for entry in "${PATTERNS[@]}"; do
  # Parse tag|regex|reason. The regex field may itself contain `|`
  # (ERE alternation, e.g. lts-drive-win), so anchor tag to the FIRST
  # delimiter and reason to the LAST, and treat everything between as the
  # regex. Safe because no tag or reason contains a literal `|`.
  tag="${entry%%|*}"
  reason="${entry##*|}"
  regex="${entry#*|}"
  regex="${regex%|*}"

  # grep -rEIn: recursive, extended-regex, skip binary, show line numbers.
  while IFS= read -r hit; do
    [[ -z "$hit" ]] && continue
    file="${hit%%:*}"
    rest_="${hit#*:}"
    line="${rest_%%:*}"
    content="${rest_#*:}"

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
    if is_ignored "$ignore_path" "$tag"; then
      continue
    fi

    secret_hit=0
    if [[ -n "${SECRET_ENTRIES[$entry]:-}" ]]; then
      secret_hit=1
    fi

    if [[ "$LEAK_REPORT" == "paths" ]]; then
      if [[ "$secret_hit" -eq 1 ]]; then
        if [[ -z "${SECRET_PATHS_SEEN[$display_path]:-}" ]]; then
          SECRET_PATHS_SEEN["$display_path"]=1
          secret_path_list+=("$display_path")
          if [[ -z "${LEAK_JSON:-}" ]]; then
            printf '[LEAK] %s\n' "$display_path"
          fi
        fi
      else
        public_hit_count=$((public_hit_count + 1))
        if [[ -z "${LEAK_JSON:-}" ]]; then
          printf '[LEAK:%s] %s:%s\n' "$tag" "$display_path" "$line"
        else
          if command -v jq >/dev/null 2>&1; then
            json_entries+=("$(jq -cn --arg tag "$tag" --arg file "$display_path" --arg line "$line" \
              '{tag:$tag, file:$file, line:($line|tonumber)}')")
          else
            safe_tag="${tag//\\/\\\\}"
            safe_tag="${safe_tag//\"/\\\"}"
            safe_file="${display_path//\\/\\\\}"
            safe_file="${safe_file//\"/\\\"}"
            json_entries+=("{\"tag\":\"$safe_tag\",\"file\":\"$safe_file\",\"line\":$line}")
          fi
        fi
      fi
    elif [[ -n "${LEAK_JSON:-}" ]]; then
      if command -v jq >/dev/null 2>&1; then
        json_entries+=("$(jq -cn --arg tag "$tag" --arg file "$file" --arg line "$line" --arg reason "$reason" --arg content "$content" \
          '{tag:$tag, file:$file, line:($line|tonumber), reason:$reason, content:$content}')")
      else
        # Escape backslashes first, then double quotes, then control chars
        safe_content="${content//\\/\\\\}"
        safe_content="${safe_content//\"/\\\"}"
        safe_content="${safe_content//$'\n'/\\n}"
        safe_content="${safe_content//$'\t'/\\t}"
        safe_reason="${reason//\\/\\\\}"
        safe_reason="${safe_reason//\"/\\\"}"
        json_entries+=("{\"tag\":\"$tag\",\"file\":\"$file\",\"line\":$line,\"reason\":\"$safe_reason\",\"content\":\"$safe_content\"}")
      fi
    else
      printf '[LEAK:%s] %s:%s - %s\n  → %s\n' "$tag" "$file" "$line" "$reason" "$content"
    fi
    violations=$((violations+1))
  done < <(grep -rEIn "${grep_excludes[@]}" -- "$regex" "${SCAN_PATHS[@]}" 2>/dev/null || true)
done

if [[ "$LEAK_REPORT" == "paths" && -n "${LEAK_JSON:-}" ]]; then
  secret_json=""
  if [[ ${#secret_path_list[@]} -gt 0 ]]; then
    if command -v jq >/dev/null 2>&1; then
      secret_json="$(printf '%s\n' "${secret_path_list[@]}" | jq -R . | jq -s -c .)"
    else
      parts=()
      for sp in "${secret_path_list[@]}"; do
        safe_sp="${sp//\\/\\\\}"
        safe_sp="${safe_sp//\"/\\\"}"
        parts+=("\"$safe_sp\"")
      done
      secret_json="[${parts[*]}]"
      secret_json="${secret_json// /, }"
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
