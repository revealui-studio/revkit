#!/usr/bin/env bash
# Admit or deny a central leak-scan of one pull request.
#
# Two caps apply inside a sliding window of LEAK_SCAN_RATE_WINDOW_SECS
# seconds (default 3600):
#   per pull request: LEAK_SCAN_RATE_LIMIT scans (default 6)
#   per repository:   LEAK_SCAN_REPO_RATE_LIMIT scans (default 60)
# A repeat of the same head sha for the same pull request inside the
# window is admitted without consuming a slot of either cap.
#
# The per-repository cap is the real abuse limit. An attacker who can
# open many pull requests can keep every per-PR counter low, but cannot
# get past the repository total.
#
# STATE DIRECTORY CONTRACT (--state-dir):
#   The state must live in TRUSTED, PERSISTENT storage that is not part
#   of the checkout being scanned, for example a directory restored from
#   a cache or kept on the dispatcher host. State that is wiped between
#   runs turns both caps off, so a CI job must fail rather than run with
#   throwaway state. This script creates the directory with mode 0700 if
#   it is missing and refuses it (exit 2) if it is a symlink, is not
#   owned by the current user, or is writable by group or others.
#
# LOCKING:
#   flock is required. If it is missing, or the lock cannot be taken in
#   LEAK_SCAN_LOCK_SECS seconds (default 30), the script exits 2 and the
#   scan must not proceed. Lock order is always repository, then PR, so
#   concurrent runs cannot deadlock. State files are replaced atomically.
#
# Usage:
#   bash scripts/ci/leak-scan-rate-limit.sh --repo owner/name --pr N \
#     --state-dir DIR [--sha 40hex]
#
# Env:
#   LEAK_SCAN_RATE_LIMIT        per-PR cap, default 6
#   LEAK_SCAN_REPO_RATE_LIMIT   per-repository cap, default 60
#   LEAK_SCAN_RATE_WINDOW_SECS  window, default 3600
#   LEAK_SCAN_LOCK_SECS         lock wait, default 30
#   LEAK_SCAN_NOW               unix timestamp override (tests only)
#
# Exit 0 if the scan may proceed (and this admission is recorded).
# Exit 1 if a rate limit was hit.
# Exit 2 on usage, state, or locking errors (the scan must not proceed).
#
# Prints a one-line status to stdout: "admit <count>/<limit>",
# "admit-repeat <sha-prefix>", "deny <count>/<limit>" (per-PR cap), or
# "deny-repo <count>/<limit>" (per-repository cap).

set -euo pipefail

repo=""
pr=""
state_dir=""
sha=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)
      repo=${2:-}
      shift 2
      ;;
    --pr)
      pr=${2:-}
      shift 2
      ;;
    --state-dir)
      state_dir=${2:-}
      shift 2
      ;;
    --sha)
      sha=${2:-}
      shift 2
      ;;
    *)
      echo "[rate-limit] error: unknown argument" >&2
      exit 2
      ;;
  esac
done

if [[ ! "$repo" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ || "$repo" == *..* ]]; then
  echo "[rate-limit] error: --repo must be owner/name" >&2
  exit 2
fi
owner=${repo%%/*}
name=${repo#*/}
if [[ "$owner" == "." || "$name" == "." ]]; then
  echo "[rate-limit] error: --repo must be owner/name" >&2
  exit 2
fi
# Repository names are case-insensitive; key the state on the lowercase form.
owner=${owner,,}
name=${name,,}
if [[ ! "$pr" =~ ^[1-9][0-9]*$ ]]; then
  echo "[rate-limit] error: --pr must be a positive integer" >&2
  exit 2
fi
if [[ -z "$state_dir" ]]; then
  echo "[rate-limit] error: --state-dir is required" >&2
  exit 2
fi
if [[ -n "$sha" && ! "$sha" =~ ^[0-9a-f]{40}$ ]]; then
  echo "[rate-limit] error: --sha must be 40 lowercase hex chars" >&2
  exit 2
fi

limit=${LEAK_SCAN_RATE_LIMIT:-6}
repo_limit=${LEAK_SCAN_REPO_RATE_LIMIT:-60}
window=${LEAK_SCAN_RATE_WINDOW_SECS:-3600}
lock_secs=${LEAK_SCAN_LOCK_SECS:-30}
now=${LEAK_SCAN_NOW:-}

if ! [[ "$limit" =~ ^[1-9][0-9]*$ && "$repo_limit" =~ ^[1-9][0-9]*$ \
  && "$window" =~ ^[1-9][0-9]*$ && "$lock_secs" =~ ^[1-9][0-9]*$ ]]; then
  echo "[rate-limit] error: limits, window and lock wait must be positive integers" >&2
  exit 2
fi
if [[ -z "$now" ]]; then
  now=$(date +%s)
fi
if ! [[ "$now" =~ ^[0-9]+$ ]]; then
  echo "[rate-limit] error: LEAK_SCAN_NOW must be a unix timestamp" >&2
  exit 2
fi

if ! command -v flock >/dev/null 2>&1; then
  echo "[rate-limit] error: flock is required; refusing to run without a lock" >&2
  exit 2
fi

# check_trusted_dir <dir>: owned by this user, not a symlink, not
# writable by group or others.
check_trusted_dir() {
  local d=$1 uid mode owner_uid
  if [[ -L "$d" || ! -d "$d" ]]; then
    echo "[rate-limit] error: state directory is a symlink or not a directory" >&2
    exit 2
  fi
  uid=$(id -u)
  owner_uid=$(stat -c '%u' -- "$d" 2>/dev/null || echo "")
  mode=$(stat -c '%a' -- "$d" 2>/dev/null || echo "")
  if [[ -z "$owner_uid" || -z "$mode" ]]; then
    echo "[rate-limit] error: cannot inspect the state directory" >&2
    exit 2
  fi
  if [[ "$owner_uid" != "$uid" ]]; then
    echo "[rate-limit] error: state directory is not owned by the current user" >&2
    exit 2
  fi
  if (( (8#$mode & 8#022) != 0 )); then
    echo "[rate-limit] error: state directory is writable by group or others" >&2
    exit 2
  fi
}

if [[ ! -e "$state_dir" && ! -L "$state_dir" ]]; then
  ( umask 077; mkdir -p -- "$state_dir" )
fi
check_trusted_dir "$state_dir"
repo_dir="$state_dir/$owner/$name"
if [[ ! -e "$repo_dir" ]]; then
  ( umask 077; mkdir -p -- "$repo_dir" )
fi
check_trusted_dir "$state_dir/$owner"
check_trusted_dir "$repo_dir"

repo_log="$repo_dir/repo.log"
pr_log="$repo_dir/pr-$pr.log"

# Lock order: repository, then PR. The lock files are separate from the
# data files because the data files are replaced atomically.
exec 8>>"$repo_dir/repo.lock"
if ! flock -w "$lock_secs" 8; then
  echo "[rate-limit] error: could not take the repository lock in ${lock_secs} s" >&2
  exit 2
fi
exec 9>>"$repo_dir/pr-$pr.lock"
if ! flock -w "$lock_secs" 9; then
  echo "[rate-limit] error: could not take the PR lock in ${lock_secs} s" >&2
  exit 2
fi

cutoff=$((now - window))

# load_log <file> <out-array-name>: keep well-formed in-window lines.
pr_kept=()
repo_kept=()
load_pr_log() {
  local line ts
  [[ -f "$pr_log" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" ]] && continue
    ts=${line%% *}
    [[ "$ts" =~ ^[0-9]+$ ]] || continue
    (( ts < cutoff )) && continue
    pr_kept+=("$line")
  done <"$pr_log"
}
load_repo_log() {
  local line ts
  [[ -f "$repo_log" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" ]] && continue
    ts=${line%% *}
    [[ "$ts" =~ ^[0-9]+$ ]] || continue
    (( ts < cutoff )) && continue
    repo_kept+=("$line")
  done <"$repo_log"
}

# write_log <file> <lines...>: atomic replace.
write_log() {
  local target=$1 tmp
  shift
  tmp=$(mktemp "$repo_dir/.tmp.XXXXXX")
  if [[ $# -gt 0 ]]; then
    printf '%s\n' "$@" >"$tmp"
  else
    : >"$tmp"
  fi
  chmod 600 "$tmp"
  mv -f -- "$tmp" "$target"
}

load_pr_log
load_repo_log

repeat=0
if [[ -n "$sha" ]]; then
  for line in "${pr_kept[@]+"${pr_kept[@]}"}"; do
    rest=${line#* }
    [[ "$line" == *" "* && "$rest" == "$sha" ]] && repeat=1
  done
fi

pr_count=${#pr_kept[@]}
repo_count=${#repo_kept[@]}

if [[ "$repeat" -eq 1 ]]; then
  write_log "$pr_log" "${pr_kept[@]+"${pr_kept[@]}"}"
  write_log "$repo_log" "${repo_kept[@]+"${repo_kept[@]}"}"
  echo "admit-repeat ${sha:0:8}"
  exit 0
fi

if (( pr_count >= limit )); then
  write_log "$pr_log" "${pr_kept[@]+"${pr_kept[@]}"}"
  write_log "$repo_log" "${repo_kept[@]+"${repo_kept[@]}"}"
  echo "deny ${pr_count}/${limit}"
  exit 1
fi

if (( repo_count >= repo_limit )); then
  write_log "$pr_log" "${pr_kept[@]+"${pr_kept[@]}"}"
  write_log "$repo_log" "${repo_kept[@]+"${repo_kept[@]}"}"
  echo "deny-repo ${repo_count}/${repo_limit}"
  exit 1
fi

if [[ -n "$sha" ]]; then
  pr_kept+=("$now $sha")
else
  pr_kept+=("$now")
fi
repo_kept+=("$now $pr")
write_log "$pr_log" "${pr_kept[@]}"
write_log "$repo_log" "${repo_kept[@]}"
echo "admit $((pr_count + 1))/${limit}"
exit 0
