#!/usr/bin/env bash
# Admit or deny a central leak-scan of one pull request.
#
# At most LEAK_SCAN_RATE_LIMIT scans (default 6) are admitted per pull
# request in the last LEAK_SCAN_RATE_WINDOW_SECS seconds (default 3600).
# A repeat of the same head sha in that window is admitted without
# consuming an extra slot.
#
# Usage:
#   bash scripts/ci/leak-scan-rate-limit.sh --repo owner/name --pr N \
#     --state-dir DIR [--sha 40hex]
#
# Env:
#   LEAK_SCAN_RATE_LIMIT       default 6
#   LEAK_SCAN_RATE_WINDOW_SECS default 3600
#   LEAK_SCAN_NOW              unix timestamp override (tests only)
#
# Exit 0 if the scan may proceed (and this admission is recorded).
# Exit 1 if the rate limit was hit.
# Exit 2 on usage or state errors.
#
# Prints a one-line status to stdout: "admit <count>/<limit>",
# "admit-repeat <sha-prefix>", or "deny <count>/<limit>".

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
      echo "[rate-limit] error: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ ! "$repo" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ || "$repo" == *..* ]]; then
  echo "[rate-limit] error: --repo must be owner/name" >&2
  exit 2
fi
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
window=${LEAK_SCAN_RATE_WINDOW_SECS:-3600}
now=${LEAK_SCAN_NOW:-}

if ! [[ "$limit" =~ ^[1-9][0-9]*$ && "$window" =~ ^[1-9][0-9]*$ ]]; then
  echo "[rate-limit] error: limit and window must be positive integers" >&2
  exit 2
fi
if [[ -z "$now" ]]; then
  now=$(date +%s)
fi
if ! [[ "$now" =~ ^[0-9]+$ ]]; then
  echo "[rate-limit] error: LEAK_SCAN_NOW must be a unix timestamp" >&2
  exit 2
fi

mkdir -p "$state_dir"
owner=${repo%%/*}
name=${repo#*/}
state_file="$state_dir/${owner}__${name}__${pr}.log"

# One admission per line: <unix-seconds> [sha]
touch "$state_file"
exec 9>>"$state_file"
if command -v flock >/dev/null 2>&1; then
  flock 9
fi

cutoff=$((now - window))
kept=()
repeat=0
while IFS= read -r line || [[ -n "$line" ]]; do
  [[ -z "$line" ]] && continue
  ts=${line%% *}
  rest=${line#"$ts"}
  rest=${rest# }
  if [[ ! "$ts" =~ ^[0-9]+$ ]]; then
    continue
  fi
  if (( ts < cutoff )); then
    continue
  fi
  kept+=("$line")
  if [[ -n "$sha" && "$rest" == "$sha" ]]; then
    repeat=1
  fi
done < "$state_file"

count=${#kept[@]}

if [[ "$repeat" -eq 1 ]]; then
  printf '%s\n' "${kept[@]}" > "$state_file"
  echo "admit-repeat ${sha:0:8}"
  exit 0
fi

if (( count >= limit )); then
  printf '%s\n' "${kept[@]}" > "$state_file"
  echo "deny ${count}/${limit}"
  exit 1
fi

if [[ -n "$sha" ]]; then
  kept+=("$now $sha")
else
  kept+=("$now")
fi
printf '%s\n' "${kept[@]}" > "$state_file"
echo "admit $((count + 1))/${limit}"
exit 0
