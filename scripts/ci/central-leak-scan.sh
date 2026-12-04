#!/usr/bin/env bash
# Shell helpers for .github/workflows/central-leak-scan.yml.
#
# Everything a pull request controls (repo name, PR number, head sha,
# branch names, file names, file text) is treated as data: validated with
# strict patterns, passed as arguments or files, never evaluated. Nothing
# from the scanned tree is executed. Tokens are read from the environment
# and handed to curl on stdin, never on a command line, and never printed.
#
# Subcommands (all exit 2 on a usage or safety error):
#   validate --repo R --pr N [--sha S] --canary true|false --allowlist FILE
#   api-get PATH OUTFILE                      (token: GH_TOKEN)
#   pr-decide --pr-json F --repo R --pr N [--sha S] [--max-files N]
#   default-branch --repo-json F
#   head-still --pr-json F --sha S            prints "same" or "moved"
#   list-rate-caches --host-repo R --repo R --ref REF --out F
#   rate-decide --caches-json F --repo R --pr N --sha S --ref REF --state-dir D
#   rate-key --repo R --pr N --sha S --run-id N --attempt N
#   fetch-tree --repo R --sha S --default-branch B --work DIR
#   scan-tree --work DIR                      (patterns: PRIVATE_LEAK_PATTERNS)
#   check-create --repo R --sha S [--conclusion C --title T --summary-file F]
#   check-update --repo R --id N --conclusion C --title T --summary-file F
#                                             (token: CHECKS_TOKEN)
#   report --work DIR --repo R --pr N --sha S --out GITHUB_OUTPUT
#   open --repo R --pr N --sha S --action A --out GITHUB_OUTPUT
#   close --repo R --pr N --sha S --id N --scan-result R --conclusion C
#         --title T --summary-b64 B          (tokens: GH_TOKEN, CHECKS_TOKEN)
#   reconcile --allowlist F --host-repo R --app-id N --workflow FILE --ref B
#             [--max-dispatch N]              (token: GH_TOKEN, actions write)
#             Dispatches dry_run unless LEAK_SCAN_LIVE is exactly "true".
#
# Never run with shell tracing: it would print tokens and scan data.

set -euo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SELF_DIR/../.." && pwd)"
PY="$SELF_DIR/central-leak-scan.py"
SCANNER="$REPO_ROOT/scripts/check-no-private-leaks.sh"
EXTRACT="$SELF_DIR/safe-extract-tarball.sh"
RATE_LIMIT="$SELF_DIR/leak-scan-rate-limit.sh"
CENTRAL_IGNORE="$SELF_DIR/central-leak-scan.leakignore"
API_URL="${CLS_API_URL:-https://api.github.com}"
CHECK_NAME="Central private leak scan"

REPO_RE='^[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}$'
PR_RE='^[1-9][0-9]{0,8}$'
SHA_RE='^[0-9a-f]{40}$'
BRANCH_RE='^[A-Za-z0-9._/-]{1,200}$'
TOKEN_RE='^[A-Za-z0-9_.-]{20,500}$'

die() {
  echo "[central-leak-scan] error: $*" >&2
  exit 2
}

need_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "missing value for $1"
}

if [[ "$API_URL" != https://* ]]; then
  die "API URL must be https"
fi

valid_repo() {
  [[ "$1" =~ $REPO_RE && "$1" != *..* && "${1#*/}" != "." ]]
}

# curl_api METHOD URL OUTFILE TOKEN_VAR [DATAFILE]
# Prints the HTTP status. The token goes to curl through a config on stdin.
curl_api() {
  local method=$1 url=$2 out=$3 token_var=$4 data=${5:-}
  local token=${!token_var:-}
  [[ "$token" =~ $TOKEN_RE ]] || die "$token_var is missing or malformed"
  local -a args=(
    --silent --show-error --proto "=https" --max-time 60
    --config - --request "$method" --output "$out" --write-out '%{http_code}'
    --header 'Accept: application/vnd.github+json'
    --header 'X-GitHub-Api-Version: 2022-11-28'
  )
  # Retry reads only; a retried write could create a second check run.
  if [[ "$method" == GET ]]; then
    args+=(--retry 2)
  fi
  if [[ -n "$data" ]]; then
    args+=(--header 'Content-Type: application/json' --data-binary "@$data")
  fi
  printf 'header = "Authorization: Bearer %s"\n' "$token" | curl "${args[@]}" "$url"
}

cmd_validate() {
  local repo="" pr="" sha="" canary="" allowlist=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo) repo=${2:-}; shift 2 ;;
      --pr) pr=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --canary) canary=${2:-}; shift 2 ;;
      --allowlist) allowlist=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "repo must be owner/name"
  [[ "$pr" =~ $PR_RE ]] || die "pr must be a positive integer"
  [[ -z "$sha" || "$sha" =~ $SHA_RE ]] || die "head sha must be 40 lowercase hex characters"
  [[ "$canary" == "true" || "$canary" == "false" ]] || die "canary must be true or false"
  [[ -f "$allowlist" ]] || die "allowlist file not found"
  local lower=${repo,,} want="scan" kind name found=0 line
  [[ "$canary" == "true" ]] && want="canary"
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%%#*}
    read -r kind name _ <<<"$line" || true
    [[ -z "${kind:-}" ]] && continue
    if [[ "$kind" == "$want" && "${name,,}" == "$lower" ]]; then
      found=1
    fi
  done <"$allowlist"
  [[ "$found" -eq 1 ]] || die "repo is not on the $want allowlist"
  echo "repo=$lower"
  echo "owner=${lower%%/*}"
  echo "name=${lower#*/}"
  echo "pr=$pr"
}

cmd_api_get() {
  [[ $# -eq 2 ]] || die "api-get PATH OUTFILE"
  local path=$1 out=$2 code
  [[ "$path" =~ ^/repos/[A-Za-z0-9._/%?=\&-]+$ ]] || die "api path not allowed"
  code=$(curl_api GET "$API_URL$path" "$out" GH_TOKEN) || die "api request failed"
  case "$code" in
    2??) return 0 ;;
    404) return 3 ;;
    *) die "api returned HTTP $code" ;;
  esac
}

cmd_pr_decide() {
  local pr_json="" repo="" pr="" sha="" max_files=3000
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --pr-json) pr_json=${2:-}; shift 2 ;;
      --repo) repo=${2:-}; shift 2 ;;
      --pr) pr=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --max-files) max_files=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$pr" =~ $PR_RE ]] || die "bad pr"
  [[ -z "$sha" || "$sha" =~ $SHA_RE ]] || die "bad sha"
  [[ "$max_files" =~ ^[1-9][0-9]*$ ]] || die "bad max-files"
  [[ -f "$pr_json" ]] || die "pr json not found"
  local fields
  fields=$(jq -r '
    [ (.number | tostring),
      (.state // ""),
      (.head.sha // ""),
      ((.base.repo.full_name // "") | ascii_downcase),
      ((.head.repo.full_name // "") | ascii_downcase),
      ((.changed_files // -1) | tostring),
      ([.labels[]?.name] | index("leak-scan-ok") != null | tostring)
    ] | @tsv' "$pr_json" 2>/dev/null) || die "pr json is malformed"
  local number state head base head_repo changed labeled
  IFS=$'\t' read -r number state head base head_repo changed labeled <<<"$fields"
  [[ "$number" == "$pr" ]] || die "pr json is for a different pull request"
  [[ "$base" == "${repo,,}" ]] || die "pr json is for a different repository"
  if [[ "$state" != "open" ]]; then
    echo "action=skip"
    echo "reason=pull request is not open"
    return 0
  fi
  [[ "$head" =~ $SHA_RE ]] || die "pr head sha is malformed"
  echo "head_sha=$head"
  if [[ -n "$sha" && "$sha" != "$head" ]]; then
    echo "input_sha=stale"
  fi
  if [[ "$head_repo" != "${repo,,}" && "$labeled" != "true" ]]; then
    echo "action=hold"
    echo "reason=awaiting maintainer label leak-scan-ok"
    return 0
  fi
  if ! [[ "$changed" =~ ^[0-9]+$ ]] || (( changed > max_files )); then
    echo "action=toolarge"
    echo "reason=too many changed files to scan centrally"
    return 0
  fi
  echo "action=scan"
  echo "reason=ok"
}

cmd_default_branch() {
  [[ $# -eq 2 && "$1" == "--repo-json" ]] || die "default-branch --repo-json F"
  local b
  b=$(jq -r '.default_branch // ""' "$2" 2>/dev/null) || die "repo json is malformed"
  [[ "$b" =~ $BRANCH_RE && "$b" != *..* ]] || die "default branch name is not allowed"
  echo "$b"
}

cmd_head_still() {
  local pr_json="" sha=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --pr-json) pr_json=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  [[ "$sha" =~ $SHA_RE ]] || die "bad sha"
  local state head
  state=$(jq -r '.state // ""' "$pr_json" 2>/dev/null) || die "pr json is malformed"
  head=$(jq -r '.head.sha // ""' "$pr_json" 2>/dev/null) || die "pr json is malformed"
  if [[ "$state" == "open" && "$head" == "$sha" ]]; then
    echo "same"
  else
    echo "moved"
  fi
}

rate_prefix() {
  local repo=${1,,}
  echo "central-leak-scan-rl-v1/${repo%%/*}/${repo#*/}/"
}

cmd_rate_key() {
  local repo="" pr="" sha="" run_id="" attempt=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo) repo=${2:-}; shift 2 ;;
      --pr) pr=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --run-id) run_id=${2:-}; shift 2 ;;
      --attempt) attempt=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$pr" =~ $PR_RE && "$sha" =~ $SHA_RE ]] || die "bad pr or sha"
  [[ "$run_id" =~ ^[0-9]+$ && "$attempt" =~ ^[0-9]+$ ]] || die "bad run id or attempt"
  echo "$(rate_prefix "$repo")pr${pr}/${sha}/${run_id}-${attempt}"
}

cmd_list_rate_caches() {
  local host="" repo="" ref="" out=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --host-repo) host=${2:-}; shift 2 ;;
      --repo) repo=${2:-}; shift 2 ;;
      --ref) ref=${2:-}; shift 2 ;;
      --out) out=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$host" && valid_repo "$repo" || die "bad repo"
  [[ "$ref" =~ ^refs/heads/[A-Za-z0-9._/-]+$ ]] || die "bad ref"
  local prefix key_q ref_q page tmp all
  prefix=$(rate_prefix "$repo")
  key_q=$(jq -rn --arg v "$prefix" '$v|@uri')
  ref_q=$(jq -rn --arg v "$ref" '$v|@uri')
  tmp=$(mktemp)
  all=$(mktemp)
  echo '[]' >"$all"
  # Newest first. The window is at most a few hours, so 10 pages of 100 is
  # far more than the per-repository cap can ever need.
  for page in 1 2 3 4 5 6 7 8 9 10; do
    cmd_api_get "/repos/${host}/actions/caches?key=${key_q}&ref=${ref_q}&sort=created_at&direction=desc&per_page=100&page=${page}" "$tmp" \
      || die "cache listing failed"
    jq -e '.actions_caches | type == "array"' "$tmp" >/dev/null 2>&1 || die "cache listing is malformed"
    jq -s '.[0] + .[1].actions_caches' "$all" "$tmp" >"${all}.n" && mv "${all}.n" "$all"
    if [[ "$(jq '.actions_caches | length' "$tmp")" -lt 100 ]]; then
      break
    fi
  done
  jq '{actions_caches: .}' "$all" >"$out"
  rm -f "$tmp" "$all"
}

cmd_rate_decide() {
  local caches="" repo="" pr="" sha="" ref="" state=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --caches-json) caches=${2:-}; shift 2 ;;
      --repo) repo=${2:-}; shift 2 ;;
      --pr) pr=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --ref) ref=${2:-}; shift 2 ;;
      --state-dir) state=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$pr" =~ $PR_RE && "$sha" =~ $SHA_RE ]] || die "bad pr or sha"
  [[ -n "$state" && ! -e "$state" ]] || die "state dir must be a new path"
  local lower=${repo,,} entries dir ts epr esha out rc
  entries=$(python3 "$PY" rate-entries --caches-json "$caches" --repo "$lower" --ref "$ref") \
    || die "cache entries could not be read"
  ( umask 077; mkdir -p -- "$state/${lower%%/*}/${lower#*/}" )
  dir="$state/${lower%%/*}/${lower#*/}"
  : >"$dir/repo.log"
  while read -r ts epr esha; do
    [[ -z "${ts:-}" ]] && continue
    printf '%s %s\n' "$ts" "$epr" >>"$dir/repo.log"
    printf '%s %s\n' "$ts" "$esha" >>"$dir/pr-${epr}.log"
  done <<<"$entries"
  set +e
  out=$(bash "$RATE_LIMIT" --repo "$lower" --pr "$pr" --state-dir "$state" --sha "$sha")
  rc=$?
  set -e
  case "$rc:$out" in
    "0:admit "*) echo "decision=admit" ;;
    "0:admit-repeat "*) echo "decision=repeat" ;;
    "1:deny "*) echo "decision=deny" ;;
    "1:deny-repo "*) echo "decision=deny-repo" ;;
    *) die "rate limit check failed" ;;
  esac
  echo "detail=$out"
}

cmd_fetch_tree() {
  local repo="" sha="" branch="" work=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo) repo=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --default-branch) branch=${2:-}; shift 2 ;;
      --work) work=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$sha" =~ $SHA_RE ]] || die "bad sha"
  [[ "$branch" =~ $BRANCH_RE && "$branch" != *..* ]] || die "bad default branch"
  [[ -n "$work" ]] || die "missing work dir"
  local status="$work/status"
  mkdir -p "$status"
  local max_bytes=${LEAK_EXTRACT_MAX_BYTES:-209715200}
  local tarball="$work/tree.tar.gz" code rc

  # Record a fixed reason word on failure; the summary maps it to a title.
  fetch_fail() {
    echo "$1" >"$status/fetch.reason"
    echo 1 >"$status/fetch.rc"
    echo "[central-leak-scan] fetch: $1" >&2
    exit 0
  }

  local token=${GH_TOKEN:-}
  [[ "$token" =~ $TOKEN_RE ]] || die "GH_TOKEN is missing or malformed"
  set +e
  code=$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl --silent --show-error \
    --proto "=https" --proto-redir "=https" --location --max-redirs 3 --max-time 300 \
    --max-filesize "$max_bytes" --config - --output "$tarball" --write-out '%{http_code}' \
    --header 'Accept: application/vnd.github+json' \
    "$API_URL/repos/${repo}/tarball/${sha}")
  rc=$?
  set -e
  if [[ "$rc" -eq 63 ]]; then
    fetch_fail too-large
  fi
  if [[ "$rc" -ne 0 || "$code" != 200 ]]; then
    fetch_fail error
  fi

  set +e
  LEAK_EXTRACT_MAX_BYTES="$max_bytes" bash "$EXTRACT" "$tarball" "$work/extract" >"$work/extract.log" 2>&1
  rc=$?
  set -e
  rm -f "$tarball"
  if [[ "$rc" -ne 0 ]]; then
    fetch_fail unsafe
  fi
  local -a tops=()
  local entry
  while IFS= read -r -d '' entry; do
    tops+=("$entry")
  done < <(find "$work/extract" -mindepth 1 -maxdepth 1 -print0)
  if [[ ${#tops[@]} -ne 1 || ! -d "${tops[0]}" ]]; then
    fetch_fail unsafe
  fi
  printf '%s\n' "${tops[0]}" >"$work/tree.root"

  # Allowlist: the target repo's default-branch .leakignore (never the PR
  # head), plus revkit's own central entries. Capped at 64 KB.
  local ref_q
  ref_q=$(jq -rn --arg v "$branch" '$v|@uri')
  set +e
  cmd_api_get "/repos/${repo}/contents/.leakignore?ref=${ref_q}" "$work/leakignore.json"
  rc=$?
  set -e
  : >"$work/leakignore"
  if [[ "$rc" -eq 0 ]]; then
    jq -r 'select(.type == "file" and .encoding == "base64" and (.size | tonumber) <= 65536) | .content' \
      "$work/leakignore.json" | base64 -d >"$work/leakignore" 2>/dev/null || fetch_fail error
    if [[ ! -s "$work/leakignore" && "$(jq -r '.size // 0' "$work/leakignore.json")" != "0" ]]; then
      fetch_fail error
    fi
  elif [[ "$rc" -ne 3 ]]; then
    fetch_fail error
  fi
  printf '\n' >>"$work/leakignore"
  cat "$CENTRAL_IGNORE" >>"$work/leakignore"
  echo 0 >"$status/fetch.rc"
}

cmd_scan_tree() {
  [[ $# -eq 2 && "$1" == "--work" ]] || die "scan-tree --work DIR"
  local work=$2 status="$2/status" root rc
  [[ -f "$status/fetch.rc" && "$(cat "$status/fetch.rc")" == 0 ]] || die "tree was not fetched"
  root=$(cat "$work/tree.root")
  [[ -d "$root" ]] || die "tree root missing"
  # Fail closed on an empty pattern secret before the scanner runs.
  if [[ -z "${PRIVATE_LEAK_PATTERNS:-}" || -z "${PRIVATE_LEAK_PATTERNS//[[:space:]]/}" ]]; then
    echo missing >"$status/patterns.state"
    echo "[central-leak-scan] error: leak patterns are missing or empty" >&2
    exit 2
  fi
  echo present >"$status/patterns.state"

  set +e
  env -u PRIVATE_LEAK_PATTERNS_FILE -u PRIVATE_LEAK_ALLOW_EMPTY -u LEAK_JSON -u LEAK_REPORT \
    LEAK_REPORT=paths LEAK_JSON=1 LEAK_SCAN_TREE_UNTRUSTED=1 LEAK_SCAN_ROOT="$root" \
    LEAK_IGNORE_FILE="$work/leakignore" GITHUB_ACTIONS=true \
    bash "$SCANNER" "$root" >"$status/tree.json" 2>"$work/tree.err"
  rc=$?
  set -e
  echo "$rc" >"$status/tree.rc"

  mkdir -p "$work/names"
  python3 "$PY" names-list --root "$root" --out "$work/names/file-names.txt" || die "names list failed"
  set +e
  env -u PRIVATE_LEAK_PATTERNS_FILE -u PRIVATE_LEAK_ALLOW_EMPTY -u LEAK_IGNORE_FILE \
    LEAK_REPORT=paths LEAK_JSON=1 LEAK_SCAN_TREE_UNTRUSTED=1 LEAK_SCAN_ROOT="$work/names" \
    GITHUB_ACTIONS=true \
    bash "$SCANNER" "$work/names" >"$status/names.json" 2>"$work/names.err"
  rc=$?
  set -e
  echo "$rc" >"$status/names.rc"

  set +e
  python3 "$PY" tree-check --root "$root" --out "$status/treecheck.json"
  rc=$?
  set -e
  echo "$rc" >"$status/treecheck.rc"
  echo "[central-leak-scan] scan finished"
}

check_payload_file() {
  mktemp "${RUNNER_TEMP:-/tmp}/cls-payload.XXXXXX"
}

cmd_check_create() {
  local repo="" sha="" conclusion="" title="" summary_file=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo) repo=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --conclusion) conclusion=${2:-}; shift 2 ;;
      --title) title=${2:-}; shift 2 ;;
      --summary-file) summary_file=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$sha" =~ $SHA_RE ]] || die "bad sha"
  local payload out code now details
  payload=$(check_payload_file)
  out=$(check_payload_file)
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  details="${GITHUB_SERVER_URL:-https://github.com}/${GITHUB_REPOSITORY:-revealui-studio/revkit}/actions/runs/${GITHUB_RUN_ID:-0}"
  if [[ -z "$conclusion" ]]; then
    jq -n --arg name "$CHECK_NAME" --arg sha "$sha" --arg now "$now" --arg url "$details" \
      '{name: $name, head_sha: $sha, status: "in_progress", started_at: $now, details_url: $url,
        output: {title: "Scan in progress", summary: "The central private leak scan is running for this head."}}' >"$payload"
  else
    [[ "$conclusion" =~ ^(failure|cancelled)$ ]] || die "a direct create may only fail or cancel"
    [[ -f "$summary_file" ]] || die "summary file missing"
    jq -n --arg name "$CHECK_NAME" --arg sha "$sha" --arg now "$now" --arg url "$details" \
      --arg c "$conclusion" --arg t "$title" --rawfile s "$summary_file" \
      '{name: $name, head_sha: $sha, status: "completed", conclusion: $c, started_at: $now,
        completed_at: $now, details_url: $url, output: {title: $t, summary: $s}}' >"$payload"
  fi
  code=$(curl_api POST "$API_URL/repos/${repo}/check-runs" "$out" CHECKS_TOKEN "$payload") || die "check create failed"
  rm -f "$payload"
  [[ "$code" == 201 ]] || { rm -f "$out"; die "check create returned HTTP $code"; }
  local id
  id=$(jq -r '.id // ""' "$out")
  rm -f "$out"
  [[ "$id" =~ ^[0-9]+$ ]] || die "check create returned no id"
  echo "$id"
}

cmd_check_update() {
  local repo="" id="" conclusion="" title="" summary_file=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo) repo=${2:-}; shift 2 ;;
      --id) id=${2:-}; shift 2 ;;
      --conclusion) conclusion=${2:-}; shift 2 ;;
      --title) title=${2:-}; shift 2 ;;
      --summary-file) summary_file=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$id" =~ ^[0-9]+$ ]] || die "bad check run id"
  [[ "$conclusion" =~ ^(success|failure|cancelled)$ ]] || die "bad conclusion"
  [[ -f "$summary_file" ]] || die "summary file missing"
  local payload out code now
  payload=$(check_payload_file)
  out=$(check_payload_file)
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  jq -n --arg c "$conclusion" --arg t "$title" --arg now "$now" --rawfile s "$summary_file" \
    '{status: "completed", conclusion: $c, completed_at: $now, output: {title: $t, summary: $s}}' >"$payload"
  code=$(curl_api PATCH "$API_URL/repos/${repo}/check-runs/${id}" "$out" CHECKS_TOKEN "$payload") || die "check update failed"
  rm -f "$payload" "$out"
  [[ "$code" == 200 ]] || die "check update returned HTTP $code"
  echo "updated"
}

# Print a file to the job log with workflow commands switched off, so no
# line in it can be read as a command even if a check upstream missed it.
print_inert() {
  local file=$1 stop
  stop=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  echo "::stop-commands::${stop}"
  cat -- "$file"
  echo "::${stop}::"
}

TITLE_RE="^[A-Za-z0-9 ():;.,'-]{1,120}$"

cmd_report() {
  local work="" repo="" pr="" sha="" out=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --work) work=${2:-}; shift 2 ;;
      --repo) repo=${2:-}; shift 2 ;;
      --pr) pr=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --out) out=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$pr" =~ $PR_RE && "$sha" =~ $SHA_RE ]] || die "bad pr or sha"
  [[ -n "$work" && -n "$out" ]] || die "missing work dir or output file"
  local status="$work/status" rdir="$work/report" conclusion title
  mkdir -p "$status" "$rdir"
  python3 "$PY" summarize --status-dir "$status" --repo "${repo,,}" --pr "$pr" --sha "$sha" --out-dir "$rdir" \
    || die "summary failed"
  local -a raw=()
  local f
  for f in "$status"/*.json; do
    [[ -f "$f" ]] && raw+=("$f")
  done
  local scan_ok=0
  if python3 "$PY" log-scan "$rdir/summary.md" >&2; then
    scan_ok=1
  fi
  if [[ ${#raw[@]} -gt 0 ]] && ! python3 "$PY" log-scan --token-only "${raw[@]}" >&2; then
    scan_ok=0
  fi
  if [[ "$scan_ok" -ne 1 ]]; then
    printf 'Repository %s, pull request #%s.\n\nThe report failed its output check and was withheld.\n' \
      "${repo,,}" "$pr" >"$rdir/summary.md"
    echo failure >"$rdir/conclusion"
    echo "Report withheld: output check failed" >"$rdir/title"
  fi
  conclusion=$(cat "$rdir/conclusion")
  title=$(cat "$rdir/title")
  [[ "$conclusion" =~ ^(success|failure)$ ]] || die "bad conclusion"
  [[ "$title" =~ $TITLE_RE ]] || die "bad title"
  print_inert "$rdir/summary.md"
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    cat "$rdir/summary.md" >>"$GITHUB_STEP_SUMMARY"
  fi
  {
    echo "conclusion=$conclusion"
    echo "title=$title"
    echo "summary_b64=$(base64 -w0 <"$rdir/summary.md")"
  } >>"$out"
}

# Fixed titles for outcomes decided before any scan.
early_title() {
  case "$1" in
    hold) echo "Held: awaiting maintainer label leak-scan-ok" ;;
    toolarge) echo "Too large or unsafe to scan centrally" ;;
    ratelimited) echo "Rate limited: too many scans of this pull request" ;;
    ratelimited-repo) echo "Rate limited: too many scans in this repository" ;;
    *) return 1 ;;
  esac
}

cmd_open() {
  local repo="" pr="" sha="" action="" out=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo) repo=${2:-}; shift 2 ;;
      --pr) pr=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --action) action=${2:-}; shift 2 ;;
      --out) out=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$pr" =~ $PR_RE && "$sha" =~ $SHA_RE ]] || die "bad pr or sha"
  [[ -n "$out" ]] || die "missing output file"
  local id title summary
  if [[ "$action" == scan ]]; then
    id=$(cmd_check_create --repo "$repo" --sha "$sha")
    echo "check_run_id=$id" >>"$out"
    echo "[central-leak-scan] check opened (in progress)"
    return 0
  fi
  title=$(early_title "$action") || die "unknown action"
  summary=$(mktemp "${RUNNER_TEMP:-/tmp}/cls-summary.XXXXXX")
  printf 'Repository %s, pull request #%s, head %s.\n\n%s.\n' "${repo,,}" "$pr" "${sha:0:12}" "$title" >"$summary"
  id=$(cmd_check_create --repo "$repo" --sha "$sha" --conclusion failure --title "$title" --summary-file "$summary")
  rm -f "$summary"
  echo "check_run_id=$id" >>"$out"
  echo "[central-leak-scan] check posted: $title"
}

cmd_close() {
  local repo="" pr="" sha="" id="" scan_result="" conclusion="" title="" summary_b64=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --repo) repo=${2:-}; shift 2 ;;
      --pr) pr=${2:-}; shift 2 ;;
      --sha) sha=${2:-}; shift 2 ;;
      --id) id=${2:-}; shift 2 ;;
      --scan-result) scan_result=${2:-}; shift 2 ;;
      --conclusion) conclusion=${2:-}; shift 2 ;;
      --title) title=${2:-}; shift 2 ;;
      --summary-b64) summary_b64=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  valid_repo "$repo" || die "bad repo"
  [[ "$pr" =~ $PR_RE && "$sha" =~ $SHA_RE ]] || die "bad pr or sha"
  [[ "$id" =~ ^[0-9]+$ ]] || die "bad check run id"
  local work summary pr_json state rc
  work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/cls-close.XXXXXX")
  summary="$work/summary.md"
  pr_json="$work/pr.json"

  # Head moved or PR closed: close the open check without a result.
  # Subshell: a lookup error must not stop the close below.
  set +e
  ( cmd_api_get "/repos/${repo}/pulls/${pr}" "$pr_json" )
  rc=$?
  set -e
  if [[ "$rc" -eq 0 ]]; then
    state=$(cmd_head_still --pr-json "$pr_json" --sha "$sha")
  else
    state=unknown
  fi
  if [[ "$state" == moved ]]; then
    printf 'Repository %s, pull request #%s, head %s.\n\nThe head changed or the pull request closed during the scan. No result is posted for this head.\n' \
      "${repo,,}" "$pr" "${sha:0:12}" >"$summary"
    cmd_check_update --repo "$repo" --id "$id" --conclusion cancelled \
      --title "Head moved; no result posted" --summary-file "$summary"
    return 0
  fi
  if [[ "$scan_result" == cancelled ]]; then
    printf 'Repository %s, pull request #%s, head %s.\n\nThe scan was cancelled.\n' "${repo,,}" "$pr" "${sha:0:12}" >"$summary"
    cmd_check_update --repo "$repo" --id "$id" --conclusion cancelled --title "Scan cancelled" --summary-file "$summary"
    return 0
  fi
  local ok=1
  [[ "$conclusion" =~ ^(success|failure)$ && "$title" =~ $TITLE_RE && -n "$summary_b64" ]] || ok=0
  if [[ "$ok" -eq 1 ]]; then
    printf '%s' "$summary_b64" | base64 -d >"$summary" 2>/dev/null || ok=0
  fi
  if [[ "$ok" -eq 1 ]] && ! python3 "$PY" log-scan "$summary" >&2; then
    ok=0
  fi
  # A pass needs a scan job that succeeded and a confirmed head.
  if [[ "$conclusion" == success && ( "$scan_result" != success || "$state" != same ) ]]; then
    ok=0
  fi
  if [[ "$ok" -ne 1 ]]; then
    printf 'Repository %s, pull request #%s, head %s.\n\nThe scan did not complete, so this head is not cleared.\n' \
      "${repo,,}" "$pr" "${sha:0:12}" >"$summary"
    conclusion=failure
    title="Scan did not complete"
  fi
  cmd_check_update --repo "$repo" --id "$id" --conclusion "$conclusion" --title "$title" --summary-file "$summary"
  rm -rf "$work"
}

cmd_reconcile() {
  local allowlist="" host="" app_id="" workflow="" ref="" max=30
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --allowlist) allowlist=${2:-}; shift 2 ;;
      --host-repo) host=${2:-}; shift 2 ;;
      --app-id) app_id=${2:-}; shift 2 ;;
      --workflow) workflow=${2:-}; shift 2 ;;
      --ref) ref=${2:-}; shift 2 ;;
      --max-dispatch) max=${2:-}; shift 2 ;;
      *) die "unknown argument" ;;
    esac
  done
  [[ -f "$allowlist" ]] || die "allowlist not found"
  valid_repo "$host" || die "bad host repo"
  [[ "$app_id" =~ ^[0-9]+$ ]] || die "bad app id"
  [[ "$workflow" =~ ^[A-Za-z0-9._-]+\.ya?ml$ ]] || die "bad workflow file name"
  [[ "$ref" =~ ^[A-Za-z0-9._/-]+$ ]] || die "bad ref"
  [[ "$max" =~ ^[0-9]+$ ]] || die "bad max"
  local dry_input mode
  if [[ "${LEAK_SCAN_LIVE:-}" == "true" ]]; then
    dry_input=false
    mode=live
  else
    dry_input=true
    mode=dry-run
  fi
  echo "[central-leak-scan] reconcile mode: ${mode}"
  local work line kind repo page n sha count=0 dispatched=0 name_q code
  work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/cls-reconcile.XXXXXX")
  name_q=$(jq -rn --arg v "$CHECK_NAME" '$v|@uri')
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%%#*}
    read -r kind repo _ <<<"$line" || true
    [[ "${kind:-}" == scan ]] || continue
    valid_repo "$repo" || die "allowlist entry is malformed"
    repo=${repo,,}
    for page in 1 2 3; do
      cmd_api_get "/repos/${repo}/pulls?state=open&per_page=100&page=${page}" "$work/pulls.json" || die "pull request listing failed"
      jq -r '.[] | [(.number|tostring), (.head.sha // "")] | @tsv' "$work/pulls.json" >"$work/pulls.tsv" \
        || die "pull request listing is malformed"
      while IFS=$'\t' read -r n sha; do
        [[ "$n" =~ $PR_RE && "$sha" =~ $SHA_RE ]] || continue
        count=$((count + 1))
        cmd_api_get "/repos/${repo}/commits/${sha}/check-runs?check_name=${name_q}&app_id=${app_id}&per_page=1" \
          "$work/checks.json" || die "check run lookup failed"
        if [[ "$(jq -r '.total_count // -1' "$work/checks.json")" != 0 ]]; then
          continue
        fi
        if (( dispatched >= max )); then
          echo "[central-leak-scan] reconcile: dispatch cap ${max} reached"
          break 3
        fi
        jq -n --arg ref "$ref" --arg repo "$repo" --arg pr "$n" --arg sha "$sha" --arg dry "$dry_input" \
          '{ref: $ref, inputs: {repo: $repo, pr_number: $pr, head_sha: $sha,
            dry_run: $dry, canary: "false", reconcile: "false"}}' >"$work/dispatch.json"
        code=$(curl_api POST "$API_URL/repos/${host}/actions/workflows/${workflow}/dispatches" \
          "$work/dispatch.out" GH_TOKEN "$work/dispatch.json") || die "dispatch failed"
        [[ "$code" == 204 || "$code" == 200 ]] || die "dispatch returned HTTP $code"
        dispatched=$((dispatched + 1))
        echo "[central-leak-scan] reconcile: dispatched ${repo} #${n}"
      done <"$work/pulls.tsv"
      [[ "$(jq 'length' "$work/pulls.json")" -lt 100 ]] && break
    done
  done <"$allowlist"
  rm -rf "$work"
  echo "[central-leak-scan] reconcile: ${count} open pull request(s) checked, ${dispatched} scan(s) started"
}

[[ $# -ge 1 ]] || die "missing subcommand"
sub=$1
shift
case "$sub" in
  validate) cmd_validate "$@" ;;
  api-get) cmd_api_get "$@" ;;
  pr-decide) cmd_pr_decide "$@" ;;
  default-branch) cmd_default_branch "$@" ;;
  head-still) cmd_head_still "$@" ;;
  rate-key) cmd_rate_key "$@" ;;
  list-rate-caches) cmd_list_rate_caches "$@" ;;
  rate-decide) cmd_rate_decide "$@" ;;
  fetch-tree) cmd_fetch_tree "$@" ;;
  scan-tree) cmd_scan_tree "$@" ;;
  check-create) cmd_check_create "$@" ;;
  check-update) cmd_check_update "$@" ;;
  report) cmd_report "$@" ;;
  open) cmd_open "$@" ;;
  close) cmd_close "$@" ;;
  reconcile) cmd_reconcile "$@" ;;
  *) die "unknown subcommand" ;;
esac
