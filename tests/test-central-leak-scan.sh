#!/usr/bin/env bash
# Tests for the central leak scan workflow helpers and the workflow file.
# Offline: the API is replaced by a fake curl. Synthetic patterns only.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLS="$ROOT/scripts/ci/central-leak-scan.sh"
PY="$ROOT/scripts/ci/central-leak-scan.py"
WF="$ROOT/.github/workflows/central-leak-scan.yml"
PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Synthetic values, assembled so this file does not hold them literally.
TOKEN_TEXT="CANARY""-LEAK-""0001"
PATTERN_LINE="canary-tag|${TOKEN_TEXT}|synthetic canary pattern"
FAKE_TOKEN="ghs_fake""TokenForTests0123456789abcdef"
SHA_A=$(printf 'a%.0s' $(seq 1 40))
SHA_B=$(printf 'b%.0s' $(seq 1 40))
home_prefix=/home
HOME_HIT="${home_prefix}/example/notes"

run() {
  local out=$1
  shift
  set +e
  "$@" >"$out" 2>"${out}.err"
  echo $? >"${out}.rc"
  set -e
}
rc_of() { cat "$1.rc"; }

# --- fake curl -------------------------------------------------------------
FAKEBIN="$TMP/fakebin"
mkdir -p "$FAKEBIN"
cat >"$FAKEBIN/curl" <<'FAKE'
#!/usr/bin/env bash
# Routes: lines "METHOD URL-SUBSTRING HTTP-CODE BODY-FILE [CURL-EXIT]".
method=GET out="" data="" url=""
args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
  case "${args[$i]}" in
    --request) method=${args[$((i + 1))]} ;;
    --output) out=${args[$((i + 1))]} ;;
    --data-binary) data=${args[$((i + 1))]#@} ;;
  esac
done
url=${args[$((${#args[@]} - 1))]}
config=$(cat)
if [[ "$*" == *"${FAKE_TOKEN_CHECK}"* ]]; then
  echo "TOKEN_IN_ARGV" >>"$FAKE_LOG"
fi
if [[ "$config" == *"Authorization: Bearer ${FAKE_TOKEN_CHECK}"* ]]; then
  tok=stdin
else
  tok=none
fi
n=$(($(wc -l <"$FAKE_LOG") + 1))
echo "$method $url token=$tok" >>"$FAKE_LOG"
if [[ -n "$data" ]]; then
  cp "$data" "$FAKE_DIR/body-$n.json"
  echo "BODY $FAKE_DIR/body-$n.json" >>"$FAKE_LOG"
fi
while read -r rm ru rc rb rexit; do
  [[ -z "${rm:-}" || "$rm" == \#* ]] && continue
  if [[ "$rm" == "$method" && "$url" == *"$ru"* ]]; then
    if [[ -n "${rexit:-}" && "$rexit" != 0 ]]; then
      exit "$rexit"
    fi
    if [[ "$rb" != "-" ]]; then cp "$rb" "$out"; else : >"$out"; fi
    printf '%s' "$rc"
    exit 0
  fi
done <"$FAKE_ROUTES"
: >"$out"
printf '404'
FAKE
chmod +x "$FAKEBIN/curl"
export FAKE_TOKEN_CHECK="$FAKE_TOKEN"

new_fake() {
  FAKE_DIR="$TMP/fake-$1"
  rm -rf "$FAKE_DIR"
  mkdir -p "$FAKE_DIR"
  FAKE_LOG="$FAKE_DIR/log"
  FAKE_ROUTES="$FAKE_DIR/routes"
  : >"$FAKE_LOG"
  : >"$FAKE_ROUTES"
  export FAKE_DIR FAKE_LOG FAKE_ROUTES
}
route() { echo "$*" >>"$FAKE_ROUTES"; }
with_fake() { env PATH="$FAKEBIN:$PATH" GH_TOKEN="$FAKE_TOKEN" CHECKS_TOKEN="$FAKE_TOKEN" RUNNER_TEMP="$TMP" "$@"; }

# --- validate ----------------------------------------------------------------
AL="$TMP/allow.txt"
printf '# test allowlist\nscan example-org/app\ncanary example-org/leak-scan-canary\n' >"$AL"
run "$TMP/v1" bash "$CLS" validate --repo Example-Org/App --pr 12 --sha "$SHA_A" --canary false --allowlist "$AL"
if [[ "$(rc_of "$TMP/v1")" == 0 ]] && grep -qx 'repo=example-org/app' "$TMP/v1" && grep -qx 'pr=12' "$TMP/v1"; then
  pass "validate accepts an allowlisted repo and lowercases it"
else
  fail "validate good: $(cat "$TMP/v1" "$TMP/v1.err")"
fi
bad_cases=(
  "--repo example-org/other --pr 1 --canary false"
  "--repo example-org/leak-scan-canary --pr 1 --canary false"
  "--repo example-org/app --pr 1 --canary true"
  "--repo example-org/app --pr 0 --canary false"
  "--repo example-org/app --pr 01 --canary false"
  "--repo example-org/app --pr 1x --canary false"
  "--repo example-org/app --pr 1 --sha ABC --canary false"
  "--repo example-org/app --pr 1 --sha ${SHA_A^^} --canary false"
  "--repo example-org/.. --pr 1 --canary false"
  "--repo example-org/app --pr 1 --canary yes"
)
for c in "${bad_cases[@]}"; do
  read -ra cargs <<<"$c"
  run "$TMP/vb" bash "$CLS" validate "${cargs[@]}" --allowlist "$AL"
  if [[ "$(rc_of "$TMP/vb")" == 2 ]]; then
    pass "validate rejects: $c"
  else
    fail "validate should reject: $c"
  fi
done
run "$TMP/vi" bash "$CLS" validate --repo 'example-org/app$(id)' --pr '1;id' --canary false --allowlist "$AL"
if [[ "$(rc_of "$TMP/vi")" == 2 ]]; then
  pass "validate rejects shell metacharacters"
else
  fail "validate metacharacters"
fi
run "$TMP/vc" bash "$CLS" validate --repo example-org/leak-scan-canary --pr 3 --canary true --allowlist "$AL"
if [[ "$(rc_of "$TMP/vc")" == 0 ]]; then
  pass "canary repo is accepted only in canary mode"
else
  fail "canary validate: $(cat "$TMP/vc.err")"
fi
real_list="$ROOT/scripts/ci/central-leak-scan-repos.txt"
run "$TMP/vr" bash "$CLS" validate --repo revealui-studio/leak-scan-canary --pr 1 --canary false --allowlist "$real_list"
if [[ "$(rc_of "$TMP/vr")" == 2 ]] && [[ "$(grep -c '^scan ' "$real_list" || true)" == 0 ]]; then
  pass "committed allowlist holds the canary only; no real-pattern scans yet"
else
  fail "committed allowlist content"
fi

# --- pr-decide ---------------------------------------------------------------
pr_json() {
  # number state head_sha head_repo changed labels_json
  jq -n --argjson n "$1" --arg s "$2" --arg h "$3" --arg hr "$4" --argjson c "$5" --argjson l "$6" \
    '{number: $n, state: $s, head: {sha: $h, repo: (if $hr == "" then null else {full_name: $hr} end)},
      base: {repo: {full_name: "Example-Org/App"}}, changed_files: $c, labels: $l}'
}
decide() {
  pr_json "$@" >"$TMP/pr.json"
  run "$TMP/d" bash "$CLS" pr-decide --pr-json "$TMP/pr.json" --repo example-org/app --pr "$1"
}
decide 5 open "$SHA_A" Example-Org/App 10 '[]'
grep -qx 'action=scan' "$TMP/d" && grep -qx "head_sha=$SHA_A" "$TMP/d" && pass "same-repo PR is scanned" || fail "same-repo: $(cat "$TMP/d")"
decide 5 closed "$SHA_A" Example-Org/App 10 '[]'
grep -qx 'action=skip' "$TMP/d" && pass "closed PR is skipped" || fail "closed: $(cat "$TMP/d")"
decide 5 open "$SHA_A" someone/app 10 '[]'
grep -qx 'action=hold' "$TMP/d" && pass "fork PR is held" || fail "fork: $(cat "$TMP/d")"
decide 5 open "$SHA_A" "" 10 '[]'
grep -qx 'action=hold' "$TMP/d" && pass "PR from a deleted fork is held" || fail "deleted fork: $(cat "$TMP/d")"
decide 5 open "$SHA_A" someone/app 10 '[{"name":"leak-scan-ok"}]'
grep -qx 'action=scan' "$TMP/d" && pass "labeled fork PR is scanned" || fail "labeled fork: $(cat "$TMP/d")"
decide 5 open "$SHA_A" Example-Org/App 3001 '[]'
grep -qx 'action=toolarge' "$TMP/d" && pass "over 3000 changed files fails as too large" || fail "toolarge: $(cat "$TMP/d")"
decide 5 open "$SHA_A" Example-Org/App 10 '[]'
pr_json 5 open "$SHA_A" Example-Org/App 10 '[]' >"$TMP/pr.json"
run "$TMP/d2" bash "$CLS" pr-decide --pr-json "$TMP/pr.json" --repo example-org/app --pr 6
[[ "$(rc_of "$TMP/d2")" == 2 ]] && pass "PR JSON for another number is refused" || fail "number mismatch"
run "$TMP/d3" bash "$CLS" pr-decide --pr-json "$TMP/pr.json" --repo example-org/other --pr 5
[[ "$(rc_of "$TMP/d3")" == 2 ]] && pass "PR JSON for another repository is refused" || fail "repo mismatch"
run "$TMP/d4" bash "$CLS" pr-decide --pr-json "$TMP/pr.json" --repo example-org/app --pr 5 --sha "$SHA_B"
grep -qx "head_sha=$SHA_A" "$TMP/d4" && grep -qx 'input_sha=stale' "$TMP/d4" \
  && pass "a stale dispatched sha is replaced by the API head" || fail "stale sha: $(cat "$TMP/d4")"
pr_json 5 open "not-a-sha" Example-Org/App 10 '[]' >"$TMP/pr.json"
run "$TMP/d5" bash "$CLS" pr-decide --pr-json "$TMP/pr.json" --repo example-org/app --pr 5
[[ "$(rc_of "$TMP/d5")" == 2 ]] && pass "malformed API head sha fails closed" || fail "bad api sha"

# --- head-still and default-branch ------------------------------------------
pr_json 5 open "$SHA_A" Example-Org/App 1 '[]' >"$TMP/pr.json"
[[ "$(bash "$CLS" head-still --pr-json "$TMP/pr.json" --sha "$SHA_A")" == same ]] \
  && [[ "$(bash "$CLS" head-still --pr-json "$TMP/pr.json" --sha "$SHA_B")" == moved ]] \
  && pass "head-still detects a moved head" || fail "head-still"
pr_json 5 closed "$SHA_A" Example-Org/App 1 '[]' >"$TMP/pr.json"
[[ "$(bash "$CLS" head-still --pr-json "$TMP/pr.json" --sha "$SHA_A")" == moved ]] \
  && pass "a closed PR counts as moved" || fail "head-still closed"
echo '{"default_branch":"test"}' >"$TMP/repo.json"
echo '{"default_branch":"a;b"}' >"$TMP/repo-bad.json"
echo '{"default_branch":"x/../y"}' >"$TMP/repo-bad2.json"
run "$TMP/db1" bash "$CLS" default-branch --repo-json "$TMP/repo.json"
run "$TMP/db2" bash "$CLS" default-branch --repo-json "$TMP/repo-bad.json"
run "$TMP/db3" bash "$CLS" default-branch --repo-json "$TMP/repo-bad2.json"
[[ "$(cat "$TMP/db1")" == test && "$(rc_of "$TMP/db2")" == 2 && "$(rc_of "$TMP/db3")" == 2 ]] \
  && pass "default branch names are validated" || fail "default-branch"

# --- rate limit from the cache listing --------------------------------------
now_iso() { date -u -d "@$1" +%Y-%m-%dT%H:%M:%S.000Z; }
NOW=$(date +%s)
cache_entries() {
  # args: lines of "ref pr sha age_seconds"
  local first=1
  printf '{"actions_caches":['
  while read -r ref pr sha age; do
    [[ -z "${ref:-}" ]] && continue
    [[ $first -eq 1 ]] || printf ','
    first=0
    printf '{"ref":"%s","key":"central-leak-scan-rl-v1/example-org/app/pr%s/%s/%s-1","created_at":"%s"}' \
      "$ref" "$pr" "$sha" "$RANDOM" "$(now_iso $((NOW - age)))"
  done
  printf ']}\n'
}
KEY=$(bash "$CLS" rate-key --repo Example-Org/App --pr 7 --sha "$SHA_A" --run-id 99 --attempt 2)
[[ "$KEY" == "central-leak-scan-rl-v1/example-org/app/pr7/$SHA_A/99-2" ]] && pass "rate key format" || fail "rate key: $KEY"
{
  for i in 1 2 3 4 5 6; do echo "refs/heads/test 7 $(printf '%040d' "$i") 60"; done
} | cache_entries >"$TMP/c1.json"
run "$TMP/r1" bash "$CLS" rate-decide --caches-json "$TMP/c1.json" --repo example-org/app --pr 7 --sha "$SHA_A" \
  --ref refs/heads/test --state-dir "$TMP/rs1"
grep -qx 'decision=deny' "$TMP/r1" && pass "seventh scan of a PR in the window is denied" || fail "deny: $(cat "$TMP/r1" "$TMP/r1.err")"
run "$TMP/r2" bash "$CLS" rate-decide --caches-json "$TMP/c1.json" --repo example-org/app --pr 7 \
  --sha "$(printf '%040d' 3)" --ref refs/heads/test --state-dir "$TMP/rs2"
grep -qx 'decision=repeat' "$TMP/r2" && pass "same head re-run is admitted as a repeat" || fail "repeat: $(cat "$TMP/r2")"
{
  for i in 1 2 3 4 5 6 7 8; do echo "refs/pull/9/merge 7 $(printf '%040d' "$i") 60"; done
  for i in 1 2 3 4 5 6 7 8; do echo "refs/heads/test 7 $(printf '%040d' "$i") 7200"; done
} | cache_entries >"$TMP/c2.json"
run "$TMP/r3" bash "$CLS" rate-decide --caches-json "$TMP/c2.json" --repo example-org/app --pr 7 --sha "$SHA_A" \
  --ref refs/heads/test --state-dir "$TMP/rs3"
grep -qx 'decision=admit' "$TMP/r3" && pass "entries from PR refs and outside the window do not count" \
  || fail "ignore untrusted: $(cat "$TMP/r3" "$TMP/r3.err")"
{
  for i in $(seq 1 60); do echo "refs/heads/test $((100 + i)) $(printf '%040d' "$i") 30"; done
} | cache_entries >"$TMP/c3.json"
run "$TMP/r4" bash "$CLS" rate-decide --caches-json "$TMP/c3.json" --repo example-org/app --pr 7 --sha "$SHA_A" \
  --ref refs/heads/test --state-dir "$TMP/rs4"
grep -qx 'decision=deny-repo' "$TMP/r4" && pass "per-repository cap applies across PRs" || fail "deny-repo: $(cat "$TMP/r4")"
echo 'not json' >"$TMP/c4.json"
run "$TMP/r5" bash "$CLS" rate-decide --caches-json "$TMP/c4.json" --repo example-org/app --pr 7 --sha "$SHA_A" \
  --ref refs/heads/test --state-dir "$TMP/rs5"
[[ "$(rc_of "$TMP/r5")" == 2 ]] && pass "a malformed cache listing fails closed" || fail "bad listing"

# --- end-to-end fetch, scan and report with a fake API -----------------------
make_tree() {
  # make_tree NAME: builds $TMP/trees/NAME/example-org-app-aaaaaaa
  local d="$TMP/trees/$1/example-org-app-aaaaaaa"
  rm -rf "$TMP/trees/$1"
  mkdir -p "$d"
  echo "$d"
}
pack_tree() {
  tar -C "$TMP/trees/$1" -czf "$TMP/trees/$1.tar.gz" .
}
setup_api() {
  # setup_api TREE [LEAKIGNORE_TEXT]
  new_fake "$1"
  route GET "/tarball/$SHA_A" 200 "$TMP/trees/$1.tar.gz"
  if [[ -n "${2:-}" ]]; then
    jq -n --arg c "$(printf '%s\n' "$2" | base64 -w0)" --argjson s "${#2}" \
      '{type: "file", encoding: "base64", size: $s, content: $c}' >"$FAKE_DIR/leakignore.json"
    route GET "/contents/.leakignore" 200 "$FAKE_DIR/leakignore.json"
  else
    route GET "/contents/.leakignore" 404 -
  fi
}
scan_case() {
  # scan_case TREE PATTERNS -> work dir in $TMP/work-TREE
  local w="$TMP/work-$1"
  rm -rf "$w"
  mkdir -p "$w"
  set +e
  with_fake bash "$CLS" fetch-tree --repo example-org/app --sha "$SHA_A" --default-branch test --work "$w" \
    >"$w/fetch.out" 2>&1
  with_fake env PRIVATE_LEAK_PATTERNS="$2" bash "$CLS" scan-tree --work "$w" >"$w/scan.out" 2>&1
  echo $? >"$w/scan.rc"
  with_fake env GITHUB_STEP_SUMMARY="$w/step-summary" bash "$CLS" report --work "$w" --repo example-org/app \
    --pr 5 --sha "$SHA_A" --out "$w/gh-output" >"$w/report.out" 2>&1
  echo $? >"$w/report.rc"
  set -e
  echo "$w"
}
out_val() { grep "^$2=" "$1/gh-output" | head -1 | cut -d= -f2-; }
summary_of() { out_val "$1" summary_b64 | base64 -d; }

# Canary hit: path only, no token, no line number, no tag.
d=$(make_tree canary)
mkdir -p "$d/docs"
printf 'intro\nthe value %s here\n' "$TOKEN_TEXT" >"$d/docs/canary.txt"
printf 'clean\n' >"$d/README.md"
printf 'docs/canary.txt canary-tag\n' >"$d/.leakignore"
pack_tree canary
setup_api canary
w=$(scan_case canary "$PATTERN_LINE")
s=$(summary_of "$w")
if [[ "$(out_val "$w" conclusion)" == failure ]] && grep -qx -- '- `docs/canary.txt`' <<<"$s" \
  && ! grep -rqF "$TOKEN_TEXT" "$w/gh-output" "$w/report.out" "$w/step-summary" \
  && ! grep -q 'canary-tag' <<<"$s" && ! grep -qE 'canary\.txt`?:[0-9]' <<<"$s"; then
  pass "canary hit is reported as a bare path with no token, tag or line"
else
  fail "canary path-only: $(cat "$w/report.out") summary=$s"
fi
grep -q 'token=stdin' "$FAKE_LOG" && ! grep -q TOKEN_IN_ARGV "$FAKE_LOG" \
  && pass "API token goes to curl on stdin, never in argv" || fail "token handling: $(cat "$FAKE_LOG")"
pass_if_pr_ignore=$(grep -c 'docs/canary.txt' <<<"$s" || true)
[[ "$pass_if_pr_ignore" -ge 1 ]] && pass "the PR's own .leakignore cannot allowlist a hit" || fail "pr leakignore honored"
if grep -q '^::stop-commands::' "$w/report.out" && grep -qE '^::[0-9a-f]{32}::$' "$w/report.out"; then
  pass "printed summary is wrapped in stop-commands"
else
  fail "stop-commands: $(cat "$w/report.out")"
fi

# Default-branch allowlist suppresses a public hit; the PR copy does not.
d=$(make_tree allow)
printf '%s\n' "$HOME_HIT" >"$d/notes.md"
pack_tree allow
setup_api allow "notes.md abs-home-path"
w=$(scan_case allow "$PATTERN_LINE")
[[ "$(out_val "$w" conclusion)" == success ]] && pass "default-branch .leakignore is applied" \
  || fail "default-branch allowlist: $(summary_of "$w")"
setup_api allow
w=$(scan_case allow "$PATTERN_LINE")
s=$(summary_of "$w")
[[ "$(out_val "$w" conclusion)" == failure ]] && grep -q '`notes.md` line 1 (abs-home-path)' <<<"$s" \
  && pass "public hit shows path, line and public tag only" || fail "public hit: $s"

# Empty pattern secret fails closed with exit 2.
w=$(scan_case allow "")
[[ "$(cat "$w/scan.rc")" == 2 && "$(out_val "$w" title)" == "Leak patterns unavailable; scan not run" ]] \
  && pass "empty pattern secret fails closed (exit 2)" || fail "empty secret: rc=$(cat "$w/scan.rc") $(cat "$w/gh-output")"
w=$(scan_case allow $'  \n ')
[[ "$(cat "$w/scan.rc")" == 2 ]] && pass "whitespace-only pattern secret fails closed" || fail "blank secret"

# Symlink in the archive.
d=$(make_tree symlink)
ln -s /etc/hostname "$d/link"
pack_tree symlink
setup_api symlink
w=$(scan_case symlink "$PATTERN_LINE")
[[ "$(out_val "$w" title)" == "Too large or unsafe to scan centrally" ]] && pass "symlink in the tree fails as unsafe" \
  || fail "symlink: $(cat "$w/gh-output")"

# Oversize download (curl exit 63).
new_fake big
route GET "/tarball/$SHA_A" 200 - 63
w="$TMP/work-big"
rm -rf "$w"
mkdir -p "$w"
with_fake bash "$CLS" fetch-tree --repo example-org/app --sha "$SHA_A" --default-branch test --work "$w" >/dev/null 2>&1 || true
with_fake bash "$CLS" report --work "$w" --repo example-org/app --pr 5 --sha "$SHA_A" --out "$w/gh-output" >/dev/null 2>&1 || true
[[ "$(out_val "$w" title)" == "Too large or unsafe to scan centrally" && "$(cat "$w/status/fetch.reason")" == too-large ]] \
  && pass "oversize tarball fails as too large" || fail "oversize: $(cat "$w/gh-output" 2>/dev/null)"

# Tracked archive, NUL-byte file, excluded-name hiding places.
d=$(make_tree hide)
mkdir -p "$d/dist" "$d/node_modules/x" "$d/scripts" "$d/lib"
printf 'x %s\n' "$TOKEN_TEXT" >"$d/dist/bundle.txt"
printf 'x %s\n' "$TOKEN_TEXT" >"$d/node_modules/x/index.js"
printf 'x %s\n' "$TOKEN_TEXT" >"$d/lib/check-no-private-leaks.sh"
printf 'a\0b %s\n' "$TOKEN_TEXT" >"$d/lib/data.txt"
printf 'binary' | gzip >"$d/old.tar.gz"
pack_tree hide
setup_api hide
w=$(scan_case hide "$PATTERN_LINE")
s=$(summary_of "$w")
ok=1
for p in dist/bundle.txt node_modules/x/index.js lib/check-no-private-leaks.sh; do
  grep -qx -- "- \`$p\`" <<<"$s" || ok=0
done
grep -q '`lib/data.txt` (binary)' <<<"$s" || ok=0
grep -q '`old.tar.gz` (archive)' <<<"$s" || ok=0
[[ "$ok" -eq 1 ]] && pass "dist/, node_modules/, scanner-named files, NUL files and archives cannot hide a leak" \
  || fail "hiding places: $s"

# The real scanner copy at its usual path: public self-hits are exempt,
# a private hit inside it is not.
d=$(make_tree selfcopy)
mkdir -p "$d/scripts"
cp "$ROOT/scripts/check-no-private-leaks.sh" "$d/scripts/check-no-private-leaks.sh"
pack_tree selfcopy
setup_api selfcopy
w=$(scan_case selfcopy "$PATTERN_LINE")
[[ "$(out_val "$w" conclusion)" == success ]] && pass "scanner copy passes through the central @public entry" \
  || fail "scanner copy: $(summary_of "$w")"
printf '# %s\n' "$TOKEN_TEXT" >>"$d/scripts/check-no-private-leaks.sh"
pack_tree selfcopy
setup_api selfcopy
w=$(scan_case selfcopy "$PATTERN_LINE")
grep -qx -- '- `scripts/check-no-private-leaks.sh`' <<<"$(summary_of "$w")" \
  && pass "@public never hides a private-pattern hit" || fail "@public secret: $(summary_of "$w")"

# A file name that matches a private pattern: no paths are listed at all.
d=$(make_tree name)
printf 'clean\n' >"$d/${TOKEN_TEXT}.md"
printf '%s\n' "$HOME_HIT" >"$d/other.md"
pack_tree name
setup_api name
w=$(scan_case name "$PATTERN_LINE")
s=$(summary_of "$w")
if [[ "$(out_val "$w" conclusion)" == failure ]] && ! grep -qF "$TOKEN_TEXT" <<<"$s" && ! grep -q 'other.md' <<<"$s" \
  && grep -q 'no paths are listed' <<<"$s" && ! grep -rqF "$TOKEN_TEXT" "$w/gh-output" "$w/report.out"; then
  pass "a private pattern in a file name suppresses every path"
else
  fail "name hit: $s"
fi

# Clean tree passes.
d=$(make_tree clean)
printf 'hello\n' >"$d/README.md"
pack_tree clean
setup_api clean
w=$(scan_case clean "$PATTERN_LINE")
[[ "$(out_val "$w" conclusion)" == success && "$(cat "$w/scan.rc")" == 0 ]] && pass "clean tree passes" \
  || fail "clean: $(cat "$w/gh-output")"

# --- log-scan ------------------------------------------------------------------
printf 'Head x.\n\n### Private pattern hits (path only)\n- `a.txt`\n' >"$TMP/ls-ok.md"
printf '### Private pattern hits (path only)\n- `a.txt` line 3\n' >"$TMP/ls-line.md"
printf '### Private pattern hits (path only)\n- `a.txt` 1a2b3c4d\n' >"$TMP/ls-id.md"
printf 'id %s\n' "$SHA_A" >"$TMP/ls-sha.md"
printf '::error::x\n' >"$TMP/ls-cmd.md"
printf 'x %s\n' "$TOKEN_TEXT" >"$TMP/ls-tok.md"
python3 "$PY" log-scan "$TMP/ls-ok.md" >/dev/null 2>&1 && pass "log-scan accepts a bare path" || fail "log-scan ok"
for f in line id sha cmd tok; do
  if python3 "$PY" log-scan "$TMP/ls-$f.md" >/dev/null 2>&1; then
    fail "log-scan should reject $f"
  else
    pass "log-scan rejects $f"
  fi
done

# --- check run open and close ------------------------------------------------
new_fake checks
echo '{"id": 4242}' >"$FAKE_DIR/created.json"
echo '{}' >"$FAKE_DIR/ok.json"
pr_json 5 open "$SHA_A" Example-Org/App 1 '[]' >"$FAKE_DIR/pr-same.json"
pr_json 5 open "$SHA_B" Example-Org/App 1 '[]' >"$FAKE_DIR/pr-moved.json"
route POST "/repos/example-org/app/check-runs" 201 "$FAKE_DIR/created.json"
route PATCH "/repos/example-org/app/check-runs/4242" 200 "$FAKE_DIR/ok.json"
route GET "/repos/example-org/app/pulls/5" 200 "$FAKE_DIR/pr-same.json"
with_fake bash "$CLS" open --repo example-org/app --pr 5 --sha "$SHA_A" --action scan --out "$TMP/open.out" >/dev/null
body=$(grep '^BODY' "$FAKE_LOG" | tail -1 | cut -d' ' -f2)
if grep -qx 'check_run_id=4242' "$TMP/open.out" && [[ "$(jq -r '.status' "$body")" == in_progress ]] \
  && [[ "$(jq -r '.name' "$body")" == "Central private leak scan" ]] && [[ "$(jq -r '.head_sha' "$body")" == "$SHA_A" ]]; then
  pass "scan opens an in-progress check run first"
else
  fail "open scan: $(cat "$TMP/open.out")"
fi
with_fake bash "$CLS" open --repo example-org/app --pr 5 --sha "$SHA_A" --action hold --out "$TMP/open2.out" >/dev/null
body=$(grep '^BODY' "$FAKE_LOG" | tail -1 | cut -d' ' -f2)
[[ "$(jq -r '.conclusion' "$body")" == failure && "$(jq -r '.output.title' "$body")" == "Held: awaiting maintainer label leak-scan-ok" ]] \
  && pass "held fork PR gets a failed check with the label instruction" || fail "hold check"
summary_ok=$(printf 'Repository x.\n\nClean.\n' | base64 -w0)
close_case() {
  with_fake bash "$CLS" close --repo example-org/app --pr 5 --sha "$SHA_A" --id 4242 --scan-result "$1" \
    --conclusion "$2" --title "$3" --summary-b64 "$4" >/dev/null 2>&1
  body=$(grep '^BODY' "$FAKE_LOG" | tail -1 | cut -d' ' -f2)
}
close_case success success "No private leaks found" "$summary_ok"
[[ "$(jq -r '.conclusion' "$body")" == success ]] && pass "same head closes with the scan result" || fail "close success"
close_case failure success "No private leaks found" "$summary_ok"
[[ "$(jq -r '.conclusion' "$body")" == failure && "$(jq -r '.output.title' "$body")" == "Scan did not complete" ]] \
  && pass "success is never posted when the scan job failed" || fail "close guard"
close_case cancelled "" "" ""
[[ "$(jq -r '.conclusion' "$body")" == cancelled ]] && pass "cancelled scan closes as cancelled" || fail "close cancelled"
close_case success success "No private leaks found" "$(printf 'x %s\n' "$TOKEN_TEXT" | base64 -w0)"
[[ "$(jq -r '.conclusion' "$body")" == failure ]] && ! grep -qF "$TOKEN_TEXT" "$body" \
  && pass "a summary holding the canary token is withheld" || fail "close withheld"
sed -i "s#pr-same.json#pr-moved.json#" "$FAKE_ROUTES"
close_case success success "No private leaks found" "$summary_ok"
if [[ "$(jq -r '.conclusion' "$body")" == cancelled && "$(jq -r '.output.title' "$body")" == "Head moved; no result posted" ]]; then
  pass "head moved mid-scan: no result is posted for the old head"
else
  fail "head moved: $(cat "$body")"
fi
! grep -q TOKEN_IN_ARGV "$FAKE_LOG" && pass "checks token never appears in argv" || fail "checks token argv"

# --- reconcile -------------------------------------------------------------------
new_fake reconcile
jq -n --arg a "$SHA_A" --arg b "$SHA_B" '[{number: 1, head: {sha: $a}}, {number: 2, head: {sha: $b}}]' >"$FAKE_DIR/pulls.json"
echo '{"total_count": 1}' >"$FAKE_DIR/has.json"
echo '{"total_count": 0}' >"$FAKE_DIR/none.json"
route GET "/repos/example-org/app/pulls?state=open" 200 "$FAKE_DIR/pulls.json"
route GET "/commits/$SHA_A/check-runs" 200 "$FAKE_DIR/has.json"
route GET "/commits/$SHA_B/check-runs" 200 "$FAKE_DIR/none.json"
route POST "/actions/workflows/central-leak-scan.yml/dispatches" 204 -
with_fake env -u LEAK_SCAN_LIVE bash "$CLS" reconcile --allowlist "$AL" --host-repo revealui-studio/revkit --app-id 6047486 \
  --workflow central-leak-scan.yml --ref test >"$TMP/rec.out" 2>&1
body=$(grep '^BODY' "$FAKE_LOG" | tail -1 | cut -d' ' -f2)
if [[ "$(grep -c '^POST' "$FAKE_LOG")" == 1 && "$(jq -r '.inputs.pr_number' "$body")" == 2 ]] \
  && [[ "$(jq -r '.inputs.dry_run' "$body")" == true && "$(jq -r '.ref' "$body")" == test ]] \
  && grep -q 'app_id=6047486' "$FAKE_LOG" && grep -q 'reconcile mode: dry-run' "$TMP/rec.out"; then
  pass "reconcile dispatches only heads with no publisher check"
else
  fail "reconcile: $(cat "$TMP/rec.out") $(cat "$FAKE_LOG")"
fi
new_fake reconcile2
with_fake env -u LEAK_SCAN_LIVE bash "$CLS" reconcile --allowlist "$ROOT/scripts/ci/central-leak-scan-repos.txt" --host-repo revealui-studio/revkit \
  --app-id 6047486 --workflow central-leak-scan.yml --ref test >/dev/null 2>&1
[[ ! -s "$FAKE_LOG" ]] && pass "reconcile never scans the canary with real patterns" || fail "reconcile canary"

# Fail closed: only the exact string "true" starts a live dispatch.
reconcile_live_case() {
  local tag=$1 expected_dry=$2 expected_mode=$3
  shift 3
  new_fake "rec-live-$tag"
  jq -n --arg a "$SHA_A" --arg b "$SHA_B" '[{number: 1, head: {sha: $a}}, {number: 2, head: {sha: $b}}]' >"$FAKE_DIR/pulls.json"
  echo '{"total_count": 1}' >"$FAKE_DIR/has.json"
  echo '{"total_count": 0}' >"$FAKE_DIR/none.json"
  route GET "/repos/example-org/app/pulls?state=open" 200 "$FAKE_DIR/pulls.json"
  route GET "/commits/$SHA_A/check-runs" 200 "$FAKE_DIR/has.json"
  route GET "/commits/$SHA_B/check-runs" 200 "$FAKE_DIR/none.json"
  route POST "/actions/workflows/central-leak-scan.yml/dispatches" 204 -
  with_fake env "$@" bash "$CLS" reconcile --allowlist "$AL" --host-repo revealui-studio/revkit --app-id 6047486 \
    --workflow central-leak-scan.yml --ref test >"$TMP/rec-live-$tag.out" 2>&1
  body=$(grep '^BODY' "$FAKE_LOG" | tail -1 | cut -d' ' -f2)
  if [[ "$(jq -r '.inputs.dry_run' "$body")" == "$expected_dry" ]] \
    && grep -q "reconcile mode: ${expected_mode}" "$TMP/rec-live-$tag.out"; then
    pass "reconcile LEAK_SCAN_LIVE=$tag dispatches dry_run ${expected_dry}"
  else
    fail "reconcile LEAK_SCAN_LIVE=$tag: out=$(cat "$TMP/rec-live-$tag.out") body=$(cat "$body")"
  fi
}
reconcile_live_case unset true dry-run -u LEAK_SCAN_LIVE
reconcile_live_case empty true dry-run LEAK_SCAN_LIVE=
reconcile_live_case false true dry-run LEAK_SCAN_LIVE=false
reconcile_live_case TRUE true dry-run LEAK_SCAN_LIVE=TRUE
reconcile_live_case 1 true dry-run LEAK_SCAN_LIVE=1
reconcile_live_case true false live LEAK_SCAN_LIVE=true

# --- workflow file static checks ------------------------------------------------
python3 - "$WF" <<'PYWF' >"$TMP/wf.out" 2>&1 && pass "workflow static checks" || fail "workflow static checks: $(cat "$TMP/wf.out")"
import re, sys
text = open(sys.argv[1], encoding="utf-8").read()
lines = text.splitlines()
errors = []
if re.search(r"^\s*(pull_request|pull_request_target|push|workflow_run|issue_comment)\s*:", text, re.M):
    errors.append("forbidden trigger")
crons = re.findall(r"cron:\s*\"([^\"]+)\"", text)
if len(crons) != 1 or not re.fullmatch(r"\d+ \d+ \* \* \*", crons[0]):
    errors.append("schedule must be one daily cron")
top = re.search(r"^permissions:\n((?:  .*\n)+)", text, re.M)
if not top or top.group(1).strip() != "contents: read":
    errors.append("top-level permissions must be contents: read only")
for m in re.finditer(r"uses:\s*([^\s#]+)", text):
    ref = m.group(1)
    if not re.search(r"@[0-9a-f]{40}$", ref):
        errors.append("unpinned action " + ref)
# No expression inside a run block.
in_run, run_indent = False, 0
for ln in lines:
    stripped = ln.lstrip()
    indent = len(ln) - len(stripped)
    if in_run:
        if stripped and indent <= run_indent:
            in_run = False
        elif "${{" in ln:
            errors.append("expression inside run: " + ln.strip())
    if re.match(r"\s*(- )?run:", ln):
        if "${{" in ln:
            errors.append("expression inside run: " + ln.strip())
        in_run = ln.rstrip().endswith("|") or ln.rstrip().endswith(">")
        run_indent = indent
if re.search(r"set -x|set -o xtrace|bash -x", text):
    errors.append("shell tracing")
if text.count("secrets.PRIVATE_LEAK_PATTERNS }}") != 1:
    errors.append("real pattern secret must appear exactly once")
if text.count("secrets.PRIVATE_LEAK_PATTERNS_CANARY }}") != 1:
    errors.append("canary pattern secret must appear exactly once")
# Split jobs and check where secrets and environments live.
jobs = re.split(r"^  ([a-z-]+):\n", text.split("\njobs:\n", 1)[1], flags=re.M)
jobmap = dict(zip(jobs[1::2], jobs[2::2]))
for name, body in jobmap.items():
    has_real = "secrets.PRIVATE_LEAK_PATTERNS }}" in body
    has_canary = "secrets.PRIVATE_LEAK_PATTERNS_CANARY" in body
    has_key = "LEAK_SCAN_PUBLISHER_PRIVATE_KEY" in body
    if has_real and has_canary:
        errors.append(name + " holds both pattern secrets")
    if (has_real or has_canary) and (has_key or "actions: write" in body or "checks: write" in body):
        errors.append(name + " holds a pattern secret and a write credential")
    if has_key and "environment: leak-scan-publisher" not in body:
        errors.append(name + " uses the publisher key outside its environment")
    if has_canary and "environment: leak-scan-canary" not in body:
        errors.append(name + " uses the canary secret outside its environment")
    if has_real and "environment:" in body:
        errors.append(name + " real scan should not need an environment")
    if "permission-checks: write" in body and "environment: leak-scan-publisher" not in body:
        errors.append(name + " mints a checks token outside the publisher environment")
for name in ("scan", "scan-canary"):
    body = jobmap.get(name, "")
    steps = body.split("\n      - ")
    for st in steps:
        if "PRIVATE_LEAK_PATTERNS" in st and "scan-tree" not in st:
            errors.append(name + ": pattern secret outside the scan step")
if not re.search(r"dry_run:\n(?:\s+.*\n)*?\s+default: true", text):
    errors.append("dry_run must default to true")
if "vars.LEAK_SCAN_LIVE" not in jobmap.get("reconcile", ""):
    errors.append("reconcile must pass LEAK_SCAN_LIVE from the repo variable")
for name in ("open-check", "close-check"):
    if "!inputs.dry_run" not in jobmap.get(name, ""):
        errors.append(name + " must not run in dry_run")
if "\u2014" in text:
    errors.append("em dash")
if errors:
    print("\n".join(errors))
    sys.exit(1)
PYWF

# No em dash in any file this change adds.
if grep -rl $'\u2014' "$CLS" "$PY" "$WF" "$ROOT/scripts/ci/central-leak-scan-repos.txt" \
  "$ROOT/scripts/ci/central-leak-scan.leakignore" "${BASH_SOURCE[0]}" >/dev/null 2>&1; then
  fail "em dash found"
else
  pass "no em dash in the new files"
fi

echo "=== test-central-leak-scan.sh: $PASS passed, $FAIL failed ==="
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
