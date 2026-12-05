#!/usr/bin/env bash
# LEAK_REPORT=paths and untrusted-tree allowlist behavior.
# Uses synthetic patterns only. Never prints a real secret.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCAN="$ROOT/scripts/check-no-private-leaks.sh"
PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# Assembled so this tracked file does not itself contain the probe token
# or a home-path leak as a contiguous literal.
probe_a=probe-token-
probe_b=does-not-belong-in-git
PROBE="${probe_a}${probe_b}"
SECRET_LINE="probe-tag|${PROBE}|synthetic probe pattern for tests"

home_prefix=/home
home_user=example
HOME_PATH="${home_prefix}/${home_user}/secret"

run_scan() {
  local out_file=$1
  shift
  set +e
  "$@" >"$out_file" 2>&1
  echo $? >"${out_file}.rc"
  set -e
}

# --- invalid LEAK_REPORT exits 2 ---
run_scan "$TMP/bad-mode.txt" env LEAK_REPORT=ids PRIVATE_LEAK_ALLOW_EMPTY=1 \
  bash "$SCAN" "$TMP"
if [[ "$(cat "$TMP/bad-mode.txt.rc")" == "2" ]] && grep -q 'LEAK_REPORT must be empty or paths' "$TMP/bad-mode.txt"; then
  pass "invalid LEAK_REPORT exits 2"
else
  fail "invalid LEAK_REPORT: rc=$(cat "$TMP/bad-mode.txt.rc") out=$(cat "$TMP/bad-mode.txt")"
fi

# --- secret hit: path only ---
mkdir -p "$TMP/secret-tree"
printf '%s\n' "$PROBE" > "$TMP/secret-tree/note.txt"
run_scan "$TMP/secret-hit.txt" env \
  GITHUB_ACTIONS=true \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/secret-tree" \
  PRIVATE_LEAK_PATTERNS="$SECRET_LINE" \
  bash "$SCAN" "$TMP/secret-tree"
rc=$(cat "$TMP/secret-hit.txt.rc")
out=$(cat "$TMP/secret-hit.txt")
if [[ "$rc" != "1" ]]; then
  fail "secret hit expected exit 1, got $rc out=$out"
else
  ok=1
  echo "$out" | grep -q '^\[LEAK\] note.txt$' || ok=0
  echo "$out" | grep -q '1 secret path' || ok=0
  # No tag, no line, no probe token, no hash-like id next to the path.
  if echo "$out" | grep -q 'probe-tag'; then ok=0; fi
  if echo "$out" | grep -q -F "$PROBE"; then ok=0; fi
  if echo "$out" | grep -q 'note.txt:'; then ok=0; fi
  if echo "$out" | grep -qiE 'sha256|hash id'; then ok=0; fi
  if [[ "$ok" -eq 1 ]]; then
    pass "secret hit is path only"
  else
    fail "secret hit leaked detail: $out"
  fi
fi

# --- two hits in one file still print the path once ---
printf '%s\n%s\n' "$PROBE" "$PROBE" > "$TMP/secret-tree/note.txt"
run_scan "$TMP/secret-dedup.txt" env \
  GITHUB_ACTIONS=true \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/secret-tree" \
  PRIVATE_LEAK_PATTERNS="$SECRET_LINE" \
  bash "$SCAN" "$TMP/secret-tree"
if [[ "$(grep -c '^\[LEAK\] note.txt$' "$TMP/secret-dedup.txt" || true)" == "1" ]]; then
  pass "secret path is printed once per file"
else
  fail "secret path dedup failed: $(cat "$TMP/secret-dedup.txt")"
fi

# --- public hit: path, line, public tag, no matched text ---
mkdir -p "$TMP/public-tree"
printf '%s\n' "$HOME_PATH" > "$TMP/public-tree/home.txt"
run_scan "$TMP/public-hit.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/public-tree" \
  bash "$SCAN" "$TMP/public-tree"
rc=$(cat "$TMP/public-hit.txt.rc")
out=$(cat "$TMP/public-hit.txt")
if [[ "$rc" != "1" ]]; then
  fail "public hit expected exit 1, got $rc out=$out"
else
  ok=1
  echo "$out" | grep -q '^\[LEAK:abs-home-path\] home.txt:1$' || ok=0
  echo "$out" | grep -q '1 public hit' || ok=0
  if echo "$out" | grep -q -F "$HOME_PATH"; then ok=0; fi
  if echo "$out" | grep -q ' → '; then ok=0; fi
  if [[ "$ok" -eq 1 ]]; then
    pass "public hit is path, line and tag only"
  else
    fail "public hit had wrong detail: $out"
  fi
fi

# --- clean tree exits 0 ---
mkdir -p "$TMP/clean-tree"
printf 'hello world\n' > "$TMP/clean-tree/ok.txt"
run_scan "$TMP/clean.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/clean-tree" \
  bash "$SCAN" "$TMP/clean-tree"
if [[ "$(cat "$TMP/clean.txt.rc")" == "0" ]] && grep -q '\[leak-check\] OK' "$TMP/clean.txt"; then
  pass "clean tree exits 0"
else
  fail "clean tree: rc=$(cat "$TMP/clean.txt.rc") out=$(cat "$TMP/clean.txt")"
fi

# --- untrusted .leakignore in the scanned tree is ignored ---
mkdir -p "$TMP/ignore-tree"
printf '%s\n' "$HOME_PATH" > "$TMP/ignore-tree/home.txt"
printf 'home.txt abs-home-path\n' > "$TMP/ignore-tree/.leakignore"
run_scan "$TMP/untrusted-ignore.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/ignore-tree" \
  bash "$SCAN" "$TMP/ignore-tree"
if [[ "$(cat "$TMP/untrusted-ignore.txt.rc")" == "1" ]] && grep -q 'home.txt:1' "$TMP/untrusted-ignore.txt"; then
  pass "untrusted .leakignore does not suppress a hit"
else
  fail "untrusted ignore: rc=$(cat "$TMP/untrusted-ignore.txt.rc") out=$(cat "$TMP/untrusted-ignore.txt")"
fi

# --- trusted LEAK_IGNORE_FILE still suppresses ---
printf 'home.txt abs-home-path\n' > "$TMP/trusted.leakignore"
run_scan "$TMP/trusted-ignore.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_IGNORE_FILE="$TMP/trusted.leakignore" \
  LEAK_SCAN_ROOT="$TMP/ignore-tree" \
  bash "$SCAN" "$TMP/ignore-tree"
if [[ "$(cat "$TMP/trusted-ignore.txt.rc")" == "0" ]]; then
  pass "trusted LEAK_IGNORE_FILE still suppresses"
else
  fail "trusted ignore: rc=$(cat "$TMP/trusted-ignore.txt.rc") out=$(cat "$TMP/trusted-ignore.txt")"
fi

# --- untrusted .private-leak-patterns.local is not loaded ---
# If it were loaded, a probe token in the tree would fail even with an
# empty PRIVATE_LEAK_PATTERNS and PRIVATE_LEAK_ALLOW_EMPTY=1.
mkdir -p "$TMP/local-tree"
printf '%s\n' "$PROBE" > "$TMP/local-tree/note.txt"
printf '%s\n' "$SECRET_LINE" > "$TMP/local-tree/.private-leak-patterns.local"
# Copy the scanner into the untrusted tree so REPO_ROOT would be that tree
# if the untrusted flag were ignored.
mkdir -p "$TMP/local-tree/scripts"
cp "$SCAN" "$TMP/local-tree/scripts/check-no-private-leaks.sh"
run_scan "$TMP/untrusted-local.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/local-tree" \
  bash "$TMP/local-tree/scripts/check-no-private-leaks.sh" "$TMP/local-tree"
# The scanner copy in the tree is itself scanned in untrusted mode (its
# public regexes match themselves), so assert on the probe file only.
if [[ "$(cat "$TMP/untrusted-local.txt.rc")" != "2" ]] && ! grep -q 'note\.txt' "$TMP/untrusted-local.txt"; then
  pass "untrusted local pattern file is not loaded"
else
  fail "untrusted local patterns were loaded: $(cat "$TMP/untrusted-local.txt")"
fi

# --- fail closed still wins in Actions when the secret is empty ---
run_scan "$TMP/empty-secret.txt" env \
  GITHUB_ACTIONS=true \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  bash "$SCAN" "$TMP/clean-tree"
if [[ "$(cat "$TMP/empty-secret.txt.rc")" == "2" ]] && grep -q 'PRIVATE_LEAK_PATTERNS is missing or empty' "$TMP/empty-secret.txt"; then
  pass "empty secret still fails closed"
else
  fail "empty secret: rc=$(cat "$TMP/empty-secret.txt.rc") out=$(cat "$TMP/empty-secret.txt")"
fi

# --- default mode is unchanged: secret tag and content still appear ---
# Keep this as a lock so the new mode is opt-in only.
run_scan "$TMP/default-mode.txt" env \
  GITHUB_ACTIONS=true \
  PRIVATE_LEAK_PATTERNS="$SECRET_LINE" \
  bash "$SCAN" "$TMP/secret-tree/note.txt"
if grep -q 'probe-tag' "$TMP/default-mode.txt" && grep -q -F "$PROBE" "$TMP/default-mode.txt"; then
  pass "default mode still prints tag and content (opt-in paths mode)"
else
  fail "default mode changed: $(cat "$TMP/default-mode.txt")"
fi

# --- colon in a file name cannot borrow an allowlisted path (finding 1) ---
mkdir -p "$TMP/colon-tree"
printf '%s\n' "$HOME_PATH" > "$TMP/colon-tree/home.txt:1:y"
printf 'home.txt abs-home-path\n' > "$TMP/colon.leakignore"
run_scan "$TMP/colon.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_IGNORE_FILE="$TMP/colon.leakignore" \
  LEAK_SCAN_ROOT="$TMP/colon-tree" \
  bash "$SCAN" "$TMP/colon-tree"
if [[ "$(cat "$TMP/colon.txt.rc")" == "1" ]] && grep -q -F 'home.txt:1:y' "$TMP/colon.txt"; then
  pass "colon in a file name does not hide behind an allowlisted path"
else
  fail "colon bypass: rc=$(cat "$TMP/colon.txt.rc") out=$(cat "$TMP/colon.txt")"
fi

# --- same bypass in default and JSON output modes ---
run_scan "$TMP/colon-default.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_IGNORE_FILE="$TMP/colon.leakignore" \
  LEAK_SCAN_ROOT="$TMP/colon-tree" \
  bash "$SCAN" "$TMP/colon-tree"
if [[ "$(cat "$TMP/colon-default.txt.rc")" == "1" ]] && grep -q -F 'home.txt:1:y' "$TMP/colon-default.txt"; then
  pass "colon file name is attributed to its true path in default mode"
else
  fail "colon default: rc=$(cat "$TMP/colon-default.txt.rc") out=$(cat "$TMP/colon-default.txt")"
fi

# --- a legitimately allowlisted file still passes next to the colon file ---
mkdir -p "$TMP/colon-ok"
printf '%s\n' "$HOME_PATH" > "$TMP/colon-ok/home.txt"
run_scan "$TMP/colon-ok.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_IGNORE_FILE="$TMP/colon.leakignore" \
  LEAK_SCAN_ROOT="$TMP/colon-ok" \
  bash "$SCAN" "$TMP/colon-ok"
if [[ "$(cat "$TMP/colon-ok.txt.rc")" == "0" ]]; then
  pass "true allowlisted path is still suppressed"
else
  fail "allowlisted true path: rc=$(cat "$TMP/colon-ok.txt.rc") out=$(cat "$TMP/colon-ok.txt")"
fi

# --- a newline in a file name is refused with NO-GO, never printed raw ---
mkdir -p "$TMP/nl-tree"
nl_name=$'docs/ok.md\n[LEAK] forged line'
mkdir -p "$TMP/nl-tree/docs"
printf 'clean\n' > "$TMP/nl-tree/$nl_name"
for mode in "" paths; do
  run_scan "$TMP/nl-$mode.txt" env \
    PRIVATE_LEAK_ALLOW_EMPTY=1 \
    LEAK_REPORT="$mode" \
    LEAK_SCAN_TREE_UNTRUSTED=1 \
    LEAK_SCAN_ROOT="$TMP/nl-tree" \
    bash "$SCAN" "$TMP/nl-tree"
  if [[ "$(cat "$TMP/nl-$mode.txt.rc")" == "1" ]] && grep -q 'NO-GO' "$TMP/nl-$mode.txt" \
    && ! grep -q '^\[LEAK\] forged line' "$TMP/nl-$mode.txt" \
    && grep -q -F 'docs/ok.md\x0a[LEAK] forged line' "$TMP/nl-$mode.txt"; then
    pass "newline file name is refused with NO-GO (LEAK_REPORT='$mode')"
  else
    fail "newline name ($mode): rc=$(cat "$TMP/nl-$mode.txt.rc") out=$(cat "$TMP/nl-$mode.txt")"
  fi
done

# --- JSON mode: NO-GO is reported as JSON as well as on stderr ---
run_scan "$TMP/nl-json.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_JSON=1 \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/nl-tree" \
  bash "$SCAN" "$TMP/nl-tree"
if [[ "$(cat "$TMP/nl-json.txt.rc")" == "1" ]] && grep -q '"no_go_count":1' "$TMP/nl-json.txt"; then
  pass "JSON mode reports the NO-GO"
else
  fail "newline name (json): rc=$(cat "$TMP/nl-json.txt.rc") out=$(cat "$TMP/nl-json.txt")"
fi

# --- a hit in a file named like a workflow command cannot inject one ---
mkdir -p "$TMP/inj-tree"
printf '%s\n' "$HOME_PATH" > "$TMP/inj-tree/::error::forged"
run_scan "$TMP/inj.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/inj-tree" \
  bash "$SCAN" "$TMP/inj-tree"
if [[ "$(cat "$TMP/inj.txt.rc")" == "1" ]] && ! grep -q '^::' "$TMP/inj.txt"; then
  pass "no output line starts with a workflow command prefix"
else
  fail "injection: rc=$(cat "$TMP/inj.txt.rc") out=$(cat "$TMP/inj.txt")"
fi

# --- a very long file name is length-capped in output ---
mkdir -p "$TMP/long-tree"
long_name=$(printf 'a%.0s' $(seq 1 200))
printf '%s\n' "$HOME_PATH" > "$TMP/long-tree/${long_name}.txt"
run_scan "$TMP/long.txt" env \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/long-tree" \
  bash "$SCAN" "$TMP/long-tree"
if [[ "$(cat "$TMP/long.txt.rc")" == "1" ]] && grep -q '\.\.\.' "$TMP/long.txt" \
  && [[ "$(awk '{ if (length($0) > m) m = length($0) } END { print m }' "$TMP/long.txt")" -lt 260 ]]; then
  pass "long file names are capped in output"
else
  fail "long name: rc=$(cat "$TMP/long.txt.rc") out=$(cat "$TMP/long.txt")"
fi

# --- an invalid pattern regex in untrusted mode fails closed ---
run_scan "$TMP/badre.txt" env \
  GITHUB_ACTIONS=true \
  LEAK_REPORT=paths \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  LEAK_SCAN_ROOT="$TMP/clean-tree" \
  PRIVATE_LEAK_PATTERNS='broken-tag|([unclosed|a broken regex on purpose' \
  bash "$SCAN" "$TMP/clean-tree"
if [[ "$(cat "$TMP/badre.txt.rc")" == "2" ]]; then
  pass "grep failure in untrusted mode exits 2, not 0"
else
  fail "bad regex: rc=$(cat "$TMP/badre.txt.rc") out=$(cat "$TMP/badre.txt")"
fi

echo "=== test-leak-report-paths.sh: $PASS passed, $FAIL failed ==="
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
