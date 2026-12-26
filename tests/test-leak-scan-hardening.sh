#!/usr/bin/env bash
# SEC-111 regression cases for scripts/check-no-private-leaks.sh.
# Synthetic strings are assembled so this tracked file is not itself a hit.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCAN="$ROOT/scripts/check-no-private-leaks.sh"
PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

run_scan() {
  local out_file=$1
  shift
  set +e
  "$@" >"$out_file" 2>&1
  echo $? >"${out_file}.rc"
  set -e
}

home_prefix=/home
home_user=example
HOME_PATH="${home_prefix}/${home_user}/secret"

mac_prefix=/Users
MAC_PATH="${mac_prefix}/macuser/secret"

win_drive=D
win_sep='\'
WIN_PATH="${win_drive}:${win_sep}Users${win_sep}otheruser${win_sep}secret"

pem_begin='-----BEGIN '
pem_mid='PRIVATE '
pem_end='KEY-----'
PEM_HEADER="${pem_begin}${pem_mid}${pem_end}"

pg_scheme='postgresql://'
PG_URL="${pg_scheme}synthuser:synthpass@localhost:5432/synthdb"

ghp_prefix='ghp_'
GHP_TOKEN="${ghp_prefix}ABCDEFGHIJKLMNOPQRSTUV12"

pat_prefix='github_pat_'
PAT_TOKEN="${pat_prefix}ABCDEFGHIJKLMNOPQRSTUV12"

napi_prefix='napi_'
NAPI_TOKEN="${napi_prefix}ABCDEFGHIJKLMNOP"

sk_prefix='sk_live_'
SK_TOKEN="${sk_prefix}ABCDEFGHIJKLMNOP"

probe_a=probe-token-
probe_b=does-not-belong-in-git
PROBE="${probe_a}${probe_b}"
SECRET_LINE="probe-tag|${PROBE}|synthetic probe pattern for tests"

# --- broken regex fails closed in normal mode ---
mkdir -p "$TMP/clean"
printf 'hello\n' > "$TMP/clean/ok.txt"
run_scan "$TMP/badre-normal.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 \
  PRIVATE_LEAK_PATTERNS='broken-tag|([unclosed|a broken regex on purpose' \
  bash "$SCAN" "$TMP/clean"
if [[ "$(cat "$TMP/badre-normal.txt.rc")" == "2" ]]; then
  pass "broken regex in normal mode exits 2"
else
  fail "broken regex normal mode: rc=$(cat "$TMP/badre-normal.txt.rc") out=$(cat "$TMP/badre-normal.txt")"
fi

# --- symlink target leak, default mode ---
mkdir -p "$TMP/link-tree"
ln -s "$MAC_PATH" "$TMP/link-tree/maclink"
run_scan "$TMP/link-default.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 \
  bash "$SCAN" "$TMP/link-tree"
if [[ "$(cat "$TMP/link-default.txt.rc")" == "1" ]] && grep -q 'abs-macos-user' "$TMP/link-default.txt" \
  && grep -q 'maclink' "$TMP/link-default.txt"; then
  pass "symlink target leak is reported in default mode"
else
  fail "symlink default: rc=$(cat "$TMP/link-default.txt.rc") out=$(cat "$TMP/link-default.txt")"
fi

# --- symlink target secret hit stays path-only in LEAK_REPORT=paths ---
mkdir -p "$TMP/link-secret"
ln -s "$PROBE" "$TMP/link-secret/secretlink"
run_scan "$TMP/link-paths.txt" env \
  PRIVATE_LEAK_PATTERNS="$SECRET_LINE" \
  LEAK_REPORT=paths \
  LEAK_SCAN_ROOT="$TMP/link-secret" \
  bash "$SCAN" "$TMP/link-secret"
rc=$(cat "$TMP/link-paths.txt.rc")
out=$(cat "$TMP/link-paths.txt")
if [[ "$rc" == "1" ]] && echo "$out" | grep -q '^\[LEAK\] secretlink$' \
  && ! echo "$out" | grep -q 'probe-tag' \
  && ! echo "$out" | grep -q -F "$PROBE"; then
  pass "symlink secret target is path only in LEAK_REPORT=paths"
else
  fail "symlink paths redaction: rc=$rc out=$out"
fi

# --- UTF-16LE and UTF-16BE ---
python3 - "$TMP" "$HOME_PATH" << 'PY'
import sys
from pathlib import Path
root = Path(sys.argv[1])
text = sys.argv[2] + "\n"
(root / "u16").mkdir(exist_ok=True)
(root / "u16" / "le.txt").write_bytes(b"\xff\xfe" + text.encode("utf-16le"))
(root / "u16" / "be.txt").write_bytes(b"\xfe\xff" + text.encode("utf-16be"))
PY
run_scan "$TMP/u16le.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 bash "$SCAN" "$TMP/u16/le.txt"
if [[ "$(cat "$TMP/u16le.txt.rc")" == "1" ]] && grep -q 'abs-home-path' "$TMP/u16le.txt"; then
  pass "UTF-16LE file leak is detected"
else
  fail "utf16le: rc=$(cat "$TMP/u16le.txt.rc") out=$(cat "$TMP/u16le.txt")"
fi
run_scan "$TMP/u16be.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 bash "$SCAN" "$TMP/u16/be.txt"
if [[ "$(cat "$TMP/u16be.txt.rc")" == "1" ]] && grep -q 'abs-home-path' "$TMP/u16be.txt"; then
  pass "UTF-16BE file leak is detected"
else
  fail "utf16be: rc=$(cat "$TMP/u16be.txt.rc") out=$(cat "$TMP/u16be.txt")"
fi

# --- UTF-16 without iconv fails closed in untrusted mode ---
NOICONV="$TMP/noiconv-bin"
mkdir -p "$NOICONV"
for tool in bash grep find mktemp rm head od tr readlink git cat env python3 mkdir ln dirname; do
  src="$(command -v "$tool" || true)"
  if [[ -n "$src" ]]; then
    ln -s "$src" "$NOICONV/$tool"
  fi
done
run_scan "$TMP/u16-noiconv.txt" env -i PATH="$NOICONV" HOME="$TMP" \
  PRIVATE_LEAK_ALLOW_EMPTY=1 \
  LEAK_SCAN_TREE_UNTRUSTED=1 \
  bash "$SCAN" "$TMP/u16/le.txt"
if [[ "$(cat "$TMP/u16-noiconv.txt.rc")" == "2" ]] && grep -q 'iconv is unavailable' "$TMP/u16-noiconv.txt"; then
  pass "UTF-16 without iconv fails closed in untrusted mode"
else
  fail "utf16 no iconv: rc=$(cat "$TMP/u16-noiconv.txt.rc") out=$(cat "$TMP/u16-noiconv.txt")"
fi

# --- new path and secret baselines ---
mkdir -p "$TMP/base"
check_hit() {
  local name=$1 tag=$2 payload=$3
  printf '%s\n' "$payload" > "$TMP/base/$name.txt"
  run_scan "$TMP/base/$name.log" env PRIVATE_LEAK_ALLOW_EMPTY=1 bash "$SCAN" "$TMP/base/$name.txt"
  if [[ "$(cat "$TMP/base/$name.log.rc")" == "1" ]] && grep -q "$tag" "$TMP/base/$name.log"; then
    pass "$name baseline is detected"
  else
    fail "$name baseline: rc=$(cat "$TMP/base/$name.log.rc") out=$(cat "$TMP/base/$name.log")"
  fi
}
check_hit macos abs-macos-user "$MAC_PATH"
check_hit windows-other abs-windows-user-other "$WIN_PATH"
check_hit pem pem-private-key "$PEM_HEADER"
check_hit postgres postgres-credentials "$PG_URL"
check_hit ghp github-token-ghp "$GHP_TOKEN"
check_hit github-pat github-token-pat "$PAT_TOKEN"
check_hit napi napi-token "$NAPI_TOKEN"
check_hit sk-live stripe-live-secret "$SK_TOKEN"

# interpolated postgres URL is not a credential
printf '%s\n' 'postgresql://${_user}:${_p}@localhost:5433/db' > "$TMP/base/interp.txt"
run_scan "$TMP/base/interp.log" env PRIVATE_LEAK_ALLOW_EMPTY=1 bash "$SCAN" "$TMP/base/interp.txt"
if [[ "$(cat "$TMP/base/interp.log.rc")" == "0" ]]; then
  pass "interpolated postgres URL is not treated as a credential"
else
  fail "interpolated postgres: rc=$(cat "$TMP/base/interp.log.rc") out=$(cat "$TMP/base/interp.log")"
fi

# --- space in filename, non-jq JSON, LEAK_REPORT=paths ---
mkdir -p "$TMP/space-tree"
printf '%s\n' "$PROBE" > "$TMP/space-tree/secret file.txt"
NOJQ="$TMP/nojq-bin"
mkdir -p "$NOJQ"
for tool in bash grep find mktemp rm head od tr readlink git cat env mkdir ln dirname; do
  src="$(command -v "$tool" || true)"
  if [[ -n "$src" ]]; then
    ln -s "$src" "$NOJQ/$tool"
  fi
done
run_scan "$TMP/space-json.txt" env -i PATH="$NOJQ" HOME="$TMP" \
  PRIVATE_LEAK_PATTERNS="$SECRET_LINE" \
  LEAK_REPORT=paths \
  LEAK_JSON=1 \
  LEAK_SCAN_ROOT="$TMP/space-tree" \
  bash "$SCAN" "$TMP/space-tree"
if [[ "$(cat "$TMP/space-json.txt.rc")" == "1" ]] \
  && python3 - "$TMP/space-json.txt" << 'PY'
import json, sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text()
line = [ln for ln in raw.splitlines() if ln.startswith("{")][-1]
data = json.loads(line)
paths = data.get("secret_paths")
assert isinstance(paths, list), paths
assert any(p.endswith("secret file.txt") for p in paths), paths
PY
then
  pass "non-jq JSON keeps a space in a secret path and stays parseable"
else
  fail "space json: rc=$(cat "$TMP/space-json.txt.rc") out=$(cat "$TMP/space-json.txt")"
fi


# --- symlink arguments that point at unreadable content must fail closed ---
# uid 0 can read mode 000 files, so these cases require a non-root user.
if [[ "$(id -u)" -eq 0 ]]; then
  fail "unreadable symlink cases need a non-root user; root bypasses chmod 000"
else
  mkdir -p "$TMP/unread-dir" "$TMP/unread-file"
  printf 'hello\n' > "$TMP/unread-dir/blocked.txt"
  printf 'hello\n' > "$TMP/unread-file/blocked.txt"
  chmod 000 "$TMP/unread-dir/blocked.txt" "$TMP/unread-file/blocked.txt"
  ln -s "$TMP/unread-dir" "$TMP/link-to-dir"
  ln -s "$TMP/unread-file/blocked.txt" "$TMP/link-to-file"
  if cat "$TMP/unread-dir/blocked.txt" >/dev/null 2>&1 || cat "$TMP/unread-file/blocked.txt" >/dev/null 2>&1; then
    fail "chmod 000 fixture was still readable"
  fi
  for mode_name in normal untrusted; do
    extra=()
    if [[ "$mode_name" == untrusted ]]; then
      extra=(LEAK_SCAN_TREE_UNTRUSTED=1)
    fi
    run_scan "$TMP/linkdir-$mode_name.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 "${extra[@]}" \
      bash "$SCAN" "$TMP/link-to-dir"
    if [[ "$(cat "$TMP/linkdir-$mode_name.txt.rc")" == "2" ]] && grep -q 'pattern scan failed' "$TMP/linkdir-$mode_name.txt"; then
      pass "symlink to directory with unreadable file exits 2 ($mode_name)"
    else
      fail "symlink dir unreadable ($mode_name): rc=$(cat "$TMP/linkdir-$mode_name.txt.rc") out=$(cat "$TMP/linkdir-$mode_name.txt")"
    fi
    run_scan "$TMP/linkfile-$mode_name.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 "${extra[@]}" \
      bash "$SCAN" "$TMP/link-to-file"
    if [[ "$(cat "$TMP/linkfile-$mode_name.txt.rc")" == "2" ]] && grep -q 'pattern scan failed' "$TMP/linkfile-$mode_name.txt"; then
      pass "symlink to unreadable file exits 2 ($mode_name)"
    else
      fail "symlink file unreadable ($mode_name): rc=$(cat "$TMP/linkfile-$mode_name.txt.rc") out=$(cat "$TMP/linkfile-$mode_name.txt")"
    fi
  done
  chmod 644 "$TMP/unread-dir/blocked.txt" "$TMP/unread-file/blocked.txt"
fi

# --- dangling symlink argument still scans its target ---
ln -s "$TMP/does-not-exist" "$TMP/dangling-clean"
run_scan "$TMP/dangling-clean.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 bash "$SCAN" "$TMP/dangling-clean"
if [[ "$(cat "$TMP/dangling-clean.txt.rc")" == "0" ]]; then
  pass "clean dangling symlink argument exits 0"
else
  fail "dangling clean: rc=$(cat "$TMP/dangling-clean.txt.rc") out=$(cat "$TMP/dangling-clean.txt")"
fi
ln -s "$MAC_PATH" "$TMP/dangling-leak"
run_scan "$TMP/dangling-leak.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 bash "$SCAN" "$TMP/dangling-leak"
if [[ "$(cat "$TMP/dangling-leak.txt.rc")" == "1" ]] && grep -q 'abs-macos-user' "$TMP/dangling-leak.txt"; then
  pass "dangling symlink argument still checks its target"
else
  fail "dangling leak: rc=$(cat "$TMP/dangling-leak.txt.rc") out=$(cat "$TMP/dangling-leak.txt")"
fi
run_scan "$TMP/dangling-badre.txt" env PRIVATE_LEAK_ALLOW_EMPTY=1 \
  PRIVATE_LEAK_PATTERNS='broken-tag|([unclosed|a broken regex on purpose' \
  bash "$SCAN" "$TMP/dangling-clean"
if [[ "$(cat "$TMP/dangling-badre.txt.rc")" == "2" ]]; then
  pass "bad regex on a dangling symlink argument exits 2"
else
  fail "dangling bad regex: rc=$(cat "$TMP/dangling-badre.txt.rc") out=$(cat "$TMP/dangling-badre.txt")"
fi

echo "=== test-leak-scan-hardening.sh: $PASS passed, $FAIL failed ==="
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
