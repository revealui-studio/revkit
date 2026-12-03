#!/usr/bin/env bash
# tests/test-wsl-dns-drop-in.sh
# Opt-in install and revert of the systemd-resolved DNS drop-in, without root.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT/shell/lib/wsl-dns.sh"

pass=0
fail=0
pass() { echo "  PASS  $*"; pass=$((pass + 1)); }
fail() { echo "  FAIL  $*"; fail=$((fail + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
SRC="$ROOT/shell/config/resolved.conf.d/10-wsl-dns.conf"
DEST="$TMP/resolved.conf.d/10-wsl-dns.conf"

echo "=== test-wsl-dns-drop-in.sh ==="

if [ ! -f "$SRC" ]; then
  fail "source drop-in missing: $SRC"
else
  pass "source drop-in present"
fi

unset REVKIT_WSL_DNS
if revkit_wsl_dns_should_install; then
  fail "default (unset REVKIT_WSL_DNS, non-tty) should not install"
else
  pass "default is off when REVKIT_WSL_DNS is unset"
fi

REVKIT_WSL_DNS=0
if revkit_wsl_dns_should_install; then
  fail "REVKIT_WSL_DNS=0 should not install"
else
  pass "REVKIT_WSL_DNS=0 is off"
fi
unset REVKIT_WSL_DNS

REVKIT_WSL_DNS=1
if revkit_wsl_dns_should_install; then
  pass "REVKIT_WSL_DNS=1 is on"
else
  fail "REVKIT_WSL_DNS=1 should install"
fi

revkit_wsl_dns_install "$SRC" "$DEST"
if [ -f "$DEST" ] && grep -q 'DNS=1.1.1.1 9.9.9.9' "$DEST"; then
  pass "install writes the drop-in"
else
  fail "install did not write expected drop-in at $DEST"
fi

revkit_wsl_dns_remove "$DEST"
if [ -e "$DEST" ]; then
  fail "remove left the drop-in in place"
else
  pass "remove deletes the drop-in"
fi

revkit_wsl_dns_remove "$DEST"
pass "remove is idempotent when the file is already gone"

if grep -n $'\r' "$SRC" >/dev/null 2>&1; then
  fail "source drop-in has CR characters"
else
  pass "source drop-in is LF"
fi

echo "=== $pass passed, $fail failed ==="
if [ "$fail" -ne 0 ]; then
  exit 1
fi
