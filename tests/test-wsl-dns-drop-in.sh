#!/usr/bin/env bash
# tests/test-wsl-dns-drop-in.sh
# Default Windows DNS, opt-in resolved drop-in, and revert, without root.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
. "$ROOT/shell/lib/wsl-dns.sh"

pass=0
fail=0
pass() { echo "  PASS  $*"; pass=$((pass + 1)); }
fail() { echo "  FAIL  $*"; fail=$((fail + 1)); }

gen_resolv_value() {
  local file="$1"
  sed -n -E 's/^[[:space:]]*generateResolvConf[[:space:]]*=[[:space:]]*//p' "$file" | head -n 1 | tr -d '[:space:]'
}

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

if grep -qE '^[[:space:]]*generateResolvConf[[:space:]]*=[[:space:]]*true' "$ROOT/shell/config/wsl.conf"; then
  pass "shipped wsl.conf sets generateResolvConf=true"
else
  fail "shipped wsl.conf must set generateResolvConf=true"
fi

if grep -qE '^[[:space:]]*generateResolvConf[[:space:]]*=[[:space:]]*false' "$ROOT/shell/config/wsl.conf"; then
  fail "shipped wsl.conf still assigns generateResolvConf=false"
else
  pass "shipped wsl.conf does not assign generateResolvConf=false"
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

# Temp-root apply/revert, mirroring setup-wsl-boot.sh dests.
export REV_DNS_DROPIN_SRC="$SRC"
export REV_DNS_DROPIN_DEST="$TMP/etc/systemd/resolved.conf.d/10-wsl-dns.conf"
export REV_WSL_CONF_DEST="$TMP/etc/wsl.conf"
export REV_RESOLV_CONF_DEST="$TMP/etc/resolv.conf"
export REV_RESOLV_STUB_TARGET="$TMP/run/systemd/resolve/stub-resolv.conf"
mkdir -p "$TMP/etc" "$(dirname "$REV_RESOLV_STUB_TARGET")"
: > "$REV_RESOLV_STUB_TARGET"
cp "$ROOT/shell/config/wsl.conf" "$REV_WSL_CONF_DEST"

if [ "$(gen_resolv_value "$REV_WSL_CONF_DEST")" = "true" ] && [ ! -e "$REV_DNS_DROPIN_DEST" ] && [ ! -L "$REV_RESOLV_CONF_DEST" ]; then
  pass "default: generateResolvConf=true, no drop-in, no stub symlink"
else
  fail "default state should be generateResolvConf=true with no drop-in and no stub"
fi

revkit_wsl_conf_set_generate_resolv_conf false "$REV_WSL_CONF_DEST"
revkit_wsl_dns_install
revkit_wsl_dns_point_resolv_at_stub "$REV_RESOLV_CONF_DEST" "$REV_RESOLV_STUB_TARGET"
if [ "$(gen_resolv_value "$REV_WSL_CONF_DEST")" = "false" ] && [ -f "$REV_DNS_DROPIN_DEST" ] && [ -L "$REV_RESOLV_CONF_DEST" ] && [ "$(readlink "$REV_RESOLV_CONF_DEST")" = "$REV_RESOLV_STUB_TARGET" ]; then
  pass "opt-in: generateResolvConf=false, drop-in installed, stub symlink set"
else
  fail "opt-in did not set false plus drop-in plus stub symlink"
fi

revkit_wsl_dns_remove
revkit_wsl_conf_set_generate_resolv_conf true "$REV_WSL_CONF_DEST"
revkit_wsl_dns_restore_resolv "$REV_RESOLV_CONF_DEST" "$REV_RESOLV_STUB_TARGET"
if [ "$(gen_resolv_value "$REV_WSL_CONF_DEST")" = "true" ] && [ ! -e "$REV_DNS_DROPIN_DEST" ] && [ ! -e "$REV_RESOLV_CONF_DEST" ]; then
  pass "revert: generateResolvConf=true, drop-in removed, stub symlink removed"
else
  fail "revert did not restore generateResolvConf=true and default resolv.conf behavior"
fi

# bootstrap --revert must hardcode the system path and ignore REV_DNS_DROPIN_DEST.
if grep -F "revkit_wsl_dns_remove /etc/systemd/resolved.conf.d/10-wsl-dns.conf" "$ROOT/bootstrap.sh" >/dev/null   && grep -F "env -u REV_DNS_DROPIN_DEST" "$ROOT/bootstrap.sh" >/dev/null; then
  pass "bootstrap --revert hardcodes the system drop-in path and unsets REV_DNS_DROPIN_DEST"
else
  fail "bootstrap --revert must hardcode /etc/systemd/resolved.conf.d/10-wsl-dns.conf and ignore REV_DNS_DROPIN_DEST"
fi
if grep -E "sudo[[:space:]].*REV_DNS_DROPIN_DEST=" "$ROOT/bootstrap.sh" >/dev/null; then
  fail "bootstrap --revert must not pass REV_DNS_DROPIN_DEST= into sudo"
else
  pass "bootstrap --revert does not pass REV_DNS_DROPIN_DEST to sudo"
fi

echo "=== $pass passed, $fail failed ==="
if [ "$fail" -ne 0 ]; then
  exit 1
fi
