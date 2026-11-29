#!/usr/bin/env bash
# test-grok-policy-install.sh - scripts/install-grok-policy.sh behavior.
# Runs against a temp fixture revcon repo and a temp --dest. Never touches
# /etc/grok, never needs root.
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
INSTALLER="$ROOT/scripts/install-grok-policy.sh"

PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

echo "=== test-grok-policy-install.sh ==="

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
REVCON="$TMP/revcon"
DEST="$TMP/etc/grok/requirements.toml"
MARKER='# managed-by: revcon policy/grok/requirements.toml'

g() { git -C "$REVCON" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false "$@"; }

write_policy() {
  mkdir -p "$REVCON/policy/grok"
  printf '%s\n%s\n' "# fixture" "$MARKER" > "$REVCON/policy/grok/requirements.toml"
  printf '%s\n' "$1" >> "$REVCON/policy/grok/requirements.toml"
}

mkdir -p "$REVCON"
git init -q -b test "$REVCON"
write_policy '[permission]
deny = ["Bash(npm)", "Bash(sudo*)"]'
g add -A && g commit -q -m good
GOOD_SHA="$(sha256sum "$REVCON/policy/grok/requirements.toml" | awk '{print $1}')"

run() { REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash "$INSTALLER" --revcon "$REVCON" --ref test --dest "$DEST" "$@"; }

out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 1 ] && grep -q "absent" <<<"$out" && pass "check reports absent target (exit 1)" || fail "check absent: rc=$rc $out"

out="$(run --dry-run 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && [ ! -e "$DEST" ] && grep -q "would write" <<<"$out" && pass "dry-run writes nothing" || fail "dry-run: rc=$rc $out"

out="$(run --install 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && [ -f "$DEST" ] && pass "install writes target" || fail "install: rc=$rc $out"
[ "$(stat -c %a "$DEST" 2>/dev/null)" = 644 ] && pass "target mode 0644" || fail "target mode $(stat -c %a "$DEST" 2>/dev/null)"
[ "$(sha256sum "$DEST" | awk '{print $1}')" = "$GOOD_SHA" ] && pass "target bytes equal reviewed source" || fail "target bytes differ"

out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && grep -q "in sync" <<<"$out" && pass "check in sync after install (exit 0)" || fail "check after install: rc=$rc $out"

before="$(stat -c %Y.%i "$DEST")"
sleep 1
out="$(run --install 2>&1)"; rc=$?
after="$(stat -c %Y.%i "$DEST")"
[ "$rc" -eq 0 ] && [ "$before" = "$after" ] && grep -q "no change" <<<"$out" && pass "second install is a no-op (idempotent)" || fail "idempotent: rc=$rc $before $after $out"

# Working tree edits are ignored: only the committed ref is installed.
write_policy '[permission]
deny = ["Bash(npm)"]
allow = ["Bash(*)"]'
out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "uncommitted working-tree edit is ignored" || fail "working tree leaked: rc=$rc $out"
g checkout -q -- policy/grok/requirements.toml

# Drift on the target is detected and repaired.
printf '%s\n' "$MARKER" '[permission]' 'deny = ["Bash(x)"]' > "$DEST"
out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 1 ] && grep -q "content differs" <<<"$out" && pass "check detects content drift" || fail "drift: rc=$rc $out"
chmod 0600 "$DEST"
out="$(run --install 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && [ "$(stat -c %a "$DEST")" = 644 ] && [ "$(sha256sum "$DEST" | awk '{print $1}')" = "$GOOD_SHA" ] \
  && pass "install repairs content and mode drift" || fail "repair: rc=$rc $out"

# A foreign file (no marker) is never replaced silently.
printf '%s\n' '[ui]' 'disable_bypass_permissions_mode = true' > "$DEST"
out="$(run --install 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "disable_bypass" "$DEST" && pass "foreign target is refused (exit 2, untouched)" || fail "foreign: rc=$rc $out"
out="$(run --install --replace-foreign 2>&1)"; rc=$?
bak="$(ls "$DEST".bak-* 2>/dev/null | head -n 1)"
[ "$rc" -eq 0 ] && [ -n "$bak" ] && grep -q "disable_bypass" "$bak" && pass "--replace-foreign keeps a backup" || fail "replace-foreign: rc=$rc $out"
rm -f "$DEST".bak-*

# --expect-sha256 pins the reviewed bytes.
out="$(run --check --expect-sha256 "$GOOD_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "--expect-sha256 accepts matching bytes" || fail "expect ok: rc=$rc $out"
out="$(run --install --expect-sha256 deadbeef 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && pass "--expect-sha256 refuses mismatched bytes" || fail "expect mismatch: rc=$rc $out"

# Invalid sources never reach the target.
cp "$DEST" "$TMP/keep"
for bad in 'broken = [' '[permission]
deny = ["Bash(npm)"]
allow = ["Bash(*)"]' '[permission]
deny = []' '[ui]
permission_mode = "always-approve"
[permission]
deny = ["Bash(npm)"]'; do
  write_policy "$bad"
  g commit -q -am bad
  out="$(run --install 2>&1)"; rc=$?
  if [ "$rc" -eq 2 ] && cmp -s "$DEST" "$TMP/keep"; then
    pass "rejects invalid source: $(head -n 1 <<<"$bad")"
  else
    fail "accepted invalid source: rc=$rc $(head -n 1 <<<"$bad") $out"
  fi
  g reset -q --hard HEAD~1
done

# Missing marker in source is rejected.
printf '%s\n' '[permission]' 'deny = ["Bash(npm)"]' > "$REVCON/policy/grok/requirements.toml"
g commit -q -am nomarker
out="$(run --install 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && pass "rejects source without marker" || fail "nomarker: rc=$rc $out"
g reset -q --hard HEAD~1

# Unknown ref fails closed.
out="$(run --check --ref nope 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && pass "unknown ref fails closed (exit 2)" || fail "unknown ref: rc=$rc $out"

# Test knob can never aim at the real target.
out="$(REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash "$INSTALLER" --revcon "$REVCON" --ref test --install 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "refusing" <<<"$out" && pass "test knob refuses the real /etc target" || fail "knob guard: rc=$rc $out"

# Without root and without the knob, --install refuses before writing.
if [ "$(id -u)" -ne 0 ]; then
  rm -f "$DEST"
  out="$(bash "$INSTALLER" --revcon "$REVCON" --ref test --dest "$DEST" --install 2>&1)"; rc=$?
  [ "$rc" -eq 2 ] && [ ! -e "$DEST" ] && grep -q "needs root" <<<"$out" && pass "non-root install refuses" || fail "nonroot: rc=$rc $out"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
