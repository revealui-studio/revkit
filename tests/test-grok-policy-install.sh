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
REMOTE_REF="refs/remotes/origin/test"

g() { git -C "$REVCON" -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c tag.gpgsign=false "$@"; }
# Simulate a fetch: point the remote-tracking ref at HEAD.
publish() { g update-ref "$REMOTE_REF" HEAD; }
blob_sha() { g cat-file blob "$1:policy/grok/requirements.toml" | sha256sum | awk '{print $1}'; }

write_policy() {
  mkdir -p "$REVCON/policy/grok"
  printf '%s\n%s\n' "# fixture" "$MARKER" > "$REVCON/policy/grok/requirements.toml"
  printf '%s\n' "$1" >> "$REVCON/policy/grok/requirements.toml"
}

mkdir -p "$REVCON"
git init -q -b work "$REVCON"
write_policy '[permission]
deny = ["Bash(npm)", "Bash(sudo*)"]'
g add -A && g commit -q -m good
publish
GOOD_SHA="$(blob_sha HEAD)"

run() { REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash "$INSTALLER" --revcon "$REVCON" --dest "$DEST" "$@"; }
inst() { run --install --expect-sha256 "$GOOD_SHA" "$@"; }

out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 1 ] && grep -q "absent" <<<"$out" && pass "check reports absent target (exit 1)" || fail "check absent: rc=$rc $out"
grep -q "$REMOTE_REF @" <<<"$out" && pass "default source is the full remote-tracking ref" || fail "default ref: $out"

out="$(run --dry-run 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && [ ! -e "$DEST" ] && grep -q "would write" <<<"$out" && pass "dry-run writes nothing" || fail "dry-run: rc=$rc $out"

out="$(run --install 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && [ ! -e "$DEST" ] && grep -q "needs --expect-sha256" <<<"$out" && pass "install without --expect-sha256 refuses" || fail "install no pin: rc=$rc $out"

out="$(run --install --expect-sha256 XYZ 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && [ ! -e "$DEST" ] && pass "malformed --expect-sha256 refused" || fail "bad pin format: rc=$rc $out"

out="$(inst 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && [ -f "$DEST" ] && pass "install writes target" || fail "install: rc=$rc $out"
[ "$(stat -c %a "$DEST" 2>/dev/null)" = 644 ] && pass "target mode 0644" || fail "target mode $(stat -c %a "$DEST" 2>/dev/null)"
[ "$(stat -c %a "$(dirname "$DEST")" 2>/dev/null)" = 755 ] && pass "target dir mode 0755" || fail "dir mode $(stat -c %a "$(dirname "$DEST")")"
[ "$(sha256sum "$DEST" | awk '{print $1}')" = "$GOOD_SHA" ] && pass "target bytes equal reviewed source" || fail "target bytes differ"

out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && grep -q "in sync" <<<"$out" && pass "check in sync after install (exit 0)" || fail "check after install: rc=$rc $out"

before="$(stat -c %Y.%i "$DEST")"
sleep 1
out="$(inst 2>&1)"; rc=$?
after="$(stat -c %Y.%i "$DEST")"
[ "$rc" -eq 0 ] && [ "$before" = "$after" ] && grep -q "no change" <<<"$out" && pass "second install is a no-op (idempotent)" || fail "idempotent: rc=$rc $before $after $out"

# P2-8: check requires the directory at exactly 0755.
for m in 750 700 775; do
  chmod "$m" "$(dirname "$DEST")"
  out="$(run --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "want 755" <<<"$out" && pass "check flags dir mode $m" || fail "dir $m: rc=$rc $out"
done
out="$(inst 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && [ "$(stat -c %a "$(dirname "$DEST")")" = 755 ] && pass "install repairs dir mode" || fail "dir repair: rc=$rc $out"

# Working tree and unpublished commits are ignored: only the remote-tracking ref counts.
write_policy '[permission]
deny = ["Bash(npm)"]'
out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "uncommitted working-tree edit is ignored" || fail "working tree leaked: rc=$rc $out"
g commit -q -am unpublished
out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "local commit not on the remote-tracking ref is ignored" || fail "unpublished leaked: rc=$rc $out"
g reset -q --hard "$REMOTE_REF"

# P2-7: refs outside refs/remotes/ and short names are refused; tags cannot shadow.
for r in test origin/test refs/heads/work refs/tags/origin/test "refs/remotes/origin/test~1" "refs/remotes/../heads/work"; do
  out="$(run --check --ref "$r" 2>&1)"; rc=$?
  [ "$rc" -eq 2 ] && pass "refuses --ref $r" || fail "accepted --ref $r: rc=$rc $out"
done
write_policy '[permission]
deny = ["Bash(x)"]'
g commit -q -am shadow
g tag origin/test
g branch -q origin/test 2>/dev/null || true
g reset -q --hard "$REMOTE_REF"
out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "local tag and branch named origin/test do not shadow the remote ref" || fail "shadow: rc=$rc $out"
g tag -d origin/test >/dev/null; g branch -q -D origin/test 2>/dev/null || true
out="$(run --check --ref refs/remotes/origin/nope 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && pass "missing remote ref fails closed (exit 2)" || fail "missing ref: rc=$rc $out"

# --source needs a pin in every mode.
cp "$DEST" "$TMP/src.toml"
out="$(run --check --source "$TMP/src.toml" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && pass "--source without --expect-sha256 refused" || fail "source no pin: rc=$rc $out"
out="$(run --check --source "$TMP/src.toml" --expect-sha256 "$GOOD_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "--source with matching pin accepted" || fail "source pin: rc=$rc $out"

# Drift on the target is detected and repaired.
printf '%s\n' "$MARKER" '[permission]' 'deny = ["Bash(x)"]' > "$DEST"
out="$(run --check 2>&1)"; rc=$?
[ "$rc" -eq 1 ] && grep -q "content differs" <<<"$out" && pass "check detects content drift" || fail "drift: rc=$rc $out"
chmod 0600 "$DEST"
out="$(inst 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && [ "$(stat -c %a "$DEST")" = 644 ] && [ "$(sha256sum "$DEST" | awk '{print $1}')" = "$GOOD_SHA" ] \
  && pass "install repairs content and mode drift" || fail "repair: rc=$rc $out"

# A foreign file (no marker) is never replaced silently; backups never collide.
printf '%s\n' '[ui]' 'disable_bypass_permissions_mode = true' > "$DEST"
out="$(inst 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "disable_bypass" "$DEST" && pass "foreign target is refused (exit 2, untouched)" || fail "foreign: rc=$rc $out"
out="$(inst --replace-foreign 2>&1)"; rc=$?
printf '%s\n' '[ui]' 'disable_bypass_permissions_mode = true' > "$DEST"
out2="$(inst --replace-foreign 2>&1)"; rc2=$?
nbak="$(ls "$DEST".bak-* 2>/dev/null | wc -l)"
[ "$rc" -eq 0 ] && [ "$rc2" -eq 0 ] && [ "$nbak" -eq 2 ] && pass "--replace-foreign keeps one backup per run (same second)" || fail "replace-foreign: rc=$rc rc2=$rc2 nbak=$nbak $out $out2"
rm -f "$DEST".bak-*

out="$(inst --expect-sha256 "$(printf '0%.0s' $(seq 64))" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && pass "--expect-sha256 refuses mismatched bytes" || fail "expect mismatch: rc=$rc $out"

# Invalid sources never reach the target, even when pinned to their own hash.
cp "$DEST" "$TMP/keep"
for bad in 'broken = [' '[permission]
deny = ["Bash(npm)"]
allow = ["Bash(*)"]' '[permission]
deny = []' '[ui]
permission_mode = "always-approve"
[permission]
deny = ["Bash(npm)"]' '[permission]
deny = ["Bash(npm)", "Bash(a '"$(printf '\xe2\x80\x93')"' b)"]'; do
  write_policy "$bad"
  g commit -q -am bad
  publish
  bad_sha="$(blob_sha HEAD)"
  out="$(run --install --expect-sha256 "$bad_sha" 2>&1)"; rc=$?
  if [ "$rc" -eq 2 ] && cmp -s "$DEST" "$TMP/keep"; then
    pass "rejects invalid source: $(head -n 1 <<<"$bad")"
  else
    fail "accepted invalid source: rc=$rc $(head -n 1 <<<"$bad") $out"
  fi
  g reset -q --hard HEAD~1
  publish
done

# Hooks: exactly the two enforced revkit hooks are accepted, nothing else.
HOOK_NN='[[hooks.PreToolUse]]
matcher = "Bash|run_terminal_command"
hooks = [{ type = "command", command = "/usr/local/lib/revkit/bin/node", args = ["/usr/local/lib/revkit/hooks/nonukes.js"], timeout = 10 }]'
HOOK_DC='[[hooks.PreToolUse]]
matcher = "Bash|run_terminal_command"
hooks = [{ type = "command", command = "/usr/local/lib/revkit/bin/node", args = ["/usr/local/lib/revkit/hooks/dirty-checkout-guard.js"], timeout = 10 }]'
PERM='[permission]
deny = ["Bash(npm)"]'
check_hooks() {
  local want="$1" label="$2" body="$3" out rc
  write_policy "$body"
  g commit -q -am hooks
  publish
  out="$(run --check --source "$REVCON/policy/grok/requirements.toml" --expect-sha256 "$(blob_sha HEAD)" 2>&1)"; rc=$?
  if [ "$want" = ok ]; then
    [ "$rc" -ne 2 ] && pass "accepts $label" || fail "rejected $label: rc=$rc $out"
  else
    [ "$rc" -eq 2 ] && grep -q "hooks\|top-level" <<<"$out" && pass "rejects $label" || fail "accepted $label: rc=$rc $out"
  fi
  g reset -q --hard HEAD~1
  publish
}
check_hooks ok "the two enforced hooks" "$PERM
$HOOK_NN
$HOOK_DC"
check_hooks bad "one hook only" "$PERM
$HOOK_NN"
check_hooks bad "a third hook" "$PERM
$HOOK_NN
$HOOK_DC
[[hooks.PreToolUse]]
matcher = \"Bash\"
hooks = [{ type = \"command\", command = \"/tmp/x\" }]"
check_hooks bad "a hook script outside /usr/local/lib/revkit" "$PERM
$HOOK_NN
${HOOK_DC//\/usr\/local\/lib\/revkit\/hooks/\/tmp}"
check_hooks bad "a hook with failClosed added" "$PERM
${HOOK_NN/timeout = 10/timeout = 10, failClosed = true}
$HOOK_DC"
check_hooks bad "a hook on another event" "$PERM
$HOOK_NN
${HOOK_DC/PreToolUse/PostToolUse}"
check_hooks bad "allow_managed_hooks_only (later step)" "allow_managed_hooks_only = true
$PERM
$HOOK_NN
$HOOK_DC"
check_hooks bad "hooks without [permission]" "$HOOK_NN
$HOOK_DC"

# Missing marker in source is rejected.
printf '%s\n' '[permission]' 'deny = ["Bash(npm)"]' > "$REVCON/policy/grok/requirements.toml"
g commit -q -am nomarker
publish
out="$(run --install --expect-sha256 "$(blob_sha HEAD)" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && pass "rejects source without marker" || fail "nomarker: rc=$rc $out"
g reset -q --hard HEAD~1
publish

# Test knob can never aim at /etc, including non-canonical spellings.
for d in /etc/grok/requirements.toml /etc/grok//requirements.toml /etc/grok/../grok/requirements.toml /etc/other.toml; do
  out="$(REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash "$INSTALLER" --revcon "$REVCON" --dest "$d" --install --expect-sha256 "$GOOD_SHA" 2>&1)"; rc=$?
  [ "$rc" -eq 2 ] && grep -q "refusing" <<<"$out" && pass "test knob refuses $d" || fail "knob guard $d: rc=$rc $out"
done

# Without root and without the knob, --install refuses before writing.
if [ "$(id -u)" -ne 0 ]; then
  rm -f "$DEST"
  out="$(bash "$INSTALLER" --revcon "$REVCON" --dest "$DEST" --install --expect-sha256 "$GOOD_SHA" 2>&1)"; rc=$?
  [ "$rc" -eq 2 ] && [ ! -e "$DEST" ] && grep -q "needs root" <<<"$out" && pass "non-root install refuses" || fail "nonroot: rc=$rc $out"
fi

echo ""
echo "Results: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
