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

# The chain checks reject group writable dirs, so fixtures must not depend
# on the caller umask (systemd user units default to 0002).
umask 022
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
# The literal hook form (no $ anywhere), identical to the revcon template.
hook_toml() {
  sed "s/@NAME@/$1/g" <<'EOF'
[[hooks.PreToolUse]]
matcher = "Bash|run_terminal_command"
hooks = [{ type = "command", command = "[ -x /usr/local/lib/revkit/hooks/revkit-guard ] || { printf '%s\\n' 'BLOCKED by the @NAME@ guard: /usr/local/lib/revkit/hooks/revkit-guard is missing or not executable. The RevKit root installer must install it. Shell commands stay blocked until this is fixed.' >&2; exit 2; }; /usr/local/lib/revkit/hooks/revkit-guard @NAME@ || exit 2", timeout = 15 }]
EOF
}
HOOK_NN="$(hook_toml nonukes)"
HOOK_DC="$(hook_toml dirty-checkout)"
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
${HOOK_NN/timeout = 15/timeout = 15, failClosed = true}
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
check_hooks bad "the round 4 hook without env -i" "$PERM
[[hooks.PreToolUse]]
matcher = \"Bash|run_terminal_command\"
hooks = [{ type = \"command\", command = \"/usr/local/lib/revkit/bin/node\", args = [\"/usr/local/lib/revkit/hooks/nonukes.js\"], timeout = 10 }]
$HOOK_DC"
check_hooks bad "the round 5 env -i guard-runner.js hook (fails open)" "$PERM
[[hooks.PreToolUse]]
matcher = \"Bash|run_terminal_command\"
hooks = [{ type = \"command\", command = \"/usr/bin/env\", args = [\"-i\", \"PATH=/usr/bin:/bin\", \"/usr/local/lib/revkit/bin/node\", \"/usr/local/lib/revkit/hooks/guard-runner.js\", \"/usr/local/lib/revkit/hooks/nonukes.js\"], timeout = 10 }]
$HOOK_DC"
check_hooks bad "timeout 10 (not above the wrapper's 6 s plus grace with margin)" "$PERM
${HOOK_NN/timeout = 15/timeout = 10}
$HOOK_DC"
check_hooks bad "a float timeout (15.0)" "$PERM
${HOOK_NN/timeout = 15/timeout = 15.0}
$HOOK_DC"
check_hooks bad "an args list next to the command" "$PERM
${HOOK_NN/timeout = 15/timeout = 15, args = [\"nonukes\"]}
$HOOK_DC"
check_hooks bad "an env map on the hook" "$PERM
${HOOK_NN/timeout = 15/timeout = 15, env = { NODE_OPTIONS = \"\" \}}
$HOOK_DC"
check_hooks bad "a \$ in the hook command" "$PERM
${HOOK_NN/revkit-guard nonukes ||/revkit-guard nonukes \$HOME ||}
$HOOK_DC"
check_hooks bad "the trailing || exit 2 dropped" "$PERM
${HOOK_NN/ || exit 2\"/\"}
$HOOK_DC"
check_hooks bad "the wrapper presence check dropped" "$PERM
${HOOK_NN/\[ -x \/usr\/local\/lib\/revkit\/hooks\/revkit-guard \] || /}
$HOOK_DC"
check_hooks bad "the two guard names swapped" "$PERM
$HOOK_DC
$HOOK_NN"

# Enforced hooks active: Grok version floor and the hook runtime chain.
HR="$TMP/hookroot/revkit"
mkdir -p "$TMP/bin"
fake_grok() { printf '#!/bin/sh\necho "grok %s (test) [stable]"\n' "$2" > "$TMP/bin/$1"; chmod 755 "$TMP/bin/$1"; }
fake_grok grok-new 1.0.92
fake_grok grok-newer 1.1.3
fake_grok grok-old 1.0.44
printf '#!/bin/sh\necho nope\n' > "$TMP/bin/grok-bad"; chmod 755 "$TMP/bin/grok-bad"
HS="$TMP/hooksrc"
mkdir -p "$HS"
printf '#!/bin/sh\nX=\nexit 0\n' > "$HS/revkit-guard"
printf 'process.exit(0);\n' > "$HS/nonukes.js"
printf 'process.exit(0);\n' > "$HS/dirty-checkout-guard.js"
MANIFEST_SHA="$(for f in revkit-guard nonukes.js dirty-checkout-guard.js; do printf '%s  %s\n' "$(sha256sum "$HS/$f" | awk '{print $1}')" "$f"; done | sha256sum | awk '{print $1}')"
NODE_BIN="$(command -v node || true)"
# --node must sit in a root-owned chain; tests skip the owner check, so a
# copy under a 0755 scratch dir stands in for a root-owned node.
mkdir -p "$TMP/nodesrc"
if [ -n "$NODE_BIN" ]; then cp "$(readlink -f "$NODE_BIN")" "$TMP/nodesrc/node"; else cp "$(readlink -f /bin/sh)" "$TMP/nodesrc/node"; fi
chmod 755 "$TMP/nodesrc/node"
NODE_SHA="$(sha256sum "$TMP/nodesrc/node" | awk '{print $1}')"

write_policy "$PERM
$HOOK_NN
$HOOK_DC"
g commit -q -am hooked
publish
HOOKED_SHA="$(blob_sha HEAD)"
# The live runtime binding (/etc/revealfleet/agents/runtime.json shape: the
# runtime grok is policy.agents.grok.executable). Tests point at a fixture.
RTB="$TMP/rtb/runtime.json"
mkdir -p "$TMP/rtb"
bind() { printf '{"executableSha256":"%s","files":{},"policy":{"schema":3,"agents":{"grok":{"executable":"%s"}}}}\n' "$(printf 'e%.0s' $(seq 64))" "$1" > "$RTB"; chmod 644 "$RTB"; }
bind "$TMP/bin/grok-new"
hk() { REVKIT_GROK_POLICY_NO_DEFAULT_GROK=1 run --hook-root "$HR" --runtime-binding "$RTB" "$@"; }

out="$(hk --check --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
[ "$rc" -eq 1 ] && grep -q "enforced hooks inactive or unsafe: $HR/bin/node missing" <<<"$out" && pass "check: missing node fails (enforced hooks inactive)" || fail "missing node: rc=$rc $out"
out="$(hk --install-hooks --hooks-src "$HS" --expect-hooks-sha256 "$MANIFEST_SHA" --expect-node-sha256 "$NODE_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "needs --node" <<<"$out" && pass "install-hooks needs --node" || fail "need node: rc=$rc $out"
out="$(hk --install-hooks --node /bin/sh --hooks-src "$HS" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "needs --expect-hooks-sha256" <<<"$out" && pass "install-hooks needs a manifest pin" || fail "need pin: rc=$rc $out"
out="$(hk --install-hooks --node "$TMP/nodesrc/node" --hooks-src "$HS" --expect-hooks-sha256 "$MANIFEST_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "needs --expect-node-sha256" <<<"$out" && [ ! -e "$HR/bin/node" ] && pass "install-hooks needs a node pin" || fail "need node pin: rc=$rc $out"
out="$(hk --install-hooks --node "$TMP/nodesrc/node" --hooks-src "$HS" --expect-hooks-sha256 "$MANIFEST_SHA" --expect-node-sha256 "$(printf 'b%.0s' $(seq 64))" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "does not match --expect-node-sha256" <<<"$out" && [ ! -e "$HR/bin/node" ] && pass "install-hooks refuses a node with another sha256" || fail "node pin: rc=$rc $out"
mkdir -p "$TMP/wwnode"; cp "$TMP/nodesrc/node" "$TMP/wwnode/node"; chmod 777 "$TMP/wwnode"
out="$(hk --install-hooks --node "$TMP/wwnode/node" --hooks-src "$HS" --expect-hooks-sha256 "$MANIFEST_SHA" --expect-node-sha256 "$NODE_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "not in a root-owned chain" <<<"$out" && [ ! -e "$HR/bin/node" ] && pass "install-hooks refuses a node outside a root-owned chain (user-owned node)" || fail "ww node: rc=$rc $out"
chmod 755 "$TMP/wwnode"
out="$(hk --install-hooks --node /bin/sh --hooks-src "$HS" --expect-hooks-sha256 "$(printf '0%.0s' $(seq 64))" --expect-node-sha256 "$NODE_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && [ ! -e "$HR/bin/node" ] && pass "install-hooks refuses a wrong manifest pin" || fail "bad pin: rc=$rc $out"
printf 'not elf\n' > "$TMP/notnode"; chmod 755 "$TMP/notnode"
out="$(hk --install-hooks --node "$TMP/notnode" --hooks-src "$HS" --expect-hooks-sha256 "$MANIFEST_SHA" --expect-node-sha256 "$NODE_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "not an ELF" <<<"$out" && pass "install-hooks refuses a non-binary node" || fail "not elf: rc=$rc $out"
cp -a "$HS" "$TMP/hooksrc-x"; sed -i 's#^X=$#X=/tmp/x#' "$TMP/hooksrc-x/revkit-guard"
out="$(hk --install-hooks --node /bin/sh --hooks-src "$TMP/hooksrc-x" --expect-hooks-sha256 "$MANIFEST_SHA" --expect-node-sha256 "$NODE_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "lacks the empty X= line" <<<"$out" && [ ! -e "$HR/bin/node" ] && pass "install-hooks refuses a test-prefixed wrapper" || fail "x wrapper: rc=$rc $out"
out="$(REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash "$INSTALLER" --revcon "$REVCON" --hook-root /usr/local/lib/revkit --install-hooks --node /bin/sh --hooks-src "$HS" --expect-hooks-sha256 "$MANIFEST_SHA" --expect-node-sha256 "$NODE_SHA" 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && grep -q "refusing" <<<"$out" && pass "test knob refuses the real hook root" || fail "real root: rc=$rc $out"
out="$(bash "$INSTALLER" --revcon "$REVCON" --hook-root "$HR" --check 2>&1)"; rc=$?
[ "$rc" -eq 2 ] && pass "--hook-root needs the test knob" || fail "hook-root knob: rc=$rc $out"

if [ -n "$NODE_BIN" ]; then
  ln -sf "$TMP/nodesrc/node" "$TMP/node-link"
  out="$(hk --install-hooks --node "$TMP/node-link" --hooks-src "$HS" --expect-hooks-sha256 "$MANIFEST_SHA" --expect-node-sha256 "$NODE_SHA" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && [ -f "$HR/bin/node" ] && [ ! -L "$HR/bin/node" ] && cmp -s "$HR/bin/node" "$TMP/nodesrc/node" \
    && pass "install-hooks copies the real node binary, not a symlink" || fail "install-hooks: rc=$rc $out"
  modes="$(stat -c %a "$HR" "$HR/hooks" "$HR/bin" "$HR/hooks/revkit-guard" "$HR/hooks/nonukes.js" "$HR/hooks/dirty-checkout-guard.js" "$HR/bin/node" "$HR/grok-hooks.record" | tr '\n' ' ')"
  [ "$modes" = "755 755 755 755 644 644 755 644 " ] && pass "manifest modes: dirs 0755, revkit-guard 0755, helpers 0644, node 0755, record 0644" || fail "runtime modes: $modes"
  [ "$(cat "$HR/grok-hooks.record")" = "$(printf 'schema=1\nhooks_sha256=%s\nnode_sha256=%s' "$MANIFEST_SHA" "$NODE_SHA")" ] \
    && pass "install-hooks writes the record with the reviewed manifest and node pins" || fail "record: $(cat "$HR/grok-hooks.record")"
  [ ! -e "$HR/hooks/guard-runner.js" ] && pass "no guard-runner.js is installed" || fail "guard-runner.js installed"
  inst --dest "$DEST" >/dev/null 2>&1 || true
  out="$(hk --install --expect-sha256 "$HOOKED_SHA" --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
  out="$(hk --check --grok-bin "$TMP/bin/grok-new" --expect-hooks-sha256 "$MANIFEST_SHA" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "enforced hooks active" <<<"$out" && grep -q "runtime grok 1.0.92 ok: $TMP/bin/grok-new" <<<"$out" \
    && pass "check: runtime grok 1.0.92 from the live binding with a safe runtime passes" || fail "active: rc=$rc $out"
  out="$(hk --check 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "hook runtime: matches $HR/grok-hooks.record" <<<"$out" && pass "check: no pins on the command line, the root-owned record is used" || fail "record pins: rc=$rc $out"
  bind "$TMP/bin/grok-newer"
  out="$(hk --check 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "runtime grok 1.1.3 ok" <<<"$out" && pass "check: runtime grok 1.1.3 passes" || fail "newer: rc=$rc $out"
  bind "$TMP/bin/grok-old"
  out="$(hk --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "enforced hooks inactive: runtime $TMP/bin/grok-old is Grok 1.0.44" <<<"$out" && pass "check: a runtime grok 1.0.44 in the live binding fails" || fail "old grok: rc=$rc $out"
  bind "$TMP/bin/grok-bad"
  out="$(hk --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "cannot read the version" <<<"$out" && pass "check: an unreadable runtime grok version fails" || fail "bad grok: rc=$rc $out"
  bind "$TMP/bin/grok-new"
  out="$(hk --check --grok-bin "$TMP/bin/grok-newer" 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "grok-newer disagrees with the live runtime binding" <<<"$out" && pass "check: a --grok-bin that disagrees with the live binding fails closed" || fail "disagree: rc=$rc $out"
  ln -sf "$TMP/bin/grok-new" "$TMP/grok-new-link"
  out="$(hk --check --grok-bin "$TMP/grok-new-link" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && pass "check: a --grok-bin link to the bound file agrees" || fail "agree link: rc=$rc $out"
  mv "$RTB" "$RTB.keep"
  out="$(hk --check --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "enforced hooks inactive: live runtime binding $RTB is missing" <<<"$out" && pass "check: a missing live binding fails closed" || fail "no binding: rc=$rc $out"
  mv "$RTB.keep" "$RTB"
  out="$(REVKIT_GROK_POLICY_NO_DEFAULT_GROK=1 run --hook-root "$HR" --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "live runtime binding /etc/revealfleet/agents/runtime.json is missing" <<<"$out" && pass "check: tests never read the real live binding" || fail "test default binding: rc=$rc $out"
  chmod 666 "$RTB"
  out="$(hk --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "live runtime binding $RTB is not root-owned" <<<"$out" && pass "check: a writable live binding fails closed" || fail "ww binding: rc=$rc $out"
  chmod 644 "$RTB"; chmod 777 "$TMP/rtb"
  out="$(hk --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "live runtime binding $RTB is not root-owned" <<<"$out" && pass "check: a live binding in a writable directory fails closed" || fail "ww binding dir: rc=$rc $out"
  chmod 755 "$TMP/rtb"
  printf '{"agents":{"grok":{"executable":"%s"}}}\n' "$TMP/bin/grok-new" > "$RTB"
  out="$(hk --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "has no absolute policy.agents.grok.executable" <<<"$out" && pass "check: the old artifacts policy shape is not accepted as the binding" || fail "artifacts shape: rc=$rc $out"
  printf 'not json\n' > "$RTB"
  out="$(hk --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "has no absolute policy.agents.grok.executable" <<<"$out" && pass "check: an unreadable live binding fails closed" || fail "bad json: rc=$rc $out"
  bind "$TMP/bin/grok-new"
  out="$(hk --check --runtime-policy "$RTB" 2>&1)"; rc=$?
  [ "$rc" -eq 2 ] && grep -q "runtime-policy was removed" <<<"$out" && pass "--runtime-policy (artifacts policy) is refused" || fail "runtime-policy: rc=$rc $out"
  out="$(bash "$INSTALLER" --revcon "$REVCON" --runtime-binding "$RTB" --check 2>&1)"; rc=$?
  [ "$rc" -eq 2 ] && grep -q "runtime-binding is a test knob" <<<"$out" && pass "--runtime-binding needs the test knob" || fail "binding knob: rc=$rc $out"
  out="$(hk --check --grok-bin "$TMP/bin/grok-new" --expect-hooks-sha256 "$(printf 'a%.0s' $(seq 64))" 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "does not match --expect-hooks-sha256" <<<"$out" && pass "check: a changed hook manifest fails" || fail "manifest drift: rc=$rc $out"
  for bad in "chmod 775 $HR/hooks/nonukes.js|nonukes.js mode 775, want 644" \
             "chmod 600 $HR/hooks/nonukes.js|nonukes.js mode 600, want 644" \
             "chmod 755 $HR/hooks/dirty-checkout-guard.js|dirty-checkout-guard.js mode 755, want 644" \
             "chmod 757 $HR/hooks|hooks mode 757, want 755" \
             "chmod 700 $HR/hooks|hooks mode 700, want 755" \
             "chmod 775 $HR/bin|bin mode 775, want 755" \
             "chmod 644 $HR/hooks/revkit-guard|revkit-guard mode 644, want 755" \
             "chmod 775 $HR/hooks/revkit-guard|revkit-guard mode 775, want 755" \
             "chmod 700 $HR/bin/node|node mode 700, want 755" \
             "rm -f $HR/hooks/revkit-guard|revkit-guard missing" \
             "rm -f $HR/hooks/nonukes.js|nonukes.js missing" \
             "rm -f $HR/hooks/dirty-checkout-guard.js|dirty-checkout-guard.js missing" \
             "rm -f $HR/bin/node|node missing" \
             "rm -f $HR/grok-hooks.record|grok-hooks.record missing" \
             "chmod 666 $HR/grok-hooks.record|grok-hooks.record mode 666, want 644" \
             "echo extra=1 >> $HR/grok-hooks.record|grok-hooks.record is malformed" \
             "printf x >> $HR/hooks/nonukes.js|installed hooks or node differ from $HR/grok-hooks.record" \
             "mv $HR/bin/node $HR/bin/node.real && ln -s $HR/bin/node.real $HR/bin/node|node is a symlink" \
             "mv $HR/hooks/revkit-guard $HR/rg && ln -s $HR/rg $HR/hooks/revkit-guard|revkit-guard is a symlink" \
             "rm -f $HR/bin/node && cp $HS/nonukes.js $HR/bin/node && chmod 755 $HR/bin/node|node is not an ELF binary" \
             "sed -i 's#^X=\$#X=/tmp#' $HR/hooks/revkit-guard|lacks the empty X= root prefix line" \
             "chmod 777 $HR|revkit mode 777, want 755" \
             "chmod 750 $HR|revkit mode 750, want 755"; do
    act="${bad%%|*}"; want="${bad#*|}"
    rm -rf "$HR.keep"; cp -a "$HR" "$HR.keep"
    eval "$act"
    out="$(hk --check --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
    [ "$rc" -eq 1 ] && grep -q "enforced hooks inactive or unsafe:.*$want" <<<"$out" && pass "check flags: $act" || fail "chain $act: rc=$rc $out"
    chmod -R u+w "$HR" 2>/dev/null; rm -rf "$HR"; mv "$HR.keep" "$HR"
  done
  out="$(hk --check --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && pass "check passes again after each restore" || fail "restore: rc=$rc $out"
  out="$(hk --check --grok-bin "$TMP/bin/grok-new" --expect-node-sha256 "$NODE_SHA" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && pass "check: installed node matches --expect-node-sha256" || fail "node pin ok: rc=$rc $out"
  out="$(hk --check --grok-bin "$TMP/bin/grok-new" --expect-node-sha256 "$(printf 'c%.0s' $(seq 64))" 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "does not match --expect-node-sha256" <<<"$out" && pass "check: a swapped node fails --expect-node-sha256" || fail "node pin drift: rc=$rc $out"
  # A runtime grok outside a root-owned chain never satisfies the floor (a
  # script can print any version), and no sha pin changes that.
  mkdir -p "$TMP/wwbin"; cp "$TMP/bin/grok-newer" "$TMP/wwbin/grok"; chmod 777 "$TMP/wwbin"
  bind "$TMP/wwbin/grok"
  out="$(hk --check --expect-grok-sha256 "$(sha256sum "$TMP/wwbin/grok" | awk '{print $1}')" 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "runtime grok $TMP/wwbin/grok is not in a root-owned chain. A user-owned grok never satisfies" <<<"$out" && ! grep -q "grok 1.1.3 ok" <<<"$out" \
    && pass "check: a user-owned runtime grok fails even when sha pinned, version not read" || fail "ww runtime grok: rc=$rc $out"
  bind "$TMP/bin/grok-new"
  # Operator links (PATH grok, ~/.grok/bin/grok): status only unless trusted.
  mkdir -p "$TMP/ophome/.grok/bin"
  op() { env HOME="$TMP/ophome" PATH="$TMP/wwbin:/usr/bin:/bin" REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash "$INSTALLER" --revcon "$REVCON" --dest "$DEST" --hook-root "$HR" --runtime-binding "$RTB" "$@"; }
  ln -sf "$TMP/wwbin/grok" "$TMP/ophome/.grok/bin/grok"
  out="$(op --check 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "WARNING: operator grok $TMP/wwbin/grok is user-owned and unpinned" <<<"$out" && grep -q "WARNING: operator grok $TMP/ophome/.grok/bin/grok is user-owned" <<<"$out" && ! grep -q "grok 1.1.3 ok" <<<"$out" \
    && pass "check: user-owned operator links are a WARNING, not trusted, not counted, version not read" || fail "op warn: rc=$rc $out"
  out="$(op --check --expect-grok-sha256 "$(sha256sum "$TMP/wwbin/grok" | awk '{print $1}')" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "operator grok $TMP/wwbin/grok is user-owned, pinned by sha256 (point in time" <<<"$out" && grep -q "operator grok 1.1.3 ok" <<<"$out" \
    && pass "check: --expect-grok-sha256 pins an operator link (point in time)" || fail "op pin: rc=$rc $out"
  out="$(op --check --expect-grok-sha256 "$(printf 'd%.0s' $(seq 64))" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "WARNING: operator grok $TMP/wwbin/grok is user-owned and unpinned" <<<"$out" && pass "check: a wrong operator pin leaves the link unpinned (WARNING)" || fail "op bad pin: rc=$rc $out"
  cp "$TMP/bin/grok-old" "$TMP/wwbin/grok"
  out="$(op --check --expect-grok-sha256 "$(sha256sum "$TMP/wwbin/grok" | awk '{print $1}')" 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "enforced hooks inactive: operator $TMP/wwbin/grok is Grok 1.0.44" <<<"$out" && pass "check: a pinned operator grok below the floor fails" || fail "op old pin: rc=$rc $out"
  cp "$TMP/bin/grok-newer" "$TMP/wwbin/grok"
  mkdir -p "$TMP/opbin"; cp "$TMP/bin/grok-old" "$TMP/opbin/grok"
  out="$(env HOME="$TMP/ophome" PATH="$TMP/opbin:/usr/bin:/bin" REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash "$INSTALLER" --revcon "$REVCON" --dest "$DEST" --hook-root "$HR" --runtime-binding "$RTB" --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "enforced hooks inactive: operator $TMP/opbin/grok is Grok 1.0.44" <<<"$out" && pass "check: a root-owned-chain operator grok below the floor fails" || fail "op old trusted: rc=$rc $out"
  chmod 755 "$TMP/wwbin"
  # /usr/bin/env may be a symlink (merged usr, multicall coreutils): each hop
  # is followed, and an unsafe hop fails.
  mkdir -p "$TMP/hookroot/sys" "$TMP/hookroot/bad"
  ln -sf /usr/bin/env "$TMP/hookroot/sys/env"
  out="$(REVKIT_GROK_POLICY_ENV_BIN="$TMP/hookroot/sys/env" hk --check --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && pass "check follows a symlinked env to a safe binary" || fail "env link: rc=$rc $out"
  cp "$(readlink -f /usr/bin/env)" "$TMP/hookroot/bad/env"; chmod 777 "$TMP/hookroot/bad"
  ln -sf ../bad/env "$TMP/hookroot/sys/env2"
  out="$(REVKIT_GROK_POLICY_ENV_BIN="$TMP/hookroot/sys/env2" hk --check --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "enforced hooks inactive or unsafe:.*bad is group or world writable" <<<"$out" \
    && pass "check flags an env symlink into a writable directory" || fail "env bad link: rc=$rc $out"
  chmod 755 "$TMP/hookroot/bad"

  # bootstrap.sh step 1e, run as written (extracted by its markers) against
  # this fixture: the installer stub adds only the test knobs.
  BS="$TMP/bs"; mkdir -p "$BS/scripts" "$TMP/fleet"
  ln -sfn "$REVCON" "$TMP/fleet/revcon"
  printf '#!/usr/bin/env bash\nexec env REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash %q "$@" --dest %q --hook-root %q --runtime-binding %q\n' "$INSTALLER" "$DEST" "$HR" "$RTB" > "$BS/scripts/install-grok-policy.sh"
  { echo 'set -u'; printf 'SCRIPT_DIR=%q\n_FLEET_PIN=%q\n' "$BS" "$TMP/fleet"; sed -n '/^echo "\[1e\]/,/^unset _gp_installer/p' "$ROOT/bootstrap.sh"; } > "$TMP/bs1e.sh"
  grep -q 'exit 1' "$TMP/bs1e.sh" && pass "bootstrap 1e block extracted" || fail "bootstrap 1e extract: $(wc -l < "$TMP/bs1e.sh")"
  bs1e() { env HOME="$TMP/ophome" PATH="$TMP/wwbin:/usr/bin:/bin" bash "$TMP/bs1e.sh" 2>&1; }
  chmod 777 "$TMP/wwbin"
  out="$(bs1e)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "state: ACTIVE, with user-owned operator grok links" <<<"$out" && grep -q "WARNING: operator grok" <<<"$out" \
    && pass "bootstrap 1e: provisioned with user-owned operator links exits 0 with an explicit status" || fail "bs provisioned: rc=$rc $out"
  mv "$HR/grok-hooks.record" "$HR/rec.keep"
  out="$(bs1e)"; rc=$?
  [ "$rc" -ne 0 ] && grep -q "state: OWNER ROOT STEPS PENDING" <<<"$out" && grep -q "grok-hooks.record missing" <<<"$out" \
    && pass "bootstrap 1e: missing hook runtime stops with the pending root steps" || fail "bs missing hooks: rc=$rc $out"
  mv "$HR/rec.keep" "$HR/grok-hooks.record"
  bind "$TMP/wwbin/grok"
  out="$(bs1e)"; rc=$?
  [ "$rc" -ne 0 ] && grep -q "A user-owned grok never satisfies the 1.0.92 floor" <<<"$out" && grep -q "state: OWNER ROOT STEPS PENDING" <<<"$out" \
    && pass "bootstrap 1e: a user-owned grok only stops with a clear message" || fail "bs user-owned only: rc=$rc $out"
  bind "$TMP/bin/grok-new"
  out="$(bs1e)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "state: ACTIVE" <<<"$out" && pass "bootstrap 1e: the state clears once the root steps are done" || fail "bs clears: rc=$rc $out"
  chmod 755 "$TMP/wwbin"

  # P3-C: --check takes python3, git and the other tools from the fixed
  # system PATH, never from the caller PATH.
  mkdir -p "$TMP/evil"
  for t in python3 git timeout sed sort readlink realpath sha256sum stat awk grep head mktemp; do
    printf '#!/bin/sh\ntouch %s/evil-ran\nexit 1\n' "$TMP" > "$TMP/evil/$t"; chmod 755 "$TMP/evil/$t"
  done
  out="$(PATH="$TMP/evil:$PATH" hk --check --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "enforced hooks active" <<<"$out" && [ ! -e "$TMP/evil-ran" ] \
    && pass "check: python3, git and coreutils come from the system PATH, not the caller PATH" || fail "evil path: rc=$rc $out"
  out="$(PATH="$TMP/evil:$PATH" hk --print 2>&1)"; rc=$?
  [ -e "$TMP/evil-ran" ] && pass "check: control, a non-check mode as a user still uses the caller PATH" || fail "evil control: rc=$rc"
  rm -f "$TMP/evil-ran"

  # P3-A: as root a user-owned operator grok is never run, even when pinned.
  mkdir -p "$TMP/rootop" "$TMP/rootophome"
  printf '#!/bin/sh\ntouch %s/rootop-ran\necho "grok 1.0.92 (test) [stable]"\n' "$TMP" > "$TMP/rootop/grok"; chmod 755 "$TMP/rootop/grok"
  RSHA="$(sha256sum "$TMP/rootop/grok" | awk '{print $1}')"
  # Tests skip owner checks, so a 0777 dir stands in for a user-owned link.
  chmod 777 "$TMP/rootop"
  out="$(env HOME="$TMP/rootophome" PATH="$TMP/rootop:$PATH" REVKIT_GROK_POLICY_ALLOW_NONROOT=1 bash "$INSTALLER" --revcon "$REVCON" --dest "$DEST" --hook-root "$HR" --runtime-binding "$RTB" --check --expect-grok-sha256 "$RSHA" 2>&1)"; rc=$?
  [ "$rc" -eq 0 ] && grep -q "operator grok $TMP/rootop/grok is user-owned, pinned by sha256" <<<"$out" && [ -e "$TMP/rootop-ran" ] \
    && pass "check: control, as a user a pinned user-owned operator grok is version checked" || fail "rootop control: rc=$rc $out"
  rm -f "$TMP/rootop-ran"
  out="$(env HOME="$TMP/rootophome" PATH="$TMP/rootop:$PATH" REVKIT_GROK_POLICY_TEST_AS_ROOT=1 bash "$INSTALLER" --revcon "$REVCON" --check --expect-grok-sha256 "$RSHA" 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "refusing to run user-owned operator grok $TMP/rootop/grok as root" <<<"$out" && [ ! -e "$TMP/rootop-ran" ] \
    && pass "check: as root a pinned user-owned operator grok is refused, not run (fail closed)" || fail "rootop pinned: rc=$rc $out"
  out="$(env HOME="$TMP/rootophome" PATH="$TMP/rootop:$PATH" REVKIT_GROK_POLICY_TEST_AS_ROOT=1 bash "$INSTALLER" --revcon "$REVCON" --check 2>&1)"; rc=$?
  [ "$rc" -eq 1 ] && grep -q "WARNING: operator grok $TMP/rootop/grok is user-owned and unpinned" <<<"$out" && [ ! -e "$TMP/rootop-ran" ] \
    && pass "check: as root an unpinned user-owned operator grok is not run" || fail "rootop unpinned: rc=$rc $out"

  # P3-B: as root TMPDIR is ignored (a private 0700 dir in /tmp instead).
  mkdir -p "$TMP/rotmp"; chmod 555 "$TMP/rotmp"
  out="$(TMPDIR="$TMP/rotmp" hk --check --grok-bin "$TMP/bin/grok-new" 2>&1)"; rc=$?
  [ "$rc" -eq 2 ] && grep -q "cannot make a work dir under $TMP/rotmp" <<<"$out" \
    && pass "check: control, as a user TMPDIR is honored" || fail "tmpdir control: rc=$rc $out"
  out="$(env TMPDIR="$TMP/rotmp" HOME="$TMP/rootophome" REVKIT_GROK_POLICY_TEST_AS_ROOT=1 bash "$INSTALLER" --revcon "$REVCON" --check 2>&1)"; rc=$?
  [ "$rc" -ne 2 ] && ! grep -q "work dir" <<<"$out" && grep -q "\[grok-policy\] check" <<<"$out" \
    && pass "check: as root TMPDIR is ignored for the work dir" || fail "tmpdir root: rc=$rc $out"
  chmod 755 "$TMP/rotmp" "$TMP/rootop"
else
  echo "SKIP: node not found; runtime install and chain tests skipped"
fi
g reset -q --hard HEAD~1
publish

# Test knobs come from the environment: refused when euid is 0. Nothing runs
# as root: REVKIT_GROK_POLICY_TEST_AS_ROOT=1 takes the root-only paths.
for k in REVKIT_GROK_POLICY_ALLOW_NONROOT REVKIT_GROK_POLICY_NO_DEFAULT_GROK REVKIT_GROK_POLICY_ENV_BIN; do
  out="$(env "$k=1" REVKIT_GROK_POLICY_TEST_AS_ROOT=1 bash "$INSTALLER" --check --revcon "$REVCON" 2>&1)"; rc=$?
  [ "$rc" -eq 2 ] && grep -q "$k is a test knob; refusing to run as root" <<<"$out" && pass "refuses $k as root" || fail "root knob $k: rc=$rc $out"
done
# Root is read from bash, not from a PATH id: a stub id that claims root
# is never run and changes nothing.
mkdir -p "$TMP/fakeid"
printf '#!/bin/sh\ntouch %s/fakeid-ran\n[ "$1" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n' "$TMP" > "$TMP/fakeid/id"; chmod 755 "$TMP/fakeid/id"
out="$(env REVKIT_GROK_POLICY_ALLOW_NONROOT=1 PATH="$TMP/fakeid:$PATH" bash "$INSTALLER" --check --revcon "$REVCON" --dest "$DEST" 2>&1)"; rc=$?
[ "$rc" -ne 2 ] && [ ! -e "$TMP/fakeid-ran" ] && pass "root comes from bash: a PATH id is never run" || fail "path id: rc=$rc $out"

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
