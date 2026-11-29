#!/usr/bin/env bash
# Unprivileged checks for bootstrap.sh revealfleet_root_source_check.
# The function is extracted from bootstrap.sh; this test copy answers the
# uid query with 0 so the root branch is exercised without sudo.
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
pass=0; fail=0
ok() { pass=$((pass+1)); echo "PASS: $1"; }
bad() { fail=$((fail+1)); echo "FAIL: $1"; }

fn="$(/usr/bin/sed -n "/^revealfleet_root_source_check() {/,/^}/p" "$ROOT/bootstrap.sh")"
[ -n "$fn" ] && ok "function present" || { bad "function present"; exit 1; }
for entry in --agent-runtime-prepare-plan --agent-runtime-prepare --agent-runtime-plan --agent-artifact-plan --agent-checkout-policy; do
  n="$(/usr/bin/grep -A1 -- "\"$entry\" \\]" "$ROOT/bootstrap.sh" | /usr/bin/grep -c "revealfleet_root_source_check")"
  [ "$n" -ge 1 ] && ok "$entry checks source" || bad "$entry checks source"
done

run() { # $1 uid answer, $2 source dir
  ( REVEALFLEET_BOOTSTRAP_SOURCE="$2"
    eval "${fn//\$(\/usr\/bin\/id -u)/$1}"
    revealfleet_root_source_check
    echo reached ) 2>&1
}

tmp="$(mktemp -d)"; trap "rm -rf \"$tmp\"" EXIT
mkdir -p "$tmp/src/shell/lib"; : > "$tmp/src/bootstrap.sh"; : > "$tmp/src/shell/lib/agent-runtime.py"

out="$(run 1000 "$tmp/src")"
[ "$out" = reached ] && ok "non-root is unaffected" || bad "non-root is unaffected: $out"
out="$(run 0 "$tmp/src")"
case "$out" in *revealfleet_agent_runtime_denied*root-owned\ staged\ copy*) ok "root refuses operator-owned checkout" ;; *) bad "root refuses operator-owned checkout: $out" ;; esac
case "$out" in *reached*) bad "denial stops before exec" ;; *) ok "denial stops before exec" ;; esac
out="$(run 0 "$tmp/missing")"
case "$out" in *revealfleet_agent_runtime_denied*) ok "root refuses missing source" ;; *) bad "root refuses missing source: $out" ;; esac
ln -s "$tmp/src" "$tmp/link"
out="$(run 0 "$tmp/link")"
case "$out" in *revealfleet_agent_runtime_denied*) ok "root refuses symlinked source" ;; *) bad "root refuses symlinked source: $out" ;; esac

staged=""
for d in /usr/local/lib/revkit/agent-runtime/*/; do
  [ -f "$d/bootstrap.sh" ] && [ -f "$d/shell/lib/agent-runtime.py" ] && { staged="${d%/}"; break; }
done
if [ -n "$staged" ]; then
  out="$(run 0 "$staged")"
  [ "$out" = reached ] && ok "root accepts root-owned staged copy" || bad "root accepts root-owned staged copy: $out"
else
  echo "SKIP: no root-owned staged copy on this host"
fi
echo "=== $pass pass, $fail fail ==="
[ "$fail" -eq 0 ]
