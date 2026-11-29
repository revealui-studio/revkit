#!/usr/bin/env bash
# Control test for tests/lib/launcher-denial.sh: the harness must report a
# launcher that runs tools, writes HOME or exits 0 instead of denying.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PASS=0; FAIL=0
seen_pass=(); seen_fail=()
pass() { seen_pass+=("$1"); }
fail() { seen_fail+=("$1"); }
. "$ROOT/tests/lib/launcher-denial.sh"
launcher_denial_setup
TMP="$(mktemp -d)"; trap "launcher_denial_cleanup; rm -rf \"$TMP\"" EXIT
report() { if [ "$2" = yes ]; then echo "PASS: $1"; PASS=$((PASS+1)); else echo "FAIL: $1"; FAIL=$((FAIL+1)); fi; }
has() { local needle="$1" item; shift; for item in "$@"; do [[ "$item" == *"$needle"* ]] && return 0; done; return 1; }

printf "#!/usr/bin/env bash\necho revealfleet_agent_runtime_denied: test >&2\nexit 1\n" > "$TMP/denies"
seen_pass=(); seen_fail=(); assert_launcher_denied "clean" "$TMP/denies"
report "clean denial passes all four checks" "$([ "${#seen_pass[@]}" -eq 4 ] && [ "${#seen_fail[@]}" -eq 0 ] && echo yes)"

printf "#!/usr/bin/env bash\ngit status\necho revealfleet_agent_runtime_denied >&2\nexit 1\n" > "$TMP/runs-git"
seen_pass=(); seen_fail=(); assert_launcher_denied "git" "$TMP/runs-git"
report "tool call before denial is caught" "$(has "tools ran" "${seen_fail[@]}" && echo yes)"

printf "#!/usr/bin/env bash\ntouch \"\$HOME/.written\"\necho revealfleet_agent_runtime_denied >&2\nexit 1\n" > "$TMP/writes-home"
seen_pass=(); seen_fail=(); assert_launcher_denied "home" "$TMP/writes-home"
report "HOME write before denial is caught" "$(has "HOME changed" "${seen_fail[@]}" && echo yes)"

printf "#!/usr/bin/env bash\necho ok\nexit 0\n" > "$TMP/allows"
seen_pass=(); seen_fail=(); assert_launcher_denied "allow" "$TMP/allows"
report "exit 0 without denial is caught" "$(has "expected denial" "${seen_fail[@]}" && echo yes)"

printf "#!/usr/bin/env bash\necho rvui_dev_abc\necho revealfleet_agent_runtime_denied >&2\nexit 1\n" > "$TMP/leaks"
seen_pass=(); seen_fail=(); assert_launcher_denied "leak" "$TMP/leaks"
report "token material is caught" "$(has "token material" "${seen_fail[@]}" && echo yes)"

echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
