# shellcheck shell=bash
# Denial-path assertions for launchers run from a checkout.
#
# The kernel principal boundary accepts only root-installed launchers, so a
# checkout launcher must be refused before any fleet library, Git sync, vault
# lookup, vendor binary or sudo. Each call asserts: exit 1, the
# revealfleet_agent_runtime_denied marker, no stubbed tool invoked, no write
# under HOME, and no device token on stdout or stderr.
# The caller defines pass and fail.

launcher_denial_setup() {
  LD_TMP="$(mktemp -d)"
  mkdir -p "$LD_TMP/bin" "$LD_TMP/home/.config" "$LD_TMP/home/.grok"
  local tool
  for tool in git revvault grok codex claude sudo node pnpm du find gh ssh; do
    printf "#!/bin/sh\nprintf \"%%s\\\\n\" \"%s \$*\" >> \"%s/calls.log\"\nexit 0\n" "$tool" "$LD_TMP" > "$LD_TMP/bin/$tool"
    chmod +x "$LD_TMP/bin/$tool"
  done
  printf "marker\n" > "$LD_TMP/home/.marker"
  : > "$LD_TMP/calls.log"
}

launcher_denial_cleanup() {
  [ -n "${LD_TMP:-}" ] && rm -rf "$LD_TMP"
}

_launcher_denial_snapshot() {
  (cd "$LD_TMP/home" && /usr/bin/find . -printf "%p %y %s %m %T@\n" | LC_ALL=C /usr/bin/sort)
}

# assert_launcher_denied <label> <launcher-path> [args...]
assert_launcher_denied() {
  local label="$1" launcher="$2" before after rc=0 out err calls
  shift 2
  before="$(_launcher_denial_snapshot)"
  : > "$LD_TMP/calls.log"
  out="$(cd "$LD_TMP/home" && /usr/bin/env -i HOME="$LD_TMP/home" PATH="$LD_TMP/bin:/usr/bin:/bin" \
    LANG=C.UTF-8 TERM=dumb REVEALUI_MCP_TOKEN="${LD_PRESET_TOKEN:-}" \
    /usr/bin/timeout 60 /usr/bin/bash "$launcher" "$@" </dev/null 2>"$LD_TMP/err")" || rc=$?
  err="$(cat "$LD_TMP/err")"
  after="$(_launcher_denial_snapshot)"
  calls="$(cat "$LD_TMP/calls.log")"
  if [ "$rc" -eq 1 ] && [[ "$err$out" == *revealfleet_agent_runtime_denied* ]]; then
    pass "$label: denied (exit 1, revealfleet_agent_runtime_denied)"
  else
    fail "$label: expected denial, rc=$rc err=${err:0:200}"
  fi
  if [ -z "$calls" ]; then
    pass "$label: no git, vault, vendor or sudo call"
  else
    fail "$label: tools ran before denial: ${calls:0:200}"
  fi
  if [ "$before" = "$after" ]; then
    pass "$label: HOME unchanged"
  else
    fail "$label: HOME changed before denial"
  fi
  if [[ "$out$err" == *rvui_dev_* ]] || [[ "$out$err" == *REVEALUI_MCP_TOKEN=* ]]; then
    fail "$label: token material on stdout or stderr"
  else
    pass "$label: no token material"
  fi
}
