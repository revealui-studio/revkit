# shellcheck shell=bash
# rfg — RevealFleet Grok launcher: short command + completion (interactive).
#
# Implementation: shell/bin/rfg.sh (installed by bootstrap to /usr/local/bin
# or ~/.local/bin). Loads RevealUI MCP token from revvault and execs grok.
# See docs/rfg-launcher.md.

rfg() {
  if [ ! -x /usr/local/bin/rfg.sh ]; then
    echo "rfg: accepted runtime launcher absent; reviewed RevKit runtime bootstrap required" >&2
    return 1
  fi
  /usr/local/bin/rfg.sh "$@"
}

# Muscle memory / parallel to rf/rfclaude
alias rfgrok='rfg'
alias grok-rv='rfg'

# Bash tab-completion: first arg = fleet repo (same as rfc)
if [ -n "${BASH_VERSION:-}" ] && command -v complete >/dev/null 2>&1; then
  _rfg_complete() {
    [ "${COMP_CWORD:-0}" -eq 1 ] || return 0
    local root="${REVEALFLEET_ROOT:-}"
    [ -n "$root" ] || return 0
    local cur="${COMP_WORDS[COMP_CWORD]}"
    local d repos=(mint smoke env bootstrap claim open help)
    [ "${COMP_WORDS[0]:-}" != rfx ] || repos+=(auth)
    for d in "$root"/*/ "$root"/.*/; do
      [ -e "${d}.git" ] || continue
      d="${d%/}"; repos+=("${d##*/}")
    done
    mapfile -t COMPREPLY < <(compgen -W "${repos[*]}" -- "$cur")
  }
  complete -F _rfg_complete rfg
  complete -F _rfg_complete rfgrok
  complete -F _rfg_complete rfx
fi
