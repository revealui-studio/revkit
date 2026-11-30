#!/usr/bin/env bash
# rfg, the RevealFleet Grok launcher (WSL / native Linux / macOS)
#
# Starts a Grok session rooted in a revealfleet repo with Level 1 RevealUI MCP
# env preloaded from revvault (REVEALUI_MCP_TOKEN + URL). Same fleet-root
# resolution as rfc. See docs/rfg-launcher.md.
#
# Usage:
#   rfg                  # use $PWD if inside the fleet (root or repo)
#   rfg revealui         # cd product checkout + load MCP env + exec grok
#   rfg / rfg . at fleet root starts a fleet-root session (does not exit 2)
#   rfg revealui --help  # trailing args pass through to grok
#   rfg revealui --worktree=label "…"  # worktree base = integration ref
#   rfg mint             # interactive device-token mint → revvault
#   rfg smoke            # auth/MCP health (no secret print)
#   rfg env              # print non-secret MCP URL + vault path (never the token)
#   rfg usage-delta <rfg-sid> [bare-sid]  # GAP-496 token delta vs bare grok
#   rfg bootstrap [path] # Rift-inspired: write .env.worktree (hash ports)
#   rfg claim …          # claim acquire|release|list|check|sweep
#   rfg open <repo> <label> [--claim surface] [--no-agent]
#                        # create ~/revealfleet/.wt/<label> from integration ref,
#                        # bootstrap env, optional claim, optional grok
#
# Override fleet root: REVEALFLEET_ROOT
# Non-strict (launch even if token missing): REVEALUI_MCP_ENV_STRICT=0
# Force worktree base ref: RFG_WORKTREE_REF=test
# Skip Grok vendor-hook attach: RFG_GROK_ATTACH_SKIP=1
# Audit-storm cleanup runs from the root sweeper timer, not this launcher.

set -euo pipefail

# Enter the kernel principal boundary before fleet libraries, Git synchronization,
# operator binary resolution or any vault lookup. No environment bypass.
_revealfleet_self="$(readlink -f "${BASH_SOURCE[0]}")"
_revealfleet_here="$(dirname "$_revealfleet_self")"
_revealfleet_runtime=""
for _revealfleet_candidate in \
  "$_revealfleet_here/../lib/agent-runtime.py" \
  "$(dirname "$_revealfleet_here")/lib/revkit/agent-runtime.py"
do
  if [ -f "$_revealfleet_candidate" ]; then
    _revealfleet_runtime="$_revealfleet_candidate"
    break
  fi
done
if [ -z "$_revealfleet_runtime" ]; then
  echo "revealfleet_agent_runtime_denied: maintained bootstrap policy required" >&2
  exit 1
fi
if ! /usr/bin/python3 -I "$_revealfleet_runtime" verify grok "$_revealfleet_self" >/dev/null 2>&1; then
  # Replace this operator process; a child exit code cannot authorize resuming
  # the original operator shell or loading its credentials.
  exec /usr/bin/python3 -I "$_revealfleet_runtime" guard grok "$_revealfleet_self" "$@"
fi

_load_fleet_root_lib() {
  local here f
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
  for f in \
    "$here/../lib/fleet-root.sh" \
    "$(dirname "$here")/lib/revkit/fleet-root.sh"
  do
    if [ -n "$f" ] && [ -f "$f" ]; then
      # shellcheck disable=SC1090
      . "$f"
      return $?
    fi
  done
  return 1
}
_load_fleet_root_lib || {
  echo "revealfleet: fleet-root.sh is missing or invalid" >&2
  exit 78
}
FLEET_ROOT="$(rfg_resolve_fleet_root)" || {
  _revealfleet_root_status=$?
  [ "$_revealfleet_root_status" -eq 1 ] || exit "$_revealfleet_root_status"
}
# Validate explicit planning before any sync, credentials or vendor action.
__rv_planning_root >/dev/null || {
  _revealfleet_root_status=$?
  [ "$_revealfleet_root_status" -eq 1 ] || exit "$_revealfleet_root_status"
}

die() { echo "rfg: $*" >&2; exit 1; }

# GAP-496: one jsonl row per rfg grok exec. Never the MCP token.
_rfg_stamp_launch() {
  local dir="${XDG_DATA_HOME:-$HOME/.local/share}/revealui/usage"
  mkdir -p "$dir" || return 0
  local ts cwd grok_path
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  cwd="$PWD"
  grok_path="${1:-grok}"
  python3 - "$dir/launches.jsonl" "$ts" "$cwd" "$grok_path" <<'PY' || true
import json, sys
path, ts, cwd, grok = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
row = {"ts": ts, "launcher": "rfg", "cwd": cwd, "grok": grok}
with open(path, "a", encoding="utf-8") as fh:
    fh.write(json.dumps(row, separators=(",", ":")) + "\n")
PY
}

# Fast-forward idle local integration refs (test/main). Never switches branches.
_sync_integration() {
  local repo="${1:-}"
  local planning script status
  planning="$(__rv_planning_root)" || {
    status=$?
    [ "$status" -eq 1 ] && return 0
    return "$status"
  }
  script="$planning/scripts/fleet-sync-integration.js"
  [ -f "$script" ] || return 0
  # Prefer the root-owned node over whatever is first on the operator PATH.
  local node_bin=node node_dir
  if node_dir="$(_rfg_trusted_node_dir)"; then
    node_bin="$node_dir/node"
  fi
  if [ -n "$repo" ]; then
    "$node_bin" "$script" --auto "$repo" >/dev/null || true
  else
    "$node_bin" "$script" --auto >/dev/null || true
  fi
}

case "$(uname -s 2>/dev/null)" in
  Linux | Darwin) : ;;
  *) die "must run in a POSIX shell (WSL, Linux, or macOS)" ;;
esac

# MCP env: in-tree lib, matched install prefix, then managed pin. Never $HOME/revealfleet.
_load_mcp_lib() {
  local here
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
  local candidates=(
    "$here/../lib/revealui-mcp-env.sh"
    "$(dirname "$here")/lib/revkit/revealui-mcp-env.sh"
  )
  local f
  for f in "${candidates[@]}"; do
    if [ -n "$f" ] && [ -f "$f" ]; then
      # shellcheck disable=SC1090
      . "$f"
      return $?
    fi
  done
  return 1
}

_revealui_mcp_env_load_embedded() {
  local vault_path="${REVEALUI_MCP_TOKEN_VAULT_PATH:-revealui/dev/mcp/cli-token}"
  local url="${REVEALUI_MCP_URL:-https://api.revealui.com/api/mcp}"
  local strict="${REVEALUI_MCP_ENV_STRICT:-0}"
  local quiet="${REVEALUI_MCP_ENV_QUIET:-0}"
  local token=""

  export REVEALUI_MCP_TOKEN_VAULT_PATH="$vault_path"
  export REVEALUI_MCP_URL="$url"

  if ! command -v revvault >/dev/null 2>&1; then
    [ "$quiet" = 1 ] || echo "revealui-mcp-env: revvault not on PATH" >&2
    [ "$strict" = 1 ] && return 1
    return 0
  fi

  token="$(revvault get --full "$vault_path" 2>/dev/null || true)"
  if [ -z "${token// }" ]; then
    [ "$quiet" = 1 ] || {
      echo "revealui-mcp-env: empty/missing token at revvault path: $vault_path" >&2
      echo "  mint: rfg mint" >&2
    }
    [ "$strict" = 1 ] && return 1
    return 0
  fi

  case "$token" in
    rvui_dev_*)
      if [ "${#token}" -ne 73 ]; then
        [ "$quiet" = 1 ] || echo "revealui-mcp-env: token length unexpected (${#token})" >&2
        [ "$strict" = 1 ] && return 1
        return 0
      fi
      ;;
    *)
      [ "$quiet" = 1 ] || echo "revealui-mcp-env: token shape invalid" >&2
      [ "$strict" = 1 ] && return 1
      return 0
      ;;
  esac

  export REVEALUI_MCP_TOKEN="$token"
  return 0
}

if _load_mcp_lib; then
  :
else
  _revealui_mcp_env_load() { _revealui_mcp_env_load_embedded; }
fi

load_mcp_strict() {
  REVEALUI_MCP_ENV_STRICT="${REVEALUI_MCP_ENV_STRICT:-1}"
  export REVEALUI_MCP_ENV_STRICT
  _revealui_mcp_env_load
}

resolve_grok() {
  printf '%s\n' "$REVEALFLEET_AGENT_EXECUTABLE"
}

# True when a path and every ancestor are owned by root and not group or
# other writable, so no operator process can replace what it names.
_rfg_root_owned_chain() {
  local p="$1" owner mode
  while :; do
    [ -e "$p" ] || return 1
    owner="$(/usr/bin/stat -c %u -- "$p" 2>/dev/null)" || return 1
    mode="$(/usr/bin/stat -c %a -- "$p" 2>/dev/null)" || return 1
    [ "$owner" = 0 ] || return 1
    [ $(( 8#$mode & 8#022 )) -eq 0 ] || return 1
    [ "$p" = / ] && return 0
    p="${p%/*}"
    [ -n "$p" ] || p=/
  done
}

# The directory of a node that only root can change: /usr/bin, /usr/local/bin
# or the pinned toolchains under /opt/revealfleet/toolchains (newest first).
# Both the candidate's resolved directory and the resolved binary must be
# root owned all the way up; the resolved directory is what goes on PATH.
# Candidates may be passed as arguments.
_rfg_trusted_node_dir() {
  local c real dir
  local -a found
  if [ "$#" -eq 0 ]; then
    mapfile -t found < <(compgen -G '/opt/revealfleet/toolchains/node-*/bin/node' | LC_ALL=C sort -rV)
    set -- /usr/bin/node /usr/local/bin/node ${found[@]+"${found[@]}"}
  fi
  for c in "$@"; do
    case "$c" in /*) ;; *) continue ;; esac
    [ -x "$c" ] || continue
    real="$(readlink -f -- "$c" 2>/dev/null)" || continue
    [ -f "$real" ] || continue
    dir="$(readlink -f -- "${c%/*}" 2>/dev/null)" || continue
    _rfg_root_owned_chain "$dir" || continue
    _rfg_root_owned_chain "$real" || continue
    printf '%s\n' "$dir"
    return 0
  done
  return 1
}

# Launch grok with system tool dirs first, then the root-owned node
# toolchain, so a planted sh, env or node earlier on the operator PATH cannot
# run in place of the real tool when grok spawns /etc/grok hooks. The
# resolved grok path is absolute and unaffected.
_rfg_exec_grok() {
  local bin="$1" node_dir=""
  shift
  node_dir="$(_rfg_trusted_node_dir)" || node_dir=""
  case "$node_dir" in
    "")
      printf 'rfg: WARNING: no root-owned node found; grok hooks resolve node from PATH\n' >&2
      PATH="/usr/bin:/bin${PATH:+:$PATH}" ;;
    /usr/bin | /bin) PATH="/usr/bin:/bin${PATH:+:$PATH}" ;;
    *) PATH="/usr/bin:/bin:$node_dir${PATH:+:$PATH}" ;;
  esac
  export PATH
  exec "$bin" "$@"
}

# Integration base for new worktrees: origin/test when present, else origin/main.
# Owner hardline 2026-07-21: never inherit a feature-branch HEAD as the worktree parent.
_resolve_integration_ref() {
  local repo="$1"
  if [ -n "${RFG_WORKTREE_REF:-}" ]; then
    echo "$RFG_WORKTREE_REF"
    return 0
  fi
  if [ -d "$repo/.git" ] || [ -f "$repo/.git" ]; then
    if git -C "$repo" rev-parse --verify --quiet origin/test >/dev/null 2>&1; then
      echo "test"
      return 0
    fi
    if git -C "$repo" rev-parse --verify --quiet origin/main >/dev/null 2>&1; then
      echo "main"
      return 0
    fi
  fi
  # revealui and most fleet product repos use test even before first fetch
  case "${repo##*/}" in
    revealui) echo "test"; return 0 ;;
  esac
  echo "main"
}

# If argv requests a worktree and no --ref/--worktree-ref is set, inject --ref <integration>.
# Grok defaults worktree base to the source checkout HEAD; that is wrong on feature branches.
_inject_worktree_ref() {
  local has_worktree=0 has_ref=0
  local -a out=()
  local arg next

  while [ "$#" -gt 0 ]; do
    arg="$1"
    shift
    case "$arg" in
      -w | --worktree)
        has_worktree=1
        out+=("$arg")
        # optional name: next token if not a flag
        if [ "$#" -gt 0 ]; then
          next="$1"
          case "$next" in
            -*) ;;
            *)
              out+=("$next")
              shift
              ;;
          esac
        fi
        ;;
      --worktree=* | -w=*)
        has_worktree=1
        out+=("$arg")
        ;;
      --ref | --worktree-ref)
        has_ref=1
        out+=("$arg")
        if [ "$#" -gt 0 ]; then
          out+=("$1")
          shift
        fi
        ;;
      --ref=* | --worktree-ref=*)
        has_ref=1
        out+=("$arg")
        ;;
      *)
        out+=("$arg")
        ;;
    esac
  done

  if [ "$has_worktree" -eq 1 ] && [ "$has_ref" -eq 0 ]; then
    local ref
    ref="$(_resolve_integration_ref "$target")"
    set -- --ref "$ref" "${out[@]}"
  else
    set -- "${out[@]}"
  fi

  # Export reconstructed argv via global array for the caller (bash cannot return arrays).
  RFG_GROK_ARGS=("$@")
}

list_repos() {
  local d
  for d in "$FLEET_ROOT"/*/ "$FLEET_ROOT"/.*/; do
    [ -e "${d}.git" ] || continue
    d="${d%/}"; echo "  ${d##*/}"
  done
}

# Resolve a fleet helper installed next to rfg.sh or still in the revkit tree.
_resolve_helper() {
  local name="$1"
  local d c
  d="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
  for c in \
    "$d/$name" \
    "/usr/local/bin/$name" \
    "$HOME/.local/bin/$name"
  do
    [ -n "$c" ] && [ -x "$c" ] && { echo "$c"; return 0; }
  done
  return 1
}

_load_grok_attach_lib() {
  local here f
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
  for f in \
    "$here/../lib/grok-attach.sh" \
    "$(dirname "$here")/lib/revkit/grok-attach.sh"
  do
    if [ -n "$f" ] && [ -f "$f" ]; then
      # shellcheck disable=SC1090
      . "$f"
      return $?
    fi
  done
  return 1
}

_load_worktree_env_lib() {
  local here candidates f
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
  candidates=(
    # Installed layout: /usr/local/bin/rfg.sh → /usr/local/lib/revkit/worktree-env.sh
    "$here/../lib/worktree-env.sh"
    "$(dirname "$here")/lib/revkit/worktree-env.sh"
  )
  for f in "${candidates[@]}"; do
    if [ -n "$f" ] && [ -f "$f" ]; then
      # shellcheck disable=SC1090
      . "$f"
      return $?
    fi
  done
  return 1
}

cmd="${1:-}"
case "$cmd" in
  mint|smoke|env|help|--help|-h) ;;
  *)
    [ -n "${FLEET_ROOT:-}" ] || die "fleet root not found (set REVEALFLEET_ROOT or re-run bootstrap)"
    ;;
esac
case "$cmd" in
  mint)
    shift || true
    helper="$(_resolve_helper revealui-mcp-mint.sh)" || die "revealui-mcp-mint.sh not installed (re-run revkit bootstrap)"
    exec "$helper" "$@"
    ;;
  smoke)
    shift || true
    helper="$(_resolve_helper revealui-mcp-smoke.sh)" || die "revealui-mcp-smoke.sh not installed (re-run revkit bootstrap)"
    exec "$helper" "$@"
    ;;
  env)
    # Load to validate the vault, then drop the token before any print.
    # Printing REVEALUI_MCP_TOKEN is stdout secret-exfil (history, tmux, agents).
    REVEALUI_MCP_ENV_STRICT=1
    export REVEALUI_MCP_ENV_STRICT
    _revealui_mcp_env_load || exit 1
    unset REVEALUI_MCP_TOKEN
    printf 'export REVEALUI_MCP_URL=%q\n' "$REVEALUI_MCP_URL"
    printf 'export REVEALUI_MCP_TOKEN_VAULT_PATH=%q\n' "$REVEALUI_MCP_TOKEN_VAULT_PATH"
    echo "rfg env: token not printed. Load MCP with rfg <repo>, rfg mint, or rfg smoke." >&2
    exit 0
    ;;
  usage-delta)
    shift || true
    exec python3 "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../lib/rfg-usage-delta.py" "$@"
    ;;
  bootstrap)
    shift || true
    _load_worktree_env_lib || {
      _revealfleet_root_status=$?
      [ "$_revealfleet_root_status" -eq 78 ] && exit 78
      die "worktree-env.sh not found (re-run revkit bootstrap)"
    }
    path="${1:-$PWD}"
    label="${2:-}"
    envf="$(rfg_write_worktree_env "$path" "$label")"
    echo "rfg: wrote $envf"
    # shellcheck disable=SC1090
    set -a
    # shellcheck disable=SC1090
    . "$envf"
    set +a
    echo "rfg: RFG_PORT_BASE=${RFG_PORT_BASE:-?} MARKETING_PORT=${MARKETING_PORT:-?} API_PORT=${API_PORT:-?}"
    exit 0
    ;;
  claim)
    shift || true
    _load_worktree_env_lib || {
      _revealfleet_root_status=$?
      [ "$_revealfleet_root_status" -eq 78 ] && exit 78
      die "worktree-env.sh not found (re-run revkit bootstrap)"
    }
    sub="${1:-list}"
    shift || true
    case "$sub" in
      acquire | take)
        repo="${1:-}"; surface="${2:-}"; ttl="${3:-24}"
        [ -n "$repo" ] && [ -n "$surface" ] || die "usage: rfg claim acquire <repo> <surface> [ttl_hours]"
        rfg_claim_acquire "$repo" "$surface" "$ttl"
        ;;
      release | drop)
        repo="${1:-}"; surface="${2:-}"
        [ -n "$repo" ] && [ -n "$surface" ] || die "usage: rfg claim release <repo> <surface>"
        rfg_claim_release "$repo" "$surface"
        ;;
      list)
        rfg_claim_list "${1:-}"
        ;;
      check)
        repo="${1:-}"; surface="${2:-}"
        [ -n "$repo" ] && [ -n "$surface" ] || die "usage: rfg claim check <repo> <surface>"
        rfg_claim_check "$repo" "$surface"
        ;;
      sweep)
        rfg_claim_sweep
        ;;
      *)
        die "usage: rfg claim acquire|release|list|check|sweep …"
        ;;
    esac
    exit 0
    ;;
  open)
    # rfg open <repo> <label> [--claim surface] [--no-agent] [extra grok args…]
    shift || true
    _load_worktree_env_lib || {
      _revealfleet_root_status=$?
      [ "$_revealfleet_root_status" -eq 78 ] && exit 78
      die "worktree-env.sh not found (re-run revkit bootstrap)"
    }
    open_repo="${1:-}"
    open_label="${2:-}"
    [ -n "$open_repo" ] && [ -n "$open_label" ] || die "usage: rfg open <repo> <label> [--claim surface] [--no-agent] [grok-args…]"
    shift 2 || true
    claim_surface=""
    no_agent=0
    open_extra=()
    while [ "$#" -gt 0 ]; do
      case "$1" in
        --claim)
          claim_surface="${2:-}"
          [ -n "$claim_surface" ] || die "--claim requires a surface id"
          shift 2
          ;;
        --claim=*)
          claim_surface="${1#--claim=}"
          shift
          ;;
        --no-agent)
          no_agent=1
          shift
          ;;
        *)
          open_extra+=("$1")
          shift
          ;;
      esac
    done

    case "$open_repo" in
      . | .. | */* | -*) die "repo name must be a single fleet checkout (got '$open_repo')" ;;
    esac
    case "$open_label" in
      . | .. | */* | -*) die "label must be a single path segment (got '$open_label')" ;;
    esac
    source_repo="$FLEET_ROOT/$open_repo"
    [ -d "$source_repo" ] || die "no such fleet repo: $open_repo"
    wt_root="$(rfg_wt_root)"
    wt_path="$wt_root/$open_label"
    ref="$(_resolve_integration_ref "$source_repo")"

    if [ -e "$wt_path" ]; then
      echo "rfg: worktree path exists: $wt_path (bootstrap only)" >&2
    else
      mkdir -p "$wt_root"
      echo "rfg: syncing origin/$ref …" >&2
      _sync_integration "$source_repo"
      git -C "$source_repo" fetch origin "$ref" 2>/dev/null || git -C "$source_repo" fetch origin || true
      base="origin/$ref"
      if ! git -C "$source_repo" rev-parse --verify --quiet "$base" >/dev/null 2>&1; then
        base="$ref"
      fi
      branch="feat/${open_label}"
      # If branch exists, attach worktree to it; else create.
      if git -C "$source_repo" show-ref --verify --quiet "refs/heads/$branch"; then
        git -C "$source_repo" worktree add "$wt_path" "$branch"
      else
        git -C "$source_repo" worktree add -b "$branch" "$wt_path" "$base"
      fi
      echo "rfg: created $wt_path ($branch from $base)" >&2
    fi

    envf="$(rfg_write_worktree_env "$wt_path" "$open_label")"
    echo "rfg: bootstrap $envf" >&2

    if [ -n "$claim_surface" ]; then
      RFG_CLAIM_WORKTREE="$wt_path"
      RFG_CLAIM_AGENT="${RFG_CLAIM_AGENT:-grok}"
      export RFG_CLAIM_WORKTREE RFG_CLAIM_AGENT
      claim_file="$(rfg_claim_acquire "$open_repo" "$claim_surface")" || die "claim failed for $claim_surface"
      echo "rfg: claimed $claim_file" >&2
    fi

    if [ "$no_agent" -eq 1 ]; then
      echo "$wt_path"
      exit 0
    fi

    grok_bin="$(resolve_grok)" || die "grok not found on PATH or in ~/.grok/bin / ~/.local/bin"
    load_mcp_strict || die "MCP env not ready (mint with: rfg mint)"
    cd "$wt_path"
    _load_grok_attach_lib && rfg_attach_grok_constitution && rfg_attach_grok_hooks "$wt_path"
    # shellcheck disable=SC1090
    set -a
    # shellcheck disable=SC1090
    . "$envf"
    set +a
    _rfg_stamp_launch "$grok_bin"
    _rfg_exec_grok "$grok_bin" "${open_extra[@]}"
    ;;
  -h | --help | help)
    sed -n '2,28p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
esac

repo="${1:-}"
if [ -n "${repo:-}" ]; then
  shift
fi

rfg_resolve_launch_target "$FLEET_ROOT" "${repo:-}" "$PWD" && rc=0 || rc=$?
case "$rc" in
  0)
    target="$RFG_LAUNCH_TARGET"
    if [ "${RFG_LAUNCH_KEEP_FLAGS:-0}" = 1 ]; then
      set -- "$repo" "$@"
    fi
    ;;
  2)
    echo "rfg: name a fleet repo, e.g. 'rfg revealui'. Available:" >&2
    list_repos >&2
    exit 2
    ;;
  *)
    if [ -n "${repo:-}" ]; then
      case "$repo" in
        -*) die "name a fleet repo before grok flags, or cd into the fleet root / a repo" ;;
        .. | ../* | */.. | */../* | /* | */*) die "repo name must be a single fleet checkout (got '$repo')" ;;
        *) die "no such fleet repo: '$repo' (under $FLEET_ROOT)" ;;
      esac
    fi
    die "could not resolve launch target"
    ;;
esac

_load_grok_attach_lib || die "grok-attach.sh not found (re-run revkit bootstrap)"

grok_bin="$(resolve_grok)" || die "grok not found on PATH or in ~/.grok/bin / ~/.local/bin"

_sync_integration "$target"

load_mcp_strict || die "MCP env not ready (mint with: rfg mint)"

RFG_GROK_ARGS=("$@")
_inject_worktree_ref "$@"
set -- "${RFG_GROK_ARGS[@]}"

cd "$target"
_load_grok_attach_lib && rfg_attach_grok_constitution && rfg_attach_grok_hooks "$target"
_rfg_stamp_launch "$grok_bin"
_rfg_exec_grok "$grok_bin" "$@"
