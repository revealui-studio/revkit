#!/usr/bin/env bash
# rfx - revealfleet Codex launcher (WSL / native Linux principal boundary)
#
# Starts an OpenAI Codex CLI session rooted in a revealfleet repo with the same
# fleet root, worktree env, storm preflight and Level 1 RevealUI MCP env as rfg.
# Codex counterpart of rfg (Grok) and rfc (Claude).
#
# Usage:
#   rfx                  # use $PWD if inside the fleet (root or repo)
#   rfx revealui         # cd product checkout + load MCP env + exec codex
#   rfx / rfx . at fleet root resolves the reviewed default target
#   rfx revealui -- --search "fix x"  # args after -- pass through to codex
#   rfx -- <codex args>  # $PWD target, everything after -- goes to codex
#   rfx --dry-run [repo] [-- args]    # print the launch plan; no sweep, no exec
#   rfx auth login       # fresh device-code sign-in in the private Codex home
#   rfx auth status      # check private Codex sign-in; no MCP token required
#   rfx updates          # show maintained automatic upgrade status
#   rfx mint             # interactive device-token mint to revvault
#   rfx smoke            # auth/MCP health (no secret print)
#   rfx env              # print non-secret MCP URL + vault path (never the token)
#   rfx bootstrap [path] # write .env.worktree (hash ports)
#   rfx claim ...        # claim acquire|release|list|check|sweep
#   rfx open <repo> <label> [--claim surface] [--no-agent] [-- codex args]
#                        # create <fleet>/.wt/<label> from the integration ref,
#                        # bootstrap env, optional claim, optional codex
#
# Override fleet root: REVEALFLEET_ROOT
# Skip MCP load: REVEALUI_MCP_ENV_SKIP=1
# Non-strict (launch even if token missing): REVEALUI_MCP_ENV_STRICT=0
# Skip RevealUI MCP attach flags for codex: RFX_MCP_ATTACH_SKIP=1
# Worktree base is the trusted canonical policy PR base; CLI worktree overrides are refused.
# Dry run: RFX_DRY_RUN=1 (same as --dry-run)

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
_rfx_preverify_digest="$(/usr/bin/python3 -I -c 'import json; print(json.load(open("/etc/revealfleet/agents/runtime.json"))["policy"]["sourceSha256"])')" || {
  echo "revealfleet_agent_runtime_denied: active manifest unavailable" >&2
  exit 1
}
if [[ ! "$_rfx_preverify_digest" =~ ^[a-f0-9]{64}$ ]]; then
  echo "revealfleet_agent_runtime_denied: invalid active generation" >&2
  exit 1
fi
if ! /usr/bin/python3 -I "$_revealfleet_runtime" verify codex "$_revealfleet_self" >/dev/null 2>&1; then
  # Replace this operator process; a child exit code cannot authorize resuming
  # the original operator shell or loading its credentials.
  exec /usr/bin/python3 -I "$_revealfleet_runtime" guard codex "$_revealfleet_self" "$@"
fi

# Resolve the accepted launcher artifact for its matched immutable libraries.
_rfx_self="$(readlink -f "${BASH_SOURCE[0]}" 2>/dev/null || printf '%s' "${BASH_SOURCE[0]}")"
RFX_HERE="$(cd "$(dirname "$_rfx_self")" 2>/dev/null && pwd)"

die() { echo "rfx: $*" >&2; exit 1; }

# The accepted /usr/local/bin launcher is a copied artifact, not necessarily a
# path inside agent-runtime/<digest>. Native verify above checked its custody;
# bind its exact bytes and the matched broker to one active source generation.
readonly RFX_RUNTIME_MANIFEST=/etc/revealfleet/agents/runtime.json
readonly RFX_RUNTIME_STORE=/usr/local/lib/revkit/agent-runtime
_rfx_pin_runtime() {
  /usr/bin/python3 -I - "$RFX_RUNTIME_MANIFEST" "$_revealfleet_self" "$_revealfleet_runtime" <<'PY'
import hashlib, json, re, sys
manifest, launcher, broker = sys.argv[1:]
data = json.load(open(manifest, encoding='utf8'))
digest = data['policy']['sourceSha256']
if not re.fullmatch('[a-f0-9]{64}', digest):
    raise ValueError('invalid active source digest')
for key, path in [('shell/bin/rfx.sh', launcher), ('shell/lib/agent-runtime.py', broker)]:
    expected = data['files'][key]
    actual = hashlib.sha256(open(path, 'rb').read()).hexdigest()
    if actual != expected:
        raise ValueError('accepted launcher/runtime differs from active generation')
print(digest)
PY
}
RFX_SOURCE_DIGEST="$(_rfx_pin_runtime)" || die "accepted launcher/runtime generation changed"
[ "$RFX_SOURCE_DIGEST" = "$_rfx_preverify_digest" ] || die "active generation changed during native verify"
readonly RFX_SOURCE_DIGEST

_rfx_assert_generation() {
  /usr/bin/python3 -I - "$RFX_RUNTIME_MANIFEST" "$RFX_SOURCE_DIGEST" <<'PY' || die "active runtime generation changed; retry reviewed launch"
import json, sys
manifest, pinned = sys.argv[1:]
if json.load(open(manifest, encoding='utf8'))['policy']['sourceSha256'] != pinned:
    raise ValueError('active runtime generation changed')
PY
}

# Managed libraries come from the same immutable runtime generation as the
# accepted launcher. A mutable source-tree or unversioned sibling cannot win.
_rfx_source_lib() {
  local f="$RFX_RUNTIME_STORE/$RFX_SOURCE_DIGEST/shell/lib/$1"
  [ -f "$f" ] || return 1
  # shellcheck disable=SC1090
  . "$f"
}

_rfx_source_lib fleet-root.sh || rfg_resolve_fleet_root() {
  if [ -n "${REVEALFLEET_ROOT:-}" ]; then printf '%s\n' "$REVEALFLEET_ROOT"; return 0; fi
  return 1
}
FLEET_ROOT="$(rfg_resolve_fleet_root)" || true

case "$(uname -s 2>/dev/null)" in
  Linux | Darwin) : ;;
  *) die "must run in a POSIX shell (WSL, Linux, or macOS)" ;;
esac

RFX_DRY_RUN="${RFX_DRY_RUN:-0}"
if [ "${1:-}" = "--dry-run" ] || [ "${1:-}" = "-n" ]; then
  RFX_DRY_RUN=1
  shift
fi

# Mode: rfg does not set REVEALUI_MODE; it inherits it from the shell. rfx does
# the same and only resolves it for the dry-run report.
_rfx_mode_report() {
  local pref="unknown"
  if _rfx_source_lib revkit-mode.sh; then
    pref="$(revkit_resolve_mode 2>/dev/null || echo fleet)"
  fi
  printf 'inherited REVEALUI_MODE=%s (resolved preference: %s)\n' "${REVEALUI_MODE:-<unset>}" "$pref"
}

# GAP-496 style launch stamp, one jsonl row per exec. Never the MCP token.
_rfx_stamp_launch() {
  local dir="${XDG_DATA_HOME:-$HOME/.local/share}/revealui/usage"
  mkdir -p "$dir" || die "launch intent receipt directory unavailable"
  /usr/bin/python3 -I -B - "$dir/launches.jsonl" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$PWD" "${1:-codex}" "$_revealfleet_runtime" "$RFX_NATIVE_CONTEXT_SELECTOR" "$RFX_NATIVE_PAYLOAD_SHA" "$RFX_SOURCE_DIGEST" <<'PY'
import hashlib, json, os, re, stat, subprocess, sys
path, ts, cwd, binary, broker, selector, expected, generation = sys.argv[1:]
if not all(re.fullmatch('[a-f0-9]{64}', x) for x in (selector, expected, generation)):
    raise ValueError('launch intent pins differ')
result = subprocess.run(['/usr/bin/python3', '-I', '-B', broker, 'instruction-context-consume', selector],
                        capture_output=True, timeout=30)
if result.returncode or hashlib.sha256(result.stdout).hexdigest() != expected:
    raise ValueError('instruction context changed before launch')
row = {'ts': ts, 'launcher': 'rfx', 'cwd': cwd, 'agent': 'codex', 'bin': binary,
       'status': 'managed-exec-intent', 'instructionContextSha256': selector,
       'instructionPayloadSha256': expected, 'runtimeSourceSha256': generation,
       'actualSessionDeliveryObserved': False}
data = (json.dumps(row, separators=(',', ':')) + '\n').encode()
fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
try:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_mode & 0o022:
        raise ValueError('launch intent file differs')
    offset = 0
    while offset < len(data):
        written = os.write(fd, data[offset:])
        if written <= 0:
            raise OSError('launch intent write failed')
        offset += written
    os.fsync(fd)
finally:
    os.close(fd)
PY
}

# Fast-forward idle local integration refs (test/main). Never switches branches.
_sync_integration() {
  local repo="${1:-}"
  local script="$FLEET_ROOT/.jv/scripts/fleet-sync-integration.js"
  [ -f "$script" ] || return 0
  if [ -n "$repo" ]; then
    node "$script" --auto "$repo" >/dev/null || true
  else
    node "$script" --auto >/dev/null || true
  fi
}

# MCP env: shared revkit loader only. rfg also embeds a fallback copy of the
# loader; rfx fails closed instead of carrying a third copy.
if ! _rfx_source_lib revealui-mcp-env.sh; then
  _revealui_mcp_env_load() {
    echo "revealui-mcp-env: revealui-mcp-env.sh not found (re-run revkit bootstrap)" >&2
    [ "${REVEALUI_MCP_ENV_STRICT:-0}" = 1 ] && return 1
    return 0
  }
fi

load_mcp_strict() {
  if [ "${REVEALUI_MCP_ENV_SKIP:-0}" = 1 ]; then
    return 0
  fi
  REVEALUI_MCP_ENV_STRICT="${REVEALUI_MCP_ENV_STRICT:-1}"
  export REVEALUI_MCP_ENV_STRICT
  _revealui_mcp_env_load
}

resolve_codex() {
  printf '%s\n' "$REVEALFLEET_AGENT_EXECUTABLE"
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
  case "${repo##*/}" in
    revealui) echo "test"; return 0 ;;
  esac
  echo "main"
}

# rfg injects --ref <integration> into grok --worktree. Codex --worktree takes no
# base ref and starts from the checkout HEAD, so rfx refuses it unless HEAD is
# already the integration branch. Use `rfx open <repo> <label>` instead.
_rfx_guard_codex_worktree() {
  local root="$1"
  shift
  [ "${RFG_WORKTREE_REF_SKIP:-0}" = 1 ] && return 0
  local a has=0
  for a in "$@"; do
    case "$a" in
      --worktree | --worktree=*) has=1 ;;
    esac
  done
  [ "$has" -eq 1 ] || return 0
  local ref head
  ref="$(_resolve_integration_ref "$root")"
  head="$(git -C "$root" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
  if [ "$head" != "$ref" ]; then
    die "codex --worktree would branch from HEAD '$head', not integration '$ref'. Use: rfx open <repo> <label> (or RFG_WORKTREE_REF_SKIP=1)"
  fi
}

# Audit-storm preflight. The fleet copy in .jv/scripts is tried first because it
# carries the agent-ancestor guard; the installed copy can lag until the owner
# reinstalls it under /usr/local/lib/revkit.
_rfx_storm_preflight() {
  local f
  for f in \
    "${FLEET_ROOT:+$FLEET_ROOT/.jv/scripts/rfg-storm-preflight.sh}" \
    "$RFX_HERE/../lib/revkit/rfg-storm-preflight.sh" \
    "$RFX_HERE/../lib/rfg-storm-preflight.sh" \
    /usr/local/lib/revkit/rfg-storm-preflight.sh
  do
    if [ -n "$f" ] && [ -x "$f" ]; then
      if [ "$RFX_DRY_RUN" = 1 ]; then
        echo "storm preflight: would run $f"
      else
        "$f" || true
      fi
      return 0
    fi
  done
  [ "$RFX_DRY_RUN" = 1 ] && echo "storm preflight: none found"
  return 0
}

_toml_str() {
  # JSON string escapes are valid TOML basic-string escapes, including newline.
  /usr/bin/python3 -I -c 'import json,sys; print(json.dumps(sys.argv[1], ensure_ascii=False).replace(chr(127), chr(92)+"u007f"), end="")' "$1"
}
# Extra codex argv built by rfx. Placed before the pass-through args so a user
# -c of the same key comes later on the command line.
RFX_CODEX_PRE=()

# This selector was set by native enter after completed admission verification.
# The current broker revalidates root custody, active source, cwd, UID and the
# exact root-reviewed policy payload. An agent-set selector cannot grant access.
# Bash strips trailing newlines from command substitution. Append a sentinel
# only after successful broker output, then remove that one sentinel.
_rfx_native_context="$(
  /usr/bin/python3 -I "$_revealfleet_runtime" instruction-context-consume "${REVEALFLEET_LAUNCH_CONTEXT:?native instruction context required}" || exit
  printf '\001'
)" || die "native instruction context unavailable"
_rfx_native_context="${_rfx_native_context%$'\001'}"
readonly RFX_NATIVE_CONTEXT_SELECTOR="$REVEALFLEET_LAUNCH_CONTEXT"
RFX_NATIVE_PAYLOAD_SHA="$(/usr/bin/printf '%s' "$_rfx_native_context" | /usr/bin/sha256sum | /usr/bin/cut -d ' ' -f 1)" || die "instruction payload digest unavailable"
readonly RFX_NATIVE_PAYLOAD_SHA
RFX_CODEX_PRE+=(-c "developer_instructions=$(_toml_str "$_rfx_native_context")")

# RevealUI MCP attach. rfg exports REVEALUI_MCP_TOKEN/URL and the product's
# committed .grok/config.toml references them. Codex has no project config in
# the product, so rfx passes -c overrides. Only the env var NAME goes on argv;
# Codex reads the bearer token from the environment.
_rfx_mcp_args() {
  [ "${RFX_MCP_ATTACH_SKIP:-0}" = 1 ] && return 0
  [ -n "${REVEALUI_MCP_TOKEN:-}" ] || return 0
  local cfg="${CODEX_HOME:-$HOME/.codex}/config.toml"
  if [ -f "$cfg" ] && grep -Eq '^\[mcp_servers\.("?)revealui("?)\]' "$cfg"; then
    return 0
  fi
  case "${REVEALUI_MCP_URL:-}" in
    https://* | http://*) : ;;
    *) echo "rfx: REVEALUI_MCP_URL is not an http(s) URL; skipping MCP attach" >&2; return 0 ;;
  esac
  RFX_CODEX_PRE+=(
    -c "mcp_servers.revealui.url=$(_toml_str "$REVEALUI_MCP_URL")"
    -c 'mcp_servers.revealui.bearer_token_env_var="REVEALUI_MCP_TOKEN"'
    -c 'mcp_servers.revealui.startup_timeout_sec=45'
    -c 'mcp_servers.revealui.tool_timeout_sec=120'
  )
}

# Codex reads AGENTS.override.md / AGENTS.md from the git root down to the cwd.
_rfx_has_agents_md() {
  local dir="$1" top cur
  [ -d "$dir" ] || return 1
  top="$(git -C "$dir" rev-parse --show-toplevel 2>/dev/null || printf '%s' "$dir")"
  cur="$(cd "$dir" && pwd -P)"
  top="$(cd "$top" && pwd -P)"
  while :; do
    if [ -s "$cur/AGENTS.override.md" ] || [ -s "$cur/AGENTS.md" ]; then
      return 0
    fi
    [ "$cur" = "$top" ] && break
    case "$cur" in "$top"/*) cur="$(dirname "$cur")" ;; *) break ;; esac
  done
  return 1
}

# Always supply the reviewed operational payload, regardless of AGENTS presence.
# Matched, reviewed policy helper. No home-policy copy or PR-head execution.
_rfx_policy() {
  local helper
  _rfx_assert_generation
  helper="$RFX_RUNTIME_STORE/$RFX_SOURCE_DIGEST/shell/lib/codex-project-policy.py"
  [ -f "$helper" ] || die "required Codex policy adapter missing; use reviewed runtime update"
  /usr/bin/python3 -I "$helper" "$@"
}

_rfx_policy_context() {
  local result
  result="$(_rfx_policy context "$FLEET_ROOT" "$1")" || die "trusted target/policy unresolved (read-only shell inspection remains available)"
  RFX_POLICY_TARGET="$(/usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["target"])' <<<"$result")"
  RFX_POLICY_TEXT="$(/usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["instructions"])' <<<"$result")"
  RFX_POLICY_BASE="$(/usr/bin/python3 -I -c 'import json,sys; print(json.load(sys.stdin)["prBase"])' <<<"$result")"
}

_rfx_revealui_pointer() { :; }
# Only the CLI arguments before `--` can select a command or change launch
# configuration. Keep this grammar narrow until a pinned Codex CLI is reviewed.
# In particular, prompt words after `--` are never lifecycle commands.
_rfx_policy_config() {
  local setting="$1" key
  [[ "$setting" == *=* ]] || die "Codex -c requires KEY=VALUE"
  key="${setting%%=*}"
  key="${key//[[:space:]]/}"
  [[ "$key" =~ ^[a-zA-Z_][a-zA-Z0-9_-]*(\.[a-zA-Z_][a-zA-Z0-9_-]*)*$ ]] || die "quoted or escaped configuration keys require separate review"
  case "$key" in
    *developer_instructions*|*model_instructions_file*|*project_doc*)
      die "policy configuration override refused" ;;
  esac
}

_rfx_resume_id() {
  # Codex session IDs are UUIDs. Other selectors need separate review.
  [[ "$1" =~ ^[[:xdigit:]]{8}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{4}-[[:xdigit:]]{12}$ ]] ||
    die "explicit UUID session ID required for resume"
}

# A CLI cwd/config override would invalidate the reviewed payload. Resume must
# identify a session admitted for this target; --last/picker is ambiguous.
_rfx_policy_argv() {
  local target="$1" arg command=start resume_id="" setting prompt_seen=0
  shift
  while [ "$#" -gt 0 ]; do
    arg="$1"
    case "$arg" in
      --)
        shift
        if [ "$command" = resume ] && [ -z "$resume_id" ]; then
          [ "$#" -gt 0 ] || die "explicit reviewed resume ID required"
          _rfx_resume_id "$1"
          resume_id="$1"
        fi
        break ;;
      -C|--cd|--cd=*|-C?*|--worktree|--worktree=*)
        die "target overrides require a new reviewed rfx target/worktree launch" ;;
      -c|--config)
        [ "$#" -ge 2 ] || die "Codex -c requires KEY=VALUE"
        _rfx_policy_config "$2"
        shift 2 ;;
      -c?*|--config=*)
        setting="${arg#-c}"
        [ "${arg#--config=}" = "$arg" ] || setting="${arg#--config=}"
        _rfx_policy_config "$setting"
        shift ;;
      -m|--model|-p|--profile|-s|--sandbox|-a|--ask-for-approval|--approval-policy|-i|--image)
        [ "$#" -ge 2 ] && [ -n "$2" ] || die "Codex option $arg requires a value"
        shift 2 ;;
      --model=*|--profile=*|--sandbox=*|--ask-for-approval=*|--approval-policy=*|--image=*)
        shift ;;
      --search|--full-auto|--no-alt-screen|--oss|--help|-h|--version|-V)
        shift ;;
      --last|--all)
        die "resume picker requires an explicit target-bound session ID" ;;
      -* )
        die "unsupported Codex option before prompt: $arg" ;;
      resume)
        if [ "$command" = start ] && [ "$prompt_seen" = 0 ]; then
          command=resume
        elif [ "$command" = resume ] && [ -z "$resume_id" ]; then
          die "explicit UUID session ID required for resume"
        fi
        shift ;;
      fork)
        if [ "$command" = start ] && [ "$prompt_seen" = 0 ]; then
          die "fork requires a separately reviewed session-target admission path"
        fi
        if [ "$command" = resume ] && [ -z "$resume_id" ]; then
          die "explicit UUID session ID required for resume"
        fi
        shift ;;
      agents|exec|e|review|login|logout|mcp|mcp-server|plugin|app-server|remote-control|completion|update|doctor|sandbox|debug|apply|a|queue|archive|delete|migrate-rollouts|migrate-nfs-db|unarchive|cloud|exec-server|features|help)
        if [ "$command" = start ] && [ "$prompt_seen" = 0 ]; then
          die "Codex subcommand requires a separately reviewed launch path: $arg"
        fi
        if [ "$command" = resume ] && [ -z "$resume_id" ]; then
          die "explicit UUID session ID required for resume"
        fi
        shift ;;
      *)
        if [ "$command" = resume ] && [ -z "$resume_id" ]; then
          _rfx_resume_id "$arg"
          resume_id="$arg"
        else
          prompt_seen=1
        fi
        shift ;;
    esac
  done
  if [ "$command" = resume ]; then
    [ -n "$resume_id" ] || die "explicit reviewed resume ID required"
    _rfx_policy resume "$FLEET_ROOT" "$target" "$resume_id" >/dev/null || die "resume target admission required"
  fi
}

# Skipped from rfg on purpose:
# - grok-attach constitution stub: the Codex home equivalent is
#   rfx does not create or overwrite ~/.codex/AGENTS.md.
# - grok hooks + token-budget sync: .revealui/adapters/codex.md declares no Codex
#   lifecycle-hook integration, and there is no Codex token-budget adapter.
# - [compat.claude] rules = false: Codex does not read CLAUDE.md unless
#   project_doc_fallback_filenames names it, so nothing to disable.
# - usage-delta: GAP-496 compares rfg against bare grok only.
# - Resume uses an explicit reviewed target-bound session ID; no --last/picker.

_rfx_print_plan() {
  local target="$1" bin="$2"
  shift 2
  echo "rfx dry-run (nothing executed, no sweep, no integration sync)"
  echo "fleet root: ${FLEET_ROOT:-<unresolved>}"
  echo "target: $target"
  echo "mode: $(_rfx_mode_report)"
  echo "codex: $bin ($("$bin" --version 2>/dev/null || echo 'version unknown'))"
  _rfx_storm_preflight
  if [ "${REVEALUI_MCP_ENV_SKIP:-0}" = 1 ]; then
    echo "mcp: skipped (REVEALUI_MCP_ENV_SKIP=1)"
  elif [ -n "${REVEALUI_MCP_TOKEN:-}" ]; then
    echo "mcp: token loaded from revvault (${REVEALUI_MCP_TOKEN_VAULT_PATH:-?}), url ${REVEALUI_MCP_URL:-?}"
  else
    echo "mcp: no token loaded"
  fi
  if _rfx_has_agents_md "$target"; then
    echo "instructions: AGENTS.md found (native Codex discovery)"
  fi
  printf 'exec: cd %q &&' "$target"
  printf ' %q' "$bin" ${RFX_CODEX_PRE[@]+"${RFX_CODEX_PRE[@]}"} "$@"
  printf '\n'
}

list_repos() {
  local d
  for d in "$FLEET_ROOT"/*/ "$FLEET_ROOT"/.*/; do
    [ -e "${d}.git" ] || continue
    d="${d%/}"; echo "  ${d##*/}"
  done
}

# Resolve a fleet helper installed next to this script or in the revkit tree.
_resolve_helper() {
  local name="$1" c
  for c in \
    "$RFX_HERE/$name" \
    "/usr/local/bin/$name" \
    "$HOME/.local/bin/$name" \
    "${REVEALUI_ROOT:+$REVEALUI_ROOT/shell/bin/$name}"
  do
    [ -n "$c" ] && [ -x "$c" ] && { echo "$c"; return 0; }
  done
  return 1
}

_rfx_help() {
  awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$_rfx_self"
}

cmd="${1:-}"
case "$cmd" in
  auth | updates | mint | smoke | env | help | --help | -h) ;;
  *)
    [ -n "${FLEET_ROOT:-}" ] || die "fleet root not found (set REVEALFLEET_ROOT or re-run bootstrap)"
    ;;
esac
case "$cmd" in
  updates)
    [ "$#" -eq 1 ] || die "usage: rfx updates"
    exec /usr/bin/python3 -I "$_revealfleet_runtime" updates-status
    ;;
  auth)
    # Authentication is vendor bootstrap, not an MCP-backed coding session.
    # The principal guard above still binds the executable and private home.
    shift
    [ "$#" -le 1 ] || die "usage: rfx auth login|status"
    auth_action="${1:-status}"
    case "$auth_action" in
      login) auth_args=(login --device-auth) ;;
      status) auth_args=(login status) ;;
      *) die "usage: rfx auth login|status" ;;
    esac
    codex_bin="$(resolve_codex)"
    if [ "$RFX_DRY_RUN" = 1 ]; then
      echo "rfx auth dry-run (private identity; no sign-in or vault lookup)"
      printf 'exec:'
      printf ' %q' "$codex_bin" "${auth_args[@]}"
      printf '\n'
      exit 0
    fi
    exec "$codex_bin" "${auth_args[@]}"
    ;;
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
    REVEALUI_MCP_ENV_STRICT=1
    export REVEALUI_MCP_ENV_STRICT
    _revealui_mcp_env_load || exit 1
    unset REVEALUI_MCP_TOKEN
    printf 'export REVEALUI_MCP_URL=%q\n' "$REVEALUI_MCP_URL"
    printf 'export REVEALUI_MCP_TOKEN_VAULT_PATH=%q\n' "$REVEALUI_MCP_TOKEN_VAULT_PATH"
    echo "rfx env: token not printed. Load MCP with rfx <repo>, rfx mint, or rfx smoke." >&2
    exit 0
    ;;
  bootstrap)
    shift || true
    _rfx_source_lib worktree-env.sh || die "worktree-env.sh not found (re-run revkit bootstrap)"
    path="${1:-$PWD}"
    label="${2:-}"
    # Verify effective target/context before bootstrapping an existing or new tree.
    _rfx_policy_context "$path"
    envf="$(rfg_write_worktree_env "$path" "$label")"
    echo "rfx: wrote $envf"
    set -a
    # shellcheck disable=SC1090
    . "$envf"
    set +a
    echo "rfx: RFG_PORT_BASE=${RFG_PORT_BASE:-?} MARKETING_PORT=${MARKETING_PORT:-?} API_PORT=${API_PORT:-?}"
    exit 0
    ;;
  claim)
    shift || true
    _rfx_source_lib worktree-env.sh || die "worktree-env.sh not found (re-run revkit bootstrap)"
    sub="${1:-list}"
    shift || true
    case "$sub" in
      acquire | take)
        repo="${1:-}"; surface="${2:-}"; ttl="${3:-24}"
        [ -n "$repo" ] && [ -n "$surface" ] || die "usage: rfx claim acquire <repo> <surface> [ttl_hours]"
        RFG_CLAIM_AGENT="${RFG_CLAIM_AGENT:-codex}" rfg_claim_acquire "$repo" "$surface" "$ttl"
        ;;
      release | drop)
        repo="${1:-}"; surface="${2:-}"
        [ -n "$repo" ] && [ -n "$surface" ] || die "usage: rfx claim release <repo> <surface>"
        rfg_claim_release "$repo" "$surface"
        ;;
      list)
        rfg_claim_list "${1:-}"
        ;;
      check)
        repo="${1:-}"; surface="${2:-}"
        [ -n "$repo" ] && [ -n "$surface" ] || die "usage: rfx claim check <repo> <surface>"
        rfg_claim_check "$repo" "$surface"
        ;;
      sweep)
        rfg_claim_sweep
        ;;
      *)
        die "usage: rfx claim acquire|release|list|check|sweep ..."
        ;;
    esac
    exit 0
    ;;
  open)
    # rfx open <repo> <label> [--claim surface] [--no-agent] [-- codex args...]
    shift || true
    _rfx_source_lib worktree-env.sh || die "worktree-env.sh not found (re-run revkit bootstrap)"
    open_repo="${1:-}"
    open_label="${2:-}"
    [ -n "$open_repo" ] && [ -n "$open_label" ] || die "usage: rfx open <repo> <label> [--claim surface] [--no-agent] [-- codex-args...]"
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
        --)
          shift
          open_extra+=("$@")
          break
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
    _rfx_policy_context "$open_repo"
    source_repo="$RFX_POLICY_TARGET"
    [ -d "$source_repo" ] || die "no such fleet repo: $open_repo"
    wt_root="$(rfg_wt_root)"
    wt_path="$wt_root/$open_label"
    ref="$RFX_POLICY_BASE"
    branch="feat/$open_label"

    _rfx_policy_argv "$source_repo" ${open_extra[@]+"${open_extra[@]}"}
    # Worktree destination must be admitted before any ref is created.
    _rfx_policy worktree "$FLEET_ROOT" "$source_repo" "$wt_path" "$branch" >/dev/null || die "worktree target admission required"

    if [ "$RFX_DRY_RUN" = 1 ]; then
      codex_bin="$(resolve_codex)" || die "codex not found on PATH or in ~/.local/bin / ~/.codex/packages"
      echo "worktree: $wt_path (feat/$open_label from origin/$ref, created only on a real run)"
      [ -n "$claim_surface" ] && echo "claim: $open_repo / $claim_surface (agent ${RFG_CLAIM_AGENT:-codex})"
      if [ "$no_agent" -eq 1 ]; then
        echo "no-agent: would print $wt_path and exit"
        exit 0
      fi
      load_mcp_strict || die "MCP env not ready (mint with: rfx mint)"
      _rfx_mcp_args
      [ -d "$wt_path" ] && _rfx_revealui_pointer "$wt_path"
      _rfx_print_plan "$wt_path" "$codex_bin" ${open_extra[@]+"${open_extra[@]}"}
      exit 0
    fi

    if [ -e "$wt_path" ]; then
      echo "rfx: worktree path exists: $wt_path (bootstrap only)" >&2
    else
      mkdir -p "$wt_root"
      echo "rfx: syncing origin/$ref ..." >&2
      _sync_integration "$source_repo"
      git -C "$source_repo" fetch origin "$ref" 2>/dev/null || git -C "$source_repo" fetch origin || true
      base="origin/$ref"
      if ! git -C "$source_repo" rev-parse --verify --quiet "$base" >/dev/null 2>&1; then
        base="$ref"
      fi
      # Fetch can change known remote refs; revalidate immediately before mutation.
      _rfx_policy worktree "$FLEET_ROOT" "$source_repo" "$wt_path" "$branch" >/dev/null || die "worktree policy changed after fetch"
      git -C "$source_repo" worktree add -b "$branch" "$wt_path" "$base"
      echo "rfx: created $wt_path ($branch from $base)" >&2
    fi

    # Verify effective target/context before bootstrapping an existing or new tree.
    _rfx_policy_context "$wt_path"
    envf="$(rfg_write_worktree_env "$wt_path" "$open_label")"
    echo "rfx: bootstrap $envf" >&2

    if [ -n "$claim_surface" ]; then
      RFG_CLAIM_WORKTREE="$wt_path"
      RFG_CLAIM_AGENT="${RFG_CLAIM_AGENT:-codex}"
      export RFG_CLAIM_WORKTREE RFG_CLAIM_AGENT
      claim_file="$(rfg_claim_acquire "$open_repo" "$claim_surface")" || die "claim failed for $claim_surface"
      echo "rfx: claimed $claim_file" >&2
    fi

    if [ "$no_agent" -eq 1 ]; then
      echo "$wt_path"
      exit 0
    fi

    _rfx_storm_preflight
    codex_bin="$(resolve_codex)" || die "codex not found on PATH or in ~/.local/bin / ~/.codex/packages"
    load_mcp_strict || die "MCP env not ready (mint with: rfx mint)"
    cd "$wt_path"
    _rfx_mcp_args
    _rfx_revealui_pointer "$wt_path"
    set -a
    # shellcheck disable=SC1090
    . "$envf"
    set +a
    _rfx_assert_generation
    _rfx_stamp_launch "$codex_bin"
    exec "$codex_bin" ${RFX_CODEX_PRE[@]+"${RFX_CODEX_PRE[@]}"} ${open_extra[@]+"${open_extra[@]}"}
    ;;
  -h | --help | help)
    _rfx_help
    exit 0
    ;;
esac

repo="${1:-}"
if [ "$repo" = "--" ]; then
  repo=""
  shift
elif [ -n "$repo" ]; then
  shift
fi

# Resolve trusted target before the legacy directory-only mapping. Fleet root
# requires a reviewed default; absent repos yield the supported admission path.
case "${repo:-}" in
  ""|.|./) policy_request="$PWD" ;;
  -*) policy_request="$PWD"; set -- "$repo" "$@" ;;
  *) policy_request="$repo" ;;
esac
_rfx_policy_context "$policy_request"
target="$RFX_POLICY_TARGET"

# `rfx <repo> -- <codex args>`: drop the separator so codex sees its own flags.
if [ "${1:-}" = "--" ]; then
  shift
fi

codex_bin="$(resolve_codex)" || die "codex not found on PATH or in ~/.local/bin / ~/.codex/packages"
_rfx_policy_argv "$target" "$@"
_rfx_guard_codex_worktree "$target" "$@"

if [ "$RFX_DRY_RUN" = 1 ]; then
  load_mcp_strict || die "MCP env not ready (mint with: rfx mint)"
  _rfx_mcp_args
  _rfx_revealui_pointer "$target"
  _rfx_print_plan "$target" "$codex_bin" "$@"
  exit 0
fi

_rfx_storm_preflight
_sync_integration "$target"
load_mcp_strict || die "MCP env not ready (mint with: rfx mint)"

cd "$target"
_rfx_mcp_args
_rfx_revealui_pointer "$target"
_rfx_assert_generation
_rfx_stamp_launch "$codex_bin"
exec "$codex_bin" ${RFX_CODEX_PRE[@]+"${RFX_CODEX_PRE[@]}"} "$@"
