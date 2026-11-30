# `rfg` RevealFleet Grok launcher (durable)

`rfg` is the **only supported** way to start Grok against the fleet with
RevealUI MCP attached. It is the Grok sibling of `rfc` (Claude). `rfc`
shares worktree ports, claims, and `open` (`docs/rfc-launcher.md`).

No manual `eval`, no home-directory scripts as source of truth.

**Project manager** = `./.revealui` (`manager.json` + content; equal vendor adapters).

## Contract (long-term)

| Piece | Owner | Durable location |
|-------|-------|------------------|
| Launcher | **RevKit** | `shell/bin/rfg.sh` |
| Mint / smoke | **RevKit** | `shell/bin/revealui-mcp-{mint,smoke}.sh` |
| Env loader | **RevKit** | `shell/lib/revealui-mcp-env.sh` (+ embedded fallback in `rfg.sh`) |
| Worktree ports + claims | **RevKit** | `shell/lib/worktree-env.sh` (Rift-inspired; used by `rfg bootstrap|claim|open`) |
| Shell aliases | **RevKit** | `shell/shellrc.d/55-rfg.sh` → `rfg`, `rfgrok`, `grok-rv` |
| MCP server config | **Repo** | `<repo>/.grok/config.toml` `[mcp_servers.revealui]` env refs only |
| Secret | **RevVault** | `revealui/dev/mcp/cli-token` |
| Global Grok prefs | User home | `~/.grok/config.toml` (permissions/UI only) |
| Grok HOME stub | **RevKit `rfg` / bootstrap** | Copies `shell/grok-home/AGENTS.md` onto `$GROK_HOME`. No prose rules in HOME. |
| Grok vendor hooks | **RevKit `rfg` / bootstrap** | Copies `<repo>/.revealui/adapters/grok/hooks/*.json` onto `$GROK_HOME/hooks`. Mechanical deny. |
| Audit-storm sweeper | **RevKit** | `shell/lib/kill-audit-storms.sh` and `shell/lib/rfg-storm-preflight.sh`. Bootstrap installs both under the matched lib prefix (`/usr/local/lib/revkit/` on Linux/WSL) and a PATH wrapper `kill-audit-storms`. |
| Product Grok constitution | **Repo** | `<repo>/.grok/rules/` (harnesses materialize). Loaded when cwd is the product. |

**Not durable:** one-off eval lines, secrets in chat, home-only mint scripts, operator `cp` of policy into `$HOME/.grok`, hand-edits of `$HOME/.grok/AGENTS.md` or `$HOME/.grok/rules/`.

`rfg env` prints only `REVEALUI_MCP_URL` and `REVEALUI_MCP_TOKEN_VAULT_PATH`.
It never prints `REVEALUI_MCP_TOKEN`. Do not eval a printed token. There
is none. Load MCP by running `rfg <repo>` (or `rfg mint` then `rfg smoke`).
Non-rfg tools should source `shell/lib/revealui-mcp-env.sh` and call
`_revealui_mcp_env_load` in-process, or read the vault path with revvault.

## Usage

```bash
rfg revealui          # load token + cd + exec grok (product session)
rfg                   # already *inside* the fleet (root or a repo)
# Fleet root is a valid session. rfg / rfg . there does not exit 2.
# Skip Grok vendor-hook attach: RFG_GROK_ATTACH_SKIP=1

# The PATH name `revealui` was a tmux workspace launcher. It is retired
# (GAP-351). `bootstrap.sh` overwrites ~/.local/bin/revealui with a shim.
rfg smoke             # auth + MCP health (no secret print)
rfg mint              # OTP → revvault
rfg env               # non-secret URL + vault path only (never the token)
rfg usage-delta <rfg-sid> [bare-sid]  # GAP-496 token delta vs bare grok

# Worktrees (owner hardline 2026-07-21: never inherit a feature-branch HEAD)
rfg revealui --worktree=fix-gap-xxx "…"
# → rfg injects `--ref test` when you omit --ref / --worktree-ref
# Prefer origin/test when present, else origin/main. Override with RFG_WORKTREE_REF=…
# Disable inject: RFG_WORKTREE_REF_SKIP=1

Before launch and worktree create, `rfg` runs the fleet integration-ref
sync (`sync-test` / `fleet-sync-integration --auto`) so the local
integration branch (`test` or `main`) is not left behind origin. That
script never switches the current branch. SessionStart (Claude + Grok)
runs the same tool across the fleet.

Before that sync, before MCP load, and before `exec grok` (including
`rfg open`), `rfg` runs an audit-storm preflight. Leftover home-wide
`du` and audit `find` processes wedge WSL disk I/O and hang the launch.
The preflight signals only known orphan patterns older than
`RFG_STORM_MIN_AGE_SEC` (default 120 seconds). A process already in
uninterruptible disk sleep is included at that same age when its cmdline
is one of those patterns, any `du -sh`, or a relative `find .`. rfg and
grok are not signaled. The sweeper also skips any process whose ancestor
chain, including itself, contains codex, rfx, grok, rfg, rfc, claude, or
cursor-agent. A `find` or `du` started inside a live agent session is left
alone. Only orphaned storms are cleared. If a matching process is still in disk sleep
afterward, `rfg` warns on stderr and continues.
Skip with `RFG_STORM_PREFLIGHT_SKIP=1`. Run `kill-audit-storms` alone to
sweep with `AUDIT_STORM_MIN_AGE_SEC` (default 600).

# Rift-inspired isolation (runtime ports + claim registry)
rfg open revealui ves-fo-managed --claim marketing/ves-fo-managed
# → git worktree at ~/revealfleet/.wt/ves-fo-managed from origin/test
# → writes .env.worktree (hash ports 3000-9999 + multi-service offsets)
# → PID/TTL claim under ~/.local/share/revealui/claims/
# → exec grok with MCP env (use --no-agent to stop after bootstrap)

rfg bootstrap ~/revealfleet/.wt/ves-fo-managed   # ports only
rfg claim acquire revealui marketing/ves-fo-managed
rfg claim list
rfg claim release revealui marketing/ves-fo-managed
rfg claim sweep
```

### Worktree ports (Rift-inspired)

Same worktree **name** always gets the same base port:

```text
BASE = (sha1(name) % 7000) + 3000
MARKETING/VITE/PORT = BASE
ADMIN = BASE+1
DOCS = BASE+2
API/SERVER = BASE+3
PREVIEW = BASE+4
ELECTRIC = BASE+5
```

Files:

| Path | Role |
|------|------|
| `<worktree>/.env.worktree` | local runtime (do **not** commit) |
| `~/.local/share/revealui/worktree-env/<project>/<label>.env` | mirror |

Add `.env.worktree` to product repo `.gitignore` once (rfg does not mutate gitignore).

### Claims (PID + TTL)

| Path | Role |
|------|------|
| `~/.local/share/revealui/claims/<repo>/<surface>.json` | active lease |

A claim is **active** if the recorded PID is alive **or** `expiresAt` is still in the future. Stale files are removable via `rfg claim sweep`.

Claims coordinate agents; they do **not** replace modular product code (e.g. revealui `page-blocks/pages/*`). Isolation at the worktree layer cannot prevent merge conflicts on a shared mega-file.

## Install

Bootstrap deploys all `shell/bin/*.sh` (including `rfg` helpers):

```bash
cd ~/revealfleet/revkit && bash bootstrap.sh
source ~/.bashrc
```

Or symlink until bootstrap:

```bash
ln -sfn ~/revealfleet/revkit/shell/bin/rfg.sh ~/.local/bin/rfg.sh
ln -sfn ~/revealfleet/revkit/shell/bin/rfg.sh ~/.local/bin/rfg
ln -sfn ~/revealfleet/revkit/shell/bin/revealui-mcp-mint.sh ~/.local/bin/revealui-mcp-mint.sh
ln -sfn ~/revealfleet/revkit/shell/bin/revealui-mcp-smoke.sh ~/.local/bin/revealui-mcp-smoke.sh
source ~/revealfleet/revkit/shell/shellrc.d/55-rfg.sh
```

## RevCon / RevSkills

| Product | Durable role |
|---------|----------------|
| **RevKit** | Runtime entrypoint + secrets load |
| **RevCon** | Editor/agent *content* generators only. Does not own shell launch |
| **RevSkills** | Skills document `rfg`; no second secret store |

Future Level 2 (`GrokAdapter` in `@revealui/harnesses`) extends the same data plane; it does not replace `rfg` for interactive Grok.

## Machine-wide Grok policy

`rfg` sessions run as a separate agent account with their own Grok home, so a
deny list in the operator's `~/.grok` does not reach them. The root-owned
`/etc/grok/requirements.toml` does: Grok Build reads it for every account.
Its source is revcon `policy/grok/requirements.toml` (deny rules plus two
enforced hooks). The per-session Grok vendor hooks that `rfg` copies into
`$GROK_HOME/hooks` (Contract table above) are a guardrail, not a control: the
agent account can write its own `$GROK_HOME`. Only this root-owned layer is
enforced.

```bash
git -C "$REVEALFLEET_ROOT/revcon" fetch origin
git -C "$REVEALFLEET_ROOT/revkit" fetch origin
# 1. Take the installer from the reviewed revkit ref and prove the copy matches it.
git -C "$REVEALFLEET_ROOT/revkit" show refs/remotes/origin/test:scripts/install-grok-policy.sh > ~/tmp/install-grok-policy.sh
[ "$(git -C "$REVEALFLEET_ROOT/revkit" rev-parse refs/remotes/origin/test:scripts/install-grok-policy.sh)" = \
  "$(git hash-object ~/tmp/install-grok-policy.sh)" ] && echo installer-ok
# 2. The merged template hash must equal the sha256 in the Security PASS line.
git -C "$REVEALFLEET_ROOT/revcon" cat-file blob refs/remotes/origin/test:policy/grok/requirements.toml | sha256sum
# 3. Check (no root): exit 0 in sync, 1 drift or absent.
bash ~/tmp/install-grok-policy.sh --check --revcon "$REVEALFLEET_ROOT/revcon"
# 4. Owner install, root:root 0644 in a 0755 /etc/grok, idempotent. The pin is required.
sudo bash ~/tmp/install-grok-policy.sh --install --revcon "$REVEALFLEET_ROOT/revcon" --expect-sha256 <reviewed sha256>
# 5. The agent account must be able to read it.
sudo -u revealfleet-grok test -r /etc/grok/requirements.toml && echo agent-can-read
```

The installer reads only full remote-tracking refs (`refs/remotes/...`), so a
local tag or branch named `origin/test` cannot shadow the reviewed ref.

`bootstrap.sh` runs the check (step 1e) and never installs the policy
itself. It prints one explicit state:
- `ACTIVE`: policy in sync and hooks active. User-owned operator grok links
  (`~/.local/bin/grok`, `~/.grok/bin/grok`) add a WARNING line each; they are
  status only, never trusted and never counted toward the floor.
- `POLICY DRIFT`: the `/etc/grok` file is absent or differs; the owner step
  is printed with the sha256 pin placeholder. Bootstrap continues.
- `OWNER ROOT STEPS PENDING`: exit 1 while the runtime grok in the live
  binding is missing, user-owned or older than 1.0.92, or the hook runtime is
  missing or differs from its record. It clears by itself once the root
  steps are done; nothing on the operator side can satisfy it.

The template also carries two enforced PreToolUse hooks, `nonukes` and
`dirty-checkout`. Each is one literal shell command with no `$` (Grok expands
`$NAME` in hook commands from its own environment):
`[ -x /usr/local/lib/revkit/hooks/revkit-guard ] || { ...; exit 2; };
/usr/local/lib/revkit/hooks/revkit-guard nonukes || exit 2` (or
`dirty-checkout`), with a Grok hook timeout of 15 seconds. From the root-owned
`/etc/grok` layer the agent cannot disable them. The installer accepts exactly
those two hooks, in exactly that form, and nothing else; it rejects the round
5 `env -i ... node guard-runner.js` form, which failed open (missing node:
env exits 127; missing runner: node exits 1; Grok blocks only on exit 2).
`allow_managed_hooks_only = true` (only enforced hooks run) is a later step
and is not set now; the installer refuses it until that step adds it on
purpose.

- `revkit-guard` (single source: revcon `guards/revkit-guard`) re-runs itself
  under `env -i` with `PATH=/usr/bin:/bin`, so `NODE_OPTIONS`, `LD_*`,
  `ALLOW_DIRTY_CHECKOUT` and the rest never reach node. It checks the root
  chain, the helper and a real node copy, runs the helper under
  `timeout -k 1 6`, and turns a crash, timeout, signal or unexpected exit
  code into exit 2. A missing wrapper, node or helper also exits 2.
- Hook runtime manifest (one list in `install-grok-policy.sh`, used by
  `--install-hooks` and `--check`, everything root:root, no symlinks):
  `/usr/local/lib/revkit`, `hooks`, `bin` 0755; `hooks/revkit-guard` 0755;
  `hooks/nonukes.js`, `hooks/dirty-checkout-guard.js` 0644; `bin/node` 0755,
  a real ELF copy; parents `/`, `/usr`, `/usr/local`, `/usr/local/lib`
  root-owned and not group or other writable; `/usr/bin/env`, `/bin/sh`,
  `/usr/bin/find`, `/usr/bin/timeout` root-owned, each symlink hop checked.
- `--install-hooks` needs `--expect-node-sha256` and refuses a `--node`
  source outside a root-owned chain (nvm, fnm or any user-owned node). It
  writes `grok-hooks.record` (root:root 0644) last, holding the reviewed
  manifest and node sha256 pins; `--check` and bootstrap verify the installed
  files against it, so they need no pins on the command line.
- Runtime grok: read only from the live binding
  `/etc/revealfleet/agents/runtime.json` (key `policy.agents.grok.executable`),
  never from `/usr/local/lib/revkit/artifacts/*/agent-runtime-policy.json`.
  `--check` fails closed when the binding is missing, not root-owned in a
  root-owned chain, or unreadable, and when a `--grok-bin <path>` resolves to
  a different file. The runtime grok must itself sit in a root-owned chain:
  a user-owned grok never satisfies the floor, and no sha pin changes that.
- Live (round 6), Grok 1.0.44 and 1.0.92 both ran the literal hooks; the
  earlier args forms did not run on 1.0.44. 1.0.92 stays the reviewed floor
  for the runtime grok, and for any root-owned operator link.
- Operator links (`PATH` grok, `~/.grok/bin/grok`) never count toward the
  floor. User-owned and unpinned: a WARNING line, version not read (a script
  could print any version). Pinned with `--expect-grok-sha256` (a point in
  time check): version read, older than 1.0.92 fails.
- The test knobs (`REVKIT_GROK_POLICY_*`) are refused when the installer
  runs as root.

Owner steps for the hooks (none of this runs from bootstrap):

```bash
# 1. Bind a root-owned grok 1.0.92 or later in the live runtime binding
#    /etc/revealfleet/agents/runtime.json through the runtime's reviewed
#    re-provision (root-managed state, not a revkit source change).
# 2. Land dirty-checkout-guard.js on the hooks repo for review, then stage
#    revcon's reviewed guards/revkit-guard with the reviewed nonukes.js and
#    dirty-checkout-guard.js in one directory.
( cd <dir> && for f in revkit-guard nonukes.js dirty-checkout-guard.js; do sha256sum "$f"; done ) | sha256sum
# 3. Install per the manifest: a real node copy (not a symlink), revkit-guard
#    0755, the helpers 0644, all root:root under 0755 directories. Both pins
#    are required, and <root-owned node> must sit in a root-owned chain.
sudo bash ~/tmp/install-grok-policy.sh --install-hooks --revcon "$REVEALFLEET_ROOT/revcon" \
  --node <root-owned node> --expect-node-sha256 <reviewed node sha256> \
  --hooks-src <dir> --expect-hooks-sha256 <reviewed manifest sha256>
# 4. Check (no root): exit 0 only when the policy is in sync and the hooks are
#    active (pins from grok-hooks.record).
bash ~/tmp/install-grok-policy.sh --check --revcon "$REVEALFLEET_ROOT/revcon"
```

## Env overrides

| Variable | Default |
|----------|---------|
| `REVEALFLEET_ROOT` | bootstrap pin (absolute). Never `$HOME/revealfleet` at runtime. |
| `REVEALUI_MCP_URL` | `https://api.revealui.com/api/mcp` |
| `REVEALUI_MCP_TOKEN_VAULT_PATH` | `revealui/dev/mcp/cli-token` |
| `REVEALUI_MCP_ENV_SKIP=1` | skip vault (debug) |
| `RFG_WORKTREE_REF` | auto: `test` if `origin/test` else `main` |
| `RFG_WORKTREE_REF_SKIP=1` | do not inject `--ref` on `--worktree` |
| `RFG_WT_ROOT` | `$REVEALFLEET_ROOT/.wt` |
| `REVEALUI_CLAIMS_DIR` | `$HOME/.local/share/revealui/claims` |
| `REVEALUI_WT_ENV_DIR` | `$HOME/.local/share/revealui/worktree-env` |
| `RFG_CLAIM_FORCE=1` | steal an active claim |
| `RFG_CLAIM_AGENT` | agent label written into claim JSON |
| `RFG_STORM_PREFLIGHT_SKIP=1` | do not clear audit du/find storms before launch |
| `RFG_STORM_MIN_AGE_SEC` | preflight min age in seconds (default 120) |
| `AUDIT_STORM_MIN_AGE_SEC` | standalone `kill-audit-storms` min age in seconds (default 600) |
