# RevealUI DevKit

Operator machine kit for RevealUI Studio workstations (macOS + Linux + WSL2, WSL-first).
This is **not** a customer runtime, product SDK, or end-user installer.

`bootstrap.sh --config <abs-config>` provisions the machine that runs the fleet: helper scripts, sudoers, global git hooks, and Claude/Grok launchers. Do not treat a clone of this repo as something to ship to a customer host.

## Version

`VERSION` is `0.3.0`. This is the first recorded field for this repo. It is
not a scaffold stamp: bootstrap, shell modes (fleet/vibe/bare), and the
fleet-root `rfg`/`rfc` launcher have all shipped. Still `0.x`. There is no
stable external contract. Not aligned to any other repo's number.


## Privilege warning

A `bootstrap.sh --config <abs-config>` run is a privileged install. `<abs-config>` is the absolute path of the native manager config JSON (CI uses `{}`). Preview first (`bootstrap.sh --dry-run --config <abs-config>`). It will:

- install helpers to `/usr/local/bin` on Linux/WSL (uses `sudo`; `~/.local/bin` on macOS)
- write WSL sudoers for passwordless sandbox-drive mounting (`/etc/sudoers.d/wsl-revealui`)
- set `git config --global core.hooksPath` to the fleet pre-push hook
- NOT write the native home `~/.revealui`, vendor hooks or adapter config. It only validates the home plan. The home, the M-4 hooks and the fleet rule wiring are written only by the reviewed apply below.

Do not run this on a customer machine or any host you do not want those changes on.

## Quick Start

`bootstrap.sh --config <abs-config>` is the universal entry point. It detects the OS (macOS, Linux, or WSL2) and runs the platform-appropriate steps.

### macOS / native Linux

```bash
git clone https://github.com/RevealUIStudio/revkit.git
bash revkit/bootstrap.sh --config <abs-config>   # add --dry-run to preview
```

### WSL2 (Windows host)

Clone to your Windows home so WSL can reach it via `/mnt/c/`:

```powershell
# From PowerShell
cd $env:USERPROFILE
git clone https://github.com/RevealUIStudio/revkit.git .revealui
```

Then bootstrap from WSL:

```bash
bash /mnt/c/Users/$USER/.revealui/bootstrap.sh --config <abs-config>
```

> `bootstrap-wsl.sh` still works as a backward-compatible alias. It is now a thin shim that execs `bootstrap.sh --config <abs-config>` with the same arguments (which auto-detects WSL).

### Native home (reviewed apply)

The install and `--control-layer plan` never write `~/.revealui`. Save a plan, review it, then apply that exact plan:

```bash
bash bootstrap.sh --control-layer plan --config <abs-config> > <abs-plan>
sha256sum -- <abs-plan>   # read the plan, then hash it yourself
bash bootstrap.sh --control-layer apply --config <abs-config> --plan <abs-plan> --reviewed-sha <sha256>
```

Apply refuses a plan whose digest differs from `--reviewed-sha`, one made for another source, config, destination (native home, `GROK_HOME`, `REVKIT_CLAUDE_HOME`) or adapter choice, and any published file (templates, hooks such as `session-start.js`, the M-4 scanner, the Grok config seed, the fleet linker) whose bytes differ from the sha256 the plan lists for it. Each file is written from a private copy hashed immediately before the write. The reviewed sha is caller-supplied, not an identity check: hash the plan file yourself with `sha256sum -- <abs-plan>` after reading it (plan prints this exact command on stderr). `--config` is a binding token: its path and sha256 are bound into the plan header; its contents are not read by the control layer.

In more detail, the bootstrap also adds a `~/.bashrc`/`~/.zshrc` hook that resolves the shell mode (`fleet` / `vibe` / `bare`; `managed` is a silent alias for `fleet`) and sources the matching fragments from `shell/modes/*.list`, links git and SSH configs via `include.path` (per-user identity stays machine-local in `~/.config/revkit/`), applies WSL boot optimization (WSL), initializes Sandbox drive directories (if `/mnt/sandbox` is mounted), and the reviewed home apply deploys the M-4 sudoers/filesystem security scanner to `~/.revealui/hooks/`. Neither run writes `~/.claude` or runs the `claude` CLI unless `REVKIT_CLAUDE_ADAPTER=1` is set at plan and apply time, which projects `~/.claude` from `~/.revealui`.

Launchers: **`rfc <repo>`** starts Claude in a fleet repo (WSL-native; same `bootstrap` / `claim` / `open` isolation as `rfg`); **`rfg <repo>`** starts Grok with RevealUI MCP token loaded from revvault (see [`docs/rfg-launcher.md`](docs/rfg-launcher.md) and [`docs/rfc-launcher.md`](docs/rfc-launcher.md)). The old `revealui` tmux workspace launcher is **retired** (GAP-351 / ADR 2026-06-23); `bootstrap.sh --config <abs-config>` overwrites `~/.local/bin/revealui` with a shim that prints `rfg` / `rfc`.

> **Upgrading from an older install:** the runtime tree moved from `wsl/` to `shell/` (and `bashrc.d/` to `shellrc.d/`). Just re-run `bootstrap.sh --config <abs-config>`. The rc hook is self-healing and migrates in place. No manual edit needed.

Open a new shell. You should see a `● RevKit: fleet` banner (default). `revkit-mode vibe` switches to the product-first subset; `revkit-mode bare` is the no-fragment escape hatch. `REVEALUI_MODE=managed` still works (silent alias for fleet). Streaming safety is an overlay (`revkit-mode stream-safe` / `RV_STREAM=1`), not a fourth mode. On WSL, run `wsl --shutdown` from Windows to apply the boot optimization.

### Per-machine configuration

RevKit ships **neutral, identity-free configs** under `shell/config/`. Per-user values are kept machine-local and are **not** committed. On bootstrap they are seeded into `~/.config/revkit/`:

- `~/.config/revkit/identity.gitconfig`. Your git name + email (seeded from your existing git identity if present)
- `~/.config/revkit/ssh.local`. Your SSH host blocks

Edit those files directly; the tracked `gitconfig` / `ssh-config` Include them. There is no profile/render step. That subsystem was removed in favor of this model.

## Structure

Planning tools use `REVEALFLEET_PLANNING`, an absolute path to your planning
checkout, independent of the fleet root and folder name. Configure it in your
shell configuration when using `tracker`, `wb`, `sync-test`, or private profiles.
These tools do not assume a personal planning folder. Launcher integration sync
is optional when no planning checkout is configured.

```
revkit/
  bootstrap.sh         # Universal entry point (macOS + Linux + WSL2)
  bootstrap-wsl.sh     # Deprecation shim → execs bootstrap.sh
  bootstrap.ps1        # Windows-host PowerShell prep
  lib/platform.sh      # OS detector (REVKIT_OS + capability predicates)
  shell/               # shellrc.d/, modes/, bin/, config/, docker/, setup-wsl-boot.sh
  scripts/             # backup + private-leak-scan scripts
  powershell/          # RevealUI.RevStation PowerShell module
  editor-configs/zed/  # portable Zed settings + rfc task
  git-hooks/           # M-11 fleet-wide pre-push hook
  docs/                # documentation
  tests/               # bash + Pester + platform-fixture suites
```

See [`docs/MASTER_SPEC.md`](docs/MASTER_SPEC.md) for the full surface area + configuration model, and [`docs/MASTER_PLAN.md`](docs/MASTER_PLAN.md) for status + roadmap.

## License

MIT

## RevealFleet Claude launcher (`rfc`)

`rfc <repo>` starts a Claude Code session whose process runs **inside WSL**,
rooted in a `~/revealfleet/*` repo. The configuration that makes a secure,
prompt-free session possible (commands stay native instead of being wrapped in
`wsl.exe`, so they allowlist by real prefix and the deny-list hooks fire). On
macOS and native Linux `rfc` runs the session locally in the target repo.

Deployed automatically by `bootstrap.sh --config <abs-config>` (`/usr/local/bin/rfc.sh` +
`shell/shellrc.d/50-rfc.sh`). Per-surface wiring (WSL terminal, Zed terminal, Zed
`claude-acp` extension) and the Claude Desktop limitation are documented in
[`docs/rfc-launcher.md`](docs/rfc-launcher.md).

## RevealFleet Codex launcher (`rfx`)

`rfx <repo>` starts Codex in a fleet repo with the same fleet root, worktree
env, storm preflight, and RevealUI MCP env as `rfg`. It does not auto-continue
a session. Resume one admitted session with `rfx -- resume <session-uuid>`;
`--last` and the picker are refused.

```bash
rfx revealui
rfx open revealui my-label
rfx --dry-run revealui
rfx revealui -- --search "triage the failing test"
```

`bootstrap.sh --config <abs-config>` installs `rfx.sh` next to `rfg.sh`. It does not link an
unsuffixed `rfx`; the shell function `rfx()` resolves `rfx.sh`. It does not write a Codex vendor home. The
audit-storm sweeper skips processes whose ancestor chain includes codex, rfx,
grok, rfg, rfc, claude, or cursor-agent. Details are in
[`docs/rfx-launcher.md`](docs/rfx-launcher.md).
