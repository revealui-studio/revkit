# `fleet-tidy` fleet tree layout check

`shell/bin/fleet-tidy.sh` checks the `~/revealfleet` tree against the fleet tree
layout rule (approved Dec 8 2026) and, only with `--apply`, tidies it.

## Layout rule

- The top level of `~/revealfleet` holds only canonical clones (one per repo, on
  `test`; `status` on `master`), plus `shared/`, `_work/` and `_parked/`.
- All staging (patch push folders, owner-block scripts, `-rN` retries) goes in
  `_work/YYYYMMDD-slug`.
- Anything in `_work` idle 48 hours is parked into `_parked/`.
- `_parked` items older than 30 days go to the E: bulk archive with sha256.
  `fleet-tidy` only reports these.
- Local branches are deleted with `git branch -d` once merged. Stashes are not kept.

## Usage

```bash
bash revkit/shell/bin/fleet-tidy.sh            # dry run (default): report only
bash revkit/shell/bin/fleet-tidy.sh --dry-run  # same
bash revkit/shell/bin/fleet-tidy.sh --apply    # park idle staging, git branch -d merged branches
```

Environment: `FLEET_TIDY_IDLE_HOURS` (default 48), `FLEET_TIDY_ARCHIVE_DAYS`
(default 30). Both must be whole numbers in digits, read as base 10 (so `08`
means 8). `FLEET_TIDY_IDLE_HOURS` below 24 is raised to 24 with a note, and a
value above 8760 (one year) is refused. `FLEET_TIDY_ARCHIVE_DAYS` above 3650 is
refused. Non-digit input is refused. Nothing is changed when a value is refused.

Exit codes: 0 ok, 1 usage error or an apply action failed, 2 refused.

## What `--apply` may change

Only two things:

1. `mv` of an idle staging item into `_parked/tidy-YYYYMMDD/`. Idle means the
   newest mtime anywhere in the item is at least 48 hours old. Staging items are
   the children of `_work/` and stray non-git items at the top level (folders or
   scripts). The move is a rename on the same filesystem. It never overwrites an
   existing destination and never deletes.
2. `git branch -d` (never `-D`) on a local branch that is fully merged into the
   clone's local `test` (`master` for `status`), and only when that clone is
   checked out on that base branch. `git branch -d` judges "merged" against
   HEAD, so this guard keeps it equal to "merged into test".

## Report only (never changed)

- Unmerged local branches.
- Stashes (never dropped).
- Extra worktrees, and merged branches checked out in a worktree.
- Clones checked out on a branch other than their base, or with a detached HEAD.
- Stray git clones at the top level, git clones in `_work/`, and `_work/` items
  that contain a git repository at any depth: a `.git` entry (normal clone,
  linked worktree, separate git dir) or a bare repository (a directory with
  `HEAD`, `objects/` and `refs/`). They may hold local-only commits or stashes.
- Symlinks anywhere it looks.
- Dot entries at the top level (for example a `.git` if the fleet root is a repo).
- `_parked/` items idle 30 days or more, with a read-only tree sha256.

## Refusals

The tool refuses (exit 2) when `~/revealfleet` is missing, is a symlink, or when
`REVEALFLEET_ROOT` points somewhere other than `~/revealfleet`. It never runs
sudo, never touches remotes or a cloud sync folder, and never writes outside
`~/revealfleet`. Git runs with optional locks off, so a dry run does not refresh
any index.

## Canonical clone list

`agency`, `demo-offline-sync`, `revealui`, `revcon`, `revdev`, `revkit`,
`revskills`, `revvault`, `status`. Edit `CANONICAL_CLONES` in the script when
the fleet gains or retires a repo.

Extra canonical clones, if any, are read from `FLEET_TIDY_EXTRA_CLONES`
(names separated by spaces or commas) or from the untracked local config file
`${XDG_CONFIG_HOME:-$HOME/.config}/revealfleet/fleet-tidy-extra-clones` (one
name per line, `#` comments allowed); none by default. A symlinked config file
or config directory is refused. Each extra name must match
`[a-z0-9][a-z0-9._-]*`, must not be `.` or `..` or contain `..`, is at most
64 characters, and at most 20 extra names are accepted. A bad name is refused
with `EXTRA_CLONE_NAME_FAIL` (exit 2) before anything is scanned. Extra clones get
the same checks as the built-in ones, with base branch `test`. A top-level git
clone that is not listed is reported only and never moved.

## Tests

```bash
bash tests/test-fleet-tidy.sh
```
