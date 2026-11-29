# Native control tree

`.revealui/content` is the reference for rules, agents, and skills.
Vendor directories are projections. `scripts/verify-copy-lockstep.sh`
checks those projections against this tree.

The reviewed home apply (`bootstrap.sh --control-layer apply --config <abs-config> --plan <abs-plan> --reviewed-sha <sha256>`)
writes the operator home at `~/.revealui`; `bootstrap.sh --config <abs-config>` alone does
not. That home is
not this directory. The workboard path, when a repo uses a file board, is
`.revealui/workboard.md`.
