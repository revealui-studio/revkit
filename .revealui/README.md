# Native control tree

`.revealui/content` is the reference for rules, agents, and skills.
Vendor directories are projections. `scripts/verify-copy-lockstep.sh`
checks those projections against this tree.

`bootstrap.sh` installs the operator home at `~/.revealui`. That home is
not this directory. The workboard path, when a repo uses a file board, is
`.revealui/workboard.md`.

`.revealui/version-matrix.json` is the master version matrix for the whole fleet (Node, pnpm, tools, action pins, container bases). `fleet-versions.env` is generated from it. See `scripts/version-matrix/README.md`. There is exactly one matrix: `content/rules/single-version-matrix.md` locks that decision and the check enforces it.
