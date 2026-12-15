# One Version Matrix

**Status:** locked (decided by Joshua on 2026-12-14). Applies to every RevealFleet repo in both GitHub orgs.

## The rule

There is exactly one version matrix for RevealFleet. It is `.revealui/version-matrix.json` in `revealui-studio/revkit`.
Every repo reads it, or has files generated from it. Nothing else sets a toolchain version for the fleet.

## What this means in a repo

- No repo adds a second matrix. A file named like a matrix or a version manager config (fleet-versions, tool-versions, versions.env,
  .tool-versions, mise, asdf, volta, proto, devbox, a copy of the matrix) fails the `version-matrix-check`.
- Pins that must live in a repo (package.json engines and packageManager, .nvmrc, workflow and Dockerfile versions,
  Cargo and go.mod floors, flake.nix) must equal the matrix, or be at or above a floor the matrix sets. Never below.
- A file that repeats a matrix value for a tool (for example the gitleaks pin file) is kept only when it is generated from the
  matrix. `generate-env.ts --profile <name> --out <file>` writes it and the check compares it byte for byte.
- To change a version, change the matrix in one pull request to revkit. The change reaches the repos through their own pull requests.
- Versions only move forward. A pin, a matrix value or a major version is never lowered, and nothing here is exempted from that.
- npm, npx and corepack are never used. pnpm only.

## How it is held in place

- The check (`scripts/version-matrix/check.ts`, run by the reusable `version-matrix-check` workflow) fails on a second matrix, a pin
  below or different from the matrix, a generated file that drifted, and on any weakening of this rule or of the check.
- The matrix, this file, the checker and CODEOWNERS are protected paths. CODEOWNERS makes Joshua the only owner of each of them,
  and the ruleset requires code owner review plus the `version-matrix-check` status.
- On a pull request the check compares the lock section of the matrix with the base. Removing a rule, a protected path, an owner
  or the lock itself fails and cannot be exempted. Deleting this file or the checker fails too.
- A real exception is a dated entry in `.revealui/version-matrix.local.json` with a reason. It never covers a lower major, a downgrade,
  npm use, a second matrix or any change to the lock.

## Where else this lives

This rule file is the reference. Vendor folders only project it. Fleet wide copies of the rule belong in the revcon revealfleet profile.
