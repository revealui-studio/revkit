# Version matrix checker

Reads `.revealui/version-matrix.json` and checks a repo against it. TypeScript run directly by Node 26 (type stripping, no build step). No regex anywhere: every file kind goes through a parser or a whole-token scanner.

## Commands

```
pnpm install --frozen-lockfile
node scripts/version-matrix/check.ts --root <repo>              # one JSON line per finding, exit 1 on any failing finding
node scripts/version-matrix/check.ts --root <repo> --pr --base origin/test   # also refuse any lowered pin
node scripts/version-matrix/check.ts --print-env                # the generated fleet-versions.env
node scripts/version-matrix/generate-env.ts --write             # regenerate fleet-versions.env
pnpm test && pnpm typecheck
```

Options: `--format jsonl|table`, `--summary-file <path>` (appends a markdown table, for the job summary), `--repo-name`, `--today YYYY-MM-DD`, `--verify-env`.
Exit codes: 0 no drift, 1 at least one failing finding, 2 bad usage or an unreadable matrix or base ref.

## What is read, and how

| File kind | Parser | Compared to |
| --- | --- | --- |
| package.json (every one) | JSON.parse, semver range floors | engines.node floor equals Node; root packageManager equals pnpm; no root pnpm field; tracked tool floors; npm, npx or corepack in scripts |
| workflow and composite action YAML | yaml package (AST for comments, JS tree for values) | env NODE_VERSION and PNPM_VERSION, setup-node and pnpm/action-setup inputs, matrix node lists, container and service images, every uses pin (full SHA, tag comment, matrix tag), npm in run lines |
| pnpm-workspace.yaml | yaml | strictDepBuilds true, engineStrict true, every allowBuilds true carries a review comment, catalog floors |
| dependabot.yml, renovate files | yaml, file names | no semver-major ignore, no Renovate |
| pnpm-lock.yaml | yaml (all documents) | packageManagerDependencies.pnpm equals pnpm |
| .nvmrc, .node-version | first line | equals Node |
| Dockerfile, *.Dockerfile | dockerfile-ast | FROM tags for node, go, rust, postgres; ARG NODE_VERSION and PNPM_VERSION; RUN lines |
| compose files, devcontainer.json | yaml, a JSONC scanner then JSON.parse | image tags, lifecycle commands |
| Cargo.toml, rust-toolchain(.toml) | smol-toml | rust-version floor, exact channel |
| go.mod | the go tool (go mod edit -json) | go directive |
| flake.nix | a Nix lexer (comments and strings skipped) | nodejs_NN and pnpm_NN attributes, an unversioned pnpm attribute, a nodejs version assertion |
| shell scripts, hook files | a shell word scanner | npm, npx and corepack as a command |
| package-lock.json, npm-shrinkwrap.json | file name | forbidden |

Not read in wave 0: TypeScript source constants (rule text and generators are a revealui follow-up) and Markdown.

## Rules

- exact: node, pnpm, go, rust, gitleaks, action SHAs. A pin above the matrix is also a finding (raise the matrix in one pull request, never lower the repo).
- floor: libraries and dev tools. At or above is fine.
- major: postgres images and nix attribute majors.
- prefix: image tags that name fewer components than the matrix (node:26 satisfies 26.15.1).
- never-downgrade (`--pr`): every pin that exists on the base must not be lower on the head, and no matrix value may be lower or removed.
- no-npm: no npm, npx, corepack or npm lockfile anywhere.
- exemptions: `.revealui/version-matrix.local.json` with file, optional kind, reason and an expiry date. An exemption never covers a lower major, a downgrade or npm use. Expired entries fail.

## Why a Nix lexer and not a tree-sitter grammar

The design called for web-tree-sitter with a Nix grammar. The only maintained Nix grammar on the registry builds native code during install, and the one ready-made wasm build pulls in an unrelated dependency tree. A lexer reads whole tokens, so a pin in a comment or a string body is not mistaken for a pin in code, and it adds no dependency. Where the nix tool exists, CI can additionally run `nix eval`.

## The single matrix lock

Decision (2026-12-14): there is exactly one version matrix for RevealFleet. The rule text is `.revealui/content/rules/single-version-matrix.md`.
The check enforces it with these rule ids (the same list is `lock.rules` in the matrix, and a test keeps them equal):

| id | what fails |
| --- | --- |
| single-matrix-file | a second matrix, a version manager config (.tool-versions, mise, proto, devbox, volta key) or a copy of the matrix in another repo |
| generated-files-match-matrix | a registered generated file (`lock.generated_files`) that differs from its generated text |
| exact-pins-equal-matrix, pins-at-or-above-matrix | a pin that differs from an exact target or is below a floor |
| never-downgrade | a pull request that lowers any pin or matrix value |
| no-npm-or-corepack | any npm, npx or corepack use |
| lock-intact | in the matrix repo: the rule file, its required statements, CODEOWNERS ownership of the protected paths, the checker, or `lock.rules` is wrong |
| lock-not-weakened | on a pull request: the lock section, a rule, a protected path, an owner, the rule file or the checker was removed or changed |

None of the lock findings (second-matrix, generated-drift, lock-broken, lock-weakened, check-removed) can be exempted.
Generated files: `node scripts/version-matrix/generate-env.ts --profile gitleaks-tool-versions --out scripts/ci/tool-versions.env` writes the gitleaks pin
file that CI scripts source. The profile list is in `lib/lock.ts` (`renderProfile`).

Limit worth knowing: a pull request can edit the checker itself. What stops that is CODEOWNERS (owner review of `scripts/version-matrix/`) plus the ruleset in wave 6
(required code owner review and the required `version-matrix-check` status). The checker cannot protect itself without those.
