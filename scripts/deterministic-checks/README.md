# Deterministic Checks (Repeated-Correction Guards)

Converts recurring RevealFleet review corrections into fast, deterministic checks (ANL-94 Item 1).

## Rules

| Rule | Enforces |
| --- | --- |
| `no-em-dash` | Bans Unicode em dash (U+2014) in text, docs, scripts and workflows. |
| `no-global-install` | Bans global package manager installs (use standalone or project-local binaries). |
| `no-wildcard-latest` | Bans wildcard or `"latest"` dependency specifiers in `package.json` (parsed with `JSON.parse`). |
| `no-hardcoded-user-home` | Bans hardcoded absolute home paths of the form `/home/<account>/...` (use `$HOME`, `~`, or a `/home/<placeholder>` form; generic CI and container account names such as `runner` are allowed). |
| `no-revfleet-brand-typo` | Bans the shortened brand typo (must be `RevealFleet`). |
| `runtime-floor-guard` | Rejects Node pins below `26.15.1` and pnpm pins below `12.30.1`. |

## Usage

```bash
# Scan PR added lines against origin/test (recommended for CI)
node scripts/deterministic-checks/check.ts --root . --base origin/test --format table

# Scan a full tree
node scripts/deterministic-checks/check.ts --root . --format table
```
