# Pricing and Copy Drift Lint (Wave 0 W0.4)

Deterministic pricing, locked-copy, and `facts.yaml` drift gate shared across RevealFleet repositories.
No network calls, no model calls, Node >= 26.15.1 native TypeScript.

## What it checks

1. **17 pricing and copy rules** (`scripts/pricing-copy-lint/lib/rules.ts`):
   - Retired prices: `price-pro-399`, `price-max-799`, `price-max-299`, `price-1499`, `price-perp-support-149`, `price-perp-999`, `cents-retired`
   - Retired perpetual tier names: `tier-pro-perpetual`, `tier-agency-perpetual`, `tier-enterprise-perpetual`
   - Owner Edition site cap: `oe-site-cap` (must be up to 15 sites)
   - Locked public copy: `copy-fee-waiver`, `copy-proof-of-work`, `copy-adapter-banned`, `copy-2x-oss`, `copy-mit-rolling`
   - Retired stack targets: `stack-railway-current`
2. **Shared Bucket C historical allowlist** (`scripts/pricing-copy-lint/lib/allowlist.ts`):
   - Exempts historical paths (`/archive/`, `/archives/`, `/_closed/`, `/rolling/`, `/handoffs/`, `CHANGELOG*`, `docs/audits/`, `docs/decisions/`, `docs/specs/`, `docs/gap-specs/`, `docs/gaps/`, `docs/research/`, `docs/sales-exploration/`, `business/drafts/`, `business/strategy-*`, any `HISTORICAL` segment) and files carrying `KILLED / SUPERSEDED`, `HISTORICAL RECORD`, or `HISTORICAL / RETIRED` header banners.
   - Line-level exoneration skips lines marked `retired`, `dead`, `superseded`, `historical`, `not live`, `do not sell`, or `refuse`.
3. **`facts.yaml` lockstep check** (`scripts/pricing-copy-lint/lib/facts-drift.ts`):
   - Verifies Studio and product ladder prices match locked catalog values and that `retired_terms[*].replacement` never recommends a retired price or tier.

## Usage

```bash
# PR mode (added lines vs origin/test)
node scripts/pricing-copy-lint/check.ts --root . --base origin/test --format table

# Pre-commit mode (staged added lines)
node scripts/pricing-copy-lint/check.ts --root . --staged --format table

# Full-tree scan (0 findings after Wave 0)
node scripts/pricing-copy-lint/check.ts --root . --format table

# Validate studio facts.yaml
node scripts/pricing-copy-lint/check.ts --facts /path/to/studio/facts.yaml --format table
```
