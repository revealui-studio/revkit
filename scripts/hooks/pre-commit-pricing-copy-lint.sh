#!/usr/bin/env bash
# Optional local pre-commit hook: runs pricing-copy-lint on staged added lines.
# Install in a repo or global hooks dir, or call from .husky/pre-commit.

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
CHECKER="${REVKIT_PRICING_LINT:-$SCRIPT_DIR/../pricing-copy-lint/check.ts}"

if [ ! -f "$CHECKER" ]; then
  echo "pricing-copy-lint: checker not found at $CHECKER (skipping)" >&2
  exit 0
fi

node "$CHECKER" --root "$ROOT" --staged --format table
