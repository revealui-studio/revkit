// Shared Bucket C historical path allowlist, header banner detection,
// and line-level exoneration for pricing-copy-lint.
// Keep in lockstep with Analyst brief Section 8 and Section 10.

export const SCANNED_EXTENSIONS = new Set([
  ".md",
  ".markdown",
  ".txt",
  ".yaml",
  ".yml",
  ".toml",
  ".ts",
  ".tsx",
  ".js",
  ".mjs",
  ".json",
  ".go",
]);

export const IGNORED_DIR_NAMES = new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "out",
  ".next",
  ".turbo",
  ".cache",
  "coverage",
  "vendor",
]);

export const HISTORICAL_PATH_PATTERNS: readonly RegExp[] = [
  /(^|\/)archive\//i,
  /(^|\/)archives\//i,
  /(^|\/)_closed\//i,
  /(^|\/)rolling\//i,
  /(^|\/)handoffs\//i,
  /(^|\/)CHANGELOG[^/]*$/i,
  /(^|\/)docs\/audits\//i,
  /(^|\/)docs\/decisions\//i,
  /(^|\/)docs\/specs\//i,
  /(^|\/)docs\/gap-specs\//i,
  /(^|\/)docs\/gaps\//i,
  /(^|\/)docs\/research\//i,
  /(^|\/)docs\/sales-exploration\//i,
  /(^|\/)business\/drafts\//i,
  /(^|\/)business\/strategy-[^/]+/i,
  /(^|\/)[^/]*HISTORICAL[^/]*(\/|$)/,
  // Guard rule lists and test fixtures are exempt from self-matching
  /(^|\/)scripts\/copy-guard\//i,
  /(^|\/)scripts\/pricing-copy-lint\//i,
];

export const HEADER_HISTORICAL_BANNERS: readonly RegExp[] = [
  /\bKILLED\s*\/\s*SUPERSEDED\b/i,
  /\bHISTORICAL\s+RECORD\b/i,
  /\bHISTORICAL\s*\/\s*RETIRED\b/i,
  /\bSTATUS:\s*(HISTORICAL|RETIRED|SUPERSEDED|KILLED)\b/i,
];

// Line-level exoneration:
// 1. Explicit retirement/historical markers (Section 8)
// 2. Explicit prohibitions/negations in canonical docs ("Not $299", "Do not name", "Never say")
// 3. Negative unit-test assertions that prove retired strings are absent
export const LINE_EXONERATION_RE =
  /\b(retired|dead|superseded|historical|not live|do not sell|refuse|replaces\s+pro[ -]perpetual|formerly\s+pro[ -]perpetual|already-issued|do not name|do not say|never say)\b|\bnot\s+\$\s?\d|\.not\.to(?:Match|Contain|Include|Equal)\b|\.includes\([^)]*\)\)\.toBe\(false\)|\bconst\s+banned\s*=/i;

export function normalizeRelPath(relPath: string): string {
  return relPath.replace(/\\/g, "/").replace(/^\.\//, "");
}

export function isHistoricalPath(relPath: string): boolean {
  const norm = normalizeRelPath(relPath);
  return HISTORICAL_PATH_PATTERNS.some((re) => re.test(norm));
}

export function hasHistoricalBanner(content: string, maxLines = 30): boolean {
  const head = content.split(/\r?\n/).slice(0, maxLines).join("\n");
  return HEADER_HISTORICAL_BANNERS.some((re) => re.test(head));
}

export function isExoneratedLine(line: string): boolean {
  return LINE_EXONERATION_RE.test(line);
}

export function hasScannedExtension(relPath: string): boolean {
  const norm = normalizeRelPath(relPath);
  const dot = norm.lastIndexOf(".");
  if (dot < 0) return false;
  return SCANNED_EXTENSIONS.has(norm.slice(dot).toLowerCase());
}
