import {
  hasHistoricalBanner,
  isExoneratedLine,
  isHistoricalPath,
  normalizeRelPath,
} from "./allowlist.ts";

export type RuleScope =
  | "all"
  | "stripe"
  | "public-copy"
  | "public-and-kit"
  | "docs-and-templates";

export interface PricingRule {
  readonly id: string;
  readonly scope: RuleScope;
  readonly fix: string;
  readonly matchLine: (line: string, relPath: string) => string | null;
}

export interface Finding {
  readonly file: string;
  readonly line: number;
  readonly ruleId: string;
  readonly excerpt: string;
  readonly fix: string;
}

const STRIPE_FILE_RE =
  /(stripe[-_]?catalog|stripe[-_]?seed|stripe[-_]?prices|setup\/stripe|pricing[-_]?lockstep)/i;

const PUBLIC_COPY_RE =
  /(^|\/)(apps\/marketing\/|apps\/docs\/|content\/|business\/(offerings|SOW_TEMPLATE|PITCH_DECK|anthropic-partner)|public\/llms\.txt$|llms\.txt$|README\.md$|docs\/(PRO|FLEET|REVEALFLEET|ROADMAP|LAUNCH-CHECKLIST|INDEX|blog\/)\b)/i;

const CUSTOMER_KIT_RE =
  /(^|\/)(START-HERE\.md$|docker\/README\.md$|customer-kit\/|templates\/)/i;

const DOCS_AND_TEMPLATES_RE =
  /(^|\/)(docs\/|templates\/|content\/|business\/|README\.md$|public\/llms\.txt$|llms\.txt$)/i;

const PROHIBITION_RE = /\b(do not|don't|never|not|avoid|ban|banned|forbid|prohibit)\b/i;

const RAILWAY_DROPPED_RE =
  /\b(drop|dropped|retired|removed|ruled out|not used|deprecated|never|no longer|resolved|out)\b/i;

const RAILWAY_DEPLOY_CONTEXT_RE =
  /\b(deploy|host|hosted|hosting|target|cloud|production|staging|run on|move to|use railway|railway\.app|railway\.com)\b/i;

export function matchesScope(scope: RuleScope, relPath: string): boolean {
  const norm = normalizeRelPath(relPath);
  if (scope === "all") return true;
  if (scope === "stripe") return STRIPE_FILE_RE.test(norm);
  if (scope === "public-copy") return PUBLIC_COPY_RE.test(norm);
  if (scope === "public-and-kit") {
    return PUBLIC_COPY_RE.test(norm) || CUSTOMER_KIT_RE.test(norm);
  }
  if (scope === "docs-and-templates") return DOCS_AND_TEMPLATES_RE.test(norm);
  return false;
}

function firstMatch(line: string, patterns: readonly RegExp[]): string | null {
  for (const re of patterns) {
    const m = re.exec(line);
    if (m) return m[0];
  }
  return null;
}

export const PRICING_RULES: readonly PricingRule[] = [
  {
    id: "price-pro-399",
    scope: "all",
    fix: "Pro yearly is $470/yr",
    matchLine: (line) =>
      firstMatch(line, [/\$\s?399\b/i, /\b399\s?\/\s?(?:yr|year)\b/i]),
  },
  {
    id: "price-max-799",
    scope: "all",
    fix: "Max yearly is $950/yr",
    matchLine: (line) =>
      firstMatch(line, [/\$\s?799\b/i, /\b799\s?\/\s?(?:yr|year)\b/i]),
  },
  {
    id: "price-max-299",
    scope: "all",
    fix: "Max is $99/mo",
    matchLine: (line) =>
      firstMatch(line, [
        /\bmax\b[^\n]{0,20}\$\s?299\b/i,
        /\bmax\b[^\n]{0,30}\$\s?299\s?\/\s?mo\b/i,
      ]),
  },
  {
    id: "price-1499",
    scope: "all",
    fix: "retired; Owner Edition $1,900 or Enterprise inquire",
    matchLine: (line) => firstMatch(line, [/\$\s?1,?499\b/i]),
  },
  {
    id: "tier-pro-perpetual",
    scope: "all",
    fix: "Owner Edition",
    matchLine: (line) => firstMatch(line, [/\bpro[ -]perpetual\b/i]),
  },
  {
    id: "tier-agency-perpetual",
    scope: "all",
    fix: "retired Dec 1, 2026",
    matchLine: (line) => firstMatch(line, [/\bagency[ -]perpetual\b/i]),
  },
  {
    id: "tier-enterprise-perpetual",
    scope: "all",
    fix: "retired Dec 1, 2026",
    matchLine: (line) => firstMatch(line, [/\benterprise[ -]perpetual\b/i]),
  },
  {
    id: "price-perp-support-149",
    scope: "all",
    fix: "renewal is $380/yr",
    matchLine: (line) => {
      const m = /\$\s?149\s?\/\s?(?:yr|year)\b/i.exec(line);
      if (!m) return null;
      const start = Math.max(0, m.index - 60);
      const end = Math.min(line.length, m.index + m[0].length + 60);
      const windowText = line.slice(start, end);
      return /\b(perpetual|support|renewal|renew)\b/i.test(windowText)
        ? m[0]
        : null;
    },
  },
  {
    id: "price-perp-999",
    scope: "all",
    fix: "Owner Edition $1,900",
    matchLine: (line) =>
      firstMatch(line, [
        /\$\s?999\b[^\n]{0,30}(?:perpetual|one-time)/i,
        /(?:perpetual|one-time)[^\n]{0,30}\$\s?999\b/i,
      ]),
  },
  {
    id: "cents-retired",
    scope: "stripe",
    fix: "47000, 95000, 190000, 38000",
    matchLine: (line) =>
      firstMatch(line, [/\b(39900|79900|149900|14900)\b/]),
  },
  {
    id: "oe-site-cap",
    scope: "all",
    fix: "up to 15 sites",
    matchLine: (line) =>
      firstMatch(line, [
        /owner edition[^\n]{0,80}\b(?!15\b)\d+\s*sites?\b/i,
        /owner edition[^\n]{0,40}unlimited sites/i,
      ]),
  },
  {
    id: "copy-fee-waiver",
    scope: "public-copy",
    fix: 'use "includes"',
    matchLine: (line) => {
      if (PROHIBITION_RE.test(line)) return null;
      if (!/\b(price|pricing|fee|offer|pilot|launch|adapter|domain|credit|cost|tier|plan)\b/i.test(line)) {
        return null;
      }
      return firstMatch(line, [/\bwaived\b/i]);
    },
  },
  {
    id: "copy-proof-of-work",
    scope: "public-copy",
    fix: 'use "receipted proof"',
    matchLine: (line) => {
      if (PROHIBITION_RE.test(line)) return null;
      return firstMatch(line, [/\bproof[ -]of[ -]work\b/i]);
    },
  },
  {
    id: "copy-adapter-banned",
    scope: "public-and-kit",
    fix: 'Brand wording; Owner Edition "built and licensed for your domain"',
    matchLine: (line) => {
      if (PROHIBITION_RE.test(line)) return null;
      const withoutLinks = line.replace(/\([^)]*SLA\.md[^)]*\)/g, "()");
      return firstMatch(withoutLinks, [
        /\b(stamped|lifetime|buy once|custom[ -]branded|SLAs?)\b/,
      ]);
    },
  },
  {
    id: "copy-2x-oss",
    scope: "all",
    fix: "never say 2.x will be open source",
    matchLine: (line) => {
      if (/\b(never say|never|does not|not convert|not open[ -]source)\b/i.test(line)) {
        return null;
      }
      return firstMatch(line, [/\b2\.x[^\n]{0,60}open[ -]source\b/i]);
    },
  },
  {
    id: "copy-mit-rolling",
    scope: "public-copy",
    fix: "fixed April 8, 2028",
    matchLine: (line) => {
      if (PROHIBITION_RE.test(line)) return null;
      return firstMatch(line, [
        /(?:after 2 years|anniversary)[^\n]{0,40}\bMIT\b/i,
        /\bMIT\b[^\n]{0,60}(?:after 2 years|anniversary)/i,
      ]);
    },
  },
  {
    id: "stack-railway-current",
    scope: "docs-and-templates",
    fix: "Railway is ruled out",
    matchLine: (line) => {
      if (!/\brailway\b/i.test(line)) return null;
      if (RAILWAY_DROPPED_RE.test(line)) return null;
      if (!RAILWAY_DEPLOY_CONTEXT_RE.test(line)) return null;
      return firstMatch(line, [/\brailway\b/i]);
    },
  },
];

export interface ScanFileOptions {
  readonly relPath: string;
  readonly content: string;
  readonly onlyLines?: ReadonlySet<number>;
  readonly enabledRuleIds?: ReadonlySet<string>;
}

export function scanFileContent(options: ScanFileOptions): Finding[] {
  const norm = normalizeRelPath(options.relPath);
  if (isHistoricalPath(norm)) return [];
  if (hasHistoricalBanner(options.content)) return [];

  const applicableRules = PRICING_RULES.filter(
    (rule) =>
      matchesScope(rule.scope, norm) &&
      (!options.enabledRuleIds || options.enabledRuleIds.has(rule.id)),
  );
  if (applicableRules.length === 0) return [];

  const findings: Finding[] = [];
  const lines = options.content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const lineNo = i + 1;
    if (options.onlyLines && !options.onlyLines.has(lineNo)) continue;
    const rawLine = lines[i] ?? "";
    if (!rawLine.trim()) continue;
    if (isExoneratedLine(rawLine)) continue;
    if (
      /(?:^|\/)__tests__\//.test(norm) &&
      rawLine.trim().endsWith("(") &&
      isExoneratedLine(lines[i + 1] ?? "")
    ) {
      continue;
    }

    for (const rule of applicableRules) {
      const hit = rule.matchLine(rawLine, norm);
      if (hit !== null) {
        findings.push({
          file: norm,
          line: lineNo,
          ruleId: rule.id,
          excerpt: rawLine.trim().slice(0, 140),
          fix: rule.fix,
        });
      }
    }
  }

  return findings;
}
