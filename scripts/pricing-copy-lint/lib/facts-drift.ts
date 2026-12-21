import { parse } from "yaml";
import type { Finding } from "./rules.ts";
import { PRICING_RULES } from "./rules.ts";
import { isExoneratedLine } from "./allowlist.ts";

interface LadderEntry {
  id?: string;
  name?: string;
  price?: string;
  price_annual?: string;
  price_type?: string;
  renewal?: string;
  notes?: string;
}

interface RetiredTermEntry {
  id?: string;
  pattern?: string;
  label?: string;
  replacement?: string;
  notes?: string;
}

interface FactsYamlDoc {
  ladder?: {
    studio?: LadderEntry[];
    product?: LadderEntry[];
  };
  retired_terms?: RetiredTermEntry[];
}

const EXPECTED_STUDIO_PRICES: Record<string, string> = {
  consultation: "$300/hr",
  pilot: "$3,997",
  launch: "$14,500",
  care: "$1,997/mo",
  adapter: "$2,497",
  "domain-addon": "$297",
};

const EXPECTED_PRODUCT_PRICES: Record<
  string,
  { price: string; price_annual?: string; renewal?: string; name?: string }
> = {
  free: { price: "$0" },
  pro: { price: "$49/mo", price_annual: "$470/yr" },
  max: { price: "$99/mo", price_annual: "$950/yr" },
  "owner-edition": {
    name: "RevealUI Owner Edition",
    price: "$1,900",
    renewal: "$380/yr",
  },
  enterprise: { price: "inquire only" },
};

const RETIRED_RULE_IDS = new Set([
  "price-pro-399",
  "price-max-799",
  "price-max-299",
  "price-1499",
  "tier-pro-perpetual",
  "tier-agency-perpetual",
  "tier-enterprise-perpetual",
  "price-perp-support-149",
  "price-perp-999",
  "oe-site-cap",
]);

export function checkFactsYaml(content: string, fileLabel = "facts.yaml"): Finding[] {
  const findings: Finding[] = [];
  let doc: FactsYamlDoc;
  try {
    doc = (parse(content) ?? {}) as FactsYamlDoc;
  } catch (err) {
    findings.push({
      file: fileLabel,
      line: 1,
      ruleId: "facts-yaml-parse",
      excerpt: String(err).slice(0, 140),
      fix: "Fix YAML syntax in facts.yaml",
    });
    return findings;
  }

  const studioEntries = doc.ladder?.studio ?? [];
  const studioById = new Map<string, LadderEntry>();
  for (const entry of studioEntries) {
    if (entry.id) studioById.set(entry.id, entry);
  }
  for (const [id, expectedPrice] of Object.entries(EXPECTED_STUDIO_PRICES)) {
    const entry = studioById.get(id);
    if (!entry) {
      findings.push({
        file: fileLabel,
        line: 1,
        ruleId: "facts-studio-missing",
        excerpt: `missing ladder.studio id=${id}`,
        fix: `Add studio ladder entry ${id} with price ${expectedPrice}`,
      });
    } else if (entry.price !== expectedPrice) {
      findings.push({
        file: fileLabel,
        line: 1,
        ruleId: "facts-studio-drift",
        excerpt: `ladder.studio[${id}].price=${entry.price ?? "(empty)"}`,
        fix: `Set ladder.studio[${id}].price to ${expectedPrice}`,
      });
    }
  }

  const productEntries = doc.ladder?.product ?? [];
  const productById = new Map<string, LadderEntry>();
  for (const entry of productEntries) {
    if (entry.id) productById.set(entry.id, entry);
  }
  for (const [id, expected] of Object.entries(EXPECTED_PRODUCT_PRICES)) {
    const entry = productById.get(id);
    if (!entry) {
      findings.push({
        file: fileLabel,
        line: 1,
        ruleId: "facts-product-missing",
        excerpt: `missing ladder.product id=${id}`,
        fix: `Add product ladder entry ${id} with price ${expected.price}`,
      });
      continue;
    }
    if (entry.price !== expected.price) {
      findings.push({
        file: fileLabel,
        line: 1,
        ruleId: "facts-product-drift",
        excerpt: `ladder.product[${id}].price=${entry.price ?? "(empty)"}`,
        fix: `Set ladder.product[${id}].price to ${expected.price}`,
      });
    }
    if (expected.price_annual && entry.price_annual !== expected.price_annual) {
      findings.push({
        file: fileLabel,
        line: 1,
        ruleId: "facts-product-drift",
        excerpt: `ladder.product[${id}].price_annual=${entry.price_annual ?? "(empty)"}`,
        fix: `Set ladder.product[${id}].price_annual to ${expected.price_annual}`,
      });
    }
    if (expected.renewal && entry.renewal !== expected.renewal) {
      findings.push({
        file: fileLabel,
        line: 1,
        ruleId: "facts-product-drift",
        excerpt: `ladder.product[${id}].renewal=${entry.renewal ?? "(empty)"}`,
        fix: `Set ladder.product[${id}].renewal to ${expected.renewal}`,
      });
    }
    if (expected.name && entry.name !== expected.name) {
      findings.push({
        file: fileLabel,
        line: 1,
        ruleId: "facts-product-drift",
        excerpt: `ladder.product[${id}].name=${entry.name ?? "(empty)"}`,
        fix: `Set ladder.product[${id}].name to ${expected.name}`,
      });
    }
  }

  // Ensure retired_terms replacements do not themselves recommend retired prices/tiers
  // (catches the Wave 0 facts.yaml:42 regression where replacement said "Pro Perpetual").
  const retiredRules = PRICING_RULES.filter((r) => RETIRED_RULE_IDS.has(r.id));
  for (const term of doc.retired_terms ?? []) {
    const replacement = term.replacement ?? "";
    if (!replacement || isExoneratedLine(replacement)) continue;
    for (const rule of retiredRules) {
      const hit = rule.matchLine(replacement, fileLabel);
      if (hit !== null) {
        findings.push({
          file: fileLabel,
          line: 1,
          ruleId: `facts-replacement-drift:${rule.id}`,
          excerpt: `retired_terms[${term.id ?? "?"}].replacement="${replacement}"`,
          fix: rule.fix,
        });
      }
    }
  }

  return findings;
}
