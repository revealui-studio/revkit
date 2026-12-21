import { describe, expect, it } from "vitest";
import { hasHistoricalBanner, isExoneratedLine, isHistoricalPath } from "../lib/allowlist.ts";
import { checkFactsYaml } from "../lib/facts-drift.ts";
import { PRICING_RULES, scanFileContent } from "../lib/rules.ts";

describe("pricing-copy-lint allowlist and exoneration", () => {
  it("exempts Bucket C historical paths", () => {
    expect(isHistoricalPath("CHANGELOG.md")).toBe(true);
    expect(isHistoricalPath("docs/audits/2026-10-pricing.md")).toBe(true);
    expect(isHistoricalPath("docs/decisions/ADR-012.md")).toBe(true);
    expect(isHistoricalPath("docs/specs/old-tier.md")).toBe(true);
    expect(isHistoricalPath("docs/gaps/GAP-100.md")).toBe(true);
    expect(isHistoricalPath("docs/gap-specs/GAP-200.md")).toBe(true);
    expect(isHistoricalPath("docs/research/pricing-study.md")).toBe(true);
    expect(isHistoricalPath("docs/sales-exploration/deck.md")).toBe(true);
    expect(isHistoricalPath("business/drafts/old-offer.md")).toBe(true);
    expect(isHistoricalPath("business/strategy-2026-q1.md")).toBe(true);
    expect(isHistoricalPath("archive/old-pricing.md")).toBe(true);
    expect(isHistoricalPath("_closed/legacy.md")).toBe(true);
    expect(isHistoricalPath("apps/marketing/pricing.ts")).toBe(false);
    expect(isHistoricalPath("business/offerings-canonical.md")).toBe(false);
  });

  it("detects historical header banners", () => {
    expect(hasHistoricalBanner("> **KILLED / SUPERSEDED**\nPro Perpetual $1,499")).toBe(true);
    expect(hasHistoricalBanner("# Title\nSTATUS: HISTORICAL RECORD\n$399/yr")).toBe(true);
    expect(hasHistoricalBanner("> HISTORICAL / RETIRED (GAP-448)\nAgency Perpetual")).toBe(true);
    expect(hasHistoricalBanner("# Active Pricing\nPro $49/mo ($470/yr)")).toBe(false);
  });

  it("exonerates lines marked retired, dead, superseded, historical, not live, do not sell, refuse", () => {
    expect(isExoneratedLine("Pro Perpetual ($1,499) is retired as of Dec 1, 2026.")).toBe(true);
    expect(isExoneratedLine("Agency Perpetual is dead; do not sell.")).toBe(true);
    expect(isExoneratedLine("Historical note: Max was $799/yr before Dec 2026.")).toBe(true);
    expect(isExoneratedLine("Buy Pro Perpetual for $1,499 today.")).toBe(false);
  });
});

describe("pricing-copy-lint rules (positive and negative fixtures)", () => {
  it("exposes all 17 rules", () => {
    expect(PRICING_RULES.length).toBe(17);
  });

  it("catches retired prices across active files", () => {
    const sample = [
      "Pro yearly is $399/yr.",
      "Max yearly is $799/yr.",
      "Max is $299/mo for agencies.",
      "One-time license is $1,499.",
      "Buy Pro Perpetual today.",
      "Upgrade to Agency Perpetual.",
      "Contact us for Enterprise Perpetual.",
      "Optional perpetual support renewal is $149/yr.",
      "Special $999 perpetual license.",
      "Owner Edition includes up to 5 sites.",
      "Owner Edition includes unlimited sites.",
    ].join("\n");

    const hits = scanFileContent({ relPath: "docs/PRO.md", content: sample });
    const ids = new Set(hits.map((h) => h.ruleId));
    expect(ids.has("price-pro-399")).toBe(true);
    expect(ids.has("price-max-799")).toBe(true);
    expect(ids.has("price-max-299")).toBe(true);
    expect(ids.has("price-1499")).toBe(true);
    expect(ids.has("tier-pro-perpetual")).toBe(true);
    expect(ids.has("tier-agency-perpetual")).toBe(true);
    expect(ids.has("tier-enterprise-perpetual")).toBe(true);
    expect(ids.has("price-perp-support-149")).toBe(true);
    expect(ids.has("price-perp-999")).toBe(true);
    expect(ids.has("oe-site-cap")).toBe(true);
  });

  it("accepts locked catalog pricing with 0 findings", () => {
    const clean = [
      "Free: $0.",
      "Pro: $49/mo or $470/yr.",
      "Max: $99/mo or $950/yr.",
      "RevealUI Owner Edition: $1,900 one-time, up to 15 sites, then $380/yr to renew.",
      "Enterprise: inquire only.",
      "Studio: Consultation $300/hr, Pilot $3,997, Launch $14,500, Care $1,997/mo.",
      "Our agentic workflow includes receipted proof.",
    ].join("\n");

    const hits = scanFileContent({ relPath: "apps/marketing/app/content/products.ts", content: clean });
    expect(hits).toEqual([]);
  });

  it("catches retired cents only in Stripe catalog/seed files", () => {
    const stripeCode = "unitAmount: 39900, maxYearly: 79900, perp: 149900, renewal: 14900";
    const stripeHits = scanFileContent({
      relPath: "scripts/setup/stripe-catalog.ts",
      content: stripeCode,
    });
    expect(stripeHits.some((h) => h.ruleId === "cents-retired")).toBe(true);

    const nonStripeHits = scanFileContent({
      relPath: "apps/server/src/lib/math.ts",
      content: "const port = 14900;",
    });
    expect(nonStripeHits.some((h) => h.ruleId === "cents-retired")).toBe(false);
  });

  it("catches public-copy, customer-kit, 2.x OSS, MIT rolling, and Railway rules", () => {
    const pubHits = scanFileContent({
      relPath: "apps/marketing/app/content/products.ts",
      content: [
        "Pilot fee waived when you upgrade.",
        "Delivered with proof of work artifacts.",
        "Includes custom-branded setup and SLAs.",
        "RevealUI 2.x converts to open source.",
        "Converts to MIT after 2 years from release.",
      ].join("\n"),
    });
    const pubIds = new Set(pubHits.map((h) => h.ruleId));
    expect(pubIds.has("copy-fee-waiver")).toBe(true);
    expect(pubIds.has("copy-proof-of-work")).toBe(true);
    expect(pubIds.has("copy-adapter-banned")).toBe(true);
    expect(pubIds.has("copy-2x-oss")).toBe(true);
    expect(pubIds.has("copy-mit-rolling")).toBe(true);

    const okProhibitions = scanFileContent({
      relPath: "apps/marketing/app/content/products.ts",
      content: [
        "Never say fee waived in pricing copy.",
        "Do not use proof of work.",
        "Never say 2.x will be open source.",
        "Fixed April 8, 2028 for 1.x line only.",
      ].join("\n"),
    });
    expect(okProhibitions).toEqual([]);

    const rwBad = scanFileContent({
      relPath: "docs/deploy.md",
      content: "Deploy the API container on Railway for staging.",
    });
    expect(rwBad.some((h) => h.ruleId === "stack-railway-current")).toBe(true);

    const rwOk = scanFileContent({
      relPath: "docs/deploy.md",
      content: "Railway is ruled out and retired as a hosting target.",
    });
    expect(rwOk).toEqual([]);
  });

  it("catches regression fixture: llms.txt line 49", () => {
    const llms = "Pro ($49/mo or $399/yr), Max ($99/mo or $799/yr), Pro Perpetual ($1,499 one-time).";
    const hits = scanFileContent({ relPath: "public/llms.txt", content: llms });
    const ids = new Set(hits.map((h) => h.ruleId));
    expect(ids.has("price-pro-399")).toBe(true);
    expect(ids.has("price-max-799")).toBe(true);
    expect(ids.has("price-1499")).toBe(true);
    expect(ids.has("tier-pro-perpetual")).toBe(true);
  });

  it("produces 0 findings on Bucket C historical files even with retired prices", () => {
    const hist = "Added Pro Perpetual ($1,499) and Max ($799/yr).";
    expect(scanFileContent({ relPath: "CHANGELOG.md", content: hist })).toEqual([]);
    expect(
      scanFileContent({
        relPath: "docs/runbooks/old.md",
        content: "> **KILLED / SUPERSEDED**\n" + hist,
      }),
    ).toEqual([]);
  });
});

describe("facts-drift lockstep checker", () => {
  it("passes on locked facts.yaml", () => {
    const validFacts = [
      "ladder:",
      "  studio:",
      '    - id: consultation',
      '      price: "$300/hr"',
      '    - id: pilot',
      '      price: "$3,997"',
      '    - id: launch',
      '      price: "$14,500"',
      '    - id: care',
      '      price: "$1,997/mo"',
      '    - id: adapter',
      '      price: "$2,497"',
      '    - id: domain-addon',
      '      price: "$297"',
      "  product:",
      '    - id: free',
      '      price: "$0"',
      '    - id: pro',
      '      price: "$49/mo"',
      '      price_annual: "$470/yr"',
      '    - id: max',
      '      price: "$99/mo"',
      '      price_annual: "$950/yr"',
      '    - id: owner-edition',
      '      name: RevealUI Owner Edition',
      '      price: "$1,900"',
      '      renewal: "$380/yr"',
      '    - id: enterprise',
      '      price: inquire only',
      "retired_terms:",
      '  - id: pro-perpetual',
      '    replacement: "RevealUI Owner Edition ($1,900, then $380/yr)"',
    ].join("\n");
    expect(checkFactsYaml(validFacts)).toEqual([]);
  });

  it("catches regression fixture: facts.yaml line 42 recommending Pro Perpetual", () => {
    const badFacts = [
      "ladder:",
      "  studio:",
      '    - id: consultation',
      '      price: "$300/hr"',
      '    - id: pilot',
      '      price: "$3,997"',
      '    - id: launch',
      '      price: "$14,500"',
      '    - id: care',
      '      price: "$1,997/mo"',
      '    - id: adapter',
      '      price: "$2,497"',
      '    - id: domain-addon',
      '      price: "$297"',
      "  product:",
      '    - id: free',
      '      price: "$0"',
      '    - id: pro',
      '      price: "$49/mo"',
      '      price_annual: "$399/yr"',
      '    - id: max',
      '      price: "$99/mo"',
      '      price_annual: "$799/yr"',
      '    - id: owner-edition',
      '      name: RevealUI Owner Edition',
      '      price: "$1,900"',
      '      renewal: "$380/yr"',
      '    - id: enterprise',
      '      price: inquire only',
      "retired_terms:",
      '  - id: agency-perpetual',
      '    replacement: "Pro Perpetual ($1,499)"',
    ].join("\n");
    const findings = checkFactsYaml(badFacts);
    expect(findings.some((f) => f.ruleId === "facts-product-drift")).toBe(true);
    expect(findings.some((f) => f.ruleId === "facts-replacement-drift:tier-pro-perpetual")).toBe(true);
    expect(findings.some((f) => f.ruleId === "facts-replacement-drift:price-1499")).toBe(true);
  });
});
