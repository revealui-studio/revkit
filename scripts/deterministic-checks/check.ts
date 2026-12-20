import { appendFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  ALL_RULES,
  type CheckRuleId,
  type DeterministicFinding,
  scanGitDiff,
  scanTree,
} from "./lib/checks.ts";

const USAGE = [
  "usage: node scripts/deterministic-checks/check.ts [--root DIR] [--base REF]",
  "                                                  [--format jsonl|table] [--summary-file FILE]",
  "                                                  [--checks rule1,rule2] [--exclude prefix]",
  "exit 0: clean. exit 1: at least one finding. exit 2: bad usage.",
].join("\n");

interface CliOptions {
  root: string;
  base: string;
  format: "jsonl" | "table";
  summaryFile: string;
  rules?: Set<CheckRuleId>;
  excludePrefixes: string[];
}

function parseArgs(argv: string[]): CliOptions | string {
  const o: CliOptions = {
    root: ".",
    base: "",
    format: "table",
    summaryFile: "",
    excludePrefixes: [],
  };
  const validRules = new Set<string>(ALL_RULES);

  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i] ?? "";
    const next = (): string => {
      i += 1;
      return argv[i] ?? "";
    };
    if (a === "--root") o.root = next();
    else if (a === "--base") o.base = next();
    else if (a === "--format") {
      const f = next();
      if (f !== "jsonl" && f !== "table") return "unknown --format " + f;
      o.format = f;
    } else if (a === "--summary-file") o.summaryFile = next();
    else if (a === "--exclude") o.excludePrefixes.push(next());
    else if (a === "--checks") {
      const raw = next().split(",").map((s) => s.trim()).filter(Boolean);
      const set = new Set<CheckRuleId>();
      for (const r of raw) {
        if (!validRules.has(r)) return "unknown check rule " + r;
        set.add(r as CheckRuleId);
      }
      o.rules = set;
    } else if (a === "--help" || a === "-h") return "help";
    else return "unknown argument " + a;
  }
  return o;
}

function renderTable(findings: DeterministicFinding[]): string {
  const rows = [
    "| severity | file | line | rule | found | expected |",
    "| --- | --- | --- | --- | --- | --- |",
  ];
  for (const f of findings) {
    rows.push(
      "| " +
        [f.severity, f.file, String(f.line), f.rule, f.found, f.expected]
          .map((x) => x.split("|").join("/"))
          .join(" | ") +
        " |",
    );
  }
  return rows.join("\n");
}

function main(): number {
  const parsed = parseArgs(process.argv.slice(2));
  if (typeof parsed === "string") {
    process.stderr.write((parsed === "help" ? "" : "error: " + parsed + "\n") + USAGE + "\n");
    return parsed === "help" ? 0 : 2;
  }
  const root = resolve(parsed.root);
  const scanOpts = {
    rules: parsed.rules,
    excludePrefixes: parsed.excludePrefixes,
  };
  let findings: DeterministicFinding[];
  try {
    findings = parsed.base ? scanGitDiff(root, parsed.base, scanOpts) : scanTree(root, scanOpts);
  } catch (e) {
    process.stderr.write("error: scan failed: " + (e instanceof Error ? e.message : String(e)) + "\n");
    return 2;
  }

  if (parsed.format === "jsonl") {
    for (const f of findings) process.stdout.write(JSON.stringify(f) + "\n");
  } else if (findings.length > 0) {
    process.stdout.write(renderTable(findings) + "\n");
  }

  if (parsed.summaryFile !== "") {
    const head = "### deterministic-checks\n\n";
    appendFileSync(
      parsed.summaryFile,
      head + (findings.length === 0 ? "All checks passed.\n" : renderTable(findings) + "\n") + "\n",
    );
  }

  process.stderr.write("deterministic-checks: " + String(findings.length) + " failing\n");
  return findings.length > 0 ? 1 : 0;
}

process.exitCode = main();
