import { execFileSync } from "node:child_process";
import {
  appendFileSync,
  closeSync,
  constants,
  existsSync,
  fstatSync,
  openSync,
  readdirSync,
  readFileSync,
} from "node:fs";
import { join, relative, resolve } from "node:path";
import {
  hasScannedExtension,
  IGNORED_DIR_NAMES,
  isHistoricalPath,
  normalizeRelPath,
} from "./lib/allowlist.ts";
import { checkFactsYaml } from "./lib/facts-drift.ts";
import { PRICING_RULES, scanFileContent } from "./lib/rules.ts";
import type { Finding } from "./lib/rules.ts";

interface CliArgs {
  root: string;
  base?: string;
  staged: boolean;
  facts?: string;
  baseline?: string;
  excludes: string[];
  rules?: Set<string>;
  format: "table" | "json";
  summaryFile?: string;
}

function usage(): string {
  return [
    "usage: node scripts/pricing-copy-lint/check.ts [options]",
    "  --root DIR           Repository root to scan (default: .)",
    "  --base REF           PR/diff mode: scan only lines added vs REF",
    "  --staged             Pre-commit mode: scan only staged added lines",
    "  --facts FILE         Validate a facts.yaml file for locked pricing and retired_terms drift",
    "  --baseline FILE      JSON array of baseline finding keys (file:ruleId:excerpt) to ignore",
    "  --exclude PREFIX     Repeatable path prefix to exclude",
    "  --rules id1,id2      Comma-separated subset of rule IDs",
    "  --format table|json  Output format (default: table)",
    "  --summary-file FILE  Append Markdown summary to FILE (e.g. $GITHUB_STEP_SUMMARY)",
    "exit 0: clean. exit 1: at least one finding. exit 2: bad usage.",
  ].join("\n");
}

function parseArgs(argv: readonly string[]): CliArgs {
  const args: CliArgs = {
    root: ".",
    staged: false,
    excludes: [],
    format: "table",
  };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "--help" || token === "-h") {
      console.log(usage());
      process.exit(0);
    } else if (token === "--root") {
      args.root = argv[++i] ?? "";
    } else if (token === "--base") {
      args.base = argv[++i] ?? "";
    } else if (token === "--staged") {
      args.staged = true;
    } else if (token === "--facts") {
      args.facts = argv[++i] ?? "";
    } else if (token === "--baseline") {
      args.baseline = argv[++i] ?? "";
    } else if (token === "--exclude") {
      const ex = argv[++i];
      if (!ex) throw new Error("--exclude requires a value");
      args.excludes.push(normalizeRelPath(ex).replace(/\/$/, ""));
    } else if (token === "--rules") {
      const raw = argv[++i] ?? "";
      const ids = raw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const valid = new Set(PRICING_RULES.map((r) => r.id));
      for (const id of ids) {
        if (!valid.has(id)) throw new Error(`unknown rule id: ${id}`);
      }
      args.rules = new Set(ids);
    } else if (token === "--format") {
      const fmt = argv[++i];
      if (fmt !== "table" && fmt !== "json") {
        throw new Error(`unsupported format: ${fmt ?? "(missing)"}`);
      }
      args.format = fmt;
    } else if (token === "--summary-file") {
      args.summaryFile = argv[++i] ?? "";
    } else {
      throw new Error(`unknown argument: ${token ?? ""}`);
    }
  }
  return args;
}

function isExcluded(relPath: string, excludes: readonly string[]): boolean {
  const norm = normalizeRelPath(relPath);
  return excludes.some((ex) => norm === ex || norm.startsWith(`${ex}/`));
}

function collectAddedLinesFromDiff(
  root: string,
  gitArgs: readonly string[],
): Map<string, Set<number>> {
  const diff = execFileSync("git", ["-C", root, ...gitArgs], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  const map = new Map<string, Set<number>>();
  let currentFile = "";
  let lineNo = 0;

  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith("+++ b/")) {
      currentFile = normalizeRelPath(line.slice(6));
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
    if (hunk) {
      lineNo = Number(hunk[1]);
      continue;
    }
    if (!currentFile) continue;
    if (line.startsWith("+") && !line.startsWith("+++")) {
      let set = map.get(currentFile);
      if (!set) {
        set = new Set<number>();
        map.set(currentFile, set);
      }
      set.add(lineNo);
      lineNo++;
    } else if (!line.startsWith("-")) {
      lineNo++;
    }
  }
  return map;
}

function walkFiles(root: string, excludes: readonly string[]): string[] {
  const results: string[] = [];
  const stack: string[] = [root];
  while (stack.length > 0) {
    const dir = stack.pop();
    if (!dir) continue;
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_DIR_NAMES.has(entry.name)) continue;
        const full = join(dir, entry.name);
        const rel = normalizeRelPath(relative(root, full));
        if (isExcluded(rel, excludes) || isHistoricalPath(`${rel}/`)) continue;
        stack.push(full);
      } else if (entry.isFile()) {
        const full = join(dir, entry.name);
        const rel = normalizeRelPath(relative(root, full));
        if (isExcluded(rel, excludes)) continue;
        if (!hasScannedExtension(rel)) continue;
        if (isHistoricalPath(rel)) continue;
        results.push(rel);
      }
    }
  }
  return results.sort();
}

const MAX_SCAN_BYTES = 2 * 1024 * 1024;

/**
 * Read one regular file of at most 2 MiB through a single descriptor.
 * The file is opened once with O_NOFOLLOW and checked with fstat on that same
 * descriptor, so the file that is checked is the file that is read (no check
 * then use window, and a symlink is never followed). O_NONBLOCK keeps a FIFO
 * from blocking the open; it has no effect on regular files.
 * Returns null when the file cannot be opened (missing, unreadable, symlink),
 * is not a regular file, is too large, or cannot be read.
 */
function readRegularFile(full: string): string | null {
  let fd: number | null = null;
  try {
    fd = openSync(full, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > MAX_SCAN_BYTES) return null;
    return readFileSync(fd, "utf8");
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // Closing a read-only descriptor cannot change the result.
      }
    }
  }
}

/** Escape a Markdown table cell. Backslashes are escaped first so an input
 * backslash can never cancel the escape added before a pipe. */
function escapeTableCell(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/\|/g, "\\|");
}

function findingKey(f: Finding): string {
  return `${f.file}:${f.ruleId}:${f.excerpt}`;
}

function formatTable(findings: readonly Finding[]): string {
  if (findings.length === 0) {
    return "pricing-copy-lint: 0 findings (clean)";
  }
  const rows = [
    "| File:Line | Rule | Excerpt | Fix |",
    "| --- | --- | --- | --- |",
    ...findings.map(
      (f) =>
        `| ${f.file}:${f.line} | ${f.ruleId} | ${escapeTableCell(f.excerpt)} | ${escapeTableCell(f.fix)} |`,
    ),
  ];
  return rows.join("\n");
}

function main(): void {
  let args: CliArgs;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`error: ${err instanceof Error ? err.message : String(err)}`);
    console.error(usage());
    process.exit(2);
  }

  const root = resolve(args.root);
  const findings: Finding[] = [];

  if (args.facts) {
    const factsPath = resolve(args.facts);
    if (!existsSync(factsPath)) {
      console.error(`error: facts file not found: ${factsPath}`);
      process.exit(2);
    }
    const content = readFileSync(factsPath, "utf8");
    findings.push(...checkFactsYaml(content, normalizeRelPath(relative(root, factsPath))));
  }

  if (args.base || args.staged) {
    const gitArgs = args.staged
      ? ["diff", "--cached", "-U0", "--diff-filter=ACMR"]
      : ["diff", "-U0", "--diff-filter=ACMR", `${args.base}...HEAD`];
    const addedByFile = collectAddedLinesFromDiff(root, gitArgs);
    for (const [relPath, addedLines] of addedByFile.entries()) {
      if (isExcluded(relPath, args.excludes)) continue;
      if (!hasScannedExtension(relPath)) continue;
      const fullPath = join(root, relPath);
      const content = readRegularFile(fullPath);
      if (content === null) continue;
      findings.push(
        ...scanFileContent({
          relPath,
          content,
          onlyLines: addedLines,
          enabledRuleIds: args.rules,
        }),
      );
    }
  } else if (!args.facts || process.argv.includes("--root")) {
    const files = walkFiles(root, args.excludes);
    for (const relPath of files) {
      const fullPath = join(root, relPath);
      const content = readRegularFile(fullPath);
      if (content === null) continue;
      findings.push(
        ...scanFileContent({
          relPath,
          content,
          enabledRuleIds: args.rules,
        }),
      );
    }
  }

  let filtered = findings;
  if (args.baseline) {
    const baselinePath = resolve(args.baseline);
    const raw = JSON.parse(readFileSync(baselinePath, "utf8")) as string[];
    const baselineSet = new Set(raw);
    filtered = findings.filter((f) => !baselineSet.has(findingKey(f)));
  }

  const output =
    args.format === "json"
      ? JSON.stringify({ count: filtered.length, findings: filtered }, null, 2)
      : formatTable(filtered);

  console.log(output);

  if (args.summaryFile) {
    const md = [
      "### Pricing and Copy Drift Lint",
      "",
      formatTable(filtered),
      "",
    ].join("\n");
    appendFileSync(args.summaryFile, md, "utf8");
  }

  process.exit(filtered.length === 0 ? 0 : 1);
}

main();
