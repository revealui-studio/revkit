import { appendFileSync } from "node:fs";
import { basename, dirname, isAbsolute, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { renderEnv } from "./lib/env.ts";
import { applyExemptions } from "./lib/exemptions.ts";
import { loadMatrix } from "./lib/matrix.ts";
import { checkPr } from "./lib/pr.ts";
import { checkSource } from "./lib/run.ts";
import { fsSource } from "./lib/source.ts";
import type { Finding } from "./lib/types.ts";

const USAGE = [
  "usage: node scripts/version-matrix/check.ts [--root DIR] [--matrix FILE] [--pr --base REF]",
  "                                            [--format jsonl|table] [--summary-file FILE] [--verify-env]",
  "                                            [--repo-name NAME] [--today YYYY-MM-DD] [--print-env]",
  "exit 0: no drift. exit 1: at least one failing finding. exit 2: bad usage or unreadable matrix.",
].join("\n");

interface Options {
  root: string;
  matrix: string;
  pr: boolean;
  base: string;
  format: "jsonl" | "table";
  summaryFile: string;
  verifyEnv: boolean;
  repoName: string;
  today: string;
  printEnv: boolean;
}

function parseArgs(argv: string[]): Options | string {
  const here = dirname(fileURLToPath(import.meta.url));
  const o: Options = {
    root: ".",
    matrix: resolve(here, "../../.revealui/version-matrix.json"),
    pr: false,
    base: "",
    format: "jsonl",
    summaryFile: "",
    verifyEnv: false,
    repoName: "",
    today: new Date().toISOString().slice(0, 10),
    printEnv: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i] ?? "";
    const next = (): string => {
      i += 1;
      return argv[i] ?? "";
    };
    if (a === "--root") o.root = next();
    else if (a === "--matrix") o.matrix = resolve(next());
    else if (a === "--pr") o.pr = true;
    else if (a === "--base") o.base = next();
    else if (a === "--format") {
      const f = next();
      if (f !== "jsonl" && f !== "table") return "unknown --format " + f;
      o.format = f;
    } else if (a === "--summary-file") o.summaryFile = next();
    else if (a === "--verify-env") o.verifyEnv = true;
    else if (a === "--repo-name") o.repoName = next();
    else if (a === "--today") o.today = next();
    else if (a === "--print-env") o.printEnv = true;
    else if (a === "--help" || a === "-h") return "help";
    else return "unknown argument " + a;
  }
  if (o.pr && o.base === "") return "--pr needs --base REF";
  return o;
}

function table(findings: Finding[]): string {
  const rows = ["| severity | file | kind | found | expected | rule |", "| --- | --- | --- | --- | --- | --- |"];
  for (const f of findings) {
    rows.push("| " + [f.severity, f.file, f.kind, f.found, f.expected, f.rule].map((x) => x.split("|").join("/")).join(" | ") + " |");
  }
  return rows.join("\n");
}

function main(): number {
  const parsed = parseArgs(process.argv.slice(2));
  if (typeof parsed === "string") {
    process.stderr.write((parsed === "help" ? "" : "error: " + parsed + "\n") + USAGE + "\n");
    return parsed === "help" ? 0 : 2;
  }
  const o = parsed;
  let matrix;
  try {
    matrix = loadMatrix(o.matrix);
  } catch (e) {
    process.stderr.write("error: cannot load the matrix " + o.matrix + ": " + (e instanceof Error ? e.message : String(e)) + "\n");
    return 2;
  }
  if (o.printEnv) {
    process.stdout.write(renderEnv(matrix));
    return 0;
  }
  const root = resolve(o.root);
  const repo = o.repoName === "" ? basename(root) : o.repoName;
  const src = fsSource(root);
  const rel = relative(root, o.matrix);
  const matrixInRoot = rel === ".revealui/version-matrix.json" && !isAbsolute(rel);
  // The matrix repo run from CI: the enforced matrix is a pinned checkout elsewhere, but this tree is still the matrix repo.
  const isMatrixRepo = matrixInRoot || (repo === (matrix.lock.matrixRepo.split("/")[1] ?? "") && src.read(matrix.lock.matrixFile) !== null);
  let findings: Finding[] = checkSource(src, matrix, repo, { canonical: isMatrixRepo, requireGenerated: o.verifyEnv }).findings;
  if (o.pr) {
    try {
      findings.push(...checkPr(root, o.base, matrix, repo, isMatrixRepo));
    } catch (e) {
      process.stderr.write("error: pull request mode failed against base " + o.base + ": " + (e instanceof Error ? e.message : String(e)) + "\n");
      return 2;
    }
  }
  findings = applyExemptions(findings, src, repo, o.today);
  const failing = findings.filter((f) => f.severity === "fail");
  if (o.format === "jsonl") {
    for (const f of findings) process.stdout.write(JSON.stringify(f) + "\n");
  } else if (findings.length > 0) {
    process.stdout.write(table(findings) + "\n");
  }
  if (o.summaryFile !== "") {
    const head = "### version-matrix: " + repo + " (matrix Node " + matrix.node + ", pnpm " + matrix.pnpm + ")\n\n";
    appendFileSync(o.summaryFile, head + (findings.length === 0 ? "No drift.\n" : table(findings) + "\n") + "\n");
  }
  process.stderr.write("version-matrix " + repo + ": " + String(failing.length) + " failing, " + String(findings.length - failing.length) + " warning\n");
  return failing.length > 0 ? 1 : 0;
}

process.exitCode = main();
