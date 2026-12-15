import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { Collector } from "../lib/collector.ts";
import { renderGitleaksEnv } from "../lib/env.ts";
import { applyExemptions, EXEMPTION_FILE } from "../lib/exemptions.ts";
import { checkLockIntact, compareLocks, isMatrixLikeName, ownersOf, parseCodeowners, RULE_IDS } from "../lib/lock.ts";
import { parseMatrix } from "../lib/matrix.ts";
import type { Finding } from "../lib/types.ts";
import { checkSource } from "../lib/run.ts";
import { checkPr } from "../lib/pr.ts";
import { CHECK_CLI, git, GOOD_PKG, matrix, MATRIX_FILE, mem, tmpRepo, writeFiles } from "./helpers.ts";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const real = (p: string): string => readFileSync(resolve(ROOT, p), "utf8");
const m = matrix();

/** The matrix repo files the lock looks at, from the real tree, with overrides. */
function repoFiles(over: Record<string, string | null> = {}): Record<string, string> {
  const files: Record<string, string> = {
    [m.lock.matrixFile]: real(m.lock.matrixFile),
    [m.lock.ruleFile]: real(m.lock.ruleFile),
    [m.lock.ownersFile]: real(m.lock.ownersFile),
    "scripts/version-matrix/check.ts": "// checker",
    "fleet-versions.env": real("fleet-versions.env"),
  };
  for (const [k, v] of Object.entries(over)) {
    if (v === null) delete files[k];
    else files[k] = v;
  }
  return files;
}

const lockFindings = (files: Record<string, string>, matrixText = real(m.lock.matrixFile)): Finding[] => {
  const mm = parseMatrix(matrixText);
  const c = new Collector("matrix");
  checkLockIntact(mem(files), mm, c);
  return c.findings;
};

const withLock = (edit: (lock: Record<string, unknown>) => void): string => {
  const raw = JSON.parse(real(m.lock.matrixFile)) as { lock: Record<string, unknown> };
  edit(raw.lock);
  return JSON.stringify(raw);
};

describe("single matrix: names", () => {
  it("flags files named like a matrix or a version manager config", () => {
    const bad = [".tool-versions", "mise.toml", ".mise.toml", "mise.ci.toml", ".prototools", "devbox.json", ".python-version", "config/versions.env", "scripts/ci/tool-versions.env", "fleet-versions.env.proposed", "ci/toolchain-versions.json", "version-matrix.draft.json", "x/pins-versions.yaml", ".go-version"];
    for (const f of bad) expect(isMatrixLikeName(f), f).toBe(true);
  });
  it("leaves code, docs and ordinary files alone", () => {
    const ok = ["scripts/version-matrix/check.ts", "scripts/check-fleet-versions.sh", "docs/versions.md", "package.json", ".nvmrc", ".node-version", "pnpm-workspace.yaml", "src/version.ts", "rust-toolchain.toml", "Cargo.toml", "scripts/validate/version-policy.ts"];
    for (const f of ok) expect(isMatrixLikeName(f), f).toBe(false);
  });
});

describe("single matrix: findings in a repo", () => {
  const find = (files: Record<string, string>, canonical = false): string[] => checkSource(mem({ "package.json": GOOD_PKG, ...files }), m, "fixture", { canonical }).findings.filter((f) => f.kind === "second-matrix").map((f) => f.file);
  it("fails on a second matrix and on a version manager config", () => {
    expect(find({ ".tool-versions": "nodejs 24.13.0\n" })).toEqual([".tool-versions"]);
    expect(find({ "mise.toml": "[tools]\nnode = \"24\"\n" })).toEqual(["mise.toml"]);
    expect(find({ "ci/versions.json": "{}" })).toEqual(["ci/versions.json"]);
    expect(find({ "package.json": JSON.stringify({ name: "x", volta: { node: "24.0.0" } }) })).toEqual(["package.json"]);
  });
  it("fails on a copy of the matrix outside the matrix repo, and accepts the real one", () => {
    const files = { [m.lock.matrixFile]: real(m.lock.matrixFile) };
    expect(find(files, false)).toEqual([m.lock.matrixFile]);
    expect(find(files, true)).toEqual([]);
  });
  it("accepts a generated file only when it equals the generated text, at its registered path", () => {
    const good = renderGitleaksEnv(m);
    const out = (files: Record<string, string>): string[] => checkSource(mem({ "package.json": GOOD_PKG, ...files }), m, "fixture").findings.filter((f) => f.rule === "single-matrix-file" || f.rule === "generated-files-match-matrix").map((f) => f.kind + ":" + f.file);
    expect(out({ "scripts/ci/tool-versions.env": good })).toEqual([]);
    expect(out({ "scripts/ci/tool-versions.env": good.replace(m.tools.get("vercel")?.target ?? "x", "0") + "GITLEAKS_VERSION=\"8.0.0\"\n" })).toEqual(["generated-drift:scripts/ci/tool-versions.env"]);
    expect(out({ "ci/tool-versions.env": good })).toEqual(["second-matrix:ci/tool-versions.env"]);
  });
  it("never lets an exemption cover a second matrix", () => {
    const files = { "package.json": GOOD_PKG, ".tool-versions": "nodejs 24\n", [EXEMPTION_FILE]: JSON.stringify({ exemptions: [{ file: ".tool-versions", reason: "x", expires: "2027-01-01" }] }) };
    const src = mem(files);
    const out = applyExemptions(checkSource(src, m, "fixture").findings, src, "fixture", "2026-12-14");
    expect(out.some((f) => f.kind === "second-matrix")).toBe(true);
  });
});

describe("the lock holds in the matrix repo", () => {
  it("lists exactly the rules the checker enforces", () => {
    expect([...m.lock.rules].sort()).toEqual([...RULE_IDS].sort());
    expect(m.lock.singleMatrix).toBe(true);
  });
  it("passes on the real files", () => {
    expect(lockFindings(repoFiles())).toEqual([]);
    expect(MATRIX_FILE.endsWith(m.lock.matrixFile)).toBe(true);
  });
  it("fails when the rule file or a required statement is removed", () => {
    expect(lockFindings(repoFiles({ [m.lock.ruleFile]: null })).length).toBe(1);
    const weakened = real(m.lock.ruleFile).split("There is exactly one version matrix for RevealFleet.").join("There may be several matrices.");
    expect(lockFindings(repoFiles({ [m.lock.ruleFile]: weakened })).map((f) => f.found)).toEqual(["missing the phrase: There is exactly one version matrix for RevealFleet."]);
  });
  it("fails when CODEOWNERS loses a protected path, adds another owner, or a later line takes it over", () => {
    const base = real(m.lock.ownersFile);
    const dropped = base.split("\n").filter((l) => !l.startsWith("/.revealui/version-matrix.json")).join("\n");
    expect(lockFindings(repoFiles({ [m.lock.ownersFile]: dropped })).length).toBe(1);
    const dirLine = base.split("\n").filter((l) => l.startsWith("/scripts/version-matrix/"))[0] ?? "";
    const shared = base.split(dirLine).join(dirLine + " @someone-else");
    expect(lockFindings(repoFiles({ [m.lock.ownersFile]: shared })).length).toBe(1);
    const override = base + "/scripts/ @someone-else\n";
    expect(lockFindings(repoFiles({ [m.lock.ownersFile]: override })).length).toBe(1);
    expect(lockFindings(repoFiles({ [m.lock.ownersFile]: null })).length).toBe(1);
  });
  it("fails when the matrix drops a rule, a protected path or the single matrix flag, or the checker is gone", () => {
    expect(lockFindings(repoFiles(), withLock((l) => { l.rules = (l.rules as string[]).slice(1); })).length).toBe(1);
    expect(lockFindings(repoFiles(), withLock((l) => { l.single_matrix = false; })).length).toBeGreaterThan(0);
    expect(lockFindings(repoFiles(), withLock((l) => { l.protected_paths = (l.protected_paths as string[]).filter((p) => p !== "scripts/version-matrix"); })).length).toBeGreaterThan(0);
    expect(lockFindings(repoFiles({ "scripts/version-matrix/check.ts": null })).length).toBe(1);
  });
  it("ownership parsing follows the last matching line", () => {
    const lines = parseCodeowners("# c\n/a/ @x\n/a/b.txt @y @z\n*.md @w\n");
    expect(ownersOf(lines, "a/b.txt")).toEqual(["@y", "@z"]);
    expect(ownersOf(lines, "a/c.txt")).toEqual(["@x"]);
    expect(ownersOf(lines, "a/readme.md")).toEqual(["@w"]);
    expect(ownersOf(lines, "other")).toBeNull();
  });
});

describe("the lock cannot be weakened on a pull request", () => {
  const baseRaw: unknown = JSON.parse(real(m.lock.matrixFile));
  const edit = (f: (lock: Record<string, unknown>) => void): unknown => JSON.parse(withLock(f));
  const files = repoFiles();
  const kinds = (head: unknown, headFiles: Record<string, string> = files): string[] => compareLocks(baseRaw, head, "r", mem(files), mem(headFiles)).map((f) => f.kind);
  it("accepts an unchanged lock and a stronger one", () => {
    expect(kinds(baseRaw)).toEqual([]);
    expect(kinds(edit((l) => { l.rules = [...(l.rules as string[]), "new-rule"]; }))).toEqual([]);
  });
  it("fails when the lock, a rule, a protected path, an owner or a pointer is removed or changed", () => {
    expect(kinds({ ...(baseRaw as object), lock: undefined })).toEqual(["lock-weakened"]);
    expect(kinds(edit((l) => { l.single_matrix = false; }))).toEqual(["lock-weakened"]);
    expect(kinds(edit((l) => { l.rules = (l.rules as string[]).slice(1); }))).toEqual(["lock-weakened"]);
    expect(kinds(edit((l) => { l.protected_paths = (l.protected_paths as string[]).slice(1); }))).toEqual(["lock-weakened"]);
    const ownersText = real(m.lock.ownersFile);
    const dirLine = ownersText.split("\n").filter((l) => l.startsWith("/scripts/version-matrix/"))[0] ?? "";
    const widened = repoFiles({ [m.lock.ownersFile]: ownersText.split(dirLine).join(dirLine + " @someone-else") });
    expect(kinds(baseRaw, widened)).toEqual(["lock-weakened"]);
    expect(kinds(edit((l) => { l.rule_file = "docs/rule.md"; }))).toEqual(["lock-weakened", "lock-weakened"].slice(0, 1));
  });
  it("fails when the rule file or the checker is deleted, and none of it can be exempted", () => {
    const noRule = repoFiles({ [m.lock.ruleFile]: null });
    expect(kinds(baseRaw, noRule)).toEqual(["lock-weakened"]);
    const noCheck = repoFiles({ "scripts/version-matrix/check.ts": null });
    expect(kinds(baseRaw, noCheck)).toEqual(["check-removed"]);
    const found = compareLocks(baseRaw, edit((l) => { l.single_matrix = false; }), "r", mem(files), mem(files));
    const out = applyExemptions(found, mem({ [EXEMPTION_FILE]: JSON.stringify({ exemptions: [{ file: m.lock.matrixFile, reason: "x", expires: "2027-01-01" }] }) }), "r", "2026-12-14");
    expect(out.filter((f) => f.kind === "lock-weakened").length).toBe(1);
  });
});
describe("pull request mode in the matrix repo", () => {
  it("reports a deleted rule file and a lowered lock from git history", () => {
    const dir = tmpRepo({ ...repoFiles(), "package.json": GOOD_PKG });
    git(dir, "init", "-q", "-b", "test");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "base");
    git(dir, "checkout", "-q", "-b", "weaken");
    const raw = JSON.parse(real(m.lock.matrixFile)) as { lock: Record<string, unknown> };
    raw.lock.rules = (raw.lock.rules as string[]).slice(1);
    writeFiles(dir, { [m.lock.matrixFile]: JSON.stringify(raw) });
    git(dir, "rm", "-q", m.lock.ruleFile);
    const got = checkPr(dir, "test", m, "matrix", true).filter((f) => f.rule === "lock-not-weakened").map((f) => f.kind + ":" + f.file);
    expect(got.sort()).toEqual(["lock-weakened:" + m.lock.matrixFile, "lock-weakened:" + m.lock.ruleFile].sort());
  });
});
describe("the matrix repo checked with a pinned matrix from elsewhere (CI)", () => {
  it("does not call its own matrix file a second matrix", () => {
    const dir = tmpRepo({ ...repoFiles(), "package.json": GOOD_PKG });
    const run = (name: string): string[] => {
      const r = spawnSync("node", [CHECK_CLI, "--root", dir, "--matrix", MATRIX_FILE, "--repo-name", name, "--format", "jsonl"], { encoding: "utf8" });
      return r.stdout.split("\n").filter((l) => l !== "").map((l) => (JSON.parse(l) as Finding).kind);
    };
    expect(run("revkit")).not.toContain("second-matrix");
    expect(run("agency")).toContain("second-matrix");
  });
});
