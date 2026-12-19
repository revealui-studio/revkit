import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { applyExemptions, EXEMPTION_FILE, isIsoDate } from "../lib/exemptions.ts";
import { checkPr } from "../lib/pr.ts";
import type { Finding } from "../lib/types.ts";
import { CHECK_CLI, git, GOOD_PKG, matrix, MATRIX_FILE, mem, tmpRepo, writeFiles } from "./helpers.ts";

const WF = (node: string): string => "env:\n  NODE_VERSION: " + node + "\njobs:\n  a:\n    steps: []\n";
const finding = (over: Partial<Finding>): Finding => ({ repo: "r", file: "a.yml", kind: "below-matrix", found: "24", expected: "26.15.1", rule: "exact:x", severity: "fail", ...over });

describe("exemptions", () => {
  const today = "2026-12-14";
  const src = (list: unknown[]) => mem({ [EXEMPTION_FILE]: JSON.stringify({ exemptions: list }) });
  it("validates dates by shape", () => {
    expect(isIsoDate("2027-01-31")).toBe(true);
    expect(isIsoDate("2027-13-01")).toBe(false);
    expect(isIsoDate("27-01-31")).toBe(false);
    expect(isIsoDate("2027/01/31")).toBe(false);
  });
  it("removes a finding covered by a live exemption", () => {
    const out = applyExemptions([finding({ found: "26.14.0", expected: "26.15.1" })], src([{ file: "a.yml", reason: "waiting on vendor", expires: "2027-01-10" }]), "r", today);
    expect(out).toEqual([]);
  });
  it("never covers a lower major, a downgrade or npm use", () => {
    const cases = [finding({}), finding({ kind: "downgrade", found: "26.15.1", expected: ">= 26.15.1" }), finding({ kind: "npm-use", found: "npm ci", expected: "pnpm" })];
    for (const f of cases) {
      const out = applyExemptions([f], src([{ file: "a.yml", reason: "r", expires: "2027-01-10" }]), "r", today);
      expect(out.map((x) => x.kind).sort()).toEqual([f.kind, "exemption-invalid"].sort());
    }
  });
  it("rejects expired, undated and reasonless exemptions, which then cover nothing", () => {
    const out = applyExemptions([finding({ found: "26.14.0", expected: "26.15.1" })], src([{ file: "a.yml", reason: "x", expires: "2026-12-01" }, { file: "a.yml", reason: "x" }, { file: "a.yml", reason: " ", expires: "2027-01-01" }]), "r", today);
    expect(out.filter((x) => x.kind === "exemption-invalid").length).toBe(3);
    expect(out.some((x) => x.kind === "below-matrix")).toBe(true);
  });
});

describe("pull request mode: never lower a pin", () => {
  it("fails when a pin or a pnpm version is lowered and when the matrix is lowered", () => {
    const dir = tmpRepo({ ".github/workflows/ci.yml": WF("26.15.1"), "package.json": GOOD_PKG, ".revealui/version-matrix.json": readFileSync(MATRIX_FILE, "utf8") });
    git(dir, "init", "-q", "-b", "test");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "base");
    const lowered = JSON.parse(readFileSync(MATRIX_FILE, "utf8"));
    lowered.runtimes.node.target = "26.14.0";
    delete lowered.node_ecosystem_tools.vitest;
    writeFiles(dir, {
      ".github/workflows/ci.yml": WF("24.13.0"),
      "package.json": JSON.stringify({ name: "x", packageManager: "pnpm@12.25.1", engines: { node: ">=26.14.0" } }),
      ".revealui/version-matrix.json": JSON.stringify(lowered, null, 2),
    });
    const f = checkPr(dir, "HEAD", matrix(), "fixture");
    const text = f.map((x) => x.kind + ":" + x.file + ":" + x.found);
    expect(text).toContain("downgrade:.github/workflows/ci.yml:24.13.0");
    expect(text).toContain("downgrade:package.json:12.25.1");
    expect(text).toContain("downgrade:package.json:26.14.0");
    expect(text.some((t) => t.startsWith("matrix-lowered:.revealui/version-matrix.json:runtimes.node.target 26.14.0"))).toBe(true);
    expect(text.some((t) => t.includes("removed node_ecosystem_tools.vitest.target"))).toBe(true);
  });
  it("passes when pins only rise, and the head may add new files", () => {
    const dir = tmpRepo({ ".github/workflows/ci.yml": WF("26.14.0"), "package.json": GOOD_PKG });
    git(dir, "init", "-q", "-b", "test");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "base");
    writeFiles(dir, { ".github/workflows/ci.yml": WF("26.15.1"), ".nvmrc": "26.15.1\n" });
    expect(checkPr(dir, "HEAD", matrix(), "fixture")).toEqual([]);
  });
});

describe("command line", () => {
  const cli = (args: string[]): { code: number; out: string; err: string } => {
    const r = spawnSync(process.execPath, [CHECK_CLI, "--matrix", MATRIX_FILE, ...args], { encoding: "utf8" });
    return { code: r.status ?? -1, out: r.stdout, err: r.stderr };
  };
  it("exits 0 on a clean repo and prints nothing on stdout", () => {
    const dir = tmpRepo({ "package.json": GOOD_PKG, ".nvmrc": "26.15.1\n" });
    const r = cli(["--root", dir]);
    expect(r.code).toBe(0);
    expect(r.out).toBe("");
  });
  it("exits 1 on drift and prints one JSON line per finding", () => {
    const dir = tmpRepo({ "package.json": JSON.stringify({ packageManager: "pnpm@10.28.2", engines: { node: ">=24.13.0" } }), ".nvmrc": "24.13.0\n" });
    const r = cli(["--root", dir]);
    expect(r.code).toBe(1);
    const lines = r.out.trim().split("\n").map((l) => JSON.parse(l) as Finding);
    expect(lines.length).toBe(3);
    expect(lines.every((l) => l.severity === "fail")).toBe(true);
  });
  it("runs pull request mode against a base ref", () => {
    const dir = tmpRepo({ "package.json": GOOD_PKG });
    git(dir, "init", "-q", "-b", "test");
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "base");
    writeFiles(dir, { "package.json": JSON.stringify({ packageManager: "pnpm@12.25.1", engines: { node: ">=26.15.1" } }) });
    const r = cli(["--root", dir, "--pr", "--base", "HEAD"]);
    expect(r.code).toBe(1);
    expect(r.out).toContain('"kind":"downgrade"');
  });
  it("exits 2 on bad usage and on an unknown base ref", () => {
    expect(cli(["--bogus"]).code).toBe(2);
    expect(cli(["--root", tmpRepo({ "package.json": GOOD_PKG }), "--pr", "--base", "nope"]).code).toBe(2);
  });
  it("prints the generated env", () => {
    const r = cli(["--print-env"]);
    expect(r.code).toBe(0);
    expect(r.out).toContain("NODE_VERSION=26.15.1\n");
  });
  it("lets the repo carrying the matrix verify its generated env", () => {
    const dir = tmpRepo({ "package.json": GOOD_PKG, "fleet-versions.env": "NODE_VERSION=1\n" });
    const r = cli(["--root", dir, "--verify-env"]);
    expect(r.out).toContain("generated-drift");
    const table = cli(["--root", dir, "--verify-env", "--format", "table"]);
    expect(table.out).toContain("| severity |");
  });
});
