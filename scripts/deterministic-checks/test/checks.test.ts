import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  checkLine,
  checkPackageJsonText,
  checkVersionPinFile,
  parseAddedLinesDiff,
  scanTree,
} from "../lib/checks.ts";

describe("deterministic checks (repeated fleet corrections)", () => {
  it("catches Unicode em dashes and passes clean ASCII punctuation", () => {
    const bad = checkLine("docs/guide.md", 3, "Use pnpm " + String.fromCharCode(0x2014) + " never npm.");
    expect(bad.map((f) => f.rule)).toEqual(["no-em-dash"]);
    expect(checkLine("docs/guide.md", 4, "Use pnpm, never npm.")).toEqual([]);
  });

  it("catches global package installs across npm, pnpm and yarn", () => {
    expect(checkLine("ci.yml", 10, "run: npm install -g pnpm@12.30.1").map((f) => f.rule)).toContain("no-global-install");
    expect(checkLine("ci.yml", 11, "run: npm i --global vercel").map((f) => f.rule)).toContain("no-global-install");
    expect(checkLine("ci.yml", 12, "run: pnpm add -g tsx").map((f) => f.rule)).toContain("no-global-install");
    expect(checkLine("ci.yml", 13, "run: yarn global add turbo").map((f) => f.rule)).toContain("no-global-install");
    expect(checkLine("ci.yml", 14, "run: pnpm install --frozen-lockfile")).toEqual([]);
  });

  it("catches hardcoded absolute home paths and allows portable or generic ones", () => {
    // Built at runtime so this test file holds no literal absolute home path.
    const home = "/" + "home/";
    const bad = checkLine("runbook.md", 7, "cd " + home + "alice-dev/revealfleet");
    expect(bad.map((f) => f.rule)).toEqual(["no-hardcoded-user-home"]);
    expect(checkLine("runbook.md", 8, "cd " + home + "bob/revealfleet").map((f) => f.rule)).toEqual(["no-hardcoded-user-home"]);
    expect(checkLine("runbook.md", 9, "cd " + home + "alice-dev.")).toHaveLength(1);
    for (const ok of ["$HOME/revealfleet", "~/revealfleet", home + "<user>/revealfleet", home + "runner/work", home + "box/work", home + "ubuntu", "/srv/home"]) {
      expect(checkLine("runbook.md", 10, "cd " + ok), ok).toEqual([]);
    }
  });

  it("catches bare RevFleet brand typo while allowing lowercase repo slugs", () => {
    const bad = checkLine("README.md", 2, "Welcome to RevFleet Studio");
    expect(bad.map((f) => f.rule)).toEqual(["no-revfleet-brand-typo"]);
    expect(checkLine("README.md", 3, "Welcome to RevealFleet Studio (revfleet-tools)")).toEqual([]);
  });

  it("enforces Node >= 26.15.1 and pnpm >= 12.30.1 floors", () => {
    expect(checkLine("ci.yml", 5, "NODE_VERSION: 26.15.0").map((f) => f.rule)).toEqual(["runtime-floor-guard"]);
    expect(checkLine("ci.yml", 6, "NODE_VERSION: 26.15.1")).toEqual([]);
    expect(checkLine("ci.yml", 7, "node-version: '24'").map((f) => f.rule)).toEqual(["runtime-floor-guard"]);
    expect(checkLine("ci.yml", 8, "PNPM_VERSION: 12.29.0").map((f) => f.rule)).toEqual(["runtime-floor-guard"]);
    expect(checkLine("ci.yml", 9, "PNPM_VERSION: 12.30.1")).toEqual([]);
    expect(checkVersionPinFile(".nvmrc", "26.15.0\n").map((f) => f.rule)).toEqual(["runtime-floor-guard"]);
    expect(checkVersionPinFile(".nvmrc", "26.15.1\n")).toEqual([]);
  });

  it("catches wildcard latest and * specs and low packageManager in package.json", () => {
    const pkg = JSON.stringify({
      name: "demo",
      packageManager: "pnpm@12.29.0",
      dependencies: { react: "latest", zod: "4.6.7" },
      devDependencies: { vitest: "*" },
    });
    const findings = checkPackageJsonText("package.json", pkg);
    expect(findings.map((f) => f.rule)).toEqual([
      "no-wildcard-latest",
      "no-wildcard-latest",
      "runtime-floor-guard",
    ]);

    const goodPkg = JSON.stringify({
      name: "demo",
      packageManager: "pnpm@12.30.1",
      dependencies: { react: "19.2.9", zod: "4.6.7" },
    });
    expect(checkPackageJsonText("package.json", goodPkg)).toEqual([]);
  });

  it("parses unified=0 git diffs for added-lines-only mode", () => {
    const diff = [
      "diff --git a/docs/a.md b/docs/a.md",
      "--- a/docs/a.md",
      "+++ b/docs/a.md",
      "@@ -1,0 +2,2 @@",
      "+clean line",
      "+cd /" + "home/alice-dev/app",
    ].join("\n");
    const added = parseAddedLinesDiff(diff);
    expect(added).toEqual([
      { file: "docs/a.md", line: 2, text: "clean line" },
      { file: "docs/a.md", line: 3, text: "cd /" + "home/alice-dev/app" },
    ]);
  });

  it("scans a directory tree and respects excludePrefixes", () => {
    const dir = mkdtempSync(join(tmpdir(), "rf-det-"));
    try {
      writeFileSync(join(dir, ".nvmrc"), "26.15.0\n");
      writeFileSync(join(dir, "ok.txt"), "RevealFleet Node 26.15.1\n");
      const all = scanTree(dir);
      expect(all.map((f) => f.rule)).toEqual(["runtime-floor-guard"]);
      const excluded = scanTree(dir, { excludePrefixes: [".nvmrc"] });
      expect(excluded).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reads each file through one descriptor and skips oversized, binary and symlinked entries", () => {
    const dir = mkdtempSync(join(tmpdir(), "rf-det-fd-"));
    try {
      writeFileSync(join(dir, ".nvmrc"), "26.15.0\n");
      // Larger than the 1 MiB scan limit: skipped.
      mkdirSync(join(dir, "big"));
      writeFileSync(join(dir, "big", ".nvmrc"), "26.15.0\n" + "x".repeat(1024 * 1024 + 1));
      // Contains a NUL byte: skipped as binary.
      mkdirSync(join(dir, "bin"));
      writeFileSync(join(dir, "bin", ".nvmrc"), "26.15.0\n\0");
      // A symlink is never followed, even when its target would be flagged.
      mkdirSync(join(dir, "link"));
      symlinkSync(join(dir, ".nvmrc"), join(dir, "link", ".nvmrc"));
      const findings = scanTree(dir);
      expect(findings.map((f) => f.file + ":" + f.rule)).toEqual([".nvmrc:runtime-floor-guard"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
