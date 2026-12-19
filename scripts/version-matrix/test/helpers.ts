import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadMatrix } from "../lib/matrix.ts";
import type { Matrix } from "../lib/matrix.ts";
import { checkSource } from "../lib/run.ts";
import type { Finding, Source } from "../lib/types.ts";

const here = dirname(fileURLToPath(import.meta.url));
export const MATRIX_FILE = resolve(here, "../../../.revealui/version-matrix.json");
export const CHECK_CLI = resolve(here, "../check.ts");

export function matrix(): Matrix {
  return loadMatrix(MATRIX_FILE);
}

export function mem(files: Record<string, string>): Source {
  return {
    label: "mem",
    list: () => Object.keys(files).sort(),
    read: (p: string) => files[p] ?? null,
  };
}

export function run(files: Record<string, string>): Finding[] {
  return checkSource(mem(files), matrix(), "fixture").findings;
}

export function kinds(findings: Finding[]): string[] {
  return findings.map((f) => f.kind + ":" + f.file);
}

export function has(findings: Finding[], kind: string, file?: string): boolean {
  return findings.some((f) => f.kind === kind && (file === undefined || f.file === file));
}

export function tmpRepo(files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "vm-test-"));
  writeFiles(dir, files);
  return dir;
}

export function writeFiles(dir: string, files: Record<string, string>): void {
  for (const [name, text] of Object.entries(files)) {
    const full = join(dir, name);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, text);
  }
}

export function git(dir: string, ...args: string[]): string {
  return execFileSync("git", ["-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "-C", dir, ...args], { encoding: "utf8" });
}

export const GOOD_PKG = JSON.stringify({ name: "x", private: true, packageManager: "pnpm@12.29.0", engines: { node: ">=26.15.1" } });
