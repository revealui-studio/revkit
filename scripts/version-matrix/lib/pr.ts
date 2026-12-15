import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { compareLocks } from "./lock.ts";
import { checkSource } from "./run.ts";
import { flattenTargets } from "./matrix.ts";
import { fsSource, gitSource } from "./source.ts";
import type { Matrix } from "./matrix.ts";
import type { Finding } from "./types.ts";
import { compareParts, parseVersion } from "./version.ts";

export const MATRIX_PATH_IN_REPO = ".revealui/version-matrix.json";

/** Rule 4: no pin and no matrix value may be lower on the head than on the base. */
export function checkPr(root: string, base: string, m: Matrix, repo: string, canonical = false): Finding[] {
  const out: Finding[] = [];
  try {
    execFileSync("git", ["-C", root, "rev-parse", "--verify", "--quiet", base + "^{commit}"], { stdio: "ignore" });
  } catch {
    throw new Error("base ref " + base + " is not a commit in " + root);
  }
  const headSrc = fsSource(root);
  const baseSrc = gitSource(root, base);
  const head = checkSource(headSrc, m, repo, { canonical });
  const before = checkSource(baseSrc, m, repo, { canonical });
  const baseMap = new Map(before.pins.map((p) => [p.file + "#" + p.key, p.value] as const));
  for (const p of head.pins) {
    const was = baseMap.get(p.file + "#" + p.key);
    if (was === undefined) continue;
    const a = parseVersion(p.value);
    const b = parseVersion(was);
    if (a === null || b === null) continue;
    if (compareParts(a, b) < 0) {
      out.push({ repo, file: p.file, kind: "downgrade", found: p.value, expected: ">= " + was + " (" + p.key + ")", rule: "never-downgrade", severity: "fail" });
    }
  }
  const baseMatrix = baseSrc.read(MATRIX_PATH_IN_REPO);
  let headMatrix: string | null = null;
  try {
    headMatrix = readFileSync(join(root, MATRIX_PATH_IN_REPO), "utf8");
  } catch {
    headMatrix = null;
  }
  if (baseMatrix !== null && headMatrix === null) {
    out.push({ repo, file: MATRIX_PATH_IN_REPO, kind: "lock-weakened", found: "the matrix file was deleted", expected: "the matrix file stays", rule: "lock-not-weakened", severity: "fail" });
  }
  if (baseMatrix !== null && headMatrix !== null) {
    out.push(...compareLocks(JSON.parse(baseMatrix), JSON.parse(headMatrix), repo, baseSrc, headSrc));
    const was = flattenTargets(JSON.parse(baseMatrix));
    const now = flattenTargets(JSON.parse(headMatrix));
    for (const [key, value] of was) {
      const next = now.get(key);
      if (next === undefined) {
        out.push({ repo, file: MATRIX_PATH_IN_REPO, kind: "matrix-lowered", found: "removed " + key, expected: value, rule: "never-downgrade", severity: "fail" });
        continue;
      }
      const a = parseVersion(next);
      const b = parseVersion(value);
      if (a !== null && b !== null && compareParts(a, b) < 0) {
        out.push({ repo, file: MATRIX_PATH_IN_REPO, kind: "matrix-lowered", found: key + " " + next, expected: ">= " + value, rule: "never-downgrade", severity: "fail" });
      }
    }
  }
  return out;
}
