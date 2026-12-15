import { renderEnv, renderGitleaksEnv } from "./env.ts";
import type { Collector } from "./collector.ts";
import { EXEMPTION_FILE } from "./exemptions.ts";
import type { Matrix } from "./matrix.ts";
import type { Finding, Source } from "./types.ts";

/**
 * The single-matrix lock. Every id here is a rule this checker enforces. The matrix lists the same ids
 * under lock.rules, so removing a rule from the checker without changing the matrix (and the CODEOWNERS
 * protected files) fails, and so does editing the list down.
 */
export const RULE_IDS: readonly string[] = [
  "exact-pins-equal-matrix",
  "generated-files-match-matrix",
  "lock-intact",
  "lock-not-weakened",
  "never-downgrade",
  "no-npm-or-corepack",
  "pins-at-or-above-matrix",
  "single-matrix-file",
];

/** Phrases the rule file must keep. Plain substring checks. */
export const RULE_FILE_PHRASES: readonly string[] = [
  "There is exactly one version matrix for RevealFleet.",
  ".revealui/version-matrix.json",
  "version-matrix-check",
  "a second matrix",
  "Joshua",
];

export const CHECKER_ENTRY = "scripts/version-matrix/check.ts";

/** Extensions of code and docs. A file with one of these is never treated as a matrix by its name. */
const CODE_EXT = new Set(["sh", "bash", "ts", "tsx", "js", "mjs", "cjs", "py", "rs", "go", "md", "mdx", "nix", "rb", "ps1", "snap"]);
/** Names of tool version managers and single tool pin files. */
const MANAGER_FILES = new Set([
  ".tool-versions",
  "tool-versions",
  "mise.toml",
  ".mise.toml",
  "mise.local.toml",
  ".prototools",
  ".proto",
  ".sdkmanrc",
  ".python-version",
  ".ruby-version",
  ".go-version",
  ".java-version",
  "devbox.json",
  "devbox.lock",
  ".asdfrc",
]);
const NAME_MARKERS = ["fleet-versions", "tool-versions", "toolchain-versions", "version-matrix", "versions-matrix", "matrix-versions", "version-pins", "pinned-versions"];
const STEM_SUFFIXES = ["-versions", "_versions", ".versions"];

function baseName(path: string): string {
  const i = path.lastIndexOf("/");
  return i < 0 ? path : path.slice(i + 1);
}

function extOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i <= 0 ? "" : name.slice(i + 1);
}

/** True for a file whose name says it is a version matrix or a version manager config. Name based, no regex. */
export function isMatrixLikeName(path: string): boolean {
  const b = baseName(path).toLowerCase();
  if (MANAGER_FILES.has(b)) return true;
  if (b.startsWith("mise.") && b.endsWith(".toml")) return true;
  if (CODE_EXT.has(extOf(b))) return false;
  for (const marker of NAME_MARKERS) {
    if (b.includes(marker)) return true;
  }
  const dot = b.lastIndexOf(".");
  const stem = dot > 0 ? b.slice(0, dot) : b;
  if (stem === "versions") return true;
  for (const s of STEM_SUFFIXES) {
    if (stem.endsWith(s)) return true;
  }
  return false;
}

/** The text a generated file must have, by profile. */
export function renderProfile(m: Matrix, profile: string): string | null {
  if (profile === "fleet-env") return renderEnv(m);
  if (profile === "gitleaks-tool-versions") return renderGitleaksEnv(m);
  return null;
}

/** Rule single-matrix-file: no second matrix, no version manager config, no copy of the matrix. */
export function checkSecondMatrix(src: Source, m: Matrix, c: Collector, canonical: boolean): void {
  const generated = new Set(m.lock.generated.map((g) => g.path));
  for (const file of src.list()) {
    if (file === m.lock.matrixFile) {
      if (!canonical) c.add(file, "second-matrix", "a copy of the matrix inside " + c.repo, "no copy; read the matrix from " + m.lock.matrixRepo, "single-matrix-file");
      continue;
    }
    if (file === EXEMPTION_FILE || generated.has(file)) continue;
    if (isMatrixLikeName(file)) {
      c.add(file, "second-matrix", baseName(file), "no second matrix; add the value to " + m.lock.matrixFile + " or generate this file from it", "single-matrix-file");
      continue;
    }
    if (baseName(file) === "package.json") {
      const text = src.read(file);
      if (text === null) continue;
      try {
        const pkg: unknown = JSON.parse(text);
        if (typeof pkg === "object" && pkg !== null && "volta" in pkg) c.add(file, "second-matrix", "package.json volta key", "no volta pins; the matrix sets Node and pnpm", "single-matrix-file");
      } catch {
        // package.json parse problems are reported by the package.json extractor
      }
    }
  }
}

/** Rule generated-files-match-matrix. requireAll: files marked required_in_matrix_repo must exist (the matrix repo itself). */
export function checkGenerated(src: Source, m: Matrix, c: Collector, requireAll: boolean): void {
  for (const g of m.lock.generated) {
    const want = renderProfile(m, g.profile);
    if (want === null) {
      c.add(g.path, "lock-broken", "unknown generated profile " + g.profile, "fleet-env or gitleaks-tool-versions", "generated-files-match-matrix");
      continue;
    }
    const have = src.read(g.path);
    if (have === null) {
      if (requireAll && g.required) c.add(g.path, "missing", "no file", "generated from the matrix (" + g.profile + ")", "generated-files-match-matrix");
      continue;
    }
    if (have !== want) c.add(g.path, "generated-drift", "differs from the generated file", "output of generate-env.ts --profile " + g.profile, "generated-files-match-matrix");
  }
}

interface OwnerLine {
  pattern: string;
  owners: string[];
}

function normalize(p: string): string {
  let s = p.startsWith("/") ? p.slice(1) : p;
  while (s.endsWith("/")) s = s.slice(0, -1);
  return s;
}

export function parseCodeowners(text: string): OwnerLine[] {
  const out: OwnerLine[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const parts = line.split(" ").join("\t").split("\t").filter((x) => x !== "");
    const pattern = parts[0];
    if (pattern === undefined) continue;
    out.push({ pattern, owners: parts.slice(1).filter((x) => !x.startsWith("#")) });
  }
  return out;
}

function lineMatches(pattern: string, path: string): boolean {
  if (pattern === "*" || pattern === "**" || pattern === "/*") return true;
  const q = normalize(pattern);
  if (q === path) return true;
  if (pattern.endsWith("/") && path.startsWith(q + "/")) return true;
  if (pattern.startsWith("*.") && path.endsWith(pattern.slice(1))) return true;
  return false;
}

/** Owners of a path: the last matching line wins, as GitHub does. null when no line matches. */
export function ownersOf(lines: OwnerLine[], path: string): string[] | null {
  let found: string[] | null = null;
  for (const l of lines) {
    if (lineMatches(l.pattern, path)) found = l.owners;
  }
  return found;
}

/** Rule lock-intact. Only in the repo that holds the matrix. */
export function checkLockIntact(src: Source, m: Matrix, c: Collector): void {
  const lock = m.lock;
  const fail = (file: string, found: string, expected: string): void => c.add(file, "lock-broken", found, expected, "lock-intact");
  if (!lock.singleMatrix) fail(lock.matrixFile, "lock.single_matrix is not true", "lock.single_matrix true");
  const want = [...RULE_IDS].sort().join(",");
  const have = [...lock.rules].sort().join(",");
  if (want !== have) fail(lock.matrixFile, "lock.rules is " + have, "lock.rules is " + want + " (the rules this checker enforces)");
  if (src.read(CHECKER_ENTRY) === null) fail(CHECKER_ENTRY, "the checker is missing", "the checker is part of the matrix repo");
  if (!lock.protectedPaths.includes(lock.matrixFile) || !lock.protectedPaths.includes(lock.ruleFile) || !lock.protectedPaths.includes(lock.ownersFile)) {
    fail(lock.matrixFile, "protected_paths misses the matrix, the rule or CODEOWNERS", "protected_paths lists the matrix, the rule file, CODEOWNERS and the checker");
  }
  if (!lock.protectedPaths.includes("scripts/version-matrix")) fail(lock.matrixFile, "protected_paths misses scripts/version-matrix", "the checker directory is protected");
  const rule = src.read(lock.ruleFile);
  if (rule === null) fail(lock.ruleFile, "the single matrix rule file is missing", "rule file present");
  else {
    for (const phrase of RULE_FILE_PHRASES) {
      if (!rule.includes(phrase)) fail(lock.ruleFile, "missing the phrase: " + phrase, "the rule keeps its required statements");
    }
  }
  const owners = src.read(lock.ownersFile);
  if (owners === null) {
    fail(lock.ownersFile, "CODEOWNERS is missing", "CODEOWNERS with the owners of the protected paths");
    return;
  }
  const lines = parseCodeowners(owners);
  // The owners of CODEOWNERS itself are the owner set. Every protected path must be owned by that set and nobody else.
  const guard = ownersOf(lines, lock.ownersFile);
  if (guard === null || guard.length === 0) {
    fail(lock.ownersFile, "CODEOWNERS has no owner of its own", "CODEOWNERS is owned by the owner set");
    return;
  }
  for (const p of lock.protectedPaths) {
    const who = ownersOf(lines, p);
    const ok = who !== null && who.length > 0 && who.every((o) => guard.includes(o));
    if (!ok) fail(lock.ownersFile, p + " is owned by " + (who === null ? "nobody" : who.join(" ")), p + " is owned only by " + guard.join(" or "));
  }
}

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const strList = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** Rule lock-not-weakened, on a pull request: compares the lock section of the base and head matrix. */
export function compareLocks(baseRaw: unknown, headRaw: unknown, repo: string, baseSrc: Source, headSrc: Source): Finding[] {
  const out: Finding[] = [];
  const add = (file: string, found: string, expected: string, kind = "lock-weakened"): void => {
    out.push({ repo, file, kind, found, expected, rule: "lock-not-weakened", severity: "fail" });
  };
  const baseLock = isObj(baseRaw) && isObj(baseRaw.lock) ? baseRaw.lock : null;
  if (baseLock === null) return out;
  const headLock = isObj(headRaw) && isObj(headRaw.lock) ? headRaw.lock : null;
  const file = typeof baseLock.matrix_file === "string" ? baseLock.matrix_file : ".revealui/version-matrix.json";
  if (headLock === null) {
    add(file, "the lock section was removed", "the lock section stays");
    return out;
  }
  if (baseLock.single_matrix === true && headLock.single_matrix !== true) add(file, "lock.single_matrix is no longer true", "lock.single_matrix true");
  for (const key of ["rules", "protected_paths"]) {
    const was = strList(baseLock[key]);
    const now = new Set(strList(headLock[key]));
    for (const item of was) {
      if (!now.has(item)) add(file, "lock." + key + " lost " + item, "lock." + key + " keeps " + item);
    }
  }
  for (const key of ["matrix_file", "matrix_repo", "rule_file", "owners_file"]) {
    if (baseLock[key] !== headLock[key]) add(file, "lock." + key + " changed from " + String(baseLock[key]) + " to " + String(headLock[key]), "lock." + key + " unchanged");
  }
  const ownersPath = typeof baseLock.owners_file === "string" ? baseLock.owners_file : "";
  const baseOwnersText = ownersPath === "" ? null : baseSrc.read(ownersPath);
  const headOwnersText = ownersPath === "" ? null : headSrc.read(ownersPath);
  if (baseOwnersText !== null) {
    const was = parseCodeowners(baseOwnersText);
    const now = headOwnersText === null ? [] : parseCodeowners(headOwnersText);
    for (const p of strList(baseLock.protected_paths)) {
      const before = ownersOf(was, p) ?? [];
      const after = ownersOf(now, p) ?? [];
      if (before.length > 0 && (after.length === 0 || after.some((o) => !before.includes(o)))) add(ownersPath, p + " owners changed from " + before.join(" ") + " to " + (after.length === 0 ? "nobody" : after.join(" ")), p + " keeps its owners");
    }
  }
  const rule = typeof baseLock.rule_file === "string" ? baseLock.rule_file : "";
  if (rule !== "" && baseSrc.read(rule) !== null && headSrc.read(rule) === null) add(rule, "the single matrix rule file was deleted", "rule file stays");
  if (baseSrc.read(CHECKER_ENTRY) !== null && headSrc.read(CHECKER_ENTRY) === null) add(CHECKER_ENTRY, "the checker was deleted", "the checker stays", "check-removed");
  return out;
}
