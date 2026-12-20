import { execFileSync } from "node:child_process";
import { closeSync, constants, fstatSync, openSync, readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { compareVersions } from "../../version-matrix/lib/version.ts";

export type CheckRuleId =
  | "no-em-dash"
  | "no-global-install"
  | "no-wildcard-latest"
  | "no-hardcoded-user-home"
  | "no-revfleet-brand-typo"
  | "runtime-floor-guard";

export const ALL_RULES: readonly CheckRuleId[] = [
  "no-em-dash",
  "no-global-install",
  "no-wildcard-latest",
  "no-hardcoded-user-home",
  "no-revfleet-brand-typo",
  "runtime-floor-guard",
] as const;

export const NODE_FLOOR = "26.15.1";
export const PNPM_FLOOR = "12.30.1";

export interface DeterministicFinding {
  severity: "fail";
  file: string;
  line: number;
  rule: CheckRuleId;
  found: string;
  expected: string;
}

export interface ScanOptions {
  rules?: ReadonlySet<CheckRuleId>;
  nodeFloor?: string;
  pnpmFloor?: string;
  excludePrefixes?: readonly string[];
}

const EM_DASH = String.fromCharCode(0x2014);

const GLOBAL_INSTALL_RE =
  /\b(?:npm\s+(?:install|i|add)\s+(?:[^\n]*\s)?(?:-g|--global)(?:\s|$)|pnpm\s+(?:add|install|i)\s+(?:[^\n]*\s)?(?:-g|--global)(?:\s|$)|yarn\s+global\s+add\b)/;

// Absolute home paths: /home/<name>. Generic CI and container account names are allowed;
// any other literal account name is a hardcoded personal home path.
const HOME_PATH_RE = /\/home\/([A-Za-z0-9_][A-Za-z0-9_.-]*)/g;
const GENERIC_HOME_NAMES: ReadonlySet<string> = new Set(["runner", "box", "ubuntu", "node", "user", "dev", "example"]);
const REVFLEET_TYPO = "Rev" + "Fleet";
const REVFLEET_TYPO_RE = new RegExp("\\b" + REVFLEET_TYPO + "\\b");
const NODE_ENV_RE = /(?:^|[\s"'])NODE_VERSION\s*[:=]\s*["']?v?(\d+(?:\.\d+){0,2})["']?/;
const NODE_ACTION_RE = /node-version\s*:\s*["']?v?(\d+(?:\.\d+){0,2})["']?/;
const PNPM_ENV_RE = /(?:^|[\s"'])PNPM_VERSION\s*[:=]\s*["']?(\d+(?:\.\d+){0,2})["']?/;
const PKG_MGR_PNPM_RE = /"packageManager"\s*:\s*"pnpm@(\d+(?:\.\d+){0,2})/;

const SKIP_DIRS = new Set([".git", "node_modules", "dist", "build", ".next", "coverage", "out"]);
const SKIP_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot",
  ".pdf", ".zip", ".tgz", ".gz", ".tar", ".wasm", ".bin", ".exe", ".dll", ".so", ".dylib",
  ".lock",
]);
const SKIP_BASENAMES = new Set(["pnpm-lock.yaml", "package-lock.json", "yarn.lock"]);

function ruleEnabled(rules: ReadonlySet<CheckRuleId> | undefined, id: CheckRuleId): boolean {
  return !rules || rules.has(id);
}

function isVersionBelow(found: string, floor: string): boolean {
  const cmp = compareVersions(found, floor);
  return cmp !== null && cmp < 0;
}

export function checkLine(
  file: string,
  lineNumber: number,
  text: string,
  opts: ScanOptions = {},
): DeterministicFinding[] {
  const out: DeterministicFinding[] = [];
  const rules = opts.rules;
  const nodeFloor = opts.nodeFloor ?? NODE_FLOOR;
  const pnpmFloor = opts.pnpmFloor ?? PNPM_FLOOR;

  if (ruleEnabled(rules, "no-em-dash") && text.includes(EM_DASH)) {
    out.push({
      severity: "fail",
      file,
      line: lineNumber,
      rule: "no-em-dash",
      found: "Unicode em dash (U+2014)",
      expected: "ASCII punctuation (comma, colon, parentheses, or hyphen)",
    });
  }

  if (ruleEnabled(rules, "no-global-install")) {
    const m = GLOBAL_INSTALL_RE.exec(text);
    if (m) {
      out.push({
        severity: "fail",
        file,
        line: lineNumber,
        rule: "no-global-install",
        found: m[0].trim(),
        expected: "standalone or project-local binary (no global package install)",
      });
    }
  }

  if (ruleEnabled(rules, "no-hardcoded-user-home")) {
    for (const m of text.matchAll(HOME_PATH_RE)) {
      const name = (m[1] ?? "").replace(/\.+$/, "");
      if (GENERIC_HOME_NAMES.has(name)) continue;
      out.push({
        severity: "fail",
        file,
        line: lineNumber,
        rule: "no-hardcoded-user-home",
        found: "hardcoded absolute home path /home/<account>",
        expected: "portable home reference ($HOME, ~, or a /home/<placeholder> form)",
      });
      break;
    }
  }

  if (ruleEnabled(rules, "no-revfleet-brand-typo") && REVFLEET_TYPO_RE.test(text)) {
    out.push({
      severity: "fail",
      file,
      line: lineNumber,
      rule: "no-revfleet-brand-typo",
      found: REVFLEET_TYPO,
      expected: "RevealFleet",
    });
  }

  if (ruleEnabled(rules, "runtime-floor-guard")) {
    const nm = NODE_ENV_RE.exec(text) ?? NODE_ACTION_RE.exec(text);
    if (nm?.[1] && isVersionBelow(nm[1], nodeFloor)) {
      out.push({
        severity: "fail",
        file,
        line: lineNumber,
        rule: "runtime-floor-guard",
        found: "Node " + nm[1],
        expected: "Node >= " + nodeFloor,
      });
    }
    const pm = PNPM_ENV_RE.exec(text) ?? PKG_MGR_PNPM_RE.exec(text);
    if (pm?.[1] && isVersionBelow(pm[1], pnpmFloor)) {
      out.push({
        severity: "fail",
        file,
        line: lineNumber,
        rule: "runtime-floor-guard",
        found: "pnpm " + pm[1],
        expected: "pnpm >= " + pnpmFloor,
      });
    }
  }

  return out;
}

export function checkPackageJsonText(
  file: string,
  text: string,
  opts: ScanOptions = {},
): DeterministicFinding[] {
  const out: DeterministicFinding[] = [];
  let parsed: Record<string, unknown>;
  try {
    const raw = JSON.parse(text);
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return out;
    parsed = raw as Record<string, unknown>;
  } catch {
    return out;
  }

  const rules = opts.rules;
  const pnpmFloor = opts.pnpmFloor ?? PNPM_FLOOR;

  if (ruleEnabled(rules, "no-wildcard-latest")) {
    for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      const deps = parsed[section];
      if (!deps || typeof deps !== "object" || Array.isArray(deps)) continue;
      for (const [name, spec] of Object.entries(deps as Record<string, unknown>)) {
        if (typeof spec !== "string") continue;
        const norm = spec.trim().toLowerCase();
        if (norm === "latest" || norm === "*") {
          out.push({
            severity: "fail",
            file,
            line: 1,
            rule: "no-wildcard-latest",
            found: section + "." + name + '="' + spec + '"',
            expected: "explicit pinned version (no wildcard or latest)",
          });
        }
      }
    }
  }

  if (ruleEnabled(rules, "runtime-floor-guard") && typeof parsed.packageManager === "string") {
    const m = /^pnpm@(\d+(?:\.\d+){0,2})/.exec(parsed.packageManager);
    if (m?.[1] && isVersionBelow(m[1], pnpmFloor)) {
      out.push({
        severity: "fail",
        file,
        line: 1,
        rule: "runtime-floor-guard",
        found: "packageManager=" + parsed.packageManager,
        expected: "pnpm >= " + pnpmFloor,
      });
    }
  }

  return out;
}

export function checkVersionPinFile(
  file: string,
  text: string,
  opts: ScanOptions = {},
): DeterministicFinding[] {
  if (!ruleEnabled(opts.rules, "runtime-floor-guard")) return [];
  const nodeFloor = opts.nodeFloor ?? NODE_FLOOR;
  const trimmed = text.trim().replace(/^v/, "");
  if (/^\d+(?:\.\d+){0,2}$/.test(trimmed) && isVersionBelow(trimmed, nodeFloor)) {
    return [
      {
        severity: "fail",
        file,
        line: 1,
        rule: "runtime-floor-guard",
        found: "Node " + trimmed,
        expected: "Node >= " + nodeFloor,
      },
    ];
  }
  return [];
}

function isExcluded(relPath: string, excludePrefixes: readonly string[] | undefined): boolean {
  const norm = relPath.replace(/\\/g, "/");
  if (!excludePrefixes) return false;
  return excludePrefixes.some((p) => norm === p || norm.startsWith(p.endsWith("/") ? p : p + "/"));
}

function walkFiles(root: string, dir: string, out: string[], excludePrefixes?: readonly string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const full = join(dir, entry.name);
    const rel = relative(root, full).replace(/\\/g, "/");
    if (isExcluded(rel, excludePrefixes)) continue;
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      walkFiles(root, full, out, excludePrefixes);
    } else if (entry.isFile()) {
      if (SKIP_BASENAMES.has(entry.name)) continue;
      if (SKIP_EXTS.has(extname(entry.name).toLowerCase())) continue;
      out.push(rel);
    }
  }
}

/**
 * Read one regular file of at most 1 MiB through a single descriptor.
 * The file is opened once with O_NOFOLLOW and checked with fstat on that same
 * descriptor, so the file that is checked is the file that is read (no check
 * then use window, and a symlink is never followed). O_NONBLOCK keeps a FIFO
 * from blocking the open; it has no effect on regular files.
 * Returns null when the file cannot be opened, is not a regular file, is too
 * large, or cannot be read.
 */
function readRegularFile(full: string): string | null {
  let fd: number | null = null;
  try {
    fd = openSync(full, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > 1024 * 1024) return null;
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

export function scanTree(rootDir: string, opts: ScanOptions = {}): DeterministicFinding[] {
  const root = resolve(rootDir);
  const files: string[] = [];
  walkFiles(root, root, files, opts.excludePrefixes);
  const findings: DeterministicFinding[] = [];

  for (const rel of files) {
    const full = join(root, rel);
    const text = readRegularFile(full);
    if (text === null) continue;
    if (text.includes("\0")) continue;

    const base = rel.split("/").pop() ?? rel;
    if (base === "package.json") {
      findings.push(...checkPackageJsonText(rel, text, opts));
    } else if (base === ".nvmrc" || base === ".node-version") {
      findings.push(...checkVersionPinFile(rel, text, opts));
    }

    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      findings.push(...checkLine(rel, i + 1, lines[i] ?? "", opts));
    }
  }

  return findings;
}

export function parseAddedLinesDiff(diffText: string): { file: string; line: number; text: string }[] {
  const results: { file: string; line: number; text: string }[] = [];
  let currentFile = "";
  let lineNo = 0;

  for (const raw of diffText.split(/\r?\n/)) {
    if (raw.startsWith("+++ b/")) {
      currentFile = raw.slice(6);
      continue;
    }
    if (raw.startsWith("+++ /dev/null")) {
      currentFile = "";
      continue;
    }
    const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(raw);
    if (hunk) {
      lineNo = Number(hunk[1]);
      continue;
    }
    if (!currentFile) continue;
    if (raw.startsWith("+") && !raw.startsWith("+++")) {
      results.push({ file: currentFile, line: lineNo, text: raw.slice(1) });
      lineNo += 1;
    } else if (!raw.startsWith("-") && !raw.startsWith("\\")) {
      lineNo += 1;
    }
  }
  return results;
}

export function scanGitDiff(rootDir: string, baseRef: string, opts: ScanOptions = {}): DeterministicFinding[] {
  const root = resolve(rootDir);
  const diffText = execFileSync(
    "git",
    ["diff", "--unified=0", "--no-color", baseRef + "...HEAD"],
    { cwd: root, encoding: "utf8", maxBuffer: 20 * 1024 * 1024 },
  );
  const findings: DeterministicFinding[] = [];
  const touchedPackageJson = new Set<string>();
  const touchedPinFiles = new Set<string>();

  for (const entry of parseAddedLinesDiff(diffText)) {
    const base = entry.file.split("/").pop() ?? entry.file;
    if (SKIP_BASENAMES.has(base) || SKIP_EXTS.has(extname(base).toLowerCase())) continue;
    if (isExcluded(entry.file, opts.excludePrefixes)) continue;
    if (base === "package.json") touchedPackageJson.add(entry.file);
    if (base === ".nvmrc" || base === ".node-version") touchedPinFiles.add(entry.file);
    findings.push(...checkLine(entry.file, entry.line, entry.text, opts));
  }

  for (const rel of touchedPackageJson) {
    try {
      const text = readFileSync(join(root, rel), "utf8");
      findings.push(...checkPackageJsonText(rel, text, opts));
    } catch {
      // deleted or unreadable
    }
  }
  for (const rel of touchedPinFiles) {
    try {
      const text = readFileSync(join(root, rel), "utf8");
      findings.push(...checkVersionPinFile(rel, text, opts));
    } catch {
      // deleted or unreadable
    }
  }

  return findings;
}
