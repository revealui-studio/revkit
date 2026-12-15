import { readFileSync } from "node:fs";
import { comparableVersion, parseVersion } from "./version.ts";

export interface ToolEntry {
  target: string;
  rule: "exact" | "floor";
}

export interface ActionPin {
  name: string;
  sha: string;
  tag: string;
}

export interface LockSpec {
  singleMatrix: boolean;
  matrixFile: string;
  matrixRepo: string;
  ruleFile: string;
  ownersFile: string;
  protectedPaths: string[];
  rules: string[];
  generated: { path: string; profile: string; required: boolean }[];
}

export interface Matrix {
  raw: Record<string, unknown>;
  node: string;
  nodeMajor: number;
  pnpm: string;
  go: string;
  rust: string;
  rustMsrvFloor: string;
  postgresMajor: number;
  tools: Map<string, ToolEntry>;
  actions: ActionPin[];
  lock: LockSpec;
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown, what: string): string {
  if (typeof v !== "string" || v === "") throw new Error("matrix: " + what + " must be a non-empty string");
  return v;
}

function entry(root: Obj, section: string, name: string): Obj {
  const sec = root[section];
  if (!isObj(sec)) throw new Error("matrix: missing section " + section);
  const e = sec[name];
  if (!isObj(e)) throw new Error("matrix: missing " + section + "." + name);
  return e;
}

function strings(v: unknown, what: string): string[] {
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string")) throw new Error("matrix: " + what + " must be a list of strings");
  return v as string[];
}

function parseLock(raw: Obj): LockSpec {
  const l = raw.lock;
  if (!isObj(l)) throw new Error("matrix: the lock section is required");
  const gen = l.generated_files;
  if (!Array.isArray(gen)) throw new Error("matrix: lock.generated_files must be a list");
  const generated = gen.map((g) => {
    if (!isObj(g)) throw new Error("matrix: lock.generated_files entries are objects");
    return { path: str(g.path, "lock.generated_files.path"), profile: str(g.profile, "lock.generated_files.profile"), required: g.required_in_matrix_repo === true };
  });
  return {
    singleMatrix: l.single_matrix === true,
    matrixFile: str(l.matrix_file, "lock.matrix_file"),
    matrixRepo: str(l.matrix_repo, "lock.matrix_repo"),
    ruleFile: str(l.rule_file, "lock.rule_file"),
    ownersFile: str(l.owners_file, "lock.owners_file"),
    protectedPaths: strings(l.protected_paths, "lock.protected_paths"),
    rules: strings(l.rules, "lock.rules"),
    generated,
  };
}

export function parseMatrix(text: string): Matrix {
  const raw: unknown = JSON.parse(text);
  if (!isObj(raw)) throw new Error("matrix: top level must be an object");
  if (raw.schema !== "revealfleet.version-matrix/1") throw new Error("matrix: unknown schema " + String(raw.schema));
  const node = str(entry(raw, "runtimes", "node").target, "runtimes.node.target");
  const pnpm = str(entry(raw, "runtimes", "pnpm").target, "runtimes.pnpm.target");
  const nodeParts = parseVersion(node);
  if (nodeParts === null || parseVersion(pnpm) === null) throw new Error("matrix: node and pnpm targets must be dotted versions");
  const rustEntry = entry(raw, "runtimes", "rust");
  const msrv = str(rustEntry.msrv_floor, "runtimes.rust.msrv_floor");
  const space = msrv.indexOf(" ");
  const tools = new Map<string, ToolEntry>();
  const addTools = (section: string): void => {
    const sec = raw[section];
    if (!isObj(sec)) return;
    for (const [name, e] of Object.entries(sec)) {
      if (!isObj(e) || typeof e.target !== "string") continue;
      if (parseVersion(e.target) === null) continue;
      tools.set(name, { target: e.target, rule: e.rule === "exact" ? "exact" : "floor" });
    }
  };
  addTools("node_ecosystem_tools");
  for (const name of ["typescript", "tsx"]) {
    const e = entry(raw, "runtimes", name);
    tools.set(name, { target: str(e.target, name), rule: e.rule === "exact" ? "exact" : "floor" });
  }
  const actions: ActionPin[] = [];
  const rawActions = raw.github_actions;
  if (Array.isArray(rawActions)) {
    for (const a of rawActions) {
      if (!isObj(a) || typeof a.name !== "string" || typeof a.sha !== "string" || typeof a.tag !== "string") continue;
      const paren = a.name.indexOf(" (");
      actions.push({ name: paren >= 0 ? a.name.slice(0, paren) : a.name, sha: a.sha, tag: a.tag });
    }
  }
  return {
    raw,
    node,
    nodeMajor: nodeParts[0] ?? 0,
    pnpm,
    go: str(entry(raw, "runtimes", "go").target, "runtimes.go.target"),
    rust: str(rustEntry.target, "runtimes.rust.target"),
    rustMsrvFloor: space >= 0 ? msrv.slice(0, space) : msrv,
    postgresMajor: Number(entry(raw, "runtimes", "postgres").target_major),
    tools,
    actions,
    lock: parseLock(raw),
  };
}

export function loadMatrix(path: string): Matrix {
  return parseMatrix(readFileSync(path, "utf8"));
}

/** Every comparable target in a matrix document, keyed by its path, for the never-lower check. */
export function flattenTargets(raw: unknown): Map<string, string> {
  const out = new Map<string, string>();
  const visit = (node: unknown, path: string): void => {
    if (Array.isArray(node)) {
      node.forEach((item, i) => {
        const label = isObj(item) && typeof item.name === "string" ? item.name : String(i);
        visit(item, path + "[" + label + "]");
      });
      return;
    }
    if (!isObj(node)) return;
    for (const [k, v] of Object.entries(node)) {
      const here = path === "" ? k : path + "." + k;
      const wanted = k === "target" || k === "target_major" || k === "tag" || k === "msrv_floor" || k === "minimum_for_node_26_prebuilt";
      if (wanted && (typeof v === "string" || typeof v === "number")) {
        const cv = comparableVersion(String(v));
        if (cv !== null) out.set(here, cv);
        continue;
      }
      visit(v, here);
    }
  };
  visit(raw, "");
  return out;
}
