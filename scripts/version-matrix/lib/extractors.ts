import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DockerfileParser } from "dockerfile-ast";
import { parse as parseToml } from "smol-toml";
import { isScalar, parseAllDocuments, parseDocument, visit } from "yaml";
import { Collector } from "./collector.ts";
import { checkImage } from "./image.ts";
import { parseJsonc } from "./jsonc.ts";
import type { Matrix } from "./matrix.ts";
import { scanFlake } from "./nix.ts";
import { forbiddenTools } from "./shell.ts";
import { baseName } from "./source.ts";
import type { Source } from "./types.ts";
import { comparableVersion, compareParts, isFullSha, parseVersion, rangeFloor } from "./version.ts";

type Rec = Record<string, unknown>;

function isRec(v: unknown): v is Rec {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function scalar(v: unknown): string | null {
  if (typeof v === "string") return v;
  if (typeof v === "number") return String(v);
  return null;
}

function isExpression(s: string): boolean {
  return s.includes("$");
}

function noNpm(c: Collector, file: string, where: string, script: string): void {
  for (const hit of forbiddenTools(script)) {
    c.add(file, "npm-use", hit.command, "pnpm only (no npm, npx or corepack)", "policy:" + where + ":" + hit.tool);
  }
}

// ---------------------------------------------------------------- package.json

function checkDeps(c: Collector, m: Matrix, file: string, specs: unknown): void {
  if (!isRec(specs)) return;
  for (const [name, entry] of m.tools) {
    const raw = specs[name];
    if (typeof raw !== "string") continue;
    const floor = rangeFloor(raw);
    if (floor === null) continue;
    c.compare(file, "dep:" + name, floor, entry.target, entry.rule === "exact" ? "exact" : "floor");
  }
}

export function checkPackageJson(src: Source, m: Matrix, c: Collector): void {
  for (const file of src.list()) {
    if (baseName(file) !== "package.json") continue;
    const text = src.read(file);
    if (text === null) continue;
    let pkg: unknown;
    try {
      pkg = JSON.parse(text);
    } catch {
      c.add(file, "parse-error", "invalid JSON", "valid JSON", "parse", "warn");
      continue;
    }
    if (!isRec(pkg)) continue;
    const isRoot = file === "package.json";
    const engines = isRec(pkg.engines) ? pkg.engines : {};
    const node = engines.node;
    if (typeof node !== "string") {
      c.add(file, "missing", "no engines.node", ">=" + m.node, "exact:engines.node");
    } else {
      const floor = rangeFloor(node);
      if (floor === null) c.add(file, "unpinned", node, ">=" + m.node, "exact:engines.node");
      else c.compare(file, "engines.node", floor, m.node, "exact");
    }
    if (isRoot) {
      const pm = pkg.packageManager;
      if (typeof pm !== "string") {
        c.add(file, "missing", "no packageManager", "pnpm@" + m.pnpm, "exact:packageManager");
      } else {
        const at = pm.indexOf("@");
        const tool = at < 0 ? pm : pm.slice(0, at);
        let version = at < 0 ? "" : pm.slice(at + 1);
        const plus = version.indexOf("+");
        if (plus >= 0) version = version.slice(0, plus);
        if (tool === "npm") c.add(file, "npm-use", pm, "pnpm@" + m.pnpm, "policy:packageManager:npm");
        else if (tool !== "pnpm") c.add(file, "mismatch", pm, "pnpm@" + m.pnpm, "exact:packageManager");
        else c.compare(file, "packageManager", version, m.pnpm, "exact");
      }
      if (pkg.pnpm !== undefined) {
        c.add(file, "pnpm-field", "package.json pnpm field", "settings in pnpm-workspace.yaml (pnpm 12 ignores the field)", "policy:pnpm-field");
      }
    }
    checkDeps(c, m, file, pkg.dependencies);
    checkDeps(c, m, file, pkg.devDependencies);
    checkDeps(c, m, file, pkg.optionalDependencies);
    if (isRec(pkg.scripts)) {
      for (const [name, body] of Object.entries(pkg.scripts)) {
        if (typeof body === "string") noNpm(c, file, "scripts." + name, body);
      }
    }
  }
}

// ---------------------------------------------------------------- workflows and actions

function stepNode(c: Collector, m: Matrix, file: string, key: string, v: unknown): void {
  const s = scalar(v);
  if (s === null || isExpression(s)) return;
  c.compare(file, key, s, m.node, "exact");
}

function checkUse(c: Collector, m: Matrix, file: string, value: string, comment: string): void {
  if (value.startsWith("./") || value.startsWith("docker://")) return;
  const at = value.lastIndexOf("@");
  if (at < 0) {
    c.add(file, "unpinned-action", value, "owner/repo@<40 character SHA> # tag", "policy:uses");
    return;
  }
  const name = value.slice(0, at);
  const ref = value.slice(at + 1);
  if (!isFullSha(ref)) {
    c.add(file, "unpinned-action", name + "@" + ref, "full 40 character commit SHA", "policy:uses");
    return;
  }
  const tag = comment.trim().split(" ")[0] ?? "";
  const lowerName = name.toLowerCase();
  const firstParty = lowerName.startsWith("revealui-studio/") || lowerName.startsWith("revealuistudio/");
  if (tag === "" && !firstParty) {
    c.add(file, "missing-tag-comment", name + "@" + ref.slice(0, 8), "trailing # tag comment", "policy:uses");
  }
  let best: Matrix["actions"][number] | null = null;
  for (const a of m.actions) {
    if (name === a.name || name.startsWith(a.name + "/")) {
      if (best === null || a.name.length > best.name.length) best = a;
    }
  }
  if (best === null || ref === best.sha) return;
  const found = comparableVersion(tag);
  const want = comparableVersion(best.tag);
  const label = name + "@" + (tag === "" ? ref.slice(0, 8) : tag);
  if (found === null || want === null) {
    c.add(file, "mismatch", label, best.name + "@" + best.tag, "exact:uses");
    return;
  }
  const fp = parseVersion(found);
  const wp = parseVersion(want);
  if (fp === null || wp === null) return;
  c.pin(file, "uses:" + name, found);
  const cmp = compareParts(fp, wp, Math.min(fp.length, wp.length));
  if (cmp < 0) c.add(file, "below-matrix", label, best.name + "@" + best.tag, "exact:uses");
  else if (cmp > 0) c.add(file, "above-matrix", label, best.name + "@" + best.tag, "exact:uses");
  else c.add(file, "mismatch", label, best.name + "@" + best.tag + " (" + best.sha.slice(0, 8) + ")", "exact:uses");
}

function walkJs(c: Collector, m: Matrix, file: string, node: unknown): void {
  if (Array.isArray(node)) {
    for (const item of node) walkJs(c, m, file, item);
    return;
  }
  if (!isRec(node)) return;
  const uses = node.uses;
  if (typeof uses === "string" && isRec(node.with)) {
    const at = uses.lastIndexOf("@");
    const name = at < 0 ? uses : uses.slice(0, at);
    if (name === "actions/setup-node") stepNode(c, m, file, "setup-node.node-version", node.with["node-version"]);
    if (name === "pnpm/action-setup" && node.with.version !== undefined) {
      const s = scalar(node.with.version);
      if (s !== null && !isExpression(s)) c.compare(file, "pnpm-action-setup.version", s, m.pnpm, "exact");
    }
  }
  for (const [k, v] of Object.entries(node)) {
    if (k === "env" && isRec(v)) {
      if (v.NODE_VERSION !== undefined) stepNode(c, m, file, "env.NODE_VERSION", v.NODE_VERSION);
      if (v.PNPM_VERSION !== undefined) {
        const s = scalar(v.PNPM_VERSION);
        if (s !== null && !isExpression(s)) c.compare(file, "env.PNPM_VERSION", s, m.pnpm, "exact");
      }
    }
    if (k === "run" && typeof v === "string") noNpm(c, file, "run", v);
    if (k === "container") {
      const image = typeof v === "string" ? v : isRec(v) ? v.image : undefined;
      if (typeof image === "string") checkImage(c, m, file, "container", image);
    }
    if (k === "services" && isRec(v)) {
      for (const svc of Object.values(v)) {
        if (isRec(svc) && typeof svc.image === "string") checkImage(c, m, file, "services", svc.image);
      }
    }
    if (k === "matrix" && isRec(v)) {
      const legs: Rec[] = [v];
      if (Array.isArray(v.include)) for (const inc of v.include) if (isRec(inc)) legs.push(inc);
      for (const leg of legs) {
        for (const nk of ["node-version", "node_version", "node"]) {
          const val = leg[nk];
          if (Array.isArray(val)) val.forEach((x) => stepNode(c, m, file, "matrix." + nk, x));
          else if (val !== undefined) stepNode(c, m, file, "matrix." + nk, val);
        }
      }
    }
    walkJs(c, m, file, v);
  }
}

function isWorkflowFile(file: string): boolean {
  const parts = file.split("/");
  const yaml = file.endsWith(".yml") || file.endsWith(".yaml");
  if (parts.length === 3 && parts[0] === ".github" && parts[1] === "workflows") return yaml;
  if (parts.length === 4 && parts[0] === ".github" && parts[1] === "actions") return baseName(file) === "action.yml" || baseName(file) === "action.yaml";
  return false;
}

export function checkWorkflows(src: Source, m: Matrix, c: Collector): void {
  for (const file of src.list()) {
    if (!isWorkflowFile(file)) continue;
    const text = src.read(file);
    if (text === null) continue;
    const doc = parseDocument(text);
    if (doc.errors.length > 0) {
      c.add(file, "parse-error", doc.errors[0]?.message ?? "invalid YAML", "valid YAML", "parse", "warn");
      continue;
    }
    visit(doc, {
      Pair(_key, pair) {
        if (!isScalar(pair.key) || pair.key.value !== "uses") return;
        const v = pair.value;
        if (!isScalar(v) || typeof v.value !== "string") return;
        checkUse(c, m, file, v.value, typeof v.comment === "string" ? v.comment : "");
      },
    });
    walkJs(c, m, file, doc.toJS());
  }
}

// ---------------------------------------------------------------- pnpm-workspace.yaml

export function checkWorkspace(src: Source, m: Matrix, c: Collector): void {
  const file = "pnpm-workspace.yaml";
  const text = src.read(file);
  if (text === null) return;
  const doc = parseDocument(text);
  if (doc.errors.length > 0) {
    c.add(file, "parse-error", doc.errors[0]?.message ?? "invalid YAML", "valid YAML", "parse", "warn");
    return;
  }
  const js = doc.toJS();
  if (!isRec(js)) return;
  if (js.strictDepBuilds !== true) {
    c.add(file, "lifecycle", String(js.strictDepBuilds), "strictDepBuilds: true", "policy:strictDepBuilds");
  }
  if (js.engineStrict !== true) {
    c.add(file, "lifecycle", String(js.engineStrict), "engineStrict: true", "policy:engineStrict");
  }
  const allow = doc.get("allowBuilds", true);
  if (allow !== undefined && allow !== null && typeof allow === "object" && "items" in allow && Array.isArray((allow as { items: unknown[] }).items)) {
    for (const item of (allow as { items: unknown[] }).items) {
      const pair = item as { key?: { value?: unknown; commentBefore?: string | null; comment?: string | null }; value?: { value?: unknown; comment?: string | null } };
      if (pair.value === undefined || pair.value === null || pair.value.value !== true) continue;
      const hasComment = [pair.value.comment, pair.key?.comment, pair.key?.commentBefore].some((x) => typeof x === "string" && x.trim() !== "");
      if (!hasComment) {
        c.add(file, "lifecycle", "allowBuilds " + String(pair.key?.value) + ": true", "a comment naming the reviewer or review doc", "policy:allowBuilds");
      }
    }
  }
  checkDeps(c, m, file, js.catalog);
  if (isRec(js.catalogs)) for (const cat of Object.values(js.catalogs)) checkDeps(c, m, file, cat);
}

// ---------------------------------------------------------------- dependabot and renovate

export function checkDependabot(src: Source, m: Matrix, c: Collector): void {
  for (const file of src.list()) {
    const b = baseName(file);
    if (b === "renovate.json" || b === "renovate.json5" || b === ".renovaterc" || b === ".renovaterc.json") {
      c.add(file, "renovate-config", file, "Dependabot only", "policy:dependabot");
    }
    if (file !== ".github/dependabot.yml" && file !== ".github/dependabot.yaml") continue;
    const text = src.read(file);
    if (text === null) continue;
    const doc = parseDocument(text);
    if (doc.errors.length > 0) {
      c.add(file, "parse-error", doc.errors[0]?.message ?? "invalid YAML", "valid YAML", "parse", "warn");
      continue;
    }
    const js = doc.toJS();
    if (!isRec(js) || !Array.isArray(js.updates)) continue;
    for (const upd of js.updates) {
      if (!isRec(upd) || !Array.isArray(upd.ignore)) continue;
      const eco = scalar(upd["package-ecosystem"]) ?? "?";
      for (const ign of upd.ignore) {
        if (!isRec(ign)) continue;
        const types = Array.isArray(ign["update-types"]) ? ign["update-types"] : [];
        if (!types.includes("version-update:semver-major")) continue;
        const dep = scalar(ign["dependency-name"]) ?? "*";
        if (dep === "*" || m.tools.has(dep) || eco === "docker" || eco === "github-actions" || eco === "gomod" || eco === "cargo") {
          c.add(file, "dependabot-major-ignore", eco + " ignores semver-major for " + dep, "no semver-major ignore", "policy:dependabot");
        }
      }
    }
  }
}

// ---------------------------------------------------------------- lockfile

export function checkLockfile(src: Source, m: Matrix, c: Collector): void {
  const file = "pnpm-lock.yaml";
  const text = src.read(file);
  if (text === null) return;
  let seen = false;
  for (const doc of parseAllDocuments(text)) {
    if (doc.errors.length > 0) {
      c.add(file, "parse-error", doc.errors[0]?.message ?? "invalid YAML", "valid YAML", "parse", "warn");
      return;
    }
    const js = doc.toJS();
    if (!isRec(js) || !isRec(js.importers)) continue;
    const root = js.importers["."];
    if (!isRec(root) || !isRec(root.packageManagerDependencies)) continue;
    const p = root.packageManagerDependencies.pnpm;
    if (isRec(p) && typeof p.version === "string") {
      seen = true;
      c.compare(file, "packageManagerDependencies.pnpm", p.version, m.pnpm, "exact");
    }
  }
  if (!seen) c.add(file, "missing", "no packageManagerDependencies.pnpm", "pnpm " + m.pnpm + " recorded by a pnpm 12 lockfile", "exact:lockfile");
}

// ---------------------------------------------------------------- version files, rust, go

export function checkVersionFiles(src: Source, m: Matrix, c: Collector): void {
  for (const file of src.list()) {
    const b = baseName(file);
    if (b === ".nvmrc" || b === ".node-version") {
      const text = src.read(file);
      if (text === null) continue;
      const first = text.split("\n")[0]?.trim() ?? "";
      c.compare(file, b, first.startsWith("v") ? first.slice(1) : first, m.node, "exact");
    }
    if (b === "rust-toolchain" || b === "rust-toolchain.toml") {
      const text = src.read(file);
      if (text === null) continue;
      let channel = "";
      if (b === "rust-toolchain.toml" || text.includes("[toolchain]")) {
        try {
          const t = parseToml(text);
          const tool = t.toolchain;
          if (isRec(tool) && typeof tool.channel === "string") channel = tool.channel;
        } catch {
          c.add(file, "parse-error", "invalid TOML", "valid TOML", "parse", "warn");
          continue;
        }
      } else {
        channel = text.split("\n")[0]?.trim() ?? "";
      }
      if (channel === "") c.add(file, "missing", "no channel", m.rust, "exact:rust-toolchain");
      else c.compare(file, "rust-toolchain", channel, m.rust, "exact");
    }
    if (b === "Cargo.toml") {
      const text = src.read(file);
      if (text === null) continue;
      try {
        const t = parseToml(text);
        const pkgs: unknown[] = [t.package];
        if (isRec(t.workspace)) pkgs.push(t.workspace.package);
        for (const p of pkgs) {
          if (isRec(p) && typeof p["rust-version"] === "string") c.compare(file, "rust-version", p["rust-version"], m.rustMsrvFloor, "floor");
        }
      } catch {
        c.add(file, "parse-error", "invalid TOML", "valid TOML", "parse", "warn");
      }
    }
    if (b === "package-lock.json" || b === "npm-shrinkwrap.json") {
      c.add(file, "npm-lockfile", b, "pnpm-lock.yaml only", "policy:lockfile");
    }
    if (b === "go.mod") checkGoMod(src, m, c, file);
  }
}

function checkGoMod(src: Source, m: Matrix, c: Collector, file: string): void {
  const text = src.read(file);
  if (text === null) return;
  const dir = mkdtempSync(join(tmpdir(), "vm-gomod-"));
  try {
    const path = join(dir, "go.mod");
    writeFileSync(path, text);
    const out = execFileSync("go", ["mod", "edit", "-json", path], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    const parsed: unknown = JSON.parse(out);
    if (isRec(parsed) && typeof parsed.Go === "string") c.compare(file, "go", parsed.Go, m.go, "prefix");
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "ENOENT") c.add(file, "tool-missing", "go not installed", "go mod edit -json", "parse", "warn");
    else c.add(file, "parse-error", "go mod edit failed", "valid go.mod", "parse", "warn");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// ---------------------------------------------------------------- Dockerfile, compose, devcontainer, shell, nix

function isDockerfile(file: string): boolean {
  const b = baseName(file);
  return b === "Dockerfile" || b.startsWith("Dockerfile.") || b.endsWith(".Dockerfile") || b.endsWith(".dockerfile");
}

export function checkDocker(src: Source, m: Matrix, c: Collector): void {
  for (const file of src.list()) {
    if (!isDockerfile(file)) continue;
    const text = src.read(file);
    if (text === null) continue;
    const df = DockerfileParser.parse(text);
    for (const ins of df.getInstructions()) {
      const kw = ins.getKeyword();
      if (kw === "FROM") {
        const from = ins as unknown as { getImage(): string | null };
        const image = from.getImage();
        if (image !== null) checkImage(c, m, file, "from", image);
      } else if (kw === "ARG") {
        const arg = ins as unknown as { getProperty(): { getName(): string; getValue(): string | null } | null };
        const prop = arg.getProperty();
        if (prop !== null && prop.getName() === "NODE_VERSION") {
          const v = prop.getValue();
          if (v !== null && !isExpression(v)) c.compare(file, "arg.NODE_VERSION", v, m.node, "exact");
        }
        if (prop !== null && prop.getName() === "PNPM_VERSION") {
          const v = prop.getValue();
          if (v !== null && !isExpression(v)) c.compare(file, "arg.PNPM_VERSION", v, m.pnpm, "exact");
        }
      } else if (kw === "RUN") {
        noNpm(c, file, "RUN", ins.getArgumentsContent() ?? "");
      }
    }
  }
}

function isComposeFile(file: string): boolean {
  const b = baseName(file);
  const yaml = b.endsWith(".yml") || b.endsWith(".yaml");
  return yaml && (b.startsWith("docker-compose") || b.startsWith("compose."));
}

export function checkCompose(src: Source, m: Matrix, c: Collector): void {
  for (const file of src.list()) {
    const text = src.read(file);
    if (text === null) continue;
    if (isComposeFile(file)) {
      const doc = parseDocument(text);
      if (doc.errors.length > 0) {
        c.add(file, "parse-error", doc.errors[0]?.message ?? "invalid YAML", "valid YAML", "parse", "warn");
        continue;
      }
      const js = doc.toJS();
      if (isRec(js) && isRec(js.services)) {
        for (const svc of Object.values(js.services)) {
          if (isRec(svc) && typeof svc.image === "string") checkImage(c, m, file, "services", svc.image);
        }
      }
    }
    const b = baseName(file);
    if ((b === "devcontainer.json" || b === ".devcontainer.json") && (file.startsWith(".devcontainer/") || b === ".devcontainer.json")) {
      let dc: unknown;
      try {
        dc = parseJsonc(text);
      } catch {
        c.add(file, "parse-error", "invalid JSON", "valid JSONC", "parse", "warn");
        continue;
      }
      if (!isRec(dc)) continue;
      if (typeof dc.image === "string") checkImage(c, m, file, "image", dc.image);
      for (const hook of ["onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand", "initializeCommand"]) {
        const v = dc[hook];
        if (typeof v === "string") noNpm(c, file, hook, v);
        else if (Array.isArray(v)) noNpm(c, file, hook, v.filter((x): x is string => typeof x === "string").join(" "));
        else if (isRec(v)) for (const x of Object.values(v)) {
          if (typeof x === "string") noNpm(c, file, hook, x);
          else if (Array.isArray(x)) noNpm(c, file, hook, x.filter((y): y is string => typeof y === "string").join(" "));
        }
      }
    }
  }
}

export function checkShell(src: Source, _m: Matrix, c: Collector): void {
  for (const file of src.list()) {
    const b = baseName(file);
    const dir = file.split("/").slice(0, -1).pop() ?? "";
    const hook = (dir === "git-hooks" || dir === "githooks" || dir === ".githooks" || dir === ".husky") && !b.includes(".");
    if (!(b.endsWith(".sh") || b.endsWith(".bash") || hook)) continue;
    const text = src.read(file);
    if (text === null) continue;
    noNpm(c, file, "shell", text);
  }
}

export function checkFlake(src: Source, m: Matrix, c: Collector): void {
  for (const file of src.list()) {
    if (baseName(file) !== "flake.nix") continue;
    const text = src.read(file);
    if (text === null) continue;
    const pins = scanFlake(text);
    for (const major of new Set(pins.nodeAttrs)) c.compare(file, "nix.nodejs", major, String(m.nodeMajor), "major");
    const pnpmMajor = String(parseVersion(m.pnpm)?.[0] ?? "");
    for (const major of new Set(pins.pnpmAttrs)) c.compare(file, "nix.pnpm", major, pnpmMajor, "major");
    if (pins.unversionedPnpm) c.add(file, "unpinned", "pnpm without a major (pkgs.pnpm)", "pnpm_" + pnpmMajor, "major:nix.pnpm");
    for (const v of pins.nodeVersionAsserts) c.compare(file, "nix.nodejs.version", v, m.node, "exact");
  }
}
