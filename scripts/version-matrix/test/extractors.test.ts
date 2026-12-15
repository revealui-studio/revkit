import { describe, expect, it } from "vitest";
import { GOOD_PKG, has, run } from "./helpers.ts";

const WS_OK = "engineStrict: true\nstrictDepBuilds: true\nallowBuilds: {}\n";
const SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1";

describe("package.json", () => {
  it("passes a root at the matrix", () => {
    expect(run({ "package.json": GOOD_PKG }).filter((f) => f.file === "package.json")).toEqual([]);
  });
  it("flags engines and packageManager below the matrix", () => {
    const f = run({ "package.json": JSON.stringify({ engines: { node: ">=24.13.0" }, packageManager: "pnpm@10.28.2" }) });
    expect(f.filter((x) => x.kind === "below-matrix").map((x) => x.rule)).toEqual(["exact:engines.node", "exact:packageManager"]);
  });
  it("flags missing pins, the pnpm field and a tool dependency below the floor", () => {
    const f = run({ "package.json": JSON.stringify({ pnpm: { overrides: {} }, devDependencies: { typescript: "^6.0.3", vitest: "^4.1.12", tsx: "^4.23.15", "@types/node": "^26.6.6" } }) });
    expect(has(f, "missing")).toBe(true);
    expect(has(f, "pnpm-field")).toBe(true);
    const rules = f.filter((x) => x.kind === "below-matrix").map((x) => x.rule);
    expect(rules).toContain("exact:dep:typescript");
    expect(rules).toContain("floor:dep:vitest");
    expect(rules).not.toContain("floor:dep:tsx");
    expect(rules).not.toContain("floor:dep:@types/node");
  });
  it("accepts a dependency above a floor and ignores workspace specs", () => {
    const f = run({ "package.json": JSON.stringify({ packageManager: "pnpm@12.29.0", engines: { node: ">=26.15.0" }, devDependencies: { vitest: "^5.2.0", typescript: "workspace:*" } }) });
    expect(f).toEqual([]);
  });
  it("flags npm in scripts and an npm packageManager", () => {
    const f = run({ "package.json": JSON.stringify({ packageManager: "npm@11.0.0", engines: { node: ">=26.15.0" }, scripts: { prepare: "npm run build", ok: "pnpm build" } }) });
    expect(f.filter((x) => x.kind === "npm-use").length).toBe(2);
  });
  it("flags nested packages without engines", () => {
    const f = run({ "package.json": GOOD_PKG, "apps/web/package.json": JSON.stringify({ name: "web" }) });
    expect(has(f, "missing", "apps/web/package.json")).toBe(true);
  });
  it("flags an npm lockfile", () => {
    expect(has(run({ "package-lock.json": "{}" }), "npm-lockfile")).toBe(true);
  });
});

describe("workflows", () => {
  it("flags Node and pnpm pins in env, setup steps and matrices", () => {
    const wf = [
      "name: ci",
      "env:",
      "  NODE_VERSION: 24.13.0",
      "  PNPM_VERSION: 10.28.2",
      "jobs:",
      "  a:",
      "    strategy:",
      "      matrix:",
      "        node-version: [22, 26.15.0]",
      "    steps:",
      "      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0",
      "        with:",
      "          node-version: 24",
      "      - uses: pnpm/action-setup@73e46992e05b19abd31f2f3c20e0e7370d762115 # v6.1.1",
      "        with:",
      "          version: 10",
      "      - run: pnpm test",
    ].join("\n");
    const f = run({ ".github/workflows/ci.yml": wf });
    const rules = f.map((x) => x.rule);
    expect(rules).toContain("exact:env.NODE_VERSION");
    expect(rules).toContain("exact:env.PNPM_VERSION");
    expect(rules).toContain("exact:setup-node.node-version");
    expect(rules).toContain("exact:pnpm-action-setup.version");
    expect(rules).toContain("exact:matrix.node-version");
    expect(f.filter((x) => x.rule === "exact:matrix.node-version").length).toBe(1);
  });
  it("passes a workflow at the matrix and skips expressions", () => {
    const wf = [
      "env:",
      "  NODE_VERSION: 26.15.0",
      "  PNPM_VERSION: 12.29.0",
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/setup-node@8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce # v7.2.0",
      "        with:",
      "          node-version: ${{ env.NODE_VERSION }}",
      "      - uses: actions/checkout@" + SHA + " # v7.0.1",
    ].join("\n");
    expect(run({ ".github/workflows/ci.yml": wf })).toEqual([]);
  });
  it("requires a full sha and a tag comment, and compares tags to the matrix", () => {
    const wf = [
      "jobs:",
      "  a:",
      "    steps:",
      "      - uses: actions/checkout@v7",
      "      - uses: actions/upload-artifact@043fb46d1a93c77aae656e7c1c64a875d1fc6a0a",
      "      - uses: actions/github-script@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa # v8.0.0",
      "      - uses: actions/cache/save@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb # v7.0.0",
      "      - uses: ./local-action",
    ].join("\n");
    const f = run({ ".github/workflows/x.yml": wf });
    const k = f.map((x) => x.kind);
    expect(k).toContain("unpinned-action");
    expect(k).toContain("missing-tag-comment");
    expect(k).toContain("below-matrix");
    expect(f.find((x) => x.found.startsWith("actions/github-script"))?.kind).toBe("below-matrix");
    expect(f.find((x) => x.found.startsWith("actions/cache/save"))?.kind).toBe("above-matrix");
  });
  it("does not ask first-party reusable workflows for a tag comment", () => {
    const wf = "jobs:\n  a:\n    uses: revealui-studio/.github/.github/workflows/x.yml@" + SHA + "\n";
    expect(run({ ".github/workflows/x.yml": wf })).toEqual([]);
  });
  it("flags npm and corepack in run lines and composite action steps", () => {
    const wf = "jobs:\n  a:\n    steps:\n      - run: |\n          corepack enable\n          pnpm i\n      - run: npm i -g pnpm\n";
    const act = "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: npm install --global pnpm@12.29.0\n";
    const f = run({ ".github/workflows/x.yml": wf, ".github/actions/setup/action.yml": act });
    expect(f.filter((x) => x.kind === "npm-use").length).toBe(3);
  });
  it("checks service and container images", () => {
    const wf = "jobs:\n  a:\n    container: node:24-alpine\n    services:\n      db:\n        image: pgvector/pgvector:pg16\n      ok:\n        image: postgres:18-alpine\n    steps: []\n";
    const f = run({ ".github/workflows/x.yml": wf });
    expect(f.map((x) => x.found + "|" + x.rule)).toEqual(["24|prefix:image:container", "16|major:image:services"]);
  });
});

describe("pnpm-workspace.yaml and dependabot", () => {
  it("accepts strict settings", () => {
    expect(run({ "pnpm-workspace.yaml": WS_OK })).toEqual([]);
  });
  it("flags loosened strict settings and unreviewed allowBuilds", () => {
    const f = run({ "pnpm-workspace.yaml": "strictDepBuilds: false\nallowBuilds:\n  esbuild: true\n  sharp: true # reviewed in SEC-12\n  node-pty: false\n" });
    expect(f.filter((x) => x.kind === "lifecycle").map((x) => x.rule).sort()).toEqual(["policy:allowBuilds", "policy:engineStrict", "policy:strictDepBuilds"]);
  });
  it("checks catalog entries against the floors", () => {
    const f = run({ "pnpm-workspace.yaml": WS_OK + "catalog:\n  vitest: ^4.1.12\n  zod: ^4.6.7\n" });
    expect(f.map((x) => x.rule)).toEqual(["floor:dep:vitest"]);
  });
  it("flags a semver-major ignore and renovate config", () => {
    const dep = "version: 2\nupdates:\n  - package-ecosystem: npm\n    directory: /\n    ignore:\n      - dependency-name: '*'\n        update-types: ['version-update:semver-major']\n  - package-ecosystem: github-actions\n    directory: /\n";
    const f = run({ ".github/dependabot.yml": dep, "renovate.json": "{}" });
    expect(has(f, "dependabot-major-ignore")).toBe(true);
    expect(has(f, "renovate-config")).toBe(true);
  });
});

describe("lockfile, version files and toolchains", () => {
  it("reads the pnpm version recorded by a pnpm 12 lockfile", () => {
    const lock = (v: string): string => "---\nlockfileVersion: '9.0'\nimporters:\n  .:\n    packageManagerDependencies:\n      pnpm:\n        specifier: " + v + "\n        version: " + v + "\n---\nlockfileVersion: '9.0'\n";
    expect(run({ "pnpm-lock.yaml": lock("12.29.0") })).toEqual([]);
    expect(has(run({ "pnpm-lock.yaml": lock("12.25.1") }), "below-matrix")).toBe(true);
    expect(has(run({ "pnpm-lock.yaml": "lockfileVersion: '9.0'\n" }), "missing")).toBe(true);
  });
  it("checks .nvmrc and .node-version exactly", () => {
    expect(run({ ".nvmrc": "v26.15.0\n", ".node-version": "26.15.0\n" })).toEqual([]);
    const f = run({ ".nvmrc": "24.13.0\n", ".node-version": "26\n" });
    expect(f.map((x) => x.kind).sort()).toEqual(["below-matrix", "below-matrix"]);
  });
  it("reads Cargo.toml and rust-toolchain.toml with a TOML parser", () => {
    const f = run({
      "Cargo.toml": '[package]\nname = "x"\nrust-version = "1.80"\n',
      "rust-toolchain.toml": '[toolchain]\nchannel = "stable"\n',
    });
    expect(f.map((x) => x.kind + ":" + x.file).sort()).toEqual(["below-matrix:Cargo.toml", "unpinned:rust-toolchain.toml"]);
    expect(run({ "rust-toolchain.toml": '[toolchain]\nchannel = "1.100.1"\n', "Cargo.toml": '[workspace.package]\nrust-version = "1.88"\n' })).toEqual([]);
  });
  it("reads go.mod through the go tool when it is installed", () => {
    const f = run({ "go.mod": "module example.test/x\n\ngo 1.25.12\n" });
    if (has(f, "tool-missing")) return;
    expect(f.map((x) => x.kind)).toEqual(["below-matrix"]);
    expect(run({ "go.mod": "module example.test/x\n\ngo 1.26.12\n" })).toEqual([]);
  });
});

describe("Dockerfile, compose, devcontainer, shell and flake", () => {
  it("parses FROM, ARG and RUN instructions", () => {
    const df = "ARG NODE_VERSION=24.13.0\nFROM node:24-alpine AS base\nFROM golang:1.25-alpine\nRUN corepack enable && pnpm i\nRUN pnpm build\n";
    const f = run({ Dockerfile: df });
    expect(f.map((x) => x.rule).sort()).toEqual(["exact:arg.NODE_VERSION", "policy:RUN:corepack", "prefix:image:from", "prefix:image:from"]);
  });
  it("accepts images at the matrix, tags that only name a major and unpinned build args", () => {
    const df = "ARG NODE_VERSION\nFROM node:26-alpine\nFROM node:26.15.0-alpine\nFROM rust:1.100.1-bookworm@sha256:abc\nFROM ${BASE}\nRUN pnpm i\n";
    expect(run({ "docker/app.Dockerfile": df })).toEqual([]);
  });
  it("flags a floating or missing tag", () => {
    const f = run({ Dockerfile: "FROM node:lts-alpine\nFROM node\n" });
    expect(f.map((x) => x.kind)).toEqual(["unpinned", "unpinned"]);
  });
  it("checks compose service images and devcontainer files with comments", () => {
    const compose = "services:\n  db:\n    image: postgres:16\n  web:\n    image: nginx:1\n";
    const dc = '{\n  // base\n  "image": "mcr.microsoft.com/devcontainers/typescript-node:24",\n  "postCreateCommand": "npm install -g pnpm@10.28.2",\n}\n';
    const f = run({ "docker-compose.yml": compose, ".devcontainer/devcontainer.json": dc });
    expect(f.map((x) => x.kind + ":" + x.file).sort()).toEqual(["below-matrix:.devcontainer/devcontainer.json", "below-matrix:docker-compose.yml", "npm-use:.devcontainer/devcontainer.json"]);
  });
  it("reads typescript-node tags that lead with the image version", () => {
    const f = run({ ".devcontainer/devcontainer.json": '{ "image": "mcr.microsoft.com/devcontainers/typescript-node:1-26-bookworm" }' });
    expect(f).toEqual([]);
  });
  it("scans shell scripts and hook files for npm", () => {
    const f = run({ "scripts/a.sh": "#!/usr/bin/env bash\nnpm ci\n", "git-hooks/pre-push": "npx lint\n", "scripts/b.sh": "pnpm i\n" });
    expect(f.map((x) => x.file).sort()).toEqual(["git-hooks/pre-push", "scripts/a.sh"]);
  });
  it("checks flake attributes and the node version assertion", () => {
    const flake = 'x = pkgs.nodejs_24; y = pkgs.pnpm_10; assert pkgs.nodejs_26.version == "26.13.1";\n';
    const f = run({ "flake.nix": flake });
    expect(f.map((x) => x.rule).sort()).toEqual(["exact:nix.nodejs.version", "major:nix.nodejs", "major:nix.pnpm"]);
    expect(run({ "flake.nix": 'x = pkgs.nodejs_26; y = pkgs.pnpm_12; # nodejs_20\n' })).toEqual([]);
  });
});
