import { describe, expect, it } from "vitest";
import { forbiddenTools } from "../lib/shell.ts";
import { parseJsonc } from "../lib/jsonc.ts";

const tools = (s: string): string[] => forbiddenTools(s).map((h) => h.tool);

describe("no npm, npx or corepack", () => {
  it("flags the tools at the start of a command", () => {
    expect(tools("npm ci")).toEqual(["npm"]);
    expect(tools("npx tsc")).toEqual(["npx"]);
    expect(tools("corepack enable")).toEqual(["corepack"]);
    expect(tools("corepack prepare pnpm@12 --activate")).toEqual(["corepack"]);
  });
  it("sees through chains, wrappers, assignments and paths", () => {
    expect(tools("cd app && npm test")).toEqual(["npm"]);
    expect(tools("pnpm build; npm publish")).toEqual(["npm"]);
    expect(tools("sudo npm install -g pnpm")).toEqual(["npm"]);
    expect(tools("CI=1 NODE_ENV=test npm run build")).toEqual(["npm"]);
    expect(tools("/usr/bin/npm ci")).toEqual(["npm"]);
    expect(tools("if true; then npm ci; fi")).toEqual(["npm"]);
    expect(tools("echo $(npm bin)")).toEqual(["npm"]);
    expect(tools("bash -c 'npm install'")).toEqual(["npm"]);
    expect(tools("xargs -n1 npm view")).toEqual(["npm"]);
  });
  it("does not flag pnpm, words inside strings, comments, here-documents or other tool names", () => {
    expect(tools("pnpm install --frozen-lockfile")).toEqual([]);
    expect(tools("pnpm dlx tsx scripts/x.ts")).toEqual([]);
    expect(tools("echo 'run npm ci later'")).toEqual([]);
    expect(tools("# npm install is banned")).toEqual([]);
    expect(tools("cat <<EOF\nnpm install\nEOF\npnpm test")).toEqual([]);
    expect(tools("pnpm run npm-check")).toEqual([]);
    expect(tools("echo \"corepack is gone\"")).toEqual([]);
    expect(tools("export npm_config_x=1 && pnpm i")).toEqual([]);
  });
  it("reads a command after a here-document", () => {
    expect(tools("cat <<'EOF'\nhello\nEOF\nnpm ci")).toEqual(["npm"]);
  });
});

describe("jsonc", () => {
  it("strips comments and trailing commas without touching strings", () => {
    const v = parseJsonc('{ // note\n "a": "x // not a comment", /* c */ "b": [1, 2,], }') as Record<string, unknown>;
    expect(v.a).toBe("x // not a comment");
    expect(v.b).toEqual([1, 2]);
  });
});
