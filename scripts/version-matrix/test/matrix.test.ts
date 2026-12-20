import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { renderEnv } from "../lib/env.ts";
import { flattenTargets, parseMatrix } from "../lib/matrix.ts";
import { compareVersions } from "../lib/version.ts";
import { MATRIX_FILE, matrix } from "./helpers.ts";

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(here, "../../..");

describe("the committed matrix", () => {
  it("carries the targets Joshua set and the raised tools", () => {
    const m = matrix();
    expect(m.node).toBe("26.15.1");
    expect(m.nodeMajor).toBe(26);
    expect(m.pnpm).toBe("12.30.1");
    expect(m.tools.get("tsx")?.target).toBe("4.23.15");
    expect(m.tools.get("@types/node")?.target).toBe("26.6.6");
    expect(m.tools.get("vercel")?.target).toBe("69.1.0");
    expect(m.tools.get("typescript")?.target).toBe("7.0.2");
    expect(m.tools.get("hono")?.target).toBe("4.13.16");
    expect(m.tools.get("@hono/node-server")?.target).toBe("2.1.13");
    expect(m.postgresMajor).toBe(18);
  });
  it("records the revvault test leg policy and the advisory status", () => {
    const text = readFileSync(MATRIX_FILE, "utf8");
    expect(text).toContain("revvault macOS and Windows test legs run only on pushes to test and main");
    expect(text).toContain("advisory");
  });
  it("records the checker dependencies as tools, at or below what package.json installs", () => {
    const m = matrix();
    const pkg = JSON.parse(readFileSync(resolve(ROOT, "package.json"), "utf8")) as { dependencies: Record<string, string> };
    for (const name of ["yaml", "smol-toml", "dockerfile-ast", "semver"]) {
      const target = m.tools.get(name)?.target ?? "";
      const installed = pkg.dependencies[name] ?? "";
      expect(compareVersions(installed, target), name).toBeGreaterThanOrEqual(0);
    }
  });
  it("rejects a matrix with an unknown schema or a missing runtime", () => {
    expect(() => parseMatrix("{}")).toThrow();
    expect(() => parseMatrix(JSON.stringify({ schema: "revealfleet.version-matrix/1" }))).toThrow();
  });
  it("has no em dash and carries a full set of comparable targets", () => {
    const text = readFileSync(MATRIX_FILE, "utf8");
    expect(text.includes(String.fromCharCode(0x2014))).toBe(false);
    expect(flattenTargets(JSON.parse(text)).size).toBeGreaterThan(40);
  });
});

describe("fleet-versions.env", () => {
  it("is exactly the generated output, so nobody edited it by hand", () => {
    expect(readFileSync(resolve(ROOT, "fleet-versions.env"), "utf8")).toBe(renderEnv(matrix()));
  });
  it("keeps the four original keys and shell-sources cleanly", () => {
    const text = renderEnv(matrix());
    for (const key of ["NODE_VERSION=26.15.1", "NODE_MAJOR=26", "PNPM_VERSION=12.30.1", "TSX_VERSION=4.23.15"]) expect(text).toContain(key + "\n");
    const out = execFileSync("bash", ["-c", 'set -u; . "$1"; echo "$NODE_VERSION $PNPM_VERSION $TSX_VERSION"', "bash", resolve(ROOT, "fleet-versions.env")], { encoding: "utf8" });
    expect(out.trim()).toBe("26.15.1 12.30.1 4.23.15");
  });
});
