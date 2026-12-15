import { describe, expect, it } from "vitest";
import { lexNix, scanFlake } from "../lib/nix.ts";

const FLAKE = [
  "{",
  "  outputs = { nixpkgs, ... }: let",
  "    pkgs = nixpkgs;",
  "    # nodejs_22 was the old pin",
  '    nodejs = assert pkgs.lib.assertMsg (pkgs.nodejs_26.version == "26.13.1")',
  '      "Update the reviewed Node pin together with nixpkgs"; pkgs.nodejs_26;',
  "    pnpmPackage = pkgs.pnpm_10.override { nodejs-slim = nodejs; };",
  "    shell = ''",
  '      if [ "$(node --version)" != "v26.13.1" ]; then echo nodejs_20 pnpm_9; fi',
  "      echo \"\${nodejs}\"",
  "    '';",
  "  in { };",
  "}",
].join("\n");

describe("nix lexer and flake pins", () => {
  it("ignores comments and string bodies", () => {
    const pins = scanFlake(FLAKE);
    expect(pins.nodeAttrs).toEqual(["26", "26"]);
    expect(pins.pnpmAttrs).toEqual(["10"]);
    expect(pins.nodeVersionAsserts).toEqual(["26.13.1"]);
  });
  it("flags an unversioned pnpm attribute", () => {
    expect(scanFlake("{ x = pkgs.nodePackages.pnpm; }").unversionedPnpm).toBe(true);
    expect(scanFlake("{ pnpm = 1; y = pnpm; }").unversionedPnpm).toBe(false);
  });
  it("lexes indented strings with escapes and interpolation", () => {
    const toks = lexNix("a = ''x ''${y} '''' b''; c = \"d \${e \"f\"} g\";");
    expect(toks.filter((t) => t.type === "string").length).toBe(2);
  });
});
