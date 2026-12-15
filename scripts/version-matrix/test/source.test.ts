import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { fsSource } from "../lib/source.ts";

const root = mkdtempSync(join(tmpdir(), "vm-source-"));
writeFileSync(join(root, "real.txt"), "hello\n");
mkdirSync(join(root, "dir"));
writeFileSync(join(root, "dir", "inside.txt"), "inside\n");
symlinkSync(join(root, "real.txt"), join(root, "link.txt"));
symlinkSync(join(root, "dir"), join(root, "dirlink"));
symlinkSync(join(root, "missing.txt"), join(root, "dangling.txt"));

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

describe("fsSource().read", () => {
  const src = fsSource(root);

  it("reads a regular file", () => {
    expect(src.read("real.txt")).toBe("hello\n");
  });

  it("returns null for a symlink to a file instead of following it", () => {
    expect(src.read("link.txt")).toBeNull();
  });

  it("returns null for a symlink to a directory", () => {
    expect(src.read("dirlink")).toBeNull();
  });

  it("returns null for a dangling symlink", () => {
    expect(src.read("dangling.txt")).toBeNull();
  });

  it("returns null for a directory", () => {
    expect(src.read("dir")).toBeNull();
  });

  it("returns null for a missing path", () => {
    expect(src.read("missing.txt")).toBeNull();
  });

  it("returns null when a path component is not a directory", () => {
    expect(src.read("real.txt/child")).toBeNull();
  });
});
