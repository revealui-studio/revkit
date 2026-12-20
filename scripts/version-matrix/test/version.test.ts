import { describe, expect, it } from "vitest";
import { compareVersions, comparableVersion, isFullSha, majorOf, parseVersion, rangeFloor } from "../lib/version.ts";

describe("version helpers", () => {
  it("parses dotted versions and rejects everything else", () => {
    expect(parseVersion("26.15.1")).toEqual([26, 15, 1]);
    expect(parseVersion("v7.0.1")).toEqual([7, 0, 1]);
    expect(parseVersion("1.2.3-beta.1")).toEqual([1, 2, 3]);
    expect(parseVersion("lts/*")).toBeNull();
    expect(parseVersion("latest")).toBeNull();
    expect(parseVersion("")).toBeNull();
    expect(parseVersion("1..2")).toBeNull();
  });
  it("compares numerically, not as text", () => {
    expect(compareVersions("1.100.1", "1.95")).toBe(1);
    expect(compareVersions("26.14.0", "26.15.1")).toBe(-1);
    expect(compareVersions("12.30.0", "12.30")).toBe(0);
    expect(compareVersions("12.30.1", "12.30.0")).toBe(1);
    expect(compareVersions("x", "1")).toBeNull();
    expect(majorOf("12.30.1")).toBe(12);
  });
  it("reads range floors with semver", () => {
    expect(rangeFloor(">=26.15.1")).toBe("26.15.1");
    expect(rangeFloor("^7.0.2")).toBe("7.0.2");
    expect(rangeFloor("~4.23.0")).toBe("4.23.0");
    expect(rangeFloor("workspace:*")).toBeNull();
    expect(rangeFloor("catalog:")).toBeNull();
    expect(rangeFloor("*")).toBeNull();
  });
  it("recognises a full sha by length and hex membership", () => {
    expect(isFullSha("3d3c42e5aac5ba805825da76410c181273ba90b1")).toBe(true);
    expect(isFullSha("3d3c42e5")).toBe(false);
    expect(isFullSha("ZZ3c42e5aac5ba805825da76410c181273ba90b1")).toBe(false);
    expect(isFullSha("3D3C42E5AAC5BA805825DA76410C181273BA90B1")).toBe(false);
  });
  it("reads a comparable version out of images and tag comments", () => {
    expect(comparableVersion("node:26-alpine")).toBe("26");
    expect(comparableVersion("golang:1.26.12-alpine")).toBe("1.26.12");
    expect(comparableVersion("v7.0.1")).toBe("v7.0.1");
    expect(comparableVersion("stable (input toolchain)")).toBeNull();
  });
});
