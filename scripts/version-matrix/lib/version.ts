import semver from "semver";

/** Splits a dotted numeric version into integers. No pattern matching: every character is tested. */
export function parseVersion(input: string): number[] | null {
  let s = input.trim();
  if (s.startsWith("v") || s.startsWith("V")) s = s.slice(1);
  let end = s.length;
  for (let i = 0; i < s.length; i += 1) {
    const c = s[i];
    if (c === "-" || c === "+" || c === " ") {
      end = i;
      break;
    }
  }
  s = s.slice(0, end);
  if (s.length === 0) return null;
  const out: number[] = [];
  for (const part of s.split(".")) {
    if (part.length === 0) return null;
    for (const ch of part) {
      if (ch < "0" || ch > "9") return null;
    }
    out.push(Number(part));
  }
  return out;
}

export function compareParts(a: number[], b: number[], limit?: number): number {
  const n = limit ?? Math.max(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    const x = a[i] ?? 0;
    const y = b[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/** -1, 0 or 1, or null when either side is not a plain dotted version. */
export function compareVersions(a: string, b: string): number | null {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (pa === null || pb === null) return null;
  return compareParts(pa, pb);
}

export function majorOf(v: string): number | null {
  const p = parseVersion(v);
  return p === null ? null : (p[0] ?? null);
}

/** The lowest version a dependency range allows, or null when the spec is not a semver range. */
export function rangeFloor(spec: string): string | null {
  const trimmed = spec.trim();
  if (trimmed === "" || trimmed === "*") return null;
  const range = semver.validRange(trimmed);
  if (range === null) return null;
  try {
    const min = semver.minVersion(range);
    return min === null ? null : min.version;
  } catch {
    return null;
  }
}

function isDigit(ch: string): boolean {
  return ch >= "0" && ch <= "9";
}

/** True when the text is exactly 40 lowercase hex characters. */
export function isFullSha(text: string): boolean {
  if (text.length !== 40) return false;
  for (const ch of text) {
    const hex = isDigit(ch) || (ch >= "a" && ch <= "f");
    if (!hex) return false;
  }
  return true;
}

/** Reads a comparable version out of a bare version, an image reference or a tag comment. */
export function comparableVersion(value: string): string | null {
  let v = value.trim();
  const space = v.indexOf(" ");
  if (space >= 0) v = v.slice(0, space);
  const colon = v.lastIndexOf(":");
  if (colon >= 0) v = v.slice(colon + 1);
  const dash = v.indexOf("-");
  if (dash >= 0) v = v.slice(0, dash);
  return parseVersion(v) === null ? null : v;
}
