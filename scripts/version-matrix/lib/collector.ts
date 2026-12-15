import type { CompareMode, Finding, Pin, Severity } from "./types.ts";
import { compareParts, parseVersion } from "./version.ts";

export class Collector {
  readonly repo: string;
  readonly findings: Finding[] = [];
  private readonly pinMap = new Map<string, Pin>();

  constructor(repo: string) {
    this.repo = repo;
  }

  add(file: string, kind: string, found: string, expected: string, rule: string, severity: Severity = "fail"): void {
    const dup = this.findings.some((f) => f.file === file && f.kind === kind && f.found === found && f.expected === expected && f.rule === rule);
    if (dup) return;
    this.findings.push({ repo: this.repo, file, kind, found, expected, rule, severity });
  }

  /** Keeps the lowest value seen for one key, so a pin lowered anywhere in a file is seen. */
  pin(file: string, key: string, value: string): void {
    const id = file + "#" + key;
    const prev = this.pinMap.get(id);
    if (prev === undefined) {
      this.pinMap.set(id, { file, key, value });
      return;
    }
    const a = parseVersion(prev.value);
    const b = parseVersion(value);
    if (a !== null && b !== null && compareParts(b, a) < 0) this.pinMap.set(id, { file, key, value });
  }

  get pins(): Pin[] {
    return [...this.pinMap.values()];
  }

  /**
   * Compares a found version with the matrix value.
   * exact: must equal. floor: must be at or above. major: major must equal.
   * prefix: only the components both sides have are compared (image tags such as node:26).
   * Returns true when the pin is fine.
   */
  compare(file: string, key: string, found: string, expected: string, mode: CompareMode): boolean {
    const f = parseVersion(found);
    const e = parseVersion(expected);
    if (e === null) return true;
    if (f === null) {
      if (mode === "floor") return true;
      this.add(file, "unpinned", found, expected, mode + ":" + key);
      return false;
    }
    this.pin(file, key, found);
    let cmp: number;
    if (mode === "major") cmp = compareParts(f, e, 1);
    else if (mode === "prefix") cmp = compareParts(f, e, Math.min(f.length, e.length));
    else cmp = compareParts(f, e);
    if (cmp === 0) return true;
    if (cmp < 0) {
      this.add(file, "below-matrix", found, expected, mode + ":" + key);
      return false;
    }
    if (mode === "floor") return true;
    this.add(file, "above-matrix", found, expected, mode + ":" + key);
    return false;
  }
}
