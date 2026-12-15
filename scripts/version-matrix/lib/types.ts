export type Severity = "fail" | "warn";

export interface Finding {
  repo: string;
  file: string;
  kind: string;
  found: string;
  expected: string;
  rule: string;
  severity: Severity;
}

export interface Pin {
  file: string;
  key: string;
  value: string;
}

/** A read-only view of a repo tree: a directory on disk or a git ref. */
export interface Source {
  label: string;
  list(): string[];
  read(path: string): string | null;
}

export type CompareMode = "exact" | "floor" | "major" | "prefix";
