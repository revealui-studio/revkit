import type { Finding, Source } from "./types.ts";
import { majorOf } from "./version.ts";

export const EXEMPTION_FILE = ".revealui/version-matrix.local.json";

const NEVER_EXEMPT = new Set(["downgrade", "matrix-lowered", "npm-use", "npm-lockfile", "second-matrix", "generated-drift", "lock-broken", "lock-weakened", "check-removed"]);

function isDigit(ch: string): boolean {
  return ch >= "0" && ch <= "9";
}

/** True for a calendar date written as YYYY-MM-DD. */
export function isIsoDate(s: string): boolean {
  if (s.length !== 10 || s[4] !== "-" || s[7] !== "-") return false;
  for (let i = 0; i < 10; i += 1) {
    if (i === 4 || i === 7) continue;
    if (!isDigit(s[i] ?? "")) return false;
  }
  const month = Number(s.slice(5, 7));
  const day = Number(s.slice(8, 10));
  return month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

function lowerMajor(f: Finding): boolean {
  const a = majorOf(f.found);
  const b = majorOf(f.expected);
  return a !== null && b !== null && a < b;
}

interface Exemption {
  file: string;
  kind?: string;
  reason: string;
  expires: string;
}

/** Removes findings covered by a valid, unexpired exemption. Invalid or expired entries become findings. */
export function applyExemptions(findings: Finding[], src: Source, repo: string, today: string): Finding[] {
  const text = src.read(EXEMPTION_FILE);
  if (text === null) return findings;
  const out: Finding[] = [];
  const invalid = (found: string, expected: string): void => {
    out.push({ repo, file: EXEMPTION_FILE, kind: "exemption-invalid", found, expected, rule: "policy:exemptions", severity: "fail" });
  };
  let list: Exemption[] = [];
  try {
    const parsed: unknown = JSON.parse(text);
    const raw = typeof parsed === "object" && parsed !== null ? (parsed as { exemptions?: unknown }).exemptions : undefined;
    if (Array.isArray(raw)) list = raw as Exemption[];
  } catch {
    invalid("invalid JSON", "valid JSON");
    return [...findings, ...out];
  }
  const live: Exemption[] = [];
  for (const ex of list) {
    const label = String(ex.file) + (ex.kind === undefined ? "" : ":" + ex.kind);
    if (typeof ex.file !== "string" || typeof ex.reason !== "string" || ex.reason.trim() === "") {
      invalid(label, "file and a non-empty reason");
      continue;
    }
    if (typeof ex.expires !== "string" || !isIsoDate(ex.expires)) {
      invalid(label, "expires as YYYY-MM-DD");
      continue;
    }
    if (ex.expires < today) {
      invalid(label + " expired " + ex.expires, "an unexpired exemption (no permanent exemptions)");
      continue;
    }
    live.push(ex);
  }
  const kept: Finding[] = [];
  const refused = new Set<number>();
  for (const f of findings) {
    const idx = live.findIndex((ex) => ex.file === f.file && (ex.kind === undefined || ex.kind === f.kind));
    if (idx < 0) {
      kept.push(f);
      continue;
    }
    if (NEVER_EXEMPT.has(f.kind) || lowerMajor(f)) {
      refused.add(idx);
      kept.push(f);
      continue;
    }
  }
  for (const idx of refused) {
    const ex = live[idx];
    if (ex !== undefined) invalid(ex.file + (ex.kind === undefined ? "" : ":" + ex.kind), "exemptions never cover a lower major, a downgrade or npm use");
  }
  return [...kept, ...out];
}
