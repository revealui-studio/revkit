import type { Collector } from "./collector.ts";
import type { Matrix } from "./matrix.ts";
import { parseVersion } from "./version.ts";

export interface ImageRef {
  name: string;
  tag: string | null;
}

export function parseImage(ref: string): ImageRef | null {
  let r = ref.trim();
  if (r === "" || r.includes("$")) return null;
  const at = r.indexOf("@");
  if (at >= 0) r = r.slice(0, at);
  const slash = r.lastIndexOf("/");
  const last = slash >= 0 ? r.slice(slash + 1) : r;
  const colon = last.indexOf(":");
  if (colon < 0) return { name: last, tag: null };
  return { name: last.slice(0, colon), tag: last.slice(colon + 1) };
}

/** The version a tag starts with: 26-alpine gives 26, 1.26.12-alpine gives 1.26.12, pg16 gives 16. */
function tagVersion(name: string, tag: string): string | null {
  const parts = tag.split("-");
  let first = parts[0] ?? "";
  if (name === "typescript-node") {
    const lead = parseVersion(first);
    const second = parts[1] ?? "";
    if (lead !== null && (lead[0] ?? 99) <= 5 && parseVersion(second) !== null) first = second;
  }
  if (name === "pgvector" && first.startsWith("pg")) first = first.slice(2);
  return parseVersion(first) === null ? null : first;
}

/** Checks a container image reference for node, go, rust and postgres against the matrix. */
export function checkImage(c: Collector, m: Matrix, file: string, key: string, ref: string): void {
  const img = parseImage(ref);
  if (img === null) return;
  const wanted = img.name === "typescript-node" ? "node" : img.name === "pgvector" ? "postgres" : img.name;
  let expected: string | null = null;
  let mode: "prefix" | "major" = "prefix";
  if (wanted === "node") expected = m.node;
  else if (wanted === "golang") expected = m.go;
  else if (wanted === "rust") expected = m.rust;
  else if (wanted === "postgres") {
    expected = String(m.postgresMajor);
    mode = "major";
  }
  if (expected === null) return;
  if (img.tag === null) {
    c.add(file, "unpinned", ref, expected, "image:" + key);
    return;
  }
  const v = tagVersion(img.name, img.tag);
  if (v === null) {
    c.add(file, "unpinned", ref, expected, "image:" + key);
    return;
  }
  c.compare(file, "image:" + key, v, expected, mode);
}
