/**
 * A lexer for the Nix language: comments, strings (plain and indented, with their ${ } parts skipped),
 * numbers, identifiers and punctuation. Reading whole tokens means a pin inside a comment or a string
 * is never mistaken for a pin in code, which a line search cannot promise. No pattern matching is used.
 *
 * Why a lexer and not a tree-sitter grammar: the only maintained Nix grammar on the registry builds native code
 * at install time, and the one ready-made wasm build drags in a large unrelated dependency tree.
 * Where the nix tool exists, CI can still run nix eval; this stays dependency free.
 */

export interface NixToken {
  type: "ident" | "string" | "number" | "punct";
  value: string;
}

function isIdentStart(ch: string): boolean {
  return (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || ch === "_";
}

function isIdentChar(ch: string): boolean {
  return isIdentStart(ch) || (ch >= "0" && ch <= "9") || ch === "'" || ch === "-";
}

function isDigit(ch: string): boolean {
  return ch >= "0" && ch <= "9";
}

function skipInterpolation(text: string, start: number): number {
  let i = start + 2;
  let depth = 1;
  while (i < text.length && depth > 0) {
    const c = text[i] ?? "";
    if (c === '"') {
      i = lexPlain(text, i)[1];
      continue;
    }
    if (c === "'" && text[i + 1] === "'") {
      i = lexIndented(text, i)[1];
      continue;
    }
    if (c === "{") depth += 1;
    if (c === "}") depth -= 1;
    i += 1;
  }
  return i;
}

function lexPlain(text: string, start: number): [string, number] {
  let i = start + 1;
  let out = "";
  while (i < text.length) {
    const c = text[i] ?? "";
    if (c === "\\") {
      out += text[i + 1] ?? "";
      i += 2;
      continue;
    }
    if (c === '"') return [out, i + 1];
    if (c === "$" && text[i + 1] === "{") {
      i = skipInterpolation(text, i);
      continue;
    }
    out += c;
    i += 1;
  }
  return [out, i];
}

function lexIndented(text: string, start: number): [string, number] {
  let i = start + 2;
  let out = "";
  while (i < text.length) {
    if (text.startsWith("'''", i)) {
      out += "''";
      i += 3;
      continue;
    }
    if (text.startsWith("''$", i)) {
      out += "$";
      i += 3;
      continue;
    }
    if (text.startsWith("''\\", i)) {
      out += text[i + 3] ?? "";
      i += 4;
      continue;
    }
    if (text.startsWith("''", i)) return [out, i + 2];
    const c = text[i] ?? "";
    if (c === "$" && text[i + 1] === "{") {
      i = skipInterpolation(text, i);
      continue;
    }
    out += c;
    i += 1;
  }
  return [out, i];
}

const TWO_CHAR = new Set(["==", "!=", "//", "++", "->", "&&", "||", "<=", ">="]);

export function lexNix(text: string): NixToken[] {
  const tokens: NixToken[] = [];
  const n = text.length;
  let i = 0;
  while (i < n) {
    const ch = text[i] ?? "";
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      i += 1;
      continue;
    }
    if (ch === "#") {
      while (i < n && text[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && text[i + 1] === "*") {
      const e = text.indexOf("*/", i + 2);
      i = e < 0 ? n : e + 2;
      continue;
    }
    if (ch === '"') {
      const [value, next] = lexPlain(text, i);
      tokens.push({ type: "string", value });
      i = next;
      continue;
    }
    if (ch === "'" && text[i + 1] === "'") {
      const [value, next] = lexIndented(text, i);
      tokens.push({ type: "string", value });
      i = next;
      continue;
    }
    if (isIdentStart(ch)) {
      let j = i + 1;
      while (j < n && isIdentChar(text[j] ?? "")) j += 1;
      tokens.push({ type: "ident", value: text.slice(i, j) });
      i = j;
      continue;
    }
    if (isDigit(ch)) {
      let j = i + 1;
      while (j < n && (isDigit(text[j] ?? "") || text[j] === ".")) j += 1;
      tokens.push({ type: "number", value: text.slice(i, j) });
      i = j;
      continue;
    }
    const two = text.slice(i, i + 2);
    if (TWO_CHAR.has(two) || two === "${") {
      tokens.push({ type: "punct", value: two });
      i += 2;
      continue;
    }
    tokens.push({ type: "punct", value: ch });
    i += 1;
  }
  return tokens;
}

export interface FlakePins {
  nodeAttrs: string[];
  pnpmAttrs: string[];
  unversionedPnpm: boolean;
  nodeVersionAsserts: string[];
}

/** The part of an attribute such as nodejs_26 or pnpm_12 after the last underscore, when it is all digits. */
function attrMajor(ident: string, prefix: string): string | null {
  const us = ident.lastIndexOf("_");
  if (us < 0) return null;
  const head = ident.slice(0, us);
  if (head !== prefix && head !== prefix + "-slim") return null;
  const digits = ident.slice(us + 1);
  if (digits === "") return null;
  for (const ch of digits) {
    if (!isDigit(ch)) return null;
  }
  return digits;
}

export function scanFlake(text: string): FlakePins {
  const t = lexNix(text);
  const out: FlakePins = { nodeAttrs: [], pnpmAttrs: [], unversionedPnpm: false, nodeVersionAsserts: [] };
  for (let i = 0; i < t.length; i += 1) {
    const tok = t[i];
    if (tok === undefined || tok.type !== "ident") continue;
    const node = attrMajor(tok.value, "nodejs");
    if (node !== null) out.nodeAttrs.push(node);
    const pnpm = attrMajor(tok.value, "pnpm");
    if (pnpm !== null) out.pnpmAttrs.push(pnpm);
    const prev = t[i - 1];
    if (tok.value === "pnpm" && prev !== undefined && prev.type === "punct" && prev.value === ".") out.unversionedPnpm = true;
    if (tok.value === "version" && prev !== undefined && prev.value === ".") {
      const owner = t[i - 2];
      const op = t[i + 1];
      const lit = t[i + 2];
      if (owner !== undefined && owner.type === "ident" && owner.value.startsWith("nodejs") && op !== undefined && op.value === "==" && lit !== undefined && lit.type === "string") {
        out.nodeVersionAsserts.push(lit.value);
      }
    }
  }
  return out;
}
