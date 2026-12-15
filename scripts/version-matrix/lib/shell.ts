/**
 * A small shell word scanner. It is not a regex and not a full shell parser: it splits a script into simple
 * commands (on newlines, ; & | ( ) and backticks), honours quotes, escapes, comments and here-documents,
 * and reports the tool each command starts with.
 */

const FORBIDDEN = new Set(["npm", "npx", "corepack"]);
const WRAPPERS = new Set(["sudo", "env", "exec", "command", "time", "nohup", "nice", "xargs", "builtin", "setsid", "stdbuf"]);
const KEYWORDS = new Set(["if", "then", "else", "elif", "do", "while", "until", "!", "{", "}"]);
const SHELLS = new Set(["bash", "sh", "zsh", "dash"]);

function isNameChar(ch: string): boolean {
  return (ch >= "a" && ch <= "z") || (ch >= "A" && ch <= "Z") || (ch >= "0" && ch <= "9") || ch === "_";
}

function isAssignment(token: string): boolean {
  const eq = token.indexOf("=");
  if (eq <= 0) return false;
  const first = token[0] ?? "";
  if (first >= "0" && first <= "9") return false;
  for (let i = 0; i < eq; i += 1) {
    if (!isNameChar(token[i] ?? "")) return false;
  }
  return true;
}

export function splitCommands(script: string): string[][] {
  const commands: string[][] = [];
  let tokens: string[] = [];
  let cur = "";
  let inToken = false;
  const pending: { delim: string; strip: boolean }[] = [];
  const n = script.length;
  let i = 0;
  const pushToken = (): void => {
    if (inToken) {
      tokens.push(cur);
      cur = "";
      inToken = false;
    }
  };
  const endCommand = (): void => {
    pushToken();
    if (tokens.length > 0) commands.push(tokens);
    tokens = [];
  };
  while (i < n) {
    const ch = script[i] ?? "";
    if (ch === "\\") {
      if (script[i + 1] === "\n") {
        i += 2;
        continue;
      }
      cur += script[i + 1] ?? "";
      inToken = true;
      i += 2;
      continue;
    }
    if (ch === "'") {
      const j = script.indexOf("'", i + 1);
      const end = j < 0 ? n : j;
      cur += script.slice(i + 1, end);
      inToken = true;
      i = end + 1;
      continue;
    }
    if (ch === '"') {
      i += 1;
      while (i < n && script[i] !== '"') {
        if (script[i] === "\\" && i + 1 < n) {
          cur += script[i + 1];
          i += 2;
          continue;
        }
        cur += script[i];
        i += 1;
      }
      i += 1;
      inToken = true;
      continue;
    }
    if (ch === "#" && !inToken) {
      while (i < n && script[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "$" && script[i + 1] === "{") {
      let depth = 0;
      while (i < n) {
        const c = script[i] ?? "";
        cur += c;
        i += 1;
        if (c === "{") depth += 1;
        if (c === "}") {
          depth -= 1;
          if (depth === 0) break;
        }
      }
      inToken = true;
      continue;
    }
    if (ch === "$" && script[i + 1] === "(") {
      endCommand();
      i += 2;
      continue;
    }
    if (ch === "<" && script[i + 1] === "<" && script[i + 2] !== "<") {
      pushToken();
      let j = i + 2;
      let strip = false;
      if (script[j] === "-") {
        strip = true;
        j += 1;
      }
      while (script[j] === " " || script[j] === "\t") j += 1;
      let delim = "";
      while (j < n) {
        const c = script[j] ?? "";
        if (c === " " || c === "\t" || c === "\n" || c === ";" || c === "&" || c === "|" || c === ")") break;
        if (c !== "'" && c !== '"') delim += c;
        j += 1;
      }
      if (delim !== "") pending.push({ delim, strip });
      i = j;
      continue;
    }
    if (ch === "\n") {
      endCommand();
      i += 1;
      while (pending.length > 0 && i <= n) {
        const hd = pending.shift();
        if (hd === undefined) break;
        while (i < n) {
          let e = script.indexOf("\n", i);
          if (e < 0) e = n;
          let line = script.slice(i, e);
          i = e + 1;
          if (hd.strip) {
            while (line.startsWith("\t")) line = line.slice(1);
          }
          if (line === hd.delim) break;
        }
      }
      continue;
    }
    if (ch === " " || ch === "\t" || ch === "\r") {
      pushToken();
      i += 1;
      continue;
    }
    if (ch === ";" || ch === "&" || ch === "|" || ch === "(" || ch === ")" || ch === "`") {
      endCommand();
      i += 1;
      continue;
    }
    cur += ch;
    inToken = true;
    i += 1;
  }
  endCommand();
  return commands;
}

function baseName(token: string): string {
  let b = token;
  const slash = b.lastIndexOf("/");
  if (slash >= 0) b = b.slice(slash + 1);
  if (b.endsWith(".cmd") || b.endsWith(".exe")) b = b.slice(0, b.length - 4);
  return b;
}

export interface ForbiddenUse {
  tool: string;
  command: string;
}

/** Every npm, npx or corepack invocation in a shell script text. */
export function forbiddenTools(script: string, depth = 0): ForbiddenUse[] {
  const hits: ForbiddenUse[] = [];
  for (const tokens of splitCommands(script)) {
    let idx = 0;
    let afterWrapper = false;
    while (idx < tokens.length) {
      const t = tokens[idx] ?? "";
      if (isAssignment(t) || KEYWORDS.has(t)) {
        idx += 1;
        continue;
      }
      if (WRAPPERS.has(baseName(t))) {
        afterWrapper = true;
        idx += 1;
        continue;
      }
      if (afterWrapper && t.startsWith("-")) {
        idx += 1;
        continue;
      }
      break;
    }
    const head = baseName(tokens[idx] ?? "");
    if (FORBIDDEN.has(head)) {
      hits.push({ tool: head, command: tokens.slice(idx).join(" ").slice(0, 120) });
      continue;
    }
    if (SHELLS.has(head) && depth < 3) {
      for (let k = idx + 1; k < tokens.length - 1; k += 1) {
        const f = tokens[k] ?? "";
        if (f.startsWith("-") && !f.startsWith("--") && f.includes("c")) {
          hits.push(...forbiddenTools(tokens[k + 1] ?? "", depth + 1));
          break;
        }
      }
    }
  }
  return hits;
}
