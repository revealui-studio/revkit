/** Parses JSON with comments and trailing commas (devcontainer.json) with a character scanner, then JSON.parse. */
export function parseJsonc(text: string): unknown {
  let noComments = "";
  let inString = false;
  const n = text.length;
  let i = 0;
  while (i < n) {
    const ch = text[i] ?? "";
    if (inString) {
      noComments += ch;
      if (ch === "\\") {
        noComments += text[i + 1] ?? "";
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      noComments += ch;
      i += 1;
      continue;
    }
    if (ch === "/" && text[i + 1] === "/") {
      while (i < n && text[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "/" && text[i + 1] === "*") {
      const e = text.indexOf("*/", i + 2);
      i = e < 0 ? n : e + 2;
      continue;
    }
    noComments += ch;
    i += 1;
  }
  let out = "";
  inString = false;
  const m = noComments.length;
  for (let k = 0; k < m; k += 1) {
    const ch = noComments[k] ?? "";
    if (inString) {
      out += ch;
      if (ch === "\\") {
        out += noComments[k + 1] ?? "";
        k += 1;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      continue;
    }
    if (ch === ",") {
      let j = k + 1;
      while (j < m && (noComments[j] === " " || noComments[j] === "\n" || noComments[j] === "\t" || noComments[j] === "\r")) j += 1;
      if (noComments[j] === "}" || noComments[j] === "]") continue;
    }
    out += ch;
  }
  return JSON.parse(out);
}
