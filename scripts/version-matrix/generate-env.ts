import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { renderProfile } from "./lib/lock.ts";
import { loadMatrix } from "./lib/matrix.ts";

const USAGE = "usage: node scripts/version-matrix/generate-env.ts [--profile fleet-env|gitleaks-tool-versions] [--out FILE] [--write | --check]";
const here = dirname(fileURLToPath(import.meta.url));
const matrixPath = resolve(here, "../../.revealui/version-matrix.json");

function main(argv: string[]): number {
  let profile = "fleet-env";
  let out = "";
  let mode = "";
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i] ?? "";
    if (a === "--profile") profile = argv[++i] ?? "";
    else if (a === "--out") out = argv[++i] ?? "";
    else if (a === "--write" || a === "--check") mode = a;
    else {
      process.stderr.write(USAGE + "\n");
      return 2;
    }
  }
  const text = renderProfile(loadMatrix(matrixPath), profile);
  if (text === null) {
    process.stderr.write("unknown profile " + profile + "\n" + USAGE + "\n");
    return 2;
  }
  const target = out === "" ? resolve(here, "../../fleet-versions.env") : resolve(out);
  if (mode === "") {
    process.stdout.write(text);
    return 0;
  }
  if (mode === "--write") {
    writeFileSync(target, text);
    process.stdout.write("wrote " + target + "\n");
    return 0;
  }
  let current = "";
  try {
    current = readFileSync(target, "utf8");
  } catch {
    current = "";
  }
  if (current !== text) {
    process.stderr.write(target + " differs from the generated file (" + profile + "); regenerate it with --write\n");
    return 1;
  }
  process.stdout.write(target + " matches the matrix\n");
  return 0;
}

process.exitCode = main(process.argv.slice(2));
