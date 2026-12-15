import type { Matrix } from "./matrix.ts";

function obj(v: unknown): Record<string, unknown> {
  return typeof v === "object" && v !== null ? (v as Record<string, unknown>) : {};
}

function tool(m: Matrix, name: string): string {
  const t = m.tools.get(name);
  if (t === undefined) throw new Error("matrix: tool " + name + " is missing");
  return t.target;
}

/** The generated fleet-versions.env text. Nobody edits the file by hand. */
export function renderEnv(m: Matrix): string {
  const gitleaks = obj(obj(m.raw.ci_tools).gitleaks).target;
  if (typeof gitleaks !== "string") throw new Error("matrix: ci_tools.gitleaks.target is missing");
  const lines = [
    "# fleet-versions.env - GENERATED from .revealui/version-matrix.json. Do not edit by hand.",
    "# Regenerate: node scripts/version-matrix/generate-env.ts --write",
    "# Verify:     node scripts/version-matrix/generate-env.ts --check",
    "# Shell-sourceable KEY=value for shell and nix users. The JSON file is the source of truth.",
    "NODE_VERSION=" + m.node,
    "NODE_MAJOR=" + String(m.nodeMajor),
    "PNPM_VERSION=" + m.pnpm,
    "TSX_VERSION=" + tool(m, "tsx"),
    "PNPM_MAJOR=" + m.pnpm.split(".")[0],
    "TYPESCRIPT_VERSION=" + tool(m, "typescript"),
    "GO_VERSION=" + m.go,
    "RUST_VERSION=" + m.rust,
    "POSTGRES_MAJOR=" + String(m.postgresMajor),
    "GITLEAKS_VERSION=" + gitleaks,
    "VERCEL_VERSION=" + tool(m, "vercel"),
    "",
  ];
  return lines.join("\n");
}

/** The generated gitleaks pin file (scripts/ci/tool-versions.env in repos that source it). Same KEY="value" shape the old hand written files used. */
export function renderGitleaksEnv(m: Matrix): string {
  const g = obj(obj(m.raw.ci_tools).gitleaks);
  const sha = g.sha256_linux_x64;
  if (typeof g.target !== "string" || typeof sha !== "string") throw new Error("matrix: ci_tools.gitleaks target and sha256_linux_x64 are required");
  return [
    "# tool-versions.env - GENERATED from the RevealFleet version matrix (revealui-studio/revkit .revealui/version-matrix.json). Do not edit by hand.",
    "# Regenerate with: node <revkit clone>/scripts/version-matrix/generate-env.ts --profile gitleaks-tool-versions --out scripts/ci/tool-versions.env",
    "GITLEAKS_VERSION=\"" + g.target + "\"",
    "GITLEAKS_SHA256=\"" + sha + "\"",
    "",
  ].join("\n");
}
