import { Collector } from "./collector.ts";
import {
  checkCompose,
  checkDependabot,
  checkDocker,
  checkFlake,
  checkLockfile,
  checkPackageJson,
  checkShell,
  checkVersionFiles,
  checkWorkflows,
  checkWorkspace,
} from "./extractors.ts";
import { checkGenerated, checkLockIntact, checkSecondMatrix } from "./lock.ts";
import type { Matrix } from "./matrix.ts";
import type { Finding, Pin, Source } from "./types.ts";

export interface CheckResult {
  findings: Finding[];
  pins: Pin[];
}

const EXTRACTORS: [string, (src: Source, m: Matrix, c: Collector) => void][] = [
  ["package.json", checkPackageJson],
  ["workflows", checkWorkflows],
  ["pnpm-workspace.yaml", checkWorkspace],
  ["dependabot", checkDependabot],
  ["pnpm-lock.yaml", checkLockfile],
  ["version files", checkVersionFiles],
  ["Dockerfile", checkDocker],
  ["compose and devcontainer", checkCompose],
  ["shell", checkShell],
  ["flake.nix", checkFlake],
];

export interface CheckOptions {
  /** This tree is the matrix repo itself: the matrix file in it is the one being enforced. */
  canonical?: boolean;
  /** Every generated file in the lock registry must exist. */
  requireGenerated?: boolean;
}

export function checkSource(src: Source, m: Matrix, repo: string, opts: CheckOptions = {}): CheckResult {
  const canonical = opts.canonical === true;
  const c = new Collector(repo);
  for (const [name, fn] of EXTRACTORS) {
    try {
      fn(src, m, c);
    } catch (e) {
      c.add(name, "extractor-error", e instanceof Error ? e.message : String(e), "extractor completes", "internal", "warn");
    }
  }
  const lockSteps: [string, () => void][] = [
    ["single matrix", () => checkSecondMatrix(src, m, c, canonical)],
    ["generated files", () => checkGenerated(src, m, c, canonical || opts.requireGenerated === true)],
  ];
  if (canonical) lockSteps.push(["lock", () => checkLockIntact(src, m, c)]);
  for (const [name, fn] of lockSteps) {
    try {
      fn();
    } catch (e) {
      c.add(name, "extractor-error", e instanceof Error ? e.message : String(e), "extractor completes", "internal", "warn");
    }
  }
  return { findings: c.findings, pins: c.pins };
}
