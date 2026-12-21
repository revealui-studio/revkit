import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const CHECK = join(dirname(fileURLToPath(import.meta.url)), "..", "check.ts");
const BS = String.fromCharCode(92);
const RETIRED = "$" + "1,499";

interface Run {
  status: number | null;
  stdout: string;
  stderr: string;
}

function runCheck(args: readonly string[]): Run {
  const r = spawnSync(process.execPath, [CHECK, ...args], { encoding: "utf8" });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

function git(cwd: string, args: readonly string[]): void {
  const r = spawnSync(
    "git",
    ["-c", "user.name=t", "-c", "user.email=t@invalid", "-c", "commit.gpgsign=false", ...args],
    { cwd, encoding: "utf8" },
  );
  if (r.status !== 0) throw new Error("git " + args.join(" ") + " failed: " + r.stderr);
}

function withTempDir(fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), "rf-pcl-cli-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("pricing-copy-lint CLI table escaping", () => {
  it("escapes backslashes before pipes so a cell cannot break out of the table", () => {
    withTempDir((dir) => {
      // Excerpt contains a backslash directly before a pipe, a lone backslash,
      // and a trailing backslash.
      const line = "Plan " + BS + "| deluxe | was " + RETIRED + " " + BS + " end " + BS;
      writeFileSync(join(dir, "offer.md"), line + "\n");
      const r = runCheck(["--root", dir, "--format", "table"]);
      expect(r.status).toBe(1);
      const row = r.stdout.split("\n").find((l) => l.startsWith("| offer.md:1 "));
      expect(row).toBeDefined();
      const excerptCell =
        "Plan " + BS + BS + BS + "| deluxe " + BS + "| was " + RETIRED + " " + BS + BS + " end " + BS + BS;
      expect(row).toContain("| " + excerptCell + " |");
      // Every pipe that is not an escaped pipe is a column separator: exactly 5.
      const separators = (row ?? "").split("").filter((ch, i, all) => {
        if (ch !== "|") return false;
        let backslashes = 0;
        for (let j = i - 1; j >= 0 && all[j] === BS; j--) backslashes++;
        return backslashes % 2 === 0;
      }).length;
      expect(separators).toBe(5);
    });
  });

  it("still escapes a plain pipe in a table cell", () => {
    withTempDir((dir) => {
      writeFileSync(join(dir, "offer.md"), "| tier | was " + RETIRED + " |\n");
      const r = runCheck(["--root", dir, "--format", "table"]);
      expect(r.status).toBe(1);
      expect(r.stdout).toContain(BS + "| tier " + BS + "| was " + RETIRED + " " + BS + "|");
    });
  });
});

describe("pricing-copy-lint CLI file reads", () => {
  it("full tree: flags a normal file and skips missing-target symlinks, symlinks, oversized files and unreadable files", () => {
    withTempDir((dir) => {
      writeFileSync(join(dir, "offer.md"), "was " + RETIRED + "\n");
      symlinkSync(join(dir, "offer.md"), join(dir, "linked.md"));
      symlinkSync(join(dir, "does-not-exist.md"), join(dir, "dangling.md"));
      writeFileSync(join(dir, "big.md"), "was " + RETIRED + "\n" + "x".repeat(2 * 1024 * 1024 + 1));
      writeFileSync(join(dir, "secret.md"), "was " + RETIRED + "\n");
      chmodSync(join(dir, "secret.md"), 0o000);
      mkdirSync(join(dir, "dir.md"));
      try {
        const r = runCheck(["--root", dir, "--format", "json"]);
        expect(r.stderr).toBe("");
        expect(r.status).toBe(1);
        const out = JSON.parse(r.stdout) as { findings: { file: string }[] };
        expect([...new Set(out.findings.map((f) => f.file))]).toEqual(["offer.md"]);
      } finally {
        chmodSync(join(dir, "secret.md"), 0o644);
      }
    });
  });

  it("diff mode: skips a staged file that is missing from the working tree", () => {
    withTempDir((dir) => {
      git(dir, ["init", "-q"]);
      writeFileSync(join(dir, "README.md"), "hello\n");
      git(dir, ["add", "README.md"]);
      git(dir, ["commit", "-q", "-m", "base"]);
      writeFileSync(join(dir, "gone.md"), "was " + RETIRED + "\n");
      writeFileSync(join(dir, "kept.md"), "was " + RETIRED + "\n");
      git(dir, ["add", "gone.md", "kept.md"]);
      rmSync(join(dir, "gone.md"));
      const r = runCheck(["--root", dir, "--staged", "--format", "json"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(1);
      const out = JSON.parse(r.stdout) as { findings: { file: string }[] };
      expect([...new Set(out.findings.map((f) => f.file))]).toEqual(["kept.md"]);
    });
  });

  it("diff mode: skips a staged file replaced by a directory and a symlinked staged file", () => {
    withTempDir((dir) => {
      git(dir, ["init", "-q"]);
      writeFileSync(join(dir, "README.md"), "hello\n");
      git(dir, ["add", "README.md"]);
      git(dir, ["commit", "-q", "-m", "base"]);
      writeFileSync(join(dir, "swap.md"), "was " + RETIRED + "\n");
      writeFileSync(join(dir, "link.md"), "was " + RETIRED + "\n");
      writeFileSync(join(dir, "kept.md"), "was " + RETIRED + "\n");
      git(dir, ["add", "swap.md", "link.md", "kept.md"]);
      rmSync(join(dir, "swap.md"));
      mkdirSync(join(dir, "swap.md"));
      rmSync(join(dir, "link.md"));
      symlinkSync(join(dir, "kept.md"), join(dir, "link.md"));
      const r = runCheck(["--root", dir, "--staged", "--format", "json"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(1);
      const out = JSON.parse(r.stdout) as { findings: { file: string }[] };
      expect([...new Set(out.findings.map((f) => f.file))]).toEqual(["kept.md"]);
    });
  });

  it("facts mode: a missing facts file still exits 2 with the not found error", () => {
    withTempDir((dir) => {
      const r = runCheck(["--root", dir, "--facts", join(dir, "missing-facts.yaml")]);
      expect(r.status).toBe(2);
      expect(r.stderr).toContain("facts file not found");
    });
  });
});
