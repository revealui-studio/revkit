import { execFileSync } from "node:child_process";
import { closeSync, constants, fstatSync, openSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import type { Source } from "./types.ts";

/** Directory names that are never scanned. */
const SKIP_DIRS = new Set([".git", "node_modules", "__fixtures__"]);

function walk(root: string, rel: string, out: string[]): void {
  const dir = rel === "" ? root : join(root, rel);
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const e of entries) {
    const next = rel === "" ? e.name : rel + "/" + e.name;
    if (e.isDirectory()) {
      if (SKIP_DIRS.has(e.name)) continue;
      walk(root, next, out);
    } else if (e.isFile()) {
      out.push(next);
    }
  }
}

export function fsSource(root: string): Source {
  let cache: string[] | null = null;
  return {
    label: root,
    list() {
      if (cache === null) {
        const out: string[] = [];
        walk(root, "", out);
        out.sort();
        cache = out;
      }
      return cache;
    },
    read(path: string) {
      // Open once with O_NOFOLLOW and check the opened descriptor, so the file
      // that is checked is the file that is read (no check then use window, and
      // a symlink is never followed). O_NONBLOCK keeps a FIFO from blocking the
      // open; it has no effect on regular files.
      let fd: number | null = null;
      try {
        const full = join(root, path);
        fd = openSync(full, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
        if (!fstatSync(fd).isFile()) return null;
        return readFileSync(fd, "utf8");
      } catch {
        return null;
      } finally {
        if (fd !== null) {
          try {
            closeSync(fd);
          } catch {
            // Closing a read-only descriptor cannot change the result.
          }
        }
      }
    },
  };
}

function skipped(path: string): boolean {
  for (const part of path.split("/")) {
    if (SKIP_DIRS.has(part)) return true;
  }
  return false;
}

/** A git ref as a source. Uses git plumbing with argument arrays, no shell. */
export function gitSource(root: string, ref: string): Source {
  let cache: string[] | null = null;
  return {
    label: root + "@" + ref,
    list() {
      if (cache === null) {
        const raw = execFileSync("git", ["-C", root, "ls-tree", "-r", "--name-only", "-z", ref], {
          encoding: "utf8",
          maxBuffer: 256 * 1024 * 1024,
        });
        cache = raw.split("\0").filter((p) => p !== "" && !skipped(p)).sort();
      }
      return cache;
    },
    read(path: string) {
      try {
        return execFileSync("git", ["-C", root, "show", ref + ":" + path], {
          encoding: "utf8",
          maxBuffer: 64 * 1024 * 1024,
          stdio: ["ignore", "pipe", "ignore"],
        });
      } catch {
        return null;
      }
    },
  };
}

export function baseName(path: string): string {
  const slash = path.lastIndexOf("/");
  return slash < 0 ? path : path.slice(slash + 1);
}
