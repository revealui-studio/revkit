#!/usr/bin/env python3
"""Data helpers for the central private leak scan workflow.

Every input here is untrusted data from a pull request tree or an API
response. Nothing from the tree is executed. Output that can reach a
public log or a check run is escaped and length-capped.

Subcommands:
  tree-check  --root DIR --out FILE
      List files that cannot be scanned as text: archives, and files with
      NUL bytes whose extension is not an allowed media type. Writes a JSON
      list of {"path", "reason"}. Exit 0 if none, 1 if any, 2 on error.
  names-list  --root DIR --out FILE
      Write every file and directory path (relative, one per line) so the
      scanner can match path names against the patterns. Names with control
      characters are left out; the scanner refuses those trees anyway.
  rate-entries --caches-json FILE --repo OWNER/NAME --ref REF
      Turn a cache listing into "epoch pr sha" lines (one per admission).
  summarize   --status-dir DIR --repo OWNER/NAME --pr N --sha SHA --out-dir DIR
      Build the check conclusion, title and a path-only summary.
  log-scan    [--token-only] FILE...
      Fail (exit 1) if a file holds the synthetic canary token, a full
      40-hex id, a line starting a workflow command, or a private-hit line
      that is not exactly a bare path. --token-only checks the token only
      (for raw scanner output, which holds paths).
"""

import argparse
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone

CHECK_NAME = "Central private leak scan"
MAX_LIST = 100
MAX_SUMMARY = 60000
# Assembled so this file does not contain the synthetic token literally.
CANARY_TOKEN = "CANARY" + "-LEAK-" + "0001"

ARCHIVE_SUFFIXES = (
    ".tar", ".tgz", ".tar.gz", ".gz", ".zip", ".7z", ".rar", ".xz", ".bz2",
    ".zst", ".lz4", ".tbz", ".tbz2", ".txz", ".jar", ".war", ".whl", ".apk",
)
MEDIA_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".ico", ".woff",
    ".woff2", ".ttf", ".otf",
)
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
REPO_RE = re.compile(r"^[a-z0-9-]+/[a-z0-9._-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PR_RE = re.compile(r"^[1-9][0-9]{0,8}$")
SAFE_CHARS = re.compile(r"[A-Za-z0-9._/+@=,~ -]")


def fail(msg, code=2):
    print("[central-leak-scan] error: " + msg, file=sys.stderr)
    sys.exit(code)


def safe_path(text, limit=200):
    """Escape a path for a public log or check summary."""
    out = []
    data = text.encode("utf-8", "surrogateescape")
    for b in data[: limit * 4]:
        ch = chr(b)
        if b < 0x80 and SAFE_CHARS.fullmatch(ch):
            out.append(ch)
        else:
            out.append("\\x%02x" % b)
    result = "".join(out)
    cut = len(result) > limit
    result = result[:limit]
    if result.startswith("::"):
        result = "\\:\\:" + result[2:]
    return result + ("..." if cut else "")


def walk_files(root):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            yield os.path.join(dirpath, name)


def cmd_tree_check(args):
    root = os.path.realpath(args.root)
    if not os.path.isdir(root):
        fail("tree root is not a directory")
    found = []
    for path in walk_files(root):
        rel = os.path.relpath(path, root)
        if CONTROL_RE.search(rel):
            continue
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            found.append({"path": rel, "reason": "not a regular file"})
            continue
        lower = rel.lower()
        if lower.endswith(ARCHIVE_SUFFIXES):
            found.append({"path": rel, "reason": "archive"})
            continue
        if lower.endswith(MEDIA_SUFFIXES):
            continue
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(1 << 20)
                if not chunk:
                    break
                if b"\x00" in chunk:
                    found.append({"path": rel, "reason": "binary"})
                    break
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(found, fh)
    return 1 if found else 0


def cmd_names_list(args):
    root = os.path.realpath(args.root)
    if not os.path.isdir(root):
        fail("tree root is not a directory")
    names = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in dirnames + sorted(filenames):
            rel = os.path.relpath(os.path.join(dirpath, name), root)
            if CONTROL_RE.search(rel):
                continue
            names.append(rel)
    with open(args.out, "w", encoding="utf-8", errors="surrogateescape") as fh:
        for rel in names:
            fh.write(rel + "\n")
    return 0


def cmd_rate_entries(args):
    repo = args.repo
    if not REPO_RE.match(repo) or ".." in repo:
        fail("bad repo")
    owner, name = repo.split("/")
    key_re = re.compile(
        r"^central-leak-scan-rl-v1/" + re.escape(owner) + "/" + re.escape(name)
        + r"/pr([1-9][0-9]{0,8})/([0-9a-f]{40})/[0-9]+-[0-9]+$"
    )
    try:
        with open(args.caches_json, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        fail("cache listing is not valid JSON")
    items = data.get("actions_caches") if isinstance(data, dict) else data
    if not isinstance(items, list):
        fail("cache listing has no entries list")
    for item in items:
        if not isinstance(item, dict):
            continue
        # Only entries written by runs on the trusted branch count. Entries
        # from pull request refs can be created by anyone who opens a PR.
        if item.get("ref") != args.ref:
            continue
        m = key_re.match(str(item.get("key", "")))
        if not m:
            continue
        created = str(item.get("created_at", ""))
        created = re.sub(r"\.[0-9]+", "", created)
        try:
            ts = int(datetime.strptime(created, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc).timestamp())
        except ValueError:
            continue
        print("%d %s %s" % (ts, m.group(1), m.group(2)))
    return 0


def read_text(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return default


def read_json(path):
    try:
        with open(path, encoding="utf-8", errors="surrogateescape") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


FETCH_TITLES = {
    "too-large": "Too large or unsafe to scan centrally",
    "unsafe": "Too large or unsafe to scan centrally",
    "patterns-missing": "Leak patterns unavailable; scan not run",
}


def cmd_summarize(args):
    if not REPO_RE.match(args.repo) or not PR_RE.match(args.pr) or not SHA_RE.match(args.sha):
        fail("bad repo, pr or sha")
    sd = args.status_dir
    os.makedirs(args.out_dir, exist_ok=True)
    head = "Repository %s, pull request #%s, head %s." % (args.repo, args.pr, args.sha[:12])
    lines = [head, ""]
    conclusion = "failure"
    title = "Scan error"
    counts = {"private_paths": 0, "public_hits": 0, "unscannable": 0, "name_hits": 0}

    def finish():
        text = "\n".join(lines).rstrip() + "\n"
        if len(text) > MAX_SUMMARY:
            text = text[:MAX_SUMMARY] + "\n(summary truncated)\n"
        with open(os.path.join(args.out_dir, "summary.md"), "w", encoding="utf-8") as fh:
            fh.write(text)
        with open(os.path.join(args.out_dir, "conclusion"), "w", encoding="utf-8") as fh:
            fh.write(conclusion + "\n")
        with open(os.path.join(args.out_dir, "title"), "w", encoding="utf-8") as fh:
            fh.write(title + "\n")
        with open(os.path.join(args.out_dir, "counts"), "w", encoding="utf-8") as fh:
            for k in ("private_paths", "public_hits", "unscannable", "name_hits"):
                fh.write("%s=%d\n" % (k, counts[k]))
        return 0

    fetch_rc = read_text(os.path.join(sd, "fetch.rc"))
    if fetch_rc != "0":
        reason = read_text(os.path.join(sd, "fetch.reason"), "error")
        title = FETCH_TITLES.get(reason, "Scan error: the tree could not be fetched")
        lines.append("No scan result. " + title + ".")
        return finish()

    patterns = read_text(os.path.join(sd, "patterns.state"))
    if patterns != "present":
        title = FETCH_TITLES["patterns-missing"]
        lines.append(title + ".")
        return finish()

    tree_rc = read_text(os.path.join(sd, "tree.rc"))
    names_rc = read_text(os.path.join(sd, "names.rc"))
    check_rc = read_text(os.path.join(sd, "treecheck.rc"))
    tree = read_json(os.path.join(sd, "tree.json"))
    names = read_json(os.path.join(sd, "names.json"))
    unscannable = read_json(os.path.join(sd, "treecheck.json"))
    if (tree_rc not in ("0", "1") or names_rc not in ("0", "1") or check_rc not in ("0", "1")
            or not isinstance(tree, dict) or not isinstance(names, dict)
            or not isinstance(unscannable, list)):
        lines.append("No scan result. The scanner did not finish cleanly.")
        return finish()

    no_go = int(tree.get("no_go_count", 0) or 0) + int(names.get("no_go_count", 0) or 0)
    name_hits = len(names.get("secret_paths") or []) + len(names.get("public_hits") or [])
    counts["name_hits"] = name_hits + no_go
    private = list(tree.get("secret_paths") or [])
    public = list(tree.get("public_hits") or [])
    counts["private_paths"] = len(private)
    counts["public_hits"] = len(public)
    counts["unscannable"] = len(unscannable)

    if tree_rc == "1" and not private and not public and not no_go:
        lines.append("No scan result. The scanner reported a failure without findings.")
        return finish()

    findings = counts["private_paths"] + counts["public_hits"] + counts["unscannable"] + counts["name_hits"]
    if findings == 0:
        conclusion = "success"
        title = "No private leaks found"
        lines.append("Clean: 0 private pattern paths, 0 public pattern hits.")
        return finish()

    conclusion = "failure"
    title = "Leak scan found %d issue(s)" % findings
    lines.append("Private pattern paths: %d" % counts["private_paths"])
    lines.append("Public pattern hits: %d" % counts["public_hits"])
    lines.append("Files that cannot be scanned: %d" % counts["unscannable"])
    lines.append("File names that match a pattern or hold control characters: %d" % counts["name_hits"])
    lines.append("")
    if counts["name_hits"]:
        # A path may itself contain the private text, so list no paths.
        lines.append("Some file names match a leak pattern or contain control characters, so no paths are listed. "
                     "Re-run the scanner locally with the pattern file for details.")
        return finish()

    if private:
        lines.append("### Private pattern hits (path only)")
        for p in private[:MAX_LIST]:
            lines.append("- `%s`" % safe_path(str(p)).replace("`", "\\x60"))
        if len(private) > MAX_LIST:
            lines.append("- and %d more" % (len(private) - MAX_LIST))
        lines.append("")
    if public:
        lines.append("### Public pattern hits")
        for h in public[:MAX_LIST]:
            if not isinstance(h, dict):
                continue
            tag = str(h.get("tag", ""))
            if not re.fullmatch(r"[a-z0-9-]{1,40}", tag):
                tag = "public"
            line = str(h.get("line", ""))
            if not re.fullmatch(r"[0-9]{1,9}", line):
                line = "?"
            lines.append("- `%s` line %s (%s)" % (safe_path(str(h.get("file", ""))).replace("`", "\\x60"), line, tag))
        if len(public) > MAX_LIST:
            lines.append("- and %d more" % (len(public) - MAX_LIST))
        lines.append("")
    if unscannable:
        lines.append("### Files that cannot be scanned")
        for u in unscannable[:MAX_LIST]:
            if not isinstance(u, dict):
                continue
            reason = str(u.get("reason", ""))
            if reason not in ("archive", "binary", "not a regular file"):
                reason = "unscannable"
            lines.append("- `%s` (%s)" % (safe_path(str(u.get("path", ""))).replace("`", "\\x60"), reason))
        if len(unscannable) > MAX_LIST:
            lines.append("- and %d more" % (len(unscannable) - MAX_LIST))
        lines.append("")
    return finish()


PRIVATE_LINE_RE = re.compile(r"^- `[^`]*`$")
MORE_LINE_RE = re.compile(r"^- and [0-9]+ more$")
HEX40_RE = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])")


def cmd_log_scan(args):
    bad = 0
    for path in args.files:
        try:
            with open(path, "rb") as fh:
                raw = fh.read()
        except OSError:
            print("[log-scan] missing file: %s" % safe_path(os.path.basename(path)), file=sys.stderr)
            bad += 1
            continue
        text = raw.decode("utf-8", "replace")
        label = safe_path(os.path.basename(path))
        if CANARY_TOKEN in text:
            print("[log-scan] FAIL %s: synthetic canary token present" % label, file=sys.stderr)
            bad += 1
        if args.token_only:
            continue
        if HEX40_RE.search(text):
            print("[log-scan] FAIL %s: a 40-hex id is present" % label, file=sys.stderr)
            bad += 1
        in_private = False
        for n, line in enumerate(text.splitlines(), 1):
            if line.startswith("::"):
                print("[log-scan] FAIL %s: line %d starts a workflow command" % (label, n), file=sys.stderr)
                bad += 1
            if line.startswith("### "):
                in_private = line.startswith("### Private pattern hits")
                continue
            if in_private and line.strip():
                if not (PRIVATE_LINE_RE.match(line) or MORE_LINE_RE.match(line)):
                    print("[log-scan] FAIL %s: line %d in the private section is not a bare path" % (label, n),
                          file=sys.stderr)
                    bad += 1
    if bad:
        return 1
    print("[log-scan] OK - %d file(s) checked" % len(args.files))
    return 0


def main():
    parser = argparse.ArgumentParser(add_help=True)
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("tree-check")
    p.add_argument("--root", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("names-list")
    p.add_argument("--root", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("rate-entries")
    p.add_argument("--caches-json", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--ref", required=True)
    p = sub.add_parser("summarize")
    p.add_argument("--status-dir", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--pr", required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--out-dir", required=True)
    p = sub.add_parser("log-scan")
    p.add_argument("--token-only", action="store_true",
                   help="only check for the synthetic canary token")
    p.add_argument("files", nargs="+")
    args = parser.parse_args()
    handler = {
        "tree-check": cmd_tree_check,
        "names-list": cmd_names_list,
        "rate-entries": cmd_rate_entries,
        "summarize": cmd_summarize,
        "log-scan": cmd_log_scan,
    }[args.cmd]
    sys.exit(handler(args))


if __name__ == "__main__":
    main()
