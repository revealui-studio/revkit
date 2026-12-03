#!/usr/bin/env bash
# Extract a GitHub (or other) tarball into a destination directory with
# hard safety limits. Never executes anything from the archive.
#
# Usage:
#   bash scripts/ci/safe-extract-tarball.sh <archive> <dest-dir>
#
# Env (optional):
#   LEAK_EXTRACT_MAX_BYTES    uncompressed file-size cap (default 209715200)
#   LEAK_EXTRACT_MAX_ENTRIES  max members including directories (default 50000)
#   LEAK_EXTRACT_MAX_COMPRESSED  compressed archive size cap (default same as
#                                LEAK_EXTRACT_MAX_BYTES)
#
# Exit 0 on success. Exit 2 on a safety or usage error.
# After a successful extract, dest-dir contains only regular files and
# directories. Symlinks, hardlinks, devices, absolute paths and parent
# traversal are rejected and leave dest-dir empty (removed on failure if
# this script created it).

set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "[safe-extract] usage: $0 <archive> <dest-dir>" >&2
  exit 2
fi

archive=$1
dest=$2

if [[ ! -f "$archive" ]]; then
  echo "[safe-extract] error: archive not found: $archive" >&2
  exit 2
fi
if [[ -z "$dest" ]]; then
  echo "[safe-extract] error: destination is empty" >&2
  exit 2
fi

max_bytes=${LEAK_EXTRACT_MAX_BYTES:-209715200}
max_entries=${LEAK_EXTRACT_MAX_ENTRIES:-50000}
max_compressed=${LEAK_EXTRACT_MAX_COMPRESSED:-$max_bytes}

if ! [[ "$max_bytes" =~ ^[0-9]+$ && "$max_entries" =~ ^[0-9]+$ && "$max_compressed" =~ ^[0-9]+$ ]]; then
  echo "[safe-extract] error: size caps must be digits" >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[safe-extract] error: python3 is required" >&2
  exit 2
fi

created=0
if [[ ! -e "$dest" ]]; then
  mkdir -p "$dest"
  created=1
elif [[ ! -d "$dest" ]]; then
  echo "[safe-extract] error: destination exists and is not a directory" >&2
  exit 2
fi

cleanup_on_fail() {
  local rc=$?
  if [[ $rc -ne 0 && $created -eq 1 ]]; then
    rm -rf "$dest"
  elif [[ $rc -ne 0 ]]; then
    # Do not leave a partial tree in a pre-existing dest either: remove
    # only what we can, then signal failure.
    find "$dest" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
  fi
  exit "$rc"
}
trap cleanup_on_fail EXIT

python3 - "$archive" "$dest" "$max_bytes" "$max_entries" "$max_compressed" <<'PY'
import os
import stat
import sys
import tarfile
from pathlib import Path

archive, dest_s, max_bytes_s, max_entries_s, max_compressed_s = sys.argv[1:6]
max_bytes = int(max_bytes_s)
max_entries = int(max_entries_s)
max_compressed = int(max_compressed_s)
dest = Path(dest_s).resolve()

compressed = os.path.getsize(archive)
if compressed > max_compressed:
    print(f"[safe-extract] error: compressed archive is {compressed} bytes, cap is {max_compressed}", file=sys.stderr)
    sys.exit(2)

try:
    tf = tarfile.open(archive, "r:*")
except tarfile.TarError as exc:
    print(f"[safe-extract] error: not a readable tar archive: {exc}", file=sys.stderr)
    sys.exit(2)

def reject(reason: str) -> None:
    print(f"[safe-extract] error: {reason}", file=sys.stderr)
    sys.exit(2)

try:
    members = tf.getmembers()
    if len(members) > max_entries:
        reject(f"archive has {len(members)} members, cap is {max_entries}")

    total = 0
    safe = []
    for member in members:
        name = member.name or ""
        if name.startswith("/") or name.startswith("\\"):
            reject(f"absolute path rejected: {name}")
        # Windows drive prefix (C: or C:\\) in the first segment.
        first = name.split("/")[0].split("\\")[0]
        if len(first) >= 2 and first[1] == ":":
            reject(f"drive path rejected: {name}")
        parts = Path(name).parts
        if any(part == ".." for part in parts):
            reject(f"parent traversal rejected: {name}")
        if member.issym() or member.islnk():
            reject(f"symlink or hardlink rejected: {name}")
        if member.ischr() or member.isblk() or member.isfifo() or member.issparse():
            reject(f"special file rejected: {name}")
        if not (member.isreg() or member.isdir()):
            reject(f"unsupported member type for {name}")
        target = (dest / name).resolve()
        if target != dest and dest not in target.parents:
            reject(f"path escapes destination: {name}")
        if member.isreg():
            if member.size < 0:
                reject(f"negative size for {name}")
            total += member.size
            if total > max_bytes:
                reject(f"uncompressed file size {total} exceeds cap {max_bytes}")
        safe.append(member)

    # data filter (Python 3.12+) also rejects links and special files.
    extract_kw = {"path": dest, "members": safe}
    if hasattr(tarfile, "data_filter"):
        extract_kw["filter"] = "data"
    tf.extractall(**extract_kw)
finally:
    tf.close()

# Post-check: no symlinks or special files slipped through.
for root, dirs, files in os.walk(dest, followlinks=False):
    root_path = Path(root)
    if root_path.is_symlink():
        reject(f"symlink present after extract: {root_path}")
    for name in dirs + files:
        path = root_path / name
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            reject(f"symlink present after extract: {path}")
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            reject(f"special file present after extract: {path}")
        try:
            path.resolve().relative_to(dest)
        except ValueError:
            reject(f"path escapes destination after extract: {path}")

print(f"[safe-extract] OK - {len(safe)} member(s), {total} uncompressed file byte(s)")
PY

trap - EXIT
exit 0
