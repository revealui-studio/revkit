#!/usr/bin/env bash
# Extract an untrusted tarball into a destination directory with hard
# safety limits. Nothing from the archive is ever executed.
#
# Usage:
#   bash scripts/ci/safe-extract-tarball.sh <archive> <dest-dir>
#
# Destination contract:
#   <dest-dir> must not exist, or must be an existing EMPTY directory.
#   A non-empty destination, a symlink, or a non-directory is refused up
#   front with exit 2 and is never modified. The parent directory must
#   exist and be writable. The archive is extracted into a staging
#   directory that this script creates next to <dest-dir>, and the staging
#   directory is renamed into place only after every check passed. On any
#   failure only the staging directory is removed; this script never
#   deletes anything it did not create.
#
# Env (optional):
#   LEAK_EXTRACT_MAX_BYTES       uncompressed file-size cap (default 209715200)
#   LEAK_EXTRACT_MAX_ENTRIES     max members including directories (default 50000)
#   LEAK_EXTRACT_MAX_COMPRESSED  compressed archive size cap (default same as
#                                LEAK_EXTRACT_MAX_BYTES)
#   LEAK_EXTRACT_MAX_SECONDS     wall-clock budget for the whole extract
#                                (default 120). Checked per member, and a hard
#                                timeout kills the extractor at the budget
#                                plus a short grace period.
#
# Requirements: python3 whose tarfile module provides the extraction
# "data" filter (Python 3.12 or newer, or a patched 3.8 to 3.11). Without
# it the script exits 2; it never extracts without the filter. The
# coreutils timeout command is also required (fail closed if missing).
#
# After a successful extract the destination holds only regular files and
# directories. Files are mode 0644 and directories 0755: no execute bits,
# no setuid, setgid or sticky bits. Symlinks, hardlinks, devices, absolute
# paths and parent traversal are rejected.
#
# Every message that mentions an archive member name prints only an
# escaped, length-capped form, never the raw name.
#
# Exit 0 on success. Exit 2 on any safety, limit, timeout or usage error.

set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "[safe-extract] usage: $0 <archive> <dest-dir>" >&2
  exit 2
fi

archive=$1
dest=$2

if [[ ! -f "$archive" ]]; then
  echo "[safe-extract] error: archive not found" >&2
  exit 2
fi
if [[ -z "$dest" || "$dest" == "/" ]]; then
  echo "[safe-extract] error: destination is empty or the filesystem root" >&2
  exit 2
fi
dest=${dest%/}

max_bytes=${LEAK_EXTRACT_MAX_BYTES:-209715200}
max_entries=${LEAK_EXTRACT_MAX_ENTRIES:-50000}
max_compressed=${LEAK_EXTRACT_MAX_COMPRESSED:-$max_bytes}
max_seconds=${LEAK_EXTRACT_MAX_SECONDS:-120}

if ! [[ "$max_bytes" =~ ^[0-9]+$ && "$max_entries" =~ ^[0-9]+$ \
  && "$max_compressed" =~ ^[0-9]+$ && "$max_seconds" =~ ^[1-9][0-9]*$ ]]; then
  echo "[safe-extract] error: limits must be digits (seconds must be at least 1)" >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[safe-extract] error: python3 is required" >&2
  exit 2
fi
if ! command -v timeout >/dev/null 2>&1; then
  echo "[safe-extract] error: the timeout command is required" >&2
  exit 2
fi
if ! python3 -c 'import tarfile, sys; sys.exit(0 if hasattr(tarfile, "data_filter") else 1)'; then
  echo "[safe-extract] error: tarfile data filter is not available in this python3; refusing to extract" >&2
  exit 2
fi

# Destination checks happen before anything is created.
if [[ -L "$dest" ]]; then
  echo "[safe-extract] error: destination is a symlink" >&2
  exit 2
fi
if [[ -e "$dest" ]]; then
  if [[ ! -d "$dest" ]]; then
    echo "[safe-extract] error: destination exists and is not a directory" >&2
    exit 2
  fi
  if [[ -n "$(find "$dest" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
    echo "[safe-extract] error: destination exists and is not empty; refusing" >&2
    exit 2
  fi
fi
parent=$(dirname -- "$dest")
if [[ ! -d "$parent" || ! -w "$parent" ]]; then
  echo "[safe-extract] error: destination parent is missing or not writable" >&2
  exit 2
fi

staging=""
cleanup() {
  local rc=$?
  # Only the staging directory this script created is ever removed.
  if [[ -n "$staging" && -d "$staging" && ! -L "$staging" ]]; then
    rm -rf -- "$staging"
  fi
  exit "$rc"
}
trap cleanup EXIT

staging=$(mktemp -d "${dest}.staging.XXXXXX") || {
  echo "[safe-extract] error: cannot create a staging directory" >&2
  exit 2
}
chmod 700 "$staging"

set +e
timeout --kill-after=5 "$((max_seconds + 5))" python3 - "$archive" "$staging" \
  "$max_bytes" "$max_entries" "$max_compressed" "$max_seconds" <<'PY'
import os
import stat
import sys
import tarfile
import time
from pathlib import Path

archive, staging_s, max_bytes_s, max_entries_s, max_compressed_s, max_seconds_s = sys.argv[1:7]
max_bytes = int(max_bytes_s)
max_entries = int(max_entries_s)
max_compressed = int(max_compressed_s)
budget = float(max_seconds_s)
started = time.monotonic()
staging = Path(staging_s).resolve()


def safe(name, limit=120):
    """Log-safe form of an attacker-controlled string."""
    text = str(name)
    cut = len(text) > limit
    text = text[:limit]
    out = []
    for ch in text:
        code = ord(ch)
        if ch == "\\":
            out.append("\\\\")
        elif 0x20 <= code <= 0x7E:
            out.append(ch)
        elif code <= 0xFF:
            out.append("\\x%02x" % code)
        else:
            out.append("\\u%04x" % code)
    result = "".join(out)
    if result.startswith("::"):
        result = "\\:\\:" + result[2:]
    return result + ("..." if cut else "")


def reject(reason):
    print("[safe-extract] error: " + reason, file=sys.stderr)
    sys.exit(2)


def check_time(stage):
    if time.monotonic() - started > budget:
        reject("time budget of %d s exceeded while %s" % (int(budget), stage))


compressed = os.path.getsize(archive)
if compressed > max_compressed:
    reject("compressed archive is %d bytes, cap is %d" % (compressed, max_compressed))

try:
    tf = tarfile.open(archive, "r:*")
except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
    reject("not a readable tar archive (%s)" % type(exc).__name__)

try:
    # Walk the headers one at a time so a cap or the time budget stops the
    # walk early instead of after the whole archive was read.
    total = 0
    safe_members = []
    count = 0
    try:
        for member in tf:
            count += 1
            if count > max_entries:
                reject("archive has at least %d members, cap is %d" % (count, max_entries))
            check_time("reading headers")
            name = member.name or ""
            label = safe(name)
            if "\x00" in name or any(ord(c) < 0x20 or ord(c) == 0x7F for c in name):
                reject("member name contains a control character: " + label)
            if name.startswith("/") or name.startswith("\\"):
                reject("absolute path rejected: " + label)
            first = name.split("/")[0].split("\\")[0]
            if len(first) >= 2 and first[1] == ":":
                reject("drive path rejected: " + label)
            parts = Path(name).parts
            if any(part == ".." for part in parts):
                reject("parent traversal rejected: " + label)
            if member.issym() or member.islnk():
                reject("symlink or hardlink rejected: " + label)
            if member.ischr() or member.isblk() or member.isfifo() or member.issparse():
                reject("special file rejected: " + label)
            if not (member.isreg() or member.isdir()):
                reject("unsupported member type: " + label)
            target = (staging / name).resolve()
            if target != staging and staging not in target.parents:
                reject("path escapes destination: " + label)
            if member.isreg():
                if member.size < 0:
                    reject("negative size: " + label)
                total += member.size
                if total > max_bytes:
                    reject("uncompressed file size exceeds cap %d" % max_bytes)
            safe_members.append(member)
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        reject("archive could not be read (%s)" % type(exc).__name__)

    check_time("before extraction")
    # The data filter is mandatory. It rejects links, special files and
    # paths outside the destination, and it normalises permissions.
    try:
        tf.extractall(path=staging, members=safe_members, filter="data")
    except (tarfile.TarError, OSError, EOFError, ValueError) as exc:
        reject("extraction refused (%s)" % type(exc).__name__)
finally:
    tf.close()

# Post-check and mode normalisation: regular files and directories only,
# nothing outside the staging directory, no execute or special bits.
for root, dirs, files in os.walk(staging, followlinks=False):
    check_time("verifying the extracted tree")
    root_path = Path(root)
    if root_path.is_symlink():
        reject("symlink present after extract")
    for name in dirs + files:
        path = root_path / name
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            reject("symlink present after extract: " + safe(name))
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            reject("special file present after extract: " + safe(name))
        try:
            path.resolve().relative_to(staging)
        except ValueError:
            reject("path escapes destination after extract: " + safe(name))
        os.chmod(path, 0o755 if stat.S_ISDIR(st.st_mode) else 0o644)

print("[safe-extract] OK - %d member(s), %d uncompressed file byte(s)" % (len(safe_members), total))
PY
py_rc=$?
set -e

if [[ "$py_rc" -eq 124 || "$py_rc" -eq 137 ]]; then
  echo "[safe-extract] error: extraction exceeded the ${max_seconds} s time budget and was stopped" >&2
  exit 2
fi
if [[ "$py_rc" -ne 0 ]]; then
  exit 2
fi

# Move the verified staging directory into place. An existing destination
# is empty (checked above), so removing it with rmdir can never delete data.
if [[ -e "$dest" ]]; then
  if ! rmdir -- "$dest" 2>/dev/null; then
    echo "[safe-extract] error: destination changed while extracting; refusing" >&2
    exit 2
  fi
fi
mv -T -- "$staging" "$dest"
staging=""
exit 0
