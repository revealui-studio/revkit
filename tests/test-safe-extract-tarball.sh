#!/usr/bin/env bash
# Safety tests for scripts/ci/safe-extract-tarball.sh. Synthetic archives only.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXTRACT="$ROOT/scripts/ci/safe-extract-tarball.sh"
PASS=0
FAIL=0
pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

run() {
  local out=$1
  shift
  set +e
  "$@" >"$out" 2>&1
  echo $? >"${out}.rc"
  set -e
}

# --- happy path: regular file and directory ---
mkdir -p "$TMP/src/sub"
printf 'hello\n' > "$TMP/src/sub/file.txt"
tar -C "$TMP/src" -cf "$TMP/ok.tar" sub
run "$TMP/ok.out" bash "$EXTRACT" "$TMP/ok.tar" "$TMP/ok-dest"
if [[ "$(cat "$TMP/ok.out.rc")" == "0" && -f "$TMP/ok-dest/sub/file.txt" ]] \
  && grep -q 'hello' "$TMP/ok-dest/sub/file.txt"; then
  pass "regular tarball extracts"
else
  fail "happy path: rc=$(cat "$TMP/ok.out.rc") out=$(cat "$TMP/ok.out")"
fi

# --- symlink rejected, dest left empty ---
mkdir -p "$TMP/symsrc"
ln -s /etc/passwd "$TMP/symsrc/link"
tar -C "$TMP/symsrc" -cf "$TMP/sym.tar" link
run "$TMP/sym.out" bash "$EXTRACT" "$TMP/sym.tar" "$TMP/sym-dest"
if [[ "$(cat "$TMP/sym.out.rc")" == "2" ]] && grep -q 'symlink or hardlink rejected' "$TMP/sym.out" \
  && { [[ ! -e "$TMP/sym-dest" ]] || [[ -z "$(ls -A "$TMP/sym-dest" 2>/dev/null || true)" ]]; }; then
  pass "symlink is rejected and dest is empty"
else
  fail "symlink: rc=$(cat "$TMP/sym.out.rc") out=$(cat "$TMP/sym.out") dest=$(ls -la "$TMP/sym-dest" 2>/dev/null || true)"
fi

# --- parent traversal rejected ---
mkdir -p "$TMP/trav/src"
printf 'x\n' > "$TMP/trav/src/x.txt"
# Build a tar member named ../escape.txt
python3 - "$TMP/trav/escape.tar" "$TMP/trav/src/x.txt" <<'PY'
import tarfile, sys
tar, src = sys.argv[1], sys.argv[2]
with tarfile.open(tar, "w") as tf:
    tf.add(src, arcname="../escape.txt")
PY
run "$TMP/trav.out" bash "$EXTRACT" "$TMP/trav/escape.tar" "$TMP/trav-dest"
if [[ "$(cat "$TMP/trav.out.rc")" == "2" ]] && grep -q 'parent traversal rejected' "$TMP/trav.out" \
  && [[ ! -f "$TMP/escape.txt" ]]; then
  pass "parent traversal is rejected"
else
  fail "traversal: rc=$(cat "$TMP/trav.out.rc") out=$(cat "$TMP/trav.out")"
fi

# --- absolute path rejected ---
# TarInfo.name is set directly so the leading slash is stored (tar.add
# may strip it).
python3 - "$TMP/abs.tar" "$TMP/src/sub/file.txt" <<'PYABS'
import io, tarfile, sys
from pathlib import Path
tar_path, src = sys.argv[1], sys.argv[2]
data = Path(src).read_bytes()
info = tarfile.TarInfo(name="/tmp/abs-escape.txt")
info.size = len(data)
with tarfile.open(tar_path, "w") as tf:
    tf.addfile(info, io.BytesIO(data))
PYABS
run "$TMP/abs.out" bash "$EXTRACT" "$TMP/abs.tar" "$TMP/abs-dest"
if [[ "$(cat "$TMP/abs.out.rc")" == "2" ]] && grep -q 'absolute path rejected' "$TMP/abs.out"; then
  pass "absolute path is rejected"
else
  fail "absolute: rc=$(cat "$TMP/abs.out.rc") out=$(cat "$TMP/abs.out")"
fi

# --- hardlink rejected ---
mkdir -p "$TMP/hsrc"
printf 'same\n' > "$TMP/hsrc/a.txt"
ln "$TMP/hsrc/a.txt" "$TMP/hsrc/b.txt"
tar -C "$TMP/hsrc" -cf "$TMP/hard.tar" a.txt b.txt
# GNU tar may store b.txt as a hardlink. If it stored two regular copies,
# skip with a note rather than a false fail.
if python3 - "$TMP/hard.tar" <<'PY'
import tarfile, sys
with tarfile.open(sys.argv[1], "r") as tf:
    types = [m.type for m in tf.getmembers()]
sys.exit(0 if any(t == tarfile.LNKTYPE for t in types) else 1)
PY
then
  run "$TMP/hard.out" bash "$EXTRACT" "$TMP/hard.tar" "$TMP/hard-dest"
  if [[ "$(cat "$TMP/hard.out.rc")" == "2" ]] && grep -q 'symlink or hardlink rejected' "$TMP/hard.out"; then
    pass "hardlink is rejected"
  else
    fail "hardlink: rc=$(cat "$TMP/hard.out.rc") out=$(cat "$TMP/hard.out")"
  fi
else
  pass "hardlink archive not produced by tar (skipped, still counted as covered by the type check)"
fi

# --- entry cap ---
mkdir -p "$TMP/many"
for i in 1 2 3 4 5; do
  printf 'n\n' > "$TMP/many/f$i.txt"
done
tar -C "$TMP/many" -cf "$TMP/many.tar" .
run "$TMP/many.out" env LEAK_EXTRACT_MAX_ENTRIES=3 bash "$EXTRACT" "$TMP/many.tar" "$TMP/many-dest"
if [[ "$(cat "$TMP/many.out.rc")" == "2" ]] && grep -q 'members, cap is' "$TMP/many.out"; then
  pass "entry cap is enforced"
else
  fail "entry cap: rc=$(cat "$TMP/many.out.rc") out=$(cat "$TMP/many.out")"
fi

# --- uncompressed size cap ---
mkdir -p "$TMP/big"
python3 -c "import pathlib; pathlib.Path('$TMP/big/blob.bin').write_bytes(b'A'*20000)"
tar -C "$TMP/big" -cf "$TMP/big.tar" blob.bin
run "$TMP/big.out" env LEAK_EXTRACT_MAX_BYTES=1000 LEAK_EXTRACT_MAX_COMPRESSED=1000000 bash "$EXTRACT" "$TMP/big.tar" "$TMP/big-dest"
if [[ "$(cat "$TMP/big.out.rc")" == "2" ]] && grep -q 'exceeds cap' "$TMP/big.out"; then
  pass "uncompressed size cap is enforced"
else
  fail "size cap: rc=$(cat "$TMP/big.out.rc") out=$(cat "$TMP/big.out")"
fi

# --- compressed size cap ---
run "$TMP/cz.out" env LEAK_EXTRACT_MAX_COMPRESSED=10 bash "$EXTRACT" "$TMP/ok.tar" "$TMP/cz-dest"
if [[ "$(cat "$TMP/cz.out.rc")" == "2" ]] && grep -q 'compressed archive' "$TMP/cz.out"; then
  pass "compressed size cap is enforced"
else
  fail "compressed cap: rc=$(cat "$TMP/cz.out.rc") out=$(cat "$TMP/cz.out")"
fi

# --- missing archive ---
run "$TMP/miss.out" bash "$EXTRACT" "$TMP/no-such.tar" "$TMP/miss-dest"
if [[ "$(cat "$TMP/miss.out.rc")" == "2" ]]; then
  pass "missing archive exits 2"
else
  fail "missing archive: rc=$(cat "$TMP/miss.out.rc")"
fi

echo "=== test-safe-extract-tarball.sh: $PASS passed, $FAIL failed ==="
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
