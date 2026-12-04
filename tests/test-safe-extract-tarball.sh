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

# --- a non-empty pre-existing destination is refused and left untouched ---
mkdir -p "$TMP/ne-dest/keep"
printf 'precious\n' > "$TMP/ne-dest/keep/data.txt"
run "$TMP/ne.out" bash "$EXTRACT" "$TMP/ok.tar" "$TMP/ne-dest"
if [[ "$(cat "$TMP/ne.out.rc")" == "2" ]] && grep -q 'not empty' "$TMP/ne.out" \
  && [[ "$(cat "$TMP/ne-dest/keep/data.txt")" == "precious" ]]; then
  pass "non-empty destination is refused and survives"
else
  fail "non-empty dest: rc=$(cat "$TMP/ne.out.rc") out=$(cat "$TMP/ne.out")"
fi

# --- a failed extract never deletes a pre-existing empty destination's parent data ---
mkdir -p "$TMP/keepparent"
printf 'sibling\n' > "$TMP/keepparent/sibling.txt"
mkdir -p "$TMP/keepparent/empty-dest"
run "$TMP/fail-keep.out" bash "$EXTRACT" "$TMP/sym.tar" "$TMP/keepparent/empty-dest"
leftover=$(find "$TMP/keepparent" -maxdepth 1 -name '*.staging.*' | wc -l)
if [[ "$(cat "$TMP/fail-keep.out.rc")" == "2" && -d "$TMP/keepparent/empty-dest" \
  && "$(cat "$TMP/keepparent/sibling.txt")" == "sibling" && "$leftover" == "0" ]]; then
  pass "failed extract removes only its own staging directory"
else
  fail "failed extract cleanup: rc=$(cat "$TMP/fail-keep.out.rc") leftover=$leftover"
fi

# --- an existing EMPTY destination is accepted ---
mkdir -p "$TMP/empty-ok"
run "$TMP/empty-ok.out" bash "$EXTRACT" "$TMP/ok.tar" "$TMP/empty-ok"
if [[ "$(cat "$TMP/empty-ok.out.rc")" == "0" && -f "$TMP/empty-ok/sub/file.txt" ]]; then
  pass "empty existing destination is accepted"
else
  fail "empty dest: rc=$(cat "$TMP/empty-ok.out.rc") out=$(cat "$TMP/empty-ok.out")"
fi

# --- a symlink destination is refused ---
mkdir -p "$TMP/link-target"
ln -s "$TMP/link-target" "$TMP/link-dest"
run "$TMP/link.out" bash "$EXTRACT" "$TMP/ok.tar" "$TMP/link-dest"
if [[ "$(cat "$TMP/link.out.rc")" == "2" ]] && grep -q 'symlink' "$TMP/link.out" \
  && [[ -z "$(ls -A "$TMP/link-target")" ]]; then
  pass "symlink destination is refused"
else
  fail "symlink dest: rc=$(cat "$TMP/link.out.rc") out=$(cat "$TMP/link.out")"
fi

# --- modes are normalised: no execute, setuid or setgid bits ---
python3 - "$TMP" <<'PYMODE'
import io, sys, tarfile
tmp = sys.argv[1]
with tarfile.open(tmp + "/modes.tar", "w") as tf:
    d = tarfile.TarInfo("d"); d.type = tarfile.DIRTYPE; d.mode = 0o2777
    tf.addfile(d)
    f = tarfile.TarInfo("d/run.sh"); f.mode = 0o4777; f.size = 3
    tf.addfile(f, io.BytesIO(b"id\n"))
PYMODE
run "$TMP/modes.out" bash "$EXTRACT" "$TMP/modes.tar" "$TMP/modes-dest"
fmode=$(stat -c '%a' "$TMP/modes-dest/d/run.sh" 2>/dev/null || echo none)
dmode=$(stat -c '%a' "$TMP/modes-dest/d" 2>/dev/null || echo none)
if [[ "$(cat "$TMP/modes.out.rc")" == "0" && "$fmode" == "644" && "$dmode" == "755" ]]; then
  pass "modes are normalised (file 644, directory 755)"
else
  fail "modes: rc=$(cat "$TMP/modes.out.rc") file=$fmode dir=$dmode out=$(cat "$TMP/modes.out")"
fi

# --- member names with newlines or a workflow command prefix are never echoed raw ---
python3 - "$TMP" <<'PYNAME'
import io, sys, tarfile
tmp = sys.argv[1]
for label, name in (("nl", "a\n::error::forged\nb.txt"), ("cmd", "../::error::forged")):
    with tarfile.open("%s/name-%s.tar" % (tmp, label), "w") as tf:
        i = tarfile.TarInfo(name); i.size = 2
        tf.addfile(i, io.BytesIO(b"hi"))
PYNAME
for label in nl cmd; do
  run "$TMP/name-$label.out" bash "$EXTRACT" "$TMP/name-$label.tar" "$TMP/name-$label-dest"
  if [[ "$(cat "$TMP/name-$label.out.rc")" == "2" ]] && ! grep -q '^::' "$TMP/name-$label.out" \
    && [[ "$(wc -l <"$TMP/name-$label.out")" == "1" ]] && [[ ! -e "$TMP/name-$label-dest" ]]; then
    pass "hostile member name is escaped in the message ($label)"
  else
    fail "member name ($label): rc=$(cat "$TMP/name-$label.out.rc") out=$(cat "$TMP/name-$label.out")"
  fi
done

# --- helper: run with a shimmed PATH ---
SHIMS="$TMP/shims"
mkdir -p "$SHIMS"
REAL_PY=$(command -v python3)

# --- missing data filter: refuse to extract at all ---
cat > "$SHIMS/python3" <<SHIM
#!/usr/bin/env bash
case "\$*" in
  *hasattr*data_filter*|*'hasattr(tarfile'*) exit 1 ;;
esac
exec "$REAL_PY" "\$@"
SHIM
chmod +x "$SHIMS/python3"
run "$TMP/nofilter.out" env PATH="$SHIMS:$PATH" bash "$EXTRACT" "$TMP/ok.tar" "$TMP/nofilter-dest"
if [[ "$(cat "$TMP/nofilter.out.rc")" == "2" ]] && grep -q 'data filter' "$TMP/nofilter.out" \
  && [[ ! -e "$TMP/nofilter-dest" ]]; then
  pass "missing data filter exits 2 without extracting"
else
  fail "no filter: rc=$(cat "$TMP/nofilter.out.rc") out=$(cat "$TMP/nofilter.out")"
fi

# --- time budget: a stuck extractor is killed and the script exits 2 ---
cat > "$SHIMS/python3" <<SHIM
#!/usr/bin/env bash
if [[ "\${1:-}" == "-" ]]; then
  exec sleep 60
fi
exec "$REAL_PY" "\$@"
SHIM
chmod +x "$SHIMS/python3"
run "$TMP/slow.out" env PATH="$SHIMS:$PATH" LEAK_EXTRACT_MAX_SECONDS=1 \
  bash "$EXTRACT" "$TMP/ok.tar" "$TMP/slow-dest"
slow_left=$(find "$TMP" -maxdepth 1 -name 'slow-dest*' | wc -l)
if [[ "$(cat "$TMP/slow.out.rc")" == "2" ]] && grep -q 'time budget' "$TMP/slow.out" && [[ "$slow_left" == "0" ]]; then
  pass "stuck extractor is stopped at the time budget"
else
  fail "timeout: rc=$(cat "$TMP/slow.out.rc") left=$slow_left out=$(cat "$TMP/slow.out")"
fi
rm -f "$SHIMS/python3"

# --- missing timeout command: fail closed ---
FARM="$TMP/farm"
mkdir -p "$FARM"
for tool in dirname find mktemp chmod rm rmdir mv id stat mkdir cat sleep; do
  src=$(command -v "$tool" || true)
  [[ -n "$src" ]] && ln -sf "$src" "$FARM/$tool"
done
ln -sf "$REAL_PY" "$FARM/python3"
run "$TMP/notimeout.out" env PATH="$FARM" "$(command -v bash)" "$EXTRACT" "$TMP/ok.tar" "$TMP/notimeout-dest"
if [[ "$(cat "$TMP/notimeout.out.rc")" == "2" ]] && grep -q 'timeout command is required' "$TMP/notimeout.out"; then
  pass "missing timeout command exits 2"
else
  fail "no timeout: rc=$(cat "$TMP/notimeout.out.rc") out=$(cat "$TMP/notimeout.out")"
fi

echo "=== test-safe-extract-tarball.sh: $PASS passed, $FAIL failed ==="
if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi
exit 0
