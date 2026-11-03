#!/usr/bin/python3
"""Compose the reviewed policy and existing pre-push hook, with identical input.

This is a source candidate. Application must snapshot the existing hook into the
same runtime manifest and wire core.hooksPath through its reviewed mechanism.
It does not install hooks, grant admission, or validate policy by itself.
"""
import hashlib
import json
import os
from pathlib import Path
import select
import stat
import subprocess
import sys
import time

MANIFEST = Path('/etc/revealfleet/agents/runtime.json')
STORE = Path('/usr/local/lib/revkit/agent-runtime')
LIMIT = 1048576


def require(value, reason):
    if not value:
        raise ValueError(reason)


def root_read(path, limit=LIMIT):
    path = Path(path)
    for part in [path, *path.parents]:
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0 and
                not info.st_mode & 0o022, 'hook custody refused')
    info = path.stat()
    require(stat.S_ISREG(info.st_mode) and info.st_size <= limit, 'hook file bound refused')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, 'hook file exceeds bound')
    return data


def generation(event):
    require(event in {'pre-push', 'reference-transaction'}, 'unsupported hook event')
    raw = root_read(MANIFEST, 65536)
    stored = json.loads(raw)
    files = stored['files']
    digest = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    require(digest == stored['policy']['sourceSha256'], 'runtime source manifest differs')
    root = STORE / digest
    own = 'shell/lib/codex-hook-dispatch.py'
    require(Path(__file__) == root / own and hashlib.sha256(root_read(root / own)).hexdigest() == files[own],
            'dispatcher is not the matched runtime artifact')
    names = ['codex-existing-' + event + '.sh']
    if os.getuid() == stored['policy']['agents']['codex']['uid']:
        names.insert(0, 'codex-policy-' + event + '.sh')
    paths = []
    for name in names:
        relative = 'shell/lib/' + name
        require(hashlib.sha256(root_read(root / relative)).hexdigest() == files[relative],
                'hook source differs from runtime manifest')
        paths.append(root / relative)
    return hashlib.sha256(raw).hexdigest(), paths


def read_input():
    deadline = time.monotonic() + 5
    data = bytearray()
    while len(data) <= LIMIT:
        remaining = deadline - time.monotonic()
        require(remaining > 0 and select.select([0], [], [], remaining)[0], 'hook input timeout')
        block = os.read(0, min(65536, LIMIT + 1 - len(data)))
        if not block:
            break
        data.extend(block)
    require(len(data) <= LIMIT and b'\x00' not in data, 'hook input bound/encoding refused')
    return bytes(data)


def compose(paths, arguments, payload, check_current, run=subprocess.run):
    """Preserve order, exact stdin/argv and every nonzero result. No retries."""
    for path in paths:
        check_current()
        result = run(['/bin/bash', str(path), *arguments], input=payload, timeout=300)
        if result.returncode:
            return result.returncode if result.returncode > 0 else 128 - result.returncode
    check_current()
    return 0


def main():
    require(len(sys.argv) >= 2 and sys.argv[1] in {'pre-push', 'reference-transaction'}, 'unsupported hook dispatch')
    event = sys.argv[1]
    require(len(sys.argv) == (4 if event == 'pre-push' else 3), 'hook arguments differ')
    stamp, paths = generation(event)
    payload = read_input()

    def current():
        now, current_paths = generation(event)
        require(now == stamp and current_paths == paths, 'runtime changed during hook dispatch')

    return compose(paths, sys.argv[2:], payload, current)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        print('Codex hook dispatch refused; preserve existing hooks and inspect reviewed context', file=sys.stderr)
        raise SystemExit(1)
