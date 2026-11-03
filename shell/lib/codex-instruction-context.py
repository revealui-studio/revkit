#!/usr/bin/python3
"""Reviewed data-only Codex instruction context derivative.

Root calls prepare() only after the native checkout resolver succeeds. The
agent calls consume() only after native verify and privilege drop. Neither a
selector nor this record is an admission grant.
"""
import hashlib
import base64
import binascii
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

POLICY_DIR = Path('/etc/revealfleet/agents')
CONTEXT_DIR = POLICY_DIR / 'launch-contexts'
RUNTIME_FILE = POLICY_DIR / 'runtime.json'
HEX = re.compile(r'[a-f0-9]{64}\Z')
MAX_POLICY = 65536
MAX_SOURCE = 65536
MAX_PAYLOAD = 65536
MAX_CONTEXT = 131072
MAX_PROVISION_REQUEST = 131072
HOOK_EVENTS = ('pre-push', 'reference-transaction')


class ContextDenied(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise ContextDenied(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + '\n').encode()


def object_unique(pairs):
    value = {}
    for key, item in pairs:
        need(key not in value, 'duplicate JSON field')
        value[key] = item
    return value


def hex64(value):
    return type(value) is str and HEX.fullmatch(value) is not None


def root_regular(path, limit, mode=0o644):
    path = Path(path)
    need(path.is_absolute(), 'relative root metadata path')
    for part in (path, *path.parents):
        row = part.lstat()
        need(not stat.S_ISLNK(row.st_mode) and row.st_uid == 0 and
             not row.st_mode & 0o022, 'root metadata custody differs')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_uid == before.st_gid == 0
             and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == mode
             and before.st_size <= limit, 'root metadata shape differs')
        data = bytearray()
        while True:
            block = os.read(fd, min(16384, limit + 1 - len(data)))
            if not block:
                break
            data.extend(block)
            need(len(data) <= limit, 'root metadata exceeds limit')
        after = os.fstat(fd)
        identity = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid,
                                row.st_gid, row.st_nlink, row.st_size, row.st_mtime_ns,
                                row.st_ctime_ns)
        need(identity(before) == identity(after) and len(data) == before.st_size,
             'root metadata changed during read')
        return bytes(data)
    finally:
        os.close(fd)


BINDING_KEYS = {'outerRequestSha256', 'innerRequestSha256', 'bindingRecordSha256',
                'completionRecordSha256', 'activeSourceSha256', 'reviewEngineSourceSha256',
                'ownerSnapshotSha256', 'role', 'uid', 'repository', 'checkoutId', 'target'}


def binding_shape(binding):
    need(type(binding) is dict and set(binding) == BINDING_KEYS, 'binding shape differs')
    for name in BINDING_KEYS & {'outerRequestSha256', 'innerRequestSha256',
                                'bindingRecordSha256', 'completionRecordSha256',
                                'activeSourceSha256', 'reviewEngineSourceSha256',
                                'ownerSnapshotSha256'}:
        need(hex64(binding[name]), 'binding digest differs')
    need(binding['role'] == 'codex' and type(binding['uid']) is int and
         10000 <= binding['uid'] <= 60000, 'binding principal differs')
    need(type(binding['repository']) is str and binding['repository'] and
         type(binding['checkoutId']) is str and
         re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', binding['checkoutId']),
         'binding repository differs')
    need(type(binding['target']) is str, 'binding target differs')
    target = Path(binding['target'])
    need(target.is_absolute() and '..' not in target.parts,
         'binding target differs')
    return binding


def policy_path(binding, policy_dir=POLICY_DIR):
    binding_shape(binding)
    return policy_dir / 'instruction-policies' / (binding['outerRequestSha256'] + '.json')


def git_hooks_path(binding, policy_dir=POLICY_DIR):
    binding_shape(binding)
    return policy_dir / 'git-hooks' / binding['activeSourceSha256']


def hook_wrapper(generation, event):
    need(hex64(generation) and event in HOOK_EVENTS, 'hook wrapper binding differs')
    script = ('#!/bin/sh\nexec /usr/bin/python3 -I -B '
              '/usr/local/lib/revkit/agent-runtime/' + generation +
              '/shell/lib/codex-hook-dispatch.py ' + event + ' "$@"\n')
    return script.encode('ascii')


def verify_hooks(binding, *, reader=root_regular, policy_dir=POLICY_DIR):
    root = git_hooks_path(binding, policy_dir)
    hashes = {}
    for event in HOOK_EVENTS:
        expected = hook_wrapper(binding['activeSourceSha256'], event)
        actual = reader(root / event, 4096, 0o755)
        need(actual == expected, 'root hook wrapper differs')
        hashes[event] = sha(expected)
    return root, hashes


def inspect_git_hooks(target):
    """Post-drop read-only effective config check; no Git override inherited."""
    target = Path(target)
    need(target.is_absolute(), 'Git target differs')
    clean = {name: value for name, value in os.environ.items()
             if not name.startswith('GIT_')}
    result = subprocess.run(['/usr/bin/git', '-C', str(target),
                             '-c', 'core.fsmonitor=false', 'config', '--path',
                             '--get', 'core.hooksPath'], env=clean,
                            capture_output=True, timeout=15)
    need(result.returncode == 0 and len(result.stdout) <= 4096 and
         result.stdout.endswith(b'\n') and result.stdout.count(b'\n') == 1,
         'effective Git hooksPath unavailable')
    return result.stdout[:-1].decode('utf8')


def source_revision(rows):
    need(type(rows) is list and 0 < len(rows) <= 16, 'policy sources differ')
    names = [row['name'] for row in rows]
    need(names == sorted(set(names)), 'policy sources must be sorted and unique')
    return sha(encoded({row['name']: row['sha256'] for row in rows}))


def assemble_payload(rows, bodies):
    payload = bytearray(b'Managed Codex instruction context.\n')
    for row in rows:
        name = row['name']
        body = bodies[name]
        need(type(body) is bytes and len(body) <= MAX_SOURCE and
             sha(body) == row['sha256'], 'policy source hash differs')
        body.decode('utf8')
        need(b'\x00' not in body, 'instruction source contains NUL')
        payload.extend(('SOURCE ' + name + '\n').encode())
        payload.extend(body)
        payload.extend(b'\n')
        need(len(payload) <= MAX_PAYLOAD, 'instruction payload exceeds limit')
    return bytes(payload)


def policy_payload(policy, binding, *, reader=root_regular, policy_dir=POLICY_DIR):
    binding_shape(binding)
    need(type(policy) is dict and set(policy) == {'schema', 'kind', 'binding',
         'policyRevision', 'sources', 'payloadSha256'}, 'policy shape differs')
    need(type(policy['schema']) is int and policy['schema'] == 1 and
         policy['kind'] == 'codex-instruction-policy' and policy['binding'] == binding,
         'policy admission binding differs')
    need(hex64(policy['policyRevision']) and hex64(policy['payloadSha256']),
         'policy revision or payload digest differs')
    sources = policy['sources']
    need(type(sources) is list and 0 < len(sources) <= 16, 'policy sources differ')
    names = []
    bodies = {}
    root = policy_dir / 'instruction-sources' / policy['policyRevision']
    for row in sources:
        need(type(row) is dict and set(row) == {'name', 'sha256'},
             'policy source row differs')
        name = row['name']
        need(type(name) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', name)
             and name not in names and hex64(row['sha256']), 'policy source name differs')
        names.append(name)
        body = reader(root / name, MAX_SOURCE)
        need(sha(body) == row['sha256'], 'policy source hash differs')
        bodies[name] = body
    workflow = workflow_shape(bodies.get('operational-policy.json', b''), binding['repository'])
    if binding['repository'] == 'revealui-studio/revkit':
        need(sha(bodies.get('git-conventions.md', b'')) == workflow['source']['sha256'],
             'canonical Git policy source differs')
    payload = assemble_payload(sources, bodies)
    need(names == sorted(names) and source_revision(sources) == policy['policyRevision']
         and sha(payload) == policy['payloadSha256'],
         'policy payload digest differs')
    return payload


def workflow_shape(body, repository):
    value = json.loads(body, object_pairs_hook=object_unique)
    common = {'version', 'repository', 'rulesetId', 'prefixes',
              'integrationRefs', 'taskBranchSuffix', 'prBase'}
    need(type(value) is dict and set(value) ==
         (common | ({'source'} if repository == 'revealui-studio/revkit' else
                    {'reviewOnly'} if repository == 'revealui-studio/revdev' else set())),
         'operational policy shape differs')
    need(type(value['version']) is int and value['version'] == (2 if repository == 'revealui-studio/revkit' else 1) and
         value['repository'] == repository and
         repository in {'RevealUIStudio/revealui', 'revealui-studio/revkit', 'revealui-studio/revdev'},
         'operational policy repository or version differs')
    need(type(value['prefixes']) is list and 0 < len(value['prefixes']) <= 32 and
         all(type(v) is str and re.fullmatch(r'[a-z][a-z0-9-]{0,31}', v)
             for v in value['prefixes']) and len(set(value['prefixes'])) == len(value['prefixes']),
         'operational policy branch prefixes differ')
    need(value['integrationRefs'] == ['main', 'test'] and value['prBase'] == 'test',
         'operational policy workflow differs')
    if repository == 'RevealUIStudio/revealui':
        need(type(value['rulesetId']) is int and value['rulesetId'] == 18576291 and
             value['prefixes'] == ['feat', 'fix', 'chore', 'docs', 'ci', 'refactor',
                                   'perf', 'style', 'build', 'revert', 'dependabot',
                                   'backflow', 'cursor'] and
             value['taskBranchSuffix'] == 'single-component',
             'RevealUI operational policy definition differs')
    else:
        # RevKit's ruleset is unverified. A new reviewed definition is needed
        # before publication; RevealUI's ruleset cannot be relabeled as RevKit.
        need(value['rulesetId'] is None and
             value['prefixes'] == ['feat', 'fix', 'chore'] and
             value['taskBranchSuffix'] == 'short-description',
             'RevKit operational policy definition differs')
        if repository == 'revealui-studio/revkit':
            need(value['source'] == {
                 'path': '.revealui/content/rules/git.md',
                 'sha256': 'feb72f9ac185ab69c27b38653f2631b9f5bec908af80c6131b87d109c36564c0'},
                 'RevKit admitted source provenance differs')
        else:
            need(value['reviewOnly'] is True,
                 'RevDev requires explicit non-publishing review policy')
    return value


def provision(request, runtime_policy, read_binding, *, reader=root_regular,
              publish=None, ensure_dir=None, policy_dir=POLICY_DIR):
    """Root-only create-only policy data publication after native admission."""
    need(os.getuid() == os.geteuid() == 0, 'root policy provision required')
    need(callable(read_binding) and callable(publish) and callable(ensure_dir),
         'native custody callbacks required')
    need(type(request) is dict and set(request) == {'schema', 'kind',
         'outerRequestSha256', 'ownerRelativeSource', 'activeSourceSha256',
         'reviewEngineSourceSha256', 'ownerSnapshotSha256', 'repository',
         'targetUid', 'sources'}, 'provision request shape differs')
    need(type(request['schema']) is int and request['schema'] == 1 and
         request['kind'] == 'codex-instruction-policy-provision',
         'provision request version differs')
    for key in ('outerRequestSha256', 'activeSourceSha256',
                'reviewEngineSourceSha256', 'ownerSnapshotSha256'):
        need(hex64(request[key]), 'provision request digest differs')
    relative = request['ownerRelativeSource']
    need(type(relative) is str and 0 < len(relative) <= 1024 and
         not Path(relative).is_absolute() and '..' not in Path(relative).parts,
         'provision owner source differs')
    need(type(runtime_policy) is dict and
         request['activeSourceSha256'] == runtime_policy['sourceSha256'] and
         request['targetUid'] == runtime_policy['agents']['codex']['uid'] and
         type(request['targetUid']) is int, 'provision active principal differs')
    before = read_binding(relative, request['outerRequestSha256'])
    binding_shape(before)
    for request_key, binding_key in (('outerRequestSha256', 'outerRequestSha256'),
                                     ('activeSourceSha256', 'activeSourceSha256'),
                                     ('reviewEngineSourceSha256', 'reviewEngineSourceSha256'),
                                     ('ownerSnapshotSha256', 'ownerSnapshotSha256'),
                                     ('repository', 'repository'), ('targetUid', 'uid')):
        need(request[request_key] == before[binding_key],
             'provision completed admission binding differs')
    rows = request['sources']
    need(type(rows) is list and 0 < len(rows) <= 16, 'provision source count differs')
    source_rows = []
    bodies = {}
    for row in rows:
        need(type(row) is dict and set(row) == {'name', 'sha256', 'contentBase64'},
             'provision source shape differs')
        name = row['name']
        need(type(name) is str and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,127}', name)
             and name not in bodies and hex64(row['sha256']) and
             type(row['contentBase64']) is str and len(row['contentBase64']) <= 87384,
             'provision source metadata differs')
        try:
            body = base64.b64decode(row['contentBase64'], validate=True)
        except (binascii.Error, ValueError) as error:
            raise ContextDenied('provision source base64 differs') from error
        need(base64.b64encode(body).decode() == row['contentBase64'] and
             len(body) <= MAX_SOURCE and sha(body) == row['sha256'],
             'provision source content differs')
        bodies[name] = body
        source_rows.append({'name': name, 'sha256': row['sha256']})
    need('operational-policy.json' in bodies, 'operational policy source required')
    workflow = workflow_shape(bodies['operational-policy.json'], before['repository'])
    if before['repository'] == 'revealui-studio/revkit':
        need('git-conventions.md' in bodies and
             sha(bodies['git-conventions.md']) == workflow['source']['sha256'],
             'RevKit Git conventions source hash differs')
    revision = source_revision(source_rows)
    payload = assemble_payload(source_rows, bodies)
    snapshot = {'schema': 1, 'kind': 'codex-instruction-policy',
                'binding': before, 'policyRevision': revision,
                'sources': source_rows, 'payloadSha256': sha(payload)}
    snapshot_bytes = encoded(snapshot)
    need(len(snapshot_bytes) <= MAX_POLICY, 'policy snapshot exceeds limit')
    # Recheck active source and completion before first write. Each later
    # callback does the same; partial create-only evidence stays if drift occurs.
    need(read_binding(relative, request['outerRequestSha256']) == before,
         'admission changed before policy publication')
    source_root = policy_dir / 'instruction-sources'
    source_dir = source_root / revision
    ensure_dir(source_root)
    ensure_dir(source_dir)
    for row in source_rows:
        publish(source_dir / row['name'], bodies[row['name']], 0o644)
        need(reader(source_dir / row['name'], MAX_SOURCE) == bodies[row['name']],
             'published policy source differs')
    need(read_binding(relative, request['outerRequestSha256']) == before,
         'admission changed after source publication')
    hooks_root = policy_dir / 'git-hooks'
    hooks_dir = git_hooks_path(before, policy_dir)
    ensure_dir(hooks_root)
    ensure_dir(hooks_dir)
    for event in HOOK_EVENTS:
        wrapper = hook_wrapper(before['activeSourceSha256'], event)
        publish(hooks_dir / event, wrapper, 0o755)
    verify_hooks(before, reader=reader, policy_dir=policy_dir)
    need(read_binding(relative, request['outerRequestSha256']) == before,
         'admission changed after hook wrapper publication')
    snapshots = policy_dir / 'instruction-policies'
    ensure_dir(snapshots)
    destination = policy_path(before, policy_dir)
    publish(destination, snapshot_bytes, 0o644)
    need(reader(destination, MAX_POLICY) == snapshot_bytes and
         policy_payload(snapshot, before, reader=reader, policy_dir=policy_dir) == payload,
         'published policy snapshot differs')
    need(read_binding(relative, request['outerRequestSha256']) == before,
         'admission changed after policy publication')
    return {'status': 'instruction-policy-published',
            'admissionRequestSha256': before['outerRequestSha256'],
            'policyRevision': revision, 'policySnapshotSha256': sha(snapshot_bytes),
            'payloadSha256': sha(payload), 'gitHooksPath': str(hooks_dir)}


def record_shape(record):
    need(type(record) is dict and set(record) == {'schema', 'kind', 'reason',
         'binding', 'runtimePolicySha256', 'launcherSha256', 'helperSha256',
         'policySnapshotSha256', 'policyRevision', 'sourceHashes',
         'payloadSha256', 'payload', 'targetDevice', 'targetInode',
         'gitHooksPath', 'hookHashes'},
         'context shape differs')
    need(type(record['schema']) is int and record['schema'] == 1 and
         record['kind'] == 'codex-instruction-context' and record['reason'] == 'start',
         'context reason differs')
    binding_shape(record['binding'])
    for name in ('runtimePolicySha256', 'launcherSha256', 'helperSha256',
                 'policySnapshotSha256', 'policyRevision', 'payloadSha256'):
        need(hex64(record[name]), 'context digest differs')
    need(type(record['sourceHashes']) is dict and 0 < len(record['sourceHashes']) <= 16
         and all(type(k) is str and hex64(v) for k, v in record['sourceHashes'].items()),
         'context source hashes differ')
    need(type(record['payload']) is str and '\x00' not in record['payload'] and
         len(record['payload'].encode()) <= MAX_PAYLOAD and
         sha(record['payload'].encode()) == record['payloadSha256'],
         'context payload differs')
    for name in ('targetDevice', 'targetInode'):
        need(type(record[name]) is int and record[name] > 0,
             'context target identity differs')
    hooks_path = git_hooks_path(record['binding'])
    need(record['gitHooksPath'] == str(hooks_path) and
         type(record['hookHashes']) is dict and
         set(record['hookHashes']) == set(HOOK_EVENTS) and
         all(record['hookHashes'][event] ==
             sha(hook_wrapper(record['binding']['activeSourceSha256'], event))
             for event in HOOK_EVENTS), 'context hook binding differs')
    return record


def make_record(binding, target_stat, policy_bytes, policy, payload,
                runtime_policy_bytes, launcher_sha, helper_sha, hooks_path, hook_hashes):
    binding_shape(binding)
    need(sha(payload) == policy['payloadSha256'], 'payload changed')
    need(all(hex64(value) for value in (launcher_sha, helper_sha)),
         'accepted source hash differs')
    record = {'schema': 1, 'kind': 'codex-instruction-context', 'reason': 'start',
              'binding': binding, 'runtimePolicySha256': sha(runtime_policy_bytes),
              'launcherSha256': launcher_sha, 'helperSha256': helper_sha,
              'policySnapshotSha256': sha(policy_bytes),
              'policyRevision': policy['policyRevision'],
              'sourceHashes': {row['name']: row['sha256'] for row in policy['sources']},
              'payloadSha256': sha(payload), 'payload': payload.decode('utf8'),
              'targetDevice': target_stat.st_dev, 'targetInode': target_stat.st_ino,
              'gitHooksPath': str(hooks_path), 'hookHashes': hook_hashes}
    return record_shape(record)


def prepare(binding, target_fd, runtime_policy_bytes, launcher_sha, helper_sha,
            *, reader=root_regular, publish=None, ensure_dir=None,
            policy_file=None, context_dir=CONTEXT_DIR):
    """Called by accepted broker as root after entry_checkout; no new grant."""
    need(os.getuid() == os.geteuid() == 0, 'root preparation required')
    need(callable(publish) and callable(ensure_dir), 'native publisher required')
    target_stat = os.fstat(target_fd)
    need(stat.S_ISDIR(target_stat.st_mode) and target_stat.st_uid == binding['uid'],
         'admitted target directory differs')
    policy_file = policy_path(binding) if policy_file is None else Path(policy_file)
    policy_bytes = reader(policy_file, MAX_POLICY)
    policy = json.loads(policy_bytes, object_pairs_hook=object_unique)
    payload = policy_payload(policy, binding, reader=reader, policy_dir=policy_file.parent.parent)
    hooks_path, hook_hashes = verify_hooks(binding, reader=reader,
                                           policy_dir=policy_file.parent.parent)
    record = make_record(binding, target_stat, policy_bytes, policy, payload,
                         runtime_policy_bytes, launcher_sha, helper_sha,
                         hooks_path, hook_hashes)
    body = encoded(record)
    need(len(body) <= MAX_CONTEXT, 'context record exceeds limit')
    identifier = sha(body)
    ensure_dir(context_dir)
    publish(context_dir / (identifier + '.json'), body, 0o644)
    need(reader(context_dir / (identifier + '.json'), MAX_CONTEXT) == body,
         'published context replay differs')
    return identifier


def consume_record(identifier, *, reader=root_regular, policy_file=None,
                   context_dir=CONTEXT_DIR, runtime_file=RUNTIME_FILE,
                   uid=None, cwd=None, git_inspect=inspect_git_hooks):
    """Agent-side complete readback. A forged selector cannot create access."""
    need(hex64(identifier), 'invalid context selector')
    uid = os.getuid() if uid is None else uid
    cwd = Path.cwd() if cwd is None else Path(cwd)
    need(uid == os.geteuid(), 'agent principal differs')
    body = reader(context_dir / (identifier + '.json'), MAX_CONTEXT)
    need(sha(body) == identifier, 'context content address differs')
    record = record_shape(json.loads(body, object_pairs_hook=object_unique))
    binding = record['binding']
    policy_file = policy_path(binding) if policy_file is None else Path(policy_file)
    need(binding['uid'] == uid and cwd == Path(binding['target']),
         'context target or principal differs')
    current = cwd.stat()
    need((current.st_dev, current.st_ino) ==
         (record['targetDevice'], record['targetInode']),
         'context target directory changed')
    runtime_bytes = reader(runtime_file, MAX_POLICY)
    runtime = json.loads(runtime_bytes, object_pairs_hook=object_unique)
    need(sha(runtime_bytes) == record['runtimePolicySha256'] and
         runtime['policy']['sourceSha256'] == binding['activeSourceSha256'] and
         runtime['files']['shell/bin/rfx.sh'] == record['launcherSha256'] and
         runtime['files']['shell/lib/codex-instruction-context.py'] == record['helperSha256'] and
         hex64(runtime['files'].get('shell/lib/codex-hook-dispatch.py')),
         'active runtime pin differs')
    policy_bytes = reader(policy_file, MAX_POLICY)
    need(sha(policy_bytes) == record['policySnapshotSha256'],
         'current policy snapshot differs')
    policy = json.loads(policy_bytes, object_pairs_hook=object_unique)
    payload = policy_payload(policy, binding, reader=reader, policy_dir=policy_file.parent.parent)
    need(policy['policyRevision'] == record['policyRevision'] and
         {row['name']: row['sha256'] for row in policy['sources']} == record['sourceHashes'] and
         payload == record['payload'].encode() and sha(payload) == record['payloadSha256'],
         'context policy or payload differs')
    hooks_path, hook_hashes = verify_hooks(binding, reader=reader,
                                           policy_dir=policy_file.parent.parent)
    need(record['gitHooksPath'] == str(hooks_path) and
         record['hookHashes'] == hook_hashes and
         git_inspect(cwd) == str(hooks_path),
         'effective Git hooksPath differs')
    return record


def consume(identifier, **kwargs):
    """Only exact validated instruction text reaches the Codex CLI."""
    return consume_record(identifier, **kwargs)['payload']


if __name__ == '__main__':
    try:
        need(len(sys.argv) == 3 and sys.argv[1] == 'consume', 'unsupported context operation')
        sys.stdout.write(consume(sys.argv[2]))
    except (ContextDenied, OSError, ValueError, UnicodeError, KeyError) as error:
        print('rfx instruction context refused: ' + str(error), file=sys.stderr)
        sys.exit(1)
