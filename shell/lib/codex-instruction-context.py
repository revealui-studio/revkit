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
import tempfile
import ctypes
import fcntl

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


def hook_config_identity(info):
    need(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid()
         and info.st_gid == os.getgid() and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) in {0o600, 0o640, 0o644}
         and info.st_size <= MAX_SOURCE, 'private Git config custody differs')
    return {'device': info.st_dev, 'inode': info.st_ino, 'mode': stat.S_IMODE(info.st_mode),
            'uid': info.st_uid, 'gid': info.st_gid}


def hook_attachment(target, target_fd, git_fd):
    target_info, git_info = os.fstat(target_fd), os.fstat(git_fd)
    for info in (target_info, git_info):
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
             and not info.st_mode & 0o022, 'retained private directory custody differs')
    named_target = Path(target).lstat()
    named_git = os.stat('.git', dir_fd=target_fd, follow_symlinks=False)
    need((named_target.st_dev, named_target.st_ino, named_git.st_dev, named_git.st_ino) ==
         (target_info.st_dev, target_info.st_ino, git_info.st_dev, git_info.st_ino),
         'retained private hook directory detached')


def hook_config_projection(target, before_generation, after_generation, *, target_fd, git_fd):
    """Private-UID Git parser and byte-only plan; returns no config contents."""
    need(before_generation is None or hex64(before_generation), 'old hook generation differs')
    need(hex64(after_generation), 'new hook generation differs')
    target = Path(target)
    before_path = None if before_generation is None else str(POLICY_DIR / 'git-hooks' / before_generation)
    after_path = str(POLICY_DIR / 'git-hooks' / after_generation)
    hook_attachment(target, target_fd, git_fd)
    fd = os.open('config', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=git_fd)
    try:
        info = os.fstat(fd); identity = hook_config_identity(info)
        raw = os.read(fd, MAX_SOURCE + 1)
        need(len(raw) == info.st_size and len(raw) <= MAX_SOURCE,
             'private Git config size differs')
        signature = lambda row: (row.st_dev, row.st_ino, row.st_mode, row.st_uid,
                                 row.st_gid, row.st_nlink, row.st_size, row.st_mtime_ns, row.st_ctime_ns)
        need(signature(info) == signature(os.fstat(fd)) == signature(os.stat('config', dir_fd=git_fd, follow_symlinks=False)),
             'private Git config changed during planning')
        clean = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
        def git(*args, pass_fds=()):
            hook_attachment(target, target_fd, git_fd)
            result = subprocess.run(['/usr/bin/git', '-C', '/proc/self/fd/' + str(target_fd), 'config', *args],
                                    env=clean, capture_output=True, timeout=15,
                                    pass_fds=tuple({target_fd, git_fd, *pass_fds}))
            need(len(result.stdout) <= MAX_SOURCE and len(result.stderr) <= MAX_SOURCE,
                 'Git config observation exceeds bound')
            return result
        keys = git('--local', '--no-includes', '--null', '--name-only', '--list')
        need(keys.returncode == 0, 'local Git config unavailable')
        names = keys.stdout.lower().split(b'\0')
        need(not any(name == b'include.path' or name.startswith(b'includeif.') for name in names),
             'included local Git config requires separate review')
        before_records = git('--local', '--no-includes', '--null', '--list')
        need(before_records.returncode == 0 and (before_records.stdout == b'' or before_records.stdout.endswith(b'\0')),
             'local Git configuration record inventory differs')
        local = git('--local', '--no-includes', '--null', '--get-all', 'core.hooksPath')
        effective = git('--includes', '--show-origin', '--null', '--get-all', 'core.hooksPath')
        # Planning exposes an explicit first-delivery state only when Git
        # proves both local and effective hook settings are absent.
        if local.returncode == effective.returncode == 1 and local.stdout == effective.stdout == b'':
            before_path = None
            before_generation = None
        if before_path is None:
            need(local.returncode == effective.returncode == 1 and local.stdout == effective.stdout == b'',
                 'initial hook delivery requires explicitly unconfigured Git hooks')
            after = raw + (b'' if raw.endswith(b'\n') else b'\n') + b'[core]\n\thooksPath = ' + after_path.encode() + b'\n'
        else:
            old = before_path.encode()
            need(local.returncode == effective.returncode == 0
                 and local.stdout == old + b'\0'
                 and effective.stdout == b'file:.git/config\0' + old + b'\0'
                 and raw.count(old) == 1, 'managed Git hook setting is foreign or ambiguous')
            after = raw.replace(old, after_path.encode(), 1)
        stage = os.memfd_create('revealfleet-git-config', os.MFD_CLOEXEC)
        try:
            os.write(stage, after); os.lseek(stage, 0, os.SEEK_SET)
            parsed = git('--no-includes', '--null', '--file', '/proc/self/fd/' + str(stage),
                         '--get-all', 'core.hooksPath', pass_fds=(stage,))
            need(parsed.returncode == 0 and parsed.stdout == after_path.encode() + b'\0',
                 'reviewed Git config after-image does not parse exactly')
            after_records = git('--no-includes', '--null', '--file', '/proc/self/fd/' + str(stage),
                                '--list', pass_fds=(stage,))
            need(after_records.returncode == 0 and after_records.stdout.endswith(b'\0'),
                 'reviewed Git config after-image record inventory differs')
            before_rows = [] if not before_records.stdout else before_records.stdout[:-1].split(b'\0')
            after_rows = after_records.stdout[:-1].split(b'\0')
            if before_path is not None:
                owned = b'core.hookspath\n' + before_path.encode()
                need(before_rows.count(owned) == 1, 'old owned Git config record differs')
                before_rows.remove(owned)
            owned = b'core.hookspath\n' + after_path.encode()
            need(after_rows.count(owned) == 1, 'new owned Git config record differs')
            after_rows.remove(owned)
            need(before_rows == after_rows, 'hook update changes unrelated Git configuration')
        finally:
            os.close(stage)
        need(signature(info) == signature(os.fstat(fd)) == signature(os.stat('config', dir_fd=git_fd, follow_symlinks=False)),
             'private Git config changed during planning')
        hook_attachment(target, target_fd, git_fd)
        projection = {'schema': 1, 'state': 'unconfigured' if before_path is None else 'managed',
            'beforeSourceSha256': before_generation, 'afterSourceSha256': after_generation,
            'beforeHooksPath': before_path, 'afterHooksPath': after_path,
            'configIdentity': identity, 'beforeSha256': sha(raw), 'afterSha256': sha(after)}
        return projection, raw, after
    finally:
        os.close(fd)


def update_git_hooks(target, projection, request_sha, operation, stage_identity=None, *, target_fd, git_fd):
    """Same checkout owner; root records stage custody before config exchange."""
    need(hex64(request_sha) and operation in {'stage', 'apply', 'verify'}, 'hook update operation differs')
    need(type(projection) is dict and set(projection) == {'schema', 'state', 'beforeSourceSha256',
         'afterSourceSha256', 'beforeHooksPath', 'afterHooksPath', 'configIdentity', 'beforeSha256', 'afterSha256'},
         'hook update projection differs')
    need(type(projection['schema']) is int and projection['schema'] == 1
         and hex64(projection['beforeSha256']) and hex64(projection['afterSha256']),
         'hook update digest differs')
    target = Path(target); directory = target / '.git'
    parent = os.dup(git_fd)
    try:
        fcntl.flock(parent, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(parent)
        raise
    stage_name = 'revealfleet-instruction-hooks-' + request_sha + '.stage'
    held = os.fstat(parent)
    need(held.st_uid == os.getuid() and not held.st_mode & 0o022, 'private Git directory custody differs')
    def attachment():
        hook_attachment(target, target_fd, parent)
    def read(name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
        try:
            info = os.fstat(fd); identity = hook_config_identity(info)
            raw = os.read(fd, MAX_SOURCE + 1)
            need(len(raw) == info.st_size and len(raw) <= MAX_SOURCE and
                 (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size) ==
                 (os.fstat(fd).st_dev, os.fstat(fd).st_ino, os.fstat(fd).st_mtime_ns,
                  os.fstat(fd).st_ctime_ns, os.fstat(fd).st_size), 'private hook data changed during read')
            return identity, raw
        finally:
            os.close(fd)
    def exists(name):
        try: os.stat(name, dir_fd=parent, follow_symlinks=False); return True
        except FileNotFoundError: return False
    try:
        attachment()
        config_identity, config = read('config')
        if sha(config) == projection['afterSha256']:
            if operation == 'stage' and stage_identity is None and projection['beforeSha256'] == projection['afterSha256']:
                need(config_identity == projection['configIdentity']
                     and inspect_git_hooks(target, target_fd=target_fd, git_fd=parent) == projection['afterHooksPath'], 'current managed hook profile changed')
                os.fsync(parent); attachment()
                return {**config_identity, 'sha256': sha(config)}
            need(stage_identity is not None and config_identity == {k:v for k,v in stage_identity.items() if k!='sha256'}
                 and stage_identity.get('sha256') == projection['afterSha256'],
                 'hook after-image lacks recorded stage custody')
            need(not exists(stage_name) and not exists('config.lock'), 'completed hook update has foreign staging')
            need(inspect_git_hooks(target, target_fd=target_fd, git_fd=parent) == projection['afterHooksPath'], 'effective hooks differ after update')
            fd = os.open('config', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
            try: os.fsync(fd)
            finally: os.close(fd)
            os.fsync(parent); attachment()
            return stage_identity
        need(operation != 'verify' and sha(config) == projection['beforeSha256']
             and config_identity == projection['configIdentity'], 'Git config before-image changed')
        observed, before, after = hook_config_projection(target, projection['beforeSourceSha256'], projection['afterSourceSha256'],
            target_fd=target_fd, git_fd=parent)
        need(observed == projection and before == config, 'reviewed hook projection changed')
        if operation == 'stage':
            need(stage_identity is None and not exists('config.lock'), 'foreign Git config lock held')
            if not exists(stage_name):
                with tempfile.NamedTemporaryFile(dir='/proc/self/fd/' + str(parent), prefix='.revealfleet-hooks-', delete=False) as stream:
                    temporary = Path(stream.name); original = os.fstat(stream.fileno()); consumed = False
                    try:
                        os.fchown(stream.fileno(), os.getuid(), projection['configIdentity']['gid'])
                        os.fchmod(stream.fileno(), projection['configIdentity']['mode'])
                        stream.write(after); stream.flush(); os.fsync(stream.fileno())
                        attachment()
                        libc = ctypes.CDLL(None, use_errno=True)
                        if libc.renameat2(parent, temporary.name.encode(), parent, stage_name.encode(), 1) != 0:
                            raise OSError(ctypes.get_errno(), 'request-bound hook stage publication refused')
                        consumed = True
                    finally:
                        if not consumed:
                            named = temporary.lstat()
                            need((named.st_dev, named.st_ino) == (original.st_dev, original.st_ino),
                                 'private hook staging identity changed; retained')
                            temporary.unlink()
            identity, raw = read(stage_name)
            need(raw == after and identity['mode'] == config_identity['mode']
                 and identity['gid'] == config_identity['gid'], 'request-bound hook stage differs')
            os.fsync(parent); attachment()
            return {**identity, 'sha256': sha(raw)}
        need(stage_identity is not None and stage_identity.get('sha256') == projection['afterSha256'],
             'recorded hook stage identity missing')
        expected_identity = {k:v for k,v in stage_identity.items() if k!='sha256'}
        if exists(stage_name):
            identity, raw = read(stage_name)
            need(identity == expected_identity and raw == after and not exists('config.lock'),
                 'recorded hook stage or conventional lock differs')
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.renameat2(parent, stage_name.encode(), parent, b'config.lock', 1) != 0:
                raise OSError(ctypes.get_errno(), 'Git config lock acquisition refused')
            os.fsync(parent)
        identity, raw = read('config.lock')
        need(identity == expected_identity and raw == after, 'Git config lock custody differs')
        current_identity, current = read('config')
        need(current_identity == config_identity and current == before, 'Git config changed before compare-and-swap')
        attachment()
        os.replace('config.lock', 'config', src_dir_fd=parent, dst_dir_fd=parent)
        os.fsync(parent)
        new_identity, new_config = read('config')
        need(new_identity == expected_identity and new_config == after
             and inspect_git_hooks(target, target_fd=target_fd, git_fd=parent) == projection['afterHooksPath'], 'Git hook publication differs')
        attachment()
        return stage_identity
    finally:
        os.close(parent)


def inspect_git_hooks(target, *, target_fd=None, git_fd=None):
    """Post-drop read-only effective config check; no Git override inherited."""
    target = Path(target)
    need(target.is_absolute(), 'Git target differs')
    clean = {name: value for name, value in os.environ.items()
             if not name.startswith('GIT_')}
    result = subprocess.run(['/usr/bin/git', '-C', str(target) if target_fd is None else '/proc/self/fd/' + str(target_fd),
                             '-c', 'core.fsmonitor=false', 'config', '--path',
                             '--get', 'core.hooksPath'], env=clean,
                            capture_output=True, timeout=15, pass_fds=tuple(fd for fd in (target_fd,git_fd) if fd is not None))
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


def _authenticated_policy(policy, binding, *, reader=root_regular, policy_dir=POLICY_DIR):
    """Authenticate one source read and retain its exact workflow projection."""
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
    return payload, workflow


def policy_payload(policy, binding, *, reader=root_regular, policy_dir=POLICY_DIR):
    """Existing data-only bytes API; it grants no native execution authority."""
    return _authenticated_policy(policy, binding, reader=reader, policy_dir=policy_dir)[0]


def workflow_shape(body, repository):
    value = json.loads(body, object_pairs_hook=object_unique)
    common = {'version', 'repository', 'rulesetId', 'prefixes',
              'integrationRefs', 'taskBranchSuffix', 'prBase'}
    # This policy supplies no RevVault workflow authority. The surrounding
    # instruction snapshot binds it to the completed native source admission;
    # empty/null fields cannot be interpreted as another repository's defaults.
    if repository == 'revealui-studio/revvault':
        need(type(value) is dict and set(value) == common | {'reviewOnly'} and
             type(value['version']) is int and value['version'] == 2 and
             value['repository'] == repository and value['reviewOnly'] is True and
             value['rulesetId'] is None and value['prefixes'] == [] and
             value['integrationRefs'] == [] and value['taskBranchSuffix'] is None and
             value['prBase'] is None,
             'RevVault requires explicit review-only policy without workflow authority')
        return value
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


def source_plan(rows, repository):
    """Validate source DATA without fabricating a completed admission binding."""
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
    workflow = workflow_shape(bodies['operational-policy.json'], repository)
    if repository == 'revealui-studio/revkit':
        need('git-conventions.md' in bodies and
             sha(bodies['git-conventions.md']) == workflow['source']['sha256'],
             'RevKit Git conventions source hash differs')
    revision = source_revision(source_rows)
    payload = assemble_payload(source_rows, bodies)
    return {'revision': revision, 'source_rows': source_rows, 'bodies': bodies,
            'payload': payload, 'workflow': workflow}


def provision_metadata(request, runtime_policy):
    """Pure request validation; this neither observes nor grants admission."""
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
    return relative


def snapshot_plan(binding, source_rows, payload):
    """Bounded byte projection, usable before a reviewed transaction commits."""
    binding_shape(binding)
    need(type(payload) is bytes and len(payload) <= MAX_PAYLOAD, 'instruction payload exceeds limit')
    snapshot = {'schema': 1, 'kind': 'codex-instruction-policy',
                'binding': binding, 'policyRevision': source_revision(source_rows),
                'sources': source_rows, 'payloadSha256': sha(payload)}
    snapshot_bytes = encoded(snapshot)
    need(len(snapshot_bytes) <= MAX_POLICY, 'policy snapshot exceeds limit')
    return snapshot, snapshot_bytes


def provision_plan(request, runtime_policy, read_binding):
    """Validate and assemble exact policy bytes before any publication."""
    need(os.getuid() == os.geteuid() == 0, 'root policy provision required')
    need(callable(read_binding), 'native admission callback required')
    relative = provision_metadata(request, runtime_policy)
    before = read_binding(relative, request['outerRequestSha256'])
    binding_shape(before)
    for request_key, binding_key in (('outerRequestSha256', 'outerRequestSha256'),
                                     ('activeSourceSha256', 'activeSourceSha256'),
                                     ('reviewEngineSourceSha256', 'reviewEngineSourceSha256'),
                                     ('ownerSnapshotSha256', 'ownerSnapshotSha256'),
                                     ('repository', 'repository'), ('targetUid', 'uid')):
        need(request[request_key] == before[binding_key],
             'provision completed admission binding differs')
    sources = source_plan(request['sources'], before['repository'])
    revision, source_rows, bodies, payload = (sources[key] for key in
        ('revision', 'source_rows', 'bodies', 'payload'))
    snapshot, snapshot_bytes = snapshot_plan(before, source_rows, payload)
    return {'before': before, 'relative': relative, 'revision': revision,
            'source_rows': source_rows, 'bodies': bodies, 'payload': payload,
            'snapshot_bytes': snapshot_bytes, 'snapshot': snapshot}


def provision(request, runtime_policy, read_binding, *, reader=root_regular,
              publish=None, ensure_dir=None, policy_dir=POLICY_DIR):
    """Root-only create-only policy data publication after native admission."""
    need(callable(publish) and callable(ensure_dir), 'native custody callbacks required')
    plan = provision_plan(request, runtime_policy, read_binding)
    snapshot = plan['snapshot']
    before, relative, revision = (plan[key] for key in ('before', 'relative', 'revision'))
    source_rows, bodies, payload, snapshot_bytes = (plan[key] for key in
        ('source_rows', 'bodies', 'payload', 'snapshot_bytes'))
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
    payload, workflow = _authenticated_policy(policy, binding, reader=reader, policy_dir=policy_file.parent.parent)
    # The current native entry drops identity but has no verified Git metadata
    # confinement profile. Do not issue instructions that imply this unsupported
    # execution contract. Source provisioning/classification remain available.
    need(workflow.get('reviewOnly') is not True,
         'review-only native entry requires verified Git filesystem confinement')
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
    payload, workflow = _authenticated_policy(policy, binding, reader=reader, policy_dir=policy_file.parent.parent)
    need(policy['policyRevision'] == record['policyRevision'] and
         {row['name']: row['sha256'] for row in policy['sources']} == record['sourceHashes'] and
         payload == record['payload'].encode() and sha(payload) == record['payloadSha256'],
         'context policy or payload differs')
    # Also refuse otherwise valid historical selectors from this generation.
    # This check does not revoke an already-running unconfined process.
    need(workflow.get('reviewOnly') is not True,
         'review-only native entry requires verified Git filesystem confinement')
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


def vendor_intent_shape(value, artifact_store):
    """Finite schema2 intent; its genuine completion remains separate evidence."""
    need(type(value) is dict and set(value) == {'schema','transitionNonce','before','after','release',
         'compatibility','projectWrites','credentialChanges','updatesPolicySha256'}, 'vendor intent shape differs')
    need(type(value['schema']) is int and value['schema'] == 2 and hex64(value['transitionNonce']) and
         (value['updatesPolicySha256'] is None or hex64(value['updatesPolicySha256'])), 'vendor intent identity differs')
    return _vendor_snapshot_details(value,artifact_store)


def legacy_vendor_intent_shape(value, artifact_store):
    """Root-recorded intent relationships only; never completed legacy history."""
    need(type(value) is dict and set(value) == {'schema','before','after','release','compatibility',
         'projectWrites','credentialChanges'} and type(value['schema']) is int and value['schema'] == 1,
         'legacy vendor intent shape differs')
    return _vendor_snapshot_details(value,artifact_store)


def _vendor_snapshot_details(value, artifact_store):
    need(value['projectWrites'] is False and value['credentialChanges'] == 'none', 'vendor intent scope differs')
    left, right = value['before'], value['after']
    for snapshot in (left,right):
        need(type(snapshot) is dict and set(snapshot) == {'policy','files','executableSha256'} and
             type(snapshot['policy']) is dict and type(snapshot['files']) is dict and
             type(snapshot['executableSha256']) is dict, 'vendor snapshot shape differs')
    before, after = left['policy'], right['policy']
    need(type(before.get('agents')) is dict and type(after.get('agents')) is dict and
         set(before['agents']) == set(after['agents']) and 'codex' in before['agents'], 'vendor principals differ')
    expected = json.loads(json.dumps(left))
    expected['policy']['agents']['codex'] = after['agents']['codex']
    expected['executableSha256']['codex'] = right['executableSha256'].get('codex')
    need(expected == right and left != right and hex64(right['executableSha256'].get('codex')),
         'vendor exchange changes unrelated runtime state')
    for profile in (before['agents']['codex'],after['agents']['codex']):
        need(type(profile) is dict and set(profile) == {'uid','artifactRoot','artifactSha256','executable'} and
             type(profile['uid']) is int and profile['uid'] > 0 and hex64(profile['artifactSha256']),
             'vendor profile differs')
        root = Path(artifact_store) / profile['artifactSha256']
        need(profile['artifactRoot'] == str(root) and profile['executable'] == str(root / 'bin/codex'),
             'vendor artifact namespace differs')
    need(before['agents']['codex']['uid'] == after['agents']['codex']['uid'], 'vendor principal changed')
    proof, release = value['compatibility'], value['release']
    need(type(proof) is dict and set(proof) == {'version','cliContract','mcpConfiguration','nativeInstructions',
         'syntheticModelTurn','externalNetwork','credentialsUsed'} and proof['externalNetwork'] is False and
         proof['credentialsUsed'] is False and all(proof[k] == 'PASS' for k in
         ('cliContract','mcpConfiguration','nativeInstructions','syntheticModelTurn')), 'vendor compatibility differs')
    need(type(release) is dict and set(release) in ({'supplier','version','url','size','sha256'}, {'rollbackOf','version'}) and
         type(release['version']) is str and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+',release['version']) and
         proof['version'] == 'codex-cli ' + release['version'], 'vendor release differs')
    if 'rollbackOf' in release:
        need(hex64(release['rollbackOf']), 'vendor rollback reference differs')
    else:
        need(type(release['url']) is str and len(release['url']) <= 4096 and
             release['supplier'] == 'https://github.com/openai/codex' and
             release['url'] == 'https://github.com/openai/codex/releases/download/rust-v' + release['version'] +
             '/codex-package-x86_64-unknown-linux-musl.tar.gz' and
             type(release['size']) is int and 0 < release['size'] <= 300000000 and hex64(release['sha256']),
             'vendor supplier differs')
    return value


def vendor_completion(value, identifier):
    return {'schema':1,'kind':'vendor-transition-completion','status':'complete','receiptSha256':identifier,
            'beforeSha256':sha(encoded(value['before'])),'afterSha256':sha(encoded(value['after']))}


def source_edge(value, source_identity):
    need(type(value) is dict and set(value) == {'status','requestSha256','request'} and
         value['status'] == 'complete' and sha(encoded(value['request'])) == value['requestSha256'],
         'completed source receipt required')
    edge = value['request']
    need(type(edge) is dict and set(edge) == {'schema','mode','direction','engineSourceSha256','transitionNonce',
         'sourceRoot','sourceFiles','before','after','beforeTransport','afterTransport','rollbackOf'} and
         type(edge['schema']) is int and edge['schema'] == 1 and edge['mode'] == 'source-only' and
         edge['direction'] == 'forward' and edge['rollbackOf'] is None, 'forward source-only edge required')
    before,after = edge['before'],edge['after']
    need(type(before) is dict and type(after) is dict and set(before) == set(after) ==
         {'policy','files','executableSha256'} and before != after and
         before['executableSha256'] == after['executableSha256'], 'source exchange differs')
    source_identity(before['policy'],after['policy'],False)
    need(before['policy']['agents'] == after['policy']['agents'] and edge['sourceFiles'] == after['files'] and
         edge['engineSourceSha256'] == after['policy']['sourceSha256'], 'source edge changes vendor binding')
    return before,after


def runtime_renewal_lineage(request, binding, policy_bytes, identity, current, *, reader, policy_dir,
                            artifact_store, source_identity, expected_acceptance=None):
    """Historical root DATA authentication, never a live grant or provider query."""
    context_sha = request['priorLaunchContextSha256']
    raw = reader(policy_dir / 'launch-contexts' / (context_sha + '.json'),MAX_CONTEXT)
    need(sha(raw) == context_sha, 'historical context address differs')
    context = record_shape(json.loads(raw,object_pairs_hook=object_unique))
    need(raw == encoded(context) and context['binding'] == binding and
         context['policySnapshotSha256'] == sha(policy_bytes) and
         context['targetDevice'] == identity['device'] and context['targetInode'] == identity['inode'],
         'historical context custody differs')
    old_policy = json.loads(policy_bytes,object_pairs_hook=object_unique)
    payload = policy_payload(old_policy,binding,reader=reader,policy_dir=policy_dir)
    need(context['policyRevision'] == old_policy['policyRevision'] and
         context['sourceHashes'] == {row['name']:row['sha256'] for row in old_policy['sources']} and
         context['payloadSha256'] == old_policy['payloadSha256'] and context['payload'].encode() == payload,
         'historical instruction payload differs')
    migration = request['schema'] == 6
    if migration:
        need(type(expected_acceptance) is dict and expected_acceptance and
             type(request.get('currentRuntimeAcceptance')) is dict and
             request['currentRuntimeAcceptance'] == expected_acceptance, 'explicit current-runtime acceptance required')
    refs = request['transitionReceipts']
    allowed = {'source','vendor'} | ({'legacy-vendor-intent'} if migration else set())
    need(type(refs) is list and 0 < len(refs) <= 16 and all(type(row) is dict and
         set(row) == {'kind','sha256'} and row['kind'] in allowed and hex64(row['sha256'])
         for row in refs) and len({row['sha256'] for row in refs}) == len(refs), 'runtime lineage references differ')
    need(not migration or any(row['kind'] == 'legacy-vendor-intent' for row in refs), 'migration requires legacy intent')
    previous = None
    seen_sources = {binding['activeSourceSha256']}
    def legacy_vendor(identifier):
        body = reader(policy_dir / 'updates' / (identifier + '.json'),2*1024*1024,mode=0o644)
        need(sha(body) == identifier, 'legacy intent address differs')
        value = legacy_vendor_intent_shape(json.loads(body,object_pairs_hook=object_unique),artifact_store)
        need(body == encoded(value), 'legacy intent is not canonical')
        return value
    def vendor(identifier):
        body = reader(policy_dir / 'updates' / (identifier + '.json'),2*1024*1024,mode=0o600)
        need(sha(body) == identifier, 'vendor receipt address differs')
        value = vendor_intent_shape(json.loads(body,object_pairs_hook=object_unique),artifact_store)
        need(body == encoded(value), 'vendor receipt is not canonical')
        complete = reader(policy_dir / 'updates' / (identifier + '.complete.json'),65536,mode=0o600)
        need(complete == encoded(vendor_completion(value,identifier)), 'completed vendor evidence required')
        return value
    for row in refs:
        identifier = row['sha256']
        if row['kind'] == 'source':
            body = reader(policy_dir / 'source-transitions' / (identifier + '.json'),2*1024*1024,mode=0o600)
            need(sha(body) == identifier, 'source receipt address differs')
            value = json.loads(body,object_pairs_hook=object_unique)
            need(body == encoded(value), 'source receipt is not canonical')
            before,after = source_edge(value,source_identity)
            if before['policy']['sourceSha256'] != after['policy']['sourceSha256']:
                need(after['policy']['sourceSha256'] not in seen_sources, 'source lineage revisits generation')
                seen_sources.add(after['policy']['sourceSha256'])
        else:
            read_intent = legacy_vendor if row['kind'] == 'legacy-vendor-intent' else vendor
            value = read_intent(identifier);before,after = value['before'],value['after']
            if 'rollbackOf' in value['release']:
                original = read_intent(value['release']['rollbackOf'])
                need('rollbackOf' not in original['release'] and original['before'] == after and
                     original['after'] == before, 'vendor inverse does not match its declared original evidence')
        for snapshot in (before,after):
            policy = snapshot['policy']
            need(sha(json.dumps(snapshot['files'],sort_keys=True,separators=(',',':')).encode()) == policy['sourceSha256'] and
                 policy['operatorUid'] == current['policy']['operatorUid'] and
                 policy['operatorHome'] == current['policy']['operatorHome'] and
                 set(policy['agents']) == set(current['policy']['agents']) and
                 all(type(profile['uid']) is int and profile['uid'] == current['policy']['agents'][role]['uid']
                     for role,profile in policy['agents'].items()), 'runtime lineage principals or source differ')
        if previous is None:
            need(sha(encoded(before)) == context['runtimePolicySha256'] and
                 before['policy']['sourceSha256'] == binding['activeSourceSha256'] and
                 before['files']['shell/bin/rfx.sh'] == context['launcherSha256'] and
                 before['files']['shell/lib/codex-instruction-context.py'] == context['helperSha256'],
                 'historical runtime anchor differs')
        else:need(previous == before, 'runtime lineage is discontinuous')
        previous = after
    need(previous == current, 'runtime lineage does not reach actual current snapshot')
    return context


if __name__ == '__main__':
    try:
        need(len(sys.argv) == 3 and sys.argv[1] == 'consume', 'unsupported context operation')
        sys.stdout.write(consume(sys.argv[2]))
    except (ContextDenied, OSError, ValueError, UnicodeError, KeyError) as error:
        print('rfx instruction context refused: ' + str(error), file=sys.stderr)
        sys.exit(1)
