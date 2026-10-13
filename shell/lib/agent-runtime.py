"""Maintained Linux principal boundary for the three RevKit launchers.

Only bootstrap provisions principals/source; the accepted updater changes
vendor bindings. No credential input, token delivery, private GitHub API,
operator checkout copying, or caller-selected privileged command.
"""
import ctypes
import contextlib
import fcntl
import hashlib
import grp
import json
import shutil
import os
from pathlib import Path
import pwd
import stat
import subprocess
import sys
import tempfile
import tarfile
import urllib.request
import urllib.parse
import platform
import re
import io

POLICY = Path('/etc/revealfleet/agents/runtime.json')
UPGRADE = POLICY.with_name('upgrade.json')
INSTALL = Path('/usr/local/lib/revkit')
STATE = Path('/var/lib/revealfleet/agents')
ROLES = {'claude': 'rfc.sh', 'codex': 'rfx.sh', 'grok': 'rfg.sh'}
HELPERS = ('revealui-mcp-mint.sh', 'revealui-mcp-smoke.sh')
BROKER = INSTALL / 'agent-runtime.py'
SUDOERS = Path('/etc/sudoers.d/revealfleet-agents')
PATH = '/usr/local/bin:/usr/bin:/bin'
UPDATES = POLICY.with_name('updates.json')
UPDATE_STATUS = POLICY.with_name('updates-status.json')
UPDATE_HISTORY = POLICY.parent / 'updates'
UPDATE_SERVICE = Path('/etc/systemd/system/revealfleet-agent-updates.service')
UPDATE_TIMER = Path('/etc/systemd/system/revealfleet-agent-updates.timer')
REVIEW_REPOSITORIES = {
    'revealui-studio/revdev': 'revdev',
    'revealui-studio/revkit': 'revkit',
    'RevealUIStudio/revealui': 'revealui',
    'revealui-studio/revvault': 'revvault',
}


def review_identifier(value):
    require(type(value) is str and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', value) is not None)
    return value


def review_ref(value):
    require(type(value) is str and len(value) <= 255 and value.startswith('refs/heads/'))
    branch = value.removeprefix('refs/heads/')
    require(branch != 'HEAD')
    for part in branch.split('/'):
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', part) is not None
                and '..' not in part and not part.endswith(('.', '.lock')))
    return value


def review_record_path(path):
    try:
        parts = path.relative_to(POLICY.parent / 'checkouts').parts
        require(len(parts) == 3 and parts[0] in ROLES)
        review_identifier(parts[1])
        require(parts[2] in {slug + '.json' for slug in REVIEW_REPOSITORIES.values()})
        return True
    except (ValueError, Denied):
        return False


class Denied(Exception):
    pass


def require(value, reason=None):
    if not value:
        # Report only the owning invariant location, never policy values,
        # credential environment, caller arguments or store contents.
        caller = sys._getframe(1)
        raise Denied('revealfleet_agent_runtime_denied: ' + (reason or caller.f_code.co_name + ':' + str(caller.f_lineno)))


def immutable(path):
    path = Path(path)
    require(path.is_absolute())
    for item in [path, *path.parents]:
        info = item.lstat()
        require(not stat.S_ISLNK(info.st_mode) and info.st_uid == 0
                and not info.st_mode & 0o022)
    return path


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def source_files(root):
    files = [Path('bootstrap.sh'), *[Path('shell/bin') / name for name in (*ROLES.values(), *HELPERS)]]
    files += [p.relative_to(root) for p in (root / 'shell/lib').rglob('*')
              if p.is_file() and p.suffix in {'.sh', '.py'} and '__pycache__' not in p.parts]
    files += [Path('shell/grok-home/AGENTS.md')]
    return {str(p): hashlib.sha256(candidate_read(root, str(p))).hexdigest() for p in sorted(files)}


def source_digest(files):
    return hashlib.sha256(json.dumps(files, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def artifact_files(root, custody=True):
    root = immutable(root) if custody else Path(root)
    require(root.is_dir() and root == root.resolve())
    files = {}
    for item in sorted(root.rglob('*')):
        info = item.lstat()
        name = str(item.relative_to(root))
        if stat.S_ISLNK(info.st_mode):
            # Internal aliases are part of a distribution, not authority to
            # load mutable code or resources from outside its reviewed root.
            require(item.resolve(strict=True).is_relative_to(root))
            if custody:
                require(info.st_uid == 0)
                immutable(item.resolve(strict=True))
            files[name] = {'link': os.readlink(item)}
        else:
            if custody:
                immutable(item)
            require(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode))
            files[name] = {'mode': stat.S_IMODE(info.st_mode),
                           **({'sha256': digest(item)} if item.is_file() else {'directory': True})}
    require(files)
    return files


def candidate_files(root):
    root = Path(root)
    if root.is_file() and not root.is_symlink():
        return {root.name: {'mode': stat.S_IMODE(root.stat().st_mode), 'sha256': digest(root)}}
    return artifact_files(root, custody=False)


def artifact_digest(root):
    return source_digest(artifact_files(root))


def home(role):
    return STATE / role / 'home'


def private_dir(path, uid):
    info = Path(path).lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid
            and info.st_mode & 0o7777 == 0o700)


def validate_input(policy, legacy_upgrade=False):
    require(type(policy) is dict and set(policy) == {
        'schema', 'operatorUid', 'operatorHome', 'sourceSha256', 'agents'})
    require(type(policy['schema']) is int and
            (policy['schema'] == 2 or legacy_upgrade and policy['schema'] == 1),
            'schema 2 full vendor artifact bindings required')
    require(type(policy['operatorUid']) is int)
    operator = pwd.getpwuid(policy['operatorUid'])
    require(policy['operatorHome'] == operator.pw_dir)
    private_dir(policy['operatorHome'], operator.pw_uid)
    require(type(policy['sourceSha256']) is str and len(policy['sourceSha256']) == 64
            and all(c in '0123456789abcdef' for c in policy['sourceSha256']))
    require(type(policy['agents']) is dict and set(policy['agents']) == set(ROLES))
    ids = []
    for role, profile in policy['agents'].items():
        fields = {'uid', 'executable'}
        if policy['schema'] == 2:
            fields |= {'artifactRoot', 'artifactSha256'}
        require(type(profile) is dict and set(profile) == fields)
        uid = profile['uid']
        require(type(uid) is int and 10000 <= uid <= 60000 and uid != operator.pw_uid)
        ids.append(uid)
        executable = immutable(profile['executable'])
        require(executable.is_file() and os.access(executable, os.X_OK))
        if policy['schema'] == 2:
            artifact = immutable(profile['artifactRoot'])
            require(executable == executable.resolve() and executable.is_relative_to(artifact) and artifact.is_dir())
            expected = profile['artifactSha256']
            require(type(expected) is str and len(expected) == 64 and all(c in '0123456789abcdef' for c in expected))
            require(artifact_digest(artifact) == expected,
                    'vendor distribution digest differs from accepted artifact')
    require(len(set(ids)) == 3)


def account(role, uid):
    entry = pwd.getpwnam('revealfleet-' + role)
    require(entry.pw_uid == uid == entry.pw_gid and entry.pw_dir == str(home(role))
            and entry.pw_shell == '/usr/sbin/nologin')
    require(set(os.getgrouplist(entry.pw_name, uid)) == {uid})
    group = grp.getgrgid(uid)
    require(group.gr_name == entry.pw_name and set(group.gr_mem) <= {entry.pw_name})
    return entry


def load():
    require(not UPGRADE.exists(), 'reviewed source upgrade pending; resume the accepted bootstrap request')
    try:
        POLICY.lstat()
    except FileNotFoundError:
        raise Denied('revealfleet_agent_runtime_denied: runtime policy absent; accepted bootstrap provisioning required')
    immutable(POLICY)
    stored = json.loads(POLICY.read_text())
    require(set(stored) == {'policy', 'files', 'executableSha256'})
    policy = stored['policy']
    validate_input(policy)
    root = INSTALL / 'agent-runtime' / policy['sourceSha256']
    require(source_digest(stored['files']) == policy['sourceSha256'])
    require(source_files(root) == stored['files'])
    for name in stored['files']:
        immutable(root / name)
    require(digest(immutable(Path(__file__))) == stored['files']['shell/lib/agent-runtime.py'])
    for name in HELPERS:
        require(digest(immutable(Path('/usr/local/bin') / name)) == stored['files']['shell/bin/' + name])
    for role, profile in policy['agents'].items():
        account(role, profile['uid'])
        immutable(home(role).parent)
        private_dir(home(role), profile['uid'])
        # Root validates every checkout before dropping privilege. A runtime
        # principal may inspect only its own private checkout; inspecting a
        # different agent's home would correctly fail kernel permission checks.
        if os.getuid() in {0, profile['uid']}:
            private_dir(home(role) / 'revealfleet', profile['uid'])
        require(digest(profile['executable']) == stored['executableSha256'][role])
    return policy, root


def environment(policy, role):
    return {'HOME': str(home(role)), 'USER': 'revealfleet-' + role,
            'LOGNAME': 'revealfleet-' + role, 'PATH': PATH, 'LANG': 'C.UTF-8',
            'REVEALFLEET_ROOT': str(home(role) / 'revealfleet'),
            'REVEALFLEET_AGENT_EXECUTABLE': policy['agents'][role]['executable']}


def kernel(role, policy):
    uid = policy['agents'][role]['uid']
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    require([int(v) for v in status['Uid'].split()] == [uid] * 4)
    require([int(v) for v in status['Gid'].split()] == [uid] * 4)
    require(set(os.getgroups()) <= {uid} and status['NoNewPrivs'].strip() == '1')
    require(all(int(status[name].strip(), 16) == 0 for name in ['CapInh', 'CapPrm', 'CapEff', 'CapAmb']))
    for key, value in environment(policy, role).items():
        require(os.environ.get(key) == value)
    forbidden = ('GH_', 'GITHUB_', 'GIT_', 'SSH_', 'REVVAULT_', 'LD_', 'PYTHON_', 'REVEALFLEET_PUBLISHER_')
    require(not any(key.startswith(forbidden) or key in {'BASH_ENV', 'ENV', 'NODE_OPTIONS', 'CODEX_HOME', 'GROK_HOME'} for key in os.environ))
    require(Path.cwd().is_relative_to(home(role) / 'revealfleet'))


def enter(role, relative, args):
    require(os.getuid() == 0 and os.geteuid() == 0 and role in ROLES)
    policy, root = load()
    # Root is trusted; sudo's authenticated caller metadata must match the
    # configured operator. The agent has neither sudo membership nor a grant.
    if 'SUDO_UID' in os.environ:
        require(os.environ['SUDO_UID'] == str(policy['operatorUid']))
    target = home(role) / 'revealfleet' / relative
    require(not Path(relative).is_absolute() and '..' not in Path(relative).parts)
    require(target.resolve().is_relative_to(home(role) / 'revealfleet'))
    require(target.is_dir())
    env = environment(policy, role)
    os.chdir(target)
    uid = policy['agents'][role]['uid']
    for descriptor in range(3):
        info = os.fstat(descriptor)
        access = fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ACCMODE
        require(not stat.S_ISREG(info.st_mode) or info.st_uid == uid or access == os.O_WRONLY)
    # Environment scrubbing alone does not close already-open owner stores or
    # credential sockets. Preserve only the interactive standard streams.
    # Enumerate actual descriptors: a caller may lower its limits after opening
    # a high-numbered credential FD, so the current soft limit is insufficient.
    for descriptor in os.listdir('/proc/self/fd'):
        if int(descriptor) >= 3:
            try:
                os.close(int(descriptor))
            except OSError:
                pass  # The enumeration directory FD has already closed.
    drop_identity(uid)
    os.execve('/bin/bash', ['/bin/bash', str(root / 'shell/bin' / ROLES[role]), *args], env)


def guard(role, launcher, args, verify=False):
    require(sys.platform == 'linux' and role in ROLES)
    policy, root = load()
    launcher = Path(launcher).resolve()
    accepted = [root / 'shell/bin' / ROLES[role], Path('/usr/local/bin') / ROLES[role]]
    require(launcher in accepted, 'launcher is not an accepted installed artifact; use the bootstrap-managed command')
    immutable(launcher)
    require(digest(launcher) == source_files(root)['shell/bin/' + ROLES[role]])
    if os.getuid() == policy['agents'][role]['uid']:
        kernel(role, policy)
        return
    require(not verify)
    require(os.getuid() == policy['operatorUid'])
    operator_fleet = Path(policy['operatorHome']) / 'revealfleet'
    relative = Path.cwd().relative_to(operator_fleet)
    clean = {'PATH': PATH, 'LANG': 'C.UTF-8'}
    command = ['/usr/bin/python3', '-I', str(BROKER), 'enter', role, str(relative), *args]
    if os.getuid() == 0:
        os.execve(command[0], command, clean)
    else:
        os.execve('/usr/bin/sudo', ['/usr/bin/sudo', '-n', '--', *command], clean)


def ensure_dir(path, uid=0, mode=0o755):
    path = Path(path)
    if not path.exists():
        immutable(path.parent)
        path.mkdir(mode=mode)
        os.chown(path, uid, uid)
        os.chmod(path, mode)
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and info.st_gid == uid
            and info.st_mode & 0o7777 == mode)


def publish(path, data, mode=0o644, replace_code=False):
    immutable(path.parent)
    if path.exists():
        immutable(path)
        require(path.is_file() and path.stat().st_mode & 0o7777 == mode)
        if path.read_bytes() == data:
            return
        require(replace_code and not POLICY.exists() and path in {BROKER, *[Path('/usr/local/bin') / name for name in (*ROLES.values(), *HELPERS)]})
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            if replace_code and path.exists():
                os.replace(temporary, path)  # Reviewed fixed code only, before policy activation.
            else:
                os.link(temporary, path)  # No-clobber for policy, versioned code and all data.
        finally:
            temporary.unlink(missing_ok=True)
    fd = os.open(path.parent, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + '\n').encode()


def candidate_read(root, name):
    # Candidates are mutable. Open every component without following links;
    # only bytes matching the reviewed manifest become immutable root code.
    path = Path(root) / name
    require(path.is_absolute() and '..' not in path.parts)
    fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        child = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        with os.fdopen(child, 'rb') as stream:
            require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode))
            return stream.read()
    finally:
        os.close(fd)


def preparation_plan(operator_uid, candidates):
    require(len(candidates) == 5 and operator_uid == os.getuid())
    operator = pwd.getpwuid(operator_uid)
    source = Path(__file__).resolve().parents[2]
    profiles = {}
    for offset, (role, path) in enumerate(zip(ROLES, candidates[:3])):
        root = Path(path).resolve(strict=True)
        files = candidate_files(root)
        executable = 'bin/codex' if role == 'codex' else root.name
        require(executable in files and 'sha256' in files[executable])
        uid = 19011 + offset
        try:
            existing = pwd.getpwuid(uid)
            require(existing.pw_name == 'revealfleet-' + role)
        except KeyError:
            pass
        profiles[role] = {'uid': uid, 'root': str(root), 'files': files,
                          'executable': executable,
                          'provenance': 'Reviewed local vendor candidate; complete manifest pinned in preparation request. Upstream authenticity is a separate evidence claim.'}
    tools = {}
    for name, path in zip(('revvault', 'node'), candidates[3:]):
        tool = Path(path).resolve(strict=True)
        tools[name] = {'path': str(tool), 'sha256': digest(tool),
                       'provenance': 'Reviewed local release executable; no operator data or credentials imported.'}
    request = {'schema': 1, 'operatorUid': operator_uid, 'operatorHome': operator.pw_dir,
            'operatorHomeMode': stat.S_IMODE(Path(operator.pw_dir).lstat().st_mode),
            'sourceRoot': str(source), 'sourceFiles': source_files(source), 'agents': profiles,
            'tools': tools}
    if POLICY.exists():
        current = json.loads(immutable(POLICY).read_text())['policy']
        require(current['operatorUid'] == operator_uid and current['operatorHome'] == operator.pw_dir)
        if current['sourceSha256'] != source_digest(request['sourceFiles']):
            request['previousSourceSha256'] = current['sourceSha256']
    return request


def prepare(request_path, expected):
    """Publish digest-reviewed candidate bytes into custody, then provision.

    The request digest binds the root invocation's explicit acceptance. No
    vendor execution, credential import, arbitrary destination or overwrite.
    """
    require(sys.platform == 'linux' and os.getuid() == os.geteuid() == 0)
    data = candidate_read(Path(request_path).parent, Path(request_path).name)
    require(hashlib.sha256(data).hexdigest() == expected, 'reviewed preparation request digest differs')
    request = json.loads(data)
    previous = request.pop('previousSourceSha256', None)
    require(previous is None or (type(previous) is str and len(previous) == 64
            and all(c in '0123456789abcdef' for c in previous)))
    require(set(request) == {'schema', 'operatorUid', 'operatorHome', 'operatorHomeMode',
                             'sourceRoot', 'sourceFiles', 'agents', 'tools'})
    require(type(request['schema']) is int and request['schema'] == 1)
    require(type(request['operatorUid']) is int and request['operatorUid'] != 0)
    operator = pwd.getpwuid(request['operatorUid'])
    require(request['operatorHome'] == operator.pw_dir)
    immutable(Path(operator.pw_dir).parent)
    info = Path(operator.pw_dir).lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == operator.pw_uid)
    require(type(request['operatorHomeMode']) is int)
    require(info.st_mode & 0o7777 in {request['operatorHomeMode'], 0o700})
    files = request['sourceFiles']
    require(type(files) is dict and files == source_files(Path(request['sourceRoot'])))
    if POLICY.exists():
        current = json.loads(immutable(POLICY).read_text())['policy']['sourceSha256']
        require(current == (previous if previous is not None else source_digest(files)),
                'source change requires the reviewed current previousSourceSha256')
    require(Path(__file__).resolve() == Path(request['sourceRoot']) / 'shell/lib/agent-runtime.py')
    require(set(request['agents']) == set(ROLES) and set(request['tools']) == {'revvault', 'node'})
    candidates = {}
    for role, profile in request['agents'].items():
        require(set(profile) == {'uid', 'root', 'files', 'executable', 'provenance'})
        require(type(profile['uid']) is int and 10000 <= profile['uid'] <= 60000)
        require(type(profile['provenance']) is str and profile['provenance'])
        require(profile['files'] == candidate_files(profile['root']))
        executable = Path(profile['executable'])
        require(not executable.is_absolute() and '..' not in executable.parts)
        require(str(executable) in profile['files'] and 'sha256' in profile['files'][str(executable)])
        candidates[role] = profile
    require(len({p['uid'] for p in candidates.values()}) == 3)
    tools = {}
    for name, tool in request['tools'].items():
        require(set(tool) == {'path', 'sha256', 'provenance'} and tool['provenance'])
        payload = candidate_read(Path(tool['path']).parent, Path(tool['path']).name)
        require(hashlib.sha256(payload).hexdigest() == tool['sha256'])
        tools[name] = payload
    for path in [INSTALL, Path('/usr/local/bin'), SUDOERS.parent]:
        immutable(path)
    source = INSTALL / 'artifacts' / source_digest(files)
    for path in [INSTALL / 'artifacts', source]:
        ensure_dir(path)
    for name, sha in files.items():
        payload = candidate_read(request['sourceRoot'], name)
        require(hashlib.sha256(payload).hexdigest() == sha)
        target = source / name
        for parent in reversed(target.relative_to(source).parents):
            if str(parent) != '.':
                ensure_dir(source / parent)
        publish(target, payload, 0o755 if name.startswith('shell/bin/') else 0o644)
    agents = {}
    for role, profile in candidates.items():
        artifact = INSTALL / 'vendor-artifacts' / source_digest(profile['files'])
        ensure_dir(INSTALL / 'vendor-artifacts')
        ensure_dir(artifact)
        for name, entry in profile['files'].items():
            target = artifact / name
            if 'directory' in entry:
                require(not entry['mode'] & 0o7022)
                ensure_dir(target, mode=entry['mode'])
            elif 'sha256' in entry:
                require(not entry['mode'] & 0o7022)
                candidate = Path(profile['root'])
                payload = candidate_read(candidate.parent if candidate.is_file() else candidate, name)
                require(hashlib.sha256(payload).hexdigest() == entry['sha256'])
                publish(target, payload, entry['mode'])
            else:
                require(set(entry) == {'link'})
                link = Path(entry['link'])
                require(not link.is_absolute())
                require((target.parent / link).resolve().is_relative_to(artifact))
                if not target.exists() and not target.is_symlink():
                    target.symlink_to(entry['link'])
                require(target.is_symlink() and os.readlink(target) == entry['link'] and target.lstat().st_uid == 0)
        require(artifact_digest(artifact) == source_digest(profile['files']))
        agents[role] = {'uid': profile['uid'], 'executable': str(artifact / profile['executable']),
                        'artifactRoot': str(artifact), 'artifactSha256': artifact_digest(artifact)}
    for name, payload in tools.items():
        publish(Path('/usr/local/bin') / name, payload, 0o755)
    policy = {'schema': 2, 'operatorUid': operator.pw_uid, 'operatorHome': operator.pw_dir,
              'sourceSha256': source_digest(files), 'agents': agents}
    # Home privacy is an explicit checked transition in the reviewed model.
    os.chmod(operator.pw_dir, 0o700, follow_symlinks=False)
    validate_input(policy)
    if previous is not None:
        policy['previousSourceSha256'] = previous
    policy_path = source / 'agent-runtime-policy.json'
    publish(policy_path, encoded(policy))
    publish(source / 'acceptance.json', data)
    provision(source, policy_path)


def transport_policy(policy):
    # Numeric UID avoids shell/sudoers interpolation of operator account names.
    # The only privileged entry point is the immutable broker, whose enter()
    # validates role, relative checkout, policy and caller before dropping UID.
    commands = ', '.join('/usr/bin/python3 -I ' + str(BROKER) + ' enter ' + role + ' *'
                         for role in ROLES)
    return ('# Maintained by accepted revealfleet runtime bootstrap.\n'
            '#' + str(policy['operatorUid']) + ' ALL=(root) NOPASSWD: ' + commands + '\n').encode()


def provision_transport(policy):
    immutable('/usr/sbin/visudo')
    immutable(SUDOERS.parent)
    data = transport_policy(policy)
    # Validate syntax before publishing a root-owned, create-only narrow grant.
    # Repeated provisioning cannot silently change existing execution authority.
    with tempfile.NamedTemporaryFile(dir=SUDOERS.parent) as stream:
        os.fchmod(stream.fileno(), 0o440)
        stream.write(data)
        stream.flush()
        result = subprocess.run(['/usr/sbin/visudo', '-c', '-f', stream.name],
                                env={'PATH': PATH}, capture_output=True)
        require(result.returncode == 0)
    publish(SUDOERS, data, 0o440)


def provision_commands():
    # Canonical short names resolve to the same digest-bound .sh launchers.
    # No copied wrapper, PATH-selected implementation or source-tree fallback.
    directory = immutable('/usr/local/bin')
    # Admit the complete set before modifying any command. Historical absolute
    # links to the same maintained installed launcher are safe to converge;
    # unrelated/custom entries remain collisions, even when root-owned.
    for name in ROLES.values():
        target = directory / name.removesuffix('.sh')
        if target.exists() or target.is_symlink():
            info = target.lstat()
            require(stat.S_ISLNK(info.st_mode) and info.st_uid == 0
                    and os.readlink(target) in {name, str(directory / name)},
                    'installed command collision; only maintained launcher links may be migrated')
    for name in ROLES.values():
        target = directory / name.removesuffix('.sh')
        if target.is_symlink() and os.readlink(target) == str(directory / name):
            with tempfile.TemporaryDirectory(prefix='.revealfleet-command-', dir=directory) as stage:
                link = Path(stage) / 'command'
                link.symlink_to(name)
                os.replace(link, target)
            sync_directory(directory)
        if not target.exists() and not target.is_symlink():
            target.symlink_to(name)
            sync_directory(directory)
        info = target.lstat()
        require(stat.S_ISLNK(info.st_mode) and info.st_uid == 0
                and os.readlink(target) == name)


def operator_commands():
    # Ordinary operator bootstrap owns migration of its historical PATH links.
    # Never run this under privilege for another user or follow an arbitrary
    # HOME. Runtime provisioning owns the destinations and admission policy.
    operator = pwd.getpwuid(os.getuid())
    require(os.getuid() == os.geteuid())
    directory = Path(operator.pw_dir) / '.local/bin'
    directory.mkdir(parents=True, exist_ok=True)
    require(directory.resolve().is_relative_to(Path(operator.pw_dir).resolve()))
    targets = []
    for name in ROLES.values():
        target = directory / name.removesuffix('.sh')
        destination = Path('/usr/local/bin') / name
        if target.exists() or target.is_symlink():
            info = target.lstat()
            require(stat.S_ISLNK(info.st_mode) and info.st_uid == operator.pw_uid,
                    'operator command collision; preserve custom entry for owner disposition')
            historical = Path(operator.pw_dir) / 'revealfleet/revkit/shell/bin' / name
            require(target.resolve() in {destination, historical},
                    'operator command collision; only maintained launcher links may be migrated')
        targets.append((target, destination))
    # Validate every collision before changing any entry. Replace only owned
    # known launcher links, preserving unrelated custom command files.
    for target, destination in targets:
        with tempfile.TemporaryDirectory(prefix='.revealfleet-command-', dir=directory) as stage:
            link = Path(stage) / 'command'
            link.symlink_to(destination)
            os.replace(link, target)
    print(json.dumps({'status': 'command links installed', 'activation': 'unchanged'}))


def replace_published(path, data, expected):
    # Only fixed code, activation policy and fixed root provenance records may be exchanged.
    require(path in {POLICY, BROKER, *[Path('/usr/local/bin') / name for name in (*ROLES.values(), *HELPERS)], UPDATES, UPDATE_STATUS, UPDATE_SERVICE, UPDATE_TIMER, *[POLICY.parent / 'checkouts' / (role + '.json') for role in ROLES]} or review_record_path(path))
    immutable(path)
    require(path.is_file() and path.stat().st_nlink == 1)
    if path.read_bytes() == data:
        return
    require(digest(path) == expected)
    mode = path.stat().st_mode & 0o7777
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(temporary, path)
            sync_directory(path.parent)
        finally:
            temporary.unlink(missing_ok=True)


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def upgrade_plan(policy, files, previous):
    require(POLICY.exists())
    current = json.loads(immutable(POLICY).read_text())
    if UPGRADE.exists():
        immutable(UPGRADE)
        journal = json.loads(UPGRADE.read_text())
        require(set(journal) == {'before', 'after'})
        before, after = journal['before'], journal['after']
        require(current in [before, after])
    else:
        before = current
        after = {'policy': policy, 'files': files, 'executableSha256': before['executableSha256']}
    require(set(before) == set(after) == {'policy', 'files', 'executableSha256'})
    # Schema 1 is historical executable-only custody. Only an explicit reviewed
    # source CAS may add complete artifact bindings; new admission never uses it.
    validate_input(before['policy'], legacy_upgrade=True)
    require(before['policy']['sourceSha256'] == previous != policy['sourceSha256'])
    require(after['policy'] == policy and after['files'] == files)
    require(after['executableSha256'] == before['executableSha256'])
    old_policy = before['policy']
    if old_policy['schema'] == 1:
        require(policy['schema'] == 2)
        require(all(old_policy[k] == policy[k] for k in ['operatorUid', 'operatorHome']))
        require(all(old_policy['agents'][role] == {k: policy['agents'][role][k] for k in ['uid', 'executable']}
                    for role in ROLES))
    else:
        old_identity = {k: v for k, v in old_policy.items() if k != 'sourceSha256'}
        require(old_identity == {k: v for k, v in policy.items() if k != 'sourceSha256'})
    old_root = INSTALL / 'agent-runtime' / previous
    require(source_digest(before['files']) == previous and source_files(old_root) == before['files'])
    for name in before['files']:
        immutable(old_root / name)
    for role, profile in policy['agents'].items():
        account(role, profile['uid'])
        private_dir(home(role), profile['uid'])
        private_dir(home(role) / 'revealfleet', profile['uid'])
        require(digest(profile['executable']) == before['executableSha256'][role])
    return {'before': before, 'after': after}


def provision_locked(source, policy, files, previous=None):
    if previous is not None:
        journal = upgrade_plan(policy, files, previous)
        # The journal closes launch admission before the first fixed-code write.
        # It binds both accepted states, so the same reviewed request can resume
        # after any exchange, including policy publication before journal removal.
        publish(UPGRADE, encoded(journal), 0o600)
        provision_accounts(source, policy, files, journal)
        UPGRADE.unlink()
        sync_directory(POLICY.parent)
        return
    require(not UPGRADE.exists())
    if POLICY.exists():
        stored = json.loads(immutable(POLICY).read_text())
        require(stored['policy'] == policy and stored['files'] == files)
        require(stored['executableSha256'] == {role: digest(profile['executable']) for role, profile in policy['agents'].items()})
    provision_accounts(source, policy, files)


def provision(source, policy_path, dry_run=False):
    require(sys.platform == 'linux' and os.getuid() == 0 and os.geteuid() == 0)
    immutable(policy_path)
    policy = json.loads(Path(policy_path).read_text())
    require(type(policy) is dict)
    if 'previousSourceSha256' in policy:
        require(type(policy['previousSourceSha256']) is str)
    previous = policy.pop('previousSourceSha256', None)
    require(previous is None or (type(previous) is str and len(previous) == 64 and all(c in '0123456789abcdef' for c in previous)))
    validate_input(policy)
    immutable(source)
    files = source_files(source)
    require(source_digest(files) == policy['sourceSha256'])
    for name in files:
        immutable(source / name)
    # Missing sudo/invalid fixed transport is a bootstrap dependency failure,
    # never an excuse to activate a runtime that operators cannot enter.
    immutable('/usr/bin/sudo')
    immutable('/usr/sbin/visudo')
    immutable(SUDOERS.parent)
    if SUDOERS.exists() or SUDOERS.is_symlink():
        immutable(SUDOERS)
        require(SUDOERS.read_bytes() == transport_policy(policy))
    if dry_run:
        if previous is not None:
            upgrade_plan(policy, files, previous)
        print(json.dumps({'status': 'reviewed', 'sourceSha256': policy['sourceSha256'], 'credentialChanges': 'none'}))
        return
    for path in [Path('/etc/revealfleet'), POLICY.parent]:
        ensure_dir(path)
    lock = POLICY.parent / 'provision.lock'
    if not lock.exists():
        fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(fd)
    immutable(lock)
    require(lock.is_file() and lock.stat().st_mode & 0o7777 == 0o600)
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        provision_locked(source, policy, files, previous)


def provision_accounts(source, policy, files, upgrade=None):
    for path in [Path('/var/lib/revealfleet'), STATE, INSTALL, INSTALL / 'agent-runtime']:
        ensure_dir(path)
    root = INSTALL / 'agent-runtime' / policy['sourceSha256']
    ensure_dir(root)
    for role, profile in policy['agents'].items():
        name, uid = 'revealfleet-' + role, profile['uid']
        try:
            pwd.getpwnam(name)
        except KeyError:
            # Collisions fail in the maintained OS tools. No memberships,
            # password, interactive shell, machine-user or credential import.
            try:
                group = grp.getgrnam(name)
                require(group.gr_gid == uid and not group.gr_mem)
            except KeyError:
                subprocess.run(['/usr/sbin/groupadd', '--gid', str(uid), name], check=True, env={'PATH': PATH})
            subprocess.run(['/usr/sbin/useradd', '--uid', str(uid), '--gid', str(uid), '--no-create-home',
                            '--home-dir', str(home(role)), '--shell', '/usr/sbin/nologin', '--password', '!', name], check=True, env={'PATH': PATH})
        account(role, uid)
        locked = subprocess.run(['/usr/bin/passwd', '-S', name], check=True, capture_output=True,
                                text=True, env={'PATH': PATH}).stdout.split()
        require(len(locked) >= 2 and locked[1] == 'L')
        ensure_dir(STATE / role)
        ensure_dir(home(role), uid, 0o700)
        # User-owned parent intentionally permits only that principal's data.
        fleet = home(role) / 'revealfleet'
        if not fleet.exists():
            fleet.mkdir(mode=0o700)
            os.chown(fleet, uid, uid)
        private_dir(fleet, uid)
    for name in files:
        target = root / name
        for parent in reversed(target.parent.relative_to(root).parents):
            if str(parent) != '.':
                ensure_dir(root / parent)
        ensure_dir(target.parent)
        publish(target, (source / name).read_bytes(), 0o755 if name.startswith('shell/bin/') else 0o644)
    stored = {'policy': policy, 'files': files,
              'executableSha256': {role: digest(profile['executable']) for role, profile in policy['agents'].items()}}
    if upgrade:
        before = upgrade['before']
        replace_published(BROKER, (source / 'shell/lib/agent-runtime.py').read_bytes(), before['files']['shell/lib/agent-runtime.py'])
        for name in (*ROLES.values(), *HELPERS):
            replace_published(Path('/usr/local/bin') / name, (source / 'shell/bin' / name).read_bytes(), before['files']['shell/bin/' + name])
    else:
        publish(BROKER, (source / 'shell/lib/agent-runtime.py').read_bytes(), replace_code=True)
        for name in (*ROLES.values(), *HELPERS):
            publish(Path('/usr/local/bin') / name, (source / 'shell/bin' / name).read_bytes(), 0o755, replace_code=True)
    provision_commands()
    provision_transport(policy)
    if upgrade:
        require(stored == upgrade['after'])
        replace_published(POLICY, encoded(stored), hashlib.sha256(encoded(before)).hexdigest())
    else:
        publish(POLICY, encoded(stored))
    print(json.dumps({'status': 'provisioned', 'sourceSha256': policy['sourceSha256'], 'credentialChanges': 'none'}))


def drop_identity(uid):
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(38, 1, 0, 0, 0) == 0)
    os.setgroups([])
    os.setresgid(uid, uid, uid)
    os.setresuid(uid, uid, uid)


def checkout_target(role, repository, checkout_id=None):
    require(type(role) is str and role in ROLES)
    fleet = home(role) / 'revealfleet'
    if checkout_id is None:
        require(repository == 'RevealUIStudio/revealui')
        return fleet / 'revealui'
    review_identifier(checkout_id)
    require(type(repository) is str and repository in REVIEW_REPOSITORIES)
    return fleet / '.reviews' / checkout_id / REVIEW_REPOSITORIES[repository]


def checkout_request(request):
    require(type(request) is dict and type(request.get('schema')) is int)
    fields = {'schema', 'role', 'repository', 'expectedCommit'}
    require(request['schema'] in {1, 2, 3})
    fields |= {'sourceUrl'} if request['schema'] == 2 else {'bundlePath', 'bundleSha256'}
    if request['schema'] == 3:
        fields |= {'checkoutId', 'sourceRef'}
    require(set(request) == fields and type(request['role']) is str and request['role'] in ROLES)
    commit = request['expectedCommit']
    require(type(commit) is str and re.fullmatch(r'[0-9a-f]{40}', commit) is not None)
    checkout_id = request.get('checkoutId')
    require(request['schema'] != 3 or type(checkout_id) is str)
    target = checkout_target(request['role'], request['repository'], checkout_id)
    if request['schema'] == 2:
        require(request['sourceUrl'] == 'https://github.com/RevealUIStudio/revealui.git')
    else:
        bundle_sha = request['bundleSha256']
        require(type(bundle_sha) is str and re.fullmatch(r'[0-9a-f]{64}', bundle_sha) is not None)
        if request['schema'] == 3:
            review_ref(request['sourceRef'])
            require(request['bundlePath'] == str(STATE / 'source-bundles' / (bundle_sha + '.bundle')))
    return target


def checkout_child(role, commit, resume, source_url=None, repository='RevealUIStudio/revealui', checkout_id=None, source_ref=None):
    require(checkout_id is None and source_ref is None or checkout_id is not None and review_ref(source_ref))
    policy, _ = load()
    kernel(role, policy)
    require(len(commit) == 40 and all(c in '0123456789abcdef' for c in commit))
    require(source_url in {None, 'https://github.com/RevealUIStudio/revealui.git'})
    target = checkout_target(role, repository, checkout_id)
    env = environment(policy, role)
    env.update({'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_SYSTEM': '/dev/null',
                'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
                'GIT_NO_REPLACE_OBJECTS': '1'})
    def git(directory, *args):
        result = subprocess.run(['/usr/bin/git', '-c', 'core.hooksPath=/dev/null',
                                 '-c', 'protocol.allow=never', '-c', 'protocol.file.allow=always',
                                 '-c', 'protocol.https.allow=always' if source_url else 'protocol.https.allow=never',
                                 '-c', 'credential.helper=', '-c', 'http.extraHeader=',
                                 '-c', 'http.followRedirects=false',
                                 '-C', str(directory), *args], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=120)
        require(result.returncode == 0)
        return result.stdout.strip()
    if checkout_id is not None:
        require(source_url is None)
        fleet = home(role) / 'revealfleet'
        private_dir(fleet, os.getuid())
        for parent in (fleet / '.reviews', target.parent):
            if not parent.exists() and not parent.is_symlink():
                parent.mkdir(mode=0o700)
            private_dir(parent, os.getuid())
    if target.exists() or target.is_symlink():
        require(resume in {'resume', 'preserve'} and not target.is_symlink() and target.is_dir())
        if checkout_id is not None:
            private_dir(target, os.getuid())
            metadata = target / '.git'
            require(metadata.is_dir() and not metadata.is_symlink())
            require(git(target, 'rev-parse', '--absolute-git-dir') == str(metadata))
        if resume != 'preserve':
            require(git(target, 'rev-parse', 'HEAD') == commit)
        require(git(target, 'rev-parse', '--show-toplevel') == str(target))
        # Resume never resets private data, refs, index or local configuration.
        print('preserved')
        return
    require(resume in {'fresh', 'resume', 'validate'})
    require(resume != 'preserve')
    with tempfile.TemporaryDirectory(prefix='.revealfleet-checkout-', dir=target.parent) as stage:
        stage = Path(stage)
        checkout = stage / 'checkout'
        checkout.mkdir(mode=0o700)
        git(checkout, 'init', '-q', '--template=')
        if source_url:
            git(checkout, 'fetch', '--depth=1', '--no-tags', source_url, commit)
        else:
            bundle = stage / 'source.bundle'
            with bundle.open('xb') as stream:
                shutil.copyfileobj(sys.stdin.buffer, stream)
            git(checkout, 'bundle', 'verify', str(bundle))
            if checkout_id is not None:
                require(git(checkout, 'bundle', 'list-heads', str(bundle)).splitlines()
                        == [commit + ' ' + source_ref],
                        'review bundle must contain exactly the selected branch at the accepted commit')
            git(checkout, 'fetch', '--no-tags', str(bundle), commit)
        require(git(checkout, 'rev-parse', 'FETCH_HEAD^{commit}') == commit)
        branch = source_ref.removeprefix('refs/heads/') if checkout_id is not None else 'test'
        git(checkout, 'checkout', '-q', '-b', branch, commit)
        require(git(checkout, 'rev-parse', 'HEAD') == commit)
        if resume == 'validate':
            print('validated')
            return
        # Under the coding UID: never privileged path traversal, and never
        # overwrite/adopt an existing private directory, even if empty.
        libc = ctypes.CDLL(None, use_errno=True)
        require(libc.renameat2(-100, os.fsencode(checkout), -100, os.fsencode(target), 1) == 0)
        sync_directory(target.parent)
    print('materialized')


def checkout_provision(policy_path, dry_run=False, expected=None):
    require(sys.platform == 'linux' and os.getuid() == os.geteuid() == 0)
    if expected is None:
        request = json.loads(immutable(policy_path).read_text())
    else:
        data = candidate_read(Path(policy_path).parent, Path(policy_path).name)
        require(hashlib.sha256(data).hexdigest() == expected)
        request = json.loads(data)
    target = checkout_request(request)
    immutable('/usr/bin/git')
    bundle = None
    if request['schema'] in {1, 3}:
        bundle = immutable(request['bundlePath'])
        require(bundle.is_file() and bundle.stat().st_nlink == 1 and digest(bundle) == request['bundleSha256'])
        require(bundle.stat().st_size <= 256 * 1024 * 1024)
    else:
        require(request['sourceUrl'] == 'https://github.com/RevealUIStudio/revealui.git')
    policy, _ = load()
    if dry_run:
        print(json.dumps({'status': 'reviewed', 'credentialChanges': 'none', 'checkoutChanges': 'none'}))
        return
    lock = immutable(POLICY.parent / 'provision.lock')
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        policy, _ = load()
        role = request['role']
        directory = POLICY.parent / 'checkouts'
        ensure_dir(directory, mode=0o700)
        if request['schema'] == 3:
            directory = directory / role
            ensure_dir(directory, mode=0o700)
            directory = directory / request['checkoutId']
            ensure_dir(directory, mode=0o700)
            name = target.name + '.json'
        else:
            name = role + '.json'
        record = directory / name
        pending = {'request': request, 'sourceSha256': policy['sourceSha256'], 'state': 'pending'}
        env = environment(policy, role)
        def child_run(mode):
            if request['schema'] == 3:
                command = ['checkout-child-review', role, request['repository'],
                           request['checkoutId'], request['expectedCommit'], request['sourceRef'], mode]
            else:
                command = ['checkout-child', role, request['expectedCommit'], mode,
                           *([request['sourceUrl']] if not bundle else [])]
            with (bundle.open('rb') if bundle else contextlib.nullcontext(subprocess.DEVNULL)) as source:
                return subprocess.run(['/usr/bin/python3', '-I', str(BROKER), *command],
                                      cwd=home(role) / 'revealfleet', env=env, stdin=source,
                                      capture_output=True, text=True, timeout=180,
                                      preexec_fn=lambda: drop_identity(policy['agents'][role]['uid']))
        resume = 'fresh'
        if record.exists():
            previous = json.loads(immutable(record).read_text())
            require(previous['request'] == request and previous['state'] in {'pending', 'complete'})
            if previous['state'] == 'complete':
                # Private work is mutable and deliberately preserved. Completion
                # records provenance, not current head validation/publication.
                if request['schema'] == 3:
                    preserved = child_run('preserve')
                    require(preserved.returncode == 0 and preserved.stdout.strip() == 'preserved')
                else:
                    private_dir(target, policy['agents'][role]['uid'])
                print(json.dumps({'status': 'preserved', 'credentialChanges': 'none'}))
                return
            require(previous == pending)
            resume = 'resume'
        else:
            if request['schema'] != 3:
                require(not target.exists() and not target.is_symlink())
            validated = child_run('validate')
            require(validated.returncode == 0 and validated.stdout.strip() == 'validated')
            publish(record, encoded(pending), 0o600)
        child = child_run(resume)
        require(child.returncode == 0 and child.stdout.strip() in {'materialized', 'preserved'})
        complete = {**pending, 'state': 'complete'}
        replace_published(record, encoded(complete), hashlib.sha256(encoded(pending)).hexdigest())
        print(json.dumps({'status': child.stdout.strip(), 'credentialChanges': 'none'}))


# The update gate supplies a synthetic Responses endpoint inside a network
# namespace. It proves native AGENTS.md discovery without a model account,
# private checkout, vault, external model call or policy overlay.
CODEX_COMPATIBILITY = r'''
import http.server, json, os, subprocess, sys, threading
from pathlib import Path
assert os.getuid() == os.geteuid() == os.getgid() == os.getegid() == 65534
status = dict(line.split(':',1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
assert status['NoNewPrivs'].strip() == '1'
assert all(int(status[name].strip(),16) == 0 for name in ['CapInh','CapPrm','CapEff','CapAmb'])
sentinel = 'REVEALUI_NATIVE_COMPATIBILITY_7e924da4'
project = Path('/tmp/project'); project.mkdir()
(project / '.revealui').mkdir()
(project / '.revealui/manager.json').write_text('{"compatibilityFixture":true}')
(project / 'AGENTS.md').write_text('Project policy sentinel: ' + sentinel)
Path('/tmp/home/.codex').mkdir(parents=True)
seen = []
class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        length = int(self.headers.get('Content-Length', '0'))
        if length > 2000000: self.send_error(413); return
        body = json.loads(self.rfile.read(length)); seen.append(body)
        response = {'id':'resp_fixture','object':'response','status':'completed',
          'output':[{'id':'msg_fixture','type':'message','status':'completed',
                     'role':'assistant','content':[{'type':'output_text','text':'COMPATIBILITY_OK','annotations':[]}]}],
          'usage':{'input_tokens':1,'output_tokens':1,'total_tokens':2}}
        events = [
          {'type':'response.created','response':{**response,'status':'in_progress','output':[]}},
          {'type':'response.output_item.added','output_index':0,'item':{**response['output'][0],'content':[]}},
          {'type':'response.content_part.added','item_id':'msg_fixture','output_index':0,'content_index':0,
           'part':{'type':'output_text','text':'','annotations':[]}},
          {'type':'response.output_text.delta','item_id':'msg_fixture','output_index':0,'content_index':0,'delta':'COMPATIBILITY_OK'},
          {'type':'response.output_text.done','item_id':'msg_fixture','output_index':0,'content_index':0,'text':'COMPATIBILITY_OK'},
          {'type':'response.output_item.done','output_index':0,'item':response['output'][0]},
          {'type':'response.completed','response':response}]
        payload = ''.join('event: '+e['type']+'\ndata: '+json.dumps(e)+'\n\n' for e in events).encode()
        self.send_response(200); self.send_header('Content-Type','text/event-stream')
        self.send_header('Content-Length',str(len(payload))); self.end_headers(); self.wfile.write(payload)
server = http.server.HTTPServer(('127.0.0.1',0),Handler)
threading.Thread(target=server.serve_forever,daemon=True).start()
exe = sys.argv[1]
env = {'PATH':'/usr/bin:/bin','HOME':'/tmp/home','CODEX_HOME':'/tmp/home/.codex','LANG':'C.UTF-8'}
def run(args):
    r = subprocess.run([exe,*args],cwd=project,env=env,capture_output=True,text=True,timeout=45)
    if r.returncode: raise RuntimeError('compatibility command rejected')
    return r.stdout
version = run(['--version']).strip()
contracts = [(['--help'],['--sandbox','--ask-for-approval','--config']),
             (['exec','--help'],['--json','--sandbox','--skip-git-repo-check']),
             (['login','--help'],['--device-auth']),
             (['mcp','--help'],['list'])]
for args, flags in contracts:
    help_text = run(args)
    if not all(flag in help_text for flag in flags): raise RuntimeError('launcher CLI contract changed')
mcp = json.loads(run(['-c','mcp_servers.revealui.url="https://api.revealui.com/api/mcp"',
                     '-c','mcp_servers.revealui.bearer_token_env_var="REVEALUI_MCP_TOKEN"',
                     '-c','mcp_servers.revealui.startup_timeout_sec=45',
                     '-c','mcp_servers.revealui.tool_timeout_sec=120','mcp','list','--json']))
if len(mcp) != 1 or mcp[0]['name'] != 'revealui': raise RuntimeError('RevealUI MCP configuration missing')
transport = mcp[0]['transport']
if transport.get('url') != 'https://api.revealui.com/api/mcp' or transport.get('bearer_token_env_var') != 'REVEALUI_MCP_TOKEN':
    raise RuntimeError('RevealUI MCP credential contract changed')
args = ['--sandbox','read-only','--ask-for-approval','never',
        '-c','model_provider="revealfleet"',
        '-c','model_providers.revealfleet.name="Compatibility fixture"',
        '-c',f'model_providers.revealfleet.base_url="http://127.0.0.1:{server.server_port}/v1"',
        '-c','model_providers.revealfleet.wire_api="responses"',
        '-c','model_providers.revealfleet.requires_openai_auth=false',
        'exec','--skip-git-repo-check','--json','--model','compatibility-fixture',
        'Reply COMPATIBILITY_OK without using any tools.']
result = run(args)
server.shutdown()
if len(seen) != 1 or sentinel not in json.dumps(seen[0]): raise RuntimeError('native project instructions missing')
if 'COMPATIBILITY_OK' not in result: raise RuntimeError('synthetic model turn did not complete')
if (project/'AGENTS.md').read_text() != 'Project policy sentinel: '+sentinel: raise RuntimeError('native policy overwritten')
if (project/'.revealui/manager.json').read_text() != '{"compatibilityFixture":true}': raise RuntimeError('native manager overwritten')
print(json.dumps({'version':version,'cliContract':'PASS','mcpConfiguration':'PASS','nativeInstructions':'PASS',
                  'syntheticModelTurn':'PASS','externalNetwork':False,'credentialsUsed':False}))
'''


def compatibility_probe(profile):
    """Run a verified vendor without root, host homes, credentials or network."""
    require(platform.machine() == 'x86_64' and sys.platform == 'linux')
    immutable('/usr/bin/bwrap')
    artifact = immutable(profile['artifactRoot'])
    require(artifact_digest(artifact) == profile['artifactSha256'])
    executable = Path(profile['executable']).relative_to(artifact)
    command = ['/usr/bin/bwrap', '--unshare-all', '--die-with-parent', '--new-session',
               '--uid', '65534', '--gid', '65534', '--cap-drop', 'ALL',
               '--ro-bind', '/usr', '/usr']
    for directory in ['/lib', '/lib64', '/bin']:
        if Path(directory).exists():
            command += ['--ro-bind', directory, directory]
    command += ['--ro-bind', str(artifact), '/vendor', '--tmpfs', '/tmp',
                '--proc', '/proc', '--dev', '/dev', '--chdir', '/tmp',
                '/usr/bin/python3', '-I', '-c', CODEX_COMPATIBILITY, '/vendor/' + str(executable)]
    def no_new_privileges():
        require(ctypes.CDLL(None,use_errno=True).prctl(38,1,0,0,0) == 0)
    result = subprocess.run(command, env={'PATH': PATH, 'LANG': 'C.UTF-8'},
                            capture_output=True, text=True, timeout=210,preexec_fn=no_new_privileges)
    require(result.returncode == 0, 'vendor compatibility rejected; active runtime preserved')
    proof = json.loads(result.stdout)
    require(set(proof) == {'version', 'cliContract', 'mcpConfiguration', 'nativeInstructions', 'syntheticModelTurn',
                           'externalNetwork', 'credentialsUsed'})
    require(all(proof[k] == 'PASS' for k in ['cliContract', 'mcpConfiguration', 'nativeInstructions', 'syntheticModelTurn']))
    require(proof['externalNetwork'] is False and proof['credentialsUsed'] is False)
    version_tuple(proof['version'].removeprefix('codex-cli '))
    return proof


def version_tuple(version):
    require(type(version) is str and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version),
            'only stable numeric vendor releases are supported')
    return tuple(int(part) for part in version.split('.'))


def public_download(url, limit):
    """Anonymous upstream intake; fixed suppliers, TLS, bounded bytes/redirects."""
    allowed = {'api.github.com', 'github.com', 'release-assets.githubusercontent.com',
               'objects.githubusercontent.com'}
    class Redirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, message, headers, target):
            parsed = urllib.parse.urlsplit(target)
            require(parsed.scheme == 'https' and parsed.hostname in allowed
                    and not parsed.username and not parsed.password)
            return super().redirect_request(request, fp, code, message, headers, target)
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == 'https' and parsed.hostname in {'api.github.com', 'github.com'}
            and not parsed.username and not parsed.password)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), Redirect())
    accept = 'application/vnd.github+json' if parsed.hostname == 'api.github.com' else 'application/octet-stream'
    with opener.open(urllib.request.Request(url, headers={'User-Agent':'revealfleet-agent-runtime',
                                                         'Accept':accept}), timeout=45) as response:
        payload = response.read(limit + 1)
    require(len(payload) <= limit, 'vendor intake exceeds supported size')
    return payload


def codex_release():
    release = json.loads(public_download('https://api.github.com/repos/openai/codex/releases/latest', 2000000))
    require(release.get('draft') is False and release.get('prerelease') is False)
    tag = release['tag_name']
    require(type(tag) is str and tag.startswith('rust-v'))
    version = tag.removeprefix('rust-v'); version_tuple(version)
    name = 'codex-package-x86_64-unknown-linux-musl.tar.gz'
    matches = [asset for asset in release['assets'] if asset['name'] == name]
    require(len(matches) == 1)
    asset = matches[0]
    url = 'https://github.com/openai/codex/releases/download/' + tag + '/' + name
    require(asset['browser_download_url'] == url)
    sha = asset.get('digest', '')
    require(re.fullmatch(r'sha256:[0-9a-f]{64}', sha) is not None,
            'upstream release has no supported SHA256 binding')
    require(type(asset['size']) is int and 0 < asset['size'] <= 300000000)
    return {'supplier':'https://github.com/openai/codex', 'version':version,
            'url':url, 'sha256':sha[7:], 'size':asset['size']}


def unpack_vendor(payload, target):
    """No tar.extract: admit the whole distribution before writing any member."""
    with tarfile.open(fileobj=io.BytesIO(payload), mode='r:gz') as archive:
        entries = archive.getmembers()
        require(0 < len(entries) <= 20000)
        admitted = {}; total = 0
        for entry in entries:
            path = Path(entry.name)
            require(not path.is_absolute() and '..' not in path.parts and path.parts)
            name = str(path)
            require(name not in admitted and (entry.isfile() or entry.isdir() or entry.issym()))
            require(not entry.mode & 0o7022 and entry.size >= 0)
            total += entry.size
            require(total <= 1000000000)
            if entry.issym():
                link = Path(entry.linkname)
                require(not link.is_absolute())
                require((target / path.parent / link).resolve().is_relative_to(target))
            admitted[name] = entry
        for name in admitted:
            require(not any(str(parent) in admitted and not admitted[str(parent)].isdir()
                            for parent in Path(name).parents if str(parent) != '.'))
        for name, entry in admitted.items():
            destination = target / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            if entry.isdir():
                destination.mkdir(exist_ok=True); destination.chmod(entry.mode)
            elif entry.isfile():
                with archive.extractfile(entry) as stream:
                    destination.write_bytes(stream.read())
                destination.chmod(entry.mode)
        for name, entry in admitted.items():
            if entry.issym():
                (target / name).symlink_to(entry.linkname)
        require((target / 'bin/codex').is_file() and not (target / 'bin/codex').is_symlink())
        # Reject dangling/cyclic links and bind every resource, mode and alias.
        return artifact_files(target)


def record_update(value):
    data = encoded(value)
    if UPDATE_STATUS.exists():
        replace_published(UPDATE_STATUS, data, digest(UPDATE_STATUS))
    else:
        publish(UPDATE_STATUS, data)


def vendor_transition(before, profile, release, proof, expected_updates=None):
    """A vendor update exchanges only the activation policy, never project data."""
    require(os.getuid() == os.geteuid() == 0 and not UPGRADE.exists())
    after = json.loads(json.dumps(before))
    require(profile['uid'] == before['policy']['agents']['codex']['uid'])
    after['policy']['agents']['codex'] = profile
    after['executableSha256']['codex'] = digest(profile['executable'])
    validate_input(after['policy'])
    require(before['files'] == after['files'])
    lock = immutable(POLICY.parent / 'provision.lock')
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        require(not UPGRADE.exists())
        require(POLICY.read_bytes() == encoded(before), 'stale vendor upgrade; active runtime preserved')
        if expected_updates is not None:
            require(digest(immutable(UPDATES)) == expected_updates,
                    'automatic upgrade policy changed; active runtime preserved')
        ensure_dir(UPDATE_HISTORY)
        receipt = {'schema':1, 'before':before, 'after':after, 'release':release,
                   'compatibility':proof, 'projectWrites':False, 'credentialChanges':'none'}
        receipt_sha = hashlib.sha256(encoded(receipt)).hexdigest()
        publish(UPDATE_HISTORY / (receipt_sha + '.json'), encoded(receipt))
        replace_published(POLICY, encoded(after), digest(POLICY))
    record_update({'status':'rolled-back' if 'rollbackOf' in release else 'upgraded', 'role':'codex', 'release':release,
                   'compatibility':proof, 'receiptSha256':receipt_sha,
                   'projectWrites':False, 'credentialChanges':'none'})
    return receipt_sha


def updates_config(value):
    require(type(value) is dict and set(value) == {'schema', 'roles'})
    require(type(value['schema']) is int and value['schema'] == 1)
    require(type(value['roles']) is dict and set(value['roles']) == {'codex'})
    role = value['roles']['codex']
    require(type(role) is dict and set(role) == {'enabled', 'channel', 'major'})
    require(type(role['enabled']) is bool and role['channel'] == 'stable'
            and type(role['major']) is int and role['major'] >= 0)
    return value


def updates_policy(path, expected):
    require(os.getuid() == os.geteuid() == 0)
    load()  # Active reviewed broker/source, accounts and vendor custody required.
    require(Path(__file__).resolve() == BROKER, 'install the reviewed runtime source before enabling updates')
    payload = candidate_read(path.parent, path.name)
    require(hashlib.sha256(payload).hexdigest() == expected)
    config = updates_config(json.loads(payload))
    require(platform.machine() == 'x86_64' and sys.platform == 'linux')
    immutable('/usr/bin/bwrap'); immutable('/usr/bin/systemctl')
    # Existing same-maintained units may be upgraded through this explicit mode;
    # custom units are collisions, never overwritten/adopted.
    service = ('[Unit]\nDescription=revealfleet verified agent upgrades\nAfter=network-online.target\n'
               'Wants=network-online.target\n[Service]\nType=oneshot\n'
               'ExecStart=/usr/bin/python3 -I /usr/local/lib/revkit/agent-runtime.py updates-run\n'
               'UMask=0022\nTimeoutStartSec=900\n').encode()
    timer = ('[Unit]\nDescription=revealfleet agent compatibility checks\n[Timer]\n'
             'OnBootSec=15min\nOnUnitActiveSec=6h\nRandomizedDelaySec=10min\n'
             '[Install]\nWantedBy=timers.target\n').encode()
    for destination, data in [(UPDATE_SERVICE,service),(UPDATE_TIMER,timer)]:
        publish(destination,data)
    with immutable(POLICY.parent/'provision.lock').open('rb') as stream:
        fcntl.flock(stream,fcntl.LOCK_EX)
        if UPDATES.exists():
            replace_published(UPDATES, encoded(config), digest(UPDATES))
        else:
            publish(UPDATES, encoded(config))
    subprocess.run(['/usr/bin/systemctl','daemon-reload'],check=True,env={'PATH':PATH})
    action = 'enable' if config['roles']['codex']['enabled'] else 'disable'
    subprocess.run(['/usr/bin/systemctl',action,'--now',UPDATE_TIMER.name],check=True,env={'PATH':PATH})
    print(json.dumps({'status':'configured','roles':config['roles'],'intervalHours':6}))


def updates_run():
    require(os.getuid() == os.geteuid() == 0)
    require(Path(__file__).resolve() == BROKER, 'updates require the accepted installed broker')
    policy, _ = load()
    config_bytes = immutable(UPDATES).read_bytes()
    config = updates_config(json.loads(config_bytes))
    if not config['roles']['codex']['enabled']:
        print(json.dumps({'status':'disabled'})); return
    # Serialize downloads/gates as well as activation. Source CAS still uses
    # its original lock; activation rechecks the entire prior state under it.
    ensure_dir(UPDATE_HISTORY)
    lock = UPDATE_HISTORY / 'run.lock'
    publish(lock,b'',0o600)
    with lock.open('rb') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        before = json.loads(immutable(POLICY).read_text())
        require(before['policy'] == policy, 'runtime changed before update check')
        try:
            current = compatibility_probe(policy['agents']['codex'])
            active_version = current['version'].removeprefix('codex-cli ')
            release = codex_release()
            require(version_tuple(release['version'])[0] == config['roles']['codex']['major'],
                    'new vendor major requires reviewed compatibility policy')
            if version_tuple(release['version']) <= version_tuple(active_version):
                record_update({'status':'current','role':'codex','version':active_version,
                               'compatibility':current,'projectWrites':False})
                print(json.dumps({'status':'current','version':active_version})); return
            failure_key = hashlib.sha256(encoded({'release':release,'source':policy['sourceSha256']})).hexdigest()
            failure = UPDATE_HISTORY / ('rejected-' + failure_key + '.json')
            require(not failure.exists(), 'candidate previously rejected; active runtime preserved')
            payload = public_download(release['url'],300000000)
            require(len(payload) == release['size'] and hashlib.sha256(payload).hexdigest() == release['sha256'])
            rejection_cacheable = True
            # Stage in immutable root custody. Never execute/extract as an agent
            # in its actual home; all vendor execution is in the disposable gate.
            ensure_dir(INSTALL / 'vendor-artifacts')
            with tempfile.TemporaryDirectory(prefix='.intake-',dir=INSTALL/'vendor-artifacts') as directory:
                stage = Path(directory); stage.chmod(0o755)
                files = unpack_vendor(payload,stage)
                artifact = INSTALL / 'vendor-artifacts' / source_digest(files)
                if artifact.exists():
                    require(artifact_files(artifact) == files)
                else:
                    os.rename(stage,artifact); sync_directory(artifact.parent)
                profile = {'uid':policy['agents']['codex']['uid'],'executable':str(artifact/'bin/codex'),
                           'artifactRoot':str(artifact),'artifactSha256':source_digest(files)}
            proof = compatibility_probe(profile)
            require(proof['version'] == 'codex-cli ' + release['version'])
            receipt = vendor_transition(before,profile,release,proof,hashlib.sha256(config_bytes).hexdigest())
            print(json.dumps({'status':'upgraded','version':release['version'],'receiptSha256':receipt}))
        except (Denied, OSError, ValueError, KeyError, TypeError, EOFError, tarfile.TarError, subprocess.SubprocessError) as error:
            # Fixed failure text only; subprocess bodies, credentials and private
            # project contents must never enter unattended status/log output.
            status = {'status':'held','role':'codex','reason':str(error) if isinstance(error,Denied)
                      else 'upstream intake or compatibility gate failed', 'projectWrites':False,
                      'durableOwner':'revkit/shell/lib/agent-runtime.py',
                      'durableTarget':'Restore verified supplier intake and native RevealUI/CLI/MCP compatibility in the shared runtime',
                      'validationRequired':['native runtime regressions','isolated Codex compatibility gate'],
                      'trackedFollowUp':str(failure) if locals().get('rejection_cacheable') else str(UPDATE_STATUS)}
            if 'release' in locals(): status['release'] = release
            if locals().get('rejection_cacheable') and not failure.exists(): publish(failure,encoded(status))
            record_update(status)
            print(json.dumps(status))
            raise Denied('automatic upgrade held; last accepted runtime preserved')


def vendor_rollback(receipt_sha):
    require(os.getuid() == os.geteuid() == 0 and Path(__file__).resolve() == BROKER)
    load()
    require(re.fullmatch(r'[0-9a-f]{64}',receipt_sha) is not None)
    path = immutable(UPDATE_HISTORY / (receipt_sha + '.json'))
    require(digest(path) == receipt_sha)
    receipt = json.loads(path.read_text())
    require(json.loads(POLICY.read_text()) == receipt['after'], 'rollback is stale; active runtime preserved')
    config = updates_config(json.loads(immutable(UPDATES).read_text()))
    require(config['roles']['codex']['enabled'] is False,
            'disable automatic updates through the maintained policy before rollback')
    proof = compatibility_probe(receipt['before']['policy']['agents']['codex'])
    vendor_transition(receipt['after'],receipt['before']['policy']['agents']['codex'],
                      {'rollbackOf':receipt_sha,'version':proof['version'].removeprefix('codex-cli ')},proof)
    print(json.dumps({'status':'rolled-back','credentialChanges':'none','projectWrites':False}))


def main():
    command, *args = sys.argv[1:]
    if command == 'updates-policy' and len(args) == 2:
        updates_policy(Path(args[0]),args[1])
    elif command == 'updates-run' and not args:
        updates_run()
    elif command == 'vendor-rollback' and len(args) == 1:
        vendor_rollback(args[0])
    elif command == 'updates-status' and not args:
        if UPDATE_STATUS.exists():
            print(immutable(UPDATE_STATUS).read_text(),end='')
        else:
            print(json.dumps({'status':'not checked'}))
    elif command == 'plan' and not args:
        root = Path(__file__).resolve().parents[2]
        print(json.dumps({'schema': 2, 'sourceSha256': source_digest(source_files(root)),
                          'roles': list(ROLES), 'policy': str(POLICY), 'activation': 'held; reviewed root custody required'}))
    elif command == 'artifact-plan' and len(args) == 1:
        artifact = Path(args[0]).resolve(strict=True)
        print(json.dumps({'schema': 2, 'artifactRoot': str(artifact),
                          'artifactSha256': source_digest(artifact_files(artifact, custody=False)),
                          'acceptance': 'unaccepted candidate; provenance and immutable root custody required'}))
    elif command == 'prepare-plan' and len(args) == 6:
        print(json.dumps(preparation_plan(int(args[0]), args[1:]), sort_keys=True, indent=2))
    elif command == 'prepare' and len(args) == 2:
        prepare(Path(args[0]), args[1])
    elif command == 'commands' and not args:
        operator_commands()
    elif command == 'provision' and len(args) in (1, 2):
        require(len(args) == 1 or args[1] == '--dry-run')
        provision(Path(__file__).resolve().parents[2], Path(args[0]), len(args) == 2)
    elif command == 'checkout-provision' and len(args) in (1, 2, 3):
        require(len(args) == 1 or len(args) == 2 and args[1] == '--dry-run' or len(args) == 3 and args[1] == '--request-sha256')
        checkout_provision(Path(args[0]), len(args) == 2, args[2] if len(args) == 3 else None)
    elif command == 'checkout-child' and len(args) in (3, 4):
        checkout_child(*args)
    elif command == 'checkout-child-review' and len(args) == 6:
        role, repository, checkout_id, commit, source_ref, resume = args
        checkout_child(role, commit, resume, repository=repository, checkout_id=checkout_id, source_ref=source_ref)
    elif command == 'enter' and len(args) >= 2:
        enter(args[0], args[1], args[2:])
    elif command in {'guard', 'verify'} and len(args) >= 2:
        guard(args[0], args[1], args[2:], command == 'verify')
    else:
        raise Denied('revealfleet_agent_runtime_denied')


if __name__ == '__main__':
    try:
        main()
    except Denied as error:
        print(str(error), file=sys.stderr)
        sys.exit(1)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print('revealfleet_agent_runtime_denied: accepted Linux principal/bootstrap policy required', file=sys.stderr)
        sys.exit(1)
