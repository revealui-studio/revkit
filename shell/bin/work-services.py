#!/usr/bin/env python3
"""Project-scoped Docker services with process leases and graceful idle cleanup."""
import argparse
from contextlib import contextmanager, ExitStack
import fcntl
import hashlib
import json
import os
import pwd
import re
import secrets
import select
from pathlib import Path
import subprocess
import stat
import sys
import tempfile
import time

IDLE = 300
HOME = Path(pwd.getpwuid(os.getuid()).pw_dir)
STATE = HOME / ".local/share/revealfleet/work-services"
CONFIG = HOME / ".config/revealfleet/work-services.json"


def remaining(deadline, maximum=30, message='registered operation deadline exceeded'):
    budget = maximum if deadline is None else min(maximum, deadline - time.monotonic())
    if budget <= 0: raise RuntimeError(message)
    return budget


def run(args, timeout=15, input=None, deadline=None):
    docker_exec = args[:2] == ["docker", "exec"]
    if args[0] == "docker":
        args = ["docker", "--host", "unix:///run/docker.sock", *args[1:]]
    # Bare Docker --env names unset container values only when the CLI's
    # environment also lacks those names. Never copy operator PG/secret values.
    docker_env = {'HOME': str(HOME), 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8',
                  'DOCKER_CONFIG': '/nonexistent'} if docker_exec else None
    result = subprocess.run(
        args, input=input, capture_output=True, text=True,
        timeout=remaining(deadline, timeout), check=True,
        **({'env': docker_env} if docker_exec else {})
    ).stdout
    remaining(deadline, timeout)
    return result


def birth(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        if fields[0] in ("Z", "X"):
            return None
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        return f"{boot}:{fields[19]}" if boot else None
    except (OSError, IndexError):
        return None


def contains(root, workdir):
    root, workdir = Path(root).resolve(), Path(workdir).resolve()
    return workdir == root or root in workdir.parents


def registered_admission(identifier, session, pid, workdir, generation, deadline=None):
    if not isinstance(identifier, str) or not re.fullmatch(r'[a-f0-9]{64}', identifier):
        raise RuntimeError('registered work admission denied')
    if not isinstance(generation, str) or not re.fullmatch(r'[a-f0-9-]{36}', generation):
        raise RuntimeError('registered work generation denied')
    result = run(['/usr/bin/python3', '-I', '/usr/local/lib/revkit/agent-runtime.py',
                  'work-admission-verify', identifier], timeout=10, **({'deadline': deadline} if deadline is not None else {}))
    grant = json.loads(result)
    if (grant['admissionId'] != identifier or grant['sessionId'] != session or
            grant['pid'] != pid or grant['workDir'] != workdir or birth(pid) != grant['processBirth']):
        raise RuntimeError('registered work binding changed')
    return grant


def admitted_lease(grant, generation):
    return {'admission': grant['admissionId'], 'generation': generation,
            'session': grant['sessionId'], 'pid': grant['pid'], 'birth': grant['processBirth'],
            'workdir': grant['workDir'], 'projectRoot': grant['service']['root'],
            'container': grant['service']['container'], 'containerId': grant['service']['containerId'],
            'compose_project': grant['service']['compose_project'], 'expiresAt': grant['expiresAt']}


        # Closing AUTODESTROY is defense in depth. No stopped/reaped/released
        # result or resource deletion follows from successful C API returns.


class ExecutionVerifierUnavailable(RuntimeError):
    pass


def authority_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ExecutionVerifierUnavailable('duplicate authority field')
        value[key] = item
    return value


def authority_root_read(path, maximum, *, executable=False, deadline=None, aliases=()):
    """Strict host-root custody, with bounded reads and stable open-file identity.

    This boundary deliberately does not accept a root-to-nobody UID heuristic.
    Fixed tool aliases are resolved only through checked root-owned ancestors.
    """
    path = Path(path)
    remaining(deadline, 10)
    if str(path) in aliases or len(aliases) >= 8:
        raise ExecutionVerifierUnavailable('authority alias chain refused')
    for entry in path.parents:
        info = entry.lstat()
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise ExecutionVerifierUnavailable('authority custody unavailable')
        if not stat.S_ISDIR(info.st_mode):
            raise ExecutionVerifierUnavailable('authority ancestor unavailable')
    leaf = path.lstat()
    if stat.S_ISLNK(leaf.st_mode):
        if not executable or leaf.st_uid != 0 or leaf.st_nlink != 1:
            raise ExecutionVerifierUnavailable('authority alias refused')
        target = os.readlink(path)
        if not target or len(target) > 4096 or any(part in {'.', '..'} for part in target.split('/')):
            raise ExecutionVerifierUnavailable('authority alias target refused')
        destination = Path(target) if os.path.isabs(target) else path.parent / target
        value, identity = authority_root_read(destination, maximum, executable=True,
                                               deadline=deadline, aliases=(*aliases, str(path)))
        if state_signature(path.lstat()) != state_signature(leaf) or os.readlink(path) != target:
            raise ExecutionVerifierUnavailable('authority alias changed')
        return value, ('alias', state_signature(leaf), target, identity)
    with owned_descriptors() as slots:
        slots[0] = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        before = os.fstat(slots[0])
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or
                before.st_mode & 0o022 or before.st_nlink != 1 or
                not 0 < before.st_size <= maximum or
                executable and not before.st_mode & 0o111):
            raise ExecutionVerifierUnavailable('authority file unavailable')
        value = bytearray()
        while len(value) <= maximum:
            remaining(deadline, 10)
            part = os.read(slots[0], min(65536, maximum + 1 - len(value)))
            if not part: break
            value.extend(part)
        after = os.fstat(slots[0])
        named = path.lstat()
        if (len(value) != before.st_size or state_signature(before) != state_signature(after) or
                state_signature(before) != state_signature(named)):
            raise ExecutionVerifierUnavailable('authority file changed')
        return bytes(value), state_signature(before)


def authority_custody(deadline=None):
    remaining(deadline, 10)
    policy_raw, policy_identity = authority_root_read('/etc/revealfleet/agents/runtime.json', 32768, deadline=deadline)
    policy = json.loads(policy_raw, object_pairs_hook=authority_object)
    if (type(policy) is not dict or set(policy) != {'policy', 'files', 'executableSha256'} or
            type(policy['policy']) is not dict or
            type(policy['policy'].get('operatorUid')) is not int or
            policy['policy']['operatorUid'] != os.getuid() or os.getuid() != os.geteuid() or
            type(policy['files']) is not dict or not 0 < len(policy['files']) <= 64):
        raise ExecutionVerifierUnavailable('authority operator unavailable')
    broker_raw, broker_identity = authority_root_read('/usr/local/lib/revkit/agent-runtime.py', 1024 * 1024, deadline=deadline)
    source = hashlib.sha256(json.dumps(policy['files'], sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    if (source != policy['policy'].get('sourceSha256') or
            hashlib.sha256(broker_raw).hexdigest() != policy['files'].get('shell/lib/agent-runtime.py')):
        raise ExecutionVerifierUnavailable('authority runtime changed')
    tools = []
    for path in ('/usr/bin/sudo', '/usr/bin/python3'):
        data, identity = authority_root_read(path, 32 * 1024 * 1024, executable=True, deadline=deadline)
        tools.append((identity, hashlib.sha256(data).hexdigest()))
    remaining(deadline, 10)
    return policy_identity, broker_identity, source, tuple(tools)


def authority_reply_bytes(args, deadline):
    # Fixed root read-only query. No helper, service or daemon call is allowed
    # inside the root implementation because the caller may hold a lease lock.
    remaining(deadline, 10)
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, cwd='/',
                               env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
    output = bytearray()
    try:
        while True:
            budget = remaining(deadline, 10)
            ready, _, _ = select.select([process.stdout], [], [], budget)
            if not ready:
                raise ExecutionVerifierUnavailable('authority query timeout')
            part = os.read(process.stdout.fileno(), 65537 - len(output))
            if not part: break
            output.extend(part)
            if len(output) > 65536:
                raise ExecutionVerifierUnavailable('authority reply too large')
        if process.wait(timeout=remaining(deadline, 10)) != 0:
            raise ExecutionVerifierUnavailable('authority query unavailable')
        return bytes(output)
    finally:
        try:
            if process.poll() is None:
                process.kill()
            # A separate cleanup bound; failure propagates as unavailable.
            # This waits for the direct query process only, never proves any
            # privileged descendant or registered target has been reaped.
            process.wait(timeout=5)
        finally:
            if process.stdout is not None:
                process.stdout.close()


def execution_authority(identifier, operation, deadline=None):
    if (type(identifier) is not str or not re.fullmatch('[a-f0-9]{64}', identifier) or
            operation not in {'helper-active', 'helper-cleanup'}):
        raise ExecutionVerifierUnavailable('authority request refused')
    deadline = min(time.monotonic() + 10, deadline) if deadline is not None else time.monotonic() + 10
    remaining(deadline, 10)
    before = authority_custody(deadline)
    remaining(deadline, 10)
    challenge = secrets.token_hex(32)
    args = ['/usr/bin/sudo', '-n', '/usr/bin/python3', '-I',
            '/usr/local/lib/revkit/agent-runtime.py', 'work-execution-status',
            identifier, '--registered-authority', operation, challenge, 'lease']
    try:
        raw = authority_reply_bytes(args, deadline)
        remaining(deadline, 10)
        if before != authority_custody(deadline):
            raise ExecutionVerifierUnavailable('authority changed during query')
        value = json.loads(raw, object_pairs_hook=authority_object)
        if (type(value) is not dict or set(value) != {
                'schema', 'kind', 'executionId', 'operation', 'challenge', 'scope', 'result'} or
                type(value['schema']) is not int or value['schema'] != 1 or
                value['kind'] != 'registered-execution-authority' or value['executionId'] != identifier or
                value['operation'] != operation or value['challenge'] != challenge or value['scope'] != 'lease'):
            raise ExecutionVerifierUnavailable('authority reply refused')
        result = value['result']
        if type(result) is not dict or type(result.get('lease')) is not dict:
            raise ExecutionVerifierUnavailable('authority result refused')
        execution = execution_reply(result, result['lease'])
        if execution['executionId'] != identifier:
            raise ExecutionVerifierUnavailable('authority execution changed')
        active_states = {'blocked'} if execution['schema'] == 1 else {'blocked', 'running'}
        if operation == 'helper-active' and (not result['active'] or result['state'] not in active_states):
            raise ExecutionVerifierUnavailable('active execution unavailable')
        return result
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        raise ExecutionVerifierUnavailable('registered execution authority unavailable') from error


def active_execution(identifier, deadline=None):
    return execution_authority(identifier, 'helper-active', deadline)


def cleanup_execution(identifier):
    # Cleanup proof is deliberately available after admission expiry/revocation.
    return execution_authority(identifier, 'helper-cleanup')


EXECUTION_KEYS = {'schema', 'executionId', 'requestSha256', 'rootRecordSha256',
                  'admissionId', 'generation', 'incarnation', 'deadline',
                  'childUid', 'childPid', 'childBirth', 'containerId'}
ARTIFACT_EXECUTION_KEYS = EXECUTION_KEYS | {'kind', 'profileSha256', 'kernelAttestationSha256'}
ARTIFACT_EXECUTION_KIND = 'registered-artifact-private-uid-execution'
ARTIFACT_EXECUTION_UID = 65000
REGISTERED_LEASE_KEYS = {'admission', 'generation', 'session', 'pid', 'birth', 'workdir',
                        'projectRoot', 'container', 'containerId', 'compose_project', 'expiresAt'}
UUID = re.compile(r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}')
EXECUTION_LOCK_TIMEOUT = 10


def split_registered_lease(lease):
    if type(lease) is not dict or set(lease) not in (REGISTERED_LEASE_KEYS, REGISTERED_LEASE_KEYS | {'execution'}):
        raise RuntimeError('registered lease shape changed')
    base = {key: lease[key] for key in REGISTERED_LEASE_KEYS}
    if (type(base['admission']) is not str or not re.fullmatch('[a-f0-9]{64}', base['admission']) or
            type(base['generation']) is not str or not UUID.fullmatch(base['generation']) or
            base['session'] != 'revealfleet-work-' + base['admission'] or
            type(base['pid']) is not int or base['pid'] <= 0 or
            type(base['expiresAt']) is not int or base['expiresAt'] <= 0 or
            type(base['containerId']) is not str or not re.fullmatch('[a-f0-9]{64}', base['containerId']) or
            any(type(base[key]) is not str or not base[key] or len(base[key]) > 4096
                for key in ('birth', 'workdir', 'projectRoot', 'container', 'compose_project'))):
        raise RuntimeError('registered lease binding changed')
    execution = lease.get('execution')
    if execution is not None:
        if type(execution) is not dict or type(execution.get('schema')) is not int:
            raise RuntimeError('registered execution shape changed')
        if execution['schema'] == 1:
            if set(execution) != EXECUTION_KEYS:
                raise RuntimeError('registered execution shape changed')
        elif execution['schema'] == 2:
            if (set(execution) != ARTIFACT_EXECUTION_KEYS or execution['kind'] != ARTIFACT_EXECUTION_KIND or
                    type(execution['childUid']) is not int or execution['childUid'] != ARTIFACT_EXECUTION_UID or
                    any(type(execution[key]) is not str or not re.fullmatch('[a-f0-9]{64}', execution[key])
                        for key in ('profileSha256', 'kernelAttestationSha256'))):
                raise RuntimeError('artifact execution shape changed')
        else:
            raise RuntimeError('registered execution schema changed')
        if (
                any(type(execution[key]) is not str or not re.fullmatch('[a-f0-9]{64}', execution[key])
                    for key in ('executionId', 'requestSha256', 'rootRecordSha256')) or
                execution['admissionId'] != base['admission'] or execution['generation'] != base['generation'] or
                execution['containerId'] != base['containerId'] or type(execution['incarnation']) is not str or
                not UUID.fullmatch(execution['incarnation']) or
                type(execution['deadline']) is not int or not 0 < execution['deadline'] <= base['expiresAt'] or
                type(execution['childUid']) is not int or execution['childUid'] <= 0 or
                type(execution['childPid']) is not int or execution['childPid'] <= 0 or execution['childPid'] == base['pid'] or
                type(execution['childBirth']) is not str or not execution['childBirth'] or len(execution['childBirth']) > 256):
            raise RuntimeError('registered execution binding changed')
    elif 'execution' in lease:
        raise RuntimeError('registered execution cannot be null')
    return base, execution


def execution_reply(reply, base, execution=None):
    if (type(reply) is not dict or set(reply) != {'schema', 'lease', 'execution', 'state', 'active', 'reaped'} or
            type(reply['schema']) is not int or reply['schema'] != 1 or type(reply['lease']) is not dict or
            set(reply['lease']) != REGISTERED_LEASE_KEYS or type(reply['active']) is not bool or
            type(reply['reaped']) is not bool or reply['state'] not in {'blocked', 'running', 'cancelling', 'reaped'}):
        raise RuntimeError('registered execution verification changed')
    actual_base, actual_execution = split_registered_lease({**reply['lease'], 'execution': reply['execution']})
    if (actual_base != base or actual_execution is None or execution is not None and actual_execution != execution or
            reply['reaped'] != (reply['state'] == 'reaped') or
            reply['state'] in {'cancelling', 'reaped'} and reply['active']):
        raise RuntimeError('registered execution verification changed')
    return actual_execution



def authenticated_execution_uid(reply, base, execution, grant):
    """DATA comparison only AFTER an actual fresh fixed root query at each caller.

    Local lease JSON (including UID65000 and profile hashes) never authenticates
    protection. execution_reply matches the fresh root execution, lease and both
    new commitments exactly. The fixed authority endpoint authenticates actual
    original kernel/current-manager custody before emitting schema2 at all.
    """
    actual = execution_reply(reply, base, execution)
    if actual['schema'] == 1:
        return actual['childUid'] == grant['uid']
    return actual['schema'] == 2 and actual['childUid'] == ARTIFACT_EXECUTION_UID


def observe_execution_retention(base, execution):
    try:
        reply = cleanup_execution(execution['executionId'])
    except (ExecutionVerifierUnavailable, OSError, subprocess.SubprocessError):
        return 'unknown'
    execution_reply(reply, base, execution)
    return 'reaped' if reply['reaped'] else 'retain'


@contextmanager
def owned_descriptors(count=1):
    # Allocate ownership and cleanup storage before any acquisition. Callers
    # assign open() directly into a slot; no allocating wrapper or callback
    # registration may intervene. A close is attempted exactly once.
    slots = [None] * count
    errors = []
    try:
        yield slots
    except BaseException as primary:
        errors.append(primary)
    finally:
        for index in range(count - 1, -1, -1):
            descriptor = slots[index]
            slots[index] = None
            if descriptor is not None:
                try: os.close(descriptor)
                except BaseException as cleanup: errors.append(cleanup)
    if len(errors) == 1: raise errors[0]
    if errors: raise BaseExceptionGroup('registered state operation and cleanup failed', errors)


def private_state_info(info, directory=False, maximum=65536):
    if (not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)) or
            info.st_uid != os.getuid() or info.st_gid != os.getgid() or
            stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600) or
            (info.st_nlink <= 0 if directory else info.st_nlink != 1 or info.st_size > maximum)):
        raise RuntimeError('registered execution lease custody changed')
    return info


def state_signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def lease_bytes(path):
    # Existing leases are private to the operator. Never adopt aliases,
    # foreign group ownership, extra links, unsafe modes or oversized records.
    with owned_descriptors() as slots:
        slots[0] = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        info = private_state_info(os.fstat(slots[0]))
        value = os.read(slots[0], 65537)
        after = private_state_info(os.fstat(slots[0]))
        if len(value) != info.st_size or state_signature(after) != state_signature(info):
            raise RuntimeError('registered execution lease changed')
        return value


def sync_directory(path):
    with owned_descriptors() as slots:
        slots[0] = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        os.fsync(slots[0])


def sync_lease(path):
    with owned_descriptors() as slots:
        slots[0] = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
        private_state_info(os.fstat(slots[0]))
        os.fsync(slots[0])
    sync_directory(path.parent)


def clear_reaped_execution(path, expected):
    before = lease_bytes(path)
    current = json.loads(before)
    if current != expected:
        raise RuntimeError('registered execution lease changed')
    base, execution = split_registered_lease(current)
    if execution is None:
        return base
    if observe_execution_retention(base, execution) != 'reaped':
        raise RuntimeError('registered execution reaping unconfirmed')
    if lease_bytes(path) != before:
        raise RuntimeError('registered execution lease changed')
    atomic_json(path, base)
    return base


def acquire_lease_lock(descriptor, deadline, timeout_message='registered operation deadline exceeded'):
    if deadline is None:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        return
    while True:
        remaining(deadline, message=timeout_message)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            remaining(deadline, message=timeout_message)
            return
        except BlockingIOError:
            time.sleep(min(0.01, remaining(deadline, message=timeout_message)))


@contextmanager
def execution_locks(manager=True, deadline=None):
    # Always tick before manager. Preserve the existing finite execution wait;
    # a caller's original budget can shorten it, never renew it.
    lock_deadline = time.monotonic() + EXECUTION_LOCK_TIMEOUT
    if deadline is not None: lock_deadline = min(lock_deadline, deadline)
    names = ['tick.lock', 'manager.lock'] if manager else ['tick.lock']
    with owned_descriptors(len(names)) as slots:
        for index, name in enumerate(names):
            slots[index] = os.open(STATE / name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
            info = os.fstat(slots[index])
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
                raise RuntimeError('registered execution lock custody changed')
            acquire_lease_lock(slots[index], lock_deadline, 'registered execution lease lock timeout')
        remaining(lock_deadline)
        yield


def attach_execution(session, identifier, generation, execution_id, projects):
    if (type(execution_id) is not str or not re.fullmatch('[a-f0-9]{64}', execution_id) or
            type(identifier) is not str or not re.fullmatch('[a-f0-9]{64}', identifier) or
            session != 'revealfleet-work-' + identifier or type(generation) is not str or not UUID.fullmatch(generation)):
        raise RuntimeError('registered execution attachment denied')
    path = STATE / ('lease-' + hashlib.sha256(session.encode()).hexdigest() + '.json')
    initial = lease_bytes(path)
    base, _ = split_registered_lease(json.loads(initial))
    if base['admission'] != identifier or base['generation'] != generation:
        raise RuntimeError('registered execution generation changed')
    first = active_execution(execution_id)
    proposed = execution_reply(first, base)
    if proposed['executionId'] != execution_id or not first['active'] or first['state'] not in {'blocked', 'running'}:
        raise RuntimeError('registered execution inactive')
    with execution_locks():
        current_bytes = lease_bytes(path)
        if current_bytes != initial:
            raise RuntimeError('registered execution lease changed')
        current = json.loads(current_bytes)
        base, previous = split_registered_lease(current)
        grant = registered_admission(identifier, session, base['pid'], base['workdir'], generation)
        if base != admitted_lease(grant, generation):
            raise RuntimeError('registered execution admission changed')
        validate_registered_projects(projects, [base])
        fresh = active_execution(execution_id)
        binding = execution_reply(fresh, base, proposed)
        if (not fresh['active'] or fresh['state'] not in {'blocked', 'running'} or
                binding['deadline'] <= time.time() or not authenticated_execution_uid(fresh, base, binding, grant) or
                previous is None and fresh['state'] != 'blocked'):
            raise RuntimeError('registered execution inactive')
        if previous is not None and previous != binding:
            raise RuntimeError('registered execution already attached')
        if lease_bytes(path) != current_bytes:
            raise RuntimeError('registered execution lease changed')
        if previous is None: atomic_json(path, {**base, 'execution': binding})
        else: sync_lease(path)  # Recover durability after a lost write/ack reply.
        return {'status': 'execution-protected', 'admissionId': identifier, 'generation': generation,
                'executionId': execution_id, 'rootRecordSha256': binding['rootRecordSha256'],
                'launchAuthority': False, 'databaseAdmitted': False}


def evaluate_lease(path, lease):
    if 'admission' not in lease:
        if isinstance(lease['birth'], str) and birth(int(lease['pid'])) == lease['birth']:
            return lease
        path.unlink(); return None
    base, execution = split_registered_lease(lease)
    retention = observe_execution_retention(base, execution) if execution else None
    if execution is not None and retention == 'reaped':
        base = clear_reaped_execution(path, lease)
        lease, execution = base, None
    parent_alive = birth(base['pid']) == base['birth']
    if execution is None and not parent_alive:
        path.unlink(); sync_directory(path.parent); return None
    if execution is not None and (retention == 'unknown' or not parent_alive):
        return {**lease, '_retention_only': True}
    try:
        grant = registered_admission(base['admission'], base['session'], base['pid'], base['workdir'], base['generation'])
        if base != admitted_lease(grant, base['generation']):
            raise RuntimeError('registered lease binding changed')
        if execution is not None:
            if json.loads(lease_bytes(path)) != lease:
                raise RuntimeError('registered execution lease changed')
            reply = active_execution(execution['executionId'])
            execution_reply(reply, base, execution)
            if (not reply['active'] or reply['state'] not in {'blocked', 'running'} or
                    execution['deadline'] <= time.time() or not authenticated_execution_uid(reply, base, execution, grant)):
                return {**lease, '_retention_only': True}
        return lease
    except (RuntimeError, OSError, subprocess.SubprocessError):
        if execution is not None:
            return {**lease, '_retention_only': True}
        raise


def lease_can_start(lease):
    return lease.get('_retention_only') is not True


def publish_enter_lease(path, proposed):
    if not path.exists():
        atomic_json(path, proposed); return
    current = json.loads(path.read_text())
    if 'execution' not in current:
        if current != proposed: atomic_json(path, proposed)
        return
    before = lease_bytes(path)
    current = json.loads(before)
    base, execution = split_registered_lease(current)
    if base == proposed:
        if lease_bytes(path) != before: raise RuntimeError('registered execution lease changed')
        return
    if observe_execution_retention(base, execution) != 'reaped':
        raise RuntimeError('registered execution prevents generation replacement')
    if lease_bytes(path) != before:
        raise RuntimeError('registered execution lease changed')
    atomic_json(path, proposed)


def leave_lease(path):
    if not path.exists(): return
    current = json.loads(path.read_text())
    if 'execution' in current: clear_reaped_execution(path, current)
    path.unlink(); sync_directory(path.parent)

def wants(project, lease):
    if 'admission' in lease:
        return (project['root'] == lease['projectRoot'] and project['container'] == lease['container']
                and project['compose_project'] == lease['compose_project'])
    return contains(project['root'], lease['workdir'])


def validate_registered_projects(projects, leases):
    for lease in leases:
        if 'admission' in lease and not any(wants(project, lease) for project in projects):
            raise RuntimeError('registered service mapping changed')


def verify_container_admission(project, details, leases):
    for lease in leases:
        if 'admission' in lease and wants(project, lease) and details['Id'] != lease['containerId']:
            raise RuntimeError('admitted container identity changed')


def start_project(project, projects):
    with lease_lock():
        leases = live_leases()
        validate_registered_projects(projects, leases)
        if not any(wants(project, lease) and lease_can_start(lease) for lease in leases): return
    details = inspect_owned(project)
    with lease_lock():
        leases = live_leases()
        validate_registered_projects(projects, leases)
        if not any(wants(project, lease) and lease_can_start(lease) for lease in leases): return
        verify_container_admission(project, details, leases)
    run(['docker', 'start', details['Id']], timeout=90)


def acknowledged_admission(grant, generation, projects, deadline=None):
    remaining(deadline)
    current = registered_admission(grant['admissionId'], grant['sessionId'], grant['pid'], grant['workDir'], generation, **({'deadline': deadline} if deadline is not None else {}))
    expected = admitted_lease(current, generation)
    validate_registered_projects(projects, [expected])
    key = hashlib.sha256(current['sessionId'].encode()).hexdigest()
    with lease_lock(**({'deadline': deadline} if deadline is not None else {})):
        path = STATE / f'lease-{key}.json'
        lease = json.loads(lease_bytes(path))
        base, execution = split_registered_lease(lease)
        if base != expected:
            raise RuntimeError('registered generation not acknowledged')
        if execution is not None:
            reply = active_execution(execution['executionId'], **({'deadline': deadline} if deadline is not None else {}))
            execution_reply(reply, base, execution)
            if (not reply['active'] or reply['state'] not in {'blocked', 'running'} or
                    execution['deadline'] <= time.time() or not authenticated_execution_uid(reply, base, execution, grant)):
                raise RuntimeError('registered execution inactive')
    remaining(deadline)
    return current



def postgres_admin(details):
    admin = 'postgres'
    for item in details['Config'].get('Env') or []:
        if item.startswith('POSTGRES_USER='):
            admin = item.split('=', 1)[1]
    if not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]{0,62}', admin):
        raise RuntimeError('registered postgres admin identity denied')
    return admin



def postgres_command(details, client):
    if client not in {'psql', 'pg_isready'}:
        raise RuntimeError('registered postgres client denied')
    # libpq hostaddr takes precedence over an explicit socket host. Container
    # environment must never redirect an admitted observation to another server.
    return ['docker', 'exec', '-i', '--user', 'postgres',
            '--env', 'PGHOSTADDR', '--env', 'PGPASSWORD', '--env', 'PGPASSFILE=/dev/null',
            '--env', 'PGSERVICE', '--env', 'PGSERVICEFILE=/dev/null', '--env', 'PGOPTIONS',
            details['Id'], client]


def service_status(grant, generation, projects):
    """Observe only the authenticated lease's exact registered PostgreSQL service."""
    grant = acknowledged_admission(grant, generation, projects)
    lease = admitted_lease(grant, generation)
    project = next(p for p in projects if wants(p, lease))
    details = inspect_owned(project)
    verify_container_admission(project, details, [lease])
    # Inspection and the health probe can block; recheck authority before each
    # effect and before returning a result. No lease writes or service starts.
    acknowledged_admission(grant, generation, projects)
    state = details['State']
    ready = state['Running'] is True and not state.get('Paused', False) and not state.get('Restarting', False)
    reason = 'accepting' if ready else 'not-running'
    if ready and state.get('Health', {}).get('Status', 'healthy') != 'healthy':
        ready, reason = False, 'unhealthy'
    if ready:
        admin = postgres_admin(details)
        acknowledged_admission(grant, generation, projects)
        try:
            run(postgres_command(details, 'pg_isready') + ['-q', '-t', '3',
                '-h', '/var/run/postgresql', '-p', '5432', '-U', admin, '-d', 'postgres'], timeout=10)
        except subprocess.CalledProcessError as error:
            if error.returncode not in {1, 2}:
                raise
            ready, reason = False, 'not-accepting'
    acknowledged_admission(grant, generation, projects)
    return {'status': 'observed', 'admissionId': grant['admissionId'], 'generation': generation,
            'containerId': details['Id'], 'serviceReady': ready, 'reason': reason,
            'databaseAdmitted': False}


def database_preflight(grant, generation, projects, deadline=None):
    remaining(deadline)
    if grant['database'] is None:
        raise RuntimeError('explicit nonproduction database admission required')
    project = next((p for p in projects if p['root'] == grant['service']['root']
                    and p['container'] == grant['service']['container']
                    and p['compose_project'] == grant['service']['compose_project']), None)
    if project is None:
        raise RuntimeError('registered service mapping changed')
    grant = acknowledged_admission(grant, generation, projects, **({'deadline': deadline} if deadline is not None else {}))
    current = admitted_lease(grant, generation)
    details = inspect_owned(project, **({'deadline': deadline} if deadline is not None else {}))
    verify_container_admission(project, details, [current])
    admin = postgres_admin(details)
    database = grant['database']
    # The sole grant parser is the installed broker; this fixed catalog query
    # accepts no caller SQL, URLs, passwords, environment or Docker arguments.
    query = f"""SELECT pg_catalog.json_build_object(
      'major', pg_catalog.current_setting('server_version_num')::int / 10000,
      'existingTarget', EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname = '{database['name']}'),
      'existingRoles', EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN ('{database['ownerRole']}', '{database['runtimeRole']}')),
      'otherPublicConnect', EXISTS(SELECT 1 FROM pg_catalog.pg_database d,
        LATERAL pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) a
        WHERE d.datallowconn AND d.datname <> '{database['name']}'
          AND a.grantee = 0 AND a.privilege_type = 'CONNECT'))::text;"""
    if deadline is not None:
        milliseconds = max(1, int(remaining(deadline) * 1000))
        query = (f"SET statement_timeout='{min(5000, milliseconds)}ms'; "
                 f"SET lock_timeout='{min(1000, milliseconds)}ms'; "
                 f"SET transaction_timeout='{milliseconds}ms'; SET search_path=pg_catalog;\n" + query)
    acknowledged_admission(grant, generation, projects, **({'deadline': deadline} if deadline is not None else {}))
    facts = json.loads(run(postgres_command(details, 'psql') + ['-X', '-w', '-qAt', '-v', 'ON_ERROR_STOP=1',
        '-h', '/var/run/postgresql', '-p', '5432', '-U', admin, '-d', 'postgres'],
        timeout=30, input=query, **({'deadline': deadline} if deadline is not None else {})))
    acknowledged_admission(grant, generation, projects, **({'deadline': deadline} if deadline is not None else {}))
    if facts.get('major') != 18:
        raise RuntimeError('registered test database requires PostgreSQL 18')
    if facts.get('existingTarget') is not False or facts.get('existingRoles') is not False:
        raise RuntimeError('existing database or roles cannot be adopted as test storage')
    if facts.get('otherPublicConnect') is not False:
        raise RuntimeError('registered server lacks exact-database isolation; PUBLIC CONNECT admits other databases')
    return {'status': 'preflight', 'admissionId': grant['admissionId'], 'generation': generation,
            'database': database['name'], 'containerId': details['Id'], 'postgresMajor': 18,
            'databaseObjectsCreated': False}


def database_prepare(grant, generation, projects, deadline=None):
    """Closed preparation through the authenticated registered lifecycle.

    The operation journal never grants login, credentials or usable SQL.
    """
    frozen = json.dumps(grant, sort_keys=True)
    grant = json.loads(frozen)
    database = grant.get('database')
    if (type(database) is not dict or database.get('environment') != 'nonproduction' or
            type(database.get('operations')) is not list or 'migration' not in database['operations'] or
            any(type(database.get(k)) is not str or
                not re.fullmatch(r'revealfleet_test_[a-z0-9_]{1,40}', database[k])
                for k in ('name', 'ownerRole', 'runtimeRole')) or
            database['ownerRole'] == database['runtimeRole']):
        raise RuntimeError('explicit closed nonproduction preparation denied')
    expiry = grant.get('expiresAt')
    if type(expiry) is not int or not 0 < expiry < 2**53:
        raise RuntimeError('database preparation expiry denied')
    admitted_deadline = time.monotonic() + min(30, max(0, expiry - time.time()))
    deadline = admitted_deadline if deadline is None else min(deadline, admitted_deadline)
    cluster_id = admin_oid = admin_name = None

    def check_budget():
        remaining(deadline)
        if time.time() >= expiry: raise RuntimeError('database preparation expired')

    project = next((p for p in projects if p['root'] == grant['service']['root'] and
                    p['container'] == grant['service']['container'] and
                    p['compose_project'] == grant['service']['compose_project']), None)
    if project is None:
        raise RuntimeError('registered service mapping changed')

    def fence():
        check_budget()
        current = acknowledged_admission(grant, generation, projects, **({'deadline': deadline} if deadline is not None else {}))
        if json.dumps(current, sort_keys=True) != frozen:
            raise RuntimeError('database preparation grant changed')
        details = inspect_owned(project, **({'deadline': deadline} if deadline is not None else {}))
        verify_container_admission(project, details, [admitted_lease(grant, generation)])
        check_budget()
        return details

    def identity_guard():
        return f"""DO $revealfleet$ BEGIN
          IF (SELECT system_identifier::text FROM pg_catalog.pg_control_system()) IS DISTINCT FROM '{cluster_id}'
            OR (SELECT oid::text FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper) IS DISTINCT FROM '{admin_oid}'
            OR (SELECT oid::text FROM pg_catalog.pg_roles WHERE rolname=session_user AND rolsuper) IS DISTINCT FROM '{admin_oid}'
            OR current_user IS DISTINCT FROM '{admin_name}' OR session_user IS DISTINCT FROM '{admin_name}'
            OR pg_catalog.current_setting('server_version_num')::int / 10000 IS DISTINCT FROM 18
          THEN RAISE EXCEPTION 'database preparation server identity changed'; END IF;
        END $revealfleet$;"""

    def sql(query):
        details = fence()
        milliseconds = max(1, int(remaining(deadline) * 1000))
        prefix = (f"SET statement_timeout='{min(5000, milliseconds)}ms'; "
                  f"SET lock_timeout='{min(1000, milliseconds)}ms'; "
                  f"SET transaction_timeout='{milliseconds}ms'; SET search_path=pg_catalog;\n")
        if cluster_id is not None: prefix += identity_guard() + '\n'
        result = run(postgres_command(details, 'psql') + ['-X', '-w', '-qAt', '-v', 'ON_ERROR_STOP=1',
            '-h', '/var/run/postgresql', '-p', '5432', '-U', postgres_admin(details), '-d', 'postgres'],
            timeout=30, input=prefix + query, **({'deadline': deadline} if deadline is not None else {}))
        fence()
        return result

    def cluster():
        facts = json.loads(sql("SELECT pg_catalog.json_build_object('cluster', system_identifier::text, "
            "'adminOid', (SELECT oid::text FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper), "
            "'admin', current_user, 'sessionAdminOid', (SELECT oid::text FROM pg_catalog.pg_roles WHERE rolname=session_user AND rolsuper), "
            "'major', pg_catalog.current_setting('server_version_num')::int / 10000)::text FROM pg_catalog.pg_control_system();"))
        if (type(facts) is not dict or set(facts) != {'cluster', 'adminOid', 'admin', 'sessionAdminOid', 'major'} or
                type(facts['cluster']) is not str or not re.fullmatch('[0-9]{1,20}', facts['cluster']) or
                type(facts['adminOid']) is not str or not re.fullmatch('[1-9][0-9]{0,9}', facts['adminOid']) or
                facts['sessionAdminOid'] != facts['adminOid'] or type(facts['major']) is not int or facts['major'] != 18 or
                type(facts['admin']) is not str or not re.fullmatch('[a-zA-Z_][a-zA-Z0-9_-]{0,62}', facts['admin'])):
            raise RuntimeError('database preparation server identity denied')
        return facts

    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value: raise RuntimeError('duplicate database preparation field')
            value[key] = item
        return value

    def read(path):
        data = lease_bytes(path)
        value = json.loads(data, object_pairs_hook=unique)
        if (type(value) is not dict or set(value) != {'schema', 'intent', 'phase', 'roleOids', 'databaseOid'} or
                type(value['schema']) is not int or value['schema'] != 2 or
                type(value['intent']) is not dict or set(value['intent']) !=
                    {'schema', 'grantSha256', 'admissionId', 'generation', 'containerId', 'cluster', 'adminOid', 'admin', 'database'} or
                type(value['phase']) is not str or value['phase'] not in {'pending-roles', 'roles-confirmed', 'pending-database',
                                      'database-confirmed', 'pending-acl', 'prepared-closed'} or
                hashlib.sha256(json.dumps(value['intent'], sort_keys=True).encode()).hexdigest() !=
                    path.name[len('database-preparation-'):-5] or
                data != json.dumps(value, sort_keys=True).encode()):
            raise RuntimeError('database preparation journal changed')
        intent = value['intent']; db = intent['database']
        if (type(intent['schema']) is not int or intent['schema'] != 2 or
                any(type(intent[k]) is not str or not re.fullmatch('[a-f0-9]{64}', intent[k])
                    for k in ('grantSha256', 'admissionId', 'containerId')) or
                type(intent['generation']) is not str or not UUID.fullmatch(intent['generation']) or
                type(intent['adminOid']) is not str or not re.fullmatch('[1-9][0-9]{0,9}', intent['adminOid']) or
                type(intent['admin']) is not str or not re.fullmatch('[a-zA-Z_][a-zA-Z0-9_-]{0,62}', intent['admin']) or
                type(intent['cluster']) is not str or not re.fullmatch('[0-9]{1,20}', intent['cluster']) or
                type(db) is not dict or set(db) != {'environment','name','ownerRole','runtimeRole','operations'} or
                db['environment'] != 'nonproduction' or
                any(type(db[k]) is not str or not re.fullmatch('revealfleet_test_[a-z0-9_]{1,40}', db[k])
                    for k in ('name','ownerRole','runtimeRole')) or db['ownerRole'] == db['runtimeRole']):
            raise RuntimeError('database preparation intent changed')
        oids = value['roleOids']; db_oid = value['databaseOid']
        if value['phase'] != 'pending-roles':
            if (type(oids) is not dict or set(oids) != {db['ownerRole'],db['runtimeRole']} or
                    any(type(v) is not str or not re.fullmatch('[1-9][0-9]{0,9}',v) for v in oids.values()) or
                    len(set(oids.values())) != 2):
                raise RuntimeError('database preparation original role identifiers missing')
        elif oids is not None: raise RuntimeError('database preparation pending role identifiers changed')
        if value['phase'] in {'pending-database','database-confirmed','pending-acl','prepared-closed'}:
            if (type(db_oid) is not str or not re.fullmatch('[1-9][0-9]{0,9}',db_oid) or
                    not 16384 <= int(db_oid) <= 2**32 - 1):
                raise RuntimeError('database preparation original database identifier missing')
        elif db_oid is not None: raise RuntimeError('database preparation pending database identifier changed')
        return value

    def catalog_query():
        name, owner, runtime = (database[k] for k in ('name', 'ownerRole', 'runtimeRole'))
        return f"""SELECT pg_catalog.json_build_object(
          'database', (SELECT pg_catalog.json_build_object('oid', d.oid::text, 'ownerOid', d.datdba::text,
            'allowConnections', d.datallowconn, 'connectionLimit', d.datconnlimit, 'template', d.datistemplate,
            'comment', pg_catalog.shobj_description(d.oid, 'pg_database'), 'defaultAcl', d.datacl IS NULL,
            'foreignAcl', EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(d.datacl, pg_catalog.acldefault('d', d.datdba))) a
              WHERE a.grantee <> d.datdba OR a.grantor <> d.datdba)) FROM pg_catalog.pg_database d WHERE d.datname='{name}'),
          'roles', (SELECT pg_catalog.json_agg(pg_catalog.json_build_object('name', r.rolname, 'oid', r.oid::text,
            'login', r.rolcanlogin, 'superuser', r.rolsuper, 'createDb', r.rolcreatedb,
            'createRole', r.rolcreaterole, 'replication', r.rolreplication, 'bypassRls', r.rolbypassrls,
            'inherit', r.rolinherit, 'connectionLimit', r.rolconnlimit,
            'passwordUnset', r.rolpassword IS NULL, 'configUnset', NOT EXISTS(SELECT 1 FROM pg_catalog.pg_db_role_setting s WHERE s.setrole=r.oid OR s.setdatabase=(SELECT oid FROM pg_catalog.pg_database WHERE datname='{name}')),
            'comment', pg_catalog.shobj_description(r.oid, 'pg_authid'),
            'membership', EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid)) ORDER BY r.rolname)
            FROM pg_catalog.pg_authid r WHERE r.rolname IN ('{owner}', '{runtime}')),
          'sessions', EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE datname='{name}'))::text;"""

    def catalog():
        return json.loads(sql(catalog_query()))

    def catalog_guard(expected):
        # Exact JSON facts contain only validated closed state. Use a literal,
        # never client-supplied SQL. NULL/absent facts must raise as well.
        encoded = json.dumps(expected, sort_keys=True).replace("'", "''")
        query = catalog_query().removesuffix('::text;')
        return ("DO $revealfleet$ BEGIN IF (" + query + ")::pg_catalog.jsonb IS DISTINCT FROM '" +
                encoded + "'::pg_catalog.jsonb THEN RAISE EXCEPTION 'database preparation original objects changed'; "
                "END IF; END $revealfleet$;")

    def transaction_guard(expected):
        # Finite metadata locks, always in this order. No retry: external admin
        # DDL can contend/deadlock; errors leave a pending, nonauthorizing intent.
        return ("BEGIN ISOLATION LEVEL READ COMMITTED; LOCK TABLE "
                "pg_catalog.pg_authid, pg_catalog.pg_database, pg_catalog.pg_auth_members, "
                "pg_catalog.pg_db_role_setting, pg_catalog.pg_shdescription IN SHARE ROW EXCLUSIVE MODE; " +
                identity_guard() + catalog_guard(expected))

    def validate_roles(rows, expected=None):
        if type(rows) is not list or len(rows) != 2:
            raise RuntimeError('database preparation role set changed')
        found = {}
        for row in rows:
            fields = {'name', 'oid', 'login', 'superuser', 'createDb', 'createRole', 'replication',
                      'bypassRls', 'inherit', 'connectionLimit', 'passwordUnset', 'configUnset', 'comment', 'membership'}
            if (type(row) is not dict or set(row) != fields or
                    row['name'] not in {database['ownerRole'], database['runtimeRole']} or row['name'] in found or
                    type(row['oid']) is not str or not re.fullmatch('[1-9][0-9]{0,9}', row['oid']) or
                    any(row[k] is not False for k in ('login', 'superuser', 'createDb', 'createRole',
                        'replication', 'bypassRls', 'inherit', 'membership')) or
                    type(row['connectionLimit']) is not int or row['connectionLimit'] != 0 or
                    row['passwordUnset'] is not True or row['configUnset'] is not True or row['comment'] != marker):
                raise RuntimeError('database preparation role authority changed')
            found[row['name']] = row['oid']
        if len(set(found.values())) != 2 or expected is not None and found != expected:
            raise RuntimeError('database preparation original roles changed')
        return found

    def validate_database(value, expected=None, creator=False):
        if (type(value) is not dict or set(value) != {'oid', 'ownerOid', 'allowConnections', 'connectionLimit',
                'template', 'comment', 'foreignAcl', 'defaultAcl'} or type(value['oid']) is not str or
                not re.fullmatch('[1-9][0-9]{0,9}', value['oid']) or
                value['ownerOid'] != (admin_oid if creator else record['roleOids'][database['ownerRole']]) or
                value['allowConnections'] is not False or value['template'] is not False or
                type(value['connectionLimit']) is not int or value['connectionLimit'] != 0 or
                type(value['defaultAcl']) is not bool or type(value['foreignAcl']) is not bool or
                (creator and (value['comment'] is not None or value['defaultAcl'] is not True or value['foreignAcl'] is not True)) or
                (expected is not None and value['oid'] != expected)):
            raise RuntimeError('database preparation original database changed')
        return value['oid']

    def validate_complete():
        facts = catalog()
        validate_roles(facts['roles'], record['roleOids'])
        validate_database(facts['database'], record['databaseOid'])
        if (facts['database']['comment'] != marker or facts['database']['foreignAcl'] is not False or
                facts['sessions'] is not False or facts['database']['defaultAcl'] is not False or cluster() != server_identity):
            raise RuntimeError('database preparation closed state changed')

    # Same lifecycle stop/start serialization; acknowledgment fences acquire
    # manager.lock briefly, preserving tick -> manager order without nesting it.
    with execution_locks(manager=False, **({'deadline': deadline} if deadline is not None else {})):
        check_budget()
        server_identity = cluster()
        cluster_id, admin_oid, admin_name = (server_identity[k] for k in ('cluster', 'adminOid', 'admin'))
        intent = {'schema': 2, 'grantSha256': hashlib.sha256(frozen.encode()).hexdigest(),
            'admissionId': grant['admissionId'], 'generation': generation,
            'containerId': grant['service']['containerId'], 'cluster': cluster_id, 'adminOid': admin_oid, 'admin': admin_name, 'database': database}
        identifier = hashlib.sha256(json.dumps(intent, sort_keys=True).encode()).hexdigest()
        marker = 'revealfleet:prepared-closed:' + identifier
        path = STATE / ('database-preparation-' + identifier + '.json')
        uncertainty = STATE / ('database-preparation-' + identifier + '.uncertain')
        existing = sorted(STATE.glob('database-preparation-*.json'))
        if len(existing) > 128: raise RuntimeError('database preparation inventory exceeded')
        for other in existing:
            if not re.fullmatch('database-preparation-[a-f0-9]{64}\\.json', other.name):
                raise RuntimeError('database preparation journal name changed')
            check_budget()
            saved = read(other); prior = saved['intent']; old = prior['database']
            same_server = prior['containerId'] == intent['containerId'] or prior['cluster'] == cluster_id
            overlap = (old['name'] == database['name'] or bool(
                {old['ownerRole'], old['runtimeRole']} & {database['ownerRole'], database['runtimeRole']}))
            if same_server and overlap and other != path:
                raise RuntimeError('database preparation resources already reserved')
        if uncertainty.exists() or uncertainty.is_symlink():
            raise RuntimeError('database preparation durability uncertain')
        if path.exists() or path.is_symlink():
            record = read(path)
            if record['intent'] != intent or record['phase'] != 'prepared-closed':
                raise RuntimeError('database preparation pending; owner recovery required')
        else:
            database_preflight(grant, generation, projects, **({'deadline': deadline} if deadline is not None else {}))
            record = {'schema': 2, 'intent': intent, 'phase': 'pending-roles', 'roleOids': None, 'databaseOid': None}
            atomic_json(path, record, exclusive=True)
            def publish(phase, **changes):
                nonlocal record
                check_budget()
                if read(path) != record: raise RuntimeError('database preparation journal raced')
                updated = {**record, **changes, 'phase': phase}
                try: atomic_json(path, updated)
                except BaseException as initial:
                    # A present marker is an unconditional refusal. Its absence
                    # is never durability proof; terminal ACK fsyncs held bytes.
                    try:
                        atomic_json(uncertainty, {}, exclusive=True)
                    except BaseException as cleanup:
                        raise BaseExceptionGroup('database preparation durability uncertain', [initial, cleanup]) from initial
                    raise
                record = updated
            owner, runtime = database['ownerRole'], database['runtimeRole']
            clauses = 'NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 0 PASSWORD NULL'
            absent = catalog()
            if absent['database'] is not None or absent['roles'] not in (None, []) or absent['sessions'] is not False:
                raise RuntimeError('database preparation names no longer absent')
            created = json.loads(sql(transaction_guard(absent) +
                f'CREATE ROLE "{owner}" {clauses}; CREATE ROLE "{runtime}" {clauses}; '
                f'COMMENT ON ROLE "{owner}" IS \'{marker}\'; COMMENT ON ROLE "{runtime}" IS \'{marker}\'; ' +
                catalog_query() + ' COMMIT;'))
            roles = validate_roles(created['roles'])
            publish('roles-confirmed', roleOids=roles)
            # Preannounce the exact normal-range OID before nontransactional
            # creation. PostgreSQL refuses occupied OIDs/directories. A failure
            # is pending forever here: never reselect, retry, adopt or drop.
            database_oid = str(16384 + int.from_bytes(os.urandom(4), 'big') % (2**32 - 16384))
            publish('pending-database', databaseOid=database_oid)
            before_create = catalog()
            validate_roles(before_create['roles'], roles)
            if before_create['database'] is not None or before_create['sessions'] is not False:
                raise RuntimeError('database preparation target no longer absent')
            # CREATE DATABASE cannot be transactional. No new role is resolved
            # here: retain creating admin ownership until the guarded handoff.
            created = json.loads(sql(f'CREATE DATABASE "{database["name"]}" TEMPLATE template0 '
                                    f'ALLOW_CONNECTIONS false CONNECTION LIMIT 0 OID {database_oid}; ' + catalog_query()))
            validate_roles(created['roles'], roles)
            oid = validate_database(created['database'], database_oid, creator=True)
            publish('database-confirmed', databaseOid=oid)
            publish('pending-acl')
            original = catalog()
            validate_roles(original['roles'], roles)
            validate_database(original['database'], oid, creator=True)
            if original['sessions'] is not False: raise RuntimeError('database preparation sessions changed')
            terminal = json.loads(json.dumps(original))
            terminal['database'].update(ownerOid=roles[owner], comment=marker, foreignAcl=False, defaultAcl=False)
            sql(transaction_guard(original) + f'ALTER DATABASE "{database["name"]}" OWNER TO "{owner}"; '
                f'REVOKE ALL ON DATABASE "{database["name"]}" FROM PUBLIC; '
                f'COMMENT ON DATABASE "{database["name"]}" IS \'{marker}\'; ' + catalog_guard(terminal) + ' COMMIT;')
            validate_complete()
            publish('prepared-closed')
        # Confirm present durability from the held completed file and parent,
        # never infer it from absence of an uncertainty marker or prior ACK.
        with owned_descriptors(2) as slots:
            slots[0] = os.open(STATE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            parent = slots[0]
            original_parent = private_state_info(os.fstat(parent), directory=True)
            slots[1] = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
            fd = slots[1]
            private_state_info(os.fstat(fd))
            expected = json.dumps(record, sort_keys=True).encode()
            if os.read(fd, 65537) != expected or lease_bytes(path) != expected:
                raise RuntimeError('database preparation completion changed')
            capture = private_state_info(os.fstat(fd))
            def held_current():
                named = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
                current_parent = os.stat(STATE, follow_symlinks=False)
                private_state_info(os.fstat(parent), directory=True)
                private_state_info(current_parent, directory=True)
                current_file = private_state_info(os.fstat(fd))
                private_state_info(named)
                if (state_signature(current_file) != state_signature(capture) or os.pread(fd,65537,0) != expected or
                        (named.st_dev,named.st_ino) != (capture.st_dev,capture.st_ino) or
                        (current_parent.st_dev,current_parent.st_ino) != (original_parent.st_dev,original_parent.st_ino) or
                        uncertainty.exists() or uncertainty.is_symlink()):
                    raise RuntimeError('database preparation held completion changed')
            held_current(); os.fsync(fd); os.fsync(parent)
            validate_complete()
            fence(); held_current()
        check_budget()
        return {'status': 'prepared-closed', 'admissionId': grant['admissionId'], 'generation': generation,
            'containerId': grant['service']['containerId'], 'preparationSha256': identifier,
            'database': database['name'], 'databaseAdmitted': False, 'credentialDelivery': False, 'loginEnabled': False}



def plan(projects, leases, running, blocked, now, previous):
    """Return desired starts, eligible stops, and updated idle timestamps."""
    starts, stops, seen = [], [], dict(previous)
    for project in projects:
        name = project["container"]
        wanted = any(wants(project, lease) for lease in leases)
        if wanted or blocked:
            seen[name] = now
        else:
            seen.setdefault(name, now)
        startable = any(wants(project, lease) and lease_can_start(lease) for lease in leases)
        if startable and name not in running:
            starts.append(name)
        if not wanted and not blocked and name in running and now - seen[name] >= IDLE:
            stops.append(name)
    return starts, stops, seen


def atomic_json(path, value, exclusive=False):
    data = json.dumps(value, sort_keys=True).encode()
    if len(data) > 65536: raise RuntimeError('registered state record exceeded')
    # Name construction precedes acquisition. The raw descriptor is owned even
    # if writing, fsync or any subsequent allocation fails. Exclusive intents
    # remain on failure: a partial record cannot authorize retry or adoption.
    temporary = path if exclusive else path.parent / ('.revealfleet-work-service-' + os.urandom(16).hex())
    created = False
    errors = []
    try:
        with owned_descriptors() as slots:
            slots[0] = os.open(temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            created = True
            os.fchmod(slots[0], 0o600)
            private_state_info(os.fstat(slots[0]))
            offset = 0
            while offset < len(data):
                written = os.write(slots[0], data[offset:])
                if written <= 0: raise OSError('registered state write made no progress')
                offset += written
            written_info = private_state_info(os.fstat(slots[0]))
            if written_info.st_size != len(data) or os.pread(slots[0], 65537, 0) != data:
                raise RuntimeError('registered state publication changed')
            os.fsync(slots[0])
            if state_signature(private_state_info(os.fstat(slots[0]))) != state_signature(written_info):
                raise RuntimeError('registered state publication custody changed')
        if not exclusive: os.replace(temporary, path)
        sync_directory(path.parent)
    except BaseException as primary:
        errors.append(primary)
    finally:
        if created and not exclusive:
            try: temporary.unlink(missing_ok=True)
            except BaseException as cleanup: errors.append(cleanup)
    if len(errors) == 1: raise errors[0]
    if errors: raise BaseExceptionGroup('registered state publication and cleanup failed', errors)


def docker_active():
    result = subprocess.run(
        ["systemctl", "is-active", "--quiet", "docker.service"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    return result.returncode == 0


def clients_busy():
    # Preserve builds and other Docker commands, including plugin processes.
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            name = Path(os.readlink(entry / "exe")).name
            if name in {"docker", "docker-buildx", "docker-compose", "buildctl", "buildkitd"}:
                return True
        except OSError:
            continue
    # Also preserve direct Unix-socket API clients.
    try:
        sockets = run(["ss", "-xHnp"])
        return any("ESTAB" in line and "docker.sock" in line for line in sockets.splitlines())
    except (OSError, subprocess.SubprocessError):
        return True  # Incomplete workload visibility must not permit shutdown.


NATIVE_FIXTURE = 'revvault-native-service-custody'
NATIVE_JOURNAL_LIMIT = 1024 * 1024
NATIVE_HELPER_LIMIT = 128 * 1024


def native_fixture_profile():
    """Public capability data only; no state, service or credential access."""
    if os.getuid() != os.geteuid() or os.getuid() == 0:
        raise RuntimeError('native fixture profile requires ordinary operator')
    with owned_descriptors() as slots:
        slots[0] = os.open(__file__, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        before = os.fstat(slots[0])
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                not 0 < before.st_size <= NATIVE_HELPER_LIMIT):
            raise RuntimeError('native fixture helper source custody changed')
        body = os.read(slots[0], NATIVE_HELPER_LIMIT + 1)
        after = os.fstat(slots[0])
        named = os.stat(__file__, follow_symlinks=False)
        if (len(body) != before.st_size or state_signature(before) != state_signature(after) or
                state_signature(before) != state_signature(named)):
            raise RuntimeError('native fixture helper source changed')
    return {'profile': 'revealfleet-native-custody-retention/v1', 'journal_schema': 2,
            'helper_sha256': hashlib.sha256(body).hexdigest()}


def native_fixture_journal_released(raw):
    """Read the cooperative driver's release assertion, never its resources.

    The driver alone validates full terminal retirement before forming this
    projection. A visible file cannot prove its writer received an fsync ACK.
    This assertion permits only ordinary idle-engine cleanup, not fixture
    deletion, recovery, admission, or native acceptance.
    """
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= NATIVE_JOURNAL_LIMIT:
            return False
        value = json.loads(raw)
        canonical = lambda item: (json.dumps(item, sort_keys=True, separators=(',', ':')) + '\n').encode()
        if (type(value) is not dict or canonical(value) != raw or
                type(value.get('schema')) is not int or value['schema'] != 2 or
                value.get('fixture') != NATIVE_FIXTURE or
                type(value.get('run')) is not str or not re.fullmatch('[a-f0-9]{32}', value['run']) or
                value.get('status') not in {'PASS', 'RETIRED_FAILED'}):
            return False
        projection = value.get('retention')
        if (type(projection) is not dict or set(projection) != {'schema', 'phase', 'payload_sha256'} or
                type(projection['schema']) is not int or projection['schema'] != 1 or
                projection['phase'] != 'released' or type(projection['payload_sha256']) is not str or
                not re.fullmatch('[a-f0-9]{64}', projection['payload_sha256'])):
            return False
        payload = {key: item for key, item in value.items() if key != 'retention'}
        return hashlib.sha256(canonical(payload)).hexdigest() == projection['payload_sha256']
    except (ValueError, TypeError, UnicodeError, RecursionError):
        return False


@contextmanager
def native_fixture_stop_fence():
    """Fence only the existing fixed operator fixture, using its stable flock.

    The shared descriptor lives through the final idle checks and stop call.
    A new driver needs LOCK_EX and must fail before effects while we own it.
    No PID expiry, generic engine lease, database grant, or resource cleanup.
    """
    root = STATE
    if not root.is_absolute() or len(os.fsencode(root)) > 4096 or len(root.parts) > 64:
        raise RuntimeError('native fixture state anchor invalid')
    names = (*root.parts[1:], 'native-service-custody', 'revvault')
    # Root + each ancestor + lock + journal: storage exists before acquisition.
    with owned_descriptors(len(names) + 3) as slots:
        slots[0] = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        chain = []
        for index, name in enumerate(names):
            parent = slots[index]
            if index >= len(root.parts) - 1:
                try:
                    os.mkdir(name, mode=0o700, dir_fd=parent)
                    os.fsync(parent)
                except FileExistsError:
                    pass
            slots[index + 1] = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                                        os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=parent)
            info = os.fstat(slots[index + 1])
            if index >= len(root.parts) - 2:
                private_state_info(info, directory=True)
            elif (not stat.S_ISDIR(info.st_mode) or info.st_uid not in {0, os.getuid()} or
                  info.st_mode & 0o022 and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX)):
                raise RuntimeError('native fixture ancestor custody changed')
            chain.append((parent, name, slots[index + 1], info))
        directory = slots[len(names)]
        lock_slot = len(names) + 1
        slots[lock_slot] = os.open('lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK |
                                   os.O_CLOEXEC, 0o600, dir_fd=directory)
        lock_info = private_state_info(os.fstat(slots[lock_slot]))
        os.fsync(slots[lock_slot])
        os.fsync(directory)

        def attached():
            for parent, name, fd, before in chain:
                actual = os.fstat(fd)
                named = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if (not stat.S_ISDIR(named.st_mode) or
                        (actual.st_dev, actual.st_ino, actual.st_uid, actual.st_gid, actual.st_mode) !=
                        (before.st_dev, before.st_ino, before.st_uid, before.st_gid, before.st_mode) or
                        (named.st_dev, named.st_ino) != (before.st_dev, before.st_ino)):
                    raise RuntimeError('native fixture directory attachment changed')
            actual = private_state_info(os.fstat(slots[lock_slot]))
            named = os.stat('lock', dir_fd=directory, follow_symlinks=False)
            if (not stat.S_ISREG(named.st_mode) or
                    (actual.st_dev, actual.st_ino) != (lock_info.st_dev, lock_info.st_ino) or
                    (named.st_dev, named.st_ino) != (actual.st_dev, actual.st_ino)):
                raise RuntimeError('native fixture lock attachment changed')

        attached()
        try:
            fcntl.flock(slots[lock_slot], fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            yield None
            return
        attached()
        try:
            slots[-1] = os.open('current.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                                os.O_CLOEXEC, dir_fd=directory)
        except FileNotFoundError:
            released = True  # No driver can publish while this shared lock lives.
        else:
            info = private_state_info(os.fstat(slots[-1]), maximum=NATIVE_JOURNAL_LIMIT)
            raw = os.read(slots[-1], NATIVE_JOURNAL_LIMIT + 1)
            after = private_state_info(os.fstat(slots[-1]), maximum=NATIVE_JOURNAL_LIMIT)
            named = os.stat('current.json', dir_fd=directory, follow_symlinks=False)
            released = (len(raw) == info.st_size and state_signature(info) == state_signature(after) and
                        stat.S_ISREG(named.st_mode) and (named.st_dev, named.st_ino) == (info.st_dev, info.st_ino) and
                        native_fixture_journal_released(raw))
        attached()
        yield attached if released else None


def live_leases():
    leases = []
    for path in STATE.glob("lease-*.json"):
        try:
            lease = json.loads(path.read_text())
            if 'execution' in lease: lease = json.loads(lease_bytes(path))
            evaluated = evaluate_lease(path, lease)
            if evaluated is not None: leases.append(evaluated)
        except (OSError, ValueError, KeyError, TypeError):
            raise RuntimeError("unreadable work lease; cleanup withheld")
    return leases


def database_clients_busy(projects):
    ports, direct = set(), set()
    for project in projects:
        details = json.loads(run(["docker", "inspect", project["container"]]))[0]
        network = details["NetworkSettings"]
        bindings = network.get("Ports") or {}
        for binding in bindings.get("5432/tcp") or []:
            ports.add(binding["HostPort"])
        for attachment in (network.get("Networks") or {}).values():
            for key in ("IPAddress", "GlobalIPv6Address"):
                if attachment.get(key):
                    direct.add((attachment[key], "5432"))
        if network.get("IPAddress"):
            direct.add((network["IPAddress"], "5432"))
    connections = run(["ss", "-Htn", "state", "established"])
    for line in connections.splitlines():
        for endpoint in line.split():
            if ":" not in endpoint:
                continue
            address, port = endpoint.rsplit(":", 1)
            if port in ports or (address.strip("[]"), port) in direct:
                return True
    return False


@contextmanager
def lease_lock(deadline=None):
    with owned_descriptors() as slots:
        slots[0] = os.open(STATE / 'manager.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
        info = os.fstat(slots[0])
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            raise RuntimeError('registered manager lock custody changed')
        acquire_lease_lock(slots[0], deadline)
        yield


def inspect_owned(project, deadline=None):
    details = json.loads(run(["docker", "inspect", project["container"]], **({'deadline': deadline} if deadline is not None else {})))[0]
    labels = details["Config"].get("Labels") or {}
    if labels.get("com.docker.compose.project") != project["compose_project"]:
        raise RuntimeError("managed container ownership changed")
    if labels.get("com.docker.compose.service") != "postgres":
        raise RuntimeError("managed container service changed")
    remaining(deadline)
    return details


def snapshot(projects):
    names = run(["docker", "ps", "--format", "{{.Names}}"]).splitlines()
    existing = set(run(["docker", "ps", "--all", "--format", "{{.Names}}"]).splitlines())
    managed = {p["container"] for p in projects}
    available = [p for p in projects if p["container"] in existing]
    for project in available:
        inspect_owned(project)
    return set(names), bool(set(names) - managed), available


def tick(projects, dry_run=False):
    with lease_lock():
        leases = live_leases()
        validate_registered_projects(projects, leases)
    state_file = STATE / "idle.json"
    previous = json.loads(state_file.read_text()) if state_file.exists() else {}
    now = time.time()
    if not docker_active():
        # Do not contact the socket and wake Docker during idle timer checks.
        if leases and not dry_run:
            for project in projects:
                if any(wants(project, lease) and lease_can_start(lease) for lease in leases):
                    start_project(project, projects)
        return
    running, foreign, available = snapshot(projects)
    blocked = foreign or clients_busy() or database_clients_busy(available)
    starts, stops, seen = plan(projects, leases, running, blocked, now, previous)
    if dry_run:
        print(json.dumps({"start": starts, "stop": stops, "other_work": blocked}))
        return
    with lease_lock():
        atomic_json(state_file, seen)
    for name in starts:
        # Absence is harmless only for unrelated projects. Recheck ownership
        # immediately before starting each requested database.
        start_project(next(p for p in projects if p["container"] == name), projects)
    # Pin every target before the first potentially slow shutdown.
    targets = []
    for name in stops:
        project = next(p for p in projects if p["container"] == name)
        targets.append((project, inspect_owned(project)["Id"]))
    for project, container_id in targets:
        # External inspection can take minutes; it must not block lease writes.
        current = inspect_owned(project)
        if current["Id"] != container_id:
            raise RuntimeError("managed container identity changed")
        _, foreign, available = snapshot(projects)
        blocked = foreign or clients_busy() or database_clients_busy(available)
        # Revalidate incoming leases only after external checks finish.
        with lease_lock():
            fresh_leases = live_leases()
            validate_registered_projects(projects, fresh_leases)
            if (blocked or any(wants(project, lease)
                               for lease in fresh_leases)):
                seen[project["container"]] = time.time()
                atomic_json(state_file, seen)
                continue
        # Names may be reused; Docker IDs cannot refer to a replacement.
        run(["docker", "stop", "--time", "-1", container_id], timeout=75)
    # Keep the fixed fixture's shared fence across the actual stop boundary.
    # A client timeout does not cancel systemd's stop job: the driver's separate
    # readiness owner must also prove prior unit/process quiescence before use.
    with native_fixture_stop_fence() as fixture_clear:
        if fixture_clear is None:
            return
        running, foreign, _ = snapshot(projects)
        quiet = all(now - seen[p["container"]] >= IDLE for p in projects)
        with lease_lock():
            leases = live_leases()
        if not leases and quiet and not running and not foreign and not clients_busy():
            fixture_clear()
            run(["sudo", "-n", "systemctl", "stop", "docker.service"], timeout=100)
            fixture_clear()


def preparation_transport_input(identifier, generation, deadline):
    # stdin is a fixed operator child pipe, not an override or authority grant.
    # Even an incomplete pipe is bounded by the entry budget before any IO.
    if not (stat.S_ISFIFO(os.fstat(0).st_mode) or stat.S_ISSOCK(os.fstat(0).st_mode)):
        raise RuntimeError('database preparation transport denied')
    data = bytearray()
    while True:
        ready, _, _ = select.select([0], [], [], remaining(deadline))
        if not ready: raise RuntimeError('database preparation transport deadline exceeded')
        chunk = os.read(0, 513 - len(data))
        if not chunk: break
        data.extend(chunk)
        if len(data) > 512: raise RuntimeError('database preparation transport exceeded')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result: raise RuntimeError('database preparation duplicate transport field')
            result[key] = value
        return result
    value = json.loads(data, object_pairs_hook=unique)
    if (type(value) is not dict or set(value) != {'schema','admissionId','generation','deadlineMonotonicNs'} or
            type(value['schema']) is not int or value['schema'] != 1 or
            value['admissionId'] != identifier or value['generation'] != generation or
            type(value['deadlineMonotonicNs']) is not str or not re.fullmatch('[1-9][0-9]{0,19}',value['deadlineMonotonicNs'])):
        raise RuntimeError('database preparation transport binding changed')
    inherited = int(value['deadlineMonotonicNs'])
    if not 0 < inherited - time.monotonic_ns() <= 30_000_000_000:
        raise RuntimeError('database preparation inherited deadline denied')
    deadline = min(deadline, inherited / 1_000_000_000)
    remaining(deadline)
    return deadline


def main():
    if sys.argv[1:2] == ['native-fixture-profile']:
        if sys.argv[1:] != ['native-fixture-profile']:
            raise RuntimeError('native fixture profile accepts no arguments')
        print(json.dumps(native_fixture_profile(), sort_keys=True, separators=(',', ':')))
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["enter", "leave", "tick", "status", "test-database", "attach-execution"])
    parser.add_argument("--session")
    parser.add_argument("--pid", type=int)
    parser.add_argument("--work-dir")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--admission")
    parser.add_argument("--generation")
    parser.add_argument("--operation", choices=["preflight", "prepare"])
    parser.add_argument('--execution')
    args = parser.parse_args()
    if args.action == 'attach-execution':
        # Closed ID-only operation, before filesystem/private lease/Docker IO.
        if (type(args.execution) is not str or not re.fullmatch('[a-f0-9]{64}', args.execution) or
                sys.argv[1:] != ['attach-execution', '--execution', args.execution]):
            parser.error('attach-execution accepts only one execution identifier')
        raw = active_execution(args.execution)
        binding = execution_reply(raw, raw.get('lease') if type(raw) is dict else None)
        if (not raw['active'] or raw['state'] not in {'blocked', 'running'} or
                binding['executionId'] != args.execution):
            raise RuntimeError('registered execution inactive')
        base = raw['lease']
        STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        STATE.chmod(0o700)
        projects = json.loads(CONFIG.read_text())['projects']
        print(json.dumps(attach_execution(base['session'], base['admission'], base['generation'],
                                         args.execution, projects)))
        return
    if args.execution is not None:
        parser.error('execution identifier requires attach-execution')
    if args.action == 'test-database':
        # Closed owner operation; reject substitutions before state/config IO.
        if (type(args.admission) is not str or not re.fullmatch('[a-f0-9]{64}', args.admission) or
                type(args.generation) is not str or not UUID.fullmatch(args.generation) or
                args.operation not in {'preflight', 'prepare'} or
                sys.argv[1:] != ['test-database', '--admission', args.admission,
                                  '--generation', args.generation, '--operation', args.operation]):
            parser.error('test-database accepts only admission, generation and operation')
        deadline = time.monotonic() + 30
        if args.operation == 'prepare':
            deadline = preparation_transport_input(args.admission, args.generation, deadline)
        raw = json.loads(run(['/usr/bin/python3', '-I', '/usr/local/lib/revkit/agent-runtime.py',
                              'work-admission-verify', args.admission], timeout=10, deadline=deadline))
        grant = registered_admission(args.admission, raw['sessionId'], raw['pid'], raw['workDir'],
                                     args.generation, deadline=deadline)
        remaining(deadline)
        STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
        STATE.chmod(0o700)
        projects = json.loads(CONFIG.read_text())['projects']
        operation = database_prepare if args.operation == 'prepare' else database_preflight
        print(json.dumps(operation(grant, args.generation, projects, deadline=deadline)))
        return
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    STATE.chmod(0o700)
    projects = json.loads(CONFIG.read_text())["projects"]
    if args.action == "tick":
        # Cleanup/startup runs serialize separately from incoming lease writes.
        with (STATE / "tick.lock").open("a") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return  # Existing tick or the timer will see persistent leases.
            tick(projects, args.dry_run)
        return
    if args.action == 'status':
        if not args.admission or not args.generation:
            parser.error('status requires an authenticated admission and generation')
        if args.session or args.pid is not None or args.work_dir or args.operation or args.dry_run:
            parser.error('status accepts only admission and generation')
        raw = json.loads(run(['/usr/bin/python3', '-I', '/usr/local/lib/revkit/agent-runtime.py',
                              'work-admission-verify', args.admission], timeout=10))
        grant = registered_admission(args.admission, raw['sessionId'], raw['pid'], raw['workDir'], args.generation)
        print(json.dumps(service_status(grant, args.generation, projects)))
        return
    with lease_lock():
        if not args.session:
            parser.error("--session is required")
        key = hashlib.sha256(args.session.encode()).hexdigest()
        lease = STATE / f"lease-{key}.json"
        if args.action == "leave":
            leave_lease(lease)
            return
        if not args.pid or not args.work_dir:
            parser.error("enter requires --pid and --work-dir")
        grant = None
        if args.admission or args.generation:
            if not args.admission or not args.generation:
                parser.error('admission and generation are required together')
            grant = registered_admission(args.admission, args.session, args.pid, args.work_dir, args.generation)
        elif args.session.startswith('revealfleet-work-'):
            raise RuntimeError('runtime service identity requires authenticated admission')
        identity = birth(args.pid)
        lease_data = admitted_lease(grant, args.generation) if grant else {
            'pid': args.pid, 'birth': identity, 'workdir': str(Path(args.work_dir).resolve())}
        if identity is None:
            raise RuntimeError("work process is not alive")
        if not any(wants(p, lease_data) for p in projects):
            return
        validate_registered_projects(projects, [lease_data])
        publish_enter_lease(lease, lease_data)
    # Startup runs outside the short lease-write critical section.
    # The persistent lease also allows the timer to retry startup.
    with (STATE / "startup.log").open("a") as log:
        subprocess.Popen(
            ["/usr/bin/python3", str(Path(__file__).resolve()), "tick"],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log,
            start_new_session=True, close_fds=True
        )
    if grant:
        print(json.dumps({'status': 'registered', 'admissionId': args.admission,
                          'generation': args.generation, 'serviceReady': False}))


if __name__ == "__main__":
    main()
