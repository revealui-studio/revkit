"""Unwired root capsule producer. Copies bytes; grants no admission or launch.

Production requires an original broker-owned authority adapter, root-custodied
provider pins, and an already verified artifact directory FD. There is no CLI,
RPC-selected path, auto-discovery, allocator default, cleanup or adoption path.
Tests use an explicit separate filesystem fixture constructor; no test capsule
is suitable for the kernel adapter. Never pass caller JSON as provider custody.
"""
from __future__ import annotations
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import fcntl
import grp
import hashlib
import json
import os
from pathlib import PurePosixPath
import pwd
import re
import stat
import time

ROOT = '/etc/revealfleet/agents/work-executions'
CONTENTS = '/usr/local/lib/revkit/work-capsules'
UID = GID = 65000
PROFILE = 'registered-readonly-node-v1'
NODE_SHA = '7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c'
NODE_BYTES = 126595440
MAX_BYTES = 256 * 1024 * 1024
MAX_FILES = 128
CHUNK = 65536
LIBRARIES = frozenset('libdl.so.2 libstdc++.so.6 libm.so.6 libgcc_s.so.1 libpthread.so.0 libc.so.6 ld-linux-x86-64.so.2'.split())
PROVIDER_PATHS = frozenset({'runtime/node', 'runtime/prelude.cjs', 'lib64/ld-linux-x86-64.so.2'} | {'lib/x86_64-linux-gnu/' + n for n in LIBRARIES})

class Held(RuntimeError): pass

def need(ok, reason):
    if not ok: raise Held(reason)

def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode()

def sha(raw): return hashlib.sha256(raw).hexdigest()
def hex64(v): return type(v) is str and re.fullmatch('[a-f0-9]{64}', v) is not None

def path_parts(value):
    need(type(value) is str and 0 < len(value) <= 1024, 'bounded-relative-path-required')
    parts = value.split('/')
    need(all(re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.+-]*', s) and s not in ('.', '..') for s in parts), 'relative-path-refused')
    return parts

def stamp(st):
    return st.st_dev, st.st_ino, st.st_mode, st.st_uid, st.st_gid, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns

def validate_private_uid_delegation(nss_raw, uid_raw, gid_raw):
    """Closed parser for root metadata DATA; does not authenticate its caller."""
    need(all(type(raw) is bytes and len(raw) <= 262144 for raw in (nss_raw,uid_raw,gid_raw)), 'subid-metadata-bound-exceeded')
    try: nss,users,groups=(raw.decode('ascii') for raw in (nss_raw,uid_raw,gid_raw))
    except UnicodeError: raise Held('subid-metadata-encoding-refused') from None
    selections=[]
    for line in nss.splitlines():
        body=line.split('#',1)[0].strip()
        # A continued/ambiguous provider declaration cannot prove confinement.
        need('\\' not in body, 'unsupported-nss-continuation')
        if ':' in body and body.split(':',1)[0].strip() == 'subid':
            selections.append(body.split(':',1)[1].split())
    need(not selections or selections == [['files']], 'nonfile-or-ambiguous-subid-provider')
    for text in (users,groups):
        rows=text.splitlines();need(len(rows) <= 4096, 'subid-row-bound-exceeded')
        for line in rows:
            body=line.split('#',1)[0].strip()
            if not body: continue
            values=body.split(':')
            need(len(values)==3 and 0<len(values[0])<=256 and values[0].strip()==values[0]
                 and re.fullmatch('[A-Za-z0-9_@.\\-]+',values[0]) and re.fullmatch('[0-9]{1,10}',values[1])
                 and re.fullmatch('[0-9]{1,10}',values[2]), 'subid-range-shape-refused')
            start,count=int(values[1]),int(values[2])
            need(0<=start<2**32 and 0<count<=2**32 and start+count<=2**32, 'subid-range-overflow')
            need(not start <= UID < start+count, 'reserved-private-id-is-delegated')
    return sha(canonical({'nsswitchSha256':sha(nss_raw),'subuidSha256':sha(uid_raw),'subgidSha256':sha(gid_raw)}))


def verify_private_uid_delegation(*, deadline_monotonic):
    """Fixed host root metadata read; no account writes or plugin execution.

    Returns a metadata digest, not launch authority. The original kernel adapter
    must recheck it at its UID/namespace boundary and bind it in attestation.
    """
    need(os.getuid()==os.geteuid()==0, 'host-root-subid-observer-required')
    def budget():
        need(type(deadline_monotonic) in (int,float) and time.monotonic()<deadline_monotonic<float('inf'), 'original-subid-window-exhausted')
    budget()
    etc=os.open('/etc',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        st=os.fstat(etc);need(st.st_uid==0 and not st.st_mode&0o022,'root-etc-custody-required')
        result=[]
        for name in ('nsswitch.conf','subuid','subgid'):
            budget()
            try: fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=etc)
            except FileNotFoundError:
                need(name!='nsswitch.conf','nsswitch-metadata-unavailable');result.append(b'');continue
            try:
                initial=os.fstat(fd)
                need(stat.S_ISREG(initial.st_mode) and initial.st_uid==0 and initial.st_nlink==1 and not initial.st_mode&0o022 and initial.st_size<=262144,'root-subid-metadata-custody-required')
                data=bytearray()
                while True:
                    budget();chunk=os.read(fd,min(CHUNK,262145-len(data)))
                    if not chunk:break
                    data.extend(chunk);need(len(data)<=262144,'subid-metadata-bound-exceeded')
                need(len(data)==initial.st_size and stamp(os.fstat(fd))==stamp(initial)
                     and stamp(os.stat(name,dir_fd=etc,follow_symlinks=False))==stamp(initial),'subid-metadata-changed')
                result.append(bytes(data))
            finally:os.close(fd)
        budget();digest=validate_private_uid_delegation(*result);budget();return digest
    finally:os.close(etc)


class RootAuthority(ABC):
    """Required trusted-code port. Matching dictionaries do not implement this.

    current must revalidate original root execution/admission, signed ordinary
    task context, immutable source/artifact/provider profile pins and BOTH
    original clocks. It raises on uncertainty and never returns a boolean grant.
    verify_released must validate the same reservation's durable root original
    wait/cgroup-cleanup/completion/release evidence chain. Mere process absence,
    JSON state, exit field, timeout, old native-review budget or PID lookup fail.
    Neither production method is implemented by this module.
    """
    @abstractmethod
    def current(self, execution_id, binding_sha256, profile_sha256, deadline_monotonic, materialization_sha256): ...
    @abstractmethod
    def verify_released(self, reservation_raw, reservation_sha256): ...

@dataclass(frozen=True)
class Capsule:
    execution_id: str
    binding_sha256: str
    profile_sha256: str
    reservation_sha256: str
    manifest_sha256: str
    root_fd: int
    lock_fd: int
    production: bool
    _closed: bool = field(default=False, init=False, compare=False, repr=False)

    def close_descriptors(self):
        # Closing never marks released or permits reuse. Unresolved immutable
        # reservation remains and blocks the next producer even after a crash.
        if self._closed: return
        object.__setattr__(self, '_closed', True)
        errors=[]
        for fd in (self.root_fd, self.lock_fd):
            try: os.close(fd)
            except OSError as error: errors.append(error)
        if errors: raise errors[0]

class RootCapsuleStore:
    def __init__(self, authority):
        need(os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0), 'original-host-root-required')
        for name in ('uid_map', 'gid_map'):
            with open('/proc/self/' + name, encoding='ascii') as f:
                need(f.read().split() == ['0', '0', '4294967295'], 'initial-user-namespace-required')
        need(isinstance(authority, RootAuthority), 'required-root-authority-port')
        self.authority = authority
        self.root = ROOT
        self.content_root = CONTENTS
        self.owner = 0
        self.owner_gid = 0
        self.fixture = False

    @classmethod
    def for_tests(cls, root, authority):
        """Explicit ordinary-UID filesystem fixture, never production authority."""
        need(type(root) is str and root.startswith('/tmp/'), 'temporary-test-root-required')
        need(isinstance(authority, RootAuthority), 'required-test-authority-port')
        obj = object.__new__(cls)
        obj.authority, obj.root, obj.owner, obj.owner_gid, obj.fixture = authority, root, os.getuid(), os.getgid(), True
        obj.content_root = root + '/contents'
        return obj

    def _budget(self, deadline):
        need(type(deadline) in (int, float) and time.monotonic() < deadline < float('inf'), 'original-capsule-window-exhausted')

    def _directory(self, fd):
        st = os.fstat(fd)
        need(stat.S_ISDIR(st.st_mode) and st.st_uid == self.owner and not st.st_mode & 0o022, 'root-directory-custody-required')
        return st

    def _open_absolute_directory(self, path):
        need(type(path) is str and path.startswith('/') and str(PurePosixPath(path)) == path, 'canonical-absolute-directory-required')
        fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            for part in path[1:].split('/'):
                need(part not in ('', '.', '..'), 'absolute-directory-component-refused')
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                os.close(fd); fd = nxt
                # /tmp itself is allowed only for explicit ordinary-UID tests.
                if not self.fixture: self._directory(fd)
            self._directory(fd)
            return fd
        except BaseException:
            os.close(fd); raise

    def _subdir(self, fd, name):
        try: os.mkdir(name, 0o700, dir_fd=fd)
        except FileExistsError: pass
        sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        try: self._directory(sub)
        except BaseException:
            os.close(sub); raise
        return sub

    def _content_namespace(self):
        # --ro-bind-fd in pinned bwrap reopens its source pathname. Keep root
        # authority records private0700; a NEW secret-free derivative contents
        # base is searchable0711, with each leaf accessible only to gid65000.
        parent=self._open_absolute_directory(str(PurePosixPath(self.content_root).parent))
        created=False;fd=None
        try:
            name=PurePosixPath(self.content_root).name
            try:os.mkdir(name,0o711,dir_fd=parent);created=True
            except FileExistsError:pass
            fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
            if created:
                if not self.fixture:os.fchown(fd,0,0)
                os.fchmod(fd,0o711)
            info=self._directory(fd)
            need(info.st_gid==self.owner_gid and stat.S_IMODE(info.st_mode)==0o711,'exact-search-only-capsule-contents-base-required')
            # Visible creation can have lost its parent-fsync ACK. Reconfirm
            # exact namespace durability on every accepted existing/new path.
            os.fsync(fd);os.fsync(parent)
            result=fd;fd=None;return result
        finally:
            if fd is not None:os.close(fd)
            os.close(parent)

    def _write_new(self, parent, name, raw, mode, gid=None):
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=parent)
        try:
            if not self.fixture: os.fchown(fd, 0, 0 if gid is None else gid)
            view = memoryview(raw)
            while view:
                n = os.write(fd, view); need(n > 0, 'capsule-write-unconfirmed'); view = view[n:]
            os.fchmod(fd, mode); os.fsync(fd)
        finally: os.close(fd)

    def _read_reservation(self, directory, name):
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
        try:
            st = os.fstat(fd)
            need(stat.S_ISREG(st.st_mode) and st.st_uid == self.owner and st.st_nlink == 1 and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= 4096, 'reservation-custody-refused')
            raw = os.read(fd, 4097)
            need(stamp(os.fstat(fd)) == stamp(st) and len(raw) == st.st_size, 'reservation-changed')
            body = json.loads(raw)
            need(canonical(body) == raw and set(body) == {'schema','kind','executionId','bindingSha256','uid','gid','profileName','profileSha256','bootId'} and type(body['schema']) is int and body['schema'] == 1 and body['kind'] == 'registered-artifact-private-uid-reservation' and body['uid'] == UID and body['gid'] == GID and body['profileName'] == PROFILE and hex64(body['executionId']) and hex64(body['bindingSha256']) and hex64(body['profileSha256']) and name == body['executionId'] + '.reservation.json', 'reservation-shape-refused')
            return raw
        finally: os.close(fd)

    def _no_uid_users(self, deadline):
        if self.fixture: return
        self._budget(deadline)
        verify_private_uid_delegation(deadline_monotonic=deadline)
        try: pwd.getpwuid(UID)
        except KeyError: pass
        else: raise Held('capsule-uid-already-an-account')
        try: grp.getgrgid(GID)
        except KeyError: pass
        else: raise Held('capsule-gid-already-a-group')
        # Host metadata only; no application environment, argv or file bodies.
        names = os.listdir('/proc')
        need(len(names) <= 32768, 'process-inventory-bound-exceeded')
        for name in names:
            self._budget(deadline)
            if not name.isdecimal(): continue
            try:
                with open('/proc/' + name + '/status', encoding='ascii') as f: lines = f.read(65537)
            except FileNotFoundError: continue
            need(len(lines) <= 65536, 'process-metadata-bound-exceeded')
            ids = []
            for line in lines.splitlines():
                if line.startswith(('Uid:', 'Gid:', 'Groups:')): ids.extend(int(v) for v in line.split()[1:])
            need(ids and UID not in ids, 'capsule-uid-or-gid-in-use')

    def _copy_file(self, source_parent, source_name, destination, relative, pin, deadline, total):
        parts = path_parts(relative)
        need(type(pin) is dict and set(pin) == {'sha256','bytes','mode'} and hex64(pin['sha256']) and type(pin['bytes']) is int and 0 <= pin['bytes'] <= MAX_BYTES and type(pin['mode']) is int and pin['mode'] in (0o440,0o550), 'closed-file-pin-required')
        total[0] += pin['bytes']; need(total[0] <= MAX_BYTES, 'capsule-total-byte-bound-exceeded')
        source = os.open(source_name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=source_parent)
        dest_parent = None
        try:
            dest_parent = os.dup(destination)
            initial = os.fstat(source)
            need(stat.S_ISREG(initial.st_mode) and initial.st_uid == self.owner and initial.st_nlink == 1 and not initial.st_mode & 0o022 and initial.st_size == pin['bytes'], 'root-source-custody-required')
            for part in parts[:-1]:
                child = self._subdir(dest_parent, part); os.close(dest_parent); dest_parent = child
            dest = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dest_parent)
            try:
                if not self.fixture: os.fchown(dest, 0, GID)
                h = hashlib.sha256(); count = 0
                while True:
                    self._budget(deadline)
                    data = os.read(source, min(CHUNK, pin['bytes'] - count + 1))
                    if not data: break
                    count += len(data); need(count <= pin['bytes'], 'source-byte-bound-exceeded'); h.update(data)
                    view = memoryview(data)
                    while view:
                        self._budget(deadline); n = os.write(dest, view); need(n > 0, 'copy-write-unconfirmed'); view = view[n:]
                need(count == pin['bytes'] and h.hexdigest() == pin['sha256'] and stamp(os.fstat(source)) == stamp(initial) and stamp(os.stat(source_name, dir_fd=source_parent, follow_symlinks=False)) == stamp(initial), 'source-content-or-inode-changed')
                os.fchmod(dest, pin['mode']); os.fsync(dest)
            finally: os.close(dest)
        finally:
            os.close(source)
            if dest_parent is not None: os.close(dest_parent)

    def _copy_relative(self, source_root, destination, source_relative, destination_relative, pin, deadline, total):
        fd = os.dup(source_root)
        parts = path_parts(source_relative)
        try:
            for part in parts[:-1]:
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                try: self._directory(child)
                except BaseException:
                    os.close(child); raise
                os.close(fd); fd = child
            self._copy_file(fd, parts[-1], destination, destination_relative, pin, deadline, total)
        finally: os.close(fd)

    def _seal_directories(self, fd, deadline):
        # Finite tree was made exclusively by this producer; never follow links.
        for name in os.listdir(fd):
            self._budget(deadline)
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                sub = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
                try: self._seal_directories(sub, deadline)
                finally: os.close(sub)
            else: need(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, 'unexpected-capsule-entry')
        if not self.fixture: os.fchown(fd, 0, GID)
        os.fchmod(fd, 0o550); os.fsync(fd)

    def materialize(self, *, execution_id, binding_sha256, profile_raw, artifact_fd, runtime_source_fd, artifact_files, launch, deadline_monotonic, boot_id):
        """Return held root+singleton lock FDs, retaining every partial effect.

        profile_raw and artifact_files MUST already be authenticated against the
        root execution record by the required authority adapter. That adapter
        must bind the final returned manifest SHA before any kernel child exists.
        Provider manifests are root profile custody, never discovered here. current
        must match materialization_sha256 against its own original authenticated
        source-FD/manifest/launch/deadline context before the reservation write.
        """
        need(hex64(execution_id) and hex64(binding_sha256), 'exact-execution-binding-required')
        need(type(boot_id) is str and re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', boot_id), 'boot-binding-required')
        need(type(profile_raw) is bytes and 0 < len(profile_raw) <= 65536, 'bounded-profile-required')
        profile = json.loads(profile_raw)
        need(canonical(profile) == profile_raw and set(profile) == {'schema','name','uid','gid','files'} and type(profile['schema']) is int and profile['schema'] == 1 and profile['name'] == PROFILE and type(profile['uid']) is int and profile['uid'] == UID and type(profile['gid']) is int and profile['gid'] == GID and type(profile['files']) is dict and set(profile['files']) == PROVIDER_PATHS, 'closed-reviewed-provider-profile-required')
        profile_sha = sha(profile_raw)
        # Both interpreter paths are independent physical files with one pinned
        # byte identity, never symlink aliases into an ambient host filesystem.
        interpreter=profile['files']['lib64/ld-linux-x86-64.so.2']
        loader=profile['files']['lib/x86_64-linux-gnu/ld-linux-x86-64.so.2']
        need(type(interpreter) is dict and type(loader) is dict and interpreter.get('sha256') == loader.get('sha256') and interpreter.get('bytes') == loader.get('bytes'), 'interpreter-provider-bytes-differ')
        need(type(artifact_fd) is int and type(runtime_source_fd) is int and type(artifact_files) is dict and 0 < len(artifact_files) <= MAX_FILES, 'verified-artifact-fd-and-manifest-required')
        self._directory(artifact_fd);self._directory(runtime_source_fd)
        # Snapshot mutable caller containers once. The authority commitment and
        # all copies use these same retained bytes, even across callback awaits.
        artifact_raw=canonical(artifact_files)
        need(len(artifact_raw) <= 8*1024*1024, 'artifact-manifest-byte-bound-exceeded')
        artifact_files=json.loads(artifact_raw)
        launch_raw=canonical(launch)
        need(len(launch_raw) <= 65536, 'launch-metadata-bound-exceeded')
        launch=json.loads(launch_raw)
        # No file-prefix collisions: every artifact entry is a regular sealed file.
        keys = sorted(artifact_files)
        key_set=set(keys)
        for key in keys:
            self._budget(deadline_monotonic)
            components=path_parts(key)
            path_parts('artifact/'+key)
            need(not any('/'.join(components[:index]) in key_set for index in range(1,len(components))), 'artifact-file-directory-collision')
        expected_launch = {'schema','kind','executionId','bindingSha256','launchSpecSha256','profileSha256','nodeSha256','entrypoint','argv','cwd'}
        need(type(launch) is dict and set(launch) == expected_launch and type(launch['schema']) is int and launch['schema'] == 1 and launch['kind'] == 'registered-readonly-node-launch' and launch['executionId'] == execution_id and launch['bindingSha256'] == binding_sha256 and launch['profileSha256'] == profile_sha and launch['nodeSha256'] == NODE_SHA and hex64(launch['launchSpecSha256']) and launch['cwd'] == '.' and launch['entrypoint'] in artifact_files and all(re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]*',component) for component in launch['entrypoint'].split('/')) and launch['entrypoint'].endswith(('.js','.cjs','.mjs')) and type(launch['argv']) is list and len(launch['argv']) <= 64 and all(type(a) is str and re.fullmatch('[A-Za-z0-9_./:=@,+-]{1,256}', a) and '://' not in a and '..' not in a.split('/') for a in launch['argv']), 'exact-sealed-launch-required')
        # Match the first kernel profile's finite manifest/census limits BEFORE
        # consuming a reservation; old generic artifact limits stay unchanged.
        planned_files={relative:{key:row[key] for key in ('sha256','bytes','mode')} for relative,row in profile['files'].items()}
        planned_files.update({'artifact/'+relative:pin for relative,pin in artifact_files.items()})
        generated_plan={'run/launch.json':launch_raw,'etc/passwd':b'task:x:65000:65000:task:/home/task:/nonexistent\n','etc/group':b'task:x:65000:\n'}
        planned_files.update({relative:{'sha256':sha(raw),'bytes':len(raw),'mode':0o440} for relative,raw in generated_plan.items()})
        planned_manifest={'schema':1,'kind':'registered-readonly-node-capsule','executionId':execution_id,'bindingSha256':binding_sha256,'profileSha256':profile_sha,'reservationSha256':'0'*64,'files':planned_files,'uid':UID,'gid':GID}
        need(len(canonical(planned_manifest))<=65536,'capsule-manifest-metadata-bound-exceeded')
        planned_dirs={'dev','proc','tmp','home','home/task'}
        for name in planned_files:
            components=path_parts(name)
            planned_dirs.update('/'.join(components[:index]) for index in range(1,len(components)))
        need(len(planned_files)+len(planned_dirs)<=512,'capsule-total-inventory-bound-exceeded')
        materialization_sha = sha(canonical({'executionId':execution_id,'bindingSha256':binding_sha256,'profileSha256':profile_sha,'artifactDirectoryIdentity':list(stamp(os.fstat(artifact_fd))),'runtimeSourceDirectoryIdentity':list(stamp(os.fstat(runtime_source_fd))),'artifactFiles':artifact_files,'launch':launch,'bootId':boot_id,'deadlineMonotonicUSec':int(deadline_monotonic*1000000)}))
        def current():
            self._budget(deadline_monotonic)
            self.authority.current(execution_id, binding_sha256, profile_sha, deadline_monotonic, materialization_sha)
            self._budget(deadline_monotonic)
        current()
        root = self._open_absolute_directory(self.root)
        locks = capsules = contents = lock = target = None
        try:
            locks = self._subdir(root, 'locks'); capsules = self._subdir(root, 'capsules'); os.fsync(root)
            private_info=os.fstat(capsules)
            need(private_info.st_gid==self.owner_gid and stat.S_IMODE(private_info.st_mode)==0o700,'exact-private-capsule-namespace-required')
            try: self._write_new(locks, 'artifact-single.lock', b'', 0o600)
            except FileExistsError: pass
            os.fsync(locks)
            lock = os.open('artifact-single.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=locks)
            st = os.fstat(lock)
            need(stat.S_ISREG(st.st_mode) and st.st_uid == self.owner and st.st_nlink == 1 and st.st_size == 0 and stat.S_IMODE(st.st_mode) == 0o600, 'singleton-lock-custody-refused')
            try: fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError: raise Held('artifact-singleton-already-held') from None
            current(); self._no_uid_users(deadline_monotonic)
            entries = os.listdir(capsules); need(len(entries) <= 384, 'capsule-custody-inventory-bound-exceeded')
            reservation_ids={name[:-len('.reservation.json')] for name in entries if re.fullmatch(r'[a-f0-9]{64}\.reservation\.json',name)}
            for name in entries:
                if name.endswith('.reservation.json'):
                    old = self._read_reservation(capsules, name)
                    # No boolean shortcuts or process-absence fallback.
                    self.authority.verify_released(old, sha(old)); current()
                else: need(re.fullmatch(r'[a-f0-9]{64}\.capsule\.json', name) and name[:64] in reservation_ids, 'unknown-or-orphan-capsule-custody-entry')
            current();contents=self._content_namespace()
            content_entries=os.listdir(contents);need(len(content_entries)<=128,'retained-contents-inventory-bound-exceeded')
            need(all(re.fullmatch('[a-f0-9]{64}',name) and name in reservation_ids for name in content_entries),'unknown-or-orphan-capsule-contents')
            current()
            reservation = canonical({'schema':1,'kind':'registered-artifact-private-uid-reservation','executionId':execution_id,'bindingSha256':binding_sha256,'uid':UID,'gid':GID,'profileName':PROFILE,'profileSha256':profile_sha,'bootId':boot_id})
            self._write_new(capsules, execution_id + '.reservation.json', reservation, 0o600); os.fsync(capsules)
            current()
            os.mkdir(execution_id, 0o700, dir_fd=contents)
            target = os.open(execution_id, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=contents)
            manifest_files = {}; total = [0]
            for destination, row in sorted(profile['files'].items()):
                current()
                source_key='sourceRelative' if destination=='runtime/prelude.cjs' else 'sourcePath'
                need(type(row) is dict and set(row) == {source_key,'sha256','bytes','mode'}, 'closed-provider-file-pin-required')
                pin = {k:row[k] for k in ('sha256','bytes','mode')}
                need(pin['mode'] == (0o550 if destination in ('runtime/node','lib64/ld-linux-x86-64.so.2') else 0o440), 'fixed-provider-destination-mode-required')
                if destination == 'runtime/node': need(pin['sha256'] == NODE_SHA and pin['bytes'] == NODE_BYTES, 'pinned-node-provider-required')
                if destination=='runtime/prelude.cjs':
                    # A logical source reference keeps the profile/source digest
                    # independent of its own final source-generation directory.
                    need(row['sourceRelative']=='shell/lib/registered-artifact-prelude.cjs','fixed-accepted-source-prelude-required')
                    self._copy_relative(runtime_source_fd,target,row['sourceRelative'],destination,pin,deadline_monotonic,total)
                else:
                    source_path=row['sourcePath']
                    need(type(source_path) is str and source_path.startswith('/') and str(PurePosixPath(source_path))==source_path and '..' not in source_path.split('/'),'canonical-provider-source-required')
                    source=self._open_absolute_directory(str(PurePosixPath(source_path).parent))
                    try:self._copy_file(source,PurePosixPath(source_path).name,target,destination,pin,deadline_monotonic,total)
                    finally:os.close(source)
                manifest_files[destination]=pin
            for relative, pin in sorted(artifact_files.items()):
                current()
                need(type(pin) is dict and pin.get('mode') == 0o440, 'readonly-artifact-file-required')
                # Unlike root provider libraries, admitted artifact files are sealed
                #0440. Source mode must match before any copy.
                source_check = os.dup(artifact_fd)
                try:
                    components = path_parts(relative)
                    for component in components[:-1]:
                        child = os.open(component, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC, dir_fd=source_check)
                        try: self._directory(child)
                        except BaseException:
                            os.close(child); raise
                        os.close(source_check); source_check = child
                    need(stat.S_IMODE(os.stat(components[-1],dir_fd=source_check,follow_symlinks=False).st_mode) == 0o440, 'sealed-artifact-source-mode-required')
                finally: os.close(source_check)
                self._copy_relative(artifact_fd, target, relative, 'artifact/' + relative, pin, deadline_monotonic, total)
                manifest_files['artifact/' + relative] = pin
            generated = {'run/launch.json':canonical(launch), 'etc/passwd':b'task:x:65000:65000:task:/home/task:/nonexistent\n', 'etc/group':b'task:x:65000:\n'}
            for relative, raw in generated.items():
                current(); total[0] += len(raw); need(total[0] <= MAX_BYTES, 'capsule-total-byte-bound-exceeded')
                parts = relative.split('/'); parent = self._subdir(target, parts[0])
                try: self._write_new(parent, parts[1], raw, 0o440, GID)
                finally: os.close(parent)
                manifest_files[relative] = {'sha256':sha(raw),'bytes':len(raw),'mode':0o440}
            for directory in ('tmp','proc','dev','home'):
                fd = self._subdir(target, directory)
                try:
                    if directory == 'home':
                        sub = self._subdir(fd, 'task'); os.close(sub)
                finally: os.close(fd)
            self._seal_directories(target, deadline_monotonic);os.fsync(contents);current(); self._no_uid_users(deadline_monotonic)
            manifest = canonical({'schema':1,'kind':'registered-readonly-node-capsule','executionId':execution_id,'bindingSha256':binding_sha256,'profileSha256':profile_sha,'reservationSha256':sha(reservation),'files':manifest_files,'uid':UID,'gid':GID})
            current()
            need(len(manifest)<=65536,'capsule-manifest-metadata-bound-exceeded')
            self._write_new(capsules, execution_id + '.capsule.json', manifest, 0o600); os.fsync(capsules); current()
            result = Capsule(execution_id,binding_sha256,profile_sha,sha(reservation),sha(manifest),target,lock,not self.fixture)
            target = lock = None
            return result
        finally:
            for fd in (target,lock,contents,capsules,locks,root):
                if fd is not None: os.close(fd)
