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

# Synthetic sandbox account. TASK_HOME is relative to the capsule root.
TASK_HOME="home/task"
TASK_PASSWD=b"task:x:65000:65000:task:/"+TASK_HOME.encode()+b":/nonexistent\n"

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

def _validate_uid_delegation(nss_raw, uid_raw, gid_raw, reserved_uid):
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
            need(not start <= reserved_uid < start+count, 'reserved-private-id-is-delegated')
    return sha(canonical({'nsswitchSha256':sha(nss_raw),'subuidSha256':sha(uid_raw),'subgidSha256':sha(gid_raw)}))


def validate_private_uid_delegation(nss_raw, uid_raw, gid_raw):
    # The public Node profile remains fixed at its distinct private UID.
    return _validate_uid_delegation(nss_raw, uid_raw, gid_raw, UID)


def _verify_uid_delegation(reserved_uid, *, deadline_monotonic):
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
        budget();digest=_validate_uid_delegation(*result, reserved_uid);budget();return digest
    finally:os.close(etc)


def verify_private_uid_delegation(*, deadline_monotonic):
    return _verify_uid_delegation(UID, deadline_monotonic=deadline_monotonic)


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

class PrivateRecordRetirementError(Held):
    def __init__(self, errors):
        self.errors = tuple(errors)
        super().__init__('original private record retirement remains uncertain')


class RetainedPrivateRecord:
    """Retain the actual create allocation; no equal-byte publication adoption.

    This is a storage resource, not principal, process or release authority.
    The caller registers this object before asking the existing writer to open.
    """
    def __init__(self):
        import threading
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.fd = self.initial = self.capture = None
        self.parent = self.name = self.raw = None
        self.closed = False;self.error = None
        self._allocation_attempted = False

    def original(self):
        import threading
        need(self._pid == os.getpid() and self._thread is threading.current_thread(), 'original private writer required')

    def allocate(self, parent, name, raw):
        # Reject before allocation. The holder itself opens and immediately
        # retains its result; there is no caller-to-holder raw-FD transfer gap.
        self.original()
        need(not self._allocation_attempted and not self.closed and self.error is None and
             self.fd is self.initial is self.capture is self.parent is self.name is self.raw is None,
             'original fresh private allocation required')
        self._allocation_attempted = True
        self.parent,self.name,self.raw = parent,name,raw
        self.fd = os.open(name,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                          0o600,dir_fd=parent)
        self.initial = stamp(os.fstat(self.fd))[:2]

    def seal(self):
        self.original();need(self.fd is not None and self.initial is not None and not self.closed,
                             'original private allocation required')
        self.capture = stamp(os.fstat(self.fd))
        need(self.capture[:2] == self.initial,'private allocation identity changed')
        self.current()

    def current(self):
        self.original();need(not self.closed and self.fd is not None and self.capture is not None,
                             'original published private record required')
        need(stamp(os.fstat(self.fd)) == self.capture ==
             stamp(os.stat(self.name,dir_fd=self.parent,follow_symlinks=False))
             and os.pread(self.fd,len(self.raw)+1,0) == self.raw,'original private publication replaced')

    def close(self):
        self.original()
        if self.closed:
            if self.error is not None: raise self.error
            return
        self.closed = True;fd,self.fd = self.fd,None
        if fd is not None:
            try:
                # No initial pin means a fresh, unexported allocation whose
                # first fstat failed; no close/transfer has occurred yet.
                if self.initial is not None:
                    need(stamp(os.fstat(fd))[:2] == self.initial,'private writer descriptor recycled')
                os.close(fd)
            except BaseException as error:
                self.error = PrivateRecordRetirementError((error,))
                raise self.error from error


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
                previous, fd = fd, nxt
                # Consume the old slot before close: a lost Linux close ACK
                # must not cause its retry or strand the newly opened child.
                os.close(previous)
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

    def _write_new(self, parent, name, raw, mode, gid=None, *, retained=None):
        need(retained is None or type(retained) is RetainedPrivateRecord, 'original private record holder required')
        if retained is None:
            fd = os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=parent)
        else:
            retained.allocate(parent,name,raw)
            fd = retained.fd
        try:
            if not self.fixture: os.fchown(fd, 0, 0 if gid is None else gid)
            view = memoryview(raw)
            while view:
                n = os.write(fd, view); need(n > 0, 'capsule-write-unconfirmed'); view = view[n:]
            os.fchmod(fd, mode); os.fsync(fd)
            if retained is not None: retained.seal()
        finally:
            # The default Node producer's write/close contract is unchanged.
            # A retained writer owns this SAME allocation, including failure.
            if retained is None: os.close(fd)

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
        generated_plan={'run/launch.json':launch_raw,'etc/passwd':TASK_PASSWD,'etc/group':b'task:x:65000:\n'}
        planned_files.update({relative:{'sha256':sha(raw),'bytes':len(raw),'mode':0o440} for relative,raw in generated_plan.items()})
        planned_manifest={'schema':1,'kind':'registered-readonly-node-capsule','executionId':execution_id,'bindingSha256':binding_sha256,'profileSha256':profile_sha,'reservationSha256':'0'*64,'files':planned_files,'uid':UID,'gid':GID}
        need(len(canonical(planned_manifest))<=65536,'capsule-manifest-metadata-bound-exceeded')
        planned_dirs={'dev','proc','tmp','home',TASK_HOME}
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
            generated = {'run/launch.json':canonical(launch), 'etc/passwd':TASK_PASSWD, 'etc/group':b'task:x:65000:\n'}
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


class CodexReservationError(Held):
    def __init__(self, errors, reservation=None):
        self.errors = tuple(errors)
        self.reservation = reservation
        super().__init__('Codex principal reservation remains unresolved')


class CodexPrincipalStore:
    """Distinct, non-enabling Codex branch of the existing root record owner.

    No new state home, Node profile widening, release or metadata adoption.
    from_entry derives the principal and target from the actual broker. The
    original preparer is NOT a PID1 keeper, and no production caller is wired.
    A durable unresolved record fences this branch after lock/owner loss.
    """
    _directory = RootCapsuleStore._directory
    _open_absolute_directory = RootCapsuleStore._open_absolute_directory
    _write_new = RootCapsuleStore._write_new

    def __init__(self):
        raise Held('use the original authenticated entry preparation')

    @classmethod
    def from_entry(cls, broker, relative, admission, deadline):
        need(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0), 'actual host root required')
        context = CodexPrincipalContext(broker, relative, admission, deadline)
        result = object.__new__(cls)
        result._initialise(broker, ROOT, False)
        result._context = result._owned_context = context
        try:
            result._binding = context.current()
            expected = context.source/'shell/lib/registered-artifact-capsule.py'
            need(broker.Path(__file__) == expected and broker.digest(broker.immutable(expected)) ==
                 broker.source_files(context.source)['shell/lib/registered-artifact-capsule.py'],
                 'accepted Codex record owner code required')
            # Provision only the existing root owner's namespace, not an
            # alternate path, home or user-chosen storage root.
            broker.ensure_dir(broker.Path(ROOT), mode=0o700)
            return result
        except BaseException as error:
            try: context.close()
            except BaseException as cleanup: raise CodexReservationError((error, cleanup)) from cleanup
            raise

    @classmethod
    def for_tests(cls, root, broker, binding):
        """Ordinary-UID private-file/flock fixture, never native authority."""
        need(type(root) is str and root.startswith('/tmp/'), 'explicit temporary fixture required')
        result = object.__new__(cls)
        result._initialise(broker, root, True)
        result._binding = json.loads(canonical(binding))
        result._fixture_current = True
        return result

    @classmethod
    def for_keeper(cls, invocation):
        context = CodexKeeperContext(invocation)
        result = object.__new__(cls)
        result._initialise(context.b, ROOT, False)
        result._context = result._owned_context = context
        try:
            result._binding = context.current()
            expected = context.source/'shell/lib/registered-artifact-capsule.py'
            need(context.b.Path(__file__) == expected and context.b.digest(context.b.immutable(expected)) ==
                 context.b.source_files(context.source)['shell/lib/registered-artifact-capsule.py'],
                 'accepted keeper record owner code required')
            context.b.ensure_dir(context.b.Path(ROOT),mode=0o700)
            return result
        except BaseException:
            context.close()
            raise

    def _initialise(self, broker, root, fixture):
        import threading
        self._broker, self.root, self.fixture = broker, root, fixture
        self.owner = os.getuid() if fixture else 0
        self.owner_gid = os.getgid() if fixture else 0
        self._owner_pid, self._owner_thread = os.getpid(), threading.current_thread()
        self._context = self._reservation = None
        self._owned_context = self._owned_reservation = None
        self._ownership_error = None
        self._attempted = self._closed = False
        self._context_close_attempted = False
        self._context_retirement_error = None

    def _original(self):
        import threading
        if os.getpid() != self._owner_pid or threading.current_thread() is not self._owner_thread:
            raise CodexReservationError((Held('original Codex reservation preparer required'),), self._owned_reservation)

    def _observe_ownership(self):
        if (self._context is not self._owned_context or self._reservation is not self._owned_reservation):
            if self._ownership_error is None:
                self._ownership_error = CodexReservationError(
                    (Held('original store owner slot changed; foreign resource retained'),),self._owned_reservation)

    def require_eligible(self):
        self._original();self._observe_ownership()
        if self._ownership_error is not None:raise self._ownership_error
        if type(self._owned_context) is CodexKeeperContext:self._owned_context.require_eligible()

    def _current(self):
        self.require_eligible()
        need(not self._closed, 'Codex reservation store closed')
        if self.fixture:
            need(self._fixture_current, 'fixture context drift')
            value = self._binding
        else:
            need(type(self._owned_context) in {CodexPrincipalContext,CodexKeeperContext}, 'original Codex context required')
            value = self._owned_context.current()
            need(value == self._binding, 'Codex reservation entry binding changed')
        need(value['role'] == 'codex' and type(value['uid']) is int and 10000 <= value['uid'] <= 60000
             and value['gid'] == value['uid'] and type(value['deadlineMonotonicUSec']) is int
             and time.monotonic()*1000000 < value['deadlineMonotonicUSec'], 'Codex reservation budget/principal differs')
        return value

    def _no_peers(self):
        if self.fixture: return
        binding = self._current()
        uid = binding['uid']
        _verify_uid_delegation(uid, deadline_monotonic=binding['deadlineMonotonicUSec']/1000000)
        # Conservative root observation only. A census does not own any PID
        # and is never used for signaling, wait, recovery or reservation release.
        proc = os.open('/proc', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            self._broker.WorkProcessHandle._filesystem(proc, 0x9fa0)
            entries = os.listdir(proc);need(len(entries) <= 32768, 'bounded process inventory required')
            for name in entries:
                need(time.monotonic()*1000000 < binding['deadlineMonotonicUSec'], 'Codex census budget exhausted')
                if not name.isascii() or not name.isdecimal(): continue
                task = None
                try:
                    task = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=proc)
                    raw = self._broker.WorkProcessHandle._read_file(task, 'status', 65536)
                except (FileNotFoundError, ProcessLookupError): continue
                finally:
                    if task is not None: os.close(task)
                fields = {}
                for line in raw.splitlines():
                    key, sep, value = line.partition(b':')
                    if key not in {b'Uid', b'Gid', b'Groups'}: continue
                    columns = value.split()
                    need(sep and key not in fields and (len(columns) <= 4096 if key == b'Groups' else len(columns) == 4)
                         and all(v.isdigit() for v in columns), 'complete process credentials required')
                    fields[key] = [int(v) for v in columns]
                need(set(fields) == {b'Uid', b'Gid', b'Groups'} and all(uid not in v for v in fields.values()),
                     'unowned configured Codex principal peer exists')
            self._current()
        finally: os.close(proc)

    def reserve(self):
        self.require_eligible()
        if self._attempted:
            raise CodexReservationError((Held('Codex reservation attempt already consumed'),), self._reservation)
        self._attempted = True
        # The store retains the same partial object before any open/publication.
        held = object.__new__(CodexPrincipalReservation)
        self._owned_reservation = held  # Retain before constructor or I/O.
        try:
            CodexPrincipalReservation.__init__(held,self)
            self._reservation = held
            held._reserve()
            return held
        except BaseException as error:
            raise CodexReservationError((error,), held) from error

    def close(self):
        self._original()
        self._observe_ownership()
        # Context retirement is consumed once. Repeating the public wrapper
        # must preserve that original uncertainty before any further teardown.
        if self._context_retirement_error is not None: raise self._context_retirement_error
        if self._owned_reservation is not None: self._owned_reservation._close()
        self._closed = True
        if self._owned_context is not None and not self._context_close_attempted:
            self._context_close_attempted = True
            try: self._owned_context.close()
            except BaseException as error:
                self._context_retirement_error = error
                raise
        if self._owned_reservation is not None:self._owned_reservation.require_eligible()
        if self._ownership_error is not None:raise self._ownership_error


class CodexPrincipalReservation:
    """Original unresolved reservation; inert child only, no release API.

    The file is create-only and never deleted here, including after proved
    inert-child wait. Descriptor close, policy drift, process death or an
    unlocked mutex cannot turn this record into permission to reuse a UID.
    """
    def __init__(self, store):
        need(type(store) is CodexPrincipalStore and store._attempted and store._reservation is None
             and store._owned_reservation is self,
             'original store construction required')
        self._owned_store = store
        self._store = store  # Logical alias, never a cleanup dispatch target.
        self._parent_error = None
        self.production = not store.fixture
        self.child = None
        self._owned_child = None
        self._child_association_error = None
        self._root = self._lock = self._record = None
        self._identities = {}
        self._child_attempted = self._durable = self._retired = False
        self._retirement_error = None
        self._child_retirement_error = None
        self._construction_cleanup_errors = []
        self._child_wait_complete = False
        self.record_name = self.lock_name = None
        self.record_raw = b''
        self.record_sha256 = None

    def _parent(self):
        parent = self._owned_store
        parent._original()  # Actual original creator guard remains mandatory.
        if self._store is not parent and self._parent_error is None:
            self._parent_error = CodexReservationError(
                (Held('original reservation parent changed; foreign parent retained'),),self)
        return parent

    def require_eligible(self):
        parent = self._parent()
        if self._parent_error is not None:raise self._parent_error
        parent.require_eligible()

    @staticmethod
    def _identity(fd):
        info = os.fstat(fd)
        return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink

    def _own(self, name, fd):
        setattr(self, name, fd)
        try: self._identities[name] = self._identity(fd)
        except BaseException as error:
            # This is the new, unexported os.open result, before any close
            # attempt or child construction. Its first metadata read cannot
            # transfer ownership away. Consume this allocation before its
            # single construction-cleanup close, even if fstat failed.
            setattr(self, name, None)
            try: os.close(fd)
            except BaseException as cleanup:
                self._construction_cleanup_errors.append(cleanup)
                raise CodexReservationError((error, cleanup), self) from cleanup
            raise
        return fd

    def _private_file(self, fd):
        info = os.fstat(fd)
        need(stat.S_ISREG(info.st_mode) and info.st_uid == self._owned_store.owner
             and info.st_gid == self._owned_store.owner_gid and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o600, 'private original Codex record required')
        return info

    def _reserve(self):
        self.require_eligible()
        binding = self._owned_store._current()
        uid = binding['uid']
        self.record_name = 'codex-principal-' + str(uid) + '.reservation.json'
        self.lock_name = 'codex-principal-' + str(uid) + '.lock'
        self._own('_root', self._owned_store._open_absolute_directory(self._owned_store.root))
        info = os.fstat(self._root)
        need(info.st_gid == self._owned_store.owner_gid and stat.S_IMODE(info.st_mode) == 0o700,
             'private lifecycle storage required')
        flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try: lock = os.open(self.lock_name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self._root)
        except FileExistsError: lock = os.open(self.lock_name, flags, dir_fd=self._root)
        self._own('_lock', lock);self._private_file(lock)
        need(os.fstat(lock).st_size == 0, 'empty original mutex required')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.fsync(lock);os.fsync(self._root)
        self._owned_store._no_peers()
        self.record_raw = canonical({'schema': 1, 'kind': 'codex-principal-reservation',
            'binding': binding, 'launchAuthority': False, 'phase': 'unresolved',
            'production': self.production})
        self.record_sha256 = sha(self.record_raw)
        self._own('_record', os.open(self.record_name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self._root))
        self._private_file(self._record)
        view = memoryview(self.record_raw)
        while view:
            self._owned_store._current();written = os.write(self._record, view)
            need(written > 0, 'Codex reservation write unconfirmed');view = view[written:]
        os.fsync(self._record);os.fsync(self._root)
        self._record_stamp = stamp(os.fstat(self._record))
        self._durable = True
        self.current()

    def current(self):
        try:
            self.require_eligible()
            self._owned_store._current()
            need(self._durable and not self._retired, 'original durable Codex reservation required')
            need(self._identity(self._root) == self._identities['_root'], 'original lifecycle descriptor differs')
            check = self._owned_store._open_absolute_directory(self._owned_store.root)
            try: need(self._identity(check) == self._identities['_root'], 'lifecycle directory replaced')
            finally: os.close(check)
            for slot, name in (('_lock', self.lock_name), ('_record', self.record_name)):
                fd = getattr(self, slot)
                need(fd is not None and self._identity(fd) == self._identities[slot], 'original descriptor differs')
                info = self._private_file(fd)
                named = os.stat(name, dir_fd=self._root, follow_symlinks=False)
                need(stamp(info) == stamp(named), 'Codex record or mutex replaced')
            need(stamp(os.fstat(self._record)) == self._record_stamp
                 and os.pread(self._record, len(self.record_raw)+1, 0) == self.record_raw,
                 'Codex original reservation changed')
            return self.record_sha256
        except CodexReservationError: raise
        except BaseException as error: raise CodexReservationError((error,), self) from error

    def construct_inert_child(self, *, reaper=None):
        try:
            self.current()
            need(not self._child_attempted, 'original Codex inert-child attempt consumed')
            self._child_attempted = True
            self._owned_store._no_peers()
            binding = self._owned_store._current()
            child_type = self._owned_store._broker.WorkBlockedChild
            child = object.__new__(child_type)
            self.child = child  # Retain BEFORE the original constructor can fork.
            self._owned_child = child
            if not self._owned_store.fixture and type(self._owned_store._context) is CodexKeeperContext:
                invocation = self._owned_store._context.invocation
                need(type(reaper) is invocation.api.k.CodexChildReaper and
                     reaper is invocation.owner.child_reaper and reaper.owner is invocation.owner,
                     'original keeper reaper required before configured-principal fork')
            if reaper is not None:
                if self._owned_store.fixture:
                    need(not reaper.production and reaper.b is self._owned_store._broker,'explicit fixture reaper required')
                reaper.retain_before_fork(self,child)
            # The census is observation, not custody of our record namespace.
            # Recheck original canonical record/lock/parent after that I/O and
            # before the first possible fork in the existing constructor.
            self.current()
            child_type.__init__(child, binding['uid'], binding['gid'], binding['deadlineMonotonicUSec']/1000000)
            self.current()
            return child
        except BaseException as error: raise CodexReservationError((error,), self) from error

    def close_child(self):
        self._close_child()
        if self._parent_error is not None:raise self._parent_error

    def _close_child(self):
        self._parent()
        child = self._owned_child
        if self.child is not child and self._child_association_error is None:
            self._child_association_error = Held('original child slot changed; foreign child retained')
        if self._retired:
            if self._retirement_error is not None: raise self._retirement_error
            if self._child_retirement_error is not None:raise self._child_retirement_error
            if self._child_association_error is not None:
                self._child_retirement_error = CodexReservationError((self._child_association_error,),self)
                raise self._child_retirement_error
            return
        if self._child_retirement_error is not None: raise self._child_retirement_error
        if self._child_wait_complete:
            if self._child_association_error is not None:raise CodexReservationError((self._child_association_error,),self)
            return
        errors = []
        # Cleanup does not consult current source/admission or expiry. Only
        # this retained original child is touched. Unknown wait keeps the lock.
        if child is not None and hasattr(child, 'pid'):
            try: child.close()
            except BaseException as error: errors.append(error)
            if errors and getattr(child, 'cleanup_done', False):
                # A reaped child's observer-close failure is still uncertain
                # retirement. Keep the reservation lock and sticky failure;
                # retrying child.close's cleanup_done fast path cannot erase it.
                self._child_retirement_error = CodexReservationError(errors, self)
                raise self._child_retirement_error
            if not getattr(child, 'cleanup_done', False):
                raise CodexReservationError(errors or (Held('original child cleanup unknown'),), self)
        self._child_wait_complete = True
        if self._child_association_error is not None:
            self._child_retirement_error = CodexReservationError((self._child_association_error,),self)
            raise self._child_retirement_error

    def close(self):
        self._close()
        if self._parent_error is not None:raise self._parent_error

    def _close(self):
        self._parent()
        self._close_child()
        if self._retired:
            if self._retirement_error is not None:raise self._retirement_error
            return
        errors = list(self._construction_cleanup_errors)
        for slot in ('_record', '_lock', '_root'):
            fd = getattr(self, slot);setattr(self, slot, None)
            if fd is None: continue
            try:
                need(slot in self._identities and self._identity(fd)[:2] == self._identities[slot][:2],
                     'original Codex descriptor recycled; retained foreign descriptor')
                os.close(fd)
            except BaseException as error: errors.append(error)
        self._retired = True
        if errors:
            self._retirement_error = CodexReservationError(errors, self)
            raise self._retirement_error


class CodexKeeperContext:
    """Borrow the genuine original PID1 invocation; never relabel an entry.

    The invocation owns the process/scope/target observers until worker cleanup
    finishes. This context's close retires no borrowed descriptor or child.
    """
    def __init__(self, invocation):
        need(os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0), 'actual root keeper context required')
        api = invocation.api
        need(type(invocation) is api.worker_module.CodexKeeperInvocation and
             api.c.CodexKeeperContext is CodexKeeperContext and invocation._sealed,
             'concrete original keeper invocation required')
        self._owned_invocation,self._owned_owner = invocation,invocation.owner
        self.invocation,self.b = invocation,api.b
        self.source,self.policy = invocation.source,invocation.policy
        self._pid,self.closed = os.getpid(),False
        self._association_error = None
        self.current()

    def require_eligible(self):
        need(type(self) is CodexKeeperContext and self._pid == os.getpid(),
             'original keeper context required')
        try:
            need(self.invocation is self._owned_invocation
                 and self._owned_invocation.owner is self._owned_owner
                 and self._owned_owner.invocation is self._owned_invocation,
                 'original borrowed keeper association changed')
        except BaseException as error:
            if self._association_error is None:self._association_error = CodexReservationError((error,),None)
        if self._association_error is not None:raise self._association_error

    def current(self):
        self.require_eligible();need(not self.closed,'original keeper context closed')
        return self._owned_invocation.binding()

    def close(self):
        need(self._pid == os.getpid(),'original keeper context required for close')
        try:self.require_eligible()
        finally:self.closed = True


class CodexPrincipalContext:
    """Original root entry preparation, never a keeper or launch capability.

    This finite context is not wired into enter. It authenticates the existing
    principal/admission for a non-enabling reservation and inert-child fixture
    branch. Payload scope, surviving manager and provider/state profiles remain
    required before any production Codex execution can consume a reservation.
    """

    def __init__(self, broker, relative, admission, deadline):
        need(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0), 'actual root entry preparation required')
        self.b = broker
        self.b.require(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0))
        self.b.require(type(deadline) in {int, float} and time.monotonic() < deadline <= time.monotonic() + 3600)
        self.b.require(self.b.signal.getsignal(self.b.signal.SIGCHLD) == self.b.signal.SIG_DFL and len(os.listdir('/proc/self/task')) == 1)
        self.actor = None
        self.fd = None
        self.closed = False
        self.close_error = None
        self.owner_pid = os.getpid()
        self.deadline = deadline
        try:
            self.namespace = self.b.native_review_namespace()
            self.policy, self.source = self.b.load()
            self.b.require('SUDO_UID' not in os.environ or os.environ['SUDO_UID'] == str(self.policy['operatorUid']))
            # guard()/transport_policy() choose the accepted public broker for
            # operator entry. Generation-specific argv belongs to PID1 workers.
            engine = str(self.b.BROKER)
            self.b.require(self.b.sys.argv == [engine, 'enter', 'codex', relative, '--review-admission', admission], 'exact original Codex entry preparation required')
            self.policy_raw = self.b.work_execution_read(self.b.POLICY, limit=65536, mode=420)
            self.b.require(json.loads(self.policy_raw, object_pairs_hook=self.b.unique_object)['policy'] == self.policy)
            self.uid = self.policy['agents']['codex']['uid']
            self.b.account('codex', self.uid)
            self.relative, self.admission = (relative, admission)
            self.admission_binding = {}
            self.target = self.b.entry_checkout('codex', relative, self.policy, admission, binding=self.admission_binding)
            self.fd = self.b.review_open_directory(self.target, self.uid)
            self.target_identity = (os.fstat(self.fd).st_dev, os.fstat(self.fd).st_ino)
            self.actor = self.b.WorkProcessHandle(self.owner_pid, deadline=deadline)
            self.birth = self.actor.observe()
            self.b.require(self.birth[0] == 0)
            self.boot = self.b.work_execution_boot()
            self.current()
        except BaseException as error:
            try:
                self.close()
            except BaseException as cleanup:
                raise self.b.WorkResourceError((error, cleanup)) from cleanup
            raise

    def current(self):
        self.b.require(type(self) is CodexPrincipalContext and (not self.closed) and (self.owner_pid == os.getpid()) and (os.getresuid() == (0, 0, 0)) and (os.getresgid() == (0, 0, 0)) and (time.monotonic() < self.deadline))
        self.b.require(self.b.native_review_namespace() == self.namespace and self.b.work_execution_boot() == self.boot and (self.actor.observe() == self.birth), 'original Codex preparation changed')
        self.b.require(not self.b.UPGRADE.exists() and self.b.work_execution_read(self.b.POLICY, limit=65536, mode=420) == self.policy_raw, 'Codex reservation source/policy changed')
        self.b.account('codex', self.uid)
        binding = {}
        target = self.b.entry_checkout('codex', self.relative, self.policy, self.admission, binding=binding)
        self.b.require(target == self.target and binding == self.admission_binding)
        info = os.stat(target, follow_symlinks=False)
        held = os.fstat(self.fd)
        self.b.require(stat.S_ISDIR(info.st_mode) and info.st_uid == held.st_uid == self.uid and ((info.st_dev, info.st_ino) == (held.st_dev, held.st_ino) == self.target_identity), 'original Codex reservation target changed')
        return {'schema': 1, 'role': 'codex', 'uid': self.uid, 'gid': self.uid, 'runtimeSourceSha256': self.policy['sourceSha256'], 'policySha256': hashlib.sha256(self.policy_raw).hexdigest(), 'admissionSha256': self.admission, 'target': {'device': held.st_dev, 'inode': held.st_ino}, 'bootId': self.boot, 'preparerPid': self.owner_pid, 'preparerBirth': self.birth[1], 'deadlineMonotonicUSec': int(self.deadline * 1000000)}

    def close(self):
        self.b.require(self.owner_pid == os.getpid(), 'original Codex preparer required for close')
        if self.closed:
            if self.close_error is not None:
                raise self.close_error
            return
        self.closed = True
        errors = []
        actor, self.actor = (self.actor, None)
        if actor is not None:
            try:
                actor.close()
            except BaseException as error:
                errors.append(error)
        try:
            self.b.work_close_descriptors(self, ('fd',))
        except BaseException as error:
            errors.append(error)
        if errors:
            self.close_error = self.b.WorkResourceError(errors)
            raise self.close_error from errors[-1]
