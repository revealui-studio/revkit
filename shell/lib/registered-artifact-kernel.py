"""Unwired production bwrap/Node original-handle adapter. No CLI or auto launch.

Only an actual original root worker, an owner-minted ChildGrant, root-custodied
capsule+reservation and a concrete RootAuthority may reach the fork path. Tests
exercise parsers/FD checks with explicit fakes and the ordinary Node preload;
they never execute this bwrap/root/UID path. Host acceptance remains unverified.
"""
from __future__ import annotations
from abc import ABC,abstractmethod
from dataclasses import asdict
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import select
import signal
import stat
import sys
import time

ROOT='/etc/revealfleet/agents/work-executions'
CONTENTS='/usr/local/lib/revkit/work-capsules'
PROFILE='registered-readonly-node-v1'
UID=GID=65000
BWRAP='/usr/bin/bwrap'
BWRAP_SHA='e318903862396f96de3df57264e0158682b952fd3fb53ac23d876413e7b30f71'
NODE_SHA='7fde7b8afa198da66257f42ee2001d874c7355631e6d1579a5fb5ef1f246df4c'
NAMESPACES=('cgroup','ipc','mnt','net','pid','user','uts')
READY=b'REVEALFLEET_ARTIFACT_READY '
ACK=b'REVEALFLEET_ARTIFACT_ACK '
MAX_CAPSULE_BYTES=256*1024*1024
MAX_CONTROL=2048
DEVICES=('null','zero','full','random','urandom','tty')


class Held(RuntimeError):pass


def need(ok,why):
    if not ok:raise Held(why)


def canonical(value):
    return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode()


def sha(raw):return hashlib.sha256(raw).hexdigest()


def hex64(value):return type(value) is str and re.fullmatch('[a-f0-9]{64}',value) is not None


def inode(s):return {'device':s.st_dev,'inode':s.st_ino}


def stamp(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def parse(raw,*,canonical_required=False):
    def pairs(items):
        value={}
        for key,item in items:
            need(key not in value,'duplicate control/metadata key');value[key]=item
        return value
    def invalid(value):raise Held('nonfinite metadata')
    try:value=json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
    except (UnicodeError,json.JSONDecodeError):raise Held('invalid bounded metadata') from None
    need(type(value) is dict and (not canonical_required or canonical(value)==raw),'metadata object/canonical bytes required')
    return value


def root_directory(path):
    fds=[]
    try:
        fds.append(os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC))
        for part in path.strip('/').split('/'):
            need(part not in ('','.','..'),'fixed root directory required')
            fds.append(os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fds[-1]))
        for fd in fds:
            info=os.fstat(fd)
            need(stat.S_ISDIR(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022,
                 'actual host-root directory custody required')
        return fds
    except BaseException:
        for fd in reversed(fds):os.close(fd)
        raise


def regular_at(parent,name,*,mode,uid=0,gid=0,maximum=65536):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=parent)
    try:
        before=os.fstat(fd)
        need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==uid
             and before.st_gid==gid and stat.S_IMODE(before.st_mode)==mode and 0<=before.st_size<=maximum,
             'actual regular-file custody/bound differs')
        raw=os.pread(fd,before.st_size+1,0)
        need(len(raw)==before.st_size and stamp(before)==stamp(os.fstat(fd))==
             stamp(os.stat(name,dir_fd=parent,follow_symlinks=False)),'fixed metadata changed')
        return fd,raw,stamp(before)
    except BaseException:os.close(fd);raise


def root_actor(binding,broker):
    need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0) and 'SUDO_UID' not in os.environ,
         'actual original root worker required')
    need(os.getpid()==binding.execution.worker.pid and len(os.listdir('/proc/self/task'))==1
         and signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL,'single original root worker required')
    for name in ('uid_map','gid_map'):
        with open('/proc/self/'+name,'rb') as f:need(f.read(4097).split()==[b'0',b'0',b'4294967295'],
                                                     'initial host user mapping required')
    for name in NAMESPACES:
        need(inode(os.stat('/proc/self/ns/'+name))==inode(os.stat('/proc/1/ns/'+name)),
             'initial host namespaces required')
    need(broker.work_execution_boot()==binding.execution.worker.boot_id,'original host boot changed')
    with open('/proc/self/status','rb') as f:
        raw=f.read(65537)
    masks=re.findall(rb'^CapEff:\s+([a-fA-F0-9]+)\s*$',raw,re.M)
    required=sum(1<<bit for bit in (6,7,8,19))  # SETGID, SETUID, SETPCAP, SYS_PTRACE.
    need(len(raw)<=65536 and len(masks)==1 and int(masks[0],16)&required==required,
         'actual root credential-transition/observation capabilities required')
    engine='/usr/local/lib/revkit/agent-runtime/'+binding.execution.runtime_source_sha256+'/shell/lib/agent-runtime.py'
    need(sys.argv==[engine,'work-execution-worker',binding.execution.execution_id,binding.execution.submission_nonce],
         'exact immutable original worker argv required')


class RootAuthority(ABC):
    """Required original broker-owned context; no bool/JSON or default adapter.

    Recheck current source/admission/task/manager/cgroup/original clocks and the
    independently approved provider-template pins. UID reservation provenance
    must include exclusive range/no peers/no delegated subuid/subgid/NSS source
    checks and the same held singleton lock, not merely passwd absence.
    """
    @abstractmethod
    def current(self,binding,capsule_manifest_sha256,reservation_sha256):raise NotImplementedError


class RootCapsule:
    """Independent actual-FD verification of a producer's held root capsule."""
    def __init__(self,binding,capsule,capsule_api,authority,deadline):
        need(type(capsule) is capsule_api.Capsule and capsule.production is True,
             'actual root capsule producer object required')
        need(isinstance(authority,RootAuthority),'concrete root authority required')
        self.binding,self.capsule,self.authority,self.deadline=binding,capsule,authority,deadline
        self.records=[];self.files=[];self.root=None;self.closed=False
        self._content_parents=[]
        self._parents=root_directory(ROOT)
        try:
            capsules=os.open('capsules',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self._parents[-1])
            self._parents.append(capsules)
            info=os.fstat(capsules)
            need(info.st_uid==0 and info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700,'private root capsule namespace required')
            identifier=binding.execution.execution_id
            for suffix in ('.reservation.json','.capsule.json'):
                fd,raw,capture=regular_at(capsules,identifier+suffix,mode=0o600,maximum=65536)
                self.records.append((fd,raw,capture,identifier+suffix))
            reservation=parse(self.records[0][1],canonical_required=True)
            manifest=parse(self.records[1][1],canonical_required=True)
            expected={'schema':1,'kind':'registered-artifact-private-uid-reservation','executionId':identifier,
                'bindingSha256':binding.sha256,'uid':UID,'gid':GID,'profileName':PROFILE,
                'profileSha256':binding.confinement_profile_sha256,'bootId':binding.execution.worker.boot_id}
            need(canonical(reservation)==canonical(expected),'actual root reservation binding differs')
            need(set(manifest)=={'schema','kind','executionId','bindingSha256','profileSha256',
                'reservationSha256','files','uid','gid'} and type(manifest['schema']) is int and manifest['schema']==1
                and manifest['kind']=='registered-readonly-node-capsule' and manifest['executionId']==identifier
                and manifest['bindingSha256']==binding.sha256 and manifest['profileSha256']==binding.confinement_profile_sha256
                and type(manifest['uid']) is int and manifest['uid']==UID and type(manifest['gid']) is int and manifest['gid']==GID
                and manifest['reservationSha256']==sha(self.records[0][1]),'actual capsule manifest binding differs')
            self.manifest,self.reservation=manifest,reservation
            self.manifest_sha256,self.reservation_sha256=sha(self.records[1][1]),sha(self.records[0][1])
            need((capsule.execution_id,capsule.binding_sha256,capsule.profile_sha256,capsule.reservation_sha256,capsule.manifest_sha256)==
                (identifier,binding.sha256,binding.confinement_profile_sha256,self.reservation_sha256,self.manifest_sha256),
                'held producer capsule differs from actual root records')
            # Secret-free derivative bytes use a NEW search-only root parent.
            # --ro-bind-fd may resolve/reopen its source pathname as UID65000;
            # authority records above remain under the unchanged root0700 tree.
            self._content_parents=root_directory(CONTENTS)
            contents=os.fstat(self._content_parents[-1])
            need(contents.st_uid==contents.st_gid==0 and stat.S_IMODE(contents.st_mode)==0o711,
                 'fixed search-only derivative contents parent required')
            named=os.stat(identifier,dir_fd=self._content_parents[-1],follow_symlinks=False)
            self.root=os.dup(capsule.root_fd)
            need(stamp(named)==stamp(os.fstat(self.root)) and named.st_uid==0 and named.st_gid==GID
                 and stat.S_ISDIR(named.st_mode) and stat.S_IMODE(named.st_mode)==0o550,'held capsule root differs')
            self.root_capture=stamp(named)
            self._verify_tree()
            locks=root_directory(ROOT+'/locks')
            try:
                lock=os.stat('artifact-single.lock',dir_fd=locks[-1],follow_symlinks=False)
                need(stamp(lock)==stamp(os.fstat(capsule.lock_fd)) and lock.st_uid==lock.st_gid==0
                     and stat.S_ISREG(lock.st_mode) and stat.S_IMODE(lock.st_mode)==0o600
                     and lock.st_nlink==1 and lock.st_size==0,'actual singleton lock FD required')
                fcntl.flock(capsule.lock_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:
                for fd in reversed(locks):os.close(fd)
            self.current()
        except BaseException:self.close();raise

    def _verify_tree(self):
        manifest=self.manifest['files'];need(type(manifest) is dict and 0<len(manifest)<=256,'first-profile capsule entry bound')
        for name,entry in manifest.items():
            need(type(name) is str and 0<len(name)<=1024 and all(re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.+-]*',s)
                 and s not in ('.','..') for s in name.split('/')),'capsule relative path refused')
            need(type(entry) is dict and set(entry)=={'sha256','bytes','mode'} and hex64(entry['sha256'])
                 and type(entry['bytes']) is int and 0<=entry['bytes']<=MAX_CAPSULE_BYTES
                 and type(entry['mode']) is int and entry['mode'] in (0o440,0o550),'capsule file pin refused')
        need(sum(entry['bytes'] for entry in manifest.values())<=MAX_CAPSULE_BYTES,'capsule byte bound')
        need(manifest.get('runtime/node',{}).get('sha256')==NODE_SHA
             and manifest['runtime/node']['mode']==0o550
             and manifest.get('lib64/ld-linux-x86-64.so.2',{}).get('mode')==0o550,
             'reviewed Node/interpreter executable required')
        expected_dirs={'dev','proc','tmp','home','home/task'}
        for name in manifest:
            parts=name.split('/')
            expected_dirs.update('/'.join(parts[:i]) for i in range(1,len(parts)))
        seen=set();count=0
        def walk(fd,prefix):
            nonlocal count
            with os.scandir(fd) as listing:
                names=[entry.name for entry in listing]
            for name in names:
                count+=1;need(count<=512 and time.monotonic()<self.deadline,'capsule verification bound/deadline')
                relative=prefix+name;info=os.stat(name,dir_fd=fd,follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode):
                    need(relative in expected_dirs and info.st_uid==0 and info.st_gid==GID
                         and stat.S_IMODE(info.st_mode)==0o550,'unknown or mutable capsule directory')
                    child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                    try:walk(child,relative+'/')
                    finally:os.close(child)
                else:
                    need(relative in manifest,'unknown capsule file body is never opened')
                    entry=manifest[relative]
                    opened=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=fd)
                    self.files.append((opened,stamp(info),relative))
                    need(stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_gid==GID and info.st_nlink==1
                         and info.st_size==entry['bytes'] and stat.S_IMODE(info.st_mode)==entry['mode']
                         and stamp(info)==stamp(os.fstat(opened)),'capsule file custody differs')
                    h=hashlib.sha256();offset=0
                    while offset<info.st_size:
                        need(time.monotonic()<self.deadline,'capsule hash original deadline exhausted')
                        chunk=os.pread(opened,min(65536,info.st_size-offset),offset)
                        need(chunk,'capsule file short read');h.update(chunk);offset+=len(chunk)
                    need(h.hexdigest()==entry['sha256'] and stamp(info)==stamp(os.fstat(opened)),
                         'actual capsule file bytes differ')
                    seen.add(relative)
        walk(self.root,'');need(seen==set(manifest),'capsule inventory incomplete')
        self.launch=next(parse(os.pread(fd,65537,0),canonical_required=True) for fd,_,name in self.files if name=='run/launch.json')
        expected={'schema':1,'kind':'registered-readonly-node-launch','executionId':self.binding.execution.execution_id,
            'bindingSha256':self.binding.sha256,'launchSpecSha256':self.binding.launch.sha256,
            'profileSha256':self.binding.confinement_profile_sha256,'nodeSha256':NODE_SHA,
            'entrypoint':self.binding.launch.entrypoint,'argv':list(self.binding.launch.argv),'cwd':'.'}
        need(canonical(self.launch)==canonical(expected),'actual sealed launch differs')

    def current(self):
        need(not self.closed and time.monotonic()<self.deadline,'capsule original window exhausted')
        need(stamp(os.fstat(self.root))==self.root_capture==stamp(os.stat(self.binding.execution.execution_id,
             dir_fd=self._content_parents[-1],follow_symlinks=False)),'held/named capsule root changed')
        for fd,raw,capture,name in self.records:
            need(stamp(os.fstat(fd))==capture and os.pread(fd,len(raw)+1,0)==raw
                 and stamp(os.stat(name,dir_fd=self._parents[-1],follow_symlinks=False))==capture,'root capsule record changed')
        for fd,capture,_ in self.files:need(stamp(os.fstat(fd))==capture,'held capsule file changed')
        need(self.authority.current(self.binding,self.manifest_sha256,self.reservation_sha256) is None,
             'actual broker authority must raise or return no value')

    def close(self):
        if self.closed:return
        self.closed=True
        descriptors=[self.root,*[item[0] for item in self.files],*[item[0] for item in self.records],
                     *reversed(self._content_parents),*reversed(self._parents)]
        self.root=None;self.files=[];self.records=[];self._parents=[];self._content_parents=[]
        errors=[]
        for fd in descriptors:
            if fd is None:continue
            try:os.close(fd)
            except OSError as error:errors.append(error)
        if errors:raise Held('capsule descriptor retirement unconfirmed') from errors[-1]


def command(capsule_fd,status_fd,binding):
    need(all(type(v) is int and v>=3 for v in (capsule_fd,status_fd)) and capsule_fd!=status_fd,'distinct held setup FDs required')
    args=[BWRAP,'--unshare-all','--unshare-user','--unshare-cgroup','--disable-userns','--assert-userns-disabled',
        '--new-session','--die-with-parent','--cap-drop','ALL','--uid',str(UID),'--gid',str(GID),
        '--clearenv','--setenv','NODE_ENV','test','--setenv','TZ','UTC',
        '--ro-bind-fd',str(capsule_fd),'/', '--proc','/proc','--remount-ro','/proc','--dev','/dev']
    for name in DEVICES:args+=['--remount-ro','/dev/'+name]
    args+=['--remount-ro','/dev/pts','--remount-ro','/dev','--chdir','/artifact',
        '--json-status-fd',str(status_fd),'--','/runtime/node','--single-threaded','--v8-pool-size=1',
        '--require','/runtime/prelude.cjs','/artifact/'+binding.launch.entrypoint,*binding.launch.argv]
    return args


def gate_bytes(binding):
    return (json.dumps({'schema':1,'kind':'registered-artifact-gate','executionId':binding.execution.execution_id,
        'bindingSha256':binding.sha256,'launchSpecSha256':binding.launch.sha256,
        'profileSha256':binding.confinement_profile_sha256},sort_keys=True,separators=(',',':'))+'\n').encode()


class StatusFrames:
    def __init__(self):self.buffer=bytearray();self.total=0;self.started=None;self.exit_status=None;self.eof=False
    def feed(self,raw):
        need(not self.eof and type(raw) is bytes,'status after EOF/type differs')
        self.total+=len(raw);need(self.total<=8192,'bwrap status bound exceeded');self.buffer.extend(raw)
        while b'\n' in self.buffer:
            line,_,rest=self.buffer.partition(b'\n');self.buffer=bytearray(rest)
            need(0<len(line)<=4096,'bwrap status frame bound');value=parse(line)
            if 'child-pid' in value:
                need(self.started is None and self.exit_status is None and type(value['child-pid']) is int
                     and 1<value['child-pid']<2**31,'bwrap reaper status differs')
                allowed={'child-pid',*[name+'-namespace' for name in NAMESPACES if name!='user']}
                need(set(value)<=allowed and all(type(v) is int and v>0 for v in value.values()),'unknown bwrap status fields')
                self.started=value
            else:
                need(set(value)=={'exit-code'} and self.started is not None and self.exit_status is None
                     and type(value['exit-code']) is int and 0<=value['exit-code']<=255,'bwrap exit status differs')
                self.exit_status=value['exit-code']
    def finish(self):
        need(not self.eof and not self.buffer,'bwrap partial status EOF');self.eof=True


class ControlFrames:
    def __init__(self,binding):self.binding=binding;self.buffer=bytearray();self.ready=None;self.ack=None;self.payload=bytearray()
    def feed(self,raw):
        need(type(raw) is bytes,'control stream bytes required')
        if self.ack is not None:self.payload.extend(raw);return
        self.buffer.extend(raw);need(len(self.buffer)<=MAX_CONTROL+16385,'control frame bound')
        while self.ack is None and b'\n' in self.buffer:
            line,_,rest=self.buffer.partition(b'\n');self.buffer=bytearray(rest)
            prefix=READY if self.ready is None else ACK
            need(line.startswith(prefix) and len(line)<=MAX_CONTROL,'expected first READY/ACK frame')
            value=parse(bytes(line[len(prefix):]))
            need(bytes(line[len(prefix):])==json.dumps(value,sort_keys=True,separators=(',',':')).encode(),
                 'canonical trusted preload frame required')
            expected={'schema','kind','executionId','bindingSha256','launchSpecSha256','profileSha256','nodePid','nodeUid','nodeGid'}
            need(set(value)==expected and type(value['schema']) is int and value['schema']==1
                 and value['kind']==('registered-artifact-ready' if self.ready is None else 'registered-artifact-ack')
                 and value['executionId']==self.binding.execution.execution_id and value['bindingSha256']==self.binding.sha256
                 and value['launchSpecSha256']==self.binding.launch.sha256
                 and value['profileSha256']==self.binding.confinement_profile_sha256
                 and all(type(value[k]) is int and value[k]>0 for k in ('nodePid','nodeUid','nodeGid')),
                 'control binding/identity differs')
            if self.ready is None:self.ready=value
            else:
                need(all(value[k]==self.ready[k] for k in expected-{'kind'}),'READY/ACK identities differ');self.ack=value
        if self.ack is not None:self.payload.extend(self.buffer);self.buffer.clear()


def private_uid_pids(deadline):
    """Host credential metadata census only. Never a wait/ownership proof."""
    root=os.open('/proc',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    result=[]
    try:
        with os.scandir(root) as listing:names=[row.name for row in listing]
        need(len(names)<=32768,'bounded host process inventory required')
        for name in names:
            if not re.fullmatch('[1-9][0-9]{0,9}',name):continue
            need(time.monotonic()<deadline,'original UID census deadline exhausted')
            process=fd=None
            try:
                process=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root)
                fd=os.open('status',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC,dir_fd=process)
                raw=os.read(fd,65537);need(len(raw)<=65536,'process metadata bound')
                matches=re.findall(rb'^Uid:\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s*$',raw,re.M)
                need(len(matches)==1,'host process credential metadata unavailable')
                if UID in map(int,matches[0]):result.append(int(name))
            except FileNotFoundError:continue
            finally:
                if fd is not None:os.close(fd)
                if process is not None:os.close(process)
    finally:os.close(root)
    return result


def metadata(broker,handle,name,maximum=65536):
    return broker.WorkProcessHandle._read_file(handle.procfd,name,maximum)


def namespace_ids(handle):
    parent=os.open('ns',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=handle.procfd)
    result={}
    try:
        for name in NAMESPACES:
            # These are known kernel procfs namespace magic links, not caller
            # filesystem aliases. The original PIDFD/proc handle brackets them.
            fd=os.open(name,os.O_RDONLY|os.O_CLOEXEC,dir_fd=parent)
            try:result[name]=[os.fstat(fd).st_dev,os.fstat(fd).st_ino]
            finally:os.close(fd)
    finally:os.close(parent)
    return result


def status_fields(raw):
    wanted={'Uid','Gid','Groups','NSpid','NoNewPrivs','CapInh','CapPrm','CapEff','CapBnd','CapAmb','Threads','PPid'}
    result={}
    for line in raw.splitlines():
        key,sep,value=line.partition(b':')
        if key.decode('ascii',errors='replace') not in wanted:continue
        key=key.decode('ascii');need(sep and key not in result,'duplicate process profile field')
        result[key]=value.strip().decode('ascii')
    need(set(result)==wanted,'complete kernel profile metadata required')
    return result


def map_rows(raw):
    lines=raw.splitlines();need(len(lines)==1,'private UID namespace must map one host identity only')
    tokens=lines[0].split();need(len(tokens)==3 and all(re.fullmatch(b'[0-9]+',v) for v in tokens),'UID map grammar')
    return [[int(v) for v in tokens]]


def mount_profile(raw):
    """Closed private mount view: capsule, readonly proc, private minimal dev."""
    rows={};need(0<len(raw)<=65536,'mount metadata bound')
    for line in raw.splitlines():
        fields=line.split();need(b'-' in fields and len(fields)>=10,'mount metadata grammar')
        point=fields[4].decode('ascii');options=set(fields[5].split(b','))
        need('\\' not in point and point not in rows,'mount aliases/duplicates refused')
        allowed=(point in {'/','/proc','/proc/sys','/proc/sysrq-trigger','/proc/irq','/proc/bus','/dev','/dev/pts'}
                 or point in {'/dev/'+name for name in DEVICES})
        need(allowed and b'ro' in options,'unexpected or writable sandbox mount')
        rows[point]=options
    need({'/','/proc','/dev','/dev/pts'}<=set(rows),'required private sandbox mounts missing')
    return {'rootReadonly':True,'procReadonly':True}


def _close_once(owner,name):
    value=getattr(owner,name,None);setattr(owner,name,None)
    if value is not None:os.close(value)


def make_child_class(owner_api):
    """Bind to the exact source-loaded owner API, never a selectable plugin."""
    class BwrapArtifactChild(owner_api.OriginalArtifactChild):
        def __init__(self,grant,*,broker,capsule_api,capsule,authority):
            super().__init__(grant)
            self.b,self.capsule_api,self.authority=broker,capsule_api,authority
            self.binding=grant.binding
            self.pid=self.pidfd=self.gate=self.stdout=self.stderr=self.status_fd=None
            self.wrapper=self.reaper=self.node=self.worker=self.group=self.capsule=None
            self.bwrap_fd=None;self.identity=None;self._kernel=None
            self._status=StatusFrames();self._control=ControlFrames(self.binding)
            self._stderr_buffer=bytearray();self._stdout_eof=self._stderr_eof=False
            self._wrapper_waited=False;self._wait_status=None;self._signal_attempted=False
            self._cleanup_done=False;self._stderr_seen=0
            self._stopping=False
            self._cleanup_deadline=None
            root_actor(self.binding,broker)
            self.deadline=self.binding.budget.deadline_monotonic
            self.cutoff=self.deadline-self.binding.budget.startup_reserve_seconds-self.binding.budget.stop_reserve_seconds
            need(time.monotonic()<self.cutoff,'original runtime window exhausted')
            self._delegation=capsule_api.verify_private_uid_delegation(deadline_monotonic=self.deadline)
            need(hex64(self._delegation) and private_uid_pids(self.deadline)==[],
                 'reserved host UID is not privately unused')
            self.capsule=RootCapsule(self.binding,capsule,capsule_api,authority,self.cutoff)
            bins=root_directory('/usr/bin')
            try:
                self.bwrap_fd,raw,_=regular_at(bins[-1],'bwrap',mode=0o755,maximum=2*1024*1024)
                need(sha(raw)==BWRAP_SHA and all(flag+b'\0' in raw for flag in
                    (b'--ro-bind-fd',b'--disable-userns',b'--assert-userns-disabled',b'--json-status-fd')),
                    'exact host bwrap feature profile required')
            finally:
                for fd in reversed(bins):os.close(fd)
            self.worker=broker.WorkProcessHandle(os.getpid(),deadline=self.cutoff)
            need(self.worker.observe()==(0,self.binding.execution.worker.birth),'actual original root worker birth differs')
            self.group=broker.WorkCgroupHandle(self.binding.execution.execution_id,self.worker)
            self._launch_original()
            self._await_ready(min(self.cutoff,time.monotonic()+4))
            self._capture_kernel()

        def _launch_original(self):
            read_gate=out_write=err_write=status_write=None
            try:
                read_gate,self.gate=os.pipe2(os.O_CLOEXEC)
                self.stdout,out_write=os.pipe2(os.O_CLOEXEC)
                self.stderr,err_write=os.pipe2(os.O_CLOEXEC)
                self.status_fd,status_write=os.pipe2(os.O_CLOEXEC)
                self._argv=command(self.capsule.root,status_write,self.binding)
                self.capsule.current()
                need(time.monotonic()<self.cutoff and self.capsule_api.verify_private_uid_delegation(
                    deadline_monotonic=self.deadline)==self._delegation,'UID delegation changed before credential transition')
                self.pid=os.fork()
                if self.pid==0:
                    try:self._exec_wrapper(read_gate,out_write,err_write,status_write)
                    except BaseException:os._exit(77)
                    os._exit(78)
                self.pidfd=os.pidfd_open(self.pid,0)
                for name in ('stdout','stderr','status_fd','gate'):os.set_blocking(getattr(self,name),False)
            finally:
                for fd in (read_gate,out_write,err_write,status_write):
                    if fd is not None:os.close(fd)

        def _exec_wrapper(self,read_gate,out_write,err_write,status_write):
            for source,target in ((read_gate,0),(out_write,1),(err_write,2)):os.dup2(source,target,inheritable=True)
            keep={0,1,2,self.bwrap_fd,self.capsule.root,status_write}
            for entry in os.listdir('/proc/self/fd'):
                fd=int(entry)
                if fd not in keep:
                    try:os.close(fd)
                    except OSError as error:
                        if error.errno!=errno.EBADF:raise
            for number in signal.valid_signals()-{signal.SIGKILL,signal.SIGSTOP}:signal.signal(number,signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_SETMASK,set())
            libc=ctypes.CDLL(None,use_errno=True)
            need(libc.prctl(38,1,0,0,0)==0,'no-new-privileges required')
            # Clear bounding/inheritable/effective authority before the host UID
            # transition. bwrap obtains only private-user-namespace setup caps.
            for capability in range(64):
                result=libc.prctl(24,capability,0,0,0)
                need(result==0 or ctypes.get_errno()==errno.EINVAL,'host capability bounding drop failed')
            os.setgroups([]);os.setresgid(GID,GID,GID);os.setresuid(UID,UID,UID)
            need(os.getresuid()==(UID,UID,UID) and os.getresgid()==(GID,GID,GID) and os.getgroups()==[],
                 'private host UID transition failed')
            need(libc.prctl(1,signal.SIGKILL,0,0,0)==0 and os.getppid()==self.binding.execution.worker.pid,
                 'original root parent lost')
            os.set_inheritable(self.capsule.root,True);os.set_inheritable(status_write,True)
            os.execve(self.bwrap_fd,self._argv,{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})

        def _pump(self,timeout=0):
            poll=select.poll()
            for name in ('stdout','stderr','status_fd'):
                fd=getattr(self,name,None)
                if fd is not None:poll.register(fd,select.POLLIN|select.POLLHUP)
            if self.pidfd is not None:poll.register(self.pidfd,select.POLLIN|select.POLLHUP)
            ready={fd for fd,_ in poll.poll(timeout)}
            for name in ('stdout','stderr','status_fd'):
                fd=getattr(self,name,None)
                if fd is None or fd not in ready:continue
                buffer=self._control.payload if name=='stdout' else self._stderr_buffer if name=='stderr' else None
                limit=8193-len(buffer) if buffer is not None else 4096
                if name=='stdout' and self._control.ack is None:limit=4096
                if limit<=0:continue
                try:chunk=os.read(fd,min(4096,limit))
                except BlockingIOError:continue
                if not chunk:
                    _close_once(self,name)
                    if name=='stdout':
                        self._stdout_eof=True
                        need(self._stopping or self._control.ack is not None and not self._control.buffer,
                             'control stream ended before exact exec ACK')
                    elif name=='stderr':self._stderr_eof=True
                    else:
                        try:self._status.finish()
                        except Held:
                            if not self._stopping:raise
                elif name=='stdout':
                    try:self._control.feed(chunk)
                    except Held:
                        if not self._stopping:raise
                elif name=='stderr':self._stderr_buffer.extend(chunk)
                else:
                    try:self._status.feed(chunk)
                    except Held:
                        if not self._stopping:raise

        def _await_ready(self,until):
            while self._control.ready is None or self._status.started is None:
                need(time.monotonic()<until,'gated Node startup original deadline exhausted')
                self._pump(25)
                poll=select.poll();poll.register(self.pidfd,select.POLLIN)
                need(not poll.poll(0),'original bwrap wrapper exited during startup')
            need(self._control.ack is None and not self._control.payload,'unexpected pre-gate payload/ACK')

        def _identity(self,handle):
            uid,birth=handle.observe()
            fields=status_fields(metadata(self.b,handle,'status'))
            return {'pid':handle.pid,'uid':uid,'birth':birth,'parent_pid':int(fields['PPid'])},fields

        def _capture_kernel(self):
            self.wrapper=self.b.WorkProcessHandle(self.pid,deadline=self.cutoff)
            wrapper,_=self._identity(self.wrapper)
            need(wrapper['uid']==UID and wrapper['parent_pid']==self.binding.execution.worker.pid,'original wrapper identity differs')
            self.identity=owner_api.WrapperIdentity(**wrapper)
            reaper_pid=self._status.started['child-pid']
            self.reaper=self.b.WorkProcessHandle(reaper_pid,deadline=self.cutoff)
            reaper,reaper_status=self._identity(self.reaper)
            need(reaper['uid']==UID and reaper['parent_pid']==self.pid
                 and list(map(int,reaper_status['NSpid'].split()))==[reaper_pid,1],'actual private namespace reaper differs')
            task=os.open('task',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.reaper.procfd)
            try:
                leader=os.open(str(reaper_pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=task)
                try:children=self.b.WorkProcessHandle._read_file(leader,'children',4096).split()
                finally:os.close(leader)
            finally:os.close(task)
            need(len(children)==1 and re.fullmatch(b'[1-9][0-9]{0,9}',children[0]),'one actual gated Node child required')
            self.node=self.b.WorkProcessHandle(int(children[0]),deadline=self.cutoff)
            node,fields=self._identity(self.node)
            need(node['uid']==UID and node['parent_pid']==reaper_pid and fields['Gid'].split()==[str(GID)]*4
                 and fields['Uid'].split()==[str(UID)]*4 and not fields['Groups']
                 and fields['NoNewPrivs']=='1' and 1<=int(fields['Threads'])<=4
                 and all(re.fullmatch('[a-fA-F0-9]+',fields[k]) and int(fields[k],16)==0
                         for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')),'actual Node credential/capability profile differs')
            nspid=list(map(int,fields['NSpid'].split()))
            ready=self._control.ready
            need(nspid==[node['pid'],2] and (ready['nodePid'],ready['nodeUid'],ready['nodeGid'])==(2,UID,GID),
                 'actual Node namespace identity differs from gated control data')
            maps={key:map_rows(metadata(self.b,self.node,key,4096)) for key in ('uid_map','gid_map')}
            need(maps['uid_map']==[[UID,UID,1]] and maps['gid_map']==[[GID,GID,1]],'actual private UID/GID map differs')
            namespaces=namespace_ids(self.node);host=namespace_ids(self.worker)
            need(all(namespaces[name]!=host[name] for name in NAMESPACES),'mandatory namespace isolation missing')
            for label,value in self._status.started.items():
                if label!='child-pid':need(namespaces[label.removesuffix('-namespace')][1]==value,'bwrap namespace status differs from actual kernel')
            nodefd=os.open('exe',os.O_RDONLY|os.O_CLOEXEC,dir_fd=self.node.procfd)
            rootfd=os.open('root',os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC,dir_fd=self.node.procfd)
            try:
                expected=next(fd for fd,_,name in self.capsule.files if name=='runtime/node')
                need(stamp(os.fstat(nodefd))==stamp(os.fstat(expected)),'actual Node executable differs from held capsule')
                need(inode(os.fstat(rootfd))==inode(os.fstat(self.capsule.root)),'actual Node root is not held capsule')
                node_exe,node_root=inode(os.fstat(nodefd)),inode(os.fstat(rootfd))
            finally:os.close(nodefd);os.close(rootfd)
            node_command=['/runtime/node','--single-threaded','--v8-pool-size=1','--require','/runtime/prelude.cjs',
                          '/artifact/'+self.binding.launch.entrypoint,*self.binding.launch.argv]
            node_raw=metadata(self.b,self.node,'cmdline');wrapper_raw=metadata(self.b,self.wrapper,'cmdline')
            need(node_raw==b'\0'.join(value.encode() for value in node_command)+b'\0'
                 and wrapper_raw==b'\0'.join(value.encode() for value in self._argv)+b'\0','actual fixed command line differs')
            mounts=metadata(self.b,self.node,'mountinfo');mount_profile(mounts)
            group=self.group.observe(self.node)
            need(self.group.observe(self.wrapper)==group and self.group.observe(self.reaper)==group,
                 'sandbox processes not in same retained bounded cgroup')
            census=private_uid_pids(self.deadline)
            need(set(census)=={self.pid,reaper_pid,node['pid']},'unexpected same-UID peer outside exact private sandbox')
            self.capsule.current()
            facts={'schema':1,'kind':'rooted-bwrap-node-profile/v1','bindingSha256':self.binding.sha256,
                'profileSha256':self.binding.confinement_profile_sha256,'capsuleManifestSha256':self.capsule.manifest_sha256,
                'reservationSha256':self.capsule.reservation_sha256,'bwrapSha256':BWRAP_SHA,'nodeToolSha256':NODE_SHA,
                'preludeSha256':self.capsule.manifest['files']['runtime/prelude.cjs']['sha256'],
                'privateUidDelegationSha256':self._delegation,'bootId':self.binding.execution.worker.boot_id,
                'hostUid':UID,'hostGid':GID,'capsuleRoot':inode(os.fstat(self.capsule.root)),
                'wrapper':wrapper,'reaper':reaper,'innerNode':node,'namespaces':namespaces,'hostNamespaces':host,
                'uidMap':maps['uid_map'],'gidMap':maps['gid_map'],'cgroup':group,'nodeExe':node_exe,'nodeRoot':node_root,
                'mountInfoSha256':sha(mounts),'wrapperCommandSha256':sha(wrapper_raw),'nodeCommandSha256':sha(node_raw),
                'rootReadonly':True,'procReadonly':True,'noNewPrivileges':True,'capabilitiesZero':True,
                'usernsDisableAssertedByPinnedBwrap':True}
            self._kernel=self._kernel_attested(facts)

        def observe_gated(self):
            need(self.identity is not None and not self._gate_attempted,'actual gated wrapper not available')
            need(self.wrapper.observe()==(UID,self.identity.birth),'original wrapper changed')
            need(self.node.observe()==(UID,self._kernel.facts()['innerNode']['birth']),'actual gated Node changed')
            return self.identity

        def kernel_attestation(self):
            need(self._kernel is not None,'actual rooted kernel attestation unavailable');return self._kernel

        def _release_original_gate(self,launch_spec):
            need(launch_spec==self.binding.launch and self._control.ready is not None and self._control.ack is None,
                 'exact original admitted launch required')
            self.capsule.current()
            need(self.capsule_api.verify_private_uid_delegation(deadline_monotonic=self.deadline)==self._delegation,
                 'private UID delegation changed before payload gate')
            need(time.monotonic()<self.cutoff and self.wrapper.observe()==(UID,self.identity.birth)
                 and self.node.observe()==(UID,self._kernel.facts()['innerNode']['birth']),
                 'original gated process/deadline changed')
            need(set(private_uid_pids(self.deadline))=={self.pid,self.reaper.pid,self.node.pid},
                 'unexpected same-UID peer before payload gate')
            raw=gate_bytes(self.binding);need(len(raw)<=1024,'fixed gate frame bound')
            fd,self.gate=self.gate,None
            try:need(os.write(fd,raw)==len(raw),'original gate write unconfirmed')
            finally:os.close(fd)
            until=min(self.cutoff,time.monotonic()+4)
            while self._control.ack is None:
                need(time.monotonic()<until,'original buffered exec ACK deadline exhausted');self._pump(25)
            return self._exec_acknowledged()

        def _read_original_output(self,maximum):
            self._pump(0)
            stdout=bytes(self._control.payload[:maximum]);del self._control.payload[:len(stdout)]
            stderr=bytes(self._stderr_buffer[:max(0,maximum-len(stdout))]);del self._stderr_buffer[:len(stderr)]
            return self._output(stdout,stderr,self._stdout_eof and not self._control.payload,
                                self._stderr_eof and not self._stderr_buffer)

        def _take_wait(self,natural):
            if not self._wrapper_waited:
                if self.identity is None:
                    # Only our own unreaped fork. This is cleanup identity,
                    # never adoption of the reaper/Node PID from status JSON.
                    # A zombie is allowed here because wait has NOT consumed it.
                    try:self._capture_original_wrapper_identity()
                    except (Held,OSError):pass
                waited,status=os.waitpid(self.pid,os.WNOHANG)
                if waited==0:return None
                need(waited==self.pid,'original direct wrapper wait differs')
                self._wrapper_waited=True;self._wait_status=status
            if getattr(self,'_cleanup_deadline',None) is None:self._cleanup_deadline=time.monotonic()+1
            self._pump(0)
            until=self._cleanup_deadline
            while (self.status_fd is not None or private_uid_pids(until)):
                need(time.monotonic()<until,'original wrapper reaped; sandbox cleanup unconfirmed')
                self._pump(10)
            self.group._current()
            others=[int(v) for v in self.group._read('cgroup.procs').split() if int(v)!=os.getpid()]
            need(not others,'remaining original execution scope not empty')
            need(self.identity is not None,'original private-UID wrapper identity was never verified')
            if natural:
                need(self._status.eof,'actual sandbox status EOF unconfirmed')
                need(os.WIFSIGNALED(self._wait_status) or os.WIFEXITED(self._wait_status)
                     and os.WEXITSTATUS(self._wait_status)==self._status.exit_status,
                     'original wrapper wait and sandbox status differ')
            self._cleanup_done=True
            return self._waited(self.identity,self._wait_status,natural=natural,cleanup_done=True,
                sandbox_exit_status=self._status.exit_status,sandbox_status_eof=self._status.eof,
                remaining_private_uid_processes=0,remaining_cgroup_other_pids=())

        def _capture_original_wrapper_identity(self):
            need(self.pid is not None and not self._wrapper_waited,'only original unreaped fork identity permitted')
            root=os.open('/proc',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
            parent=None
            try:
                parent=os.open(str(self.pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=root)
                status=self.b.WorkProcessHandle._read_file(parent,'status',65536)
                raw=self.b.WorkProcessHandle._read_file(parent,'stat',8192)
                fields=status_fields(status);prefix,_,tail=raw.rpartition(b') ');tokens=tail.split()
                need(prefix.split(b'(',1)[0].strip()==str(self.pid).encode() and len(tokens)>19
                     and re.fullmatch(b'[0-9]+',tokens[19]) and fields['Uid'].split()==[str(UID)]*4
                     and fields['Gid'].split()==[str(GID)]*4 and int(fields['PPid'])==self.binding.execution.worker.pid,
                     'original private-UID wrapper cleanup identity unconfirmed')
                self.identity=owner_api.WrapperIdentity(self.pid,UID,
                    self.binding.execution.worker.boot_id+':'+tokens[19].decode(),self.binding.execution.worker.pid)
            finally:
                if parent is not None:os.close(parent)
                os.close(root)

        def _poll_original_wait(self):
            return self._take_wait(True)

        def _terminate_original_and_wait(self):
            self._stopping=True
            if getattr(self,'_cleanup_deadline',None) is None:self._cleanup_deadline=time.monotonic()+1
            if self.pid is None:raise Held('no original fork; no fabricated wait proof')
            _close_once(self,'gate')  # No payload gate can remain open during original cleanup.
            if not self._wrapper_waited and not self._signal_attempted:
                self._signal_attempted=True
                need(self.pidfd is not None,'original PIDFD unavailable; no numeric-PID signalling fallback')
                try:signal.pidfd_send_signal(self.pidfd,signal.SIGKILL)
                except ProcessLookupError:pass
            until=self._cleanup_deadline
            while True:
                result=self._take_wait(False)
                if result is not None:return result
                need(time.monotonic()<until,'original wrapper wait unconfirmed');time.sleep(0.005)

        def close_observers(self):
            """After worker completion, retire observations; never grant release.

            Scope cleanup proof does not close the borrowed producer lock. Its
            owner retains it until completion/release custody is durable.
            """
            need(self._wrapper_waited and self._cleanup_done,'cannot discard uncertain original process custody')
            errors=[]
            for name in ('gate','stdout','stderr','status_fd','pidfd','bwrap_fd'):
                try:_close_once(self,name)
                except BaseException as error:errors.append(error)
            for name in ('node','reaper','wrapper','group','worker','capsule'):
                obj=getattr(self,name,None);setattr(self,name,None)
                if obj is not None:
                    try:obj.close()
                    except BaseException as error:errors.append(error)
            if errors:raise Held('original observer retirement unconfirmed') from errors[-1]
    return BwrapArtifactChild
