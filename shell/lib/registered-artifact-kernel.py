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


# Codex view observations are a separate, non-enabling contract. They do not
# widen registered-readonly-node-v1 or construct a child, grant or attestation.
# A future native entry owner must retain the original child/namespace and
# authenticated admission, compare its actual mounted objects with these held
# objects, and prove the complete lifecycle before publishing/releasing entry.
CODEX_GIT_MAX_ENTRIES=20000
CODEX_GIT_MAX_DEPTH=64
CODEX_MOUNT_MAX_BYTES=512*1024
CODEX_MOUNT_MAX_ROWS=4096


class CodexPayloadError(Held):
    def __init__(self, errors, resource=None):
        self.errors,self.resource = tuple(errors),resource
        super().__init__('original Codex descendant retirement remains uncertain')


def _codex_prctl(option, value=0):
    """Fixed subreaper operations; no caller-selected prctl interface."""
    need(type(option) is int and option in {36,37} and type(value) is int and value in {0,1},
         'closed Codex prctl operation required')
    libc = ctypes.CDLL(None,use_errno=True)
    libc.prctl.restype = ctypes.c_int
    if option == 37:
        result = ctypes.c_int()
        if libc.prctl(37,ctypes.byref(result),0,0,0) != 0:
            raise OSError(ctypes.get_errno(),'Codex subreaper observation failed')
        return result.value
    if libc.prctl(36,value,0,0,0) != 0:
        raise OSError(ctypes.get_errno(),'Codex subreaper transition failed')
    return 0


def _codex_own_children(broker):
    # Own task only, never a host PID census or an authority to signal a PID.
    descriptor = os.open('/proc/self/task/'+str(os.getpid()),
        os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        broker.WorkProcessHandle._filesystem(descriptor,0x9fa0)
        return broker.WorkProcessHandle._read_file(descriptor,'children',16384)
    finally:os.close(descriptor)


def _codex_parent_wait_policy():
    # Python's handler cache alone cannot exclude SA_NOCLDWAIT. The supported
    # native ABI is Linux x86_64/glibc, whose actual sigaction is read here.
    need(sys.platform == 'linux' and os.uname().machine == 'x86_64' and
         ctypes.sizeof(ctypes.c_void_p) == ctypes.sizeof(ctypes.c_ulong) == 8,
         'reviewed Linux x86_64 parent-wait ABI required')
    version = os.confstr('CS_GNU_LIBC_VERSION')
    need(type(version) is str and len(version) <= 64 and
         re.fullmatch(r'glibc 2\.[0-9]{1,3}(?:\.[0-9]{1,3})?',version) is not None,
         'actual supported glibc ABI required before reading sigaction')
    class Action(ctypes.Structure):
        _fields_ = [('handler',ctypes.c_void_p),('mask',ctypes.c_ulong*16),
                    ('flags',ctypes.c_int),('restorer',ctypes.c_void_p)]
    need(ctypes.sizeof(Action) == 152,'reviewed sigaction layout required')
    action = Action();libc = ctypes.CDLL(None,use_errno=True)
    libc.sigaction.argtypes = [ctypes.c_int,ctypes.c_void_p,ctypes.POINTER(Action)]
    libc.sigaction.restype = ctypes.c_int
    if libc.sigaction(signal.SIGCHLD,None,ctypes.byref(action)) != 0:
        raise OSError(ctypes.get_errno(),'original parent wait policy observation failed')
    return not action.handler and not action.flags & 2  # SA_NOCLDWAIT.


def _codex_payload_worker(worker):
    api = getattr(worker,'api',None)
    need(api is not None and hasattr(api,'worker_module') and
         type(worker) is api.worker_module.CodexKeeperWorker and api.k is sys.modules[__name__],
         'concrete original Codex keeper required')
    need(os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0) and 'SUDO_UID' not in os.environ,
         'actual root Codex keeper required')
    need(api._codex_workers.get(worker.identifier) is worker and not worker._stopped,
         'registered original Codex keeper required')
    invocation = worker.invocation
    need(type(invocation) is api.worker_module.CodexKeeperInvocation and
         invocation.owner is worker and invocation._sealed and invocation._peer_bound,
         'original authenticated Codex invocation required')
    invocation.local_current()
    need(type(worker.reservation) is api.c.CodexPrincipalReservation and
         worker.store is worker.reservation._store and worker.store._reservation is worker.reservation,
         'original Codex principal reservation required')
    worker.reservation.current()
    return api


class CodexChildReaper:
    """Original parent subreaper, not a cgroup, UID or backend release proof.

    Arming precedes the first configured-principal fork. The original child is
    waited by its existing owner before this object waits any adopted children.
    ECHILD is kernel parentage evidence, never reconstructed from a PID census.
    The inert keeper composes this owner; ordinary provider entry stays held.
    """
    def __init__(self):raise Held('use the original Codex reaper producer')

    @classmethod
    def create(cls, worker):
        api = _codex_payload_worker(worker)
        need(worker.child_reaper is None and worker.reservation.child is None and
             not worker.reservation._child_attempted,'Codex reaper must precede original fork')
        result = object.__new__(cls);worker.child_reaper = result
        result._initialise(api.b,worker,True)
        result._reservation = worker.reservation
        result._arm();return result

    @classmethod
    def for_tests(cls, broker):
        """Explicit ordinary-UID process fixture, incapable of native authority."""
        need(os.getuid() == os.geteuid() != 0,'ordinary-UID reaper fixture required')
        result = object.__new__(cls);result._initialise(broker,None,False)
        result._arm();return result

    def _initialise(self, broker, owner, production):
        import threading
        self.b,self.owner,self.production = broker,owner,production
        self._owned_owner = owner
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self._arm_attempted = self._armed = self._closed = self._restore_attempted = False
        self._draining = self._drained = False
        self._error = None;self._child = None;self._child_identity = None
        self._binding_attempted = self._bound = False
        self._pre_fork = False;self._reservation = None
        self._invocation = None if not production else owner.invocation
        self._actor = None if not production else self._invocation.actor
        self._actor_pid = None if not production else self._actor.pid
        self._association_error = None
        self.waited = 0
        self._namespace = None if not production else json.loads(canonical(self._invocation.namespace))

    def _original(self):
        import threading
        need(self._pid == os.getpid() and self._thread is threading.current_thread(),
             'original Codex reaper process and thread required')
        if self._error is not None:raise self._error

    def _process(self):
        self._original()
        try:
            need(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL and _codex_parent_wait_policy() and
                 len(os.listdir('/proc/self/task')) == 1,'original single default-SIGCHLD parent required')
            if self.production:
                need(os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0) and
                     self._actor_pid == self._pid and
                     self.b.native_review_namespace() == self._namespace,
                     'original host Codex reaper changed')
        except BaseException as error:raise self._failed(error) from error
        self._associations()

    def _associations(self):
        if not self.production:return
        try:
            need(self.owner is self._owned_owner and self._owned_owner.child_reaper is self
                 and self._owned_owner.invocation is self._invocation,
                 'original reaper owner association changed')
            if self._invocation._closed:
                need(self._invocation._close_error is None and self._invocation.actor is None
                     and self._invocation.scope is None and self._invocation.records is None
                     and self._invocation.target_fd is None and not self._invocation._owned_resources
                     and self._invocation._owned_target_fd is None,'original observer disposal changed')
            else:
                need(self._invocation.actor is self._actor and self._actor.pid == self._actor_pid
                     and self._invocation.namespace == self._namespace,'original reaper actor association changed')
        except BaseException as error:
            if self._association_error is None:self._association_error = CodexPayloadError((error,),self)

    def require_eligible(self):
        self._original();self._associations()
        if self._association_error is not None:raise self._association_error

    def _failed(self, error):
        if self._error is None:self._error = CodexPayloadError((error,),self)
        return self._error

    def _arm(self):
        self._process();need(not self._arm_attempted and not self._closed,'Codex subreaper attempt consumed')
        self.require_eligible()
        try:
            need(not _codex_own_children(self.b).strip() and _codex_prctl(37) == 0,
                 'preexisting children or subreaper state cannot be adopted')
            self._arm_attempted = True  # A lost SET ACK never permits another SET.
            need(_codex_prctl(36,1) == 0 and _codex_prctl(37) == 1,'Codex subreaper arming unconfirmed')
            self._armed = True
        except BaseException as error:raise self._failed(error) from error

    def current(self):
        self._current(cleanup=False)

    def _current(self, *, cleanup):
        self._process();need(self._armed and not self._closed,'original Codex reaper is not armed')
        if not cleanup:self.require_eligible()
        try:need(_codex_prctl(37) == 1,'Codex subreaper state changed')
        except BaseException as error:raise self._failed(error) from error
        if self._child is not None:
            try:
                if self._child_identity is not None:
                    need((self._child.pid,self._child.birth) == self._child_identity,'original Codex child object changed')
                else:need(self._pre_fork,'unbound child has no original construction reference')
            except BaseException as error:raise self._failed(error) from error

    def retain_before_fork(self, reservation, child):
        self.current();need(self._child is None and not self._binding_attempted and not self._draining,
                            'original child construction reference already retained')
        if self.production:
            need(self._owned_owner.reservation is reservation and reservation.child is child and
                 type(child) is self.b.WorkBlockedChild and not hasattr(child,'pid')
                 and not self._owned_owner._stopped,'original pre-constructor child allocation required')
        self._reservation = reservation;self._child = child;self._pre_fork = True

    def child_retired(self):
        child = self._child
        if child is None:
            return self._reservation is not None and self._reservation._owned_child is None and self._reservation._child_wait_complete
        if self._bound:return child.reaped is True and child.cleanup_done is True
        if not self._pre_fork or self._reservation is None:return False
        if self._reservation._owned_child is not child or not self._reservation._child_wait_complete:return False
        if not getattr(child,'pid',None):return True  # Captured before constructor; no fork occurred.
        return child.reaped is True and child.cleanup_done is True

    def bind_child(self, child):
        self.current();need(not self._binding_attempted and not self._draining,'original Codex reaper child already bound')
        self._binding_attempted = True
        try:
            if self.production:
                need(type(child) is self._owned_owner.api.b.WorkBlockedChild and
                     self._owned_owner.reservation.child is child and self._pre_fork and self._child is child,
                     'original configured-principal fork retained before construction required')
            self._child = child;self._child_identity = child.pid,child.birth
            need(type(child.pid) is int and child.pid > 1 and child.reaped is False and child.cleanup_done is False,
                 'original live unreaped child required')
            if self.production:child.observe()
            self._bound = True
        except BaseException as error:raise self._failed(error) from error

    def drain(self):
        self._current(cleanup=True)
        need(not self.production or self._owned_owner._stopped is True,
             'original keeper must stop new work before descendant wait')
        if self._drained:
            try:
                need(self.child_retired(),'original child wait contradicted after ECHILD')
                need(not _codex_own_children(self.b).strip(),'child appeared after original ECHILD')
                self._current(cleanup=True)
            except BaseException as error:raise self._failed(error) from error
            return True
        need(self.child_retired(),
             'original child owner must complete its wait before descendant retirement')
        self._draining = True
        end = time.monotonic()+.05
        try:
            for _ in range(256):
                try:pid,status = os.waitpid(-1,os.WNOHANG|0x40000000)  # __WALL includes clone children.
                except ChildProcessError as error:
                    need(error.errno == errno.ECHILD,'complete original parent wait required')
                    self._current(cleanup=True)
                    need(not _codex_own_children(self.b).strip(),'own child contradicts original ECHILD')
                    self._current(cleanup=True)
                    self._drained = True;return True
                self._current(cleanup=True)
                need(type(pid) is int and pid >= 0 and type(status) is int,'original parent wait reply differs')
                if pid == 0:return False
                self.waited += 1
                if time.monotonic() >= end:return False
            return False
        except BaseException as error:raise self._failed(error) from error

    def close(self):
        self._original()
        if self._closed:return
        self._current(cleanup=True)
        need(self._drained,'original parent ECHILD required before restoring subreaper state')
        try:
            need(self.child_retired() and not _codex_own_children(self.b).strip(),
                 'completed original parent retirement evidence contradicted')
            self._current(cleanup=True)
            self._restore_attempted = self._closed = True  # Consume before the kernel transition.
            need(_codex_prctl(36,0) == 0 and _codex_prctl(37) == 0,'Codex subreaper restoration unconfirmed')
        except BaseException as error:raise self._failed(error) from error


CODEX_CONTROLLERS = frozenset({'cpu','memory','pids'})
CODEX_KEEPER_LIMITS = {'memory.max':b'100663296\n','pids.max':b'6\n',
    'cpu.max':b'100000 100000\n','memory.oom.group':b'0\n'}
CODEX_PAYLOAD_LIMITS = {'memory.max':b'134217728\n','pids.max':b'8\n',
    'cpu.max':b'100000 100000\n','memory.oom.group':b'1\n'}


class _CodexCgroupFds:
    """Private original-FD ledger; never accepts transferred/recovered handles."""
    def _initialise(self, broker, production, namespace):
        import threading
        self.b,self.production,self.namespace = broker,production,namespace
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.uid,self.gid = (0,0) if production else (os.getuid(),os.getgid())
        self.fds = {};self.identities = {};self.names = {};self.directories = set()
        self._closed = False;self._close_error = self._failure = None
        self._writes = set()
        self.absolute = {}
        self._owned_links = {}

    def original(self):
        import threading
        need(self._pid == os.getpid() and self._thread is threading.current_thread(),
             'original cgroup owner process/thread required')
        need(os.getresuid() == (self.uid,)*3 and os.getresgid() == (self.gid,)*3,
             'original cgroup principal changed')

    def failed(self, error):
        if self._failure is None:self._failure = CodexPayloadError((error,),self)
        return self._failure

    def _retain_link(self, name, owner):
        need(name in {'parent','owner','invocation'} and name not in self._owned_links
             and getattr(self,name) is owner,'original cgroup owner link allocation required')
        self._owned_links[name] = owner

    def require_eligible(self):
        self.original()
        try:
            need(all(getattr(self,name) is owner for name,owner in self._owned_links.items()),
                 'original cgroup owner association changed')
        except BaseException as error:raise self.failed(error) from error
        if self._failure is not None:raise self._failure

    def _take(self, name, fd, *, directory=False, parent=None, leaf=None):
        need(name not in self.fds,'original cgroup allocation slot consumed')
        self.fds[name] = fd;self.identities[name] = None
        if directory:self.directories.add(name)
        if parent is not None:self.names[name] = parent,leaf
        # Retain before the first metadata or filesystem check can fail.
        self.identities[name] = stamp(os.fstat(fd))[:5]
        self._check(name);return fd

    def _open(self, name, parent, leaf, *, directory=False, writable=False, writeonly=False):
        flags = os.O_DIRECTORY if directory else os.O_NONBLOCK
        flags |= (os.O_WRONLY if writeonly else os.O_RDWR if writable else os.O_RDONLY)
        fd = os.open(leaf,flags|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self.fds[parent])
        return self._take(name,fd,directory=directory,parent=parent,leaf=leaf)

    def _check(self, name, *, named=True):
        self.original();need(not self._closed and self.fds.get(name) is not None,'original cgroup FD retired')
        fd = self.fds[name];info = os.fstat(fd);identity = stamp(info)[:5]
        need(identity == self.identities[name] and info.st_uid == self.uid and info.st_gid == self.gid
             and not info.st_mode & 0o022,'original cgroup descriptor replaced or delegated')
        need(stat.S_ISDIR(info.st_mode) if name in self.directories else stat.S_ISREG(info.st_mode),
             'original cgroup file type differs')
        if self.production:self.b.WorkProcessHandle._filesystem(fd,0x63677270)
        if named and name in self.names:
            parent,leaf = self.names[name]
            need(stamp(os.stat(leaf,dir_fd=self.fds[parent],follow_symlinks=False))[:5] == identity,
                 'original cgroup namespace replaced')
        if named and name in self.absolute:
            need(stamp(os.stat(self.absolute[name],follow_symlinks=False))[:5] == identity,
                 'original cgroup mount/namespace replaced')
        return identity

    def custody(self):
        self.original();need(not self._closed,'cgroup owner closed')
        if self.production:need(self.b.native_review_namespace() == self.namespace,'original host cgroup namespace changed')
        for name in self.fds:self._check(name)

    def read(self, name):
        self._check(name);fd = self.fds[name]
        os.lseek(fd,0,os.SEEK_SET);raw = bytearray()
        while True:
            part = os.read(fd,4097-len(raw));raw.extend(part)
            need(len(raw) <= 4096,'bounded cgroup control observation required')
            if not part:break
        self._check(name);return bytes(raw)

    def write_once(self, name, raw):
        self.original();need(name not in self._writes,'cgroup write attempt consumed')
        self._writes.add(name)
        self._check(name)
        need(type(raw) is bytes and 0 < len(raw) <= 128,'closed cgroup control write required')
        need(os.write(self.fds[name],raw) == len(raw),'cgroup write acknowledgement uncertain')
        self._check(name)

    def close(self):
        self.original()
        # Logical rejection never redirects or strands original FD disposal.
        try:self.require_eligible()
        except BaseException as error:self.failed(error)
        if self._closed:
            if self._close_error is None and self._failure is not None:self._close_error = self._failure
            if self._close_error is not None:raise self._close_error
            return
        self._closed = True;errors = []
        for name in reversed(self.fds):
            fd,self.fds[name] = self.fds[name],None
            if fd is None:continue
            try:
                captured = self.identities[name]
                # A missing initial pin is this new unexported allocation.
                if captured is not None:
                    need(stamp(os.fstat(fd))[:2] == captured[:2],'cgroup FD recycled; foreign allocation retained')
                os.close(fd)
            except BaseException as error:errors.append(error)
        if errors:self._close_error = CodexPayloadError(tuple(([self._failure] if self._failure else [])+errors),self)
        elif self._failure is not None:self._close_error = self._failure
        if self._close_error is not None:raise self._close_error


class CodexKeeperCgroup(_CodexCgroupFds):
    """Original root-only PID1-delegated tree with a separate keeper leaf."""
    @classmethod
    def capture(cls, invocation):
        api = invocation.api;owner = invocation.owner
        need(type(invocation) is api.worker_module.CodexKeeperInvocation and owner.invocation is invocation
             and api._codex_workers.get(invocation.identifier) is owner and invocation._capture_attempted
             and invocation.observation['mainPid'] == os.getpid() and invocation.birth[0] == 0,
             'original PID1 keeper invocation required for delegated tree')
        need(os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0),'actual root tree controller required')
        result = object.__new__(cls);invocation.scope = result
        invocation._retain_resource('scope',result)
        result._initialise(api.b,True,invocation.namespace)
        result.invocation = invocation;result.base = invocation.observation['controlGroup']
        result._retain_link('invocation',invocation)
        result._owned_actor,result._owned_birth,result._owned_owner = invocation.actor,invocation.birth,owner
        result.keeper_path = result.base+'/keeper';result._prepared = False
        try:
            api.b.WorkCgroupHandle._kernel_profile()
            result._take('root',os.open(api.b.immutable('/sys/fs/cgroup'),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC),directory=True)
            result.absolute['root'] = '/sys/fs/cgroup'
            result._open('slice','root','system.slice',directory=True)
            result._open('unit','slice','revealfleet-work-execution-'+invocation.identifier+'.service',directory=True)
            result._capture_files();result.observe_keeper()
            return result
        except BaseException as error:raise result.failed(error) from error

    @classmethod
    def for_tests(cls, broker, root):
        need(os.getuid() == os.geteuid() != 0 and type(root) is str and root.startswith('/tmp/'),
             'explicit ordinary-UID cgroup file fixture required')
        result = object.__new__(cls);result._initialise(broker,False,None)
        result.invocation = None;result.base = '/system.slice/revealfleet-work-execution-'+('1'*64)+'.service'
        result._retain_link('invocation',None)
        result.keeper_path = result.base+'/keeper';result._prepared = False
        try:
            result._take('unit',os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC),directory=True)
            result.absolute['unit'] = root
            result._capture_files();result.observe_keeper();return result
        except BaseException as error:raise result.failed(error) from error

    def _capture_files(self):
        self._open('keeper','unit','keeper',directory=True)
        for slot,leaf,writable in [('unit_type','cgroup.type',False),('unit_controllers','cgroup.controllers',False),
                ('unit_subtree','cgroup.subtree_control',True),('unit_procs','cgroup.procs',False),
                ('unit_events','cgroup.events',False),('unit_memory','memory.max',False),
                ('unit_pids','pids.max',False),('unit_weight','cpu.weight',False)]:
            self._open(slot,'unit',leaf,writable=writable)
        for slot,leaf in [('keeper_type','cgroup.type'),('keeper_subtree','cgroup.subtree_control'),
                          ('keeper_procs','cgroup.procs')]:self._open(slot,'keeper',leaf)

    def _original_invocation(self):
        self.require_eligible();invocation = self._owned_links['invocation']
        if self.production:
            try:
                need(invocation.actor is self._owned_actor and invocation.owner is self._owned_owner
                     and self._owned_owner.invocation is invocation and invocation.birth == self._owned_birth,
                     'original keeper invocation association changed')
            except BaseException as error:raise self.failed(error) from error
        return invocation

    def observe_keeper(self):
        if self._failure is not None:raise self._failure
        try:self._observe_keeper()
        except BaseException as error:raise self.failed(error) from error

    def _observe_keeper(self):
        self._original_invocation()
        self.custody()
        need(self.read('unit_type') == self.read('keeper_type') == b'domain\n' and
             not self.read('unit_procs').strip() and not self.read('keeper_subtree').strip(),
             'separate nonthreaded keeper and empty delegated parent required')
        available = self.read('unit_controllers').split();enabled = self.read('unit_subtree').split()
        allowed = {name.encode() for name in CODEX_CONTROLLERS}
        need(len(available) == len(set(available)) and allowed <= set(available) and
             len(enabled) == len(set(enabled)) and set(enabled) <= allowed,
             'exact supported delegated controllers required')
        need(self.read('unit_memory') == b'268435456\n' and self.read('unit_pids') == b'16\n'
             and self.read('unit_weight') == b'20\n','original aggregate keeper limits changed')
        pids = self.read('keeper_procs').split()
        need(len(pids) <= 64 and all(re.fullmatch(rb'[1-9][0-9]{0,9}',value) for value in pids)
             and str(self._pid).encode() in pids,'original keeper missing from separate leaf')
        if self.production:
            need(self._owned_actor.observe() == self._owned_birth and
                 self._owned_actor.cgroup() == self.keeper_path,'original keeper cgroup association changed')
        if self._prepared:
            for leaf,value in CODEX_KEEPER_LIMITS.items():need(self.read('limit_'+leaf) == value,'keeper leaf limit drift')

    def prepare(self):
        self.original()
        if self._failure is not None:raise self._failure
        if self._prepared:self.observe_keeper();return
        try:
            self.observe_keeper()
            if self.production:self._original_invocation().local_current()
            if set(self.read('unit_subtree').split()) != {x.encode() for x in CODEX_CONTROLLERS}:
                self.write_once('unit_subtree',b'+cpu +memory +pids\n')
            need(set(self.read('unit_subtree').split()) == {x.encode() for x in CODEX_CONTROLLERS},
                 'controller enable acknowledgement differs')
            for leaf,value in CODEX_KEEPER_LIMITS.items():
                slot='limit_'+leaf;self._open(slot,'keeper',leaf,writable=True)
                if self.production:self._original_invocation().local_current()
                self.write_once(slot,value);need(self.read(slot) == value,'keeper limit readback differs')
            self._prepared = True;self.observe_keeper()
        except BaseException as error:raise self.failed(error) from error


class CodexPayloadCgroup(_CodexCgroupFds):
    """One created sibling of keeper; no caller path or namespace adoption."""
    @classmethod
    def create(cls, worker):
        api = _codex_payload_worker(worker)
        need(worker.payload_scope is None and type(worker.invocation.scope) is CodexKeeperCgroup
             and worker.invocation.scope.production and worker.child_reaper is not None,
             'original delegated parent and reaper required')
        result = object.__new__(cls);worker.payload_scope = result
        result._setup(worker.invocation.scope,worker)
        try:result._parent().prepare();result._create();return result
        except BaseException as error:raise result.failed(error) from error

    @classmethod
    def for_tests(cls, parent):
        need(type(parent) is CodexKeeperCgroup and not parent.production,'ordinary-UID cgroup fixture parent required')
        result = object.__new__(cls);result._setup(parent,None)
        try:result._parent().prepare();result._create();return result
        except BaseException as error:raise result.failed(error) from error

    def _setup(self, parent, owner):
        self._initialise(parent.b,parent.production,parent.namespace)
        self.parent,self.owner = parent,owner;self.path = parent.base+'/payload'
        self._retain_link('parent',parent);self._retain_link('owner',owner)
        self._owned_invocation = parent._original_invocation()
        self._prepared = self._created = self._capture_complete = self._bound = self._migration_attempted = self._kill_attempted = self._kill_ack = False
        self.child = None;self.child_identity = None
        self._kill_error = None

    def _parent(self):
        self.require_eligible();return self._owned_links['parent']

    def _authority_current(self):
        self.require_eligible()
        if self.production:
            try:
                need(self._owned_links['owner'].invocation is self._owned_invocation,
                     'original payload keeper invocation changed')
                self._owned_invocation.local_current()
            except BaseException as error:raise self.failed(error) from error

    def _create(self):
        parent = self._parent();parent.observe_keeper()
        self._take('unit',fcntl.fcntl(parent.fds['unit'],fcntl.F_DUPFD_CLOEXEC,3),directory=True)
        self._authority_current()
        os.mkdir('payload',0o700,dir_fd=self.fds['unit'])  # EEXIST is never adoption.
        self._created = True
        self._open('payload','unit','payload',directory=True)
        for slot,leaf,writable,writeonly in [('type','cgroup.type',False,False),
                ('subtree','cgroup.subtree_control',False,False),('events','cgroup.events',False,False),
                ('procs','cgroup.procs',True,False),('kill','cgroup.kill',False,True)]:
            self._open(slot,'payload',leaf,writable=writable,writeonly=writeonly)
        for leaf in CODEX_PAYLOAD_LIMITS:self._open('limit_'+leaf,'payload',leaf,writable=True)
        need(self.empty(),'new payload scope not empty')
        self._capture_complete = True

    def current(self):
        if self._failure is not None:raise self._failure
        try:
            self._parent().observe_keeper();self.custody();self._authority_current()
            need(self.read('type') == b'domain\n' and not self.read('subtree').strip(),
                 'nondelegated domain payload required')
            if self._prepared:
                for leaf,value in CODEX_PAYLOAD_LIMITS.items():need(self.read('limit_'+leaf) == value,'payload limit drift')
        except BaseException as error:raise self.failed(error) from error

    def prepare(self):
        self.original()
        if self._prepared:self.current();return
        try:
            self.current();self._parent().prepare()
            for leaf,value in CODEX_PAYLOAD_LIMITS.items():
                self._authority_current()
                slot='limit_'+leaf;self.write_once(slot,value)
                need(self.read(slot) == value,'payload limit readback differs')
            self._prepared = True;self.current()
        except BaseException as error:raise self.failed(error) from error

    def empty(self):
        try:
            self.custody()
            parsed = self.b.WorkCgroupHandle._parse_events(self.read('events'))
            need(parsed[b'frozen'] == b'0','unqualified payload freeze state')
            return parsed[b'populated'] == b'0'
        except BaseException as error:raise self.failed(error) from error

    def bind_child(self, child, reaper):
        self.current();need(self._prepared and not self._migration_attempted,'original payload migration attempt consumed')
        self._migration_attempted = True
        try:
            need(type(reaper) is CodexChildReaper and reaper.production == self.production and
                 reaper._child is child and reaper._bound,'original reaper child binding required')
            if self.production:
                owner = self._owned_links['owner']
                need(owner.child_reaper is reaper and owner.reservation.child is child and
                     type(child) is self.b.WorkBlockedChild,'original unreaped payload fork required')
                self._authority_current()
            reaper.current();need(not child.reaped and not child.cleanup_done,'unreaped original child required')
            self.child = child;self.child_identity = child.pid,child.birth
            child.observe()
            need(child.handle.cgroup() == self._parent().keeper_path and self.empty(),'original pre-migration payload differs')
            # SIGCHLD/default-no-autoreap, the original parent and no wait yet
            # retain this numeric PID while this one kernel write uses it.
            reaper.current();self.current()
            self._authority_current()
            self.write_once('procs',str(child.pid).encode()+b'\n')
            child.observe();reaper.current();self.current()
            need((child.pid,child.birth) == self.child_identity and child.handle.cgroup() == self.path
                 and str(child.pid).encode() in self.read('procs').split() and not self.empty(),
                 'original payload migration acknowledgement differs')
            self._bound = True
        except BaseException as error:raise self.failed(error) from error

    def kill(self):
        self.original()
        if self._kill_attempted:
            if self._failure is not None:raise self._failure
            return
        self._kill_attempted = True
        try:
            # Cleanup uses only retained original resources, never current
            # admission/source/peer liveness, a unit name or a PID census.
            self.custody();need(self._created and 'kill' in self.fds,'original created payload required')
            self.write_once('kill',b'1\n');self._kill_ack = True
        except BaseException as error:
            self._kill_error = CodexPayloadError((error,),self)
            raise self.failed(error) from error


class CodexGitResourceError(Held):
    def __init__(self,errors):
        self.errors=tuple(errors)
        super().__init__('Codex Git observation/descriptor retirement failed')


def _codex_directory(path):
    from pathlib import Path
    raw=os.fspath(path);path=Path(raw)
    need(path.is_absolute() and path.anchor=='/' and str(path)==raw and '..' not in path.parts and len(raw)<=4096
         and len(path.parts)<=64,'canonical Codex directory required')
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    lineage=[]
    try:
        for part in ('',*path.parts[1:]):
            if part:
                child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
                previous,fd=fd,child
                os.close(previous)
            info=os.fstat(fd);lineage.append((info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid))
        return fd,tuple(lineage)
    except BaseException as error:
        try:os.close(fd)
        except BaseException as cleanup:raise CodexGitResourceError((error,cleanup)) from error
        raise


class CodexGitMetadata:
    """Retain and re-observe admitted Git objects; never authorize execution.

    No caller PID, READY bit or namespace claim is accepted. These descriptors
    belong to the observer only: neither they nor a host-view cwd may be handed
    to untrusted code. This bounded walk is not a writer-exclusion mechanism.
    Native principal reservation and original-child authority remain required.
    """
    def __init__(self,target,target_fd,uid):
        # Observed ownership is not an admission decision; the native binding
        # owner separately validates its finite role/principal range.
        need(type(uid) is int and 0<=uid<=4294967294,'concrete observed owner required')
        self.target=os.fspath(target);self.uid=uid;self._target=self._git=None
        try:
            self._target=os.dup(target_fd);os.set_inheritable(self._target,False)
            self._target_identity=stamp(os.fstat(self._target))[:5]
            named,self._lineage=_codex_directory(self.target)
            try:need(stamp(os.fstat(named))[:5]==self._target_identity,'admitted target descriptor detached')
            finally:os.close(named)
            self._git=os.open('.git',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=self._target)
            self._git_identity=stamp(os.fstat(self._git))[:5]
            self._initial=self._graph()
        except BaseException as error:
            try:self.close()
            except BaseException as cleanup:raise CodexGitResourceError((error,cleanup)) from error
            raise

    def held_descriptors(self):
        need(self._target is not None and self._git is not None,'Git observer closed')
        return self._target,self._git

    def _graph(self):
        self.held_descriptors();rows={};git_dev=os.fstat(self._git).st_dev
        def visit(parent,prefix,depth):
            need(depth<=CODEX_GIT_MAX_DEPTH,'Git directory depth exceeds bound')
            before=os.fstat(parent)
            need(stat.S_ISDIR(before.st_mode) and before.st_uid==before.st_gid==self.uid
                 and before.st_dev==git_dev and not before.st_mode&0o022,'Git directory custody differs')
            entries=[];os.lseek(parent,0,os.SEEK_SET)
            with os.scandir(parent) as stream:
                for entry in stream:
                    need(len(rows)+len(entries)<CODEX_GIT_MAX_ENTRIES,'Git graph exceeds entry bound')
                    entries.append(entry.name)
            for leaf in sorted(entries):
                need(leaf not in {'.','..'} and '/' not in leaf and len(os.fsencode(leaf))<=255,'Git entry name differs')
                name=prefix+leaf;info=os.stat(leaf,dir_fd=parent,follow_symlinks=False)
                need(info.st_uid==info.st_gid==self.uid and info.st_dev==git_dev and not info.st_mode&0o022
                     and (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) and info.st_nlink==1),
                     'Git aliases, special files or foreign ownership refused')
                need(len(rows)<CODEX_GIT_MAX_ENTRIES,'Git graph exceeds entry bound')
                rows[name]=stamp(info)
                flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK
                fd=os.open(leaf,flags|(os.O_DIRECTORY if stat.S_ISDIR(info.st_mode) else 0),dir_fd=parent)
                try:
                    need(stamp(os.fstat(fd))==stamp(info),'Git entry changed before readback')
                    if stat.S_ISDIR(info.st_mode):visit(fd,name+'/',depth+1)
                    need(stamp(os.fstat(fd))==stamp(os.stat(leaf,dir_fd=parent,follow_symlinks=False))==stamp(info),
                         'Git entry changed during readback')
                finally:os.close(fd)
            need(stamp(os.fstat(parent))==stamp(before),'Git directory changed during traversal')
        visit(self._git,'',0)
        return {'targetIdentity':self._target_identity,'gitIdentity':self._git_identity,
                'gitStamp':stamp(os.fstat(self._git)),'entries':rows}

    def _named_current(self):
        self.held_descriptors();named,lineage=_codex_directory(self.target)
        try:
            need(lineage==self._lineage and stamp(os.fstat(named))[:5]==self._target_identity
                 and stamp(os.fstat(self._target))[:5]==self._target_identity
                 and stamp(os.stat('.git',dir_fd=named,follow_symlinks=False))[:5]==self._git_identity
                 and stamp(os.fstat(self._git))[:5]==self._git_identity,'Git namespace or retained object changed')
        finally:os.close(named)

    def current(self):
        self._named_current()
        graph=self._graph();need(graph==self._initial,'Git graph changed; original evidence retained')
        self._named_current()
        return graph

    def check_release_descriptors(self,descriptors):
        """Check supplied stream FDs; the owner must close every other FD.

        This does not enumerate payload inheritance or replace its original
        owner's complete close-before-release obligation.
        """
        graph=self.current();need(type(descriptors) in {tuple,list} and len(descriptors)<=16
            and all(type(fd) is int and fd>=0 for fd in descriptors) and len(set(descriptors))==len(descriptors),
            'finite concrete descriptor set required')
        forbidden={(row[0],row[1]) for row in graph['entries'].values()}
        forbidden.update({tuple(graph['targetIdentity'][:2]),tuple(graph['gitIdentity'][:2])})
        for fd in descriptors:
            info=os.fstat(fd)
            need((info.st_dev,info.st_ino) not in forbidden,'original Git/target descriptor cannot reach payload')
            need(stat.S_ISFIFO(info.st_mode) or stat.S_ISCHR(info.st_mode) and os.isatty(fd),
                 'only pipe/PTY stream descriptors may reach payload')
        self.current()

    def observe_mounts(self,mountinfo,*,root_fd,cwd_fd,target_fd,git_fd):
        """Bind measured view FDs to the original admitted objects, not names.

        The original owner must obtain these FDs and mountinfo from the same
        retained child/view while it is gated. This observation is not a grant.
        """
        self.current()
        descriptors={'root':root_fd,'cwd':cwd_fd,'target':target_fd,'git':git_fd}
        def facts():
            result={}
            for name,fd in descriptors.items():
                info=os.fstat(fd);need(stat.S_ISDIR(info.st_mode),'view directory descriptor required')
                result[name]=(stamp(info)[:5],codex_fd_mount_id(fd),bool(os.fstatvfs(fd).f_flag&os.ST_RDONLY))
            return result
        before=facts()
        target,cwd,git=os.fstat(target_fd),os.fstat(cwd_fd),os.fstat(git_fd)
        need(stamp(target)[:5]==stamp(cwd)[:5]==self._target_identity
             and stamp(git)[:5]==self._git_identity,'mounted objects differ from admitted objects')
        for fd,readonly in ((root_fd,True),(target_fd,False),(git_fd,True)):
            need(bool(os.fstatvfs(fd).f_flag&os.ST_RDONLY) is readonly,'actual mounted write state differs')
        report=codex_git_mount_view(mountinfo,self.target,root_mount=codex_fd_mount_id(root_fd),
            cwd_mount=codex_fd_mount_id(cwd_fd),target_mount=codex_fd_mount_id(target_fd),git_mount=codex_fd_mount_id(git_fd))
        for fd,key in ((root_fd,'rootDevice'),(target_fd,'targetDevice'),(git_fd,'gitDevice')):
            info=os.fstat(fd)
            need((os.major(info.st_dev),os.minor(info.st_dev))==report[key],'mount table and actual object device differ')
        self.current();need(facts()==before,'view descriptors changed during observation');return report

    def close(self):
        errors=[]
        for name in ('_git','_target'):
            fd=getattr(self,name,None);setattr(self,name,None)
            if fd is not None:
                try:os.close(fd)
                except BaseException as error:errors.append(error)
        if errors:raise CodexGitResourceError(errors)


def codex_fd_mount_id(fd):
    """Observe an already-held view FD, not a pathname's claimed mount ID."""
    need(type(fd) is int and fd>=0,'held descriptor required')
    before=stamp(os.fstat(fd))
    info=os.open('/proc/self/fdinfo/'+str(fd),os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
    try:raw=os.read(info,4097)
    finally:os.close(info)
    need(len(raw)<=4096 and stamp(os.fstat(fd))==before,'descriptor changed during mount observation')
    ids=[line.partition(b':')[2].strip() for line in raw.splitlines() if line.partition(b':')[0]==b'mnt_id']
    need(len(ids)==1 and ids[0].isdigit() and 0<int(ids[0])<2**64,'actual mount identity missing')
    return int(ids[0])


def _codex_mount_path(raw):
    from pathlib import PurePosixPath
    result=bytearray();index=0
    escapes={b'040':32,b'011':9,b'012':10,b'134':92}
    while index<len(raw):
        if raw[index]==92:
            token=raw[index+1:index+4];need(token in escapes,'unknown mountinfo escape')
            result.append(escapes[token]);index+=4
        else:result.append(raw[index]);index+=1
    text=result.decode('utf8');path=PurePosixPath(text)
    need(path.is_absolute() and path.anchor=='/' and str(path)==text and '..' not in path.parts
         and len(path.parts)<=64 and len(text)<=4096
         and all(ord(c)>=32 and ord(c)!=127 for c in text),'noncanonical mount path')
    return path


def codex_git_mount_view(raw,target,*,root_mount,cwd_mount,target_mount,git_mount):
    """Validate a measured mount graph; this DATA report grants no entry.

    Actual FD/inode, namespace, propagation and lifecycle binding must be supplied
    by the original native owner. Disjoint writable mounts are only inventoried,
    never authorized as cache, configuration, authentication or socket surfaces.
    """
    from pathlib import PurePosixPath
    need(type(raw) is bytes and 0<len(raw)<=CODEX_MOUNT_MAX_BYTES,'Codex mountinfo bound')
    target_path=_codex_mount_path(os.fsencode(target));git_path=target_path/'.git'
    rows={};points={};lines=raw.splitlines();need(len(lines)<=CODEX_MOUNT_MAX_ROWS,'Codex mount row bound')
    for line in lines:
        fields=line.split();need(len(fields)>=10 and fields.count(b'-')==1,'mountinfo field grammar')
        separator=fields.index(b'-');need(separator>=6 and len(fields)==separator+4,'mountinfo separator grammar')
        need(fields[0].isdigit() and fields[1].isdigit(),'mount identity grammar')
        identifier,parent=int(fields[0]),int(fields[1]);device=fields[2].split(b':')
        need(0<identifier<2**64 and 0<=parent<2**64 and len(device)==2
             and all(v.isdigit() and int(v)<2**32 for v in device),'mount identity/device bound')
        point=_codex_mount_path(fields[4]);source=_codex_mount_path(fields[3])
        options=set(fields[5].split(b','));super_options=set(fields[-1].split(b','))
        need(len(options&{b'ro',b'rw'})==1 and len(super_options&{b'ro',b'rw'})==1,'explicit mount write state required')
        need(not any(token.startswith((b'shared:',b'master:',b'propagate_from:')) for token in fields[6:separator]),
             'mount propagation can change protected view')
        need(identifier not in rows and point not in points,'stacked or duplicate mount identity refused')
        row={'id':identifier,'parent':parent,'point':point,'root':source,'device':tuple(map(int,device)),
             'readonly':b'ro' in options or b'ro' in super_options,'fstype':fields[separator+1]}
        rows[identifier]=row;points[point]=row
    root=points.get(PurePosixPath('/'));work=points.get(target_path);git=points.get(git_path)
    need(root is not None and work is not None and git is not None and root['readonly'] and not work['readonly']
         and git['readonly'],'root/Git readonly and writable admitted target required')
    need(root['parent'] not in rows or root['parent']==root['id'],'visible root-parent cycle refused')
    need(all(type(v) is int and v>0 for v in (root_mount,cwd_mount,target_mount,git_mount))
         and root['id']==root_mount and work['id']==target_mount==cwd_mount and git['id']==git_mount,
         'actual root/cwd/target/Git mount identities differ')
    for row in rows.values():
        chain=set();current=row
        while current is not root:
            need(current['id'] not in chain and len(chain)<=64 and current['parent'] in rows,'invalid mount ancestry')
            chain.add(current['id']);parent=rows[current['parent']]
            need(current['point'].is_relative_to(parent['point']),'mount parent does not contain child')
            current=parent
        need(not row['point'].is_relative_to(git_path) or row['readonly'],'writable Git submount')
    def effective(path):
        for prefix in (path,*path.parents):
            if prefix in points:return points[prefix]
        raise Held('unresolved mount view')
    for row in rows.values():
        if row['readonly'] or row['device']!=git['device']:continue
        source=row['root'];protected=git['root']
        if source.is_relative_to(protected):
            need(effective(row['point'])['readonly'],'writable alias of Git object')
        elif protected.is_relative_to(source):
            alias=row['point']/protected.relative_to(source)
            need(effective(alias)['readonly'],'writable alias of Git ancestor')
    proc=points.get(PurePosixPath('/proc'))
    need(proc is not None and proc['fstype']==b'proc' and proc['readonly'],
         'readonly proc mount required; PID namespace binding remains separate')
    return {'rootMountId':root['id'],'targetMountId':work['id'],'gitMountId':git['id'],
            'rootDevice':root['device'],'targetDevice':work['device'],'gitDevice':git['device'],
            'gitFilesystemRoot':str(git['root']),
            'otherWritableMounts':sorted(str(row['point']) for row in rows.values() if not row['readonly'] and row is not work)}


def codex_process_view(status_raw,uid_map_raw,gid_map_raw,uid):
    """Finite credential observations, not proof of original-child ownership.

    These numeric identity rows do not prove the initial user namespace or
    authenticated root custody. The original owner must bind actual namespace
    objects too. A private mapping needs a separately reviewed custody design.
    """
    need(type(uid) is int and 10000<=uid<=60000 and type(status_raw) is bytes
         and 0<len(status_raw)<=65536,'Codex process metadata bound')
    values={}
    wanted={'Uid','Gid','Groups','NoNewPrivs','CapInh','CapPrm','CapEff','CapBnd','CapAmb'}
    for line in status_raw.splitlines():
        key,separator,value=line.partition(b':')
        if key.decode('ascii',errors='replace') not in wanted:continue
        name=key.decode('ascii');need(separator and name not in values,'duplicate process field')
        values[name]=value.strip()
    need(set(values)==wanted,'complete Codex credentials required')
    for field in ('Uid','Gid'):
        columns=values[field].split()
        need(len(columns)==4 and all(v.isdigit() and int(v)==uid for v in columns),'Codex credential column differs')
    groups=values['Groups'].split()
    need(all(v.isdigit() and int(v)==uid for v in groups) and len(groups)<=1 and values['NoNewPrivs']==b'1',
         'Codex groups/no-new-privileges differ')
    for field in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb'):
        value=values[field]
        need(0<len(value)<=16 and all(c in b'0123456789abcdefABCDEF' for c in value)
             and int(value,16)==0,'Codex capability authority remains')
    for raw in (uid_map_raw,gid_map_raw):
        need(type(raw) is bytes and 0<len(raw)<=4096 and len(raw.splitlines())==1
             and raw.split()==[b'0',b'0',b'4294967295'],'host-root identity mapping not preserved')
    return {'uid':uid,'gid':uid,'identityMapRows':[[0,0,4294967295]],'capabilities':0,'noNewPrivileges':True}


# Owned terminal resources only. No entry/profile, child, cleanup grant or
# operator terminal is selected here. This slice is deliberately unwired.
CODEX_PTY_QUEUE_BYTES=65536
CODEX_PTY_CHUNK_BYTES=4096
# Linux asm-generic/ioctls.h: _IOR('T',0x30,unsigned int). PTY number plus
# devpts device, held alive by our unexposed original master anchor, identifies
# the pair. Generic /dev/ptmx inode metadata alone does not identify a master.
CODEX_PTY_NUMBER_IOCTL=0x80045430


class CodexPtyResourceError(Held):
    def __init__(self,errors):
        self.errors=tuple(errors)
        super().__init__('Codex owned PTY resource retirement unconfirmed')


class CodexSessionPty:
    """Own one fresh PTY and bounded relay queues, never a session/principal.

    All descriptors originate here. No caller FD, path, PID, command, callback,
    profile, environment or purported witness is accepted. The original owner
    may borrow the CLOEXEC slave for its separately authenticated fork/dup2
    path, then retire its parent copy. A leaked slave keeps the stream open.
    We leave kernel-default terminal modes unchanged and mutate no operator
    terminal. Input closure injects no synthetic Ctrl-D or signal. EOF/drain,
    resize readback and close are observations, not child/scope completion.
    The eventual owner still needs actual original-child custody, parent-death
    protection, generation checks, scope retirement and principal reservation.
    """
    def __init__(self):
        import threading
        self._owner_pid=os.getpid()
        self._owner_thread=threading.current_thread()
        self._master=self._slave=self._anchor=None
        self._identities={};self._number=None;self._closed=False
        self._slave_retirement_error=self._retirement_error=None
        self._input=bytearray();self._output=bytearray()
        self._input_closed=self._output_eof=self._hangup=False
        try:
            self._master,self._slave=os.openpty()
            need(self._master>=3 and self._slave>=3,'open standard streams required before PTY construction')
            for name in ('_master','_slave'):
                fd=getattr(self,name);self._identities[name]=self._identity(fd)
                need(stat.S_ISCHR(os.fstat(fd).st_mode) and os.isatty(fd),'fresh terminal descriptors required')
                os.set_inheritable(fd,False)
            self._number=self._pty_number(self._master)
            self._anchor=fcntl.fcntl(self._master,fcntl.F_DUPFD_CLOEXEC,3)
            self._identities['_anchor']=self._identity(self._anchor)
            os.set_blocking(self._master,False)
            self._master_flags=fcntl.fcntl(self._master,fcntl.F_GETFL)
            self._current()
        except BaseException as error:
            try:self._retire(constructing=True)
            except BaseException as cleanup:raise CodexPtyResourceError((error,cleanup)) from error
            raise

    @staticmethod
    def _identity(fd):
        info=os.fstat(fd)
        return (info.st_dev,info.st_ino,info.st_mode,info.st_rdev,info.st_uid,info.st_gid)

    @staticmethod
    def _pty_number(fd):
        import struct
        return struct.unpack('I',fcntl.ioctl(fd,CODEX_PTY_NUMBER_IOCTL,b'\0'*4))[0]

    def _owner(self):
        import threading
        need(os.getpid()==self._owner_pid and threading.current_thread() is self._owner_thread,
             'only original PTY creator process and thread may operate or retire resources')

    def _descriptor_current(self,name):
        fd=getattr(self,name)
        need(fd is not None and self._identity(fd)==self._identities[name]
             and not os.get_inheritable(fd),'owned PTY descriptor identity differs')
        flags=fcntl.fcntl(fd,fcntl.F_GETFL)
        need(flags&os.O_ACCMODE==os.O_RDWR,'owned PTY access differs')
        if name!='_slave':
            need(self._pty_number(fd)==self._number and flags==self._master_flags,
                 'owned PTY master pair or flags differ')
        return fd

    def _current(self):
        self._owner();need(not self._closed,'owned PTY resources already retired')
        # Anchor is never lent. It prevents the original PTY number being
        # recycled when another held slot is accidentally closed/reused.
        self._descriptor_current('_anchor');self._descriptor_current('_master')
        if self._slave is not None:self._descriptor_current('_slave')

    def borrow_slave(self):
        self._current();need(self._slave is not None,'original parent slave already retired')
        return self._slave  # Borrowed: caller must never close/reassign this parent slot.

    def _retire_descriptor(self,name,*,constructing=False):
        fd=getattr(self,name);setattr(self,name,None)
        if fd is None:return
        # Consume the slot BEFORE close. A lost close ACK is never retried on
        # a numeric descriptor that another allocation could now own.
        expected=self._identities.get(name)
        need(constructing and expected is None or self._identity(fd)==expected,
             'replaced PTY descriptor cannot be retired as an original')
        if name!='_slave' and self._number is not None:
            need(self._pty_number(fd)==self._number,'replaced PTY master cannot be retired as an original')
        os.close(fd)

    def retire_parent_slave(self):
        self._owner()
        if self._slave_retirement_error is not None:raise self._slave_retirement_error
        need(not self._closed,'owned PTY resources already retired')
        if self._slave is not None:
            self._current()
            try:self._retire_descriptor('_slave')
            except BaseException as error:
                self._slave_retirement_error=CodexPtyResourceError((error,))
                raise self._slave_retirement_error from error

    def queue_input(self,body):
        self._current()
        need(type(body) is bytes and not self._input_closed and not self._output_eof and not self._hangup
             and len(body)<=CODEX_PTY_QUEUE_BYTES-len(self._input),'PTY input closed or queue exceeds bound')
        self._input.extend(body)

    def finish_input(self):
        self._current();self._input_closed=True

    def take_output(self,maximum):
        self._current()
        need(type(maximum) is int and 0<maximum<=CODEX_PTY_QUEUE_BYTES,'bounded PTY output request required')
        body=bytes(self._output[:maximum]);del self._output[:len(body)]
        return body

    def observation(self):
        self._current()
        return {'inputClosed':self._input_closed,'outputEof':self._output_eof,
                'hangup':self._hangup,'inputPending':len(self._input),'outputPending':len(self._output),
                'drained':self._output_eof and not self._output}

    def resize(self,rows,columns):
        import struct
        import termios
        need(type(rows) is int and type(columns) is int and 0<rows<=65535 and 0<columns<=65535,
             'PTY dimensions must be nonzero unsigned sixteen-bit integers')
        self._current();raw=struct.pack('HHHH',rows,columns,0,0)
        fcntl.ioctl(self._master,termios.TIOCSWINSZ,raw)
        need(fcntl.ioctl(self._master,termios.TIOCGWINSZ,b'\0'*8)==raw,'owned PTY resize readback differs')
        self._current()

    def pump(self,timeout):
        """One bounded nonblocking read and write; no complete-session loop.

        The original lifecycle owner must handle cancellation/disconnect and
        generation fences between calls. A full output queue exerts kernel
        backpressure; nothing is dropped or buffered without a bound.
        """
        import math
        need(type(timeout) in (int,float) and 0<=timeout<=0.05 and math.isfinite(timeout),
             'PTY poll timeout must be finite and at most fifty milliseconds')
        self._current()
        if self._output_eof:return self.observation()
        mask=0
        if len(self._output)<CODEX_PTY_QUEUE_BYTES:mask|=select.POLLIN
        if self._input:mask|=select.POLLOUT
        # poll reports HUP/ERR even with no requested read/write events. A
        # full output queue must not hide disconnect when input is also idle.
        poll=select.poll();poll.register(self._master,mask)
        deadline=time.monotonic()+timeout
        try:events=poll.poll(max(0,min(50,math.ceil((deadline-time.monotonic())*1000))))
        except InterruptedError:return self.observation()
        self._current()
        flags=0
        for fd,event in events:
            need(fd==self._master,'PTY poll returned an unexpected descriptor');flags|=event
        need(not flags&select.POLLNVAL,'owned PTY poll descriptor invalid')
        if flags&select.POLLHUP:self._hangup=True
        if flags&(select.POLLIN|select.POLLHUP|select.POLLERR) and len(self._output)<CODEX_PTY_QUEUE_BYTES:
            try:body=os.read(self._master,min(CODEX_PTY_CHUNK_BYTES,CODEX_PTY_QUEUE_BYTES-len(self._output)))
            except (BlockingIOError,InterruptedError):body=None
            except OSError as error:
                if error.errno!=errno.EIO:raise
                body=b''
            if body==b'':self._output_eof=True
            elif body is not None:self._output.extend(body)
        if flags&select.POLLOUT and self._input and not self._output_eof and not self._hangup:
            try:written=os.write(self._master,self._input[:CODEX_PTY_CHUNK_BYTES])
            except (BlockingIOError,InterruptedError):written=None
            except OSError as error:
                if error.errno!=errno.EIO:raise
                # A write failure is not output EOF. Keep all pending input
                # and let an actual read establish stream termination.
                written=None
            if written is not None:
                need(0<written<=min(CODEX_PTY_CHUNK_BYTES,len(self._input)),'owned PTY write made no valid progress')
                del self._input[:written]
        return self.observation()

    def _retire(self,*,constructing=False):
        self._owner()
        if self._closed:
            if self._retirement_error is not None:raise self._retirement_error
            return
        self._closed=True;errors=[]
        if self._slave_retirement_error is not None:errors.append(self._slave_retirement_error)
        # Preserve the unexposed master anchor until every other slot has
        # had its single identity-checked retirement attempt.
        for name in ('_master','_slave','_anchor'):
            try:self._retire_descriptor(name,constructing=constructing)
            except BaseException as error:errors.append(error)
        self._input.clear();self._output.clear()
        if errors:
            self._retirement_error=CodexPtyResourceError(errors)
            raise self._retirement_error from errors[-1]

    def close(self):
        """Retire resources only. This never releases a session/principal."""
        self._retire()
