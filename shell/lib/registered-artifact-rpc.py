"""Fixed original-root Unix RPC transport. Inert until private composition.

No subprocess, address/method/env override, ordinary identity, retry or expiry
extension. Historical operator reconciliation is deliberately not this API.
"""
from contextlib import ExitStack
import errno
import hashlib
import json
import math
import os
from pathlib import Path
import pwd
import re
import select
import socket
import stat
import struct
import sys
import time

POLICY=Path('/etc/revealfleet/agents/runtime.json')
INSTALL=Path('/usr/local/lib/revkit')
LIMIT=65536
ACTIONS={'prepare':'work.execution.prepare','bind':'work.execution.bind','release':'work.execution.release',
         'task-context':'work.task.context','task-complete':'work.task.complete'}

class Held(RuntimeError):
    def __init__(self,category,facts=None):
        super().__init__(category);self.facts=facts

def need(ok,reason):
    if not ok:raise Held(reason)

def hex64(value):return type(value) is str and re.fullmatch('[a-f0-9]{64}',value) is not None

def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def unique(pairs):
    value={}
    for key,item in pairs:
        need(key not in value,'duplicate-daemon-rpc-key');value[key]=item
    return value

def stamp(value):
    return (value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,value.st_nlink,
            value.st_size,value.st_mtime_ns,value.st_ctime_ns)

def socket_capture(home,uid,gid):
    """No-follow ancestry and fixed leaf; no body read and no caller address."""
    parts=home.parts[1:]+('.local','share','revealui')
    with ExitStack() as stack:
        fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        stack.callback(os.close,fd);parents=[stamp(os.fstat(fd))[:5]]
        for part in parts:
            nextfd=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fd)
            stack.callback(os.close,nextfd);fd=nextfd;parents.append(stamp(os.fstat(fd))[:5])
        info=os.stat('harness.sock',dir_fd=fd,follow_symlinks=False)
        need(stat.S_ISSOCK(info.st_mode) and info.st_uid==uid and info.st_gid==gid
             and info.st_nlink==1 and stat.S_IMODE(info.st_mode)==0o600,'original-private-daemon-socket-required')
        return tuple(parents),stamp(info)

class _Platform:
    def actor(self):return os.getresuid(),os.getresgid(),os.environ.get('SUDO_UID')
    def pid(self):return os.getpid()
    def argv(self):return list(sys.argv)
    def account(self,uid):
        value=pwd.getpwuid(uid);return value.pw_uid,value.pw_gid,value.pw_dir
    def mono(self):return time.monotonic()
    def wall(self):return time.time()
    def connect_socket(self):return socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    def ready(self,connection,read,write,delay):
        return select.select([connection] if read else [],[connection] if write else [],[connection],delay)

class _Transport:
    def __init__(self,broker,owner,model,journal_api,custody,repositories,platform,fixture):
        need(isinstance(custody,journal_api.RootBindingCustody) and getattr(custody,'b',None) is broker
             and getattr(custody,'fixture',None) is fixture
             and all(callable(getattr(custody,name,None)) for name in ('read_intent','resolve','verify')),
             'concrete-same-root-artifact-custody-required')
        need(type(repositories) in (set,frozenset) and repositories==broker.planning_repositories(),'closed-task-repository-required')
        self.b,self.o,self.m,self.custody=broker,owner,model,custody
        self.repositories,self.p,self.fixture=frozenset(repositories),platform,fixture

    def _actor(self,policy,binding):
        uids,gids,sudo=self.p.actor()
        need(uids==(0,0,0) and gids==(0,0,0),'actual-root-rpc-actor-required')
        if binding is None:
            need(sudo==str(policy['operatorUid']),'configured-sudo-operator-required')
        else:
            execution=binding.execution;worker=execution.worker
            need(sudo is None and self.p.pid()==worker.pid and worker.uid==worker.euid==worker.gid==worker.egid==0,
                 'original-root-worker-required')
            engine=self.b.INSTALL/'agent-runtime'/execution.runtime_source_sha256/'shell/lib/agent-runtime.py'
            need(self.p.argv()==[str(engine),'work-execution-worker',execution.execution_id,execution.submission_nonce],
                 'exact-original-root-worker-argv-required')
            need(self.b.work_execution_boot()==worker.boot_id,'original-worker-boot-changed')

    def call(self,identifier,action,authorization,progress,*,binding=None,outcome_sha256=None):
        facts={'schema':1,'status':'registered-artifact-daemon-rpc-held','action':action if type(action) is str and action in ACTIONS else 'invalid',
               'executionId':identifier if hex64(identifier) else None,'connected':False,'requestSendAttempted':False,'requestBytesSent':0,
               'requestComplete':False,'responseBytes':0,'acknowledgementValidated':False,
               'operationOutcomeUnknown':False,'automaticRetry':False}
        try:
            need(hex64(identifier) and type(action) is str and action in ACTIONS and hex64(authorization)
                 and callable(progress),'closed-artifact-root-rpc-required')
            need((action=='task-complete' and hex64(outcome_sha256)) or
                 (action!='task-complete' and outcome_sha256 is None),'closed-outcome-reference-required')
            need(binding is not None or action=='task-context','typed-worker-artifact-binding-required')
            if binding is not None:
                need(type(binding) is self.o.ArtifactBinding,'typed-worker-artifact-binding-required')
                binding.validate(self.m,self.repositories);self.custody.verify(binding)
                need(binding.execution.execution_id==identifier,'original-execution-binding-differs')
            policy=self.b.work_execution_policy()
            need(type(policy) is dict and type(policy.get('operatorUid')) is int and policy['operatorUid']>0
                 and type(policy.get('operatorHome')) is str and hex64(policy.get('sourceSha256')),
                 'current-root-operator-policy-required')
            home=Path(policy['operatorHome'])
            need(home.is_absolute() and str(home)==policy['operatorHome'] and '..' not in home.parts,
                 'fixed-operator-home-required')
            uid,gid,account_home=self.p.account(policy['operatorUid'])
            need(uid==policy['operatorUid'] and type(gid) is int and gid>0 and account_home==str(home),
                 'current-owner-account-differs')
            self._actor(policy,binding)
            record,root_raw=self.custody.read_intent(identifier)
            need(record['request']['runtimeSourceSha256']==policy['sourceSha256']
                 and record['bootId']==self.b.work_execution_boot(),'original-live-root-source-required')
            if action=='task-context':
                need(authorization==record['taskContextAuthorizationSha256'],'sealed-task-context-scope-required')
            if binding is not None:
                need(binding.execution.intent_sha256==sha(root_raw) and self.custody.resolve(identifier)==binding,
                     'original-root-intent-binding-differs')
            peer=self.b.work_execution_context_peer_shape(record['context']['peer'])
            need(peer['uid']==uid,'sealed-daemon-owner-differs')
            end=min(record['deadlineMonotonic'],self.p.mono()+4.0)
            need(type(end) in (int,float) and math.isfinite(end),'finite-original-rpc-deadline-required')
            progress()
            need(record['request']['issuedAt']<=self.p.wall()<record['request']['deadline']
                 and record['issuedMonotonic']<=self.p.mono()<end,'original-daemon-rpc-window-exhausted')
            path=home/'.local/share/revealui/harness.sock'
            node=socket_capture(home,uid,gid)
            with ExitStack() as stack:
                original=stack.enter_context(self.b.WorkProcessHandle(peer['pid'],deadline=end))
                worker=None
                if binding is not None:
                    worker=stack.enter_context(self.b.WorkProcessHandle(binding.execution.worker.pid,deadline=end))
                connection=stack.enter_context(self.p.connect_socket());connection.setblocking(False)
                def current():
                    progress()  # Original owner checks cancellation; no journal lock is held.
                    self._actor(policy,binding)
                    wall,mono=self.p.wall(),self.p.mono()
                    need(record['request']['issuedAt']<=wall<record['request']['deadline']
                         and record['issuedMonotonic']<=mono<record['deadlineMonotonic'] and mono<end,
                         'original-daemon-rpc-window-exhausted')
                    need(original.observe()==(uid,peer['birth']),'original-daemon-peer-changed')
                    if worker is not None:need(worker.observe()==(0,binding.execution.worker.birth),'original-worker-birth-changed')
                    need(socket_capture(home,uid,gid)==node,'original-daemon-socket-changed')
                    need(self.b.work_execution_policy()==policy,'current-daemon-rpc-policy-changed')
                def ready(read=False,write=False):
                    while True:
                        current()
                        readable,writable,exceptional=self.p.ready(connection,read,write,min(.1,max(0,end-self.p.mono())))
                        current();need(not exceptional,'daemon-rpc-socket-failed')
                        if readable or writable:return
                current();status=connection.connect_ex(str(path))
                need(status in {0,errno.EINPROGRESS,errno.EAGAIN,errno.EWOULDBLOCK},'daemon-rpc-connect-unconfirmed')
                if status!=0:
                    ready(write=True);need(connection.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR)==0,'daemon-rpc-connect-unconfirmed')
                facts['connected']=True
                credentials=struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
                need(credentials==(peer['pid'],uid,gid),'actual-original-daemon-peer-credentials-differ')
                current()
                params={'executionId':identifier,'authorizationSha256':authorization}
                if action=='task-complete':params['outcomeSha256']=outcome_sha256
                # Existing scoped root authorization also correlates this one call;
                # no identity/key, persisted nonce or second execution ID is minted.
                request={'jsonrpc':'2.0','id':authorization,'method':ACTIONS[action],'params':params}
                payload=canonical(request)+b'\n';need(len(payload)<=LIMIT,'root-rpc-request-bound')
                while facts['requestBytesSent']<len(payload):
                    ready(write=True)
                    facts['requestSendAttempted']=True;facts['operationOutcomeUnknown']=True
                    try:sent=connection.send(payload[facts['requestBytesSent']:])
                    except BlockingIOError:continue
                    need(type(sent) is int and 0<sent<=len(payload)-facts['requestBytesSent'],'root-rpc-send-unconfirmed')
                    facts['requestBytesSent']+=sent;facts['operationOutcomeUnknown']=True
                facts['requestComplete']=True;response=bytearray()
                while b'\n' not in response:
                    ready(read=True)
                    try:chunk=connection.recv(4096)
                    except BlockingIOError:continue
                    need(type(chunk) is bytes and chunk and len(response)+len(chunk)<=LIMIT,'root-rpc-response-unavailable-or-oversized')
                    response.extend(chunk);facts['responseBytes']=len(response)
                line,rest=bytes(response).split(b'\n',1)
                need(not rest,'multiple-root-rpc-responses-refused')
                def invalid(_):raise Held('nonfinite-daemon-rpc-response')
                reply=json.loads(line,object_pairs_hook=unique,parse_constant=invalid)
                need(type(reply) is dict and set(reply)=={'jsonrpc','id','result'} and reply['jsonrpc']=='2.0'
                     and reply['id']==authorization,'daemon-rpc-refused-or-acknowledgement-uncertain')
                result=self._result(action,reply['result'],binding,record,root_raw,outcome_sha256)
                facts['acknowledgementValidated']=True;current()
                need(self.custody.read_intent(identifier)==(record,root_raw),'sealed-root-context-changed-during-rpc')
                if binding is not None:self.custody.verify(binding)
                current();facts['operationOutcomeUnknown']=False
                return result
        except BaseException as error:
            # Partial transmission/late ACK never implies rollback or permission to
            # retry; preserve only bounded categories and transmission facts.
            category=str(error) if type(error) is Held else 'root-rpc-transport-unconfirmed'
            raise Held(category,facts) from None

    def _result(self,action,value,binding,record,root_raw,outcome):
        need(type(value) is dict,'closed-daemon-result-required')
        identifier=record['taskBinding']['executionId'];task=record['taskBinding']
        if action in {'prepare','bind','release'}:
            need(set(value)=={'executionId','generation','phase','launchAuthority'}
                 and value['executionId']==identifier and value['generation']==binding.execution.generation
                 and value['phase']=={'prepare':'preparing','bind':'bound','release':'released'}[action]
                 and value['launchAuthority'] is False,'exact-lease-acknowledgement-required')
        elif action=='task-context':
            need(set(value)=={'taskBindingSha256','binding'} and value['taskBindingSha256']==record['taskBindingSha256']
                 and type(value['binding']) is dict and canonical(value['binding'])==canonical(task),
                 'exact-sealed-task-context-acknowledgement-required')
        else:
            keys={'schema','kind','taskId','claimantAgentId','executionId','intentSha256','admissionId',
                  'taskBindingSha256','executionBindingSha256','outcomeSha256','naturalWaitSha256',
                  'rootReceiptSha256','status','eventId','recordSha256'}
            need(set(value)==keys and type(value['schema']) is int and value['schema']==1
                 and value['kind']=='registered-task-completion/v1','closed-task-completion-required')
            for key in ('taskId','claimantAgentId','executionId','intentSha256','admissionId'):
                need(value[key]==task[key],'completion-original-task-binding-differs')
            need(value['taskBindingSha256']==record['taskBindingSha256'] and value['executionBindingSha256']==binding.sha256
                 and value['outcomeSha256']==outcome and value['rootReceiptSha256']==sha(root_raw)
                 and hex64(value['naturalWaitSha256']) and value['naturalWaitSha256']!=outcome
                 and value['status'] in {'completed','failed'} and type(value['eventId']) is int
                 and 0<value['eventId']<2**53 and hex64(value['recordSha256'])
                 and sha(canonical({k:v for k,v in value.items() if k!='recordSha256'}))==value['recordSha256'],
                 'durable-task-completion-acknowledgement-differs')
        return value

def configure(broker,owner,model,journal_api,custody,*,allowed_repositories):
    need(broker.POLICY==POLICY and broker.INSTALL==INSTALL,'fixed-root-rpc-composition-required')
    need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'actual-root-rpc-composition-required')
    return _Transport(broker,owner,model,journal_api,custody,allowed_repositories,_Platform(),False)

def configure_for_tests(broker,owner,model,journal_api,custody,*,allowed_repositories,platform):
    need(getattr(broker,'EXPLICIT_TEST_ONLY',False) is True and getattr(custody,'EXPLICIT_TEST_ONLY',False) is True
         and getattr(platform,'EXPLICIT_TEST_ONLY',False) is True and str(broker.POLICY).startswith('/tmp/'),
         'explicit-root-rpc-fixtures-required')
    return _Transport(broker,owner,model,journal_api,custody,allowed_repositories,platform,True)


CODEX_CONTROL_BYTES = 2048
CODEX_CONTROL_KIND = 'codex-inert-keeper-control/v1'
CODEX_CONTROL_REPLY = 'codex-inert-keeper-control-observation/v1'
CODEX_PEERPIDFD = 77  # asm-generic/socket.h; required Linux ABI, no PID lookup fallback.
CODEX_SCM_PIDFD = 4   # Linux SCM_PIDFD, closed even when unexpected.
_CODEX_CONTROL_KEY = object()


class CodexControlDisconnected(Held):pass


def _codex_peer_pidfd(connection):
    return connection.getsockopt(socket.SOL_SOCKET,CODEX_PEERPIDFD)


def _codex_fresh_socket_identity(owner, name, broker):
    connection = getattr(owner,name)
    try:return stamp(os.fstat(connection.fileno()))[:5]
    except BaseException as error:
        # Newly acquired and not exported: an initial metadata-read failure
        # still owns this allocation. Consume before its first cleanup close.
        setattr(owner,name,None)
        fd = connection.detach()
        try:os.close(fd)
        except BaseException as cleanup:
            owner._construction_errors.append(cleanup)
            raise broker.WorkResourceError((error,cleanup)) from cleanup
        raise


def _codex_retire_socket(owner, name, identity, errors):
    connection = getattr(owner,name);setattr(owner,name,None)
    if connection is None:return
    # Detach before checking: even a stale Python socket object's destructor
    # must never close a foreign descriptor after numeric-FD recycling.
    fd = connection.detach()
    try:
        need(identity is not None and stamp(os.fstat(fd))[:5] == identity,'codex-control-socket-recycled')
        os.close(fd)
    except BaseException as error:errors.append(error)


def _codex_owner(value):
    import threading
    need(value._pid == os.getpid() and value._thread is threading.current_thread(),
         'original-codex-control-owner-required')


class CodexControlPeer:
    """Original connected socket and kernel peer PIDFD; never a child owner."""
    def __init__(self, key, broker, connection, expected):
        import threading
        need(key is _CODEX_CONTROL_KEY,'internal-connected-codex-peer-required')
        self.b,self.connection,self.expected = broker,connection,expected
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.pidfd = self.observer = None
        self.pidfd_identity = None
        self.closed = False;self.error = None
        self._construction_errors = [];self.socket_identity = None
        try:
            self.socket_identity = _codex_fresh_socket_identity(self,'connection',broker)
            connection.setblocking(False);connection.set_inheritable(False)
            connection.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
            credentials = struct.unpack('3i',connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            need(credentials == expected[:3],'codex-kernel-peer-credentials-differ')
            # This newly returned kernel object refers to the actual connected
            # peer, including if its numeric PID was subsequently reused.
            self.pidfd = _codex_peer_pidfd(connection)
            need(type(self.pidfd) is int and self.pidfd >= 3 and not os.get_inheritable(self.pidfd),
                 'original-cloexec-peer-pidfd-required')
            self.pidfd_identity = self._pidfd_identity()
            self._alive_pidfd()
            self.observer = broker.WorkProcessHandle(credentials[0])
            need(self.observer.observe() == (credentials[1],expected[3]),'codex-original-peer-birth-differs')
            self.current()
        except BaseException as error:
            try:self.close()
            except BaseException as cleanup:raise broker.WorkResourceError((error,cleanup)) from cleanup
            raise

    def _pidfd_identity(self, fd=None):
        if fd is None:fd = self.pidfd
        info = os.fstat(fd)
        need(stat.S_IFMT(info.st_mode) == 0,'kernel-peer-pidfd-type-differs')
        return stamp(info)[:5]

    def _pidfd_current(self, fd=None):
        if fd is None:fd = self.pidfd
        need(self.pidfd_identity is not None and self._pidfd_identity(fd) == self.pidfd_identity,
             'original-peer-pidfd-descriptor-replaced')
        directory = os.open('/proc/self/fdinfo',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:
            self.b.WorkProcessHandle._filesystem(directory,0x9fa0)
            raw = self.b.WorkProcessHandle._read_file(directory,str(fd),4096)
        finally:os.close(directory)
        values = [line.partition(b':')[2].strip() for line in raw.splitlines() if line.partition(b':')[0] == b'Pid']
        need(len(values) == 1 and values[0] in {str(self.expected[0]).encode(),b'-1'},'original-peer-pidfd-target-differs')
        need(self._pidfd_identity(fd) == self.pidfd_identity,'original-peer-pidfd-changed-during-observation')

    def _alive_pidfd(self):
        self._pidfd_current()
        poll = select.poll();poll.register(self.pidfd,select.POLLIN|select.POLLHUP)
        if poll.poll(0):raise CodexControlDisconnected('original-codex-control-peer-exited')

    def current(self):
        _codex_owner(self);need(not self.closed,'codex-control-peer-closed')
        self._alive_pidfd()
        need(stamp(os.fstat(self.connection.fileno()))[:5] == self.socket_identity
             and self.observer.observe() == (self.expected[1],self.expected[3]),'original-codex-control-peer-changed')
        poll = select.poll();poll.register(self.connection,select.POLLRDHUP)
        if any(mask & (select.POLLHUP|select.POLLERR|select.POLLNVAL|select.POLLRDHUP) for _,mask in poll.poll(0)):
            raise CodexControlDisconnected('codex-control-connection-lost')
        self._alive_pidfd()

    def send(self, value):
        self.current();raw = canonical(value)
        need(len(raw) <= CODEX_CONTROL_BYTES,'codex-control-send-budget')
        need(self.connection.send(raw) == len(raw),'codex-control-send-uncertain')
        self.current()

    def receive(self, timeout):
        self.current();need(type(timeout) in {int,float} and 0 <= timeout <= .1,'bounded-codex-control-poll-required')
        poll = select.poll();poll.register(self.connection,select.POLLIN|select.POLLHUP)
        poll.register(self.pidfd,select.POLLIN|select.POLLHUP)
        if not poll.poll(max(0,int(timeout*1000))):return None
        self.current()
        ancillary = None;errors = [];value = None
        try:
            raw,ancillary,flags,_ = self.connection.recvmsg(CODEX_CONTROL_BYTES+1,
                socket.CMSG_SPACE(12)+socket.CMSG_SPACE(253*struct.calcsize('i')),socket.MSG_CMSG_CLOEXEC)
            credentials = [];unexpected = False
            for level,kind,data in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS and len(data) == 12:
                    credentials.append(struct.unpack('3i',data))
                else:unexpected = True
            need(not unexpected and not flags & (socket.MSG_TRUNC|socket.MSG_CTRUNC)
                 and credentials == [self.expected[:3]] and 0 < len(raw) <= CODEX_CONTROL_BYTES,
                 'codex-control-credentials-or-frame-differ')
            def invalid(value):raise Held('codex-control-numeric-grammar-differs')
            value = json.loads(raw.decode('utf-8'),object_pairs_hook=unique,parse_float=invalid,parse_constant=invalid)
            need(type(value) is dict and canonical(value) == raw,'canonical-codex-control-frame-required')
            self.current()
        except BaseException as error:errors.append(error)
        finally:
            # Retain every raw ancillary record BEFORE any credential decode.
            # Both delivered FD mechanisms retire each installed FD once, even
            # after malformed credentials/truncation or another close failure.
            if ancillary is not None:
                width = struct.calcsize('i')
                for level,kind,data in ancillary:
                    if level != socket.SOL_SOCKET or kind not in {socket.SCM_RIGHTS,CODEX_SCM_PIDFD}:continue
                    for offset in range(0,len(data)-len(data)%width,width):
                        fd = int.from_bytes(data[offset:offset+width],sys.byteorder,signed=True)
                        try:os.close(fd)
                        except BaseException as error:errors.append(error)
        if len(errors) == 1 and isinstance(errors[0],CodexControlDisconnected):raise errors[0]
        if errors:raise self.b.WorkResourceError(errors) from errors[-1]
        return value

    def close(self):
        _codex_owner(self)
        if self.closed:
            if self.error is not None:raise self.error
            return
        self.closed = True;errors = list(self._construction_errors)
        observer,self.observer = self.observer,None
        if observer is not None:
            try:observer.close()
            except BaseException as error:errors.append(error)
        pidfd,self.pidfd = self.pidfd,None
        if pidfd is not None:
            try:
                # Missing pin means an unexported new allocation whose first
                # metadata capture failed. Otherwise reject a recycled slot.
                if self.pidfd_identity is not None:
                    self._pidfd_current(pidfd)
                os.close(pidfd)
            except BaseException as error:errors.append(error)
        _codex_retire_socket(self,'connection',self.socket_identity,errors)
        if errors:
            self.error = self.b.WorkResourceError(errors)
            raise self.error


class CodexKeeperServer:
    """One root-private listener for one original preparer; no reconnect."""
    def __init__(self, invocation):
        import threading
        api = invocation.api
        need(type(invocation) is api.worker_module.CodexKeeperInvocation and invocation._sealed
             and api.rpc_module.CodexKeeperServer is CodexKeeperServer
             and os.getresuid() == (0,0,0) and os.getresgid() == (0,0,0), 'original-root-codex-keeper-required')
        self.invocation,self.b = invocation,api.b
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.peer = self.listener = None;self._accept_attempted = False
        self._closed = False;self._error = None;self._sequence = 0
        self._construction_errors = []
        self.identifier,self.nonce = invocation.identifier,invocation.nonce
        self.leaf = 'cs-'+self.identifier[:32]+'.sock'
        self.path = str(POLICY.parent/'work-executions'/self.leaf)
        need(len(self.path.encode()) < 108,'bounded-private-codex-socket-required')
        invocation.local_current();invocation.records.current()
        try:
            self.listener = socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET|socket.SOCK_CLOEXEC|socket.SOCK_NONBLOCK)
            self.listener_identity = _codex_fresh_socket_identity(self,'listener',self.b)
            self.listener.setsockopt(socket.SOL_SOCKET,socket.SO_PASSCRED,1)
            self.listener.bind(self.path)  # Existing leaf/ambiguous bind is never adopted or removed.
            self.capture = stamp(os.stat(self.leaf,dir_fd=invocation.records.root,follow_symlinks=False))
            need(stat.S_ISSOCK(self.capture[2]) and self.capture[3:6] == (0,0,1)
                 and stat.S_IMODE(self.capture[2]) == 0o700,'private-original-codex-socket-required')
            invocation.records.current();self.listener.listen(1)
        except BaseException as error:
            try:self.close()
            except BaseException as cleanup:raise self.b.WorkResourceError((error,cleanup)) from cleanup
            raise

    def current(self):
        _codex_owner(self);need(not self._closed,'codex-keeper-listener-closed')
        self.invocation.records.current()
        need(stamp(os.fstat(self.listener.fileno()))[:5] == self.listener_identity and
             stamp(os.stat(self.leaf,dir_fd=self.invocation.records.root,follow_symlinks=False)) == self.capture,
             'original-codex-listener-replaced')
        if self.peer is not None:self.peer.current()

    def accept(self):
        self.current();need(not self._accept_attempted,'codex-control-accept-attempt-consumed')
        self._accept_attempted = True
        end = (self.invocation.request['claimedMonotonicUSec']+5_000_000)/1000000
        poll = select.poll();poll.register(self.listener,select.POLLIN)
        while not poll.poll(25):
            self.invocation.local_current();self.current();need(time.monotonic() < end,'codex-attach-window-exhausted')
        connection,_ = self.listener.accept()
        binding = self.invocation.request['binding']
        self.peer = object.__new__(CodexControlPeer)  # Retained before peer acquisition can fail.
        CodexControlPeer.__init__(self.peer,_CODEX_CONTROL_KEY,self.b,connection,
                                 (binding['preparerPid'],0,0,binding['preparerBirth']))
        while True:
            need(time.monotonic() < end,'codex-attach-window-exhausted')
            value = self.receive(.025)
            if value is not None:
                need(value == 'attach','first-codex-control-message-must-attach');return

    def receive(self, timeout):
        self.current();value = self.peer.receive(timeout)
        if value is None:return None
        need(set(value) == {'schema','kind','requestSha256','nonce','sequence','operation'}
             and type(value['schema']) is int and value['schema'] == 1 and value['kind'] == CODEX_CONTROL_KIND
             and value['requestSha256'] == self.identifier and value['nonce'] == self.nonce
             and type(value['sequence']) is int and value['sequence'] == self._sequence < 256
             and value['operation'] in ({'attach'} if self._sequence == 0 else {'ping','cancel'}),
             'codex-control-context-sequence-or-operation-differs')
        self._sequence += 1;return value['operation']

    def reply(self, state):
        self.current();need(state in {'inert-owned','stopping'},'finite-codex-control-state-required')
        self.peer.send({'schema':1,'kind':CODEX_CONTROL_REPLY,'requestSha256':self.identifier,
            'sequence':self._sequence-1,'state':state,'providerLaunched':False,'principalReleased':False})

    def close(self):
        _codex_owner(self)
        if self._closed:
            if self._error is not None:raise self._error
            return
        self._closed = True;errors = list(self._construction_errors)
        peer,self.peer = self.peer,None
        if peer is not None:
            try:peer.close()
            except BaseException as error:errors.append(error)
        _codex_retire_socket(self,'listener',getattr(self,'listener_identity',None),errors)
        # The original pathname remains as evidence and refuses any adoption.
        if errors:
            self._error = self.b.WorkResourceError(errors)
            raise self._error


class CodexKeeperClient:
    """One original preparer connection; no attach retry after unknown ACK."""
    def __init__(self, submission, observed):
        import threading
        api = submission.api
        need(type(submission) is api.worker_module.CodexKeeperSubmission and submission._acked
             and api.rpc_module.CodexKeeperClient is CodexKeeperClient,'original-acknowledged-codex-submission-required')
        submission.local_current()
        self.submission,self.b = submission,api.b
        self._pid,self._thread = os.getpid(),threading.current_thread()
        self.peer = None;self._attach_attempted = self._closed = False;self._error = None;self._sequence = 0
        self._attach_acked = self._cancel_attempted = False
        self._construction_errors = []
        self.identifier,self.nonce = submission.records.identifier,submission.nonce
        self.leaf = 'cs-'+self.identifier[:32]+'.sock'
        self.path = str(POLICY.parent/'work-executions'/self.leaf)
        self.observed = observed
        self.connection = socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET|socket.SOCK_CLOEXEC|socket.SOCK_NONBLOCK)
        self.connection_identity = _codex_fresh_socket_identity(self,'connection',self.b)

    def attach(self):
        _codex_owner(self);need(not self._closed and not self._attach_attempted,'original-codex-attach-attempt-consumed')
        self._attach_attempted = True
        need(stamp(os.fstat(self.connection.fileno()))[:5] == self.connection_identity,'original-codex-client-socket-replaced')
        end = (self.submission.request['claimedMonotonicUSec']+5_000_000)/1000000
        while True:
            self.submission.local_current();need(time.monotonic() < end,'codex-client-attach-window-exhausted')
            try:info = os.stat(self.leaf,dir_fd=self.submission.records.root,follow_symlinks=False);break
            except FileNotFoundError:time.sleep(.005)
        capture = stamp(info)
        need(stat.S_ISSOCK(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
             and stat.S_IMODE(info.st_mode) == 0o700,'private-codex-listener-required')
        status = self.connection.connect_ex(self.path)
        need(status in {0,errno.EINPROGRESS},'codex-client-connect-uncertain')
        if status:
            poll = select.poll();poll.register(self.connection,select.POLLOUT)
            need(poll.poll(max(0,int((end-time.monotonic())*1000))) and
                 self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_ERROR) == 0,'codex-client-connect-uncertain')
        self.submission.records.current()
        need(stamp(os.fstat(self.connection.fileno()))[:5] == self.connection_identity,'codex-client-socket-changed-during-connect')
        need(stamp(os.stat(self.leaf,dir_fd=self.submission.records.root,follow_symlinks=False)) == capture,
             'codex-listener-changed-during-connect')
        process = self.b.WorkProcessHandle(self.observed['mainPid'])
        try:birth = process.observe();need(birth[0] == 0,'root-codex-keeper-peer-required')
        finally:process.close()
        self.peer = object.__new__(CodexControlPeer)
        connection,self.connection = self.connection,None
        CodexControlPeer.__init__(self.peer,_CODEX_CONTROL_KEY,self.b,connection,
                                 (self.observed['mainPid'],0,0,birth[1]))
        self.submission.verify_keeper_observation(self.observed)
        value = self._exchange('attach',end);self._attach_acked = True
        return value

    def _exchange(self, operation, end):
        _codex_owner(self);need(not self._closed,'codex-client-closed');self.submission.local_current()
        sequence = self._sequence;self._sequence += 1  # Consume before transmission.
        self.peer.send({'schema':1,'kind':CODEX_CONTROL_KIND,'requestSha256':self.identifier,
            'nonce':self.nonce,'sequence':sequence,'operation':operation})
        while True:
            need(time.monotonic() < end,'codex-control-acknowledgement-uncertain')
            value = self.peer.receive(.025)
            if value is None:continue
            need(set(value) == {'schema','kind','requestSha256','sequence','state','providerLaunched','principalReleased'}
                 and type(value['schema']) is int and value['schema'] == 1 and value['kind'] == CODEX_CONTROL_REPLY
                 and value['requestSha256'] == self.identifier and type(value['sequence']) is int
                 and value['sequence'] == sequence and value['state'] == ('stopping' if operation == 'cancel' else 'inert-owned')
                 and value['providerLaunched'] is False and value['principalReleased'] is False,
                 'codex-control-observation-differs')
            self.submission.local_current();return value

    def cancel(self):
        need(self._attach_acked and self.peer is not None and not self._cancel_attempted,
             'original-codex-client-cancellation-not-available')
        self._cancel_attempted = True
        return self._exchange('cancel',min(time.monotonic()+4,self.submission.deadline))

    def close(self):
        _codex_owner(self)
        if self._closed:
            if self._error is not None:raise self._error
            return
        self._closed = True;errors = list(self._construction_errors)
        peer,self.peer = self.peer,None
        if peer is not None:
            try:peer.close()
            except BaseException as error:errors.append(error)
        _codex_retire_socket(self,'connection',getattr(self,'connection_identity',None),errors)
        if errors:
            self._error = self.b.WorkResourceError(errors)
            raise self._error
