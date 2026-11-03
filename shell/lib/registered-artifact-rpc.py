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
        need(type(repositories) in (set,frozenset) and repositories=={'RevealUIStudio/revealui-jv'},'closed-task-repository-required')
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
