"""Pure, unwired original-owner lifecycle for an admitted read-only artifact task.

No CLI, process lookup, fork, exec, signal, RPC or permissive production adapter
exists here. Production must explicitly supply current root/confinement proof,
the existing execution journal, an original child factory and durable task/lease
bridges. Schema1 blocked ownership and its false-authority proofs are untouched.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
import hashlib
import json
import math
import os
from pathlib import PurePosixPath
import re
from typing import Callable, Protocol


class Held(RuntimeError):
    """Keep the existing journal and original handles; never adopt or rerun."""


class StopRequested(Held):
    def __init__(self, reason):
        super().__init__(reason);self.reason=reason


class OutputLimit(Held):pass


def need(ok, reason):
    if not ok:raise Held(reason)


def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode()


def digest(value):return hashlib.sha256(encoded(value)).hexdigest()


def hex64(value):return type(value) is str and re.fullmatch('[a-f0-9]{64}',value) is not None


def number(value):return type(value) in (int,float) and math.isfinite(value)


def relative(value, *, dot=False):
    return (type(value) is str and 0<len(value)<=1024 and '\x00' not in value
            and (dot and value=='.' or value!='.' and all(re.fullmatch('[A-Za-z0-9_][A-Za-z0-9_.-]*',part)
                 and part not in ('.','..') for part in value.split('/'))))


@dataclass(frozen=True)
class Task:
    task_id: str
    claimant_agent_id: str
    claimant_fingerprint: str
    description_sha256: str
    repository: str
    expected_commit: str
    checkout_id: str
    checkout_request_sha256: str

    def validate(self,admission_id,allowed_repositories):
        need(type(self.task_id) is str and 0<len(self.task_id)<=256,'task identifier required')
        need(type(self.claimant_agent_id) is str and re.fullmatch('[0-9A-Za-z_-]{1,128}',self.claimant_agent_id)
             and not self.claimant_agent_id.startswith('revealfleet-work-') and self.claimant_agent_id!=admission_id,
             'ordinary task claimant identity required')
        need(type(self.claimant_fingerprint) is str and re.fullmatch('[1-9A-HJ-NP-Za-km-z]{1,128}',self.claimant_fingerprint),
             'ordinary claimant fingerprint required')
        need(hex64(self.description_sha256) and hex64(self.checkout_request_sha256),
             'task description/checkout digest required')
        need(type(allowed_repositories) in (set,frozenset) and 0<len(allowed_repositories)<=16
             and all(type(value) is str for value in allowed_repositories)
             and type(self.repository) is str and self.repository in allowed_repositories
             and type(self.expected_commit) is str and re.fullmatch('[a-f0-9]{40}',self.expected_commit),
             'task repository/commit required')
        need(type(self.checkout_id) is str and re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',self.checkout_id),
             'task checkout identifier required')


@dataclass(frozen=True)
class LaunchSpec:
    artifact_request_sha256: str
    artifact_sha256: str
    node_tool_sha256: str
    entrypoint: str
    cwd: str
    argv: tuple[str,...]
    expected_stdout_sha256: str
    expected_stderr_sha256: str
    environment: tuple[tuple[str,str],...]=(('NODE_ENV','test'),('TZ','UTC'))

    def validate(self):
        need(all(hex64(value) for value in (self.artifact_request_sha256,self.artifact_sha256,
             self.node_tool_sha256,self.expected_stdout_sha256,self.expected_stderr_sha256)),
             'launch artifact/tool/result digests required')
        need(relative(self.entrypoint) and self.entrypoint.endswith(('.js','.cjs','.mjs'))
             and self.cwd=='.','sealed artifact entrypoint and root cwd required')
        need(type(self.argv) is tuple and len(self.argv)<=64 and all(type(value) is str and
             re.fullmatch('[A-Za-z0-9_./:=@,+-]{1,256}',value) and '://' not in value
             and '..' not in PurePosixPath(value).parts for value in self.argv),'closed argv required')
        need(self.environment==(('NODE_ENV','test'),('TZ','UTC')) and type(self.environment) is tuple,
             'exact nonsecret environment required')

    @property
    def sha256(self):return digest(asdict(self))


@dataclass(frozen=True)
class Budget:
    claimed_monotonic: float
    deadline_monotonic: float
    attempts: int=1
    concurrency: int=1
    total_seconds: int=60
    runtime_seconds: int=50
    startup_reserve_seconds: int=5
    stop_reserve_seconds: int=5
    memory_max_bytes: int=512*1024*1024
    tasks_max: int=8
    cpu_weight: int=10
    stdout_max_bytes: int=8192
    stderr_max_bytes: int=8192
    combined_max_bytes: int=16384

    def validate(self):
        need(number(self.claimed_monotonic) and number(self.deadline_monotonic)
             and 0<self.claimed_monotonic<self.deadline_monotonic
             and self.deadline_monotonic-self.claimed_monotonic<=60,'original sixty-second deadline required')
        exact={'attempts':1,'concurrency':1,'total_seconds':60,'runtime_seconds':50,
               'startup_reserve_seconds':5,'stop_reserve_seconds':5,'memory_max_bytes':512*1024*1024,
               'tasks_max':8,'cpu_weight':10,'stdout_max_bytes':8192,'stderr_max_bytes':8192,
               'combined_max_bytes':16384}
        need(all(type(getattr(self,k)) is int and getattr(self,k)==v for k,v in exact.items()),
             'fixed canary bounds required')


@dataclass(frozen=True)
class ArtifactBinding:
    execution: object  # Exact old model.Binding, not a caller JSON substitute.
    task: Task
    launch: LaunchSpec
    budget: Budget
    confinement_profile_sha256: str
    kind: str='registered-artifact-task'
    profile: str='registered-readonly-node-v1'
    schema: int=2

    def validate(self, model,allowed_repositories):
        need(type(self.execution) is model.Binding,'exact existing execution binding required')
        self.execution.validate()
        need(type(self.task) is Task and type(self.launch) is LaunchSpec and type(self.budget) is Budget,
             'typed immutable task/launch/budget required')
        self.task.validate(self.execution.admission_id,allowed_repositories);self.launch.validate();self.budget.validate()
        need(type(self.schema) is int and self.schema==2 and self.kind=='registered-artifact-task'
             and self.profile=='registered-readonly-node-v1'
             and hex64(self.confinement_profile_sha256),'distinct artifact execution kind required')
        need(self.execution.deadline_monotonic==self.budget.deadline_monotonic,
             'execution deadline cannot be renewed')

    @property
    def sha256(self):return digest(asdict(self))


_EVIDENCE=('prepare_sha256','child_sha256','protection_sha256','launch_sha256',
           'outcome_sha256','completion_sha256','release_sha256')
ADJACENT={
 'invocation-observed':{'prepare-pending'},
 'prepare-pending':{'prepared','stopping','retained-unknown'},
 'prepared':{'child-create-pending','stopping','retained-unknown'},
 'child-create-pending':{'child-gated','stopping','retained-unknown'},
 'child-gated':{'bind-pending','stopping','retained-unknown'},
 'bind-pending':{'protected-gated','stopping','retained-unknown'},
 'protected-gated':{'launch-pending','stopping','retained-unknown'},
 'launch-pending':{'running','stopping','retained-unknown'},
 'running':{'stopping','retained-unknown'},
 'stopping':{'terminal','retained-unknown'},
 'terminal':{'completion-pending'},
 'completion-pending':{'completion-recorded'},
 'completion-recorded':{'release-pending','finished-no-protection'},
 'release-pending':{'released'},
 'released':set(),'finished-no-protection':set(),'retained-unknown':set(),
}


@dataclass(frozen=True)
class Phase:
    binding_sha256: str
    execution_id: str
    name: str='invocation-observed'
    sequence: int=2
    previous_sha256: str|None=None
    prepare_sha256: str|None=None
    child_sha256: str|None=None
    protection_sha256: str|None=None
    launch_sha256: str|None=None
    outcome_sha256: str|None=None
    completion_sha256: str|None=None
    release_sha256: str|None=None
    schema: int=5
    kind: str='registered-artifact-owner-phase/v1'

    def body(self):return asdict(self)

    @property
    def sha256(self):return digest(self.body())

    def validate(self,binding):
        need(type(self.schema) is int and self.schema==5 and self.kind=='registered-artifact-owner-phase/v1'
             and self.binding_sha256==binding.sha256 and self.execution_id==binding.execution.execution_id
             and self.name in ADJACENT and type(self.sequence) is int and 2<=self.sequence<=32,
             'closed artifact phase/binding required')
        need(all(getattr(self,key) is None or hex64(getattr(self,key)) for key in _EVIDENCE),
             'phase evidence digest refused')
        if self.name=='invocation-observed':
            need(self.sequence==2 and self.previous_sha256 is None
                 and all(getattr(self,key) is None for key in _EVIDENCE),'exact initial phase required')
        else:need(self.sequence>2 and hex64(self.previous_sha256),'previous phase digest required')
        if self.name in {'prepared','child-create-pending','child-gated','bind-pending',
                         'protected-gated','launch-pending','running'}:
            need(hex64(self.prepare_sha256),'durable prepare ACK required')
        if self.name in {'child-gated','bind-pending','protected-gated','launch-pending','running'}:
            need(hex64(self.child_sha256),'durable original-child record required')
        if self.name in {'protected-gated','launch-pending','running'}:
            need(hex64(self.protection_sha256),'durable protected bind ACK required')
        if self.name=='running':need(hex64(self.launch_sha256),'durable exec ACK required')
        if self.name in {'terminal','completion-pending','completion-recorded','release-pending',
                         'released','finished-no-protection'}:
            need(hex64(self.outcome_sha256),'durable outcome required')
        if self.name in {'completion-recorded','release-pending','released','finished-no-protection'}:
            need(hex64(self.completion_sha256),'durable task completion ACK required')
        if self.name=='released':need(hex64(self.release_sha256),'durable lease release ACK required')


class Journal(Protocol):
    """Adapter to SAME root execution custody/CAS, never a new admission store.

    publish_evidence is create-only+fsync; read_evidence reads bounded canonical
    bytes from authenticated root custody. No lock may span any other port call.
    """
    def read(self)->Phase:...
    def compare_and_swap(self,expected_sha256:str,proposed:Phase)->None:...
    def publish_evidence(self,kind:str,sha256:str,raw:bytes)->None:...
    def read_evidence(self,kind:str,sha256:str)->bytes:...


@dataclass(frozen=True)
class CurrentAck:
    binding_sha256: str
    phase_sha256: str
    child_record_sha256: str|None
    root_worker_verified: bool
    current_manager_bounds_verified: bool
    ordinary_task_claim_verified: bool
    sealed_launch_verified: bool
    confinement_verified: bool


class Authority(Protocol):
    """Actual root/worker/lease/manager/kernel/task verifier, no default seam.

    Before a child exists confinement_verified means the admitted exact launch
    profile is verified; with a child it must cover real namespace, FS/network,
    same-UID interference and other profile invariants which survive exec.
    """
    def current(self,binding:ArtifactBinding,phase:Phase,child:OriginalArtifactChild|None)->CurrentAck:...
    def cancelled(self,binding:ArtifactBinding)->bool:...


@dataclass(frozen=True)
class PrepareAck:
    binding_sha256: str
    lease_held: bool
    phase: str='preparing'


@dataclass(frozen=True)
class BindAck:
    binding_sha256: str
    child_record_sha256: str
    lease_held: bool
    phase: str='bound'


@dataclass(frozen=True)
class CompletionAck:
    binding_sha256: str
    outcome_sha256: str
    task_id: str
    claimant_agent_id: str
    status: str
    durable_task_record_sha256: str
    durable: bool


@dataclass(frozen=True)
class ReleaseAck:
    binding_sha256: str
    outcome_sha256: str
    completion_sha256: str
    released: bool


@dataclass(frozen=True)
class WrapperIdentity:
    """Original direct bwrap child, NOT its inner Node descendant."""
    pid: int
    uid: int
    birth: str
    parent_pid: int

    def validate(self,binding):
        need(type(self.pid) is int and self.pid>1 and self.pid!=binding.worker.pid
             and type(self.uid) is int and self.uid==65000 and type(self.parent_pid) is int
             and self.parent_pid==binding.worker.pid and type(self.birth) is str
             and re.fullmatch(re.escape(binding.worker.boot_id)+':[0-9]{1,24}',self.birth),
             'original private-UID bwrap wrapper identity required')


def validate_kernel_facts(binding,wrapper,facts):
    fields={'schema','kind','bindingSha256','profileSha256','capsuleManifestSha256','reservationSha256',
        'bwrapSha256','nodeToolSha256','preludeSha256','privateUidDelegationSha256','bootId','hostUid','hostGid',
        'capsuleRoot','wrapper','reaper','innerNode','namespaces','hostNamespaces','uidMap','gidMap','cgroup',
        'nodeExe','nodeRoot','mountInfoSha256','wrapperCommandSha256','nodeCommandSha256','rootReadonly',
        'procReadonly','noNewPrivileges','capabilitiesZero','usernsDisableAssertedByPinnedBwrap'}
    need(type(facts) is dict and set(facts)==fields and type(facts['schema']) is int and facts['schema']==1
         and facts['kind']=='rooted-bwrap-node-profile/v1' and facts['bindingSha256']==binding.sha256
         and facts['profileSha256']==binding.confinement_profile_sha256
         and facts['bootId']==binding.execution.worker.boot_id and type(facts['hostUid']) is int
         and facts['hostUid']==65000 and type(facts['hostGid']) is int and facts['hostGid']==65000,
         'rooted private-UID kernel attestation binding differs')
    for key in ('capsuleManifestSha256','reservationSha256','bwrapSha256','nodeToolSha256','preludeSha256',
                'privateUidDelegationSha256','mountInfoSha256','wrapperCommandSha256','nodeCommandSha256'):
        need(hex64(facts[key]),'rooted profile digest required')
    need(facts['nodeToolSha256']==binding.launch.node_tool_sha256 and facts['wrapper']==asdict(wrapper),
         'actual wrapper/Node tool differs')
    for key in ('capsuleRoot','nodeExe','nodeRoot'):
        value=facts[key];need(type(value) is dict and set(value)=={'device','inode'}
             and all(type(n) is int and n>0 for n in value.values()),'rooted executable/root identity required')
    need(facts['capsuleRoot']==facts['nodeRoot'],'inner Node root differs from actual capsule')
    previous=wrapper.pid;seen={binding.execution.worker.pid,wrapper.pid}
    for key in ('reaper','innerNode'):
        value=facts[key];need(type(value) is dict and set(value)=={'pid','uid','birth','parent_pid'}
             and type(value['pid']) is int and value['pid']>1 and value['pid'] not in seen
             and type(value['uid']) is int and value['uid']==65000 and type(value['parent_pid']) is int
             and value['parent_pid']==previous and type(value['birth']) is str
             and re.fullmatch(re.escape(binding.execution.worker.boot_id)+':[0-9]{1,24}',value['birth']),
             'actual reaper/inner Node lineage differs')
        previous=value['pid'];seen.add(previous)
    keys={'cgroup','ipc','mnt','net','pid','user','uts'}
    for key in ('namespaces','hostNamespaces'):
        value=facts[key];need(type(value) is dict and set(value)==keys and all(type(pair) is list
             and len(pair)==2 and all(type(n) is int and n>0 for n in pair) for pair in value.values()),
             'rooted namespace identities required')
    need(all(facts['namespaces'][key]!=facts['hostNamespaces'][key] for key in keys)
         and encoded(facts['uidMap'])==encoded([[65000,65000,1]])
         and encoded(facts['gidMap'])==encoded([[65000,65000,1]]),'private namespace/map isolation differs')
    group=facts['cgroup'];need(type(group) is dict and set(group)=={'schema','path','bootId','namespace','root','slice','group'}
         and type(group['schema']) is int and group['schema']==1 and group['bootId']==binding.execution.worker.boot_id
         and group['path']=='/system.slice/revealfleet-work-execution-'+binding.execution.execution_id+'.service',
         'actual bounded root execution cgroup differs')
    need(all(facts[key] is True for key in ('rootReadonly','procReadonly','noNewPrivileges','capabilitiesZero',
         'usernsDisableAssertedByPinnedBwrap')),'actual kernel profile incomplete')


class Bridges(Protocol):
    """Production root-authenticated prepare/bind/task-CAS/release, all required.

    complete reads the durable root receipt independently and CASes ONLY the
    bound task+ordinary claimant. It must never equate a service admission with
    an ordinary signing identity. ACK proves durable local task state; external
    best-effort mirrors remain separately observed. No credential reaches JS.
    """
    def prepare(self,binding:ArtifactBinding)->PrepareAck:...
    def bind(self,binding:ArtifactBinding,child_record_sha256:str)->BindAck:...
    def complete(self,binding:ArtifactBinding,outcome_sha256:str)->CompletionAck:...
    def release(self,binding:ArtifactBinding,outcome_sha256:str,completion_sha256:str)->ReleaseAck:...


_GRANT_KEY=object()
_WITNESS_KEY=object()


class ChildGrant:
    """One owner's unpersistable construction capability. Never from PID/JSON."""
    def __init__(self,key,binding):
        need(key is _GRANT_KEY,'only original owner may grant construction')
        self.binding=binding;self.child=None

    def _consume(self,child):
        need(self.child is None,'original construction grant already consumed')
        self.child=child


class OutputChunk:
    def __init__(self,key,child,sequence,stdout,stderr,stdout_eof,stderr_eof):
        need(key is _WITNESS_KEY,'original child output witness required')
        self.child,self.sequence=child,sequence
        self.stdout,self.stderr=stdout,stderr
        self.stdout_eof,self.stderr_eof=stdout_eof,stderr_eof


class LaunchAck:
    def __init__(self,key,child):
        need(key is _WITNESS_KEY,'original child exec witness required')
        self.child=child;self.grant=child._grant
        self.binding_sha256=child._grant.binding.sha256
        self.launch_spec_sha256=child._grant.binding.launch.sha256
        self.confinement_profile_sha256=child._grant.binding.confinement_profile_sha256
        need(child._kernel_witness is not None,'rooted kernel witness required before exec ACK')
        self.kernel_attestation_sha256=child._kernel_witness.sha256


class KernelAttestation:
    def __init__(self,key,child,facts):
        need(key is _WITNESS_KEY,'original rooted kernel witness required')
        self.child,self.grant=child,child._grant;self.raw=encoded(facts)
    @property
    def sha256(self):return hashlib.sha256(self.raw).hexdigest()
    def facts(self):return json.loads(self.raw)


class WaitWitness:
    """Nonserializable result issued once by the original handle's real wait.

    This type itself is not a kernel attestation. The required production child
    adapter must issue it only after original waitpid and exact scope cleanup.
    """
    def __init__(self,key,child,identity,wait_status,natural,cleanup_done,*,sandbox_exit_status,
                 sandbox_status_eof,remaining_private_uid_processes,remaining_cgroup_other_pids):
        need(key is _WITNESS_KEY,'original child wait witness required')
        self.child,self.grant=child,child._grant
        self.identity,self.wait_status=identity,wait_status
        self.natural,self.cleanup_done=natural,cleanup_done
        self.kernel_attestation_sha256=None if child._kernel_witness is None else child._kernel_witness.sha256
        self.sandbox_exit_status,self.sandbox_status_eof=sandbox_exit_status,sandbox_status_eof
        self.remaining_private_uid_processes=remaining_private_uid_processes
        self.remaining_cgroup_other_pids=remaining_cgroup_other_pids


class OriginalArtifactChild(ABC):
    """Required original process adapter; no recover/from_pid/metadata path.

    Register with the grant BEFORE the first possible fork. A constructor which
    fails after a fork must retain/transfer this same object; the owner can still
    reach it through its original grant. Base wrappers permanently consume gate,
    wait and termination attempts before delegation. Implementations must also
    retain actual PIDFD/fork/wait custody and never rediscover a numeric PID.
    """
    def __init__(self,grant):
        need(type(grant) is ChildGrant,'original in-memory construction grant required')
        self._grant=grant;grant._consume(self)
        self._gate_attempted=False;self._terminate_attempted=False
        self._wait=None;self._output_sequence=0
        self._kernel_witness=None

    @abstractmethod
    def observe_gated(self):raise NotImplementedError

    @abstractmethod
    def kernel_attestation(self):raise NotImplementedError

    @abstractmethod
    def _release_original_gate(self,launch_spec):raise NotImplementedError

    @abstractmethod
    def _read_original_output(self,maximum):raise NotImplementedError

    @abstractmethod
    def _poll_original_wait(self):raise NotImplementedError

    @abstractmethod
    def _terminate_original_and_wait(self):raise NotImplementedError

    def release_gate(self,launch_spec):
        need(not self._gate_attempted and self._wait is None,'original gate attempt already consumed')
        self._gate_attempted=True
        return self._release_original_gate(launch_spec)

    def read_output(self,maximum):
        need(type(maximum) is int and maximum>0,'bounded original output request required')
        return self._read_original_output(maximum)

    def poll_exit(self):
        if self._wait is not None:return self._wait
        value=self._poll_original_wait()
        need(value is None or value is self._wait,'only original issued wait witness permitted')
        return value

    def terminate_and_wait(self):
        if self._wait is not None:return self._wait  # Never signal a reaped/reusable PID.
        need(not self._terminate_attempted,'original termination outcome uncertain; never retry')
        self._terminate_attempted=True
        value=self._terminate_original_and_wait()
        need(value is self._wait and value is not None,'original direct wait unconfirmed')
        return value

    def _exec_acknowledged(self):
        need(self._gate_attempted and self._wait is None,'exec ACK without original gate')
        return LaunchAck(_WITNESS_KEY,self)

    def _output(self,stdout=b'',stderr=b'',stdout_eof=False,stderr_eof=False):
        self._output_sequence+=1
        return OutputChunk(_WITNESS_KEY,self,self._output_sequence,stdout,stderr,stdout_eof,stderr_eof)

    def _kernel_attested(self,facts):
        need(self._kernel_witness is None,'original rooted kernel attestation already issued')
        self._kernel_witness=KernelAttestation(_WITNESS_KEY,self,facts);return self._kernel_witness

    def _waited(self,identity,wait_status,*,natural,cleanup_done,sandbox_exit_status,
                sandbox_status_eof,remaining_private_uid_processes,remaining_cgroup_other_pids):
        need(self._wait is None,'original wait outcome already issued')
        self._wait=WaitWitness(_WITNESS_KEY,self,identity,wait_status,natural,cleanup_done,
            sandbox_exit_status=sandbox_exit_status,sandbox_status_eof=sandbox_status_eof,
            remaining_private_uid_processes=remaining_private_uid_processes,
            remaining_cgroup_other_pids=remaining_cgroup_other_pids)
        return self._wait


class ConstructionUncertain(Held):
    def __init__(self,original_child=None):
        super().__init__('factory failed; original construction may be partial')
        self.original_child=original_child


class ArtifactOwner:
    """Functional pure lifecycle. Only this original in-memory owner may act."""
    def __init__(self,binding,journal,bridges,factory,authority,clock,*,model,allowed_repositories):
        need(type(binding) is ArtifactBinding,'typed artifact binding required');binding.validate(model,allowed_repositories)
        need(all(value is not None for value in (journal,bridges,factory,authority,clock,model)),
             'every production dependency must be explicit')
        self.binding,self.journal,self.bridges=binding,journal,bridges
        self.factory,self.authority,self.clock,self.model=factory,authority,clock,model
        self._entered=self._claimed=self._factory_attempted=False
        self._prepare_attempted=self._bind_attempted=self._gate_attempted=False
        self._stop_attempted=self._completion_attempted=self._release_attempted=False
        self._cancelled=False;self._child=None;self._child_record=None;self._grant=None
        self._exec_ack=None;self._terminal=None;self._outcome=None;self._last_clock=None
        self._bridge_active=None
        self._runtime_deadline=None;self._output_sequence=0;self._output_overflow=False
        self._kernel_sha256=None
        self._hashes={'stdout':hashlib.sha256(),'stderr':hashlib.sha256()}
        self._sizes={'stdout':0,'stderr':0};self._eof={'stdout':False,'stderr':False}

    def _now(self):
        value=self.clock()
        need(number(value) and value>=self.binding.budget.claimed_monotonic
             and (self._last_clock is None or value>=self._last_clock),'monotonic clock rewound or invalid')
        self._last_clock=value;return value

    def _read(self):
        phase=self.journal.read()
        need(type(phase) is Phase,'exact artifact journal phase required')
        phase.validate(self.binding);return phase

    def _store(self,kind,facts):
        need(kind in {'prepares','attestations','children','protections','launches','outcomes','completions','releases'},
             'closed existing-execution evidence category required')
        raw=encoded(facts);sha=hashlib.sha256(raw).hexdigest()
        need(len(raw)<=65536,'root artifact evidence size bound')
        self.journal.publish_evidence(kind,sha,raw)
        need(self.journal.read_evidence(kind,sha)==raw,'evidence durability/readback unconfirmed')
        return sha

    def _advance(self,previous,name,**changes):
        need(name in ADJACENT[previous.name],'artifact phase adjacency refused')
        fields=previous.body();fields.update(name=name,sequence=previous.sequence+1,previous_sha256=previous.sha256)
        for key,value in changes.items():
            need(key in _EVIDENCE and (fields[key] is None or fields[key]==value),
                 'immutable execution evidence cannot change')
            fields[key]=value
        proposed=Phase(**fields);proposed.validate(self.binding)
        self.journal.compare_and_swap(previous.sha256,proposed)
        need(self._read()==proposed,'artifact phase durability/readback unconfirmed')
        return proposed

    def _reason(self):
        cancelled=self.authority.cancelled(self.binding)
        need(type(cancelled) is bool,'explicit cancellation observation required')
        if self._cancelled or cancelled:return 'cancel'
        deadline=(self.binding.budget.deadline_monotonic-self.binding.budget.startup_reserve_seconds
                  -self.binding.budget.stop_reserve_seconds)
        if self._runtime_deadline is not None:deadline=min(deadline,self._runtime_deadline)
        if self._now()>=deadline:return 'deadline'
        return None

    def _fence(self,phase):
        reason=self._reason()
        if reason:raise StopRequested(reason)
        ack=self.authority.current(self.binding,phase,self._child)
        need(type(ack) is CurrentAck and ack.binding_sha256==self.binding.sha256
             and ack.phase_sha256==phase.sha256 and ack.child_record_sha256==phase.child_sha256
             and all(getattr(ack,key) is True for key in ('root_worker_verified',
                 'current_manager_bounds_verified','ordinary_task_claim_verified','sealed_launch_verified',
                 'confinement_verified')),'actual root/task/confinement authority unconfirmed')
        reason=self._reason()
        if reason:raise StopRequested(reason)
        need(self._read()==phase,'phase changed across external authority fence')

    def request_cancel(self):
        self._cancelled=True  # Signal handlers can set only this sticky bit.

    def _original(self):
        child=self._child
        need(isinstance(child,OriginalArtifactChild) and type(self._grant) is ChildGrant
             and child._grant is self._grant and self._grant.child is child
             and self._grant.binding is self.binding,'original child handle/grant required')
        return child

    def _bridge(self,name,*args):
        need(self._bridge_active is None,'nested lifecycle bridge forbidden')
        self._bridge_active=name
        try:return getattr(self.bridges,name)(self.binding,*args)
        finally:self._bridge_active=None

    def start(self):
        need(not self._entered,'owner entry already consumed');self._entered=True
        phase=self._read();need(phase.name=='invocation-observed','later phase cannot grant another factory')
        self._fence(phase)
        phase=self._advance(phase,'prepare-pending');self._claimed=True
        try:
            self._fence(phase);self._prepare_attempted=True
            ack=self._bridge('prepare')
            need(type(ack) is PrepareAck and ack.binding_sha256==self.binding.sha256
                 and ack.lease_held is True and ack.phase=='preparing','exact preparing ACK required')
            sha=self._store('prepares',asdict(ack));phase=self._advance(phase,'prepared',prepare_sha256=sha)
            self._fence(phase);phase=self._advance(phase,'child-create-pending');self._fence(phase)
            self._factory_attempted=True;self._grant=ChildGrant(_GRANT_KEY,self.binding)
            try:
                returned=self.factory(self._grant)
                self._child=self._grant.child
                need(returned is self._child and self._child is not None,
                     'factory return differs from its original registered handle')
            except ConstructionUncertain as error:
                self._child=self._grant.child
                need(error.original_child is None or error.original_child is self._child,
                     'partial constructor cannot transfer a foreign handle')
                raise
            except BaseException:
                self._child=self._grant.child;raise
            child=self._original();identity=child.observe_gated()
            need(type(identity) is WrapperIdentity,'typed original bwrap wrapper identity required')
            identity.validate(self.binding.execution)
            kernel=child.kernel_attestation()
            need(type(kernel) is KernelAttestation and kernel.child is child and kernel.grant is self._grant
                 and kernel is child._kernel_witness,'original rooted kernel witness required')
            facts=kernel.facts();validate_kernel_facts(self.binding,identity,facts)
            self._kernel_sha256=self._store('attestations',facts)
            need(self._kernel_sha256==kernel.sha256,'rooted kernel bytes changed')
            self._child_record={'kind':'registered-owned-artifact-child/v1','bindingSha256':self.binding.sha256,
                'executionId':self.binding.execution.execution_id,'child':asdict(identity),
                'launchSpecSha256':self.binding.launch.sha256,'confinementProfileSha256':self.binding.confinement_profile_sha256,
                'kernelAttestationSha256':self._kernel_sha256}
            sha=self._store('children',self._child_record)
            phase=self._advance(phase,'child-gated',child_sha256=sha);self._fence(phase)
            phase=self._advance(phase,'bind-pending');self._fence(phase);self._bind_attempted=True
            ack=self._bridge('bind',phase.child_sha256)
            need(type(ack) is BindAck and ack.binding_sha256==self.binding.sha256
                 and ack.child_record_sha256==phase.child_sha256 and ack.lease_held is True and ack.phase=='bound',
                 'exact protected bind ACK required')
            sha=self._store('protections',asdict(ack))
            phase=self._advance(phase,'protected-gated',protection_sha256=sha);self._fence(phase)
            need(child.observe_gated()==identity,'original gated child changed before launch')
            phase=self._advance(phase,'launch-pending');self._fence(phase)
            self._runtime_deadline=(self.binding.budget.deadline_monotonic-
                self.binding.budget.startup_reserve_seconds-self.binding.budget.stop_reserve_seconds)
            reason=self._reason()
            if reason:raise StopRequested(reason)
            self._gate_attempted=True
            ack=child.release_gate(self.binding.launch)
            need(type(ack) is LaunchAck and ack.child is child and ack.grant is self._grant
                 and ack.binding_sha256==self.binding.sha256 and ack.launch_spec_sha256==self.binding.launch.sha256
                 and ack.confinement_profile_sha256==self.binding.confinement_profile_sha256,
                 'original exact exec/confinement ACK unconfirmed')
            need(ack.kernel_attestation_sha256==self._kernel_sha256,'exec ACK rooted profile differs')
            self._exec_ack=ack
            sha=self._store('launches',{'kind':'original-artifact-exec-ack/v1','bindingSha256':self.binding.sha256,
                'childSha256':phase.child_sha256,'launchSpecSha256':self.binding.launch.sha256,
                'confinementProfileSha256':self.binding.confinement_profile_sha256,
                'kernelAttestationSha256':self._kernel_sha256,
                'launchPendingPhase':phase.body(),'launchPendingPhaseSha256':phase.sha256})
            phase=self._advance(phase,'running',launch_sha256=sha);self._fence(phase)
            return self.summary()
        except BaseException as original:
            self._fail_after_error(original)
            raise

    def _collect(self):
        child=self._original();remaining=self.binding.budget.combined_max_bytes-sum(self._sizes.values())
        frame=child.read_output(max(1,remaining+1))
        need(type(frame) is OutputChunk and frame.child is child and frame.sequence==self._output_sequence+1,
             'original ordered output witness required')
        need(type(frame.stdout) is bytes and type(frame.stderr) is bytes
             and type(frame.stdout_eof) is bool and type(frame.stderr_eof) is bool
             and len(frame.stdout)+len(frame.stderr)<=self.binding.budget.combined_max_bytes+1,
             'original bounded output shape required')
        self._output_sequence=frame.sequence
        overflow=(len(frame.stdout)+len(frame.stderr)>remaining or any(len(getattr(frame,name))>
            getattr(self.binding.budget,name+'_max_bytes')-self._sizes[name] for name in ('stdout','stderr')))
        for name in ('stdout','stderr'):
            value=getattr(frame,name)
            need(not self._eof[name] or not value,'data after original output EOF')
            take=value[:max(0,min(remaining,getattr(self.binding.budget,name+'_max_bytes')-self._sizes[name]))]
            remaining-=len(take)
            self._hashes[name].update(take);self._sizes[name]+=len(take)
            self._eof[name]=self._eof[name] or getattr(frame,name+'_eof')
        if overflow:self._output_overflow=True;raise OutputLimit('bounded task output exceeded')
        return bool(frame.stdout or frame.stderr or frame.stdout_eof or frame.stderr_eof)

    def _wait_facts(self,witness,*,natural):
        child=self._original()
        need(type(witness) is WaitWitness and witness is child._wait and witness.child is child
             and witness.grant is self._grant and witness.cleanup_done is True
             and type(witness.natural) is bool and (not natural or witness.natural is True),
             'only original direct wait and completed cleanup can prove termination')
        identity=witness.identity
        need(type(identity) is WrapperIdentity,'original wrapper wait identity required')
        identity.validate(self.binding.execution)
        if self._child_record is not None:
            need(asdict(identity)==self._child_record['child'],'wait identity differs from original child')
        status=witness.wait_status
        need(type(status) is int and 0<=status<=65535 and (os.WIFEXITED(status) or os.WIFSIGNALED(status)),
             'actual terminal wait status required')
        need(type(witness.remaining_private_uid_processes) is int and witness.remaining_private_uid_processes==0
             and witness.remaining_cgroup_other_pids==() and type(witness.remaining_cgroup_other_pids) is tuple
             and type(witness.sandbox_status_eof) is bool
             and (witness.sandbox_exit_status is None or type(witness.sandbox_exit_status) is int
                  and 0<=witness.sandbox_exit_status<=255),'actual remaining sandbox cleanup/status required')
        if natural:
            need(witness.kernel_attestation_sha256==self._kernel_sha256 and hex64(self._kernel_sha256)
                 and witness.sandbox_status_eof is True
                 and (os.WIFSIGNALED(status) or os.WIFEXITED(status)
                      and os.WEXITSTATUS(status)==witness.sandbox_exit_status),
                 'original wrapper/sandbox natural exit evidence differs')
        return {'kind':'original-worker-bwrap-waitpid/v1','bindingSha256':self.binding.sha256,
                'worker':asdict(self.binding.execution.worker),'child':asdict(identity),
                'directlyWaited':True,'cleanupDone':True,'natural':witness.natural,'waitStatus':status,
                'exitCode':os.WEXITSTATUS(status) if os.WIFEXITED(status) else None,
                'signal':os.WTERMSIG(status) if os.WIFSIGNALED(status) else None,
                'kernelAttestationSha256':witness.kernel_attestation_sha256,
                'sandboxExitStatus':witness.sandbox_exit_status,'sandboxStatusEof':witness.sandbox_status_eof,
                'remainingPrivateUidProcesses':0,'remainingCgroupOtherPids':[]}

    def poll(self):
        need(self._claimed,'no original artifact owner')
        if self._terminal is not None:return self.summary()
        need(self._bridge_active is None,'cannot observe/stop recursively inside lifecycle IPC')
        need(not self._stop_attempted,'original cleanup outcome uncertain')
        try:
            phase=self._read();need(phase.name=='running','running original task required');self._fence(phase)
            self._collect();witness=self._original().poll_exit()
            if witness is None:return self.summary()
            facts=self._wait_facts(witness,natural=True)
            for _ in range(128):
                if all(self._eof.values()):break
                need(self._collect(),'original task output EOF unconfirmed')
            need(all(self._eof.values()),'original task output EOF unconfirmed')
            reason=self._reason()
            if reason:raise StopRequested(reason)
            self._fence(phase)
            if facts['signal'] is not None:reason='signal'
            elif facts['exitCode']!=0:reason='nonzero-exit'
            elif any(self._hashes[name].hexdigest()!=getattr(self.binding.launch,'expected_'+name+'_sha256')
                     for name in ('stdout','stderr')):reason='result-mismatch'
            else:reason='success'
            self._finish(reason,facts)
            return self.summary()
        except BaseException as original:
            self._fail_after_error(original);raise

    def _fail_after_error(self,error):
        if not self._claimed or self._stop_attempted or self._terminal is not None:return
        reason=error.reason if type(error) is StopRequested else 'output-overflow' if isinstance(error,OutputLimit) else \
            'launch-unconfirmed' if self._gate_attempted and self._exec_ack is None else 'failure'
        try:self.stop(reason)
        except BaseException as cleanup:
            raise Held('artifact lifecycle failed; preserve partial journal and original owner') from cleanup

    def stop(self,reason):
        need(reason in {'cancel','deadline','failure','output-overflow','launch-unconfirmed'},'closed stop reason required')
        if self._terminal is not None:return self.summary()
        need(self._bridge_active is None,'unwind lifecycle IPC before original cleanup and terminal bridges')
        need(self._claimed and not self._stop_attempted,'original stop claim already consumed')
        self._stop_attempted=True
        try:
            phase=self._read();phase=self._advance(phase,'stopping')
        except BaseException:
            if self._child is not None:self._original().terminate_and_wait()
            raise
        if not self._factory_attempted:
            need(self._child is None and self._grant is None,'unstarted proof cannot conceal a constructor')
            facts={'kind':'original-worker-artifact-unstarted/v1','bindingSha256':self.binding.sha256,
                   'worker':asdict(self.binding.execution.worker),'factoryAttempted':False,
                   'childCreated':False,'directlyWaited':False,'cleanupDone':True}
        else:
            if self._child is None:
                self._advance(phase,'retained-unknown')
                raise Held('factory attempted without original handle; never infer unstarted/reaped')
            try:facts=self._wait_facts(self._original().terminate_and_wait(),natural=False)
            except BaseException:
                if self._read()==phase:self._advance(phase,'retained-unknown')
                raise
        self._finish(reason,facts,phase=phase)
        return self.summary()

    def _finish(self,reason,facts,*,phase=None):
        if phase is None:
            need(not self._stop_attempted,'terminal transition already consumed');self._stop_attempted=True
            phase=self._advance(self._read(),'stopping')
        success=(reason=='success')
        need(not success or (facts.get('natural') is True and facts.get('exitCode')==0
             and facts.get('signal') is None and self._exec_ack is not None
             and not self._output_overflow and all(self._eof.values())),
             'natural successful exact task outcome required')
        receipt={'schema':1,'kind':'registered-artifact-outcome/v1','binding':asdict(self.binding),
            'bindingSha256':self.binding.sha256,'task':asdict(self.binding.task),
            'launchSpecSha256':self.binding.launch.sha256,'outcome':'succeeded' if success else 'failed',
            'reason':reason,'gateAttempted':self._gate_attempted,'execAcknowledged':self._exec_ack is not None,
            'targetCodeReleased':True if self._exec_ack is not None else None if self._gate_attempted else False,
            'evidence':{key:getattr(phase,key) for key in _EVIDENCE[:4]},
            'proof':facts,'output':{name:{'bytes':self._sizes[name],'sha256':self._hashes[name].hexdigest(),
                'eof':self._eof[name]} for name in ('stdout','stderr')},'outputTruncated':self._output_overflow,
            'modelCalls':0,'credentialDelivery':False}
        try:
            sha=self._store('outcomes',receipt)
            self._terminal=self._advance(phase,'terminal',outcome_sha256=sha)
            self._outcome=receipt
        except BaseException:
            if self._read()==phase:self._advance(phase,'retained-unknown')
            raise
        self.finish_terminal()

    def finish_terminal(self):
        need(self._terminal is not None and self._read()==self._terminal
             and self._terminal.name=='terminal' and not self._completion_attempted,
             'original unused terminal completion right required')
        need(self._now()<self.binding.budget.deadline_monotonic,
             'overall deadline exhausted; durable original cleanup retained without new bridge I/O')
        self._completion_attempted=True
        self._terminal=self._advance(self._terminal,'completion-pending')
        ack=self._bridge('complete',self._terminal.outcome_sha256)
        expected='completed' if self._outcome['outcome']=='succeeded' else 'failed'
        need(type(ack) is CompletionAck and ack.binding_sha256==self.binding.sha256
             and ack.outcome_sha256==self._terminal.outcome_sha256
             and ack.task_id==self.binding.task.task_id and ack.claimant_agent_id==self.binding.task.claimant_agent_id
             and ack.status==expected and ack.durable is True and hex64(ack.durable_task_record_sha256),
             'durable exact ordinary-task completion CAS unconfirmed')
        sha=self._store('completions',asdict(ack))
        self._terminal=self._advance(self._terminal,'completion-recorded',completion_sha256=sha)
        if not self._prepare_attempted:
            self._terminal=self._advance(self._terminal,'finished-no-protection');return self.summary()
        need(self._now()<self.binding.budget.deadline_monotonic,
             'overall deadline exhausted; task ACK retained without new release I/O')
        self._terminal=self._advance(self._terminal,'release-pending');self._release_attempted=True
        ack=self._bridge('release',self._terminal.outcome_sha256,self._terminal.completion_sha256)
        need(type(ack) is ReleaseAck and ack.binding_sha256==self.binding.sha256
             and ack.outcome_sha256==self._terminal.outcome_sha256
             and ack.completion_sha256==self._terminal.completion_sha256 and ack.released is True,
             'exact lease release ACK unconfirmed')
        sha=self._store('releases',asdict(ack))
        self._terminal=self._advance(self._terminal,'released',release_sha256=sha)
        return self.summary()

    def summary(self):
        phase=self._read()
        return {'kind':'pure-original-artifact-owner','executionId':self.binding.execution.execution_id,
            'taskId':self.binding.task.task_id,'phase':phase.name,'phaseSha256':phase.sha256,
            'factoryAttempted':self._factory_attempted,'gateAttempted':self._gate_attempted,
            'execAcknowledged':self._exec_ack is not None,'originalHandleRetained':self._child is not None,
            'terminalDurable':phase.outcome_sha256 is not None,
            'taskCompletionRecorded':phase.completion_sha256 is not None,
            'leaseReleaseRecorded':phase.release_sha256 is not None,
            'outcome':None if self._outcome is None else self._outcome['outcome'],
            'outcomeSha256':phase.outcome_sha256,'newNativeOrModelBudgetAllocated':False,
            'productionAdapterImplemented':False,'registeredRuntimeAcceptanceEstablished':False}


def verify_existing_terminal(binding,journal,*,model,allowed_repositories):
    """Read-only root-evidence finalizer. Never looks up/adopts a process handle.

    Production Journal custody is a required trust boundary. Canonical matching
    JSON alone is not authority: only that adapter may read these proof records.
    Verification follows every child/protection/launch/outcome/task/release
    reference and repeats all reads before returning a finite observation.
    """
    need(type(binding) is ArtifactBinding,'typed terminal binding required')
    binding.validate(model,allowed_repositories)
    phase=journal.read();need(type(phase) is Phase,'exact historical artifact phase required');phase.validate(binding)
    need(phase.name in {'terminal','completion-pending','completion-recorded','release-pending',
                       'released','finished-no-protection'},'durable artifact terminal phase required')
    reads={}
    def record(kind,sha):
        need(hex64(sha),'terminal evidence digest required')
        raw=journal.read_evidence(kind,sha)
        need(type(raw) is bytes and 0<len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==sha,
             'bounded durable root evidence differs')
        def pairs(items):
            value={}
            for key,item in items:
                need(key not in value,'duplicate terminal field');value[key]=item
            return value
        def invalid(value):raise Held('nonfinite terminal evidence')
        try:value=json.loads(raw,object_pairs_hook=pairs,parse_constant=invalid)
        except (UnicodeError,json.JSONDecodeError):raise Held('invalid terminal evidence') from None
        need(type(value) is dict and encoded(value)==raw,'canonical terminal object required')
        reads[kind,sha]=raw;return value
    receipt=record('outcomes',phase.outcome_sha256)
    fields={'schema','kind','binding','bindingSha256','task','launchSpecSha256','outcome','reason',
            'gateAttempted','execAcknowledged','targetCodeReleased','evidence','proof','output',
            'outputTruncated','modelCalls','credentialDelivery'}
    need(set(receipt)==fields and type(receipt['schema']) is int and receipt['schema']==1
         and receipt['kind']=='registered-artifact-outcome/v1' and encoded(receipt['binding'])==encoded(asdict(binding))
         and receipt['bindingSha256']==binding.sha256 and receipt['task']==asdict(binding.task)
         and receipt['launchSpecSha256']==binding.launch.sha256
         and type(receipt['modelCalls']) is int and receipt['modelCalls']==0
         and receipt['credentialDelivery'] is False,'terminal task/source binding differs')
    need(receipt['outcome'] in {'succeeded','failed'} and receipt['reason'] in
         {'success','cancel','deadline','failure','output-overflow','launch-unconfirmed',
          'signal','nonzero-exit','result-mismatch'}
         and (receipt['outcome']=='succeeded')==(receipt['reason']=='success')
         and type(receipt['gateAttempted']) is bool and type(receipt['execAcknowledged']) is bool
         and type(receipt['outputTruncated']) is bool,'terminal outcome grammar differs')
    released=True if receipt['execAcknowledged'] else None if receipt['gateAttempted'] else False
    need(receipt['targetCodeReleased'] is released and
         (not receipt['execAcknowledged'] or receipt['gateAttempted']),'terminal launch claim differs')
    need(receipt['evidence']=={key:getattr(phase,key) for key in _EVIDENCE[:4]},
         'terminal evidence chain differs')
    output=receipt['output'];need(type(output) is dict and set(output)=={'stdout','stderr'},'terminal output shape differs')
    for name,item in output.items():
        need(type(item) is dict and set(item)=={'bytes','sha256','eof'} and type(item['bytes']) is int
             and 0<=item['bytes']<=getattr(binding.budget,name+'_max_bytes') and hex64(item['sha256'])
             and type(item['eof']) is bool,'terminal bounded output differs')
    need(sum(item['bytes'] for item in output.values())<=binding.budget.combined_max_bytes,
         'terminal combined output exceeds bound')
    proof=receipt['proof'];need(type(proof) is dict,'terminal original proof required')
    if proof.get('kind')=='original-worker-artifact-unstarted/v1':
        need(encoded(proof)==encoded({'kind':'original-worker-artifact-unstarted/v1','bindingSha256':binding.sha256,
             'worker':asdict(binding.execution.worker),'factoryAttempted':False,'childCreated':False,
             'directlyWaited':False,'cleanupDone':True}) and phase.child_sha256 is None
             and phase.launch_sha256 is None and receipt['gateAttempted'] is False
             and receipt['outcome']=='failed','original unstarted proof differs')
    else:
        need(set(proof)=={'kind','bindingSha256','worker','child','directlyWaited','cleanupDone','natural',
             'waitStatus','exitCode','signal','kernelAttestationSha256','sandboxExitStatus','sandboxStatusEof',
             'remainingPrivateUidProcesses','remainingCgroupOtherPids'} and proof['kind']=='original-worker-bwrap-waitpid/v1'
             and proof['bindingSha256']==binding.sha256 and encoded(proof['worker'])==encoded(asdict(binding.execution.worker))
             and proof['directlyWaited'] is True and proof['cleanupDone'] is True
             and type(proof['natural']) is bool,'original artifact wait proof differs')
        need(type(proof['child']) is dict and set(proof['child'])=={'pid','uid','birth','parent_pid'},
             'original terminal child identity shape differs')
        identity=WrapperIdentity(**proof['child']);identity.validate(binding.execution)
        status=proof['waitStatus']
        expected_exit=os.WEXITSTATUS(status) if type(status) is int and os.WIFEXITED(status) else None
        expected_signal=os.WTERMSIG(status) if type(status) is int and os.WIFSIGNALED(status) else None
        need(type(status) is int and 0<=status<=65535 and (os.WIFEXITED(status) or os.WIFSIGNALED(status))
             and type(proof['exitCode']) is type(expected_exit) and proof['exitCode']==expected_exit
             and type(proof['signal']) is type(expected_signal) and proof['signal']==expected_signal,
             'original wait status/exit interpretation differs')
        need(type(proof['remainingPrivateUidProcesses']) is int and proof['remainingPrivateUidProcesses']==0
             and proof['remainingCgroupOtherPids']==[] and type(proof['remainingCgroupOtherPids']) is list
             and type(proof['sandboxStatusEof']) is bool
             and (proof['sandboxExitStatus'] is None or type(proof['sandboxExitStatus']) is int
                  and 0<=proof['sandboxExitStatus']<=255),'terminal sandbox cleanup/status differs')
        if proof['natural']:
            need(hex64(proof['kernelAttestationSha256']) and proof['sandboxStatusEof'] is True
                 and (os.WIFSIGNALED(status) or proof['sandboxExitStatus']==proof['exitCode']),
                 'terminal natural wrapper/sandbox status differs')
    if phase.prepare_sha256 is not None:
        need(encoded(record('prepares',phase.prepare_sha256))==encoded(asdict(PrepareAck(binding.sha256,True))),
             'terminal preparing ACK chain differs')
    child=None
    if phase.child_sha256 is not None:
        child=record('children',phase.child_sha256)
        need(child=={'kind':'registered-owned-artifact-child/v1','bindingSha256':binding.sha256,
             'executionId':binding.execution.execution_id,'child':proof['child'],
             'launchSpecSha256':binding.launch.sha256,'confinementProfileSha256':binding.confinement_profile_sha256,
             'kernelAttestationSha256':proof['kernelAttestationSha256']},
             'terminal original-child chain differs')
        kernel=record('attestations',proof['kernelAttestationSha256'])
        validate_kernel_facts(binding,WrapperIdentity(**proof['child']),kernel)
    if phase.protection_sha256 is not None:
        need(child is not None and encoded(record('protections',phase.protection_sha256))==
             encoded(asdict(BindAck(binding.sha256,phase.child_sha256,True))),'terminal protected bind chain differs')
    if phase.launch_sha256 is not None:
        launch=record('launches',phase.launch_sha256)
        need(set(launch)=={'kind','bindingSha256','childSha256','launchSpecSha256','confinementProfileSha256',
             'launchPendingPhase','launchPendingPhaseSha256','kernelAttestationSha256'} and launch['kind']=='original-artifact-exec-ack/v1'
             and launch['bindingSha256']==binding.sha256 and launch['childSha256']==phase.child_sha256
             and launch['launchSpecSha256']==binding.launch.sha256
             and launch['confinementProfileSha256']==binding.confinement_profile_sha256,
             'terminal exec ACK chain differs')
        need(type(launch['launchPendingPhase']) is dict and set(launch['launchPendingPhase'])==set(phase.body()),
             'launch-pending phase evidence shape differs')
        pending=Phase(**launch['launchPendingPhase']);pending.validate(binding)
        need(pending.name=='launch-pending' and pending.sha256==launch['launchPendingPhaseSha256']
             and all(getattr(pending,key)==getattr(phase,key) for key in _EVIDENCE[:3])
             and pending.launch_sha256 is None and receipt['execAcknowledged'] is True
             and launch['kernelAttestationSha256']==proof['kernelAttestationSha256'],
             'irreversible launch-pending chain differs')
    if receipt['outcome']=='succeeded':
        need(all(getattr(phase,key) is not None for key in _EVIDENCE[:4])
             and proof['kind']=='original-worker-bwrap-waitpid/v1' and proof['natural'] is True
             and proof['exitCode']==0 and proof['signal'] is None and receipt['execAcknowledged'] is True
             and proof['sandboxExitStatus']==0 and proof['sandboxStatusEof'] is True
             and receipt['outputTruncated'] is False and all(value['eof'] for value in output.values())
             and all(output[name]['sha256']==getattr(binding.launch,'expected_'+name+'_sha256')
                     for name in ('stdout','stderr')),'terminal successful work proof incomplete')
    if phase.completion_sha256 is not None:
        ack=record('completions',phase.completion_sha256)
        expected='completed' if receipt['outcome']=='succeeded' else 'failed'
        need(set(ack)==set(asdict(CompletionAck('', '', '', '', '', '', False)))
             and ack['binding_sha256']==binding.sha256 and ack['outcome_sha256']==phase.outcome_sha256
             and ack['task_id']==binding.task.task_id and ack['claimant_agent_id']==binding.task.claimant_agent_id
             and ack['status']==expected and ack['durable'] is True and hex64(ack['durable_task_record_sha256']),
             'terminal durable task completion chain differs')
    if phase.release_sha256 is not None:
        need(encoded(record('releases',phase.release_sha256))==encoded(asdict(ReleaseAck(binding.sha256,
             phase.outcome_sha256,phase.completion_sha256,True))),'terminal lease release chain differs')
    need(journal.read()==phase and all(journal.read_evidence(kind,sha)==raw
         for (kind,sha),raw in reads.items()),'terminal evidence changed during read-only verification')
    return {'kind':'existing-artifact-terminal-observation','executionId':binding.execution.execution_id,
            'taskId':binding.task.task_id,'phase':phase.name,'phaseSha256':phase.sha256,
            'outcome':receipt['outcome'],'outcomeSha256':phase.outcome_sha256,'terminalDurable':True,
            'taskCompletionRecorded':phase.completion_sha256 is not None,
            'leaseReleaseRecorded':phase.release_sha256 is not None,'writes':False,
            'processLookupOrHandleAdoption':False,'registeredRuntimeAcceptanceEstablished':False}
