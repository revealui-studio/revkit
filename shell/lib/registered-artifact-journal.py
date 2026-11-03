"""Unwired original-worker root journal using the existing execution namespace.

Actual fixed broker publication/CAS and closed evidence paths are implemented.
The original root binding-custody resolver is REQUIRED and has no default. No
request/config-selected directory, process adoption, daemon IPC or execution.
HistoricalReader has no mutation surface. Tests explicitly label fixture broker
and custody; they prove local persistence behavior, not root acceptance.
"""
from abc import ABC, abstractmethod
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

ROOT = Path('/etc/revealfleet/agents/work-executions')
CATEGORIES = frozenset({'prepares','children','protections','launches','outcomes','completions','releases','attestations'})
LIMIT = 65536

class Held(RuntimeError):pass

def need(ok, reason):
    if not ok:raise Held(reason)

def encoded(value):
    return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode()

def sha(raw):return hashlib.sha256(raw).hexdigest()
def hex64(v):return type(v) is str and re.fullmatch('[a-f0-9]{64}',v) is not None

def parse(raw):
    def unique(pairs):
        value={}
        for key,item in pairs:
            need(key not in value,'duplicate-journal-key');value[key]=item
        return value
    def invalid(_):raise Held('nonfinite-journal-number')
    value=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
    need(type(value) is dict and encoded(value)==raw,'canonical-journal-object-required')
    return value

class RootBindingCustody(ABC):
    """Required independently verified immutable root intent/invocation reader.

    verify(binding) must follow fixed root execution/admission/source/manager/
    original invocation records and check their complete closed binding against
    this exact typed ArtifactBinding. It is historical custody, not a live grant:
    it must permit original cleanup receipts after expiry but never adopt PIDs or
    refresh clocks/nonces. Implementing it with caller JSON or a bool is invalid.
    The owning broker composition must supply the implementation; none exists
    in this module.
    """
    @abstractmethod
    def verify(self,binding):...

class HistoricalReader:
    """Read-only immutable custody view; cannot initialize/CAS/publish evidence."""
    def __init__(self,broker,owner,model,binding,custody,*,allowed_repositories):
        need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'actual-root-journal-reader-required')
        need(broker.POLICY==ROOT.parent/'runtime.json' and broker.INSTALL==Path('/usr/local/lib/revkit'),'fixed-broker-custody-namespace-required')
        self._setup(broker,owner,model,binding,custody,allowed_repositories,False)

    def _setup(self,broker,owner,model,binding,custody,repositories,fixture):
        need(isinstance(custody,RootBindingCustody),'original-binding-custody-required')
        need(type(binding) is owner.ArtifactBinding,'typed-artifact-binding-required')
        binding.validate(model,repositories)
        self.b,self.o,self.m,self.binding,self.custody=broker,owner,model,binding,custody
        self.root=broker.POLICY.parent/'work-executions';self.fixture=fixture
        self._initialized=False
        self._verify()

    @classmethod
    def for_tests(cls,broker,owner,model,binding,custody,*,allowed_repositories):
        need(str(broker.POLICY).startswith('/tmp/') and getattr(broker,'EXPLICIT_TEST_ONLY',False) is True
             and getattr(custody,'EXPLICIT_TEST_ONLY',False) is True,'explicit-local-journal-fixtures-required')
        obj=object.__new__(cls);obj._setup(broker,owner,model,binding,custody,allowed_repositories,True)
        return obj

    def _verify(self):
        if not self.fixture:need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'root-custody-reader-required')
        need(self.custody.verify(self.binding) is None,'custody-must-raise-or-return-none')

    def _directory(self,path):
        need(path==self.root or path.is_relative_to(self.root),'fixed-execution-directory-required')
        # Production broker work_execution_read independently verifies root
        # ancestors too; keep exact private namespaces closed at this boundary.
        info=path.lstat()
        expected_uid=os.getuid() if self.fixture else 0
        expected_gid=os.getgid() if self.fixture else 0
        need(stat.S_ISDIR(info.st_mode) and info.st_uid==expected_uid and info.st_gid==expected_gid
             and stat.S_IMODE(info.st_mode)==0o700,'private-journal-directory-custody-required')

    def _phase_path(self):return self.root/'phases'/(self.binding.execution.execution_id+'.json')

    def _evidence_path(self,kind,digest):
        need(kind in CATEGORIES and hex64(digest),'closed-evidence-reference-required')
        return self.root/'artifacts'/self.binding.execution.execution_id/kind/(digest+'.json')

    def _read_raw(self,path):
        self._verify();self._directory(self.root)
        parent=path.parent
        while parent!=self.root:
            self._directory(parent);parent=parent.parent
        raw=self.b.work_execution_read(path,limit=LIMIT,mode=0o600)
        need(type(raw) is bytes and 0<len(raw)<=LIMIT,'bounded-root-evidence-required')
        value=parse(raw);self._verify()
        return raw,value

    def read(self):
        _,value=self._read_raw(self._phase_path())
        need(set(value)==set(self.o.Phase(self.binding.sha256,self.binding.execution.execution_id).body()),'closed-schema5-root-phase-required')
        phase=self.o.Phase(**value);phase.validate(self.binding)
        return phase

    def read_evidence(self,kind,digest):
        raw,value=self._read_raw(self._evidence_path(kind,digest))
        need(sha(raw)==digest,'root-evidence-sha-differs')
        self._evidence_binding(value)
        return raw

    def _evidence_binding(self,value):
        keys=[key for key in ('bindingSha256','binding_sha256') if key in value]
        need(len(keys)==1 and value[keys[0]]==self.binding.sha256,'root-evidence-full-binding-required')
        for key in ('executionId','execution_id'):
            if key in value:need(value[key]==self.binding.execution.execution_id,'evidence-execution-differs')

class RootJournal(HistoricalReader):
    """Only the original root worker may initialize or mutate this journal."""
    def _durable_directories(self,parent):
        # ensure_dir(existing) checks metadata but may follow an interrupted
        # directory rename whose parent fsync was not acknowledged. Confirm
        # every SAME checked ancestor through the namespace entry's parent.
        directories=[];current=parent
        while True:
            self._directory(current);directories.append(current)
            if current==self.root:break
            current=current.parent
        for current in reversed(directories):
            self.b.sync_directory(current.parent)
            self.b.sync_directory(current)
            self._directory(current)

    def _worker(self):
        self._verify()
        if self.fixture:
            self.b.verify_original_test_worker(self.binding.execution)
            return
        execution=self.binding.execution;worker=execution.worker
        need(os.getpid()==worker.pid and worker.uid==worker.euid==worker.gid==worker.egid==0,'original-root-worker-only')
        engine=self.b.INSTALL/'agent-runtime'/execution.runtime_source_sha256/'shell/lib/agent-runtime.py'
        need(sys.argv==[str(engine),'work-execution-worker',execution.execution_id,execution.submission_nonce], 'exact-original-worker-argv-required')
        with self.b.WorkProcessHandle(os.getpid()) as handle:
            need(handle.observe()==(0,worker.birth) and self.b.work_execution_boot()==worker.boot_id,'original-worker-birth-or-boot-differs')

    def initialize(self):
        self._worker();need(not self._initialized,'journal-initialization-already-attempted')
        self._initialized=True
        identifier=self.binding.execution.execution_id
        with self.b.work_execution_lock(identifier,kind='registered'):
            self._worker()
            for directory in (self.root,self.root/'phases'):
                self.b.ensure_dir(directory,mode=0o700);self._directory(directory)
            path=self._phase_path();self._durable_directories(path.parent)
            # The actual manager-admitted worker ALREADY owns schema3 phase2.
            # Consume exactly that predecessor once; missing/later phases never
            # grant initialization, including after a lost schema5 CAS reply.
            previous_raw,previous=self._read_raw(path)
            execution=self.binding.execution
            expected={'schema':3,'executionId':identifier,'intentSha256':execution.intent_sha256,
                'reservationSha256':execution.reservation_sha256,'invocationSha256':execution.invocation_sha256,
                'phase':'invocation-observed','sequence':2}
            need(encoded(previous)==encoded(expected),'exact-original-schema3-handoff-required')
            self._worker()
            phase=self.o.Phase(self.binding.sha256,identifier);phase.validate(self.binding)
            self.b.replace_published(path,encoded(phase.body()),sha(previous_raw))
            need(self.read()==phase,'initial-phase-readback-unconfirmed')
            self._worker()
        return phase

    def compare_and_swap(self,expected_sha256,proposed):
        self._worker();need(hex64(expected_sha256) and type(proposed) is self.o.Phase,'typed-phase-cas-required')
        proposed.validate(self.binding)
        with self.b.work_execution_lock(self.binding.execution.execution_id,kind='registered'):
            current=self.read();self._worker()
            need(current.sha256==expected_sha256 and proposed.name in self.o.ADJACENT[current.name]
                 and proposed.previous_sha256==current.sha256 and proposed.sequence==current.sequence+1,'root-phase-cas-or-adjacency-refused')
            for key in ('prepare_sha256','child_sha256','protection_sha256','launch_sha256','outcome_sha256','completion_sha256','release_sha256'):
                previous=getattr(current,key)
                need(previous is None or getattr(proposed,key)==previous,'root-phase-evidence-cannot-change')
            for key,kind in (('prepare_sha256','prepares'),('child_sha256','children'),('protection_sha256','protections'),('launch_sha256','launches'),('outcome_sha256','outcomes'),('completion_sha256','completions'),('release_sha256','releases')):
                reference=getattr(proposed,key)
                if reference is not None:
                    verified_raw=self.read_evidence(kind,reference)
                    # A visible exact leaf may survive an interrupted publish
                    # before its directory fsync. Confirm SAME bytes durable,
                    # without overwriting or replaying any execution/lease call.
                    self._durable_directories(self._evidence_path(kind,reference).parent)
                    need(self.b.published_replay(self._evidence_path(kind,reference),verified_raw,0o600) is True, 'referenced-evidence-durability-unconfirmed')
            self.b.replace_published(self._phase_path(),encoded(proposed.body()),expected_sha256)
            need(self.read()==proposed,'root-phase-readback-unconfirmed')
            self._worker()

    def publish_evidence(self,kind,digest,raw):
        self._worker()
        need(kind in CATEGORIES and hex64(digest) and type(raw) is bytes and 0<len(raw)<=LIMIT and sha(raw)==digest,'closed-bounded-evidence-publication-required')
        value=parse(raw);self._evidence_binding(value)
        path=self._evidence_path(kind,digest)
        with self.b.work_execution_lock(self.binding.execution.execution_id,kind='registered'):
            self.read();self._worker()
            for directory in (self.root/'artifacts',self.root/'artifacts'/self.binding.execution.execution_id,path.parent):
                self.b.ensure_dir(directory,mode=0o700);self._directory(directory)
            self._durable_directories(path.parent)
            self.b.publish(path,raw,0o600)
            need(self.read_evidence(kind,digest)==raw,'root-evidence-durability-unconfirmed')
            self._worker()
