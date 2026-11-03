"""Concrete original-worker composition; no CLI, adoption or default authority.

Only the original fixed root worker may call Worker.run. All side effects remain
behind current authenticated broker records, exact immutable source modules,
original ChildGrant/PIDFD custody and irreversible owner phase transitions.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import sys
import time

ROOT=Path('/etc/revealfleet/agents/work-executions')
REPOSITORIES=frozenset({'RevealUIStudio/revealui-jv'})
TERMINAL=frozenset({'terminal','completion-pending','completion-recorded','release-pending','released','finished-no-protection'})

class Held(RuntimeError):pass

def need(ok,reason):
    if not ok:raise Held(reason)

def encoded(value):return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def hex64(value):return type(value) is str and re.fullmatch('[a-f0-9]{64}',value) is not None

class Worker:
    """Retain this object BEFORE run, including all partial constructor handles."""
    def __init__(self,api,identifier,nonce):
        self.api=api;self.identifier=identifier;self.nonce=nonce
        self.binding=self.record=self.intent_raw=self.journal=self.owner=None
        self.child=self.child_class=self.capsule=self.store=None
        self.artifact_fds=[];self.source_fds=[];self._attempted=False;self._cancelled=False
        self._operations=set();self._signals={};self._materialization=None
        self._profile_raw=None;self._selection=None;self._retired=False;self._manager_deadline=None

    def request_cancel(self):
        self._cancelled=True
        if self.owner is not None:self.owner.request_cancel()

    def _window(self):
        binding=self.binding;record=self.record
        need(binding is not None and record is not None,'original-worker-context-required')
        now,mono=time.time(),time.monotonic()
        need(type(self._manager_deadline) in (int,float),'original-manager-deadline-required')
        end=min(binding.budget.deadline_monotonic,self._manager_deadline)
        need(record['request']['issuedAt']<=now<record['request']['deadline'] and
             binding.budget.claimed_monotonic<=mono<end,
             'original-worker-window-exhausted')
        return mono

    def _same(self):
        need(self.api.custody.read_intent(self.identifier)==(self.record,self.intent_raw),
             'original-worker-intent-changed')
        need(self.api.custody.verify(self.binding) is None,'original-worker-binding-changed')
        need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0) and 'SUDO_UID' not in os.environ,
             'original-host-root-worker-required')
        execution=self.binding.execution
        need(os.getpid()==execution.worker.pid and self.api.b.work_execution_boot()==execution.worker.boot_id,
             'original-root-worker-or-boot-differs')
        engine=self.api.b.INSTALL/'agent-runtime'/execution.runtime_source_sha256/'shell/lib/agent-runtime.py'
        need(sys.argv==[str(engine),'work-execution-worker',self.identifier,self.nonce]
             and execution.submission_nonce==self.nonce,'exact-original-worker-argv-required')

    def _phase(self):
        phase=self.journal.read();phase.validate(self.binding);return phase

    def _live(self,phase=None,*,verify_child=True):
        mono=self._window();self._same()
        need(mono<min(self.binding.budget.deadline_monotonic,self._manager_deadline)-self.binding.budget.startup_reserve_seconds
             -self.binding.budget.stop_reserve_seconds,'original-runtime-reserves-exhausted')
        need(not self._cancelled,'original-worker-cancelled')
        phase=self._phase() if phase is None else phase
        need(self._phase()==phase,'worker-phase-drift')
        need(self.api.authority.live(self.binding,phase,verify_child=verify_child) is None,
             'actual-live-authority-required')
        self._window();self._same();need(self._phase()==phase,'worker-live-phase-drift')
        return phase

    def _terminal(self,phase=None):
        # Cleanup/completion must survive a late cancellation, never expiry.
        self._window();self._same();phase=self._phase() if phase is None else phase
        need(phase.name in TERMINAL and self._phase()==phase,'durable-terminal-phase-required')
        observed=self.api.o.verify_existing_terminal(self.binding,self.journal,model=self.api.m,
                                                     allowed_repositories=REPOSITORIES)
        need(observed['phaseSha256']==phase.sha256 and observed['terminalDurable'] is True
             and observed['outcomeSha256']==phase.outcome_sha256,'durable-original-outcome-required')
        self._window();self._same();need(self._phase()==phase,'terminal-bookend-drift')
        return observed

    def _progress(self,phase):
        if phase.name in TERMINAL:self._terminal(phase)
        else:self._live(phase,verify_child=phase.name!='running')

    def _local_progress(self,phase):
        # Socket progress must not recursively enter manager/daemon IPC.
        if phase.name in TERMINAL:
            self._terminal(phase);return
        self._window();self._same();need(self._phase()==phase,'rpc-local-phase-drift')
        need(not self._cancelled and not self.api.authority.cancelled(self.binding),'rpc-local-cancelled')
        stored=self.api.b.work_execution_json(self.api.b.POLICY,limit=65536,mode=0o644)
        need(type(stored) is dict and type(stored.get('policy')) is dict and
             stored['policy'].get('sourceSha256')==self.binding.execution.runtime_source_sha256,
             'rpc-public-source-pointer-changed')
        self._window();self._same();need(self._phase()==phase,'rpc-local-bookend-drift')

    def _task_context(self,phase):
        self._live(phase,verify_child=phase.name!='running')
        value=self.api.rpc.call(self.identifier,'task-context',self.record['taskContextAuthorizationSha256'],
            lambda:self._local_progress(phase),binding=self.binding)
        need(type(value) is dict and set(value)=={'taskBindingSha256','binding'}
             and value['taskBindingSha256']==self.record['taskBindingSha256']
             and value['binding']==self.record['taskBinding'],'exact-current-signed-task-context-required')
        self._live(phase,verify_child=phase.name!='running')

    def _directory(self,path):
        info=path.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0
             and stat.S_IMODE(info.st_mode)==0o700,'private-root-operation-directory-required')

    def _publish(self,path,raw,phase):
        need(type(raw) is bytes and 0<len(raw)<=65536 and path.is_relative_to(ROOT/'operations'),
             'closed-root-operation-publication-required')
        self._progress(phase)
        with self.api.b.work_execution_lock(self.identifier,kind='registered',deadline=min(self.binding.budget.deadline_monotonic,self._manager_deadline)):
            self._window();self._same();need(self._phase()==phase,'local-publication-phase-drift')
            if phase.name not in TERMINAL:
                need(not self._cancelled and not self.api.authority.cancelled(self.binding),'publication-cancelled')
            # Only local immutable custody/phase checks under the EID lock.
            # Manager/daemon IPC remains outside the publication lock.
            for directory in (ROOT,ROOT/'operations',path.parent):
                if directory!=ROOT:self.api.b.ensure_dir(directory,mode=0o700)
                self._directory(directory);self.api.b.sync_directory(directory.parent);self.api.b.sync_directory(directory)
            need(not os.path.lexists(path),'original-operation-publication-already-exists')
            self.api.b.publish(path,raw,0o600)
            need(self.api.b.work_execution_read(path,limit=65536,mode=0o600)==raw,'operation-publication-readback-unconfirmed')
            self._window();self._same();need(self._phase()==phase,'local-publication-bookend-drift')
        self._progress(phase)

    def _operation(self,action):
        need(action in {'prepare','bind','release'} and action not in self._operations,'original-unused-lease-operation-required')
        self._operations.add(action);phase=self._phase()
        value=self.api.authority.operation_record(self.binding,phase,action);raw=encoded(value);authorization=sha(raw)
        self._publish(ROOT/'operations'/(authorization+'.json'),raw,phase)
        result=self.api.rpc.call(self.identifier,action,authorization,lambda:self._local_progress(phase),binding=self.binding)
        wanted={'executionId':self.identifier,'generation':self.binding.execution.generation,
                'phase':{'prepare':'preparing','bind':'bound','release':'released'}[action],'launchAuthority':False}
        need(type(result) is dict and set(result)==set(wanted) and result==wanted and result['launchAuthority'] is False,
             'exact-false-authority-lease-ack-required')
        self._progress(phase);return result

    def _complete(self,outcome_sha256):
        need('complete' not in self._operations and hex64(outcome_sha256),'original-unused-completion-right-required')
        self._operations.add('complete');phase=self._phase()
        need(phase.name=='completion-pending' and phase.outcome_sha256==outcome_sha256,
             'exact-durable-completion-pending-required')
        self._terminal(phase)
        token=secrets.token_hex(32)
        value={'schema':1,'kind':'registered-artifact-task-completion-authorization/v1',
            'executionId':self.identifier,'bindingSha256':self.binding.sha256,
            'taskBindingSha256':self.record['taskBindingSha256'],'outcomeSha256':outcome_sha256,
            'authorizationSha256':token}
        self._publish(ROOT/'operations'/self.identifier/(token+'.json'),encoded(value),phase)
        result=self.api.rpc.call(self.identifier,'task-complete',token,lambda:self._local_progress(phase),
                                 binding=self.binding,outcome_sha256=outcome_sha256)
        # The fixed RPC transport checks the complete durable SQL tuple/hash;
        # keep the owning completion projection exact as well.
        need(result['executionId']==self.identifier and result['executionBindingSha256']==self.binding.sha256
             and result['taskBindingSha256']==self.record['taskBindingSha256'] and result['outcomeSha256']==outcome_sha256
             and result['taskId']==self.binding.task.task_id and result['claimantAgentId']==self.binding.task.claimant_agent_id
             and result['status'] in {'completed','failed'} and hex64(result['recordSha256']),
             'exact-durable-task-completion-required')
        self._terminal(phase)
        return self.api.o.CompletionAck(self.binding.sha256,outcome_sha256,self.binding.task.task_id,
            self.binding.task.claimant_agent_id,result['status'],result['recordSha256'],True)

    def _launch(self):
        b=self.binding
        return {'schema':1,'kind':'registered-readonly-node-launch','executionId':self.identifier,
            'bindingSha256':b.sha256,'launchSpecSha256':b.launch.sha256,'profileSha256':b.confinement_profile_sha256,
            'nodeSha256':b.launch.node_tool_sha256,'entrypoint':b.launch.entrypoint,'argv':list(b.launch.argv),'cwd':'.'}

    def _materialization_sha(self,artifact_fd,source_fd,files,launch):
        return sha(self.api.c.canonical({'executionId':self.identifier,'bindingSha256':self.binding.sha256,
            'profileSha256':self.binding.confinement_profile_sha256,
            'artifactDirectoryIdentity':list(self.api.c.stamp(os.fstat(artifact_fd))),
            'runtimeSourceDirectoryIdentity':list(self.api.c.stamp(os.fstat(source_fd))),
            'artifactFiles':files,'launch':launch,'bootId':self.binding.execution.worker.boot_id,
            'deadlineMonotonicUSec':int(self.binding.budget.deadline_monotonic*1000000)}))

    def _factory(self,grant):
        need(grant.binding is self.binding and self.capsule is None and self.child is None,
             'one-original-child-grant-required')
        phase=self._live();need(phase.name=='child-create-pending','original-child-create-phase-required')
        self._task_context(phase)
        policy=self.api.b.work_execution_policy()
        profile,raw=self.api.source_data('registered-artifact-profile.json',policy)
        spec,_=self.api.source_data('registered-artifact-canary.json',policy)
        need(profile==self.record['profile'] and sha(raw)==self.binding.confinement_profile_sha256,
             'actual-root-provider-template-differs')
        selection=self.api.selection(self.record['request'],spec)
        artifact=self.api._artifact(self.record['request'],self.record['admission'],policy,selection,
                                    self.binding.budget.deadline_monotonic)
        need(str(artifact)==self.record['artifactRoot'],'actual-root-artifact-directory-differs')
        source=self.api.b.INSTALL/'agent-runtime'/self.binding.execution.runtime_source_sha256
        self.artifact_fds=self.api.k.root_directory(str(artifact))
        self.source_fds=self.api.k.root_directory(str(source))
        files=selection['files'];launch=self._launch()
        self._materialization=self._materialization_sha(self.artifact_fds[-1],self.source_fds[-1],files,launch)
        worker=self
        class ProducerAuthority(self.api.c.RootAuthority):
            def current(port,execution_id,binding_sha256,profile_sha256,deadline_monotonic,materialization_sha256):
                need((execution_id,binding_sha256,profile_sha256,deadline_monotonic,materialization_sha256)==
                     (worker.identifier,worker.binding.sha256,worker.binding.confinement_profile_sha256,
                      worker.binding.budget.deadline_monotonic,worker._materialization),'exact-root-materialization-context-required')
                need(worker._materialization_sha(worker.artifact_fds[-1],worker.source_fds[-1],files,launch)==materialization_sha256,
                     'held-materialization-input-drift')
                worker._live(phase,verify_child=False)
            def verify_released(port,reservation_raw,reservation_sha256):
                need(type(reservation_raw) is bytes and sha(reservation_raw)==reservation_sha256,'exact-prior-private-uid-record-required')
                old=json.loads(reservation_raw);need(old.get('kind')=='registered-artifact-private-uid-reservation'
                     and old.get('uid')==65000 and old.get('gid')==65000 and hex64(old.get('executionId')),
                     'prior-private-uid-reservation-binding-required')
                prior=worker.api.custody.resolve(old['executionId'])
                need(old['bindingSha256']==prior.sha256 and old['profileSha256']==prior.confinement_profile_sha256
                     and old['bootId']==prior.execution.worker.boot_id,'prior-private-uid-original-binding-differs')
                reader=worker.api.j.HistoricalReader(worker.api.b,worker.api.o,worker.api.m,prior,worker.api.custody,
                                                    allowed_repositories=REPOSITORIES)
                result=worker.api.o.verify_existing_terminal(prior,reader,model=worker.api.m,allowed_repositories=REPOSITORIES)
                need(result['phase']=='released' and result['terminalDurable'] is True and result['taskCompletionRecorded'] is True
                     and result['leaseReleaseRecorded'] is True,'prior-private-uid-original-release-proof-required')
        self.store=self.api.c.RootCapsuleStore(ProducerAuthority())
        self.capsule=self.store.materialize(execution_id=self.identifier,binding_sha256=self.binding.sha256,
            profile_raw=raw,artifact_fd=self.artifact_fds[-1],runtime_source_fd=self.source_fds[-1],artifact_files=files,
            launch=launch,deadline_monotonic=self.binding.budget.deadline_monotonic,boot_id=self.binding.execution.worker.boot_id)
        need(self.capsule.production is True,'actual-root-produced-capsule-required')
        class KernelAuthority(self.api.k.RootAuthority):
            def current(port,binding,capsule_manifest_sha256,reservation_sha256):
                need(binding is worker.binding and (capsule_manifest_sha256,reservation_sha256)==
                     (worker.capsule.manifest_sha256,worker.capsule.reservation_sha256),'exact-root-kernel-capsule-binding-required')
                worker._live(verify_child=False)
        self.child_class=self.api.k.make_child_class(self.api.o)
        try:
            returned=self.child_class(grant,broker=self.api.b,capsule_api=self.api.c,capsule=self.capsule,
                                      authority=KernelAuthority())
            need(grant.child is returned,'original-kernel-child-registration-required')
            return returned
        finally:self.child=grant.child

    def _ports(self):
        worker=self;o=self.api.o
        class Authority:
            def cancelled(port,binding):
                need(binding is worker.binding,'exact-owner-binding-required')
                return worker._cancelled or worker.api.authority.cancelled(binding)
            def current(port,binding,phase,child):
                need(binding is worker.binding and worker._phase()==phase,'exact-original-owner-fence-required')
                if child is not None:
                    need(child is worker.child and worker.child_class is not None and type(child) is worker.child_class
                         and child._grant.binding is binding and child._grant.child is child,'original-kernel-child-object-required')
                worker._task_context(phase)
                return o.CurrentAck(binding.sha256,phase.sha256,phase.child_sha256,True,True,True,True,True)
        class Bridges:
            def prepare(port,binding):
                need(binding is worker.binding,'exact-prepare-binding-required');worker._operation('prepare')
                return o.PrepareAck(binding.sha256,True)
            def bind(port,binding,child_sha):
                need(binding is worker.binding and child_sha==worker._phase().child_sha256,'exact-bind-child-required')
                worker._operation('bind');return o.BindAck(binding.sha256,child_sha,True)
            def complete(port,binding,outcome_sha):
                need(binding is worker.binding,'exact-completion-binding-required');return worker._complete(outcome_sha)
            def release(port,binding,outcome_sha,completion_sha):
                phase=worker._phase();need(binding is worker.binding and phase.outcome_sha256==outcome_sha
                    and phase.completion_sha256==completion_sha,'exact-release-terminal-binding-required')
                worker._operation('release');return o.ReleaseAck(binding.sha256,outcome_sha,completion_sha,True)
        return Authority(),Bridges()

    def _retire(self):
        phase=self._phase();need(phase.name in {'released','finished-no-protection'},'no-retirement-before-durable-task-and-release')
        observed=self.api.o.verify_existing_terminal(self.binding,self.journal,model=self.api.m,allowed_repositories=REPOSITORIES)
        need(observed['terminalDurable'] and observed['taskCompletionRecorded'] and
             (observed['leaseReleaseRecorded'] or phase.name=='finished-no-protection'),'durable-resource-retirement-proof-required')
        if self.child is not None:self.child.close_observers()
        if self.capsule is not None:self.capsule.close_descriptors()
        for slots in (self.artifact_fds,self.source_fds):
            while slots:os.close(slots.pop())
        self._retired=True

    def run(self):
        need(not self._attempted,'original-worker-run-already-attempted');self._attempted=True
        need(hex64(self.identifier) and hex64(self.nonce),'exact-worker-id-and-submission-nonce-required')
        need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0) and 'SUDO_UID' not in os.environ,
             'actual-root-worker-principal-required')
        record,raw=self.api.custody.read_intent(self.identifier)
        source=record['request']['runtimeSourceSha256'];engine=self.api.b.INSTALL/'agent-runtime'/source/'shell/lib/agent-runtime.py'
        need(sys.argv==[str(engine),'work-execution-worker',self.identifier,self.nonce],'fixed-original-worker-command-required')
        self.api.b.work_execution_invocation_claim(self.identifier,self.nonce)
        self.binding=self.api.custody.resolve(self.identifier);self.record,self.intent_raw=self.api.custody.read_intent(self.identifier)
        need(self.record==record and self.intent_raw==raw,'worker-intent-drift-during-invocation-claim')
        claim_raw=self.api.b.work_execution_read(ROOT/'manager'/(self.identifier+'.json'),limit=65536,mode=0o600)
        claim=self.api.b.work_manager_claim_shape(json.loads(claim_raw))
        need(sha(claim_raw)==self.binding.execution.reservation_sha256 and encoded(claim)==claim_raw
             and claim['executionId']==self.identifier and claim['submissionNonce']==self.nonce
             and type(claim['deadlineMonotonicUSec']) is int,'exact-original-manager-claim-required')
        self._manager_deadline=claim['deadlineMonotonicUSec']/1000000
        need(0<self._manager_deadline<=self.binding.budget.deadline_monotonic,'original-manager-window-cannot-renew')
        self.api.k.root_actor(self.binding,self.api.b);self._same();self._window()
        self.journal=self.api.j.RootJournal(self.api.b,self.api.o,self.api.m,self.binding,self.api.custody,
                                          allowed_repositories=REPOSITORIES)
        self.journal.initialize()
        authority,bridges=self._ports()
        self.owner=self.api.o.ArtifactOwner(self.binding,self.journal,bridges,self._factory,authority,time.monotonic,
                                           model=self.api.m,allowed_repositories=REPOSITORIES)
        return self._drive()

    def _drive(self):
        need(self.owner is not None and self.owner.binding is self.binding and self.owner.journal is self.journal,
             'retained-original-owner-required')
        for signum in (signal.SIGTERM,signal.SIGINT):
            self._signals[signum]=signal.getsignal(signum)
            signal.signal(signum,lambda _number,_frame:self.request_cancel())
        failure=None;cleanup_failure=None
        try:
            if self._cancelled:self.owner.request_cancel()
            self.owner.start()
            while self._phase().name=='running':
                self.owner.poll()
                if self._phase().name=='running':time.sleep(min(.025,max(0,self.binding.budget.deadline_monotonic-time.monotonic())))
        except BaseException as error:
            # ArtifactOwner consumes its own original cleanup right. Never run
            # another factory, replay a bridge or adopt a persisted PID here.
            failure=type(error).__name__
            if self.owner._claimed and not self.owner._stop_attempted and self.owner._terminal is None:
                try:self.owner.stop('failure')
                except BaseException as cleanup:cleanup_failure=type(cleanup).__name__
        finally:
            for signum,handler in self._signals.items():signal.signal(signum,handler)
            self._signals.clear()
        phase=self._phase()
        if phase.name in {'released','finished-no-protection'}:self._retire()
        result=self.owner.summary()
        result.update(kind='original-root-artifact-worker-result',workerErrorClass=failure,
            kernelAdapterImplemented=True,cleanupErrorClass=cleanup_failure,originalObserversRetired=self._retired,automaticRetry=False,
            registeredRuntimeAcceptanceEstablished=False)
        return result

def run(api,identifier,nonce):
    # The owning native API must retain this Worker before invoking .run;
    # this convenience function cannot supply that original lifetime guarantee.
    raise Held('native-api-must-retain-original-Worker-before-run')
