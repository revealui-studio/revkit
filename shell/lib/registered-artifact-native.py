"""Uninstalled fixed artifact broker composition. No plugin/path/runner options.

Root metadata provisioning and record/phase routing are concrete. Original
worker composition is defined separately below; no old blocked-child fallback,
reconstructed process owner, source adoption or implicit execution retry exists.
"""
from dataclasses import asdict
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import time

ROOT=Path('/etc/revealfleet/agents/work-executions')
def repositories(broker):
    """Owner-bound planning repository set; Denied while the policy binding is absent."""
    return broker.planning_repositories()

def render_planning(value,broker):
    """Public canary data names the planning repository by placeholder only."""
    repository=broker.planning_repository()["repository"]
    def render(item):
        if type(item) is dict:return {key:render(entry) for key,entry in item.items()}
        if type(item) is list:return [render(entry) for entry in item]
        if type(item) is str:return item.replace(broker.PLANNING_TOKEN,repository)
        return item
    return render(value)
SOURCE_DATA=frozenset({'registered-artifact-profile.json','registered-artifact-canary.json'})

class Held(RuntimeError):pass

def need(ok,reason):
    if not ok:raise Held(reason)

def encoded(value):return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def hex64(value):return type(value) is str and re.fullmatch('[a-f0-9]{64}',value) is not None

def parse(raw):
    def unique(pairs):
        value={}
        for key,item in pairs:
            need(key not in value,'duplicate-artifact-broker-field');value[key]=item
        return value
    def invalid(_):raise Held('nonfinite-artifact-broker-number')
    value=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
    need(type(value) is dict and encoded(value)==raw,'canonical-artifact-broker-object-required')
    return value


def source_task_binding(request,profile_sha256,selection):
    """Pure projection only; signed SQL reservation is verified independently."""
    task=request['task'];identifier=sha(encoded(request))
    return {'schema':1,'kind':'registered-artifact-task-binding/v1','taskId':task['taskId'],
        'executionId':identifier,'intentSha256':identifier,'admissionId':request['admissionId'],
        'claimantAgentId':task['claimantAgentId'],'claimantFingerprint':task['claimantFingerprint'],
        'descriptionSha256':task['descriptionSha256'],'generation':request['generation'],'incarnation':request['incarnation'],
        'runtimeSourceSha256':request['runtimeSourceSha256'],'repository':task['repository'],'expectedCommit':task['expectedCommit'],
        'checkoutId':task['checkoutId'],'checkoutRequestSha256':task['checkoutRequestSha256'],
        'artifactRequestSha256':request['artifactRequestSha256'],'artifactSha256':request['artifactSha256'],
        'profileSha256':profile_sha256,'expectedStdoutSha256':selection['expectedStdoutSha256'],
        'expectedStderrSha256':selection['expectedStderrSha256'],'issuedAt':request['issuedAt'],'deadline':request['deadline']}


def selected_canary(request,spec):
    """Exact first profile/workload, not a generic command executor."""
    positive=(request['argv']==spec['argv'])
    negative=(request['argv']==spec['controlledFailure']['argv'])
    need(positive != negative,'reviewed-canary-arguments-required')
    selected=spec if positive else spec['controlledFailure']
    description=selected['taskDescription']
    need(request['task']['descriptionSha256']==sha(description.encode('utf-8'))
         and request['task']['repository']==spec['repository'] and request['task']['expectedCommit']==spec['expectedCommit']
         and request['entrypoint']==spec['entrypoint'] and request['cwd']==spec['cwd']
         and request['environment']==spec['environment'],'reviewed-canary-task-source-differs')
    files=dict(spec['files'])
    if negative:files.update(selected['additionalAuthoredData'])
    return {'negative':negative,'files':files,'expectedStdoutSha256':selected['expectedStdoutSha256'],
        'expectedStderrSha256':selected['expectedStderrSha256']}


def sealed_artifact_files(selection):
    files={name:{'mode':row['mode'],'sha256':row['sha256']} for name,row in selection['files'].items()}
    for name in list(files):
        parts=name.split('/')
        for index in range(1,len(parts)):files['/'.join(parts[:index])]={'mode':0o550,'directory':True}
    return files


def configure(broker,*,model,owner,intent,mapper,capsule,kernel,journal,custody,queries,authority,rpc,worker):
    need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'actual-root-artifact-composition-required')
    need(broker.POLICY==ROOT.parent/'runtime.json' and broker.INSTALL==Path('/usr/local/lib/revkit'),'fixed-artifact-root-namespace-required')
    return ArtifactAPI(broker,model,owner,intent,mapper,capsule,kernel,journal,custody,queries,authority,rpc,worker)

class ArtifactAPI:
    def __init__(self,b,model,owner,intent,mapper,capsule,kernel,journal,custody,queries,authority,rpc,worker):
        self.b,self.m,self.o,self.i,self.mapping=b,model,owner,intent,mapper
        self.c,self.k,self.j=capsule,kernel,journal
        self.custody=custody.configure(b,owner,model,intent,journal,allowed_repositories=repositories(b))
        self.authority=authority.configure(b,owner,model,journal,self.custody,kernel_api=kernel,
            capsule_api=capsule,allowed_repositories=repositories(b))
        self.queries=queries.QueryService(b,owner,model,journal,self.custody,allowed_repositories=repositories(b))
        self.rpc=rpc.configure(b,owner,model,journal,self.custody,allowed_repositories=repositories(b))
        self.worker_module=worker
        self.rpc_module=rpc
        self._workers={}
        self._codex_workers={};self._codex_submissions={}

    def codexKeeperPrepare(self,relative,admission,deadline):
        # A future reviewed entry branch may call this original-only port.
        # Ordinary enter is deliberately not wired while provider/state/kernel
        # contracts remain unqualified. No record/argument can reconstruct it.
        original=self.worker_module.CodexKeeperSubmission(self,relative,admission,deadline)
        need(original.nonce not in self._codex_submissions,'codex-preparation-already-owned')
        self._codex_submissions[original.nonce]=original
        original.prepare();return original

    def codexKeeper(self,identifier,nonce):
        need(hex64(identifier) and hex64(nonce) and identifier not in self._codex_workers,
             'original-codex-worker-already-owned')
        original=self.worker_module.CodexKeeperWorker(self,identifier,nonce)
        self._codex_workers[identifier]=original
        return original.run()

    def codexChildReaper(self,worker):
        # Original-only resource producer. No entry/control operation selects it.
        return self.k.CodexChildReaper.create(worker)

    def codexPayloadCgroup(self,worker):
        return self.k.CodexPayloadCgroup.create(worker)

    def codexPayloadLifetime(self,worker):
        return self.worker_module.CodexPayloadLifetime.create(worker)

    def _actor(self,*,operator=False,current=False):
        need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'root-artifact-principal-required')
        if current:
            policy=self.b.work_execution_policy()
        else:
            policy=self.b.work_execution_json(self.b.POLICY,limit=65536,mode=0o644)['policy']
        if operator:self.b.work_execution_operator(policy)
        return policy

    def source_data(self,name,policy):
        need(name in SOURCE_DATA,'closed-artifact-source-data-required')
        stored=self.b.work_execution_json(self.b.POLICY,limit=65536,mode=0o644)
        need(stored['policy']==policy,'source-data-policy-drift')
        key='shell/lib/'+name;need(key in stored['files'],'artifact-source-data-not-in-accepted-generation')
        raw=self.b.work_execution_read(self.b.INSTALL/'agent-runtime'/policy['sourceSha256']/key,65536,0o644)
        need(sha(raw)==stored['files'][key],'accepted-artifact-source-data-sha-differs')
        value=parse(raw)
        if name=="registered-artifact-canary.json":value=render_planning(value,self.b)
        need(self.b.work_execution_json(self.b.POLICY,limit=65536,mode=0o644)==stored,'source-data-bookend-drift')
        return value,raw

    def _artifact(self,request,admission,policy,selection,deadline):
        path=self.b.POLICY.parent/'work-artifacts'/(request['artifactRequestSha256']+'.json')
        raw=self.b.work_execution_read(path,limit=self.b.WORK_ARTIFACT_REQUEST_BYTES,mode=0o600);record=parse(raw)
        need(set(record)=={'state','request'} and record['state']=='complete','complete-schema1-artifact-required')
        artifact=record['request'];self.b.work_artifact_request(artifact,policy,deadline=deadline)
        need(type(artifact['schema']) is int and artifact['schema']==1 and sha(encoded(artifact))==request['artifactRequestSha256']
             and artifact['artifactSha256']==request['artifactSha256'],'actual-artifact-request-binding-differs')
        need(all(artifact[key]==admission[key] for key in ('role','repository','checkoutId','checkoutRequestSha256')),
             'actual-artifact-admission-checkout-differs')
        need(artifact['files']==sealed_artifact_files(selection),'artifact-is-not-exact-reviewed-canary-input')
        root=self.b.INSTALL/'work-artifacts'/str(admission['uid'])/request['artifactRequestSha256']
        self.b.work_artifact_verify(root,artifact,admission['uid'],deadline=deadline)
        need(self.b.work_execution_read(path,limit=self.b.WORK_ARTIFACT_REQUEST_BYTES,mode=0o600)==raw,'artifact-record-drift')
        return root

    def _positive_predecessor(self,spec):
        policy=self._actor(current=True)
        _,profile_raw=self.source_data('registered-artifact-profile.json',policy)
        expected_artifact=self.b.source_digest(sealed_artifact_files({'files':spec['files']}))
        directory=ROOT/'capsules'
        need(directory.is_dir(),'controlled-failure-requires-positive-released-proof')
        info=directory.lstat();need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700,'private-positive-receipt-namespace-required')
        names=[]
        with os.scandir(directory) as listing:
            for entry in listing:
                need(len(names)<384,'prior-canary-receipt-bound-exceeded');names.append(entry.name)
        found=False
        for name in names:
            if not re.fullmatch(r'[a-f0-9]{64}\.reservation\.json',name):continue
            identifier=name[:64]
            binding=self.custody.resolve(identifier)
            if (binding.task.description_sha256!=spec['descriptionSha256'] or binding.execution.runtime_source_sha256!=policy['sourceSha256']
                    or binding.confinement_profile_sha256!=sha(profile_raw)):continue
            reader=self.j.HistoricalReader(self.b,self.o,self.m,binding,self.custody,allowed_repositories=repositories(self.b))
            result=self.o.verify_existing_terminal(binding,reader,model=self.m,allowed_repositories=repositories(self.b))
            need(result['phase']=='released' and result['outcome']=='succeeded','prior-positive-task-not-released-success')
            need(binding.task.repository==spec['repository'] and binding.task.expected_commit==spec['expectedCommit']
                 and binding.launch.artifact_sha256==expected_artifact and list(binding.launch.argv)==spec['argv']
                 and binding.launch.expected_stdout_sha256==spec['expectedStdoutSha256']
                 and binding.launch.expected_stderr_sha256==spec['expectedStderrSha256'],'prior-positive-canary-source-differs')
            found=True
        need(found,'controlled-failure-requires-positive-released-proof')

    def provision(self,path,expected):
        policy=self._actor(operator=True,current=True)
        raw=self.b.candidate_read(Path(path).parent,Path(path).name,self.i.MAX_BYTES)
        need(hex64(expected) and sha(raw)==expected,'exact-approved-artifact-intent-sha-required')
        request=self.i.shape(parse(raw),repositories(self.b))
        need(request['runtimeSourceSha256']==policy['sourceSha256'],'artifact-intent-current-source-differs')
        profile,profile_raw=self.source_data('registered-artifact-profile.json',policy)
        spec,_=self.source_data('registered-artifact-canary.json',policy);selection=selected_canary(request,spec)
        if selection['negative']:self._positive_predecessor(spec)
        admission=self.b.work_admission(request['admissionId'])
        need(admission['runtimeSourceSha256']==request['runtimeSourceSha256'] and admission['expectedCommit']==request['task']['expectedCommit'],'live-artifact-admission-source-or-commit-differs')
        need(all(admission[key]==request['task'][key] for key in ('repository','checkoutId','checkoutRequestSha256')),
             'live-artifact-checkout-task-differs')
        ack_path=self.b.POLICY.parent/'work-admissions/acknowledged'/(request['admissionId']+'.json')
        ack=self.b.work_execution_json(ack_path,mode=0o644)
        need(ack=={'admissionId':request['admissionId'],'generation':request['generation'],'expiresAt':admission['expiresAt'],
            'runtimeSourceSha256':request['runtimeSourceSha256'],'checkoutRequestSha256':admission['checkoutRequestSha256']},
            'actual-registration-ack-differs')
        context=self.b.work_execution_context(request['admissionId'])
        need(context['context']['admission']==admission and all(context['context'][key]==request[key] for key in ('generation','incarnation')),
             'actual-original-daemon-context-differs')
        wall=time.time();mono=time.monotonic()
        need(request['issuedAt']<=wall<request['deadline']<=admission['expiresAt'],'original-artifact-intent-window-expired')
        grant_path=self.b.POLICY.parent/'work-admissions'/(request['admissionId']+'.json')
        grant_record=self.b.work_execution_json(grant_path,limit=65536,mode=0o644)
        need(type(grant_record.get('deadlineMonotonic')) in (int,float) and math.isfinite(grant_record['deadlineMonotonic']),'original-admission-monotonic-seal-required')
        issued=mono+request['issuedAt']-wall;deadline=min(mono+request['deadline']-wall,grant_record['deadlineMonotonic'])
        need(deadline-mono>10 and 0<issued<deadline and deadline-issued<=60,'insufficient-original-artifact-window')
        seal={'issuedAt':request['issuedAt'],'deadline':request['deadline'],'issuedMonotonicUSec':int(issued*1000000),
            'deadlineMonotonicUSec':int(deadline*1000000),'admissionExpiresAt':admission['expiresAt']}
        bindings={key:request[key] for key in self.i.BINDING_FIELDS}
        self.i.validate(raw,now=int(wall),monotonic_now_usec=int(mono*1000000),bindings=bindings,seal=seal,allowed_repositories=repositories(self.b))
        # Tools are independently approved root policy custody; the target gets
        # Node only. No vault lookup/credential is requested or copied.
        for name in sorted(request['tools']):
            need(request['tools'][name]==self.b.tool_bindings(policy.get('tools'),policy['schema'])[name]['sha256'],'actual-tool-binding-differs')
            os.close(self.b.open_reviewed_tool(policy,name))
        artifact_root=self._artifact(request,admission,policy,selection,deadline)
        task_binding=source_task_binding(request,sha(profile_raw),selection)
        task_sha=sha(json.dumps(task_binding,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
        manager=self.b.work_manager_contract(expected,policy['sourceSha256'])
        record={'schema':4,'kind':'registered-artifact-root-intent/v1','request':request,'admission':admission,
            'artifactRoot':str(artifact_root),'issuedMonotonic':issued,'deadlineMonotonic':deadline,
            'bootId':self.b.work_execution_boot(),'context':context,'contextSha256':sha(encoded(context)),
            'manager':manager,'managerSha256':sha(encoded(manager)),'taskBinding':task_binding,'taskBindingSha256':task_sha,
            'profile':profile,'profileSha256':sha(profile_raw),'deadlineSeal':seal,'taskContextAuthorizationSha256':secrets.token_hex(32)}
        need(len(encoded(record))<=65536,'artifact-root-intent-byte-bound')
        root,intent_path,phase_path=self.b.work_execution_paths(expected)
        def current():
            need(self.b.work_execution_policy()==policy and time.monotonic()<deadline and time.time()<request['deadline'],
                 'original-artifact-provision-context-expired')
            need(self.b.work_admission(request['admissionId'],_validated_policy=policy)==admission and self.b.work_execution_json(ack_path,mode=0o644)==ack and self.b.work_execution_json(grant_path,limit=65536,mode=0o644)==grant_record,
                 'artifact-provision-admission-or-ack-drift')
        current()
        with self.b.work_execution_lock(expected,deadline=deadline):
            current();need(not os.path.lexists(intent_path) and not os.path.lexists(phase_path),'existing-artifact-intent-cannot-renew-or-adopt')
            self.b.publish(intent_path,encoded(record),0o600);current()
        # This root scope projects only the signed immutable SQL reservation;
        # it authorizes NO program. A failure retains the sealed unprepared root
        # intent; no new clock/token or submission owner can be minted as retry.
        self.rpc.call(expected,'task-context',record['taskContextAuthorizationSha256'],current,binding=None)
        current()
        phase={'schema':1,'executionId':expected,'intentSha256':sha(encoded(record)),'phase':'prepared','sequence':0}
        with self.b.work_execution_lock(expected,deadline=deadline):
            current();need(self.custody.read_intent(expected)[1]==encoded(record) and not os.path.lexists(phase_path),
                'artifact-provision-publication-context-drift')
            self.b.ensure_dir(phase_path.parent,mode=0o700);self.b.publish(phase_path,encoded(phase),0o600);current()
        return {'schema':1,'kind':'registered-artifact-intent-prepared','executionId':expected,'intentSha256':sha(encoded(record)),
            'taskBindingSha256':task_sha,'deadline':request['deadline'],'deadlineMonotonic':deadline,
            'taskReservedObserved':True,'submissionRequested':False,'targetProgramExecuted':False}

    def record(self,identifier):
        record,raw=self.custody.read_intent(identifier);phase_path=ROOT/'phases'/(identifier+'.json')
        try:phase_raw=self.b.work_execution_read(phase_path,limit=65536,mode=0o600)
        except FileNotFoundError:
            for category in ('manager','invocations'):
                need(not os.path.lexists(ROOT/category/(identifier+'.json')),'artifact-phase-missing-with-surviving-later-custody')
            return record,sha(raw),None
        phase=parse(phase_raw)
        if type(phase.get('schema')) is int and phase['schema']==5:
            self.validate_phase(identifier,sha(raw),phase)
        else:self.b.work_execution_phase(identifier,sha(raw),phase)
        need(self.custody.read_intent(identifier)[1]==raw and self.b.work_execution_read(phase_path,limit=65536,mode=0o600)==phase_raw,
            'artifact-record-phase-bookend-drift')
        return record,sha(raw),phase

    def validate_phase(self,identifier,intent_sha,value):
        binding=self.custody.resolve(identifier)
        need(binding.execution.intent_sha256==intent_sha and type(value) is dict and set(value)==set(self.o.Phase(binding.sha256,identifier).body()),
             'closed-artifact-phase-original-intent-required')
        phase=self.o.Phase(**value);phase.validate(binding);return value

    def rootAuthorityView(self,identifier,operation,challenge,scope):
        if operation in {'task-context','task-natural-outcome'}:return self.queries.handle(identifier,operation,challenge,scope)
        return self.authority.rootAuthorityView(identifier,operation,challenge,scope)

    @staticmethod
    def cancellation_record(identifier,record,raw):
        request=record['request']
        return {'schema':1,'kind':'registered-root-cancel-request','executionId':identifier,
            'intentSha256':sha(raw),'runtimeSourceSha256':request['runtimeSourceSha256'],
            'admissionId':request['admissionId'],'generation':request['generation'],
            'incarnation':request['incarnation'],'bootId':record['bootId']}

    def cancelled_identifier(self,identifier):
        record,raw=self.custody.read_intent(identifier)
        directory=ROOT/'cancellations'
        if not os.path.lexists(directory):return False
        info=directory.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid==info.st_gid==0 and stat.S_IMODE(info.st_mode)==0o700,
             'private-root-cancellation-directory-required')
        path=directory/(identifier+'.json')
        try:cancel_raw=self.b.work_execution_read(path,limit=65536,mode=0o600)
        except FileNotFoundError:return False
        need(cancel_raw==encoded(self.cancellation_record(identifier,record,raw))
             and self.custody.read_intent(identifier)[1]==raw
             and self.b.work_execution_read(path,limit=65536,mode=0o600)==cancel_raw,'root-artifact-cancellation-differs')
        return True

    def request_cancel(self,identifier):
        self._actor(operator=True)
        need(hex64(identifier),'closed-artifact-cancel-reference-required')
        record,raw=self.custody.read_intent(identifier)
        # No phase replacement, signal, manager call, wait, new task or adoption.
        # The original worker alone consumes cancellation and cleanup rights.
        value=self.cancellation_record(identifier,record,raw)
        with self.b.work_execution_lock(identifier,kind='registered'):
            need(self.custody.read_intent(identifier)[1]==raw,'cancel-intent-bookend-differs')
            directory=ROOT/'cancellations';self.b.ensure_dir(directory,mode=0o700)
            self.b.sync_directory(directory.parent);self.b.sync_directory(directory)
            path=directory/(identifier+'.json');self.b.publish(path,encoded(value),0o600)
            need(self.b.work_execution_read(path,limit=65536,mode=0o600)==encoded(value),
                 'original-cancellation-readback-unconfirmed')
            need(self.custody.read_intent(identifier)[1]==raw,'cancel-final-intent-drift')
        return {'executionId':identifier,'requestSha256':identifier,'cancellationRequested':True,
            'phaseRewritten':False,'signalOrWaitRequested':False,'originalWorkerOwnsCleanup':True}

    def status(self,identifier):
        self._actor(operator=True)
        record,intent_sha,phase=self.record(identifier)
        result={'schema':1,'kind':'registered-artifact-execution-observation','executionId':identifier,
            'intentSha256':intent_sha,'taskId':record['taskBinding']['taskId'],'phase':None if phase is None else phase.get('name',phase.get('phase')),
            'deadline':record['request']['deadline'],'deadlineRenewed':False,'writes':False,'processAdoption':False}
        if phase is not None and phase.get('schema')==5 and phase['name'] in {'terminal','completion-pending','completion-recorded','release-pending','released','finished-no-protection'}:
            binding=self.custody.resolve(identifier)
            reader=self.j.HistoricalReader(self.b,self.o,self.m,binding,self.custody,allowed_repositories=repositories(self.b))
            result['terminal']=self.o.verify_existing_terminal(binding,reader,model=self.m,allowed_repositories=repositories(self.b))
        return result


    @staticmethod
    def selection(request,spec):return selected_canary(request,spec)

    def canary_selection(self,request,policy):
        need(policy['sourceSha256']==request['runtimeSourceSha256'],'original-worker-canary-source-differs')
        spec,_=self.source_data('registered-artifact-canary.json',policy)
        return selected_canary(request,spec)

    def worker(self,identifier,nonce):
        self._actor(current=True)
        need(hex64(identifier) and hex64(nonce) and identifier not in self._workers,'original-worker-entry-already-consumed')
        self._workers[identifier]=None  # Consume BEFORE object construction/IO.
        original=self.worker_module.Worker(self,identifier,nonce)
        self._workers[identifier]=original
        return original.run()

    def finalize(self,identifier,nonce):
        # Read-only original-wait proof, never PID lookup/adoption/cleanup.
        need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0) and 'SUDO_UID' not in os.environ,
             'exact-root-manager-finalizer-required')
        binding=self.custody.resolve(identifier)
        engine=self.b.INSTALL/'agent-runtime'/binding.execution.runtime_source_sha256/'shell/lib/agent-runtime.py'
        need(binding.execution.submission_nonce==nonce and os.sys.argv==[str(engine),'work-execution-finalize',identifier,nonce],
             'exact-original-artifact-finalizer-argv-required')
        reader=self.j.HistoricalReader(self.b,self.o,self.m,binding,self.custody,allowed_repositories=repositories(self.b))
        return self.o.verify_existing_terminal(binding,reader,model=self.m,allowed_repositories=repositories(self.b))


def configure_for_finalize(broker,*,model,owner,intent,journal,custody):
    """Historical accepted-source composition exposes ONLY read-only finalize.

    The broker must authenticate the complete immutable generation and exact
    root manager finalizer argv/nonce before loading these fixed modules. No
    kernel, capsule, worker, RPC, live source loader or current admission port is
    selected or executed from historical metadata.
    """
    need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0) and 'SUDO_UID' not in os.environ,
         'root-manager-historical-finalizer-only')
    need(broker.POLICY==ROOT.parent/'runtime.json' and broker.INSTALL==Path('/usr/local/lib/revkit'),'fixed-historical-root-namespace-required')
    historical=custody.configure(broker,owner,model,intent,journal,allowed_repositories=repositories(broker))
    class ReadOnlyFinalizer:
        def finalize(self,identifier,nonce):
            need(hex64(identifier) and hex64(nonce),'closed-historical-finalizer-identifiers-required')
            binding=historical.resolve(identifier)
            engine=broker.INSTALL/'agent-runtime'/binding.execution.runtime_source_sha256/'shell/lib/agent-runtime.py'
            need(binding.execution.submission_nonce==nonce and os.sys.argv==[str(engine),'work-execution-finalize',identifier,nonce],
                 'exact-historical-artifact-finalizer-command-required')
            reader=journal.HistoricalReader(broker,owner,model,binding,historical,allowed_repositories=repositories(broker))
            return owner.verify_existing_terminal(binding,reader,model=model,allowed_repositories=repositories(broker))
    return ReadOnlyFinalizer()
