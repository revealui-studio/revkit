"""Read-only current/status/lease authority for the distinct artifact profile.

No task/daemon RPC, root publication, lock, fork, signal, wait, PID adoption,
nonce generation or budget renewal. Root composition supplies actual accepted
modules and concrete immutable RootArtifactCustody. Serialized daemon methods
may call this observer without a recursive task RPC into that same daemon.
"""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

ROOT=Path('/etc/revealfleet/agents/work-executions')
INSTALL=Path('/usr/local/lib/revkit')
PROFILE_KEY='shell/lib/registered-artifact-profile.json'
LIMIT=65536
OPERATIONS=frozenset({'verify','authenticate','reaped','helper-active','helper-cleanup'})
LIVE=frozenset({'invocation-observed','prepare-pending','prepared','child-create-pending','child-gated',
                'bind-pending','protected-gated','launch-pending','running'})
TERMINAL=frozenset({'terminal','completion-pending','completion-recorded','release-pending',
                    'released','finished-no-protection'})
ACTION_PHASE={'prepare':'prepare-pending','bind':'bind-pending','release':'release-pending'}

class Held(RuntimeError):pass

def need(ok,reason):
    if not ok:raise Held(reason)

def encoded(value):return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def hex64(v):return type(v) is str and re.fullmatch('[a-f0-9]{64}',v) is not None

def parse(raw):
    def unique(items):
        result={}
        for key,value in items:
            need(key not in result,'duplicate-authority-record-key');result[key]=value
        return result
    def invalid(_):raise Held('nonfinite-authority-record')
    value=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
    need(type(value) is dict and encoded(value)==raw,'canonical-authority-record-required')
    return value

def configure(broker,owner,model,journal_api,custody,*,kernel_api,capsule_api,allowed_repositories):
    need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'actual-root-authority-reader-required')
    need(broker.POLICY==ROOT.parent/'runtime.json' and broker.INSTALL==INSTALL,'fixed-root-authority-namespace-required')
    return AuthorityService(broker,owner,model,journal_api,custody,kernel_api,capsule_api,
                            allowed_repositories,False,time.time,time.monotonic)

def configure_for_tests(broker,owner,model,journal_api,custody,*,kernel_api,capsule_api,
                        allowed_repositories,wall,mono):
    need(getattr(broker,'EXPLICIT_TEST_ONLY',False) is True and getattr(custody,'EXPLICIT_TEST_ONLY',False) is True
         and str(broker.POLICY).startswith('/tmp/'),'explicit-authority-fixtures-required')
    return AuthorityService(broker,owner,model,journal_api,custody,kernel_api,capsule_api,
                            allowed_repositories,True,wall,mono)

class AuthorityService:
    def __init__(self,broker,owner,model,journal_api,custody,kernel_api,capsule_api,repositories,fixture,wall,mono):
        need(isinstance(custody,journal_api.RootBindingCustody) and custody.b is broker
             and custody.fixture is fixture and all(callable(getattr(custody,n,None))
             for n in ('read_intent','resolve','verify')),'concrete-same-broker-root-custody-required')
        need(type(repositories) in (set,frozenset) and repositories==broker.planning_repositories(),'closed-artifact-repository-required')
        self.b,self.o,self.m,self.j,self.custody=broker,owner,model,journal_api,custody
        self.k,self.c,self.repositories=kernel_api,capsule_api,frozenset(repositories)
        self.fixture,self.wall,self.mono=fixture,wall,mono;self.root=broker.POLICY.parent/'work-executions'

    def _actor(self,current=False):
        if not self.fixture:need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'root-authority-actor-changed')
        if current:policy=self.b.work_execution_policy()
        else:
            stored=self.b.work_execution_json(self.b.POLICY,limit=LIMIT,mode=0o644)
            need(type(stored) is dict and type(stored.get('policy')) is dict,'root-public-policy-custody-required')
            policy=stored['policy']
        need(type(policy.get('operatorUid')) is int and policy['operatorUid']>0,'configured-root-operator-required')
        if not self.fixture and 'SUDO_UID' in os.environ:
            need(os.environ['SUDO_UID']==str(policy['operatorUid']),'configured-owner-sudo-required')
        return policy

    def _directory(self,path):
        need(path==self.root or path.is_relative_to(self.root),'closed-authority-directory')
        uid,gid=(os.getuid(),os.getgid()) if self.fixture else (0,0)
        info=path.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid==uid and info.st_gid==gid
             and stat.S_IMODE(info.st_mode)==0o700,'private-authority-directory-required')

    def _file(self,path):
        need(path.parent in {self.root/'manager',self.root/'invocations',self.root/'operations',self.root/'cancellations'}
             and re.fullmatch(r'[a-f0-9]{64}\.json',path.name),'fixed-authority-record-reference-required')
        self._directory(self.root);self._directory(path.parent)
        raw=self.b.work_execution_read(path,limit=LIMIT,mode=0o600)
        need(type(raw) is bytes and 0<len(raw)<=LIMIT,'authority-record-byte-bound')
        return parse(raw),raw

    def _reader(self,binding):
        if self.fixture:return self.j.HistoricalReader.for_tests(self.b,self.o,self.m,binding,self.custody,allowed_repositories=self.repositories)
        return self.j.HistoricalReader(self.b,self.o,self.m,binding,self.custody,allowed_repositories=self.repositories)

    def _state(self,identifier):
        need(hex64(identifier),'exact-authority-execution-id-required')
        record,raw=self.custody.read_intent(identifier);binding=self.custody.resolve(identifier)
        need(type(binding) is self.o.ArtifactBinding and binding.execution.intent_sha256==sha(raw),'root-binding-intent-differs')
        reader=self._reader(binding);phase=reader.read()
        claim,claim_raw=self._file(self.root/'manager'/(identifier+'.json'))
        invocation,invocation_raw=self._file(self.root/'invocations'/(identifier+'.json'))
        need(sha(claim_raw)==binding.execution.reservation_sha256 and sha(invocation_raw)==binding.execution.invocation_sha256,
             'root-manager-invocation-binding-differs')
        return {'binding':binding,'phase':phase,'record':record,'raw':raw,'reader':reader,'claim':claim,
                'claim_raw':claim_raw,'invocation':invocation,'invocation_raw':invocation_raw}

    def _stable(self,state):
        binding=state['binding'];identifier=binding.execution.execution_id
        need(self.custody.read_intent(identifier)==(state['record'],state['raw'])
             and self.custody.resolve(identifier)==binding and state['reader'].read()==state['phase']
             and self._file(self.root/'manager'/(identifier+'.json'))==(state['claim'],state['claim_raw'])
             and self._file(self.root/'invocations'/(identifier+'.json'))==(state['invocation'],state['invocation_raw']),
             'authority-custody-or-phase-changed')

    def _window(self,binding,record,claim):
        now,mono=self.wall(),self.mono()
        need(record['request']['issuedAt']<=now<record['request']['deadline']
             and binding.budget.claimed_monotonic<=mono<min(binding.budget.deadline_monotonic,
                claim['deadlineMonotonicUSec']/1000000),'original-authority-window-exhausted')

    def _source_profile(self,binding,record,policy):
        source=binding.execution.runtime_source_sha256
        need(policy['sourceSha256']==source,'accepted-authority-source-changed')
        stored=self.b.work_execution_json(self.b.POLICY,limit=LIMIT,mode=0o644)
        need(type(stored) is dict and stored.get('policy')==policy and type(stored.get('files')) is dict
             and stored['files'].get(PROFILE_KEY)==record['profileSha256'],'accepted-source-profile-file-pin-required')
        path=self.b.INSTALL/'agent-runtime'/source/PROFILE_KEY
        raw=self.b.work_execution_read(path,limit=LIMIT,mode=0o644);profile=parse(raw)
        need(sha(raw)==record['profileSha256']==binding.confinement_profile_sha256 and profile==record['profile'],
             'accepted-root-profile-template-differs')
        return raw

    def _bounds(self,properties):
        need(type(properties) is dict,'actual-manager-properties-required')
        exact={'TasksMax':8,'MemoryMax':512*1024*1024,'CPUWeight':10,
               'TimeoutStartUSec':5_000_000,'TimeoutStopUSec':5_000_000,'JobTimeoutUSec':5_000_000}
        for key,wanted in exact.items():
            need(properties.get(key)=={'type':'t','value':wanted}
                 and type(properties[key]['value']) is int,'actual-readonly-manager-bound-differs')
        runtime=properties.get('RuntimeMaxUSec')
        need(type(runtime) is dict and set(runtime)=={'type','value'} and runtime['type']=='t'
             and type(runtime['value']) is int and 0<runtime['value']<=50_000_000,'actual-runtime-window-exceeds-profile')

    def cancelled(self,binding):
        self._actor(False);self.custody.verify(binding)
        directory=self.root/'cancellations'
        try:self._directory(directory)
        except FileNotFoundError:return False
        try:value,_=self._file(directory/(binding.execution.execution_id+'.json'))
        except FileNotFoundError:return False
        record,raw=self.custody.read_intent(binding.execution.execution_id)
        expected={'schema':1,'kind':'registered-root-cancel-request','executionId':binding.execution.execution_id,
            'intentSha256':sha(raw),'runtimeSourceSha256':binding.execution.runtime_source_sha256,
            'admissionId':binding.execution.admission_id,'generation':binding.execution.generation,
            'incarnation':binding.execution.incarnation,'bootId':binding.execution.worker.boot_id}
        need(encoded(value)==encoded(expected),'root-cancellation-binding-differs')
        return True

    def _child(self,state):
        phase,binding,reader=state['phase'],state['binding'],state['reader']
        if phase.prepare_sha256 is not None:
            prepare=parse(reader.read_evidence('prepares',phase.prepare_sha256))
            need(encoded(prepare)==encoded(asdict(self.o.PrepareAck(binding.sha256,True))),'root-preparing-ack-differs')
        if phase.child_sha256 is None:return None
        value=parse(reader.read_evidence('children',phase.child_sha256))
        fields={'kind','bindingSha256','executionId','child','launchSpecSha256','confinementProfileSha256','kernelAttestationSha256'}
        need(set(value)==fields and value['kind']=='registered-owned-artifact-child/v1'
             and value['bindingSha256']==binding.sha256 and value['executionId']==binding.execution.execution_id
             and value['launchSpecSha256']==binding.launch.sha256
             and value['confinementProfileSha256']==binding.confinement_profile_sha256
             and hex64(value['kernelAttestationSha256']),'immutable-root-child-record-differs')
        identity=self.o.WrapperIdentity(**value['child']);identity.validate(binding.execution)
        kernel=parse(reader.read_evidence('attestations',value['kernelAttestationSha256']))
        self.o.validate_kernel_facts(binding,identity,kernel)
        prelude=state['record']['profile']['files'].get('runtime/prelude.cjs')
        need(type(prelude) is dict and kernel['preludeSha256']==prelude.get('sha256')
             and kernel['bwrapSha256']==self.k.BWRAP_SHA and kernel['cgroup']==state['invocation']['cgroup'],
             'root-kernel-profile-or-original-cgroup-differs')
        if phase.protection_sha256 is not None:
            protection=parse(reader.read_evidence('protections',phase.protection_sha256))
            need(encoded(protection)==encoded(asdict(self.o.BindAck(binding.sha256,phase.child_sha256,True))),
                 'root-protected-bind-ack-differs')
        if phase.launch_sha256 is not None:
            launch=parse(reader.read_evidence('launches',phase.launch_sha256))
            need(set(launch)=={'kind','bindingSha256','childSha256','launchSpecSha256','confinementProfileSha256',
                 'kernelAttestationSha256','launchPendingPhase','launchPendingPhaseSha256'}
                 and launch['kind']=='original-artifact-exec-ack/v1' and launch['bindingSha256']==binding.sha256
                 and launch['childSha256']==phase.child_sha256 and launch['launchSpecSha256']==binding.launch.sha256
                 and launch['confinementProfileSha256']==binding.confinement_profile_sha256
                 and launch['kernelAttestationSha256']==value['kernelAttestationSha256'],'root-immutable-exec-ack-differs')
            need(type(launch['launchPendingPhase']) is dict and set(launch['launchPendingPhase'])==set(phase.body()),
                 'root-launch-pending-shape-differs')
            pending=self.o.Phase(**launch['launchPendingPhase']);pending.validate(binding)
            need(pending.name=='launch-pending' and pending.sha256==launch['launchPendingPhaseSha256']
                 and pending.launch_sha256 is None and all(getattr(pending,key)==getattr(phase,key)
                    for key in ('prepare_sha256','child_sha256','protection_sha256')),'root-launch-pending-chain-differs')
        return {'identity':identity,'record':value,'kernel':kernel,'kernel_sha':value['kernelAttestationSha256']}

    def _gated_child(self,state,child,group,worker,deadline):
        kernel=child['kernel'];handles=[]
        try:
            for key in ('wrapper','reaper','innerNode'):
                expected=kernel[key];handle=self.b.WorkProcessHandle(expected['pid'],deadline=deadline);handles.append(handle)
                need(handle.observe()==(65000,expected['birth']) and group.observe(handle)==state['invocation']['cgroup'],
                     'actual-gated-child-birth-or-cgroup-differs')
                fields=self.k.status_fields(self.k.metadata(self.b,handle,'status'))
                need(fields['Uid'].split()==['65000']*4 and fields['Gid'].split()==['65000']*4
                     and int(fields['PPid'])==expected['parent_pid'],'actual-gated-child-credentials-or-lineage-differ')
            wrapper,reaper,node=handles
            fields=self.k.status_fields(self.k.metadata(self.b,node,'status'))
            need(not fields['Groups'] and fields['NoNewPrivs']=='1' and 1<=int(fields['Threads'])<=4
                 and all(re.fullmatch('[a-fA-F0-9]+',fields[key]) and int(fields[key],16)==0
                    for key in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')),'actual-gated-node-capability-profile-differs')
            need(self.k.namespace_ids(node)==kernel['namespaces'] and self.k.namespace_ids(worker)==kernel['hostNamespaces']
                 and self.k.map_rows(self.k.metadata(self.b,node,'uid_map',4096))==kernel['uidMap']
                 and self.k.map_rows(self.k.metadata(self.b,node,'gid_map',4096))==kernel['gidMap'],
                 'actual-gated-node-namespace-map-differs')
            mounts=self.k.metadata(self.b,node,'mountinfo');self.k.mount_profile(mounts)
            need(sha(mounts)==kernel['mountInfoSha256']
                 and sha(self.k.metadata(self.b,node,'cmdline'))==kernel['nodeCommandSha256']
                 and sha(self.k.metadata(self.b,wrapper,'cmdline'))==kernel['wrapperCommandSha256'],
                 'actual-gated-node-command-or-mount-differs')
            exe=root=None
            try:
                exe=os.open('exe',os.O_RDONLY|os.O_CLOEXEC,dir_fd=node.procfd)
                root=os.open('root',os.O_PATH|os.O_DIRECTORY|os.O_CLOEXEC,dir_fd=node.procfd)
                need(self.k.inode(os.fstat(exe))==kernel['nodeExe'] and self.k.inode(os.fstat(root))==kernel['nodeRoot'],
                     'actual-gated-node-executable-or-root-differs')
            finally:
                if exe is not None:os.close(exe)
                if root is not None:os.close(root)
            need(set(self.k.private_uid_pids(deadline))=={kernel[key]['pid'] for key in ('wrapper','reaper','innerNode')}
                 and self.c.verify_private_uid_delegation(deadline_monotonic=deadline)==kernel['privateUidDelegationSha256'],
                 'actual-private-uid-peers-or-delegation-differ')
            for key,handle in zip(('wrapper','reaper','innerNode'),handles):
                need(handle.observe()==(65000,kernel[key]['birth']),'gated-child-drift-during-authority-observation')
        finally:
            errors=[]
            for handle in reversed(handles):
                try:handle.close()
                except BaseException as error:errors.append(error)
            if errors:raise Held('gated-observer-close-unconfirmed') from errors[-1]

    def live(self,binding,phase,verify_child=True):
        need(type(binding) is self.o.ArtifactBinding and type(phase) is self.o.Phase and type(verify_child) is bool,
             'typed-live-authority-context-required')
        state=self._state(binding.execution.execution_id)
        need(state['binding']==binding and state['phase']==phase and phase.name in LIVE,'original-live-phase-differs')
        policy=self._actor(True);record=state['record'];claim=state['claim'];execution=binding.execution
        self._window(binding,record,claim)
        need(not self.cancelled(binding) and self.b.work_execution_boot()==execution.worker.boot_id,
             'live-authority-cancelled-or-boot-changed')
        profile_raw=self._source_profile(binding,record,policy);self._bounds(claim['properties'])
        admission=self.b.work_admission(execution.admission_id)
        need(encoded(admission)==encoded(record['admission']),'actual-current-admission-differs')
        ack_path=self.b.POLICY.parent/'work-admissions/acknowledged'/(execution.admission_id+'.json')
        ack=self.b.work_execution_json(ack_path,limit=LIMIT,mode=0o644)
        expected_ack={'admissionId':execution.admission_id,'generation':execution.generation,
            'expiresAt':record['admission']['expiresAt'],'runtimeSourceSha256':execution.runtime_source_sha256,
            'checkoutRequestSha256':record['admission']['checkoutRequestSha256']}
        need(ack==expected_ack,'actual-registration-acknowledgement-differs')
        peer=record['context']['peer'];need(peer['uid']==policy['operatorUid'],'original-daemon-peer-principal-differs')
        deadline=min(execution.deadline_monotonic,claim['deadlineMonotonicUSec']/1000000)
        with self.b.WorkProcessHandle(peer['pid'],deadline=deadline) as daemon, \
             self.b.WorkProcessHandle(execution.worker.pid,deadline=deadline) as worker, \
             self.b.WorkManagerConnection(policy) as manager:
            need(daemon.observe()==(peer['uid'],peer['birth']) and worker.observe()==(0,execution.worker.birth),
                 'actual-original-daemon-or-root-worker-differs')
            status=self.k.status_fields(self.k.metadata(self.b,worker,'status'))
            need(status['Uid'].split()==['0']*4 and status['Gid'].split()==['0']*4,'actual-root-worker-credentials-differ')
            with self.b.WorkCgroupHandle(execution.execution_id,worker) as group:
                need(group.observe(worker)==state['invocation']['cgroup'],'actual-original-root-cgroup-differs')
                observation=manager.unit_snapshot(claim)
                self.b.work_manager_unit_observation(claim,observation)
                self.b.work_manager_readback(claim,observation['snapshot']);self._bounds(observation['snapshot']['properties'])
                need(self.b.work_manager_registered_identity_matches(manager.identity(),claim['managerIdentity'])
                     and encoded(observation)==encoded(state['invocation']['observation']),
                     'actual-original-manager-invocation-differs')
                child=self._child(state)
                # Once the immutable exact ACK is in running, an exit0 Node
                # may already be gone. No liveness lookup can erase that ACK.
                if verify_child and child is not None and phase.name!='running':
                    self._gated_child(state,child,group,worker,deadline)
                need(worker.observe()==(0,execution.worker.birth) and daemon.observe()==(peer['uid'],peer['birth']),
                     'original-root-or-daemon-drift')
        need(encoded(self.b.work_admission(execution.admission_id))==encoded(admission)
             and self.b.work_execution_json(ack_path,limit=LIMIT,mode=0o644)==ack
             and self._source_profile(binding,record,self._actor(True))==profile_raw
             and not self.cancelled(binding),'current-authority-changed-during-observation')
        self._stable(state);self._window(binding,record,claim)
        return None

    def _terminal(self,state):
        if state['phase'].name not in TERMINAL:return False
        observed=self.o.verify_existing_terminal(state['binding'],state['reader'],model=self.m,allowed_repositories=self.repositories)
        need(observed['phaseSha256']==state['phase'].sha256 and observed['terminalDurable'] is True,'original-terminal-observation-differs')
        return True

    def _verified(self,state):
        execution=state['binding'].execution;child=self._child(state)
        return {'executionId':execution.execution_id,'requestSha256':execution.execution_id,
            'generation':execution.generation,'incarnation':execution.incarnation,
            'deadline':state['record']['request']['deadline'],'admission':state['record']['admission'],
            'child':None if child is None else {'pid':child['identity'].pid,'birth':child['identity'].birth},
            'rootRecordSha256':state['phase'].child_sha256}

    def operation_record(self,binding,phase,action):
        need(type(binding) is self.o.ArtifactBinding and type(phase) is self.o.Phase and action in ACTION_PHASE
             and phase.name==ACTION_PHASE[action],'exact-root-operation-phase-required')
        phase.validate(binding)
        return {'schema':1,'kind':'registered-artifact-root-operation','executionId':binding.execution.execution_id,
            'action':action,'binding':asdict(binding),'bindingSha256':binding.sha256,'phaseSha256':phase.sha256,
            'generation':binding.execution.generation,'incarnation':binding.execution.incarnation}

    def rootAuthorityView(self,identifier,operation,challenge,scope):
        self._actor(False)
        need(hex64(identifier) and hex64(challenge) and operation in OPERATIONS,'closed-artifact-authority-query-required')
        state=self._state(identifier);binding=state['binding'];phase=state['phase'];execution=binding.execution
        historical=operation in {'reaped','helper-cleanup'};authorization=None;auth_raw=None
        if operation=='authenticate':
            need(hex64(scope),'exact-root-operation-digest-required')
            authorization,auth_raw=self._file(self.root/'operations'/(scope+'.json'))
            need(sha(auth_raw)==scope and authorization.get('action') in ACTION_PHASE
                 and encoded(authorization)==encoded(self.operation_record(binding,phase,authorization['action'])),
                 'exact-root-operation-binding-differs')
            historical=authorization['action']=='release'
        elif operation.startswith('helper-'):need(scope=='lease','fixed-helper-lease-scope-required')
        else:need(scope==execution.incarnation,'exact-daemon-incarnation-required')
        if not historical:self.live(binding,phase,verify_child=True)
        terminal=self._terminal(state) if historical else False
        if operation=='verify':result=self._verified(state)
        elif operation=='reaped':
            verified=self._verified(state)
            result={key:verified[key] for key in ('executionId','requestSha256','generation','incarnation','deadline','child','rootRecordSha256')}
            result.update(admissionId=execution.admission_id,sessionId=state['record']['admission']['sessionId'],
                          expiresAt=state['record']['admission']['expiresAt'],reaped=terminal)
        elif operation=='authenticate':
            if historical:need(terminal,'root-release-requires-original-terminal-proof')
            result={'executionId':identifier,'action':authorization['action'],'incarnation':execution.incarnation,
                    'generation':execution.generation,'authorizationSha256':scope}
        else:
            child=self._child(state);need(child is not None,'helper-requires-immutable-root-child')
            admission=state['record']['admission'];service=admission['service']
            lease={'admission':execution.admission_id,'generation':execution.generation,'session':admission['sessionId'],
                'pid':admission['pid'],'birth':admission['processBirth'],'workdir':admission['workDir'],
                'projectRoot':service['root'],'container':service['container'],'containerId':service['containerId'],
                'compose_project':service['compose_project'],'expiresAt':admission['expiresAt']}
            contract={'schema':2,'kind':'registered-artifact-private-uid-execution','executionId':identifier,
                'requestSha256':identifier,'rootRecordSha256':phase.child_sha256,'admissionId':execution.admission_id,
                'generation':execution.generation,'incarnation':execution.incarnation,'deadline':state['record']['request']['deadline'],
                'childUid':65000,'childPid':child['identity'].pid,'childBirth':child['identity'].birth,
                'containerId':service['containerId'],'profileSha256':binding.confinement_profile_sha256,
                'kernelAttestationSha256':child['kernel_sha']}
            active=not historical and not terminal
            result={'schema':1,'lease':lease,'execution':contract,'state':'reaped' if terminal else 'cancelling'
                    if historical else 'running' if phase.name=='running' else 'blocked','active':active,'reaped':terminal}
        self._stable(state)
        if operation=='authenticate':need(self._file(self.root/'operations'/(scope+'.json'))==(authorization,auth_raw),'root-operation-changed')
        if not historical:
            self._window(binding,state['record'],state['claim'])
            need(not self.cancelled(binding),'root-cancellation-won-during-authority-query')
        envelope={'schema':1,'kind':'registered-execution-authority','executionId':identifier,'operation':operation,
                  'challenge':challenge,'scope':scope,'result':result}
        need(len(encoded(envelope))<=LIMIT,'root-authority-reply-byte-bound')
        return envelope
