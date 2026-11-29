"""Concrete read-only root intent/manager/invocation custody for artifact jobs.

No current admission, process adoption, task RPC, write, clock renewal or launch.
Original root provisioning MUST independently authenticate the live signature,
task row and source/provider pins BEFORE publishing the sealed schema4 record.
This module follows that immutable record and original manager/invocation data;
it does not turn caller data into a grant. configure is private root composition.
"""
from dataclasses import asdict
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat

ROOT=Path('/etc/revealfleet/agents/work-executions')
LIMIT=262144
RECORD_FIELDS=frozenset({'schema','kind','request','admission','artifactRoot','issuedMonotonic',
    'deadlineMonotonic','bootId','context','contextSha256','manager','managerSha256','taskBinding',
    'taskBindingSha256','profile','profileSha256','deadlineSeal','taskContextAuthorizationSha256'})
TASK_BINDING_FIELDS=frozenset({'schema','kind','taskId','executionId','intentSha256','admissionId',
    'claimantAgentId','claimantFingerprint','descriptionSha256','generation','incarnation',
    'runtimeSourceSha256','repository','expectedCommit','checkoutId','checkoutRequestSha256',
    'artifactRequestSha256','artifactSha256','profileSha256','expectedStdoutSha256',
    'expectedStderrSha256','issuedAt','deadline'})

class Held(RuntimeError):pass

def need(ok,reason):
    if not ok:raise Held(reason)

def encoded(value):return (json.dumps(value,sort_keys=True,indent=2,ensure_ascii=True,allow_nan=False)+'\n').encode()
def sha(raw):return hashlib.sha256(raw).hexdigest()
def hex64(value):return type(value) is str and re.fullmatch('[a-f0-9]{64}',value) is not None

def task_binding_sha(value):
    # JS bridge canonical TaskBinding has ASCII fixed keys and UTF8 string
    # values, compact separators. This is NOT the Python request/root-record SHA.
    return sha(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode('utf-8'))

def parse(raw):
    def unique(pairs):
        value={}
        for key,item in pairs:
            need(key not in value,'duplicate-root-custody-key');value[key]=item
        return value
    def invalid(_):raise Held('nonfinite-root-custody-value')
    value=json.loads(raw,object_pairs_hook=unique,parse_constant=invalid)
    need(type(value) is dict and encoded(value)==raw,'canonical-root-custody-object-required')
    return value



def historical_claim(identifier, intent_sha, record, claim, invocation):
    """Verify immutable cross-record bindings without current contract regeneration.

    Historical root-custodied manager/invocation bytes are never launch grants.
    Current contract/observation validators are additionally required for live.
    """
    need(type(claim) is dict and type(claim.get('schema')) is int and claim['schema'] == 3,
         'original schema3 manager reservation required')
    required = {'schema', 'executionId', 'intentSha256', 'manager', 'managerSha256', 'bootId',
                'claimedMonotonicUSec', 'deadlineMonotonicUSec', 'properties', 'unit',
                'managerIdentity', 'managerIdentitySha256', 'submissionNonce', 'baseManagerSha256'}
    need(set(claim) == required and claim['executionId'] == identifier
         and claim['intentSha256'] == intent_sha and hex64(claim['submissionNonce'])
         and claim['baseManagerSha256'] == record['managerSha256']
         and claim['managerSha256'] == sha(encoded(claim['manager']))
         and claim['managerIdentitySha256'] == sha(encoded(claim['managerIdentity']))
         and claim['bootId'] == record['bootId'], 'historical reservation differs')
    need(claim['unit'] == 'revealfleet-work-execution-' + identifier + '.service'
         and claim['manager']['unit'] == claim['unit']
         and claim['manager']['sourceSha256'] == record['request']['runtimeSourceSha256'],
         'historical manager source/unit differs')
    for name in ('claimedMonotonicUSec', 'deadlineMonotonicUSec'):
        need(type(claim[name]) is int and 0 < claim[name] < 2**63, 'historical manager time refused')
    need(claim['claimedMonotonicUSec'] < claim['deadlineMonotonicUSec'] <=
         int(record['deadlineMonotonic'] * 1000000), 'original manager deadline differs')
    required = {'schema', 'executionId', 'intentSha256', 'reservationSha256', 'submissionNonce',
                'runtimeSourceSha256', 'managerIdentity', 'managerIdentitySha256', 'bootId',
                'unit', 'worker', 'cgroup', 'observation', 'deadlineMonotonicUSec'}
    need(type(invocation) is dict and set(invocation) == required and
         type(invocation['schema']) is int and invocation['schema'] == 1,
         'closed immutable invocation required')
    for name in ('executionId', 'intentSha256', 'submissionNonce', 'managerIdentity',
                 'managerIdentitySha256', 'bootId', 'unit', 'deadlineMonotonicUSec'):
        need(encoded(invocation[name]) == encoded(claim[name]), 'invocation/reservation identity differs')
    need(invocation['reservationSha256'] == sha(encoded(claim)) and
         invocation['runtimeSourceSha256'] == record['request']['runtimeSourceSha256'],
         'invocation source/reservation differs')
    worker = invocation['worker']
    need(type(worker) is dict and set(worker) == {'uid', 'pid', 'birth'}
         and type(worker['uid']) is int and worker['uid'] == 0,
         'original root worker required')
    group = invocation['cgroup']
    need(type(group) is dict and set(group) == {'schema', 'path', 'bootId', 'namespace', 'root', 'slice', 'group'}
         and type(group['schema']) is int and group['schema'] == 1
         and group['path'] == '/system.slice/' + claim['unit']
         and group['bootId'] == claim['bootId'], 'historical cgroup identity differs')
    for name in ('namespace', 'root', 'slice', 'group'):
        item = group[name]
        need(type(item) is dict and set(item) == {'device', 'inode'} and
             type(item['device']) is int and item['device'] >= 0 and
             type(item['inode']) is int and item['inode'] > 0,
             'historical cgroup inode differs')
    observation = invocation['observation']
    need(type(observation) is dict and set(observation) == {'objectPath', 'snapshot', 'commands'}
         and observation['snapshot']['mainPid'] == worker['pid'], 'historical worker observation differs')


def configure(broker,owner,model,intent_api,journal_api,*,allowed_repositories):
    """Private immutable-source root composition; no runtime path overrides."""
    need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'actual-root-custody-reader-required')
    need(broker.POLICY==ROOT.parent/'runtime.json' and broker.INSTALL==Path('/usr/local/lib/revkit'),'fixed-root-broker-namespace-required')
    journal_api.RootBindingCustody.register(_Custody)
    return _Custody(broker,owner,model,intent_api,allowed_repositories,False)


def configure_for_tests(broker,owner,model,intent_api,journal_api,*,allowed_repositories):
    need(getattr(broker,'EXPLICIT_TEST_ONLY',False) is True and str(broker.POLICY).startswith('/tmp/'),'explicit-root-custody-fixture-required')
    journal_api.RootBindingCustody.register(_Custody)
    result=_Custody(broker,owner,model,intent_api,allowed_repositories,True)
    result.EXPLICIT_TEST_ONLY=True
    return result

class _Custody:
    def __init__(self,broker,owner,model,intent_api,repositories,fixture):
        need(type(repositories) in (set,frozenset) and repositories==broker.planning_repositories(),'closed-first-task-repository-required')
        self.b,self.o,self.m,self.i=broker,owner,model,intent_api
        self.repositories=frozenset(repositories);self.fixture=fixture
        self.root=broker.POLICY.parent/'work-executions'
        # Historical pure validator below is copied unchanged from the accepted
        # old native module body. Do not load an active-source adapter here:
        # original cleanup/finalizer reads must survive a source transition.

    def _actor(self):
        if not self.fixture:need(os.getresuid()==(0,0,0) and os.getresgid()==(0,0,0),'root-custody-principal-changed')

    def _read(self,path):
        self._actor();need(path.parent==self.root or path.parent in {self.root/'manager',self.root/'invocations'},'closed-root-custody-reference')
        uid,gid=(os.getuid(),os.getgid()) if self.fixture else (0,0)
        for parent in (self.root,path.parent):
            info=parent.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid==uid and info.st_gid==gid and stat.S_IMODE(info.st_mode)==0o700,'private-root-custody-directory-required')
        raw=self.b.work_execution_read(path,limit=LIMIT,mode=0o600)
        need(type(raw) is bytes and 0<len(raw)<=LIMIT,'root-custody-byte-bound')
        return raw,parse(raw)

    def _task(self,record,identifier):
        value=record['taskBinding'];request=record['request'];task=request['task']
        need(type(value) is dict and set(value)==TASK_BINDING_FIELDS and type(value['schema']) is int
             and value['schema']==1 and value['kind']=='registered-artifact-task-binding/v1','closed-root-task-endorsement-required')
        projection={'taskId':task['taskId'],'executionId':identifier,'intentSha256':identifier,
            'admissionId':request['admissionId'],'claimantAgentId':task['claimantAgentId'],
            'claimantFingerprint':task['claimantFingerprint'],'descriptionSha256':task['descriptionSha256'],
            'generation':request['generation'],'incarnation':request['incarnation'],
            'runtimeSourceSha256':request['runtimeSourceSha256'],'repository':task['repository'],
            'expectedCommit':task['expectedCommit'],'checkoutId':task['checkoutId'],
            'checkoutRequestSha256':task['checkoutRequestSha256'],'artifactRequestSha256':request['artifactRequestSha256'],
            'artifactSha256':request['artifactSha256'],'profileSha256':record['profileSha256'],
            'issuedAt':request['issuedAt'],'deadline':request['deadline']}
        need(all(type(value[key]) is type(wanted) and value[key]==wanted for key,wanted in projection.items()),'sealed-task-endorsement-context-differs')
        need(all(hex64(value[key]) for key in ('expectedStdoutSha256','expectedStderrSha256'))
             and hex64(record['taskBindingSha256']) and task_binding_sha(value)==record['taskBindingSha256'], 'sealed-task-output-or-endorsement-digest-differs')

    def _shape(self,record,identifier):
        need(set(record)==RECORD_FIELDS and type(record['schema']) is int and record['schema']==4
             and record['kind']=='registered-artifact-root-intent/v1','sealed-artifact-root-kind-required')
        request=self.i.shape(record['request'],self.repositories)
        need(len(encoded(request))<=self.i.MAX_BYTES and sha(encoded(request))==identifier,'canonical-request-execution-digest-differs')
        for key,hashkey in (('context','contextSha256'),('manager','managerSha256'),('profile','profileSha256')):
            need(type(record[key]) is dict and hex64(record[hashkey]) and sha(encoded(record[key]))==record[hashkey],'root-context-manager-or-profile-digest-differs')
        need(hex64(record['taskContextAuthorizationSha256']),'scoped-root-task-query-reference-required')
        profile=record['profile']
        need(set(profile)=={'schema','name','uid','gid','files'} and type(profile['schema']) is int and profile['schema']==1
             and profile['name']==request['profile'] and type(profile['uid']) is int and profile['uid']==65000
             and type(profile['gid']) is int and profile['gid']==65000 and type(profile['files']) is dict
             and 0<len(profile['files'])<=32,'closed-sealed-artifact-profile-required')
        node=profile['files'].get('runtime/node')
        need(type(node) is dict and set(node)=={'sourcePath','sha256','bytes','mode'}
             and node['sha256']==request['tools']['node'] and type(node['mode']) is int and node['mode']==0o550,'sealed-node-provider-binding-differs')
        admission=record['admission']
        need(type(admission) is dict and admission['admissionId']==request['admissionId']
             and admission['runtimeSourceSha256']==request['runtimeSourceSha256'] and type(admission['uid']) is int
             and 10000<=admission['uid']<=60000 and type(admission['expiresAt']) is int
             and request['deadline']<=admission['expiresAt'],'sealed-admission-tuple-differs')
        for name in ('repository','checkoutId','checkoutRequestSha256'):
            need(admission[name]==request['task'][name],'sealed-admission-checkout-differs')
        need(record['artifactRoot']==str(self.b.INSTALL/'work-artifacts'/str(admission['uid'])/request['artifactRequestSha256']),'fixed-sealed-artifact-root-differs')
        context=record['context']
        need(set(context)=={'context','peer'},'sealed-context-envelope-differs')
        self.b.work_execution_context_peer_shape(context['peer'])
        self.b.work_execution_context_shape(context['context'],admission,context['context']['nonce'])
        need(all(context['context'][key]==request[key] for key in ('generation','incarnation')),'sealed-registration-generation-differs')
        need(type(record['bootId']) is str and re.fullmatch('[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}',record['bootId']),'sealed-original-boot-required')
        seal=record['deadlineSeal']
        need(type(seal) is dict and set(seal)==self.i.SEAL_FIELDS and all(type(v) is int and 0<v<2**63 for v in seal.values()),'closed-original-deadline-seal-required')
        need(seal['issuedAt']==request['issuedAt'] and seal['deadline']==request['deadline']
             and seal['admissionExpiresAt']==admission['expiresAt'],'original-wallclock-seal-differs')
        start,end=record['issuedMonotonic'],record['deadlineMonotonic']
        need(all(type(v) in (int,float) and math.isfinite(v) for v in (start,end)) and 0<start<end
             and end-start<=60 and int(start*1000000)==seal['issuedMonotonicUSec']
             and int(end*1000000)==seal['deadlineMonotonicUSec']
             and seal['issuedMonotonicUSec']<seal['deadlineMonotonicUSec']
             and seal['deadlineMonotonicUSec']-seal['issuedMonotonicUSec']<=(request['deadline']-request['issuedAt'])*1000000,
             'original-monotonic-seal-differs')
        self._task(record,identifier)

    def read_intent(self,identifier):
        need(hex64(identifier),'closed-execution-reference-required')
        path=self.root/(identifier+'.json');raw,record=self._read(path)
        self._shape(record,identifier)
        need(self._read(path)[0]==raw,'root-intent-drift-during-observation')
        return record,raw

    def resolve(self,identifier):
        record,raw=self.read_intent(identifier)
        claim_path=self.root/'manager'/(identifier+'.json')
        invocation_path=self.root/'invocations'/(identifier+'.json')
        claim_raw,claim=self._read(claim_path);invocation_raw,invocation=self._read(invocation_path)
        # These are historical validators only. They do not contact a manager,
        # inspect a PID, create a child or refresh/accept any current authority.
        self.b.work_manager_claim_shape(claim)
        self.b.work_execution_invocation_shape(invocation,claim)
        historical_claim(identifier,sha(raw),record,claim,invocation)
        need(claim['claimedMonotonicUSec']>=record['deadlineSeal']['issuedMonotonicUSec']
             and 0<claim['properties']['RuntimeMaxUSec']['value']<=50_000_000,'manager-exceeds-original-readonly-profile-window')
        request=record['request'];task=request['task'];endorsement=record['taskBinding']
        execution=self.m.Binding(identifier,sha(raw),sha(claim_raw),sha(invocation_raw),request['runtimeSourceSha256'],
            claim['submissionNonce'],request['admissionId'],request['generation'],request['incarnation'],
            self.m.RootWorker(invocation['worker']['pid'],invocation['worker']['birth'],record['bootId']),
            record['admission']['uid'],record['deadlineMonotonic'])
        execution.validate()
        task_value=self.o.Task(task['taskId'],task['claimantAgentId'],task['claimantFingerprint'],task['descriptionSha256'],
            task['repository'],task['expectedCommit'],task['checkoutId'],task['checkoutRequestSha256'])
        launch=self.o.LaunchSpec(request['artifactRequestSha256'],request['artifactSha256'],request['tools']['node'],
            request['entrypoint'],request['cwd'],tuple(request['argv']),endorsement['expectedStdoutSha256'],endorsement['expectedStderrSha256'],
            tuple(sorted(request['environment'].items())))
        budget=self.o.Budget(record['issuedMonotonic'],record['deadlineMonotonic'])
        result=self.o.ArtifactBinding(execution,task_value,launch,budget,record['profileSha256'])
        result.validate(self.m,self.repositories)
        need(self._read(self.root/(identifier+'.json'))[0]==raw and self._read(claim_path)[0]==claim_raw
             and self._read(invocation_path)[0]==invocation_raw,'root-custody-bookends-differ')
        return result

    def verify(self,binding):
        need(type(binding) is self.o.ArtifactBinding and self.resolve(binding.execution.execution_id)==binding,
             'exact-original-root-artifact-binding-differs')
