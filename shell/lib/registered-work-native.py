"""UNINSTALLED closed registered worker, root journal and read-only authority adapter.

configure(broker, model) is the private production composition surface. Tests
inject an explicitly labelled trust/observation seam; no CLI enables that seam.
Queries never call daemon context, manager_current, helpers, databases or reaping.
"""
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import signal
import time


class Refused(ValueError):
    pass


def need(ok, reason):
    if not ok:
        raise Refused(reason)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + '\n').encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hex64(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def parse(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            need(key not in result, 'duplicate root JSON key')
            result[key] = value
        return result
    def invalid(_):
        raise Refused('nonfinite root JSON')
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    need(encoded(value) == raw, 'canonical root JSON required')
    return value


class NativeTrust:
    """Actual production principal/custody. No configurable UID or directory."""
    def __init__(self, broker):
        self.b = broker

    def actor(self):
        need(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0),
             'actual original root identities required')
        if 'SUDO_UID' in os.environ:
            # Historical cleanup may outlive source/admission authority. Read
            # current root principal DATA only; never load old code or contexts.
            runtime = self.b.work_execution_json(self.b.POLICY, limit=65536, mode=0o644)
            need(os.environ['SUDO_UID'] == str(runtime['policy']['operatorUid']),
                 'configured ordinary owner sudo required')

    def directory(self, path):
        for parent in (Path(path), *Path(path).parents):
            info = parent.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and
                 not info.st_mode & 0o022, 'root directory custody differs')
        info = Path(path).lstat()
        need(info.st_gid == 0 and stat.S_IMODE(info.st_mode) == 0o700,
             'execution directory must be root0700')

    def finalizer(self, binding):
        self.actor()
        engine = self.b.INSTALL / 'agent-runtime' / binding.runtime_source_sha256 / 'shell/lib/agent-runtime.py'
        need(os.sys.argv == [str(engine), 'work-execution-finalize', binding.execution_id,
                             binding.submission_nonce], 'exact historical root finalizer argv required')

    def worker(self, binding):
        self.actor()
        need(os.getpid() == binding.worker.pid, 'only original worker may publish')
        engine = self.b.INSTALL / 'agent-runtime' / binding.runtime_source_sha256 / 'shell/lib/agent-runtime.py'
        need(os.sys.argv == [str(engine), 'work-execution-worker', binding.execution_id,
                             binding.submission_nonce], 'exact original worker argv required')
        with self.b.WorkProcessHandle(os.getpid()) as original:
            need(original.observe() == (0, binding.worker.birth)
                 and self.b.work_execution_boot() == binding.worker.boot_id,
                 'actual original root worker birth differs')


def configure(broker, model):
    return NativeAPI(broker, model)


class NativeAPI:
    def __init__(self, broker, model, *, _test_trust=None, _test_live_observer=None):
        self.b, self.m = broker, model
        need((_test_trust is None) == (_test_live_observer is None),
             'explicit TEST seams must be supplied together')
        if _test_trust is not None:
            need(getattr(_test_trust, 'EXPLICIT_TEST_ONLY', False) is True,
                 'test trust must be explicitly labelled')
        self.trust = NativeTrust(broker) if _test_trust is None else _test_trust
        self.test_observer = _test_live_observer
        self.root = broker.POLICY.parent / 'work-executions'
        self._worker_entered = set()

    def _actor(self, current_policy=True):
        self.trust.actor()
        if current_policy:
            policy = self.b.work_execution_policy()
            return policy
        return None

    def _path(self, identifier, category=''):
        need(hex64(identifier), 'execution ID refused')
        need(category in {'', 'phases', 'manager', 'invocations', 'children', 'reaps', 'operations', 'unstarted', 'cancellations'},
             'execution evidence category refused')
        return self.root / category / (identifier + '.json')

    def _read(self, path, reads=None):
        self.trust.directory(self.root)
        if path.parent != self.root:
            self.trust.directory(path.parent)
        raw = self.b.work_execution_read(path, limit=1048576, mode=0o600)
        value = parse(raw)
        if reads is not None:
            reads[path] = raw
        return raw, value

    def _stable(self, reads):
        for path, raw in reads.items():
            need(self._read(path)[0] == raw, 'execution custody drift across observation')

    def _phase(self, value):
        need(type(value) is dict, 'root phase object required')
        names = {'schema', 'executionId', 'intentSha256', 'reservationSha256',
                 'invocationSha256', 'phase', 'sequence'}
        if value.get('schema') == 4:
            names |= {'previousPhaseSha256', 'childRecordSha256', 'protectionSha256',
                      'reapSha256', 'reason'}
            if 'unstartedSha256' in value:
                names.add('unstartedSha256')
        need(type(value) is dict and set(value) == names, 'closed owned phase required')
        return self.m.Phase(value['executionId'], value['intentSha256'], value['reservationSha256'],
            value['invocationSha256'], value['phase'], value['sequence'], value['schema'],
            value.get('previousPhaseSha256'), value.get('childRecordSha256'),
            value.get('protectionSha256'), value.get('reapSha256'), value.get('reason'),
            value.get('unstartedSha256'))

    def _historical_claim(self, identifier, intent_sha, record, claim, invocation):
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

    def _state(self, identifier, *, live=False):
        reads = {}
        intent_raw, record = self._read(self._path(identifier), reads)
        need(type(record) is dict and set(record) == {'schema', 'request', 'admission', 'artifactRoot',
             'deadlineMonotonic', 'bootId', 'context', 'contextSha256', 'manager', 'managerSha256'}
             and type(record['schema']) is int and record['schema'] == 3, 'sealed schema3 execution intent required')
        request = self.b.work_execution_shape(record['request'])
        need(sha(encoded(request)) == identifier and record['contextSha256'] == sha(encoded(record['context']))
             and record['managerSha256'] == sha(encoded(record['manager'])), 'intent/context/manager digest differs')
        need(type(record['deadlineMonotonic']) in (int, float) and
             0 < record['deadlineMonotonic'] < float('inf'), 'sealed monotonic deadline refused')
        admission = record['admission']
        need(type(admission) is dict and admission['admissionId'] == request['admissionId'] and
             admission['runtimeSourceSha256'] == request['runtimeSourceSha256'] and
             type(admission['uid']) is int and
             10000 <= admission['uid'] <= 60000 and request['deadline'] <= admission['expiresAt'],
             'sealed admission differs')
        context = record['context']
        need(set(context) == {'context', 'peer'}, 'registered context envelope differs')
        self.b.work_execution_context_peer_shape(context['peer'])
        self.b.work_execution_context_shape(context['context'], admission, context['context']['nonce'])
        need(all(context['context'][name] == request[name] for name in ('generation', 'incarnation')),
             'intent context generation differs')
        need(record['artifactRoot'] == str(self.b.INSTALL / 'work-artifacts' / str(admission['uid']) /
             request['artifactRequestSha256']), 'sealed artifact root differs')
        phase_raw, phase_value = self._read(self._path(identifier, 'phases'), reads)
        phase = self._phase(phase_value)
        _, claim = self._read(self._path(identifier, 'manager'), reads)
        _, invocation = self._read(self._path(identifier, 'invocations'), reads)
        intent_sha = sha(intent_raw)
        self._historical_claim(identifier, intent_sha, record, claim, invocation)
        binding = self.m.Binding(identifier, intent_sha, sha(encoded(claim)), sha(encoded(invocation)),
             request['runtimeSourceSha256'], claim['submissionNonce'], request['admissionId'],
             request['generation'], request['incarnation'],
             self.m.RootWorker(invocation['worker']['pid'], invocation['worker']['birth'], record['bootId']),
             admission['uid'], min(record['deadlineMonotonic'], claim['deadlineMonotonicUSec'] / 1000000))
        binding.validate()
        phase.validate(binding)
        need(phase.sha256 == sha(phase_raw), 'phase canonical shape differs')
        if live:
            # Validate new schema4 only AFTER the exact prior native schema3
            # manager/invocation validators pass. This call performs no daemon IPC.
            prior = {'schema': 3, 'executionId': identifier, 'intentSha256': intent_sha,
                     'reservationSha256': binding.reservation_sha256,
                     'invocationSha256': binding.invocation_sha256,
                     'phase': 'invocation-observed', 'sequence': 2}
            self.b.work_execution_phase(identifier, intent_sha, prior)
        return {'binding': binding, 'phase': phase, 'record': record, 'claim': claim,
                'invocation': invocation, 'reads': reads}

    def journal(self, binding):
        binding.validate()
        return RootJournal(self, binding)

    def validate_phase(self, identifier, intent_sha, value):
        """Broker schema4 DATA validator; never an execution/mutation permit.

        Terminal/cleanup validation uses historical custody, not regenerated
        current contracts. Live phase validation invokes the existing schema3
        manager/invocation validator with an exact reconstructed predecessor.
        """
        state = self._state(identifier)
        need(state['binding'].intent_sha256 == intent_sha, 'phase intent differs')
        phase = self._phase(value)
        phase.validate(state['binding'])
        need(phase.schema == 4, 'native adapter expects proposed schema4')
        if phase.name not in {'stopping', 'retained-unknown', 'terminal-reaped', 'released',
                              'terminal-unstarted', 'released-unstarted'}:
            prior = {'schema': 3, 'executionId': identifier, 'intentSha256': intent_sha,
                     'reservationSha256': state['binding'].reservation_sha256,
                     'invocationSha256': state['binding'].invocation_sha256,
                     'phase': 'invocation-observed', 'sequence': 2}
            self.b.work_execution_phase(identifier, intent_sha, prior)
        self._stable(state['reads'])
        return value

    def _live(self, state, *, _allow_cancel=False):
        need(_allow_cancel or not self.cancel_requested(state['binding']), 'root cancellation requested')
        if self.test_observer is not None:
            self.test_observer(state)
            return
        binding, record, claim = state['binding'], state['record'], state['claim']
        policy = self._actor()
        need(policy['sourceSha256'] == binding.runtime_source_sha256 and
             self.b.work_execution_boot() == binding.worker.boot_id and
             time.monotonic() < binding.deadline_monotonic and time.time() < record['request']['deadline'],
             'live runtime/boot/deadline changed')
        need(encoded(self.b.work_admission(binding.admission_id)) == encoded(record['admission']),
             'live admission changed')
        ack = self.b.work_execution_json(self.b.POLICY.parent / 'work-admissions/acknowledged' /
             (binding.admission_id + '.json'), mode=0o644)
        need(ack == {'admissionId': binding.admission_id, 'generation': binding.generation,
             'expiresAt': record['admission']['expiresAt'], 'runtimeSourceSha256': binding.runtime_source_sha256,
             'checkoutRequestSha256': record['admission']['checkoutRequestSha256']},
             'actual registration acknowledgment differs')
        peer = record['context']['peer']
        need(peer['uid'] == policy['operatorUid'], 'recorded daemon peer principal differs')
        with self.b.WorkProcessHandle(peer['pid']) as daemon_peer, \
                self.b.WorkProcessHandle(binding.worker.pid) as worker, self.b.WorkManagerConnection(policy) as manager:
            need(daemon_peer.observe() == (policy['operatorUid'], peer['birth']),
                 'original daemon peer process differs')
            need(worker.observe() == (0, binding.worker.birth), 'original live worker differs')
            status = dict(line.split(b':', 1) for line in worker._read('status').splitlines() if b':' in line)
            need(all([int(value) for value in status[key].split()] == [0, 0, 0, 0]
                     for key in (b'Uid', b'Gid')), 'worker root credential tuple differs')
            with self.b.WorkCgroupHandle(binding.execution_id, worker) as group:
                need(group.observe(worker) == state['invocation']['cgroup'], 'actual retained cgroup differs')
                observation = manager.unit_snapshot(claim)
                self.b.work_manager_unit_observation(claim, observation)
                self.b.work_manager_readback(claim, observation['snapshot'])
                need(self.b.work_manager_registered_identity_matches(manager.identity(), claim['managerIdentity']) and
                     encoded(observation) == encoded(state['invocation']['observation']),
                     'actual manager invocation differs')
                phase = state['phase']
                if phase.child_record_sha256 is not None:
                    child_record = self.journal(binding).read_child(phase.child_record_sha256)
                    with self.b.WorkProcessHandle(child_record.child.pid) as child:
                        need(child.observe() == (binding.child_uid, child_record.child.birth)
                             and group.observe(child) == state['invocation']['cgroup'], 'live child/cgroup differs')
                need(worker.observe() == (0, binding.worker.birth), 'worker drift')
                need(daemon_peer.observe() == (policy['operatorUid'], peer['birth']), 'daemon peer drift')
        need(encoded(self.b.work_admission(binding.admission_id)) == encoded(record['admission'])
             and self.b.work_execution_policy() == policy and time.monotonic() < binding.deadline_monotonic
             and time.time() < record['request']['deadline'], 'live authority drift')

    def _terminal(self, state):
        return self.m.verify_existing_terminal(state['binding'], self.journal(state['binding']))

    def _child(self, state):
        phase, binding = state['phase'], state['binding']
        if phase.child_record_sha256 is None:
            return None, None
        record = self.journal(binding).read_child(phase.child_record_sha256)
        return {'pid': record.child.pid, 'birth': record.child.birth}, record.sha256

    def _verified(self, state):
        binding, record = state['binding'], state['record']
        child, root_sha = self._child(state)
        return {'executionId': binding.execution_id, 'requestSha256': binding.execution_id,
                'generation': binding.generation, 'incarnation': binding.incarnation,
                'deadline': record['request']['deadline'], 'admission': record['admission'],
                'child': child, 'rootRecordSha256': root_sha}

    def _terminal_result(self, state):
        terminal = state['phase'].name in {'terminal-reaped', 'released', 'terminal-unstarted', 'released-unstarted'}
        if terminal:
            self._terminal(state)
        binding, record = state['binding'], state['record']
        child, root_sha = self._child(state)
        return {'executionId': binding.execution_id, 'requestSha256': binding.execution_id,
                'admissionId': binding.admission_id, 'sessionId': record['admission']['sessionId'],
                'generation': binding.generation, 'incarnation': binding.incarnation,
                'deadline': record['request']['deadline'], 'expiresAt': record['admission']['expiresAt'],
                'child': child, 'rootRecordSha256': root_sha, 'reaped': terminal}

    def _helper(self, state, cleanup):
        binding, admission = state['binding'], state['record']['admission']
        child, root_sha = self._child(state)
        need(child is not None, 'helper execution requires immutable child binding')
        terminal = state['phase'].name in {'terminal-reaped', 'released', 'terminal-unstarted', 'released-unstarted'}
        if terminal:
            self._terminal(state)
        elif not cleanup:
            self._live(state)
            need(state['phase'].name in {'child-bound', 'protection-pending', 'protected-blocked'},
                 'active blocked helper phase required')
        service = admission['service']
        lease = {'admission': binding.admission_id, 'generation': binding.generation,
                 'session': admission['sessionId'], 'pid': admission['pid'], 'birth': admission['processBirth'],
                 'workdir': admission['workDir'], 'projectRoot': service['root'],
                 'container': service['container'], 'containerId': service['containerId'],
                 'compose_project': service['compose_project'], 'expiresAt': admission['expiresAt']}
        execution = {'schema': 1, 'executionId': binding.execution_id, 'requestSha256': binding.execution_id,
                     'rootRecordSha256': root_sha, 'admissionId': binding.admission_id,
                     'generation': binding.generation, 'incarnation': binding.incarnation,
                     'deadline': state['record']['request']['deadline'], 'childUid': binding.child_uid,
                     'childPid': child['pid'], 'childBirth': child['birth'], 'containerId': service['containerId']}
        return {'schema': 1, 'lease': lease, 'execution': execution,
                'state': 'reaped' if terminal else 'cancelling' if cleanup else 'blocked',
                'active': not terminal and not cleanup, 'reaped': terminal}

    def rootAuthorityView(self, identifier, operation, challenge, scope):
        self._actor(current_policy=False)
        need(hex64(identifier) and hex64(challenge), 'fixed execution/challenge required')
        need(operation in {'verify', 'authenticate', 'reaped', 'helper-active', 'helper-cleanup'},
             'authority operation refused')
        historical = operation in {'reaped', 'helper-cleanup'}
        state = self._state(identifier, live=False)
        binding = state['binding']
        if operation == 'authenticate':
            need(hex64(scope), 'authorization digest scope required')
            raw, authorization = self._read(self._path(scope, 'operations'), state['reads'])
            need(sha(raw) == scope, 'operation request digest differs')
            self._validate_authorization(authorization, state)
            historical = authorization['action'] == 'release'
        if not historical:
            state = self._state(identifier, live=True)
            self._live(state)
        if operation in {'verify', 'reaped'}:
            need(scope == binding.incarnation, 'daemon incarnation scope differs')
        elif operation.startswith('helper-'):
            need(scope == 'lease', 'helper scope refused')
        if operation == 'verify':
            need(state['phase'].name not in {'stopping', 'retained-unknown', 'terminal-reaped', 'released',
                              'terminal-unstarted', 'released-unstarted'},
                 'live verify cannot grant cleanup/terminal state')
            result = self._verified(state)
        elif operation == 'reaped':
            result = self._terminal_result(state)
        elif operation.startswith('helper-'):
            result = self._helper(state, operation == 'helper-cleanup')
        else:
            # Re-read against the actual final phase after external observation.
            raw, authorization = self._read(self._path(scope, 'operations'), state['reads'])
            need(sha(raw) == scope, 'final operation request digest differs')
            self._validate_authorization(authorization, state)
            if historical:
                self._terminal(state)
            result = {'executionId': identifier, 'action': authorization['action'],
                      'incarnation': binding.incarnation, 'generation': binding.generation,
                      'authorizationSha256': scope}
        self._stable(state['reads'])
        return {'schema': 1, 'kind': 'registered-execution-authority', 'executionId': identifier,
                'operation': operation, 'challenge': challenge, 'scope': scope, 'result': result}

    def _validate_authorization(self, value, state):
        binding, phase = state['binding'], state['phase']
        need(type(value) is dict and set(value) == {'schema', 'kind', 'executionId', 'action',
             'binding', 'bindingSha256', 'phaseSha256', 'generation', 'incarnation'} and
             type(value['schema']) is int and value['schema'] == 1 and
             value['kind'] == 'registered-root-operation' and value['executionId'] == binding.execution_id
             and encoded(value['binding']) == encoded(asdict(binding))
             and value['bindingSha256'] == sha(encoded(value['binding']))
             and value['phaseSha256'] == phase.sha256 and value['generation'] == binding.generation
             and value['incarnation'] == binding.incarnation, 'operation binding/current phase differs')
        allowed = {'prepare': {'invocation-observed', 'child-create-pending'}, 'bind': {'protection-pending'},
                   'release': {'terminal-reaped', 'terminal-unstarted'}}
        need(value['action'] in allowed and phase.name in allowed[value['action']],
             'operation action/phase refused')

    def publish_authorization(self, binding, action):
        """Original root sender only; create-only derivative request, no RPC/grant."""
        self.trust.worker(binding)
        state = self._state(binding.execution_id, live=action != 'release')
        need(state['binding'] == binding, 'original sender binding differs')
        if action == 'release':
            self._terminal(state)
        else:
            self._live(state)
        value = {'schema': 1, 'kind': 'registered-root-operation', 'executionId': binding.execution_id,
                 'action': action, 'binding': asdict(binding), 'bindingSha256': sha(encoded(asdict(binding))),
                 'phaseSha256': state['phase'].sha256, 'generation': binding.generation,
                 'incarnation': binding.incarnation}
        self._validate_authorization(value, state)
        raw = encoded(value)
        identifier = sha(raw)
        with self.b.work_execution_lock(binding.execution_id):
            self._stable(state['reads'])
            self.b.ensure_dir(self.root / 'operations', mode=0o700)
            self.b.publish(self._path(identifier, 'operations'), raw, 0o600)
            need(self._read(self._path(identifier, 'operations'))[0] == raw,
                 'operation publication durability/readback differs')
            self._stable(state['reads'])
        return identifier


    @staticmethod
    def _cancellation(record, identifier, intent_sha):
        request = record['request']
        return {'schema': 1, 'kind': 'registered-root-cancel-request',
                'executionId': identifier, 'intentSha256': intent_sha,
                'runtimeSourceSha256': request['runtimeSourceSha256'],
                'admissionId': request['admissionId'], 'generation': request['generation'],
                'incarnation': request['incarnation'], 'bootId': record['bootId']}

    def cancel_requested(self, binding):
        """Read-only cancellation derivative; missing files never mean terminal."""
        binding.validate()
        directory = self.root / 'cancellations'
        self.trust.directory(self.root)
        if not os.path.lexists(directory):
            return False
        self.trust.directory(directory)
        try:
            _, value = self._read(self._path(binding.execution_id, 'cancellations'))
        except FileNotFoundError:
            return False
        raw, record = self._read(self._path(binding.execution_id))
        need(sha(raw) == binding.intent_sha256 and
             encoded(value) == encoded(self._cancellation(record, binding.execution_id, sha(raw))),
             'root cancellation binding differs')
        return True

    def request_cancel(self, identifier):
        """Create-only root request, never overwrite invocation/owned phase.

        Pending submission may be cancelled before invocation exists. The fixed
        intent and current phase are re-read under the existing execution lock;
        the request remains bound to that intent across later phase changes.
        """
        self._actor(current_policy=False)
        need(hex64(identifier), 'execution ID refused')
        with self.b.work_execution_lock(identifier):
            reads = {}
            raw, record = self._read(self._path(identifier), reads)
            need(type(record) is dict and type(record.get('schema')) is int and record['schema'] == 3, 'registered intent required')
            self.b.work_execution_shape(record['request'])
            need(sha(encoded(record['request'])) == identifier and
                 record['contextSha256'] == sha(encoded(record['context'])) and
                 record['managerSha256'] == sha(encoded(record['manager'])), 'cancel intent digest differs')
            intent_sha = sha(raw)
            _, phase = self._read(self._path(identifier, 'phases'), reads)
            need(phase.get('executionId') == identifier and phase.get('intentSha256') == intent_sha,
                 'cancel phase intent differs')
            if type(phase.get('schema')) is int and phase['schema'] in (3, 4):
                state = self._state(identifier)
                need(state['binding'].intent_sha256 == intent_sha, 'cancel historical binding differs')
                self._stable(state['reads'])
            else:
                need(type(phase.get('schema')) is int and phase['schema'] == 2 and
                     set(phase) == {'schema', 'executionId', 'intentSha256', 'reservationSha256', 'phase', 'sequence'}
                     and phase['phase'] == 'pending-submission' and type(phase['sequence']) is int
                     and phase['sequence'] == 1, 'only exact submitted intent may be cancelled')
                claim_raw, claim = self._read(self._path(identifier, 'manager'), reads)
                need(sha(claim_raw) == phase['reservationSha256'] and claim['executionId'] == identifier
                     and claim['intentSha256'] == intent_sha and type(claim['schema']) is int and claim['schema'] == 3,
                     'cancel reservation differs')
            value = self._cancellation(record, identifier, intent_sha)
            self._stable(reads)
            self.b.ensure_dir(self.root / 'cancellations', mode=0o700)
            path = self._path(identifier, 'cancellations')
            self.b.publish(path, encoded(value), 0o600)
            need(self._read(path)[0] == encoded(value), 'root cancel publication unconfirmed')
            self._stable(reads)
        return {'executionId': identifier, 'cancelRequested': True, 'phaseUnchanged': True,
                'launchAuthority': False, 'terminalEstablished': False}

    def finalize(self, identifier, nonce):
        """Read-only historical terminal verifier; no worker/process adoption."""
        self._actor(current_policy=False)
        need(hex64(identifier) and hex64(nonce), 'exact finalizer identifiers required')
        state = self._state(identifier)
        need(state['binding'].submission_nonce == nonce, 'original finalizer nonce differs')
        self.trust.finalizer(state['binding'])
        result = self._terminal(state)
        self._stable(state['reads'])
        return result

    def worker(self, identifier, nonce):
        """Fixed root worker: prepare, original blocked fork, bind, stop, release.

        No target execution, artifact callback, credentials or release gate is
        present. Every factory and RPC is attempted at most once. The original
        owner stays reachable after uncertain cleanup for the remaining process
        lifetime; no finalizer can manufacture a replacement owner.
        """
        self._actor()
        need(hex64(identifier) and hex64(nonce) and identifier not in self._worker_entered,
             'one original worker entry required')
        self._worker_entered.add(identifier)
        self.b.work_execution_invocation_claim(identifier, nonce)
        state = self._state(identifier, live=True)
        binding = state['binding']
        need(binding.submission_nonce == nonce and state['phase'].schema == 3,
             'exact newly observed invocation required')
        self.trust.worker(binding)
        # Cancellation cannot grant work, but the original still-live worker
        # may consume its creation fence and prove no factory was attempted.
        self._live(state, _allow_cancel=True)
        composition = NativeWorker(self, state)
        # Retain the actual composition/handle even if construction, CAS or RPC
        # becomes uncertain. This reference confers no restart/adoption right.
        self._original_worker = composition
        return composition.run()


class RootJournal:
    def __init__(self, api, binding):
        self.api, self.binding = api, binding

    def read(self):
        state = self.api._state(self.binding.execution_id)
        need(state['binding'] == self.binding, 'journal full binding differs')
        return state['phase']

    def compare_and_swap(self, expected_sha256, proposed):
        self.api.trust.worker(self.binding)
        proposed.validate(self.binding)
        with self.api.b.work_execution_lock(self.binding.execution_id):
            current = self.read()
            need(current.sha256 == expected_sha256 and proposed.name in self.api.m.ADJACENT[current.name]
                 and proposed.previous_sha256 == current.sha256 and proposed.sequence == current.sequence + 1,
                 'root phase CAS/adjacency differs')
            for name in ('child_record_sha256', 'protection_sha256', 'reap_sha256', 'reason', 'unstarted_sha256'):
                value = getattr(current, name)
                need(value is None or getattr(proposed, name) == value, 'root evidence cannot change')
            path = self.api._path(self.binding.execution_id, 'phases')
            self.api.b.replace_published(path, encoded(proposed.body()), expected_sha256)
            need(self.read() == proposed, 'root phase durability unconfirmed')

    def _publish(self, category, value):
        self.api.trust.worker(self.binding)
        with self.api.b.work_execution_lock(self.binding.execution_id):
            self.read()
            self.api.b.ensure_dir(self.api.root / category, mode=0o700)
            path = self.api._path(self.binding.execution_id, category)
            self.api.b.publish(path, encoded(value), 0o600)
            need(self.api._read(path)[1] == value, 'root derivative evidence readback differs')

    def publish_child(self, record):
        record.validate(self.binding)
        self._publish('children', asdict(record))

    def read_child(self, expected_sha256):
        raw, value = self.api._read(self.api._path(self.binding.execution_id, 'children'))
        need(sha(raw) == expected_sha256 and type(value) is dict and
             set(value) == {'binding', 'child', 'kind'}, 'immutable child evidence differs')
        raw_binding = dict(value['binding'])
        raw_binding['worker'] = self.api.m.RootWorker(**raw_binding['worker'])
        record = self.api.m.ChildRecord(self.api.m.Binding(**raw_binding),
                                       self.api.m.ChildIdentity(**value['child']), value['kind'])
        record.validate(self.binding)
        need(record.sha256 == expected_sha256, 'closed child record encoding differs')
        return record

    def publish_reap(self, facts):
        need(facts.get('bindingSha256') == sha(encoded(asdict(self.binding))), 'reap binding differs')
        self._publish('reaps', facts)

    def read_reap(self, expected_sha256):
        raw, value = self.api._read(self.api._path(self.binding.execution_id, 'reaps'))
        need(sha(raw) == expected_sha256, 'immutable wait evidence digest differs')
        return value


    def publish_unstarted(self, facts):
        need(facts.get('bindingSha256') == sha(encoded(asdict(self.binding))), 'unstarted binding differs')
        self._publish('unstarted', facts)

    def read_unstarted(self, expected_sha256):
        raw, value = self.api._read(self.api._path(self.binding.execution_id, 'unstarted'))
        need(sha(raw) == expected_sha256, 'immutable unstarted evidence digest differs')
        return value


class WorkerInterrupted(Refused):
    pass


class NativeOwnedChild:
    """Opaque adapter around exactly one original WorkBlockedChild object."""
    def __init__(self, api, binding, original):
        need(type(original) is api.b.WorkBlockedChild, 'exact original blocked-child type required')
        self.api, self.binding, self.original = api, binding, original
        self.close_attempted = False

    def observe(self):
        value = self.original.observe()
        need(set(value) == {'uid', 'pid', 'birth', 'launchAuthority', 'credentialDelivery', 'databaseAdmitted'}
             and all(value[key] is False for key in ('launchAuthority', 'credentialDelivery', 'databaseAdmitted')),
             'native child emitted authority or wrong observation')
        result = self.api.m.ChildIdentity(value['pid'], value['uid'], value['birth'], self.binding.worker.pid)
        result.validate(self.binding)
        return result

    def close_and_reap(self):
        need(not self.close_attempted, 'original native close may not be replayed')
        self.close_attempted = True
        pid = self.original.pid
        birth = getattr(self.original, 'birth', None)
        # Metadata is evidence only: it must never skip closing our actual
        # original object. Refuse malformed proof AFTER the close attempt.
        self.original.close()
        if birth is not None:
            need(type(birth) is tuple and len(birth) == 2 and type(birth[0]) is int
                 and birth[0] == self.binding.child_uid, 'native original birth tuple refused')
            birth = birth[1]
        need(self.original.reaped is True and self.original.cleanup_done is True,
             'actual original direct wait/cleanup unconfirmed')
        return self.api.m.ReapProof(self, pid, birth, self.binding.worker, True, True)


class NativeWorker:
    """Actual closed production composition; tests replace only broker/trust/kernel."""
    def __init__(self, api, state):
        self.api, self.b, self.m, self.state = api, api.b, api.m, state
        self.binding = state['binding']
        self.prepare_attempted = self.prepared = False
        self.rpc_active = False
        self.interrupted = False
        self.owner = self.m.BlockedOwner(self.binding, api.journal(self.binding), self,
                                        self.factory, self.fence, time.monotonic)

    def reason(self):
        if self.interrupted or self.api.cancel_requested(self.binding):
            return 'cancel'
        if time.monotonic() >= self.binding.deadline_monotonic or time.time() >= self.state['record']['request']['deadline']:
            return 'deadline'
        return None

    def progress(self):
        reason = self.reason()
        if reason is None:
            return
        if self.owner._terminal is None:
            if not self.owner._factory_attempted:
                self.owner.stop_unstarted(reason)
            else:
                self.owner.stop(reason, release=False)
        raise WorkerInterrupted('original worker terminal published: ' + reason)

    def fence(self, binding, phase, child):
        self.api.trust.worker(binding)
        if phase.name != 'invocation-observed':
            self.progress()
        state = self.api._state(binding.execution_id, live=True)
        need(state['binding'] == binding and state['phase'] == phase, 'original worker fence differs')
        self.api._live(state, _allow_cancel=phase.name == 'invocation-observed')
        self.api._stable(state['reads'])
        if phase.name != 'invocation-observed':
            need(self.prepared is True, 'exact preparing ACK required before factory/child work')

    def rpc(self, action):
        need(not self.rpc_active, 'nested daemon RPC forbidden')
        authorization = self.api.publish_authorization(self.binding, action)
        self.rpc_active = True
        try:
            progress = (lambda: None) if action == 'release' else self.progress
            value = self.b.registered_work_daemon_rpc(self.binding, action, authorization, progress)
            need(type(value) is dict and set(value) == {'executionId', 'generation', 'phase', 'launchAuthority'}
                 and value['executionId'] == self.binding.execution_id and value['generation'] == self.binding.generation
                 and value['phase'] == {'prepare': 'preparing', 'bind': 'bound', 'release': 'released'}[action]
                 and value['launchAuthority'] is False, 'exact daemon action acknowledgment required')
            return value
        finally:
            self.rpc_active = False

    def factory(self):
        need(self.prepared is True, 'prepare ACK required before sole fixed factory')
        self.progress()
        try:
            original = self.b.WorkBlockedChild(self.binding.child_uid, self.binding.child_uid,
                                               self.binding.deadline_monotonic)
        except self.b.WorkChildCleanupPending as error:
            # Constructor explicitly transfers its original nonserializable
            # owner; never recover a handle using a serialized PID.
            original = NativeOwnedChild(self.api, self.binding, error.owner)
            raise self.m.ConstructionUncertain(original) from error
        return NativeOwnedChild(self.api, self.binding, original)

    def attach(self, binding, child_record):
        value = self.rpc('bind')
        return self.m.Protection(child_record.sha256, binding.admission_id, binding.generation,
                                 binding.incarnation, sha(encoded(value)))

    def release_terminal(self, binding, child_record, terminal):
        need(not self.rpc_active, 'terminal publication must precede independent release RPC')
        self.api._terminal(self.api._state(binding.execution_id))
        self.rpc('release')

    def run(self):
        previous = {}
        def interrupt(signum, frame):
            self.interrupted = True
        try:
            # Pure tests patch these registrations; no tests signal processes.
            for number in (signal.SIGTERM, signal.SIGINT):
                previous[number] = signal.signal(number, interrupt)
            self.owner.claim_creation()
            self.progress()
            self.prepare_attempted = True  # Before first possible wire mutation.
            self.rpc('prepare')
            self.prepared = True
            self.progress()
            self.owner.start_claimed(defer_release=True)
            while True:
                self.progress()
                self.owner.observe()
                time.sleep(.05)
        except BaseException as error:
            if self.owner._claimed_start and self.owner._terminal is None and not self.owner._stop_attempted:
                # Authority/cancellation I/O failure must never prevent closing
                # the original child. Historical cleanup needs no live lease.
                try:
                    reason = self.reason() or 'failure'
                except BaseException:
                    reason = 'failure'
                if self.owner._factory_attempted:
                    self.owner.stop(reason, release=False)
                else:
                    self.owner.stop_unstarted(reason)
            if self.owner._terminal is None:
                raise
            # Prepare/bind stack has unwound. Never retry a lost release ACK.
            if self.prepare_attempted and not self.owner._release_attempted:
                try:
                    self.owner.release_terminal()
                except BaseException:
                    result = self.owner.summary()
                    result.update(kind='registered-native-worker', daemonReleaseAcknowledged=False,
                                  cleanupUncertaintyRetained=True, productionWiringImplemented=True,
                                  installed=False, nativeAcceptanceEstablished=False)
                    return result
            result = self.owner.summary()
            result.update(kind='registered-native-worker', daemonReleaseAcknowledged=
                          self.owner._terminal.name in {'released', 'released-unstarted'},
                          cleanupUncertaintyRetained=False, productionWiringImplemented=True,
                          installed=False, nativeAcceptanceEstablished=False)
            if not isinstance(error, WorkerInterrupted):
                # Durable cleanup is successful; work itself remains failed.
                result['workFailed'] = True
            return result
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
