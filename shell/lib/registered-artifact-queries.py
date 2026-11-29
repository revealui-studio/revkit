"""Fixed read-only root task authority queries; no launcher, writer or CLI.

The owning composition supplies concrete RootArtifactCustody.configure(...).
No caller-selected code/path/receipt, process adoption, lock or grant renewal.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

ROOT = Path('/etc/revealfleet/agents/work-executions')
POLICY = ROOT.parent / 'runtime.json'
INSTALL = Path('/usr/local/lib/revkit')
LIMIT = 65536
OPERATIONS = frozenset({'task-context', 'task-natural-outcome'})


class Held(RuntimeError):
    pass


def need(ok, category):
    if not ok:
        raise Held(category)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + '\n').encode()


def compact(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def hex64(value):
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


def parse(raw):
    def unique(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate-root-query-record-key')
            result[key] = value
        return result
    def invalid(_):
        raise Held('nonfinite-root-query-record')
    value = json.loads(raw, object_pairs_hook=unique, parse_constant=invalid)
    need(type(value) is dict and encoded(value) == raw, 'canonical-root-query-record-required')
    return value


def stamp(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


class QueryService:
    def __init__(self, broker, owner, model, journal_api, custody, *, allowed_repositories):
        need(broker.POLICY == POLICY and broker.INSTALL == INSTALL, 'fixed-root-query-composition-required')
        self._setup(broker, owner, model, journal_api, custody, allowed_repositories, False, time.time, time.monotonic)

    def _setup(self, broker, owner, model, journal_api, custody, repositories, fixture, wall, mono):
        need(isinstance(custody, journal_api.RootBindingCustody)
             and all(callable(getattr(custody, name, None)) for name in ('read_intent', 'resolve', 'verify')),
             'concrete-original-root-artifact-custody-required')
        need(getattr(custody, 'b', None) is broker and getattr(custody, 'fixture', None) is fixture,
             'same-concrete-broker-custody-composition-required')
        self.b, self.o, self.m, self.j, self.custody = broker, owner, model, journal_api, custody
        self.repositories, self.fixture, self.wall, self.mono = repositories, fixture, wall, mono
        self.root = broker.POLICY.parent / 'work-executions'

    @classmethod
    def for_tests(cls, broker, owner, model, journal_api, custody, *, allowed_repositories, wall, mono):
        need(getattr(broker, 'EXPLICIT_TEST_ONLY', False) is True
             and getattr(custody, 'EXPLICIT_TEST_ONLY', False) is True
             and str(broker.POLICY).startswith('/tmp/'), 'explicit-root-query-fixtures-required')
        obj = object.__new__(cls)
        obj._setup(broker, owner, model, journal_api, custody, allowed_repositories, True, wall, mono)
        return obj

    def _actor(self):
        if not self.fixture:
            need(os.getresuid() == (0, 0, 0) and os.getresgid() == (0, 0, 0), 'actual-root-query-actor-required')
        policy = self.b.work_execution_policy()
        need(type(policy) is dict and type(policy.get('operatorUid')) is int
             and policy['operatorUid'] > 0 and hex64(policy.get('sourceSha256')), 'current-public-root-policy-required')
        if not self.fixture:
            need(os.environ.get('SUDO_UID') == str(policy['operatorUid']), 'actual-configured-sudo-operator-required')
        return policy

    def _file(self, path):
        need(path.is_relative_to(self.root), 'fixed-root-query-path-required')
        owner = os.getuid() if self.fixture else 0
        group = os.getgid() if self.fixture else 0
        directory = path.parent
        while True:
            info = directory.lstat()
            need(stat.S_ISDIR(info.st_mode) and info.st_uid == owner and info.st_gid == group
                 and stat.S_IMODE(info.st_mode) == 0o700, 'private-root-query-directory-required')
            if directory == self.root:
                break
            directory = directory.parent
        before = path.lstat()
        need(stat.S_ISREG(before.st_mode) and before.st_uid == owner and before.st_gid == group
             and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
             and 0 < before.st_size <= LIMIT, 'root-query-record-custody-required')
        raw = self.b.work_execution_read(path, limit=LIMIT, mode=0o600)
        need(type(raw) is bytes and len(raw) == before.st_size and stamp(path.lstat()) == stamp(before),
             'root-query-record-changed-during-read')
        return parse(raw), raw

    def _context(self, identifier, record):
        task = record['taskBinding']
        need(type(task) is dict and sha(compact(task)) == record['taskBindingSha256']
             and task['executionId'] == identifier and task['intentSha256'] == identifier
             and task['admissionId'] == record['request']['admissionId'], 'root-task-context-binding-differs')
        return {'executionId': identifier, 'intentSha256': identifier,
                'admissionId': task['admissionId'], 'taskBindingSha256': record['taskBindingSha256']}

    def handle(self, identifier, operation, challenge, authorization):
        need(all(hex64(v) for v in (identifier, challenge, authorization))
             and operation in OPERATIONS, 'closed-root-task-query-required')
        policy = self._actor()
        record, intent_raw = self.custody.read_intent(identifier)
        need(type(record) is dict and type(intent_raw) is bytes and encoded(record) == intent_raw,
             'actual-canonical-sealed-root-intent-required')
        query = self._context(identifier, record)
        if operation == 'task-context':
            need(authorization == record['taskContextAuthorizationSha256']
                 and record['request']['runtimeSourceSha256'] == policy['sourceSha256']
                 and record['bootId'] == self.b.work_execution_boot()
                 and record['request']['issuedAt'] <= self.wall() < record['request']['deadline']
                 and record['issuedMonotonic'] <= self.mono() < record['deadlineMonotonic'],
                 'original-live-task-context-authorization-required')
            result = {'kind': 'registered-artifact-task-context/v1',
                      'rootSourceSha256': policy['sourceSha256'], 'query': query}
        else:
            result = self._natural(identifier, authorization, record, intent_raw, query, policy)
        need(self.custody.read_intent(identifier) == (record, intent_raw)
             and self._actor() == policy, 'root-task-query-custody-drift')
        if operation == 'task-context':
            need(record['request']['issuedAt'] <= self.wall() < record['request']['deadline']
                 and record['issuedMonotonic'] <= self.mono() < record['deadlineMonotonic'],
                 'task-context-window-expired-during-query')
        envelope = {'schema': 1, 'kind': 'registered-execution-authority', 'executionId': identifier,
                    'operation': operation, 'challenge': challenge, 'scope': authorization, 'result': result}
        need(len(encoded(envelope)) <= LIMIT, 'root-task-query-reply-bound')
        return envelope

    def _natural(self, identifier, authorization, record, intent_raw, query, policy):
        binding = self.custody.resolve(identifier)
        need(type(binding) is self.o.ArtifactBinding and binding.execution.execution_id == identifier
             and binding.execution.intent_sha256 == sha(intent_raw), 'exact-original-root-binding-required')
        auth_path = self.root / 'operations' / identifier / (authorization + '.json')
        auth, auth_raw = self._file(auth_path)
        expected_auth = {'schema': 1, 'kind': 'registered-artifact-task-completion-authorization/v1',
            'executionId': identifier, 'bindingSha256': binding.sha256,
            'taskBindingSha256': record['taskBindingSha256'], 'outcomeSha256': auth.get('outcomeSha256'),
            'authorizationSha256': authorization}
        need(auth == expected_auth and type(auth['schema']) is int and hex64(auth['outcomeSha256']),
             'root-created-completion-authorization-required')
        reader_type = self.j.HistoricalReader
        if self.fixture:
            reader = reader_type.for_tests(self.b, self.o, self.m, binding, self.custody,
                                          allowed_repositories=self.repositories)
        else:
            reader = reader_type(self.b, self.o, self.m, binding, self.custody,
                                 allowed_repositories=self.repositories)
        observed = self.o.verify_existing_terminal(binding, reader, model=self.m,
                                                   allowed_repositories=self.repositories)
        phase = reader.read()
        need(observed['outcomeSha256'] == auth['outcomeSha256'] == phase.outcome_sha256
             and observed['phaseSha256'] == phase.sha256
             and phase.name in {'completion-pending', 'completion-recorded', 'release-pending',
                                'released', 'finished-no-protection'}, 'durable-completion-pending-outcome-required')
        outcome_raw = reader.read_evidence('outcomes', phase.outcome_sha256)
        outcome = parse(outcome_raw)
        proof = outcome['proof']
        need(proof.get('kind') == 'original-worker-bwrap-waitpid/v1' and proof.get('natural') is True
             and hex64(proof.get('kernelAttestationSha256')), 'actual-bwrap-natural-wait-proof-required')
        kernel_sha = proof['kernelAttestationSha256']
        kernel_raw = reader.read_evidence('attestations', kernel_sha)
        kernel = parse(kernel_raw)
        self.o.validate_kernel_facts(binding, self.o.WrapperIdentity(**proof['child']), kernel)
        manifest_path = self.root / 'capsules' / (identifier + '.capsule.json')
        reservation_path = self.root / 'capsules' / (identifier + '.reservation.json')
        manifest, manifest_raw = self._file(manifest_path)
        reservation, reservation_raw = self._file(reservation_path)
        need(sha(manifest_raw) == kernel['capsuleManifestSha256']
             and sha(reservation_raw) == kernel['reservationSha256'] == manifest['reservationSha256'],
             'rooted-private-uid-capsule-chain-required')
        need(set(manifest) == {'schema', 'kind', 'executionId', 'bindingSha256', 'profileSha256',
              'reservationSha256', 'files', 'uid', 'gid'} and type(manifest['schema']) is int
             and manifest['schema'] == 1 and manifest['kind'] == 'registered-readonly-node-capsule'
             and manifest['executionId'] == identifier and manifest['bindingSha256'] == binding.sha256
             and manifest['profileSha256'] == binding.confinement_profile_sha256
             and type(manifest['uid']) is int and manifest['uid'] == 65000
             and type(manifest['gid']) is int and manifest['gid'] == 65000
             and type(manifest['files']) is dict and 0 < len(manifest['files']) <= 256,
             'actual-root-capsule-manifest-binding-required')
        need(reservation == {'schema': 1, 'kind': 'registered-artifact-private-uid-reservation',
             'executionId': identifier, 'bindingSha256': binding.sha256, 'uid': 65000, 'gid': 65000,
             'profileName': 'registered-readonly-node-v1', 'profileSha256': binding.confinement_profile_sha256,
             'bootId': binding.execution.worker.boot_id} and type(reservation['uid']) is int
             and type(reservation['gid']) is int, 'actual-root-private-uid-reservation-required')
        node = manifest['files'].get('runtime/node')
        need(type(node) is dict and node.get('sha256') == binding.launch.node_tool_sha256
             and node.get('mode') == 0o550, 'capsule-node-tool-binding-required')
        projected = dict(query, kind='original-root-artifact-natural-outcome/v1',
            taskId=binding.task.task_id, claimantAgentId=binding.task.claimant_agent_id,
            claimantFingerprint=binding.task.claimant_fingerprint, descriptionSha256=binding.task.description_sha256,
            executionBindingSha256=binding.sha256, outcomeSha256=phase.outcome_sha256,
            naturalWaitSha256=sha(encoded(proof)), rootReceiptSha256=sha(intent_raw), outcome=outcome['outcome'],
            exitCode=proof['exitCode'], signal=proof['signal'], stdoutSha256=outcome['output']['stdout']['sha256'],
            stderrSha256=outcome['output']['stderr']['sha256'])
        need(reader.read() == phase and reader.read_evidence('outcomes', phase.outcome_sha256) == outcome_raw
             and reader.read_evidence('attestations', kernel_sha) == kernel_raw
             and self._file(auth_path) == (auth, auth_raw)
             and self._file(manifest_path) == (manifest, manifest_raw)
             and self._file(reservation_path) == (reservation, reservation_raw), 'root-proof-query-snapshots-changed')
        return {'kind': 'registered-artifact-bwrap-natural-authority/v1', 'rootSourceSha256': policy['sourceSha256'],
            'proofKind': proof['kind'], 'kernelAttestationSha256': kernel_sha,
            'confinementProfileSha256': binding.confinement_profile_sha256,
            'rawOutcomeBase64': base64.b64encode(outcome_raw).decode(),
            'rawKernelAttestationBase64': base64.b64encode(kernel_raw).decode(),
            'rawCapsuleManifestBase64': base64.b64encode(manifest_raw).decode(),
            'rawPrivateReservationBase64': base64.b64encode(reservation_raw).decode(), 'outcome': projected}
