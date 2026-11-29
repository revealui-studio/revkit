"""UNINSTALLED internal foundation; no CLI, production adapters, or code release.

The Journal adapter must use the existing root work-executions custody/CAS and
create-only evidence publication. It is not a second admission/consumption store.
Every Protocol below is an explicit, as-yet-unwired native integration seam.
Pure tests supply TEST adapters; passing them establishes no runtime authority.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import re
from typing import Callable, Protocol


class Held(RuntimeError):
    """Preserve journal and original owner; no automatic replay/reconstruction."""


def need(value: object, reason: str) -> None:
    if not value:
        raise Held(reason)


def encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + '\n').encode()


def digest(value: object) -> str:
    return hashlib.sha256(encoded(value)).hexdigest()


def hex64(value: object) -> bool:
    return type(value) is str and re.fullmatch('[a-f0-9]{64}', value) is not None


@dataclass(frozen=True)
class RootWorker:
    pid: int
    birth: str
    boot_id: str
    uid: int = 0
    euid: int = 0
    gid: int = 0
    egid: int = 0

    def validate(self) -> None:
        need(all(type(value) is int for value in (self.uid, self.euid, self.gid, self.egid))
             and (self.uid, self.euid, self.gid, self.egid) == (0, 0, 0, 0), 'root worker identity required')
        need(type(self.pid) is int and self.pid > 1, 'worker PID refused')
        need(type(self.boot_id) is str and re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', self.boot_id), 'boot ID refused')
        need(type(self.birth) is str and re.fullmatch(re.escape(self.boot_id) + ':[0-9]{1,24}', self.birth), 'worker birth refused')


@dataclass(frozen=True)
class Binding:
    execution_id: str
    intent_sha256: str
    reservation_sha256: str
    invocation_sha256: str
    runtime_source_sha256: str
    submission_nonce: str
    admission_id: str
    generation: str
    incarnation: str
    worker: RootWorker
    child_uid: int
    deadline_monotonic: float

    def validate(self) -> None:
        self.worker.validate()
        for name in ('execution_id', 'intent_sha256', 'reservation_sha256', 'invocation_sha256',
                     'runtime_source_sha256', 'submission_nonce', 'admission_id'):
            need(hex64(getattr(self, name)), 'binding digest refused: ' + name)
        for value in (self.generation, self.incarnation):
            need(type(value) is str and re.fullmatch('[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', value), 'registered generation/incarnation refused')
        need(type(self.child_uid) is int and 10000 <= self.child_uid <= 60000, 'coding UID refused')
        need(type(self.deadline_monotonic) in (int, float) and
             0 < self.deadline_monotonic < float('inf'), 'original deadline refused')


@dataclass(frozen=True)
class ChildIdentity:
    pid: int
    uid: int
    birth: str
    parent_pid: int

    def validate(self, binding: Binding) -> None:
        need(type(self.pid) is int and self.pid > 1 and self.pid != binding.worker.pid,
             'distinct original child required')
        need(type(self.uid) is int and type(self.parent_pid) is int
             and self.uid == binding.child_uid and self.parent_pid == binding.worker.pid,
             'original child role/parent differs')
        need(type(self.birth) is str and re.fullmatch(re.escape(binding.worker.boot_id) + ':[0-9]{1,24}', self.birth), 'child birth refused')


@dataclass(frozen=True)
class ChildRecord:
    binding: Binding
    child: ChildIdentity
    kind: str = 'registered-owned-blocked-child/v1'

    def validate(self, binding: Binding) -> None:
        self.binding.validate()
        self.child.validate(binding)
        need(self.kind == 'registered-owned-blocked-child/v1'
             and encoded(asdict(self.binding)) == encoded(asdict(binding)),
             'immutable child record kind/binding differs')

    @property
    def sha256(self) -> str:
        return digest(asdict(self))


@dataclass(frozen=True)
class Phase:
    """Schema3 input is byte-compatible with current invocation-observed phase.

    New schema4 extends the same journal, preserving exact original references.
    Phase data never reconstructs a child handle or permits target execution.
    """
    execution_id: str
    intent_sha256: str
    reservation_sha256: str
    invocation_sha256: str
    name: str = 'invocation-observed'
    sequence: int = 2
    schema: int = 3
    previous_sha256: str | None = None
    child_record_sha256: str | None = None
    protection_sha256: str | None = None
    reap_sha256: str | None = None
    reason: str | None = None
    unstarted_sha256: str | None = None

    def body(self) -> dict:
        value = {'schema': self.schema, 'executionId': self.execution_id,
                 'intentSha256': self.intent_sha256, 'reservationSha256': self.reservation_sha256,
                 'invocationSha256': self.invocation_sha256, 'phase': self.name, 'sequence': self.sequence}
        if self.schema == 4:
            value.update(previousPhaseSha256=self.previous_sha256,
                         childRecordSha256=self.child_record_sha256,
                         protectionSha256=self.protection_sha256,
                         reapSha256=self.reap_sha256, reason=self.reason)
            if self.unstarted_sha256 is not None:
                value['unstartedSha256'] = self.unstarted_sha256
        return value

    @property
    def sha256(self) -> str:
        return hashlib.sha256(encoded(self.body())).hexdigest()

    def validate(self, binding: Binding) -> None:
        need(type(self.schema) is int, 'phase schema requires exact integer')
        need((self.execution_id, self.intent_sha256, self.reservation_sha256, self.invocation_sha256) ==
             (binding.execution_id, binding.intent_sha256, binding.reservation_sha256, binding.invocation_sha256), 'journal binding differs')
        need(type(self.sequence) is int, 'phase sequence refused')
        if self.schema == 3:
            need(self.name == 'invocation-observed' and self.sequence == 2 and
                 all(x is None for x in (self.previous_sha256, self.child_record_sha256,
                                        self.protection_sha256, self.reap_sha256, self.reason, self.unstarted_sha256)),
                 'only the exact existing invocation phase may start')
            return
        need(self.schema == 4 and 3 <= self.sequence <= 12 and hex64(self.previous_sha256), 'new phase header refused')
        names = {'child-create-pending', 'child-bound', 'protection-pending', 'protected-blocked',
                 'stopping', 'retained-unknown', 'terminal-reaped', 'released',
                 'terminal-unstarted', 'released-unstarted'}
        need(self.name in names, 'new phase refused')
        for value in (self.child_record_sha256, self.protection_sha256, self.reap_sha256, self.unstarted_sha256):
            need(value is None or hex64(value), 'phase evidence digest refused')
        if self.name == 'child-create-pending':
            need(self.child_record_sha256 is None and self.protection_sha256 is None,
                 'premature child/protection evidence')
        if self.name in {'child-bound', 'protection-pending'}:
            need(self.protection_sha256 is None, 'premature daemon protection evidence')
        need(self.protection_sha256 is None or self.child_record_sha256 is not None,
             'protection cannot precede child evidence')
        if self.name in {'child-bound', 'protection-pending', 'protected-blocked'}:
            need(hex64(self.child_record_sha256), 'child custody evidence required')
        if self.name == 'protected-blocked':
            need(hex64(self.protection_sha256), 'daemon protection evidence required')
        if self.name in {'terminal-reaped', 'released'}:
            need(hex64(self.reap_sha256), 'original-owner reap evidence required')
        else:
            need(self.reap_sha256 is None, 'premature terminal evidence')
        if self.name in {'terminal-unstarted', 'released-unstarted'}:
            need(hex64(self.unstarted_sha256) and self.child_record_sha256 is None
                 and self.protection_sha256 is None and self.reap_sha256 is None,
                 'distinct unstarted proof without child/reap required')
        else:
            need(self.unstarted_sha256 is None, 'premature unstarted evidence')
        if self.name in {'stopping', 'retained-unknown', 'terminal-reaped', 'released',
                         'terminal-unstarted', 'released-unstarted'}:
            need(self.reason in {'cancel', 'deadline', 'failure', 'normal-stop'}, 'stop reason refused')
        else:
            need(self.reason is None, 'premature stop reason')


ADJACENT = {
    'invocation-observed': {'child-create-pending', 'stopping'},
    'child-create-pending': {'child-bound', 'stopping', 'retained-unknown'},
    'child-bound': {'protection-pending', 'stopping', 'retained-unknown'},
    'protection-pending': {'protected-blocked', 'stopping', 'retained-unknown'},
    'protected-blocked': {'stopping', 'retained-unknown'},
    'stopping': {'terminal-reaped', 'terminal-unstarted', 'retained-unknown'},
    'retained-unknown': set(),  # A new process may never adopt uncertain custody.
    'terminal-reaped': {'released'},
    'released': set(),
    'terminal-unstarted': {'released-unstarted'},
    'released-unstarted': set(),
}


class Journal(Protocol):
    """Existing native root custody/CAS adapter; no implementation here."""
    def read(self) -> Phase: ...
    def compare_and_swap(self, expected_sha256: str, proposed: Phase) -> None: ...
    def publish_child(self, record: ChildRecord) -> None: ...
    def read_child(self, expected_sha256: str) -> ChildRecord: ...
    def publish_reap(self, facts: dict) -> None: ...
    def read_reap(self, expected_sha256: str) -> dict: ...
    def publish_unstarted(self, facts: dict) -> None: ...
    def read_unstarted(self, expected_sha256: str) -> dict: ...


@dataclass(frozen=True)
class ReapProof:
    # Nonserializable original-handle identity is checked before writing facts.
    original_handle: object
    pid: int
    birth: str | None
    worker: RootWorker
    directly_waited: bool
    cleanup_done: bool

    def facts(self, binding: Binding) -> dict:
        return {'kind': 'original-worker-waitpid/v1', 'pid': self.pid, 'birth': self.birth,
                'worker': asdict(self.worker), 'directlyWaited': self.directly_waited,
                'cleanupDone': self.cleanup_done, 'targetCodeReleased': False,
                'bindingSha256': digest(asdict(binding))}


class Child(Protocol):
    def observe(self) -> ChildIdentity: ...
    def close_and_reap(self) -> ReapProof: ...


class ConstructionUncertain(Held):
    def __init__(self, original_child: Child | None):
        super().__init__('child construction uncertain; preserve original owner')
        self.original_child = original_child


@dataclass(frozen=True)
class Protection:
    child_record_sha256: str
    admission_id: str
    generation: str
    incarnation: str
    evidence_sha256: str

    def validate(self, binding: Binding, child_record: ChildRecord) -> None:
        need(self.child_record_sha256 == child_record.sha256 and self.admission_id == binding.admission_id
             and self.generation == binding.generation and self.incarnation == binding.incarnation
             and hex64(self.evidence_sha256), 'same-lease daemon protection differs')


class DaemonProtection(Protocol):
    """Existing bind/release interface; no RPC/sudo implementation.

    attach maps to bindExecution ONLY. Existing prepareExecution must already
    have verified child=None and installed exact service protection BEFORE the
    first factory call; the CurrentAuthority seam must enforce that prerequisite.
    """
    def attach(self, binding: Binding, child_record: ChildRecord) -> Protection: ...
    def release_terminal(self, binding: Binding, child_record: ChildRecord, terminal: Phase) -> None: ...


class CurrentAuthority(Protocol):
    """Missing production root/daemon/manager verifier, never a permissive callback.

    Must check actual root UID/saved identity, exact self argv/worker birth,
    runtime/admission/reservation/invocation/cgroup custody and original deadline.
    Before creation it MUST check existing daemon prepareExecution's exact
    preparing record and same-lease service hold (root verifier child=None).
    After binding it checks the bound child, generation/incarnation and durable
    helper protection. Reads/IPC are outside the Journal CAS lock.
    """
    def __call__(self, binding: Binding, phase: Phase, child: Child | None) -> None: ...


class BlockedOwner:
    """One in-memory worker owner, never recovered from a Phase/PID lookup."""
    def __init__(self, binding: Binding, journal: Journal, protection: DaemonProtection,
                 child_factory: Callable[[], Child],
                 assert_current: CurrentAuthority,
                 clock: Callable[[], float]):
        binding.validate()
        self.binding, self.journal, self.protection = binding, journal, protection
        self.child_factory, self.assert_current, self.clock = child_factory, assert_current, clock
        self._started = self._factory_attempted = self._stop_attempted = False
        self._claimed_start = False
        self._protection_attempted = False
        self._child: Child | None = None
        self._child_record: ChildRecord | None = None
        self._terminal: Phase | None = None
        self._creation_phase: Phase | None = None
        self._release_attempted = False

    def _read(self) -> Phase:
        phase = self.journal.read()
        phase.validate(self.binding)
        return phase

    def _fence(self, phase: Phase) -> None:
        need(self.clock() < self.binding.deadline_monotonic, 'original deadline exhausted')
        self.assert_current(self.binding, phase, self._child)
        need(self.clock() < self.binding.deadline_monotonic and self._read() == phase,
             'authority/phase changed across fence')

    def _advance(self, previous: Phase, name: str, **changes: object) -> Phase:
        need(name in ADJACENT[previous.name], 'phase adjacency refused')
        value = Phase(previous.execution_id, previous.intent_sha256, previous.reservation_sha256,
                      previous.invocation_sha256, name, previous.sequence + 1, 4, previous.sha256,
                      changes.get('child_record_sha256', previous.child_record_sha256),
                      changes.get('protection_sha256', previous.protection_sha256),
                      changes.get('reap_sha256', previous.reap_sha256),
                      changes.get('reason', previous.reason),
                      changes.get('unstarted_sha256', previous.unstarted_sha256))
        value.validate(self.binding)
        for field in ('child_record_sha256', 'protection_sha256', 'reap_sha256', 'reason', 'unstarted_sha256'):
            old = getattr(previous, field)
            need(old is None or getattr(value, field) == old, 'existing phase evidence cannot change')
        self.journal.compare_and_swap(previous.sha256, value)
        need(self._read() == value, 'phase durability/readback unconfirmed')
        return value

    def claim_creation(self) -> dict:
        """Consume the sole creation right before prepare IPC, without a fork.

        Only this in-memory owner may later use start_claimed/stop_unstarted.
        A journal child-create-pending record alone never recreates that right.
        """
        need(not self._started, 'owner entry already consumed')
        self._started = True
        phase = self._read()
        need(phase.schema == 3, 'existing later phase cannot grant another fork')
        self._fence(phase)
        phase = self._advance(phase, 'child-create-pending')
        self._claimed_start = True
        self._creation_phase = phase
        return self.summary()

    def start(self) -> dict:
        self.claim_creation()
        return self.start_claimed()

    def start_claimed(self, *, defer_release: bool = False) -> dict:
        need(self._claimed_start and self._creation_phase is not None
             and not self._factory_attempted and not self._stop_attempted,
             'original unused in-memory creation claim required')
        try:
            phase = self._read()
            need(phase == self._creation_phase, 'original creation fence changed')
            self._fence(phase)
            self._factory_attempted = True  # Before construction; never retry on failure.
            try:
                self._child = self.child_factory()
            except ConstructionUncertain as error:
                self._child = error.original_child
                raise
            need(self._child is not None, 'child factory did not return original custody')
            identity = self._child.observe()
            identity.validate(self.binding)
            self._child_record = ChildRecord(self.binding, identity)
            self._child_record.validate(self.binding)
            self.journal.publish_child(self._child_record)
            need(self.journal.read_child(self._child_record.sha256) == self._child_record,
                 'child evidence durability/readback unconfirmed')
            phase = self._advance(phase, 'child-bound', child_record_sha256=self._child_record.sha256)
            self._fence(phase)
            phase = self._advance(phase, 'protection-pending')
            self._fence(phase)
            self._protection_attempted = True
            ack = self.protection.attach(self.binding, self._child_record)
            ack.validate(self.binding, self._child_record)
            self._fence(phase)
            need(self._child.observe() == identity, 'child changed across protection')
            phase = self._advance(phase, 'protected-blocked', protection_sha256=ack.evidence_sha256)
            self._fence(phase)
            return self.summary()
        except BaseException as original:
            # Failed CAS/start observation before any construction cannot grant
            # cleanup authority over another or uncertain journal owner.
            if not self._factory_attempted:
                raise
            try:
                self.stop('failure', release=not defer_release)
            except BaseException as cleanup:
                raise Held('blocked-owner failure; cleanup unconfirmed; retain original owner') from cleanup
            raise original

    def observe(self) -> dict:
        need(self._started and not self._stop_attempted and self._child_record is not None
             and self._child is not None, 'no active original blocked owner')
        phase = self._read()
        need(phase.name == 'protected-blocked', 'blocked/protected phase required')
        self._fence(phase)
        need(self._child.observe() == self._child_record.child, 'original blocked child changed')
        return self.summary()

    def stop(self, reason: str, *, release: bool = True) -> dict:
        need(reason in {'cancel', 'deadline', 'failure', 'normal-stop'}, 'stop reason refused')
        if self._terminal is not None:
            need(self._read() == self._terminal, 'durable terminal changed')
            return self.summary()
        need(not self._stop_attempted, 'cleanup attempt uncertain; retain original handles without replay')
        need(self._claimed_start, 'no original worker creation claim')
        self._stop_attempted = True
        # Revocation/expiry may block work but must never prevent original cleanup.
        # No manager/daemon call occurs while a Journal CAS lock is held.
        try:
            phase = self._read()
            need(phase.name not in {'retained-unknown', 'terminal-reaped', 'released',
                                    'terminal-unstarted', 'released-unstarted'},
                 'another/uncertain owner cannot finalize')
            if phase.name != 'stopping':
                phase = self._advance(phase, 'stopping', reason=reason)
        except BaseException:
            # Still close the original child even if journal CAS is uncertain.
            if self._child is not None:
                self._child.close_and_reap()
            raise
        if self._child is None:
            # A constructor may have forked before losing its handle. Absence of
            # an object/PID is NEVER an unstarted or reaped proof.
            self._advance(phase, 'retained-unknown')
            raise Held('no original child handle; terminal proof unavailable')
        try:
            proof = self._child.close_and_reap()
            proof.worker.validate()
            need(proof.original_handle is self._child and proof.worker == self.binding.worker
                 and proof.directly_waited is True and proof.cleanup_done is True
                 and type(proof.pid) is int and proof.pid > 1 and proof.pid != self.binding.worker.pid,
                 'original-worker wait/reaping proof refused')
            need(proof.birth is None or type(proof.birth) is str and
                 re.fullmatch(re.escape(self.binding.worker.boot_id) + ':[0-9]{1,24}', proof.birth),
                 'original-worker reap birth refused')
            if self._child_record is not None:
                need(proof.pid == self._child_record.child.pid and proof.birth == self._child_record.child.birth,
                     'wait proof differs from original child')
            facts = proof.facts(self.binding)
            self.journal.publish_reap(facts)
            reap_sha = digest(facts)
            need(self.journal.read_reap(reap_sha) == facts, 'reap evidence durability/readback unconfirmed')
            terminal = self._advance(phase, 'terminal-reaped', reap_sha256=reap_sha)
            self._terminal = terminal
        except BaseException:
            # Preserve partial evidence. Never overwrite another writer's phase.
            current = self._read()
            if current == phase:
                self._advance(phase, 'retained-unknown')
            raise
        if self._protection_attempted and release:
            self.release_terminal()
        return self.summary()

    def stop_unstarted(self, reason: str) -> dict:
        """Original owner attests its irreversible claim never reached factory.

        This is a separate proof kind, never a wait/PID-absence inference. A
        constructor attempt, including one losing its handle, forbids it forever.
        """
        need(reason in {'cancel', 'deadline', 'failure', 'normal-stop'}, 'stop reason refused')
        need(self._claimed_start and self._creation_phase is not None and
             not self._factory_attempted and not self._stop_attempted and self._child is None,
             'original unattempted factory custody required')
        self._stop_attempted = True
        phase = self._read()
        need(phase == self._creation_phase, 'original creation fence differs')
        phase = self._advance(phase, 'stopping', reason=reason)
        facts = {'kind': 'original-worker-unstarted/v1', 'binding': asdict(self.binding),
                 'bindingSha256': digest(asdict(self.binding)), 'worker': asdict(self.binding.worker),
                 'creationPhase': self._creation_phase.body(),
                 'creationPhaseSha256': self._creation_phase.sha256,
                 'factoryAttempted': False, 'childCreated': False, 'targetCodeReleased': False}
        self.journal.publish_unstarted(facts)
        evidence = digest(facts)
        need(self.journal.read_unstarted(evidence) == facts, 'unstarted custody readback differs')
        self._terminal = self._advance(phase, 'terminal-unstarted', unstarted_sha256=evidence)
        return self.summary()

    def release_terminal(self) -> dict:
        """At most one external release; durable terminal always precedes IPC.

        The worker defers this while prepare/bind RPC is in flight, breaking
        daemon cancellation waits. Lost ACK leaves terminal proof, not release.
        """
        need(self._terminal is not None and self._read() == self._terminal and
             self._terminal.name in {'terminal-reaped', 'terminal-unstarted'} and
             not self._release_attempted, 'original terminal release attempt required')
        self._release_attempted = True
        self.protection.release_terminal(self.binding, self._child_record, self._terminal)
        name = 'released-unstarted' if self._terminal.name == 'terminal-unstarted' else 'released'
        self._terminal = self._advance(self._terminal, name)
        return self.summary()

    def summary(self) -> dict:
        phase = self._read()
        return {'kind': 'internal-blocked-owner-foundation', 'phase': phase.name,
                'executionId': self.binding.execution_id, 'phaseSha256': phase.sha256,
                'originalHandleRetained': self._child is not None,
                'terminalDurable': self._terminal is not None,
                'launchAuthority': False, 'targetCodeReleased': False,
                'credentialDelivery': False, 'databaseAdmitted': False,
                'productionWiringImplemented': False, 'acceptanceEstablished': False}


def verify_existing_terminal(binding: Binding, journal: Journal) -> dict:
    """Read-only finalizer: no factory, process lookup, kill, wait, or adoption.

    Trusts only the production Journal adapter's actual root custody and durable
    original-worker proof. Dead PID/cgroup emptiness/ExecStopPost are insufficient.
    """
    binding.validate()
    phase = journal.read()
    phase.validate(binding)
    need(phase.name in {'terminal-reaped', 'released', 'terminal-unstarted', 'released-unstarted'},
         'durable original-worker terminal required')
    if phase.name in {'terminal-unstarted', 'released-unstarted'}:
        facts = journal.read_unstarted(phase.unstarted_sha256)
        original = Phase(binding.execution_id, binding.intent_sha256, binding.reservation_sha256,
                         binding.invocation_sha256)
        creation = Phase(binding.execution_id, binding.intent_sha256, binding.reservation_sha256,
                         binding.invocation_sha256, 'child-create-pending', 3, 4, original.sha256)
        expected = {'kind': 'original-worker-unstarted/v1', 'binding': asdict(binding),
                    'bindingSha256': digest(asdict(binding)), 'worker': asdict(binding.worker),
                    'creationPhase': creation.body(), 'creationPhaseSha256': creation.sha256,
                    'factoryAttempted': False, 'childCreated': False, 'targetCodeReleased': False}
        need(encoded(facts) == encoded(expected) and digest(facts) == phase.unstarted_sha256,
             'durable original-worker unstarted proof differs')
        need(journal.read() == phase and journal.read_unstarted(phase.unstarted_sha256) == facts,
             'unstarted custody changed during finalization')
        return {'kind': 'existing-terminal-observation', 'executionId': binding.execution_id,
                'terminalKind': 'original-worker-unstarted/v1', 'phaseSha256': phase.sha256,
                'unstartedSha256': phase.unstarted_sha256, 'terminalDurable': True,
                'protectionReleaseRecorded': phase.name == 'released-unstarted',
                'launchAuthority': False, 'credentialDelivery': False, 'databaseAdmitted': False,
                'productionWiringImplemented': False, 'acceptanceEstablished': False, 'writes': False}
    facts = journal.read_reap(phase.reap_sha256)
    need(set(facts) == {'kind', 'pid', 'birth', 'worker', 'directlyWaited', 'cleanupDone', 'targetCodeReleased', 'bindingSha256'}
         and digest(facts) == phase.reap_sha256 and facts.get('kind') == 'original-worker-waitpid/v1'
         and encoded(facts.get('worker')) == encoded(asdict(binding.worker)) and facts.get('directlyWaited') is True
         and facts.get('cleanupDone') is True and facts.get('targetCodeReleased') is False,
         'durable original-worker reap proof differs')
    need(facts.get('bindingSha256') == digest(asdict(binding)), 'terminal execution binding differs')
    need(type(facts.get('pid')) is int and facts['pid'] > 1 and facts['pid'] != binding.worker.pid
         and (facts.get('birth') is None or type(facts['birth']) is str and
              re.fullmatch(re.escape(binding.worker.boot_id) + ':[0-9]{1,24}', facts['birth'])),
         'terminal original-child identity shape differs')
    if phase.child_record_sha256 is not None:
        record = journal.read_child(phase.child_record_sha256)
        record.validate(binding)
        need(record.binding == binding and record.sha256 == phase.child_record_sha256
             and facts.get('pid') == record.child.pid and facts.get('birth') == record.child.birth,
             'terminal immutable child binding differs')
    need(journal.read() == phase and journal.read_reap(phase.reap_sha256) == facts,
         'terminal custody changed during finalization')
    if phase.child_record_sha256 is not None:
        need(journal.read_child(phase.child_record_sha256) == record, 'terminal child evidence changed')
    return {'kind': 'existing-terminal-observation', 'executionId': binding.execution_id,
            'phaseSha256': phase.sha256, 'reapSha256': phase.reap_sha256,
            'terminalDurable': True, 'protectionReleaseRecorded': phase.name == 'released',
            'launchAuthority': False, 'credentialDelivery': False, 'databaseAdmitted': False,
            'productionWiringImplemented': False, 'acceptanceEstablished': False, 'writes': False}
