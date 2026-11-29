"""Pure schema2 task-intent validation; no identity, profile or launch authority.

The production adapter must independently authenticate its bindings and original
deadline seal, verify the ordinary signed task claim, and enforce the kernel
profile. Supplying matching dictionaries here proves none of those facts.
Schema1 remains the existing broker's blocked-child contract and is refused here.
"""
import json
import re
from dataclasses import dataclass

MAX_BYTES = 65536
PROFILE = 'registered-readonly-node-v1'
TOOLS = frozenset({'node', 'revvault'})
LEGACY_FIELDS = frozenset({'schema', 'admissionId', 'generation', 'incarnation',
    'runtimeSourceSha256', 'artifactRequestSha256', 'artifactSha256', 'tools',
    'entrypoint', 'cwd', 'argv', 'environment', 'deadline'})
FIELDS = LEGACY_FIELDS | {'kind', 'issuedAt', 'task', 'profile', 'limits', 'outputBounds'}
TASK_FIELDS = frozenset({'taskId', 'claimantAgentId', 'claimantFingerprint',
    'descriptionSha256', 'repository', 'expectedCommit', 'checkoutId', 'checkoutRequestSha256'})
BINDING_FIELDS = frozenset({'admissionId', 'generation', 'incarnation', 'runtimeSourceSha256',
    'artifactRequestSha256', 'artifactSha256', 'tools', 'entrypoint', 'cwd', 'argv', 'task'})
SEAL_FIELDS = frozenset({'issuedAt', 'deadline', 'issuedMonotonicUSec',
    'deadlineMonotonicUSec', 'admissionExpiresAt'})
LIMITS = {'attempts': 1, 'concurrency': 1, 'totalWallClockSeconds': 60,
    'startupReserveSeconds': 5, 'stopReserveSeconds': 5, 'runtimeMaxSeconds': 50,
    'memoryMaxBytes': 536870912, 'tasksMax': 8, 'cpuWeight': 10, 'automaticRetry': False}
OUTPUT = {'stdoutMaxBytes': 8192, 'stderrMaxBytes': 8192, 'combinedMaxBytes': 16384}


class Refused(ValueError):
    pass


def need(ok, category):
    if not ok:
        raise Refused(category)


def canonical(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + '\n').encode('utf-8')


def closed(value, fields, category):
    need(type(value) is dict and set(value) == fields, category)


def constants(value, expected, category):
    closed(value, set(expected), category)
    need(all(type(value[k]) is type(v) and value[k] == v for k, v in expected.items()), category)


def digest(value):
    return type(value) is str and re.fullmatch(r'[a-f0-9]{64}', value) is not None


def uuid4(value):
    return type(value) is str and re.fullmatch(
        r'[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}', value) is not None


def relative_path(value):
    need(type(value) is str and 0 < len(value) <= 1024, 'artifact-path-shape')
    parts = value.split('/')
    need(all(re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*', p) and p not in ('.', '..')
             for p in parts), 'artifact-path-shape')


def task_shape(task, admission_id, allowed_repositories):
    closed(task, TASK_FIELDS, 'closed-task-binding-required')
    need(type(task['taskId']) is str and 0 < len(task['taskId']) <= 256, 'task-id-shape')
    # Grammars match protocol/did.ts. Service registration has no ordinary task
    # identity: explicitly exclude its reserved session name and admission ID.
    agent = task['claimantAgentId']
    need(type(agent) is str and re.fullmatch(r'[0-9A-Za-z_-]{1,128}', agent), 'claimant-agent-id-shape')
    need(not agent.startswith('revealfleet-work-') and agent != admission_id,
         'service-admission-is-not-ordinary-task-claimant')
    fingerprint = task['claimantFingerprint']
    need(type(fingerprint) is str and re.fullmatch(r'[1-9A-HJ-NP-Za-km-z]{1,128}', fingerprint),
         'claimant-fingerprint-shape')
    need(digest(task['descriptionSha256']) and digest(task['checkoutRequestSha256']),
         'task-source-digest-shape')
    need(type(allowed_repositories) in (set, frozenset) and 0 < len(allowed_repositories) <= 16
         and all(type(v) is str for v in allowed_repositories)
         and type(task['repository']) is str and task['repository'] in allowed_repositories,
         'repository-not-in-explicit-adapter-allowlist')
    need(type(task['expectedCommit']) is str and re.fullmatch(r'[0-9a-f]{40}', task['expectedCommit']),
         'task-commit-shape')
    # Matches broker.review_identifier and checkout_request; repository selection
    # must come from the adapter's actual reviewed allowlist, not a regex guess.
    need(type(task['checkoutId']) is str and re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', task['checkoutId']),
         'checkout-id-shape')


def shape(value, allowed_repositories):
    closed(value, FIELDS, 'closed-schema2-task-intent-required')
    need(type(value['schema']) is int and value['schema'] == 2
         and value['kind'] == 'registered-artifact-task', 'schema2-task-kind-required')
    for key in ('admissionId', 'runtimeSourceSha256', 'artifactRequestSha256', 'artifactSha256'):
        need(digest(value[key]), 'intent-digest-shape')
    need(uuid4(value['generation']) and uuid4(value['incarnation']), 'intent-generation-shape')
    closed(value['tools'], TOOLS, 'closed-tool-bindings-required')
    need(all(digest(v) for v in value['tools'].values()), 'tool-digest-shape')
    relative_path(value['entrypoint'])
    need(value['entrypoint'].endswith(('.js', '.cjs', '.mjs')), 'node-script-entrypoint-required')
    need(value['cwd'] == '.', 'reviewed-artifact-root-cwd-required')
    args = value['argv']
    need(type(args) is list and len(args) <= 64 and all(type(v) is str
         and re.fullmatch(r'[A-Za-z0-9_./:=@,+-]{1,256}', v)
         and '://' not in v and '..' not in v.split('/') for v in args), 'closed-nonsecret-argv-required')
    constants(value['environment'], {'NODE_ENV': 'test', 'TZ': 'UTC'}, 'fixed-environment-required')
    need(type(value['profile']) is str and value['profile'] == PROFILE, 'reviewed-profile-name-required')
    constants(value['limits'], LIMITS, 'fixed-execution-limits-required')
    constants(value['outputBounds'], OUTPUT, 'fixed-output-bounds-required')
    need(type(value['issuedAt']) is int and type(value['deadline']) is int
         and 0 < value['issuedAt'] < value['deadline'] < 2**53
         and value['deadline'] - value['issuedAt'] <= LIMITS['totalWallClockSeconds'],
         'absolute-task-window-required')
    task_shape(value['task'], value['admissionId'], allowed_repositories)
    return value


@dataclass(frozen=True)
class StructuralIntent:
    """Canonical DATA only. It is not a verified claim, budget or capability."""
    canonical_bytes: bytes
    observed_runtime_ceiling_usec: int

    def value(self):
        # Return a fresh copy so mutation cannot alter the retained parsed bytes.
        return json.loads(self.canonical_bytes)


def validate(raw, *, now, monotonic_now_usec, bindings, seal, allowed_repositories):
    """Validate against explicit externally supplied bindings and original seal.

    This function neither authenticates those inputs nor creates them. The
    production adapter must verify their provenance before using this result.
    It must also recheck the SAME absolute/monotonic deadlines at every launch
    boundary; observed_runtime_ceiling_usec is an observation, never a new timer.
    """
    need(type(raw) is bytes and 0 < len(raw) <= MAX_BYTES, 'bounded-intent-bytes-required')
    def pairs(items):
        result = {}
        for key, value in items:
            need(key not in result, 'duplicate-intent-key')
            result[key] = value
        return result
    def invalid(_):
        raise Refused('nonfinite-intent-number')
    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    except (UnicodeError, json.JSONDecodeError):
        raise Refused('invalid-intent-json') from None
    need(canonical(value) == raw, 'canonical-intent-bytes-required')
    shape(value, allowed_repositories)
    closed(bindings, BINDING_FIELDS, 'explicit-source-task-bindings-required')
    # Exact comparisons tie every task/claimant/source/tool/workload selection to
    # independently authenticated production records. No optional/default seam.
    need(all(canonical(value[k]) == canonical(bindings[k]) for k in BINDING_FIELDS),
         'source-task-or-workload-binding-differs')
    closed(seal, SEAL_FIELDS, 'original-deadline-seal-required')
    need(all(type(v) is int and 0 < v < 2**63 for v in seal.values()), 'deadline-seal-integer-shape')
    need(type(now) is int and type(monotonic_now_usec) is int, 'explicit-clock-observations-required')
    need(value['issuedAt'] == seal['issuedAt'] and value['deadline'] == seal['deadline'],
         'sealed-deadline-renewal-refused')
    need(seal['issuedAt'] <= now < seal['deadline'] <= seal['admissionExpiresAt']
         and seal['issuedMonotonicUSec'] <= monotonic_now_usec < seal['deadlineMonotonicUSec']
         and seal['deadlineMonotonicUSec'] - seal['issuedMonotonicUSec'] <=
             (seal['deadline'] - seal['issuedAt']) * 1000000,
         'expired-or-inconsistent-original-window')
    remaining = min((seal['deadline'] - now) * 1000000,
                    seal['deadlineMonotonicUSec'] - monotonic_now_usec)
    reserve = (LIMITS['startupReserveSeconds'] + LIMITS['stopReserveSeconds']) * 1000000
    need(remaining > reserve, 'insufficient-original-start-stop-window')
    runtime_ceiling = min(LIMITS['runtimeMaxSeconds'] * 1000000, remaining - reserve)
    return StructuralIntent(raw, runtime_ceiling)
