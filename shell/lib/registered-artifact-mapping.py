"""Pure mapping of validated DATA onto the existing owner-model binding.

No argument is authenticated here. Production must supply pinned modules, its
actual authenticated original root Binding, signed-task/source bindings,
original deadline seal/timestamps, reviewed profile digest and output hashes.
The returned ArtifactBinding is DATA, not launch or completion authority.
"""
import hashlib
import math
import re


class Refused(ValueError):
    pass


def need(ok, category):
    if not ok:
        raise Refused(category)


def finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def hex64(value):
    return type(value) is str and re.fullmatch(r'[a-f0-9]{64}', value) is not None


def map_binding(parsed, *, intent_api, owner_api, model, execution, bindings, seal,
                now, monotonic_now_usec, original_claimed_monotonic,
                confinement_profile_sha256, expected_output_hashes, allowed_repositories):
    need(type(parsed) is intent_api.StructuralIntent, 'exact-structural-intent-data-required')
    # Revalidate against the same original external seal and fresh observations;
    # do not trust a cached remaining-runtime number or a publicly built wrapper.
    current = intent_api.validate(parsed.canonical_bytes, now=now,
        monotonic_now_usec=monotonic_now_usec, bindings=bindings, seal=seal,
        allowed_repositories=allowed_repositories)
    value = current.value()
    need(type(execution) is model.Binding, 'exact-existing-root-binding-required')
    execution.validate()
    need(execution.execution_id == hashlib.sha256(current.canonical_bytes).hexdigest(),
         'existing-execution-id-does-not-bind-intent')
    for name, field in (('admission_id', 'admissionId'), ('generation', 'generation'),
                        ('incarnation', 'incarnation'), ('runtime_source_sha256', 'runtimeSourceSha256')):
        need(getattr(execution, name) == value[field], 'existing-root-source-or-admission-binding-differs')
    # Keep original seconds values; converting integer microseconds back to
    # float could silently replace the original deadline or its precision.
    need(finite(original_claimed_monotonic) and finite(execution.deadline_monotonic)
         and 0 < original_claimed_monotonic < execution.deadline_monotonic
         and int(original_claimed_monotonic * 1000000) == seal['issuedMonotonicUSec']
         and int(execution.deadline_monotonic * 1000000) == seal['deadlineMonotonicUSec'],
         'original-monotonic-timestamps-do-not-match-seal')
    need(hex64(confinement_profile_sha256), 'reviewed-profile-digest-required')
    need(type(expected_output_hashes) is dict and set(expected_output_hashes) == {'stdout', 'stderr'}
         and all(hex64(v) for v in expected_output_hashes.values()), 'exact-external-output-hashes-required')
    task = value['task']
    task_binding = owner_api.Task(task_id=task['taskId'], claimant_agent_id=task['claimantAgentId'],
        claimant_fingerprint=task['claimantFingerprint'], description_sha256=task['descriptionSha256'],
        repository=task['repository'], expected_commit=task['expectedCommit'],
        checkout_id=task['checkoutId'], checkout_request_sha256=task['checkoutRequestSha256'])
    launch = owner_api.LaunchSpec(artifact_request_sha256=value['artifactRequestSha256'],
        artifact_sha256=value['artifactSha256'], node_tool_sha256=value['tools']['node'],
        entrypoint=value['entrypoint'], cwd=value['cwd'], argv=tuple(value['argv']),
        expected_stdout_sha256=expected_output_hashes['stdout'],
        expected_stderr_sha256=expected_output_hashes['stderr'],
        environment=tuple(sorted(value['environment'].items())))
    limits, output = value['limits'], value['outputBounds']
    budget = owner_api.Budget(claimed_monotonic=original_claimed_monotonic,
        deadline_monotonic=execution.deadline_monotonic, attempts=limits['attempts'],
        concurrency=limits['concurrency'], total_seconds=limits['totalWallClockSeconds'],
        runtime_seconds=limits['runtimeMaxSeconds'], startup_reserve_seconds=limits['startupReserveSeconds'],
        stop_reserve_seconds=limits['stopReserveSeconds'], memory_max_bytes=limits['memoryMaxBytes'],
        tasks_max=limits['tasksMax'], cpu_weight=limits['cpuWeight'],
        stdout_max_bytes=output['stdoutMaxBytes'], stderr_max_bytes=output['stderrMaxBytes'],
        combined_max_bytes=output['combinedMaxBytes'])
    result = owner_api.ArtifactBinding(execution=execution, task=task_binding, launch=launch,
        budget=budget, confinement_profile_sha256=confinement_profile_sha256,
        kind=value['kind'], profile=value['profile'], schema=value['schema'])
    result.validate(model, allowed_repositories)
    return result
