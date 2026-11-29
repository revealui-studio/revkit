"""Unprivileged tests for the owner-bound planning repository identity.

The root-owned file and policy reads are replaced with in-memory stand-ins so
the fail-closed logic below the guard is exercised without root. Production
reads go through work_execution_read (root:root, exact mode, O_NOFOLLOW).
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runtime = load("agent_runtime", "shell/lib/agent-runtime.py")
IDENTITY = {"schema": 1, "repository": "ExampleOwner/example-planning", "checkout": "example-planning"}


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


class PlanningRepository(unittest.TestCase):
    def stage(self, identity=IDENTITY, binding_sha=None, binding=True, unreadable=False):
        raw = encoded(identity)
        digest = binding_sha or hashlib.sha256(raw).hexdigest()
        policy = {"schema": 4}
        if binding:
            policy["planningBinding"] = {"path": str(runtime.PLANNING_FILE), "sha256": digest}

        def read(path, limit, mode):
            self.assertEqual((Path(path), limit, mode), (runtime.PLANNING_FILE, 4096, 0o644))
            if unreadable:
                raise runtime.Denied("revealfleet_agent_runtime_denied: immutable:1")
            return raw

        def read_json(path, limit, mode):
            self.assertEqual((Path(path), mode), (runtime.POLICY, 0o644))
            return {"policy": policy}

        for name, value in (("work_execution_read", read), ("work_execution_json", read_json)):
            patched = patch.object(runtime, name, value)
            patched.start()
            self.addCleanup(patched.stop)

    def denied(self, text):
        with self.assertRaises(runtime.Denied) as caught:
            runtime.planning_repository()
        self.assertIn(text, str(caught.exception))
        self.assertIn("docs/native-runtime-owner-steps.md", str(caught.exception))

    def test_bound_identity_is_added_to_public_review_set(self):
        self.stage()
        self.assertEqual(runtime.planning_repositories(), frozenset({IDENTITY["repository"]}))
        repositories = runtime.review_repositories()
        self.assertEqual(repositories[IDENTITY["repository"]], IDENTITY["checkout"])
        for name, checkout in runtime.PUBLIC_REVIEW_REPOSITORIES.items():
            self.assertEqual(repositories[name], checkout)

    def test_missing_binding_fails_closed(self):
        self.stage(binding=False)
        self.denied("binding missing")

    def test_missing_or_not_root_owned_file_fails_closed(self):
        self.stage(unreadable=True)
        self.denied("root:root 0644")

    def test_digest_drift_fails_closed(self):
        self.stage(binding_sha="0" * 64)
        self.denied("differs from its reviewed digest")

    def test_invalid_shapes_fail_closed(self):
        public = next(iter(runtime.PUBLIC_REVIEW_REPOSITORIES))
        for identity in ({**IDENTITY, "extra": 1}, {**IDENTITY, "schema": 2},
                         {**IDENTITY, "repository": public}, {**IDENTITY, "repository": "no-owner"},
                         {**IDENTITY, "checkout": "Bad/Slug"}):
            with self.subTest(identity=identity):
                patch.stopall()
                self.stage(identity=identity)
                self.denied("invalid shape")

    def test_binding_path_is_fixed(self):
        with self.assertRaises(runtime.Denied):
            runtime.planning_binding_shape({"path": "/tmp/planning-repository.json", "sha256": "a" * 64})
        with self.assertRaises(runtime.Denied):
            runtime.planning_binding_shape({"path": str(runtime.PLANNING_FILE), "sha256": "A" * 64})

    def test_binding_only_added_forward_or_removed_by_rollback(self):
        bound = {"path": str(runtime.PLANNING_FILE), "sha256": "a" * 64}
        base = {"schema": 4, "agents": {}}
        identity = runtime.source_policy_identity
        cases = [
            (base, {**base, "planningBinding": bound}, False, True),
            ({**base, "planningBinding": bound}, base, True, True),
            ({**base, "planningBinding": bound}, base, False, False),
            (base, {**base, "planningBinding": bound}, True, False),
            ({**base, "planningBinding": bound}, {**base, "planningBinding": {**bound, "sha256": "b" * 64}}, False, False),
            ({"schema": 3, "agents": {}}, {"schema": 3, "agents": {}, "planningBinding": bound}, False, False),
        ]
        for before, after, rollback, allowed in cases:
            with self.subTest(before=before, after=after, rollback=rollback):
                try:
                    identity(before, after, rollback)
                    outcome = True
                except runtime.Denied as error:
                    outcome = "planning binding" not in str(error)
                self.assertEqual(outcome, allowed)

    def test_public_sources_carry_placeholder_only(self):
        canary = json.loads((ROOT / "shell/lib/registered-artifact-canary.json").read_text())
        text = json.dumps(canary)
        self.assertIn(runtime.PLANNING_TOKEN, text)
        native = load("registered_artifact_native", "shell/lib/registered-artifact-native.py")

        class Broker:
            PLANNING_TOKEN = runtime.PLANNING_TOKEN

            @staticmethod
            def planning_repository():
                return {"repository": IDENTITY["repository"], "checkout": IDENTITY["checkout"]}

        rendered = json.dumps(native.render_planning(canary, Broker))
        self.assertNotIn(runtime.PLANNING_TOKEN, rendered)
        self.assertIn(IDENTITY["repository"], rendered)


if __name__ == "__main__":
    unittest.main()
