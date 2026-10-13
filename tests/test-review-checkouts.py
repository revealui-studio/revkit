import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('agent_runtime', SOURCE / 'shell/lib/agent-runtime.py')
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class ReviewCheckoutTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.source = self.root / 'source'
        self.source.mkdir()
        self.git(self.source, 'init', '-q', '--template=')
        self.git(self.source, 'checkout', '-q', '-b', 'refs/heads/fixture/review'.removeprefix('refs/heads/'))
        (self.source / 'source.txt').write_text('reviewed source\n')
        self.git(self.source, 'add', 'source.txt')
        self.git(self.source, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@invalid.example',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Source fixture')
        self.commit = self.git(self.source, 'rev-parse', 'HEAD')
        self.bundle = self.root / 'source.bundle'
        self.git(self.source, 'bundle', 'create', str(self.bundle), 'refs/heads/fixture/review')
        self.digest = hashlib.sha256(self.bundle.read_bytes()).hexdigest()
        self.homes = {}
        for role in runtime.ROLES:
            private = self.root / role / 'home'
            private.mkdir(parents=True, mode=0o700)
            (private / 'revealfleet').mkdir(mode=0o700)
            self.homes[role] = private
        self.policy = {'agents': {role: {'uid': os.getuid(), 'executable': '/usr/bin/false'}
                                 for role in runtime.ROLES}}

    def tearDown(self):
        self.temporary.cleanup()

    @staticmethod
    def git(directory, *arguments):
        return subprocess.run(['git', '-c', 'core.hooksPath=/dev/null', '-C', str(directory), *arguments],
                              check=True, text=True, capture_output=True).stdout.strip()

    def request(self, repository='revealui-studio/revdev', role='codex'):
        return {'schema': 3, 'role': role, 'repository': repository,
                'checkoutId': 'review-a', 'sourceRef': 'refs/heads/fixture/review',
                'expectedCommit': self.commit,
                'bundlePath': str(runtime.STATE / 'source-bundles' / (self.digest + '.bundle')),
                'bundleSha256': self.digest}

    def child(self, repository='revealui-studio/revdev', role='codex', mode='fresh', commit=None, checkout_id='review-a', source_ref='refs/heads/fixture/review'):
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(runtime, 'home', side_effect=lambda role: self.homes[role]))
            stack.enter_context(patch.object(runtime, 'load', return_value=(self.policy, SOURCE)))
            # Unit tests exercise real Git; kernel admission is covered separately in the native VM.
            stack.enter_context(patch.object(runtime, 'kernel'))
            stack.enter_context(patch.object(runtime.sys, 'stdin', io.TextIOWrapper(io.BytesIO(self.bundle.read_bytes()))))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            runtime.checkout_child(role, commit or self.commit, mode,
                                   repository=repository, checkout_id=checkout_id, source_ref=source_ref)
        return self.homes[role] / 'revealfleet/.reviews' / checkout_id / repository.split('/')[1]

    def test_request_resolves_to_fixed_private_destination(self):
        self.assertEqual(runtime.checkout_request(self.request()),
                         runtime.home('codex') / 'revealfleet/.reviews/review-a/revdev')

    def test_rejects_arbitrary_identifiers_urls_paths_and_commits(self):
        changes = [dict(checkoutId='../revealui'), dict(checkoutId='/tmp/escape'),
                   dict(repository='attacker/revdev'), dict(expectedCommit='df1f144'),
                   dict(bundlePath='/tmp/source.bundle'), dict(sourceRef='refs/heads/../other'),
                   dict(sourceUrl='https://github.com/attacker/source.git'),
                   dict(checkoutId='bad.id'), dict(role='operator')]
        for change in changes:
            with self.subTest(change=change), self.assertRaises(runtime.Denied):
                runtime.checkout_request({**self.request(), **change})

    def test_two_independent_review_ids_preserve_existing_work(self):
        first = self.child(checkout_id='review-a')
        (first / 'source.txt').write_text('dirty first review')
        second = self.child(checkout_id='review-b')
        self.assertNotEqual(first, second)
        self.assertEqual((first / 'source.txt').read_text(), 'dirty first review')
        self.assertEqual(self.git(second, 'rev-parse', 'HEAD'), self.commit)
        with self.assertRaises(runtime.Denied):
            self.child(checkout_id='review-a')

    def test_valid_branch_is_bound_to_bundle(self):
        request = {**self.request(), 'sourceRef': 'refs/heads/another/review'}
        runtime.checkout_request(request)
        with self.assertRaises(runtime.Denied):
            self.child(source_ref=request['sourceRef'])
        self.git(self.source, 'branch', 'another/review')
        self.bundle.unlink()
        self.git(self.source, 'bundle', 'create', str(self.bundle), request['sourceRef'])
        target = self.child(source_ref=request['sourceRef'])
        self.assertEqual(self.git(target, 'symbolic-ref', 'HEAD'), request['sourceRef'])

    def test_identifier_and_branch_traversal_denied(self):
        for identifier in ('', '.', '..', '../other', '/tmp/x', 'a/b', 'a\\b', 'Upper', 'a' * 64):
            with self.subTest(identifier=identifier), self.assertRaises(runtime.Denied):
                runtime.checkout_request({**self.request(), 'checkoutId': identifier})
        for ref in ('HEAD', 'refs/tags/review', 'refs/heads/', 'refs/heads/a//b',
                    'refs/heads/.hidden', 'refs/heads/a..b', 'refs/heads/a.lock',
                    'refs/heads/a.', 'refs/heads/a@{b', 'refs/heads/a b',
                    'refs/heads/-option', 'refs/heads/a:b', 'refs/heads/a\\b'):
            with self.subTest(ref=ref), self.assertRaises(runtime.Denied):
                runtime.checkout_request({**self.request(), 'sourceRef': ref})

    def test_provenance_path_authority_is_fixed(self):
        root = runtime.POLICY.parent / 'checkouts'
        self.assertTrue(runtime.review_record_path(root / 'codex/review-b/revdev.json'))
        for suffix in ('operator/review-a/revdev.json', 'codex/../revdev.json',
                       'codex/review-a/arbitrary.json', 'codex/review-a/revdev.json/extra'):
            self.assertFalse(runtime.review_record_path(root / suffix))

    def test_schema_one_and_two_remain_compatible(self):
        for schema in (1, 2):
            request = {'schema': schema, 'role': 'codex', 'repository': 'RevealUIStudio/revealui',
                       'expectedCommit': self.commit}
            request.update({'bundlePath': '/root/source.bundle', 'bundleSha256': self.digest}
                           if schema == 1 else {'sourceUrl': 'https://github.com/RevealUIStudio/revealui.git'})
            self.assertEqual(runtime.checkout_request(request), runtime.home('codex') / 'revealfleet/revealui')

    def test_multiple_repositories_do_not_collide_or_overwrite_current_checkout(self):
        current = self.homes['codex'] / 'revealfleet/revealui'
        current.mkdir()
        (current / 'dirty.txt').write_text('preserve unrelated work')
        destinations = [self.child(repository=repo)
                        for repo in runtime.REVIEW_REPOSITORIES]
        self.assertEqual(len(set(destinations)), 4)
        self.assertTrue(all((path / '.git').is_dir() for path in destinations))
        self.assertEqual((current / 'dirty.txt').read_text(), 'preserve unrelated work')

    def test_partial_resume_preserves_dirty_work_and_requires_matching_commit(self):
        target = self.child()
        (target / 'source.txt').write_text('dirty work')
        self.child(mode='resume')
        self.assertEqual((target / 'source.txt').read_text(), 'dirty work')
        with self.assertRaises(runtime.Denied):
            self.child(mode='resume', commit='0' * 40)
        with self.assertRaises(runtime.Denied):
            self.child(mode='fresh')

    def test_complete_preservation_does_not_reset_later_commits(self):
        target = self.child()
        (target / 'source.txt').write_text('agent edit')
        self.git(target, 'add', 'source.txt')
        self.git(target, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@invalid.example',
                 '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Agent work')
        new_head = self.git(target, 'rev-parse', 'HEAD')
        self.child(mode='preserve')
        self.assertEqual(self.git(target, 'rev-parse', 'HEAD'), new_head)

    def test_rejects_symlinked_private_parent(self):
        fleet = self.homes['codex'] / 'revealfleet'
        (fleet / '.reviews').symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(runtime.Denied):
            self.child()

    def test_rejects_mismatched_bundle_commit_and_extra_refs(self):
        with self.assertRaises(runtime.Denied):
            self.child(commit='0' * 40)
        self.git(self.source, 'branch', 'unrelated')
        self.bundle.unlink()
        self.git(self.source, 'bundle', 'create', str(self.bundle), '--all')
        with self.assertRaises(runtime.Denied):
            self.child()

    def test_git_config_and_working_tree_files_are_not_transferred(self):
        self.git(self.source, 'config', 'credential.helper', 'synthetic-owner-helper')
        (self.source / 'owner-untracked.txt').write_text('not source history')
        target = self.child()
        self.assertFalse((target / 'owner-untracked.txt').exists())
        self.assertNotIn('synthetic-owner-helper', (target / '.git/config').read_text())
        self.assertFalse((target / '.git/objects/info/alternates').exists())

    def test_roles_have_separate_destinations(self):
        left = self.child(role='codex')
        right = self.child(role='grok')
        self.assertNotEqual(left, right)
        self.assertEqual(self.git(left, 'rev-parse', 'HEAD'), self.commit)
        self.assertEqual(self.git(right, 'rev-parse', 'HEAD'), self.commit)


class ProvenanceTests(unittest.TestCase):
    """Journal behavior with synthetic root authority; native VM tests cover real authority."""
    def setUp(self):
        from types import SimpleNamespace
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.stack = contextlib.ExitStack()
        self.stack.enter_context(patch.object(runtime, 'STATE', self.root / 'state'))
        self.stack.enter_context(patch.object(runtime, 'POLICY', self.root / 'policy/runtime.json'))
        runtime.POLICY.parent.mkdir()
        (runtime.POLICY.parent / 'provision.lock').touch()
        self.stack.enter_context(patch.object(runtime.os, 'getuid', return_value=0))
        self.stack.enter_context(patch.object(runtime.os, 'geteuid', return_value=0))
        self.stack.enter_context(patch.object(runtime, 'immutable', side_effect=Path))
        self.stack.enter_context(patch.object(runtime, 'ensure_dir', side_effect=lambda path, **kwargs: Path(path).mkdir(exist_ok=True)))
        self.stack.enter_context(patch.object(runtime, 'load', return_value=({'sourceSha256': 'a' * 64,
            'agents': {'codex': {'uid': 19001, 'executable': '/usr/bin/false'}}}, SOURCE)))
        self.children = []
        def child(command, **kwargs):
            self.children.append(command)
            mode = command[-1]
            return SimpleNamespace(returncode=0, stdout={
                'validate': 'validated', 'fresh': 'materialized', 'resume': 'preserved', 'preserve': 'preserved',
            }[mode])
        self.stack.enter_context(patch.object(runtime.subprocess, 'run', side_effect=child))
        self.stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        self.bundle_sha = hashlib.sha256(b'synthetic bundle').hexdigest()
        self.bundle = runtime.STATE / 'source-bundles' / (self.bundle_sha + '.bundle')
        self.bundle.parent.mkdir(parents=True)
        self.bundle.write_bytes(b'synthetic bundle')

    def tearDown(self):
        self.stack.close()
        self.temporary.cleanup()

    def request(self, repository='revealui-studio/revdev'):
        return {'schema': 3, 'role': 'codex', 'repository': repository,
                'checkoutId': 'review-a', 'sourceRef': 'refs/heads/fixture/review',
                'expectedCommit': '1' * 40, 'bundlePath': str(self.bundle), 'bundleSha256': self.bundle_sha}

    def provision(self, request):
        path = self.root / 'request.json'
        path.write_text(json.dumps(request))
        runtime.checkout_provision(path)

    def record(self, repository='revdev'):
        return runtime.POLICY.parent / 'checkouts/codex/review-a' / (repository + '.json')

    def test_each_checkout_has_distinct_provenance_with_commit_and_digest(self):
        for repo in ('revealui-studio/revdev', 'revealui-studio/revkit'):
            self.provision(self.request(repo))
        for slug in ('revdev', 'revkit'):
            record = json.loads(self.record(slug).read_text())
            self.assertEqual(record['state'], 'complete')
            self.assertEqual(record['request']['expectedCommit'], '1' * 40)
            self.assertEqual(record['request']['bundleSha256'], self.bundle_sha)

    def test_interrupted_publication_resumes_same_request_only(self):
        with patch.object(runtime, 'replace_published', side_effect=RuntimeError('synthetic crash')):
            with self.assertRaisesRegex(RuntimeError, 'synthetic crash'):
                self.provision(self.request())
        self.assertEqual(json.loads(self.record().read_text())['state'], 'pending')
        before = self.record().read_bytes()
        for change in ({'expectedCommit': '2' * 40}, {'sourceRef': 'refs/heads/changed'}):
            with self.assertRaises(runtime.Denied):
                self.provision({**self.request(), **change})
        self.assertEqual(self.record().read_bytes(), before)
        self.provision(self.request())
        self.assertEqual(self.children[-1][-1], 'resume')
        self.assertEqual(json.loads(self.record().read_text())['state'], 'complete')

    def test_independent_ids_have_distinct_bound_provenance(self):
        for identifier in ('review-a', 'review-b'):
            self.provision({**self.request(), 'checkoutId': identifier})
            record = runtime.POLICY.parent / 'checkouts/codex' / identifier / 'revdev.json'
            accepted = json.loads(record.read_text())['request']
            self.assertEqual(accepted['checkoutId'], identifier)
            self.assertEqual(accepted['sourceRef'], 'refs/heads/fixture/review')
        before = self.record().read_bytes()
        with self.assertRaises(runtime.Denied):
            self.provision({**self.request(), 'sourceRef': 'refs/heads/changed'})
        self.assertEqual(self.record().read_bytes(), before)

    def test_complete_request_preserves_instead_of_recreating_checkout(self):
        self.provision(self.request())
        self.provision(self.request())
        self.assertEqual(self.children[-1][-1], 'preserve')
        self.assertEqual([command[-1] for command in self.children], ['validate', 'fresh', 'preserve'])


if __name__ == '__main__':
    unittest.main()
