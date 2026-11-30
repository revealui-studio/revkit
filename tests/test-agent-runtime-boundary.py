"""Unprivileged rejection tests; native positive proof has a separate fixture."""
import importlib.util
import ast
import re
import shutil
import base64
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tarfile
import io
import stat
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('agent_runtime', ROOT / 'shell/lib/agent-runtime.py')
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)
# The planning repository identity is owner configuration bound by policy
# digest (tests/test-planning-repository.py covers that read). These boundary
# fixtures build synthetic policies without the binding, so they answer the
# lookup with a placeholder identity.
PLANNING_FIXTURE = {"repository": "ExampleOwner/example-planning", "checkout": "example-planning"}
runtime.planning_repository = lambda: dict(PLANNING_FIXTURE)
# Some hosts ship /usr/bin/true as a symlink; the runtime refuses symlinked
# executables (O_NOFOLLOW), so fixtures use the resolved regular file.
TRUE_BIN = str(Path("/usr/bin/true").resolve())


class RuntimeBoundary(unittest.TestCase):
    def setUp(self):
        if self._testMethodName.startswith('test_entry_'):
            # Accepted runtime requires reviewed Codex cwd admission. These
            # descriptor tests supply synthetic instruction context, retaining
            # the real entry admission and held-directory lifecycle.
            helper = SimpleNamespace(prepare=lambda *args, **kwargs: 'synthetic-context', ContextDenied=ValueError)
            for name, value in [('instruction_context_helper', lambda root: helper),
                                ('work_execution_read', lambda *args, **kwargs: json.dumps({'files': {
                                    'shell/bin/rfx.sh': 'a'*64,
                                    'shell/lib/codex-instruction-context.py': 'b'*64}}).encode())]:
                patched = patch.object(runtime, name, value); patched.start(); self.addCleanup(patched.stop)
    def test_unaccepted_executing_custody_denies_before_vendor_scanning(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); policy = root/'runtime.json'; executing = root/'candidate.py'
            policy.write_text(json.dumps({'policy':{}, 'files':{}, 'executableSha256':{}}))
            def custody(path):
                if Path(path) == executing: raise runtime.Denied('candidate custody denied')
                return Path(path)
            with patch.object(runtime, 'POLICY', policy), patch.object(runtime, 'UPGRADE', root/'absent.json'), \
                    patch.object(runtime, 'immutable', side_effect=custody), \
                    patch.object(runtime, 'validate_input', side_effect=AssertionError('vendor scan before custody')) as validate:
                with self.assertRaisesRegex(runtime.Denied, 'candidate custody denied'):
                    runtime.installed_runtime(executing)
                validate.assert_not_called()

    def test_accepted_executing_custody_still_requires_vendor_gate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); policy = root/'runtime.json'
            policy.write_text(json.dumps({'policy':{}, 'files':{}, 'executableSha256':{}}))
            with patch.object(runtime, 'POLICY', policy), patch.object(runtime, 'UPGRADE', root/'absent.json'), \
                    patch.object(runtime, 'immutable', side_effect=Path), \
                    patch.object(runtime, 'work_execution_read', return_value=policy.read_bytes()) as read_policy, \
                    patch.object(runtime, 'validate_input', side_effect=runtime.Denied('vendor gate required')) as validate:
                with self.assertRaisesRegex(runtime.Denied, 'vendor gate required'):
                    runtime.installed_runtime(root/'accepted.py')
                validate.assert_called_once()
                self.assertEqual(validate.call_args.args, ({},))
                self.assertIsInstance(validate.call_args.kwargs['_executable_digests'], runtime._RuntimeExecutableDigests)
                read_policy.assert_called_once_with(policy, limit=65536, mode=0o644)

    def test_accepted_custody_still_denies_wrong_executing_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); policy = root/'runtime.json'; executing = root/'candidate.py'
            executing.write_bytes(b'different source')
            files = {'shell/lib/agent-runtime.py':'a'*64}
            value = {'sourceSha256':runtime.source_digest(files)}
            policy.write_text(json.dumps({'policy':value, 'files':files, 'executableSha256':{}}))
            with patch.object(runtime, 'POLICY', policy), patch.object(runtime, 'INSTALL', root), \
                    patch.object(runtime, 'UPGRADE', root/'absent.json'), patch.object(runtime, 'immutable', side_effect=Path), \
                    patch.object(runtime, 'work_execution_read', return_value=policy.read_bytes()) as read_policy, \
                    patch.object(runtime, 'validate_input') as validate, patch.object(runtime, 'source_files', return_value=files), \
                    patch.object(runtime, 'account', side_effect=AssertionError('wrong code reached account gate')):
                with self.assertRaises(runtime.Denied): runtime.installed_runtime(executing)
                validate.assert_called_once()
                self.assertEqual(validate.call_args.args, (value,))
                self.assertIsInstance(validate.call_args.kwargs['_executable_digests'], runtime._RuntimeExecutableDigests)
                read_policy.assert_called_once_with(policy, limit=65536, mode=0o644)

    def test_public_supplier_uses_metadata_and_archive_media_types(self):
        requests = []
        def open_request(request,timeout):
            requests.append(request)
            return io.BytesIO(b'public fixture')
        with patch.object(runtime.urllib.request,'build_opener',return_value=SimpleNamespace(open=open_request)):
            for url in ['https://api.github.com/repos/openai/codex/releases/latest',
                        'https://github.com/openai/codex/releases/download/rust-v0.162.1/package.tar.gz']:
                self.assertEqual(runtime.public_download(url,100),b'public fixture')
            self.assertEqual([r.get_header('Accept') for r in requests],
                             ['application/vnd.github+json','application/octet-stream'])
            self.assertTrue(all(r.get_header('Authorization') is None for r in requests))
            for url in ['http://api.github.com/releases','https://untrusted.example/archive','https://user@github.com/archive']:
                with self.assertRaises(runtime.Denied):runtime.public_download(url,100)
            with self.assertRaises(runtime.Denied):runtime.public_download('https://github.com/archive',2)

    def test_stable_release_and_update_policy_reject_unbounded_sources(self):
        good = {'schema':1,'roles':{'codex':{'enabled':True,'channel':'stable','major':0}}}
        runtime.updates_config(good)
        self.assertEqual(runtime.version_tuple('0.162.1'), (0,162,1))
        for version in ['0.162.1-beta','latest','../0.162.1', True]:
            with self.assertRaises(runtime.Denied): runtime.version_tuple(version)
        for change in ['extra-role','extra-source','channel','major','enabled']:
            bad = json.loads(json.dumps(good))
            if change == 'extra-role': bad['roles']['grok'] = dict(good['roles']['codex'])
            if change == 'extra-source': bad['url'] = 'https://untrusted.example'
            if change == 'channel': bad['roles']['codex']['channel'] = 'latest'
            if change == 'major': bad['roles']['codex']['major'] = True
            if change == 'enabled': bad['roles']['codex']['enabled'] = 'true'
            with self.subTest(change=change), self.assertRaises(runtime.Denied): runtime.updates_config(bad)

    def test_vendor_archive_rejects_escape_links_duplicates_and_privileged_modes(self):
        for shape in ['escape','absolute','link-parent','hardlink','duplicate','suid','writable','device']:
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as directory:
                target = Path(directory)
                data = io.BytesIO()
                with tarfile.open(fileobj=data,mode='w:gz') as archive:
                    name = '../escape' if shape == 'escape' else '/escape' if shape == 'absolute' else 'bin/codex'
                    entry = tarfile.TarInfo(name); entry.mode = 0o755; entry.size = 3
                    if shape == 'suid': entry.mode = 0o4755
                    if shape == 'writable': entry.mode = 0o777
                    if shape == 'hardlink': entry.type = tarfile.LNKTYPE; entry.linkname = '/etc/passwd'; entry.size = 0
                    if shape == 'device': entry.type = tarfile.CHRTYPE; entry.size = 0
                    if shape == 'link-parent':
                        link = tarfile.TarInfo('bin'); link.type = tarfile.SYMTYPE; link.linkname = '/etc'; archive.addfile(link)
                    archive.addfile(entry, io.BytesIO(b'abc') if entry.isfile() else None)
                    if shape == 'duplicate': archive.addfile(entry,io.BytesIO(b'abc'))
                with self.assertRaises(runtime.Denied): runtime.unpack_vendor(data.getvalue(),target)
                self.assertEqual(list(target.iterdir()), [])

    def test_native_project_instructions_take_priority_without_writes(self):
        launcher = (ROOT/'shell/bin/rfx.sh').read_text()
        functions = launcher[launcher.index('_rfx_has_agents_md() {'):launcher.index('# Skipped from rfg on purpose:')]
        with tempfile.TemporaryDirectory() as directory:
            project = Path(directory)
            (project/'.revealui').mkdir(); (project/'.revealui/manager.json').write_text('{}')
            (project/'AGENTS.md').write_text('native owner policy')
            child = project/'nested'; child.mkdir()
            subprocess.run(['git','init','-q',directory],check=True)
            script = 'set -euo pipefail\nRFX_CODEX_PRE=()\n' + functions + '\n_rfx_revealui_pointer "$1"\nprintf "%s" "${RFX_CODEX_PRE[*]}"\n'
            result = subprocess.run(['/bin/bash','-c',script,'fixture',str(child)],capture_output=True,text=True,check=True)
            self.assertEqual(result.stdout,'')
            self.assertEqual((project/'AGENTS.md').read_text(),'native owner policy')
            self.assertEqual((project/'.revealui/manager.json').read_text(),'{}')
            self.assertFalse((project/'AGENTS.override.md').exists())

    def test_nonroot_updates_and_rollback_deny_before_policy_or_candidate_access(self):
        with patch.object(runtime.os,'getuid',return_value=1000), patch.object(runtime,'load') as load:
            for action in [lambda:runtime.updates_run(), lambda:runtime.updates_policy(Path('/untrusted'),'a'*64),
                           lambda:runtime.vendor_rollback('a'*64)]:
                with self.assertRaises(runtime.Denied): action()
            load.assert_not_called()

    def test_transient_update_intake_failure_is_retryable_and_preserves_activation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); policy_path = root/'runtime.json'; config_path = root/'updates.json'
            policy = {'sourceSha256':'a'*64,'agents':{'codex':{'uid':19012}}}
            policy_path.write_bytes(runtime.encoded({'policy':policy}))
            config_path.write_bytes(runtime.encoded({'schema':1,'roles':{'codex':{'enabled':True,'channel':'stable','major':0}}}))
            before = policy_path.read_bytes()
            with patch.object(runtime.os,'getuid',return_value=0), patch.object(runtime.os,'geteuid',return_value=0), \
                    patch.object(runtime,'BROKER',Path(runtime.__file__).resolve()), \
                    patch.object(runtime,'POLICY',policy_path), patch.object(runtime,'UPDATES',config_path), \
                    patch.object(runtime,'UPDATE_HISTORY',root/'history'), \
                    patch.object(runtime,'UPDATE_STATUS',root/'status.json'), \
                    patch.object(runtime,'immutable',side_effect=lambda p:Path(p)), \
                    patch.object(runtime,'ensure_dir',side_effect=lambda p:Path(p).mkdir(exist_ok=True)), \
                    patch.object(runtime,'load',return_value=(policy,root)), \
                    patch.object(runtime,'compatibility_probe',return_value={'version':'codex-cli 0.162.0'}), \
                    patch.object(runtime,'codex_release',return_value={'version':'0.162.1','size':3,'sha256':'b'*64,'url':'https://github.com/openai/codex/fixture'}), \
                    patch.object(runtime,'public_download',side_effect=OSError('synthetic intake outage')) as intake, \
                    patch.object(runtime,'record_update') as status:
                # Two attempts must both reach intake; an outage must never
                # become a persistent artifact compatibility rejection.
                for _ in range(2):
                    with self.assertRaises(runtime.Denied): runtime.updates_run()
                self.assertEqual(status.call_args[0][0]['trackedFollowUp'],str(root/'status.json'))
                self.assertEqual(intake.call_count,2)
                self.assertEqual(list((root/'history').glob('rejected-*')),[])
                self.assertEqual(policy_path.read_bytes(),before)

    def test_missing_policy_reports_bootstrap_blocker(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(runtime, 'POLICY', Path(directory) / 'runtime.json'), \
                patch.object(runtime, 'UPGRADE', Path(directory) / 'upgrade.json'), \
                patch.object(runtime, 'immutable') as immutable:
            with self.assertRaisesRegex(runtime.Denied, 'runtime policy absent; accepted bootstrap provisioning required'):
                runtime.load()
            immutable.assert_not_called()

    def test_source_launcher_denies_even_with_a_loaded_policy(self):
        with patch.object(runtime, 'load', return_value=({}, Path('/accepted/runtime'))), \
                patch.object(runtime, 'immutable') as immutable:
            with self.assertRaisesRegex(runtime.Denied, 'launcher is not an accepted installed artifact'):
                runtime.guard('codex', ROOT / 'shell/bin/rfx.sh', ['--dry-run'])
            immutable.assert_not_called()

    def test_operator_command_migration_is_repeatable_and_preserves_collisions(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            bindir = base / '.local/bin'
            bindir.mkdir(parents=True)
            operator = SimpleNamespace(pw_dir=directory, pw_uid=os.getuid())
            for name in runtime.ROLES.values():
                (bindir / name.removesuffix('.sh')).symlink_to(base / 'revealfleet/revkit/shell/bin' / name)
            original_private_dir = runtime.private_dir
            def fixture_private_dir(path, uid):
                runtime.require(uid == 1000)
                return original_private_dir(path, os.getuid())
            with patch.object(runtime, 'private_dir', side_effect=fixture_private_dir), \
                    patch.object(runtime.pwd, 'getpwuid', return_value=operator):
                for _ in range(2):
                    runtime.operator_commands()
                for name in runtime.ROLES.values():
                    self.assertEqual(os.readlink(bindir / name.removesuffix('.sh')), '/usr/local/bin/' + name)
                # All entries are admitted before any replacement; custom
                # commands and unrelated symlink targets are never overwritten.
                codex = bindir / 'rfx'
                codex.unlink()
                codex.write_text('custom command')
                before = (bindir / 'rfc').lstat().st_ino
                with self.assertRaisesRegex(runtime.Denied, 'operator command collision'):
                    runtime.operator_commands()
                self.assertEqual(codex.read_text(), 'custom command')
                self.assertEqual((bindir / 'rfc').lstat().st_ino, before)
                codex.unlink()
                codex.symlink_to(base / 'unrelated')
                with self.assertRaisesRegex(runtime.Denied, 'only maintained launcher links'):
                    runtime.operator_commands()
                self.assertEqual(os.readlink(codex), str(base / 'unrelated'))

    def test_source_plan_has_no_provisioning_or_credential_action(self):
        result = subprocess.run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-runtime-plan'],
                                capture_output=True, text=True, check=True)
        plan = json.loads(result.stdout)
        self.assertEqual(plan['sourceSha256'], runtime.source_digest(runtime.source_files(ROOT)))
        self.assertEqual(plan['activation'], 'held; reviewed root custody required')

    def test_candidate_reader_rejects_symlink_components(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'code').write_text('reviewed bytes')
            self.assertEqual(runtime.candidate_read(root, 'code'), b'reviewed bytes')
            (root / 'alias').symlink_to(root / 'code')
            with self.assertRaises(OSError):
                runtime.candidate_read(root, 'alias')
            (root / 'dir').mkdir()
            (root / 'dir-alias').symlink_to(root / 'dir')
            with self.assertRaises(OSError):
                runtime.candidate_read(root / 'dir-alias', 'code')
            with self.assertRaises(runtime.Denied):
                runtime.candidate_read(root, '../code')

    def test_preparation_denies_nonroot_before_candidate_reads(self):
        with patch.object(runtime.os, 'getuid', return_value=1000), patch.object(runtime, 'candidate_read') as read:
            with self.assertRaises(runtime.Denied):
                runtime.prepare(Path('/unaccepted/request'), 'a'*64)
            read.assert_not_called()

    def test_nonroot_provisioning_denies_before_read_or_write(self):
        with patch.object(runtime.os, 'getuid', return_value=1000), patch.object(runtime, 'immutable') as read:
            with self.assertRaises(runtime.Denied):
                runtime.provision(Path('/unaccepted/source'), Path('/owner/secret'))
            read.assert_not_called()

    def test_nonroot_checkout_denies_before_owner_artifact_read(self):
        with patch.object(runtime.os, 'getuid', return_value=1000), patch.object(runtime, 'immutable') as read:
            with self.assertRaises(runtime.Denied):
                runtime.checkout_provision(Path('/owner/artifact'))
            read.assert_not_called()

    def test_invalid_reviewed_identity_shapes(self):
        with tempfile.TemporaryDirectory() as directory:
            base = {'schema':2, 'operatorUid':1000, 'operatorHome':directory, 'sourceSha256':'a'*64,
                    'agents':{role:{'uid':19011+i, 'executable':TRUE_BIN,
                                    'artifactRoot':'/usr/bin', 'artifactSha256':'b'*64}
                              for i,role in enumerate(runtime.ROLES)}}
            def reviewed_executable(path):
                runtime.require(Path(path).is_absolute())
                return Path(path)
            # Managed host system files are mapped to UID 65534, not root.
            # Schema tests use a synthetic reviewed executable; the native
            # fixture separately exercises real immutable root ownership.
            original_private_dir = runtime.private_dir
            def fixture_private_dir(path, uid):
                runtime.require(uid == 1000)
                return original_private_dir(path, os.getuid())
            with patch.object(runtime, 'private_dir', side_effect=fixture_private_dir), \
                    patch.object(runtime.pwd, 'getpwuid', return_value=SimpleNamespace(pw_uid=1000,pw_dir=directory)), \
                    patch.object(runtime, 'immutable', side_effect=reviewed_executable), \
                    patch.object(runtime, 'artifact_digest', return_value='b'*64):
                runtime.validate_input(base)
                for change in ['duplicate','operator','boolean','root','unknown','relative','writable-home','legacy','artifact-escape','artifact-digest']:
                    policy = json.loads(json.dumps(base))
                    if change == 'duplicate': policy['agents']['grok']['uid'] = 19011
                    if change == 'operator': policy['agents']['grok']['uid'] = 1000
                    if change == 'boolean': policy['schema'] = True
                    if change == 'root': policy['agents']['grok']['uid'] = 0
                    if change == 'unknown': policy['agents']['other'] = policy['agents'].pop('grok')
                    if change == 'relative': policy['agents']['grok']['executable'] = 'true'
                    if change == 'writable-home': Path(directory).chmod(0o755)
                    if change == 'legacy': policy['schema'] = 1
                    if change == 'artifact-escape': policy['agents']['grok']['artifactRoot'] = '/var'
                    if change == 'artifact-digest': policy['agents']['grok']['artifactSha256'] = 'c'*64
                    with self.subTest(change=change), self.assertRaises(runtime.Denied):
                        runtime.validate_input(policy)
                    Path(directory).chmod(0o700)

    def test_artifact_manifest_binds_resources_and_rejects_link_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'vendor').write_text('synthetic vendor')
            (root / 'resource').write_text('synthetic resource')
            (root / 'alias').symlink_to('vendor')
            # Portable synthetic root custody; real ownership/modes are covered
            # by the maintained native fixture, without a runtime bypass.
            original_lstat = Path.lstat
            def reviewed_lstat(path):
                info = original_lstat(path)
                return SimpleNamespace(st_mode=info.st_mode, st_uid=0)
            with patch.object(runtime, 'immutable', side_effect=lambda p: Path(p)), \
                    patch.object(Path, 'lstat', reviewed_lstat):
                before = runtime.artifact_digest(root)
                (root / 'resource').write_text('changed resource')
                self.assertNotEqual(before, runtime.artifact_digest(root))
            (root / 'alias').unlink()
            (root / 'alias').symlink_to(TRUE_BIN)
            with patch.object(runtime, 'immutable', side_effect=lambda p: Path(p)), \
                    patch.object(Path, 'lstat', reviewed_lstat):
                with self.assertRaises(runtime.Denied):
                    runtime.artifact_files(root)

    def test_artifact_candidate_plan_never_establishes_custody_or_executes_vendor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / 'called'
            vendor = root / 'vendor'
            vendor.write_text('#!/bin/sh\ntouch "' + str(marker) + '"\n')
            vendor.chmod(0o755)
            (root / 'alias').symlink_to('vendor')
            result = subprocess.run(['/bin/bash', str(ROOT / 'bootstrap.sh'), '--agent-artifact-plan', str(root)],
                                    capture_output=True, text=True, check=True)
            plan = json.loads(result.stdout)
            self.assertIn('unaccepted candidate', plan['acceptance'])
            self.assertEqual(plan['artifactRoot'], directory)
            self.assertEqual(plan['artifactSha256'], runtime.source_digest(runtime.artifact_files(root, custody=False)))
            self.assertFalse(marker.exists())
            # The runtime validator still requires real root custody.
            with patch.object(runtime, 'immutable', side_effect=runtime.Denied('synthetic unaccepted custody')) as check:
                with self.assertRaises(runtime.Denied):
                    runtime.artifact_digest(root)
                check.assert_called_once_with(root)

    def test_every_launcher_denies_before_operator_vault_or_vendor_resolution(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            bindir = base / 'bin'
            bindir.mkdir()
            marker = base / 'owner-called'
            for name in ['revvault','claude','codex','grok','git']:
                executable = bindir / name
                executable.write_text('#!/bin/sh\ntouch "' + str(marker) + '"\nexit 0\n')
                executable.chmod(0o755)
            env = {**os.environ, 'PATH':str(bindir)+':/usr/bin:/bin', 'HOME':directory,
                   'GH_TOKEN':'synthetic-owner-token', 'GITHUB_TOKEN':'synthetic-owner-token',
                   'SSH_AUTH_SOCK':str(base/'owner.sock'), 'REVEALFLEET_ROOT':str(base)}
            for name in runtime.ROLES.values():
                for args in [[], ['env'], ['open','revealui','test'], ['--help'], ['auth','login'], ['auth','status']]:
                    with self.subTest(launcher=name,args=args):
                        result = subprocess.run(['/bin/bash',str(ROOT/'shell/bin'/name),*args],
                                                env=env,capture_output=True,text=True,timeout=15)
                        self.assertNotEqual(result.returncode,0)
                        self.assertIn('revealfleet_agent_runtime_denied',result.stderr)
                        self.assertFalse(marker.exists())
                        self.assertNotIn('synthetic-owner-token',result.stdout+result.stderr)

    def test_privileged_entry_rejects_path_escape(self):
        # Authorization and policy lookup precede caller paths and command args.
        with patch.object(runtime.os,'getuid',return_value=1000), patch.object(runtime,'load') as load:
            with self.assertRaises(runtime.Denied):
                runtime.enter('codex','../../operator',['--config','unsafe'])
            load.assert_not_called()

    def test_entry_uses_held_directory_after_drop_despite_path_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); target = root / 'private'; target.mkdir()
            other = root / 'other'; other.mkdir()
            identity = target.stat().st_ino; uid = target.stat().st_uid; held = []
            def drop(uid):
                target.rename(root / 'retained'); target.symlink_to(other, target_is_directory=True)
            def entering(fd):
                held.append(fd)
                self.assertEqual(os.fstat(fd).st_ino, identity)
                self.assertNotEqual(os.fstat(fd).st_ino, target.stat().st_ino)
                drop_identity.assert_called_once_with(uid)
            with patch.object(runtime.os, 'getuid', return_value=0), \
                    patch.object(runtime.os, 'geteuid', return_value=0), \
                    patch.dict(os.environ, {}, clear=True), \
                    patch.object(runtime, 'load', return_value=({'agents': {'codex': {'uid': target.stat().st_uid}}}, ROOT)), \
                    patch.object(runtime, 'entry_checkout', return_value=target) as resolve, \
                    patch.object(runtime, 'environment', return_value={}), \
                    patch.object(runtime.os, 'listdir', return_value=[]), \
                    patch.object(runtime, 'drop_identity', side_effect=drop) as drop_identity, \
                    patch.object(runtime.os, 'fchdir', side_effect=entering), \
                    patch.object(runtime.os, 'execve', side_effect=StopIteration('launcher reached')) as execute:
                with self.assertRaisesRegex(StopIteration, 'launcher reached'):
                    runtime.enter('codex', 'revkit', ['--review-admission', 'a' * 64])
                self.assertEqual(execute.call_args.args[1], ['/bin/bash', str(ROOT / 'shell/bin/rfx.sh')])
                self.assertEqual(execute.call_args.args[2]['REVEALFLEET_LAUNCH_CONTEXT'], 'synthetic-context')
                self.assertEqual(resolve.call_args.args[-1], 'a' * 64)
            self.assertEqual(len(held), 1)
            with self.assertRaises(OSError): os.fstat(held[0])

    def test_entry_denies_symlink_before_identity_drop_or_launcher(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); target = root / 'private'
            target.symlink_to(root, target_is_directory=True)
            with patch.object(runtime.os, 'getuid', return_value=0), \
                    patch.object(runtime.os, 'geteuid', return_value=0), \
                    patch.dict(os.environ, {}, clear=True), \
                    patch.object(runtime, 'load', return_value=({'agents': {'codex': {'uid': root.stat().st_uid}}}, ROOT)), \
                    patch.object(runtime, 'entry_checkout', return_value=target), \
                    patch.object(runtime, 'environment', return_value={}), \
                    patch.object(runtime.os, 'listdir', return_value=[]), \
                    patch.object(runtime, 'drop_identity') as drop, patch.object(runtime.os, 'execve') as execute:
                with self.assertRaises(OSError): runtime.enter('codex', 'revkit', ['--review-admission', 'a' * 64])
                drop.assert_not_called(); execute.assert_not_called()

    def test_entry_retires_held_directory_when_identity_drop_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory); uid = target.stat().st_uid
            fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
            with patch.object(runtime.os, 'getuid', return_value=0), \
                    patch.object(runtime.os, 'geteuid', return_value=0), \
                    patch.dict(os.environ, {}, clear=True), \
                    patch.object(runtime, 'load', return_value=({'agents': {'codex': {'uid': uid}}}, ROOT)), \
                    patch.object(runtime, 'entry_checkout', return_value=target), \
                    patch.object(runtime, 'environment', return_value={}), \
                    patch.object(runtime.os, 'listdir', return_value=[]), \
                    patch.object(runtime, 'review_open_directory', return_value=fd), \
                    patch.object(runtime, 'drop_identity', side_effect=runtime.Denied('drop failed')), \
                    patch.object(runtime.os, 'execve') as execute:
                with self.assertRaisesRegex(runtime.Denied, 'drop failed'):
                    runtime.enter('codex', 'revkit', ['--review-admission', 'a' * 64])
                execute.assert_not_called()
            with self.assertRaises(OSError): os.fstat(fd)

    def test_entry_preserves_primary_error_and_never_retries_a_completed_close(self):
        real_close, real_open = os.close, os.open
        for phase in ('drop', 'chdir', 'success'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as directory:
                target = Path(directory); uid = target.stat().st_uid
                fd = real_open(target, os.O_RDONLY | os.O_DIRECTORY)
                sentinel = None; closed = []
                primary = runtime.Denied('identity failed' if phase == 'drop' else 'entry failed')
                def closing(value):
                    nonlocal sentinel
                    closed.append(value); real_close(value)
                    sentinel = real_open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
                    self.assertEqual(sentinel, fd)
                    raise InterruptedError('close completed')
                try:
                    with patch.object(runtime.os, 'getuid', return_value=0), \
                            patch.object(runtime.os, 'geteuid', return_value=0), \
                            patch.dict(os.environ, {}, clear=True), \
                            patch.object(runtime, 'load', return_value=({'agents': {'codex': {'uid': uid}}}, ROOT)), \
                            patch.object(runtime, 'entry_checkout', return_value=target), \
                            patch.object(runtime, 'environment', return_value={}), \
                            patch.object(runtime.os, 'listdir', return_value=[]), \
                            patch.object(runtime, 'review_open_directory', return_value=fd), \
                            patch.object(runtime, 'drop_identity', side_effect=primary if phase == 'drop' else None), \
                            patch.object(runtime.os, 'fchdir', side_effect=primary if phase == 'chdir' else None), \
                            patch.object(runtime.os, 'close', side_effect=closing), \
                            patch.object(runtime.os, 'execve') as execute:
                        if phase == 'success':
                            with self.assertRaises(InterruptedError): runtime.enter('codex', 'revkit', ['--review-admission', 'a' * 64])
                        else:
                            with self.assertRaises(runtime.WorkResourceError) as caught:
                                runtime.enter('codex', 'revkit', ['--review-admission', 'a' * 64])
                            self.assertIs(caught.exception.errors[0], primary)
                            self.assertIsInstance(caught.exception.errors[1], InterruptedError)
                        execute.assert_not_called()
                    self.assertEqual(closed, [fd]); os.fstat(sentinel)
                finally:
                    real_close(sentinel if sentinel is not None else fd)


class PublishedInventory(unittest.TestCase):
    """sourceSha256 covers every byte the native home control layer publishes."""

    def test_published_tier_is_complete_and_lockstep(self):
        tier = runtime.REGISTERED_ARTIFACT_PUBLISHED_FILES
        published = {str(path.relative_to(ROOT)) for base in ('templates/adapters', 'templates/hooks')
                     for path in (ROOT / base).rglob('*') if path.is_file()}
        published |= {'templates/grok/config.toml', 'shell/lib/native-home.sh', 'shell/bin/m4-sudoers-fs-scanner.js'}
        self.assertEqual(tier, published)
        self.assertTrue(all((ROOT / name).is_file() for name in tier))
        self.assertLessEqual(tier, runtime.REGISTERED_ARTIFACT_ACTIVE_FILES)
        text = (ROOT / 'bootstrap.sh').read_text()
        block = re.search(r'^PUBLISHED_FILES = (\{.*?\})$', text, re.S | re.M)
        self.assertIsNotNone(block)
        self.assertEqual(ast.literal_eval(block.group(1)), set(tier))
        lib = (ROOT / 'shell/lib/native-home.sh').read_text()
        for ref in set(re.findall(r'(?:templates|shell/bin)/[A-Za-z0-9_./-]+', lib)):
            self.assertTrue(ref in tier or any(name.startswith(ref + '/') for name in tier), ref)

    def test_source_files_binds_published_bytes(self):
        files = runtime.source_files(ROOT)
        self.assertLessEqual(runtime.REGISTERED_ARTIFACT_PUBLISHED_FILES, set(files))
        name = 'templates/hooks/session-start.js'
        self.assertEqual(files[name], hashlib.sha256((ROOT / name).read_bytes()).hexdigest())

    def test_partial_published_tier_is_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in runtime.REGISTERED_ARTIFACT_BASE_FILES | {'templates/hooks/session-start.js'}:
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, root / name)
            with self.assertRaisesRegex(BaseException, 'partial artifact source generation refused'):
                runtime.source_files(root)


class ReviewedToolTests(unittest.TestCase):
    def setUp(self):
        import contextlib
        from types import SimpleNamespace
        self.stack = contextlib.ExitStack()
        self.temp = tempfile.TemporaryDirectory(); self.stack.callback(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tools = {name: self.root / name for name in ('revvault', 'node')}
        for path in self.tools.values():
            path.write_bytes(Path(TRUE_BIN).read_bytes()); path.chmod(0o755)
        self.policy = {'schema': 3, 'tools': {name: {'path': str(path), 'sha256': runtime.digest(path)}
                                             for name, path in self.tools.items()}}
        self.stack.enter_context(patch.object(runtime, 'TOOLS', self.tools))
        self.stack.enter_context(patch.object(runtime, 'immutable', side_effect=Path))
        original = os.fstat
        self.owner = self.group = 0
        def root_fixture(fd):
            info = original(fd)
            return SimpleNamespace(**{name: getattr(info, name) for name in
                ('st_mode', 'st_nlink', 'st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns')},
                st_uid=self.owner, st_gid=self.group)
        self.stack.enter_context(patch.object(runtime.os, 'fstat', side_effect=root_fixture))

    def tearDown(self): self.stack.close()

    def test_legacy_or_missing_bindings_cannot_authorize_credential_tool(self):
        for policy in [{'schema': 2}, {'schema': True}, {'schema': 3}, {'schema': 3, 'tools': {}}]:
            with self.subTest(policy=policy), self.assertRaises(runtime.Denied):
                runtime.open_reviewed_tool(policy, 'revvault')

    def test_canonical_node_uses_original_strict_elf_descriptor(self):
        import copy
        canonical = self.root / 'distribution-node'
        canonical.write_bytes(self.tools['node'].read_bytes()); canonical.chmod(0o755)
        policy = copy.deepcopy(self.policy)
        policy['tools']['node'] = {'path': str(canonical), 'sha256': runtime.digest(canonical)}
        with patch.object(runtime, 'VALIDATION_TOOLS', {'node': canonical}):
            fd = runtime.open_reviewed_tool(policy, 'node')
            try:
                self.assertFalse(os.get_inheritable(fd))
                expected = os.fstat(fd).st_ino
                canonical.rename(self.root / 'original-node')
                canonical.write_bytes(b'replacement')
                self.assertEqual(os.fstat(fd).st_ino, expected)
                self.assertEqual(os.read(fd, 4), b'\x7fELF')
            finally: os.close(fd)
            canonical.unlink(); canonical.symlink_to(self.tools['node'])
            with self.assertRaises((runtime.Denied, OSError)): runtime.open_reviewed_tool(policy, 'node')

    def test_node_finite_bindings_refuse_other_distributions_and_paths(self):
        import copy
        for path in ['/opt/revealfleet/toolchains/node-v24.21.1-linux-x64/bin/node',
                     str(runtime.VALIDATION_TOOLS['node'].with_name('npm')),
                     'node', '/usr/bin/node', [], True]:
            policy = copy.deepcopy(self.policy); policy['tools']['node']['path'] = path
            with self.subTest(path=path), self.assertRaises(runtime.Denied): runtime.tool_bindings(policy['tools'])

    def test_unknown_tool_path_and_digest_substitution_deny(self):
        import copy
        variants = []
        for key, value in [('path', TRUE_BIN), ('sha256', '0' * 64), ('sha256', True)]:
            policy = copy.deepcopy(self.policy); policy['tools']['node'][key] = value; variants.append(policy)
        policy = copy.deepcopy(self.policy); policy['tools']['other'] = policy['tools'].pop('node'); variants.append(policy)
        for policy in variants:
            with self.subTest(policy=policy), self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(policy, 'node')
        with self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(self.policy, 'sh')

    def test_full_policy_validation_checks_both_tools_and_preserves_vendor_validation(self):
        full = {**self.policy, 'operatorUid': 1000, 'operatorHome': str(self.root), 'sourceSha256': 'a' * 64,
                'agents': {role: {'uid': 19011 + offset, 'executable': TRUE_BIN,
                                   'artifactRoot': '/usr/bin', 'artifactSha256': 'b' * 64}
                           for offset, role in enumerate(runtime.ROLES)}}
        with patch.object(runtime.pwd, 'getpwuid', return_value=SimpleNamespace(pw_dir=str(self.root), pw_uid=1000)), \
             patch.object(runtime, 'private_dir'), patch.object(runtime, 'artifact_digest', return_value='b' * 64) as vendor:
            runtime.validate_input(full)
            self.assertEqual(vendor.call_count, 3)
            with self.tools['revvault'].open('ab') as stream: stream.write(b'changed')
            with self.assertRaises(runtime.Denied): runtime.validate_input(full)

    def test_policy4_busctl_uses_same_held_elf_custody_without_expanding_legacy(self):
        path=self.root/'busctl';path.write_bytes(Path(TRUE_BIN).read_bytes());path.chmod(0o755)
        with patch.object(runtime,'MANAGER_TOOLS',{'busctl':path}):
            policy={**self.policy,'schema':4,'tools':{**self.policy['tools'],
                'busctl':{'path':str(path),'sha256':runtime.digest(path)}}}
            with self.assertRaises(runtime.Denied):runtime.open_reviewed_tool(self.policy,'busctl')
            fd=runtime.open_reviewed_tool(policy,'busctl')
            try:self.assertFalse(os.get_inheritable(fd))
            finally:os.close(fd)
            path.write_bytes(b'#!/bin/sh\nexit 0\n');policy['tools']['busctl']['sha256']=runtime.digest(path)
            with self.assertRaises(runtime.Denied):runtime.open_reviewed_tool(policy,'busctl')

    def test_foreign_owner_or_group_and_unsafe_modes_deny(self):
        path = self.tools['node']
        for mode in [0o644, 0o775, 0o757, 0o4755, 0o2755, 0o1755]:
            path.chmod(mode)
            with self.subTest(mode=mode), self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(self.policy, 'node')
        path.chmod(0o755)
        for uid, gid in [(1000, 0), (0, 1000)]:
            self.owner, self.group = uid, gid
            with self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(self.policy, 'node')

    def test_symlink_and_hardlink_and_interpreter_script_deny(self):
        path = self.tools['node']; link = self.root / 'alias'
        os.link(path, link)
        with self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(self.policy, 'node')
        link.unlink(); path.unlink(); path.symlink_to(self.tools['revvault'])
        with self.assertRaises((runtime.Denied, OSError)): runtime.open_reviewed_tool(self.policy, 'node')
        path.unlink(); path.write_text('#!/bin/sh\nexit 0\n'); path.chmod(0o755)
        self.policy['tools']['node']['sha256'] = runtime.digest(path)
        with self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(self.policy, 'node')

    @unittest.skipUnless(os.execve in os.supports_fd and hasattr(os, 'fork'), 'Linux descriptor execution')
    def test_same_verified_descriptor_executes_after_path_replacement(self):
        path = self.tools['node']; fd = runtime.open_reviewed_tool(self.policy, 'node')
        try:
            replacement = self.root / 'replacement'; replacement.write_bytes(Path('/usr/bin/false').read_bytes()); replacement.chmod(0o755)
            os.replace(replacement, path)
            pid = os.fork()
            if pid == 0:
                try: os.execve(fd, ['reviewed-tool'], {'PATH': '/usr/bin:/bin'})
                except BaseException: os._exit(99)
            _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            with self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(self.policy, 'node')
        finally: os.close(fd)

    def test_in_place_change_during_digest_verification_deny(self):
        from types import SimpleNamespace
        path = self.tools['node']; expected = self.policy['tools']['node']['sha256']
        def changed(stream, algorithm):
            with path.open('ab') as target: target.write(b'changed')
            return SimpleNamespace(hexdigest=lambda: expected)
        with patch.object(runtime.hashlib, 'file_digest', side_effect=changed):
            with self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(self.policy, 'node')


class ImmutableLifecycleHelper(unittest.TestCase):
    """Real tmp-file publication/CAS; root ownership and UID drop are simulated.

    These tests never install host files or execute a helper. Native privilege
    separation remains an independent gate.
    """
    def setUp(self):
        self.stack=contextlib.ExitStack()
        self.temp=tempfile.TemporaryDirectory();self.stack.callback(self.temp.cleanup)
        self.root=Path(self.temp.name);self.uid=os.getuid();self.gid=os.getgid()
        self.home=self.root/'home';self.bin=self.home/'.local/bin';self.bin.mkdir(parents=True)
        self.home.chmod(0o700);(self.home/'.local').chmod(0o755);self.bin.chmod(0o755)
        self.install=self.root/'install';self.install.mkdir()
        self.etc=self.root/'etc';self.etc.mkdir();self.policy=self.etc/'runtime.json'
        self.operator=SimpleNamespace(pw_uid=self.uid,pw_gid=self.gid,pw_dir=str(self.home))
        self.policy.write_bytes(runtime.encoded({'policy':{'operatorUid':self.uid,'operatorHome':str(self.home)}}))
        (self.etc/'provision.lock').write_bytes(b'')
        self.engine=self.root/'engine';engine_file=self.engine/'shell/lib/agent-runtime.py'
        engine_file.parent.mkdir(parents=True);engine_file.write_bytes(b'# synthetic reviewed engine\n')
        self.files={'shell/lib/agent-runtime.py':hashlib.sha256(engine_file.read_bytes()).hexdigest()}
        self.before=b"raise AssertionError('old helper must not execute')\n"
        self.after=b"raise AssertionError('new helper must not execute')\n"
        def immutable(path):
            path=Path(path)
            for part in [path,*path.parents]:
                if part==self.root.parent:break
                info=part.lstat()
                runtime.require(not stat.S_ISLNK(info.st_mode) and not info.st_mode&0o022)
            return path
        def ensure(path,uid=0,mode=0o755,gid=None):
            path=Path(path)
            if not path.exists():path.mkdir(mode=mode)
            immutable(path);runtime.require(path.is_dir() and stat.S_IMODE(path.stat().st_mode)==mode)
        for name,value in [('INSTALL',self.install),('POLICY',self.policy),('UPGRADE',self.etc/'upgrade.json'),
                           ('__file__',str(engine_file)),('immutable',immutable),('ensure_dir',ensure)]:
            self.stack.enter_context(patch.object(runtime,name,value))
        self.stack.enter_context(patch.object(runtime.pwd,'getpwuid',return_value=self.operator))
        self.stack.enter_context(patch.object(runtime,'source_files',return_value=self.files))
        # Process/systemd readiness has dedicated tests; publication fixtures
        # must never inspect or affect the host lifecycle.
        self.handoff=SimpleNamespace(verify=lambda:None,close=lambda:None)
        self.stack.enter_context(patch.object(runtime,'LifecycleWorkServicesHandoff',return_value=self.handoff))
        before_row=runtime.lifecycle_code_helper_row(self.before);after_row=runtime.lifecycle_code_helper_row(self.after)
        path=runtime.lifecycle_code_helper_path(before_row['sha256']);path.parent.mkdir(parents=True)
        path.write_bytes(self.before);path.chmod(0o444)
        def launcher(row):
            body=runtime.lifecycle_code_wrapper(row['sha256'])
            return {'sha256':hashlib.sha256(body).hexdigest(),'mode':0o755,'bytesBase64':base64.b64encode(body).decode()}
        self.request={'schema':2,'mode':runtime.LIFECYCLE_MODE,'direction':'forward','slot':'work-services',
            'engineSourceSha256':runtime.source_digest(self.files),
            'policySha256':hashlib.sha256(self.policy.read_bytes()).hexdigest(),
            'operatorUid':self.uid,'operatorGid':self.gid,'operatorHome':str(self.home),
            'transitionNonce':'a'*64,'rollbackOf':None,'before':launcher(before_row),'after':launcher(after_row),
            'helperBefore':before_row,'helperAfter':after_row}
        self.slot=self.bin/'revealfleet-work-services'
        self.slot.write_bytes(base64.b64decode(self.request['before']['bytesBase64']));self.slot.chmod(0o755)

    def tearDown(self):self.stack.close()

    def transition(self,request=None,operator=None):
        request=request or self.request;output=io.StringIO()
        def publish_slot(req,resources,captures,engine,engine_sha,original,**kwargs):
            if kwargs.get('operation')=='native-state':return
            with patch.object(runtime.os,'getuid',return_value=self.uid),patch.object(runtime.os,'geteuid',return_value=self.uid),\
                    patch.object(runtime.os,'getgroups',return_value=[]):
                runtime.lifecycle_code_slot(req,resources,captures,original,**kwargs)
        def dispatch(*args,**kwargs):
            if kwargs.get('operation')=='native-state':return
            return (operator or publish_slot)(*args,**kwargs)
        with patch.object(runtime.os,'getuid',return_value=0),patch.object(runtime.os,'geteuid',return_value=0),\
                patch.object(runtime,'lifecycle_code_operator',side_effect=dispatch),contextlib.redirect_stdout(output):
            runtime.lifecycle_code_transition(request,hashlib.sha256(runtime.encoded(request)).hexdigest())
        return json.loads(output.getvalue())

    def inverse(self,receipt):
        request=copy.deepcopy(self.request)
        request.update(direction='rollback',transitionNonce='b'*64,rollbackOf=receipt['receiptSha256'],
                       before=self.request['after'],after=self.request['before'],
                       helperBefore=self.request['helperAfter'],helperAfter=self.request['helperBefore'])
        return request

    def test_forward_and_receipt_bound_rollback_preserve_immutable_helpers_and_original_inode(self):
        original=self.slot.stat().st_ino;result=self.transition()
        self.assertEqual(result['helperSha256'],self.request['helperAfter']['sha256'])
        self.assertEqual(result['launcherSha256'],self.request['after']['sha256'])
        self.assertEqual(self.slot.read_bytes(),base64.b64decode(self.request['after']['bytesBase64']))
        retained=self.bin/('.revealfleet-lifecycle-'+self.request['transitionNonce'])
        self.assertEqual(retained.stat().st_ino,original)
        self.transition(self.inverse(result))
        self.assertEqual(self.slot.read_bytes(),base64.b64decode(self.request['before']['bytesBase64']))
        for row,body in [(self.request['helperBefore'],self.before),(self.request['helperAfter'],self.after)]:
            path=runtime.lifecycle_code_helper_path(row['sha256'])
            self.assertEqual(path.read_bytes(),body);self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o444)
        self.assertTrue(retained.exists());self.assertFalse(runtime.UPGRADE.exists())

    def test_plan_retains_wrapper_and_binds_both_helper_payloads_without_writing_custody(self):
        candidate=self.root/'candidate.py';candidate.write_bytes(self.after);output=io.StringIO()
        with contextlib.redirect_stdout(output):
            runtime.lifecycle_code_plan(str(candidate),self.request['engineSourceSha256'],
                self.request['helperAfter']['sha256'],self.request['policySha256'],self.request['before']['sha256'])
        plan=json.loads(output.getvalue());runtime.lifecycle_code_shape(plan)
        for key in ('schema','before','after','helperBefore','helperAfter'):self.assertEqual(plan[key],self.request[key])
        self.assertFalse(runtime.lifecycle_code_helper_path(self.request['helperAfter']['sha256']).exists())
        self.assertFalse(runtime.UPGRADE.exists())

    def test_wrong_wrapper_payload_digest_and_legacy_mutable_schema_deny(self):
        for change in ('wrapper','payload','mode','legacy','extra'):
            request=copy.deepcopy(self.request)
            if change=='wrapper':
                body=b'#!/bin/sh\nexec /tmp/unreviewed "$@"\n'
                request['after'].update(bytesBase64=base64.b64encode(body).decode(),sha256=hashlib.sha256(body).hexdigest())
            elif change=='payload':request['helperAfter']['bytesBase64']=base64.b64encode(b'changed').decode()
            elif change=='mode':request['helperAfter']['mode']=0o644
            elif change=='legacy':
                request['schema']=1;request.pop('helperBefore');request.pop('helperAfter')
            else:request['helperAfter']['destination']='/tmp/other'
            with self.subTest(change=change),self.assertRaises(runtime.Denied):runtime.lifecycle_code_shape(request)

    def test_existing_daemon_schema_and_artifact_bound_launcher_are_unchanged(self):
        request=copy.deepcopy(self.request)
        request.update(schema=1,slot='daemon',artifactRequestSha256='d'*64,artifactReceiptSha256='e'*64)
        request.pop('helperBefore');request.pop('helperAfter')
        body=runtime.lifecycle_code_daemon(request)
        request['after']={'sha256':hashlib.sha256(body).hexdigest(),'mode':0o755,
                          'bytesBase64':base64.b64encode(body).decode()}
        with patch.object(runtime,'account',return_value=self.operator):runtime.lifecycle_code_shape(request)
        request['schema']=2
        with patch.object(runtime,'account',return_value=self.operator),self.assertRaises(runtime.Denied):
            runtime.lifecycle_code_shape(request)

    def test_drift_and_different_pending_request_do_not_publish_helper(self):
        for failure in ('drift', 'pending'):
            with self.subTest(failure=failure):
                if failure == 'drift': self.slot.write_bytes(b'foreign launcher')
                else:
                    self.slot.write_bytes(base64.b64decode(self.request['before']['bytesBase64']))
                    runtime.UPGRADE.write_bytes(runtime.encoded({'different': 'pending request'}))
                after_path=runtime.lifecycle_code_helper_path(self.request['helperAfter']['sha256'])
                with self.assertRaises(runtime.Denied): self.transition()
                self.assertFalse(after_path.parent.exists())

    def test_wrong_existing_helper_never_overwrites_or_changes_launcher(self):
        path=runtime.lifecycle_code_helper_path(self.request['helperAfter']['sha256'])
        path.parent.mkdir();path.write_bytes(b'foreign');path.chmod(0o444)
        before=self.slot.read_bytes()
        with self.assertRaises(runtime.Denied):self.transition()
        self.assertEqual(path.read_bytes(),b'foreign');self.assertEqual(self.slot.read_bytes(),before)
        self.assertFalse(runtime.UPGRADE.exists())

    def test_missing_before_custody_is_not_reconstructed_from_request(self):
        path=runtime.lifecycle_code_helper_path(self.request['helperBefore']['sha256']);path.unlink()
        with self.assertRaises(FileNotFoundError):self.transition()
        self.assertFalse(path.exists());self.assertFalse(runtime.UPGRADE.exists())

    def test_symlink_fifo_and_hardlink_helper_custody_are_rejected(self):
        path=runtime.lifecycle_code_helper_path(self.request['helperBefore']['sha256']);path.unlink()
        external=self.root/'external';external.write_bytes(self.before);external.chmod(0o444)
        for kind in ('symlink','fifo','hardlink'):
            if kind=='symlink':path.symlink_to(external)
            elif kind=='fifo':os.mkfifo(path,0o444)
            else:os.link(external,path)
            with self.subTest(kind=kind),self.assertRaises(runtime.Denied):runtime.lifecycle_code_helper_read(self.request['helperBefore']['sha256'])
            path.unlink()

    def test_rollback_requires_original_receipt_and_exact_helper_inverse(self):
        result=self.transition();inverse=self.inverse(result)
        inverse['helperAfter']=inverse['helperBefore']
        inverse['after']=inverse['before']
        with self.assertRaises(runtime.Denied):self.transition(inverse)
        inverse=self.inverse(result);inverse['rollbackOf']='c'*64
        with self.assertRaises(FileNotFoundError):self.transition(inverse)

    def test_interruption_before_launcher_write_retains_intent_and_replays_exact_request(self):
        def interrupted(*_args,**_kwargs):raise OSError('synthetic interruption before operator publication')
        before=self.slot.read_bytes()
        with self.assertRaisesRegex(OSError,'synthetic interruption'):self.transition(operator=interrupted)
        self.assertTrue(runtime.UPGRADE.exists());self.assertEqual(self.slot.read_bytes(),before)
        self.assertEqual(runtime.lifecycle_code_helper_read(self.request['helperAfter']['sha256']),self.after)
        result=self.transition();self.assertEqual(result['status'],'lifecycle-code-transition-complete')
        self.assertFalse(runtime.UPGRADE.exists())

    def test_failed_helper_publication_cannot_reach_operator_slot(self):
        real_publish=runtime.publish
        def interrupted(path,*args,**kwargs):
            if Path(path)==runtime.lifecycle_code_helper_path(self.request['helperAfter']['sha256']):
                raise OSError('synthetic helper custody failure')
            return real_publish(path,*args,**kwargs)
        before=self.slot.read_bytes()
        with patch.object(runtime,'publish',side_effect=interrupted),self.assertRaisesRegex(OSError,'synthetic helper custody failure'):
            self.transition(operator=lambda *_args,**_kwargs:self.fail('operator reached before helper custody'))
        self.assertEqual(self.slot.read_bytes(),before);self.assertFalse(runtime.UPGRADE.exists())

    def test_visible_helper_with_failed_ack_does_not_change_launcher_and_exact_replay_verifies_it(self):
        real_publish=runtime.publish;path=runtime.lifecycle_code_helper_path(self.request['helperAfter']['sha256'])
        def interrupted(destination,*args,**kwargs):
            result=real_publish(destination,*args,**kwargs)
            if Path(destination)==path:raise OSError('synthetic helper acknowledgement loss')
            return result
        before=self.slot.read_bytes()
        with patch.object(runtime,'publish',side_effect=interrupted),self.assertRaisesRegex(OSError,'synthetic helper acknowledgement loss'):
            self.transition(operator=lambda *_args,**_kwargs:self.fail('operator reached after unconfirmed custody'))
        self.assertEqual(path.read_bytes(),self.after);self.assertEqual(self.slot.read_bytes(),before)
        self.assertFalse(runtime.UPGRADE.exists())
        self.assertEqual(self.transition()['status'],'lifecycle-code-transition-complete')

    def test_bootstrap_inverse_renderer_swaps_helper_custody_together_with_launchers(self):
        path=self.root/'request.json';path.write_bytes(runtime.encoded(self.request))
        result=subprocess.run(['bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-reviewed-command','--rollback-request',
            str(path),hashlib.sha256(path.read_bytes()).hexdigest()],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)
        inverse=json.loads(result.stdout);runtime.lifecycle_code_shape(inverse)
        self.assertEqual(inverse['helperAfter'],self.request['helperBefore'])
        self.assertEqual(inverse['helperBefore'],self.request['helperAfter'])
        self.assertEqual(inverse['after'],self.request['before'])

    def test_rollout_precondition_blocks_cas_and_postcondition_keeps_pending_intent(self):
        before=self.slot.read_bytes()
        with patch.object(runtime,'LifecycleWorkServicesHandoff',side_effect=runtime.Denied('old tick active')):
            with self.assertRaisesRegex(runtime.Denied,'old tick active'):self.transition()
        self.assertEqual(self.slot.read_bytes(),before)
        self.assertFalse(runtime.UPGRADE.exists())
        def unresolved():raise runtime.Denied('old root stop remains')
        self.handoff.verify=unresolved
        with self.assertRaisesRegex(runtime.Denied,'old root stop remains'):self.transition()
        self.assertEqual(self.slot.read_bytes(),base64.b64decode(self.request['after']['bytesBase64']))
        self.assertTrue(runtime.UPGRADE.exists())
        self.assertFalse((self.etc/'source-transitions').exists())
        self.handoff.verify=lambda:None
        self.assertEqual(self.transition()['status'],'lifecycle-code-transition-complete')
        self.assertFalse(runtime.UPGRADE.exists())


class LifecycleHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.home=self.root/'home';self.home.mkdir(mode=0o700)
        self.state=self.home/'.local/share/revealfleet/work-services'
        self.state.mkdir(parents=True,mode=0o700)
        self.lock=self.state/'tick.lock';self.lock.write_bytes(b'');self.lock.chmod(0o600)
        self.native=self.state/'native-service-custody/revvault'
        self.native.parent.mkdir(mode=0o700);self.native.mkdir(mode=0o700)
        (self.native/'lock').write_bytes(b'');(self.native/'lock').chmod(0o600)
        self.request={'slot':'work-services','operatorUid':os.getuid(),'operatorGid':os.getgid(),
                      'operatorHome':str(self.home),'helperBefore':{'sha256':'a'*64}}
        self.owner=object.__new__(runtime.LifecycleWorkServicesHandoff)
        self.owner.request=self.request;self.owner.deadline=runtime.time.monotonic()+10
        self.owner.expected_cgroup='/user.slice/user-1000.slice/user@1000.service/app.slice/revealfleet-work-services.service'

    def raw_unit(self,**changes):
        launch=str(self.home/'.local/bin/revealfleet-work-services')
        values={'Id':'revealfleet-work-services.service','LoadState':'loaded','ActiveState':'inactive',
                'SubState':'dead','MainPID':'0','ControlPID':'0','Job':'','InvocationID':'a'*32,
                'ControlGroup':'','Slice':'app.slice','Type':'oneshot','KillMode':'control-group',
                'ExecStart':'{ path='+launch+' ; argv[]='+launch+' tick ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }'}
        values.update(changes)
        return ''.join(k+'='+v+'\n' for k,v in values.items()).encode()

    def test_fixed_user_observation_drops_identity_and_closes_environment(self):
        with patch.object(runtime,'immutable',return_value=Path(TRUE_BIN)), \
             patch.object(runtime,'work_manager_owned_capture',return_value=(0,self.raw_unit(),b'')) as capture:
            self.owner.unit()
        args=capture.call_args
        self.assertEqual(args.args[0][:4],['/usr/bin/systemctl','--user','show','--no-pager'])
        self.assertEqual(args.args[0][-1],'revealfleet-work-services.service')
        self.assertEqual(args.kwargs['credentials'],(os.getuid(),os.getgid()))
        env=args.kwargs['environment']
        self.assertEqual(set(env),{'PATH','LANG','HOME','XDG_RUNTIME_DIR','DBUS_SESSION_BUS_ADDRESS'})
        self.assertEqual(env['XDG_RUNTIME_DIR'],'/run/user/'+str(os.getuid()))

    def test_dirty_unit_job_pid_command_and_duplicate_output_deny(self):
        cases=[self.raw_unit(Job='23'),self.raw_unit(MainPID='123'),self.raw_unit(ControlPID='123'),
               self.raw_unit(ActiveState='activating'),self.raw_unit(KillMode='process'),
               self.raw_unit(ControlGroup='/unrelated'),self.raw_unit(ExecStart='/bin/true'),
               self.raw_unit()+b'Job=\n',self.raw_unit().replace(b'Job=\n',b'')]
        for raw in cases:
            with self.subTest(raw=raw[:40]),patch.object(runtime,'immutable',return_value=Path(TRUE_BIN)), \
                 patch.object(runtime,'work_manager_owned_capture',return_value=(0,raw,b'')),self.assertRaises(runtime.Denied):
                self.owner.unit()

    def test_existing_lock_is_exclusive_through_handoff_and_never_created(self):
        import fcntl
        with patch.object(runtime.os,'getuid',return_value=0),patch.object(runtime.os,'geteuid',return_value=0), \
             patch.object(runtime.LifecycleWorkServicesHandoff,'verify'):
            owner=runtime.LifecycleWorkServicesHandoff(self.request,runtime.time.monotonic()+10)
            try:
                with self.lock.open('r+') as other:
                    with self.assertRaises(BlockingIOError):fcntl.flock(other,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:owner.close()
            self.lock.unlink()
            with self.assertRaises(FileNotFoundError):runtime.LifecycleWorkServicesHandoff(self.request,runtime.time.monotonic()+10)
            self.assertFalse(self.lock.exists())

    def test_busy_old_tick_rejects_before_observation(self):
        import fcntl
        with self.lock.open('r+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            with patch.object(runtime.os,'getuid',return_value=0),patch.object(runtime.os,'geteuid',return_value=0), \
                 patch.object(runtime.LifecycleWorkServicesHandoff,'verify') as verify,self.assertRaisesRegex(runtime.Denied,'old idle-owner tick'):
                runtime.LifecycleWorkServicesHandoff(self.request,runtime.time.monotonic()+10)
            verify.assert_not_called()

    def test_lock_replacement_is_not_adopted_or_removed(self):
        with patch.object(runtime.os,'getuid',return_value=0),patch.object(runtime.os,'geteuid',return_value=0), \
             patch.object(runtime.LifecycleWorkServicesHandoff,'verify'):
            owner=runtime.LifecycleWorkServicesHandoff(self.request,runtime.time.monotonic()+10)
        try:
            self.lock.rename(self.state/'retained');self.lock.write_bytes(b'foreign');self.lock.chmod(0o600)
            with self.assertRaisesRegex(runtime.Denied,'attachment'):owner.attached()
            self.assertEqual(self.lock.read_bytes(),b'foreign')
        finally:owner.close()

    def test_changed_invocation_or_incomplete_census_never_acknowledges(self):
        with patch.object(self.owner,'attached'),patch.object(self.owner,'native_released'),patch.object(self.owner,'census'), \
             patch.object(self.owner,'empty_cgroup'),patch.object(self.owner,'unit',side_effect=[{'InvocationID':'a'}, {}, {'InvocationID':'b'}, {}]), \
             self.assertRaisesRegex(runtime.Denied,'invocation changed'):
            self.owner.verify()
        with patch.object(self.owner,'attached'),patch.object(self.owner,'native_released'),patch.object(self.owner,'census',side_effect=PermissionError('hidden proc')), \
             patch.object(self.owner,'unit') as unit,self.assertRaises(PermissionError):self.owner.verify()
        unit.assert_not_called()

    def vectors(self):
        return json.loads((ROOT/'tests/fixtures/native-retention-journal.json').read_bytes())['cases']

    def test_exact_driver_vectors_bind_root_projection_to_existing_wire_contract(self):
        for case in self.vectors():
            with self.subTest(case=case['name']):
                self.assertEqual(runtime.lifecycle_code_native_released(base64.b64decode(case['rawBase64'])),case['released'])

    def test_active_native_lock_blocks_forward_and_rollback_before_observation(self):
        import fcntl
        with (self.native/'lock').open('r+') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            for direction in ('forward','rollback'):
                with self.subTest(direction=direction),patch.object(runtime.os,'getuid',return_value=0), \
                     patch.object(runtime.os,'geteuid',return_value=0),patch.object(runtime.LifecycleWorkServicesHandoff,'verify') as verify, \
                     self.assertRaisesRegex(runtime.Denied,'native fixture still owns'):
                    runtime.LifecycleWorkServicesHandoff(dict(self.request,direction=direction),runtime.time.monotonic()+10)
                verify.assert_not_called()

    def test_unresolved_native_journal_blocks_inverse_and_release_retains_shared_fence(self):
        import fcntl
        with patch.object(runtime.os,'getuid',return_value=0),patch.object(runtime.os,'geteuid',return_value=0), \
             patch.object(runtime.LifecycleWorkServicesHandoff,'census'),patch.object(runtime.LifecycleWorkServicesHandoff,'unit',return_value={}), \
             patch.object(runtime.LifecycleWorkServicesHandoff,'empty_cgroup'):
            for case in self.vectors():
                (self.native/'current.json').write_bytes(base64.b64decode(case['rawBase64']))
                (self.native/'current.json').chmod(0o600)
                if not case['released']:
                    with self.subTest(case=case['name']),self.assertRaisesRegex(runtime.Denied,'release is unconfirmed'):
                        runtime.LifecycleWorkServicesHandoff(dict(self.request,direction='rollback'),runtime.time.monotonic()+10)
                else:
                    owner=runtime.LifecycleWorkServicesHandoff(dict(self.request,direction='rollback'),runtime.time.monotonic()+10)
                    try:
                        with (self.native/'lock').open('r+') as competing:
                            with self.assertRaises(BlockingIOError):fcntl.flock(competing,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    finally:owner.close()

    def test_native_fence_preparation_is_ordinary_owned_replay_without_adoption(self):
        import shutil
        shutil.rmtree(self.native.parent)
        local=os.open(self.home/'.local',os.O_RDONLY|os.O_DIRECTORY)
        self.addCleanup(os.close,local)
        resources=SimpleNamespace(local=local)
        with patch.object(runtime,'lifecycle_code_current'),patch.object(runtime.os,'getgroups',return_value=[]):
            runtime.lifecycle_code_native_state(self.request,resources,[],deadline=runtime.time.monotonic()+10)
            identity=(self.native/'lock').stat().st_ino
            runtime.lifecycle_code_native_state(self.request,resources,[],deadline=runtime.time.monotonic()+10)
            self.assertEqual((self.native/'lock').stat().st_ino,identity)
            self.assertEqual((self.native/'lock').stat().st_uid,os.getuid())
            self.assertEqual(stat.S_IMODE((self.native/'lock').stat().st_mode),0o600)
            (self.native/'lock').chmod(0o644)
            with self.assertRaises(runtime.Denied):
                runtime.lifecycle_code_native_state(self.request,resources,[],deadline=runtime.time.monotonic()+10)
            self.assertEqual(stat.S_IMODE((self.native/'lock').stat().st_mode),0o644)

    def test_hierarchical_populated_and_proven_absence_use_same_fixed_cgroup(self):
        group=self.root/'cgroup';group.mkdir();leaf=group/self.owner.expected_cgroup.lstrip('/')
        leaf.mkdir(parents=True);(leaf/'cgroup.events').write_bytes(b'populated 1\nfrozen 0\n');(leaf/'cgroup.procs').write_bytes(b'')
        real_open=os.open
        def opened(path,*args,**kwargs):return real_open(group if path=='/sys/fs/cgroup' else path,*args,**kwargs)
        def statfs(fd,value):value._obj[0]=0x63677270;return 0
        with patch.object(runtime.os,'open',side_effect=opened),patch.object(runtime.ctypes,'CDLL',return_value=SimpleNamespace(fstatfs=statfs)):
            with self.assertRaisesRegex(runtime.Denied,'populated'):self.owner.empty_cgroup()
            (leaf/'cgroup.events').write_bytes(b'populated 0\nfrozen 0\n');self.owner.empty_cgroup()
            (leaf/'cgroup.events').unlink();(leaf/'cgroup.procs').unlink();leaf.rmdir();self.owner.empty_cgroup()
            leaf.symlink_to(self.root)
            with self.assertRaises(OSError):self.owner.empty_cgroup()

    def test_actual_old_helper_process_is_detected_without_signaling_it(self):
        old=str(runtime.lifecycle_code_helper_path('a'*64))
        child=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)',old])
        self.addCleanup(lambda: (child.kill(),child.wait()) if child.poll() is None else None)
        entry=SimpleNamespace(name=str(child.pid),stat=lambda **kwargs:SimpleNamespace(st_uid=os.getuid()))
        @contextlib.contextmanager
        def entries(_fd):yield iter([entry])
        with patch.object(runtime.os,'scandir',entries),patch.object(runtime.os,'getuid',return_value=0), \
             patch.object(runtime.os,'geteuid',return_value=0):
            # Capture actual UID before the mock; stat belongs to the real child.
            entry.stat=lambda **kwargs:SimpleNamespace(st_uid=self.request['operatorUid'])
            with self.assertRaisesRegex(runtime.Denied,'old idle-owner process'):self.owner.census()
        self.assertIsNone(child.poll())

    def test_orphaned_exact_root_stop_is_held_even_when_operator_helper_absent(self):
        entry=SimpleNamespace(name=str(os.getpid()),stat=lambda **kwargs:SimpleNamespace(st_uid=0))
        raw=b'/usr/bin/systemctl\0stop\0docker.service\0'
        @contextlib.contextmanager
        def entries(_fd):yield iter([entry])
        @contextlib.contextmanager
        def original(*args,**kwargs):
            yield SimpleNamespace(observe=lambda:(0,'original'),procfd=123,
                                  _read_file=lambda *args:raw)
        def read(_fd,name,_limit):return b'systemctl\n' if name=='comm' else raw
        with patch.object(runtime.os,'scandir',entries),patch.object(runtime.WorkProcessHandle,'_read_file',side_effect=read), \
             patch.object(runtime.WorkProcessHandle,'for_lifecycle_handoff',side_effect=original) as pin:
            with self.assertRaisesRegex(runtime.Denied,'original Docker stop child'):self.owner.census()
        self.assertTrue(pin.call_args.kwargs['root_child'])

    def test_late_docker_job_after_root_child_exit_still_blocks_completion(self):
        with patch.object(self.owner,'attached'),patch.object(self.owner,'native_released'),patch.object(self.owner,'census'),patch.object(self.owner,'empty_cgroup'), \
             patch.object(self.owner,'unit',side_effect=[{}, {'Job':''}, {}, runtime.Denied('Docker stop unresolved')]), \
             self.assertRaisesRegex(runtime.Denied,'Docker stop unresolved'):
            self.owner.verify()

    def test_owned_capture_bounds_output_and_reaps_only_its_original_child(self):
        deadline=runtime.time.monotonic()+3
        def remaining(_):
            left=deadline-runtime.time.monotonic();runtime.require(left>0);return left
        with self.assertRaisesRegex(runtime.Denied,'response exceeds budget'):
            runtime.work_manager_owned_capture([sys.executable,'-c','import sys; sys.stdout.write("x"*1000000)'],
                executable=sys.executable,pass_fds=(),environment={'PATH':'/usr/bin:/bin'},remaining=remaining)


class PublicationOwnership(unittest.TestCase):
    def test_successful_rename_disarms_old_file_name_even_if_recreated(self):
        for replace in (False, True):
            with self.subTest(replace=replace), tempfile.TemporaryDirectory() as directory:
                root=Path(directory);destination=root/'final';foreign=[]
                libc=runtime.ctypes.CDLL(None, use_errno=True)
                real_replace=os.replace
                def renamed(_a, before, _b, after, flags):
                    result=libc.renameat2(_a,before,_b,after,flags)
                    self.assertEqual(result,0)
                    old=Path(os.fsdecode(before));old.write_bytes(b'foreign replacement');foreign.append(old)
                    return result
                def replaced(before,after):
                    real_replace(before,after);Path(before).write_bytes(b'foreign replacement');foreign.append(Path(before))
                if replace: destination.write_bytes(b'old')
                with patch.object(runtime,'immutable',side_effect=Path), patch.object(runtime,'POLICY',root/'absent'), \
                     patch.object(runtime,'BROKER',destination), patch.object(runtime.ctypes,'CDLL',return_value=SimpleNamespace(renameat2=renamed)), \
                     patch.object(runtime.os,'replace',side_effect=replaced):
                    runtime.publish(destination,b'new',replace_code=replace)
                self.assertEqual(destination.read_bytes(),b'new')
                self.assertEqual([p.read_bytes() for p in foreign],[b'foreign replacement'])

    def test_successful_directory_rename_disarms_cleanup_before_failed_sync(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);destination=root/'final';foreign=[]
            libc=runtime.ctypes.CDLL(None,use_errno=True)
            def renamed(a,b,c,d,flags):
                result=libc.renameat2(a,b,c,d,flags);self.assertEqual(result,0)
                old=Path(os.fsdecode(b));old.mkdir();(old/'foreign').write_bytes(b'keep');foreign.append(old)
                return result
            def sync(path):
                if Path(path)==root:raise OSError('post-rename sync failed')
            with patch.object(runtime,'immutable',side_effect=Path),patch.object(runtime.os,'chown'), \
                 patch.object(runtime.ctypes,'CDLL',return_value=SimpleNamespace(renameat2=renamed)), \
                 patch.object(runtime,'sync_directory',side_effect=sync),self.assertRaisesRegex(OSError,'post-rename sync failed'):
                runtime.ensure_dir(destination)
            self.assertTrue(destination.is_dir())
            self.assertEqual((foreign[0]/'foreign').read_bytes(),b'keep')

    def test_unsupported_atomic_publication_never_falls_back_or_leaves_temp(self):
        import ctypes, errno
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            def unavailable(*args):ctypes.set_errno(errno.ENOSYS);return -1
            with patch.object(runtime,'immutable',side_effect=Path), \
                 patch.object(runtime.ctypes,'CDLL',return_value=SimpleNamespace(renameat2=unavailable)), \
                 self.assertRaises(OSError) as caught:
                runtime.publish(root/'final',b'new')
            self.assertEqual(caught.exception.errno,errno.ENOSYS)
            self.assertEqual(list(root.iterdir()),[])


class CheckoutRenewalBoundary(unittest.TestCase):
    """Synthetic custody only: real temp bytes/inodes, no root or vendor calls."""
    def setUp(self):
        self.stack = contextlib.ExitStack(); self.addCleanup(self.stack.close)
        self.temp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.root = Path(self.temp); self.install = self.root/'install'; self.install.mkdir()
        self.etc = self.root/'etc'; self.etc.mkdir(); self.requests=self.etc/'review-requests';self.requests.mkdir()
        self.state=self.root/'state'; self.state.mkdir(); self.runtime_file=self.etc/'runtime.json'
        (self.etc/'provision.lock').touch()
        self.uid=os.getuid(); self.gid=os.getgid(); self.role_uid=10042
        self.files0={'shell/lib/agent-runtime.py':'1'*64}; self.files1={'shell/lib/agent-runtime.py':'2'*64}
        for files in (self.files0,self.files1):
            files.update({'shell/bin/rfx.sh':'6'*64,'shell/lib/codex-instruction-context.py':'7'*64,'shell/lib/codex-hook-dispatch.py':'8'*64})
        self.source0=runtime.source_digest(self.files0);self.source1=runtime.source_digest(self.files1)
        self.policy={'schema':2,'operatorUid':self.uid,'operatorHome':str(self.root/'operator'),
                     'sourceSha256':self.source1,'agents':{'codex':{'uid':self.role_uid,'executable':'/vendor','sha256':'4'*64}}}
        self.before={'policy':{**self.policy,'sourceSha256':self.source0},'files':self.files0,'executableSha256':{'codex':'4'*64}}
        self.current={'policy':self.policy,'files':self.files1,'executableSha256':{'codex':'4'*64}}
        self.runtime_file.write_bytes(runtime.encoded(self.current))
        for name,value in [('POLICY',self.runtime_file),('INSTALL',self.install),('STATE',self.state),
                           ('UPGRADE',self.etc/'upgrade.json'),('immutable',lambda p:Path(p)),
                           ('environment',lambda *a:{}),('kernel',lambda *a:None)]:
            self.stack.enter_context(patch.object(runtime,name,value))
        self.stack.enter_context(patch.dict(os.environ,{'SUDO_UID':str(self.uid)}))
        spec=importlib.util.spec_from_file_location('renewal_context',ROOT/'shell/lib/codex-instruction-context.py')
        self.helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.helper)
        self.helper.POLICY_DIR=self.etc
        self.stack.enter_context(patch.object(runtime,'instruction_context_helper',return_value=self.helper))
        self.stack.enter_context(patch.object(runtime,'review_runtime',return_value=(self.policy,self.install)))
        self.stack.enter_context(patch.object(runtime,'load',return_value=(self.policy,self.install)))
        def reader(path,limit=1024*1024,mode=0o600,**kw):
            raw=Path(path).read_bytes();runtime.require(len(raw)<=limit);return raw
        self.stack.enter_context(patch.object(runtime,'work_execution_read',side_effect=reader))
        def ensure(path,uid=0,mode=0o755,gid=None):
            Path(path).mkdir(mode=mode,exist_ok=True)
        self.stack.enter_context(patch.object(runtime,'ensure_dir',side_effect=ensure))
        # A non-root fixture models only the fixed visible projection's GID.
        # Dedicated publication assertions below verify fchown receives it.
        original_lstat=Path.lstat
        def lstat(path,*a,**kw):
            row=original_lstat(path,*a,**kw)
            if path.is_relative_to(self.install/'checkout-receipts'):
                values=list(row);values[5]=self.role_uid;return os.stat_result(values)
            return row
        self.stack.enter_context(patch.object(Path,'lstat',lstat))
        self.chown=self.stack.enter_context(patch.object(runtime.os,'fchown'))
        self.stack.enter_context(patch.object(runtime.os,'getuid',return_value=0))
        self.stack.enter_context(patch.object(runtime.os,'geteuid',return_value=0))
        def replay(path,data,mode,**kw):
            if Path(path).read_bytes()!=data:return False
            runtime.sync_directory(Path(path).parent)
            return True
        self.stack.enter_context(patch.object(runtime,'published_replay',side_effect=replay))
        self.target=runtime.checkout_target('codex','revealui-studio/revdev','renewal-test')
        self.target.mkdir(parents=True,mode=0o700)
        for p in [runtime.home('codex')/'revealfleet',self.target.parent.parent,self.target.parent]:p.chmod(0o700)
        (self.target/'.git').mkdir(mode=0o700); (self.target/'.git/refs').mkdir();(self.target/'.git/objects').mkdir()
        for name,body in [('tracked.txt',b'dirty work'),('untracked.txt',b'new work'),('.git/index',b'private index'),
                          ('.git/config',('[core]\n\trepositoryformatversion = 0\n\tbare = false\n\thooksPath = '+str(self.etc/'git-hooks'/self.source0)+'\n[custom]\n\tunrelated = unchanged\n').encode()),('.git/refs/work',b'private ref'),('.git/HEAD',b'ref: refs/heads/work\n')]:
            (self.target/name).write_bytes(body)
        self.original_run=runtime.subprocess.run
        def child(command,**kw):
            if command[0]=='/usr/bin/git':return self.original_run(command,**kw)
            mode=command[-2]
            output=io.StringIO()
            payload=json.loads(kw['input']) if 'input' in kw else None
            if payload is not None:
                for metadata in [payload.get('hookUpdate',{}).get('configIdentity') if payload.get('hookUpdate') else None,
                                 payload.get('hookStageIdentity')]:
                    if metadata is not None:metadata['uid']=self.uid
            stream=SimpleNamespace(buffer=io.BytesIO(runtime.encoded(payload))) if payload is not None else sys.stdin
            with patch.object(runtime.os,'getuid',return_value=self.uid),contextlib.redirect_stdout(output),\
                 patch.object(runtime.sys,'stdin',stream),patch.dict(os.environ,{'HOME':str(runtime.home('codex'))}):
                runtime.checkout_child('codex','a'*40,mode,repository='revealui-studio/revdev',
                                       checkout_id='renewal-test',source_ref='refs/heads/work',engine=self.source1,snapshot_sha='b'*64)
            value=json.loads(output.getvalue())
            if mode=='hooks-plan':
                if 'configIdentity' in value:value['configIdentity']['uid']=self.role_uid
            elif mode.startswith('hooks-') and mode!='hooks-inspect':value['uid']=self.role_uid
            return SimpleNamespace(returncode=0,stdout=runtime.encoded(value))
        self.stack.enter_context(patch.object(runtime.subprocess,'run',side_effect=child))
        export={'schema':2,'repository':'revealui-studio/revdev','sourceRoot':str(self.root/'operator/revealfleet/revdev'),
                'sourceRef':'refs/heads/work','expectedCommit':'a'*40,'untracked':[],'evidence':[]}
        self.prior={'schema':1,'mode':'admit','engineSourceSha256':self.source0,'activeSourceSha256':self.source0,
            'role':'codex','uid':self.role_uid,'checkoutId':'renewal-test','exportRequest':export,
            'expectedExportId':'b'*64,'expectedBundleSha256':'c'*64}
        prefix='review-owner-exports/'+'b'*64+'/'
        self.checkout={'schema':5,'role':'codex','repository':export['repository'],'checkoutId':'renewal-test',
            'sourceRef':export['sourceRef'],'expectedCommit':export['expectedCommit'],'targetUid':self.role_uid,
            'activeSourceSha256':self.source0,'reviewEngineSourceSha256':self.source0,
            'ownerSnapshotSha256':'b'*64,'bundleSource':{'role':'operator','path':prefix+'source.bundle'},
            'bundleSha256':'c'*64,'bundlePath':str(self.state/'source-bundles'/('c'*64+'.bundle')),
            'inputs':[{'name':name,'sha256':'b'*64,'source':{'role':'operator','path':prefix+name}}
                      for name in sorted(runtime.OWNER_EXPORT_FILES-{'source.bundle'})]}
        self.old_binding=runtime.encoded({'request':self.prior,'checkout':self.checkout})
        self.prior_sha=hashlib.sha256(runtime.encoded(self.prior)).hexdigest()
        (self.requests/(self.prior_sha+'.json')).write_bytes(self.old_binding)
        self.old_complete={'request':self.checkout,'sourceSha256':self.source0,'state':'complete','reviewEngineSourceSha256':self.source0}
        self.base=self.etc/'checkouts/codex/renewal-test';self.base.mkdir(parents=True)
        self.record=self.base/(self.target.name+'.json');self.record.write_bytes(runtime.encoded(self.old_complete));self.record.chmod(0o600)
        self.visible=self.install/'checkout-receipts'/str(self.role_uid)/'renewal-test'/self.record.name
        self.visible.parent.mkdir(parents=True);self.visible.write_bytes(self.record.read_bytes());self.visible.chmod(0o440)
        binding=runtime.checkout_binding(self.prior,self.checkout,self.old_binding,self.record.read_bytes(),self.target)
        workflow={'version':1,'repository':export['repository'],'rulesetId':None,'prefixes':['feat','fix','chore'],
            'integrationRefs':['main','test'],'taskBranchSuffix':'short-description','prBase':'test','reviewOnly':True}
        body=runtime.encoded(workflow);rows=[{'name':'operational-policy.json','sha256':hashlib.sha256(body).hexdigest()}]
        revision=self.helper.source_revision(rows);self.sources=self.etc/'instruction-sources'/revision;self.sources.mkdir(parents=True)
        (self.sources/'operational-policy.json').write_bytes(body)
        payload=self.helper.assemble_payload(rows,{'operational-policy.json':body})
        old_policy={'schema':1,'kind':'codex-instruction-policy','binding':binding,'policyRevision':revision,
            'sources':rows,'payloadSha256':hashlib.sha256(payload).hexdigest()}
        self.old_policy=self.helper.policy_path(binding,self.etc);self.old_policy.parent.mkdir()
        self.old_policy.write_bytes(runtime.encoded(old_policy))
        transition={'schema':1,'mode':'source-only','direction':'forward','engineSourceSha256':self.source1,
            'transitionNonce':'e'*64,'sourceRoot':'/candidate','sourceFiles':self.files1,'before':self.before,
            'after':self.current,'beforeTransport':'','afterTransport':'','rollbackOf':None}
        self.transition=transition;self.chain_dir=self.etc/'source-transitions';self.chain_dir.mkdir()
        chain=self.save_transition(transition)
        self.plan={**self.prior,'schema':3,'mode':'renewal-plan','engineSourceSha256':self.source1,
            'activeSourceSha256':self.source1,'priorAdmissionSha256':self.prior_sha,
            'sourceTransitionReceipts':[chain],**{key:None for key in runtime.CHECKOUT_RENEWAL_PINS}}
        self.plan={key:value for key,value in self.plan.items() if key in runtime.CHECKOUT_RENEWAL_PLAN_FIELDS}
        self.original_bytes={str(p.relative_to(self.target)):p.read_bytes() for p in self.target.rglob('*') if p.is_file()}
        self.original_inodes=(self.target.stat().st_ino,(self.target/'.git').stat().st_ino)

    def save_transition(self,value):
        receipt={'status':'complete','requestSha256':hashlib.sha256(runtime.encoded(value)).hexdigest(),'request':value}
        raw=runtime.encoded(receipt);identifier=hashlib.sha256(raw).hexdigest();(self.chain_dir/(identifier+'.json')).write_bytes(raw)
        return identifier

    def call(self,request):
        output=io.StringIO()
        with contextlib.redirect_stdout(output):
            runtime.checkout_review_renewal(request,hashlib.sha256(runtime.encoded(request)).hexdigest())
        return json.loads(output.getvalue())

    def assert_private_unchanged(self):
        current={str(p.relative_to(self.target)):p.read_bytes() for p in self.target.rglob('*') if p.is_file()}
        for name,body in self.original_bytes.items():
            if name!='.git/config':self.assertEqual(current[name],body)
        config=current['.git/config'];original=self.original_bytes['.git/config']
        # The only admitted private change is the exact managed path span.
        if config!=original:
            old=str(self.etc/'git-hooks'/self.source0).encode()
            marker=b'\thooksPath = ';new=config.split(marker,1)[1].split(b'\n',1)[0]
            self.assertEqual(config,original.replace(old,new,1))
        for name,body in current.items():
            if name not in self.original_bytes:
                self.assertTrue(name.startswith('.git/revealfleet-instruction-hooks-') and name.endswith('.stage') or name=='.git/config.lock')
                self.assertIn(b'hooksPath',body)
        self.assertEqual(self.original_inodes,(self.target.stat().st_ino,(self.target/'.git').stat().st_ino))

    def test_renewal_preserves_exact_private_bytes_and_current_entry_policy(self):
        before=self.record.read_bytes();planned=self.call(self.plan);admit=planned['admission']
        self.assertEqual(before,self.record.read_bytes());self.assertFalse((self.base/'renewal.json').exists())
        result=self.call(admit);self.assertEqual(result['status'],'renewal-complete')
        self.assertEqual(self.record.read_bytes(),self.visible.read_bytes())
        self.assertEqual(stat.S_IMODE(self.visible.stat().st_mode),0o440)
        self.assertIn(unittest.mock.call(unittest.mock.ANY,self.uid,self.role_uid),self.chown.call_args_list)
        selected={};target=runtime.entry_checkout('codex','revdev',self.policy,result['admissionRequestSha256'],binding=selected)
        self.assertEqual(target,self.target);self.assertEqual(selected['activeSourceSha256'],self.source1)
        self.assertEqual(self.call(admit),result);self.assert_private_unchanged()
        with self.assertRaisesRegex(runtime.Denied,'stale'):
            runtime.entry_checkout('codex','revdev',self.policy,self.prior_sha,binding={})
        archives=[json.loads(p.read_bytes()) for p in self.requests.glob('*.json') if 'contentBase64' in p.read_text()]
        self.assertTrue(any(base64.b64decode(p['contentBase64'])==before for p in archives))

    def test_missing_prior_policy_reports_blocked_without_private_reads(self):
        self.old_policy.unlink()
        with patch.object(runtime,'checkout_renewal_identity',side_effect=AssertionError('private access')):
            result=self.call(self.plan)
        self.assertEqual(result['missingPrerequisite'],'prior-instruction-policy')
        self.assertFalse((self.base/'renewal.json').exists());self.assert_private_unchanged()

    def test_reviewed_pin_drift_denies_before_transaction(self):
        admit=self.call(self.plan)['admission']
        for key in runtime.CHECKOUT_RENEWAL_PINS[:6]:
            bad=copy.deepcopy(admit);bad[key]='0'*64
            with self.subTest(pin=key),self.assertRaises(runtime.Denied):self.call(bad)
        for key,value in [('uid',10043),('checkoutId','other'),('expectedExportId','0'*64),('expectedBundleSha256','0'*64),('engineSourceSha256','0'*64)]:
            bad=copy.deepcopy(admit);bad[key]=value
            with self.subTest(pin=key),self.assertRaises(runtime.Denied):self.call(bad)
        bad=copy.deepcopy(admit);bad['targetIdentity']['inode']+=1
        with self.assertRaises(runtime.Denied):self.call(bad)
        self.assertFalse((self.base/'renewal.json').exists());self.assert_private_unchanged()

    def test_source_lineage_rejects_foreign_rollback_vendor_and_gaps(self):
        for kind in ['rollback','vendor','gap','status','wrong-source-map','request-type']:
            value=copy.deepcopy(self.transition)
            if kind=='rollback':value['direction']='rollback'
            if kind=='vendor':value['before']['policy']['agents']['codex']['sha256']='0'*64
            if kind=='gap':value['before']['policy']['sourceSha256']='0'*64
            if kind=='status':value['mode']='registered-lifecycle-code'
            if kind=='wrong-source-map':value['sourceFiles']={}
            if kind=='request-type':value['schema']=True
            plan=copy.deepcopy(self.plan);plan['sourceTransitionReceipts']=[self.save_transition(value)]
            with self.subTest(kind=kind),self.assertRaises(runtime.Denied):self.call(plan)
        for value in [[],[self.plan['sourceTransitionReceipts'][0]]*2,['a'*64]*17,[{}],True]:
            plan=copy.deepcopy(self.plan);plan['sourceTransitionReceipts']=value
            with self.subTest(chain=value),self.assertRaises(runtime.Denied):self.call(plan)
        self.assert_private_unchanged()

    def test_pending_policy_failure_denies_entry_then_exact_replay_finishes(self):
        admit=self.call(self.plan)['admission'];identifier=hashlib.sha256(runtime.encoded(admit)).hexdigest()
        original=self.helper.provision
        with patch.object(self.helper,'provision',side_effect=OSError('policy publication fault')):
            with self.assertRaises(OSError):self.call(admit)
        self.assertEqual(json.loads((self.base/'renewal.json').read_bytes())['state'],'pending')
        with self.assertRaisesRegex(runtime.Denied,'incomplete'):
            runtime.entry_checkout('codex','revdev',self.policy,identifier,binding={})
        bad=copy.deepcopy(admit);bad['priorBindingSha256']='0'*64
        with self.assertRaises(runtime.Denied):self.call(bad)
        self.assertEqual(self.call(admit)['status'],'renewal-complete');self.assert_private_unchanged()

    def test_interrupted_each_cas_resumes_and_preserves_private_target(self):
        admit=self.call(self.plan)['admission'];original=runtime.replace_published
        for fault_path in [self.record,self.visible,self.base/'renewal.json']:
            # Advance one phase per injected fault; replay may see before/after.
            def fail(path,*args,**kwargs):
                if path==fault_path:raise OSError('injected CAS fault')
                return original(path,*args,**kwargs)
            with patch.object(runtime,'replace_published',side_effect=fail):
                with self.subTest(path=fault_path),self.assertRaises(OSError):self.call(admit)
            self.assertEqual(json.loads((self.base/'renewal.json').read_bytes())['state'],'pending')
        self.assertEqual(self.call(admit)['status'],'renewal-complete');self.assert_private_unchanged()

    def test_interrupted_create_publications_replay_and_deny_drift(self):
        admit=self.call(self.plan)['admission'];original=runtime.publish
        # Archive, immutable admission, intent, hooks, then policy snapshot.
        predicates=[lambda p:p.parent==self.requests,
                    lambda p:p==self.requests/(hashlib.sha256(runtime.encoded(admit)).hexdigest()+'.json'),
                    lambda p:p==self.base/'renewal.json',
                    lambda p:p.is_relative_to(self.etc/'git-hooks'),
                    lambda p:p.is_relative_to(self.etc/'instruction-policies')]
        for predicate in predicates:
            def fail(path,*args,**kw):
                if predicate(path):raise OSError('injected create publication fault')
                return original(path,*args,**kw)
            with patch.object(runtime,'publish',side_effect=fail):
                with self.assertRaises(OSError):self.call(admit)
            self.assert_private_unchanged()
        retained=self.visible.read_bytes();self.visible.chmod(0o640);self.visible.write_bytes(b'foreign completion');self.visible.chmod(0o440)
        with self.assertRaises(runtime.Denied):self.call(admit)
        self.visible.chmod(0o640);self.visible.write_bytes(retained);self.visible.chmod(0o440)
        self.assertEqual(self.call(admit)['status'],'renewal-complete');self.assert_private_unchanged()

    def test_lineage_order_and_full_active_policy_pins(self):
        middle_files={'shell/lib/agent-runtime.py':'3'*64};middle_source=runtime.source_digest(middle_files)
        middle={'policy':{**self.policy,'sourceSha256':middle_source},'files':middle_files,
                'executableSha256':self.current['executableSha256']}
        left={**self.transition,'after':middle,'sourceFiles':middle_files,'engineSourceSha256':middle_source}
        right={**self.transition,'before':middle}
        chain=[self.save_transition(left),self.save_transition(right)]
        plan={**self.plan,'sourceTransitionReceipts':chain}
        self.assertEqual(self.call(plan)['status'],'renewal-planned')
        with self.assertRaises(runtime.Denied):self.call({**plan,'sourceTransitionReceipts':list(reversed(chain))})
        admit=self.call(plan)['admission']
        self.runtime_file.write_bytes(self.runtime_file.read_bytes()+b' ')
        with self.assertRaises(runtime.Denied):self.call(admit)
        self.assertFalse((self.base/'renewal.json').exists())

    def test_bootstrap_only_admits_closed_renewal_operation(self):
        import ast
        source=(ROOT/'bootstrap.sh').read_text()
        start=source.index('def operation_check(');end=source.index('\n\ndef descend(',start)
        namespace={'require':runtime.require,'valid_sha':lambda value:type(value) is str and len(value)==64,
                   'json':json,'unique_object':runtime.unique_object,'MANIFEST_LIMIT':1024*1024,
                   'sha':lambda data:hashlib.sha256(data).hexdigest()}
        exec(compile(ast.parse(source[start:end]),'<bootstrap operation owner>','exec'),namespace)
        for mode in ['renewal-plan','renewal-admit','admit','input-admit','arbitrary']:
            request={**(self.call(self.plan)['admission'] if mode=='renewal-admit' else self.plan),'mode':mode};raw=runtime.encoded(request)
            namespace['read_absolute']=lambda *a:raw
            invoke=lambda:namespace['operation_check'](['checkout-review-provision','/request',hashlib.sha256(raw).hexdigest()],self.source1)
            if mode in {'renewal-plan','renewal-admit'}:invoke()
            else:
                with self.assertRaises(runtime.Denied):invoke()
        raw=runtime.encoded({**self.plan,'unreviewed':True});namespace['read_absolute']=lambda *a:raw
        with self.assertRaises(runtime.Denied):
            namespace['operation_check'](['checkout-review-provision','/request',hashlib.sha256(raw).hexdigest()],self.source1)

    def test_next_generation_renews_same_private_target_and_archives_previous_final(self):
        first=self.call(self.plan)['admission'];result=self.call(first)
        prior_final=(self.base/'renewal.json').read_bytes()
        before=copy.deepcopy(self.current);files={'shell/lib/agent-runtime.py':'5'*64};source=runtime.source_digest(files)
        policy={**self.policy,'sourceSha256':source}
        current={'policy':policy,'files':files,'executableSha256':before['executableSha256']}
        transition={**self.transition,'before':before,'after':current,'sourceFiles':files,'engineSourceSha256':source}
        chain=self.save_transition(transition);self.runtime_file.write_bytes(runtime.encoded(current))
        plan={'schema':3,'mode':'renewal-plan','engineSourceSha256':source,'activeSourceSha256':source,
              'priorAdmissionSha256':result['admissionRequestSha256'],'sourceTransitionReceipts':[chain]}
        with patch.object(runtime,'review_runtime',return_value=(policy,self.install)),patch.object(runtime,'load',return_value=(policy,self.install)):
            admit=self.call(plan)['admission'];self.assertEqual(self.call(admit)['status'],'renewal-complete')
            self.assertEqual(self.call(admit)['status'],'renewal-complete')
        archive,raw=runtime.checkout_renewal_history(prior_final)
        self.assertEqual(archive.read_bytes(),raw);self.assert_private_unchanged()

    def test_completed_entry_rejects_missing_policy_hooks_and_changed_visible_receipt(self):
        admit=self.call(self.plan)['admission'];result=self.call(admit);identifier=result['admissionRequestSha256']
        snapshot=self.etc/'instruction-policies'/(identifier+'.json');raw=snapshot.read_bytes();snapshot.unlink()
        with self.assertRaises(FileNotFoundError):runtime.entry_checkout('codex','revdev',self.policy,identifier,binding={})
        snapshot.write_bytes(raw)
        hook=self.etc/'git-hooks'/self.source1/'pre-push';body=hook.read_bytes();hook.write_bytes(b'foreign hook')
        with self.assertRaises(runtime.Denied):runtime.entry_checkout('codex','revdev',self.policy,identifier,binding={})
        hook.write_bytes(body);self.visible.chmod(0o640);self.visible.write_bytes(b'foreign visible completion');self.visible.chmod(0o440)
        with self.assertRaises(runtime.Denied):runtime.entry_checkout('codex','revdev',self.policy,identifier,binding={})
        self.assert_private_unchanged()

    def test_final_completion_sync_failure_denies_until_durable_readback(self):
        admit=self.call(self.plan)['admission'];identifier=hashlib.sha256(runtime.encoded(admit)).hexdigest()
        original=runtime.sync_directory
        def fail(path):
            transaction=self.base/'renewal.json'
            if path==self.base and transaction.exists() and json.loads(transaction.read_bytes())['state']=='complete':
                raise OSError('final directory sync uncertainty')
            return original(path)
        with patch.object(runtime,'sync_directory',side_effect=fail):
            with self.assertRaises(OSError):self.call(admit)
            self.assertEqual(json.loads((self.base/'renewal.json').read_bytes())['state'],'complete')
            with self.assertRaises(OSError):runtime.entry_checkout('codex','revdev',self.policy,identifier,binding={})
        self.assertEqual(self.call(admit)['status'],'renewal-complete')
        self.assertEqual(runtime.entry_checkout('codex','revdev',self.policy,identifier,binding={}),self.target)
        self.assert_private_unchanged()

    def test_substituted_target_or_git_inode_and_source_bytes_deny(self):
        admit=self.call(self.plan)['admission']
        git=self.target/'.git';git.rename(self.target/'.git-retained');git.mkdir(mode=0o700)
        with self.assertRaises(runtime.Denied):self.call(admit)
        git.rmdir();(self.target/'.git-retained').rename(git)
        path=self.sources/'operational-policy.json';path.write_bytes(b'changed policy')
        with self.assertRaises(runtime.Denied):self.call(admit)
        self.assertFalse((self.base/'renewal.json').exists())

    def prepare_initial_policy(self):
        prior={**self.prior,'activeSourceSha256':self.source1,'engineSourceSha256':self.source1}
        checkout={**self.checkout,'activeSourceSha256':self.source1,'reviewEngineSourceSha256':self.source1}
        admission=hashlib.sha256(runtime.encoded(prior)).hexdigest()
        raw=runtime.encoded({'request':prior,'checkout':checkout});(self.requests/(admission+'.json')).write_bytes(raw)
        complete={'request':checkout,'sourceSha256':self.source1,'reviewEngineSourceSha256':self.source1,'state':'complete'}
        self.record.write_bytes(runtime.encoded(complete));self.visible.chmod(0o640);self.visible.write_bytes(self.record.read_bytes());self.visible.chmod(0o440)
        config=self.target/'.git/config';body=config.read_bytes()
        body=body.replace(b'\thooksPath = '+str(self.etc/'git-hooks'/self.source0).encode()+b'\n',b'');config.write_bytes(body)
        source=self.sources/'operational-policy.json';source_body=source.read_bytes()
        request={'schema':2,'kind':'codex-instruction-policy-provision','mode':'plan',
            'outerRequestSha256':admission,'ownerRelativeSource':'revdev','activeSourceSha256':self.source1,
            'reviewEngineSourceSha256':self.source1,'ownerSnapshotSha256':'b'*64,'repository':'revealui-studio/revdev',
            'targetUid':self.role_uid,'beforeSourceSha256':None,'targetIdentity':None,'hookUpdate':None,
            'sources':[{'name':'operational-policy.json','sha256':hashlib.sha256(source_body).hexdigest(),
                        'contentBase64':base64.b64encode(source_body).decode()}]}
        def binding(relative,selected):
            result={};runtime.entry_checkout('codex',relative,self.policy,selected,binding=result);return result
        def call(value):
            return runtime.instruction_policy_delivery(value,hashlib.sha256(runtime.encoded(value)).hexdigest(),
                                                       self.policy,self.helper,binding)
        return request,call,body

    def test_initial_policy_unconfigured_plan_and_recoverable_delivery_share_owner(self):
        request,call,before=self.prepare_initial_policy()
        planned=call(request);self.assertEqual(planned['admission']['hookUpdate']['state'],'unconfigured')
        self.assertFalse((self.base/'renewal.json').exists());self.assertEqual((self.target/'.git/config').read_bytes(),before)
        admit=planned['admission']
        with patch.object(self.helper,'provision',side_effect=OSError('initial policy fault')):
            with self.assertRaises(OSError):call(admit)
        with self.assertRaises((runtime.Denied,OSError)):
            runtime.entry_checkout('codex','revdev',self.policy,admit['outerRequestSha256'],binding={})
        self.assertEqual(call(admit)['status'],'instruction-policy-delivery-complete')
        self.assertEqual(call(admit)['status'],'instruction-policy-delivery-complete')
        self.assertEqual(runtime.entry_checkout('codex','revdev',self.policy,admit['outerRequestSha256'],binding={}),self.target)
        after=(self.target/'.git/config').read_bytes()
        self.assertEqual(after,before+b'[core]\n\thooksPath = '+str(self.etc/'git-hooks'/self.source1).encode()+b'\n')
        self.original_bytes['.git/config']=after;self.assert_private_unchanged()
        self.assert_real_context(admit['outerRequestSha256'])
        config=self.target/'.git/config';changed=config.read_bytes()+b'\n[user]\n\tname = edited after initial delivery\n'
        config.write_bytes(changed)
        self.assertEqual(call(admit)['status'],'instruction-policy-delivery-complete')
        self.assertEqual(config.read_bytes(),changed)

    def test_real_context_verifies_renewed_hooks_and_refuses_review_only_context(self):
        admit=self.call(self.plan)['admission'];result=self.call(admit)
        self.assert_real_context(result['admissionRequestSha256'])

    def assert_real_context(self, admission):
        binding={}
        runtime.entry_checkout('codex','revdev',self.policy,admission,binding=binding)
        snapshot_path=self.helper.policy_path(binding,self.etc);snapshot_raw=snapshot_path.read_bytes();snapshot=json.loads(snapshot_raw)
        reader=lambda path,limit,mode=0o644:Path(path).read_bytes()
        payload=self.helper.policy_payload(snapshot,binding,reader=reader,policy_dir=self.etc)
        original_hooks=self.helper.git_hooks_path
        with patch.object(self.helper,'git_hooks_path',side_effect=lambda b,policy_dir=self.etc:original_hooks(b,policy_dir)):
            hooks,hashes=self.helper.verify_hooks(binding,reader=reader,policy_dir=self.etc)
            context=self.etc/'launch-contexts'
            fd=os.open(self.target,os.O_RDONLY|os.O_DIRECTORY|os.O_CLOEXEC)
            original_fstat=os.fstat
            def principal_stat(number):
                row=original_fstat(number)
                if number==fd:
                    values=list(row);values[4]=self.role_uid;return os.stat_result(values)
                return row
            # The fixture workflow is review-only. The native entry has no verified
            # Git filesystem confinement profile, so context preparation must
            # refuse after hook verification and publish no launch context.
            self.assertTrue(hooks and hashes)
            try:
                with patch.object(self.helper.os,'fstat',side_effect=principal_stat):
                    with self.assertRaisesRegex(self.helper.ContextDenied,
                            'review-only native entry requires verified Git filesystem confinement'):
                        self.helper.prepare(binding,fd,self.runtime_file.read_bytes(),'6'*64,'7'*64,
                            reader=reader,publish=runtime.publish,ensure_dir=runtime.ensure_dir,
                            policy_file=snapshot_path,context_dir=context)
            finally:os.close(fd)
            self.assertFalse(context.exists() and any(context.iterdir()))
        self.assertTrue(payload);self.assert_private_unchanged()

    def test_completed_entry_permits_unrelated_private_config_changes(self):
        admit=self.call(self.plan)['admission'];result=self.call(admit)
        config=self.target/'.git/config';changed=config.read_bytes()+b'\n[user]\n\tname = changed identity\n'
        temporary=self.target/'.git/new-config';temporary.write_bytes(changed);temporary.chmod(0o644);temporary.replace(config)
        self.assertEqual(runtime.entry_checkout('codex','revdev',self.policy,result['admissionRequestSha256'],binding={}),self.target)
        self.assertEqual(self.call(admit)['status'],'renewal-complete')
        self.assertEqual(config.read_bytes(),changed)

    def test_full_git_parser_rejects_unconfigured_continuation_semantic_change(self):
        for suffix in [b'\\',b'\\\n']:
            request,call,_=self.prepare_initial_policy();config=self.target/'.git/config'
            original=b'[core]\n\tother = value'+suffix;config.write_bytes(original)
            with self.subTest(suffix=suffix):
                self.assertEqual(call(request)['hookState'],'unsupported-config-transform')
            self.assertEqual(config.read_bytes(),original);self.assertFalse((self.base/'renewal.json').exists())

    def test_foreign_ambiguous_and_lookalike_hook_config_stays_unchanged(self):
        config=self.target/'.git/config';original=config.read_bytes();old=str(self.etc/'git-hooks'/self.source0).encode()
        variants=[original+b'\n# unrelated '+old+b'\n',original+b'\n[other]\n\tpath = '+old+b'\n',
                  original+b'\n[core]\n\thooksPath = '+old+b'\n',original.replace(old,b'/foreign/hooks'),
                  original+b'\n[include]\n\tpath = local-extra\n']
        for body in variants:
            config.write_bytes(body)
            with self.subTest(body=body):
                self.assertIn(self.call(self.plan)['hookState'],{'foreign-or-ambiguous','nonlocal'})
            self.assertEqual(config.read_bytes(),body);self.assertFalse((self.base/'renewal.json').exists())
        config.write_bytes(original)

    def test_private_hook_read_rejects_fifo_without_blocking(self):
        config=self.target/'.git/config';original=config.read_bytes();config.unlink();os.mkfifo(config,0o600)
        self.assertEqual(self.call(self.plan)['hookState'],'unavailable')
        self.assertTrue(stat.S_ISFIFO(config.lstat().st_mode));config.unlink();config.write_bytes(original)

    def test_private_git_swap_before_stage_effect_preserves_foreign_config(self):
        admit=self.call(self.plan)['admission'];original_update=self.helper.update_git_hooks
        original=self.target/'.git';retained=self.target/'.git-retained'
        def swapped(target,*args,**kw):
            original.rename(retained);original.mkdir(mode=0o700)
            (original/'config').write_bytes(b'foreign config must survive')
            return original_update(target,*args,**kw)
        with patch.object(self.helper,'update_git_hooks',side_effect=swapped):
            with self.assertRaises((runtime.Denied,self.helper.ContextDenied)):self.call(admit)
        self.assertEqual((original/'config').read_bytes(),b'foreign config must survive')
        self.assertEqual(list(original.iterdir()),[original/'config'])
        (original/'config').unlink();original.rmdir();retained.rename(original)
        self.assertEqual(self.call(admit)['status'],'renewal-complete');self.assert_private_unchanged()

    def test_hook_stage_root_ack_lock_and_config_interruptions_replay(self):
        admit=self.call(self.plan)['admission'];original_update=self.helper.update_git_hooks
        before=(self.target/'.git/config').read_bytes()
        # Lost child stage response: complete request-bound stage may be
        # observed again only while the original config is unchanged.
        def staged_lost(target,projection,request_sha,operation,*args,**kw):
            result=original_update(target,projection,request_sha,operation,*args,**kw)
            if operation=='stage':raise OSError('stage child response lost')
            return result
        with patch.object(self.helper,'update_git_hooks',side_effect=staged_lost):
            with self.assertRaises((OSError,runtime.Denied)):self.call(admit)
        self.assertIsNone(json.loads((self.base/'renewal.json').read_bytes())['hookStageIdentity'])
        self.assertEqual((self.target/'.git/config').read_bytes(),before)
        # Root now records that stage before asking for any private effect.
        def after_ack(target,projection,request_sha,operation,*args,**kw):
            if operation=='apply':raise OSError('child stopped after root stage acknowledgement')
            return original_update(target,projection,request_sha,operation,*args,**kw)
        with patch.object(self.helper,'update_git_hooks',side_effect=after_ack):
            with self.assertRaises((OSError,runtime.Denied)):self.call(admit)
        self.assertIsNotNone(json.loads((self.base/'renewal.json').read_bytes())['hookStageIdentity'])
        original_sync=self.helper.os.fsync
        def lock_sync(fd):
            if (self.target/'.git/config.lock').exists():raise OSError('child stopped after config lock rename')
            return original_sync(fd)
        with patch.object(self.helper.os,'fsync',side_effect=lock_sync):
            with self.assertRaises((OSError,runtime.Denied)):self.call(admit)
        self.assertTrue((self.target/'.git/config.lock').exists());self.assertEqual((self.target/'.git/config').read_bytes(),before)
        def config_sync(fd):
            if (self.target/'.git/config').read_bytes()!=before:raise OSError('child stopped after config rename')
            return original_sync(fd)
        with patch.object(self.helper.os,'fsync',side_effect=config_sync):
            with self.assertRaises((OSError,runtime.Denied)):self.call(admit)
        self.assertFalse((self.target/'.git/config.lock').exists())
        self.assertEqual(self.call(admit)['status'],'renewal-complete');self.assert_private_unchanged()

    def test_renewal_explicitly_reviews_first_hooks_when_prior_policy_exists(self):
        config=self.target/'.git/config';old=str(self.etc/'git-hooks'/self.source0).encode()
        before=config.read_bytes().replace(b'\thooksPath = '+old+b'\n',b'');config.write_bytes(before)
        admit=self.call(self.plan)['admission']
        self.assertEqual(admit['hookUpdate']['state'],'unconfigured')
        self.assertIsNone(admit['hookUpdate']['beforeSourceSha256'])
        self.assertEqual(config.read_bytes(),before);self.assertFalse((self.base/'renewal.json').exists())
        self.assertEqual(self.call(admit)['status'],'renewal-complete')
        self.assertEqual(config.read_bytes(),before+b'[core]\n\thooksPath = '+str(self.etc/'git-hooks'/self.source1).encode()+b'\n')
        self.original_bytes['.git/config']=config.read_bytes();self.assert_private_unchanged()

    def test_renewal_rejects_effective_global_foreign_hooks_when_local_unconfigured(self):
        config=self.target/'.git/config';old=str(self.etc/'git-hooks'/self.source0).encode()
        before=config.read_bytes().replace(b'\thooksPath = '+old+b'\n',b'');config.write_bytes(before)
        global_config=runtime.home('codex')/'.gitconfig';global_config.write_bytes(b'[core]\n\thooksPath = /foreign/hooks\n')
        result=self.call(self.plan)
        self.assertEqual(result['status'],'renewal-blocked');self.assertEqual(result['hookState'],'foreign-or-ambiguous')
        self.assertEqual(config.read_bytes(),before);self.assertFalse((self.base/'renewal.json').exists())

    def test_legacy_external_instruction_request_only_reports_plan_required(self):
        request,_,_=self.prepare_initial_policy()
        legacy={key:value for key,value in request.items() if key not in
                {'mode','beforeSourceSha256','targetIdentity','hookUpdate'}};legacy['schema']=1
        raw=runtime.encoded(legacy);path=Path(self.policy['operatorHome'])/'revealfleet'/'policy-request.json'
        with patch.object(runtime,'candidate_read',return_value=raw),\
             patch.object(self.helper,'provision',side_effect=AssertionError('legacy partial publication')):
            result=runtime.instruction_policy_provision(path,hashlib.sha256(raw).hexdigest())
        self.assertEqual(result['requiredSchema'],2);self.assertFalse((self.base/'renewal.json').exists())

    def test_oversized_valid_shape_plan_denies_before_any_publication(self):
        prior=copy.deepcopy(self.prior);names=prior['exportRequest']['untracked']
        while True:
            names.append('synthetic/'+str(len(names))+'/'+'x'*120)
            raw=runtime.encoded({'request':prior,'checkout':self.checkout})
            if len(raw)>runtime.OWNER_REVIEW_REQUEST_LIMIT-512:
                names.pop();break
        raw=runtime.encoded({'request':prior,'checkout':self.checkout})
        identifier=hashlib.sha256(runtime.encoded(prior)).hexdigest()
        (self.requests/(identifier+'.json')).write_bytes(raw)
        binding=runtime.checkout_binding(prior,self.checkout,raw,self.record.read_bytes(),self.target)
        snapshot=json.loads(self.old_policy.read_bytes());snapshot['binding']=binding
        destination=self.helper.policy_path(binding,self.etc);destination.write_bytes(runtime.encoded(snapshot))
        plan={**self.plan,'priorAdmissionSha256':identifier}
        before={str(path.relative_to(self.etc)):path.read_bytes() for path in self.etc.rglob('*') if path.is_file()}
        with self.assertRaisesRegex(runtime.Denied,'metadata bound'):self.call(plan)
        self.assertEqual(before,{str(path.relative_to(self.etc)):path.read_bytes() for path in self.etc.rglob('*') if path.is_file()})
        self.assert_private_unchanged()

    def test_first_renewal_archives_shared_initial_delivery_completion(self):
        request,call,_=self.prepare_initial_policy();initial=call(request)['admission'];call(initial)
        original_journal=(self.base/'renewal.json').read_bytes()
        before=copy.deepcopy(self.current);files={**self.files1,'shell/lib/agent-runtime.py':'5'*64}
        source=runtime.source_digest(files);policy={**self.policy,'sourceSha256':source}
        current={'policy':policy,'files':files,'executableSha256':before['executableSha256']}
        transition={**self.transition,'before':before,'after':current,'sourceFiles':files,'engineSourceSha256':source}
        chain=self.save_transition(transition);self.runtime_file.write_bytes(runtime.encoded(current))
        plan={'schema':3,'mode':'renewal-plan','engineSourceSha256':source,'activeSourceSha256':source,
              'priorAdmissionSha256':initial['outerRequestSha256'],'sourceTransitionReceipts':[chain]}
        with patch.object(runtime,'review_runtime',return_value=(policy,self.install)),patch.object(runtime,'load',return_value=(policy,self.install)):
            admit=self.call(plan)['admission'];self.assertEqual(self.call(admit)['status'],'renewal-complete')
            self.assertEqual(self.call(admit)['status'],'renewal-complete')
        path,raw=runtime.checkout_renewal_history(original_journal)
        self.assertEqual(path.read_bytes(),raw)

    def test_initial_delivery_cannot_replace_renewal_journal(self):
        admit=self.call(self.plan)['admission'];result=self.call(admit)
        before=(self.base/'renewal.json').read_bytes();source=(self.sources/'operational-policy.json').read_bytes()
        request={'schema':2,'kind':'codex-instruction-policy-provision','mode':'plan',
            'outerRequestSha256':result['admissionRequestSha256'],'ownerRelativeSource':'revdev',
            'activeSourceSha256':self.source1,'reviewEngineSourceSha256':self.source1,
            'ownerSnapshotSha256':'b'*64,'repository':'revealui-studio/revdev','targetUid':self.role_uid,
            'sources':[{'name':'operational-policy.json','sha256':hashlib.sha256(source).hexdigest(),
                        'contentBase64':base64.b64encode(source).decode()}],
            'beforeSourceSha256':self.source1,'targetIdentity':None,'hookUpdate':None}
        with self.assertRaisesRegex(runtime.Denied,'original completed'):
            runtime.instruction_policy_delivery(request,hashlib.sha256(runtime.encoded(request)).hexdigest(),
                                               self.policy,self.helper,lambda *a:None)
        self.assertEqual((self.base/'renewal.json').read_bytes(),before)

    def test_original_live_private_helper_fences_pending_replay_after_root_returns(self):
        admit=self.call(self.plan)['admission'];original=self.helper.update_git_hooks
        def stop_before_apply(target,projection,request_sha,operation,*args,**kw):
            if operation=='apply':raise OSError('parent operation returned while original helper retained custody')
            return original(target,projection,request_sha,operation,*args,**kw)
        with patch.object(self.helper,'update_git_hooks',side_effect=stop_before_apply):
            with self.assertRaises(runtime.Denied):self.call(admit)
        code='import fcntl,os,sys; fd=os.open(sys.argv[1],os.O_RDONLY|os.O_DIRECTORY); fcntl.flock(fd,fcntl.LOCK_EX); print("held",flush=True); sys.stdin.buffer.read(1); os.close(fd)'
        holder=subprocess.Popen(['/usr/bin/python3','-I','-c',code,str(self.target/'.git')],
                                stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        try:
            self.assertEqual(holder.stdout.readline(),b'held\n')
            with self.assertRaises(runtime.Denied):self.call(admit)
            self.assertEqual(json.loads((self.base/'renewal.json').read_bytes())['state'],'pending')
            holder.stdin.write(b'x');holder.stdin.flush();self.assertEqual(holder.wait(timeout=10),0)
            self.assertEqual(self.call(admit)['status'],'renewal-complete');self.assert_private_unchanged()
        finally:
            if holder.poll() is None:holder.kill();holder.wait(timeout=10)
            for stream in (holder.stdin,holder.stdout,holder.stderr):stream.close()

    def test_shared_transport_reaches_actual_renewal_auth_after_both_scrubs(self):
        transport,execute=ReviewedTransportCallerMetadata.owners()
        from types import ModuleType
        module=ModuleType('synthetic_transport_owner')
        module.run=lambda:self.call(self.plan)
        broker=b'import synthetic_transport_owner\nresult=synthetic_transport_owner.run()\n'
        original_argv=list(sys.argv)
        with patch.dict(sys.modules,{'synthetic_transport_owner':module}),patch.object(os,'chdir'),\
             patch.object(sys,'argv',original_argv):
            # The historical clean environment loses the caller at the real
            # renewal auth check and creates no transaction.
            with patch.dict(os.environ,{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'},clear=True):
                with self.assertRaisesRegex(runtime.Denied,'authenticated operator required'):
                    execute(broker,'/synthetic/broker',['checkout-review-provision'])
            self.assertFalse((self.base/'renewal.json').exists())
            observed={}
            def relay(path,args,environment):
                self.assertEqual(path,'/usr/bin/bash')
                with patch.dict(os.environ,environment,clear=True):
                    observed.update(execute(broker,'/synthetic/broker',['checkout-review-provision']))
            with patch.dict(os.environ,{'SUDO_UID':str(self.uid),'FORGED_OUTER_VALUE':'777'},clear=True),\
                 patch.object(os,'execve',side_effect=relay),patch.object(sys,'argv',['-c','--agent-runtime-reviewed-stdin']):
                exec(compile(transport,'<maintained after-sudo transport>','exec'),{})
        self.assertEqual(observed['result']['status'],'renewal-planned')
        self.assertFalse((self.base/'renewal.json').exists());self.assert_private_unchanged()

    def test_foreign_lock_and_request_stage_survive_refusal(self):
        admit=self.call(self.plan)['admission'];identifier=hashlib.sha256(runtime.encoded(admit)).hexdigest()
        for name in ['config.lock','revealfleet-instruction-hooks-'+identifier+'.stage']:
            path=self.target/'.git'/name;path.write_bytes(b'foreign custody')
            with self.subTest(name=name),self.assertRaises((runtime.Denied,self.helper.ContextDenied)):
                self.call(admit)
            self.assertEqual(path.read_bytes(),b'foreign custody');path.unlink()
        self.assertEqual(self.call(admit)['status'],'renewal-complete');self.assert_private_unchanged()



class CheckoutReplacementBoundary(unittest.TestCase):
    def test_replacement_preserves_gid_mode_and_does_not_cleanup_consumed_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);policy=root/'runtime.json';path=root/'checkouts/codex/test/renewal.json'
            path.parent.mkdir(parents=True);path.write_bytes(b'before');path.chmod(0o440)
            original=runtime.os.replace
            def replacement(source,destination):
                original(source,destination)
                Path(source).write_bytes(b'unrelated replacement staging occupant')
            with patch.object(runtime,'POLICY',policy),patch.object(runtime,'immutable',side_effect=Path),\
                 patch.object(runtime.os,'replace',side_effect=replacement),patch.object(runtime.os,'fchown') as chown:
                runtime.replace_published(path,b'after',hashlib.sha256(b'before').hexdigest())
            self.assertEqual(path.read_bytes(),b'after');self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o440)
            chown.assert_called_once_with(unittest.mock.ANY,os.getuid(),os.getgid())
            self.assertEqual([p.read_bytes() for p in path.parent.iterdir() if p!=path],[b'unrelated replacement staging occupant'])

    def test_directory_sync_fault_keeps_replaced_publication_and_exact_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);policy=root/'runtime.json';path=root/'checkouts/codex/test/renewal.json'
            path.parent.mkdir(parents=True);path.write_bytes(b'before');path.chmod(0o600)
            with patch.object(runtime,'POLICY',policy),patch.object(runtime,'immutable',side_effect=Path),\
                 patch.object(runtime.os,'fchown'),patch.object(runtime,'sync_directory',side_effect=OSError('directory sync')):
                with self.assertRaises(OSError):runtime.replace_published(path,b'after',hashlib.sha256(b'before').hexdigest())
            self.assertEqual(path.read_bytes(),b'after');self.assertEqual(list(path.parent.iterdir()),[path])
            with patch.object(runtime,'POLICY',policy),patch.object(runtime,'immutable',side_effect=Path):
                runtime.replace_published(path,b'after',hashlib.sha256(b'before').hexdigest())


class CheckoutReplacementAdversarial(unittest.TestCase):
    def test_replacement_temp_substitution_preserves_primary_and_cleanup_uncertainty(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);path=root/'checkouts/codex/test/renewal.json';path.parent.mkdir(parents=True)
            path.write_bytes(b'before');path.chmod(0o600)
            def substitute(source,destination):
                Path(source).unlink();Path(source).write_bytes(b'foreign staging occupant')
                raise OSError('primary replacement failure')
            with patch.object(runtime,'POLICY',root/'runtime.json'),patch.object(runtime,'immutable',side_effect=Path),\
                 patch.object(runtime.os,'fchown'),patch.object(runtime.os,'replace',side_effect=substitute):
                with self.assertRaises(runtime.WorkResourceError) as caught:
                    runtime.replace_published(path,b'after',hashlib.sha256(b'before').hexdigest())
            self.assertTrue(any('primary replacement failure' in str(error) for error in caught.exception.errors))
            self.assertEqual(path.read_bytes(),b'before')
            self.assertEqual([p.read_bytes() for p in path.parent.iterdir() if p!=path],[b'foreign staging occupant'])

    def test_checkout_group_reader_rejects_unscoped_root_paths_before_open(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            with patch.object(runtime,'INSTALL',root/'install'),patch.object(runtime,'immutable',side_effect=Path),\
                 patch.object(runtime.os,'open',side_effect=AssertionError('unscoped path opened')):
                with self.assertRaises(runtime.Denied):runtime.work_execution_read(root/'arbitrary.json',gid=10042,mode=0o440)

    def test_operator_argv_grammar_rejects_trailing_model_resume_and_prompt(self):
        with patch.object(runtime.os,'getuid',return_value=0),patch.object(runtime.os,'geteuid',return_value=0),\
             patch.object(runtime,'load',return_value=({'operatorUid':1000},Path('/accepted'))),\
             patch.dict(os.environ,{},clear=True),\
             patch.object(runtime,'entry_checkout',side_effect=AssertionError('trailing args reached admission')):
            for trailing in [['--model','model'],['resume','uuid'],['prompt'],['--search']]:
                with self.subTest(trailing=trailing),self.assertRaises(runtime.Denied):
                    runtime.enter('codex','revdev',['--review-admission','a'*64,*trailing])


class ReviewedTransportCallerMetadata(unittest.TestCase):
    """Model sudo's trusted metadata replacement; never invoke sudo/root."""
    @staticmethod
    def owners():
        import ast
        source=(ROOT/'bootstrap.sh').read_text()
        # The reviewed-command renderer moved out of bootstrap.sh into the
        # shared review output owner; read the constant from that owner.
        tree=ast.parse((ROOT/'shell/lib/runtime-review-output.py').read_text())
        transport=next(ast.literal_eval(node.value) for node in ast.walk(tree) if isinstance(node,ast.Assign)
            and any(isinstance(target,ast.Name) and target.id=='privileged_transport' for target in node.targets))
        start=source.index('def execute_verified(');end=source.index("\n\nif __name__ == '__main__':",start)
        namespace={'os':os,'sys':sys,'require':runtime.require}
        exec(compile(ast.parse(source[start:end]),'<maintained bootstrap execute_verified>','exec'),namespace)
        return transport,namespace['execute_verified']

    def test_legacy_env_scrub_reproduces_missing_authenticated_operator_metadata(self):
        probe='import os,sys; sys.exit(0 if os.environ.get("SUDO_UID")=="1000" else 7)'
        result=subprocess.run(['/usr/bin/env','-i','PATH=/usr/bin:/bin','LANG=C.UTF-8',
                               '/usr/bin/python3','-I','-c',probe],
                              env={**os.environ,'SUDO_UID':'1000'},capture_output=True)
        self.assertEqual(result.returncode,7)

    def test_after_sudo_wrapper_preserves_only_real_caller_and_exact_argv_stdin(self):
        transport,_=self.owners();body=b'#!/bin/bash\n# synthetic reviewed bootstrap bytes\n'
        stream=SimpleNamespace(buffer=io.BytesIO(body))
        args=['--agent-runtime-reviewed-stdin','/source','/manifest','a'*64,'b'*64,
              'checkout-review-provision','/request','c'*64]
        observed={}
        def relay(path,argv,environment):
            observed.update(path=path,argv=argv,environment=environment,stdin=sys.stdin.buffer.getvalue(),offset=sys.stdin.buffer.tell())
        # The foreign outer value is replaced by sudo's genuine caller field
        # before the fixed privileged wrapper starts. This is a synthetic model.
        outer={'SUDO_UID':'777','PRIVATE_SENTINEL':'not-forwarded','BASH_ENV':'foreign','PYTHONPATH':'foreign'}
        trusted_sudo={**outer,'SUDO_UID':'1000'}
        with patch.dict(os.environ,trusted_sudo,clear=True),patch.object(os,'getuid',return_value=0),\
             patch.object(os,'geteuid',return_value=0),patch.object(os,'execve',side_effect=relay),\
             patch.object(sys,'argv',['-c',*args]),patch.object(sys,'stdin',stream):
            exec(compile(transport,'<maintained after-sudo transport>','exec'),{})
        self.assertEqual(observed,{'path':'/usr/bin/bash',
            'argv':['/usr/bin/bash','--noprofile','--norc','-p','-s','--',*args],
            'environment':{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','SUDO_UID':'1000'},'stdin':body,'offset':0})

    def test_both_transport_boundaries_reject_malformed_or_nonroot_caller(self):
        transport,execute=self.owners()
        invalid=[None,'','0','00','01000','+1000','-1','1000 ','1000\n','1_000','١٠٠٠','１０００','4294967295','12345678901']
        for uid in invalid:
            environment={} if uid is None else {'SUDO_UID':uid}
            with self.subTest(uid=uid),patch.dict(os.environ,environment,clear=True),\
                 patch.object(os,'getuid',return_value=0),patch.object(os,'geteuid',return_value=0),\
                 patch.object(os,'execve',side_effect=AssertionError('untrusted metadata reached Bash')):
                with self.assertRaises(SystemExit):exec(compile(transport,'<maintained transport>','exec'),{})
                if uid is not None:
                    with patch.object(os,'chdir',side_effect=AssertionError('invalid metadata reached broker')):
                        with self.assertRaises(runtime.Denied):execute(b'raise AssertionError("broker executed")','/broker',[])
        for real,effective in [(1000,1000),(1000,0),(0,1000)]:
            with self.subTest(ids=(real,effective)),patch.dict(os.environ,{'SUDO_UID':'1000'},clear=True),\
                 patch.object(os,'getuid',return_value=real),patch.object(os,'geteuid',return_value=effective),\
                 patch.object(os,'execve',side_effect=AssertionError('nonroot reached Bash')):
                with self.assertRaises(SystemExit):exec(compile(transport,'<maintained transport>','exec'),{})
                with self.assertRaises(runtime.Denied):execute(b'raise AssertionError("broker executed")','/broker',[])

    def test_intake_scrub_preserves_valid_optional_caller_and_service_absence(self):
        _,execute=self.owners()
        for uid in [None,'1','1000','4294967294']:
            environment={'PRIVATE_SENTINEL':'not-forwarded'}
            if uid is not None:environment['SUDO_UID']=uid
            with self.subTest(uid=uid),patch.dict(os.environ,environment,clear=True),\
                 patch.object(os,'getuid',return_value=0),patch.object(os,'geteuid',return_value=0),\
                 patch.object(os,'chdir') as chdir,patch.object(sys,'argv',['synthetic']):
                result=execute(b'import os\ncaptured=dict(os.environ)\n','/broker',['operation'])
                expected={'PATH':'/usr/local/bin:/usr/bin:/bin','HOME':'/root','LANG':'C.UTF-8'}
                if uid is not None:expected['SUDO_UID']=uid
                self.assertEqual(result['captured'],expected);chdir.assert_called_once_with('/')

    def test_renderer_places_constant_capture_after_sudo_without_outer_uid_expansion(self):
        import shlex
        transport,_=self.owners()
        # Review-only operations now return a native capture binding; only the
        # exact-request replay (prepare, result "-") renders the sudo transport.
        # Use a synthetic registered-lifecycle request bound to the given digests.
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        request={'schema':2,'mode':'registered-lifecycle-code','direction':'forward',
            'engineSourceSha256':'a'*64,'policySha256':'e'*64,'operatorUid':1000,'operatorGid':1000,
            'operatorHome':'/synthetic/home','transitionNonce':'0'*64,'slot':'work-services',
            'before':{},'after':{},'rollbackOf':None,'helperBefore':{},'helperAfter':{}}
        raw=(json.dumps(request,sort_keys=True,indent=2)+'\n').encode()
        request_path=Path(temporary.name)/'request.json';request_path.write_bytes(raw)
        result=subprocess.run(['bash',str(ROOT/'bootstrap.sh'),'--agent-runtime-reviewed-command',
            '/synthetic/source','/synthetic/manifest','a'*64,'b'*64,'c'*64,'d'*64,'e'*64,
            '-','prepare',str(request_path),hashlib.sha256(raw).hexdigest()],capture_output=True,text=True)
        self.assertEqual(result.returncode,0,result.stderr)
        tokens=shlex.split(result.stdout);start=tokens.index('/usr/bin/sudo')
        self.assertEqual(tokens[start:start+5],['/usr/bin/sudo','-n','/usr/bin/python3','-I','-c'])
        self.assertEqual(tokens[start+5],transport)
        self.assertNotIn('${SUDO_UID',result.stdout);self.assertNotIn('SUDO_UID=',result.stdout)
        syntax=subprocess.run(['bash','-n'],input=result.stdout,capture_output=True,text=True)
        self.assertEqual(syntax.returncode,0,syntax.stderr)
        self.assertLessEqual((ROOT/'bootstrap.sh').stat().st_size,131072)


class CheckoutBlobBatch(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def fixture(self, values):
        entries = []; capture = {}; wire = bytearray()
        for name, mode, value in values:
            oid = hashlib.sha1(b'blob ' + str(len(value)).encode() + b'\0' + value).hexdigest()
            entries.append((name, mode, oid))
            capture[name] = {'mode': mode, 'oid': oid, 'size': len(value),
                             'sha256': hashlib.sha256(value).hexdigest()}
            wire.extend((oid + ' blob ' + str(len(value)) + '\n').encode() + value + b'\n')
        return entries, capture, bytes(wire)

    def test_real_git_handles_many_files_duplicates_modes_binary_and_empty(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'GIT_CONFIG_NOSYSTEM': '1',
                   'GIT_CONFIG_GLOBAL': '/dev/null'}
            runtime.owner_export_git(root, ['init', '--template='], env)
            values = [('empty', '100644', b''), ('link', '120000', b'../outside'),
                      ('executable', '100755', b'\0binary\n\xff')]
            values.extend(('file-' + str(i), '100644', b'same blob') for i in range(1200))
            entries, capture, _ = self.fixture(values)
            for value in {value for _, _, value in values}:
                runtime.owner_export_git(root, ['hash-object', '-w', '--stdin', '--no-filters'], env, payload=value)
            with patch.object(runtime, 'owner_export_git', wraps=runtime.owner_export_git) as git:
                actual = list(runtime.owner_checkout_blobs(root, entries, capture, env))
            self.assertEqual(actual, values)
            self.assertEqual(git.call_count, 1)
            self.assertEqual(git.call_args.args[1], ['cat-file', '--batch'])
            self.assertLessEqual(git.call_args.kwargs['file_limit'],
                                 runtime.OWNER_EXPORT_SCAN_LIMIT + 30000 * 128)

    def test_batch_corruption_is_rejected_without_trusting_headers(self):
        entries, capture, wire = self.fixture([('a', '100644', b'abc'), ('b', '100755', b'def')])
        first_header = wire.index(b'\n') + 1
        mutations = {'missing': wire.replace(b' blob 3\n', b' missing\n', 1),
                     'wrong-type': wire.replace(b' blob 3\n', b' tree 3\n', 1),
                     'size': wire.replace(b' blob 3\n', b' blob 999999999999\n', 1),
                     'oid': b'0' * 40 + wire[40:], 'truncated': wire[:-2],
                     'trailing': wire + b'x', 'content': wire[:first_header] + b'xyz' + wire[first_header + 3:],
                     'separator': wire[:first_header + 3] + b'!' + wire[first_header + 4:],
                     'reordered': wire[len(wire)//2:] + wire[:len(wire)//2]}
        for name, damaged in mutations.items():
            with self.subTest(name=name):
                def git(*args, **kwargs): os.write(kwargs['output_fd'], damaged)
                with patch.object(runtime, 'owner_export_git', side_effect=git):
                    with self.assertRaises(runtime.Denied):
                        list(runtime.owner_checkout_blobs(self.root/'checkout', entries, capture, {}))

    def test_declared_bounds_deny_before_git_and_empty_tree_needs_no_child(self):
        entries, capture, _ = self.fixture([('a', '100644', b'abc')])
        for size in [-1, True, runtime.OWNER_EXPORT_LIMIT + 1]:
            bad = copy.deepcopy(capture); bad['a']['size'] = size
            with self.subTest(size=size), patch.object(runtime, 'owner_export_git') as git:
                with self.assertRaises(runtime.Denied): list(runtime.owner_checkout_blobs(self.root/'checkout', entries, bad, {}))
                git.assert_not_called()
        with patch.object(runtime, 'OWNER_EXPORT_SCAN_LIMIT', 2), patch.object(runtime, 'owner_export_git') as git:
            with self.assertRaises(runtime.Denied): list(runtime.owner_checkout_blobs(self.root/'checkout', entries, capture, {}))
            git.assert_not_called()
        with patch.object(runtime, 'owner_export_git') as git:
            self.assertEqual(list(runtime.owner_checkout_blobs(self.root/'checkout', [], {}, {})), [])
            git.assert_not_called()

    def test_shared_git_timeout_owns_kill_and_reap_without_fallback(self):
        entries, capture, _ = self.fixture([('a', '100644', b'abc')])
        process = SimpleNamespace(pid=12345, returncode=None)
        waits = [subprocess.TimeoutExpired(['private-argument'], 150), 0]
        def wait(**kwargs):
            result = waits.pop(0)
            if isinstance(result, Exception): raise result
            process.returncode = result; return result
        process.wait = wait
        with patch.object(runtime.subprocess, 'Popen', return_value=process) as popen, \
                patch.object(runtime.os, 'killpg') as kill:
            with self.assertRaises(subprocess.TimeoutExpired):
                list(runtime.owner_checkout_blobs(self.root/'checkout', entries, capture, {}))
            self.assertEqual(popen.call_count, 1)
            kill.assert_called_once_with(12345, runtime.signal.SIGKILL)
            self.assertFalse(waits)

    def test_reconstruction_keeps_staged_working_and_untracked_states(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); source = root/'source'; source.mkdir(mode=0o700)
            target = root/'target'; target.mkdir(mode=0o700); inputs = root/'inputs'; inputs.mkdir(mode=0o700)
            env = {'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8', 'GIT_CONFIG_NOSYSTEM': '1',
                   'GIT_CONFIG_GLOBAL': '/dev/null'}
            def git(path, *args, **kwargs): return runtime.owner_export_git(path, list(args), env, **kwargs)
            git(source, 'init', '--template=')
            (source/'tracked').write_bytes(b'base\n'); (source/'deleted').write_bytes(b'delete\n')
            (source/'link').symlink_to('tracked'); (source/'empty').write_bytes(b'')
            git(source, 'add', '.')
            git(source, '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture', '--no-verify')
            commit = git(source, 'rev-parse', 'HEAD').decode().strip()
            head_tree = git(source, 'rev-parse', 'HEAD^{tree}').decode().strip()
            (source/'tracked').write_bytes(b'staged\n'); os.chmod(source/'tracked', 0o755)
            git(source, 'add', 'tracked'); staged_tree = git(source, 'write-tree').decode().strip()
            staged_patch = git(source, 'diff', '--cached', '--binary', '--no-ext-diff', '--no-textconv', 'HEAD')
            (source/'tracked').write_bytes(b'working\0\xff\n'); (source/'deleted').unlink()
            work_patch = git(source, 'diff', '--binary', '--no-ext-diff', '--no-textconv')
            index = {}
            for item in git(source, 'ls-files', '--stage', '-z').split(b'\0'):
                if not item: continue
                header, name = item.split(b'\t', 1); mode, oid, stage = header.decode().split()
                index[name.decode()] = {'mode': mode, 'oid': oid}
            (source/'notes').write_bytes(b'new file\n')
            fd = runtime.review_open_directory(source, os.getuid())
            try:
                capture = {name: runtime.review_read_entry(fd, name, runtime.OWNER_EXPORT_LIMIT,
                                                          links=name in index) for name in [*index, 'notes']}
            finally: os.close(fd)
            notes = capture['notes']
            untracked = {'notes': {**{k: notes[k] for k in ('mode', 'oid', 'size', 'sha256')},
                                   'contentBase64': base64.b64encode(notes['data']).decode()}}
            # Build the expected working tree without altering the staged index.
            working_env = {**env, 'GIT_INDEX_FILE': str(root/'working.index')}
            runtime.owner_export_git(source, ['read-tree', staged_tree], working_env)
            runtime.owner_export_git(source, ['apply', '--cached', '--binary', '-'], working_env, payload=work_patch)
            working_tree = runtime.owner_export_git(source, ['write-tree'], working_env).decode().strip()
            bundle = root/'source.bundle'; git(source, 'bundle', 'create', str(bundle), '--all')
            git(target, 'init', '--template='); git(target, 'bundle', 'unbundle', str(bundle))
            request = {'schema': 1, 'repository': 'RevealUIStudio/revealui', 'sourceRef': 'refs/heads/fixture',
                       'expectedCommit': commit, 'untracked': ['notes']}
            payloads = {'staged.patch': staged_patch, 'worktree.patch': work_patch, 'untracked.json': runtime.encoded(untracked)}
            record = {'schema': 1, 'request': request, 'capture': {'index': index, 'entries': {
                name: None if value is None else {k: v for k, v in value.items() if k != 'data'}
                for name, value in capture.items()}, 'untracked': ['notes']},
                'headTree': head_tree, 'stagedTree': staged_tree, 'workingTree': working_tree,
                'artifactSha256': {name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()}}
            raw = runtime.encoded(record); (inputs/'provenance.json').write_bytes(raw)
            for name, data in payloads.items(): (inputs/name).write_bytes(data)
            with patch.object(runtime, 'owner_export_git', wraps=runtime.owner_export_git) as calls:
                runtime.owner_checkout_reconstruct(target, inputs, hashlib.sha256(raw).hexdigest(),
                                                  request['repository'], request['sourceRef'], commit, env)
            self.assertEqual(sum(call.args[1] == ['cat-file', '--batch'] for call in calls.call_args_list), 1)
            self.assertEqual(git(target, 'write-tree').decode().strip(), staged_tree)
            for name in capture:
                if capture[name] is None: self.assertFalse((target/name).exists()); continue
                if name == 'link': self.assertEqual(os.readlink(target/name), 'tracked')
                else: self.assertEqual((target/name).read_bytes(), capture[name]['data'])
            self.assertEqual(stat.S_IMODE((target/'tracked').stat().st_mode), 0o755)

    def test_failure_diagnostics_expose_only_closed_metadata(self):
        secret = 'PRIVATE_ARGUMENT_CONTENT_ENV_AND_PATH'
        examples = [(subprocess.TimeoutExpired([secret], 180, output=secret, stderr=secret), 'timeout'),
                    (PermissionError(13, secret, secret), 'os-error'),
                    (subprocess.SubprocessError(secret), 'subprocess-error'),
                    (ValueError(secret), 'invalid-data'), (KeyError(secret), 'invalid-data')]
        for error, kind in examples:
            with self.subTest(kind=kind):
                diagnostic = runtime.runtime_failure(error)
                self.assertIn('kind=' + kind, diagnostic)
                self.assertNotIn(secret, diagnostic)
                self.assertIn('owner=main:0', diagnostic)
        self.assertIn('errno=EACCES', runtime.runtime_failure(examples[1][0]))
        result = subprocess.run([sys.executable, '-I', str(ROOT/'shell/lib/agent-runtime.py'),
                                 'prepare-plan', secret, 'a', 'b', 'c', 'd', 'e'], capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('kind=invalid-data owner=main:', result.stderr)
        self.assertNotIn(secret, result.stdout + result.stderr)

    def test_private_child_failures_name_phase_and_never_complete_admission(self):
        secret = 'PRIVATE_CHILD_OUTPUT_OR_ARGUMENT'
        cases = [(subprocess.TimeoutExpired([secret], 180, output=secret, stderr=secret), 'kind=timeout'),
                 (PermissionError(13, secret, secret), 'kind=os-error'),
                 (subprocess.SubprocessError(secret), 'kind=subprocess-error'),
                 (SimpleNamespace(returncode=7, stdout=secret, stderr=secret), 'returncode=7')]
        for phase in ['validate', 'fresh', 'resume']:
            for failure, marker in cases:
                with self.subTest(phase=phase, marker=marker), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory); bundle = root/'bundle'; bundle.write_bytes(b'fixture')
                    request = {'schema': 1, 'role': 'codex', 'bundlePath': str(bundle),
                               'bundleSha256': hashlib.sha256(bundle.read_bytes()).hexdigest(),
                               'expectedCommit': 'a'*40}
                    request_path = root/'request'; request_path.write_bytes(runtime.encoded(request))
                    policy = {'agents': {'codex': {'uid': 19012}}, 'sourceSha256': 'b'*64}
                    record = root/'checkouts/codex.json'
                    pending = {'request': request, 'sourceSha256': policy['sourceSha256'], 'state': 'pending'}
                    if phase == 'resume':
                        record.parent.mkdir(); record.write_bytes(runtime.encoded(pending))
                    (root/'provision.lock').write_bytes(b'')
                    results = ([SimpleNamespace(returncode=0, stdout='validated')] if phase == 'fresh' else []) + [failure]
                    def run(*args, **kwargs):
                        self.assertEqual(kwargs['timeout'], 180)
                        value = results.pop(0)
                        if isinstance(value, Exception): raise value
                        return value
                    with patch.dict(os.environ, {}, clear=True), \
                            patch.object(runtime.os, 'getuid', return_value=0), \
                            patch.object(runtime.os, 'geteuid', return_value=0), \
                            patch.object(runtime, 'POLICY', root/'runtime.json'), \
                            patch.object(runtime, 'immutable', side_effect=Path), \
                            patch.object(runtime, 'review_runtime', return_value=(policy, ROOT)), \
                            patch.object(runtime, 'checkout_request', return_value=root/'private-target'), \
                            patch.object(runtime, 'environment', return_value={}), \
                            patch.object(runtime, 'home', return_value=root), \
                            patch.object(runtime, 'ensure_dir', side_effect=lambda path, **kw: path.mkdir(exist_ok=True)), \
                            patch.object(runtime, 'publish', side_effect=lambda path, data, mode: path.write_bytes(data)), \
                            patch.object(runtime, 'review_child_command', return_value=['synthetic']), \
                            patch.object(runtime.subprocess, 'run', side_effect=run), \
                            patch.object(runtime, 'checkout_visible_receipt') as visible:
                        with self.assertRaises(runtime.Denied) as denied: runtime.checkout_provision(request_path)
                    diagnostic = str(denied.exception)
                    self.assertIn('phase=' + ('checkout-' if isinstance(failure, Exception) else '') + phase, diagnostic)
                    self.assertIn(marker, diagnostic); self.assertNotIn(secret, diagnostic)
                    self.assertIn('descendantRetirement=unverified', diagnostic)
                    self.assertFalse(results); visible.assert_not_called()
                    if record.exists(): self.assertEqual(json.loads(record.read_bytes()), pending)
                    self.assertFalse((root/'private-target').exists())


if __name__ == '__main__':
    unittest.main()
