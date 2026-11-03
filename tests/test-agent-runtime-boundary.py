"""Unprivileged rejection tests; native positive proof has a separate fixture."""
import importlib.util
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
                    'agents':{role:{'uid':19011+i, 'executable':'/usr/bin/true',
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
            (root / 'alias').symlink_to('/usr/bin/true')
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


class ReviewedToolTests(unittest.TestCase):
    def setUp(self):
        import contextlib
        from types import SimpleNamespace
        self.stack = contextlib.ExitStack()
        self.temp = tempfile.TemporaryDirectory(); self.stack.callback(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.tools = {name: self.root / name for name in ('revvault', 'node')}
        for path in self.tools.values():
            path.write_bytes(Path('/usr/bin/true').read_bytes()); path.chmod(0o755)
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
        for key, value in [('path', '/usr/bin/true'), ('sha256', '0' * 64), ('sha256', True)]:
            policy = copy.deepcopy(self.policy); policy['tools']['node'][key] = value; variants.append(policy)
        policy = copy.deepcopy(self.policy); policy['tools']['other'] = policy['tools'].pop('node'); variants.append(policy)
        for policy in variants:
            with self.subTest(policy=policy), self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(policy, 'node')
        with self.assertRaises(runtime.Denied): runtime.open_reviewed_tool(self.policy, 'sh')

    def test_full_policy_validation_checks_both_tools_and_preserves_vendor_validation(self):
        full = {**self.policy, 'operatorUid': 1000, 'operatorHome': str(self.root), 'sourceSha256': 'a' * 64,
                'agents': {role: {'uid': 19011 + offset, 'executable': '/usr/bin/true',
                                   'artifactRoot': '/usr/bin', 'artifactSha256': 'b' * 64}
                           for offset, role in enumerate(runtime.ROLES)}}
        with patch.object(runtime.pwd, 'getpwuid', return_value=SimpleNamespace(pw_dir=str(self.root), pw_uid=1000)), \
             patch.object(runtime, 'private_dir'), patch.object(runtime, 'artifact_digest', return_value='b' * 64) as vendor:
            runtime.validate_input(full)
            self.assertEqual(vendor.call_count, 3)
            with self.tools['revvault'].open('ab') as stream: stream.write(b'changed')
            with self.assertRaises(runtime.Denied): runtime.validate_input(full)

    def test_policy4_busctl_uses_same_held_elf_custody_without_expanding_legacy(self):
        path=self.root/'busctl';path.write_bytes(Path('/usr/bin/true').read_bytes());path.chmod(0o755)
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
        with patch.object(runtime,'immutable',return_value=Path('/usr/bin/true')), \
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
            with self.subTest(raw=raw[:40]),patch.object(runtime,'immutable',return_value=Path('/usr/bin/true')), \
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


if __name__ == '__main__':
    unittest.main()
