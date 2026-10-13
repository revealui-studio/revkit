"""Unprivileged rejection tests; native positive proof has a separate fixture."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tarfile
import io
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('agent_runtime', ROOT / 'shell/lib/agent-runtime.py')
runtime = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runtime)


class RuntimeBoundary(unittest.TestCase):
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


if __name__ == '__main__':
    unittest.main()
