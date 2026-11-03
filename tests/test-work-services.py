import importlib.util
from pathlib import Path
import unittest

path = Path(__file__).resolve().parents[1] / "shell/bin/work-services.py"
spec = importlib.util.spec_from_file_location("work_services", path)
manager = importlib.util.module_from_spec(spec)
spec.loader.exec_module(manager)

PROJECTS = [
    {"root": "/projects/demo", "container": "demo"},
    {"root": "/projects/fleet", "container": "fleet"},
]

class LifecycleTests(unittest.TestCase):
    def test_starts_only_the_matching_project(self):
        starts, stops, _ = manager.plan(
            PROJECTS, [{"workdir": "/projects/fleet/app"}],
            set(), False, 1000, {}
        )
        self.assertEqual(starts, ["fleet"])
        self.assertEqual(stops, [])

    def test_waits_five_minutes_and_stops_both_idle_databases(self):
        _, stops, _ = manager.plan(
            PROJECTS, [], {"demo", "fleet"}, False, 299,
            {"demo": 0, "fleet": 0}
        )
        self.assertEqual(stops, [])
        _, stops, _ = manager.plan(
            PROJECTS, [], {"demo", "fleet"}, False, 300,
            {"demo": 0, "fleet": 0}
        )
        self.assertEqual(stops, ["demo", "fleet"])

    def test_other_work_blocks_shutdown_and_resets_idle(self):
        _, stops, seen = manager.plan(
            PROJECTS, [], {"demo", "fleet"}, True, 1000,
            {"demo": 0, "fleet": 0}
        )
        self.assertEqual(stops, [])
        self.assertEqual(seen, {"demo": 1000, "fleet": 1000})

    def test_last_session_keeps_its_database_running(self):
        _, stops, _ = manager.plan(
            PROJECTS, [{"workdir": "/projects/fleet"}],
            {"demo", "fleet"}, False, 1000,
            {"demo": 0, "fleet": 0}
        )
        self.assertEqual(stops, ["demo"])

    def test_similar_directory_name_does_not_match(self):
        self.assertFalse(manager.contains("/projects/fleet", "/projects/fleet-other"))

    def test_real_process_birth_is_available(self):
        self.assertIsNotNone(manager.birth(__import__("os").getpid()))

    def test_same_pid_and_start_time_from_another_boot_do_not_match(self):
        import os
        from unittest.mock import patch
        stat = Path(f"/proc/{os.getpid()}/stat").read_text()
        identities = []
        for boot in ("previous-boot", "current-boot"):
            def read(path, boot=boot):
                return boot if str(path) == "/proc/sys/kernel/random/boot_id" else stat
            with patch.object(Path, "read_text", read):
                identities.append(manager.birth(os.getpid()))
        self.assertNotEqual(*identities)

    def test_legacy_lease_without_boot_identity_is_not_adopted(self):
        import json
        import os
        import tempfile
        from unittest.mock import patch
        pid = os.getpid()
        start = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[19]
        with tempfile.TemporaryDirectory() as directory:
            lease = Path(directory) / "lease-legacy.json"
            lease.write_text(json.dumps({"pid": pid, "birth": start, "workdir": "/projects/fleet"}))
            with patch.object(manager, "STATE", Path(directory)):
                self.assertEqual(manager.live_leases(), [])
            self.assertFalse(lease.exists())


class OwnershipTests(unittest.TestCase):
    def test_cold_start_rejects_foreign_container_before_start(self):
        import json
        import tempfile
        from unittest.mock import patch
        project = {
            "root": "/projects/fleet", "container": "fleet",
            "compose_project": "expected"
        }
        foreign = [{"Config": {"Labels": {
            "com.docker.compose.project": "foreign",
            "com.docker.compose.service": "postgres"
        }}}]
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(manager, "STATE", Path(directory)), \
                 patch.object(manager, "live_leases", return_value=[
                     {"workdir": "/projects/fleet"}
                 ]), \
                 patch.object(manager, "docker_active", return_value=False), \
                 patch.object(manager, "run", return_value=json.dumps(foreign)) as run:
                with self.assertRaisesRegex(RuntimeError, "ownership changed"):
                    manager.tick([project])
                self.assertEqual(
                    run.call_args_list[0].args[0],
                    ["docker", "inspect", "fleet"]
                )
                self.assertEqual(run.call_count, 1)

class ActiveDockerStartupTests(unittest.TestCase):
    def test_absent_unrelated_container_does_not_block_requested_start(self):
        import json
        import subprocess
        import tempfile
        from unittest.mock import patch
        projects = [
            {"root": "/projects/demo", "container": "demo", "compose_project": "demo"},
            {"root": "/projects/fleet", "container": "fleet", "compose_project": "fleet"},
        ]
        running = set()
        calls = []
        def docker(args, timeout=15):
            calls.append(args)
            if args[1] == "ps":
                return "fleet\n" if "--all" in args else "\n".join(running)
            if args[1] == "inspect":
                if args[2] == "demo":
                    raise subprocess.CalledProcessError(1, args)
                return json.dumps([{"Id": "fleet", "Config": {"Labels": {
                    "com.docker.compose.project": "fleet",
                    "com.docker.compose.service": "postgres",
                }}}])
            if args[1] == "start":
                running.add(args[2])
                return ""
            raise AssertionError(args)
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(manager, "STATE", Path(directory)), \
                 patch.object(manager, "live_leases", return_value=[{"workdir": "/projects/fleet"}]), \
                 patch.object(manager, "docker_active", return_value=True), \
                 patch.object(manager, "clients_busy", return_value=False), \
                 patch.object(manager, "database_clients_busy", return_value=False) as clients, \
                 patch.object(manager, "run", side_effect=docker):
                manager.tick(projects)
                self.assertEqual(clients.call_args.args[0], [projects[1]])
        self.assertEqual(running, {"fleet"})
        self.assertFalse(any(args[1:] == ["inspect", "demo"] for args in calls))


class InventorySafetyTests(unittest.TestCase):
    def test_existing_unrelated_container_still_requires_ownership(self):
        import json
        from unittest.mock import patch
        project = {"root": "/projects/demo", "container": "demo", "compose_project": "demo"}
        def docker(args, timeout=15):
            if args[1] == "ps": return "demo\n"
            return json.dumps([{"Id": "fleet", "Config": {"Labels": {
                "com.docker.compose.project": "foreign",
                "com.docker.compose.service": "postgres",
            }}}])
        with patch.object(manager, "run", side_effect=docker):
            with self.assertRaisesRegex(RuntimeError, "ownership changed"):
                manager.snapshot([project])

    def test_incomplete_inventory_does_not_authorize_start_or_cleanup(self):
        import subprocess
        from unittest.mock import patch
        with patch.object(manager, "run", side_effect=["", subprocess.CalledProcessError(1, ["docker", "ps", "--all"])]):
            with self.assertRaises(subprocess.CalledProcessError):
                manager.snapshot([])

    def test_missing_requested_database_still_fails_before_start(self):
        import subprocess
        import tempfile
        from unittest.mock import patch
        project = {"root": "/projects/fleet", "container": "fleet", "compose_project": "fleet"}
        calls = []
        def docker(args, timeout=15):
            calls.append(args)
            if args[1] == "ps": return ""
            raise subprocess.CalledProcessError(1, args)
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(manager, "STATE", Path(directory)), \
                 patch.object(manager, "live_leases", return_value=[{"workdir": "/projects/fleet"}]), \
                 patch.object(manager, "docker_active", return_value=True), \
                 patch.object(manager, "clients_busy", return_value=False), \
                 patch.object(manager, "database_clients_busy", return_value=False), \
                 patch.object(manager, "run", side_effect=docker):
                with self.assertRaises(subprocess.CalledProcessError):
                    manager.tick([project])
        self.assertFalse(any(args[1] in ("start", "stop") for args in calls))

    def test_foreign_running_container_still_blocks_cleanup(self):
        from unittest.mock import patch
        with patch.object(manager, "run", side_effect=["unrelated-work\n", "unrelated-work\n"]):
            running, foreign, available = manager.snapshot([])
        self.assertEqual(running, {"unrelated-work"})
        self.assertTrue(foreign)
        self.assertEqual(available, [])


class RegisteredAdmissionTests(unittest.TestCase):
    def setUp(self):
        import contextlib, tempfile, os, json, hashlib
        from unittest.mock import patch
        self.stack = contextlib.ExitStack()
        self.temp = tempfile.TemporaryDirectory(); self.stack.callback(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.stack.enter_context(patch.object(manager, 'STATE', self.state))
        self.generation = '11111111-1111-4111-8111-111111111111'
        self.project = {'root': '/registered/revealfleet', 'container': 'postgres', 'compose_project': 'postgres'}
        identifier = 'a' * 64
        self.grant = {'admissionId': identifier, 'sessionId': 'revealfleet-work-' + identifier,
            'pid': os.getpid(), 'processBirth': manager.birth(os.getpid()), 'workDir': '/private/codex/revealui',
            'service': {**self.project, 'containerId': 'b' * 64}, 'expiresAt': 9999999999,
            'database': {'environment': 'nonproduction', 'name': 'revealfleet_test_fixture',
              'ownerRole': 'revealfleet_test_owner', 'runtimeRole': 'revealfleet_test_runtime', 'operations': ['migration']}}
        self.lease = manager.admitted_lease(self.grant, self.generation)
        self.path = self.state / ('lease-' + hashlib.sha256(self.grant['sessionId'].encode()).hexdigest() + '.json')
        self.path.write_text(json.dumps(self.lease)); self.path.chmod(0o600)
        self.verify = self.stack.enter_context(patch.object(manager, 'registered_admission', return_value=self.grant))
        self.inspect = self.stack.enter_context(patch.object(manager, 'inspect_owned', return_value={
            'Id': 'b' * 64, 'Config': {'Env': []}}))
        self.facts = {'major': 18, 'existingTarget': False, 'existingRoles': False, 'otherPublicConnect': False}
        self.run = self.stack.enter_context(patch.object(manager, 'run', side_effect=lambda *a, **kw: json.dumps(self.facts)))

    def tearDown(self): self.stack.close()

    def test_explicit_mapping_selects_service_without_inspecting_private_checkout(self):
        self.assertTrue(manager.wants(self.project, self.lease))
        self.assertFalse(manager.contains(self.project['root'], self.lease['workdir']))
        manager.validate_registered_projects([self.project], [self.lease])
        with self.assertRaises(RuntimeError): manager.validate_registered_projects([], [self.lease])
        self.assertEqual(manager.live_leases(), [self.lease])

    def test_changed_admission_in_live_lease_withholds_cleanup(self):
        import json
        changed = {**self.lease, 'containerId': 'c' * 64}
        self.path.write_text(json.dumps(changed))
        with self.assertRaises(RuntimeError): manager.live_leases()
        self.assertTrue(self.path.exists())

    def test_preflight_has_no_create_drop_or_credential_delivery(self):
        result = manager.database_preflight(self.grant, self.generation, [self.project])
        self.assertEqual(result['status'], 'preflight')
        self.assertFalse(result['databaseObjectsCreated'])
        command = self.run.call_args.args[0]
        self.assertEqual(command[:3], ['docker', 'exec', '-i'])
        self.assertIn('b' * 64, command)
        self.assertIn('PGPASSFILE=/dev/null', command)
        self.assertIn('PGHOSTADDR', command)
        query = self.run.call_args.kwargs['input']
        self.assertTrue(query.startswith('SELECT'))
        self.assertNotIn('CREATE ', query); self.assertNotIn('DROP ', query)
        self.assertNotIn('PASSWORD', query)
        self.assertGreaterEqual(self.verify.call_count, 3)

    def test_public_connect_or_existing_objects_fail_closed(self):
        for field, value in [('otherPublicConnect', True), ('existingTarget', True), ('existingRoles', True), ('major', 17)]:
            with self.subTest(field=field):
                old = self.facts[field]; self.facts[field] = value
                with self.assertRaises(RuntimeError): manager.database_preflight(self.grant, self.generation, [self.project])
                self.facts[field] = old
        self.assertTrue(self.path.exists())

    def test_no_database_grant_is_not_inferred_from_registered_service(self):
        with self.assertRaises(RuntimeError):
            manager.database_preflight({**self.grant, 'database': None}, self.generation, [self.project])
        self.inspect.assert_not_called(); self.run.assert_not_called()

    def test_wrong_registered_generation_refuses_before_docker(self):
        with self.assertRaises(RuntimeError): manager.database_preflight(self.grant, '22222222-2222-4222-8222-222222222222', [self.project])
        self.inspect.assert_not_called(); self.run.assert_not_called()

    def test_container_replacement_refuses_before_psql(self):
        self.inspect.return_value['Id'] = 'c' * 64
        with self.assertRaises(RuntimeError): manager.database_preflight(self.grant, self.generation, [self.project])
        self.run.assert_not_called()

    def test_revocation_or_generation_change_during_inspection_blocks_psql(self):
        import json
        def replacement(project):
            self.path.write_text(json.dumps({**self.lease, 'generation': 'changed'}))
            return {'Id': 'b' * 64, 'Config': {'Env': []}}
        self.inspect.side_effect = replacement
        with self.assertRaises(RuntimeError): manager.database_preflight(self.grant, self.generation, [self.project])
        self.run.assert_not_called()

    def test_revoked_live_registration_never_starts_or_cleans_up(self):
        self.verify.side_effect = RuntimeError('revoked')
        with self.assertRaises(RuntimeError): manager.tick([self.project])
        self.run.assert_not_called()
        self.assertTrue(self.path.exists())


    def test_status_checks_exact_service_without_start_or_database_admission(self):
        self.inspect.return_value['State'] = {'Running': True}
        result = manager.service_status(self.grant, self.generation, [self.project])
        self.assertTrue(result['serviceReady'])
        self.assertFalse(result['databaseAdmitted'])
        self.assertEqual(result['containerId'], 'b' * 64)
        command = self.run.call_args.args[0]
        self.assertIn('pg_isready', command)
        self.assertIn('b' * 64, command)
        self.assertIn('PGPASSFILE=/dev/null', command)
        self.assertEqual(self.run.call_count, 1)
        self.assertGreaterEqual(self.verify.call_count, 4)
        self.assertTrue(self.path.exists())

    def test_status_unready_states_do_not_start_or_probe_service(self):
        for state in [{'Running': False}, {'Running': True, 'Paused': True},
                      {'Running': True, 'Restarting': True},
                      {'Running': True, 'Health': {'Status': 'starting'}},
                      {'Running': True, 'Health': {'Status': 'unhealthy'}}]:
            with self.subTest(state=state):
                self.inspect.return_value['State'] = state
                self.assertFalse(manager.service_status(self.grant, self.generation, [self.project])['serviceReady'])
        self.run.assert_not_called()

    def test_status_probe_refusal_is_unready_but_command_errors_are_not_suppressed(self):
        import subprocess
        self.inspect.return_value['State'] = {'Running': True}
        for code in [1, 2]:
            self.run.side_effect = subprocess.CalledProcessError(code, ['pg_isready'])
            self.assertFalse(manager.service_status(self.grant, self.generation, [self.project])['serviceReady'])
        self.run.side_effect = subprocess.CalledProcessError(3, ['pg_isready'])
        with self.assertRaises(subprocess.CalledProcessError):
            manager.service_status(self.grant, self.generation, [self.project])

    def test_status_replaced_container_and_wrong_generation_refuse_before_probe(self):
        with self.assertRaises(RuntimeError):
            manager.service_status(self.grant, '22222222-2222-4222-8222-222222222222', [self.project])
        self.inspect.assert_not_called()
        self.inspect.return_value.update({'Id': 'c' * 64, 'State': {'Running': True}})
        with self.assertRaises(RuntimeError): manager.service_status(self.grant, self.generation, [self.project])
        self.run.assert_not_called()

    def test_status_revocation_during_probe_withholds_ready_result(self):
        import json
        self.inspect.return_value['State'] = {'Running': True}
        def revoke(*args, **kwargs):
            self.path.write_text(json.dumps({**self.lease, 'generation': 'changed'}))
            return ''
        self.run.side_effect = revoke
        with self.assertRaises(RuntimeError): manager.service_status(self.grant, self.generation, [self.project])
        self.assertTrue(self.path.exists())

    def test_status_revocation_during_inspection_blocks_probe(self):
        import json
        def revoke(project):
            self.path.write_text(json.dumps({**self.lease, 'generation': 'changed'}))
            return {'Id': 'b' * 64, 'Config': {'Env': []}, 'State': {'Running': True}}
        self.inspect.side_effect = revoke
        with self.assertRaises(RuntimeError): manager.service_status(self.grant, self.generation, [self.project])
        self.run.assert_not_called()

    def test_both_postgres_clients_clear_container_hostaddr_before_fixed_socket(self):
        self.inspect.return_value['State'] = {'Running': True}
        manager.service_status(self.grant, self.generation, [self.project])
        probe = self.run.call_args.args[0]
        manager.database_preflight(self.grant, self.generation, [self.project])
        catalog = self.run.call_args.args[0]
        for command in [probe, catalog]:
            envs = [command[i + 1] for i, value in enumerate(command) if value == '--env']
            self.assertIn('PGHOSTADDR', envs)
            self.assertIn('PGSERVICEFILE=/dev/null', envs)
            self.assertEqual(command[command.index('-h') + 1], '/var/run/postgresql')
            self.assertEqual(command[command.index('-p') + 1], '5432')
        with self.assertRaises(RuntimeError): manager.postgres_command(self.inspect.return_value, 'sh')

    def test_status_timeout_and_invalid_admin_fail_closed(self):
        import subprocess
        self.inspect.return_value.update({'State': {'Running': True}, 'Config': {'Env': ['POSTGRES_USER=unsafe value']}})
        with self.assertRaises(RuntimeError): manager.service_status(self.grant, self.generation, [self.project])
        self.run.assert_not_called()
        self.inspect.return_value['Config']['Env'] = []
        self.run.side_effect = subprocess.TimeoutExpired(['pg_isready'], 10)
        with self.assertRaises(subprocess.TimeoutExpired): manager.service_status(self.grant, self.generation, [self.project])

    def execution_fixture(self):
        import copy, time
        from unittest.mock import patch
        self.grant['uid'] = 19012
        self.path.chmod(0o600)
        self.execution = {'schema': 1, 'executionId': 'c' * 64, 'requestSha256': 'd' * 64,
            'rootRecordSha256': 'e' * 64, 'admissionId': self.grant['admissionId'],
            'generation': self.generation, 'incarnation': '22222222-2222-4222-8222-222222222222',
            'deadline': int(time.time()) + 60, 'childUid': 19012, 'childPid': 424242,
            'childBirth': 'synthetic-child-boot:99', 'containerId': 'b' * 64}
        self.response = {'schema': 1, 'lease': self.lease, 'execution': self.execution,
                         'state': 'blocked', 'active': True, 'reaped': False}
        self.active = self.stack.enter_context(patch.object(manager, 'active_execution', side_effect=lambda _: copy.deepcopy(self.response)))
        self.cleanup = self.stack.enter_context(patch.object(manager, 'cleanup_execution', side_effect=lambda _: copy.deepcopy(self.response)))

    def attach(self):
        return manager.attach_execution(self.grant['sessionId'], self.grant['admissionId'],
            self.generation, self.execution['executionId'], [self.project])

    def test_execution_attachment_has_no_production_verifier_or_caller_proof_path(self):
        self.execution_fixture()
        before = self.path.read_bytes()
        self.active.side_effect = manager.ExecutionVerifierUnavailable('unavailable')
        with self.assertRaises(manager.ExecutionVerifierUnavailable): self.attach()
        self.assertEqual(self.path.read_bytes(), before)
        self.run.assert_not_called()

    def test_execution_attachment_extends_same_lease_and_replays_without_extra_files(self):
        import json
        self.execution_fixture()
        result = self.attach()
        self.assertEqual(result['status'], 'execution-protected')
        self.assertFalse(result['launchAuthority']); self.assertFalse(result['databaseAdmitted'])
        self.assertEqual(json.loads(self.path.read_bytes()), {**self.lease, 'execution': self.execution})
        self.assertEqual(list(self.state.glob('lease-*.json')), [self.path])
        before = self.path.read_bytes()
        self.response.update(state='running')
        self.assertEqual(self.attach(), result)
        self.assertEqual(self.path.read_bytes(), before)
        self.run.assert_not_called()

    def test_execution_cli_uses_only_root_identity_and_existing_lease(self):
        import io,json,sys,contextlib
        from unittest.mock import patch
        self.execution_fixture()
        config=self.state/'config.json';config.write_text(json.dumps({'projects':[self.project]}))
        output=io.StringIO();before=self.path.read_bytes()
        with patch.object(manager,'CONFIG',config),patch.object(sys,'argv',['helper','attach-execution','--execution',self.execution['executionId']]),contextlib.redirect_stdout(output):
            manager.main()
        result=json.loads(output.getvalue());self.assertEqual(result['rootRecordSha256'],self.execution['rootRecordSha256'])
        self.assertNotEqual(self.path.read_bytes(),before)
        self.assertEqual(json.loads(self.path.read_bytes()),{**self.lease,'execution':self.execution})
        self.run.assert_not_called();self.inspect.assert_not_called()
        saved=self.path.read_bytes();output=io.StringIO()
        with patch.object(manager,'CONFIG',config),patch.object(sys,'argv',['helper','attach-execution','--execution',self.execution['executionId']]),contextlib.redirect_stdout(output):manager.main()
        self.assertEqual(json.loads(output.getvalue()),result);self.assertEqual(self.path.read_bytes(),saved)

    def test_execution_cli_rejects_all_substitution_flags_before_filesystem_or_root_calls(self):
        import io,sys,contextlib
        from unittest.mock import patch
        self.execution_fixture();identifier=self.execution['executionId'];before=self.path.read_bytes()
        extra=[['--dry-run'],['--session','x'],['--admission','a'*64],['--generation',self.generation],
               ['--pid','0'],['--work-dir','.'],['--operation','preflight'],['--execution',identifier]]
        for flags in extra:
            with self.subTest(flags=flags),patch.object(sys,'argv',['helper','attach-execution','--execution',identifier,*flags]), \
                    patch.object(Path,'mkdir',side_effect=AssertionError('no filesystem')),contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):manager.main()
        self.active.assert_not_called();self.run.assert_not_called();self.assertEqual(self.path.read_bytes(),before)

    def test_execution_cli_unavailable_or_substituted_root_is_not_protection(self):
        import sys
        from unittest.mock import patch
        self.execution_fixture();before=self.path.read_bytes()
        for value in (None,{}, {**self.response,'execution':{**self.execution,'executionId':'f'*64}},
                      {**self.response,'active':False}, {**self.response,'state':'reaped','active':False,'reaped':True}):
            self.active.return_value=value;self.active.side_effect=None
            with self.subTest(value=value),patch.object(sys,'argv',['helper','attach-execution','--execution',self.execution['executionId']]), \
                    patch.object(Path,'mkdir',side_effect=AssertionError('no filesystem')):
                with self.assertRaises(RuntimeError):manager.main()
        self.active.side_effect=manager.ExecutionVerifierUnavailable('unavailable')
        with patch.object(sys,'argv',['helper','attach-execution','--execution',self.execution['executionId']]), \
                patch.object(Path,'mkdir',side_effect=AssertionError('no filesystem')):
            with self.assertRaises(manager.ExecutionVerifierUnavailable):manager.main()
        self.assertEqual(self.path.read_bytes(),before);self.run.assert_not_called()

    def test_dead_parent_retains_service_without_root_parent_authority_or_docker_start(self):
        from unittest.mock import patch
        self.execution_fixture(); self.attach()
        before = self.path.read_bytes()
        self.verify.side_effect = RuntimeError('revoked')
        with patch.object(manager, 'birth', return_value=None):
            leases = manager.live_leases()
            self.assertEqual(len(leases), 1)
            self.assertFalse(manager.lease_can_start(leases[0]))
            starts, stops, _ = manager.plan([self.project], leases, set(), False, 1000, {})
            self.assertEqual((starts, stops), ([], []))
            with patch.object(manager, 'docker_active', return_value=False): manager.tick([self.project])
        self.assertEqual(self.path.read_bytes(), before)
        self.run.assert_not_called()

    def test_revoked_or_unavailable_authority_retains_existing_bytes_without_start_or_sql(self):
        self.execution_fixture(); self.attach()
        before = self.path.read_bytes()
        self.verify.side_effect = RuntimeError('expired')
        leases = manager.live_leases()
        self.assertFalse(manager.lease_can_start(leases[0]))
        with self.assertRaises(RuntimeError): manager.acknowledged_admission(self.grant, self.generation, [self.project])
        self.cleanup.side_effect = manager.ExecutionVerifierUnavailable('unavailable')
        self.assertFalse(manager.lease_can_start(manager.live_leases()[0]))
        self.assertEqual(self.path.read_bytes(), before); self.run.assert_not_called()

    def test_exact_terminal_confirmation_clears_child_but_preserves_live_parent(self):
        import json
        self.execution_fixture(); self.attach()
        stored = json.loads(self.path.read_bytes())
        self.response.update(state='reaped', active=False, reaped=True)
        self.assertEqual(manager.clear_reaped_execution(self.path, stored), self.lease)
        self.assertEqual(json.loads(self.path.read_bytes()), self.lease)
        self.assertEqual(manager.live_leases(), [self.lease])

    def test_unknown_or_other_execution_cannot_clear_or_replace_existing_protection(self):
        import copy, json
        self.execution_fixture(); self.attach()
        before = self.path.read_bytes(); stored = json.loads(before)
        self.response['execution'] = {**self.execution, 'rootRecordSha256': 'f' * 64}
        self.response.update(state='reaped', active=False, reaped=True)
        with self.assertRaises(RuntimeError): manager.clear_reaped_execution(self.path, stored)
        self.assertEqual(self.path.read_bytes(), before)
        self.response = {'schema': 1, 'lease': self.lease,
            'execution': {**self.execution, 'executionId': 'f' * 64}, 'state': 'blocked', 'active': True, 'reaped': False}
        with self.assertRaises(RuntimeError): manager.attach_execution(self.grant['sessionId'], self.grant['admissionId'],
            self.generation, 'f' * 64, [self.project])
        self.assertEqual(self.path.read_bytes(), before)

    def test_same_generation_enter_preserves_child_and_replacement_or_leave_refuses_uncertainty(self):
        import json, sys
        from unittest.mock import patch
        self.execution_fixture(); self.attach(); before = self.path.read_bytes()
        args = ['helper', 'enter', '--session', self.grant['sessionId'], '--pid', str(self.grant['pid']),
                '--work-dir', self.grant['workDir'], '--admission', self.grant['admissionId'], '--generation', self.generation]
        self.config = self.state / 'config.json'; self.config.write_text(json.dumps({'projects': [self.project]}))
        with patch.object(manager, 'CONFIG', self.config), patch.object(manager.subprocess, 'Popen'):
            with patch.object(sys, 'argv', args): manager.main()
            self.assertEqual(self.path.read_bytes(), before)
            self.cleanup.side_effect = manager.ExecutionVerifierUnavailable('unavailable')
            with patch.object(sys, 'argv', [*args[:-1], '33333333-3333-4333-8333-333333333333']):
                with self.assertRaises(RuntimeError): manager.main()
            with patch.object(sys, 'argv', ['helper', 'leave', '--session', self.grant['sessionId']]):
                with self.assertRaises(RuntimeError): manager.main()
        self.assertEqual(self.path.read_bytes(), before)

    def test_execution_publication_and_replay_are_durable_before_acknowledgment(self):
        import os, stat
        from unittest.mock import patch
        self.execution_fixture()
        events = []; original_sync = os.fsync; original_replace = os.replace
        def sync(fd):
            events.append('directory' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file')
            return original_sync(fd)
        def replace(*args, **kwargs):
            events.append('publish'); return original_replace(*args, **kwargs)
        with patch.object(manager.os, 'fsync', side_effect=sync), patch.object(manager.os, 'replace', side_effect=replace):
            self.attach(); self.assertEqual(events, ['file', 'publish', 'directory'])
            events.clear(); self.attach(); self.assertEqual(events, ['file', 'directory'])

    def test_failed_durable_write_does_not_ack_or_replace_parent_lease(self):
        from unittest.mock import patch
        self.execution_fixture(); before = self.path.read_bytes()
        with patch.object(manager.os, 'fsync', side_effect=OSError('fixture durability failure')):
            with self.assertRaises(OSError): self.attach()
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(list(self.state.glob('.revealfleet-work-service-*')), [])

    def test_reaping_reply_cannot_erase_a_concurrently_changed_record(self):
        import json
        self.execution_fixture(); self.attach(); stored = json.loads(self.path.read_bytes())
        replacement = {**stored, 'execution': {**self.execution, 'rootRecordSha256': 'f' * 64}}
        self.response.update(state='reaped', active=False, reaped=True)
        def changed(_):
            self.path.write_text(json.dumps(replacement)); return self.response
        self.cleanup.side_effect = changed
        with self.assertRaises(RuntimeError): manager.clear_reaped_execution(self.path, stored)
        self.assertEqual(json.loads(self.path.read_bytes()), replacement)

    def test_execution_shape_is_closed_and_cannot_change_parent_container_or_generation(self):
        import copy
        self.execution_fixture()
        stored = {**self.lease, 'execution': self.execution}
        for key, value in [('schema', True), ('childPid', self.lease['pid']), ('childUid', 0),
                           ('admissionId', 'f' * 64), ('generation', 'changed'), ('containerId', 'f' * 64),
                           ('deadline', self.lease['expiresAt'] + 1), ('unknown', 'injected')]:
            with self.subTest(key=key):
                bad = copy.deepcopy(stored); bad['execution'][key] = value
                with self.assertRaises(RuntimeError): manager.split_registered_lease(bad)
        with self.assertRaises(RuntimeError): manager.split_registered_lease({**stored, '_retention_only': True})

    def test_reaped_child_allows_dead_parent_cleanup_but_proc_absence_alone_does_not(self):
        from unittest.mock import patch
        self.execution_fixture(); self.attach()
        with patch.object(manager, 'birth', return_value=None):
            self.assertEqual(len(manager.live_leases()), 1); self.assertTrue(self.path.exists())
            self.response.update(state='reaped', active=False, reaped=True)
            self.assertEqual(manager.live_leases(), []); self.assertFalse(self.path.exists())


    def test_failed_directory_sync_keeps_child_blocked_until_exact_durable_replay(self):
        import os, stat, json
        from unittest.mock import patch
        self.execution_fixture()
        original = os.fsync
        def failure(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode): raise OSError('fixture directory durability failure')
            return original(fd)
        with patch.object(manager.os, 'fsync', side_effect=failure):
            with self.assertRaises(OSError): self.attach()
        stored = self.path.read_bytes()
        self.assertEqual(json.loads(stored)['execution'], self.execution)
        self.assertEqual(self.attach()['status'], 'execution-protected')
        self.assertEqual(self.path.read_bytes(), stored)
        self.run.assert_not_called()



class ClosedDatabasePreparationTests(unittest.TestCase):
    tearDown = RegisteredAdmissionTests.tearDown

    def setUp(self):
        import copy, json, re
        RegisteredAdmissionTests.setUp(self)
        self.ddl = []; self.fail_ddl_ack = None
        self.catalog = {'database': None, 'roles': None, 'sessions': False}
        self.server = {'cluster': '123456789', 'adminOid': '10', 'admin': 'postgres', 'sessionAdminOid': '10', 'major': 18}
        self.before_mutation = None
        self.after_create = None
        def execute(args, **kwargs):
            query = kwargs['input']
            if "SELECT pg_catalog.json_build_object('cluster'" in query:
                return json.dumps(self.server)
            ddl = any(token in query for token in ('CREATE ROLE', 'CREATE DATABASE', 'ALTER DATABASE'))
            if ddl and self.before_mutation: self.before_mutation(query)
            if 'database preparation server identity changed' in query:
                expected_cluster = re.search(r"system_identifier::text FROM pg_catalog.pg_control_system\(\)\) IS DISTINCT FROM '([0-9]+)'", query).group(1)
                expected_oid = re.search(r"rolname=current_user AND rolsuper\) IS DISTINCT FROM '([0-9]+)'", query).group(1)
                if (self.server['cluster'] != expected_cluster or self.server['adminOid'] != expected_oid or
                        self.server['sessionAdminOid'] != expected_oid or self.server['major'] != 18):
                    raise RuntimeError('server guard rejected identity drift')
            guards = [json.loads(value.replace("''", "'")) for value in re.findall(
                r"IS DISTINCT FROM '([^;]+)'::pg_catalog.jsonb THEN RAISE", query)]
            if ddl and guards and self.catalog != guards[0]:
                raise RuntimeError('server guard rejected original object drift')
            if 'CREATE ROLE' in query:
                self.marker = re.search('revealfleet:prepared-closed:[a-f0-9]{64}', query).group()
                self.catalog['roles'] = [{'name': self.grant['database'][k], 'oid': str(100+i),
                    'login': False, 'superuser': False, 'createDb': False, 'createRole': False,
                    'replication': False, 'bypassRls': False, 'inherit': False, 'connectionLimit': 0,
                    'passwordUnset': True, 'configUnset': True, 'comment': self.marker, 'membership': False}
                    for i,k in enumerate(('ownerRole','runtimeRole'))]
            elif 'CREATE DATABASE' in query:
                self.assertIn('ALLOW_CONNECTIONS false', query); self.assertNotIn('BEGIN ISOLATION', query); self.assertNotIn('-1', args); self.assertNotIn('-c', args)
                self.assertNotIn(' OWNER ', query)
                oid = re.search(r'CONNECTION LIMIT 0 OID ([0-9]+);', query).group(1)
                self.assertEqual(self.journal()[1]['databaseOid'], oid)
                self.assertEqual(self.journal()[1]['phase'], 'pending-database')
                self.catalog['database'] = {'oid':oid, 'ownerOid':'10', 'allowConnections':False,
                    'connectionLimit':0, 'template':False, 'comment':None, 'foreignAcl':True, 'defaultAcl':True}
                if self.after_create: self.after_create()
            elif 'REVOKE ALL ON DATABASE' in query:
                self.assertIn('ALTER DATABASE', query)
                self.catalog['database'].update(ownerOid='100', comment=self.marker, foreignAcl=False, defaultAcl=False)
                if self.catalog != guards[-1]: raise RuntimeError('server terminal guard rejected')
            elif 'pg_catalog.pg_authid' in query:
                self.assertIn('rolpassword IS NULL', query)
                self.assertIn('pg_catalog.pg_db_role_setting', query)
                return json.dumps(self.catalog)
            else: return json.dumps(self.facts)
            self.assertRegex(query, r"SET statement_timeout='[0-9]+ms'")
            self.assertRegex(query, r"SET lock_timeout='[0-9]+ms'")
            self.assertRegex(query, r"SET transaction_timeout='[0-9]+ms'")
            self.assertIn('deadline', kwargs)
            self.assertNotIn('DROP ',query); self.assertNotIn(' LOGIN ',query)
            self.ddl.append(query)
            if len(self.ddl) == self.fail_ddl_ack: raise RuntimeError('simulated lost server acknowledgment')
            return json.dumps(self.catalog)
        self.run.side_effect = execute

    def prepare(self, grant=None):
        return manager.database_prepare(grant or self.grant, self.generation, [self.project])

    def journal(self):
        import json
        paths=list(self.state.glob('database-preparation-*.json')); self.assertEqual(len(paths),1)
        return paths[0],json.loads(paths[0].read_bytes())

    def test_post_create_replacement_cannot_be_captured_as_original(self):
        def replace(): self.catalog['database']['oid'] = '999'
        self.after_create = replace
        with self.assertRaisesRegex(RuntimeError, 'original database'): self.prepare()
        self.assertEqual(len(self.ddl), 2)
        self.assertEqual(self.catalog['database']['oid'], '999')
        self.assertIsNone(self.catalog['database']['comment'])
        path, journal = self.journal()
        self.assertEqual(journal['phase'], 'pending-database')
        self.assertGreaterEqual(int(journal['databaseOid']), 16384)
        self.assertNotEqual(journal['databaseOid'], '999')
        with self.assertRaises(RuntimeError): self.prepare()
        self.assertEqual(len(self.ddl), 2)

    def test_oid_collision_remains_pending_without_reselection_or_retry(self):
        def collision(query):
            if 'CREATE DATABASE' in query: raise RuntimeError('server OID or directory collision')
        self.before_mutation = collision
        with self.assertRaisesRegex(RuntimeError, 'collision'): self.prepare()
        path, before = self.journal()
        self.assertEqual(before['phase'], 'pending-database')
        self.assertGreaterEqual(int(before['databaseOid']), 16384)
        with self.assertRaises(RuntimeError): self.prepare()
        self.assertEqual(self.journal()[1], before); self.assertEqual(len(self.ddl), 1)

    def test_cluster_or_admin_change_on_mutating_backend_never_runs_that_ddl(self):
        import copy
        baseline = copy.deepcopy(self.server)
        for token, prior in [('CREATE ROLE', 0), ('CREATE DATABASE', 1), ('ALTER DATABASE', 2)]:
            for field, replacement in [('cluster', '987654321'), ('adminOid', '999'), ('sessionAdminOid', '999')]:
                with self.subTest(token=token, field=field):
                    self.server = copy.deepcopy(baseline)
                    self.catalog = {'database': None, 'roles': None, 'sessions': False}; self.ddl = []
                    def drift(query):
                        if token in query: self.server[field] = replacement
                    self.before_mutation = drift
                    with self.assertRaisesRegex(RuntimeError, 'identity drift'): self.prepare()
                    self.assertEqual(len(self.ddl), prior)
                    self.server = copy.deepcopy(baseline); self.before_mutation = None
                    with self.assertRaises(RuntimeError): self.prepare()
                    self.assertEqual(len(self.ddl), prior)
                    for path in self.state.glob('database-preparation-*'): path.unlink()

    def test_pending_acl_replacement_is_rejected_before_foreign_mutation(self):
        from unittest.mock import patch
        original = manager.atomic_json
        def publish(path, value, **options):
            original(path, value, **options)
            if value.get('phase') == 'pending-acl': self.catalog['database']['oid'] = '999'
        with patch.object(manager, 'atomic_json', side_effect=publish):
            with self.assertRaisesRegex(RuntimeError, 'original database'): self.prepare()
        self.assertEqual(len(self.ddl), 2)
        self.assertIsNone(self.catalog['database']['comment'])
        self.assertTrue(self.catalog['database']['foreignAcl'])
        self.assertEqual(self.journal()[1]['phase'], 'pending-acl')

    def test_server_transaction_guard_prevents_changes_after_client_observation(self):
        import copy
        attacks = [('database', 'oid', '999'), ('database', 'ownerOid', '999'),
                   ('database', 'allowConnections', True), ('database', 'defaultAcl', False),
                   ('roles', 'oid', '999'), ('roles', 'membership', True),
                   ('roles', 'configUnset', False), ('roles', 'comment', 'foreign')]
        for part, field, value in attacks:
            with self.subTest(part=part, field=field):
                self.catalog = {'database': None, 'roles': None, 'sessions': False}; self.ddl = []
                def drift(query):
                    if 'ALTER DATABASE' in query:
                        target = self.catalog['roles'][0] if part == 'roles' else self.catalog['database']
                        target[field] = value
                self.before_mutation = drift
                with self.assertRaisesRegex(RuntimeError, 'original object drift'): self.prepare()
                self.assertEqual(len(self.ddl), 2)
                self.assertEqual(self.journal()[1]['phase'], 'pending-acl')
                self.assertIsNone(self.catalog['database']['comment'])
                for path in self.state.glob('database-preparation-*'): path.unlink()

    def test_fixed_transaction_locks_guards_and_server_budgets(self):
        self.prepare()
        locks = ('LOCK TABLE pg_catalog.pg_authid, pg_catalog.pg_database, pg_catalog.pg_auth_members, '
                 'pg_catalog.pg_db_role_setting, pg_catalog.pg_shdescription IN SHARE ROW EXCLUSIVE MODE;')
        for query in (self.ddl[0], self.ddl[2]):
            self.assertIn('BEGIN ISOLATION LEVEL READ COMMITTED;', query)
            self.assertIn(locks, query)
            guard = query.index('database preparation original objects changed')
            effect = query.index('CREATE ROLE' if 'CREATE ROLE' in query else 'ALTER DATABASE')
            self.assertLess(query.index(locks), guard); self.assertLess(guard, effect)
            self.assertLess(query.rindex('database preparation original objects changed') if 'ALTER DATABASE' in query else effect, query.index('COMMIT;'))
        for call in self.run.call_args_list:
            query = call.kwargs['input']
            if 'transaction_timeout' in query:
                import re
                for name, ceiling in [('statement_timeout', 5000), ('lock_timeout', 1000), ('transaction_timeout', 30000)]:
                    limit = int(re.search(name + r"='([0-9]+)ms'", query).group(1))
                    self.assertGreater(limit, 0); self.assertLessEqual(limit, ceiling)

    def test_original_budget_is_shared_by_root_inspect_and_sql_without_renewal(self):
        from unittest.mock import patch
        clock = [100.0]; wall = 2000000000.8
        self.grant['expiresAt'] = 2000000001
        self.lease = manager.admitted_lease(self.grant, self.generation)
        import json
        self.path.write_text(json.dumps(self.lease))
        details = self.inspect.return_value
        def verify(*args, **kwargs): clock[0] += 0.06; return self.grant
        def inspect(*args, **kwargs): clock[0] += 0.06; return details
        self.verify.side_effect = verify; self.inspect.side_effect = inspect
        with patch.object(manager.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(manager.time, 'time', side_effect=lambda: wall + clock[0] - 100.0):
            with self.assertRaisesRegex(RuntimeError, 'deadline|expired'): self.prepare()
        self.assertEqual(self.ddl, [])
        deadlines = [call.kwargs['deadline'] for mock in (self.verify, self.inspect, self.run) for call in mock.call_args_list]
        self.assertTrue(deadlines); self.assertEqual(len(set(deadlines)), 1)
        self.assertAlmostEqual(deadlines[0], 100.2, places=5)

    def test_contended_manager_lock_expires_before_sql_and_keeps_lease(self):
        import fcntl, time, json
        from unittest.mock import patch
        started = time.monotonic()
        self.grant['expiresAt'] = int(time.time()) + 1
        wall_started = self.grant['expiresAt'] - 0.03
        self.path.write_text(json.dumps(manager.admitted_lease(self.grant, self.generation)))
        before = self.path.read_bytes()
        with (self.state / 'manager.lock').open('a') as held, \
                patch.object(manager.time, 'time', side_effect=lambda: wall_started + time.monotonic() - started):
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, 'deadline'): self.prepare()
        self.run.assert_not_called(); self.assertEqual(self.ddl, [])
        self.assertEqual(self.path.read_bytes(), before)

    def test_closed_objects_and_catalog_only_replay_preserve_lease(self):
        before=self.path.read_bytes(); result=self.prepare()
        self.assertEqual(result['status'],'prepared-closed')
        for key in ('databaseAdmitted','credentialDelivery','loginEnabled'): self.assertIs(result[key],False)
        self.assertEqual(len(self.ddl),3); self.assertEqual(self.prepare(), result)
        self.assertEqual(len(self.ddl),3); self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.journal()[1]['roleOids'], {'revealfleet_test_owner':'100','revealfleet_test_runtime':'101'})

    def test_ddl_lost_ack_never_retries_or_drops_pending_objects(self):
        for failure in (1,2,3):
            with self.subTest(failure=failure):
                self.fail_ddl_ack=failure
                with self.assertRaises(RuntimeError): self.prepare()
                count=len(self.ddl)
                with self.assertRaises(RuntimeError): self.prepare()
                self.assertEqual(len(self.ddl),count)
                self.assertNotEqual(self.journal()[1]['phase'],'prepared-closed')
                for path in self.state.glob('database-preparation-*'): path.unlink()
                self.ddl=[]; self.catalog={'database':None,'roles':None,'sessions':False}

    def test_pending_reservation_cannot_be_bypassed_by_new_admission(self):
        from unittest.mock import patch
        self.fail_ddl_ack=1
        with self.assertRaises(RuntimeError): self.prepare()
        other={**self.grant,'admissionId':'c'*64,'sessionId':'revealfleet-work-'+'c'*64}
        with patch.object(manager,'acknowledged_admission', return_value=other):
            with self.assertRaisesRegex(RuntimeError,'reserved'): self.prepare(other)
        self.assertEqual(len(self.ddl),1)

    def test_no_migration_or_nonproduction_names_never_emit_ddl(self):
        import copy
        for change in ({'operations':['snapshot']},{'name':'revealfleet-publisher'},{'ownerRole':'postgres'},{'environment':'production'}):
            grant=copy.deepcopy(self.grant);grant['database'].update(change)
            with self.assertRaises(RuntimeError): self.prepare(grant)
        self.assertEqual(self.ddl,[]); self.inspect.assert_not_called()

    def test_role_or_database_identity_and_authority_substitution_refuses_replay(self):
        import copy
        self.prepare(); original=copy.deepcopy(self.catalog)
        for part,field,value in [('roles','oid','999'),('roles','login',True),('roles','membership',True),
                ('roles','passwordUnset',False),('roles','configUnset',False),('database','oid','999'),
                ('database','allowConnections',True),('database','foreignAcl',True)]:
            self.catalog=copy.deepcopy(original)
            target=self.catalog['roles'][0] if part=='roles' else self.catalog['database'];target[field]=value
            with self.assertRaises(RuntimeError): self.prepare()
        self.assertEqual(len(self.ddl),3)

    def test_current_journal_fsync_failure_cannot_ack_replay(self):
        from unittest.mock import patch
        self.prepare()
        with patch.object(manager.os,'fsync',side_effect=OSError('durability unavailable')):
            with self.assertRaises(OSError): self.prepare()
        self.assertEqual(len(self.ddl),3)

    def test_concurrent_preparation_uses_existing_tick_lock_once(self):
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:self.prepare(),range(2)))
        self.assertEqual(results[0],results[1]); self.assertEqual(len(self.ddl),3)

    def test_existing_objects_never_adopted_or_mutated(self):
        for field in ('existingTarget','existingRoles','otherPublicConnect'):
            self.facts[field]=True
            with self.assertRaises(RuntimeError): self.prepare()
            self.facts[field]=False
        self.assertEqual(self.ddl,[])

    def test_uncertain_final_publication_never_becomes_replay_authority(self):
        from unittest.mock import patch
        original=manager.atomic_json
        def write(path,value,**options):
            original(path,value,**options)
            if value.get('phase')=='prepared-closed': raise OSError('lost directory sync acknowledgment')
        with patch.object(manager,'atomic_json',side_effect=write):
            with self.assertRaises(OSError): self.prepare()
        self.assertEqual(len(list(self.state.glob('*.uncertain'))),1)
        with self.assertRaises(RuntimeError): self.prepare()
        self.assertEqual(len(self.ddl),3)

    def test_original_oid_fields_cannot_be_removed_from_completed_journal(self):
        import json
        self.prepare(); path,record=self.journal(); record['roleOids']=None
        path.write_text(json.dumps(record,sort_keys=True))
        with self.assertRaises(RuntimeError): self.prepare()
        self.assertEqual(len(self.ddl),3)

    def test_final_held_fifo_substitution_is_rejected_before_read(self):
        import os
        from unittest.mock import patch
        original = manager.os.open
        substituted = []
        def acquire(path, flags, *args, **kwargs):
            if kwargs.get('dir_fd') is not None and str(path).startswith('database-preparation-'):
                self.assertTrue(flags & os.O_NONBLOCK)
                target = self.state / path
                target.rename(self.state / 'original-journal')
                os.mkfifo(target, 0o600); substituted.append(target)
            return original(path, flags, *args, **kwargs)
        with patch.object(manager.os, 'open', side_effect=acquire):
            with self.assertRaisesRegex(RuntimeError, 'custody'): self.prepare()
        self.assertTrue(substituted); self.assertEqual(len(self.ddl), 3)

    def test_journal_acquisition_never_depends_on_allocating_fdopen_wrapper(self):
        import os
        from unittest.mock import patch
        opened = []
        original = manager.os.open
        def acquire(path, *args, **kwargs):
            fd = original(path, *args, **kwargs)
            if str(path).startswith(str(self.state / 'database-preparation-')):
                opened.append(fd)
            return fd
        try:
            with patch.object(manager.os, 'open', side_effect=acquire), \
                    patch.object(manager.os, 'fdopen', side_effect=MemoryError('wrapper allocation failed')):
                result = self.prepare()
            self.assertEqual(result['status'], 'prepared-closed')
            self.assertTrue(opened)
            for fd in set(opened):
                with self.assertRaises(OSError): os.fstat(fd)
        finally:
            # The same regression can safely run against the saved broken
            # source: close any descriptor it leaked after recording failure.
            for fd in set(opened):
                try: os.close(fd)
                except OSError: pass

    def test_mode_changed_after_lease_read_cannot_be_adopted_as_baseline(self):
        import json, os
        from unittest.mock import patch
        original = manager.lease_bytes
        changed = []
        def read(path):
            data = original(path)
            if not changed and json.loads(data).get('phase') == 'prepared-closed':
                os.chmod(path, 0o666); changed.append(path)
            return data
        with patch.object(manager, 'lease_bytes', side_effect=read):
            with self.assertRaisesRegex(RuntimeError, 'custody'): self.prepare()
        self.assertTrue(changed); self.assertEqual(len(self.ddl), 3)

    def test_parent_mode_mutation_before_final_ack_is_rejected(self):
        import os
        from unittest.mock import patch
        self.prepare()
        original = manager.lease_bytes
        def read(path):
            data = original(path)
            if path.name.startswith('database-preparation-'): os.chmod(self.state, 0o777)
            return data
        try:
            with patch.object(manager, 'lease_bytes', side_effect=read):
                with self.assertRaisesRegex(RuntimeError, 'custody'): self.prepare()
        finally: os.chmod(self.state, 0o700)
        self.assertEqual(len(self.ddl), 3)

    def test_target_database_settings_are_checked_even_for_public_role_zero(self):
        self.prepare()
        catalog_queries = [call.kwargs['input'] for call in self.run.call_args_list
                           if 'pg_authid' in call.kwargs['input']]
        for query in catalog_queries:
            self.assertIn("s.setrole=r.oid OR s.setdatabase=(SELECT oid FROM pg_catalog.pg_database WHERE datname='revealfleet_test_fixture')", query)
        # pg_db_role_setting rows with setrole=0 are represented by this
        # false catalog predicate; no credential or runtime grant follows.
        for role in self.catalog['roles']: role['configUnset'] = False
        with self.assertRaisesRegex(RuntimeError, 'authority'): self.prepare()
        self.assertEqual(len(self.ddl), 3)

    def test_symlink_journal_does_not_replace_custody(self):
        self.prepare(); path,_=self.journal(); other=self.state/'retained-journal';path.rename(other);path.symlink_to(other)
        with self.assertRaises(OSError): self.prepare()
        self.assertEqual(len(self.ddl),3)

class DatabasePreparationCLITests(unittest.TestCase):
    setUp = RegisteredAdmissionTests.setUp
    tearDown = RegisteredAdmissionTests.tearDown
    def test_closed_prepare_dispatches_only_verified_grant_and_original_budget(self):
        import json, sys, contextlib, io
        from unittest.mock import patch
        argv = ['helper', 'test-database', '--admission', self.grant['admissionId'],
                '--generation', self.generation, '--operation', 'prepare']
        config = self.state / 'config.json'; config.write_text(json.dumps({'projects':[self.project]}))
        with patch.object(sys, 'argv', argv), patch.object(manager, 'CONFIG', config), \
                patch.object(manager, 'run', return_value=json.dumps(self.grant)), \
                patch.object(manager,'preparation_transport_input',side_effect=lambda identifier,generation,deadline:deadline), \
                patch.object(manager, 'database_prepare', return_value={'status':'prepared-closed'}) as prepare, \
                contextlib.redirect_stdout(io.StringIO()):
            manager.main()
        self.assertEqual(prepare.call_args.args, (self.grant, self.generation, [self.project]))
        self.assertIn('deadline', prepare.call_args.kwargs)
        self.assertEqual(self.verify.call_args.kwargs['deadline'], prepare.call_args.kwargs['deadline'])

    def test_substitutions_reject_before_state_config_root_or_sql(self):
        import sys, io, contextlib
        from unittest.mock import patch
        base = ['helper', 'test-database', '--admission', self.grant['admissionId'],
                '--generation', self.generation, '--operation', 'prepare']
        variants = [base + ['--session', 'foreign'], base + ['--dry-run'],
                    base + ['--pid', '123'], base + ['--work-dir', '/foreign'],
                    base + ['--generation', self.generation], base[:-1]+['sql'],
                    base[:3]+['bad']+base[4:], base[:5]+['bad']+base[6:]]
        target = self.state / 'never-created'
        for argv in variants:
            with self.subTest(argv=argv), patch.object(sys,'argv',argv), patch.object(manager,'STATE',target), \
                    contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit): manager.main()
        self.assertFalse(target.exists()); self.run.assert_not_called(); self.verify.assert_not_called()

    def test_expired_initial_root_lookup_cannot_create_state_or_dispatch(self):
        import json, sys, io, contextlib
        from unittest.mock import patch
        clock=[100.0]
        def root(*args,**kwargs):clock[0]+=31;return json.dumps(self.grant)
        target=self.state/'never-created'
        with patch.object(sys,'argv',['helper','test-database','--admission',self.grant['admissionId'],
                    '--generation',self.generation,'--operation','prepare']), \
                patch.object(manager,'STATE',target), patch.object(manager,'run',side_effect=root), \
                patch.object(manager.time,'monotonic',side_effect=lambda:clock[0]), \
                patch.object(manager,'preparation_transport_input',side_effect=lambda identifier,generation,deadline:deadline), \
                patch.object(manager,'database_prepare') as prepare:
            with self.assertRaisesRegex(RuntimeError,'deadline'):manager.main()
        prepare.assert_not_called();self.assertFalse(target.exists())


class PreparationTransportTests(unittest.TestCase):
    identifier='a'*64
    generation='11111111-1111-4111-8111-111111111111'
    def payload(self):
        import time
        return {'schema':1,'admissionId':self.identifier,'generation':self.generation,
                'deadlineMonotonicNs':str(time.monotonic_ns()+1_000_000_000)}
    def read(self, data, *, eof=True, budget=1):
        import os, select, time
        from unittest.mock import patch
        reader,writer=os.pipe(); original_read=os.read; original_stat=os.fstat; original_select=select.select
        try:
            os.write(writer,data)
            if eof:os.close(writer);writer=None
            def ready(read,write,error,timeout):
                result=original_select([reader],write,error,timeout)
                return ([0] if result[0] else [],result[1],result[2])
            with patch.object(manager.os,'fstat',side_effect=lambda fd:original_stat(reader if fd==0 else fd)), \
                    patch.object(manager.os,'read',side_effect=lambda fd,n:original_read(reader if fd==0 else fd,n)), \
                    patch.object(manager.select,'select',side_effect=ready):
                return manager.preparation_transport_input(self.identifier,self.generation,time.monotonic()+budget)
        finally:
            os.close(reader)
            if writer is not None:os.close(writer)
    def test_original_absolute_deadline_survives_real_pipe_without_renewal(self):
        import json
        value=self.payload(); expected=int(value['deadlineMonotonicNs'])/1_000_000_000
        self.assertEqual(self.read(json.dumps(value).encode()),expected)
    def test_expired_extended_mismatched_or_extra_envelopes_refuse(self):
        import json,time
        changes=[{'schema':True},{'admissionId':'b'*64},{'generation':'foreign'},
                 {'extra':True},{'deadlineMonotonicNs':str(time.monotonic_ns()-1)},
                 {'deadlineMonotonicNs':str(time.monotonic_ns()+60_000_000_000)}, {'deadlineMonotonicNs':True}]
        for change in changes:
            with self.subTest(change=change),self.assertRaises(RuntimeError):
                self.read(json.dumps({**self.payload(),**change}).encode())
    def test_duplicate_and_oversized_envelopes_refuse(self):
        import json
        duplicate=json.dumps(self.payload()).replace('"schema": 1','"schema": 1, "schema": 1')
        for value in (duplicate.encode(),b'x'*513):
            with self.subTest(length=len(value)),self.assertRaises(RuntimeError):self.read(value)
    def test_input_waiting_for_eof_cannot_extend_entry_budget(self):
        import json
        with self.assertRaisesRegex(RuntimeError,'deadline'):
            self.read(json.dumps(self.payload()).encode(),eof=False,budget=0.01)


class OperationDeadlineTests(unittest.TestCase):
    def test_run_uses_remaining_original_budget_and_refuses_late_success(self):
        from types import SimpleNamespace
        from unittest.mock import patch
        clock = [100.0]; budgets = []
        def subprocess_run(*args, **options):
            budgets.append(options['timeout']); clock[0] += 4
            return SimpleNamespace(stdout='synthetic result')
        with patch.object(manager.time, 'monotonic', side_effect=lambda: clock[0]), \
                patch.object(manager.subprocess, 'run', side_effect=subprocess_run):
            self.assertEqual(manager.run(['/synthetic'], deadline=110), 'synthetic result')
            self.assertEqual(manager.run(['/synthetic'], deadline=110), 'synthetic result')
            with self.assertRaisesRegex(RuntimeError, 'deadline'): manager.run(['/synthetic'], deadline=110)
            with self.assertRaisesRegex(RuntimeError, 'deadline'): manager.run(['/synthetic'], deadline=110)
        self.assertEqual(budgets, [10, 6, 2])


class StateDescriptorOwnershipTests(unittest.TestCase):
    def test_publication_rechecks_metadata_after_write_and_fsync(self):
        import os, tempfile
        from unittest.mock import patch
        for exclusive in (False, True):
            for operation in ('write', 'fsync'):
                with self.subTest(exclusive=exclusive, operation=operation), tempfile.TemporaryDirectory() as root:
                    path = Path(root) / 'record'
                    original = getattr(manager.os, operation)
                    def mutate(fd, *args):
                        result = original(fd, *args); os.fchmod(fd, 0o666); return result
                    with patch.object(manager.os, operation, side_effect=mutate):
                        with self.assertRaisesRegex(RuntimeError, 'custody'):
                            manager.atomic_json(path, {}, exclusive=exclusive)
                    if not exclusive: self.assertFalse(path.exists())

    def test_publication_restores_private_mode_under_restrictive_umask(self):
        import os, stat, tempfile
        for exclusive in (False, True):
            with self.subTest(exclusive=exclusive), tempfile.TemporaryDirectory() as root:
                path = Path(root) / 'record'
                previous = os.umask(0o400)
                try: manager.atomic_json(path, {}, exclusive=exclusive)
                finally: os.umask(previous)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(manager.lease_bytes(path), b'{}')

    def test_reader_rechecks_private_metadata_after_read(self):
        import os, tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'record'; path.write_bytes(b'{}'); path.chmod(0o600)
            original = manager.os.read
            def read(fd, length):
                data = original(fd, length); os.fchmod(fd, 0o666); return data
            with patch.object(manager.os, 'read', side_effect=read):
                with self.assertRaisesRegex(RuntimeError, 'custody'): manager.lease_bytes(path)

    def test_fifo_record_cannot_block_private_reader_or_sync(self):
        import os, tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'record'; os.mkfifo(path, 0o600)
            original = manager.os.open
            def acquire(name, flags, *args, **kwargs):
                self.assertTrue(flags & os.O_NONBLOCK)
                return original(name, flags, *args, **kwargs)
            with patch.object(manager.os, 'open', side_effect=acquire):
                for operation in (manager.lease_bytes, manager.sync_lease):
                    with self.assertRaisesRegex(RuntimeError, 'custody'): operation(path)

    def test_failure_after_raw_open_closes_descriptor_once_without_fdopen(self):
        import os, tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'record'
            path.write_bytes(b'{}'); path.chmod(0o600)
            opened = []
            original = manager.os.open
            def acquire(*args, **kwargs):
                fd = original(*args, **kwargs); opened.append(fd); return fd
            with patch.object(manager.os, 'open', side_effect=acquire), \
                    patch.object(manager.os, 'read', side_effect=MemoryError('after acquisition')), \
                    patch.object(manager.os, 'fdopen', side_effect=AssertionError('no allocating fd wrapper')):
                with self.assertRaises(MemoryError): manager.lease_bytes(path)
            self.assertEqual(len(opened), 1)
            with self.assertRaises(OSError): os.fstat(opened[0])

    def test_publication_failure_closes_fd_and_preserves_pending_intent(self):
        import os, tempfile
        from unittest.mock import patch
        for exclusive in (False, True):
            with self.subTest(exclusive=exclusive), tempfile.TemporaryDirectory() as root:
                path = Path(root) / 'record'; opened = []; original = manager.os.open
                def acquire(*args, **kwargs):
                    fd = original(*args, **kwargs); opened.append(fd); return fd
                with patch.object(manager.os, 'open', side_effect=acquire), \
                        patch.object(manager.os, 'write', side_effect=MemoryError('write allocation')):
                    with self.assertRaises(MemoryError): manager.atomic_json(path, {}, exclusive=exclusive)
                self.assertEqual(len(opened), 1)
                with self.assertRaises(OSError): os.fstat(opened[0])
                self.assertEqual(path.exists(), exclusive)
                self.assertEqual(len(list(Path(root).iterdir())), int(exclusive))

    def test_primary_and_close_failure_are_both_reported_and_close_not_retried(self):
        import os
        from unittest.mock import patch
        fd = os.open('/dev/null', os.O_RDONLY)
        original = manager.os.close
        def close(value):
            original(value)
            raise OSError('close acknowledgment lost')
        with patch.object(manager.os, 'close', side_effect=close) as closer:
            with self.assertRaises(BaseExceptionGroup) as raised:
                with manager.owned_descriptors() as slots:
                    slots[0] = fd
                    raise MemoryError('primary allocation failure')
            closer.assert_called_once_with(fd)
        self.assertEqual([type(e) for e in raised.exception.exceptions], [MemoryError, OSError])
        with self.assertRaises(OSError): os.fstat(fd)

    def test_two_held_descriptors_close_in_reverse_order_on_validation_failure(self):
        import os
        from unittest.mock import patch
        first = os.open('/dev/null', os.O_RDONLY); second = os.open('/dev/null', os.O_RDONLY)
        original = manager.os.close
        with patch.object(manager.os, 'close', wraps=original) as closer:
            with self.assertRaises(RuntimeError):
                with manager.owned_descriptors(2) as slots:
                    slots[0] = first; slots[1] = second
                    raise RuntimeError('metadata changed')
            self.assertEqual([c.args[0] for c in closer.call_args_list], [second, first])


class NativeFixtureProfileTests(unittest.TestCase):
    def test_actual_closed_cli_profile_is_canonical_and_binds_helper_file(self):
        import hashlib, json, subprocess, sys
        helper = Path(manager.__file__)
        result = subprocess.run([sys.executable, '-I', str(helper), 'native-fixture-profile'],
                                capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        value = json.loads(result.stdout)
        self.assertEqual(value, {'profile': 'revealfleet-native-custody-retention/v1',
                                 'journal_schema': 2,
                                 'helper_sha256': hashlib.sha256(helper.read_bytes()).hexdigest()})
        self.assertEqual(result.stdout, (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode())

    def test_profile_dispatch_precedes_state_database_and_daemon_access(self):
        import contextlib, io, json
        from unittest.mock import patch, MagicMock
        state = MagicMock()
        state.mkdir.side_effect = AssertionError('state changed')
        config = MagicMock()
        config.read_text.side_effect = AssertionError('configuration read')
        output = io.StringIO()
        with patch.object(manager, 'STATE', state), patch.object(manager, 'CONFIG', config), \
                patch.object(manager, 'run', side_effect=AssertionError('service command')), \
                patch.object(manager, 'live_leases', side_effect=AssertionError('lease read')), \
                patch.object(manager.sys, 'argv', ['helper', 'native-fixture-profile']), \
                contextlib.redirect_stdout(output):
            manager.main()
        self.assertEqual(json.loads(output.getvalue())['journal_schema'], 2)
        self.assertEqual(state.mock_calls, [])
        self.assertEqual(config.mock_calls, [])

    def test_extra_arguments_and_privileged_caller_are_denied_without_state(self):
        import contextlib, io
        from unittest.mock import patch
        for extra in ['status', '--pid', '--help']:
            with self.subTest(extra=extra), patch.object(manager.sys, 'argv', ['helper', 'native-fixture-profile', extra]), \
                    patch.object(manager, 'run', side_effect=AssertionError('service command')), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                with self.assertRaisesRegex(RuntimeError, 'no arguments'):
                    manager.main()
                self.assertEqual(output.getvalue(), '')
        with patch.object(manager.os, 'getuid', return_value=0), \
                patch.object(manager.os, 'geteuid', return_value=0):
            with self.assertRaisesRegex(RuntimeError, 'ordinary operator'):
                manager.native_fixture_profile()

    def test_profile_source_fifo_symlink_links_and_size_are_bounded(self):
        import os, tempfile, signal
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real = root / 'real.py'
            real.write_bytes(b'synthetic source')
            for kind in ['fifo', 'symlink', 'hardlink', 'oversized']:
                with self.subTest(kind=kind):
                    source = root / kind
                    if kind == 'fifo':
                        os.mkfifo(source, 0o600)
                    elif kind == 'symlink':
                        source.symlink_to(real)
                    elif kind == 'hardlink':
                        os.link(real, source)
                    else:
                        source.write_bytes(b'x' * (manager.NATIVE_HELPER_LIMIT + 1))
                    def blocked(_signum, _frame):
                        raise AssertionError('profile source read blocked')
                    old = signal.signal(signal.SIGALRM, blocked)
                    signal.alarm(5)
                    try:
                        with patch.object(manager, '__file__', str(source)):
                            with self.assertRaises((OSError, RuntimeError)):
                                manager.native_fixture_profile()
                    finally:
                        signal.alarm(0)
                        signal.signal(signal.SIGALRM, old)

    def test_profile_source_replacement_during_read_is_rejected(self):
        import os, tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'helper.py'
            path.write_bytes(b'original source')
            read = manager.os.read
            def replaced(fd, maximum):
                body = read(fd, maximum)
                other = path.with_name('replacement.py')
                other.write_bytes(b'replacement source')
                other.replace(path)
                return body
            with patch.object(manager, '__file__', str(path)), patch.object(manager.os, 'read', side_effect=replaced):
                with self.assertRaisesRegex(RuntimeError, 'source changed'):
                    manager.native_fixture_profile()


class DockerExecutionEnvironmentTests(unittest.TestCase):
    def test_bare_unset_names_never_inherit_operator_pg_or_auth_values(self):
        import os
        from types import SimpleNamespace
        from unittest.mock import patch
        hostile = {name: 'synthetic-host-value' for name in
                   ('PGHOSTADDR', 'PGPASSWORD', 'PGPASSFILE', 'PGSERVICE',
                    'PGSERVICEFILE', 'PGOPTIONS', 'DOCKER_CONFIG', 'DOCKER_AUTH_CONFIG')}
        with patch.dict(os.environ, hostile), \
                patch.object(manager.subprocess, 'run', return_value=SimpleNamespace(stdout='synthetic')) as invoke:
            manager.run(['docker', 'exec', '--env', 'PGHOSTADDR', 'synthetic', 'psql'])
        command = invoke.call_args.args[0]
        environment = invoke.call_args.kwargs['env']
        self.assertEqual(command[:4], ['docker', '--host', 'unix:///run/docker.sock', 'exec'])
        self.assertEqual(set(environment), {'HOME', 'PATH', 'LANG', 'DOCKER_CONFIG'})
        self.assertEqual(environment['HOME'], str(manager.HOME))
        self.assertEqual(environment['DOCKER_CONFIG'], '/nonexistent')
        for name in hostile:
            if name != 'DOCKER_CONFIG':
                self.assertNotIn(name, environment)
        self.assertNotIn('synthetic-host-value', environment.values())


class NativeFixtureRetentionTests(unittest.TestCase):
    def setUp(self):
        import contextlib, os, tempfile
        from unittest.mock import patch
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        temp = self.stack.enter_context(tempfile.TemporaryDirectory())
        self.state = Path(temp) / "state"
        self.state.mkdir(mode=0o700)
        self.directory = self.state / "native-service-custody/revvault"
        self.directory.mkdir(parents=True, mode=0o700)
        self.directory.parent.chmod(0o700)
        self.lock = self.directory / "lock"
        self.lock.touch(mode=0o600)
        self.stack.enter_context(patch.object(manager, "STATE", self.state))
        self.stack.enter_context(patch.object(manager, "docker_active", return_value=True))
        self.stack.enter_context(patch.object(manager, "live_leases", return_value=[]))
        self.stack.enter_context(patch.object(manager, "snapshot", return_value=(set(), False, [])))
        self.stack.enter_context(patch.object(manager, "database_clients_busy", return_value=False))
        # Only fixed-fixture retention is under test here, not host processes.
        self.stack.enter_context(patch.object(manager, "clients_busy", return_value=False))
        self.os = os

    @staticmethod
    def canonical(value):
        import json
        return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()

    def journal(self, phase="released", status="RETIRED_FAILED", **updates):
        import hashlib
        value = {"schema": 2, "fixture": "revvault-native-service-custody",
                 "run": "a" * 32, "status": status,
                 "engine": {"context": "default", "endpoint": "unix:///run/docker.sock",
                            "daemon": "synthetic", "architecture": "x86_64"},
                 "source": None, "image": None, "containers": {}, "volumes": {},
                 "provider_admission": "held"}
        value.update(updates)
        value["retention"] = {"schema": 1, "phase": phase,
                              "payload_sha256": hashlib.sha256(self.canonical(value)).hexdigest()}
        data = self.canonical(value)
        path = self.directory / "current.json"
        path.write_bytes(data)
        path.chmod(0o600)
        return data

    def test_live_native_driver_lock_prevents_final_daemon_stop(self):
        import fcntl
        from unittest.mock import patch
        with self.lock.open("r+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(manager, "run") as run:
                manager.tick([])
                run.assert_not_called()

    def test_unknown_or_legacy_fixture_journal_prevents_daemon_stop_after_crash(self):
        from unittest.mock import patch
        rows = [b"{", self.journal(phase="held", status="HOLD"),
                self.canonical({"schema": 1, "fixture": "revvault-native-service-custody",
                                "run": "a" * 32, "status": "PASS"})]
        for raw in rows:
            with self.subTest(raw=raw[:80]):
                (self.directory / "current.json").write_bytes(raw)
                with patch.object(manager, "run") as run:
                    manager.tick([])
                    run.assert_not_called()

    def test_released_journal_holds_shared_fence_across_stop(self):
        import subprocess, sys
        from unittest.mock import patch
        self.journal()
        script = """import fcntl,sys
with open(sys.argv[1], 'r+') as stream:
    try: fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError: sys.exit(23)
sys.exit(0)
"""
        def stop(args, timeout=15):
            self.assertEqual(args, ["sudo", "-n", "systemctl", "stop", "docker.service"])
            self.assertEqual(timeout, 100)
            child = subprocess.run([sys.executable, "-c", script, str(self.lock)],
                                   capture_output=True, timeout=10)
            self.assertEqual(child.returncode, 23, child.stderr)
            return ""
        with patch.object(manager, "run", side_effect=stop) as run:
            manager.tick([])
            run.assert_called_once()

    def test_projection_contract_rejects_forgery_and_noncanonical_bytes(self):
        import copy, json
        good = self.journal(reason="synthetic \u03bb")
        self.assertTrue(manager.native_fixture_journal_released(good))
        value = json.loads(good)
        bad = [b"null", b"[]", b"{", good + b"\n",
               json.dumps(value, indent=2).encode(),
               b'{"schema":2,"schema":2}', b" " * (manager.NATIVE_JOURNAL_LIMIT + 1)]
        for key, replacement in [("schema", 1), ("schema", True), ("run", "A" * 32),
                                 ("fixture", "other"), ("status", "HOLD"), ("reason", "tampered")]:
            altered = copy.deepcopy(value)
            altered[key] = replacement
            bad.append(self.canonical(altered))
        for key, replacement in [("schema", True), ("phase", "held"),
                                 ("payload_sha256", "0" * 64), ("extra", "not allowed")]:
            altered = copy.deepcopy(value)
            altered["retention"][key] = replacement
            bad.append(self.canonical(altered))
        for raw in bad:
            with self.subTest(raw=raw[:100]):
                self.assertFalse(manager.native_fixture_journal_released(raw))

    def test_actual_driver_emitted_canonical_vectors(self):
        import base64, json
        vector_path = Path(__file__).parent / 'fixtures/native-retention-journal.json'
        vectors = json.loads(vector_path.read_text())
        self.assertEqual({case['name'] for case in vectors['cases']},
                         {'starting', 'held', 'released', 'tampered', 'legacy'})
        for case in vectors['cases']:
            with self.subTest(case=case['name']):
                raw = base64.b64decode(case['rawBase64'], validate=True)
                self.assertIs(type(case['released']), bool)
                self.assertEqual(manager.native_fixture_journal_released(raw), case['released'])

    def test_absent_journal_allows_idle_only_inside_stable_shared_fence(self):
        import fcntl
        before = self.lock.stat()
        with manager.native_fixture_stop_fence() as check:
            self.assertIsNotNone(check)
            check()
            with self.lock.open("r+") as other:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.lock.open("r+") as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        after = self.lock.stat()
        self.assertEqual((before.st_dev, before.st_ino), (after.st_dev, after.st_ino))

    def test_fifo_symlink_and_shared_lock_never_become_stop_permission(self):
        from unittest.mock import patch
        for kind in ["fifo", "symlink", "hardlink", "mode"]:
            with self.subTest(kind=kind):
                self.lock.unlink()
                extra = self.directory / "extra"
                if extra.exists():
                    extra.unlink()
                if kind == "fifo":
                    self.os.mkfifo(self.lock, 0o600)
                elif kind == "symlink":
                    extra.touch(mode=0o600)
                    self.lock.symlink_to(extra)
                else:
                    self.lock.touch(mode=0o600)
                    if kind == "hardlink":
                        self.os.link(self.lock, extra)
                    else:
                        self.lock.chmod(0o644)
                with patch.object(manager, "run") as run:
                    with self.assertRaises((OSError, RuntimeError)):
                        manager.tick([])
                    run.assert_not_called()

    def test_fifo_symlink_and_oversized_journals_do_not_block_or_allow_stop(self):
        from unittest.mock import patch
        journal = self.directory / "current.json"
        for kind in ["fifo", "symlink", "oversized", "mode"]:
            with self.subTest(kind=kind):
                journal.unlink(missing_ok=True)
                if kind == "fifo":
                    self.os.mkfifo(journal, 0o600)
                elif kind == "symlink":
                    journal.symlink_to(self.lock)
                elif kind == "oversized":
                    journal.write_bytes(b" " * (manager.NATIVE_JOURNAL_LIMIT + 1))
                    journal.chmod(0o600)
                else:
                    self.journal()
                    journal.chmod(0o644)
                with patch.object(manager, "run") as run:
                    with self.assertRaises((OSError, RuntimeError)):
                        manager.tick([])
                    run.assert_not_called()

    def test_replaced_lock_and_directory_fail_attachment_without_deletion(self):
        with manager.native_fixture_stop_fence() as check:
            retained = self.directory / "retained-lock"
            self.lock.rename(retained)
            self.lock.touch(mode=0o600)
            with self.assertRaisesRegex(RuntimeError, "attachment"):
                check()
            self.assertTrue(retained.exists())
            self.assertTrue(self.lock.exists())
        with manager.native_fixture_stop_fence() as check:
            retained = self.directory.with_name("retained-directory")
            self.directory.rename(retained)
            self.directory.mkdir(mode=0o700)
            with self.assertRaisesRegex(RuntimeError, "attachment"):
                check()
            self.assertTrue(retained.exists())

    def test_parent_symlink_does_not_create_or_remove_outside_fixed_namespace(self):
        import shutil
        shutil.rmtree(self.directory.parent)
        outside = self.state / "outside"
        outside.mkdir(mode=0o700)
        self.directory.parent.symlink_to(outside, target_is_directory=True)
        with self.assertRaises(OSError):
            with manager.native_fixture_stop_fence():
                self.fail("unsafe namespace admitted")
        self.assertEqual(list(outside.iterdir()), [])

    def test_journal_inode_change_during_read_retains_engine(self):
        from unittest.mock import patch
        self.journal()
        original = manager.os.read
        def read(fd, size):
            raw = original(fd, size)
            replacement = self.directory / "replacement.json"
            replacement.write_bytes(raw)
            replacement.chmod(0o600)
            replacement.replace(self.directory / "current.json")
            return raw
        with patch.object(manager.os, "read", side_effect=read):
            with self.assertRaisesRegex(RuntimeError, "custody"):
                with manager.native_fixture_stop_fence():
                    self.fail("replaced journal admitted")

    def test_failed_stop_keeps_fence_until_return_and_never_retries(self):
        import fcntl, subprocess
        from unittest.mock import patch
        self.journal()
        def stop(args, timeout=15):
            with self.lock.open("r+") as other:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            raise subprocess.TimeoutExpired(args, timeout)
        with patch.object(manager, "run", side_effect=stop) as run:
            with self.assertRaises(subprocess.TimeoutExpired):
                manager.tick([])
            run.assert_called_once()
        # This proves only local descriptor release. The queued systemd stop
        # can still be running; the driver's readiness owner must reject it.
        with self.lock.open("r+") as other:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)


if __name__ == "__main__":
    unittest.main()
