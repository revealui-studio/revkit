"""Synthetic transport and actual shell/process deadline tests; no network credentials."""
import contextlib
import email.message
import io
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch
import urllib.request
import urllib.response

from test_probe import probe, ROOT, TOKEN, NEGOTIATION, PROBE_SOURCE


class SyntheticHTTPS(urllib.request.HTTPSHandler):
    def __init__(self, redirect=False):
        super().__init__()
        self.requests = []
        self.redirect = redirect

    def https_open(self, request):
        self.requests.append(request)
        headers = email.message.Message()
        headers["Content-Type"] = "application/json"
        if self.redirect:
            headers["Location"] = "https://foreign.invalid/api/mcp"
            response = urllib.response.addinfourl(io.BytesIO(b""), headers, request.full_url, 302)
        else:
            body = json.loads(request.data)
            if body["method"] == "initialize":
                data = {"jsonrpc": "2.0", "id": 1, "result": NEGOTIATION}
                code = 200
            elif body["method"] == "tools/list":
                data = {"jsonrpc": "2.0", "id": 2,
                        "result": {"tools": [{"name": "synthetic-read", "inputSchema": {}}]}}
                code = 200
            else:
                data, code = {}, 202
            response = urllib.response.addinfourl(io.BytesIO(json.dumps(data).encode()), headers,
                                                 request.full_url, code)
        response.msg = "synthetic"
        return response


class TransportWrapperTests(unittest.TestCase):
    def test_actual_opener_protocol_and_redirect(self):
        original_build = urllib.request.build_opener
        for redirect in (False, True):
            transport = SyntheticHTTPS(redirect)
            def build(*handlers):
                return original_build(urllib.request.ProxyHandler({}), transport, *handlers)
            with self.subTest(redirect=redirect), \
                    patch.dict(os.environ, {"REVEALUI_MCP_TOKEN": TOKEN,
                                            "REVEALUI_MCP_URL": "https://synthetic.invalid/api/mcp"}), \
                    patch.object(probe.urllib.request, "build_opener", side_effect=build), \
                    contextlib.redirect_stdout(io.StringIO()):
                if redirect:
                    with self.assertRaises(probe.ProbeFailure):
                        probe.run()
                    self.assertEqual(len(transport.requests), 1)
                else:
                    probe.run()
                    self.assertEqual(len(transport.requests), 3)
                self.assertEqual(transport.requests[0].get_header("Authorization"), "Bearer " + TOKEN)

    def test_embedded_bytes_match(self):
        shell = (ROOT / "shell/bin/revealui-mcp-smoke.sh").read_bytes()
        embedded = shell.split(b"exec python3 - <<'PY_MCP'\n", 1)[1].split(b"PY_MCP\nSH_MCP\n", 1)[0]
        self.assertEqual(embedded, PROBE_SOURCE.read_bytes())

    def test_whole_wrapper_kills_sigterm_resistant_children(self):
        # Event driven, not wall-clock driven. The resistant child writes a
        # ready file only after it ignores TERM. The test then fires the
        # deadline by signalling timeout, which handles an external TERM the
        # same way as an expired deadline: TERM to the command, then KILL
        # after --kill-after. The ceilings below are generous safety nets
        # for a hung run, not timing assertions.
        ceiling = 60
        real_timeout = shutil.which("timeout")
        self.assertIsNotNone(real_timeout)
        for phase in ("vault", "http"):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                (root / "bin").mkdir()
                (root / "lib").mkdir()
                helper = root / "bin/revealui-mcp-smoke.sh"
                shutil.copyfile(ROOT / "shell/bin/revealui-mcp-smoke.sh", helper)
                timeout_pid_file = root / "timeout.pid"
                ready_file = root / "child.ready"
                # Check exact production deadline arguments. Keep the real
                # grace kill short, and replace the 60s deadline with an
                # explicit trigger from the test once the child is ready.
                timer = root / "bin/timeout"
                timer.write_text('#!/bin/bash\nset -eu\n'
                                 'test "$1" = --kill-after=5s\ntest "$2" = 60s\nshift 2\n'
                                 'echo "$$" > "$TEST_TIMEOUT_PID.tmp"\n'
                                 'mv "$TEST_TIMEOUT_PID.tmp" "$TEST_TIMEOUT_PID"\n'
                                 f'exec {real_timeout} --kill-after=0.2s 3600s "$@"\n')
                timer.chmod(0o755)
                hang = root / "bin/hang"
                hang.write_text('#!/usr/bin/python3\nimport signal,time,os\n'
                                'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                                'ready = os.environ["TEST_CHILD_READY"]\n'
                                'open(ready + ".tmp", "w").write(str(os.getpid()))\n'
                                'os.replace(ready + ".tmp", ready)\n'
                                'while True: time.sleep(0.1)\n')
                hang.chmod(0o755)
                loader = root / "lib/revealui-mcp-env.sh"
                if phase == "vault":
                    loader.write_text('_revealui_mcp_env_load() { hang; }\n')
                else:
                    loader.write_text('_revealui_mcp_env_load() { export REVEALUI_MCP_TOKEN=synthetic; }\n')
                    shutil.copyfile(hang, root / "bin/python3")
                    (root / "bin/python3").chmod(0o755)
                process = subprocess.Popen(["bash", str(helper)],
                                           env={**os.environ, "PATH": str(root / "bin") + ":/usr/bin:/bin",
                                                "TEST_CHILD_READY": str(ready_file),
                                                "TEST_TIMEOUT_PID": str(timeout_pid_file)},
                                           stdin=subprocess.DEVNULL,
                                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           start_new_session=True)
                child_pid = timeout_pid = None
                try:
                    deadline = time.monotonic() + ceiling
                    while not ready_file.exists():
                        self.assertIsNone(process.poll(), "wrapper exited before the child was ready")
                        self.assertLess(time.monotonic(), deadline, "resistant child never became ready")
                        time.sleep(0.05)
                    child_pid = int(ready_file.read_text())
                    timeout_pid = int(timeout_pid_file.read_text())
                    os.kill(timeout_pid, signal.SIGTERM)
                    process.communicate(timeout=ceiling)
                    self.assertIn(process.returncode, (137, -9))
                    self.assertTrue(self._wait_dead(child_pid, ceiling),
                                    "SIGTERM-resistant child survived the wrapper deadline")
                finally:
                    for pgid in (process.pid, timeout_pid):
                        if pgid:
                            with contextlib.suppress(ProcessLookupError, PermissionError):
                                os.killpg(pgid, signal.SIGKILL)
                    if child_pid:
                        with contextlib.suppress(ProcessLookupError, PermissionError):
                            os.kill(child_pid, signal.SIGKILL)
                    process.wait(timeout=ceiling)
                    for stream in (process.stdout, process.stderr):
                        if stream:
                            stream.close()

    @staticmethod
    def _wait_dead(pid, ceiling):
        stat = Path("/proc") / str(pid) / "stat"
        deadline = time.monotonic() + ceiling
        while time.monotonic() < deadline:
            try:
                state = stat.read_text().rsplit(")", 1)[1].split()[0]
            except (FileNotFoundError, ProcessLookupError):
                return True
            if state in ("Z", "X"):
                return True
            time.sleep(0.05)
        return False

    def test_macos_coreutils_timeout_name(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "dirname").symlink_to(shutil.which("dirname"))
            timer = root / "gtimeout"
            timer.write_text('#!/bin/bash\nset -eu\n'
                             'test "$1" = --kill-after=5s\ntest "$2" = 60s\n'
                             'test "$3" = bash\nprintf "gtimeout admitted\\n"\n')
            timer.chmod(0o755)
            result = subprocess.run(
                [shutil.which("bash"), str(ROOT / "shell/bin/revealui-mcp-smoke.sh")],
                env={"PATH": str(root)}, text=True, capture_output=True, timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("gtimeout admitted", result.stdout)


if __name__ == "__main__":
    unittest.main()
