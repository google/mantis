# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Regression tests for dynamic sandbox evidence gates, split-plane isolation,
remote transport/telemetry safety, and guest boot failure handling."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sqlite3
import sys
import tempfile
from unittest import IsolatedAsyncioTestCase, mock
import unittest

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from google.adk.environment import ExecutionResult

from core.budget import BudgetConfig, BudgetController
from core.context import RunContext, current_run_context
from core.database import init_db, read_findings
from core.environments.base import BaseEnvironment
from core.environments.gce_env import GceEnvironment
from core.environments.gvisor_env import GvisorEnvironment
from core.environments.microsandbox_env import MicrosandboxEnvironment
import core.environments.microsandbox_env as msb_mod
from core.environments.remote_env import RemoteTargetEnvironment
from tools.research_tools import list_files as tool_list_files
from tools.research_tools import read_file as tool_read_file
from tools.research_tools import record_patch
from tools.sandbox_tools import (
    MANTIS_SENTINEL_TOKEN,
    _guest_file_reader,
    apply_patch,
    check_reached_sink_evidence,
    poc_ran,
    run_sandbox,
    run_sandbox_with_evidence,
)


def _insert_confirmed_finding(db_path: str, run_id: str, title: str, filepath: str = "app.py") -> int:
    init_db(db_path)
    with sqlite3.connect(db_path) as conn:
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
        row_data = {
            "run_id": run_id,
            "filepath": filepath,
            "title": title,
            "description": "eval(x)",
            "vulnerability_class": "Code Injection",
            "severity": "HIGH",
            "confidence": "HIGH",
            "status": "dynamic_confirmed",
            "evidence_tier": "dynamic_confirmed",
            "campaign": filepath,
            "scope_path": filepath,
        }
        row_data = {k: v for k, v in row_data.items() if k in cols}
        keys = list(row_data.keys())
        cur = conn.execute(
            f"INSERT INTO findings ({', '.join(keys)}) VALUES ({', '.join('?' for _ in keys)})",
            [row_data[k] for k in keys],
        )
        conn.commit()
        return int(cur.lastrowid)


class _StubDynamicEnv(BaseEnvironment):
    """Minimal in-memory BaseEnvironment double for deterministic gate testing."""

    def __init__(self, exec_fn, files=None, read_err=None):
        super().__init__()
        self._exec_fn = exec_fn
        self._files = dict(files or {})
        self._read_err = read_err
        self.is_initialized = True
        self.last_env = None

    @property
    def working_dir(self) -> Path:
        return Path("/workspace")

    async def initialize(self) -> None:
        self.is_initialized = True

    async def close(self) -> None:
        pass

    async def execute(self, command: str, *, timeout=None) -> ExecutionResult:
        self.last_env = self._consume_exec_env() if hasattr(self, "_consume_exec_env") else None
        return await self._exec_fn(command, timeout, self.last_env, self._files)

    async def read_file(self, path: Path) -> bytes:
        if self._read_err is not None:
            raise self._read_err
        key = str(path)
        if key not in self._files:
            raise FileNotFoundError(key)
        val = self._files[key]
        return val.encode("utf-8") if isinstance(val, str) else bytes(val)

    async def write_file(self, path: Path, content) -> None:
        self._files[str(path)] = content.encode("utf-8") if isinstance(content, str) else bytes(content)

    async def list_files(self, directory: str = ""):
        if self._read_err is not None:
            raise self._read_err
        return sorted(self._files.keys())

    async def apply_patch(self, diff: str) -> str:
        return "exit=0\npatched"

    async def preflight(self) -> None:
        pass


class SandboxGateInvariantsTest(IsolatedAsyncioTestCase):
    """Tests for sandbox-local-2, sandbox-local-10, sandbox-remote-1, sandbox-remote-4,
    sandbox-local-4, and sandbox-local-9."""

    async def test_echoed_sentinel_in_stdout_rejected_while_guest_sidecar_confirms(self):
        async def exec_echo_400(cmd, timeout, env_vars, files):
            return ExecutionResult(
                stdout='HTTP/1.1 400 Bad Request\n{"error":"invalid path /api/MANTIS_REACHED_ENTRYPOINT"}',
                stderr="",
                exit_code=0,
                timed_out=False,
            )

        sb = _StubDynamicEnv(exec_echo_400)
        ctx = RunContext(jail_dir="/tmp", db_path="", active_node="reproducer", sandbox=sb)
        tok = current_run_context.set(ctx)
        try:
            res = await run_sandbox_with_evidence("python3 poc.py", sentinel_path="sentinel_1", finding_id=1)
            self.assertFalse(res["evidence_present"])
            self.assertFalse(ctx.sandbox_executed)
            self.assertFalse(ctx.finding_evidence["1"]["reproduced"])

            # Now write the nonce-bound sentinel to the defaulted sentinel_1 file inside guest
            async def exec_real_hit(cmd, timeout, env_vars, files):
                s_file = (env_vars or {}).get("MANTIS_SENTINEL_FILE", "sentinel_1")
                nonce = (env_vars or {}).get("MANTIS_SENTINEL_NONCE", "")
                token_line = f"{MANTIS_SENTINEL_TOKEN}:{nonce}\n" if nonce else f"{MANTIS_SENTINEL_TOKEN}\n"
                files[s_file] = token_line.encode("utf-8")
                return ExecutionResult(stdout="200 OK\n", stderr="", exit_code=0, timed_out=False)

            sb._exec_fn = exec_real_hit
            res_hit = await run_sandbox_with_evidence("python3 poc.py", finding_id=1)
            self.assertTrue(res_hit["evidence_present"], res_hit)
            self.assertTrue(ctx.sandbox_executed)
            self.assertTrue(ctx.finding_evidence["1"]["reproduced"])
        finally:
            current_run_context.reset(tok)

    async def test_a_sanitizer_crash_after_a_missing_file_warning_is_evidence_for_its_own_sink_only(self):
        warning = "warning: /etc/app.conf: No such file or directory\n"
        crash = ("==42==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
                 "    #0 0x4005d4 in parse_header /w/a.c:7\n")

        async def exec_crash(cmd, timeout, env_vars, files):
            return ExecutionResult(stdout="", stderr=warning + crash, exit_code=1, timed_out=False)

        for sink, want in (("parse_header", True), ("other_fn", False)):
            ctx = RunContext(jail_dir="/tmp", db_path="", active_node="reproducer", sandbox=_StubDynamicEnv(exec_crash))
            tok = current_run_context.set(ctx)
            try:
                res = await run_sandbox_with_evidence("./poc", finding_id=1, sink_symbol=sink)
            finally:
                current_run_context.reset(tok)
            self.assertEqual((res["evidence_present"], res["ran"]), (want, want), res)

    async def test_echoed_sentinel_in_patcher_stderr_does_not_fail_valid_patch(self):
        with tempfile.TemporaryDirectory() as td:
            db_p = str(Path(td) / "k.db")
            fid = _insert_confirmed_finding(db_p, "r1", "Code Injection")

            async def exec_patched_reject(cmd, timeout, env_vars, files):
                return ExecutionResult(
                    stdout="",
                    stderr="ValueError: invalid identifier 'MANTIS_REACHED_ENTRYPOINT'",
                    exit_code=1,
                    timed_out=False,
                )

            sb = _StubDynamicEnv(exec_patched_reject)
            ctx = RunContext(
                jail_dir=td,
                db_path=db_p,
                run_id="r1",
                target_file="app.py",
                active_node="patcher",
                sandbox=sb,
                sandbox_executed=True,
            )
            ctx.finding_evidence[str(fid)] = {
                "reproduced": True,
                "reattacked": False,
                "reattack_present": False,
                "sink_symbol": "",
                "reason": "",
            }
            tok = current_run_context.set(ctx)
            try:
                res = await run_sandbox_with_evidence(
                    "python3 poc.py", sentinel_path=f"sentinel_{fid}", finding_id=fid
                )
                self.assertFalse(res["evidence_present"])
                patch_out = record_patch(
                    finding_id=fid,
                    patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-eval(x)\n+int(x)\n",
                    reattack_status="failed_to_bypass",
                    remediation="replaced eval with int",
                )
                self.assertIn("VERIFIED_SECURE", patch_out)
                saved = [f for f in read_findings(db_p, run_id="r1") if f["id"] == fid][0]
                self.assertEqual(saved["patch_status"], "VERIFIED_SECURE")
                self.assertEqual(saved["status"], "patch_verified")
            finally:
                current_run_context.reset(tok)

    async def test_non_repro_node_bare_run_sandbox_does_not_set_sandbox_executed(self):
        async def exec_cat_crash(cmd, timeout, env_vars, files):
            return ExecutionResult(
                stdout="==1==ERROR: AddressSanitizer: heap-buffer-overflow\n",
                stderr="",
                exit_code=1,
                timed_out=False,
            )

        ctx = RunContext(
            jail_dir="/tmp",
            db_path="",
            active_node="researcher",
            sandbox=_StubDynamicEnv(exec_cat_crash),
        )
        tok = current_run_context.set(ctx)
        try:
            await run_sandbox("cat crash.log")
            self.assertFalse(ctx.sandbox_executed)
        finally:
            current_run_context.reset(tok)

    async def test_unstarted_gce_and_gvisor_read_guest_file_never_reads_host_checkout(self):
        with tempfile.TemporaryDirectory() as td:
            planted = Path(td) / "sentinel_77"
            planted.write_text(f"{MANTIS_SENTINEL_TOKEN}\n", encoding="utf-8")

            gce = GceEnvironment.__new__(GceEnvironment)
            gce.target_path = td
            gce._workdir = Path("/workspace")
            gce._started = False
            gce.is_initialized = False

            gv = GvisorEnvironment.__new__(GvisorEnvironment)
            gv.target_path = td
            gv._workdir = Path("/workspace")
            gv._started = False
            gv.is_initialized = False

            for env in (gce, gv):
                reader = _guest_file_reader(env)
                with self.assertRaises(FileNotFoundError):
                    await reader(Path("sentinel_77"))

    def test_sidecar_precedes_enoent_and_launcher_anchored_poc_ran_and_go_rust_panics(self):
        # Sidecar sentinel written before post-sink ENOENT still counts as reached-sink proof
        ok1, _ = check_reached_sink_evidence(
            "FileNotFoundError: [Errno 2] No such file or directory",
            1,
            sentinel_content=MANTIS_SENTINEL_TOKEN,
        )
        ok127, _ = check_reached_sink_evidence(
            "sh: 1: post_hook: No such file or directory",
            127,
            sentinel_content=MANTIS_SENTINEL_TOKEN,
        )
        self.assertTrue(ok1)
        self.assertTrue(ok127)

        # Patched target raising FileNotFoundError or ast.literal_eval SyntaxError inside a real
        # staged target file (verified via _host_has) counts as poc_ran=True, whereas frames in
        # PoC scripts themselves (outside staged tree or invoked by command) remain False.
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "app.py").write_text("def run_cmd(x):\n    pass\n", encoding="utf-8")
            (Path(td) / "exploit.py").write_text("import missing_dep\n", encoding="utf-8")
            self.assertTrue(
                poc_ran(
                    'Traceback (most recent call last):\n'
                    '  File "workspace/repro_1.py", line 4, in <module>\n'
                    '  File "/workspace/app.py", line 14, in run_cmd\n'
                    "FileNotFoundError: [Errno 2] No such file or directory: 'id; touch /tmp/x'",
                    1,
                    command="python3 workspace/repro_1.py",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )
            self.assertTrue(
                poc_ran(
                    'Traceback (most recent call last):\n'
                    '  File "workspace/repro_1.py", line 4, in <module>\n'
                    '  File "/workspace/app.py", line 9, in parse_expr\n'
                    '  File "<unknown>", line 1\n'
                    "SyntaxError: invalid syntax",
                    1,
                    command="python3 workspace/repro_1.py",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )
            # Negative cases: PoC script frames, cd failures, Go stat/open missing files
            self.assertFalse(
                poc_ran(
                    'Traceback (most recent call last):\n'
                    '  File "/app/poc_3.py", line 1, in <module>\n'
                    "ModuleNotFoundError: No module named 'requests'",
                    1,
                    command="python3 /app/poc_3.py",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )
            self.assertFalse(
                poc_ran(
                    'Traceback (most recent call last):\n'
                    '  File "/workspace/target/poc.py", line 2\n'
                    "SyntaxError: invalid syntax",
                    1,
                    command="python3 /workspace/target/poc.py",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )
            self.assertFalse(
                poc_ran(
                    'Traceback (most recent call last):\n'
                    '  File "exploit.py", line 1, in <module>\n'
                    "ImportError: cannot import name 'foo'",
                    1,
                    command="python3 exploit.py",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )
            self.assertFalse(
                poc_ran(
                    "bash: line 1: cd: workspace/repro_3: No such file or directory",
                    1,
                    command="cd workspace/repro_3 && python3 poc.py",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )
            self.assertFalse(
                poc_ran(
                    "sh: 1: cd: can't cd to workspace/repro_3",
                    2,
                    command="cd workspace/repro_3 && python3 poc.py",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )
            self.assertFalse(
                poc_ran(
                    "stat poc.go: no such file or directory",
                    1,
                    command="go run poc.go",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )
            self.assertFalse(
                poc_ran(
                    "open cmd/poc.go: no such file or directory",
                    1,
                    command="go run cmd/poc.go",
                    jail_dir=td,
                    workdir="/workspace",
                )
            )

        # Frameless or launcher/harness setup failures remain False
        self.assertFalse(poc_ran("ModuleNotFoundError: No module named 'requests'", 1))
        self.assertFalse(poc_ran("sh: 1: pytest: command not found", 127))
        self.assertFalse(
            poc_ran(
                "python3: can't open file '/workspace/workspace/repro_1.py': [Errno 2] No such file or directory",
                2,
            )
        )
        # Guest target exiting 255 via sys.exit(-1) without SANDBOX-ERROR is a real run
        self.assertTrue(poc_ran("input rejected\n", 255))

        # Go panic backtrace corroboration (exit 2) — requires goroutine header + .go:line frame
        go_trace = (
            "panic: runtime error: index out of range [3] with length 0\n\n"
            "goroutine 1 [running]:\n"
            "example.com/pkg/parser.ParseHeader({0xc0000140c0, 0x0, 0x0})\n"
            "\t/workspace/pkg/parser/header.go:42 +0x45\n"
            "main.main()\n"
            "\t/workspace/cmd/server/main.go:12 +0x25\n"
        )
        self.assertTrue(check_reached_sink_evidence(go_trace, 2, sink_symbol="ParseHeader")[0])
        self.assertFalse(check_reached_sink_evidence(go_trace, 2, sink_symbol="UnrelatedSink")[0])
        self.assertFalse(
            check_reached_sink_evidence("panic: boom\n\n1: run_query\n", 2, sink_symbol="run_query")[0]
        )
        self.assertFalse(
            check_reached_sink_evidence(
                "panic: boom\nmain.run_query()\n\t/workspace/main.go:10\n",
                2,
                sink_symbol="run_query",
            )[0]
        )

        # Rust panic backtrace corroboration — requires exit 101 + panic header + stack backtrace:
        rust_trace = (
            "thread 'main' panicked at src/parser.rs:10:5:\n"
            "index out of bounds: the len is 0 but the index is 3\n"
            "stack backtrace:\n"
            "   0: rust_begin_unwind\n"
            "   1: core::panicking::panic_bounds_check\n"
            "   2: target_crate::parser::parse_frame\n"
            "             at ./src/parser.rs:10:5\n"
        )
        self.assertTrue(check_reached_sink_evidence(rust_trace, 101, sink_symbol="parse_frame")[0])
        self.assertFalse(check_reached_sink_evidence(rust_trace, 101, sink_symbol="other_fn")[0])

        # Go prints a method as main.(*T).M, or main.T.M for a value receiver.
        for frame in ("main.(*Parser).ParseHeader(0x0?, 0x0?)", "main.Parser.ParseHeader({0x0, 0x0})"):
            go_method = go_trace.replace("example.com/pkg/parser.ParseHeader({0xc0000140c0, 0x0, 0x0})", frame)
            self.assertIn(frame, go_method)
            self.assertTrue(check_reached_sink_evidence(go_method, 2, sink_symbol="ParseHeader")[0], frame)
            self.assertFalse(check_reached_sink_evidence(go_method, 2, sink_symbol="Parser")[0], frame)

        # Current Rust prints the thread id, and an impl method as <T>::m.
        rust_now = rust_trace.replace("'main' panicked", "'main' (4549953) panicked")
        self.assertTrue(check_reached_sink_evidence(rust_now, 101, sink_symbol="parse_frame")[0])
        rust_method = rust_now.replace("target_crate::parser::parse_frame", "<target_crate::Parser>::parse_frame")
        self.assertTrue(check_reached_sink_evidence(rust_method, 101, sink_symbol="parse_frame")[0])
        self.assertFalse(check_reached_sink_evidence(rust_method, 101, sink_symbol="other_fn")[0])
        frame = "target_crate::parser::parse_frame"
        self.assertIn(frame, rust_now)
        for shown in ("a" * 300 + "::parse_frame", frame + " " * 9, frame + "::h0123456789abcdef" + " " * 9,
                      frame + "\t" * 9, "<target_crate::Parser as core::Trait<u8, &str>>::parse_frame"):
            self.assertTrue(
                check_reached_sink_evidence(rust_now.replace(frame, shown), 101, sink_symbol="parse_frame")[0], shown)
        # A numbered line of prose is not a frame.
        prose = "thread 'main' panicked at src/x.rs:1:1:\nboom\nstack backtrace:\n   1: failed to call mod::parse_frame\n"
        self.assertFalse(check_reached_sink_evidence(prose, 101, sink_symbol="parse_frame")[0])
        self.assertFalse(
            check_reached_sink_evidence(
                "thread 'main' panicked at src/x.rs:1:1:\nboom\n   3: run_query\n",
                1,
                sink_symbol="run_query",
            )[0]
        )
        self.assertFalse(
            check_reached_sink_evidence(
                "thread 'main' panicked at src/x.rs:1:1:\nboom\n   3: run_query\n",
                101,
                sink_symbol="run_query",
            )[0]
        )
        self.assertFalse(
            check_reached_sink_evidence(
                "thread 'main' panicked at src/x.rs:1:1:\nboom\nstack backtrace:\n   3: run_query\n",
                1,
                sink_symbol="run_query",
            )[0]
        )

    async def test_reattack_timeout_and_ssh_error_fail_closed_and_apply_patch_invalidates(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            local_src, remote_wd = td_p / "src", td_p / "remote"
            local_src.mkdir()
            remote_wd.mkdir()
            (local_src / "app.py").write_text("def handle(x):\n    return eval(x)\n", encoding="utf-8")
            (remote_wd / "app.py").write_text("def handle(x):\n    return eval(x)\n", encoding="utf-8")

            db_p = str(td_p / "remote.db")
            fid_timeout = _insert_confirmed_finding(db_p, "r1", "Timeout Reattack")
            fid_ssh = _insert_confirmed_finding(db_p, "r1", "SSH 255 Reattack")
            fid_stale = _insert_confirmed_finding(db_p, "r1", "Stale Patch Reattack")

            rem_env = RemoteTargetEnvironment(
                str(local_src),
                transport="exec",
                workdir=str(remote_wd),
                exec_argv=["/bin/sh", "-c"],
                timeout_seconds=1,
            )
            ctx = RunContext(
                jail_dir=str(local_src),
                db_path=db_p,
                run_id="r1",
                target_file="app.py",
                active_node="patcher",
                sandbox=rem_env,
                sandbox_executed=True,
            )
            for fid in (fid_timeout, fid_ssh, fid_stale):
                ctx.finding_evidence[str(fid)] = {
                    "reproduced": True,
                    "reattacked": False,
                    "reattack_present": False,
                    "sink_symbol": "",
                    "reason": "",
                }
            tok = current_run_context.set(ctx)
            try:
                # 1. Re-attack #1 bypasses patch (writes sidecar sentinel); Re-attack #2 times out -> stays VERIFICATION_FAILED!
                await run_sandbox_with_evidence(
                    f"printf '%s\\n' '{MANTIS_SENTINEL_TOKEN}' > sentinel_{fid_timeout}",
                    sentinel_path=f"sentinel_{fid_timeout}",
                    finding_id=fid_timeout,
                )
                self.assertTrue(ctx.finding_evidence[str(fid_timeout)]["reattack_present"])
                await run_sandbox_with_evidence("sleep 3", finding_id=fid_timeout)
                self.assertTrue(ctx.finding_evidence[str(fid_timeout)]["reattack_present"])
                out_t = record_patch(
                    finding_id=fid_timeout,
                    patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
                    reattack_status="failed_to_bypass",
                )
                self.assertIn("VERIFICATION_FAILED", out_t)

                # 2. Clean re-attack followed by apply_patch invalidates prior reattacked state until re-run!
                await run_sandbox_with_evidence("true", finding_id=fid_stale)
                self.assertTrue(ctx.finding_evidence[str(fid_stale)]["reattacked"])
                await apply_patch(
                    "--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def handle(x):\n-    return eval(x)\n+    return int(x)\n"
                )
                self.assertFalse(ctx.finding_evidence[str(fid_stale)]["reattacked"])
                out_stale = record_patch(
                    finding_id=fid_stale,
                    patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
                    reattack_status="failed_to_bypass",
                )
                self.assertIn("VERIFICATION_INCOMPLETE", out_stale)
            finally:
                current_run_context.reset(tok)
                await rem_env.close()

            # 3. SSH exit 255 transport failure emits SANDBOX-ERROR and never certifies VERIFIED_SECURE
            async def fake_ssh_255(cmd, timeout, env_vars, files):
                return ExecutionResult(
                    stdout="",
                    stderr="SANDBOX-ERROR: SSH transport failed (exit=255): ssh: connect to host 10.0.0.5 port 22: Connection timed out",
                    exit_code=255,
                    timed_out=False,
                )

            ctx_ssh = RunContext(
                jail_dir=str(local_src),
                db_path=db_p,
                run_id="r1",
                target_file="app.py",
                active_node="patcher",
                sandbox=_StubDynamicEnv(fake_ssh_255),
                sandbox_executed=True,
            )
            ctx_ssh.finding_evidence[str(fid_ssh)] = {
                "reproduced": True,
                "reattacked": False,
                "reattack_present": False,
                "sink_symbol": "",
                "reason": "",
            }
            tok2 = current_run_context.set(ctx_ssh)
            try:
                await run_sandbox_with_evidence("python3 poc.py", finding_id=fid_ssh)
                out_ssh = record_patch(
                    finding_id=fid_ssh,
                    patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
                    reattack_status="failed_to_bypass",
                )
                self.assertIn("VERIFICATION_INCOMPLETE", out_ssh)
            finally:
                current_run_context.reset(tok2)

            rows = {f["id"]: f for f in read_findings(db_p, run_id="r1")}
            self.assertEqual(rows[fid_timeout]["patch_status"], "VERIFICATION_FAILED")
            self.assertEqual(rows[fid_ssh]["patch_status"], "VERIFICATION_INCOMPLETE")
            self.assertNotEqual(rows[fid_ssh]["status"], "patch_verified")

    async def test_unscoped_log_cmd_stripped_for_gates_and_log_file_delta_captures_new_crash(self):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            local_src, remote_wd = td_p / "src", td_p / "remote"
            local_src.mkdir()
            remote_wd.mkdir()
            (local_src / "app.py").write_text("x = 1\n", encoding="utf-8")
            (remote_wd / "app.py").write_text("x = 1\n", encoding="utf-8")
            log_file = remote_wd / "service.log"
            log_file.write_text(
                "==42==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014\n",
                encoding="utf-8",
            )
            db_p = str(td_p / "log.db")
            fid = _insert_confirmed_finding(db_p, "r1", "LogCmd Patch")

            rem_log = RemoteTargetEnvironment(
                str(local_src),
                transport="exec",
                workdir=str(remote_wd),
                exec_argv=["/bin/sh", "-c"],
                log_cmd=f"tail -n 100 {log_file}",
                timeout_seconds=5,
            )
            # Direct execute() preserves [REMOTE TARGET TELEMETRY] for operator/LLM debugging
            direct = await rem_log.execute("echo poc-ran")
            self.assertIn("[REMOTE TARGET TELEMETRY]", direct.stdout)

            # Reproducer no-op is NOT fooled by stale ASan line in unscoped log_cmd
            ctx_r = RunContext(
                jail_dir=str(local_src), db_path=db_p, run_id="r1", target_file="app.py",
                active_node="reproducer", sandbox=rem_log,
            )
            tok = current_run_context.set(ctx_r)
            try:
                v_res = await run_sandbox_with_evidence("true", finding_id=999)
                self.assertFalse(v_res["evidence_present"])
            finally:
                current_run_context.reset(tok)

            # Patcher clean re-attack succeeds as VERIFIED_SECURE despite stale ASan line in log_cmd
            ctx_p = RunContext(
                jail_dir=str(local_src), db_path=db_p, run_id="r1", target_file="app.py",
                active_node="patcher", sandbox=rem_log, sandbox_executed=True,
            )
            ctx_p.finding_evidence[str(fid)] = {
                "reproduced": True, "reattacked": False, "reattack_present": False, "sink_symbol": "", "reason": ""
            }
            tok = current_run_context.set(ctx_p)
            try:
                await run_sandbox_with_evidence("true", finding_id=fid)
                p_out = record_patch(
                    finding_id=fid,
                    patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
                    reattack_status="failed_to_bypass",
                )
                self.assertIn("VERIFIED_SECURE", p_out)
            finally:
                current_run_context.reset(tok)
                await rem_log.close()

            # Cursor-scoped log_file delta ignores pre-existing crash and detects fresh crash appended during execute()
            rem_delta = RemoteTargetEnvironment(
                str(local_src),
                transport="exec",
                workdir=str(remote_wd),
                exec_argv=["/bin/sh", "-c"],
                log_file=str(log_file),
                timeout_seconds=5,
            )
            ctx_d = RunContext(
                jail_dir=str(local_src), db_path=db_p, run_id="r1", target_file="app.py",
                active_node="reproducer", sandbox=rem_delta,
            )
            tok = current_run_context.set(ctx_d)
            try:
                noop_delta = await run_sandbox_with_evidence("true", finding_id=888)
                self.assertFalse(noop_delta["evidence_present"])

                fresh_crash = await run_sandbox_with_evidence(
                    f"printf '==99==ERROR: AddressSanitizer: use-after-free\\n' >> {log_file}",
                    finding_id=888,
                )
                self.assertTrue(fresh_crash["evidence_present"], fresh_crash)
            finally:
                current_run_context.reset(tok)
                await rem_delta.close()

    async def test_boot_stage_failures_surface_sandbox_error_clean_container_and_lock_msb(self):
        # 1. Broken dynamic sandbox surfaces SANDBOX-ERROR: on read_file & list_files
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "vuln.py").write_text("x = 1\n", encoding="utf-8")

            async def dummy_exec(cmd, timeout, env_vars, files):
                return ExecutionResult(stdout="", stderr="", exit_code=0, timed_out=False)

            broken = _StubDynamicEnv(dummy_exec, read_err=RuntimeError("docker run failed: runtime runsc not found"))
            ctx = RunContext(jail_dir=td, db_path="", active_node="researcher", sandbox=broken)
            tok = current_run_context.set(ctx)
            try:
                rf = await tool_read_file("vuln.py")
                lf = await tool_list_files("")
                self.assertTrue(rf.startswith("SANDBOX-ERROR:"), rf)
                self.assertTrue(lf.startswith("SANDBOX-ERROR:"), lf)
            finally:
                current_run_context.reset(tok)

        # 2. GvisorEnvironment cleans up created container if staging raises before _started = True
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "vuln.py").write_text("x = 1\n", encoding="utf-8")
            gv = GvisorEnvironment.__new__(GvisorEnvironment)
            gv.target_path = td
            gv.image = "mantis-sandbox:latest"
            gv.runtime = "runsc"
            gv.timeout = 10
            gv._workdir = Path("/workspace")
            gv.tool = "docker"
            gv.container_name = "mantis-gv-stageleaktest"
            gv._started = False
            gv.is_initialized = False
            gv._lock = asyncio.Lock()

            seen_cmds = []

            def fake_run_cmd(argv, stdin=None, timeout=None):
                seen_cmds.append(list(argv))
                return 0, ""

            gv._run_cmd = fake_run_cmd
            with mock.patch("core.environments.staging.stage_to_directory", side_effect=RuntimeError("staging budget exceeded")):
                with self.assertRaises(RuntimeError):
                    await gv._ensure()
            self.assertTrue(
                any(cmd[:3] == ["docker", "rm", "-f"] and "mantis-gv-stageleaktest" in cmd for cmd in seen_cmds),
                f"Expected docker rm -f on staging failure; saw {seen_cmds}",
            )

        # 3. MicrosandboxEnvironment._ensure() serializes concurrent callers with asyncio.Lock (1 VM booted)
        created_vms = []

        class _FakeFs:
            async def mkdir(self, p):
                pass

            async def copy_from_host(self, s, d):
                pass

            async def write(self, p, data):
                pass

        class _FakeSb:
            def __init__(self, name):
                self.name = name
                self.fs = _FakeFs()
                self.stopped = False

            async def shell(self, cmd, cwd=None, timeout=None):
                class _O:
                    stdout_text = ""
                    stderr_text = ""
                    exit_code = 0

                return _O()

            async def stop(self, timeout=None):
                self.stopped = True

            async def destroy(self, force=False, timeout=None):
                pass

        async def fake_create(**kw):
            await asyncio.sleep(0.04)
            vm = _FakeSb(kw.get("name", "vm"))
            created_vms.append(vm)
            return vm

        async def fake_remove(name):
            pass

        with (
            mock.patch.object(msb_mod.MsbSandbox, "create", side_effect=fake_create),
            mock.patch.object(msb_mod.MsbSandbox, "remove", side_effect=fake_remove),
            mock.patch.object(msb_mod, "verify_network_none_policy", return_value=None),
        ):
            menv = MicrosandboxEnvironment.__new__(MicrosandboxEnvironment)
            menv.target_path = ""
            menv.image = "mantis-sandbox:latest"
            menv.timeout = 30.0
            menv.memory = None
            menv.cpus = None
            menv._workdir = Path("/workspace")
            menv._sb = None
            menv._name = None
            menv._stage_error = None
            menv.is_initialized = False
            await asyncio.gather(menv._ensure(), menv._ensure())
            self.assertEqual(len(created_vms), 1)
            await menv.close()

    async def test_drive_campaign_credits_audit_code_reads_only_on_non_error_responses(self):
        import main as main_mod

        class _Part:
            def __init__(self, function_call=None, function_response=None):
                self.text = None
                self.function_call = function_call
                self.function_response = function_response

        class _FC:
            def __init__(self, cid, name, args):
                self.id = cid
                self.name = name
                self.args = args

        class _FR:
            def __init__(self, fid, name, response):
                self.id = fid
                self.name = name
                self.response = response

        class _Content:
            def __init__(self, parts):
                self.parts = parts

        class _NodeInfo:
            def __init__(self, path):
                self.path = path

        class _Event:
            def __init__(self, node_path, parts):
                self.author = node_path
                self.node_info = _NodeInfo(node_path)
                self.partial = False
                self.error_code = None
                self.usage_metadata = None
                self.actions = None
                self.content = _Content(parts)

        class _FakeRunner:
            def __init__(self, events):
                self._events = events

            async def run_async(self, **kw):
                for ev in self._events:
                    yield ev

        with tempfile.TemporaryDirectory() as td:
            vuln = Path(td) / "vuln.py"
            vuln.write_text("x = 1\n", encoding="utf-8")

            # Case 1: SANDBOX-ERROR on read_file -> task fails and audit_code_reads stays 0
            ctrl_fail = BudgetController(config=BudgetConfig(), run_id="r_fail")
            events_fail = [
                _Event("researcher", [_Part(function_call=_FC("c1", "read_file", {"filepath": "vuln.py"}))]),
                _Event(
                    "researcher",
                    [_Part(function_response=_FR("c1", "read_file", {"result": "SANDBOX-ERROR: container dead"}))],
                ),
            ]
            ctx_fail = RunContext(jail_dir=td, db_path="", target_file=td, run_id="r_fail")
            tok1 = current_run_context.set(ctx_fail)
            try:
                failed = await main_mod._drive_campaign(
                    _FakeRunner(events_fail),
                    "sess_fail",
                    None,
                    None,
                    filepath=td,
                    run_id="r_fail",
                    db_path="",
                    status_map=None,
                    budget_controller=ctrl_fail,
                    transcript=None,
                )
            finally:
                current_run_context.reset(tok1)
            self.assertTrue(failed)
            self.assertEqual(ctrl_fail.audit_code_reads, 0)

            # Case 2: Successful fenced read_file -> task succeeds and audit_code_reads == 1
            ctrl_ok = BudgetController(config=BudgetConfig(), run_id="r_ok")
            events_ok = [
                _Event("researcher", [_Part(function_call=_FC("c2", "read_file", {"filepath": "vuln.py"}))]),
                _Event(
                    "researcher",
                    [
                        _Part(
                            function_response=_FR(
                                "c2",
                                "read_file",
                                {"result": "<<<UNTRUSTED_SOURCE_CODE_DATA_START>>>\nx = 1\n<<<UNTRUSTED_SOURCE_CODE_DATA_END>>>"},
                            )
                        )
                    ],
                ),
            ]
            ctx_ok = RunContext(jail_dir=td, db_path="", target_file=td, run_id="r_ok")
            tok2 = current_run_context.set(ctx_ok)
            try:
                failed_ok = await main_mod._drive_campaign(
                    _FakeRunner(events_ok),
                    "sess_ok",
                    None,
                    None,
                    filepath=td,
                    run_id="r_ok",
                    db_path="",
                    status_map=None,
                    budget_controller=ctrl_ok,
                    transcript=None,
                )
            finally:
                current_run_context.reset(tok2)
            self.assertFalse(failed_ok)
            self.assertEqual(ctrl_ok.audit_code_reads, 1)

    async def test_reproducer_bare_crash_and_wrong_sink_crash_never_promote_lone_finding(self):
        """p2-sandbox-gates-1: neither a bare run_sandbox crash in reproducer nor an
        unrelated-sink crash inside run_sandbox_with_evidence may set sandbox_executed
        or stamp a lone open finding dynamic_confirmed."""
        from core.database import read_findings, write_findings
        from core.graph_loader import apply_completion_stamp

        with tempfile.TemporaryDirectory() as td:
            db_p = str(Path(td) / "repro_gate.db")
            init_db(db_p)
            write_findings(
                db_p,
                td,
                [
                    {
                        "title": "SQLi in parse_query",
                        "severity": "HIGH",
                        "status": "static_confirmed",
                        "description": "unparameterized SQL",
                        "line_numbers": [10],
                        "filepath": "app.py",
                        "cwe": "CWE-89",
                    }
                ],
                run_id="r-gate",
            )
            fid = read_findings(db_p, run_id="r-gate")[0]["id"]

            asan_wrong_sink = (
                "==77==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010\n"
                "    #0 0x401234 in unrelated_helper /workspace/helper.c:12\n"
            )

            async def exec_wrong_sink_crash(cmd, timeout, env_vars, files):
                return ExecutionResult(
                    stdout=asan_wrong_sink,
                    stderr="",
                    exit_code=1,
                    timed_out=False,
                )

            sb = _StubDynamicEnv(exec_wrong_sink_crash)
            ctx = RunContext(
                jail_dir=td,
                db_path=db_p,
                target_file=td,
                run_id="r-gate",
                active_node="reproducer",
                sandbox=sb,
            )
            tok = current_run_context.set(ctx)
            try:
                # 1. Bare run_sandbox inside reproducer sees crash -> sets bare_sandbox_crash_seen, NOT sandbox_executed.
                await run_sandbox("./compile_or_probe")
                self.assertTrue(ctx.bare_sandbox_crash_seen)
                self.assertFalse(ctx.sandbox_executed)
                self.assertEqual(apply_completion_stamp(ctx, "dynamic_confirmed", "reproducer"), [])

                # 2. run_sandbox_with_evidence with sink_symbol='parse_query' rejects unrelated_helper crash;
                # inner _run_sandbox_internal must NOT write unscoped sandbox_executed.
                ev_res = await run_sandbox_with_evidence(
                    "./poc",
                    sink_symbol="parse_query",
                    finding_id=fid,
                )
                self.assertFalse(ev_res["evidence_present"])
                self.assertFalse(ctx.sandbox_executed)
                self.assertFalse(ctx.finding_evidence[str(fid)]["reproduced"])
                self.assertEqual(apply_completion_stamp(ctx, "dynamic_confirmed", "reproducer"), [])

                # 3. Even if an earlier unattributed command had set sandbox_executed=True,
                # the lone finding's explicit reproduced=False record still blocks stamping.
                ctx.sandbox_executed = True
                self.assertEqual(apply_completion_stamp(ctx, "dynamic_confirmed", "reproducer"), [])
                self.assertEqual(read_findings(db_p, run_id="r-gate")[0]["status"], "static_confirmed")
            finally:
                current_run_context.reset(tok)

    async def test_reattack_rejects_broken_target_exit124_conn_refused_sentinel_read_error_exec_transport_and_unpatched_stage(self):
        """sandbox-remote-1: VERIFIED_SECURE requires an applied patch, healthy remote
        exec transport, readable sidecar sentinel, live target, and non-broken target syntax."""
        from core.graph_loader import _stamp_active_node
        import tools.research_tools as rt

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            local_src = td_p / "src"
            remote_wd = td_p / "remote"
            local_src.mkdir()
            remote_wd.mkdir()
            (local_src / "app.py").write_text("def handle(x):\n    return eval(x)\n", encoding="utf-8")
            (remote_wd / "app.py").write_text("def handle(x):\n    return eval(x)\n", encoding="utf-8")

            # A. poc_ran rejects exit 124, connection refused, and SyntaxError/ImportError in patched target files.
            self.assertFalse(poc_ran("timed out waiting for server\n", 124))
            self.assertFalse(poc_ran("ConnectionRefusedError: [Errno 111] Connection refused\n", 1))
            self.assertFalse(poc_ran("curl: (7) Failed to connect to 127.0.0.1 port 8080: Connection refused\n", 7))
            self.assertFalse(poc_ran("curl: (7) Failed to connect to 127.0.0.1 port 8080 after 0 ms: Couldn't connect to server\n", 7))
            self.assertFalse(poc_ran("curl: (28) Failed to connect to 10.0.0.5 port 8080 after 5002 ms: Timeout was reached\n", 28))
            self.assertFalse(poc_ran("curl: (6) Could not resolve host: target.invalid\n", 6))
            self.assertFalse(
                poc_ran(
                    'Traceback (most recent call last):\n'
                    '  File "workspace/repro_1.py", line 1, in <module>\n'
                    '    import app\n'
                    '  File "/workspace/app.py", line 2\n'
                    '    def broken(:\n'
                    'SyntaxError: invalid syntax\n',
                    1,
                    command="python3 workspace/repro_1.py",
                    jail_dir=str(local_src),
                    workdir="/workspace",
                )
            )
            self.assertFalse(
                poc_ran(
                    'Traceback (most recent call last):\n'
                    '  File "workspace/repro_1.py", line 1, in <module>\n'
                    '  File "/workspace/app.py", line 1, in <module>\n'
                    "ImportError: cannot import name 'sanitize' from 'missing'\n",
                    1,
                    command="python3 workspace/repro_1.py",
                    jail_dir=str(local_src),
                    workdir="/workspace",
                )
            )

            # B. Remote exec transport failure (both classifier and shell-ack handshake) emits SANDBOX-ERROR
            # and never certifies VERIFIED_SECURE.
            self.assertTrue(
                RemoteTargetEnvironment._is_remote_transport_failure(
                    "exec",
                    1,
                    'Error from server (NotFound): pods "target-0" not found',
                )
            )
            wrapper_flag = td_p / "drop_transport"
            wrapper_script = td_p / "exec_wrapper.sh"
            wrapper_script.write_text(
                f"#!/bin/sh\n"
                f"if [ -f '{wrapper_flag}' ]; then\n"
                f"  echo 'custom transport link down' >&2\n"
                f"  exit 1\n"
                f"fi\n"
                f"exec /bin/sh -c \"$1\"\n",
                encoding="utf-8",
            )
            wrapper_script.chmod(0o755)

            healthy_marker = remote_wd / ".service_alive"
            healthy_marker.write_text("ok\n", encoding="utf-8")

            rem_env = RemoteTargetEnvironment(
                str(local_src),
                transport="exec",
                workdir=str(remote_wd),
                exec_argv=[str(wrapper_script)],
                healthcheck_cmd=f"test -f {healthy_marker}",
                timeout_seconds=5,
            )
            await rem_env.initialize()

            db_p = str(td_p / "patch_gates.db")
            fid = _insert_confirmed_finding(db_p, "r1", "Remote Exec & Patch Gates")
            ctx = RunContext(
                jail_dir=str(local_src),
                db_path=db_p,
                run_id="r1",
                target_file="app.py",
                active_node="reproducer",
                sandbox=rem_env,
                sandbox_executed=True,
            )
            ctx.finding_evidence[str(fid)] = {
                "reproduced": True,
                "reattacked": False,
                "reattack_present": False,
                "sink_symbol": "",
                "reason": "",
            }
            tok = current_run_context.set(ctx)
            try:
                # Enter patcher stage via _stamp_active_node("patcher") -> patch_applied starts False.
                _stamp_active_node("patcher")
                self.assertIs(ctx.patch_applied, False)

                # 1. Re-attack BEFORE applying any patch must NOT count toward VERIFIED_SECURE.
                await run_sandbox_with_evidence("echo 'ok'", finding_id=fid)
                self.assertFalse(ctx.finding_evidence[str(fid)]["reattacked"])
                self.assertTrue(ctx.finding_evidence[str(fid)]["last_reattack_inconclusive"])
                out_unpatched = record_patch(
                    finding_id=fid,
                    patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def handle(x):\n-    return eval(x)\n+    return int(x)\n",
                    reattack_status="failed_to_bypass",
                )
                self.assertIn("VERIFICATION_INCOMPLETE", out_unpatched)

                # 2. Apply a real patch -> patch_applied becomes True.
                wr_res = await rt.write_file("app.py", "def handle(x):\n    return int(x)\n")
                self.assertIn("SUCCESS", wr_res)
                self.assertIs(ctx.patch_applied, True)

                # 3. Break the exec transport wrapper -> emits SANDBOX-ERROR, stays VERIFICATION_INCOMPLETE.
                wrapper_flag.write_text("down\n", encoding="utf-8")
                tr_res = await run_sandbox_with_evidence("echo 'attack'", finding_id=fid)
                self.assertIn("SANDBOX-ERROR", tr_res["output"])
                self.assertFalse(ctx.finding_evidence[str(fid)]["reattacked"])
                wrapper_flag.unlink()

                # 4. Sentinel read failure (non-FileNotFoundError) -> inconclusive, NEVER VERIFIED_SECURE.
                with mock.patch.object(
                    rem_env, "read_guest_file", side_effect=RuntimeError("remote read transport dropped")
                ):
                    sr_res = await run_sandbox_with_evidence("echo 'attack'", finding_id=fid)
                self.assertFalse(sr_res["evidence_present"])
                self.assertIn("failed to read sidecar sentinel", sr_res["evidence_reason"])
                self.assertFalse(ctx.finding_evidence[str(fid)]["reattacked"])
                self.assertTrue(ctx.finding_evidence[str(fid)]["last_reattack_inconclusive"])

                # 5. Target service dies (healthcheck_cmd fails) -> post-attack liveness fails, NEVER VERIFIED_SECURE.
                healthy_marker.unlink()
                dead_res = await run_sandbox_with_evidence("echo 'attack'", finding_id=fid)
                self.assertIn("liveness check", dead_res["evidence_reason"])
                self.assertFalse(ctx.finding_evidence[str(fid)]["reattacked"])
                self.assertIn(
                    "VERIFICATION_INCOMPLETE",
                    record_patch(
                        finding_id=fid,
                        patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def handle(x):\n-    return eval(x)\n+    return int(x)\n",
                        reattack_status="failed_to_bypass",
                    ),
                )

                # 6. Restore target liveness -> clean live re-attack after applied patch certifies VERIFIED_SECURE!
                healthy_marker.write_text("ok\n", encoding="utf-8")
                ok_res = await run_sandbox_with_evidence("echo 'attack blocked'", finding_id=fid)
                self.assertFalse(ok_res["evidence_present"])
                self.assertTrue(ctx.finding_evidence[str(fid)]["reattacked"])
                self.assertFalse(ctx.finding_evidence[str(fid)]["last_reattack_inconclusive"])
                verified_out = record_patch(
                    finding_id=fid,
                    patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n def handle(x):\n-    return eval(x)\n+    return int(x)\n",
                    reattack_status="failed_to_bypass",
                )
                self.assertIn("VERIFIED_SECURE", verified_out)
            finally:
                current_run_context.reset(tok)
                wrapper_flag.unlink(missing_ok=True)
                await rem_env.close()

    async def test_patch_applied_latches_across_failed_second_patch_and_rollback(self):
        """[r4-patch-applied-reset]: A failed first patch keeps patch_applied=False,
        but once a patch applies cleanly inside a patcher visit, a later failed
        apply_patch or rolled-back write_file must NOT clear patch_applied."""
        from core.graph_loader import _stamp_active_node
        import tools.research_tools as rt

        class _MultiPatchSandbox(BaseEnvironment):
            def __init__(self, root: Path):
                self.target_path = str(root)
                self._root = root
                self.patch_outcomes: list[str] = []
                self.rebuild_cmd = "make"
                self.rebuild_rc = 0

            @property
            def working_dir(self) -> Path:
                return self._root

            async def preflight(self):
                return True

            async def initialize(self):
                pass

            async def execute(self, command: str, timeout: int = 30) -> ExecutionResult:
                return ExecutionResult(stdout="blocked cleanly\n", stderr="", exit_code=0)

            async def read_file(self, rel_path: Path) -> bytes:
                raise FileNotFoundError(str(rel_path))

            async def write_file(self, rel_path: Path, content: str) -> None:
                pass

            async def list_files(self, rel_dir: str = "") -> list[str]:
                return ["app.py"]

            async def apply_patch(self, diff_content: str) -> str:
                return self.patch_outcomes.pop(0)

            async def write_file_and_rebuild(self, rel_path: Path, content: str):
                return self.rebuild_rc, "rebuild output"

            async def close(self):
                pass

        with tempfile.TemporaryDirectory(prefix="mantis_patch_latch_") as td:
            root = Path(td)
            (root / "app.py").write_text("def handle(x): return eval(x)\n", encoding="utf-8")
            db_p = str(root / "latch.db")
            fid = _insert_confirmed_finding(db_p, "r-latch", "Multi-finding patch latch")
            sb = _MultiPatchSandbox(root)
            ctx = RunContext(
                jail_dir=str(root),
                db_path=db_p,
                run_id="r-latch",
                target_file="app.py",
                active_node="reproducer",
                sandbox=sb,
                sandbox_executed=True,
            )
            ctx.finding_evidence[str(fid)] = {
                "reproduced": True,
                "reattacked": False,
                "reattack_present": False,
                "sink_symbol": "",
                "reason": "",
            }
            tok = current_run_context.set(ctx)
            try:
                _stamp_active_node("patcher")
                self.assertIs(ctx.patch_applied, False)

                # 1. First apply_patch fails -> stays False (no patch applied yet!).
                sb.patch_outcomes.append("exit=1\npatch failed: hunk #1 rejected")
                await apply_patch("bad diff")
                self.assertIs(ctx.patch_applied, False)

                # First write_file_and_rebuild fails and rolls back -> STILL False!
                sb.rebuild_rc = 2
                rb_fail = await rt.write_file("app.py", "broken(")
                self.assertIn("rolled back", rb_fail)
                self.assertIs(ctx.patch_applied, False)

                # 2. First patch applies cleanly -> latches True!
                sb.patch_outcomes.append("exit=0\npatch applied cleanly")
                await apply_patch("good diff 1")
                self.assertIs(ctx.patch_applied, True)

                res1 = await run_sandbox_with_evidence("python3 poc1.py", finding_id=fid)
                self.assertFalse(res1["inconclusive"], res1)
                self.assertTrue(ctx.finding_evidence[str(fid)]["reattacked"])

                # 3. Second apply_patch fails -> invalidates prior re-attack,
                #    but MUST keep patch_applied latched True!
                sb.patch_outcomes.append("exit=1\npatch failed: context mismatch")
                await apply_patch("bad diff 2")
                self.assertIs(ctx.patch_applied, True, "failed second patch wiped patch_applied!")
                self.assertFalse(ctx.finding_evidence[str(fid)]["reattacked"])

                # 4. Subsequent rolled-back write_file_and_rebuild ALSO keeps patch_applied True!
                sb.rebuild_rc = 2
                await rt.write_file("app.py", "still broken(")
                self.assertIs(ctx.patch_applied, True, "rolled-back write_file wiped patch_applied!")

                # 5. Re-attack succeeds and Finding 1 verifies as VERIFIED_SECURE!
                res2 = await run_sandbox_with_evidence("python3 poc1.py", finding_id=fid)
                self.assertFalse(res2["evidence_present"])
                self.assertTrue(res2["ran"])
                self.assertFalse(res2["inconclusive"])
                self.assertTrue(ctx.finding_evidence[str(fid)]["reattacked"])
                out = record_patch(
                    finding_id=fid,
                    patch_diff="--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-eval(x)\n+int(x)\n",
                    reattack_status="failed_to_bypass",
                )
                self.assertIn("VERIFIED_SECURE", out)
            finally:
                current_run_context.reset(tok)

    async def test_inconclusive_reason_and_flags_surfaced_to_caller(self):
        """[r4-inconclusive-reason-hidden]: run_sandbox_with_evidence must return the
        explicit inconclusive cause and `ran`/`inconclusive` booleans to the model."""
        from core.graph_loader import _stamp_active_node

        class _ScriptedSandbox(BaseEnvironment):
            def __init__(self, root: Path):
                self.target_path = str(root)
                self._root = root
                self.next_result = ExecutionResult(stdout="ok\n", stderr="", exit_code=0)

            @property
            def working_dir(self) -> Path:
                return self._root

            async def preflight(self):
                return True

            async def initialize(self):
                pass

            async def execute(self, command: str, timeout: int = 30) -> ExecutionResult:
                return self.next_result

            async def read_file(self, rel_path: Path) -> bytes:
                raise FileNotFoundError(str(rel_path))

            async def write_file(self, rel_path: Path, content: str) -> None:
                pass

            async def apply_patch(self, diff_content: str) -> str:
                return "exit=0"

            async def list_files(self, rel_dir: str = "") -> list[str]:
                return ["app.py"]

            async def close(self):
                pass

        with tempfile.TemporaryDirectory(prefix="mantis_inconc_reason_") as td:
            root = Path(td)
            sb = _ScriptedSandbox(root)
            db_p = str(root / "inc.db")
            fid = _insert_confirmed_finding(db_p, "r-inc", "Inconclusive cause surface")
            ctx = RunContext(
                jail_dir=str(root),
                db_path=db_p,
                run_id="r-inc",
                target_file="app.py",
                active_node="reproducer",
                sandbox=sb,
            )
            tok = current_run_context.set(ctx)
            try:
                _stamp_active_node("patcher")
                # 1. No patch applied before re-attack -> explicit reason returned to model!
                r_nopatch = await run_sandbox_with_evidence("echo clean", finding_id=fid)
                self.assertFalse(r_nopatch["evidence_present"])
                self.assertTrue(r_nopatch["inconclusive"])
                self.assertIn("EVIDENCE_ABSENT:", r_nopatch["evidence_reason"])
                self.assertIn("no patch applied in patcher stage", r_nopatch["evidence_reason"])
                self.assertIn("apply_patch", r_nopatch["evidence_reason"])

                # Apply a patch so subsequent checks isolate timeout / setup failure / clean run.
                ctx.patch_applied = True

                # 2. Timed-out re-attack -> explicit timeout cause + ran=False + inconclusive=True.
                sb.next_result = ExecutionResult(stdout="", stderr="", exit_code=124, timed_out=True)
                r_to = await run_sandbox_with_evidence("python3 slow_poc.py", finding_id=fid)
                self.assertFalse(r_to["evidence_present"])
                self.assertFalse(r_to["ran"])
                self.assertTrue(r_to["inconclusive"])
                self.assertIn("timed out", r_to["evidence_reason"])

                # 3. Missing module / import error -> explicit cause + ran=False + inconclusive=True.
                sb.next_result = ExecutionResult(
                    stdout="",
                    stderr="ModuleNotFoundError: No module named 'missing_dep'\n",
                    exit_code=1,
                )
                r_imp = await run_sandbox_with_evidence("python3 poc.py", finding_id=fid)
                self.assertFalse(r_imp["evidence_present"])
                self.assertFalse(r_imp["ran"])
                self.assertTrue(r_imp["inconclusive"])
                self.assertTrue(r_imp["evidence_reason"].startswith("EVIDENCE_ABSENT:"))
                self.assertIn("import", r_imp["evidence_reason"].lower())

                # 4. Clean run after patch -> ran=True, inconclusive=False.
                sb.next_result = ExecutionResult(stdout="safe rejection\n", stderr="", exit_code=0)
                r_ok = await run_sandbox_with_evidence("python3 poc.py", finding_id=fid)
                self.assertFalse(r_ok["evidence_present"])
                self.assertTrue(r_ok["ran"])
                self.assertFalse(r_ok["inconclusive"])
            finally:
                current_run_context.reset(tok)

    async def test_channel_b_crash_proof_survives_sentinel_read_error(self):
        """[r4-sentinel-error-overrides-crash]: Positive Channel-B sanitizer crash proof
        naming the sink must survive a sidecar sentinel read error in BOTH reproducer
        and patcher (fail-closed: a real crash bypass beats a sentinel read error)."""
        asan_trace = (
            "==4242==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000018\n"
            "READ of size 8 at 0x602000000018 thread T0\n"
            "    #0 0x4012ab in parse_header src/parser.c:88\n"
            "    #1 0x401500 in main src/main.c:12\n"
            "SUMMARY: AddressSanitizer: heap-buffer-overflow src/parser.c:88 in parse_header\n"
        )

        class _BrokenSentinelSandbox(BaseEnvironment):
            def __init__(self, root: Path, output_text: str, exit_code: int):
                self.target_path = str(root)
                self._root = root
                self.output_text = output_text
                self.exit_code = exit_code

            @property
            def working_dir(self) -> Path:
                return self._root

            async def preflight(self):
                return True

            async def initialize(self):
                pass

            async def execute(self, command: str, timeout: int = 30) -> ExecutionResult:
                return ExecutionResult(stdout="", stderr=self.output_text, exit_code=self.exit_code)

            async def read_file(self, rel_path: Path) -> bytes:
                raise RuntimeError("remote sidecar transport dropped")

            async def write_file(self, rel_path: Path, content: str) -> None:
                pass

            async def apply_patch(self, diff_content: str) -> str:
                return "exit=0"

            async def list_files(self, rel_dir: str = "") -> list[str]:
                return ["src/parser.c"]

            async def close(self):
                pass

        with tempfile.TemporaryDirectory(prefix="mantis_sentinel_crash_") as td:
            root = Path(td)
            db_p = str(root / "crash.db")
            fid = _insert_confirmed_finding(db_p, "r-crash", "ASan crash survives read error", filepath="src/parser.c")

            # 1. Reproducer: ASan trace + sentinel read error -> positive evidence preserved!
            sb_crash = _BrokenSentinelSandbox(root, asan_trace, exit_code=1)
            ctx_repro = RunContext(
                jail_dir=str(root),
                db_path=db_p,
                run_id="r-crash",
                target_file="src/parser.c",
                active_node="reproducer",
                sandbox=sb_crash,
            )
            tok = current_run_context.set(ctx_repro)
            try:
                res = await run_sandbox_with_evidence(
                    "./target poc.bin",
                    sentinel_path=f"sentinel_{fid}",
                    sink_symbol="parse_header",
                    finding_id=fid,
                )
                self.assertTrue(res["evidence_present"], res)
                self.assertTrue(res["ran"], res)
                self.assertFalse(res["inconclusive"], res)
                self.assertIn("could not be read", res["evidence_reason"])
                self.assertTrue(ctx_repro.sandbox_executed)
                self.assertTrue(ctx_repro.finding_evidence[str(fid)]["reproduced"])
            finally:
                current_run_context.reset(tok)

            # 2. Patcher: ASan trace + sentinel read error -> fail-closed bypass preserved!
            ctx_patch = RunContext(
                jail_dir=str(root),
                db_path=db_p,
                run_id="r-crash",
                target_file="src/parser.c",
                active_node="patcher",
                sandbox=sb_crash,
                sandbox_executed=True,
                patch_applied=True,
            )
            ctx_patch.finding_evidence[str(fid)] = {
                "reproduced": True,
                "reattacked": False,
                "reattack_present": False,
                "sink_symbol": "parse_header",
                "reason": "",
            }
            tok2 = current_run_context.set(ctx_patch)
            try:
                res_p = await run_sandbox_with_evidence(
                    "./target poc.bin",
                    sentinel_path=f"sentinel_{fid}",
                    sink_symbol="parse_header",
                    finding_id=fid,
                )
                self.assertTrue(res_p["evidence_present"], res_p)
                self.assertTrue(ctx_patch.finding_evidence[str(fid)]["reattack_present"])
                self.assertFalse(ctx_patch.finding_evidence[str(fid)]["last_reattack_inconclusive"])
            finally:
                current_run_context.reset(tok2)

            # 3. Benign output + sentinel read error -> stays inconclusive (no crash proof)!
            sb_benign = _BrokenSentinelSandbox(root, "exited normally\n", exit_code=0)
            ctx_benign = RunContext(
                jail_dir=str(root),
                db_path=db_p,
                run_id="r-crash",
                target_file="src/parser.c",
                active_node="patcher",
                sandbox=sb_benign,
                patch_applied=True,
            )
            tok3 = current_run_context.set(ctx_benign)
            try:
                res_b = await run_sandbox_with_evidence(
                    "./target poc.bin",
                    sentinel_path=f"sentinel_{fid}",
                    sink_symbol="parse_header",
                    finding_id=fid,
                )
                self.assertFalse(res_b["evidence_present"])
                self.assertFalse(res_b["ran"])
                self.assertTrue(res_b["inconclusive"])
                self.assertIn("failed to read sidecar sentinel", res_b["evidence_reason"])
            finally:
                current_run_context.reset(tok3)


class TestGceOnlyOptions(unittest.TestCase):
    def test_gvisor_builds_with_gce_options_in_the_config(self):
        from unittest import mock

        from core.environments import GvisorEnvironment, build_environment

        with mock.patch("core.environments.gvisor_env.shutil.which", return_value="/usr/bin/docker"):
            env = build_environment(
                {"type": "gvisor", "options": {"project": "p", "zone": "z", "subnet": "s"}})
        self.assertIsInstance(env, GvisorEnvironment)


class RemoteGuestStderrTest(unittest.IsolatedAsyncioTestCase):
    async def _run_exec(self, command):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            tmp = os.path.realpath(tmp)
            os.makedirs(os.path.join(tmp, "tgt"))
            os.makedirs(os.path.join(tmp, "guest"))
            env = RemoteTargetEnvironment(
                target_path=os.path.join(tmp, "tgt"), transport="exec", exec_argv=["sh", "-c"],
                workdir=os.path.join(tmp, "guest"), timeout_seconds=20)
            try:
                return await env.execute(command)
            finally:
                await env.close()

    async def test_guest_stderr_is_not_a_transport_failure(self):
        ran = await self._run_exec("echo 'poc: backend pod returned 403, exploit blocked' >&2; exit 1")
        self.assertNotIn("SANDBOX-ERROR", ran.stderr)
        self.assertIn("exploit blocked", ran.stderr)

    async def test_a_transport_drop_after_the_command_started_is_still_one(self):
        ran = await self._run_exec(
            "echo 'An error occurred (TargetNotConnected) when calling the StartSession operation' >&2; exit 254")
        self.assertIn("SANDBOX-ERROR", ran.stderr)

    def test_only_the_runtimes_own_wording_marks_a_container_failure(self):
        from core.environments.gvisor_env import GvisorEnvironment

        for check in (
            lambda rc, err: RemoteTargetEnvironment._is_remote_transport_failure("container", rc, err),
            GvisorEnvironment._is_container_infra_error,
        ):
            self.assertTrue(check(125, ""))
            self.assertTrue(check(1, "Error response from daemon: Container 0a1b2c is not running"))
            self.assertFalse(check(1, "poc: admin service is not running"))
        exec_failure = RemoteTargetEnvironment._is_remote_transport_failure
        self.assertTrue(exec_failure("exec", 1, 'Error from server (NotFound): pods "target-0" not found'))
        self.assertFalse(exec_failure("exec", 1, "poc: backend pod returned 403, exploit blocked"))

class PocRanExitZeroTest(unittest.TestCase):
    def test_a_blocked_attempt_that_exits_zero_did_run(self):
        from tools.sandbox_tools import poc_ran

        blocked = "blocked: open /srv/files/../../etc/passwd: No such file or directory\n"
        self.assertTrue(poc_ran(blocked, 0))
        self.assertFalse(poc_ran(blocked, 1), "the same text with a failing exit is still a startup failure")


class PocTracebackIsNotACrashTest(unittest.TestCase):
    def test_crash_words_plus_the_pocs_own_traceback_are_not_a_crash(self):
        from tools.sandbox_tools import check_reached_sink_evidence

        output = (
            "[*] sending payload, expecting Segmentation fault in parser\n"
            "Traceback (most recent call last):\n"
            '  File "workspace/repro_3.py", line 20, in <module>\n'
            '  File "workspace/repro_3.py", line 12, in main\n'
            "ConnectionRefusedError: [Errno 111] Connection refused\n"
        )
        present, reason = check_reached_sink_evidence(output=output, exit_code=1, sentinel_content="")
        self.assertFalse(present, reason)
        native = "==42==ERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x4005d4 in parse_header /w/a.c:7\n"
        self.assertTrue(check_reached_sink_evidence(output=native, exit_code=1, sentinel_content="")[0])


class SinkSpellingTest(unittest.TestCase):
    def test_a_sink_written_with_parens_or_a_file_prefix_still_matches_its_frame(self):
        from tools.sandbox_tools import check_reached_sink_evidence

        crash = (
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
            "    #0 0x1 in parse_header /src/p.c:12\n"
            "    #1 0x2 in main /src/p.c:40\n"
        )
        for sink in ("parse_header", "parse_header()", "p.c:parse_header", "p.c:12:parse_header"):
            present, why = check_reached_sink_evidence(crash, 1, sink_symbol=sink)
            self.assertTrue(present, f"{sink}: {why}")
        present, _ = check_reached_sink_evidence(crash, 1, sink_symbol="other_fn()")
        self.assertFalse(present)

    def test_a_sink_that_is_not_a_plain_name_never_matches_an_unrelated_frame(self):
        from tools.sandbox_tools import _sink_names, check_reached_sink_evidence

        def crash_in(frame):
            return f"==1==ERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x1 in {frame} /src/p.c:1\n"

        # A call chain is not its first call.
        self.assertFalse(check_reached_sink_evidence(crash_in("main"), 1, sink_symbol="main() -> other_fn()")[0])
        # An anonymous namespace keeps its parentheses, so a sibling in it is not a match.
        self.assertFalse(check_reached_sink_evidence(
            crash_in("myns::(anonymous namespace)::other"), 1,
            sink_symbol="myns::(anonymous namespace)::parse_header()")[0])
        # A Go receiver method is not its package.
        self.assertFalse(check_reached_sink_evidence(
            crash_in("parser.helper"), 1, sink_symbol="parser.(*Parser).ParseHeader()")[0])
        # Whitespace-only or space-padded segments never become a name.
        self.assertNotIn("", _sink_names("foo: :12"))
        self.assertEqual(_sink_names("parse_header: 12") - {"parse_header: 12"}, {"parse_header"})


class GvisorMissingDirectoryTest(unittest.IsolatedAsyncioTestCase):
    def _env(self, answer):
        gv = GvisorEnvironment.__new__(GvisorEnvironment)
        gv._workdir = Path("/workspace")
        gv.tool = "docker"
        gv.container_name = "c"
        gv._started = True

        async def _ensure():
            return None

        gv._ensure = _ensure
        gv._run_cmd = lambda argv, **kw: answer
        return gv

    async def test_only_the_guests_own_missing_directory_answer_is_file_not_found(self):
        with self.assertRaises(FileNotFoundError):
            await self._env((44, "")).list_files("srcc")
        # A host or runtime failure that happens to mention a missing file stays fatal.
        for rc, out in (
            (-1, "SANDBOX-ERROR: [Errno 2] No such file or directory: 'docker'"),
            (125, "docker: Error: No such file or directory"),
            (127, "exec: find: No such file or directory"),
            (1, "find: '/workspace/a': No such file or directory"),
        ):
            with self.assertRaises(RuntimeError, msg=f"rc={rc}"):
                await self._env((rc, out)).list_files("src")

    async def test_the_probe_runs_in_the_guest_with_the_directory_as_a_positional_argument(self):
        seen = []
        gv = self._env((0, "/workspace/a.py\n"))
        gv._run_cmd = lambda argv, **kw: (seen.append(argv), (0, "/workspace/a.py\n"))[1]
        self.assertEqual(await gv.list_files("src"), ["a.py"])
        argv = seen[0]
        self.assertEqual(argv[-2:], ["sh", "/workspace/src"])
        self.assertIn("exit 44", argv[argv.index("-c") + 1])


if __name__ == "__main__":
    unittest.main()
