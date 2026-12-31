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

"""Offline unit tests for sandboxed whole-harness support in evals/matrix.py
and harness locks in evals/evolve/surface.py."""

from __future__ import annotations

import copy
import io
import json
import os
from pathlib import Path
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any
import unittest
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from core.database import init_db  # noqa: E402
from core.graph_loader import HarnessConfig  # noqa: E402
from core import harness_runner  # noqa: E402
from evals import matrix, matrix_harness  # noqa: E402
from evals.evolve import adapter as evolve_adapter  # noqa: E402
from evals.evolve import run as evolve_run  # noqa: E402
from evals.evolve import surface  # noqa: E402

WORKFLOW_PATH = matrix.DEFAULT_WORKFLOW_PATH
_ATTEMPT_ID = "0123456789abcdef"
_VALID_HARNESS_DIR = f"harness/run-1-{_ATTEMPT_ID}"
_ALL_14_OTHER_KEYS = (
    "observed_tokens",
    "estimated_debit_tokens",
    "unmetered_disconnects",
    "ledger_incomplete",
    "guest_tokens",
    "guest_llm_calls",
    "guest_attempts",
    "guest_tool_calls",
    "guest_refusals",
    "guest_dropped_audit_records",
    "verify_tokens",
    "verify_llm_calls",
    "verify_attempts",
    "verify_tool_calls",
)


def _clean_vertex_env(**extra: str) -> dict[str, str]:
    stripped = {
        "MANTIS_MODEL",
        "MODEL_ID",
        "REASONING_EFFORT",
        "LLM_API_BASE",
        "MANTIS_ALLOW_SANDBOX_DOWNGRADE",
        "MANTIS_PROBE_LLM",
        "GOOGLE_API_USE_MTLS_ENDPOINT",
        "GOOGLE_API_USE_CLIENT_CERTIFICATE",
        "GOOGLE_API_CERTIFICATE_CONFIG",
    }
    env = {k: v for k, v in os.environ.items() if k not in stripped}
    env.update({
        "VERTEXAI_PROJECT": "ci-offline-project",
        "GOOGLE_CLOUD_PROJECT": "ci-offline-project",
        "VERTEXAI_LOCATION": "global",
    })
    env.update(extra)
    return env


def _write_workflow(
    path: Path,
    *,
    harness: dict[str, Any] | None = None,
    budget: dict[str, Any] | None = None,
    drop_top_budget: bool = False,
    config_budget: dict[str, Any] | None = None,
    api_base: str | None = None,
) -> dict[str, Any]:
    raw = json.loads(WORKFLOW_PATH.read_text(encoding="utf-8"))
    cfg = raw.setdefault("config", {})
    if harness is None:
        cfg.pop("harness", None)
    else:
        cfg["harness"] = copy.deepcopy(harness)
    if drop_top_budget:
        raw.pop("budget", None)
    elif budget is not None:
        raw["budget"] = copy.deepcopy(budget)
    if config_budget is not None:
        cfg["budget"] = copy.deepcopy(config_budget)
    if api_base is not None:
        cfg["api_base"] = api_base
    path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    return raw


def _write_spend(path: Path, **overrides: Any) -> None:
    payload: dict[str, Any] = {
        "run_id": "run-1",
        "tokens": 1100,
        "fresh_tokens": 1000,
        "cached_tokens": 1000,
        "prompt_tokens": 1600,
        "output_tokens": 400,
        "reasoning_tokens": 150,
        "cache_discount": 1.0,
        "llm_calls": 5,
        "graph_steps": 0,
        "elapsed_seconds": 12.5,
        "pause_trigger": "",
        "exit_code": 0,
        "nodes": [],
        "campaigns": [],
    }
    payload.update(overrides)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _write_transcript(path: Path, tool_calls: int) -> None:
    lines = []
    for i in range(tool_calls):
        lines.append(
            json.dumps({
                "type": "tool_call",
                "node": "reviewer",
                "name": "read_file",
                "args": f"{{'i': {i}}}",
            })
        )
        lines.append(
            json.dumps({
                "type": "tool_response",
                "node": "reviewer",
                "name": "read_file",
                "response": "ok",
            })
        )
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _write_findings_db(db_path: Path, run_id: str, rows: list[dict[str, Any]]) -> None:
    init_db(str(db_path))
    conn = sqlite3.connect(str(db_path))
    try:
        for r in rows:
            lines = r.get("line_numbers")
            lines_json = json.dumps(lines) if lines is not None else "[]"
            code_paths = json.dumps(r.get("code_paths") or [])
            conn.execute(
                """
                INSERT INTO findings (
                    run_id, filepath, title, severity, description,
                    line_numbers, status, cwe, code_paths, merged_into_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    r.get("filepath", "app.py"),
                    r.get("title", "Bug"),
                    r.get("severity", "medium"),
                    r.get("description", "desc"),
                    lines_json,
                    r.get("status", "reported"),
                    r.get("cwe", ""),
                    code_paths,
                    r.get("merged_into_id"),
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _write_pending_attempt(
    run_dir: Path,
    harness_dir: str = _VALID_HARNESS_DIR,
    *,
    final_ledger: bool = True,
    include_pending: bool = True,
) -> Path:
    attempt_dir = run_dir / harness_dir
    attempt_dir.mkdir(parents=True, exist_ok=True)
    if include_pending:
        (attempt_dir / "pending").write_text(
            json.dumps({
                "version": 1,
                "run_id": "run-1",
                "attempt_id": _ATTEMPT_ID,
                "pid": 12345,
                "created_at": "2026-12-27T00:00:00+00:00",
            }),
            encoding="utf-8",
        )
    (attempt_dir / "ledger.json").write_text(
        json.dumps({
            "ledger_version": 1,
            "run_id": "run-1",
            "attempt_id": _ATTEMPT_ID,
            "seq": 2,
            "settled_charged": 1400,
            "open_leases": [] if final_ledger else [{"req_id": 1, "est": 400}],
            "in_flight": 0 if final_ledger else 1,
            "auth_failed": False,
            "final": final_ledger,
        }),
        encoding="utf-8",
    )
    return attempt_dir


def _make_sandboxed_spec(
    target: Path,
    *,
    verify: str = "replay",
    max_attempts: int = 1,
    timeout_seconds: float = 3900.0,
    shared_extra_args: list[str] | None = None,
    arm_extra_args: list[str] | None = None,
    shared_overrides: dict[str, Any] | None = None,
    harness_overrides: dict[str, Any] | None = None,
    base_workflow: Path | None = None,
) -> matrix.MatrixSpec:
    shared: dict[str, Any] = {
        "scan_mode": "whole",
        "sandbox": "gvisor",
        "token_budget": 5_000_000,
        "max_llm_calls": 200,
        "timeout_seconds": timeout_seconds,
        "extra_args": ["--max-time", "1h"] if shared_extra_args is None else shared_extra_args,
    }
    if shared_overrides:
        shared.update(shared_overrides)
    harness: dict[str, Any] = {
        "mode": "sandboxed",
        "image": "mantis-agy:local",
        "verify": verify,
    }
    if harness_overrides:
        harness.update(harness_overrides)
    arm: dict[str, Any] = {
        "name": "sb",
        "default_model": "vertex_ai/gemini-4-hydrogen",
        "harness": harness,
    }
    if arm_extra_args is not None:
        arm["extra_args"] = arm_extra_args
    raw: dict[str, Any] = {
        "targets": [{"name": "t", "path": str(target)}],
        "max_attempts": max_attempts,
        "shared": shared,
        "arms": [arm],
    }
    if base_workflow is not None:
        raw["base_workflow"] = str(base_workflow)
    return matrix.parse_matrix_spec(raw, base_dir=target.parent)


class TestSurfaceHarnessLock(unittest.TestCase):
    def test_locks_config_harness_changes(self) -> None:
        tree = surface.base_tree(WORKFLOW_PATH)
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            for proposed_harness in (
                {"mode": "sandboxed", "image": "mantis-agy:local"},
                {"mode": "pipeline"},
            ):
                wf = json.loads(tree["workflow.json"])
                wf["config"]["harness"] = proposed_harness
                with self.assertRaises(ValueError) as cm:
                    surface.validate_tree({**tree, "workflow.json": json.dumps(wf)}, tree)
                msg = str(cm.exception)
                self.assertIn("config.harness", msg)
                self.assertNotIn("config keys", msg)

            base_wf = json.loads(tree["workflow.json"])
            base_wf["config"]["harness"] = {
                "mode": "sandboxed",
                "image": "mantis-agy:local",
                "verify": "replay+judge",
            }
            base_sb = {**tree, "workflow.json": json.dumps(base_wf)}

            mutations: list[dict[str, Any] | None] = [
                {"mode": "sandboxed", "image": "evil:latest", "verify": "replay+judge"},
                {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"},
                {
                    "mode": "sandboxed",
                    "image": "mantis-agy:local",
                    "verify": "replay+judge",
                    "command": ["/bin/sh"],
                },
                None,
            ]
            for mutated in mutations:
                wf_m = copy.deepcopy(base_wf)
                if mutated is None:
                    wf_m["config"].pop("harness", None)
                else:
                    wf_m["config"]["harness"] = mutated
                with self.assertRaises(ValueError) as cm:
                    surface.validate_tree({**base_sb, "workflow.json": json.dumps(wf_m)}, base_sb)
                self.assertIn("config.harness", str(cm.exception))
                self.assertNotIn("config keys", str(cm.exception))

            # Unchanged sandboxed config.harness is allowed (and other config keys stay locked).
            wf_other = copy.deepcopy(base_wf)
            wf_other["config"]["api_base"] = "https://example.invalid"
            with self.assertRaises(ValueError) as cm_other:
                surface.validate_tree({**base_sb, "workflow.json": json.dumps(wf_other)}, base_sb)
            self.assertNotIn("config.harness changed", str(cm_other.exception))
            self.assertIn("api_base", str(cm_other.exception))

    def test_locks_skip_when_static_on_sandboxed_tail_nodes(self) -> None:
        tree = surface.base_tree(WORKFLOW_PATH)
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            base_wf = json.loads(tree["workflow.json"])
            base_wf["config"]["harness"] = {
                "mode": "sandboxed",
                "image": "mantis-agy:local",
                "verify": "replay+judge",
            }
            base_sb = {**tree, "workflow.json": json.dumps(base_wf)}
            for nid in ("reviewer", "critic", "calibrator"):
                with self.subTest(node=nid):
                    wf_m = copy.deepcopy(base_wf)
                    next(n for n in wf_m["nodes"] if n["id"] == nid)["skip_when_static"] = True
                    with self.assertRaisesRegex(ValueError, r"skip_when_static"):
                        surface.validate_tree({**base_sb, "workflow.json": json.dumps(wf_m)}, base_sb)

            # Non-tail node in sandboxed base and tail node in pipeline base are not locked.
            wf_non_tail = copy.deepcopy(base_wf)
            next(n for n in wf_non_tail["nodes"] if n["id"] == "researcher")["skip_when_static"] = True
            surface.validate_tree({**base_sb, "workflow.json": json.dumps(wf_non_tail)}, base_sb)

            wf_pipe = json.loads(tree["workflow.json"])
            next(n for n in wf_pipe["nodes"] if n["id"] == "reviewer")["skip_when_static"] = True
            surface.validate_tree({**tree, "workflow.json": json.dumps(wf_pipe)}, tree)

    def test_evolve_rejects_sandboxed_workflow_and_overlay(self) -> None:
        env = _clean_vertex_env()
        env.pop("MANTIS_IGNORE_LOCAL_CONFIG", None)
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, env, clear=True):
            tmp = Path(td)
            target = tmp / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            adopted = tmp / "adopted"
            adopted.mkdir()

            # (a) Directly sandboxed workflow.json.
            sb_dir = tmp / "sb"
            sb_dir.mkdir()
            sb_wf = sb_dir / "workflow.json"
            _write_workflow(sb_wf, harness={"mode": "sandboxed", "image": "mantis-agy:local"})

            # (b) Pipeline workflow.json + sandboxed sibling workflow.local.json overlay.
            ov_dir = tmp / "ov"
            ov_dir.mkdir()
            ov_wf = ov_dir / "workflow.json"
            _write_workflow(ov_wf)
            (ov_dir / "workflow.local.json").write_text(
                json.dumps({"config": {"harness": {"mode": "sandboxed", "image": "mantis-agy:local"}}}),
                encoding="utf-8",
            )

            # (c) Sandboxed base workflow.json masked by a pipeline/null local overlay.
            masked_dir = tmp / "masked_pipeline"
            masked_dir.mkdir()
            masked_wf = masked_dir / "workflow.json"
            _write_workflow(masked_wf, harness={"mode": "sandboxed", "image": "mantis-agy:local"})
            (masked_dir / "workflow.local.json").write_text(
                json.dumps({"config": {"harness": {"mode": "pipeline"}}}),
                encoding="utf-8",
            )

            masked_null_dir = tmp / "masked_null"
            masked_null_dir.mkdir()
            masked_null_wf = masked_null_dir / "workflow.json"
            _write_workflow(masked_null_wf, harness={"mode": "sandboxed", "image": "mantis-agy:local"})
            (masked_null_dir / "workflow.local.json").write_text(
                json.dumps({"config": {"harness": None}}),
                encoding="utf-8",
            )

            # (d) Broken symlink workflow.json fails closed.
            broken_wf = tmp / "broken.json"
            os.symlink(tmp / "missing.json", broken_wf)

            for label, wf_path in (
                ("direct", sb_wf),
                ("overlay", ov_wf),
                ("masked_pipeline", masked_wf),
                ("masked_null", masked_null_wf),
                ("broken_symlink", broken_wf),
            ):
                with self.subTest(case=label):
                    with self.assertRaises(ValueError):
                        evolve_adapter.MantisRepoAdapter(
                            targets={"t": target},
                            workflow_path=wf_path,
                            runs_root=tmp / f"runs_{label}",
                        )
                    out_dir = tmp / f"out_{label}"
                    err_buf = io.StringIO()
                    with mock.patch("sys.stderr", err_buf):
                        rc = evolve_run.main([
                            "run", "--target", str(target), "--workflow", str(wf_path),
                            "--out", str(out_dir), "--yes",
                        ])
                    self.assertEqual(rc, 1)
                    self.assertIn("evals.evolve", err_buf.getvalue())
                    self.assertFalse(out_dir.exists())

                    logs: list[str] = []
                    self.assertFalse(evolve_run.adopt(adopted, wf_path, yes=True, log=logs.append))
                    self.assertTrue(any("refusing to adopt" in line for line in logs), logs)

            # (e) Overlay added after adapter construction is also rejected in execute().
            late_dir = tmp / "late"
            late_dir.mkdir()
            late_wf = late_dir / "workflow.json"
            _write_workflow(late_wf)
            calls: list[int] = []
            adapter = evolve_adapter.MantisRepoAdapter(
                targets={"t": target},
                workflow_path=late_wf,
                runs_root=tmp / "runs_late",
                runner=lambda *_a, **_kw: calls.append(1) or {"exit_code": 0, "wall_seconds": 0.1, "timed_out": False},
            )
            (late_dir / "workflow.local.json").write_text(
                json.dumps({"config": {"harness": {"mode": "sandboxed", "image": "mantis-agy:local"}}}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, r"sandboxed"):
                adapter.execute("t", None, "r1")
            self.assertEqual(calls, [])

    def test_evolve_execute_refuses_rmtree_with_pending_or_symlink(self) -> None:
        env = _clean_vertex_env()
        env.pop("MANTIS_IGNORE_LOCAL_CONFIG", None)
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, env, clear=True):
            tmp = Path(td)
            target = tmp / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            wf = tmp / "workflow.json"
            _write_workflow(wf)
            calls: list[str] = []

            def _runner(_t: Path, _wf: Path, rd: Path, _s: Any) -> dict[str, Any]:
                calls.append(rd.name)
                return {"exit_code": 0, "wall_seconds": 0.1, "timed_out": False}

            adapter = evolve_adapter.MantisRepoAdapter(
                targets={"t": target},
                workflow_path=wf,
                runs_root=tmp / "runs",
                runner=_runner,
            )
            ext_empty = tmp / "ext_empty"
            ext_empty.mkdir()
            ext_keep = ext_empty / "keep.txt"
            ext_keep.write_text("keep", encoding="utf-8")

            def _setup_pending(rd: Path) -> None:
                _write_pending_attempt(rd, final_ledger=True, include_pending=True)

            def _setup_dangling_pending(rd: Path) -> None:
                att = _write_pending_attempt(rd, final_ledger=True, include_pending=False)
                os.symlink(tmp / "nope", att / "pending")

            def _setup_sym_harness(rd: Path) -> None:
                rd.mkdir(parents=True)
                os.symlink(ext_empty, rd / "harness")

            def _setup_sym_attempt(rd: Path) -> None:
                (rd / "harness").mkdir(parents=True)
                os.symlink(ext_empty, rd / "harness" / "linked")

            def _setup_file_harness(rd: Path) -> None:
                rd.mkdir(parents=True)
                (rd / "harness").write_text("not-a-dir", encoding="utf-8")

            def _setup_sym_run_dir(rd: Path) -> None:
                rd.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(ext_empty, rd)

            for rid, setup in (
                ("pending", _setup_pending),
                ("dangling_pending", _setup_dangling_pending),
                ("sym_harness", _setup_sym_harness),
                ("sym_attempt", _setup_sym_attempt),
                ("file_harness", _setup_file_harness),
                ("sym_run_dir", _setup_sym_run_dir),
            ):
                with self.subTest(case=rid):
                    rd = adapter.run_dir_for(rid)
                    setup(rd)
                    with self.assertRaises(RuntimeError):
                        adapter.execute("t", None, rid)
                    self.assertTrue(rd.exists() or rd.is_symlink())
                    self.assertTrue(ext_keep.is_file())
            self.assertTrue((adapter.run_dir_for("pending") / _VALID_HARNESS_DIR / "pending").is_file())
            self.assertTrue((adapter.run_dir_for("pending") / _VALID_HARNESS_DIR / "ledger.json").is_file())
            self.assertTrue((adapter.run_dir_for("sym_harness") / "harness").is_symlink())
            self.assertTrue((adapter.run_dir_for("sym_attempt") / "harness" / "linked").is_symlink())
            self.assertEqual(calls, [])

            # Clean incomplete rollout without pending (only settled ledger) is re-rolled.
            rd_clean = adapter.run_dir_for("clean")
            _write_pending_attempt(rd_clean, final_ledger=True, include_pending=False)
            adapter.execute("t", None, "clean")
            self.assertEqual(calls, ["clean"])
            self.assertFalse((rd_clean / "harness").exists())

    @staticmethod
    def _pid_running(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        stat_path = Path(f"/proc/{pid}/stat")
        if stat_path.exists():
            try:
                raw_stat = stat_path.read_text(encoding="utf-8", errors="replace")
                after_comm = raw_stat.rsplit(")", 1)[-1].strip()
                if after_comm.startswith(("Z", "X")):
                    return False
            except OSError:
                pass
        return True

    @classmethod
    def _wait_pid_dead(cls, pid: int, timeout: float = 5.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not cls._pid_running(pid):
                return True
            time.sleep(0.05)
        return not cls._pid_running(pid)

    @staticmethod
    def _wait_for_file(path: Path, parent: subprocess.Popen[Any], timeout: float = 30.0) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.is_file():
                return True
            if parent.poll() is not None:
                return path.is_file()
            time.sleep(0.02)
        return path.is_file()

    def _register_pid_cleanup(self, pid: int, *, group: bool = False) -> list[bool]:
        alive = [True]

        def _cleanup() -> None:
            if not alive[0]:
                return
            try:
                if group and hasattr(os, "killpg"):
                    os.killpg(pid, signal.SIGKILL)
                else:
                    os.kill(pid, signal.SIGKILL)
            except OSError:
                pass

        self.addCleanup(_cleanup)
        return alive

    def _spawn_adapter_parent(self, body: str, err_log: Path) -> subprocess.Popen[Any]:
        # Block core.graph_loader so surface.py uses its no-ADK fallback and
        # each subprocess starts in <1s without importing ADK/LiteLLM.
        script = (
            "import sys\n"
            f"sys.path.insert(0, {str(_REF_ROOT)!r})\n"
            "sys.modules['core.graph_loader'] = None\n"
            "from evals.evolve import adapter\n"
            + body
        )
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        fh = err_log.open("wb")
        try:
            proc = subprocess.Popen(
                [sys.executable, "-B", "-S", "-c", script],
                stdout=fh,
                stderr=subprocess.STDOUT,
                env=env,
                start_new_session=True,
            )
        finally:
            fh.close()
        flag = self._register_pid_cleanup(proc.pid, group=True)

        def _reap() -> None:
            if proc.poll() is None:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except OSError:
                    pass
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass
            flag[0] = False

        self.addCleanup(_reap)
        return proc

    @staticmethod
    def _child_with_grandchild_script(pid_file: Path, marker: Path, *, exit_on_term: bool = False) -> str:
        on_term = "    sys.exit(0)\n" if exit_on_term else ""
        return (
            "import os, pathlib, signal, subprocess, sys, time\n"
            f"marker = pathlib.Path({str(marker)!r})\n"
            "def _h(_s, _f):\n"
            "    marker.write_text('ok', encoding='utf-8')\n"
            f"{on_term}"
            "signal.signal(signal.SIGTERM, _h)\n"
            "gc = subprocess.Popen([sys.executable, '-B', '-S', '-c', 'import time; time.sleep(60)'])\n"
            f"pf = pathlib.Path({str(pid_file)!r})\n"
            "tmp_pf = pf.with_suffix('.tmp')\n"
            "tmp_pf.write_text(f'{os.getpid()}\\n{gc.pid}\\n', encoding='utf-8')\n"
            "os.replace(tmp_pf, pf)\n"
            "time.sleep(60)\n"
        )

    def test_run_pipeline_timeout_sigterm_grace_and_killpg(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            marker = tmp / "got_sigterm"
            graceful_script = (
                "import pathlib, signal, sys, time\n"
                f"m = pathlib.Path({str(marker)!r})\n"
                "def _h(_s, _f):\n"
                "    m.write_text('ok')\n"
                "    sys.exit(0)\n"
                "signal.signal(signal.SIGTERM, _h)\n"
                "time.sleep(60)\n"
            )
            settings = evolve_adapter.RunSettings(timeout_seconds=2)
            with mock.patch.object(
                evolve_adapter,
                "build_command",
                return_value=[sys.executable, "-B", "-S", "-c", graceful_script],
            ):
                res = evolve_adapter.run_pipeline(
                    tmp, tmp / "wf.json", tmp / "r_grace", settings, terminate_grace_seconds=3.0
                )
            self.assertEqual((res["exit_code"], res["timed_out"]), (-1, True))
            self.assertTrue(marker.is_file())

            pid_file = tmp / "grandchild.pid"
            stubborn_script = (
                "import pathlib, signal, subprocess, sys, time\n"
                "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                "p = subprocess.Popen([sys.executable, '-B', '-S', '-c', 'import time; time.sleep(60)'])\n"
                f"pathlib.Path({str(pid_file)!r}).write_text(str(p.pid))\n"
                "time.sleep(60)\n"
            )
            with mock.patch.object(
                evolve_adapter,
                "build_command",
                return_value=[sys.executable, "-B", "-S", "-c", stubborn_script],
            ):
                res2 = evolve_adapter.run_pipeline(
                    tmp, tmp / "wf.json", tmp / "r_kill", settings, terminate_grace_seconds=0.2
                )
            self.assertEqual((res2["exit_code"], res2["timed_out"]), (-1, True))
            self.assertTrue(pid_file.is_file())
            gpid = int(pid_file.read_text(encoding="utf-8").strip())
            alive_flag = self._register_pid_cleanup(gpid)
            dead = self._wait_pid_dead(gpid, timeout=3.0)
            alive_flag[0] = not dead
            self.assertTrue(dead, f"grandchild pid {gpid} survived process-group SIGKILL")

    def test_run_pipeline_interrupt_terminates_process_group(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            settings = evolve_adapter.RunSettings(timeout_seconds=5)

            for label, exc in (("sigint", KeyboardInterrupt("stop")), ("sysexit", SystemExit(130))):
                with self.subTest(case=label):
                    mgr = mock.Mock()
                    fake_proc = mgr.proc
                    fake_proc.pid = 424242
                    fake_proc.wait.side_effect = [exc, 0, 0]
                    fake_proc.poll.return_value = 0
                    with (
                        mock.patch.object(evolve_adapter.subprocess, "Popen", return_value=fake_proc),
                        mock.patch.object(evolve_adapter.os, "killpg", mgr.killpg),
                        self.assertRaises(type(exc)) as cm,
                    ):
                        evolve_adapter.run_pipeline(
                            tmp, tmp / "wf.json", tmp / f"r_{label}", settings, terminate_grace_seconds=2.5
                        )
                    self.assertIs(cm.exception, exc)
                    self.assertEqual(
                        mgr.mock_calls,
                        [
                            mock.call.proc.wait(timeout=5),
                            mock.call.proc.terminate(),
                            mock.call.proc.wait(timeout=2.5),
                            mock.call.killpg(424242, signal.SIGKILL),
                            mock.call.proc.poll(),
                            mock.call.proc.wait(timeout=5.0),
                        ],
                    )

            # A second interrupt during the SIGTERM grace wait still SIGKILLs the group and reaps.
            first = KeyboardInterrupt("first")
            second = KeyboardInterrupt("second")
            mgr = mock.Mock()
            fake_proc = mgr.proc
            fake_proc.pid = 424242
            fake_proc.wait.side_effect = [first, second, -9]
            fake_proc.poll.return_value = None
            with (
                mock.patch.object(evolve_adapter.subprocess, "Popen", return_value=fake_proc),
                mock.patch.object(evolve_adapter.os, "killpg", mgr.killpg),
                self.assertRaises(KeyboardInterrupt) as cm,
            ):
                evolve_adapter.run_pipeline(
                    tmp, tmp / "wf.json", tmp / "r_double", settings, terminate_grace_seconds=2.5
                )
            self.assertIs(cm.exception, second)
            self.assertEqual(
                mgr.mock_calls,
                [
                    mock.call.proc.wait(timeout=5),
                    mock.call.proc.terminate(),
                    mock.call.proc.wait(timeout=2.5),
                    mock.call.killpg(424242, signal.SIGKILL),
                    mock.call.proc.poll(),
                    mock.call.proc.kill(),
                    mock.call.proc.wait(timeout=5.0),
                ],
            )

    def test_run_pipeline_parent_signal_terminates_process_group(self) -> None:
        sigs = [signal.SIGTERM]
        if hasattr(signal, "SIGHUP"):
            sigs.append(signal.SIGHUP)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for sig in sigs:
                with self.subTest(signal=sig.name):
                    pid_file = tmp / f"pids_{sig.name}.txt"
                    marker = tmp / f"term_{sig.name}"
                    err_log = tmp / f"parent_{sig.name}.log"
                    child_script = self._child_with_grandchild_script(pid_file, marker)
                    body = (
                        "import pathlib, signal\n"
                        f"signal.signal({int(sig)}, signal.SIG_DFL)\n"
                        f"tmp = pathlib.Path({str(tmp)!r})\n"
                        f"adapter.build_command = lambda *a, **kw: [sys.executable, '-B', '-S', '-c', {child_script!r}]\n"
                        "adapter.run_pipeline(\n"
                        f"    tmp, tmp / 'wf.json', tmp / 'r_{sig.name}',\n"
                        "    adapter.RunSettings(timeout_seconds=60), terminate_grace_seconds=1.0,\n"
                        ")\n"
                    )
                    parent = self._spawn_adapter_parent(body, err_log)
                    self.assertTrue(
                        self._wait_for_file(pid_file, parent),
                        f"child never started: {err_log.read_text(encoding='utf-8', errors='replace')}",
                    )
                    pids = [int(line) for line in pid_file.read_text(encoding="utf-8").splitlines()]
                    flags = [self._register_pid_cleanup(pid) for pid in pids]
                    os.kill(parent.pid, sig)
                    rc = parent.wait(timeout=30.0)
                    log_text = err_log.read_text(encoding="utf-8", errors="replace")
                    self.assertEqual(rc, 128 + int(sig), f"unexpected parent exit: {log_text}")
                    self.assertTrue(marker.is_file(), "child did not receive SIGTERM before SIGKILL")
                    for pid, flag in zip(pids, flags):
                        dead = self._wait_pid_dead(pid)
                        flag[0] = not dead
                        self.assertTrue(dead, f"pid {pid} survived parent {sig.name}")

            # A second SIGTERM during a long grace wait cuts it short and still SIGKILLs the group.
            with self.subTest(signal="double_SIGTERM"):
                pid_file = tmp / "pids_double.txt"
                marker = tmp / "term_double"
                err_log = tmp / "parent_double.log"
                child_script = self._child_with_grandchild_script(pid_file, marker)
                body = (
                    "import pathlib, signal\n"
                    "signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"
                    f"tmp = pathlib.Path({str(tmp)!r})\n"
                    f"adapter.build_command = lambda *a, **kw: [sys.executable, '-B', '-S', '-c', {child_script!r}]\n"
                    "adapter.run_pipeline(\n"
                    "    tmp, tmp / 'wf.json', tmp / 'r_double',\n"
                    "    adapter.RunSettings(timeout_seconds=60), terminate_grace_seconds=30.0,\n"
                    ")\n"
                )
                parent = self._spawn_adapter_parent(body, err_log)
                self.assertTrue(
                    self._wait_for_file(pid_file, parent),
                    f"child never started: {err_log.read_text(encoding='utf-8', errors='replace')}",
                )
                pids = [int(line) for line in pid_file.read_text(encoding="utf-8").splitlines()]
                flags = [self._register_pid_cleanup(pid) for pid in pids]
                os.kill(parent.pid, signal.SIGTERM)
                self.assertTrue(
                    self._wait_for_file(marker, parent),
                    "child never received first SIGTERM",
                )
                t0 = time.monotonic()
                os.kill(parent.pid, signal.SIGTERM)
                rc = parent.wait(timeout=15.0)
                elapsed = time.monotonic() - t0
                self.assertEqual(rc, 128 + int(signal.SIGTERM))
                self.assertLess(elapsed, 15.0)
                for pid, flag in zip(pids, flags):
                    dead = self._wait_pid_dead(pid)
                    flag[0] = not dead
                    self.assertTrue(dead, f"pid {pid} survived double SIGTERM")

    def test_run_pipeline_preserves_sig_ign_and_restores_handlers(self) -> None:
        ign_sig = getattr(signal, "SIGHUP", signal.SIGTERM)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            ready = tmp / "ready.pid"
            release = tmp / "release"
            result_file = tmp / "result.json"
            err_log = tmp / "parent_ign.log"
            child_script = (
                "import os, pathlib, time\n"
                f"rf = pathlib.Path({str(ready)!r})\n"
                "tf = rf.with_suffix('.tmp')\n"
                "tf.write_text(str(os.getpid()), encoding='utf-8')\n"
                "os.replace(tf, rf)\n"
                f"rel = pathlib.Path({str(release)!r})\n"
                "deadline = time.monotonic() + 30.0\n"
                "while not rel.is_file() and time.monotonic() < deadline:\n"
                "    time.sleep(0.02)\n"
            )
            body = (
                "import json, pathlib, signal\n"
                f"sig = {int(ign_sig)}\n"
                "signal.signal(sig, signal.SIG_IGN)\n"
                "if sig != int(signal.SIGTERM):\n"
                "    signal.signal(signal.SIGTERM, signal.SIG_DFL)\n"
                f"tmp = pathlib.Path({str(tmp)!r})\n"
                "seen = {}\n"
                "orig_popen = adapter.subprocess.Popen\n"
                "def _popen(*a, **kw):\n"
                "    seen['during_ign'] = signal.getsignal(sig) == signal.SIG_IGN\n"
                "    seen['term_guarded'] = signal.getsignal(signal.SIGTERM) is adapter._handle_termination_signal\n"
                "    return orig_popen(*a, **kw)\n"
                "adapter.subprocess.Popen = _popen\n"
                f"adapter.build_command = lambda *a, **kw: [sys.executable, '-B', '-S', '-c', {child_script!r}]\n"
                "res = adapter.run_pipeline(tmp, tmp / 'wf.json', tmp / 'r_ign', adapter.RunSettings(timeout_seconds=30))\n"
                "seen['after_ign'] = signal.getsignal(sig) == signal.SIG_IGN\n"
                "seen['exit_code'] = res['exit_code']\n"
                f"pathlib.Path({str(result_file)!r}).write_text(json.dumps(seen), encoding='utf-8')\n"
            )
            parent = self._spawn_adapter_parent(body, err_log)
            self.assertTrue(
                self._wait_for_file(ready, parent),
                f"child never started: {err_log.read_text(encoding='utf-8', errors='replace')}",
            )
            cpid = int(ready.read_text(encoding="utf-8").strip())
            cflag = self._register_pid_cleanup(cpid)
            os.kill(parent.pid, ign_sig)
            time.sleep(0.15)
            self.assertIsNone(parent.poll(), f"parent exited despite SIG_IGN on {ign_sig.name}")
            release.write_text("go", encoding="utf-8")
            rc = parent.wait(timeout=30.0)
            cflag[0] = not self._wait_pid_dead(cpid)
            self.assertEqual(rc, 0, err_log.read_text(encoding="utf-8", errors="replace"))
            seen = json.loads(result_file.read_text(encoding="utf-8"))
            self.assertEqual(seen["exit_code"], 0)
            self.assertTrue(seen["during_ign"])
            self.assertTrue(seen["after_ign"])
            if ign_sig != signal.SIGTERM:
                self.assertTrue(seen["term_guarded"])

            # Non-Python (None) and SIG_IGN handlers are never overwritten.
            for sentinel in (None, signal.SIG_IGN):
                with (
                    mock.patch.object(evolve_adapter.signal, "getsignal", return_value=sentinel),
                    mock.patch.object(evolve_adapter.signal, "signal") as mock_sig,
                ):
                    with evolve_adapter.pipeline_signal_guard():
                        pass
                mock_sig.assert_not_called()

            # Custom handlers are preserved across nesting and restored after
            # normal exit, RuntimeError, and SystemExit; abort state resets cleanly.
            sigs = [
                s for s in ([signal.SIGTERM] + ([signal.SIGHUP] if hasattr(signal, "SIGHUP") else []))
                if signal.getsignal(s) is not None
            ]
            for s in sigs:
                self.addCleanup(signal.signal, s, signal.getsignal(s))
            custom = {s: (lambda _sn, _fr, _s=s: None) for s in sigs}
            for s, fn in custom.items():
                signal.signal(s, fn)

            with evolve_adapter.pipeline_signal_guard():
                for s in sigs:
                    self.assertIs(signal.getsignal(s), evolve_adapter._handle_termination_signal)
                with evolve_adapter.pipeline_signal_guard():
                    for s in sigs:
                        self.assertIs(signal.getsignal(s), evolve_adapter._handle_termination_signal)
                for s in sigs:
                    self.assertIs(signal.getsignal(s), evolve_adapter._handle_termination_signal)
            for s, fn in custom.items():
                self.assertIs(signal.getsignal(s), fn)

            with self.assertRaises(RuntimeError):
                with evolve_adapter.pipeline_signal_guard():
                    raise RuntimeError("boom")
            for s, fn in custom.items():
                self.assertIs(signal.getsignal(s), fn)

            with self.assertRaises(SystemExit) as cm:
                with evolve_adapter.pipeline_signal_guard():
                    handler = signal.getsignal(signal.SIGTERM)
                    handler(int(signal.SIGTERM), None)
            self.assertEqual(cm.exception.code, 128 + int(signal.SIGTERM))
            for s, fn in custom.items():
                self.assertIs(signal.getsignal(s), fn)

            # Subsequent run_pipeline from a non-main thread works without
            # ValueError, does not touch main-thread handlers, and is not stuck aborting.
            fake_proc = mock.Mock(pid=None, returncode=0)
            fake_proc.wait.return_value = 0
            thread_out: dict[str, Any] = {}

            def _worker() -> None:
                try:
                    thread_out["res"] = evolve_adapter.run_pipeline(
                        tmp, tmp / "wf.json", tmp / "r_thread", evolve_adapter.RunSettings(timeout_seconds=5)
                    )
                except BaseException as exc:  # pragma: no cover - asserted below
                    thread_out["exc"] = exc

            with mock.patch.object(evolve_adapter.subprocess, "Popen", return_value=fake_proc):
                t = threading.Thread(target=_worker)
                t.start()
                t.join(timeout=10.0)
            self.assertNotIn("exc", thread_out)
            self.assertEqual(thread_out["res"]["exit_code"], 0)
            for s, fn in custom.items():
                self.assertIs(signal.getsignal(s), fn)

            # evolve_task installs pipeline_signal_guard around recursion.run_mode.
            evolve_adapter.load_harness2()
            from harness2.core import recursion, runmark

            base_dir = tmp / "base_run"
            base_dir.mkdir()
            fake_adapter = mock.Mock()
            fake_adapter.base_tree.return_value = {}
            fake_adapter.execute.return_value = base_dir
            fake_adapter.delivered.return_value = True
            observed_handlers: list[Any] = []

            def _fake_run_mode(*_a: Any, **_kw: Any) -> Any:
                observed_handlers.append(signal.getsignal(signal.SIGTERM))
                raise RuntimeError("stop-after-run-mode")

            with (
                mock.patch.object(runmark, "is_complete", return_value=True),
                mock.patch.object(recursion, "run_mode", side_effect=_fake_run_mode),
                self.assertRaisesRegex(RuntimeError, "stop-after-run-mode"),
            ):
                evolve_run.evolve_task(
                    "demo",
                    adapter=fake_adapter,
                    proposer=mock.Mock(),
                    selector=mock.Mock(),
                    work_dir=tmp / "evolve_work",
                    log=lambda _msg: None,
                )
            self.assertEqual(observed_handlers, [evolve_adapter._handle_termination_signal])
            for s, fn in custom.items():
                self.assertIs(signal.getsignal(s), fn)

    def test_pipeline_signal_guard_terminates_worker_thread_rollouts(self) -> None:
        sig = getattr(signal, "SIGHUP", signal.SIGTERM)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            pids_0 = tmp / "pids_0.txt"
            pids_1 = tmp / "pids_1.txt"
            marker_0 = tmp / "term_0"
            marker_1 = tmp / "term_1"
            started_2 = tmp / "started_2"
            res_0 = tmp / "res_0.json"
            err_log = tmp / "parent_pool.log"
            # Worker 0 exits 0 on SIGTERM (leaving a grandchild) to verify both
            # killpg and non-zero exit_code so runmark.mark_complete is skipped;
            # worker 1 ignores SIGTERM exit; item 2 is queued and must not start.
            script_0 = self._child_with_grandchild_script(pids_0, marker_0, exit_on_term=True)
            script_1 = self._child_with_grandchild_script(pids_1, marker_1, exit_on_term=False)
            script_2 = (
                "import pathlib, time\n"
                f"pathlib.Path({str(started_2)!r}).write_text('started', encoding='utf-8')\n"
                "time.sleep(60)\n"
            )
            body = (
                "from concurrent.futures import ThreadPoolExecutor\n"
                "import json, pathlib, signal\n"
                f"signal.signal({int(sig)}, signal.SIG_DFL)\n"
                f"tmp = pathlib.Path({str(tmp)!r})\n"
                f"scripts = {{'r_0': {script_0!r}, 'r_1': {script_1!r}, 'r_2': {script_2!r}}}\n"
                "def _build(_t, _w, run_dir, _s):\n"
                "    return [sys.executable, '-B', '-S', '-c', scripts[run_dir.name]]\n"
                "adapter.build_command = _build\n"
                "def _run_one(idx):\n"
                "    res = adapter.run_pipeline(\n"
                "        tmp, tmp / 'wf.json', tmp / f'r_{idx}',\n"
                "        adapter.RunSettings(timeout_seconds=60), terminate_grace_seconds=0.5,\n"
                "    )\n"
                "    if idx == 0:\n"
                f"        pathlib.Path({str(res_0)!r}).write_text(json.dumps(res), encoding='utf-8')\n"
                "    return res\n"
                "with adapter.pipeline_signal_guard():\n"
                "    with ThreadPoolExecutor(max_workers=2) as pool:\n"
                "        list(pool.map(_run_one, [0, 1, 2]))\n"
            )
            parent = self._spawn_adapter_parent(body, err_log)
            for pf in (pids_0, pids_1):
                self.assertTrue(
                    self._wait_for_file(pf, parent),
                    f"{pf.name} never appeared: {err_log.read_text(encoding='utf-8', errors='replace')}",
                )
            pids = [
                int(line)
                for pf in (pids_0, pids_1)
                for line in pf.read_text(encoding="utf-8").splitlines()
            ]
            flags = [self._register_pid_cleanup(pid) for pid in pids]
            os.kill(parent.pid, sig)
            rc = parent.wait(timeout=30.0)
            self.assertEqual(
                rc,
                128 + int(sig),
                err_log.read_text(encoding="utf-8", errors="replace"),
            )
            for pid, flag in zip(pids, flags):
                dead = self._wait_pid_dead(pid)
                flag[0] = not dead
                self.assertTrue(dead, f"worker pid {pid} survived parent {sig.name}")
            self.assertFalse(started_2.exists(), "queued rollout spawned after termination signal")
            self.assertTrue(res_0.is_file(), "worker 0 did not finish draining cleanly")
            self.assertNotEqual(json.loads(res_0.read_text(encoding="utf-8"))["exit_code"], 0)


class TestMatrixHarnessSpecAndCompile(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.target = self.tmp / "target"
        self.target.mkdir()
        (self.target / "app.py").write_text("x = 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_extra_args_rejects_harness_flags(self) -> None:
        bad_args_list = [
            ["--harness-mode", "sandboxed"],
            ["--harness-mode=sandboxed"],
            ["--harness-image", "mantis-agy:local"],
            ["--harness-image=mantis-agy:local"],
            ["--harness-verify", "replay"],
            ["--harness-verify=replay"],
            ["--harness-m", "sandboxed"],
            ["--harness-mo=sandboxed"],
            ["--harness-i", "mantis-agy:local"],
            ["--harness-v=replay"],
        ]
        for bad_args in bad_args_list:
            with self.subTest(scope="arm", args=bad_args):
                with self.assertRaisesRegex(ValueError, r"--harness-"):
                    matrix.parse_matrix_spec(
                        {
                            "targets": [{"name": "t", "path": str(self.target)}],
                            "arms": [{"name": "a", "extra_args": bad_args}],
                        },
                        base_dir=self.tmp,
                    )
            with self.subTest(scope="shared", args=bad_args):
                with self.assertRaisesRegex(ValueError, r"--harness-"):
                    matrix.parse_matrix_spec(
                        {
                            "targets": [{"name": "t", "path": str(self.target)}],
                            "shared": {"extra_args": bad_args},
                            "arms": [{"name": "a"}],
                        },
                        base_dir=self.tmp,
                    )

        # Non-executing launcher flags, their abbreviations, and -y-bundled short flags.
        reserved_args_list = [
            ["-h"],
            ["--help"],
            ["--he"],
            ["--dry-run"],
            ["--dry"],
            ["--preflight-only"],
            ["--preflight"],
            ["--pref"],
            ["--test"],
            ["--te"],
            ["-ym", "x"],
            ["-yw/tmp/wf.json"],
            ["-yd/tmp/db"],
            ["-yh"],
            ["-yyh"],
        ]
        for bad_args in reserved_args_list:
            with self.subTest(scope="arm", args=bad_args):
                with self.assertRaisesRegex(ValueError, r"managed by evals\.matrix"):
                    matrix.parse_matrix_spec(
                        {
                            "targets": [{"name": "t", "path": str(self.target)}],
                            "arms": [{"name": "a", "extra_args": bad_args}],
                        },
                        base_dir=self.tmp,
                    )
            with self.subTest(scope="shared", args=bad_args):
                with self.assertRaisesRegex(ValueError, r"managed by evals\.matrix"):
                    matrix.parse_matrix_spec(
                        {
                            "targets": [{"name": "t", "path": str(self.target)}],
                            "shared": {"extra_args": bad_args},
                            "arms": [{"name": "a"}],
                        },
                        base_dir=self.tmp,
                    )

        # Distinct flags sharing a leading prefix, bare -y, and bare "--" remain allowed.
        ok_spec = matrix.parse_matrix_spec(
            {
                "targets": [{"name": "t", "path": str(self.target)}],
                "shared": {
                    "extra_args": [
                        "-y",
                        "--db-timeout",
                        "30",
                        "--db-timeout=30",
                        "--depth",
                        "30",
                        "--deterministic-only",
                        "--timeout",
                        "600",
                        "--probe",
                        "--rescan-changed-harness",
                        "--retry-unexamined",
                        "--",
                    ]
                },
                "arms": [{"name": "a"}],
            },
            base_dir=self.tmp,
        )
        self.assertIn("--db-timeout", ok_spec.shared.extra_args)

        # Direct programmatic ArmSpec cannot bypass _parse_extra_args either.
        arm = matrix.ArmSpec(name="a", extra_args=("--harness-mode", "sandboxed"))
        direct_spec = matrix.MatrixSpec(
            targets=(matrix.TargetSpec(path=self.target, name="t"),),
            arms=(arm,),
        )
        with self.assertRaisesRegex(ValueError, r"--harness-mode"):
            matrix.build_cell_settings(direct_spec, arm)
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            with self.assertRaisesRegex(ValueError, r"--harness-mode"):
                matrix.run_matrix(direct_spec, self.tmp / "out", dry_run=True, log=lambda _s: None)

    def test_parse_harness_validation(self) -> None:
        self.assertEqual(matrix_harness._HARNESS_KEYS, frozenset(HarnessConfig.model_fields))
        invalid_values: list[Any] = [
            "sandboxed",
            ["sandboxed"],
            {"unknown_key": 1},
            {"mode": "invalid"},
            {"mode": "pipeline", "image": "mantis-agy:local"},
            {"mode": "pipeline", "verify": "replay"},
            {"verify": "none"},
            {"verify_token_reserve": True},
            {"verify_token_reserve": -1},
            {"command": None},
            {"command": []},
            {"command": ["relative/run"]},
            {"command": ["/bin/a=b"]},
            {"command": ["/bin/run", "bad\x00arg"]},
            {"image": ""},
            {"image": "-bad:1"},
            {"image": "bad image:1"},
            {"image": "bad\x00:1"},
            {"include_skills": "false"},
            {"protocols": []},
            {"protocols": [123]},
            {"allowed_models": []},
            {"allowed_models": ["   "]},
            {"regression_test_cmd": "   "},
            {"regression_test_cmd": "pytest\x00"},
        ]
        for bad in invalid_values:
            with self.subTest(harness=bad):
                with self.assertRaises(ValueError):
                    matrix.parse_matrix_spec(
                        {
                            "targets": [{"name": "t", "path": str(self.target)}],
                            "arms": [{"name": "sb", "harness": bad}],
                        },
                        base_dir=self.tmp,
                    )

        full_harness = {
            "mode": "sandboxed",
            "image": "mantis-agy:local",
            "command": ["/app/run", "--fast"],
            "protocols": ["gemini"],
            "allowed_models": ["vertex_ai/gemini-4-hydrogen"],
            "include_skills": False,
            "verify": "replay+judge",
            "verify_token_reserve": 0,
            "regression_test_cmd": "python3 -m unittest",
        }
        spec = matrix.parse_matrix_spec(
            {
                "targets": [{"name": "t", "path": str(self.target)}],
                "arms": [{"name": "sb", "harness": full_harness}],
            },
            base_dir=self.tmp,
        )
        full_harness["command"].append("--mutated")
        self.assertIsNotNone(spec.arms[0].harness)
        assert spec.arms[0].harness is not None
        self.assertEqual(spec.arms[0].harness["command"], ["/app/run", "--fast"])
        self.assertEqual(spec.arms[0].harness["verify_token_reserve"], 0)

    def test_compile_harness_merge_and_gated_features(self) -> None:
        base_wf = self.tmp / "base_sb.json"
        _write_workflow(
            base_wf,
            harness={
                "mode": "sandboxed",
                "image": "mantis-agy:local",
                "verify_token_reserve": 10_000,
            },
        )
        merged = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="sb", harness={"verify": "replay", "verify_token_reserve": None}),
            matrix.SharedSpec(sandbox="gvisor"),
            base_workflow_path=base_wf,
        )
        self.assertEqual(merged["config"]["harness"]["mode"], "sandboxed")
        self.assertEqual(merged["config"]["harness"]["image"], "mantis-agy:local")
        self.assertEqual(merged["config"]["harness"]["verify"], "replay")
        self.assertIsNone(merged["config"]["harness"]["verify_token_reserve"])

        # Explicit mode='pipeline' on a sandboxed base drops inherited sandboxed keys.
        switched = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="pipe", harness={"mode": "pipeline"}),
            matrix.SharedSpec(),
            base_workflow_path=base_wf,
        )
        self.assertEqual(switched["config"]["harness"], {"mode": "pipeline"})
        with self.assertRaises(ValueError):
            matrix.compile_arm_workflow(
                matrix.ArmSpec(name="pipe_bad", harness={"mode": "pipeline", "image": "x:1"}),
                matrix.SharedSpec(),
                base_workflow_path=base_wf,
            )

        for bad_harness in (
            {"image": "mantis-agy:local"},
            {"mode": "pipeline", "verify": "replay"},
            {"mode": "sandboxed"},
            {"mode": "sandboxed", "image": "-bad:1"},
            {"mode": "sandboxed", "image": "mantis-agy:local", "command": ["/bin/a=b"]},
            {"mode": "sandboxed", "image": "mantis-agy:local", "include_skills": True},
            {"mode": "sandboxed", "image": "mantis-agy:local", "protocols": ["anthropic"]},
            {"mode": "sandboxed", "image": "mantis-agy:local", "protocols": ["openai"]},
            {
                "mode": "sandboxed",
                "image": "mantis-agy:local",
                "allowed_models": ["gemini-3.1-flash-lite-image"],
            },
        ):
            with self.subTest(harness=bad_harness):
                with self.assertRaises(ValueError) as cm:
                    matrix.compile_arm_workflow(
                        matrix.ArmSpec(name="sb", harness=bad_harness),
                        matrix.SharedSpec(sandbox="gvisor"),
                    )
                self.assertNotRegex(str(cm.exception), r"\bPR ?[0-9]+[ab]?\b")

        sb_judge = {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay+judge"}
        sb_replay = {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"}

        with self.assertRaisesRegex(ValueError, r"sdk='adk'"):
            matrix.compile_arm_workflow(
                matrix.ArmSpec(name="sb", sdk="antigravity", harness=sb_judge),
                matrix.SharedSpec(sandbox="gvisor"),
            )
        with self.assertRaisesRegex(ValueError, r"sdk='adk'"):
            matrix.compile_arm_workflow(
                matrix.ArmSpec(
                    name="sb",
                    harness=sb_judge,
                    stages={"reviewer": matrix.StageOverride(sdk="antigravity")},
                ),
                matrix.SharedSpec(sandbox="gvisor"),
            )
        with self.assertRaisesRegex(ValueError, r"sdk='adk'"):
            matrix.compile_arm_workflow(
                matrix.ArmSpec(name="sb", harness=sb_judge),
                matrix.SharedSpec(
                    sandbox="gvisor",
                    pin_stages={"reviewer": matrix.StageOverride(sdk="antigravity")},
                ),
            )

        for non_tail in ("researcher", "reproducer"):
            with self.subTest(non_tail=non_tail):
                with self.assertRaisesRegex(ValueError, r"host tail stages"):
                    matrix.compile_arm_workflow(
                        matrix.ArmSpec(
                            name="sb",
                            harness=sb_judge,
                            stages={non_tail: matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen")},
                        ),
                        matrix.SharedSpec(sandbox="gvisor"),
                    )

        with self.assertRaisesRegex(ValueError, r"verify='replay'"):
            matrix.compile_arm_workflow(
                matrix.ArmSpec(
                    name="sb",
                    harness=sb_replay,
                    stages={"reviewer": matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen")},
                ),
                matrix.SharedSpec(sandbox="gvisor"),
            )

        ok = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="sb",
                harness=sb_judge,
                stages={
                    "reviewer": matrix.StageOverride(reasoning_effort="high", sdk="adk"),
                    "critic": matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen"),
                    "calibrator": matrix.StageOverride(reasoning_effort="low"),
                },
            ),
            matrix.SharedSpec(sandbox="gvisor"),
        )
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            loaded = matrix.validate_compiled_workflow(ok, arm_name="sb")
        self.assertEqual(loaded["harness"]["mode"], "sandboxed")
        self.assertEqual(loaded["harness"]["verify"], "replay+judge")

    def test_pinned_reviewer_effort_does_not_override_guest_effort(self) -> None:
        shared = matrix.SharedSpec(
            sandbox="gvisor",
            pin_stages={
                "reviewer": matrix.StageOverride(
                    model="vertex_ai/gemini-4-hydrogen",
                    reasoning_effort="medium",
                )
            },
        )
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            for guest_effort in ("high", "low"):
                with self.subTest(guest_effort=guest_effort):
                    arm_name = f"sb-{guest_effort}"
                    compiled = matrix.compile_arm_workflow(
                        matrix.ArmSpec(
                            name=arm_name,
                            reasoning_effort=guest_effort,
                            harness={
                                "mode": "sandboxed",
                                "image": "mantis-agy:local",
                                "verify": "replay+judge",
                            },
                        ),
                        shared,
                    )
                    self.assertEqual(compiled["config"]["reasoning_effort"], guest_effort)
                    by_id = {n["id"]: n for n in compiled["nodes"]}
                    self.assertEqual(by_id["reviewer"]["reasoning_effort"], "medium")

                    loaded = matrix.validate_compiled_workflow(compiled, arm_name=arm_name)
                    self.assertEqual(loaded["reasoning_effort"], guest_effort)
                    # Guest effort stays independent of the sliced host-tail reviewer stem.
                    resolved = harness_runner._resolve_reasoning_effort(loaded)
                    self.assertEqual(resolved, guest_effort)
                    task = harness_runner.build_task_payload(
                        guest_port=18080,
                        protocols=["gemini"],
                        default_bare_model="gemini-4-hydrogen",
                        bare_allowed_models=["gemini-4-hydrogen"],
                        scan_mode="whole",
                        deadline_seconds=3000.0,
                        reasoning_effort=resolved,
                        compaction_token_threshold=200_000,
                        prior_findings=[],
                    )
                    self.assertEqual(task["reasoning_effort"], guest_effort)
                    meta = matrix.extract_arm_meta(compiled)
                    self.assertEqual(
                        meta["judge_stages"]["reviewer"]["reasoning_effort"], "medium"
                    )

    def test_ignored_pin_stages_and_typo_rejection(self) -> None:
        pins = {
            "reviewer": matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen", sdk="adk"),
            "critic": matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen", sdk="adk"),
            "calibrator": matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen"),
            "reproducer": matrix.StageOverride(
                model="vertex_ai/claude-opus-5-5", sdk="antigravity"
            ),
        }
        shared = matrix.SharedSpec(sandbox="gvisor", pin_stages=pins)

        wf_judge = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="sb", harness={"mode": "sandboxed", "image": "mantis-agy:local"}),
            shared,
        )
        by_id = {n["id"]: n for n in wf_judge["nodes"]}
        self.assertEqual(by_id["reviewer"]["model"], "vertex_ai/gemini-4-hydrogen")
        self.assertEqual(by_id["critic"]["model"], "vertex_ai/gemini-4-hydrogen")
        self.assertEqual(by_id["calibrator"]["model"], "vertex_ai/gemini-4-hydrogen")
        self.assertNotIn("model", by_id["reproducer"])
        self.assertNotIn("sdk", by_id["reproducer"])
        self.assertEqual(matrix.get_ignored_pin_stages(wf_judge, pins), ["reproducer"])

        wf_replay = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="sbr",
                harness={"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"},
            ),
            shared,
        )
        by_id_r = {n["id"]: n for n in wf_replay["nodes"]}
        for nid in pins:
            self.assertNotIn("model", by_id_r[nid])
        self.assertEqual(
            matrix.get_ignored_pin_stages(wf_replay, pins),
            ["calibrator", "critic", "reproducer", "reviewer"],
        )

        wf_pipe = matrix.compile_arm_workflow(matrix.ArmSpec(name="adk"), shared)
        self.assertEqual(matrix.get_ignored_pin_stages(wf_pipe, pins), [])

        with self.assertRaises(ValueError):
            matrix.compile_arm_workflow(
                matrix.ArmSpec(
                    name="sb", harness={"mode": "sandboxed", "image": "mantis-agy:local"}
                ),
                matrix.SharedSpec(
                    sandbox="gvisor",
                    pin_stages={"reveiwer": matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen")},
                ),
            )

    def test_extract_arm_meta_and_spec_identity_backcompat_and_slicing(self) -> None:
        wf_default = matrix.compile_arm_workflow(matrix.ArmSpec(name="adk"), matrix.SharedSpec())
        wf_pipe_explicit = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="pipe", harness={"mode": "pipeline"}), matrix.SharedSpec()
        )
        for wf in (wf_default, wf_pipe_explicit):
            meta = matrix.extract_arm_meta(wf)
            self.assertNotIn("harness", meta)
            self.assertNotIn("max_wall_clock_seconds", meta)
            self.assertNotIn("ignored_pin_stages", meta)
            self.assertTrue(matrix._effective_fork_state(meta))

        custom_wf_path = self.tmp / "pg.json"
        raw = json.loads(WORKFLOW_PATH.read_text(encoding="utf-8"))
        for node in raw["nodes"]:
            if node["id"] == "architect":
                node["reasoning_effort"] = "low"
            elif node["id"] == "reviewer":
                node["reasoning_effort"] = "high"
            elif node["id"] == "critic":
                node["reasoning_effort"] = "medium"
        custom_wf_path.write_text(json.dumps(raw), encoding="utf-8")

        wf_pipe_pg = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="adk"), matrix.SharedSpec(), base_workflow_path=custom_wf_path
        )
        meta_pipe_pg = matrix.extract_arm_meta(wf_pipe_pg)
        self.assertEqual(meta_pipe_pg["judge_stages"]["reviewer"]["reasoning_effort"], "low")
        self.assertEqual(meta_pipe_pg["judge_stages"]["critic"]["reasoning_effort"], "low")

        wf_sb_pg = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="sb", harness={"mode": "sandboxed", "image": "mantis-agy:local"}),
            matrix.SharedSpec(sandbox="gvisor"),
            base_workflow_path=custom_wf_path,
        )
        meta_sb = matrix.extract_arm_meta(
            wf_sb_pg,
            extra_args=("--max-time", "1h"),
            ignored_pin_stages=("reproducer",),
        )
        self.assertEqual(set(meta_sb["judge_stages"]), {"reviewer", "critic"})
        self.assertEqual(meta_sb["judge_stages"]["reviewer"]["reasoning_effort"], "high")
        self.assertEqual(meta_sb["judge_stages"]["critic"]["reasoning_effort"], "high")
        self.assertEqual(set(meta_sb["stage_sdks"]), {"calibrator", "critic", "reviewer"})
        self.assertEqual(meta_sb["ignored_pin_stages"], ["reproducer"])
        self.assertEqual(meta_sb["max_wall_clock_seconds"], 3600.0)
        self.assertEqual(meta_sb["harness"]["verify"], "replay+judge")
        self.assertEqual(meta_sb["harness"]["command"], ["/opt/mantis/run-harness"])
        self.assertEqual(meta_sb["harness"]["protocols"], ["gemini"])
        self.assertFalse(meta_sb["harness"]["include_skills"])
        self.assertTrue(meta_sb["enable_fork"])
        self.assertFalse(matrix._effective_fork_state(meta_sb))

        wf_sb_replay = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="sbr",
                harness={"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"},
            ),
            matrix.SharedSpec(sandbox="gvisor"),
        )
        meta_sbr = matrix.extract_arm_meta(wf_sb_replay)
        self.assertEqual(meta_sbr["judge_stages"], {})
        self.assertEqual(meta_sbr["stage_sdks"], {})
        self.assertFalse(matrix._effective_fork_state(meta_sbr))

        spec = matrix.MatrixSpec(
            targets=(matrix.TargetSpec(path=self.target, name="t"),),
            arms=(
                matrix.ArmSpec(name="adk"),
                matrix.ArmSpec(name="pipe", harness={"mode": "pipeline"}),
                matrix.ArmSpec(name="sb", harness={"mode": "sandboxed", "image": "mantis-agy:local"}),
            ),
        )
        identity = matrix.build_spec_identity(
            spec,
            {"adk": wf_default, "pipe": wf_pipe_explicit, "sb": wf_sb_pg},
            {
                "adk": matrix.extract_arm_meta(wf_default),
                "pipe": matrix.extract_arm_meta(wf_pipe_explicit),
                "sb": meta_sb,
            },
            {"t": None},
        )
        self.assertEqual(
            set(identity["arms"]["adk"]), {"workflow_sha256", "extra_args", "enable_fork", "sdk"}
        )
        self.assertNotIn("harness", identity["arms"]["pipe"])
        self.assertEqual(identity["arms"]["sb"]["harness"], meta_sb["harness"])

    def test_dry_run_preconditions_and_max_wall_clock_fail_fast(self) -> None:
        env = _clean_vertex_env()
        with mock.patch.dict(os.environ, env, clear=True):
            # Default workflow.json (43200s) without --max-time fails fast before writing manifest.
            out_default = self.tmp / "out_default"
            spec_default = _make_sandboxed_spec(self.target, shared_extra_args=[])
            with self.assertRaisesRegex(ValueError, r"22200"):
                matrix.run_matrix(spec_default, out_default, dry_run=True, log=lambda _s: None)
            self.assertFalse((out_default / matrix.MANIFEST_NAME).exists())

            for bad_time_args in (
                ["--max-time", "22200s"],
                ["--max-time=22200"],
                ["--max-time", "0"],
                ["--max-time", "unlimited"],
                ["--max-time", "nan"],
                ["--max-time", "inf"],
                ["--max-time"],
            ):
                with self.subTest(args=bad_time_args):
                    sp = _make_sandboxed_spec(self.target, shared_extra_args=bad_time_args)
                    with self.assertRaises(ValueError):
                        matrix.run_matrix(sp, self.tmp / "out_bad", dry_run=True, log=lambda _s: None)

            for bad_wall in (22200, 0, True):
                with self.subTest(budget_wall=bad_wall):
                    wf_p = self.tmp / f"wf_bad_{bad_wall!r}.json"
                    _write_workflow(
                        wf_p,
                        budget={
                            "max_wall_clock_seconds": bad_wall,
                            "max_tokens": 1_000_000,
                            "max_llm_calls": 100,
                        },
                    )
                    sp = _make_sandboxed_spec(self.target, shared_extra_args=[], base_workflow=wf_p)
                    with self.assertRaises(ValueError):
                        matrix.run_matrix(sp, self.tmp / "out_bad", dry_run=True, log=lambda _s: None)

            # Top-level budget and config.budget fallback both work; 22199s and last-wins work.
            wf_top = self.tmp / "wf_top.json"
            _write_workflow(
                wf_top,
                budget={"max_wall_clock_seconds": 3600, "max_tokens": 1_000_000, "max_llm_calls": 100},
            )
            matrix.run_matrix(
                _make_sandboxed_spec(self.target, shared_extra_args=[], base_workflow=wf_top),
                self.tmp / "out_top",
                dry_run=True,
                log=lambda _s: None,
            )

            wf_cfg_b = self.tmp / "wf_cfg_b.json"
            _write_workflow(
                wf_cfg_b,
                drop_top_budget=True,
                config_budget={"max_wall_clock_seconds": 3600, "max_tokens": 1_000_000, "max_llm_calls": 100},
            )
            matrix.run_matrix(
                _make_sandboxed_spec(self.target, shared_extra_args=[], base_workflow=wf_cfg_b),
                self.tmp / "out_cfg_b",
                dry_run=True,
                log=lambda _s: None,
            )

            # Empty top-level budget: {} shadows config.budget (matching graph_loader.py).
            wf_empty_top = self.tmp / "wf_empty_top.json"
            _write_workflow(
                wf_empty_top,
                budget={},
                config_budget={"max_wall_clock_seconds": 3600, "max_tokens": 1_000_000, "max_llm_calls": 100},
            )
            with self.assertRaisesRegex(ValueError, r"22200"):
                matrix.run_matrix(
                    _make_sandboxed_spec(self.target, shared_extra_args=[], base_workflow=wf_empty_top),
                    self.tmp / "out_empty_top",
                    dry_run=True,
                    log=lambda _s: None,
                )
            with self.assertRaisesRegex(ValueError, r"JSON object"):
                matrix_harness._parse_workflow_budget({"budget": []}, where="test")

            matrix.run_matrix(
                _make_sandboxed_spec(
                    self.target,
                    shared_extra_args=["--max-time", "22199s"],
                    timeout_seconds=22500,
                ),
                self.tmp / "out_22199",
                dry_run=True,
                log=lambda _s: None,
            )

            # Arm extra_args overrides shared extra_args (last-wins).
            matrix.run_matrix(
                _make_sandboxed_spec(
                    self.target,
                    shared_extra_args=["--max-time", "12h"],
                    arm_extra_args=["--max-time", "1h"],
                ),
                self.tmp / "out_override_ok",
                dry_run=True,
                log=lambda _s: None,
            )
            with self.assertRaisesRegex(ValueError, r"22200"):
                matrix.run_matrix(
                    _make_sandboxed_spec(
                        self.target,
                        shared_extra_args=["--max-time", "1h"],
                        arm_extra_args=["--max-time", "12h"],
                    ),
                    self.tmp / "out_override_bad",
                    dry_run=True,
                    log=lambda _s: None,
                )

            # Headroom warning when max_wall_clock_seconds >= timeout_seconds.
            for idx, (timeout_s, expect_warn) in enumerate(((3600, True), (3000, True), (3900, False))):
                logs: list[str] = []
                matrix.run_matrix(
                    _make_sandboxed_spec(self.target, timeout_seconds=timeout_s),
                    self.tmp / f"out_hr_{idx}",
                    dry_run=True,
                    log=logs.append,
                )
                saw = any("max_wall_clock_seconds" in line and "timeout_seconds" in line for line in logs)
                self.assertEqual(saw, expect_warn, logs)

            # Short -s=gvisor is accepted (matching scripts.launch.build_parser() / argparse).
            from scripts import launch

            self.assertEqual(
                launch.build_parser().parse_args([str(self.target), "-s=gvisor"]).sandbox,
                "gvisor",
            )
            matrix.run_matrix(
                _make_sandboxed_spec(
                    self.target,
                    shared_overrides={"sandbox": None},
                    arm_extra_args=["-s=gvisor"],
                ),
                self.tmp / "out_short_s_eq_ok",
                dry_run=True,
                log=lambda _s: None,
            )

            # Other fail-closed preconditions (incl. extra_args bypasses).
            bad_specs: list[tuple[str, matrix.MatrixSpec]] = [
                ("default_sandbox", _make_sandboxed_spec(self.target, shared_overrides={"sandbox": None})),
                ("microsandbox", _make_sandboxed_spec(self.target, shared_overrides={"sandbox": "microsandbox"})),
                ("cli_sandbox", _make_sandboxed_spec(self.target, arm_extra_args=["--sandbox", "static-only"])),
                ("cli_short_s", _make_sandboxed_spec(self.target, arm_extra_args=["-sstatic-only"])),
                ("cli_short_s_eq", _make_sandboxed_spec(self.target, arm_extra_args=["-s=static-only"])),
                ("cli_short_s_double_eq", _make_sandboxed_spec(self.target, arm_extra_args=["-s==gvisor"])),
                ("cli_short_s_sep", _make_sandboxed_spec(self.target, arm_extra_args=["-s", "static-only"])),
                ("cli_bundled_ys", _make_sandboxed_spec(self.target, arm_extra_args=["-ys", "static-only"])),
                ("cli_bundled_ys_att", _make_sandboxed_spec(self.target, arm_extra_args=["-ysstatic-only"])),
                ("cli_bundled_yys", _make_sandboxed_spec(self.target, arm_extra_args=["-yys=static-only"])),
                ("no_budget", _make_sandboxed_spec(self.target, arm_extra_args=["--no-budget"])),
                ("no_budget_abbrev", _make_sandboxed_spec(self.target, arm_extra_args=["--no-budg"])),
                ("objective", _make_sandboxed_spec(self.target, arm_extra_args=["--objective", "find auth bugs"])),
                ("objective_eq", _make_sandboxed_spec(self.target, arm_extra_args=["--objective=find bugs"])),
                ("objective_abbrev", _make_sandboxed_spec(self.target, arm_extra_args=["--obj", "find bugs"])),
                ("probe", _make_sandboxed_spec(self.target, arm_extra_args=["--probe"])),
                ("probe_eq", _make_sandboxed_spec(self.target, arm_extra_args=["--probe=1"])),
                ("probe_llm", _make_sandboxed_spec(self.target, arm_extra_args=["--probe-llm"])),
                ("probe_abbrev", _make_sandboxed_spec(self.target, arm_extra_args=["--prob"])),
                ("interactive", _make_sandboxed_spec(self.target, arm_extra_args=["--interactive"])),
                ("interactive_abbrev", _make_sandboxed_spec(self.target, arm_extra_args=["--inter"])),
                ("max_time_abbrev", _make_sandboxed_spec(self.target, arm_extra_args=["--max-ti=12h"])),
                ("parallel_2", _make_sandboxed_spec(self.target, shared_overrides={"parallel": 2})),
                ("cli_parallel_2", _make_sandboxed_spec(self.target, arm_extra_args=["--parallel", "2"])),
                ("cli_passes_2", _make_sandboxed_spec(self.target, arm_extra_args=["--passes", "2"])),
                ("token_0", _make_sandboxed_spec(self.target, shared_overrides={"token_budget": 0})),
                ("cli_token_0", _make_sandboxed_spec(self.target, arm_extra_args=["--token-budget", "0"])),
                ("cli_max_tokens_0", _make_sandboxed_spec(self.target, arm_extra_args=["--max-tokens", "0"])),
                ("calls_0", _make_sandboxed_spec(self.target, shared_overrides={"max_llm_calls": 0})),
                ("cli_calls_0", _make_sandboxed_spec(self.target, arm_extra_args=["--max-llm-calls", "0"])),
                (
                    "reserve_eq_budget",
                    _make_sandboxed_spec(
                        self.target,
                        shared_overrides={"token_budget": 500_000},
                        harness_overrides={"verify_token_reserve": 500_000},
                    ),
                ),
                ("cli_scan_changed", _make_sandboxed_spec(self.target, arm_extra_args=["--scan-mode", "changed"])),
                ("auto_dir", _make_sandboxed_spec(self.target, shared_overrides={"scan_mode": "auto"})),
                ("cli_api_base", _make_sandboxed_spec(self.target, arm_extra_args=["--api-base", "https://example.invalid"])),
            ]
            for mode in ("file-by-file", "uncovered", "cross-functional", "changed"):
                bad_specs.append(
                    (f"scan_{mode}", _make_sandboxed_spec(self.target, shared_overrides={"scan_mode": mode}))
                )
            wf_api = self.tmp / "wf_api.json"
            _write_workflow(wf_api, api_base="https://example.invalid")
            bad_specs.append(("cfg_api_base", _make_sandboxed_spec(self.target, base_workflow=wf_api)))

            for label, sp in bad_specs:
                with self.subTest(case=label):
                    with self.assertRaises(ValueError):
                        matrix.run_matrix(sp, self.tmp / f"out_{label}", dry_run=True, log=lambda _s: None)

            ok_spec = _make_sandboxed_spec(self.target)
            with self.assertRaisesRegex(ValueError, r"MANTIS_ALLOW_SANDBOX_DOWNGRADE"):
                matrix.run_matrix(
                    ok_spec,
                    self.tmp / "out_dg",
                    dry_run=True,
                    base_env={**env, "MANTIS_ALLOW_SANDBOX_DOWNGRADE": "1"},
                    log=lambda _s: None,
                )
            with self.assertRaisesRegex(ValueError, r"LLM_API_BASE"):
                matrix.run_matrix(
                    ok_spec,
                    self.tmp / "out_env_api",
                    dry_run=True,
                    base_env={**env, "LLM_API_BASE": "https://example.invalid"},
                    log=lambda _s: None,
                )
            for idx, (env_key, env_val) in enumerate((
                ("MANTIS_PROBE_LLM", "1"),
                ("MANTIS_PROBE_LLM", " true "),
                ("MANTIS_PROBE_LLM", "YES"),
                ("GOOGLE_API_USE_MTLS_ENDPOINT", "always"),
                ("GOOGLE_API_USE_CLIENT_CERTIFICATE", "true"),
                ("GOOGLE_API_CERTIFICATE_CONFIG", "/tmp/cert.json"),
            )):
                with self.subTest(env_key=env_key, env_val=env_val):
                    with self.assertRaisesRegex(ValueError, env_key):
                        matrix.run_matrix(
                            ok_spec,
                            self.tmp / f"out_env_bad_{idx}",
                            dry_run=True,
                            base_env={**env, env_key: env_val},
                            log=lambda _s: None,
                        )
            matrix.run_matrix(
                ok_spec,
                self.tmp / "out_env_ok",
                dry_run=True,
                base_env={
                    **env,
                    "MANTIS_PROBE_LLM": "0",
                    "GOOGLE_API_USE_MTLS_ENDPOINT": "never",
                    "GOOGLE_API_USE_CLIENT_CERTIFICATE": "false",
                    "GOOGLE_API_CERTIFICATE_CONFIG": "",
                },
                log=lambda _s: None,
            )

            # Single-file target may use scan_mode='auto'.
            single_file = self.target / "app.py"
            matrix.run_matrix(
                _make_sandboxed_spec(single_file, shared_overrides={"scan_mode": "auto"}),
                self.tmp / "out_single_auto",
                dry_run=True,
                log=lambda _s: None,
            )

            # Pipeline arm keeps default 43200s and static-only without rejection.
            pipe_spec = matrix.parse_matrix_spec(
                {
                    "targets": [{"name": "t", "path": str(self.target)}],
                    "arms": [{"name": "adk"}],
                },
                base_dir=self.tmp,
            )
            res_pipe = matrix.run_matrix(
                pipe_spec, self.tmp / "out_pipe", dry_run=True, log=lambda _s: None
            )
            self.assertEqual(res_pipe["todo"], 1)


class TestSpendBundleAndOutcome(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_read_spend_summary_retains_14_other_keys_and_validates_harness_dir(self) -> None:
        other_in: dict[str, Any] = {k: idx for idx, k in enumerate(_ALL_14_OTHER_KEYS)}
        other_in["unretained_key"] = 999
        sp_path = self.tmp / "spend.json"
        _write_spend(sp_path, other=other_in, harness_dir=_VALID_HARNESS_DIR, tool_calls=11)
        parsed = matrix.read_spend_summary(sp_path)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        expected_keys = {
            "run_id",
            "prompt_tokens",
            "cached_tokens",
            "output_tokens",
            "reasoning_tokens",
            "fresh_tokens",
            "total_tokens",
            "billed_tokens",
            "llm_calls",
            "graph_steps",
            "elapsed_seconds",
            "cache_discount",
            "pause_trigger",
            "nodes",
            "tool_calls",
            "other",
            "harness_dir",
        }
        self.assertEqual(set(parsed), expected_keys)
        self.assertEqual(parsed["other"], {k: idx for idx, k in enumerate(_ALL_14_OTHER_KEYS)})
        self.assertEqual(parsed["harness_dir"], _VALID_HARNESS_DIR)
        self.assertEqual(parsed["tool_calls"], 11)

        _write_spend(
            sp_path,
            other={
                "ledger_incomplete": True,
                "unmetered_disconnects": -1,
                "guest_tokens": "100",
                "guest_llm_calls": None,
                "guest_attempts": float("nan"),
                "guest_tool_calls": float("inf"),
                "verify_tokens": 0,
                "verify_llm_calls": 3,
            },
        )
        parsed_bad_other = matrix.read_spend_summary(sp_path)
        assert parsed_bad_other is not None
        self.assertEqual(parsed_bad_other["other"], {"verify_tokens": 0, "verify_llm_calls": 3})

        _write_spend(sp_path, other="not-a-dict")
        parsed_str_other = matrix.read_spend_summary(sp_path)
        assert parsed_str_other is not None
        self.assertEqual(parsed_str_other["other"], {})

        uuid_dir = f"harness/12345678-1234-4234-8234-123456789abc-{_ATTEMPT_ID}"
        _write_spend(sp_path, harness_dir=uuid_dir)
        parsed_uuid = matrix.read_spend_summary(sp_path)
        assert parsed_uuid is not None
        self.assertEqual(parsed_uuid["harness_dir"], uuid_dir)

        for bad_dir in (
            f"harness/../run-1-{_ATTEMPT_ID}",
            f"../harness/run-1-{_ATTEMPT_ID}",
            f"/tmp/harness/run-1-{_ATTEMPT_ID}",
            f"harness/run-1/sub-{_ATTEMPT_ID}",
            "harness/run-1-0123456789ABCDEF",
            "harness/run-1-0123",
            f"harness/run-1-{_ATTEMPT_ID}\n",
            f"harness/.hidden-{_ATTEMPT_ID}",
            f"harness/run\\1-{_ATTEMPT_ID}",
            "harness/..",
            "",
            123,
            None,
        ):
            with self.subTest(harness_dir=bad_dir):
                _write_spend(sp_path, harness_dir=bad_dir)
                got = matrix.read_spend_summary(sp_path)
                assert got is not None
                self.assertIsNone(got["harness_dir"])

    def test_build_cell_record_bundle_import_e2e_and_symlink_rejection(self) -> None:
        cell = matrix.MatrixCell(target="t", arm="sb", repeat=0)
        run_dir = self.tmp / "cell_ok"
        attempt_dir = run_dir / _VALID_HARNESS_DIR
        attempt_dir.mkdir(parents=True)
        obs_entry = {
            "guest_id": "f1",
            "finding_id": 1,
            "pre_replay_status": "false_positive",
            "s1_reason": "sentinel matched",
        }
        (attempt_dir / "bundle_import.json").write_text(
            json.dumps({
                "contract_version": 1,
                "evidence_origin": "guest_authored_poc",
                "replay_observed": [obs_entry, "ignored-non-dict", 42],
            }),
            encoding="utf-8",
        )
        _write_spend(
            run_dir / "spend.json",
            harness_dir=_VALID_HARNESS_DIR,
            tool_calls=9,
            other={"unmetered_disconnects": 2, "guest_tool_calls": 7, "verify_tool_calls": 2},
        )
        _write_transcript(run_dir / "transcript.raw.jsonl", tool_calls=2)
        _write_findings_db(
            run_dir / "knowledge.db",
            "run-1",
            [{"filepath": "app.py", "title": "SQLi", "status": "dynamic_confirmed", "cwe": "CWE-89"}],
        )
        rec = matrix._build_cell_record(
            cell, run_dir, {"exit_code": 0, "wall_seconds": 5.0, "timed_out": False},
            attempt=1, exhausted=False,
        )
        self.assertTrue(rec["graded"])
        self.assertEqual(rec["tool_calls"], 9)
        self.assertEqual(rec["evidence_origin"], "guest_authored_poc")
        self.assertEqual(rec["replay_observed"], [obs_entry])
        self.assertEqual(rec["spend"]["other"]["unmetered_disconnects"], 2)

        # other.ledger_incomplete=1 flips exit_code=0 to ungraded ledger_incomplete E2E.
        _write_spend(
            run_dir / "spend.json",
            harness_dir=_VALID_HARNESS_DIR,
            other={"ledger_incomplete": 1},
        )
        rec_inc = matrix._build_cell_record(
            cell, run_dir, {"exit_code": 0, "wall_seconds": 5.0, "timed_out": False},
            attempt=1, exhausted=False,
        )
        self.assertFalse(rec_inc["graded"])
        self.assertEqual(rec_inc["status"], "ungraded")
        self.assertEqual(rec_inc["reason"], "ledger_incomplete")

        # Missing bundle_import.json still emits evidence_origin and empty replay_observed.
        (attempt_dir / "bundle_import.json").unlink()
        rec_missing = matrix._build_cell_record(
            cell, run_dir, {"exit_code": 1, "wall_seconds": 1.0, "timed_out": False},
            attempt=1, exhausted=True,
        )
        self.assertEqual(rec_missing["evidence_origin"], "guest_authored_poc")
        self.assertEqual(rec_missing["replay_observed"], [])

        # NaN and directory bundle_import.json are ignored.
        (attempt_dir / "bundle_import.json").write_text(
            '{"replay_observed": [{"guest_id": "f1", "x": NaN}]}', encoding="utf-8"
        )
        self.assertIsNone(matrix._read_bundle_import(run_dir, _VALID_HARNESS_DIR))
        (attempt_dir / "bundle_import.json").unlink()
        (attempt_dir / "bundle_import.json").mkdir()
        self.assertIsNone(matrix._read_bundle_import(run_dir, _VALID_HARNESS_DIR))

        # Pipeline cell (no harness_dir) omits both keys even if stray bundle_import.json exists.
        pipe_dir = self.tmp / "cell_pipe"
        stray = pipe_dir / _VALID_HARNESS_DIR
        stray.mkdir(parents=True)
        (stray / "bundle_import.json").write_text(json.dumps({"replay_observed": [obs_entry]}))
        _write_spend(pipe_dir / "spend.json")
        rec_pipe = matrix._build_cell_record(
            cell, pipe_dir, {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False},
            attempt=1, exhausted=False,
        )
        self.assertNotIn("evidence_origin", rec_pipe)
        self.assertNotIn("replay_observed", rec_pipe)

        # Traversal harness_dir is rejected in both _build_cell_record and _read_bundle_import.
        _write_spend(pipe_dir / "spend.json", harness_dir=f"harness/../run-1-{_ATTEMPT_ID}")
        rec_trav = matrix._build_cell_record(
            cell, pipe_dir, {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False},
            attempt=1, exhausted=False,
        )
        self.assertIsNone(rec_trav["spend"]["harness_dir"])
        self.assertNotIn("evidence_origin", rec_trav)
        self.assertIsNone(matrix._read_bundle_import(pipe_dir, f"harness/../run-1-{_ATTEMPT_ID}"))

        # Symlink rejection at harness/, attempt dir, and bundle_import.json (external & in-root).
        outside = self.tmp / "outside"
        attempt_name = _VALID_HARNESS_DIR.split("/", 1)[1]
        (outside / attempt_name).mkdir(parents=True)
        leak_payload = json.dumps({"replay_observed": [{"guest_id": "leak"}]})
        (outside / attempt_name / "bundle_import.json").write_text(leak_payload, encoding="utf-8")

        c_sym_h = self.tmp / "sym_harness"
        c_sym_h.mkdir()
        os.symlink(outside, c_sym_h / "harness")
        self.assertIsNone(matrix._read_bundle_import(c_sym_h, _VALID_HARNESS_DIR))

        c_sym_a = self.tmp / "sym_attempt"
        (c_sym_a / "harness").mkdir(parents=True)
        os.symlink(outside / attempt_name, c_sym_a / _VALID_HARNESS_DIR)
        self.assertIsNone(matrix._read_bundle_import(c_sym_a, _VALID_HARNESS_DIR))

        c_sym_f_ext = self.tmp / "sym_file_ext"
        (c_sym_f_ext / _VALID_HARNESS_DIR).mkdir(parents=True)
        os.symlink(
            outside / attempt_name / "bundle_import.json",
            c_sym_f_ext / _VALID_HARNESS_DIR / "bundle_import.json",
        )
        self.assertIsNone(matrix._read_bundle_import(c_sym_f_ext, _VALID_HARNESS_DIR))

        c_sym_f_in = self.tmp / "sym_file_in"
        (c_sym_f_in / _VALID_HARNESS_DIR).mkdir(parents=True)
        decoy = c_sym_f_in / "decoy.json"
        decoy.write_text(leak_payload, encoding="utf-8")
        os.symlink(decoy, c_sym_f_in / _VALID_HARNESS_DIR / "bundle_import.json")
        _write_spend(c_sym_f_in / "spend.json", harness_dir=_VALID_HARNESS_DIR)
        rec_sym = matrix._build_cell_record(
            cell, c_sym_f_in, {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False},
            attempt=1, exhausted=False,
        )
        self.assertEqual(rec_sym["replay_observed"], [])

    def test_count_cell_tool_calls_prefers_spend_first(self) -> None:
        d = self.tmp / "tc"
        d.mkdir()
        _write_transcript(d / "transcript.raw.jsonl", tool_calls=2)
        self.assertEqual(matrix.count_cell_tool_calls(d, {"tool_calls": 7}), 7)
        self.assertEqual(matrix.count_cell_tool_calls(d, {"tool_calls": 0}), 0)
        self.assertEqual(matrix.count_cell_tool_calls(d, {"tool_calls": None}), 2)
        self.assertEqual(matrix.count_cell_tool_calls(d, None), 2)
        self.assertEqual(matrix.count_cell_tool_calls(d, {"tool_calls": True}), 2)
        self.assertEqual(matrix.count_cell_tool_calls(d, {"tool_calls": -1}), 2)
        self.assertEqual(matrix.count_cell_tool_calls(d, {"tool_calls": "bad"}), 2)

    def test_classify_outcome_precedence_and_guards(self) -> None:
        self.assertEqual(
            matrix.classify_outcome(
                0,
                timed_out=True,
                spend={"pause_trigger": "tripwire_killed", "other": {"ledger_incomplete": 1}},
                has_pending=True,
            ),
            (False, False, "ungraded", "tripwire_killed"),
        )
        self.assertEqual(
            matrix.classify_outcome(0, timed_out=True, spend=None, has_pending=True),
            (False, False, "ungraded", "ledger_incomplete"),
        )
        self.assertEqual(
            matrix.classify_outcome(
                2, timed_out=True, spend={"pause_trigger": "ledger_incomplete"}
            ),
            (False, False, "ungraded", "ledger_incomplete"),
        )
        self.assertEqual(
            matrix.classify_outcome(
                0, timed_out=True, spend={"other": {"ledger_incomplete": 1}}
            ),
            (False, False, "ungraded", "ledger_incomplete"),
        )
        for harmless in (
            None,
            {"other": None},
            {"other": "bad"},
            {"other": {"ledger_incomplete": True}},
            {"other": {"ledger_incomplete": 0}},
        ):
            self.assertEqual(
                matrix.classify_outcome(0, spend=harmless),
                (True, False, "complete", ""),
            )
        self.assertEqual(
            matrix.classify_outcome(0, spend={"pause_trigger": "token_budget"}),
            (True, True, "cap_hit", "token_budget"),
        )
        self.assertEqual(
            matrix.classify_outcome(2, spend={"pause_trigger": "wall_clock"}),
            (True, True, "cap_hit", "wall_clock"),
        )
        self.assertEqual(
            matrix.classify_outcome(4, spend={}),
            (False, False, "ungraded", "exit_code_4"),
        )
        self.assertEqual(
            matrix.classify_outcome(-1, timed_out=True, spend=None),
            (False, False, "ungraded", "timeout"),
        )

    def test_has_pending_and_clear_stale_cell_outputs(self) -> None:
        d = self.tmp / "cell"
        d.mkdir()
        self.assertFalse(matrix.has_pending_harness_attempt(d))
        sub = d / _VALID_HARNESS_DIR
        sub.mkdir(parents=True)
        self.assertFalse(matrix.has_pending_harness_attempt(d))

        # Unreadable harness/ (lstat, scandir open, or partial scandir iteration) fails closed.
        with mock.patch("evals.matrix.os.lstat", side_effect=PermissionError("denied")):
            self.assertTrue(matrix.has_pending_harness_attempt(d))
        with mock.patch("evals.matrix.os.scandir", side_effect=PermissionError("denied")):
            self.assertTrue(matrix.has_pending_harness_attempt(d))

        class _PartialScandir:
            def __enter__(self) -> "_PartialScandir":
                self._yielded = False
                return self

            def __exit__(self, *_exc: Any) -> bool:
                return False

            def __iter__(self) -> "_PartialScandir":
                return self

            def __next__(self) -> Any:
                if not self._yielded:
                    self._yielded = True
                    fake = mock.Mock()
                    fake.is_symlink.return_value = False
                    fake.is_dir.return_value = True
                    fake.path = str(sub)
                    return fake
                raise OSError("partial readdir failure")

        with mock.patch("evals.matrix.os.scandir", return_value=_PartialScandir()):
            self.assertTrue(matrix.has_pending_harness_attempt(d))

        # Dangling symlink at pending is blocking.
        os.symlink(self.tmp / "does_not_exist", sub / "pending")
        self.assertTrue(matrix.has_pending_harness_attempt(d))
        (sub / "pending").unlink()

        # Regular pending file blocks _clear_stale_cell_outputs and preserves cell files.
        (sub / "pending").write_text("{}", encoding="utf-8")
        (d / "spend.json").write_text("{}", encoding="utf-8")
        (d / "knowledge.db").write_text("db", encoding="utf-8")
        self.assertTrue(matrix.has_pending_harness_attempt(d))
        with self.assertRaises(RuntimeError):
            matrix._clear_stale_cell_outputs(d)
        self.assertTrue((sub / "pending").is_file())
        self.assertTrue((d / "spend.json").is_file())
        self.assertTrue((d / "knowledge.db").is_file())

        # Without pending, harness/ and stray ledger.*.tmp are removed (symlink targets spared).
        (sub / "pending").unlink()
        (sub / "ledger.1.1.tmp").write_text("x", encoding="utf-8")
        (d / "ledger.42.1.tmp").write_text("x", encoding="utf-8")
        ext_file = self.tmp / "keep.txt"
        ext_file.write_text("keep", encoding="utf-8")
        os.symlink(ext_file, d / "ledger.99.1.tmp")
        matrix._clear_stale_cell_outputs(d)
        self.assertFalse((d / "harness").exists())
        self.assertFalse((d / "ledger.42.1.tmp").exists())
        self.assertFalse((d / "ledger.99.1.tmp").is_symlink())
        self.assertFalse((d / "spend.json").exists())
        self.assertTrue(ext_file.is_file())

        # Symlinked/non-dir harness/ and symlinked child dir fail closed (matching
        # find_pending_markers) without following or deleting external targets.
        ext_h = self.tmp / "ext_harness"
        (ext_h / "sub").mkdir(parents=True)
        (ext_h / "sub" / "pending").write_text("{}", encoding="utf-8")
        ext_empty = self.tmp / "ext_empty"
        ext_empty.mkdir()
        for target_dir in (ext_h, ext_empty):
            os.symlink(target_dir, d / "harness")
            self.assertTrue(matrix.has_pending_harness_attempt(d))
            with self.assertRaises(RuntimeError):
                matrix._clear_stale_cell_outputs(d)
            self.assertTrue((d / "harness").is_symlink())
            self.assertTrue((ext_h / "sub" / "pending").is_file())
            (d / "harness").unlink()

        (d / "harness").write_text("not-a-dir", encoding="utf-8")
        self.assertTrue(matrix.has_pending_harness_attempt(d))
        with self.assertRaises(RuntimeError):
            matrix._clear_stale_cell_outputs(d)
        self.assertTrue((d / "harness").is_file())
        (d / "harness").unlink()

        (d / "harness").mkdir()
        (d / "harness" / "note.txt").write_text("plain", encoding="utf-8")
        self.assertFalse(matrix.has_pending_harness_attempt(d))
        os.symlink(ext_empty, d / "harness" / "linked")
        self.assertTrue(matrix.has_pending_harness_attempt(d))
        with self.assertRaises(RuntimeError):
            matrix._clear_stale_cell_outputs(d)
        self.assertTrue((d / "harness" / "linked").is_symlink())
        self.assertTrue(ext_empty.is_dir())
        shutil.rmtree(d / "harness")


class TestMatrixHarnessExecutionAndRestart(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.target = self.tmp / "target"
        self.target.mkdir()
        (self.target / "app.py").write_text("x = 1\n", encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_tripwire_killed_no_retry_in_loop_and_on_restart(self) -> None:
        out = self.tmp / "out"
        calls: list[int] = []

        def _runner(_t: Path, _wf: Path, run_dir: Path, _s: Any, **_kw: Any) -> dict[str, Any]:
            calls.append(1)
            _write_pending_attempt(run_dir, include_pending=False, final_ledger=True)
            _write_spend(
                run_dir / "spend.json",
                pause_trigger="tripwire_killed",
                harness_dir=_VALID_HARNESS_DIR,
                exit_code=1,
            )
            return {"exit_code": 1, "wall_seconds": 2.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            res1 = matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=3),
                out,
                runner=_runner,
                log=lambda _s: None,
            )
            d = matrix.cell_dir(out, matrix.MatrixCell("t", "sb", 0))
            self.assertEqual(len(calls), 1)
            self.assertEqual(res1["ran"], 1)
            self.assertEqual(res1["outcomes"], {"exhausted": 1})
            self.assertEqual(
                json.loads((d / matrix.ATTEMPTS_NAME).read_text()),
                {
                    "attempts": 1,
                    "last_status": "ungraded",
                    "last_reason": "tripwire_killed",
                    "terminal": True,
                },
            )
            cell_rec = json.loads((d / matrix.CELL_RESULT_NAME).read_text())
            self.assertFalse(cell_rec["graded"])
            self.assertTrue(cell_rec["exhausted"])
            self.assertEqual(cell_rec["reason"], "tripwire_killed")
            self.assertEqual(cell_rec["evidence_origin"], "guest_authored_poc")
            self.assertTrue((d / matrix.COMPLETE_MARKER).is_file())
            self.assertTrue(json.loads((d / matrix.COMPLETE_MARKER).read_text())["exhausted"])
            self.assertTrue((d / _VALID_HARNESS_DIR / "ledger.json").is_file())

            res2 = matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=5),
                out,
                runner=_runner,
                log=lambda _s: None,
            )
        self.assertEqual(len(calls), 1)
        self.assertEqual(res2["skipped_exhausted"], 1)
        self.assertEqual(res2["ran"], 0)
        self.assertTrue((d / _VALID_HARNESS_DIR / "ledger.json").is_file())
        rep = json.loads((out / matrix.REPORT_JSON_NAME).read_text())
        self.assertTrue(any("tripwire_killed" in w for w in rep["warnings"]))

    def test_ledger_incomplete_no_retry_in_loop_and_on_restart(self) -> None:
        out = self.tmp / "out"
        calls: list[int] = []

        def _runner(_t: Path, _wf: Path, run_dir: Path, _s: Any, **_kw: Any) -> dict[str, Any]:
            calls.append(1)
            _write_spend(
                run_dir / "spend.json",
                pause_trigger="",
                harness_dir=_VALID_HARNESS_DIR,
                other={"ledger_incomplete": 1, "unmetered_disconnects": 2},
                exit_code=1,
            )
            return {"exit_code": 1, "wall_seconds": 3.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=3),
                out,
                runner=_runner,
                log=lambda _s: None,
            )
            res2 = matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=5),
                out,
                runner=_runner,
                log=lambda _s: None,
            )
        self.assertEqual(len(calls), 1)
        self.assertEqual(res2["skipped_exhausted"], 1)
        d = matrix.cell_dir(out, matrix.MatrixCell("t", "sb", 0))
        attempts = json.loads((d / matrix.ATTEMPTS_NAME).read_text())
        self.assertTrue(attempts["terminal"])
        self.assertEqual(attempts["last_reason"], "ledger_incomplete")
        rep = json.loads((out / matrix.REPORT_JSON_NAME).read_text())
        joined = "\n".join(rep["warnings"])
        self.assertIn("Terminal ledger_incomplete", joined)
        self.assertIn("unmetered_disconnects", joined)

    def test_outer_timeout_with_pending_and_final_ledger_no_retry(self) -> None:
        out = self.tmp / "out"
        calls: list[int] = []

        def _runner(_t: Path, _wf: Path, run_dir: Path, _s: Any, **_kw: Any) -> dict[str, Any]:
            calls.append(1)
            # Gatekeeper flushed final: true on stdin EOF, but host died before clearing pending.
            _write_pending_attempt(run_dir, final_ledger=True, include_pending=True)
            return {"exit_code": -1, "wall_seconds": 60.0, "timed_out": True}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=3),
                out,
                runner=_runner,
                log=lambda _s: None,
            )
            res2 = matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=5),
                out,
                runner=_runner,
                log=lambda _s: None,
            )
        d = matrix.cell_dir(out, matrix.MatrixCell("t", "sb", 0))
        self.assertEqual(len(calls), 1)
        self.assertEqual(res2["skipped_exhausted"], 1)
        cell_rec = json.loads((d / matrix.CELL_RESULT_NAME).read_text())
        self.assertEqual(cell_rec["reason"], "ledger_incomplete")
        self.assertTrue(cell_rec["exhausted"])
        self.assertFalse(cell_rec["graded"])
        self.assertTrue(json.loads((d / matrix.ATTEMPTS_NAME).read_text())["terminal"])
        self.assertTrue((d / _VALID_HARNESS_DIR / "pending").is_file())
        self.assertTrue((d / _VALID_HARNESS_DIR / "ledger.json").is_file())

    def test_host_death_restart_dry_run_and_direct_compare(self) -> None:
        out = self.tmp / "out"
        spec = _make_sandboxed_spec(self.target, max_attempts=3)
        calls: list[int] = []

        def _runner(*_a: Any, **_kw: Any) -> dict[str, Any]:
            calls.append(1)
            return {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(spec, out, dry_run=True, log=lambda _s: None)
            d = matrix.cell_dir(out, matrix.MatrixCell("t", "sb", 0))
            _write_pending_attempt(d, final_ledger=True, include_pending=True)

            # 1. Direct compare synthesizes ungraded ledger_incomplete without writing files.
            rep = matrix.compare_matrix(out)
            self.assertEqual(rep["arm_summaries"]["sb"]["ungraded"], 1)
            self.assertEqual(rep["arm_summaries"]["sb"]["ledger_incomplete"], 1)
            self.assertTrue(any("Terminal ledger_incomplete" in w for w in rep["warnings"]))
            for fname in (matrix.ATTEMPTS_NAME, matrix.CELL_RESULT_NAME, matrix.COMPLETE_MARKER):
                self.assertFalse((d / fname).exists(), fname)

            # 2. dry_run skips as exhausted without mutating cell artifacts.
            res_dry = matrix.run_matrix(spec, out, dry_run=True, log=lambda _s: None)
            self.assertEqual(res_dry["skipped_exhausted"], 1)
            self.assertEqual(res_dry["todo"], 0)
            for fname in (matrix.ATTEMPTS_NAME, matrix.CELL_RESULT_NAME, matrix.COMPLETE_MARKER):
                self.assertFalse((d / fname).exists(), fname)

            # 3. Live restart persists terminal markers, never calls runner, preserves harness/.
            res_live = matrix.run_matrix(spec, out, runner=_runner, log=lambda _s: None)
            self.assertEqual(calls, [])
            self.assertEqual(res_live["skipped_exhausted"], 1)
            self.assertEqual(
                json.loads((d / matrix.ATTEMPTS_NAME).read_text()),
                {
                    "attempts": 1,
                    "last_status": "ungraded",
                    "last_reason": "ledger_incomplete",
                    "terminal": True,
                },
            )
            self.assertTrue(json.loads((d / matrix.CELL_RESULT_NAME).read_text())["exhausted"])
            self.assertTrue(json.loads((d / matrix.COMPLETE_MARKER).read_text())["exhausted"])
            self.assertTrue((d / _VALID_HARNESS_DIR / "pending").is_file())
            self.assertTrue((d / _VALID_HARNESS_DIR / "ledger.json").is_file())

            # 4. Pending marker overrides a stale graded cell.json + .complete.
            (d / matrix.ATTEMPTS_NAME).write_text(
                json.dumps({"attempts": 1, "last_status": "complete", "terminal": False})
            )
            (d / matrix.CELL_RESULT_NAME).write_text(
                json.dumps({"graded": True, "status": "complete", "reason": "", "exhausted": False})
            )
            (d / matrix.COMPLETE_MARKER).write_text(json.dumps({"exhausted": False}))
            loaded = matrix.load_matrix_cells(out)
            self.assertEqual(len(loaded), 1)
            self.assertFalse(loaded[0]["graded"])
            self.assertEqual(loaded[0]["reason"], "ledger_incomplete")

            res_stale = matrix.run_matrix(spec, out, runner=_runner, log=lambda _s: None)
            self.assertEqual(res_stale["skipped_graded"], 0)
            self.assertEqual(res_stale["skipped_exhausted"], 1)
            self.assertEqual(calls, [])
            self.assertTrue(json.loads((d / matrix.ATTEMPTS_NAME).read_text())["terminal"])

    def test_parent_crash_recovers_terminal_spend_and_attempts(self) -> None:
        spec = _make_sandboxed_spec(self.target, max_attempts=5)
        calls: list[int] = []

        def _runner(*_a: Any, **_kw: Any) -> dict[str, Any]:
            calls.append(1)
            return {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            # Interruption 1: child wrote final tripwire spend.json and cleared pending,
            # then parent died before writing attempts.json (attempt 2 after 1 retryable fail).
            out1 = self.tmp / "out_crash_spend"
            matrix.run_matrix(spec, out1, dry_run=True, log=lambda _s: None)
            d1 = matrix.cell_dir(out1, matrix.MatrixCell("t", "sb", 0))
            _write_pending_attempt(d1, final_ledger=True, include_pending=False)
            _write_spend(
                d1 / "spend.json",
                pause_trigger="tripwire_killed",
                harness_dir=_VALID_HARNESS_DIR,
                exit_code=1,
            )
            prior_attempts = {
                "attempts": 1,
                "last_status": "ungraded",
                "last_reason": "exit_code_1",
                "terminal": False,
            }
            (d1 / matrix.ATTEMPTS_NAME).write_text(json.dumps(prior_attempts), encoding="utf-8")

            with self.assertRaises(RuntimeError):
                matrix._clear_stale_cell_outputs(d1)
            self.assertTrue((d1 / _VALID_HARNESS_DIR / "ledger.json").is_file())

            rep1 = matrix.compare_matrix(out1)
            self.assertEqual(rep1["arm_summaries"]["sb"]["ungraded"], 1)
            self.assertEqual(rep1["arm_summaries"]["sb"]["tripwire_killed"], 1)
            self.assertEqual(matrix.load_matrix_cells(out1)[0]["attempt"], 2)
            self.assertFalse((d1 / matrix.CELL_RESULT_NAME).exists())

            res1_dry = matrix.run_matrix(spec, out1, dry_run=True, log=lambda _s: None)
            self.assertEqual(res1_dry["skipped_exhausted"], 1)
            self.assertEqual(res1_dry["todo"], 0)
            self.assertEqual(json.loads((d1 / matrix.ATTEMPTS_NAME).read_text()), prior_attempts)
            self.assertFalse((d1 / matrix.CELL_RESULT_NAME).exists())
            self.assertFalse((d1 / matrix.COMPLETE_MARKER).exists())

            res1_live = matrix.run_matrix(spec, out1, runner=_runner, log=lambda _s: None)
            self.assertEqual(calls, [])
            self.assertEqual(res1_live["skipped_exhausted"], 1)
            self.assertEqual(
                json.loads((d1 / matrix.ATTEMPTS_NAME).read_text()),
                {
                    "attempts": 2,
                    "last_status": "ungraded",
                    "last_reason": "tripwire_killed",
                    "terminal": True,
                },
            )
            rec1 = json.loads((d1 / matrix.CELL_RESULT_NAME).read_text())
            self.assertEqual((rec1["attempt"], rec1["exit_code"], rec1["reason"]), (2, 1, "tripwire_killed"))
            self.assertFalse(rec1["graded"])
            self.assertTrue(rec1["exhausted"])
            self.assertTrue(json.loads((d1 / matrix.COMPLETE_MARKER).read_text())["exhausted"])
            self.assertTrue((d1 / _VALID_HARNESS_DIR / "ledger.json").is_file())

            # Interruption 2: parent wrote terminal attempts.json (attempt 2), then died
            # before writing cell.json / .complete (no pending, with and without spend.json).
            for label, with_spend in (("with_spend", True), ("no_spend", False)):
                with self.subTest(case=label):
                    out2 = self.tmp / f"out_crash_att_{label}"
                    matrix.run_matrix(spec, out2, dry_run=True, log=lambda _s: None)
                    d2 = matrix.cell_dir(out2, matrix.MatrixCell("t", "sb", 0))
                    _write_pending_attempt(d2, final_ledger=True, include_pending=False)
                    if with_spend:
                        # tripwire_killed in spend.json overrides ledger_incomplete in attempts.json.
                        _write_spend(
                            d2 / "spend.json",
                            pause_trigger="tripwire_killed",
                            harness_dir=_VALID_HARNESS_DIR,
                            exit_code=1,
                        )
                    (d2 / matrix.ATTEMPTS_NAME).write_text(
                        json.dumps({
                            "attempts": 2,
                            "last_status": "ungraded",
                            "last_reason": "ledger_incomplete" if with_spend else "tripwire_killed",
                            "terminal": True,
                        }),
                        encoding="utf-8",
                    )

                    rep2 = matrix.compare_matrix(out2)
                    self.assertEqual(rep2["arm_summaries"]["sb"]["ungraded"], 1)
                    self.assertEqual(rep2["arm_summaries"]["sb"]["tripwire_killed"], 1)
                    self.assertEqual(matrix.load_matrix_cells(out2)[0]["attempt"], 2)
                    self.assertFalse((d2 / matrix.CELL_RESULT_NAME).exists())

                    res2_dry = matrix.run_matrix(spec, out2, dry_run=True, log=lambda _s: None)
                    self.assertEqual(res2_dry["skipped_exhausted"], 1)
                    self.assertFalse((d2 / matrix.CELL_RESULT_NAME).exists())
                    self.assertFalse((d2 / matrix.COMPLETE_MARKER).exists())

                    res2_live = matrix.run_matrix(spec, out2, runner=_runner, log=lambda _s: None)
                    self.assertEqual(calls, [])
                    self.assertEqual(res2_live["skipped_exhausted"], 1)
                    att2 = json.loads((d2 / matrix.ATTEMPTS_NAME).read_text())
                    self.assertEqual(att2["attempts"], 2)
                    self.assertEqual(att2["last_reason"], "tripwire_killed")
                    self.assertTrue(att2["terminal"])
                    rec2 = json.loads((d2 / matrix.CELL_RESULT_NAME).read_text())
                    self.assertEqual((rec2["attempt"], rec2["reason"]), (2, "tripwire_killed"))
                    self.assertTrue(rec2["exhausted"])
                    self.assertTrue(json.loads((d2 / matrix.COMPLETE_MARKER).read_text())["exhausted"])
                    self.assertTrue((d2 / _VALID_HARNESS_DIR / "ledger.json").is_file())

    def test_recover_terminal_reason_fails_closed_on_corrupt_or_unreadable(self) -> None:
        spec = _make_sandboxed_spec(self.target, max_attempts=3)
        calls: list[int] = []

        def _runner(*_a: Any, **_kw: Any) -> dict[str, Any]:
            calls.append(1)
            return {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False}

        # Absent files (FileNotFoundError) do not trigger terminal recovery.
        empty = self.tmp / "empty_cell"
        empty.mkdir()
        self.assertIsNone(matrix._recover_terminal_reason(empty))
        self.assertIsNone(matrix._recover_terminal_reason(self.tmp / "nonexistent_cell"))

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            for fname in ("spend.json", matrix.ATTEMPTS_NAME):
                for kind in ("bad_json", "non_dict", "bad_utf8", "dir", "dangling_symlink"):
                    with self.subTest(file=fname, kind=kind):
                        out = self.tmp / f"out_corrupt_{fname}_{kind}"
                        matrix.run_matrix(spec, out, dry_run=True, log=lambda _s: None)
                        d = matrix.cell_dir(out, matrix.MatrixCell("t", "sb", 0))
                        _write_pending_attempt(d, final_ledger=True, include_pending=False)
                        p = d / fname
                        if kind == "bad_json":
                            p.write_text("{bad", encoding="utf-8")
                        elif kind == "non_dict":
                            p.write_text("[]", encoding="utf-8")
                        elif kind == "bad_utf8":
                            p.write_bytes(b"\xff\xfe")
                        elif kind == "dir":
                            p.mkdir()
                        else:
                            os.symlink(self.tmp / "missing_target", p)

                        self.assertEqual(matrix._recover_terminal_reason(d), "ledger_incomplete")
                        with self.assertRaises(RuntimeError):
                            matrix._clear_stale_cell_outputs(d)
                        self.assertTrue((d / _VALID_HARNESS_DIR / "ledger.json").is_file())

                        rep = matrix.compare_matrix(out)
                        self.assertEqual(rep["arm_summaries"]["sb"]["ledger_incomplete"], 1)
                        self.assertFalse((d / matrix.CELL_RESULT_NAME).exists())

                        if not (fname == matrix.ATTEMPTS_NAME and kind == "dir"):
                            res = matrix.run_matrix(spec, out, runner=_runner, log=lambda _s: None)
                            self.assertEqual(res["skipped_exhausted"], 1)
                            self.assertEqual(calls, [])
                            self.assertTrue((d / _VALID_HARNESS_DIR / "ledger.json").is_file())

                # Unreadable existing file (PermissionError) fails closed.
                d_perm = self.tmp / f"perm_{fname}"
                _write_pending_attempt(d_perm, final_ledger=True, include_pending=False)
                target_path = str(d_perm / fname)
                real_open = os.open

                def _deny_open(path: Any, flags: int, *args: Any, _tp: str = target_path, **kw: Any) -> int:
                    if str(path) == _tp:
                        raise PermissionError("denied")
                    return real_open(path, flags, *args, **kw)

                with mock.patch("evals.matrix.os.open", side_effect=_deny_open):
                    self.assertEqual(matrix._recover_terminal_reason(d_perm), "ledger_incomplete")
                    with self.assertRaises(RuntimeError):
                        matrix._clear_stale_cell_outputs(d_perm)

            # tripwire_killed keeps priority when the sibling file is corrupt.
            d_tw1 = self.tmp / "tw_spend_corrupt_att"
            d_tw1.mkdir()
            _write_spend(d_tw1 / "spend.json", pause_trigger="tripwire_killed", exit_code=1)
            (d_tw1 / matrix.ATTEMPTS_NAME).write_text("{bad", encoding="utf-8")
            self.assertEqual(matrix._recover_terminal_reason(d_tw1), "tripwire_killed")

            d_tw2 = self.tmp / "tw_att_corrupt_spend"
            d_tw2.mkdir()
            (d_tw2 / "spend.json").write_text("{bad", encoding="utf-8")
            (d_tw2 / matrix.ATTEMPTS_NAME).write_text(
                json.dumps({"attempts": 1, "terminal": True, "last_reason": "tripwire_killed"}),
                encoding="utf-8",
            )
            self.assertEqual(matrix._recover_terminal_reason(d_tw2), "tripwire_killed")

    def test_strict_spend_and_attempts_readers_and_in_loop_corrupt_spend(self) -> None:
        spec = _make_sandboxed_spec(self.target, max_attempts=2)
        calls: list[int] = []

        def _noop_runner(*_a: Any, **_kw: Any) -> dict[str, Any]:
            calls.append(1)
            return {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            # (a) Live symlink spend.json is never followed to populate spend or flip reason.
            ext_spend = self.tmp / "ext_spend.json"
            _write_spend(ext_spend, pause_trigger="tripwire_killed", exit_code=1)
            out_sym = self.tmp / "out_sym_spend"
            matrix.run_matrix(spec, out_sym, dry_run=True, log=lambda _s: None)
            d_sym = matrix.cell_dir(out_sym, matrix.MatrixCell("t", "sb", 0))
            os.symlink(ext_spend, d_sym / "spend.json")

            self.assertIsNone(matrix.read_spend_summary(d_sym / "spend.json"))
            self.assertIsNone(matrix._recovered_terminal_outcome(d_sym)["exit_code"])
            loaded = matrix.load_matrix_cells(out_sym)
            self.assertEqual(len(loaded), 1)
            self.assertFalse(loaded[0]["graded"])
            self.assertEqual(loaded[0]["reason"], "ledger_incomplete")
            self.assertIsNone(loaded[0]["spend"])

            res_sym = matrix.run_matrix(spec, out_sym, runner=_noop_runner, log=lambda _s: None)
            self.assertEqual(res_sym["skipped_exhausted"], 1)
            self.assertEqual(calls, [])
            rec_sym = json.loads((d_sym / matrix.CELL_RESULT_NAME).read_text(encoding="utf-8"))
            self.assertFalse(rec_sym["graded"])
            self.assertTrue(rec_sym["exhausted"])
            self.assertEqual(rec_sym["reason"], "ledger_incomplete")
            self.assertIsNone(rec_sym["spend"])
            self.assertIsNone(rec_sym["exit_code"])
            reloaded = matrix.load_matrix_cells(out_sym)
            self.assertEqual(reloaded[0]["reason"], "ledger_incomplete")
            self.assertIsNone(reloaded[0]["spend"])

            # (b) Live symlink attempts.json is never followed by attempt/persistence readers.
            ext_att = self.tmp / "ext_attempts.json"
            ext_att.write_text(
                json.dumps({"attempts": 2, "terminal": True, "last_reason": "ledger_incomplete"}),
                encoding="utf-8",
            )
            d_att = self.tmp / "sym_attempts_cell"
            d_att.mkdir()
            os.symlink(ext_att, d_att / matrix.ATTEMPTS_NAME)
            (d_att / matrix.COMPLETE_MARKER).write_text(json.dumps({"exhausted": True}), encoding="utf-8")
            (d_att / matrix.CELL_RESULT_NAME).write_text(
                json.dumps({"graded": False, "exhausted": True, "reason": "ledger_incomplete"}),
                encoding="utf-8",
            )
            self.assertEqual(matrix._attempt_count(d_att), 0)
            self.assertFalse(matrix._is_terminal_attempt(d_att))
            self.assertFalse(matrix._is_terminal_persisted(d_att, "ledger_incomplete"))
            self.assertFalse(matrix._is_terminal_persisted(d_att))

            # (c) FIFO spend.json and attempts.json return cleanly without blocking.
            d_fifo = self.tmp / "fifo_cell"
            d_fifo.mkdir()
            os.mkfifo(d_fifo / "spend.json")
            os.mkfifo(d_fifo / matrix.ATTEMPTS_NAME)
            self.assertIsNone(matrix.read_spend_summary(d_fifo / "spend.json"))
            self.assertIsNone(matrix._recovered_terminal_outcome(d_fifo)["exit_code"])
            self.assertEqual(matrix._attempt_count(d_fifo), 0)
            self.assertFalse(matrix._is_terminal_attempt(d_fifo))
            self.assertFalse(matrix._is_terminal_persisted(d_fifo))
            self.assertEqual(matrix._recover_terminal_reason(d_fifo), "ledger_incomplete")

            # (d) In-loop corrupt spend.json without pending is immediately terminal ledger_incomplete.
            for exit_code, max_attempts in ((0, 2), (1, 1)):
                with self.subTest(exit_code=exit_code, max_attempts=max_attempts):
                    out_loop = self.tmp / f"out_corrupt_loop_{exit_code}_{max_attempts}"
                    loop_calls: list[int] = []

                    def _corrupt_runner(
                        _t: Path,
                        _wf: Path,
                        run_dir: Path,
                        _s: Any,
                        _ec: int = exit_code,
                        _calls: list[int] = loop_calls,
                        **_kw: Any,
                    ) -> dict[str, Any]:
                        _calls.append(1)
                        (run_dir / "spend.json").write_text("{bad", encoding="utf-8")
                        return {"exit_code": _ec, "wall_seconds": 1.0, "timed_out": False}

                    res = matrix.run_matrix(
                        _make_sandboxed_spec(self.target, max_attempts=max_attempts),
                        out_loop,
                        runner=_corrupt_runner,
                        log=lambda _s: None,
                    )
                    self.assertEqual(len(loop_calls), 1)
                    self.assertEqual(res["outcomes"], {"exhausted": 1})
                    d_loop = matrix.cell_dir(out_loop, matrix.MatrixCell("t", "sb", 0))
                    rec = json.loads((d_loop / matrix.CELL_RESULT_NAME).read_text(encoding="utf-8"))
                    self.assertFalse(rec["graded"])
                    self.assertEqual(rec["status"], "ungraded")
                    self.assertEqual(rec["reason"], "ledger_incomplete")
                    self.assertTrue(rec["exhausted"])
                    self.assertIsNone(rec["spend"])
                    att = json.loads((d_loop / matrix.ATTEMPTS_NAME).read_text(encoding="utf-8"))
                    self.assertIs(att["terminal"], True)
                    self.assertEqual(att["last_reason"], "ledger_incomplete")
                    self.assertTrue(
                        json.loads((d_loop / matrix.COMPLETE_MARKER).read_text(encoding="utf-8"))["exhausted"]
                    )

    def test_retryable_failure_clears_harness_and_exit_code_4(self) -> None:
        out = self.tmp / "out_retry"
        old_dir = "harness/run-old-aaaaaaaaaaaaaaaa"
        new_dir = "harness/run-new-bbbbbbbbbbbbbbbb"
        seen: list[bool] = []

        def _runner(_t: Path, _wf: Path, run_dir: Path, _s: Any, **_kw: Any) -> dict[str, Any]:
            if not seen:
                seen.append(True)
                _write_pending_attempt(run_dir, old_dir, include_pending=False)
                (run_dir / "ledger.12.1.tmp").write_text("stale", encoding="utf-8")
                _write_spend(run_dir / "spend.json", harness_dir=old_dir, exit_code=1)
                return {"exit_code": 1, "wall_seconds": 1.0, "timed_out": False}
            seen.append((run_dir / old_dir).exists() or (run_dir / "ledger.12.1.tmp").exists())
            att = _write_pending_attempt(run_dir, new_dir, include_pending=False)
            (att / "bundle_import.json").write_text(json.dumps({"replay_observed": []}))
            _write_spend(run_dir / "spend.json", harness_dir=new_dir, tool_calls=5, exit_code=0)
            _write_transcript(run_dir / "transcript.raw.jsonl", tool_calls=1)
            _write_findings_db(run_dir / "knowledge.db", "run-1", [])
            return {"exit_code": 0, "wall_seconds": 2.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=2),
                out,
                runner=_runner,
                log=lambda _s: None,
            )
            self.assertEqual(seen, [True, False])
            d = matrix.cell_dir(out, matrix.MatrixCell("t", "sb", 0))
            rec = json.loads((d / matrix.CELL_RESULT_NAME).read_text())
            self.assertEqual(rec["status"], "complete")
            self.assertEqual(rec["tool_calls"], 5)
            self.assertFalse(json.loads((d / matrix.ATTEMPTS_NAME).read_text())["terminal"])

            # EXIT_AUTH (4) maps to ungraded exit_code_4 (not in TERMINAL_UNGRADED_REASONS).
            out_auth = self.tmp / "out_auth"
            matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=1),
                out_auth,
                runner=lambda *_a, **_kw: {"exit_code": 4, "wall_seconds": 1.0, "timed_out": False},
                log=lambda _s: None,
            )
            d_auth = matrix.cell_dir(out_auth, matrix.MatrixCell("t", "sb", 0))
            rec_auth = json.loads((d_auth / matrix.CELL_RESULT_NAME).read_text())
            self.assertFalse(rec_auth["graded"])
            self.assertEqual(rec_auth["status"], "ungraded")
            self.assertEqual(rec_auth["reason"], "exit_code_4")
            self.assertFalse(json.loads((d_auth / matrix.ATTEMPTS_NAME).read_text())["terminal"])

    def test_in_loop_pending_guard_and_tripwire_plus_ledger_incomplete(self) -> None:
        out_both = self.tmp / "out_both"

        def _runner_both(_t: Path, _wf: Path, run_dir: Path, _s: Any, **_kw: Any) -> dict[str, Any]:
            _write_spend(
                run_dir / "spend.json",
                pause_trigger="tripwire_killed",
                harness_dir=_VALID_HARNESS_DIR,
                other={"ledger_incomplete": 1},
                exit_code=1,
            )
            return {"exit_code": 1, "wall_seconds": 1.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(
                _make_sandboxed_spec(self.target, max_attempts=2),
                out_both,
                runner=_runner_both,
                log=lambda _s: None,
            )
            rep = json.loads((out_both / matrix.REPORT_JSON_NAME).read_text())
            self.assertEqual(rep["arm_summaries"]["sb"]["tripwire_killed"], 1)
            self.assertEqual(rep["arm_summaries"]["sb"]["ledger_incomplete"], 1)
            joined = "\n".join(rep["warnings"])
            self.assertIn("Terminal tripwire_killed", joined)
            self.assertIn("Terminal ledger_incomplete", joined)

            # Pending appearing between initial scan and in-loop _clear_stale_cell_outputs.
            out_race = self.tmp / "out_race"
            d_race = matrix.cell_dir(out_race, matrix.MatrixCell("t", "sb", 0))
            _write_pending_attempt(d_race, final_ledger=False, include_pending=True)
            orig = matrix.has_pending_harness_attempt
            check_count = 0

            def _delayed_pending(path: Path) -> bool:
                nonlocal check_count
                check_count += 1
                if check_count == 1:
                    return False
                return orig(path)

            called = False

            def _never(*_a: Any, **_kw: Any) -> dict[str, Any]:
                nonlocal called
                called = True
                return {"exit_code": 0, "wall_seconds": 0.1, "timed_out": False}

            with mock.patch.object(matrix, "has_pending_harness_attempt", side_effect=_delayed_pending):
                res = matrix.run_matrix(
                    _make_sandboxed_spec(self.target, max_attempts=2),
                    out_race,
                    runner=_never,
                    log=lambda _s: None,
                )
            self.assertFalse(called)
            self.assertEqual(res["outcomes"].get("exhausted"), 1)
            self.assertTrue((d_race / _VALID_HARNESS_DIR / "pending").is_file())
            self.assertTrue(json.loads((d_race / matrix.ATTEMPTS_NAME).read_text())["terminal"])


class TestMatrixHarnessWarnings(unittest.TestCase):
    def test_all_sandboxed_fairness_warnings_and_no_false_positives(self) -> None:
        pins = {
            st: matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen", reasoning_effort="medium")
            for st in matrix.JUDGE_STAGE_IDS
        }
        shared = matrix.SharedSpec(sandbox="gvisor", pin_stages=pins)
        wf_adk = matrix.compile_arm_workflow(matrix.ArmSpec(name="adk", fork=False), shared)
        wf_sb = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="sb", harness={"mode": "sandboxed", "image": "mantis-agy:local"}),
            shared,
        )
        meta_adk = matrix.extract_arm_meta(wf_adk, extra_args=("--max-time", "1h"))
        meta_sb = matrix.extract_arm_meta(
            wf_sb,
            extra_args=("--max-time", "1h"),
            ignored_pin_stages=matrix.get_ignored_pin_stages(wf_sb, pins),
        )
        five_targets = [f"t{i}" for i in range(5)]
        warns = matrix.compute_fairness_warnings(
            arms=["adk", "sb"],
            arms_meta={"adk": meta_adk, "sb": meta_sb},
            targets=five_targets,
            targets_with_gt=[],
            repeats=3,
            arm_summaries={
                "adk": {"ungraded": 0, "cap_hit": 0, "min_cache_discount": 0.1},
                "sb": {"ungraded": 0, "cap_hit": 0, "min_cache_discount": 1.0},
            },
            shared_timeout_seconds=3900.0,
        )
        joined = "\n".join(warns)
        self.assertIn("harness.mode", joined)
        self.assertIn("guest_authored_poc", joined)
        self.assertIn("Ignored shared.pin_stages", joined)
        self.assertIn("reproducer", joined)
        for absent in (
            "Fork asymmetry",
            "Self-grading risk",
            "cache_discount",
            "21600",
            "Outer timeout headroom",
            "verify mismatch",
        ):
            self.assertNotIn(absent, joined)

        # Differing reviewer between pipeline and sandboxed still warns (without naming reproducer).
        wf_adk_diff = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="adk",
                fork=False,
                stages={"reviewer": matrix.StageOverride(model="vertex_ai/claude-opus-5-5")},
            ),
            matrix.SharedSpec(sandbox="gvisor"),
        )
        warns_diff = matrix.compute_fairness_warnings(
            arms=["adk", "sb"],
            arms_meta={"adk": matrix.extract_arm_meta(wf_adk_diff), "sb": meta_sb},
            targets=five_targets,
            targets_with_gt=[],
            repeats=3,
            arm_summaries={},
        )
        sg = [w for w in warns_diff if "Self-grading risk" in w]
        self.assertEqual(len(sg), 1)
        self.assertIn("reviewer", sg[0])
        self.assertNotIn("reproducer", sg[0])

        # Two sandboxed arms triggering every remaining warning.
        wf_sbr = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="sbr",
                harness={"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"},
            ),
            matrix.SharedSpec(sandbox="gvisor"),
        )
        meta_sbr = matrix.extract_arm_meta(wf_sbr, extra_args=("--max-time", "22000s"))
        warns_all = matrix.compute_fairness_warnings(
            arms=["sb", "sbr"],
            arms_meta={"sb": meta_sb, "sbr": meta_sbr},
            targets=five_targets,
            targets_with_gt=five_targets,
            repeats=3,
            arm_summaries={
                "sb": {
                    "ungraded": 1,
                    "cap_hit": 0,
                    "min_cache_discount": 0.1,
                    "tripwire_killed": 1,
                    "unmetered_disconnects": 3,
                },
                "sbr": {"ungraded": 1, "cap_hit": 0, "ledger_incomplete": 1},
            },
            shared_timeout_seconds=22000.0,
        )
        joined_all = "\n".join(warns_all)
        for expected in (
            "guest_authored_poc",
            "verify mismatch",
            "cache_discount < 1.0",
            "21600",
            "Outer timeout headroom",
            "Terminal tripwire_killed",
            "Terminal ledger_incomplete",
            "unmetered_disconnects",
        ):
            self.assertIn(expected, joined_all)

        # Pipeline-only matrix emits no sandboxed warnings even with discount 0.1 and timeout 30000.
        warns_pipe = matrix.compute_fairness_warnings(
            arms=["a", "b"],
            arms_meta={"a": meta_adk, "b": meta_adk},
            targets=five_targets,
            targets_with_gt=five_targets,
            repeats=3,
            arm_summaries={
                "a": {"min_cache_discount": 0.1},
                "b": {"min_cache_discount": 0.1},
            },
            shared_timeout_seconds=30000.0,
        )
        self.assertEqual(warns_pipe, [])

        # compare_matrix E2E reads shared.timeout_seconds from manifest.json.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            target = tmp / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            out = tmp / "out"

            def _runner(_t: Path, _wf: Path, run_dir: Path, _s: Any, **_kw: Any) -> dict[str, Any]:
                _write_spend(
                    run_dir / "spend.json",
                    harness_dir=_VALID_HARNESS_DIR,
                    cache_discount=0.1,
                    tool_calls=3,
                )
                return {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False}

            with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
                matrix.run_matrix(
                    _make_sandboxed_spec(
                        target,
                        timeout_seconds=22000.0,
                        shared_extra_args=["--max-time", "22000s"],
                    ),
                    out,
                    runner=_runner,
                    log=lambda _s: None,
                )
            rep = json.loads((out / matrix.REPORT_JSON_NAME).read_text())
            rep_w = "\n".join(rep["warnings"])
            self.assertIn("21600", rep_w)
            self.assertIn("Outer timeout headroom", rep_w)
            self.assertIn("cache_discount < 1.0", rep_w)


if __name__ == "__main__":
    unittest.main()
