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

"""Unit and security tests for whole-harness sandboxed execution (PR 4).

Runs entirely offline in a host environment without ``google-antigravity``
installed (including under ``MANTIS_CI_STRICT_DEPS=1``).
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable, Mapping, Optional, Sequence
import unittest
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from core import graph_loader, harness_cli, harness_config, harness_runner
from core.harness_runner import (
    artifacts as hr_artifacts,
    ledger as hr_ledger,
    preflight as hr_preflight,
    routes as hr_routes,
    runner as hr_runner,
    verify as hr_verify,
)
from core.budget import BudgetConfig, BudgetController, BudgetExceededError
from core.config import ConfigValidationError, EXIT_AUTH, MantisAuthError
from core.database import (
    get_blocking_harness_attempts,
    init_db,
    mark_harness_attempt_acknowledged,
    mark_harness_attempt_incomplete,
    mark_harness_attempt_pending,
    read_findings,
    record_run,
    write_findings,
)
from core.environments.harness import (
    HarnessExit,
    HarnessSandboxError,
    MAX_GUEST_LOG_BYTES,
)
from core.environments.harness_transfer import (
    OUT_BUNDLE_MAGIC,
    OUT_TAG_END,
    OUT_TAG_FILE,
)
from core.harness_bundle import ReplayRecord
from core.llm_forwarder import ForwarderStats
import main as mantis_main
from scripts import launch, mcp_server, pr_scan

_WORKFLOW_PATH = _REF_ROOT / "workflow.json"
_FAKE_GK_SHA = "a" * 64
_FAKE_IMAGE_ID = "sha256:" + ("b" * 64)
_FAKE_PROJECT = "example-project-123"
_FAKE_KEY = "".join(["test-", "api-", "key-", "0001"])

_CLEAN_ENV_DEFAULTS = {
    "VERTEXAI_PROJECT": _FAKE_PROJECT,
    "VERTEXAI_LOCATION": "global",
    "GOOGLE_CLOUD_PROJECT": "",
    "GOOGLE_CLOUD_LOCATION": "",
    "VERTEXAI_API_KEY": "",
    "VERTEX_API_KEY": "",
    "GEMINI_API_KEY": "",
    "GOOGLE_API_KEY": "",
    "ANTHROPIC_API_KEY": "",
    "OPENAI_API_KEY": "",
    "VERTEX_FLEX": "",
    "VERTEXAI_SERVICE_TIER": "",
    "LLM_API_BASE": "",
    "MANTIS_MODEL": "",
    "MODEL_ID": "",
    "MANTIS_PROBE_LLM": "",
    "MANTIS_ALLOW_SANDBOX_DOWNGRADE": "",
    "MANTIS_MAX_INPUT_TOKENS": "",
    "MANTIS_IGNORE_LOCAL_CONFIG": "",
    "REASONING_EFFORT": "",
    "GOOGLE_API_USE_MTLS_ENDPOINT": "",
    "GOOGLE_API_USE_CLIENT_CERTIFICATE": "",
    "GOOGLE_API_CERTIFICATE_CONFIG": "",
    "MANTIS_TEST_HOST_SENTINEL": "must-not-leak-to-gatekeeper",
}


def _clean_env(**overrides: str) -> mock._patch_dict:
    merged = dict(_CLEAN_ENV_DEFAULTS)
    merged.update(overrides)
    return mock.patch.dict(os.environ, merged, clear=False)


def _base_config(**harness_overrides: Any) -> dict[str, Any]:
    harness: dict[str, Any] = {
        "mode": "sandboxed",
        "image": "mantis-agy:local",
        "command": ["/opt/mantis/run-harness"],
        "protocols": ["gemini"],
        "allowed_models": None,
        "include_skills": False,
        "verify": "replay+judge",
        "verify_token_reserve": None,
        "regression_test_cmd": None,
    }
    harness.update(harness_overrides)
    return {
        "default_model": "vertex_ai/gemini-4-hydrogen",
        "sandbox": {"type": "gvisor", "options": {}},
        "harness": harness,
        "enable_fork": True,
        "compaction_token_threshold": None,
        "harness_fingerprint": "0" * 16,
    }


def _make_budget(
    *,
    run_id: str = "run-test-1",
    max_tokens: int = 100_000,
    max_llm_calls: int = 40,
    max_wall_clock_seconds: float = 3600.0,
    cache_discount: float = 0.1,
) -> BudgetController:
    return BudgetController(
        config=BudgetConfig(
            max_tokens=max_tokens,
            max_llm_calls=max_llm_calls,
            max_wall_clock_seconds=max_wall_clock_seconds,
            cache_discount=cache_discount,
        ),
        run_id=run_id,
    )


def _make_ledger(run_id: str, attempt_id: str, **overrides: Any) -> dict[str, Any]:
    ledger: dict[str, Any] = {
        "ledger_version": 1,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "seq": 3,
        "settled_charged": 1_000,
        "observed_tokens": 1_000,
        "observed_prompt_tokens": 700,
        "observed_output_tokens": 300,
        "observed_reasoning_tokens": 100,
        "observed_cached_tokens": 0,
        "estimated_debit_tokens": 0,
        "llm_calls": 2,
        "attempts": 2,
        "tool_calls": 5,
        "refusals": 0,
        "unmetered_disconnects": 0,
        "dropped_audit_records": 0,
        "strikes": 0,
        "non_strike_count": 0,
        "pause_trigger": "",
        "tripwire_killed": False,
        "auth_failed": False,
        "open_leases": [],
        "in_flight": 0,
        "final": True,
    }
    ledger.update(overrides)
    return ledger


def _make_out_bundle(findings: Mapping[str, Mapping[str, Any]]) -> bytes:
    buf = bytearray(OUT_BUNDLE_MAGIC)
    total = 0
    for fid, payload in sorted(findings.items()):
        path = f"findings/{fid}.json".encode("ascii")
        data = (json.dumps(payload, ensure_ascii=True) + "\n").encode("utf-8")
        buf.extend(struct.pack(">BBH", OUT_TAG_FILE, 0, len(path)))
        buf.extend(path)
        buf.extend(struct.pack(">I", len(data)))
        buf.extend(data)
        total += len(data)
    buf.extend(struct.pack(">BIQ", OUT_TAG_END, len(findings), total))
    return bytes(buf)


def _sample_finding(title: str = "SQL injection in login") -> dict[str, Any]:
    return {
        "title": title,
        "severity": "HIGH",
        "filepath": "app.py",
        "line_numbers": [1],
        "cwe": "CWE-89",
        "description": "Unsanitized query input.",
        "remediation": "Use parameterized queries.",
    }


class _FakeForwarder:
    def __init__(
        self,
        *,
        uds_path: Path,
        routes: Sequence[Any],
        deadline_monotonic: float,
        error_log_path: Path,
        on_auth_failed: Optional[Callable[[], None]] = None,
        stats_obj: Optional[ForwarderStats] = None,
    ) -> None:
        self.uds_path = uds_path
        self.routes = list(routes)
        self.deadline_monotonic = deadline_monotonic
        self.error_log_path = error_log_path
        self.on_auth_failed = on_auth_failed
        self._stats = stats_obj or ForwarderStats(0, 0, False, 0)
        self.started = False
        self.closed = False

    async def start(self) -> None:
        self.started = True

    async def close(self) -> None:
        self.closed = True

    def stats(self) -> ForwarderStats:
        return self._stats


class _FakeStdin:
    def __init__(self, proc: "_FakeGkSubprocess") -> None:
        self._proc = proc
        self.written: list[bytes] = []

    def write(self, data: bytes) -> None:
        self.written.append(data)
        self._proc.on_stdin(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self._proc.on_stdin_close()


class _FakeGkSubprocess:
    """In-memory subprocess driving the real ``_GatekeeperProcess`` wrapper."""

    def __init__(
        self,
        gk_cfg: dict[str, Any],
        *,
        db_path: str,
        ledger_overrides: Optional[dict[str, Any]] = None,
        raw_ledger_text: Optional[str] = None,
        write_ledger: bool = True,
        audit_lines: Sequence[dict[str, Any]] = (),
        emit_stopped: bool = True,
        exit_rc: int = 0,
        stop_hang: bool = False,
        arm_ok: bool = True,
    ) -> None:
        self.gk_cfg = gk_cfg
        self._db_path = db_path
        self._ledger_overrides = dict(ledger_overrides or {})
        self._raw_ledger_text = raw_ledger_text
        self._write_ledger = write_ledger
        self._audit_lines = list(audit_lines)
        self._emit_stopped = emit_stopped
        self._exit_rc = exit_rc
        self._stop_hang = stop_hang
        self._arm_ok = arm_ok
        self.stdin = _FakeStdin(self)
        self.stdout = asyncio.StreamReader()
        self.stderr = asyncio.StreamReader()
        self.returncode: Optional[int] = None
        self._exit_ev = asyncio.Event()
        self.killed = False
        self.pending_file_at_arm = False
        self.pending_db_at_arm = 0
        self.stdout.feed_data(b"READY\n")

    def emit(self, line: str) -> None:
        self.stdout.feed_data((line + "\n").encode("ascii"))

    def _flush_files(self) -> None:
        if self._write_ledger:
            lp = Path(self.gk_cfg["ledger_path"])
            if self._raw_ledger_text is not None:
                lp.write_text(self._raw_ledger_text, encoding="utf-8")
            else:
                payload = _make_ledger(
                    self.gk_cfg["run_id"],
                    self.gk_cfg["attempt_id"],
                    **self._ledger_overrides,
                )
                lp.write_text(json.dumps(payload), encoding="utf-8")
        if self._audit_lines:
            ap = Path(self.gk_cfg["audit_path"])
            ap.write_text(
                "".join(json.dumps(r) + "\n" for r in self._audit_lines),
                encoding="utf-8",
            )

    def _finish(self, rc: int, *, emit_stopped: bool) -> None:
        if self.returncode is not None:
            return
        self._flush_files()
        if emit_stopped:
            self.stdout.feed_data(b"STOPPED\n")
        self.stdout.feed_eof()
        self.stderr.feed_eof()
        self.returncode = rc
        self._exit_ev.set()

    def on_stdin(self, data: bytes) -> None:
        if data == b"ARM\n":
            pending = Path(self.gk_cfg["ledger_path"]).parent / "pending"
            self.pending_file_at_arm = pending.is_file()
            self.pending_db_at_arm = len(
                get_blocking_harness_attempts(self._db_path, self.gk_cfg["run_id"])
            )
            if self._arm_ok:
                self.stdout.feed_data(b"ARMED\n")
            else:
                self._finish(1, emit_stopped=False)
        elif data == b"STOP\n":
            if not self._stop_hang:
                self._finish(self._exit_rc, emit_stopped=self._emit_stopped)

    def on_stdin_close(self) -> None:
        if not self._stop_hang:
            self._finish(self._exit_rc, emit_stopped=self._emit_stopped)

    def kill(self) -> None:
        self.killed = True
        self._finish(-9, emit_stopped=False)

    async def wait(self) -> int:
        await self._exit_ev.wait()
        assert self.returncode is not None
        return self.returncode


class _FakeBridge:
    def __init__(self) -> None:
        self._expected = False
        self._unexpected = False
        self._closed_ev = asyncio.Event()

    @property
    def unexpected_exit(self) -> bool:
        return self._unexpected

    def mark_expected_close(self) -> None:
        self._expected = True

    def trigger_unexpected_exit(self) -> None:
        if not self._expected:
            self._unexpected = True
        self._closed_ev.set()

    async def wait_closed(self) -> tuple[Optional[int], Optional[int]]:
        await self._closed_ev.wait()
        return (2 if self._unexpected else 0, 0)

    async def close(self) -> None:
        self._expected = True
        self._closed_ev.set()


class _FakeRunHandle:
    def __init__(
        self,
        exit_obj: HarnessExit,
        *,
        wait_for_stop: bool = False,
    ) -> None:
        self._exit_obj = exit_obj
        self._wait_for_stop = wait_for_stop
        self._stop_ev = asyncio.Event()
        self.stop_requested = False

    async def request_stop(self) -> None:
        self.stop_requested = True
        self._stop_ev.set()

    async def wait(self) -> HarnessExit:
        if self._wait_for_stop:
            await self._stop_ev.wait()
        return self._exit_obj


class _FakeSandbox:
    def __init__(
        self,
        *,
        image_id: str = _FAKE_IMAGE_ID,
        gk_sha: str = _FAKE_GK_SHA,
        out_bundle: Optional[bytes] = None,
        guest_exit: Optional[HarnessExit] = None,
        wait_for_stop: bool = False,
        on_run: Optional[Callable[["_FakeSandbox"], None]] = None,
        on_open_bridge: Optional[Callable[["_FakeSandbox"], None]] = None,
        on_probe: Optional[Callable[["_FakeSandbox", float], None]] = None,
        close_failures: int = 0,
        **kwargs: Any,
    ) -> None:
        self.init_kwargs = kwargs
        self._image_id = image_id
        self._gk_sha = gk_sha
        self.out_bundle = (
            out_bundle if out_bundle is not None else _make_out_bundle({"f1": _sample_finding()})
        )
        self._guest_exit = guest_exit or HarnessExit(0, False, False, False)
        self._wait_for_stop = wait_for_stop
        self._on_run = on_run
        self._on_open_bridge = on_open_bridge
        self._on_probe = on_probe
        self._close_failures = close_failures
        self.bridge = _FakeBridge()
        self.handle: Optional[_FakeRunHandle] = None
        self.staged: list[tuple[str, bool, bytes]] = []
        self.probed = False
        self.probe_timeout: Optional[float] = None
        self.run_argv: Optional[list[str]] = None
        self.run_env: Optional[dict[str, str]] = None
        self.run_cwd: Optional[str] = None
        self.run_log_path: Optional[Path] = None
        self.quiesced: list[tuple[int, float]] = []
        self.exported = False
        self.closed = False
        self.close_calls = 0

    @property
    def gatekeeper_sha256(self) -> Optional[str]:
        return self._gk_sha

    async def preflight(self) -> str:
        return self._image_id

    async def start(self) -> None:
        return None

    async def stage_tar(self, tar_path: Path, dest: str, *, readonly: bool) -> None:
        self.staged.append((dest, readonly, Path(tar_path).read_bytes()))

    async def open_proxy_bridge(self, _host_uds: Path, _guest_port: int) -> _FakeBridge:
        if self._on_open_bridge is not None:
            self._on_open_bridge(self)
        return self.bridge

    async def run_probe(self, _guest_port: int, _model: str, *, timeout: float = 15.0) -> None:
        self.probe_timeout = timeout
        self.probed = True
        if self._on_probe is not None:
            self._on_probe(self, timeout)

    async def run_harness(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        cwd: str,
        timeout: float,
        log_path: Path,
    ) -> _FakeRunHandle:
        del timeout
        self.run_argv = list(argv)
        self.run_env = dict(env)
        self.run_cwd = cwd
        self.run_log_path = Path(log_path)
        self.handle = _FakeRunHandle(self._guest_exit, wait_for_stop=self._wait_for_stop)
        if self._on_run is not None:
            self._on_run(self)
        return self.handle

    async def quiesce_uid(self, uid: int = 1000, *, grace_seconds: float = 10.0) -> None:
        self.quiesced.append((uid, grace_seconds))

    async def export_out_bundle(self, _guest_dir: str, *, max_bytes: int, timeout: float) -> bytes:
        del max_bytes, timeout
        self.exported = True
        return self.out_bundle

    async def kill_and_close(self) -> None:
        self.close_calls += 1
        if self._close_failures > 0:
            self._close_failures -= 1
            raise HarnessSandboxError("verified container removal failed")
        self.closed = True


class TestHarnessConfigAndGraphLoader(unittest.TestCase):
    def _write_wf(self, path: Path, *, cfg_updates: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        raw = json.loads(_WORKFLOW_PATH.read_text(encoding="utf-8"))
        if cfg_updates:
            raw.setdefault("config", {}).update(cfg_updates)
        path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
        return raw

    def test_host_imports_do_not_require_google_antigravity(self) -> None:
        with tempfile.TemporaryDirectory() as td, _clean_env():
            wf_path = Path(os.path.realpath(td)) / "workflow.json"
            self._write_wf(
                wf_path,
                cfg_updates={"harness": {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"}},
            )
            with mock.patch.dict(
                sys.modules,
                {"google.antigravity": None, "google.adk.labs.antigravity": None},
            ):
                wf, cfg = graph_loader.load_workflow_from_json(str(wf_path), load_local=False)
            self.assertEqual(list(wf.edges), [])
            self.assertEqual(cfg["harness"]["mode"], "sandboxed")
            self.assertEqual(cfg["harness"]["protocols"], ["gemini"])
            self.assertEqual(cfg["_harness_nodes"], [])

    def test_harness_config_validation_and_gated_features(self) -> None:
        ok = graph_loader.HarnessConfig.model_validate(
            {"mode": "sandboxed", "image": "my-agent:local", "command": ["/app/run", "--k=v"]}
        )
        self.assertEqual(ok.verify, "replay+judge")
        self.assertFalse(ok.include_skills)
        for pipe_raw in ({}, {"mode": "pipeline"}):
            pipe = graph_loader.HarnessConfig.model_validate(pipe_raw)
            dumped = pipe.model_dump(by_alias=True, exclude_none=True)
            self.assertEqual(dumped, {"mode": "pipeline"})
            self.assertEqual(
                graph_loader.HarnessConfig.model_validate(dumped).mode, "pipeline"
            )

        for gated in (
            {"mode": "sandboxed", "image": "x:1", "include_skills": True},
            {"mode": "sandboxed", "image": "x:1", "protocols": ["anthropic"]},
            {"mode": "sandboxed", "image": "x:1", "protocols": ["openai"]},
        ):
            with self.assertRaisesRegex(ValueError, "not supported in v1.*future release") as cm:
                graph_loader.HarnessConfig.model_validate(gated)
            self.assertNotIn("PR ", str(cm.exception))
        for bad in (
            {"mode": "sandboxed"},
            {"mode": "sandboxed", "image": "bad image"},
            {"mode": "sandboxed", "image": "-bad"},
            {"mode": "sandboxed", "image": "--format=json"},
            {"mode": "sandboxed", "image": "x:1", "command": ["relative/run"]},
            {"mode": "sandboxed", "image": "x:1", "command": ["/opt/a=b"]},
            {"mode": "sandboxed", "image": "x:1", "command": []},
            {"mode": "sandboxed", "image": "x:1", "protocols": []},
            {"mode": "sandboxed", "image": "x:1", "verify": "none"},
            {"mode": "sandboxed", "image": "x:1", "verify_token_reserve": True},
            {"mode": "sandboxed", "image": "x:1", "verify_token_reserve": -1},
            {"mode": "sandboxed", "image": "x:1", "regression_test_cmd": "   "},
            {"mode": "sandboxed", "image": "x:1", "allowed_models": ["vertex_ai/gemini-3.1-flash-lite-image"]},
            {"mode": "sandboxed", "image": "x:1", "unknown_key": 1},
            {"image": "x:1"},
            {"image": "x:1", "verify": "replay"},
            {"mode": "pipeline", "image": "x:1"},
            {"mode": "pipeline", "verify": "replay"},
            {"mode": "pipeline", "verify": "replay+judge"},
            {"mode": "pipeline", "command": ["/app/run"]},
            {"mode": "pipeline", "allowed_models": ["vertex_ai/gemini-4-hydrogen"]},
            {"mode": "pipeline", "regression_test_cmd": "pytest"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    graph_loader.HarnessConfig.model_validate(bad)
                with self.assertRaises(ValueError):
                    hr_routes._normalize_harness_config({"harness": bad})

    def test_fingerprint_back_compat_and_sandboxed_fields(self) -> None:
        nodes = [{"id": "reviewer", "model": "vertex_ai/gemini-4-hydrogen", "tools": ["read_file"], "instruction": "hi"}]
        fp_base = graph_loader.compute_harness_fingerprint(nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="gvisor")
        fp_none = graph_loader.compute_harness_fingerprint(nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="gvisor", harness=None)
        fp_pipe = graph_loader.compute_harness_fingerprint(nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="gvisor", harness={"mode": "pipeline"})
        self.assertEqual(fp_base, fp_none)
        self.assertEqual(fp_base, fp_pipe)

        h1 = {
            "mode": "sandboxed",
            "command": ["/opt/mantis/run-harness"],
            "protocols": ["gemini"],
            "allowed_models": ["vertex_ai/gemini-4-neon", "vertex_ai/gemini-4-hydrogen"],
            "include_skills": False,
            "verify": "replay+judge",
            "image": _FAKE_IMAGE_ID,
            "gatekeeper_sha256": _FAKE_GK_SHA,
        }
        h1_reordered = {**h1, "allowed_models": list(reversed(h1["allowed_models"]))}
        h2_diff_gk = {**h1, "gatekeeper_sha256": "c" * 64}
        fp_h1 = graph_loader.compute_harness_fingerprint(nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="gvisor", harness=h1)
        fp_h1r = graph_loader.compute_harness_fingerprint(nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="gvisor", harness=h1_reordered)
        fp_h2 = graph_loader.compute_harness_fingerprint(nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="gvisor", harness=h2_diff_gk)
        self.assertNotEqual(fp_base, fp_h1)
        self.assertEqual(fp_h1, fp_h1r)
        self.assertNotEqual(fp_h1, fp_h2)

    def test_load_workflow_slicing_overlay_and_sdk_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            wf_path = root / "workflow.json"
            raw = self._write_wf(wf_path)

            # Local overlay supports top-level "harness".
            local_path = root / "workflow.local.json"
            local_path.write_text(
                json.dumps({"harness": {"mode": "sandboxed", "image": "mantis-agy:local"}}),
                encoding="utf-8",
            )
            _wf, cfg = graph_loader.load_workflow_from_json(
                str(wf_path),
                load_local=True,
                stage_model_overrides={"reviewer": "vertex_ai/gemini-4-neon"},
            )
            kept_ids = {n["id"] for n in cfg["_harness_nodes"]}
            self.assertEqual(kept_ids, set(graph_loader.TAIL_NODE_IDS))
            self.assertEqual(cfg["harness"]["image"], "mantis-agy:local")
            self.assertEqual(cfg["on_enter_status"], {})

            # Non-tail stage override rejected; any override rejected under verify='replay'.
            with self.assertRaisesRegex(ValueError, "explorer"):
                graph_loader.load_workflow_from_json(
                    str(wf_path),
                    load_local=True,
                    stage_model_overrides={"explorer": "vertex_ai/gemini-4-neon"},
                )
            with self.assertRaisesRegex(ValueError, "verify='replay'"):
                graph_loader.load_workflow_from_json(
                    str(wf_path),
                    load_local=True,
                    harness_override={"verify": "replay"},
                    stage_model_overrides={"reviewer": "vertex_ai/gemini-4-neon"},
                )

            # Non-adk sdk_override, stage_sdk_overrides, config.sdk, and kept tail node sdk rejected.
            with self.assertRaisesRegex(ValueError, "sdk_override='adk'"):
                graph_loader.load_workflow_from_json(
                    str(wf_path), load_local=True, sdk_override="antigravity"
                )
            with self.assertRaisesRegex(ValueError, "kept tail node 'reviewer'"):
                graph_loader.load_workflow_from_json(
                    str(wf_path), load_local=True, stage_sdk_overrides={"reviewer": "antigravity"}
                )

            wf_bad_cfg = root / "bad_cfg.json"
            self._write_wf(
                wf_bad_cfg,
                cfg_updates={"sdk": "antigravity", "harness": {"mode": "sandboxed", "image": "x:1"}},
            )
            with self.assertRaisesRegex(ValueError, "config.sdk='adk'"):
                graph_loader.load_workflow_from_json(str(wf_bad_cfg), load_local=False)

            wf_bad_node = root / "bad_node.json"
            raw_node = json.loads(json.dumps(raw))
            raw_node["config"]["harness"] = {"mode": "sandboxed", "image": "x:1"}
            for n in raw_node["nodes"]:
                if n.get("id") == "critic":
                    n["sdk"] = "antigravity"
            wf_bad_node.write_text(json.dumps(raw_node), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "kept tail node 'critic'"):
                graph_loader.load_workflow_from_json(str(wf_bad_node), load_local=False)

            # Model collision rejected at load time.
            wf_col = root / "collision.json"
            self._write_wf(
                wf_col,
                cfg_updates={
                    "harness": {
                        "mode": "sandboxed",
                        "image": "x:1",
                        "allowed_models": [
                            "vertex_ai/gemini-4-hydrogen",
                            "gemini/gemini-4-hydrogen",
                        ],
                    }
                },
            )
            with self.assertRaisesRegex(ValueError, "collision"):
                graph_loader.load_workflow_from_json(str(wf_col), load_local=False)

            # Single-entry provider mismatch rejected at load time.
            wf_pm = root / "provider_mismatch.json"
            self._write_wf(
                wf_pm,
                cfg_updates={
                    "default_model": "vertex_ai/gemini-4-hydrogen",
                    "harness": {
                        "mode": "sandboxed",
                        "image": "x:1",
                        "allowed_models": ["gemini/gemini-4-hydrogen"],
                    },
                },
            )
            with self.assertRaisesRegex(ValueError, "provider"):
                graph_loader.load_workflow_from_json(str(wf_pm), load_local=False)

            # Explicit --harness-mode pipeline alone switches off a sandboxed base;
            # pairing it with a sandboxed-only override field is still rejected.
            _wf_p, cfg_p = graph_loader.load_workflow_from_json(
                str(wf_path),
                load_local=True,
                harness_override={"mode": "pipeline"},
            )
            self.assertEqual(cfg_p["harness"], {"mode": "pipeline"})
            with self.assertRaisesRegex(ValueError, "only valid when mode='sandboxed'"):
                graph_loader.load_workflow_from_json(
                    str(wf_path),
                    load_local=True,
                    harness_override={"mode": "pipeline", "image": "other:1"},
                )

            # check_workflow_not_sandboxed returns None on missing file, fails closed
            # on broken symlinks and non-FileNotFoundError OSErrors.
            self.assertIsNone(
                graph_loader.check_workflow_not_sandboxed(
                    str(root / "missing.json"), caller="test"
                )
            )
            broken = root / "broken.json"
            os.symlink(root / "does-not-exist.json", broken)
            broken_err = graph_loader.check_workflow_not_sandboxed(
                str(broken), caller="test"
            )
            self.assertIsNotNone(broken_err)
            self.assertIn("failed to inspect workflow", broken_err or "")
            with mock.patch("os.lstat", side_effect=PermissionError(errno.EACCES, "denied")):
                perm_err = graph_loader.check_workflow_not_sandboxed(
                    str(wf_path), caller="test"
                )
            self.assertIsNotNone(perm_err)
            self.assertIn("failed to inspect workflow", perm_err or "")


class TestLimitsRoutesLedgerAndSpans(unittest.TestCase):
    def test_compute_guest_limits_and_cache_discount_ppm(self) -> None:
        self.assertEqual(harness_runner.cache_discount_to_ppm(0.1), 100_000)
        self.assertEqual(harness_runner.cache_discount_to_ppm(0.1000001), 100_001)
        for bad in (True, -0.1, 1.1, float("nan"), float("inf")):
            with self.assertRaises(ValueError):
                harness_runner.cache_discount_to_ppm(bad)

        lim = harness_runner.compute_guest_limits(
            max_tokens=1_000_000,
            max_llm_calls=200,
            max_wall_clock_seconds=3600.0,
            accumulated_tokens=0,
            verify="replay+judge",
            verify_token_reserve=None,
        )
        self.assertEqual(lim["verify_token_reserve"], 100_000)
        self.assertEqual(lim["guest_token_limit"], 900_000)
        self.assertEqual(lim["verify_call_reserve"], 32)
        self.assertEqual(lim["guest_call_limit"], 168)
        self.assertEqual(lim["max_attempts"], 264)
        self.assertEqual(lim["guest_attempt_limit"], 232)
        self.assertEqual(lim["verify_wall_reserve"], 600.0)
        self.assertEqual(lim["guest_wall_seconds"], 3000.0)
        self.assertEqual(lim["non_strike_cap"], 1000)

        # 22199s fits (< 21600 after 600s reserve); 22200s and 43200s fail closed.
        ok_edge = harness_runner.compute_guest_limits(
            max_tokens=10_000,
            max_llm_calls=10,
            max_wall_clock_seconds=22_199.0,
            accumulated_tokens=0,
            verify="replay",
            verify_token_reserve=None,
        )
        self.assertEqual(ok_edge["guest_wall_seconds"], 21_599.0)
        self.assertEqual(ok_edge["verify_token_reserve"], 0)
        for bad_wall in (0.0, -1.0, float("inf"), 22_200.0, 43_200.0):
            with self.assertRaises(ValueError):
                harness_runner.compute_guest_limits(
                    max_tokens=10_000,
                    max_llm_calls=10,
                    max_wall_clock_seconds=bad_wall,
                    accumulated_tokens=0,
                    verify="replay",
                    verify_token_reserve=None,
                )
        with self.assertRaises(ValueError):
            harness_runner.compute_guest_limits(
                max_tokens=10_000,
                max_llm_calls=10,
                max_wall_clock_seconds=600.0,
                accumulated_tokens=0,
                verify="replay+judge",
                verify_token_reserve=10_000,
            )

    def test_build_routes_backends_flex_collision_and_api_base(self) -> None:
        # Vertex ADC + Flex -> headers on forwarder, service_tier=None on gatekeeper.
        with _clean_env(VERTEX_FLEX="1"):
            cfg = _base_config()
            gk_r, fwd_r, _dr, bare, _ba, _ra = harness_runner.build_routes(
                config=cfg, harness_cfg=cfg["harness"], effort="medium"
            )
            self.assertEqual(bare, "gemini-4-hydrogen")
            self.assertEqual(len(gk_r), 2)
            self.assertTrue(all(r["retryable_401"] for r in gk_r))
            self.assertTrue(all(r["service_tier"] is None for r in gk_r))
            for fr in fwd_r:
                self.assertEqual(
                    fr.headers,
                    {
                        "X-Vertex-AI-LLM-Request-Type": "shared",
                        "X-Vertex-AI-LLM-Shared-Request-Type": "flex",
                    },
                )

        # Vertex ADC + priority -> headers on forwarder, never body service_tier;
        # Vertex ADC + standard -> omitted on both forwarder and gatekeeper.
        for env_tier, cfg_tier, expected_headers in (
            (
                "priority",
                None,
                {
                    "X-Vertex-AI-LLM-Request-Type": "shared",
                    "X-Vertex-AI-LLM-Shared-Request-Type": "priority",
                },
            ),
            (
                "",
                "priority",
                {
                    "X-Vertex-AI-LLM-Request-Type": "shared",
                    "X-Vertex-AI-LLM-Shared-Request-Type": "priority",
                },
            ),
            ("standard", None, {}),
            ("", "standard", {}),
        ):
            with self.subTest(env_tier=env_tier, cfg_tier=cfg_tier):
                with _clean_env(VERTEXAI_SERVICE_TIER=env_tier):
                    cfg = _base_config()
                    if cfg_tier is not None:
                        cfg["service_tier"] = cfg_tier
                    gk_r, fwd_r, *_ = harness_runner.build_routes(
                        config=cfg, harness_cfg=cfg["harness"], effort="medium"
                    )
                    self.assertTrue(all(r["service_tier"] is None for r in gk_r))
                    for fr in fwd_r:
                        self.assertEqual(dict(fr.headers), expected_headers)

        # Vertex Express works without VERTEXAI_PROJECT and also avoids body service_tier.
        with _clean_env(
            VERTEXAI_PROJECT="",
            VERTEXAI_API_KEY=_FAKE_KEY,
            VERTEXAI_SERVICE_TIER="priority",
        ):
            cfg = _base_config()
            gk_r, fwd_r, *_ = harness_runner.build_routes(
                config=cfg, harness_cfg=cfg["harness"], effort=None
            )
            self.assertFalse(gk_r[0]["retryable_401"])
            self.assertEqual(fwd_r[0].auth_kind, "api_key")
            self.assertEqual(fwd_r[0].api_key, _FAKE_KEY)
            self.assertTrue(all(r["service_tier"] is None for r in gk_r))
            for fr in fwd_r:
                self.assertEqual(
                    dict(fr.headers),
                    {
                        "X-Vertex-AI-LLM-Request-Type": "shared",
                        "X-Vertex-AI-LLM-Shared-Request-Type": "priority",
                    },
                )

        # Gemini Developer API keeps body service_tier (no Vertex headers) and
        # ignores VERTEXAI_SERVICE_TIER.
        for tier in ("flex", "priority", "standard"):
            with self.subTest(gemini_api_tier=tier):
                with _clean_env(GEMINI_API_KEY=_FAKE_KEY):
                    cfg_g = {
                        **_base_config(),
                        "default_model": "gemini/gemini-4-hydrogen",
                        "service_tier": tier,
                    }
                    gk_g, fwd_g, *_ = harness_runner.build_routes(
                        config=cfg_g, harness_cfg=cfg_g["harness"], effort=None
                    )
                    self.assertTrue(all(r["service_tier"] == tier for r in gk_g))
                    self.assertTrue(all(dict(fr.headers) == {} for fr in fwd_g))
        with _clean_env(GEMINI_API_KEY=_FAKE_KEY, VERTEXAI_SERVICE_TIER="priority"):
            cfg_g = {**_base_config(), "default_model": "gemini/gemini-4-hydrogen"}
            gk_g, fwd_g, *_ = harness_runner.build_routes(
                config=cfg_g, harness_cfg=cfg_g["harness"], effort=None
            )
            self.assertTrue(all(r["service_tier"] is None for r in gk_g))
            self.assertTrue(all(dict(fr.headers) == {} for fr in fwd_g))

        # Gemini API route + collision rejection + default_model missing + custom api_base.
        with _clean_env(GEMINI_API_KEY=_FAKE_KEY):
            cfg_col = _base_config(
                allowed_models=["vertex_ai/gemini-4-hydrogen", "gemini/gemini-4-hydrogen"]
            )
            with self.assertRaisesRegex(ValueError, "collision"):
                harness_runner.build_routes(
                    config=cfg_col, harness_cfg=cfg_col["harness"], effort=None
                )
            cfg_miss = _base_config(allowed_models=["vertex_ai/gemini-4-neon"])
            with self.assertRaisesRegex(ValueError, "not in harness.allowed_models"):
                harness_runner.build_routes(
                    config=cfg_miss, harness_cfg=cfg_miss["harness"], effort=None
                )
            cfg_dot = _base_config(allowed_models=["vertex_ai/gemini-4-hydrogen", "vertex_ai/gemini-a..b"])
            with self.assertRaises(ValueError):
                harness_runner.build_routes(
                    config=cfg_dot, harness_cfg=cfg_dot["harness"], effort=None
                )
            cfg_claude = {**_base_config(), "default_model": "anthropic/claude-opus-5-5"}
            with self.assertRaises(ValueError):
                harness_runner.build_routes(
                    config=cfg_claude, harness_cfg=cfg_claude["harness"], effort=None
                )
            # Implicit non-Gemini fast_model is skipped; explicit allowed_models still rejected.
            for fast_bad in ("anthropic/claude-opus-5-5", "openai/gpt-5"):
                cfg_fast = {**_base_config(), "fast_model": fast_bad}
                gk_f, _fwd_f, _dr_f, bare_f, bare_allowed_f, _ra_f = harness_runner.build_routes(
                    config=cfg_fast, harness_cfg=cfg_fast["harness"], effort=None
                )
                self.assertEqual(bare_f, "gemini-4-hydrogen")
                self.assertEqual(bare_allowed_f, ["gemini-4-hydrogen"])
                self.assertEqual(len(gk_f), 2)
                cfg_exp_bad = _base_config(
                    allowed_models=["vertex_ai/gemini-4-hydrogen", fast_bad]
                )
                with self.assertRaises(ValueError):
                    harness_runner.build_routes(
                        config=cfg_exp_bad, harness_cfg=cfg_exp_bad["harness"], effort=None
                    )
            # Single-entry provider mismatch: Vertex default vs Gemini API allowlist
            # (both explicit and bare normalized via GEMINI_API_KEY), before cred lookup.
            for allowed_entry in ("gemini/gemini-4-hydrogen", "gemini-4-hydrogen"):
                cfg_v2g = _base_config(allowed_models=[allowed_entry])
                with (
                    mock.patch.object(
                        hr_routes,
                        "_resolve_gemini_api_key",
                        side_effect=AssertionError("must not resolve Gemini key"),
                    ),
                    mock.patch.object(
                        hr_routes,
                        "_resolve_vertex_project_location",
                        side_effect=AssertionError("must not resolve Vertex project"),
                    ),
                    mock.patch.object(
                        hr_routes,
                        "_resolve_vertex_express_api_key",
                        side_effect=AssertionError("must not resolve Express key"),
                    ),
                ):
                    with self.assertRaisesRegex(ValueError, "not in harness.allowed_models"):
                        harness_runner.build_routes(
                            config=cfg_v2g, harness_cfg=cfg_v2g["harness"], effort=None
                        )

        # Reverse direction: Gemini API default vs Vertex allowlist (explicit and
        # bare normalized via VERTEXAI_PROJECT), before cred lookup.
        with _clean_env(GEMINI_API_KEY=""):
            for allowed_entry in ("vertex_ai/gemini-4-hydrogen", "gemini-4-hydrogen"):
                cfg_g2v = {
                    **_base_config(allowed_models=[allowed_entry]),
                    "default_model": "gemini/gemini-4-hydrogen",
                }
                with (
                    mock.patch.object(
                        hr_routes,
                        "_resolve_gemini_api_key",
                        side_effect=AssertionError("must not resolve Gemini key"),
                    ),
                    mock.patch.object(
                        hr_routes,
                        "_resolve_vertex_project_location",
                        side_effect=AssertionError("must not resolve Vertex project"),
                    ),
                    mock.patch.object(
                        hr_routes,
                        "_resolve_vertex_express_api_key",
                        side_effect=AssertionError("must not resolve Express key"),
                    ),
                ):
                    with self.assertRaisesRegex(ValueError, "not in harness.allowed_models"):
                        harness_runner.build_routes(
                            config=cfg_g2v, harness_cfg=cfg_g2v["harness"], effort=None
                        )

        with _clean_env(LLM_API_BASE="https://proxy.example.invalid"):
            cfg = _base_config()
            with self.assertRaisesRegex(ValueError, "api_base"):
                harness_runner.build_routes(config=cfg, harness_cfg=cfg["harness"], effort=None)

    def test_parse_ledger_and_emit_usage_spans(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            lp = root / "ledger.json"
            aid = "0123456789abcdef"
            lp.write_text(json.dumps(_make_ledger("r1", aid)), encoding="utf-8")
            self.assertIsNotNone(harness_runner.parse_ledger_file(lp, run_id="r1", attempt_id=aid))
            self.assertIsNone(harness_runner.parse_ledger_file(lp, run_id="r2", attempt_id=aid))

            for bad in (
                _make_ledger("r1", aid, ledger_version=1.0),
                _make_ledger("r1", aid, ledger_version=True),
                _make_ledger("r1", aid, observed_reasoning_tokens=999),
                _make_ledger("r1", aid, observed_cached_tokens=800),
            ):
                lp.write_text(json.dumps(bad), encoding="utf-8")
                self.assertIsNone(harness_runner.parse_ledger_file(lp, run_id="r1", attempt_id=aid))

            link = root / "link.json"
            lp.write_text(json.dumps(_make_ledger("r1", aid)), encoding="utf-8")
            os.symlink(lp, link)
            self.assertIsNone(harness_runner.parse_ledger_file(link, run_id="r1", attempt_id=aid))

            # Deeply nested JSON / RecursionError returns None (never escapes).
            depth = max(sys.getrecursionlimit() + 500, 10_000)
            lp.write_text(("[" * depth) + ("]" * depth), encoding="utf-8")
            self.assertIsNone(harness_runner.parse_ledger_file(lp, run_id="r1", attempt_id=aid))
            lp.write_text("{}", encoding="utf-8")
            with mock.patch.object(
                hr_ledger.json, "loads", side_effect=RecursionError("too deep")
            ):
                self.assertIsNone(
                    harness_runner.parse_ledger_file(lp, run_id="r1", attempt_id=aid)
                )

            # emit_usage_spans: complete rows + 1 residual span when dropped_audit_records > 0.
            audit = root / "proxy_audit.jsonl"
            audit.write_text(
                "\n".join([
                    json.dumps({
                        "event": "request_settled", "outcome": "complete",
                        "model": "gemini-4-hydrogen",
                        "prompt_tokens": 400, "output_tokens": 100,
                        "reasoning_tokens": 40, "cached_tokens": 50,
                    }),
                    json.dumps({
                        "event": "request_settled", "outcome": "incomplete",
                        "model": "gemini-4-hydrogen",
                        "prompt_tokens": 999, "output_tokens": 999,
                    }),
                ]) + "\n",
                encoding="utf-8",
            )
            recorded: list[tuple[str, str, Any]] = []

            @contextlib.contextmanager
            def _fake_span(stage: str, model: str):
                class _S:
                    def record_usage(self, usage: Any) -> None:
                        recorded.append((stage, model, usage))
                yield _S()

            ledger = _make_ledger(
                "r1", aid,
                observed_tokens=1_000,
                observed_prompt_tokens=700,
                observed_output_tokens=300,
                observed_reasoning_tokens=100,
                observed_cached_tokens=80,
                dropped_audit_records=2,
            )
            with mock.patch.object(hr_ledger, "model_call_span", side_effect=_fake_span):
                count = harness_runner.emit_usage_spans(audit, ledger, default_model="gemini-4-hydrogen")
            self.assertEqual(count, 2)
            self.assertEqual(recorded[0][0], "sandboxed_harness_usage")
            self.assertEqual(recorded[0][2].prompt_token_count, 400)
            self.assertEqual(recorded[1][2].prompt_token_count, 300)
            self.assertEqual(recorded[1][2].candidates_token_count, 200)
            self.assertEqual(recorded[1][2].thoughts_token_count, 60)
            self.assertEqual(recorded[1][2].cached_content_token_count, 30)

    def test_find_pending_markers_symlink_and_run_id_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(os.path.realpath(td))
            hdir = base / "harness"
            d_a = hdir / "run-a-0123456789abcdef"
            d_b = hdir / "run-b-fedcba9876543210"
            d_a.mkdir(parents=True)
            d_b.mkdir(parents=True)
            os.symlink(base / "nonexistent", d_a / "pending")
            (d_b / "pending").write_text("{}", encoding="utf-8")
            self.assertEqual(harness_runner.find_pending_markers(base, "run-a"), [d_a / "pending"])
            self.assertEqual(harness_runner.find_pending_markers(base, "run-b"), [d_b / "pending"])
            self.assertEqual(harness_runner.find_pending_markers(base, "run-c"), [])
            self.assertEqual(len(harness_runner.find_pending_markers(base)), 2)

            # Missing root returns []; other lstat/scandir/symlink failures propagate OSError.
            self.assertEqual(harness_runner.find_pending_markers(base / "absent"), [])
            with mock.patch.object(
                hr_artifacts.os, "lstat", side_effect=PermissionError(errno.EACCES, "denied")
            ):
                with self.assertRaises(OSError):
                    harness_runner.find_pending_markers(base, "run-a")

            sym_root = base / "sym_root"
            sym_root.mkdir()
            os.symlink(hdir, sym_root / "harness")
            with self.assertRaises(OSError):
                harness_runner.find_pending_markers(sym_root, "run-a")

            # Partial scandir iteration failure after yielding a valid pending entry raises.
            class _FakeEntry:
                def __init__(self, name: str, path: Path, *, stat_err: bool = False) -> None:
                    self.name = name
                    self.path = str(path)
                    self._stat_err = stat_err

                def is_symlink(self) -> bool:
                    return False

                def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                    del follow_symlinks
                    if self._stat_err:
                        raise PermissionError(errno.EACCES, "entry stat failed")
                    return True

            @contextlib.contextmanager
            def _partial_scandir(_path: str):
                def _gen():
                    yield _FakeEntry(d_b.name, d_b)
                    raise OSError(errno.EIO, "partial read error")

                yield _gen()

            with mock.patch.object(hr_artifacts.os, "scandir", side_effect=_partial_scandir):
                with self.assertRaises(OSError):
                    harness_runner.find_pending_markers(base)

            @contextlib.contextmanager
            def _bad_entry_scandir(_path: str):
                yield iter([_FakeEntry(d_b.name, d_b, stat_err=True)])

            with mock.patch.object(hr_artifacts.os, "scandir", side_effect=_bad_entry_scandir):
                with self.assertRaises(OSError):
                    harness_runner.find_pending_markers(base, "run-b")

            # Symlinked matching attempt directory fails closed without following.
            os.symlink(d_b, hdir / "run-s-0123456789abcdef")
            with self.assertRaises(OSError):
                harness_runner.find_pending_markers(base, "run-s")


class TestRunSandboxedHarness(unittest.IsolatedAsyncioTestCase):
    async def _run_case(
        self,
        root: Path,
        *,
        run_id: str = "run-test-1",
        config: Optional[dict[str, Any]] = None,
        budget: Optional[BudgetController] = None,
        db_path: Optional[str] = None,
        spend_report_path: str = "",
        is_resume: bool = False,
        ledger_overrides: Optional[dict[str, Any]] = None,
        raw_ledger_text: Optional[str] = None,
        write_ledger: bool = True,
        audit_lines: Sequence[dict[str, Any]] = (),
        emit_stopped: bool = True,
        gk_exit_rc: int = 0,
        stop_hang: bool = False,
        fwd_stats: Optional[ForwarderStats] = None,
        out_bundle: Optional[bytes] = None,
        guest_exit: Optional[HarnessExit] = None,
        wait_for_stop: bool = False,
        on_run: Optional[Callable[[_FakeSandbox, _FakeGkSubprocess], None]] = None,
        on_open_bridge: Optional[Callable[[_FakeSandbox], None]] = None,
        on_probe: Optional[Callable[[_FakeSandbox, float], None]] = None,
        close_failures: int = 0,
        run_tail: Optional[Callable[[Any, float], Any]] = None,
        on_pending_ready: Optional[Callable[[str, Path], None]] = None,
        replay_side_effect: Any = None,
        extra_patches: Sequence[Any] = (),
        env_overrides: Optional[dict[str, str]] = None,
    ) -> tuple[harness_runner.SandboxedRunResult, dict[str, Any]]:
        target = root / "target"
        target.mkdir(exist_ok=True)
        (target / "app.py").write_text("query = input()\n", encoding="utf-8")
        data_dir = root / "data"
        data_dir.mkdir(exist_ok=True)
        db = db_path or str(data_dir / "knowledge.db")
        init_db(db)
        cfg = config if config is not None else _base_config()
        ctrl = budget if budget is not None else _make_budget(run_id=run_id)

        state: dict[str, Any] = {
            "db": db,
            "ctrl": ctrl,
            "gk": None,
            "sandbox": None,
            "exec_kwargs": None,
            "replay_calls": 0,
            "spans": [],
        }

        async def _fake_exec(*argv: Any, **kwargs: Any) -> _FakeGkSubprocess:
            state["exec_kwargs"] = kwargs
            cfg_path = Path(argv[2])
            gk_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            proc = _FakeGkSubprocess(
                gk_cfg,
                db_path=db,
                ledger_overrides=ledger_overrides,
                raw_ledger_text=raw_ledger_text,
                write_ledger=write_ledger,
                audit_lines=audit_lines,
                emit_stopped=emit_stopped,
                exit_rc=gk_exit_rc,
                stop_hang=stop_hang,
            )
            state["gk"] = proc
            return proc

        def _sb_factory(**kwargs: Any) -> _FakeSandbox:
            def _hook(sb: _FakeSandbox) -> None:
                if on_run is not None:
                    on_run(sb, state["gk"])

            sb = _FakeSandbox(
                out_bundle=out_bundle,
                guest_exit=guest_exit,
                wait_for_stop=wait_for_stop,
                on_run=_hook,
                on_open_bridge=on_open_bridge,
                on_probe=on_probe,
                close_failures=close_failures,
                **kwargs,
            )
            state["sandbox"] = sb
            return sb

        def _fwd_factory(**kwargs: Any) -> _FakeForwarder:
            return _FakeForwarder(stats_obj=fwd_stats, **kwargs)

        async def _fake_replay(**kwargs: Any) -> Any:
            state["replay_calls"] += 1
            if replay_side_effect is not None:
                return await replay_side_effect(**kwargs)
            return kwargs["report"]

        @contextlib.contextmanager
        def _fake_span(stage: str, model: str):
            class _S:
                def record_usage(self, usage: Any) -> None:
                    state["spans"].append((stage, model, usage))
            yield _S()

        with contextlib.ExitStack() as stack:
            stack.enter_context(_clean_env(**(env_overrides or {})))
            stack.enter_context(
                mock.patch.object(
                    hr_preflight,
                    "resolve_gatekeeper_binary",
                    return_value=(Path("/opt/fake/mantis-gatekeeper"), _FAKE_GK_SHA),
                )
            )
            stack.enter_context(
                mock.patch.object(harness_runner, "LlmForwarder", side_effect=_fwd_factory)
            )
            stack.enter_context(
                mock.patch.object(
                    asyncio, "create_subprocess_exec", side_effect=_fake_exec
                )
            )
            stack.enter_context(
                mock.patch.object(hr_verify, "replay_bundle", side_effect=_fake_replay)
            )
            stack.enter_context(
                mock.patch.object(hr_ledger, "model_call_span", side_effect=_fake_span)
            )
            for p in extra_patches:
                stack.enter_context(p)
            stderr_buf = io.StringIO()
            stdout_buf = io.StringIO()
            stack.enter_context(contextlib.redirect_stderr(stderr_buf))
            stack.enter_context(contextlib.redirect_stdout(stdout_buf))
            res = await harness_runner.run_sandboxed_harness(
                target_path=target,
                db_path=db,
                run_id=run_id,
                scan_mode="whole",
                config=cfg,
                budget_controller=ctrl,
                spend_report_path=spend_report_path,
                is_resume=is_resume,
                run_tail=run_tail,
                sandbox_factory=_sb_factory,
                on_pending_ready=on_pending_ready,
            )
            state["stderr"] = stderr_buf.getvalue()
            state["stdout"] = stdout_buf.getvalue()
        return res, state

    async def test_clean_custom_harness_run_env_pending_spans_and_coverage_withheld(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            ctrl = _make_budget()
            tail_seen: list[Any] = []

            async def _tail(gate: Any, _deadline: float) -> int:
                tail_seen.append(gate)
                # Simulate reviewer/critic (in AUDIT_NODES) incrementing reads.
                ctrl.audit_code_reads += 7
                ctrl.record_tokens(count=200, prompt_count=150, output_count=50, llm_calls=1)
                return 3

            audit = [{
                "event": "request_settled", "outcome": "complete",
                "model": "gemini-4-hydrogen",
                "prompt_tokens": 700, "output_tokens": 300,
                "reasoning_tokens": 100, "cached_tokens": 0,
            }]
            res, st = await self._run_case(
                root,
                config=_base_config(command=["/app/run", "--fast"]),
                budget=ctrl,
                audit_lines=audit,
                run_tail=_tail,
                env_overrides={"GEMINI_API_KEY": _FAKE_KEY},
            )
            self.assertEqual(res.exit_code, 0, st["stderr"])
            self.assertTrue(res.pending_ready_to_clear)
            self.assertFalse(res.ledger_incomplete)
            self.assertFalse(res.tripwire_killed)
            self.assertEqual(res.tool_calls, 8)  # 5 guest + 3 verify
            self.assertEqual(ctrl.audit_code_reads, 0)  # coverage credit withheld
            self.assertEqual(len(tail_seen), 1)
            self.assertEqual(st["replay_calls"], 1)
            self.assertEqual(len(st["spans"]), 1)
            self.assertEqual(st["spans"][0][0], "sandboxed_harness_usage")

            # Gatekeeper spawned with empty env, close_fds, no project/creds in config.
            self.assertEqual(st["exec_kwargs"]["env"], {})
            self.assertTrue(st["exec_kwargs"]["close_fds"])
            gk_cfg = st["gk"].gk_cfg
            self.assertNotIn(_FAKE_PROJECT, json.dumps(gk_cfg))
            self.assertNotIn(_FAKE_KEY, json.dumps(gk_cfg))
            self.assertLess(len(os.fsencode(gk_cfg["guest_uds"])), 108)
            self.assertTrue(st["gk"].pending_file_at_arm)
            self.assertEqual(st["gk"].pending_db_at_arm, 1)

            # Custom command, cwd=/state, exec-only dummy env, guest.log path & cap.
            sb = st["sandbox"]
            self.assertEqual(sb.run_argv, ["/app/run", "--fast"])
            self.assertEqual(sb.run_cwd, "/state")
            self.assertEqual(
                sb.run_env,
                {
                    "MANTIS_PROXY_URL": "http://127.0.0.1:18080",
                    "MANTIS_TASK_FILE": "/in/task.json",
                    "MANTIS_OUT_DIR": "/out",
                    "GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:18080",
                    "GEMINI_API_KEY": "mantis-proxy-unused",
                },
            )
            self.assertEqual(sb.run_log_path, res.attempt_dir / "guest.log")
            self.assertEqual(MAX_GUEST_LOG_BYTES, 4 * 1024 * 1024)
            self.assertEqual(st["stdout"], "")
            self.assertTrue((res.attempt_dir / "bundle_import.json").is_file())
            self.assertEqual(len(read_findings(st["db"], run_id="run-test-1")), 1)
            self.assertEqual(ctrl.observations["guest_tokens"], 1_000)
            self.assertEqual(ctrl.observations["verify_tokens"], 200)
            self.assertEqual(ctrl.observations["verify_tool_calls"], 3)

    async def test_precheck_rejections_downgrade_sandbox_and_artifact_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            # MANTIS_ALLOW_SANDBOX_DOWNGRADE=1 rejected.
            res_dg, st_dg = await self._run_case(
                root, env_overrides={"MANTIS_ALLOW_SANDBOX_DOWNGRADE": "1"}
            )
            self.assertEqual(res_dg.exit_code, 1)
            self.assertIsNone(st_dg["sandbox"])

            # Non-gvisor sandbox rejected.
            for sb_type in ("static-only", "remote", "microsandbox"):
                cfg = {**_base_config(), "sandbox": {"type": sb_type, "options": {}}}
                res_sb, st_sb = await self._run_case(root, config=cfg)
                self.assertEqual(res_sb.exit_code, 1)
                self.assertIsNone(st_sb["sandbox"])

            # Artifact dir inside target rejected.
            inside_sr = str(root / "target" / "spend.json")
            res_in, st_in = await self._run_case(root, spend_report_path=inside_sr)
            self.assertEqual(res_in.exit_code, 1)
            self.assertIsNone(st_in["sandbox"])

            # Symlinked harness/ directory rejected.
            sym_base = root / "symbase"
            sym_base.mkdir()
            elsewhere = root / "elsewhere"
            elsewhere.mkdir()
            os.symlink(elsewhere, sym_base / "harness")
            res_sym, st_sym = await self._run_case(
                root, spend_report_path=str(sym_base / "spend.json")
            )
            self.assertEqual(res_sym.exit_code, 1)
            self.assertIsNone(st_sym["sandbox"])

            # Top-level sandbox.{memory,cpus,pids_limit} override options (incl. 0 -> fail closed).
            for bad_key in ("memory", "cpus", "pids_limit"):
                cfg_zero = {
                    **_base_config(verify="replay"),
                    "sandbox": {
                        "type": "gvisor",
                        bad_key: 0,
                        "options": {"memory": 4096, "cpus": 1.0, "pids_limit": 128},
                    },
                }
                res_z, st_z = await self._run_case(root, run_id=f"run-z-{bad_key}", config=cfg_zero)
                self.assertEqual(res_z.exit_code, 1, bad_key)
                self.assertIsNone(st_z["sandbox"], bad_key)

            cfg_top = {
                **_base_config(verify="replay"),
                "sandbox": {
                    "type": "gvisor",
                    "memory": 8192,
                    "cpus": 4.0,
                    "pids_limit": 256,
                    "options": {"memory": 4096, "cpus": 1.0, "pids_limit": 128},
                },
            }
            res_top, st_top = await self._run_case(root, run_id="run-top-res", config=cfg_top)
            self.assertEqual(res_top.exit_code, 0, st_top["stderr"])
            self.assertEqual(st_top["sandbox"].init_kwargs["memory"], 8192)
            self.assertEqual(st_top["sandbox"].init_kwargs["cpus"], 4.0)
            self.assertEqual(st_top["sandbox"].init_kwargs["pids_limit"], 256)

    async def test_blocking_attempt_refusal_shared_db_isolation_and_min_output_skip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            data_dir = root / "data"
            data_dir.mkdir()
            db = str(data_dir / "knowledge.db")
            init_db(db)
            mark_harness_attempt_incomplete(db, "run-a", "0123456789abcdef", reason="crash")

            res_a, st_a = await self._run_case(root, run_id="run-a", db_path=db, is_resume=True)
            self.assertEqual(res_a.exit_code, 1)
            self.assertTrue(res_a.ledger_incomplete)
            self.assertEqual(res_a.pause_trigger, "ledger_incomplete")
            self.assertEqual(st_a["ctrl"].pause_trigger, "ledger_incomplete")
            self.assertIsNone(st_a["sandbox"])

            # Separate run_id on the same DB succeeds (shared-DB isolation).
            res_b, _ = await self._run_case(
                root, run_id="run-b", db_path=db, config=_base_config(verify="replay")
            )
            self.assertEqual(res_b.exit_code, 0)

            # Marker inspection OSError refuses launch and marks ledger_incomplete.
            res_io, st_io = await self._run_case(
                root,
                run_id="run-io",
                db_path=db,
                extra_patches=[
                    mock.patch.object(
                        hr_preflight,
                        "find_pending_markers",
                        side_effect=OSError(errno.EIO, "scandir failed"),
                    )
                ],
            )
            self.assertEqual(res_io.exit_code, 1)
            self.assertTrue(res_io.ledger_incomplete)
            self.assertEqual(res_io.pause_trigger, "ledger_incomplete")
            self.assertIsNone(st_io["sandbox"])

            # RuntimeError (e.g. schema user_version mismatch) from get_blocking_harness_attempts
            # also fails closed with ledger_incomplete.
            res_rt, st_rt = await self._run_case(
                root,
                run_id="run-rt",
                db_path=db,
                extra_patches=[
                    mock.patch.object(
                        hr_preflight,
                        "get_blocking_harness_attempts",
                        side_effect=RuntimeError("schema version mismatch"),
                    )
                ],
            )
            self.assertEqual(res_rt.exit_code, 1)
            self.assertTrue(res_rt.ledger_incomplete)
            self.assertEqual(res_rt.pause_trigger, "ledger_incomplete")
            self.assertIsNone(st_rt["sandbox"])

            # < MIN_OUTPUT_TOKENS skips guest launch with exit 2.
            low_ctrl = _make_budget(run_id="run-c", max_tokens=1_000)
            low_ctrl.accumulated_tokens = 800  # 200 < 256
            res_c, st_c = await self._run_case(
                root, run_id="run-c", db_path=db, budget=low_ctrl, config=_base_config(verify="replay")
            )
            self.assertEqual(res_c.exit_code, 2)
            self.assertEqual(res_c.pause_trigger, "token_budget")
            self.assertIsNone(st_c["sandbox"])

    async def test_pre_arm_db_failure_unlinks_pending_and_skips_record_spend(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            spend_mock = mock.Mock(return_value=True)
            res, _ = await self._run_case(
                root,
                extra_patches=[
                    mock.patch.object(
                        hr_artifacts,
                        "mark_harness_attempt_pending",
                        side_effect=RuntimeError("db locked"),
                    ),
                    mock.patch.object(hr_ledger, "record_spend", spend_mock),
                ],
            )
            self.assertEqual(res.exit_code, 1)
            self.assertFalse(res.pending_ready_to_clear)
            self.assertIsNotNone(res.attempt_dir)
            self.assertFalse((res.attempt_dir / "pending").exists())
            spend_mock.assert_not_called()

    async def test_exit_precedence_tripwire_and_unexpected_bridge_loss(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            # Tier 1: tripwire skips /out export, tail, and replay; exit 1.
            res_tw, st_tw = await self._run_case(
                root,
                run_id="run-tw",
                wait_for_stop=True,
                ledger_overrides={"tripwire_killed": True, "strikes": 5},
                on_run=lambda _sb, gk: gk.emit("TRIPWIRE"),
            )
            self.assertEqual(res_tw.exit_code, 1)
            self.assertTrue(res_tw.tripwire_killed)
            self.assertEqual(res_tw.pause_trigger, "tripwire_killed")
            self.assertFalse(st_tw["sandbox"].exported)
            self.assertFalse(st_tw["sandbox"].handle.stop_requested)
            self.assertEqual(st_tw["replay_calls"], 0)
            self.assertTrue(res_tw.pending_ready_to_clear)

            # Tier 1 (ledger-reported tripwire while sandbox is still open):
            # still skips /out export and replay.
            res_tw_l, st_tw_l = await self._run_case(
                root,
                run_id="run-tw-ledger",
                wait_for_stop=False,
                ledger_overrides={"tripwire_killed": True, "strikes": 5},
            )
            self.assertEqual(res_tw_l.exit_code, 1)
            self.assertTrue(res_tw_l.tripwire_killed)
            self.assertEqual(res_tw_l.pause_trigger, "tripwire_killed")
            self.assertFalse(st_tw_l["sandbox"].exported)
            self.assertEqual(st_tw_l["replay_calls"], 0)
            self.assertTrue(res_tw_l.pending_ready_to_clear)

            # Tier 2: unexpected bridge loss skips /out; exit 1, pause_trigger="".
            res_br, st_br = await self._run_case(
                root,
                run_id="run-br",
                wait_for_stop=True,
                on_run=lambda sb, _gk: sb.bridge.trigger_unexpected_exit(),
            )
            self.assertEqual(res_br.exit_code, 1)
            self.assertEqual(res_br.pause_trigger, "")
            self.assertFalse(st_br["sandbox"].exported)

    async def test_exit_precedence_auth_fail_imports_reported_without_tail_or_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            tail_called = False

            async def _tail(_g: Any, _d: float) -> int:
                nonlocal tail_called
                tail_called = True
                return 0

            res, st = await self._run_case(
                root,
                run_id="run-auth",
                wait_for_stop=True,
                guest_exit=HarnessExit(1, False, True, False),
                ledger_overrides={"auth_failed": True},
                on_run=lambda _sb, gk: gk.emit("AUTH_FAIL"),
                run_tail=_tail,
            )
            self.assertEqual(res.exit_code, EXIT_AUTH)
            self.assertTrue(st["sandbox"].exported)
            self.assertFalse(tail_called)
            self.assertEqual(st["replay_calls"], 0)
            rows = read_findings(st["db"], run_id="run-auth")
            self.assertEqual([r["status"] for r in rows], ["reported"])
            self.assertTrue(res.pending_ready_to_clear)

            # Auth fail + quarantine abort escalates to Tier 2 (exit 1).
            res_q, _ = await self._run_case(
                root,
                run_id="run-auth-badbundle",
                wait_for_stop=True,
                out_bundle=b"not-a-valid-bundle",
                ledger_overrides={"auth_failed": True},
                on_run=lambda _sb, gk: gk.emit("AUTH_FAIL"),
            )
            self.assertEqual(res_q.exit_code, 1)
            self.assertEqual(res_q.pause_trigger, "")

    async def test_exit_precedence_pause_and_zero_reserve_tail_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            # Non-zero guest exit after PAUSED token_budget -> exit 2;
            # verify_token_reserve=0 skips tail on token_budget, still runs replay.
            tail_tb = 0

            async def _tail_tb(_g: Any, _d: float) -> int:
                nonlocal tail_tb
                tail_tb += 1
                return 1

            res_tb, st_tb = await self._run_case(
                root,
                run_id="run-tb",
                config=_base_config(verify_token_reserve=0),
                wait_for_stop=True,
                guest_exit=HarnessExit(143, False, True, False),
                ledger_overrides={"pause_trigger": "token_budget"},
                on_run=lambda _sb, gk: gk.emit("PAUSED token_budget"),
                run_tail=_tail_tb,
            )
            self.assertEqual(res_tb.exit_code, 2)
            self.assertEqual(res_tb.pause_trigger, "token_budget")
            self.assertEqual(tail_tb, 0)
            self.assertEqual(st_tb["replay_calls"], 1)
            self.assertIn("skipped host judge tail", st_tb["stderr"])
            self.assertIn("zero_verify_token_reserve_on_token_budget", st_tb["stderr"])

            # verify_token_reserve=0 on wall_clock with remaining tokens RUNS tail.
            tail_wc = 0

            async def _tail_wc(_g: Any, _d: float) -> int:
                nonlocal tail_wc
                tail_wc += 1
                return 2

            res_wc, st_wc = await self._run_case(
                root,
                run_id="run-wc",
                config=_base_config(verify_token_reserve=0),
                wait_for_stop=True,
                guest_exit=HarnessExit(143, False, True, False),
                ledger_overrides={"pause_trigger": "wall_clock"},
                on_run=lambda _sb, gk: gk.emit("PAUSED wall_clock"),
                run_tail=_tail_wc,
            )
            self.assertEqual(res_wc.exit_code, 2)
            self.assertEqual(tail_wc, 1)
            self.assertEqual(st_wc["replay_calls"], 1)

            # Tier 5: clean-ledger non-zero guest exit (1 and unsolicited stop 143)
            # with no host latch exports/imports /out, runs tail + replay, and still
            # exits 1 with pause_trigger="".
            for bad_rc in (1, 143):
                rid = f"run-nz-{bad_rc}"
                tail_nz = 0

                async def _tail_nz(_g: Any, _d: float) -> int:
                    nonlocal tail_nz
                    tail_nz += 1
                    return 1

                res_nz, st_nz = await self._run_case(
                    root,
                    run_id=rid,
                    guest_exit=HarnessExit(bad_rc, False, False, False),
                    run_tail=_tail_nz,
                )
                self.assertEqual(res_nz.exit_code, 1)
                self.assertEqual(res_nz.pause_trigger, "")
                self.assertEqual(st_nz["ctrl"].pause_trigger, "")
                self.assertTrue(st_nz["sandbox"].exported)
                self.assertEqual(len(read_findings(st_nz["db"], run_id=rid)), 1)
                self.assertIsNotNone(res_nz.attempt_dir)
                self.assertTrue((res_nz.attempt_dir / "bundle_import.json").is_file())
                self.assertEqual(tail_nz, 1)
                self.assertEqual(st_nz["replay_calls"], 1)
                self.assertTrue(res_nz.pending_ready_to_clear)
                self.assertIn(f"returncode {bad_rc}", st_nz["stderr"])
                self.assertIn("run will still exit 1", st_nz["stderr"])

            # Non-zero guest exit stays exit 1 (pause_trigger="") even if the tail
            # hits BudgetExceededError (latching is_paused) or replay skips on deadline.
            ctrl_nz_be = _make_budget(run_id="run-nz-tail-be")

            async def _tail_nz_be(_g: Any, _d: float) -> int:
                ctrl_nz_be.is_paused = True
                ctrl_nz_be.pause_trigger = "llm_calls_limit"
                raise BudgetExceededError("llm_calls_limit", 40, 40, "run-nz-tail-be")

            res_nz_be, st_nz_be = await self._run_case(
                root,
                run_id="run-nz-tail-be",
                budget=ctrl_nz_be,
                guest_exit=HarnessExit(1, False, False, False),
                run_tail=_tail_nz_be,
            )
            self.assertEqual(res_nz_be.exit_code, 1)
            self.assertEqual(res_nz_be.pause_trigger, "")
            self.assertEqual(ctrl_nz_be.pause_trigger, "")
            self.assertEqual(ctrl_nz_be.spend_snapshot()["pause_trigger"], "")
            self.assertTrue(st_nz_be["sandbox"].exported)
            self.assertEqual(st_nz_be["replay_calls"], 1)

            async def _skip_replay_nz(**kw: Any) -> Any:
                rep = kw["report"]
                rep.replay_skipped_deadline = 1
                return rep

            res_nz_rd, st_nz_rd = await self._run_case(
                root,
                run_id="run-nz-replay-dl",
                config=_base_config(verify="replay"),
                guest_exit=HarnessExit(143, False, False, False),
                replay_side_effect=_skip_replay_nz,
            )
            self.assertEqual(res_nz_rd.exit_code, 1)
            self.assertEqual(res_nz_rd.pause_trigger, "")
            self.assertEqual(st_nz_rd["ctrl"].pause_trigger, "")
            self.assertTrue(st_nz_rd["sandbox"].exported)
            self.assertEqual(st_nz_rd["replay_calls"], 1)

            # Non-zero guest exit where the tail hits auth_failed still returns EXIT_AUTH.
            async def _tail_nz_auth(_g: Any, _d: float) -> int:
                raise MantisAuthError("credentials expired")

            res_nz_auth, st_nz_auth = await self._run_case(
                root,
                run_id="run-nz-tail-auth",
                guest_exit=HarnessExit(1, False, False, False),
                run_tail=_tail_nz_auth,
            )
            self.assertEqual(res_nz_auth.exit_code, EXIT_AUTH)
            self.assertTrue(st_nz_auth["sandbox"].exported)
            self.assertEqual(st_nz_auth["replay_calls"], 0)

            # Non-zero guest exit with tripwire or abnormal (non-final ledger) still skips /out.
            for rid, ov, expect_pt in (
                ("run-nz-tw", {"tripwire_killed": True, "strikes": 5}, "tripwire_killed"),
                ("run-nz-nf", {"final": False}, "ledger_incomplete"),
            ):
                res_skip, st_skip = await self._run_case(
                    root,
                    run_id=rid,
                    guest_exit=HarnessExit(1, False, False, False),
                    ledger_overrides=ov,
                )
                self.assertEqual(res_skip.exit_code, 1, rid)
                self.assertEqual(res_skip.pause_trigger, expect_pt, rid)
                self.assertFalse(st_skip["sandbox"].exported, rid)
                self.assertEqual(st_skip["replay_calls"], 0, rid)

            # guest_exit.timed_out skips a second STOP_GRACE_SECONDS in quiesce_uid.
            res_gto, st_gto = await self._run_case(
                root,
                run_id="run-gto",
                config=_base_config(verify="replay"),
                guest_exit=HarnessExit(143, True, True, False),
            )
            self.assertEqual(res_gto.exit_code, 2)
            self.assertEqual(res_gto.pause_trigger, "wall_clock")
            self.assertEqual(st_gto["sandbox"].quiesced, [(1000, 0.0)])

    async def test_non_final_ledger_and_stop_timeout_mark_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            # Even with STOPPED and rc=0, final=False triggers crash fallback.
            res_nf, st_nf = await self._run_case(
                root,
                run_id="run-nf",
                ledger_overrides={
                    "settled_charged": 100,
                    "observed_tokens": 100,
                    "observed_prompt_tokens": 80,
                    "observed_output_tokens": 20,
                    "observed_reasoning_tokens": 0,
                    "llm_calls": 1,
                    "final": False,
                    "in_flight": 0,
                    "open_leases": [],
                },
            )
            self.assertEqual(res_nf.exit_code, 1)
            self.assertTrue(res_nf.ledger_incomplete)
            self.assertFalse(res_nf.pending_ready_to_clear)
            self.assertFalse(st_nf["sandbox"].exported)
            self.assertEqual(st_nf["ctrl"].observations["ledger_incomplete"], 1)

            # Crash with open_leases: 100 + 40 = 140 charged.
            res_ol, st_ol = await self._run_case(
                root,
                run_id="run-ol",
                emit_stopped=False,
                gk_exit_rc=2,
                ledger_overrides={
                    "settled_charged": 100,
                    "observed_tokens": 100,
                    "observed_prompt_tokens": 80,
                    "observed_output_tokens": 20,
                    "observed_reasoning_tokens": 0,
                    "llm_calls": 1,
                    "final": False,
                    "in_flight": 1,
                    "open_leases": [{"req_id": 9, "est": 40}],
                },
            )
            self.assertEqual(res_ol.exit_code, 1)
            self.assertEqual(st_ol["ctrl"].accumulated_tokens, 140)
            self.assertEqual(st_ol["ctrl"].llm_calls, 2)

            # STOP timeout + missing ledger falls back to forwarder stats.
            res_to, st_to = await self._run_case(
                root,
                run_id="run-to",
                write_ledger=False,
                stop_hang=True,
                fwd_stats=ForwarderStats(dispatched_attempts=2, dispatched_est_tokens=500, auth_failed=False, error_log_entries=0),
                extra_patches=[mock.patch.object(harness_runner, "STOP_WAIT_TIMEOUT_SECS", 0.05)],
            )
            self.assertEqual(res_to.exit_code, 1)
            self.assertTrue(res_to.ledger_incomplete)
            self.assertTrue(st_to["gk"].killed)
            self.assertEqual(st_to["ctrl"].accumulated_tokens, 500)

    async def test_record_spend_false_keeps_pending_even_when_spend_report_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            spend_mock = mock.Mock(return_value=False)
            res, st = await self._run_case(
                root,
                run_id="run-rsf",
                config=_base_config(verify="replay"),
                extra_patches=[mock.patch.object(hr_ledger, "record_spend", spend_mock)],
            )
            spend_mock.assert_called_once()
            self.assertEqual(res.exit_code, 1)
            self.assertTrue(res.ledger_incomplete)
            self.assertFalse(res.pending_ready_to_clear)
            self.assertEqual(res.pause_trigger, "ledger_incomplete")
            self.assertEqual(st["ctrl"].observations["ledger_incomplete"], 1)
            self.assertTrue(res.pending_path.is_file())
            blocking = get_blocking_harness_attempts(st["db"], "run-rsf")
            self.assertEqual(len(blocking), 1)
            self.assertEqual(blocking[0]["state"], "ledger_incomplete")

            # Even if write_spend_report succeeds, pending stays because nothing was registered.
            sr = root / "data" / "spend.json"
            with mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": st["ctrl"], "path": str(sr)}, clear=True):
                self.assertTrue(mantis_main.write_spend_report(str(sr), res.exit_code))
                self.assertTrue(mantis_main.finalize_pending_attempt(spend_report_path=str(sr), spend_written=True))
            self.assertTrue(res.pending_path.is_file())
            self.assertEqual(len(get_blocking_harness_attempts(st["db"], "run-rsf")), 1)

    async def test_replay_exception_preserves_bundle_report_and_clean_ledger(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))

            async def _boom_replay(**kwargs: Any) -> Any:
                report = kwargs["report"]
                fid = report.imported[0].finding_id or 1
                report.replays.append(
                    ReplayRecord(
                        guest_id="f1",
                        finding_id=fid,
                        pre_replay_status="reported",
                        dismissed=False,
                        s1_clean=True,
                        s1_reproduced=False,
                        s1_promoted=False,
                        s1_reason="no_evidence",
                    )
                )
                raise RuntimeError("env.close() failed: container still exists")

            res, st = await self._run_case(
                root,
                run_id="run-rfail",
                config=_base_config(verify="replay"),
                replay_side_effect=_boom_replay,
            )
            self.assertEqual(res.exit_code, 1)
            self.assertFalse(res.ledger_incomplete)
            self.assertTrue(res.pending_ready_to_clear)
            self.assertIn("Replay incomplete", st["stderr"])
            saved = json.loads((res.attempt_dir / "bundle_import.json").read_text(encoding="utf-8"))
            self.assertEqual(len(saved["replays"]), 1)

            # Replay or tail failure after a guest pause clears stale pause_trigger.
            res_rp, st_rp = await self._run_case(
                root,
                run_id="run-rfail-paused",
                config=_base_config(verify="replay"),
                ledger_overrides={"pause_trigger": "token_budget"},
                replay_side_effect=_boom_replay,
            )
            self.assertEqual(res_rp.exit_code, 1)
            self.assertEqual(res_rp.pause_trigger, "")
            self.assertEqual(st_rp["ctrl"].pause_trigger, "")
            self.assertTrue(res_rp.pending_ready_to_clear)

            async def _boom_tail(_g: Any, _d: float) -> int:
                raise RuntimeError("tail crashed")

            res_tp, st_tp = await self._run_case(
                root,
                run_id="run-tfail-paused",
                ledger_overrides={"pause_trigger": "wall_clock"},
                run_tail=_boom_tail,
            )
            self.assertEqual(res_tp.exit_code, 1)
            self.assertEqual(res_tp.pause_trigger, "")
            self.assertEqual(st_tp["ctrl"].pause_trigger, "")
            self.assertEqual(st_tp["replay_calls"], 0)
            self.assertTrue(res_tp.pending_ready_to_clear)

    async def test_ledger_parser_recursion_and_failed_debit_keep_pending(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            fwd = ForwarderStats(
                dispatched_attempts=2,
                dispatched_est_tokens=500,
                auth_failed=False,
                error_log_entries=0,
            )
            # Deeply nested ledger JSON routes to forwarder fallback and keeps pending.
            depth = max(sys.getrecursionlimit() + 500, 10_000)
            res_nest, st_nest = await self._run_case(
                root,
                run_id="run-nested",
                raw_ledger_text=("[" * depth) + ("]" * depth),
                fwd_stats=fwd,
            )
            self.assertEqual(res_nest.exit_code, 1)
            self.assertTrue(res_nest.ledger_incomplete)
            self.assertFalse(res_nest.pending_ready_to_clear)
            self.assertEqual(res_nest.pause_trigger, "ledger_incomplete")
            self.assertEqual(st_nest["ctrl"].accumulated_tokens, 500)
            self.assertTrue(res_nest.pending_path.is_file())
            self.assertFalse(st_nest["sandbox"].exported)

            # Unexpected parser exception also routes to forwarder fallback.
            res_pe, st_pe = await self._run_case(
                root,
                run_id="run-parse-err",
                fwd_stats=fwd,
                extra_patches=[
                    mock.patch.object(
                        hr_ledger,
                        "parse_ledger_file",
                        side_effect=RecursionError("too deep"),
                    )
                ],
            )
            self.assertEqual(res_pe.exit_code, 1)
            self.assertTrue(res_pe.ledger_incomplete)
            self.assertFalse(res_pe.pending_ready_to_clear)
            self.assertEqual(st_pe["ctrl"].accumulated_tokens, 500)
            self.assertTrue(res_pe.pending_path.is_file())

            # Failed debit on a clean ledger marks incomplete, keeps pending, and
            # never retries a possibly applied debit.
            ctrl = _make_budget(run_id="run-debit-err")
            debit_calls = 0

            def _partial_boom(**_kw: Any) -> None:
                nonlocal debit_calls
                debit_calls += 1
                ctrl.accumulated_tokens += 123
                raise RuntimeError("debit interrupted")

            res_de, st_de = await self._run_case(
                root,
                run_id="run-debit-err",
                budget=ctrl,
                fwd_stats=fwd,
                extra_patches=[
                    mock.patch.object(ctrl, "record_tokens", side_effect=_partial_boom)
                ],
            )
            self.assertEqual(debit_calls, 1)
            self.assertEqual(ctrl.accumulated_tokens, 123)
            self.assertEqual(res_de.exit_code, 1)
            self.assertTrue(res_de.ledger_incomplete)
            self.assertFalse(res_de.pending_ready_to_clear)
            self.assertEqual(res_de.pause_trigger, "ledger_incomplete")
            self.assertTrue(res_de.pending_path.is_file())
            self.assertFalse(st_de["sandbox"].exported)
            blocking = get_blocking_harness_attempts(st_de["db"], "run-debit-err")
            self.assertEqual([r["state"] for r in blocking], ["ledger_incomplete"])

    async def test_failed_sandbox_removal_blocks_import_retries_and_forces_exit_1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            cases = (
                ("run-rm-ok", {}, 1, True),
                ("run-rm-pause", {"pause_trigger": "token_budget"}, 1, True),
                ("run-rm-auth", {"auth_failed": True}, 2, False),
            )
            for rid, ledger_ov, fail_count, expect_closed in cases:
                with self.subTest(run_id=rid):
                    tail_called = False

                    async def _tail(_g: Any, _d: float) -> int:
                        nonlocal tail_called
                        tail_called = True
                        return 0

                    res, st = await self._run_case(
                        root,
                        run_id=rid,
                        ledger_overrides=ledger_ov,
                        close_failures=fail_count,
                        run_tail=_tail,
                    )
                    self.assertEqual(res.exit_code, 1)
                    self.assertEqual(res.pause_trigger, "")
                    self.assertEqual(st["ctrl"].pause_trigger, "")
                    self.assertFalse(res.ledger_incomplete)
                    self.assertTrue(res.pending_ready_to_clear)
                    self.assertEqual(st["sandbox"].close_calls, 2)
                    self.assertEqual(st["sandbox"].closed, expect_closed)
                    self.assertFalse((res.attempt_dir / "guest_out").exists())
                    self.assertFalse((res.attempt_dir / "bundle_import.json").exists())
                    self.assertEqual(read_findings(st["db"], run_id=rid), [])
                    self.assertFalse(tail_called)
                    self.assertEqual(st["replay_calls"], 0)

            # Tier 1 tripwire_killed is preserved and removal is still retried once.
            res_tw, st_tw = await self._run_case(
                root,
                run_id="run-rm-tw",
                wait_for_stop=True,
                ledger_overrides={"tripwire_killed": True, "strikes": 5},
                on_run=lambda _sb, gk: gk.emit("TRIPWIRE"),
                close_failures=1,
            )
            self.assertEqual(res_tw.exit_code, 1)
            self.assertEqual(res_tw.pause_trigger, "tripwire_killed")
            self.assertTrue(res_tw.pending_ready_to_clear)
            self.assertEqual(st_tw["sandbox"].close_calls, 2)
            self.assertTrue(st_tw["sandbox"].closed)
            self.assertFalse(st_tw["sandbox"].exported)

    async def test_startup_deadline_bounds_probe_and_pauses_before_pending(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            # max_wall=100s -> verify_wall_reserve=20s, guest_wall=80s.
            clock = [1000.0]
            spend_mock = mock.Mock(return_value=True)

            def _advance_to_4s_left(_sb: _FakeSandbox) -> None:
                clock[0] = 1076.0

            def _expire_in_probe(_sb: _FakeSandbox, _timeout: float) -> None:
                clock[0] = 1081.0

            res, st = await self._run_case(
                root,
                run_id="run-dl-after",
                budget=_make_budget(run_id="run-dl-after", max_wall_clock_seconds=100.0),
                on_open_bridge=_advance_to_4s_left,
                on_probe=_expire_in_probe,
                extra_patches=[
                    mock.patch.object(hr_runner, "_monotonic", side_effect=lambda: clock[0]),
                    mock.patch.object(hr_ledger, "record_spend", spend_mock),
                ],
            )
            self.assertEqual(res.exit_code, 2)
            self.assertEqual(res.pause_trigger, "wall_clock")
            self.assertTrue(st["sandbox"].probed)
            self.assertIsNotNone(st["sandbox"].probe_timeout)
            self.assertGreater(st["sandbox"].probe_timeout, 0.0)
            self.assertLessEqual(st["sandbox"].probe_timeout, 4.0)
            self.assertFalse((res.attempt_dir / "pending").exists())
            self.assertEqual(get_blocking_harness_attempts(st["db"], "run-dl-after"), [])
            self.assertNotIn(b"ARM\n", st["gk"].stdin.written)
            self.assertFalse(res.pending_ready_to_clear)
            spend_mock.assert_not_called()

            # Probe error after deadline expiry also yields pre-ARM wall_clock pause;
            # probe error with time remaining stays exit 1.
            clock[0] = 1000.0

            def _timeout_in_probe(_sb: _FakeSandbox, _timeout: float) -> None:
                clock[0] = 1081.0
                raise HarnessSandboxError("probe timed out")

            res_to, st_to = await self._run_case(
                root,
                run_id="run-dl-probe-to",
                budget=_make_budget(run_id="run-dl-probe-to", max_wall_clock_seconds=100.0),
                on_open_bridge=_advance_to_4s_left,
                on_probe=_timeout_in_probe,
                extra_patches=[
                    mock.patch.object(hr_runner, "_monotonic", side_effect=lambda: clock[0]),
                ],
            )
            self.assertEqual(res_to.exit_code, 2)
            self.assertEqual(res_to.pause_trigger, "wall_clock")
            self.assertFalse((res_to.attempt_dir / "pending").exists())
            self.assertNotIn(b"ARM\n", st_to["gk"].stdin.written)

            clock[0] = 1000.0

            def _fail_in_probe(_sb: _FakeSandbox, _timeout: float) -> None:
                raise HarnessSandboxError("probe refused")

            res_err, _ = await self._run_case(
                root,
                run_id="run-dl-probe-err",
                budget=_make_budget(run_id="run-dl-probe-err", max_wall_clock_seconds=100.0),
                on_open_bridge=_advance_to_4s_left,
                on_probe=_fail_in_probe,
                extra_patches=[
                    mock.patch.object(hr_runner, "_monotonic", side_effect=lambda: clock[0]),
                ],
            )
            self.assertEqual(res_err.exit_code, 1)

    async def test_guest_reasoning_effort_ignores_pinned_reviewer_stem(self) -> None:
        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            base_raw = json.loads(_WORKFLOW_PATH.read_text(encoding="utf-8"))

            def _write_pinned(path: Path, arm_effort: str) -> None:
                raw = json.loads(json.dumps(base_raw))
                raw["config"]["sandbox"] = {"type": "gvisor", "options": {}}
                raw["config"]["reasoning_effort"] = arm_effort
                raw["config"]["harness"] = {
                    "mode": "sandboxed",
                    "image": "mantis-agy:local",
                    "verify": "replay+judge",
                }
                for node in raw["nodes"]:
                    if node.get("type") == "agent" and node.get("id") != "structural_index":
                        node["reasoning_effort"] = arm_effort
                    if node.get("id") == "reviewer":
                        node["reasoning_effort"] = "medium"
                path.write_text(json.dumps(raw), encoding="utf-8")

            for arm_effort in ("high", "low"):
                wf_path = root / f"wf_{arm_effort}.json"
                _write_pinned(wf_path, arm_effort)
                with contextlib.redirect_stderr(io.StringIO()):
                    _, cfg = graph_loader.load_workflow_from_json(
                        str(wf_path), load_local=False
                    )
                self.assertEqual(cfg["_effective_stem_reasoning_effort"], arm_effort)
                self.assertEqual(harness_runner._resolve_reasoning_effort(cfg), arm_effort)

                res, st = await self._run_case(
                    root, run_id=f"run-eff-{arm_effort}", config=cfg
                )
                self.assertEqual(res.exit_code, 0, st["stderr"])
                in_bytes = next(
                    data for dest, _ro, data in st["sandbox"].staged if dest == "/in"
                )
                with tarfile.open(fileobj=io.BytesIO(in_bytes), mode="r") as tf:
                    member = next(
                        m for m in tf.getmembers() if m.name.lstrip("./") == "task.json"
                    )
                    fh = tf.extractfile(member)
                    assert fh is not None
                    task = json.loads(fh.read().decode("utf-8"))
                self.assertEqual(task["reasoning_effort"], arm_effort)

            # Direct config dict ignores _effective_stem_reasoning_effort too.
            self.assertEqual(
                harness_runner._resolve_reasoning_effort(
                    {"reasoning_effort": "high", "_effective_stem_reasoning_effort": "medium"}
                ),
                "high",
            )

            # Precedence: CLI > env > local overlay > depth > config.reasoning_effort.
            prec_dir = root / "prec"
            prec_dir.mkdir()
            wf_prec = prec_dir / "workflow.json"
            _write_pinned(wf_prec, "low")
            with contextlib.redirect_stderr(io.StringIO()):
                _, cfg_depth = graph_loader.load_workflow_from_json(
                    str(wf_prec), load_local=False, depth_reasoning_effort="high"
                )
            self.assertEqual(harness_runner._resolve_reasoning_effort(cfg_depth), "high")

            (prec_dir / "workflow.local.json").write_text(
                json.dumps({"reasoning_effort": "low"}), encoding="utf-8"
            )
            with contextlib.redirect_stderr(io.StringIO()):
                _, cfg_local = graph_loader.load_workflow_from_json(
                    str(wf_prec), load_local=True, depth_reasoning_effort="high"
                )
            self.assertEqual(harness_runner._resolve_reasoning_effort(cfg_local), "low")

            with (
                mock.patch.dict(os.environ, {"REASONING_EFFORT": "xhigh"}),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                _, cfg_env = graph_loader.load_workflow_from_json(
                    str(wf_prec), load_local=True, depth_reasoning_effort="high"
                )
                self.assertEqual(harness_runner._resolve_reasoning_effort(cfg_env), "xhigh")

                _, cfg_cli = graph_loader.load_workflow_from_json(
                    str(wf_prec),
                    load_local=True,
                    depth_reasoning_effort="high",
                    reasoning_effort_override="medium",
                )
                self.assertEqual(harness_runner._resolve_reasoning_effort(cfg_cli), "medium")

    async def test_mid_tail_budget_pause_captures_tool_calls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            ctrl = _make_budget(run_id="run-tail-pause")

            async def _tail(_g: Any, _d: float) -> int:
                ctrl.begin_campaign()
                ctrl.record_tool_call("reviewer", "read_file")
                ctrl.record_tool_call("reviewer", "get_findings")
                raise BudgetExceededError("llm_calls_limit", 40, 40, "run-tail-pause")

            res, _ = await self._run_case(root, run_id="run-tail-pause", budget=ctrl, run_tail=_tail)
            self.assertEqual(res.exit_code, 2)
            self.assertEqual(res.pause_trigger, "llm_calls_limit")
            self.assertEqual(res.tool_calls, 7)  # 5 guest + 2 tail
            self.assertEqual(ctrl.audit_code_reads, 0)

    async def test_tail_timeout_replay_deadline_skip_warning_and_fallback_meta(self) -> None:
        from core.cost import run_reviewer_fallback_summary

        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))

            # Inner TimeoutError before run_deadline is a tail failure (exit 1),
            # not a wall_clock pause, and blocks replay.
            async def _inner_timeout(_g: Any, _d: float) -> int:
                raise TimeoutError("upstream stream read timed out")

            res_in, st_in = await self._run_case(
                root, run_id="run-tail-inner-to", run_tail=_inner_timeout
            )
            self.assertEqual(res_in.exit_code, 1)
            self.assertEqual(res_in.pause_trigger, "")
            self.assertEqual(st_in["replay_calls"], 0)
            self.assertIn("timed out before run deadline", st_in["stderr"])

            # TimeoutError when the outer deadline expired is wall_clock (exit 2).
            real_timeout_at = asyncio.timeout_at

            def _expired_timeout_at(_when: float) -> Any:
                return real_timeout_at(asyncio.get_running_loop().time() - 1.0)

            async def _sleep_tail(_g: Any, _d: float) -> int:
                await asyncio.sleep(10.0)
                return 0

            res_exp, _ = await self._run_case(
                root,
                run_id="run-tail-outer-to",
                run_tail=_sleep_tail,
                extra_patches=[
                    mock.patch.object(
                        hr_verify.asyncio, "timeout_at", side_effect=_expired_timeout_at
                    )
                ],
            )
            self.assertEqual(res_exp.exit_code, 2)
            self.assertEqual(res_exp.pause_trigger, "wall_clock")

            # replay_skipped_deadline > 0 latches wall_clock (exit 2) when unset,
            # and preserves an existing pause_trigger.
            async def _skip_replay(**kw: Any) -> Any:
                rep = kw["report"]
                rep.replay_skipped_deadline = 2
                return rep

            res_rd, st_rd = await self._run_case(
                root,
                run_id="run-replay-dl",
                config=_base_config(verify="replay"),
                replay_side_effect=_skip_replay,
            )
            self.assertEqual(res_rd.exit_code, 2)
            self.assertEqual(res_rd.pause_trigger, "wall_clock")
            self.assertEqual(st_rd["ctrl"].pause_trigger, "wall_clock")

            res_rd_tb, _ = await self._run_case(
                root,
                run_id="run-replay-dl-tb",
                config=_base_config(verify="replay"),
                wait_for_stop=True,
                guest_exit=HarnessExit(143, False, True, False),
                ledger_overrides={"pause_trigger": "token_budget"},
                on_run=lambda _sb, gk: gk.emit("PAUSED token_budget"),
                replay_side_effect=_skip_replay,
            )
            self.assertEqual(res_rd_tb.exit_code, 2)
            self.assertEqual(res_rd_tb.pause_trigger, "token_budget")

            # Guest budget overshoot consuming verify_token_reserve logs a clear
            # judge-tail-skipped warning without changing Tier 4 replay policy.
            tail_over = 0

            async def _tail_over(_g: Any, _d: float) -> int:
                nonlocal tail_over
                tail_over += 1
                return 0

            res_ov, st_ov = await self._run_case(
                root,
                run_id="run-overshoot",
                ledger_overrides={
                    "settled_charged": 120_000,
                    "observed_tokens": 120_000,
                    "observed_prompt_tokens": 119_000,
                    "observed_output_tokens": 1_000,
                    "pause_trigger": "token_budget",
                },
                run_tail=_tail_over,
            )
            self.assertEqual(res_ov.exit_code, 2)
            self.assertEqual(tail_over, 0)
            self.assertEqual(st_ov["replay_calls"], 1)
            self.assertIn("skipped host judge tail", st_ov["stderr"])
            self.assertIn("import_budget_exceeded", st_ov["stderr"])
            self.assertIn("no_remaining_tokens", st_ov["stderr"])

            # TailReviewerFallbackError fails tail, skips replay, persists
            # reviewer_fallback metadata, and cannot overwrite core harness keys.
            async def _fb_tail(_g: Any, _d: float) -> int:
                raise harness_runner.TailReviewerFallbackError(
                    "1 finding unreviewed",
                    metadata={
                        "reviewer_fallback": True,
                        "fallback_attempts": 1,
                        "unreviewed_count": 1,
                        "failed": True,
                        "harness_mode": "pipeline",
                        "unexamined": False,
                    },
                )

            res_fb, st_fb = await self._run_case(
                root, run_id="run-tail-fb", run_tail=_fb_tail
            )
            self.assertEqual(res_fb.exit_code, 1)
            self.assertEqual(st_fb["replay_calls"], 0)
            summary = run_reviewer_fallback_summary(st_fb["db"], "run-tail-fb")
            self.assertEqual(summary["total_fallback_rows"], 1)
            self.assertEqual(summary["failed_fallback_campaigns"], 1)
            with sqlite3.connect(st_fb["db"]) as conn:
                raw_meta = conn.execute(
                    "SELECT metadata_json FROM campaign_spend WHERE run_id = ?",
                    ("run-tail-fb",),
                ).fetchone()[0]
            meta = json.loads(raw_meta)
            self.assertEqual(meta["harness_mode"], "sandboxed")
            self.assertTrue(meta["unexamined"])

    async def test_cancel_on_pending_ready_harness_root_perms_and_dir_fsync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))

            # CancelledError after ARM with clean ledger + record_spend invokes
            # on_pending_ready once; when record_spend returns False, it does not.
            for spend_ok, rid in ((True, "run-cancel-ok"), (False, "run-cancel-bad")):
                started = asyncio.Event()
                ready: list[tuple[str, Path]] = []
                patches = (
                    []
                    if spend_ok
                    else [mock.patch.object(hr_ledger, "record_spend", return_value=False)]
                )
                task = asyncio.create_task(
                    self._run_case(
                        root,
                        run_id=rid,
                        wait_for_stop=True,
                        on_run=lambda _sb, _gk, ev=started: ev.set(),
                        on_pending_ready=lambda aid, p, out=ready: out.append((aid, p)),
                        extra_patches=patches,
                    )
                )
                await asyncio.wait_for(started.wait(), timeout=5.0)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                if spend_ok:
                    self.assertEqual(len(ready), 1)
                    self.assertTrue(ready[0][1].is_file())
                else:
                    self.assertEqual(ready, [])

            # Group/world-writable or foreign-owned harness_root fails closed.
            for bad_mode in (0o775, 0o757):
                sub = root / f"m_{oct(bad_mode)}"
                hr = sub / "data" / "harness"
                hr.mkdir(parents=True)
                os.chmod(hr, bad_mode)
                res_m, st_m = await self._run_case(sub, run_id="run-perm")
                self.assertEqual(res_m.exit_code, 1)
                self.assertIsNone(st_m["sandbox"])
                self.assertIn("group/world-writable", st_m["stderr"])

            sub_uid = root / "uid_bad"
            hr_uid = sub_uid / "data" / "harness"
            hr_uid.mkdir(parents=True, mode=0o700)
            os.chmod(hr_uid, 0o700)
            with mock.patch("os.geteuid", return_value=os.geteuid() + 1):
                res_u, st_u = await self._run_case(sub_uid, run_id="run-uid")
            self.assertEqual(res_u.exit_code, 1)
            self.assertIsNone(st_u["sandbox"])
            self.assertIn("not owned by current user", st_u["stderr"])

            # _write_new_private_file(fsync=True) fsyncs file and parent dir,
            # tolerating OSError on parent-dir fsync.
            fdir = root / "fsync_dir"
            fdir.mkdir(mode=0o700)
            fsync_kinds: list[str] = []
            real_fsync = os.fsync

            def _spy_fsync(fd: int) -> None:
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    fsync_kinds.append("dir")
                    raise OSError(errno.EINVAL, "dir fsync unsupported")
                fsync_kinds.append("file")
                real_fsync(fd)

            with mock.patch("os.fsync", side_effect=_spy_fsync):
                hr_artifacts._write_new_private_file(
                    fdir / "pending", b"{}", fsync=True
                )
            self.assertEqual(fsync_kinds, ["file", "dir"])
            self.assertEqual((fdir / "pending").read_bytes(), b"{}")

    def test_private_file_rollback_and_short_temp_dir_chmod_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            data_dir = root / "data"
            data_dir.mkdir(mode=0o700)
            db = str(data_dir / "knowledge.db")
            init_db(db)
            aid = "0123456789abcdef"
            attempt_dir = data_dir / "harness" / f"run-1-{aid}"
            attempt_dir.mkdir(parents=True, mode=0o700)
            pending = attempt_dir / "pending"

            # (a) File fsync failure unlinks pending, skips DB insert, allows retry.
            db_spy = mock.Mock(wraps=mark_harness_attempt_pending)
            with (
                mock.patch("os.fsync", side_effect=OSError(errno.ENOSPC, "no space")),
                mock.patch.object(hr_artifacts, "mark_harness_attempt_pending", db_spy),
            ):
                with self.assertRaises(OSError) as ctx:
                    hr_artifacts.write_pending_marker(
                        pending_path=pending,
                        resolved_db=db,
                        run_id="run-1",
                        attempt_id=aid,
                    )
                self.assertEqual(ctx.exception.errno, errno.ENOSPC)
            self.assertFalse(os.path.lexists(pending))
            db_spy.assert_not_called()
            self.assertEqual(hr_artifacts.find_pending_markers(data_dir, "run-1"), [])

            # BaseException on fsync also unlinks the newly created file.
            with mock.patch("os.fsync", side_effect=KeyboardInterrupt()):
                with self.assertRaises(KeyboardInterrupt):
                    hr_artifacts._write_new_private_file(pending, b"{}", fsync=True)
            self.assertFalse(os.path.lexists(pending))

            # Retry on the same path succeeds after rollback.
            hr_artifacts.write_pending_marker(
                pending_path=pending,
                resolved_db=db,
                run_id="run-1",
                attempt_id=aid,
            )
            self.assertEqual(
                hr_artifacts.find_pending_markers(data_dir, "run-1"), [pending]
            )
            self.assertEqual(len(get_blocking_harness_attempts(db, "run-1")), 1)

            # (b) write() and flush() failures close the handle, unlink, allow retry.
            real_fdopen = os.fdopen
            for fail_op in ("write", "flush"):
                target_file = root / f"fail_{fail_op}.bin"
                opened: list[Any] = []

                class _FailingFile:
                    def __init__(self, inner: Any) -> None:
                        self._inner = inner

                    def __enter__(self) -> "_FailingFile":
                        self._inner.__enter__()
                        return self

                    def __exit__(self, *args: Any) -> Any:
                        return self._inner.__exit__(*args)

                    def write(self, chunk: bytes) -> int:
                        if fail_op == "write":
                            raise OSError(errno.ENOSPC, "write failed")
                        return self._inner.write(chunk)

                    def flush(self) -> None:
                        if fail_op == "flush":
                            raise OSError(errno.ENOSPC, "flush failed")
                        self._inner.flush()

                    def fileno(self) -> int:
                        return self._inner.fileno()

                def _wrap_fdopen(fd: int, mode: str = "r", *a: Any, **kw: Any) -> Any:
                    inner = real_fdopen(fd, mode, *a, **kw)
                    opened.append(inner)
                    return _FailingFile(inner)

                with mock.patch("os.fdopen", side_effect=_wrap_fdopen):
                    with self.assertRaises(OSError) as ctx_io:
                        hr_artifacts._write_new_private_file(
                            target_file, b"payload", fsync=True
                        )
                    self.assertEqual(ctx_io.exception.errno, errno.ENOSPC)
                self.assertEqual(len(opened), 1)
                self.assertTrue(opened[0].closed)
                self.assertFalse(os.path.lexists(target_file))
                hr_artifacts._write_new_private_file(target_file, b"ok", fsync=False)
                self.assertEqual(target_file.read_bytes(), b"ok")

            # (c) os.fdopen failure closes the raw fd and unlinks the new file.
            fdopen_file = root / "fail_fdopen.bin"
            seen_fds: list[int] = []
            closed_fds: list[int] = []
            real_close = os.close

            def _fail_fdopen(fd: int, *a: Any, **kw: Any) -> Any:
                seen_fds.append(fd)
                raise OSError(errno.ENOMEM, "fdopen failed")

            def _spy_close(fd: int) -> None:
                closed_fds.append(fd)
                real_close(fd)

            with (
                mock.patch("os.fdopen", side_effect=_fail_fdopen),
                mock.patch("os.close", side_effect=_spy_close),
            ):
                with self.assertRaises(OSError) as ctx_fd:
                    hr_artifacts._write_new_private_file(fdopen_file, b"x")
                self.assertEqual(ctx_fd.exception.errno, errno.ENOMEM)
            self.assertEqual(len(seen_fds), 1)
            self.assertIn(seen_fds[0], closed_fds)
            self.assertFalse(os.path.lexists(fdopen_file))

            # (d) Unlink OSError during rollback does not mask the original error.
            mask_file = root / "fail_unlink.bin"
            with (
                mock.patch("os.fsync", side_effect=OSError(errno.ENOSPC, "disk full")),
                mock.patch("os.unlink", side_effect=OSError(errno.EPERM, "busy")),
            ):
                with self.assertRaises(OSError) as ctx_mask:
                    hr_artifacts._write_new_private_file(mask_file, b"x", fsync=True)
                self.assertEqual(ctx_mask.exception.errno, errno.ENOSPC)

            # (e) O_EXCL FileExistsError never unlinks a pre-existing file.
            existing = root / "existing_pending"
            existing.write_bytes(b"keep-me\n")
            unlink_spy = mock.Mock(wraps=os.unlink)
            db_excl = mock.Mock()
            with (
                mock.patch("os.unlink", unlink_spy),
                mock.patch.object(hr_artifacts, "mark_harness_attempt_pending", db_excl),
            ):
                with self.assertRaises(FileExistsError):
                    hr_artifacts._write_new_private_file(
                        existing, b"overwrite", fsync=True
                    )
                with self.assertRaises(FileExistsError):
                    hr_artifacts.write_pending_marker(
                        pending_path=existing,
                        resolved_db=db,
                        run_id="run-1",
                        attempt_id="fedcba9876543210",
                    )
            unlink_spy.assert_not_called()
            db_excl.assert_not_called()
            self.assertEqual(existing.read_bytes(), b"keep-me\n")

            # (f) create_short_temp_dir removes raw dir if chmod or checks fail.
            target_dir = root / "target"
            target_dir.mkdir()
            real_mkdtemp = tempfile.mkdtemp
            for patch_obj, exc_type in (
                (
                    mock.patch("os.chmod", side_effect=PermissionError(errno.EPERM, "nope")),
                    PermissionError,
                ),
                (
                    mock.patch("os.chmod", side_effect=KeyboardInterrupt()),
                    KeyboardInterrupt,
                ),
                (
                    mock.patch.object(
                        hr_artifacts,
                        "_is_inside_target",
                        side_effect=RuntimeError("check failed"),
                    ),
                    RuntimeError,
                ),
            ):
                created: list[str] = []

                def _spy_mkdtemp(*a: Any, **kw: Any) -> str:
                    p = real_mkdtemp(*a, **kw)
                    created.append(p)
                    return p

                try:
                    with (
                        mock.patch("tempfile.mkdtemp", side_effect=_spy_mkdtemp),
                        patch_obj,
                    ):
                        with self.assertRaises(exc_type):
                            hr_artifacts.create_short_temp_dir(target_dir)
                    self.assertEqual(len(created), 1)
                    self.assertFalse(os.path.lexists(created[0]))
                finally:
                    for p in created:
                        shutil.rmtree(p, ignore_errors=True)


class TestMainLaunchAndCallerGates(unittest.IsolatedAsyncioTestCase):
    def test_pending_clear_lifecycle_interim_spend_fail_and_db_ack_fail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))
            db = str(root / "knowledge.db")
            init_db(db)
            aid = "0123456789abcdef"
            pending = root / "pending"
            pending.write_text("{}", encoding="utf-8")
            mark_harness_attempt_pending(db, "r1", aid)
            sr = root / "spend.json"

            # Interim _note_campaign_spend must NEVER clear pending.
            with mock.patch.dict(
                mantis_main._SPEND_REPORT,
                {"controller": _make_budget(run_id="r1"), "path": str(sr), "tool_calls": 9, "harness_dir": f"harness/r1-{aid}"},
                clear=True,
            ):
                mantis_main.register_pending_attempt_clear(db, "r1", aid, str(pending))
                mantis_main._note_campaign_spend("app.py", ["app.py"], None, "ok")
                self.assertIn("pending_clear", mantis_main._SPEND_REPORT)
                self.assertTrue(pending.is_file())
                self.assertEqual(len(get_blocking_harness_attempts(db, "r1")), 1)
                data = json.loads(sr.read_text(encoding="utf-8"))
                self.assertEqual(data["tool_calls"], 9)
                self.assertEqual(data["harness_dir"], f"harness/r1-{aid}")

                # spend_written=False keeps both DB and file markers.
                self.assertFalse(
                    mantis_main.finalize_pending_attempt(spend_report_path=str(sr), spend_written=False)
                )
                self.assertTrue(pending.is_file())
                self.assertEqual(len(get_blocking_harness_attempts(db, "r1")), 1)

                # DB ack returning False keeps pending file.
                mantis_main.register_pending_attempt_clear(db, "r1", aid, str(pending))
                with mock.patch("core.database.mark_harness_attempt_acknowledged", return_value=False):
                    self.assertFalse(
                        mantis_main.finalize_pending_attempt(spend_report_path=str(sr), spend_written=True)
                    )
                self.assertTrue(pending.is_file())

                # Clean finalize clears DB then unlinks pending file.
                mantis_main.register_pending_attempt_clear(db, "r1", aid, str(pending))
                self.assertTrue(
                    mantis_main.finalize_pending_attempt(spend_report_path=str(sr), spend_written=True)
                )
                self.assertFalse(pending.exists())
                self.assertEqual(get_blocking_harness_attempts(db, "r1"), [])

            # Pipeline mode omits tool_calls and harness_dir from spend.json.
            sr2 = root / "spend_pipe.json"
            with mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None}, clear=True):
                self.assertTrue(mantis_main.write_spend_report(str(sr2), 0))
            d2 = json.loads(sr2.read_text(encoding="utf-8"))
            self.assertNotIn("tool_calls", d2)
            self.assertNotIn("harness_dir", d2)

    async def test_pipeline_fail_closed_and_omitted_spend_report_and_sarif(self) -> None:
        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            target = root / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            db = str(root / "knowledge.db")
            sarif_out = root / "out.sarif"
            wf_path = root / "workflow.json"
            raw = json.loads(_WORKFLOW_PATH.read_text(encoding="utf-8"))
            raw["config"]["sarif_output"] = str(sarif_out)
            wf_path.write_text(json.dumps(raw), encoding="utf-8")
            ov = {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"}
            good_budget = BudgetConfig(max_tokens=100_000, max_llm_calls=40, max_wall_clock_seconds=3600.0)

            with (
                mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                contextlib.redirect_stderr(io.StringIO()),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                with mock.patch.dict(os.environ, {"MANTIS_ALLOW_SANDBOX_DOWNGRADE": "1"}):
                    rc_dg = await mantis_main.pipeline(
                        str(target),
                        workflow_path=str(wf_path),
                        db_override=db,
                        sandbox_override="gvisor",
                        budget_config=good_budget,
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        harness_override=ov,
                    )
                    self.assertEqual(rc_dg, mantis_main.EXIT_USAGE)
                for bad_kw in (
                    {"sandbox_override": "static-only"},
                    {"sandbox_override": "gvisor", "no_budget": True},
                    {"sandbox_override": "gvisor", "parallel": 2},
                    {"sandbox_override": "gvisor", "passes": 2},
                    {"sandbox_override": "gvisor", "scan_mode_override": "file-by-file"},
                    {"sandbox_override": "gvisor", "scan_mode_override": "changed"},
                    {"sandbox_override": "gvisor", "scan_mode_override": "uncovered"},
                    {"sandbox_override": "gvisor", "scan_mode_override": "cross-functional"},
                    {"sandbox_override": "gvisor", "budget_config": BudgetConfig(max_tokens=100_000, max_llm_calls=40, max_wall_clock_seconds=43_200.0)},
                ):
                    rc = await mantis_main.pipeline(
                        str(target),
                        workflow_path=str(wf_path),
                        db_override=db,
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        harness_override=ov,
                        **({"budget_config": good_budget} | bad_kw),
                    )
                    self.assertEqual(rc, mantis_main.EXIT_USAGE, str(bad_kw))

                # Multi-campaign auto rejected.
                with mock.patch.object(
                    mantis_main,
                    "resolve_scan_targets",
                    return_value=([str(target), str(target / "app.py")], None, "cross-functional"),
                ):
                    rc_auto = await mantis_main.pipeline(
                        str(target),
                        workflow_path=str(wf_path),
                        db_override=db,
                        sandbox_override="gvisor",
                        scan_mode_override="auto",
                        budget_config=good_budget,
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        harness_override=ov,
                    )
                    self.assertEqual(rc_auto, mantis_main.EXIT_USAGE)

            # Omitted --spend-report clears pending immediately; SARIF gets evidence_origin;
            # verify='replay' keeps total_review_incomplete == 0.
            aid = "0123456789abcdef"
            pending = root / "pending_now"
            seen_sarif_props: list[dict[str, Any]] = []

            async def _fake_runner(**kwargs: Any) -> harness_runner.SandboxedRunResult:
                pending.write_text("{}", encoding="utf-8")
                mark_harness_attempt_pending(kwargs["db_path"], kwargs["run_id"], aid)
                return harness_runner.SandboxedRunResult(
                    exit_code=0,
                    attempt_id=aid,
                    attempt_dir=root / "harness" / f"{kwargs['run_id']}-{aid}",
                    harness_dir_rel=f"harness/{kwargs['run_id']}-{aid}",
                    harness_fingerprint="f" * 16,
                    pause_trigger="",
                    tripwire_killed=False,
                    ledger_incomplete=False,
                    tool_calls=4,
                    pending_ready_to_clear=True,
                    pending_path=pending,
                )

            def _fake_sarif(*_a: Any, **kw: Any) -> tuple[int, list[str]]:
                seen_sarif_props.append(dict(kw["run_properties"]))
                return (0, [])

            with (
                mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True),
                mock.patch("core.harness_runner.run_sandboxed_harness", side_effect=_fake_runner),
                mock.patch("core.sarif.write_sarif", side_effect=_fake_sarif),
                mock.patch("core.cost.run_reviewer_fallback_summary", return_value={"terminal_campaigns": 3, "active_targets": [], "total_fallback_rows": 0}),
                mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_ok = await mantis_main.pipeline(
                    str(target),
                    workflow_path=str(wf_path),
                    db_override=db,
                    sandbox_override="gvisor",
                    scan_mode_override="whole",
                    budget_config=good_budget,
                    auto_configure=False,
                    load_local=False,
                    assume_yes=True,
                    harness_override=ov,
                )
                self.assertEqual(rc_ok, 0)
                self.assertFalse(pending.exists())
                self.assertEqual(mantis_main._SPEND_REPORT["tool_calls"], 4)
            self.assertEqual(seen_sarif_props[0]["mantis/evidence_origin"], "guest_authored_poc")
            self.assertEqual(seen_sarif_props[0]["review_incomplete_campaigns"], 0)

            # Omitted --spend-report with failed DB ack keeps pending and exits 1.
            with (
                mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True),
                mock.patch("core.harness_runner.run_sandboxed_harness", side_effect=_fake_runner),
                mock.patch("core.database.mark_harness_attempt_acknowledged", return_value=False),
                mock.patch("core.sarif.write_sarif", side_effect=_fake_sarif),
                mock.patch("core.cost.run_reviewer_fallback_summary", return_value={"terminal_campaigns": 0, "active_targets": [], "total_fallback_rows": 0}),
                mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_ack = await mantis_main.pipeline(
                    str(target),
                    workflow_path=str(wf_path),
                    db_override=db,
                    sandbox_override="gvisor",
                    scan_mode_override="whole",
                    budget_config=good_budget,
                    auto_configure=False,
                    load_local=False,
                    assume_yes=True,
                    harness_override=ov,
                )
                self.assertEqual(rc_ack, 1)
                self.assertTrue(pending.is_file())
            # Failed sandboxed exit (1) must not write a partial=False SARIF file.
            self.assertEqual(len(seen_sarif_props), 1)

            # Exit 1 (tripwire, or non-zero guest exit after tail latched is_paused)
            # and exit 4 (EXIT_AUTH) also skip SARIF, pause banner, and finalization.
            for fail_rc, is_trip, latch_paused in (
                (1, True, False),
                (1, False, True),
                (EXIT_AUTH, False, False),
            ):
                async def _fake_fail_runner(
                    _rc: int = fail_rc,
                    _trip: bool = is_trip,
                    _lp: bool = latch_paused,
                    **kwargs: Any,
                ) -> harness_runner.SandboxedRunResult:
                    if _lp:
                        kwargs["budget_controller"].is_paused = True
                        kwargs["budget_controller"].pause_trigger = ""
                    return harness_runner.SandboxedRunResult(
                        exit_code=_rc,
                        attempt_id=aid,
                        attempt_dir=root / "harness" / f"{kwargs['run_id']}-{aid}",
                        harness_dir_rel=f"harness/{kwargs['run_id']}-{aid}",
                        harness_fingerprint="f" * 16,
                        pause_trigger="tripwire_killed" if _trip else "",
                        tripwire_killed=_trip,
                        ledger_incomplete=False,
                        tool_calls=0,
                        pending_ready_to_clear=False,
                        pending_path=None,
                    )

                fail_out = io.StringIO()
                with (
                    mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True),
                    mock.patch("core.harness_runner.run_sandboxed_harness", side_effect=_fake_fail_runner),
                    mock.patch("core.sarif.write_sarif", side_effect=_fake_sarif),
                    mock.patch("core.database.mark_run_finalized", side_effect=AssertionError("must not finalize")),
                    mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                    contextlib.redirect_stdout(fail_out),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc_f = await mantis_main.pipeline(
                        str(target),
                        workflow_path=str(wf_path),
                        db_override=db,
                        sandbox_override="gvisor",
                        scan_mode_override="whole",
                        budget_config=good_budget,
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        harness_override=ov,
                    )
                self.assertEqual(rc_f, fail_rc)
                self.assertEqual(len(seen_sarif_props), 1)
                self.assertNotIn("[BUDGET PAUSE]", fail_out.getvalue())

            # Direct pipeline() fails closed (EXIT_USAGE) when
            # check_sandboxed_llm_preflight returns not-ok or raises, and skips
            # legacy _check_sandbox_preflight (test_sandbox=False).
            for llm_patch in (
                mock.patch.object(
                    mantis_main,
                    "check_sandboxed_llm_preflight",
                    return_value=(False, ["[LLM PREFLIGHT] bad tail"]),
                ),
                mock.patch.object(
                    mantis_main,
                    "check_sandboxed_llm_preflight",
                    side_effect=RuntimeError("preflight boom"),
                ),
            ):
                with (
                    llm_patch,
                    mock.patch(
                        "scripts.configure.run_preflight_checks_async",
                        new=mock.AsyncMock(return_value=(True, [])),
                    ) as m_pf,
                    mock.patch(
                        "core.harness_runner.run_sandboxed_harness",
                        side_effect=AssertionError("must not run guest"),
                    ),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc_pf = await mantis_main.pipeline(
                        str(target),
                        workflow_path=str(wf_path),
                        db_override=db,
                        sandbox_override="gvisor",
                        scan_mode_override="whole",
                        budget_config=good_budget,
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        harness_override=ov,
                    )
                self.assertEqual(rc_pf, mantis_main.EXIT_USAGE)
                self.assertIs(m_pf.call_args.kwargs["test_sandbox"], False)

            # Exit 2 prints pause banner carrying --harness-{mode,image,verify}.
            async def _fake_paused_runner(**kwargs: Any) -> harness_runner.SandboxedRunResult:
                return harness_runner.SandboxedRunResult(
                    exit_code=2,
                    attempt_id=aid,
                    attempt_dir=root / "harness" / f"{kwargs['run_id']}-{aid}",
                    harness_dir_rel=f"harness/{kwargs['run_id']}-{aid}",
                    harness_fingerprint="f" * 16,
                    pause_trigger="token_budget",
                    tripwire_killed=False,
                    ledger_incomplete=False,
                    tool_calls=2,
                    pending_ready_to_clear=False,
                    pending_path=None,
                )

            pause_out = io.StringIO()
            with (
                mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True),
                mock.patch("core.harness_runner.run_sandboxed_harness", side_effect=_fake_paused_runner),
                mock.patch("core.sarif.write_sarif", side_effect=_fake_sarif),
                mock.patch("core.cost.run_reviewer_fallback_summary", return_value={"terminal_campaigns": 0, "active_targets": [], "total_fallback_rows": 0}),
                mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                contextlib.redirect_stdout(pause_out),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_pause = await mantis_main.pipeline(
                    str(target),
                    workflow_path=str(wf_path),
                    db_override=db,
                    sandbox_override="gvisor",
                    scan_mode_override="whole",
                    budget_config=good_budget,
                    auto_configure=False,
                    load_local=False,
                    assume_yes=True,
                    harness_override=ov,
                )
            self.assertEqual(rc_pause, 2)
            self.assertEqual(len(seen_sarif_props), 2)
            self.assertTrue(seen_sarif_props[1]["partial"])
            banner = pause_out.getvalue()
            self.assertIn("--harness-mode sandboxed", banner)
            self.assertIn("--harness-image mantis-agy:local", banner)
            self.assertIn("--harness-verify replay", banner)
            self.assertIn("--max-time 6h", banner)
            self.assertNotIn("--max-time 24h", banner)

    def test_launch_cli_forwarding_and_final_pending_clear(self) -> None:
        parser = launch.build_parser()
        ns = parser.parse_args([
            "repo", "--harness-mode", "sandboxed",
            "--harness-image", "mantis-agy:local",
            "--harness-verify", "replay",
        ])
        self.assertEqual(ns.harness_mode, "sandboxed")
        self.assertEqual(ns.harness_image, "mantis-agy:local")
        self.assertEqual(ns.harness_verify, "replay")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            parser.parse_args(["repo", "--harness-verify", "none"])
        for abbrev in (["repo", "--harness-m", "sandboxed"], ["repo", "--mod", "x"]):
            with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
                parser.parse_args(abbrev)
            self.assertEqual(cm.exception.code, 64)

        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            captured: dict[str, Any] = {}

            async def _fake_pipeline(**kw: Any) -> int:
                captured.update(kw)
                return 0

            with (
                mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])),
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                mock.patch.object(launch, "pipeline", side_effect=_fake_pipeline),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(_WORKFLOW_PATH),
                    sandbox="gvisor",
                    max_time="1h",
                    auto_configure=False,
                    harness_mode="sandboxed",
                    harness_image="mantis-agy:local",
                    harness_verify="replay",
                )
            self.assertEqual(rc, 0)
            self.assertEqual(
                captured["harness_override"],
                {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"},
            )
            self.assertFalse(captured["no_budget"])

            # launch.main() turns exit 0 into 1 when write_spend_report returns False.
            db = str(root / "knowledge.db")
            init_db(db)
            aid = "0123456789abcdef"
            pending = root / "pending"
            pending.write_text("{}", encoding="utf-8")
            mark_harness_attempt_pending(db, "r-launch", aid)
            sr = str(root / "spend.json")

            def _fake_run_launch(**_kw: Any) -> int:
                mantis_main.register_pending_attempt_clear(db, "r-launch", aid, str(pending))
                return 0

            with (
                mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None}, clear=True),
                mock.patch.object(sys, "argv", ["launch.py", str(repo), "--spend-report", sr]),
                mock.patch.dict(os.environ, {"MANTIS_INVOCATION_DIR": ""}),
                mock.patch.object(launch, "run_launch", side_effect=_fake_run_launch),
                mock.patch("main.write_spend_report", return_value=False),
                mock.patch("core.otel_export.shutdown_trace_export"),
            ):
                self.assertEqual(launch.main(), 1)
            self.assertTrue(pending.is_file())

            # --harness-image / --harness-verify without sandboxed mode -> EXIT_USAGE.
            for bad_flags in (
                {"harness_image": "mantis-agy:local"},
                {"harness_verify": "replay"},
                {"harness_verify": "replay+judge"},
                {"harness_mode": "pipeline", "harness_image": "mantis-agy:local"},
            ):
                with (
                    mock.patch.object(launch, "pipeline", side_effect=AssertionError("must not run")),
                    mock.patch.object(launch, "run_preflight_checks", side_effect=AssertionError("must not preflight")),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(
                        launch.run_launch(
                            target=str(repo),
                            workflow_path=str(_WORKFLOW_PATH),
                            sandbox="gvisor",
                            auto_configure=False,
                            **bad_flags,
                        ),
                        launch.EXIT_USAGE,
                        str(bad_flags),
                    )

            # Whitespace-only --spend-report is treated as unset (even with
            # MANTIS_INVOCATION_DIR), writes no "   " file, and clears pending.
            seen_sr_paths: list[str] = []

            def _fake_run_launch_ws(**_kw: Any) -> int:
                seen_sr_paths.append(str(mantis_main._SPEND_REPORT.get("path")))
                mantis_main.register_pending_attempt_clear(db, "r-launch", aid, str(pending))
                return 0

            with (
                mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None}, clear=True),
                mock.patch.object(sys, "argv", ["launch.py", str(repo), "--spend-report", "   "]),
                mock.patch.dict(os.environ, {"MANTIS_INVOCATION_DIR": str(root)}),
                mock.patch.object(launch, "run_launch", side_effect=_fake_run_launch_ws),
                mock.patch("core.otel_export.shutdown_trace_export"),
            ):
                self.assertEqual(launch.main(), 0)
            self.assertEqual(seen_sr_paths, [""])
            self.assertFalse((root / "   ").exists())
            self.assertFalse(pending.exists())

            # write_spend_report fsyncs before os.replace and ignores "   ".
            self.assertFalse(mantis_main.write_spend_report("   ", 0))
            ops: list[str] = []
            real_fsync = os.fsync
            real_replace = os.replace

            def _rec_fsync(fd: int) -> None:
                ops.append("fsync")
                real_fsync(fd)

            def _rec_replace(src: Any, dst: Any) -> None:
                ops.append("replace")
                real_replace(src, dst)

            with (
                mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None}, clear=True),
                mock.patch("os.fsync", side_effect=_rec_fsync),
                mock.patch("os.replace", side_effect=_rec_replace),
            ):
                self.assertTrue(mantis_main.write_spend_report(str(root / "fsync.json"), 0))
            self.assertEqual(ops, ["fsync", "replace"])

    async def test_pipeline_resume_rejects_blocking_attempts_across_modes(self) -> None:
        class _ReachedScan(RuntimeError):
            pass

        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            target = root / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            db = str(root / "knowledge.db")
            init_db(db)
            meta = {"target_root": str(target), "target": str(target)}
            record_run(db, "run-clean", "vertex_ai/gemini-4-hydrogen", metadata=meta, started="2026-01-01T00:00:00Z")
            record_run(db, "run-file", "vertex_ai/gemini-4-hydrogen", metadata=meta, started="2026-01-02T00:00:00Z")
            record_run(db, "run-blocked", "vertex_ai/gemini-4-hydrogen", metadata=meta, started="2026-01-03T00:00:00Z")
            mark_harness_attempt_incomplete(db, "run-blocked", "0123456789abcdef", reason="crash")

            spend_dir = root / "spend_dir"
            pending_dir = spend_dir / "harness" / "run-file-0123456789abcdef"
            pending_dir.mkdir(parents=True)
            (pending_dir / "pending").write_text("{}", encoding="utf-8")

            # Explicit ID and 'latest' (DB row) plus file-only pending under --spend-report
            # are all refused in pipeline mode (no harness flags) before record_run.
            for rid, sr_path in (
                ("run-blocked", ""),
                ("latest", ""),
                ("run-file", str(spend_dir / "spend.json")),
            ):
                with self.subTest(resume_run_id=rid):
                    rec_spy = mock.Mock(wraps=record_run)
                    with (
                        mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": sr_path}, clear=True),
                        mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                        mock.patch("core.database.record_run", rec_spy),
                        mock.patch.object(mantis_main, "resolve_scan_targets", side_effect=_ReachedScan()),
                        contextlib.redirect_stdout(io.StringIO()),
                        contextlib.redirect_stderr(io.StringIO()),
                    ):
                        rc = await mantis_main.pipeline(
                            str(target),
                            workflow_path=str(_WORKFLOW_PATH),
                            db_override=db,
                            sandbox_override="static-only",
                            auto_configure=False,
                            load_local=False,
                            assume_yes=True,
                            resume_run_id=rid,
                        )
                        self.assertEqual(rc, 1)
                        rec_spy.assert_not_called()
                        ctrl = mantis_main._SPEND_REPORT["controller"]
                        self.assertEqual(ctrl.pause_trigger, "ledger_incomplete")
                        self.assertEqual(ctrl.observations["ledger_incomplete"], 1)

            # Marker inspection OSError also refuses resume before record_run.
            rec_io = mock.Mock(wraps=record_run)
            with (
                mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True),
                mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                mock.patch("core.database.record_run", rec_io),
                mock.patch.object(harness_runner, "find_pending_markers", side_effect=OSError(errno.EIO, "io")),
                mock.patch.object(mantis_main, "resolve_scan_targets", side_effect=_ReachedScan()),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_io = await mantis_main.pipeline(
                    str(target),
                    workflow_path=str(_WORKFLOW_PATH),
                    db_override=db,
                    sandbox_override="static-only",
                    auto_configure=False,
                    load_local=False,
                    assume_yes=True,
                    resume_run_id="run-clean",
                )
                self.assertEqual(rc_io, 1)
                rec_io.assert_not_called()
                self.assertEqual(mantis_main._SPEND_REPORT["controller"].pause_trigger, "ledger_incomplete")

            # A different, unblocked run_id in the same DB passes the resume gate.
            rec_ok = mock.Mock(wraps=record_run)
            with (
                mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True),
                mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                mock.patch("core.database.record_run", rec_ok),
                mock.patch.object(mantis_main, "resolve_scan_targets", side_effect=_ReachedScan()),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(_ReachedScan):
                    await mantis_main.pipeline(
                        str(target),
                        workflow_path=str(_WORKFLOW_PATH),
                        db_override=db,
                        sandbox_override="static-only",
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        resume_run_id="run-clean",
                    )
                rec_ok.assert_called_once()

    async def test_pipeline_resume_pins_harness_mode(self) -> None:
        from core.cost import record_spend

        class _ReachedScan(RuntimeError):
            pass

        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            target = root / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            db = str(root / "knowledge.db")
            init_db(db)
            base_meta = {"target_root": str(target), "target": str(target)}
            model = "vertex_ai/gemini-4-hydrogen"

            # 1. Acknowledged harness_attempts row.
            record_run(db, "r-sb-att", model, metadata=base_meta)
            mark_harness_attempt_pending(db, "r-sb-att", "0123456789abcdef")
            self.assertTrue(mark_harness_attempt_acknowledged(db, "r-sb-att", "0123456789abcdef"))
            # 2. Sandboxed campaign_spend metadata only (no attempt row).
            record_run(db, "r-sb-spend", model, metadata=base_meta)
            self.assertTrue(
                record_spend(
                    db, "r-sb-spend", str(target), "whole",
                    tokens=10, llm_calls=1, graph_steps=0, elapsed_seconds=1.0,
                    metadata={"harness_mode": "sandboxed", "unexamined": True},
                )
            )
            # 3. Sandboxed runs.metadata_json only (e.g. paused before ARM).
            record_run(db, "r-sb-meta", model, metadata={**base_meta, "harness_mode": "sandboxed"})
            # 4. Pipeline campaign_spend (no harness_mode) and no attempt row.
            record_run(db, "r-pipe-spend", model, metadata=base_meta)
            self.assertTrue(
                record_spend(
                    db, "r-pipe-spend", str(target), "whole",
                    tokens=10, llm_calls=1, graph_steps=1, elapsed_seconds=1.0,
                    metadata={"failed": False},
                )
            )
            # 5. Explicit pipeline runs.metadata_json only.
            record_run(db, "r-pipe-meta", model, metadata={**base_meta, "harness_mode": "pipeline"})

            sb_ov = {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"}
            good_budget = BudgetConfig(max_tokens=100_000, max_llm_calls=40, max_wall_clock_seconds=3600.0)

            async def _call(rid: str, *, sandboxed: bool, extra: Sequence[Any] = ()) -> tuple[int, mock.Mock]:
                rec_spy = mock.Mock(wraps=record_run)
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True))
                    stack.enter_context(mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])))
                    stack.enter_context(mock.patch("core.database.record_run", rec_spy))
                    stack.enter_context(mock.patch.object(mantis_main, "resolve_scan_targets", side_effect=_ReachedScan()))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                    for p in extra:
                        stack.enter_context(p)
                    rc = await mantis_main.pipeline(
                        str(target),
                        workflow_path=str(_WORKFLOW_PATH),
                        db_override=db,
                        sandbox_override="gvisor" if sandboxed else "static-only",
                        budget_config=good_budget,
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        resume_run_id=rid,
                        harness_override=sb_ov if sandboxed else None,
                    )
                    return rc, rec_spy

            for rid in ("r-sb-att", "r-sb-spend", "r-sb-meta"):
                rc, spy = await _call(rid, sandboxed=False)
                self.assertEqual(rc, mantis_main.EXIT_USAGE, rid)
                spy.assert_not_called()
                with self.assertRaises(_ReachedScan, msg=rid):
                    await _call(rid, sandboxed=True)

            for rid in ("r-pipe-spend", "r-pipe-meta"):
                rc, spy = await _call(rid, sandboxed=True)
                self.assertEqual(rc, mantis_main.EXIT_USAGE, rid)
                spy.assert_not_called()
                with self.assertRaises(_ReachedScan, msg=rid):
                    await _call(rid, sandboxed=False)

            # Fail closed on RuntimeError/sqlite3.Error from has_harness_attempts
            # and RuntimeError from get_blocking_harness_attempts.
            for patch_obj in (
                mock.patch("core.database.has_harness_attempts", side_effect=RuntimeError("bad schema")),
                mock.patch("core.database.has_harness_attempts", side_effect=sqlite3.OperationalError("locked")),
                mock.patch("core.database.get_blocking_harness_attempts", side_effect=RuntimeError("bad schema")),
            ):
                rc_err, spy_err = await _call("r-pipe-meta", sandboxed=False, extra=[patch_obj])
                self.assertEqual(rc_err, 1)
                spy_err.assert_not_called()

            # Fresh runs record harness_mode in runs.metadata_json.
            for is_sb, expected_mode in ((True, "sandboxed"), (False, "pipeline")):
                fresh_db = str(root / f"fresh_{expected_mode}.db")
                with (
                    mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True),
                    mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                    mock.patch.object(mantis_main, "resolve_scan_targets", side_effect=_ReachedScan()),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    with self.assertRaises(_ReachedScan):
                        await mantis_main.pipeline(
                            str(target),
                            workflow_path=str(_WORKFLOW_PATH),
                            db_override=fresh_db,
                            sandbox_override="gvisor" if is_sb else "static-only",
                            budget_config=good_budget,
                            auto_configure=False,
                            load_local=False,
                            assume_yes=True,
                            harness_override=sb_ov if is_sb else None,
                        )
                with sqlite3.connect(fresh_db) as conn:
                    row = conn.execute("SELECT metadata_json FROM runs LIMIT 1").fetchone()
                self.assertEqual(json.loads(row[0])["harness_mode"], expected_mode)

    async def test_pipeline_resume_spend_report_validation_boundary(self) -> None:
        from core.cost import record_spend
        from core.paths import validate_data_path

        class _ReachedScan(RuntimeError):
            pass

        with (
            tempfile.TemporaryDirectory() as td,
            tempfile.TemporaryDirectory() as outside_td,
            _clean_env(),
        ):
            root = Path(os.path.realpath(td))
            outside = Path(os.path.realpath(outside_td))
            target = root / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            db_dir = root / "db_dir"
            db_dir.mkdir()
            db = str(db_dir / "knowledge.db")
            init_db(db)
            base_meta = {"target_root": str(target), "target": str(target)}
            model = "vertex_ai/gemini-4-hydrogen"

            # Pure-pipeline runs (legacy no harness_mode, explicit pipeline, and
            # one with a pending marker under db_path.parent).
            record_run(db, "r-legacy", model, metadata=base_meta)
            record_run(db, "r-pipe", model, metadata={**base_meta, "harness_mode": "pipeline"})
            record_run(db, "r-db-pending", model, metadata={**base_meta, "harness_mode": "pipeline"})
            db_pending = db_dir / "harness" / "r-db-pending-0123456789abcdef"
            db_pending.mkdir(parents=True)
            (db_pending / "pending").write_text("{}", encoding="utf-8")

            # Runs with prior sandboxed state.
            record_run(db, "r-sb-blocked", model, metadata=base_meta)
            mark_harness_attempt_incomplete(db, "r-sb-blocked", "0123456789abcdef", reason="crash")
            record_run(db, "r-sb-ack", model, metadata=base_meta)
            mark_harness_attempt_pending(db, "r-sb-ack", "0123456789abcdef")
            self.assertTrue(mark_harness_attempt_acknowledged(db, "r-sb-ack", "0123456789abcdef"))
            record_run(db, "r-sb-meta", model, metadata={**base_meta, "harness_mode": "sandboxed"})
            record_run(db, "r-sb-spend", model, metadata=base_meta)
            self.assertTrue(
                record_spend(
                    db, "r-sb-spend", str(target), "whole",
                    tokens=10, llm_calls=1, graph_steps=0, elapsed_seconds=1.0,
                    metadata={"harness_mode": "sandboxed", "unexamined": True},
                )
            )

            (root / "sub").mkdir()
            (root / "out").mkdir()
            dotdot_sr = str(root / "sub" / ".." / "out" / "spend.json")
            link_dir = root / "sub" / "escape"
            os.symlink(str(outside), str(link_dir))
            symlink_sr = str(link_dir / "spend.json")
            # Place a marker behind the escaping symlink to confirm pure-pipeline
            # resume does not traverse into the symlink target.
            esc_marker = outside / "harness" / "r-pipe-0123456789abcdef"
            esc_marker.mkdir(parents=True)
            (esc_marker / "pending").write_text("{}", encoding="utf-8")

            for bad_sr in (dotdot_sr, symlink_sr):
                validated, err = validate_data_path(bad_sr)
                self.assertIsNone(validated, bad_sr)
                self.assertTrue(err, bad_sr)

            sb_ov = {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"}
            good_budget = BudgetConfig(
                max_tokens=100_000, max_llm_calls=40, max_wall_clock_seconds=3600.0
            )

            async def _run(
                rid: str,
                sr_path: str,
                *,
                sandboxed: bool = False,
                extra: Sequence[Any] = (),
            ) -> tuple[Optional[int], mock.Mock, Any]:
                # Stub record_run so repeated passes keep r-legacy's metadata
                # free of harness_mode.
                rec_spy = mock.Mock()
                with contextlib.ExitStack() as stack:
                    stack.enter_context(
                        mock.patch.dict(
                            mantis_main._SPEND_REPORT,
                            {"controller": None, "path": sr_path},
                            clear=True,
                        )
                    )
                    stack.enter_context(
                        mock.patch(
                            "scripts.configure.run_preflight_checks_async",
                            return_value=(True, []),
                        )
                    )
                    stack.enter_context(mock.patch("core.database.record_run", rec_spy))
                    stack.enter_context(
                        mock.patch.object(
                            mantis_main,
                            "resolve_scan_targets",
                            side_effect=_ReachedScan(),
                        )
                    )
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
                    for p in extra:
                        stack.enter_context(p)
                    try:
                        rc: Optional[int] = await mantis_main.pipeline(
                            str(target),
                            workflow_path=str(_WORKFLOW_PATH),
                            db_override=db,
                            sandbox_override="gvisor" if sandboxed else "static-only",
                            budget_config=good_budget,
                            auto_configure=False,
                            load_local=False,
                            assume_yes=True,
                            resume_run_id=rid,
                            harness_override=sb_ov if sandboxed else None,
                        )
                    except _ReachedScan:
                        rc = None
                    return rc, rec_spy, mantis_main._SPEND_REPORT["controller"]

            for bad_sr in (dotdot_sr, symlink_sr):
                # Pure-pipeline runs are allowed and only db_path.parent is scanned.
                for rid in ("r-legacy", "r-pipe"):
                    with self.subTest(case="allow", rid=rid, sr=bad_sr):
                        find_spy = mock.Mock(wraps=harness_runner.find_pending_markers)
                        sr_state: dict[str, Any] = {"controller": None, "path": bad_sr}
                        with mock.patch.object(
                            harness_runner, "find_pending_markers", find_spy
                        ):
                            self.assertIsNone(
                                harness_cli.check_resume_harness_state(
                                    db_path=db,
                                    resume_run_id=rid,
                                    is_sandboxed=False,
                                    budget_config=good_budget,
                                    spend_report=sr_state,
                                )
                            )
                        self.assertIsNone(sr_state["controller"])
                        self.assertEqual(
                            [c.args[0] for c in find_spy.call_args_list], [db_dir]
                        )
                        rc_ok, spy_ok, ctrl_ok = await _run(rid, bad_sr, sandboxed=False)
                        self.assertIsNone(rc_ok)
                        spy_ok.assert_called_once()
                        if ctrl_ok is not None:
                            self.assertNotEqual(ctrl_ok.pause_trigger, "ledger_incomplete")

                # db_path.parent is still inspected unconditionally.
                with self.subTest(case="db_parent_pending", sr=bad_sr):
                    rc, spy, ctrl = await _run("r-db-pending", bad_sr, sandboxed=False)
                    self.assertEqual(rc, 1)
                    spy.assert_not_called()
                    self.assertEqual(ctrl.pause_trigger, "ledger_incomplete")
                    self.assertEqual(ctrl.observations["ledger_incomplete"], 1)

                # Sandboxed mode stays strictly fail-closed even on a clean run.
                with self.subTest(case="sandboxed_clean", sr=bad_sr):
                    rc, spy, ctrl = await _run("r-legacy", bad_sr, sandboxed=True)
                    self.assertEqual(rc, 1)
                    spy.assert_not_called()
                    self.assertEqual(ctrl.pause_trigger, "ledger_incomplete")
                    self.assertEqual(ctrl.observations["ledger_incomplete"], 1)

                # Any prior harness_attempts row or sandboxed metadata stays strict.
                for rid in ("r-sb-blocked", "r-sb-ack", "r-sb-meta", "r-sb-spend"):
                    with self.subTest(case="prior_sandboxed", rid=rid, sr=bad_sr):
                        rc, spy, ctrl = await _run(rid, bad_sr, sandboxed=False)
                        self.assertEqual(rc, 1)
                        spy.assert_not_called()
                        self.assertEqual(ctrl.pause_trigger, "ledger_incomplete")
                        self.assertEqual(ctrl.observations["ledger_incomplete"], 1)

                # DB inspection errors stay strictly fail-closed.
                for label, patch_obj in (
                    (
                        "sqlite",
                        mock.patch(
                            "core.database.has_harness_attempts",
                            side_effect=sqlite3.OperationalError("locked"),
                        ),
                    ),
                    (
                        "runtime",
                        mock.patch(
                            "core.database.has_harness_attempts",
                            side_effect=RuntimeError("bad schema"),
                        ),
                    ),
                    (
                        "perm",
                        mock.patch(
                            "core.database.has_harness_attempts",
                            side_effect=PermissionError("bad db path"),
                        ),
                    ),
                    (
                        "meta_sqlite",
                        mock.patch.object(
                            harness_cli,
                            "_read_prior_harness_mode",
                            side_effect=sqlite3.OperationalError("corrupt"),
                        ),
                    ),
                ):
                    with self.subTest(case=f"db_err_{label}", sr=bad_sr):
                        rc, spy, ctrl = await _run(
                            "r-pipe", bad_sr, sandboxed=False, extra=[patch_obj]
                        )
                        self.assertEqual(rc, 1)
                        spy.assert_not_called()
                        self.assertEqual(ctrl.pause_trigger, "ledger_incomplete")
                        self.assertEqual(ctrl.observations["ledger_incomplete"], 1)

            # Direct _db failure during metadata read and empty db_path/run_id fail closed.
            sr_db_err: dict[str, Any] = {"controller": None, "path": dotdot_sr}
            with (
                mock.patch("core.database.has_harness_attempts", return_value=False),
                mock.patch(
                    "core.database._db",
                    side_effect=sqlite3.OperationalError("cannot open"),
                ),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(
                    harness_cli.check_resume_harness_state(
                        db_path=db,
                        resume_run_id="r-pipe",
                        is_sandboxed=False,
                        budget_config=good_budget,
                        spend_report=sr_db_err,
                    ),
                    1,
                )
            self.assertEqual(sr_db_err["controller"].pause_trigger, "ledger_incomplete")

            for empty_db, empty_rid in (("", "r-pipe"), (db, "")):
                sr_empty: dict[str, Any] = {"controller": None, "path": dotdot_sr}
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(
                        harness_cli.check_resume_harness_state(
                            db_path=empty_db,
                            resume_run_id=empty_rid,
                            is_sandboxed=False,
                            budget_config=good_budget,
                            spend_report=sr_empty,
                        ),
                        1,
                    )
                self.assertEqual(
                    sr_empty["controller"].pause_trigger, "ledger_incomplete"
                )

            # A valid --spend-report path in pipeline mode is still inspected.
            valid_sr = str(root / "out" / "spend.json")
            find_valid = mock.Mock(wraps=harness_runner.find_pending_markers)
            with mock.patch.object(harness_runner, "find_pending_markers", find_valid):
                self.assertIsNone(
                    harness_cli.check_resume_harness_state(
                        db_path=db,
                        resume_run_id="r-pipe",
                        is_sandboxed=False,
                        budget_config=good_budget,
                        spend_report={"controller": None, "path": valid_sr},
                    )
                )
            self.assertEqual(
                [c.args[0] for c in find_valid.call_args_list],
                [db_dir, root / "out"],
            )

    async def test_pipeline_cancel_pending_clear_and_tail_reviewer_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td, _clean_env(GEMINI_API_KEY=_FAKE_KEY):
            root = Path(os.path.realpath(td))
            target = root / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            db = str(root / "knowledge.db")
            good_budget = BudgetConfig(max_tokens=100_000, max_llm_calls=40, max_wall_clock_seconds=3600.0)
            ov_replay = {"mode": "sandboxed", "image": "mantis-agy:local", "verify": "replay"}
            aid = "0123456789abcdef"

            # Direct pipeline() cancellation without --spend-report (incl. "   ")
            # clears pending once; with --spend-report, defers until write_spend_report.
            for idx, sr_val in enumerate(("", "   ", str(root / "cancel_spend.json"))):
                pending = root / f"pending_c_{idx}"

                async def _cancel_runner(_p: Path = pending, **kwargs: Any) -> Any:
                    _p.write_text("{}", encoding="utf-8")
                    mark_harness_attempt_pending(kwargs["db_path"], kwargs["run_id"], aid)
                    kwargs["on_pending_ready"](aid, _p)
                    raise asyncio.CancelledError()

                ack_spy = mock.Mock(wraps=mark_harness_attempt_acknowledged)
                with (
                    mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": sr_val}, clear=True),
                    mock.patch("core.harness_runner.run_sandboxed_harness", side_effect=_cancel_runner),
                    mock.patch("core.database.mark_harness_attempt_acknowledged", ack_spy),
                    mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    with self.assertRaises(asyncio.CancelledError):
                        await mantis_main.pipeline(
                            str(target),
                            workflow_path=str(_WORKFLOW_PATH),
                            db_override=db,
                            sandbox_override="gvisor",
                            scan_mode_override="whole",
                            budget_config=good_budget,
                            auto_configure=False,
                            load_local=False,
                            assume_yes=True,
                            harness_override=ov_replay,
                        )
                    if not sr_val.strip():
                        self.assertFalse(pending.exists())
                        self.assertEqual(ack_spy.call_count, 1)
                        self.assertTrue(
                            mantis_main.finalize_pending_attempt(
                                spend_report_path=sr_val, spend_written=False
                            )
                        )
                        self.assertEqual(ack_spy.call_count, 1)
                    else:
                        self.assertTrue(pending.is_file())
                        self.assertEqual(ack_spy.call_count, 0)
                        self.assertTrue(mantis_main.write_spend_report(sr_val, 143))
                        self.assertTrue(
                            mantis_main.finalize_pending_attempt(
                                spend_report_path=sr_val, spend_written=True
                            )
                        )
                        self.assertFalse(pending.exists())
                        self.assertEqual(ack_spy.call_count, 1)

            # _run_sandboxed_tail catches reviewer_verdict_fallbacks leaving
            # reported findings unreviewed (both retryable and terminal cap).
            for prior_n, expect_terminal in ((0, False), (1, True)):
                caught: list[harness_runner.TailReviewerFallbackError] = []

                async def _fake_exec_sub(*_a: Any, **_kw: Any) -> bool:
                    ctx = mantis_main.current_run_context.get()
                    ctx.reviewer_verdict_fallbacks = 1
                    return False

                async def _invoke_tail(**kwargs: Any) -> harness_runner.SandboxedRunResult:
                    write_findings(
                        kwargs["db_path"],
                        str(target / "app.py"),
                        [{
                            "title": "Unreviewed SQLi",
                            "severity": "HIGH",
                            "filepath": "app.py",
                            "line_numbers": [1],
                            "status": "reported",
                        }],
                        run_id=kwargs["run_id"],
                        status="reported",
                    )
                    try:
                        await kwargs["run_tail"](None, 9999.0)
                    except harness_runner.TailReviewerFallbackError as exc:
                        caught.append(exc)
                    return harness_runner.SandboxedRunResult(
                        exit_code=1 if caught else 0,
                        attempt_id=aid,
                        attempt_dir=None,
                        harness_dir_rel="",
                        harness_fingerprint="f" * 16,
                        pause_trigger="",
                        tripwire_killed=False,
                        ledger_incomplete=False,
                        tool_calls=0,
                        pending_ready_to_clear=False,
                        pending_path=None,
                    )

                with (
                    mock.patch.dict(mantis_main._SPEND_REPORT, {"controller": None, "path": ""}, clear=True),
                    mock.patch("core.harness_runner.run_sandboxed_harness", side_effect=_invoke_tail),
                    mock.patch.object(mantis_main, "execute_sub_task", side_effect=_fake_exec_sub),
                    mock.patch.object(mantis_main, "check_sandboxed_llm_preflight", return_value=(True, [])),
                    mock.patch.object(mantis_main, "_max_reviewer_fallback_attempts", return_value=2),
                    mock.patch("core.cost.fallback_attempt_count", return_value=prior_n),
                    mock.patch("scripts.configure.run_preflight_checks_async", return_value=(True, [])),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    rc_fb = await mantis_main.pipeline(
                        str(target),
                        workflow_path=str(_WORKFLOW_PATH),
                        db_override=db,
                        sandbox_override="gvisor",
                        scan_mode_override="whole",
                        budget_config=good_budget,
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        harness_override={
                            "mode": "sandboxed",
                            "image": "mantis-agy:local",
                            "verify": "replay+judge",
                        },
                    )
                self.assertEqual(rc_fb, 1)
                self.assertEqual(len(caught), 1)
                self.assertTrue(caught[0].metadata["reviewer_fallback"])
                self.assertEqual(caught[0].metadata["fallback_attempts"], prior_n + 1)
                self.assertEqual(caught[0].metadata["unreviewed_count"], 1)
                self.assertEqual(
                    bool(caught[0].metadata.get("terminal_reviewer_fallback")),
                    expect_terminal,
                )

    def test_launch_early_sandboxed_gate_objective_overlay_and_preflight(self) -> None:
        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            base_raw = json.loads(_WORKFLOW_PATH.read_text(encoding="utf-8"))

            # Workflow-only sandboxed config.
            wf_sb = root / "sb.json"
            sb_raw = json.loads(json.dumps(base_raw))
            sb_raw["config"]["sandbox"] = {"type": "gvisor", "options": {}}
            sb_raw["config"]["harness"] = {
                "mode": "sandboxed",
                "image": "mantis-agy:local",
                "verify": "replay",
            }
            wf_sb.write_text(json.dumps(sb_raw), encoding="utf-8")

            # Top-level "harness" in workflow.local.json (omitted by configure.load_workflow_dict).
            ov_dir = root / "ov"
            ov_dir.mkdir()
            wf_ov = ov_dir / "workflow.json"
            wf_ov.write_text(json.dumps(base_raw), encoding="utf-8")
            (ov_dir / "workflow.local.json").write_text(
                json.dumps({
                    "harness": {
                        "mode": "sandboxed",
                        "image": "mantis-agy:local",
                        "verify": "replay",
                    }
                }),
                encoding="utf-8",
            )

            # --objective rejected before survey, synthesis, recipe writes, or probes
            # for CLI-only, workflow-only, and top-level local overlay selection.
            for label, kw in (
                ("cli", {
                    "workflow_path": str(_WORKFLOW_PATH),
                    "harness_mode": "sandboxed",
                    "harness_image": "mantis-agy:local",
                    "harness_verify": "replay",
                    "sandbox": "gvisor",
                    "max_time": "1h",
                    "synthesize_llm": True,
                }),
                ("workflow", {
                    "workflow_path": str(wf_sb),
                    "max_time": "1h",
                    "synthesize_llm": False,
                }),
                ("overlay", {
                    "workflow_path": str(wf_ov),
                    "sandbox": "gvisor",
                    "max_time": "1h",
                    "synthesize_llm": False,
                }),
            ):
                with self.subTest(objective_case=label):
                    with (
                        mock.patch("core.surveyor.survey", side_effect=AssertionError("must not survey")) as m_surv,
                        mock.patch.object(launch, "ResearchGraphSynthesizer", side_effect=AssertionError("must not synthesize")) as m_syn,
                        mock.patch.object(launch, "ensure_configured", side_effect=AssertionError("must not auto-config")),
                        mock.patch("scripts.configure._probe_llm_reachability", side_effect=AssertionError("must not probe")),
                        contextlib.redirect_stdout(io.StringIO()),
                        contextlib.redirect_stderr(io.StringIO()),
                    ):
                        rc = launch.run_launch(target=str(repo), objective="audit auth", **kw)
                    self.assertEqual(rc, launch.EXIT_USAGE)
                    m_surv.assert_not_called()
                    m_syn.assert_not_called()

            # --preflight-only rejects invalid isolation, paid probes, and --interactive.
            for label, kw, env_ov in (
                ("static-sb", {"sandbox": "static-only"}, {}),
                ("downgrade", {"sandbox": "gvisor"}, {"MANTIS_ALLOW_SANDBOX_DOWNGRADE": "1"}),
                ("probe-flag", {"sandbox": "gvisor", "probe_llm": True}, {}),
                ("probe-env", {"sandbox": "gvisor"}, {"MANTIS_PROBE_LLM": "1"}),
                ("interactive", {"sandbox": "gvisor", "interactive": True}, {}),
                ("no-budget", {"sandbox": "gvisor", "no_budget": True}, {}),
                ("parallel", {"sandbox": "gvisor", "parallel": 2}, {}),
                ("passes", {"sandbox": "gvisor", "passes": 2}, {}),
                ("wall-cap", {"sandbox": "gvisor", "max_time": "12h"}, {}),
            ):
                with self.subTest(preflight_bad=label):
                    with (
                        mock.patch.dict(os.environ, env_ov),
                        mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                        mock.patch.object(launch, "ensure_configured", side_effect=AssertionError("must not auto-config")),
                        mock.patch("scripts.configure._probe_llm_reachability", side_effect=AssertionError("must not probe")),
                        contextlib.redirect_stdout(io.StringIO()),
                        contextlib.redirect_stderr(io.StringIO()),
                    ):
                        rc = launch.run_launch(
                            target=str(repo),
                            workflow_path=str(wf_ov),
                            preflight_only=True,
                            auto_configure=True,
                            **({"max_time": "1h"} | kw),
                        )
                    self.assertEqual(rc, launch.EXIT_USAGE)

            # Top-level local overlay is honored in --dry-run (and skipped under
            # MANTIS_IGNORE_LOCAL_CONFIG=1).
            dry_out = io.StringIO()
            with (
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                mock.patch.object(launch, "ensure_configured", side_effect=AssertionError("must not auto-config")),
                contextlib.redirect_stdout(dry_out),
            ):
                rc_dry = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(wf_ov),
                    sandbox="gvisor",
                    max_time="1h",
                    auto_configure=True,
                    dry_run=True,
                )
            self.assertEqual(rc_dry, 0)
            self.assertIn("Harness:       sandboxed", dry_out.getvalue())

            with (
                mock.patch.dict(os.environ, {"MANTIS_IGNORE_LOCAL_CONFIG": "1"}),
                mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                rc_ign = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(wf_ov),
                    sandbox="static-only",
                    auto_configure=False,
                    preflight_only=True,
                )
            self.assertEqual(rc_ign, 0)

            # Vertex Express without project/ADC passes offline preflight in replay
            # mode (real run_preflight_checks, only sandbox probe mocked).
            with (
                _clean_env(VERTEXAI_PROJECT="", GOOGLE_CLOUD_PROJECT="", VERTEXAI_API_KEY=_FAKE_KEY),
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                mock.patch("google.auth.default", side_effect=AssertionError("must not call ADC")) as m_adc,
                mock.patch.object(launch, "ensure_configured", side_effect=AssertionError("must not auto-config")),
                mock.patch("scripts.configure._probe_llm_reachability", side_effect=AssertionError("must not probe")),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_exp = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(wf_sb),
                    max_time="1h",
                    auto_configure=True,
                    preflight_only=True,
                )
            self.assertEqual(rc_exp, 0)
            m_adc.assert_not_called()

            # replay+judge with Express guest + Gemini API tail stages passes without
            # ADC/project; un-overridden Vertex tail fails tail-stage validation.
            with (
                _clean_env(
                    VERTEXAI_PROJECT="",
                    GOOGLE_CLOUD_PROJECT="",
                    VERTEXAI_API_KEY=_FAKE_KEY,
                    GEMINI_API_KEY=_FAKE_KEY,
                ),
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                mock.patch("google.auth.default", side_effect=AssertionError("must not call ADC")) as m_adc2,
                mock.patch.object(launch, "ensure_configured", side_effect=AssertionError("must not auto-config")),
                mock.patch("scripts.configure._probe_llm_reachability", side_effect=AssertionError("must not probe")),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_tail_ok = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(wf_sb),
                    harness_verify="replay+judge",
                    stage_model_overrides={
                        "reviewer": "gemini/gemini-4-hydrogen",
                        "critic": "gemini/gemini-4-hydrogen",
                        "calibrator": "gemini/gemini-4-hydrogen",
                    },
                    max_time="1h",
                    auto_configure=True,
                    preflight_only=True,
                )
            self.assertEqual(rc_tail_ok, 0)
            m_adc2.assert_not_called()

            tail_err = io.StringIO()
            with (
                _clean_env(VERTEXAI_PROJECT="", GOOGLE_CLOUD_PROJECT="", VERTEXAI_API_KEY=_FAKE_KEY),
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                mock.patch("google.auth.default", side_effect=RuntimeError("no ADC")),
                mock.patch.object(launch, "ensure_configured", side_effect=AssertionError("must not auto-config")),
                mock.patch("scripts.configure._probe_llm_reachability", side_effect=AssertionError("must not probe")),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(tail_err),
            ):
                rc_tail_bad = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(wf_sb),
                    harness_verify="replay+judge",
                    max_time="1h",
                    auto_configure=True,
                    preflight_only=True,
                )
            self.assertEqual(rc_tail_bad, 1)
            self.assertIn("Sandboxed guest routes validated offline", tail_err.getvalue())
            self.assertIn("Host tail stage", tail_err.getvalue())

            # Direct main.pipeline() also skips ensure_configured_async and rejects
            # objective (with top-level local overlay) and MANTIS_PROBE_LLM=1.
            with (
                mock.patch("scripts.configure.ensure_configured_async", side_effect=AssertionError("must not auto-config")) as m_eca,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_p_obj = asyncio.run(
                    mantis_main.pipeline(
                        str(repo),
                        workflow_path=str(wf_ov),
                        objective="audit auth",
                        auto_configure=True,
                        load_local=True,
                    )
                )
                with mock.patch.dict(os.environ, {"MANTIS_PROBE_LLM": "1"}):
                    rc_p_probe = asyncio.run(
                        mantis_main.pipeline(
                            str(repo),
                            workflow_path=str(wf_ov),
                            auto_configure=True,
                            load_local=True,
                        )
                    )
            self.assertEqual(rc_p_obj, mantis_main.EXIT_USAGE)
            self.assertEqual(rc_p_probe, mantis_main.EXIT_USAGE)
            m_eca.assert_not_called()

    def test_recipe_overlay_conflict_expected_mode_and_r2_preflight_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            base_raw = json.loads(_WORKFLOW_PATH.read_text(encoding="utf-8"))

            sb_raw = json.loads(json.dumps(base_raw))
            sb_raw["config"]["sandbox"] = {"type": "gvisor", "options": {}}
            sb_raw["config"]["harness"] = {
                "mode": "sandboxed",
                "image": "mantis-agy:local",
                "verify": "replay",
            }
            wf_sb = root / "sb.json"
            wf_sb.write_text(json.dumps(sb_raw), encoding="utf-8")

            # Saved pipeline recipe + local-only sandboxed overlay.
            r1_dir = root / "workflows" / "recipes" / "r1"
            r1_dir.mkdir(parents=True)
            wf_r1 = r1_dir / "workflow.json"
            wf_r1.write_text(json.dumps(base_raw), encoding="utf-8")
            (r1_dir / "workflow.local.json").write_text(
                json.dumps({
                    "harness": {
                        "mode": "sandboxed",
                        "image": "mantis-agy:local",
                        "verify": "replay",
                    }
                }),
                encoding="utf-8",
            )

            # Inverse: saved sandboxed recipe + local-only pipeline overlay.
            r2_dir = root / "workflows" / "recipes" / "r2"
            r2_dir.mkdir(parents=True)
            wf_r2 = r2_dir / "workflow.json"
            wf_r2.write_text(json.dumps(sb_raw), encoding="utf-8")
            (r2_dir / "workflow.local.json").write_text(
                json.dumps({"harness": {"mode": "pipeline"}}),
                encoding="utf-8",
            )

            captured: dict[str, Any] = {}

            async def _fake_pipeline(**kw: Any) -> int:
                captured.clear()
                captured.update(kw)
                return 0

            with (
                mock.patch("scripts.configure._check_sandbox_preflight", new=mock.AsyncMock(return_value=(True, "ok"))),
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                mock.patch.object(launch, "ensure_configured", side_effect=AssertionError("must not auto-config")),
                mock.patch.object(launch, "pipeline", side_effect=_fake_pipeline),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                # Both conflict directions rejected without explicit --harness-mode.
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_r1),
                        sandbox="gvisor",
                        max_time="1h",
                        auto_configure=False,
                        preflight_only=True,
                    ),
                    launch.EXIT_USAGE,
                )
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_r1),
                        sandbox="gvisor",
                        max_time="1h",
                        auto_configure=False,
                        dry_run=True,
                    ),
                    launch.EXIT_USAGE,
                )
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_r2),
                        max_time="1h",
                        auto_configure=False,
                        preflight_only=True,
                    ),
                    launch.EXIT_USAGE,
                )

                # Explicit CLI selection resolves conflict while keeping load_local=False.
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_r1),
                        harness_mode="pipeline",
                        auto_configure=False,
                    ),
                    0,
                )
                self.assertEqual(captured["expected_harness_mode"], "pipeline")
                self.assertFalse(captured["load_local"])

                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_r1),
                        harness_mode="sandboxed",
                        harness_image="mantis-agy:local",
                        harness_verify="replay",
                        sandbox="gvisor",
                        max_time="1h",
                        auto_configure=False,
                    ),
                    0,
                )
                self.assertEqual(captured["expected_harness_mode"], "sandboxed")
                self.assertFalse(captured["load_local"])

                # Image supplied only by the ignored recipe overlay is not accepted.
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_r1),
                        harness_mode="sandboxed",
                        sandbox="gvisor",
                        max_time="1h",
                        auto_configure=False,
                        preflight_only=True,
                    ),
                    launch.EXIT_USAGE,
                )

                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_r2),
                        harness_mode="sandboxed",
                        max_time="1h",
                        auto_configure=False,
                    ),
                    0,
                )
                self.assertEqual(captured["expected_harness_mode"], "sandboxed")
                self.assertFalse(captured["load_local"])

            # Direct main.pipeline() rejects recipe overlay conflict and
            # expected_harness_mode mismatch before ensure_configured_async.
            with (
                mock.patch("scripts.configure.ensure_configured_async", side_effect=AssertionError("must not auto-config")) as m_eca,
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(
                    asyncio.run(
                        mantis_main.pipeline(
                            str(repo),
                            workflow_path=str(wf_r1),
                            auto_configure=True,
                            load_local=True,
                        )
                    ),
                    mantis_main.EXIT_USAGE,
                )
                self.assertEqual(
                    asyncio.run(
                        mantis_main.pipeline(
                            str(repo),
                            workflow_path=str(_WORKFLOW_PATH),
                            auto_configure=True,
                            load_local=False,
                            expected_harness_mode="sandboxed",
                        )
                    ),
                    mantis_main.EXIT_USAGE,
                )
                self.assertEqual(
                    asyncio.run(
                        mantis_main.pipeline(
                            str(repo),
                            workflow_path=str(wf_sb),
                            auto_configure=True,
                            load_local=False,
                            expected_harness_mode="pipeline",
                        )
                    ),
                    mantis_main.EXIT_USAGE,
                )
                m_eca.assert_not_called()

            # Conflicting MANTIS_MODEL + --stage-model validates the resolved tail
            # stage authoritatively without mutating os.environ.
            with (
                _clean_env(
                    MANTIS_MODEL="vertex_ai/gemini-4-hydrogen",
                    VERTEXAI_PROJECT="",
                    GOOGLE_CLOUD_PROJECT="",
                    VERTEXAI_API_KEY=_FAKE_KEY,
                    GEMINI_API_KEY=_FAKE_KEY,
                ),
                mock.patch("scripts.configure._check_sandbox_preflight", new=mock.AsyncMock(return_value=(True, "ok"))),
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                mock.patch("google.auth.default", side_effect=AssertionError("must not call ADC")) as m_adc,
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_mm_ok = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(wf_sb),
                    harness_verify="replay+judge",
                    stage_model_overrides={
                        "reviewer": "gemini/gemini-4-hydrogen",
                        "critic": "gemini/gemini-4-hydrogen",
                        "calibrator": "gemini/gemini-4-hydrogen",
                    },
                    max_time="1h",
                    auto_configure=False,
                    preflight_only=True,
                )
                self.assertEqual(os.environ["MANTIS_MODEL"], "vertex_ai/gemini-4-hydrogen")
            self.assertEqual(rc_mm_ok, 0)
            m_adc.assert_not_called()

            mm_err = io.StringIO()
            with (
                _clean_env(
                    MANTIS_MODEL="gemini/gemini-4-hydrogen",
                    GEMINI_API_KEY=_FAKE_KEY,
                    ANTHROPIC_API_KEY="",
                ),
                mock.patch("scripts.configure._check_sandbox_preflight", new=mock.AsyncMock(return_value=(True, "ok"))),
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(mm_err),
            ):
                rc_mm_bad = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(wf_sb),
                    harness_verify="replay+judge",
                    stage_model_overrides={"reviewer": "anthropic/claude-opus-5-5"},
                    max_time="1h",
                    auto_configure=False,
                    preflight_only=True,
                )
                self.assertEqual(os.environ["MANTIS_MODEL"], "gemini/gemini-4-hydrogen")
            self.assertEqual(rc_mm_bad, 1)
            self.assertIn("Host tail stage 'reviewer'", mm_err.getvalue())
            self.assertIn("ANTHROPIC_API_KEY", mm_err.getvalue())

            # Explicitly unsupported scan_mode rejected in early preflight; auto deferred.
            with (
                mock.patch("scripts.configure._check_sandbox_preflight", new=mock.AsyncMock(return_value=(True, "ok"))),
                mock.patch.object(harness_runner, "GvisorHarnessSandbox", _FakeSandbox),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                for bad_mode in ("file-by-file", "changed", "uncovered", "cross-functional"):
                    self.assertEqual(
                        launch.run_launch(
                            target=str(repo),
                            workflow_path=str(wf_sb),
                            scan_mode=bad_mode,
                            max_time="1h",
                            auto_configure=False,
                            preflight_only=True,
                        ),
                        launch.EXIT_USAGE,
                        bad_mode,
                    )
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_sb),
                        scan_mode="auto",
                        max_time="1h",
                        auto_configure=False,
                        preflight_only=True,
                    ),
                    0,
                )

                # Malformed workflow budget returns EXIT_USAGE cleanly.
                wf_bad_budget = root / "bad_budget.json"
                bad_b = json.loads(json.dumps(sb_raw))
                bad_b["budget"] = {"max_tokens": "not-a-number"}
                wf_bad_budget.write_text(json.dumps(bad_b), encoding="utf-8")
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_bad_budget),
                        max_time="1h",
                        auto_configure=False,
                        preflight_only=True,
                    ),
                    launch.EXIT_USAGE,
                )

            # Dangling workflow.local.json symlink fails closed with ConfigValidationError / EXIT_USAGE.
            d_dir = root / "dangling"
            d_dir.mkdir()
            wf_d = d_dir / "workflow.json"
            wf_d.write_text(json.dumps(base_raw), encoding="utf-8")
            os.symlink(d_dir / "missing.json", d_dir / "workflow.local.json")
            with self.assertRaises(ConfigValidationError):
                graph_loader.load_raw_workflow_with_overlay(str(wf_d), load_local=True)
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_d),
                        auto_configure=False,
                        preflight_only=True,
                    ),
                    launch.EXIT_USAGE,
                )

            # Non-preflight_only sandboxed preflight failure omits configure.py hint.
            fail_err = io.StringIO()
            with (
                mock.patch.object(
                    harness_runner,
                    "GvisorHarnessSandbox",
                    side_effect=HarnessSandboxError("no runsc"),
                ),
                mock.patch(
                    "scripts.configure._check_sandbox_preflight",
                    side_effect=AssertionError("must not call legacy sandbox preflight"),
                ),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(fail_err),
            ):
                rc_fail = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(wf_sb),
                    max_time="1h",
                    auto_configure=False,
                )
            self.assertEqual(rc_fail, 1)
            self.assertNotIn("configure.py", fail_err.getvalue())

            # Sandboxed --preflight-only and --dry-run pass resolved top-level
            # container_tool, runtime, and harness.image to GvisorHarnessSandbox.preflight(),
            # reject disallowed runtime="runc" and preflight errors, and re-check
            # sandbox.type == "gvisor" after sandbox_profiles merge.
            wf_pod = root / "pod.json"
            pod_raw = json.loads(json.dumps(sb_raw))
            pod_raw["config"]["sandbox"] = {
                "type": "gvisor",
                "container_tool": "podman",
                "runtime": "runsc-kvm",
                "options": {},
            }
            wf_pod.write_text(json.dumps(pod_raw), encoding="utf-8")
            seen_sb_kwargs: list[dict[str, Any]] = []

            def _record_sb(**kw: Any) -> _FakeSandbox:
                seen_sb_kwargs.append(dict(kw))
                return _FakeSandbox(**kw)

            for mode_kw in ({"preflight_only": True}, {"dry_run": True}):
                with (
                    mock.patch.object(harness_runner, "GvisorHarnessSandbox", side_effect=_record_sb),
                    mock.patch(
                        "scripts.configure._check_sandbox_preflight",
                        side_effect=AssertionError("must not call legacy sandbox preflight"),
                    ),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    self.assertEqual(
                        launch.run_launch(
                            target=str(repo),
                            workflow_path=str(wf_pod),
                            max_time="1h",
                            auto_configure=False,
                            **mode_kw,
                        ),
                        0,
                    )
            self.assertEqual(len(seen_sb_kwargs), 2)
            for kw in seen_sb_kwargs:
                self.assertEqual(kw["container_tool"], "podman")
                self.assertEqual(kw["runtime"], "runsc-kvm")
                self.assertEqual(kw["image"], "mantis-agy:local")

            wf_runc = root / "runc.json"
            runc_raw = json.loads(json.dumps(sb_raw))
            runc_raw["config"]["sandbox"] = {"type": "gvisor", "runtime": "runc", "options": {}}
            wf_runc.write_text(json.dumps(runc_raw), encoding="utf-8")
            with (
                mock.patch.object(
                    harness_runner,
                    "GvisorHarnessSandbox",
                    side_effect=AssertionError("must reject runc before construct"),
                ),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_runc),
                        max_time="1h",
                        auto_configure=False,
                        preflight_only=True,
                    ),
                    1,
                )

            wf_prof = root / "prof.json"
            prof_raw = json.loads(json.dumps(base_raw))
            prof_raw["config"]["sandbox"] = {"type": "static-only", "options": {}}
            prof_raw["config"]["sandbox_profiles"] = {"gvisor": {"type": "static-only"}}
            prof_raw["config"]["harness"] = {
                "mode": "sandboxed",
                "image": "mantis-agy:local",
                "verify": "replay",
            }
            wf_prof.write_text(json.dumps(prof_raw), encoding="utf-8")
            with (
                mock.patch.object(
                    harness_runner,
                    "GvisorHarnessSandbox",
                    side_effect=AssertionError("must reject profile downgrade"),
                ),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                self.assertEqual(
                    launch.run_launch(
                        target=str(repo),
                        workflow_path=str(wf_prof),
                        sandbox="gvisor",
                        max_time="1h",
                        auto_configure=False,
                        preflight_only=True,
                    ),
                    launch.EXIT_USAGE,
                )

    def test_pr_scan_and_mcp_server_reject_sandboxed_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td, _clean_env():
            root = Path(os.path.realpath(td))
            fake_ref = root / "ref"
            fake_ref.mkdir()
            (fake_ref / "workflow.json").write_text(
                json.dumps({"config": {"harness": {"mode": "sandboxed", "image": "x:1"}}}),
                encoding="utf-8",
            )
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            state = mcp_server.MantisState(str(repo), home=str(root / "home"))

            with (
                mock.patch.object(pr_scan, "_REF_ROOT", fake_ref),
                mock.patch.object(
                    pr_scan.subprocess,
                    "Popen",
                    side_effect=AssertionError("must not spawn"),
                ),
            ):
                with self.assertRaisesRegex(ValueError, "sandboxed"):
                    pr_scan.run_scans(
                        state, ["app.py"], 10, "", "", 30.0, root / "scan.log"
                    )
                for idx, extra_argv in enumerate(([], ["--fail-closed"])):
                    summary_p = root / f"summary_{idx}.md"
                    gh_out_p = root / f"gh_out_{idx}.txt"
                    err_buf = io.StringIO()
                    out_buf = io.StringIO()
                    with (
                        contextlib.redirect_stderr(err_buf),
                        contextlib.redirect_stdout(out_buf),
                    ):
                        rc = pr_scan.main([
                            "--repo", str(repo),
                            "--summary", str(summary_p),
                            "--github-output", str(gh_out_p),
                            *extra_argv,
                        ])
                    self.assertEqual(rc, pr_scan.EXIT_INFRA)
                    self.assertEqual(rc, 3)
                    self.assertIn("sandboxed", err_buf.getvalue())
                    self.assertIn("verdict=NOT_RUN\n", gh_out_p.read_text(encoding="utf-8"))
                    self.assertIn("not run", summary_p.read_text(encoding="utf-8"))

            # Explicit env map overrides os.environ["MANTIS_IGNORE_LOCAL_CONFIG"]
            # without mutating os.environ.
            ov_ref = root / "ov_ref"
            ov_ref.mkdir()
            (ov_ref / "workflow.json").write_text(json.dumps({"config": {}}), encoding="utf-8")
            (ov_ref / "workflow.local.json").write_text(
                json.dumps({"harness": {"mode": "sandboxed", "image": "x:1"}}),
                encoding="utf-8",
            )
            with mock.patch.object(pr_scan, "_REF_ROOT", ov_ref):
                with mock.patch.dict(os.environ, {"MANTIS_IGNORE_LOCAL_CONFIG": "1"}):
                    err_env = pr_scan._check_not_sandboxed(env={})
                    self.assertIsNotNone(err_env)
                    self.assertIn("sandboxed", err_env or "")
                    self.assertEqual(os.environ["MANTIS_IGNORE_LOCAL_CONFIG"], "1")
                with mock.patch.dict(os.environ, {"MANTIS_IGNORE_LOCAL_CONFIG": ""}):
                    self.assertIsNone(
                        pr_scan._check_not_sandboxed(env={"MANTIS_IGNORE_LOCAL_CONFIG": "1"})
                    )
                    self.assertEqual(os.environ["MANTIS_IGNORE_LOCAL_CONFIG"], "")

            with (
                mock.patch.object(mcp_server, "_REF_ROOT", fake_ref),
                mock.patch.object(
                    mcp_server.subprocess,
                    "Popen",
                    side_effect=AssertionError("must not spawn"),
                ),
                mock.patch.object(mcp_server.threading, "Thread"),
            ):
                out = mcp_server.scan_change(state, ["app.py"])
                self.assertIn("error", out)
                self.assertIn("sandboxed", out["error"])

    def test_check_workflow_not_sandboxed_and_mcp_gate_stay_lightweight(self) -> None:
        self.assertIs(
            graph_loader.check_workflow_not_sandboxed,
            harness_config.check_workflow_not_sandboxed,
        )
        self.assertIs(
            graph_loader.merge_config_dicts,
            harness_config.merge_config_dicts,
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(os.path.realpath(td))

            def _mk(name: str, wf: Any, overlay_name: str = "", overlay_raw: Optional[str] = None) -> Path:
                d = root / name
                d.mkdir()
                p = d / "workflow.json"
                p.write_text(json.dumps(wf), encoding="utf-8")
                if overlay_name and overlay_raw is not None:
                    (d / overlay_name).write_text(overlay_raw, encoding="utf-8")
                return p

            pipe_wf = _mk("pipe", {"config": {"harness": {"mode": "pipeline"}}})
            sb_wf = _mk("sb", {"config": {"harness": {"mode": "sandboxed", "image": "x:1"}}})
            dot_wf = _mk(
                "dot",
                {"config": {}},
                ".workflow.local.json",
                json.dumps({"config": {"harness": {"mode": "sandboxed", "image": "x:1"}}}),
            )
            top_wf = _mk(
                "top",
                {"config": {}},
                "workflow.local.json",
                json.dumps({"harness": {"mode": "sandboxed", "image": "x:1"}}),
            )
            prec_wf = _mk(
                "prec",
                {"config": {}},
                "workflow.local.json",
                json.dumps({
                    "harness": {"mode": "sandboxed", "image": "x:1"},
                    "config": {"harness": {"mode": "pipeline"}},
                }),
            )
            deep_wf = _mk(
                "deep",
                {"config": {"harness": {"mode": "sandboxed", "image": "x:1"}}},
                "workflow.local.json",
                json.dumps({"config": {"harness": {"verify": "replay"}}}),
            )
            bad_json_wf = _mk("bad_json", {"config": {}}, "workflow.local.json", "{nope")
            bad_type_wf = _mk("bad_type", {"config": {}}, "workflow.local.json", "[1, 2]")
            nondict_wf = _mk("nondict", ["not-a-dict"])
            broken_ov_wf = _mk("broken_ov", {"config": {}})
            os.symlink(
                str(root / "does-not-exist"),
                str(broken_ov_wf.parent / "workflow.local.json"),
            )
            broken_wf = root / "broken_wf.json"
            os.symlink(str(root / "does-not-exist"), str(broken_wf))

            chk = harness_config.check_workflow_not_sandboxed
            self.assertIsNone(chk(str(root / "missing.json"), caller="t", env={}))
            self.assertIsNone(chk(str(pipe_wf), caller="t", env={}))
            self.assertIsNone(chk(str(prec_wf), caller="t", env={}))
            self.assertIsNone(chk(str(dot_wf), caller="t", load_local=False, env={}))
            self.assertIsNone(
                chk(str(top_wf), caller="t", env={"MANTIS_IGNORE_LOCAL_CONFIG": "1"})
            )
            for wf_p in (sb_wf, dot_wf, top_wf, deep_wf):
                err = chk(str(wf_p), caller="t", env={})
                self.assertEqual(
                    err,
                    "t does not support sandboxed whole-harness mode "
                    f"(config.harness.mode='sandboxed' in '{wf_p}'). "
                    "Use config.harness.mode='pipeline' or remove config.harness.",
                )
            self.assertIn(
                "Workflow layout JSON not found at:",
                chk(str(broken_wf), caller="t", env={}) or "",
            )
            self.assertIn(
                "must be a dictionary.",
                chk(str(nondict_wf), caller="t", env={}) or "",
            )
            for ov_wf in (broken_ov_wf, bad_json_wf, bad_type_wf):
                with self.assertRaises(ConfigValidationError) as ctx_cfg:
                    graph_loader.load_raw_workflow_with_overlay(str(ov_wf), env={})
                self.assertEqual(
                    chk(str(ov_wf), caller="t", env={}),
                    f"t: failed to inspect workflow '{ov_wf}': {ctx_cfg.exception}",
                )

            # Fresh subprocess: neither check_workflow_not_sandboxed nor
            # mcp_server.scan_change's gate imports heavy modules, writes to
            # stdout, or mutates os.environ.
            repo = root / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
            out_json = root / "probe.json"
            probe = (
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "from unittest import mock\n"
                "env_before = dict(os.environ)\n"
                "from core.harness_config import check_workflow_not_sandboxed\n"
                "from scripts import mcp_server\n"
                "root = Path(sys.argv[1])\n"
                "results = {\n"
                "    'pipe': check_workflow_not_sandboxed(str(root / 'pipe/workflow.json'), caller='p', env={}),\n"
                "    'sb': check_workflow_not_sandboxed(str(root / 'sb/workflow.json'), caller='p', env={}),\n"
                "    'top': check_workflow_not_sandboxed(str(root / 'top/workflow.json'), caller='p', env={}),\n"
                "    'broken_ov': check_workflow_not_sandboxed(str(root / 'broken_ov/workflow.json'), caller='p', env={}),\n"
                "    'bad_json': check_workflow_not_sandboxed(str(root / 'bad_json/workflow.json'), caller='p', env={}),\n"
                "}\n"
                "state = mcp_server.MantisState(str(root / 'repo'), home=str(root / 'home'))\n"
                "with mock.patch.object(mcp_server, '_REF_ROOT', root / 'sb'), "
                "mock.patch.object(mcp_server.subprocess, 'Popen', side_effect=AssertionError('must not spawn')):\n"
                "    results['mcp_sb'] = mcp_server.scan_change(state, ['app.py'])\n"
                "with mock.patch.object(mcp_server, '_REF_ROOT', root / 'pipe'):\n"
                "    results['mcp_pipe'] = mcp_server.scan_change(state, [])\n"
                "forbidden = ('core.graph_loader', 'core.config', 'litellm', 'google.adk', 'google.antigravity')\n"
                "loaded = [m for m in forbidden if m in sys.modules]\n"
                "env_after = dict(os.environ)\n"
                "env_diff = sorted(k for k in set(env_before) | set(env_after) if env_before.get(k) != env_after.get(k))\n"
                "Path(sys.argv[2]).write_text(json.dumps({\n"
                "    'results': results, 'loaded': loaded, 'env_diff': env_diff,\n"
                "    'module_count': len(sys.modules),\n"
                "}), encoding='utf-8')\n"
            )
            sub_env = dict(os.environ)
            sub_env["PYTHONPATH"] = str(_REF_ROOT)
            sub_env["PYTHONDONTWRITEBYTECODE"] = "1"
            for key in ("LITELLM_LOCAL_MODEL_COST_MAP", "LITELLM_MODE", "MANTIS_IGNORE_LOCAL_CONFIG"):
                sub_env.pop(key, None)
            proc = subprocess.run(
                [sys.executable, "-B", "-P", "-c", probe, str(root), str(out_json)],
                cwd=str(_REF_ROOT),
                env=sub_env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(proc.stdout, "")
            self.assertTrue(out_json.is_file())
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["loaded"], [])
            self.assertEqual(data["env_diff"], [])
            self.assertIsNone(data["results"]["pipe"])
            self.assertIn("sandboxed", data["results"]["sb"] or "")
            self.assertIn("sandboxed", data["results"]["top"] or "")
            self.assertIn("broken symlink", data["results"]["broken_ov"] or "")
            self.assertIn("Malformed JSON", data["results"]["bad_json"] or "")
            self.assertIn("sandboxed", data["results"]["mcp_sb"].get("error", ""))
            self.assertIn(
                "No scannable files", data["results"]["mcp_pipe"].get("error", "")
            )


if __name__ == "__main__":
    unittest.main()
