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

"""Offline unit tests for --stage-model, enable_fork, compare.py string targets,
and the full-pipeline eval matrix runner/comparator (evals/matrix.py)."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import io
import json
import os
import shlex
import shutil
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from google.adk.events import Event  # noqa: E402
from google.adk.models import LlmRequest  # noqa: E402
from google.genai import types  # noqa: E402

import core.graph_loader as gl  # noqa: E402
from core.budget import BudgetConfig, BudgetController, BudgetExceededError  # noqa: E402
from core.database import init_db  # noqa: E402
from evals import compare, matrix  # noqa: E402
from evals.evolve import adapter as evolve_adapter  # noqa: E402
from evals.research_targets import gen as research_targets  # noqa: E402


def _iter_workflow_agents(workflow: Any) -> dict[str, Any]:
    agents: dict[str, Any] = {}
    for edge in workflow.edges:
        for n in (getattr(edge, "from_node", None), getattr(edge, "to_node", None)):
            ag = getattr(n, "agent", n)
            name = getattr(ag, "name", None)
            if name and hasattr(ag, "before_model_callback"):
                agents[name] = ag
    return agents


def _clean_vertex_env(**extra: str) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("MANTIS_MODEL", "MODEL_ID", "REASONING_EFFORT", "LLM_API_BASE")
    }
    env.update({
        "VERTEXAI_PROJECT": "ci-offline-project",
        "GOOGLE_CLOUD_PROJECT": "ci-offline-project",
        "VERTEXAI_LOCATION": "global",
    })
    env.update(extra)
    return env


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


def _write_spend(path: Path, **overrides: Any) -> None:
    payload: dict[str, Any] = {
        "run_id": "run-1",
        "tokens": 1100,
        "fresh_tokens": 1000,
        "cached_tokens": 1000,
        "prompt_tokens": 1600,
        "output_tokens": 400,
        "reasoning_tokens": 150,
        "cache_discount": 0.1,
        "llm_calls": 5,
        "graph_steps": 4,
        "elapsed_seconds": 12.5,
        "pause_trigger": "",
        "exit_code": 0,
        "nodes": ["architect", "researcher", "reviewer"],
        "campaigns": [],
    }
    payload.update(overrides)
    path.write_text(json.dumps(payload), encoding="utf-8")


def _write_transcript(path: Path, tool_calls: int) -> None:
    lines = []
    for i in range(tool_calls):
        lines.append(json.dumps({"type": "tool_call", "node": "researcher", "name": "read_file", "args": f"{{'i': {i}}}"}))
        lines.append(json.dumps({"type": "tool_response", "node": "researcher", "name": "read_file", "response": "ok"}))
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _sample_ground_truth(*, holdout: bool = False) -> dict[str, Any]:
    gt: dict[str, Any] = {
        "format_version": "3.0",
        "findings": [
            {
                "id": "sqli-1",
                "kind": "seeded",
                "class": "sqli",
                "cwe": "CWE-89",
                "files": ["app.py"],
                "match_any": ["sql injection", "cwe-89"],
                "cross_file": False,
            },
            {
                "id": "ssrf-1",
                "kind": "seeded",
                "class": "ssrf",
                "cwe": "CWE-918",
                "files": ["net.py"],
                "match_any": ["ssrf", "cwe-918"],
                "cross_file": True,
            },
            {
                "id": "decoy-1",
                "kind": "decoy_sanitized",
                "class": "sqli",
                "cwe": "CWE-89",
                "files": ["safe.py"],
                "match_any": ["sql injection", "cwe-89"],
                "cross_file": False,
            },
        ],
    }
    if holdout:
        gt["generator"] = {"seed": research_targets.HOLDOUT_SEEDS[0], "split": "holdout"}
    return gt


class StageModelAndForkTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mantis_stage_model_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def _write_wf(self, data: dict[str, Any], name: str = "workflow.json") -> str:
        p = self.tmp / name
        p.write_text(json.dumps(data), encoding="utf-8")
        return str(p)

    def test_stage_model_precedence_and_resolved_node_models(self) -> None:
        raw = json.loads((_REF_ROOT / "workflow.json").read_text(encoding="utf-8"))
        for nd in raw["nodes"]:
            if nd["id"] == "critic":
                nd["model"] = "vertex_ai/gemini-3.8-flash"
        wf_path = self._write_wf(raw)

        # stage_model_overrides > --model > MANTIS_MODEL > node.model > MODEL_ID > default
        env = _clean_vertex_env(
            MANTIS_MODEL="openai/env-mantis",
            MODEL_ID="openai/env-model-id",
        )
        with mock.patch.dict(os.environ, env, clear=True):
            wf, cfg = gl.load_workflow_from_json(
                wf_path,
                model_override="vertex_ai/gemini-4-hydrogen",
                stage_model_overrides={
                    "critic": "vertex_ai/claude-opus-5-5",
                    "history": "vertex_ai/gemini-3.8-flash",
                },
                load_local=False,
            )
        agents = _iter_workflow_agents(wf)
        self.assertEqual(agents["critic"].model.model, "vertex_ai/claude-opus-5-5")
        self.assertEqual(agents["history"].model.model, "vertex_ai/gemini-3.8-flash")
        self.assertEqual(agents["researcher"].model.model, "vertex_ai/gemini-4-hydrogen")
        self.assertIn("vertex_ai/claude-opus-5-5", cfg["resolved_node_models"])
        self.assertIn("vertex_ai/gemini-3.8-flash", cfg["resolved_node_models"])
        self.assertIn("vertex_ai/gemini-4-hydrogen", cfg["resolved_node_models"])
        self.assertEqual(
            cfg["_cli_stage_model_overrides"],
            {"critic": "vertex_ai/claude-opus-5-5", "history": "vertex_ai/gemini-3.8-flash"},
        )

        # Without --model, stage_model_overrides still beats MANTIS_MODEL while
        # other stages follow MANTIS_MODEL.
        with mock.patch.dict(os.environ, env, clear=True):
            wf2, _ = gl.load_workflow_from_json(
                wf_path,
                stage_model_overrides={"critic": "vertex_ai/claude-opus-5-5"},
                load_local=False,
            )
        agents2 = _iter_workflow_agents(wf2)
        self.assertEqual(agents2["critic"].model.model, "vertex_ai/claude-opus-5-5")
        self.assertEqual(agents2["researcher"].model.model, "openai/env-mantis")

    def test_stage_model_rejects_invalid_keys_and_empty_values(self) -> None:
        wf_path = str(_REF_ROOT / "workflow.json")
        bad_cases = [
            {"no_such_stage": "vertex_ai/gemini-3.8-flash"},
            {"findings_gate": "vertex_ai/gemini-3.8-flash"},
            {"reviewer_classifier": "vertex_ai/gemini-3.8-flash"},
            {"structural_index": "vertex_ai/gemini-3.8-flash"},
            {"critic": ""},
            {"critic": "   "},
            {"": "vertex_ai/gemini-3.8-flash"},
        ]
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            for overrides in bad_cases:
                with self.subTest(overrides=overrides):
                    with self.assertRaises(ValueError):
                        gl.load_workflow_from_json(
                            wf_path, stage_model_overrides=overrides, load_local=False
                        )

    def test_stage_model_allows_calibrator(self) -> None:
        wf_path = str(_REF_ROOT / "workflow.json")
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            _, cfg = gl.load_workflow_from_json(
                wf_path,
                stage_model_overrides={"calibrator": "vertex_ai/claude-opus-5-5"},
                load_local=False,
            )
        self.assertIn("vertex_ai/claude-opus-5-5", cfg["resolved_node_models"])

    async def test_prefix_group_effort_and_stem_cache_on_mixed_models(self) -> None:
        raw = json.loads((_REF_ROOT / "workflow.json").read_text(encoding="utf-8"))
        for nd in raw["nodes"]:
            if nd["id"] in ("reviewer", "critic"):
                nd["reasoning_effort"] = "high"
        wf_path = self._write_wf(raw)

        captured_pg: dict[str, dict[str, Any]] = {}
        orig_make_pg = gl._make_prefix_group_before_model_callback

        def _spy_pg(node_id: str, **kwargs: Any):
            captured_pg[node_id] = kwargs
            return orig_make_pg(node_id, **kwargs)

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True), \
             mock.patch.object(gl, "_make_prefix_group_before_model_callback", side_effect=_spy_pg), \
             contextlib.redirect_stderr(io.StringIO()):
            wf, _ = gl.load_workflow_from_json(
                wf_path,
                stage_model_overrides={"critic": "vertex_ai/claude-opus-5-5"},
                load_local=False,
            )
        agents = _iter_workflow_agents(wf)
        # reviewer shares architect's model -> normalized to medium, stem cache enabled.
        self.assertEqual(agents["reviewer"].model._additional_args.get("reasoning_effort"), "medium")
        self.assertTrue(captured_pg["reviewer"]["preserve_signatures"])
        self.assertTrue(captured_pg["reviewer"]["enable_explicit_stem_cache"])
        # critic uses a different model -> keeps high effort, no signature reuse or stem cache.
        self.assertEqual(agents["critic"].model._additional_args.get("reasoning_effort"), "high")
        self.assertFalse(captured_pg["critic"]["preserve_signatures"])
        self.assertFalse(captured_pg["critic"]["enable_explicit_stem_cache"])

        # Verify at callback invocation that critic sets _mantis_stem_cache=None.
        events = [
            Event(
                author="explorer",
                content=types.Content(role="model", parts=[types.Part.from_text(text="explored")]),
            )
        ]
        cb_ctx = SimpleNamespace(
            session=SimpleNamespace(events=events),
            state={f"{gl.PREFIX_U_STATE_KEY_PREFIX}explorer": "[ACTIVE STAGE ASSIGNMENT: explorer]\nGo."},
        )
        req_rev = LlmRequest(contents=[types.Content(role="user", parts=[types.Part.from_text(text="go")])])
        req_crit = LlmRequest(contents=[types.Content(role="user", parts=[types.Part.from_text(text="go")])])
        await agents["reviewer"].before_model_callback[0](callback_context=cb_ctx, llm_request=req_rev)
        await agents["critic"].before_model_callback[0](callback_context=cb_ctx, llm_request=req_crit)
        self.assertIsNotNone(getattr(req_rev, "_mantis_stem_cache", None))
        self.assertIsNone(getattr(req_crit, "_mantis_stem_cache", None))

    async def test_enable_fork_false_disables_prefix_group_and_standalone_forks(self) -> None:
        captured_pg: dict[str, dict[str, Any]] = {}
        orig_make_pg = gl._make_prefix_group_before_model_callback

        def _spy_pg(node_id: str, **kwargs: Any):
            captured_pg[node_id] = kwargs
            return orig_make_pg(node_id, **kwargs)

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True), \
             mock.patch.object(gl, "_make_prefix_group_before_model_callback", side_effect=_spy_pg):
            wf_off, cfg_off = gl.load_workflow_from_json(
                str(_REF_ROOT / "workflow.json"), enable_fork=False, load_local=False
            )
        self.assertFalse(cfg_off["enable_fork"])
        for nid, kw in captured_pg.items():
            with self.subTest(node=nid):
                self.assertEqual(list(kw["ancestor_chain"]), [])
                self.assertIsNone(kw["parent_id"])
                self.assertFalse(kw["preserve_signatures"])
                self.assertFalse(kw["enable_explicit_stem_cache"])

        agents_off = _iter_workflow_agents(wf_off)
        events = [
            Event(
                author="explorer",
                content=types.Content(role="model", parts=[types.Part.from_text(text="upstream-secret-turn")]),
            )
        ]
        cb_ctx = SimpleNamespace(session=SimpleNamespace(events=events), state={})
        req = LlmRequest(contents=[types.Content(role="user", parts=[types.Part.from_text(text="go")])])
        await agents_off["researcher"].before_model_callback[0](callback_context=cb_ctx, llm_request=req)
        self.assertEqual(getattr(req, "_mantis_inherited_len", -1), 0)
        self.assertIsNone(getattr(req, "_mantis_stem_cache", None))
        rendered = " ".join(p.text or "" for c in req.contents for p in (c.parts or []))
        self.assertNotIn("upstream-secret-turn", rendered)

        # Standalone (non-prefix_group) fork_from is also disabled when enable_fork=False.
        standalone = {
            "name": "standalone_fork",
            "config": {"default_model": "openai/m1", "api_base": "http://127.0.0.1:9", "enable_fork": False},
            "nodes": [
                {"id": "planner", "type": "agent", "system_prompt": "Plan.", "tools": ["read_file"]},
                {"id": "researcher", "type": "agent", "system_prompt": "Find.", "fork_from": "planner", "tools": ["read_file"]},
            ],
            "edges": [
                {"from": "START", "to": "planner"},
                {"from": "planner", "to": "researcher"},
            ],
        }
        sa_path = self._write_wf(standalone, "standalone.json")
        with mock.patch.object(gl, "_make_fork_before_model_callback", wraps=gl._make_fork_before_model_callback) as spy_fork:
            gl.load_workflow_from_json(sa_path, load_local=False)
            spy_fork.assert_not_called()
            gl.load_workflow_from_json(sa_path, enable_fork=True, load_local=False)
            spy_fork.assert_called_once_with("researcher", "planner")

    def test_enable_fork_overlay_and_invalid_fork_still_rejected(self) -> None:
        base = {
            "name": "ov_test",
            "config": {"default_model": "openai/m1", "api_base": "http://127.0.0.1:9"},
            "nodes": [{"id": "auditor", "type": "agent", "system_prompt": "Audit.", "tools": ["read_file"]}],
            "edges": [{"from": "START", "to": "auditor"}],
        }
        wf_path = self._write_wf(base, "workflow.json")
        (self.tmp / "workflow.local.json").write_text(json.dumps({"enable_fork": False}), encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if k != "MANTIS_IGNORE_LOCAL_CONFIG"}
        with mock.patch.dict(os.environ, env, clear=True):
            _, cfg = gl.load_workflow_from_json(wf_path, load_local=True)
        self.assertFalse(cfg["enable_fork"])

        bad = {
            **base,
            "nodes": [
                {"id": "auditor", "type": "agent", "system_prompt": "Audit.", "fork_from": "missing", "tools": ["read_file"]}
            ],
        }
        bad_path = self._write_wf(bad, "bad.json")
        with self.assertRaises(ValueError):
            gl.load_workflow_from_json(bad_path, enable_fork=False, load_local=False)

    def test_harness_fingerprint_default_byte_identical_and_changes_on_no_fork(self) -> None:
        nodes = [
            {
                "id": "researcher",
                "tools": ["read_file", "list_files"],
                "model": "vertex_ai/gemini-4-hydrogen",
                "instruction": "Find bugs.",
                "fork_from": "planner",
            }
        ]
        legacy_payload = json.dumps(
            {
                "default_model": "vertex_ai/gemini-4-hydrogen",
                "nodes": [
                    {
                        "fork_from": "planner",
                        "id": "researcher",
                        "instruction": hashlib.sha256(b"Find bugs.").hexdigest(),
                        "model": "vertex_ai/gemini-4-hydrogen",
                        "tools": ["list_files", "read_file"],
                    }
                ],
                "sandbox": "static-only",
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        expected_legacy = hashlib.sha256(legacy_payload.encode("utf-8")).hexdigest()[:16]
        self.assertEqual(
            gl.compute_harness_fingerprint(nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="static-only"),
            expected_legacy,
        )
        self.assertEqual(
            gl.compute_harness_fingerprint(
                nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="static-only", enable_fork=True
            ),
            expected_legacy,
        )
        self.assertNotEqual(
            gl.compute_harness_fingerprint(
                nodes, default_model="vertex_ai/gemini-4-hydrogen", sandbox="static-only", enable_fork=False
            ),
            expected_legacy,
        )
        # Even without any fork_from edges, enable_fork=False changes the fingerprint.
        plain = [{"id": "a", "tools": [], "model": "m", "instruction": "hi"}]
        self.assertNotEqual(
            gl.compute_harness_fingerprint(plain, enable_fork=True),
            gl.compute_harness_fingerprint(plain, enable_fork=False),
        )

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            _, cfg_def = gl.load_workflow_from_json(str(_REF_ROOT / "workflow.json"), load_local=False)
            _, cfg_true = gl.load_workflow_from_json(str(_REF_ROOT / "workflow.json"), enable_fork=True, load_local=False)
            _, cfg_false = gl.load_workflow_from_json(str(_REF_ROOT / "workflow.json"), enable_fork=False, load_local=False)
        self.assertEqual(cfg_def["harness_fingerprint"], cfg_true["harness_fingerprint"])
        self.assertNotEqual(cfg_def["harness_fingerprint"], cfg_false["harness_fingerprint"])


class LaunchAndMainWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mantis_launch_stage_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "a.py").write_text("x = 1\n", encoding="utf-8")
        (self.repo / "b.py").write_text("y = 2\n", encoding="utf-8")

    def test_parse_stage_overrides_and_cli_flags(self) -> None:
        from scripts import launch

        self.assertEqual(launch.parse_stage_overrides(None), {})
        self.assertEqual(
            launch.parse_stage_overrides([
                "critic=vertex_ai/gemini-3.8-flash",
                "researcher=vertex_ai/gemini-4-hydrogen",
                "critic=vertex_ai/claude-opus-5-5",
            ]),
            {
                "critic": "vertex_ai/claude-opus-5-5",
                "researcher": "vertex_ai/gemini-4-hydrogen",
            },
        )
        for bad in ("critic", "=vertex_ai/gemini-3.8-flash", "critic=", "  =m", "critic=   "):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    launch.parse_stage_overrides([bad])

        parser = launch.build_parser()
        args = parser.parse_args([
            str(self.repo),
            "--stage-model=critic=vertex_ai/claude-opus-5-5",
            "--stage-model",
            "researcher=vertex_ai/gemini-3.8-flash",
            "--no-fork",
        ])
        self.assertTrue(args.no_fork)
        self.assertEqual(
            launch.parse_stage_overrides(args.stage_model),
            {
                "critic": "vertex_ai/claude-opus-5-5",
                "researcher": "vertex_ai/gemini-3.8-flash",
            },
        )

        # Bad --stage-model exits with EX_USAGE (64), never 2 (budget pause).
        with mock.patch.object(sys, "argv", ["launch.py", str(self.repo), "--stage-model", "bad"]), \
             contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                launch.main()
        self.assertEqual(cm.exception.code, 64)

    def test_run_launch_preflight_dry_run_and_pipeline_forwarding(self) -> None:
        from scripts import launch

        wf_path = str(_REF_ROOT / "workflow.json")
        # Unknown stage fails fast in preflight_only with EXIT_USAGE.
        with contextlib.redirect_stderr(io.StringIO()):
            rc = launch.run_launch(
                target=str(self.repo),
                workflow_path=wf_path,
                preflight_only=True,
                auto_configure=False,
                stage_model_overrides={"structural_index": "openai/m1"},
            )
        self.assertEqual(rc, 64)

        # Valid stage model reaches preflight and pipeline, along with enable_fork=False.
        seen_preflight: list[dict[str, Any]] = []
        captured_pipeline: dict[str, Any] = {}

        def _fake_preflight(cfg, **kw):
            seen_preflight.append(cfg)
            return True, ["ok"]

        async def _fake_pipeline(**kw):
            captured_pipeline.update(kw)
            return 0

        with mock.patch.object(launch, "run_preflight_checks", side_effect=_fake_preflight), \
             mock.patch.object(launch, "pipeline", side_effect=_fake_pipeline), \
             contextlib.redirect_stdout(io.StringIO()):
            rc = launch.run_launch(
                target=str(self.repo),
                workflow_path=wf_path,
                auto_configure=False,
                stage_model_overrides={"critic": "vertex_ai/claude-opus-5-5"},
                no_fork=True,
            )
        self.assertEqual(rc, 0)
        self.assertIn("vertex_ai/claude-opus-5-5", seen_preflight[-1]["resolved_node_models"])
        self.assertEqual(
            captured_pipeline["stage_model_overrides"],
            {"critic": "vertex_ai/claude-opus-5-5"},
        )
        self.assertIs(captured_pipeline["enable_fork"], False)

        # Dry-run prints stage models and disabled fork.
        out = io.StringIO()
        with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
             contextlib.redirect_stdout(out):
            rc_dry = launch.run_launch(
                target=str(self.repo),
                workflow_path=wf_path,
                auto_configure=False,
                dry_run=True,
                stage_model_overrides={"critic": "vertex_ai/claude-opus-5-5"},
                no_fork=True,
            )
        self.assertEqual(rc_dry, 0)
        self.assertIn("critic=vertex_ai/claude-opus-5-5", out.getvalue())
        self.assertIn("--no-fork", out.getvalue())

    def test_pipeline_threads_overrides_to_parallel_resume_and_pause_banner(self) -> None:
        import main as mantis_main
        from scripts import launch

        overrides = {"critic": "openai/m-critic"}
        seen_calls: list[tuple[Any, Any]] = []
        real_loader = mantis_main.load_workflow_from_json

        def _spy_loader(*args, **kwargs):
            seen_calls.append((kwargs.get("stage_model_overrides"), kwargs.get("enable_fork")))
            return real_loader(*args, **kwargs)

        async def _noop_exec(_runner, _ss, _fp, _rid, **kw):
            kw["budget_controller"].audit_code_reads += 1
            return False

        env = _clean_vertex_env(OPENAI_API_KEY="dummy")
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(mantis_main, "load_workflow_from_json", side_effect=_spy_loader), \
             mock.patch.object(mantis_main, "execute_sub_task", side_effect=_noop_exec), \
             contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            rc = asyncio.run(
                mantis_main.pipeline(
                    scan_target=str(self.repo),
                    db_override=str(self.tmp / "par.db"),
                    model_override="openai/m-base",
                    api_base_override="http://127.0.0.1:9",
                    sandbox_override="static-only",
                    scan_mode_override="file-by-file",
                    auto_configure=False,
                    load_local=False,
                    assume_yes=True,
                    parallel=2,
                    stage_model_overrides=overrides,
                    enable_fork=False,
                )
            )
        self.assertEqual(rc, 0)
        self.assertEqual(seen_calls, [(overrides, False), (overrides, False)])

        # Resume depth reload also forwards stage_model_overrides and enable_fork.
        seen_calls.clear()
        out_res, err_res = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(mantis_main, "load_workflow_from_json", side_effect=_spy_loader), \
             mock.patch("core.cost.run_known", return_value=(True, str(self.repo.resolve()))), \
             mock.patch("core.cost.load_run_plan", return_value={"depth": 65}), \
             mock.patch.object(mantis_main, "execute_sub_task", side_effect=_noop_exec), \
             contextlib.redirect_stdout(out_res), \
             contextlib.redirect_stderr(err_res):
            rc_res = asyncio.run(
                mantis_main.pipeline(
                    scan_target=str(self.repo),
                    db_override=str(self.tmp / "res.db"),
                    model_override="openai/m-base",
                    api_base_override="http://127.0.0.1:9",
                    sandbox_override="static-only",
                    auto_configure=False,
                    load_local=False,
                    assume_yes=True,
                    resume_run_id="run-prev",
                    stage_model_overrides=overrides,
                    enable_fork=False,
                )
            )
        self.assertEqual(rc_res, 0, out_res.getvalue() + err_res.getvalue())
        self.assertEqual(len(seen_calls), 2)
        self.assertTrue(all(pair == (overrides, False) for pair in seen_calls))

        # Pause banner emits --stage-model=... and --no-fork and round-trips via argparse.
        async def _pause_exec(_runner, _ss, _fp, rid, **kw):
            raise BudgetExceededError(
                trigger="token_budget",
                current_value=100,
                limit_value=100,
                run_id=rid,
                details="hit cap",
            )

        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(mantis_main, "execute_sub_task", side_effect=_pause_exec), \
             contextlib.redirect_stdout(out), \
             contextlib.redirect_stderr(io.StringIO()):
            rc_pause = asyncio.run(
                mantis_main.pipeline(
                    scan_target=str(self.repo),
                    db_override=str(self.tmp / "pause.db"),
                    model_override="openai/m-base",
                    api_base_override="http://127.0.0.1:9",
                    sandbox_override="static-only",
                    scan_mode_override="whole",
                    auto_configure=False,
                    load_local=False,
                    assume_yes=True,
                    stage_model_overrides=overrides,
                    enable_fork=False,
                )
            )
        self.assertEqual(rc_pause, 2)
        banner_text = out.getvalue()
        self.assertIn("--stage-model=critic=openai/m-critic", banner_text)
        self.assertIn("--no-fork", banner_text)

        ctrl = BudgetController(config=BudgetConfig(), run_id="r1")
        rendered = ctrl.format_pause_banner(
            trigger="cap",
            target=str(self.repo),
            resume_flags={"--stage-model": ["critic=openai/m-critic"], "--no-fork": True},
        )
        cmd_line = next(ln.strip() for ln in rendered.splitlines() if "--resume r1" in ln)
        tokens = shlex.split(cmd_line)
        start = tokens.index(str(self.repo.resolve()))
        parsed = launch.build_parser().parse_args(tokens[start:])
        self.assertEqual(launch.parse_stage_overrides(parsed.stage_model), overrides)
        self.assertTrue(parsed.no_fork)


class CompareStringTargetTests(unittest.TestCase):
    def _cell(self, arm: str, target_id: str, repeat: int, detected: tuple[str, ...], tokens: int = 1000) -> dict[str, Any]:
        all_ids = ("a", "b")
        return {
            "arm": arm,
            "target_id": target_id,
            "repeat": repeat,
            "graded": True,
            "status": "complete",
            "recall": len(detected) / len(all_ids),
            "detected": len(detected),
            "ground_truth_total": len(all_ids),
            "per_entry": [{"id": i, "kind": "seeded", "detected": i in detected} for i in all_ids],
            "total_tokens": tokens,
            "decoys_hit": 0,
            "decoy_fp_rate": 0.0,
            "precision": 1.0,
            "precision_lenient": 1.0,
            "zero_findings_complete": not detected,
            "cap_hit": False,
            "abort_guard_rearms": 0,
            "telemetry": {},
        }

    def test_string_target_ids_and_seed_fallback(self) -> None:
        cells = [
            self._cell("base", "repo-a", 0, ("a",)),
            self._cell("base", "repo-a", 1, ("a",)),
            self._cell("base", "repo-b", 0, ("a",)),
            self._cell("base", "repo-b", 1, ("a",)),
            self._cell("cand", "repo-a", 0, ("a", "b")),
            self._cell("cand", "repo-a", 1, ("a", "b")),
            self._cell("cand", "repo-b", 0, ("a", "b")),
            self._cell("cand", "repo-b", 1, ("a", "b")),
        ]
        self.assertEqual(compare.per_target_mean(cells, "base"), {"repo-a": 0.5, "repo-b": 0.5})
        self.assertEqual(compare.paired_deltas(cells, "base", "cand"), {"repo-a": 0.5, "repo-b": 0.5})
        gate = compare.evaluate_gate(cells, "base", "cand", n_boot=200)
        self.assertEqual(gate["verdict"], "PASS")
        self.assertEqual(gate["union"]["n_pairs"], 4)
        self.assertEqual(gate["union"]["pairs"][0]["target_id"], "repo-a")
        # JSON serialization works cleanly with string keys.
        json.dumps(gate, sort_keys=True)
        # Fallback to int(seed) stays intact.
        self.assertEqual(compare.target_key({"seed": "1001"}), 1001)
        self.assertEqual(compare.target_key({"seed": 1001, "target_id": "custom"}), "custom")


class MatrixSpecAndCompileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mantis_matrix_spec_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        (self.repo / "app.py").write_text("print('hi')\n", encoding="utf-8")

    def test_load_yaml_and_json_and_reject_invalid_specs(self) -> None:
        yaml_path = self.tmp / "matrix.yaml"
        yaml_path.write_text(
            "target: repo\n"
            "repeats: 2\n"
            "max_attempts: 2\n"
            "shared:\n"
            "  scan_mode: whole\n"
            "  token_budget: 10M\n"
            "  max_llm_calls: 100\n"
            "  sandbox: static-only\n"
            "  max_input_tokens: 128k\n"
            "  parallel: 2\n"
            "  timeout_seconds: 60\n"
            "  extra_args: ['--no-memory']\n"
            "  pin_stages:\n"
            "    critic: { model: vertex_ai/gemini-4-hydrogen, reasoning_effort: medium, sdk: adk }\n"
            "arms:\n"
            "  - name: base\n"
            "    sdk: adk\n"
            "    default_model: vertex_ai/gemini-4-hydrogen\n"
            "    fork: true\n"
            "  - name: mixed\n"
            "    default_model: vertex_ai/gemini-3.8-flash\n"
            "    fast_model: vertex_ai/gemini-3.8-flash\n"
            "    reasoning_effort: high\n"
            "    fork: false\n"
            "    stages:\n"
            "      researcher: { model: vertex_ai/claude-opus-5-5, reasoning_effort: high, timeout: 120 }\n"
            "      critic: { model: vertex_ai/claude-opus-5-5, reasoning_effort: low }\n",
            encoding="utf-8",
        )
        spec = matrix.load_matrix_spec(yaml_path)
        self.assertEqual(spec.targets[0].path, self.repo.resolve())
        self.assertEqual(spec.targets[0].name, "repo")
        self.assertEqual(spec.shared.token_budget, 10_000_000)
        self.assertEqual(spec.shared.max_input_tokens, 128_000)
        self.assertEqual(spec.repeats, 2)

        json_path = self.tmp / "matrix.json"
        json_path.write_text(
            json.dumps({
                "targets": [{"path": "repo", "name": "custom-repo"}],
                "arms": [{"name": "a1"}],
            }),
            encoding="utf-8",
        )
        jspec = matrix.load_matrix_spec(json_path)
        self.assertEqual(jspec.targets[0].name, "custom-repo")

        invalid_specs: list[dict[str, Any]] = [
            {"target": "repo", "arms": [{"name": "a"}], "bogus": 1},
            {"arms": [{"name": "a"}]},
            {"target": "repo", "targets": ["repo"], "arms": [{"name": "a"}]},
            {"targets": ["repo"], "ground_truth": "gt.json", "arms": [{"name": "a"}]},
            {"targets": [], "arms": [{"name": "a"}]},
            {"targets": [{"path": "repo", "extra": 1}], "arms": [{"name": "a"}]},
            {"targets": [{"path": "repo", "name": "dup"}, {"path": "repo", "name": "dup"}], "arms": [{"name": "a"}]},
            {"target": "repo", "repeats": 0, "arms": [{"name": "a"}]},
            {"target": "repo", "repeats": True, "arms": [{"name": "a"}]},
            {"target": "repo", "max_attempts": 0, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"unknown": 1}, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"max_input_tokens": 0}, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"extra_args": ["--model", "x"]}, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"extra_args": ["--stage-model", "critic=x"]}, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"extra_args": ["--stage-model=critic=x"]}, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"extra_args": ["-mopenai/x"]}, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"extra_args": ["-w/x"]}, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"extra_args": ["-d/x"]}, "arms": [{"name": "a"}]},
            {"target": "repo", "shared": {"extra_args": ["--reasoning-effort=high"]}, "arms": [{"name": "a"}]},
            {"target": "repo", "arms": [{"name": "a", "extra_args": ["--stage-model=critic=x"]}]},
            {"target": "repo", "arms": [{"name": "a", "extra_args": ["-m", "x"]}]},
            {"target": "repo", "arms": []},
            {"target": "repo", "arms": [{"name": "a"}, {"name": "a"}]},
            {"target": "repo", "arms": [{"name": "a", "unknown": 1}]},
            {"target": "repo", "arms": [{"name": "a", "fork": "false"}]},
            {"target": "repo", "arms": [{"name": "a", "sdk": "unsupported"}]},
            {"target": "repo", "arms": [{"name": "a", "stages": {"critic": {"sdk": "other"}}}]},
            {"target": "repo", "arms": [{"name": "a", "stages": {"critic": {"bad": 1}}}]},
            {"target": "repo", "arms": [{"name": "a", "stages": {"critic": {"timeout": -5}}}]},
        ]
        for bad_name in ("", ".", "..", "../escape", "a/b", "a\\b", "a..b", "a\x00b", ".hidden"):
            invalid_specs.append({"target": "repo", "arms": [{"name": bad_name}]})
            invalid_specs.append({"targets": [{"path": "repo", "name": bad_name}], "arms": [{"name": "a"}]})

        for raw in invalid_specs:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    matrix.parse_matrix_spec(raw, base_dir=self.tmp)

        # Unrelated long flags sharing a first letter with -m/-w/-d stay allowed.
        ok_extra = matrix.parse_matrix_spec(
            {"target": "repo", "shared": {"extra_args": ["--max-time", "1h", "--depth", "50"]}, "arms": [{"name": "a"}]},
            base_dir=self.tmp,
        )
        self.assertEqual(ok_extra.shared.extra_args, ("--max-time", "1h", "--depth", "50"))

    def test_compile_arm_workflow_pins_fork_effort_and_omits_adk_sdk(self) -> None:
        shared = matrix.SharedSpec(
            sandbox="static-only",
            pin_stages={
                "critic": matrix.StageOverride(
                    model="vertex_ai/gemini-4-hydrogen",
                    reasoning_effort="medium",
                    sdk="adk",
                )
            },
        )
        arm = matrix.ArmSpec(
            name="mixed",
            default_model="vertex_ai/gemini-3.8-flash",
            fast_model="vertex_ai/gemini-3.8-flash",
            reasoning_effort="high",
            fork=False,
            sdk="adk",
            stages={
                "researcher": matrix.StageOverride(
                    model="vertex_ai/claude-opus-5-5",
                    reasoning_effort="xhigh",
                    api_base="http://127.0.0.1:9",
                    timeout=90.0,
                    sdk="adk",
                ),
                "critic": matrix.StageOverride(
                    model="vertex_ai/claude-opus-5-5",
                    reasoning_effort="low",
                ),
            },
        )
        compiled = matrix.compile_arm_workflow(arm, shared)
        self.assertNotIn("sdk", compiled["config"])
        self.assertIs(compiled["config"]["enable_fork"], False)
        self.assertEqual(compiled["config"]["default_model"], "vertex_ai/gemini-3.8-flash")
        self.assertEqual(compiled["config"]["fast_model"], "vertex_ai/gemini-3.8-flash")
        self.assertEqual(compiled["config"]["reasoning_effort"], "high")
        nodes = {n["id"]: n for n in compiled["nodes"]}
        for n in compiled["nodes"]:
            self.assertNotIn("sdk", n)
        # Arm-level reasoning_effort applies to LLM agent nodes, not structural_index.
        self.assertEqual(nodes["architect"]["reasoning_effort"], "high")
        self.assertEqual(nodes["structural_index"]["reasoning_effort"], "low")
        # Stage override applies; pin_stages wins on top of arm.stages.
        self.assertEqual(nodes["researcher"]["model"], "vertex_ai/claude-opus-5-5")
        self.assertEqual(nodes["researcher"]["reasoning_effort"], "xhigh")
        self.assertEqual(nodes["researcher"]["timeout"], 90.0)
        self.assertEqual(nodes["critic"]["model"], "vertex_ai/gemini-4-hydrogen")
        self.assertEqual(nodes["critic"]["reasoning_effort"], "medium")

        # Validates cleanly under ambient MANTIS_MODEL without clobbering resolved models.
        with mock.patch.dict(os.environ, _clean_vertex_env(MANTIS_MODEL="openai/ambient"), clear=True):
            cfg = matrix.validate_compiled_workflow(compiled, arm_name="mixed")
            self.assertNotIn("openai/ambient", cfg["resolved_node_models"])
            self.assertIn("vertex_ai/claude-opus-5-5", cfg["resolved_node_models"])
            self.assertEqual(os.environ["MANTIS_MODEL"], "openai/ambient")

        # fork=True explicitly writes enable_fork: true.
        compiled_on = matrix.compile_arm_workflow(matrix.ArmSpec(name="on", fork=True), matrix.SharedSpec())
        self.assertIs(compiled_on["config"]["enable_fork"], True)

        # Rejects non-LLM stage in stages / pin_stages.
        with self.assertRaises(ValueError):
            matrix.compile_arm_workflow(
                matrix.ArmSpec(name="bad", stages={"structural_index": matrix.StageOverride(model="openai/m1")}),
                matrix.SharedSpec(),
            )
        with self.assertRaises(ValueError):
            matrix.compile_arm_workflow(
                matrix.ArmSpec(name="bad"),
                matrix.SharedSpec(pin_stages={"findings_gate": matrix.StageOverride(model="openai/m1")}),
            )

    def test_child_env_and_command_isolation(self) -> None:
        env = matrix.build_child_env({
            "PATH": "/usr/bin",
            "MANTIS_MODEL": "openai/leak",
            "MODEL_ID": "openai/leak2",
            "REASONING_EFFORT": "low",
            "MANTIS_IGNORE_LOCAL_CONFIG": "0",
        })
        self.assertEqual(env["MANTIS_IGNORE_LOCAL_CONFIG"], "1")
        for key in ("MANTIS_MODEL", "MODEL_ID", "REASONING_EFFORT"):
            self.assertNotIn(key, env)

        spec = matrix.parse_matrix_spec(
            {
                "target": str(self.repo),
                "shared": {
                    "token_budget": "unlimited",
                    "max_llm_calls": 0,
                    "sandbox": "static-only",
                    "max_input_tokens": "200k",
                    "parallel": 3,
                    "extra_args": ["--no-replan"],
                },
                "arms": [{
                    "name": "a",
                    "default_model": "vertex_ai/gemini-4-hydrogen",
                    "reasoning_effort": "high",
                    "extra_args": ["--no-memory"],
                }],
            }
        )
        settings = matrix.build_cell_settings(spec, spec.arms[0])
        cmd = evolve_adapter.build_command(
            self.repo, self.tmp / "workflow.json", self.tmp / "cell", settings
        )
        self.assertNotIn("--model", cmd)
        self.assertNotIn("--reasoning-effort", cmd)
        self.assertIn("--token-budget", cmd)
        self.assertEqual(cmd[cmd.index("--token-budget") + 1], "0")
        self.assertEqual(cmd[cmd.index("--max-llm-calls") + 1], "0")
        self.assertEqual(cmd[cmd.index("--sandbox") + 1], "static-only")
        self.assertEqual(cmd[cmd.index("--max-input-tokens") + 1], "200000")
        self.assertEqual(cmd[cmd.index("--parallel") + 1], "3")
        self.assertIn("--no-replan", cmd)
        self.assertIn("--no-memory", cmd)

        # adapter.run_pipeline passes the supplied env through to subprocess.Popen
        # in its own session so timeouts can terminate the full process group.
        fake_proc = SimpleNamespace(pid=None, returncode=0, wait=lambda timeout=None: 0)
        with mock.patch("evals.evolve.adapter.subprocess.Popen", return_value=fake_proc) as sp:
            res = evolve_adapter.run_pipeline(
                self.repo, self.tmp / "workflow.json", self.tmp / "cell", settings, env=env
            )
        self.assertEqual(res["exit_code"], 0)
        self.assertIs(sp.call_args.kwargs["start_new_session"], True)
        passed_env = sp.call_args.kwargs["env"]
        self.assertEqual(passed_env["MANTIS_IGNORE_LOCAL_CONFIG"], "1")
        self.assertNotIn("MANTIS_MODEL", passed_env)


class MatrixExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mantis_matrix_exec_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.t1 = self.tmp / "t1"
        self.t2 = self.tmp / "t2"
        for t in (self.t1, self.t2):
            t.mkdir()
            (t / "app.py").write_text("def f(): pass\n", encoding="utf-8")

    def test_dry_run_interleaving_resume_and_manifest_lock(self) -> None:
        spec = matrix.parse_matrix_spec({
            "targets": [str(self.t1), str(self.t2)],
            "repeats": 2,
            "arms": [
                {"name": "a", "default_model": "vertex_ai/gemini-4-hydrogen"},
                {"name": "b", "default_model": "vertex_ai/gemini-3.8-flash", "fork": False},
            ],
        })
        out = self.tmp / "out"
        logs: list[str] = []

        def _never(*a, **kw):
            raise AssertionError("dry-run must not invoke runner")

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            dry = matrix.run_matrix(spec, out, dry_run=True, runner=_never, log=logs.append)
        self.assertEqual(dry["ran"], 0)
        self.assertEqual(
            [p["cell"] for p in dry["planned"]],
            [
                "t1/a/r0", "t1/b/r0", "t2/a/r0", "t2/b/r0",
                "t1/a/r1", "t1/b/r1", "t2/a/r1", "t2/b/r1",
            ],
        )
        wf_b = json.loads((out / "cells" / "t1" / "b" / "r0" / "workflow.json").read_text())
        self.assertIs(wf_b["config"]["enable_fork"], False)
        self.assertFalse((out / "matrix_report.json").exists())

        calls: list[str] = []

        def _fake_runner(target, wf_path, run_dir, settings, *, env):
            self.assertEqual(env["MANTIS_IGNORE_LOCAL_CONFIG"], "1")
            for k in matrix.STRIPPED_ENV_VARS:
                self.assertNotIn(k, env)
            rel = run_dir.relative_to(out / "cells").as_posix()
            calls.append(rel)
            _write_spend(run_dir / "spend.json", run_id=f"r-{len(calls)}")
            _write_transcript(run_dir / "transcript.raw.jsonl", tool_calls=3)
            _write_findings_db(run_dir / "knowledge.db", f"r-{len(calls)}", [])
            return {"exit_code": 0, "wall_seconds": 2.0, "timed_out": False}

        with mock.patch.dict(
            os.environ,
            _clean_vertex_env(MANTIS_MODEL="openai/x", MODEL_ID="openai/y", REASONING_EFFORT="low"),
            clear=True,
        ):
            res = matrix.run_matrix(spec, out, runner=_fake_runner, log=lambda s: None)
        self.assertEqual(res["ran"], 8)
        self.assertEqual(calls, [p["cell"] for p in dry["planned"]])
        self.assertTrue((out / "matrix_report.json").is_file())
        self.assertTrue((out / "matrix_report.md").is_file())

        # Resume skips all 8 graded cells.
        calls.clear()
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            res2 = matrix.run_matrix(spec, out, runner=_fake_runner, log=lambda s: None)
        self.assertEqual((res2["ran"], res2["skipped_graded"], calls), (0, 8, []))

        # Incompatible spec is refused before touching anything.
        other = matrix.parse_matrix_spec({
            "targets": [str(self.t1), str(self.t2)],
            "repeats": 2,
            "arms": [
                {"name": "a", "default_model": "vertex_ai/gemini-4-hydrogen"},
                {"name": "b", "default_model": "vertex_ai/gemini-3.8-flash", "fork": True},
            ],
        })
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            with self.assertRaises(RuntimeError):
                matrix.run_matrix(other, out, runner=_never, log=lambda s: None)

    def test_ungraded_vs_cap_hit_retries_and_no_zero_cost_pollution(self) -> None:
        spec = matrix.parse_matrix_spec({
            "target": str(self.t1),
            "repeats": 2,
            "max_attempts": 2,
            "arms": [
                {"name": "partial"},
                {"name": "dead"},
                {"name": "flaky"},
            ],
        })
        out = self.tmp / "out"
        attempts: dict[str, int] = {}

        def _runner(target, wf_path, run_dir, settings, *, env):
            rel = run_dir.relative_to(out / "cells").as_posix()
            attempts[rel] = attempts.get(rel, 0) + 1
            if rel == "t1/partial/r0":
                # Graceful budget pause (exit 2) -> graded cap_hit.
                _write_spend(
                    run_dir / "spend.json",
                    tokens=550,
                    fresh_tokens=500,
                    cached_tokens=500,
                    prompt_tokens=800,
                    output_tokens=200,
                    reasoning_tokens=50,
                    llm_calls=4,
                    pause_trigger="token_budget",
                    exit_code=2,
                )
                _write_transcript(run_dir / "transcript.raw.jsonl", tool_calls=6)
                _write_findings_db(run_dir / "knowledge.db", "run-1", [
                    {"filepath": "app.py", "title": "SQLi", "cwe": "CWE-89", "status": "static_confirmed", "severity": "high", "line_numbers": [10]},
                ])
                return {"exit_code": 2, "wall_seconds": 10.0, "timed_out": False}
            if rel == "t1/partial/r1":
                # Crash reporting 0 tokens -> ungraded, MUST NOT pull mean down to 500!
                _write_spend(run_dir / "spend.json", tokens=0, fresh_tokens=0, cached_tokens=0, llm_calls=0, exit_code=1)
                return {"exit_code": 1, "wall_seconds": 0.1, "timed_out": False}
            if rel.startswith("t1/dead/"):
                _write_spend(run_dir / "spend.json", tokens=0, fresh_tokens=0, cached_tokens=0, llm_calls=0)
                return {"exit_code": -1, "wall_seconds": 30.0, "timed_out": True}
            # flaky: fails first attempt (leaving stale transcript & session DB), succeeds on retry.
            stale_session_files = (
                "sessions.db",
                "sessions.db-wal",
                "sessions.db-shm",
                "sessions.db-journal",
            )
            if attempts[rel] == 1:
                _write_transcript(run_dir / "transcript.raw.jsonl", tool_calls=99)
                for sname in stale_session_files:
                    (run_dir / sname).write_bytes(b"stale")
                return {"exit_code": 1, "wall_seconds": 1.0, "timed_out": False}
            self.assertFalse((run_dir / "transcript.raw.jsonl").exists(), "stale transcript must be cleared")
            for sname in stale_session_files:
                self.assertFalse((run_dir / sname).exists(), f"stale {sname} must be cleared")
            _write_spend(run_dir / "spend.json", tokens=200, fresh_tokens=200, cached_tokens=0, llm_calls=2)
            _write_transcript(run_dir / "transcript.raw.jsonl", tool_calls=2)
            return {"exit_code": 0, "wall_seconds": 5.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(spec, out, runner=_runner, log=lambda s: None)

        report = json.loads((out / "matrix_report.json").read_text())
        partial = report["arm_summaries"]["partial"]
        self.assertEqual((partial["graded"], partial["ungraded"], partial["cap_hit"]), (1, 1, 1))
        self.assertEqual(partial["mean_total_tokens"], 1000.0)
        self.assertEqual(partial["mean_billed_tokens"], 550.0)
        self.assertEqual(partial["mean_prompt_tokens"], 800.0)
        self.assertEqual(partial["mean_cached_tokens"], 500.0)
        self.assertEqual(partial["mean_output_tokens"], 200.0)
        self.assertEqual(partial["mean_reasoning_tokens"], 50.0)
        self.assertEqual(partial["mean_llm_calls"], 4.0)
        self.assertEqual(partial["mean_tool_calls"], 6.0)
        self.assertEqual(partial["mean_wall_seconds"], 10.0)
        self.assertEqual(partial["evidence"]["mean_score"], 1.25)

        dead = report["arm_summaries"]["dead"]
        self.assertEqual((dead["graded"], dead["ungraded"], dead["cap_hit"]), (0, 2, 0))
        self.assertIsNone(dead["mean_total_tokens"])
        self.assertIsNone(dead["mean_billed_tokens"])
        self.assertIsNone(dead["sum_total_tokens"])
        self.assertIsNone(dead["evidence"]["mean_score"])

        flaky = report["arm_summaries"]["flaky"]
        self.assertEqual((flaky["graded"], flaky["ungraded"]), (2, 0))
        self.assertEqual(flaky["mean_tool_calls"], 2.0)

        # Resume with same max_attempts=2 skips graded AND exhausted; bumping to 3 retries ungraded only.
        seen_resume: list[str] = []

        def _resume_runner(target, wf_path, run_dir, settings, *, env):
            seen_resume.append(run_dir.relative_to(out / "cells").as_posix())
            _write_spend(run_dir / "spend.json", tokens=100, fresh_tokens=100, cached_tokens=0)
            return {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            r_same = matrix.run_matrix(spec, out, runner=_resume_runner, log=lambda s: None)
        self.assertEqual((r_same["ran"], r_same["skipped_graded"], r_same["skipped_exhausted"]), (0, 3, 3))

        spec3 = matrix.MatrixSpec(
            targets=spec.targets, arms=spec.arms, base_workflow=spec.base_workflow,
            repeats=spec.repeats, max_attempts=3, shared=spec.shared,
        )
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            r_bump = matrix.run_matrix(spec3, out, runner=_resume_runner, log=lambda s: None)
        self.assertEqual(r_bump["skipped_graded"], 3)
        self.assertEqual(sorted(seen_resume), ["t1/dead/r0", "t1/dead/r1", "t1/partial/r1"])

    def test_answer_key_exclusion_out_inside_target_and_holdout_guard(self) -> None:
        (self.t1 / "ground_truth.json").write_text(json.dumps(_sample_ground_truth()), encoding="utf-8")
        (self.t1 / "custom_answers.json").write_text(json.dumps(_sample_ground_truth()), encoding="utf-8")
        ext_gt = self.tmp / "ext_ground_truth.json"
        ext_gt.write_text(json.dumps(_sample_ground_truth()), encoding="utf-8")
        (self.t1 / "alias.json").symlink_to(ext_gt)

        spec = matrix.parse_matrix_spec({
            "target": str(self.t1),
            "ground_truth": str(self.t1 / "custom_answers.json"),
            "arms": [{"name": "a"}],
        })
        # --out inside target is refused.
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            with self.assertRaises(ValueError):
                matrix.run_matrix(spec, self.t1 / "runs", dry_run=True, log=lambda s: None)

        seen_targets: list[Path] = []

        def _runner(target, wf_path, run_dir, settings, *, env):
            seen_targets.append(Path(target))
            self.assertTrue((Path(target) / "app.py").is_file())
            self.assertFalse((Path(target) / "ground_truth.json").exists())
            self.assertFalse((Path(target) / "custom_answers.json").exists())
            self.assertFalse((Path(target) / "alias.json").exists())
            self.assertFalse((Path(target) / "alias.json").is_symlink())
            _write_spend(run_dir / "spend.json")
            return {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False}

        out = self.tmp / "out"
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(spec, out, runner=_runner, log=lambda s: None)
        self.assertEqual(len(seen_targets), 1)
        self.assertNotEqual(seen_targets[0].resolve(), self.t1.resolve())
        # Original target stays untouched.
        self.assertTrue((self.t1 / "ground_truth.json").is_file())

        # Single-file answer key is refused.
        file_spec = matrix.parse_matrix_spec({
            "target": str(self.t1 / "ground_truth.json"),
            "arms": [{"name": "a"}],
        })
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            with self.assertRaises(ValueError):
                matrix.run_matrix(file_spec, self.tmp / "out-file", dry_run=True, log=lambda s: None)

        # Single-file target is staged alone so main.py's parent-dir jail cannot
        # see sibling answer keys or a sibling --out directory.
        single_src = self.t1 / "app.py"
        single_spec = matrix.parse_matrix_spec({
            "target": str(single_src),
            "ground_truth": str(self.t1 / "custom_answers.json"),
            "arms": [{"name": "a"}],
        })
        single_out = self.t1 / "out-single"
        expected_staged = single_out.resolve() / "targets" / "app.py" / "app.py"
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            with self.assertRaises(ValueError):
                matrix.run_matrix(single_spec, single_src, dry_run=True, log=lambda s: None)
            dry_single = matrix.run_matrix(single_spec, single_out, dry_run=True, log=lambda s: None)
        self.assertIn(str(expected_staged), dry_single["planned"][0]["command"])
        self.assertFalse(expected_staged.exists(), "dry-run must not copy single-file target")

        seen_single: list[Path] = []

        def _single_runner(target, wf_path, run_dir, settings, *, env):
            tp = Path(target)
            seen_single.append(tp)
            self.assertEqual(tp.resolve(), expected_staged)
            self.assertEqual(tp.read_text(encoding="utf-8"), single_src.read_text(encoding="utf-8"))
            self.assertEqual([p.name for p in tp.parent.iterdir()], ["app.py"])
            _write_spend(run_dir / "spend.json")
            return {"exit_code": 0, "wall_seconds": 1.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(single_spec, single_out, runner=_single_runner, log=lambda s: None)
        self.assertEqual(len(seen_single), 1)

        # Holdout ground truth requires --confirm-holdout (including sibling of a single-file target).
        holdout_gt = self.tmp / "holdout.json"
        holdout_gt.write_text(json.dumps(_sample_ground_truth(holdout=True)), encoding="utf-8")
        h_spec = matrix.parse_matrix_spec({
            "target": str(self.t2),
            "ground_truth": str(holdout_gt),
            "arms": [{"name": "a"}],
        })
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            with self.assertRaises(research_targets.HoldoutViolation):
                matrix.run_matrix(h_spec, self.tmp / "out-h1", dry_run=True, log=lambda s: None)
            matrix.run_matrix(h_spec, self.tmp / "out-h2", dry_run=True, confirm_holdout=True, log=lambda s: None)
        manifest = json.loads((self.tmp / "out-h2" / "manifest.json").read_text())
        self.assertTrue(manifest["holdout"])

        (self.t2 / "ground_truth.json").write_text(json.dumps(_sample_ground_truth(holdout=True)), encoding="utf-8")
        h_file_spec = matrix.parse_matrix_spec({
            "target": str(self.t2 / "app.py"),
            "arms": [{"name": "a"}],
        })
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            with self.assertRaises(research_targets.HoldoutViolation):
                matrix.run_matrix(h_file_spec, self.tmp / "out-hf1", dry_run=True, log=lambda s: None)
            matrix.run_matrix(h_file_spec, self.tmp / "out-hf2", dry_run=True, confirm_holdout=True, log=lambda s: None)
        self.assertTrue(json.loads((self.tmp / "out-hf2" / "manifest.json").read_text())["holdout"])


class MatrixMatchingAndCompareTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="mantis_matrix_cmp_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_deterministic_matching_line_proximity_and_disagreements(self) -> None:
        cells = [
            {
                "target": "t1",
                "arm": "a",
                "repeat": 0,
                "graded": True,
                "findings": [
                    {"filepath": "./src/app.py", "cwe": "CWE-89", "line_numbers": [10, 12], "title": "SQLi one", "status": "static_confirmed", "severity": "high"},
                    {"filepath": "src/app.py", "cwe": "CWE-89", "line_numbers": [200], "title": "SQLi far", "status": "reported", "severity": "medium"},
                    {"filepath": "src/app.py", "cwe": "CWE-89", "line_numbers": [11], "title": "dup", "status": "duplicate_merged", "severity": "low"},
                    {"filepath": "src/auth.py", "cwe": "", "line_numbers": [5], "title": "Missing owner check on delete route", "status": "confirmed", "severity": "high"},
                    {"filepath": "src/one.py", "cwe": "CWE-22", "line_numbers": [40], "title": "Traversal", "status": "confirmed", "severity": "medium"},
                ],
            },
            {
                "target": "t1",
                "arm": "b",
                "repeat": 0,
                "graded": True,
                "findings": [
                    # Within 20 lines of [10, 12] (30 - 12 = 18), normalized CWE & path, disagrees on status & severity.
                    {"filepath": "src\\app.py", "cwe": "cwe-089: SQL Injection", "line_numbers": [30], "title": "SQL injection", "status": "false_positive", "severity": "low"},
                    # 45 is within 20 of 30, NOT within 20 of [10, 12] -> must NOT transitively chain!
                    {"filepath": "src/app.py", "cwe": "CWE-89", "line_numbers": [45], "title": "SQLi mid", "status": "reported", "severity": "medium"},
                    # Matches title-prefix fallback.
                    {"filepath": "src/auth.py", "cwe": "", "line_numbers": [20], "title": "Missing owner check on delete route extra", "status": "confirmed", "severity": "high"},
                    # Lineless matches the single unambiguous CWE-22 cluster in src/one.py.
                    {"filepath": "src/one.py", "cwe": "CWE-22", "line_numbers": None, "title": "Path traversal", "status": "confirmed", "severity": "medium"},
                    # Lineless in src/app.py (multiple distant CWE-89 clusters) stays separate.
                    {"filepath": "src/app.py", "cwe": "CWE-89", "line_numbers": None, "title": "SQLi unknown line", "status": "reported", "severity": "medium"},
                ],
            },
            {
                # Ungraded cell must be ignored completely.
                "target": "t1",
                "arm": "b",
                "repeat": 1,
                "graded": False,
                "findings": [
                    {"filepath": "src/crash.py", "cwe": "CWE-78", "line_numbers": [1], "title": "Ghost"},
                ],
            },
        ]
        m1 = matrix.match_findings_across_arms(cells, ["a", "b"])
        m2 = matrix.match_findings_across_arms(list(reversed(cells)), ["a", "b"])
        self.assertEqual(m1, m2)
        # Shared: app.py@10-30, auth.py@5-20, one.py@40 (3).
        # Unique a: app.py@200 (1). Unique b: app.py@45, app.py@L? (2).
        self.assertEqual(len(m1["shared"]), 3)
        self.assertEqual(len(m1["unique_to_arm"]["a"]), 1)
        self.assertEqual(len(m1["unique_to_arm"]["b"]), 2)
        self.assertEqual(m1["pairwise"][0]["shared"], 3)
        self.assertEqual(m1["pairwise"][0]["union"], 6)
        self.assertAlmostEqual(m1["pairwise"][0]["jaccard"], 0.5)
        self.assertEqual(len(m1["disagreements"]), 1)
        dg = m1["disagreements"][0]
        self.assertTrue(dg["status_disagreement"])
        self.assertTrue(dg["severity_disagreement"])
        self.assertEqual(dg["statuses_by_arm"], {"a": ["static_confirmed"], "b": ["false_positive"]})

        # Exact +-20 boundary: 10 vs 30 matches; 10 vs 31 stays separate.
        def _pair(line_b: int) -> dict[str, Any]:
            return matrix.match_findings_across_arms(
                [
                    {"target": "t", "arm": "a", "repeat": 0, "graded": True,
                     "findings": [{"filepath": "x.py", "cwe": "CWE-89", "line_numbers": [10]}]},
                    {"target": "t", "arm": "b", "repeat": 0, "graded": True,
                     "findings": [{"filepath": "x.py", "cwe": "CWE-89", "line_numbers": [line_b]}]},
                ],
                ["a", "b"],
            )

        self.assertEqual(len(_pair(30)["shared"]), 1)
        self.assertEqual(len(_pair(31)["shared"]), 0)

    def test_funnel_fairness_warnings_sanitization_and_ground_truth_cli(self) -> None:
        t1 = self.tmp / "repo-a"
        t2 = self.tmp / "repo-b"
        for t in (t1, t2):
            t.mkdir()
            (t / "app.py").write_text("x = 1\n", encoding="utf-8")
            (t / "net.py").write_text("y = 2\n", encoding="utf-8")
            (t / "safe.py").write_text("z = 3\n", encoding="utf-8")

        # 1. Without ground truth: fork asymmetry + self-grading + repeats==1 + few targets + sanitization.
        fake_secret = "".join(["gh", "p_", "A" * 36])
        hostile_title = f"\x1b[31m<script>alert(1)</script><svg onload=x> | {fake_secret}\n# Fake"
        spec_no_gt = matrix.parse_matrix_spec({
            "target": str(t1),
            "repeats": 1,
            "arms": [
                {"name": "a", "default_model": "vertex_ai/gemini-4-hydrogen", "fork": True},
                {"name": "b", "default_model": "vertex_ai/claude-opus-5-5", "fork": False},
            ],
        })
        out1 = self.tmp / "out1"

        def _runner_no_gt(target, wf_path, run_dir, settings, *, env):
            arm = run_dir.parent.name
            _write_spend(
                run_dir / "spend.json",
                nodes=["architect", "researcher"],
                campaigns=[{"nodes": ["researcher", "reviewer"]}],
            )
            if arm == "a":
                _write_findings_db(run_dir / "knowledge.db", "run-1", [
                    {"filepath": "app.py", "title": hostile_title, "cwe": "CWE-89", "status": "reported", "line_numbers": [10]},
                    {"filepath": "app.py", "title": "dup", "cwe": "CWE-89", "status": "duplicate_merged", "line_numbers": [10]},
                    {"filepath": "b.py", "title": "c", "cwe": "CWE-22", "status": "static_confirmed", "line_numbers": [1]},
                    {"filepath": "c.py", "title": "v", "cwe": "CWE-79", "status": "viable", "line_numbers": [1]},
                    {"filepath": "d.py", "title": "r", "cwe": "CWE-78", "status": "dynamic_confirmed", "line_numbers": [1]},
                    {"filepath": "e.py", "title": "p", "cwe": "CWE-94", "status": "patch_verified", "line_numbers": [1]},
                    {"filepath": "f.py", "title": "fp", "cwe": "CWE-20", "status": "false_positive", "line_numbers": [1]},
                ])
            else:
                _write_findings_db(run_dir / "knowledge.db", "run-1", [])
            return {"exit_code": 0, "wall_seconds": 3.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(spec_no_gt, out1, runner=_runner_no_gt, log=lambda s: None)

        rep1 = json.loads((out1 / "matrix_report.json").read_text())
        md1 = (out1 / "matrix_report.md").read_text()
        self.assertNotIn("winner", rep1)
        self.assertIsNone(rep1["ground_truth"])
        fn_a = rep1["funnels"]["a"]
        self.assertEqual(
            (fn_a["total"], fn_a["reported"], fn_a["deduped_merged"], fn_a["confirmed"],
             fn_a["viable"], fn_a["reproduced"], fn_a["patch_verified"], fn_a["dismissed"]),
            (7, 1, 1, 1, 1, 1, 1, 1),
        )
        self.assertEqual(fn_a["stages_reached"], {"architect": 1, "researcher": 1, "reviewer": 1})

        joined_w = "\n".join(rep1["warnings"])
        self.assertIn("Fork asymmetry", joined_w)
        self.assertIn("Self-grading risk", joined_w)
        self.assertIn("repeats == 1", joined_w)
        self.assertIn("Few targets", joined_w)

        # Sanitization checks on markdown and JSON.
        self.assertNotIn("\x1b", md1)
        self.assertNotIn("<script>", md1)
        self.assertNotIn("<svg", md1)
        self.assertNotIn(fake_secret, md1)
        self.assertIn("[REDACTED_GITHUB_PAT]", md1)
        self.assertIn("&#124;", md1)
        self.assertNotIn(fake_secret, (out1 / "matrix_report.json").read_text())

        # Pinning reviewer/critic/reproducer clears the self-grading warning.
        pinned_shared = matrix.SharedSpec(
            pin_stages={
                st: matrix.StageOverride(model="vertex_ai/gemini-4-hydrogen", reasoning_effort="medium")
                for st in matrix.JUDGE_STAGE_IDS
            }
        )
        meta_a = matrix.extract_arm_meta(
            matrix.compile_arm_workflow(matrix.ArmSpec(name="a", default_model="vertex_ai/gemini-4-hydrogen"), pinned_shared)
        )
        meta_b = matrix.extract_arm_meta(
            matrix.compile_arm_workflow(matrix.ArmSpec(name="b", default_model="vertex_ai/claude-opus-5-5"), pinned_shared)
        )
        pinned_w = matrix.compute_fairness_warnings(
            arms=["a", "b"],
            arms_meta={"a": meta_a, "b": meta_b},
            targets=["t1"],
            targets_with_gt=[],
            repeats=2,
            arm_summaries={"a": {"ungraded": 0, "cap_hit": 0}, "b": {"ungraded": 0, "cap_hit": 0}},
        )
        self.assertFalse(any("Self-grading risk" in w for w in pinned_w))

        # 2. With ground truth across 2 targets x 2 repeats + CLI compare.
        gt_path = self.tmp / "gt.json"
        gt_path.write_text(json.dumps(_sample_ground_truth()), encoding="utf-8")
        spec_gt = matrix.parse_matrix_spec({
            "targets": [
                {"path": str(t1), "ground_truth": str(gt_path)},
                {"path": str(t2), "ground_truth": str(gt_path)},
            ],
            "repeats": 2,
            "arms": [
                {"name": "base", "default_model": "vertex_ai/gemini-4-hydrogen"},
                {"name": "cand", "default_model": "vertex_ai/claude-opus-5-5"},
            ],
        })
        out2 = self.tmp / "out2"

        def _runner_gt(target, wf_path, run_dir, settings, *, env):
            arm = run_dir.parent.name
            _write_spend(run_dir / "spend.json", tokens=1000, fresh_tokens=1000, cached_tokens=0)
            rows = [
                {"filepath": "app.py", "title": "SQL injection in query", "cwe": "CWE-89", "status": "static_confirmed", "line_numbers": [1]},
                # Dismissed decoy must not inflate active decoy_fp_rate.
                {"filepath": "safe.py", "title": "SQL injection decoy", "cwe": "CWE-89", "status": "false_positive", "line_numbers": [1]},
            ]
            if arm == "cand":
                rows.append(
                    {"filepath": "net.py", "title": "SSRF via fetch", "cwe": "CWE-918", "status": "static_confirmed", "line_numbers": [1]}
                )
            _write_findings_db(run_dir / "knowledge.db", "run-1", rows)
            return {"exit_code": 0, "wall_seconds": 4.0, "timed_out": False}

        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True):
            matrix.run_matrix(spec_gt, out2, runner=_runner_gt, log=lambda s: None)

        custom_json = self.tmp / "cmp.json"
        custom_md = self.tmp / "cmp.md"
        with contextlib.redirect_stdout(io.StringIO()):
            rc = matrix.main([
                "compare", str(out2),
                "--baseline", "base",
                "--json-out", str(custom_json),
                "--md-out", str(custom_md),
                "--n-boot", "200",
            ])
        self.assertEqual(rc, 0)
        rep2 = json.loads(custom_json.read_text())
        self.assertFalse(any("Self-grading risk" in w for w in rep2["warnings"]))
        gt_sec = rep2["ground_truth"]
        self.assertEqual(gt_sec["per_arm"]["base"]["mean_recall"], 0.5)
        self.assertEqual(gt_sec["per_arm"]["base"]["mean_decoy_fp_rate"], 0.0)
        self.assertEqual(gt_sec["per_arm"]["cand"]["mean_recall"], 1.0)
        comp = gt_sec["comparisons"][0]
        self.assertEqual(comp["n_targets_paired"], 2)
        self.assertAlmostEqual(comp["delta_recall_ci"]["mean"], 0.5)
        self.assertEqual(comp["aa_noise_floor"]["floor"], 0.0)
        self.assertAlmostEqual(comp["union_gain"]["mean_union_recall"], 1.0)
        self.assertEqual(comp["gate"]["verdict"], "PASS")
        self.assertIn("## Ground-Truth Scoring", custom_md.read_text())

        # Unknown --baseline exits non-zero; CLI run --dry-run succeeds.
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(matrix.main(["compare", str(out2), "--baseline", "nope"]), 1)
        spec_file = self.tmp / "cli.yaml"
        spec_file.write_text(f"target: {t1}\narms:\n  - name: base\n", encoding="utf-8")
        cli_out = self.tmp / "cli-out"
        with mock.patch.dict(os.environ, _clean_vertex_env(), clear=True), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(
                matrix.main(["run", "--spec", str(spec_file), "--out", str(cli_out), "--dry-run"]),
                0,
            )
        self.assertTrue((cli_out / "cells" / "repo-a" / "base" / "r0" / "workflow.json").is_file())


if __name__ == "__main__":
    unittest.main()
