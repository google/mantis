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

"""Tests for the optional Antigravity SDK backend (tool-parity mode).

Core suites execute without ``google-antigravity`` installed (including under
``MANTIS_CI_STRICT_DEPS=1``). Real-SDK integration tests are gated with
``unittest.skipUnless(HAS_ANTIGRAVITY, ...)``.
"""

from __future__ import annotations

import ast
import asyncio
import concurrent.futures
import contextlib
import importlib
import inspect
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import types as std_types
import typing
import unittest
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from google.adk.events.event import Event  # noqa: E402
from google.genai import types as genai_types  # noqa: E402
from pydantic import ValidationError  # noqa: E402

from core import antigravity_backend as agy_be  # noqa: E402
from core.antigravity_backend import budget as agy_budget  # noqa: E402
from core.antigravity_backend import storage as agy_storage  # noqa: E402
from core import graph_loader as gl  # noqa: E402
from core.budget import (  # noqa: E402
    BudgetConfig,
    BudgetController,
    BudgetExceededError,
    CampaignBudgetScope,
)
from core.config import (  # noqa: E402
    MantisAuthError,
    is_rate_limit_error,
    is_retryable_llm_error,
)
from core.context import RunContext, current_run_context  # noqa: E402
from core.database import init_db, read_findings, write_findings  # noqa: E402
from core.memory import recall_for_stage, record_reflection_output  # noqa: E402
from core.schemas import ReproVerdict, ReviewVerdict  # noqa: E402
from core.transcript import TranscriptWriter, read_transcript  # noqa: E402
from evals.evolve import surface  # noqa: E402

WORKFLOW_PATH = _REF_ROOT / "workflow.json"
HAS_ANTIGRAVITY = agy_be.is_antigravity_installed()


def _minimal_workflow(
    *,
    config_extra: dict | None = None,
    nodes: list[dict] | None = None,
    edges: list[dict] | None = None,
) -> dict:
    cfg = {
        "db_path": "knowledge.db",
        "retry_attempts": 1,
        "default_model": "vertex_ai/gemini-4-hydrogen",
        "reasoning_effort": "medium",
        "sandbox": {"type": "static-only", "options": {}},
    }
    if config_extra:
        cfg.update(config_extra)
    return {
        "name": "test_wf",
        "config": cfg,
        "nodes": nodes
        if nodes is not None
        else [
            {
                "id": "researcher",
                "type": "agent",
                "tools": ["read_file", "list_files", "get_findings"],
            }
        ],
        "edges": edges if edges is not None else [{"from": "START", "to": "researcher"}],
    }


def _write_json(path: Path, data: dict) -> str:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return str(path)


class LazyImportAndAvailabilityTest(unittest.TestCase):
    def test_core_imports_and_adk_load_do_not_import_antigravity(self):
        code = (
            "import sys; "
            f"sys.path.insert(0, {str(_REF_ROOT)!r}); "
            "import core.antigravity_backend, core.graph_loader, main, scripts.launch, evals.matrix; "
            f"core.graph_loader.load_workflow_from_json({str(WORKFLOW_PATH)!r}, load_local=False); "
            "loaded = [m for m in sys.modules if m == 'google.antigravity' "
            "or m.startswith('google.antigravity.') "
            "or m == 'google.adk.labs.antigravity' "
            "or m.startswith('google.adk.labs.antigravity.')]; "
            "assert not loaded, f'unexpectedly imported: {loaded}'"
        )
        env = dict(os.environ)
        env.setdefault("GOOGLE_CLOUD_PROJECT", "ci-offline-project")
        env["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
        env["LITELLM_MODE"] = "PRODUCTION"
        proc = subprocess.run(
            [sys.executable, "-P", "-c", code],
            cwd=str(_REF_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)

    def test_missing_sdk_fails_fast_with_install_command(self):
        real_import = importlib.import_module

        def _block(name: str, *args, **kwargs):
            if name == "google.antigravity" or name.startswith("google.antigravity."):
                raise ModuleNotFoundError("No module named 'google.antigravity'", name=name)
            return real_import(name, *args, **kwargs)

        with mock.patch("importlib.import_module", side_effect=_block):
            with self.assertRaises(agy_be.AntigravityUnavailableError) as cm:
                agy_be.require_antigravity_sdk()
            self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, str(cm.exception))
            self.assertIn("from reference/", str(cm.exception))
            self.assertIsInstance(cm.exception, ValueError)
            readme = (_REF_ROOT / "README.md").read_text(encoding="utf-8")
            self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, readme)
            self.assertTrue(agy_be.ANTIGRAVITY_INSTALL_CMD.startswith(".venv/bin/python3 -m pip install "))
            self.assertNotIn("reference/requirements-antigravity.txt", agy_be.ANTIGRAVITY_INSTALL_CMD)

            with self.assertRaises(agy_be.AntigravityUnavailableError) as cm2:
                agy_be.build_antigravity_agent(
                    name="researcher",
                    model_id="vertex_ai/gemini-4-hydrogen",
                )
            self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, str(cm2.exception))

    @unittest.skipIf(HAS_ANTIGRAVITY, "verifies real absence when google-antigravity is uninstalled")
    def test_uninstalled_sdk_fails_fast_in_graph_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            wf_path = _write_json(Path(tmp) / "wf.json", _minimal_workflow())
            with self.assertRaises(agy_be.AntigravityUnavailableError) as cm:
                gl.load_workflow_from_json(wf_path, load_local=False, sdk_override="antigravity")
            self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, str(cm.exception))

    def test_backend_source_never_calls_eval_preset(self):
        sources = sorted((_REF_ROOT / "core" / "antigravity_backend").rglob("*.py"))
        self.assertTrue(sources)
        for path in sources:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    self.assertNotEqual(node.func.attr, "eval", path.name)


class ModelRoutingTest(unittest.TestCase):
    def test_supported_routes(self):
        r1 = agy_be.classify_antigravity_model("vertex_ai/gemini-4-hydrogen")
        self.assertEqual((r1.kind, r1.model_name, r1.api_base), ("vertex_gemini", "gemini-4-hydrogen", None))

        r2 = agy_be.classify_antigravity_model(
            "vertex_ai/gemini-3.8-flash", api_base="https://proxy.example/v1"
        )
        self.assertEqual(
            (r2.kind, r2.model_name, r2.api_base),
            ("vertex_gemini", "gemini-3.8-flash", "https://proxy.example/v1"),
        )

        r3 = agy_be.classify_antigravity_model("gemini/gemini-3.8-flash")
        self.assertEqual((r3.kind, r3.model_name, r3.api_base), ("gemini_api", "gemini-3.8-flash", None))

        r4 = agy_be.classify_antigravity_model(
            "openai/my-local-model", api_base="http://127.0.0.1:11434/v1"
        )
        self.assertEqual(
            (r4.kind, r4.model_name, r4.api_base),
            ("local_openai", "my-local-model", "http://127.0.0.1:11434/v1"),
        )

    def test_unsupported_routes_fail_fast(self):
        rejected = [
            ("anthropic/claude-opus-5-5", None),
            ("claude-opus-5-5", None),
            ("vertex_ai/claude-opus-5-5", None),
            ("vertex_ai/openai/zai-org/glm-5.2-maas", None),
            ("bedrock/anthropic.claude-3", None),
            ("openai/gpt-4o", None),
            ("openai/gpt-4o", "   "),
            ("gemini/", None),
            ("vertex_ai/gemini-", None),
            ("gemini-4-hydrogen", None),
        ]
        for model_id, api_base in rejected:
            with self.subTest(model_id=model_id, api_base=api_base):
                with self.assertRaises(ValueError) as cm:
                    agy_be.classify_antigravity_model(model_id, api_base=api_base, node_id="critic")
                self.assertIn('sdk: "adk"', str(cm.exception))
                self.assertIn("critic", str(cm.exception))

        with self.assertRaises(ValueError):
            agy_be.classify_antigravity_model("openai/", api_base="http://127.0.0.1:8000/v1")

    def test_loopback_and_local_openai_auth_warning(self):
        for url in ("http://127.0.0.1:8000/v1", "http://localhost:11434/v1", "http://[::1]:8080/v1", "http://127.0.0.2:9"):
            self.assertTrue(agy_be.is_loopback_url(url), url)
        for url in ("https://api.example.com/v1", "http://10.0.0.5:8000/v1", "", "not-a-url"):
            self.assertFalse(agy_be.is_loopback_url(url), url)

        local_route = agy_be.classify_antigravity_model(
            "openai/local", api_base="http://127.0.0.1:11434/v1"
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENAI_API_KEY", None)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                agy_be.warn_if_local_openai_unauthenticated(local_route, node_id="researcher")
            self.assertEqual(buf.getvalue(), "")

        sentinel_key = "".join(["dummy-", "token-", "value-999"])
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": sentinel_key}):
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                agy_be.warn_if_local_openai_unauthenticated(local_route, node_id="researcher")
            self.assertIn("OPENAI_API_KEY", buf.getvalue())
            self.assertIn("no API key", buf.getvalue())
            self.assertNotIn(sentinel_key, buf.getvalue())

        dummy_pw = "".join(["dummy-", "pw"])
        remote_route = agy_be.classify_antigravity_model(
            "openai/remote", api_base=f"https://user:{dummy_pw}@llm.example.invalid:8443/v1"
        )
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("OPENAI_API_KEY", None)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                agy_be.warn_if_local_openai_unauthenticated(remote_route, node_id="researcher")
            self.assertIn("not a loopback", buf.getvalue())
            self.assertIn("https://llm.example.invalid:8443/v1", buf.getvalue())
            self.assertNotIn(dummy_pw, buf.getvalue())

    def test_thinking_level_and_service_tier_mapping(self):
        fake_enum = std_types.SimpleNamespace(
            MINIMAL="minimal", LOW="low", MEDIUM="medium", HIGH="high", EXTRA_HIGH="xhigh"
        )
        self.assertIsNone(agy_be.map_thinking_level(None, fake_enum))
        self.assertIsNone(agy_be.map_thinking_level("none", fake_enum))
        self.assertEqual(agy_be.map_thinking_level("minimal", fake_enum), "minimal")
        self.assertEqual(agy_be.map_thinking_level("low", fake_enum), "low")
        self.assertEqual(agy_be.map_thinking_level("medium", fake_enum), "medium")
        self.assertEqual(agy_be.map_thinking_level("high", fake_enum), "high")
        # Without a model_id, or for Gemini models capped at high, clamp to high.
        self.assertEqual(agy_be.map_thinking_level("xhigh", fake_enum), "high")
        self.assertEqual(agy_be.map_thinking_level("max", fake_enum), "high")
        for capped in (
            "vertex_ai/gemini-4-carbon",
            "vertex_ai/gemini-4-argon",
            "vertex_ai/gemini-3.8-flash",
            "gemini/gemini-2.5-pro",
        ):
            for effort in ("xhigh", "max"):
                self.assertEqual(
                    agy_be.map_thinking_level(effort, fake_enum, model_id=capped),
                    "high",
                    (capped, effort),
                )
        for xhigh_model in (
            "vertex_ai/gemini-4-hydrogen",
            "gemini/gemini-4-hydrogen",
            "vertex_ai/gemini-4-neon",
            "vertex_ai/gemini-4-neon-cyber-permissive",
            "vertex_ai/gemini-helium",
            "gemini/gemini-helium",
        ):
            for effort in ("xhigh", "max"):
                self.assertEqual(
                    agy_be.map_thinking_level(effort, fake_enum, xhigh_model),
                    "xhigh",
                    (xhigh_model, effort),
                )
        legacy_enum = std_types.SimpleNamespace(HIGH="high")
        self.assertEqual(
            agy_be.map_thinking_level("xhigh", legacy_enum, "vertex_ai/gemini-4-neon"),
            "high",
        )
        with self.assertRaises(ValueError):
            agy_be.map_thinking_level("turbo", fake_enum)

        with mock.patch.dict(os.environ, {"VERTEX_FLEX": "1"}, clear=False):
            os.environ.pop("VERTEXAI_SERVICE_TIER", None)
            self.assertEqual(agy_be._resolve_service_tier_name("vertex_gemini", {}), "flex")
            self.assertIsNone(agy_be._resolve_service_tier_name("gemini_api", {}))

        with mock.patch.dict(os.environ, {"VERTEXAI_SERVICE_TIER": "priority"}, clear=False):
            os.environ.pop("VERTEX_FLEX", None)
            self.assertEqual(agy_be._resolve_service_tier_name("vertex_gemini", {}), "priority")

        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("VERTEX_FLEX", None)
            os.environ.pop("VERTEXAI_SERVICE_TIER", None)
            self.assertEqual(
                agy_be._resolve_service_tier_name("vertex_gemini", {}, {"flex": True}),
                "flex",
            )
            self.assertEqual(
                agy_be._resolve_service_tier_name(
                    "vertex_gemini",
                    {"extra_headers": {"X-Vertex-AI-LLM-Shared-Request-Type": "flex"}},
                ),
                "flex",
            )
            self.assertEqual(
                agy_be._resolve_service_tier_name("gemini_api", {}, {"service_tier": "flex"}),
                "flex",
            )


class CompactionAndBudgetHelpersTest(unittest.IsolatedAsyncioTestCase):
    def test_compaction_threshold_resolution(self):
        self.assertEqual(
            agy_be.resolve_antigravity_compaction_threshold("vertex_ai/gemini-4-hydrogen", 123_456),
            123_456,
        )
        for bad in (0, -5, True):
            with self.assertRaises(ValueError):
                agy_be.resolve_antigravity_compaction_threshold("vertex_ai/gemini-4-hydrogen", bad)

        with mock.patch.object(agy_budget, "_effective_context_window", return_value=1_000_000):
            self.assertEqual(
                agy_be.resolve_antigravity_compaction_threshold("vertex_ai/gemini-4-hydrogen"),
                800_000,
            )
        with mock.patch.object(agy_budget, "_effective_context_window", return_value=1):
            self.assertEqual(
                agy_be.resolve_antigravity_compaction_threshold("vertex_ai/gemini-4-hydrogen"),
                1,
            )
        with mock.patch.object(agy_budget, "_effective_context_window", return_value=None), \
             mock.patch.object(agy_budget, "resolve_input_token_cap", return_value=None):
            self.assertEqual(
                agy_be.resolve_antigravity_compaction_threshold("openai/unknown"),
                200_000,
            )
        with mock.patch("core.config.resolve_context_limit", return_value=None), \
             mock.patch.dict(os.environ, {"MANTIS_MAX_INPUT_TOKENS": "100000"}):
            self.assertEqual(
                agy_be.resolve_antigravity_compaction_threshold("openai/unknown"),
                80_000,
            )

    def test_compute_budget_limits_and_campaign_scope(self):
        self.assertEqual(agy_be.compute_antigravity_budget_limits(None).to_sdk_kwargs(), {})

        unlimited = BudgetController(
            BudgetConfig(max_tokens=0, max_llm_calls=0, max_node_tool_calls=0),
            run_id="r-unlim",
        )
        self.assertEqual(
            agy_be.compute_antigravity_budget_limits(unlimited, "researcher").to_sdk_kwargs(),
            {},
        )

        parent = BudgetController(
            BudgetConfig(max_tokens=10_000, max_llm_calls=20, max_node_tool_calls=15),
            run_id="r1",
        )
        parent.record_tokens(4_000)  # 6_000 remaining on run
        scope = CampaignBudgetScope(parent, max_tokens=2_500)
        scope.record_tokens(500, llm_calls=3)  # 2_000 remaining on campaign, 5_500 on run
        scope.record_step("researcher")
        scope.record_tool_call("researcher", "read_file")
        scope.record_tool_call("researcher", "list_files")

        limits = agy_be.compute_antigravity_budget_limits(scope, "researcher")
        self.assertEqual(limits.max_model_calls, 17)
        self.assertEqual(limits.max_tool_calls, 13)
        self.assertEqual(limits.max_total_tokens, 2_000)
        self.assertEqual(limits.token_trigger, "campaign_tokens")

        # When run budget is tighter than campaign budget, trigger is token_budget.
        parent.record_tokens(4_500)  # 1_000 remaining on run
        limits2 = agy_be.compute_antigravity_budget_limits(scope, "researcher")
        self.assertEqual(limits2.max_total_tokens, 1_000)
        self.assertEqual(limits2.token_trigger, "token_budget")

        # Exhausted LLM calls fails fast before spawning localharness.
        scope.campaign_llm_calls = 20
        with self.assertRaises(BudgetExceededError) as cm:
            agy_be.compute_antigravity_budget_limits(scope, "researcher")
        self.assertEqual(cm.exception.trigger, "llm_calls_limit")

        # Exhausted tool calls fails fast.
        scope.campaign_llm_calls = 3
        scope.node_tool_counts["researcher@1"] = 15
        with self.assertRaises(BudgetExceededError) as cm2:
            agy_be.compute_antigravity_budget_limits(scope, "researcher")
        self.assertEqual(cm2.exception.trigger, "node_tool_calls_ceiling")

    def test_record_tokens_llm_calls_backward_compatible(self):
        parent = BudgetController(BudgetConfig(max_tokens=100_000), run_id="r1")
        parent.record_tokens(1_000)
        self.assertEqual((parent.llm_calls, parent.campaign_llm_calls, parent.accumulated_tokens), (1, 1, 1_000))

        scope = CampaignBudgetScope(parent)
        scope.record_tokens(2_000, cached_count=1_000, prompt_count=1_500, output_count=500, reasoning_count=200, llm_calls=4)
        self.assertEqual(scope.llm_calls, 4)
        self.assertEqual(scope.campaign_llm_calls, 4)
        self.assertEqual(scope.accumulated_tokens, 1_100)
        self.assertEqual(parent.llm_calls, 5)
        # Parent campaign_llm_calls stays untouched in parallel mode.
        self.assertEqual(parent.campaign_llm_calls, 1)
        self.assertEqual(parent.accumulated_tokens, 2_100)

    def test_raise_for_stop_reason(self):
        for ok in (None, "", "UNSPECIFIED", "STOP_REASON_UNSPECIFIED", "STOP"):
            agy_be.raise_for_stop_reason(ok, node_id="researcher")

        cases = [
            ("MAX_MODEL_CALLS_EXCEEDED", "llm_calls_limit", "token_budget"),
            ("MAX_TOOL_CALLS_EXCEEDED", "node_tool_calls_ceiling", "token_budget"),
            ("MAX_INPUT_TOKENS_EXCEEDED", "token_budget", "token_budget"),
            ("MAX_OUTPUT_TOKENS_EXCEEDED", "token_budget", "token_budget"),
            ("MAX_TOTAL_TOKENS_EXCEEDED", "campaign_tokens", "campaign_tokens"),
        ]
        for reason, expected_trigger, tok_trigger in cases:
            bc = BudgetController(run_id="r-stop")
            limits = agy_be.AntigravityBudgetLimits(token_trigger=tok_trigger)
            with self.assertRaises(BudgetExceededError) as cm:
                agy_be.raise_for_stop_reason(
                    reason, node_id="reproducer", budget_controller=bc, budget_limits=limits
                )
            self.assertEqual(cm.exception.trigger, expected_trigger)
            self.assertEqual(bc.pause_trigger, expected_trigger)
            self.assertTrue(bc.is_paused)

        for quota in ("QUOTA_EXHAUSTED", "RESOURCE_EXHAUSTED"):
            with self.assertRaises(agy_be.AntigravityQuotaExhaustedError) as cm:
                agy_be.raise_for_stop_reason(quota, node_id="researcher")
            self.assertTrue(is_rate_limit_error(cm.exception))
            self.assertTrue(is_retryable_llm_error(cm.exception))

        with self.assertRaises(RuntimeError):
            agy_be.raise_for_stop_reason("ERROR", node_id="researcher")

        # ADK 2.17's NodeRunner invokes RetryConfig.should_retry directly.
        from google.adk.workflow import RetryConfig

        if hasattr(RetryConfig, "should_retry"):
            rcfg = RetryConfig(max_attempts=2)
            self.assertFalse(
                rcfg.should_retry(BudgetExceededError("token_budget", 10, 10, "r"), 1)
            )
            self.assertFalse(rcfg.should_retry(MantisAuthError("auth fail"), 1))
            self.assertTrue(
                rcfg.should_retry(gl.NodeContextExhausted("full", retryable=True), 5)
            )
            self.assertFalse(
                rcfg.should_retry(gl.NodeContextExhausted("full", retryable=False), 1)
            )
            self.assertTrue(
                rcfg.should_retry(agy_be.AntigravityQuotaExhaustedError("429"), 1)
            )
            self.assertFalse(
                rcfg.should_retry(agy_be.AntigravityQuotaExhaustedError("429"), 2)
            )

    async def test_drive_campaign_does_not_double_count_zero_usage_events(self):
        import main as mantis_main

        zero = genai_types.GenerateContentResponseUsageMetadata(total_token_count=0)
        ev_fc = Event(
            invocation_id="inv-1",
            author="researcher",
            content=genai_types.Content(
                role="model",
                parts=[
                    genai_types.Part(text="t" * 400, thought=True),
                    genai_types.Part(
                        function_call=genai_types.FunctionCall(
                            id="c1", name="list_files", args={"directory": "."}
                        )
                    ),
                ],
            ),
            usage_metadata=zero,
        )
        ev_fc.node_info.path = "wf@1/researcher@1"
        ev_fr = Event(
            invocation_id="inv-1",
            author="researcher",
            content=genai_types.Content(
                role="user",
                parts=[
                    genai_types.Part(
                        function_response=genai_types.FunctionResponse(
                            id="c1", name="list_files", response={"result": "app.py"}
                        )
                    )
                ],
            ),
            usage_metadata=zero,
        )
        ev_fr.node_info.path = "wf@1/researcher@1"
        ev_text = Event(
            invocation_id="inv-1",
            author="researcher",
            content=genai_types.Content(
                role="model",
                parts=[genai_types.Part.from_text(text="x" * 2000)],
            ),
            usage_metadata=zero,
        )
        ev_text.node_info.path = "wf@1/researcher@1"
        ev_usage = Event(
            invocation_id="inv-1",
            author="researcher",
            usage_metadata=genai_types.GenerateContentResponseUsageMetadata(
                prompt_token_count=800,
                cached_content_token_count=600,
                candidates_token_count=50,
                thoughts_token_count=150,
                total_token_count=1000,
            ),
            custom_metadata={
                agy_be.META_LLM_CALLS: 3,
                agy_be.META_CANDIDATES_EXCLUDE_THOUGHTS: True,
            },
        )
        ev_usage.node_info.path = "wf@1/researcher@1"

        events = [ev_fc, ev_fr, ev_text, ev_usage]

        class _FakeRunner:
            agent = std_types.SimpleNamespace(name="wf")

            async def run_async(self, **_kwargs):
                for ev in events:
                    yield ev

        bc = BudgetController(BudgetConfig(max_tokens=100_000, cache_discount=0.1), run_id="r-dc")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            had_err = await mantis_main._drive_campaign(
                _FakeRunner(),
                "s1",
                None,
                None,
                filepath="/tmp/target",
                run_id="r-dc",
                db_path="",
                status_map={},
                budget_controller=bc,
                transcript=None,
            )
        self.assertFalse(had_err)
        # 1000 total - 600 cached = 400 fresh; 400 + 600 * 0.1 = 460 (no len(text)//4!).
        self.assertEqual(bc.accumulated_tokens, 460)
        self.assertEqual(bc.fresh_tokens, 400)
        self.assertEqual(bc.cached_tokens, 600)
        self.assertEqual(bc.prompt_tokens, 800)
        self.assertEqual(bc.output_tokens, 200)
        self.assertEqual(bc.reasoning_tokens, 150)
        self.assertEqual(bc.llm_calls, 3)
        self.assertEqual(bc.spend_snapshot()["reasoning_share"], 0.75)

        # Resume rehydration also counts mantis_llm_calls and ignores zero-usage events.
        rc = RunContext(jail_dir="/tmp/target", db_path="", run_id="r-dc")
        fake_sess = std_types.SimpleNamespace(events=events)
        mantis_main._rehydrate_session_metrics(
            fake_sess, _FakeRunner(), budget_controller=bc, run_ctx=rc
        )
        self.assertEqual(rc.pre_pause_tokens, 460)
        self.assertEqual(rc.pre_pause_llm_calls, 3)


class IsolatedTurnDirsTest(unittest.TestCase):
    def test_creates_private_dirs_outside_target_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp).resolve()
            jail = tmp_p / "target"
            jail.mkdir()
            db_dir = tmp_p / "db"
            db_dir.mkdir()
            rc = RunContext(
                jail_dir=str(jail),
                db_path=str(db_dir / "knowledge.db"),
                target_file=str(jail),
                run_id="../../weird run!",
            )
            home_agy = Path(os.path.realpath(str(Path.home() / ".gemini" / "antigravity")))
            with agy_be.isolated_turn_dirs(rc, "../researcher") as (app_data, save_dir):
                app_p, save_p = Path(app_data), Path(save_dir)
                self.assertTrue(app_p.is_absolute() and app_p.is_dir())
                self.assertTrue(save_p.is_absolute() and save_p.is_dir())
                self.assertNotEqual(app_p, save_p)
                self.assertEqual(stat.S_IMODE(app_p.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(save_p.stat().st_mode), 0o700)
                self.assertFalse(agy_be._is_within(app_p, jail))
                self.assertFalse(agy_be._is_within(save_p, jail))
                self.assertFalse(agy_be._is_within(app_p, home_agy))
                self.assertFalse(agy_be._is_within(save_p, home_agy))
                root_p = app_p.parent
                self.assertNotIn("..", root_p.name)
            self.assertFalse(root_p.exists())

    def test_falls_back_when_tempdir_is_inside_or_symlinked_to_jail(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp).resolve()
            jail = tmp_p / "target"
            jail.mkdir()
            link_to_jail = tmp_p / "tmp_link"
            link_to_jail.symlink_to(jail)
            safe_db_dir = tmp_p / "safe_state"
            safe_db_dir.mkdir()
            rc = RunContext(
                jail_dir=str(jail),
                db_path=str(safe_db_dir / "knowledge.db"),
                run_id="r1",
            )
            for bad_tmp in (str(jail), str(link_to_jail)):
                with mock.patch("tempfile.gettempdir", return_value=bad_tmp):
                    with agy_be.isolated_turn_dirs(rc, "researcher") as (app_data, save_dir):
                        self.assertTrue(agy_be._is_within(Path(app_data), safe_db_dir))
                        self.assertFalse(agy_be._is_within(Path(app_data), jail))
                        self.assertFalse(agy_be._is_within(Path(save_dir), jail))

    def test_fails_closed_when_no_safe_parent_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp).resolve()
            jail = tmp_p / "target"
            jail.mkdir()
            rc = RunContext(
                jail_dir=str(jail),
                db_path=str(jail / "knowledge.db"),
                run_id="r1",
            )
            with mock.patch("tempfile.gettempdir", return_value=str(jail)), \
                 mock.patch.object(agy_storage, "workspace_dir", return_value=jail):
                with self.assertRaises(PermissionError):
                    with agy_be.isolated_turn_dirs(rc, "researcher"):
                        pass


class ToolWrapperTest(unittest.IsolatedAsyncioTestCase):
    def test_preserves_metadata_signature_and_resolved_hints(self):
        from tools.research_tools import report_findings
        from tools.sandbox_tools import run_sandbox_with_evidence

        w_sync = agy_be.wrap_mantis_tool(
            report_findings, node_id="researcher", allowed_tools=["report_findings"]
        )
        self.assertFalse(inspect.iscoroutinefunction(w_sync))
        self.assertEqual(w_sync.__name__, "report_findings")
        self.assertEqual(w_sync.__doc__, report_findings.__doc__)
        self.assertEqual(
            list(inspect.signature(w_sync).parameters),
            list(inspect.signature(report_findings).parameters),
        )
        self.assertEqual(
            typing.get_type_hints(w_sync),
            typing.get_type_hints(report_findings),
        )

        w_async = agy_be.wrap_mantis_tool(
            run_sandbox_with_evidence,
            node_id="reproducer",
            allowed_tools=["run_sandbox_with_evidence"],
        )
        self.assertTrue(inspect.iscoroutinefunction(w_async))
        self.assertEqual(w_async.__name__, "run_sandbox_with_evidence")
        sig = inspect.signature(w_async, follow_wrapped=False)
        # Deferred string annotations from `from __future__ import annotations` are resolved.
        self.assertNotIsInstance(sig.parameters["sentinel_path"].annotation, str)
        self.assertNotIsInstance(sig.return_annotation, str)

    def test_binds_run_context_in_fresh_thread_and_stamps_active_node(self):
        rc = RunContext(jail_dir="/tmp/j", db_path="", run_id="r-ctx", active_node="chainer")
        seen: list[tuple[str, str, object]] = []

        def probe(x: int) -> str:
            """Probe tool."""
            cur = current_run_context.get()
            seen.append((cur.run_id, cur.active_node, cur.patch_applied))
            return f"ok:{x}"

        wrapped = agy_be.wrap_mantis_tool(
            probe, node_id="patcher", allowed_tools=["probe"], run_ctx=rc
        )

        def _run_in_clean_thread():
            before = current_run_context.get()
            out = wrapped(7)
            after = current_run_context.get()
            return before, out, after

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            before, out, after = pool.submit(_run_in_clean_thread).result()
        self.assertIsNone(before)
        self.assertIsNone(after)
        self.assertEqual(out, "ok:7")
        self.assertEqual(seen, [("r-ctx", "patcher", False)])

    def test_enforces_allowlist_bounds_output_and_steers_repeat_reads(self):
        called = []

        def forbidden() -> str:
            """Should not execute."""
            called.append(True)
            return "nope"

        w_forb = agy_be.wrap_mantis_tool(
            forbidden, node_id="critic", allowed_tools=["read_file"]
        )
        res = w_forb()
        self.assertEqual(called, [])
        self.assertIn("not permitted in stage 'critic'", res["error"])

        bc = BudgetController(run_id="r-guard")
        rc = RunContext(jail_dir="/tmp/j", db_path="", run_id="r-guard", budget_controller=bc)

        def read_file(filepath: str, start_line: int = 0, end_line: int = 0) -> str:
            """Reads a file."""
            del filepath, start_line, end_line
            return "A" * 50_000

        w_read = agy_be.wrap_mantis_tool(
            read_file,
            node_id="researcher",
            allowed_tools=["read_file", "find_symbol"],
            run_ctx=rc,
            model="vertex_ai/gemini-4-hydrogen",
        )
        with mock.patch("core.config.resolve_tool_response_char_cap", return_value=10_000), \
             contextlib.redirect_stderr(io.StringIO()):
            out1 = w_read("src/app.py")
            out2 = w_read("src/app.py")
            out3 = w_read("src/app.py")
        self.assertIn("[MANTIS TRUNCATION:", out1)
        self.assertNotIn("[HARNESS STEERING HINT:", out2)
        self.assertIn("[HARNESS STEERING HINT:", out3)
        self.assertEqual(bc.observations.get("tool_result_cuts"), 3)

    async def test_scrubs_and_caps_errors_without_swallowing_control_exceptions(self):
        fake_secret = "".join(["AI", "za", "0" * 35])

        def boom_secret() -> str:
            """Fails with a secret."""
            raise RuntimeError(f"leaked {fake_secret} " + ("z" * 1000))

        w_boom = agy_be.wrap_mantis_tool(
            boom_secret, node_id="researcher", allowed_tools=["boom_secret"]
        )
        with contextlib.redirect_stderr(io.StringIO()):
            err = w_boom()
        self.assertNotIn(fake_secret, err["error"])
        self.assertIn("[REDACTED_GOOGLE_API_KEY]", err["error"])
        self.assertLess(len(err["error"]), 600)

        for exc in (
            BudgetExceededError("token_budget", 10, 10, "r1"),
            MantisAuthError("bad creds"),
            asyncio.CancelledError(),
            KeyboardInterrupt(),
        ):
            recorded: list[BaseException] = []

            async def boom_ctrl(e=exc) -> str:
                """Raises control-plane error."""
                raise e

            w_ctrl = agy_be.wrap_mantis_tool(
                boom_ctrl,
                node_id="researcher",
                allowed_tools=["boom_ctrl"],
                on_control_error=recorded.append,
            )
            with self.assertRaises(type(exc)):
                await w_ctrl()
            self.assertEqual(recorded, [exc])


class ConfigCliSurfaceAndFingerprintTest(unittest.TestCase):
    def test_schema_defaults_and_overlay(self):
        from scripts import configure

        self.assertEqual(gl.GlobalConfig().sdk, "adk")
        self.assertEqual(gl.GlobalConfig(sdk="antigravity").sdk, "antigravity")
        with self.assertRaises(ValidationError):
            gl.GlobalConfig(sdk="unknown")  # type: ignore[arg-type]

        node = gl.AgentNode(id="researcher", type="agent")
        self.assertIsNone(node.sdk)
        self.assertEqual(gl.AgentNode(id="researcher", type="agent", sdk="antigravity").sdk, "antigravity")
        with self.assertRaises(ValidationError):
            gl.AgentNode(id="researcher", type="agent", sdk="other")  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory() as tmp:
            wf_p = Path(tmp) / "workflow.json"
            _write_json(wf_p, _minimal_workflow())
            local_p = Path(tmp) / "workflow.local.json"
            _write_json(local_p, {"sdk": "antigravity"})
            raw, _ = gl.load_raw_workflow_with_overlay(str(wf_p), load_local=True)
            self.assertEqual(raw["config"]["sdk"], "antigravity")
            cfg_dict = configure.load_workflow_dict(str(wf_p), load_local=True)
            self.assertEqual(cfg_dict["config"]["sdk"], "antigravity")

            _write_json(local_p, {"config": {"sdk": "antigravity"}})
            raw2, _ = gl.load_raw_workflow_with_overlay(str(wf_p), load_local=True)
            self.assertEqual(raw2["config"]["sdk"], "antigravity")

    def test_cli_parser_sdk_and_stage_sdk(self):
        from scripts import launch

        parser = launch.build_parser()
        args = parser.parse_args([
            ".",
            "--sdk",
            "antigravity",
            "--stage-sdk",
            "researcher=adk",
            "--stage-sdk",
            "researcher=antigravity",
            "--stage-sdk",
            "critic=adk",
        ])
        self.assertEqual(args.sdk, "antigravity")
        parsed = launch.parse_stage_sdk_overrides(args.stage_sdk)
        self.assertEqual(parsed, {"researcher": "antigravity", "critic": "adk"})

        for bad in ("researcher", "=adk", "researcher=", "researcher=bogus"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    launch.parse_stage_sdk_overrides([bad])

        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            parser.parse_args([".", "--sdk", "bogus"])
        self.assertEqual(cm.exception.code, 64)

    def test_graph_loader_sdk_precedence_validation_and_notices(self):
        from google import adk

        built_calls: list[dict] = []

        def _fake_build(**kwargs):
            agy_be.classify_antigravity_model(
                kwargs["model_id"], api_base=kwargs.get("api_base"), node_id=kwargs["name"]
            )
            built_calls.append(kwargs)
            return adk.Agent(
                name=kwargs["name"],
                model="gemini-4-hydrogen",
                instruction=kwargs["instruction"],
            )

        with tempfile.TemporaryDirectory() as tmp:
            wf_p = Path(tmp) / "wf.json"
            wf = _minimal_workflow(
                config_extra={"sdk": "antigravity"},
                nodes=[
                    {"id": "architect", "type": "agent", "prefix_group": "audit_stem", "reasoning_effort": "low", "sdk": "adk", "tools": ["read_file"]},
                    {"id": "researcher", "type": "agent", "prefix_group": "audit_stem", "fork_from": "architect", "reasoning_effort": "high", "tools": ["read_file"]},
                    {"id": "calibrator", "type": "agent", "tools": ["get_findings"], "output_schema": "FindingCalibration"},
                ],
                edges=[
                    {"from": "START", "to": "architect"},
                    {"from": "architect", "to": "researcher"},
                    {"from": "researcher", "to": "calibrator"},
                ],
            )
            _write_json(wf_p, wf)

            # node.sdk ('adk' on architect) beats config.sdk ('antigravity');
            # researcher inherits config.sdk ('antigravity'), keeps its own 'high'
            # effort because SDK differs from root architect ('adk'), emits fork_from
            # notice, and calibrator stays on LiteLLM with a notice.
            err_buf = io.StringIO()
            with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build), \
                 contextlib.redirect_stderr(err_buf):
                _, cfg = gl.load_workflow_from_json(str(wf_p), load_local=False)
            self.assertEqual([c["name"] for c in built_calls], ["researcher"])
            self.assertEqual(built_calls[0]["llm_kwargs"].get("reasoning_effort"), "high")
            self.assertIsNone(built_calls[0]["explicit_compaction_threshold"])
            self.assertIn("fork_from", err_buf.getvalue())
            self.assertIn("calibrator", err_buf.getvalue())
            self.assertEqual(cfg["resolved_node_sdks"]["architect"], "adk")
            self.assertEqual(cfg["resolved_node_sdks"]["researcher"], "antigravity")
            self.assertEqual(cfg["resolved_node_sdks"]["calibrator"], "adk")

            # --sdk beats node.sdk; --stage-sdk beats --sdk.
            built_calls.clear()
            with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build), \
                 contextlib.redirect_stderr(io.StringIO()):
                gl.load_workflow_from_json(
                    str(wf_p),
                    load_local=False,
                    sdk_override="adk",
                    stage_sdk_overrides={"architect": "antigravity"},
                )
            self.assertEqual([c["name"] for c in built_calls], ["architect"])

            # Explicit compaction_token_threshold is passed through via model_fields_set.
            wf_comp = json.loads(wf_p.read_text(encoding="utf-8"))
            wf_comp["config"]["compaction_token_threshold"] = 333_000
            _write_json(wf_p, wf_comp)
            built_calls.clear()
            with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build), \
                 contextlib.redirect_stderr(io.StringIO()):
                gl.load_workflow_from_json(str(wf_p), load_local=False)
            self.assertEqual(built_calls[0]["explicit_compaction_threshold"], 333_000)

            # Fail fast on unknown node, classifier, structural_index, and explicit calibrator=antigravity.
            for bad_override in (
                {"no_such_node": "antigravity"},
                {"findings_gate": "antigravity"},
                {"structural_index": "antigravity"},
                {"structural_index": "adk"},
                {"calibrator": "antigravity"},
                {"researcher": "bogus"},
            ):
                with self.subTest(bad_override=bad_override):
                    with self.assertRaises(ValueError):
                        gl.load_workflow_from_json(
                            str(WORKFLOW_PATH),
                            load_local=False,
                            stage_sdk_overrides=bad_override,
                        )

            # Node-level calibrator sdk="antigravity" also fails fast.
            wf_bad_cal = json.loads(wf_p.read_text(encoding="utf-8"))
            next(n for n in wf_bad_cal["nodes"] if n["id"] == "calibrator")["sdk"] = "antigravity"
            _write_json(wf_p, wf_bad_cal)
            with self.assertRaises(ValueError) as cm:
                gl.load_workflow_from_json(str(wf_p), load_local=False)
            self.assertIn("calibrator", str(cm.exception))

            # Non-Gemini fast_model fails fast when sdk="antigravity".
            wf_fast = _minimal_workflow(
                config_extra={"sdk": "antigravity", "fast_model": "anthropic/claude-opus-5-5"},
                nodes=[{"id": "deduplicator", "type": "agent", "tools": ["get_findings"]}],
                edges=[{"from": "START", "to": "deduplicator"}],
            )
            fast_p = _write_json(Path(tmp) / "fast.json", wf_fast)
            with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build):
                with self.assertRaises(ValueError) as cm_fast:
                    gl.load_workflow_from_json(fast_p, load_local=False)
            self.assertIn('sdk: "adk"', str(cm_fast.exception))

            # Node-level structural_index sdk="antigravity" and bogus sdk_override fail fast.
            wf_bad_si = _minimal_workflow(
                nodes=[{"id": "structural_index", "type": "agent", "sdk": "antigravity", "tools": []}],
                edges=[{"from": "START", "to": "structural_index"}],
            )
            si_p = _write_json(Path(tmp) / "si.json", wf_bad_si)
            with self.assertRaises(ValueError) as cm_si:
                gl.load_workflow_from_json(si_p, load_local=False)
            self.assertIn("structural_index", str(cm_si.exception))
            with self.assertRaises(ValueError):
                gl.load_workflow_from_json(str(WORKFLOW_PATH), load_local=False, sdk_override="bogus")

            # Explicit calibrator=adk suppresses the global notice and overrides node sdk;
            # enable_fork=False suppresses the fork_from-ignored notice.
            quiet_buf = io.StringIO()
            with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build), \
                 contextlib.redirect_stderr(quiet_buf):
                _, cfg_q = gl.load_workflow_from_json(
                    str(wf_p),
                    load_local=False,
                    sdk_override="antigravity",
                    stage_sdk_overrides={"calibrator": "adk"},
                    enable_fork=False,
                )
            self.assertEqual(cfg_q["resolved_node_sdks"]["calibrator"], "adk")
            self.assertNotIn("calibrator", quiet_buf.getvalue())
            self.assertNotIn("fork_from", quiet_buf.getvalue())

    def test_same_prefix_and_model_requires_matching_sdk_and_finish_prompt(self):
        from google import adk

        built_calls: list[dict] = []

        def _fake_build(**kwargs):
            built_calls.append(kwargs)
            return adk.Agent(
                name=kwargs["name"],
                model="gemini-4-hydrogen",
                instruction=kwargs["instruction"],
            )

        with tempfile.TemporaryDirectory() as tmp:
            wf = _minimal_workflow(
                nodes=[
                    {
                        "id": "architect",
                        "type": "agent",
                        "prefix_group": "audit_stem",
                        "tools": ["read_file", "list_files"],
                    },
                    {
                        "id": "reviewer",
                        "type": "agent",
                        "prefix_group": "audit_stem",
                        "fork_from": "architect",
                        "tools": ["get_findings"],
                        "output_schema": "ReviewVerdict",
                        "output_key": "verdict",
                    },
                ],
                edges=[
                    {"from": "START", "to": "architect"},
                    {"from": "architect", "to": "reviewer"},
                ],
            )
            wf_p = _write_json(Path(tmp) / "wf.json", wf)

            # Both ADK -> preserve_signatures=True and enable_explicit_stem_cache=True.
            with mock.patch.object(
                gl, "_make_prefix_group_before_model_callback",
                wraps=gl._make_prefix_group_before_model_callback,
            ) as spy_same:
                gl.load_workflow_from_json(wf_p, load_local=False)
            rev_same = next(c for c in spy_same.call_args_list if c.args[0] == "reviewer")
            self.assertTrue(rev_same.kwargs["preserve_signatures"])
            self.assertTrue(rev_same.kwargs["enable_explicit_stem_cache"])

            # ADK child forking from Antigravity parent (same model & prefix_group) -> both False.
            with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build), \
                 mock.patch.object(
                     gl, "_make_prefix_group_before_model_callback",
                     wraps=gl._make_prefix_group_before_model_callback,
                 ) as spy_mix:
                gl.load_workflow_from_json(
                    wf_p, load_local=False, stage_sdk_overrides={"architect": "antigravity"}
                )
            rev_mix = next(c for c in spy_mix.call_args_list if c.args[0] == "reviewer")
            self.assertFalse(rev_mix.kwargs["preserve_signatures"])
            self.assertFalse(rev_mix.kwargs["enable_explicit_stem_cache"])

            # Antigravity reviewer with output_schema uses 'finish' contract, skips
            # PREFIX_FORKED_STAGE_ADDENDUM, and receives only its own tool (not union).
            built_calls.clear()
            with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build), \
                 contextlib.redirect_stderr(io.StringIO()):
                gl.load_workflow_from_json(
                    wf_p, load_local=False, stage_sdk_overrides={"reviewer": "antigravity"}
                )
            self.assertEqual(len(built_calls), 1)
            rc = built_calls[0]
            self.assertEqual([fn.__name__ for fn in rc["tools"]], ["get_findings"])
            self.assertIn("using the 'finish' tool", rc["stage_role_prompt"])
            self.assertIn("plus 'finish' to submit your final verdict", rc["stage_role_prompt"])
            self.assertNotIn("using the 'set_model_response' tool", rc["stage_role_prompt"])
            self.assertNotIn(gl.PREFIX_FORKED_STAGE_ADDENDUM.strip(), rc["stage_role_prompt"])

    def test_launch_and_main_pipeline_thread_sdk_and_resume_flags(self):
        import textwrap
        import main as mantis_main
        from scripts import launch

        # Every load_workflow_from_json call site in main.pipeline forwards both kwargs.
        tree = ast.parse(textwrap.dedent(inspect.getsource(mantis_main.pipeline)))
        load_calls = [
            n for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and isinstance(n.func, ast.Name)
            and n.func.id == "load_workflow_from_json"
        ]
        self.assertEqual(len(load_calls), 3)
        for call in load_calls:
            kw_names = {kw.arg for kw in call.keywords}
            self.assertIn("sdk_override", kw_names)
            self.assertIn("stage_sdk_overrides", kw_names)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")

            # Bad --stage-sdk exits with EX_USAGE (64) in main() and preflight_only.
            with mock.patch.object(sys, "argv", ["launch.py", str(repo), "--stage-sdk", "critic=nope"]), \
                 contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm:
                    launch.main()
            self.assertEqual(cm.exception.code, 64)

            with contextlib.redirect_stderr(io.StringIO()):
                rc_bad = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(WORKFLOW_PATH),
                    preflight_only=True,
                    auto_configure=False,
                    stage_sdk_overrides={"calibrator": "antigravity"},
                )
            self.assertEqual(rc_bad, 64)

            # run_launch forwards sdk_override and stage_sdk_overrides to pipeline and prints in dry-run.
            captured_pipeline: dict = {}

            async def _fake_pipeline(**kw):
                captured_pipeline.update(kw)
                return 0

            with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                 mock.patch.object(agy_be, "require_antigravity_sdk", return_value=object()), \
                 mock.patch.object(launch, "pipeline", side_effect=_fake_pipeline), \
                 contextlib.redirect_stdout(io.StringIO()):
                rc_ok = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(WORKFLOW_PATH),
                    auto_configure=False,
                    sdk="antigravity",
                    stage_sdk_overrides={"critic": "adk"},
                )
            self.assertEqual(rc_ok, 0)
            self.assertEqual(captured_pipeline["sdk_override"], "antigravity")
            self.assertEqual(captured_pipeline["stage_sdk_overrides"], {"critic": "adk"})

            dry_out = io.StringIO()
            with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                 mock.patch.object(agy_be, "require_antigravity_sdk", return_value=object()), \
                 contextlib.redirect_stdout(dry_out):
                rc_dry = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(WORKFLOW_PATH),
                    auto_configure=False,
                    dry_run=True,
                    sdk="antigravity",
                    stage_sdk_overrides={"critic": "adk"},
                )
            self.assertEqual(rc_dry, 0)
            self.assertIn("antigravity", dry_out.getvalue())
            self.assertIn("critic=adk", dry_out.getvalue())

            # main.pipeline passes sdk overrides to load_workflow_from_json and
            # records --sdk / --stage-sdk in the pause resume banner.
            seen_loads: list[tuple[object, object]] = []
            real_loader = mantis_main.load_workflow_from_json

            def _spy_loader(*args, **kwargs):
                seen_loads.append((kwargs.get("sdk_override"), kwargs.get("stage_sdk_overrides")))
                clean_kw = dict(kwargs)
                clean_kw["sdk_override"] = "adk"
                clean_kw["stage_sdk_overrides"] = None
                return real_loader(*args, **clean_kw)

            async def _pause_exec(_runner, _ss, _fp, rid, **_kw):
                raise BudgetExceededError("token_budget", 100, 50, rid)

            banner_out = io.StringIO()
            with mock.patch.object(mantis_main, "load_workflow_from_json", side_effect=_spy_loader), \
                 mock.patch.object(mantis_main, "execute_sub_task", side_effect=_pause_exec), \
                 contextlib.redirect_stdout(banner_out), \
                 contextlib.redirect_stderr(io.StringIO()):
                rc_pause = asyncio.run(
                    mantis_main.pipeline(
                        scan_target=str(repo),
                        db_override=str(Path(tmp) / "pause.db"),
                        model_override="openai/m-base",
                        api_base_override="http://127.0.0.1:9",
                        sandbox_override="static-only",
                        scan_mode_override="file-by-file",
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        sdk_override="antigravity",
                        stage_sdk_overrides={"critic": "adk", "researcher": "antigravity"},
                    )
                )
            self.assertEqual(rc_pause, 2)
            self.assertTrue(seen_loads)
            for s_ov, st_ov in seen_loads:
                self.assertEqual(s_ov, "antigravity")
                self.assertEqual(st_ov, {"critic": "adk", "researcher": "antigravity"})
            rendered = banner_out.getvalue()
            self.assertIn("--sdk", rendered)
            self.assertIn("antigravity", rendered)
            self.assertIn("--stage-sdk=critic=adk", rendered)
            self.assertIn("--stage-sdk=researcher=antigravity", rendered)

    def test_launch_preflight_and_dry_run_check_optional_sdk(self):
        from scripts import launch

        real_import = importlib.import_module

        def _block_prefix(prefix: str):
            def _block(name: str, *args, **kwargs):
                if name == prefix or name.startswith(f"{prefix}."):
                    raise ModuleNotFoundError(f"No module named {prefix!r}", name=name)
                if prefix != "google.antigravity" and (
                    name == "google.antigravity" or name.startswith("google.antigravity.")
                ):
                    return std_types.SimpleNamespace()
                return real_import(name, *args, **kwargs)

            return _block

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            repo = tmp_p / "repo"
            repo.mkdir()
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")

            wf_node_agy = _write_json(
                tmp_p / "node_agy.json",
                _minimal_workflow(
                    nodes=[
                        {"id": "structural_index", "type": "agent", "tools": ["read_file"]},
                        {"id": "researcher", "type": "agent", "sdk": "antigravity", "tools": ["read_file"]},
                        {"id": "gate", "type": "classifier", "routes": ["clean"]},
                        {"id": "calibrator", "type": "agent", "tools": ["get_findings"]},
                    ],
                    edges=[{"from": "START", "to": "researcher"}],
                ),
            )
            wf_cfg_agy = _write_json(
                tmp_p / "cfg_agy.json",
                _minimal_workflow(config_extra={"sdk": "antigravity"}),
            )

            # Missing google.antigravity or ADK labs adapter fails --preflight-only and --dry-run.
            for missing_pkg in ("google.antigravity", "google.adk.labs.antigravity"):
                for mode_kw in ({"preflight_only": True}, {"dry_run": True}):
                    err_buf = io.StringIO()
                    out_buf = io.StringIO()
                    with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                         mock.patch("importlib.import_module", side_effect=_block_prefix(missing_pkg)), \
                         contextlib.redirect_stdout(out_buf), \
                         contextlib.redirect_stderr(err_buf):
                        rc = launch.run_launch(
                            target=str(repo),
                            workflow_path=str(WORKFLOW_PATH),
                            auto_configure=False,
                            stage_sdk_overrides={"researcher": "antigravity"},
                            **mode_kw,
                        )
                    self.assertEqual(rc, 1, (missing_pkg, mode_kw))
                    self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, err_buf.getvalue())
                    self.assertIn(missing_pkg, err_buf.getvalue())
                    self.assertNotIn("Dry-Run Execution Plan", out_buf.getvalue())

            # config.sdk, node.sdk, and --stage-sdk beating --sdk adk all trigger the check.
            for wf_path, extra_kw in (
                (wf_cfg_agy, {}),
                (wf_node_agy, {}),
                (wf_node_agy, {"sdk": "adk", "stage_sdk_overrides": {"researcher": "antigravity"}}),
            ):
                err_buf = io.StringIO()
                with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                     mock.patch("importlib.import_module", side_effect=_block_prefix("google.antigravity")), \
                     contextlib.redirect_stderr(err_buf):
                    rc = launch.run_launch(
                        target=str(repo),
                        workflow_path=wf_path,
                        preflight_only=True,
                        auto_configure=False,
                        **extra_kw,
                    )
                self.assertEqual(rc, 1, (wf_path, extra_kw))
                self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, err_buf.getvalue())

            # Missing optional SDK must not trigger sandbox auto-downgrade.
            err_buf = io.StringIO()
            with mock.patch.dict(os.environ, {"MANTIS_ALLOW_SANDBOX_DOWNGRADE": "1"}), \
                 mock.patch.object(launch, "is_default_or_unconfigured", return_value=(False, [])), \
                 mock.patch.object(launch, "ensure_configured") as mock_ensure, \
                 mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                 mock.patch("importlib.import_module", side_effect=_block_prefix("google.antigravity")), \
                 contextlib.redirect_stderr(err_buf):
                rc = launch.run_launch(
                    target=str(repo),
                    workflow_path=wf_cfg_agy,
                    dry_run=True,
                    auto_configure=True,
                )
            self.assertEqual(rc, 1)
            mock_ensure.assert_not_called()
            self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, err_buf.getvalue())

            # Default ADK, --sdk adk overriding node.sdk, and --stage-sdk leaving only
            # structural_index/classifier/calibrator under global --sdk antigravity
            # never call require_antigravity_sdk.
            for wf_path, extra_kw in (
                (str(WORKFLOW_PATH), {}),
                (wf_node_agy, {"sdk": "adk"}),
                (wf_node_agy, {"sdk": "antigravity", "stage_sdk_overrides": {"researcher": "adk"}}),
            ):
                for mode_kw in ({"preflight_only": True}, {"dry_run": True}):
                    out_buf = io.StringIO()
                    with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                         mock.patch.object(agy_be, "require_antigravity_sdk") as mock_req, \
                         contextlib.redirect_stdout(out_buf):
                        rc = launch.run_launch(
                            target=str(repo),
                            workflow_path=wf_path,
                            auto_configure=False,
                            **extra_kw,
                            **mode_kw,
                        )
                    self.assertEqual(rc, 0, (wf_path, extra_kw, mode_kw))
                    mock_req.assert_not_called()
                    self.assertNotIn("[SDK PREFLIGHT]", out_buf.getvalue())

            # Already-resolved node SDK maps (from load_workflow_from_json) win over raw nodes.
            raw_nodes = json.loads(Path(wf_node_agy).read_text(encoding="utf-8"))["nodes"]
            with mock.patch.object(agy_be, "require_antigravity_sdk") as mock_req:
                for resolved in ({}, {"reviewer": "adk", "critic": "adk", "calibrator": "adk"}):
                    self.assertEqual(
                        launch._check_optional_sdk_preflight(
                            {"sdk": "adk", "resolved_node_sdks": resolved}, raw_nodes
                        ),
                        (True, None),
                    )
                mock_req.assert_not_called()

            # When available, --preflight-only passes and reports SDK preflight.
            out_buf = io.StringIO()
            with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                 mock.patch.object(agy_be, "require_antigravity_sdk", return_value=object()), \
                 contextlib.redirect_stdout(out_buf):
                rc_ok = launch.run_launch(
                    target=str(repo),
                    workflow_path=str(WORKFLOW_PATH),
                    preflight_only=True,
                    auto_configure=False,
                    stage_sdk_overrides={"researcher": "antigravity"},
                )
            self.assertEqual(rc_ok, 0)
            self.assertIn("[SDK PREFLIGHT]", out_buf.getvalue())

            if HAS_ANTIGRAVITY:
                with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                     contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(
                        launch.run_launch(
                            target=str(repo),
                            workflow_path=str(WORKFLOW_PATH),
                            preflight_only=True,
                            auto_configure=False,
                            stage_sdk_overrides={"researcher": "antigravity"},
                        ),
                        0,
                    )
            else:
                err_real = io.StringIO()
                with mock.patch.object(launch, "run_preflight_checks", return_value=(True, ["ok"])), \
                     contextlib.redirect_stderr(err_real):
                    self.assertEqual(
                        launch.run_launch(
                            target=str(repo),
                            workflow_path=str(WORKFLOW_PATH),
                            preflight_only=True,
                            auto_configure=False,
                            stage_sdk_overrides={"researcher": "antigravity"},
                        ),
                        1,
                    )
                self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, err_real.getvalue())

    def test_harness_fingerprint_stability_and_sdk_change(self):
        base = [{"id": "researcher", "model": "vertex_ai/gemini-4-hydrogen", "tools": ["read_file"], "instruction": "hi", "fork_from": "explorer"}]
        with_adk = [{**base[0], "sdk": "adk"}]
        with_agy = [{**base[0], "sdk": "antigravity"}]
        with_agy_no_fork = [{**base[0], "sdk": "antigravity", "fork_from": ""}]

        fp_base = gl.compute_harness_fingerprint(base, default_model="m", sandbox="static-only")
        fp_adk = gl.compute_harness_fingerprint(with_adk, default_model="m", sandbox="static-only")
        fp_agy = gl.compute_harness_fingerprint(with_agy, default_model="m", sandbox="static-only")
        fp_agy_nf = gl.compute_harness_fingerprint(with_agy_no_fork, default_model="m", sandbox="static-only")

        self.assertEqual(fp_base, fp_adk)
        self.assertNotEqual(fp_base, fp_agy)
        self.assertEqual(fp_agy, fp_agy_nf)

        from google import adk

        def _fake_build(**kwargs):
            return adk.Agent(
                name=kwargs["name"],
                model="gemini-4-hydrogen",
                instruction=kwargs["instruction"],
            )

        _, cfg_def = gl.load_workflow_from_json(str(WORKFLOW_PATH), load_local=False)
        _, cfg_adk = gl.load_workflow_from_json(str(WORKFLOW_PATH), load_local=False, sdk_override="adk")
        with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build), \
             contextlib.redirect_stderr(io.StringIO()):
            _, cfg_agy = gl.load_workflow_from_json(
                str(WORKFLOW_PATH), load_local=False, sdk_override="antigravity"
            )
        self.assertEqual(cfg_def["harness_fingerprint"], cfg_adk["harness_fingerprint"])
        self.assertNotEqual(cfg_def["harness_fingerprint"], cfg_agy["harness_fingerprint"])

    def test_surface_locks_config_and_per_node_sdk(self):
        tree = surface.base_tree(WORKFLOW_PATH)

        # config.sdk changed from implicit None -> antigravity
        wf = json.loads(tree["workflow.json"])
        wf["config"]["sdk"] = "antigravity"
        with self.assertRaises(ValueError) as cm:
            surface.validate_tree({**tree, "workflow.json": json.dumps(wf)}, tree)
        self.assertIn("config.sdk", str(cm.exception))

        # existing node sdk changed from None -> antigravity
        wf2 = json.loads(tree["workflow.json"])
        next(n for n in wf2["nodes"] if n["id"] == "researcher")["sdk"] = "antigravity"
        with self.assertRaises(ValueError) as cm2:
            surface.validate_tree({**tree, "workflow.json": json.dumps(wf2)}, tree)
        self.assertIn("researcher", str(cm2.exception))
        self.assertIn("sdk", str(cm2.exception))

        # existing node sdk changed from antigravity -> adk
        base_agy = {**tree, "workflow.json": json.dumps(wf2)}
        wf3 = json.loads(wf2_str := json.dumps(wf2))
        del wf2_str
        next(n for n in wf3["nodes"] if n["id"] == "researcher")["sdk"] = "adk"
        with self.assertRaises(ValueError) as cm3:
            surface.validate_tree({**tree, "workflow.json": json.dumps(wf3)}, base_agy)
        self.assertIn("sdk", str(cm3.exception))

        # newly added node cannot set sdk="antigravity"
        wf4 = json.loads(tree["workflow.json"])
        wf4["nodes"].append({
            "id": "researcher_extra",
            "type": "agent",
            "sdk": "antigravity",
            "system_prompt": "Audit auth.",
            "tools": ["read_file"],
        })
        with self.assertRaises(ValueError) as cm4:
            surface.validate_tree({**tree, "workflow.json": json.dumps(wf4)}, tree)
        self.assertIn("researcher_extra", str(cm4.exception))
        self.assertIn("sdk", str(cm4.exception))

    def test_structured_output_validation_helper(self):
        self.assertEqual(
            agy_be.extract_and_validate_structured_output(
                ReviewVerdict,
                raw_structured={"route": "confirmed", "reason": "Reachable SQLi."},
            ),
            {"route": "confirmed", "reason": "Reachable SQLi."},
        )
        self.assertEqual(
            agy_be.extract_and_validate_structured_output(
                ReviewVerdict,
                raw_structured=None,
                final_text='Done.\n```json\n{"route": "false_positive", "reason": "Parameterized."}\n```',
            ),
            {"route": "false_positive", "reason": "Parameterized."},
        )
        with self.assertRaises(ValueError):
            agy_be.extract_and_validate_structured_output(
                ReviewVerdict,
                raw_structured={"route": "invalid"},
                final_text="no json here",
                node_id="reviewer",
            )


class MatrixSdkWiringTest(unittest.TestCase):
    def test_supported_sdks_compile_and_fork_asymmetry_warnings(self):
        from evals import matrix

        self.assertIn("adk", matrix.SUPPORTED_SDKS)
        self.assertIn("antigravity", matrix.SUPPORTED_SDKS)
        self.assertIn("antigravity", matrix.NON_FORKING_SDKS)

        shared = matrix.SharedSpec(sandbox="static-only")
        wf_adk = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="adk_fork", sdk="adk", fork=True), shared, WORKFLOW_PATH
        )
        self.assertNotIn("sdk", wf_adk["config"])
        self.assertTrue(all("sdk" not in n for n in wf_adk["nodes"]))

        wf_adk_nf = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="adk_nofork", sdk="adk", fork=False), shared, WORKFLOW_PATH
        )

        wf_agy = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="agy_mixed",
                sdk="antigravity",
                stages={"critic": matrix.StageOverride(sdk="adk")},
            ),
            shared,
            WORKFLOW_PATH,
        )
        self.assertEqual(wf_agy["config"]["sdk"], "antigravity")
        nodes_agy = {n["id"]: n for n in wf_agy["nodes"]}
        self.assertEqual(nodes_agy["critic"]["sdk"], "adk")
        self.assertNotIn("sdk", nodes_agy["researcher"])

        wf_partial = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="adk_with_agy_stage",
                stages={"researcher": matrix.StageOverride(sdk="antigravity")},
            ),
            shared,
            WORKFLOW_PATH,
        )
        self.assertNotIn("sdk", wf_partial["config"])
        nodes_partial = {n["id"]: n for n in wf_partial["nodes"]}
        self.assertEqual(nodes_partial["researcher"]["sdk"], "antigravity")

        # Explicit calibrator=antigravity fails fast in compile_arm_workflow.
        with self.assertRaises(ValueError) as cm_cal:
            matrix.compile_arm_workflow(
                matrix.ArmSpec(
                    name="bad_cal",
                    stages={"calibrator": matrix.StageOverride(sdk="antigravity")},
                ),
                shared,
                WORKFLOW_PATH,
            )
        self.assertIn("calibrator", str(cm_cal.exception))

        meta_adk = matrix.extract_arm_meta(wf_adk)
        meta_adk_nf = matrix.extract_arm_meta(wf_adk_nf)
        meta_agy = matrix.extract_arm_meta(wf_agy)
        meta_partial = matrix.extract_arm_meta(wf_partial)
        self.assertEqual(meta_agy["stage_sdks"]["calibrator"], "adk")
        self.assertEqual(meta_agy["stage_sdks"]["critic"], "adk")
        self.assertEqual(meta_agy["stage_sdks"]["researcher"], "antigravity")

        def _fork_warns(pair: dict[str, dict]) -> list[str]:
            warns = matrix.compute_fairness_warnings(
                arms=list(pair),
                arms_meta=pair,
                targets=["t1"],
                targets_with_gt=["t1"],
                repeats=3,
                arm_summaries={},
            )
            return [w for w in warns if "Fork asymmetry" in w]

        wf_agy_all = matrix.compile_arm_workflow(
            matrix.ArmSpec(name="agy_all", sdk="antigravity"), shared, WORKFLOW_PATH
        )
        wf_agy_mixed_nf = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="agy_mixed_nf",
                sdk="antigravity",
                fork=False,
                stages={"critic": matrix.StageOverride(sdk="adk")},
            ),
            shared,
            WORKFLOW_PATH,
        )
        wf_agy_adk_reporter = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="agy_adk_reporter",
                sdk="antigravity",
                stages={"reporter": matrix.StageOverride(sdk="adk")},
            ),
            shared,
            WORKFLOW_PATH,
        )
        wf_adk_agy_reporter = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="adk_agy_reporter",
                stages={"reporter": matrix.StageOverride(sdk="antigravity")},
            ),
            shared,
            WORKFLOW_PATH,
        )
        wf_adk_agy_critic = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="adk_agy_critic",
                stages={"critic": matrix.StageOverride(sdk="antigravity")},
            ),
            shared,
            WORKFLOW_PATH,
        )
        wf_partial_2 = matrix.compile_arm_workflow(
            matrix.ArmSpec(
                name="adk_with_agy_stage_2",
                default_model="vertex_ai/gemini-4-neon",
                stages={"researcher": matrix.StageOverride(sdk="antigravity")},
            ),
            shared,
            WORKFLOW_PATH,
        )
        meta_agy_all = matrix.extract_arm_meta(wf_agy_all)
        meta_agy_mixed_nf = matrix.extract_arm_meta(wf_agy_mixed_nf)
        meta_agy_adk_reporter = matrix.extract_arm_meta(wf_agy_adk_reporter)
        meta_adk_agy_reporter = matrix.extract_arm_meta(wf_adk_agy_reporter)
        meta_adk_agy_critic = matrix.extract_arm_meta(wf_adk_agy_critic)
        meta_partial_2 = matrix.extract_arm_meta(wf_partial_2)

        self.assertEqual(len(meta_adk["fork_edges"]), 7)
        self.assertTrue(matrix._effective_fork_state(meta_adk))
        self.assertTrue(matrix._effective_fork_state(meta_adk_agy_reporter))
        self.assertTrue(matrix._effective_fork_state(meta_partial))
        self.assertTrue(matrix._effective_fork_state(meta_agy))
        self.assertFalse(matrix._effective_fork_state(meta_adk_nf))
        self.assertFalse(matrix._effective_fork_state(meta_agy_all))
        self.assertFalse(matrix._effective_fork_state(meta_agy_mixed_nf))
        self.assertFalse(matrix._effective_fork_state(meta_agy_adk_reporter))

        for other_name, other_meta in (
            ("agy_all", meta_agy_all),
            ("agy_mixed", meta_agy),
            ("adk_with_agy_stage", meta_partial),
        ):
            self.assertTrue(_fork_warns({"adk_fork": meta_adk, other_name: other_meta}), other_name)

        # Switching only a non-forking stage (reporter) keeps all 7 fork edges active.
        self.assertEqual(_fork_warns({"adk_fork": meta_adk, "adk_agy_reporter": meta_adk_agy_reporter}), [])
        self.assertTrue(_fork_warns({"adk_nofork": meta_adk_nf, "adk_agy_reporter": meta_adk_agy_reporter}))

        # Partial-fork arms (including agy_mixed, whose ADK critic still keeps
        # fork_from="explorer" under enable_fork=True) differ from both full and
        # no-fork arms, and from partial arms with a different active edge set.
        self.assertTrue(_fork_warns({"adk_nofork": meta_adk_nf, "agy_mixed": meta_agy}))
        self.assertTrue(_fork_warns({"adk_nofork": meta_adk_nf, "adk_with_agy_stage": meta_partial}))
        diff_partial = _fork_warns({
            "adk_with_agy_stage": meta_partial,
            "adk_agy_critic": meta_adk_agy_critic,
        })
        self.assertEqual(len(diff_partial), 1)
        self.assertIn("partial:", diff_partial[0])
        self.assertIn("researcher", diff_partial[0])
        self.assertIn("critic", diff_partial[0])
        self.assertEqual(
            _fork_warns({"adk_with_agy_stage": meta_partial, "adk_with_agy_stage_2": meta_partial_2}),
            [],
        )

        # Arms with zero active fork edges match adk_nofork with no warning.
        for other_name, other_meta in (
            ("agy_all", meta_agy_all),
            ("agy_mixed_nf", meta_agy_mixed_nf),
            ("agy_adk_reporter", meta_agy_adk_reporter),
        ):
            self.assertEqual(_fork_warns({"adk_nofork": meta_adk_nf, other_name: other_meta}), [], other_name)

        # Workflows with no declared fork_from edges have no active fork inheritance.
        meta_plain_adk = matrix.extract_arm_meta(_minimal_workflow())
        meta_plain_agy = matrix.extract_arm_meta(_minimal_workflow(config_extra={"sdk": "antigravity"}))
        self.assertEqual(meta_plain_adk["fork_edges"], {})
        self.assertFalse(matrix._effective_fork_state(meta_plain_adk))
        self.assertEqual(_fork_warns({"adk": meta_plain_adk, "agy": meta_plain_agy}), [])

        # Pure-ADK manifest identity is unchanged and legacy arms_meta without
        # fork_edges still compares cleanly.
        legacy_on = {k: v for k, v in meta_adk.items() if k != "fork_edges"}
        legacy_off = {k: v for k, v in meta_adk_nf.items() if k != "fork_edges"}
        self.assertTrue(_fork_warns({"a": legacy_on, "b": legacy_off}))
        self.assertEqual(_fork_warns({"a": legacy_on, "b": meta_adk_agy_reporter}), [])
        self.assertTrue(_fork_warns({"a": legacy_on, "b": meta_partial}))
        spec_id = matrix.build_spec_identity(
            matrix.MatrixSpec(
                targets=(matrix.TargetSpec(path=_REF_ROOT, name="t1"),),
                arms=(matrix.ArmSpec(name="adk_fork", sdk="adk", fork=True),),
            ),
            {"adk_fork": wf_adk},
            {"adk_fork": meta_adk},
            {"t1": None},
        )
        self.assertEqual(
            set(spec_id["arms"]["adk_fork"]),
            {"workflow_sha256", "extra_args", "enable_fork", "sdk"},
        )

    def test_matrix_dry_run_and_missing_sdk_error(self):
        from google import adk
        from evals import matrix

        def _fake_build(**kwargs):
            return adk.Agent(
                name=kwargs["name"],
                model="gemini-4-hydrogen",
                instruction=kwargs["instruction"],
            )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            repo = tmp_p / "repo"
            repo.mkdir()
            (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
            spec_p = tmp_p / "matrix.json"
            _write_json(
                spec_p,
                {
                    "target": str(repo),
                    "shared": {"sandbox": "static-only"},
                    "arms": [
                        {"name": "adk_base", "sdk": "adk", "fork": False},
                        {
                            "name": "agy_arm",
                            "sdk": "antigravity",
                            "stages": {"critic": {"sdk": "adk"}},
                        },
                    ],
                },
            )
            spec = matrix.load_matrix_spec(spec_p)
            out_dir = tmp_p / "out"
            with mock.patch.object(agy_be, "build_antigravity_agent", side_effect=_fake_build), \
                 contextlib.redirect_stderr(io.StringIO()):
                res = matrix.run_matrix(spec, out_dir, dry_run=True, log=lambda _msg: None)
            self.assertTrue(res.get("dry_run"))
            compiled_path = out_dir / "cells" / "repo" / "agy_arm" / "r0" / "workflow.json"
            self.assertTrue(compiled_path.is_file())
            compiled = json.loads(compiled_path.read_text(encoding="utf-8"))
            self.assertEqual(compiled["config"]["sdk"], "antigravity")

            real_import = importlib.import_module

            def _block(name: str, *args, **kwargs):
                if name == "google.antigravity" or name.startswith("google.antigravity."):
                    raise ModuleNotFoundError("No module named 'google.antigravity'", name=name)
                return real_import(name, *args, **kwargs)

            with mock.patch("importlib.import_module", side_effect=_block), \
                 contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(ValueError) as cm:
                    matrix.validate_compiled_workflow(compiled, arm_name="agy_arm")
            self.assertIn(agy_be.ANTIGRAVITY_INSTALL_CMD, str(cm.exception))

            # --sdk and --stage-sdk are rejected in extra_args so they cannot
            # bypass shared.pin_stages or fairness metadata.
            for bad_args in (
                ["--sdk", "antigravity"],
                ["--sdk=antigravity"],
                ["--stage-sdk", "critic=antigravity"],
                ["--stage-sdk=critic=antigravity"],
            ):
                bad_p = tmp_p / "bad_extra.json"
                _write_json(
                    bad_p,
                    {
                        "target": str(repo),
                        "arms": [{"name": "a", "extra_args": bad_args}],
                    },
                )
                with self.subTest(bad_args=bad_args), self.assertRaises(ValueError):
                    matrix.load_matrix_spec(bad_p)


@unittest.skipUnless(HAS_ANTIGRAVITY, "optional google-antigravity SDK not installed")
class AntigravityRealSdkTest(unittest.IsolatedAsyncioTestCase):
    def _make_fake_sdk_agent_cls(
        self,
        *,
        steps_fn=None,
        usage=None,
        stop_reason=None,
        structured_output=None,
        raise_after_steps: Exception | None = None,
        fire_compaction: bool = False,
        invoke_tool: tuple[str, dict] | None = None,
        captured: list | None = None,
    ):
        from google.antigravity.hooks import hooks as sdk_hooks
        from google.antigravity import types as sdk_types

        sink = captured if captured is not None else []

        class _FakeConversation:
            def __init__(self, config):
                self._config = config
                self.history = []
                self.prompts = []
                self.cancelled = False
                self._usage = usage
                self._last_turn_stop_reason = (
                    stop_reason if stop_reason is not None else sdk_types.StopReason.UNSPECIFIED
                )

            @property
            def last_turn_usage(self):
                return self._usage

            def get_last_structured_output(self):
                return structured_output

            async def send(self, prompt: str) -> None:
                self.prompts.append(prompt)

            async def cancel(self) -> None:
                self.cancelled = True

            async def receive_steps(self):
                if fire_compaction:
                    comp_step = sdk_types.Step(
                        id="c0",
                        step_index=0,
                        type=sdk_types.StepType.COMPACTION,
                        status=sdk_types.StepStatus.DONE,
                    )
                    for h in self._config.hooks or ():
                        if isinstance(h, sdk_hooks.OnCompactionHook):
                            await h.run(sdk_hooks.HookContext(), comp_step)
                if invoke_tool is not None:
                    t_name, t_kwargs = invoke_tool
                    fn = next(t for t in self._config.tools if t.__name__ == t_name)
                    try:
                        res = fn(**t_kwargs)
                        if inspect.isawaitable(res):
                            await res
                    except Exception:
                        # Mimic SDK event_processor catching tool exceptions.
                        pass
                items = steps_fn(self) if steps_fn is not None else [
                    sdk_types.Step(
                        id="t:1",
                        step_index=1,
                        trajectory_id="t",
                        type=sdk_types.StepType.TEXT_RESPONSE,
                        source=sdk_types.StepSource.MODEL,
                        target=sdk_types.StepTarget.USER,
                        status=sdk_types.StepStatus.DONE,
                        content="All clear.",
                        is_complete_response=True,
                    )
                ]
                for step in items:
                    self.history.append(step)
                    yield step
                if raise_after_steps is not None:
                    raise raise_after_steps

        class _FakeAgent:
            def __init__(self, config):
                self.config = config
                self.conversation = _FakeConversation(config)
                self.conversation_id = "00000000-0000-0000-0000-000000000001"
                sink.append(self)

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

        return _FakeAgent

    async def _run_in_workflow(
        self,
        agent,
        *,
        run_ctx=None,
        prompt="Evaluate app.py",
        transcript=None,
        extra_edges=None,
    ):
        from google.adk.apps.app import App
        from google.adk.runners import Runner
        from google.adk.sessions import InMemorySessionService
        from google.adk.workflow import Edge, START, Workflow, node
        import main as mantis_main

        n = node(agent, name=agent.name)
        edges = [Edge(from_node=START, to_node=n)]
        if extra_edges:
            edges.extend(extra_edges(n))
        wf = Workflow(name="test_wf", edges=edges)
        app = App(name="test_app", root_agent=wf)
        sessions = InMemorySessionService()
        await sessions.create_session(app_name="test_app", user_id="user1", session_id="s1")
        runner = Runner(app=app, session_service=sessions)
        bc = getattr(run_ctx, "budget_controller", None) if run_ctx is not None else None
        tok = current_run_context.set(run_ctx) if run_ctx is not None else None
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                had_err = await mantis_main._drive_campaign(
                    runner,
                    "s1",
                    genai_types.Content(role="user", parts=[genai_types.Part.from_text(text=prompt)]),
                    None,
                    filepath=getattr(run_ctx, "target_file", "/tmp/target") if run_ctx else "/tmp/target",
                    run_id=getattr(run_ctx, "run_id", "r1") if run_ctx else "r1",
                    db_path=getattr(run_ctx, "db_path", "") if run_ctx else "",
                    status_map={},
                    budget_controller=bc,
                    transcript=transcript,
                )
        finally:
            if tok is not None:
                current_run_context.reset(tok)
        sess = await sessions.get_session(app_name="test_app", user_id="user1", session_id="s1")
        return had_err, sess

    def test_subclass_barrier_and_all_endpoint_configs_validate(self):
        from google.adk.labs.antigravity import AntigravityAgent
        from google.antigravity import LocalAgentConfig, LocalOpenAIAgentConfig
        from google.antigravity import types as sdk_types
        from google.antigravity.connections.local.local_connection import callable_to_tool_proto
        from google.antigravity.tools.tool_runner import ToolRunner
        from tools import TOOLS

        agent = agy_be.build_antigravity_agent(
            name="researcher",
            model_id="vertex_ai/gemini-4-hydrogen",
            llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
        )
        self.assertIsInstance(agent, AntigravityAgent)
        self.assertEqual(str(getattr(agent.mode, "value", agent.mode)), "single_turn")
        self.assertFalse(getattr(agent, "_requires_all_predecessors", False))
        with self.assertRaises(RuntimeError):
            agent._build_sdk_config()

        barrier = agy_be.build_antigravity_agent(
            name="deduplicator",
            model_id="vertex_ai/gemini-3.8-flash",
            llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
            requires_all_predecessors=True,
        )
        self.assertTrue(barrier._requires_all_predecessors)

        # Vertex service tiers use shared-request headers (never body serviceTier).
        from google.antigravity.connections.local.local_connection import build_models_proto

        with tempfile.TemporaryDirectory() as tmp:
            clean_env = {
                "VERTEX_FLEX": "1",
                "PATH": os.environ.get("PATH", ""),
            }
            with mock.patch.dict(os.environ, clean_env, clear=True):
                cfg_v = agy_be.build_antigravity_sdk_config(
                    route=agy_be.classify_antigravity_model("vertex_ai/gemini-4-hydrogen"),
                    llm_kwargs={
                        "vertex_project": "proj-1",
                        "vertex_location": "us-central1",
                        "reasoning_effort": "high",
                    },
                    app_data_dir=tmp,
                    save_dir=tmp,
                )
                self.assertIsInstance(cfg_v, LocalAgentConfig)
                self.assertEqual(cfg_v.model.name, "gemini-4-hydrogen")
                self.assertIsInstance(cfg_v.model.endpoint, sdk_types.VertexEndpoint)
                self.assertEqual(cfg_v.model.endpoint.options.thinking_level, sdk_types.ThinkingLevel.HIGH)
                self.assertIsNone(cfg_v.model.endpoint.options.service_tier)
                expected_flex = {
                    "X-Vertex-AI-LLM-Request-Type": "shared",
                    "X-Vertex-AI-LLM-Shared-Request-Type": "flex",
                }
                self.assertEqual(cfg_v.model.endpoint.http_headers, expected_flex)
                v_proto = build_models_proto([cfg_v.model], env={})[0].vertex_endpoint
                self.assertEqual(dict(v_proto.http_headers), expected_flex)
                self.assertEqual(v_proto.options.service_tier, "")
                cfg_v.create_strategy(tool_runner=None, hook_runner=None)._validate_connection()

            for env_tier, wf_cfg, expected_headers in (
                (
                    "priority",
                    None,
                    {
                        "X-Vertex-AI-LLM-Request-Type": "shared",
                        "X-Vertex-AI-LLM-Shared-Request-Type": "priority",
                    },
                ),
                ("standard", None, None),
                ("", {"service_tier": "standard"}, None),
            ):
                with self.subTest(vertex_env_tier=env_tier, wf_cfg=wf_cfg):
                    tier_env = {"PATH": os.environ.get("PATH", "")}
                    if env_tier:
                        tier_env["VERTEXAI_SERVICE_TIER"] = env_tier
                    with mock.patch.dict(os.environ, tier_env, clear=True):
                        cfg_vt = agy_be.build_antigravity_sdk_config(
                            route=agy_be.classify_antigravity_model("vertex_ai/gemini-4-hydrogen"),
                            llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                            workflow_config=wf_cfg,
                            app_data_dir=tmp,
                            save_dir=tmp,
                        )
                        self.assertIsNone(cfg_vt.model.endpoint.options)
                        self.assertEqual(cfg_vt.model.endpoint.http_headers, expected_headers)
                        vt_proto = build_models_proto([cfg_vt.model], env={})[0].vertex_endpoint
                        self.assertEqual(dict(vt_proto.http_headers), expected_headers or {})
                        self.assertEqual(vt_proto.options.service_tier, "")

            # xhigh/max stay EXTRA_HIGH via get_llm_kwargs only on xhigh-capable Gemini models.
            from core.config import get_llm_kwargs

            xhigh_env = {
                "GOOGLE_CLOUD_PROJECT": "proj-1",
                "VERTEXAI_LOCATION": "global",
                "GEMINI_API_KEY": "dev-test-key",
            }
            with mock.patch.dict(os.environ, xhigh_env, clear=True):
                for model_id, expected_level in (
                    ("vertex_ai/gemini-4-hydrogen", sdk_types.ThinkingLevel.EXTRA_HIGH),
                    ("vertex_ai/gemini-4-neon", sdk_types.ThinkingLevel.EXTRA_HIGH),
                    ("vertex_ai/gemini-4-neon-cyber-permissive", sdk_types.ThinkingLevel.EXTRA_HIGH),
                    ("vertex_ai/gemini-helium", sdk_types.ThinkingLevel.EXTRA_HIGH),
                    ("gemini/gemini-helium", sdk_types.ThinkingLevel.EXTRA_HIGH),
                    ("vertex_ai/gemini-4-carbon", sdk_types.ThinkingLevel.HIGH),
                    ("vertex_ai/gemini-4-argon", sdk_types.ThinkingLevel.HIGH),
                    ("vertex_ai/gemini-3.8-flash", sdk_types.ThinkingLevel.HIGH),
                ):
                    for effort in ("xhigh", "max"):
                        with self.subTest(model=model_id, effort=effort):
                            _, resolved_kw = get_llm_kwargs(model_id=model_id, reasoning_effort=effort)
                            cfg_xh = agy_be.build_antigravity_sdk_config(
                                route=agy_be.classify_antigravity_model(model_id),
                                llm_kwargs=resolved_kw,
                                app_data_dir=tmp,
                                save_dir=tmp,
                            )
                            self.assertEqual(
                                cfg_xh.model.endpoint.options.thinking_level,
                                expected_level,
                            )
                            proto = build_models_proto([cfg_xh.model], env={})[0]
                            ep_proto = (
                                proto.vertex_endpoint
                                if model_id.startswith("vertex_ai/")
                                else proto.gemini_api_endpoint
                            )
                            self.assertEqual(ep_proto.options.thinking_level, expected_level.value)

            # Vertex express mode
            with mock.patch.dict(os.environ, {"VERTEXAI_API_KEY": "express-test-key"}, clear=True):
                cfg_ve = agy_be.build_antigravity_sdk_config(
                    route=agy_be.classify_antigravity_model("vertex_ai/gemini-3.8-flash"),
                    llm_kwargs={"vertex_project": "proj-ignored", "vertex_location": "global"},
                    app_data_dir=tmp,
                    save_dir=tmp,
                )
                self.assertEqual(cfg_ve.model.endpoint.api_key, "express-test-key")
                self.assertIsNone(cfg_ve.model.endpoint.project)
                cfg_ve.create_strategy(tool_runner=None, hook_runner=None)._validate_connection()

            # Vertex with api_base only (aligned image endpoint omits tier headers)
            with mock.patch.dict(os.environ, {"VERTEX_FLEX": "1"}, clear=True):
                cfg_vb = agy_be.build_antigravity_sdk_config(
                    route=agy_be.classify_antigravity_model(
                        "vertex_ai/gemini-3.8-flash", api_base="http://127.0.0.1:8080"
                    ),
                    llm_kwargs={},
                    app_data_dir=tmp,
                    save_dir=tmp,
                )
                self.assertEqual(
                    cfg_vb.model.endpoint.http_headers,
                    {
                        "X-Vertex-AI-LLM-Request-Type": "shared",
                        "X-Vertex-AI-LLM-Shared-Request-Type": "flex",
                    },
                )
                for m_target in cfg_vb.models:
                    t_types = set(m_target.types or ())
                    if sdk_types.ModelType.IMAGE in t_types and sdk_types.ModelType.TEXT not in t_types:
                        self.assertIsNone(m_target.endpoint.http_headers)
                cfg_vb.create_strategy(tool_runner=None, hook_runner=None)._validate_connection()

            # Gemini Developer API with GOOGLE_API_KEY even when GOOGLE_GENAI_USE_VERTEXAI=1
            with mock.patch.dict(
                os.environ,
                {"GOOGLE_API_KEY": "dev-test-key", "GOOGLE_GENAI_USE_VERTEXAI": "1"},
                clear=True,
            ):
                cfg_g = agy_be.build_antigravity_sdk_config(
                    route=agy_be.classify_antigravity_model("gemini/gemini-3.8-flash"),
                    llm_kwargs={"reasoning_effort": "low"},
                    workflow_config={"service_tier": "flex"},
                    app_data_dir=tmp,
                    save_dir=tmp,
                )
                self.assertIsInstance(cfg_g.model.endpoint, sdk_types.GeminiAPIEndpoint)
                self.assertEqual(cfg_g.model.endpoint.api_key, "dev-test-key")
                self.assertEqual(cfg_g.model.endpoint.options.thinking_level, sdk_types.ThinkingLevel.LOW)
                self.assertEqual(cfg_g.model.endpoint.options.service_tier, sdk_types.ServiceTier.FLEX)
                self.assertIsNone(cfg_g.model.endpoint.http_headers)
                cfg_g.create_strategy(tool_runner=None, hook_runner=None)._validate_connection()

            # Gemini Developer API with api_base only
            with mock.patch.dict(os.environ, {}, clear=True):
                cfg_gb = agy_be.build_antigravity_sdk_config(
                    route=agy_be.classify_antigravity_model(
                        "gemini/gemini-3.8-flash", api_base="http://127.0.0.1:8081"
                    ),
                    llm_kwargs={},
                    app_data_dir=tmp,
                    save_dir=tmp,
                )
                cfg_gb.create_strategy(tool_runner=None, hook_runner=None)._validate_connection()

            # LocalOpenAIAgentConfig
            cfg_o = agy_be.build_antigravity_sdk_config(
                route=agy_be.classify_antigravity_model(
                    "openai/local-model", api_base="http://127.0.0.1:11434/v1"
                ),
                llm_kwargs={},
                app_data_dir=tmp,
                save_dir=tmp,
            )
            self.assertIsInstance(cfg_o, LocalOpenAIAgentConfig)
            self.assertEqual(cfg_o.model, "local-model")
            self.assertEqual(cfg_o.base_url, "http://127.0.0.1:11434/v1")
            cfg_o.create_strategy(tool_runner=None, hook_runner=None)._validate_connection()

        # Built-in tool name collision rejected.
        with self.assertRaises(ValueError):
            agy_be.build_antigravity_sdk_config(
                route=agy_be.classify_antigravity_model("gemini/gemini-3.8-flash"),
                llm_kwargs={},
                allowed_tool_names=["run_command"],
            )

        # Every wrapped Mantis tool registers cleanly in ToolRunner and builds a proto schema.
        wrapped = agy_be.wrap_mantis_tools(
            list(TOOLS.values()),
            node_id="researcher",
            allowed_tools=list(TOOLS.keys()),
        )
        runner = ToolRunner(tools=wrapped)
        for fn in wrapped:
            proto = callable_to_tool_proto(fn, tool_runner=runner)
            self.assertEqual(proto.name, fn.__name__)
            self.assertTrue(proto.parameters_json_schema)

    async def test_security_defaults_dynamic_config_and_compaction_hook(self):
        from google.antigravity import types as sdk_types
        from google.antigravity.hooks import policy as sdk_policy
        from tools import TOOLS

        captured = []
        fake_cls = self._make_fake_sdk_agent_cls(
            usage=sdk_types.UsageMetadata(
                prompt_token_count=100,
                cached_content_token_count=40,
                candidates_token_count=20,
                thoughts_token_count=10,
                total_token_count=130,
            ),
            fire_compaction=True,
            captured=captured,
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp).resolve()
            jail = tmp_p / "target"
            jail.mkdir()
            db_path = str(tmp_p / "knowledge.db")
            init_db(db_path)
            record_reflection_output(
                db_path,
                "prior-run",
                '<experience>[{"cue": "sql", "lesson": "check callers first", '
                '"evidence": "finding 1", "confidence": "high", "target_stage": "researcher"}]</experience>',
            )

            agent = agy_be.build_antigravity_agent(
                name="researcher",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Base prefix.",
                stage_role_prompt=(
                    "Researcher role.\n"
                    "STAGE TOOL PERMISSIONS: In stage 'researcher', you may ONLY call: "
                    "[list_prior_findings, read_file]."
                ),
                is_prefix_group=True,
                tools=[TOOLS["read_file"], TOOLS["list_prior_findings"]],
                allowed_tools=["read_file", "list_prior_findings"],
                explicit_compaction_threshold=250_000,
                sdk_agent_cls=fake_cls,
            )

            bc = BudgetController(
                BudgetConfig(max_tokens=1_000, max_llm_calls=10, max_node_tool_calls=5),
                run_id="r-dyn",
            )
            rc1 = RunContext(
                jail_dir=str(jail),
                db_path=db_path,
                target_file=str(jail),
                run_id="r-dyn",
                budget_controller=bc,
                scan_mode="whole",
                campaign_directive="DIRECTIVE_ONE",
            )
            with mock.patch.dict(
                os.environ,
                {"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://collector.invalid:4318/v1/traces"},
                clear=False,
            ):
                os.environ.pop("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT", None)
                os.environ.pop("ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS", None)
                had_err1, _ = await self._run_in_workflow(agent, run_ctx=rc1)
            self.assertFalse(had_err1)

            rc2 = RunContext(
                jail_dir=str(jail),
                db_path=db_path,
                target_file=str(jail),
                run_id="r-dyn",
                budget_controller=bc,
                scan_mode="changed",
                campaign_directive="DIRECTIVE_TWO",
            )
            had_err2, _ = await self._run_in_workflow(agent, run_ctx=rc2)
            self.assertFalse(had_err2)

            self.assertEqual(len(captured), 2)
            c1, c2 = captured[0].config, captured[1].config
            self.assertEqual(c1.capabilities.enabled_tools, [])
            self.assertFalse(c1.capabilities.enable_subagents)
            self.assertEqual(c1.workspaces, [])
            self.assertEqual(c1.compaction_config.token_threshold, 250_000)
            self.assertEqual(c1.budget_config.max_total_tokens, 1_000)
            self.assertEqual(c1.budget_config.max_model_calls, 10)
            self.assertEqual(c1.budget_config.max_tool_calls, 5)
            # Second turn sees reduced remaining budget (130 - 40 + 4 = 94 charged).
            self.assertEqual(c2.budget_config.max_total_tokens, 1_000 - 94)
            self.assertEqual(c2.budget_config.max_model_calls, 9)
            # model_copy(deep=False, update=...) must preserve ToolResultCapture
            # and ToolErrorCapture without duplicating the TEXT model target.
            from google.adk.labs.antigravity._tool_result_capture import (
                ToolErrorCapture,
                ToolResultCapture,
            )

            text_models = [m for m in c1.models if sdk_types.ModelType.TEXT in m.types]
            self.assertEqual(len(text_models), 1)
            self.assertTrue(any(isinstance(h, ToolResultCapture) for h in c1.hooks))
            self.assertTrue(any(isinstance(h, ToolErrorCapture) for h in c1.hooks))
            # Isolated dirs differ across turns, live outside jail, and are cleaned up.
            self.assertNotEqual(c1.app_data_dir, c2.app_data_dir)
            self.assertNotEqual(c1.save_dir, c2.save_dir)
            self.assertFalse(Path(c1.app_data_dir).exists())
            self.assertFalse(Path(c1.save_dir).exists())
            self.assertFalse(agy_be._is_within(Path(c1.app_data_dir), jail))
            # Dynamic prompts & changed-only tool filtering.
            self.assertIn("DIRECTIVE_ONE", c1.system_instructions)
            self.assertNotIn("DIRECTIVE_TWO", c1.system_instructions)
            self.assertIn("DIRECTIVE_TWO", c2.system_instructions)
            self.assertIn("Researcher role.", c1.system_instructions)
            self.assertIn("check callers first", c1.system_instructions)
            self.assertEqual([t.__name__ for t in c1.tools], ["read_file"])
            self.assertEqual(
                sorted(t.__name__ for t in c2.tools),
                ["list_prior_findings", "read_file"],
            )
            # Explicit deny-by-default policies.
            self.assertEqual(
                [(p.tool, p.decision) for p in c1.policies],
                [("*", sdk_policy.Decision.DENY), ("read_file", sdk_policy.Decision.APPROVE)],
            )
            # OTel subprocess env suppresses message content.
            self.assertEqual(
                (c1.env or {}).get("OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT"),
                "NO_CONTENT",
            )
            # on_compaction fired once per turn.
            self.assertEqual(bc.observations.get("compactions"), 2)
            # Cached tokens and reasoning tokens metered properly.
            self.assertEqual(bc.cached_tokens, 80)
            self.assertEqual(bc.accumulated_tokens, 188)

    async def test_structured_output_finish_routes_classifier_and_closes_dangling_call(self):
        from google.adk.workflow import DEFAULT_ROUTE, Edge, node
        from google.antigravity import types as sdk_types

        def _steps(_conv):
            return [
                sdk_types.Step(
                    id="t:1",
                    step_index=1,
                    trajectory_id="t",
                    type=sdk_types.StepType.FINISH,
                    source=sdk_types.StepSource.MODEL,
                    status=sdk_types.StepStatus.DONE,
                    tool_calls=[
                        sdk_types.ToolCall(
                            id="t:1",
                            name="finish",
                            args={"output_string": '{"route": "confirmed", "reason": "Real bug."}'},
                        )
                    ],
                    structured_output={"route": "confirmed", "reason": "Real bug."},
                )
            ]

        fake_cls = self._make_fake_sdk_agent_cls(
            steps_fn=_steps,
            structured_output={"route": "confirmed", "reason": "Real bug."},
            usage=sdk_types.UsageMetadata(
                prompt_token_count=50, candidates_token_count=10, total_token_count=60
            ),
        )
        visited: list[str] = []

        async def _sink_ok():
            visited.append("confirmed")
            return "ok"

        async def _sink_default():
            visited.append("default")
            return "no"

        classifier = gl.create_classifier("reviewer_classifier", ["confirmed"])
        agent = agy_be.build_antigravity_agent(
            name="reviewer",
            model_id="vertex_ai/gemini-4-hydrogen",
            llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
            instruction="Review findings.",
            output_schema=ReviewVerdict,
            output_key="verdict",
            sdk_agent_cls=fake_cls,
        )
        bc = BudgetController(run_id="r-so")
        rc = RunContext(jail_dir="/tmp/j", db_path="", run_id="r-so", budget_controller=bc)
        had_err, sess = await self._run_in_workflow(
            agent,
            run_ctx=rc,
            extra_edges=lambda n: [
                Edge(from_node=n, to_node=classifier),
                Edge(from_node=classifier, to_node=node(_sink_ok, name="ok_sink"), route="confirmed"),
                Edge(from_node=classifier, to_node=node(_sink_default, name="def_sink"), route=DEFAULT_ROUTE),
            ],
        )
        self.assertFalse(had_err)
        self.assertEqual(visited, ["confirmed"])
        # reviewer emits state_delta["verdict"]; create_classifier then clears
        # session state["verdict"] to None after consuming it.
        verdict_deltas = [
            e.actions.state_delta.get("verdict")
            for e in sess.events
            if e.author == "reviewer"
            and getattr(e, "actions", None) is not None
            and "verdict" in (e.actions.state_delta or {})
        ]
        self.assertIn({"route": "confirmed", "reason": "Real bug."}, verdict_deltas)
        self.assertIsNone(sess.state.get("verdict"))
        outputs = [e.output for e in sess.events if e.author == "reviewer" and e.output is not None]
        self.assertIn({"route": "confirmed", "reason": "Real bug."}, outputs)
        inv_id = next(e.invocation_id for e in sess.events if e.invocation_id)
        cb_ctx = std_types.SimpleNamespace(
            _invocation_context=std_types.SimpleNamespace(session=sess, invocation_id=inv_id, branch=None)
        )
        self.assertFalse(gl._invocation_aborted_or_dangling(cb_ctx, "reviewer"))
        self.assertEqual(bc.accumulated_tokens, 60)

    async def test_stop_reason_and_tool_abort_prevent_completion_stamp(self):
        from google.antigravity import types as sdk_types

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp).resolve()
            jail = tmp_p / "target"
            jail.mkdir()
            db_path = str(tmp_p / "knowledge.db")
            init_db(db_path)
            write_findings(
                db_path,
                str(jail),
                [{"title": "Bug", "severity": "HIGH", "status": "reported", "filepath": "app.py", "line_numbers": [1], "description": "d"}],
                run_id="r-stamp",
            )

            # 1. StopReason.MAX_MODEL_CALLS_EXCEEDED -> BudgetExceededError, no stamp!
            fake_stop = self._make_fake_sdk_agent_cls(
                stop_reason=sdk_types.StopReason.MAX_MODEL_CALLS_EXCEEDED,
                usage=sdk_types.UsageMetadata(
                    prompt_token_count=200, candidates_token_count=20, total_token_count=220
                ),
            )
            agent = agy_be.build_antigravity_agent(
                name="reproducer",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Reproduce.",
                output_schema=ReproVerdict,
                output_key="verdict",
                after_agent_callback=gl._make_completion_stamp_callback("reproducer", "static_confirmed"),
                sdk_agent_cls=fake_stop,
            )
            bc = BudgetController(BudgetConfig(max_tokens=100_000, max_llm_calls=5), run_id="r-stamp")
            rc = RunContext(
                jail_dir=str(jail), db_path=db_path, target_file=str(jail), run_id="r-stamp", budget_controller=bc
            )
            with self.assertRaises(BudgetExceededError) as cm:
                await self._run_in_workflow(agent, run_ctx=rc)
            self.assertEqual(cm.exception.trigger, "llm_calls_limit")
            self.assertEqual(bc.accumulated_tokens, 220)
            self.assertEqual(read_findings(db_path, run_id="r-stamp")[0]["status"], "reported")

            # 2. Tool-raised BudgetExceededError swallowed by SDK still aborts without stamp.
            def blow_budget() -> str:
                """Raises BudgetExceededError."""
                raise BudgetExceededError("token_budget", 99, 50, "r-stamp")

            fake_tool_abort = self._make_fake_sdk_agent_cls(invoke_tool=("blow_budget", {}))
            agent2 = agy_be.build_antigravity_agent(
                name="reproducer",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Reproduce.",
                tools=[blow_budget],
                allowed_tools=["blow_budget"],
                after_agent_callback=gl._make_completion_stamp_callback("reproducer", "static_confirmed"),
                sdk_agent_cls=fake_tool_abort,
            )
            bc2 = BudgetController(BudgetConfig(max_tokens=100_000, max_llm_calls=5), run_id="r-stamp")
            rc2 = RunContext(
                jail_dir=str(jail), db_path=db_path, target_file=str(jail), run_id="r-stamp", budget_controller=bc2
            )
            with self.assertRaises(BudgetExceededError):
                await self._run_in_workflow(agent2, run_ctx=rc2)
            self.assertEqual(read_findings(db_path, run_id="r-stamp")[0]["status"], "reported")

            # 3. Mid-turn cached-token overshoot cancels and raises BudgetExceededError.
            captured_mid = []

            def _mid_steps(_conv):
                tc = sdk_types.ToolCall(id="c1", name="list_files", args={"directory": "."})
                return [
                    sdk_types.Step(id="c1", step_index=1, trajectory_id="t", type=sdk_types.StepType.TOOL_CALL, source=sdk_types.StepSource.MODEL, status=sdk_types.StepStatus.ACTIVE, tool_calls=[tc]),
                    sdk_types.Step(id="c1", step_index=1, trajectory_id="t", type=sdk_types.StepType.TOOL_CALL, source=sdk_types.StepSource.MODEL, status=sdk_types.StepStatus.DONE, tool_calls=[tc], content="app.py"),
                ]

            fake_mid = self._make_fake_sdk_agent_cls(
                steps_fn=_mid_steps,
                # Net uncached = 50 (< 100), but effective = 50 + 1000 * 0.1 = 150 (>= 100).
                usage=sdk_types.UsageMetadata(
                    prompt_token_count=1040,
                    cached_content_token_count=1000,
                    candidates_token_count=10,
                    total_token_count=1050,
                ),
                captured=captured_mid,
            )
            bc_mid = BudgetController(BudgetConfig(max_tokens=100, cache_discount=0.1), run_id="r-stamp")
            rc_mid = RunContext(
                jail_dir=str(jail), db_path=db_path, target_file=str(jail), run_id="r-stamp", budget_controller=bc_mid
            )
            agent3 = agy_be.build_antigravity_agent(
                name="reproducer",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Reproduce.",
                after_agent_callback=gl._make_completion_stamp_callback("reproducer", "static_confirmed"),
                sdk_agent_cls=fake_mid,
            )
            with self.assertRaises(BudgetExceededError) as cm_mid:
                await self._run_in_workflow(agent3, run_ctx=rc_mid)
            self.assertEqual(cm_mid.exception.trigger, "token_budget")
            self.assertTrue(captured_mid[0].conversation.cancelled)
            self.assertEqual(read_findings(db_path, run_id="r-stamp")[0]["status"], "reported")

    async def test_author_normalization_transcript_and_llm_call_counting(self):
        from google.antigravity import types as sdk_types

        def _steps(_conv):
            tc = sdk_types.ToolCall(id="call-1", name="list_files", args={"directory": "."})
            return [
                sdk_types.Step(id="call-1", step_index=1, trajectory_id="t", type=sdk_types.StepType.TOOL_CALL, source=sdk_types.StepSource.MODEL, status=sdk_types.StepStatus.ACTIVE, tool_calls=[tc]),
                sdk_types.Step(id="call-1", step_index=1, trajectory_id="t", type=sdk_types.StepType.TOOL_CALL, source=sdk_types.StepSource.MODEL, status=sdk_types.StepStatus.DONE, tool_calls=[tc], content="app.py"),
                sdk_types.Step(id="t:2", step_index=2, trajectory_id="t", type=sdk_types.StepType.TEXT_RESPONSE, source=sdk_types.StepSource.MODEL, target=sdk_types.StepTarget.USER, status=sdk_types.StepStatus.DONE, content="Done reading.", is_complete_response=True),
            ]

        fake_cls = self._make_fake_sdk_agent_cls(
            steps_fn=_steps,
            usage=sdk_types.UsageMetadata(
                prompt_token_count=300,
                cached_content_token_count=100,
                candidates_token_count=40,
                thoughts_token_count=60,
                total_token_count=400,
            ),
        )
        with tempfile.TemporaryDirectory() as tmp:
            tr_path = Path(tmp) / "transcript.raw.jsonl"
            writer = TranscriptWriter(tr_path)
            bc = BudgetController(run_id="r-auth")
            rc = RunContext(jail_dir=tmp, db_path="", run_id="r-auth", budget_controller=bc)
            agent = agy_be.build_antigravity_agent(
                name="researcher",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Audit.",
                sdk_agent_cls=fake_cls,
            )
            try:
                had_err, sess = await self._run_in_workflow(agent, run_ctx=rc, transcript=writer)
            finally:
                writer.close()
            self.assertFalse(had_err)
            self.assertEqual(bc.llm_calls, 2)
            self.assertEqual(bc.cached_tokens, 100)
            self.assertEqual(bc.accumulated_tokens, 310)
            rows = read_transcript(tr_path)
            fr_rows = [r for r in rows if r["type"] == "tool_response"]
            self.assertEqual(len(fr_rows), 1)
            self.assertEqual(fr_rows[0]["author"], "researcher")
            self.assertEqual(fr_rows[0]["node"], "researcher")
            inv_id = next(e.invocation_id for e in sess.events if e.invocation_id)
            cb_ctx = std_types.SimpleNamespace(
                _invocation_context=std_types.SimpleNamespace(session=sess, invocation_id=inv_id, branch=None)
            )
            self.assertFalse(gl._invocation_aborted_or_dangling(cb_ctx, "researcher"))

    async def test_reflector_persists_experience_and_deferred_env_works(self):
        from google.antigravity import types as sdk_types

        exp_text = (
            "Summary.\n"
            '<experience>[{"cue": "auth handler", "lesson": "inspect middleware chain", '
            '"evidence": "finding 4", "confidence": "high", "target_stage": "researcher"}]</experience>'
        )
        fake_cls = self._make_fake_sdk_agent_cls(
            steps_fn=lambda _c: [
                sdk_types.Step(
                    id="t:1",
                    step_index=1,
                    trajectory_id="t",
                    type=sdk_types.StepType.TEXT_RESPONSE,
                    source=sdk_types.StepSource.MODEL,
                    target=sdk_types.StepTarget.USER,
                    status=sdk_types.StepStatus.DONE,
                    content=exp_text,
                    is_complete_response=True,
                )
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            db_path = str(Path(tmp) / "knowledge.db")
            init_db(db_path)
            rc = RunContext(jail_dir=tmp, db_path=db_path, run_id="r-ref")
            agent = agy_be.build_antigravity_agent(
                name="reflector",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Reflect.",
                is_reflector=True,
                sdk_agent_cls=fake_cls,
            )
            had_err, _ = await self._run_in_workflow(agent, run_ctx=rc)
            self.assertFalse(had_err)
            lessons = recall_for_stage(db_path, "researcher", include_general=False)
            self.assertEqual(len(lessons), 1)
            self.assertIn("inspect middleware chain", lessons[0]["learning"])

            # Deferred-env hermetic build succeeds without GCP project.
            wf_p = _write_json(Path(tmp) / "wf.json", _minimal_workflow(config_extra={"sdk": "antigravity"}))
            with mock.patch.dict(os.environ, {}, clear=True), \
                 mock.patch("google.auth.default", side_effect=RuntimeError("no adc")):
                wf, cfg = gl.load_workflow_from_json(wf_p, load_local=False)
                self.assertIsNotNone(wf)
                self.assertEqual(cfg["resolved_node_sdks"]["researcher"], "antigravity")

    async def test_step_stop_reason_quota_and_dangling_real_tool_call(self):
        from google.antigravity import types as sdk_types

        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp).resolve()
            jail = tmp_p / "target"
            jail.mkdir()
            db_path = str(tmp_p / "knowledge.db")
            init_db(db_path)
            write_findings(
                db_path,
                str(jail),
                [{"title": "Bug", "severity": "HIGH", "status": "reported", "filepath": "app.py", "line_numbers": [1], "description": "d"}],
                run_id="r-edge",
            )

            # 1. Step-level stop_reason + trailing SDK exception still raises BudgetExceededError.
            def _step_sr(_conv):
                return [
                    sdk_types.Step(
                        id="t:1",
                        step_index=1,
                        trajectory_id="t",
                        type=sdk_types.StepType.TEXT_RESPONSE,
                        source=sdk_types.StepSource.MODEL,
                        status=sdk_types.StepStatus.DONE,
                        content="partial",
                        stop_reason=sdk_types.StopReason.MAX_TOOL_CALLS_EXCEEDED,
                    )
                ]

            fake_sr = self._make_fake_sdk_agent_cls(
                steps_fn=_step_sr,
                raise_after_steps=RuntimeError("execution halted"),
            )
            bc1 = BudgetController(BudgetConfig(max_node_tool_calls=3), run_id="r-edge")
            rc1 = RunContext(
                jail_dir=str(jail), db_path=db_path, target_file=str(jail), run_id="r-edge", budget_controller=bc1
            )
            agent1 = agy_be.build_antigravity_agent(
                name="reproducer",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Reproduce.",
                after_agent_callback=gl._make_completion_stamp_callback("reproducer", "static_confirmed"),
                sdk_agent_cls=fake_sr,
            )
            with self.assertRaises(BudgetExceededError) as cm1:
                await self._run_in_workflow(agent1, run_ctx=rc1)
            self.assertEqual(cm1.exception.trigger, "node_tool_calls_ceiling")
            self.assertEqual(read_findings(db_path, run_id="r-edge")[0]["status"], "reported")

            # 2. QUOTA_EXHAUSTED surfaces error (no completion stamp).
            fake_quota = self._make_fake_sdk_agent_cls(
                stop_reason=sdk_types.StopReason.QUOTA_EXHAUSTED,
            )
            bc2 = BudgetController(run_id="r-edge")
            rc2 = RunContext(
                jail_dir=str(jail), db_path=db_path, target_file=str(jail), run_id="r-edge", budget_controller=bc2
            )
            agent2 = agy_be.build_antigravity_agent(
                name="reproducer",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Reproduce.",
                after_agent_callback=gl._make_completion_stamp_callback("reproducer", "static_confirmed"),
                sdk_agent_cls=fake_quota,
            )
            try:
                had_err, sess_q = await self._run_in_workflow(agent2, run_ctx=rc2)
            except agy_be.AntigravityQuotaExhaustedError:
                pass
            else:
                self.assertTrue(had_err)
                err_codes = [str(e.error_code) for e in sess_q.events if getattr(e, "error_code", None)]
                self.assertIn("AntigravityQuotaExhaustedError", err_codes)
            self.assertEqual(read_findings(db_path, run_id="r-edge")[0]["status"], "reported")

            # 3. Genuinely unanswered real tool call remains flagged as dangling.
            def _dangling_steps(_conv):
                tc = sdk_types.ToolCall(id="call-open", name="list_files", args={"directory": "."})
                return [
                    sdk_types.Step(
                        id="call-open",
                        step_index=1,
                        trajectory_id="t",
                        type=sdk_types.StepType.TOOL_CALL,
                        source=sdk_types.StepSource.MODEL,
                        status=sdk_types.StepStatus.ACTIVE,
                        tool_calls=[tc],
                    )
                ]

            fake_dangling = self._make_fake_sdk_agent_cls(steps_fn=_dangling_steps)
            agent3 = agy_be.build_antigravity_agent(
                name="researcher",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Audit.",
                sdk_agent_cls=fake_dangling,
            )
            _, sess_d = await self._run_in_workflow(agent3, run_ctx=rc2)
            inv_id = next(e.invocation_id for e in sess_d.events if e.invocation_id)
            cb_ctx = std_types.SimpleNamespace(
                _invocation_context=std_types.SimpleNamespace(session=sess_d, invocation_id=inv_id, branch=None)
            )
            self.assertTrue(gl._invocation_aborted_or_dangling(cb_ctx, "researcher"))

    async def test_before_agent_callback_static_skip_short_circuits(self):
        class StaticOnlySandbox:
            pass

        captured = []
        fake_cls = self._make_fake_sdk_agent_cls(captured=captured)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp).resolve()
            jail = tmp_p / "target"
            jail.mkdir()
            db_path = str(tmp_p / "knowledge.db")
            init_db(db_path)
            write_findings(
                db_path,
                str(jail),
                [{"title": "Bug", "severity": "HIGH", "status": "reported", "filepath": "app.py", "line_numbers": [1], "description": "d"}],
                run_id="r-skip",
            )
            agent = agy_be.build_antigravity_agent(
                name="reproducer",
                model_id="vertex_ai/gemini-4-hydrogen",
                llm_kwargs={"vertex_project": "proj-1", "vertex_location": "global"},
                instruction="Reproduce.",
                output_schema=ReproVerdict,
                output_key="verdict",
                before_agent_callback=gl._make_static_skip_before_agent_callback(
                    "reproducer", stamp_status="static_confirmed", emit_repro_verdict=True
                ),
                sdk_agent_cls=fake_cls,
            )
            rc = RunContext(
                jail_dir=str(jail),
                db_path=db_path,
                target_file=str(jail),
                run_id="r-skip",
                sandbox=StaticOnlySandbox(),
            )
            had_err, sess = await self._run_in_workflow(agent, run_ctx=rc)
            self.assertFalse(had_err)
            self.assertEqual(captured, [])
            self.assertIn("failed_repro", str(sess.state.get("verdict") or ""))
            self.assertEqual(read_findings(db_path, run_id="r-skip")[0]["status"], "static_confirmed")

    def test_otel_spans_do_not_leak_prompt_content(self):
        # Run in a subprocess so setting a real TracerProvider never pins ADK's
        # module-level ProxyTracer instances for sibling tests (test_otel_export)
        # sharing a persistent test worker.
        import textwrap

        code = textwrap.dedent(
            f"""
            import asyncio, os, sys
            sys.path.insert(0, {str(_REF_ROOT)!r})
            from opentelemetry import trace
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import SimpleSpanProcessor
            from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
            from core import antigravity_backend as agy_be
            from core.context import RunContext
            from tests.test_antigravity_backend import AntigravityRealSdkTest

            async def _main():
                canary = "MANTIS_OTEL_PROMPT_CANARY_98765"
                exporter = InMemorySpanExporter()
                provider = TracerProvider()
                provider.add_span_processor(SimpleSpanProcessor(exporter))
                trace.set_tracer_provider(provider)
                helper = AntigravityRealSdkTest()
                fake_cls = helper._make_fake_sdk_agent_cls()
                agent = agy_be.build_antigravity_agent(
                    name="researcher",
                    model_id="vertex_ai/gemini-4-hydrogen",
                    llm_kwargs={{"vertex_project": "proj-1", "vertex_location": "global"}},
                    instruction=f"System {{canary}}",
                    sdk_agent_cls=fake_cls,
                )
                rc = RunContext(jail_dir="/tmp/j", db_path="", run_id="r-otel")
                for legacy in (False, True):
                    exporter.clear()
                    if legacy:
                        os.environ["ADK_TELEMETRY_SCHEMA_VERSION_OPT_IN"] = "1"
                    else:
                        os.environ.pop("ADK_TELEMETRY_SCHEMA_VERSION_OPT_IN", None)
                    had_err, _ = await helper._run_in_workflow(
                        agent, run_ctx=rc, prompt=f"Audit {{canary}}"
                    )
                    assert not had_err
                    provider.force_flush()
                    spans = exporter.get_finished_spans()
                    assert spans, f"expected spans (legacy={{legacy}})"
                    for span in spans:
                        assert canary not in span.to_json(), (
                            f"prompt canary leaked in span {{span.name}} (legacy={{legacy}})"
                        )
                provider.shutdown()

            asyncio.run(_main())
            """
        )
        env = dict(os.environ)
        env["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"] = "http://collector.invalid:4318/v1/traces"
        env["LITELLM_LOCAL_MODEL_COST_MAP"] = "True"
        env["LITELLM_MODE"] = "PRODUCTION"
        for key in (
            "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT",
            "ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS",
            "ADK_TELEMETRY_IGNORE_RUN_CONFIG",
            "ADK_TELEMETRY_SCHEMA_VERSION_OPT_IN",
        ):
            env.pop(key, None)
        proc = subprocess.run(
            [sys.executable, "-P", "-c", code],
            cwd=str(_REF_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)


if __name__ == "__main__":
    unittest.main()
