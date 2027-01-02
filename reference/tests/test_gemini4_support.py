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

"""Unit tests for Gemini 4 defaults, reasoning passthrough, caching, and cyber-variant fallbacks."""

from __future__ import annotations

import json
import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from core import config as C  # noqa: E402


class TestGemini4Support(unittest.TestCase):
    def test_default_model_and_workflow_json_use_gemini_4_hydrogen(self):
        self.assertEqual(C.DEFAULT_MODEL, "vertex_ai/gemini-4-hydrogen")
        self.assertIn("gemini-4-hydrogen", C.RECOMMENDED_MODELS)
        self.assertIn("vertex_ai/gemini-4-hydrogen", C.RECOMMENDED_MODELS)
        wf = json.loads((_REF_ROOT / "workflow.json").read_text(encoding="utf-8"))
        self.assertEqual(wf["config"]["default_model"], "vertex_ai/gemini-4-hydrogen")

    def test_bare_gemini_4_hydrogen_routes_by_credentials(self):
        with mock.patch.dict(os.environ, {"GEMINI_API_KEY": "k"}, clear=True):
            self.assertEqual(C.normalize_model_id("gemini-4-hydrogen"), "gemini/gemini-4-hydrogen")
        with mock.patch.dict(os.environ, {"GOOGLE_CLOUD_PROJECT": "p"}, clear=True):
            self.assertEqual(C.normalize_model_id("gemini-4-hydrogen"), "vertex_ai/gemini-4-hydrogen")

    def test_versioned_reasoning_recognizes_gemini_4_and_cyber_variants(self):
        for model_id in (
            "vertex_ai/gemini-4-hydrogen",
            "gemini/gemini-4-hydrogen",
            "vertex_ai/gemini-4-neon",
            "vertex_ai/gemini-4-neon-cyber-permissive",
            "vertex_ai/gemini-helium",
            "gemini/gemini-helium",
            "vertex_ai/gemini-helium-cyber-permissive",
            "vertex_ai/gemini-4-carbon-cyber-permissive",
            "vertex_ai/gemini-4-argon-cyber-permissive",
            "vertex_ai/gemini-3.8-flash",
            "gemini-2.5-pro",
        ):
            self.assertTrue(
                C.is_versioned_reasoning_model(model_id),
                f"{model_id} should match versioned reasoning family",
            )

        for non_reasoning in (
            "vertex_ai/gemini-example",
            "vertex_ai/gemini-heliumx",
            "vertex_ai/gemini-2.0-flash",
            "vertex_ai/gemini-1.5-pro",
        ):
            self.assertFalse(
                C.is_versioned_reasoning_model(non_reasoning),
                f"{non_reasoning} should not match versioned reasoning family",
            )

    def test_unlisted_gemini_4_cyber_permissive_whitelists_reasoning_and_relaxes_safety(self):
        env = {"GOOGLE_CLOUD_PROJECT": "test-project", "VERTEXAI_LOCATION": "global"}
        with mock.patch.dict(os.environ, env, clear=True):
            model_id, kw = C.get_llm_kwargs(
                model_id="vertex_ai/gemini-4-neon-cyber-permissive",
                reasoning_effort="medium",
            )
            _, kw_xhigh = C.get_llm_kwargs(
                model_id="vertex_ai/gemini-4-neon-cyber-permissive",
                reasoning_effort="xhigh",
            )
            _, kw_max = C.get_llm_kwargs(
                model_id="vertex_ai/gemini-4-neon-cyber-permissive",
                reasoning_effort="max",
            )
        self.assertEqual(model_id, "vertex_ai/gemini-4-neon-cyber-permissive")
        self.assertEqual(kw.get("reasoning_effort"), "medium")
        self.assertEqual(kw.get("allowed_openai_params"), ["reasoning_effort"])
        self.assertEqual(kw.get("vertex_location"), "global")
        self.assertEqual(kw.get("cache_control_injection_points"), [])
        self.assertEqual(len(kw.get("safety_settings") or []), 4)
        self.assertTrue(all(s["threshold"] == "BLOCK_NONE" for s in kw["safety_settings"]))
        self.assertEqual(kw_xhigh.get("reasoning_effort"), "xhigh")
        self.assertEqual(kw_max.get("reasoning_effort"), "xhigh")

    def test_gemini_supports_xhigh_and_model_cost_fallback(self):
        import litellm

        for supported in (
            "gemini-4-hydrogen",
            "vertex_ai/gemini-4-hydrogen",
            "gemini/gemini-4-hydrogen",
            "vertex_ai/gemini-4-hydrogen-cyber-permissive",
            "vertex_ai/gemini-4-neon",
            "gemini/gemini-4-neon",
            "vertex_ai/gemini-4-neon-cyber",
            "vertex_ai/gemini-4-neon-cyber-permissive",
            "vertex_ai/gemini-4-neon-001",
            "vertex_ai/gemini-4-neon-2026-12-01",
            "vertex_ai/gemini-4-neon@default",
            "vertex_ai/gemini-helium",
            "gemini/gemini-helium",
            "vertex_ai/gemini-helium-cyber-permissive",
            "vertex_ai/gemini-helium-001",
        ):
            with self.subTest(supported=supported):
                self.assertTrue(C.gemini_supports_xhigh(supported))

        for unsupported in (
            "vertex_ai/gemini-4-carbon",
            "vertex_ai/gemini-4-carbon-cyber-permissive",
            "vertex_ai/gemini-4-argon",
            "vertex_ai/gemini-4-argon-cyber-permissive",
            "vertex_ai/gemini-3.8-flash",
            "vertex_ai/gemini-3.5-flash-lite",
            "gemini/gemini-2.5-pro",
            "vertex_ai/gemini-2.0-flash",
            "vertex_ai/gemini-4-unknown",
            "vertex_ai/gemini-4-neon-image",
            "vertex_ai/gemini-heliumx",
            "anthropic/claude-opus-5-5",
            "openai/gpt-4o",
            "",
            None,
        ):
            with self.subTest(unsupported=unsupported):
                self.assertFalse(C.gemini_supports_xhigh(unsupported))

        fake_cost = {
            "vertex_ai/gemini-4-future-custom": {"supports_xhigh_reasoning_effort": True},
            "vertex_ai/gemini-4-disabled-custom": {"supports_xhigh_reasoning_effort": False},
        }
        with mock.patch.object(litellm, "model_cost", fake_cost):
            self.assertTrue(C.gemini_supports_xhigh("vertex_ai/gemini-4-future-custom"))
            self.assertTrue(C.gemini_supports_xhigh("gemini/gemini-4-future-custom"))
            self.assertTrue(
                C.gemini_supports_xhigh("vertex_ai/gemini-4-future-custom-cyber-permissive")
            )
            self.assertFalse(C.gemini_supports_xhigh("vertex_ai/gemini-4-disabled-custom"))
            self.assertFalse(C.gemini_supports_xhigh("vertex_ai/gemini-4-other-custom"))

        # Non-Gemini non-Claude routes remain clamped to high.
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "dummy"}, clear=True):
            _, kw_oai = C.get_llm_kwargs(model_id="openai/gpt-4o", reasoning_effort="xhigh")
        self.assertEqual(kw_oai.get("reasoning_effort"), "high")

    def test_litellm_wire_payload_xhigh_and_clamped_gemini_models(self):
        import asyncio
        import httpx
        import litellm
        from google.adk.models.llm_request import LlmRequest
        from google.genai import types
        from litellm.llms.vertex_ai.gemini.vertex_and_google_ai_studio_gemini import (
            VertexGeminiConfig,
            VertexLLM,
        )

        fake_resp = {
            "candidates": [
                {
                    "content": {"role": "model", "parts": [{"text": "ok"}]},
                    "finishReason": "STOP",
                    "index": 0,
                }
            ],
            "usageMetadata": {
                "promptTokenCount": 10,
                "candidatesTokenCount": 2,
                "totalTokenCount": 12,
            },
        }
        cases = (
            ("gemini-4-hydrogen", "xhigh", "xhigh"),
            ("gemini-4-hydrogen", "max", "xhigh"),
            ("gemini-4-neon", "xhigh", "xhigh"),
            ("gemini-4-neon", "max", "xhigh"),
            ("gemini-4-neon-cyber-permissive", "xhigh", "xhigh"),
            ("gemini-helium", "low", "low"),
            ("gemini-helium", "high", "high"),
            ("gemini-helium", "xhigh", "xhigh"),
            ("gemini-helium", "max", "xhigh"),
            ("gemini-4-carbon", "xhigh", "high"),
            ("gemini-4-carbon", "max", "high"),
            ("gemini-4-argon", "xhigh", "high"),
            ("gemini-4-argon", "max", "high"),
            ("gemini-3.8-flash", "xhigh", "high"),
            ("gemini-3.8-flash", "max", "high"),
        )
        env = {
            "GOOGLE_CLOUD_PROJECT": "test-project",
            "VERTEXAI_LOCATION": "global",
            "GEMINI_API_KEY": "dummy-key",
            "LITELLM_LOCAL_MODEL_COST_MAP": "True",
            "LITELLM_MODE": "PRODUCTION",
        }

        async def _capture(wire_kw: dict) -> dict:
            bodies: list[dict] = []

            async def _fake_send(_client, request: httpx.Request, **_kwargs):
                if request.content:
                    bodies.append(json.loads(request.content.decode("utf-8")))
                return httpx.Response(200, json=fake_resp, request=request)

            llm = C.ResilientLiteLlm(**wire_kw)
            req = LlmRequest(
                model=wire_kw["model"],
                contents=[types.Content(role="user", parts=[types.Part.from_text(text="ping")])],
            )
            with (
                mock.patch.object(VertexLLM, "_ensure_access_token", return_value=("tok", "test-project")),
                mock.patch.object(
                    VertexLLM, "_ensure_access_token_async", return_value=("tok", "test-project")
                ),
                mock.patch.object(httpx.AsyncClient, "send", _fake_send),
            ):
                async for _ in llm.generate_content_async(req, stream=False):
                    pass
            self.assertTrue(bodies, f"expected outbound HTTP payload for {wire_kw['model']}")
            return bodies[-1]

        with mock.patch.dict(os.environ, env, clear=True):
            for prefix in ("vertex_ai", "gemini"):
                for bare, asked, expected in cases:
                    model_id = f"{prefix}/{bare}"
                    with self.subTest(model=model_id, asked=asked):
                        _, kw = C.get_llm_kwargs(model_id=model_id, reasoning_effort=asked)
                        self.assertEqual(kw.get("reasoning_effort"), expected)
                        self.assertEqual(kw.get("allowed_openai_params"), ["reasoning_effort"])
                        body = asyncio.run(_capture(kw))
                        self.assertNotIn("reasoning_effort", body)
                        thinking_cfg = (body.get("generationConfig") or {}).get("thinkingConfig") or {}
                        self.assertEqual(thinking_cfg.get("thinkingLevel"), expected)
                        self.assertIs(thinking_cfg.get("includeThoughts"), True)
                        self.assertNotIn("thinkingBudget", thinking_cfg)

        # Raw LiteLLM mapping still rejects xhigh for Gemini models that cap at high.
        cfg = VertexGeminiConfig()
        for capped in ("gemini-4-carbon", "gemini-4-argon", "gemini-3.8-flash"):
            with self.subTest(raw_rejected=capped):
                with self.assertRaises(litellm.utils.UnsupportedParamsError):
                    cfg.map_openai_params(
                        non_default_params={"reasoning_effort": "xhigh"},
                        optional_params={},
                        model=capped,
                        drop_params=False,
                    )

    def test_context_limit_resolves_gemini_4_hydrogen_and_cyber_variant_base_fallback(self):
        import litellm

        self.assertEqual(C.resolve_context_limit("vertex_ai/gemini-4-hydrogen"), 1_048_576)
        self.assertEqual(C.resolve_context_limit("gemini/gemini-4-hydrogen"), 1_048_576)
        # Cyber-permissive variant inherits base model window when base exists in model_cost.
        self.assertEqual(
            C.resolve_context_limit("vertex_ai/gemini-4-hydrogen-cyber-permissive"),
            1_048_576,
        )
        fake_cost = {"vertex_ai/gemini-4-neon": {"max_input_tokens": 1_048_576}}
        with (
            mock.patch.object(litellm, "get_max_input_tokens", return_value=None, create=True),
            mock.patch.object(litellm, "model_cost", fake_cost),
            mock.patch.object(litellm, "get_model_info", side_effect=KeyError("missing")),
        ):
            self.assertEqual(
                C.resolve_context_limit("vertex_ai/gemini-4-neon-cyber-permissive"),
                1_048_576,
            )
            self.assertIsNone(C.resolve_context_limit("vertex_ai/gemini-4-unknown-cyber-permissive"))

    def test_explicit_stem_cache_disabled_for_gemini_4_enabled_for_gemini_3(self):
        fake_ctx = SimpleNamespace(sandbox=object(), enable_context_cache=True)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MANTIS_EXPLICIT_STEM_CACHE", None)
            self.assertFalse(C.is_explicit_gemini_cache_eligible("vertex_ai/gemini-4-hydrogen", fake_ctx))
            self.assertFalse(
                C.is_explicit_gemini_cache_eligible("vertex_ai/gemini-4-neon-cyber-permissive", fake_ctx)
            )
            self.assertTrue(C.is_explicit_gemini_cache_eligible("vertex_ai/gemini-3.8-flash", fake_ctx))


if __name__ == "__main__":
    unittest.main()
