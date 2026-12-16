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
        self.assertEqual(model_id, "vertex_ai/gemini-4-neon-cyber-permissive")
        self.assertEqual(kw.get("reasoning_effort"), "medium")
        self.assertEqual(kw.get("allowed_openai_params"), ["reasoning_effort"])
        self.assertEqual(kw.get("vertex_location"), "global")
        self.assertEqual(kw.get("cache_control_injection_points"), [])
        self.assertEqual(len(kw.get("safety_settings") or []), 4)
        self.assertTrue(all(s["threshold"] == "BLOCK_NONE" for s in kw["safety_settings"]))
        self.assertEqual(kw_xhigh.get("reasoning_effort"), "high")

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
