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

"""Regression tests for omitting changed-mode-only tool declarations."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

from google.adk.models.llm_request import LlmRequest
from google.adk.tools.base_tool import BaseTool
from google.genai import types

_REF_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REF_ROOT))

import core.config as C  # noqa: E402
from core.context import RunContext, current_run_context  # noqa: E402
from core.graph_loader import _filter_changed_only_tools_in_permissions_text  # noqa: E402


class _DummyTool(BaseTool):
    def __init__(self, name: str):
        super().__init__(name=name, description=f"dummy {name}")


def _make_request(*tool_names: str) -> LlmRequest:
    return LlmRequest(
        model="openai/test",
        config=types.GenerateContentConfig(
            tools=[
                types.Tool(
                    function_declarations=[
                        types.FunctionDeclaration(name=n) for n in tool_names
                    ]
                )
            ]
        ),
        tools_dict={n: _DummyTool(n) for n in tool_names},
    )


def _decl_names(req: LlmRequest) -> list[str]:
    out = []
    for t in req.config.tools or ():
        out.extend(d.name for d in t.function_declarations or ())
    return out


class ChangedOnlyToolGatingTest(unittest.TestCase):
    def _run(self, scan_mode: str, *tool_names: str):
        req = _make_request(*tool_names)
        rc = RunContext(jail_dir="", db_path="", run_id="r1", target_file="a.py", scan_mode=scan_mode)
        tok = current_run_context.set(rc)
        try:
            out = C._strip_changed_only_tools_for_request(req)
        finally:
            current_run_context.reset(tok)
        return req, out

    def test_non_changed_modes_omit_regression_tools_without_mutating_request(self):
        for mode in ("whole", "file-by-file", "cross-functional", "auto"):
            orig, filtered = self._run(
                mode, "read_file", "record_regression_check", "list_prior_findings"
            )
            self.assertEqual(_decl_names(filtered), ["read_file"], mode)
            self.assertEqual(
                _decl_names(orig),
                ["read_file", "record_regression_check", "list_prior_findings"],
                mode,
            )
            self.assertIn("record_regression_check", filtered.tools_dict)

    def test_stripping_all_tools_sets_config_tools_to_none(self):
        _orig, filtered = self._run("whole", "record_regression_check", "list_prior_findings")
        self.assertIsNone(filtered.config.tools)

    def test_changed_and_unset_modes_keep_all_tools(self):
        for mode in ("changed", ""):
            orig, filtered = self._run(
                mode, "read_file", "record_regression_check", "list_prior_findings"
            )
            self.assertIs(filtered, orig, mode)
            self.assertEqual(
                _decl_names(filtered),
                ["read_file", "record_regression_check", "list_prior_findings"],
                mode,
            )

    def test_stage_tool_permissions_text_omits_changed_only_tools(self):
        prompt = (
            "STAGE TOOL PERMISSIONS: In stage 'researcher', you may ONLY call: "
            "[get_plan, list_prior_findings, read_file, record_regression_check]."
        )
        self.assertEqual(
            _filter_changed_only_tools_in_permissions_text(prompt, "cross-functional"),
            "STAGE TOOL PERMISSIONS: In stage 'researcher', you may ONLY call: [get_plan, read_file].",
        )
        self.assertEqual(_filter_changed_only_tools_in_permissions_text(prompt, "changed"), prompt)
        self.assertEqual(_filter_changed_only_tools_in_permissions_text(prompt, ""), prompt)


if __name__ == "__main__":
    unittest.main()
