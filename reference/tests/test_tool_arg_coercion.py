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

"""Unit and wire tests for schema-driven coercion of JSON-stringified tool arguments."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

import httpx  # noqa: E402
from google.adk.models import LlmRequest, LlmResponse  # noqa: E402
from google.adk.tools import FunctionTool  # noqa: E402
from google.genai import types  # noqa: E402

import core.config as C  # noqa: E402
from tools.research_tools import (  # noqa: E402
    dedupe_findings,
    record_learning,
    report_findings,
    write_file,
)


class ToolArgCoercionTest(unittest.TestCase):
    """Covers `coerce_stringified_tool_args` for XML/schema-peeking tool parsers."""

    def _request_with_mantis_tools(self) -> LlmRequest:
        req = LlmRequest(
            model="vertex_ai/openai/mg-endpoint-example",
            contents=[types.Content(role="user", parts=[types.Part.from_text(text="go")])],
            config=types.GenerateContentConfig(),
        )
        req.append_tools([
            FunctionTool(report_findings),
            FunctionTool(record_learning),
            FunctionTool(dedupe_findings),
            FunctionTool(write_file),
        ])
        return req

    def test_decodes_ref_and_anyof_args_while_preserving_string_params(self):
        req = self._request_with_mantis_tools()
        resp = LlmResponse(
            content=types.Content(
                role="model",
                parts=[
                    types.Part(
                        function_call=types.FunctionCall(
                            name="report_findings",
                            args={"report": '{"findings": [{"title": "Zip slip", "line_numbers": [30, 35]}]}'},
                        )
                    ),
                    types.Part(
                        function_call=types.FunctionCall(
                            name="record_learning",
                            args={"learning": '{"category": "auth", "cue": "missing check", "lesson": "verify"}'},
                        )
                    ),
                    types.Part(
                        function_call=types.FunctionCall(
                            name="dedupe_findings",
                            args={
                                "primary_title": "Zip slip",
                                "primary_id": "1",
                                "duplicate_ids": "[2, 3]",
                            },
                        )
                    ),
                    types.Part(
                        function_call=types.FunctionCall(
                            name="write_file",
                            args={
                                "filepath": "out.json",
                                "content": '{"keep": "as_string"}',
                            },
                        )
                    ),
                ],
            ),
            partial=False,
        )

        out = C.coerce_stringified_tool_args(resp, req)
        fc_report, fc_learning, fc_dedupe, fc_write = [p.function_call for p in out.content.parts]
        self.assertEqual(
            fc_report.args["report"],
            {"findings": [{"title": "Zip slip", "line_numbers": [30, 35]}]},
        )
        self.assertEqual(
            fc_learning.args["learning"],
            {"category": "auth", "cue": "missing check", "lesson": "verify"},
        )
        self.assertEqual(fc_dedupe.args["primary_id"], 1)
        self.assertEqual(fc_dedupe.args["duplicate_ids"], [2, 3])
        # Parameters permitting `string` must never be JSON-decoded.
        self.assertEqual(fc_write.args["content"], '{"keep": "as_string"}')
        self.assertIsInstance(fc_write.args["content"], str)

    def test_handles_genai_schema_objects_booleans_and_numbers(self):
        decl = types.FunctionDeclaration(
            name="custom_tool",
            description="Test tool using google.genai.types.Schema.",
            parameters=types.Schema(
                type=types.Type.OBJECT,
                properties={
                    "cfg": types.Schema(type=types.Type.OBJECT),
                    "items": types.Schema(type=types.Type.ARRAY),
                    "enabled": types.Schema(type=types.Type.BOOLEAN),
                    "threshold": types.Schema(type=types.Type.NUMBER),
                    "label": types.Schema(type=types.Type.STRING),
                },
            ),
        )
        req = LlmRequest(
            model="vertex_ai/openai/mg-endpoint-example",
            contents=[types.Content(role="user", parts=[types.Part.from_text(text="go")])],
            config=types.GenerateContentConfig(
                tools=[types.Tool(function_declarations=[decl])],
            ),
        )
        resp = LlmResponse(
            content=types.Content(
                role="model",
                parts=[
                    types.Part(
                        function_call=types.FunctionCall(
                            name="custom_tool",
                            args={
                                "cfg": '{"a": 1}',
                                "items": '["x", "y"]',
                                "enabled": "true",
                                "threshold": "0.75",
                                "label": "true",
                            },
                        )
                    )
                ],
            ),
            partial=False,
        )

        C.coerce_stringified_tool_args(resp, req)
        args = resp.content.parts[0].function_call.args
        self.assertEqual(args["cfg"], {"a": 1})
        self.assertEqual(args["items"], ["x", "y"])
        self.assertIs(args["enabled"], True)
        self.assertEqual(args["threshold"], 0.75)
        self.assertEqual(args["label"], "true")

    def test_invalid_json_partial_chunks_and_cyclic_refs_fail_safe(self):
        req = self._request_with_mantis_tools()

        bad = LlmResponse(
            content=types.Content(
                role="model",
                parts=[
                    types.Part(
                        function_call=types.FunctionCall(
                            name="report_findings",
                            args={"report": "{not valid json"},
                        )
                    )
                ],
            ),
            partial=False,
        )
        C.coerce_stringified_tool_args(bad, req)
        self.assertEqual(bad.content.parts[0].function_call.args["report"], "{not valid json")

        partial = LlmResponse(
            content=types.Content(
                role="model",
                parts=[
                    types.Part(
                        function_call=types.FunctionCall(
                            name="report_findings",
                            args={"report": '{"findings": []}'},
                        )
                    )
                ],
            ),
            partial=True,
        )
        C.coerce_stringified_tool_args(partial, req)
        self.assertIsInstance(partial.content.parts[0].function_call.args["report"], str)

        cyclic_defs = {"Node": {"$ref": "#/$defs/Node"}}
        self.assertEqual(C._schema_allowed_types({"$ref": "#/$defs/Node"}, cyclic_defs), set())

    def test_resilient_litellm_wire_coerces_stringified_ref_tool_arg(self):
        clean_env = {"VERTEXAI_PROJECT": "test-project", "VERTEXAI_LOCATION": "us-central1"}
        stringified_report = json.dumps({"findings": [{"title": "Zip slip"}]})

        async def _fake_send(client_self, request: httpx.Request, **kwargs):
            return httpx.Response(
                200,
                json={
                    "id": "chatcmpl-sglang",
                    "object": "chat.completion",
                    "created": 1,
                    "model": "",
                    "choices": [
                        {
                            "index": 0,
                            "message": {
                                "role": "assistant",
                                "content": None,
                                "tool_calls": [
                                    {
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "report_findings",
                                            "arguments": json.dumps({"report": stringified_report}),
                                        },
                                    }
                                ],
                            },
                            "finish_reason": "tool_calls",
                        }
                    ],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 12, "total_tokens": 22},
                },
                request=request,
            )

        with mock.patch.dict(os.environ, clean_env, clear=True):
            resolved, kw = C.get_llm_kwargs(
                model_id="vertex_ai/openai/mg-endpoint-example",
                api_base="https://example.invalid/v1/projects/1/locations/us-central1/endpoints/mg-endpoint-example",
            )
            llm = C.ResilientLiteLlm(**kw)
            req = self._request_with_mantis_tools()
            req.model = resolved

            async def _collect():
                return [r async for r in llm.generate_content_async(req, stream=False)]

            with mock.patch.object(httpx.AsyncClient, "send", _fake_send), mock.patch(
                "litellm.llms.vertex_ai.vertex_llm_base.VertexBase._ensure_access_token",
                return_value=("fake-token", "test-project"),
            ):
                responses = asyncio.run(_collect())

        self.assertGreaterEqual(len(responses), 1)
        fcs = [
            p.function_call
            for r in responses
            if r.content and r.content.parts
            for p in r.content.parts
            if getattr(p, "function_call", None) is not None
        ]
        self.assertEqual(len(fcs), 1)
        self.assertEqual(fcs[0].name, "report_findings")
        self.assertEqual(fcs[0].args["report"], {"findings": [{"title": "Zip slip"}]})


if __name__ == "__main__":
    unittest.main()
