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

import json
import os
import unittest

from tools import TOOLS
from tools.todo_tool import todo


class _Ctx:
    def __init__(self, agent_name="researcher", invocation_id="inv-1", state=None):
        self.agent_name = agent_name
        self.invocation_id = invocation_id
        self.state = {} if state is None else state


class TodoToolTest(unittest.TestCase):
    def test_empty_read(self):
        self.assertEqual(todo(_Ctx()), "Todo list is empty.")

    def test_write_then_read(self):
        ctx = _Ctx()
        out = todo(ctx, "write", [
            {"content": "trace sink", "status": "completed"},
            {"content": "check auth", "status": "in_progress"},
            "write report",
        ])
        self.assertIn("(1/3 done)", out)
        self.assertIn("[x] 1. trace sink", out)
        self.assertIn("[~] 2. check auth", out)
        self.assertIn("[ ] 3. write report", out)
        self.assertEqual(todo(ctx, "read"), out)

    def test_write_replaces_list(self):
        ctx = _Ctx()
        todo(ctx, "write", ["a", "b"])
        out = todo(ctx, "write", [{"content": "c", "status": "cancelled"}])
        self.assertEqual(out, "Todo list (1/1 done):\n[-] 1. c")

    def test_invalid_input_is_rejected_without_changing_list(self):
        ctx = _Ctx()
        todo(ctx, "write", ["a"])
        self.assertIn("status must be one of", todo(ctx, "write", [{"content": "x", "status": "done"}]))
        self.assertIn("has no content", todo(ctx, "write", [{"status": "pending"}]))
        self.assertIn("needs todos", todo(ctx, "write"))
        self.assertIn('action must be', todo(ctx, "delete"))
        self.assertIn("[ ] 1. a", todo(ctx))

    def test_lists_are_scoped_per_agent_and_invocation(self):
        state = {}
        todo(_Ctx("researcher", "inv-1", state), "write", ["a"])
        self.assertEqual(todo(_Ctx("reviewer", "inv-1", state)), "Todo list is empty.")
        self.assertEqual(todo(_Ctx("researcher", "inv-2", state)), "Todo list is empty.")
        self.assertTrue(all(k.startswith("temp:") for k in state))

    def test_registered_and_schema_hides_tool_context(self):
        from google.adk.tools.function_tool import FunctionTool

        self.assertIs(TOOLS["todo"], todo)
        decl = FunctionTool(todo)._get_declaration().model_dump(exclude_none=True)
        schema = decl.get("parameters_json_schema") or decl.get("parameters")
        self.assertEqual(set(schema["properties"]), {"action", "todos"})

    def test_guidance_only_for_stages_with_todo(self):
        from core.prompts import TODO_TOOL_GUIDANCE, with_todo_guidance

        self.assertEqual(with_todo_guidance("base", ["read_file"]), "base")
        once = with_todo_guidance("base", ["read_file", "todo"])
        self.assertEqual(once, f"base\n\n{TODO_TOOL_GUIDANCE}")
        self.assertEqual(with_todo_guidance(once, ["todo"]), once)

    def test_every_agent_stage_has_todo(self):
        path = os.path.join(os.path.dirname(__file__), "..", "workflow.json")
        with open(path) as f:
            nodes = json.load(f)["nodes"]
        for node in nodes:
            if node.get("type") == "agent" and node.get("tools"):
                self.assertIn("todo", node["tools"], node.get("id"))


if __name__ == "__main__":
    unittest.main()
