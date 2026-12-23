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

"""Regression tests for record_plan input validation."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REF_ROOT))

from core.context import RunContext, current_run_context  # noqa: E402
from tools import research_tools as rt  # noqa: E402


class RecordPlanStringInputTest(unittest.TestCase):
    def test_valid_json_string_is_accepted(self):
        rc = RunContext(jail_dir="", db_path="dummy.db", run_id="r1", target_file="a.py")
        payload = json.dumps({"investigations": [{"title": "SQLi", "target_files": ["a.py"]}]})
        tok = current_run_context.set(rc)
        try:
            with mock.patch.object(rt, "_persist_artifact") as persist:
                out = rt.record_plan(payload)
            self.assertTrue(out.startswith("SUCCESS:"), out)
            persist.assert_called_once()
        finally:
            current_run_context.reset(tok)

    def test_malformed_json_string_returns_clear_error_not_attribute_error(self):
        rc = RunContext(jail_dir="", db_path="dummy.db", run_id="r1", target_file="a.py")
        tok = current_run_context.set(rc)
        try:
            with mock.patch.object(rt, "_persist_artifact") as persist:
                out = rt.record_plan('{"investigations": []}, "focus_areas": []}')
            self.assertTrue(out.startswith("ERROR SAVING PLAN:"), out)
            self.assertNotIn("model_dump", out)
            self.assertIn("JSON", out)
            persist.assert_not_called()
        finally:
            current_run_context.reset(tok)

    def test_non_dict_non_str_input_returns_validation_error_not_attribute_error(self):
        rc = RunContext(jail_dir="", db_path="dummy.db", run_id="r1", target_file="a.py")
        tok = current_run_context.set(rc)
        try:
            with mock.patch.object(rt, "_persist_artifact") as persist:
                out = rt.record_plan([{"title": "SQLi", "target_files": ["a.py"]}])
            self.assertTrue(out.startswith("ERROR SAVING PLAN:"), out)
            self.assertNotIn("model_dump", out)
            persist.assert_not_called()
        finally:
            current_run_context.reset(tok)


if __name__ == "__main__":
    unittest.main()
