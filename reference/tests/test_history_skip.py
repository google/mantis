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

"""Regression tests for history skip messaging and DB artifact recording."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

_REF_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REF_ROOT))

from core.context import RunContext, current_run_context  # noqa: E402
from core.database import init_db, read_artifact  # noqa: E402
from core.graph_loader import _make_static_skip_before_agent_callback  # noqa: E402


class StaticOnlyEnvironment:
    pass


class MicrosandboxEnvironment:
    pass


class HistorySkipMessageTest(unittest.TestCase):
    def _run_history_skip(self, sandbox):
        cb = _make_static_skip_before_agent_callback("history")
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "test.db")
            init_db(db)
            rc = RunContext(jail_dir=tmp, sandbox=sandbox, db_path=db, run_id="r1", target_file="a.py")
            tok = current_run_context.set(rc)
            try:
                out = cb(callback_context=SimpleNamespace(state={}))
            finally:
                current_run_context.reset(tok)
            raw_art = read_artifact(db, filepath="workspace/historical_learnings.jsonl", run_id="r1")
            return out.parts[0].text, json.loads(raw_art)

    def test_static_sandbox_keeps_static_only_message_and_artifact(self):
        msg, art = self._run_history_skip(StaticOnlyEnvironment())
        self.assertEqual(msg, "[history] Skipped stage in static-only sandbox mode.")
        self.assertEqual(art, {"history_status": "SKIPPED_STATIC_SANDBOX"})

    def test_dynamic_sandbox_reports_sandbox_active_message_and_artifact(self):
        msg, art = self._run_history_skip(MicrosandboxEnvironment())
        self.assertEqual(msg, "[history] Skipped stage (sandbox active).")
        self.assertEqual(art, {"history_status": "SKIPPED_SANDBOX_ACTIVE"})


if __name__ == "__main__":
    unittest.main()
