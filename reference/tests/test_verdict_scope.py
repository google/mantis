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

"""Regression tests for reviewer/critic finding_verdicts coverage warnings."""

from __future__ import annotations

import io
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REF_ROOT))

from core.context import RunContext, current_run_context  # noqa: E402
from core.database import init_db, write_findings  # noqa: E402
import core.graph_loader as gl  # noqa: E402


class VerdictScopeTest(unittest.TestCase):
    def _seed_db(self, db_path: str) -> None:
        init_db(db_path)
        write_findings(
            db_path,
            "routes/login.ts",
            [
                {
                    "title": "Prior campaign cross-file bug",
                    "description": "d",
                    "severity": "MEDIUM",
                    "cwe": "CWE-89",
                    "filepath": "routes/login.ts",
                    "line_numbers": [10],
                    "code_paths": ["server.ts:10"],
                    "remediation": "fix",
                }
            ],
            run_id="r1",
            status="static_confirmed",
        )
        write_findings(
            db_path,
            "server.ts",
            [
                {
                    "title": "Current bug 1",
                    "description": "d",
                    "severity": "HIGH",
                    "cwe": "CWE-284",
                    "filepath": "server.ts",
                    "line_numbers": [20],
                    "remediation": "fix",
                },
                {
                    "title": "Current bug 2",
                    "description": "d",
                    "severity": "LOW",
                    "cwe": "CWE-200",
                    "filepath": "server.ts",
                    "line_numbers": [30],
                    "remediation": "fix",
                },
                {
                    "title": "Merged bug",
                    "description": "d",
                    "severity": "LOW",
                    "cwe": "CWE-200",
                    "filepath": "server.ts",
                    "line_numbers": [40],
                    "remediation": "fix",
                },
            ],
            run_id="r1",
        )
        with sqlite3.connect(db_path) as conn:
            conn.execute("UPDATE findings SET campaign = 'routes/login.ts' WHERE id = 1")
            conn.execute("UPDATE findings SET campaign = 'server.ts' WHERE id IN (2, 3, 4)")
            conn.execute("UPDATE findings SET status = 'duplicate_merged' WHERE id = 4")
            conn.commit()

    def test_real_db_excludes_closed_from_out_of_scope_and_other_campaign_from_omitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "test.db")
            self._seed_db(db)
            rc = RunContext(jail_dir=tmp, db_path=db, run_id="r1", target_file="server.ts")
            entries = [
                {"finding_id": 2, "route": "confirmed", "reason": "valid"},
                {"finding_id": 4, "route": "confirmed", "reason": "already merged"},
            ]
            tok = current_run_context.set(rc)
            try:
                buf = io.StringIO()
                with redirect_stderr(buf):
                    gl._persist_finding_promotions("reviewer", entries, "confirmed", None)
                self.assertIn("omitted=[3]", buf.getvalue())
                self.assertIn("out_of_scope=[]", buf.getvalue())

                buf_unknown = io.StringIO()
                with redirect_stderr(buf_unknown):
                    gl._persist_finding_promotions(
                        "reviewer",
                        entries + [{"finding_id": 99, "route": "confirmed", "reason": "nope"}],
                        "confirmed",
                        None,
                    )
                self.assertIn("out_of_scope=[99]", buf_unknown.getvalue())
            finally:
                current_run_context.reset(tok)

    def test_critic_omitted_warning_scoped_to_prior_promoted_cohort(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "test.db")
            self._seed_db(db)
            rc = RunContext(
                jail_dir=tmp,
                db_path=db,
                run_id="r1",
                target_file="server.ts",
                promoted_finding_ids={2},
            )
            entries = [{"finding_id": 2, "route": "viable", "reason": "confirmed"}]
            tok = current_run_context.set(rc)
            try:
                buf = io.StringIO()
                with redirect_stderr(buf):
                    gl._persist_finding_promotions("critic", entries, "viable", None)
                self.assertNotIn("partial finding_verdicts coverage", buf.getvalue())
            finally:
                current_run_context.reset(tok)


if __name__ == "__main__":
    unittest.main()
