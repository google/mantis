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

"""Regression tests for dedupe_findings error messages."""

from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

_REF_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REF_ROOT))

from core.context import RunContext, current_run_context  # noqa: E402
from core.database import init_db, write_findings  # noqa: E402
from tools import research_tools as rt  # noqa: E402


class DedupeFindingsClosedPrimaryTest(unittest.TestCase):
    def test_closed_primary_id_reports_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "test.db")
            init_db(db)
            write_findings(
                db,
                "a.py",
                [
                    {
                        "title": "Closed bug",
                        "description": "desc",
                        "severity": "MEDIUM",
                        "cwe": "CWE-89",
                        "filepath": "a.py",
                        "line_numbers": [1],
                        "remediation": "fix",
                    }
                ],
                run_id="r1",
            )
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE findings SET status = 'non_viable', campaign = 'a.py' WHERE id = 1")
                conn.commit()
            rc = RunContext(jail_dir=tmp, db_path=db, run_id="r1", target_file="a.py")
            tok = current_run_context.set(rc)
            try:
                out = rt.dedupe_findings(primary_title="Closed bug", primary_id=1)
            finally:
                current_run_context.reset(tok)
            self.assertIn("already closed", out)
            self.assertIn("status='non_viable'", out)

            tok2 = current_run_context.set(rc)
            try:
                out_missing = rt.dedupe_findings(primary_title="Missing", primary_id=999)
            finally:
                current_run_context.reset(tok2)
            self.assertIn("does not refer to an active in-scope finding", out_missing)


if __name__ == "__main__":
    unittest.main()
