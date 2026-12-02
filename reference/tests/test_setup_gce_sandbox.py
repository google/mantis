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

"""scripts/setup_gce_sandbox.sh converges when rerun after a partial failure."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "setup_gce_sandbox.sh"

# Everything exists except the DNS rule, as after a failed rule creation.
_STUB = """#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
[[ "$*" == "dns response-policies rules describe"* ]] && exit 1
exit 0
"""


class SetupGceSandboxTest(unittest.TestCase):
    def test_a_rerun_adds_the_dns_rule_to_an_existing_policy(self):
        with tempfile.TemporaryDirectory() as tmp:
            stub = Path(tmp, "gcloud")
            stub.write_text(_STUB)
            stub.chmod(0o755)
            log = Path(tmp, "calls.log")
            env = dict(os.environ, PATH=f"{tmp}:{os.environ.get('PATH', '')}",
                       STUB_LOG=str(log), PROJECT_ID="proj", SOURCE_INSTANCE="")
            proc = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True,
                                  timeout=60, env=env)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            calls = log.read_text()
        self.assertIn("dns response-policies rules create block-all-domains", calls)
        self.assertNotIn("dns response-policies create", calls)


if __name__ == "__main__":
    unittest.main()
