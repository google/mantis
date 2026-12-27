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

"""Temporary gate tests rejecting sandboxed harness mode in evals/matrix.py.

Replaced by the full matrix harness suite once evals/matrix.py supports
sandboxed arms.
"""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from evals import matrix

_EXPECTED_MSG = "sandboxed harness mode is not yet supported in evals/matrix.py"


def _write_workflow(path: Path, *, harness: dict | None) -> dict:
    raw = json.loads(matrix.DEFAULT_WORKFLOW_PATH.read_text(encoding="utf-8"))
    cfg = raw.setdefault("config", {})
    if harness is None:
        cfg.pop("harness", None)
    else:
        cfg["harness"] = harness
    path.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    return raw


class TestMatrixSandboxedTempGate(unittest.TestCase):
    def test_compile_arm_workflow_rejects_sandboxed_base_and_arm_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sb_wf = Path(td) / "sandboxed.json"
            _write_workflow(
                sb_wf,
                harness={"mode": "sandboxed", "image": "mantis-agy:local"},
            )
            shared = matrix.SharedSpec(sandbox="gvisor")

            with self.assertRaises(ValueError) as ctx_base:
                matrix.compile_arm_workflow(
                    matrix.ArmSpec(name="base-sb"),
                    shared,
                    base_workflow_path=sb_wf,
                )
            self.assertEqual(str(ctx_base.exception), _EXPECTED_MSG)

            with self.assertRaises(ValueError) as ctx_arm:
                matrix.compile_arm_workflow(
                    matrix.ArmSpec(name="arm-sb", workflow=sb_wf),
                    shared,
                    base_workflow_path=matrix.DEFAULT_WORKFLOW_PATH,
                )
            self.assertEqual(str(ctx_arm.exception), _EXPECTED_MSG)

    def test_compile_arm_workflow_allows_pipeline_and_absent_harness(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pipe_wf = Path(td) / "pipeline.json"
            _write_workflow(pipe_wf, harness={"mode": "pipeline"})
            compiled = matrix.compile_arm_workflow(
                matrix.ArmSpec(name="pipe", workflow=pipe_wf),
                matrix.SharedSpec(),
            )
            self.assertEqual(compiled["config"]["harness"], {"mode": "pipeline"})

            default_compiled = matrix.compile_arm_workflow(
                matrix.ArmSpec(name="default"),
                matrix.SharedSpec(),
            )
            self.assertNotIn("harness", default_compiled["config"])

    def test_validate_compiled_workflow_rejects_sandboxed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sb_wf = Path(td) / "sandboxed.json"
            raw = _write_workflow(
                sb_wf,
                harness={"mode": "sandboxed", "image": "mantis-agy:local"},
            )
            with self.assertRaises(ValueError) as ctx:
                matrix.validate_compiled_workflow(raw, arm_name="sb")
            self.assertEqual(str(ctx.exception), _EXPECTED_MSG)

            # Also rejects before image validation when mode is sandboxed.
            raw_no_img = _write_workflow(sb_wf, harness={"mode": "sandboxed"})
            with self.assertRaises(ValueError) as ctx2:
                matrix.validate_compiled_workflow(raw_no_img, arm_name="sb")
            self.assertEqual(str(ctx2.exception), _EXPECTED_MSG)

    def test_extra_args_rejects_harness_flag_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "target"
            target.mkdir()
            (target / "app.py").write_text("x = 1\n", encoding="utf-8")
            bad_args_list = [
                ["--harness-mode", "sandboxed"],
                ["--harness-mode=sandboxed"],
                ["--harness-image", "mantis-agy:local"],
                ["--harness-image=mantis-agy:local"],
                ["--harness-verify", "replay"],
                ["--harness-verify=replay"],
                ["--harness-m", "sandboxed"],
                ["--harness-m=sandboxed"],
                ["--harness-i", "mantis-agy:local"],
                ["--harness-i=mantis-agy:local"],
                ["--harness-v", "replay"],
                ["--harness-v=replay"],
            ]
            for bad_args in bad_args_list:
                with self.subTest(scope="arm", args=bad_args):
                    spec = {
                        "targets": [{"name": "t", "path": str(target)}],
                        "arms": [{"name": "a", "extra_args": bad_args}],
                    }
                    with self.assertRaisesRegex(ValueError, r"--harness-"):
                        matrix.parse_matrix_spec(spec, base_dir=Path(td))
                with self.subTest(scope="shared", args=bad_args):
                    spec = {
                        "targets": [{"name": "t", "path": str(target)}],
                        "shared": {"extra_args": bad_args},
                        "arms": [{"name": "a"}],
                    }
                    with self.assertRaisesRegex(ValueError, r"--harness-"):
                        matrix.parse_matrix_spec(spec, base_dir=Path(td))

            abbrev_managed = [
                ["--harness"],
                ["--har=sandboxed"],
                ["--h"],
                ["--mod", "x"],
                ["--mod=x"],
                ["--stage-m=critic=x"],
                ["--stage-s=critic=adk"],
                ["--sd=antigravity"],
                ["--reason=high"],
                ["--work=other.json"],
                ["--d=other.db"],
                ["--spend=other.json"],
                ["--trans=other.jsonl"],
            ]
            for bad_args in abbrev_managed:
                with self.subTest(scope="arm", args=bad_args):
                    spec = {
                        "targets": [{"name": "t", "path": str(target)}],
                        "arms": [{"name": "a", "extra_args": bad_args}],
                    }
                    with self.assertRaisesRegex(ValueError, r"managed by evals\.matrix"):
                        matrix.parse_matrix_spec(spec, base_dir=Path(td))
                with self.subTest(scope="shared", args=bad_args):
                    spec = {
                        "targets": [{"name": "t", "path": str(target)}],
                        "shared": {"extra_args": bad_args},
                        "arms": [{"name": "a"}],
                    }
                    with self.assertRaisesRegex(ValueError, r"managed by evals\.matrix"):
                        matrix.parse_matrix_spec(spec, base_dir=Path(td))

            # Legitimate distinct launcher flags (including --db-timeout and --) stay allowed.
            ok_shared = ["--db-timeout", "30", "--max-time", "1h", "--depth", "50", "--timeout=60"]
            ok_arm = ["--db-timeout=45", "--no-memory", "--seed-report", "s.json", "--"]
            parsed = matrix.parse_matrix_spec(
                {
                    "targets": [{"name": "t", "path": str(target)}],
                    "shared": {"extra_args": ok_shared},
                    "arms": [{"name": "a", "extra_args": ok_arm}],
                },
                base_dir=Path(td),
            )
            self.assertEqual(parsed.shared.extra_args, tuple(ok_shared))
            self.assertEqual(parsed.arms[0].extra_args, tuple(ok_arm))


if __name__ == "__main__":
    unittest.main()
