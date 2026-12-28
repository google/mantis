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

"""Unit and security tests for harness bundle import, DB guards, replay, and SARIF."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import types
from typing import Any, Callable, Optional
import unittest
from unittest import mock

_REF_ROOT = str(Path(__file__).resolve().parent.parent)
if _REF_ROOT not in sys.path:
    sys.path.insert(0, _REF_ROOT)

from google.adk.environment import ExecutionResult

from core.context import RunContext, current_run_context
from core.database import (
    CLOSED_STATUSES,
    CURRENT_SCHEMA_VERSION,
    _lines_within_distance,
    current_open_findings,
    get_blocking_harness_attempts,
    has_harness_attempts,
    init_db,
    mark_harness_attempt_acknowledged,
    mark_harness_attempt_incomplete,
    mark_harness_attempt_pending,
    query_security_guidance,
    read_findings,
    record_finding_patch,
    update_finding_status_by_id,
    write_findings,
)
from core.environments.gvisor_launch import GvisorLaunchError
from core.environments.harness_transfer import GUEST_ID_RE
from core.environments.patch_fallback import unavailable_message
from core.harness_bundle import (
    ALLOWED_FINDING_FIELDS,
    BundleImportReport,
    BundleValidationError,
    EVIDENCE_ORIGIN_GUEST_POC,
    S1_ALLOWED_FROM_STATUSES,
    import_bundle,
    is_clean_replay_result,
    replay_bundle,
    validate_patch_diff_headers,
    write_bundle_import_report,
)
import core.harness_bundle.citations as hb_citations
import core.harness_bundle.importer as hb_importer
import core.harness_bundle.replay as hb_replay
from core.llm_gateway import (
    _neutralize_raw_html,
    safe_markdown_inline,
    sanitize_markdown_text,
)
from core.sarif import build_sarif, validate_sarif
from core.truncation import truncation_marker
from tools.sandbox_tools import (
    EVIDENCE_TRUNCATED_PREFIX,
    MANTIS_SENTINEL_TOKEN,
    run_sandbox_with_evidence,
)


def _synthetic_token() -> str:
    """Builds a synthetic token matching SecretScrubber without a static literal."""
    return "".join(["ghp", "_", "A" * 36])


_VALID_DIFF = (
    "diff --git a/src/vuln_handler.py b/src/vuln_handler.py\n"
    "index 1111111..2222222 100644\n"
    "--- a/src/vuln_handler.py\n"
    "+++ b/src/vuln_handler.py\n"
    "@@ -1,2 +1,2 @@\n"
    "-unsafe()\n"
    "+safe()\n"
    " return True\n"
)


def _fake_transfer_module(calls: list[dict[str, Any]]) -> types.ModuleType:
    mod = types.ModuleType("core.environments.harness_transfer")

    def build_poc_tar(
        poc_dir: Path,
        guest_id: str,
        out_tar_path: Path,
        *,
        exec_files: Any = frozenset(),
    ) -> Path:
        calls.append(
            {
                "poc_dir": Path(poc_dir),
                "guest_id": guest_id,
                "out_tar_path": Path(out_tar_path),
                "exec_files": frozenset(exec_files),
            }
        )
        Path(out_tar_path).write_bytes(b"fake-tar")
        return Path(out_tar_path)

    mod.GUEST_ID_RE = GUEST_ID_RE  # type: ignore[attr-defined]
    mod.build_poc_tar = build_poc_tar  # type: ignore[attr-defined]
    return mod


class _FakeReplayEnv:
    """Minimal GvisorEnvironment-like test double for S1/S2 replay."""

    def __init__(
        self,
        *,
        write_sentinel: bool = False,
        exec_result: Optional[ExecutionResult] = None,
        reg_result: Optional[ExecutionResult] = None,
        patch_result: str = "exit=0\npatching file src/vuln_handler.py\n",
        on_execute: Optional[Callable[[str], None]] = None,
        on_apply_patch: Optional[Callable[[str], None]] = None,
        on_stage: Optional[Callable[[], Any]] = None,
    ) -> None:
        self.write_sentinel = write_sentinel
        self.exec_result = exec_result or ExecutionResult(
            stdout="ok\n", stderr="", exit_code=0, timed_out=False
        )
        self.reg_result = reg_result or ExecutionResult(
            stdout="tests passed\n", stderr="", exit_code=0, timed_out=False
        )
        self.patch_result = patch_result
        self.on_execute = on_execute
        self.on_apply_patch = on_apply_patch
        self.on_stage = on_stage
        self.events: list[str] = []
        self.seen_contexts: list[dict[str, Any]] = []
        self.applied_diffs: list[str] = []
        self.staged: list[tuple[Path, str]] = []
        self.executed: list[tuple[str, Optional[float]]] = []
        self.closed = False
        self._exec_env: dict[str, str] = {}
        self._files: dict[str, bytes] = {}
        self._exec_count = 0

    def set_exec_env(self, env: dict[str, str]) -> None:
        self._exec_env = dict(env)

    def _snapshot_ctx(self) -> None:
        ctx = current_run_context.get()
        self.seen_contexts.append(
            {
                "db_path": getattr(ctx, "db_path", None),
                "run_id": getattr(ctx, "run_id", None),
                "active_node": getattr(ctx, "active_node", None),
                "sandbox_executed": getattr(ctx, "sandbox_executed", None),
                "patch_applied": getattr(ctx, "patch_applied", None),
            }
        )

    async def apply_patch(self, diff: str) -> str:
        self.events.append("apply_patch")
        self.applied_diffs.append(diff)
        self._snapshot_ctx()
        if self.on_apply_patch is not None:
            self.on_apply_patch(diff)
        return self.patch_result

    async def stage_poc_tar(self, tar_path: Any, guest_id: str) -> None:
        self.events.append("stage_poc_tar")
        if self.on_stage is not None:
            res = self.on_stage()
            if asyncio.iscoroutine(res):
                await res
        self.staged.append((Path(tar_path), guest_id))

    async def execute(self, command: str, *, timeout: Optional[float] = None) -> ExecutionResult:
        self.events.append(f"execute:{command}")
        self.executed.append((command, timeout))
        self._snapshot_ctx()
        if self.on_execute is not None:
            self.on_execute(command)
        # In S2, regression_test_cmd runs after apply_patch and before stage_poc_tar.
        if self.applied_diffs and not self.staged:
            return self.reg_result
        self._exec_count += 1
        if self._exec_count == 1:
            if self.write_sentinel:
                sfile = self._exec_env.get("MANTIS_SENTINEL_FILE", ".mantis_reached_sentinel")
                nonce = self._exec_env.get("MANTIS_SENTINEL_NONCE", "")
                payload = f"{MANTIS_SENTINEL_TOKEN}:{nonce}" if nonce else MANTIS_SENTINEL_TOKEN
                self._files[str(sfile)] = payload.encode("utf-8")
            return self.exec_result
        return self.reg_result

    async def read_file(self, path: Path) -> bytes:
        key = str(path)
        if key not in self._files:
            raise FileNotFoundError(key)
        return self._files[key]

    async def write_file(self, path: Path, content: Any) -> None:
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        self._files[str(path)] = data

    async def close(self) -> None:
        self.events.append("close")
        self.closed = True


class _TempDbMixin:
    def _make_tmp(self) -> tuple[str, str, Path]:
        tmp = os.path.realpath(tempfile.mkdtemp(prefix="mantis-pr3-test-"))
        self.addCleanup(shutil.rmtree, tmp, True)  # type: ignore[attr-defined]
        db_path = os.path.join(tmp, "knowledge.db")
        init_db(db_path)
        target = Path(tmp) / "target"
        (target / "src").mkdir(parents=True)
        (target / "src" / "vuln_handler.py").write_text(
            "unsafe()\nreturn True\n", encoding="utf-8"
        )
        return tmp, db_path, target


class TestDatabaseInsertOnlyAndGuards(_TempDbMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp, self.db, self.target = self._make_tmp()

    def _base_finding(self, **overrides: Any) -> dict[str, Any]:
        data: dict[str, Any] = {
            "title": "SQL injection in handle_login",
            "severity": "HIGH",
            "filepath": "src/vuln_handler.py",
            "line_numbers": [10],
            "cwe": "CWE-89",
            "description": "Unsanitized input reaches handle_login query",
            "remediation": "Use parameterized queries",
        }
        data.update(overrides)
        return data

    def test_schema_version_remains_three_and_returns_ids(self) -> None:
        self.assertEqual(CURRENT_SCHEMA_VERSION, 3)
        with sqlite3.connect(self.db) as conn:
            ver = conn.execute("PRAGMA user_version").fetchone()[0]
            tbl = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='harness_attempts'"
            ).fetchone()
        self.assertEqual(ver, 3)
        self.assertIsNotNone(tbl)

        self.assertEqual(write_findings(self.db, str(self.target), [], run_id="r1"), [])
        ids = write_findings(
            self.db, str(self.target), [self._base_finding()], run_id="r1", status="reported"
        )
        self.assertEqual(len(ids), 1)
        self.assertIsInstance(ids[0], int)
        # Default insert_only=False updates and returns the existing target_id.
        upd_ids = write_findings(
            self.db,
            str(self.target),
            [self._base_finding(remediation="Updated fix")],
            run_id="r1",
            status="reported",
        )
        self.assertEqual(upd_ids, ids)

    def test_insert_only_skips_composite_duplicate_without_modifying_row(self) -> None:
        first = write_findings(
            self.db,
            str(self.target),
            [self._base_finding(severity="LOW", remediation="orig")],
            run_id="r1",
            status="reported",
        )
        self.assertIsNotNone(first[0])
        second = write_findings(
            self.db,
            str(self.target),
            [self._base_finding(severity="CRITICAL", remediation="evil")],
            run_id="r1",
            status="reported",
            insert_only=True,
        )
        self.assertEqual(second, [None])
        rows = read_findings(self.db, run_id="r1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], first[0])
        self.assertEqual(rows[0]["severity"], "LOW")
        self.assertEqual(rows[0]["remediation"], "orig")

    def test_insert_only_ignores_explicit_id_and_never_updates_prior_row(self) -> None:
        first = write_findings(
            self.db,
            str(self.target),
            [self._base_finding(title="Original title", remediation="keep-me")],
            run_id="r1",
            status="reported",
        )
        fid1 = first[0]
        assert fid1 is not None
        second = write_findings(
            self.db,
            str(self.target),
            [
                {
                    "id": fid1,
                    "title": "Distinct XSS in render_page",
                    "severity": "MEDIUM",
                    "filepath": "src/vuln_handler.py",
                    "line_numbers": [50],
                    "cwe": "CWE-79",
                    "description": "Unescaped output in render_page",
                    "remediation": "Escape HTML",
                }
            ],
            run_id="r1",
            status="reported",
            insert_only=True,
        )
        self.assertEqual(len(second), 1)
        self.assertIsNotNone(second[0])
        self.assertNotEqual(second[0], fid1)
        rows = {r["id"]: r for r in read_findings(self.db, run_id="r1")}
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[fid1]["title"], "Original title")
        self.assertEqual(rows[fid1]["remediation"], "keep-me")

    def test_insert_only_skips_all_closed_statuses(self) -> None:
        for closed in CLOSED_STATUSES:
            rid = f"run-closed-{closed}"
            first = write_findings(
                self.db,
                str(self.target),
                [self._base_finding(line_numbers=[10])],
                run_id=rid,
                status=closed,
            )
            self.assertIsNotNone(first[0], closed)
            second = write_findings(
                self.db,
                str(self.target),
                [self._base_finding(line_numbers=[11])],
                run_id=rid,
                status="reported",
                insert_only=True,
            )
            self.assertEqual(second, [None], f"closed status {closed!r} must be skipped")
            self.assertEqual(len(read_findings(self.db, run_id=rid)), 1, closed)

    def test_insert_only_does_not_inherit_positive_status(self) -> None:
        for pos in (
            "confirmed",
            "viable",
            "static_confirmed",
            "dynamic_confirmed",
            "patch_verified",
        ):
            rid = f"run-pos-{pos}"
            write_findings(
                self.db,
                str(self.target),
                [self._base_finding(line_numbers=[10])],
                run_id=rid,
                status=pos,
            )
            second = write_findings(
                self.db,
                str(self.target),
                [self._base_finding(line_numbers=[11])],
                run_id=rid,
                status="reported",
                insert_only=True,
            )
            self.assertIsNotNone(second[0], pos)
            rows = {r["id"]: r for r in read_findings(self.db, run_id=rid)}
            self.assertEqual(rows[second[0]]["status"], "reported", pos)

    def test_update_finding_status_by_id_allowed_from_statuses(self) -> None:
        self.assertFalse(
            update_finding_status_by_id(self.db, "not-an-int", "r1", "dynamic_confirmed")  # type: ignore[arg-type]
        )
        for closed in CLOSED_STATUSES:
            rid = f"run-s1-block-{closed}"
            fid = write_findings(
                self.db, str(self.target), [self._base_finding()], run_id=rid, status=closed
            )[0]
            assert fid is not None
            ok = update_finding_status_by_id(
                self.db,
                fid,
                rid,
                "dynamic_confirmed",
                allowed_from_statuses=S1_ALLOWED_FROM_STATUSES,
                note=f"evidence_origin={EVIDENCE_ORIGIN_GUEST_POC}",
            )
            self.assertFalse(ok, closed)
            row = read_findings(self.db, run_id=rid)[0]
            self.assertEqual(row["status"], closed)
            self.assertEqual(row["triage_reasoning"], "")

        for allowed in S1_ALLOWED_FROM_STATUSES:
            rid = f"run-s1-ok-{allowed}"
            fid = write_findings(
                self.db, str(self.target), [self._base_finding()], run_id=rid, status=allowed
            )[0]
            assert fid is not None
            self.assertFalse(
                update_finding_status_by_id(
                    self.db, fid, rid, "dynamic_confirmed", allowed_from_statuses=()
                )
            )
            ok = update_finding_status_by_id(
                self.db,
                fid,
                rid,
                "dynamic_confirmed",
                allowed_from_statuses=S1_ALLOWED_FROM_STATUSES,
                note=f"evidence_origin={EVIDENCE_ORIGIN_GUEST_POC}",
            )
            self.assertTrue(ok, allowed)
            row = read_findings(self.db, run_id=rid)[0]
            self.assertEqual(row["status"], "dynamic_confirmed")
            self.assertIn(f"evidence_origin={EVIDENCE_ORIGIN_GUEST_POC}", row["triage_reasoning"])

        # Also exercise the no-note branch.
        fid_nn = write_findings(
            self.db, str(self.target), [self._base_finding()], run_id="r-nn", status="reported"
        )[0]
        assert fid_nn is not None
        self.assertTrue(
            update_finding_status_by_id(
                self.db,
                fid_nn,
                "r-nn",
                "dynamic_confirmed",
                allowed_from_statuses=S1_ALLOWED_FROM_STATUSES,
            )
        )

    def test_record_finding_patch_expected_status_blocks_mismatch_with_zero_writes(self) -> None:
        for bad_status in ("reported", "static_confirmed", "false_positive", "non_viable"):
            rid = f"run-s2-block-{bad_status}"
            fid = write_findings(
                self.db,
                str(self.target),
                [self._base_finding(remediation="orig-rem")],
                run_id=rid,
                status=bad_status,
            )[0]
            assert fid is not None
            ev = {
                str(fid): {
                    "reproduced": True,
                    "reattacked": True,
                    "reattack_present": False,
                    "ran": True,
                    "last_reattack_inconclusive": False,
                }
            }
            res = record_finding_patch(
                self.db,
                fid,
                rid,
                _VALID_DIFF,
                reattack_status="failed_to_bypass",
                remediation="new-rem",
                verified_evidence=True,
                finding_evidence=ev,
                expected_status="dynamic_confirmed",
                evidence_origin=EVIDENCE_ORIGIN_GUEST_POC,
            )
            self.assertIsNone(res, bad_status)
            row = read_findings(self.db, run_id=rid)[0]
            self.assertEqual(row["status"], bad_status)
            self.assertEqual(row["patch_diff"], "")
            self.assertEqual(row["patch_status"], "")
            self.assertEqual(row["remediation"], "orig-rem")

    def test_record_finding_patch_skips_okf_elevation_for_guest_poc(self) -> None:
        for rid, origin, expected_tier in (
            ("r-guest", EVIDENCE_ORIGIN_GUEST_POC, "unverified"),
            ("r-adk", "", "machine_confirmed"),
        ):
            fid = write_findings(
                self.db,
                str(self.target),
                [self._base_finding()],
                run_id=rid,
                status="dynamic_confirmed",
            )[0]
            assert fid is not None
            with sqlite3.connect(self.db) as conn:
                conn.execute(
                    "INSERT INTO okf_concepts "
                    "(run_id, concept_id, type, title, resource, trust_tier, verified_by) "
                    "VALUES (?, 'c1', 'finding', 'Concept', 'src/vuln_handler.py', 'unverified', '[]')",
                    (rid,),
                )
            ev = {
                str(fid): {
                    "reproduced": True,
                    "reattacked": True,
                    "reattack_present": False,
                    "ran": True,
                    "last_reattack_inconclusive": False,
                }
            }
            res = record_finding_patch(
                self.db,
                fid,
                rid,
                _VALID_DIFF,
                reattack_status="failed_to_bypass",
                verified_evidence=True,
                finding_evidence=ev,
                expected_status="dynamic_confirmed",
                evidence_origin=origin,
            )
            self.assertIsNotNone(res)
            assert res is not None
            self.assertEqual(res["status"], "patch_verified")
            self.assertEqual(res["patch_status"], "VERIFIED_SECURE")
            with sqlite3.connect(self.db) as conn:
                tier, verified_by = conn.execute(
                    "SELECT trust_tier, verified_by FROM okf_concepts WHERE run_id = ?",
                    (rid,),
                ).fetchone()
            self.assertEqual(tier, expected_tier, origin)
            if origin == EVIDENCE_ORIGIN_GUEST_POC:
                self.assertEqual(verified_by, "[]")
            else:
                self.assertIn("process:sandbox_patch_verified", verified_by)

    def test_insert_only_closed_row_not_evicted_by_many_open_rows_and_linear_lines(self) -> None:
        self.assertTrue(_lines_within_distance([1, 100], [92, 500], 8))
        self.assertFalse(_lines_within_distance([1, 100], [91, 109], 8))
        # Disjoint 5,000-element sequences stay fast with O(n + m) two-pointer scan.
        left = list(range(0, 100_000, 20))
        right = list(range(10, 100_010, 20))
        self.assertFalse(_lines_within_distance(left, right, 8))

        closed_id = write_findings(
            self.db,
            str(self.target),
            [self._base_finding(line_numbers=[10])],
            run_id="r-evict",
            status="false_positive",
        )[0]
        assert closed_id is not None
        closed_row = read_findings(self.db, run_id="r-evict")[0]
        # Insert 15 newer open rows sharing signature/lineage at distant lines (and 12 distant closed).
        with sqlite3.connect(self.db) as conn:
            for idx in range(15):
                conn.execute(
                    "INSERT INTO findings (run_id, filepath, title, severity, description, "
                    "line_numbers, status, signature, lineage_id, pass_index) "
                    "VALUES (?, ?, ?, 'HIGH', ?, ?, 'reported', ?, ?, 1)",
                    (
                        "r-evict",
                        closed_row["filepath"],
                        closed_row["title"],
                        f"open {idx}",
                        json.dumps([1000 + idx * 50]),
                        closed_row["signature"],
                        closed_row["lineage_id"],
                    ),
                )
            for idx in range(12):
                conn.execute(
                    "INSERT INTO findings (run_id, filepath, title, severity, description, "
                    "line_numbers, status, signature, lineage_id, pass_index) "
                    "VALUES (?, ?, ?, 'HIGH', ?, ?, 'non_viable', ?, ?, 1)",
                    (
                        "r-evict",
                        closed_row["filepath"],
                        closed_row["title"],
                        f"closed {idx}",
                        json.dumps([5000 + idx * 50]),
                        closed_row["signature"],
                        closed_row["lineage_id"],
                    ),
                )
        res = write_findings(
            self.db,
            str(self.target),
            [self._base_finding(line_numbers=[12])],
            run_id="r-evict",
            status="reported",
            insert_only=True,
        )
        self.assertEqual(res, [None])

        # Symbol-less resolve_ancestor_lineage proximity check stays O(n + m) and guards non-finite floats.
        from core.database import _parse_sorted_line_ints

        self.assertEqual(
            _parse_sorted_line_ints([3, 1, 3, True, 2.0, float("nan"), float("inf"), 10**400]),
            [1, 2, 3, 10**400],
        )
        t0 = time.monotonic()
        for idx in range(2):
            write_findings(
                self.db,
                str(self.target),
                [
                    self._base_finding(
                        title=f"SQLi in alpha_func_{idx}",
                        line_numbers=list(range(idx * 2, 4096 * 20, 20)),
                        description=f"named {idx}",
                    )
                ],
                run_id="r-lin",
                status="reported",
                insert_only=True,
            )
        write_findings(
            self.db,
            str(self.target),
            [
                self._base_finding(
                    title="!",
                    line_numbers=list(range(10, 4096 * 20 + 10, 20)),
                    description="symbol-less disjoint",
                )
            ],
            run_id="r-lin",
            status="reported",
            insert_only=True,
        )
        self.assertLess(time.monotonic() - t0, 1.0)
        lin_rows = read_findings(self.db, run_id="r-lin")
        self.assertEqual(len({r["lineage_id"] for r in lin_rows}), 3)
        # Within 3 lines still inherits the ancestor lineage via step 3 (no matching signature).
        write_findings(
            self.db,
            str(self.target),
            [
                self._base_finding(
                    title="XSS in alpha_func_close",
                    cwe="CWE-79",
                    line_numbers=[2],
                    description="named close",
                )
            ],
            run_id="r-lin-2",
            status="reported",
            insert_only=True,
        )
        write_findings(
            self.db,
            str(self.target),
            [
                self._base_finding(
                    title="!",
                    cwe="CWE-79",
                    line_numbers=[5],
                    description="symbol-less close",
                )
            ],
            run_id="r-lin-2",
            status="reported",
            insert_only=True,
        )
        close_rows = read_findings(self.db, run_id="r-lin-2")
        self.assertEqual(close_rows[1]["lineage_id"], close_rows[0]["lineage_id"])

    def test_write_findings_skips_url_promotion_and_guards_huge_line_int(self) -> None:
        huge = "9" * 5000
        ids = write_findings(
            self.db,
            str(self.target),
            [
                {
                    "title": "URL and huge line",
                    "severity": "MEDIUM",
                    "filepath": "",
                    "line_numbers": [],
                    "code_paths": [
                        "https://example.com/path:443",
                        "file:///etc/passwd",
                        f"src/vuln_handler.py:{huge}",
                        "src/vuln_handler.py:2:unsafe",
                        "src/vuln_handler.py:2:dup_sink",
                    ],
                    "description": "desc",
                }
            ],
            run_id="r-url",
            status="reported",
        )
        self.assertIsNotNone(ids[0])
        row = read_findings(self.db, run_id="r-url")[0]
        self.assertEqual(row["filepath"], "src/vuln_handler.py")
        self.assertEqual(row["line_numbers"], [2])

    def test_evidence_origin_persistence_migration_guidance_and_knowledge_sarif(self) -> None:
        from scripts import knowledge as knowledge_cli

        fid = write_findings(
            self.db, str(self.target), [self._base_finding()], run_id="r-orig", status="reported"
        )[0]
        assert fid is not None
        self.assertEqual(read_findings(self.db, run_id="r-orig")[0]["evidence_origin"], "")

        # S1 promotion persists evidence_origin; subsequent empty-origin update & write_findings keep it.
        self.assertTrue(
            update_finding_status_by_id(
                self.db,
                fid,
                "r-orig",
                "dynamic_confirmed",
                allowed_from_statuses=S1_ALLOWED_FROM_STATUSES,
                evidence_origin=EVIDENCE_ORIGIN_GUEST_POC,
            )
        )
        self.assertEqual(
            read_findings(self.db, run_id="r-orig")[0]["evidence_origin"],
            EVIDENCE_ORIGIN_GUEST_POC,
        )
        write_findings(
            self.db,
            str(self.target),
            [self._base_finding(remediation="updated", evidence_origin="")],
            run_id="r-orig",
            status="reported",
        )
        self.assertEqual(
            read_findings(self.db, run_id="r-orig")[0]["evidence_origin"],
            EVIDENCE_ORIGIN_GUEST_POC,
        )

        # S2 record_finding_patch preserves existing origin even when omitted, and skips okf elevation.
        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "INSERT INTO okf_concepts "
                "(run_id, concept_id, type, title, resource, trust_tier, verified_by) "
                "VALUES ('r-orig', 'c1', 'finding', 'C', 'src/vuln_handler.py', 'unverified', '[]')"
            )
        ev = {
            str(fid): {
                "reproduced": True,
                "reattacked": True,
                "reattack_present": False,
                "ran": True,
                "last_reattack_inconclusive": False,
            }
        }
        res = record_finding_patch(
            self.db,
            fid,
            "r-orig",
            _VALID_DIFF,
            reattack_status="failed_to_bypass",
            verified_evidence=True,
            finding_evidence=ev,
            expected_status="dynamic_confirmed",
            evidence_origin="",
        )
        self.assertIsNotNone(res)
        self.assertEqual(
            read_findings(self.db, run_id="r-orig")[0]["evidence_origin"],
            EVIDENCE_ORIGIN_GUEST_POC,
        )
        with sqlite3.connect(self.db) as conn:
            tier = conn.execute(
                "SELECT trust_tier FROM okf_concepts WHERE run_id = 'r-orig'"
            ).fetchone()[0]
        self.assertEqual(tier, "unverified")

        # Add a separate ADK-confirmed finding without evidence_origin.
        adk_id = write_findings(
            self.db,
            str(self.target),
            [
                self._base_finding(
                    title="ADK XSS in render_view",
                    cwe="CWE-79",
                    line_numbers=[20],
                    description="ADK desc",
                )
            ],
            run_id="r-adk",
            status="dynamic_confirmed",
        )[0]
        assert adk_id is not None

        # query_security_guidance labels guest_authored_poc few-shot verified patch diffs.
        guidance = query_security_guidance(self.db, "src/vuln_handler.py", full=True)
        self.assertIn(
            "Verified Patch Diff (Few-Shot Pattern; evidence_origin=guest_authored_poc)",
            guidance["guidance_summary"],
        )

        # scripts/knowledge.py SARIF export picks up per-finding evidence_origin automatically.
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = knowledge_cli.main(["report", "--db", self.db, "--format", "sarif"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(validate_sarif(doc), [])
        by_status = {
            r["properties"]["mantis-status"]: r["properties"]
            for r in doc["runs"][0]["results"]
        }
        self.assertEqual(
            by_status["patch_verified"]["mantis-evidence-origin"],
            EVIDENCE_ORIGIN_GUEST_POC,
        )
        self.assertNotIn("mantis-evidence-origin", by_status["dynamic_confirmed"])

        # Legacy v3 DB without evidence_origin or pass_index: readonly works, init_db migrates cleanly.
        legacy = os.path.join(self.tmp, "legacy.db")
        with sqlite3.connect(legacy) as conn:
            conn.execute("PRAGMA user_version = 3")
            conn.execute(
                """
                CREATE TABLE findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT,
                    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                    filepath TEXT,
                    title TEXT,
                    severity TEXT,
                    description TEXT,
                    line_numbers TEXT NOT NULL DEFAULT '[]',
                    remediation TEXT,
                    status TEXT NOT NULL DEFAULT 'reported',
                    mantis_risk_score REAL,
                    impact_score INTEGER,
                    likelihood_score INTEGER,
                    priority TEXT,
                    signature TEXT,
                    lineage_id TEXT,
                    cwe TEXT,
                    triage_reasoning TEXT,
                    patch_diff TEXT,
                    patch_status TEXT,
                    UNIQUE(filepath, title, description, line_numbers, run_id)
                )
                """
            )
            conn.execute(
                "INSERT INTO findings (run_id, filepath, title, severity, description, status) "
                "VALUES ('r0', 'a.py', 'Old', 'HIGH', 'd', 'dynamic_confirmed')"
            )
        posture = current_open_findings(legacy, strict=True)
        self.assertEqual(len(posture["findings"]), 1)
        legacy_doc, _ = build_sarif(posture["findings"])
        self.assertNotIn("mantis-evidence-origin", legacy_doc["runs"][0]["results"][0]["properties"])
        init_db(legacy)
        with sqlite3.connect(legacy) as conn:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
            ver = conn.execute("PRAGMA user_version").fetchone()[0]
        self.assertIn("evidence_origin", cols)
        self.assertEqual(ver, 3)
        self.assertEqual(read_findings(legacy, run_id="r0")[0]["evidence_origin"], "")


class TestHarnessAttempts(_TempDbMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp, self.db, _ = self._make_tmp()

    def test_pending_duplicate_ack_idempotent_and_run_isolation(self) -> None:
        mark_harness_attempt_pending(self.db, "r1", "a1")
        mark_harness_attempt_pending(self.db, "r2", "a2")
        with self.assertRaises(sqlite3.IntegrityError):
            mark_harness_attempt_pending(self.db, "r1", "a1")
        with self.assertRaises(ValueError):
            mark_harness_attempt_pending(self.db, "", "a1")

        blocking = get_blocking_harness_attempts(self.db, "r1")
        self.assertEqual(len(blocking), 1)
        self.assertEqual(
            set(blocking[0].keys()),
            {"run_id", "attempt_id", "state", "reason", "created_at", "updated_at"},
        )
        self.assertEqual(blocking[0]["state"], "pending")
        self.assertEqual(blocking[0]["attempt_id"], "a1")

        self.assertTrue(mark_harness_attempt_acknowledged(self.db, "r1", "a1"))
        self.assertTrue(mark_harness_attempt_acknowledged(self.db, "r1", "a1"))
        self.assertFalse(mark_harness_attempt_acknowledged(self.db, "r1", "missing"))
        self.assertEqual(get_blocking_harness_attempts(self.db, "r1"), [])
        self.assertEqual(len(get_blocking_harness_attempts(self.db, "r2")), 1)

    def test_acknowledge_never_clears_ledger_incomplete(self) -> None:
        mark_harness_attempt_pending(self.db, "r1", "a1")
        long_reason = "x" * 700
        self.assertTrue(mark_harness_attempt_incomplete(self.db, "r1", "a1", reason=long_reason))
        self.assertFalse(mark_harness_attempt_acknowledged(self.db, "r1", "a1"))

        blocking = get_blocking_harness_attempts(self.db, "r1")
        self.assertEqual(len(blocking), 1)
        self.assertEqual(blocking[0]["state"], "ledger_incomplete")
        self.assertEqual(len(blocking[0]["reason"]), 500)

        # Upsert also works when no prior pending row existed.
        self.assertTrue(mark_harness_attempt_incomplete(self.db, "r1", "a2", reason="crash"))
        self.assertEqual(len(get_blocking_harness_attempts(self.db, "r1")), 2)

    def test_missing_db_and_missing_table_do_not_create_file(self) -> None:
        missing = os.path.join(self.tmp, "does_not_exist.db")
        self.assertEqual(get_blocking_harness_attempts(missing, "r1"), [])
        self.assertFalse(os.path.exists(missing))
        self.assertFalse(mark_harness_attempt_acknowledged(missing, "r1", "a1"))
        self.assertFalse(os.path.exists(missing))

        bare = os.path.join(self.tmp, "bare.db")
        with sqlite3.connect(bare) as conn:
            conn.execute("CREATE TABLE other (x INTEGER)")
        self.assertEqual(get_blocking_harness_attempts(bare, "r1"), [])

        # Symlink DB: ack/incomplete never raise (return False); get_blocking refuses.
        link = os.path.join(self.tmp, "link.db")
        os.symlink(self.db, link)
        self.assertFalse(mark_harness_attempt_acknowledged(link, "r1", "a1"))
        self.assertFalse(mark_harness_attempt_incomplete(link, "r1", "a1", reason="err"))
        with self.assertRaises(PermissionError):
            get_blocking_harness_attempts(link, "r1")
        with self.assertRaises(PermissionError):
            has_harness_attempts(link, "r1")

    def test_has_harness_attempts_and_lstat_fail_closed(self) -> None:
        missing = os.path.join(self.tmp, "no_such.db")
        self.assertFalse(has_harness_attempts(missing, "r1"))
        self.assertFalse(os.path.exists(missing))

        bare = os.path.join(self.tmp, "bare_has.db")
        with sqlite3.connect(bare) as conn:
            conn.execute("CREATE TABLE other (x INTEGER)")
        self.assertFalse(has_harness_attempts(bare, "r1"))

        self.assertFalse(has_harness_attempts(self.db, "r1"))
        mark_harness_attempt_pending(self.db, "r1", "a1")
        self.assertTrue(has_harness_attempts(self.db, "r1"))
        self.assertFalse(has_harness_attempts(self.db, "r2"))
        self.assertTrue(mark_harness_attempt_acknowledged(self.db, "r1", "a1"))
        self.assertTrue(has_harness_attempts(self.db, "r1"))
        self.assertTrue(mark_harness_attempt_incomplete(self.db, "r2", "a2", reason="crash"))
        self.assertTrue(has_harness_attempts(self.db, "r2"))

        # Dangling symlink and PermissionError from os.lstat must fail closed.
        dangling = os.path.join(self.tmp, "dangling.db")
        os.symlink(missing, dangling)
        with self.assertRaises(PermissionError):
            get_blocking_harness_attempts(dangling, "r1")
        with self.assertRaises(PermissionError):
            has_harness_attempts(dangling, "r1")

        with mock.patch("core.database.os.lstat", side_effect=PermissionError("denied")):
            with self.assertRaises(PermissionError):
                get_blocking_harness_attempts(self.db, "r1")
            with self.assertRaises(PermissionError):
                has_harness_attempts(self.db, "r1")


class TestPatchDiffHeaderValidation(unittest.TestCase):
    def test_accepts_valid_unified_diffs(self) -> None:
        valid_cases = [
            _VALID_DIFF,
            _VALID_DIFF.replace("\n", "\r\n"),
            "--- /dev/null\n+++ b/new_file.py\n@@ -0,0 +1,2 @@\n+a\n+b\n",
            "--- a/old_file.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n",
            "--- a/..leading_dots.py\t2026-01-01 00:00:00 +0000\n"
            "+++ b/..leading_dots.py\t2026-01-01 00:00:01 +0000\n"
            "@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n",
            "diff --git a/my file.py b/my file.py\n"
            "--- a/my file.py\n+++ b/my file.py\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/old.py b/new.py\nsimilarity index 100%\n"
            "rename from old.py\nrename to new.py\n",
            # Hunk body lines matching exact counts are not treated as file headers.
            "--- a/doc.txt\n+++ b/doc.txt\n@@ -1,1 +1,1 @@\n--- /etc/passwd\n+++ /etc/passwd\n",
            # Plain diff -u / -ruN, Index: + ===, .github/, blank separator, and git mode/copy ops.
            "diff -u a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@ def f():\n-a\n+b\n",
            "diff -ruN a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "diff -U 3 a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "Index: src/app.py\n===================================================================\n"
            "--- src/app.py\n+++ src/app.py\n@@ -1 +1 @@\n-a\n+b\n\n"
            "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/run.sh b/run.sh\nold mode 100644\nnew mode 100755\n",
            "diff --git a/empty.txt b/empty.txt\nnew file mode 100644\nindex 0000000..e69de29\n",
            "diff --git a/a.py b/b.py\ndissimilarity index 0%\ncopy from a.py\ncopy to b.py\n",
            "diff --git a/x  b/y b/z\nnew file mode 100644\n",
            "--- a/app.c\n+++ b/app.c\n@@ -1 +1 @@ int\tfoo(void) {\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@ \tdef f():\n-a\n+b\n",
        ]
        for diff in valid_cases:
            validate_patch_diff_headers(diff)

    def test_rejects_traversal_and_unsafe_paths(self) -> None:
        bad_cases = [
            "",
            "not a diff at all\n",
            "--- a/../etc/passwd\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/sub/../../evil.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- /etc/passwd\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ /target/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a//etc/passwd\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a\\app.py\n+++ b\\app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app\x07.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app\r.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app\x7f.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app\x85.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app\x9f.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py\t\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py \n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "---  a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/ app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            '--- "a/app.py"\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n',
            "--- /dev/null\n+++ /dev/null\n",
            "diff --git a/x b/y\nrename from x\nrename to ../y\n",
            "diff --git a/x b/y\nrename from /etc/passwd\nrename to y\n",
            "diff --git a/x b/y\ncopy from x\ncopy to ../y\n",
            "diff --git a/x b/y\ncopy from /dev/null\ncopy to y\n",
            "diff --git a/x b/y\nrename to\t../y\n",
            "Index: ../evil.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "*** ../evil.py\n--- a/app.py\n",
            "***\t../evil.py\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1,5 +1,5 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1,5 +1,5 @@\n--- /etc/passwd\n+++ /etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\x00\n+b\n",
            "1c\nfoo\n.\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n1,2c1,2\n< a\n---\n> b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n0a1\n> b\n",
        ]
        for diff in bad_cases:
            with self.subTest(diff=diff):
                with self.assertRaises(BundleValidationError):
                    validate_patch_diff_headers(diff)

    def test_rejects_binary_and_symlink_modes(self) -> None:
        bad_cases = [
            "diff --git a/bin b/bin\nGIT binary patch\nliteral 0\n",
            "diff --git a/bin b/bin\nBinary files a/bin and b/bin differ\n",
            "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+/etc/passwd\n",
            "diff --git a/link b/link\nold mode 100644\nnew mode 120000\n",
            "diff --git a/link b/link\ndeleted file mode 120000\n",
            "diff --git a/link b/link\nindex 1111111..2222222 120000\n--- a/link\n+++ b/link\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/sub b/sub\nnew file mode 160000\n",
        ]
        for diff in bad_cases:
            with self.subTest(diff=diff):
                with self.assertRaises(BundleValidationError):
                    validate_patch_diff_headers(diff)

    def test_strict_allowlist_vcs_dirs_and_bounded_hunks(self) -> None:
        bad_cases = [
            # Unrecognized non-hunk line (including indented diffs & leading/trailing whitespace).
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\nPreamble or junk line\n",
            "From deadbeef Mon Sep 17 00:00:00 2001\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            " --- a/../evil.py\n +++ b/../evil.py\n @@ -1 +1 @@\n -a\n +b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n --- a/../evil.py\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@ \n-a\n+b\n",
            "--- a/app.py\t2026-01-01 \n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\t2026-01-01 \n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/app.py b/app.py\r",
            "diff --git a/app.py b/app.py\r\r\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\x1b[0m\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@ def\rf():\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@ def\x0bf():\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@ def\x1b[0mf():\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\tdef f():\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@ def f()\t\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@\t-1 +1 @@\n-a\n+b\n",
            "diff --git a/.git b/x\nnew file mode 100644\n",
            "diff --git a/.git b/x y\nnew file mode 100644\n",
            "diff --git a/.. b/x\nnew file mode 100644\n",
            "diff --git a/.. b/x y\nnew file mode 100644\n",
            "diff --git a/. b/.\nnew file mode 100644\n",
            # Bare extended headers without diff --git, incomplete ops, malformed index, 100664.
            "old mode 100644\nnew mode 100755\n",
            "diff --git a/x b/x\nold mode 100644\n",
            "diff --git a/x b/x\n\nold mode 100644\nnew mode 100755\n",
            "diff --git a/x b/x\nnew file mode 100664\n",
            "diff --git a/x b/x\nindex 1111111..2222222 100664\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/x b/x\nindex\t1111111..2222222 120000\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/x b/x\nindex zzzzzzz..2222222\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/x b/x\nindex 111..222\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            "index 1111111..2222222\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/x b/y\nsimilarity index 101%\nrename from x\nrename to y\n",
            "rename from x\nrename to y\n",
            "diff --git a/x b/y\nrename from x\n",
            "diff --git a/x b/x\n",
            "diff -u a/x b/x\n",
            "diff -e a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            "diff -ruN a/../x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            "diff a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            "==\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n-a\n+b\n",
            # Space-separated timestamps hiding .. or VCS dirs or root.
            "--- a/.. 2026-01-01 00:00:00\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/sub/.. 2026-01-01\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/.git 2026-01-01\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/. 2026-01-01\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/app.py  2026-01-01\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            "Index: a/.. 2026-01-01\n--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n",
            # Protected VCS directories (case-insensitive).
            "--- a/.git/hooks/post-checkout\n+++ b/.git/hooks/post-checkout\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/.GIT/config\n+++ b/.GIT/config\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/sub/.hg/hgrc\n+++ b/sub/.hg/hgrc\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/.svn/entries\n+++ b/.svn/entries\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/.jj/repo/store\n+++ b/.jj/repo/store\n@@ -1 +1 @@\n-a\n+b\n",
            "diff --git a/x b/y\nrename from x\nrename to .git/config\n",
            # Bounded ASCII hunk numbers, stray hunk, and non-marker backslash lines.
            f"--- a/app.py\n+++ b/app.py\n@@ -{'9' * 5000},1 +1,1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1000000000,1 +1,1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -\u0661,1 +1,1 @@\n-a\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@@\n-a\n+b\n",
            "diff --git a/x b/x\nnew file mode 100644\n@@ -0,0 +1 @@\n+a\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n\\ bogus\n+b\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n-a\n+b\n\\ bogus\n",
            "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n\\ No newline at end of file\n-a\n+b\n",
        ]
        for diff in bad_cases:
            with self.subTest(diff=diff[:80]):
                with self.assertRaises(BundleValidationError):
                    validate_patch_diff_headers(diff)

        # _validate_diff_git_header must stay linear on repeated " b/" segments.
        for payload in (
            "diff --git a/" + " b/" * 10_000 + "x\nnew file mode 100644\n",
            "diff --git a/" + "x  b/" * 10_000 + "y\nnew file mode 100644\n",
        ):
            t0 = time.monotonic()
            with self.assertRaises(BundleValidationError):
                validate_patch_diff_headers(payload)
            self.assertLess(time.monotonic() - t0, 1.0)


class TestCleanReplayAndSandboxFlags(unittest.IsolatedAsyncioTestCase):
    def test_is_clean_replay_result_rejects_unclean_flags(self) -> None:
        clean = {
            "raw": "exit=139\ncrash",
            "exit_code": 139,
            "output": "crash",
            "evidence_present": True,
            "evidence_reason": "EVIDENCE_PRESENT: sanitizer/crash frame detected",
            "ran": True,
            "inconclusive": False,
            "timed_out": False,
            "truncated": False,
        }
        self.assertTrue(is_clean_replay_result(clean))

        unclean_overrides = [
            {"timed_out": True},
            {"truncated": True},
            {"ran": False},
            {"ran": 1},
            {"inconclusive": True},
            {"interrupted": True},
            {"output": "SANDBOX-ERROR: boom"},
            {"raw": "exit=1\nSANDBOX-UNAVAILABLE: nope"},
            {"output": "SANDBOX-TIMEOUT: slow"},
            {"output": "ok\n" + truncation_marker("sandbox stdout", 10, 20)},
            {"raw": "ERROR: Sandbox execution failed: broken"},
            {"evidence_reason": f"{EVIDENCE_TRUNCATED_PREFIX}: cut"},
        ]
        for patch in unclean_overrides:
            with self.subTest(patch=patch):
                self.assertFalse(is_clean_replay_result({**clean, **patch}))

    async def test_run_sandbox_with_evidence_exposes_timed_out_and_truncated(self) -> None:
        marker = truncation_marker("sandbox stdout", 10, 100)
        env = _FakeReplayEnv(
            write_sentinel=True,
            exec_result=ExecutionResult(
                stdout=f"hello\n{marker}",
                stderr="",
                exit_code=0,
                timed_out=True,
            ),
        )
        ctx = RunContext(jail_dir="/tmp", db_path="", run_id="", sandbox=env, active_node="reproducer")
        tok = current_run_context.set(ctx)
        try:
            res = await run_sandbox_with_evidence("sh /out/pocs/f1/run.sh", finding_id=7)
        finally:
            current_run_context.reset(tok)
        self.assertTrue(res["evidence_present"])
        self.assertTrue(res["timed_out"])
        self.assertTrue(res["truncated"])
        self.assertFalse(is_clean_replay_result(res))

        clean_env = _FakeReplayEnv(write_sentinel=False)
        ctx2 = RunContext(jail_dir="/tmp", db_path="", run_id="", sandbox=clean_env, active_node="reproducer")
        tok2 = current_run_context.set(ctx2)
        try:
            res2 = await run_sandbox_with_evidence("sh /out/pocs/f1/run.sh", finding_id=8)
        finally:
            current_run_context.reset(tok2)
        self.assertFalse(res2["timed_out"])
        self.assertFalse(res2["truncated"])
        self.assertTrue(is_clean_replay_result(res2))


class TestMarkdownAndSarifSanitization(unittest.TestCase):
    def test_markdown_image_escaping_and_idempotency(self) -> None:
        cases = [
            ("![alt](https://evil.example/x)", r"\![alt](https://evil.example/x)"),
            ("![alt](//evil.example/x)", r"\![alt](//evil.example/x)"),
            ("![ref][id]", r"\![ref][id]"),
            ("![shortcut]", r"\![shortcut]"),
            (r"\![already](https://evil.example/x)", r"\![already](https://evil.example/x)"),
            (r"\\![escaped-slash](https://evil.example/x)", r"\\\![escaped-slash](https://evil.example/x)"),
            (r"\\\![three](https://evil.example/x)", r"\\\![three](https://evil.example/x)"),
            (r"\\\\![four](https://evil.example/x)", r"\\\\\![four](https://evil.example/x)"),
            ("![![inner](u1)](u2)", r"\![\![inner](u1)](u2)"),
            ("[plain link](https://example.com)", "[plain link](https://example.com)"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                once = sanitize_markdown_text(raw)
                twice = sanitize_markdown_text(once)
                self.assertEqual(once, expected)
                self.assertEqual(twice, once)
        self.assertEqual(safe_markdown_inline("![x](//evil.example)"), r"> \![x](//evil.example)")

    def test_neutralize_raw_html_five_new_media_tags(self) -> None:
        for tag in ("svg", "video", "audio", "source", "picture"):
            raw = f'<{tag} src="https://evil.example/p">x</{tag.upper()}>'
            once = _neutralize_raw_html(raw)
            self.assertNotIn(f"<{tag}", once)
            self.assertNotIn(f"</{tag.upper()}>", once)
            self.assertIn(f"&lt;{tag}", once)
            self.assertIn(f"&lt;/{tag.upper()}&gt;", once)
            self.assertEqual(sanitize_markdown_text(once), once)
        # Slash- and tab-delimited attributes still match; longer non-HTML names do not.
        for hostile in ("<svg/onload=1>", "<img/src=x onerror=1>", "<svg\tonload=1>"):
            self.assertTrue(_neutralize_raw_html(hostile).startswith("&lt;"), hostile)
        for benign in (
            "<source_location>",
            "<vector>",
            "<math.h>",
            "<thread>",
            "<input_iterator>",
            "<linker.h>",
            "<metadata>",
            "<formatter>",
            "<base-element>",
            "<data::foo>",
            "a < b and style=1",
            "if (x < input) return;",
            "if (x < input && y < z) { p->next = 0; }",
            "if (len < body) { return a < b; }",
            "if (n < math::pi) return;",
            "if (n<math::pi || n<input[0] || x<input) return;",
            "if (x<y && s == \"a>b\") { return; }",
            "if (x<y && c == '\\'') { return; }",
            '<a href="https://example.com" data-style="ok">ok</a>',
            '<a title="a>b" href="https://example.com">ok</a>',
        ):
            self.assertEqual(_neutralize_raw_html(benign), benign)

    def test_neutralize_unclosed_tags_attrs_and_dangerous_link_schemes(self) -> None:
        for tag in (
            "image",
            "input",
            "track",
            "math",
            "body",
            "table",
            "td",
            "th",
            "details",
            "marquee",
            "frame",
            "frameset",
            "portal",
        ):
            for raw in (f"<{tag} src=x>", f"<{tag} src=x", f"</{tag}>"):
                once = sanitize_markdown_text(raw)
                self.assertTrue(once.startswith("&lt;"), raw)
                self.assertEqual(sanitize_markdown_text(once), once)

        for hostile in (
            "<img src=https://evil.example/x",
            "<script",
            '<div onclick="alert(1)">x</div>',
            "<div/onmouseover=1>",
            '<a href="x"onfocus=1>x</a>',
            '<p style="background:url(https://evil.example)">x</p>',
            '<span background="https://evil.example">x</span>',
            "<div style=color:red",
            '<a title="1<2" onclick=1>x</a>',
            '<a title="a>b" onclick="alert(1)">x</a>',
            "<a title='a>b' onclick='alert(1)'>x</a>",
            '<a href="javascript:alert(1)">x</a>',
            '<a href="java\tscript:alert(1)">x</a>',
            '<a href="&#106;avascript:alert(1)">x</a>',
            '<a href="java&#x09;script:alert(1)">x</a>',
            '<a href="javascript&#58;alert(1)">x</a>',
            '<a href="x"src="javascript:alert(1)">x</a>',
            '<a href="  DATA:text/html,hi">x</a>',
            "<javascript:alert(1)>",
            "<data:text/html,hi>",
        ):
            once = sanitize_markdown_text(hostile)
            self.assertTrue(once.startswith("&lt;"), hostile)
            self.assertEqual(sanitize_markdown_text(once), once)

        link_cases = [
            ("[click](javascript:alert(1))", "[click](blocked:alert(1))"),
            ("[click](<JAVASCRIPT:alert(1)>)", "[click](<blocked:alert(1)>)"),
            (r"[click](javascript\:alert(1))", r"[click](blocked\:alert(1))"),
            ("[click]( data:text/html,hi)", "[click]( blocked:text/html,hi)"),
            ("[ref]: javascript:alert(1)", "[ref]: blocked:alert(1)"),
            ("  [ref]: <data:text/html,hi>", "  [ref]: <blocked:text/html,hi>"),
            ("> [ref]: javascript:alert(1)", "> [ref]: blocked:alert(1)"),
            (">>[ref]: data:text/html,hi", ">>[ref]: blocked:text/html,hi"),
            ("- [ref]: javascript:alert(1)", "- [ref]: blocked:alert(1)"),
            ("1. [ref]: javascript:alert(1)", "1. [ref]: blocked:alert(1)"),
            ("> - [ref]: &#106;avascript:alert(1)", "> - [ref]: blocked:alert(1)"),
            ("[click](&#106;avascript:alert(1))", "[click](blocked:alert(1))"),
            ("[click](java&#x09;script:alert(1))", "[click](blocked:alert(1))"),
            ("[click](java&Tab;script:alert(1))", "[click](blocked:alert(1))"),
            ("[click](javascript&#58;alert(1))", "[click](blocked&#58;alert(1))"),
            ("data: plain yaml prose", "data: plain yaml prose"),
            ("[ok](https://example.com)", "[ok](https://example.com)"),
        ]
        for raw, expected in link_cases:
            with self.subTest(raw=raw):
                once = sanitize_markdown_text(raw)
                self.assertEqual(once, expected)
                self.assertEqual(sanitize_markdown_text(once), once)

        # Unclosed quote stops at '>' instead of swallowing the rest of the document.
        unclosed = "<a title='unclosed> <div onclick=1>x</div>"
        self.assertEqual(
            sanitize_markdown_text(unclosed),
            "<a title='unclosed> &lt;div onclick=1&gt;x</div>",
        )
        # Linear-time check on ~100 KB adversarial inputs (no backtracking).
        for big in (
            "<a '" + "x" * 100_000,
            "<a \"" + "x" * 100_000,
            "<a \"'\"'" * 15_000,
            "<a '" + "a>" * 50_000,
            "](" + "\t" * 100_000,
            "](" + "a" * 100_000,
            "> " * 50_000 + "x",
            '<a href="&#' + "9" * 5000 + ';:x">x</a>',
        ):
            t0 = time.monotonic()
            _ = sanitize_markdown_text(big)
            self.assertLess(time.monotonic() - t0, 1.0)

    def test_sarif_message_sanitizes_images_and_media_tags(self) -> None:
        tok = _synthetic_token()
        doc, skipped = build_sarif(
            [
                {
                    "title": "Bug ![t](https://evil.example/t) <svg onload=1>",
                    "description": f"See \\\\![d](//evil.example/d) <video src=x></video> {tok}",
                    "filepath": "src/vuln_handler.py",
                    "line_numbers": [1],
                    "severity": "HIGH",
                    "cwe": "CWE-79",
                    "status": "static_confirmed",
                }
            ]
        )
        self.assertEqual(skipped, [])
        self.assertEqual(validate_sarif(doc), [])
        msg = doc["runs"][0]["results"][0]["message"]["text"]
        self.assertIn(r"\![t](https://evil.example/t)", msg)
        self.assertIn(r"\\\![d](//evil.example/d)", msg)
        self.assertIn("&lt;svg onload=1&gt;", msg)
        self.assertIn("&lt;video src=x&gt;&lt;/video&gt;", msg)
        self.assertNotIn(tok, msg)

    def test_sarif_evidence_origin_only_on_promoted_statuses(self) -> None:
        findings = [
            {
                "title": f"F-{st}",
                "filepath": "src/vuln_handler.py",
                "line_numbers": [1],
                "severity": "HIGH",
                "cwe": "CWE-89",
                "status": st,
            }
            for st in ("static_confirmed", "dynamic_confirmed", "patch_verified", "confirmed")
        ]
        doc, _ = build_sarif(
            findings,
            run_properties={"mantis/evidence_origin": EVIDENCE_ORIGIN_GUEST_POC},
        )
        self.assertEqual(validate_sarif(doc), [])
        by_status = {
            r["properties"]["mantis-status"]: r["properties"]
            for r in doc["runs"][0]["results"]
        }
        self.assertEqual(
            by_status["dynamic_confirmed"]["mantis-evidence-origin"],
            EVIDENCE_ORIGIN_GUEST_POC,
        )
        self.assertEqual(
            by_status["patch_verified"]["mantis-evidence-origin"],
            EVIDENCE_ORIGIN_GUEST_POC,
        )
        self.assertNotIn("mantis-evidence-origin", by_status["static_confirmed"])
        self.assertNotIn("mantis-evidence-origin", by_status["confirmed"])

        doc_plain, _ = build_sarif(findings, run_properties={"mantis/evidence_origin": ""})
        for res in doc_plain["runs"][0]["results"]:
            self.assertNotIn("mantis-evidence-origin", res["properties"])

        # Per-finding evidence_origin takes precedence over run_properties fallback.
        per_finding = [
            {
                "title": "F-own",
                "filepath": "src/vuln_handler.py",
                "line_numbers": [1],
                "severity": "HIGH",
                "cwe": "CWE-89",
                "status": "dynamic_confirmed",
                "evidence_origin": EVIDENCE_ORIGIN_GUEST_POC,
            },
            {
                "title": "F-fallback",
                "filepath": "src/vuln_handler.py",
                "line_numbers": [2],
                "severity": "HIGH",
                "cwe": "CWE-89",
                "status": "patch_verified",
                "evidence_origin": "",
            },
        ]
        doc_pf, _ = build_sarif(
            per_finding, run_properties={"mantis/evidence_origin": "fallback_origin"}
        )
        pf_by_status = {
            r["properties"]["mantis-status"]: r["properties"]
            for r in doc_pf["runs"][0]["results"]
        }
        self.assertEqual(
            pf_by_status["dynamic_confirmed"]["mantis-evidence-origin"],
            EVIDENCE_ORIGIN_GUEST_POC,
        )
        self.assertEqual(
            pf_by_status["patch_verified"]["mantis-evidence-origin"],
            "fallback_origin",
        )


class TestBundleImport(_TempDbMixin, unittest.TestCase):
    def setUp(self) -> None:
        self.tmp, self.db, self.target = self._make_tmp()
        self.bundle = Path(self.tmp) / "guest_out"
        (self.bundle / "findings").mkdir(parents=True)

    def test_strict_eight_field_allowlist_sanitization_and_report_schema(self) -> None:
        self.assertEqual(len(ALLOWED_FINDING_FIELDS), 8)
        self.assertNotIn("prior_finding_id", ALLOWED_FINDING_FIELDS)
        self.assertNotIn("mitigation", ALLOWED_FINDING_FIELDS)

        tok = _synthetic_token()
        payload = {
            "title": "  \x1b[31mSQLi in handler\x1b[0m  ",
            "severity": "high",
            "filepath": "/target/src/vuln_handler.py",
            "line_numbers": [1],
            "code_paths": ["/target/src/vuln_handler.py:1:unsafe"],
            "cwe": "CWE-89",
            "description": f"Leaked {tok} and <b>raw</b>",
            "remediation": "",
            "run_command": "sh /out/pocs/f1/run.sh",
            "sink_symbol": "unsafe",
            # Disallowed / dropped fields:
            "id": 999,
            "prior_finding_id": 1,
            "lineage_id": "forged-lineage",
            "signature": "forged-sig",
            "status": "patch_verified",
            "patch_status": "VERIFIED_SECURE",
            "reattack_status": "failed_to_bypass",
            "patch_diff": f"--- a/x\n+++ b/x\n+{tok}\n",
            "mitigation": "Should stay in guest_claimed, not remediation",
            "mantis_risk_score": 9.9,
            "priority": "P0",
            "triage_reasoning": "forged reasoning",
            "rca_summary": "forged rca",
        }
        (self.bundle / "findings" / "f1.json").write_text(json.dumps(payload), encoding="utf-8")
        (self.bundle / "pocs" / "f1").mkdir(parents=True)
        (self.bundle / "patches").mkdir(parents=True)
        (self.bundle / "patches" / "f1.diff").write_text(_VALID_DIFF, encoding="utf-8")

        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="0123456789abcdef",
            target_path=self.target,
            skipped_out_entries=["symlink:pocs/f1/bad\x1b[0m"],
        )
        self.assertEqual(len(report.imported), 1)
        item = report.imported[0]
        self.assertEqual(item.status, "inserted")
        self.assertIsNotNone(item.finding_id)
        self.assertEqual(item.run_command, "sh /out/pocs/f1/run.sh")
        self.assertEqual(item.sink_symbol, "unsafe")
        self.assertTrue(item.has_poc)
        self.assertTrue(item.has_patch)
        self.assertEqual(item.citation_warnings, ())
        for key in (
            "id",
            "prior_finding_id",
            "lineage_id",
            "signature",
            "status",
            "patch_status",
            "patch_diff",
            "mitigation",
            "mantis_risk_score",
            "priority",
            "triage_reasoning",
            "rca_summary",
        ):
            self.assertIn(key, item.guest_claimed)
        self.assertNotIn("run_command", item.guest_claimed)
        self.assertNotIn("sink_symbol", item.guest_claimed)
        self.assertNotIn(tok, item.guest_claimed["patch_diff"])

        row = read_findings(self.db, run_id="r1")[0]
        self.assertEqual(row["title"], "SQLi in handler")
        self.assertEqual(row["severity"], "HIGH")
        self.assertEqual(row["filepath"], "src/vuln_handler.py")
        self.assertEqual(row["code_paths"], ["src/vuln_handler.py:1:unsafe"])
        self.assertEqual(row["status"], "reported")
        self.assertEqual(row["remediation"], "")
        self.assertEqual(row["patch_diff"], "")
        self.assertEqual(row["patch_status"], "")
        self.assertEqual(row["triage_reasoning"], "")
        self.assertIsNone(row["mantis_risk_score"])
        self.assertIsNone(row["priority"])
        self.assertNotEqual(row["signature"], "forged-sig")
        self.assertNotEqual(row["lineage_id"], "forged-lineage")
        self.assertNotEqual(row["rca_summary"], "forged rca")
        self.assertNotIn(tok, row["description"])
        self.assertIn("<b>raw</b>", row["description"])  # no HTML-escape at import

        out_path = Path(self.tmp) / "bundle_import.json"
        write_bundle_import_report(out_path, report)
        self.assertEqual(stat.S_IMODE(os.stat(out_path).st_mode), 0o600)
        data = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(
            set(data.keys()),
            {
                "contract_version",
                "run_id",
                "attempt_id",
                "evidence_origin",
                "counts",
                "findings",
                "replays",
                "replay_observed",
                "skipped_out_entries",
            },
        )
        self.assertEqual(
            set(data["counts"].keys()),
            {
                "total",
                "inserted",
                "skipped",
                "s1_reproduced",
                "s1_promoted",
                "s2_verified",
                "s2_failed",
                "s2_incomplete",
                "replay_observed",
                "replay_skipped_deadline",
            },
        )
        self.assertEqual(
            set(data["findings"][0].keys()),
            {
                "guest_id",
                "finding_id",
                "status",
                "has_poc",
                "has_patch",
                "guest_claimed",
                "citation_warnings",
            },
        )
        self.assertNotIn("run_command", json.dumps(data))
        self.assertNotIn("sink_symbol", json.dumps(data))
        self.assertEqual(data["skipped_out_entries"], ["symlink:pocs/f1/bad"])

    def test_invalid_guest_ids_json_and_citation_warnings(self) -> None:
        (self.bundle / "findings" / "bad.id.json").write_text('{"title":"x"}', encoding="utf-8")
        (self.bundle / "findings" / ("a" * 65 + ".json")).write_text('{"title":"x"}', encoding="utf-8")
        (self.bundle / "findings" / "dup.json").write_text('{"title":"a","title":"b"}', encoding="utf-8")
        (self.bundle / "findings" / "nan.json").write_text('{"title":"a","score":NaN}', encoding="utf-8")
        (self.bundle / "findings" / "overflow.json").write_text('{"title":"a","score":1e999}', encoding="utf-8")
        (self.bundle / "findings" / "notitle.json").write_text('{"severity":"HIGH"}', encoding="utf-8")
        (self.bundle / "findings" / "badsev.json").write_text('{"title":"a","severity":"INFO"}', encoding="utf-8")
        (self.bundle / "findings" / "cite.json").write_text(
            json.dumps(
                {
                    "title": "Bad citation",
                    "filepath": "/target/src/vuln_handler.py",
                    "line_numbers": [99],
                    "code_paths": ["/target/../secret.py:1", "/target/missing.py:2"],
                }
            ),
            encoding="utf-8",
        )
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        by_id = {item.guest_id: item for item in report.imported}
        self.assertEqual(by_id["bad.id"].status, "skipped_invalid")
        self.assertEqual(by_id["a" * 64 + "..."].status, "skipped_invalid")
        self.assertEqual(by_id["dup"].status, "skipped_invalid")
        self.assertEqual(by_id["nan"].status, "skipped_invalid")
        self.assertEqual(by_id["overflow"].status, "skipped_invalid")
        self.assertEqual(by_id["notitle"].status, "skipped_invalid")
        self.assertEqual(by_id["badsev"].status, "skipped_invalid")
        self.assertEqual(by_id["cite"].status, "inserted")
        self.assertEqual(len(by_id["cite"].citation_warnings), 3)
        cite_row = read_findings(self.db, run_id="r1")[0]
        self.assertEqual(cite_row["code_paths"], ["missing.py:2"])

    def test_import_bundle_rejects_lone_utf16_surrogates(self) -> None:
        (self.bundle / "findings" / "s_title.json").write_bytes(b'{"title": "\\uD800"}')
        (self.bundle / "findings" / "s_extra.json").write_bytes(
            b'{"title": "x", "extra": "\\uDC00"}'
        )
        (self.bundle / "findings" / "s_list.json").write_bytes(
            b'{"title": "x", "extra": ["ok", "\\uD83D"]}'
        )
        (self.bundle / "findings" / "s_key.json").write_bytes(b'{"title": "x", "\\uD800": 1}')
        # Valid surrogate pair decodes to U+1F600 and must remain accepted.
        (self.bundle / "findings" / "s_valid.json").write_bytes(
            b'{"title": "ok \\uD83D\\uDE00", "filepath": "/target/src/vuln_handler.py"}'
        )
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        by_id = {item.guest_id: item for item in report.imported}
        for bad_id in ("s_title", "s_extra", "s_list", "s_key"):
            self.assertEqual(by_id[bad_id].status, "skipped_invalid", bad_id)
            self.assertIsNone(by_id[bad_id].finding_id, bad_id)
        self.assertEqual(by_id["s_valid"].status, "inserted")
        out_path = Path(self.tmp) / "bundle_import.json"
        write_bundle_import_report(out_path, report)
        loaded = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(loaded["counts"]["inserted"], 1)
        self.assertEqual(loaded["counts"]["skipped"], 4)

    def test_out_of_root_paths_cleared_and_dropped(self) -> None:
        (self.bundle / "findings" / "f_abs.json").write_text(
            json.dumps(
                {
                    "title": "Escaping paths",
                    "filepath": "/etc/shadow",
                    "code_paths": [
                        "/etc/shadow",
                        "../../secret.py",
                        "file:///etc/passwd",
                        "/target/../outside.py:1",
                    ],
                }
            ),
            encoding="utf-8",
        )
        (self.bundle / "findings" / "f_uri.json").write_text(
            json.dumps(
                {
                    "title": "File URI and tail escape",
                    "filepath": "file:///etc/passwd",
                    "code_paths": (
                        ["/target/src/vuln_handler.py:1"] * 70 + ["/target/../late.py:1"]
                    ),
                }
            ),
            encoding="utf-8",
        )
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        by_id = {item.guest_id: item for item in report.imported}
        self.assertEqual(by_id["f_abs"].status, "inserted")
        self.assertEqual(by_id["f_uri"].status, "inserted")
        rows = {r["id"]: r for r in read_findings(self.db, run_id="r1")}
        self.assertEqual(rows[by_id["f_abs"].finding_id]["filepath"], "")
        self.assertEqual(rows[by_id["f_abs"].finding_id]["code_paths"], [])
        uri_row = rows[by_id["f_uri"].finding_id]
        self.assertNotIn("/etc/passwd", uri_row["filepath"])
        self.assertEqual(uri_row["filepath"], "src/vuln_handler.py")
        self.assertNotIn("../late.py:1", uri_row["code_paths"])
        self.assertEqual(len(uri_row["code_paths"]), 70)

    def test_citation_probe_memoized_and_capped(self) -> None:
        for gid in ("f1", "f2"):
            (self.bundle / "findings" / f"{gid}.json").write_text(
                json.dumps(
                    {
                        "title": f"Bug {gid}",
                        "filepath": "/target/src/vuln_handler.py",
                        "line_numbers": [1],
                        "code_paths": ["/target/src/vuln_handler.py:1"] * 100,
                    }
                ),
                encoding="utf-8",
            )
        with (
            mock.patch.object(
                hb_citations,
                "_probe_target_file_lines",
                wraps=hb_citations._probe_target_file_lines,
            ) as probe_spy,
            mock.patch.object(
                hb_citations,
                "_count_lines_in_bytes",
                wraps=hb_citations._count_lines_in_bytes,
            ) as count_spy,
        ):
            report = import_bundle(
                bundle_dir=self.bundle,
                db_path=self.db,
                run_id="r-memo",
                attempt_id="a1",
                target_path=self.target,
            )
        # 1 filepath + 64 capped code_paths per finding, and only 1 actual file read.
        self.assertEqual(probe_spy.call_count, 2 * (1 + 64))
        self.assertEqual(count_spy.call_count, 1)
        self.assertTrue(
            any("capped at 64" in w for w in report.imported[0].citation_warnings)
        )

        # Unique-file and total-byte caps stop reading without false "missing" warnings.
        for name in ("a.py", "b.py", "c.py"):
            (self.target / name).write_text("line1\nline2\n", encoding="utf-8")
        b2 = Path(self.tmp) / "guest_out_caps"
        (b2 / "findings").mkdir(parents=True)
        (b2 / "findings" / "f1.json").write_text(
            json.dumps(
                {
                    "title": "Many files",
                    "filepath": "a.py",
                    "code_paths": ["b.py:1", "c.py:1"],
                }
            ),
            encoding="utf-8",
        )
        with (
            mock.patch.object(hb_citations, "_MAX_CITATION_UNIQUE_FILES", 2),
            mock.patch.object(
                hb_citations,
                "_count_lines_in_bytes",
                wraps=hb_citations._count_lines_in_bytes,
            ) as count_u,
        ):
            rep_u = import_bundle(
                bundle_dir=b2,
                db_path=self.db,
                run_id="r-ucap",
                attempt_id="a1",
                target_path=self.target,
            )
        self.assertEqual(count_u.call_count, 2)
        self.assertEqual(rep_u.imported[0].citation_warnings, ())

        with (
            mock.patch.object(hb_citations, "_MAX_CITATION_TOTAL_BYTES", 5),
            mock.patch.object(
                hb_citations,
                "_count_lines_in_bytes",
                wraps=hb_citations._count_lines_in_bytes,
            ) as count_b,
        ):
            rep_b = import_bundle(
                bundle_dir=b2,
                db_path=self.db,
                run_id="r-bcap",
                attempt_id="a1",
                target_path=self.target,
            )
        self.assertEqual(count_b.call_count, 0)
        self.assertEqual(rep_b.imported[0].citation_warnings, ())

    def test_import_bundle_insert_only_does_not_overwrite_existing(self) -> None:
        write_findings(
            self.db,
            str(self.target),
            [
                {
                    "title": "SQLi",
                    "severity": "LOW",
                    "filepath": "src/vuln_handler.py",
                    "line_numbers": [1],
                    "cwe": "CWE-89",
                    "description": "same desc",
                    "remediation": "original",
                }
            ],
            run_id="r1",
            status="reported",
        )
        (self.bundle / "findings" / "f1.json").write_text(
            json.dumps(
                {
                    "title": "SQLi",
                    "severity": "CRITICAL",
                    "filepath": "/target/src/vuln_handler.py",
                    "line_numbers": [1],
                    "cwe": "CWE-89",
                    "description": "same desc",
                    "remediation": "overwritten",
                }
            ),
            encoding="utf-8",
        )
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        self.assertEqual(report.imported[0].status, "skipped_duplicate_or_dismissed")
        self.assertIsNone(report.imported[0].finding_id)
        row = read_findings(self.db, run_id="r1")[0]
        self.assertEqual(row["severity"], "LOW")
        self.assertEqual(row["remediation"], "original")

    def test_code_paths_url_rsplit_single_file_and_oversized_lines(self) -> None:
        (self.target / "app.py").write_text("".join(f"line {i}\n" for i in range(1, 12)), encoding="utf-8")
        huge = "9" * 5000
        (self.bundle / "findings" / "f_cp.json").write_text(
            json.dumps(
                {
                    "title": "Code path edge cases",
                    "filepath": "",
                    "code_paths": [
                        "https://example.com/ref:443",
                        "HTTP://example.com/other",
                        "ftp://evil.example/x",
                        "/etc/passwd://x",
                        "../../etc/passwd:1:http://x",
                        "app.py:../../etc/passwd:1",
                        "app.py:8:../../etc/passwd:1",
                        f"app.py:{huge}",
                        "app.py:8:greet",
                    ],
                }
            ),
            encoding="utf-8",
        )
        # Oversized line_numbers are deduplicated, sorted, and capped at 4,096.
        (self.bundle / "findings" / "f_lines.json").write_text(
            json.dumps(
                {
                    "title": "Many lines",
                    "filepath": "app.py",
                    "line_numbers": list(range(5000, 0, -1)) + [1, 2, 3],
                }
            ),
            encoding="utf-8",
        )
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r-cp",
            attempt_id="a1",
            target_path=self.target,
        )
        by_id = {item.guest_id: item for item in report.imported}
        self.assertEqual(by_id["f_cp"].status, "inserted")
        self.assertEqual(by_id["f_lines"].status, "inserted")
        rows = {r["id"]: r for r in read_findings(self.db, run_id="r-cp")}
        cp_row = rows[by_id["f_cp"].finding_id]
        self.assertEqual(cp_row["filepath"], "app.py")
        self.assertEqual(
            cp_row["code_paths"],
            ["https://example.com/ref:443", "HTTP://example.com/other", "app.py:8:greet"],
        )
        self.assertEqual(cp_row["line_numbers"], [8])
        self.assertEqual(rows[by_id["f_lines"].finding_id]["line_numbers"], list(range(1, 4097)))

        # Single-file target clears mismatched filepath and drops mismatched code_paths (even past cap).
        single = self.target / "app.py"
        (self.target / "sibling.py").write_text("secret\n", encoding="utf-8")
        b_single = Path(self.tmp) / "guest_single"
        (b_single / "findings").mkdir(parents=True)
        (b_single / "findings" / "s1.json").write_text(
            json.dumps(
                {
                    "title": "Single mismatch",
                    "filepath": "sibling.py",
                    "code_paths": (
                        ["sibling.py", "sibling.py:1", "app.py:8:greet"]
                        + ["app.py:1"] * 65
                        + ["sibling.py:2"]
                    ),
                }
            ),
            encoding="utf-8",
        )
        rep_s = import_bundle(
            bundle_dir=b_single,
            db_path=self.db,
            run_id="r-single",
            attempt_id="a1",
            target_path=single,
        )
        s_row = read_findings(self.db, run_id="r-single")[0]
        self.assertEqual(rep_s.imported[0].status, "inserted")
        self.assertEqual(s_row["filepath"], "app.py")
        self.assertTrue(all(not cp.startswith("sibling.py") for cp in s_row["code_paths"]))
        self.assertIn("app.py:8:greet", s_row["code_paths"])

        # Single-file multi-colon code_paths are kept when filepath matches, dropped when empty,
        # and traversal via rsplit is always dropped; code_paths is also capped at 4,096.
        b_multi = Path(self.tmp) / "guest_single_multi"
        (b_multi / "findings").mkdir(parents=True)
        (b_multi / "findings" / "m_with_fp.json").write_text(
            json.dumps(
                {
                    "title": "With fp",
                    "filepath": "app.py",
                    "code_paths": [
                        "app.py:8:ns::foo",
                        "app.py:8-10:greet",
                        "app.py:8:4:greet",
                        "app.py:8:../../etc/passwd:1",
                    ],
                }
            ),
            encoding="utf-8",
        )
        (b_multi / "findings" / "m_no_fp.json").write_text(
            json.dumps(
                {
                    "title": "No fp",
                    "filepath": "",
                    "code_paths": ["app.py:8:ns::foo", "app.py:8-10:greet", "app.py:8:greet"],
                }
            ),
            encoding="utf-8",
        )
        (b_multi / "findings" / "m_many_cp.json").write_text(
            json.dumps(
                {
                    "title": "Many code paths",
                    "filepath": "app.py",
                    "code_paths": [f"app.py:{i}" for i in range(1, 6001)],
                }
            ),
            encoding="utf-8",
        )
        rep_m = import_bundle(
            bundle_dir=b_multi,
            db_path=self.db,
            run_id="r-single-multi",
            attempt_id="a1",
            target_path=single,
        )
        m_by_id = {item.guest_id: item for item in rep_m.imported}
        m_rows = {r["id"]: r for r in read_findings(self.db, run_id="r-single-multi")}
        self.assertEqual(
            m_rows[m_by_id["m_with_fp"].finding_id]["code_paths"],
            ["app.py:8:ns::foo", "app.py:8-10:greet", "app.py:8:4:greet"],
        )
        self.assertEqual(
            m_rows[m_by_id["m_no_fp"].finding_id]["code_paths"],
            ["app.py:8:greet"],
        )
        many_row = m_rows[m_by_id["m_many_cp"].finding_id]
        self.assertEqual(len(many_row["code_paths"]), 4096)
        self.assertEqual(len(many_row["line_numbers"]), 4096)

        # A ValueError from write_findings skips only that finding instead of aborting the bundle.
        b_err = Path(self.tmp) / "guest_err"
        (b_err / "findings").mkdir(parents=True)
        (b_err / "findings" / "a_bad.json").write_text('{"title":"bad"}', encoding="utf-8")
        (b_err / "findings" / "b_ok.json").write_text('{"title":"ok","filepath":"app.py"}', encoding="utf-8")
        real_write = hb_importer.write_findings

        def flaky_write(*args: Any, **kwargs: Any) -> Any:
            if args[2][0]["title"] == "bad":
                raise ValueError("synthetic bad value")
            return real_write(*args, **kwargs)

        with mock.patch.object(hb_importer, "write_findings", side_effect=flaky_write):
            rep_e = import_bundle(
                bundle_dir=b_err,
                db_path=self.db,
                run_id="r-err",
                attempt_id="a1",
                target_path=self.target,
            )
        e_by_id = {item.guest_id: item for item in rep_e.imported}
        self.assertEqual(e_by_id["a_bad"].status, "skipped_invalid")
        self.assertEqual(e_by_id["b_ok"].status, "inserted")


class TestReplayBundle(_TempDbMixin, unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp, self.db, self.target = self._make_tmp()
        self.bundle = Path(self.tmp) / "guest_out"
        (self.bundle / "findings").mkdir(parents=True)
        self.snapshot = Path(self.tmp) / "snapshot.tar"
        self.snapshot.write_bytes(b"snap")

    def _add_finding(
        self,
        guest_id: str,
        *,
        title: str = "Bug",
        line: int = 1,
        cwe: str = "CWE-89",
        run_command: str = "sh /out/pocs/f1/run.sh",
        patch_diff: Optional[str] = None,
    ) -> None:
        (self.bundle / "findings" / f"{guest_id}.json").write_text(
            json.dumps(
                {
                    "title": title,
                    "severity": "HIGH",
                    "filepath": "/target/src/vuln_handler.py",
                    "line_numbers": [line],
                    "cwe": cwe,
                    "description": f"desc for {guest_id}",
                    "run_command": run_command,
                }
            ),
            encoding="utf-8",
        )
        poc_dir = self.bundle / "pocs" / guest_id
        poc_dir.mkdir(parents=True, exist_ok=True)
        (poc_dir / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        if patch_diff is not None:
            patches = self.bundle / "patches"
            patches.mkdir(parents=True, exist_ok=True)
            (patches / f"{guest_id}.diff").write_text(patch_diff, encoding="utf-8")

    async def _run_replay(
        self,
        report: BundleImportReport,
        envs: list[_FakeReplayEnv],
        *,
        deadline_monotonic: Optional[float] = None,
        regression_test_cmd: Optional[str] = None,
        exec_files: frozenset[str] = frozenset(),
    ) -> tuple[BundleImportReport, list[dict[str, Any]]]:
        tar_calls: list[dict[str, Any]] = []
        it = iter(envs)
        with mock.patch.dict(
            sys.modules,
            {"core.environments.harness_transfer": _fake_transfer_module(tar_calls)},
        ):
            out = await replay_bundle(
                report=report,
                bundle_dir=self.bundle,
                exec_files=exec_files,
                db_path=self.db,
                run_id="r1",
                target_path=self.target,
                snapshot_tar=self.snapshot,
                image_id="sha256:" + ("0" * 64),
                deadline_monotonic=(
                    time.monotonic() + 60.0 if deadline_monotonic is None else deadline_monotonic
                ),
                regression_test_cmd=regression_test_cmd,
                env_factory=lambda: next(it),
            )
        return out, tar_calls

    async def test_clean_s1_s2_promotes_without_artifacts_or_okf_elevation(self) -> None:
        self._add_finding("f1", patch_diff=_VALID_DIFF)
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        with sqlite3.connect(self.db) as conn:
            conn.execute(
                "INSERT INTO okf_concepts "
                "(run_id, concept_id, type, title, resource, trust_tier, verified_by) "
                "VALUES ('r1', 'c1', 'finding', 'C', 'src/vuln_handler.py', 'unverified', '[]')"
            )

        s1 = _FakeReplayEnv(
            write_sentinel=True,
            exec_result=ExecutionResult(stdout="boom", stderr="", exit_code=139, timed_out=False),
        )
        s2 = _FakeReplayEnv(write_sentinel=False)
        outer_ctx = RunContext(jail_dir=str(self.target), db_path=self.db, run_id="r1")
        tok = current_run_context.set(outer_ctx)
        try:
            out, tar_calls = await self._run_replay(
                report,
                [s1, s2],
                regression_test_cmd="pytest -q",
                exec_files=frozenset({"pocs/f1/run.sh"}),
            )
            self.assertIs(current_run_context.get(), outer_ctx)
        finally:
            current_run_context.reset(tok)

        self.assertFalse(outer_ctx.sandbox_executed)
        self.assertEqual(outer_ctx.finding_evidence, {})
        self.assertEqual(len(tar_calls), 1)
        self.assertEqual(tar_calls[0]["exec_files"], frozenset({"pocs/f1/run.sh"}))
        self.assertTrue(s1.closed)
        self.assertTrue(s2.closed)
        # S2 must call apply_patch, then regression_test_cmd, BEFORE stage_poc_tar.
        self.assertEqual(
            s2.events[:4],
            ["apply_patch", "execute:pytest -q", "stage_poc_tar", "execute:sh /out/pocs/f1/run.sh"],
        )
        self.assertEqual(s2.applied_diffs, [_VALID_DIFF])
        for snap in s1.seen_contexts + s2.seen_contexts:
            self.assertEqual(snap["db_path"], "")
            self.assertEqual(snap["run_id"], "")
        self.assertEqual(s1.seen_contexts[0]["active_node"], "reproducer")
        self.assertEqual(s2.seen_contexts[0]["active_node"], "patcher")
        self.assertIs(s2.seen_contexts[0]["patch_applied"], False)
        self.assertIs(s2.seen_contexts[1]["patch_applied"], True)

        rec = out.replays[0]
        self.assertTrue(rec.s1_clean)
        self.assertTrue(rec.s1_reproduced)
        self.assertTrue(rec.s1_promoted)
        self.assertTrue(rec.s2_attempted)
        self.assertTrue(rec.s2_clean)
        self.assertEqual(rec.s2_patch_status, "VERIFIED_SECURE")
        self.assertIs(rec.regression_passed, True)
        self.assertFalse(rec.patch_redacted)

        row = read_findings(self.db, run_id="r1")[0]
        self.assertEqual(row["status"], "patch_verified")
        self.assertEqual(row["patch_status"], "VERIFIED_SECURE")
        self.assertEqual(row["evidence_origin"], EVIDENCE_ORIGIN_GUEST_POC)
        self.assertIn(f"evidence_origin={EVIDENCE_ORIGIN_GUEST_POC}", row["triage_reasoning"])

        with sqlite3.connect(self.db) as conn:
            art_count = conn.execute("SELECT COUNT(*) FROM campaign_artifacts").fetchone()[0]
            tier = conn.execute(
                "SELECT trust_tier FROM okf_concepts WHERE run_id = 'r1'"
            ).fetchone()[0]
        self.assertEqual(art_count, 0)
        self.assertEqual(tier, "unverified")

    async def test_s1_positive_with_truncated_output_or_timeout_or_error_blocked(self) -> None:
        marker = truncation_marker("sandbox stdout", 10, 50)
        cases = [
            ("f1", "CWE-89", 10, ExecutionResult(stdout=f"ok\n{marker}", stderr="", exit_code=0, timed_out=False)),
            ("f2", "CWE-79", 30, ExecutionResult(stdout="ok", stderr="", exit_code=124, timed_out=True)),
            ("f3", "CWE-22", 50, ExecutionResult(stdout="", stderr="SANDBOX-ERROR: fail", exit_code=1, timed_out=False)),
            ("f4", "CWE-78", 70, ExecutionResult(stdout="", stderr="SANDBOX-TIMEOUT: slow", exit_code=124, timed_out=False)),
        ]
        envs = []
        for gid, cwe, line, ex in cases:
            self._add_finding(gid, title=f"Bug {gid}", cwe=cwe, line=line, patch_diff=_VALID_DIFF)
            envs.append(_FakeReplayEnv(write_sentinel=True, exec_result=ex))
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        out, _ = await self._run_replay(report, envs)
        self.assertEqual(len(out.replays), 4)
        for rec in out.replays:
            self.assertFalse(rec.s1_clean, rec.guest_id)
            self.assertTrue(rec.s1_reproduced, rec.guest_id)
            self.assertFalse(rec.s1_promoted, rec.guest_id)
            self.assertFalse(rec.s2_attempted, rec.guest_id)
        for row in read_findings(self.db, run_id="r1"):
            self.assertEqual(row["status"], "reported")
        self.assertEqual(out.to_dict()["counts"]["s1_reproduced"], 0)

    async def test_s2_patch_redacted_blocks_patch_verified_and_stores_scrubbed(self) -> None:
        tok = _synthetic_token()
        secret_diff = (
            "--- a/src/vuln_handler.py\n"
            "+++ b/src/vuln_handler.py\n"
            "@@ -1,1 +1,1 @@\n"
            f"-key = '{tok}'\n"
            "+key = ''\n"
        )
        self._add_finding("f1", patch_diff=secret_diff)
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        s1 = _FakeReplayEnv(write_sentinel=True)
        s2 = _FakeReplayEnv(write_sentinel=False)
        out, _ = await self._run_replay(report, [s1, s2])
        rec = out.replays[0]
        self.assertTrue(rec.patch_redacted)
        self.assertEqual(rec.s2_patch_status, "VERIFICATION_INCOMPLETE")
        self.assertEqual(s2.applied_diffs, [secret_diff])  # raw applied in S2
        row = read_findings(self.db, run_id="r1")[0]
        self.assertEqual(row["status"], "dynamic_confirmed")
        self.assertEqual(row["patch_status"], "VERIFICATION_INCOMPLETE")
        self.assertNotIn(tok, row["patch_diff"])
        self.assertTrue(row["patch_diff"].startswith("--- a/src/vuln_handler.py\n"))

    async def test_s2_patch_redacted_invalid_scrubbed_diff_persists_empty(self) -> None:
        pem_begin = "".join(["-" * 5, "BE", "GIN ", "PRI", "VATE ", "KEY", "-" * 5])
        pem_end = "".join(["-" * 5, "EN", "D ", "PRI", "VATE ", "KEY", "-" * 5])
        pem_diff = (
            "--- a/src/vuln_handler.py\n"
            "+++ b/src/vuln_handler.py\n"
            "@@ -1,3 +1,1 @@\n"
            f"-{pem_begin}\n"
            f"-{'A' * 32}\n"
            f"-{pem_end}\n"
            "+key = ''\n"
        )
        self._add_finding("f1", patch_diff=pem_diff)
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        s1 = _FakeReplayEnv(write_sentinel=True)
        s2 = _FakeReplayEnv(write_sentinel=False)
        out, _ = await self._run_replay(report, [s1, s2])
        self.assertTrue(out.replays[0].patch_redacted)
        self.assertEqual(out.replays[0].s2_patch_status, "VERIFICATION_INCOMPLETE")
        self.assertEqual(s2.applied_diffs, [pem_diff])
        row = read_findings(self.db, run_id="r1")[0]
        self.assertEqual(row["patch_diff"], "")

    async def test_s2_missing_patch_bypassed_and_regression_failure(self) -> None:
        self._add_finding("f1", title="No patch", cwe="CWE-89", line=10, patch_diff=_VALID_DIFF)
        self._add_finding("f2", title="Bypassed", cwe="CWE-79", line=30, patch_diff=_VALID_DIFF)
        self._add_finding("f3", title="Reg fail", cwe="CWE-22", line=50, patch_diff=_VALID_DIFF)
        self._add_finding("f4", title="Reg trunc", cwe="CWE-78", line=70, patch_diff=_VALID_DIFF)
        self._add_finding("f5", title="Reg fail bypass", cwe="CWE-94", line=90, patch_diff=_VALID_DIFF)
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        s2_nopatch = _FakeReplayEnv(patch_result=unavailable_message("byo:latest", "not found"))
        s2_reg_fail_bypass = _FakeReplayEnv(
            write_sentinel=True,
            reg_result=ExecutionResult(stdout="FAIL", stderr="", exit_code=1, timed_out=False),
        )
        envs = [
            _FakeReplayEnv(write_sentinel=True),
            s2_nopatch,
            _FakeReplayEnv(write_sentinel=True),
            _FakeReplayEnv(write_sentinel=True),
            _FakeReplayEnv(write_sentinel=True),
            _FakeReplayEnv(
                write_sentinel=False,
                reg_result=ExecutionResult(stdout="FAIL", stderr="", exit_code=1, timed_out=False),
            ),
            _FakeReplayEnv(write_sentinel=True),
            _FakeReplayEnv(
                write_sentinel=False,
                reg_result=ExecutionResult(
                    stdout="ok\n" + truncation_marker("sandbox stdout", 5, 10),
                    stderr="",
                    exit_code=0,
                    timed_out=False,
                ),
            ),
            _FakeReplayEnv(write_sentinel=True),
            s2_reg_fail_bypass,
        ]
        out, _ = await self._run_replay(report, envs, regression_test_cmd="make test")
        by_id = {r.guest_id: r for r in out.replays}
        self.assertEqual(by_id["f1"].s2_patch_status, "VERIFICATION_INCOMPLETE")
        self.assertNotIn("stage_poc_tar", s2_nopatch.events)
        self.assertNotIn("execute:make test", s2_nopatch.events)
        self.assertEqual(by_id["f2"].s2_patch_status, "VERIFICATION_FAILED")
        self.assertIs(by_id["f2"].regression_passed, True)
        self.assertEqual(by_id["f3"].s2_patch_status, "VERIFICATION_INCOMPLETE")
        self.assertIs(by_id["f3"].regression_passed, False)
        self.assertEqual(by_id["f4"].s2_patch_status, "VERIFICATION_INCOMPLETE")
        self.assertIs(by_id["f4"].regression_passed, False)
        self.assertEqual(by_id["f5"].s2_patch_status, "VERIFICATION_FAILED")
        self.assertIs(by_id["f5"].regression_passed, False)
        self.assertFalse(by_id["f5"].s2_clean)
        self.assertEqual(
            s2_reg_fail_bypass.events[:4],
            ["apply_patch", "execute:make test", "stage_poc_tar", "execute:sh /out/pocs/f1/run.sh"],
        )
        for row in read_findings(self.db, run_id="r1"):
            self.assertEqual(row["status"], "dynamic_confirmed")

    async def test_s2_invalid_diff_header_rejected_before_sandbox_launch(self) -> None:
        bad_diff = "--- a/../evil.py\n+++ b/../evil.py\n@@ -1 +1 @@\n-a\n+b\n"
        self._add_finding("f1", patch_diff=bad_diff)
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        s1 = _FakeReplayEnv(write_sentinel=True)
        s2_should_not_run = _FakeReplayEnv(write_sentinel=False)
        out, _ = await self._run_replay(report, [s1, s2_should_not_run])
        self.assertEqual(s2_should_not_run.events, [])
        self.assertEqual(out.replays[0].s2_patch_status, "VERIFICATION_INCOMPLETE")
        row = read_findings(self.db, run_id="r1")[0]
        self.assertEqual(row["status"], "dynamic_confirmed")
        self.assertEqual(row["patch_diff"], "")

    async def test_dismissed_sorted_last_zero_db_writes_and_deadline_skip(self) -> None:
        self._add_finding("a_dismissed", title="Dismissed", cwe="CWE-89", line=10, patch_diff=_VALID_DIFF)
        self._add_finding("b_live", title="Live", cwe="CWE-79", line=30)
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        fid_dis = report.imported[0].finding_id
        assert fid_dis is not None
        self.assertTrue(update_finding_status_by_id(self.db, fid_dis, "r1", "false_positive"))

        out, _ = await self._run_replay(
            report,
            [_FakeReplayEnv(write_sentinel=True), _FakeReplayEnv(write_sentinel=True)],
        )
        self.assertEqual([r.guest_id for r in out.replays], ["b_live", "a_dismissed"])
        dis_rec = out.replays[1]
        self.assertTrue(dis_rec.dismissed)
        self.assertTrue(dis_rec.replay_observed)
        self.assertFalse(dis_rec.s1_promoted)
        self.assertFalse(dis_rec.s2_attempted)
        rows = {r["id"]: r for r in read_findings(self.db, run_id="r1")}
        self.assertEqual(rows[fid_dis]["status"], "false_positive")
        self.assertEqual(rows[fid_dis]["triage_reasoning"], "")
        self.assertEqual(rows[fid_dis]["patch_status"], "")
        self.assertEqual(len(out.to_dict()["replay_observed"]), 1)

        # Already-expired deadline skips all candidates without launching sandboxes.
        report2 = BundleImportReport(
            run_id="r1", attempt_id="a2", imported=list(report.imported)
        )
        out2, tar_calls2 = await self._run_replay(
            report2, [], deadline_monotonic=time.monotonic() - 1.0
        )
        self.assertEqual(out2.replays, [])
        self.assertEqual(out2.replay_skipped_deadline, 2)
        self.assertEqual(tar_calls2, [])

    async def test_default_env_factory_passes_hardened_gvisor_kwargs(self) -> None:
        self._add_finding("f1")
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )
        seen_kwargs: list[dict[str, Any]] = []

        def fake_gvisor(**kwargs: Any) -> _FakeReplayEnv:
            seen_kwargs.append(kwargs)
            return _FakeReplayEnv(write_sentinel=False)

        with (
            mock.patch("core.environments.gvisor_env.GvisorEnvironment", side_effect=fake_gvisor),
            mock.patch.dict(
                sys.modules,
                {"core.environments.harness_transfer": _fake_transfer_module([])},
            ),
        ):
            await replay_bundle(
                report=report,
                bundle_dir=self.bundle,
                exec_files=frozenset(),
                db_path=self.db,
                run_id="r1",
                target_path=self.target,
                snapshot_tar=self.snapshot,
                image_id="sha256:" + ("1" * 64),
                deadline_monotonic=time.monotonic() + 120.0,
                runtime="runsc",
                container_tool="podman",
                memory=2048,
                cpus=1.5,
                pids_limit=128,
                timeout_seconds=25,
            )
        self.assertEqual(len(seen_kwargs), 1)
        kw = seen_kwargs[0]
        self.assertIs(kw["hardened"], True)
        self.assertEqual(kw["workdir"], "/target")
        self.assertEqual(kw["snapshot_tar"], self.snapshot)
        self.assertEqual(kw["image"], "sha256:" + ("1" * 64))
        self.assertEqual(kw["container_tool"], "podman")
        self.assertEqual(kw["memory"], 2048)
        self.assertEqual(kw["cpus"], 1.5)
        self.assertEqual(kw["pids_limit"], 128)
        self.assertEqual(kw["timeout_seconds"], 25)

    async def test_gvisor_launch_error_propagates_after_close_and_timeout_semantics(self) -> None:
        self._add_finding("f1", patch_diff=_VALID_DIFF)
        report = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a1",
            target_path=self.target,
        )

        def _boom(*_args: Any) -> None:
            raise GvisorLaunchError("unhardened runtime")

        outer_ctx = RunContext(jail_dir=str(self.target), db_path=self.db, run_id="r1")
        tok = current_run_context.set(outer_ctx)
        try:
            # S1 stage_poc_tar and S1 execute (via sandbox_tools) both propagate after close().
            for s1_bad in (
                _FakeReplayEnv(on_stage=_boom),
                _FakeReplayEnv(on_execute=_boom),
            ):
                rep = BundleImportReport(run_id="r1", attempt_id="a1", imported=list(report.imported))
                with self.assertRaises(GvisorLaunchError):
                    await self._run_replay(rep, [s1_bad])
                self.assertTrue(s1_bad.closed)
                self.assertEqual(rep.replays, [])
                self.assertIs(current_run_context.get(), outer_ctx)

            # Inner TimeoutError (not deadline expiry) is not mislabeled as deadline exceeded.
            def _inner_timeout() -> None:
                raise TimeoutError("inner probe stall")

            rep_t1 = BundleImportReport(run_id="r1", attempt_id="a1", imported=list(report.imported))
            await self._run_replay(rep_t1, [_FakeReplayEnv(on_stage=_inner_timeout)])
            self.assertIn("S1 replay failed: inner probe stall", rep_t1.replays[0].s1_reason)
            self.assertNotIn("deadline exceeded", rep_t1.replays[0].s1_reason)
            self.assertEqual(rep_t1.replay_skipped_deadline, 0)

            # Real asyncio.timeout expiry is reported as deadline exceeded and counted.
            async def _slow_stage() -> None:
                await asyncio.sleep(0.2)

            rep_exp = BundleImportReport(run_id="r1", attempt_id="a1", imported=list(report.imported))
            await self._run_replay(
                rep_exp,
                [_FakeReplayEnv(on_stage=_slow_stage)],
                deadline_monotonic=time.monotonic() + 0.03,
            )
            self.assertEqual(rep_exp.replays[0].s1_reason, "S1 replay interrupted: deadline exceeded")
            self.assertEqual(rep_exp.replay_skipped_deadline, 1)

            # S2 apply_patch (via sandbox_tools) propagates GvisorLaunchError after close().
            s1_ok = _FakeReplayEnv(write_sentinel=True)
            s2_bad = _FakeReplayEnv(on_apply_patch=_boom)
            rep_s2 = BundleImportReport(run_id="r1", attempt_id="a1", imported=list(report.imported))
            with self.assertRaises(GvisorLaunchError):
                await self._run_replay(rep_s2, [s1_ok, s2_bad])
            self.assertTrue(s1_ok.closed)
            self.assertTrue(s2_bad.closed)
            self.assertEqual(rep_s2.replays, [])
            self.assertIs(current_run_context.get(), outer_ctx)
            self.assertEqual(read_findings(self.db, run_id="r1")[0]["patch_status"], "")
        finally:
            current_run_context.reset(tok)

        # S2 inner TimeoutError and S2 deadline skip (increments replay_skipped_deadline).
        self._add_finding("f2", title="Bug 2", cwe="CWE-79", line=30, patch_diff=_VALID_DIFF)
        self._add_finding("f3", title="Bug 3", cwe="CWE-22", line=50, patch_diff=_VALID_DIFF)
        self._add_finding("f4", title="Bug 4", cwe="CWE-78", line=70, patch_diff=_VALID_DIFF)
        rep_more = import_bundle(
            bundle_dir=self.bundle,
            db_path=self.db,
            run_id="r1",
            attempt_id="a2",
            target_path=self.target,
        )
        by_gid = {item.guest_id: item for item in rep_more.imported}
        rep_t2 = BundleImportReport(run_id="r1", attempt_id="a2", imported=[by_gid["f2"]])
        await self._run_replay(
            rep_t2,
            [_FakeReplayEnv(write_sentinel=True), _FakeReplayEnv(on_stage=_inner_timeout)],
        )
        self.assertIn("S2 replay failed: inner probe stall", rep_t2.replays[0].s2_reason)
        self.assertNotIn("deadline exceeded", rep_t2.replays[0].s2_reason)
        self.assertEqual(rep_t2.replay_skipped_deadline, 0)

        rep_skip = BundleImportReport(run_id="r1", attempt_id="a3", imported=[by_gid["f3"]])
        ticks = iter([0.0, 0.0, 10.0])
        with mock.patch.object(hb_replay, "time", types.SimpleNamespace(monotonic=lambda: next(ticks))):
            await self._run_replay(
                rep_skip,
                [_FakeReplayEnv(write_sentinel=True)],
                deadline_monotonic=10.0,
            )
        self.assertFalse(rep_skip.replays[0].s2_attempted)
        self.assertEqual(rep_skip.replays[0].s2_reason, "S2 skipped: deadline exceeded")
        self.assertEqual(rep_skip.replay_skipped_deadline, 1)

        rep_s2_exp = BundleImportReport(run_id="r1", attempt_id="a4", imported=[by_gid["f4"]])
        ticks_s2 = iter([0.0, 0.0, 9.97])
        with mock.patch.object(hb_replay, "time", types.SimpleNamespace(monotonic=lambda: next(ticks_s2))):
            await self._run_replay(
                rep_s2_exp,
                [_FakeReplayEnv(write_sentinel=True), _FakeReplayEnv(on_stage=_slow_stage)],
                deadline_monotonic=10.0,
            )
        self.assertEqual(rep_s2_exp.replays[0].s2_reason, "S2 replay interrupted: deadline exceeded")
        self.assertEqual(rep_s2_exp.replay_skipped_deadline, 1)


if __name__ == "__main__":
    unittest.main()
