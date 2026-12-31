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

"""Tests for knowledge-database behaviour under concurrent writers.

Field report: `--parallel 20` produced "PIPELINE CRITICAL ABORT IN TASK (...):
database is locked". SQLite serializes writers; the connection's busy
timeout is what separates a queued write from a dead campaign, and the
default (5s) was never raised for the module every campaign writes through.
These tests hold the write lock for real and check that writers wait for as
long as they are configured to, that the configuration reaches every
connection, and that the file is switched to write-ahead logging so readers
and the writer stop blocking each other.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_REF_ROOT = str(Path(__file__).resolve().parent.parent)
if _REF_ROOT not in sys.path:
    sys.path.insert(0, _REF_ROOT)

from core import database  # noqa: E402
from core.database import DB_TIMEOUT_ENV, connect, init_db, read_findings, write_findings  # noqa: E402


def _finding(i: int) -> dict:
    return {"title": f"issue {i}", "description": "d", "severity": "LOW",
            "filepath": "app.py", "line_numbers": [i + 1]}


class _HoldWriteLock:
    """Holds SQLite's write lock on `db_path` for `seconds` from another
    thread, exactly the way a slow concurrent campaign would."""

    def __init__(self, db_path: str, seconds: float):
        self.db_path, self.seconds = db_path, seconds
        self._locked = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        conn = sqlite3.connect(self.db_path, timeout=30)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("INSERT INTO findings (run_id, filepath, title, status) "
                         "VALUES ('holder', 'x.py', 'held', 'reported')")
            self._locked.set()
            time.sleep(self.seconds)
            conn.commit()
        finally:
            conn.close()

    def __enter__(self):
        self._thread.start()
        self._locked.wait(timeout=10)
        return self

    def __exit__(self, *exc):
        self._thread.join(timeout=30)
        return False


class BusyTimeoutTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mantis_dblock_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.db = os.path.join(self.tmp, "knowledge.db")
        init_db(self.db)
        self._env = mock.patch.dict(os.environ, {}, clear=False)
        self._env.start()
        self.addCleanup(self._env.stop)
        os.environ.pop(DB_TIMEOUT_ENV, None)

    def test_writer_waits_out_a_held_lock_instead_of_failing(self):
        # The lock is held for 1.5s; the configured timeout is 10s. Before
        # the fix this raised "database is locked" at the default 5s only if
        # the hold was longer; with the field's 20 writers it routinely was.
        os.environ[DB_TIMEOUT_ENV] = "10"
        with _HoldWriteLock(self.db, 1.5):
            t0 = time.time()
            write_findings(self.db, "app.py", [_finding(1)], run_id="r1")
            waited = time.time() - t0
        self.assertGreaterEqual(waited, 1.0, "the write did not actually wait on the lock")
        titles = {f["title"] for f in read_findings(self.db)}
        self.assertIn("issue 1", titles)
        self.assertIn("held", titles)

    def test_timeout_is_honoured_when_the_lock_outlasts_it(self):
        # Proves the knob is live: a 0.3s timeout against a 2s hold fails
        # the way the field saw it. Operators who want this can have it.
        os.environ[DB_TIMEOUT_ENV] = "0.3"
        with _HoldWriteLock(self.db, 2.0):
            with self.assertRaises(sqlite3.OperationalError) as ctx:
                write_findings(self.db, "app.py", [_finding(2)], run_id="r2")
        self.assertIn("locked", str(ctx.exception).lower())

    def test_default_and_invalid_values(self):
        self.assertEqual(database.db_timeout(), database.DEFAULT_DB_TIMEOUT)
        os.environ[DB_TIMEOUT_ENV] = "not-a-number"
        self.assertEqual(database.db_timeout(), database.DEFAULT_DB_TIMEOUT)
        os.environ[DB_TIMEOUT_ENV] = "-5"
        self.assertEqual(database.db_timeout(), database.DEFAULT_DB_TIMEOUT)
        os.environ[DB_TIMEOUT_ENV] = "120"
        self.assertEqual(database.db_timeout(), 120.0)

    def test_file_is_in_write_ahead_logging_mode(self):
        conn = sqlite3.connect(self.db)
        try:
            self.assertEqual(conn.execute("PRAGMA journal_mode").fetchone()[0].lower(), "wal")
        finally:
            conn.close()

    def test_readers_do_not_block_on_a_held_write_lock(self):
        # The point of WAL: a long write transaction elsewhere must not make
        # read_findings wait for it.
        write_findings(self.db, "app.py", [_finding(3)], run_id="r3")
        with _HoldWriteLock(self.db, 1.5):
            t0 = time.time()
            rows = read_findings(self.db)
            elapsed = time.time() - t0
        self.assertLess(elapsed, 1.0, f"a reader waited {elapsed:.2f}s on the writer")
        self.assertTrue(any(f["title"] == "issue 3" for f in rows))

    def test_many_concurrent_writers_all_land(self):
        # Twenty threads, each writing its own finding at once, the field's
        # shape in miniature. Every row must land; no "database is locked".
        errors: list = []

        def worker(i: int) -> None:
            try:
                write_findings(self.db, f"f{i}.py", [dict(_finding(i), filepath=f"f{i}.py")],
                               run_id=f"run-{i}")
            except Exception as exc:  # pragma: no cover - the assertion below reports it
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        self.assertEqual(errors, [])
        self.assertEqual(len(read_findings(self.db)), 20)

    def test_every_module_uses_the_shared_connection(self):
        # The fix is only as good as its coverage: no knowledge-database
        # connection may bypass connect() and fall back to the 5s default.
        import ast

        offenders = []
        for rel in ("core/database.py", "core/cost.py", "core/planner.py", "core/chains.py",
                    "core/custom_tools.py", "scripts/advise.py"):
            tree = ast.parse(Path(_REF_ROOT, rel).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "connect"
                        and isinstance(node.func.value, ast.Name)
                        and node.func.value.id == "sqlite3"):
                    if rel == "core/database.py" and any(k.arg == "timeout" for k in node.keywords):
                        continue  # connect() itself
                    offenders.append(f"{rel}:{node.lineno}")
        self.assertEqual(offenders, [])


class PipelineDefaultTest(unittest.TestCase):
    """main.pipeline scales the default with --parallel and never overrides
    an operator's explicit setting."""

    def _resolve(self, parallel: int, db_timeout=None, env_value=None) -> str:
        env = {k: v for k, v in os.environ.items() if k != DB_TIMEOUT_ENV}
        if env_value is not None:
            env[DB_TIMEOUT_ENV] = env_value
        # Only the prologue of pipeline() matters here; stop it right after.
        import main as mantis_main

        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(mantis_main, "find_workflow_json",
                                  side_effect=RuntimeError("stop"), create=True):
            import asyncio
            try:
                asyncio.run(mantis_main.pipeline("/nonexistent", workflow_path="/nonexistent/w.json",
                                                 parallel=parallel, db_timeout=db_timeout))
            except Exception:
                pass
            return os.environ.get(DB_TIMEOUT_ENV, "")

    def test_scales_with_parallelism(self):
        self.assertEqual(float(self._resolve(1)), database.DEFAULT_DB_TIMEOUT)
        self.assertEqual(float(self._resolve(20)), 300.0)

    def test_explicit_flag_and_env_win(self):
        self.assertEqual(float(self._resolve(20, db_timeout=7)), 7.0)
        self.assertEqual(self._resolve(20, env_value="42"), "42")


def _create_legacy_v3_db(
    db_path: str,
    *,
    journal_mode: str = "DELETE",
    minimal_findings: bool = False,
) -> int:
    """Creates a schema-v3 DB lacking ``evidence_origin`` (or all additive columns).

    When ``minimal_findings=False``, mirrors a pre-``evidence_origin`` ``main``-era
    database with all 10 prior additive columns, secondary indexes, and sibling
    tables populated.
    """
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(f"PRAGMA journal_mode={journal_mode}")
        if minimal_findings:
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
        else:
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
                    rca_summary TEXT,
                    embedding BLOB,
                    code_paths TEXT NOT NULL DEFAULT '[]',
                    campaign TEXT,
                    pass_index INTEGER NOT NULL DEFAULT 1,
                    merged_into_id INTEGER DEFAULT NULL,
                    target_symbol TEXT DEFAULT NULL,
                    symbol_source TEXT DEFAULT NULL,
                    prose_signature TEXT DEFAULT NULL,
                    qualified_symbol TEXT DEFAULT NULL,
                    UNIQUE(filepath, title, description, line_numbers, run_id, pass_index)
                )
                """
            )
            conn.execute("CREATE INDEX idx_findings_filepath ON findings(filepath)")
            conn.execute("CREATE INDEX idx_findings_lineage ON findings(lineage_id)")
            conn.execute("CREATE INDEX idx_findings_signature ON findings(signature)")
            conn.execute("CREATE INDEX idx_findings_status ON findings(status)")
            conn.execute("CREATE INDEX idx_findings_run_pass ON findings(run_id, pass_index)")
            conn.execute(
                """
                CREATE TABLE finding_resolutions (
                    lineage_id TEXT NOT NULL,
                    target_root TEXT NOT NULL DEFAULT '',
                    filepath TEXT NOT NULL DEFAULT '',
                    resolution TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    resolved_file_sha256 TEXT NOT NULL DEFAULT '',
                    resolved_at REAL NOT NULL,
                    finding_id INTEGER,
                    PRIMARY KEY (lineage_id, target_root)
                )
                """
            )
            conn.execute(
                "INSERT INTO finding_resolutions "
                "(lineage_id, target_root, filepath, resolution, reason, resolved_at, finding_id) "
                "VALUES ('lin-1', '', 'pkg/app.py', 'accepted_risk', 'tracked', 1.0, 1)"
            )
        conn.execute(
            """
            CREATE TABLE runs (
                run_id TEXT PRIMARY KEY,
                model TEXT,
                started DATETIME DEFAULT CURRENT_TIMESTAMP,
                metadata_json TEXT DEFAULT '{}'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE risk_scores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                filepath TEXT,
                score REAL,
                reasoning TEXT,
                UNIQUE(filepath, run_id)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE campaign_artifacts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                artifact_type TEXT,
                filepath TEXT,
                content TEXT,
                metadata_json TEXT DEFAULT '{}'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE learnings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                category TEXT,
                learning TEXT,
                tags TEXT DEFAULT '[]'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE okf_concepts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT,
                concept_id TEXT,
                type TEXT NOT NULL,
                title TEXT NOT NULL,
                resource TEXT,
                tags TEXT DEFAULT '[]',
                status TEXT DEFAULT 'stable',
                trust_tier TEXT NOT NULL DEFAULT 'unverified',
                verified_by TEXT DEFAULT '[]',
                generated_by TEXT,
                snapshot_id TEXT,
                description TEXT,
                sources TEXT DEFAULT '[]',
                body_markdown TEXT,
                raw_markdown TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(run_id, concept_id)
            )
            """
        )
        database._ensure_regression_table(conn)
        cur = conn.execute(
            "INSERT INTO findings "
            "(run_id, filepath, title, severity, description, line_numbers, status, "
            "signature, lineage_id, cwe) "
            "VALUES ('r1', 'pkg/app.py', 'Legacy SQLi', 'HIGH', 'unsanitized query', "
            "'[12]', 'confirmed', 'sig-1', 'lin-1', 'CWE-89')"
        )
        fid = int(cur.lastrowid)
        conn.execute(
            "INSERT INTO runs (run_id, model, metadata_json) VALUES (?, ?, ?)",
            ("r1", "test-model", json.dumps({"target_root": "/repo"})),
        )
        conn.execute(
            "INSERT INTO risk_scores (run_id, filepath, score, reasoning) "
            "VALUES ('r1', 'pkg/app.py', 7.5, 'high')"
        )
        conn.execute(
            "INSERT INTO campaign_artifacts (run_id, artifact_type, filepath, content) "
            "VALUES ('r1', 'workspace_file', 'workspace/notes.md', 'legacy note')"
        )
        conn.execute(
            "INSERT INTO learnings (run_id, category, learning, tags) "
            "VALUES ('r1', 'db', 'use bound params', '[\"sql\"]')"
        )
        conn.execute(
            "INSERT INTO okf_concepts (run_id, concept_id, type, title, resource, trust_tier) "
            "VALUES ('r1', 'c1', 'Security Invariant', 'Bind SQL', 'pkg/app.py', 'unverified')"
        )
        conn.execute(
            "INSERT INTO regression_checks "
            "(run_id, prior_finding_id, prior_run_id, lineage_id, outcome, evidence, reason, node) "
            "VALUES ('r2', ?, 'r1', 'lin-1', 'fixed', 'static', 'parameterized', 'reviewer')",
            (fid,),
        )
        conn.execute(f"PRAGMA user_version = {database.CURRENT_SCHEMA_VERSION}")
        conn.commit()
    finally:
        conn.close()
    for suffix in ("-wal", "-shm"):
        sidecar = f"{db_path}{suffix}"
        if os.path.exists(sidecar):
            os.unlink(sidecar)
    database._migrated_additive_dbs.discard(os.path.realpath(db_path))
    database._journal_mode_set.discard(os.path.realpath(db_path))
    return fid


def _findings_columns(db_path: str) -> set[str]:
    conn = connect(db_path, readonly=True)
    try:
        return {str(r[1]) for r in conn.execute("PRAGMA table_info(findings)").fetchall()}
    finally:
        conn.close()


class LegacyReadOnlyAndMigrationTest(unittest.TestCase):
    """Legacy schema-v3 reads stay read-only; additive upgrades serialize cleanly."""

    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="mantis_dbro_"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def test_readonly_legacy_db_returns_rows_across_journal_and_dir_modes(self):
        from evals.evolve import adapter as evolve_adapter
        from scripts import knowledge as knowledge_cli

        cases = (
            ("WAL", 0o755),
            ("DELETE", 0o755),
            ("DELETE", 0o555),
        )
        for journal_mode, dir_mode in cases:
            with self.subTest(journal_mode=journal_mode, dir_mode=oct(dir_mode)):
                sub = os.path.join(self.tmp, f"{journal_mode.lower()}_{dir_mode:o}")
                os.makedirs(sub)
                db_path = os.path.join(sub, "knowledge.db")
                fid = _create_legacy_v3_db(db_path, journal_mode=journal_mode)
                os.chmod(db_path, 0o444)
                os.chmod(sub, dir_mode)
                try:
                    rows = read_findings(db_path, run_id="r1")
                    self.assertEqual(len(rows), 1)
                    self.assertEqual(rows[0]["id"], fid)
                    self.assertEqual(rows[0]["title"], "Legacy SQLi")
                    self.assertEqual(rows[0]["evidence_origin"], "")

                    checks = database.read_regression_checks(db_path, run_id="r2")
                    self.assertEqual(len(checks), 1)
                    self.assertEqual(checks[0]["outcome"], "fixed")

                    adapted = evolve_adapter._read_findings(Path(db_path), "r1")
                    self.assertEqual(len(adapted), 1)
                    self.assertEqual(adapted[0]["title"], "Legacy SQLi")

                    out = io.StringIO()
                    err = io.StringIO()
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = knowledge_cli.main(["regressions", "--db", db_path])
                    self.assertEqual(rc, 0, err.getvalue())
                    self.assertIn(f"#{fid} [fixed/static]", out.getvalue())
                    self.assertNotIn("No regression checks recorded.", out.getvalue())

                    # Sibling pure-read helpers also succeed without migrating.
                    self.assertEqual(database.run_target_roots(db_path), {"r1": "/repo"})
                    self.assertEqual(database.run_models(db_path), {"r1": "test-model"})
                    self.assertEqual(len(database.read_risk_scores(db_path, run_id="r1")), 1)
                    self.assertEqual(len(database.read_okf_concepts(db_path, run_id="r1")), 1)
                    self.assertEqual(
                        len(database.read_artifacts_like(db_path, "r1", "workspace/%")), 1
                    )
                    self.assertEqual(
                        database.read_artifact_record(
                            db_path, filepath="workspace/notes.md", run_id="r1"
                        )["content"],
                        "legacy note",
                    )
                    self.assertEqual(len(database.read_learnings(db_path, run_id="r1")), 1)
                    self.assertIn("lin-1", database.read_finding_resolutions(db_path))
                    self.assertEqual(
                        len(database.query_historical_lineage(db_path, lineage_id="lin-1", target_root="")),
                        1,
                    )
                    guidance = database.query_security_guidance(
                        db_path, "pkg/app.py", target_root=""
                    )
                    self.assertEqual(len(guidance["confirmed_vulnerabilities"]), 1)
                    summary = database.unsettled_prior_findings_summary(db_path, "r2", [fid])
                    self.assertEqual(len(summary["settled"]), 1)

                    self.assertNotIn("evidence_origin", _findings_columns(db_path))
                    self.assertNotIn(db_path, database._migrated_additive_dbs)
                    if journal_mode == "DELETE":
                        self.assertEqual(sorted(os.listdir(sub)), ["knowledge.db"])
                finally:
                    os.chmod(sub, 0o755)
                    os.chmod(db_path, 0o644)

    def test_wal_in_readonly_dir_does_not_fall_back_to_immutable(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root bypasses POSIX directory mode 0555")
        from evals.evolve import adapter as evolve_adapter

        sub = os.path.join(self.tmp, "wal_555")
        os.makedirs(sub)
        db_path = os.path.join(sub, "knowledge.db")
        _create_legacy_v3_db(db_path, journal_mode="WAL")
        os.chmod(db_path, 0o444)
        os.chmod(sub, 0o555)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                read_findings(db_path, run_id="r1")
            with self.assertLogs("evals.evolve.adapter", level="WARNING"):
                self.assertEqual(evolve_adapter._read_findings(Path(db_path), "r1"), [])
            with self.assertLogs("core.database", level="WARNING"):
                self.assertEqual(database.read_regression_checks(db_path, run_id="r2"), [])
        finally:
            os.chmod(sub, 0o755)
            os.chmod(db_path, 0o644)

    def test_writable_legacy_db_not_mutated_on_read_and_migrates_on_init_or_write(self):
        from evals.evolve import adapter as evolve_adapter

        for journal_mode in ("DELETE", "WAL"):
            with self.subTest(journal_mode=journal_mode):
                db_path = os.path.join(self.tmp, f"rw_{journal_mode.lower()}.db")
                _create_legacy_v3_db(db_path, journal_mode=journal_mode)
                before_bytes = Path(db_path).read_bytes()

                self.assertEqual(len(read_findings(db_path)), 1)
                self.assertEqual(len(database.read_regression_checks(db_path)), 1)
                self.assertEqual(len(evolve_adapter._read_findings(Path(db_path), "r1")), 1)
                self.assertNotIn("evidence_origin", _findings_columns(db_path))
                self.assertNotIn(db_path, database._migrated_additive_dbs)
                if journal_mode == "DELETE":
                    self.assertEqual(Path(db_path).read_bytes(), before_bytes)

                # init_db still migrates the writable DB.
                init_db(db_path)
                self.assertIn("evidence_origin", _findings_columns(db_path))

        # write_findings still migrates a writable legacy DB without prior init_db.
        write_db = os.path.join(self.tmp, "rw_write.db")
        _create_legacy_v3_db(write_db, journal_mode="DELETE")
        self.assertEqual(len(read_findings(write_db)), 1)
        self.assertNotIn("evidence_origin", _findings_columns(write_db))
        write_findings(write_db, "app.py", [_finding(1)], run_id="r3")
        self.assertIn("evidence_origin", _findings_columns(write_db))
        self.assertEqual(len(read_findings(write_db)), 2)

        # update_finding_status_by_id also migrates via _db() and persists evidence_origin.
        upd_db = os.path.join(self.tmp, "rw_update.db")
        fid = _create_legacy_v3_db(upd_db, journal_mode="DELETE")
        self.assertEqual(len(read_findings(upd_db)), 1)
        self.assertTrue(
            database.update_finding_status_by_id(
                upd_db, fid, "r1", "dynamic_confirmed", evidence_origin="guest_authored_poc"
            )
        )
        self.assertIn("evidence_origin", _findings_columns(upd_db))
        self.assertEqual(
            read_findings(upd_db, run_id="r1")[0]["evidence_origin"], "guest_authored_poc"
        )

    def test_minimal_legacy_v3_filters_and_defaults_without_migration(self):
        db_path = os.path.join(self.tmp, "minimal.db")
        _create_legacy_v3_db(db_path, journal_mode="DELETE", minimal_findings=True)
        os.chmod(db_path, 0o444)
        try:
            rows = read_findings(db_path, run_id="r1")
            self.assertEqual(len(rows), 1)
            row = rows[0]
            self.assertEqual(row["evidence_origin"], "")
            self.assertEqual(row["pass_index"], 1)
            self.assertEqual(row["code_paths"], [])
            self.assertIsNone(row["campaign"])
            self.assertIsNone(row["merged_into_id"])
            self.assertIsNone(row["embedding"])
            self.assertIsNone(row["rca_summary"])

            self.assertEqual(len(read_findings(db_path, pass_index=1)), 1)
            self.assertEqual(read_findings(db_path, pass_index=2), [])
            self.assertEqual(len(read_findings(db_path, scope_path="pkg")), 1)
            self.assertEqual(read_findings(db_path, scope_path="other"), [])
            # Absent campaign column behaves as NULL, not as an unfiltered match.
            self.assertEqual(read_findings(db_path, campaign="pkg"), [])
            self.assertEqual(len(read_findings(db_path, scope_path="pkg", campaign="other")), 1)
            self.assertEqual(len(read_findings(db_path, scope_path=".", campaign="other")), 1)
            self.assertEqual(database.read_finding_resolutions(db_path), {})
        finally:
            os.chmod(db_path, 0o644)

        # Rebuilding a minimal legacy DB recreates all secondary indexes
        # (including ones already present before DROP TABLE) and keeps rows.
        conn = sqlite3.connect(db_path)
        try:
            conn.execute("CREATE INDEX idx_findings_filepath ON findings(filepath)")
            conn.commit()
            database._ensure_findings_additive_schema(conn.cursor())
            self.assertFalse(conn.in_transaction)
            idx_names = {
                str(r[1]) for r in conn.execute("PRAGMA index_list(findings)").fetchall()
            }
            for expected, _ in database._FINDINGS_ADDITIVE_INDEXES:
                self.assertIn(expected, idx_names)
            self.assertIsNotNone(
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='finding_resolutions'"
                ).fetchone()
            )
        finally:
            conn.close()
        self.assertEqual(read_findings(db_path, run_id="r1")[0], row)

    def test_memory_and_missing_db_readonly_behavior(self):
        mock_install = Path(self.tmp) / "install"
        mock_install.mkdir()
        with mock.patch("core.paths.install_root", return_value=mock_install):
            mem = connect(":memory:", readonly=True)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    mem.execute("CREATE TABLE forbidden (x INT)")
            finally:
                mem.close()
            with self.assertRaises(sqlite3.OperationalError) as ctx:
                read_findings(":memory:", pass_index=2)
            self.assertIn("no such table", str(ctx.exception).lower())
            self.assertEqual(database.read_regression_checks(":memory:"), [])
            self.assertFalse((mock_install / ":memory:").exists())

        missing = os.path.join(self.tmp, "missing.db")
        with self.assertRaises(sqlite3.OperationalError):
            read_findings(missing)
        self.assertFalse(os.path.exists(missing))
        with self.assertNoLogs("core.database", level="WARNING"):
            self.assertEqual(database.read_regression_checks(missing), [])
        self.assertFalse(os.path.exists(missing))

        # Existing DB without a findings table still reports "no such table".
        empty_db = os.path.join(self.tmp, "empty.db")
        sqlite3.connect(empty_db).close()
        with self.assertRaises(sqlite3.OperationalError) as ctx_empty:
            read_findings(empty_db, pass_index=2)
        self.assertIn("no such table", str(ctx_empty.exception).lower())

    def test_interleaved_and_concurrent_additive_migration_does_not_collide(self):
        # Deterministic interleaving: a second connection completes the migration
        # after conn1's initial read-only inspection and right before BEGIN IMMEDIATE.
        for minimal in (False, True):
            with self.subTest(minimal=minimal):
                db_path = os.path.join(self.tmp, f"interleaved_{minimal}.db")
                _create_legacy_v3_db(db_path, journal_mode="WAL", minimal_findings=minimal)
                raced = False

                class _RacingCursor(sqlite3.Cursor):
                    def execute(self, sql, *args):
                        nonlocal raced
                        if not raced and str(sql).strip().upper() == "BEGIN IMMEDIATE":
                            raced = True
                            other = sqlite3.connect(db_path, timeout=10)
                            try:
                                database._ensure_findings_additive_schema(other.cursor())
                            finally:
                                other.close()
                        return super().execute(sql, *args)

                conn1 = sqlite3.connect(db_path, timeout=10)
                try:
                    cur1 = conn1.cursor(_RacingCursor)
                    database._ensure_findings_additive_schema(cur1)
                    self.assertTrue(raced)
                    self.assertFalse(conn1.in_transaction)
                finally:
                    conn1.close()
                self.assertIn("evidence_origin", _findings_columns(db_path))
                self.assertEqual(len(read_findings(db_path, run_id="r1")), 1)

        # Multi-threaded first-use race against a legacy writable DB.
        threaded_db = os.path.join(self.tmp, "threaded_legacy.db")
        _create_legacy_v3_db(threaded_db, journal_mode="WAL")
        n_threads = 8
        barrier = threading.Barrier(n_threads)
        errors: list[BaseException] = []

        def worker(i: int) -> None:
            conn = sqlite3.connect(threaded_db, timeout=10)
            try:
                barrier.wait(timeout=10)
                database._ensure_findings_additive_schema(conn.cursor())
                self.assertFalse(conn.in_transaction)
            except BaseException as exc:  # pragma: no cover - asserted below
                errors.append(exc)
            finally:
                conn.close()

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(errors, [])
        self.assertIn("evidence_origin", _findings_columns(threaded_db))

    def test_already_migrated_db_does_not_start_write_transaction(self):
        db_path = os.path.join(self.tmp, "migrated.db")
        init_db(db_path)
        holder = sqlite3.connect(db_path, timeout=10)
        reader = sqlite3.connect(db_path, timeout=0.0)
        traced: list[str] = []
        try:
            holder.execute("BEGIN IMMEDIATE")
            reader.execute("PRAGMA query_only = ON")
            reader.set_trace_callback(traced.append)
            database._ensure_findings_additive_schema(reader.cursor())
            self.assertFalse(reader.in_transaction)
            for stmt in traced:
                upper = stmt.strip().upper()
                self.assertFalse(
                    upper.startswith(("BEGIN", "ALTER", "CREATE", "DROP", "COMMIT", "ROLLBACK")),
                    f"unexpected write/DDL statement on migrated DB: {stmt}",
                )
        finally:
            reader.set_trace_callback(None)
            reader.close()
            holder.rollback()
            holder.close()

        # Also verify an existing caller transaction is not committed prematurely.
        legacy_db = os.path.join(self.tmp, "caller_tx.db")
        _create_legacy_v3_db(legacy_db, journal_mode="DELETE")
        conn = sqlite3.connect(legacy_db, timeout=10)
        try:
            conn.execute("BEGIN IMMEDIATE")
            database._ensure_findings_additive_schema(conn.cursor())
            self.assertTrue(conn.in_transaction)
            conn.rollback()
        finally:
            conn.close()
        self.assertNotIn("evidence_origin", _findings_columns(legacy_db))


if __name__ == "__main__":
    unittest.main()
