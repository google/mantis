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

"""A database from before the content ledger can be filled in after the
fact, so `--scan-mode changed` does not need one more whole scan to learn
what the files looked like when they were covered."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from core.cost import (  # noqa: E402
    backfill_coverage, changed_files, git_blob_identities, record_spend, run_snapshot_ids, uncovered_files,
)
from core.database import init_db, record_artifact, record_run  # noqa: E402

RUN = "22222222-3333-4444-5555-666666666666"


def _git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
                               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}).stdout.strip()


class BackfillTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="mantis_backfill_")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = os.path.realpath(os.path.join(self.tmp, "repo"))
        os.makedirs(os.path.join(self.repo, "pkg"))
        self.files = {}
        for name in ("a", "b", "pkg/c"):
            p = os.path.join(self.repo, f"{name}.py")
            Path(p).write_text(f"def {name.split('/')[-1]}():\n    return 1\n")
            self.files[name] = p
        _git(self.repo, "init", "-q")
        _git(self.repo, "add", ".")
        _git(self.repo, "commit", "-q", "-m", "scanned state")
        self.commit = _git(self.repo, "rev-parse", "HEAD")
        self.db = os.path.join(self.tmp, "k.db")
        init_db(self.db)
        record_run(self.db, RUN, "vertex_ai/gemini-3.8-flash")
        # An old file-by-file run: spend rows, no content rows.
        for name in ("a", "b"):
            record_spend(self.db, RUN, self.files[name], "file-by-file", tokens=10, metadata={"failed": False})
        record_spend(self.db, RUN, os.path.join(self.repo, "pkg"), "cross-functional", tokens=10, metadata={"failed": False})
        record_spend(self.db, RUN, self.files["pkg/c"], "file-by-file", tokens=0, metadata={"failed": True})

    def _edit(self, name, text="def x():\n    return 2\n"):
        p = self.files[name]
        st = os.stat(p)
        Path(p).write_text(text)
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000_000))

    def test_git_identities_match_the_ledgers_hash_rule(self):
        from core.cost import file_identity

        ids = git_blob_identities(self.repo, self.commit, ["a.py", "pkg/c.py", "nope.py"])
        self.assertEqual(set(ids), {"a.py", "pkg/c.py"}, "a file absent at the commit is left out")
        h, size, mtime = ids["a.py"]
        self.assertEqual(h, file_identity(self.files["a"])[0], "the same hash the tree would get")
        self.assertEqual(size, os.path.getsize(self.files["a"]))
        self.assertIsNone(mtime)
        self.assertEqual(git_blob_identities(self.repo, "0" * 40, ["a.py"]), {}, "unknown commit: nothing")
        self.assertEqual(git_blob_identities(self.tmp, self.commit, ["a.py"]), {}, "not a repo: nothing")

    def test_git_blob_identities_refuses_unvetted_repo_config_and_flag_commits(self):
        marker = os.path.join(self.tmp, "fsmonitor_ran")
        self.assertEqual(git_blob_identities(self.repo, "--all", ["a.py"]), {})
        with open(os.path.join(self.repo, ".git", "config"), "a", encoding="utf-8") as fh:
            fh.write(
                f'\n[core]\n\tfsmonitor = touch {marker}\n'
                '[extensions]\n\tpartialClone = origin\n'
                '[remote "origin"]\n\tpromisor = true\n'
            )
        self.assertEqual(git_blob_identities(self.repo, self.commit, ["a.py"]), {})
        self.assertFalse(os.path.exists(marker))

    def test_the_runs_recorded_commit_is_found_on_its_artifacts(self):
        self.assertEqual(run_snapshot_ids(self.db), {})
        record_artifact(self.db, RUN, "summary", "workspace/kb/summary.md", "x",
                        metadata={"resource": self.files["a"], "snapshot_id": self.commit})
        record_artifact(self.db, RUN, "plan", "workspace/plan", "x", metadata={"snapshot_id": "not a commit"})
        self.assertEqual(run_snapshot_ids(self.db), {RUN: self.commit})

    def test_a_git_prefixed_snapshot_id_is_the_commit(self):
        # Mantis records snapshot ids as "git:<hex>", not as a bare hash.
        record_artifact(self.db, RUN, "summary", "workspace/kb/summary.md", "x",
                        metadata={"resource": self.files["a"], "snapshot_id": f"git:{self.commit}"})
        record_artifact(self.db, "tree-run", "summary", "workspace/kb/summary.md", "x",
                        metadata={"snapshot_id": "tree:" + "a" * 40})
        self.assertEqual(run_snapshot_ids(self.db), {RUN: self.commit})

    def test_backfill_from_the_recorded_commit_sees_a_later_edit(self):
        record_artifact(self.db, RUN, "summary", "workspace/kb/summary.md", "x",
                        metadata={"resource": self.files["a"], "snapshot_id": self.commit})
        files = list(self.files.values())
        self._edit("b")  # edited AFTER the scan: must come out as changed
        summary = backfill_coverage(self.db, self.repo, files)
        done = {(os.path.relpath(t, self.repo), n, src) for _r, t, n, src in summary["backfilled"]}
        self.assertEqual(done, {("a.py", 1, f"commit {self.commit[:12]}"), ("b.py", 1, f"commit {self.commit[:12]}"),
                                ("pkg", 1, f"commit {self.commit[:12]}")})
        self.assertEqual(summary["rows"], 3)
        self.assertEqual([s for s in summary["skipped"]], [], "the failed campaign is simply not a campaign")
        self.assertEqual(changed_files(self.db, files)["files"], [self.files["b"]],
                         "hashed at the commit: the edit since is a change, the untouched files are not")
        self.assertEqual(uncovered_files(self.db, files), [self.files["b"]])
        # Idempotent: a second pass finds the rows and leaves them.
        again = backfill_coverage(self.db, self.repo, files)
        self.assertEqual(again["backfilled"], [])
        self.assertEqual({s[2] for s in again["skipped"]}, {"already has content rows"})

    def test_a_campaign_that_failed_first_and_was_retried_is_backfilled(self):
        # pkg/c.py has a failed row in setUp; the retry finished it.
        record_spend(self.db, RUN, self.files["pkg/c"], "file-by-file", tokens=10, metadata={"failed": False})
        summary = backfill_coverage(self.db, self.repo, list(self.files.values()), at=self.commit)
        done = {os.path.relpath(t, self.repo) for _r, t, _n, _s in summary["backfilled"]}
        self.assertIn(os.path.join("pkg", "c.py"), done, summary)
        # And the reverse: a campaign whose LAST row failed stays unfilled.
        record_spend(self.db, RUN, self.files["a"], "file-by-file", tokens=0, metadata={"failed": True})
        again = backfill_coverage(self.db, self.repo, list(self.files.values()), at=self.commit)
        self.assertNotIn("a.py", {os.path.relpath(t, self.repo) for _r, t, _n, _s in again["backfilled"]})

    def test_an_older_campaign_does_not_replace_newer_content(self):
        from core.cost import record_coverage_files, scope_identities

        newer = "44444444-5555-6666-7777-888888888888"
        record_run(self.db, newer, "vertex_ai/gemini-3.8-flash")
        original = Path(self.files["a"]).read_text()
        self._edit("a")
        record_spend(self.db, newer, self.files["a"], "file-by-file", tokens=10, metadata={"failed": False})
        record_coverage_files(self.db, newer, self.files["a"], scope_identities([self.files["a"]]))
        files = list(self.files.values())
        summary = backfill_coverage(self.db, self.repo, files, at=self.commit)
        self.assertEqual(changed_files(self.db, files)["files"], [], "the newer scan already covered the edit")
        self.assertEqual({os.path.relpath(t, self.repo) for _r, t, _n, _s in summary["backfilled"]}, {"b.py", "pkg"})
        self._edit("a", original)
        self.assertEqual(changed_files(self.db, files)["files"], [self.files["a"]])

    def test_a_campaign_that_read_nothing_gets_no_content_rows(self):
        other = "33333333-4444-5555-6666-777777777777"
        record_run(self.db, other, "vertex_ai/gemini-3.8-flash")
        record_spend(self.db, other, self.files["a"], "file-by-file", tokens=10,
                     metadata={"failed": False, "unexamined": True})
        files = list(self.files.values())
        summary = backfill_coverage(self.db, self.repo, files, at=self.commit)
        self.assertEqual({run for run, _t, _n, _src in summary["backfilled"]}, {RUN})
        self.assertNotIn(other, {run for run, _t, _why in summary["skipped"]})

    def test_without_a_commit_the_operator_must_say_so(self):
        files = list(self.files.values())
        summary = backfill_coverage(self.db, self.repo, files)
        self.assertEqual(summary["backfilled"], [])
        self.assertTrue(all("--at <commit> or --assume-unchanged" in s[2] for s in summary["skipped"]))
        self.assertEqual(summary["rows"], 0)
        # --at names the commit.
        summary = backfill_coverage(self.db, self.repo, files, at=self.commit, dry_run=True)
        self.assertEqual(len(summary["backfilled"]), 3)
        self.assertEqual(summary["rows"], 0, "dry run writes nothing")
        self.assertEqual(changed_files(self.db, files), {"files": []})
        # --assume-unchanged records the tree as it is now.
        self._edit("a")
        summary = backfill_coverage(self.db, self.repo, files, assume_unchanged=True)
        self.assertEqual(len(summary["backfilled"]), 3)
        self.assertEqual(changed_files(self.db, files)["files"], [], "asserted unchanged: today's content is the covered content")

    def test_the_cli_reports_and_exits_by_outcome(self):
        env = {k: v for k, v in os.environ.items() if k != "GEMINI_API_KEY"}
        proc = subprocess.run(
            [sys.executable, str(_REF_ROOT / "scripts" / "knowledge.py"), "backfill-coverage",
             "--db", self.db, "--repo", self.repo, "--at", self.commit],
            capture_output=True, text=True, timeout=120, env=env, cwd=str(_REF_ROOT))
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("Recorded content for 3 campaign(s), 3 file row(s)", proc.stdout)
        self.assertIn("--scan-mode changed run now examines only what differs", proc.stdout)
        proc = subprocess.run(
            [sys.executable, str(_REF_ROOT / "scripts" / "knowledge.py"), "backfill-coverage",
             "--db", self.db, "--repo", self.repo],
            capture_output=True, text=True, timeout=120, env=env, cwd=str(_REF_ROOT))
        self.assertEqual(proc.returncode, 0, "nothing left to do is not a failure")
        self.assertIn("already has content rows", proc.stdout)


class BlobIdentitiesTest(unittest.TestCase):
    def test_a_directory_in_the_list_does_not_lose_the_files_after_it(self):
        from core.cost import git_blob_identities

        repo = os.path.realpath(tempfile.mkdtemp(prefix="mantis_blob_ids_"))
        self.addCleanup(shutil.rmtree, repo, ignore_errors=True)
        Path(repo, "pkg").mkdir()
        Path(repo, "pkg", "a.py").write_text("a = 1\n")
        Path(repo, "z.py").write_text("z = 1\n")
        _git(repo, "init", "-q")
        _git(repo, "add", ".")
        _git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", "c")
        got = git_blob_identities(repo, "HEAD", ["pkg", "z.py", "gone.py", "pkg/a.py"])
        self.assertEqual(sorted(got), ["pkg/a.py", "z.py"])


if __name__ == "__main__":
    unittest.main()
