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

"""Tests for parallel unit-test sharding and security mutation testing."""

from __future__ import annotations

import contextlib
import importlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from scripts import mutation_test as mt  # noqa: E402
from scripts import run_unit_tests as rut  # noqa: E402


class ParallelUnitTestRunnerTests(unittest.TestCase):
    def test_discovers_exact_same_modules_and_shard_counts_as_unittest_discover(self):
        std_suite = unittest.defaultTestLoader.discover(str(_REF_ROOT), pattern="test*.py")
        expected_mods: set[str] = set()

        def _walk(s):
            for item in s:
                if isinstance(item, unittest.TestSuite):
                    _walk(item)
                else:
                    expected_mods.add(item.__class__.__module__)

        _walk(std_suite)
        discovered = rut.discover_test_modules(_REF_ROOT, pattern="test*.py", allow_sharding=True)
        actual_mods = {m.module_name for m in discovered}
        self.assertEqual(actual_mods, expected_mods)

        # Heavy CLI/driver suites must be sharded and scheduled at the front of the queue.
        sharded_mods = {m.module_name for m in discovered if m.num_shards > 1}
        self.assertIn("tests.test_pr_scan", sharded_mods)
        self.assertIn("tests.test_security_regression", sharded_mods)
        self.assertIn("tests.test_changed_scan", sharded_mods)
        self.assertIn("tests.test_resume", sharded_mods)

        def _collect_ids(suite: unittest.TestSuite) -> list[str]:
            ids: list[str] = []
            for item in suite:
                if isinstance(item, unittest.TestSuite):
                    ids.extend(_collect_ids(item))
                else:
                    ids.append(item.id())
            return ids

        # Every sharded module's class slices and method-level slices must match full module tests.
        loader = unittest.defaultTestLoader
        for mod_name in sorted(sharded_mods):
            mod = importlib.import_module(mod_name)
            full_ids = _collect_ids(loader.loadTestsFromModule(mod))
            full_count = len(full_ids)
            mod_specs = sorted(
                (s for s in discovered if s.module_name == mod_name),
                key=lambda s: s.shard_index,
            )
            class_shard_sum = sum(
                sum(
                    loader.loadTestsFromTestCase(cls).countTestCases()
                    for cls in rut.shard_test_classes_for_module(mod, s.shard_index, s.num_shards)
                )
                for s in mod_specs
            )
            self.assertEqual(class_shard_sum, full_count, f"Class shard count mismatch in {mod_name}")

            method_ids: list[str] = []
            shard_class_sets: list[set[str]] = []
            for s in mod_specs:
                sub = rut.shard_tests_for_module(mod, s.shard_index, s.num_shards)
                sub_ids = _collect_ids(sub)
                method_ids.extend(sub_ids)
                shard_class_sets.append({tid.rsplit(".", 2)[-2] for tid in sub_ids})
            self.assertEqual(len(method_ids), len(set(method_ids)), f"Duplicate tests across shards in {mod_name}")
            self.assertEqual(set(method_ids), set(full_ids), f"Test ID mismatch across shards in {mod_name}")

            # Classes defining setUpClass/tearDownClass must stay atomic in a single shard.
            if mod_name == "tests.test_structural_index":
                for cls_name in ("QueryTest", "WorkflowTopologyTest"):
                    holders = [idx for idx, cset in enumerate(shard_class_sets) if cls_name in cset]
                    self.assertEqual(len(holders), 1, f"{cls_name} split across shards: {holders}")

        # Dominant single-class CLI modules (like test_resume) must spread across multiple non-empty shards.
        resume_mod = importlib.import_module("tests.test_resume")
        resume_specs = sorted((s for s in discovered if s.module_name == "tests.test_resume"), key=lambda s: s.shard_index)
        resume_counts = [rut.shard_tests_for_module(resume_mod, s.shard_index, s.num_shards).countTestCases() for s in resume_specs]
        self.assertGreaterEqual(sum(1 for c in resume_counts if c > 0), 3, resume_counts)

    def test_persistent_worker_restores_env_and_cwd_and_isolated_mode_works(self):
        with tempfile.TemporaryDirectory(prefix="mantis_rut_iso_") as tmp:
            root = Path(tmp)
            sub_dir = root / "subdir"
            sub_dir.mkdir()
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            (tests_dir / "test_01_mutator.py").write_text(
                "import os, unittest\n"
                "class MutatorTest(unittest.TestCase):\n"
                "    def test_mutates_process_state(self):\n"
                "        os.environ['MANTIS_TEST_WORKER_LEAK'] = 'dirty'\n"
                f"        os.chdir({str(sub_dir)!r})\n"
                "        self.assertEqual(os.environ['MANTIS_TEST_WORKER_LEAK'], 'dirty')\n",
                encoding="utf-8",
            )
            (tests_dir / "test_02_observer.py").write_text(
                "import os, unittest\n"
                "from pathlib import Path\n"
                "class ObserverTest(unittest.TestCase):\n"
                "    def test_sees_clean_env_and_cwd(self):\n"
                "        self.assertNotIn('MANTIS_TEST_WORKER_LEAK', os.environ)\n"
                f"        self.assertEqual(Path(os.getcwd()).resolve(), Path({str(root)!r}).resolve())\n",
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_persistent = rut.run_suite(ref_root=root, jobs=1, persistent_workers=True)
                rc_isolated = rut.run_suite(ref_root=root, jobs=2, persistent_workers=False)
            self.assertEqual(rc_persistent, 0)
            self.assertEqual(rc_isolated, 0)

    def test_persistent_worker_preserves_import_sys_path_across_shards_without_leaking(self):
        with tempfile.TemporaryDirectory(prefix="mantis_rut_path_") as tmp:
            root = Path(tmp)
            helper_dir = root / "extra_helpers"
            helper_dir.mkdir()
            (helper_dir / "helper_mod.py").write_text("VALUE = 42\n", encoding="utf-8")
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            (tests_dir / "test_01_sharded_path.py").write_text(
                "import subprocess, sys, unittest\n"
                f"if {str(helper_dir)!r} not in sys.path:\n"
                f"    sys.path.insert(0, {str(helper_dir)!r})\n"
                "class FirstShardGroup(unittest.TestCase):\n"
                "    def test_one(self):\n"
                "        import helper_mod\n"
                "        self.assertEqual(helper_mod.VALUE, 42)\n"
                "    def test_heavy_one(self):\n"
                "        _ = subprocess.run\n"
                "        self.assertTrue(True)\n"
                "class SecondShardGroup(unittest.TestCase):\n"
                "    def test_two(self):\n"
                "        import helper_mod\n"
                "        self.assertEqual(helper_mod.VALUE, 42)\n"
                "    def test_heavy_two(self):\n"
                "        _ = subprocess.run\n"
                "        _ = subprocess.Popen\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (tests_dir / "test_02_clean_observer.py").write_text(
                "import sys, unittest\n"
                "class CleanObserverTest(unittest.TestCase):\n"
                "    def test_does_not_inherit_helper_dir(self):\n"
                f"        self.assertNotIn({str(helper_dir)!r}, sys.path)\n",
                encoding="utf-8",
            )
            shard0 = rut.TestModuleSpec("tests.test_01_sharded_path", "tests", "test_01_sharded_path.py", 10, 0, 2)
            shard1 = rut.TestModuleSpec("tests.test_01_sharded_path", "tests", "test_01_sharded_path.py", 10, 1, 2)
            observer = rut.TestModuleSpec("tests.test_02_clean_observer", "tests", "test_02_clean_observer.py", 1, 0, 1)
            use_safe_path = bool(getattr(sys.flags, "safe_path", 0) or os.environ.get("PYTHONSAFEPATH"))
            proc = rut._spawn_persistent_worker(root, use_safe_path, dict(os.environ))
            try:
                for spec in (shard0, observer, shard1):
                    res, healthy = rut._run_spec_on_worker(proc, spec)
                    self.assertTrue(healthy, res.output)
                    self.assertEqual(res.returncode, 0, f"{spec.display_name} failed:\n{res.output}")
                    self.assertGreater(res.tests_run, 0)
            finally:
                rut._close_persistent_worker(proc)

    def test_persistent_worker_recovers_after_crash_and_finishes_remaining_units(self):
        with tempfile.TemporaryDirectory(prefix="mantis_rut_crash_") as tmp:
            root = Path(tmp)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            (tests_dir / "test_01_crasher.py").write_text(
                "import os, unittest\n"
                "class CrasherTest(unittest.TestCase):\n"
                "    def test_crash(self):\n"
                "        os._exit(2)\n",
                encoding="utf-8",
            )
            (tests_dir / "test_02_survivor.py").write_text(
                "import unittest\n"
                "class SurvivorTest(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = rut.run_suite(ref_root=root, jobs=1, persistent_workers=True)
            self.assertEqual(rc, 1)
            self.assertIn("PASS", out_buf.getvalue())
            self.assertIn("tests.test_02_survivor", out_buf.getvalue())
            self.assertIn("tests.test_01_crasher", err_buf.getvalue())

    def test_parallel_runner_executes_passes_and_catches_failures_under_safepath(self):
        with tempfile.TemporaryDirectory(prefix="mantis_rut_") as tmp:
            root = Path(tmp)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "__init__.py").write_text("", encoding="utf-8")
            (tests_dir / "test_alpha.py").write_text(
                "import unittest\n"
                "class AlphaTest(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertEqual(1 + 1, 2)\n",
                encoding="utf-8",
            )
            (tests_dir / "test_beta.py").write_text(
                "import unittest\n"
                "class BetaTest(unittest.TestCase):\n"
                "    def test_two(self):\n"
                "        self.assertTrue(True)\n"
                "    def test_three(self):\n"
                "        self.assertEqual('a'.upper(), 'A')\n",
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_ok = rut.run_suite(ref_root=root, jobs=2)
            self.assertEqual(rc_ok, 0)

            (tests_dir / "test_gamma.py").write_text(
                "import unittest\n"
                "class GammaTest(unittest.TestCase):\n"
                "    def test_boom(self):\n"
                "        self.assertEqual(1, 2)\n",
                encoding="utf-8",
            )
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc_fail = rut.run_suite(ref_root=root, jobs=2)
            self.assertEqual(rc_fail, 1)


class LazyEnvironmentsImportTests(unittest.TestCase):
    def test_staging_and_structural_index_do_not_import_heavy_backends(self):
        script = (
            "import sys\n"
            "sys.path.insert(0, '.')\n"
            "from core.environments.staging import get_vetted_staging_files\n"
            "import core.structural_index\n"
            "from core.environments import ENVIRONMENTS, build_environment\n"
            "assert 'static-only' in ENVIRONMENTS\n"
            "assert sorted(ENVIRONMENTS) == ['gce', 'gvisor', 'microsandbox', 'remote', 'static', 'static-only']\n"
            "assert len(ENVIRONMENTS) == 6\n"
            "for banned in ('google.adk', 'litellm', 'core.environments.remote_env', 'core.environments.static_env'):\n"
            "    assert banned not in sys.modules, f'unexpectedly imported {banned}'\n"
            "from core.environments import StaticOnlyEnvironment, staging\n"
            "assert callable(staging.get_vetted_staging_files)\n"
            "env = build_environment({'type': 'static-only'}, '.')\n"
            "assert isinstance(env, StaticOnlyEnvironment)\n"
            "assert 'core.environments.remote_env' not in sys.modules\n"
            "assert 'litellm' not in sys.modules\n"
            "class CustomEnv:\n"
            "    def __init__(self, target_path='', **_): self.target_path = target_path\n"
            "ENVIRONMENTS['custom'] = CustomEnv\n"
            "assert isinstance(build_environment({'type': 'custom'}, '/tmp'), CustomEnv)\n"
            "assert ENVIRONMENTS.pop('custom', None) is CustomEnv\n"
            "assert 'custom' not in ENVIRONMENTS\n"
            "try:\n"
            "    getattr(__import__('core.environments'), 'nonexistent_attr_xyz')\n"
            "    raise AssertionError('expected AttributeError')\n"
            "except AttributeError:\n"
            "    pass\n"
        )
        proc = subprocess.run(
            [sys.executable, "-P", "-c", script],
            cwd=str(_REF_ROOT),
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONSAFEPATH": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class SecurityMutationRunnerTests(unittest.TestCase):
    def test_every_mutant_has_a_valid_resolvable_killer_test(self):
        self.assertGreaterEqual(len(mt.MUTANTS), 200)
        self.assertEqual(set(mt.KILLER_TESTS), set(mt.MUTANTS))

    def test_unrelated_changes_select_zero_mutants_and_exit_cleanly(self):
        scoped, reason = mt.mutants_for_changed_files(["README.md", "reference/core/depth.py"])
        self.assertEqual(scoped, [], reason)
        self.assertTrue(mt.run_mutations([], jobs=1))

    def test_targeted_source_change_selects_matching_mutants_only(self):
        scoped, _ = mt.mutants_for_changed_files(["reference/core/paths.py"])
        self.assertIsNotNone(scoped)
        assert scoped is not None
        self.assertGreaterEqual(len(scoped), 2)
        self.assertIn("revert_midpath_walk", scoped)
        self.assertLess(len(scoped), len(mt.MUTANTS))

    def test_modifying_mutation_runner_or_pinned_test_escalates_to_full_suite(self):
        scoped_mt, _ = mt.mutants_for_changed_files(["reference/scripts/mutation_test.py"])
        self.assertIsNone(scoped_mt)
        scoped_pin, _ = mt.mutants_for_changed_files(["reference/tests/test_symbol_grounding.py"])
        self.assertIsNone(scoped_pin)

    def test_cli_unrelated_changed_files_exits_zero(self):
        proc = subprocess.run(
            [
                sys.executable,
                "-P",
                str(_REF_ROOT / "scripts" / "mutation_test.py"),
                "--changed-files",
                "README.md",
            ],
            cwd=str(_REF_ROOT),
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONSAFEPATH": "1"},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("0 mutants target", proc.stdout)

    def test_cli_a_misspelt_mutant_or_a_filter_matching_nothing_fails(self):
        for args in (["revert_gpg_pin_typo"], ["--filter", "no_such_mutant_anywhere"]):
            proc = subprocess.run(
                [sys.executable, "-P", str(_REF_ROOT / "scripts" / "mutation_test.py"), *args],
                cwd=str(_REF_ROOT),
                capture_output=True,
                text=True,
                env={**os.environ, "PYTHONSAFEPATH": "1"},
            )
            self.assertNotEqual(proc.returncode, 0, f"{args}: {proc.stdout}{proc.stderr}")


if __name__ == "__main__":
    unittest.main()
