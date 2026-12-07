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

"""Parallel sharded unit test runner for the Mantis ADK reference suite.

Discovers the exact same `test*.py` modules as `python -P -m unittest discover
-s . -p "test*.py"` from `reference/`, estimates per-test weights via AST
analysis with 1-hop helper propagation, splits heavy suites into balanced
shards (keeping `setUpClass`/`tearDownClass` classes atomic), amortizes heavy
package imports across long-lived worker processes, and schedules LPT-first.
"""

from __future__ import annotations

import argparse
import ast
import collections
import concurrent.futures
from dataclasses import dataclass
import fnmatch
import importlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from typing import Sequence
import unittest

_REF_ROOT = Path(__file__).resolve().parent.parent
_SKIP_DIRS = frozenset({
    ".git",
    ".venv",
    "__pycache__",
    "third_party",
    "workspace",
    ".mantis",
    ".pytest_cache",
    ".mypy_cache",
})
_RAN_RE = re.compile(r"^Ran (\d+) tests? in ([0-9.]+)s", re.M)
_SKIPPED_RE = re.compile(r"\bskipped=(\d+)\b")
_CLI_SCRIPT_RE = re.compile(
    r"(?:^|[/\\])(?:main|launch|pr_scan|advise|configure|knowledge|mcp_server)\.py$"
    r"|(?:^|[/\\])setup_github_action\.sh$"
)
_CLI_HELPER_CALLS = frozenset({"run_main", "refresh", "_run_refresh"})
_CLI_MODULE_CALLERS = frozenset({"pr_scan", "cfg_mod", "main_mod", "knowledge_cli", "advise", "launch", "configure"})
_SUBPROCESS_ATTRS = frozenset({
    "run",
    "Popen",
    "check_output",
    "check_call",
    "call",
    "create_subprocess_exec",
    "create_subprocess_shell",
})
# Modules known to require a dedicated fresh subprocess rather than sharing a persistent worker.
_ISOLATED_MODULES: frozenset[str] = frozenset()


@dataclass(frozen=True)
class TestModuleSpec:
    """One discovered unittest module or balanced shard under `reference/`."""

    module_name: str
    start_dir: str
    file_name: str
    estimated_weight: int
    shard_index: int = 0
    num_shards: int = 1

    @property
    def display_name(self) -> str:
        if self.num_shards > 1:
            return f"{self.module_name}[{self.shard_index + 1}/{self.num_shards}]"
        return self.module_name


@dataclass(frozen=True)
class ModuleRunResult:
    """Execution summary for one executed module or shard."""

    spec: TestModuleSpec
    returncode: int
    tests_run: int
    skipped: int
    elapsed_seconds: float
    output: str


@dataclass(frozen=True)
class _NodeSignals:
    direct_cost: int
    callees: tuple[tuple[str, int], ...]


@dataclass(frozen=True)
class _ModuleAstProfile:
    total_weight: int
    schedulable_units: int
    class_weights: dict[str, int]
    method_weights: dict[tuple[str, str], int]
    class_fixtures: dict[str, bool]
    unit_weights: tuple[tuple[str, str, int], ...]


def _default_jobs() -> int:
    return min(8, max(1, os.cpu_count() or 4))


def _is_sys_executable(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "executable"
        and isinstance(node.value, ast.Name)
        and node.value.id == "sys"
    )


def _loop_multiplier(node: ast.For) -> int:
    if isinstance(node.iter, (ast.Tuple, ast.List)):
        return max(1, min(10, len(node.iter.elts)))
    return 1


def _collect_node_signals(node: ast.AST) -> _NodeSignals:
    """Computes AST execution-cost signals and weighted callees inside a function."""
    direct_cost = 0
    callees: list[tuple[str, int]] = []

    def _visit(cur: ast.AST, mult: int) -> None:
        nonlocal direct_cost
        if isinstance(cur, ast.ClassDef):
            return
        if isinstance(cur, ast.For):
            inner_mult = mult * _loop_multiplier(cur)
            _visit(cur.iter, mult)
            for stmt in cur.body:
                _visit(stmt, inner_mult)
            for stmt in cur.orelse:
                _visit(stmt, mult)
            return
        if isinstance(cur, ast.Call):
            fn = cur.func
            if isinstance(fn, ast.Attribute):
                attr = fn.attr
                if isinstance(fn.value, ast.Name):
                    owner = fn.value.id
                    if owner == "subprocess" and attr in _SUBPROCESS_ATTRS:
                        has_py_exec = any(_is_sys_executable(sub) for sub in ast.walk(cur))
                        direct_cost += (50 if has_py_exec else 25) * mult
                    elif owner == "asyncio" and attr in ("create_subprocess_exec", "create_subprocess_shell"):
                        direct_cost += 25 * mult
                    elif owner in ("time", "asyncio") and attr == "sleep":
                        direct_cost += 5 * mult
                    elif owner in ("self", "cls"):
                        callees.append((attr, mult))
                        if attr in _CLI_HELPER_CALLS:
                            direct_cost += 15 * mult
                    elif owner in _CLI_MODULE_CALLERS and attr == "main":
                        direct_cost += 15 * mult
                elif attr in _CLI_HELPER_CALLS:
                    callees.append((attr, mult))
                    direct_cost += 15 * mult
            elif isinstance(fn, ast.Name):
                callees.append((fn.id, mult))
                if fn.id in _CLI_HELPER_CALLS:
                    direct_cost += 15 * mult
        elif isinstance(cur, ast.Constant) and isinstance(cur.value, str):
            if _CLI_SCRIPT_RE.search(cur.value):
                direct_cost += 15 * mult

        for child in ast.iter_child_nodes(cur):
            _visit(child, mult)

    for stmt in getattr(node, "body", ()):
        _visit(stmt, 1)
    return _NodeSignals(direct_cost=direct_cost, callees=tuple(callees))


def _analyze_test_source(source: str) -> _ModuleAstProfile:
    """Computes per-method and per-class AST weights with 1-hop helper propagation."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return _ModuleAstProfile(
            total_weight=1,
            schedulable_units=1,
            class_weights={},
            method_weights={},
            class_fixtures={},
            unit_weights=(),
        )

    top_helpers: dict[str, _NodeSignals] = {}
    class_bases: dict[str, list[str]] = {}
    class_helpers: dict[str, dict[str, _NodeSignals]] = {}
    class_tests: dict[str, dict[str, _NodeSignals]] = {}
    direct_fixtures: dict[str, bool] = {}

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("test_"):
                top_helpers[node.name] = _collect_node_signals(node)
        elif isinstance(node, ast.ClassDef):
            bases = [b.id for b in node.bases if isinstance(b, ast.Name)]
            class_bases[node.name] = bases
            helpers: dict[str, _NodeSignals] = {}
            tests: dict[str, _NodeSignals] = {}
            has_fix = False
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if item.name in ("setUpClass", "tearDownClass"):
                        has_fix = True
                    if item.name.startswith("test_"):
                        tests[item.name] = _collect_node_signals(item)
                    else:
                        helpers[item.name] = _collect_node_signals(item)
            class_helpers[node.name] = helpers
            class_tests[node.name] = tests
            direct_fixtures[node.name] = has_fix

    def _mro_names(cls_name: str, seen: set[str] | None = None) -> list[str]:
        visited = seen if seen is not None else set()
        if cls_name in visited:
            return []
        visited.add(cls_name)
        order = [cls_name]
        for base in class_bases.get(cls_name, ()):
            if base in class_bases:
                order.extend(_mro_names(base, visited))
        return order

    # Compute 1-hop helper weights once per helper so helper->helper chains (e.g. setUp -> make_repo)
    # are captured cleanly without recursion cycles.
    top_helper_weight: dict[str, int] = {}
    for name, sig in top_helpers.items():
        extra = sum(top_helpers[c].direct_cost * m for c, m in sig.callees if c in top_helpers and c != name)
        top_helper_weight[name] = sig.direct_cost + extra

    def _resolve_class_helper(cls_name: str, helper_name: str) -> _NodeSignals | None:
        for owner in _mro_names(cls_name):
            sig = class_helpers.get(owner, {}).get(helper_name)
            if sig is not None:
                return sig
        return None

    def _class_helper_weight(cls_name: str, helper_name: str) -> int:
        sig = _resolve_class_helper(cls_name, helper_name)
        if sig is None:
            return 0
        extra = 0
        for callee, mult in sig.callees:
            if callee in top_helper_weight:
                extra += top_helper_weight[callee] * mult
            elif callee != helper_name:
                sub = _resolve_class_helper(cls_name, callee)
                if sub is not None:
                    extra += sub.direct_cost * mult
        return sig.direct_cost + extra

    class_fixtures: dict[str, bool] = {}
    for cls_name in class_bases:
        class_fixtures[cls_name] = any(direct_fixtures.get(owner, False) for owner in _mro_names(cls_name))

    class_weights: dict[str, int] = {}
    method_weights: dict[tuple[str, str], int] = {}
    unit_weights: list[tuple[str, str, int]] = []

    for cls_name, tests in class_tests.items():
        if not tests:
            continue
        setup_cost = _class_helper_weight(cls_name, "setUp") + _class_helper_weight(cls_name, "asyncSetUp")
        cls_total = 0
        for test_name, sig in tests.items():
            hop_cost = 0
            for callee, mult in sig.callees:
                chw = _class_helper_weight(cls_name, callee)
                if chw:
                    hop_cost += chw * mult
                elif callee in top_helper_weight:
                    hop_cost += top_helper_weight[callee] * mult
            w = max(1, 1 + sig.direct_cost + setup_cost + hop_cost)
            method_weights[(cls_name, test_name)] = w
            cls_total += w
            if not class_fixtures.get(cls_name, False):
                unit_weights.append((cls_name, test_name, w))
        class_weights[cls_name] = cls_total
        if class_fixtures.get(cls_name, False):
            unit_weights.append((cls_name, "", cls_total))

    total_weight = max(1, sum(class_weights.values()))
    schedulable_units = max(1, len(unit_weights))
    return _ModuleAstProfile(
        total_weight=total_weight,
        schedulable_units=schedulable_units,
        class_weights=class_weights,
        method_weights=method_weights,
        class_fixtures=class_fixtures,
        unit_weights=tuple(unit_weights),
    )


def _greedy_lpt_bin_loads(items: Sequence[tuple[int, str, str]], num_shards: int) -> list[int]:
    """Computes balanced shard weights matching `shard_tests_for_module` LPT packing."""
    loads = [0] * num_shards
    for weight, cls_name, method_name in sorted(items, key=lambda x: (-x[0], x[1], x[2])):
        idx = min(range(num_shards), key=lambda i: (loads[i], i))
        loads[idx] += weight
    return loads


def _analyze_test_file(path: Path) -> tuple[int, int]:
    """Returns `(estimated_weight, schedulable_units)` for LPT scheduling & sharding."""
    try:
        source = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return 1, 1
    profile = _analyze_test_source(source)
    return profile.total_weight, profile.schedulable_units


def discover_test_modules(
    ref_root: Path = _REF_ROOT,
    pattern: str = "test*.py",
    *,
    allow_sharding: bool = False,
    jobs: int | None = None,
) -> list[TestModuleSpec]:
    """Discovers unittest modules matching `unittest discover -s . -p <pattern>`."""
    root = ref_root.resolve()
    found: list[TestModuleSpec] = []
    max_shards = max(4, _default_jobs() if jobs is None else int(jobs))

    def _scan_package_dir(pkg_dir: Path, rel_parts: tuple[str, ...]) -> None:
        try:
            entries = sorted(pkg_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            return
        for entry in entries:
            if entry.name in _SKIP_DIRS or entry.name.startswith("."):
                continue
            if entry.is_file() and entry.suffix == ".py" and entry.name != "__init__.py":
                if fnmatch.fnmatch(entry.name, pattern):
                    mod_name = ".".join((*rel_parts, entry.stem)) if rel_parts else entry.stem
                    start_dir = "/".join(rel_parts) if rel_parts else "."
                    try:
                        source = entry.read_text(encoding="utf-8", errors="ignore")
                        profile = _analyze_test_source(source)
                    except OSError:
                        profile = _ModuleAstProfile(1, 1, {}, {}, {}, ())
                    weight = profile.total_weight
                    units = profile.schedulable_units
                    shards = 1
                    if allow_sharding and weight >= 120 and units >= 2:
                        shards = min(max_shards, units, max(2, round(weight / 90)))
                    if shards > 1 and profile.unit_weights:
                        shard_loads = _greedy_lpt_bin_loads(
                            [(w, c, m) for c, m, w in profile.unit_weights],
                            shards,
                        )
                    else:
                        per_shard = max(1, round(weight / shards))
                        shard_loads = [per_shard] * shards
                    for s_idx in range(shards):
                        found.append(
                            TestModuleSpec(
                                module_name=mod_name,
                                start_dir=start_dir,
                                file_name=entry.name,
                                estimated_weight=max(1, shard_loads[s_idx]),
                                shard_index=s_idx,
                                num_shards=shards,
                            )
                        )
            elif entry.is_dir() and (entry / "__init__.py").is_file():
                _scan_package_dir(entry, (*rel_parts, entry.name))

    _scan_package_dir(root, ())
    # Longest-Processing-Time-first (LPT) ordering minimizes tail stragglers.
    found.sort(key=lambda s: (-s.estimated_weight, s.module_name, s.shard_index))
    return found


def _module_ast_profile(mod: object) -> _ModuleAstProfile | None:
    mod_file = getattr(mod, "__file__", None)
    if not mod_file:
        return None
    try:
        source = Path(mod_file).read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    return _analyze_test_source(source)


def _collect_module_test_classes(mod: object) -> list[type[unittest.TestCase]]:
    loader = unittest.defaultTestLoader
    base_skip = {unittest.TestCase, getattr(unittest, "IsolatedAsyncioTestCase", unittest.TestCase)}
    all_classes: list[type[unittest.TestCase]] = []
    for attr_name in sorted(dir(mod)):
        obj = getattr(mod, attr_name, None)
        if isinstance(obj, type) and issubclass(obj, unittest.TestCase) and obj not in base_skip:
            if loader.loadTestsFromTestCase(obj).countTestCases() > 0:
                all_classes.append(obj)
    return all_classes


def _class_has_fixture(cls: type[unittest.TestCase]) -> bool:
    return (
        getattr(cls.setUpClass, "__func__", cls.setUpClass)
        is not getattr(unittest.TestCase.setUpClass, "__func__", unittest.TestCase.setUpClass)
        or getattr(cls.tearDownClass, "__func__", cls.tearDownClass)
        is not getattr(unittest.TestCase.tearDownClass, "__func__", unittest.TestCase.tearDownClass)
    )


def _lookup_method_weight(
    profile: _ModuleAstProfile | None,
    cls: type[unittest.TestCase],
    method_name: str,
) -> int:
    if profile is None:
        return 1
    for base in cls.__mro__:
        w = profile.method_weights.get((base.__name__, method_name))
        if w is not None:
            return w
    return 1


def shard_test_classes_for_module(mod: object, shard_index: int, num_shards: int) -> list[type[unittest.TestCase]]:
    """Partitions non-empty `TestCase` classes in `mod` into `num_shards` weighted slices."""
    all_classes = _collect_module_test_classes(mod)
    if num_shards <= 1:
        return all_classes if shard_index == 0 else []
    profile = _module_ast_profile(mod)
    loader = unittest.defaultTestLoader
    weighted: list[tuple[int, str, type[unittest.TestCase]]] = []
    for cls in all_classes:
        if profile is not None and cls.__name__ in profile.class_weights:
            w = profile.class_weights[cls.__name__]
        else:
            w = loader.loadTestsFromTestCase(cls).countTestCases()
        weighted.append((max(1, w), cls.__name__, cls))
    weighted.sort(key=lambda item: (-item[0], item[1]))
    bins: list[list[type[unittest.TestCase]]] = [[] for _ in range(num_shards)]
    loads = [0] * num_shards
    for w, _, cls in weighted:
        b_idx = min(range(num_shards), key=lambda i: (loads[i], i))
        bins[b_idx].append(cls)
        loads[b_idx] += w
    return bins[shard_index]


def shard_tests_for_module(mod: object, shard_index: int, num_shards: int) -> unittest.TestSuite:
    """Partitions tests in `mod` into `num_shards` balanced slices.

    Classes overriding `setUpClass` or `tearDownClass` remain atomic so class
    fixtures execute once; methods of normal classes are bin-packed LPT by AST
    weight for even parallel execution.
    """
    loader = unittest.defaultTestLoader
    all_classes = _collect_module_test_classes(mod)
    if num_shards <= 1:
        if shard_index != 0:
            return unittest.TestSuite()
        return unittest.TestSuite(loader.loadTestsFromTestCase(cls) for cls in all_classes)

    profile = _module_ast_profile(mod)
    items: list[tuple[int, str, str, list[unittest.TestCase]]] = []
    for cls in all_classes:
        cls_suite = loader.loadTestsFromTestCase(cls)
        cases = list(cls_suite)
        if not cases:
            continue
        if _class_has_fixture(cls):
            total_w = sum(_lookup_method_weight(profile, cls, getattr(t, "_testMethodName", "")) for t in cases)
            items.append((max(1, total_w), cls.__name__, "", cases))
        else:
            for t in cases:
                method_name = getattr(t, "_testMethodName", "")
                w = _lookup_method_weight(profile, cls, method_name)
                items.append((max(1, w), cls.__name__, method_name, [t]))

    items.sort(key=lambda item: (-item[0], item[1], item[2]))
    bins: list[list[unittest.TestCase]] = [[] for _ in range(num_shards)]
    loads = [0] * num_shards
    for w, _, _, tests in items:
        b_idx = min(range(num_shards), key=lambda i: (loads[i], i))
        bins[b_idx].extend(tests)
        loads[b_idx] += w
    return unittest.TestSuite(bins[shard_index])


def _run_worker_shard_main(ref_root: Path, module_name: str, shard_index: int, num_shards: int) -> int:
    ref_str = str(ref_root.resolve())
    if ref_str not in sys.path:
        sys.path.insert(0, ref_str)
    mod = importlib.import_module(module_name)
    suite = shard_tests_for_module(mod, shard_index, num_shards)
    if suite.countTestCases() == 0:
        # Empty slice (e.g. if a single class had setUpClass): print valid 0-test summary cleanly.
        print("Ran 0 tests in 0.000s\n\nOK", file=sys.stderr, flush=True)
        return 0
    runner = unittest.TextTestRunner(verbosity=1)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def _warm_tree_sitter_cache(ref_root: Path) -> None:
    """Pre-loads common tree-sitter grammars into RAM."""
    try:
        ref_str = str(ref_root.resolve())
        added = False
        if ref_str not in sys.path:
            sys.path.insert(0, ref_str)
            added = True
        try:
            from core.structural_index import _load_parser

            for lang in ("python", "javascript", "c", "cpp", "go", "rust", "java"):
                _load_parser(lang)
        finally:
            if added and ref_str in sys.path:
                sys.path.remove(ref_str)
    except Exception:
        pass


def _execute_unit_in_process(
    *,
    ref_root: Path,
    module_name: str,
    shard_index: int,
    num_shards: int,
    orig_cwd: str,
    orig_env: dict[str, str],
    orig_sys_path: list[str],
    orig_argv: list[str],
    orig_stdout: object,
    orig_stderr: object,
    module_sys_path_extras: dict[str, list[str]],
) -> dict[str, object]:
    """Executes one test module or shard inside the persistent worker with state cleanup."""
    ref_str = str(ref_root.resolve())
    cap_file = tempfile.TemporaryFile(mode="w+b")
    sys.stdout.flush()
    sys.stderr.flush()
    saved_fd1 = os.dup(1)
    saved_fd2 = os.dup(2)
    os.dup2(cap_file.fileno(), 1)
    os.dup2(cap_file.fileno(), 2)

    t0 = time.monotonic()
    rc = 1
    tests_run = 0
    skipped = 0
    try:
        os.chdir(ref_str)
        already_loaded = module_name in sys.modules
        if already_loaded:
            for extra_path in reversed(module_sys_path_extras.get(module_name, ())):
                if extra_path not in sys.path:
                    sys.path.insert(0, extra_path)
        pre_import_path = list(sys.path)
        mod = importlib.import_module(module_name)
        if not already_loaded:
            extras = [p for p in sys.path if p not in pre_import_path]
            if extras:
                module_sys_path_extras[module_name] = extras
        if num_shards > 1:
            suite = shard_tests_for_module(mod, shard_index, num_shards)
        else:
            suite = unittest.defaultTestLoader.loadTestsFromModule(mod)
        if suite.countTestCases() == 0 and num_shards > 1:
            sys.stderr.write("Ran 0 tests in 0.000s\n\nOK\n")
            sys.stderr.flush()
            rc = 0
        else:
            runner = unittest.TextTestRunner(stream=sys.stderr, verbosity=1)
            result = runner.run(suite)
            tests_run = result.testsRun
            skipped = len(result.skipped)
            rc = 0 if result.wasSuccessful() else 1
    except SystemExit as exc:
        code = exc.code
        rc = code if isinstance(code, int) and code != 0 else 1
        traceback.print_exc(file=sys.stderr)
    except Exception:
        traceback.print_exc(file=sys.stderr)
        rc = 1
    finally:
        elapsed = time.monotonic() - t0
        for stream in (sys.stdout, sys.stderr, orig_stdout, orig_stderr):
            try:
                stream.flush()  # type: ignore[union-attr]
            except Exception:
                pass
        os.dup2(saved_fd1, 1)
        os.dup2(saved_fd2, 2)
        os.close(saved_fd1)
        os.close(saved_fd2)
        sys.stdout = orig_stdout  # type: ignore[assignment]
        sys.stderr = orig_stderr  # type: ignore[assignment]

        try:
            os.chdir(orig_cwd)
        except OSError:
            pass
        os.environ.clear()
        os.environ.update(orig_env)
        sys.path[:] = orig_sys_path
        sys.argv[:] = orig_argv
        ctx_mod = sys.modules.get("core.context")
        if ctx_mod is not None and hasattr(ctx_mod, "current_run_context"):
            try:
                ctx_mod.current_run_context.set(None)
            except Exception:
                pass

        cap_file.seek(0)
        output = cap_file.read().decode("utf-8", errors="replace")
        cap_file.close()

    return {
        "returncode": rc,
        "tests_run": tests_run,
        "skipped": skipped,
        "elapsed_seconds": elapsed,
        "output": output,
    }


def _worker_loop_main(ref_root: Path) -> int:
    """Long-lived worker loop executing test work units over JSON-lines stdin/stdout."""
    proto_fd = os.dup(1)
    proto_out = os.fdopen(proto_fd, "w", encoding="utf-8", buffering=1)
    devnull_fd = os.open(os.devnull, os.O_WRONLY)
    try:
        os.dup2(devnull_fd, 1)
    finally:
        os.close(devnull_fd)

    ref_str = str(ref_root.resolve())
    if ref_str not in sys.path:
        sys.path.insert(0, ref_str)

    orig_cwd = os.getcwd()
    orig_env = dict(os.environ)
    orig_sys_path = list(sys.path)
    orig_argv = list(sys.argv)
    orig_stdout = sys.stdout
    orig_stderr = sys.stderr
    module_sys_path_extras: dict[str, list[str]] = {}

    try:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                proto_out.write(
                    json.dumps({
                        "returncode": 1,
                        "tests_run": 0,
                        "skipped": 0,
                        "elapsed_seconds": 0.0,
                        "output": f"Worker JSON decode error: {exc}",
                    })
                    + "\n"
                )
                proto_out.flush()
                continue
            if req.get("cmd") == "shutdown":
                break
            payload = _execute_unit_in_process(
                ref_root=ref_root,
                module_name=str(req["module_name"]),
                shard_index=int(req.get("shard_index", 0)),
                num_shards=int(req.get("num_shards", 1)),
                orig_cwd=orig_cwd,
                orig_env=orig_env,
                orig_sys_path=orig_sys_path,
                orig_argv=orig_argv,
                orig_stdout=orig_stdout,
                orig_stderr=orig_stderr,
                module_sys_path_extras=module_sys_path_extras,
            )
            proto_out.write(json.dumps(payload) + "\n")
            proto_out.flush()
    finally:
        proto_out.close()
    return 0


def _build_child_env(verified_deps: bool) -> dict[str, str]:
    env = dict(os.environ)
    if verified_deps:
        env["_MANTIS_DEPS_VERIFIED"] = "1"
    return env


def _run_single_spec(
    spec: TestModuleSpec,
    ref_root: Path,
    use_safe_path: bool,
    child_env: dict[str, str] | None = None,
) -> ModuleRunResult:
    cmd = [sys.executable]
    if use_safe_path:
        cmd.append("-P")
    if spec.num_shards > 1:
        cmd.extend([
            str(Path(__file__).resolve()),
            "--worker-shard",
            spec.module_name,
            str(spec.shard_index),
            str(spec.num_shards),
            "--ref-root",
            str(ref_root.resolve()),
        ])
    else:
        cmd.extend([
            "-m",
            "unittest",
            "discover",
            "-s",
            spec.start_dir,
            "-t",
            ".",
            "-p",
            spec.file_name,
        ])
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=str(ref_root),
        capture_output=True,
        text=True,
        env=child_env,
    )
    elapsed = time.monotonic() - t0
    combined = (proc.stdout or "") + ("\n" if proc.stdout and proc.stderr else "") + (proc.stderr or "")
    ran_matches = _RAN_RE.findall(proc.stderr or combined)
    tests_run = int(ran_matches[-1][0]) if ran_matches else 0
    skip_matches = _SKIPPED_RE.findall(proc.stderr or combined)
    skipped = int(skip_matches[-1]) if skip_matches else 0
    rc = proc.returncode
    # Fail closed if unittest exited 0 without printing a test-count summary.
    if rc == 0 and not ran_matches:
        rc = 1
    return ModuleRunResult(
        spec=spec,
        returncode=rc,
        tests_run=tests_run,
        skipped=skipped,
        elapsed_seconds=elapsed,
        output=combined,
    )


def _spawn_persistent_worker(
    ref_root: Path,
    use_safe_path: bool,
    child_env: dict[str, str],
) -> subprocess.Popen[str]:
    cmd = [sys.executable]
    if use_safe_path:
        cmd.append("-P")
    cmd.extend([
        str(Path(__file__).resolve()),
        "--worker-loop",
        "--ref-root",
        str(ref_root.resolve()),
    ])
    return subprocess.Popen(
        cmd,
        cwd=str(ref_root),
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
        env=child_env,
    )


def _close_persistent_worker(proc: subprocess.Popen[str] | None) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is None and proc.stdin is not None:
            try:
                proc.stdin.write(json.dumps({"cmd": "shutdown"}) + "\n")
                proc.stdin.flush()
            except OSError:
                pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    except OSError:
        pass


def _run_spec_on_worker(
    proc: subprocess.Popen[str],
    spec: TestModuleSpec,
) -> tuple[ModuleRunResult, bool]:
    """Runs `spec` on `proc`. Returns `(result, worker_still_healthy)`."""
    req = {
        "module_name": spec.module_name,
        "shard_index": spec.shard_index,
        "num_shards": spec.num_shards,
    }
    t0 = time.monotonic()
    try:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(json.dumps(req) + "\n")
        proc.stdin.flush()
        resp_line = proc.stdout.readline()
    except OSError as exc:
        resp_line = ""
        err_note = f"Worker IPC error: {exc}"
    else:
        err_note = ""

    if not resp_line:
        elapsed = time.monotonic() - t0
        stderr_out = ""
        if proc.stderr is not None:
            try:
                stderr_out = proc.stderr.read()
            except OSError:
                pass
        try:
            rc = proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait()
        output = "\n".join(part for part in (err_note, stderr_out.strip()) if part) or (
            f"Persistent worker exited unexpectedly (returncode={rc}) before completing {spec.display_name}."
        )
        return (
            ModuleRunResult(
                spec=spec,
                returncode=rc if rc != 0 else 1,
                tests_run=0,
                skipped=0,
                elapsed_seconds=elapsed,
                output=output,
            ),
            False,
        )

    try:
        data = json.loads(resp_line)
    except json.JSONDecodeError as exc:
        elapsed = time.monotonic() - t0
        return (
            ModuleRunResult(
                spec=spec,
                returncode=1,
                tests_run=0,
                skipped=0,
                elapsed_seconds=elapsed,
                output=f"Malformed response from worker for {spec.display_name}: {exc}\nRaw: {resp_line!r}",
            ),
            False,
        )

    return (
        ModuleRunResult(
            spec=spec,
            returncode=int(data.get("returncode", 1)),
            tests_run=int(data.get("tests_run", 0)),
            skipped=int(data.get("skipped", 0)),
            elapsed_seconds=float(data.get("elapsed_seconds", time.monotonic() - t0)),
            output=str(data.get("output", "")),
        ),
        True,
    )


def _verify_reference_deps_once(ref_root: Path) -> bool:
    """Runs `tests.ensure_reference_deps()` once in the coordinator process."""
    ref_str = str(ref_root.resolve())
    added = False
    if ref_str not in sys.path:
        sys.path.insert(0, ref_str)
        added = True
    try:
        from tests import ensure_reference_deps

        ensure_reference_deps()
        return True
    except ImportError as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return False
    finally:
        if added and ref_str in sys.path:
            sys.path.remove(ref_str)


def run_suite(
    *,
    ref_root: Path = _REF_ROOT,
    pattern: str = "test*.py",
    jobs: int | None = None,
    only_modules: Sequence[str] | None = None,
    shard_large_modules: bool = True,
    persistent_workers: bool = True,
) -> int:
    requested_jobs = max(1, _default_jobs() if jobs is None else int(jobs))
    ref_resolved = ref_root.resolve()
    verified_deps = False
    if ref_resolved == _REF_ROOT.resolve():
        if not _verify_reference_deps_once(ref_resolved):
            return 1
        verified_deps = True

    specs = discover_test_modules(
        ref_root=ref_root,
        pattern=pattern,
        allow_sharding=bool(shard_large_modules and requested_jobs > 1),
        jobs=requested_jobs,
    )
    if only_modules:
        wanted = set(only_modules)
        specs = [s for s in specs if s.module_name in wanted or s.file_name in wanted]
    if not specs:
        print(f"ERROR: No unit test modules matched pattern {pattern!r}.", file=sys.stderr)
        return 1

    workers = min(len(specs), requested_jobs)
    use_safe_path = bool(getattr(sys.flags, "safe_path", 0) or os.environ.get("PYTHONSAFEPATH"))
    child_env = _build_child_env(verified_deps)

    total_units = len(specs)
    distinct_mods = len({s.module_name for s in specs})
    mode_label = "persistent worker(s)" if persistent_workers else "worker(s)"
    print(
        f"Running {distinct_mods} unit test module(s) ({total_units} work unit(s)) across {workers} {mode_label}...",
        flush=True,
    )
    suite_t0 = time.monotonic()
    results: list[ModuleRunResult] = []

    if not persistent_workers:
        if workers == 1:
            for idx, spec in enumerate(specs, 1):
                res = _run_single_spec(spec, ref_root, use_safe_path, child_env)
                results.append(res)
                status = "PASS" if res.returncode == 0 else "FAIL"
                print(
                    f"  [{idx:2d}/{total_units}] {status} {res.elapsed_seconds:6.2f}s  "
                    f"{spec.display_name} ({res.tests_run} tests)",
                    flush=True,
                )
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                future_map = {
                    pool.submit(_run_single_spec, spec, ref_root, use_safe_path, child_env): spec
                    for spec in specs
                }
                done_count = 0
                for fut in concurrent.futures.as_completed(future_map):
                    done_count += 1
                    res = fut.result()
                    results.append(res)
                    status = "PASS" if res.returncode == 0 else "FAIL"
                    print(
                        f"  [{done_count:2d}/{total_units}] {status} {res.elapsed_seconds:6.2f}s  "
                        f"{res.spec.display_name} ({res.tests_run} tests)",
                        flush=True,
                    )
    else:
        spec_iter = iter(specs)
        queue_lock = threading.Lock()
        print_lock = threading.Lock()
        done_count = 0

        def _record_result(res: ModuleRunResult) -> None:
            nonlocal done_count
            with print_lock:
                done_count += 1
                results.append(res)
                status = "PASS" if res.returncode == 0 else "FAIL"
                print(
                    f"  [{done_count:2d}/{total_units}] {status} {res.elapsed_seconds:6.2f}s  "
                    f"{res.spec.display_name} ({res.tests_run} tests)",
                    flush=True,
                )

        def _worker_thread_fn() -> None:
            proc: subprocess.Popen[str] | None = None
            try:
                while True:
                    with queue_lock:
                        spec = next(spec_iter, None)
                    if spec is None:
                        break
                    if spec.module_name in _ISOLATED_MODULES:
                        res = _run_single_spec(spec, ref_root, use_safe_path, child_env)
                        _record_result(res)
                        continue
                    if proc is None:
                        proc = _spawn_persistent_worker(ref_root, use_safe_path, child_env)
                    res, healthy = _run_spec_on_worker(proc, spec)
                    if not healthy:
                        _close_persistent_worker(proc)
                        proc = None
                    _record_result(res)
            finally:
                _close_persistent_worker(proc)

        if workers == 1:
            _worker_thread_fn()
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                futs = [pool.submit(_worker_thread_fn) for _ in range(workers)]
                for fut in concurrent.futures.as_completed(futs):
                    fut.result()

    wall = time.monotonic() - suite_t0
    total_tests = sum(r.tests_run for r in results)
    total_skipped = sum(r.skipped for r in results)
    failed_units = [r for r in results if r.returncode != 0]

    if failed_units:
        print("\n" + "=" * 80, file=sys.stderr)
        print(f" FAILED UNIT TEST SHARDS ({len(failed_units)}/{total_units})", file=sys.stderr)
        print("=" * 80, file=sys.stderr)
        for r in sorted(failed_units, key=lambda x: (x.spec.module_name, x.spec.shard_index)):
            print(f"\n--- {r.spec.display_name} (exit {r.returncode}, {r.elapsed_seconds:.2f}s) ---", file=sys.stderr)
            print(r.output.rstrip(), file=sys.stderr)
        print(
            f"\nFAILED: {len(failed_units)} shard(s) failed out of {total_units} "
            f"({total_tests} tests run, {total_skipped} skipped) in {wall:.1f}s.",
            file=sys.stderr,
            flush=True,
        )
        return 1

    if total_tests == 0:
        print("ERROR: 0 unit tests were executed.", file=sys.stderr)
        return 1

    print(
        f"\nOK: {distinct_mods} module(s), {total_tests} tests passed "
        f"({total_skipped} skipped) in {wall:.1f}s.",
        flush=True,
    )
    return 0


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "-j",
        "--jobs",
        type=int,
        default=_default_jobs(),
        help="parallel worker count (default: min(8, cpu_count))",
    )
    parser.add_argument(
        "-p",
        "--pattern",
        default="test*.py",
        help="test filename glob pattern (default: test*.py)",
    )
    parser.add_argument(
        "--no-shard-classes",
        action="store_true",
        help="disable splitting heavy test modules into balanced shards",
    )
    parser.add_argument(
        "--no-persistent-workers",
        "--isolate",
        dest="persistent_workers",
        action="store_false",
        help="run each work unit in a fresh subprocess instead of reusing persistent workers",
    )
    parser.add_argument(
        "--worker-shard",
        nargs=3,
        metavar=("MODULE", "SHARD_IDX", "NUM_SHARDS"),
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--worker-loop",
        action="store_true",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--ref-root",
        default=str(_REF_ROOT),
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "modules",
        nargs="*",
        help="optional subset of module or file names to run",
    )
    return parser.parse_args(argv)


if __name__ == "__main__":
    args = _parse_args()
    if args.worker_loop:
        sys.exit(_worker_loop_main(Path(args.ref_root)))
    if args.worker_shard:
        mod_arg, idx_arg, total_arg = args.worker_shard
        sys.exit(_run_worker_shard_main(Path(args.ref_root), mod_arg, int(idx_arg), int(total_arg)))
    sys.exit(
        run_suite(
            ref_root=Path(args.ref_root),
            pattern=args.pattern,
            jobs=args.jobs,
            only_modules=args.modules or None,
            shard_large_modules=not args.no_shard_classes,
            persistent_workers=args.persistent_workers,
        )
    )
