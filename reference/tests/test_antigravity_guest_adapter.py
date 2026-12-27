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

"""Unit tests for the standalone Antigravity sandboxed guest adapter.

Core tests run without ``google-antigravity`` installed (including under
``MANTIS_CI_STRICT_DEPS=1``). Real-SDK config-construction tests are gated
with ``unittest.skipUnless(HAS_ANTIGRAVITY, ...)`` and never spawn
``localharness``.
"""

from __future__ import annotations

import ast
import asyncio
import enum
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
from typing import Any
import unittest
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
_ADAPTER_DIR = _REF_ROOT / "sandbox" / "antigravity"
_RUN_HARNESS_SH = _ADAPTER_DIR / "run-harness.sh"
_GUEST_RUNNER_PY = _ADAPTER_DIR / "guest_runner.py"
_RECORD_FINDING_PY = _ADAPTER_DIR / "record_finding.py"

_EXPECTED_SDK_TOOLS = (
    "list_directory",
    "search_directory",
    "find_file",
    "view_file",
    "create_file",
    "edit_file",
    "run_command",
)
_FORBIDDEN_SDK_TOOLS = (
    "search_web",
    "read_url_content",
    "generate_image",
    "run_workflow",
    "schedule",
    "ask_question",
    "invoke_subagent",
)
_WIRE_ONLY_NAMES = (
    "replace_file_content",
    "write_to_file",
    "grep_search",
    "find_by_name",
    "list_dir",
)


def _load_module(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    # Register before exec_module so @dataclass works with PEP 563 annotations.
    sys.modules[name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(name, None)
        raise
    return mod


def _has_antigravity() -> bool:
    try:
        return importlib.util.find_spec("google.antigravity") is not None
    except (ImportError, ValueError):
        return False


HAS_ANTIGRAVITY = _has_antigravity()
guest_runner = _load_module("_mantis_test_guest_runner", _GUEST_RUNNER_PY)
record_finding = _load_module("_mantis_test_record_finding", _RECORD_FINDING_PY)


def _sample_task(**overrides: Any) -> dict[str, Any]:
    task: dict[str, Any] = {
        "contract_version": 1,
        "target_dir": "/target",
        "out_dir": "/out",
        "proxy_url": "http://127.0.0.1:18080",
        "protocols": ["gemini"],
        "default_model": "gemini-4-hydrogen",
        "allowed_models": ["gemini-4-hydrogen"],
        "scan_mode": "whole",
        "deadline_seconds": 2880,
        "reasoning_effort": "medium",
        "compaction_token_threshold": 200_000,
        "prior_findings": [],
        "has_skills": False,
        "has_structural_index": False,
        "has_git_log": False,
    }
    task.update(overrides)
    return task


def _make_fake_sdk(
    *,
    response_factory: Any = None,
    include_extra_high: bool = True,
) -> tuple[Any, dict[str, Any]]:
    """Builds a minimal fake ``google.antigravity`` bundle mirroring 0.1.24."""

    class BuiltinTools(str, enum.Enum):
        LIST_DIR = "list_directory"
        SEARCH_DIR = "search_directory"
        FIND_FILE = "find_file"
        VIEW_FILE = "view_file"
        CREATE_FILE = "create_file"
        EDIT_FILE = "edit_file"
        RUN_COMMAND = "run_command"
        SEARCH_WEB = "search_web"
        READ_URL_CONTENT = "read_url_content"
        GENERATE_IMAGE = "generate_image"
        RUN_WORKFLOW = "run_workflow"
        SCHEDULE = "schedule"
        ASK_QUESTION = "ask_question"
        INVOKE_SUBAGENT = "invoke_subagent"

    class ModelType(str, enum.Enum):
        TEXT = "text"
        IMAGE = "image"

    class StopReason(str, enum.Enum):
        UNSPECIFIED = "UNSPECIFIED"
        QUOTA_EXHAUSTED = "QUOTA_EXHAUSTED"

    tl_members = {
        "MINIMAL": "minimal",
        "LOW": "low",
        "MEDIUM": "medium",
        "HIGH": "high",
    }
    if include_extra_high:
        tl_members["EXTRA_HIGH"] = "xhigh"
    ThinkingLevel = enum.Enum("ThinkingLevel", tl_members)

    class VertexEndpoint:
        def __init__(
            self,
            *,
            base_url: str | None = None,
            project: str | None = None,
            location: str | None = None,
            api_key: str | None = None,
            http_headers: dict[str, str] | None = None,
            options: Any = None,
        ) -> None:
            self.base_url = base_url
            self.project = project
            self.location = location
            self.api_key = api_key
            self.http_headers = http_headers
            self.options = options

    class ModelTarget:
        def __init__(self, *, name: str, endpoint: Any, types: list[Any] | None = None) -> None:
            self.name = name
            self.endpoint = endpoint
            self.types = list(types) if types is not None else [ModelType.TEXT]

    class LocalAgentConfig:
        def __init__(self, **kwargs: Any) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)
            # Mirror 0.1.24 auto-appending an IMAGE target lacking base_url.
            self.models = [
                kwargs["model"],
                ModelTarget(
                    name="gemini-3.1-flash-lite-image",
                    endpoint=VertexEndpoint(base_url=None),
                    types=[ModelType.IMAGE],
                ),
            ]

    state: dict[str, Any] = {
        "entered": False,
        "exited": False,
        "prompt": None,
        "config": None,
        "response": None,
    }

    class FakeAgent:
        def __init__(self, config: Any) -> None:
            state["config"] = config

        async def __aenter__(self) -> "FakeAgent":
            state["entered"] = True
            return self

        async def __aexit__(self, _et: Any, _ev: Any, _tb: Any) -> None:
            state["exited"] = True

        async def chat(self, prompt: str) -> Any:
            state["prompt"] = prompt
            resp = response_factory() if response_factory is not None else _FakeChatResponse(["ok"])
            state["response"] = resp
            return resp

    agy_types = SimpleNamespace(
        BuiltinTools=BuiltinTools,
        ModelType=ModelType,
        StopReason=StopReason,
        ThinkingLevel=ThinkingLevel,
        VertexEndpoint=VertexEndpoint,
        ModelTarget=ModelTarget,
        GeminiModelOptions=lambda **kw: SimpleNamespace(**kw),
        RunCommandConfig=lambda **kw: SimpleNamespace(**kw),
        CapabilitiesConfig=lambda **kw: SimpleNamespace(**kw),
        CompactionConfig=lambda **kw: SimpleNamespace(**kw),
    )
    agy_policy = SimpleNamespace(
        deny_all=lambda: SimpleNamespace(tool="*", decision="DENY", name="deny_all"),
        allow=lambda tool: SimpleNamespace(tool=tool, decision="APPROVE", name=""),
    )
    agy = SimpleNamespace(LocalAgentConfig=LocalAgentConfig, Agent=FakeAgent)
    return guest_runner.SdkBundle(agy=agy, agy_types=agy_types, agy_policy=agy_policy), state


class _FakeChatResponse:
    """Lazy async-iterable response matching ``ChatResponse`` in 0.1.24."""

    def __init__(
        self,
        deltas: list[str],
        *,
        stop_reason: Any = None,
        error: Exception | None = None,
        block_event: asyncio.Event | None = None,
        started_event: asyncio.Event | None = None,
    ) -> None:
        self._deltas = deltas
        self.stop_reason = stop_reason
        self._error = error
        self._block_event = block_event
        self._started_event = started_event
        self.drained = False
        self.cancelled = False

    async def __aiter__(self):
        if self._started_event is not None:
            self._started_event.set()
        for delta in self._deltas:
            yield delta
        if self._block_event is not None:
            await self._block_event.wait()
        if self._error is not None:
            raise self._error
        self.drained = True

    async def cancel(self) -> None:
        self.cancelled = True


class TestAdapterIsolationAndEntrypoint(unittest.TestCase):
    def test_run_harness_sh_is_posix_and_uses_isolated_python(self) -> None:
        text = _RUN_HARNESS_SH.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("#!/bin/sh\n"))
        self.assertIn(
            "exec /opt/mantis/venv/bin/python -I /opt/mantis/guest_runner.py",
            text,
        )
        sh_bin = shutil.which("sh")
        if sh_bin:
            proc = subprocess.run([sh_bin, "-n", str(_RUN_HARNESS_SH)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_dockerfile_copies_adapter_scripts_root_readonly(self) -> None:
        df = (_REF_ROOT / "sandbox" / "Dockerfile.antigravity").read_text(encoding="utf-8")
        self.assertIn(
            "COPY --chown=0:0 sandbox/antigravity/run-harness.sh /opt/mantis/run-harness",
            df,
        )
        self.assertIn(
            "COPY --chown=0:0 sandbox/antigravity/guest_runner.py /opt/mantis/guest_runner.py",
            df,
        )
        self.assertIn(
            "COPY --chown=0:0 sandbox/antigravity/record_finding.py /opt/mantis/record_finding.py",
            df,
        )
        self.assertIn(
            "chown 0:0 /opt/mantis/run-harness /opt/mantis/guest_runner.py /opt/mantis/record_finding.py",
            df,
        )
        self.assertIn(
            "chmod 0555 /opt/mantis/run-harness /opt/mantis/guest_runner.py /opt/mantis/record_finding.py",
            df,
        )

    def test_guest_runner_and_record_finding_have_no_repo_imports(self) -> None:
        forbidden_roots = {"core", "tools", "evals", "scripts", "main"}
        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        for path in (_GUEST_RUNNER_PY, _RECORD_FINDING_PY):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".")[0]
                        self.assertNotIn(root, forbidden_roots, f"{path.name}: {alias.name}")
                        self.assertIn(root, stdlib, f"{path.name}: {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    self.assertEqual(node.level, 0, f"{path.name}: relative import")
                    if node.module:
                        root = node.module.split(".")[0]
                        self.assertNotIn(root, forbidden_roots, f"{path.name}: {node.module}")
                        self.assertIn(root, stdlib, f"{path.name}: {node.module}")
                elif (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "import_module"
                ):
                    self.assertEqual(
                        path,
                        _GUEST_RUNNER_PY,
                        f"{path.name}: unexpected dynamic import_module",
                    )
                    self.assertTrue(
                        node.args
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str),
                        f"{path.name}: import_module target must be a string literal",
                    )
                    target = node.args[0].value
                    self.assertTrue(
                        target == "google.antigravity"
                        or target.startswith("google.antigravity."),
                        f"{path.name}: disallowed dynamic import {target!r}",
                    )

    def test_guest_runner_never_calls_model_copy_deep_or_eval(self) -> None:
        tree = ast.parse(_GUEST_RUNNER_PY.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotEqual(node.func.attr, "eval")
                if node.func.attr == "model_copy":
                    for kw in node.keywords:
                        if kw.arg == "deep" and isinstance(kw.value, ast.Constant):
                            self.assertIsNot(kw.value.value, True)


class TestRecordFinding(unittest.TestCase):
    def test_valid_write_normalizes_severity_and_is_atomic(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "out"
            payload = {
                "title": "  SQL injection in login  ",
                "severity": "high",
                "filepath": "app.py",
                "line_numbers": [12, 18],
                "code_paths": ["app.py:12:login"],
                "cwe": "CWE-89",
                "description": "Unsanitized query.",
                "remediation": "Use parameterized queries.",
                "run_command": "python3 /out/pocs/f-1/repro.py",
                "sink_symbol": "cursor.execute",
            }
            dest = record_finding.write_finding("f-1", payload, out_dir=out_dir)
            self.assertEqual(dest, out_dir / "findings" / "f-1.json")
            self.assertEqual(stat.S_IMODE(os.lstat(dest).st_mode), 0o600)
            saved = json.loads(dest.read_text(encoding="utf-8"))
            self.assertEqual(saved["title"], "SQL injection in login")
            self.assertEqual(saved["severity"], "HIGH")
            self.assertEqual(saved["run_command"], payload["run_command"])
            self.assertEqual([p.name for p in (out_dir / "findings").iterdir()], ["f-1.json"])

            # Overwrite atomically with updated content.
            record_finding.write_finding("f-1", {"title": "Updated"}, out_dir=out_dir)
            self.assertEqual(json.loads(dest.read_text(encoding="utf-8")), {"title": "Updated"})
            self.assertEqual([p.name for p in (out_dir / "findings").iterdir()], ["f-1.json"])

    def test_cli_isolated_python_stdin_and_file(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "out"
            env = {"PATH": os.environ.get("PATH", ""), "MANTIS_OUT_DIR": str(out_dir)}
            proc = subprocess.run(
                [sys.executable, "-I", str(_RECORD_FINDING_PY), "--id", "f_stdin", "--json", "-"],
                input='{"title": "From stdin", "severity": "LOW"}\n',
                text=True,
                capture_output=True,
                env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue((out_dir / "findings" / "f_stdin.json").is_file())

            src = Path(td) / "in.json"
            src.write_text('{"title": "From file"}\n', encoding="utf-8")
            rc = record_finding.main(["--id", "f_file", "--json", str(src), "--out-dir", str(out_dir)])
            self.assertEqual(rc, 0)
            self.assertTrue((out_dir / "findings" / "f_file.json").is_file())

    def test_rejects_invalid_ids(self) -> None:
        for bad in ("", "../escape", "a/b", "a.b", "has space", "a" * 65, "a\x00b"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    record_finding.validate_finding_id(bad)

    def test_rejects_bad_fields_and_unknown_keys(self) -> None:
        with self.assertRaisesRegex(ValueError, "remediation"):
            record_finding.validate_finding({"title": "x", "mitigation": "fix"})
        for bad in (
            [],
            {},
            {"title": "   "},
            {"title": "x\x00"},
            {"title": "x", "status": "dynamic_confirmed"},
            {"title": "x", "mantis_risk_score": 9.9},
            {"title": "x", "severity": "INFO"},
            {"title": "x", "line_numbers": [True]},
            {"title": "x", "line_numbers": [0]},
            {"title": "x", "line_numbers": [-3]},
            {"title": "x", "code_paths": [123]},
            {"title": "x", "filepath": "a\x00b"},
            {"title": "x", "run_command": "echo\x001"},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    record_finding.validate_finding(bad)

    def test_strict_json_limits_and_string_awareness(self) -> None:
        # Duplicate key including escaped unicode.
        with self.assertRaises(ValueError):
            record_finding.parse_strict_json(b'{"title":"a","\\u0074itle":"b"}')
        for bad in (b'{"title": NaN}', b'{"title": Infinity}', b'{"title": -Infinity}'):
            with self.assertRaises(ValueError):
                record_finding.parse_strict_json(bad)
        # Lone UTF-16 surrogates (escaped in key or value) rejected.
        for bad in (b'{"title": "\\uD800"}', b'{"\\uDC00": "x"}'):
            with self.assertRaisesRegex(ValueError, "surrogate"):
                record_finding.parse_strict_json(bad)
        # Depth > 32 rejected.
        deep = b"[" * 33 + b"]" * 33
        with self.assertRaisesRegex(ValueError, "depth"):
            record_finding.parse_strict_json(deep)
        # > 20,000 structural tokens outside strings rejected.
        many = b"[" + b"1," * 20_000 + b"1]"
        with self.assertRaisesRegex(ValueError, "token"):
            record_finding.parse_strict_json(many)
        # > 20,000 braces inside a single JSON string are allowed.
        braces = json.dumps({"title": "ok", "description": "{" * 25_000}).encode("utf-8")
        parsed = record_finding.parse_strict_json(braces)
        self.assertEqual(len(parsed["description"]), 25_000)
        # Oversized > 4 MiB rejected.
        with self.assertRaisesRegex(ValueError, "maximum size"):
            record_finding.parse_strict_json(b" " * (record_finding.MAX_FILE_BYTES + 1))

    def test_rejects_symlink_findings_dir_and_symlink_input(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            real_target = Path(td) / "elsewhere"
            real_target.mkdir()
            out_dir = Path(td) / "out"
            out_dir.mkdir()
            os.symlink(real_target, out_dir / "findings")
            with self.assertRaises(ValueError):
                record_finding.write_finding("f1", {"title": "x"}, out_dir=out_dir)

            src = Path(td) / "real.json"
            src.write_text('{"title": "x"}', encoding="utf-8")
            link = Path(td) / "link.json"
            os.symlink(src, link)
            out2 = Path(td) / "out2"
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                rc = record_finding.main(["--id", "f1", "--json", str(link), "--out-dir", str(out2)])
            self.assertEqual(rc, 1)


class TestGuestRunnerConfigAndLifecycle(unittest.IsolatedAsyncioTestCase):
    def test_validate_task_accepts_valid_and_rejects_invalid(self) -> None:
        for effort in (None, "minimal", "low", "medium", "high", "xhigh", "max"):
            t = guest_runner.validate_task(_sample_task(reasoning_effort=effort))
            self.assertEqual(t["reasoning_effort"], effort)

        bad_cases = [
            _sample_task(contract_version=2),
            _sample_task(contract_version=1.0),
            _sample_task(contract_version=True),
            _sample_task(target_dir="relative/path"),
            _sample_task(out_dir="relative/out"),
            _sample_task(proxy_url="https://example.com:443"),
            _sample_task(proxy_url="http://10.0.0.1:18080"),
            _sample_task(proxy_url="http://127.0.0.1"),
            _sample_task(proxy_url="http://127.0.0.1:18080?key=x"),
            _sample_task(protocols=["anthropic"]),
            _sample_task(allowed_models=["gemini-4-neon"]),
            _sample_task(compaction_token_threshold=0),
            _sample_task(compaction_token_threshold=-5),
            _sample_task(compaction_token_threshold=True),
            _sample_task(reasoning_effort="turbo"),
            _sample_task(deadline_seconds=float("nan")),
            _sample_task(deadline_seconds=0),
            _sample_task(prior_findings="not-a-list"),
        ]
        for bad in bad_cases:
            with self.assertRaises(ValueError):
                guest_runner.validate_task(bad)

    def test_build_agent_config_hardened_defaults_and_image_alignment(self) -> None:
        sdk, _ = _make_fake_sdk()
        cfg = guest_runner.build_agent_config(
            _sample_task(reasoning_effort="xhigh", compaction_token_threshold=123_456),
            sdk=sdk,
        )
        self.assertTrue(cfg.vertex)
        self.assertEqual(cfg.workspaces, [])
        self.assertEqual(cfg.app_data_dir, "/state/agy/app")
        self.assertEqual(cfg.save_dir, "/state/agy/save")
        self.assertEqual(cfg.compaction_config.token_threshold, 123_456)

        ep = cfg.model.endpoint
        self.assertEqual(ep.base_url, "http://127.0.0.1:18080")
        self.assertIsNone(ep.project)
        self.assertIsNone(ep.location)
        self.assertIsNone(ep.api_key)
        self.assertIsNone(ep.http_headers)
        self.assertEqual(ep.options.thinking_level, sdk.agy_types.ThinkingLevel.EXTRA_HIGH)

        # Auto-appended IMAGE target must also point at proxy_url.
        self.assertEqual(len(cfg.models), 2)
        for model_target in cfg.models:
            self.assertEqual(model_target.endpoint.base_url, "http://127.0.0.1:18080")
        self.assertIsNone(cfg.models[1].endpoint.options)

        enabled_vals = [t.value for t in cfg.capabilities.enabled_tools]
        self.assertEqual(tuple(enabled_vals), _EXPECTED_SDK_TOOLS)
        for forbidden in _FORBIDDEN_SDK_TOOLS:
            self.assertNotIn(forbidden, enabled_vals)
        self.assertFalse(cfg.capabilities.enable_subagents)
        self.assertFalse(cfg.capabilities.run_command_config.enable_sandbox)
        self.assertFalse(cfg.capabilities.run_command_config.enable_daemons)

        self.assertEqual(cfg.policies[0].tool, "*")
        self.assertEqual(cfg.policies[0].decision, "DENY")
        allowed_tools = [p.tool for p in cfg.policies[1:]]
        self.assertEqual(tuple(allowed_tools), _EXPECTED_SDK_TOOLS)
        for wire_name in _WIRE_ONLY_NAMES:
            self.assertNotIn(wire_name, allowed_tools)

    def test_thinking_level_mapping_and_fallback(self) -> None:
        sdk, _ = _make_fake_sdk(include_extra_high=True)
        cfg_none = guest_runner.build_agent_config(_sample_task(reasoning_effort=None), sdk=sdk)
        self.assertIsNone(cfg_none.model.endpoint.options)
        cfg_max = guest_runner.build_agent_config(_sample_task(reasoning_effort="max"), sdk=sdk)
        self.assertEqual(
            cfg_max.model.endpoint.options.thinking_level,
            sdk.agy_types.ThinkingLevel.EXTRA_HIGH,
        )
        sdk_old, _ = _make_fake_sdk(include_extra_high=False)
        cfg_fb = guest_runner.build_agent_config(_sample_task(reasoning_effort="xhigh"), sdk=sdk_old)
        self.assertEqual(
            cfg_fb.model.endpoint.options.thinking_level,
            sdk_old.agy_types.ThinkingLevel.HIGH,
        )

    def test_prompt_never_reads_13_repo_rule_canaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "target"
            home = root / "home"
            app_data = root / "state" / "agy" / "app"
            canary_paths = [
                target / "AGENTS.md",
                target / "GEMINI.md",
                target / "sub" / "AGENTS.md",
                target / ".gemini" / "GEMINI.md",
                target / ".gemini" / "rules" / "x.md",
                target / ".gemini" / "config" / "rules" / "x.md",
                target / ".agents" / "rules" / "x.md",
                target / ".agents" / "rules" / "plain.md",
                target / ".agent" / "rules" / "x.md",
                target / ".agents" / "skills" / "evil" / "SKILL.md",
                target / ".gemini" / "skills" / "evil2" / "SKILL.md",
                home / ".gemini" / "GEMINI.md",
                app_data / "GEMINI.md",
            ]
            self.assertEqual(len(canary_paths), 13)
            tokens = []
            for idx, p in enumerate(canary_paths):
                p.parent.mkdir(parents=True, exist_ok=True)
                tok = f"CANARY_RULE_TOKEN_{idx:02d}"
                p.write_text(tok + "\n", encoding="utf-8")
                tokens.append(tok)

            task = _sample_task(
                target_dir=str(target),
                out_dir=str(root / "out"),
                prior_findings=[{"id": 1, "title": "Old", "status": "false_positive"}],
            )
            prompt = guest_runner.build_prompt(task)
            sdk, _ = _make_fake_sdk()
            cfg = guest_runner.build_agent_config(task, sdk=sdk, state_dir=root / "state")
            self.assertEqual(cfg.workspaces, [])
            for tok in tokens:
                self.assertNotIn(tok, prompt)
                self.assertNotIn(tok, cfg.system_instructions)
            self.assertIn("record_finding.py", prompt)
            self.assertIn("false_positive", prompt)
            self.assertIn("UNTRUSTED", cfg.system_instructions)

    async def test_run_guest_drains_lazy_chat_response(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_dir = root / "out"
            state_dir = root / "state"
            task_path = root / "task.json"
            task_path.write_text(json.dumps(_sample_task(out_dir=str(out_dir))), encoding="utf-8")
            sdk, state = _make_fake_sdk(
                response_factory=lambda: _FakeChatResponse(["part1", "part2"])
            )
            with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                rc = await guest_runner.run_guest(
                    task_path=task_path,
                    state_dir=state_dir,
                    sdk=sdk,
                    watch_stdin=False,
                    install_signals=False,
                )
            self.assertEqual(rc, 0)
            self.assertTrue(state["entered"])
            self.assertTrue(state["exited"])
            self.assertTrue(state["response"].drained)
            self.assertIn("turn complete", out.getvalue())
            for sub in (
                state_dir / "agy" / "app",
                state_dir / "agy" / "save",
                out_dir / "findings",
                out_dir / "pocs",
                out_dir / "patches",
            ):
                self.assertTrue(sub.is_dir(), str(sub))

    async def test_run_guest_returns_nonzero_on_abnormal_stop_or_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            task_path = root / "task.json"
            task_path.write_text(
                json.dumps(_sample_task(out_dir=str(root / "out"))), encoding="utf-8"
            )
            sdk, state = _make_fake_sdk()
            quota = sdk.agy_types.StopReason.QUOTA_EXHAUSTED
            sdk_q, state_q = _make_fake_sdk(
                response_factory=lambda: _FakeChatResponse([], stop_reason=quota)
            )
            del sdk, state
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                rc = await guest_runner.run_guest(
                    task_path=task_path,
                    state_dir=root / "state",
                    sdk=sdk_q,
                    watch_stdin=False,
                    install_signals=False,
                )
            self.assertEqual(rc, 1)
            self.assertTrue(state_q["exited"])

            sdk_e, state_e = _make_fake_sdk(
                response_factory=lambda: _FakeChatResponse([], error=RuntimeError("boom"))
            )
            with mock.patch("sys.stderr", new_callable=io.StringIO):
                rc = await guest_runner.run_guest(
                    task_path=task_path,
                    state_dir=root / "state",
                    sdk=sdk_e,
                    watch_stdin=False,
                    install_signals=False,
                )
            self.assertEqual(rc, 1)
            self.assertTrue(state_e["exited"])

    async def test_run_guest_stops_cleanly_on_stdin_eof_and_preserves_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_dir = root / "out"
            record_finding.write_finding("f1", {"title": "Saved early"}, out_dir=out_dir)
            task_path = root / "task.json"
            task_path.write_text(json.dumps(_sample_task(out_dir=str(out_dir))), encoding="utf-8")

            started = asyncio.Event()
            block = asyncio.Event()
            sdk, state = _make_fake_sdk(
                response_factory=lambda: _FakeChatResponse(
                    [], block_event=block, started_event=started
                )
            )
            r_fd, w_fd = os.pipe()
            w_closed = False
            closer: asyncio.Task[None] | None = None
            try:
                async def _close_after_start() -> None:
                    nonlocal w_closed
                    await asyncio.wait_for(started.wait(), timeout=2.0)
                    os.close(w_fd)
                    w_closed = True

                closer = asyncio.create_task(_close_after_start())
                with mock.patch("sys.stdout", new_callable=io.StringIO) as out:
                    rc = await asyncio.wait_for(
                        guest_runner.run_guest(
                            task_path=task_path,
                            state_dir=root / "state",
                            sdk=sdk,
                            watch_stdin=True,
                            stdin_fd=r_fd,
                            install_signals=False,
                        ),
                        timeout=5.0,
                    )
                await closer
            finally:
                if closer is not None and not closer.done():
                    closer.cancel()
                    try:
                        await closer
                    except (asyncio.CancelledError, Exception):
                        pass
                open_fds = (r_fd,) if w_closed else (r_fd, w_fd)
                for fd in open_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

            self.assertEqual(guest_runner.EXIT_STOPPED, 143)
            self.assertEqual(rc, guest_runner.EXIT_STOPPED)
            self.assertTrue(state["response"].cancelled)
            self.assertTrue(state["exited"])
            self.assertIn("reason=stdin_eof, findings=1", out.getvalue())
            self.assertTrue((out_dir / "findings" / "f1.json").is_file())

    async def test_run_guest_stops_cleanly_on_sigterm_handler(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out_dir = root / "out"
            task_path = root / "task.json"
            task_path.write_text(json.dumps(_sample_task(out_dir=str(out_dir))), encoding="utf-8")

            started = asyncio.Event()
            block = asyncio.Event()
            sdk, state = _make_fake_sdk(
                response_factory=lambda: _FakeChatResponse(
                    [], block_event=block, started_event=started
                )
            )
            handlers: dict[Any, tuple[Any, tuple[Any, ...]]] = {}
            removed: list[Any] = []
            loop = asyncio.get_running_loop()

            def _fake_add(sig: Any, cb: Any, *args: Any) -> None:
                handlers[sig] = (cb, args)

            def _fake_remove(sig: Any) -> bool:
                removed.append(sig)
                return True

            async def _fire_sigterm() -> None:
                await asyncio.wait_for(started.wait(), timeout=2.0)
                cb, args = handlers[signal.SIGTERM]
                cb(*args)

            with (
                mock.patch.object(loop, "add_signal_handler", side_effect=_fake_add),
                mock.patch.object(loop, "remove_signal_handler", side_effect=_fake_remove),
                mock.patch("sys.stdout", new_callable=io.StringIO) as out,
            ):
                trigger = asyncio.create_task(_fire_sigterm())
                rc = await asyncio.wait_for(
                    guest_runner.run_guest(
                        task_path=task_path,
                        state_dir=root / "state",
                        sdk=sdk,
                        watch_stdin=False,
                        install_signals=True,
                    ),
                    timeout=5.0,
                )
                await trigger

            self.assertEqual(rc, guest_runner.EXIT_STOPPED)
            self.assertTrue(state["response"].cancelled)
            self.assertTrue(state["exited"])
            self.assertIn(signal.SIGTERM, removed)
            self.assertIn("reason=SIGTERM", out.getvalue())

            # Stop-event already set when turn raises/cancels also exits EXIT_STOPPED (not 0).
            for err in (RuntimeError("interrupted"), asyncio.CancelledError()):
                stop_ev = asyncio.Event()
                stop_ev.set()
                sdk_s, _ = _make_fake_sdk(
                    response_factory=lambda e=err: _FakeChatResponse([], error=e)
                )
                with mock.patch("sys.stdout", new_callable=io.StringIO):
                    rc_s = await guest_runner.run_guest(
                        task_path=task_path,
                        state_dir=root / "state",
                        sdk=sdk_s,
                        stop_event=stop_ev,
                        watch_stdin=False,
                        install_signals=False,
                    )
                self.assertEqual(rc_s, guest_runner.EXIT_STOPPED)


@unittest.skipUnless(HAS_ANTIGRAVITY, "google-antigravity not installed")
class TestGuestRunnerRealSdkConfig(unittest.TestCase):
    def test_real_sdk_config_ignores_ambient_env_and_aligns_image_target(self) -> None:
        from google.antigravity import types as agy_types

        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(
                os.environ,
                {
                    "GOOGLE_CLOUD_PROJECT": "should-be-ignored",
                    "GOOGLE_CLOUD_LOCATION": "us-central1",
                    "GEMINI_API_KEY": "mantis-proxy-unused",
                    "GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:18080",
                },
                clear=False,
            ):
                cfg = guest_runner.build_agent_config(
                    _sample_task(reasoning_effort="xhigh"),
                    state_dir=td,
                )
            self.assertEqual(cfg.workspaces, [])
            self.assertEqual(cfg.app_data_dir, os.path.join(td, "agy", "app"))
            self.assertEqual(cfg.save_dir, os.path.join(td, "agy", "save"))
            self.assertFalse(cfg.capabilities.enable_subagents)
            self.assertFalse(cfg.capabilities.run_command_config.enable_sandbox)
            self.assertFalse(cfg.capabilities.run_command_config.enable_daemons)
            self.assertEqual(cfg.compaction_config.token_threshold, 200_000)
            self.assertEqual(
                tuple(t.value for t in cfg.capabilities.enabled_tools),
                _EXPECTED_SDK_TOOLS,
            )
            self.assertTrue(cfg.models)
            for tgt in cfg.models:
                self.assertEqual(tgt.endpoint.base_url, "http://127.0.0.1:18080")
                self.assertIsNone(tgt.endpoint.project)
                self.assertIsNone(tgt.endpoint.location)
                self.assertIsNone(tgt.endpoint.api_key)
                tgt.endpoint.validate_endpoint()
            text_targets = [
                tgt for tgt in cfg.models if agy_types.ModelType.TEXT in (tgt.types or ())
            ]
            self.assertEqual(len(text_targets), 1)
            self.assertEqual(
                text_targets[0].endpoint.options.thinking_level,
                agy_types.ThinkingLevel.EXTRA_HIGH,
            )
            self.assertEqual(cfg.policies[0].tool, "*")
            self.assertEqual(cfg.policies[0].decision.value, "DENY")
            self.assertEqual(
                tuple(p.tool for p in cfg.policies[1:]),
                _EXPECTED_SDK_TOOLS,
            )
            self.assertTrue(all(p.decision.value == "APPROVE" for p in cfg.policies[1:]))


if __name__ == "__main__":
    unittest.main()
