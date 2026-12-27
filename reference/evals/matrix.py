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

"""Drop-in full-pipeline evaluation matrix runner and deterministic comparator.

Runs ``main.py`` as an isolated subprocess across ``{target x repeat x arm}``
interleaved in time (repeats outermost, then targets, then arms, like
``evals/sweep.py``), driven by a YAML or JSON spec. Each cell writes its own
directory ``<out>/cells/<target>/<arm>/r<k>/`` holding:

* ``workflow.json`` -- compiled arm workflow (with per-stage and pinned overrides)
* ``knowledge.db`` -- pipeline findings and evidence
* ``spend.json`` -- token, call, and stage-walk snapshot from ``--spend-report``
* ``transcript.raw.jsonl`` -- structured event transcript from ``--transcript-out``
* ``stdout.log`` -- combined subprocess output
* ``cell.json`` -- cell outcome, spend, evidence, funnel, and optional GT score

Model and reasoning-effort settings are compiled into each arm's
``workflow.json`` rather than passed via ``--model`` or ``--reasoning-effort``.
Child processes set ``MANTIS_IGNORE_LOCAL_CONFIG=1`` and strip ``MANTIS_MODEL``,
``MODEL_ID``, and ``REASONING_EFFORT`` so ambient shell state or local overlays
cannot silently override per-stage mixes.

Usage::

    python3 -m evals.matrix run --spec matrix.yaml --out runs/m1 --dry-run
    python3 -m evals.matrix run --spec matrix.yaml --out runs/m1
    python3 -m evals.matrix compare runs/m1 --baseline baseline-arm
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import fnmatch
import hashlib
import json
import math
import os
import posixpath
import re
import shlex
import shutil
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import yaml

if __package__ in (None, ""):  # pragma: no cover - direct CLI invocation
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.budget import parse_token_budget  # noqa: E402
from core.llm_gateway import (  # noqa: E402
    safe_markdown_span,
    sanitize_egress_data,
    sanitize_egress_text,
)
from core.transcript import read_transcript  # noqa: E402
from evals import compare as eval_compare  # noqa: E402
from evals.evolve import adapter as evolve_adapter  # noqa: E402
from evals.matrix_harness import (  # noqa: E402
    _active_sandboxed_stage_ids,
    _apply_arm_harness_config,
    _is_sandboxed_meta,
    _parse_harness,
    _resolve_effective_wall_seconds,
    _slice_sandboxed_meta_nodes,
    _validate_sandboxed_arm_preconditions,
    _validate_sandboxed_arm_stages,
    get_ignored_pin_stages,
)
from evals.matrix_harness_state import (  # noqa: E402
    BUNDLE_IMPORT_NAME,
    EVIDENCE_ORIGIN_GUEST_POC,
    HARNESS_DIR_NAME,
    PENDING_MARKER_NAME,
    TERMINAL_UNGRADED_REASONS,
    _HARNESS_DIR_RE,
    _apply_loaded_terminal_override,
    _clear_stale_harness_outputs,
    _extract_replay_observed,
    _extract_spend_harness_fields,
    _harness_config_fairness_warnings,
    _harness_outcome_fairness_warnings,
    _read_bundle_import,
    _read_json_dict_strict,
    _recover_terminal_reason_from_dir,
    _spend_other_int,
    _summarize_arm_harness_metrics,
    has_pending_harness_attempt,
)
from evals.research_eval import (  # noqa: E402
    GROUND_TRUTH_BASENAME,
    ground_truth_version,
    load_research_ground_truth,
    score_research_findings,
)
from evals.research_targets import gen as research_targets  # noqa: E402

REFERENCE_ROOT = evolve_adapter.REFERENCE_ROOT
DEFAULT_WORKFLOW_PATH = REFERENCE_ROOT / "workflow.json"

# SDK seam: add new backend names here as optional node backends land.
DEFAULT_SDK = "adk"
SUPPORTED_SDKS: Tuple[str, ...] = ("adk", "antigravity")
# Backends that always start each stage fresh (no fork_from inheritance).
NON_FORKING_SDKS: frozenset[str] = frozenset({"antigravity"})

# Stages whose verdicts judge findings; differing across arms without ground
# truth creates self-grading risk.
JUDGE_STAGE_IDS: Tuple[str, ...] = ("reviewer", "critic", "reproducer")

# Ambient environment variables stripped from every child pipeline process so
# they cannot clobber compiled per-stage model or effort mixes.
STRIPPED_ENV_VARS: Tuple[str, ...] = (
    "MANTIS_MODEL",
    "MODEL_ID",
    "REASONING_EFFORT",
)

# Mantis reserves exit code 2 for a graceful pause at a budget ceiling
# (CLI usage errors exit 64; failures exit 1).
EXIT_BUDGET_PAUSE = 2

LINE_PROXIMITY_WINDOW = 20
FEW_TARGETS_THRESHOLD = 5

MANIFEST_NAME = "manifest.json"
CELL_RESULT_NAME = "cell.json"
COMPLETE_MARKER = ".complete"
ATTEMPTS_NAME = "attempts.json"
REPORT_JSON_NAME = "matrix_report.json"
REPORT_MD_NAME = "matrix_report.md"

VALID_REASONING_EFFORTS: Tuple[str, ...] = ("low", "medium", "high", "xhigh", "max")
VALID_SANDBOXES: Tuple[str, ...] = (
    "static-only",
    "static",
    "gvisor",
    "microsandbox",
    "gce",
    "remote",
)
VALID_SCAN_MODES: Tuple[str, ...] = (
    "whole",
    "file-by-file",
    "uncovered",
    "cross-functional",
    "changed",
    "auto",
)

_TOP_LEVEL_KEYS = frozenset({
    "target",
    "targets",
    "ground_truth",
    "base_workflow",
    "repeats",
    "max_attempts",
    "shared",
    "arms",
})
_TARGET_KEYS = frozenset({"path", "name", "ground_truth"})
_SHARED_KEYS = frozenset({
    "scan_mode",
    "token_budget",
    "max_llm_calls",
    "sandbox",
    "timeout_seconds",
    "max_input_tokens",
    "parallel",
    "extra_args",
    "pin_stages",
})
_ARM_KEYS = frozenset({
    "name",
    "default_model",
    "fast_model",
    "reasoning_effort",
    "fork",
    "sdk",
    "workflow",
    "extra_args",
    "stages",
    "harness",
})
_STAGE_KEYS = frozenset({"model", "reasoning_effort", "api_base", "timeout", "sdk"})

_FORBIDDEN_EXTRA_LONG_FLAGS = (
    "--model",
    "--stage-model",
    "--sdk",
    "--stage-sdk",
    "--harness-mode",
    "--harness-image",
    "--harness-verify",
    "--reasoning-effort",
    "--workflow",
    "--db",
    "--spend-report",
    "--transcript-out",
    "--help",
    "--dry-run",
    "--preflight-only",
    "--preflight",
    "--test",
)
_FORBIDDEN_EXTRA_SHORT_FLAGS = ("-m", "-w", "-d", "-h")
_FORBIDDEN_BUNDLED_SHORT_RE = re.compile(r"^-y+[mwdh]")

_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CWE_RE = re.compile(r"\bcwe[\s_-]*0*(\d+)\b", re.IGNORECASE)
_REPEAT_DIR_RE = re.compile(r"^r(\d+)$")
_NON_LLM_AGENT_IDS = frozenset({"structural_index"})
_MERGED_STATUS = "duplicate_merged"
_DISMISSED_SET = frozenset(evolve_adapter.DISMISSED_STATUSES)
_CONFIRMED_BUCKET = frozenset({"confirmed", "static_confirmed"})
_REPRODUCED_BUCKET = frozenset({"reproduced", "dynamic_confirmed"})

_CELL_STALE_FILES = (
    "knowledge.db",
    "knowledge.db-wal",
    "knowledge.db-shm",
    "knowledge.db-journal",
    "sessions.db",
    "sessions.db-wal",
    "sessions.db-shm",
    "sessions.db-journal",
    "spend.json",
    "transcript.raw.jsonl",
    "stdout.log",
    "command.txt",
    "workflow.local.json",
    CELL_RESULT_NAME,
    COMPLETE_MARKER,
)

RunnerFn = Callable[..., Dict[str, Any]]


# --- Spec dataclasses & parsing -------------------------------------------------------


@dataclass(frozen=True)
class StageOverride:
    model: Optional[str] = None
    reasoning_effort: Optional[str] = None
    api_base: Optional[str] = None
    timeout: Optional[float] = None
    sdk: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            k: v
            for k, v in (
                ("model", self.model),
                ("reasoning_effort", self.reasoning_effort),
                ("api_base", self.api_base),
                ("timeout", self.timeout),
                ("sdk", self.sdk),
            )
            if v is not None
        }


@dataclass(frozen=True)
class TargetSpec:
    path: Path
    name: str
    ground_truth: Optional[Path] = None


@dataclass(frozen=True)
class SharedSpec:
    scan_mode: str = "whole"
    token_budget: Optional[int] = None
    max_llm_calls: Optional[int] = None
    sandbox: Optional[str] = None
    timeout_seconds: float = float(evolve_adapter.DEFAULT_ROLLOUT_TIMEOUT_SECONDS)
    max_input_tokens: Optional[int] = None
    parallel: Optional[int] = None
    extra_args: Tuple[str, ...] = ()
    pin_stages: Dict[str, StageOverride] = field(default_factory=dict)


@dataclass(frozen=True)
class ArmSpec:
    name: str
    default_model: Optional[str] = None
    fast_model: Optional[str] = None
    reasoning_effort: Optional[str] = None
    fork: Optional[bool] = None
    sdk: Optional[str] = None
    workflow: Optional[Path] = None
    extra_args: Tuple[str, ...] = ()
    stages: Dict[str, StageOverride] = field(default_factory=dict)
    harness: Optional[Dict[str, Any]] = None


@dataclass(frozen=True)
class MatrixSpec:
    targets: Tuple[TargetSpec, ...]
    arms: Tuple[ArmSpec, ...]
    base_workflow: Path = DEFAULT_WORKFLOW_PATH
    repeats: int = 1
    max_attempts: int = 1
    shared: SharedSpec = field(default_factory=SharedSpec)


@dataclass(frozen=True)
class MatrixCell:
    target: str
    arm: str
    repeat: int

    @property
    def key(self) -> str:
        return f"{self.target}/{self.arm}/r{self.repeat}"


def _reject_unknown_keys(raw: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(str(k) for k in raw if k not in allowed)
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {unknown}; allowed: {sorted(allowed)}")


def _require_non_empty_str(val: Any, where: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"{where} must be a non-empty string, got {val!r}")
    return val.strip()


def _optional_non_empty_str(val: Any, where: str) -> Optional[str]:
    return None if val is None else _require_non_empty_str(val, where)


def _require_int(val: Any, where: str, *, min_value: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < min_value:
        raise ValueError(f"{where} must be an integer >= {min_value}, got {val!r}")
    return val


def _require_positive_number(val: Any, where: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"{where} must be a positive number, got {val!r}")
    num = float(val)
    if not math.isfinite(num) or num <= 0:
        raise ValueError(f"{where} must be a finite positive number, got {val!r}")
    return num


def validate_path_segment(name: Any, *, kind: str = "name") -> str:
    """Validates an arm or target name is safe as a single directory segment."""
    if not isinstance(name, str) or not name:
        raise ValueError(f"{kind} must be a non-empty string, got {name!r}")
    if (
        name in (".", "..")
        or ".." in name
        or "/" in name
        or "\\" in name
        or "\x00" in name
        or not _SAFE_SEGMENT_RE.fullmatch(name)
    ):
        raise ValueError(
            f"invalid {kind} {name!r}: must be a single safe path segment "
            "matching [A-Za-z0-9][A-Za-z0-9._-]{0,127} without '/', '\\', or '..'"
        )
    return name


def validate_sdk(sdk: Any, where: str = "sdk") -> Optional[str]:
    """Validates an optional SDK backend name against ``SUPPORTED_SDKS``."""
    if sdk is None:
        return None
    clean = _require_non_empty_str(sdk, where).lower()
    if clean not in SUPPORTED_SDKS:
        raise ValueError(
            f"{where}: unsupported sdk {clean!r}; supported: {', '.join(SUPPORTED_SDKS)}"
        )
    return clean


def _validate_effort(val: Any, where: str) -> Optional[str]:
    if val is None:
        return None
    clean = _require_non_empty_str(val, where).lower()
    if clean not in VALID_REASONING_EFFORTS:
        raise ValueError(
            f"{where}: invalid reasoning_effort {clean!r}; "
            f"expected one of {list(VALID_REASONING_EFFORTS)}"
        )
    return clean


def _parse_extra_args(val: Any, where: str) -> Tuple[str, ...]:
    if val is None:
        return ()
    if not isinstance(val, list):
        raise ValueError(f"{where} must be a list of strings, got {type(val).__name__}")
    out: List[str] = []
    for i, item in enumerate(val):
        if not isinstance(item, str):
            raise ValueError(f"{where}[{i}] must be a string, got {type(item).__name__}")
        opt_name = item.split("=", 1)[0]
        is_forbidden_long = (
            opt_name.startswith("--")
            and len(opt_name) > 2
            and any(flag.startswith(opt_name) for flag in _FORBIDDEN_EXTRA_LONG_FLAGS)
        )
        if (
            is_forbidden_long
            or any(item.startswith(flag) for flag in _FORBIDDEN_EXTRA_SHORT_FLAGS)
            or _FORBIDDEN_BUNDLED_SHORT_RE.match(item) is not None
        ):
            raise ValueError(
                f"{where}[{i}]: flag {item!r} is managed by evals.matrix "
                "(configure models/effort in the arm spec so per-stage mixes "
                "and cell outputs are not overridden)"
            )
        out.append(item)
    return tuple(out)


def _parse_stage_map(val: Any, where: str) -> Dict[str, StageOverride]:
    if val is None:
        return {}
    if not isinstance(val, Mapping):
        raise ValueError(f"{where} must be a mapping of node_id -> stage config")
    out: Dict[str, StageOverride] = {}
    for raw_nid, raw_cfg in val.items():
        nid = _require_non_empty_str(raw_nid, f"{where} node id")
        if not isinstance(raw_cfg, Mapping):
            raise ValueError(f"{where}.{nid} must be a mapping")
        _reject_unknown_keys(raw_cfg, _STAGE_KEYS, f"{where}.{nid}")
        timeout_raw = raw_cfg.get("timeout")
        out[nid] = StageOverride(
            model=_optional_non_empty_str(raw_cfg.get("model"), f"{where}.{nid}.model"),
            reasoning_effort=_validate_effort(
                raw_cfg.get("reasoning_effort"), f"{where}.{nid}.reasoning_effort"
            ),
            api_base=_optional_non_empty_str(raw_cfg.get("api_base"), f"{where}.{nid}.api_base"),
            timeout=(
                _require_positive_number(timeout_raw, f"{where}.{nid}.timeout")
                if timeout_raw is not None
                else None
            ),
            sdk=validate_sdk(raw_cfg.get("sdk"), f"{where}.{nid}.sdk"),
        )
    return out


def _resolve_spec_path(raw: str, base_dir: Path) -> Path:
    p = Path(raw).expanduser()
    return (p if p.is_absolute() else base_dir / p).resolve()


def _parse_token_field(val: Any, where: str, *, require_positive: bool = False) -> Optional[int]:
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float, str)):
        raise ValueError(f"{where} must be an integer or token string (e.g. '10M'), got {val!r}")
    if isinstance(val, float) and not math.isfinite(val):
        raise ValueError(f"{where} must be finite, got {val!r}")
    try:
        parsed = parse_token_budget(val)
    except ValueError as exc:
        raise ValueError(f"{where}: {exc}") from exc
    if require_positive and parsed <= 0:
        raise ValueError(f"{where} must be positive, got {val!r}")
    return parsed


def _parse_targets(raw: Mapping[str, Any], base_dir: Path) -> Tuple[TargetSpec, ...]:
    has_single = raw.get("target") is not None
    has_many = raw.get("targets") is not None
    if has_single and has_many:
        raise ValueError("spec must set either 'target' or 'targets', not both")
    if not has_single and not has_many:
        raise ValueError("spec must set either 'target' or 'targets'")
    top_gt = raw.get("ground_truth")
    if has_many and top_gt is not None:
        raise ValueError(
            "top-level 'ground_truth' is only allowed with a single 'target'; "
            "set 'ground_truth' on individual 'targets' entries instead"
        )

    if has_single:
        t_path = _resolve_spec_path(_require_non_empty_str(raw["target"], "target"), base_dir)
        t_name = validate_path_segment(t_path.name, kind="target name")
        gt_path = (
            _resolve_spec_path(_require_non_empty_str(top_gt, "ground_truth"), base_dir)
            if top_gt is not None
            else None
        )
        return (TargetSpec(path=t_path, name=t_name, ground_truth=gt_path),)

    raw_list = raw["targets"]
    if not isinstance(raw_list, list) or not raw_list:
        raise ValueError("'targets' must be a non-empty list")
    entries: List[TargetSpec] = []
    seen_names: set[str] = set()
    for i, item in enumerate(raw_list):
        where = f"targets[{i}]"
        if isinstance(item, str):
            t_path = _resolve_spec_path(_require_non_empty_str(item, where), base_dir)
            raw_name: Any = t_path.name
            gt_path = None
        elif isinstance(item, Mapping):
            _reject_unknown_keys(item, _TARGET_KEYS, where)
            if "path" not in item:
                raise ValueError(f"{where} is missing required key 'path'")
            t_path = _resolve_spec_path(
                _require_non_empty_str(item["path"], f"{where}.path"), base_dir
            )
            raw_name = item.get("name") if item.get("name") is not None else t_path.name
            gt_raw = item.get("ground_truth")
            gt_path = (
                _resolve_spec_path(
                    _require_non_empty_str(gt_raw, f"{where}.ground_truth"), base_dir
                )
                if gt_raw is not None
                else None
            )
        else:
            raise ValueError(f"{where} must be a path string or mapping")
        t_name = validate_path_segment(raw_name, kind=f"{where} name")
        if t_name in seen_names:
            raise ValueError(
                f"duplicate target name {t_name!r}; set distinct 'name' values in 'targets'"
            )
        seen_names.add(t_name)
        entries.append(TargetSpec(path=t_path, name=t_name, ground_truth=gt_path))
    return tuple(entries)


def parse_matrix_spec(raw: Any, *, base_dir: Optional[Path] = None) -> MatrixSpec:
    """Validates a decoded YAML/JSON matrix spec into a ``MatrixSpec``."""
    if not isinstance(raw, Mapping):
        raise ValueError("matrix spec must be a JSON/YAML mapping")
    _reject_unknown_keys(raw, _TOP_LEVEL_KEYS, "spec")
    root = Path(base_dir).resolve() if base_dir is not None else Path.cwd().resolve()

    targets = _parse_targets(raw, root)
    base_wf_raw = raw.get("base_workflow")
    base_workflow = (
        _resolve_spec_path(_require_non_empty_str(base_wf_raw, "base_workflow"), root)
        if base_wf_raw is not None
        else DEFAULT_WORKFLOW_PATH.resolve()
    )
    repeats = _require_int(raw.get("repeats", 1), "repeats", min_value=1)
    max_attempts = _require_int(raw.get("max_attempts", 1), "max_attempts", min_value=1)

    raw_shared = raw.get("shared")
    if raw_shared is None:
        raw_shared = {}
    if not isinstance(raw_shared, Mapping):
        raise ValueError("'shared' must be a mapping")
    _reject_unknown_keys(raw_shared, _SHARED_KEYS, "shared")

    scan_mode = _require_non_empty_str(raw_shared.get("scan_mode", "whole"), "shared.scan_mode")
    if scan_mode not in VALID_SCAN_MODES:
        raise ValueError(
            f"shared.scan_mode: invalid value {scan_mode!r}; expected one of {list(VALID_SCAN_MODES)}"
        )
    sandbox = _optional_non_empty_str(raw_shared.get("sandbox"), "shared.sandbox")
    if sandbox is not None and sandbox not in VALID_SANDBOXES:
        raise ValueError(
            f"shared.sandbox: invalid value {sandbox!r}; expected one of {list(VALID_SANDBOXES)}"
        )
    max_llm_raw = raw_shared.get("max_llm_calls")
    timeout_raw = raw_shared.get("timeout_seconds")
    parallel_raw = raw_shared.get("parallel")
    shared = SharedSpec(
        scan_mode=scan_mode,
        token_budget=_parse_token_field(raw_shared.get("token_budget"), "shared.token_budget"),
        max_llm_calls=(
            _require_int(max_llm_raw, "shared.max_llm_calls", min_value=0)
            if max_llm_raw is not None
            else None
        ),
        sandbox=sandbox,
        timeout_seconds=(
            _require_positive_number(timeout_raw, "shared.timeout_seconds")
            if timeout_raw is not None
            else float(evolve_adapter.DEFAULT_ROLLOUT_TIMEOUT_SECONDS)
        ),
        max_input_tokens=_parse_token_field(
            raw_shared.get("max_input_tokens"),
            "shared.max_input_tokens",
            require_positive=True,
        ),
        parallel=(
            _require_int(parallel_raw, "shared.parallel", min_value=1)
            if parallel_raw is not None
            else None
        ),
        extra_args=_parse_extra_args(raw_shared.get("extra_args"), "shared.extra_args"),
        pin_stages=_parse_stage_map(raw_shared.get("pin_stages"), "shared.pin_stages"),
    )

    raw_arms = raw.get("arms")
    if not isinstance(raw_arms, list) or not raw_arms:
        raise ValueError("'arms' must be a non-empty list")
    arms: List[ArmSpec] = []
    seen_arms: set[str] = set()
    for i, item in enumerate(raw_arms):
        where = f"arms[{i}]"
        if not isinstance(item, Mapping):
            raise ValueError(f"{where} must be a mapping")
        _reject_unknown_keys(item, _ARM_KEYS, where)
        if "name" not in item:
            raise ValueError(f"{where} is missing required key 'name'")
        name = validate_path_segment(item["name"], kind=f"{where}.name")
        if name in seen_arms:
            raise ValueError(f"duplicate arm name {name!r}")
        seen_arms.add(name)
        fork_raw = item.get("fork")
        if fork_raw is not None and not isinstance(fork_raw, bool):
            raise ValueError(f"{where}.fork must be a boolean, got {fork_raw!r}")
        wf_raw = item.get("workflow")
        arms.append(
            ArmSpec(
                name=name,
                default_model=_optional_non_empty_str(
                    item.get("default_model"), f"{where}.default_model"
                ),
                fast_model=_optional_non_empty_str(item.get("fast_model"), f"{where}.fast_model"),
                reasoning_effort=_validate_effort(
                    item.get("reasoning_effort"), f"{where}.reasoning_effort"
                ),
                fork=fork_raw,
                sdk=validate_sdk(item.get("sdk"), f"{where}.sdk"),
                workflow=(
                    _resolve_spec_path(_require_non_empty_str(wf_raw, f"{where}.workflow"), root)
                    if wf_raw is not None
                    else None
                ),
                extra_args=_parse_extra_args(item.get("extra_args"), f"{where}.extra_args"),
                stages=_parse_stage_map(item.get("stages"), f"{where}.stages"),
                harness=_parse_harness(item.get("harness"), f"{where}.harness"),
            )
        )

    return MatrixSpec(
        targets=targets,
        arms=tuple(arms),
        base_workflow=base_workflow,
        repeats=repeats,
        max_attempts=max_attempts,
        shared=shared,
    )


def load_matrix_spec(path: Path | str) -> MatrixSpec:
    """Loads and validates a YAML (``.yaml``/``.yml``) or JSON (``.json``) spec."""
    spec_path = Path(path).expanduser().resolve()
    if not spec_path.is_file():
        raise ValueError(f"matrix spec not found: {spec_path}")
    suffix = spec_path.suffix.lower()
    text = spec_path.read_text(encoding="utf-8")
    if suffix == ".json":
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON in {spec_path}: {exc}") from exc
    elif suffix in (".yaml", ".yml"):
        try:
            raw = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise ValueError(f"invalid YAML in {spec_path}: {exc}") from exc
    else:
        raise ValueError(
            f"unsupported matrix spec extension {suffix!r} for {spec_path}; "
            "expected .yaml, .yml, or .json"
        )
    return parse_matrix_spec(raw, base_dir=spec_path.parent)


# --- Environment & workflow compilation -----------------------------------------------


def build_child_env(base_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Builds the isolated subprocess environment for one matrix cell."""
    env = dict(os.environ if base_env is None else base_env)
    for key in STRIPPED_ENV_VARS:
        env.pop(key, None)
    env["MANTIS_IGNORE_LOCAL_CONFIG"] = "1"
    env.setdefault("VERTEXAI_LOCATION", "global")
    env.setdefault("PYTHONUNBUFFERED", "1")
    return env


@contextlib.contextmanager
def _without_ambient_model_env() -> Iterator[None]:
    """Temporarily matches child model/effort env while validating workflows."""
    saved: Dict[str, Optional[str]] = {
        k: os.environ.get(k) for k in (*STRIPPED_ENV_VARS, "MANTIS_IGNORE_LOCAL_CONFIG")
    }
    try:
        for k in STRIPPED_ENV_VARS:
            os.environ.pop(k, None)
        os.environ["MANTIS_IGNORE_LOCAL_CONFIG"] = "1"
        yield
    finally:
        for k, prev in saved.items():
            if prev is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = prev


def _apply_stage_override(
    node: Dict[str, Any],
    override: StageOverride,
    *,
    config_sdk: str,
    where: str,
) -> None:
    sdk = validate_sdk(override.sdk, f"{where}.sdk")
    if override.model is not None:
        node["model"] = _require_non_empty_str(override.model, f"{where}.model")
    if override.reasoning_effort is not None:
        node["reasoning_effort"] = _validate_effort(
            override.reasoning_effort, f"{where}.reasoning_effort"
        )
    if override.api_base is not None:
        node["api_base"] = _require_non_empty_str(override.api_base, f"{where}.api_base")
    if override.timeout is not None:
        node["timeout"] = _require_positive_number(override.timeout, f"{where}.timeout")
    if sdk is not None:
        # Omit "sdk" when it is "adk" on an "adk" workflow so compiled
        # workflows stay valid against strict AgentNode schemas.
        if sdk != DEFAULT_SDK or config_sdk != DEFAULT_SDK:
            node["sdk"] = sdk
        else:
            node.pop("sdk", None)


def compile_arm_workflow(
    arm: ArmSpec,
    shared: SharedSpec,
    base_workflow_path: Path | str = DEFAULT_WORKFLOW_PATH,
) -> Dict[str, Any]:
    """Compiles an arm's standalone ``workflow.json`` dict (no local overlay).

    On sandboxed arms, ``arm.stages`` may only target active host-tail LLM
    stages (none when ``verify == 'replay'``). ``shared.pin_stages`` keys are
    still validated against the arm's base workflow to catch typos, and any
    inactive pinned stages (such as ``reproducer``) are skipped rather than
    applied.
    """
    from core.graph_loader import (
        merge_config_dicts,
        validate_stage_overrides,
        validate_stage_sdk_overrides,
    )

    validate_path_segment(arm.name, kind="arm name")
    arm_sdk = validate_sdk(arm.sdk, f"arm '{arm.name}'.sdk")

    wf_path = Path(arm.workflow or base_workflow_path).expanduser().resolve()
    if not wf_path.is_file():
        raise ValueError(f"arm '{arm.name}': workflow file not found: {wf_path}")
    try:
        raw = json.loads(wf_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"arm '{arm.name}': invalid JSON in {wf_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"arm '{arm.name}': workflow at {wf_path} must be a JSON object")

    compiled = copy.deepcopy(raw)
    cfg = compiled.get("config")
    if cfg is None:
        cfg = {}
        compiled["config"] = cfg
    if not isinstance(cfg, dict):
        raise ValueError(f"arm '{arm.name}': workflow 'config' must be a JSON object")
    _apply_arm_harness_config(cfg, arm.harness, arm_name=arm.name)
    nodes = compiled.get("nodes")
    if not isinstance(nodes, list):
        raise ValueError(f"arm '{arm.name}': workflow 'nodes' must be a list")

    if shared.sandbox is not None:
        base_sb = cfg.get("sandbox") if isinstance(cfg.get("sandbox"), dict) else {}
        base_sb_type = base_sb.get("type", "static-only")
        merged_sb = merge_config_dicts(
            {"sandbox": base_sb}, {"sandbox": {"type": shared.sandbox}}
        )["sandbox"]
        profiles = cfg.get("sandbox_profiles")
        if (
            shared.sandbox != base_sb_type
            and isinstance(profiles, dict)
            and isinstance(profiles.get(shared.sandbox), dict)
        ):
            merged_sb = merge_config_dicts(
                {"sandbox": merged_sb},
                {"sandbox": {"type": shared.sandbox, **profiles[shared.sandbox]}},
            )["sandbox"]
        cfg["sandbox"] = merged_sb

    if arm.default_model is not None:
        cfg["default_model"] = arm.default_model
    if arm.fast_model is not None:
        cfg["fast_model"] = arm.fast_model
    if arm.reasoning_effort is not None:
        cfg["reasoning_effort"] = arm.reasoning_effort
        # Shipped workflow.json sets reasoning_effort on individual nodes;
        # apply the arm-level effort to every LLM agent node before per-stage
        # and pinned overrides so base node defaults do not shadow it.
        for node in nodes:
            if (
                isinstance(node, dict)
                and node.get("type") == "agent"
                and node.get("id") not in _NON_LLM_AGENT_IDS
            ):
                node["reasoning_effort"] = arm.reasoning_effort
    if arm.fork is not None:
        cfg["enable_fork"] = bool(arm.fork)
    if arm_sdk is not None and arm_sdk != DEFAULT_SDK:
        cfg["sdk"] = arm_sdk
    elif arm_sdk == DEFAULT_SDK:
        cfg.pop("sdk", None)
    config_sdk = str(cfg.get("sdk") or DEFAULT_SDK)
    active_stages = _active_sandboxed_stage_ids(cfg)
    if active_stages is not None and config_sdk != DEFAULT_SDK:
        raise ValueError(
            f"arm '{arm.name}': sandboxed harness mode requires sdk='adk' for host stages "
            f"(got {config_sdk!r})"
        )

    if arm.stages:
        if active_stages is not None:
            _validate_sandboxed_arm_stages(arm.name, arm.stages, active_stages)
        validate_stage_overrides(
            {nid: "set" for nid in arm.stages},
            nodes,
            label=f"arm '{arm.name}'.stages",
            value_name="stage",
        )
        arm_stage_sdks = {
            nid: validate_sdk(ov.sdk, f"arm '{arm.name}'.stages.{nid}.sdk") or ""
            for nid, ov in arm.stages.items()
            if ov.sdk is not None
        }
        if arm_stage_sdks:
            validate_stage_sdk_overrides(
                arm_stage_sdks,
                nodes,
                label=f"arm '{arm.name}'.stages",
            )
            if active_stages is not None:
                for nid, n_sdk in sorted(arm_stage_sdks.items()):
                    if n_sdk != DEFAULT_SDK:
                        raise ValueError(
                            f"arm '{arm.name}'.stages.{nid}: sandboxed harness mode requires "
                            f"sdk='adk' on kept tail nodes (got {n_sdk!r})"
                        )
    effective_pin_stages: Dict[str, StageOverride] = dict(shared.pin_stages)
    if shared.pin_stages:
        validate_stage_overrides(
            {nid: "set" for nid in shared.pin_stages},
            nodes,
            label=f"shared.pin_stages (arm '{arm.name}')",
            value_name="stage",
        )
        pinned_stage_sdks = {
            nid: validate_sdk(ov.sdk, f"shared.pin_stages.{nid}.sdk") or ""
            for nid, ov in shared.pin_stages.items()
            if ov.sdk is not None
        }
        if pinned_stage_sdks:
            validate_stage_sdk_overrides(
                pinned_stage_sdks,
                nodes,
                label=f"shared.pin_stages (arm '{arm.name}')",
            )
        if active_stages is not None:
            effective_pin_stages = {
                nid: ov for nid, ov in shared.pin_stages.items() if nid in active_stages
            }
            for nid, n_sdk in sorted(pinned_stage_sdks.items()):
                if nid in active_stages and n_sdk != DEFAULT_SDK:
                    raise ValueError(
                        f"shared.pin_stages.{nid} (arm '{arm.name}'): sandboxed harness mode "
                        f"requires sdk='adk' on kept tail nodes (got {n_sdk!r})"
                    )

    nodes_by_id = {
        str(n["id"]): n
        for n in nodes
        if isinstance(n, dict) and isinstance(n.get("id"), str)
    }
    for nid, ov in arm.stages.items():
        _apply_stage_override(
            nodes_by_id[nid], ov, config_sdk=config_sdk, where=f"arm '{arm.name}'.stages.{nid}"
        )
    # Pinned stages apply last on every arm to prevent self-grading drift.
    for nid, ov in effective_pin_stages.items():
        _apply_stage_override(
            nodes_by_id[nid], ov, config_sdk=config_sdk, where=f"shared.pin_stages.{nid}"
        )
    return compiled


def validate_compiled_workflow(
    workflow: Mapping[str, Any],
    *,
    arm_name: str = "",
) -> Dict[str, Any]:
    """Validates a compiled workflow with ``load_workflow_from_json`` (no local overlay)."""
    from core.graph_loader import load_workflow_from_json

    with tempfile.TemporaryDirectory(prefix="mantis-matrix-validate-") as tmp:
        wf_path = Path(tmp) / "workflow.json"
        wf_path.write_text(json.dumps(workflow, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        try:
            with _without_ambient_model_env():
                _, cfg = load_workflow_from_json(str(wf_path), load_local=False)
        except Exception as exc:
            prefix = f"arm '{arm_name}': " if arm_name else ""
            raise ValueError(
                f"{prefix}compiled workflow failed validation: {type(exc).__name__}: {exc}"
            ) from exc
    return cfg


def _workflow_sha256(workflow: Mapping[str, Any]) -> str:
    payload = json.dumps(workflow, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def extract_arm_meta(
    workflow: Mapping[str, Any],
    *,
    harness_fingerprint: str = "",
    extra_args: Sequence[str] = (),
    ignored_pin_stages: Sequence[str] = (),
) -> Dict[str, Any]:
    """Extracts effective fork, SDK, harness, and judge-stage metadata from a compiled workflow."""
    from core.config import DEFAULT_MODEL, resolve_model_id
    from core.graph_loader import _FAST_TIER_NODE_IDS, _resolve_fast_tier_default

    cfg = workflow.get("config") if isinstance(workflow.get("config"), Mapping) else {}
    nodes: List[Any] = workflow.get("nodes") if isinstance(workflow.get("nodes"), list) else []
    harness_meta, nodes = _slice_sandboxed_meta_nodes(workflow, cfg, nodes)
    default_model = str(cfg.get("default_model") or DEFAULT_MODEL)
    fast_model = cfg.get("fast_model")
    default_api_base = str(cfg.get("api_base") or "")
    default_effort = str(cfg.get("reasoning_effort") or "").strip().lower()
    default_sdk = str(cfg.get("sdk") or DEFAULT_SDK).strip().lower()
    enable_fork = bool(cfg.get("enable_fork", True)) and "--no-fork" not in extra_args

    agent_nodes: List[Mapping[str, Any]] = [
        n
        for n in nodes
        if isinstance(n, Mapping)
        and n.get("type") == "agent"
        and isinstance(n.get("id"), str)
        and n.get("id") not in _NON_LLM_AGENT_IDS
    ]
    resolved_models: Dict[str, str] = {}
    stage_sdks: Dict[str, str] = {}
    fork_edges: Dict[str, str] = {}
    pg_nodes: Dict[str, List[Mapping[str, Any]]] = {}
    with _without_ambient_model_env():
        for n in agent_nodes:
            nid = str(n["id"])
            n_model = n.get("model")
            n_api = n.get("api_base") or cfg.get("api_base")
            n_default = (
                _resolve_fast_tier_default(default_model, fast_model, None, n_api)
                if (not n_model and nid in _FAST_TIER_NODE_IDS)
                else default_model
            )
            resolved_models[nid] = resolve_model_id(n_model, n_default, None)
            if nid == "calibrator" or "mantis-calibrate" in str(n.get("skill") or ""):
                stage_sdks[nid] = DEFAULT_SDK
            else:
                stage_sdks[nid] = str(n.get("sdk") or default_sdk).strip().lower()
                fork_parent = str(n.get("fork_from") or "").strip()
                if fork_parent:
                    fork_edges[nid] = fork_parent
            pg = "" if n.get("system_prompt") else str(n.get("prefix_group") or "").strip()
            if pg:
                pg_nodes.setdefault(pg, []).append(n)

    pg_roots: Dict[str, Tuple[str, str]] = {}
    for pg, members in pg_nodes.items():
        member_ids = {str(m["id"]) for m in members}
        root = next(
            (m for m in members if not m.get("fork_from") or m.get("fork_from") not in member_ids),
            members[0],
        )
        root_effort = str(root.get("reasoning_effort") or default_effort).strip().lower()
        pg_roots[pg] = (str(root["id"]), root_effort)

    judge_stages: Dict[str, Dict[str, str]] = {}
    for n in agent_nodes:
        nid = str(n["id"])
        if nid not in JUDGE_STAGE_IDS:
            continue
        effort = str(n.get("reasoning_effort") or default_effort).strip().lower()
        pg = "" if n.get("system_prompt") else str(n.get("prefix_group") or "").strip()
        if pg and pg in pg_roots:
            root_id, root_effort = pg_roots[pg]
            if (
                resolved_models.get(nid) == resolved_models.get(root_id)
                and stage_sdks.get(nid) == stage_sdks.get(root_id)
            ):
                effort = root_effort
        judge_stages[nid] = {
            "model": resolved_models[nid],
            "reasoning_effort": effort,
            "api_base": str(n.get("api_base") or default_api_base),
            "sdk": stage_sdks[nid],
        }

    meta: Dict[str, Any] = {
        "enable_fork": enable_fork,
        "sdk": default_sdk,
        "stage_sdks": dict(sorted(stage_sdks.items())),
        "fork_edges": dict(sorted(fork_edges.items())),
        "judge_stages": judge_stages,
        "harness_fingerprint": harness_fingerprint,
    }
    if harness_meta is not None:
        meta["harness"] = harness_meta
        try:
            eff_wall = _resolve_effective_wall_seconds(workflow, extra_args, where="arm")
        except ValueError:
            eff_wall = None
        if eff_wall is not None and math.isfinite(eff_wall):
            meta["max_wall_clock_seconds"] = eff_wall
    if ignored_pin_stages:
        meta["ignored_pin_stages"] = [str(s) for s in ignored_pin_stages]
    return meta


def build_cell_settings(
    spec: MatrixSpec,
    arm: ArmSpec,
    *,
    python: str = sys.executable,
) -> evolve_adapter.RunSettings:
    """Builds ``RunSettings`` for one cell without ``--model`` or ``--reasoning-effort``."""
    extra: List[str] = []
    # adapter.build_command skips falsy 0, so forward explicit 0 (unlimited).
    if spec.shared.token_budget == 0:
        extra += ["--token-budget", "0"]
    if spec.shared.max_llm_calls == 0:
        extra += ["--max-llm-calls", "0"]
    if spec.shared.sandbox is not None:
        extra += ["--sandbox", spec.shared.sandbox]
    if spec.shared.max_input_tokens is not None:
        extra += ["--max-input-tokens", str(spec.shared.max_input_tokens)]
    if spec.shared.parallel is not None:
        extra += ["--parallel", str(spec.shared.parallel)]
    extra.extend(_parse_extra_args(list(spec.shared.extra_args), "shared.extra_args"))
    extra.extend(_parse_extra_args(list(arm.extra_args), f"arm '{arm.name}'.extra_args"))
    return evolve_adapter.RunSettings(
        model="",
        effort="",
        token_budget=spec.shared.token_budget if spec.shared.token_budget else None,
        max_llm_calls=spec.shared.max_llm_calls if spec.shared.max_llm_calls else None,
        scan_mode=spec.shared.scan_mode,
        timeout_seconds=spec.shared.timeout_seconds,  # type: ignore[arg-type]
        extra_args=extra,
        python=python,
    )


# --- Answer-key & holdout guards ------------------------------------------------------


def _matches_answer_key_glob(name: str) -> bool:
    return any(fnmatch.fnmatch(name, pat) for pat in evolve_adapter.ANSWER_KEY_GLOBS)


def find_answer_keys(target: Path, *, ground_truth: Optional[Path] = None) -> List[Path]:
    """Lists answer-key files/symlinks inside ``target`` (never follows dir symlinks)."""
    if not target.is_dir():
        return []
    gt_resolved = ground_truth.resolve() if ground_truth is not None else None
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        base = Path(dirpath)
        for name in list(dirnames):
            entry = base / name
            if not entry.is_symlink():
                continue
            if _matches_answer_key_glob(name):
                found.append(entry)
                continue
            if gt_resolved is not None:
                try:
                    resolved = entry.resolve()
                except OSError:
                    continue
                if resolved == gt_resolved or gt_resolved.is_relative_to(resolved):
                    found.append(entry)
        for name in filenames:
            entry = base / name
            if _matches_answer_key_glob(name):
                found.append(entry)
                continue
            if gt_resolved is not None or entry.is_symlink():
                try:
                    resolved = entry.resolve()
                except OSError:
                    continue
                if gt_resolved is not None and resolved == gt_resolved:
                    found.append(entry)
                elif entry.is_symlink() and _matches_answer_key_glob(resolved.name):
                    found.append(entry)
    return sorted(set(found))


def _is_holdout_ground_truth(path: Path) -> bool:
    """True when a ground-truth JSON file identifies a holdout seed or split."""
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(raw, dict):
        return False
    if str(raw.get("split") or "").strip().lower() == "holdout":
        return True
    gen_meta = raw.get("generator")
    if isinstance(gen_meta, dict):
        if str(gen_meta.get("split") or "").strip().lower() == "holdout":
            return True
        seed = gen_meta.get("seed")
        if isinstance(seed, int) and not isinstance(seed, bool):
            return research_targets.seed_split(seed) == "holdout"
    return False


def prepare_target_dir(
    target: TargetSpec,
    out_dir: Path,
    *,
    dry_run: bool = False,
    log: Callable[[str], None] = print,
) -> Path:
    """Returns a target path free of answer-key files, copying when needed."""
    src = target.path
    if not src.exists():
        raise ValueError(f"target '{target.name}': path does not exist: {src}")
    gt_resolved = target.ground_truth.resolve() if target.ground_truth is not None else None
    out_resolved = out_dir.resolve()
    src_resolved = src.resolve()
    if out_resolved == src_resolved or out_resolved.is_relative_to(src_resolved):
        raise ValueError(
            f"--out ({out_resolved}) must not equal or live inside target '{target.name}' ({src_resolved})"
        )

    if src.is_file():
        if (
            _matches_answer_key_glob(src.name)
            or _matches_answer_key_glob(src_resolved.name)
            or (gt_resolved is not None and src_resolved == gt_resolved)
        ):
            raise ValueError(f"target '{target.name}': refusing to scan answer-key file {src}")
        # main.py sets jail_dir to target_path.parent for a single-file target.
        # Stage the file alone in its own directory so sibling answer keys and
        # prior arms' --out directories cannot enter the jail (without walking
        # a potentially broad parent directory such as /tmp).
        safe_name = validate_path_segment(target.name, kind="target name")
        targets_root = out_resolved / "targets"
        staged_file = targets_root / safe_name / src.name
        if not staged_file.resolve().is_relative_to(targets_root.resolve()):
            raise ValueError(f"target '{target.name}': staged path escapes {targets_root}")
        if dry_run:
            log(f"[matrix] {target.name}: will scan isolated single-file copy at {staged_file}")
            return staged_file
        if not staged_file.exists():
            staged_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_file = staged_file.parent / f".{src.name}.{os.getpid()}.tmp"
            try:
                shutil.copy2(src, tmp_file)
                os.replace(tmp_file, staged_file)
            except BaseException:
                tmp_file.unlink(missing_ok=True)
                raise
        leaked = find_answer_keys(staged_file.parent, ground_truth=target.ground_truth)
        if leaked:
            raise RuntimeError(
                f"answer key leaked into staged copy of target '{target.name}': {leaked[0]}"
            )
        log(f"[matrix] {target.name}: scanning isolated single-file copy at {staged_file}")
        return staged_file
    if not src.is_dir():
        raise ValueError(f"target '{target.name}': {src} is neither a file nor a directory")

    keys = find_answer_keys(src, ground_truth=target.ground_truth)
    if not keys:
        return src

    safe_name = validate_path_segment(target.name, kind="target name")
    targets_root = out_resolved / "targets"
    jail = targets_root / safe_name / (src.name or "app")
    if not jail.resolve().is_relative_to(targets_root.resolve()):
        raise ValueError(f"target '{target.name}': staged path escapes {targets_root}")

    excluded_rels = {k.relative_to(src).as_posix() for k in keys}
    shown = ", ".join(sorted(excluded_rels)[:8])
    if len(excluded_rels) > 8:
        shown += f" (+{len(excluded_rels) - 8} more)"
    if dry_run:
        log(f"[matrix] {target.name}: will scan copy without answer key(s): {shown}")
        return jail

    if not jail.exists():
        jail.parent.mkdir(parents=True, exist_ok=True)
        tmp_jail = jail.parent / f".{jail.name}.{os.getpid()}.tmp"
        if tmp_jail.exists():
            shutil.rmtree(tmp_jail)

        def _ignore(cur_dir: str, names: List[str]) -> set[str]:
            cur_path = Path(cur_dir)
            ignored: set[str] = set()
            for name in names:
                if name == "__pycache__" or name.endswith(".pyc") or _matches_answer_key_glob(name):
                    ignored.add(name)
                elif (cur_path / name).relative_to(src).as_posix() in excluded_rels:
                    ignored.add(name)
            return ignored

        try:
            shutil.copytree(src, tmp_jail, symlinks=True, ignore=_ignore)
            os.replace(tmp_jail, jail)
        except BaseException:
            shutil.rmtree(tmp_jail, ignore_errors=True)
            raise

    leaked = find_answer_keys(jail, ground_truth=target.ground_truth)
    leaked_rels = [rel for rel in excluded_rels if (jail / rel).exists() or (jail / rel).is_symlink()]
    if leaked or leaked_rels:
        offender = leaked[0] if leaked else (jail / leaked_rels[0])
        raise RuntimeError(
            f"answer key leaked into staged copy of target '{target.name}': {offender}"
        )
    log(f"[matrix] {target.name}: scanning copy without answer key(s): {shown}")
    return jail


# --- Cell layout, manifest lock & I/O -------------------------------------------------


def cell_order(targets: Sequence[str], arms: Sequence[str], repeats: int) -> List[MatrixCell]:
    """Interleaved order: all arms for one (target, repeat), repeats outermost."""
    return [
        MatrixCell(target=target, arm=arm, repeat=r)
        for r in range(repeats)
        for target in targets
        for arm in arms
    ]


def cell_dir(out_dir: Path, cell: MatrixCell) -> Path:
    t_name = validate_path_segment(cell.target, kind="target name")
    a_name = validate_path_segment(cell.arm, kind="arm name")
    if isinstance(cell.repeat, bool) or not isinstance(cell.repeat, int) or cell.repeat < 0:
        raise ValueError(f"invalid repeat index: {cell.repeat!r}")
    cells_root = Path(out_dir).resolve() / "cells"
    dest = cells_root / t_name / a_name / f"r{cell.repeat}"
    if not dest.resolve().is_relative_to(cells_root):
        raise ValueError(f"cell directory escapes {cells_root}: {dest}")
    return dest


def _read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_text_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _write_json_atomic(path: Path, payload: Any) -> None:
    _write_text_atomic(path, json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n")


def build_spec_identity(
    spec: MatrixSpec,
    compiled_workflows: Mapping[str, Mapping[str, Any]],
    arms_meta: Mapping[str, Mapping[str, Any]],
    gt_versions: Mapping[str, Optional[str]],
) -> Dict[str, Any]:
    """Fields two matrix runs must share to live in the same ``--out`` directory."""
    return {
        "targets": sorted(
            [
                {
                    "name": t.name,
                    "path": str(t.path),
                    "ground_truth": str(t.ground_truth) if t.ground_truth else None,
                    "ground_truth_version": gt_versions.get(t.name),
                }
                for t in spec.targets
            ],
            key=lambda item: item["name"],
        ),
        "repeats": spec.repeats,
        "shared": {
            "scan_mode": spec.shared.scan_mode,
            "token_budget": spec.shared.token_budget,
            "max_llm_calls": spec.shared.max_llm_calls,
            "sandbox": spec.shared.sandbox,
            "timeout_seconds": spec.shared.timeout_seconds,
            "max_input_tokens": spec.shared.max_input_tokens,
            "extra_args": list(spec.shared.extra_args),
            "pin_stages": {k: v.to_dict() for k, v in sorted(spec.shared.pin_stages.items())},
        },
        "arms": {
            arm.name: {
                "workflow_sha256": _workflow_sha256(compiled_workflows[arm.name]),
                "extra_args": list(arm.extra_args),
                "enable_fork": bool(arms_meta[arm.name].get("enable_fork", True)),
                "sdk": str(arms_meta[arm.name].get("sdk") or DEFAULT_SDK),
                **(
                    {"harness": copy.deepcopy(dict(arms_meta[arm.name]["harness"]))}
                    if _is_sandboxed_meta(arms_meta[arm.name])
                    else {}
                ),
            }
            for arm in sorted(spec.arms, key=lambda a: a.name)
        },
    }


def _verify_existing_manifest(path: Path, identity: Dict[str, Any]) -> Dict[str, Any]:
    existing = _read_json(path, None)
    if not isinstance(existing, dict) or not isinstance(existing.get("identity"), dict):
        raise RuntimeError(
            f"{path} exists but is unreadable or malformed; refusing to overwrite. "
            "Use a new --out directory."
        )
    existing_id = existing["identity"]
    if existing_id != identity:
        keys = sorted(set(existing_id) | set(identity))
        diff = {
            k: (existing_id.get(k), identity.get(k))
            for k in keys
            if existing_id.get(k) != identity.get(k)
        }
        raise RuntimeError(
            f"{path} belongs to a different matrix spec; refusing to mix measurements. "
            f"Differences (existing, requested): {diff}. Use a new --out directory."
        )
    return existing


def check_or_write_manifest(
    out_dir: Path,
    identity: Dict[str, Any],
    extra: Dict[str, Any],
) -> Dict[str, Any]:
    """Writes ``manifest.json`` on first run; refuses incompatible specs on resume."""
    path = Path(out_dir) / MANIFEST_NAME
    if path.exists():
        return _verify_existing_manifest(path, identity)
    manifest = {"identity": identity, "created_at": time.time(), **extra}
    _write_json_atomic(path, manifest)
    return manifest


def _is_graded_complete(d: Path) -> bool:
    if not (d / COMPLETE_MARKER).is_file():
        return False
    res = _read_json(d / CELL_RESULT_NAME, None)
    return isinstance(res, dict) and res.get("graded") is True


def _attempt_count(d: Path) -> int:
    data, _ = _read_json_dict_strict(d / ATTEMPTS_NAME)
    if isinstance(data, dict):
        raw = data.get("attempts")
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            return raw
    return 0


def _is_terminal_attempt(d: Path) -> bool:
    data, _ = _read_json_dict_strict(d / ATTEMPTS_NAME)
    return isinstance(data, dict) and data.get("terminal") is True


def _recover_terminal_reason(
    run_dir: Path,
    *,
    has_pending: Optional[bool] = None,
) -> Optional[str]:
    """Recovers a durable terminal reason for ``run_dir`` (or ``None``)."""
    d = Path(run_dir)
    pending = has_pending_harness_attempt(d) if has_pending is None else bool(has_pending)
    return _recover_terminal_reason_from_dir(
        d,
        has_pending=pending,
        attempts_name=ATTEMPTS_NAME,
        parse_spend_summary=_parse_spend_summary,
    )


def _is_terminal_persisted(d: Path, expected_reason: Optional[str] = None) -> bool:
    attempts_data, _ = _read_json_dict_strict(d / ATTEMPTS_NAME)
    if not isinstance(attempts_data, dict) or attempts_data.get("terminal") is not True:
        return False
    if expected_reason is not None and attempts_data.get("last_reason") != expected_reason:
        return False
    marker = _read_json(d / COMPLETE_MARKER, None)
    if not isinstance(marker, dict) or marker.get("exhausted") is not True:
        return False
    res = _read_json(d / CELL_RESULT_NAME, None)
    reason = res.get("reason") if isinstance(res, dict) else None
    if not (
        isinstance(res, dict)
        and res.get("graded") is False
        and res.get("exhausted") is True
        and isinstance(reason, str)
        and reason in TERMINAL_UNGRADED_REASONS
    ):
        return False
    return expected_reason is None or reason == expected_reason


def _clear_stale_cell_outputs(d: Path) -> None:
    if has_pending_harness_attempt(d):
        raise RuntimeError(
            f"refusing to clear cell outputs at {d}: pending harness attempt marker present"
        )
    terminal_reason = _recover_terminal_reason(d, has_pending=False)
    if terminal_reason is not None:
        raise RuntimeError(
            f"refusing to clear cell outputs at {d}: terminal outcome {terminal_reason!r} present"
        )
    for name in _CELL_STALE_FILES:
        p = d / name
        if p.exists() or p.is_symlink():
            p.unlink()
    _clear_stale_harness_outputs(d)


# --- Reading cell artifacts -----------------------------------------------------------


def _nonneg_int(val: Any) -> Optional[int]:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val >= 0:
        return int(val)
    return None


def _finite_float(val: Any, *, nonneg: bool = False) -> Optional[float]:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
        f = float(val)
        return None if (nonneg and f < 0) else f
    return None


def read_spend_summary(path: Path) -> Optional[Dict[str, Any]]:
    """Reads ``spend.json`` written by ``main.write_spend_report`` (or ``None``)."""
    data, _ = _read_json_dict_strict(path)
    return _parse_spend_summary(data)


def _parse_spend_summary(data: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(data, dict):
        return None

    billed = _nonneg_int(data.get("billed_tokens"))
    if billed is None:
        billed = _nonneg_int(data.get("tokens")) or 0
    fresh = _nonneg_int(data.get("fresh_tokens"))
    cached = _nonneg_int(data.get("cached_tokens")) or 0
    prompt = _nonneg_int(data.get("prompt_tokens"))
    output = _nonneg_int(data.get("output_tokens"))
    reasoning = _nonneg_int(data.get("reasoning_tokens")) or 0

    total = _nonneg_int(data.get("total_tokens"))
    if total is None:
        if fresh is not None:
            total = fresh + cached
        elif prompt is not None or output is not None:
            total = (prompt or 0) + (output or 0)
        else:
            total = billed

    nodes: List[str] = []
    seen_nodes: set[str] = set()

    def _add_nodes(seq: Any) -> None:
        if isinstance(seq, list):
            for n in seq:
                if isinstance(n, str) and n and n not in seen_nodes:
                    seen_nodes.add(n)
                    nodes.append(n)

    _add_nodes(data.get("nodes"))
    campaigns = data.get("campaigns")
    if isinstance(campaigns, list):
        for camp in campaigns:
            if isinstance(camp, dict):
                _add_nodes(camp.get("nodes"))

    other, harness_dir = _extract_spend_harness_fields(data)

    return {
        "run_id": str(data.get("run_id") or ""),
        "prompt_tokens": prompt or 0,
        "cached_tokens": cached,
        "output_tokens": output or 0,
        "reasoning_tokens": reasoning,
        "fresh_tokens": fresh if fresh is not None else max(0, total - cached),
        "total_tokens": total,
        "billed_tokens": billed,
        "llm_calls": _nonneg_int(data.get("llm_calls")) or 0,
        "graph_steps": _nonneg_int(data.get("graph_steps")) or 0,
        "elapsed_seconds": _finite_float(data.get("elapsed_seconds"), nonneg=True),
        "cache_discount": _finite_float(data.get("cache_discount")),
        "pause_trigger": str(data.get("pause_trigger") or ""),
        "nodes": nodes,
        "tool_calls": _nonneg_int(data.get("tool_calls")),
        "other": other,
        "harness_dir": harness_dir,
    }


def count_cell_tool_calls(run_dir: Path, spend: Optional[Mapping[str, Any]] = None) -> int:
    """Counts tool calls, preferring ``spend['tool_calls']`` before transcript/stdout."""
    if spend and spend.get("tool_calls") is not None:
        parsed_tc = _nonneg_int(spend.get("tool_calls"))
        if parsed_tc is not None:
            return parsed_tc
    transcript_path = run_dir / "transcript.raw.jsonl"
    if transcript_path.is_file():
        rows = read_transcript(transcript_path)
        if rows:
            events = evolve_adapter.transcript_rows_to_events(rows)
            return sum(1 for ev in events if ev.get("type") == "tool_call")
    stdout_path = run_dir / "stdout.log"
    if stdout_path.is_file():
        text = stdout_path.read_text(encoding="utf-8", errors="replace")
        events = evolve_adapter.parse_stdout_to_events(text)
        count = sum(1 for ev in events if ev.get("type") == "tool_call")
        if count > 0:
            return count
    return 0


def _norm_status(finding: Mapping[str, Any]) -> str:
    return str(finding.get("status") or "reported").strip().lower() or "reported"


def _norm_severity(finding: Mapping[str, Any]) -> str:
    return str(finding.get("severity") or "medium").strip().lower() or "medium"


def compute_funnel(findings: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """Counts findings across pipeline status buckets."""
    by_status: Dict[str, int] = {}
    counts = {
        "reported": 0,
        "deduped_merged": 0,
        "confirmed": 0,
        "viable": 0,
        "reproduced": 0,
        "patch_verified": 0,
        "dismissed": 0,
        "other": 0,
    }
    for f in findings:
        st = _norm_status(f)
        by_status[st] = by_status.get(st, 0) + 1
        if st == "reported":
            counts["reported"] += 1
        elif st == _MERGED_STATUS:
            counts["deduped_merged"] += 1
        elif st in _CONFIRMED_BUCKET:
            counts["confirmed"] += 1
        elif st == "viable":
            counts["viable"] += 1
        elif st in _REPRODUCED_BUCKET:
            counts["reproduced"] += 1
        elif st == "patch_verified":
            counts["patch_verified"] += 1
        elif st in _DISMISSED_SET:
            counts["dismissed"] += 1
        else:
            counts["other"] += 1
    return {"total": len(findings), **counts, "by_status": dict(sorted(by_status.items()))}


def _active_findings(findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [
        f
        for f in findings
        if _norm_status(f) != _MERGED_STATUS and _norm_status(f) not in _DISMISSED_SET
    ]


def _score_against_ground_truth(
    findings: Sequence[Dict[str, Any]],
    gt_entries: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Scores active findings with ``research_eval``; also records all-reported recall."""
    scored = score_research_findings(_active_findings(findings), gt_entries)
    all_scored = score_research_findings(findings, gt_entries)
    scored["all_reported"] = {
        "detected": all_scored["detected"],
        "ground_truth_total": all_scored["ground_truth_total"],
        "recall": all_scored["recall"],
        "findings_reported": all_scored["findings_reported"],
    }
    return scored


def classify_outcome(
    exit_code: Any,
    *,
    timed_out: bool = False,
    spend: Optional[Mapping[str, Any]] = None,
    has_pending: bool = False,
) -> Tuple[bool, bool, str, str]:
    """Returns ``(graded, cap_hit, status, reason)`` for a cell subprocess exit."""
    spend_map = spend if isinstance(spend, Mapping) else {}
    pause_trigger = str(spend_map.get("pause_trigger") or "")
    if pause_trigger == "tripwire_killed":
        return False, False, "ungraded", "tripwire_killed"
    other_incomplete = _spend_other_int(spend_map, "ledger_incomplete")
    if has_pending or pause_trigger == "ledger_incomplete" or other_incomplete > 0:
        return False, False, "ungraded", "ledger_incomplete"
    if timed_out:
        return False, False, "ungraded", "timeout"
    if isinstance(exit_code, bool) or not isinstance(exit_code, int):
        return False, False, "ungraded", f"invalid_exit_code:{exit_code!r}"
    if exit_code == 0:
        if pause_trigger:
            return True, True, "cap_hit", pause_trigger
        return True, False, "complete", ""
    if exit_code == EXIT_BUDGET_PAUSE:
        return True, True, "cap_hit", pause_trigger or "budget_pause"
    return False, False, "ungraded", f"exit_code_{exit_code}"


def _build_cell_record(
    cell: MatrixCell,
    run_dir: Path,
    outcome: Mapping[str, Any],
    *,
    attempt: int,
    exhausted: bool,
    gt_entries: Optional[Sequence[Dict[str, Any]]] = None,
    gt_version: Optional[str] = None,
    run_errors: Sequence[str] = (),
) -> Dict[str, Any]:
    spend_data, spend_ok = _read_json_dict_strict(run_dir / "spend.json")
    spend = _parse_spend_summary(spend_data) if spend_ok and spend_data is not None else None
    pipeline_run_id = str((spend or {}).get("run_id") or "")
    findings = evolve_adapter._read_findings(run_dir / "knowledge.db", pipeline_run_id)
    non_merged = [f for f in findings if _norm_status(f) != _MERGED_STATUS]
    evidence = evolve_adapter.evidence_vector(non_merged)
    funnel = compute_funnel(findings)
    tool_calls = count_cell_tool_calls(run_dir, spend)

    exit_code = outcome.get("exit_code")
    timed_out = bool(outcome.get("timed_out", False))
    has_pending = has_pending_harness_attempt(run_dir)
    graded, cap_hit, status, reason = classify_outcome(
        exit_code, timed_out=timed_out, spend=spend, has_pending=has_pending or not spend_ok
    )
    if run_errors:
        graded, cap_hit, status = False, False, "ungraded"
        reason = reason or "runner_error"

    record: Dict[str, Any] = {
        "target": cell.target,
        "target_id": cell.target,
        "arm": cell.arm,
        "repeat": cell.repeat,
        "attempt": attempt,
        "exhausted": exhausted,
        "exit_code": exit_code,
        "timed_out": timed_out,
        "graded": graded,
        "cap_hit": cap_hit,
        "status": status,
        "reason": reason,
        "wall_seconds": _finite_float(outcome.get("wall_seconds"), nonneg=True),
        "pipeline_run_id": pipeline_run_id,
        "tool_calls": tool_calls,
        "stages_reached": list((spend or {}).get("nodes") or []),
        "spend": spend,
        "findings_count": len(findings),
        "zero_findings_complete": bool(graded and len(_active_findings(findings)) == 0),
        "evidence": evidence,
        "funnel": funnel,
        "run_errors": list(run_errors),
    }
    harness_dir = spend.get("harness_dir") if isinstance(spend, Mapping) else None
    if isinstance(harness_dir, str) and _HARNESS_DIR_RE.fullmatch(harness_dir) is not None:
        bundle = _read_bundle_import(run_dir, harness_dir)
        record["evidence_origin"] = EVIDENCE_ORIGIN_GUEST_POC
        record["replay_observed"] = _extract_replay_observed(bundle)
    if gt_entries is not None:
        record["ground_truth_version"] = gt_version
        record["ground_truth_score"] = _score_against_ground_truth(findings, gt_entries)
    return record


def _pending_attempt_number(d: Path) -> int:
    prev = _attempt_count(d)
    return max(1, prev) if _is_terminal_attempt(d) else prev + 1


def _recovered_terminal_outcome(run_dir: Path) -> Dict[str, Any]:
    existing = _read_json(run_dir / CELL_RESULT_NAME, None)
    if _is_terminal_attempt(run_dir) and isinstance(existing, dict):
        return {
            "exit_code": existing.get("exit_code"),
            "timed_out": bool(existing.get("timed_out", False)),
            "wall_seconds": existing.get("wall_seconds"),
        }
    raw_spend, _ = _read_json_dict_strict(run_dir / "spend.json")
    raw_exit = raw_spend.get("exit_code") if isinstance(raw_spend, dict) else None
    exit_code = raw_exit if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else None
    return {"exit_code": exit_code, "timed_out": False, "wall_seconds": None}


def _persist_terminal_cell(
    cell: MatrixCell,
    run_dir: Path,
    *,
    terminal_reason: str,
    gt_entries: Optional[Sequence[Dict[str, Any]]] = None,
    gt_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Persists terminal ungraded metadata for ``run_dir``, preserving ``harness/``."""
    attempt = _pending_attempt_number(run_dir)
    outcome = _recovered_terminal_outcome(run_dir)
    record = _build_cell_record(
        cell,
        run_dir,
        outcome,
        attempt=attempt,
        exhausted=True,
        gt_entries=gt_entries,
        gt_version=gt_version,
    )
    final_reason = (
        "tripwire_killed"
        if "tripwire_killed" in (terminal_reason, record.get("reason"))
        else terminal_reason
    )
    record["graded"] = False
    record["cap_hit"] = False
    record["status"] = "ungraded"
    record["reason"] = final_reason
    record["zero_findings_complete"] = False
    record["exhausted"] = True
    _write_json_atomic(
        run_dir / ATTEMPTS_NAME,
        {
            "attempts": attempt,
            "last_status": record["status"],
            "last_reason": record["reason"],
            "terminal": True,
        },
    )
    _write_json_atomic(run_dir / CELL_RESULT_NAME, sanitize_egress_data(record))
    _write_json_atomic(
        run_dir / COMPLETE_MARKER,
        {"at": time.time(), "attempt": attempt, "exhausted": True},
    )
    return record


# --- Execution ------------------------------------------------------------------------


def run_matrix(
    spec: MatrixSpec,
    out_dir: Path | str,
    *,
    dry_run: bool = False,
    confirm_holdout: bool = False,
    baseline: Optional[str] = None,
    runner: Optional[RunnerFn] = None,
    base_env: Optional[Mapping[str, str]] = None,
    python: str = sys.executable,
    log: Callable[[str], None] = print,
) -> Dict[str, Any]:
    """Runs (or resumes) a full-pipeline evaluation matrix."""
    out = Path(out_dir).expanduser().resolve()
    arm_names = [a.name for a in spec.arms]
    if baseline is not None and baseline not in arm_names:
        raise ValueError(f"unknown --baseline arm {baseline!r}; available: {arm_names}")

    # Validate targets, ground-truth files, and holdout guard before touching runs.
    gt_entries_by_target: Dict[str, Optional[List[Dict[str, Any]]]] = {}
    gt_versions: Dict[str, Optional[str]] = {}
    holdout_targets: List[str] = []
    for t in spec.targets:
        if not t.path.exists():
            raise ValueError(f"target '{t.name}': path does not exist: {t.path}")
        src_resolved = t.path.resolve()
        if out == src_resolved or out.is_relative_to(src_resolved):
            raise ValueError(
                f"--out ({out}) must not equal or live inside target '{t.name}' ({src_resolved})"
            )
        is_holdout = False
        if t.ground_truth is not None:
            if not t.ground_truth.is_file():
                raise ValueError(
                    f"target '{t.name}': ground_truth file not found: {t.ground_truth}"
                )
            gt_entries_by_target[t.name] = load_research_ground_truth(t.ground_truth)
            gt_versions[t.name] = ground_truth_version(t.ground_truth)
            is_holdout = _is_holdout_ground_truth(t.ground_truth)
        else:
            gt_entries_by_target[t.name] = None
            gt_versions[t.name] = None
        embedded_dir = t.path if t.path.is_dir() else (t.path.parent if t.path.is_file() else None)
        if embedded_dir is not None:
            embedded_gt = embedded_dir / GROUND_TRUTH_BASENAME
            if embedded_gt.is_file() and _is_holdout_ground_truth(embedded_gt):
                is_holdout = True
        if is_holdout:
            holdout_targets.append(t.name)

    if holdout_targets and not confirm_holdout:
        raise research_targets.HoldoutViolation(
            f"target(s) {holdout_targets} carry holdout ground truth; pass "
            "--confirm-holdout for a one-shot confirmation run (never for tuning)"
        )

    # Compile and validate every arm's workflow before starting any subprocess.
    _parse_extra_args(list(spec.shared.extra_args), "shared.extra_args")
    child_env = build_child_env(base_env)
    compiled_workflows: Dict[str, Dict[str, Any]] = {}
    arms_meta: Dict[str, Dict[str, Any]] = {}
    precondition_warnings: List[str] = []
    for arm in spec.arms:
        _parse_extra_args(list(arm.extra_args), f"arm '{arm.name}'.extra_args")
        compiled = compile_arm_workflow(arm, spec.shared, spec.base_workflow)
        loaded_cfg = validate_compiled_workflow(compiled, arm_name=arm.name)
        ignored_pins = get_ignored_pin_stages(compiled, spec.shared.pin_stages)
        meta = extract_arm_meta(
            compiled,
            harness_fingerprint=str(loaded_cfg.get("harness_fingerprint") or ""),
            extra_args=(*spec.shared.extra_args, *arm.extra_args),
            ignored_pin_stages=ignored_pins,
        )
        if _is_sandboxed_meta(meta):
            precondition_warnings.extend(
                _validate_sandboxed_arm_preconditions(
                    arm, compiled, spec, env=child_env, valid_scan_modes=VALID_SCAN_MODES
                )
            )
            if ignored_pins:
                precondition_warnings.append(
                    f"arm '{arm.name}': ignoring inactive shared.pin_stages: "
                    f"{', '.join(ignored_pins)}"
                )
        compiled_workflows[arm.name] = compiled
        arms_meta[arm.name] = meta
    for msg in precondition_warnings:
        log(f"[matrix] warning: {msg}")

    # Reject an incompatible existing manifest before staging any target copies.
    identity = build_spec_identity(spec, compiled_workflows, arms_meta, gt_versions)
    manifest_path = out / MANIFEST_NAME
    if manifest_path.exists():
        _verify_existing_manifest(manifest_path, identity)

    # Stage (or verify) targets without answer-key files.
    staged_targets: Dict[str, Path] = {
        t.name: prepare_target_dir(t, out, dry_run=dry_run, log=log) for t in spec.targets
    }

    out.mkdir(parents=True, exist_ok=True)
    targets_meta = [
        {
            "name": t.name,
            "path": str(t.path),
            "staged_path": str(staged_targets[t.name]),
            "ground_truth": str(t.ground_truth) if t.ground_truth else None,
            "ground_truth_version": gt_versions[t.name],
            "holdout": t.name in holdout_targets,
        }
        for t in spec.targets
    ]
    check_or_write_manifest(
        out,
        identity,
        {
            "holdout": bool(holdout_targets),
            "repeats": spec.repeats,
            "parallel": spec.shared.parallel,
            "target_order": [t.name for t in spec.targets],
            "arm_order": arm_names,
            "targets_meta": targets_meta,
            "arms_meta": arms_meta,
        },
    )

    arms_by_name = {a.name: a for a in spec.arms}
    cells = cell_order([t.name for t in spec.targets], arm_names, spec.repeats)
    todo: List[MatrixCell] = []
    skipped_graded = 0
    skipped_exhausted = 0
    for c in cells:
        d = cell_dir(out, c)
        terminal_reason = _recover_terminal_reason(d)
        if terminal_reason is not None:  # restart terminal guard
            if not dry_run and not _is_terminal_persisted(d, terminal_reason):
                _persist_terminal_cell(
                    c,
                    d,
                    terminal_reason=terminal_reason,
                    gt_entries=gt_entries_by_target[c.target],
                    gt_version=gt_versions[c.target],
                )
            skipped_exhausted += 1
        elif _is_graded_complete(d):
            skipped_graded += 1
        elif _attempt_count(d) >= spec.max_attempts:
            skipped_exhausted += 1
        else:
            todo.append(c)

    log(
        f"matrix {out}: {len(cells)} cells, {skipped_graded} graded (skipped), "
        f"{skipped_exhausted} exhausted (skipped), {len(todo)} to run"
        f"{' [HOLDOUT CONFIRMATION]' if holdout_targets else ''}"
    )

    if dry_run:
        planned: List[Dict[str, Any]] = []
        for c in todo:
            d = cell_dir(out, c)
            wf_path = d / "workflow.json"
            _write_json_atomic(wf_path, compiled_workflows[c.arm])
            settings = build_cell_settings(spec, arms_by_name[c.arm], python=python)
            cmd = evolve_adapter.build_command(staged_targets[c.target], wf_path, d, settings)
            planned.append({"cell": c.key, "workflow": str(wf_path), "command": cmd})
            log(f"  would run {c.key}: {shlex.join(cmd)}")
        return {
            "cells": len(cells),
            "skipped_graded": skipped_graded,
            "skipped_exhausted": skipped_exhausted,
            "todo": len(todo),
            "ran": 0,
            "dry_run": True,
            "planned": planned,
        }

    exec_fn = runner or evolve_adapter.run_pipeline
    ran = 0
    outcomes: Dict[str, int] = {}
    for c in todo:
        d = cell_dir(out, c)
        d.mkdir(parents=True, exist_ok=True)
        arm = arms_by_name[c.arm]
        settings = build_cell_settings(spec, arm, python=python)
        wf_path = d / "workflow.json"
        while _attempt_count(d) < spec.max_attempts:
            terminal_reason = _recover_terminal_reason(d)
            if terminal_reason is not None:
                if not _is_terminal_persisted(d, terminal_reason):
                    _persist_terminal_cell(
                        c,
                        d,
                        terminal_reason=terminal_reason,
                        gt_entries=gt_entries_by_target[c.target],
                        gt_version=gt_versions[c.target],
                    )
                outcomes["exhausted"] = outcomes.get("exhausted", 0) + 1
                log(
                    f"  {c.key}: terminal harness outcome ({terminal_reason}) detected; "
                    "preserving harness/ and skipping retry -> exhausted"
                )
                break
            attempt = _attempt_count(d) + 1
            _clear_stale_cell_outputs(d)
            _write_json_atomic(wf_path, compiled_workflows[c.arm])
            run_errors: List[str] = []
            started = time.time()
            try:
                outcome = exec_fn(
                    staged_targets[c.target], wf_path, d, settings, env=dict(child_env)
                )
            except Exception as exc:
                from core.config import is_auth_error

                if is_auth_error(exc):
                    raise
                run_errors.append(f"matrix runner: {exc!r}"[:300])
                outcome = {
                    "exit_code": -3,
                    "wall_seconds": round(time.time() - started, 1),
                    "timed_out": False,
                }

            record = _build_cell_record(
                c,
                d,
                outcome,
                attempt=attempt,
                exhausted=False,
                gt_entries=gt_entries_by_target[c.target],
                gt_version=gt_versions[c.target],
                run_errors=run_errors,
            )
            graded = bool(record["graded"])
            is_terminal = (not graded) and record["reason"] in TERMINAL_UNGRADED_REASONS
            exhausted = (not graded) and (is_terminal or attempt >= spec.max_attempts)
            record["exhausted"] = exhausted
            _write_json_atomic(
                d / ATTEMPTS_NAME,
                {
                    "attempts": attempt,
                    "last_status": record["status"],
                    "last_reason": record["reason"],
                    "terminal": is_terminal,
                },
            )
            _write_json_atomic(d / CELL_RESULT_NAME, sanitize_egress_data(record))
            ran += 1
            if graded:
                _write_json_atomic(
                    d / COMPLETE_MARKER,
                    {"at": time.time(), "attempt": attempt, "exhausted": False},
                )
                tag = "cap_hit" if record["cap_hit"] else "complete"
            elif exhausted:
                _write_json_atomic(
                    d / COMPLETE_MARKER,
                    {"at": time.time(), "attempt": attempt, "exhausted": True},
                )
                tag = "exhausted"
            else:
                tag = "retry"
            outcomes[tag] = outcomes.get(tag, 0) + 1
            log(
                f"  {c.key} (attempt {attempt}/{spec.max_attempts}): "
                f"status={record['status']} exit={record['exit_code']} "
                f"findings={record['findings_count']} -> {tag}"
            )
            if graded or exhausted:
                break

    json_out = out / REPORT_JSON_NAME
    md_out = out / REPORT_MD_NAME
    compare_matrix(out, baseline=baseline, json_out=json_out, md_out=md_out)
    log(f"wrote {json_out} and {md_out}")
    return {
        "cells": len(cells),
        "skipped_graded": skipped_graded,
        "skipped_exhausted": skipped_exhausted,
        "todo": len(todo),
        "ran": ran,
        "outcomes": outcomes,
        "dry_run": False,
        "report_json": str(json_out),
        "report_md": str(md_out),
    }


# --- Deterministic cross-arm finding matching -----------------------------------------


def normalize_finding_path(raw_path: Any, *, strip_prefixes: Sequence[str] = ()) -> str:
    """Normalizes a finding filepath for deterministic cross-arm matching."""
    text = str(raw_path or "").replace("\\", "/").strip()
    if not text:
        return ""
    for prefix in strip_prefixes:
        clean_prefix = str(prefix or "").replace("\\", "/").rstrip("/")
        if clean_prefix and text.startswith(clean_prefix + "/"):
            text = text[len(clean_prefix) + 1 :]
            break
    while text.startswith("./"):
        text = text[2:]
    norm = posixpath.normpath(text).strip("/")
    return "" if norm == "." else norm


def _base_finding_key(finding: Mapping[str, Any], norm_path: str) -> Tuple[str, str]:
    """Returns ``(base_key, weakness_label)`` reusing ``adapter._finding_key``."""
    raw_cls = str(
        finding.get("cwe")
        or finding.get("cwe_id")
        or finding.get("vulnerability_class")
        or finding.get("class")
        or ""
    ).strip()
    normalized: Dict[str, Any] = dict(finding)
    normalized["filepath"] = norm_path
    m = _CWE_RE.search(raw_cls)
    if m:
        label = f"CWE-{int(m.group(1))}"
        normalized["cwe"] = label
        return evolve_adapter._finding_key(normalized), label
    key = evolve_adapter._finding_key(normalized)
    if "#" in key and raw_cls:
        return key, raw_cls
    return key, "(title)"


def extract_line_range(finding: Mapping[str, Any]) -> Optional[Tuple[int, int]]:
    """Extracts ``(min_line, max_line)`` from a finding's ``line_numbers``/``lines``."""
    raw = finding.get("line_numbers")
    if raw is None or raw == "" or raw == []:
        raw = finding.get("lines")
    if raw is None:
        return None
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        try:
            raw = json.loads(stripped)
        except ValueError:
            raw = stripped

    nums: List[int] = []
    if isinstance(raw, int) and not isinstance(raw, bool):
        if raw > 0:
            nums.append(raw)
    elif isinstance(raw, str):
        nums.extend(int(tok) for tok in re.findall(r"\d+", raw) if int(tok) > 0)
    elif isinstance(raw, (list, tuple, set)):
        for item in raw:
            if isinstance(item, int) and not isinstance(item, bool) and item > 0:
                nums.append(item)
            elif isinstance(item, str):
                nums.extend(int(tok) for tok in re.findall(r"\d+", item) if int(tok) > 0)
    return (min(nums), max(nums)) if nums else None


def _range_distance(a: Tuple[int, int], b: Tuple[int, int]) -> int:
    if a[0] <= b[1] and b[0] <= a[1]:
        return 0
    return min(abs(a[0] - b[1]), abs(b[0] - a[1]))


def match_findings_across_arms(
    cells: Sequence[Mapping[str, Any]],
    arms: Sequence[str],
    *,
    line_window: int = LINE_PROXIMITY_WINDOW,
    target_prefixes: Optional[Mapping[str, Sequence[str]]] = None,
) -> Dict[str, Any]:
    """Deterministically clusters findings across graded cells (no LLM calls).

    Groups by ``(target, normalized filepath, weakness class or title prefix)``,
    then uses complete-linkage clustering over line ranges so two findings match
    only when their ranges overlap or sit within ``±line_window`` lines of every
    line-ranged member in the cluster (preventing transitive chaining across
    distant bugs in the same file). ``duplicate_merged`` rows are skipped.
    """
    arm_list = list(arms)
    graded_arms = {str(c["arm"]) for c in cells if c.get("graded") is True}
    buckets: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}

    for c in cells:
        if c.get("graded") is not True:
            continue
        target = str(c["target"])
        arm = str(c["arm"])
        repeat = int(c.get("repeat", 0))
        prefixes = (target_prefixes or {}).get(target, ())
        for f in c.get("findings") or ():
            if not isinstance(f, Mapping):
                continue
            status = _norm_status(f)
            if status == _MERGED_STATUS:
                continue
            norm_path = normalize_finding_path(f.get("filepath"), strip_prefixes=prefixes)
            base_key, weakness = _base_finding_key(f, norm_path)
            buckets.setdefault((target, base_key), []).append({
                "target": target,
                "arm": arm,
                "repeat": repeat,
                "filepath": norm_path,
                "base_key": base_key,
                "weakness": weakness,
                "line_range": extract_line_range(f),
                "title": str(f.get("title") or "(untitled)").strip() or "(untitled)",
                "status": status,
                "severity": _norm_severity(f),
            })

    clusters: List[Dict[str, Any]] = []
    for target, base_key in sorted(buckets):
        items = buckets[(target, base_key)]
        ranged = sorted(
            (it for it in items if it["line_range"] is not None),
            key=lambda it: (
                it["line_range"][0],
                it["line_range"][1],
                it["arm"],
                it["repeat"],
                it["title"],
                it["status"],
                it["severity"],
            ),
        )
        lineless = sorted(
            (it for it in items if it["line_range"] is None),
            key=lambda it: (it["arm"], it["repeat"], it["title"], it["status"], it["severity"]),
        )

        groups: List[List[Dict[str, Any]]] = []
        for it in ranged:
            lr: Tuple[int, int] = it["line_range"]
            best_idx: Optional[int] = None
            best_dist: Optional[int] = None
            for idx, grp in enumerate(groups):
                dists = [
                    _range_distance(lr, m["line_range"])
                    for m in grp
                    if m["line_range"] is not None
                ]
                if dists and all(d <= line_window for d in dists):
                    max_d = max(dists)
                    if best_dist is None or max_d < best_dist:
                        best_dist = max_d
                        best_idx = idx
            if best_idx is not None:
                groups[best_idx].append(it)
            else:
                groups.append([it])

        if lineless:
            # Attach lineless findings only when unambiguous (exactly one
            # line-ranged cluster); never collapse or guess across distant bugs.
            if len(groups) == 1:
                groups[0].extend(lineless)
            else:
                groups.append(lineless)

        for g_idx, grp in enumerate(groups):
            ranges = [m["line_range"] for m in grp if m["line_range"] is not None]
            span = [min(r[0] for r in ranges), max(r[1] for r in ranges)] if ranges else None
            span_tag = f"L{span[0]}-{span[1]}" if span else "L?"
            cluster_id = f"{target}:{base_key}@{span_tag}#{g_idx}"
            by_arm: Dict[str, Dict[str, Any]] = {}
            for m in grp:
                entry = by_arm.setdefault(
                    m["arm"],
                    {
                        "count": 0,
                        "repeats": set(),
                        "statuses": set(),
                        "severities": set(),
                        "titles": [],
                        "line_ranges": [],
                    },
                )
                entry["count"] += 1
                entry["repeats"].add(m["repeat"])
                entry["statuses"].add(m["status"])
                entry["severities"].add(m["severity"])
                if m["title"] not in entry["titles"]:
                    entry["titles"].append(m["title"])
                if m["line_range"] is not None:
                    lr_list = [m["line_range"][0], m["line_range"][1]]
                    if lr_list not in entry["line_ranges"]:
                        entry["line_ranges"].append(lr_list)
            by_arm_out = {
                a: {
                    "count": v["count"],
                    "repeats": sorted(v["repeats"]),
                    "statuses": sorted(v["statuses"]),
                    "severities": sorted(v["severities"]),
                    "titles": v["titles"],
                    "line_ranges": v["line_ranges"],
                }
                for a, v in sorted(by_arm.items())
            }
            present_arms = sorted(by_arm_out)
            clusters.append({
                "cluster_id": cluster_id,
                "target": target,
                "filepath": grp[0]["filepath"],
                "base_key": base_key,
                "weakness": grp[0]["weakness"],
                "line_range": span,
                "title": grp[0]["title"],
                "arms": present_arms,
                "in_all_arms": len(graded_arms) >= 2 and set(present_arms) == graded_arms,
                "by_arm": by_arm_out,
            })

    shared = [cl for cl in clusters if len(cl["arms"]) >= 2]
    unique_to_arm: Dict[str, List[Dict[str, Any]]] = {a: [] for a in arm_list}
    for cl in clusters:
        if len(cl["arms"]) == 1:
            unique_to_arm.setdefault(cl["arms"][0], []).append(cl)

    disagreements: List[Dict[str, Any]] = []
    for cl in shared:
        statuses_by_arm = {a: cl["by_arm"][a]["statuses"] for a in cl["arms"]}
        severities_by_arm = {a: cl["by_arm"][a]["severities"] for a in cl["arms"]}
        status_diff = len({tuple(v) for v in statuses_by_arm.values()}) > 1
        sev_diff = len({tuple(v) for v in severities_by_arm.values()}) > 1
        if status_diff or sev_diff:
            disagreements.append({
                "cluster_id": cl["cluster_id"],
                "target": cl["target"],
                "filepath": cl["filepath"],
                "weakness": cl["weakness"],
                "line_range": cl["line_range"],
                "title": cl["title"],
                "status_disagreement": status_diff,
                "severity_disagreement": sev_diff,
                "statuses_by_arm": statuses_by_arm,
                "severities_by_arm": severities_by_arm,
            })

    ids_by_arm: Dict[str, set[str]] = {a: set() for a in arm_list}
    for cl in clusters:
        for a in cl["arms"]:
            ids_by_arm.setdefault(a, set()).add(cl["cluster_id"])

    pairwise: List[Dict[str, Any]] = []
    for i, arm_a in enumerate(arm_list):
        for arm_b in arm_list[i + 1 :]:
            sa, sb = ids_by_arm.get(arm_a, set()), ids_by_arm.get(arm_b, set())
            inter = len(sa & sb)
            union = len(sa | sb)
            if arm_a not in graded_arms or arm_b not in graded_arms:
                jaccard: Optional[float] = None
            elif union == 0:
                jaccard = 1.0
            else:
                jaccard = round(inter / union, 4)
            pairwise.append({
                "arm_a": arm_a,
                "arm_b": arm_b,
                "shared": inter,
                "only_a": len(sa - sb),
                "only_b": len(sb - sa),
                "union": union,
                "jaccard": jaccard,
            })

    return {
        "line_window": line_window,
        "total_clusters": len(clusters),
        "clusters": clusters,
        "shared": shared,
        "unique_to_arm": unique_to_arm,
        "disagreements": disagreements,
        "pairwise": pairwise,
    }


# --- Comparison, fairness warnings & rendering ----------------------------------------


def _mean_or_none(values: Sequence[Optional[float]], *, digits: int = 2) -> Optional[float]:
    nums = [f for v in values if (f := _finite_float(v)) is not None]
    return round(sum(nums) / len(nums), digits) if nums else None


def _sum_or_none(values: Sequence[Optional[float]]) -> Optional[int]:
    nums = [int(f) for v in values if (f := _finite_float(v)) is not None]
    return sum(nums) if nums else None


def _repeat_sort_key(path: Path) -> Tuple[int, int, str]:
    m = _REPEAT_DIR_RE.fullmatch(path.name)
    return (0, int(m.group(1)), path.name) if m else (1, 0, path.name)


def load_matrix_cells(out_dir: Path | str) -> List[Dict[str, Any]]:
    """Loads every recorded cell under ``<out>/cells/<target>/<arm>/r<k>/``."""
    cells_root = Path(out_dir).resolve() / "cells"
    if not cells_root.is_dir():
        return []
    loaded: List[Dict[str, Any]] = []
    for t_dir in sorted(cells_root.iterdir(), key=lambda p: p.name):
        if t_dir.is_symlink() or not t_dir.is_dir():
            continue
        for a_dir in sorted(t_dir.iterdir(), key=lambda p: p.name):
            if a_dir.is_symlink() or not a_dir.is_dir():
                continue
            for r_dir in sorted(a_dir.iterdir(), key=_repeat_sort_key):
                if r_dir.is_symlink() or not r_dir.is_dir():
                    continue
                m = _REPEAT_DIR_RE.fullmatch(r_dir.name)
                if not m:
                    continue
                terminal_reason = _recover_terminal_reason(r_dir)
                raw = _read_json(r_dir / CELL_RESULT_NAME, None)
                if not isinstance(raw, dict):
                    if terminal_reason is None:
                        continue
                    rec = _build_cell_record(
                        MatrixCell(target=t_dir.name, arm=a_dir.name, repeat=int(m.group(1))),
                        r_dir,
                        _recovered_terminal_outcome(r_dir),
                        attempt=_pending_attempt_number(r_dir),
                        exhausted=True,
                    )
                else:
                    rec = dict(raw)
                rec.setdefault("target", t_dir.name)
                rec.setdefault("target_id", rec["target"])
                rec.setdefault("arm", a_dir.name)
                rec.setdefault("repeat", int(m.group(1)))
                rec["graded"] = bool(rec.get("graded", False))
                rec["cap_hit"] = bool(rec.get("cap_hit", False))

                spend = rec.get("spend")
                if spend is None and (r_dir / "spend.json").is_file():
                    spend = read_spend_summary(r_dir / "spend.json")
                    rec["spend"] = spend
                spend_map = spend if isinstance(spend, Mapping) else None
                _apply_loaded_terminal_override(rec, spend_map, terminal_reason)
                if "stages_reached" not in rec:
                    rec["stages_reached"] = list((spend_map or {}).get("nodes") or [])
                if rec.get("tool_calls") is None:
                    rec["tool_calls"] = count_cell_tool_calls(r_dir, spend_map)
                if "evidence_origin" not in rec and spend_map is not None:
                    h_dir = spend_map.get("harness_dir")
                    if isinstance(h_dir, str) and _HARNESS_DIR_RE.fullmatch(h_dir) is not None:
                        rec["evidence_origin"] = EVIDENCE_ORIGIN_GUEST_POC
                        rec.setdefault(
                            "replay_observed",
                            _extract_replay_observed(_read_bundle_import(r_dir, h_dir)),
                        )

                db_path = r_dir / "knowledge.db"
                if db_path.is_file():
                    run_id = str(rec.get("pipeline_run_id") or (spend_map or {}).get("run_id") or "")
                    findings = evolve_adapter._read_findings(db_path, run_id)
                elif isinstance(rec.get("findings"), list):
                    findings = [dict(f) for f in rec["findings"] if isinstance(f, Mapping)]
                else:
                    findings = []
                rec["findings"] = findings
                if not isinstance(rec.get("evidence"), dict):
                    non_merged = [f for f in findings if _norm_status(f) != _MERGED_STATUS]
                    rec["evidence"] = evolve_adapter.evidence_vector(non_merged)
                if not isinstance(rec.get("funnel"), dict):
                    rec["funnel"] = compute_funnel(findings)
                if "zero_findings_complete" not in rec:
                    rec["zero_findings_complete"] = bool(
                        rec["graded"] and len(_active_findings(findings)) == 0
                    )
                rec["_cell_dir"] = str(r_dir)
                loaded.append(rec)
    return loaded


def _effective_fork_state(meta: Mapping[str, Any]) -> bool:
    if _is_sandboxed_meta(meta):
        return False
    if not bool(meta.get("enable_fork", True)):
        return False
    sdk = str(meta.get("sdk") or DEFAULT_SDK).strip().lower()
    partition = _partition_fork_edges(meta, sdk=sdk)
    if partition is not None:
        active, _disabled = partition
        return bool(active)
    if sdk in NON_FORKING_SDKS:
        return False
    stage_sdks = meta.get("stage_sdks")
    if isinstance(stage_sdks, Mapping) and any(
        str(v).strip().lower() in NON_FORKING_SDKS for v in stage_sdks.values()
    ):
        return False
    return True


def _partition_fork_edges(
    meta: Mapping[str, Any],
    *,
    sdk: str,
) -> Optional[Tuple[Tuple[Tuple[str, str], ...], Tuple[str, ...]]]:
    """Returns ``(active_edges, disabled_nodes)`` when ``meta`` records ``fork_edges``.

    Matches ``core.graph_loader``: a declared ``fork_from`` edge is disabled when
    the child stage itself uses a non-forking SDK (an ADK child with a
    non-forking ancestor still replays the ancestor's session events, without
    signature preservation or explicit stem caching).
    """
    raw_edges = meta.get("fork_edges")
    if not isinstance(raw_edges, Mapping):
        return None
    stage_sdks = meta.get("stage_sdks")
    sdk_map = stage_sdks if isinstance(stage_sdks, Mapping) else {}
    active: List[Tuple[str, str]] = []
    disabled: List[str] = []
    for raw_nid, raw_parent in sorted(raw_edges.items(), key=lambda kv: str(kv[0])):
        nid = str(raw_nid).strip()
        parent = str(raw_parent or "").strip()
        if not nid or not parent:
            continue
        node_sdk = str(sdk_map.get(nid) or sdk).strip().lower()
        if node_sdk in NON_FORKING_SDKS:
            disabled.append(nid)
        else:
            active.append((nid, parent))
    return tuple(active), tuple(disabled)


def _fork_asymmetry_warning(
    fork_on: Sequence[str],
    fork_off: Sequence[str],
    arms_meta: Mapping[str, Mapping[str, Any]],
) -> Optional[str]:
    """Builds a ``Fork asymmetry`` warning when arms differ in active fork edges."""
    if not fork_on:
        return None
    full_arms: List[str] = []
    partial_arms: List[str] = []
    full_edges_by_arm: Dict[str, Tuple[Tuple[str, str], ...]] = {}
    known_edge_sets: set[Tuple[Tuple[str, str], ...]] = set()
    has_legacy_full = False
    for arm in fork_on:
        meta = arms_meta[arm]
        sdk = str(meta.get("sdk") or DEFAULT_SDK).strip().lower()
        partition = _partition_fork_edges(meta, sdk=sdk)
        if partition is None:
            full_arms.append(arm)
            has_legacy_full = True
            continue
        active, disabled = partition
        known_edge_sets.add(active)
        if disabled:
            total = len(active) + len(disabled)
            partial_arms.append(
                f"{arm} ({len(active)}/{total} edges; disabled: {', '.join(disabled)})"
            )
        else:
            full_arms.append(arm)
            full_edges_by_arm[arm] = active

    if not (fork_off or len(known_edge_sets) > 1 or (has_legacy_full and partial_arms)):
        return None

    parts: List[str] = []
    if full_arms:
        if len(set(full_edges_by_arm.values())) > 1:
            labels = [
                f"{a} ({len(full_edges_by_arm[a])} edges)" if a in full_edges_by_arm else a
                for a in full_arms
            ]
            parts.append(f"enabled with differing edges: {', '.join(labels)}")
        else:
            parts.append(f"enabled: {', '.join(full_arms)}")
    if partial_arms:
        parts.append(f"partial: {', '.join(partial_arms)}")
    if fork_off:
        parts.append(f"disabled/fresh: {', '.join(fork_off)}")
    return (
        "Fork asymmetry: arms differ in effective fork_from inheritance "
        f"({'; '.join(parts)}). "
        "Add a fork: false arm for an apples-to-apples loop comparison."
    )


def _infer_arms_meta(
    manifest: Mapping[str, Any],
    arms: Sequence[str],
    cells: Sequence[Mapping[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    raw_meta = manifest.get("arms_meta")
    meta: Dict[str, Dict[str, Any]] = {}
    if isinstance(raw_meta, Mapping):
        for a, v in raw_meta.items():
            if isinstance(v, Mapping):
                meta[str(a)] = dict(v)
    for arm in arms:
        if arm in meta:
            continue
        for c in cells:
            if c.get("arm") != arm or not c.get("_cell_dir"):
                continue
            wf = _read_json(Path(c["_cell_dir"]) / "workflow.json", None)
            if isinstance(wf, dict):
                meta[arm] = extract_arm_meta(wf)
                break
    return meta


def compute_fairness_warnings(
    *,
    arms: Sequence[str],
    arms_meta: Mapping[str, Mapping[str, Any]],
    targets: Sequence[str],
    targets_with_gt: Sequence[str],
    repeats: int,
    arm_summaries: Mapping[str, Mapping[str, Any]],
    shared_timeout_seconds: Optional[float] = None,
) -> List[str]:
    """Builds plain-language fairness and validity warnings (no winner badge)."""
    warnings: List[str] = []
    sandboxed_arms = [a for a in arms if a in arms_meta and _is_sandboxed_meta(arms_meta[a])]
    sandboxed_set = set(sandboxed_arms)
    pipeline_arms = [a for a in arms if a in arms_meta and a not in sandboxed_set]
    guest_poc_arms = [
        a
        for a in arms
        if a in sandboxed_set
        or (
            isinstance(arm_summaries.get(a), Mapping)
            and arm_summaries[a].get("evidence_origin") == EVIDENCE_ORIGIN_GUEST_POC
        )
    ]

    if len(arms) >= 2:
        if sandboxed_arms and pipeline_arms:
            warnings.append(
                "Harness mode asymmetry (harness.mode): comparing sandboxed whole-harness "
                f"arm(s) ({', '.join(sandboxed_arms)}) against host pipeline arm(s) "
                f"({', '.join(pipeline_arms)}). Sandboxed arms run native tools inside "
                "gVisor without proxy-side SecretScrubber and withhold coverage credit."
            )

        fork_on = [a for a in arms if a in arms_meta and _effective_fork_state(arms_meta[a])]
        fork_off = [a for a in arms if a in arms_meta and not _effective_fork_state(arms_meta[a])]
        fork_warning = _fork_asymmetry_warning(fork_on, fork_off, arms_meta)
        if fork_warning:
            warnings.append(fork_warning)

        missing_gt = [t for t in targets if t not in set(targets_with_gt)]
        if missing_gt:
            differing_judges = [
                stage
                for stage in JUDGE_STAGE_IDS
                if len({
                    json.dumps((arms_meta[a].get("judge_stages") or {}).get(stage), sort_keys=True)
                    for a in arms
                    if a in arms_meta
                    and isinstance(arms_meta[a].get("judge_stages"), Mapping)
                    and not (stage == "reproducer" and a in sandboxed_set)
                }) > 1
            ]
            if differing_judges:
                warnings.append(
                    "Self-grading risk: judge stage(s) "
                    f"{', '.join(differing_judges)} differ across arms on target(s) "
                    f"without ground_truth ({', '.join(missing_gt)}). "
                    "Pin them with shared.pin_stages or supply ground_truth."
                )

    warnings.extend(
        _harness_config_fairness_warnings(
            arms=arms,
            arms_meta=arms_meta,
            sandboxed_arms=sandboxed_arms,
            guest_poc_arms=guest_poc_arms,
            arm_summaries=arm_summaries,
            shared_timeout_seconds=shared_timeout_seconds,
        )
    )

    if repeats <= 1:
        warnings.append(
            "Single repeat (repeats == 1): no within-target variance or A/A noise "
            "floor can be estimated; treat differences as exploratory."
        )
    if len(targets) < FEW_TARGETS_THRESHOLD:
        warnings.append(
            f"Few targets ({len(targets)}, fewer than {FEW_TARGETS_THRESHOLD}): "
            "run-to-run and target-specific variance can dominate full-pipeline comparisons."
        )

    ungraded_arms = [
        f"{a} ({arm_summaries[a]['ungraded']})"
        for a in arms
        if a in arm_summaries and int(arm_summaries[a].get("ungraded", 0)) > 0
    ]
    if ungraded_arms:
        warnings.append(
            "Ungraded cells present ("
            + ", ".join(ungraded_arms)
            + "): excluded from all graded means, funnels, and overlap counts "
            "(never counted as zero cost)."
        )

    capped_arms = [
        f"{a} ({arm_summaries[a]['cap_hit']})"
        for a in arms
        if a in arm_summaries and int(arm_summaries[a].get("cap_hit", 0)) > 0
    ]
    if capped_arms:
        warnings.append(
            "Budget-capped cells present ("
            + ", ".join(capped_arms)
            + "): paused gracefully at a budget ceiling and graded as results-at-cap."
        )

    warnings.extend(_harness_outcome_fairness_warnings(arms, arm_summaries))
    return warnings


def _summarize_arm(
    arm: str, cells: Sequence[Mapping[str, Any]]
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    arm_cells = [c for c in cells if c.get("arm") == arm]
    graded = [c for c in arm_cells if c.get("graded") is True]
    ungraded = len(arm_cells) - len(graded)
    cap_hit = sum(1 for c in graded if c.get("cap_hit"))
    harness_metrics, replay_observed_count = _summarize_arm_harness_metrics(arm_cells)

    def _spend_vals(key: str) -> List[Optional[float]]:
        return [
            sp.get(key)
            for c in graded
            if isinstance((sp := c.get("spend")), Mapping) and sp.get(key) is not None
        ]

    ev_list = [c["evidence"] for c in graded if isinstance(c.get("evidence"), Mapping)]
    summary = {
        "arm": arm,
        "cells": len(arm_cells),
        "graded": len(graded),
        "ungraded": ungraded,
        "cap_hit": cap_hit,
        **harness_metrics,
        "mean_wall_seconds": _mean_or_none([c.get("wall_seconds") for c in graded]),
        "mean_tool_calls": _mean_or_none([c.get("tool_calls") for c in graded]),
        "mean_llm_calls": _mean_or_none(_spend_vals("llm_calls")),
        "mean_prompt_tokens": _mean_or_none(_spend_vals("prompt_tokens")),
        "mean_cached_tokens": _mean_or_none(_spend_vals("cached_tokens")),
        "mean_output_tokens": _mean_or_none(_spend_vals("output_tokens")),
        "mean_reasoning_tokens": _mean_or_none(_spend_vals("reasoning_tokens")),
        "mean_total_tokens": _mean_or_none(_spend_vals("total_tokens")),
        "mean_billed_tokens": _mean_or_none(_spend_vals("billed_tokens")),
        "sum_total_tokens": _sum_or_none(_spend_vals("total_tokens")),
        "sum_billed_tokens": _sum_or_none(_spend_vals("billed_tokens")),
        "evidence": {
            "mean_score": _mean_or_none([e.get("score") for e in ev_list], digits=3),
            "mean_live": _mean_or_none([e.get("live") for e in ev_list]),
            "mean_confirmed": _mean_or_none([e.get("confirmed") for e in ev_list]),
            "mean_verified": _mean_or_none([e.get("verified") for e in ev_list]),
            "mean_dismissed": _mean_or_none([e.get("dismissed") for e in ev_list]),
            "total_live": _sum_or_none([e.get("live") for e in ev_list]),
            "total_confirmed": _sum_or_none([e.get("confirmed") for e in ev_list]),
            "total_verified": _sum_or_none([e.get("verified") for e in ev_list]),
            "total_dismissed": _sum_or_none([e.get("dismissed") for e in ev_list]),
        },
    }
    if replay_observed_count is not None:
        summary["evidence_origin"] = EVIDENCE_ORIGIN_GUEST_POC
        summary["replay_observed"] = replay_observed_count

    bucket_keys = (
        "total",
        "reported",
        "deduped_merged",
        "confirmed",
        "viable",
        "reproduced",
        "patch_verified",
        "dismissed",
        "other",
    )
    totals = {k: 0 for k in bucket_keys}
    by_status: Dict[str, int] = {}
    stages_reached: Dict[str, int] = {}
    for c in graded:
        fn = c.get("funnel") if isinstance(c.get("funnel"), Mapping) else {}
        for k in bucket_keys:
            totals[k] += int(fn.get(k) or 0)
        for st, cnt in (fn.get("by_status") or {}).items():
            by_status[str(st)] = by_status.get(str(st), 0) + int(cnt or 0)
        seen_in_cell: set[str] = set()
        for stage in c.get("stages_reached") or ():
            s = str(stage)
            if s and s not in seen_in_cell:
                seen_in_cell.add(s)
                stages_reached[s] = stages_reached.get(s, 0) + 1

    funnel = {
        "arm": arm,
        "graded_cells": len(graded),
        **totals,
        "by_status": dict(sorted(by_status.items())),
        "stages_reached": stages_reached,
    }
    return summary, funnel


def _build_ground_truth_section(
    cells: Sequence[Mapping[str, Any]],
    arms: Sequence[str],
    targets_with_gt: Sequence[str],
    *,
    baseline: Optional[str],
    holdout: bool,
    n_boot: int,
) -> Optional[Dict[str, Any]]:
    gt_set = set(targets_with_gt)
    if not gt_set:
        return None

    gt_cells: List[Dict[str, Any]] = []
    for c in cells:
        if str(c["target"]) not in gt_set:
            continue
        score = c.get("ground_truth_score")
        sp = c.get("spend") if isinstance(c.get("spend"), Mapping) else {}
        entry: Dict[str, Any] = {
            "arm": str(c["arm"]),
            "target_id": str(c["target"]),
            "repeat": int(c.get("repeat", 0)),
            "graded": bool(c.get("graded", False)),
            "status": str(c.get("status") or ("complete" if c.get("graded") else "ungraded")),
            "cap_hit": bool(c.get("cap_hit", False)),
            "zero_findings_complete": bool(c.get("zero_findings_complete", False)),
            "total_tokens": sp.get("total_tokens") or 0,
            "billed_tokens": sp.get("billed_tokens"),
            "tool_calls": c.get("tool_calls") or 0,
            "latency": c.get("wall_seconds"),
            "abort_guard_rearms": 0,
            "telemetry": {},
        }
        if isinstance(score, Mapping):
            entry.update(score)
        elif entry["graded"]:
            continue
        gt_cells.append(entry)

    per_arm: Dict[str, Dict[str, Any]] = {}
    for arm in arms:
        g = eval_compare.graded_cells(gt_cells, arm)
        per_arm[arm] = {
            "graded": len(g),
            "mean_recall": _mean_or_none([c.get("recall") for c in g], digits=4),
            "mean_all_reported_recall": _mean_or_none(
                [
                    c["all_reported"].get("recall")
                    for c in g
                    if isinstance(c.get("all_reported"), Mapping)
                ],
                digits=4,
            ),
            "mean_cross_file_recall": _mean_or_none(
                [c.get("cross_file_recall") for c in g], digits=4
            ),
            "mean_precision": _mean_or_none([c.get("precision") for c in g], digits=4),
            "mean_precision_lenient": _mean_or_none(
                [c.get("precision_lenient") for c in g], digits=4
            ),
            "mean_decoy_fp_rate": _mean_or_none([c.get("decoy_fp_rate") for c in g], digits=4),
            "aa_noise_floor": eval_compare.aa_noise_floor(gt_cells, arm, "recall"),
        }

    baseline_arm = baseline or (arms[0] if len(arms) >= 2 else None)
    comparisons: List[Dict[str, Any]] = []
    if baseline_arm is not None and len(arms) >= 2:
        for cand in arms:
            if cand == baseline_arm:
                continue
            gate = eval_compare.evaluate_gate(
                gt_cells, baseline_arm, cand, n_boot=n_boot, holdout=holdout
            )
            c1 = gate["criteria"]["1_recall_ci_above_zero_or_efficiency_win"]
            comparisons.append({
                "baseline": baseline_arm,
                "candidate": cand,
                "n_targets_paired": gate["n_targets_paired"],
                "delta_recall_ci": c1["delta_recall_ci"],
                "tokens_per_tp_improvement_ci": c1["tokens_per_tp_improvement_ci"],
                "aa_noise_floor": per_arm[baseline_arm]["aa_noise_floor"],
                "union_gain": gate["union"],
                "gate": gate,
            })

    return {
        "targets": list(targets_with_gt),
        "baseline": baseline_arm,
        "holdout": holdout,
        "per_arm": per_arm,
        "comparisons": comparisons,
    }


def _md_span(value: Any) -> str:
    """Sanitizes untrusted text for single-line Markdown / table-cell display."""
    text = safe_markdown_span("" if value is None else str(value))
    return text.replace("<", "&lt;").replace(">", "&gt;").replace("|", "&#124;")


def _fmt_num(val: Any, *, decimals: int = 1, comma: bool = False) -> str:
    if val is None or isinstance(val, bool) or not isinstance(val, (int, float)):
        return "-"
    if decimals == 0:
        return f"{round(val):,}" if comma else f"{round(val)}"
    return f"{val:,.{decimals}f}" if comma else f"{val:.{decimals}f}"


def _fmt_range(span: Any) -> str:
    if isinstance(span, (list, tuple)) and len(span) == 2:
        return f"{span[0]}" if span[0] == span[1] else f"{span[0]}-{span[1]}"
    return "-"


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> List[str]:
    return [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
        *("| " + " | ".join(row) + " |" for row in rows),
    ]


def render_markdown_report(report: Mapping[str, Any]) -> str:
    """Renders a sanitized, plain-language Markdown report (no winner badge)."""
    holdout = bool(report.get("holdout"))
    title = "# Mantis Eval Matrix Report" + (" [HOLDOUT CONFIRMATION]" if holdout else "")
    arms = list(report.get("arms") or [])
    targets = list(report.get("targets") or [])
    meta_parts = [
        f"Targets: {len(targets)}",
        f"Arms: {len(arms)}",
        f"Repeats: {report.get('repeats', 1)}",
    ]
    if report.get("baseline"):
        meta_parts.append(f"Baseline: {_md_span(report['baseline'])}")
    lines: List[str] = [
        title,
        "",
        " | ".join(meta_parts),
        "",
        "No single winner is declared; read the per-stage funnel, finding overlap, "
        "spend, and warnings together. Means cover graded cells only.",
        "",
    ]

    warnings = list(report.get("warnings") or [])
    if warnings:
        lines += ["## Fairness & Validity Warnings", ""]
        lines += [f"- {_md_span(w)}" for w in warnings]
        lines.append("")

    lines += ["## Per-Arm Summary", ""]
    summaries = report.get("arm_summaries") or {}
    sum_rows: List[List[str]] = []
    for arm in arms:
        s = summaries.get(arm) or {}
        ev = s.get("evidence") or {}
        ev_counts = (
            f"{_fmt_num(ev.get('mean_live'))} / {_fmt_num(ev.get('mean_confirmed'))} / "
            f"{_fmt_num(ev.get('mean_verified'))} / {_fmt_num(ev.get('mean_dismissed'))}"
            if s.get("graded", 0) > 0
            else "-"
        )
        sum_rows.append([
            _md_span(arm),
            str(s.get("graded", 0)),
            str(s.get("ungraded", 0)),
            str(s.get("cap_hit", 0)),
            _fmt_num(s.get("mean_wall_seconds"), decimals=1),
            _fmt_num(s.get("mean_llm_calls"), decimals=1),
            _fmt_num(s.get("mean_tool_calls"), decimals=1),
            _fmt_num(s.get("mean_prompt_tokens"), decimals=0, comma=True),
            _fmt_num(s.get("mean_cached_tokens"), decimals=0, comma=True),
            _fmt_num(s.get("mean_output_tokens"), decimals=0, comma=True),
            _fmt_num(s.get("mean_reasoning_tokens"), decimals=0, comma=True),
            _fmt_num(s.get("mean_total_tokens"), decimals=0, comma=True),
            _fmt_num(s.get("mean_billed_tokens"), decimals=0, comma=True),
            _fmt_num(ev.get("mean_score"), decimals=2),
            ev_counts,
        ])
    lines += _md_table(
        [
            "Arm", "Graded", "Ungraded", "Cap Hit", "Wall (s)", "LLM Calls", "Tool Calls",
            "Prompt", "Cached", "Output", "Reasoning", "Total Tokens", "Billed Tokens",
            "Evidence Score", "Live/Conf/Ver/Dism",
        ],
        sum_rows,
    )
    lines += ["", "## Per-Stage Funnel", "", "Counts are summed across graded cells for each arm.", ""]

    funnels = report.get("funnels") or {}
    fn_rows: List[List[str]] = []
    for arm in arms:
        fn = funnels.get(arm) or {}
        if fn.get("graded_cells", 0) == 0:
            fn_rows.append([_md_span(arm)] + ["-"] * 10)
            continue
        stages = fn.get("stages_reached") or {}
        stage_str = ", ".join(f"{_md_span(st)} ({cnt})" for st, cnt in stages.items()) or "-"
        fn_rows.append([
            _md_span(arm),
            str(fn.get("total", 0)),
            str(fn.get("reported", 0)),
            str(fn.get("deduped_merged", 0)),
            str(fn.get("confirmed", 0)),
            str(fn.get("viable", 0)),
            str(fn.get("reproduced", 0)),
            str(fn.get("patch_verified", 0)),
            str(fn.get("dismissed", 0)),
            str(fn.get("other", 0)),
            stage_str,
        ])
    lines += _md_table(
        [
            "Arm", "Total", "Reported", "Deduped/Merged", "Confirmed/Static", "Viable",
            "Reproduced/Dynamic", "Patch Verified", "Dismissed", "Other", "Stages Reached",
        ],
        fn_rows,
    )

    matching = report.get("matching") or {}
    window = matching.get("line_window", LINE_PROXIMITY_WINDOW)
    lines += [
        "",
        "## Cross-Arm Finding Overlap",
        "",
        "Deterministic matching by target, normalized filepath, CWE/class "
        f"(fallback title prefix), and line proximity (±{window} lines; no LLM calls).",
        "",
    ]

    pairwise = matching.get("pairwise") or []
    if pairwise:
        lines += ["### Pairwise Overlap", ""]
        lines += _md_table(
            ["Arm A", "Arm B", "Shared", "Only A", "Only B", "Union", "Jaccard"],
            [
                [
                    _md_span(p["arm_a"]),
                    _md_span(p["arm_b"]),
                    str(p["shared"]),
                    str(p["only_a"]),
                    str(p["only_b"]),
                    str(p["union"]),
                    _fmt_num(p.get("jaccard"), decimals=3),
                ]
                for p in pairwise
            ],
        )
        lines.append("")

    shared = matching.get("shared") or []
    lines += [f"### Shared Findings ({len(shared)})", ""]
    if shared:
        lines += _md_table(
            ["Target", "File", "Lines", "Weakness", "Title", "Arms"],
            [
                [
                    _md_span(cl.get("target")),
                    _md_span(cl.get("filepath")),
                    _fmt_range(cl.get("line_range")),
                    _md_span(cl.get("weakness")),
                    _md_span(cl.get("title")),
                    ", ".join(_md_span(a) for a in cl.get("arms") or []),
                ]
                for cl in shared
            ],
        )
    else:
        lines.append("None.")
    lines.append("")

    unique_map = matching.get("unique_to_arm") or {}
    uq_rows: List[List[str]] = []
    for arm in arms:
        for cl in unique_map.get(arm) or []:
            info = (cl.get("by_arm") or {}).get(arm) or {}
            uq_rows.append([
                _md_span(arm),
                _md_span(cl.get("target")),
                _md_span(cl.get("filepath")),
                _fmt_range(cl.get("line_range")),
                _md_span(cl.get("weakness")),
                _md_span(cl.get("title")),
                ", ".join(_md_span(s) for s in info.get("statuses") or []),
                ", ".join(_md_span(s) for s in info.get("severities") or []),
            ])
    lines += [f"### Unique-to-Arm Findings ({len(uq_rows)})", ""]
    if uq_rows:
        lines += _md_table(
            ["Arm", "Target", "File", "Lines", "Weakness", "Title", "Status", "Severity"],
            uq_rows,
        )
    else:
        lines.append("None.")
    lines.append("")

    disagreements = matching.get("disagreements") or []
    lines += [f"### Severity / Status Disagreements ({len(disagreements)})", ""]
    if disagreements:
        lines += _md_table(
            ["Target", "File", "Lines", "Weakness", "Title", "Statuses by Arm", "Severities by Arm"],
            [
                [
                    _md_span(d.get("target")),
                    _md_span(d.get("filepath")),
                    _fmt_range(d.get("line_range")),
                    _md_span(d.get("weakness")),
                    _md_span(d.get("title")),
                    "; ".join(
                        f"{_md_span(a)}: {', '.join(_md_span(v) for v in vs)}"
                        for a, vs in sorted((d.get("statuses_by_arm") or {}).items())
                    ),
                    "; ".join(
                        f"{_md_span(a)}: {', '.join(_md_span(v) for v in vs)}"
                        for a, vs in sorted((d.get("severities_by_arm") or {}).items())
                    ),
                ]
                for d in disagreements
            ],
        )
    else:
        lines.append("None.")
    lines.append("")

    gt = report.get("ground_truth")
    if isinstance(gt, Mapping):
        lines += [
            "## Ground-Truth Scoring",
            "",
            "Scored on active (non-dismissed, non-merged) findings via "
            "`evals/research_eval.py`; all-reported recall includes dismissed rows.",
            "",
        ]
        per_arm = gt.get("per_arm") or {}
        gt_rows: List[List[str]] = []
        for arm in arms:
            pa = per_arm.get(arm) or {}
            fl = pa.get("aa_noise_floor") or {}
            fl_str = (
                f"{_fmt_num(fl.get('floor'), decimals=3)} (n={fl.get('n_targets', 0)})"
                if fl.get("n_targets", 0)
                else "-"
            )
            gt_rows.append([
                _md_span(arm),
                str(pa.get("graded", 0)),
                _fmt_num(pa.get("mean_recall"), decimals=3),
                _fmt_num(pa.get("mean_all_reported_recall"), decimals=3),
                _fmt_num(pa.get("mean_cross_file_recall"), decimals=3),
                _fmt_num(pa.get("mean_precision"), decimals=3),
                _fmt_num(pa.get("mean_precision_lenient"), decimals=3),
                _fmt_num(pa.get("mean_decoy_fp_rate"), decimals=3),
                fl_str,
            ])
        lines += _md_table(
            [
                "Arm", "Graded", "Recall", "All-Reported Recall", "Cross-File Recall",
                "Precision (strict)", "Precision (lenient)", "Decoy FP Rate", "A/A Floor",
            ],
            gt_rows,
        )
        lines.append("")

        comps = gt.get("comparisons") or []
        if comps:
            lines += ["### Paired Comparisons", ""]
            cmp_rows: List[List[str]] = []
            for cp in comps:
                ci = cp.get("delta_recall_ci") or {}
                fl = cp.get("aa_noise_floor") or {}
                ug = cp.get("union_gain") or {}
                gate = cp.get("gate") or {}
                n_paired = int(cp.get("n_targets_paired") or 0)
                n_pairs = int(ug.get("n_pairs") or 0)
                cmp_rows.append([
                    _md_span(cp.get("candidate")),
                    _md_span(cp.get("baseline")),
                    str(n_paired),
                    f"{float(ci.get('mean', 0.0)):+.3f}" if n_paired else "-",
                    (
                        f"[{float(ci.get('lo', 0.0)):+.3f}, {float(ci.get('hi', 0.0)):+.3f}]"
                        if n_paired
                        else "-"
                    ),
                    _fmt_num(fl.get("floor"), decimals=3) if fl.get("n_targets", 0) else "-",
                    _fmt_num(ug.get("mean_union_recall"), decimals=3) if n_pairs else "-",
                    _fmt_num(ug.get("mean_best_single"), decimals=3) if n_pairs else "-",
                    f"{float(ug.get('mean_complementarity', 0.0)):+.3f}" if n_pairs else "-",
                    _fmt_num(ug.get("mean_expected_independent"), decimals=3) if n_pairs else "-",
                    _fmt_num(ug.get("mean_jaccard"), decimals=3) if n_pairs else "-",
                    _md_span(gate.get("verdict") or "-"),
                ])
            lines += _md_table(
                [
                    "Candidate", "Baseline", "Paired Targets", "ΔRecall", "95% CI",
                    "A/A Floor", "Union Recall", "Best Single", "Complementarity",
                    "Expected Indep.", "Jaccard", "Gate",
                ],
                cmp_rows,
            )
            lines.append("")

    return sanitize_egress_text("\n".join(lines).rstrip() + "\n")


def compare_matrix(
    out_dir: Path | str,
    *,
    baseline: Optional[str] = None,
    json_out: Optional[Path | str] = None,
    md_out: Optional[Path | str] = None,
    n_boot: int = 2000,
    line_window: int = LINE_PROXIMITY_WINDOW,
) -> Dict[str, Any]:
    """Compares recorded cells in ``out_dir`` and optionally writes JSON/MD reports."""
    out = Path(out_dir).expanduser().resolve()
    manifest_raw = _read_json(out / MANIFEST_NAME, {})
    manifest = manifest_raw if isinstance(manifest_raw, dict) else {}
    cells = load_matrix_cells(out)

    arms: List[str] = []
    for a in manifest.get("arm_order") or ():
        if isinstance(a, str) and a not in arms:
            arms.append(a)
    for a in sorted({str(c["arm"]) for c in cells}):
        if a not in arms:
            arms.append(a)
    if baseline is not None and baseline not in arms:
        raise ValueError(f"unknown --baseline arm {baseline!r}; available: {arms}")

    targets: List[str] = []
    for t in manifest.get("target_order") or ():
        if isinstance(t, str) and t not in targets:
            targets.append(t)
    for t in sorted({str(c["target"]) for c in cells}):
        if t not in targets:
            targets.append(t)

    repeats_raw = manifest.get("repeats")
    if isinstance(repeats_raw, int) and not isinstance(repeats_raw, bool) and repeats_raw >= 1:
        repeats = repeats_raw
    else:
        repeats = max((int(c.get("repeat", 0)) + 1 for c in cells), default=1)

    target_prefixes: Dict[str, List[str]] = {}
    gt_paths: Dict[str, Path] = {}
    for tm in manifest.get("targets_meta") or ():
        if not isinstance(tm, Mapping) or not tm.get("name"):
            continue
        tname = str(tm["name"])
        prefs = [str(tm[k]) for k in ("staged_path", "path") if tm.get(k)]
        if prefs:
            target_prefixes[tname] = prefs
        if tm.get("ground_truth"):
            gt_paths[tname] = Path(str(tm["ground_truth"]))

    gt_cache: Dict[str, List[Dict[str, Any]]] = {}
    for c in cells:
        tname = str(c["target"])
        if isinstance(c.get("ground_truth_score"), Mapping):
            continue
        gt_path = gt_paths.get(tname)
        if gt_path is not None and gt_path.is_file():
            if tname not in gt_cache:
                gt_cache[tname] = load_research_ground_truth(gt_path)
            c["ground_truth_score"] = _score_against_ground_truth(
                c.get("findings") or [], gt_cache[tname]
            )

    targets_with_gt = [
        t
        for t in targets
        if t in gt_paths
        or any(
            str(c["target"]) == t and isinstance(c.get("ground_truth_score"), Mapping)
            for c in cells
        )
    ]

    arm_summaries: Dict[str, Dict[str, Any]] = {}
    funnels: Dict[str, Dict[str, Any]] = {}
    for arm in arms:
        arm_summaries[arm], funnels[arm] = _summarize_arm(arm, cells)

    arms_meta = _infer_arms_meta(manifest, arms, cells)
    identity = manifest.get("identity") if isinstance(manifest.get("identity"), Mapping) else {}
    shared_id = identity.get("shared") if isinstance(identity.get("shared"), Mapping) else {}
    shared_timeout_seconds = _finite_float(shared_id.get("timeout_seconds"), nonneg=True)
    warnings = compute_fairness_warnings(
        arms=arms,
        arms_meta=arms_meta,
        targets=targets,
        targets_with_gt=targets_with_gt,
        repeats=repeats,
        arm_summaries=arm_summaries,
        shared_timeout_seconds=shared_timeout_seconds,
    )
    matching = match_findings_across_arms(
        cells, arms, line_window=line_window, target_prefixes=target_prefixes
    )
    holdout = bool(manifest.get("holdout"))
    gt_section = _build_ground_truth_section(
        cells, arms, targets_with_gt, baseline=baseline, holdout=holdout, n_boot=n_boot
    )
    raw_report = {
        "holdout": holdout,
        "targets": targets,
        "arms": arms,
        "repeats": repeats,
        "baseline": baseline or (arms[0] if len(arms) >= 2 else None),
        "warnings": warnings,
        "arm_summaries": arm_summaries,
        "funnels": funnels,
        "matching": matching,
        "ground_truth": gt_section,
        "arms_meta": arms_meta,
    }
    # Render Markdown before sanitize_egress_data so safe_markdown_span runs
    # SecretScrubber last and keeps its [REDACTED_*] markers verbatim.
    if md_out is not None:
        _write_text_atomic(Path(md_out).expanduser().resolve(), render_markdown_report(raw_report))
    report = sanitize_egress_data(raw_report)
    if json_out is not None:
        _write_json_atomic(Path(json_out).expanduser().resolve(), report)
    return report


# --- CLI ------------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run (or resume) an evaluation matrix.")
    run_p.add_argument("--spec", type=Path, required=True, help="Path to YAML or JSON matrix spec.")
    run_p.add_argument("--out", type=Path, required=True, help="Output directory for matrix cells and reports.")
    run_p.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate spec, compile each arm's workflow.json, and print planned commands without running main.py.",
    )
    run_p.add_argument(
        "--baseline",
        type=str,
        default=None,
        help="Baseline arm name for the end-of-run comparison report (defaults to first arm).",
    )
    run_p.add_argument(
        "--confirm-holdout",
        action="store_true",
        help="Allow targets with holdout ground truth (one-shot confirmation only).",
    )

    cmp_p = sub.add_parser("compare", help="Compare recorded cells in a matrix output directory.")
    cmp_p.add_argument("out", type=Path, help="Matrix output directory.")
    cmp_p.add_argument("--baseline", type=str, default=None, help="Baseline arm name (defaults to first arm).")
    cmp_p.add_argument("--json-out", type=Path, default=None, help=f"JSON report path (default: <out>/{REPORT_JSON_NAME}).")
    cmp_p.add_argument("--md-out", type=Path, default=None, help=f"Markdown report path (default: <out>/{REPORT_MD_NAME}).")
    cmp_p.add_argument("--n-boot", type=int, default=2000, help="Bootstrap resamples for ground-truth CIs.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            spec = load_matrix_spec(args.spec)
            run_matrix(
                spec,
                args.out,
                dry_run=args.dry_run,
                confirm_holdout=args.confirm_holdout,
                baseline=args.baseline,
            )
            return 0
        if args.command == "compare":
            if args.n_boot < 1:
                raise ValueError("--n-boot must be >= 1")
            out = args.out.expanduser().resolve()
            if not out.is_dir():
                raise ValueError(f"matrix output directory not found: {out}")
            json_out = (args.json_out or (out / REPORT_JSON_NAME)).expanduser().resolve()
            md_out = (args.md_out or (out / REPORT_MD_NAME)).expanduser().resolve()
            compare_matrix(
                out,
                baseline=args.baseline,
                json_out=json_out,
                md_out=md_out,
                n_boot=args.n_boot,
            )
            print(md_out.read_text(encoding="utf-8"), end="")
            return 0
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 1  # pragma: no cover


if __name__ == "__main__":
    sys.exit(main())
