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

"""Sandboxed-harness spec parsing, preconditions, and metadata for ``evals.matrix``."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
import os
import re
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

from core.budget import (
    BudgetConfig,
    parse_duration_seconds,
    parse_token_budget,
)

if TYPE_CHECKING:  # pragma: no cover
    from evals.matrix import ArmSpec, MatrixSpec

__all__ = ["get_ignored_pin_stages"]

_HARNESS_KEYS = frozenset({
    "mode",
    "image",
    "command",
    "protocols",
    "allowed_models",
    "include_skills",
    "verify",
    "verify_token_reserve",
    "regression_test_cmd",
})
_VALID_HARNESS_MODES: Tuple[str, ...] = ("pipeline", "sandboxed")
_VALID_HARNESS_VERIFY: Tuple[str, ...] = ("replay+judge", "replay")
_DISALLOWED_SANDBOXED_SCAN_MODES: frozenset[str] = frozenset({
    "file-by-file",
    "uncovered",
    "cross-functional",
    "changed",
})
_SANDBOXED_CHECKED_LONG_FLAGS: frozenset[str] = frozenset({
    "--sandbox",
    "--no-budget",
    "--objective",
    "--probe",
    "--probe-llm",
    "--interactive",
    "--parallel",
    "--passes",
    "--scan-mode",
    "--api-base",
    "--token-budget",
    "--max-tokens",
    "--max-llm-calls",
    "--max-time",
})
_SANDBOXED_BUNDLED_SANDBOX_RE = re.compile(r"^-y+s")


def _parse_harness(val: Any, where: str) -> Optional[Dict[str, Any]]:
    """Validates an optional ``arm.harness`` mapping (partial overrides allowed)."""
    if val is None:
        return None
    if not isinstance(val, Mapping):
        raise ValueError(f"{where} must be a mapping, got {type(val).__name__}")
    unknown = sorted(str(k) for k in val if k not in _HARNESS_KEYS)
    if unknown:
        raise ValueError(f"{where}: unknown key(s) {unknown}; allowed: {sorted(_HARNESS_KEYS)}")
    out: Dict[str, Any] = {str(k): copy.deepcopy(v) for k, v in val.items()}

    if "mode" in out:
        mode = out["mode"]
        if not isinstance(mode, str) or mode not in _VALID_HARNESS_MODES:
            raise ValueError(
                f"{where}.mode: invalid value {mode!r}; expected one of {list(_VALID_HARNESS_MODES)}"
            )
        if mode != "sandboxed":
            extra_fields = sorted(set(out) - {"mode"})
            if extra_fields:
                raise ValueError(
                    f"{where} fields {extra_fields} are only valid when "
                    f"mode='sandboxed' (got mode={mode!r})"
                )
    if "image" in out and out["image"] is not None:
        image = out["image"]
        if (
            not isinstance(image, str)
            or not image
            or image.startswith("-")
            or "\x00" in image
            or any(ch.isspace() for ch in image)
        ):
            raise ValueError(
                f"{where}.image must be a non-empty string without whitespace, NUL, "
                f"or a leading '-', got {image!r}"
            )
    if "command" in out:
        cmd = out["command"]
        if not isinstance(cmd, list) or not cmd:
            raise ValueError(f"{where}.command must be a non-empty list of strings")
        for i, item in enumerate(cmd):
            if not isinstance(item, str) or not item or "\x00" in item:
                raise ValueError(f"{where}.command[{i}] must be a non-empty string without NUL")
        if not os.path.isabs(cmd[0]) or "=" in cmd[0]:
            raise ValueError(
                f"{where}.command[0] must be an absolute path without '=', got {cmd[0]!r}"
            )
    if "protocols" in out and out["protocols"] is not None:
        protos = out["protocols"]
        if not isinstance(protos, list) or not protos:
            raise ValueError(f"{where}.protocols must be a non-empty list of strings or null")
        for i, item in enumerate(protos):
            if not isinstance(item, str) or not item:
                raise ValueError(f"{where}.protocols[{i}] must be a non-empty string")
    if "allowed_models" in out and out["allowed_models"] is not None:
        models = out["allowed_models"]
        if not isinstance(models, list) or not models:
            raise ValueError(f"{where}.allowed_models must be a non-empty list of strings or null")
        for i, item in enumerate(models):
            if not isinstance(item, str) or not item.strip() or "\x00" in item:
                raise ValueError(
                    f"{where}.allowed_models[{i}] must be a non-empty string without NUL"
                )
    if "include_skills" in out and not isinstance(out["include_skills"], bool):
        raise ValueError(f"{where}.include_skills must be a boolean, got {out['include_skills']!r}")
    if "verify" in out:
        verify = out["verify"]
        if not isinstance(verify, str) or verify not in _VALID_HARNESS_VERIFY:
            raise ValueError(
                f"{where}.verify: invalid value {verify!r}; "
                f"expected one of {list(_VALID_HARNESS_VERIFY)}"
            )
    if "verify_token_reserve" in out and out["verify_token_reserve"] is not None:
        reserve = out["verify_token_reserve"]
        if isinstance(reserve, bool) or not isinstance(reserve, int) or reserve < 0:
            raise ValueError(
                f"{where}.verify_token_reserve must be an integer >= 0, got {reserve!r}"
            )
    if "regression_test_cmd" in out and out["regression_test_cmd"] is not None:
        reg_cmd = out["regression_test_cmd"]
        if not isinstance(reg_cmd, str) or not reg_cmd.strip() or "\x00" in reg_cmd:
            raise ValueError(
                f"{where}.regression_test_cmd must be a non-empty string without NUL or null"
            )
    return out


def _apply_arm_harness_config(
    cfg: Dict[str, Any],
    arm_harness: Optional[Mapping[str, Any]],
    *,
    arm_name: str,
) -> None:
    """Merges an optional ``arm.harness`` override into ``cfg`` and validates it."""
    if arm_harness is not None:
        parsed_harness = _parse_harness(arm_harness, f"arm '{arm_name}'.harness") or {}
        base_harness_raw = cfg.get("harness")
        if base_harness_raw is not None and not isinstance(base_harness_raw, dict):
            raise ValueError(f"arm '{arm_name}': workflow 'config.harness' must be a JSON object")
        base_harness = base_harness_raw or {}
        if parsed_harness.get("mode") == "pipeline" and base_harness.get("mode") == "sandboxed":
            cfg["harness"] = dict(parsed_harness)
        else:
            cfg["harness"] = {**base_harness, **parsed_harness}
    if cfg.get("harness") is not None:
        from core.graph_loader import HarnessConfig

        try:
            HarnessConfig.model_validate(cfg["harness"])
        except ValueError as exc:
            raise ValueError(f"arm '{arm_name}': invalid config.harness: {exc}") from exc


def _active_sandboxed_stage_ids(cfg: Mapping[str, Any]) -> Optional[frozenset[str]]:
    """Returns active host LLM stage IDs for a sandboxed config, or ``None`` for pipeline."""
    from core.graph_loader import TAIL_LLM_STAGE_IDS, is_sandboxed_config

    if not is_sandboxed_config(cfg):
        return None
    harness = cfg.get("harness")
    verify = (
        str(harness.get("verify") or "replay+judge")
        if isinstance(harness, Mapping)
        else "replay+judge"
    )
    if verify == "replay":
        return frozenset()
    return TAIL_LLM_STAGE_IDS


def _validate_sandboxed_arm_stages(
    arm_name: str,
    stages: Mapping[str, Any],
    active_stages: frozenset[str],
) -> None:
    """Rejects ``arm.stages`` targeting stages inactive in sandboxed harness mode."""
    if not active_stages:
        raise ValueError(
            f"arm '{arm_name}'.stages is not allowed in sandboxed harness mode when "
            f"verify='replay' (got {sorted(stages)})"
        )
    bad_arm_stages = sorted(nid for nid in stages if nid not in active_stages)
    if bad_arm_stages:
        raise ValueError(
            f"arm '{arm_name}'.stages in sandboxed harness mode may only target host "
            f"tail stages {sorted(active_stages)}; rejected: {bad_arm_stages}"
        )


def get_ignored_pin_stages(
    workflow: Mapping[str, Any],
    pin_stages: Mapping[str, Any],
) -> List[str]:
    """Returns sorted ``shared.pin_stages`` keys that are inactive on a sandboxed arm."""
    if not pin_stages:
        return []
    cfg = workflow.get("config") if isinstance(workflow.get("config"), Mapping) else {}
    active = _active_sandboxed_stage_ids(cfg)
    if active is None:
        return []
    return sorted(str(nid) for nid in pin_stages if str(nid) not in active)


def _has_cli_flag(args: Sequence[str], flag: str) -> bool:
    for item in args:
        if item == "--":
            break
        if item == flag or item.startswith(f"{flag}="):
            return True
    return False


def _extract_last_cli_value(
    args: Sequence[str],
    long_flags: str | Sequence[str],
    *,
    short_flag: Optional[str] = None,
    where: str,
) -> Optional[str]:
    """Returns the last value for ``long_flags`` (or ``short_flag``) before ``--``."""
    names = (long_flags,) if isinstance(long_flags, str) else tuple(long_flags)
    value: Optional[str] = None
    i = 0
    while i < len(args):
        item = args[i]
        if item == "--":
            break
        if item in names or (short_flag is not None and item == short_flag):
            if i + 1 >= len(args):
                raise ValueError(f"{where}: flag {item!r} requires a value")
            value = args[i + 1]
            i += 2
            continue
        matched_eq = next((n for n in names if item.startswith(f"{n}=")), None)
        if matched_eq is not None:
            value = item[len(matched_eq) + 1 :]
            i += 1
            continue
        if short_flag is not None and item.startswith(f"{short_flag}="):
            value = item[len(short_flag) + 1 :]
            i += 1
            continue
        if short_flag is not None and item.startswith(short_flag) and len(item) > len(short_flag):
            value = item[len(short_flag) :]
            i += 1
            continue
        i += 1
    return value


def _parse_workflow_budget(workflow: Mapping[str, Any], *, where: str) -> BudgetConfig:
    """Parses workflow budget matching ``graph_loader.py`` (top-level dict, then ``config.budget``)."""
    cfg = workflow.get("config") if isinstance(workflow.get("config"), Mapping) else {}
    raw_budget = workflow.get("budget")
    if raw_budget is None:
        raw_budget = cfg.get("budget")
    if raw_budget is None:
        return BudgetConfig()
    if not isinstance(raw_budget, Mapping):
        raise ValueError(f"{where}: workflow budget must be a JSON object")
    if not raw_budget:
        return BudgetConfig()
    for key in ("max_wall_clock_seconds", "max_time", "max_tokens", "token_budget", "max_llm_calls"):
        if isinstance(raw_budget.get(key), bool):
            raise ValueError(f"{where}: budget.{key} must not be a boolean")
    try:
        return BudgetConfig.from_dict(dict(raw_budget))
    except (ValueError, TypeError, OverflowError) as exc:
        raise ValueError(f"{where}: invalid workflow budget: {exc}") from exc


def _resolve_effective_wall_seconds(
    workflow: Mapping[str, Any],
    extra_args: Sequence[str],
    *,
    where: str,
    wf_budget: Optional[BudgetConfig] = None,
) -> float:
    budget = _parse_workflow_budget(workflow, where=where) if wf_budget is None else wf_budget
    raw_max_time = _extract_last_cli_value(extra_args, "--max-time", where=where)
    if raw_max_time is None:
        return float(budget.max_wall_clock_seconds)
    try:
        return float(parse_duration_seconds(raw_max_time))
    except (ValueError, TypeError, OverflowError) as exc:
        raise ValueError(f"{where}: invalid --max-time {raw_max_time!r}: {exc}") from exc


def _validate_sandboxed_flag_syntax(combined_extra: Sequence[str], *, where: str) -> None:
    """Rejects bundled ``-ys`` and abbreviated checked long flags before ``--``."""
    for item in combined_extra:
        if item == "--":
            break
        if _SANDBOXED_BUNDLED_SANDBOX_RE.match(item) is not None:
            raise ValueError(
                f"{where}: bundled short flag {item!r} is not allowed on sandboxed arms; "
                "pass -y and --sandbox separately"
            )
        token = item.split("=", 1)[0]
        if (
            token.startswith("--")
            and len(token) > 2
            and token not in _SANDBOXED_CHECKED_LONG_FLAGS
            and any(flag.startswith(token) for flag in _SANDBOXED_CHECKED_LONG_FLAGS)
        ):
            raise ValueError(
                f"{where}: abbreviated flag {item!r} is not allowed on sandboxed arms; "
                "spell out the full flag name"
            )


def _validate_sandboxed_runtime_flags(
    combined_extra: Sequence[str],
    cfg: Mapping[str, Any],
    spec: MatrixSpec,
    *,
    env: Mapping[str, str],
    valid_scan_modes: Sequence[str],
    where: str,
) -> None:
    """Validates sandbox, CLI flag, scan-mode, endpoint, and mTLS preconditions."""
    from core.llm_forwarder import ForwarderConfigError, check_no_mtls_env

    if env.get("MANTIS_ALLOW_SANDBOX_DOWNGRADE") == "1":
        raise ValueError(
            f"{where}: MANTIS_ALLOW_SANDBOX_DOWNGRADE=1 is forbidden in sandboxed harness mode"
        )

    sb_cfg = cfg.get("sandbox") if isinstance(cfg.get("sandbox"), Mapping) else {}
    eff_sandbox = str(sb_cfg.get("type") or "static-only")
    cli_sandbox = _extract_last_cli_value(combined_extra, "--sandbox", short_flag="-s", where=where)
    if cli_sandbox is not None:
        eff_sandbox = cli_sandbox
    if eff_sandbox != "gvisor":
        raise ValueError(
            f"{where}: sandboxed harness mode requires sandbox='gvisor' in v1 (got {eff_sandbox!r})"
        )

    if _has_cli_flag(combined_extra, "--no-budget"):
        raise ValueError(f"{where}: --no-budget is forbidden in sandboxed harness mode")

    cli_objective = _extract_last_cli_value(combined_extra, "--objective", where=where)
    if cli_objective is not None:
        raise ValueError(f"{where}: --objective is not supported in sandboxed harness mode")

    if _has_cli_flag(combined_extra, "--probe") or _has_cli_flag(combined_extra, "--probe-llm"):
        raise ValueError(
            f"{where}: --probe/--probe-llm is not supported in sandboxed harness mode "
            "(zero-dispatch startup)"
        )
    if str(env.get("MANTIS_PROBE_LLM", "") or "").strip().lower() in ("1", "true", "yes"):
        raise ValueError(
            f"{where}: MANTIS_PROBE_LLM is forbidden in sandboxed harness mode "
            "(zero-dispatch startup)"
        )
    if _has_cli_flag(combined_extra, "--interactive"):
        raise ValueError(f"{where}: --interactive is not supported in sandboxed harness mode")

    eff_parallel = spec.shared.parallel if spec.shared.parallel is not None else 1
    cli_parallel = _extract_last_cli_value(combined_extra, "--parallel", where=where)
    if cli_parallel is not None:
        try:
            eff_parallel = int(cli_parallel)
        except ValueError as exc:
            raise ValueError(f"{where}: invalid --parallel {cli_parallel!r}") from exc
    if eff_parallel != 1:
        raise ValueError(
            f"{where}: sandboxed harness mode requires parallel=1 (got {eff_parallel})"
        )

    eff_passes = 1
    cli_passes = _extract_last_cli_value(combined_extra, "--passes", where=where)
    if cli_passes is not None:
        try:
            eff_passes = int(cli_passes)
        except ValueError as exc:
            raise ValueError(f"{where}: invalid --passes {cli_passes!r}") from exc
    if eff_passes != 1:
        raise ValueError(
            f"{where}: sandboxed harness mode requires passes=1 (got {eff_passes})"
        )

    eff_scan_mode = spec.shared.scan_mode
    cli_scan_mode = _extract_last_cli_value(combined_extra, "--scan-mode", where=where)
    if cli_scan_mode is not None:
        eff_scan_mode = cli_scan_mode
    if eff_scan_mode not in valid_scan_modes or eff_scan_mode in _DISALLOWED_SANDBOXED_SCAN_MODES:
        raise ValueError(
            f"{where}: sandboxed harness mode requires scan_mode='whole' or a single-file "
            f"target (got {eff_scan_mode!r})"
        )
    if eff_scan_mode != "whole" and not all(t.path.is_file() for t in spec.targets):
        raise ValueError(
            f"{where}: sandboxed harness mode requires scan_mode='whole' for directory "
            f"targets in evals.matrix (got {eff_scan_mode!r})"
        )

    cli_api_base = _extract_last_cli_value(combined_extra, "--api-base", where=where)
    for base_cand in (cli_api_base, cfg.get("api_base"), env.get("LLM_API_BASE")):
        if str(base_cand or "").strip():
            raise ValueError(
                f"{where}: custom api_base / LLM_API_BASE is not supported in sandboxed "
                "harness mode v1 (upstream URLs are pinned to official endpoints)"
            )

    try:
        check_no_mtls_env(env)
    except ForwarderConfigError as exc:
        raise ValueError(f"{where}: {exc} in sandboxed harness mode") from exc


def _validate_sandboxed_budget_limits(
    compiled: Mapping[str, Any],
    harness: Mapping[str, Any],
    combined_extra: Sequence[str],
    spec: MatrixSpec,
    *,
    where: str,
) -> List[str]:
    """Validates effective guest budget limits and returns timeout-headroom advisories."""
    from core.harness_runner import compute_guest_limits

    wf_budget = _parse_workflow_budget(compiled, where=where)
    eff_tokens = (
        spec.shared.token_budget if spec.shared.token_budget is not None else wf_budget.max_tokens
    )
    cli_tokens = _extract_last_cli_value(
        combined_extra, ("--token-budget", "--max-tokens"), where=where
    )
    if cli_tokens is not None:
        try:
            eff_tokens = parse_token_budget(cli_tokens)
        except (ValueError, TypeError, OverflowError) as exc:
            raise ValueError(f"{where}: invalid --token-budget {cli_tokens!r}: {exc}") from exc

    eff_calls = (
        spec.shared.max_llm_calls
        if spec.shared.max_llm_calls is not None
        else wf_budget.max_llm_calls
    )
    cli_calls = _extract_last_cli_value(combined_extra, "--max-llm-calls", where=where)
    if cli_calls is not None:
        try:
            eff_calls = int(cli_calls)
        except ValueError as exc:
            raise ValueError(f"{where}: invalid --max-llm-calls {cli_calls!r}") from exc

    eff_wall = _resolve_effective_wall_seconds(
        compiled, combined_extra, where=where, wf_budget=wf_budget
    )

    verify_mode = str(harness.get("verify") or "replay+judge")
    verify_token_reserve = harness.get("verify_token_reserve")
    try:
        compute_guest_limits(
            max_tokens=eff_tokens,
            max_llm_calls=eff_calls,
            max_wall_clock_seconds=eff_wall,
            accumulated_tokens=0,
            verify=verify_mode,
            verify_token_reserve=verify_token_reserve,
        )
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"{where}: invalid sandboxed budget/limits: {exc} "
            "(set --max-time in extra_args or budget.max_wall_clock_seconds to a positive "
            "value < 22200s; evals.matrix does not silently auto-cap budgets)"
        ) from exc

    advisories: List[str] = []
    if eff_wall >= spec.shared.timeout_seconds:
        advisories.append(
            f"{where}: effective max_wall_clock_seconds ({eff_wall:g}s) >= "
            f"shared.timeout_seconds ({spec.shared.timeout_seconds:g}s); set timeout_seconds "
            "above --max-time so Mantis can pause and clear pending before the outer timeout kills it"
        )
    return advisories


def _validate_sandboxed_arm_preconditions(
    arm: ArmSpec,
    compiled: Mapping[str, Any],
    spec: MatrixSpec,
    *,
    env: Mapping[str, str],
    valid_scan_modes: Sequence[str],
) -> List[str]:
    """Fails fast on invalid sandboxed-arm preconditions (including ``--dry-run``).

    Returns advisory warning strings (e.g. missing outer-timeout headroom).
    """
    where = f"arm '{arm.name}'"
    cfg = compiled.get("config") if isinstance(compiled.get("config"), Mapping) else {}
    harness = cfg.get("harness") if isinstance(cfg.get("harness"), Mapping) else {}
    combined_extra = (*spec.shared.extra_args, *arm.extra_args)
    _validate_sandboxed_flag_syntax(combined_extra, where=where)
    _validate_sandboxed_runtime_flags(
        combined_extra,
        cfg,
        spec,
        env=env,
        valid_scan_modes=valid_scan_modes,
        where=where,
    )
    return _validate_sandboxed_budget_limits(
        compiled, harness, combined_extra, spec, where=where
    )


def _normalize_harness_meta(raw_harness: Mapping[str, Any]) -> Dict[str, Any]:
    """Normalizes a sandboxed ``config.harness`` dict for ``arms_meta`` and manifest identity."""
    from core.graph_loader import DEFAULT_HARNESS_COMMAND, HarnessConfig

    try:
        parsed = HarnessConfig.model_validate(dict(raw_harness))
        return {
            "mode": "sandboxed",
            "image": parsed.image,
            "command": list(parsed.command),
            "protocols": list(parsed.protocols) if parsed.protocols is not None else ["gemini"],
            "allowed_models": (
                list(parsed.allowed_models) if parsed.allowed_models is not None else None
            ),
            "include_skills": bool(parsed.include_skills),
            "verify": parsed.verify,
            "verify_token_reserve": parsed.verify_token_reserve,
            "regression_test_cmd": parsed.regression_test_cmd,
        }
    except ValueError:
        cmd = raw_harness.get("command")
        protos = raw_harness.get("protocols")
        allowed = raw_harness.get("allowed_models")
        return {
            "mode": "sandboxed",
            "image": raw_harness.get("image"),
            "command": list(cmd) if isinstance(cmd, list) else list(DEFAULT_HARNESS_COMMAND),
            "protocols": list(protos) if isinstance(protos, list) else ["gemini"],
            "allowed_models": list(allowed) if isinstance(allowed, list) else None,
            "include_skills": bool(raw_harness.get("include_skills", False)),
            "verify": str(raw_harness.get("verify") or "replay+judge"),
            "verify_token_reserve": raw_harness.get("verify_token_reserve"),
            "regression_test_cmd": raw_harness.get("regression_test_cmd"),
        }


def _slice_sandboxed_meta_nodes(
    workflow: Mapping[str, Any],
    cfg: Mapping[str, Any],
    nodes: List[Any],
) -> Tuple[Optional[Dict[str, Any]], List[Any]]:
    """Returns ``(harness_meta, active_nodes)`` for sandboxed configs, or ``(None, nodes)``."""
    from core.graph_loader import TAIL_LLM_STAGE_IDS, is_sandboxed_config, slice_tail_workflow

    if not is_sandboxed_config(cfg):
        return None, nodes
    raw_harness = cfg.get("harness")
    harness_meta = _normalize_harness_meta(raw_harness if isinstance(raw_harness, Mapping) else {})
    if harness_meta["verify"] == "replay":
        return harness_meta, []
    try:
        sliced = slice_tail_workflow(workflow, include_reporter=False)["nodes"]
    except ValueError:
        sliced = [
            {**n, "fork_from": None}
            for n in nodes
            if isinstance(n, Mapping) and n.get("id") in TAIL_LLM_STAGE_IDS
        ]
    return harness_meta, sliced


def _is_sandboxed_meta(meta: Mapping[str, Any]) -> bool:
    harness = meta.get("harness")
    return isinstance(harness, Mapping) and harness.get("mode") == "sandboxed"
