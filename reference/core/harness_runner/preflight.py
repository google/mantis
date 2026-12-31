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

"""Side-effect-free pre-launch validation and planning for sandboxed runs.

Implements steps 1-4 of ``run_sandboxed_harness`` (static config checks,
blocking ``pending``/``ledger_incomplete`` attempt refusal, budget and deadline
resolution, pinned route/compaction/prior-finding/binary setup) plus the
hardened gVisor sandbox preflight helper.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import sqlite3
from typing import Any, Callable, Mapping, Optional

from core.antigravity_backend import resolve_antigravity_compaction_threshold
from core.config import resolve_input_token_cap
from core.database import get_blocking_harness_attempts
from core.environments.gvisor_launch import (
    GvisorLaunchError,
    resolve_gatekeeper_binary,
)
from core.environments.harness import GvisorHarnessSandbox, HarnessSandboxError
from core.harness_bundle import EVIDENCE_ORIGIN_GUEST_POC
from core.harness_runner.artifacts import (
    find_pending_markers,
    load_prior_findings,
    resolve_artifact_paths,
)
from core.harness_runner.contract import (
    AttemptPaths,
    DISALLOWED_SCAN_MODES,
    EXIT_BUDGET_PAUSE,
    MAX_TOKEN_LIMIT,
    MIN_OUTPUT_TOKENS,
    RUN_ID_RE,
    SandboxedRunResult,
    cache_discount_to_ppm,
    compute_guest_limits,
    log_err,
    mark_ctrl_ledger_incomplete,
)
from core.harness_runner.routes import (
    _normalize_harness_config,
    _resolve_reasoning_effort,
    build_routes,
    resolve_sandboxed_gvisor_settings,
)
from core.llm_forwarder import ForwardRoute, ForwarderConfigError, check_no_mtls_env
from core.paths import resolve_db_path, validate_scan_target


@dataclass(frozen=True)
class StaticInputs:
    resolved_target: Path
    clean_scan_mode: str
    sb_runtime: str
    sb_tool: Optional[str]
    sb_timeout: int
    resources: Any
    harness_cfg: dict[str, Any]
    resolved_db: str
    paths: AttemptPaths


@dataclass(frozen=True)
class BudgetPlan:
    max_tokens: int
    max_llm_calls: int
    limits: dict[str, Any]
    cache_discount_ppm: int
    input_token_cap: Optional[int]
    run_start: float
    run_deadline: float
    guest_deadline: float


@dataclass(frozen=True)
class RunPlan:
    run_id: str
    attempt_id: str
    harness_dir_rel: str
    inputs: StaticInputs
    budget: BudgetPlan
    effort: Optional[str]
    gk_routes: list[dict[str, Any]]
    fwd_routes: list[ForwardRoute]
    default_raw_model: str
    default_bare_model: str
    bare_allowed: list[str]
    resolved_allowed: list[str]
    compaction_threshold: int
    prior_findings: list[dict[str, Any]]
    gk_path: Path
    gk_sha256: str


def _early_result(
    attempt_id: str,
    initial_fp: str,
    exit_code: int,
    *,
    pause_trigger: str = "",
    ledger_incomplete: bool = False,
) -> SandboxedRunResult:
    return SandboxedRunResult(
        exit_code=exit_code,
        attempt_id=attempt_id,
        attempt_dir=None,
        harness_dir_rel="",
        harness_fingerprint=initial_fp,
        pause_trigger=pause_trigger,
        tripwire_killed=False,
        ledger_incomplete=ledger_incomplete,
        tool_calls=0,
        pending_ready_to_clear=False,
        pending_path=None,
        evidence_origin=EVIDENCE_ORIGIN_GUEST_POC,
    )


def _validate_static_inputs(
    *,
    target_path: Path,
    db_path: str,
    run_id: str,
    attempt_id: str,
    scan_mode: str,
    config: Mapping[str, Any],
    spend_report_path: str,
) -> Optional[StaticInputs]:
    """Step 1: static validation and fail-closed pre-checks (no side effects)."""
    if not isinstance(run_id, str) or RUN_ID_RE.fullmatch(run_id) is None:
        log_err(f"Invalid run_id for sandboxed harness: {run_id!r}")
        return None

    resolved_target, target_err = validate_scan_target(target_path)
    if resolved_target is None:
        log_err(target_err)
        return None
    target_is_file = resolved_target.is_file()

    clean_scan_mode = str(scan_mode or "").strip()
    if clean_scan_mode in DISALLOWED_SCAN_MODES or (
        clean_scan_mode != "whole" and not target_is_file
    ):
        log_err(
            f"Sandboxed harness requires scan_mode='whole' or a single-file target "
            f"(got scan_mode={clean_scan_mode!r})."
        )
        return None

    if os.environ.get("MANTIS_ALLOW_SANDBOX_DOWNGRADE") == "1":
        log_err("MANTIS_ALLOW_SANDBOX_DOWNGRADE=1 is forbidden in sandboxed harness mode.")
        return None

    try:
        sb_runtime, sb_tool, sb_timeout, resources = (
            resolve_sandboxed_gvisor_settings(config)
        )
        check_no_mtls_env()
        harness_cfg = _normalize_harness_config(config)
        resolved_db = resolve_db_path(db_path)
        paths = resolve_artifact_paths(
            resolved_db=resolved_db,
            spend_report_path=spend_report_path,
            target_real=resolved_target,
            run_id=run_id,
            attempt_id=attempt_id,
        )
    except (ValueError, OSError, ForwarderConfigError, GvisorLaunchError, TypeError) as exc:
        log_err(f"Configuration rejected: {exc}")
        return None

    return StaticInputs(
        resolved_target=resolved_target,
        clean_scan_mode=clean_scan_mode,
        sb_runtime=sb_runtime,
        sb_tool=sb_tool,
        sb_timeout=sb_timeout,
        resources=resources,
        harness_cfg=harness_cfg,
        resolved_db=resolved_db,
        paths=paths,
    )


def _check_blocking_attempts(
    *,
    resolved_db: str,
    base_dir: Path,
    run_id: str,
    budget_controller: Any,
) -> bool:
    """Step 2: returns True iff no blocking DB rows or pending markers exist."""
    try:
        blocking_rows = get_blocking_harness_attempts(resolved_db, run_id)
        blocking_files = find_pending_markers(base_dir, run_id)
        db_base_dir = Path(resolved_db).parent
        if os.path.realpath(str(db_base_dir)) != os.path.realpath(str(base_dir)):
            blocking_files = sorted(
                {*blocking_files, *find_pending_markers(db_base_dir, run_id)}
            )
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        budget_controller.pause_trigger = "ledger_incomplete"
        mark_ctrl_ledger_incomplete(budget_controller)
        log_err(f"Failed to inspect harness attempt state: {exc}")
        return False
    if blocking_rows or blocking_files:
        budget_controller.pause_trigger = "ledger_incomplete"
        mark_ctrl_ledger_incomplete(budget_controller)
        log_err(
            f"Refusing sandboxed run for run_id={run_id!r}: found "
            f"{len(blocking_rows)} blocking DB attempt(s) and "
            f"{len(blocking_files)} pending marker file(s) (pending/ledger_incomplete)."
        )
        return False
    return True


def _resolve_budget_plan(
    *,
    attempt_id: str,
    initial_fp: str,
    harness_cfg: Mapping[str, Any],
    budget_controller: Any,
    monotonic: Callable[[], float],
) -> BudgetPlan | SandboxedRunResult:
    """Step 3: budget limits, cache discount, and pre-launch exhaustion skips."""
    bcfg = getattr(budget_controller, "config", None)
    if bcfg is None:
        log_err("budget_controller.config is required in sandboxed harness mode.")
        return _early_result(attempt_id, initial_fp, 1)
    try:
        max_tokens = bcfg.max_tokens
        max_llm_calls = bcfg.max_llm_calls
        max_wall = bcfg.max_wall_clock_seconds
        accumulated = int(getattr(budget_controller, "accumulated_tokens", 0))
        limits = compute_guest_limits(
            max_tokens=max_tokens,
            max_llm_calls=max_llm_calls,
            max_wall_clock_seconds=max_wall,
            accumulated_tokens=accumulated,
            verify=harness_cfg["verify"],
            verify_token_reserve=harness_cfg["verify_token_reserve"],
        )
        cache_discount_ppm = cache_discount_to_ppm(getattr(bcfg, "cache_discount", 0.1))
        input_token_cap = resolve_input_token_cap()
        if input_token_cap is not None and not (1 <= int(input_token_cap) <= MAX_TOKEN_LIMIT):
            raise ValueError(
                f"MANTIS_MAX_INPUT_TOKENS ({input_token_cap}) must be in 1..{MAX_TOKEN_LIMIT}."
            )
    except (ValueError, TypeError) as exc:
        log_err(f"Budget configuration rejected: {exc}")
        return _early_result(attempt_id, initial_fp, 1)

    if limits["guest_token_limit"] < MIN_OUTPUT_TOKENS:
        budget_controller.pause_trigger = "token_budget"
        log_err(
            f"Skipping guest launch: guest_token_limit ({limits['guest_token_limit']}) "
            f"< MIN_OUTPUT_TOKENS ({MIN_OUTPUT_TOKENS})."
        )
        return _early_result(
            attempt_id, initial_fp, EXIT_BUDGET_PAUSE, pause_trigger="token_budget"
        )

    run_start = monotonic()
    already_elapsed = max(0.0, float(getattr(budget_controller, "elapsed_seconds", 0.0) or 0.0))
    run_deadline = run_start + max(0.0, float(max_wall) - already_elapsed)
    guest_deadline = min(
        run_start + limits["guest_wall_seconds"],
        run_deadline - limits["verify_wall_reserve"],
    )
    if guest_deadline <= run_start:
        budget_controller.pause_trigger = "wall_clock"
        log_err("Skipping guest launch: wall-clock budget already exhausted.")
        return _early_result(
            attempt_id, initial_fp, EXIT_BUDGET_PAUSE, pause_trigger="wall_clock"
        )

    return BudgetPlan(
        max_tokens=max_tokens,
        max_llm_calls=max_llm_calls,
        limits=limits,
        cache_discount_ppm=cache_discount_ppm,
        input_token_cap=input_token_cap,
        run_start=run_start,
        run_deadline=run_deadline,
        guest_deadline=guest_deadline,
    )


def prepare_run_plan(
    *,
    attempt_id: str,
    initial_fp: str,
    target_path: Path,
    db_path: str,
    run_id: str,
    scan_mode: str,
    config: Mapping[str, Any],
    budget_controller: Any,
    spend_report_path: str,
    is_resume: bool,
    monotonic: Callable[[], float],
) -> RunPlan | SandboxedRunResult:
    """Steps 1-4: validates inputs, blocking state, budget, routes, and binary."""
    inputs = _validate_static_inputs(
        target_path=target_path,
        db_path=db_path,
        run_id=run_id,
        attempt_id=attempt_id,
        scan_mode=scan_mode,
        config=config,
        spend_report_path=spend_report_path,
    )
    if inputs is None:
        return _early_result(attempt_id, initial_fp, 1)

    if not _check_blocking_attempts(
        resolved_db=inputs.resolved_db,
        base_dir=inputs.paths.base_dir,
        run_id=run_id,
        budget_controller=budget_controller,
    ):
        return _early_result(
            attempt_id,
            initial_fp,
            1,
            pause_trigger="ledger_incomplete",
            ledger_incomplete=True,
        )

    budget = _resolve_budget_plan(
        attempt_id=attempt_id,
        initial_fp=initial_fp,
        harness_cfg=inputs.harness_cfg,
        budget_controller=budget_controller,
        monotonic=monotonic,
    )
    if isinstance(budget, SandboxedRunResult):
        return budget

    try:
        effort = _resolve_reasoning_effort(config)
        (
            gk_routes,
            fwd_routes,
            default_raw_model,
            default_bare_model,
            bare_allowed,
            resolved_allowed,
        ) = build_routes(config=config, harness_cfg=inputs.harness_cfg, effort=effort)
        compaction_threshold = resolve_antigravity_compaction_threshold(
            default_raw_model,
            explicit_threshold=config.get("compaction_token_threshold"),
        )
        prior_findings = (
            load_prior_findings(inputs.resolved_db, run_id, inputs.resolved_target)
            if is_resume
            else []
        )
        gk_path, gk_sha256 = resolve_gatekeeper_binary()
    except (ValueError, RuntimeError, ForwarderConfigError, OSError, sqlite3.Error) as exc:
        log_err(f"Pre-launch setup failed: {exc}")
        return _early_result(attempt_id, initial_fp, 1)

    return RunPlan(
        run_id=run_id,
        attempt_id=attempt_id,
        harness_dir_rel=f"harness/{run_id}-{attempt_id}",
        inputs=inputs,
        budget=budget,
        effort=effort,
        gk_routes=gk_routes,
        fwd_routes=fwd_routes,
        default_raw_model=default_raw_model,
        default_bare_model=default_bare_model,
        bare_allowed=bare_allowed,
        resolved_allowed=resolved_allowed,
        compaction_threshold=compaction_threshold,
        prior_findings=prior_findings,
        gk_path=gk_path,
        gk_sha256=gk_sha256,
    )


async def check_sandboxed_sandbox_preflight_async(
    config: Mapping[str, Any],
    *,
    sandbox_cls: Callable[..., Any] = GvisorHarnessSandbox,
) -> tuple[bool, str]:
    """Runs hardened ``GvisorHarnessSandbox.preflight()`` using resolved ``config``."""
    try:
        sb_runtime, sb_tool, _sb_timeout, resources = (
            resolve_sandboxed_gvisor_settings(config)
        )
        harness_cfg = _normalize_harness_config(config)
        sandbox = sandbox_cls(
            image=harness_cfg["image"],
            runtime=sb_runtime,
            container_tool=sb_tool,
            memory=resources.memory_mib,
            cpus=resources.cpus,
            pids_limit=resources.pids_limit,
        )
        image_id = await sandbox.preflight()
    except (
        ValueError,
        TypeError,
        OSError,
        GvisorLaunchError,
        HarnessSandboxError,
    ) as exc:
        return False, f"[SANDBOX PREFLIGHT] ❌ FAILED: {exc}"
    tool_label = getattr(sandbox, "tool", None) or sb_tool or "auto"
    return True, (
        f"[SANDBOX PREFLIGHT] ✅ PASSED: gVisor harness ready "
        f"(tool={tool_label}, runtime={sb_runtime}, image={harness_cfg['image']}, "
        f"id={image_id})."
    )
