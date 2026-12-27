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

"""Execution bridge between ``main.pipeline`` and ``run_sandboxed_harness``.

Builds the sliced ADK host-tail callback (including reviewer-fallback detection)
and reconciles ``SandboxedRunResult`` with ``_SPEND_REPORT``, pending-attempt
markers, and the pause banner. Imported lazily by ``main.pipeline`` only when
``is_sandboxed`` is True; never imports ``main``, does not import from the
``core.harness_runner`` facade, and is not imported by ``__init__.py``.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
import sys
from typing import Any, Awaitable, Callable, Mapping, Sequence
import uuid

from core.context import current_run_context
from core.harness_runner.contract import SandboxedRunResult, TailReviewerFallbackError


@dataclasses.dataclass(frozen=True)
class SandboxedTailDeps:
    """Host-tail collaborators supplied by ``main.pipeline``."""

    runner: Any
    session_service: Any
    base_ctx: Any
    resolved_depth: Any
    transcript_writer: Any
    default_seed_prompt: str
    build_sandbox_fn: Callable[..., Any]
    read_findings_fn: Callable[..., list[dict[str, Any]]]
    execute_sub_task_fn: Callable[..., Awaitable[Any]]
    evaluate_reviewer_fallback: Callable[..., Mapping[str, Any]]
    max_reviewer_fallback_attempts: Callable[[], int]


@dataclasses.dataclass(frozen=True)
class SandboxedPipelineOutcome:
    """Summary returned to ``main.pipeline`` after a sandboxed harness run."""

    exit_code: int
    harness_fingerprint: str
    paused: bool
    failures: int
    review_incomplete_delta: int


def _raise_if_tail_reviewer_fallback(
    *,
    rev_fallbacks: int,
    db_path: str,
    run_id: str,
    tail_target: str,
    prior_fallback_attempts: int,
    deps: SandboxedTailDeps,
    on_terminal_fallback: Callable[[], None],
) -> None:
    if rev_fallbacks <= 0:
        return
    unreviewed_reported = len(
        deps.read_findings_fn(db_path, run_id=run_id, status="reported")
    )
    fb_outcome = deps.evaluate_reviewer_fallback(
        task_failed=False,
        rev_fallbacks=rev_fallbacks,
        unreviewed_reported=unreviewed_reported,
        prior_fallback_attempts=prior_fallback_attempts,
        max_attempts=deps.max_reviewer_fallback_attempts(),
    )
    if not fb_outcome["triggered"]:
        return
    fb_meta: dict[str, Any] = {
        "reviewer_fallback": True,
        "fallback_attempts": int(fb_outcome["attempt_num"]),
        "unreviewed_count": int(unreviewed_reported),
        "failed": not bool(fb_outcome["terminal"]),
    }
    attempt_label = f"{fb_outcome['attempt_num']}/{fb_outcome['max_attempts']}"
    if fb_outcome["terminal"]:
        on_terminal_fallback()
        fb_meta["review_incomplete"] = True
        fb_meta["terminal_reviewer_fallback"] = True
        suffix = "; retry cap reached"
    else:
        suffix = ""
    fb_msg = (
        f"reviewer emitted {rev_fallbacks} synthesized fallback "
        f"verdict(s) leaving {unreviewed_reported} candidate "
        f"finding(s) unreviewed (attempt {attempt_label}{suffix})"
    )
    print(
        f"\n[REVIEWER FALLBACK] '{tail_target}': {fb_msg}; "
        "marking host tail failed so unreviewed findings are not "
        "silently treated as a clean exit.",
        file=sys.stderr,
    )
    raise TailReviewerFallbackError(fb_msg, metadata=fb_meta)


async def run_sandboxed_tail(
    *,
    target_path: Path,
    db_path: str,
    run_id: str,
    config: Mapping[str, Any],
    budget_ctrl: Any,
    deps: SandboxedTailDeps,
    on_terminal_fallback: Callable[[], None],
) -> int:
    """Runs the sliced ADK host judge tail inside a ``static-only`` sandbox."""
    if deps.runner is None or deps.session_service is None:
        return 0
    if not deps.read_findings_fn(db_path, run_id=run_id, status="reported"):
        return 0
    from core.cost import fallback_attempt_count

    tail_target = str(target_path)
    prior_fallback_attempts = fallback_attempt_count(
        db_path, run_id, tail_target, pass_index=None
    )
    tail_sandbox = deps.build_sandbox_fn(
        {"type": "static-only", "options": {}}, tail_target
    )
    tail_ctx = dataclasses.replace(
        deps.base_ctx,
        target_file=tail_target,
        group_targets=(tail_target,),
        sandbox=tail_sandbox,
        budget_controller=budget_ctrl,
        finding_evidence={},
        patch_applied=None,
        bare_sandbox_crash_seen=False,
        node_context={},
        read_file_counts={},
        explicit_cache_handles={},
        audit_checklist=None,
        pass_index=1,
        artifact_resource=tail_target,
        reported_in_pass=False,
        verdict_fallbacks=0,
        reviewer_verdict_fallbacks=0,
        fallback_attempt=prior_fallback_attempts + 1,
        pre_pause_tokens=0,
        resumed_mid_invocation=False,
        promoted_finding_ids=None,
        campaign_directive=(
            "Review, challenge, and calibrate the reported findings "
            "already recorded in knowledge.db for this run."
        ),
        depth=deps.resolved_depth,
    )
    budget_ctrl.begin_campaign()
    ctx_token = current_run_context.set(tail_ctx)
    try:
        tail_err = await deps.execute_sub_task_fn(
            deps.runner,
            deps.session_service,
            tail_target,
            run_id,
            db_path=db_path,
            status_map=config.get("on_enter_status", {}),
            seed_prompt_template=config.get("seed_prompt", deps.default_seed_prompt),
            budget_controller=budget_ctrl,
            transcript=deps.transcript_writer,
            session_suffix=f"_tail_{uuid.uuid4().hex[:8]}",
        )
    finally:
        current_run_context.reset(ctx_token)
        await tail_sandbox.aclose()
    if tail_err:
        raise RuntimeError("Sliced host tail encountered an error.")
    rev_fallbacks = int(getattr(tail_ctx, "reviewer_verdict_fallbacks", 0) or 0)
    _raise_if_tail_reviewer_fallback(
        rev_fallbacks=rev_fallbacks,
        db_path=db_path,
        run_id=run_id,
        tail_target=tail_target,
        prior_fallback_attempts=prior_fallback_attempts,
        deps=deps,
        on_terminal_fallback=on_terminal_fallback,
    )
    return sum(
        int(v)
        for v in (getattr(budget_ctrl, "node_tool_counts", None) or {}).values()
    )


def _finalize_pipeline_outcome(
    *,
    sb_result: SandboxedRunResult,
    db_path: str,
    run_id: str,
    scan_target: Any,
    workflow_path: Any,
    budget_ctrl: Any,
    spend_report: dict[str, Any],
    spend_report_path: str,
    pending_registered: bool,
    harness_fingerprint: str,
    banner_resume_flags: Mapping[str, Any],
    review_incomplete_delta: int,
    register_pending_fn: Callable[[str, str, str, str], None],
    finalize_pending_fn: Callable[..., bool],
) -> SandboxedPipelineOutcome:
    final_fp = sb_result.harness_fingerprint or harness_fingerprint
    spend_report["tool_calls"] = int(sb_result.tool_calls)
    if sb_result.harness_dir_rel:
        spend_report["harness_dir"] = str(sb_result.harness_dir_rel)
    exit_code = int(sb_result.exit_code)
    if sb_result.pending_ready_to_clear and sb_result.pending_path is not None:
        if not pending_registered:
            register_pending_fn(
                db_path,
                run_id,
                sb_result.attempt_id,
                str(sb_result.pending_path),
            )
        if not spend_report_path:
            if not finalize_pending_fn(spend_report_path="", spend_written=True):
                exit_code = 1

    paused = False
    failures = 0
    if exit_code == 2:
        paused = True
        print("\n" + budget_ctrl.format_pause_banner(
            trigger=sb_result.pause_trigger or "budget_limit",
            target=str(scan_target),
            workflow=str(workflow_path),
            resume_flags=banner_resume_flags,
            progress_summary=(
                f"sandboxed harness paused ({sb_result.pause_trigger or 'budget_limit'}); "
                "coverage credit withheld"
            ),
            max_time_cap_seconds=21600,
        ))
    elif exit_code == 1:
        failures = 1

    return SandboxedPipelineOutcome(
        exit_code=exit_code,
        harness_fingerprint=final_fp,
        paused=paused,
        failures=failures,
        review_incomplete_delta=review_incomplete_delta,
    )


async def execute_sandboxed_pipeline(
    *,
    run_harness_fn: Callable[..., Awaitable[SandboxedRunResult]],
    target_path: Path,
    scan_target: Any,
    workflow_path: Any,
    db_path: str,
    run_id: str,
    scan_mode: str,
    config: Mapping[str, Any],
    sandboxed_verify: str,
    budget_ctrl: Any,
    spend_report: dict[str, Any],
    is_resume: bool,
    exclude: Sequence[str],
    harness_fingerprint: str,
    banner_resume_flags: Mapping[str, Any],
    tail_deps: SandboxedTailDeps,
    register_pending_fn: Callable[[str, str, str, str], None],
    finalize_pending_fn: Callable[..., bool],
) -> SandboxedPipelineOutcome:
    """Runs ``run_harness_fn`` and updates spend-report and pending-marker state."""
    review_incomplete_delta = 0

    def _on_terminal_fallback() -> None:
        nonlocal review_incomplete_delta
        review_incomplete_delta += 1

    async def _run_tail(_gate: Any, _deadline_mono: float) -> int:
        return await run_sandboxed_tail(
            target_path=target_path,
            db_path=db_path,
            run_id=run_id,
            config=config,
            budget_ctrl=budget_ctrl,
            deps=tail_deps,
            on_terminal_fallback=_on_terminal_fallback,
        )

    sb_spend_report_path = str(spend_report.get("path") or "").strip()
    pending_registered = False

    def _on_pending_ready(aid: str, ppath: Path) -> None:
        nonlocal pending_registered
        register_pending_fn(db_path, run_id, aid, str(ppath))
        pending_registered = True

    sb_result = None
    try:
        sb_result = await run_harness_fn(
            target_path=target_path,
            db_path=db_path,
            run_id=run_id,
            scan_mode=scan_mode,
            config=config,
            budget_controller=budget_ctrl,
            spend_report_path=sb_spend_report_path,
            is_resume=is_resume,
            extra_exclude=tuple(exclude),
            run_tail=_run_tail if sandboxed_verify == "replay+judge" else None,
            harness_nodes=config.get("_harness_nodes") or (),
            on_pending_ready=_on_pending_ready,
        )
    finally:
        if sb_result is None and pending_registered and not sb_spend_report_path:
            if not finalize_pending_fn(spend_report_path="", spend_written=True):
                print(
                    "[HARNESS] Failed to clear pending attempt marker after abort.",
                    file=sys.stderr,
                )

    return _finalize_pipeline_outcome(
        sb_result=sb_result,
        db_path=db_path,
        run_id=run_id,
        scan_target=scan_target,
        workflow_path=workflow_path,
        budget_ctrl=budget_ctrl,
        spend_report=spend_report,
        spend_report_path=sb_spend_report_path,
        pending_registered=pending_registered,
        harness_fingerprint=harness_fingerprint,
        banner_resume_flags=banner_resume_flags,
        review_incomplete_delta=review_incomplete_delta,
        register_pending_fn=register_pending_fn,
        finalize_pending_fn=finalize_pending_fn,
    )
