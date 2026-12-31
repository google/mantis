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

"""Post-guest ``/out`` extraction, bundle import, host tail, replay, and exit tiers.

Executes steps 9 and 10 of a sandboxed run: conditional ``/out`` export (always
closing the guest sandbox before host-side quarantine extraction), bundle
import, the optional ``TailBudgetGate``-bounded ADK judge tail (withholding
``audit_code_reads`` coverage credit), isolated PoC/patch replay, and the
5-tier exit-code precedence.
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Optional

from core.budget import BudgetExceededError
from core.config import (
    EXIT_AUTH,
    MantisAuthError,
    TailBudgetGate,
    is_auth_error,
    use_tail_budget_gate,
)
from core.environments.harness import (
    EXPORT_OUT_TIMEOUT_SECONDS,
    HarnessSandboxError,
    MAX_OUT_STREAM_BYTES,
)
from core.environments.harness_transfer import (
    ExtractedBundle,
    QuarantineError,
    extract_out_bundle,
)
from core.harness_bundle import (
    BundleValidationError,
    import_bundle,
    replay_bundle,
    write_bundle_import_report,
)
from core.harness_runner.contract import (
    AttemptPaths,
    EXIT_BUDGET_PAUSE,
    RunState,
    TailReviewerFallbackError,
    is_nonneg_int,
    log_err,
)


async def export_and_import_out_bundle(
    state: RunState,
    *,
    should_export: bool,
    paths: AttemptPaths,
    resolved_db: str,
    run_id: str,
    attempt_id: str,
    resolved_target: Path,
) -> tuple[Optional[ExtractedBundle], Any]:
    """Exports ``/out``, closes the sandbox, extracts, and imports the bundle."""
    extracted: Optional[ExtractedBundle] = None
    if should_export and not state.sandbox_closed and not state.sandbox_close_attempted:
        try:
            bundle_bytes = await state.sandbox.export_out_bundle(
                "/out",
                max_bytes=MAX_OUT_STREAM_BYTES,
                timeout=EXPORT_OUT_TIMEOUT_SECONDS,
            )
        except (HarnessSandboxError, OSError, RuntimeError, TimeoutError) as exc:
            state.quarantine_failed = True
            log_err(f"Export of /out failed (discarding): {exc}")
            bundle_bytes = b""
        await state.close_sandbox()
        if not state.quarantine_failed and not state.cleanup_failed and state.sandbox_closed:
            try:
                extracted = await asyncio.to_thread(
                    extract_out_bundle, bundle_bytes, paths.guest_out
                )
            except (QuarantineError, OSError, ValueError) as exc:
                state.quarantine_failed = True
                log_err(f"Quarantine extraction of /out aborted: {exc}")
        else:
            bundle_bytes = b""
    else:
        await state.close_sandbox()
        if should_export and extracted is None:
            state.quarantine_failed = True

    report = None
    if extracted is not None and not state.quarantine_failed:
        try:
            report = import_bundle(
                bundle_dir=extracted.root,
                db_path=resolved_db,
                run_id=run_id,
                attempt_id=attempt_id,
                target_path=resolved_target,
                skipped_out_entries=extracted.skipped_entries,
                pass_index=1,
            )
            write_bundle_import_report(paths.bundle_report, report)
        except (BundleValidationError, QuarantineError, OSError, ValueError) as exc:
            state.quarantine_failed = True
            report = None
            log_err(f"Bundle import aborted: {exc}")
    return extracted, report


def _sum_node_tool_counts(budget_controller: Any) -> Optional[int]:
    ntc_map = getattr(budget_controller, "node_tool_counts", None)
    if not isinstance(ntc_map, Mapping):
        return None
    return sum(int(v) for v in ntc_map.values() if is_nonneg_int(v))


def _collect_tail_skip_reasons(
    state: RunState,
    *,
    budget_controller: Any,
    gate: TailBudgetGate,
    max_tokens: int,
    verify_token_reserve: int,
    run_deadline: float,
    monotonic: Callable[[], float],
) -> list[str]:
    rem_tokens = max_tokens - int(budget_controller.accumulated_tokens)
    reserve_allows = (
        not state.pause_trigger
        or verify_token_reserve > 0
        or state.pause_trigger != "token_budget"
    )
    reasons: list[str] = []
    if state.import_budget_exceeded:
        reasons.append("import_budget_exceeded")
    if bool(getattr(budget_controller, "is_paused", False)):
        reasons.append("budget_paused")
    if rem_tokens <= 0:
        reasons.append(f"no_remaining_tokens({rem_tokens})")
    if monotonic() >= run_deadline:
        reasons.append("deadline_reached")
    if not gate.has_remaining():
        reasons.append("tail_budget_gate_exhausted")
    if not reserve_allows:
        reasons.append("zero_verify_token_reserve_on_token_budget")
    return reasons


async def _execute_gated_tail(
    state: RunState,
    *,
    budget_controller: Any,
    gate: TailBudgetGate,
    run_tail: Callable[[Any, float], Awaitable[int]],
    run_deadline: float,
    loop: asyncio.AbstractEventLoop,
    monotonic: Callable[[], float],
) -> None:
    tail_tokens_before = int(budget_controller.accumulated_tokens)
    tail_calls_before = int(budget_controller.llm_calls)
    reads_before = int(getattr(budget_controller, "audit_code_reads", 0) or 0)
    tail_tc_before = _sum_node_tool_counts(budget_controller) or 0
    tail_returned = False
    loop_deadline = loop.time() + max(0.0, run_deadline - monotonic())
    timeout_cm = asyncio.timeout_at(loop_deadline)
    try:
        with use_tail_budget_gate(gate):
            async with timeout_cm:
                tc = await run_tail(gate, run_deadline)
                tail_returned = True
                if isinstance(tc, int) and not isinstance(tc, bool) and tc > 0:
                    state.verify_tool_calls = tc
    except BudgetExceededError as be:
        if not state.pause_trigger:
            state.pause_trigger = str(be.trigger or "token_budget")
        budget_controller.pause_trigger = state.pause_trigger
    except TimeoutError as exc:
        if timeout_cm.expired() or monotonic() >= run_deadline:
            if not state.pause_trigger:
                state.pause_trigger = "wall_clock"
            budget_controller.pause_trigger = state.pause_trigger
        else:
            state.tail_failed = True
            log_err(
                f"Host tail timed out before run deadline: "
                f"{type(exc).__name__}: {exc}"
            )
    except TailReviewerFallbackError as exc:
        state.tail_failed = True
        state.tail_spend_meta.update(exc.metadata)
        log_err(f"Host tail reviewer fallback: {exc}")
    except MantisAuthError as exc:
        state.auth_failed = True
        log_err(f"Host tail authentication failed: {exc}")
    except Exception as exc:
        if is_auth_error(exc):
            state.auth_failed = True
            log_err(f"Host tail authentication failed: {exc}")
        else:
            state.tail_failed = True
            log_err(f"Host tail failed: {type(exc).__name__}: {exc}")
    finally:
        # Coverage credit is always withheld for sandboxed runs
        # (reviewer/critic are in AUDIT_NODES).
        budget_controller.audit_code_reads = reads_before
        state.verify_tokens = max(
            0, int(budget_controller.accumulated_tokens) - tail_tokens_before
        )
        state.verify_llm_calls = max(
            0, int(budget_controller.llm_calls) - tail_calls_before
        )
        state.verify_attempts = max(0, int(gate.tail_attempts))
        if not tail_returned:
            tail_tc_after = _sum_node_tool_counts(budget_controller)
            if tail_tc_after is not None:
                state.verify_tool_calls = max(0, tail_tc_after - tail_tc_before)


async def run_host_judge_tail(
    state: RunState,
    *,
    verify_mode: str,
    run_tail: Optional[Callable[[Any, float], Awaitable[int]]],
    budget_controller: Any,
    max_tokens: int,
    max_llm_calls: int,
    limits: Mapping[str, Any],
    run_deadline: float,
    run_id: str,
    loop: asyncio.AbstractEventLoop,
    monotonic: Callable[[], float],
) -> None:
    """Runs the optional sliced ADK host judge tail for ``verify='replay+judge'``."""
    if verify_mode != "replay+judge":
        return
    if run_tail is None:
        log_err(
            "WARNING: verify='replay+judge' skipped host judge tail "
            "(no run_tail callback); imported findings were not judged "
            "before replay."
        )
        return

    gate = TailBudgetGate(
        controller=budget_controller,
        guest_calls=state.guest_calls,
        guest_attempts=state.guest_attempts,
        max_llm_calls=max_llm_calls,
        max_attempts=limits["max_attempts"],
        deadline_monotonic=run_deadline,
        run_id=run_id,
    )
    skip_reasons = _collect_tail_skip_reasons(
        state,
        budget_controller=budget_controller,
        gate=gate,
        max_tokens=max_tokens,
        verify_token_reserve=limits["verify_token_reserve"],
        run_deadline=run_deadline,
        monotonic=monotonic,
    )
    if skip_reasons:
        log_err(
            "WARNING: verify='replay+judge' skipped host judge tail "
            f"({', '.join(skip_reasons)}); imported findings were not "
            "judged before replay."
        )
        return

    await _execute_gated_tail(
        state,
        budget_controller=budget_controller,
        gate=gate,
        run_tail=run_tail,
        run_deadline=run_deadline,
        loop=loop,
        monotonic=monotonic,
    )


async def run_bundle_replay(
    state: RunState,
    *,
    report: Any,
    extracted: ExtractedBundle,
    bundle_report_path: Path,
    budget_controller: Any,
    resolved_db: str,
    run_id: str,
    resolved_target: Path,
    snapshot_tar: Path,
    image_id: str,
    run_deadline: float,
    sb_runtime: str,
    sb_tool: Optional[str],
    sb_timeout: int,
    resources: Any,
    harness_cfg: Mapping[str, Any],
) -> None:
    """Runs independent proxy-less PoC/patch replay and updates the import report."""
    try:
        report = await replay_bundle(
            report=report,
            bundle_dir=extracted.root,
            exec_files=extracted.exec_files,
            db_path=resolved_db,
            run_id=run_id,
            target_path=resolved_target,
            snapshot_tar=snapshot_tar,
            image_id=image_id,
            deadline_monotonic=run_deadline,
            runtime=sb_runtime,
            container_tool=sb_tool,
            memory=resources.memory_mib,
            cpus=resources.cpus,
            pids_limit=resources.pids_limit,
            timeout_seconds=sb_timeout,
            regression_test_cmd=harness_cfg["regression_test_cmd"],
            pass_index=1,
        )
        write_bundle_import_report(bundle_report_path, report)
        if report.replay_skipped_deadline > 0 and not state.pause_trigger:
            state.pause_trigger = "wall_clock"
            budget_controller.pause_trigger = state.pause_trigger
        if harness_cfg["verify"] == "replay":
            promoted = {r.finding_id for r in report.replays if r.s1_promoted}
            unpromoted = sum(
                1
                for f in report.imported
                if f.status == "inserted"
                and f.finding_id is not None
                and f.finding_id not in promoted
            )
            if unpromoted > 0:
                log_err(
                    f"verify='replay': {unpromoted} unpromoted 'reported' "
                    "finding(s) remain in SUPPRESSED_STATUSES (hidden from SARIF)."
                )
    except Exception as exc:
        state.replay_failed = True
        log_err(f"Replay incomplete (aborted): {type(exc).__name__}: {exc}")
        # Persist any ReplayRecords completed before the abort (atomic
        # replace preserves the prior bundle_import.json on failure).
        with contextlib.suppress(Exception):
            write_bundle_import_report(bundle_report_path, report)


def classify_exit_outcome(
    state: RunState,
    *,
    budget_controller: Any,
    abnormal: bool,
    guest_ok: bool,
    guest_failed_unpaused: bool,
) -> None:
    """Applies the final 5-tier exit precedence to ``state`` and ``budget_controller``."""
    if state.tripwire_killed:
        state.pause_trigger = "tripwire_killed"
        budget_controller.pause_trigger = "tripwire_killed"
        state.exit_code = 1
    elif state.ledger_incomplete:
        state.pause_trigger = "ledger_incomplete"
        budget_controller.pause_trigger = "ledger_incomplete"
        state.exit_code = 1
    elif abnormal or state.quarantine_failed or state.cleanup_failed:
        state.pause_trigger = ""
        budget_controller.pause_trigger = ""
        state.exit_code = 1
    elif state.auth_failed:
        state.exit_code = EXIT_AUTH
    elif state.tail_failed or state.replay_failed or guest_failed_unpaused:
        state.pause_trigger = ""
        budget_controller.pause_trigger = ""
        state.exit_code = 1
    elif state.pause_trigger:
        budget_controller.pause_trigger = state.pause_trigger
        state.exit_code = EXIT_BUDGET_PAUSE
    elif guest_ok:
        state.pause_trigger = ""
        state.exit_code = 0
    else:
        state.pause_trigger = ""
        budget_controller.pause_trigger = ""
        state.exit_code = 1
