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

"""End-to-end orchestration for whole-harness sandboxed runs (contract v1).

Connects pre-launch planning, sandbox/proxy staging, pre-``ARM`` pending
markers, supervised guest execution, authoritative ledger import, post-guest
export/verification, and deterministic ``finally`` teardown.
"""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass
from pathlib import Path
import secrets
import shutil
import time
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence

from core.environments.harness import (
    DEFAULT_GUEST_PORT,
    GvisorHarnessSandbox,
    HarnessSandboxError,
)
from core.environments.harness_transfer import create_vetted_snapshot
from core.harness_runner.artifacts import (
    build_input_tar,
    create_attempt_dir,
    create_short_temp_dir,
    write_pending_marker,
)
from core.harness_runner.contract import (
    ATTEMPT_ID_RE,
    EXIT_BUDGET_PAUSE,
    EarlyExit,
    RunState,
    STOP_WAIT_TIMEOUT_SECS,
    SandboxedRunResult,
    log_err,
    observe_int,
)
from core.harness_runner.gatekeeper import (
    GatekeeperProcess,
    arm_and_run_guest,
    write_gatekeeper_config,
)
from core.harness_runner.ledger import (
    import_ledger_once,
    record_attempt_spend,
    record_ledger_incomplete,
)
from core.harness_runner.preflight import RunPlan, prepare_run_plan
from core.harness_runner.routes import recompute_fingerprint
from core.harness_runner.verify import (
    classify_exit_outcome,
    export_and_import_out_bundle,
    run_bundle_replay,
    run_host_judge_tail,
)
from core.llm_forwarder import LlmForwarder


def _monotonic() -> float:
    return time.monotonic()


@dataclass(frozen=True)
class _SpendBaseline:
    tokens_before: int
    calls_before: int
    steps_before: int


def _require_guest_time_left(
    state: RunState, *, guest_deadline: float, budget_controller: Any
) -> float:
    remaining = guest_deadline - _monotonic()
    if remaining <= 0.0 or (state.gk is not None and state.gk.pause_trigger == "wall_clock"):
        budget_controller.pause_trigger = "wall_clock"
        state.pause_trigger = "wall_clock"
        state.exit_code = EXIT_BUDGET_PAUSE
        raise EarlyExit()
    return remaining


async def _prepare_sandbox_and_inputs(
    state: RunState,
    *,
    plan: RunPlan,
    config: Mapping[str, Any],
    budget_controller: Any,
    extra_exclude: Sequence[str],
    harness_nodes: Sequence[Mapping[str, Any]],
    sandbox_cls: Callable[..., Any],
) -> tuple[Path, str, Any, Path]:
    """Step 5a: creates dirs, preflights sandbox, builds snapshot and ``/in`` tar."""
    inp = plan.inputs
    temp_dir = create_short_temp_dir(inp.resolved_target)
    state.temp_dir = temp_dir
    create_attempt_dir(inp.paths.harness_root, inp.paths.attempt_dir)
    state.attempt_dir_created = True

    state.sandbox = sandbox_cls(
        image=inp.harness_cfg["image"],
        runtime=inp.sb_runtime,
        container_tool=inp.sb_tool,
        memory=inp.resources.memory_mib,
        cpus=inp.resources.cpus,
        pids_limit=inp.resources.pids_limit,
    )
    image_id = await state.sandbox.preflight()
    sb_gk_sha = getattr(state.sandbox, "gatekeeper_sha256", None)
    if sb_gk_sha and str(sb_gk_sha) != plan.gk_sha256:
        raise RuntimeError(
            "mantis-gatekeeper SHA-256 changed between resolution and preflight."
        )
    state.harness_fingerprint = recompute_fingerprint(
        harness_nodes=harness_nodes,
        default_raw_model=plan.default_raw_model,
        config=config,
        harness_cfg=inp.harness_cfg,
        resolved_allowed=plan.resolved_allowed,
        image_id=image_id,
        gatekeeper_sha256=plan.gk_sha256,
    )

    snapshot = await asyncio.to_thread(
        create_vetted_snapshot,
        inp.resolved_target,
        temp_dir / "snapshot.tar",
        extra_exclude=tuple(extra_exclude),
    )
    rem_guest = _require_guest_time_left(
        state, guest_deadline=plan.budget.guest_deadline, budget_controller=budget_controller
    )
    in_tar_path = temp_dir / "in.tar"
    build_input_tar(
        in_tar_path=in_tar_path,
        protocols=inp.harness_cfg["protocols"],
        default_bare_model=plan.default_bare_model,
        bare_allowed_models=plan.bare_allowed,
        scan_mode=inp.clean_scan_mode or "whole",
        deadline_seconds=rem_guest,
        reasoning_effort=plan.effort,
        compaction_token_threshold=plan.compaction_threshold,
        prior_findings=plan.prior_findings,
    )
    return temp_dir, image_id, snapshot, in_tar_path


async def _start_proxy_and_probe(
    state: RunState,
    *,
    plan: RunPlan,
    budget_controller: Any,
    temp_dir: Path,
    snapshot: Any,
    in_tar_path: Path,
    forwarder_factory: Callable[..., Any],
    on_fwd_auth_failed: Callable[[], None],
) -> None:
    """Step 5b: starts forwarder/gatekeeper/sandbox, stages tars, and probes disarmed."""
    inp = plan.inputs
    guest_deadline = plan.budget.guest_deadline
    guest_uds = temp_dir / "guest.sock"
    fwd_uds = temp_dir / "fwd.sock"
    gk_cfg_path = temp_dir / "gatekeeper.json"

    rem_guest = _require_guest_time_left(
        state, guest_deadline=guest_deadline, budget_controller=budget_controller
    )
    write_gatekeeper_config(
        config_path=gk_cfg_path,
        run_id=plan.run_id,
        attempt_id=plan.attempt_id,
        guest_uds=guest_uds,
        fwd_uds=fwd_uds,
        ledger_path=inp.paths.ledger,
        audit_path=inp.paths.audit,
        limits=plan.budget.limits,
        cache_discount_ppm=plan.budget.cache_discount_ppm,
        input_token_cap=plan.budget.input_token_cap,
        remaining_guest_seconds=rem_guest,
        gk_routes=plan.gk_routes,
    )

    state.forwarder = forwarder_factory(
        uds_path=fwd_uds,
        routes=plan.fwd_routes,
        deadline_monotonic=guest_deadline,
        error_log_path=inp.paths.error_log,
        on_auth_failed=on_fwd_auth_failed,
    )
    await state.forwarder.start()

    state.gk = await GatekeeperProcess.spawn(plan.gk_path, gk_cfg_path)
    if not await state.gk.wait_ready():
        _require_guest_time_left(
            state, guest_deadline=guest_deadline, budget_controller=budget_controller
        )
        raise RuntimeError(
            f"mantis-gatekeeper failed to become READY ({state.gk.stderr_text[:300]})."
        )

    _require_guest_time_left(
        state, guest_deadline=guest_deadline, budget_controller=budget_controller
    )
    await state.sandbox.start()
    await state.sandbox.stage_tar(snapshot.tar_path, "/target", readonly=False)
    await state.sandbox.stage_tar(in_tar_path, "/in", readonly=True)
    _require_guest_time_left(
        state, guest_deadline=guest_deadline, budget_controller=budget_controller
    )
    state.bridge = await state.sandbox.open_proxy_bridge(guest_uds, DEFAULT_GUEST_PORT)

    # Zero-dispatch preflight probe while gatekeeper is Disarmed, bounded
    # by remaining guest wall-clock time; recheck before writing pending.
    probe_timeout = min(
        15.0,
        _require_guest_time_left(
            state, guest_deadline=guest_deadline, budget_controller=budget_controller
        ),
    )
    try:
        await state.sandbox.run_probe(
            DEFAULT_GUEST_PORT, plan.default_bare_model, timeout=probe_timeout
        )
    except (HarnessSandboxError, TimeoutError):
        _require_guest_time_left(
            state, guest_deadline=guest_deadline, budget_controller=budget_controller
        )
        raise
    _require_guest_time_left(
        state, guest_deadline=guest_deadline, budget_controller=budget_controller
    )


def _import_plan_ledger(
    state: RunState,
    *,
    plan: RunPlan,
    budget_controller: Any,
    gk_rc: int,
    gk_stopped: bool,
    gk_timed_out: bool,
) -> None:
    import_ledger_once(
        state,
        budget_controller=budget_controller,
        ledger_path=plan.inputs.paths.ledger,
        audit_path=plan.inputs.paths.audit,
        resolved_db=plan.inputs.resolved_db,
        run_id=plan.run_id,
        attempt_id=plan.attempt_id,
        default_bare_model=plan.default_bare_model,
        gk_rc=gk_rc,
        gk_stopped=gk_stopped,
        gk_timed_out=gk_timed_out,
    )


async def _stop_proxy_and_import_ledger(
    state: RunState,
    *,
    plan: RunPlan,
    budget_controller: Any,
    fwd_auth_event: asyncio.Event,
    stop_wait_timeout: float,
) -> None:
    """Step 8: stops gatekeeper, closes forwarder, and imports authoritative ledger."""
    gk_rc = await state.gk.stop_and_wait(timeout=stop_wait_timeout)
    if state.gk.tripwire:
        state.tripwire_killed = True
    if state.gk.abort_non_strike:
        state.abort_non_strike = True
    if state.gk.auth_failed or fwd_auth_event.is_set():
        state.auth_failed = True
    with contextlib.suppress(Exception):
        await state.forwarder.close()
    _import_plan_ledger(
        state,
        plan=plan,
        budget_controller=budget_controller,
        gk_rc=gk_rc,
        gk_stopped=state.gk.saw_stopped,
        gk_timed_out=state.gk.stop_timed_out,
    )


async def _run_post_guest_phase(
    state: RunState,
    *,
    plan: RunPlan,
    budget_controller: Any,
    snapshot_tar: Path,
    image_id: str,
    run_tail: Optional[Callable[[Any, float], Awaitable[int]]],
    loop: asyncio.AbstractEventLoop,
) -> None:
    """Steps 9-10: conditionally exports/imports/verifies ``/out`` and sets exit code."""
    inp = plan.inputs
    abnormal = state.is_abnormal()
    guest_ok = state.guest_exit is not None and state.guest_exit.returncode == 0
    guest_failed_unpaused = (
        state.guest_exit is not None
        and not guest_ok
        and not state.auth_failed
        and not bool(state.pause_trigger)
    )
    should_export = (
        not state.tripwire_killed
        and not abnormal
        and (state.auth_failed or bool(state.pause_trigger) or state.guest_exit is not None)
    )
    if guest_failed_unpaused and should_export and state.guest_exit is not None:
        log_err(
            f"Guest exited with non-zero returncode {state.guest_exit.returncode}; "
            "still exporting /out for import and verification (run will still exit 1)."
        )

    extracted, report = await export_and_import_out_bundle(
        state,
        should_export=should_export,
        paths=inp.paths,
        resolved_db=inp.resolved_db,
        run_id=plan.run_id,
        attempt_id=plan.attempt_id,
        resolved_target=inp.resolved_target,
    )

    # Tier 4 & 5: optional sliced host tail (before replay), then replay.
    if (
        report is not None
        and extracted is not None
        and not state.quarantine_failed
        and not state.auth_failed
    ):
        await run_host_judge_tail(
            state,
            verify_mode=inp.harness_cfg["verify"],
            run_tail=run_tail,
            budget_controller=budget_controller,
            max_tokens=plan.budget.max_tokens,
            max_llm_calls=plan.budget.max_llm_calls,
            limits=plan.budget.limits,
            run_deadline=plan.budget.run_deadline,
            run_id=plan.run_id,
            loop=loop,
            monotonic=_monotonic,
        )
        if not state.auth_failed and not state.tail_failed:
            await run_bundle_replay(
                state,
                report=report,
                extracted=extracted,
                bundle_report_path=inp.paths.bundle_report,
                budget_controller=budget_controller,
                resolved_db=inp.resolved_db,
                run_id=plan.run_id,
                resolved_target=inp.resolved_target,
                snapshot_tar=snapshot_tar,
                image_id=image_id,
                run_deadline=plan.budget.run_deadline,
                sb_runtime=inp.sb_runtime,
                sb_tool=inp.sb_tool,
                sb_timeout=inp.sb_timeout,
                resources=inp.resources,
                harness_cfg=inp.harness_cfg,
            )

    classify_exit_outcome(
        state,
        budget_controller=budget_controller,
        abnormal=abnormal,
        guest_ok=guest_ok,
        guest_failed_unpaused=guest_failed_unpaused,
    )


async def _teardown_and_finalize(
    state: RunState,
    *,
    plan: RunPlan,
    budget_controller: Any,
    baseline: _SpendBaseline,
    stop_wait_timeout: float,
    on_pending_ready: Optional[Callable[[str, Path], None]],
) -> None:
    """Deterministic ``finally`` cleanup, fallback ledger import, and spend write."""
    if state.bridge is not None:
        with contextlib.suppress(Exception):
            state.bridge.mark_expected_close()
            await state.bridge.close()
    had_close_attempt = state.sandbox_close_attempted
    await state.close_sandbox(retry=True)
    if not had_close_attempt and not state.sandbox_closed and state.sandbox is not None:
        await state.close_sandbox(retry=True)
    if state.gk is not None:
        gk_rc_fin = await state.gk.stop_and_wait(timeout=stop_wait_timeout)
        if state.gk.tripwire:
            state.tripwire_killed = True
        if state.gk.auth_failed:
            state.auth_failed = True
    else:
        gk_rc_fin = -1
    if state.forwarder is not None:
        with contextlib.suppress(Exception):
            await state.forwarder.close()

    if state.pending_written and not state.import_started:
        _import_plan_ledger(
            state,
            plan=plan,
            budget_controller=budget_controller,
            gk_rc=gk_rc_fin,
            gk_stopped=bool(state.gk.saw_stopped) if state.gk is not None else False,
            gk_timed_out=bool(state.gk.stop_timed_out) if state.gk is not None else False,
        )
    if state.pending_written and not state.clean_debit_complete:
        if not state.ledger_incomplete:
            record_ledger_incomplete(
                state,
                budget_controller=budget_controller,
                resolved_db=plan.inputs.resolved_db,
                run_id=plan.run_id,
                attempt_id=plan.attempt_id,
                reason="ledger_import_incomplete",
            )
        elif state.tripwire_killed:
            state.pause_trigger = "tripwire_killed"
            budget_controller.pause_trigger = "tripwire_killed"
        else:
            state.pause_trigger = "ledger_incomplete"
            budget_controller.pause_trigger = "ledger_incomplete"
        state.exit_code = 1
    elif state.pending_written and state.tripwire_killed:
        state.pause_trigger = "tripwire_killed"
        budget_controller.pause_trigger = "tripwire_killed"
        state.exit_code = 1

    if state.pending_written and not state.verify_observed:
        state.verify_observed = True
        observe_int(budget_controller, "verify_tokens", state.verify_tokens)
        observe_int(budget_controller, "verify_llm_calls", state.verify_llm_calls)
        observe_int(budget_controller, "verify_attempts", state.verify_attempts)
        observe_int(budget_controller, "verify_tool_calls", state.verify_tool_calls)

    if state.pending_written and not state.spend_recorded:
        record_attempt_spend(
            state,
            budget_controller=budget_controller,
            resolved_db=plan.inputs.resolved_db,
            run_id=plan.run_id,
            attempt_id=plan.attempt_id,
            resolved_target=plan.inputs.resolved_target,
            scan_mode=plan.inputs.clean_scan_mode or "whole",
            pending_path=plan.inputs.paths.pending,
            tokens_before=baseline.tokens_before,
            calls_before=baseline.calls_before,
            steps_before=baseline.steps_before,
            elapsed_seconds=max(0.0, _monotonic() - plan.budget.run_start),
            on_pending_ready=on_pending_ready,
        )

    if state.cleanup_failed:
        if not state.tripwire_killed and not state.ledger_incomplete:
            state.pause_trigger = ""
            budget_controller.pause_trigger = ""
        state.exit_code = 1

    if state.temp_dir is not None:
        shutil.rmtree(str(state.temp_dir), ignore_errors=True)


async def run_sandboxed_harness(
    *,
    target_path: Path,
    db_path: str,
    run_id: str,
    scan_mode: str,
    config: Mapping[str, Any],
    budget_controller: Any,
    spend_report_path: str = "",
    is_resume: bool = False,
    extra_exclude: Sequence[str] = (),
    run_tail: Optional[Callable[[Any, float], Awaitable[int]]] = None,
    harness_nodes: Sequence[Mapping[str, Any]] = (),
    sandbox_factory: Optional[Callable[..., Any]] = None,
    on_pending_ready: Optional[Callable[[str, Path], None]] = None,
    forwarder_factory: Callable[..., Any] = LlmForwarder,
    stop_wait_timeout: float = STOP_WAIT_TIMEOUT_SECS,
) -> SandboxedRunResult:
    """Executes one whole-harness sandboxed run with 5-tier exit precedence."""
    attempt_id = secrets.token_hex(8)
    if ATTEMPT_ID_RE.fullmatch(attempt_id) is None:
        raise RuntimeError(f"Generated invalid attempt_id: {attempt_id!r}")
    initial_fp = str(config.get("harness_fingerprint") or "")

    plan = prepare_run_plan(
        attempt_id=attempt_id,
        initial_fp=initial_fp,
        target_path=target_path,
        db_path=db_path,
        run_id=run_id,
        scan_mode=scan_mode,
        config=config,
        budget_controller=budget_controller,
        spend_report_path=spend_report_path,
        is_resume=is_resume,
        monotonic=_monotonic,
    )
    if isinstance(plan, SandboxedRunResult):
        return plan

    baseline = _SpendBaseline(
        tokens_before=int(getattr(budget_controller, "accumulated_tokens", 0)),
        calls_before=int(getattr(budget_controller, "llm_calls", 0)),
        steps_before=int(getattr(budget_controller, "graph_steps", 0)),
    )
    state = RunState(harness_fingerprint=initial_fp)
    loop = asyncio.get_running_loop()
    fwd_auth_event = asyncio.Event()

    def _on_fwd_auth_failed() -> None:
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(fwd_auth_event.set)

    try:
        # Step 5: snapshot, attempt dir, sandbox, forwarder, gatekeeper, probe.
        temp_dir, image_id, snapshot, in_tar_path = await _prepare_sandbox_and_inputs(
            state,
            plan=plan,
            config=config,
            budget_controller=budget_controller,
            extra_exclude=extra_exclude,
            harness_nodes=harness_nodes,
            sandbox_cls=sandbox_factory or GvisorHarnessSandbox,
        )
        await _start_proxy_and_probe(
            state,
            plan=plan,
            budget_controller=budget_controller,
            temp_dir=temp_dir,
            snapshot=snapshot,
            in_tar_path=in_tar_path,
            forwarder_factory=forwarder_factory,
            on_fwd_auth_failed=_on_fwd_auth_failed,
        )

        # Step 6: pre-ARM pending marker (file fsync, then DB commit).
        write_pending_marker(
            pending_path=plan.inputs.paths.pending,
            resolved_db=plan.inputs.resolved_db,
            run_id=plan.run_id,
            attempt_id=plan.attempt_id,
        )
        state.pending_written = True

        # Step 7: ARM gatekeeper and run guest harness.
        await arm_and_run_guest(
            state,
            harness_cfg=plan.inputs.harness_cfg,
            guest_log_path=plan.inputs.paths.guest_log,
            guest_deadline=plan.budget.guest_deadline,
            fwd_auth_event=fwd_auth_event,
            monotonic=_monotonic,
        )

        # Step 8: stop gatekeeper, close forwarder, import authoritative ledger.
        await _stop_proxy_and_import_ledger(
            state,
            plan=plan,
            budget_controller=budget_controller,
            fwd_auth_event=fwd_auth_event,
            stop_wait_timeout=stop_wait_timeout,
        )

        # Steps 9-10: export/import/verify /out and apply 5-tier exit precedence.
        await _run_post_guest_phase(
            state,
            plan=plan,
            budget_controller=budget_controller,
            snapshot_tar=snapshot.tar_path,
            image_id=image_id,
            run_tail=run_tail,
            loop=loop,
        )
    except EarlyExit:
        pass
    except Exception as exc:
        log_err(f"Sandboxed harness error: {type(exc).__name__}: {exc}")
        state.exit_code = 1
    finally:
        await _teardown_and_finalize(
            state,
            plan=plan,
            budget_controller=budget_controller,
            baseline=baseline,
            stop_wait_timeout=stop_wait_timeout,
            on_pending_ready=on_pending_ready,
        )

    return state.to_result(
        attempt_id=plan.attempt_id,
        harness_dir_rel=plan.harness_dir_rel,
        paths=plan.inputs.paths,
    )
