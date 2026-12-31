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

"""Authoritative ``ledger.json`` parsing, budget debit, OTel spans, and spend logging.

Handles strict schema validation of ``ledger.json``, post-``STOPPED`` OTel usage
span emission from ``proxy_audit.jsonl``, at-most-once clean or crash-fallback
ledger import into ``BudgetController``, and final ``record_spend`` persistence.
"""

from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import stat
from types import SimpleNamespace
from typing import Any, Callable, Mapping, Optional

from core.budget import BudgetExceededError
from core.cost import record_spend
from core.database import mark_harness_attempt_incomplete
from core.harness_bundle import EVIDENCE_ORIGIN_GUEST_POC
from core.harness_runner.contract import (
    LEDGER_VERSION,
    MAX_AUDIT_BYTES,
    MAX_AUDIT_RECORDS,
    MAX_LEDGER_BYTES,
    RunState,
    U32_MAX,
    U64_MAX,
    VALID_PAUSE_TRIGGERS,
    is_nonneg_int,
    log_err,
    mark_ctrl_ledger_incomplete,
    observe_int,
)
from core.llm_forwarder import ForwarderStats
from core.otel_export import model_call_span

_LEDGER_U64_FIELDS: tuple[str, ...] = (
    "seq",
    "settled_charged",
    "observed_tokens",
    "observed_prompt_tokens",
    "observed_output_tokens",
    "observed_reasoning_tokens",
    "observed_cached_tokens",
    "estimated_debit_tokens",
    "llm_calls",
    "attempts",
    "tool_calls",
    "refusals",
    "unmetered_disconnects",
    "dropped_audit_records",
    "non_strike_count",
    "in_flight",
)
_LEDGER_BOOL_FIELDS: tuple[str, ...] = ("tripwire_killed", "auth_failed", "final")
_LEDGER_ALL_KEYS: frozenset[str] = frozenset(
    (
        "ledger_version",
        "run_id",
        "attempt_id",
        "strikes",
        "pause_trigger",
        "open_leases",
        *_LEDGER_U64_FIELDS,
        *_LEDGER_BOOL_FIELDS,
    )
)


def _no_dup_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = val
    return out


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"invalid JSON constant: {token!r}")


def parse_ledger_file(
    path: Path, *, run_id: str, attempt_id: str
) -> Optional[dict[str, Any]]:
    """Reads and strictly validates ``ledger.json``; returns ``None`` if invalid."""
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_LEDGER_BYTES:
                return None
            raw = fh.read(MAX_LEDGER_BYTES + 1)
    except OSError:
        return None
    if len(raw) > MAX_LEDGER_BYTES:
        return None
    try:
        obj = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_no_dup_keys,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    if not isinstance(obj, dict) or set(obj.keys()) != _LEDGER_ALL_KEYS:
        return None
    ver = obj["ledger_version"]
    if isinstance(ver, bool) or not isinstance(ver, int) or ver != LEDGER_VERSION:
        return None
    if obj["run_id"] != run_id or obj["attempt_id"] != attempt_id:
        return None
    for field in _LEDGER_U64_FIELDS:
        if not is_nonneg_int(obj[field], upper=U64_MAX):
            return None
    if not is_nonneg_int(obj["strikes"], upper=U32_MAX):
        return None
    for field in _LEDGER_BOOL_FIELDS:
        if not isinstance(obj[field], bool):
            return None
    pt = obj["pause_trigger"]
    if not isinstance(pt, str) or (pt != "" and pt not in VALID_PAUSE_TRIGGERS):
        return None
    leases = obj["open_leases"]
    if not isinstance(leases, list):
        return None
    for lease in leases:
        if not isinstance(lease, dict) or set(lease.keys()) != {"req_id", "est"}:
            return None
        if not is_nonneg_int(lease["req_id"]) or not is_nonneg_int(lease["est"]):
            return None
    if not (
        obj["observed_cached_tokens"]
        <= obj["observed_prompt_tokens"]
        <= obj["observed_tokens"]
    ):
        return None
    if obj["observed_reasoning_tokens"] > obj["observed_output_tokens"]:
        return None
    return obj


def _record_usage_span(
    model: str, *, prompt: int, output: int, reasoning: int, cached: int
) -> None:
    with model_call_span("sandboxed_harness_usage", model) as span:
        span.record_usage(
            SimpleNamespace(
                prompt_token_count=prompt,
                candidates_token_count=output,
                thoughts_token_count=reasoning,
                cached_content_token_count=cached,
            )
        )


def _emit_audit_file_spans(
    fd: int, *, default_model: str
) -> tuple[int, int, int, int, int]:
    """Drains settled complete audit records; returns ``(emitted, p, o, r, c)``."""
    emitted = sum_prompt = sum_output = sum_reasoning = sum_cached = 0
    try:
        with os.fdopen(fd, "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return 0, 0, 0, 0, 0
            read_bytes = 0
            idx = 0
            while idx < MAX_AUDIT_RECORDS and read_bytes < MAX_AUDIT_BYTES:
                raw_line = fh.readline(MAX_AUDIT_BYTES - read_bytes + 1)
                if not raw_line:
                    break
                read_bytes += len(raw_line)
                if read_bytes > MAX_AUDIT_BYTES:
                    break
                idx += 1
                try:
                    rec = json.loads(raw_line.decode("utf-8", errors="strict"))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    continue
                if not isinstance(rec, dict):
                    continue
                if (
                    rec.get("event") != "request_settled"
                    or rec.get("outcome") != "complete"
                ):
                    continue
                p = rec.get("prompt_tokens", 0)
                o = rec.get("output_tokens", 0)
                r = rec.get("reasoning_tokens", 0)
                c = rec.get("cached_tokens", 0)
                if not all(is_nonneg_int(x) for x in (p, o, r, c)):
                    continue
                model = str(rec.get("model") or default_model)
                _record_usage_span(model, prompt=p, output=o, reasoning=r, cached=c)
                sum_prompt += p
                sum_output += o
                sum_reasoning += r
                sum_cached += c
                emitted += 1
    except Exception:
        # Telemetry must never break ledger accounting or the scan.
        pass
    return emitted, sum_prompt, sum_output, sum_reasoning, sum_cached


def emit_usage_spans(
    audit_path: Path,
    ledger: Mapping[str, Any],
    *,
    default_model: str,
) -> int:
    """Emits post-``STOPPED`` OTel usage spans from ``proxy_audit.jsonl``/ledger."""
    emitted = sum_prompt = sum_output = sum_reasoning = sum_cached = 0
    try:
        fd = os.open(str(audit_path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        fd = -1
    if fd >= 0:
        emitted, sum_prompt, sum_output, sum_reasoning, sum_cached = (
            _emit_audit_file_spans(fd, default_model=default_model)
        )

    if int(ledger.get("dropped_audit_records", 0) or 0) > 0:
        try:
            _record_usage_span(
                default_model,
                prompt=max(0, int(ledger["observed_prompt_tokens"]) - sum_prompt),
                output=max(0, int(ledger["observed_output_tokens"]) - sum_output),
                reasoning=max(0, int(ledger["observed_reasoning_tokens"]) - sum_reasoning),
                cached=max(0, int(ledger["observed_cached_tokens"]) - sum_cached),
            )
            emitted += 1
        except Exception:
            pass
    return emitted


def record_ledger_incomplete(
    state: RunState,
    *,
    budget_controller: Any,
    resolved_db: str,
    run_id: str,
    attempt_id: str,
    reason: str,
) -> None:
    """Marks the attempt's ledger incomplete on state, controller, and DB."""
    state.ledger_incomplete = True
    with contextlib.suppress(Exception):
        mark_ctrl_ledger_incomplete(budget_controller)
    state.pause_trigger = "tripwire_killed" if state.tripwire_killed else "ledger_incomplete"
    with contextlib.suppress(Exception):
        budget_controller.pause_trigger = state.pause_trigger
    with contextlib.suppress(Exception):
        mark_harness_attempt_incomplete(resolved_db, run_id, attempt_id, reason=reason)
    log_err(f"Ledger incomplete: {reason}")


def _observe_guest_metrics(
    budget_controller: Any,
    *,
    observed_tokens: int,
    estimated_debit_tokens: int,
    unmetered_disconnects: int,
    guest_tokens: int,
    guest_calls: int,
    guest_attempts: int,
    guest_tool_calls: int,
    refusals: int,
    dropped_audit_records: int,
) -> None:
    observe_int(budget_controller, "observed_tokens", observed_tokens)
    observe_int(budget_controller, "estimated_debit_tokens", estimated_debit_tokens)
    observe_int(budget_controller, "unmetered_disconnects", unmetered_disconnects)
    observe_int(budget_controller, "guest_tokens", guest_tokens)
    observe_int(budget_controller, "guest_llm_calls", guest_calls)
    observe_int(budget_controller, "guest_attempts", guest_attempts)
    observe_int(budget_controller, "guest_tool_calls", guest_tool_calls)
    observe_int(budget_controller, "guest_refusals", refusals)
    observe_int(budget_controller, "guest_dropped_audit_records", dropped_audit_records)


def _apply_clean_ledger(
    state: RunState,
    *,
    ledger: Mapping[str, Any],
    budget_controller: Any,
    audit_path: Path,
    default_bare_model: str,
) -> None:
    obs_tok = int(ledger["observed_tokens"])
    est_tok = int(ledger["estimated_debit_tokens"])
    settled = int(ledger["settled_charged"])
    state.guest_calls = int(ledger["llm_calls"])
    state.guest_attempts = int(ledger["attempts"])
    state.guest_tool_calls = int(ledger["tool_calls"])
    try:
        budget_controller.record_tokens(
            count=obs_tok + est_tok,
            cached_count=int(ledger["observed_cached_tokens"]),
            prompt_count=int(ledger["observed_prompt_tokens"]),
            output_count=int(ledger["observed_output_tokens"]),
            reasoning_count=int(ledger["observed_reasoning_tokens"]),
            llm_calls=state.guest_calls,
            charged_tokens=settled,
        )
    except BudgetExceededError as be:
        # BudgetController.record_tokens applies the debit before check_budget().
        state.import_budget_exceeded = True
        state.pause_trigger = str(be.trigger or "token_budget")
        budget_controller.pause_trigger = state.pause_trigger
        budget_controller.is_paused = True
    else:
        eff_pt = (
            str(ledger["pause_trigger"])
            or (state.gk.pause_trigger if state.gk is not None else "")
            or state.host_pause_trigger
        )
        if eff_pt:
            state.pause_trigger = eff_pt
            budget_controller.pause_trigger = eff_pt
            budget_controller.is_paused = False

    _observe_guest_metrics(
        budget_controller,
        observed_tokens=obs_tok,
        estimated_debit_tokens=est_tok,
        unmetered_disconnects=int(ledger["unmetered_disconnects"]),
        guest_tokens=settled,
        guest_calls=state.guest_calls,
        guest_attempts=state.guest_attempts,
        guest_tool_calls=state.guest_tool_calls,
        refusals=int(ledger["refusals"]),
        dropped_audit_records=int(ledger["dropped_audit_records"]),
    )
    state.clean_debit_complete = True
    with contextlib.suppress(Exception):
        emit_usage_spans(audit_path, ledger, default_model=default_bare_model)


def _apply_fallback_ledger(
    state: RunState,
    *,
    ledger: Optional[Mapping[str, Any]],
    fwd_stats: ForwarderStats,
    budget_controller: Any,
    gk_rc: int,
    gk_stopped: bool,
    gk_timed_out: bool,
) -> str:
    """Applies conservative crash/non-final/timeout debit and returns reason string."""
    state.ledger_incomplete = True
    if ledger is not None:
        leases = ledger["open_leases"]
        lease_sum = sum(int(item["est"]) for item in leases)
        charged = int(ledger["settled_charged"]) + lease_sum
        state.guest_calls = int(ledger["llm_calls"]) + len(leases)
        state.guest_attempts = max(
            int(ledger["attempts"]), int(fwd_stats.dispatched_attempts)
        )
        state.guest_tool_calls = int(ledger["tool_calls"])
        obs_tok = int(ledger["observed_tokens"])
        est_tok = int(ledger["estimated_debit_tokens"]) + lease_sum
        unmetered = int(ledger["unmetered_disconnects"]) + len(leases)
        refusals = int(ledger["refusals"])
        dropped = int(ledger["dropped_audit_records"])
        reason = (
            f"non_final_ledger(rc={gk_rc},stopped={gk_stopped},"
            f"timed_out={gk_timed_out},final={ledger['final']},"
            f"in_flight={ledger['in_flight']},leases={len(leases)})"
        )
    else:
        charged = max(0, int(fwd_stats.dispatched_est_tokens))
        state.guest_calls = max(0, int(fwd_stats.dispatched_attempts))
        state.guest_attempts = state.guest_calls
        state.guest_tool_calls = 0
        obs_tok = 0
        est_tok = charged
        unmetered = state.guest_calls
        refusals = 0
        dropped = 0
        reason = (
            f"missing_or_invalid_ledger(rc={gk_rc},stopped={gk_stopped},"
            f"timed_out={gk_timed_out})"
        )

    with contextlib.suppress(BudgetExceededError):
        budget_controller.record_tokens(
            count=charged,
            charged_tokens=charged,
            llm_calls=state.guest_calls,
        )
    _observe_guest_metrics(
        budget_controller,
        observed_tokens=obs_tok,
        estimated_debit_tokens=est_tok,
        unmetered_disconnects=unmetered,
        guest_tokens=charged,
        guest_calls=state.guest_calls,
        guest_attempts=state.guest_attempts,
        guest_tool_calls=state.guest_tool_calls,
        refusals=refusals,
        dropped_audit_records=dropped,
    )
    return reason


def import_ledger_once(
    state: RunState,
    *,
    budget_controller: Any,
    ledger_path: Path,
    audit_path: Path,
    resolved_db: str,
    run_id: str,
    attempt_id: str,
    default_bare_model: str,
    gk_rc: int,
    gk_stopped: bool,
    gk_timed_out: bool,
) -> None:
    """Imports ``ledger.json`` (or forwarder fallback) at most once per attempt."""
    if state.import_started:
        return
    state.import_started = True

    try:
        fwd_stats = (
            state.forwarder.stats()
            if state.forwarder is not None
            else ForwarderStats(0, 0, False, 0)
        )
        if fwd_stats.auth_failed:
            state.auth_failed = True

        try:
            ledger = parse_ledger_file(
                ledger_path, run_id=run_id, attempt_id=attempt_id
            )
        except Exception as exc:
            log_err(
                f"Failed to parse ledger.json ({type(exc).__name__}); "
                "using forwarder fallback."
            )
            ledger = None
        if ledger is not None:
            if ledger["tripwire_killed"]:
                state.tripwire_killed = True
            if ledger["auth_failed"]:
                state.auth_failed = True

        is_clean = (
            not gk_timed_out
            and gk_stopped
            and gk_rc == 0
            and ledger is not None
            and ledger["final"] is True
            and ledger["in_flight"] == 0
            and ledger["open_leases"] == []
        )
        if is_clean and ledger is not None:
            _apply_clean_ledger(
                state,
                ledger=ledger,
                budget_controller=budget_controller,
                audit_path=audit_path,
                default_bare_model=default_bare_model,
            )
            return

        reason = _apply_fallback_ledger(
            state,
            ledger=ledger,
            fwd_stats=fwd_stats,
            budget_controller=budget_controller,
            gk_rc=gk_rc,
            gk_stopped=gk_stopped,
            gk_timed_out=gk_timed_out,
        )
        record_ledger_incomplete(
            state,
            budget_controller=budget_controller,
            resolved_db=resolved_db,
            run_id=run_id,
            attempt_id=attempt_id,
            reason=reason,
        )
    except Exception as exc:
        # Never retry a possibly applied debit; keep pending and mark incomplete.
        state.clean_debit_complete = False
        record_ledger_incomplete(
            state,
            budget_controller=budget_controller,
            resolved_db=resolved_db,
            run_id=run_id,
            attempt_id=attempt_id,
            reason=f"ledger_import_error({type(exc).__name__})",
        )


def record_attempt_spend(
    state: RunState,
    *,
    budget_controller: Any,
    resolved_db: str,
    run_id: str,
    attempt_id: str,
    resolved_target: Path,
    scan_mode: str,
    pending_path: Path,
    tokens_before: int,
    calls_before: int,
    steps_before: int,
    elapsed_seconds: float,
    on_pending_ready: Optional[Callable[[str, Path], None]],
) -> None:
    """Persists ``campaign_spend`` once and gates ``pending_ready_to_clear``."""
    state.spend_recorded = True
    spend_tokens = max(
        0, int(getattr(budget_controller, "accumulated_tokens", 0)) - tokens_before
    )
    spend_calls = max(
        0, int(getattr(budget_controller, "llm_calls", 0)) - calls_before
    )
    spend_steps = max(
        0, int(getattr(budget_controller, "graph_steps", 0)) - steps_before
    )
    try:
        spend_ok = (
            record_spend(
                resolved_db,
                run_id,
                str(resolved_target),
                scan_mode,
                tokens=spend_tokens,
                llm_calls=spend_calls,
                graph_steps=spend_steps,
                elapsed_seconds=elapsed_seconds,
                metadata={
                    **state.tail_spend_meta,
                    "harness_mode": "sandboxed",
                    "attempt_id": attempt_id,
                    "evidence_origin": EVIDENCE_ORIGIN_GUEST_POC,
                    "unexamined": True,
                },
                harness_fingerprint=state.harness_fingerprint,
            )
            is True
        )
    except Exception:
        spend_ok = False

    if state.clean_debit_complete and not state.ledger_incomplete:
        if spend_ok:
            state.pending_ready_to_clear = True
            if on_pending_ready is not None:
                try:
                    on_pending_ready(attempt_id, pending_path)
                except Exception as exc:
                    log_err(
                        f"on_pending_ready callback failed: "
                        f"{type(exc).__name__}: {exc}"
                    )
        else:
            state.ledger_incomplete = True
            state.pending_ready_to_clear = False
            mark_ctrl_ledger_incomplete(budget_controller)
            if not state.tripwire_killed:
                state.pause_trigger = "ledger_incomplete"
                budget_controller.pause_trigger = "ledger_incomplete"
            mark_harness_attempt_incomplete(
                resolved_db, run_id, attempt_id, reason="record_spend_failed"
            )
            state.exit_code = 1
            log_err("record_spend returned False; keeping pending marker.")
    else:
        state.pending_ready_to_clear = False
        state.exit_code = 1
