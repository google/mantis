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

"""Thread-safe budget, attempt, and deadline gate for the sliced ADK tail."""

from __future__ import annotations

from contextlib import contextmanager
import contextvars
import math
import threading
import time
from typing import Any, Iterator, Optional

__all__ = [
    "TailBudgetGate",
    "current_tail_budget_gate",
    "use_tail_budget_gate",
]


def _latch_budget_paused(controller: Any, trigger: str) -> None:
    """Marks ``controller`` paused and latches ``trigger`` without overwriting an earlier one."""
    if controller is None:
        return
    try:
        controller.is_paused = True
        clean = str(trigger or "").strip()
        if clean:
            prior = getattr(controller, "pause_trigger", "")
            if not (isinstance(prior, str) and prior.strip()):
                controller.pause_trigger = clean
    except Exception:
        pass


def _meter_aborted_continuation_usage(
    usage_total: Optional[dict],
    *,
    original_trigger: str = "",
) -> None:
    """Charges accumulated usage from an aborted continuation once without
    masking the original BudgetExceededError or its pause_trigger."""
    if not usage_total:
        return
    try:
        total = int(usage_total.get("total_tokens") or 0)
        cached = int(usage_total.get("cached_tokens") or 0)
        prompt = int(usage_total.get("prompt_tokens") or 0)
        output = int(usage_total.get("completion_tokens") or 0)
        reasoning = int(usage_total.get("reasoning_tokens") or 0)
    except (TypeError, ValueError):
        return
    if total <= 0:
        return
    from core.context import current_run_context

    ctx = current_run_context.get()
    controller = getattr(ctx, "budget_controller", None) if ctx else None
    if controller is None:
        gate = current_tail_budget_gate.get()
        controller = getattr(gate, "_controller", None) if gate is not None else None
    record_fn = getattr(controller, "record_tokens", None) if controller is not None else None
    if not callable(record_fn):
        return
    _latch_budget_paused(controller, original_trigger)
    prior_trigger = getattr(controller, "pause_trigger", "")
    try:
        record_fn(
            total,
            cached_count=cached,
            prompt_count=prompt,
            output_count=output,
            reasoning_count=reasoning,
        )
    except Exception as exc:
        if type(exc).__name__ != "BudgetExceededError":
            raise
        if isinstance(prior_trigger, str) and prior_trigger.strip():
            try:
                controller.pause_trigger = prior_trigger
            except Exception:
                pass


def _clamp_tail_timeout(raw: Any, remaining: float) -> float:
    """Clamps an optional timeout value to a finite positive value <= remaining."""
    if raw is None or isinstance(raw, bool):
        return remaining
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return remaining
    if not math.isfinite(val) or val <= 0.0:
        return remaining
    return min(val, remaining)


class TailBudgetGate:
    """Thread-safe, non-awaiting budget/attempt/deadline gate for the sliced ADK tail."""

    def __init__(
        self,
        *,
        controller: Any,  # BudgetController or CampaignBudgetScope
        guest_calls: int,
        guest_attempts: int,
        max_llm_calls: int,
        max_attempts: int,
        deadline_monotonic: float,
        run_id: str = "",
    ) -> None:
        self._controller = controller
        self._guest_calls = max(0, int(guest_calls))
        self._guest_attempts = max(0, int(guest_attempts))
        self._max_llm_calls = max(0, int(max_llm_calls))
        self._max_attempts = max(0, int(max_attempts))
        self._deadline_monotonic = float(deadline_monotonic)
        self._run_id = str(run_id or "")
        self._lock = threading.Lock()
        self._tail_calls = 0
        self._tail_attempts = 0

    def _controller_llm_calls(self) -> int:
        if self._controller is None:
            return 0
        calls = max(0, int(getattr(self._controller, "llm_calls", 0) or 0))
        parent = getattr(self._controller, "_parent", None)
        if parent is not None:
            parent_calls = getattr(parent, "llm_calls", None)
            if isinstance(parent_calls, int) and not isinstance(parent_calls, bool):
                calls = max(calls, parent_calls)
        return calls

    @property
    def tail_calls(self) -> int:
        with self._lock:
            return self._tail_calls

    @property
    def tail_attempts(self) -> int:
        with self._lock:
            return self._tail_attempts

    @property
    def total_attempts(self) -> int:
        with self._lock:
            return self._guest_attempts + self._tail_attempts

    def _controller_exhaustion_locked(self) -> Optional[tuple[str, Any, Any, str]]:
        parent = getattr(self._controller, "_parent", None)
        own_paused = getattr(self._controller, "is_paused", False) is True
        parent_paused = parent is not None and getattr(parent, "is_paused", False) is True
        if own_paused:
            prior = getattr(self._controller, "pause_trigger", "")
            if isinstance(prior, str) and prior.strip():
                trig = prior.strip()
                return (trig, "paused", "active", f"Tail verification budget controller is paused ({trig})")
        if parent_paused:
            prior = getattr(parent, "pause_trigger", "")
            if isinstance(prior, str) and prior.strip():
                trig = prior.strip()
                return (trig, "paused", "active", f"Tail verification parent budget controller is paused ({trig})")
        own_acc = getattr(self._controller, "accumulated_tokens", None)
        parent_acc = (
            getattr(parent, "accumulated_tokens", None) if parent is not None else None
        )
        acc_vals = [
            v
            for v in (own_acc, parent_acc)
            if isinstance(v, (int, float)) and not isinstance(v, bool)
        ]
        if acc_vals:
            eff_acc = max(acc_vals)
            cfgs = (
                getattr(self._controller, "config", None),
                getattr(parent, "config", None) if parent is not None else None,
            )
            for cfg in cfgs:
                max_tok = getattr(cfg, "max_tokens", None) if cfg is not None else None
                if (
                    isinstance(max_tok, int)
                    and not isinstance(max_tok, bool)
                    and max_tok > 0
                    and eff_acc >= max_tok
                ):
                    return (
                        "token_budget",
                        eff_acc,
                        max_tok,
                        f"Tail verification token budget reached ({eff_acc} >= {max_tok})",
                    )
        camp_max = getattr(self._controller, "campaign_max_tokens", None)
        if (
            isinstance(camp_max, int)
            and not isinstance(camp_max, bool)
            and camp_max > 0
            and isinstance(own_acc, (int, float))
            and not isinstance(own_acc, bool)
            and own_acc >= camp_max
        ):
            return (
                "campaign_tokens",
                own_acc,
                camp_max,
                f"Tail verification campaign token budget reached ({own_acc} >= {camp_max})",
            )
        if own_paused or parent_paused:
            return (
                "budget_exceeded",
                "paused",
                "active",
                "Tail verification budget controller is already paused",
            )
        return None

    def _latch_paused_locked(self, trigger: str) -> None:
        _latch_budget_paused(self._controller, trigger)
        if self._controller is not None:
            try:
                from core.context import current_run_context

                ctx_bc = getattr(current_run_context.get(), "budget_controller", None)
            except Exception:
                ctx_bc = None
            if (
                ctx_bc is not None
                and ctx_bc is not self._controller
                and getattr(ctx_bc, "_parent", None) is self._controller
            ):
                _latch_budget_paused(ctx_bc, trigger)

    def _raise_exceeded_locked(
        self, trigger: str, current_value: Any, limit_value: Any, details: str
    ) -> None:
        from core.budget import BudgetExceededError

        self._latch_paused_locked(trigger)
        raise BudgetExceededError(
            trigger,
            current_value,
            limit_value,
            self._run_id,
            details=details,
        )

    def _check_deadline_locked(self, *, context: str) -> float:
        now = time.monotonic()
        remaining = self._deadline_monotonic - now
        if not math.isfinite(remaining) or remaining <= 0.0:
            self._raise_exceeded_locked(
                "wall_clock",
                f"{now:.3f}s",
                f"{self._deadline_monotonic:.3f}s",
                f"Tail verification wall-clock deadline reached {context}",
            )
        return remaining

    def has_remaining(self) -> bool:
        with self._lock:
            now = time.monotonic()
            remaining = self._deadline_monotonic - now
            if not math.isfinite(remaining) or remaining <= 0.0:
                return False
            if self._controller_exhaustion_locked() is not None:
                return False
            ctrl_calls = self._controller_llm_calls()
            if max(ctrl_calls, self._guest_calls + self._tail_calls) >= self._max_llm_calls:
                return False
            if self._guest_attempts + self._tail_attempts >= self._max_attempts:
                return False
            return True

    def before_call(self) -> None:
        """Checks deadline, controller pause/token ceilings, and
        max(ctrl.llm_calls, guest_calls + tail_calls) < max_llm_calls;
        increments tail_calls. Raises BudgetExceededError."""
        with self._lock:
            self._check_deadline_locked(context="before LLM call")
            exhausted = self._controller_exhaustion_locked()
            if exhausted is not None:
                self._raise_exceeded_locked(*exhausted)
            used_calls = max(self._controller_llm_calls(), self._guest_calls + self._tail_calls)
            if used_calls >= self._max_llm_calls:
                self._raise_exceeded_locked(
                    "llm_calls_limit",
                    used_calls,
                    self._max_llm_calls,
                    f"Tail verification LLM call limit reached ({used_calls} >= {self._max_llm_calls})",
                )
            self._tail_calls += 1

    def _check_deadline(self, *, context: str = "during LLM stream") -> float:
        with self._lock:
            return self._check_deadline_locked(context=context)

    def _check_attempt(self, *, consume: bool) -> float:
        with self._lock:
            remaining = self._check_deadline_locked(context="before LLM attempt")
            exhausted = self._controller_exhaustion_locked()
            if exhausted is not None:
                self._raise_exceeded_locked(*exhausted)
            ctrl_calls = self._controller_llm_calls()
            if ctrl_calls >= self._max_llm_calls:
                self._raise_exceeded_locked(
                    "llm_calls_limit",
                    ctrl_calls,
                    self._max_llm_calls,
                    f"Tail verification LLM call limit reached ({ctrl_calls} >= {self._max_llm_calls})",
                )
            used_attempts = self._guest_attempts + self._tail_attempts
            if used_attempts >= self._max_attempts:
                self._raise_exceeded_locked(
                    "attempt_limit",
                    used_attempts,
                    self._max_attempts,
                    f"Tail verification LLM attempt limit reached ({used_attempts} >= {self._max_attempts})",
                )
            if consume:
                self._tail_attempts += 1
            return remaining

    def before_attempt(self, call_kwargs: dict[str, Any]) -> dict[str, Any]:
        """Checks deadline, controller pause/token ceilings,
        ctrl.llm_calls < max_llm_calls, and
        guest_attempts + tail_attempts < max_attempts; increments tail_attempts.
        Returns a shallow copy of call_kwargs with timeout (and stream_timeout if present)
        clamped to remaining seconds (> 0), max_retries=0, num_retries=0.
        Raises BudgetExceededError on exhaustion."""
        remaining = self._check_attempt(consume=True)

        out = dict(call_kwargs)
        out["timeout"] = _clamp_tail_timeout(out.get("timeout"), remaining)
        if "stream_timeout" in out:
            out["stream_timeout"] = _clamp_tail_timeout(out.get("stream_timeout"), remaining)
        out["max_retries"] = 0
        out["num_retries"] = 0
        return out


current_tail_budget_gate: contextvars.ContextVar[Optional[TailBudgetGate]] = contextvars.ContextVar(
    "current_tail_budget_gate", default=None
)


def _check_tail_retry_remaining(remaining: float) -> tuple[float, Optional[float]]:
    """Fails fast before backoff sleep when the active TailBudgetGate is exhausted,
    and returns ``(capped_remaining, gate_remaining)`` without incrementing counters."""
    gate = current_tail_budget_gate.get()
    if gate is None:
        return remaining, None
    gate_rem = gate._check_attempt(consume=False)
    return min(remaining, gate_rem), gate_rem


@contextmanager
def use_tail_budget_gate(gate: Optional[TailBudgetGate]) -> Iterator[Optional[TailBudgetGate]]:
    """Activates `gate` in `current_tail_budget_gate` for the duration of the block."""
    token = current_tail_budget_gate.set(gate)
    try:
        yield gate
    finally:
        current_tail_budget_gate.reset(token)
