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

"""Compaction thresholds, SDK budget limits, and stop-reason mapping."""

from __future__ import annotations

import dataclasses
from typing import Any, NoReturn, Optional

from core.budget import BudgetExceededError
from core.config import (
    _effective_context_window,
    _reason_code_name,
    _run_budget_controller,
    resolve_input_token_cap,
)

ANTIGRAVITY_COMPACTION_RATIO = 0.8
DEFAULT_ANTIGRAVITY_COMPACTION_THRESHOLD = 200_000

_MAX_INT32 = 2**31 - 1
_MAX_INT64 = 2**63 - 1
_NORMAL_STOP_REASONS = frozenset({
    "",
    "UNSPECIFIED",
    "STOP_REASON_UNSPECIFIED",
    "NONE",
    "STOP",
    "END_TURN",
})
_TOKEN_STOP_REASONS = frozenset({
    "MAX_INPUT_TOKENS_EXCEEDED",
    "MAX_OUTPUT_TOKENS_EXCEEDED",
    "MAX_TOTAL_TOKENS_EXCEEDED",
})
_QUOTA_STOP_REASONS = frozenset({
    "QUOTA_EXHAUSTED",
    "RESOURCE_EXHAUSTED",
})


class AntigravityQuotaExhaustedError(RuntimeError):
    """Retryable error raised when an Antigravity turn stops on quota/429."""

    status_code: int = 429


@dataclasses.dataclass(frozen=True)
class AntigravityBudgetLimits:
    """SDK-compatible budget caps derived from a Mantis ``BudgetController``."""

    max_model_calls: Optional[int] = None
    max_tool_calls: Optional[int] = None
    max_total_tokens: Optional[int] = None
    token_trigger: str = "token_budget"

    def to_sdk_kwargs(self) -> dict[str, int]:
        out: dict[str, int] = {}
        if self.max_model_calls is not None:
            out["max_model_calls"] = self.max_model_calls
        if self.max_tool_calls is not None:
            out["max_tool_calls"] = self.max_tool_calls
        if self.max_total_tokens is not None:
            out["max_total_tokens"] = self.max_total_tokens
        return out


def resolve_antigravity_compaction_threshold(
    model_id: str,
    explicit_threshold: Optional[int] = None,
) -> int:
    """Resolves ``CompactionConfig.token_threshold`` for an Antigravity node.

    Uses ``explicit_threshold`` when the operator explicitly configured
    ``compaction_token_threshold``; otherwise 80% of
    ``_effective_context_window(model_id)`` (tighter of model input limit and
    ``MANTIS_MAX_INPUT_TOKENS``); otherwise ``200_000``.
    """
    if explicit_threshold is not None:
        if isinstance(explicit_threshold, bool):
            raise ValueError(
                f"compaction_token_threshold must be a positive int, got {explicit_threshold!r}"
            )
        val = int(explicit_threshold)
        if val <= 0:
            raise ValueError(
                f"compaction_token_threshold must be > 0, got {explicit_threshold!r}"
            )
        return val
    limit = _effective_context_window(model_id)
    if limit is None:
        limit = resolve_input_token_cap()
    if limit is not None and limit > 0:
        return max(1, int(limit * ANTIGRAVITY_COMPACTION_RATIO))
    return DEFAULT_ANTIGRAVITY_COMPACTION_THRESHOLD


def _effective_token_charge(total: int, cached: int, cache_discount: float) -> int:
    if total <= 0:
        return 0
    if cached > 0:
        uncached = max(0, total - cached)
        return int(uncached + cached * cache_discount)
    return total


def _mark_budget_paused(budget_controller: Any, trigger: str) -> None:
    if budget_controller is None:
        return
    try:
        budget_controller.is_paused = True
        if not getattr(budget_controller, "pause_trigger", ""):
            budget_controller.pause_trigger = trigger
    except Exception:
        pass


def _raise_budget_exceeded(
    budget_controller: Any,
    *,
    trigger: str,
    current_value: Any,
    limit_value: Any,
    run_id: str,
    details: str,
) -> NoReturn:
    _mark_budget_paused(budget_controller, trigger)
    raise BudgetExceededError(
        trigger=trigger,
        current_value=current_value,
        limit_value=limit_value,
        run_id=run_id,
        details=details,
    )


def _remaining_model_calls(
    budget_controller: Any,
    cfg: Any,
    *,
    run_id: str,
    clean_node: str,
) -> Optional[int]:
    llm_limit = int(getattr(cfg, "max_llm_calls", 0) or 0)
    if llm_limit <= 0:
        return None
    used_calls = int(getattr(budget_controller, "campaign_llm_calls", 0) or 0)
    rem_calls = llm_limit - used_calls
    if rem_calls <= 0:
        _raise_budget_exceeded(
            budget_controller,
            trigger="llm_calls_limit",
            current_value=used_calls,
            limit_value=llm_limit,
            run_id=run_id,
            details=(
                f"Campaign LLM calls {used_calls} reached ceiling of {llm_limit} "
                f"before starting node '{clean_node}'."
            ),
        )
    return min(rem_calls, _MAX_INT32)


def _remaining_tool_calls(
    budget_controller: Any,
    cfg: Any,
    *,
    run_id: str,
    clean_node: str,
) -> Optional[int]:
    tool_limit = int(getattr(cfg, "max_node_tool_calls", 0) or 0)
    if tool_limit <= 0:
        return None
    visits = getattr(budget_controller, "node_visit_counts", None) or {}
    visit_idx = int(visits.get(clean_node, 1) or 1)
    tool_counts = getattr(budget_controller, "node_tool_counts", None) or {}
    used_tools = int(tool_counts.get(f"{clean_node}@{visit_idx}", 0) or 0)
    rem_tools = tool_limit - used_tools
    if rem_tools <= 0:
        _raise_budget_exceeded(
            budget_controller,
            trigger="node_tool_calls_ceiling",
            current_value=used_tools,
            limit_value=tool_limit,
            run_id=run_id,
            details=(
                f"Node '{clean_node}' (visit {visit_idx}) reached max tool calls "
                f"limit of {tool_limit}."
            ),
        )
    return min(rem_tools, _MAX_INT32)


def _remaining_token_limit(
    budget_controller: Any,
    run_bc: Any,
    run_cfg: Any,
    *,
    run_id: str,
    clean_node: str,
) -> tuple[Optional[int], str]:
    rem_tokens: Optional[int] = None
    token_trigger = "token_budget"
    token_current = 0
    token_limit = 0

    run_max = int(getattr(run_cfg, "max_tokens", 0) or 0)
    if run_max > 0:
        run_used = int(getattr(run_bc, "accumulated_tokens", 0) or 0)
        rem_tokens = run_max - run_used
        token_trigger = "token_budget"
        token_current = run_used
        token_limit = run_max

    camp_max = int(getattr(budget_controller, "campaign_max_tokens", 0) or 0)
    if camp_max > 0:
        camp_used = int(getattr(budget_controller, "accumulated_tokens", 0) or 0)
        rem_camp = camp_max - camp_used
        if rem_tokens is None or rem_camp < rem_tokens:
            rem_tokens = rem_camp
            token_trigger = "campaign_tokens"
            token_current = camp_used
            token_limit = camp_max

    if rem_tokens is None:
        return None, token_trigger
    if rem_tokens <= 0:
        _raise_budget_exceeded(
            budget_controller,
            trigger=token_trigger,
            current_value=token_current,
            limit_value=token_limit,
            run_id=run_id,
            details=(
                f"Accumulated tokens {token_current:,} reached ceiling of "
                f"{token_limit:,} before starting node '{clean_node}'."
            ),
        )
    return min(rem_tokens, _MAX_INT64), token_trigger


def compute_antigravity_budget_limits(
    budget_controller: Any,
    node_id: str = "",
) -> AntigravityBudgetLimits:
    """Derives SDK ``BudgetConfig`` limits from remaining ``BudgetController`` budget.

    Fails fast with ``BudgetExceededError`` if any active ceiling is already
    exhausted so we never spawn ``localharness`` on a spent budget.

    Note on cached tokens: the SDK's ``max_total_tokens`` counts net uncached
    input plus output (``total - cached``), whereas Mantis charges
    ``(total - cached) + cached * cache_discount >= total - cached``. Passing
    the remaining effective token allowance as ``max_total_tokens`` therefore
    never stops a turn below Mantis's ceiling; mid-turn usage checks and
    ``BudgetController.record_tokens`` enforce Mantis's exact
    ``cache_discount``-weighted limit.
    """
    if budget_controller is None:
        return AntigravityBudgetLimits()

    if hasattr(budget_controller, "check_budget"):
        budget_controller.check_budget()

    cfg = getattr(budget_controller, "config", None)
    run_bc = _run_budget_controller(budget_controller)
    run_cfg = getattr(run_bc, "config", cfg)
    run_id = str(getattr(budget_controller, "run_id", "") or "")
    clean_node = node_id.split("/")[-1].split("@")[0] if node_id else "unknown"

    max_model_calls = _remaining_model_calls(
        budget_controller, cfg, run_id=run_id, clean_node=clean_node
    )
    max_tool_calls = _remaining_tool_calls(
        budget_controller, cfg, run_id=run_id, clean_node=clean_node
    )
    max_total_tokens, token_trigger = _remaining_token_limit(
        budget_controller, run_bc, run_cfg, run_id=run_id, clean_node=clean_node
    )
    return AntigravityBudgetLimits(
        max_model_calls=max_model_calls,
        max_tool_calls=max_tool_calls,
        max_total_tokens=max_total_tokens,
        token_trigger=token_trigger,
    )


def _check_mid_turn_budget(
    budget_controller: Any,
    usage: Any,
    *,
    node_id: str,
    check_tokens: bool,
) -> None:
    """Checks wall-clock (and optionally effective cached-weighted tokens) mid-turn."""
    if budget_controller is None:
        return
    if hasattr(budget_controller, "check_budget"):
        budget_controller.check_budget()
    if not check_tokens or usage is None:
        return
    total = int(getattr(usage, "total_token_count", 0) or 0)
    if total <= 0:
        return
    cached = max(0, int(getattr(usage, "cached_content_token_count", 0) or 0))
    cfg = getattr(budget_controller, "config", None)
    raw_discount = getattr(cfg, "cache_discount", 0.1)
    discount = 0.1 if raw_discount is None else float(raw_discount)
    turn_effective = _effective_token_charge(total, cached, discount)
    run_id = str(getattr(budget_controller, "run_id", "") or "")

    run_bc = _run_budget_controller(budget_controller)
    run_max = int(getattr(getattr(run_bc, "config", cfg), "max_tokens", 0) or 0)
    if run_max > 0:
        projected = int(getattr(run_bc, "accumulated_tokens", 0) or 0) + turn_effective
        if projected >= run_max:
            _raise_budget_exceeded(
                budget_controller,
                trigger="token_budget",
                current_value=projected,
                limit_value=run_max,
                run_id=run_id,
                details=(
                    f"Node '{node_id}' reached effective token ceiling "
                    f"({projected:,} >= {run_max:,}) mid-turn."
                ),
            )

    camp_max = int(getattr(budget_controller, "campaign_max_tokens", 0) or 0)
    if camp_max > 0:
        projected = int(getattr(budget_controller, "accumulated_tokens", 0) or 0) + turn_effective
        if projected >= camp_max:
            _raise_budget_exceeded(
                budget_controller,
                trigger="campaign_tokens",
                current_value=projected,
                limit_value=camp_max,
                run_id=run_id,
                details=(
                    f"Node '{node_id}' reached campaign token ceiling "
                    f"({projected:,} >= {camp_max:,}) mid-turn."
                ),
            )


def _normalize_stop_reason(val: Any) -> str:
    name = _reason_code_name(val)
    if name.startswith("STOP_REASON_"):
        name = name[len("STOP_REASON_"):]
    return name


def raise_for_stop_reason(
    stop_reason: Any,
    *,
    node_id: str,
    budget_controller: Any = None,
    budget_limits: Optional[AntigravityBudgetLimits] = None,
    run_id: str = "",
) -> None:
    """Raises an exception if ``stop_reason`` indicates a truncated or failed turn."""
    name = _normalize_stop_reason(stop_reason)
    if name in _NORMAL_STOP_REASONS:
        return

    cfg = getattr(budget_controller, "config", None) if budget_controller is not None else None
    eff_run_id = run_id or str(getattr(budget_controller, "run_id", "") or "")
    limits = budget_limits or AntigravityBudgetLimits()
    halt_details = f"Node '{node_id}' halted by Antigravity SDK ({name})."

    budget_stop: Optional[tuple[str, Any]] = None
    if name == "MAX_MODEL_CALLS_EXCEEDED":
        limit_val: Any = int(getattr(cfg, "max_llm_calls", 0) or 0) or (
            limits.max_model_calls or "configured"
        )
        budget_stop = ("llm_calls_limit", limit_val)
    elif name == "MAX_TOOL_CALLS_EXCEEDED":
        limit_val = int(getattr(cfg, "max_node_tool_calls", 0) or 0) or (
            limits.max_tool_calls or "configured"
        )
        budget_stop = ("node_tool_calls_ceiling", limit_val)
    elif name in _TOKEN_STOP_REASONS:
        trigger = limits.token_trigger or "token_budget"
        if trigger == "campaign_tokens":
            limit_val = int(getattr(budget_controller, "campaign_max_tokens", 0) or 0) or (
                limits.max_total_tokens or "configured"
            )
        else:
            limit_val = int(getattr(cfg, "max_tokens", 0) or 0) or (
                limits.max_total_tokens or "configured"
            )
        budget_stop = (trigger, limit_val)

    if budget_stop is not None:
        trigger, limit_val = budget_stop
        _raise_budget_exceeded(
            budget_controller,
            trigger=trigger,
            current_value="limit exceeded",
            limit_value=limit_val,
            run_id=eff_run_id,
            details=halt_details,
        )

    if name in _QUOTA_STOP_REASONS:
        raise AntigravityQuotaExhaustedError(
            f"Node '{node_id}' halted by Antigravity SDK: RESOURCE_EXHAUSTED ({name})."
        )

    raise RuntimeError(
        f"Node '{node_id}' halted by Antigravity SDK with stop_reason={name}."
    )


def _read_conversation_stop_reason(conversation: Any, fallback_step_reason: Any = None) -> str:
    for attr in ("last_turn_stop_reason", "_last_turn_stop_reason"):
        val = getattr(conversation, attr, None)
        norm = _normalize_stop_reason(val)
        if norm and norm not in _NORMAL_STOP_REASONS:
            return norm
    return _normalize_stop_reason(fallback_step_reason)
