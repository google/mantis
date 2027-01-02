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

"""Per-turn state, step observation, usage metering, and output finalization."""

from __future__ import annotations

from collections.abc import AsyncGenerator, AsyncIterator, Callable, Iterator, Mapping
import contextlib
import contextvars
import dataclasses
import inspect
import json
import types as std_types
from typing import Any, Optional

from core.budget import BudgetExceededError
from core.config import (
    MantisAuthError,
    ResilientLiteLlm,
    _reason_code_name,
    format_auth_error_message,
    is_auth_error,
)
from core.llm_gateway import sanitize_egress_text

from .budget import (
    AntigravityBudgetLimits,
    AntigravityQuotaExhaustedError,
    _NORMAL_STOP_REASONS,
    _check_mid_turn_budget,
    _normalize_stop_reason,
    _read_conversation_stop_reason,
    raise_for_stop_reason,
)

FINISH_TOOL_NAME = "finish"

# Event.custom_metadata keys read by main.py when metering trailing usage.
META_LLM_CALLS = "mantis_llm_calls"
META_CANDIDATES_EXCLUDE_THOUGHTS = "mantis_candidates_exclude_thoughts"

_TERMINAL_TOOL_STATUSES = frozenset({"DONE", "ERROR", "CANCELED"})


@dataclasses.dataclass
class _TurnState:
    """Per-invocation state scoped via ``ContextVar`` (never shared on ``self``)."""

    config: Any
    user_prompt: str
    run_ctx: Any
    budget_controller: Any
    budget_limits: AntigravityBudgetLimits
    pending_abort: list[BaseException] = dataclasses.field(default_factory=list)


_active_turn_state: contextvars.ContextVar[Optional[_TurnState]] = contextvars.ContextVar(
    "_mantis_antigravity_turn_state", default=None
)
_active_output_box: contextvars.ContextVar[Optional[dict[str, Any]]] = contextvars.ContextVar(
    "_mantis_antigravity_output_box", default=None
)


def _require_active_turn_state() -> _TurnState:
    state = _active_turn_state.get()
    if state is None:
        raise RuntimeError(
            "MantisAntigravityAgent must be entered via _run_async_impl "
            "so isolated per-turn directories are configured."
        )
    return state


def _try_parse_structured_json(text: str, schema_cls: Any) -> tuple[bool, Any]:
    ok, salvaged = ResilientLiteLlm._extract_valid_structured_json(text, schema_cls)
    if not ok:
        return False, None
    payload = salvaged if salvaged is not None else text.strip()
    return True, schema_cls.model_validate_json(payload).model_dump(mode="json")


def extract_and_validate_structured_output(
    schema_cls: Any,
    *,
    raw_structured: Any = None,
    final_text: str = "",
    node_id: str = "",
) -> dict[str, Any]:
    """Validates SDK structured output (or JSON in ``final_text``) against ``schema_cls``."""
    schema_name = getattr(schema_cls, "__name__", str(schema_cls))
    last_err: Optional[Exception] = None

    if raw_structured is not None:
        try:
            if isinstance(schema_cls, type) and isinstance(raw_structured, schema_cls):
                return raw_structured.model_dump(mode="json")
            if isinstance(raw_structured, str):
                ok, parsed = _try_parse_structured_json(raw_structured, schema_cls)
                if ok:
                    return parsed
                validated = schema_cls.model_validate_json(raw_structured)
                return validated.model_dump(mode="json")
            validated = schema_cls.model_validate(raw_structured)
            return validated.model_dump(mode="json")
        except Exception as exc:
            last_err = exc

    if final_text and final_text.strip():
        ok, parsed = _try_parse_structured_json(final_text, schema_cls)
        if ok:
            return parsed

    detail = (
        f" ({sanitize_egress_text(str(last_err))[:300]})"
        if last_err is not None
        else ""
    )
    prefix = f"Node '{node_id}' " if node_id else ""
    raise ValueError(
        f"{prefix}did not produce valid {schema_name} structured output{detail}."
    )


def _usage_custom_metadata(
    usage: Any,
    *,
    llm_calls: int,
    existing: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    meta = dict(existing) if isinstance(existing, Mapping) else {}
    meta[META_LLM_CALLS] = max(1, int(llm_calls))
    total = int(getattr(usage, "total_token_count", 0) or 0)
    prompt = int(getattr(usage, "prompt_token_count", 0) or 0)
    candidates = int(getattr(usage, "candidates_token_count", 0) or 0)
    thoughts = int(getattr(usage, "thoughts_token_count", 0) or 0)
    # Google Antigravity's UsageMetadata reports candidates_token_count
    # excluding thoughts_token_count, whereas Mantis's BudgetController expects
    # reasoning_tokens to be a subset of output_tokens (matching LiteLLM).
    if thoughts > 0 and total >= prompt + candidates + thoughts:
        meta[META_CANDIDATES_EXCLUDE_THOUGHTS] = True
    return meta


def _zero_usage_metadata() -> Any:
    from google.genai import types as genai_types

    return genai_types.GenerateContentResponseUsageMetadata(total_token_count=0)


def _to_genai_usage_metadata(usage: Any) -> Any:
    from google.genai import types as genai_types

    return genai_types.GenerateContentResponseUsageMetadata(
        prompt_token_count=getattr(usage, "prompt_token_count", None),
        cached_content_token_count=getattr(usage, "cached_content_token_count", None),
        candidates_token_count=getattr(usage, "candidates_token_count", None),
        total_token_count=getattr(usage, "total_token_count", None),
        thoughts_token_count=getattr(usage, "thoughts_token_count", None),
    )


def _make_usage_event(ctx: Any, *, author: str, usage: Any, llm_calls: int) -> Any:
    from google.adk.events.event import Event

    return Event(
        invocation_id=ctx.invocation_id,
        author=author,
        branch=ctx.branch,
        usage_metadata=_to_genai_usage_metadata(usage),
        custom_metadata=_usage_custom_metadata(usage, llm_calls=llm_calls),
    )


class _ModelCallCounter:
    """Estimates internal model invocations from streamed Antigravity ``Step``s.

    The SDK emits one trailing ``last_turn_usage`` per turn rather than one
    ADK usage event per model call. Tracks distinct model-output rounds
    (separated by completed tool calls), distinct model planner step keys, and
    strictly increasing ``last_turn_usage.total_token_count`` snapshots.
    """

    def __init__(self) -> None:
        self._planner_steps: set[tuple[str, int]] = set()
        self._active_tool_ids: set[str] = set()
        self._rounds = 0
        self._in_model_round = False
        self._last_usage_total = 0
        self._usage_increments = 0

    def observe(self, step: Any, usage_total: int = 0) -> None:
        if usage_total > self._last_usage_total:
            self._last_usage_total = usage_total
            self._usage_increments += 1

        source = _reason_code_name(getattr(step, "source", None))
        step_type = _reason_code_name(getattr(step, "type", None))
        status = _reason_code_name(getattr(step, "status", None))
        tool_calls = getattr(step, "tool_calls", None) or ()

        if step_type == "TOOL_CALL" and status in _TERMINAL_TOOL_STATUSES:
            for tc in tool_calls:
                tc_id = str(getattr(tc, "id", "") or "")
                if tc_id:
                    self._active_tool_ids.discard(tc_id)
            if not self._active_tool_ids:
                self._in_model_round = False
            return

        if source != "MODEL":
            return

        if step_type in ("TEXT_RESPONSE", "THINKING"):
            traj = str(getattr(step, "trajectory_id", "") or "")
            idx = getattr(step, "step_index", None)
            if isinstance(idx, int) and not isinstance(idx, bool):
                self._planner_steps.add((traj, idx))
            if not self._in_model_round:
                self._rounds += 1
                self._in_model_round = True
        elif step_type == "TOOL_CALL" and tool_calls:
            for tc in tool_calls:
                tc_id = str(getattr(tc, "id", "") or "")
                if tc_id:
                    self._active_tool_ids.add(tc_id)
            if not self._in_model_round:
                self._rounds += 1
                self._in_model_round = True
        elif step_type == "FINISH" and not self._in_model_round:
            self._rounds += 1
            self._in_model_round = True

    @property
    def count(self) -> int:
        return max(1, self._usage_increments, self._rounds, len(self._planner_steps))


class _ObservingConversation:
    """Thin proxy around an SDK ``Conversation`` that inspects streamed steps."""

    def __init__(
        self,
        inner: Any,
        *,
        node_id: str,
        turn_state: _TurnState,
    ) -> None:
        self._inner = inner
        self._node_id = node_id
        self._turn_state = turn_state
        self.counter = _ModelCallCounter()
        self.step_stop_reason: str = ""
        self.last_structured_output: Any = None
        self.terminal_error: Optional[tuple[str, int]] = None

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    @property
    def history(self) -> list[Any]:
        return self._inner.history

    @property
    def last_turn_usage(self) -> Any:
        return getattr(self._inner, "last_turn_usage", None)

    async def send(self, prompt: str) -> None:
        await self._inner.send(prompt)

    async def _cancel_quietly(self) -> None:
        cancel = getattr(self._inner, "cancel", None)
        if callable(cancel):
            with contextlib.suppress(Exception):
                res = cancel()
                if inspect.isawaitable(res):
                    await res

    async def receive_steps(self) -> AsyncIterator[Any]:
        async for step in self._inner.receive_steps():
            usage = self.last_turn_usage
            usage_total = int(getattr(usage, "total_token_count", 0) or 0) if usage is not None else 0
            self.counter.observe(step, usage_total=usage_total)

            raw_sr = getattr(step, "stop_reason", None)
            norm_sr = _normalize_stop_reason(raw_sr)
            if norm_sr and norm_sr not in _NORMAL_STOP_REASONS:
                self.step_stop_reason = norm_sr

            step_type = _reason_code_name(getattr(step, "type", None))
            status = _reason_code_name(getattr(step, "status", None))
            depth = int(getattr(step, "depth", 0) or 0)
            if step_type == "FINISH" and depth == 0:
                so = getattr(step, "structured_output", None)
                if so is not None:
                    self.last_structured_output = so
                if status == "DONE":
                    self.terminal_error = None
            if step_type != "TOOL_CALL" and status == "ERROR":
                err_msg = str(getattr(step, "error", "") or "").strip()
                http_code = int(getattr(step, "http_code", 0) or 0)
                if err_msg or http_code:
                    self.terminal_error = (err_msg or f"HTTP {http_code}", http_code)
            elif bool(getattr(step, "is_complete_response", False)) and status == "DONE":
                self.terminal_error = None

            if self._turn_state.pending_abort:
                await self._cancel_quietly()
                raise self._turn_state.pending_abort[0]

            is_tool_done = step_type == "TOOL_CALL" and status in _TERMINAL_TOOL_STATUSES
            try:
                _check_mid_turn_budget(
                    self._turn_state.budget_controller,
                    usage,
                    node_id=self._node_id,
                    check_tokens=is_tool_done,
                )
            except BudgetExceededError:
                await self._cancel_quietly()
                raise

            yield step


class _ObservingSdkAgent:
    """Forwards an entered SDK ``Agent`` with an ``_ObservingConversation``."""

    def __init__(self, inner: Any, conversation: _ObservingConversation) -> None:
        self._inner = inner
        self._conversation = conversation

    @property
    def conversation(self) -> _ObservingConversation:
        return self._conversation

    @property
    def conversation_id(self) -> Optional[str]:
        return getattr(self._inner, "conversation_id", None)

    async def __aenter__(self) -> "_ObservingSdkAgent":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
        return await self._inner.__aexit__(exc_type, exc, tb)


def _persist_reflector_output(node_id: str, text: str) -> None:
    if not text:
        return
    from core.graph_loader import _make_reflector_after_model_callback

    cb = _make_reflector_after_model_callback(node_id)
    fake_resp = std_types.SimpleNamespace(
        content=std_types.SimpleNamespace(
            parts=[std_types.SimpleNamespace(text=text, thought=False)]
        )
    )
    cb(callback_context=None, llm_response=fake_resp)


def _track_finish_calls(
    event: Any,
    unanswered_ids: dict[str, str],
    unanswered_nameless: list[str],
) -> None:
    if getattr(event, "partial", False):
        return
    parts = getattr(getattr(event, "content", None), "parts", None) or ()
    for part in parts:
        fc = getattr(part, "function_call", None)
        if fc is not None and str(getattr(fc, "name", "") or "") == FINISH_TOOL_NAME:
            fc_id = str(getattr(fc, "id", "") or "")
            if fc_id:
                unanswered_ids[fc_id] = FINISH_TOOL_NAME
            else:
                unanswered_nameless.append(FINISH_TOOL_NAME)
        fr = getattr(part, "function_response", None)
        if fr is not None and str(getattr(fr, "name", "") or "") == FINISH_TOOL_NAME:
            fr_id = str(getattr(fr, "id", "") or "")
            if fr_id and fr_id in unanswered_ids:
                unanswered_ids.pop(fr_id, None)
            elif unanswered_nameless:
                unanswered_nameless.pop(0)


def _annotate_event_usage(event: Any, *, raw_conv: Any, llm_calls: int) -> bool:
    """Attaches metering metadata to a streamed event; returns True if usage was emitted."""
    usage = getattr(event, "usage_metadata", None)
    if usage is not None and getattr(usage, "total_token_count", None):
        if getattr(usage, "cached_content_token_count", None) is None:
            conv_usage = getattr(raw_conv, "last_turn_usage", None)
            cached = getattr(conv_usage, "cached_content_token_count", None)
            if cached is not None:
                usage.cached_content_token_count = cached
        event.custom_metadata = _usage_custom_metadata(
            usage,
            llm_calls=llm_calls,
            existing=getattr(event, "custom_metadata", None),
        )
        return True
    if not getattr(event, "partial", False) and usage is None:
        # Prevent main.py's `usage is None` text-length fallback
        # from double-counting events before the trailing usage.
        event.usage_metadata = _zero_usage_metadata()
    return False


def _raise_for_turn_failure(
    *,
    node_id: str,
    model_id: str,
    state: _TurnState,
    raw_conv: Any,
    obs_conv: _ObservingConversation,
    caught_exc: Optional[Exception],
) -> None:
    """Raises the highest-precedence failure recorded during a turn."""
    run_id = str(getattr(state.run_ctx, "run_id", "") or "") if state.run_ctx is not None else ""
    if state.pending_abort:
        raise state.pending_abort[0]

    stop_reason = _read_conversation_stop_reason(raw_conv, obs_conv.step_stop_reason)
    if stop_reason and stop_reason not in _NORMAL_STOP_REASONS:
        raise_for_stop_reason(
            stop_reason,
            node_id=node_id,
            budget_controller=state.budget_controller,
            budget_limits=state.budget_limits,
            run_id=run_id,
        )

    if caught_exc is not None:
        if isinstance(caught_exc, (BudgetExceededError, MantisAuthError)):
            raise caught_exc
        if is_auth_error(caught_exc):
            raise MantisAuthError(
                format_auth_error_message(caught_exc, model=model_id),
                original_exception=caught_exc,
            ) from None
        raise caught_exc

    if obs_conv.terminal_error is not None:
        err_msg, http_code = obs_conv.terminal_error
        clean_err = sanitize_egress_text(err_msg)[:500]
        if http_code == 429 or "RESOURCE_EXHAUSTED" in clean_err.upper():
            raise AntigravityQuotaExhaustedError(
                f"Node '{node_id}' failed: RESOURCE_EXHAUSTED ({clean_err})"
            )
        if http_code == 401:
            raise MantisAuthError(
                f"Node '{node_id}' authentication failed: {clean_err}"
            )
        raise RuntimeError(
            f"Node '{node_id}' Antigravity turn ended with error: {clean_err}"
        )


def _make_finish_response_event(
    ctx: Any,
    *,
    author: str,
    call_id: Optional[str] = None,
) -> Any:
    from google.adk.events.event import Event
    from google.genai import types as genai_types

    fr_kwargs: dict[str, Any] = {"name": FINISH_TOOL_NAME, "response": {"result": "ok"}}
    if call_id is not None:
        fr_kwargs["id"] = call_id
    return Event(
        invocation_id=ctx.invocation_id,
        author=author,
        branch=ctx.branch,
        content=genai_types.Content(
            role="user",
            parts=[genai_types.Part(function_response=genai_types.FunctionResponse(**fr_kwargs))],
        ),
        usage_metadata=_zero_usage_metadata(),
    )


def _iter_turn_output_events(
    *,
    ctx: Any,
    node_id: str,
    output_schema: Any,
    output_key: Optional[str],
    raw_conv: Any,
    obs_conv: _ObservingConversation,
    last_text: str,
    unanswered_finish_ids: dict[str, str],
    unanswered_finish_nameless: list[str],
) -> Iterator[Any]:
    """Validates structured output (if any) and yields closing finish/state events."""
    from google.adk.events.event import Event
    from google.adk.events.event_actions import EventActions
    from google.genai import types as genai_types

    output_box = _active_output_box.get()
    if output_schema is not None:
        raw_structured = None
        getter = getattr(raw_conv, "get_last_structured_output", None)
        if callable(getter):
            raw_structured = getter()
        if raw_structured is None:
            raw_structured = obs_conv.last_structured_output
        validated = extract_and_validate_structured_output(
            output_schema,
            raw_structured=raw_structured,
            final_text=last_text,
            node_id=node_id,
        )
        # Close any unanswered synthetic `finish` FunctionCall emitted
        # by StepType.FINISH so _invocation_aborted_or_dangling does not
        # treat a completed structured-output turn as dangling.
        for fc_id in list(unanswered_finish_ids):
            yield _make_finish_response_event(ctx, author=node_id, call_id=fc_id)
        for _ in unanswered_finish_nameless:
            yield _make_finish_response_event(ctx, author=node_id)
        if output_box is not None:
            output_box["set"] = True
            output_box["value"] = validated
        if output_key or not last_text:
            state_delta = {output_key: validated} if output_key else {}
            content = (
                genai_types.Content(
                    role="model",
                    parts=[genai_types.Part.from_text(text=json.dumps(validated))],
                )
                if not last_text
                else None
            )
            yield Event(
                invocation_id=ctx.invocation_id,
                author=node_id,
                branch=ctx.branch,
                content=content,
                actions=EventActions(state_delta=state_delta),
                usage_metadata=_zero_usage_metadata(),
            )
    elif output_key:
        yield Event(
            invocation_id=ctx.invocation_id,
            author=node_id,
            branch=ctx.branch,
            actions=EventActions(state_delta={output_key: last_text or ""}),
            usage_metadata=_zero_usage_metadata(),
        )


async def _run_observed_turn(
    *,
    active: Any,
    ctx: Any,
    state: _TurnState,
    node_id: str,
    model_id: str,
    output_schema: Any,
    output_key: Optional[str],
    is_reflector: bool,
    super_run_turn: Callable[[Any, Any], AsyncIterator[Any]],
    active_conversation_cls: Any,
    final_model_text: Callable[..., Optional[str]],
) -> AsyncGenerator[Any, None]:
    """Streams one observed SDK turn, meters usage, checks failures, and finalizes output."""
    raw_conv = active.agent.conversation
    obs_conv = _ObservingConversation(raw_conv, node_id=node_id, turn_state=state)
    obs_active = active_conversation_cls(
        _ObservingSdkAgent(active.agent, obs_conv),
        active.tool_results,
    )

    emitted_usage = False
    last_text = ""
    unanswered_finish_ids: dict[str, str] = {}
    unanswered_finish_nameless: list[str] = []
    caught_exc: Optional[Exception] = None

    try:
        async for event in super_run_turn(obs_active, ctx):
            if event.author != node_id:
                event.author = node_id
            _track_finish_calls(event, unanswered_finish_ids, unanswered_finish_nameless)
            text = final_model_text(event, node_id)
            if text is not None:
                last_text = text
            if _annotate_event_usage(
                event, raw_conv=raw_conv, llm_calls=obs_conv.counter.count
            ):
                emitted_usage = True
            yield event
    except Exception as exc:
        caught_exc = exc

    # Emit trailing usage even when the turn yielded no visible events
    # (e.g. FINISH-only or aborted before the first text chunk).
    if not emitted_usage:
        trailing_usage = getattr(raw_conv, "last_turn_usage", None)
        if (
            trailing_usage is not None
            and int(getattr(trailing_usage, "total_token_count", 0) or 0) > 0
        ):
            emitted_usage = True
            yield _make_usage_event(
                ctx,
                author=node_id,
                usage=trailing_usage,
                llm_calls=obs_conv.counter.count,
            )

    _raise_for_turn_failure(
        node_id=node_id,
        model_id=model_id,
        state=state,
        raw_conv=raw_conv,
        obs_conv=obs_conv,
        caught_exc=caught_exc,
    )

    for out_event in _iter_turn_output_events(
        ctx=ctx,
        node_id=node_id,
        output_schema=output_schema,
        output_key=output_key,
        raw_conv=raw_conv,
        obs_conv=obs_conv,
        last_text=last_text,
        unanswered_finish_ids=unanswered_finish_ids,
        unanswered_finish_nameless=unanswered_finish_nameless,
    ):
        yield out_event

    if is_reflector:
        _persist_reflector_output(node_id, last_text)
