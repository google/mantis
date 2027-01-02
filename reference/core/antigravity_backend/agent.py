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

"""Lazy ``MantisAntigravityAgent`` adapter, prompt rendering, and factory."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Callable, Iterator, Mapping, Sequence
import contextlib
import functools
import sys
from typing import Any, Optional

from core.budget import BudgetExceededError
from core.config import ResilientLiteLlm, _CHANGED_ONLY_TOOL_NAMES
from core.context import current_run_context
from core.llm_gateway import UNTRUSTED_CODE_AUDIT_GUARD

from .budget import (
    _mark_budget_paused,
    compute_antigravity_budget_limits,
    resolve_antigravity_compaction_threshold,
)
from .routing import (
    AntigravityModelRoute,
    _resolve_vertex_express_api_key,
    classify_antigravity_model,
    warn_if_local_openai_unauthenticated,
)
from .sdk_config import (
    _SdkModules,
    _build_compaction_hook,
    _build_otel_subprocess_env,
    build_antigravity_sdk_config,
    require_antigravity_sdk,
)
from .storage import isolated_turn_dirs
from .tools import _callable_name, wrap_mantis_tools
from .turn import (
    _TurnState,
    _active_output_box,
    _active_turn_state,
    _require_active_turn_state,
    _run_observed_turn,
)

_VERTEX_PROJECT_MISSING_MARKER = "VERTEXAI_PROJECT or GOOGLE_CLOUD_PROJECT"


def _extract_content_text(content: Any) -> str:
    parts = getattr(content, "parts", None) or ()
    chunks = [
        str(getattr(p, "text", "") or "")
        for p in parts
        if getattr(p, "text", None) and not getattr(p, "thought", False)
    ]
    return "\n".join(chunks).strip()


def _extract_agent_user_prompt(node_id: str, ctx: Any) -> str:
    state = _active_turn_state.get()
    if state is not None and state.user_prompt:
        return state.user_prompt
    text = _extract_content_text(getattr(ctx, "user_content", None))
    return text or f"Execute stage '{node_id}' for the current campaign."


def _resolve_turn_llm_kwargs(agent: Any) -> dict[str, Any]:
    if not agent._deferred_env or agent._llm_kwargs_resolver is None:
        return dict(agent._llm_kwargs)
    try:
        _resolved_model, resolved_kwargs = agent._llm_kwargs_resolver()
    except ValueError as exc:
        if (
            agent._route.kind == "vertex_gemini"
            and _VERTEX_PROJECT_MISSING_MARKER in str(exc)
            and _resolve_vertex_express_api_key(agent._llm_kwargs, agent._workflow_config)
        ):
            fallback = dict(agent._llm_kwargs)
            if not fallback.get("reasoning_effort") and agent._fallback_reasoning_effort:
                fallback["reasoning_effort"] = agent._fallback_reasoning_effort
            return fallback
        raise ValueError(
            f"{exc} (credential resolution was deferred from graph build; "
            f"this Antigravity call for '{agent._model_id}' cannot proceed without them)"
        ) from exc
    agent._llm_kwargs = dict(resolved_kwargs)
    agent._deferred_env = False
    agent._llm_kwargs_resolver = None
    return dict(agent._llm_kwargs)


def _render_system_instructions(agent: Any, run_ctx: Any) -> str:
    from core.graph_loader import (
        ACTIVE_STAGE_HEADER_PREFIX,
        _filter_changed_only_tools_in_permissions_text,
        _render_campaign_directive_blocks,
        _render_stage_experience_block,
    )

    base_text = str(agent._base_instruction or "").rstrip()
    guard_text = UNTRUSTED_CODE_AUDIT_GUARD.strip()
    if guard_text not in base_text:
        base_text = f"{base_text}\n\n{guard_text}" if base_text else guard_text

    sys_parts = [base_text]
    scan_mode = str(getattr(run_ctx, "scan_mode", "") or "") if run_ctx is not None else ""
    if agent._is_prefix_group and agent._stage_role_prompt:
        role_text = _filter_changed_only_tools_in_permissions_text(
            agent._stage_role_prompt, scan_mode
        )
        sys_parts.append(f"\n\n{ACTIVE_STAGE_HEADER_PREFIX}{agent.name}]\n{role_text}")

    existing = "".join(sys_parts)
    if "[STAGE EXPERIENCE" not in existing:
        with contextlib.suppress(Exception):
            exp_block = _render_stage_experience_block(
                agent.name, agent._exp_cache, agent._exp_trunc
            )
            if exp_block:
                sys_parts.append(f"\n\n{exp_block}")
                existing = "".join(sys_parts)

    with contextlib.suppress(Exception):
        dir_blocks = _render_campaign_directive_blocks(agent.name, existing_text=existing)
        if dir_blocks:
            sys_parts.extend(dir_blocks)

    with contextlib.suppress(Exception):
        snap_block = ResilientLiteLlm.get_or_render_findings_snapshot(
            f"antigravity_stage:{agent.name}"
        )
        if snap_block:
            sys_parts.append(snap_block)

    return "".join(sys_parts)


def _render_user_prompt(agent: Any, ctx: Any) -> str:
    from core.graph_loader import _root_seed_user_content

    opener_text = _extract_content_text(getattr(ctx, "user_content", None))
    session = getattr(ctx, "session", None)
    events = getattr(session, "events", None) if session is not None else None
    seed_content = _root_seed_user_content(events) if events else None
    seed_text = _extract_content_text(seed_content)

    if agent._is_prefix_group:
        prompt_parts: list[str] = []
        if seed_text:
            prompt_parts.append(f"[CAMPAIGN TASK INPUT]\n{seed_text}")
        if opener_text and opener_text != seed_text:
            prompt_parts.append(f"[UPSTREAM STAGE SUMMARY]\n{opener_text}")
        user_prompt = "\n\n".join(prompt_parts).strip()
    else:
        user_prompt = opener_text or seed_text

    return user_prompt or f"Execute stage '{agent.name}' for the current campaign."


def _build_turn_tools(
    agent: Any,
    run_ctx: Any,
    pending_abort: list[BaseException],
) -> tuple[list[Callable[..., Any]], list[str]]:
    scan_mode = (
        str(getattr(run_ctx, "scan_mode", "") or "").strip().lower()
        if run_ctx is not None
        else ""
    )
    drop_changed = bool(scan_mode and scan_mode != "changed")
    selected = [
        fn
        for fn in agent._raw_tools
        if not (drop_changed and _callable_name(fn) in _CHANGED_ONLY_TOOL_NAMES)
    ]
    active_allowed = [
        name
        for name in agent._allowed_tools
        if not (drop_changed and name in _CHANGED_ONLY_TOOL_NAMES)
    ]

    def _on_control_error(exc: BaseException) -> None:
        if isinstance(exc, BudgetExceededError):
            _mark_budget_paused(
                getattr(run_ctx, "budget_controller", None) if run_ctx is not None else None,
                str(getattr(exc, "trigger", "") or "budget_exceeded"),
            )
        if not pending_abort:
            pending_abort.append(exc)

    wrapped = wrap_mantis_tools(
        selected,
        node_id=agent.name,
        allowed_tools=active_allowed,
        run_ctx=run_ctx,
        model=agent._model_id,
        on_control_error=_on_control_error,
    )
    return wrapped, active_allowed


def _build_agent_sdk_config(agent: Any, tool_results: Any = None) -> Any:
    state = _require_active_turn_state()
    agent._validate_sub_agents()
    update: Optional[dict[str, Any]] = None
    if tool_results is not None:
        hooks: list[Any] = [
            tool_results,
            agent._tool_error_capture_cls(tool_results),
        ]
        update = {"hooks": list(state.config.hooks) + hooks}
    # state.config is already freshly built for this single turn. Use
    # deep=False with update=... because AgentConfig.model_copy(deep=True)
    # re-assigns tools/hooks/triggers/policies after super().model_copy,
    # which both clobbers update["hooks"] (dropping ToolResultCapture)
    # and re-triggers LocalAgentConfig's validate_assignment (duplicating
    # config.model in config.models four times).
    return state.config.model_copy(deep=False, update=update)


async def _enter_agent_sdk_conversation(agent: Any, active_conversation_cls: Any) -> Any:
    state = _require_active_turn_state()
    config_tools = state.config.tools or ()
    has_client_tools = bool(
        agent.sub_agents or any(not isinstance(t, str) for t in config_tools)
    )
    tool_results = agent._tool_result_capture_cls() if has_client_tools else None
    config = agent._build_sdk_config(tool_results)
    sdk_agent = agent._sdk_agent_cls(config)
    try:
        entered = await sdk_agent.__aenter__()
    except BaseException:
        await sdk_agent.__aexit__(*sys.exc_info())
        raise
    return active_conversation_cls(entered, tool_results)


@contextlib.contextmanager
def _enter_turn_state(agent: Any, ctx: Any, sdk: _SdkModules) -> Iterator[_TurnState]:
    """Prepares isolated per-turn storage and binds ``_active_turn_state``."""
    from core.graph_loader import _stamp_active_node

    run_ctx = current_run_context.get()
    _stamp_active_node(agent.name)
    bc = getattr(run_ctx, "budget_controller", None) if run_ctx is not None else None
    budget_limits = compute_antigravity_budget_limits(bc, agent.name)
    llm_kwargs = _resolve_turn_llm_kwargs(agent)
    system_instructions = _render_system_instructions(agent, run_ctx)
    user_prompt = _render_user_prompt(agent, ctx)
    pending_abort: list[BaseException] = []
    wrapped_tools, active_allowed = _build_turn_tools(agent, run_ctx, pending_abort)
    compaction_threshold = resolve_antigravity_compaction_threshold(
        agent._model_id, agent._explicit_compaction_threshold
    )
    hooks = [_build_compaction_hook(sdk, run_ctx)]
    sub_env = _build_otel_subprocess_env()

    with isolated_turn_dirs(run_ctx, agent.name) as (app_data_dir, save_dir):
        turn_config = build_antigravity_sdk_config(
            route=agent._route,
            llm_kwargs=llm_kwargs,
            workflow_config=agent._workflow_config,
            system_instructions=system_instructions,
            tools=wrapped_tools,
            allowed_tool_names=active_allowed,
            output_schema=agent._output_schema,
            compaction_threshold=compaction_threshold,
            budget_limits=budget_limits,
            app_data_dir=app_data_dir,
            save_dir=save_dir,
            hooks=hooks,
            env=sub_env,
            sdk=sdk,
        )
        state = _TurnState(
            config=turn_config,
            user_prompt=user_prompt,
            run_ctx=run_ctx,
            budget_controller=bc,
            budget_limits=budget_limits,
            pending_abort=pending_abort,
        )
        token = _active_turn_state.set(state)
        try:
            yield state
        finally:
            with contextlib.suppress(ValueError):
                _active_turn_state.reset(token)


async def _run_agent_node_impl(
    agent: Any,
    *,
    ctx: Any,
    node_input: Any,
    final_model_text: Callable[..., Optional[str]],
) -> AsyncGenerator[Any, None]:
    from google.adk.events.event import Event
    from google.adk.utils.content_utils import to_user_content
    from google.adk.utils.context_utils import Aclosing

    parent_context = ctx.get_invocation_context()
    if node_input is not None:
        parent_context = parent_context.model_copy(
            update={"user_content": to_user_content(node_input)}
        )

    output_box: dict[str, Any] = {"set": False, "value": None}
    box_token = _active_output_box.set(output_box)
    last_text: Optional[str] = None
    try:
        async with Aclosing(agent.run_async(parent_context=parent_context)) as agen:
            async for event in agen:
                if event.author and event.author not in (agent.name, "user"):
                    event.author = agent.name
                if event.author:
                    ctx.event_author = event.author
                if not event.node_info.path and ctx.node_path:
                    event.node_info.path = ctx.node_path
                text = final_model_text(event, agent.name)
                if text is not None:
                    last_text = text
                yield event
    finally:
        with contextlib.suppress(ValueError):
            _active_output_box.reset(box_token)

    ctx.event_author = agent.name
    final_output = output_box["value"] if output_box["set"] else (last_text or "")
    out_event = Event(
        invocation_id=parent_context.invocation_id,
        author=agent.name,
        branch=parent_context.branch,
        output=final_output,
    )
    if not out_event.node_info.path and ctx.node_path:
        out_event.node_info.path = ctx.node_path
    yield out_event


@functools.lru_cache(maxsize=1)
def _get_agent_classes() -> tuple[type[Any], type[Any]]:
    """Lazily defines ``MantisAntigravityAgent`` and its fan-in barrier subclass."""
    sdk = require_antigravity_sdk()
    from google.adk.utils.context_utils import Aclosing
    from pydantic import PrivateAttr

    BaseAgy = sdk.antigravity_agent_cls
    ActiveConversation = sdk.active_conversation_cls
    final_model_text = sdk.final_model_text

    class MantisAntigravityAgent(BaseAgy):  # type: ignore[valid-type,misc]
        """Mantis tool-parity adapter over ADK's ``AntigravityAgent``."""

        _route: AntigravityModelRoute = PrivateAttr()
        _model_id: str = PrivateAttr(default="")
        _llm_kwargs: dict[str, Any] = PrivateAttr(default_factory=dict)
        _llm_kwargs_resolver: Optional[Callable[[], tuple[str, dict[str, Any]]]] = PrivateAttr(
            default=None
        )
        _deferred_env: bool = PrivateAttr(default=False)
        _fallback_reasoning_effort: Optional[str] = PrivateAttr(default=None)
        _workflow_config: dict[str, Any] = PrivateAttr(default_factory=dict)
        _base_instruction: Any = PrivateAttr(default="")
        _stage_role_prompt: Optional[str] = PrivateAttr(default=None)
        _is_prefix_group: bool = PrivateAttr(default=False)
        _raw_tools: list[Callable[..., Any]] = PrivateAttr(default_factory=list)
        _allowed_tools: tuple[str, ...] = PrivateAttr(default=())
        _output_schema: Any = PrivateAttr(default=None)
        _output_key: Optional[str] = PrivateAttr(default=None)
        _is_reflector: bool = PrivateAttr(default=False)
        _explicit_compaction_threshold: Optional[int] = PrivateAttr(default=None)
        _custom_sdk_agent_cls: Optional[Callable[[Any], Any]] = PrivateAttr(default=None)
        _exp_cache: dict[tuple[str, str, str], str] = PrivateAttr(default_factory=dict)
        _exp_trunc: list[bool] = PrivateAttr(default_factory=lambda: [False])

        @property
        def instruction(self) -> Any:
            return self._base_instruction

        @property
        def tools(self) -> list[Callable[..., Any]]:
            return list(self._raw_tools)

        @property
        def _sdk_agent_cls(self) -> Callable[[Any], Any]:
            if self._custom_sdk_agent_cls is not None:
                return self._custom_sdk_agent_cls
            return super()._sdk_agent_cls

        def _extract_user_prompt(self, ctx: Any) -> str:
            return _extract_agent_user_prompt(self.name, ctx)

        def _build_sdk_config(self, tool_results: Any = None) -> Any:
            return _build_agent_sdk_config(self, tool_results=tool_results)

        async def _enter_sdk_agent(self, conversation_id: Optional[str] = None) -> Any:
            del conversation_id
            return await _enter_agent_sdk_conversation(self, ActiveConversation)

        async def _run_turn(self, active: Any, ctx: Any) -> AsyncGenerator[Any, None]:
            state = _active_turn_state.get()
            if state is None:
                async for event in super()._run_turn(active, ctx):
                    yield event
                return
            agen = _run_observed_turn(
                active=active,
                ctx=ctx,
                state=state,
                node_id=self.name,
                model_id=self._model_id,
                output_schema=self._output_schema,
                output_key=self._output_key,
                is_reflector=self._is_reflector,
                super_run_turn=super()._run_turn,
                active_conversation_cls=ActiveConversation,
                final_model_text=final_model_text,
            )
            async with Aclosing(agen) as stream:
                async for event in stream:
                    yield event

        async def _run_async_impl(self, ctx: Any) -> AsyncGenerator[Any, None]:
            with _enter_turn_state(self, ctx, sdk):
                async for event in super()._run_async_impl(ctx):
                    yield event

        async def _run_impl(self, *, ctx: Any, node_input: Any) -> AsyncGenerator[Any, None]:
            agen = _run_agent_node_impl(
                self, ctx=ctx, node_input=node_input, final_model_text=final_model_text
            )
            async with Aclosing(agen) as stream:
                async for event in stream:
                    yield event

    class MantisBarrierAntigravityAgent(MantisAntigravityAgent):
        """Antigravity agent node that waits for all unconditional predecessors."""

        @property
        def _requires_all_predecessors(self) -> bool:
            return True

    return MantisAntigravityAgent, MantisBarrierAntigravityAgent


def build_antigravity_agent(
    *,
    name: str,
    model_id: str,
    api_base: Optional[str] = None,
    llm_kwargs: Optional[Mapping[str, Any]] = None,
    llm_kwargs_resolver: Optional[Callable[[], tuple[str, dict[str, Any]]]] = None,
    deferred_env: bool = False,
    reasoning_effort: Optional[str] = None,
    workflow_config: Optional[Mapping[str, Any]] = None,
    instruction: Any = "",
    stage_role_prompt: Optional[str] = None,
    is_prefix_group: bool = False,
    tools: Sequence[Callable[..., Any]] = (),
    allowed_tools: Optional[Sequence[str]] = None,
    output_schema: Any = None,
    output_key: Optional[str] = None,
    before_agent_callback: Any = None,
    after_agent_callback: Any = None,
    is_reflector: bool = False,
    explicit_compaction_threshold: Optional[int] = None,
    requires_all_predecessors: bool = False,
    sdk_agent_cls: Optional[Callable[[Any], Any]] = None,
) -> Any:
    """Validates routing, requires ``google-antigravity``, and builds the node agent."""
    route = classify_antigravity_model(model_id, api_base=api_base, node_id=name)
    warn_if_local_openai_unauthenticated(route, node_id=name)
    sdk = require_antigravity_sdk()

    raw_tools = list(tools)
    allowed = (
        tuple(str(t) for t in allowed_tools)
        if allowed_tools is not None
        else tuple(_callable_name(fn) for fn in raw_tools)
    )
    kw = dict(llm_kwargs or {})
    wf_cfg = dict(workflow_config or {})
    compaction_threshold = resolve_antigravity_compaction_threshold(
        model_id, explicit_compaction_threshold
    )

    # Placeholder config satisfies AntigravityAgent's required `config` field
    # without calling validate_endpoint() (preserving deferred-env builds) or
    # touching ~/.gemini/antigravity. Each turn builds a fresh config with
    # isolated app_data_dir/save_dir, dynamic prompts, and remaining budget.
    placeholder_config = build_antigravity_sdk_config(
        route=route,
        llm_kwargs=kw,
        workflow_config=wf_cfg,
        system_instructions=str(instruction or ""),
        tools=raw_tools,
        allowed_tool_names=allowed,
        output_schema=output_schema,
        compaction_threshold=compaction_threshold,
        sdk=sdk,
    )

    agent_cls, barrier_cls = _get_agent_classes()
    cls = barrier_cls if requires_all_predecessors else agent_cls
    init_kwargs: dict[str, Any] = {
        "name": name,
        "config": placeholder_config,
        "mode": "single_turn",
    }
    if before_agent_callback is not None:
        init_kwargs["before_agent_callback"] = before_agent_callback
    if after_agent_callback is not None:
        init_kwargs["after_agent_callback"] = after_agent_callback

    agent = cls(**init_kwargs)
    agent._route = route
    agent._model_id = str(model_id)
    agent._llm_kwargs = kw
    agent._llm_kwargs_resolver = llm_kwargs_resolver
    agent._deferred_env = bool(deferred_env)
    agent._fallback_reasoning_effort = reasoning_effort
    agent._workflow_config = wf_cfg
    agent._base_instruction = instruction
    agent._stage_role_prompt = stage_role_prompt
    agent._is_prefix_group = bool(is_prefix_group)
    agent._raw_tools = raw_tools
    agent._allowed_tools = allowed
    agent._output_schema = output_schema
    agent._output_key = output_key
    agent._is_reflector = bool(is_reflector)
    agent._explicit_compaction_threshold = explicit_compaction_threshold
    agent._custom_sdk_agent_cls = sdk_agent_cls
    return agent
