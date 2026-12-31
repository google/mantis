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

"""Lazy Antigravity SDK loading and tool-parity config construction."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
import contextlib
import dataclasses
import importlib
import importlib.util
from typing import Any, Optional

from core.config import ConfigValidationError, is_placeholder

from .budget import DEFAULT_ANTIGRAVITY_COMPACTION_THRESHOLD, AntigravityBudgetLimits
from .routing import (
    AntigravityModelRoute,
    _map_service_tier,
    _resolve_gemini_api_key,
    _resolve_service_tier_name,
    _resolve_vertex_express_api_key,
    map_thinking_level,
)

ANTIGRAVITY_INSTALL_CMD = (
    ".venv/bin/python3 -m pip install --require-hashes -r requirements-antigravity.txt"
)


class AntigravityUnavailableError(ConfigValidationError):
    """Raised when ``sdk='antigravity'`` is selected without the optional SDK."""


@dataclasses.dataclass(frozen=True)
class _SdkModules:
    """Lazily imported ``google-antigravity`` and ADK labs handles."""

    agy: Any
    agy_types: Any
    agy_hooks: Any
    agy_policy: Any
    antigravity_agent_cls: Any
    active_conversation_cls: Any
    final_model_text: Callable[..., Optional[str]]


def is_antigravity_installed() -> bool:
    """Returns True if ``google.antigravity`` is importable, without importing it."""
    try:
        return importlib.util.find_spec("google.antigravity") is not None
    except (ImportError, ValueError):
        return False


def require_antigravity_sdk() -> _SdkModules:
    """Imports ``google-antigravity`` and ADK's ``AntigravityAgent`` on demand.

    Raises ``AntigravityUnavailableError`` (a ``ConfigValidationError`` /
    ``ValueError``) with the exact hash-pinned install command when the
    optional package is missing.
    """
    try:
        agy = importlib.import_module("google.antigravity")
        agy_types = importlib.import_module("google.antigravity.types")
        agy_hooks = importlib.import_module("google.antigravity.hooks.hooks")
        agy_policy = importlib.import_module("google.antigravity.hooks.policy")
        adk_agy = importlib.import_module("google.adk.labs.antigravity")
        adk_agy_impl = importlib.import_module(
            "google.adk.labs.antigravity._antigravity_agent"
        )
        adk_evt_conv = importlib.import_module(
            "google.adk.labs.antigravity._event_converter"
        )
    except ImportError as exc:
        missing = getattr(exc, "name", None) or "google-antigravity"
        raise AntigravityUnavailableError(
            f"sdk='antigravity' requires the optional 'google-antigravity' package "
            f"(could not import '{missing}'). Install it from reference/ with: "
            f"{ANTIGRAVITY_INSTALL_CMD}"
        ) from exc

    return _SdkModules(
        agy=agy,
        agy_types=agy_types,
        agy_hooks=agy_hooks,
        agy_policy=agy_policy,
        antigravity_agent_cls=adk_agy.AntigravityAgent,
        active_conversation_cls=adk_agy_impl._ActiveConversation,
        final_model_text=adk_evt_conv.final_model_text,
    )


def _build_otel_subprocess_env() -> Optional[dict[str, str]]:
    """Keeps prompt content out of subprocess OTel telemetry when export is on."""
    try:
        from core import otel_export

        if otel_export.trace_export_requested() and not otel_export._content_opted_in():
            return {"OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "NO_CONTENT"}
    except Exception:
        pass
    return None


def _build_tool_policies(
    sdk: _SdkModules,
    allowed_tool_names: Sequence[str],
    *,
    has_response_schema: bool,
) -> list[Any]:
    """Builds an explicit deny-by-default policy list for tool-parity mode."""
    builtin_values = {str(t.value) for t in sdk.agy_types.BuiltinTools}
    collisions = sorted(set(allowed_tool_names) & builtin_values)
    if collisions:
        raise ValueError(
            f"Tool name(s) {collisions} collide with Antigravity SDK built-in tool "
            "names and cannot be exposed under sdk='antigravity' tool-parity mode."
        )
    rules = [sdk.agy_policy.deny_all()]
    for name in sorted(set(allowed_tool_names)):
        rules.append(sdk.agy_policy.allow(name))
    if has_response_schema:
        rules.append(sdk.agy_policy.allow(sdk.agy_types.BuiltinTools.FINISH.value))
    return rules


def _build_compaction_hook(sdk: _SdkModules, run_ctx: Any) -> Any:
    """Builds an ``OnCompactionHook`` recording ``budget_controller.observe('compactions')``."""
    controller = getattr(run_ctx, "budget_controller", None) if run_ctx is not None else None

    @sdk.agy_hooks.on_compaction
    async def _record_compaction(_step: Any) -> None:
        if controller is not None and hasattr(controller, "observe"):
            with contextlib.suppress(Exception):
                controller.observe("compactions")

    return _record_compaction


def _align_default_image_endpoint(
    config: Any,
    sdk: _SdkModules,
    image_endpoint: Any,
) -> None:
    """Ensures ``LocalAgentConfig``'s auto-appended IMAGE target shares ``api_base``.

    ``LocalAgentConfig`` appends a default ``ModelType.IMAGE`` entry built from
    top-level shorthand fields (which do not accept ``base_url``), and
    ``LocalConnectionStrategy._validate_connection`` validates every entry in
    ``models`` even when ``GENERATE_IMAGE`` is disabled. Updating the IMAGE
    target's endpoint in place avoids re-triggering ``validate_assignment`` on
    ``config.models`` while keeping ``GENERATE_IMAGE`` disabled.
    """
    image_type = sdk.agy_types.ModelType.IMAGE
    text_type = sdk.agy_types.ModelType.TEXT
    for target in getattr(config, "models", None) or ():
        target_types = set(getattr(target, "types", None) or ())
        if image_type in target_types and text_type not in target_types:
            target.endpoint = image_endpoint


def _build_common_config_kwargs(
    mods: _SdkModules,
    *,
    system_instructions: str,
    tools: Sequence[Callable[..., Any]],
    allowed_tool_names: Sequence[str],
    output_schema: Any,
    compaction_threshold: int,
    budget_limits: Optional[AntigravityBudgetLimits],
    app_data_dir: Optional[str],
    save_dir: Optional[str],
    hooks: Sequence[Any],
    env: Optional[dict[str, str]],
) -> dict[str, Any]:
    agy_types = mods.agy_types
    # LocalConnectionStrategy wires response_schema via HarnessConfig.finish_tool_schema_json
    # independently of HarnessSideTools, so enabled_tools stays empty.
    capabilities = agy_types.CapabilitiesConfig(
        enabled_tools=[],
        enable_subagents=False,
    )
    policies = _build_tool_policies(
        mods,
        allowed_tool_names,
        has_response_schema=(output_schema is not None),
    )
    compaction_cfg = agy_types.CompactionConfig(token_threshold=int(compaction_threshold))
    sdk_budget_kwargs = budget_limits.to_sdk_kwargs() if budget_limits is not None else {}
    sdk_budget_cfg = (
        agy_types.BudgetConfig(**sdk_budget_kwargs) if sdk_budget_kwargs else None
    )

    common: dict[str, Any] = {
        "system_instructions": system_instructions,
        "capabilities": capabilities,
        "tools": list(tools),
        "policies": policies,
        "hooks": list(hooks),
        "workspaces": [],
        "compaction_config": compaction_cfg,
    }
    if app_data_dir is not None:
        common["app_data_dir"] = app_data_dir
    if save_dir is not None:
        common["save_dir"] = save_dir
    if output_schema is not None:
        common["response_schema"] = output_schema
    if sdk_budget_cfg is not None:
        common["budget_config"] = sdk_budget_cfg
    if env:
        common["env"] = dict(env)
    return common


def _build_gemini_model_options(
    mods: _SdkModules,
    *,
    route: AntigravityModelRoute,
    llm_kwargs: Mapping[str, Any],
    workflow_config: Optional[Mapping[str, Any]],
) -> tuple[Any, Optional[str]]:
    agy_types = mods.agy_types
    thinking_level = map_thinking_level(
        llm_kwargs.get("reasoning_effort"),
        agy_types.ThinkingLevel,
        model_id=route.raw_model or route.model_name,
    )
    tier_name = _resolve_service_tier_name(route.kind, llm_kwargs, workflow_config)
    # Vertex AI v1beta1 rejects Gemini Developer API serviceTier strings in the
    # request body (emitted by localharness from GeminiModelOptions.service_tier).
    # Route Vertex flex/priority via VertexEndpoint.http_headers and omit
    # standard (the default); keep options.service_tier for gemini_api only.
    service_tier = (
        _map_service_tier(tier_name, agy_types.ServiceTier)
        if route.kind == "gemini_api"
        else None
    )
    options_kwargs: dict[str, Any] = {}
    if thinking_level is not None:
        options_kwargs["thinking_level"] = thinking_level
    if service_tier is not None:
        options_kwargs["service_tier"] = service_tier
    options = agy_types.GeminiModelOptions(**options_kwargs) if options_kwargs else None
    return options, tier_name


def _build_vertex_agent_config(
    mods: _SdkModules,
    *,
    route: AntigravityModelRoute,
    llm_kwargs: Mapping[str, Any],
    workflow_config: Optional[Mapping[str, Any]],
    tier_name: Optional[str],
    options: Any,
    common: Mapping[str, Any],
) -> Any:
    agy_types = mods.agy_types
    express_key = _resolve_vertex_express_api_key(llm_kwargs, workflow_config)
    project = llm_kwargs.get("vertex_project")
    if is_placeholder(project):
        project = None
    location = llm_kwargs.get("vertex_location")
    if express_key:
        # VertexEndpoint forbids combining api_key (Express Mode) with
        # project/location (Standard Mode).
        ep_kwargs: dict[str, Any] = {"api_key": express_key}
        shorthand: dict[str, Any] = {"vertex": True, "api_key": express_key}
    else:
        ep_kwargs = {}
        shorthand = {"vertex": True}
        if project:
            eff_loc = str(location or "global")
            ep_kwargs["project"] = str(project)
            ep_kwargs["location"] = eff_loc
            shorthand["project"] = str(project)
            shorthand["location"] = eff_loc
    if route.api_base:
        ep_kwargs["base_url"] = route.api_base
    vertex_headers = (
        {
            "X-Vertex-AI-LLM-Request-Type": "shared",
            "X-Vertex-AI-LLM-Shared-Request-Type": tier_name,
        }
        if tier_name in ("flex", "priority")
        else None
    )
    endpoint = agy_types.VertexEndpoint(
        **ep_kwargs,
        **({"http_headers": vertex_headers} if vertex_headers else {}),
        options=options,
    )
    target = agy_types.ModelTarget(name=route.model_name, endpoint=endpoint)
    cfg = mods.agy.LocalAgentConfig(model=target, **shorthand, **common)
    if route.api_base:
        _align_default_image_endpoint(cfg, mods, agy_types.VertexEndpoint(**ep_kwargs))
    return cfg


def _build_gemini_api_agent_config(
    mods: _SdkModules,
    *,
    route: AntigravityModelRoute,
    llm_kwargs: Mapping[str, Any],
    options: Any,
    common: Mapping[str, Any],
) -> Any:
    agy_types = mods.agy_types
    api_key = _resolve_gemini_api_key(llm_kwargs)
    ep_kwargs: dict[str, Any] = {}
    if api_key:
        ep_kwargs["api_key"] = api_key
    if route.api_base:
        ep_kwargs["base_url"] = route.api_base
    endpoint = agy_types.GeminiAPIEndpoint(**ep_kwargs, options=options)
    target = agy_types.ModelTarget(name=route.model_name, endpoint=endpoint)
    cfg = mods.agy.LocalAgentConfig(
        model=target,
        vertex=False,
        api_key=api_key,
        **common,
    )
    if route.api_base:
        _align_default_image_endpoint(cfg, mods, agy_types.GeminiAPIEndpoint(**ep_kwargs))
    return cfg


def build_antigravity_sdk_config(
    *,
    route: AntigravityModelRoute,
    llm_kwargs: Mapping[str, Any],
    workflow_config: Optional[Mapping[str, Any]] = None,
    system_instructions: str = "",
    tools: Sequence[Callable[..., Any]] = (),
    allowed_tool_names: Sequence[str] = (),
    output_schema: Any = None,
    compaction_threshold: int = DEFAULT_ANTIGRAVITY_COMPACTION_THRESHOLD,
    budget_limits: Optional[AntigravityBudgetLimits] = None,
    app_data_dir: Optional[str] = None,
    save_dir: Optional[str] = None,
    hooks: Sequence[Any] = (),
    env: Optional[dict[str, str]] = None,
    sdk: Optional[_SdkModules] = None,
) -> Any:
    """Constructs a ``LocalAgentConfig`` or ``LocalOpenAIAgentConfig`` in tool-parity mode."""
    mods = sdk or require_antigravity_sdk()
    common = _build_common_config_kwargs(
        mods,
        system_instructions=system_instructions,
        tools=tools,
        allowed_tool_names=allowed_tool_names,
        output_schema=output_schema,
        compaction_threshold=compaction_threshold,
        budget_limits=budget_limits,
        app_data_dir=app_data_dir,
        save_dir=save_dir,
        hooks=hooks,
        env=env,
    )

    if route.kind == "local_openai":
        if not route.api_base:
            raise ValueError(
                f"model '{route.raw_model}' with sdk='antigravity' requires an explicit api_base."
            )
        return mods.agy.LocalOpenAIAgentConfig(
            model=route.model_name,
            base_url=route.api_base,
            **common,
        )

    options, tier_name = _build_gemini_model_options(
        mods,
        route=route,
        llm_kwargs=llm_kwargs,
        workflow_config=workflow_config,
    )
    if route.kind == "vertex_gemini":
        return _build_vertex_agent_config(
            mods,
            route=route,
            llm_kwargs=llm_kwargs,
            workflow_config=workflow_config,
            tier_name=tier_name,
            options=options,
            common=common,
        )

    # route.kind == "gemini_api"
    return _build_gemini_api_agent_config(
        mods,
        route=route,
        llm_kwargs=llm_kwargs,
        options=options,
        common=common,
    )
