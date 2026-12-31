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

"""Optional Antigravity SDK per-node backend (tool-parity mode).

Keeps the core Mantis harness pure OSS: ``google.antigravity`` and
``google.adk.labs.antigravity`` are imported lazily only when a workflow node
selects ``sdk="antigravity"``. Pure helpers in this module (model routing,
compaction-threshold resolution, budget-limit calculation, isolated turn
directories, structured-output validation, and the shared Python tool wrapper)
work without ``google-antigravity`` installed.

Security posture (tool-parity mode, INV-1..INV-6):
- All SDK built-in tools are disabled (``enabled_tools=[]``) and sub-agents are
  disabled (``enable_subagents=False``); the SDK's ``eval()`` preset is never
  called.
- ``workspaces=[]`` so ``localharness`` never defaults to ``os.getcwd()`` or
  discovers untrusted ``AGENTS.md`` / ``GEMINI.md`` files in the target repo.
- Explicit deny-by-default tool policies allow only the stage's permitted
  Mantis tools (plus ``finish`` when ``response_schema`` is configured).
- Each turn receives fresh, private (mode 0700), absolute ``app_data_dir`` and
  ``save_dir`` directories verified to lie outside the target checkout and
  outside ``~/.gemini/antigravity``, removed when the turn exits.
- Every Mantis tool callable is wrapped to bind ``current_run_context``, stamp
  ``active_node``, enforce the stage's tool allowlist, bound/steer responses,
  and scrub/cap exceptions without swallowing control-plane errors.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Iterator, Mapping, Sequence
import contextlib
import contextvars
import dataclasses
import functools
import importlib
import importlib.util
import inspect
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import types as std_types
import typing
from typing import Any, Literal, Optional
import urllib.parse

from core.budget import BudgetExceededError
from core.config import (
    ConfigValidationError,
    MantisAuthError,
    ResilientLiteLlm,
    _CHANGED_ONLY_TOOL_NAMES,
    _effective_context_window,
    _reason_code_name,
    _run_budget_controller,
    format_auth_error_message,
    gemini_supports_xhigh,
    is_auth_error,
    is_placeholder,
    resolve_input_token_cap,
)
from core.context import current_run_context
from core.llm_gateway import UNTRUSTED_CODE_AUDIT_GUARD, sanitize_egress_text, strip_terminal_control
from core.paths import (
    find_escaping_symlink_component,
    find_traversal_component,
    resolve_db_path,
    validate_data_path,
    workspace_dir,
)

SUPPORTED_SDKS: tuple[str, ...] = ("adk", "antigravity")
ANTIGRAVITY_INSTALL_CMD = (
    "pip install --require-hashes -r reference/requirements-antigravity.txt"
)
ANTIGRAVITY_COMPACTION_RATIO = 0.8
DEFAULT_ANTIGRAVITY_COMPACTION_THRESHOLD = 200_000
FINISH_TOOL_NAME = "finish"

# Event.custom_metadata keys read by main.py when metering trailing usage.
META_LLM_CALLS = "mantis_llm_calls"
META_CANDIDATES_EXCLUDE_THOUGHTS = "mantis_candidates_exclude_thoughts"

_MAX_INT32 = 2**31 - 1
_MAX_INT64 = 2**63 - 1
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9_-]+")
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
_VERTEX_PROJECT_MISSING_MARKER = "VERTEXAI_PROJECT or GOOGLE_CLOUD_PROJECT"


class AntigravityUnavailableError(ConfigValidationError):
    """Raised when ``sdk='antigravity'`` is selected without the optional SDK."""


class AntigravityQuotaExhaustedError(RuntimeError):
    """Retryable error raised when an Antigravity turn stops on quota/429."""

    status_code: int = 429


@dataclasses.dataclass(frozen=True)
class AntigravityModelRoute:
    """Validated routing target for a Mantis model ID on the Antigravity SDK."""

    kind: Literal["vertex_gemini", "gemini_api", "local_openai"]
    model_name: str
    raw_model: str
    api_base: Optional[str] = None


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


# ---------------------------------------------------------------------------
# Lazy SDK loading
# ---------------------------------------------------------------------------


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
            f"(could not import '{missing}'). Install it with: {ANTIGRAVITY_INSTALL_CMD}"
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


# ---------------------------------------------------------------------------
# Model routing & option mapping
# ---------------------------------------------------------------------------


def is_loopback_url(url: str) -> bool:
    """Returns True when ``url`` targets ``localhost`` or a loopback IP address."""
    raw = str(url or "").strip()
    if not raw:
        return False
    try:
        parsed = urllib.parse.urlparse(raw)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
    except ValueError:
        return False
    if not host:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def classify_antigravity_model(
    model_id: str,
    *,
    api_base: Optional[str] = None,
    node_id: str = "",
) -> AntigravityModelRoute:
    """Validates and classifies a normalized Mantis model ID for Antigravity.

    Supported routes (v1):
    - ``vertex_ai/gemini-*`` -> ``LocalAgentConfig`` + ``VertexEndpoint``
    - ``gemini/*`` -> ``LocalAgentConfig`` + ``GeminiAPIEndpoint``
    - ``openai/*`` with explicit ``api_base`` -> ``LocalOpenAIAgentConfig``

    Everything else fails fast with a ``ValueError`` directing the caller to
    ``sdk: "adk"``.
    """
    raw = str(model_id or "").strip()
    clean_base = str(api_base or "").strip() or None
    prefix = f"Node '{node_id}': " if node_id else ""

    if raw.startswith("vertex_ai/gemini-"):
        stripped = raw[len("vertex_ai/"):].strip()
        if len(stripped) > len("gemini-"):
            return AntigravityModelRoute(
                kind="vertex_gemini",
                model_name=stripped,
                raw_model=raw,
                api_base=clean_base,
            )
    elif raw.startswith("gemini/"):
        stripped = raw[len("gemini/"):].strip()
        if stripped:
            return AntigravityModelRoute(
                kind="gemini_api",
                model_name=stripped,
                raw_model=raw,
                api_base=clean_base,
            )
    elif raw.startswith("openai/"):
        stripped = raw[len("openai/"):].strip()
        if not stripped:
            raise ValueError(
                f"{prefix}model '{raw}' is missing a model name after 'openai/'."
            )
        if not clean_base:
            raise ValueError(
                f"{prefix}model '{raw}' with sdk='antigravity' requires an explicit "
                "api_base (LocalOpenAIAgentConfig sends no API key or auth headers). "
                'Set api_base for an unauthenticated local endpoint, or use sdk: "adk" '
                "for that stage."
            )
        return AntigravityModelRoute(
            kind="local_openai",
            model_name=stripped,
            raw_model=raw,
            api_base=clean_base,
        )

    raise ValueError(
        f"{prefix}model '{raw}' is not supported with sdk='antigravity' "
        "(supported: 'vertex_ai/gemini-*', 'gemini/*', or 'openai/*' with an "
        'explicit api_base). Use sdk: "adk" for that stage.'
    )


def warn_if_local_openai_unauthenticated(
    route: AntigravityModelRoute,
    *,
    node_id: str = "",
) -> None:
    """Warns when ``LocalOpenAIAgentConfig`` targets a non-loopback URL or an API key is set."""
    if route.kind != "local_openai" or not route.api_base:
        return
    reasons: list[str] = []
    if not is_loopback_url(route.api_base):
        display_base = route.api_base
        try:
            parsed = urllib.parse.urlsplit(route.api_base)
            if parsed.username is not None or parsed.password is not None:
                host = parsed.hostname or ""
                if ":" in host:
                    host = f"[{host}]"
                netloc = f"{host}:{parsed.port}" if parsed.port is not None else host
                display_base = urllib.parse.urlunsplit(
                    (parsed.scheme, netloc, parsed.path, "", "")
                )
        except ValueError:
            pass
        safe_base = strip_terminal_control(sanitize_egress_text(display_base))
        reasons.append(f"api_base '{safe_base}' is not a loopback address")
    if (os.environ.get("OPENAI_API_KEY") or "").strip():
        reasons.append("OPENAI_API_KEY is set in the environment and will NOT be sent")
    if not reasons:
        return
    tag = f"[{node_id}] " if node_id else ""
    print(
        f"{tag}[ANTIGRAVITY WARNING] LocalOpenAIAgentConfig sends no API key or "
        f"authorization headers ({'; '.join(reasons)}). Use sdk: \"adk\" or a local "
        "loopback proxy if the endpoint requires authentication.",
        file=sys.stderr,
    )


def _resolve_vertex_express_api_key(
    llm_kwargs: Mapping[str, Any],
    workflow_config: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    for cand in (
        llm_kwargs.get("api_key"),
        (workflow_config or {}).get("vertex_api_key") if isinstance(workflow_config, Mapping) else None,
        os.environ.get("VERTEXAI_API_KEY"),
        os.environ.get("VERTEX_API_KEY"),
    ):
        val = str(cand or "").strip()
        if val and not is_placeholder(val):
            return val
    return None


def _resolve_service_tier_name(
    route_kind: str,
    llm_kwargs: Mapping[str, Any],
    workflow_config: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    cfg = workflow_config if isinstance(workflow_config, Mapping) else {}
    if route_kind == "vertex_gemini":
        headers = llm_kwargs.get("extra_headers")
        if (
            os.environ.get("VERTEX_FLEX") in ("1", "true", "True")
            or bool(cfg.get("flex"))
            or (
                isinstance(headers, Mapping)
                and str(headers.get("X-Vertex-AI-LLM-Shared-Request-Type", "")).strip().lower()
                == "flex"
            )
        ):
            return "flex"
        env_tier = str(os.environ.get("VERTEXAI_SERVICE_TIER", "") or "").strip().lower()
        if env_tier in ("flex", "priority", "standard"):
            return env_tier
    cfg_tier = str(cfg.get("service_tier") or "").strip().lower()
    if cfg_tier in ("flex", "priority", "standard"):
        return cfg_tier
    return None


def map_thinking_level(
    reasoning_effort: Optional[str],
    thinking_level_enum: Any,
    model_id: Optional[str] = None,
) -> Any:
    """Maps a Mantis ``reasoning_effort`` string onto SDK ``ThinkingLevel``.

    Matches ``core.config.get_llm_kwargs``: ``xhigh`` and ``max`` map to
    ``ThinkingLevel.EXTRA_HIGH`` when ``model_id`` supports ``xhigh`` (and the
    SDK enum defines ``EXTRA_HIGH``), and clamp to ``ThinkingLevel.HIGH``
    otherwise.
    """
    clean = str(reasoning_effort or "").strip().lower()
    if not clean or clean == "none":
        return None
    if clean in ("xhigh", "max"):
        if model_id and gemini_supports_xhigh(model_id):
            extra_high = getattr(thinking_level_enum, "EXTRA_HIGH", None)
            if extra_high is not None:
                return extra_high
        return getattr(thinking_level_enum, "HIGH", None)
    mapping = {
        "minimal": "MINIMAL",
        "low": "LOW",
        "medium": "MEDIUM",
        "high": "HIGH",
    }
    attr = mapping.get(clean)
    if attr is None:
        raise ValueError(
            f"Unsupported reasoning_effort '{reasoning_effort}' for sdk='antigravity'. "
            "Expected one of: minimal, low, medium, high, xhigh, max."
        )
    return getattr(thinking_level_enum, attr, None)


def _map_service_tier(tier_name: Optional[str], service_tier_enum: Any) -> Any:
    if not tier_name:
        return None
    return getattr(service_tier_enum, tier_name.upper(), None)


# ---------------------------------------------------------------------------
# Compaction & budget helpers
# ---------------------------------------------------------------------------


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

    max_model_calls: Optional[int] = None
    llm_limit = int(getattr(cfg, "max_llm_calls", 0) or 0)
    if llm_limit > 0:
        used_calls = int(getattr(budget_controller, "campaign_llm_calls", 0) or 0)
        rem_calls = llm_limit - used_calls
        if rem_calls <= 0:
            _mark_budget_paused(budget_controller, "llm_calls_limit")
            raise BudgetExceededError(
                trigger="llm_calls_limit",
                current_value=used_calls,
                limit_value=llm_limit,
                run_id=run_id,
                details=(
                    f"Campaign LLM calls {used_calls} reached ceiling of {llm_limit} "
                    f"before starting node '{clean_node}'."
                ),
            )
        max_model_calls = min(rem_calls, _MAX_INT32)

    max_tool_calls: Optional[int] = None
    tool_limit = int(getattr(cfg, "max_node_tool_calls", 0) or 0)
    if tool_limit > 0:
        visits = getattr(budget_controller, "node_visit_counts", None) or {}
        visit_idx = int(visits.get(clean_node, 1) or 1)
        tool_counts = getattr(budget_controller, "node_tool_counts", None) or {}
        used_tools = int(tool_counts.get(f"{clean_node}@{visit_idx}", 0) or 0)
        rem_tools = tool_limit - used_tools
        if rem_tools <= 0:
            _mark_budget_paused(budget_controller, "node_tool_calls_ceiling")
            raise BudgetExceededError(
                trigger="node_tool_calls_ceiling",
                current_value=used_tools,
                limit_value=tool_limit,
                run_id=run_id,
                details=(
                    f"Node '{clean_node}' (visit {visit_idx}) reached max tool calls "
                    f"limit of {tool_limit}."
                ),
            )
        max_tool_calls = min(rem_tools, _MAX_INT32)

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

    max_total_tokens: Optional[int] = None
    if rem_tokens is not None:
        if rem_tokens <= 0:
            _mark_budget_paused(budget_controller, token_trigger)
            raise BudgetExceededError(
                trigger=token_trigger,
                current_value=token_current,
                limit_value=token_limit,
                run_id=run_id,
                details=(
                    f"Accumulated tokens {token_current:,} reached ceiling of "
                    f"{token_limit:,} before starting node '{clean_node}'."
                ),
            )
        max_total_tokens = min(rem_tokens, _MAX_INT64)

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
            _mark_budget_paused(budget_controller, "token_budget")
            raise BudgetExceededError(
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
            _mark_budget_paused(budget_controller, "campaign_tokens")
            raise BudgetExceededError(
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

    if name == "MAX_MODEL_CALLS_EXCEEDED":
        trigger = "llm_calls_limit"
        limit_val = int(getattr(cfg, "max_llm_calls", 0) or 0) or (limits.max_model_calls or "configured")
        _mark_budget_paused(budget_controller, trigger)
        raise BudgetExceededError(
            trigger=trigger,
            current_value="limit exceeded",
            limit_value=limit_val,
            run_id=eff_run_id,
            details=f"Node '{node_id}' halted by Antigravity SDK ({name}).",
        )

    if name == "MAX_TOOL_CALLS_EXCEEDED":
        trigger = "node_tool_calls_ceiling"
        limit_val = int(getattr(cfg, "max_node_tool_calls", 0) or 0) or (limits.max_tool_calls or "configured")
        _mark_budget_paused(budget_controller, trigger)
        raise BudgetExceededError(
            trigger=trigger,
            current_value="limit exceeded",
            limit_value=limit_val,
            run_id=eff_run_id,
            details=f"Node '{node_id}' halted by Antigravity SDK ({name}).",
        )

    if name in _TOKEN_STOP_REASONS:
        trigger = limits.token_trigger or "token_budget"
        if trigger == "campaign_tokens":
            limit_val: Any = int(getattr(budget_controller, "campaign_max_tokens", 0) or 0) or (
                limits.max_total_tokens or "configured"
            )
        else:
            limit_val = int(getattr(cfg, "max_tokens", 0) or 0) or (
                limits.max_total_tokens or "configured"
            )
        _mark_budget_paused(budget_controller, trigger)
        raise BudgetExceededError(
            trigger=trigger,
            current_value="limit exceeded",
            limit_value=limit_val,
            run_id=eff_run_id,
            details=f"Node '{node_id}' halted by Antigravity SDK ({name}).",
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


# ---------------------------------------------------------------------------
# Isolated per-turn storage (INV-4)
# ---------------------------------------------------------------------------


def _safe_slug(value: str, default: str) -> str:
    cleaned = _SAFE_SLUG_RE.sub("_", str(value or "")).strip("_")
    return cleaned[:32] or default


def _is_within(candidate_real: Path, root_real: Path) -> bool:
    try:
        candidate_real.relative_to(root_real)
        return True
    except ValueError:
        return False


def _forbidden_storage_roots(run_ctx: Any) -> list[Path]:
    roots: list[Path] = []
    try:
        default_home_agy = Path(os.path.realpath(str(Path.home() / ".gemini" / "antigravity")))
        roots.append(default_home_agy)
    except Exception:
        pass
    if run_ctx is not None:
        for attr in ("jail_dir", "path_root", "target_file"):
            raw = str(getattr(run_ctx, attr, "") or "").strip()
            if not raw:
                continue
            real = Path(os.path.realpath(raw))
            if real.is_file():
                if attr == "target_file":
                    continue
                real = real.parent
            if real not in roots:
                roots.append(real)
    return roots


def _select_safe_temp_parent(run_ctx: Any, forbidden: Sequence[Path]) -> Path:
    """Picks a symlink-safe existing directory outside all ``forbidden`` roots."""
    candidates: list[tuple[Path, bool]] = []
    # Prefer the OS temp directory so turns never leave scratch files inside
    # the Mantis checkout; fall back to the validated db_path parent and then
    # workspace_dir() when TMPDIR is itself inside the scan target.
    try:
        candidates.append((Path(tempfile.gettempdir()), False))
    except Exception:
        pass
    if run_ctx is not None:
        raw_db = str(getattr(run_ctx, "db_path", "") or "").strip()
        if raw_db:
            try:
                candidates.append((Path(resolve_db_path(raw_db)).parent, True))
            except Exception:
                pass
    try:
        candidates.append((workspace_dir(), True))
    except Exception:
        pass

    for cand, strict_leaf in candidates:
        if find_traversal_component(cand) is not None:
            continue
        if strict_leaf:
            validated, _err = validate_data_path(cand)
            if validated is None:
                continue
        elif find_escaping_symlink_component(cand) is not None:
            continue
        real = Path(os.path.realpath(str(cand)))
        if not real.is_dir() or not os.access(str(real), os.W_OK | os.X_OK):
            continue
        if any(_is_within(real, bad) for bad in forbidden):
            continue
        return real

    raise PermissionError(
        "Refusing to start Antigravity node: could not find a writable, "
        "symlink-safe temporary directory outside the target repository and "
        "~/.gemini/antigravity (INV-4)."
    )


@contextlib.contextmanager
def isolated_turn_dirs(run_ctx: Any, node_id: str) -> Iterator[tuple[str, str]]:
    """Creates private, absolute ``(app_data_dir, save_dir)`` for one node turn.

    Guaranteed to be mode 0700, outside the target checkout (``jail_dir``,
    ``path_root``, directory ``target_file``), and outside
    ``~/.gemini/antigravity``. Removed on exit.
    """
    forbidden = _forbidden_storage_roots(run_ctx)
    parent = _select_safe_temp_parent(run_ctx, forbidden)
    run_slug = _safe_slug(getattr(run_ctx, "run_id", "") if run_ctx is not None else "", "run")
    node_slug = _safe_slug(node_id, "node")
    root_raw = tempfile.mkdtemp(
        prefix=f"mantis-antigravity-{run_slug}-{node_slug}-",
        dir=str(parent),
    )
    root = Path(root_raw)
    try:
        os.chmod(str(root), 0o700)
        root_real = Path(os.path.realpath(str(root)))
        if os.path.islink(str(root)) or any(_is_within(root_real, bad) for bad in forbidden):
            raise PermissionError(
                f"Refusing unsafe Antigravity turn directory '{root_real}' (INV-4)."
            )
        app_data = root_real / "app_data"
        save_dir = root_real / "save"
        app_data.mkdir(mode=0o700, exist_ok=False)
        save_dir.mkdir(mode=0o700, exist_ok=False)
        yield str(app_data), str(save_dir)
    finally:
        if not os.path.islink(str(root)):
            shutil.rmtree(str(root), ignore_errors=True)


# ---------------------------------------------------------------------------
# Shared Python tool wrapper
# ---------------------------------------------------------------------------


def _callable_name(fn: Any) -> str:
    name = getattr(fn, "name", None) or getattr(fn, "__name__", None)
    if isinstance(name, str) and name:
        return name
    if isinstance(fn, functools.partial):
        return _callable_name(fn.func)
    return type(fn).__name__


def _is_async_callable(fn: Any) -> bool:
    if isinstance(fn, functools.partial):
        return _is_async_callable(fn.func)
    return inspect.iscoroutinefunction(fn) or (
        hasattr(fn, "__call__") and inspect.iscoroutinefunction(fn.__call__)
    )


def _resolved_signature_and_hints(
    fn: Callable[..., Any],
) -> tuple[Optional[inspect.Signature], dict[str, Any]]:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        sig = None
    target: Any = fn
    while isinstance(target, functools.partial):
        target = target.func
    if not inspect.isroutine(target) and hasattr(target, "__call__"):
        target = target.__call__
    hints: dict[str, Any] = {}
    try:
        hints = typing.get_type_hints(target, include_extras=True)
    except Exception:
        raw_ann = getattr(target, "__annotations__", None)
        if isinstance(raw_ann, dict):
            hints = dict(raw_ann)
    if sig is not None and hints:
        params = [
            p.replace(annotation=hints[p.name]) if p.name in hints else p
            for p in sig.parameters.values()
        ]
        ret = hints.get("return", sig.return_annotation)
        sig = sig.replace(parameters=params, return_annotation=ret)
        # Keep only annotations belonging to parameters still in sig (plus return).
        valid_keys = {p.name for p in params} | {"return"}
        hints = {k: v for k, v in hints.items() if k in valid_keys}
    return sig, hints


def _bind_call_args(
    sig: Optional[inspect.Signature],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> dict[str, Any]:
    if sig is None:
        return dict(kwargs)
    try:
        bound = sig.bind_partial(*args, **kwargs)
        return dict(bound.arguments)
    except TypeError:
        return dict(kwargs)


def wrap_mantis_tool(
    fn: Callable[..., Any],
    *,
    node_id: str,
    allowed_tools: Sequence[str],
    run_ctx: Any = None,
    model: Any = None,
    tool_name: Optional[str] = None,
    before_tool_cb: Optional[Callable[..., Any]] = None,
    after_tool_cb: Optional[Callable[..., Any]] = None,
    on_tool_error_cb: Optional[Callable[..., Any]] = None,
    on_control_error: Optional[Callable[[BaseException], None]] = None,
) -> Callable[..., Any]:
    """Wraps a Mantis Python tool callable with Mantis's ADK tool-guard callbacks.

    Preserves ``__name__``, ``__doc__``, ``__signature__``, and resolved type
    hints (including for modules using ``from __future__ import annotations``)
    so ``ToolRunner`` and ``FunctionDeclaration.from_callable_with_api_option``
    produce the same schema and argument coercion as the unwrapped function.
    """
    from core.graph_loader import (
        _make_after_tool_guard_callback,
        _make_on_tool_error_callback,
        _make_prefix_group_before_tool_callback,
    )

    resolved_name = str(tool_name or _callable_name(fn))
    tool_ref = std_types.SimpleNamespace(name=resolved_name)
    before_cb = before_tool_cb or _make_prefix_group_before_tool_callback(
        node_id, allowed_tools
    )
    after_cb = after_tool_cb or _make_after_tool_guard_callback(
        node_id, allowed_tools, model=model
    )
    error_cb = on_tool_error_cb or _make_on_tool_error_callback(node_id)

    sig, hints = _resolved_signature_and_hints(fn)
    base_fn: Any = fn
    while isinstance(base_fn, functools.partial):
        base_fn = base_fn.func
    wraps_target = base_fn if inspect.isroutine(base_fn) else getattr(base_fn, "__call__")

    def _record_control_error(exc: BaseException) -> None:
        if on_control_error is not None:
            try:
                on_control_error(exc)
            except Exception:
                pass

    def _handle_exception(call_args: dict[str, Any], exc: Exception) -> Any:
        try:
            handled = error_cb(
                tool=tool_ref, args=call_args, tool_context=None, error=exc
            )
        except BaseException as re_exc:
            _record_control_error(re_exc)
            raise
        if handled is None:
            raise exc
        return handled

    def _apply_after(call_args: dict[str, Any], result: Any) -> Any:
        try:
            updated = after_cb(tool_ref, call_args, None, result)
        except BaseException as exc:
            _record_control_error(exc)
            raise
        return result if updated is None else updated

    if _is_async_callable(fn):

        @functools.wraps(wraps_target)
        async def _wrapped_async(*args: Any, **kwargs: Any) -> Any:
            token = current_run_context.set(run_ctx) if run_ctx is not None else None
            try:
                call_args = _bind_call_args(sig, args, kwargs)
                blocked = before_cb(tool=tool_ref, args=call_args, tool_context=None)
                if blocked is not None:
                    return blocked
                try:
                    result = await fn(*args, **kwargs)
                except Exception as exc:
                    return _handle_exception(call_args, exc)
                except BaseException as exc:
                    _record_control_error(exc)
                    raise
                return _apply_after(call_args, result)
            finally:
                if token is not None:
                    current_run_context.reset(token)

        wrapped: Callable[..., Any] = _wrapped_async
    else:

        @functools.wraps(wraps_target)
        def _wrapped_sync(*args: Any, **kwargs: Any) -> Any:
            token = current_run_context.set(run_ctx) if run_ctx is not None else None
            try:
                call_args = _bind_call_args(sig, args, kwargs)
                blocked = before_cb(tool=tool_ref, args=call_args, tool_context=None)
                if blocked is not None:
                    return blocked
                try:
                    result = fn(*args, **kwargs)
                except Exception as exc:
                    return _handle_exception(call_args, exc)
                except BaseException as exc:
                    _record_control_error(exc)
                    raise
                return _apply_after(call_args, result)
            finally:
                if token is not None:
                    current_run_context.reset(token)

        wrapped = _wrapped_sync

    wrapped.__name__ = resolved_name
    wrapped.__doc__ = getattr(fn, "__doc__", None) or getattr(wraps_target, "__doc__", None)
    if sig is not None:
        wrapped.__signature__ = sig  # type: ignore[attr-defined]
    if hints:
        wrapped.__annotations__ = dict(hints)
    return wrapped


def wrap_mantis_tools(
    tools: Sequence[Callable[..., Any]],
    *,
    node_id: str,
    allowed_tools: Sequence[str],
    run_ctx: Any = None,
    model: Any = None,
    on_control_error: Optional[Callable[[BaseException], None]] = None,
) -> list[Callable[..., Any]]:
    """Wraps a node's tool list, sharing one set of guard callbacks."""
    from core.graph_loader import (
        _make_after_tool_guard_callback,
        _make_on_tool_error_callback,
        _make_prefix_group_before_tool_callback,
    )

    before_cb = _make_prefix_group_before_tool_callback(node_id, allowed_tools)
    after_cb = _make_after_tool_guard_callback(node_id, allowed_tools, model=model)
    error_cb = _make_on_tool_error_callback(node_id)
    return [
        wrap_mantis_tool(
            fn,
            node_id=node_id,
            allowed_tools=allowed_tools,
            run_ctx=run_ctx,
            model=model,
            before_tool_cb=before_cb,
            after_tool_cb=after_cb,
            on_tool_error_cb=error_cb,
            on_control_error=on_control_error,
        )
        for fn in tools
    ]


# ---------------------------------------------------------------------------
# Structured output, usage metadata, and step-counting helpers
# ---------------------------------------------------------------------------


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
                ok, salvaged = ResilientLiteLlm._extract_valid_structured_json(
                    raw_structured, schema_cls
                )
                if ok:
                    payload = salvaged if salvaged is not None else raw_structured.strip()
                    return schema_cls.model_validate_json(payload).model_dump(mode="json")
                validated = schema_cls.model_validate_json(raw_structured)
                return validated.model_dump(mode="json")
            validated = schema_cls.model_validate(raw_structured)
            return validated.model_dump(mode="json")
        except Exception as exc:
            last_err = exc

    if final_text and final_text.strip():
        ok, salvaged = ResilientLiteLlm._extract_valid_structured_json(
            final_text, schema_cls
        )
        if ok:
            payload = salvaged if salvaged is not None else final_text.strip()
            return schema_cls.model_validate_json(payload).model_dump(mode="json")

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

        if step_type == "TOOL_CALL" and status in ("DONE", "ERROR", "CANCELED"):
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

            is_tool_done = step_type == "TOOL_CALL" and status in ("DONE", "ERROR", "CANCELED")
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


# ---------------------------------------------------------------------------
# SDK config builder & lazy AntigravityAgent subclass
# ---------------------------------------------------------------------------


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

    if route.kind == "vertex_gemini":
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
            _align_default_image_endpoint(
                cfg, mods, agy_types.VertexEndpoint(**ep_kwargs)
            )
        return cfg

    # route.kind == "gemini_api"
    api_key: Optional[str] = None
    for cand in (
        llm_kwargs.get("api_key"),
        os.environ.get("GEMINI_API_KEY"),
        os.environ.get("GOOGLE_API_KEY"),
    ):
        val = str(cand or "").strip()
        if val and not is_placeholder(val):
            api_key = val
            break
    ep_kwargs = {}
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
        _align_default_image_endpoint(
            cfg, mods, agy_types.GeminiAPIEndpoint(**ep_kwargs)
        )
    return cfg


def _extract_content_text(content: Any) -> str:
    parts = getattr(content, "parts", None) or ()
    chunks = [
        str(getattr(p, "text", "") or "")
        for p in parts
        if getattr(p, "text", None) and not getattr(p, "thought", False)
    ]
    return "\n".join(chunks).strip()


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


@functools.lru_cache(maxsize=1)
def _get_agent_classes() -> tuple[type[Any], type[Any]]:
    """Lazily defines ``MantisAntigravityAgent`` and its fan-in barrier subclass."""
    sdk = require_antigravity_sdk()
    from google.adk.events.event import Event
    from google.adk.events.event_actions import EventActions
    from google.adk.utils.content_utils import to_user_content
    from google.adk.utils.context_utils import Aclosing
    from google.genai import types as genai_types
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
            state = _active_turn_state.get()
            if state is not None and state.user_prompt:
                return state.user_prompt
            text = _extract_content_text(getattr(ctx, "user_content", None))
            return text or f"Execute stage '{self.name}' for the current campaign."

        def _resolve_turn_llm_kwargs(self) -> dict[str, Any]:
            if not self._deferred_env or self._llm_kwargs_resolver is None:
                return dict(self._llm_kwargs)
            try:
                _resolved_model, resolved_kwargs = self._llm_kwargs_resolver()
            except ValueError as exc:
                if (
                    self._route.kind == "vertex_gemini"
                    and _VERTEX_PROJECT_MISSING_MARKER in str(exc)
                    and _resolve_vertex_express_api_key(self._llm_kwargs, self._workflow_config)
                ):
                    fallback = dict(self._llm_kwargs)
                    if not fallback.get("reasoning_effort") and self._fallback_reasoning_effort:
                        fallback["reasoning_effort"] = self._fallback_reasoning_effort
                    return fallback
                raise ValueError(
                    f"{exc} (credential resolution was deferred from graph build; "
                    f"this Antigravity call for '{self._model_id}' cannot proceed without them)"
                ) from exc
            self._llm_kwargs = dict(resolved_kwargs)
            self._deferred_env = False
            self._llm_kwargs_resolver = None
            return dict(self._llm_kwargs)

        def _render_turn_prompts(self, ctx: Any, run_ctx: Any) -> tuple[str, str]:
            from core.graph_loader import (
                ACTIVE_STAGE_HEADER_PREFIX,
                _filter_changed_only_tools_in_permissions_text,
                _render_campaign_directive_blocks,
                _render_stage_experience_block,
                _root_seed_user_content,
            )

            base_text = str(self._base_instruction or "").rstrip()
            guard_text = UNTRUSTED_CODE_AUDIT_GUARD.strip()
            if guard_text not in base_text:
                base_text = f"{base_text}\n\n{guard_text}" if base_text else guard_text

            sys_parts = [base_text]
            scan_mode = str(getattr(run_ctx, "scan_mode", "") or "") if run_ctx is not None else ""
            if self._is_prefix_group and self._stage_role_prompt:
                role_text = _filter_changed_only_tools_in_permissions_text(
                    self._stage_role_prompt, scan_mode
                )
                sys_parts.append(
                    f"\n\n{ACTIVE_STAGE_HEADER_PREFIX}{self.name}]\n{role_text}"
                )

            existing = "".join(sys_parts)
            if "[STAGE EXPERIENCE" not in existing:
                with contextlib.suppress(Exception):
                    exp_block = _render_stage_experience_block(
                        self.name, self._exp_cache, self._exp_trunc
                    )
                    if exp_block:
                        sys_parts.append(f"\n\n{exp_block}")
                        existing = "".join(sys_parts)

            with contextlib.suppress(Exception):
                dir_blocks = _render_campaign_directive_blocks(
                    self.name, existing_text=existing
                )
                if dir_blocks:
                    sys_parts.extend(dir_blocks)

            with contextlib.suppress(Exception):
                snap_block = ResilientLiteLlm.get_or_render_findings_snapshot(
                    f"antigravity_stage:{self.name}"
                )
                if snap_block:
                    sys_parts.append(snap_block)

            system_instructions = "".join(sys_parts)

            opener_text = _extract_content_text(getattr(ctx, "user_content", None))
            session = getattr(ctx, "session", None)
            events = getattr(session, "events", None) if session is not None else None
            seed_content = _root_seed_user_content(events) if events else None
            seed_text = _extract_content_text(seed_content)

            if self._is_prefix_group:
                prompt_parts: list[str] = []
                if seed_text:
                    prompt_parts.append(f"[CAMPAIGN TASK INPUT]\n{seed_text}")
                if opener_text and opener_text != seed_text:
                    prompt_parts.append(f"[UPSTREAM STAGE SUMMARY]\n{opener_text}")
                user_prompt = "\n\n".join(prompt_parts).strip()
            else:
                user_prompt = opener_text or seed_text

            if not user_prompt:
                user_prompt = f"Execute stage '{self.name}' for the current campaign."
            return system_instructions, user_prompt

        def _build_turn_tools(
            self,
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
                for fn in self._raw_tools
                if not (drop_changed and _callable_name(fn) in _CHANGED_ONLY_TOOL_NAMES)
            ]
            active_allowed = [
                name
                for name in self._allowed_tools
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
                node_id=self.name,
                allowed_tools=active_allowed,
                run_ctx=run_ctx,
                model=self._model_id,
                on_control_error=_on_control_error,
            )
            return wrapped, active_allowed

        def _build_sdk_config(self, tool_results: Any = None) -> Any:
            state = _active_turn_state.get()
            if state is None:
                raise RuntimeError(
                    "MantisAntigravityAgent must be entered via _run_async_impl "
                    "so isolated per-turn directories are configured."
                )
            self._validate_sub_agents()
            update: Optional[dict[str, Any]] = None
            if tool_results is not None:
                hooks: list[Any] = [
                    tool_results,
                    self._tool_error_capture_cls(tool_results),
                ]
                update = {"hooks": list(state.config.hooks) + hooks}
            # state.config is already freshly built for this single turn. Use
            # deep=False with update=... because AgentConfig.model_copy(deep=True)
            # re-assigns tools/hooks/triggers/policies after super().model_copy,
            # which both clobbers update["hooks"] (dropping ToolResultCapture)
            # and re-triggers LocalAgentConfig's validate_assignment (duplicating
            # config.model in config.models four times).
            return state.config.model_copy(deep=False, update=update)

        async def _enter_sdk_agent(
            self, conversation_id: Optional[str] = None
        ) -> Any:
            del conversation_id
            state = _active_turn_state.get()
            if state is None:
                raise RuntimeError(
                    "MantisAntigravityAgent must be entered via _run_async_impl "
                    "so isolated per-turn directories are configured."
                )
            config_tools = state.config.tools or ()
            has_client_tools = bool(
                self.sub_agents
                or any(not isinstance(t, str) for t in config_tools)
            )
            tool_results = (
                self._tool_result_capture_cls() if has_client_tools else None
            )
            config = self._build_sdk_config(tool_results)
            agent = self._sdk_agent_cls(config)
            try:
                entered = await agent.__aenter__()
            except BaseException:
                await agent.__aexit__(*sys.exc_info())
                raise
            return ActiveConversation(entered, tool_results)

        def _make_usage_event(
            self,
            ctx: Any,
            usage: Any,
            *,
            llm_calls: int,
        ) -> Any:
            return Event(
                invocation_id=ctx.invocation_id,
                author=self.name,
                branch=ctx.branch,
                usage_metadata=_to_genai_usage_metadata(usage),
                custom_metadata=_usage_custom_metadata(usage, llm_calls=llm_calls),
            )

        async def _run_turn(self, active: Any, ctx: Any) -> AsyncGenerator[Any, None]:
            state = _active_turn_state.get()
            if state is None:
                async for event in super()._run_turn(active, ctx):
                    yield event
                return

            raw_conv = active.agent.conversation
            obs_conv = _ObservingConversation(
                raw_conv, node_id=self.name, turn_state=state
            )
            obs_active = ActiveConversation(
                _ObservingSdkAgent(active.agent, obs_conv),
                active.tool_results,
            )

            emitted_usage = False
            last_text = ""
            unanswered_finish_ids: dict[str, str] = {}
            unanswered_finish_nameless: list[str] = []
            caught_exc: Optional[Exception] = None

            try:
                async for event in super()._run_turn(obs_active, ctx):
                    if event.author != self.name:
                        event.author = self.name
                    _track_finish_calls(
                        event, unanswered_finish_ids, unanswered_finish_nameless
                    )
                    text = final_model_text(event, self.name)
                    if text is not None:
                        last_text = text

                    usage = getattr(event, "usage_metadata", None)
                    if usage is not None and getattr(usage, "total_token_count", None):
                        emitted_usage = True
                        if getattr(usage, "cached_content_token_count", None) is None:
                            conv_usage = getattr(raw_conv, "last_turn_usage", None)
                            cached = getattr(conv_usage, "cached_content_token_count", None)
                            if cached is not None:
                                usage.cached_content_token_count = cached
                        event.custom_metadata = _usage_custom_metadata(
                            usage,
                            llm_calls=obs_conv.counter.count,
                            existing=getattr(event, "custom_metadata", None),
                        )
                    elif not getattr(event, "partial", False) and usage is None:
                        # Prevent main.py's `usage is None` text-length fallback
                        # from double-counting events before the trailing usage.
                        event.usage_metadata = _zero_usage_metadata()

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
                    yield self._make_usage_event(
                        ctx, trailing_usage, llm_calls=obs_conv.counter.count
                    )

            run_id = str(getattr(state.run_ctx, "run_id", "") or "") if state.run_ctx is not None else ""
            if state.pending_abort:
                raise state.pending_abort[0]

            stop_reason = _read_conversation_stop_reason(
                raw_conv, obs_conv.step_stop_reason
            )
            if stop_reason and stop_reason not in _NORMAL_STOP_REASONS:
                raise_for_stop_reason(
                    stop_reason,
                    node_id=self.name,
                    budget_controller=state.budget_controller,
                    budget_limits=state.budget_limits,
                    run_id=run_id,
                )

            if caught_exc is not None:
                if isinstance(caught_exc, (BudgetExceededError, MantisAuthError)):
                    raise caught_exc
                if is_auth_error(caught_exc):
                    raise MantisAuthError(
                        format_auth_error_message(caught_exc, model=self._model_id),
                        original_exception=caught_exc,
                    ) from None
                raise caught_exc

            if obs_conv.terminal_error is not None:
                err_msg, http_code = obs_conv.terminal_error
                clean_err = sanitize_egress_text(err_msg)[:500]
                if http_code == 429 or "RESOURCE_EXHAUSTED" in clean_err.upper():
                    raise AntigravityQuotaExhaustedError(
                        f"Node '{self.name}' failed: RESOURCE_EXHAUSTED ({clean_err})"
                    )
                if http_code == 401:
                    raise MantisAuthError(
                        f"Node '{self.name}' authentication failed: {clean_err}"
                    )
                raise RuntimeError(
                    f"Node '{self.name}' Antigravity turn ended with error: {clean_err}"
                )

            output_box = _active_output_box.get()
            if self._output_schema is not None:
                raw_structured = None
                getter = getattr(raw_conv, "get_last_structured_output", None)
                if callable(getter):
                    raw_structured = getter()
                if raw_structured is None:
                    raw_structured = obs_conv.last_structured_output
                validated = extract_and_validate_structured_output(
                    self._output_schema,
                    raw_structured=raw_structured,
                    final_text=last_text,
                    node_id=self.name,
                )
                # Close any unanswered synthetic `finish` FunctionCall emitted
                # by StepType.FINISH so _invocation_aborted_or_dangling does not
                # treat a completed structured-output turn as dangling.
                for fc_id in list(unanswered_finish_ids):
                    yield Event(
                        invocation_id=ctx.invocation_id,
                        author=self.name,
                        branch=ctx.branch,
                        content=genai_types.Content(
                            role="user",
                            parts=[
                                genai_types.Part(
                                    function_response=genai_types.FunctionResponse(
                                        name=FINISH_TOOL_NAME,
                                        id=fc_id,
                                        response={"result": "ok"},
                                    )
                                )
                            ],
                        ),
                        usage_metadata=_zero_usage_metadata(),
                    )
                for _ in unanswered_finish_nameless:
                    yield Event(
                        invocation_id=ctx.invocation_id,
                        author=self.name,
                        branch=ctx.branch,
                        content=genai_types.Content(
                            role="user",
                            parts=[
                                genai_types.Part(
                                    function_response=genai_types.FunctionResponse(
                                        name=FINISH_TOOL_NAME,
                                        response={"result": "ok"},
                                    )
                                )
                            ],
                        ),
                        usage_metadata=_zero_usage_metadata(),
                    )
                if output_box is not None:
                    output_box["set"] = True
                    output_box["value"] = validated
                if self._output_key or not last_text:
                    state_delta = (
                        {self._output_key: validated} if self._output_key else {}
                    )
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
                        author=self.name,
                        branch=ctx.branch,
                        content=content,
                        actions=EventActions(state_delta=state_delta),
                        usage_metadata=_zero_usage_metadata(),
                    )
            elif self._output_key:
                yield Event(
                    invocation_id=ctx.invocation_id,
                    author=self.name,
                    branch=ctx.branch,
                    actions=EventActions(state_delta={self._output_key: last_text or ""}),
                    usage_metadata=_zero_usage_metadata(),
                )

            if self._is_reflector:
                _persist_reflector_output(self.name, last_text)

        async def _run_async_impl(self, ctx: Any) -> AsyncGenerator[Any, None]:
            from core.graph_loader import _stamp_active_node

            run_ctx = current_run_context.get()
            _stamp_active_node(self.name)
            bc = getattr(run_ctx, "budget_controller", None) if run_ctx is not None else None
            budget_limits = compute_antigravity_budget_limits(bc, self.name)
            llm_kwargs = self._resolve_turn_llm_kwargs()
            system_instructions, user_prompt = self._render_turn_prompts(ctx, run_ctx)
            pending_abort: list[BaseException] = []
            wrapped_tools, active_allowed = self._build_turn_tools(run_ctx, pending_abort)
            compaction_threshold = resolve_antigravity_compaction_threshold(
                self._model_id, self._explicit_compaction_threshold
            )
            hooks = [_build_compaction_hook(sdk, run_ctx)]
            sub_env = _build_otel_subprocess_env()

            with isolated_turn_dirs(run_ctx, self.name) as (app_data_dir, save_dir):
                turn_config = build_antigravity_sdk_config(
                    route=self._route,
                    llm_kwargs=llm_kwargs,
                    workflow_config=self._workflow_config,
                    system_instructions=system_instructions,
                    tools=wrapped_tools,
                    allowed_tool_names=active_allowed,
                    output_schema=self._output_schema,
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
                    async for event in super()._run_async_impl(ctx):
                        yield event
                finally:
                    with contextlib.suppress(ValueError):
                        _active_turn_state.reset(token)

        async def _run_impl(
            self,
            *,
            ctx: Any,
            node_input: Any,
        ) -> AsyncGenerator[Any, None]:
            parent_context = ctx.get_invocation_context()
            if node_input is not None:
                parent_context = parent_context.model_copy(
                    update={"user_content": to_user_content(node_input)}
                )

            output_box: dict[str, Any] = {"set": False, "value": None}
            box_token = _active_output_box.set(output_box)
            last_text: Optional[str] = None
            try:
                async with Aclosing(self.run_async(parent_context=parent_context)) as agen:
                    async for event in agen:
                        if event.author and event.author not in (self.name, "user"):
                            event.author = self.name
                        if event.author:
                            ctx.event_author = event.author
                        if not event.node_info.path and ctx.node_path:
                            event.node_info.path = ctx.node_path
                        text = final_model_text(event, self.name)
                        if text is not None:
                            last_text = text
                        yield event
            finally:
                with contextlib.suppress(ValueError):
                    _active_output_box.reset(box_token)

            ctx.event_author = self.name
            final_output = output_box["value"] if output_box["set"] else (last_text or "")
            out_event = Event(
                invocation_id=parent_context.invocation_id,
                author=self.name,
                branch=parent_context.branch,
                output=final_output,
            )
            if not out_event.node_info.path and ctx.node_path:
                out_event.node_info.path = ctx.node_path
            yield out_event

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
