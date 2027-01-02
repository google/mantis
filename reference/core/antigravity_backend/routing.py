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

"""Model routing, credential/tier resolution, and option mapping.

All helpers here are pure with respect to ``google-antigravity`` and work
without the optional SDK installed.
"""

from __future__ import annotations

from collections.abc import Mapping
import dataclasses
import ipaddress
import os
import sys
from typing import Any, Literal, Optional
import urllib.parse

from core.config import gemini_supports_xhigh, is_placeholder
from core.llm_gateway import sanitize_egress_text, strip_terminal_control

SUPPORTED_SDKS: tuple[str, ...] = ("adk", "antigravity")

_VALID_SERVICE_TIERS = frozenset({"flex", "priority", "standard"})
_THINKING_LEVEL_ATTRS: dict[str, str] = {
    "minimal": "MINIMAL",
    "low": "LOW",
    "medium": "MEDIUM",
    "high": "HIGH",
}


@dataclasses.dataclass(frozen=True)
class AntigravityModelRoute:
    """Validated routing target for a Mantis model ID on the Antigravity SDK."""

    kind: Literal["vertex_gemini", "gemini_api", "local_openai"]
    model_name: str
    raw_model: str
    api_base: Optional[str] = None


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


def _first_non_placeholder_key(*candidates: Any) -> Optional[str]:
    for cand in candidates:
        val = str(cand or "").strip()
        if val and not is_placeholder(val):
            return val
    return None


def _resolve_vertex_express_api_key(
    llm_kwargs: Mapping[str, Any],
    workflow_config: Optional[Mapping[str, Any]] = None,
) -> Optional[str]:
    cfg_key = (
        (workflow_config or {}).get("vertex_api_key")
        if isinstance(workflow_config, Mapping)
        else None
    )
    return _first_non_placeholder_key(
        llm_kwargs.get("api_key"),
        cfg_key,
        os.environ.get("VERTEXAI_API_KEY"),
        os.environ.get("VERTEX_API_KEY"),
    )


def _resolve_gemini_api_key(llm_kwargs: Mapping[str, Any]) -> Optional[str]:
    return _first_non_placeholder_key(
        llm_kwargs.get("api_key"),
        os.environ.get("GEMINI_API_KEY"),
        os.environ.get("GOOGLE_API_KEY"),
    )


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
        if env_tier in _VALID_SERVICE_TIERS:
            return env_tier
    cfg_tier = str(cfg.get("service_tier") or "").strip().lower()
    if cfg_tier in _VALID_SERVICE_TIERS:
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
    attr = _THINKING_LEVEL_ATTRS.get(clean)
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
