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

"""Pinned LLM route construction, offline LLM preflight, and gVisor settings.

Resolves guest reasoning effort, upstream Gemini/Vertex routes (with zero live
dispatch), offline host-tail stage configuration checks, hardened gVisor
resource settings, and pinned harness fingerprints.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
from typing import Any, Mapping, Optional, Sequence

from core.antigravity_backend import (
    _resolve_service_tier_name,
    _resolve_vertex_express_api_key,
)
from core.config import (
    DEFAULT_MODEL,
    REQUEST_TIMEOUT_STREAMED,
    default_request_timeout,
    gemini_supports_xhigh,
    get_llm_kwargs,
    is_placeholder,
)
from core.environments.gvisor_launch import (
    ALLOWED_GVISOR_RUNTIMES,
    validate_hardened_resources,
)
from core.harness_config import (
    build_harness_fingerprint_entry,
    normalize_sandboxed_harness_config,
    resolve_sandboxed_models,
)
from core.harness_runner.contract import (
    ALLOWED_REASONING_EFFORTS,
    DEFAULT_GEMINI_SAFETY_SETTINGS,
    MAX_ROUTES,
    is_live_probe_env_enabled,
)
from core.llm_forwarder import (
    ForwardRoute,
    ForwarderConfigError,
    build_gemini_upstream_url,
    check_no_mtls_env,
)


@dataclass(frozen=True)
class _RouteBackend:
    backend: str
    auth_kind: str
    retryable_401: bool
    api_key: Optional[str] = field(repr=False)
    project: Optional[str]
    location: Optional[str]


def _normalize_harness_config(config: Mapping[str, Any]) -> dict[str, Any]:
    return normalize_sandboxed_harness_config(config.get("harness"))


def _resolve_reasoning_effort(config: Mapping[str, Any]) -> Optional[str]:
    """Resolves guest reasoning effort independently of the sliced judge stem.

    Precedence: CLI ``--reasoning-effort`` > env ``REASONING_EFFORT`` >
    ``workflow.local.json`` > depth-derived effort > ``config.reasoning_effort``.
    """
    for cand in (
        config.get("_cli_reasoning_effort"),
        os.environ.get("REASONING_EFFORT"),
        config.get("_local_reasoning_effort"),
        config.get("_depth_reasoning_effort"),
        config.get("reasoning_effort"),
    ):
        if cand is None:
            continue
        clean = str(cand).strip().lower()
        if not clean:
            continue
        if clean == "none":
            return None
        if clean not in ALLOWED_REASONING_EFFORTS:
            raise ValueError(
                f"Unsupported reasoning_effort {cand!r} for sandboxed harness; "
                f"expected one of {sorted(ALLOWED_REASONING_EFFORTS)} or null."
            )
        return clean
    return None


def _resolve_read_timeout(
    raw_model: str,
    effort: Optional[str],
    tier: Optional[str],
    config: Mapping[str, Any],
) -> float:
    explicit = config.get("_cli_timeout")
    if explicit is None and (
        config.get("_explicit_timeout")
        or (config.get("timeout") is not None and "_explicit_timeout" not in config)
    ):
        explicit = config.get("timeout")
    if explicit is not None:
        if isinstance(explicit, bool):
            raise ValueError(f"Invalid timeout: {explicit!r}.")
        val = float(explicit)
        if not math.isfinite(val) or val <= 0.0:
            raise ValueError(f"Invalid timeout: {explicit!r}.")
        read_t = val
    else:
        read_t = default_request_timeout(raw_model, effort) or float(REQUEST_TIMEOUT_STREAMED)
    if tier == "flex":
        read_t = max(read_t, 600.0)
    return float(read_t)


def _resolve_vertex_project_location(config: Mapping[str, Any]) -> tuple[str, str]:
    project = os.environ.get("VERTEXAI_PROJECT") or os.environ.get("GOOGLE_CLOUD_PROJECT")
    if is_placeholder(project):
        project = None
    if not project:
        cfg_proj = config.get("project")
        if not cfg_proj or is_placeholder(cfg_proj):
            sb = config.get("sandbox")
            if isinstance(sb, Mapping):
                sb_opts = sb.get("options")
                if isinstance(sb_opts, Mapping):
                    cfg_proj = sb_opts.get("project")
        if cfg_proj and not is_placeholder(cfg_proj):
            project = str(cfg_proj).strip()
    if not project:
        try:
            import google.auth  # type: ignore[import-untyped]

            _, adc_proj = google.auth.default()
            if adc_proj and not is_placeholder(adc_proj):
                project = str(adc_proj).strip()
        except Exception:
            project = None
    if not project:
        raise ValueError(
            "Vertex AI sandboxed route requires VERTEXAI_PROJECT or "
            "GOOGLE_CLOUD_PROJECT (or VERTEXAI_API_KEY/VERTEX_API_KEY for Express mode)."
        )
    location = (
        os.environ.get("VERTEXAI_LOCATION")
        or os.environ.get("GOOGLE_CLOUD_LOCATION")
        or "global"
    ).strip() or "global"
    return str(project), location


def _resolve_gemini_api_key() -> str:
    for cand in (os.environ.get("GEMINI_API_KEY"), os.environ.get("GOOGLE_API_KEY")):
        val = str(cand or "").strip()
        if val and not is_placeholder(val):
            return val
    raise ValueError(
        "Gemini API sandboxed route requires GEMINI_API_KEY or GOOGLE_API_KEY."
    )


def _resolve_service_tier_config(
    route_kind: str, tier: Optional[str]
) -> tuple[dict[str, str], Optional[str]]:
    """Returns ``(forwarder_headers, gatekeeper_service_tier)`` for ``route_kind``."""
    # Vertex AI v1beta1 rejects Gemini Developer API serviceTier strings in
    # the request body; route flex/priority via shared-request headers and
    # omit standard (the default). Keep body serviceTier for gemini_api only.
    if route_kind == "vertex_gemini":
        if tier in ("flex", "priority"):
            return (
                {
                    "X-Vertex-AI-LLM-Request-Type": "shared",
                    "X-Vertex-AI-LLM-Shared-Request-Type": tier,
                },
                None,
            )
        return {}, None
    if route_kind == "gemini_api" and tier in ("flex", "priority", "standard"):
        return {}, tier
    return {}, None


def _resolve_route_backend(
    route_kind: str,
    config: Mapping[str, Any],
    cached_vertex_pl: Optional[tuple[str, str]],
) -> tuple[_RouteBackend, Optional[tuple[str, str]]]:
    if route_kind == "vertex_gemini":
        express_key = _resolve_vertex_express_api_key({}, config)
        if express_key:
            return (
                _RouteBackend(
                    backend="vertex_express",
                    auth_kind="api_key",
                    retryable_401=False,
                    api_key=express_key,
                    project=None,
                    location=None,
                ),
                cached_vertex_pl,
            )
        if cached_vertex_pl is None:
            cached_vertex_pl = _resolve_vertex_project_location(config)
        project, location = cached_vertex_pl
        return (
            _RouteBackend(
                backend="vertex_adc",
                auth_kind="vertex_adc",
                retryable_401=True,
                api_key=None,
                project=project,
                location=location,
            ),
            cached_vertex_pl,
        )
    return (
        _RouteBackend(
            backend="gemini_api",
            auth_kind="api_key",
            retryable_401=False,
            api_key=_resolve_gemini_api_key(),
            project=None,
            location=None,
        ),
        cached_vertex_pl,
    )


def _append_model_routes(
    *,
    gk_routes: list[dict[str, Any]],
    fwd_routes: list[ForwardRoute],
    next_route_id: int,
    bare: str,
    target: _RouteBackend,
    fwd_headers: Mapping[str, str],
    gk_service_tier: Optional[str],
    read_timeout: float,
    supports_xhigh: bool,
) -> int:
    for op in ("stream_generate_content", "generate_content"):
        if next_route_id >= MAX_ROUTES:
            raise ValueError(
                f"Too many sandboxed routes (exceeds MAX_ROUTES={MAX_ROUTES})."
            )
        url = build_gemini_upstream_url(
            backend=target.backend,  # type: ignore[arg-type]
            model=bare,
            op=op,  # type: ignore[arg-type]
            project=target.project,
            location=target.location,
        )
        fwd_routes.append(
            ForwardRoute(
                route_id=next_route_id,
                model=bare,
                op=op,  # type: ignore[arg-type]
                url=url,
                auth_kind=target.auth_kind,  # type: ignore[arg-type]
                headers=dict(fwd_headers),
                read_timeout=read_timeout,
                retryable_401=target.retryable_401,
                api_key=target.api_key,
            )
        )
        gk_routes.append(
            {
                "route_id": next_route_id,
                "protocol": "gemini",
                "model": bare,
                "op": op,
                "retryable_401": target.retryable_401,
                "supports_xhigh": supports_xhigh,
                "service_tier": gk_service_tier,
                "safety_settings": [dict(s) for s in DEFAULT_GEMINI_SAFETY_SETTINGS],
            }
        )
        next_route_id += 1
    return next_route_id


def build_routes(
    *,
    config: Mapping[str, Any],
    harness_cfg: Mapping[str, Any],
    effort: Optional[str],
) -> tuple[list[dict[str, Any]], list[ForwardRoute], str, str, list[str], list[str]]:
    """Builds pinned gatekeeper and forwarder routes for v1 (Gemini only).

    Returns ``(gk_routes, fwd_routes, default_raw_model, default_bare_model,
    bare_allowed_models, resolved_allowed_models)``.
    """
    for base_cand in (
        config.get("_cli_api_base"),
        config.get("api_base"),
        os.environ.get("LLM_API_BASE"),
    ):
        if str(base_cand or "").strip():
            raise ValueError(
                "Custom api_base / LLM_API_BASE is not supported in sandboxed "
                "harness mode v1 (upstream URLs are pinned to official endpoints)."
            )

    default_raw, default_bare, resolved_entries = resolve_sandboxed_models(
        default_model=str(config.get("default_model") or DEFAULT_MODEL),
        fast_model=config.get("fast_model"),
        model_override=config.get("_cli_model_override"),
        explicit_allowed=harness_cfg.get("allowed_models"),
    )

    gk_routes: list[dict[str, Any]] = []
    fwd_routes: list[ForwardRoute] = []
    bare_allowed: list[str] = []
    resolved_allowed: list[str] = []
    cached_vertex_pl: Optional[tuple[str, str]] = None
    next_route_id = 0

    for raw_model, route_kind, bare in resolved_entries:
        bare_allowed.append(bare)
        resolved_allowed.append(raw_model)
        tier = _resolve_service_tier_name(route_kind, {}, config)
        fwd_headers, gk_service_tier = _resolve_service_tier_config(route_kind, tier)
        read_timeout = _resolve_read_timeout(raw_model, effort, tier, config)
        supports_xhigh = bool(gemini_supports_xhigh(raw_model))
        target, cached_vertex_pl = _resolve_route_backend(
            route_kind, config, cached_vertex_pl
        )
        next_route_id = _append_model_routes(
            gk_routes=gk_routes,
            fwd_routes=fwd_routes,
            next_route_id=next_route_id,
            bare=bare,
            target=target,
            fwd_headers=fwd_headers,
            gk_service_tier=gk_service_tier,
            read_timeout=read_timeout,
            supports_xhigh=supports_xhigh,
        )

    return (
        gk_routes,
        fwd_routes,
        default_raw,
        default_bare,
        bare_allowed,
        resolved_allowed,
    )


def validate_sandboxed_guest_routes(
    config: Mapping[str, Any],
) -> tuple[dict[str, Any], str, list[str], int]:
    """Validates sandboxed guest routing offline with zero LLM dispatch.

    Supports Vertex Express credentials without a GCP project or ADC lookup.
    Returns ``(harness_cfg, default_raw_model, resolved_allowed, route_count)``.
    """
    check_no_mtls_env()
    harness_cfg = _normalize_harness_config(config)
    effort = _resolve_reasoning_effort(config)
    gk_routes, _fwd_routes, default_raw, _default_bare, _bare, resolved_allowed = (
        build_routes(config=config, harness_cfg=harness_cfg, effort=effort)
    )
    return harness_cfg, default_raw, resolved_allowed, len(gk_routes)


def _check_resolved_tail_model_offline(
    tail_model: str,
    config: dict[str, Any],
) -> tuple[bool, str]:
    """Validates an already-resolved host tail model offline without env mutation.

    Passes ``global_model_override=tail_model`` so ``MANTIS_MODEL`` cannot mask
    an explicit per-stage override, and never invokes a live reachability probe.
    """
    api_base = config.get("api_base")
    timeout = config.get("timeout")
    effort = config.get("reasoning_effort")
    try:
        resolved_model, kwargs = get_llm_kwargs(
            model_id=tail_model,
            default_model=tail_model,
            global_model_override=tail_model,
            api_base=api_base,
            timeout=timeout,
            reasoning_effort=effort,
            config=config,
        )
    except Exception as exc:
        return False, f"LLM Configuration Error: {exc}"

    if resolved_model.startswith("vertex_ai/openai/"):
        proj = kwargs.get("vertex_project")
        if (not proj or is_placeholder(proj)) and not api_base:
            return (
                False,
                "Vertex AI OpenAI model requires a valid GCP Project ID or --api-base endpoint.",
            )
        endpoint_info = f" @ {api_base}" if api_base else ""
        return True, f"Vertex AI OpenAI LLM configured (Model: {resolved_model}{endpoint_info})."
    if resolved_model.startswith("vertex_ai/"):
        proj = kwargs.get("vertex_project")
        if not proj or is_placeholder(proj):
            return False, "Vertex AI requires a valid GCP Project ID."
        return True, f"Vertex AI LLM configured (Model: {resolved_model}, Project: {proj})."
    if resolved_model.startswith("anthropic/"):
        if not os.environ.get("ANTHROPIC_API_KEY"):
            return False, "Anthropic model requires ANTHROPIC_API_KEY environment variable."
        return True, f"Anthropic LLM configured (Model: {resolved_model})."
    if resolved_model.startswith("openai/") or api_base:
        if not os.environ.get("OPENAI_API_KEY") and not api_base:
            return False, "OpenAI model requires OPENAI_API_KEY or --api-base endpoint."
        endpoint_info = f" @ {api_base}" if api_base else ""
        return True, f"OpenAI-compatible LLM configured (Model: {resolved_model}{endpoint_info})."
    if resolved_model.startswith("gemini/"):
        if not os.environ.get("GEMINI_API_KEY") and not os.environ.get("GOOGLE_API_KEY"):
            return (
                False,
                "Gemini API model ('gemini/...') requires GEMINI_API_KEY or GOOGLE_API_KEY "
                "(use 'vertex_ai/...' to authenticate with a GCP Project ID).",
            )
        return True, f"Gemini LLM configured (Model: {resolved_model})."
    if resolved_model.startswith("gemini-"):
        if not os.environ.get("GEMINI_API_KEY") and not os.environ.get("GOOGLE_API_KEY"):
            proj_candidates = (
                os.environ.get("GOOGLE_CLOUD_PROJECT"),
                os.environ.get("VERTEXAI_PROJECT"),
                kwargs.get("vertex_project"),
            )
            if not any(p and not is_placeholder(str(p)) for p in proj_candidates):
                return False, "Gemini model requires GEMINI_API_KEY or GCP Project ID for Vertex AI."
        return True, f"Gemini LLM configured (Model: {resolved_model})."
    return True, f"LLM configured (Model: {resolved_model})."


def check_sandboxed_llm_preflight(config: dict[str, Any]) -> tuple[bool, list[str]]:
    """Validates sandboxed guest routes and actual host tail stages offline.

    Never sends a live LLM probe; rejects ``MANTIS_PROBE_LLM`` up front.
    """
    from core.graph_loader import TAIL_LLM_STAGE_IDS

    if is_live_probe_env_enabled():
        return False, [
            "[LLM PREFLIGHT] ❌ FAILED: MANTIS_PROBE_LLM is forbidden in "
            "sandboxed harness mode (zero-dispatch startup)."
        ]
    try:
        harness_cfg, default_raw, resolved_allowed, route_count = (
            validate_sandboxed_guest_routes(config)
        )
    except (ValueError, TypeError, ForwarderConfigError) as exc:
        return False, [f"[LLM PREFLIGHT] ❌ FAILED: Sandboxed guest routes: {exc}"]

    messages = [
        "[LLM PREFLIGHT] ✅ PASSED: Sandboxed guest routes validated offline "
        f"({route_count} route(s), models={resolved_allowed})."
    ]
    if harness_cfg["verify"] != "replay+judge":
        return True, messages

    tail_api_bases = config.get("_harness_tail_api_bases")
    if not isinstance(tail_api_bases, dict):
        tail_api_bases = {}
    tail_targets: list[tuple[str, str, Optional[str]]] = []
    for entry in config.get("_harness_nodes") or ():
        if not isinstance(entry, dict):
            continue
        nid = str(entry.get("id") or "")
        if nid not in TAIL_LLM_STAGE_IDS:
            continue
        tail_model = str(entry.get("model") or default_raw)
        tail_targets.append((nid, tail_model, tail_api_bases.get(nid)))
    if not tail_targets:
        for rm in config.get("resolved_node_models") or [default_raw]:
            if rm:
                tail_targets.append(("tail", str(rm), None))

    seen: set[tuple[str, str]] = set()
    tail_msgs: list[str] = []
    for nid, tail_model, node_api_base in tail_targets:
        tail_cfg = {**config, "default_model": tail_model}
        if node_api_base:
            tail_cfg["api_base"] = node_api_base
        dedup_key = (tail_model, str(tail_cfg.get("api_base") or ""))
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        ok, msg = _check_resolved_tail_model_offline(tail_model, tail_cfg)
        if not ok:
            messages.append(
                f"[LLM PREFLIGHT] ❌ FAILED: Host tail stage '{nid}': {msg}"
            )
            return False, messages
        tail_msgs.append(f"{nid}: {msg}")
    messages.append(
        "[LLM PREFLIGHT] ✅ PASSED: Host tail stages: " + "; ".join(tail_msgs)
    )
    return True, messages


def resolve_sandboxed_gvisor_settings(
    config: Mapping[str, Any],
) -> tuple[str, Optional[str], int, Any]:
    """Validates and extracts ``(runtime, container_tool, timeout_seconds, resources)``."""
    sb_cfg = config.get("sandbox")
    if not isinstance(sb_cfg, Mapping) or sb_cfg.get("type") != "gvisor":
        raise ValueError("Sandboxed harness mode requires sandbox.type='gvisor' in v1.")
    sb_opts = sb_cfg.get("options") if isinstance(sb_cfg.get("options"), Mapping) else {}
    sb_runtime = str(sb_cfg.get("runtime") or sb_opts.get("runtime") or "runsc").strip()
    if sb_runtime not in ALLOWED_GVISOR_RUNTIMES:
        raise ValueError(f"Disallowed gVisor runtime: {sb_runtime!r}")
    sb_tool_raw = sb_cfg.get("container_tool") or sb_opts.get("container_tool")
    sb_tool = str(sb_tool_raw).strip() if sb_tool_raw else None
    sb_timeout_raw = sb_cfg.get("timeout_seconds")
    if sb_timeout_raw is None:
        sb_timeout_raw = sb_opts.get("timeout_seconds")
    if sb_timeout_raw is None:
        sb_timeout = 30
    elif isinstance(sb_timeout_raw, bool):
        raise ValueError(f"Invalid sandbox timeout_seconds: {sb_timeout_raw!r}")
    else:
        try:
            sb_timeout = int(sb_timeout_raw)
        except (ValueError, TypeError) as exc:
            raise ValueError(f"Invalid sandbox timeout_seconds: {sb_timeout_raw!r}") from exc
    if sb_timeout <= 0:
        raise ValueError(f"Invalid sandbox timeout_seconds: {sb_timeout_raw!r}")
    resources = validate_hardened_resources(
        memory=(
            sb_cfg["memory"]
            if sb_cfg.get("memory") is not None
            else sb_opts.get("memory")
        ),
        cpus=(
            sb_cfg["cpus"]
            if sb_cfg.get("cpus") is not None
            else sb_opts.get("cpus")
        ),
        pids_limit=(
            sb_cfg["pids_limit"]
            if sb_cfg.get("pids_limit") is not None
            else sb_opts.get("pids_limit")
        ),
    )
    return sb_runtime, sb_tool, sb_timeout, resources


def recompute_fingerprint(
    *,
    harness_nodes: Sequence[Mapping[str, Any]],
    default_raw_model: str,
    config: Mapping[str, Any],
    harness_cfg: Mapping[str, Any],
    resolved_allowed: Sequence[str],
    image_id: str,
    gatekeeper_sha256: str,
) -> str:
    """Recomputes the harness fingerprint with pinned image ID and gatekeeper hash."""
    # Lazy import avoids pulling in core.graph_loader until fingerprint time.
    from core.graph_loader import compute_harness_fingerprint

    fp_harness = build_harness_fingerprint_entry(
        harness_cfg,
        resolved_allowed,
        image=image_id,
        gatekeeper_sha256=gatekeeper_sha256,
    )
    return compute_harness_fingerprint(
        [dict(n) for n in harness_nodes],
        default_model=default_raw_model,
        sandbox="gvisor",
        enable_fork=bool(config.get("enable_fork", True)),
        harness=fp_harness,
    )
