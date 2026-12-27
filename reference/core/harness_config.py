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

"""Whole-harness configuration schema, normalization, and model resolution.

Kept independent of ``core.graph_loader``, ``core.harness_runner``, and
``google.antigravity``, and imports ``core.config`` lazily only for model
resolution, so workflow loading, the sandboxed runner, and lightweight caller
gates (such as ``scripts/mcp_server.py``) can share ``config.harness`` checks
without circular imports or eager ADK / LiteLLM / ``google.antigravity`` loading.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
import json
import os
import re
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_serializer, model_validator

SUPPORTED_HARNESS_MODES: tuple[str, ...] = ("pipeline", "sandboxed")
SUPPORTED_HARNESS_PROTOCOLS: tuple[str, ...] = ("gemini", "anthropic", "openai")
ENABLED_HARNESS_PROTOCOLS_V1: tuple[str, ...] = ("gemini",)
SUPPORTED_HARNESS_VERIFY: tuple[str, ...] = ("replay+judge", "replay")
EXCLUDED_HARNESS_MODELS: frozenset[str] = frozenset({"gemini-3.1-flash-lite-image"})
DEFAULT_HARNESS_COMMAND: tuple[str, ...] = ("/opt/mantis/run-harness",)
DISALLOWED_SANDBOXED_SCAN_MODES: frozenset[str] = frozenset(
    {"file-by-file", "uncovered", "cross-functional", "changed"}
)
_HARNESS_MODEL_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

__all__ = [
    "DEFAULT_HARNESS_COMMAND",
    "DISALLOWED_SANDBOXED_SCAN_MODES",
    "ENABLED_HARNESS_PROTOCOLS_V1",
    "EXCLUDED_HARNESS_MODELS",
    "HarnessConfig",
    "SUPPORTED_HARNESS_MODES",
    "SUPPORTED_HARNESS_PROTOCOLS",
    "SUPPORTED_HARNESS_VERIFY",
    "build_harness_fingerprint_entry",
    "check_workflow_not_sandboxed",
    "is_sandboxed_config",
    "merge_config_dicts",
    "merge_harness_override",
    "normalize_sandboxed_harness_config",
    "resolve_sandboxed_models",
    "validate_sandboxed_stage_overrides",
]


def _validate_protocols(protocols: list[str]) -> list[str]:
    if not protocols:
        raise ValueError("config.harness.protocols must be a non-empty list or null.")
    dedup_protos: list[str] = []
    for proto in protocols:
        if proto == "anthropic":
            raise ValueError(
                "harness protocol 'anthropic' is not supported in v1 "
                "(planned for a future release)."
            )
        if proto == "openai":
            raise ValueError(
                "harness protocol 'openai' is not supported in v1 "
                "(planned for a future release)."
            )
        if proto not in ENABLED_HARNESS_PROTOCOLS_V1:
            raise ValueError(f"Unsupported harness protocol: {proto!r}.")
        if proto not in dedup_protos:
            dedup_protos.append(proto)
    return dedup_protos


def _validate_allowed_models(allowed_models: list[str]) -> list[str]:
    if not allowed_models:
        raise ValueError("config.harness.allowed_models must be a non-empty list or null.")
    cleaned_models: list[str] = []
    for entry in allowed_models:
        stripped = entry.strip()
        if not stripped or "\x00" in stripped:
            raise ValueError(
                "config.harness.allowed_models entries must be non-empty strings."
            )
        if (
            stripped in EXCLUDED_HARNESS_MODELS
            or stripped.rsplit("/", 1)[-1] in EXCLUDED_HARNESS_MODELS
        ):
            raise ValueError(
                f"Model {stripped!r} is excluded and cannot be listed in harness.allowed_models."
            )
        cleaned_models.append(stripped)
    return cleaned_models


class HarnessConfig(BaseModel):
    """Whole-harness execution configuration (``config.harness``)."""

    model_config = ConfigDict(extra="forbid", strict=True)

    mode: Literal["pipeline", "sandboxed"] = "pipeline"
    image: Optional[str] = None
    command: list[str] = Field(default_factory=lambda: list(DEFAULT_HARNESS_COMMAND))
    protocols: Optional[list[str]] = None
    allowed_models: Optional[list[str]] = None
    include_skills: bool = False
    verify: Literal["replay+judge", "replay"] = "replay+judge"
    verify_token_reserve: Optional[int] = None
    regression_test_cmd: Optional[str] = None

    @model_validator(mode="after")
    def validate_sandboxed(self) -> "HarnessConfig":
        if self.mode != "sandboxed":
            extra_fields = sorted(self.model_fields_set - {"mode"})
            if extra_fields:
                raise ValueError(
                    f"config.harness fields {extra_fields} are only valid when "
                    f"mode='sandboxed' (got mode={self.mode!r})."
                )
            return self
        if (
            not self.image
            or self.image.startswith("-")
            or "\x00" in self.image
            or any(ch.isspace() for ch in self.image)
        ):
            raise ValueError(
                "config.harness.image must be a non-empty string without whitespace, NUL, "
                "or a leading '-' when mode='sandboxed'."
            )
        if not self.command:
            raise ValueError("config.harness.command must be a non-empty list of strings.")
        for item in self.command:
            if not item or "\x00" in item:
                raise ValueError(
                    "config.harness.command entries must be non-empty strings without NUL."
                )
        if not os.path.isabs(self.command[0]) or "=" in self.command[0]:
            raise ValueError(
                "config.harness.command[0] must be an absolute path without '=', "
                f"got {self.command[0]!r}."
            )
        if self.protocols is not None:
            self.protocols = _validate_protocols(self.protocols)
        if self.allowed_models is not None:
            self.allowed_models = _validate_allowed_models(self.allowed_models)
        if self.include_skills:
            raise ValueError(
                "config.harness.include_skills=true is not supported in v1 "
                "(planned for a future release)."
            )
        if self.verify_token_reserve is not None and (
            isinstance(self.verify_token_reserve, bool) or self.verify_token_reserve < 0
        ):
            raise ValueError(
                "config.harness.verify_token_reserve must be a non-negative integer or null."
            )
        if self.regression_test_cmd is not None and (
            not self.regression_test_cmd.strip() or "\x00" in self.regression_test_cmd
        ):
            raise ValueError(
                "config.harness.regression_test_cmd must be a non-empty string without NUL."
            )
        return self

    @model_serializer(mode="wrap")
    def serialize_harness(self, handler: Any) -> dict[str, Any]:
        if self.mode != "sandboxed":
            return {"mode": self.mode}
        return handler(self)


def is_sandboxed_config(cfg: Optional[Mapping[str, Any]]) -> bool:
    """Returns True iff ``cfg`` selects ``harness.mode == 'sandboxed'``."""
    if not isinstance(cfg, Mapping):
        return False
    harness = cfg.get("harness")
    if isinstance(harness, HarnessConfig):
        return harness.mode == "sandboxed"
    if isinstance(harness, Mapping):
        return harness.get("mode") == "sandboxed"
    return False


def merge_harness_override(
    base_harness: Any, non_none_override: Mapping[str, Any]
) -> dict[str, Any]:
    """Merges non-``None`` harness overrides onto a workflow's ``config.harness``.

    Switching from ``sandboxed`` to ``pipeline`` replaces the base mapping so
    sandboxed-only fields do not leak into the ``pipeline`` validation check.
    """
    if base_harness is None:
        base: dict[str, Any] = {}
    elif isinstance(base_harness, dict):
        base = base_harness
    else:
        raise ValueError("config.harness must be a JSON object.")
    if non_none_override.get("mode") == "pipeline" and base.get("mode") == "sandboxed":
        return dict(non_none_override)
    return {**base, **non_none_override}


def normalize_sandboxed_harness_config(raw: Any) -> dict[str, Any]:
    """Validates and normalizes a ``config.harness`` object for sandboxed mode."""
    if isinstance(raw, HarnessConfig):
        spec = raw
    elif isinstance(raw, Mapping):
        spec = HarnessConfig.model_validate(dict(raw))
    else:
        raise ValueError("config.harness must be a mapping when running sandboxed mode.")
    if spec.mode != "sandboxed":
        raise ValueError(f"config.harness.mode must be 'sandboxed', got {spec.mode!r}.")
    return {
        "mode": "sandboxed",
        "image": spec.image,
        "command": list(spec.command),
        "protocols": list(spec.protocols) if spec.protocols is not None else ["gemini"],
        "allowed_models": (
            list(spec.allowed_models) if spec.allowed_models is not None else None
        ),
        "include_skills": False,
        "verify": spec.verify,
        "verify_token_reserve": spec.verify_token_reserve,
        "regression_test_cmd": spec.regression_test_cmd,
    }


def build_harness_fingerprint_entry(
    harness_cfg: Mapping[str, Any],
    resolved_allowed: Sequence[str],
    *,
    image: str,
    gatekeeper_sha256: str,
) -> dict[str, Any]:
    """Builds the canonical ``harness`` dict passed to ``compute_harness_fingerprint``."""
    return {
        "mode": "sandboxed",
        "command": list(harness_cfg["command"]),
        "protocols": sorted(harness_cfg["protocols"]),
        "allowed_models": sorted(resolved_allowed),
        "include_skills": False,
        "verify": harness_cfg["verify"],
        "image": image,
        "gatekeeper_sha256": gatekeeper_sha256,
    }


def validate_sandboxed_stage_overrides(
    *,
    verify_mode: str,
    stage_model_overrides: Optional[Mapping[str, Any]],
    stage_sdk_overrides: Optional[Mapping[str, Any]],
    tail_stage_ids: Collection[str],
) -> None:
    """Rejects per-stage overrides outside the kept host tail in sandboxed mode."""
    for ov_label, ov_map in (
        ("stage_model_overrides", stage_model_overrides),
        ("stage_sdk_overrides", stage_sdk_overrides),
    ):
        if not ov_map:
            continue
        if verify_mode == "replay":
            raise ValueError(
                f"{ov_label} is not allowed in sandboxed harness mode when "
                f"verify='replay' (got {sorted(str(k) for k in ov_map)})."
            )
        bad_nodes = sorted(
            str(k) for k in ov_map if str(k).strip() not in tail_stage_ids
        )
        if bad_nodes:
            raise ValueError(
                f"{ov_label} in sandboxed harness mode may only target host tail "
                f"stages {sorted(tail_stage_ids)}; rejected: {bad_nodes}."
            )


def _collect_model_candidates(
    *,
    default_raw: str,
    fast_model: Optional[str],
    explicit_allowed: Optional[Sequence[str]],
) -> list[tuple[str, bool]]:
    """Returns deduplicated ``(normalized_model_id, is_explicit)`` candidates."""
    from core.config import normalize_model_id

    candidates: list[tuple[str, bool]] = []
    if explicit_allowed is not None:
        if (
            isinstance(explicit_allowed, (str, bytes))
            or not isinstance(explicit_allowed, Sequence)
            or not explicit_allowed
        ):
            raise ValueError(
                "config.harness.allowed_models must be a non-empty list or null."
            )
        seen_raw: set[str] = set()
        for entry in explicit_allowed:
            if not isinstance(entry, str) or not entry.strip() or "\x00" in entry:
                raise ValueError(
                    "config.harness.allowed_models entries must be non-empty strings."
                )
            norm = normalize_model_id(entry)
            if norm not in seen_raw:
                seen_raw.add(norm)
                candidates.append((norm, True))
        return candidates

    candidates.append((default_raw, True))
    fast_raw = str(fast_model or "").strip()
    if fast_raw:
        fast_norm = normalize_model_id(fast_raw)
        if fast_norm != default_raw:
            candidates.append((fast_norm, False))
    return candidates


def resolve_sandboxed_models(
    *,
    default_model: Optional[str],
    fast_model: Optional[str],
    model_override: Optional[str],
    explicit_allowed: Optional[Sequence[str]],
) -> tuple[str, str, list[tuple[str, str, str]]]:
    """Validates and resolves sandboxed v1 models without cloud credentials.

    Returns ``(default_raw, default_bare, entries)`` where each entry is
    ``(raw_model, route_kind, bare_model)``. Both the normalized provider
    (``route_kind``) and bare model name of ``default_model`` must match a
    resolved allowlist entry before any credentials or routes are constructed.
    """
    from core.antigravity_backend import classify_antigravity_model
    from core.config import DEFAULT_MODEL, resolve_model_id

    default_raw = resolve_model_id(
        None, str(default_model or DEFAULT_MODEL), model_override
    )
    default_route = classify_antigravity_model(default_raw, api_base=None)
    if default_route.kind not in ("vertex_gemini", "gemini_api"):
        raise ValueError(f"Unsupported default_model for sandboxed v1: {default_raw!r}.")
    if default_route.model_name in EXCLUDED_HARNESS_MODELS:
        raise ValueError(
            f"Model {default_route.model_name!r} is excluded from sandboxed mode."
        )
    if (
        _HARNESS_MODEL_RE.fullmatch(default_route.model_name) is None
        or ".." in default_route.model_name
    ):
        raise ValueError(
            f"Invalid bare model name {default_route.model_name!r} from {default_raw!r}."
        )

    candidates = _collect_model_candidates(
        default_raw=default_raw,
        fast_model=fast_model,
        explicit_allowed=explicit_allowed,
    )

    seen_proto_model: dict[tuple[str, str], str] = {}
    entries: list[tuple[str, str, str]] = []
    for raw_model, is_explicit in candidates:
        try:
            classified = classify_antigravity_model(raw_model, api_base=None)
        except ValueError:
            if not is_explicit:
                continue
            raise
        if classified.kind not in ("vertex_gemini", "gemini_api"):
            if not is_explicit:
                continue
            raise ValueError(f"Unsupported model for sandboxed v1: {raw_model!r}.")
        bare = classified.model_name
        if bare in EXCLUDED_HARNESS_MODELS:
            if is_explicit:
                raise ValueError(
                    f"Model {bare!r} is excluded and cannot be listed in harness.allowed_models."
                )
            continue
        if _HARNESS_MODEL_RE.fullmatch(bare) is None or ".." in bare:
            raise ValueError(f"Invalid bare model name {bare!r} from {raw_model!r}.")
        key = ("gemini", bare)
        if key in seen_proto_model:
            raise ValueError(
                f"Duplicate (protocol, bare_model) collision for {key}: "
                f"{seen_proto_model[key]!r} vs {raw_model!r}."
            )
        seen_proto_model[key] = raw_model
        entries.append((raw_model, classified.kind, bare))

    if not entries:
        raise ValueError("No allowed models resolved for sandboxed harness.")
    default_identity = (default_route.kind, default_route.model_name)
    if not any((kind, bare) == default_identity for _, kind, bare in entries):
        resolved_ids = [raw for raw, _, _ in entries]
        raise ValueError(
            f"default_model {default_raw!r} (provider={default_route.kind!r}, "
            f"bare={default_route.model_name!r}) is not in harness.allowed_models "
            f"({resolved_ids}); both provider and model name must match."
        )
    return default_raw, default_route.model_name, entries


def merge_config_dicts(base: dict, overlay: dict) -> dict:
    """Deeply merges overlay dictionary into base dictionary.

    Cleanly replaces sandbox configurations when switching sandbox mechanisms
    or resetting options to avoid inheriting incompatible base options.
    """
    merged = dict(base)
    for k, v in overlay.items():
        if k == "sandbox" and isinstance(v, dict):
            base_sb = merged.get("sandbox", {}) if isinstance(merged.get("sandbox"), dict) else {}
            base_type = base_sb.get("type")
            new_type = v.get("type", base_type)
            if new_type in ("static-only", "static"):
                merged["sandbox"] = {"type": new_type, "options": {}}
                sb_proj = v.get("options", {}).get("project") if isinstance(v.get("options"), dict) else None
                if sb_proj and not merged.get("project"):
                    merged["project"] = sb_proj
            elif new_type != base_type:
                merged["sandbox"] = dict(v)
                if "options" not in merged["sandbox"] or not isinstance(merged["sandbox"]["options"], dict):
                    merged["sandbox"]["options"] = {}
            else:
                merged["sandbox"] = dict(base_sb)
                for sb_k, sb_v in v.items():
                    if sb_k != "options":
                        merged["sandbox"][sb_k] = sb_v
                merged["sandbox"]["type"] = new_type
                merged["sandbox"]["options"] = merge_config_dicts(
                    base_sb.get("options", {}) if isinstance(base_sb.get("options"), dict) else {},
                    v.get("options", {}) if isinstance(v.get("options"), dict) else {},
                )
        elif k in merged and isinstance(merged[k], dict) and isinstance(v, dict):
            merged[k] = merge_config_dicts(merged[k], v)
        else:
            merged[k] = v
    return merged


def _load_raw_workflow_with_overlay(
    json_path: str,
    load_local: bool = True,
    *,
    env: Optional[Mapping[str, str]] = None,
    overlay_error_cls: type[Exception] = ValueError,
) -> tuple[dict, str]:
    """Loads workflow JSON and merges local overlay (e.g. workflow.local.json) if present."""
    if not os.path.exists(json_path):
        raise FileNotFoundError(f"Workflow layout JSON not found at: {json_path}")

    with open(json_path, 'r', encoding='utf-8') as f:
        raw_json = json.load(f)

    if not isinstance(raw_json, dict):
        raise ValueError(f"Workflow layout JSON at {json_path} must be a dictionary.")

    base_dir = os.path.dirname(os.path.abspath(json_path))
    base_name = os.path.basename(json_path)
    stem = base_name[:-5] if base_name.endswith(".json") else base_name
    local_candidates = [
        os.path.join(base_dir, f"{stem}.local.json"),
        os.path.join(base_dir, f".{stem}.local.json"),
    ]

    abs_json = os.path.abspath(json_path)
    base_cfg = raw_json.get("config") if isinstance(raw_json.get("config"), dict) else {}
    overlay_meta: dict[str, Any] = {
        "base_timeout_was_shipped_180": (
            os.path.basename(abs_json) == "workflow.json" and base_cfg.get("timeout") == 180
        ),
        "local_timeout_set": False,
        "local_reasoning_effort": None,
    }
    env_map = os.environ if env is None else env
    ignore_local = str(env_map.get("MANTIS_IGNORE_LOCAL_CONFIG", "") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if load_local and not ignore_local:
        for cand in local_candidates:
            if os.path.abspath(cand) == abs_json:
                continue
            if os.path.lexists(cand) and not os.path.exists(cand):
                raise overlay_error_cls(
                    f"Local configuration overlay '{cand}' is a broken symlink or "
                    "unreadable. Fix or remove the file, or set "
                    "MANTIS_IGNORE_LOCAL_CONFIG=1."
                )
            if os.path.exists(cand):
                try:
                    with open(cand, 'r', encoding='utf-8') as lf:
                        local_data = json.load(lf)
                except json.JSONDecodeError as je:
                    raise overlay_error_cls(
                        f"Malformed JSON in local configuration overlay '{cand}' "
                        f"(line {je.lineno}, column {je.colno}: {je.msg}). "
                        "Fix or remove the file, or set MANTIS_IGNORE_LOCAL_CONFIG=1."
                    ) from je
                except OSError as oe:
                    raise overlay_error_cls(
                        f"Could not read local configuration overlay '{cand}': {oe}"
                    ) from oe
                if not isinstance(local_data, dict):
                    raise overlay_error_cls(
                        f"Local configuration overlay '{cand}' must be a JSON object, "
                        f"got {type(local_data).__name__}."
                    )
                local_cfg = local_data.get("config") if isinstance(local_data.get("config"), dict) else {}
                if "timeout" in local_cfg or "timeout" in local_data:
                    overlay_meta["local_timeout_set"] = True
                if local_cfg.get("reasoning_effort") or local_data.get("reasoning_effort"):
                    overlay_meta["local_reasoning_effort"] = (
                        local_cfg.get("reasoning_effort") or local_data.get("reasoning_effort")
                    )
                if "config" in local_data and isinstance(local_data["config"], dict):
                    raw_json["config"] = merge_config_dicts(
                        raw_json.get("config", {}), local_data["config"]
                    )
                # Also check top-level config keys placed directly at root of overlay
                for top_k in (
                    "sandbox",
                    "default_model",
                    "fast_model",
                    "sdk",
                    "api_base",
                    "timeout",
                    "reasoning_effort",
                    "context_editing_trigger_tokens",
                    "compaction_token_threshold",
                    "db_path",
                    "seed_prompt",
                    "enable_fork",
                    "harness",
                ):
                    if top_k in local_data and (
                        "config" not in local_data
                        or top_k not in local_data.get("config", {})
                    ):
                        if top_k == "sandbox" and isinstance(local_data[top_k], dict):
                            raw_json.setdefault("config", {})["sandbox"] = merge_config_dicts(
                                {"sandbox": raw_json.get("config", {}).get("sandbox", {})},
                                {"sandbox": local_data["sandbox"]},
                            )["sandbox"]
                        elif isinstance(local_data[top_k], dict) and isinstance(raw_json.get("config", {}).get(top_k), dict):
                            raw_json.setdefault("config", {})[top_k] = merge_config_dicts(
                                raw_json.get("config", {}).get(top_k, {}), local_data[top_k]
                            )
                        else:
                            raw_json.setdefault("config", {})[top_k] = local_data[top_k]
                for k in ("name", "nodes", "edges"):
                    if k in local_data:
                        raw_json[k] = local_data[k]
                break

    raw_json["_overlay_meta"] = overlay_meta
    return raw_json, base_dir


def check_workflow_not_sandboxed(
    workflow_path: str,
    *,
    caller: str,
    load_local: bool = True,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Returns an error message if ``workflow_path`` selects sandboxed mode.

    Returns ``None`` if ``workflow_path`` does not exist or uses pipeline mode.
    Fails closed on broken symlinks and unreadable/malformed workflow files.
    """
    if not workflow_path:
        return None
    try:
        os.lstat(workflow_path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        return f"{caller}: failed to inspect workflow '{workflow_path}': {exc}"
    try:
        raw_json, _ = _load_raw_workflow_with_overlay(
            str(workflow_path), load_local=load_local, env=env
        )
    except (ValueError, OSError) as exc:
        return f"{caller}: failed to inspect workflow '{workflow_path}': {exc}"
    cfg = raw_json.get("config") if isinstance(raw_json, Mapping) else None
    if is_sandboxed_config(cfg):
        return (
            f"{caller} does not support sandboxed whole-harness mode "
            f"(config.harness.mode='sandboxed' in '{workflow_path}'). "
            "Use config.harness.mode='pipeline' or remove config.harness."
        )
    return None
