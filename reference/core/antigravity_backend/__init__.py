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
selects ``sdk="antigravity"``. Pure helpers in this package (model routing,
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

from .agent import build_antigravity_agent
from .budget import (
    ANTIGRAVITY_COMPACTION_RATIO,
    DEFAULT_ANTIGRAVITY_COMPACTION_THRESHOLD,
    AntigravityBudgetLimits,
    AntigravityQuotaExhaustedError,
    compute_antigravity_budget_limits,
    raise_for_stop_reason,
    resolve_antigravity_compaction_threshold,
)
from .routing import (
    SUPPORTED_SDKS,
    AntigravityModelRoute,
    classify_antigravity_model,
    is_loopback_url,
    map_thinking_level,
    warn_if_local_openai_unauthenticated,
)
from .sdk_config import (
    ANTIGRAVITY_INSTALL_CMD,
    AntigravityUnavailableError,
    build_antigravity_sdk_config,
    is_antigravity_installed,
    require_antigravity_sdk,
)
from .storage import isolated_turn_dirs
from .tools import wrap_mantis_tool, wrap_mantis_tools
from .turn import (
    FINISH_TOOL_NAME,
    META_CANDIDATES_EXCLUDE_THOUGHTS,
    META_LLM_CALLS,
    extract_and_validate_structured_output,
)

# Internal helpers retained on the package facade for in-repo callers and tests.
from .routing import (  # noqa: F401
    _resolve_service_tier_name,
    _resolve_vertex_express_api_key,
)
from .storage import _is_within  # noqa: F401

__all__ = [
    "ANTIGRAVITY_COMPACTION_RATIO",
    "ANTIGRAVITY_INSTALL_CMD",
    "AntigravityBudgetLimits",
    "AntigravityModelRoute",
    "AntigravityQuotaExhaustedError",
    "AntigravityUnavailableError",
    "DEFAULT_ANTIGRAVITY_COMPACTION_THRESHOLD",
    "FINISH_TOOL_NAME",
    "META_CANDIDATES_EXCLUDE_THOUGHTS",
    "META_LLM_CALLS",
    "SUPPORTED_SDKS",
    "build_antigravity_agent",
    "build_antigravity_sdk_config",
    "classify_antigravity_model",
    "compute_antigravity_budget_limits",
    "extract_and_validate_structured_output",
    "is_antigravity_installed",
    "is_loopback_url",
    "isolated_turn_dirs",
    "map_thinking_level",
    "raise_for_stop_reason",
    "require_antigravity_sdk",
    "resolve_antigravity_compaction_threshold",
    "warn_if_local_openai_unauthenticated",
    "wrap_mantis_tool",
    "wrap_mantis_tools",
]
