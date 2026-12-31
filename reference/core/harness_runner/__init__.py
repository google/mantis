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

"""Host-side orchestrator for whole-harness sandboxed execution (contract v1).

Coordinates the credentialed ``LlmForwarder``, the uncredentialed Rust/Verus
``mantis-gatekeeper`` subprocess, the hardened ``HarnessSandbox`` (gVisor in
v1), pre-``ARM`` crash-recovery ``pending`` markers, authoritative
``ledger.json`` import, quarantined ``/out`` extraction and bundle import, the
optional sliced ADK host tail (``replay+judge``), and independent proxy-less
PoC/patch replay.

Does **not** import ``main`` or ``google.antigravity``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence

# Exposed on the package facade and forwarded at call time so callers patching
# ``core.harness_runner.LlmForwarder`` or ``GvisorHarnessSandbox`` are honored.
from core.environments.harness import GvisorHarnessSandbox
from core.harness_runner.artifacts import find_pending_markers
from core.harness_runner.contract import (
    CACHE_DISCOUNT_SCALE,
    CONTRACT_VERSION,
    CONTROL_WAIT_TIMEOUT_SECS,
    EXIT_BUDGET_PAUSE,
    GATEKEEPER_CONFIG_VERSION,
    LEDGER_VERSION,
    MAX_ATTEMPT_LIMIT,
    MAX_AUDIT_BYTES,
    MAX_AUDIT_RECORDS,
    MAX_CALL_LIMIT,
    MAX_GATEKEEPER_CONFIG_BYTES,
    MAX_LEDGER_BYTES,
    MAX_NON_STRIKE_CAP,
    MAX_ROUTES,
    MAX_TIMEOUT_MS,
    MAX_TOKEN_LIMIT,
    MIN_OUTPUT_TOKENS,
    STOP_WAIT_TIMEOUT_SECS,
    SandboxedRunResult,
    TRIPWIRE_MAX_REJECTS,
    TailReviewerFallbackError,
    VERIFY_CALL_RESERVE_CAP,
    VERIFY_TOKEN_RESERVE_CAP,
    VERIFY_WALL_RESERVE_CAP_SECS,
    build_finding_schema,
    build_guest_env,
    build_task_payload,
    cache_discount_to_ppm,
    compute_guest_limits,
    is_live_probe_env_enabled,
)
from core.harness_runner.ledger import emit_usage_spans, parse_ledger_file
from core.harness_runner.routes import (
    # Retained on the facade for existing callers (e.g. test_matrix_harness).
    _resolve_reasoning_effort,  # noqa: F401
    build_routes,
    check_sandboxed_llm_preflight,
    validate_sandboxed_guest_routes,
)
from core.harness_runner.preflight import (
    check_sandboxed_sandbox_preflight_async as _check_sandboxed_sandbox_preflight_async,
)
from core.harness_runner.runner import (
    run_sandboxed_harness as _run_sandboxed_harness,
)
from core.llm_forwarder import LlmForwarder

__all__ = [
    "CACHE_DISCOUNT_SCALE",
    "CONTRACT_VERSION",
    "CONTROL_WAIT_TIMEOUT_SECS",
    "EXIT_BUDGET_PAUSE",
    "GATEKEEPER_CONFIG_VERSION",
    "GvisorHarnessSandbox",
    "LEDGER_VERSION",
    "LlmForwarder",
    "MAX_ATTEMPT_LIMIT",
    "MAX_AUDIT_BYTES",
    "MAX_AUDIT_RECORDS",
    "MAX_CALL_LIMIT",
    "MAX_GATEKEEPER_CONFIG_BYTES",
    "MAX_LEDGER_BYTES",
    "MAX_NON_STRIKE_CAP",
    "MAX_ROUTES",
    "MAX_TIMEOUT_MS",
    "MAX_TOKEN_LIMIT",
    "MIN_OUTPUT_TOKENS",
    "STOP_WAIT_TIMEOUT_SECS",
    "SandboxedRunResult",
    "TRIPWIRE_MAX_REJECTS",
    "TailReviewerFallbackError",
    "VERIFY_CALL_RESERVE_CAP",
    "VERIFY_TOKEN_RESERVE_CAP",
    "VERIFY_WALL_RESERVE_CAP_SECS",
    "build_finding_schema",
    "build_guest_env",
    "build_routes",
    "build_task_payload",
    "cache_discount_to_ppm",
    "check_sandboxed_llm_preflight",
    "check_sandboxed_sandbox_preflight_async",
    "compute_guest_limits",
    "emit_usage_spans",
    "find_pending_markers",
    "is_live_probe_env_enabled",
    "parse_ledger_file",
    "run_sandboxed_harness",
    "validate_sandboxed_guest_routes",
]


async def check_sandboxed_sandbox_preflight_async(
    config: Mapping[str, Any],
) -> tuple[bool, str]:
    """Runs hardened ``GvisorHarnessSandbox.preflight()`` using resolved ``config``."""
    return await _check_sandboxed_sandbox_preflight_async(
        config, sandbox_cls=GvisorHarnessSandbox
    )


async def run_sandboxed_harness(
    *,
    target_path: Path,
    db_path: str,
    run_id: str,
    scan_mode: str,
    config: Mapping[str, Any],
    budget_controller: Any,
    spend_report_path: str = "",
    is_resume: bool = False,
    extra_exclude: Sequence[str] = (),
    run_tail: Optional[Callable[[Any, float], Awaitable[int]]] = None,
    harness_nodes: Sequence[Mapping[str, Any]] = (),
    sandbox_factory: Optional[Callable[..., Any]] = None,
    on_pending_ready: Optional[Callable[[str, Path], None]] = None,
) -> SandboxedRunResult:
    """Executes one whole-harness sandboxed run with 5-tier exit precedence."""
    return await _run_sandboxed_harness(
        target_path=target_path,
        db_path=db_path,
        run_id=run_id,
        scan_mode=scan_mode,
        config=config,
        budget_controller=budget_controller,
        spend_report_path=spend_report_path,
        is_resume=is_resume,
        extra_exclude=extra_exclude,
        run_tail=run_tail,
        harness_nodes=harness_nodes,
        sandbox_factory=sandbox_factory or GvisorHarnessSandbox,
        on_pending_ready=on_pending_ready,
        forwarder_factory=LlmForwarder,
        stop_wait_timeout=STOP_WAIT_TIMEOUT_SECS,
    )
