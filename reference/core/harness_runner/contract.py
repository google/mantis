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

"""Contract v1 constants, shared run state, budget-limit math, and guest payloads.

Leaf module of ``core.harness_runner``: does not import sibling submodules,
``main``, or ``google.antigravity``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation, ROUND_CEILING
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Optional, Sequence

from core.environments.gvisor_launch import MAX_CONTAINER_LIFETIME_SECONDS
from core.environments.harness import DEFAULT_GUEST_PORT, HarnessExit
from core.harness_bundle import ALLOWED_FINDING_FIELDS, EVIDENCE_ORIGIN_GUEST_POC
from core.harness_config import (
    DISALLOWED_SANDBOXED_SCAN_MODES,
    SUPPORTED_HARNESS_VERIFY,
)
from core.llm_gateway import strip_terminal_control

# Public contract constants.
VERIFY_CALL_RESERVE_CAP: int = 32
VERIFY_TOKEN_RESERVE_CAP: int = 500_000
VERIFY_WALL_RESERVE_CAP_SECS: float = 600.0
MIN_OUTPUT_TOKENS: int = 256
EXIT_BUDGET_PAUSE: int = 2  # matches evals/matrix.py and main.py

# Shared gatekeeper / harness constants.
CONTRACT_VERSION: int = 1
GATEKEEPER_CONFIG_VERSION: int = 1
LEDGER_VERSION: int = 1
MAX_CALL_LIMIT: int = 1_000_000
MAX_ATTEMPT_LIMIT: int = 1_000_064
MAX_TOKEN_LIMIT: int = 1_000_000_000_000
MAX_TIMEOUT_MS: int = 21_600_000
MAX_ROUTES: int = 64
TRIPWIRE_MAX_REJECTS: int = 5
MAX_AUDIT_RECORDS: int = 10_000
MAX_AUDIT_BYTES: int = 16_777_216
MAX_GATEKEEPER_CONFIG_BYTES: int = 262_144
MAX_LEDGER_BYTES: int = 4 * 1024 * 1024
MAX_NON_STRIKE_CAP: int = 10_000_000
STOP_WAIT_TIMEOUT_SECS: float = 10.0
CONTROL_WAIT_TIMEOUT_SECS: float = 10.0
CACHE_DISCOUNT_SCALE: int = 1_000_000

MAX_UDS_PATH_BYTES: int = 108  # Linux sockaddr_un.sun_path (strictly < 108)
U64_MAX: int = (1 << 64) - 1
U32_MAX: int = (1 << 32) - 1
_DUMMY_PROXY_KEY: str = "mantis-proxy-unused"

SUPPORTED_VERIFY: tuple[str, ...] = SUPPORTED_HARNESS_VERIFY
DISALLOWED_SCAN_MODES: frozenset[str] = DISALLOWED_SANDBOXED_SCAN_MODES
ALLOWED_REASONING_EFFORTS: frozenset[str] = frozenset(
    {"minimal", "low", "medium", "high", "xhigh", "max"}
)
VALID_PAUSE_TRIGGERS: frozenset[str] = frozenset(
    {"token_budget", "llm_calls_limit", "attempt_limit", "wall_clock"}
)
RUN_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ATTEMPT_ID_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{16}$")

DEFAULT_GEMINI_SAFETY_SETTINGS: tuple[dict[str, str], ...] = (
    {"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "threshold": "BLOCK_NONE"},
    {"category": "HARM_CATEGORY_HATE_SPEECH", "threshold": "BLOCK_NONE"},
    {"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"},
    {"category": "HARM_CATEGORY_SEXUALLY_EXPLICIT", "threshold": "BLOCK_NONE"},
)


@dataclass(frozen=True)
class SandboxedRunResult:
    exit_code: int  # 0, 1, 2, or 4 (EXIT_AUTH)
    attempt_id: str
    attempt_dir: Optional[Path]
    harness_dir_rel: str  # "harness/<run_id>-<attempt_id>" or ""
    harness_fingerprint: str  # recomputed with pinned image_id + gatekeeper_sha256
    pause_trigger: str
    tripwire_killed: bool
    ledger_incomplete: bool
    tool_calls: int  # guest + verify
    pending_ready_to_clear: bool
    pending_path: Optional[Path]
    evidence_origin: str = "guest_authored_poc"


class TailReviewerFallbackError(RuntimeError):
    """Raised when the sliced host tail leaves findings unreviewed after fallback."""

    def __init__(
        self, message: str, *, metadata: Optional[Mapping[str, Any]] = None
    ) -> None:
        super().__init__(message)
        self.metadata: dict[str, Any] = dict(metadata or {})


class EarlyExit(Exception):
    """Internal control-flow exit for pre-ARM wall-clock exhaustion."""


@dataclass(frozen=True)
class AttemptPaths:
    """Validated host-side artifact paths for a single sandboxed attempt."""

    base_dir: Path
    harness_root: Path
    attempt_dir: Path
    pending: Path
    ledger: Path
    audit: Path
    error_log: Path
    guest_log: Path
    bundle_report: Path
    guest_out: Path

    @classmethod
    def from_dirs(
        cls, base_dir: Path, harness_root: Path, attempt_dir: Path
    ) -> "AttemptPaths":
        return cls(
            base_dir=base_dir,
            harness_root=harness_root,
            attempt_dir=attempt_dir,
            pending=attempt_dir / "pending",
            ledger=attempt_dir / "ledger.json",
            audit=attempt_dir / "proxy_audit.jsonl",
            error_log=attempt_dir / "forwarder_errors.log",
            guest_log=attempt_dir / "guest.log",
            bundle_report=attempt_dir / "bundle_import.json",
            guest_out=attempt_dir / "guest_out",
        )


def log_err(msg: str) -> None:
    print(f"[HARNESS] {strip_terminal_control(str(msg))}", file=sys.stderr)


@dataclass
class RunState:
    """Mutable per-attempt resources, flags, and counters.

    Mutated in place across phases so the outer ``finally`` block always sees
    every transition completed before an exception or ``CancelledError``.
    """

    harness_fingerprint: str
    temp_dir: Optional[Path] = None
    attempt_dir_created: bool = False
    sandbox: Any = None
    bridge: Any = None
    forwarder: Any = None
    gk: Any = None

    pending_written: bool = False
    import_started: bool = False
    clean_debit_complete: bool = False
    spend_recorded: bool = False
    tripwire_killed: bool = False
    ledger_incomplete: bool = False
    abort_non_strike: bool = False
    unexpected_bridge_loss: bool = False
    gk_unexpected_exit: bool = False
    quiesce_failed: bool = False
    quarantine_failed: bool = False
    arm_failed: bool = False
    auth_failed: bool = False
    import_budget_exceeded: bool = False
    tail_failed: bool = False
    replay_failed: bool = False
    cleanup_failed: bool = False
    sandbox_closed: bool = False
    sandbox_close_attempted: bool = False

    pause_trigger: str = ""
    host_pause_trigger: str = ""
    guest_calls: int = 0
    guest_attempts: int = 0
    guest_tool_calls: int = 0
    verify_tokens: int = 0
    verify_llm_calls: int = 0
    verify_attempts: int = 0
    verify_tool_calls: int = 0
    verify_observed: bool = False
    tail_spend_meta: dict[str, Any] = field(default_factory=dict)
    guest_exit: Optional[HarnessExit] = None
    exit_code: int = 1
    pending_ready_to_clear: bool = False

    async def close_sandbox(self, *, retry: bool = False) -> None:
        if self.sandbox is None or self.sandbox_closed:
            return
        if self.sandbox_close_attempted and not retry:
            return
        self.sandbox_close_attempted = True
        try:
            await self.sandbox.kill_and_close()
        except Exception as exc:
            self.cleanup_failed = True
            log_err(f"Sandbox cleanup failed: {exc}")
        else:
            self.sandbox_closed = True

    def is_abnormal(self) -> bool:
        return (
            self.ledger_incomplete
            or self.abort_non_strike
            or self.unexpected_bridge_loss
            or self.gk_unexpected_exit
            or self.quiesce_failed
            or self.arm_failed
            or self.cleanup_failed
        )

    def to_result(
        self, *, attempt_id: str, harness_dir_rel: str, paths: AttemptPaths
    ) -> SandboxedRunResult:
        return SandboxedRunResult(
            exit_code=self.exit_code,
            attempt_id=attempt_id,
            attempt_dir=paths.attempt_dir if self.attempt_dir_created else None,
            harness_dir_rel=harness_dir_rel if self.attempt_dir_created else "",
            harness_fingerprint=self.harness_fingerprint,
            pause_trigger=self.pause_trigger,
            tripwire_killed=self.tripwire_killed,
            ledger_incomplete=self.ledger_incomplete,
            tool_calls=self.guest_tool_calls + self.verify_tool_calls,
            pending_ready_to_clear=self.pending_ready_to_clear,
            pending_path=paths.pending if self.pending_written else None,
            evidence_origin=EVIDENCE_ORIGIN_GUEST_POC,
        )


def is_nonneg_int(val: Any, *, upper: int = U64_MAX) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= upper


def observe_int(ctrl: Any, key: str, value: int) -> None:
    observe = getattr(ctrl, "observe", None)
    if callable(observe):
        observe(key, int(value))


def mark_ctrl_ledger_incomplete(ctrl: Any) -> None:
    obs = getattr(ctrl, "observations", None)
    if not (isinstance(obs, Mapping) and obs.get("ledger_incomplete")):
        observe_int(ctrl, "ledger_incomplete", 1)


def is_live_probe_env_enabled() -> bool:
    """Returns True when ``MANTIS_PROBE_LLM`` requests a paid live LLM probe."""
    return str(os.environ.get("MANTIS_PROBE_LLM", "") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def cache_discount_to_ppm(discount: Any) -> int:
    """Converts ``cache_discount`` in ``[0, 1]`` to integer PPM (ROUND_CEILING)."""
    if isinstance(discount, bool) or not isinstance(discount, (int, float, Decimal)):
        raise ValueError(f"cache_discount must be a number in [0, 1], got {discount!r}.")
    if isinstance(discount, float) and not math.isfinite(discount):
        raise ValueError(f"cache_discount must be finite, got {discount!r}.")
    try:
        dec = Decimal(str(discount))
    except InvalidOperation as exc:
        raise ValueError(f"invalid cache_discount {discount!r}.") from exc
    if not dec.is_finite() or dec < 0 or dec > 1:
        raise ValueError(f"cache_discount must be in [0, 1], got {discount!r}.")
    ppm = int(
        (dec * Decimal(CACHE_DISCOUNT_SCALE)).to_integral_value(
            rounding=ROUND_CEILING
        )
    )
    if not (0 <= ppm <= CACHE_DISCOUNT_SCALE):
        raise ValueError(f"cache_discount_ppm out of range: {ppm}.")
    return ppm


def _validate_limit_inputs(
    *,
    max_tokens: int,
    max_llm_calls: int,
    max_wall_clock_seconds: float,
    accumulated_tokens: int,
    verify: str,
    verify_token_reserve: Optional[int],
) -> int:
    """Validates ``compute_guest_limits`` inputs and returns effective token reserve."""
    if verify not in SUPPORTED_VERIFY:
        raise ValueError(
            f"Unsupported harness.verify {verify!r}; expected one of {SUPPORTED_VERIFY}."
        )
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens <= 0:
        raise ValueError(f"max_tokens must be a positive finite integer, got {max_tokens!r}.")
    if (
        isinstance(max_llm_calls, bool)
        or not isinstance(max_llm_calls, int)
        or max_llm_calls <= 0
    ):
        raise ValueError(
            f"max_llm_calls must be a positive finite integer, got {max_llm_calls!r}."
        )
    if (
        isinstance(max_wall_clock_seconds, bool)
        or not isinstance(max_wall_clock_seconds, (int, float))
        or not math.isfinite(float(max_wall_clock_seconds))
        or float(max_wall_clock_seconds) <= 0.0
    ):
        raise ValueError(
            "max_wall_clock_seconds must be a positive finite number, "
            f"got {max_wall_clock_seconds!r}."
        )
    if (
        isinstance(accumulated_tokens, bool)
        or not isinstance(accumulated_tokens, int)
        or accumulated_tokens < 0
    ):
        raise ValueError(
            f"accumulated_tokens must be a non-negative integer, got {accumulated_tokens!r}."
        )

    if verify_token_reserve is None:
        return (
            min(VERIFY_TOKEN_RESERVE_CAP, max_tokens // 10)
            if verify == "replay+judge"
            else 0
        )
    if isinstance(verify_token_reserve, bool) or not isinstance(
        verify_token_reserve, int
    ):
        raise ValueError(
            f"verify_token_reserve must be an integer or None, got {verify_token_reserve!r}."
        )
    if not (0 <= verify_token_reserve < max_tokens):
        raise ValueError(
            f"verify_token_reserve ({verify_token_reserve}) must satisfy "
            f"0 <= verify_token_reserve < max_tokens ({max_tokens})."
        )
    return verify_token_reserve


def compute_guest_limits(
    *,
    max_tokens: int,
    max_llm_calls: int,
    max_wall_clock_seconds: float,
    accumulated_tokens: int,
    verify: str,
    verify_token_reserve: Optional[int],
) -> dict[str, Any]:
    """Computes guest and verification budget limits for a sandboxed run.

    Returns ``{max_attempts, verify_token_reserve, verify_call_reserve,
    verify_wall_reserve, guest_token_limit, guest_call_limit,
    guest_attempt_limit, guest_wall_seconds, non_strike_cap}``.
    """
    eff_token_reserve = _validate_limit_inputs(
        max_tokens=max_tokens,
        max_llm_calls=max_llm_calls,
        max_wall_clock_seconds=max_wall_clock_seconds,
        accumulated_tokens=accumulated_tokens,
        verify=verify,
        verify_token_reserve=verify_token_reserve,
    )

    max_attempts = max_llm_calls + min(max_llm_calls, 64)
    verify_call_reserve = (
        min(VERIFY_CALL_RESERVE_CAP, max_llm_calls // 4)
        if verify == "replay+judge"
        else 0
    )
    wall = float(max_wall_clock_seconds)
    verify_wall_reserve = min(VERIFY_WALL_RESERVE_CAP_SECS, 0.2 * wall)
    guest_wall_seconds = wall - verify_wall_reserve
    if not (0.0 < guest_wall_seconds < float(MAX_CONTAINER_LIFETIME_SECONDS)):
        raise ValueError(
            f"guest_wall_seconds ({guest_wall_seconds:.1f}s) must satisfy "
            f"0 < guest_wall_seconds < {MAX_CONTAINER_LIFETIME_SECONDS}s "
            "(configure max_wall_clock_seconds < 22200s)."
        )

    guest_token_limit = max(0, max_tokens - accumulated_tokens - eff_token_reserve)
    if guest_token_limit > MAX_TOKEN_LIMIT:
        raise ValueError(
            f"guest_token_limit ({guest_token_limit}) exceeds MAX_TOKEN_LIMIT ({MAX_TOKEN_LIMIT})."
        )
    guest_call_limit = max_llm_calls - verify_call_reserve
    if not (1 <= guest_call_limit <= MAX_CALL_LIMIT):
        raise ValueError(
            f"guest_call_limit ({guest_call_limit}) must be in 1..{MAX_CALL_LIMIT}."
        )
    guest_attempt_limit = max_attempts - verify_call_reserve
    if not (guest_call_limit <= guest_attempt_limit <= MAX_ATTEMPT_LIMIT):
        raise ValueError(
            f"guest_attempt_limit ({guest_attempt_limit}) must be in "
            f"{guest_call_limit}..{MAX_ATTEMPT_LIMIT}."
        )
    non_strike_cap = max(1_000, 4 * max_llm_calls)
    if non_strike_cap > MAX_NON_STRIKE_CAP:
        raise ValueError(
            f"non_strike_cap ({non_strike_cap}) exceeds {MAX_NON_STRIKE_CAP}."
        )

    return {
        "max_attempts": max_attempts,
        "verify_token_reserve": eff_token_reserve,
        "verify_call_reserve": verify_call_reserve,
        "verify_wall_reserve": verify_wall_reserve,
        "guest_token_limit": guest_token_limit,
        "guest_call_limit": guest_call_limit,
        "guest_attempt_limit": guest_attempt_limit,
        "guest_wall_seconds": guest_wall_seconds,
        "non_strike_cap": non_strike_cap,
    }


def build_finding_schema() -> dict[str, Any]:
    """Returns the draft 2020-12 JSON Schema staged at ``/in/schema.json``."""
    props: dict[str, Any] = {
        "title": {
            "type": "string",
            "minLength": 1,
            "description": "Concise vulnerability title.",
        },
        "severity": {
            "type": "string",
            "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            "description": "Severity tier.",
        },
        "filepath": {
            "type": "string",
            "description": "Target-relative source file path (under /target).",
        },
        "line_numbers": {
            "type": "array",
            "items": {"type": "integer", "minimum": 1},
            "description": "1-indexed line numbers of the vulnerable code.",
        },
        "code_paths": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Cited file:line or file:line:symbol locations.",
        },
        "cwe": {
            "type": "string",
            "description": "CWE identifier (e.g. CWE-89).",
        },
        "description": {
            "type": "string",
            "description": "Detailed explanation of root cause, source, and sink.",
        },
        "remediation": {
            "type": "string",
            "description": "Concrete code-level fix recommendation.",
        },
        "run_command": {
            "type": "string",
            "description": "Optional PoC command replayed with cwd=/target.",
        },
        "sink_symbol": {
            "type": "string",
            "description": "Optional vulnerable sink symbol name for replay.",
        },
    }
    # Keep schema aligned with core.harness_bundle.ALLOWED_FINDING_FIELDS.
    if not set(ALLOWED_FINDING_FIELDS).issubset(props.keys()):
        raise RuntimeError(
            "Finding schema properties are out of sync with ALLOWED_FINDING_FIELDS."
        )
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "MantisGuestFindingV1",
        "description": (
            "Advisory schema for /out/findings/<id>.json "
            "(<id> matches ^[A-Za-z0-9_-]{1,64}$). "
            "Extra fields are stripped by the host importer."
        ),
        "type": "object",
        "required": ["title"],
        "properties": props,
        "additionalProperties": False,
    }


def build_guest_env(
    protocols: Sequence[str],
    guest_port: int = DEFAULT_GUEST_PORT,
) -> dict[str, str]:
    """Builds the ``run_harness`` exec-only env (never placed in image or replay)."""
    proxy_url = f"http://127.0.0.1:{int(guest_port)}"
    env: dict[str, str] = {
        "MANTIS_PROXY_URL": proxy_url,
        "MANTIS_TASK_FILE": "/in/task.json",
        "MANTIS_OUT_DIR": "/out",
    }
    enabled = set(protocols)
    if "gemini" in enabled:
        env["GOOGLE_GEMINI_BASE_URL"] = proxy_url
        env["GEMINI_API_KEY"] = _DUMMY_PROXY_KEY
    return env


def build_task_payload(
    *,
    guest_port: int,
    protocols: Sequence[str],
    default_bare_model: str,
    bare_allowed_models: Sequence[str],
    scan_mode: str,
    deadline_seconds: float,
    reasoning_effort: Optional[str],
    compaction_token_threshold: int,
    prior_findings: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Builds the exact ``/in/task.json`` payload (contract version 1)."""
    return {
        "contract_version": CONTRACT_VERSION,
        "target_dir": "/target",
        "out_dir": "/out",
        "proxy_url": f"http://127.0.0.1:{int(guest_port)}",
        "protocols": list(protocols),
        "default_model": default_bare_model,
        "allowed_models": list(bare_allowed_models),
        "scan_mode": scan_mode,
        "deadline_seconds": max(1, int(deadline_seconds)),
        "reasoning_effort": reasoning_effort,
        "compaction_token_threshold": int(compaction_token_threshold),
        "prior_findings": [dict(x) for x in prior_findings],
        "has_skills": False,
        "has_structural_index": False,
        "has_git_log": False,
    }
