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

"""Sandboxed-harness cell artifacts, recovery, and fairness reporting for ``evals.matrix``."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import fnmatch
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.environments.gvisor_launch import MAX_CONTAINER_LIFETIME_SECONDS

__all__ = [
    "BUNDLE_IMPORT_NAME",
    "EVIDENCE_ORIGIN_GUEST_POC",
    "HARNESS_DIR_NAME",
    "PENDING_MARKER_NAME",
    "TERMINAL_UNGRADED_REASONS",
    "has_pending_harness_attempt",
]

HARNESS_DIR_NAME = "harness"
PENDING_MARKER_NAME = "pending"
BUNDLE_IMPORT_NAME = "bundle_import.json"
EVIDENCE_ORIGIN_GUEST_POC = "guest_authored_poc"
_MAX_BUNDLE_IMPORT_BYTES = 16 * 1024 * 1024

TERMINAL_UNGRADED_REASONS: frozenset[str] = frozenset({"tripwire_killed", "ledger_incomplete"})
_HARNESS_DIR_RE = re.compile(r"^harness/[A-Za-z0-9][A-Za-z0-9._-]{0,127}-[0-9a-f]{16}$")
_RETAINED_SPEND_OTHER_KEYS: frozenset[str] = frozenset({
    "observed_tokens",
    "estimated_debit_tokens",
    "unmetered_disconnects",
    "ledger_incomplete",
    "guest_tokens",
    "guest_llm_calls",
    "guest_attempts",
    "guest_tool_calls",
    "guest_refusals",
    "guest_dropped_audit_records",
    "verify_tokens",
    "verify_llm_calls",
    "verify_attempts",
    "verify_tool_calls",
})

_OUTCOME_WARNING_SPECS: Tuple[Tuple[str, str, str], ...] = (
    (
        "tripwire_killed",
        "Terminal tripwire_killed cells present (",
        "): proxy policy tripwire fired; /out was skipped and cells are never retried.",
    ),
    (
        "ledger_incomplete",
        "Terminal ledger_incomplete cells present (",
        "): unacknowledged or incomplete spend ledger; inspect preserved harness/ "
        "artifacts and reconcile spend before starting a fresh run.",
    ),
    (
        "unmetered_disconnects",
        "unmetered_disconnects recorded (",
        "): incomplete upstream streams were debited using estimated reservations "
        "at weight 1.0.",
    ),
)


def _nonneg_int(val: Any) -> Optional[int]:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val) and val >= 0:
        return int(val)
    return None


def _finite_float(val: Any, *, nonneg: bool = False) -> Optional[float]:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(val):
        f = float(val)
        return None if (nonneg and f < 0) else f
    return None


def _read_json_dict_strict(path: Path) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Reads an optional JSON object without following symlinks.

    Returns ``(None, True)`` only when ``path`` does not exist
    (``FileNotFoundError``), ``(data, True)`` for a valid regular-file JSON
    object, and ``(None, False)`` for symlinks (including dangling),
    non-regular files, read errors, or malformed/non-object JSON.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError:
        return None, True
    except OSError:
        return None, False
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, False
        with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None, False
    finally:
        os.close(fd)
    if not isinstance(data, dict):
        return None, False
    return data, True


def _spend_other_int(spend: Any, key: str) -> int:
    if not isinstance(spend, Mapping):
        return 0
    raw_other = spend.get("other")
    if not isinstance(raw_other, Mapping):
        return 0
    return _nonneg_int(raw_other.get(key)) or 0


def _extract_spend_harness_fields(data: Mapping[str, Any]) -> Tuple[Dict[str, int], Optional[str]]:
    """Extracts retained ``spend.other`` counters and a validated ``harness_dir``."""
    raw_other = data.get("other")
    other: Dict[str, int] = {}
    if isinstance(raw_other, Mapping):
        for key in sorted(_RETAINED_SPEND_OTHER_KEYS):
            if key in raw_other:
                parsed_other = _nonneg_int(raw_other[key])
                if parsed_other is not None:
                    other[key] = parsed_other

    raw_harness_dir = data.get("harness_dir")
    harness_dir = (
        raw_harness_dir
        if isinstance(raw_harness_dir, str)
        and _HARNESS_DIR_RE.fullmatch(raw_harness_dir) is not None
        else None
    )
    return other, harness_dir


def _spend_terminal_reason(spend: Any) -> Optional[str]:
    """Returns a terminal ungraded reason recorded in a parsed ``spend`` dict."""
    if not isinstance(spend, Mapping):
        return None
    pause_trigger = str(spend.get("pause_trigger") or "")
    if pause_trigger == "tripwire_killed":
        return "tripwire_killed"
    if pause_trigger == "ledger_incomplete" or _spend_other_int(spend, "ledger_incomplete") > 0:
        return "ledger_incomplete"
    return None


def _recover_terminal_reason_from_dir(
    run_dir: Path,
    *,
    has_pending: bool,
    attempts_name: str,
    parse_spend_summary: Callable[[Any], Optional[Dict[str, Any]]],
) -> Optional[str]:
    """Recovers a durable terminal reason for ``run_dir`` (or ``None``).

    Inspects ``has_pending``, durable ``spend.json``, and terminal
    ``attempts.json`` so a parent crash between child exit and metadata writes
    cannot retry or drop a terminal cell. Missing files are ignored; existing
    unreadable, symlinked, non-regular, or corrupt ``spend.json`` /
    ``attempts.json`` fail closed as ``ledger_incomplete``. ``tripwire_killed``
    takes priority over ``ledger_incomplete``.
    """
    reasons: set[str] = set()
    if has_pending:
        reasons.add("ledger_incomplete")

    spend_data, spend_ok = _read_json_dict_strict(run_dir / "spend.json")
    if not spend_ok:
        reasons.add("ledger_incomplete")
    spend_reason = _spend_terminal_reason(
        parse_spend_summary(spend_data) if spend_ok and spend_data is not None else None
    )
    if spend_reason is not None:
        reasons.add(spend_reason)

    attempts_data, attempts_ok = _read_json_dict_strict(run_dir / attempts_name)
    if not attempts_ok:
        reasons.add("ledger_incomplete")
    if isinstance(attempts_data, dict) and attempts_data.get("terminal") is True:
        last_reason = attempts_data.get("last_reason")
        if isinstance(last_reason, str) and last_reason in TERMINAL_UNGRADED_REASONS:
            reasons.add(last_reason)
        else:
            reasons.add("ledger_incomplete")

    if "tripwire_killed" in reasons:
        return "tripwire_killed"
    if "ledger_incomplete" in reasons:
        return "ledger_incomplete"
    return None


def _apply_loaded_terminal_override(
    rec: Dict[str, Any],
    spend_map: Optional[Mapping[str, Any]],
    terminal_reason: Optional[str],
) -> None:
    """Reconciles a loaded cell record with any durable terminal outcome."""
    rec_spend_reason = _spend_terminal_reason(spend_map)
    if rec_spend_reason == "tripwire_killed" or (
        terminal_reason is None and rec_spend_reason is not None
    ):
        terminal_reason = rec_spend_reason
    rec_reason = rec.get("reason")
    if terminal_reason is None:
        return
    if not rec["graded"] and rec_reason == "tripwire_killed":
        terminal_reason = "tripwire_killed"
    if (
        rec["graded"]
        or not isinstance(rec_reason, str)
        or rec_reason != terminal_reason
        or rec.get("exhausted") is not True
    ):
        rec["graded"] = False
        rec["cap_hit"] = False
        rec["status"] = "ungraded"
        rec["reason"] = terminal_reason
        rec["exhausted"] = True
        rec["zero_findings_complete"] = False


def has_pending_harness_attempt(run_dir: Path) -> bool:
    """True if ``<run_dir>/harness/*/pending`` exists or cannot be safely inspected.

    Matches ``core.harness_runner.find_pending_markers``: never follows symlinks,
    and treats a symlinked or non-directory ``harness`` root, a symlinked child
    entry, a symlink (including dangling) or unreadable entry at ``pending``, or
    any ``OSError`` during inspection as blocking (fail closed).
    """
    harness_dir = Path(run_dir) / HARNESS_DIR_NAME
    try:
        st = os.lstat(str(harness_dir))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return True
    try:
        scanner = os.scandir(str(harness_dir))
    except OSError:
        return True  # fail closed on unreadable harness dir
    try:
        with scanner as it:
            for entry in it:
                try:
                    if entry.is_symlink():
                        return True
                    is_child_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    return True
                if not is_child_dir:
                    continue
                pending = Path(entry.path) / PENDING_MARKER_NAME
                try:
                    os.lstat(str(pending))
                except FileNotFoundError:
                    continue
                except OSError:
                    return True
                return True
    except OSError:
        return True
    return False


def _clear_stale_harness_outputs(d: Path) -> None:
    """Removes ``harness/`` and ``ledger.*.tmp`` after pending/terminal guards pass."""
    harness_dir = d / HARNESS_DIR_NAME
    try:
        h_st = os.lstat(str(harness_dir))
    except (FileNotFoundError, NotADirectoryError):
        h_st = None
    if h_st is not None:
        if stat.S_ISDIR(h_st.st_mode) and not stat.S_ISLNK(h_st.st_mode):
            shutil.rmtree(harness_dir)
        else:
            harness_dir.unlink(missing_ok=True)
    if d.is_dir() and not d.is_symlink():
        with os.scandir(str(d)) as it:
            for entry in it:
                if not fnmatch.fnmatchcase(entry.name, "ledger.*.tmp"):
                    continue
                tmp_path = Path(entry.path)
                if entry.is_symlink():
                    tmp_path.unlink(missing_ok=True)
                elif entry.is_dir(follow_symlinks=False):
                    shutil.rmtree(tmp_path)
                else:
                    tmp_path.unlink(missing_ok=True)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant: {token}")


def _read_bundle_import(run_dir: Path, harness_dir: Any) -> Optional[Dict[str, Any]]:
    """Reads ``<run_dir>/<harness_dir>/bundle_import.json`` without following symlinks."""
    if not isinstance(harness_dir, str) or _HARNESS_DIR_RE.fullmatch(harness_dir) is None:
        return None
    base = Path(run_dir)
    try:
        run_root = base.resolve()
    except OSError:
        return None
    harness_root = base / HARNESS_DIR_NAME
    attempt_dir = base / harness_dir
    bundle_path = attempt_dir / BUNDLE_IMPORT_NAME
    for part in (harness_root, attempt_dir, bundle_path):
        try:
            if part.is_symlink() or not part.resolve(strict=True).is_relative_to(run_root):
                return None
        except OSError:
            return None

    attempt_name = harness_dir.split("/", 1)[1]
    nofollow = os.O_NOFOLLOW
    try:
        harness_fd = os.open(str(harness_root), os.O_RDONLY | os.O_DIRECTORY | nofollow)
    except OSError:
        return None
    try:
        attempt_fd = os.open(
            attempt_name, os.O_RDONLY | os.O_DIRECTORY | nofollow, dir_fd=harness_fd
        )
        try:
            file_fd = os.open(
                BUNDLE_IMPORT_NAME,
                os.O_RDONLY | os.O_NONBLOCK | nofollow,
                dir_fd=attempt_fd,
            )
            try:
                st = os.fstat(file_fd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_BUNDLE_IMPORT_BYTES:
                    return None
                with os.fdopen(file_fd, "rb", closefd=False) as fh:
                    raw = fh.read(_MAX_BUNDLE_IMPORT_BYTES + 1)
            finally:
                os.close(file_fd)
        finally:
            os.close(attempt_fd)
    except OSError:
        return None
    finally:
        os.close(harness_fd)

    if len(raw) > _MAX_BUNDLE_IMPORT_BYTES:
        return None
    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_json_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def _extract_replay_observed(bundle: Optional[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(bundle, Mapping):
        return []
    raw_observed = bundle.get("replay_observed")
    if not isinstance(raw_observed, list):
        return []
    return [dict(item) for item in raw_observed if isinstance(item, Mapping)]


def _harness_config_fairness_warnings(
    *,
    arms: Sequence[str],
    arms_meta: Mapping[str, Mapping[str, Any]],
    sandboxed_arms: Sequence[str],
    guest_poc_arms: Sequence[str],
    arm_summaries: Mapping[str, Mapping[str, Any]],
    shared_timeout_seconds: Optional[float],
) -> List[str]:
    """Builds sandboxed evidence, pin-stage, verify, discount, and timeout warnings."""
    warnings: List[str] = []
    if guest_poc_arms:
        warnings.append(
            f"Guest-authored PoC evidence ({EVIDENCE_ORIGIN_GUEST_POC}) on arm(s) "
            f"{', '.join(guest_poc_arms)}: dynamic_confirmed and patch_verified use "
            "match-ADK-with-label replay of guest-supplied PoCs; do not auto-merge or "
            "treat as a PR-gate PASS without human review."
        )

    ignored_entries: List[str] = []
    for a in arms:
        if a not in arms_meta:
            continue
        ignored = arms_meta[a].get("ignored_pin_stages")
        if isinstance(ignored, (list, tuple)) and ignored:
            ignored_entries.append(f"{a}: {', '.join(str(s) for s in ignored)}")
    if ignored_entries:
        warnings.append(
            "Ignored shared.pin_stages on sandboxed arm(s) ("
            + "; ".join(ignored_entries)
            + "): inactive stages do not run in the sliced host tail."
        )

    if len(sandboxed_arms) >= 2:
        verify_by_arm = {
            a: str(arms_meta[a]["harness"].get("verify") or "replay+judge")
            for a in sandboxed_arms
        }
        if len(set(verify_by_arm.values())) > 1:
            detail = ", ".join(f"{a}={verify_by_arm[a]}" for a in sandboxed_arms)
            warnings.append(
                f"Harness verify mismatch across sandboxed arms ({detail}): "
                "replay+judge runs the sliced ADK host tail while replay skips it."
            )

    discounted_arms: List[str] = []
    for a in guest_poc_arms:
        summary = arm_summaries.get(a)
        if not isinstance(summary, Mapping):
            continue
        cd = _finite_float(summary.get("min_cache_discount"))
        if cd is not None and cd < 1.0:
            discounted_arms.append(f"{a} ({cd:g})")
    if discounted_arms:
        warnings.append(
            "Sandboxed cache_discount < 1.0 ("
            + ", ".join(discounted_arms)
            + "): token budgets weight cached tokens below 1.0 while pre-send "
            "reservations use weight 1.0; pass --cache-discount 1.0 for raw-token accounting."
        )

    timeout_val = _finite_float(shared_timeout_seconds, nonneg=True)
    if guest_poc_arms and timeout_val is not None:
        if timeout_val > float(MAX_CONTAINER_LIFETIME_SECONDS):
            warnings.append(
                f"shared.timeout_seconds ({timeout_val:g}s) > {MAX_CONTAINER_LIFETIME_SECONDS}s: "
                "exceeds the single gVisor container lifetime cap (21600s)."
            )
        no_headroom: List[str] = []
        for a in sandboxed_arms:
            wall = _finite_float(arms_meta[a].get("max_wall_clock_seconds"))
            if wall is not None and wall >= timeout_val:
                no_headroom.append(f"{a} ({wall:g}s)")
        if no_headroom:
            warnings.append(
                "Outer timeout headroom: effective max_wall_clock_seconds >= "
                f"shared.timeout_seconds ({timeout_val:g}s) on {', '.join(no_headroom)}; "
                "the outer subprocess timeout may kill the host before graceful pause "
                "and leave a pending marker (ledger_incomplete)."
            )
    return warnings


def _harness_outcome_fairness_warnings(
    arms: Sequence[str],
    arm_summaries: Mapping[str, Mapping[str, Any]],
) -> List[str]:
    """Builds terminal-outcome and unmetered-disconnect fairness warnings."""
    warnings: List[str] = []
    for key, prefix, suffix in _OUTCOME_WARNING_SPECS:
        affected = [
            f"{a} ({cnt})"
            for a in arms
            if isinstance(arm_summaries.get(a), Mapping)
            and (cnt := _nonneg_int(arm_summaries[a].get(key)) or 0) > 0
        ]
        if affected:
            warnings.append(prefix + ", ".join(affected) + suffix)
    return warnings


def _summarize_arm_harness_metrics(
    arm_cells: Sequence[Mapping[str, Any]],
) -> Tuple[Dict[str, Any], Optional[int]]:
    """Returns ``(base_metrics, replay_observed_count_if_guest_poc)`` for one arm."""
    tripwire_killed = sum(1 for c in arm_cells if c.get("reason") == "tripwire_killed")
    ledger_incomplete = sum(
        1
        for c in arm_cells
        if c.get("reason") == "ledger_incomplete"
        or _spend_other_int(c.get("spend"), "ledger_incomplete") > 0
    )
    unmetered_disconnects = sum(
        _spend_other_int(c.get("spend"), "unmetered_disconnects") for c in arm_cells
    )
    cache_discounts = [
        cd
        for c in arm_cells
        if isinstance((sp := c.get("spend")), Mapping)
        and (cd := _finite_float(sp.get("cache_discount"))) is not None
    ]
    has_guest_poc = any(
        c.get("evidence_origin") == EVIDENCE_ORIGIN_GUEST_POC for c in arm_cells
    )
    replay_observed_count = (
        sum(
            len(c["replay_observed"])
            for c in arm_cells
            if isinstance(c.get("replay_observed"), list)
        )
        if has_guest_poc
        else None
    )
    metrics: Dict[str, Any] = {
        "tripwire_killed": tripwire_killed,
        "ledger_incomplete": ledger_incomplete,
        "unmetered_disconnects": unmetered_disconnects,
        "min_cache_discount": min(cache_discounts) if cache_discounts else None,
    }
    return metrics, replay_observed_count
