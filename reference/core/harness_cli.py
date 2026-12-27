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

"""Pipeline-level gates, resume checks, and pending-marker lifecycle helpers.

Extracted from ``main.py`` so sandboxed whole-harness validation, resume-mode
pinning, and pending-attempt finalization live in one cohesive module. Imports
``core.harness_runner`` lazily so default ``pipeline``-mode startup never loads
sandboxed-harness dependencies, and never imports ``main``.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Callable, Mapping, Optional

from core.budget import BudgetConfig, BudgetController
from core.config import ConfigValidationError
from core.harness_config import DISALLOWED_SANDBOXED_SCAN_MODES
from core.paths import resolve_db_path, validate_data_path

_EXIT_USAGE: int = 64  # matches main.EXIT_USAGE (EX_USAGE)

__all__ = [
    "check_resume_harness_state",
    "finalize_pending_attempt_entry",
    "register_pending_attempt_entry",
    "resolve_early_pipeline_harness_mode",
    "run_sandboxed_pipeline_preflight",
    "validate_normalized_sandboxed_scan_mode",
    "validate_resume_harness_mode",
    "validate_sandboxed_pipeline_budget",
    "validate_sandboxed_pipeline_config",
    "validate_sandboxed_resolved_plan",
]


def _parse_harness_mode(raw_meta: Any) -> str:
    if not raw_meta:
        return ""
    try:
        parsed = json.loads(raw_meta)
    except (TypeError, ValueError):
        return ""
    if not isinstance(parsed, dict):
        return ""
    val = parsed.get("harness_mode")
    return val.strip() if isinstance(val, str) else ""


def _read_prior_harness_mode(
    db_fn: Callable[..., Any], resolved_db: str, resume_run_id: str
) -> tuple[str, bool, bool]:
    run_harness_mode = ""
    saw_sandboxed_spend = False
    saw_non_sandboxed_spend = False
    with db_fn(resolved_db, readonly=True) as conn:
        has_runs = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='runs'"
        ).fetchone()
        if has_runs is not None:
            run_row = conn.execute(
                "SELECT metadata_json FROM runs WHERE run_id = ? LIMIT 1",
                (str(resume_run_id),),
            ).fetchone()
            if run_row is not None:
                run_harness_mode = _parse_harness_mode(run_row[0])
        has_spend = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='campaign_spend'"
        ).fetchone()
        if has_spend is not None:
            spend_rows = conn.execute(
                "SELECT metadata_json FROM campaign_spend WHERE run_id = ?",
                (str(resume_run_id),),
            ).fetchall()
            for row in spend_rows:
                if _parse_harness_mode(row[0]) == "sandboxed":
                    saw_sandboxed_spend = True
                else:
                    saw_non_sandboxed_spend = True
    return run_harness_mode, saw_sandboxed_spend, saw_non_sandboxed_spend


def _inspect_prior_harness_state(
    db_path: str, resume_run_id: str
) -> tuple[bool, bool]:
    """Returns ``(prior_sandboxed, prior_pipeline)`` recorded for ``resume_run_id``.

    Propagates ``(OSError, sqlite3.Error, RuntimeError)`` so callers fail closed
    on unreadable or incompatible databases.
    """
    from core.database import _db, has_harness_attempts

    has_attempts = has_harness_attempts(db_path, resume_run_id)
    run_harness_mode = ""
    saw_sandboxed_spend = False
    saw_non_sandboxed_spend = False
    if not has_attempts:
        resolved = resolve_db_path(db_path)
        try:
            os.lstat(resolved)
        except FileNotFoundError:
            return False, False
        run_harness_mode, saw_sandboxed_spend, saw_non_sandboxed_spend = (
            _read_prior_harness_mode(_db, resolved, resume_run_id)
        )
    prior_sandboxed = (
        has_attempts or run_harness_mode == "sandboxed" or saw_sandboxed_spend
    )
    prior_pipeline = saw_non_sandboxed_spend or run_harness_mode == "pipeline"
    return prior_sandboxed, prior_pipeline


def validate_resume_harness_mode(
    db_path: str,
    resume_run_id: str,
    *,
    is_sandboxed: bool,
) -> Optional[str]:
    """Rejects switching between ``sandboxed`` and ``pipeline`` harness modes on ``--resume``.

    Returns an error message on mode mismatch, else ``None``. Propagates
    ``(OSError, sqlite3.Error, RuntimeError)`` so callers fail closed on
    unreadable or incompatible databases.
    """
    if not resume_run_id or not db_path:
        return None
    prior_sandboxed, prior_pipeline = _inspect_prior_harness_state(
        db_path, resume_run_id
    )
    if prior_sandboxed and not is_sandboxed:
        return (
            f"--resume cannot switch harness mode from 'sandboxed' "
            f"(recorded for run {resume_run_id}) to 'pipeline': pass "
            f"--harness-mode sandboxed (with its harness configuration) to "
            f"continue run {resume_run_id}, or omit --resume to start a new "
            f"'pipeline' run."
        )
    if is_sandboxed and not prior_sandboxed and prior_pipeline:
        return (
            f"--resume cannot switch harness mode from 'pipeline' "
            f"(recorded for run {resume_run_id}) to 'sandboxed': resume in "
            f"pipeline mode to continue run {resume_run_id}, or omit --resume "
            f"to start a new 'sandboxed' run."
        )
    return None


def validate_normalized_sandboxed_scan_mode(req_mode: str) -> Optional[str]:
    """Returns an error if a normalized scan mode is disallowed in sandboxed v1."""
    if req_mode in DISALLOWED_SANDBOXED_SCAN_MODES:
        return (
            "sandboxed harness mode requires scan_mode='whole' "
            f"or a single-file target (got {req_mode!r})."
        )
    return None


def validate_sandboxed_resolved_plan(
    *,
    total_passes: int,
    scan_mode: str,
    target_is_file: bool,
    target_count: int,
) -> Optional[int]:
    """Validates resolved passes/scan mode/target count for sandboxed v1."""
    if total_passes > 1:
        print(
            "Configuration Error: --passes > 1 is not supported in sandboxed harness mode.",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    if (
        scan_mode in DISALLOWED_SANDBOXED_SCAN_MODES
        or (scan_mode != "whole" and not target_is_file)
        or target_count != 1
    ):
        print(
            "Configuration Error: sandboxed harness mode requires a single "
            f"scan_mode='whole' or single-file target (resolved scan_mode={scan_mode!r}, "
            f"targets={target_count}).",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    return None


def register_pending_attempt_entry(
    spend_report: dict[str, Any],
    db_path: str,
    run_id: str,
    attempt_id: str,
    pending_path: str,
) -> None:
    """Stores ``spend_report['pending_clear']`` after clean ledger import and spend write."""
    spend_report["pending_clear"] = {
        "db_path": str(db_path),
        "run_id": str(run_id),
        "attempt_id": str(attempt_id),
        "pending_path": str(pending_path),
    }


def finalize_pending_attempt_entry(
    spend_report: dict[str, Any],
    *,
    spend_report_path: str,
    spend_written: bool,
) -> bool:
    """Pops ``spend_report['pending_clear']`` and acknowledges DB before unlinking.

    Returns True if nothing is registered. If ``spend_report_path`` is non-empty
    and not ``spend_written``, keeps both markers and returns False. Otherwise
    calls ``mark_harness_attempt_acknowledged`` first; if not True, keeps the
    pending file and returns False; then unlinks ``pending_path`` (ignoring
    ``FileNotFoundError``; returns False on other ``OSError``). Never raises.
    """
    try:
        entry = spend_report.pop("pending_clear", None)
        if not entry:
            return True
        spend_report_path = str(spend_report_path or "").strip()
        if str(spend_report_path or "") and not spend_written:
            return False
        if not isinstance(entry, dict):
            return False
        from core.database import mark_harness_attempt_acknowledged

        ack_ok = mark_harness_attempt_acknowledged(
            str(entry.get("db_path") or ""),
            str(entry.get("run_id") or ""),
            str(entry.get("attempt_id") or ""),
        )
        if ack_ok is not True:
            return False
        pending_path = str(entry.get("pending_path") or "")
        if not pending_path:
            return False
        try:
            os.unlink(pending_path)
        except FileNotFoundError:
            pass
        except OSError:
            return False
        return True
    except Exception:
        return False


def _check_early_sandboxed_disallowed(objective: Any) -> Optional[int]:
    from core.harness_runner import is_live_probe_env_enabled

    if objective:
        print(
            "Configuration Error: --objective is not supported in sandboxed harness mode v1.",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    if is_live_probe_env_enabled():
        print(
            "Configuration Error: MANTIS_PROBE_LLM is forbidden in sandboxed "
            "harness mode (zero-dispatch startup).",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    return None


def resolve_early_pipeline_harness_mode(
    workflow_path: Any,
    *,
    harness_override: Optional[dict[str, Any]],
    load_local: bool,
    expected_harness_mode: Optional[str],
    objective: Any,
) -> tuple[bool, bool, Optional[int]]:
    """Resolves harness mode before auto-configure or live probes.

    Returns ``(is_recipe_wf, early_is_sandboxed, error_exit_code)``.
    """
    if expected_harness_mode is not None and expected_harness_mode not in (
        "pipeline",
        "sandboxed",
    ):
        print(
            "Configuration Error: expected_harness_mode must be 'pipeline' or "
            f"'sandboxed' (got {expected_harness_mode!r}).",
            file=sys.stderr,
        )
        return False, False, _EXIT_USAGE

    from core.graph_loader import resolve_effective_harness_from_file

    is_recipe_wf = (
        "workflows/recipes" in str(workflow_path)
        or "workflows/recipes" in os.path.abspath(str(workflow_path))
    )
    early_load_local = False if is_recipe_wf else load_local
    try:
        _, _, early_is_sandboxed = resolve_effective_harness_from_file(
            workflow_path,
            harness_override=harness_override,
            load_local=early_load_local,
        )
        if is_recipe_wf and load_local:
            _, _, overlay_is_sandboxed = resolve_effective_harness_from_file(
                workflow_path,
                harness_override=harness_override,
                load_local=True,
            )
            if overlay_is_sandboxed != early_is_sandboxed:
                base_mode = "sandboxed" if early_is_sandboxed else "pipeline"
                ov_mode = "sandboxed" if overlay_is_sandboxed else "pipeline"
                print(
                    f"Configuration Error: saved recipe '{workflow_path}' ignores local "
                    f"overlays (recipe harness mode={base_mode!r}), but an adjacent local "
                    f"overlay selects harness mode={ov_mode!r}. Remove the conflicting "
                    "overlay or pass --harness-mode explicitly.",
                    file=sys.stderr,
                )
                return is_recipe_wf, early_is_sandboxed, _EXIT_USAGE
    except FileNotFoundError:
        if os.path.lexists(workflow_path):
            print(
                f"Error: Workflow file is unreadable or broken symlink: {workflow_path}",
                file=sys.stderr,
            )
            return is_recipe_wf, False, 1
        early_is_sandboxed = (
            isinstance(harness_override, dict)
            and harness_override.get("mode") == "sandboxed"
        )
    except ConfigValidationError as e:
        print(f"Configuration Error: {e}", file=sys.stderr)
        return is_recipe_wf, False, _EXIT_USAGE
    except ValueError as e:
        print(f"Workflow Specification Error: {e}", file=sys.stderr)
        return is_recipe_wf, False, 1
    except OSError as e:
        print(f"Error: Could not read workflow '{workflow_path}': {e}", file=sys.stderr)
        return is_recipe_wf, False, 1

    early_mode = "sandboxed" if early_is_sandboxed else "pipeline"
    if expected_harness_mode is not None and early_mode != expected_harness_mode:
        print(
            "Configuration Error: resolved harness mode "
            f"{early_mode!r} does not match expected harness mode "
            f"{expected_harness_mode!r} for '{workflow_path}'.",
            file=sys.stderr,
        )
        return is_recipe_wf, early_is_sandboxed, _EXIT_USAGE

    if early_is_sandboxed:
        err = _check_early_sandboxed_disallowed(objective)
        if err is not None:
            return is_recipe_wf, True, err
    return is_recipe_wf, early_is_sandboxed, None


def validate_sandboxed_pipeline_config(
    *,
    workflow_path: Any,
    config: Mapping[str, Any],
    is_sandboxed: bool,
    expected_harness_mode: Optional[str],
    objective: Any,
    no_budget: bool,
    parallel: Any,
    total_passes: int,
) -> Optional[int]:
    """Checks post-load expected harness mode and sandboxed-mode CLI/env gates."""
    resolved_mode = "sandboxed" if is_sandboxed else "pipeline"
    if expected_harness_mode is not None and resolved_mode != expected_harness_mode:
        print(
            "Configuration Error: resolved harness mode "
            f"{resolved_mode!r} does not match expected harness mode "
            f"{expected_harness_mode!r} for '{workflow_path}'.",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    if not is_sandboxed:
        return None

    err = _check_early_sandboxed_disallowed(objective)
    if err is not None:
        return err
    if os.environ.get("MANTIS_ALLOW_SANDBOX_DOWNGRADE") == "1":
        print(
            "Configuration Error: MANTIS_ALLOW_SANDBOX_DOWNGRADE=1 is forbidden "
            "in sandboxed harness mode.",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    sb_type = str((config.get("sandbox") or {}).get("type") or "")
    if sb_type != "gvisor":
        print(
            "Configuration Error: sandboxed harness mode requires "
            f"sandbox.type='gvisor' in v1 (got {sb_type!r}).",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    if no_budget:
        print(
            "Configuration Error: --no-budget is forbidden in sandboxed harness mode.",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    if int(parallel or 1) > 1:
        print(
            "Configuration Error: --parallel > 1 is not supported in sandboxed harness mode.",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    if total_passes > 1:
        print(
            "Configuration Error: --passes > 1 is not supported in sandboxed harness mode.",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    return None


async def run_sandboxed_pipeline_preflight(
    config: dict[str, Any],
    *,
    check_llm_preflight: Callable[[dict[str, Any]], tuple[bool, list[str]]],
) -> Optional[int]:
    """Runs dependency warnings (no LLM/sandbox probe) and offline LLM preflight."""
    try:
        from scripts.configure import run_preflight_checks_async

        dep_ok, dep_msgs = await run_preflight_checks_async(
            config, test_llm=False, test_sandbox=False, probe_llm=False
        )
        if not dep_ok:
            for m in dep_msgs:
                print(f"[PREFLIGHT WARNING] {m}", file=sys.stderr)
    except Exception:
        pass
    try:
        llm_ok, llm_msgs = check_llm_preflight(config)
    except Exception as exc:
        print(
            "Configuration Error: sandboxed LLM preflight failed: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return _EXIT_USAGE
    if not llm_ok:
        for m in llm_msgs:
            print(f"[PREFLIGHT ERROR] {m}", file=sys.stderr)
        return _EXIT_USAGE
    return None


def validate_sandboxed_pipeline_budget(
    *,
    resolved_budget: Any,
    accumulated_tokens: int,
    verify: str,
    config: Mapping[str, Any],
) -> Optional[int]:
    """Validates resolved budget limits for sandboxed mode before target work."""
    from core.harness_runner import compute_guest_limits

    try:
        compute_guest_limits(
            max_tokens=resolved_budget.max_tokens,
            max_llm_calls=resolved_budget.max_llm_calls,
            max_wall_clock_seconds=resolved_budget.max_wall_clock_seconds,
            accumulated_tokens=int(accumulated_tokens),
            verify=verify,
            verify_token_reserve=(config.get("harness") or {}).get("verify_token_reserve"),
        )
    except (ValueError, TypeError) as exc:
        print(f"Configuration Error: {exc}", file=sys.stderr)
        return _EXIT_USAGE
    return None


def check_resume_harness_state(
    *,
    db_path: str,
    resume_run_id: str,
    is_sandboxed: bool,
    budget_config: Optional[BudgetConfig],
    spend_report: dict[str, Any],
) -> Optional[int]:
    """Refuses ``--resume`` on blocking attempts/markers or harness-mode switches."""
    from core.database import get_blocking_harness_attempts
    from core.harness_runner import find_pending_markers

    def _mark_resume_ledger_incomplete() -> None:
        refuse_ctrl = BudgetController(
            config=budget_config or BudgetConfig(), run_id=resume_run_id
        )
        refuse_ctrl.pause_trigger = "ledger_incomplete"
        refuse_ctrl.observe("ledger_incomplete", 1)
        spend_report["controller"] = refuse_ctrl

    pending_bases: list[Path] = [Path(db_path).parent]
    seen_bases: set[str] = {os.path.realpath(str(pending_bases[0]))}
    sr_path = str(spend_report.get("path") or "").strip()
    if sr_path:
        validated_sr, sr_err = validate_data_path(sr_path)
        if validated_sr is None:
            # Stay strictly fail-closed for sandboxed runs, runs with any prior
            # harness_attempts row or sandboxed metadata, and any DB inspection
            # failure. For confirmed pure-pipeline resumes (no sandboxed run can
            # reach ARM without recording runs.metadata_json and a permanent
            # harness_attempts row), skip the unvalidated spend-report parent
            # instead of normalizing '..' or following escaping symlinks;
            # db_path.parent is still inspected unconditionally below.
            require_strict_sr = is_sandboxed or not db_path or not resume_run_id
            if not require_strict_sr:
                try:
                    require_strict_sr, _ = _inspect_prior_harness_state(
                        db_path, resume_run_id
                    )
                except (OSError, sqlite3.Error, RuntimeError) as exc:
                    _mark_resume_ledger_incomplete()
                    print(
                        f"Error: --resume: failed to inspect harness attempt state for "
                        f"run '{resume_run_id}': {exc}",
                        file=sys.stderr,
                    )
                    return 1
            if require_strict_sr:
                _mark_resume_ledger_incomplete()
                print(
                    f"Error: --resume: cannot inspect pending harness markers for "
                    f"spend report '{sr_path}': {sr_err}",
                    file=sys.stderr,
                )
                return 1
        else:
            sr_parent_real = os.path.realpath(str(validated_sr.parent))
            if sr_parent_real not in seen_bases:
                pending_bases.append(validated_sr.parent)
                seen_bases.add(sr_parent_real)
    try:
        _blocking_rows = get_blocking_harness_attempts(db_path, resume_run_id)
        _blocking_files: list[Path] = []
        for base in pending_bases:
            _blocking_files.extend(find_pending_markers(base, resume_run_id))
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        _mark_resume_ledger_incomplete()
        print(
            f"Error: --resume: failed to inspect harness attempt state for "
            f"run '{resume_run_id}': {exc}",
            file=sys.stderr,
        )
        return 1
    if _blocking_rows or _blocking_files:
        _mark_resume_ledger_incomplete()
        print(
            f"Error: --resume: refusing to resume run '{resume_run_id}': found "
            f"{len(_blocking_rows)} blocking harness attempt(s) and "
            f"{len(_blocking_files)} pending marker file(s) (pending/ledger_incomplete).",
            file=sys.stderr,
        )
        return 1
    try:
        harness_mode_err = validate_resume_harness_mode(
            db_path, resume_run_id, is_sandboxed=is_sandboxed
        )
    except (OSError, sqlite3.Error, RuntimeError) as exc:
        print(
            f"Error: --resume: failed to inspect harness mode for "
            f"run '{resume_run_id}': {exc}",
            file=sys.stderr,
        )
        return 1
    if harness_mode_err:
        print(f"Error: {harness_mode_err}", file=sys.stderr)
        return _EXIT_USAGE
    return None
