#!/usr/bin/env python3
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

"""Mantis Campaign Launcher.

Launches automated vulnerability review campaigns on target files or repositories.
Supports research graph synthesis, 12-hour budgeting controls, and zero-loss resumption.
"""

import argparse
import asyncio
import dataclasses
import os
import re
import signal
import sys
from pathlib import Path
from typing import Any, Optional
import warnings

# Suppress noisy ADK preview/experimental feature notices
warnings.filterwarnings("ignore", message=r".*\[EXPERIMENTAL\].*")

# Ensure reference root is in sys.path when script is run directly
_REF_ROOT = str(Path(__file__).resolve().parent.parent)
if _REF_ROOT not in sys.path:
    sys.path.insert(0, _REF_ROOT)

from core.budget import BudgetConfig, parse_duration_seconds, parse_token_budget
from core.config import ConfigValidationError, EXIT_AUTH, MantisAuthError
from core.synthesizer import ResearchGraphSynthesizer, WorkflowSynthesizer
from main import (
    EXIT_USAGE,
    _SCAN_MODES,
    check_sandboxed_llm_preflight,
    pipeline,
    validate_resume_scan_mode,
    validate_sandboxed_scan_mode,
)
from scripts.configure import (
    detect_capabilities,
    ensure_configured,
    find_workflow_json,
    is_default_or_unconfigured,
    load_workflow_dict,
    run_preflight_checks,
    update_workflow_config,
)


class _SigtermInterrupt(BaseException):
    """Raised on SIGTERM so finally blocks flush --spend-report with exit 143."""


def _resolve_from_invocation_dir(val: str, inv_dir: str) -> str:
    """Joins a relative CLI path onto MANTIS_INVOCATION_DIR without resolving
    symlinks or collapsing '..' (preserving CP-3 traversal checks)."""
    if not inv_dir or not val:
        return val
    p = Path(val)
    if p.is_absolute():
        return val
    return str(Path(inv_dir) / p)


def _run_sandboxed_preflight(
    cfg: dict[str, Any], target_path: str
) -> tuple[bool, list[str]]:
    """Runs dependency, hardened gVisor harness, and offline LLM preflight."""
    from core.harness_runner import check_sandboxed_sandbox_preflight_async

    dep_ok, messages = run_preflight_checks(
        cfg,
        test_llm=False,
        test_sandbox=False,
        target_path=target_path,
        probe_llm=False,
    )
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop is not None and loop.is_running():
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
            sb_ok, sb_msg = executor.submit(
                asyncio.run, check_sandboxed_sandbox_preflight_async(cfg)
            ).result()
    else:
        sb_ok, sb_msg = asyncio.run(check_sandboxed_sandbox_preflight_async(cfg))
    llm_ok, llm_msgs = check_sandboxed_llm_preflight(cfg)
    return (dep_ok and sb_ok and llm_ok), [*messages, sb_msg, *llm_msgs]


def _resolve_effective_budget(
    raw_budget: Any,
    cli_budget_overrides: dict[str, Any],
    cache_discount: Optional[float],
) -> BudgetConfig:
    """Merges CLI budget overrides onto a workflow budget dict."""
    if raw_budget and not isinstance(raw_budget, dict):
        raise ValueError("workflow budget must be a JSON object.")
    wf_budget = BudgetConfig.from_dict(raw_budget) if raw_budget else BudgetConfig()
    return BudgetConfig(
        max_wall_clock_seconds=cli_budget_overrides.get(
            "max_wall_clock_seconds", wf_budget.max_wall_clock_seconds
        ),
        max_tokens=cli_budget_overrides.get("max_tokens", wf_budget.max_tokens),
        max_graph_steps=cli_budget_overrides.get(
            "max_graph_steps", wf_budget.max_graph_steps
        ),
        max_node_visits=cli_budget_overrides.get(
            "max_node_visits", wf_budget.max_node_visits
        ),
        max_llm_calls=cli_budget_overrides.get(
            "max_llm_calls", wf_budget.max_llm_calls
        ),
        max_node_tool_calls=cli_budget_overrides.get(
            "max_node_tool_calls", wf_budget.max_node_tool_calls
        ),
        cache_discount=(
            cache_discount
            if cache_discount is not None
            else wf_budget.cache_discount
        ),
    )


def _resolve_early_launch_harness_mode(
    orig_wf_file: str,
    *,
    is_recipe_wf: bool,
    harness_override: Optional[dict[str, Any]],
    harness_image: Optional[str],
    harness_verify: Optional[str],
) -> tuple[Optional[dict[str, Any]], dict[str, Any], bool, Optional[int]]:
    """Resolves effective harness mode before survey, synthesis, or probes.

    Returns ``(early_raw_wf, effective_harness, is_sandboxed, error_exit_code)``.
    """
    from core.graph_loader import resolve_effective_harness_from_file

    early_load_local = not is_recipe_wf
    early_raw_wf: Optional[dict[str, Any]] = None
    try:
        early_raw_wf, effective_harness, is_sandboxed_launch = (
            resolve_effective_harness_from_file(
                orig_wf_file,
                harness_override=harness_override,
                load_local=early_load_local,
            )
        )
        if is_recipe_wf:
            _, _, overlay_is_sandboxed = resolve_effective_harness_from_file(
                orig_wf_file,
                harness_override=harness_override,
                load_local=True,
            )
            if overlay_is_sandboxed != is_sandboxed_launch:
                base_mode = "sandboxed" if is_sandboxed_launch else "pipeline"
                ov_mode = "sandboxed" if overlay_is_sandboxed else "pipeline"
                print(
                    f"❌ Error: Saved recipe '{orig_wf_file}' ignores local overlays "
                    f"(recipe harness mode={base_mode!r}), but an adjacent local "
                    f"overlay selects harness mode={ov_mode!r}. Remove the conflicting "
                    "overlay or pass --harness-mode explicitly.",
                    file=sys.stderr,
                )
                return None, {}, False, EXIT_USAGE
    except FileNotFoundError:
        if os.path.lexists(orig_wf_file):
            print(
                f"❌ Error: Workflow file is unreadable or broken symlink: {orig_wf_file}",
                file=sys.stderr,
            )
            return None, {}, False, 1
        effective_harness = dict(harness_override or {})
        is_sandboxed_launch = effective_harness.get("mode") == "sandboxed"
    except ConfigValidationError as exc:
        print(f"❌ Configuration Error: {exc}", file=sys.stderr)
        return None, {}, False, EXIT_USAGE
    except (ValueError, OSError) as exc:
        print(f"❌ Error: {exc}", file=sys.stderr)
        return None, {}, False, 1

    if not is_sandboxed_launch and (harness_image is not None or harness_verify is not None):
        bad_flags = [
            flag
            for flag, val in (
                ("--harness-image", harness_image),
                ("--harness-verify", harness_verify),
            )
            if val is not None
        ]
        print(
            f"❌ Error: {', '.join(bad_flags)} require sandboxed harness mode "
            "(pass --harness-mode sandboxed or set config.harness.mode='sandboxed').",
            file=sys.stderr,
        )
        return None, {}, False, EXIT_USAGE
    return early_raw_wf, effective_harness, is_sandboxed_launch, None


def _validate_sandboxed_launch_flags(
    *,
    early_raw_wf: Optional[dict[str, Any]],
    objective: Any,
    probe_llm: bool,
    interactive: bool,
    sandbox: Optional[str],
    no_budget: bool,
    parallel: Any,
    passes: Any,
    scan_mode: Optional[str],
) -> Optional[int]:
    """Rejects CLI flags and env vars unsupported in sandboxed harness mode v1."""
    from core.harness_runner import is_live_probe_env_enabled

    if objective:
        print(
            "❌ Error: --objective is not supported in sandboxed harness mode v1.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if probe_llm:
        print(
            "❌ Error: --probe/--probe-llm is not supported in sandboxed "
            "harness mode (zero-dispatch startup).",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if is_live_probe_env_enabled():
        print(
            "❌ Error: MANTIS_PROBE_LLM is forbidden in sandboxed "
            "harness mode (zero-dispatch startup).",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if interactive:
        print(
            "❌ Error: --interactive is not supported in sandboxed harness mode.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if os.environ.get("MANTIS_ALLOW_SANDBOX_DOWNGRADE") == "1":
        print(
            "❌ Error: MANTIS_ALLOW_SANDBOX_DOWNGRADE=1 is forbidden in sandboxed harness mode.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    early_cfg = (
        early_raw_wf.get("config")
        if isinstance(early_raw_wf, dict) and isinstance(early_raw_wf.get("config"), dict)
        else {}
    )
    early_sb = early_cfg.get("sandbox") if isinstance(early_cfg.get("sandbox"), dict) else {}
    eff_sb_type = sandbox or early_sb.get("type") or "static-only"
    if eff_sb_type != "gvisor":
        print(
            f"❌ Error: sandboxed harness mode requires --sandbox gvisor in v1 (got {eff_sb_type!r}).",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if no_budget:
        print(
            "❌ Error: --no-budget is forbidden in sandboxed harness mode.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if int(parallel or 1) > 1:
        print(
            "❌ Error: --parallel > 1 is not supported in sandboxed harness mode.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if int(passes or 1) > 1:
        print(
            "❌ Error: --passes > 1 is not supported in sandboxed harness mode.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    scan_mode_err = validate_sandboxed_scan_mode(
        scan_mode or early_cfg.get("scan_mode")
    )
    if scan_mode_err:
        print(f"❌ Error: {scan_mode_err}", file=sys.stderr)
        return EXIT_USAGE
    return None


def _load_sandboxed_launch_config(
    *,
    orig_wf_file: str,
    early_raw_wf: Optional[dict[str, Any]],
    early_load_local: bool,
    effective_harness: dict[str, Any],
    model: Optional[str],
    api_base: Optional[str],
    sandbox: Optional[str],
    db_path: Optional[str],
    timeout: Optional[float],
    reasoning_effort: Optional[str],
    stage_model_overrides: Optional[dict[str, str]],
    sdk: Optional[str],
    stage_sdk_overrides: Optional[dict[str, str]],
    harness_override: Optional[dict[str, Any]],
    cli_budget_overrides: dict[str, Any],
    cache_discount: Optional[float],
) -> tuple[Optional[dict[str, Any]], dict[str, Any], Optional[BudgetConfig], Optional[int]]:
    """Loads the sandboxed workflow and validates resolved sandbox and budget."""
    from core.graph_loader import load_workflow_from_json
    from core.harness_runner import compute_guest_limits

    if early_raw_wf is None:
        print(f"❌ Error: Workflow layout JSON not found at: {orig_wf_file}", file=sys.stderr)
        return None, effective_harness, None, 1
    try:
        _, sandboxed_cfg = load_workflow_from_json(
            orig_wf_file,
            model_override=model,
            api_base_override=api_base,
            sandbox_override=sandbox,
            db_override=db_path,
            timeout_override=timeout,
            reasoning_effort_override=reasoning_effort,
            load_local=early_load_local,
            stage_model_overrides=stage_model_overrides or None,
            sdk_override=sdk,
            stage_sdk_overrides=stage_sdk_overrides or None,
            harness_override=harness_override,
        )
    except (ConfigValidationError, ValueError) as exc:
        print(f"❌ Error: {exc}", file=sys.stderr)
        return None, effective_harness, None, EXIT_USAGE
    resolved_sb = (
        sandboxed_cfg.get("sandbox")
        if isinstance(sandboxed_cfg.get("sandbox"), dict)
        else {}
    )
    resolved_sb_type = resolved_sb.get("type")
    if resolved_sb_type != "gvisor":
        print(
            f"❌ Error: sandboxed harness mode requires sandbox.type='gvisor' in v1 "
            f"(resolved {resolved_sb_type!r} after loading workflow/sandbox_profiles).",
            file=sys.stderr,
        )
        return None, effective_harness, None, EXIT_USAGE
    resolved_harness = dict(sandboxed_cfg.get("harness") or effective_harness)
    sb_budget_raw = sandboxed_cfg.get("budget") or early_raw_wf.get("budget") or {}
    try:
        sb_effective_budget = _resolve_effective_budget(
            sb_budget_raw, cli_budget_overrides, cache_discount
        )
        compute_guest_limits(
            max_tokens=sb_effective_budget.max_tokens,
            max_llm_calls=sb_effective_budget.max_llm_calls,
            max_wall_clock_seconds=sb_effective_budget.max_wall_clock_seconds,
            accumulated_tokens=0,
            verify=str(resolved_harness.get("verify") or "replay+judge"),
            verify_token_reserve=resolved_harness.get("verify_token_reserve"),
        )
    except (ValueError, TypeError) as exc:
        print(f"❌ Error: {exc}", file=sys.stderr)
        return None, resolved_harness, None, EXIT_USAGE
    return sandboxed_cfg, resolved_harness, sb_effective_budget, None


class _LauncherArgumentParser(argparse.ArgumentParser):
    """Exits 64 (EX_USAGE) on CLI usage errors instead of argparse's default 2.

    Exit code 2 is documented by Mantis as "paused at budget", so a CI
    wrapper could not otherwise distinguish a typo'd flag from a resumable
    pause. This is the only command-line parser: run.sh, scripts/launch.py
    and main.py all go through it.
    """

    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: error: {message}\n")


def parse_stage_overrides(
    raw_items: Optional[list[str]],
    *,
    flag_name: str = "--stage-model",
    value_name: str = "model",
) -> dict[str, str]:
    """Parses repeatable ``NODE=VALUE`` CLI flags (last value wins on duplicates)."""
    overrides: dict[str, str] = {}
    for raw in raw_items or ():
        text = str(raw)
        if "=" not in text:
            raise ValueError(
                f"{flag_name} expects NODE={value_name.upper()}, got {text!r} (missing '=')"
            )
        node_id, _, value = text.partition("=")
        node_id = node_id.strip()
        value = value.strip()
        if not node_id:
            raise ValueError(
                f"{flag_name} expects NODE={value_name.upper()}, got {text!r} (empty node)"
            )
        if not value:
            raise ValueError(
                f"{flag_name} expects NODE={value_name.upper()}, got {text!r} (empty {value_name})"
            )
        overrides[node_id] = value
    return overrides


_SUPPORTED_SDKS = ("adk", "antigravity")
_SUPPORTED_HARNESS_MODES = ("pipeline", "sandboxed")
_SUPPORTED_HARNESS_VERIFY = ("replay+judge", "replay")


def parse_stage_sdk_overrides(raw_items: Optional[list[str]]) -> dict[str, str]:
    """Parses repeatable ``--stage-sdk NODE=SDK`` flags (last value wins)."""
    overrides = parse_stage_overrides(
        raw_items, flag_name="--stage-sdk", value_name="sdk"
    )
    for node_id, sdk_val in overrides.items():
        if sdk_val not in _SUPPORTED_SDKS:
            raise ValueError(
                f"--stage-sdk: unsupported sdk {sdk_val!r} for node '{node_id}'; "
                f"expected one of: {', '.join(_SUPPORTED_SDKS)}"
            )
    return overrides


def _preflight_config_with_stage_models(
    cfg: dict,
    nodes: list,
    stage_model_overrides: dict[str, str],
) -> dict:
    """Adds stage-override models (without custom per-node api_base) for preflight."""
    if not stage_model_overrides:
        return cfg
    custom_api_nodes = {
        str(n.get("id"))
        for n in (nodes or [])
        if isinstance(n, dict) and n.get("api_base")
    }
    extra = [
        m for nid, m in stage_model_overrides.items() if nid not in custom_api_nodes
    ]
    if not extra:
        return cfg
    existing = cfg.get("resolved_node_models")
    merged = list(existing) if isinstance(existing, list) else []
    for m in extra:
        if m not in merged:
            merged.append(m)
    return {**cfg, "resolved_node_models": merged}


def _effective_antigravity_stages(
    cfg: dict,
    nodes: list,
    *,
    sdk_override: Optional[str] = None,
    stage_sdk_overrides: Optional[dict[str, str]] = None,
) -> list[str]:
    """Returns sorted agent node IDs that effectively select ``sdk='antigravity'``.

    Matches ``core.graph_loader`` precedence (``--stage-sdk`` > ``--sdk`` >
    node ``sdk`` > ``config.sdk``), skipping non-agent, deterministic, and
    single-shot ``calibrator`` nodes. When ``cfg`` already carries
    ``resolved_node_sdks`` from ``load_workflow_from_json``, uses that map
    directly.
    """
    if isinstance(cfg, dict):
        resolved = cfg.get("resolved_node_sdks")
        if isinstance(resolved, dict):
            return sorted(
                str(nid)
                for nid, val in resolved.items()
                if isinstance(val, str) and val.strip() == "antigravity"
            )
        base_sdk = str(cfg.get("sdk") or "adk").strip()
    else:
        base_sdk = "adk"

    clean_override = (
        sdk_override.strip()
        if isinstance(sdk_override, str) and sdk_override.strip()
        else None
    )
    stage_map = stage_sdk_overrides or {}
    node_items = nodes if isinstance(nodes, (list, tuple)) else ()

    candidates: list[tuple[str, Any]] = []
    for item in node_items:
        if isinstance(item, dict):
            nid = item.get("id")
            ntype = item.get("type")
            node_sdk = item.get("sdk")
        else:
            nid = getattr(item, "id", None)
            ntype = getattr(item, "type", None)
            node_sdk = getattr(item, "sdk", None)
        if ntype != "agent" or not isinstance(nid, str) or not nid:
            continue
        if nid in stage_map:
            n_sdk = str(stage_map[nid] or "").strip()
        elif clean_override is not None:
            n_sdk = clean_override
        elif node_sdk is not None:
            n_sdk = str(node_sdk).strip()
        else:
            n_sdk = base_sdk
        if n_sdk == "antigravity":
            candidates.append((nid, item))

    if not candidates:
        return []

    from core.graph_loader import _NON_LLM_AGENT_NODE_IDS, _is_calibrator_node

    return sorted(
        nid
        for nid, item in candidates
        if nid not in _NON_LLM_AGENT_NODE_IDS and not _is_calibrator_node(item)
    )


def _check_optional_sdk_preflight(
    cfg: dict,
    nodes: list,
    *,
    sdk_override: Optional[str] = None,
    stage_sdk_overrides: Optional[dict[str, str]] = None,
) -> tuple[bool, Optional[str]]:
    """Checks ``google-antigravity`` availability only when an active stage opts in."""
    selected = _effective_antigravity_stages(
        cfg,
        nodes,
        sdk_override=sdk_override,
        stage_sdk_overrides=stage_sdk_overrides,
    )
    if not selected:
        return True, None

    from core import antigravity_backend

    try:
        antigravity_backend.require_antigravity_sdk()
    except antigravity_backend.AntigravityUnavailableError as exc:
        return False, f"[SDK PREFLIGHT] ❌ FAILED: {exc}"
    return True, (
        "[SDK PREFLIGHT] ✅ PASSED: optional 'google-antigravity' SDK "
        f"available for {len(selected)} stage(s)."
    )


class _ExplicitPassesAction(argparse.Action):
    """Records `--passes N` while tracking whether the flag was explicitly given."""

    def __call__(self, parser, namespace, values, option_string=None):
        setattr(namespace, self.dest, values)
        setattr(namespace, "_passes_explicit", True)


def build_parser() -> argparse.ArgumentParser:
    parser = _LauncherArgumentParser(
        description="Mantis Campaign Launcher: Automated Security Review Pipeline",
        allow_abbrev=False,
    )
    parser.add_argument("target", nargs="?", default=".", help="Target source file or repository directory to review")
    parser.add_argument("--workflow", "-w", type=str, default="", help="Path to workflow.json")
    parser.add_argument("--objective", type=str, default="", help="Natural language objective for research graph synthesis")
    parser.add_argument(
        "--sandbox",
        "-s",
        type=str,
        choices=["static-only", "static", "gvisor", "microsandbox", "gce", "remote"],
        help="Sandbox execution override",
    )
    parser.add_argument(
        "--model",
        "-m",
        type=str,
        help="Global LLM model override (e.g. gemini-4-hydrogen, vertex_ai/claude-opus-5, openai/my-model)",
    )
    parser.add_argument(
        "--stage-model",
        action="append",
        default=None,
        metavar="NODE=MODEL",
        help=(
            "Override the LLM model for one LLM-backed agent stage (repeatable; "
            "takes precedence over --model, MANTIS_MODEL, and the node's workflow "
            "model; last value wins when a node is repeated)."
        ),
    )
    parser.add_argument(
        "--sdk",
        choices=list(_SUPPORTED_SDKS),
        default=None,
        help=(
            "Global agent runtime backend override ('adk' default, or optional "
            "'antigravity' in tool-parity mode; requires "
            "reference/requirements-antigravity.txt)."
        ),
    )
    parser.add_argument(
        "--stage-sdk",
        action="append",
        default=None,
        metavar="NODE=SDK",
        help=(
            "Override the agent runtime backend ('adk' or 'antigravity') for one "
            "LLM-backed agent stage (repeatable; takes precedence over --sdk and "
            "workflow sdk; last value wins when a node is repeated)."
        ),
    )
    parser.add_argument(
        "--harness-mode",
        choices=_SUPPORTED_HARNESS_MODES,
        default=None,
        help=(
            "Execution harness mode ('pipeline' default, or 'sandboxed' to run "
            "a whole-harness container inside hardened gVisor)."
        ),
    )
    parser.add_argument(
        "--harness-image",
        type=str,
        default=None,
        help="Container image reference for --harness-mode sandboxed.",
    )
    parser.add_argument(
        "--harness-verify",
        choices=_SUPPORTED_HARNESS_VERIFY,
        default=None,
        help=(
            "Host verification mode for --harness-mode sandboxed "
            "('replay+judge' default, or 'replay')."
        ),
    )
    parser.add_argument("--api-base", type=str, help="Custom LLM API Base URL for OpenAI-compatible models")
    parser.add_argument(
        "--reasoning-effort",
        type=str,
        choices=["low", "medium", "high", "xhigh", "max"],
        help=(
            "Reasoning effort override for every node (low, medium, high; xhigh and max "
            "where the model offers them, such as current Anthropic models and "
            "xhigh-capable Gemini models -- a model without them is sent the nearest "
            "level it has)."
        ),
    )
    parser.add_argument("--timeout", type=float, help="LLM request timeout in seconds")
    parser.add_argument("--db", "-d", type=str, help="Path to knowledge SQLite database")
    parser.add_argument(
        "--save-config",
        action="store_true",
        help=(
            "Persist CLI overrides (--model, --db, --sandbox, ...) into "
            "workflow.local.json. Without this flag overrides apply to this "
            "run only."
        ),
    )
    parser.add_argument(
        "--flex",
        action="store_true",
        help="Use Vertex AI Gemini Flex tier (routes requests via shared Flex capacity).",
    )

    # Budgeting & Resumption
    parser.add_argument(
        "--max-time",
        type=str,
        default=None,
        help="Wall-clock time ceiling override before graceful pause (e.g. 12h, 24h, 30m, or 'unlimited'; defaults to workflow budget)",
    )
    parser.add_argument(
        "--token-budget",
        "--max-tokens",
        dest="token_budget",
        type=str,
        default=None,
        help=(
            "Run token ceiling, e.g. 10M, 500k, or 'unlimited' (defaults to the "
            "workflow budget). Checked after each call against tokens weighted by "
            "--cache-discount; the run pauses with exit 2 when reached."
        ),
    )
    parser.add_argument(
        "--cache-discount",
        type=str,
        default=None,
        help=(
            "Weight of a cached input token against the token ceiling, 0 to 1 (defaults to "
            "the workflow budget, 0.1). Pass 1 to count every token at full price."
        ),
    )
    parser.add_argument(
        "--max-campaign-tokens",
        type=str,
        default=None,
        help=(
            "Token ceiling for each campaign, e.g. 4M or 500k, in the run ceiling's unit "
            "(see --cache-discount). A campaign that reaches it stops, its findings so far "
            "stored, and in a run of several campaigns the others go on; so one campaign "
            "cannot spend the others' share of --max-tokens. Default: none."
        ),
    )
    parser.add_argument(
        "--max-input-tokens",
        type=str,
        default=None,
        help=(
            "Per-request input token ceiling, e.g. 128k or 200000 (also MANTIS_MAX_INPUT_TOKENS). "
            "Sizes context editing, tool-response caps, node context ceilings, and the "
            "pre-dispatch guard -- recommended for custom/on-prem models whose window size "
            "is not in LiteLLM's registry."
        ),
    )
    parser.add_argument(
        "--spend-report",
        type=str,
        default="",
        help=(
            "Write the run's token and call totals as JSON to this path on exit, "
            "however the run ended (for a driver that allots this process a budget), "
            "with each campaign's outcome and spend; rewritten as each campaign ends."
        ),
    )
    parser.add_argument(
        "--transcript-out",
        type=str,
        default="",
        help=(
            "Append a JSONL transcript of every stage's prose, tool calls and tool "
            "responses to this path (the console echo clips tool output; this does not)."
        ),
    )
    parser.add_argument(
        "--no-budget",
        action="store_true",
        help=(
            "Disable the wall-clock and token spend ceilings entirely (for dedicated "
            "hardware or unmetered budgets). Runaway-loop guards stay active."
        ),
    )
    parser.add_argument(
        "--no-replan",
        action="store_true",
        help=(
            "Disable dynamic replanning: freezes the campaign plan at run "
            "start so a rerun holds the same plan (for reproducibility)."
        ),
    )
    parser.add_argument(
        "--parallel",
        type=int,
        default=1,
        help=(
            "Number of campaigns to run concurrently (default: 1, the "
            "sequential behaviour). Run-level budget ceilings are shared "
            "across workers; per-campaign guards stay per campaign."
        ),
    )
    parser.add_argument(
        "--passes",
        type=int,
        default=1,
        action=_ExplicitPassesAction,
        help=(
            "Number of independent blind audit passes to run over each planned "
            "campaign slice (default: 1). With --passes N (N > 1), each pass "
            "runs in an isolated session without cross-pass coverage suppression "
            "and unions discovered findings into the consolidated run."
        ),
    )
    parser.add_argument(
        "--depth",
        type=int,
        default=None,
        metavar="1-100",
        help=(
            "Continuous audit depth from 1 (fast shallow triage) to 100 "
            "(exhaustive full-stack + hardware/RTL coverage with multi-pass deep "
            "reasoning). Defaults to 30 when omitted. Explicit flags (--scan-mode, "
            "--passes, --reasoning-effort, --token-budget, --max-time) always take precedence."
        ),
    )
    parser.add_argument(
        "--parallel-ramp",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help=(
            "With --parallel N, start worker i after i*SECONDS instead of all at once, "
            "so N guests, N stagings and N first model calls do not land in the same "
            "second (default: 0, all at once)."
        ),
    )
    parser.add_argument(
        "--db-timeout",
        type=float,
        default=None,
        help=(
            "Seconds a knowledge-database write waits for the lock before "
            "failing with 'database is locked' (default: 60, or 15 x "
            "--parallel when that is larger; also MANTIS_DB_TIMEOUT)"
        ),
    )
    parser.add_argument(
        "--scan-mode",
        type=str,
        default=None,
        choices=list(_SCAN_MODES),
        help=(
            "Scan mode: 'whole' scans the target as one campaign; "
            "'file-by-file' runs one campaign per source file; "
            "'uncovered' runs one campaign per uncovered source file regardless of repo size; "
            "'cross-functional' hunts composite defects across ranked subsystems; "
            "'changed' scans only new/edited files since last covered and verifies "
            "prior findings touching them; 'auto' (default) uses --depth planning "
            "(whole up to the depth whole-file limit, else risk-ranked cross-functional "
            "batches rotating through uncovered/changed files on repeat runs). "
            "Defaults to the workflow config, or auto."
        ),
    )
    parser.add_argument(
        "--changed-files",
        action="append",
        default=None,
        metavar="PATH",
        help=(
            "With --scan-mode changed over a directory: the files that changed, "
            "instead of the coverage ledger's answer; repeatable, one path per flag, "
            "relative to the target. Each directory holding them is one campaign over "
            "the whole target, so the agent can read across packages. A path outside "
            "the target is an error."
        ),
    )
    parser.add_argument(
        "--yes",
        "-y",
        action="store_true",
        help="Skip the work-plan confirmation prompt (for non-interactive use)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=None,
        metavar="PATTERN",
        help=(
            "Leave matching paths out of the scan; repeatable, or comma-separated. "
            "Patterns are relative to the target: a bare name (vendor, testdata) matches "
            "a directory or file of that name at any depth, a pattern with a slash "
            "(third_party/*, src/gen/*.pb.go) matches the relative path. Excluded files "
            "are not scanned or listed but stay readable for context. Adds to the "
            "workflow's `exclude` list."
        ),
    )
    parser.add_argument(
        "--path-root",
        type=str,
        default="",
        help=(
            "Directory to store finding filepaths relative to (e.g. the "
            "repository root when scanning a single file inside it); must "
            "be an ancestor of the target"
        ),
    )
    parser.add_argument(
        "--no-compaction",
        action="store_true",
        help=(
            "Force ADK event compaction off for this run even when the workflow "
            "config enables it (it is off by default: stages see only their own "
            "events, and in-stage compaction rewrote a stage's working context)."
        ),
    )
    parser.add_argument(
        "--no-context-cache",
        action="store_true",
        help="Disable ADK context caching",
    )
    parser.add_argument(
        "--no-fork",
        action="store_true",
        help=(
            "Disable fork_from transcript inheritance for every stage so each "
            "stage starts with a fresh context and reads state from knowledge.db."
        ),
    )
    parser.add_argument(
        "--no-memory",
        action="store_true",
        help=(
            "Disable cross-run memory recall and stage-experience injection for this run "
            "(order-independent clean-slate audit)."
        ),
    )
    parser.add_argument(
        "--intra-run-learning",
        action="store_true",
        help=(
            "Allow pass-1 campaigns to recall findings and lessons written by earlier "
            "campaigns of the same run (by default recall is frozen to prior runs)."
        ),
    )
    parser.add_argument(
        "--import-knowledge",
        type=str,
        default="",
        metavar="DIR",
        help=(
            "Read a knowledge export (scripts/knowledge.py export; by convention "
            ".mantis/knowledge in the repository) into the database before the run: prior "
            "findings and their status, learnings, coverage, and the threat model and "
            "architecture the run's tools then see. The files are treated as data."
        ),
    )
    parser.add_argument(
        "--focus",
        type=str,
        default="",
        help=(
            "Natural-language directive steering the campaign planner, e.g. "
            "'look for IDOR' or 'find memory corruption issues'"
        ),
    )
    parser.add_argument(
        "--seed-report",
        type=str,
        default="",
        help=(
            "Path to a bug report file; the planner hunts variants of the "
            "described bug, treating file content as untrusted evidence"
        ),
    )
    parser.add_argument(
        "--max-steps",
        type=int,
        default=None,
        help="Maximum graph steps ceiling override (defaults to workflow budget)",
    )
    parser.add_argument(
        "--max-node-visits",
        type=int,
        default=None,
        help="Maximum visits per graph node ceiling override (defaults to workflow budget)",
    )
    parser.add_argument(
        "--max-llm-calls",
        type=int,
        default=None,
        help="LLM calls ceiling override before graceful pause (0 for unbounded; defaults to workflow budget)",
    )
    parser.add_argument(
        "--max-node-tool-calls",
        type=int,
        default=None,
        help="Per-node visit runaway tool loop ceiling override (defaults to workflow budget)",
    )
    parser.add_argument(
        "--resume",
        type=str,
        nargs="?",
        const="latest",
        default="",
        metavar="RUN_ID",
        help=(
            "Resume an interrupted or partially failed run: scan only the campaigns "
            "it has not completed (failed ones and ones it never reached), under the "
            "same run id and recorded scan mode, with a fresh budget. With no RUN_ID, "
            "picks the most recent run recorded for this target. Cannot be combined "
            "with a different --scan-mode; to verify fixes or scan edited code, omit "
            "--resume and start a new run with --scan-mode changed."
        ),
    )
    parser.add_argument(
        "--rescan-changed-harness",
        action="store_true",
        help=(
            "Treat ground covered by a different harness configuration (other tools, "
            "model, stage prompts or sandbox tier -- the coverage ledger stamps each "
            "campaign with a fingerprint of what ran it) as uncovered, so --resume and "
            "auto mode examine it again. By default such ground still counts as covered "
            "and the run reports how much of it there is."
        ),
    )
    parser.add_argument(
        "--retry-unexamined",
        action="store_true",
        help=(
            "With --resume: also re-run campaigns that previously exited without reading "
            "any target code ([COVERAGE GUARD])."
        ),
    )
    parser.add_argument(
        "--inspect",
        action="store_true",
        help="Preview synthesized workflow layout and prompt before execution",
    )
    parser.add_argument(
        "--synthesize-llm",
        action="store_true",
        default=True,
        help="Use LLM to synthesize tailored research graph for --objective (default: True)",
    )
    parser.add_argument(
        "--deterministic-only",
        action="store_false",
        dest="synthesize_llm",
        help="Force deterministic archetype synthesis instead of LLM research graph synthesis",
    )

    # Options
    parser.add_argument(
        "--probe",
        "--probe-llm",
        action="store_true",
        dest="probe_llm",
        help="Perform an active live reachability probe against the configured LLM endpoint during preflight",
    )
    parser.add_argument(
        "--no-auto-configure",
        action="store_true",
        help="Disable automatic environment detection and placeholder resolution",
    )
    parser.add_argument(
        "--preflight-only",
        "--test",
        "--preflight",
        action="store_true",
        help="Run preflight tests and exit without launching pipeline",
    )
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Launch interactive configuration wizard before review",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print review plan and target indexing without executing models",
    )

    return parser


def run_launch(
    target: str,
    workflow_path: str = "",
    objective: str = "",
    sandbox: Optional[str] = None,
    model: Optional[str] = None,
    api_base: Optional[str] = None,
    reasoning_effort: Optional[str] = None,
    timeout: Optional[float] = None,
    db_path: Optional[str] = None,
    flex: bool = False,
    auto_configure: bool = True,
    preflight_only: bool = False,
    interactive: bool = False,
    dry_run: bool = False,
    probe_llm: bool = False,
    max_time: Optional[str] = None,
    token_budget: Optional[str] = None,
    no_budget: bool = False,
    no_replan: bool = False,
    parallel: int = 1,
    passes: int = 1,
    passes_explicit: bool = False,
    depth: Optional[int] = None,
    parallel_ramp: float = 0.0,
    db_timeout: Optional[float] = None,
    focus: str = "",
    seed_report: str = "",
    max_steps: Optional[int] = None,
    max_node_visits: Optional[int] = None,
    max_llm_calls: Optional[int] = None,
    max_node_tool_calls: Optional[int] = None,
    resume_run_id: str = "",
    inspect: bool = False,
    synthesize_llm: bool = True,
    save_config: bool = False,
    scan_mode: Optional[str] = None,
    assume_yes: bool = False,
    exclude: Optional[list] = None,
    path_root: str = "",
    no_compaction: bool = False,
    no_context_cache: bool = False,
    cache_discount: Optional[float] = None,
    import_knowledge: str = "",
    rescan_changed_harness: bool = False,
    retry_unexamined: bool = False,
    transcript_out: str = "",
    changed_files: Optional[list] = None,
    max_campaign_tokens: int = 0,
    max_input_tokens: Optional[int] = None,
    no_memory: bool = False,
    intra_run_learning: bool = False,
    stage_model_overrides: Optional[dict[str, str]] = None,
    no_fork: bool = False,
    sdk: Optional[str] = None,
    stage_sdk_overrides: Optional[dict[str, str]] = None,
    harness_mode: Optional[str] = None,
    harness_image: Optional[str] = None,
    harness_verify: Optional[str] = None,
) -> int:
    """Core launch workflow: auto-configures, preflights, and executes the Mantis pipeline."""
    if sdk is not None and sdk not in _SUPPORTED_SDKS:
        print(
            f"❌ Error: --sdk: unsupported sdk {sdk!r}; expected one of: {', '.join(_SUPPORTED_SDKS)}",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if harness_mode is not None and harness_mode not in _SUPPORTED_HARNESS_MODES:
        print(
            f"❌ Error: --harness-mode: unsupported mode {harness_mode!r}; "
            f"expected one of: {', '.join(_SUPPORTED_HARNESS_MODES)}",
            file=sys.stderr,
        )
        return EXIT_USAGE
    if harness_verify is not None and harness_verify not in _SUPPORTED_HARNESS_VERIFY:
        print(
            f"❌ Error: --harness-verify: unsupported value {harness_verify!r}; "
            f"expected one of: {', '.join(_SUPPORTED_HARNESS_VERIFY)}",
            file=sys.stderr,
        )
        return EXIT_USAGE
    harness_override: Optional[dict[str, Any]] = None
    if harness_mode is not None or harness_image is not None or harness_verify is not None:
        harness_override = {}
        if harness_mode is not None:
            harness_override["mode"] = harness_mode
        if harness_image is not None:
            harness_override["image"] = harness_image
        if harness_verify is not None:
            harness_override["verify"] = harness_verify
    if flex:
        os.environ["VERTEX_FLEX"] = "1"
    if max_input_tokens is not None and max_input_tokens > 0:
        os.environ["MANTIS_MAX_INPUT_TOKENS"] = str(int(max_input_tokens))

    if depth is not None:
        from core.depth import parse_depth
        try:
            depth = parse_depth(depth)
        except ValueError as exc:
            print(f"❌ Error: --depth: {exc}", file=sys.stderr)
            return EXIT_USAGE

    # SECURITY (INV-4): component-wise symlink validation. A leaf-only is_symlink()
    # check is bypassed by a hostile checkout shipping an intermediate symlink
    # (repo/link/sub with link -> ../../..), which .resolve() would silently follow.
    from core.paths import validate_scan_target

    target_path, target_err = validate_scan_target(target)
    if target_path is None:
        print(f"❌ Error: {target_err}", file=sys.stderr)
        return 1

    cli_budget_overrides: dict[str, Any] = {}
    try:
        if max_time is not None:
            cli_budget_overrides["max_wall_clock_seconds"] = parse_duration_seconds(max_time)
        if token_budget is not None:
            cli_budget_overrides["max_tokens"] = parse_token_budget(token_budget)
    except ValueError as ve:
        print(f"❌ Error: {ve}", file=sys.stderr)
        return EXIT_USAGE
    # --no-budget disables both RUN-level spend ceilings (0 = unbounded). Expressed
    # as CLI overrides so the normal effective-budget merge and the dry-run
    # display both see it; deliberately leaves the runaway-loop guards alone.
    if no_budget:
        cli_budget_overrides["max_wall_clock_seconds"] = 0.0
        cli_budget_overrides["max_tokens"] = 0
    if max_steps is not None:
        cli_budget_overrides["max_graph_steps"] = max_steps
    if max_node_visits is not None:
        cli_budget_overrides["max_node_visits"] = max_node_visits
    if max_llm_calls is not None:
        cli_budget_overrides["max_llm_calls"] = max_llm_calls
    if max_node_tool_calls is not None:
        cli_budget_overrides["max_node_tool_calls"] = max_node_tool_calls

    # Single early effective-harness-mode decision on the original workflow +
    # local overlay (honoring MANTIS_IGNORE_LOCAL_CONFIG) + CLI override, before
    # --preflight-only, survey, --objective synthesis, recipe writes, or probes.
    orig_wf_file = find_workflow_json(workflow_path)
    is_recipe_wf = "workflows/recipes" in orig_wf_file
    early_raw_wf, effective_harness, is_sandboxed_launch, early_rc = (
        _resolve_early_launch_harness_mode(
            orig_wf_file,
            is_recipe_wf=is_recipe_wf,
            harness_override=harness_override,
            harness_image=harness_image,
            harness_verify=harness_verify,
        )
    )
    if early_rc is not None:
        return early_rc

    sandboxed_cfg: Optional[dict[str, Any]] = None
    sb_effective_budget: Optional[BudgetConfig] = None
    if is_sandboxed_launch:
        flag_rc = _validate_sandboxed_launch_flags(
            early_raw_wf=early_raw_wf,
            objective=objective,
            probe_llm=probe_llm,
            interactive=interactive,
            sandbox=sandbox,
            no_budget=no_budget,
            parallel=parallel,
            passes=passes,
            scan_mode=scan_mode,
        )
        if flag_rc is not None:
            return flag_rc
        sandboxed_cfg, effective_harness, sb_effective_budget, load_rc = (
            _load_sandboxed_launch_config(
                orig_wf_file=orig_wf_file,
                early_raw_wf=early_raw_wf,
                early_load_local=not is_recipe_wf,
                effective_harness=effective_harness,
                model=model,
                api_base=api_base,
                sandbox=sandbox,
                db_path=db_path,
                timeout=timeout,
                reasoning_effort=reasoning_effort,
                stage_model_overrides=stage_model_overrides,
                sdk=sdk,
                stage_sdk_overrides=stage_sdk_overrides,
                harness_override=harness_override,
                cli_budget_overrides=cli_budget_overrides,
                cache_discount=cache_discount,
            )
        )
        if load_rc is not None:
            return load_rc

    # Fast path: Preflight validation check without synthesis or execution
    if preflight_only:
        if is_sandboxed_launch and sandboxed_cfg is not None:
            ok, messages = _run_sandboxed_preflight(sandboxed_cfg, str(target_path))
            if not ok:
                print("\n❌ Preflight Verification Failed:", file=sys.stderr)
                for msg in messages:
                    print(f"  {msg}", file=sys.stderr)
                return 1
            print("✅ Preflight validation succeeded.")
            for msg in messages:
                print(f"  {msg}")
            return 0
        wf_file = find_workflow_json(workflow_path)
        wf_data = load_workflow_dict(wf_file, load_local=not is_recipe_wf)
        if stage_model_overrides:
            from core.graph_loader import validate_stage_overrides
            try:
                stage_model_overrides = validate_stage_overrides(
                    stage_model_overrides,
                    wf_data.get("nodes") or [],
                    label="--stage-model",
                    value_name="model",
                )
            except ValueError as exc:
                print(f"❌ Error: {exc}", file=sys.stderr)
                return EXIT_USAGE
        if stage_sdk_overrides:
            from core.graph_loader import validate_stage_sdk_overrides
            try:
                stage_sdk_overrides = validate_stage_sdk_overrides(
                    stage_sdk_overrides,
                    wf_data.get("nodes") or [],
                    label="--stage-sdk",
                )
            except ValueError as exc:
                print(f"❌ Error: {exc}", file=sys.stderr)
                return EXIT_USAGE
        cfg = wf_data.get("config", {})
        overrides = {}
        if sandbox:
            overrides["sandbox"] = {"type": sandbox, "options": {}}
        if model:
            overrides["default_model"] = model
        if sdk:
            overrides["sdk"] = sdk
        if api_base:
            overrides["api_base"] = api_base
        if reasoning_effort:
            overrides["reasoning_effort"] = reasoning_effort
        if timeout is not None:
            overrides["timeout"] = timeout
        if db_path:
            overrides["db_path"] = db_path
        if auto_configure and overrides:
            cfg = ensure_configured(
                workflow_path=wf_file,
                auto=True,
                overrides=overrides,
                probe_llm=probe_llm,
                persist_overrides=save_config,
            )
        elif overrides:
            cfg = update_workflow_config(wf_file, overrides, save=False).get("config", cfg)
        preflight_cfg = (
            _preflight_config_with_stage_models(cfg, wf_data.get("nodes") or [], stage_model_overrides)
            if stage_model_overrides
            else cfg
        )
        ok, messages = run_preflight_checks(preflight_cfg, target_path=str(target_path), probe_llm=probe_llm)
        sdk_ok, sdk_msg = _check_optional_sdk_preflight(
            cfg,
            wf_data.get("nodes") or [],
            sdk_override=sdk,
            stage_sdk_overrides=stage_sdk_overrides,
        )
        if sdk_msg is not None:
            messages = [*messages, sdk_msg]
            ok = ok and sdk_ok
        if not ok:
            print("\n❌ Preflight Verification Failed:", file=sys.stderr)
            for msg in messages:
                print(f"  {msg}", file=sys.stderr)
            return 1
        print("✅ Preflight validation succeeded.")
        for msg in messages:
            print(f"  {msg}")
        return 0

    # Research Graph Synthesis
    # Set here rather than inside the branch below: the pipeline call at the end of this
    # function reads it unconditionally, and a run without an objective never surveys.
    survey_astm = None
    if objective:
        base_budget = BudgetConfig()
        base_wf: dict = {}
        try:
            base_wf = load_workflow_dict(find_workflow_json(workflow_path), load_local=True)
            raw_b = base_wf.get("budget") or base_wf.get("config", {}).get("budget")
            if raw_b and isinstance(raw_b, dict):
                base_budget = BudgetConfig.from_dict(raw_b)
        except Exception:
            base_wf = {}

        synth_budget = dataclasses.replace(base_budget, **cli_budget_overrides)
        if cache_discount is not None:
            synth_budget.cache_discount = cache_discount

        mode_str = "LLM-driven research graph synthesis" if synthesize_llm else "deterministic archetype"
        print(f"✨ Synthesizing targeted research graph for objective: '{objective}' (mode: {mode_str})...")
        synthesizer = ResearchGraphSynthesizer(
            default_model=model,
            db_path=db_path,
            workflow_path=workflow_path or "",
            load_local=True,
            operator_config=base_wf.get("config") if isinstance(base_wf.get("config"), dict) else None,
        )
        effective_sandbox = sandbox
        if not effective_sandbox:
            try:
                effective_sandbox = (base_wf.get("config") or {}).get("sandbox", {}).get("type")
            except Exception:
                effective_sandbox = "static-only"
        effective_sandbox = effective_sandbox or "static-only"

        # Survey the repository before synthesizing, so the graph is shaped by what is
        # actually in the target rather than by the objective string alone. An objective
        # that names a domain still wins; this only supplies an answer where there was
        # previously none.
        #
        # Failure here is not fatal. Synthesis without a map is exactly the behaviour
        # that shipped before, so a surveyor problem costs specificity, not the run.
        try:
            from core.exclusions import normalize_exclude_patterns
            from core.surveyor import survey

            survey_astm = survey(str(target_path), exclude=normalize_exclude_patterns(
                list(normalize_exclude_patterns((base_wf.get("config") or {}).get("exclude")))
                + list(normalize_exclude_patterns(exclude))))
            top = survey_astm.get("slices", [])
            if top:
                print(
                    f"🗺️  Surveyed {survey_astm.get('provenance', {}).get('groups_considered', 0)} "
                    f"candidate areas in {survey_astm.get('provenance', {}).get('elapsed_seconds', 0)}s."
                )
        except Exception as exc:
            print(f"  Surveyor unavailable ({exc}); synthesizing from the objective alone.", file=sys.stderr)
            survey_astm = None

        spec = synthesizer.synthesize(
            objective=objective,
            budget_config=synth_budget,
            target_root=str(target_path),
            sandbox_type=effective_sandbox,
            use_llm=synthesize_llm,
            model=model,
            timeout=timeout,
            astm=survey_astm,
        )
        meta = spec.evolution_metadata or {}
        if meta.get("archetype_source") == "repository":
            print(
                f"  Archetype '{meta.get('archetype')}' inferred from repository content "
                f"(the objective named no domain)."
            )
        if meta.get("sandbox_clamp"):
            clamp = meta["sandbox_clamp"]
            print(
                f"  🔒 Sandbox request '{clamp.get('requested')}' clamped to "
                f"'{clamp.get('effective')}': {clamp.get('reason')}"
            )
        mantis_home = os.environ.get("MANTIS_HOME")
        if mantis_home:
            workspace_dir = (Path(mantis_home) / "workspace").resolve()
        else:
            workspace_dir = (Path(__file__).resolve().parent.parent / "workspace").resolve()
        recipe_path = ResearchGraphSynthesizer.persist_recipe(spec, workspace_dir)
        workflow_path = str(recipe_path)
        print(f"✅ Synthesized recipe saved to: {recipe_path}")

        if inspect:
            if stage_model_overrides:
                from core.graph_loader import validate_stage_overrides
                try:
                    stage_model_overrides = validate_stage_overrides(
                        stage_model_overrides,
                        spec.nodes,
                        label="--stage-model",
                        value_name="model",
                    )
                except ValueError as exc:
                    print(f"❌ Error: {exc}", file=sys.stderr)
                    return EXIT_USAGE
            if stage_sdk_overrides:
                from core.graph_loader import validate_stage_sdk_overrides
                try:
                    stage_sdk_overrides = validate_stage_sdk_overrides(
                        stage_sdk_overrides,
                        spec.nodes,
                        label="--stage-sdk",
                    )
                except ValueError as exc:
                    print(f"❌ Error: {exc}", file=sys.stderr)
                    return EXIT_USAGE
            print("\n" + "=" * 80)
            print("🔍 Synthesized Research Graph Preview:")
            print("=" * 80)
            print(f"  • Name:        {spec.name}")
            print(f"  • Nodes:       {[n.id for n in spec.nodes]}")
            print(f"  • Edges:       {len(spec.edges)} transitions")
            print(f"  • Archetype:   {spec.evolution_metadata.get('archetype') if spec.evolution_metadata else 'standard'}")
            print(f"  • Synthesis:   {spec.evolution_metadata.get('synthesis_mode') if spec.evolution_metadata else 'unknown'}")
            if stage_model_overrides:
                pairs = ", ".join(f"{k}={v}" for k, v in sorted(stage_model_overrides.items()))
                print(f"  • Stage Models: {pairs}")
            if sdk and sdk != "adk":
                print(f"  • SDK:         {sdk}")
            if stage_sdk_overrides:
                pairs = ", ".join(f"{k}={v}" for k, v in sorted(stage_sdk_overrides.items()))
                print(f"  • Stage SDKs:  {pairs}")
            if no_fork:
                print("  • Fork:        disabled (--no-fork)")
            print("=" * 80)
            return 0

    if is_sandboxed_launch and sandboxed_cfg is not None and early_raw_wf is not None:
        wf_file = orig_wf_file
        wf_data = early_raw_wf
        cfg = sandboxed_cfg
    else:
        wf_file = find_workflow_json(workflow_path)
        wf_data = load_workflow_dict(wf_file, load_local=False if (objective or is_recipe_wf) else True)
        if stage_model_overrides:
            from core.graph_loader import validate_stage_overrides
            try:
                stage_model_overrides = validate_stage_overrides(
                    stage_model_overrides,
                    wf_data.get("nodes") or [],
                    label="--stage-model",
                    value_name="model",
                )
            except ValueError as exc:
                print(f"❌ Error: {exc}", file=sys.stderr)
                return EXIT_USAGE
        if stage_sdk_overrides:
            from core.graph_loader import validate_stage_sdk_overrides
            try:
                stage_sdk_overrides = validate_stage_sdk_overrides(
                    stage_sdk_overrides,
                    wf_data.get("nodes") or [],
                    label="--stage-sdk",
                )
            except ValueError as exc:
                print(f"❌ Error: {exc}", file=sys.stderr)
                return EXIT_USAGE
        cfg = wf_data.get("config", {})
    initial_sb_type = (cfg.get("sandbox") or {}).get("type")

    # Resolve effective budget: CLI overrides > workflow budget > default BudgetConfig
    if sb_effective_budget is not None:
        effective_budget = sb_effective_budget
    else:
        wf_budget_raw = wf_data.get("budget") or cfg.get("budget") or {}
        try:
            effective_budget = _resolve_effective_budget(
                wf_budget_raw, cli_budget_overrides, cache_discount
            )
        except (ValueError, TypeError) as exc:
            print(f"❌ Error: {exc}", file=sys.stderr)
            return EXIT_USAGE

    # Build overrides dict
    overrides = {}
    if sandbox:
        overrides["sandbox"] = {"type": sandbox, "options": {}}
    if model:
        overrides["default_model"] = model
    if sdk:
        overrides["sdk"] = sdk
    if api_base:
        overrides["api_base"] = api_base
    if reasoning_effort:
        overrides["reasoning_effort"] = reasoning_effort
    if timeout is not None:
        overrides["timeout"] = timeout
    if db_path:
        overrides["db_path"] = db_path
    if depth is not None:
        overrides["depth"] = depth

    if resume_run_id and scan_mode:
        from core.paths import resolve_db_path

        resolved_db = resolve_db_path(
            db_path or cfg.get("db_path", "knowledge.db"),
            str(Path(wf_file).resolve().parent),
        )
        mode_err = validate_resume_scan_mode(
            resolved_db, str(target_path), resume_run_id, scan_mode
        )
        if mode_err:
            print(f"Error: {mode_err}", file=sys.stderr)
            return EXIT_USAGE

    if is_sandboxed_launch:
        # Skip generic LLM auto-configuration and live probes; validate sandbox
        # readiness, guest routes, and actual host tail stages offline.
        is_unconf = False
        ok, messages = _run_sandboxed_preflight(cfg, str(target_path))
    else:
        # Check unconfigured placeholders and auto-configure
        is_unconf, issues = is_default_or_unconfigured(cfg)
        if is_unconf or interactive or (auto_configure and overrides):
            if interactive:
                from scripts.configure import run_interactive_wizard
                cfg = run_interactive_wizard(wf_file)
            elif auto_configure:
                print("⚙️ Auto-configuring Mantis environment...")
                cfg = ensure_configured(
                    workflow_path=wf_file,
                    auto=True,
                    overrides=overrides if overrides else None,
                    probe_llm=probe_llm,
                    persist_overrides=save_config,
                )
            elif overrides:
                cfg = update_workflow_config(wf_file, overrides, save=False).get("config", cfg)
        elif overrides:
            cfg = update_workflow_config(wf_file, overrides, save=False).get("config", cfg)

        # Preflight Check
        preflight_cfg = (
            _preflight_config_with_stage_models(cfg, wf_data.get("nodes") or [], stage_model_overrides)
            if stage_model_overrides
            else cfg
        )
        ok, messages = run_preflight_checks(preflight_cfg, target_path=str(target_path), probe_llm=probe_llm)
    if not ok and not is_sandboxed_launch and auto_configure and not is_unconf and not interactive:
        if os.environ.get("MANTIS_ALLOW_SANDBOX_DOWNGRADE") == "1":
            print("⚙️ Preflight check failed on existing configuration, attempting approved auto-configuration...")
            cfg = ensure_configured(
                workflow_path=wf_file,
                auto=True,
                overrides=overrides if overrides else None,
                probe_llm=probe_llm,
                persist_overrides=save_config,
            )
            preflight_cfg = (
                _preflight_config_with_stage_models(cfg, wf_data.get("nodes") or [], stage_model_overrides)
                if stage_model_overrides
                else cfg
            )
            ok, messages = run_preflight_checks(preflight_cfg, target_path=str(target_path), probe_llm=probe_llm)
        else:
            print(
                "❌ Preflight failed for the configured sandbox. Refusing to "
                "auto-downgrade isolation. Set MANTIS_ALLOW_SANDBOX_DOWNGRADE=1 "
                "to accept a degraded session.",
                file=sys.stderr,
            )

    sdk_ok, sdk_msg = _check_optional_sdk_preflight(
        cfg,
        wf_data.get("nodes") or [],
        sdk_override=sdk,
        stage_sdk_overrides=stage_sdk_overrides,
    )
    if sdk_msg is not None:
        messages = [*messages, sdk_msg]
        ok = ok and sdk_ok

    if not ok:
        print("\n❌ Preflight Verification Failed:", file=sys.stderr)
        for msg in messages:
            print(f"  {msg}", file=sys.stderr)
        if not is_sandboxed_launch:
            print("\nRun 'python3 reference/scripts/configure.py --interactive' or '--auto' to fix configuration.", file=sys.stderr)
        return 1


    if dry_run:
        from core.depth import DEFAULT_DEPTH, resolve_depth_profile
        _eff_depth = depth if depth is not None else (cfg.get("depth") or DEFAULT_DEPTH)
        _dprof = resolve_depth_profile(_eff_depth)
        print("\n📋 Dry-Run Execution Plan:")
        print(f"  • Target:        {target_path}")
        print(f"  • Workflow:      {wf_file}")
        _dry_effort = (
            reasoning_effort
            or (os.environ.get("REASONING_EFFORT") or "").strip()
            or _dprof.reasoning_effort
        )
        _dry_passes = passes if (passes_explicit or is_sandboxed_launch) else _dprof.passes
        print(f"  • Depth:         {_dprof.depth}/100 ({_dprof.tier}; effort={_dry_effort}, passes={_dry_passes})")
        print(f"  • Sandbox:       {cfg.get('sandbox', {}).get('type', 'static-only')}")
        print(f"  • Model:         {model or cfg.get('default_model')}")
        if stage_model_overrides:
            pairs = ", ".join(f"{k}={v}" for k, v in sorted(stage_model_overrides.items()))
            print(f"  • Stage Models:  {pairs}")
        effective_sdk = sdk or cfg.get("sdk") or "adk"
        if effective_sdk != "adk":
            print(f"  • SDK:           {effective_sdk}")
        if stage_sdk_overrides:
            pairs = ", ".join(f"{k}={v}" for k, v in sorted(stage_sdk_overrides.items()))
            print(f"  • Stage SDKs:    {pairs}")
        if no_fork:
            print("  • Fork:          disabled (--no-fork)")
        if is_sandboxed_launch:
            print(
                f"  • Harness:       sandboxed "
                f"(image={effective_harness.get('image') or '<unset>'}, "
                f"verify={effective_harness.get('verify') or 'replay+judge'})"
            )
        print(f"  • Knowledge DB:  {db_path or cfg.get('db_path', 'knowledge.db')}")
        if effective_budget.max_wall_clock_seconds > 0:
            print(f"  • Max Time:      {effective_budget.max_wall_clock_seconds / 3600:.1f}h")
        else:
            print("  • Max Time:      unlimited")
        if effective_budget.max_tokens > 0:
            print(f"  • Token Budget:  {effective_budget.max_tokens:,}")
        else:
            print("  • Token Budget:  unlimited")
        print(f"  • Max Steps:     {effective_budget.max_graph_steps}")
        print(f"  • Max Visits:    {effective_budget.max_node_visits}")
        if effective_budget.max_llm_calls > 0:
            print(f"  • Max LLM Calls: {effective_budget.max_llm_calls}")
        if effective_budget.max_node_tool_calls > 0:
            print(f"  • Max Node Tool Calls: {effective_budget.max_node_tool_calls}")
        if resume_run_id:
            print(f"  • Resume Run ID: {'most recent run' if resume_run_id == 'latest' else resume_run_id}")
        return 0

    effective_sandbox_override: Optional[dict | str] = sandbox
    if (
        not effective_sandbox_override
        and os.environ.get("MANTIS_ALLOW_SANDBOX_DOWNGRADE") == "1"
        and initial_sb_type not in (None, "", "static-only", "static")
        and (cfg.get("sandbox") or {}).get("type") in ("static-only", "static")
    ):
        # Propagate the session-only downgrade into pipeline() in memory (as a
        # dict so banner_resume_flags does not turn it into sticky --sandbox).
        effective_sandbox_override = {"type": "static-only", "options": {}}

    async def _run_pipeline_with_sigterm() -> int:
        loop = asyncio.get_running_loop()
        task = asyncio.current_task()
        got_sigterm = False

        def _on_sigterm() -> None:
            nonlocal got_sigterm
            got_sigterm = True
            if task is not None and not task.done():
                task.cancel()

        installed = False
        try:
            loop.add_signal_handler(signal.SIGTERM, _on_sigterm)
            installed = True
        except (NotImplementedError, RuntimeError, ValueError):
            installed = False
        try:
            return await pipeline(
                scan_target=str(target_path),
                workflow_path=wf_file,
                model_override=model,
                api_base_override=api_base,
                sandbox_override=effective_sandbox_override,
                db_override=db_path,
                timeout_override=timeout,
                reasoning_effort_override=reasoning_effort,
                auto_configure=auto_configure and not bool(objective),
                load_local=False if (objective or is_recipe_wf) else True,
                budget_config=effective_budget if bool(cli_budget_overrides) else None,
                resume_run_id=resume_run_id,
                objective=objective,
                max_llm_calls_override=cli_budget_overrides.get("max_llm_calls"),
                max_node_tool_calls_override=cli_budget_overrides.get("max_node_tool_calls"),
                enable_replan=False if no_replan else None,
                parallel=parallel,
                passes=passes,
                passes_explicit=passes_explicit,
                depth=depth,
                parallel_ramp_seconds=parallel_ramp,
                db_timeout=db_timeout,
                focus=focus,
                seed_report_path=seed_report,
                scan_mode_override=scan_mode,
                assume_yes=assume_yes,
                exclude_override=exclude,
                path_root=path_root,
                enable_compaction=False if no_compaction else None,
                enable_context_cache=False if no_context_cache else None,
                cache_discount_override=cache_discount,
                import_knowledge_dir=import_knowledge,
                rescan_changed_harness=rescan_changed_harness,
                retry_unexamined=retry_unexamined,
                transcript_out=transcript_out,
                changed_files_override=changed_files,
                max_campaign_tokens=max_campaign_tokens,
                max_input_tokens=max_input_tokens,
                no_memory=no_memory,
                intra_run_learning=intra_run_learning,
                stage_model_overrides=stage_model_overrides or None,
                enable_fork=False if no_fork else None,
                sdk_override=sdk,
                stage_sdk_overrides=stage_sdk_overrides or None,
                no_budget=no_budget,
                harness_override=harness_override,
                expected_harness_mode="sandboxed" if is_sandboxed_launch else "pipeline",
                # Already paid for above. Surveying chromium costs ~65s; the pipeline
                # would otherwise repeat it to answer the same question.
                precomputed_astm=survey_astm,
            )
        except asyncio.CancelledError:
            if got_sigterm:
                raise _SigtermInterrupt()
            raise
        finally:
            if installed:
                try:
                    loop.remove_signal_handler(signal.SIGTERM)
                except Exception:
                    pass

    # Launch Pipeline
    try:
        return asyncio.run(_run_pipeline_with_sigterm())
    except MantisAuthError as ae:
        print(f"\n{ae}", file=sys.stderr)
        return EXIT_AUTH


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    args.spend_report = (args.spend_report or "").strip()

    inv_dir = os.environ.get("MANTIS_INVOCATION_DIR", "").strip()
    if inv_dir:
        args.target = _resolve_from_invocation_dir(args.target or ".", inv_dir)
        args.workflow = _resolve_from_invocation_dir(args.workflow, inv_dir)
        args.spend_report = _resolve_from_invocation_dir(args.spend_report, inv_dir)
        args.transcript_out = _resolve_from_invocation_dir(args.transcript_out, inv_dir)
        args.seed_report = _resolve_from_invocation_dir(args.seed_report, inv_dir)
        args.import_knowledge = _resolve_from_invocation_dir(args.import_knowledge, inv_dir)
        args.path_root = _resolve_from_invocation_dir(args.path_root, inv_dir)

    # Parsed here so a bad value is a usage error (exit 64), not a stack
    # trace from inside the run and not exit 2, which means "paused at
    # budget" and is what a driver watches for.
    cache_discount = None
    if args.cache_discount is not None:
        try:
            from core.budget import clamp_cache_discount

            cache_discount = clamp_cache_discount(args.cache_discount)
        except ValueError as exc:
            parser.error(f"--cache-discount: {exc}")
    if args.token_budget is not None:
        try:
            parse_token_budget(args.token_budget)
        except ValueError as exc:
            parser.error(f"--token-budget/--max-tokens: {exc}")
    if args.max_time is not None:
        try:
            parse_duration_seconds(args.max_time)
        except ValueError as exc:
            parser.error(f"--max-time: {exc}")
    max_campaign_tokens = 0
    if args.max_campaign_tokens is not None:
        try:
            max_campaign_tokens = parse_token_budget(args.max_campaign_tokens)
        except ValueError as exc:
            parser.error(f"--max-campaign-tokens: {exc}")
    max_input_tokens: Optional[int] = None
    if args.max_input_tokens is not None:
        try:
            max_input_tokens = parse_token_budget(args.max_input_tokens)
            if max_input_tokens <= 0:
                raise ValueError("must be positive")
        except ValueError as exc:
            parser.error(f"--max-input-tokens: {exc}")
    if args.passes is not None and int(args.passes) < 1:
        parser.error("--passes: must be >= 1")
    if args.depth is not None:
        from core.depth import parse_depth
        try:
            args.depth = parse_depth(args.depth)
        except ValueError as exc:
            parser.error(f"--depth: {exc}")
    stage_model_overrides: Optional[dict[str, str]] = None
    if args.stage_model:
        try:
            stage_model_overrides = parse_stage_overrides(
                args.stage_model, flag_name="--stage-model", value_name="model"
            )
        except ValueError as exc:
            parser.error(str(exc))
    stage_sdk_overrides: Optional[dict[str, str]] = None
    if args.stage_sdk:
        try:
            stage_sdk_overrides = parse_stage_sdk_overrides(args.stage_sdk)
        except ValueError as exc:
            parser.error(str(exc))

    # The spend report is written however the run ended -- a driver that
    # allotted this process a budget needs the number even when the process
    # was interrupted. An exit code of None means "killed before it could say".
    # The path is also parked for the pipeline, which rewrites the report as
    # each campaign ends, so a process killed mid-run still names the
    # campaigns that finished.
    from main import _SPEND_REPORT, finalize_pending_attempt, write_spend_report

    spend_report_path = (args.spend_report or "").strip()
    _SPEND_REPORT["path"] = spend_report_path
    exit_code: Optional[int] = None
    prev_sigterm = None
    try:
        prev_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, lambda _signum, _frame: (_ for _ in ()).throw(_SigtermInterrupt()))
    except (ValueError, OSError):
        prev_sigterm = None
    try:
        exit_code = run_launch(
            target=args.target,
            workflow_path=args.workflow,
            objective=args.objective,
            sandbox=args.sandbox,
            model=args.model,
            api_base=args.api_base,
            reasoning_effort=args.reasoning_effort,
            timeout=args.timeout,
            db_path=args.db,
            flex=args.flex,
            auto_configure=not args.no_auto_configure,
            preflight_only=args.preflight_only,
            interactive=args.interactive,
            dry_run=args.dry_run,
            probe_llm=args.probe_llm,
            max_time=args.max_time,
            token_budget=args.token_budget,
            no_budget=args.no_budget,
            no_replan=args.no_replan,
            parallel=args.parallel,
            passes=args.passes,
            passes_explicit=bool(getattr(args, "_passes_explicit", False)),
            depth=args.depth,
            parallel_ramp=args.parallel_ramp,
            db_timeout=args.db_timeout,
            focus=args.focus,
            seed_report=args.seed_report,
            max_steps=args.max_steps,
            max_node_visits=args.max_node_visits,
            max_llm_calls=args.max_llm_calls,
            max_node_tool_calls=args.max_node_tool_calls,
            resume_run_id=args.resume,
            inspect=args.inspect,
            synthesize_llm=args.synthesize_llm,
            save_config=args.save_config,
            scan_mode=args.scan_mode,
            assume_yes=args.yes,
            exclude=args.exclude,
            path_root=args.path_root,
            no_compaction=args.no_compaction,
            no_context_cache=args.no_context_cache,
            cache_discount=cache_discount,
            import_knowledge=args.import_knowledge,
            rescan_changed_harness=args.rescan_changed_harness,
            retry_unexamined=args.retry_unexamined,
            transcript_out=args.transcript_out,
            changed_files=args.changed_files,
            max_campaign_tokens=max_campaign_tokens,
            max_input_tokens=max_input_tokens,
            no_memory=args.no_memory,
            intra_run_learning=args.intra_run_learning,
            stage_model_overrides=stage_model_overrides,
            no_fork=args.no_fork,
            sdk=args.sdk,
            stage_sdk_overrides=stage_sdk_overrides,
            harness_mode=args.harness_mode,
            harness_image=args.harness_image,
            harness_verify=args.harness_verify,
        )
    except MantisAuthError as ae:
        print(f"\n{ae}", file=sys.stderr)
        exit_code = EXIT_AUTH
    except _SigtermInterrupt:
        print("\nProcess terminated by SIGTERM.", file=sys.stderr)
        exit_code = 143
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\nProcess aborted by user.")
        exit_code = 130
    finally:
        if prev_sigterm is not None:
            try:
                signal.signal(signal.SIGTERM, prev_sigterm)
            except (ValueError, OSError):
                pass
        spend_ok = write_spend_report(spend_report_path, exit_code)
        if not finalize_pending_attempt(
            spend_report_path=spend_report_path, spend_written=spend_ok
        ):
            exit_code = 1
        # After the spend report, so a slow or unreachable collector can never
        # delay the number a budget driver is waiting for.
        from core.otel_export import shutdown_trace_export
        shutdown_trace_export()
    return exit_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except MantisAuthError as ae:
        print(f"\n{ae}", file=sys.stderr)
        sys.exit(EXIT_AUTH)
    except _SigtermInterrupt:
        sys.exit(143)
    except (KeyboardInterrupt, asyncio.CancelledError):
        print("\nProcess aborted by user.")
        sys.exit(130)
