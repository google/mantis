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

"""Isolated, zero-LLM-token S1 PoC and S2 patch replay for guest bundles."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
import inspect
import math
import os
from pathlib import Path
import shutil
import tempfile
import time
from typing import AbstractSet, Any, Callable, Mapping, Optional, Sequence

from core.context import RunContext, current_run_context
from core.database import (
    CLOSED_STATUSES,
    connect as db_connect,
    record_finding_patch,
    update_finding_status_by_id,
)
from core.environments.gvisor_launch import GvisorLaunchError
from core.environments.harness_transfer import GUEST_ID_RE, MAX_OUT_FILE_BYTES
from core.harness_bundle.diff import validate_patch_diff_headers
from core.harness_bundle.models import (
    BundleImportReport,
    BundleValidationError,
    EVIDENCE_ORIGIN_GUEST_POC,
    ImportedFinding,
    ReplayRecord,
    S1_ALLOWED_FROM_STATUSES,
    _is_real_dir,
    _read_regular_file_nofollow,
)
from core.llm_gateway import sanitize_egress_text, sanitize_egress_verbatim
from core.truncation import is_truncation_marker_present

__all__ = ["is_clean_replay_result", "replay_bundle"]

_CLOSED_STATUS_SET: frozenset[str] = frozenset(CLOSED_STATUSES)
_SANDBOX_FAILURE_MARKERS: tuple[str, ...] = (
    "SANDBOX-ERROR",
    "SANDBOX-UNAVAILABLE",
    "SANDBOX-TIMEOUT",
)
_MAX_REASON_CHARS: int = 2000


@dataclass(frozen=True)
class _ReplayConfig:
    root: Path
    target: Path
    pocs_dir: Path
    patches_dir: Path
    exec_files: AbstractSet[str]
    db_path: str
    run_id: str
    snapshot_tar: Path
    image_id: str
    deadline_monotonic: float
    runtime: str
    container_tool: Optional[str]
    memory: Optional[int]
    cpus: Optional[float]
    pids_limit: Optional[int]
    base_timeout: int
    clean_reg_cmd: str
    scope_path: Optional[str]
    campaign: Optional[str]
    pass_index: int
    env_factory: Optional[Callable[[], Any]]

    def remaining_seconds(self) -> float:
        return float(self.deadline_monotonic) - time.monotonic()

    def effective_timeout(self, rem: float) -> int:
        return max(1, min(self.base_timeout, int(math.ceil(rem))))

    def make_env(self, eff_timeout: int) -> Any:
        if self.env_factory is not None:
            return self.env_factory()
        from core.environments.gvisor_env import GvisorEnvironment

        return GvisorEnvironment(
            target_path=str(self.target),
            image=self.image_id,
            runtime=self.runtime,
            timeout_seconds=eff_timeout,
            container_tool=self.container_tool,
            workdir="/target",
            memory=self.memory,
            cpus=self.cpus,
            pids_limit=self.pids_limit,
            hardened=True,
            snapshot_tar=self.snapshot_tar,
        )


def is_clean_replay_result(result: Mapping[str, Any]) -> bool:
    """Checks the clean-replay predicate: not timed_out, not truncated,
    ran is True, not inconclusive, no SANDBOX-ERROR/SANDBOX-UNAVAILABLE/SANDBOX-TIMEOUT
    in raw/output, no EVIDENCE_TRUNCATED_PREFIX in evidence_reason."""
    if not isinstance(result, Mapping):
        return False
    if bool(result.get("timed_out", False)):
        return False
    if bool(result.get("truncated", False)):
        return False
    if result.get("ran") is not True:
        return False
    if bool(result.get("inconclusive", False)):
        return False
    if bool(result.get("interrupted", False)):
        return False

    from tools.sandbox_tools import EVIDENCE_TRUNCATED_PREFIX

    raw = str(result.get("raw") or "")
    output = str(result.get("output") or "")
    if raw.startswith("ERROR: Sandbox execution failed:"):
        return False
    if is_truncation_marker_present(raw) or is_truncation_marker_present(output):
        return False
    for marker in _SANDBOX_FAILURE_MARKERS:
        if marker in raw or marker in output:
            return False
    reason = str(result.get("evidence_reason") or "")
    if EVIDENCE_TRUNCATED_PREFIX in reason:
        return False
    return True


def _is_clean_regression_result(result: Any) -> bool:
    if result is None:
        return False
    exit_code = getattr(result, "exit_code", None)
    if not isinstance(exit_code, int) or isinstance(exit_code, bool) or exit_code != 0:
        return False
    if bool(getattr(result, "timed_out", False)):
        return False
    stdout = str(getattr(result, "stdout", "") or "")
    stderr = str(getattr(result, "stderr", "") or "")
    combined = stdout + stderr
    if is_truncation_marker_present(combined):
        return False
    for marker in _SANDBOX_FAILURE_MARKERS:
        if marker in combined:
            return False
    return True


def _clean_reason(text: Any) -> str:
    return sanitize_egress_text(str(text or "")).strip()[:_MAX_REASON_CHARS]


def _load_finding_statuses(
    db_path: str, run_id: str, finding_ids: Sequence[int]
) -> dict[int, str]:
    if not finding_ids:
        return {}
    conn = db_connect(db_path, readonly=True)
    try:
        out: dict[int, str] = {}
        ids = [int(fid) for fid in finding_ids]
        for offset in range(0, len(ids), 500):
            batch = ids[offset : offset + 500]
            placeholders = ",".join("?" for _ in batch)
            rows = conn.execute(
                f"SELECT id, status FROM findings WHERE run_id = ? AND id IN ({placeholders})",
                (run_id, *batch),
            ).fetchall()
            for row in rows:
                out[int(row[0])] = str(row[1] or "").strip().lower()
        return out
    finally:
        conn.close()


async def _close_env(env: Any) -> None:
    if env is None:
        return
    close_fn = getattr(env, "close", None)
    if close_fn is None:
        return
    res = close_fn()
    if inspect.isawaitable(res):
        await res


def _describe_unclean_result(result: Mapping[str, Any]) -> str:
    tags: list[str] = []
    if bool(result.get("timed_out", False)):
        tags.append("timed_out")
    if bool(result.get("truncated", False)):
        tags.append("truncated")
    if result.get("ran") is not True:
        tags.append("not_ran")
    if bool(result.get("inconclusive", False)):
        tags.append("inconclusive")
    if bool(result.get("interrupted", False)):
        tags.append("interrupted")
    raw = str(result.get("raw") or "")
    output = str(result.get("output") or "")
    if "truncated" not in tags and (
        is_truncation_marker_present(raw) or is_truncation_marker_present(output)
    ):
        tags.append("truncated")
    for marker in _SANDBOX_FAILURE_MARKERS:
        if marker in raw or marker in output:
            tags.append(marker)
    if raw.startswith("ERROR: Sandbox execution failed:"):
        tags.append("sandbox_exception")
    base = str(result.get("evidence_reason") or "").strip()
    suffix = f"unclean replay ({', '.join(tags)})" if tags else "unclean replay"
    return _clean_reason(f"{base} [{suffix}]" if base else suffix)


def _record_s2_patch(
    cfg: _ReplayConfig,
    *,
    fid: int,
    patch_diff: str,
    reattack_status: str,
    verified_evidence: bool,
    finding_evidence: Optional[dict[str, dict[str, Any]]],
    reason: str,
) -> tuple[str, str]:
    rec = record_finding_patch(
        cfg.db_path,
        fid,
        cfg.run_id,
        patch_diff,
        reattack_status=reattack_status,
        verified_evidence=verified_evidence,
        finding_evidence=finding_evidence,
        scope_path=cfg.scope_path,
        campaign=cfg.campaign,
        expected_status="dynamic_confirmed",
        evidence_origin=EVIDENCE_ORIGIN_GUEST_POC,
    )
    if rec is None:
        return "", _clean_reason(f"{reason} (patch not recorded: status/scope mismatch)")
    return str(rec.get("patch_status") or ""), _clean_reason(reason)


async def _run_s1_replay(
    cfg: _ReplayConfig,
    *,
    report: BundleImportReport,
    item: ImportedFinding,
    fid: int,
    poc_tar: Path,
    rem: float,
    run_sandbox_with_evidence: Callable[..., Any],
) -> tuple[bool, bool, str, dict[str, Any]]:
    """Runs S1 PoC replay in a fresh sandbox with no proxy and no DB artifacts."""
    try:
        s1_env = cfg.make_env(cfg.effective_timeout(rem))
    except GvisorLaunchError:
        raise
    except Exception as exc:
        return False, False, _clean_reason(f"S1 sandbox init failed: {exc}"), {}

    s1_clean = False
    s1_reproduced = False
    s1_reason = ""
    s1_ev: dict[str, Any] = {}
    s1_ctx = RunContext(
        jail_dir=str(cfg.target),
        db_path="",
        run_id="",
        sandbox=s1_env,
        active_node="reproducer",
    )
    tok = current_run_context.set(s1_ctx)
    try:
        s1_timeout_cm = asyncio.timeout(rem)
        try:
            async with s1_timeout_cm:
                await s1_env.stage_poc_tar(poc_tar, item.guest_id)
                s1_res = await run_sandbox_with_evidence(
                    item.run_command,
                    sink_symbol=item.sink_symbol,
                    finding_id=fid,
                )
        except GvisorLaunchError:
            raise
        except TimeoutError as exc:
            if s1_timeout_cm.expired():
                report.replay_skipped_deadline += 1
                s1_reason = "S1 replay interrupted: deadline exceeded"
            else:
                s1_reason = _clean_reason(f"S1 replay failed: {exc}")
        except Exception as exc:
            s1_reason = _clean_reason(f"S1 replay failed: {exc}")
        else:
            s1_clean = is_clean_replay_result(s1_res)
            s1_reproduced = bool(s1_res.get("evidence_present"))
            s1_ev = dict(s1_ctx.finding_evidence.get(str(fid)) or {})
            if s1_clean:
                s1_reason = _clean_reason(s1_res.get("evidence_reason") or "")
            else:
                s1_reason = _describe_unclean_result(s1_res)
    finally:
        current_run_context.reset(tok)
        await _close_env(s1_env)
    return s1_clean, s1_reproduced, s1_reason, s1_ev


def _promote_s1_finding(
    cfg: _ReplayConfig,
    *,
    fid: int,
    base_rec: ReplayRecord,
    s1_clean: bool,
    s1_reproduced: bool,
) -> tuple[ReplayRecord, bool, bool]:
    """Atomically promotes a clean S1 reproduction; returns ``(rec, promoted, dismissed)``."""
    s1_promoted = False
    if s1_clean and s1_reproduced:
        s1_promoted = bool(
            update_finding_status_by_id(
                cfg.db_path,
                fid,
                cfg.run_id,
                "dynamic_confirmed",
                scope_path=cfg.scope_path,
                campaign=cfg.campaign,
                pass_index=cfg.pass_index,
                note=f"evidence_origin={EVIDENCE_ORIGIN_GUEST_POC}",
                allowed_from_statuses=S1_ALLOWED_FROM_STATUSES,
                evidence_origin=EVIDENCE_ORIGIN_GUEST_POC,
            )
        )
        if not s1_promoted:
            cur_status = _load_finding_statuses(cfg.db_path, cfg.run_id, [fid]).get(fid, "")
            if cur_status in _CLOSED_STATUS_SET:
                return (
                    replace(
                        base_rec,
                        pre_replay_status=cur_status,
                        dismissed=True,
                        replay_observed=True,
                    ),
                    False,
                    True,
                )
    return replace(base_rec, dismissed=False, s1_promoted=s1_promoted), s1_promoted, False


def _load_and_validate_patch(
    cfg: _ReplayConfig,
    *,
    fid: int,
    guest_id: str,
    base_rec: ReplayRecord,
) -> tuple[Optional[tuple[str, str, bool]], Optional[ReplayRecord]]:
    """Loads, scrubs, and validates a guest patch diff before launching S2."""
    patch_path = cfg.patches_dir / f"{guest_id}.diff"
    patch_redacted = False
    try:
        if not _is_real_dir(cfg.patches_dir):
            raise BundleValidationError("patches directory is missing or not a real directory")
        raw_patch_bytes = _read_regular_file_nofollow(patch_path, max_bytes=MAX_OUT_FILE_BYTES)
        raw_diff = raw_patch_bytes.decode("utf-8", errors="strict")
        scrubbed_diff = sanitize_egress_verbatim(raw_diff)
        patch_redacted = scrubbed_diff != raw_diff
        validate_patch_diff_headers(raw_diff)
    except (OSError, UnicodeDecodeError, BundleValidationError) as exc:
        # Never persist an unreadable or header-rejected diff to the DB.
        s2_patch_status, s2_reason = _record_s2_patch(
            cfg,
            fid=fid,
            patch_diff="",
            reattack_status="incomplete",
            verified_evidence=False,
            finding_evidence=None,
            reason=f"patch rejected before S2: {exc}",
        )
        return None, replace(
            base_rec,
            s2_attempted=True,
            s2_clean=False,
            s2_patch_status=s2_patch_status,
            s2_reason=s2_reason,
            patch_redacted=patch_redacted,
        )

    persist_diff = scrubbed_diff
    if patch_redacted:
        try:
            validate_patch_diff_headers(scrubbed_diff)
        except BundleValidationError:
            persist_diff = ""
    return (raw_diff, persist_diff, patch_redacted), None


async def _run_s2_sandbox(
    cfg: _ReplayConfig,
    *,
    report: BundleImportReport,
    item: ImportedFinding,
    fid: int,
    poc_tar: Path,
    raw_diff: str,
    s1_ev: Mapping[str, Any],
    rem2: float,
    apply_patch: Callable[..., Any],
    run_sandbox_with_evidence: Callable[..., Any],
) -> tuple[bool, bool, str, dict[str, Any], Optional[bool]]:
    """Applies ``raw_diff``, runs optional regression tests, and replays the PoC."""
    try:
        s2_env = cfg.make_env(cfg.effective_timeout(rem2))
    except GvisorLaunchError:
        raise
    except Exception as exc:
        return False, False, f"S2 sandbox init failed: {exc}", {}, None

    s2_poc_clean = False
    s2_bypassed = False
    s2_reason = ""
    s2_ev: dict[str, Any] = {}
    regression_passed: Optional[bool] = None
    s2_ctx = RunContext(
        jail_dir=str(cfg.target),
        db_path="",
        run_id="",
        sandbox=s2_env,
        active_node="patcher",
        sandbox_executed=True,
        patch_applied=False,
        finding_evidence={str(fid): dict(s1_ev)},
    )
    tok2 = current_run_context.set(s2_ctx)
    try:
        s2_timeout_cm = asyncio.timeout(rem2)
        s2_deadline_hit = False
        try:
            async with s2_timeout_cm:
                patch_out = await apply_patch(raw_diff)
                patch_ok = (
                    (patch_out == "exit=0" or patch_out.startswith("exit=0\n"))
                    and s2_ctx.patch_applied is True
                    and not any(m in patch_out for m in _SANDBOX_FAILURE_MARKERS)
                )
                if not patch_ok:
                    s2_reason = f"apply_patch failed: {patch_out}"
                else:
                    if cfg.clean_reg_cmd:
                        rem_reg = cfg.remaining_seconds()
                        if not math.isfinite(rem_reg) or rem_reg <= 0.0:
                            s2_deadline_hit = True
                            raise TimeoutError("deadline exceeded before regression test")
                        reg_res = await s2_env.execute(
                            cfg.clean_reg_cmd, timeout=cfg.effective_timeout(rem_reg)
                        )
                        regression_passed = _is_clean_regression_result(reg_res)
                        rem_poc = cfg.remaining_seconds()
                        if not math.isfinite(rem_poc) or rem_poc <= 0.0:
                            s2_deadline_hit = True
                            raise TimeoutError("deadline exceeded before S2 PoC replay")

                    await s2_env.stage_poc_tar(poc_tar, item.guest_id)
                    s2_res = await run_sandbox_with_evidence(
                        item.run_command,
                        sink_symbol=item.sink_symbol,
                        finding_id=fid,
                    )
                    s2_ev = dict(s2_ctx.finding_evidence.get(str(fid)) or {})
                    s2_poc_clean = is_clean_replay_result(s2_res)
                    s2_bypassed = bool(
                        s2_res.get("evidence_present")
                        or (s2_ev.get("reattacked") and s2_ev.get("reattack_present"))
                    )
                    s2_reason = (
                        str(s2_res.get("evidence_reason") or "")
                        if s2_poc_clean
                        else _describe_unclean_result(s2_res)
                    )
                    if regression_passed is False:
                        s2_reason = (
                            f"{s2_reason} [regression_test_cmd failed or unclean]"
                        ).strip()
        except GvisorLaunchError:
            raise
        except TimeoutError as exc:
            s2_poc_clean = False
            s2_bypassed = False
            if s2_deadline_hit or s2_timeout_cm.expired():
                report.replay_skipped_deadline += 1
                s2_reason = "S2 replay interrupted: deadline exceeded"
            else:
                s2_reason = f"S2 replay failed: {exc}"
        except Exception as exc:
            s2_poc_clean = False
            s2_bypassed = False
            s2_reason = f"S2 replay failed: {exc}"
    finally:
        current_run_context.reset(tok2)
        await _close_env(s2_env)
    return s2_poc_clean, s2_bypassed, s2_reason, s2_ev, regression_passed


def _record_s2_outcome(
    cfg: _ReplayConfig,
    *,
    fid: int,
    base_rec: ReplayRecord,
    persist_diff: str,
    patch_redacted: bool,
    s2_poc_clean: bool,
    s2_bypassed: bool,
    s2_reason: str,
    s2_ev: Mapping[str, Any],
    regression_passed: Optional[bool],
) -> ReplayRecord:
    """Classifies an S2 replay result, persists the scrubbed diff, and builds the record."""
    s2_clean = bool(s2_poc_clean and regression_passed is not False)
    ev_ready = bool(
        s2_ev.get("reproduced")
        and s2_ev.get("reattacked")
        and not s2_ev.get("reattack_present")
        and s2_ev.get("ran") is not False
        and not s2_ev.get("last_reattack_inconclusive")
    )
    if s2_poc_clean and s2_bypassed:
        reattack_status = "bypassed"
        verified_evidence = False
        finding_evidence: Optional[dict[str, dict[str, Any]]] = {str(fid): dict(s2_ev)}
        reason = s2_reason or "patch bypassed during S2 replay"
    elif s2_clean and not s2_bypassed and not patch_redacted and ev_ready:
        reattack_status = "failed_to_bypass"
        verified_evidence = True
        finding_evidence = {str(fid): dict(s2_ev)}
        reason = s2_reason or "patch blocked PoC cleanly in S2 replay"
    else:
        if patch_redacted and s2_clean and not s2_bypassed:
            s2_reason = (
                f"{s2_reason} [patch_redacted: stored diff differs from applied diff]"
            ).strip()
        if patch_redacted and not persist_diff:
            s2_reason = f"{s2_reason} [scrubbed diff omitted: invalid headers]".strip()
        reattack_status = "incomplete"
        verified_evidence = False
        finding_evidence = None
        reason = s2_reason or "S2 verification incomplete"

    s2_patch_status, recorded_reason = _record_s2_patch(
        cfg,
        fid=fid,
        patch_diff=persist_diff,
        reattack_status=reattack_status,
        verified_evidence=verified_evidence,
        finding_evidence=finding_evidence,
        reason=reason,
    )
    return replace(
        base_rec,
        s2_attempted=True,
        s2_clean=s2_clean,
        s2_patch_status=s2_patch_status,
        s2_reason=recorded_reason,
        patch_redacted=patch_redacted,
        regression_passed=regression_passed,
    )


async def _replay_s2(
    cfg: _ReplayConfig,
    *,
    report: BundleImportReport,
    item: ImportedFinding,
    fid: int,
    poc_tar: Path,
    base_rec: ReplayRecord,
    s1_ev: Mapping[str, Any],
    apply_patch: Callable[..., Any],
    run_sandbox_with_evidence: Callable[..., Any],
) -> ReplayRecord:
    """Runs S2 patch validation, sandbox replay, and guarded DB persistence."""
    rem2 = cfg.remaining_seconds()
    if not math.isfinite(rem2) or rem2 <= 0.0:
        report.replay_skipped_deadline += 1
        return replace(base_rec, s2_attempted=False, s2_reason="S2 skipped: deadline exceeded")

    loaded, rejected_rec = _load_and_validate_patch(
        cfg, fid=fid, guest_id=item.guest_id, base_rec=base_rec
    )
    if loaded is None:
        assert rejected_rec is not None
        return rejected_rec
    raw_diff, persist_diff, patch_redacted = loaded

    s2_poc_clean, s2_bypassed, s2_reason, s2_ev, regression_passed = await _run_s2_sandbox(
        cfg,
        report=report,
        item=item,
        fid=fid,
        poc_tar=poc_tar,
        raw_diff=raw_diff,
        s1_ev=s1_ev,
        rem2=rem2,
        apply_patch=apply_patch,
        run_sandbox_with_evidence=run_sandbox_with_evidence,
    )
    return _record_s2_outcome(
        cfg,
        fid=fid,
        base_rec=base_rec,
        persist_diff=persist_diff,
        patch_redacted=patch_redacted,
        s2_poc_clean=s2_poc_clean,
        s2_bypassed=s2_bypassed,
        s2_reason=s2_reason,
        s2_ev=s2_ev,
        regression_passed=regression_passed,
    )


async def _replay_ordered_candidates(
    cfg: _ReplayConfig,
    report: BundleImportReport,
    ordered: Sequence[ImportedFinding],
) -> None:
    tmp_dir: Optional[str] = None
    try:
        for idx, item in enumerate(ordered):
            rem = cfg.remaining_seconds()
            if not math.isfinite(rem) or rem <= 0.0:
                report.replay_skipped_deadline += len(ordered) - idx
                break

            assert item.finding_id is not None
            fid = int(item.finding_id)
            pre_status = _load_finding_statuses(cfg.db_path, cfg.run_id, [fid]).get(fid, "")
            dismissed = pre_status in _CLOSED_STATUS_SET
            base_rec = ReplayRecord(
                guest_id=item.guest_id,
                finding_id=fid,
                pre_replay_status=pre_status,
                dismissed=dismissed,
                s1_clean=False,
                s1_reproduced=False,
                s1_promoted=False,
                s1_reason="",
            )

            poc_dir = cfg.pocs_dir / item.guest_id
            if (
                not _is_real_dir(cfg.root)
                or not _is_real_dir(cfg.pocs_dir)
                or not _is_real_dir(poc_dir)
            ):
                report.replays.append(
                    replace(base_rec, s1_reason="PoC directory is missing or not a real directory")
                )
                continue

            if tmp_dir is None:
                tmp_dir = tempfile.mkdtemp(prefix="mantis-wh-poc-")
                os.chmod(tmp_dir, 0o700)
            poc_tar = Path(tmp_dir) / f"{item.guest_id}.tar"

            try:
                from core.environments.harness_transfer import build_poc_tar

                build_poc_tar(poc_dir, item.guest_id, poc_tar, exec_files=cfg.exec_files)
            except Exception as exc:
                report.replays.append(
                    replace(base_rec, s1_reason=_clean_reason(f"failed to build PoC tar: {exc}"))
                )
                continue

            from tools.sandbox_tools import apply_patch, run_sandbox_with_evidence

            # --- S1: fresh PoC replay (no proxy, no DB artifacts) ---
            rem = cfg.remaining_seconds()
            if not math.isfinite(rem) or rem <= 0.0:
                report.replay_skipped_deadline += len(ordered) - idx
                break
            s1_clean, s1_reproduced, s1_reason, s1_ev = await _run_s1_replay(
                cfg,
                report=report,
                item=item,
                fid=fid,
                poc_tar=poc_tar,
                rem=rem,
                run_sandbox_with_evidence=run_sandbox_with_evidence,
            )
            base_rec = replace(
                base_rec, s1_clean=s1_clean, s1_reproduced=s1_reproduced, s1_reason=s1_reason
            )
            if dismissed:
                report.replays.append(
                    replace(
                        base_rec,
                        dismissed=True,
                        replay_observed=bool(s1_clean and s1_reproduced),
                    )
                )
                continue

            base_rec, s1_promoted, now_dismissed = _promote_s1_finding(
                cfg, fid=fid, base_rec=base_rec, s1_clean=s1_clean, s1_reproduced=s1_reproduced
            )
            if now_dismissed or not (s1_clean and s1_reproduced and s1_promoted and item.has_patch):
                report.replays.append(base_rec)
                continue

            # --- S2: fresh patch replay (apply raw diff before stage_poc_tar) ---
            report.replays.append(
                await _replay_s2(
                    cfg,
                    report=report,
                    item=item,
                    fid=fid,
                    poc_tar=poc_tar,
                    base_rec=base_rec,
                    s1_ev=s1_ev,
                    apply_patch=apply_patch,
                    run_sandbox_with_evidence=run_sandbox_with_evidence,
                )
            )
    finally:
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)


async def replay_bundle(
    *,
    report: BundleImportReport,
    bundle_dir: Path,
    exec_files: AbstractSet[str],
    db_path: str,
    run_id: str,
    target_path: Path,
    snapshot_tar: Path,
    image_id: str,
    deadline_monotonic: float,
    runtime: str = "runsc",
    container_tool: Optional[str] = None,
    memory: Optional[int] = None,
    cpus: Optional[float] = None,
    pids_limit: Optional[int] = None,
    timeout_seconds: int = 30,
    regression_test_cmd: Optional[str] = None,
    scope_path: Optional[str] = None,
    campaign: Optional[str] = None,
    pass_index: int = 1,
    env_factory: Optional[Callable[[], Any]] = None,  # tests only; returns GvisorEnvironment-like
) -> BundleImportReport:
    """Replays newly inserted guest PoCs (S1) and patches (S2) in fresh sandboxes.

    Runs non-dismissed findings first and dismissed findings last until
    ``deadline_monotonic``. Uses a fresh ``RunContext`` with ``db_path=""`` and
    ``run_id=""`` for every S1 and S2 so zero artifacts or PoC scaffolds are
    persisted, and applies atomic source-status guards on DB promotion.

    If ``GvisorLaunchError`` is raised during S1 or S2 (after ``env.close()``)
    or ``env.close()`` raises during S1 or S2 teardown, ``current_run_context``
    is restored and the temporary PoC tar directory is removed, and the error
    stops the replay loop and propagates immediately (no further sandboxes are
    launched). Previously completed ``ReplayRecord`` entries remain intact on
    ``report.replays``; no record is appended for the in-progress candidate (and
    if S2 fails after S1 promoted the row, S2's patch is not recorded).
    Callers must catch launch/teardown failures and treat replay as incomplete.
    """
    candidates = [
        item
        for item in report.imported
        if item.status == "inserted"
        and item.finding_id is not None
        and item.has_poc
        and bool(item.run_command.strip())
        and GUEST_ID_RE.fullmatch(item.guest_id) is not None
    ]
    if not candidates:
        return report

    root = Path(bundle_dir)
    cfg = _ReplayConfig(
        root=root,
        target=Path(target_path),
        pocs_dir=root / "pocs",
        patches_dir=root / "patches",
        exec_files=exec_files,
        db_path=db_path,
        run_id=run_id,
        snapshot_tar=snapshot_tar,
        image_id=image_id,
        deadline_monotonic=deadline_monotonic,
        runtime=runtime,
        container_tool=container_tool,
        memory=memory,
        cpus=cpus,
        pids_limit=pids_limit,
        base_timeout=max(1, int(timeout_seconds)),
        clean_reg_cmd=regression_test_cmd.strip() if isinstance(regression_test_cmd, str) else "",
        scope_path=scope_path,
        campaign=campaign,
        pass_index=pass_index,
        env_factory=env_factory,
    )

    initial_statuses = _load_finding_statuses(
        db_path, run_id, [int(item.finding_id) for item in candidates if item.finding_id is not None]
    )
    ordered = sorted(
        candidates,
        key=lambda item: (
            1
            if initial_statuses.get(int(item.finding_id or 0), "") in _CLOSED_STATUS_SET
            else 0
        ),
    )
    await _replay_ordered_candidates(cfg, report, ordered)
    return report
