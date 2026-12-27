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

"""Attempt artifact directories, pending markers, and guest input staging.

Enforces ``O_NOFOLLOW`` / ``0600`` private file creation, symlink-free
``pending`` marker scanning, target-containment rejection, short-path ``0700``
temp directories for Unix domain sockets, and sanitized prior-finding loading.
"""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
from typing import Any, Mapping, Optional, Sequence

from core.database import mark_harness_attempt_pending, read_findings
from core.environments.harness import DEFAULT_GUEST_PORT
from core.environments.harness_transfer import build_readonly_tar
from core.harness_runner.contract import (
    ATTEMPT_ID_RE,
    AttemptPaths,
    MAX_UDS_PATH_BYTES,
    build_finding_schema,
    build_task_payload,
)
from core.llm_gateway import sanitize_egress_data
from core.paths import validate_data_path


def _write_new_private_file(path: Path, data: bytes, *, fsync: bool = False) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        try:
            fh = os.fdopen(fd, "wb")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with fh:
            fh.write(data)
            fh.flush()
            if fsync:
                os.fsync(fh.fileno())
        if fsync:
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
            try:
                dir_fd = os.open(str(path.parent), dir_flags)
            except OSError:
                dir_fd = -1
            if dir_fd >= 0:
                try:
                    os.fsync(dir_fd)
                except OSError:
                    pass
                finally:
                    os.close(dir_fd)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(str(path))
        raise


def find_pending_markers(base_dir: Path, run_id: Optional[str] = None) -> list[Path]:
    """Scans ``<base_dir>/harness/*/pending`` without following symlinks.

    If ``run_id`` is set, matches only directories named
    ``<run_id>-<16 lowercase hex>``. A missing ``harness/`` root returns ``[]``.
    A symlink or unreadable entry at ``pending`` is treated as present/blocking.
    Any other inspection failure (including non-directory/symlinked roots or
    matching attempt dirs, stat errors, and partial ``scandir`` errors) raises
    ``OSError`` so callers fail closed.
    """
    harness_dir = Path(base_dir) / "harness"
    try:
        st = os.lstat(str(harness_dir))
    except FileNotFoundError:
        return []
    if stat.S_ISLNK(st.st_mode):
        raise OSError(errno.ELOOP, f"Refusing symlinked harness directory: {harness_dir}")
    if not stat.S_ISDIR(st.st_mode):
        raise OSError(errno.ENOTDIR, f"Harness marker root is not a directory: {harness_dir}")

    prefix = f"{run_id}-" if run_id is not None else ""
    found: list[Path] = []
    with os.scandir(str(harness_dir)) as it:
        for entry in it:
            if run_id is not None:
                if not entry.name.startswith(prefix):
                    continue
                suffix = entry.name[len(prefix) :]
                if ATTEMPT_ID_RE.fullmatch(suffix) is None:
                    continue
            if entry.is_symlink():
                raise OSError(
                    errno.ELOOP,
                    f"Refusing symlinked harness attempt entry: {entry.path}",
                )
            if not entry.is_dir(follow_symlinks=False):
                continue
            pending = Path(entry.path) / "pending"
            try:
                os.lstat(str(pending))
            except FileNotFoundError:
                continue
            except OSError:
                # Fail closed: unreadable entry is treated as blocking.
                found.append(pending)
                continue
            found.append(pending)
    return sorted(found)


def _is_inside_target(candidate: Path, target_real: Path) -> bool:
    cand_real = Path(os.path.realpath(str(candidate)))
    if cand_real == target_real:
        return True
    try:
        cand_real.relative_to(target_real)
        return True
    except ValueError:
        return False


def resolve_artifact_paths(
    *,
    resolved_db: str,
    spend_report_path: str,
    target_real: Path,
    run_id: str,
    attempt_id: str,
) -> AttemptPaths:
    """Validates and returns attempt artifact paths outside ``target_real``."""
    clean_sr = str(spend_report_path or "").strip()
    if clean_sr:
        validated_sr, err = validate_data_path(clean_sr)
        if validated_sr is None:
            raise ValueError(f"Invalid spend_report_path: {err}")
        base_dir = validated_sr.parent
    else:
        base_dir = Path(resolved_db).parent

    validated_base, err = validate_data_path(base_dir)
    if validated_base is None:
        raise ValueError(f"Invalid artifact base directory: {err}")

    harness_root = validated_base / "harness"
    validated_hr, err = validate_data_path(harness_root)
    if validated_hr is None:
        raise ValueError(f"Invalid harness artifact directory: {err}")
    if os.path.islink(str(harness_root)):
        raise ValueError(f"Refusing symlinked harness directory: {harness_root}")
    try:
        hr_st = os.lstat(str(harness_root))
        if stat.S_ISLNK(hr_st.st_mode) or not stat.S_ISDIR(hr_st.st_mode):
            raise ValueError(f"Harness artifact path is not a real directory: {harness_root}")
    except FileNotFoundError:
        pass

    attempt_dir = harness_root / f"{run_id}-{attempt_id}"
    validated_ad, err = validate_data_path(attempt_dir)
    if validated_ad is None:
        raise ValueError(f"Invalid attempt artifact directory: {err}")
    if os.path.islink(str(attempt_dir)):
        raise ValueError(f"Refusing symlinked attempt directory: {attempt_dir}")

    if _is_inside_target(harness_root, target_real) or _is_inside_target(
        attempt_dir, target_real
    ):
        raise ValueError(
            f"Harness artifact directory must lie outside scan target {target_real}."
        )
    return AttemptPaths.from_dirs(validated_base, harness_root, attempt_dir)


def create_attempt_dir(harness_root: Path, attempt_dir: Path) -> None:
    """Creates a user-owned, non-symlinked ``0700`` attempt directory."""
    harness_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    hr_st = os.lstat(str(harness_root))
    if stat.S_ISLNK(hr_st.st_mode) or not stat.S_ISDIR(hr_st.st_mode):
        raise ValueError(f"Refusing symlinked/non-directory harness root: {harness_root}")
    if hr_st.st_uid != os.geteuid():
        raise ValueError(
            f"Refusing harness root not owned by current user: {harness_root} "
            f"(uid={hr_st.st_uid}, expected={os.geteuid()})"
        )
    if stat.S_IMODE(hr_st.st_mode) & 0o022:
        raise ValueError(
            f"Refusing group/world-writable harness root: {harness_root} "
            f"(mode={oct(stat.S_IMODE(hr_st.st_mode))})"
        )
    if os.path.islink(str(attempt_dir)):
        raise ValueError(f"Refusing symlinked attempt directory: {attempt_dir}")
    attempt_dir.mkdir(mode=0o700, exist_ok=False)
    ad_st = os.lstat(str(attempt_dir))
    if stat.S_ISLNK(ad_st.st_mode) or not stat.S_ISDIR(ad_st.st_mode):
        raise ValueError(f"Refusing symlinked/non-directory attempt dir: {attempt_dir}")


def create_short_temp_dir(target_real: Path) -> Path:
    """Creates a 0o700 temp dir outside ``target_real`` with UDS paths < 108 B."""
    for parent in (None, "/tmp"):
        if parent is not None and not os.path.isdir(parent):
            continue
        raw = tempfile.mkdtemp(prefix="mantis-wh-", dir=parent)
        try:
            os.chmod(raw, 0o700)
            cand = Path(os.path.realpath(raw))
            sock_len = max(
                len(os.fsencode(cand / "guest.sock")),
                len(os.fsencode(cand / "fwd.sock")),
            )
            if sock_len < MAX_UDS_PATH_BYTES and not _is_inside_target(cand, target_real):
                return cand
        except BaseException:
            shutil.rmtree(raw, ignore_errors=True)
            raise
        shutil.rmtree(raw, ignore_errors=True)
    raise RuntimeError(
        "Could not create a 0700 temp directory outside the scan target with "
        f"Unix socket path length < {MAX_UDS_PATH_BYTES} bytes."
    )


def load_prior_findings(
    resolved_db: str, run_id: str, target_real: Path
) -> list[dict[str, Any]]:
    """Loads and egress-sanitizes prior findings for a resumed sandboxed run."""
    if not os.path.exists(resolved_db):
        return []
    try:
        rows = read_findings(resolved_db, run_id=run_id)
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc).lower():
            return []
        raise
    target_prefix = str(target_real if target_real.is_dir() else target_real.parent)
    out: list[dict[str, Any]] = []
    for row in rows:
        fp = str(row.get("filepath") or "")
        if fp and os.path.isabs(fp):
            try:
                fp = str(Path(fp).relative_to(target_prefix))
            except ValueError:
                fp = Path(fp).name
        raw_lines = row.get("line_numbers")
        lines = (
            [int(x) for x in raw_lines if isinstance(x, int) and not isinstance(x, bool)]
            if isinstance(raw_lines, list)
            else []
        )
        item = {
            "id": row.get("id"),
            "title": str(row.get("title") or ""),
            "severity": str(row.get("severity") or ""),
            "filepath": fp,
            "line_numbers": lines,
            "cwe": str(row.get("cwe") or ""),
            "status": str(row.get("status") or ""),
        }
        out.append(sanitize_egress_data(item))
    return out


def build_input_tar(
    *,
    in_tar_path: Path,
    protocols: Sequence[str],
    default_bare_model: str,
    bare_allowed_models: Sequence[str],
    scan_mode: str,
    deadline_seconds: float,
    reasoning_effort: Optional[str],
    compaction_token_threshold: int,
    prior_findings: Sequence[Mapping[str, Any]],
) -> None:
    """Writes the read-only ``/in`` tarball holding ``task.json`` and ``schema.json``."""
    task_payload = build_task_payload(
        guest_port=DEFAULT_GUEST_PORT,
        protocols=protocols,
        default_bare_model=default_bare_model,
        bare_allowed_models=bare_allowed_models,
        scan_mode=scan_mode,
        deadline_seconds=deadline_seconds,
        reasoning_effort=reasoning_effort,
        compaction_token_threshold=compaction_token_threshold,
        prior_findings=prior_findings,
    )
    schema_payload = build_finding_schema()
    task_bytes = (
        json.dumps(task_payload, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    schema_bytes = (
        json.dumps(schema_payload, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    build_readonly_tar(
        {
            "task.json": (task_bytes, 0o644),
            "schema.json": (schema_bytes, 0o644),
        },
        in_tar_path,
    )


def write_pending_marker(
    *,
    pending_path: Path,
    resolved_db: str,
    run_id: str,
    attempt_id: str,
) -> None:
    """Writes and fsyncs the pre-``ARM`` ``pending`` file, then commits the DB row.

    Unlinks a newly created ``pending_path`` if writing/fsyncing the file or
    the DB write fails so no orphan marker remains before ``ARM`` is ever sent.
    """
    pending_payload = {
        "version": 1,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "pid": os.getpid(),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    _write_new_private_file(
        pending_path,
        (json.dumps(pending_payload, indent=2, ensure_ascii=True) + "\n").encode("utf-8"),
        fsync=True,
    )
    try:
        mark_harness_attempt_pending(resolved_db, run_id, attempt_id)
    except Exception as exc:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(str(pending_path))
        raise RuntimeError(f"Failed to record pending harness attempt in DB: {exc}") from exc
