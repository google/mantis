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

"""Bundle contract types, atomic report writer, and bounded no-follow I/O."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Any, Optional

from core.environments.harness_transfer import MAX_OUT_FILE_BYTES

__all__ = [
    "ALLOWED_FINDING_FIELDS",
    "BundleImportReport",
    "BundleValidationError",
    "EVIDENCE_ORIGIN_GUEST_POC",
    "ImportedFinding",
    "ReplayRecord",
    "S1_ALLOWED_FROM_STATUSES",
    "write_bundle_import_report",
]

EVIDENCE_ORIGIN_GUEST_POC: str = "guest_authored_poc"
ALLOWED_FINDING_FIELDS: tuple[str, ...] = (
    "title",
    "severity",
    "filepath",
    "line_numbers",
    "code_paths",
    "cwe",
    "description",
    "remediation",
)
S1_ALLOWED_FROM_STATUSES: tuple[str, ...] = (
    "reported",
    "confirmed",
    "viable",
    "static_confirmed",
)


class BundleValidationError(ValueError):
    """Raised on invalid unified diff header or malformed bundle input."""


@dataclass(frozen=True)
class ImportedFinding:
    guest_id: str
    finding_id: Optional[int]  # None if skipped (duplicate/dismissed/invalid)
    status: str  # "inserted" | "skipped_duplicate_or_dismissed" | "skipped_invalid"
    run_command: str  # in-memory only; never written to DB
    sink_symbol: str  # in-memory only; never written to DB
    has_poc: bool
    has_patch: bool
    guest_claimed: dict[str, Any]  # sanitized dropped fields (bounded)
    citation_warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReplayRecord:
    guest_id: str
    finding_id: int
    pre_replay_status: str
    dismissed: bool
    s1_clean: bool
    s1_reproduced: bool
    s1_promoted: bool
    s1_reason: str
    s2_attempted: bool = False
    s2_clean: bool = False
    s2_patch_status: str = ""  # "" | "VERIFIED_SECURE" | "VERIFICATION_FAILED" | "VERIFICATION_INCOMPLETE"
    s2_reason: str = ""
    patch_redacted: bool = False
    regression_passed: Optional[bool] = None
    replay_observed: bool = False  # True iff dismissed and s1_clean and s1_reproduced (0 DB writes)


@dataclass
class BundleImportReport:
    contract_version: int = 1
    run_id: str = ""
    attempt_id: str = ""
    evidence_origin: str = EVIDENCE_ORIGIN_GUEST_POC
    imported: list[ImportedFinding] = field(default_factory=list)
    replays: list[ReplayRecord] = field(default_factory=list)
    skipped_out_entries: list[str] = field(default_factory=list)
    replay_skipped_deadline: int = 0

    def to_dict(self) -> dict[str, Any]:
        """Serializes the report to the ``bundle_import.json`` schema.

        ``run_command`` and ``sink_symbol`` are intentionally omitted because
        they are kept in memory only. ``counts['s1_reproduced']`` counts clean
        S1 reproductions (``s1_clean and s1_reproduced``).
        """
        inserted = sum(1 for item in self.imported if item.status == "inserted")
        observed = [
            {
                "guest_id": rec.guest_id,
                "finding_id": rec.finding_id,
                "pre_replay_status": rec.pre_replay_status,
                "s1_reason": rec.s1_reason,
            }
            for rec in self.replays
            if rec.dismissed and rec.replay_observed
        ]
        return {
            "contract_version": int(self.contract_version),
            "run_id": str(self.run_id),
            "attempt_id": str(self.attempt_id),
            "evidence_origin": str(self.evidence_origin),
            "counts": {
                "total": len(self.imported),
                "inserted": inserted,
                "skipped": len(self.imported) - inserted,
                "s1_reproduced": sum(
                    1 for rec in self.replays if rec.s1_clean and rec.s1_reproduced
                ),
                "s1_promoted": sum(1 for rec in self.replays if rec.s1_promoted),
                "s2_verified": sum(
                    1 for rec in self.replays if rec.s2_patch_status == "VERIFIED_SECURE"
                ),
                "s2_failed": sum(
                    1 for rec in self.replays if rec.s2_patch_status == "VERIFICATION_FAILED"
                ),
                "s2_incomplete": sum(
                    1
                    for rec in self.replays
                    if rec.s2_patch_status == "VERIFICATION_INCOMPLETE"
                ),
                "replay_observed": len(observed),
                "replay_skipped_deadline": int(self.replay_skipped_deadline),
            },
            "findings": [
                {
                    "guest_id": item.guest_id,
                    "finding_id": item.finding_id,
                    "status": item.status,
                    "has_poc": bool(item.has_poc),
                    "has_patch": bool(item.has_patch),
                    "guest_claimed": dict(item.guest_claimed),
                    "citation_warnings": list(item.citation_warnings),
                }
                for item in self.imported
            ],
            "replays": [asdict(rec) for rec in self.replays],
            "replay_observed": observed,
            "skipped_out_entries": [str(entry) for entry in self.skipped_out_entries],
        }


def _has_control_char(text: str) -> bool:
    return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in text)


def _read_fd_bounded(fd: int, max_bytes: int) -> Optional[bytes]:
    """Reads up to ``max_bytes`` from ``fd``; returns ``None`` if exceeded."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, max_bytes + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            return None
        chunks.append(chunk)
    return b"".join(chunks)


def _read_regular_file_nofollow(path: Path, *, max_bytes: int = MAX_OUT_FILE_BYTES) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BundleValidationError(f"not a regular file: {path.name}")
        if st.st_size > max_bytes:
            raise BundleValidationError(f"file exceeds {max_bytes} bytes: {path.name}")
        data = _read_fd_bounded(fd, max_bytes)
        if data is None:
            raise BundleValidationError(f"file exceeds {max_bytes} bytes: {path.name}")
        return data
    finally:
        os.close(fd)


def _is_real_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(str(path)).st_mode)
    except OSError:
        return False


def _is_real_file(path: Path) -> bool:
    try:
        return stat.S_ISREG(os.lstat(str(path)).st_mode)
    except OSError:
        return False


def write_bundle_import_report(path: Path, report: BundleImportReport) -> None:
    """Writes bundle_import.json atomically (0o600, O_CREAT|O_EXCL temp + os.replace)."""
    dest = Path(path)
    if dest.parent.is_symlink():
        raise BundleValidationError(f"report parent directory must not be a symlink: {dest.parent}")
    if dest.is_symlink():
        raise BundleValidationError(f"report destination must not be a symlink: {dest}")
    if not dest.parent.exists():
        dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)

    payload = (
        json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False)
        + "\n"
    ).encode("utf-8")

    tmp_path = dest.parent / f".{dest.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            os.close(fd)
            raise
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
