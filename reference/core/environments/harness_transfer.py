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

"""ADK-free vetted snapshot creation and quarantined ``/out`` bundle extraction.

Host-to-guest staging writes PAX tar archives; guest-to-host ``/out`` extraction
(in ``_transfer_out``) decodes the uncompressed, length-prefixed ``MOUT0001``
stream emitted by ``mantis-bridge export-out`` without importing or invoking
``tarfile``. All filesystem traversal and extraction use ``dir_fd``-anchored
``O_NOFOLLOW`` descriptors (never ``tarfile.extractall()`` and never
``shutil.copy2``).
"""

from __future__ import annotations

import io
import os
from pathlib import Path
import stat
import tarfile
from typing import AbstractSet, Any, Mapping, Optional, Sequence

from ._transfer_out import _OutBundleLimits, _extract_out_bundle
from ._transfer_policy import (
    ExtractedBundle,
    GUEST_ID_RE,
    MAX_BUNDLE_JSON_DEPTH,
    MAX_BUNDLE_JSON_TOKENS,
    MAX_OUT_FILE_BYTES,
    MAX_OUT_FINDINGS,
    MAX_OUT_MEMBERS,
    MAX_OUT_NAME_BYTES,
    MAX_OUT_STREAM_BYTES,
    MAX_OUT_STREAM_OVERHEAD_BYTES,
    MAX_OUT_TOTAL_BYTES,
    MAX_SNAPSHOT_ENTRIES,
    MAX_SNAPSHOT_MEMBERS,
    MAX_SNAPSHOT_PATH_BYTES,
    MAX_SNAPSHOT_TAR_OVERHEAD_BYTES,
    OUT_BUNDLE_MAGIC,
    OUT_FLAG_EXEC,
    OUT_TAG_END,
    OUT_TAG_FILE,
    OUT_TAG_SKIP,
    POC_SEGMENT_RE,
    QuarantineError,
    SnapshotInfo,
    _MAX_DIR_DEPTH,
    _has_bare_git_layout,
    _parse_strict_bundle_json,
    _safe_label,
    _validate_component,
    _validate_poc_segment,
    logger,
)
from ._transfer_snapshot import (
    _MAX_SNAPSHOT_SKIP_WARNINGS,
    _add_regular_fd_to_tar,
    _create_vetted_snapshot,
    _ensure_outside_root,
    _make_tar_info,
    _open_pax_tar,
    _resolve_snapshot_limits,
)
from .staging import MAX_STAGING_BYTES, MAX_STAGING_FILES

_MAX_RAW_TAR_OVERHEAD_BYTES: int = 4 * 1024 * 1024
_ALLOWED_READONLY_MODES: frozenset[int] = frozenset({0o644, 0o555})


def create_vetted_snapshot(
    target_path: Path,
    out_tar_path: Path,
    *,
    extra_exclude: Sequence[str] = (),
    max_files: int = MAX_STAGING_FILES,
    max_bytes: int = MAX_STAGING_BYTES,
    max_members: Optional[int] = None,
    max_entries: Optional[int] = None,
    max_archive_bytes: Optional[int] = None,
) -> SnapshotInfo:
    """Creates a single ``0o600`` PAX snapshot tar using ``dir_fd`` + ``O_NOFOLLOW``.

    Directory entries with invalid filenames (backslash, control characters, or
    non-UTF-8 bytes) are skipped, counted, and logged (capped); an invalid
    single-file target still raises ``QuarantineError``.
    """
    limits = _resolve_snapshot_limits(
        max_files=max_files,
        max_bytes=max_bytes,
        max_members=max_members,
        max_entries=max_entries,
        max_archive_bytes=max_archive_bytes,
        default_max_members=MAX_SNAPSHOT_MEMBERS,
        default_max_entries=MAX_SNAPSHOT_ENTRIES,
        default_max_overhead_bytes=MAX_SNAPSHOT_TAR_OVERHEAD_BYTES,
        max_path_bytes=MAX_SNAPSHOT_PATH_BYTES,
        max_skip_warnings=_MAX_SNAPSHOT_SKIP_WARNINGS,
    )
    return _create_vetted_snapshot(
        target_path,
        out_tar_path,
        extra_exclude=extra_exclude,
        limits=limits,
    )


def _validate_relpath(relpath: str) -> list[str]:
    if not isinstance(relpath, str) or not relpath:
        raise QuarantineError("Tar entry path must be a non-empty string.")
    if len(relpath.encode("utf-8", errors="surrogateescape")) > MAX_OUT_NAME_BYTES:
        raise QuarantineError(f"Tar entry path exceeds {MAX_OUT_NAME_BYTES} bytes.")
    if relpath.startswith("/") or relpath.endswith("/") or "\\" in relpath:
        raise QuarantineError(f"Invalid relative tar entry path '{_safe_label(relpath)}'.")
    parts = relpath.split("/")
    if len(parts) > _MAX_DIR_DEPTH:
        raise QuarantineError(f"Tar entry path exceeds maximum depth ({_MAX_DIR_DEPTH}).")
    for part in parts:
        _validate_component(part, reject_edge_space=True)
    return parts


def build_readonly_tar(
    entries: Mapping[str, tuple[bytes, int]],
    out_tar_path: Path,
) -> Path:
    """Builds a ``0o600`` PAX tar of ``0:0`` read-only entries (modes ``0o644`` or ``0o555``)."""
    out_tar = Path(out_tar_path)
    normalized: dict[str, tuple[bytes, int]] = {}
    dirs: set[str] = set()

    for relpath, spec in entries.items():
        parts = _validate_relpath(relpath)
        if not isinstance(spec, tuple) or len(spec) != 2:
            raise QuarantineError(f"Invalid entry tuple for '{_safe_label(relpath)}'.")
        content, mode = spec
        if not isinstance(content, bytes):
            raise QuarantineError(f"Entry content for '{_safe_label(relpath)}' must be bytes.")
        if isinstance(mode, bool) or mode not in _ALLOWED_READONLY_MODES:
            raise QuarantineError(
                f"Read-only tar mode for '{_safe_label(relpath)}' must be 0o644 or 0o555."
            )
        norm = "/".join(parts)
        if norm in normalized:
            raise QuarantineError(f"Duplicate tar entry '{_safe_label(norm)}'.")
        normalized[norm] = (content, mode)
        for idx in range(1, len(parts)):
            dirs.add("/".join(parts[:idx]))

    overlap = dirs & normalized.keys()
    if overlap:
        bad = sorted(overlap)[0]
        raise QuarantineError(f"File/directory path collision in tar: '{_safe_label(bad)}'.")

    with _open_pax_tar(out_tar) as tar:
        for d in sorted(dirs):
            tar.addfile(_make_tar_info(d, tar_type=tarfile.DIRTYPE, mode=0o755))
        for rel in sorted(normalized):
            content, mode = normalized[rel]
            info = _make_tar_info(
                rel, tar_type=tarfile.REGTYPE, mode=mode, size=len(content)
            )
            tar.addfile(info, io.BytesIO(content))
    return out_tar


class _PocTarBuilder:
    """Packs a quarantined ``pocs/<guest_id>/`` tree under strict member/size caps."""

    def __init__(self, guest_id: str, exec_files: AbstractSet[str]) -> None:
        self._guest_id = guest_id
        self._exec_files = exec_files
        self._member_count = 0
        self._scanned_entries = 0
        self._total_bytes = 0

    def _scan_dir_names(self, dir_fd: int) -> list[str]:
        names: list[str] = []
        try:
            with os.scandir(dir_fd) as it:
                for entry in it:
                    self._scanned_entries += 1
                    if self._scanned_entries > MAX_OUT_MEMBERS:
                        raise QuarantineError(f"PoC directory exceeds {MAX_OUT_MEMBERS} members.")
                    _validate_component(entry.name, reject_edge_space=True)
                    _validate_poc_segment(entry.name)
                    names.append(entry.name)
        except OSError as exc:
            raise QuarantineError(f"Cannot list PoC directory: {exc.strerror or exc}.") from None
        names.sort()
        if _has_bare_git_layout({n.lower() for n in names}):
            raise QuarantineError("Refusing embedded bare Git repository layout in PoC directory.")
        return names

    def _add_subdir(
        self,
        tar: tarfile.TarFile,
        dir_fd: int,
        name: str,
        rel: str,
        depth: int,
    ) -> None:
        if depth + 1 > _MAX_DIR_DEPTH:
            raise QuarantineError("PoC directory exceeds maximum nesting depth.")
        try:
            sub_fd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            raise QuarantineError(
                f"Cannot open PoC subdirectory '{_safe_label(rel)}': {exc.strerror or exc}."
            ) from None
        try:
            if not stat.S_ISDIR(os.fstat(sub_fd).st_mode):
                raise QuarantineError(f"PoC entry '{_safe_label(rel)}' is not a directory.")
            tar.addfile(_make_tar_info(rel, tar_type=tarfile.DIRTYPE, mode=0o755))
            self.walk(tar, sub_fd, rel, depth + 1)
        finally:
            os.close(sub_fd)

    def _add_regular_file(
        self,
        tar: tarfile.TarFile,
        dir_fd: int,
        name: str,
        rel: str,
    ) -> None:
        try:
            fd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            raise QuarantineError(
                f"Cannot open PoC file '{_safe_label(rel)}': {exc.strerror or exc}."
            ) from None
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
                raise QuarantineError(
                    f"PoC file '{_safe_label(rel)}' must be a regular file with st_nlink == 1."
                )
            if fst.st_size < 0 or fst.st_size > MAX_OUT_FILE_BYTES:
                raise QuarantineError(
                    f"PoC file '{_safe_label(rel)}' exceeds {MAX_OUT_FILE_BYTES} bytes."
                )
            if self._total_bytes + fst.st_size > MAX_OUT_TOTAL_BYTES:
                raise QuarantineError(
                    f"PoC directory exceeds {MAX_OUT_TOTAL_BYTES} total bytes."
                )
            exec_key = f"pocs/{self._guest_id}/{rel}"
            mode = 0o755 if exec_key in self._exec_files else 0o644
            _add_regular_fd_to_tar(tar, fd, arcname=rel, mode=mode, expected_size=fst.st_size)
            self._total_bytes += fst.st_size
        finally:
            os.close(fd)

    def walk(self, tar: tarfile.TarFile, dir_fd: int, prefix: str, depth: int) -> None:
        for name in self._scan_dir_names(dir_fd):
            rel = f"{prefix}/{name}" if prefix else name
            if len(rel.encode("utf-8", errors="surrogateescape")) > MAX_OUT_NAME_BYTES:
                raise QuarantineError(f"PoC entry path exceeds {MAX_OUT_NAME_BYTES} bytes.")
            self._member_count += 1
            if self._member_count > MAX_OUT_MEMBERS:
                raise QuarantineError(f"PoC directory exceeds {MAX_OUT_MEMBERS} members.")
            try:
                lst = os.lstat(name, dir_fd=dir_fd)
            except OSError as exc:
                raise QuarantineError(
                    f"Cannot stat PoC entry '{_safe_label(rel)}': {exc.strerror or exc}."
                ) from None
            if stat.S_ISLNK(lst.st_mode):
                raise QuarantineError(f"Refusing symlink in PoC directory: '{_safe_label(rel)}'.")
            if stat.S_ISDIR(lst.st_mode):
                self._add_subdir(tar, dir_fd, name, rel, depth)
                continue
            if not stat.S_ISREG(lst.st_mode):
                raise QuarantineError(
                    f"Refusing non-regular file in PoC directory: '{_safe_label(rel)}'."
                )
            self._add_regular_file(tar, dir_fd, name, rel)


def build_poc_tar(
    poc_dir: Path,
    guest_id: str,
    out_tar_path: Path,
    *,
    exec_files: AbstractSet[str] = frozenset(),
) -> Path:
    """Packs a quarantined ``pocs/<guest_id>/`` directory into a ``0o600`` PAX tar.

    Restores ``0o755`` iff ``f"pocs/{guest_id}/{rel}"`` is in ``exec_files``,
    else ``0o644`` (no special bits; host files remain ``0o600``).
    """
    if not isinstance(guest_id, str) or not GUEST_ID_RE.fullmatch(guest_id):
        raise QuarantineError(f"Invalid guest_id '{_safe_label(str(guest_id))}'.")

    src = Path(poc_dir)
    out_tar = Path(out_tar_path)
    try:
        src_lst = os.lstat(src)
    except OSError as exc:
        raise QuarantineError(f"Cannot stat PoC directory: {exc.strerror or exc}.") from None
    if stat.S_ISLNK(src_lst.st_mode) or not stat.S_ISDIR(src_lst.st_mode):
        raise QuarantineError("PoC source must be a non-symlink directory.")

    _ensure_outside_root(out_tar, src, root_is_dir=True)

    builder = _PocTarBuilder(guest_id, exec_files)
    with _open_pax_tar(
        out_tar,
        max_archive_bytes=MAX_OUT_TOTAL_BYTES + _MAX_RAW_TAR_OVERHEAD_BYTES,
        label="PoC archive",
    ) as tar:
        try:
            root_fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        except OSError as exc:
            raise QuarantineError(
                f"Cannot open PoC directory: {exc.strerror or exc}."
            ) from None
        try:
            builder.walk(tar, root_fd, "", 0)
        finally:
            os.close(root_fd)
    return out_tar


def parse_strict_bundle_json(raw: bytes) -> Any:
    """UTF-8 strict, depth <= 32, <= 20_000 string-aware structural tokens,
    no duplicate keys, no NaN/Infinity. Raises QuarantineError."""
    return _parse_strict_bundle_json(
        raw,
        max_file_bytes=MAX_OUT_FILE_BYTES,
        max_depth=MAX_BUNDLE_JSON_DEPTH,
        max_tokens=MAX_BUNDLE_JSON_TOKENS,
    )


def extract_out_bundle(stream_bytes: bytes, dest_dir: Path) -> ExtractedBundle:
    """Decodes an uncompressed ``MOUT0001`` stream into a same-FS ``0o700`` temp
    dir (never calling ``tarfile``), validates every ``findings/<id>.json`` with
    ``parse_strict_bundle_json`` (skipping, logging, and recording
    ``invalid_finding_json`` on violation while still counting it toward
    duplicate detection, ``MAX_OUT_FINDINGS``, and ``MAX_OUT_TOTAL_BYTES``),
    writes regular files ``0o600`` via ``dir_fd``
    ``O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW``, and atomically renames to
    ``dest_dir`` (must not already exist). Cleans temp dir on error."""
    limits = _OutBundleLimits(
        max_stream_bytes=MAX_OUT_STREAM_BYTES,
        max_file_bytes=MAX_OUT_FILE_BYTES,
        max_total_bytes=MAX_OUT_TOTAL_BYTES,
        max_members=MAX_OUT_MEMBERS,
        max_findings=MAX_OUT_FINDINGS,
        max_name_bytes=MAX_OUT_NAME_BYTES,
        max_json_depth=MAX_BUNDLE_JSON_DEPTH,
        max_json_tokens=MAX_BUNDLE_JSON_TOKENS,
    )
    return _extract_out_bundle(stream_bytes, dest_dir, limits)


__all__ = [
    "ExtractedBundle",
    "GUEST_ID_RE",
    "MAX_BUNDLE_JSON_DEPTH",
    "MAX_BUNDLE_JSON_TOKENS",
    "MAX_OUT_FILE_BYTES",
    "MAX_OUT_FINDINGS",
    "MAX_OUT_MEMBERS",
    "MAX_OUT_NAME_BYTES",
    "MAX_OUT_STREAM_BYTES",
    "MAX_OUT_STREAM_OVERHEAD_BYTES",
    "MAX_OUT_TOTAL_BYTES",
    "MAX_SNAPSHOT_ENTRIES",
    "MAX_SNAPSHOT_MEMBERS",
    "MAX_SNAPSHOT_PATH_BYTES",
    "MAX_SNAPSHOT_TAR_OVERHEAD_BYTES",
    "OUT_BUNDLE_MAGIC",
    "OUT_FLAG_EXEC",
    "OUT_TAG_END",
    "OUT_TAG_FILE",
    "OUT_TAG_SKIP",
    "POC_SEGMENT_RE",
    "QuarantineError",
    "SnapshotInfo",
    "build_poc_tar",
    "build_readonly_tar",
    "create_vetted_snapshot",
    "extract_out_bundle",
    "logger",
    "parse_strict_bundle_json",
]
