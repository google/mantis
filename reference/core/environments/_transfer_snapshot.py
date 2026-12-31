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

"""ADK-free bounded PAX tar primitives and vetted host-to-guest snapshot builder.

All traversal uses ``dir_fd``-anchored ``O_NOFOLLOW`` descriptors and streams
strictly ``fstat``-sized regular files into a ``0o600`` PAX archive.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
import errno
import fnmatch
import io
import os
from pathlib import Path
import stat
import tarfile
from typing import Iterator, Optional, Sequence

from core.paths import validate_scan_target

from ._constants import PROTECTED_METADATA_FILES, PROTECTED_VCS_DIRS
from ._transfer_policy import (
    QuarantineError,
    SnapshotInfo,
    _IO_CHUNK_BYTES,
    _MAX_DIR_DEPTH,
    _safe_label,
    _validate_component,
    logger,
)

_TAR_RECORD_SIZE: int = 10_240
_SNAPSHOT_PER_MEMBER_OVERHEAD_BYTES: int = 2048
_MAX_SNAPSHOT_SKIP_WARNINGS: int = 100


@dataclass(frozen=True)
class _SnapshotLimits:
    max_files: int
    max_bytes: int
    max_members: int
    max_entries: int
    max_archive_bytes: int
    max_path_bytes: int
    max_skip_warnings: int


def _matches_extra_exclude(name: str, rel: str, patterns: Sequence[str]) -> bool:
    for pat in patterns:
        if not pat:
            continue
        if fnmatch.fnmatchcase(name, pat) or fnmatch.fnmatchcase(rel, pat):
            return True
    return False


def _ensure_outside_root(out_path: Path, root: Path, *, root_is_dir: bool) -> None:
    parent_real = Path(os.path.realpath(str(out_path.parent)))
    out_real = parent_real / out_path.name
    root_real = Path(os.path.realpath(str(root)))
    if out_real == root_real or (root_is_dir and out_real.is_relative_to(root_real)):
        raise QuarantineError("Output tar path must lie outside the source directory.")


def _unlink_quietly(path: Path) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _open_new_tar_fd(out_tar_path: Path) -> int:
    parent = out_tar_path.parent
    if not parent.exists():
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(parent, 0o700)
    try:
        fd = os.open(
            out_tar_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
        )
    except OSError as exc:
        raise QuarantineError(
            f"Cannot create output tar '{_safe_label(str(out_tar_path))}': {exc.strerror or exc}."
        ) from None
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        os.close(fd)
        _unlink_quietly(out_tar_path)
        raise
    return fd


def _make_tar_info(arcname: str, *, tar_type: bytes, mode: int, size: int = 0) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=arcname)
    info.type = tar_type
    info.mode = mode
    info.size = size
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    return info


class _BoundedFdReader:
    """Streams strictly ``expected_size`` bytes from an already-opened fd."""

    def __init__(self, fd: int, expected_size: int, label: str) -> None:
        self._fd = fd
        self.remaining = expected_size
        self._label = label

    def read(self, size: int = -1) -> bytes:
        if size == 0 or self.remaining == 0:
            return b""
        if size is None or size < 0:
            target = self.remaining
        else:
            target = min(size, self.remaining)
        chunks: list[bytes] = []
        got = 0
        while got < target:
            want = min(target - got, _IO_CHUNK_BYTES)
            try:
                chunk = os.read(self._fd, want)
            except OSError as exc:
                raise QuarantineError(
                    f"Failed reading '{self._label}' during snapshot: {exc.strerror or exc}."
                ) from None
            if not chunk:
                raise QuarantineError(f"File '{self._label}' shrank while being snapshotted.")
            chunks.append(chunk)
            got += len(chunk)
            self.remaining -= len(chunk)
        return chunks[0] if len(chunks) == 1 else b"".join(chunks)


class _BoundedTarWriter:
    """Caps actual serialized bytes written to a streaming tar archive."""

    def __init__(self, fp: io.BufferedWriter, max_bytes: int, label: str) -> None:
        self._fp = fp
        self._max_bytes = max_bytes
        self._label = label
        self.written = 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        size = len(data)
        if self.written + size > self._max_bytes:
            raise QuarantineError(
                f"{self._label} exceeds maximum serialized archive size ({self._max_bytes} bytes)."
            )
        n = self._fp.write(data)
        self.written += n
        return n

    def tell(self) -> int:
        return self.written

    def flush(self) -> None:
        self._fp.flush()


@contextlib.contextmanager
def _open_pax_tar(
    out_tar: Path,
    *,
    max_archive_bytes: Optional[int] = None,
    label: str = "",
) -> Iterator[tarfile.TarFile]:
    """Opens a new ``0o600`` streaming PAX tar and unlinks it on any failure."""
    tar_fd = _open_new_tar_fd(out_tar)
    try:
        with os.fdopen(tar_fd, "wb") as tar_fp:
            fileobj: io.BufferedWriter | _BoundedTarWriter = (
                _BoundedTarWriter(tar_fp, max_archive_bytes, label)
                if max_archive_bytes is not None
                else tar_fp
            )
            with tarfile.open(fileobj=fileobj, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                yield tar
            tar_fp.flush()
    except BaseException:
        _unlink_quietly(out_tar)
        raise


def _add_regular_fd_to_tar(
    tar: tarfile.TarFile,
    fd: int,
    *,
    arcname: str,
    mode: int,
    expected_size: int,
) -> None:
    info = _make_tar_info(arcname, tar_type=tarfile.REGTYPE, mode=mode, size=expected_size)
    reader = _BoundedFdReader(fd, expected_size, _safe_label(arcname))
    tar.addfile(info, reader)
    if reader.remaining != 0:
        raise QuarantineError(f"Incomplete read for '{_safe_label(arcname)}' during snapshot.")


def _resolve_snapshot_limits(
    *,
    max_files: int,
    max_bytes: int,
    max_members: Optional[int],
    max_entries: Optional[int],
    max_archive_bytes: Optional[int],
    default_max_members: int,
    default_max_entries: int,
    default_max_overhead_bytes: int,
    max_path_bytes: int,
    max_skip_warnings: int,
) -> _SnapshotLimits:
    if max_files < 0 or max_bytes < 0:
        raise QuarantineError("Snapshot max_files and max_bytes must be non-negative.")
    effective_max_members = (
        min(default_max_members, max_files * 2 + _MAX_DIR_DEPTH)
        if max_members is None
        else max_members
    )
    if effective_max_members < 0:
        raise QuarantineError("Snapshot max_members must be non-negative.")
    effective_max_entries = (
        min(default_max_entries, effective_max_members * 2)
        if max_entries is None
        else max_entries
    )
    if effective_max_entries < 0:
        raise QuarantineError("Snapshot max_entries must be non-negative.")
    default_overhead = min(
        default_max_overhead_bytes,
        effective_max_members * _SNAPSHOT_PER_MEMBER_OVERHEAD_BYTES + _TAR_RECORD_SIZE,
    )
    effective_max_archive_bytes = (
        max_bytes + default_overhead if max_archive_bytes is None else max_archive_bytes
    )
    if effective_max_archive_bytes < 0:
        raise QuarantineError("Snapshot max_archive_bytes must be non-negative.")
    return _SnapshotLimits(
        max_files=max_files,
        max_bytes=max_bytes,
        max_members=effective_max_members,
        max_entries=effective_max_entries,
        max_archive_bytes=effective_max_archive_bytes,
        max_path_bytes=max_path_bytes,
        max_skip_warnings=max_skip_warnings,
    )


class _SnapshotBuilder:
    """Tracks bounded counts while streaming a vetted target into a PAX tar."""

    def __init__(self, *, extra_exclude: Sequence[str], limits: _SnapshotLimits) -> None:
        self._extra_exclude = extra_exclude
        self._limits = limits
        self.file_count = 0
        self.member_count = 0
        self.scanned_entries = 0
        self.total_bytes = 0
        self.skipped_count = 0
        self._odd_name_warnings = 0
        self._seen_paths: set[str] = set()

    def _reserve_member(self) -> None:
        self.member_count += 1
        member_count = self.member_count
        effective_max_members = self._limits.max_members
        if member_count > effective_max_members:
            raise QuarantineError(
                f"Snapshot exceeds maximum emitted member count ({effective_max_members})."
            )

    def _claim_path(self, rel: str) -> None:
        self._reserve_member()
        if rel in self._seen_paths:
            raise QuarantineError(f"Snapshot path collision: '{_safe_label(rel)}'.")
        self._seen_paths.add(rel)

    def _record_invalid_filename(self, entry_rel: str) -> None:
        self.skipped_count += 1
        cap = self._limits.max_skip_warnings
        if self._odd_name_warnings < cap:
            safe_rel = (
                _safe_label(entry_rel)
                .replace("\r", "\\r")
                .replace("\n", "\\n")
                .replace("\t", "\\t")
            )
            logger.warning("Skipping snapshot entry with invalid filename: '%s'", safe_rel)
        elif self._odd_name_warnings == cap:
            logger.warning(
                "Suppressing further invalid-filename snapshot skip warnings (logged %d).",
                cap,
            )
        self._odd_name_warnings += 1

    def _scan_dir_names(self, dir_fd: int, prefix: str) -> list[str]:
        names: list[str] = []
        try:
            with os.scandir(dir_fd) as it:
                for entry in it:
                    self.scanned_entries += 1
                    if self.scanned_entries > self._limits.max_entries:
                        raise QuarantineError(
                            f"Snapshot exceeds maximum enumerated entry count ({self._limits.max_entries})."
                        )
                    entry_name = entry.name
                    if not isinstance(entry_name, str) or not entry_name or entry_name in (".", ".."):
                        raise QuarantineError(
                            f"Refusing unsafe path component '{_safe_label(str(entry_name))}'."
                        )
                    entry_rel = f"{prefix}/{entry_name}" if prefix else entry_name
                    if entry_name.lower() in PROTECTED_VCS_DIRS or _matches_extra_exclude(
                        entry_name, entry_rel, self._extra_exclude
                    ):
                        self.skipped_count += 1
                        continue
                    try:
                        _validate_component(entry_name, reject_edge_space=False)
                    except QuarantineError:
                        self._record_invalid_filename(entry_rel)
                        continue
                    names.append(entry_name)
        except OSError as exc:
            raise QuarantineError(
                f"Cannot list directory '{_safe_label(prefix or '.')}': {exc.strerror or exc}."
            ) from None
        names.sort()
        return names

    def _add_subdir(
        self,
        tar: tarfile.TarFile,
        dir_fd: int,
        name: str,
        rel: str,
        depth: int,
    ) -> None:
        self._claim_path(rel)
        if depth + 1 > _MAX_DIR_DEPTH:
            raise QuarantineError(
                f"Snapshot directory nesting exceeds maximum depth ({_MAX_DIR_DEPTH})."
            )
        try:
            sub_fd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise QuarantineError(
                    f"Directory '{_safe_label(rel)}' changed type or became a symlink during snapshot."
                ) from None
            raise QuarantineError(
                f"Cannot open directory '{_safe_label(rel)}': {exc.strerror or exc}."
            ) from None
        try:
            fst = os.fstat(sub_fd)
            if not stat.S_ISDIR(fst.st_mode):
                raise QuarantineError(
                    f"Directory '{_safe_label(rel)}' is not a directory after open."
                )
            tar.addfile(_make_tar_info(rel, tar_type=tarfile.DIRTYPE, mode=0o755))
            self.walk_dir(tar, sub_fd, rel, depth + 1)
        finally:
            os.close(sub_fd)

    def _add_regular_file(
        self,
        tar: tarfile.TarFile,
        dir_fd: int,
        name: str,
        rel: str,
    ) -> None:
        self._claim_path(rel)
        try:
            fd = os.open(
                name,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                dir_fd=dir_fd,
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise QuarantineError(
                    f"File '{_safe_label(rel)}' became a symlink during snapshot."
                ) from None
            raise QuarantineError(
                f"Cannot open file '{_safe_label(rel)}': {exc.strerror or exc}."
            ) from None
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise QuarantineError(
                    f"File '{_safe_label(rel)}' is not a regular file after open."
                )
            if fst.st_nlink != 1:
                raise QuarantineError(
                    f"File '{_safe_label(rel)}' has unexpected link count ({fst.st_nlink})."
                )
            self.file_count += 1
            if self.file_count > self._limits.max_files:
                raise QuarantineError(
                    f"Snapshot exceeds maximum file count ({self._limits.max_files})."
                )
            size = fst.st_size
            if size < 0 or self.total_bytes + size > self._limits.max_bytes:
                raise QuarantineError(
                    f"Snapshot exceeds maximum total size ({self._limits.max_bytes} bytes)."
                )
            mode = 0o755 if (fst.st_mode & 0o111) else 0o644
            _add_regular_fd_to_tar(tar, fd, arcname=rel, mode=mode, expected_size=size)
            self.total_bytes += size
        finally:
            os.close(fd)

    def walk_dir(self, tar: tarfile.TarFile, dir_fd: int, prefix: str, depth: int) -> None:
        for name in self._scan_dir_names(dir_fd, prefix):
            rel = f"{prefix}/{name}" if prefix else name
            if len(rel.encode("utf-8", errors="surrogateescape")) > self._limits.max_path_bytes:
                raise QuarantineError(
                    f"Snapshot path exceeds maximum length ({self._limits.max_path_bytes} bytes)."
                )
            try:
                lst = os.lstat(name, dir_fd=dir_fd)
            except FileNotFoundError:
                self.skipped_count += 1
                continue
            except OSError as exc:
                raise QuarantineError(
                    f"Cannot stat '{_safe_label(rel)}': {exc.strerror or exc}."
                ) from None

            if stat.S_ISLNK(lst.st_mode):
                self.skipped_count += 1
                continue
            if stat.S_ISDIR(lst.st_mode):
                self._add_subdir(tar, dir_fd, name, rel, depth)
                continue
            if (
                name.lower() in PROTECTED_METADATA_FILES
                or not stat.S_ISREG(lst.st_mode)
                or lst.st_nlink != 1
            ):
                self.skipped_count += 1
                continue
            self._add_regular_file(tar, dir_fd, name, rel)

    def add_single_file(self, tar: tarfile.TarFile, resolved: Path) -> None:
        fname = resolved.name
        lower = fname.lower()
        if (
            lower in PROTECTED_VCS_DIRS
            or lower in PROTECTED_METADATA_FILES
            or _matches_extra_exclude(fname, fname, self._extra_exclude)
        ):
            self.skipped_count = 1
            return
        _validate_component(fname, reject_edge_space=False)
        if len(fname.encode("utf-8", errors="surrogateescape")) > self._limits.max_path_bytes:
            raise QuarantineError(
                f"Snapshot path exceeds maximum length ({self._limits.max_path_bytes} bytes)."
            )
        try:
            parent_fd = os.open(
                resolved.parent,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY,
            )
        except OSError as exc:
            raise QuarantineError(
                f"Cannot open target parent directory: {exc.strerror or exc}."
            ) from None
        try:
            try:
                fd = os.open(
                    fname,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=parent_fd,
                )
            except OSError as exc:
                raise QuarantineError(
                    f"Cannot open target file '{_safe_label(fname)}': {exc.strerror or exc}."
                ) from None
            try:
                fst = os.fstat(fd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
                    raise QuarantineError(
                        f"Single-file target '{_safe_label(fname)}' must be a regular file with st_nlink == 1."
                    )
                if self._limits.max_files < 1:
                    raise QuarantineError(
                        f"Snapshot exceeds maximum file count ({self._limits.max_files})."
                    )
                self._reserve_member()
                if fst.st_size < 0 or fst.st_size > self._limits.max_bytes:
                    raise QuarantineError(
                        f"Snapshot exceeds maximum total size ({self._limits.max_bytes} bytes)."
                    )
                mode = 0o755 if (fst.st_mode & 0o111) else 0o644
                _add_regular_fd_to_tar(
                    tar, fd, arcname=fname, mode=mode, expected_size=fst.st_size
                )
                self.file_count = 1
                self.total_bytes = fst.st_size
            finally:
                os.close(fd)
        finally:
            os.close(parent_fd)


def _create_vetted_snapshot(
    target_path: Path,
    out_tar_path: Path,
    *,
    extra_exclude: Sequence[str],
    limits: _SnapshotLimits,
) -> SnapshotInfo:
    target = Path(target_path)
    out_tar = Path(out_tar_path)
    resolved, err = validate_scan_target(target)
    if resolved is None:
        raise QuarantineError(err)

    try:
        root_lst = os.lstat(target)
    except OSError as exc:
        raise QuarantineError(f"Cannot stat scan target: {exc.strerror or exc}.") from None
    if stat.S_ISLNK(root_lst.st_mode):
        raise QuarantineError("Refusing symlinked scan target.")
    is_dir = stat.S_ISDIR(root_lst.st_mode)
    is_reg = stat.S_ISREG(root_lst.st_mode)
    if not is_dir and not is_reg:
        raise QuarantineError("Scan target must be a regular file or directory.")

    _ensure_outside_root(out_tar, resolved, root_is_dir=is_dir)

    builder = _SnapshotBuilder(extra_exclude=extra_exclude, limits=limits)
    with _open_pax_tar(
        out_tar, max_archive_bytes=limits.max_archive_bytes, label="Snapshot"
    ) as tar:
        if is_reg:
            builder.add_single_file(tar, resolved)
        else:
            try:
                root_fd = os.open(
                    resolved,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY,
                )
            except OSError as exc:
                raise QuarantineError(
                    f"Cannot open scan target directory: {exc.strerror or exc}."
                ) from None
            try:
                builder.walk_dir(tar, root_fd, "", 0)
            finally:
                os.close(root_fd)

    return SnapshotInfo(
        tar_path=out_tar,
        file_count=builder.file_count,
        total_bytes=builder.total_bytes,
        skipped_count=builder.skipped_count,
    )
