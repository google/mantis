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

"""ADK-free, tarfile-free ``MOUT0001`` decoder and ``/out`` quarantine extractor.

Decodes the uncompressed, length-prefixed ``MOUT0001`` stream emitted by
``mantis-bridge export-out`` using ``struct.unpack_from`` and writes regular
files ``0o600`` via ``dir_fd``-anchored ``O_NOFOLLOW`` descriptors. Intentionally
does not import ``tarfile``.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import shutil
import struct
import tempfile
from typing import Sequence

from core.llm_gateway import strip_terminal_control

from ._transfer_policy import (
    ExtractedBundle,
    GUEST_ID_RE,
    OUT_BUNDLE_MAGIC,
    OUT_FLAG_EXEC,
    OUT_TAG_END,
    OUT_TAG_FILE,
    OUT_TAG_SKIP,
    QuarantineError,
    _MAX_DIR_DEPTH,
    _has_bare_git_layout,
    _parse_strict_bundle_json,
    _safe_label,
    _validate_component,
    _validate_poc_segment,
    logger,
)

_OUT_SKIP_REASONS: dict[int, str] = {
    1: "symlink",
    2: "hardlink",
    3: "fifo",
    4: "chrdev",
    5: "blkdev",
    6: "socket",
    7: "out_of_layout",
    8: "disallowed_name",
    9: "unsupported_type",
}


@dataclass(frozen=True)
class _OutBundleLimits:
    max_stream_bytes: int
    max_file_bytes: int
    max_total_bytes: int
    max_members: int
    max_findings: int
    max_name_bytes: int
    max_json_depth: int
    max_json_tokens: int


def _write_all(fd: int, data: bytes | memoryview) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise QuarantineError("Short write while extracting /out bundle file.")
        written += n


def _open_dir_chain_nofollow(root_fd: int, parts: Sequence[str]) -> tuple[int, bool]:
    """Creates/opens ``parts`` under ``root_fd`` with ``0o700`` and ``O_NOFOLLOW``.

    Returns ``(dir_fd, should_close)``.
    """
    if not parts:
        return root_fd, False
    cur_fd = root_fd
    owns_cur = False
    try:
        for seg in parts:
            try:
                os.mkdir(seg, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            next_fd = os.open(
                seg,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY,
                dir_fd=cur_fd,
            )
            if owns_cur:
                os.close(cur_fd)
            cur_fd = next_fd
            owns_cur = True
        return cur_fd, True
    except BaseException:
        if owns_cur:
            os.close(cur_fd)
        raise


def _write_quarantined_file(root_fd: int, parts: Sequence[str], payload: memoryview) -> None:
    parent_fd, should_close = _open_dir_chain_nofollow(root_fd, parts[:-1])
    try:
        ffd = os.open(
            parts[-1],
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o600,
            dir_fd=parent_fd,
        )
        try:
            os.fchmod(ffd, 0o600)
            _write_all(ffd, payload)
        finally:
            os.close(ffd)
    finally:
        if should_close:
            os.close(parent_fd)


def _path_lexists(path: Path) -> bool:
    try:
        os.lstat(path)
        return True
    except FileNotFoundError:
        return False


def _classify_regular_layout(parts: list[str]) -> tuple[str, str] | None:
    if len(parts) == 2 and parts[0] == "findings" and parts[1].endswith(".json"):
        fid = parts[1][:-5]
        if GUEST_ID_RE.fullmatch(fid):
            return "finding", fid
        return None
    if len(parts) >= 3 and parts[0] == "pocs" and GUEST_ID_RE.fullmatch(parts[1]):
        return "poc", parts[1]
    if len(parts) == 2 and parts[0] == "patches" and parts[1].endswith(".diff"):
        pid = parts[1][:-5]
        if GUEST_ID_RE.fullmatch(pid):
            return "patch", pid
        return None
    return None


def _parse_out_file_path(
    raw_path: bytes,
    *,
    max_name_bytes: int,
) -> tuple[str, list[str], str, str]:
    """Validates a canonical ASCII ``MOUT0001`` ``TAG_FILE`` path and classifies it."""
    if not raw_path or len(raw_path) > max_name_bytes:
        raise QuarantineError("Invalid output bundle file path length.")
    if any(b < 0x20 or b > 0x7E for b in raw_path):
        raise QuarantineError(
            "Output bundle file path contains non-printable or non-ASCII bytes."
        )
    path = raw_path.decode("ascii", errors="strict")
    if path.startswith("/") or path.endswith("/") or "\\" in path:
        raise QuarantineError(f"Non-canonical output bundle file path: '{_safe_label(path)}'.")
    parts = path.split("/")
    if len(parts) > _MAX_DIR_DEPTH:
        raise QuarantineError(
            f"Output bundle file path exceeds maximum depth ({_MAX_DIR_DEPTH})."
        )
    for part in parts:
        _validate_component(part, reject_edge_space=True)
    classified = _classify_regular_layout(parts)
    if classified is None:
        raise QuarantineError(
            f"Output bundle file path is outside allowed layout: '{_safe_label(path)}'."
        )
    kind, item_id = classified
    if kind == "poc":
        for seg in parts[2:]:
            _validate_poc_segment(seg)
    return path, parts, kind, item_id


def _decode_end_trailer(
    view: memoryview,
    offset: int,
    total_len: int,
    *,
    record_count: int,
    stream_file_bytes: int,
) -> None:
    if total_len - offset < 12:
        raise QuarantineError("Truncated output bundle end trailer.")
    end_records, end_bytes = struct.unpack_from(">IQ", view, offset)
    if offset + 12 != total_len:
        raise QuarantineError("Trailing bytes after output bundle end trailer.")
    if end_records != record_count or end_bytes != stream_file_bytes:
        raise QuarantineError(
            "Output bundle end trailer counts do not match records."
        )


class _OutBundleExtractor:
    """Decodes ``MOUT0001`` records into an opened ``0o700`` staging ``dir_fd``."""

    def __init__(self, stream_bytes: bytes, limits: _OutBundleLimits) -> None:
        self._stream = stream_bytes
        self._view = memoryview(stream_bytes)
        self._len = len(stream_bytes)
        self._limits = limits
        self.finding_ids: set[str] = set()
        self.poc_ids: set[str] = set()
        self.patch_ids: set[str] = set()
        self.exec_files: set[str] = set()
        self.skipped_entries: list[str] = []
        self._seen_paths: set[str] = set()
        self._seen_files: set[str] = set()
        self._seen_dirs: set[str] = set()
        self._poc_dir_children: dict[str, set[str]] = {}
        self._record_count = 0
        self._finding_count = 0
        self._stream_file_bytes = 0
        self.total_bytes = 0

    def _record_skip(self, reason: str, label: str) -> None:
        entry = f"{reason}:{_safe_label(label)}"
        self.skipped_entries.append(entry)
        logger.warning("Skipping quarantined /out entry: %s", entry)

    def _check_member_cap(self) -> None:
        if self._record_count + len(self._seen_dirs) > self._limits.max_members:
            raise QuarantineError(
                f"Output bundle exceeds maximum member count ({self._limits.max_members})."
            )

    def _decode_skip_record(self, offset: int) -> int:
        self._record_count += 1
        self._check_member_cap()
        if self._len - offset < 3:
            raise QuarantineError("Truncated output bundle skip record header.")
        reason_code, label_len = struct.unpack_from(">BH", self._view, offset)
        offset += 3
        reason = _OUT_SKIP_REASONS.get(reason_code)
        if reason is None:
            raise QuarantineError(
                f"Unknown output bundle skip reason code: {reason_code}."
            )
        if label_len == 0 or label_len > self._limits.max_name_bytes:
            raise QuarantineError("Invalid output bundle skip label length.")
        if self._len - offset < label_len:
            raise QuarantineError("Truncated output bundle skip label.")
        raw_label = self._stream[offset : offset + label_len]
        offset += label_len
        if any(b < 0x20 or b > 0x7E for b in raw_label):
            raise QuarantineError(
                "Output bundle skip label contains non-printable or non-ASCII bytes."
            )
        self._record_skip(reason, raw_label.decode("ascii"))
        return offset

    def _register_file_path(self, norm: str, parts: list[str], kind: str) -> None:
        seen_paths = self._seen_paths
        if norm in seen_paths:
            raise QuarantineError(
                f"Duplicate output bundle path: '{_safe_label(norm)}'."
            )
        seen_paths.add(norm)
        if norm in self._seen_dirs:
            raise QuarantineError(
                f"File collides with directory: '{_safe_label(norm)}'."
            )
        for idx in range(1, len(parts)):
            anc = "/".join(parts[:idx])
            if anc in self._seen_files:
                raise QuarantineError(
                    f"File ancestor collides with file: '{_safe_label(anc)}'."
                )
            self._seen_dirs.add(anc)
            self._check_member_cap()
        self._seen_files.add(norm)
        if kind == "poc":
            for idx in range(2, len(parts)):
                # Intentionally fold parent case for case-insensitive host filesystems.
                parent_key = "/".join(parts[:idx]).lower()
                kids = self._poc_dir_children.setdefault(parent_key, set())
                kids.add(parts[idx].lower())
                if _has_bare_git_layout(kids):
                    raise QuarantineError(
                        "Refusing embedded bare Git repository layout in PoC directory."
                    )

    def _validate_finding_payload(self, norm: str, raw: bytes) -> bool:
        if self._finding_count + 1 > self._limits.max_findings:
            raise QuarantineError(
                f"Output bundle exceeds maximum findings count ({self._limits.max_findings})."
            )
        self._finding_count += 1
        try:
            _parse_strict_bundle_json(
                raw,
                max_file_bytes=self._limits.max_file_bytes,
                max_depth=self._limits.max_json_depth,
                max_tokens=self._limits.max_json_tokens,
            )
        except QuarantineError as exc:
            logger.warning(
                "Skipping malformed finding JSON '%s': %s",
                _safe_label(norm),
                strip_terminal_control(str(exc))[:256],
            )
            self._record_skip("invalid_finding_json", norm)
            return False
        return True

    def _decode_file_record(self, root_fd: int, offset: int) -> int:
        self._record_count += 1
        self._check_member_cap()
        if self._len - offset < 3:
            raise QuarantineError("Truncated output bundle file record header.")
        flags, path_len = struct.unpack_from(">BH", self._view, offset)
        offset += 3
        if flags not in (0, OUT_FLAG_EXEC):
            raise QuarantineError(f"Invalid output bundle file flags: {flags}.")
        if path_len == 0 or path_len > self._limits.max_name_bytes:
            raise QuarantineError("Invalid output bundle file path length.")
        if self._len - offset < path_len + 4:
            raise QuarantineError("Truncated output bundle file path or size.")
        raw_path = self._stream[offset : offset + path_len]
        offset += path_len
        (data_len,) = struct.unpack_from(">I", self._view, offset)
        offset += 4

        norm, parts, kind, item_id = _parse_out_file_path(
            raw_path, max_name_bytes=self._limits.max_name_bytes
        )
        if flags == OUT_FLAG_EXEC and kind != "poc":
            raise QuarantineError(
                f"Executable flag is only allowed on PoC files: '{_safe_label(norm)}'."
            )
        self._register_file_path(norm, parts, kind)

        if data_len > self._limits.max_file_bytes:
            raise QuarantineError(
                f"Output bundle file '{_safe_label(norm)}' exceeds maximum file size ({self._limits.max_file_bytes} bytes)."
            )
        self._stream_file_bytes += data_len
        if self._stream_file_bytes > self._limits.max_total_bytes:
            raise QuarantineError(
                f"Output bundle exceeds maximum total size ({self._limits.max_total_bytes} bytes)."
            )
        if self._len - offset < data_len:
            raise QuarantineError(
                f"Truncated output bundle file '{_safe_label(norm)}'."
            )
        data_start = offset
        offset += data_len

        if kind == "finding" and not self._validate_finding_payload(
            norm, self._stream[data_start:offset]
        ):
            return offset

        _write_quarantined_file(root_fd, parts, self._view[data_start:offset])
        self.total_bytes += data_len
        if kind == "finding":
            self.finding_ids.add(item_id)
        elif kind == "poc":
            self.poc_ids.add(item_id)
            if flags == OUT_FLAG_EXEC:
                self.exec_files.add(norm)
        elif kind == "patch":
            self.patch_ids.add(item_id)
        return offset

    def decode_into(self, root_fd: int, start_offset: int) -> None:
        offset = start_offset
        saw_end = False
        while offset < self._len:
            tag = self._stream[offset]
            offset += 1
            if tag == OUT_TAG_END:
                _decode_end_trailer(
                    self._view,
                    offset,
                    self._len,
                    record_count=self._record_count,
                    stream_file_bytes=self._stream_file_bytes,
                )
                saw_end = True
                break
            if tag == OUT_TAG_SKIP:
                offset = self._decode_skip_record(offset)
                continue
            if tag == OUT_TAG_FILE:
                offset = self._decode_file_record(root_fd, offset)
                continue
            raise QuarantineError(f"Unknown output bundle record tag: {tag}.")

        if not saw_end:
            raise QuarantineError("Missing output bundle end trailer.")


def _extract_out_bundle(
    stream_bytes: bytes,
    dest_dir: Path,
    limits: _OutBundleLimits,
) -> ExtractedBundle:
    if not isinstance(stream_bytes, bytes):
        raise QuarantineError("stream_bytes must be bytes.")
    if len(stream_bytes) > limits.max_stream_bytes:
        raise QuarantineError("Output bundle stream exceeds maximum permitted size.")
    magic_len = len(OUT_BUNDLE_MAGIC)
    if len(stream_bytes) < magic_len or stream_bytes[:magic_len] != OUT_BUNDLE_MAGIC:
        raise QuarantineError("Invalid output bundle magic or version.")

    dest = Path(dest_dir)
    if _path_lexists(dest):
        raise QuarantineError(f"Destination directory already exists: '{_safe_label(str(dest))}'.")
    parent = dest.parent
    if not parent.is_dir():
        raise QuarantineError(f"Destination parent is not a directory: '{_safe_label(str(parent))}'.")

    try:
        tmp_dir = Path(tempfile.mkdtemp(prefix=".mantis-out-", dir=str(parent)))
    except OSError as exc:
        raise QuarantineError(f"Cannot create quarantine staging dir: {exc.strerror or exc}.") from None

    renamed = False
    try:
        try:
            os.chmod(tmp_dir, 0o700)
        except OSError as exc:
            raise QuarantineError(
                f"Cannot create quarantine staging dir: {exc.strerror or exc}."
            ) from None

        extractor = _OutBundleExtractor(stream_bytes, limits)
        root_fd = os.open(tmp_dir, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            extractor.decode_into(root_fd, magic_len)
        finally:
            os.close(root_fd)

        if _path_lexists(dest):
            raise QuarantineError(
                f"Destination directory already exists: '{_safe_label(str(dest))}'."
            )
        os.rename(tmp_dir, dest)
        renamed = True
    except QuarantineError:
        raise
    except (OSError, ValueError, struct.error) as exc:
        raise QuarantineError(
            f"Failed to extract /out bundle: {_safe_label(str(exc))}."
        ) from None
    finally:
        if not renamed:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    return ExtractedBundle(
        root=dest,
        finding_ids=tuple(sorted(extractor.finding_ids)),
        poc_ids=tuple(sorted(extractor.poc_ids)),
        patch_ids=tuple(sorted(extractor.patch_ids)),
        exec_files=frozenset(extractor.exec_files),
        skipped_entries=tuple(extractor.skipped_entries),
        total_bytes=extractor.total_bytes,
    )
