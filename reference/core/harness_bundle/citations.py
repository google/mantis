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

"""Bounded, symlink-safe target citation checks for imported guest findings."""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import stat
from typing import Any, Callable, Mapping, Optional, Sequence

from core.environments.harness_transfer import MAX_OUT_FILE_BYTES
from core.harness_bundle.models import (
    BundleValidationError,
    _has_control_char,
    _read_fd_bounded,
    _read_regular_file_nofollow,
)
from core.llm_gateway import sanitize_egress_text

_MAX_CITATION_WARNINGS: int = 32
_MAX_CITATION_WARNING_CHARS: int = 500
_MAX_CITATION_CODE_PATHS: int = 64
_MAX_CITATION_UNIQUE_FILES: int = 1024
_MAX_CITATION_TOTAL_BYTES: int = 64 * 1024 * 1024
_MAX_LINE_NUMBER_DIGITS: int = 9

_CODE_PATH_LOC_RE: re.Pattern[str] = re.compile(
    r"^([^:]+):(\d+)(?:-(\d+))?(?::.*)?$", re.ASCII
)
_HTTP_URL_RE: re.Pattern[str] = re.compile(r"^https?://", re.IGNORECASE)
_URL_SCHEME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def _count_lines_in_bytes(raw: bytes) -> int:
    if not raw:
        return 0
    lines = raw.count(b"\n")
    return lines if raw.endswith(b"\n") else lines + 1


@dataclass
class _CitationProbeCache:
    """Per-import memo and I/O budget for target citation probes."""

    entries: dict[str, tuple[str, Optional[int]]] = field(default_factory=dict)
    bytes_read: int = 0
    target_stat: Optional[os.stat_result] = None
    target_stat_checked: bool = False


def _normalize_rel_parts(rel_path: str) -> Optional[list[str]]:
    """Returns normalized in-root path segments, or ``None`` if outside target."""
    if (
        not rel_path
        or "\\" in rel_path
        or _has_control_char(rel_path)
        or rel_path.startswith("/")
        or rel_path.lower().startswith("file://")
    ):
        return None
    parts = [p for p in rel_path.split("/") if p not in ("", ".")]
    if not parts or ".." in parts:
        return None
    return parts


def _get_target_stat(
    target_path: Path, cache: Optional[_CitationProbeCache] = None
) -> Optional[os.stat_result]:
    if cache is not None and cache.target_stat_checked:
        return cache.target_stat
    try:
        target_st = os.stat(str(target_path))
    except OSError:
        target_st = None
    if cache is not None:
        cache.target_stat = target_st
        cache.target_stat_checked = True
    return target_st


def _rsplit_code_path_candidate(entry: str) -> str:
    """Mirrors ``write_findings``'s ``code_paths`` -> ``filepath`` candidate extraction."""
    cand = entry.rsplit(":", 1)[0].strip()
    if ":" in cand:
        maybe_p, maybe_line = cand.rsplit(":", 1)
        if maybe_line.strip().isdigit():
            cand = maybe_p.strip()
    return cand


def _probe_dir_file_lines(
    target_path: Path,
    parts: Sequence[str],
    read_budget: int,
    cache: Optional[_CitationProbeCache],
) -> tuple[str, Optional[int]]:
    """Walks ``parts`` under directory ``target_path`` via ``O_NOFOLLOW`` ``dir_fd``."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    try:
        cur_fd = os.open(str(target_path), dir_flags)
    except OSError:
        return "unreadable", None

    try:
        for seg in parts[:-1]:
            try:
                next_fd = os.open(seg, dir_flags | nofollow, dir_fd=cur_fd)
            except OSError:
                return "missing", None
            os.close(cur_fd)
            cur_fd = next_fd
        try:
            file_fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock, dir_fd=cur_fd)
        except OSError:
            return "missing", None
        try:
            fst = os.fstat(file_fd)
            if not stat.S_ISREG(fst.st_mode):
                return "missing", None
            if fst.st_size > read_budget:
                return "ok", None
            data = _read_fd_bounded(file_fd, read_budget)
            if data is None:
                if cache is not None:
                    cache.bytes_read = min(
                        _MAX_CITATION_TOTAL_BYTES, cache.bytes_read + read_budget + 1
                    )
                return "ok", None
            if cache is not None:
                cache.bytes_read += len(data)
            return "ok", _count_lines_in_bytes(data)
        except OSError:
            return "unreadable", None
        finally:
            os.close(file_fd)
    finally:
        os.close(cur_fd)


def _probe_target_file_lines(
    target_path: Path,
    rel_path: str,
    cache: Optional[_CitationProbeCache] = None,
) -> tuple[str, Optional[int]]:
    """Checks ``rel_path`` inside ``target_path`` without following symlinks.

    Returns ``(status, line_count)`` where ``status`` is one of ``"ok"``,
    ``"outside"``, ``"single_mismatch"``, ``"missing"``, or ``"unreadable"``.
    ``line_count`` is ``None`` when the file is missing, unreadable, or exceeds
    ``MAX_OUT_FILE_BYTES`` or the per-import citation read budget.
    """
    parts = _normalize_rel_parts(rel_path)
    if parts is None:
        return "outside", None

    target_st = _get_target_stat(target_path, cache)
    if target_st is not None and stat.S_ISREG(target_st.st_mode):
        # Single-file target: staged at /target/<name>; never probe siblings.
        if len(parts) != 1 or parts[0] != target_path.name:
            return "single_mismatch", None

    norm_key = "/".join(parts)
    if cache is not None:
        cached = cache.entries.get(norm_key)
        if cached is not None:
            return cached
        if len(cache.entries) >= _MAX_CITATION_UNIQUE_FILES:
            return "unreadable", None

    def _remember(res: tuple[str, Optional[int]]) -> tuple[str, Optional[int]]:
        if cache is not None:
            cache.entries[norm_key] = res
        return res

    if target_st is None:
        return _remember(("unreadable", None))

    read_budget = (
        MAX_OUT_FILE_BYTES
        if cache is None
        else min(MAX_OUT_FILE_BYTES, max(0, _MAX_CITATION_TOTAL_BYTES - cache.bytes_read))
    )

    if stat.S_ISREG(target_st.st_mode):
        if target_st.st_size > read_budget:
            return _remember(("ok", None))
        try:
            data = _read_regular_file_nofollow(target_path, max_bytes=read_budget)
        except (OSError, BundleValidationError):
            return _remember(("unreadable", None))
        if cache is not None:
            cache.bytes_read += len(data)
        return _remember(("ok", _count_lines_in_bytes(data)))

    if not stat.S_ISDIR(target_st.st_mode):
        return _remember(("unreadable", None))

    return _remember(_probe_dir_file_lines(target_path, parts, read_budget, cache))


def _check_filepath_citation(
    fp: str,
    line_numbers: Sequence[int],
    target_path: Path,
    cache: Optional[_CitationProbeCache],
    add_warning: Callable[[str], None],
) -> str:
    """Validates ``filepath`` and ``line_numbers``; returns ``""`` when stripped."""
    if not fp:
        if line_numbers:
            bad_low = [n for n in line_numbers if n < 1]
            if bad_low:
                add_warning(f"line_numbers {bad_low[:10]} must be >= 1")
        return ""

    clean_fp = fp
    status, total = _probe_target_file_lines(target_path, fp, cache)
    if status == "outside":
        add_warning(f"filepath '{fp}' is outside the target root")
        clean_fp = ""
    elif status == "single_mismatch":
        add_warning(f"filepath '{fp}' does not match single-file target '{target_path.name}'")
        clean_fp = ""
    elif status == "missing":
        add_warning(f"filepath '{fp}' does not resolve to a regular file in target")
    elif status == "ok" and total is not None:
        bad = [n for n in line_numbers if not (1 <= n <= total)]
        if bad:
            add_warning(f"line_numbers {bad[:10]} out of range for '{fp}' ({total} lines)")
    if total is None:
        bad_low = [n for n in line_numbers if n < 1]
        if bad_low:
            add_warning(f"line_numbers {bad_low[:10]} must be >= 1")
    return clean_fp


def _check_citations(
    finding: Mapping[str, Any],
    target_path: Path,
    cache: Optional[_CitationProbeCache] = None,
) -> tuple[tuple[str, ...], str, list[str]]:
    """Checks citations and strips out-of-root ``filepath`` / ``code_paths`` entries."""
    warnings: list[str] = []

    def _add(msg: str) -> None:
        if len(warnings) < _MAX_CITATION_WARNINGS:
            warnings.append(sanitize_egress_text(msg)[:_MAX_CITATION_WARNING_CHARS])

    fp = str(finding.get("filepath") or "").strip()
    line_numbers = finding.get("line_numbers") or []
    clean_fp = _check_filepath_citation(fp, line_numbers, target_path, cache, _add)

    target_st = _get_target_stat(target_path, cache)
    single_file_name = (
        target_path.name if (target_st is not None and stat.S_ISREG(target_st.st_mode)) else None
    )

    kept_code_paths: list[str] = []
    probed_cps = 0
    cap_warned = False
    for cp in finding.get("code_paths") or []:
        entry = str(cp).strip()
        if not entry:
            continue
        if _HTTP_URL_RE.match(entry):
            kept_code_paths.append(entry)
            continue
        if _URL_SCHEME_RE.match(entry):
            _add(f"code_paths entry '{entry}' is outside the target root")
            continue
        split_parts = _normalize_rel_parts(entry.split(":", 1)[0].strip())
        rsplit_parts = _normalize_rel_parts(_rsplit_code_path_candidate(entry))
        if split_parts is None or rsplit_parts is None:
            _add(f"code_paths entry '{entry}' is outside the target root")
            continue
        if single_file_name is not None and (
            split_parts != [single_file_name]
            or (not clean_fp and rsplit_parts != [single_file_name])
        ):
            _add(
                f"code_paths entry '{entry}' does not match single-file target '{target_path.name}'"
            )
            continue
        match = _CODE_PATH_LOC_RE.match(entry)
        if match is None:
            kept_code_paths.append(entry)
            continue
        path_part = match.group(1).strip()
        raw_start = match.group(2)
        raw_end = match.group(3)
        if len(raw_start) > _MAX_LINE_NUMBER_DIGITS or (
            raw_end is not None and len(raw_end) > _MAX_LINE_NUMBER_DIGITS
        ):
            _add(f"code_paths entry '{entry}' has an invalid line number")
            continue
        try:
            start_line = int(raw_start)
            end_line = int(raw_end) if raw_end is not None else start_line
        except ValueError:
            _add(f"code_paths entry '{entry}' has an invalid line number")
            continue
        if probed_cps >= _MAX_CITATION_CODE_PATHS:
            kept_code_paths.append(entry)
            if not cap_warned:
                _add(f"code_paths citation check capped at {_MAX_CITATION_CODE_PATHS} entries")
                cap_warned = True
            continue
        probed_cps += 1
        status, total = _probe_target_file_lines(target_path, path_part, cache)
        if status == "single_mismatch":
            _add(
                f"code_paths entry '{entry}' does not match single-file target '{target_path.name}'"
            )
            continue
        kept_code_paths.append(entry)
        if status == "missing":
            _add(f"code_paths entry '{entry}' does not resolve to a regular file in target")
        elif end_line < start_line:
            _add(f"code_paths entry '{entry}' has an inverted line range")
        elif status == "ok" and total is not None and not (1 <= start_line <= end_line <= total):
            _add(f"code_paths entry '{entry}' is out of range ({total} lines)")
        elif start_line < 1:
            _add(f"code_paths entry '{entry}' has line number < 1")

    return tuple(warnings), clean_fp, kept_code_paths
