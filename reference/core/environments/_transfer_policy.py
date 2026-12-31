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

"""ADK-free quarantine policy, path validation, and strict bundle JSON parsing.

Leaf module shared by host-to-guest snapshot/tar staging and guest-to-host
``MOUT0001`` extraction. Intentionally does not import ``tarfile``.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import math
import os
from pathlib import Path
import re
from typing import AbstractSet, Any

from core.llm_gateway import strip_terminal_control

# Share the public facade's logger name so existing log filters and callers
# observing ``core.environments.harness_transfer`` see all quarantine warnings.
logger = logging.getLogger(f"{__package__}.harness_transfer")

GUEST_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
POC_SEGMENT_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,254}$")
MAX_OUT_MEMBERS: int = 512
MAX_OUT_FINDINGS: int = 200
MAX_OUT_FILE_BYTES: int = 4 * 1024 * 1024
MAX_OUT_TOTAL_BYTES: int = 32 * 1024 * 1024
MAX_OUT_NAME_BYTES: int = 512
MAX_OUT_STREAM_OVERHEAD_BYTES: int = 512 * 1024
MAX_OUT_STREAM_BYTES: int = MAX_OUT_TOTAL_BYTES + MAX_OUT_STREAM_OVERHEAD_BYTES
OUT_BUNDLE_MAGIC: bytes = b"MOUT0001"
OUT_TAG_END: int = 0
OUT_TAG_FILE: int = 1
OUT_TAG_SKIP: int = 2
OUT_FLAG_EXEC: int = 1
MAX_BUNDLE_JSON_DEPTH: int = 32
MAX_BUNDLE_JSON_TOKENS: int = 20_000
MAX_SNAPSHOT_MEMBERS: int = 100_000
MAX_SNAPSHOT_ENTRIES: int = 200_000
MAX_SNAPSHOT_PATH_BYTES: int = 4096
MAX_SNAPSHOT_TAR_OVERHEAD_BYTES: int = 128 * 1024 * 1024

_IO_CHUNK_BYTES: int = 65_536
_MAX_DIR_DEPTH: int = 128
_LONE_SURROGATE_RE: re.Pattern[str] = re.compile(r"[\ud800-\udfff]")


class QuarantineError(ValueError):
    """Raised when input snapshot or output bundle extraction/JSON must abort (discard all)."""


@dataclass(frozen=True)
class SnapshotInfo:
    tar_path: Path
    file_count: int
    total_bytes: int
    skipped_count: int


@dataclass(frozen=True)
class ExtractedBundle:
    root: Path                       # atomically renamed dest_dir (mode 0o700)
    finding_ids: tuple[str, ...]     # sorted <id> for findings/<id>.json
    poc_ids: tuple[str, ...]         # sorted <id> for pocs/<id>/
    patch_ids: tuple[str, ...]       # sorted <id> for patches/<id>.diff
    exec_files: frozenset[str]       # POSIX relpaths like "pocs/f1/run.sh" with guest (mode & 0o111) != 0
    skipped_entries: tuple[str, ...] # sanitized "<reason>:<relpath>" for skipped non-reg/out-of-layout/invalid-finding-json
    total_bytes: int


def _has_control_or_surrogate(text: str) -> bool:
    for ch in text:
        cp = ord(ch)
        if cp < 0x20 or 0x7F <= cp <= 0x9F or 0xD800 <= cp <= 0xDFFF:
            return True
    return False


def _safe_label(text: str) -> str:
    cleaned = text.encode("utf-8", errors="replace").decode("utf-8")
    return strip_terminal_control(cleaned)[:256]


def _validate_component(name: str, *, reject_edge_space: bool) -> None:
    if not isinstance(name, str) or not name or name in (".", ".."):
        raise QuarantineError(f"Refusing unsafe path component '{_safe_label(str(name))}'.")
    if "/" in name or "\\" in name or os.path.isabs(name):
        raise QuarantineError(f"Refusing separator or backslash in path component '{_safe_label(name)}'.")
    if _has_control_or_surrogate(name):
        raise QuarantineError(f"Refusing control or non-UTF-8 byte in path component '{_safe_label(name)}'.")
    if reject_edge_space and name != name.strip():
        raise QuarantineError(f"Refusing leading or trailing whitespace in path component '{_safe_label(name)}'.")


def _validate_poc_segment(name: str) -> None:
    """Rejects dotfiles/dotdirs (e.g. ``.git``), leading ``-``, and non-safe ASCII."""
    if not isinstance(name, str) or not POC_SEGMENT_RE.fullmatch(name):
        raise QuarantineError(f"Refusing disallowed PoC path component '{_safe_label(str(name))}'.")


def _has_bare_git_layout(lower_names: AbstractSet[str]) -> bool:
    """Returns True for an embedded bare or linked Git directory layout."""
    return "head" in lower_names and (
        ("objects" in lower_names and "refs" in lower_names)
        or "commondir" in lower_names
    )


def _scan_json_structure(text: str, *, max_depth: int, max_tokens: int) -> None:
    """Enforces string-aware nesting depth, token count, and delimiter balance."""
    in_string = False
    escaped = False
    depth = 0
    tokens = 0
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            elif ord(ch) < 0x20:
                raise QuarantineError("Bundle JSON contains an unescaped control character.")
            continue
        if ch == '"':
            in_string = True
        elif ch in ("{", "[", "}", "]", ",", ":"):
            tokens += 1
            if tokens > max_tokens:
                raise QuarantineError(
                    f"Bundle JSON exceeds maximum structural tokens ({max_tokens})."
                )
            if ch == "{" or ch == "[":
                depth += 1
                if depth > max_depth:
                    raise QuarantineError(
                        f"Bundle JSON exceeds maximum nesting depth ({max_depth})."
                    )
            elif ch == "}" or ch == "]":
                depth -= 1
                if depth < 0:
                    raise QuarantineError("Bundle JSON has unbalanced closing delimiter.")

    if in_string or depth != 0:
        raise QuarantineError("Bundle JSON is unterminated or unbalanced.")


def _reject_lone_surrogates(root: Any) -> None:
    """Rejects unpaired UTF-16 surrogates produced by JSON ``\\uXXXX`` escapes."""
    stack: list[Any] = [root]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            if _LONE_SURROGATE_RE.search(item) is not None:
                raise QuarantineError("Bundle JSON contains an unpaired UTF-16 surrogate.")
        elif isinstance(item, dict):
            for key, val in item.items():
                if isinstance(key, str) and _LONE_SURROGATE_RE.search(key) is not None:
                    raise QuarantineError("Bundle JSON contains an unpaired UTF-16 surrogate key.")
                stack.append(val)
        elif isinstance(item, list):
            stack.extend(item)


def _parse_strict_bundle_json(
    raw: bytes,
    *,
    max_file_bytes: int = MAX_OUT_FILE_BYTES,
    max_depth: int = MAX_BUNDLE_JSON_DEPTH,
    max_tokens: int = MAX_BUNDLE_JSON_TOKENS,
) -> Any:
    """Parses strict UTF-8 bundle JSON under explicit size, depth, and token caps."""
    if not isinstance(raw, bytes):
        raise QuarantineError("Bundle JSON input must be bytes.")
    if len(raw) > max_file_bytes:
        raise QuarantineError(f"Bundle JSON exceeds maximum file size ({max_file_bytes} bytes).")
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise QuarantineError("Bundle JSON is not valid UTF-8.") from None

    _scan_json_structure(text, max_depth=max_depth, max_tokens=max_tokens)

    def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, val in pairs:
            if key in obj:
                raise QuarantineError("Bundle JSON contains a duplicate object key.")
            obj[key] = val
        return obj

    def _reject_constant(token: str) -> Any:
        raise QuarantineError(f"Bundle JSON contains forbidden constant '{_safe_label(token)}'.")

    def _parse_finite_float(token: str) -> float:
        val = float(token)
        if not math.isfinite(val):
            raise QuarantineError("Bundle JSON contains a non-finite number.")
        return val

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
            strict=True,
        )
    except QuarantineError:
        raise
    except (ValueError, RecursionError):
        raise QuarantineError("Bundle JSON is malformed.") from None
    _reject_lone_surrogates(parsed)
    return parsed
