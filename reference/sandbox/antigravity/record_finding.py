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

"""Stdlib-only helper to validate and atomically write a guest finding JSON.

Designed to run in isolated mode inside a sandboxed harness container::

    /opt/mantis/venv/bin/python -I /opt/mantis/record_finding.py \\
        --id <id> --json <path|->

Zero external or ``core.*`` imports. Matches the host bundle quarantine limits
(4 MiB, depth <= 32, <= 20,000 string-aware structural tokens, no duplicate
keys, no NaN/Infinity) so guests get immediate feedback instead of writing a
file that aborts host-side extraction.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
from typing import Any, Mapping, Optional, Sequence

GUEST_ID_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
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
OPTIONAL_REPLAY_FIELDS: tuple[str, ...] = ("run_command", "sink_symbol")
ALL_ALLOWED_FIELDS: frozenset[str] = frozenset(
    ALLOWED_FINDING_FIELDS + OPTIONAL_REPLAY_FIELDS
)
ALLOWED_SEVERITIES: tuple[str, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
_STRING_FIELDS: tuple[str, ...] = (
    "filepath",
    "cwe",
    "description",
    "remediation",
    "run_command",
    "sink_symbol",
)
_NO_NUL_FIELDS: frozenset[str] = frozenset(
    {"title", "filepath", "run_command", "sink_symbol"}
)

MAX_FILE_BYTES: int = 4 * 1024 * 1024
MAX_JSON_DEPTH: int = 32
MAX_JSON_TOKENS: int = 20_000
DEFAULT_OUT_DIR: str = "/out"


def _scan_json_limits(text: str) -> None:
    """Single-pass string-aware check for JSON nesting depth and token count."""
    in_str = False
    escaped = False
    depth = 0
    tokens = 0
    for ch in text:
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in ("{", "["):
            depth += 1
            tokens += 1
            if depth > MAX_JSON_DEPTH:
                raise ValueError(
                    f"JSON nesting depth exceeds limit ({MAX_JSON_DEPTH})."
                )
            if tokens > MAX_JSON_TOKENS:
                raise ValueError(
                    f"JSON structural token count exceeds limit ({MAX_JSON_TOKENS})."
                )
        elif ch in ("}", "]"):
            depth -= 1
            tokens += 1
            if depth < 0:
                raise ValueError("Malformed JSON: unmatched closing delimiter.")
            if tokens > MAX_JSON_TOKENS:
                raise ValueError(
                    f"JSON structural token count exceeds limit ({MAX_JSON_TOKENS})."
                )
        elif ch in (",", ":"):
            tokens += 1
            if tokens > MAX_JSON_TOKENS:
                raise ValueError(
                    f"JSON structural token count exceeds limit ({MAX_JSON_TOKENS})."
                )


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"Duplicate JSON key: {key!r}.")
        out[key] = value
    return out


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant is not allowed: {token!r}.")


def _reject_surrogates(value: Any) -> None:
    """Rejects JSON-escaped lone UTF-16 surrogates (e.g. ``\\uD800``)."""
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            raise ValueError("Finding JSON contains an invalid lone UTF-16 surrogate.") from exc
    elif isinstance(value, list):
        for item in value:
            _reject_surrogates(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            _reject_surrogates(key)
            _reject_surrogates(item)


def parse_strict_json(raw: bytes) -> Any:
    """Parses UTF-8 JSON enforcing size, depth, token, dup-key, and NaN rules."""
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(
            f"Finding JSON exceeds maximum size of {MAX_FILE_BYTES} bytes."
        )
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Finding JSON is not valid UTF-8: {exc}.") from exc
    _scan_json_limits(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON: {exc}.") from exc
    _reject_surrogates(parsed)
    return parsed


def validate_finding_id(finding_id: str) -> str:
    """Validates a guest finding ID against ``^[A-Za-z0-9_-]{1,64}$``."""
    if not isinstance(finding_id, str) or GUEST_ID_RE.fullmatch(finding_id) is None:
        raise ValueError(
            f"Invalid finding id {finding_id!r}; must match ^[A-Za-z0-9_-]{{1,64}}$."
        )
    return finding_id


def validate_finding(raw_obj: Any) -> dict[str, Any]:
    """Validates and normalizes a finding object against contract v1 schema."""
    if not isinstance(raw_obj, Mapping):
        raise ValueError("Finding JSON must be a top-level object.")

    unknown = sorted(str(k) for k in raw_obj.keys() if k not in ALL_ALLOWED_FIELDS)
    if unknown:
        hint = " (use 'remediation' instead of 'mitigation')" if "mitigation" in unknown else ""
        raise ValueError(
            f"Unsupported finding field(s): {unknown}{hint}. "
            f"Allowed fields: {sorted(ALL_ALLOWED_FIELDS)}."
        )

    title = raw_obj.get("title")
    if not isinstance(title, str) or not title.strip():
        raise ValueError("Field 'title' is required and must be a non-empty string.")
    if "\x00" in title:
        raise ValueError("Field 'title' must not contain NUL bytes.")

    cleaned: dict[str, Any] = {"title": title.strip()}

    if "severity" in raw_obj:
        sev = raw_obj["severity"]
        if not isinstance(sev, str):
            raise ValueError("Field 'severity' must be a string.")
        norm_sev = sev.strip().upper()
        if norm_sev not in ALLOWED_SEVERITIES:
            raise ValueError(
                f"Field 'severity' must be one of {list(ALLOWED_SEVERITIES)}, got {sev!r}."
            )
        cleaned["severity"] = norm_sev

    for field in _STRING_FIELDS:
        if field not in raw_obj:
            continue
        val = raw_obj[field]
        if not isinstance(val, str):
            raise ValueError(f"Field '{field}' must be a string.")
        if field in _NO_NUL_FIELDS and "\x00" in val:
            raise ValueError(f"Field '{field}' must not contain NUL bytes.")
        cleaned[field] = val

    if "line_numbers" in raw_obj:
        lines = raw_obj["line_numbers"]
        if not isinstance(lines, list):
            raise ValueError("Field 'line_numbers' must be a list of positive integers.")
        norm_lines: list[int] = []
        for item in lines:
            if isinstance(item, bool) or not isinstance(item, int) or item < 1:
                raise ValueError(
                    f"Field 'line_numbers' entries must be integers >= 1, got {item!r}."
                )
            norm_lines.append(item)
        cleaned["line_numbers"] = norm_lines

    if "code_paths" in raw_obj:
        paths = raw_obj["code_paths"]
        if not isinstance(paths, list):
            raise ValueError("Field 'code_paths' must be a list of strings.")
        norm_paths: list[str] = []
        for item in paths:
            if not isinstance(item, str) or "\x00" in item:
                raise ValueError(
                    "Field 'code_paths' entries must be strings without NUL bytes."
                )
            norm_paths.append(item)
        cleaned["code_paths"] = norm_paths

    # Preserve canonical key ordering for readability.
    ordered: dict[str, Any] = {}
    for key in ALLOWED_FINDING_FIELDS + OPTIONAL_REPLAY_FIELDS:
        if key in cleaned:
            ordered[key] = cleaned[key]
    return ordered


def _ensure_real_dir(path: Path) -> None:
    try:
        st = os.lstat(str(path))
    except FileNotFoundError:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        st = os.lstat(str(path))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"Refusing non-directory or symlink path: {path}.")


def write_finding(
    finding_id: str,
    payload: Mapping[str, Any],
    out_dir: Path | str = DEFAULT_OUT_DIR,
) -> Path:
    """Validates and atomically writes ``<out_dir>/findings/<id>.json``."""
    clean_id = validate_finding_id(finding_id)
    cleaned = validate_finding(payload)
    encoded = (
        json.dumps(cleaned, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(encoded) > MAX_FILE_BYTES:
        raise ValueError(
            f"Serialized finding exceeds maximum size of {MAX_FILE_BYTES} bytes."
        )

    out_path = Path(out_dir)
    _ensure_real_dir(out_path)
    findings_dir = out_path / "findings"
    _ensure_real_dir(findings_dir)

    dest = findings_dir / f"{clean_id}.json"
    # A leading dot keeps an interrupted temp file outside findings/<id>.json
    # so the host extractor skips it instead of aborting on partial JSON.
    tmp = findings_dir / f".{clean_id}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(str(tmp), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(str(tmp), str(dest))
    except BaseException:
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    return dest


def _read_input(source: str) -> bytes:
    if source == "-":
        raw = sys.stdin.buffer.read(MAX_FILE_BYTES + 1)
    else:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            fd = os.open(source, flags)
        except OSError as exc:
            raise ValueError(f"Cannot open input JSON {source!r}: {exc}.") from exc
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Input JSON must be a regular file: {source!r}.")
            if st.st_size > MAX_FILE_BYTES:
                raise ValueError(
                    f"Finding JSON exceeds maximum size of {MAX_FILE_BYTES} bytes."
                )
            raw = fh.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(
            f"Finding JSON exceeds maximum size of {MAX_FILE_BYTES} bytes."
        )
    return raw


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate and atomically write a Mantis contract v1 finding JSON."
    )
    parser.add_argument(
        "--id",
        required=True,
        dest="finding_id",
        help="Finding ID matching ^[A-Za-z0-9_-]{1,64}$.",
    )
    parser.add_argument(
        "--json",
        required=True,
        dest="json_source",
        help="Path to a JSON file, or '-' to read from stdin.",
    )
    parser.add_argument(
        "--out-dir",
        default=os.environ.get("MANTIS_OUT_DIR") or DEFAULT_OUT_DIR,
        help="Output bundle root directory (default: $MANTIS_OUT_DIR or /out).",
    )
    args = parser.parse_args(argv)
    try:
        validate_finding_id(args.finding_id)
        raw = _read_input(args.json_source)
        obj = parse_strict_json(raw)
        dest = write_finding(args.finding_id, obj, out_dir=args.out_dir)
    except (ValueError, OSError) as exc:
        print(f"record_finding error: {exc}", file=sys.stderr)
        return 1
    print(str(dest))
    return 0


if __name__ == "__main__":
    sys.exit(main())
