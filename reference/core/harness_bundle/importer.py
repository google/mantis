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

"""Strict allowlist import and egress scrubbing for quarantined guest bundles."""

from __future__ import annotations

import json
import logging
import math
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from core.database import write_findings
from core.environments.harness_transfer import (
    GUEST_ID_RE,
    MAX_OUT_FILE_BYTES,
    MAX_OUT_FINDINGS,
    QuarantineError,
    parse_strict_bundle_json,
)
from core.evidence import TIER_INTENT, filter_claim
from core.harness_bundle.citations import _CitationProbeCache, _check_citations
from core.harness_bundle.models import (
    ALLOWED_FINDING_FIELDS,
    BundleImportReport,
    BundleValidationError,
    EVIDENCE_ORIGIN_GUEST_POC,
    ImportedFinding,
    _is_real_dir,
    _is_real_file,
    _read_regular_file_nofollow,
)
from core.llm_gateway import sanitize_egress_data, sanitize_egress_text

__all__ = ["import_bundle"]

logger = logging.getLogger(__name__)

_ALLOWED_FIELD_SET: frozenset[str] = frozenset(ALLOWED_FINDING_FIELDS)
_IN_MEMORY_ONLY_FIELDS: frozenset[str] = frozenset({"run_command", "sink_symbol"})
_VALID_SEVERITIES: frozenset[str] = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW"})

_MAX_CLAIMED_KEYS: int = 64
_MAX_CLAIMED_KEY_CHARS: int = 128
_MAX_CLAIMED_STR_CHARS: int = 1024
_MAX_CLAIMED_LIST_ITEMS: int = 32
_MAX_CLAIMED_DEPTH: int = 4
_MAX_CLAIMED_TOTAL_BYTES: int = 16 * 1024

_MAX_RUN_COMMAND_CHARS: int = 16 * 1024
_MAX_SINK_SYMBOL_CHARS: int = 512
_MAX_SKIPPED_ENTRY_CHARS: int = 512
_MAX_LINE_NUMBERS: int = 4096


def _bound_and_sanitize_value(value: Any, *, depth: int, parent_key: str = "") -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        if abs(value) > (1 << 53):
            return str(value)[:_MAX_CLAIMED_STR_CHARS]
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        # Scrub the full string before slicing so truncation never splits a
        # secret pattern and lets a prefix/suffix leak through.
        if parent_key:
            scrubbed_map = sanitize_egress_data({parent_key: value})
            scrubbed = next(iter(scrubbed_map.values()), "")
        else:
            scrubbed = sanitize_egress_text(value)
        scrubbed_str = str(scrubbed)
        if len(scrubbed_str) > _MAX_CLAIMED_STR_CHARS:
            return scrubbed_str[:_MAX_CLAIMED_STR_CHARS] + "...[truncated]"
        return scrubbed_str
    if depth >= _MAX_CLAIMED_DEPTH:
        return "<truncated>"
    if isinstance(value, list):
        return [
            _bound_and_sanitize_value(item, depth=depth + 1)
            for item in value[:_MAX_CLAIMED_LIST_ITEMS]
        ]
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= _MAX_CLAIMED_KEYS:
                break
            raw_k = str(k)
            clean_k = sanitize_egress_text(raw_k)[:_MAX_CLAIMED_KEY_CHARS]
            out[clean_k] = _bound_and_sanitize_value(v, depth=depth + 1, parent_key=raw_k)
        return out
    return sanitize_egress_text(str(value))[:_MAX_CLAIMED_STR_CHARS]


def _build_guest_claimed(dropped: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    used_bytes = 2
    for idx, (k, v) in enumerate(dropped.items()):
        if idx >= _MAX_CLAIMED_KEYS:
            break
        raw_k = str(k)
        clean_k = sanitize_egress_text(raw_k)[:_MAX_CLAIMED_KEY_CHARS]
        clean_v = _bound_and_sanitize_value(v, depth=1, parent_key=raw_k)
        encoded_len = len(
            json.dumps({clean_k: clean_v}, ensure_ascii=False, allow_nan=False).encode("utf-8")
        )
        if used_bytes + encoded_len > _MAX_CLAIMED_TOTAL_BYTES:
            out[clean_k] = "<truncated>"
            break
        out[clean_k] = clean_v
        used_bytes += encoded_len
    return out


def _strip_target_prefix(value: str) -> str:
    text = value.strip()
    if text == "/target":
        return ""
    if text.startswith("/target/"):
        text = text[len("/target/") :].lstrip("/")
    while text.startswith("./"):
        text = text[2:]
    return text


def _extract_allowed_candidate(filtered: Mapping[str, Any]) -> Optional[dict[str, Any]]:
    raw_title = filtered.get("title")
    if not isinstance(raw_title, str) or not raw_title.strip():
        return None

    raw_sev = filtered.get("severity")
    if raw_sev is None:
        severity = "MEDIUM"
    elif isinstance(raw_sev, str):
        norm_sev = raw_sev.strip().upper()
        if not norm_sev:
            severity = "MEDIUM"
        elif norm_sev in _VALID_SEVERITIES:
            severity = norm_sev
        else:
            return None
    else:
        return None

    raw_fp = filtered.get("filepath")
    if raw_fp is None:
        filepath = ""
    elif isinstance(raw_fp, str):
        filepath = _strip_target_prefix(raw_fp)
    else:
        return None

    raw_lines = filtered.get("line_numbers")
    if raw_lines is None:
        line_numbers: list[int] = []
    elif isinstance(raw_lines, list) and all(
        isinstance(item, int) and not isinstance(item, bool) for item in raw_lines
    ):
        line_numbers = sorted(set(raw_lines))[:_MAX_LINE_NUMBERS]
    else:
        return None

    raw_cps = filtered.get("code_paths")
    if raw_cps is None:
        code_paths: list[str] = []
    elif isinstance(raw_cps, list) and all(isinstance(item, str) for item in raw_cps):
        code_paths = [_strip_target_prefix(item) for item in raw_cps[:_MAX_LINE_NUMBERS]]
    else:
        return None

    text_fields: dict[str, str] = {}
    for key in ("cwe", "description", "remediation"):
        val = filtered.get(key)
        if val is None:
            text_fields[key] = ""
        elif isinstance(val, str):
            text_fields[key] = val
        else:
            return None

    return {
        "title": raw_title,
        "severity": severity,
        "filepath": filepath,
        "line_numbers": line_numbers,
        "code_paths": code_paths,
        "cwe": text_fields["cwe"],
        "description": text_fields["description"],
        "remediation": text_fields["remediation"],
    }


def _extract_in_memory_str(filtered: Mapping[str, Any], key: str, max_chars: int) -> str:
    val = filtered.get(key)
    if val is None:
        return ""
    if not isinstance(val, str) or "\x00" in val or len(val) > max_chars:
        logger.warning("Ignoring invalid in-memory field %r in guest finding", key)
        return ""
    return val.strip()


def _skipped_invalid(
    guest_id: str,
    *,
    has_poc: bool = False,
    has_patch: bool = False,
    guest_claimed: Optional[dict[str, Any]] = None,
) -> ImportedFinding:
    return ImportedFinding(
        guest_id=guest_id,
        finding_id=None,
        status="skipped_invalid",
        run_command="",
        sink_symbol="",
        has_poc=has_poc,
        has_patch=has_patch,
        guest_claimed={} if guest_claimed is None else guest_claimed,
    )


def _import_finding_entry(
    entry: Path,
    *,
    pocs_dir: Optional[Path],
    patches_dir: Optional[Path],
    db_path: str,
    run_id: str,
    target: Path,
    pass_index: int,
    citation_cache: _CitationProbeCache,
) -> ImportedFinding:
    """Validates, scrubs, citation-checks, and inserts a single finding JSON file."""
    guest_id = entry.name[:-5]
    if not GUEST_ID_RE.fullmatch(guest_id):
        logger.warning("Skipping guest finding with invalid id")
        safe_id = sanitize_egress_text(
            guest_id.encode("utf-8", errors="replace").decode("utf-8")
        )
        if len(safe_id) > 64:
            safe_id = safe_id[:64] + "..."
        return _skipped_invalid(safe_id)

    has_poc = bool(pocs_dir is not None and _is_real_dir(pocs_dir / guest_id))
    has_patch = bool(patches_dir is not None and _is_real_file(patches_dir / f"{guest_id}.diff"))

    try:
        raw_bytes = _read_regular_file_nofollow(entry, max_bytes=MAX_OUT_FILE_BYTES)
        try:
            raw = parse_strict_bundle_json(raw_bytes)
        except QuarantineError as exc:
            raise BundleValidationError(str(exc)) from exc
    except (OSError, BundleValidationError) as exc:
        logger.warning("Skipping invalid guest finding %s: %s", guest_id, exc)
        return _skipped_invalid(guest_id, has_poc=has_poc, has_patch=has_patch)

    if not isinstance(raw, dict):
        logger.warning("Skipping non-object guest finding %s", guest_id)
        return _skipped_invalid(guest_id, has_poc=has_poc, has_patch=has_patch)

    dropped = {
        k: v
        for k, v in raw.items()
        if k not in _ALLOWED_FIELD_SET and k not in _IN_MEMORY_ONLY_FIELDS
    }
    guest_claimed = _build_guest_claimed(dropped)
    filtered = filter_claim(raw, TIER_INTENT)
    run_command = _extract_in_memory_str(filtered, "run_command", _MAX_RUN_COMMAND_CHARS)
    sink_symbol = _extract_in_memory_str(filtered, "sink_symbol", _MAX_SINK_SYMBOL_CHARS)

    candidate = _extract_allowed_candidate(filtered)
    if candidate is None:
        logger.warning("Skipping guest finding %s with invalid allowed fields", guest_id)
        return _skipped_invalid(
            guest_id, has_poc=has_poc, has_patch=has_patch, guest_claimed=guest_claimed
        )

    sanitized = sanitize_egress_data(candidate)
    sanitized["title"] = str(sanitized.get("title") or "").strip()
    if not sanitized["title"]:
        logger.warning("Skipping guest finding %s with empty sanitized title", guest_id)
        return _skipped_invalid(
            guest_id, has_poc=has_poc, has_patch=has_patch, guest_claimed=guest_claimed
        )

    # Re-strip /target/ in case control-sequence removal exposed a prefix.
    sanitized["filepath"] = _strip_target_prefix(str(sanitized.get("filepath") or ""))
    sanitized["code_paths"] = [
        _strip_target_prefix(str(cp)) for cp in (sanitized.get("code_paths") or [])
    ]
    citation_warnings, sanitized["filepath"], sanitized["code_paths"] = _check_citations(
        sanitized, target, citation_cache
    )

    try:
        inserted_ids = write_findings(
            db_path,
            str(target),
            [sanitized],
            run_id=run_id,
            status="reported",
            verified_evidence=False,
            pass_index=pass_index,
            trusted_identity=False,
            insert_only=True,
        )
    except ValueError as exc:
        logger.warning("Skipping guest finding %s rejected during insert: %s", guest_id, exc)
        return _skipped_invalid(
            guest_id, has_poc=has_poc, has_patch=has_patch, guest_claimed=guest_claimed
        )

    fid = inserted_ids[0] if inserted_ids else None
    return ImportedFinding(
        guest_id=guest_id,
        finding_id=fid,
        status="inserted" if fid is not None else "skipped_duplicate_or_dismissed",
        run_command=run_command if fid is not None else "",
        sink_symbol=sink_symbol if fid is not None else "",
        has_poc=has_poc,
        has_patch=has_patch,
        guest_claimed=guest_claimed,
        citation_warnings=citation_warnings,
    )


def import_bundle(
    *,
    bundle_dir: Path,
    db_path: str,
    run_id: str,
    attempt_id: str,
    target_path: Path,
    skipped_out_entries: Sequence[str] = (),
    pass_index: int = 1,
) -> BundleImportReport:
    """Imports a quarantined guest ``/out`` bundle into ``knowledge.db``.

    Applies ``filter_claim(raw, TIER_INTENT)`` and the strict 8-field
    ``ALLOWED_FINDING_FIELDS`` allowlist (dropping everything else except
    in-memory ``run_command``/``sink_symbol`` into sanitized, bounded
    ``guest_claimed``), normalizes leading ``/target/``, runs
    ``sanitize_egress_data``, checks citations, and inserts each finding 1-by-1
    with ``status="reported"``, ``verified_evidence=False``,
    ``trusted_identity=False``, and ``insert_only=True``.
    """
    root = Path(bundle_dir)
    target = Path(target_path)
    if not _is_real_dir(root):
        raise BundleValidationError(f"bundle_dir is not a real directory: {root}")

    report = BundleImportReport(
        contract_version=1,
        run_id=str(run_id),
        attempt_id=str(attempt_id),
        evidence_origin=EVIDENCE_ORIGIN_GUEST_POC,
        skipped_out_entries=[
            sanitize_egress_text(str(entry))[:_MAX_SKIPPED_ENTRY_CHARS]
            for entry in skipped_out_entries
        ],
    )

    findings_dir = root / "findings"
    if findings_dir.is_symlink():
        raise BundleValidationError("bundle findings directory must not be a symlink")
    if not findings_dir.exists():
        return report
    if not _is_real_dir(findings_dir):
        raise BundleValidationError("bundle findings path is not a directory")

    pocs_dir = root / "pocs"
    valid_pocs_dir = pocs_dir if _is_real_dir(pocs_dir) else None
    patches_dir = root / "patches"
    valid_patches_dir = patches_dir if _is_real_dir(patches_dir) else None

    json_entries = sorted(
        (entry for entry in findings_dir.iterdir() if entry.name.endswith(".json")),
        key=lambda entry: entry.name,
    )
    if len(json_entries) > MAX_OUT_FINDINGS:
        raise BundleValidationError(
            f"bundle contains {len(json_entries)} findings (max {MAX_OUT_FINDINGS})"
        )

    citation_cache = _CitationProbeCache()
    for entry in json_entries:
        report.imported.append(
            _import_finding_entry(
                entry,
                pocs_dir=valid_pocs_dir,
                patches_dir=valid_patches_dir,
                db_path=db_path,
                run_id=run_id,
                target=target,
                pass_index=pass_index,
                citation_cache=citation_cache,
            )
        )

    return report
