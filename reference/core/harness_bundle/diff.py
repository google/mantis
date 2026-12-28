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

"""Strict column-0 allowlist validation for guest-supplied unified patch diffs."""

from __future__ import annotations

import re

from core.environments._constants import PROTECTED_VCS_DIRS
from core.harness_bundle.models import BundleValidationError, _has_control_char

__all__ = ["validate_patch_diff_headers"]

_MAX_VCS_DIR_LEN: int = max(2, *(len(d) for d in PROTECTED_VCS_DIRS))
_NO_NEWLINE_MARKER: str = "\\ No newline at end of file"

_HUNK_HEADER_RE: re.Pattern[str] = re.compile(
    r"^@@ -([0-9]{1,9})(?:,([0-9]{1,9}))? \+([0-9]{1,9})(?:,([0-9]{1,9}))? @@(?: .*)?$",
    re.ASCII,
)
_MODE_HEADER_RE: re.Pattern[str] = re.compile(
    r"^(old|new|deleted file|new file) mode ([0-9]+)$",
    re.ASCII,
)
_INDEX_HEADER_RE: re.Pattern[str] = re.compile(
    r"^index [0-9a-fA-F]{4,64}\.\.[0-9a-fA-F]{4,64}(?: ([0-9]+))?$",
    re.ASCII,
)
_SIMILARITY_HEADER_RE: re.Pattern[str] = re.compile(
    r"^(?:similarity|dissimilarity) index (?:100|[1-9]?[0-9])%$",
    re.ASCII,
)
_SEPARATOR_RE: re.Pattern[str] = re.compile(r"^={3,}$", re.ASCII)
_PLAIN_DIFF_SHORT_FLAG_RE: re.Pattern[str] = re.compile(
    r"^-(?:[urNapwBbd]+|[urNapwBbd]*[uU][0-9]{1,9})$",
    re.ASCII,
)
_PLAIN_DIFF_LONG_FLAG_RE: re.Pattern[str] = re.compile(
    r"^--(?:unified(?:=[0-9]{1,9})?|recursive|new-file|unidirectional-new-file"
    r"|text|show-c-function|ignore-all-space|ignore-space-change"
    r"|ignore-blank-lines|minimal|strip-trailing-cr|no-dereference)$",
    re.ASCII,
)
_PLAIN_DIFF_NUM_RE: re.Pattern[str] = re.compile(r"^[0-9]{1,9}$", re.ASCII)
_ED_CMD_RE: re.Pattern[str] = re.compile(r"^\d+(?:,\d+)?[acd](?:\d+(?:,\d+)?)?$", re.ASCII)
_ALLOWED_GIT_FILE_MODES: frozenset[str] = frozenset({"100644", "100755"})
_RENAME_COPY_PREFIXES: tuple[str, ...] = (
    "rename from",
    "rename to",
    "copy from",
    "copy to",
)


def _validate_diff_path(raw_path: str, *, allow_dev_null: bool, header: str) -> None:
    if _has_control_char(raw_path):
        raise BundleValidationError(f"control character in {header} diff header path")
    if not raw_path:
        raise BundleValidationError(f"empty path in {header} diff header")
    if raw_path != raw_path.strip():
        raise BundleValidationError(f"leading or trailing whitespace in {header} diff header path")
    if raw_path.startswith('"') or raw_path.endswith('"'):
        raise BundleValidationError(f"quoted path is not allowed in {header} diff header")
    if "\\" in raw_path:
        raise BundleValidationError(f"backslash is not allowed in {header} diff header path")
    if allow_dev_null and raw_path == "/dev/null":
        return
    if raw_path.startswith("/"):
        raise BundleValidationError(f"absolute path (leading '/') in {header} diff header")
    parts = raw_path.split("/")
    for part in parts:
        if not part:
            raise BundleValidationError(f"empty path segment in {header} diff header")
        if part == "..":
            raise BundleValidationError(f"path traversal ('..') in {header} diff header")
        if part.lower() in PROTECTED_VCS_DIRS:
            raise BundleValidationError(f"protected VCS directory in {header} diff header")
        if part != part.strip():
            raise BundleValidationError(
                f"leading or trailing whitespace in {header} diff header segment"
            )
    if all(part == "." for part in parts):
        raise BundleValidationError(f"path resolves to root in {header} diff header")
    if len(parts) > 1 and all(part == "." for part in parts[1:]):
        raise BundleValidationError(f"stripped path resolves to root in {header} diff header")


def _validate_diff_path_and_space_prefixes(
    raw_path: str, *, allow_dev_null: bool, header: str
) -> None:
    """Validates a diff path and every whitespace-truncated prefix in O(n).

    GNU patch may truncate an untabbed header path at whitespace before a
    timestamp (e.g. ``a/.. 2026-01-01`` or ``a/.git 2026-01-01``).
    """
    _validate_diff_path(raw_path, allow_dev_null=allow_dev_null, header=header)
    if not any(ch.isspace() for ch in raw_path):
        return
    tail_all_dots = True
    for idx, part in enumerate(raw_path.split("/")):
        for pos, ch in enumerate(part):
            if not ch.isspace():
                continue
            if pos > 0 and part[pos - 1].isspace():
                raise BundleValidationError(
                    f"consecutive whitespace in {header} diff header path"
                )
            if pos > 0 and part[pos - 1] == '"':
                raise BundleValidationError(
                    f"quoted path is not allowed in {header} diff header"
                )
            if pos <= _MAX_VCS_DIR_LEN:
                prefix = part[:pos]
                if prefix == "..":
                    raise BundleValidationError(
                        f"path traversal ('..') in {header} diff header"
                    )
                if prefix.lower() in PROTECTED_VCS_DIRS:
                    raise BundleValidationError(
                        f"protected VCS directory in {header} diff header"
                    )
                if prefix == "." and (idx == 0 or tail_all_dots):
                    raise BundleValidationError(
                        f"path resolves to root in {header} diff header"
                    )
        if idx >= 1 and part != ".":
            tail_all_dots = False


def _validate_diff_git_header(rest: str) -> None:
    if _has_control_char(rest):
        raise BundleValidationError("control character in 'diff --git' header")
    if not rest or rest != rest.strip():
        raise BundleValidationError("empty or edge-spaced 'diff --git' header")
    if "\\" in rest:
        raise BundleValidationError("backslash is not allowed in 'diff --git' header")
    if '"' in rest:
        raise BundleValidationError("quoted path is not allowed in 'diff --git' header")
    space_count = rest.count(" ")
    if space_count == 0:
        raise BundleValidationError("malformed 'diff --git' header: expected two paths")
    if space_count == 1:
        left, right = rest.split(" ", 1)
        _validate_diff_path(left, allow_dev_null=False, header="diff --git")
        _validate_diff_path(right, allow_dev_null=False, header="diff --git")
        return
    # Paths with interior spaces: require a valid `a/... b/...` split, and
    # ensure no `..` token appears across any slash- or space-delimited part.
    if not rest.startswith("a/"):
        raise BundleValidationError("ambiguous or unsafe 'diff --git' header")
    for token in re.split(r"[ /]", rest):
        if token == "..":
            raise BundleValidationError("path traversal ('..') in 'diff --git' header")
        if token.lower() in PROTECTED_VCS_DIRS:
            raise BundleValidationError("protected VCS directory in 'diff --git' header")
    parts = rest.split("/")
    for seg in parts:
        if not seg or seg != seg.strip():
            raise BundleValidationError("invalid or unsafe path in 'diff --git' header")
    first_non_dot = len(parts)
    last_non_dot = -1
    for idx in range(1, len(parts)):
        if parts[idx] != ".":
            if first_non_dot == len(parts):
                first_non_dot = idx
            last_non_dot = idx
    for j in range(1, len(parts) - 1):
        seg = parts[j]
        if not seg.endswith(" b"):
            continue
        stem = seg[:-2]
        if (
            not stem
            or stem != stem.strip()
            or stem == ".."
            or stem.lower() in PROTECTED_VCS_DIRS
        ):
            continue
        if (first_non_dot < j or stem != ".") and last_non_dot > j:
            left = "/".join((*parts[:j], stem))
            right = "/".join(("b", *parts[j + 1 :]))
            _validate_diff_path(left, allow_dev_null=False, header="diff --git")
            _validate_diff_path(right, allow_dev_null=False, header="diff --git")
            return
    raise BundleValidationError("invalid or unsafe path in 'diff --git' header")


def _validate_git_mode(raw_mode: str, header: str) -> None:
    if _has_control_char(raw_mode):
        raise BundleValidationError(f"control character in {header} header")
    mode = raw_mode.strip()
    if mode == "120000" or mode.lstrip("0") == "120000":
        raise BundleValidationError(f"symlink mode 120000 is not allowed in {header} header")
    if mode not in _ALLOWED_GIT_FILE_MODES:
        raise BundleValidationError(f"disallowed file mode in {header} header: {mode!r}")


def _validate_plain_diff_header(line: str) -> None:
    """Validates a plain unified ``diff -u`` / ``diff -ruN`` header line."""
    if "\\" in line:
        raise BundleValidationError("backslash is not allowed in 'diff' header")
    if '"' in line:
        raise BundleValidationError("quoted path is not allowed in 'diff' header")
    tokens = line.split(" ")
    if any(not tok for tok in tokens):
        raise BundleValidationError("consecutive whitespace in 'diff' header")
    idx = 1
    has_unified = False
    while idx < len(tokens) and tokens[idx].startswith("-"):
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if tok == "-U":
            if idx + 1 >= len(tokens) or _PLAIN_DIFF_NUM_RE.fullmatch(tokens[idx + 1]) is None:
                raise BundleValidationError("malformed '-U' flag in 'diff' header")
            has_unified = True
            idx += 2
            continue
        if _PLAIN_DIFF_SHORT_FLAG_RE.fullmatch(tok) is not None:
            if "u" in tok or "U" in tok:
                has_unified = True
            idx += 1
            continue
        if _PLAIN_DIFF_LONG_FLAG_RE.fullmatch(tok) is not None:
            if tok == "--unified" or tok.startswith("--unified="):
                has_unified = True
            idx += 1
            continue
        raise BundleValidationError("disallowed or malformed flag in 'diff' header")
    if not has_unified:
        raise BundleValidationError("non-unified 'diff' header is not allowed")
    rem = tokens[idx:]
    if len(rem) != 2:
        raise BundleValidationError("malformed 'diff' header: expected two paths")
    _validate_diff_path(rem[0], allow_dev_null=True, header="diff")
    _validate_diff_path(rem[1], allow_dev_null=True, header="diff")
    if rem[0] == "/dev/null" and rem[1] == "/dev/null":
        raise BundleValidationError("diff header cannot map /dev/null to /dev/null")


def _validate_unified_file_header(rest: str, header: str) -> str:
    path_part, sep, ts_part = rest.partition("\t")
    if sep:
        if not ts_part.strip():
            raise BundleValidationError(f"trailing tab in {header} diff header")
        if _has_control_char(ts_part):
            raise BundleValidationError(f"control character in {header} diff header timestamp")
        _validate_diff_path(path_part, allow_dev_null=True, header=header)
    else:
        _validate_diff_path_and_space_prefixes(path_part, allow_dev_null=True, header=header)
    return path_part


def _strip_crlf(raw_lines: list[str], idx: int, had_trailing_lf: bool) -> str:
    raw = raw_lines[idx]
    if (idx < len(raw_lines) - 1 or had_trailing_lf) and raw.endswith("\r"):
        return raw[:-1]
    return raw


def _reject_disallowed_header_line(line: str) -> None:
    if line[0].isspace() or line[-1].isspace():
        raise BundleValidationError("leading or trailing whitespace on diff header line")
    if line.startswith("GIT binary patch"):
        raise BundleValidationError("GIT binary patch is not allowed")
    if line.startswith("Binary files ") and line.endswith(" differ"):
        raise BundleValidationError("binary diff is not allowed")
    if line.startswith(("*** ", "***\t")):
        raise BundleValidationError("context diff header ('***') is not allowed")
    if _ED_CMD_RE.fullmatch(line):
        raise BundleValidationError("ed-style or normal diff command is not allowed")
    if line.startswith("---\t") or line.startswith("+++\t"):
        raise BundleValidationError("control character (tab) after unified diff marker")


def _validate_file_header_pair(
    line: str, raw_lines: list[str], idx: int, had_trailing_lf: bool
) -> None:
    old_path = _validate_unified_file_header(line[4:], "---")
    if idx + 1 >= len(raw_lines):
        raise BundleValidationError("malformed diff: '---' header without '+++'")
    next_line = _strip_crlf(raw_lines, idx + 1, had_trailing_lf)
    if not next_line or next_line[0].isspace() or next_line[-1].isspace():
        raise BundleValidationError("leading or trailing whitespace on '+++' diff header")
    if not next_line.startswith("+++ "):
        raise BundleValidationError("malformed diff: '---' header not followed by '+++'")
    new_path = _validate_unified_file_header(next_line[4:], "+++")
    if old_path == "/dev/null" and new_path == "/dev/null":
        raise BundleValidationError("diff header cannot map /dev/null to /dev/null")


def _match_git_extended_header(
    line: str, *, in_git_header: bool, git_ops: set[str]
) -> tuple[bool, bool]:
    """Validates a git extended header line; returns ``(matched, completes_header)``."""
    mode_match = _MODE_HEADER_RE.fullmatch(line)
    if mode_match is not None:
        if not in_git_header:
            raise BundleValidationError("mode header without preceding 'diff --git'")
        _validate_git_mode(mode_match.group(2), "mode")
        kind = mode_match.group(1)
        git_ops.add(f"{kind} mode")
        completes = kind in ("new file", "deleted file") or {"old mode", "new mode"} <= git_ops
        return True, completes

    if line.startswith("index "):
        if not in_git_header:
            raise BundleValidationError("'index' header without preceding 'diff --git'")
        idx_match = _INDEX_HEADER_RE.fullmatch(line)
        if idx_match is None:
            raise BundleValidationError("malformed 'index' header")
        if idx_match.group(1) is not None:
            _validate_git_mode(idx_match.group(1), "index")
        return True, False

    if _SIMILARITY_HEADER_RE.fullmatch(line) is not None:
        if not in_git_header:
            raise BundleValidationError("similarity header without preceding 'diff --git'")
        return True, False

    for prefix in _RENAME_COPY_PREFIXES:
        if line == prefix or (line.startswith(prefix) and line[len(prefix)].isspace()):
            if not line.startswith(prefix + " "):
                raise BundleValidationError(f"malformed '{prefix}' diff header")
            if not in_git_header:
                raise BundleValidationError(f"'{prefix}' header without preceding 'diff --git'")
            _validate_diff_path_and_space_prefixes(
                line[len(prefix) + 1 :], allow_dev_null=False, header=prefix
            )
            git_ops.add(prefix)
            completes = (
                {"rename from", "rename to"} <= git_ops or {"copy from", "copy to"} <= git_ops
            )
            return True, completes

    return False, False


def _consume_hunk(
    line: str,
    raw_lines: list[str],
    idx: int,
    had_trailing_lf: bool,
    *,
    in_file_pair: bool,
) -> int:
    """Validates a ``@@`` header and its bounded hunk body; returns the next index."""
    if not in_file_pair:
        raise BundleValidationError("malformed diff: hunk before file header")
    hunk_match = _HUNK_HEADER_RE.fullmatch(line)
    if hunk_match is None:
        raise BundleValidationError("malformed unified diff hunk header")
    # _HUNK_HEADER_RE only allows '\t' inside the trailing '@@ <context>' suffix.
    if any((ord(ch) < 0x20 and ch != "\t") or 0x7F <= ord(ch) <= 0x9F for ch in line):
        raise BundleValidationError("control character in diff hunk header")

    old_len = int(hunk_match.group(2)) if hunk_match.group(2) is not None else 1
    new_len = int(hunk_match.group(4)) if hunk_match.group(4) is not None else 1
    n = len(raw_lines)
    i = idx + 1
    seen_old = 0
    seen_new = 0
    while seen_old < old_len or seen_new < new_len:
        if i >= n:
            raise BundleValidationError("truncated unified diff hunk")
        hline = _strip_crlf(raw_lines, i, had_trailing_lf)
        if hline == _NO_NEWLINE_MARKER and (seen_old + seen_new) > 0:
            i += 1
            continue
        if hline == "" or hline.startswith(" "):
            seen_old += 1
            seen_new += 1
        elif hline.startswith("-"):
            seen_old += 1
        elif hline.startswith("+"):
            seen_new += 1
        else:
            raise BundleValidationError("malformed line inside unified diff hunk")
        if seen_old > old_len or seen_new > new_len:
            raise BundleValidationError("unified diff hunk line count mismatch")
        i += 1
    if (
        i < n
        and (seen_old + seen_new) > 0
        and _strip_crlf(raw_lines, i, had_trailing_lf) == _NO_NEWLINE_MARKER
    ):
        i += 1
    return i


def validate_patch_diff_headers(diff_text: str) -> None:
    """Validates unified diff headers against a strict column-0 allowlist.

    Rejects .., leading /, backslash, protected VCS dirs, ctrl (<0x20 or
    0x7f..0x9f), bare CR, leading/trailing whitespace on non-hunk lines,
    unrecognized non-hunk lines, ed/context/binary diffs, modes outside
    100644/100755, and out-of-root rename/copy. Raises BundleValidationError.
    """
    if not isinstance(diff_text, str) or not diff_text.strip():
        raise BundleValidationError("patch diff must be a non-empty string")
    if "\x00" in diff_text:
        raise BundleValidationError("NUL byte in patch diff")

    # Split strictly on LF (never str.splitlines(), which splits on VT/FF/CR/NEL
    # and would hide embedded control characters inside diff headers).
    had_trailing_lf = diff_text.endswith("\n")
    raw_lines = diff_text.split("\n")
    if had_trailing_lf and raw_lines and raw_lines[-1] == "":
        raw_lines.pop()

    n = len(raw_lines)
    seen_header = False
    in_git_header = False
    in_file_pair = False
    git_ops: set[str] = set()
    i = 0
    while i < n:
        line = _strip_crlf(raw_lines, i, had_trailing_lf)
        if line == "":
            in_git_header = False
            in_file_pair = False
            git_ops.clear()
            i += 1
            continue

        _reject_disallowed_header_line(line)

        if line.startswith("--- "):
            _validate_file_header_pair(line, raw_lines, i, had_trailing_lf)
            seen_header = True
            in_git_header = False
            in_file_pair = True
            git_ops.clear()
            i += 2
            continue

        if line.startswith("+++ "):
            _validate_unified_file_header(line[4:], "+++")
            raise BundleValidationError("malformed diff: '+++' header without preceding '---'")

        if not line.startswith("@@") and _has_control_char(line):
            raise BundleValidationError("control character in diff header line")

        if line.startswith("diff --git"):
            if not line.startswith("diff --git "):
                raise BundleValidationError("malformed 'diff --git' header")
            _validate_diff_git_header(line[len("diff --git ") :])
            in_git_header = True
            in_file_pair = False
            git_ops.clear()
            i += 1
            continue

        if line.startswith("diff -"):
            _validate_plain_diff_header(line)
            in_git_header = False
            in_file_pair = False
            git_ops.clear()
            i += 1
            continue

        matched_ext, completes_header = _match_git_extended_header(
            line, in_git_header=in_git_header, git_ops=git_ops
        )
        if matched_ext:
            seen_header = seen_header or completes_header
            i += 1
            continue

        if line.startswith("Index:"):
            if not line.startswith("Index: "):
                raise BundleValidationError("malformed 'Index:' diff header")
            _validate_diff_path_and_space_prefixes(
                line[len("Index: ") :], allow_dev_null=False, header="Index:"
            )
            in_git_header = False
            in_file_pair = False
            git_ops.clear()
            i += 1
            continue

        if _SEPARATOR_RE.fullmatch(line) is not None:
            in_git_header = False
            in_file_pair = False
            git_ops.clear()
            i += 1
            continue

        if line.startswith("@@"):
            i = _consume_hunk(line, raw_lines, i, had_trailing_lf, in_file_pair=in_file_pair)
            continue

        raise BundleValidationError("unrecognized non-hunk line in patch diff")

    if not seen_header:
        raise BundleValidationError("patch diff contains no valid unified diff file headers")
