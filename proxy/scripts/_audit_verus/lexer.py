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

"""Stdlib-only Rust/Verus lexer, delimiter matcher, and token-stream primitives."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Sequence

from . import AuditInputError, Violation

OPEN_TO_CLOSE: dict[str, str] = {"(": ")", "[": "]", "{": "}"}
CLOSE_DELIMS: frozenset[str] = frozenset({")", "]", "}"})
_ASCII_RUST_WHITESPACE: frozenset[str] = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c"})


@dataclass(frozen=True)
class Token:
    kind: str  # "IDENT", "PUNCT", "LIT", "LIFETIME"
    value: str
    line: int
    raw: bool = False


class LexError(ValueError):
    """Raised on an unterminated comment or literal in Rust source."""

    def __init__(self, line: int, message: str) -> None:
        super().__init__(message)
        self.line = line
        self.message = message


def _is_ident_start(ch: str) -> bool:
    return ch == "_" or ch.isidentifier()


def _is_ident_continue(ch: str) -> bool:
    return ("_" + ch).isidentifier()


def _scan_block_comment(src: str, start_idx: int, line: int) -> tuple[int, int]:
    """Scans a nested `/* ... */` block comment (including `/**` and `/*!`)."""
    n = len(src)
    start_line = line
    depth = 1
    i = start_idx + 2
    while i < n and depth > 0:
        if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
            depth += 1
            i += 2
        elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
            depth -= 1
            i += 2
        else:
            if src[i] == "\n":
                line += 1
            i += 1
    if depth != 0:
        raise LexError(start_line, "unterminated block comment")
    return i, line


def _scan_raw_string(src: str, quote_idx: int, hashes: int, line: int) -> tuple[int, int]:
    """Scans from opening `"` of a raw string to the index past its closing `"` + `#`*hashes."""
    n = len(src)
    start_line = line
    closing = '"' + ("#" * hashes)
    i = quote_idx + 1
    while i < n:
        ch = src[i]
        if ch == "\n":
            line += 1
            i += 1
        elif ch == '"' and src.startswith(closing, i):
            return i + len(closing), line
        else:
            i += 1
    raise LexError(start_line, "unterminated raw string literal")


def _scan_quoted_string(src: str, quote_idx: int, line: int) -> tuple[int, int]:
    """Scans a double-quoted string/byte-string/c-string literal."""
    n = len(src)
    start_line = line
    i = quote_idx + 1
    while i < n:
        ch = src[i]
        if ch == "\\":
            if i + 1 >= n:
                raise LexError(start_line, "unterminated escape in string literal")
            if src[i + 1] == "\n":
                line += 1
            i += 2
        elif ch == '"':
            return i + 1, line
        else:
            if ch == "\n":
                line += 1
            i += 1
    raise LexError(start_line, "unterminated string literal")


def _scan_escaped_char(src: str, quote_idx: int, line: int) -> tuple[int, int]:
    """Scans a single-quoted char/byte literal whose body begins with `\\`."""
    n = len(src)
    i = quote_idx + 2  # past `'\`
    if i >= n:
        raise LexError(line, "unterminated character literal")
    esc = src[i]
    if esc == "u":
        if i + 1 >= n or src[i + 1] != "{":
            raise LexError(line, "malformed unicode escape in character literal")
        end_brace = src.find("}", i + 2)
        if end_brace == -1 or "\n" in src[i + 2 : end_brace]:
            raise LexError(line, "unterminated unicode escape in character literal")
        i = end_brace + 1
    elif esc == "x":
        i += 3
    else:
        if esc == "\n":
            raise LexError(line, "unterminated character literal")
        i += 1
    if i >= n or src[i] != "'":
        raise LexError(line, "unterminated character literal")
    return i + 1, line


def _try_raw_string_prefix(src: str, r_idx: int) -> Optional[tuple[int, int]]:
    """If `src[r_idx]` is `r` starting `r#*"`, returns `(quote_idx, hashes)`."""
    n = len(src)
    j = r_idx + 1
    while j < n and src[j] == "#":
        j += 1
    if j < n and src[j] == '"':
        return j, j - (r_idx + 1)
    return None


def _scan_lit_suffix(src: str, i: int) -> int:
    n = len(src)
    if i < n and _is_ident_start(src[i]):
        i += 1
        while i < n and _is_ident_continue(src[i]):
            i += 1
    return i


def _try_scan_prefixed_literal(
    src: str, i: int, line: int
) -> Optional[tuple[Token, int, int]]:
    """Scans `b`/`c`-prefixed string, raw string, or byte-char literals, if present."""
    n = len(src)
    ch = src[i]
    nxt = src[i + 1]
    tok_line = line
    if nxt == '"':
        end, line = _scan_quoted_string(src, i + 1, line)
        return Token("LIT", "", tok_line), _scan_lit_suffix(src, end), line
    if ch == "b" and nxt == "'":
        if i + 2 >= n:
            raise LexError(tok_line, "unterminated byte literal")
        if src[i + 2] == "\\":
            end, line = _scan_escaped_char(src, i + 1, line)
        elif (
            i + 3 < n
            and src[i + 3] == "'"
            and src[i + 2] not in ("'", "\n", "\r", "\t")
        ):
            end = i + 4
        else:
            raise LexError(tok_line, "unterminated byte literal")
        return Token("LIT", "", tok_line), _scan_lit_suffix(src, end), line
    if nxt == "r":
        raw_info = _try_raw_string_prefix(src, i + 1)
        if raw_info is not None:
            end, line = _scan_raw_string(src, raw_info[0], raw_info[1], line)
            return Token("LIT", "", tok_line), _scan_lit_suffix(src, end), line
    return None


def _try_scan_raw_string_or_ident(
    src: str, i: int, line: int
) -> Optional[tuple[Token, int, int]]:
    """Scans a raw string literal (`r#*"..."#*`) or raw identifier (`r#ident`)."""
    n = len(src)
    raw_info = _try_raw_string_prefix(src, i)
    if raw_info is not None:
        tok_line = line
        end, line = _scan_raw_string(src, raw_info[0], raw_info[1], line)
        return Token("LIT", "", tok_line), _scan_lit_suffix(src, end), line
    if i + 2 < n and src[i + 1] == "#" and _is_ident_start(src[i + 2]):
        j = i + 3
        while j < n and _is_ident_continue(src[j]):
            j += 1
        return Token("IDENT", src[i + 2 : j], line, raw=True), j, line
    return None


def _scan_char_or_lifetime(src: str, i: int, line: int) -> tuple[Token, int, int]:
    """Scans a single-quoted character literal or lifetime starting at `i`."""
    n = len(src)
    tok_line = line
    if i + 1 >= n:
        raise LexError(tok_line, "unterminated character literal or lifetime")
    if src[i + 1] == "\\":
        end, line = _scan_escaped_char(src, i, line)
        return Token("LIT", "", tok_line), _scan_lit_suffix(src, end), line
    if (
        i + 2 < n
        and src[i + 2] == "'"
        and src[i + 1] not in ("'", "\n", "\r", "\t")
    ):
        return Token("LIT", "", tok_line), _scan_lit_suffix(src, i + 3), line
    if (
        src[i + 1] == "r"
        and i + 3 < n
        and src[i + 2] == "#"
        and _is_ident_start(src[i + 3])
    ):
        j = i + 4
        while j < n and _is_ident_continue(src[j]):
            j += 1
        return Token("LIFETIME", src[i:j], tok_line), j, line
    if _is_ident_start(src[i + 1]):
        j = i + 2
        while j < n and _is_ident_continue(src[j]):
            j += 1
        return Token("LIFETIME", src[i:j], tok_line), j, line
    raise LexError(tok_line, "unterminated character literal")


def tokenize_rust(src: str) -> list[Token]:
    """Tokenizes Rust/Verus source, stripping comments and collapsing literals.

    Handles `//` line comments, nested `/* ... */` block comments, regular and
    raw string/byte-string/c-string literals, char and byte-char literals,
    lifetimes (`'a`, `'static`, `'_`, `'r#foo`), and raw identifiers (`r#foo`).
    """
    if src.startswith("\ufeff"):
        raise LexError(1, "leading UTF-8 BOM (U+FEFF) is forbidden")
    if src.startswith("#!") and not src.startswith("#!["):
        raise LexError(1, "shebang line (or '#!' not immediately followed by '[') is forbidden")

    tokens: list[Token] = []
    n = len(src)
    i = 0
    line = 1

    while i < n:
        ch = src[i]
        if ch in _ASCII_RUST_WHITESPACE:
            if ch == "\n":
                line += 1
            i += 1
            continue

        # Line comment (including `///` and `//!`).
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            nl = src.find("\n", i + 2)
            if nl == -1:
                break
            i = nl + 1
            line += 1
            continue

        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i, line = _scan_block_comment(src, i, line)
            continue

        if ch == '"':
            tok_line = line
            i, line = _scan_quoted_string(src, i, line)
            i = _scan_lit_suffix(src, i)
            tokens.append(Token("LIT", "", tok_line))
            continue

        if ch in ("b", "c") and i + 1 < n:
            scanned = _try_scan_prefixed_literal(src, i, line)
            if scanned is not None:
                tok, i, line = scanned
                tokens.append(tok)
                continue

        if ch == "r":
            scanned = _try_scan_raw_string_or_ident(src, i, line)
            if scanned is not None:
                tok, i, line = scanned
                tokens.append(tok)
                continue

        if ch == "'":
            tok, i, line = _scan_char_or_lifetime(src, i, line)
            tokens.append(tok)
            continue

        # Numeric literal (with optional type suffix; avoids consuming `..`).
        if ch.isascii() and ch.isdigit():
            tok_line = line
            j = i + 1
            while j < n and _is_ident_continue(src[j]):
                j += 1
            tokens.append(Token("LIT", src[i:j], tok_line))
            i = j
            continue

        if _is_ident_start(ch):
            j = i + 1
            while j < n and _is_ident_continue(src[j]):
                j += 1
            tokens.append(Token("IDENT", src[i:j], line))
            i = j
            continue

        if not ch.isascii():
            raise LexError(
                line,
                f"non-ASCII character U+{ord(ch):04X} outside comment/literal/identifier",
            )
        tokens.append(Token("PUNCT", ch, line))
        i += 1

    return tokens


def match_delimiters(
    tokens: Sequence[Token], rel_path: str
) -> tuple[dict[int, int], list[Violation]]:
    pairs: dict[int, int] = {}
    violations: list[Violation] = []
    stack: list[tuple[str, int, int]] = []
    for idx, tok in enumerate(tokens):
        if tok.kind != "PUNCT":
            continue
        if tok.value in OPEN_TO_CLOSE:
            stack.append((tok.value, idx, tok.line))
        elif tok.value in CLOSE_DELIMS:
            if not stack or OPEN_TO_CLOSE[stack[-1][0]] != tok.value:
                violations.append(
                    Violation(rel_path, tok.line, f"unmatched closing delimiter '{tok.value}'")
                )
                return pairs, violations
            _, open_idx, _ = stack.pop()
            pairs[open_idx] = idx
    if stack:
        open_ch, _, open_line = stack[-1]
        violations.append(
            Violation(rel_path, open_line, f"unclosed delimiter '{open_ch}'")
        )
    return pairs, violations


def is_ident(tok: Token, name: str, *, allow_raw: bool = False) -> bool:
    return tok.kind == "IDENT" and tok.value == name and (allow_raw or not tok.raw)


def is_punct(tok: Token, ch: str) -> bool:
    return tok.kind == "PUNCT" and tok.value == ch


def is_preceded_by_colon2(tokens: Sequence[Token], idx: int) -> bool:
    return idx >= 2 and is_punct(tokens[idx - 1], ":") and is_punct(tokens[idx - 2], ":")


def attr_at(
    tokens: Sequence[Token], pairs: dict[int, int], idx: int
) -> Optional[tuple[bool, int, int]]:
    """If an attribute starts at `idx`, returns `(is_inner, open_bracket, close_bracket)`."""
    if not is_punct(tokens[idx], "#"):
        return None
    n = len(tokens)
    if idx + 1 < n and is_punct(tokens[idx + 1], "["):
        close_idx = pairs.get(idx + 1)
        if close_idx is not None:
            return False, idx + 1, close_idx
    if idx + 2 < n and is_punct(tokens[idx + 1], "!") and is_punct(tokens[idx + 2], "["):
        close_idx = pairs.get(idx + 2)
        if close_idx is not None:
            return True, idx + 2, close_idx
    return None


def split_attr_path(inner: Sequence[Token]) -> tuple[bool, list[Token], Sequence[Token]]:
    """Splits an attribute body into `(leading_colon2, path_idents, rest)`."""
    i = 0
    leading = False
    if len(inner) >= 2 and is_punct(inner[0], ":") and is_punct(inner[1], ":"):
        leading = True
        i = 2
    idents: list[Token] = []
    while i < len(inner) and inner[i].kind == "IDENT":
        idents.append(inner[i])
        i += 1
        if i + 1 < len(inner) and is_punct(inner[i], ":") and is_punct(inner[i + 1], ":"):
            i += 2
        else:
            break
    return leading, idents, inner[i:]


def split_comma_items(tokens: Sequence[Token]) -> list[list[Token]]:
    """Splits `tokens` on top-level commas, keeping empty segments except one trailing."""
    items: list[list[Token]] = []
    cur: list[Token] = []
    depth = 0
    for tok in tokens:
        if tok.kind == "PUNCT" and tok.value in OPEN_TO_CLOSE:
            depth += 1
            cur.append(tok)
        elif tok.kind == "PUNCT" and tok.value in CLOSE_DELIMS:
            depth -= 1
            cur.append(tok)
        elif depth == 0 and is_punct(tok, ","):
            items.append(cur)
            cur = []
        else:
            cur.append(tok)
    if cur:
        items.append(cur)
    return items


def skip_angle_brackets(
    tokens: Sequence[Token], pairs: dict[int, int], start: int, end: int
) -> int:
    """Advances past a `<...>` generic argument list starting at `start`."""
    angle = 1
    j = start + 1
    while j < end and angle > 0:
        if tokens[j].kind == "PUNCT" and tokens[j].value in OPEN_TO_CLOSE:
            j = pairs[j] + 1
            continue
        if is_punct(tokens[j], "<"):
            angle += 1
        elif is_punct(tokens[j], ">") and not is_punct(tokens[j - 1], "-"):
            angle -= 1
        j += 1
    return j


def read_and_lex(
    path: Path, rel_path: str
) -> tuple[Optional[list[Token]], dict[int, int], str, list[Violation]]:
    """Reads, tokenizes, and delimiter-matches a non-symlink Rust source file."""
    if path.is_symlink():
        return None, {}, "", [Violation(rel_path, 1, "symlinked source file is forbidden")]
    try:
        src = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditInputError(f"cannot read {rel_path}: {exc}") from exc
    try:
        tokens = tokenize_rust(src)
    except LexError as exc:
        return None, {}, src, [Violation(rel_path, exc.line, exc.message)]
    pairs, delim_violations = match_delimiters(tokens, rel_path)
    if delim_violations:
        return None, {}, src, delim_violations
    return tokens, pairs, src, []
