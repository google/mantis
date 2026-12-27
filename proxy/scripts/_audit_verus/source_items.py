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

"""Item-level, `pub fn` `requires`, and byte-array label checks for `gatekeeper_core`."""

from __future__ import annotations

import re
from typing import Optional, Sequence

from . import Violation
from .lexer import (
    CLOSE_DELIMS,
    OPEN_TO_CLOSE,
    Token,
    attr_at,
    is_ident,
    is_punct,
    skip_angle_brackets,
    split_comma_items,
)

_FN_MODIFIERS: frozenset[str] = frozenset({
    "async", "broadcast", "closed", "const", "exec", "extern",
    "open", "proof", "spec", "uninterp",
})
_SPEC_CLAUSE_KEYWORDS: frozenset[str] = frozenset({
    "decreases", "default_ensures", "ensures",
    "no_unwind", "opens_invariants", "recommends", "returns", "via", "when", "where",
})
_POST_REQUIRES_CLAUSES: frozenset[str] = frozenset({
    "decreases", "default_ensures", "ensures", "recommends", "returns",
})
_REQUIRES_BLOCK_FOLLOW_PUNCT: frozenset[str] = frozenset({
    "{", ",", "&", "|", "=", "!", "<", ">",
})
_ASCII_HEX_DIGITS: frozenset[str] = frozenset("0123456789abcdefABCDEF")
_BYTE_CONST_RE = re.compile(
    r"^[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?const[ \t]+([A-Za-z_][A-Za-z0-9_]*)"
    r"[ \t]*:[ \t]*\[[ \t]*u8[ \t]*;[ \t]*([0-9][0-9_]*)[ \t]*\][ \t]*=[ \t]*\[",
    re.MULTILINE,
)
_BYTE_LABEL_RE = re.compile(r'^///?[ \t]*"((?:\\.|[^"\\])*)"[ \t]*$')
_BYTE_ELEM_RE = re.compile(
    r"b'(\\x[0-9a-fA-F]{2}|\\.|[^'\\])'|(0x[0-9a-fA-F_]+|[0-9][0-9_]*)(?:u8)?"
)
_SIMPLE_ESCAPES: dict[str, int] = {
    "n": 0x0A, "r": 0x0D, "t": 0x09, "0": 0x00,
    "\\": 0x5C, '"': 0x22, "'": 0x27,
}


def is_exact_cfg_test(is_inner: bool, inner: Sequence[Token]) -> bool:
    """Returns True iff the attribute is an exact outer `#[cfg(test)]`."""
    return (
        not is_inner
        and len(inner) == 4
        and is_ident(inner[0], "cfg")
        and is_punct(inner[1], "(")
        and is_ident(inner[2], "test")
        and is_punct(inner[3], ")")
    )


def _is_wf_conjunct(item: Sequence[Token]) -> bool:
    """Matches `<ident>.wf()` (incl. `self.wf()`) or `old(self).wf()`."""
    if len(item) == 5:
        return (
            item[0].kind == "IDENT"
            and not item[0].raw
            and is_punct(item[1], ".")
            and is_ident(item[2], "wf")
            and is_punct(item[3], "(")
            and is_punct(item[4], ")")
        )
    if len(item) == 8:
        return (
            is_ident(item[0], "old")
            and is_punct(item[1], "(")
            and is_ident(item[2], "self")
            and is_punct(item[3], ")")
            and is_punct(item[4], ".")
            and is_ident(item[5], "wf")
            and is_punct(item[6], "(")
            and is_punct(item[7], ")")
        )
    return False


def _split_and_conjuncts(comma_items: Sequence[Sequence[Token]]) -> list[list[Token]]:
    """Splits each comma-separated `requires` item on top-level `&&`."""
    conjuncts: list[list[Token]] = []
    for citem in comma_items:
        cur: list[Token] = []
        depth = 0
        m = 0
        while m < len(citem):
            ct = citem[m]
            if ct.kind == "PUNCT" and ct.value in OPEN_TO_CLOSE:
                depth += 1
                cur.append(ct)
            elif ct.kind == "PUNCT" and ct.value in CLOSE_DELIMS:
                depth -= 1
                cur.append(ct)
            elif (
                depth == 0
                and is_punct(ct, "&")
                and m + 1 < len(citem)
                and is_punct(citem[m + 1], "&")
            ):
                conjuncts.append(cur)
                cur = []
                m += 2
                continue
            else:
                cur.append(ct)
            m += 1
        conjuncts.append(cur)
    return conjuncts


def _parse_exec_pub_fn_header(
    tokens: Sequence[Token], pairs: dict[int, int], idx: int, end: int
) -> Optional[tuple[int, str, int]]:
    """If an unrestricted exec `pub fn` starts at `idx`, returns `(fn_line, name, sig_idx)`."""
    if not is_ident(tokens[idx], "pub"):
        return None
    # Skip restricted visibility like `pub(crate)` / `pub(super)`.
    if idx + 1 < end and is_punct(tokens[idx + 1], "("):
        return None
    j = idx + 1
    is_ghost_fn = False
    while (
        j < end
        and tokens[j].kind == "IDENT"
        and not tokens[j].raw
        and tokens[j].value in _FN_MODIFIERS
    ):
        mod = tokens[j].value
        if mod in ("proof", "spec"):
            is_ghost_fn = True
        j += 1
        if mod == "extern" and j < end and tokens[j].kind == "LIT":
            j += 1
    if is_ghost_fn or j >= end or not is_ident(tokens[j], "fn"):
        return None
    fn_line = tokens[j].line
    j += 1
    fn_name = tokens[j].value if j < end and tokens[j].kind == "IDENT" else "<fn>"
    if j < end and tokens[j].kind == "IDENT":
        j += 1
    # Skip optional generic parameter list `<...>` and parameter list `(...)`.
    if j < end and is_punct(tokens[j], "<"):
        j = skip_angle_brackets(tokens, pairs, j, end)
    if j < end and is_punct(tokens[j], "("):
        j = pairs[j] + 1
    return fn_line, fn_name, j


def _check_requires_clause(
    tokens: Sequence[Token],
    pairs: dict[int, int],
    req_idx: int,
    end: int,
    fn_name: str,
    fn_line: int,
    rel_path: str,
) -> tuple[int, bool, Optional[Violation]]:
    """Validates one `requires` clause; returns `(next_idx, stop_sig, violation)`."""
    req_line = tokens[req_idx].line
    k = req_idx + 1
    while k < end:
        kt = tokens[k]
        if is_punct(kt, "{") or is_punct(kt, ";"):
            break
        if kt.kind == "IDENT" and not kt.raw and kt.value in _SPEC_CLAUSE_KEYWORDS:
            break
        if kt.kind == "PUNCT" and kt.value in ("(", "["):
            k = pairs[k] + 1
            continue
        k += 1
    if k < end and is_punct(tokens[k], "{"):
        after_b = pairs[k] + 1
        if after_b < end and (
            (
                tokens[after_b].kind == "PUNCT"
                and tokens[after_b].value in _REQUIRES_BLOCK_FOLLOW_PUNCT
            )
            or (
                tokens[after_b].kind == "IDENT"
                and not tokens[after_b].raw
                and tokens[after_b].value in _SPEC_CLAUSE_KEYWORDS
            )
        ):
            return (
                k,
                True,
                Violation(
                    rel_path,
                    req_line,
                    f"exec `pub fn {fn_name}` `requires` may contain only "
                    "`<ident>.wf()` / `self.wf()` / `old(self).wf()` conjuncts",
                ),
            )
    conjuncts = _split_and_conjuncts(split_comma_items(tokens[req_idx + 1 : k]))
    if not conjuncts or any(not _is_wf_conjunct(c) for c in conjuncts):
        return (
            k,
            False,
            Violation(
                rel_path,
                req_line,
                f"exec `pub fn {fn_name}` (line {fn_line}) `requires` may contain only "
                "`<ident>.wf()` / `self.wf()` / `old(self).wf()` conjuncts",
            ),
        )
    return k, False, None


def check_pub_fn_requires(
    tokens: Sequence[Token], pairs: dict[int, int], start: int, end: int, rel_path: str
) -> list[Violation]:
    """Requires every exec `pub fn` `requires` clause to hold only `*.wf()` conjuncts."""
    violations: list[Violation] = []
    i = start
    while i < end:
        header = _parse_exec_pub_fn_header(tokens, pairs, i, end)
        if header is None:
            i += 1
            continue
        fn_line, fn_name, j = header
        # Scan signature up to body `{` or `;` for `requires`.
        in_type_sig = True
        while j < end:
            tok = tokens[j]
            if is_punct(tok, "{") or is_punct(tok, ";"):
                break
            if tok.kind == "PUNCT" and tok.value in ("(", "["):
                j = pairs[j] + 1
                continue
            if in_type_sig and is_punct(tok, "<"):
                j = skip_angle_brackets(tokens, pairs, j, end)
                continue
            if tok.kind == "IDENT" and not tok.raw and tok.value in _POST_REQUIRES_CLAUSES:
                in_type_sig = False
                j += 1
                continue
            if is_ident(tok, "requires"):
                j, stop_sig, err = _check_requires_clause(
                    tokens, pairs, j, end, fn_name, fn_line, rel_path
                )
                if err is not None:
                    violations.append(err)
                if stop_sig:
                    break
                continue
            j += 1
        i += 1
    return violations


def _check_outside_attr(
    tokens: Sequence[Token],
    pairs: dict[int, int],
    idx: int,
    end: int,
    attr: tuple[bool, int, int],
    cfg_test_braces: set[int],
    rel_path: str,
) -> tuple[int, Optional[Violation]]:
    """Checks an attribute outside `verus! { ... }`; returns `(next_idx, violation)`."""
    is_inner, open_b, close_b = attr
    inner = tokens[open_b + 1 : close_b]
    if (
        len(inner) >= 3
        and is_punct(inner[1], "(")
        and is_punct(inner[-1], ")")
        and (
            (is_inner and (is_ident(inner[0], "forbid") or is_ident(inner[0], "allow")))
            or (not is_inner and is_ident(inner[0], "allow"))
        )
    ):
        return close_b + 1, None
    if (
        is_exact_cfg_test(is_inner, inner)
        and close_b + 3 < end
        and is_ident(tokens[close_b + 1], "mod")
        and tokens[close_b + 2].kind == "IDENT"
    ):
        term = close_b + 3
        if is_punct(tokens[term], ";"):
            return term + 1, None
        if term in cfg_test_braces:
            return pairs[term] + 1, None
    prefix = "#!" if is_inner else "#"
    return (
        close_b + 1,
        Violation(
            rel_path,
            tokens[idx].line,
            f"disallowed {prefix}[...] attribute outside `verus! {{ ... }}`",
        ),
    )


def _skip_disallowed_item(
    tokens: Sequence[Token], pairs: dict[int, int], start: int, end: int
) -> int:
    j = start + 1
    while j < end:
        if is_punct(tokens[j], ";"):
            return j + 1
        if is_punct(tokens[j], "{"):
            j = pairs[j] + 1
            if j < end and is_punct(tokens[j], ";"):
                j += 1
            return j
        if tokens[j].kind == "PUNCT" and tokens[j].value in OPEN_TO_CLOSE:
            j = pairs[j] + 1
        else:
            j += 1
    return j


def check_outside_verus_items(
    tokens: Sequence[Token],
    pairs: dict[int, int],
    start: int,
    end: int,
    verus_braces: set[int],
    cfg_test_braces: set[int],
    rel_path: str,
) -> list[Violation]:
    """Allowlists items outside `verus! { ... }` and `#[cfg(test)] mod`."""
    violations: list[Violation] = []
    i = start
    while i < end:
        attr = attr_at(tokens, pairs, i)
        if attr is not None:
            i, err = _check_outside_attr(
                tokens, pairs, i, end, attr, cfg_test_braces, rel_path
            )
            if err is not None:
                violations.append(err)
            continue

        tok = tokens[i]
        # `verus! { ... }`
        if (
            is_ident(tok, "verus")
            and i + 2 < end
            and is_punct(tokens[i + 1], "!")
            and (i + 2) in verus_braces
        ):
            i = pairs[i + 2] + 1
            continue

        # Private `use ...;` (not `pub use`).
        if is_ident(tok, "use"):
            j = i + 1
            while j < end and not is_punct(tokens[j], ";"):
                if tokens[j].kind == "PUNCT" and tokens[j].value in OPEN_TO_CLOSE:
                    j = pairs[j] + 1
                else:
                    j += 1
            if j >= end:
                violations.append(
                    Violation(rel_path, tok.line, "unterminated `use` item outside `verus! { ... }`")
                )
                break
            i = j + 1
            continue

        # `mod <ident>;` / `mod <ident> { ... }` / `pub mod <ident>;` / `pub mod <ident> { ... }`
        if is_ident(tok, "pub") and i + 1 < end and is_ident(tokens[i + 1], "mod"):
            mod_idx = i + 1
        elif is_ident(tok, "mod"):
            mod_idx = i
        else:
            mod_idx = -1
        if mod_idx != -1 and mod_idx + 2 < end and tokens[mod_idx + 1].kind == "IDENT":
            term = mod_idx + 2
            if is_punct(tokens[term], ";"):
                i = term + 1
                continue
            if is_punct(tokens[term], "{"):
                violations.extend(
                    check_outside_verus_items(
                        tokens, pairs, term + 1, pairs[term], verus_braces, cfg_test_braces, rel_path
                    )
                )
                i = pairs[term] + 1
                continue

        violations.append(
            Violation(
                rel_path,
                tok.line,
                f"disallowed item starting with '{tok.value}' outside `verus! {{ ... }}`",
            )
        )
        i = _skip_disallowed_item(tokens, pairs, i, end)
    return violations


def _decode_rust_ascii_escapes(raw: str) -> Optional[bytes]:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "\\":
            if not ch.isascii():
                return None
            out.append(ord(ch))
            i += 1
            continue
        if i + 1 >= n:
            return None
        esc = raw[i + 1]
        if esc in _SIMPLE_ESCAPES:
            out.append(_SIMPLE_ESCAPES[esc])
            i += 2
        elif esc == "x" and i + 4 <= n:
            hex_pair = raw[i + 2 : i + 4]
            if not all(c in _ASCII_HEX_DIGITS for c in hex_pair):
                return None
            out.append(int(hex_pair, 16))
            i += 4
        else:
            return None
    return bytes(out)


def _parse_byte_array_literal(src: str, pos: int) -> Optional[bytes]:
    """Parses byte literal elements starting after `[` up to the closing `]`."""
    actual = bytearray()
    while pos < len(src):
        while pos < len(src) and src[pos] in " \t\r\n,":
            pos += 1
        if src.startswith("//", pos):
            nl = src.find("\n", pos + 2)
            pos = len(src) if nl == -1 else nl + 1
            continue
        if pos < len(src) and src[pos] == "]":
            return bytes(actual)
        em = _BYTE_ELEM_RE.match(src, pos)
        if em is None:
            return None
        if em.group(1) is not None:
            dec = _decode_rust_ascii_escapes(em.group(1))
            if dec is None or len(dec) != 1:
                return None
            actual.append(dec[0])
        else:
            num_str = em.group(2).replace("_", "")
            try:
                val = int(num_str[2:], 16) if num_str.startswith("0x") else int(num_str, 10)
            except ValueError:
                return None
            if not (0 <= val <= 255):
                return None
            actual.append(val)
        pos = em.end()
    return None


def check_byte_array_labels(
    src: str, rel_path: str, const_lines: set[int]
) -> list[Violation]:
    """Checks `[u8; N]` constants preceded by a `// "..."` / `/// "..."` label."""
    lines = src.split("\n")
    violations: list[Violation] = []
    for m in _BYTE_CONST_RE.finditer(src):
        lineno = src.count("\n", 0, m.start()) + 1
        if lineno not in const_lines:
            continue
        j = lineno - 2
        while j >= 0 and lines[j].strip().startswith("#["):
            j -= 1
        if j < 0:
            continue
        prev = lines[j].strip()
        if not re.match(r'^///?[ \t]*"', prev):
            continue
        name = m.group(1)
        declared_len = int(m.group(2).replace("_", ""))
        lm = _BYTE_LABEL_RE.match(prev)
        expected = _decode_rust_ascii_escapes(lm.group(1)) if lm is not None else None
        if expected is None:
            violations.append(
                Violation(rel_path, j + 1, f"malformed comment label for byte constant '{name}'")
            )
            continue
        actual = _parse_byte_array_literal(src, m.end())
        if actual is None:
            violations.append(
                Violation(rel_path, lineno, f"cannot parse byte literal array for '{name}'")
            )
        elif len(actual) != declared_len or actual != expected:
            violations.append(
                Violation(
                    rel_path,
                    lineno,
                    f"byte constant '{name}' (len={len(actual)}, declared={declared_len}) "
                    f"does not match comment label on line {j + 1}",
                )
            )
    return violations
