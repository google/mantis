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

"""Token, macro, alias, and attribute soundness rules for Rust/Verus sources."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

from . import Violation
from .lexer import (
    CLOSE_DELIMS,
    OPEN_TO_CLOSE,
    Token,
    attr_at,
    is_ident,
    is_preceded_by_colon2,
    is_punct,
    read_and_lex,
    split_attr_path,
    split_comma_items,
)
from .source_items import (
    check_byte_array_labels,
    check_outside_verus_items,
    check_pub_fn_requires,
    is_exact_cfg_test,
)

FORBIDDEN_IDENTS: frozenset[str] = frozenset({
    "unsafe",
    "assume",
    "assume_",
    "assume_termination",
    "admit",
    "axiom",
    "assume_specification",
    "exec_allows_no_decreases_clause",
    "skip_verify",
    "macro_rules",
})
ALLOWED_MACROS: frozenset[str] = frozenset({"verus", "seq"})
FORBIDDEN_MACROS: frozenset[str] = frozenset({
    "include",
    "include_str",
    "include_bytes",
    "cfg",
    "cfg_select",
    "cfg_match",
    "env",
    "option_env",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
})
ALLOWED_VERIFIER_ATTRS: frozenset[str] = frozenset({
    "loop_isolation",
    "opaque",
    "spinoff_prover",
})
ALLOWED_DERIVE_TRAITS: frozenset[str] = frozenset({
    "Copy",
    "Clone",
    "PartialEq",
    "Eq",
})
# Strict Rust keywords that can precede unary `!(...)` and cannot name macros.
_RUST_PREFIX_KEYWORDS: frozenset[str] = frozenset({
    "as", "await", "break", "const", "else", "fn", "for", "if", "in",
    "let", "loop", "match", "move", "mut", "pub", "ref", "return", "where",
    "while", "yield",
})
# Verus contextual keywords that can precede unary `!(...)`; aliasing to them is blocked.
_VERUS_PREFIX_KEYWORDS: frozenset[str] = frozenset({
    "decreases", "default_ensures", "ensures", "implies", "invariant",
    "invariant_except_break", "recommends", "requires", "returns", "via", "when",
})
_FORBIDDEN_ALIAS_TARGETS: frozenset[str] = (
    ALLOWED_MACROS
    | _VERUS_PREFIX_KEYWORDS
    | ALLOWED_DERIVE_TRAITS
    | frozenset({"allow", "derive", "forbid", "trigger", "verifier"})
)


def _has_parens(tokens: Sequence[Token]) -> bool:
    return len(tokens) >= 2 and is_punct(tokens[0], "(") and is_punct(tokens[-1], ")")


def _is_forbid_unsafe_code(inner: Sequence[Token]) -> bool:
    """Returns True for `forbid(unsafe_code)` (or `unsafe_code` in a comma list)."""
    if (
        len(inner) < 4
        or not is_ident(inner[0], "forbid")
        or not is_punct(inner[1], "(")
        or not is_punct(inner[-1], ")")
    ):
        return False
    return any(
        len(item) == 1 and is_ident(item[0], "unsafe_code")
        for item in split_comma_items(inner[2:-1])
    )


def _has_top_level_forbid_unsafe(
    tokens: Sequence[Token], pairs: dict[int, int]
) -> bool:
    delim_depth = 0
    for idx, tok in enumerate(tokens):
        if tok.kind == "PUNCT" and tok.value in OPEN_TO_CLOSE:
            delim_depth += 1
        elif tok.kind == "PUNCT" and tok.value in CLOSE_DELIMS:
            delim_depth -= 1
        elif delim_depth == 0:
            attr = attr_at(tokens, pairs, idx)
            if attr is not None:
                is_inner, open_b, close_b = attr
                if is_inner and _is_forbid_unsafe_code(tokens[open_b + 1 : close_b]):
                    return True
    return False


def audit_forbid_only_file(path: Path, rel_path: str) -> list[Violation]:
    """Audits a companion crate-root entrypoint for top-level `#![forbid(unsafe_code)]`."""
    tokens, pairs, _src, violations = read_and_lex(path, rel_path)
    if tokens is None:
        return violations
    if not _has_top_level_forbid_unsafe(tokens, pairs):
        violations.append(Violation(rel_path, 1, "missing top-level #![forbid(unsafe_code)]"))
    return violations


def _check_core_ident(
    tokens: Sequence[Token],
    idx: int,
    rel_path: str,
    verus_braces: set[int],
    const_lines: set[int],
    violations: list[Violation],
) -> None:
    """Checks one `IDENT` token for forbidden names, macros, and aliases."""
    n = len(tokens)
    tok = tokens[idx]
    if is_ident(tok, "const"):
        const_lines.add(tok.line)
    if tok.value in FORBIDDEN_IDENTS:
        violations.append(Violation(rel_path, tok.line, f"forbidden token '{tok.value}'"))
    elif tok.value.startswith("external"):
        violations.append(
            Violation(rel_path, tok.line, f"forbidden external* token '{tok.value}'")
        )

    if tok.value in FORBIDDEN_MACROS and idx + 1 < n:
        nxt = tokens[idx + 1]
        if is_punct(nxt, "!"):
            violations.append(Violation(rel_path, tok.line, f"forbidden macro '{tok.value}!'"))
        elif is_ident(nxt, "as"):
            violations.append(
                Violation(rel_path, tok.line, f"forbidden alias of macro '{tok.value}'")
            )
        elif is_punct(nxt, ":") and idx + 2 < n and is_punct(tokens[idx + 2], ":"):
            violations.append(
                Violation(rel_path, tok.line, f"forbidden path through macro '{tok.value}::'")
            )

    if (
        idx + 2 < n
        and is_punct(tokens[idx + 1], "!")
        and tokens[idx + 2].kind == "PUNCT"
        and tokens[idx + 2].value in OPEN_TO_CLOSE
    ):
        qualified = is_preceded_by_colon2(tokens, idx)
        is_prefix_kw = (
            not tok.raw
            and not qualified
            and (tok.value in _RUST_PREFIX_KEYWORDS or tok.value in _VERUS_PREFIX_KEYWORDS)
        )
        is_allowed_macro = not tok.raw and not qualified and tok.value in ALLOWED_MACROS
        if not is_prefix_kw and not is_allowed_macro and tok.value not in FORBIDDEN_MACROS:
            violations.append(
                Violation(
                    rel_path,
                    tok.line,
                    f"disallowed macro invocation '{tok.value}!' "
                    "(only unqualified `verus!` and `seq!` are allowed)",
                )
            )
        if is_allowed_macro and tok.value == "verus" and is_punct(tokens[idx + 2], "{"):
            verus_braces.add(idx + 2)

    if (
        is_ident(tok, "as")
        and idx + 1 < n
        and tokens[idx + 1].kind == "IDENT"
        and tokens[idx + 1].value in _FORBIDDEN_ALIAS_TARGETS
    ):
        violations.append(
            Violation(
                rel_path,
                tok.line,
                f"aliasing an item as '{tokens[idx + 1].value}' is forbidden",
            )
        )
    if (
        is_ident(tok, "derive", allow_raw=True)
        and idx + 1 < n
        and is_ident(tokens[idx + 1], "as")
    ):
        violations.append(Violation(rel_path, tok.line, "aliasing 'derive' is forbidden"))


def _check_verifier_attr(
    is_inner: bool,
    leading_c2: bool,
    path_idents: Sequence[Token],
    rest: Sequence[Token],
    prefix: str,
    rel_path: str,
    line: int,
    violations: list[Violation],
) -> None:
    is_allowed = (
        not is_inner
        and not leading_c2
        and len(path_idents) == 2
        and not path_idents[0].raw
        and path_idents[0].value == "verifier"
        and not path_idents[1].raw
        and path_idents[1].value in ALLOWED_VERIFIER_ATTRS
        and (not rest or _has_parens(rest))
    )
    if is_allowed:
        return
    if len(path_idents) == 1 and rest and is_punct(rest[0], "("):
        violations.append(
            Violation(rel_path, line, f"forbidden legacy {prefix}[verifier(...)] attribute")
        )
    else:
        attr_name = "::".join(t.value for t in path_idents)
        violations.append(
            Violation(rel_path, line, f"disallowed {prefix}[{attr_name}] attribute")
        )


def _check_derive_attr(
    is_inner: bool,
    leading_c2: bool,
    path_idents: Sequence[Token],
    rest: Sequence[Token],
    prefix: str,
    rel_path: str,
    line: int,
    violations: list[Violation],
) -> None:
    if (
        is_inner
        or leading_c2
        or len(path_idents) != 1
        or path_idents[0].raw
        or not _has_parens(rest)
    ):
        violations.append(Violation(rel_path, line, f"disallowed {prefix}[derive] attribute"))
        return
    for item in split_comma_items(rest[1:-1]):
        if not (
            len(item) == 1
            and item[0].kind == "IDENT"
            and not item[0].raw
            and item[0].value in ALLOWED_DERIVE_TRAITS
        ):
            trait_str = "".join(t.value for t in item) or "<empty>"
            violations.append(
                Violation(
                    rel_path,
                    line,
                    f"disallowed #[derive({trait_str})] trait "
                    "(only Copy, Clone, PartialEq, Eq are allowed)",
                )
            )


def _check_core_attr(
    tokens: Sequence[Token],
    attr: tuple[bool, int, int],
    rel_path: str,
    line: int,
    cfg_test_braces: set[int],
    violations: list[Violation],
) -> None:
    """Enforces the `gatekeeper_core` attribute allowlist and records `#[cfg(test)] mod`."""
    is_inner, open_b, close_b = attr
    inner = tokens[open_b + 1 : close_b]
    if not inner:
        return
    prefix = "#!" if is_inner else "#"
    leading_c2, path_idents, rest = split_attr_path(inner)
    head = inner[0]

    if any(t.value == "verifier" for t in path_idents):
        _check_verifier_attr(
            is_inner, leading_c2, path_idents, rest, prefix, rel_path, line, violations
        )
    elif path_idents and path_idents[-1].value == "derive":
        _check_derive_attr(
            is_inner, leading_c2, path_idents, rest, prefix, rel_path, line, violations
        )
    elif is_ident(head, "path", allow_raw=True):
        violations.append(Violation(rel_path, line, "forbidden #[path] attribute"))
    elif (
        (is_ident(head, "allow", allow_raw=True) or is_ident(head, "expect", allow_raw=True))
        and len(inner) >= 2
        and is_punct(inner[1], "(")
        and any(is_ident(t, "unsafe_code", allow_raw=True) for t in inner[2:])
    ):
        violations.append(
            Violation(rel_path, line, f"forbidden {prefix}[{head.value}(unsafe_code)]")
        )
    elif is_ident(head, "cfg_attr", allow_raw=True):
        violations.append(
            Violation(rel_path, line, f"forbidden {prefix}[cfg_attr(...)] attribute")
        )
    elif is_ident(head, "cfg", allow_raw=True):
        n = len(tokens)
        after = close_b + 1
        precedes_mod = (
            after + 1 < n
            and is_ident(tokens[after], "mod")
            and tokens[after + 1].kind == "IDENT"
        )
        if is_exact_cfg_test(is_inner, inner) and precedes_mod:
            if after + 2 < n and is_punct(tokens[after + 2], "{"):
                cfg_test_braces.add(after + 2)
        else:
            violations.append(
                Violation(
                    rel_path,
                    line,
                    f"forbidden {prefix}[cfg(...)] attribute "
                    "(only #[cfg(test)] immediately preceding `mod <ident>` is allowed)",
                )
            )
    else:
        is_simple = not leading_c2 and len(path_idents) == 1 and not path_idents[0].raw
        attr_name = path_idents[0].value if is_simple else ""
        has_parens = _has_parens(rest)
        is_allowed_attr = (
            (attr_name == "allow" and has_parens)
            or (attr_name == "forbid" and is_inner and has_parens)
            or (attr_name == "trigger" and not is_inner and (len(inner) == 1 or has_parens))
        )
        if not is_allowed_attr:
            shown = "::".join(t.value for t in path_idents) or head.value
            violations.append(
                Violation(rel_path, line, f"disallowed {prefix}[{shown}] attribute")
            )


def audit_core_rs_file(
    path: Path, rel_path: str, *, require_forbid_unsafe: bool
) -> list[Violation]:
    """Runs all four static soundness passes on one `gatekeeper_core/src/` file."""
    tokens, pairs, src, violations = read_and_lex(path, rel_path)
    if tokens is None:
        return violations

    if require_forbid_unsafe and not _has_top_level_forbid_unsafe(tokens, pairs):
        violations.append(Violation(rel_path, 1, "missing top-level #![forbid(unsafe_code)]"))

    verus_braces: set[int] = set()
    cfg_test_braces: set[int] = set()
    const_lines: set[int] = set()

    # Pass 1: inspect attributes, forbidden tokens/macros, and mark allowed brace scopes.
    for idx, tok in enumerate(tokens):
        if tok.kind == "IDENT":
            _check_core_ident(tokens, idx, rel_path, verus_braces, const_lines, violations)
        attr = attr_at(tokens, pairs, idx)
        if attr is not None:
            _check_core_attr(tokens, attr, rel_path, tok.line, cfg_test_braces, violations)

    # Pass 2: allowlist top-level items outside `verus! { ... }` and `#[cfg(test)] mod`.
    violations.extend(
        check_outside_verus_items(
            tokens, pairs, 0, len(tokens), verus_braces, cfg_test_braces, rel_path
        )
    )

    # Pass 3: restrict exec `pub fn` `requires` clauses inside `verus! { ... }` to `*.wf()`.
    for open_b in sorted(verus_braces):
        violations.extend(
            check_pub_fn_requires(tokens, pairs, open_b + 1, pairs[open_b], rel_path)
        )

    # Pass 4: verify labeled `[u8; N]` byte-array constants match their comment labels.
    violations.extend(check_byte_array_labels(src, rel_path, const_lines))

    return violations
