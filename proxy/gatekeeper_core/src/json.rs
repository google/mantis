// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Verified strict RFC 8259 JSON parser, canonical compact emitter, and
//! bounded integer lexeme parsers.
//!
//! Proves soundness against `specs::spec_parse`, bounds, termination,
//! panic-freedom, and the canonical roundtrip theorem
//! `spec_parse(spec_emit_json(v, MAX_JSON_DEPTH)) == Some(v)`.
//!
//! **Not proved:** `parse_json` and `emit_json` guarantee
//! `r.wf() && spec_is_strike(r.reason)` on their `Err` arms (soundness only;
//! completeness is not proved, so an
//! always-rejecting implementation would satisfy the contract). Parser
//! completeness is guarded by the reverse differential checks against
//! `serde_json` in `proxy/fuzz` (`fuzz_json` and `diff_json`).

// Explicit `match` on `Result`/`Option` avoids `Try`/`From` desugaring in Verus.
#![allow(clippy::question_mark)]

// Wildcard import avoids naming ghost-only `spec_*` / `SpecJson` items directly,
// so plain `cargo build` (with ghost erasure) succeeds without `#[cfg(verus_keep_ghost)]`.
use super::specs::*;
use vstd::prelude::*;

verus! {

const I64_MAX_U64: u64 = 9_223_372_036_854_775_807;
const I64_MIN_MAG_U64: u64 = 9_223_372_036_854_775_808;

// ---- Public JSON value types ----

pub struct JsonEntry {
    pub key: Vec<u8>,
    pub value: JsonValue,
}

pub enum JsonValue {
    Null,
    Bool(bool),
    Number(Vec<u8>),
    Str(Vec<u8>),
    Array(Vec<JsonValue>),
    Object(Vec<JsonEntry>),
}

// ---- Ghost view, well-formedness, and canonical emission specs ----

pub open spec fn spec_json_view_fuel(v: JsonValue, rem_depth: nat) -> SpecJson
    decreases rem_depth, 0nat,
{
    match v {
        JsonValue::Null => SpecJson::Null,
        JsonValue::Bool(b) => SpecJson::Bool(b),
        JsonValue::Number(lex) => SpecJson::Number(lex@),
        JsonValue::Str(s) => SpecJson::Str(s@),
        JsonValue::Array(elems) => {
            if rem_depth == 0 {
                SpecJson::Null
            } else {
                SpecJson::Array(spec_json_seq_view(elems@, (rem_depth - 1) as nat))
            }
        }
        JsonValue::Object(entries) => {
            if rem_depth == 0 {
                SpecJson::Null
            } else {
                SpecJson::Object(spec_json_entries_view(entries@, (rem_depth - 1) as nat))
            }
        }
    }
}

pub open spec fn spec_json_seq_view(elems: Seq<JsonValue>, rem_depth: nat) -> Seq<SpecJson>
    decreases rem_depth, 1nat,
{
    Seq::new(elems.len(), |i: int| spec_json_view_fuel(elems[i], rem_depth))
}

pub open spec fn spec_json_entries_view(
    entries: Seq<JsonEntry>,
    rem_depth: nat,
) -> Seq<(Seq<u8>, SpecJson)>
    decreases rem_depth, 1nat,
{
    Seq::new(entries.len(), |i: int| (
        entries[i].key@,
        spec_json_view_fuel(entries[i].value, rem_depth),
    ))
}

pub open spec fn spec_json_view(v: JsonValue) -> SpecJson {
    spec_json_view_fuel(v, MAX_JSON_DEPTH as nat)
}

pub open spec fn spec_exec_unique_keys_prefix(entries: Seq<JsonEntry>, count: int) -> bool {
    forall|i: int, j: int|
        0 <= i < j < count ==> (#[trigger] entries[i]).key@ != (#[trigger] entries[j]).key@
}

pub open spec fn spec_exec_json_wf(v: JsonValue, rem_depth: nat) -> bool
    decreases rem_depth,
{
    match v {
        JsonValue::Null => true,
        JsonValue::Bool(_) => true,
        JsonValue::Number(lex) => spec_is_valid_number(lex@),
        JsonValue::Str(s) => spec_valid_utf8(s@),
        JsonValue::Array(elems) => rem_depth >= 1 && forall|i: int|
            0 <= i < elems@.len() ==> spec_exec_json_wf(
                #[trigger] elems@[i],
                (rem_depth - 1) as nat,
            ),
        JsonValue::Object(entries) => rem_depth >= 1
            && entries@.len() <= MAX_OBJECT_KEYS
            && spec_exec_unique_keys_prefix(entries@, entries@.len() as int)
            && forall|i: int|
                0 <= i < entries@.len() ==> (#[trigger] entries@[i]).key@.len() <= MAX_KEY_BYTES
                    && spec_valid_utf8(entries@[i].key@)
                    && spec_exec_json_wf(entries@[i].value, (rem_depth - 1) as nat),
    }
}

pub open spec fn spec_no_raw_ctrl(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> s[i] >= 0x20
}

pub open spec fn spec_hex_digit(n: u8) -> u8 {
    if n < 10 {
        (b'0' + n) as u8
    } else {
        (b'a' + (n - 10)) as u8
    }
}

pub open spec fn spec_escape_byte(b: u8) -> Seq<u8> {
    if b == b'"' {
        seq![b'\\', b'"']
    } else if b == b'\\' {
        seq![b'\\', b'\\']
    } else if b == 0x08 {
        seq![b'\\', b'b']
    } else if b == 0x0c {
        seq![b'\\', b'f']
    } else if b == 0x0a {
        seq![b'\\', b'n']
    } else if b == 0x0d {
        seq![b'\\', b'r']
    } else if b == 0x09 {
        seq![b'\\', b't']
    } else if b < 0x20 {
        seq![b'\\', b'u', b'0', b'0', spec_hex_digit((b / 16) as u8), spec_hex_digit((b % 16) as u8)]
    } else {
        seq![b]
    }
}

pub open spec fn spec_escape_str_from(s: Seq<u8>, i: int) -> Seq<u8>
    decreases s.len() - i,
{
    if 0 <= i && i < s.len() {
        spec_escape_byte(s[i]) + spec_escape_str_from(s, i + 1)
    } else {
        Seq::empty()
    }
}

pub open spec fn spec_emit_string(s: Seq<u8>) -> Seq<u8> {
    seq![b'"'] + spec_escape_str_from(s, 0) + seq![b'"']
}

pub open spec fn spec_emit_json(v: SpecJson, rem_depth: nat) -> Seq<u8>
    decreases rem_depth, 0nat, 0int,
{
    match v {
        SpecJson::Null => seq![b'n', b'u', b'l', b'l'],
        SpecJson::Bool(b) => if b {
            seq![b't', b'r', b'u', b'e']
        } else {
            seq![b'f', b'a', b'l', b's', b'e']
        },
        SpecJson::Number(lex) => lex,
        SpecJson::Str(s) => spec_emit_string(s),
        SpecJson::Array(elems) => {
            if rem_depth == 0 {
                Seq::empty()
            } else if elems.len() == 0 {
                seq![b'[', b']']
            } else {
                seq![b'['] + spec_emit_array_items(elems, 0, (rem_depth - 1) as nat)
            }
        }
        SpecJson::Object(entries) => {
            if rem_depth == 0 {
                Seq::empty()
            } else if entries.len() == 0 {
                seq![b'{', b'}']
            } else {
                seq![b'{'] + spec_emit_object_entries(entries, 0, (rem_depth - 1) as nat)
            }
        }
    }
}

pub open spec fn spec_emit_array_items(
    elems: Seq<SpecJson>,
    i: int,
    rem_depth: nat,
) -> Seq<u8>
    decreases rem_depth, 1nat, elems.len() - i,
{
    if 0 <= i && i < elems.len() {
        spec_emit_json(elems[i], rem_depth)
            + if i + 1 < elems.len() {
                seq![b','] + spec_emit_array_items(elems, i + 1, rem_depth)
            } else {
                seq![b']']
            }
    } else {
        Seq::empty()
    }
}

pub open spec fn spec_emit_object_entries(
    entries: Seq<(Seq<u8>, SpecJson)>,
    i: int,
    rem_depth: nat,
) -> Seq<u8>
    decreases rem_depth, 1nat, entries.len() - i,
{
    if 0 <= i && i < entries.len() {
        spec_emit_string(entries[i].0)
            + seq![b':']
            + spec_emit_json(entries[i].1, rem_depth)
            + if i + 1 < entries.len() {
                seq![b','] + spec_emit_object_entries(entries, i + 1, rem_depth)
            } else {
                seq![b'}']
            }
    } else {
        Seq::empty()
    }
}

spec fn spec_is_value_end(buf: Seq<u8>, end: int) -> bool {
    end == buf.len()
        || (0 <= end && end < buf.len()
            && (buf[end] == b',' || buf[end] == b']' || buf[end] == b'}'))
}

// ---- Proof lemmas: view, lookup, UTF-8, numbers, formatting, roundtrip ----

pub proof fn lemma_obj_lookup_push(
    entries: Seq<(Seq<u8>, SpecJson)>,
    k: Seq<u8>,
    v: SpecJson,
    q: Seq<u8>,
)
    ensures
        spec_obj_lookup(entries.push((k, v)), q) == if k == q {
            Some(v)
        } else {
            spec_obj_lookup(entries, q)
        },
{
    let p = entries.push((k, v));
    assert(p.subrange(0, p.len() - 1) =~= entries);
}

pub(crate) proof fn lemma_obj_lookup_none(entries: Seq<(Seq<u8>, SpecJson)>, k: Seq<u8>)
    requires
        forall|i: int| 0 <= i < entries.len() ==> (#[trigger] entries[i]).0 != k,
    ensures
        spec_obj_lookup(entries, k).is_none(),
    decreases entries.len(),
{
    if entries.len() > 0 {
        let last = entries.len() - 1;
        assert(entries[last].0 != k);
        let prefix = entries.subrange(0, last);
        assert forall|i: int| 0 <= i < prefix.len() implies (#[trigger] prefix[i]).0 != k by {
            assert(prefix[i] == entries[i]);
        };
        lemma_obj_lookup_none(prefix, k);
    }
}

pub(crate) proof fn lemma_obj_lookup_unique_at(
    entries: Seq<(Seq<u8>, SpecJson)>,
    idx: int,
    k: Seq<u8>,
)
    requires
        spec_unique_keys(entries),
        0 <= idx < entries.len(),
        entries[idx].0 == k,
    ensures
        spec_obj_lookup(entries, k) == Some(entries[idx].1),
    decreases entries.len(),
{
    let last = entries.len() - 1;
    if idx < last {
        assert(entries[idx].0 != entries[last].0);
        let prefix = entries.subrange(0, last);
        assert forall|i: int, j: int| 0 <= i < j < prefix.len() implies
            (#[trigger] prefix[i]).0 != (#[trigger] prefix[j]).0
        by {
            assert(prefix[i] == entries[i]);
            assert(prefix[j] == entries[j]);
        };
        assert(prefix[idx] == entries[idx]);
        lemma_obj_lookup_unique_at(prefix, idx, k);
    }
}

pub proof fn lemma_exec_wf_implies_spec_wf(v: JsonValue, rem_depth: nat)
    requires
        spec_exec_json_wf(v, rem_depth),
    ensures
        spec_json_wf(spec_json_view_fuel(v, rem_depth), rem_depth),
    decreases rem_depth,
{
    match v {
        JsonValue::Array(elems) => {
            let child = (rem_depth - 1) as nat;
            let sv = spec_json_seq_view(elems@, child);
            assert forall|i: int| 0 <= i < sv.len() implies spec_json_wf(#[trigger] sv[i], child)
            by {
                assert(spec_exec_json_wf(elems@[i], child));
                lemma_exec_wf_implies_spec_wf(elems@[i], child);
            };
        }
        JsonValue::Object(entries) => {
            let child = (rem_depth - 1) as nat;
            let sv = spec_json_entries_view(entries@, child);
            assert forall|i: int, j: int| 0 <= i < j < sv.len() implies
                (#[trigger] sv[i]).0 != (#[trigger] sv[j]).0
            by {
                assert(entries@[i].key@ != entries@[j].key@);
            };
            assert forall|i: int| 0 <= i < sv.len() implies
                (#[trigger] sv[i]).0.len() <= MAX_KEY_BYTES
                    && spec_valid_utf8(sv[i].0)
                    && spec_json_wf(sv[i].1, child)
            by {
                assert(entries@[i].key@.len() <= MAX_KEY_BYTES);
                lemma_exec_wf_implies_spec_wf(entries@[i].value, child);
            };
        }
        _ => {}
    }
}

proof fn lemma_utf8_char_len_eq(a: Seq<u8>, ap: int, b: Seq<u8>, bp: int)
    requires
        0 <= ap < a.len(),
        spec_utf8_char_len(a, ap) >= 1,
        0 <= bp,
        bp + spec_utf8_char_len(a, ap) <= b.len(),
        a[ap] == b[bp],
        spec_utf8_char_len(a, ap) >= 2 ==> a[ap + 1] == b[bp + 1],
        spec_utf8_char_len(a, ap) >= 3 ==> a[ap + 2] == b[bp + 2],
        spec_utf8_char_len(a, ap) >= 4 ==> a[ap + 3] == b[bp + 3],
    ensures
        spec_utf8_char_len(b, bp) == spec_utf8_char_len(a, ap),
{
    let n = spec_utf8_char_len(a, ap);
    assert(a[ap] == b[bp]);
    if n >= 2 {
        assert(a[ap + 1] == b[bp + 1]);
    }
    if n >= 3 {
        assert(a[ap + 2] == b[bp + 2]);
    }
    if n >= 4 {
        assert(a[ap + 3] == b[bp + 3]);
    }
}

proof fn lemma_valid_utf8_shift(a: Seq<u8>, b: Seq<u8>, pos: int)
    requires
        0 <= pos <= b.len(),
        spec_valid_utf8_from(b, pos),
    ensures
        spec_valid_utf8_from(a + b, a.len() as int + pos),
    decreases b.len() - pos,
{
    if pos < b.len() {
        let n = spec_utf8_char_len(b, pos);
        lemma_utf8_char_len_eq(b, pos, a + b, a.len() as int + pos);
        lemma_valid_utf8_shift(a, b, pos + n);
    }
}

proof fn lemma_valid_utf8_concat_from(a: Seq<u8>, b: Seq<u8>, pos: int)
    requires
        0 <= pos <= a.len(),
        spec_valid_utf8_from(a, pos),
        spec_valid_utf8(b),
    ensures
        spec_valid_utf8_from(a + b, pos),
    decreases a.len() - pos,
{
    if pos == a.len() {
        lemma_valid_utf8_shift(a, b, 0);
    } else {
        let n = spec_utf8_char_len(a, pos);
        lemma_utf8_char_len_eq(a, pos, a + b, pos);
        lemma_valid_utf8_concat_from(a, b, pos + n);
    }
}

pub proof fn lemma_valid_utf8_concat(a: Seq<u8>, b: Seq<u8>)
    requires
        spec_valid_utf8(a),
        spec_valid_utf8(b),
    ensures
        spec_valid_utf8(a + b),
{
    lemma_valid_utf8_concat_from(a, b, 0);
}

proof fn lemma_valid_utf8_ascii_from(s: Seq<u8>, pos: int)
    requires
        0 <= pos <= s.len(),
        forall|i: int| pos <= i < s.len() ==> s[i] <= 0x7f,
    ensures
        spec_valid_utf8_from(s, pos),
    decreases s.len() - pos,
{
    if pos < s.len() {
        assert(spec_utf8_char_len(s, pos) == 1);
        lemma_valid_utf8_ascii_from(s, pos + 1);
    }
}

pub proof fn lemma_valid_utf8_ascii(s: Seq<u8>)
    requires
        forall|i: int| 0 <= i < s.len() ==> s[i] <= 0x7f,
    ensures
        spec_valid_utf8(s),
{
    lemma_valid_utf8_ascii_from(s, 0);
}

proof fn lemma_encode_utf8_valid(cp: u32)
    requires
        spec_is_unicode_scalar(cp),
    ensures
        spec_valid_utf8(spec_encode_utf8(cp)),
{
    let e = spec_encode_utf8(cp);
    if cp <= 0x7f {
        assert(spec_utf8_char_len(e, 0) == 1);
    } else if cp <= 0x7ff {
        assert(2 <= cp / 64 && cp / 64 <= 31);
        assert(cp % 64 <= 63);
        assert(spec_utf8_char_len(e, 0) == 2);
    } else if cp <= 0xffff {
        let q1 = cp / 4096;
        let q2 = (cp / 64) % 64;
        let q3 = cp % 64;
        assert(q1 <= 15 && q2 <= 63 && q3 <= 63);
        if q1 == 0 {
            assert(cp < 4096 && cp >= 0x800);
            assert(32 <= cp / 64 && cp / 64 <= 63);
            assert(q2 >= 0x20);
        } else if q1 == 13 {
            assert(cp >= 0xd000 && cp <= 0xd7ff);
            assert(832 <= cp / 64 && cp / 64 <= 863);
            assert(q2 <= 0x1f);
        }
        assert(spec_utf8_char_len(e, 0) == 3);
    } else {
        let q1 = cp / 262144;
        let q2 = (cp / 4096) % 64;
        let q3 = (cp / 64) % 64;
        let q4 = cp % 64;
        assert(q1 <= 4 && q2 <= 63 && q3 <= 63 && q4 <= 63);
        if q1 == 0 {
            assert(cp >= 0x10000 && cp < 262144);
            assert(16 <= cp / 4096 && cp / 4096 <= 63);
            assert(q2 >= 0x10);
        } else if q1 == 4 {
            assert(cp >= 0x100000 && cp <= 0x10ffff);
            assert(256 <= cp / 4096 && cp / 4096 <= 271);
            assert(q2 <= 0x0f);
        }
        assert(spec_utf8_char_len(e, 0) == 4);
    }
    assert(spec_valid_utf8_from(e, e.len() as int));
}

pub(crate) proof fn lemma_no_raw_ctrl_concat(a: Seq<u8>, b: Seq<u8>)
    requires
        spec_no_raw_ctrl(a),
        spec_no_raw_ctrl(b),
    ensures
        spec_no_raw_ctrl(a + b),
{
    assert forall|i: int| 0 <= i < (a + b).len() implies (a + b)[i] >= 0x20 by {
        if i < a.len() {
            assert((a + b)[i] == a[i]);
        } else {
            assert((a + b)[i] == b[i - a.len()]);
        }
    };
}

proof fn lemma_scan_digits_bounds(s: Seq<u8>, pos: int)
    requires
        0 <= pos <= s.len(),
    ensures
        pos <= spec_scan_digits(s, pos) <= s.len(),
        forall|k: int| pos <= k < spec_scan_digits(s, pos) ==> spec_is_ascii_digit(s[k]),
        spec_scan_digits(s, pos) < s.len() ==> !spec_is_ascii_digit(s[spec_scan_digits(s, pos)]),
    decreases s.len() - pos,
{
    if pos < s.len() && spec_is_ascii_digit(s[pos]) {
        lemma_scan_digits_bounds(s, pos + 1);
    }
}

proof fn lemma_scan_digits_all(s: Seq<u8>, pos: int)
    requires
        0 <= pos <= s.len(),
        forall|k: int| pos <= k < s.len() ==> spec_is_ascii_digit(s[k]),
    ensures
        spec_scan_digits(s, pos) == s.len(),
    decreases s.len() - pos,
{
    if pos < s.len() {
        lemma_scan_digits_all(s, pos + 1);
    }
}

proof fn lemma_scan_digits_match(a: Seq<u8>, ap: int, b: Seq<u8>, bp: int, limit: int)
    requires
        0 <= ap <= limit <= a.len(),
        0 <= bp,
        bp + (limit - ap) <= b.len(),
        forall|j: int| ap <= j < limit ==> #[trigger] a[j] == b[bp + (j - ap)],
        spec_scan_digits(a, ap) <= limit,
        spec_scan_digits(a, ap) == limit ==> (
            bp + (limit - ap) == b.len() || !spec_is_ascii_digit(b[bp + (limit - ap)])
        ),
    ensures
        spec_scan_digits(b, bp) == bp + (spec_scan_digits(a, ap) - ap),
    decreases limit - ap,
{
    if ap < limit {
        assert(a[ap] == b[bp]);
        if spec_is_ascii_digit(a[ap]) {
            lemma_scan_digits_match(a, ap + 1, b, bp + 1, limit);
        }
    } else {
        lemma_scan_digits_bounds(a, ap);
    }
}

#[verifier::spinoff_prover]
proof fn lemma_number_subrange_valid(s: Seq<u8>, pos: int, end: int)
    requires
        0 <= pos < s.len(),
        spec_parse_number_end(s, pos) == Some(end),
    ensures
        pos < end <= s.len(),
        spec_is_valid_number(s.subrange(pos, end)),
{
    hide(spec_scan_digits);
    let p0 = if s[pos] == b'-' { pos + 1 } else { pos };
    let p1 = if s[p0] == b'0' { p0 + 1 } else { spec_scan_digits(s, p0 + 1) };
    if s[p0] != b'0' {
        assert(p0 + 1 <= spec_scan_digits(s, p0 + 1) <= s.len()) by {
            lemma_scan_digits_bounds(s, p0 + 1);
        };
    }
    let has_frac = p1 < s.len() && s[p1] == b'.';
    let p2 = if has_frac { spec_scan_digits(s, p1 + 1) } else { p1 };
    if has_frac {
        assert(p1 + 1 <= spec_scan_digits(s, p1 + 1) <= s.len()) by {
            lemma_scan_digits_bounds(s, p1 + 1);
        };
    }
    let has_exp = p2 < s.len() && (s[p2] == b'e' || s[p2] == b'E');
    if has_exp {
        let r = if p2 + 1 < s.len() && (s[p2 + 1] == b'+' || s[p2 + 1] == b'-') {
            p2 + 2
        } else {
            p2 + 1
        };
        assert(r <= spec_scan_digits(s, r) <= s.len()) by {
            lemma_scan_digits_bounds(s, r);
        };
        assert(end == spec_scan_digits(s, r));
    } else {
        assert(end == p2);
    }
    assert(pos < p1 <= p2 <= end <= s.len());
    let lex = s.subrange(pos, end);
    if s[p0] != b'0' {
        lemma_scan_digits_match(s, p0 + 1, lex, p0 + 1 - pos, end);
    }
    if has_frac {
        assert(p1 < end && lex[p1 - pos] == b'.');
        lemma_scan_digits_match(s, p1 + 1, lex, p1 + 1 - pos, end);
    }
    if has_exp {
        let r = if p2 + 1 < s.len() && (s[p2 + 1] == b'+' || s[p2 + 1] == b'-') {
            p2 + 2
        } else {
            p2 + 1
        };
        assert(r < end);
        lemma_scan_digits_match(s, r, lex, r - pos, end);
    }
    assert(spec_parse_number_end(lex, 0) == Some(lex.len() as int));
}

proof fn lemma_number_props(lex: Seq<u8>)
    requires
        spec_is_valid_number(lex),
    ensures
        lex.len() >= 1,
        lex[0] == b'-' || spec_is_ascii_digit(lex[0]),
        forall|i: int| 0 <= i < lex.len() ==> 0x20 <= lex[i] && lex[i] <= 0x7f,
        spec_valid_utf8(lex),
        spec_no_raw_ctrl(lex),
{
    let p0: int = if lex[0] == b'-' { 1 } else { 0 };
    let p1 = if lex[p0] == b'0' { p0 + 1 } else { spec_scan_digits(lex, p0 + 1) };
    if lex[p0] != b'0' {
        lemma_scan_digits_bounds(lex, p0 + 1);
    }
    let has_frac = p1 < lex.len() && lex[p1] == b'.';
    let p2 = if has_frac { spec_scan_digits(lex, p1 + 1) } else { p1 };
    if has_frac {
        lemma_scan_digits_bounds(lex, p1 + 1);
    }
    let has_exp = p2 < lex.len() && (lex[p2] == b'e' || lex[p2] == b'E');
    if has_exp {
        let r = if p2 + 1 < lex.len() && (lex[p2 + 1] == b'+' || lex[p2 + 1] == b'-') {
            p2 + 2
        } else {
            p2 + 1
        };
        lemma_scan_digits_bounds(lex, r);
    }
    assert forall|i: int| 0 <= i < lex.len() implies 0x20 <= lex[i] && lex[i] <= 0x7f by {
        if i < p0 {
            assert(lex[i] == b'-');
        } else if i == p0 {
            assert(spec_is_ascii_digit(lex[i]));
        } else if i < p1 {
            assert(spec_is_ascii_digit(lex[i]));
        } else if has_frac && i == p1 {
            assert(lex[i] == b'.');
        } else if i < p2 {
            assert(spec_is_ascii_digit(lex[i]));
        } else {
            assert(has_exp);
            let r = if p2 + 1 < lex.len() && (lex[p2 + 1] == b'+' || lex[p2 + 1] == b'-') {
                p2 + 2
            } else {
                p2 + 1
            };
            if i == p2 {
                assert(lex[i] == b'e' || lex[i] == b'E');
            } else if i < r {
                assert(lex[i] == b'+' || lex[i] == b'-');
            } else {
                assert(spec_is_ascii_digit(lex[i]));
            }
        }
    };
    lemma_valid_utf8_ascii(lex);
}

proof fn lemma_parse_number_embed(lex: Seq<u8>, buf: Seq<u8>, pos: int)
    requires
        spec_is_valid_number(lex),
        0 <= pos,
        pos + lex.len() <= buf.len(),
        buf.subrange(pos, pos + lex.len() as int) == lex,
        spec_is_value_end(buf, pos + lex.len() as int),
    ensures
        spec_parse_number_end(buf, pos) == Some(pos + lex.len() as int),
{
    let n = lex.len() as int;
    assert forall|k: int| 0 <= k < n implies lex[k] == buf[pos + k] by {
        assert(buf.subrange(pos, pos + n)[k] == lex[k]);
    };
    let p0: int = if lex[0] == b'-' { 1 } else { 0 };
    let p1 = if lex[p0] == b'0' { p0 + 1 } else { spec_scan_digits(lex, p0 + 1) };
    if lex[p0] != b'0' {
        lemma_scan_digits_bounds(lex, p0 + 1);
        lemma_scan_digits_match(lex, p0 + 1, buf, pos + p0 + 1, n);
    }
    let has_frac = p1 < n && lex[p1] == b'.';
    let p2 = if has_frac { spec_scan_digits(lex, p1 + 1) } else { p1 };
    if has_frac {
        lemma_scan_digits_bounds(lex, p1 + 1);
        lemma_scan_digits_match(lex, p1 + 1, buf, pos + p1 + 1, n);
    }
    let has_exp = p2 < n && (lex[p2] == b'e' || lex[p2] == b'E');
    if has_exp {
        let r = if p2 + 1 < n && (lex[p2 + 1] == b'+' || lex[p2 + 1] == b'-') {
            p2 + 2
        } else {
            p2 + 1
        };
        lemma_scan_digits_bounds(lex, r);
        lemma_scan_digits_match(lex, r, buf, pos + r, n);
    }
}

proof fn lemma_decimal_value_mono(s: Seq<u8>, k: int)
    requires
        0 <= k <= s.len(),
        forall|i: int| 0 <= i < s.len() ==> spec_is_ascii_digit(s[i]),
    ensures
        spec_decimal_value(s.subrange(0, k)) <= spec_decimal_value(s),
    decreases s.len() - k,
{
    if k == s.len() {
        assert(s.subrange(0, k) =~= s);
    } else {
        let prev = s.subrange(0, s.len() - 1);
        assert(prev.subrange(0, k) =~= s.subrange(0, k));
        lemma_decimal_value_mono(prev, k);
        assert(spec_decimal_value(prev) <= spec_decimal_value(s));
    }
}

pub proof fn lemma_format_nat_props(n: nat)
    ensures
        spec_is_canon_uint(spec_format_nat(n)),
        spec_decimal_value(spec_format_nat(n)) == n,
        n > 0 ==> spec_format_nat(n)[0] != b'0',
    decreases n,
{
    let s = spec_format_nat(n);
    if n < 10 {
        assert(s.subrange(0, 0).len() == 0);
        assert(spec_decimal_value(s.subrange(0, 0)) == 0);
    } else {
        let p = spec_format_nat(n / 10);
        lemma_format_nat_props(n / 10);
        assert(s.subrange(0, s.len() - 1) =~= p);
        assert(s[0] == p[0] && p[0] != b'0');
        assert((n / 10) * 10 + (n % 10) == n);
    }
}

pub proof fn lemma_format_u64_props(v: u64)
    ensures
        spec_parse_u64_lexeme(spec_format_u64(v)) == Some(v),
        spec_is_valid_number(spec_format_u64(v)),
{
    let s = spec_format_u64(v);
    lemma_format_nat_props(v as nat);
    if s[0] != b'0' {
        lemma_scan_digits_all(s, 1);
    }
}

pub proof fn lemma_format_i64_props(v: i64)
    ensures
        spec_parse_i64_lexeme(spec_format_i64(v)) == Some(v),
        spec_is_valid_number(spec_format_i64(v)),
{
    let s = spec_format_i64(v);
    if v < 0 {
        let mag = (-(v as int)) as nat;
        let rest = spec_format_nat(mag);
        lemma_format_nat_props(mag);
        assert(s.subrange(1, s.len() as int) =~= rest);
        assert(s[0] == b'-' && s[1] == rest[0] && s[1] != b'0');
        lemma_scan_digits_all(s, 2);
    } else {
        lemma_format_nat_props(v as nat);
        if s[0] != b'0' {
            lemma_scan_digits_all(s, 1);
        }
    }
}

proof fn lemma_escape_multibyte_step(s: Seq<u8>, i: int, n: int)
    requires
        0 <= i,
        0 <= n <= 4,
        i + n <= s.len(),
        forall|j: int| i <= j < i + n ==> #[trigger] s[j] >= 0x80,
    ensures
        spec_escape_str_from(s, i) == s.subrange(i, i + n) + spec_escape_str_from(s, i + n),
    decreases n,
{
    if n == 0 {
        assert(s.subrange(i, i) + spec_escape_str_from(s, i) =~= spec_escape_str_from(s, i));
    } else {
        assert(spec_escape_byte(s[i]) == seq![s[i]]);
        lemma_escape_multibyte_step(s, i + 1, n - 1);
        assert(seq![s[i]] + (s.subrange(i + 1, i + n) + spec_escape_str_from(s, i + n))
            =~= s.subrange(i, i + n) + spec_escape_str_from(s, i + n));
    }
}

proof fn lemma_escape_str_props(s: Seq<u8>, i: int)
    requires
        0 <= i <= s.len(),
        spec_valid_utf8_from(s, i),
    ensures
        spec_valid_utf8(spec_escape_str_from(s, i)),
        spec_no_raw_ctrl(spec_escape_str_from(s, i)),
    decreases s.len() - i,
{
    if i < s.len() {
        let n = spec_utf8_char_len(s, i);
        if n == 1 {
            let eb = spec_escape_byte(s[i]);
            assert(forall|k: int| 0 <= k < eb.len() ==> 0x20 <= eb[k] && eb[k] <= 0x7f);
            lemma_valid_utf8_ascii(eb);
            lemma_escape_str_props(s, i + 1);
            lemma_valid_utf8_concat(eb, spec_escape_str_from(s, i + 1));
            lemma_no_raw_ctrl_concat(eb, spec_escape_str_from(s, i + 1));
        } else {
            let chunk = s.subrange(i, i + n);
            lemma_escape_multibyte_step(s, i, n);
            lemma_utf8_char_len_eq(s, i, chunk, 0);
            assert(spec_valid_utf8_from(chunk, n));
            assert(spec_valid_utf8(chunk));
            assert(spec_no_raw_ctrl(chunk));
            lemma_escape_str_props(s, i + n);
            lemma_valid_utf8_concat(chunk, spec_escape_str_from(s, i + n));
            lemma_no_raw_ctrl_concat(chunk, spec_escape_str_from(s, i + n));
        }
    }
}

proof fn lemma_emit_string_props(s: Seq<u8>)
    requires
        spec_valid_utf8(s),
    ensures
        spec_emit_string(s).len() >= 2,
        spec_emit_string(s)[0] == b'"',
        spec_valid_utf8(spec_emit_string(s)),
        spec_no_raw_ctrl(spec_emit_string(s)),
{
    let q = seq![b'"'];
    let body = spec_escape_str_from(s, 0);
    lemma_valid_utf8_ascii(q);
    lemma_escape_str_props(s, 0);
    lemma_valid_utf8_concat(q, body);
    lemma_valid_utf8_concat(q + body, q);
    lemma_no_raw_ctrl_concat(q, body);
    lemma_no_raw_ctrl_concat(q + body, q);
}

proof fn lemma_subrange_split(buf: Seq<u8>, pos: int, a: Seq<u8>, b: Seq<u8>)
    requires
        0 <= pos,
        pos + a.len() + b.len() <= buf.len(),
        buf.subrange(pos, pos + a.len() as int + b.len() as int) == a + b,
    ensures
        buf.subrange(pos, pos + a.len() as int) == a,
        buf.subrange(pos + a.len() as int, pos + a.len() as int + b.len() as int) == b,
{
    let al = a.len() as int;
    let bl = b.len() as int;
    let sub = buf.subrange(pos, pos + al + bl);
    assert forall|k: int| 0 <= k < al implies buf.subrange(pos, pos + al)[k] == a[k] by {
        assert(sub[k] == (a + b)[k]);
    };
    assert forall|k: int| 0 <= k < bl implies buf.subrange(pos + al, pos + al + bl)[k] == b[k] by {
        assert(sub[al + k] == (a + b)[al + k]);
    };
    assert(buf.subrange(pos, pos + al) =~= a);
    assert(buf.subrange(pos + al, pos + al + bl) =~= b);
}

proof fn lemma_seq_add_assoc(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>)
    ensures
        (a + b) + c == a + (b + c),
{
    assert((a + b) + c =~= a + (b + c));
}

proof fn lemma_parse_escape_byte_step(b: u8, buf: Seq<u8>, pos: int)
    requires
        b <= 0x7f,
        0 <= pos,
        pos + spec_escape_byte(b).len() <= buf.len(),
        buf.subrange(pos, pos + spec_escape_byte(b).len() as int) == spec_escape_byte(b),
    ensures
        buf[pos] != b'"',
        spec_parse_string_step(buf, pos) == Some((seq![b], pos + spec_escape_byte(b).len() as int)),
{
    let eb = spec_escape_byte(b);
    let elen = eb.len() as int;
    let sub = buf.subrange(pos, pos + elen);
    assert(sub[0] == eb[0]);
    if elen >= 2 {
        assert(sub[1] == eb[1]);
    }
    if b < 0x20 && b != 0x08 && b != 0x0c && b != 0x0a && b != 0x0d && b != 0x09 {
        let hi = (b / 16) as u8;
        let lo = (b % 16) as u8;
        assert(sub[2] == eb[2] && sub[3] == eb[3] && sub[4] == eb[4] && sub[5] == eb[5]);
        assert(hi < 2 && lo < 16);
        assert(spec_hex_val(b'0') == Some(0u32));
        assert(spec_hex_val(spec_hex_digit(hi)) == Some(hi as u32));
        assert(spec_hex_val(spec_hex_digit(lo)) == Some(lo as u32));
        assert(spec_hex4(buf, pos + 2) == Some(b as u32));
        assert(spec_encode_utf8(b as u32) == seq![b]);
    } else if b >= 0x20 && b != b'"' && b != b'\\' {
        assert(sub =~= seq![b]);
    }
}

proof fn lemma_parse_escape_str_from(s: Seq<u8>, i: int, buf: Seq<u8>, pos: int)
    requires
        0 <= i <= s.len(),
        spec_valid_utf8_from(s, i),
        0 <= pos,
        pos + spec_escape_str_from(s, i).len() + 1 <= buf.len(),
        buf.subrange(pos, pos + spec_escape_str_from(s, i).len() as int + 1)
            == spec_escape_str_from(s, i) + seq![b'"'],
    ensures
        spec_parse_string_body(buf, pos) == Some((
            s.subrange(i, s.len() as int),
            pos + spec_escape_str_from(s, i).len() as int + 1,
        )),
    decreases s.len() - i,
{
    hide(spec_escape_byte);
    hide(spec_encode_utf8);
    hide(spec_hex4);
    let esc = spec_escape_str_from(s, i);
    let q = seq![b'"'];
    if i == s.len() {
        assert(buf.subrange(pos, pos + 1)[0] == (esc + q)[0]);
        assert(buf[pos] == b'"');
        assert(s.subrange(i, s.len() as int) =~= Seq::empty());
    } else {
        let n = spec_utf8_char_len(s, i);
        if n == 1 {
            let b = s[i];
            let eb = spec_escape_byte(b);
            let elen = eb.len() as int;
            let tail = spec_escape_str_from(s, i + 1);
            lemma_seq_add_assoc(eb, tail, q);
            lemma_subrange_split(buf, pos, eb, tail + q);
            lemma_parse_escape_byte_step(b, buf, pos);
            lemma_parse_escape_str_from(s, i + 1, buf, pos + elen);
            assert(seq![b] + s.subrange(i + 1, s.len() as int)
                =~= s.subrange(i, s.len() as int));
        } else {
            let chunk = s.subrange(i, i + n);
            let tail = spec_escape_str_from(s, i + n);
            lemma_escape_multibyte_step(s, i, n);
            lemma_seq_add_assoc(chunk, tail, q);
            lemma_subrange_split(buf, pos, chunk, tail + q);
            let csub = buf.subrange(pos, pos + n);
            assert(csub[0] == chunk[0]);
            if n >= 2 { assert(csub[1] == chunk[1]); }
            if n >= 3 { assert(csub[2] == chunk[2]); }
            if n >= 4 { assert(csub[3] == chunk[3]); }
            lemma_utf8_char_len_eq(s, i, buf, pos);
            assert(spec_parse_string_step(buf, pos) == Some((chunk, pos + n)));
            lemma_parse_escape_str_from(s, i + n, buf, pos + n);
            assert(chunk + s.subrange(i + n, s.len() as int)
                =~= s.subrange(i, s.len() as int));
        }
    }
}

proof fn lemma_parse_emit_string(s: Seq<u8>, buf: Seq<u8>, pos: int)
    requires
        spec_valid_utf8(s),
        0 <= pos,
        pos + spec_emit_string(s).len() <= buf.len(),
        buf.subrange(pos, pos + spec_emit_string(s).len() as int) == spec_emit_string(s),
    ensures
        buf[pos] == b'"',
        spec_parse_string_body(buf, pos + 1)
            == Some((s, pos + spec_emit_string(s).len() as int)),
{
    let em = spec_emit_string(s);
    let body = spec_escape_str_from(s, 0);
    assert forall|j: int| pos <= j < pos + em.len() implies #[trigger] buf[j] == em[j - pos] by {
        assert(buf.subrange(pos, pos + em.len() as int)[j - pos] == em[j - pos]);
    };
    assert(buf.subrange(pos, pos + em.len() as int)[0] == b'"');
    assert(buf.subrange(pos + 1, pos + 1 + body.len() as int + 1) =~= body + seq![b'"']);
    lemma_parse_escape_str_from(s, 0, buf, pos + 1);
    assert(s.subrange(0, s.len() as int) =~= s);
}

proof fn lemma_emit_props(v: SpecJson, rem_depth: nat)
    requires
        spec_json_wf(v, rem_depth),
    ensures
        spec_emit_json(v, rem_depth).len() >= 1,
        spec_valid_utf8(spec_emit_json(v, rem_depth)),
        spec_no_raw_ctrl(spec_emit_json(v, rem_depth)),
    decreases rem_depth, 0nat, 0int,
{
    let em = spec_emit_json(v, rem_depth);
    match v {
        SpecJson::Null | SpecJson::Bool(_) => {
            lemma_valid_utf8_ascii(em);
        }
        SpecJson::Number(lex) => {
            lemma_number_props(lex);
        }
        SpecJson::Str(s) => {
            lemma_emit_string_props(s);
        }
        SpecJson::Array(elems) => {
            if elems.len() == 0 {
                lemma_valid_utf8_ascii(em);
            } else {
                let child = (rem_depth - 1) as nat;
                let lb = seq![b'['];
                let rest = spec_emit_array_items(elems, 0, child);
                lemma_valid_utf8_ascii(lb);
                lemma_emit_array_props(elems, 0, child);
                lemma_valid_utf8_concat(lb, rest);
                lemma_no_raw_ctrl_concat(lb, rest);
            }
        }
        SpecJson::Object(entries) => {
            if entries.len() == 0 {
                lemma_valid_utf8_ascii(em);
            } else {
                let child = (rem_depth - 1) as nat;
                let lb = seq![b'{'];
                let rest = spec_emit_object_entries(entries, 0, child);
                lemma_valid_utf8_ascii(lb);
                lemma_emit_object_props(entries, 0, child);
                lemma_valid_utf8_concat(lb, rest);
                lemma_no_raw_ctrl_concat(lb, rest);
            }
        }
    }
}

proof fn lemma_emit_array_props(elems: Seq<SpecJson>, i: int, rem_depth: nat)
    requires
        0 <= i < elems.len(),
        forall|k: int| 0 <= k < elems.len() ==> spec_json_wf(#[trigger] elems[k], rem_depth),
    ensures
        spec_emit_array_items(elems, i, rem_depth).len() >= 2,
        spec_valid_utf8(spec_emit_array_items(elems, i, rem_depth)),
        spec_no_raw_ctrl(spec_emit_array_items(elems, i, rem_depth)),
    decreases rem_depth, 1nat, elems.len() - i,
{
    let head = spec_emit_json(elems[i], rem_depth);
    lemma_emit_props(elems[i], rem_depth);
    if i + 1 < elems.len() {
        let sep = seq![b','];
        let tail = spec_emit_array_items(elems, i + 1, rem_depth);
        lemma_valid_utf8_ascii(sep);
        lemma_emit_array_props(elems, i + 1, rem_depth);
        lemma_valid_utf8_concat(sep, tail);
        lemma_valid_utf8_concat(head, sep + tail);
        lemma_no_raw_ctrl_concat(sep, tail);
        lemma_no_raw_ctrl_concat(head, sep + tail);
    } else {
        let close = seq![b']'];
        lemma_valid_utf8_ascii(close);
        lemma_valid_utf8_concat(head, close);
        lemma_no_raw_ctrl_concat(head, close);
    }
}

proof fn lemma_emit_object_props(entries: Seq<(Seq<u8>, SpecJson)>, i: int, rem_depth: nat)
    requires
        0 <= i < entries.len(),
        forall|k: int|
            0 <= k < entries.len() ==> spec_valid_utf8((#[trigger] entries[k]).0)
                && spec_json_wf(entries[k].1, rem_depth),
    ensures
        spec_emit_object_entries(entries, i, rem_depth).len() >= 5,
        spec_valid_utf8(spec_emit_object_entries(entries, i, rem_depth)),
        spec_no_raw_ctrl(spec_emit_object_entries(entries, i, rem_depth)),
    decreases rem_depth, 1nat, entries.len() - i,
{
    let ek = spec_emit_string(entries[i].0);
    let col = seq![b':'];
    let ev = spec_emit_json(entries[i].1, rem_depth);
    lemma_emit_string_props(entries[i].0);
    lemma_valid_utf8_ascii(col);
    lemma_emit_props(entries[i].1, rem_depth);
    lemma_valid_utf8_concat(ek, col);
    lemma_valid_utf8_concat(ek + col, ev);
    lemma_no_raw_ctrl_concat(ek, col);
    lemma_no_raw_ctrl_concat(ek + col, ev);
    let prefix = ek + col + ev;
    if i + 1 < entries.len() {
        let sep = seq![b','];
        let tail = spec_emit_object_entries(entries, i + 1, rem_depth);
        lemma_valid_utf8_ascii(sep);
        lemma_emit_object_props(entries, i + 1, rem_depth);
        lemma_valid_utf8_concat(sep, tail);
        lemma_valid_utf8_concat(prefix, sep + tail);
        lemma_no_raw_ctrl_concat(sep, tail);
        lemma_no_raw_ctrl_concat(prefix, sep + tail);
    } else {
        let close = seq![b'}'];
        lemma_valid_utf8_ascii(close);
        lemma_valid_utf8_concat(prefix, close);
        lemma_no_raw_ctrl_concat(prefix, close);
    }
}

proof fn lemma_emit_first_byte(v: SpecJson, rem_depth: nat)
    requires
        spec_json_wf(v, rem_depth),
    ensures
        spec_emit_json(v, rem_depth).len() >= 1,
        !spec_is_json_ws(spec_emit_json(v, rem_depth)[0]),
        spec_emit_json(v, rem_depth)[0] != b']',
        spec_emit_json(v, rem_depth)[0] != b'}',
{
    lemma_emit_props(v, rem_depth);
    if let SpecJson::Number(lex) = v {
        lemma_number_props(lex);
    }
}

proof fn lemma_parse_emit_value(
    v: SpecJson,
    rem_depth: nat,
    buf: Seq<u8>,
    pos: int,
    depth: nat,
    tokens: nat,
)
    requires
        depth + rem_depth == MAX_JSON_DEPTH,
        spec_json_wf(v, rem_depth),
        tokens + spec_json_tokens(v, rem_depth) <= MAX_JSON_TOKENS,
        0 <= pos,
        pos + spec_emit_json(v, rem_depth).len() <= buf.len(),
        buf.subrange(pos, pos + spec_emit_json(v, rem_depth).len() as int)
            == spec_emit_json(v, rem_depth),
        spec_is_value_end(buf, pos + spec_emit_json(v, rem_depth).len() as int),
    ensures
        spec_parse_value(buf, pos, depth, tokens) == Some((
            v,
            pos + spec_emit_json(v, rem_depth).len() as int,
            tokens + spec_json_tokens(v, rem_depth),
        )),
    decreases rem_depth, 0nat, 0int,
{
    hide(spec_parse_string_body);
    hide(spec_parse_number_end);
    hide(spec_emit_string);
    hide(spec_valid_utf8);
    hide(spec_no_raw_ctrl);
    hide(spec_is_valid_number);
    hide(spec_unique_keys);
    let em = spec_emit_json(v, rem_depth);
    let elen = em.len() as int;
    let sub = buf.subrange(pos, pos + elen);
    lemma_emit_first_byte(v, rem_depth);
    assert(sub[0] == em[0]);
    assert(spec_skip_ws(buf, pos) == pos);
    match v {
        SpecJson::Null => {
            assert(sub[1] == b'u' && sub[2] == b'l' && sub[3] == b'l');
        }
        SpecJson::Bool(b) => {
            if b {
                assert(sub[1] == b'r' && sub[2] == b'u' && sub[3] == b'e');
            } else {
                assert(sub[1] == b'a' && sub[2] == b'l' && sub[3] == b's' && sub[4] == b'e');
            }
        }
        SpecJson::Number(lex) => {
            lemma_number_props(lex);
            lemma_parse_number_embed(lex, buf, pos);
        }
        SpecJson::Str(s) => {
            lemma_parse_emit_string(s, buf, pos);
        }
        SpecJson::Array(elems) => {
            if elems.len() == 0 {
                assert(sub[1] == b']');
                assert(spec_skip_ws(buf, pos + 1) == pos + 1);
                assert(elems =~= Seq::empty());
            } else {
                let child = (rem_depth - 1) as nat;
                let rest = spec_emit_array_items(elems, 0, child);
                lemma_emit_first_byte(elems[0], child);
                lemma_subrange_split(buf, pos, seq![b'['], rest);
                assert(buf.subrange(pos + 1, pos + 1 + rest.len() as int)[0] == rest[0]);
                assert(rest[0] == spec_emit_json(elems[0], child)[0]);
                assert(spec_skip_ws(buf, pos + 1) == pos + 1);
                assert(buf[pos + 1] != b']');
                lemma_parse_emit_array_items(elems, 0, child, buf, pos + 1, depth + 1, tokens + 1);
                assert(elems.subrange(0, elems.len() as int) =~= elems);
            }
        }
        SpecJson::Object(entries) => {
            if entries.len() == 0 {
                assert(sub[1] == b'}');
                assert(spec_skip_ws(buf, pos + 1) == pos + 1);
                assert(entries =~= Seq::empty());
            } else {
                let child = (rem_depth - 1) as nat;
                let rest = spec_emit_object_entries(entries, 0, child);
                lemma_emit_string_props(entries[0].0);
                lemma_subrange_split(buf, pos, seq![b'{'], rest);
                assert(buf.subrange(pos + 1, pos + 1 + rest.len() as int)[0] == rest[0]);
                assert(rest[0] == b'"');
                assert(spec_skip_ws(buf, pos + 1) == pos + 1);
                lemma_parse_emit_object_entries(
                    entries, 0, child, buf, pos + 1, depth + 1, tokens + 1,
                );
                assert(entries.subrange(0, entries.len() as int) =~= entries);
            }
        }
    }
}

proof fn lemma_parse_emit_array_items(
    elems: Seq<SpecJson>,
    i: int,
    rem_depth: nat,
    buf: Seq<u8>,
    pos: int,
    depth: nat,
    tokens: nat,
)
    requires
        depth + rem_depth == MAX_JSON_DEPTH,
        0 <= i < elems.len(),
        forall|k: int| 0 <= k < elems.len() ==> spec_json_wf(#[trigger] elems[k], rem_depth),
        tokens + spec_array_items_tokens(elems, i, rem_depth) <= MAX_JSON_TOKENS,
        0 <= pos,
        pos + spec_emit_array_items(elems, i, rem_depth).len() <= buf.len(),
        buf.subrange(pos, pos + spec_emit_array_items(elems, i, rem_depth).len() as int)
            == spec_emit_array_items(elems, i, rem_depth),
    ensures
        spec_parse_array_items(buf, pos, depth, tokens) == Some((
            elems.subrange(i, elems.len() as int),
            pos + spec_emit_array_items(elems, i, rem_depth).len() as int,
            tokens + spec_array_items_tokens(elems, i, rem_depth),
        )),
    decreases rem_depth, 1nat, elems.len() - i,
{
    hide(spec_json_wf);
    hide(spec_valid_utf8);
    hide(spec_no_raw_ctrl);
    let head = spec_emit_json(elems[i], rem_depth);
    let hlen = head.len() as int;
    lemma_emit_props(elems[i], rem_depth);
    let sep_pos = pos + hlen;
    let t1 = tokens + spec_json_tokens(elems[i], rem_depth);
    if i + 1 < elems.len() {
        let tail = spec_emit_array_items(elems, i + 1, rem_depth);
        lemma_emit_array_props(elems, i + 1, rem_depth);
        lemma_subrange_split(buf, pos, head, seq![b','] + tail);
        lemma_subrange_split(buf, sep_pos, seq![b','], tail);
        assert(buf.subrange(sep_pos, sep_pos + 1)[0] == b',');
        assert(buf[sep_pos] == b',');
        lemma_parse_emit_value(elems[i], rem_depth, buf, pos, depth, tokens);
        assert(spec_skip_ws(buf, sep_pos) == sep_pos);
        lemma_parse_emit_array_items(elems, i + 1, rem_depth, buf, sep_pos + 1, depth, t1 + 1);
        assert(seq![elems[i]] + elems.subrange(i + 1, elems.len() as int)
            =~= elems.subrange(i, elems.len() as int));
    } else {
        lemma_subrange_split(buf, pos, head, seq![b']']);
        assert(buf.subrange(sep_pos, sep_pos + 1)[0] == b']');
        assert(buf[sep_pos] == b']');
        lemma_parse_emit_value(elems[i], rem_depth, buf, pos, depth, tokens);
        assert(spec_skip_ws(buf, sep_pos) == sep_pos);
        assert(seq![elems[i]] =~= elems.subrange(i, elems.len() as int));
    }
}

proof fn lemma_parse_emit_object_entries(
    entries: Seq<(Seq<u8>, SpecJson)>,
    i: int,
    rem_depth: nat,
    buf: Seq<u8>,
    pos: int,
    depth: nat,
    tokens: nat,
)
    requires
        depth + rem_depth == MAX_JSON_DEPTH,
        0 <= i < entries.len(),
        forall|k: int|
            0 <= k < entries.len() ==> (#[trigger] entries[k]).0.len() <= MAX_KEY_BYTES
                && spec_valid_utf8(entries[k].0)
                && spec_json_wf(entries[k].1, rem_depth),
        tokens + spec_object_entries_tokens(entries, i, rem_depth) <= MAX_JSON_TOKENS,
        0 <= pos,
        pos + spec_emit_object_entries(entries, i, rem_depth).len() <= buf.len(),
        buf.subrange(pos, pos + spec_emit_object_entries(entries, i, rem_depth).len() as int)
            == spec_emit_object_entries(entries, i, rem_depth),
    ensures
        spec_parse_object_entries(buf, pos, depth, tokens) == Some((
            entries.subrange(i, entries.len() as int),
            pos + spec_emit_object_entries(entries, i, rem_depth).len() as int,
            tokens + spec_object_entries_tokens(entries, i, rem_depth),
        )),
    decreases rem_depth, 1nat, entries.len() - i,
{
    hide(spec_parse_string_body);
    hide(spec_emit_string);
    hide(spec_json_wf);
    hide(spec_valid_utf8);
    hide(spec_no_raw_ctrl);
    let ek = spec_emit_string(entries[i].0);
    let ev = spec_emit_json(entries[i].1, rem_depth);
    let klen = ek.len() as int;
    let vlen = ev.len() as int;
    let suffix = if i + 1 < entries.len() {
        seq![b','] + spec_emit_object_entries(entries, i + 1, rem_depth)
    } else {
        seq![b'}']
    };
    lemma_emit_string_props(entries[i].0);
    lemma_emit_props(entries[i].1, rem_depth);
    lemma_subrange_split(buf, pos, ek + seq![b':'] + ev, suffix);
    lemma_subrange_split(buf, pos, ek + seq![b':'], ev);
    lemma_subrange_split(buf, pos, ek, seq![b':']);
    lemma_parse_emit_string(entries[i].0, buf, pos);
    assert(spec_skip_ws(buf, pos) == pos);
    let col_pos = pos + klen;
    assert(buf.subrange(col_pos, col_pos + 1)[0] == b':');
    assert(spec_skip_ws(buf, col_pos) == col_pos);
    let v_pos = col_pos + 1;
    let sep_pos = v_pos + vlen;
    let t2 = tokens + 1 + spec_json_tokens(entries[i].1, rem_depth);
    if i + 1 < entries.len() {
        let tail = spec_emit_object_entries(entries, i + 1, rem_depth);
        lemma_emit_object_props(entries, i + 1, rem_depth);
        lemma_subrange_split(buf, sep_pos, seq![b','], tail);
        assert(buf.subrange(sep_pos, sep_pos + 1)[0] == b',');
        assert(buf[sep_pos] == b',');
        lemma_parse_emit_value(entries[i].1, rem_depth, buf, v_pos, depth, tokens + 1);
        assert(spec_skip_ws(buf, sep_pos) == sep_pos);
        lemma_parse_emit_object_entries(
            entries, i + 1, rem_depth, buf, sep_pos + 1, depth, t2 + 1,
        );
        assert(seq![entries[i]] + entries.subrange(i + 1, entries.len() as int)
            =~= entries.subrange(i, entries.len() as int));
    } else {
        assert(buf.subrange(sep_pos, sep_pos + 1)[0] == b'}');
        assert(buf[sep_pos] == b'}');
        lemma_parse_emit_value(entries[i].1, rem_depth, buf, v_pos, depth, tokens + 1);
        assert(spec_skip_ws(buf, sep_pos) == sep_pos);
        assert(seq![entries[i]] =~= entries.subrange(i, entries.len() as int));
    }
}

/// Canonical emitter roundtrip theorem: `spec_parse(emit(v)) == Some(v)`.
pub proof fn lemma_emit_roundtrip(v: SpecJson)
    requires
        spec_json_wf(v, MAX_JSON_DEPTH as nat),
        spec_json_tokens(v, MAX_JSON_DEPTH as nat) <= MAX_JSON_TOKENS,
    ensures
        spec_emit_json(v, MAX_JSON_DEPTH as nat).len() >= 1,
        spec_valid_utf8(spec_emit_json(v, MAX_JSON_DEPTH as nat)),
        spec_no_raw_ctrl(spec_emit_json(v, MAX_JSON_DEPTH as nat)),
        spec_parse(spec_emit_json(v, MAX_JSON_DEPTH as nat)) == Some(v),
{
    let em = spec_emit_json(v, MAX_JSON_DEPTH as nat);
    lemma_emit_props(v, MAX_JSON_DEPTH as nat);
    assert(em.subrange(0, em.len() as int) =~= em);
    lemma_parse_emit_value(v, MAX_JSON_DEPTH as nat, em, 0, 0, 0);
    assert(spec_skip_ws(em, em.len() as int) == em.len() as int);
}

// ---- Shortlex sorted-index uniqueness check (O(k log k) key comparisons) ----

spec fn spec_lex_lt(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() < b.len()
        || (a.len() == b.len() && exists|p: int|
            0 <= p < a.len()
                && (forall|q: int| 0 <= q < p ==> a[q] == b[q])
                && #[trigger] a[p] < b[p])
}

spec fn spec_contains_idx(sorted: Seq<usize>, m: int) -> bool {
    exists|a: int| 0 <= a < sorted.len() && (#[trigger] sorted[a]) as int == m
}

spec fn spec_sorted_key_index(entries: Seq<JsonEntry>, count: int, sorted: Seq<usize>) -> bool {
    sorted.len() == count
        && (forall|a: int| 0 <= a < count ==> (#[trigger] sorted[a]) < count)
        && (forall|a: int, b: int|
            0 <= a < b < count ==> spec_lex_lt(
                entries[(#[trigger] sorted[a]) as int].key@,
                entries[(#[trigger] sorted[b]) as int].key@,
            ))
        && (forall|m: int| 0 <= m < count ==> #[trigger] spec_contains_idx(sorted, m))
}

proof fn lemma_lex_lt_irrefl(a: Seq<u8>)
    ensures
        !spec_lex_lt(a, a),
{
}

proof fn lemma_lex_lt_trans(a: Seq<u8>, b: Seq<u8>, c: Seq<u8>)
    requires
        spec_lex_lt(a, b),
        spec_lex_lt(b, c),
    ensures
        spec_lex_lt(a, c),
{
    if a.len() == b.len() && b.len() == c.len() {
        let p1 = choose|p: int|
            0 <= p < a.len()
                && (forall|q: int| 0 <= q < p ==> a[q] == b[q])
                && #[trigger] a[p] < b[p];
        let p2 = choose|p: int|
            0 <= p < b.len()
                && (forall|q: int| 0 <= q < p ==> b[q] == c[q])
                && #[trigger] b[p] < c[p];
        let p = if p1 <= p2 { p1 } else { p2 };
        assert(forall|q: int| 0 <= q < p ==> a[q] == c[q]);
        assert(a[p] < c[p]);
    }
}

proof fn lemma_sorted_index_after_insert(
    entries: Seq<JsonEntry>,
    count: int,
    old_sorted: Seq<usize>,
    new_sorted: Seq<usize>,
    pos: int,
)
    requires
        0 <= pos <= count,
        count + 1 <= entries.len(),
        spec_sorted_key_index(entries, count, old_sorted),
        forall|a: int|
            0 <= a < pos ==> spec_lex_lt(
                entries[(#[trigger] old_sorted[a]) as int].key@,
                entries[count].key@,
            ),
        forall|a: int|
            pos <= a < count ==> spec_lex_lt(
                entries[count].key@,
                entries[(#[trigger] old_sorted[a]) as int].key@,
            ),
        new_sorted.len() == count + 1,
        forall|k: int| 0 <= k < pos ==> new_sorted[k] == old_sorted[k],
        new_sorted[pos] as int == count,
        forall|k: int| pos < k < count + 1 ==> new_sorted[k] == old_sorted[k - 1],
    ensures
        spec_sorted_key_index(entries, count + 1, new_sorted),
{
    assert forall|a: int| 0 <= a < count + 1 implies (#[trigger] new_sorted[a]) < count + 1 by {
        if a < pos {
            assert(old_sorted[a] < count);
        } else if a > pos {
            assert(old_sorted[a - 1] < count);
        }
    };
    assert forall|a: int, b: int| 0 <= a < b < count + 1 implies spec_lex_lt(
        entries[(#[trigger] new_sorted[a]) as int].key@,
        entries[(#[trigger] new_sorted[b]) as int].key@,
    ) by {
        if b < pos {
            assert(new_sorted[a] == old_sorted[a] && new_sorted[b] == old_sorted[b]);
        } else if b == pos {
            assert(new_sorted[a] == old_sorted[a]);
        } else if a < pos {
            assert(new_sorted[a] == old_sorted[a] && new_sorted[b] == old_sorted[b - 1]);
        } else if a == pos {
            assert(new_sorted[b] == old_sorted[b - 1]);
        } else {
            assert(new_sorted[a] == old_sorted[a - 1] && new_sorted[b] == old_sorted[b - 1]);
        }
    };
    assert forall|m: int| 0 <= m < count + 1 implies #[trigger] spec_contains_idx(new_sorted, m)
    by {
        if m == count {
            assert(new_sorted[pos] as int == m);
        } else {
            assert(spec_contains_idx(old_sorted, m));
            let a = choose|a: int|
                0 <= a < old_sorted.len() && (#[trigger] old_sorted[a]) as int == m;
            if a < pos {
                assert(new_sorted[a] as int == m);
            } else {
                assert(new_sorted[a + 1] as int == m);
            }
        }
    };
}

// ---- Shared crate-internal verified byte & formatting helpers ----

pub(crate) fn make_reject(reason: RejectReason) -> (res: Reject)
    ensures
        res.reason == reason,
        res.wf(),
{
    Reject { reason, key_path: Vec::new() }
}

pub(crate) fn make_reject_path(reason: RejectReason, raw: &[u8]) -> (res: Reject)
    ensures
        res.reason == reason,
        res.wf(),
{
    Reject { reason, key_path: sanitize_key_path(raw) }
}

pub(crate) fn slice_eq(a: &[u8], b: &[u8]) -> (res: bool)
    ensures
        res == (a@ == b@),
{
    assert(a@.subrange(0, a@.len() as int) =~= a@);
    range_eq_slice(a, 0, a.len(), b)
}

pub(crate) fn slice_eq_array<const N: usize>(a: &[u8], pat: &[u8; N]) -> (res: bool)
    ensures
        res == (a@ == pat@),
{
    assert(a@.subrange(0, a@.len() as int) =~= a@);
    range_eq_array(a, 0, a.len(), pat)
}

#[verifier::loop_isolation(false)]
pub(crate) fn push_range(out: &mut Vec<u8>, src: &[u8], start: usize, end: usize)
    requires
        start <= end,
        end <= src@.len(),
    ensures
        final(out)@ == old(out)@ + src@.subrange(start as int, end as int),
{
    let mut i = start;
    assert(out@ =~= old(out)@ + src@.subrange(start as int, start as int));
    while i < end
        invariant
            start <= i <= end,
            out@ == old(out)@ + src@.subrange(start as int, i as int),
        decreases end - i,
    {
        out.push(src[i]);
        assert(out@ =~= old(out)@ + src@.subrange(start as int, i as int + 1));
        i += 1;
    }
}

pub(crate) fn push_slice(out: &mut Vec<u8>, src: &[u8])
    ensures
        final(out)@ == old(out)@ + src@,
{
    push_range(out, src, 0, src.len());
    assert(src@.subrange(0, src@.len() as int) =~= src@);
}

#[verifier::loop_isolation(false)]
pub(crate) fn push_array<const N: usize>(out: &mut Vec<u8>, pat: &[u8; N])
    ensures
        final(out)@ == old(out)@ + pat@,
{
    let mut i: usize = 0;
    assert(out@ =~= old(out)@ + pat@.subrange(0, 0));
    while i < N
        invariant
            i <= N,
            out@ == old(out)@ + pat@.subrange(0, i as int),
        decreases N - i,
    {
        out.push(pat[i]);
        assert(out@ =~= old(out)@ + pat@.subrange(0, i as int + 1));
        i += 1;
    }
    assert(pat@.subrange(0, N as int) =~= pat@);
}

pub(crate) fn copy_range(src: &[u8], start: usize, end: usize) -> (res: Vec<u8>)
    requires
        start <= end,
        end <= src@.len(),
    ensures
        res@ == src@.subrange(start as int, end as int),
{
    let mut out: Vec<u8> = Vec::new();
    push_range(&mut out, src, start, end);
    assert(out@ =~= src@.subrange(start as int, end as int));
    out
}

pub(crate) fn copy_slice(src: &[u8]) -> (res: Vec<u8>)
    ensures
        res@ == src@,
{
    assert(src@.subrange(0, src@.len() as int) =~= src@);
    copy_range(src, 0, src.len())
}

pub(crate) fn copy_array<const N: usize>(pat: &[u8; N]) -> (res: Vec<u8>)
    ensures
        res@ == pat@,
{
    let mut out: Vec<u8> = Vec::new();
    push_array(&mut out, pat);
    assert(out@ =~= pat@);
    out
}

/// Reverses a `Vec<T>` by moving elements via `pop`/`push` (no cloning or `IndexMut`).
#[verifier::loop_isolation(false)]
pub(crate) fn reverse_vec<T>(items: Vec<T>) -> (res: Vec<T>)
    ensures
        res@.len() == items@.len(),
        forall|k: int| 0 <= k < res@.len() ==> res@[k] == items@[items@.len() - 1 - k],
{
    let ghost orig = items@;
    let mut cur = items;
    let mut out: Vec<T> = Vec::new();
    let mut rem = cur.len();
    while rem > 0
        invariant
            rem == cur@.len(),
            rem + out@.len() == orig.len(),
            forall|k: int| 0 <= k < rem ==> cur@[k] == orig[k],
            forall|k: int| 0 <= k < out@.len() ==> out@[k] == orig[orig.len() - 1 - k],
        decreases rem,
    {
        if let Some(v) = cur.pop() {
            out.push(v);
            rem -= 1;
        }
    }
    out
}

pub(crate) fn push_u64_digits(out: &mut Vec<u8>, n: u64)
    ensures
        final(out)@ == old(out)@ + spec_format_nat(n as nat),
    decreases n,
{
    if n < 10 {
        out.push(b'0' + (n as u8));
        assert(out@ =~= old(out)@ + spec_format_nat(n as nat));
    } else {
        push_u64_digits(out, n / 10);
        out.push(b'0' + ((n % 10) as u8));
        assert(out@ =~= old(out)@ + spec_format_nat(n as nat));
    }
}

pub(crate) fn format_u64(v: u64) -> (res: Vec<u8>)
    ensures
        res@ == spec_format_u64(v),
        spec_parse_u64_lexeme(res@) == Some(v),
        spec_is_valid_number(res@),
{
    let mut out: Vec<u8> = Vec::new();
    push_u64_digits(&mut out, v);
    assert(out@ =~= spec_format_u64(v));
    proof { lemma_format_u64_props(v); }
    out
}

pub(crate) fn format_i64(v: i64) -> (res: Vec<u8>)
    ensures
        res@ == spec_format_i64(v),
        spec_parse_i64_lexeme(res@) == Some(v),
        spec_is_valid_number(res@),
{
    let mut out: Vec<u8> = Vec::new();
    if v < 0 {
        out.push(b'-');
        let mag: u64 = if v == i64::MIN { I64_MIN_MAG_U64 } else { (-v) as u64 };
        push_u64_digits(&mut out, mag);
        assert(out@ =~= spec_format_i64(v));
    } else {
        push_u64_digits(&mut out, v as u64);
        assert(out@ =~= spec_format_i64(v));
    }
    proof { lemma_format_i64_props(v); }
    out
}

#[verifier::loop_isolation(false)]
pub(crate) fn find_entry_array<'a, const N: usize>(
    entries: &'a [JsonEntry],
    key: &[u8; N],
) -> (res: Option<&'a JsonValue>)
    ensures
        match res {
            Some(v) => exists|i: int|
                0 <= i < entries@.len()
                    && (#[trigger] entries@[i]).key@ == key@
                    && entries@[i].value == *v,
            None => forall|i: int| 0 <= i < entries@.len() ==> (#[trigger] entries@[i]).key@ != key@,
        },
{
    let n = entries.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == entries@.len(),
            forall|k: int| 0 <= k < i ==> (#[trigger] entries@[k]).key@ != key@,
        decreases n - i,
    {
        if slice_eq_array(entries[i].key.as_slice(), key) {
            return Some(&entries[i].value);
        }
        i += 1;
    }
    None
}

// ---- Bounded integer lexeme parsers ----

#[verifier::loop_isolation(false)]
fn parse_u64_range(buf: &[u8], start: usize, end: usize) -> (res: Option<u64>)
    requires
        start <= end,
        end <= buf@.len(),
    ensures
        res == spec_parse_u64_lexeme(buf@.subrange(start as int, end as int)),
{
    let ghost sub = buf@.subrange(start as int, end as int);
    let len = end - start;
    if len == 0 {
        return None;
    }
    if len > 1 && buf[start] == b'0' {
        return None;
    }
    let mut acc: u64 = 0;
    let mut i: usize = 0;
    assert(sub.subrange(0, 0).len() == 0);
    while i < len
        invariant
            i <= len,
            len == end - start,
            forall|k: int| 0 <= k < i ==> spec_is_ascii_digit(sub[k]),
            spec_decimal_value(sub.subrange(0, i as int)) == acc as nat,
        decreases len - i,
    {
        let b = buf[start + i];
        if !is_ascii_digit(b) {
            assert(!spec_is_ascii_digit(sub[i as int]));
            return None;
        }
        let d = (b - b'0') as u64;
        let next: u128 = (acc as u128) * 10 + (d as u128);
        proof {
            let p = sub.subrange(0, i as int + 1);
            assert(p.subrange(0, p.len() - 1) =~= sub.subrange(0, i as int));
            assert(spec_decimal_value(p) == next as nat);
        }
        if next > u64::MAX as u128 {
            proof {
                if spec_is_canon_uint(sub) {
                    lemma_decimal_value_mono(sub, i as int + 1);
                }
            }
            return None;
        }
        acc = next as u64;
        i += 1;
    }
    assert(sub.subrange(0, len as int) =~= sub);
    Some(acc)
}

/// Parses a strict canonical unsigned decimal integer lexeme (no sign, leading
/// zeros, fraction, or exponent).
pub fn parse_u64_lexeme(lex: &[u8]) -> (res: Option<u64>)
    ensures
        res == spec_parse_u64_lexeme(lex@),
{
    assert(lex@.subrange(0, lex@.len() as int) =~= lex@);
    parse_u64_range(lex, 0, lex.len())
}

/// Parses a strict signed decimal integer lexeme (optional leading `-`, no
/// leading zeros, fraction, or exponent; `"-0"` parses as `Some(0)`).
pub fn parse_i64_lexeme(lex: &[u8]) -> (res: Option<i64>)
    ensures
        res == spec_parse_i64_lexeme(lex@),
{
    let n = lex.len();
    if n >= 1 && lex[0] == b'-' {
        match parse_u64_range(lex, 1, n) {
            Some(mag) => {
                if mag == I64_MIN_MAG_U64 {
                    Some(i64::MIN)
                } else if mag < I64_MIN_MAG_U64 {
                    Some(-(mag as i64))
                } else {
                    None
                }
            }
            None => None,
        }
    } else {
        match parse_u64_lexeme(lex) {
            Some(v) => {
                if v <= I64_MAX_U64 {
                    Some(v as i64)
                } else {
                    None
                }
            }
            None => None,
        }
    }
}

// ---- Exec helpers: shortlex uniqueness, UTF-8, whitespace, numbers, strings ----

#[verifier::loop_isolation(false)]
fn cmp_shortlex(a: &[u8], b: &[u8]) -> (res: u8)
    ensures
        res == 0 ==> spec_lex_lt(a@, b@),
        res == 1 ==> a@ == b@,
        res == 2 ==> spec_lex_lt(b@, a@),
        res <= 2,
{
    let al = a.len();
    let bl = b.len();
    if al < bl {
        return 0;
    }
    if al > bl {
        return 2;
    }
    let mut i: usize = 0;
    while i < al
        invariant
            i <= al,
            al == a@.len(),
            al == b@.len(),
            forall|q: int| 0 <= q < i ==> a@[q] == b@[q],
        decreases al - i,
    {
        if a[i] < b[i] {
            assert(a@[i as int] < b@[i as int]);
            return 0;
        }
        if a[i] > b[i] {
            assert(b@[i as int] < a@[i as int]);
            return 2;
        }
        i += 1;
    }
    assert(a@ =~= b@);
    1
}

#[verifier::loop_isolation(false)]
fn sorted_find_insert_pos(
    entries: &[JsonEntry],
    count: usize,
    sorted: &[usize],
    key: &[u8],
) -> (res: Option<usize>)
    requires
        count <= entries@.len(),
        spec_sorted_key_index(entries@, count as int, sorted@),
    ensures
        match res {
            Some(pos) => pos <= count
                && (forall|a: int|
                    0 <= a < pos ==> spec_lex_lt(
                        entries@[(#[trigger] sorted@[a]) as int].key@,
                        key@,
                    ))
                && (forall|a: int|
                    pos <= a < count ==> spec_lex_lt(
                        key@,
                        entries@[(#[trigger] sorted@[a]) as int].key@,
                    ))
                && (forall|m: int| 0 <= m < count ==> (#[trigger] entries@[m]).key@ != key@),
            None => exists|m: int| 0 <= m < count && (#[trigger] entries@[m]).key@ == key@,
        },
{
    let mut lo: usize = 0;
    let mut hi: usize = count;
    while lo < hi
        invariant
            lo <= hi <= count,
            forall|a: int|
                0 <= a < lo ==> spec_lex_lt(
                    entries@[(#[trigger] sorted@[a]) as int].key@,
                    key@,
                ),
            forall|a: int|
                hi <= a < count ==> spec_lex_lt(
                    key@,
                    entries@[(#[trigger] sorted@[a]) as int].key@,
                ),
        decreases hi - lo,
    {
        let mid = lo + (hi - lo) / 2;
        let idx = sorted[mid];
        let c = cmp_shortlex(entries[idx].key.as_slice(), key);
        if c == 0 {
            proof {
                assert forall|a: int| 0 <= a < mid + 1 implies spec_lex_lt(
                    entries@[(#[trigger] sorted@[a]) as int].key@,
                    key@,
                ) by {
                    if lo <= a && a < mid {
                        lemma_lex_lt_trans(
                            entries@[sorted@[a] as int].key@,
                            entries@[sorted@[mid as int] as int].key@,
                            key@,
                        );
                    }
                };
            }
            lo = mid + 1;
        } else if c == 1 {
            assert(entries@[idx as int].key@ == key@);
            return None;
        } else {
            proof {
                assert forall|a: int| mid <= a < count implies spec_lex_lt(
                    key@,
                    entries@[(#[trigger] sorted@[a]) as int].key@,
                ) by {
                    if mid < a && a < hi {
                        lemma_lex_lt_trans(
                            key@,
                            entries@[sorted@[mid as int] as int].key@,
                            entries@[sorted@[a] as int].key@,
                        );
                    }
                };
            }
            hi = mid;
        }
    }
    proof {
        assert forall|m: int| 0 <= m < count implies (#[trigger] entries@[m]).key@ != key@ by {
            assert(spec_contains_idx(sorted@, m));
            let a = choose|a: int| 0 <= a < sorted@.len() && (#[trigger] sorted@[a]) as int == m;
            if a < lo {
                assert(spec_lex_lt(entries@[sorted@[a] as int].key@, key@));
            } else {
                assert(spec_lex_lt(key@, entries@[sorted@[a] as int].key@));
            }
            lemma_lex_lt_irrefl(key@);
        };
    }
    Some(lo)
}

#[verifier::loop_isolation(false)]
fn insert_idx_at(sorted: &mut Vec<usize>, scratch: &mut Vec<usize>, pos: usize, val: usize)
    requires
        pos <= old(sorted)@.len(),
        old(scratch)@.len() == 0,
    ensures
        final(scratch)@.len() == 0,
        final(sorted)@.len() == old(sorted)@.len() + 1,
        forall|k: int| 0 <= k < pos ==> final(sorted)@[k] == old(sorted)@[k],
        final(sorted)@[pos as int] == val,
        forall|k: int| pos < k < final(sorted)@.len() ==> final(sorted)@[k] == old(sorted)@[k - 1],
{
    let ghost orig = sorted@;
    let orig_len = sorted.len();
    let mut to_pop = orig_len - pos;
    while to_pop > 0
        invariant
            to_pop <= orig_len - pos,
            sorted@.len() == pos + to_pop,
            scratch@.len() == orig_len - pos - to_pop,
            forall|k: int| 0 <= k < sorted@.len() ==> sorted@[k] == orig[k],
            forall|k: int| 0 <= k < scratch@.len() ==> scratch@[k] == orig[orig_len - 1 - k],
        decreases to_pop,
    {
        if let Some(x) = sorted.pop() {
            scratch.push(x);
            to_pop -= 1;
        }
    }
    sorted.push(val);
    let mut to_push = scratch.len();
    while to_push > 0
        invariant
            to_push == scratch@.len(),
            to_push <= orig_len - pos,
            sorted@.len() == orig_len + 1 - to_push,
            forall|k: int| 0 <= k < pos ==> sorted@[k] == orig[k],
            sorted@[pos as int] == val,
            forall|k: int| pos < k < sorted@.len() ==> sorted@[k] == orig[k - 1],
            forall|k: int| 0 <= k < to_push ==> scratch@[k] == orig[orig_len - 1 - k],
        decreases to_push,
    {
        if let Some(x) = scratch.pop() {
            sorted.push(x);
            to_push -= 1;
        }
    }
}

fn is_json_ws(b: u8) -> (res: bool)
    ensures
        res == spec_is_json_ws(b),
{
    b == 0x20 || b == 0x09 || b == 0x0a || b == 0x0d
}

#[verifier::loop_isolation(false)]
fn skip_ws(input: &[u8], pos: usize) -> (res: usize)
    requires
        pos <= input@.len(),
    ensures
        pos <= res <= input@.len(),
        res as int == spec_skip_ws(input@, pos as int),
{
    let n = input.len();
    let mut p = pos;
    while p < n && is_json_ws(input[p])
        invariant
            pos <= p <= n,
            n == input@.len(),
            spec_skip_ws(input@, p as int) == spec_skip_ws(input@, pos as int),
        decreases n - p,
    {
        p += 1;
    }
    p
}

#[allow(clippy::manual_range_contains)]
fn is_utf8_cont(b: u8) -> (res: bool)
    ensures
        res == spec_is_utf8_cont(b),
{
    b >= 0x80 && b <= 0xbf
}

#[allow(clippy::manual_range_contains)]
fn utf8_char_len(s: &[u8], pos: usize) -> (res: usize)
    requires
        pos < s@.len(),
    ensures
        res as int == spec_utf8_char_len(s@, pos as int),
        res <= 4,
        pos + res <= s@.len(),
{
    let rem = s.len() - pos;
    let b0 = s[pos];
    if b0 <= 0x7f {
        1
    } else if b0 >= 0xc2 && b0 <= 0xdf {
        if rem >= 2 && is_utf8_cont(s[pos + 1]) { 2 } else { 0 }
    } else if b0 == 0xe0 {
        if rem >= 3 && s[pos + 1] >= 0xa0 && s[pos + 1] <= 0xbf && is_utf8_cont(s[pos + 2]) {
            3
        } else {
            0
        }
    } else if (b0 >= 0xe1 && b0 <= 0xec) || (b0 >= 0xee && b0 <= 0xef) {
        if rem >= 3 && is_utf8_cont(s[pos + 1]) && is_utf8_cont(s[pos + 2]) { 3 } else { 0 }
    } else if b0 == 0xed {
        if rem >= 3 && s[pos + 1] >= 0x80 && s[pos + 1] <= 0x9f && is_utf8_cont(s[pos + 2]) {
            3
        } else {
            0
        }
    } else if b0 == 0xf0 {
        if rem >= 4
            && s[pos + 1] >= 0x90
            && s[pos + 1] <= 0xbf
            && is_utf8_cont(s[pos + 2])
            && is_utf8_cont(s[pos + 3])
        {
            4
        } else {
            0
        }
    } else if b0 >= 0xf1 && b0 <= 0xf3 {
        if rem >= 4
            && is_utf8_cont(s[pos + 1])
            && is_utf8_cont(s[pos + 2])
            && is_utf8_cont(s[pos + 3])
        {
            4
        } else {
            0
        }
    } else if b0 == 0xf4 {
        if rem >= 4
            && s[pos + 1] >= 0x80
            && s[pos + 1] <= 0x8f
            && is_utf8_cont(s[pos + 2])
            && is_utf8_cont(s[pos + 3])
        {
            4
        } else {
            0
        }
    } else {
        0
    }
}

#[allow(clippy::manual_range_contains)]
fn hex_val(b: u8) -> (res: Option<u32>)
    ensures
        res == spec_hex_val(b),
        match res {
            Some(v) => v < 16,
            None => true,
        },
{
    if b >= b'0' && b <= b'9' {
        Some((b - b'0') as u32)
    } else if b >= b'a' && b <= b'f' {
        Some((b - b'a' + 10) as u32)
    } else if b >= b'A' && b <= b'F' {
        Some((b - b'A' + 10) as u32)
    } else {
        None
    }
}

fn hex4(s: &[u8], pos: usize) -> (res: Option<u32>)
    requires
        pos <= s@.len(),
    ensures
        res == spec_hex4(s@, pos as int),
        match res {
            Some(v) => v <= 0xffff && pos + 4 <= s@.len(),
            None => true,
        },
{
    if s.len() - pos < 4 {
        return None;
    }
    match (
        hex_val(s[pos]),
        hex_val(s[pos + 1]),
        hex_val(s[pos + 2]),
        hex_val(s[pos + 3]),
    ) {
        (Some(d0), Some(d1), Some(d2), Some(d3)) => Some(d0 * 4096 + d1 * 256 + d2 * 16 + d3),
        _ => None,
    }
}

fn push_utf8_scalar(out: &mut Vec<u8>, cp: u32)
    requires
        spec_is_unicode_scalar(cp),
        spec_valid_utf8(old(out)@),
    ensures
        final(out)@ == old(out)@ + spec_encode_utf8(cp),
        spec_valid_utf8(final(out)@),
{
    if cp <= 0x7f {
        out.push(cp as u8);
    } else if cp <= 0x7ff {
        out.push((0xc0 + cp / 64) as u8);
        out.push((0x80 + cp % 64) as u8);
    } else if cp <= 0xffff {
        out.push((0xe0 + cp / 4096) as u8);
        out.push((0x80 + (cp / 64) % 64) as u8);
        out.push((0x80 + cp % 64) as u8);
    } else {
        out.push((0xf0 + cp / 262144) as u8);
        out.push((0x80 + (cp / 4096) % 64) as u8);
        out.push((0x80 + (cp / 64) % 64) as u8);
        out.push((0x80 + cp % 64) as u8);
    }
    assert(out@ =~= old(out)@ + spec_encode_utf8(cp));
    proof {
        lemma_encode_utf8_valid(cp);
        lemma_valid_utf8_concat(old(out)@, spec_encode_utf8(cp));
    }
}

#[allow(clippy::manual_range_contains)]
fn parse_string_step_into(input: &[u8], pos: usize, out: &mut Vec<u8>) -> (res: Option<usize>)
    requires
        pos < input@.len(),
        input@[pos as int] != b'"',
        spec_valid_utf8(old(out)@),
    ensures
        match res {
            Some(next) => pos < next <= input@.len()
                && spec_valid_utf8(final(out)@)
                && match spec_parse_string_step(input@, pos as int) {
                    Some((chunk, sn)) => sn == next as int && final(out)@ == old(out)@ + chunk,
                    None => false,
                },
            None => true,
        },
{
    let b = input[pos];
    if b < 0x20 {
        return None;
    }
    if b == b'\\' {
        if input.len() - pos < 2 {
            return None;
        }
        let e = input[pos + 1];
        if e == b'u' {
            let u1 = match hex4(input, pos + 2) {
                Some(v) => v,
                None => return None,
            };
            if u1 >= 0xd800 && u1 <= 0xdbff {
                if input.len() - pos < 8 || input[pos + 6] != b'\\' || input[pos + 7] != b'u' {
                    return None;
                }
                let u2 = match hex4(input, pos + 8) {
                    Some(v) => v,
                    None => return None,
                };
                if u2 < 0xdc00 || u2 > 0xdfff {
                    return None;
                }
                let cp = 0x10000 + (u1 - 0xd800) * 1024 + (u2 - 0xdc00);
                push_utf8_scalar(out, cp);
                Some(pos + 12)
            } else if u1 >= 0xdc00 && u1 <= 0xdfff {
                None
            } else {
                push_utf8_scalar(out, u1);
                Some(pos + 6)
            }
        } else {
            let ch: u8 = if e == b'"' {
                b'"'
            } else if e == b'\\' {
                b'\\'
            } else if e == b'/' {
                b'/'
            } else if e == b'b' {
                0x08
            } else if e == b'f' {
                0x0c
            } else if e == b'n' {
                0x0a
            } else if e == b'r' {
                0x0d
            } else if e == b't' {
                0x09
            } else {
                return None;
            };
            out.push(ch);
            assert(out@ =~= old(out)@ + seq![ch]);
            proof {
                lemma_valid_utf8_ascii(seq![ch]);
                lemma_valid_utf8_concat(old(out)@, seq![ch]);
            }
            Some(pos + 2)
        }
    } else {
        let n = utf8_char_len(input, pos);
        if n == 0 {
            return None;
        }
        push_range(out, input, pos, pos + n);
        proof {
            let chunk = input@.subrange(pos as int, (pos + n) as int);
            lemma_utf8_char_len_eq(input@, pos as int, chunk, 0);
            assert(spec_valid_utf8_from(chunk, n as int));
            lemma_valid_utf8_concat(old(out)@, chunk);
        }
        Some(pos + n)
    }
}

#[verifier::loop_isolation(false)]
fn parse_string_body(
    input: &[u8],
    start: usize,
    max_len: Option<usize>,
) -> (res: Result<(Vec<u8>, usize), Reject>)
    requires
        start <= input@.len(),
    ensures
        match res {
            Ok((bytes, end)) => start < end <= input@.len()
                && spec_valid_utf8(bytes@)
                && spec_parse_string_body(input@, start as int) == Some((bytes@, end as int))
                && match max_len {
                    Some(lim) => bytes@.len() <= lim,
                    None => true,
                },
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let n = input.len();
    let mut pos = start;
    let mut out: Vec<u8> = Vec::new();
    proof {
        if let Some((rest, _end)) = spec_parse_string_body(input@, start as int) {
            assert(out@ + rest =~= rest);
        }
    }
    while pos < n
        invariant
            start <= pos <= n,
            n == input@.len(),
            spec_valid_utf8(out@),
            match max_len {
                Some(lim) => out@.len() <= lim,
                None => true,
            },
            match spec_parse_string_body(input@, pos as int) {
                Some((rest, end)) =>
                    spec_parse_string_body(input@, start as int) == Some((out@ + rest, end)),
                None => true,
            },
        decreases n - pos,
    {
        if input[pos] == b'"' {
            assert(out@ + Seq::<u8>::empty() =~= out@);
            return Ok((out, pos + 1));
        }
        let ghost prev_out = out@;
        let next = match parse_string_step_into(input, pos, &mut out) {
            Some(nx) => nx,
            None => return Err(make_reject(RejectReason::MalformedJson)),
        };
        if let Some(lim) = max_len {
            if out.len() > lim {
                return Err(make_reject(RejectReason::JsonLimitExceeded));
            }
        }
        proof {
            if let Some((chunk, _sn)) = spec_parse_string_step(input@, pos as int) {
                if let Some((rest, _end)) = spec_parse_string_body(input@, next as int) {
                    assert(prev_out + (chunk + rest) =~= (prev_out + chunk) + rest);
                }
            }
        }
        pos = next;
    }
    Err(make_reject(RejectReason::MalformedJson))
}

#[verifier::loop_isolation(false)]
fn scan_digits(input: &[u8], pos: usize) -> (res: usize)
    requires
        pos <= input@.len(),
    ensures
        pos <= res <= input@.len(),
        res as int == spec_scan_digits(input@, pos as int),
{
    let n = input.len();
    let mut p = pos;
    while p < n && is_ascii_digit(input[p])
        invariant
            pos <= p <= n,
            n == input@.len(),
            spec_scan_digits(input@, p as int) == spec_scan_digits(input@, pos as int),
        decreases n - p,
    {
        p += 1;
    }
    p
}

#[allow(clippy::manual_range_contains)]
fn parse_number_end(input: &[u8], pos: usize) -> (res: Option<usize>)
    requires
        pos < input@.len(),
    ensures
        match res {
            Some(end) => pos < end <= input@.len()
                && spec_parse_number_end(input@, pos as int) == Some(end as int),
            None => spec_parse_number_end(input@, pos as int).is_none(),
        },
{
    let n = input.len();
    let p0 = if input[pos] == b'-' { pos + 1 } else { pos };
    if p0 >= n {
        return None;
    }
    let p1 = if input[p0] == b'0' {
        p0 + 1
    } else if input[p0] >= b'1' && input[p0] <= b'9' {
        scan_digits(input, p0 + 1)
    } else {
        return None;
    };
    let p2 = if p1 < n && input[p1] == b'.' {
        let q = scan_digits(input, p1 + 1);
        if q <= p1 + 1 {
            return None;
        }
        q
    } else {
        p1
    };
    let p3 = if p2 < n && (input[p2] == b'e' || input[p2] == b'E') {
        let r = if p2 + 1 < n && (input[p2 + 1] == b'+' || input[p2 + 1] == b'-') {
            p2 + 2
        } else {
            p2 + 1
        };
        let q = scan_digits(input, r);
        if q <= r {
            return None;
        }
        q
    } else {
        p2
    };
    Some(p3)
}

// ---- Recursive strict RFC 8259 parser ----

#[verifier::loop_isolation(false)]
fn parse_value(
    input: &[u8],
    pos: usize,
    depth: usize,
    tokens: usize,
) -> (res: Result<(JsonValue, usize, usize), Reject>)
    requires
        pos <= input@.len(),
        depth <= MAX_JSON_DEPTH,
        tokens <= MAX_JSON_TOKENS,
    ensures
        match res {
            Ok((v, end, t_end)) => pos < end <= input@.len()
                && tokens <= t_end <= MAX_JSON_TOKENS
                && spec_exec_json_wf(v, (MAX_JSON_DEPTH - depth) as nat)
                && t_end as nat == tokens as nat
                    + spec_json_tokens(
                        spec_json_view_fuel(v, (MAX_JSON_DEPTH - depth) as nat),
                        (MAX_JSON_DEPTH - depth) as nat,
                    )
                && spec_parse_value(input@, pos as int, depth as nat, tokens as nat)
                    == Some((
                        spec_json_view_fuel(v, (MAX_JSON_DEPTH - depth) as nat),
                        end as int,
                        t_end as nat,
                    )),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
    decreases input@.len() - pos, 0nat,
{
    let n = input.len();
    let p = skip_ws(input, pos);
    if p >= n {
        return Err(make_reject(RejectReason::MalformedJson));
    }
    let b = input[p];
    if b == b'n' {
        if n - p >= 4 && input[p + 1] == b'u' && input[p + 2] == b'l' && input[p + 3] == b'l' {
            Ok((JsonValue::Null, p + 4, tokens))
        } else {
            Err(make_reject(RejectReason::MalformedJson))
        }
    } else if b == b't' {
        if n - p >= 4 && input[p + 1] == b'r' && input[p + 2] == b'u' && input[p + 3] == b'e' {
            Ok((JsonValue::Bool(true), p + 4, tokens))
        } else {
            Err(make_reject(RejectReason::MalformedJson))
        }
    } else if b == b'f' {
        if n - p >= 5
            && input[p + 1] == b'a'
            && input[p + 2] == b'l'
            && input[p + 3] == b's'
            && input[p + 4] == b'e'
        {
            Ok((JsonValue::Bool(false), p + 5, tokens))
        } else {
            Err(make_reject(RejectReason::MalformedJson))
        }
    } else if b == b'"' {
        match parse_string_body(input, p + 1, None) {
            Ok((bytes, end)) => Ok((JsonValue::Str(bytes), end, tokens)),
            Err(r) => Err(r),
        }
    } else if b == b'[' {
        if depth >= MAX_JSON_DEPTH || tokens >= MAX_JSON_TOKENS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        let t1 = tokens + 1;
        let p1 = skip_ws(input, p + 1);
        if p1 >= n {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        if input[p1] == b']' {
            if t1 >= MAX_JSON_TOKENS {
                return Err(make_reject(RejectReason::JsonLimitExceeded));
            }
            let empty: Vec<JsonValue> = Vec::new();
            assert(spec_json_seq_view(empty@, (MAX_JSON_DEPTH - depth - 1) as nat)
                =~= Seq::empty());
            Ok((JsonValue::Array(empty), p1 + 1, t1 + 1))
        } else {
            match parse_array_items(input, p1, depth + 1, t1) {
                Ok((elems, end, t_end)) => Ok((JsonValue::Array(elems), end, t_end)),
                Err(r) => Err(r),
            }
        }
    } else if b == b'{' {
        if depth >= MAX_JSON_DEPTH || tokens >= MAX_JSON_TOKENS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        let t1 = tokens + 1;
        let p1 = skip_ws(input, p + 1);
        if p1 >= n {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        if input[p1] == b'}' {
            if t1 >= MAX_JSON_TOKENS {
                return Err(make_reject(RejectReason::JsonLimitExceeded));
            }
            let empty: Vec<JsonEntry> = Vec::new();
            assert(spec_json_entries_view(empty@, (MAX_JSON_DEPTH - depth - 1) as nat)
                =~= Seq::empty());
            Ok((JsonValue::Object(empty), p1 + 1, t1 + 1))
        } else {
            match parse_object_entries(input, p1, depth + 1, t1) {
                Ok((entries, end, t_end)) => {
                    proof {
                        let child = (MAX_JSON_DEPTH - depth - 1) as nat;
                        let sv = spec_json_entries_view(entries@, child);
                        assert forall|i: int, j: int| 0 <= i < j < sv.len() implies
                            (#[trigger] sv[i]).0 != (#[trigger] sv[j]).0
                        by {
                            assert(entries@[i].key@ != entries@[j].key@);
                        };
                    }
                    Ok((JsonValue::Object(entries), end, t_end))
                }
                Err(r) => Err(r),
            }
        }
    } else {
        match parse_number_end(input, p) {
            Some(end) => {
                let lex = copy_range(input, p, end);
                proof { lemma_number_subrange_valid(input@, p as int, end as int); }
                Ok((JsonValue::Number(lex), end, tokens))
            }
            None => Err(make_reject(RejectReason::MalformedJson)),
        }
    }
}

proof fn lemma_array_tokens_push(elems: Seq<SpecJson>, i: int, x: SpecJson, rem: nat)
    requires
        0 <= i <= elems.len(),
    ensures
        spec_array_items_tokens(elems.push(x), i, rem)
            == spec_array_items_tokens(elems, i, rem) + spec_json_tokens(x, rem) + 1,
    decreases elems.len() - i,
{
    if i < elems.len() {
        lemma_array_tokens_push(elems, i + 1, x, rem);
    }
}

proof fn lemma_object_tokens_push(
    entries: Seq<(Seq<u8>, SpecJson)>,
    i: int,
    x: (Seq<u8>, SpecJson),
    rem: nat,
)
    requires
        0 <= i <= entries.len(),
    ensures
        spec_object_entries_tokens(entries.push(x), i, rem)
            == spec_object_entries_tokens(entries, i, rem) + 1 + spec_json_tokens(x.1, rem) + 1,
    decreases entries.len() - i,
{
    if i < entries.len() {
        lemma_object_tokens_push(entries, i + 1, x, rem);
    }
}

#[verifier::loop_isolation(false)]
fn parse_array_items(
    input: &[u8],
    start: usize,
    depth: usize,
    start_tokens: usize,
) -> (res: Result<(Vec<JsonValue>, usize, usize), Reject>)
    requires
        start < input@.len(),
        depth <= MAX_JSON_DEPTH,
        start_tokens <= MAX_JSON_TOKENS,
    ensures
        match res {
            Ok((elems, end, t_end)) => elems@.len() >= 1
                && start < end <= input@.len()
                && start_tokens <= t_end <= MAX_JSON_TOKENS
                && (forall|k: int|
                    0 <= k < elems@.len() ==> spec_exec_json_wf(
                        #[trigger] elems@[k],
                        (MAX_JSON_DEPTH - depth) as nat,
                    ))
                && t_end as nat == start_tokens as nat
                    + spec_array_items_tokens(
                        spec_json_seq_view(elems@, (MAX_JSON_DEPTH - depth) as nat),
                        0,
                        (MAX_JSON_DEPTH - depth) as nat,
                    )
                && spec_parse_array_items(input@, start as int, depth as nat, start_tokens as nat)
                    == Some((
                        spec_json_seq_view(elems@, (MAX_JSON_DEPTH - depth) as nat),
                        end as int,
                        t_end as nat,
                    )),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
    decreases input@.len() - start, 1nat,
{
    let n = input.len();
    let ghost rem = (MAX_JSON_DEPTH - depth) as nat;
    let mut pos = start;
    let mut tok = start_tokens;
    let mut elems: Vec<JsonValue> = Vec::new();
    proof {
        if let Some((rest, _e, _t)) =
            spec_parse_array_items(input@, start as int, depth as nat, start_tokens as nat)
        {
            assert(spec_json_seq_view(elems@, rem) + rest =~= rest);
        }
    }
    while pos < n
        invariant
            start <= pos <= n,
            n == input@.len(),
            start_tokens <= tok <= MAX_JSON_TOKENS,
            forall|k: int| 0 <= k < elems@.len() ==> spec_exec_json_wf(#[trigger] elems@[k], rem),
            tok as nat == start_tokens as nat
                + spec_array_items_tokens(spec_json_seq_view(elems@, rem), 0, rem),
            match spec_parse_array_items(input@, pos as int, depth as nat, tok as nat) {
                Some((rest, end, t_end)) =>
                    spec_parse_array_items(input@, start as int, depth as nat, start_tokens as nat)
                        == Some((spec_json_seq_view(elems@, rem) + rest, end, t_end)),
                None => true,
            },
        decreases n - pos,
    {
        let (elem, p1, t1) = match parse_value(input, pos, depth, tok) {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
        let p2 = skip_ws(input, p1);
        if p2 >= n {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        let sep = input[p2];
        if sep != b']' && sep != b',' {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        if t1 >= MAX_JSON_TOKENS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        let ghost prev_sv = spec_json_seq_view(elems@, rem);
        let ghost ev = spec_json_view_fuel(elem, rem);
        elems.push(elem);
        let t_next = t1 + 1;
        proof {
            assert(spec_json_seq_view(elems@, rem) =~= prev_sv.push(ev));
            lemma_array_tokens_push(prev_sv, 0, ev, rem);
        }
        if sep == b']' {
            assert(prev_sv + seq![ev] =~= spec_json_seq_view(elems@, rem));
            return Ok((elems, p2 + 1, t_next));
        }
        if p2 + 1 >= n {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        proof {
            if let Some((rest, _e, _t)) =
                spec_parse_array_items(input@, (p2 + 1) as int, depth as nat, t_next as nat)
            {
                assert(prev_sv + (seq![ev] + rest) =~= spec_json_seq_view(elems@, rem) + rest);
            }
        }
        pos = p2 + 1;
        tok = t_next;
    }
    Err(make_reject(RejectReason::MalformedJson))
}

#[verifier::loop_isolation(false)]
fn parse_object_entries(
    input: &[u8],
    start: usize,
    depth: usize,
    start_tokens: usize,
) -> (res: Result<(Vec<JsonEntry>, usize, usize), Reject>)
    requires
        start < input@.len(),
        depth <= MAX_JSON_DEPTH,
        start_tokens <= MAX_JSON_TOKENS,
    ensures
        match res {
            Ok((entries, end, t_end)) => 1 <= entries@.len() <= MAX_OBJECT_KEYS
                && start < end <= input@.len()
                && start_tokens <= t_end <= MAX_JSON_TOKENS
                && spec_exec_unique_keys_prefix(entries@, entries@.len() as int)
                && (forall|k: int|
                    0 <= k < entries@.len() ==> (#[trigger] entries@[k]).key@.len() <= MAX_KEY_BYTES
                        && spec_valid_utf8(entries@[k].key@)
                        && spec_exec_json_wf(
                            entries@[k].value,
                            (MAX_JSON_DEPTH - depth) as nat,
                        ))
                && t_end as nat == start_tokens as nat
                    + spec_object_entries_tokens(
                        spec_json_entries_view(entries@, (MAX_JSON_DEPTH - depth) as nat),
                        0,
                        (MAX_JSON_DEPTH - depth) as nat,
                    )
                && spec_parse_object_entries(
                    input@, start as int, depth as nat, start_tokens as nat,
                ) == Some((
                    spec_json_entries_view(entries@, (MAX_JSON_DEPTH - depth) as nat),
                    end as int,
                    t_end as nat,
                )),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
    decreases input@.len() - start, 1nat,
{
    let n = input.len();
    let ghost rem = (MAX_JSON_DEPTH - depth) as nat;
    let mut pos = start;
    let mut tok = start_tokens;
    let mut entries: Vec<JsonEntry> = Vec::new();
    let mut sorted: Vec<usize> = Vec::new();
    let mut scratch: Vec<usize> = Vec::new();
    proof {
        if let Some((rest, _e, _t)) =
            spec_parse_object_entries(input@, start as int, depth as nat, start_tokens as nat)
        {
            assert(spec_json_entries_view(entries@, rem) + rest =~= rest);
        }
    }
    while pos < n
        invariant
            start <= pos <= n,
            n == input@.len(),
            start_tokens <= tok <= MAX_JSON_TOKENS,
            entries@.len() <= MAX_OBJECT_KEYS,
            scratch@.len() == 0,
            spec_sorted_key_index(entries@, entries@.len() as int, sorted@),
            spec_exec_unique_keys_prefix(entries@, entries@.len() as int),
            forall|k: int|
                0 <= k < entries@.len() ==> (#[trigger] entries@[k]).key@.len() <= MAX_KEY_BYTES
                    && spec_valid_utf8(entries@[k].key@)
                    && spec_exec_json_wf(entries@[k].value, rem),
            tok as nat == start_tokens as nat
                + spec_object_entries_tokens(spec_json_entries_view(entries@, rem), 0, rem),
            match spec_parse_object_entries(input@, pos as int, depth as nat, tok as nat) {
                Some((rest, end, t_end)) =>
                    spec_parse_object_entries(
                        input@, start as int, depth as nat, start_tokens as nat,
                    ) == Some((spec_json_entries_view(entries@, rem) + rest, end, t_end)),
                None => true,
            },
        decreases n - pos,
    {
        let pk = skip_ws(input, pos);
        if pk >= n || input[pk] != b'"' {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        let (key, p1) = match parse_string_body(input, pk + 1, Some(MAX_KEY_BYTES)) {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
        let count = entries.len();
        if count >= MAX_OBJECT_KEYS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        let ins_pos = match sorted_find_insert_pos(
            entries.as_slice(),
            count,
            sorted.as_slice(),
            key.as_slice(),
        ) {
            Some(ip) => ip,
            None => return Err(make_reject_path(RejectReason::DuplicateJsonKey, key.as_slice())),
        };
        let pc = skip_ws(input, p1);
        if pc >= n || input[pc] != b':' {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        if tok >= MAX_JSON_TOKENS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        if pc + 1 >= n {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        let (val, p2, t2) = match parse_value(input, pc + 1, depth, tok + 1) {
            Ok(r) => r,
            Err(e) => return Err(e),
        };
        let p3 = skip_ws(input, p2);
        if p3 >= n {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        let sep = input[p3];
        if sep != b'}' && sep != b',' {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        if t2 >= MAX_JSON_TOKENS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        let ghost prev_entries = entries@;
        let ghost prev_sorted = sorted@;
        let ghost prev_sv = spec_json_entries_view(entries@, rem);
        let ghost kv = (key@, spec_json_view_fuel(val, rem));
        entries.push(JsonEntry { key, value: val });
        insert_idx_at(&mut sorted, &mut scratch, ins_pos, count);
        let t_next = t2 + 1;
        proof {
            assert(spec_sorted_key_index(entries@, count as int, prev_sorted));
            lemma_sorted_index_after_insert(
                entries@, count as int, prev_sorted, sorted@, ins_pos as int,
            );
            assert forall|a: int, b: int| 0 <= a < b < entries@.len() implies
                (#[trigger] entries@[a]).key@ != (#[trigger] entries@[b]).key@
            by {
                if b < count {
                    assert(prev_entries[a].key@ != prev_entries[b].key@);
                } else {
                    assert(prev_entries[a].key@ != kv.0);
                }
            };
            assert(spec_json_entries_view(entries@, rem) =~= prev_sv.push(kv));
            lemma_object_tokens_push(prev_sv, 0, kv, rem);
        }
        if sep == b'}' {
            assert(prev_sv + seq![kv] =~= spec_json_entries_view(entries@, rem));
            return Ok((entries, p3 + 1, t_next));
        }
        if p3 + 1 >= n {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        proof {
            if let Some((rest, _e, _t)) =
                spec_parse_object_entries(input@, (p3 + 1) as int, depth as nat, t_next as nat)
            {
                assert(prev_sv + (seq![kv] + rest) =~= spec_json_entries_view(entries@, rem) + rest);
            }
        }
        pos = p3 + 1;
        tok = t_next;
    }
    Err(make_reject(RejectReason::MalformedJson))
}

/// Parses strict, bounded RFC 8259 JSON with unique post-unescape object keys.
pub fn parse_json(input: &[u8]) -> (res: Result<JsonValue, Reject>)
    ensures
        match res {
            Ok(v) => spec_exec_json_wf(v, MAX_JSON_DEPTH as nat)
                && spec_json_wf(spec_json_view(v), MAX_JSON_DEPTH as nat)
                && spec_json_tokens(spec_json_view(v), MAX_JSON_DEPTH as nat) <= MAX_JSON_TOKENS
                && spec_parse(input@) == Some(spec_json_view(v)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let (v, end, _tokens) = match parse_value(input, 0, 0, 0) {
        Ok(r) => r,
        Err(e) => return Err(e),
    };
    if skip_ws(input, end) != input.len() {
        return Err(make_reject(RejectReason::MalformedJson));
    }
    proof { lemma_exec_wf_implies_spec_wf(v, MAX_JSON_DEPTH as nat); }
    Ok(v)
}

// ---- Canonical compact JSON emitter (validates inputs, zero preconditions) ----

fn hex_digit(n: u8) -> (res: u8)
    requires
        n < 16,
    ensures
        res == spec_hex_digit(n),
{
    if n < 10 { b'0' + n } else { b'a' + (n - 10) }
}

fn push_byte_capped(out: &mut Vec<u8>, b: u8, max_bytes: usize) -> (res: Result<(), Reject>)
    requires
        old(out)@.len() <= max_bytes,
    ensures
        match res {
            Ok(()) => final(out)@.len() <= max_bytes && final(out)@ == old(out)@ + seq![b],
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    if out.len() >= max_bytes {
        return Err(make_reject(RejectReason::OutputTooLarge));
    }
    out.push(b);
    assert(out@ =~= old(out)@ + seq![b]);
    Ok(())
}

fn push_escaped_ascii(out: &mut Vec<u8>, b: u8, max_bytes: usize) -> (res: Result<(), Reject>)
    requires
        b <= 0x7f,
        old(out)@.len() <= max_bytes,
    ensures
        match res {
            Ok(()) => final(out)@.len() <= max_bytes && final(out)@ == old(out)@ + spec_escape_byte(b),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let rem = max_bytes - out.len();
    let two: Option<u8> = if b == b'"' {
        Some(b'"')
    } else if b == b'\\' {
        Some(b'\\')
    } else if b == 0x08 {
        Some(b'b')
    } else if b == 0x0c {
        Some(b'f')
    } else if b == 0x0a {
        Some(b'n')
    } else if b == 0x0d {
        Some(b'r')
    } else if b == 0x09 {
        Some(b't')
    } else {
        None
    };
    if let Some(esc) = two {
        if rem < 2 {
            return Err(make_reject(RejectReason::OutputTooLarge));
        }
        out.push(b'\\');
        out.push(esc);
    } else if b < 0x20 {
        if rem < 6 {
            return Err(make_reject(RejectReason::OutputTooLarge));
        }
        out.push(b'\\');
        out.push(b'u');
        out.push(b'0');
        out.push(b'0');
        out.push(hex_digit(b / 16));
        out.push(hex_digit(b % 16));
    } else {
        if rem < 1 {
            return Err(make_reject(RejectReason::OutputTooLarge));
        }
        out.push(b);
    }
    assert(out@ =~= old(out)@ + spec_escape_byte(b));
    Ok(())
}

#[verifier::loop_isolation(false)]
fn emit_string_into(out: &mut Vec<u8>, s: &[u8], max_bytes: usize) -> (res: Result<(), Reject>)
    requires
        old(out)@.len() <= max_bytes,
    ensures
        match res {
            Ok(()) => final(out)@.len() <= max_bytes
                && spec_valid_utf8(s@)
                && final(out)@ == old(out)@ + spec_emit_string(s@),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    if let Err(r) = push_byte_capped(out, b'"', max_bytes) {
        return Err(r);
    }
    let ghost base = old(out)@ + seq![b'"'];
    let n = s.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == s@.len(),
            out@.len() <= max_bytes,
            spec_valid_utf8_from(s@, i as int) ==> spec_valid_utf8(s@),
            out@ + spec_escape_str_from(s@, i as int) == base + spec_escape_str_from(s@, 0),
        decreases n - i,
    {
        let cl = utf8_char_len(s, i);
        if cl == 0 {
            return Err(make_reject(RejectReason::MalformedJson));
        }
        let ghost prev = out@;
        if cl == 1 {
            if let Err(r) = push_escaped_ascii(out, s[i], max_bytes) {
                return Err(r);
            }
            assert(out@ + spec_escape_str_from(s@, i as int + 1)
                =~= prev + spec_escape_str_from(s@, i as int));
        } else {
            if max_bytes - out.len() < cl {
                return Err(make_reject(RejectReason::OutputTooLarge));
            }
            push_range(out, s, i, i + cl);
            proof {
                lemma_escape_multibyte_step(s@, i as int, cl as int);
                assert(out@ + spec_escape_str_from(s@, (i + cl) as int)
                    =~= prev + spec_escape_str_from(s@, i as int));
            }
        }
        i += cl;
    }
    assert(spec_valid_utf8_from(s@, n as int));
    assert(out@ + Seq::<u8>::empty() =~= out@);
    if let Err(r) = push_byte_capped(out, b'"', max_bytes) {
        return Err(r);
    }
    assert(out@ =~= old(out)@ + spec_emit_string(s@));
    Ok(())
}

#[verifier::loop_isolation(false)]
fn emit_array_items_into(
    elems: &[JsonValue],
    out: &mut Vec<u8>,
    max_bytes: usize,
    child: usize,
    start_tok: usize,
) -> (res: Result<usize, Reject>)
    requires
        elems@.len() > 0,
        old(out)@.len() <= max_bytes,
        start_tok <= MAX_JSON_TOKENS,
    ensures
        match res {
            Ok(t_end) => final(out)@.len() <= max_bytes
                && start_tok <= t_end <= MAX_JSON_TOKENS
                && (forall|k: int|
                    0 <= k < elems@.len() ==> spec_exec_json_wf(#[trigger] elems@[k], child as nat))
                && t_end as nat == start_tok as nat
                    + spec_array_items_tokens(spec_json_seq_view(elems@, child as nat), 0, child as nat)
                && final(out)@ == old(out)@
                    + spec_emit_array_items(spec_json_seq_view(elems@, child as nat), 0, child as nat),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
    decreases child, 1nat,
{
    let n = elems.len();
    let mut tok = start_tok;
    let ghost sv = spec_json_seq_view(elems@, child as nat);
    let ghost base = old(out)@;
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == elems@.len(),
            out@.len() <= max_bytes,
            start_tok <= tok <= MAX_JSON_TOKENS,
            forall|k: int|
                0 <= k < i ==> spec_exec_json_wf(#[trigger] elems@[k], child as nat),
            tok as nat + spec_array_items_tokens(sv, i as int, child as nat)
                == start_tok as nat + spec_array_items_tokens(sv, 0, child as nat),
            out@ + spec_emit_array_items(sv, i as int, child as nat)
                == base + spec_emit_array_items(sv, 0, child as nat),
        decreases n - i,
    {
        let ghost prev = out@;
        let t1 = match emit_value_into(&elems[i], out, max_bytes, child, tok) {
            Ok(t) => t,
            Err(r) => return Err(r),
        };
        if t1 >= MAX_JSON_TOKENS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        let sep = if i + 1 < n { b',' } else { b']' };
        if let Err(r) = push_byte_capped(out, sep, max_bytes) {
            return Err(r);
        }
        proof {
            let eh = spec_emit_json(sv[i as int], child as nat);
            let tail = spec_emit_array_items(sv, i as int + 1, child as nat);
            let sp = seq![sep];
            if i + 1 < n {
                lemma_seq_add_assoc(prev + eh, sp, tail);
                lemma_seq_add_assoc(prev, eh, sp + tail);
            } else {
                assert(tail == Seq::<u8>::empty());
                assert(out@ + tail =~= out@);
                lemma_seq_add_assoc(prev, eh, sp);
            }
        }
        tok = t1 + 1;
        i += 1;
    }
    assert(out@ + Seq::<u8>::empty() =~= out@);
    Ok(tok)
}

#[verifier::spinoff_prover]
#[verifier::loop_isolation(false)]
fn emit_object_entries_into(
    entries: &[JsonEntry],
    out: &mut Vec<u8>,
    max_bytes: usize,
    child: usize,
    start_tok: usize,
) -> (res: Result<usize, Reject>)
    requires
        0 < entries@.len() <= MAX_OBJECT_KEYS,
        old(out)@.len() <= max_bytes,
        start_tok <= MAX_JSON_TOKENS,
    ensures
        match res {
            Ok(t_end) => final(out)@.len() <= max_bytes
                && start_tok <= t_end <= MAX_JSON_TOKENS
                && spec_exec_unique_keys_prefix(entries@, entries@.len() as int)
                && (forall|k: int|
                    0 <= k < entries@.len() ==> (#[trigger] entries@[k]).key@.len() <= MAX_KEY_BYTES
                        && spec_valid_utf8(entries@[k].key@)
                        && spec_exec_json_wf(entries@[k].value, child as nat))
                && t_end as nat == start_tok as nat
                    + spec_object_entries_tokens(
                        spec_json_entries_view(entries@, child as nat),
                        0,
                        child as nat,
                    )
                && final(out)@ == old(out)@
                    + spec_emit_object_entries(
                        spec_json_entries_view(entries@, child as nat),
                        0,
                        child as nat,
                    ),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
    decreases child, 1nat,
{
    hide(spec_sorted_key_index);
    hide(spec_exec_unique_keys_prefix);
    hide(spec_lex_lt);
    hide(spec_emit_string);
    hide(spec_valid_utf8);
    let n = entries.len();
    let mut tok = start_tok;
    let ghost sv = spec_json_entries_view(entries@, child as nat);
    let ghost base = old(out)@;
    let mut sorted: Vec<usize> = Vec::new();
    let mut scratch: Vec<usize> = Vec::new();
    proof {
        assert(spec_sorted_key_index(entries@, 0, sorted@)) by {
            reveal(spec_sorted_key_index);
        };
        assert(spec_exec_unique_keys_prefix(entries@, 0)) by {
            reveal(spec_exec_unique_keys_prefix);
        };
    }
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == entries@.len(),
            out@.len() <= max_bytes,
            start_tok <= tok <= MAX_JSON_TOKENS,
            scratch@.len() == 0,
            sorted@.len() == i,
            spec_sorted_key_index(entries@, i as int, sorted@),
            spec_exec_unique_keys_prefix(entries@, i as int),
            forall|k: int|
                0 <= k < i ==> (#[trigger] entries@[k]).key@.len() <= MAX_KEY_BYTES
                    && spec_valid_utf8(entries@[k].key@)
                    && spec_exec_json_wf(entries@[k].value, child as nat),
            tok as nat + spec_object_entries_tokens(sv, i as int, child as nat)
                == start_tok as nat + spec_object_entries_tokens(sv, 0, child as nat),
            out@ + spec_emit_object_entries(sv, i as int, child as nat)
                == base + spec_emit_object_entries(sv, 0, child as nat),
        decreases n - i,
    {
        let key = entries[i].key.as_slice();
        if key.len() > MAX_KEY_BYTES {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        let ins_pos = match sorted_find_insert_pos(entries, i, sorted.as_slice(), key) {
            Some(ip) => ip,
            None => return Err(make_reject_path(RejectReason::DuplicateJsonKey, key)),
        };
        let ghost prev_sorted = sorted@;
        insert_idx_at(&mut sorted, &mut scratch, ins_pos, i);
        proof {
            lemma_sorted_index_after_insert(
                entries@, i as int, prev_sorted, sorted@, ins_pos as int,
            );
            assert(spec_exec_unique_keys_prefix(entries@, i as int + 1)) by {
                reveal(spec_exec_unique_keys_prefix);
            };
        }
        let ghost prev = out@;
        if let Err(r) = emit_string_into(out, key, max_bytes) {
            return Err(r);
        }
        if tok >= MAX_JSON_TOKENS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        if let Err(r) = push_byte_capped(out, b':', max_bytes) {
            return Err(r);
        }
        let t2 = match emit_value_into(&entries[i].value, out, max_bytes, child, tok + 1) {
            Ok(t) => t,
            Err(r) => return Err(r),
        };
        if t2 >= MAX_JSON_TOKENS {
            return Err(make_reject(RejectReason::JsonLimitExceeded));
        }
        let sep = if i + 1 < n { b',' } else { b'}' };
        if let Err(r) = push_byte_capped(out, sep, max_bytes) {
            return Err(r);
        }
        proof {
            let ek = spec_emit_string(sv[i as int].0);
            let ev = spec_emit_json(sv[i as int].1, child as nat);
            let tail = spec_emit_object_entries(sv, i as int + 1, child as nat);
            let sp = seq![sep];
            lemma_seq_add_assoc(prev, ek, seq![b':']);
            lemma_seq_add_assoc(prev, ek + seq![b':'], ev);
            if i + 1 < n {
                lemma_seq_add_assoc(prev + (ek + seq![b':'] + ev), sp, tail);
                lemma_seq_add_assoc(prev, ek + seq![b':'] + ev, sp + tail);
            } else {
                assert(tail == Seq::<u8>::empty());
                assert(out@ + tail =~= out@);
                lemma_seq_add_assoc(prev, ek + seq![b':'] + ev, sp);
            }
        }
        tok = t2 + 1;
        i += 1;
    }
    assert(out@ + Seq::<u8>::empty() =~= out@);
    Ok(tok)
}

#[verifier::spinoff_prover]
fn emit_value_into(
    val: &JsonValue,
    out: &mut Vec<u8>,
    max_bytes: usize,
    rem_depth: usize,
    tokens: usize,
) -> (res: Result<usize, Reject>)
    requires
        old(out)@.len() <= max_bytes,
        tokens <= MAX_JSON_TOKENS,
    ensures
        match res {
            Ok(t_end) => final(out)@.len() <= max_bytes
                && tokens <= t_end <= MAX_JSON_TOKENS
                && spec_exec_json_wf(*val, rem_depth as nat)
                && t_end as nat == tokens as nat
                    + spec_json_tokens(
                        spec_json_view_fuel(*val, rem_depth as nat),
                        rem_depth as nat,
                    )
                && final(out)@ == old(out)@
                    + spec_emit_json(
                        spec_json_view_fuel(*val, rem_depth as nat),
                        rem_depth as nat,
                    ),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
    decreases rem_depth, 0nat,
{
    match val {
        JsonValue::Null => {
            if max_bytes - out.len() < 4 {
                return Err(make_reject(RejectReason::OutputTooLarge));
            }
            out.push(b'n');
            out.push(b'u');
            out.push(b'l');
            out.push(b'l');
            assert(out@ =~= old(out)@ + seq![b'n', b'u', b'l', b'l']);
            Ok(tokens)
        }
        JsonValue::Bool(b) => {
            if *b {
                if max_bytes - out.len() < 4 {
                    return Err(make_reject(RejectReason::OutputTooLarge));
                }
                out.push(b't');
                out.push(b'r');
                out.push(b'u');
                out.push(b'e');
                assert(out@ =~= old(out)@ + seq![b't', b'r', b'u', b'e']);
            } else {
                if max_bytes - out.len() < 5 {
                    return Err(make_reject(RejectReason::OutputTooLarge));
                }
                out.push(b'f');
                out.push(b'a');
                out.push(b'l');
                out.push(b's');
                out.push(b'e');
                assert(out@ =~= old(out)@ + seq![b'f', b'a', b'l', b's', b'e']);
            }
            Ok(tokens)
        }
        JsonValue::Number(lex) => {
            let l = lex.len();
            if l == 0 {
                return Err(make_reject(RejectReason::MalformedJson));
            }
            match parse_number_end(lex.as_slice(), 0) {
                Some(end) => {
                    if end != l {
                        return Err(make_reject(RejectReason::MalformedJson));
                    }
                }
                None => return Err(make_reject(RejectReason::MalformedJson)),
            }
            if max_bytes - out.len() < l {
                return Err(make_reject(RejectReason::OutputTooLarge));
            }
            push_slice(out, lex.as_slice());
            Ok(tokens)
        }
        JsonValue::Str(s) => {
            match emit_string_into(out, s.as_slice(), max_bytes) {
                Ok(()) => Ok(tokens),
                Err(r) => Err(r),
            }
        }
        JsonValue::Array(elems) => {
            if rem_depth == 0 || tokens >= MAX_JSON_TOKENS {
                return Err(make_reject(RejectReason::JsonLimitExceeded));
            }
            if let Err(r) = push_byte_capped(out, b'[', max_bytes) {
                return Err(r);
            }
            let child = rem_depth - 1;
            let n = elems.len();
            let tok = tokens + 1;
            if n == 0 {
                if tok >= MAX_JSON_TOKENS {
                    return Err(make_reject(RejectReason::JsonLimitExceeded));
                }
                if let Err(r) = push_byte_capped(out, b']', max_bytes) {
                    return Err(r);
                }
                assert(out@ =~= old(out)@ + seq![b'[', b']']);
                return Ok(tok + 1);
            }
            let t_end = match emit_array_items_into(elems.as_slice(), out, max_bytes, child, tok) {
                Ok(t) => t,
                Err(r) => return Err(r),
            };
            proof {
                let sv = spec_json_seq_view(elems@, child as nat);
                lemma_seq_add_assoc(
                    old(out)@,
                    seq![b'['],
                    spec_emit_array_items(sv, 0, child as nat),
                );
            }
            Ok(t_end)
        }
        JsonValue::Object(entries) => {
            if rem_depth == 0 || tokens >= MAX_JSON_TOKENS {
                return Err(make_reject(RejectReason::JsonLimitExceeded));
            }
            let n = entries.len();
            if n > MAX_OBJECT_KEYS {
                return Err(make_reject(RejectReason::JsonLimitExceeded));
            }
            if let Err(r) = push_byte_capped(out, b'{', max_bytes) {
                return Err(r);
            }
            let child = rem_depth - 1;
            let tok = tokens + 1;
            if n == 0 {
                if tok >= MAX_JSON_TOKENS {
                    return Err(make_reject(RejectReason::JsonLimitExceeded));
                }
                if let Err(r) = push_byte_capped(out, b'}', max_bytes) {
                    return Err(r);
                }
                assert(out@ =~= old(out)@ + seq![b'{', b'}']);
                return Ok(tok + 1);
            }
            let t_end =
                match emit_object_entries_into(entries.as_slice(), out, max_bytes, child, tok) {
                    Ok(t) => t,
                    Err(r) => return Err(r),
                };
            proof {
                let sv = spec_json_entries_view(entries@, child as nat);
                lemma_seq_add_assoc(
                    old(out)@,
                    seq![b'{'],
                    spec_emit_object_entries(sv, 0, child as nat),
                );
            }
            Ok(t_end)
        }
    }
}

/// Emits canonical compact UTF-8 JSON (escaping `"`, `\`, and `< 0x20`),
/// validating all RFC 8259 and resource-bound invariants without caller
/// preconditions, and ensuring `spec_parse(bytes) == Some(view(val))`.
pub fn emit_json(val: &JsonValue, max_bytes: usize) -> (res: Result<Vec<u8>, Reject>)
    ensures
        match res {
            Ok(bytes) => 1 <= bytes@.len()
                && bytes@.len() <= max_bytes
                && spec_valid_utf8(bytes@)
                && spec_no_raw_ctrl(bytes@)
                && spec_exec_json_wf(*val, MAX_JSON_DEPTH as nat)
                && spec_json_wf(spec_json_view(*val), MAX_JSON_DEPTH as nat)
                && spec_json_tokens(spec_json_view(*val), MAX_JSON_DEPTH as nat) <= MAX_JSON_TOKENS
                && bytes@ == spec_emit_json(spec_json_view(*val), MAX_JSON_DEPTH as nat)
                && spec_parse(bytes@) == Some(spec_json_view(*val)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let mut out: Vec<u8> = Vec::new();
    if let Err(r) = emit_value_into(val, &mut out, max_bytes, MAX_JSON_DEPTH, 0) {
        return Err(r);
    }
    let ghost sv = spec_json_view(*val);
    assert(out@ =~= spec_emit_json(sv, MAX_JSON_DEPTH as nat));
    proof {
        lemma_exec_wf_implies_spec_wf(*val, MAX_JSON_DEPTH as nat);
        lemma_emit_roundtrip(sv);
    }
    Ok(out)
}

} // verus!
