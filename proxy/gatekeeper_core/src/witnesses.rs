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

//! Positive and negative non-vacuity `proof fn` witnesses for `gatekeeper_core` specs.
//!
//! All items in this module are pure ghost proofs and are erased during
//! `cargo build`. Wildcard imports with `#[allow(unused_imports)]` keep plain
//! `cargo build` and `clippy` clean without `#[cfg(verus_keep_ghost)]`.

#[allow(unused_imports)]
use super::framing::*;
#[allow(unused_imports)]
use super::gemini::*;
#[allow(unused_imports)]
use super::json::*;
#[allow(unused_imports)]
use super::ledger::*;
#[allow(unused_imports)]
use super::response_sanitizer::*;
#[allow(unused_imports)]
use super::specs::*;
use vstd::prelude::*;

verus! {

// ---- Shared witness helpers ----

spec fn spec_crlf() -> Seq<u8> {
    seq![b'\r', b'\n']
}

spec fn spec_model_g1() -> Seq<u8> {
    seq![b'g', b'1']
}

spec fn spec_model_gemini_4_hydrogen() -> Seq<u8> {
    seq![
        b'g', b'e', b'm', b'i', b'n', b'i', b'-', b'4', b'-', b'h', b'y', b'd', b'r', b'o',
        b'g', b'e', b'n',
    ]
}

#[verifier::opaque]
spec fn spec_host_loopback_line() -> Seq<u8> {
    // "Host: 127.0.0.1\r\n" (17 bytes)
    seq![
        b'H', b'o', b's', b't', b':', b' ', b'1', b'2', b'7', b'.', b'0', b'.', b'0', b'.',
        b'1', b'\r', b'\n',
    ]
}

#[verifier::opaque]
spec fn spec_host_short_line() -> Seq<u8> {
    // "Host: h\r\n" (9 bytes)
    seq![b'H', b'o', b's', b't', b':', b' ', b'h', b'\r', b'\n']
}

#[verifier::opaque]
spec fn spec_cl_2_line() -> Seq<u8> {
    // "Content-Length: 2\r\n" (19 bytes)
    seq![
        b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't', b'h',
        b':', b' ', b'2', b'\r', b'\n',
    ]
}

#[verifier::opaque]
spec fn spec_cl_2_lower_line() -> Seq<u8> {
    // "content-length: 2\r\n" (19 bytes)
    seq![
        b'c', b'o', b'n', b't', b'e', b'n', b't', b'-', b'l', b'e', b'n', b'g', b't', b'h',
        b':', b' ', b'2', b'\r', b'\n',
    ]
}

#[verifier::opaque]
spec fn spec_te_chunked_line() -> Seq<u8> {
    // "Transfer-Encoding: chunked\r\n" (28 bytes)
    seq![
        b'T', b'r', b'a', b'n', b's', b'f', b'e', b'r', b'-', b'E', b'n', b'c', b'o', b'd',
        b'i', b'n', b'g', b':', b' ', b'c', b'h', b'u', b'n', b'k', b'e', b'd', b'\r', b'\n',
    ]
}

#[verifier::opaque]
spec fn spec_req_line_g1_generate() -> Seq<u8> {
    // "POST /v1beta/models/g1:generateContent HTTP/1.1\r\n" (49 bytes)
    METHOD_POST@
        + seq![b' ']
        + PREFIX_V1BETA@
        + spec_model_g1()
        + SUFFIX_GENERATE@
        + seq![b' ']
        + VERSION_HTTP11@
        + spec_crlf()
}

#[verifier::opaque]
spec fn spec_req_line_g1_count() -> Seq<u8> {
    // "POST /v1beta1/publishers/google/models/g1:countTokens HTTP/1.1\r\n" (64 bytes)
    METHOD_POST@
        + seq![b' ']
        + PREFIX_V1BETA1@
        + spec_model_g1()
        + SUFFIX_COUNT@
        + seq![b' ']
        + VERSION_HTTP11@
        + spec_crlf()
}

proof fn lemma_host_loopback_props()
    ensures
        ({
            let s = spec_host_loopback_line();
            s.len() == 17
                && s[4] == b':'
                && s[5] == b' '
                && s[15] == b'\r'
                && s[16] == b'\n'
                && (forall|i: int| 0 <= i < 4 ==> spec_is_tchar(s[i]))
                && (forall|i: int| 5 <= i < 15 ==> spec_is_field_byte(s[i]))
                && (forall|i: int| 6 <= i < 15 ==> !spec_is_ows(s[i]))
                && spec_eq_ignore_ascii_case(s.subrange(0, 4), HDR_HOST@)
                && !spec_is_forbidden_header_name(s.subrange(0, 4))
        }),
{
    reveal(spec_host_loopback_line);
}

proof fn lemma_host_short_props()
    ensures
        ({
            let s = spec_host_short_line();
            s.len() == 9
                && s[4] == b':'
                && s[7] == b'\r'
                && (forall|i: int| 0 <= i < 4 ==> s[i] != b':')
                && (forall|i: int| 4 <= i < 7 ==> s[i] != b'\r')
        }),
{
    reveal(spec_host_short_line);
}

proof fn lemma_cl_2_props()
    ensures
        ({
            let s = spec_cl_2_line();
            s.len() == 19
                && s[14] == b':'
                && s[15] == b' '
                && s[16] == b'2'
                && s[17] == b'\r'
                && s[18] == b'\n'
                && (forall|i: int| 0 <= i < 14 ==> spec_is_tchar(s[i]) && s[i] != b':')
                && (forall|i: int| 14 <= i < 17 ==> s[i] != b'\r')
                && (forall|i: int| 15 <= i < 17 ==> spec_is_field_byte(s[i]))
                && spec_eq_ignore_ascii_case(s.subrange(0, 14), HDR_CONTENT_LENGTH@)
                && !spec_is_forbidden_header_name(s.subrange(0, 14))
        }),
{
    reveal(spec_cl_2_line);
}

proof fn lemma_cl_2_lower_props()
    ensures
        ({
            let s = spec_cl_2_lower_line();
            s.len() == 19
                && s[14] == b':'
                && s[17] == b'\r'
                && (forall|i: int| 0 <= i < 14 ==> s[i] != b':')
                && (forall|i: int| 14 <= i < 17 ==> s[i] != b'\r')
                && spec_eq_ignore_ascii_case(s.subrange(0, 14), HDR_CONTENT_LENGTH@)
        }),
{
    reveal(spec_cl_2_lower_line);
}

proof fn lemma_te_chunked_props()
    ensures
        ({
            let s = spec_te_chunked_line();
            s.len() == 28
                && s[17] == b':'
                && s[26] == b'\r'
                && (forall|i: int| 0 <= i < 17 ==> s[i] != b':')
                && (forall|i: int| 17 <= i < 26 ==> s[i] != b'\r')
                && spec_eq_ignore_ascii_case(s.subrange(0, 17), HDR_TRANSFER_ENCODING@)
        }),
{
    reveal(spec_te_chunked_line);
}

proof fn lemma_req_line_g1_generate_props()
    ensures
        ({
            let s = spec_req_line_g1_generate();
            s.len() == 49
                && s[4] == b' '
                && s[38] == b' '
                && s[47] == b'\r'
                && s[48] == b'\n'
                && (forall|i: int| 0 <= i < 47 && i != 4 && i != 38 ==> spec_is_vchar(s[i]))
                && s.subrange(0, 4) == METHOD_POST@
                && s.subrange(39, 47) == VERSION_HTTP11@
                && s.subrange(5, 38) == PREFIX_V1BETA@ + spec_model_g1() + SUFFIX_GENERATE@
        }),
{
    reveal(spec_req_line_g1_generate);
    let s = spec_req_line_g1_generate();
    assert(s.subrange(0, 4) =~= METHOD_POST@);
    assert(s.subrange(39, 47) =~= VERSION_HTTP11@);
    assert(s.subrange(5, 38) =~= PREFIX_V1BETA@ + spec_model_g1() + SUFFIX_GENERATE@);
}

proof fn lemma_req_line_g1_count_props()
    ensures
        ({
            let s = spec_req_line_g1_count();
            s.len() == 64
                && s[4] == b' '
                && s[53] == b' '
                && s[62] == b'\r'
                && s[63] == b'\n'
                && (forall|i: int| 0 <= i < 62 && i != 4 && i != 53 ==> spec_is_vchar(s[i]))
                && s.subrange(0, 4) == METHOD_POST@
                && s.subrange(54, 62) == VERSION_HTTP11@
                && s.subrange(5, 53) == PREFIX_V1BETA1@ + spec_model_g1() + SUFFIX_COUNT@
        }),
{
    reveal(spec_req_line_g1_count);
    let s = spec_req_line_g1_count();
    assert(s.subrange(0, 4) =~= METHOD_POST@);
    assert(s.subrange(54, 62) =~= VERSION_HTTP11@);
    assert(s.subrange(5, 53) =~= PREFIX_V1BETA1@ + spec_model_g1() + SUFFIX_COUNT@);
}

spec fn spec_sample_ledger_cfg() -> LedgerConfig {
    LedgerConfig {
        guest_token_limit: 100_000,
        guest_call_limit: 10,
        guest_attempt_limit: 20,
        cache_discount_ppm: 100_000,
        deadline_ms: 60_000,
        tripwire_max_rejects: TRIPWIRE_MAX_REJECTS,
        non_strike_cap: 1_000,
    }
}

proof fn lemma_line_unique(
    head: Seq<u8>,
    start: int,
    colon: int,
    end: int,
    exp_colon: int,
    exp_end: int,
)
    requires
        spec_header_line_valid(head, start, colon, end),
        start < exp_colon < exp_end,
        exp_end < head.len(),
        head[exp_colon] == b':',
        forall|i: int| start <= i < exp_colon ==> head[i] != b':',
        head[exp_end] == b'\r',
        forall|i: int| exp_colon <= i < exp_end ==> head[i] != b'\r',
    ensures
        colon == exp_colon,
        end == exp_end,
{
    if colon > exp_colon {
        assert(spec_is_tchar(head[exp_colon]));
        assert(false);
    }
    assert(colon == exp_colon);
    if end > exp_end {
        assert(spec_is_field_byte(head[exp_end]));
        assert(false);
    }
}

proof fn lemma_req_end_unique(
    head: Seq<u8>,
    sp1: int,
    sp2: int,
    req_end: int,
    exp_end: int,
)
    requires
        spec_request_line_valid(head, sp1, sp2, req_end),
        0 <= exp_end < head.len(),
        head[exp_end] == b'\r',
        forall|i: int| 0 <= i < exp_end ==> head[i] != b'\r',
    ensures
        req_end == exp_end,
{
    if req_end > exp_end {
        assert(exp_end != sp1 && exp_end != sp2);
        assert(spec_is_vchar(head[exp_end]));
        assert(false);
    }
}

// ---- Positive witnesses (satisfiability) ----

pub proof fn witness_valid_gate_config_and_model() {
    let m = spec_model_gemini_4_hydrogen();
    assert(spec_is_valid_model(m));
    let entries = seq![
        (0u16, Protocol::Gemini, m, RouteOp::StreamGenerateContent, 4nat),
        (1u16, Protocol::Gemini, m, RouteOp::GenerateContent, 4nat),
    ];
    assert(spec_gate_config_entries_wf(entries, None));
    assert(spec_gate_config_entries_wf(entries, Some(200_000u64)));
}

pub proof fn witness_valid_forward_request_head() {
    lemma_req_line_g1_generate_props();
    lemma_host_loopback_props();
    lemma_cl_2_props();
    let m = spec_model_g1();
    let entries = seq![(0u16, Protocol::Gemini, m, RouteOp::GenerateContent, 0nat)];
    let req_line = spec_req_line_g1_generate();
    let head = req_line + spec_host_loopback_line() + spec_cl_2_line() + spec_crlf();
    let parsed = ParsedHead::Forward {
        route_id: 0,
        protocol: Protocol::Gemini,
        op: RouteOp::GenerateContent,
        content_length: 2,
    };
    let lines = seq![(49int, 53int, 64int), (66int, 80int, 83int)];
    let target = head.subrange(5, 38);
    assert(head.len() == 87);
    assert(head.subrange(0, 4) =~= req_line.subrange(0, 4));
    assert(head.subrange(39, 47) =~= req_line.subrange(39, 47));
    assert(target =~= req_line.subrange(5, 38));
    assert(spec_valid_gemini_target(target, m, Some(RouteOp::GenerateContent)));
    lemma_valid_target_no_traversal(target, m, Some(RouteOp::GenerateContent));
    assert(entries[0].0 == 0u16 && entries[0].2 == m);
    assert(head.subrange(49, 53) =~= spec_host_loopback_line().subrange(0, 4));
    assert(head.subrange(66, 80) =~= spec_cl_2_line().subrange(0, 14));
    assert(spec_header_line_valid(head, 49, 53, 64));
    assert(spec_header_line_valid(head, 66, 80, 83));
    assert(spec_trimmed_span(head, lines[0].1 + 1, lines[0].2, 55, 64));
    assert(spec_valid_host_line(head, lines[0]));
    assert(spec_trimmed_span(head, lines[1].1 + 1, lines[1].2, 82, 83));
    let cl_bytes = head.subrange(82, 83);
    assert(cl_bytes.len() == 1 && cl_bytes[0] == b'2');
    assert(cl_bytes.subrange(0, 0).len() == 0);
    assert(spec_decimal_value(cl_bytes.subrange(0, 0)) == 0);
    assert(spec_decimal_value(cl_bytes) == 2);
    assert(spec_valid_cl_line(head, lines[1], 2));
    assert(spec_valid_parsed_head_witness(entries, head, parsed, 4, 38, 47, m, lines));
    assert(spec_valid_parsed_head_for_entries(entries, head, parsed));
}

pub proof fn witness_valid_count_tokens_head() {
    lemma_req_line_g1_count_props();
    lemma_host_loopback_props();
    lemma_cl_2_props();
    let m = spec_model_g1();
    let entries = seq![(0u16, Protocol::Gemini, m, RouteOp::StreamGenerateContent, 0nat)];
    let req_line = spec_req_line_g1_count();
    let head = req_line + spec_host_loopback_line() + spec_cl_2_line() + spec_crlf();
    let parsed = ParsedHead::CountTokens {
        protocol: Protocol::Gemini,
        content_length: 2,
    };
    let lines = seq![(64int, 68int, 79int), (81int, 95int, 98int)];
    let target = head.subrange(5, 53);
    assert(head.len() == 102);
    assert(head.subrange(0, 4) =~= req_line.subrange(0, 4));
    assert(head.subrange(54, 62) =~= req_line.subrange(54, 62));
    assert(target =~= req_line.subrange(5, 53));
    assert(spec_valid_gemini_target(target, m, None));
    lemma_valid_target_no_traversal(target, m, None);
    assert(entries[0].1 == Protocol::Gemini && entries[0].2 == m);
    assert(head.subrange(64, 68) =~= spec_host_loopback_line().subrange(0, 4));
    assert(head.subrange(81, 95) =~= spec_cl_2_line().subrange(0, 14));
    assert(spec_header_line_valid(head, 64, 68, 79));
    assert(spec_header_line_valid(head, 81, 95, 98));
    assert(spec_trimmed_span(head, lines[0].1 + 1, lines[0].2, 70, 79));
    assert(spec_valid_host_line(head, lines[0]));
    assert(spec_trimmed_span(head, lines[1].1 + 1, lines[1].2, 97, 98));
    let cl_bytes = head.subrange(97, 98);
    assert(cl_bytes.len() == 1 && cl_bytes[0] == b'2');
    assert(spec_decimal_value(cl_bytes.subrange(0, 0)) == 0);
    assert(spec_decimal_value(cl_bytes) == 2);
    assert(spec_valid_cl_line(head, lines[1], 2));
    assert(spec_valid_parsed_head_witness(entries, head, parsed, 4, 53, 62, m, lines));
    assert(spec_valid_parsed_head_for_entries(entries, head, parsed));
}

pub proof fn witness_valid_ledger_reservations() {
    let cfg = spec_sample_ledger_cfg();
    assert(spec_ledger_config_wf(cfg));
    // Full reservation with req_out clamped to MAX_OUTPUT_TOKENS (65_536).
    let full = spec_reserve_decision(
        cfg, TripwireState::Armed, false, None, false,
        0, 0, 0, 0, 0, 1, 1_000, 999_999, 100,
    );
    assert(full == Ok(Reservation { req_id: 1, eff_out: 65_536, est: 66_536 }));
    // Busy (429) when remaining < est_input + req_out and another call holds reserved > 0.
    let busy = spec_reserve_decision(
        cfg, TripwireState::Armed, false, None, false,
        50_000, 40_000, 1, 1, 2, 2, 1_000, 65_536, 100,
    );
    assert(busy == Err(AdmitDeny::Busy));
    // Partial-budget clamp when reserved == 0 and rem >= est_input + MIN_OUTPUT_TOKENS.
    let partial = spec_reserve_decision(
        cfg, TripwireState::Armed, false, None, false,
        98_000, 0, 1, 0, 1, 3, 1_000, 65_536, 100,
    );
    assert(partial == Ok(Reservation { req_id: 3, eff_out: 1_000, est: 2_000 }));
}

pub proof fn witness_valid_settlement_and_key_path() {
    // 18_000 total, 10_000 cached at 10% (100_000 ppm) => 8_000 + 1_000 = 9_000.
    assert(spec_complete_charge(15_000, 3_000, 10_000, 18_000, 100_000) == 9_000);
    // ceil_div rounds 1 * 100_000 / 1_000_000 up to 1.
    assert(spec_ceil_div_ppm(1, 100_000) == 1);
    assert(spec_ceil_div_ppm(0, 100_000) == 0);
    // cached is clamped to min(prompt, count): prompt=100, cached_content=500, ppm=0 => 50.
    assert(spec_complete_charge(100, 50, 500, 150, 0) == 50);
    // Incomplete debits max(min(observed_total, 4e9), est) at weight 1.0.
    assert(spec_incomplete_charge(500, 4_096) == 4_096);
    assert(spec_incomplete_charge(8_000, 4_096) == 8_000);
    assert(spec_incomplete_charge(u64::MAX, 4_096) == 4_000_000_000);
    // Key path sanitization.
    let empty: Seq<u8> = Seq::empty();
    let ok_path = seq![b't', b'o', b'o', b'l', b's', b'[', b'0', b']', b'.', b'x'];
    let bad_path = seq![b'a', b'/', b'b'];
    assert(spec_sanitize_key_path(empty) == empty);
    assert(spec_sanitize_key_path(ok_path) == ok_path);
    assert(!spec_is_key_path_char(bad_path[1]));
    assert(spec_sanitize_key_path(bad_path) == INVALID_KEY_PATH_BYTES@);
}

// ---- Negative witnesses (non-triviality / rejection) ----

pub proof fn witness_reject_invalid_models() {
    assert(!spec_is_valid_model(EXCLUDED_MODEL_BYTES@));
    let dot_dot = seq![b'a', b'.', b'.', b'b'];
    assert(dot_dot[1] == b'.' && dot_dot[2] == b'.');
    assert(!spec_is_valid_model(dot_dot));
    let empty: Seq<u8> = Seq::empty();
    assert(!spec_is_valid_model(empty));
}

pub proof fn witness_reject_te_plus_cl_head(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    parsed: ParsedHead,
) {
    lemma_req_line_g1_generate_props();
    lemma_host_short_props();
    lemma_cl_2_props();
    lemma_te_chunked_props();
    let head = spec_req_line_g1_generate()
        + spec_host_short_line()
        + spec_cl_2_line()
        + spec_te_chunked_line()
        + spec_crlf();
    assert(head.len() == 107);
    assert(head.subrange(77, 94) =~= spec_te_chunked_line().subrange(0, 17));
    assert forall|sp1: int, sp2: int, req_end: int, model: Seq<u8>, lines: Seq<(int, int, int)>|
        !(#[trigger] spec_valid_parsed_head_witness(
            entries, head, parsed, sp1, sp2, req_end, model, lines,
        )) by {
        if spec_valid_parsed_head_witness(entries, head, parsed, sp1, sp2, req_end, model, lines) {
            lemma_req_end_unique(head, sp1, sp2, req_end, 47);
            assert(lines.len() >= 1);
            assert(spec_header_line_valid(head, lines[0].0, lines[0].1, lines[0].2));
            lemma_line_unique(head, 49, lines[0].1, lines[0].2, 53, 56);
            assert(lines.len() >= 2);
            assert(lines[1].0 == 58);
            assert(spec_header_line_valid(head, lines[1].0, lines[1].1, lines[1].2));
            lemma_line_unique(head, 58, lines[1].1, lines[1].2, 72, 75);
            assert(lines.len() >= 3);
            assert(lines[2].0 == 77);
            assert(spec_header_line_valid(head, lines[2].0, lines[2].1, lines[2].2));
            lemma_line_unique(head, 77, lines[2].1, lines[2].2, 94, 103);
            assert(spec_eq_ignore_ascii_case(head.subrange(77, 94), HDR_TRANSFER_ENCODING@));
            assert(false);
        }
    };
    assert(!spec_valid_parsed_head_for_entries(entries, head, parsed));
}

pub proof fn witness_reject_duplicate_cl_head(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    parsed: ParsedHead,
) {
    lemma_req_line_g1_generate_props();
    lemma_host_short_props();
    lemma_cl_2_props();
    lemma_cl_2_lower_props();
    let head = spec_req_line_g1_generate()
        + spec_host_short_line()
        + spec_cl_2_line()
        + spec_cl_2_lower_line()
        + spec_crlf();
    assert(head.len() == 98);
    assert(head.subrange(58, 72) =~= spec_cl_2_line().subrange(0, 14));
    assert(head.subrange(77, 91) =~= spec_cl_2_lower_line().subrange(0, 14));
    assert(spec_eq_ignore_ascii_case(head.subrange(58, 72), head.subrange(77, 91))) by {
        let a = head.subrange(58, 72);
        let b = head.subrange(77, 91);
        assert forall|i: int| 0 <= i < a.len() implies
            spec_ascii_lower(a[i]) == spec_ascii_lower(b[i]) by {
            assert(spec_ascii_lower(a[i]) == spec_ascii_lower(HDR_CONTENT_LENGTH@[i]));
            assert(spec_ascii_lower(b[i]) == spec_ascii_lower(HDR_CONTENT_LENGTH@[i]));
        };
    };
    assert forall|sp1: int, sp2: int, req_end: int, model: Seq<u8>, lines: Seq<(int, int, int)>|
        !(#[trigger] spec_valid_parsed_head_witness(
            entries, head, parsed, sp1, sp2, req_end, model, lines,
        )) by {
        if spec_valid_parsed_head_witness(entries, head, parsed, sp1, sp2, req_end, model, lines) {
            lemma_req_end_unique(head, sp1, sp2, req_end, 47);
            assert(lines.len() >= 1);
            assert(spec_header_line_valid(head, lines[0].0, lines[0].1, lines[0].2));
            lemma_line_unique(head, 49, lines[0].1, lines[0].2, 53, 56);
            assert(lines.len() >= 2);
            assert(lines[1].0 == 58);
            assert(spec_header_line_valid(head, lines[1].0, lines[1].1, lines[1].2));
            lemma_line_unique(head, 58, lines[1].1, lines[1].2, 72, 75);
            assert(lines.len() >= 3);
            assert(lines[2].0 == 77);
            assert(spec_header_line_valid(head, lines[2].0, lines[2].1, lines[2].2));
            lemma_line_unique(head, 77, lines[2].1, lines[2].2, 91, 94);
            assert(spec_eq_ignore_ascii_case(
                head.subrange(lines[1].0, lines[1].1),
                head.subrange(lines[2].0, lines[2].1),
            ));
            assert(false);
        }
    };
    assert(!spec_valid_parsed_head_for_entries(entries, head, parsed));
}

pub proof fn witness_reject_bad_method_and_traversal_targets(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    parsed: ParsedHead,
    model: Seq<u8>,
    op: Option<RouteOp>,
) {
    let get_head = seq![b'G', b'E', b'T', b' ', b'/', b' ']
        + VERSION_HTTP11@
        + spec_crlf()
        + spec_host_short_line()
        + spec_cl_2_line()
        + spec_crlf();
    assert forall|sp1: int, sp2: int, req_end: int, m: Seq<u8>, lines: Seq<(int, int, int)>|
        !(#[trigger] spec_valid_parsed_head_witness(
            entries, get_head, parsed, sp1, sp2, req_end, m, lines,
        )) by {
        if spec_valid_parsed_head_witness(entries, get_head, parsed, sp1, sp2, req_end, m, lines) {
            assert(get_head.subrange(0, sp1)[0] == b'G');
            assert(METHOD_POST@[0] == b'P');
            assert(false);
        }
    };
    assert(!spec_valid_parsed_head_for_entries(entries, get_head, parsed));

    let pct = PREFIX_V1BETA@ + seq![b'a', b'%', b'2', b'f', b'b'] + SUFFIX_GENERATE@;
    if spec_valid_gemini_target(pct, model, op) {
        lemma_valid_target_no_traversal(pct, model, op);
        assert(pct[16] == b'%');
        assert(false);
    }
    let key_q = PREFIX_V1BETA@ + spec_model_g1() + SUFFIX_GENERATE@
        + seq![b'?', b'k', b'e', b'y', b'=', b'x'];
    if spec_valid_gemini_target(key_q, model, op) {
        lemma_valid_target_no_traversal(key_q, model, op);
        assert(key_q[33] == b'?' && spec_ascii_lower(key_q[34]) == b'k');
        assert(false);
    }
    let dbl = seq![b'/', b'/'] + PREFIX_V1BETA@ + spec_model_g1() + SUFFIX_GENERATE@;
    if spec_valid_gemini_target(dbl, model, op) {
        lemma_valid_target_no_traversal(dbl, model, op);
        assert(dbl[0] == b'/' && dbl[1] == b'/');
        assert(false);
    }
    let proj = seq![
        b'/', b'p', b'r', b'o', b'j', b'e', b'c', b't', b's', b'/', b'p',
    ];
    if spec_valid_gemini_target(proj, model, op) {
        lemma_valid_target_no_traversal(proj, model, op);
        assert(proj[0] == b'/' && proj[9] == b'/');
        assert(false);
    }
}

pub proof fn witness_reject_over_cap_and_closed_ledger() {
    let cfg = spec_sample_ledger_cfg();
    // Over-cap (rem = 1_255 < 1_000 + MIN_OUTPUT_TOKENS(256), reserved == 0).
    let over = spec_reserve_decision(
        cfg, TripwireState::Armed, false, None, false,
        98_745, 0, 1, 0, 1, 1, 1_000, 65_536, 100,
    );
    assert(over == Err(AdmitDeny::Paused {
        trigger: PauseTrigger::TokenBudget,
        newly_latched: true,
    }));
    // Huge est_input > MAX_USAGE_FIELD_TOKENS rejected as Paused(TokenBudget).
    let huge = spec_reserve_decision(
        cfg, TripwireState::Armed, false, None, false,
        0, 0, 0, 0, 0, 2, (MAX_USAGE_FIELD_TOKENS + 1) as u64, 256, 100,
    );
    assert(huge == Err(AdmitDeny::Paused {
        trigger: PauseTrigger::TokenBudget,
        newly_latched: true,
    }));
    // Disarmed, Tripped, AuthFailed, and deadline-expired are all rejected.
    assert(spec_reserve_decision(
        cfg, TripwireState::Disarmed, false, None, false,
        0, 0, 0, 0, 0, 3, 10, 256, 100,
    ) == Err(AdmitDeny::Disarmed));
    assert(spec_reserve_decision(
        cfg, TripwireState::Tripped, false, None, false,
        0, 0, 0, 0, 0, 4, 10, 256, 100,
    ) == Err(AdmitDeny::Tripped));
    assert(spec_reserve_decision(
        cfg, TripwireState::Armed, true, None, false,
        0, 0, 0, 0, 0, 5, 10, 256, 100,
    ) == Err(AdmitDeny::AuthFailed));
    assert(spec_reserve_decision(
        cfg, TripwireState::Armed, false, None, false,
        0, 0, 0, 0, 0, 6, 10, 256, 60_000,
    ) == Err(AdmitDeny::Paused {
        trigger: PauseTrigger::WallClock,
        newly_latched: true,
    }));
}

pub proof fn witness_tripwire_monotonic_latch() {
    // Disarmed rejects and InputTokenCap never increment strikes.
    assert(spec_reject_tripwire_step(
        TripwireState::Disarmed, 0, 5, RejectReason::BadMethod,
    ) == (TripwireState::Disarmed, 0u32));
    assert(spec_reject_tripwire_step(
        TripwireState::Armed, 4, 5, RejectReason::InputTokenCap,
    ) == (TripwireState::Armed, 4u32));
    // 5th strike while Armed latches Tripped; re-arming and further rejects stay Tripped.
    let (s5, c5) = spec_reject_tripwire_step(
        TripwireState::Armed, 4, 5, RejectReason::ForbiddenTool,
    );
    assert(s5 == TripwireState::Tripped && c5 == 5u32);
    assert(spec_arm_step(s5) == (TripwireState::Tripped, ControlEvent::None));
    assert(spec_reject_tripwire_step(s5, c5, 5, RejectReason::BadPath)
        == (TripwireState::Tripped, 5u32));
}

// ---- PR 1b positive witnesses (JSON, Gemini AST/emitter, SSE & HWM usage) ----
//
// Note: these `proof fn` witnesses establish spec-level non-vacuity and
// boundary cases (not full multi-step `exec` lifecycles or completeness).
// `exec` `Ok` reachability is covered by the integration tests in
// `tests/core_tests.rs`, `tests/codec_tests.rs`, and `fuzz/tests/diff_json.rs`.

spec fn spec_minimal_gemini_ast() -> SpecGeminiRequest {
    SpecGeminiRequest {
        contents: seq![SpecContent {
            role: Some(SpecRole::User),
            parts: seq![SpecPart {
                data: SpecPartData::Text(seq![b'h', b'i']),
                thought: None,
                thought_signature: None,
            }],
        }],
        system_instruction: None,
        tools: None,
        tool_config: None,
        generation_config: SpecGenConfig {
            temperature: None,
            top_p: None,
            top_k: None,
            presence_penalty: None,
            frequency_penalty: None,
            candidate_count_one: false,
            max_output_tokens: 256,
            stop_sequences: None,
            seed: None,
            response_mime_type: None,
            response_modalities_text: false,
            response_schema: None,
            thinking_config: None,
        },
        safety_settings: Seq::empty(),
        service_tier: Some(ServiceTier::Flex),
    }
}

#[verifier::spinoff_prover]
pub proof fn witness_valid_gemini_request_roundtrip_and_allowed() {
    let ast = spec_minimal_gemini_ast();
    let v = spec_to_json(ast);
    let hi = seq![b'h', b'i'];
    let ss: Seq<SafetySetting> = Seq::empty();

    lemma_valid_utf8_ascii(hi);
    assert(spec_valid_utf8(K_TEXT@)) by { reveal(K_TEXT); lemma_valid_utf8_ascii(K_TEXT@); };
    assert(spec_valid_utf8(K_ROLE@)) by { reveal(K_ROLE); lemma_valid_utf8_ascii(K_ROLE@); };
    assert(spec_valid_utf8(V_USER@)) by { reveal(V_USER); lemma_valid_utf8_ascii(V_USER@); };
    assert(spec_valid_utf8(K_PARTS@)) by { reveal(K_PARTS); lemma_valid_utf8_ascii(K_PARTS@); };
    assert(spec_valid_utf8(K_CONTENTS@)) by {
        reveal(K_CONTENTS);
        lemma_valid_utf8_ascii(K_CONTENTS@);
    };
    assert(spec_valid_utf8(K_GENERATION_CONFIG@)) by {
        reveal(K_GENERATION_CONFIG);
        lemma_valid_utf8_ascii(K_GENERATION_CONFIG@);
    };
    assert(spec_valid_utf8(K_MAX_OUTPUT_TOKENS@)) by {
        reveal(K_MAX_OUTPUT_TOKENS);
        lemma_valid_utf8_ascii(K_MAX_OUTPUT_TOKENS@);
    };
    assert(spec_valid_utf8(K_SERVICE_TIER@)) by {
        reveal(K_SERVICE_TIER);
        lemma_valid_utf8_ascii(K_SERVICE_TIER@);
    };
    assert(spec_valid_utf8(V_TIER_FLEX@)) by {
        reveal(V_TIER_FLEX);
        lemma_valid_utf8_ascii(V_TIER_FLEX@);
    };
    assert(K_TEXT@.len() == 4 && K_ROLE@.len() == 4 && K_PARTS@.len() == 5
        && K_CONTENTS@.len() == 8 && K_GENERATION_CONFIG@.len() == 16
        && K_MAX_OUTPUT_TOKENS@.len() == 15 && K_SERVICE_TIER@.len() == 11);
    lemma_format_u64_props(256);

    // Unfold bounded WF and token count bottom-up.
    let part_j = spec_part_to_json(ast.contents[0].parts[0]);
    let parts_s = spec_parts_to_json(ast.contents[0].parts);
    let content_j = spec_content_to_json(ast.contents[0]);
    let contents_s = spec_contents_to_json(ast.contents);
    let gc_j = spec_gen_cfg_to_json(ast.generation_config);
    assert(spec_json_wf(SpecJson::Str(hi), 59));
    assert(spec_json_wf(part_j, 60));
    assert(spec_json_wf(SpecJson::Array(parts_s), 61));
    assert(spec_json_wf(SpecJson::Str(V_USER@), 61));
    assert(spec_json_wf(content_j, 62));
    assert(spec_json_wf(SpecJson::Array(contents_s), 63));
    assert(spec_json_wf(SpecJson::Number(spec_format_u64(256)), 62));
    assert(spec_json_wf(gc_j, 63));
    assert(spec_json_wf(SpecJson::Str(V_TIER_FLEX@), 63));
    assert(spec_json_wf(v, MAX_JSON_DEPTH as nat));

    assert(spec_json_tokens(v, MAX_JSON_DEPTH as nat) == 22) by {
        reveal_with_fuel(spec_json_tokens, 6);
        reveal_with_fuel(spec_array_items_tokens, 2);
        reveal_with_fuel(spec_object_entries_tokens, 4);
        assert(spec_json_tokens(part_j, 60) == 3);
        assert(spec_json_tokens(SpecJson::Array(parts_s), 61) == 5);
        assert(spec_json_tokens(content_j, 62) == 10);
        assert(spec_json_tokens(SpecJson::Array(contents_s), 63) == 12);
        assert(spec_json_tokens(gc_j, 63) == 3);
    };

    // Zero inline images.
    reveal_with_fuel(spec_ast_parts_images, 2);
    reveal_with_fuel(spec_ast_contents_images, 2);
    assert(ast.contents[0].parts.subrange(0, 0).len() == 0);
    assert(spec_ast_parts_images(ast.contents[0].parts) == 0);
    assert(ast.contents.subrange(0, 0).len() == 0);
    assert(spec_ast_contents_images(ast.contents) == 0);
    assert(spec_gemini_wf(ast, false, Some(ServiceTier::Flex), ss));

    lemma_to_json_allowed(ast, false, Some(ServiceTier::Flex), ss);
    lemma_gemini_emit_roundtrip(ast);
    assert(spec_allowed_gemini_for_route_policy(false, Some(ServiceTier::Flex), ss, v));
    assert(spec_gemini_max_output_tokens(v) == Some(256u64));
    assert(spec_parse(spec_emit_gemini(ast)) == Some(v));
}

pub proof fn witness_valid_schema_and_clamping() {
    let local_ref = seq![b'#', b'/', b'x'];
    let local_id = seq![b'#', b'r'];
    let schema = SpecJson::Object(seq![
        (K_SCHEMA_META@, SpecJson::Str(SCHEMA_2020_12@)),
        (K_SCHEMA_REF@, SpecJson::Str(local_ref)),
        (K_SCHEMA_ID@, SpecJson::Str(local_id)),
    ]);
    assert(K_SCHEMA_META@.len() == 7 && K_SCHEMA_REF@.len() == 4 && K_SCHEMA_ID@.len() == 3
        && K_SCHEMA_DYNAMIC_REF@.len() == 11 && K_SCHEMA_RECURSIVE_REF@.len() == 13
        && K_SCHEMA_VOCABULARY@.len() == 11);
    reveal_with_fuel(spec_schema_safe, 2);
    assert(spec_schema_safe(schema, SCHEMA_TOOL_REM_DEPTH as nat));

    // thinkingBudget clamping edge cases.
    assert(spec_clamp_thinking_budget(Some(-1i64), 1) == Some(-1i64));
    assert(spec_clamp_thinking_budget(Some(0), 1) == Some(0));
    assert(spec_clamp_thinking_budget(Some(1), 1).is_none());
    assert(spec_clamp_thinking_budget(Some(100), 100) == Some(99));
    assert(spec_clamp_thinking_budget(Some(50), 100) == Some(50));

    // Input token estimate: ceil((100 - 40 + 20) / 3) + 2 * 2048 = 27 + 4096 = 4123.
    assert(spec_est_input_tokens(100, 40, 20, 2) == 4_123);
}

#[verifier::spinoff_prover]
pub proof fn witness_valid_sse_and_hwm_usage() {
    hide(spec_parse);
    hide(spec_parse_u64_lexeme);
    hide(spec_format_u64);
    hide(spec_format_nat);
    let payload = seq![b'{', b'}'];
    lemma_sse_data_frame_ok(payload);
    let frame = SSE_DATA_PREFIX@ + payload + seq![b'\n', b'\n'];
    lemma_sse_stream_no_http(frame);
    assert(spec_is_sse_stream_bytes(frame));
    assert(!spec_starts_with_http(frame));

    // Connect SSE extraction and emitted frame predicates to a validated JSON object.
    let empty_obj = SpecJson::Object(Seq::empty());
    assert(spec_emit_json(empty_obj, MAX_JSON_DEPTH as nat) == payload);
    assert(spec_json_wf(empty_obj, MAX_JSON_DEPTH as nat));
    assert(spec_json_tokens(empty_obj, MAX_JSON_DEPTH as nat) == 2);
    lemma_emit_roundtrip(empty_obj);
    assert(spec_valid_resp_json(empty_obj));
    assert(spec_valid_sse_val(empty_obj));
    let vals = seq![empty_obj];
    reveal_with_fuel(spec_sse_frames_of, 2);
    assert(vals.subrange(0, 0).len() == 0);
    assert(spec_sse_frames_of(vals) =~= frame);
    assert(spec_all_valid_sse_vals(vals));
    assert(spec_is_valid_sse_frames(frame));
    assert(spec_is_valid_sse_frames_plus_err(frame + SSE_ERR_EVENT@));
    assert(spec_chunk_emit_ok(true, true, false, frame));

    let ev = seq![b'd', b'a', b't', b'a', b':', b' ', b'{', b'}', b'\n'];
    reveal_with_fuel(spec_find_lf, 10);
    reveal_with_fuel(spec_extract_sse_data_from, 3);
    assert(spec_find_lf(ev, 0) == 8);
    assert(K_ID@.len() == 2 && SSE_EVENT@.len() == 5 && SSE_RETRY@.len() == 5);
    assert(ev.subrange(0, 4) =~= K_DATA@) by { reveal(K_DATA); };
    assert(ev.subrange(6, 8) =~= payload);
    assert(Seq::<u8>::empty() + payload =~= payload);
    assert(spec_extract_sse_data(ev) == SpecSseEvent::Data(payload));
    assert(spec_sse_event_value(ev) == Some(Some(empty_obj)));

    // Post-commit SSE error is strictly a `data: ` frame, never an HTTP status line.
    lemma_sse_err_event_ok();
    assert(spec_is_static_error_emit(SSE_ERR_EVENT@));
    assert(spec_is_static_error_http(RESP_INTERNAL_502@));
    assert(spec_is_static_error_http(spec_retry_after_429(300)));

    // Per-field HWM takes max (never sums) and clamps cached <= min(prompt, count).
    let h1 = (100u64, 20u64, 10u64, 5u64, 50u64, 135u64);
    let h2 = (100u64, 20u64, 30u64, 15u64, 500u64, 160u64);
    let hm = spec_hwm_merge(h1, h2);
    assert(hm == (100u64, 20u64, 30u64, 15u64, 500u64, 160u64));
    lemma_usage_from_hwm_bounds(hm);
    let u = spec_usage_from_hwm(hm);
    assert(u.prompt_tokens == 120);
    assert(u.output_tokens == 45);
    assert(u.reasoning_tokens == 15);
    assert(u.total_tokens == 165);
    assert(u.cached_tokens == 120);
    assert(spec_settle_outcome(false, true, true, true, false, hm, 2, false)
        == SettleOutcome::Complete { usage: u, tool_calls: 2, refusal: false });
    // Missing terminal reason or usage yields Incomplete.
    assert(spec_settle_outcome(false, true, false, true, false, hm, 2, false)
        == SettleOutcome::Incomplete { observed_total: 165, tool_calls: 2, refusal: false });
    assert(spec_settle_outcome(false, true, true, false, false, hm, 2, false)
        == SettleOutcome::Incomplete { observed_total: 165, tool_calls: 2, refusal: false });

    // Parsed-object metering & terminal predicates: cache-only metadata merges
    // into cached HWM without setting saw_usage; a later metered STOP event
    // completes with the retained cached HWM.
    reveal_with_fuel(spec_obj_lookup, 4);
    reveal_with_fuel(spec_fold_resp_hwm, 3);
    assert(RK_PROMPT_TOKENS@.len() == 16 && RK_TOOL_USE_PROMPT_TOKENS@.len() == 23
        && RK_CANDIDATES_TOKENS@.len() == 20 && RK_THOUGHTS_TOKENS@.len() == 18
        && RK_CACHED_TOKENS@.len() == 23 && RK_TOTAL_TOKENS@.len() == 15);
    assert(RK_ERROR@.len() == 5 && RK_USAGE_METADATA@.len() == 13
        && RK_CANDIDATES@.len() == 10 && RK_PROMPT_FEEDBACK@.len() == 14);
    assert(RK_TOOL_USE_PROMPT_TOKENS@[0] != RK_CACHED_TOKENS@[0]) by {
        reveal(RK_TOOL_USE_PROMPT_TOKENS);
        reveal(RK_CACHED_TOKENS);
    };
    lemma_format_u64_props(50);
    lemma_format_u64_props(100);
    lemma_format_u64_props(120);
    let cache_um = SpecJson::Object(seq![(
        RK_CACHED_TOKENS@,
        SpecJson::Number(spec_format_u64(50)),
    )]);
    let cache_obs = (0u64, 0u64, 0u64, 0u64, 50u64, 0u64);
    assert(spec_parse_usage_metadata(cache_um) == Some((cache_obs, false)));
    let cache_resp = SpecJson::Object(seq![(RK_USAGE_METADATA@, cache_um)]);
    assert(spec_resp_usage(cache_resp) == Some((cache_obs, false)));
    assert(!spec_resp_is_terminal(cache_resp));
    assert(spec_valid_resp_json(cache_resp));
    assert(spec_settle_outcome(false, true, true, false, false, cache_obs, 0, false)
        == SettleOutcome::Incomplete { observed_total: 0, tool_calls: 0, refusal: false });

    let stop = seq![b'S', b'T', b'O', b'P'];
    assert(V_FINISH_UNSPECIFIED@.len() == 25 && FR_SAFETY@.len() == 6
        && FR_RECITATION@.len() == 10 && FR_BLOCKLIST@.len() == 9
        && FR_PROHIBITED_CONTENT@.len() == 18 && FR_SPII@.len() == 4
        && FR_IMAGE_SAFETY@.len() == 12 && FR_IMAGE_PROHIBITED_CONTENT@.len() == 24
        && FR_IMAGE_RECITATION@.len() == 16);
    assert(stop[1] != FR_SPII@[1]) by { reveal(FR_SPII); };
    let term_um = SpecJson::Object(seq![
        (RK_PROMPT_TOKENS@, SpecJson::Number(spec_format_u64(100))),
        (RK_TOTAL_TOKENS@, SpecJson::Number(spec_format_u64(120))),
    ]);
    let cand0 = SpecJson::Object(seq![(RK_FINISH_REASON@, SpecJson::Str(stop))]);
    let term_resp = SpecJson::Object(seq![
        (RK_USAGE_METADATA@, term_um),
        (RK_CANDIDATES@, SpecJson::Array(seq![cand0])),
    ]);
    let term_obs = (100u64, 0u64, 0u64, 0u64, 0u64, 120u64);
    assert(spec_resp_usage(term_resp) == Some((term_obs, true)));
    assert(spec_resp_is_terminal(term_resp));
    assert(!spec_resp_is_refusal(term_resp));
    assert(spec_valid_resp_json(term_resp));
    let merged_pair = spec_hwm_merge(cache_obs, term_obs);
    assert(merged_pair == (100u64, 0u64, 0u64, 0u64, 50u64, 120u64));
    let pair = seq![cache_resp, term_resp];
    let zero_hwm = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    assert(spec_fold_resp_hwm(zero_hwm, pair) == merged_pair);
    assert(pair[1] == term_resp);
    assert(spec_any_resp_metered(pair));
    assert(spec_any_resp_terminal(pair));
    reveal_with_fuel(spec_fold_terminal_usage, 3);
    assert(spec_fold_terminal_usage(false, false, pair));
    let pair_usage = spec_usage_from_hwm(merged_pair);
    assert(pair_usage.cached_tokens == 50 && pair_usage.total_tokens == 120);
}

#[verifier::opaque]
spec fn spec_req_line_g1_stream() -> Seq<u8> {
    // "POST /v1beta/models/g1:streamGenerateContent?alt=sse HTTP/1.1\r\n" (63 bytes)
    METHOD_POST@
        + seq![b' ']
        + PREFIX_V1BETA@
        + spec_model_g1()
        + SUFFIX_STREAM@
        + seq![b' ']
        + VERSION_HTTP11@
        + spec_crlf()
}

proof fn lemma_req_line_g1_stream_props()
    ensures
        ({
            let s = spec_req_line_g1_stream();
            s.len() == 63
                && s[4] == b' '
                && s[52] == b' '
                && s[61] == b'\r'
                && s[62] == b'\n'
                && (forall|i: int| 0 <= i < 61 && i != 4 && i != 52 ==> spec_is_vchar(s[i]))
                && s.subrange(0, 4) == METHOD_POST@
                && s.subrange(53, 61) == VERSION_HTTP11@
                && s.subrange(5, 52) == PREFIX_V1BETA@ + spec_model_g1() + SUFFIX_STREAM@
        }),
{
    reveal(spec_req_line_g1_stream);
    let s = spec_req_line_g1_stream();
    assert(s.subrange(0, 4) =~= METHOD_POST@);
    assert(s.subrange(53, 61) =~= VERSION_HTTP11@);
    assert(s.subrange(5, 52) =~= PREFIX_V1BETA@ + spec_model_g1() + SUFFIX_STREAM@);
}

#[verifier::spinoff_prover]
pub proof fn witness_valid_stream_request_head() {
    lemma_req_line_g1_stream_props();
    lemma_host_loopback_props();
    lemma_cl_2_props();
    let m = spec_model_g1();
    let entries = seq![(1u16, Protocol::Gemini, m, RouteOp::StreamGenerateContent, 0nat)];
    let req_line = spec_req_line_g1_stream();
    let head = req_line + spec_host_loopback_line() + spec_cl_2_line() + spec_crlf();
    let parsed = ParsedHead::Forward {
        route_id: 1,
        protocol: Protocol::Gemini,
        op: RouteOp::StreamGenerateContent,
        content_length: 2,
    };
    let lines = seq![(63int, 67int, 78int), (80int, 94int, 97int)];
    let target = head.subrange(5, 52);
    assert(head.len() == 101);
    assert(head.subrange(0, 4) =~= req_line.subrange(0, 4));
    assert(head.subrange(53, 61) =~= req_line.subrange(53, 61));
    assert(target =~= req_line.subrange(5, 52));
    assert(spec_valid_gemini_target(target, m, Some(RouteOp::StreamGenerateContent)));
    lemma_valid_target_no_traversal(target, m, Some(RouteOp::StreamGenerateContent));
    assert(entries[0].0 == 1u16 && entries[0].2 == m);
    assert(head.subrange(63, 67) =~= spec_host_loopback_line().subrange(0, 4));
    assert(head.subrange(80, 94) =~= spec_cl_2_line().subrange(0, 14));
    assert(spec_header_line_valid(head, 63, 67, 78));
    assert(spec_header_line_valid(head, 80, 94, 97));
    assert(spec_trimmed_span(head, lines[0].1 + 1, lines[0].2, 69, 78));
    assert(spec_valid_host_line(head, lines[0]));
    assert(spec_trimmed_span(head, lines[1].1 + 1, lines[1].2, 96, 97));
    let cl_bytes = head.subrange(96, 97);
    assert(cl_bytes.len() == 1 && cl_bytes[0] == b'2');
    assert(cl_bytes.subrange(0, 0).len() == 0);
    assert(spec_decimal_value(cl_bytes.subrange(0, 0)) == 0);
    assert(spec_decimal_value(cl_bytes) == 2);
    assert(spec_valid_cl_line(head, lines[1], 2));
    assert(spec_valid_parsed_head_witness(entries, head, parsed, 4, 52, 61, m, lines));
    assert(spec_valid_parsed_head_for_entries(entries, head, parsed));
}

#[verifier::spinoff_prover]
pub proof fn witness_pre_stream_zero_json_200_and_sse_framing() {
    let zero_hwm = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    // PreStreamZero for valid non-2xx HEAD and pre-200 PreSendAuthFail.
    assert(spec_settle_outcome(true, false, false, false, false, zero_hwm, 0, false)
        == SettleOutcome::PreStreamZero);
    assert(spec_settle_outcome(true, false, false, false, true, zero_hwm, 0, false)
        == SettleOutcome::PreStreamZero);

    // Non-streaming HTTP 200 JSON predicate on `{}`.
    let empty_obj = SpecJson::Object(Seq::empty());
    let compact = seq![b'{', b'}'];
    assert(spec_emit_json(empty_obj, MAX_JSON_DEPTH as nat) == compact);
    assert(spec_json_wf(empty_obj, MAX_JSON_DEPTH as nat));
    assert(spec_json_tokens(empty_obj, MAX_JSON_DEPTH as nat) == 2);
    lemma_emit_roundtrip(empty_obj);
    let resp_200 = HTTP_200_JSON_HEAD_PREFIX@
        + spec_format_nat(compact.len())
        + HTTP_CONN_CLOSE_END@
        + compact;
    assert(spec_is_valid_json_200(resp_200, empty_obj));

    // SSE byte-framing fold dispatches one completed event on `:\r\n\n`.
    let raw = seq![b':', b'\r', b'\n', b'\n'];
    let p0 = raw.subrange(0, 0);
    let p1 = raw.subrange(0, 1);
    let p2 = raw.subrange(0, 2);
    let p3 = raw.subrange(0, 3);
    let b1 = seq![b':'];
    let b2 = seq![b':', b'\n'];
    let empty_evs: Seq<Seq<u8>> = Seq::empty();
    assert(p1.subrange(0, 0) =~= p0 && p2.subrange(0, 1) =~= p1 && p3.subrange(0, 2) =~= p2);
    assert(Seq::<u8>::empty().push(b':') =~= b1);
    assert(b1.push(b'\n') =~= b2);
    assert(empty_evs.push(b2) =~= seq![b2]);
    assert(spec_sse_feed_bytes(Seq::empty(), 0, false, p0)
        == Some((Seq::<u8>::empty(), 0nat, false, empty_evs)));
    assert(spec_sse_feed_bytes(Seq::empty(), 0, false, p1)
        == Some((b1, 1nat, false, empty_evs)));
    assert(spec_sse_feed_bytes(Seq::empty(), 0, false, p2)
        == Some((b2, 0nat, true, empty_evs)));
    assert(spec_sse_feed_bytes(Seq::empty(), 0, false, p3)
        == Some((b2, 0nat, false, empty_evs)));
    assert(spec_sse_feed_bytes(Seq::empty(), 0, false, raw)
        == Some((Seq::<u8>::empty(), 0nat, false, seq![b2])));

    // Early metered usage before a usage-less STOP does not satisfy
    // `spec_fold_terminal_usage`, whereas STOP followed by trailing usage does.
    assert(RK_PROMPT_TOKENS@.len() == 16 && RK_TOOL_USE_PROMPT_TOKENS@.len() == 23
        && RK_CANDIDATES_TOKENS@.len() == 20 && RK_THOUGHTS_TOKENS@.len() == 18
        && RK_CACHED_TOKENS@.len() == 23 && RK_TOTAL_TOKENS@.len() == 15
        && RK_USAGE_METADATA@.len() == 13 && RK_CANDIDATES@.len() == 10
        && RK_PROMPT_FEEDBACK@.len() == 14 && V_FINISH_UNSPECIFIED@.len() == 25);
    lemma_format_u64_props(100);
    let usage_only = SpecJson::Object(seq![(
        RK_USAGE_METADATA@,
        SpecJson::Object(seq![(RK_PROMPT_TOKENS@, SpecJson::Number(spec_format_u64(100)))]),
    )]);
    let stop_only = SpecJson::Object(seq![(
        RK_CANDIDATES@,
        SpecJson::Array(seq![SpecJson::Object(seq![(
            RK_FINISH_REASON@,
            SpecJson::Str(seq![b'S', b'T', b'O', b'P']),
        )])]),
    )]);
    reveal_with_fuel(spec_obj_lookup, 2);
    reveal_with_fuel(spec_fold_terminal_usage, 3);
    assert(spec_resp_usage(usage_only) == Some(((100u64, 0u64, 0u64, 0u64, 0u64, 0u64), true)));
    assert(!spec_resp_is_terminal(usage_only));
    assert(spec_resp_usage(stop_only) == Some((zero_hwm, false)));
    assert(spec_resp_is_terminal(stop_only));
    let early = seq![usage_only, stop_only];
    assert(!spec_fold_terminal_usage(false, false, early));
    let late = seq![stop_only, usage_only];
    assert(late.subrange(0, 1)[0] == stop_only);
    assert(spec_fold_terminal_usage(false, false, late));

    // `event: error` is rejected by `spec_sse_event_line_ok`.
    let err_line = seq![b'e', b'v', b'e', b'n', b't', b':', b' ', b'e', b'r', b'r', b'o', b'r'];
    assert(SSE_MESSAGE@.len() == 7);
    assert(!spec_sse_event_line_ok(err_line, 0, 12));
}

// ---- PR 1b negative witnesses (JSON, Gemini policy, schema, SSE) ----

pub proof fn witness_reject_duplicate_escaped_json_key() {
    // {"a":1,"\u0061":2} (18 bytes)
    let raw = seq![
        b'{', b'"', b'a', b'"', b':', b'1', b',',
        b'"', b'\\', b'u', b'0', b'0', b'6', b'1', b'"', b':', b'2', b'}',
    ];
    assert(raw.len() == 18);
    assert(raw.subrange(2, 3) =~= seq![b'a']);
    assert(spec_parse_string_step(raw, 2) == Some((seq![b'a'], 3int)));
    assert(spec_parse_string_body(raw, 3) == Some((Seq::<u8>::empty(), 4int)));
    assert(seq![b'a'] + Seq::<u8>::empty() =~= seq![b'a']);
    assert(spec_parse_string_body(raw, 2) == Some((seq![b'a'], 4int)));

    assert(spec_hex4(raw, 10) == Some(0x61u32));
    assert(spec_encode_utf8(0x61u32) == seq![b'a']);
    assert(spec_parse_string_step(raw, 8) == Some((seq![b'a'], 14int)));
    assert(spec_parse_string_body(raw, 14) == Some((Seq::<u8>::empty(), 15int)));
    assert(spec_parse_string_body(raw, 8) == Some((seq![b'a'], 15int)));

    assert(spec_scan_digits(raw, 6) == 6);
    assert(spec_parse_number_end(raw, 5) == Some(6int));
    assert(spec_parse_value(raw, 5, 1, 2)
        == Some((SpecJson::Number(raw.subrange(5, 6)), 6int, 2nat)));
    assert(spec_scan_digits(raw, 17) == 17);
    assert(spec_parse_number_end(raw, 16) == Some(17int));
    assert(spec_parse_value(raw, 16, 1, 4)
        == Some((SpecJson::Number(raw.subrange(16, 17)), 17int, 4nat)));

    let e1 = (seq![b'a'], SpecJson::Number(raw.subrange(5, 6)));
    let e2 = (seq![b'a'], SpecJson::Number(raw.subrange(16, 17)));
    assert(spec_parse_object_entries(raw, 7, 1, 3) == Some((seq![e2], 18int, 5nat)));
    assert(spec_parse_object_entries(raw, 1, 1, 1) == Some((seq![e1] + seq![e2], 18int, 5nat)));
    let both = seq![e1] + seq![e2];
    assert(both[0].0 == both[1].0);
    assert(!spec_unique_keys(both));
    assert(spec_parse(raw).is_none());
}

proof fn lemma_reject_bad_string_start(s: Seq<u8>)
    requires
        s.len() >= 2,
        s[0] == b'"',
        s[1] != b'"',
        spec_parse_string_step(s, 1).is_none(),
    ensures
        spec_parse(s).is_none(),
{
    hide(spec_parse_string_step);
    hide(spec_parse_number_end);
    hide(spec_encode_utf8);
    assert(spec_skip_ws(s, 0) == 0);
    assert(spec_parse_string_body(s, 1).is_none());
    assert(spec_parse_value(s, 0, 0, 0).is_none());
}

proof fn lemma_reject_trailing_after_number(s: Seq<u8>, end: int)
    requires
        s.len() > 0,
        b'0' <= s[0] && s[0] <= b'9',
        spec_parse_number_end(s, 0) == Some(end),
        spec_skip_ws(s, end) != s.len(),
    ensures
        spec_parse(s).is_none(),
{
    hide(spec_parse_number_end);
    hide(spec_parse_string_body);
    hide(spec_parse_string_step);
    hide(spec_encode_utf8);
    assert(spec_skip_ws(s, 0) == 0);
}

proof fn lemma_reject_nan_start(s: Seq<u8>)
    requires
        s.len() > 0,
        s[0] == b'N',
    ensures
        spec_parse(s).is_none(),
{
    hide(spec_parse_string_body);
    hide(spec_parse_string_step);
    hide(spec_encode_utf8);
    assert(spec_skip_ws(s, 0) == 0);
    assert(spec_parse_number_end(s, 0).is_none());
    assert(spec_parse_value(s, 0, 0, 0).is_none());
}

#[verifier::spinoff_prover]
pub proof fn witness_reject_malformed_json_inputs() {
    hide(spec_parse);
    hide(spec_parse_value);
    hide(spec_parse_string_body);
    hide(spec_encode_utf8);
    // Lone high UTF-16 surrogate: "\uD800"
    let lone = seq![b'"', b'\\', b'u', b'D', b'8', b'0', b'0', b'"'];
    assert(spec_parse_string_step(lone, 1).is_none()) by {
        assert(spec_hex4(lone, 3) == Some(0xd800u32));
    };
    lemma_reject_bad_string_start(lone);
    assert(spec_parse(lone).is_none());

    // Overlong UTF-8 2-byte '/': "\xC0\xAF"
    let overlong = seq![b'"', 0xc0u8, 0xafu8, b'"'];
    assert(spec_parse_string_step(overlong, 1).is_none()) by {
        assert(spec_utf8_char_len(overlong, 1) == 0);
    };
    lemma_reject_bad_string_start(overlong);
    assert(spec_parse(overlong).is_none());

    // Raw control byte: "\x00"
    let ctrl = seq![b'"', 0x00u8, b'"'];
    assert(spec_parse_string_step(ctrl, 1).is_none());
    lemma_reject_bad_string_start(ctrl);
    assert(spec_parse(ctrl).is_none());

    // NaN, leading zero, and trailing bytes.
    let nan = seq![b'N', b'a', b'N'];
    lemma_reject_nan_start(nan);
    assert(spec_parse(nan).is_none());

    let lead_zero = seq![b'0', b'1'];
    assert(spec_parse_number_end(lead_zero, 0) == Some(1int));
    assert(spec_skip_ws(lead_zero, 1) == 1);
    lemma_reject_trailing_after_number(lead_zero, 1);
    assert(spec_parse(lead_zero).is_none());

    let trailing = seq![b'1', b' ', b'2'];
    assert(spec_scan_digits(trailing, 1) == 1);
    assert(spec_parse_number_end(trailing, 0) == Some(1int));
    assert(spec_skip_ws(trailing, 2) == 2);
    assert(spec_skip_ws(trailing, 1) == 2);
    lemma_reject_trailing_after_number(trailing, 1);
    assert(spec_parse(trailing).is_none());
}

#[verifier::spinoff_prover]
pub proof fn witness_reject_forbidden_tool_and_policy_violations(
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: Seq<SafetySetting>,
) {
    // Forbidden server-side tool: googleSearch.
    assert(K_CONTENTS@.len() == 8 && K_SYSTEM_INSTRUCTION@.len() == 17 && K_TOOLS@.len() == 5
        && K_TOOL_CONFIG@.len() == 10 && K_GENERATION_CONFIG@.len() == 16
        && K_SAFETY_SETTINGS@.len() == 14 && K_SERVICE_TIER@.len() == 11
        && K_FUNCTION_DECLARATIONS@.len() == 20);
    assert(K_TEXT@.len() == 4 && K_THOUGHT@.len() == 7 && K_INLINE_DATA@.len() == 10
        && K_FUNCTION_CALL@.len() == 12 && K_FUNCTION_RESPONSE@.len() == 16
        && K_THOUGHT_SIGNATURE@.len() == 16);
    assert(K_INCLUDE_THOUGHTS@.len() == 15 && K_THINKING_BUDGET@.len() == 14
        && K_THINKING_LEVEL@.len() == 13);
    assert(K_SCHEMA_META@.len() == 7 && K_SCHEMA_REF@.len() == 4 && K_SCHEMA_ID@.len() == 3
        && K_SCHEMA_DYNAMIC_REF@.len() == 11 && K_SCHEMA_RECURSIVE_REF@.len() == 13
        && K_SCHEMA_VOCABULARY@.len() == 11
        && SCHEMA_2020_12@.len() == 44 && SCHEMA_2019_09@.len() == 44
        && SCHEMA_DRAFT_07_HTTP@.len() == 39 && SCHEMA_DRAFT_07_HTTPS@.len() == 40
        && SCHEMA_DRAFT_04_HTTP@.len() == 39 && SCHEMA_DRAFT_04_HTTPS@.len() == 40);
    assert(V_MINIMAL@.len() == 7 && V_LOW@.len() == 3 && V_MEDIUM@.len() == 6
        && V_HIGH@.len() == 4 && V_XHIGH@.len() == 5);
    let gs = seq![b'g', b'o', b'o', b'g', b'l', b'e', b'S', b'e', b'a', b'r', b'c', b'h'];
    let bad_tool = SpecJson::Object(seq![(gs, SpecJson::Object(Seq::empty()))]);
    let bad_tools = seq![bad_tool];
    let bad_tools_val = SpecJson::Array(bad_tools);
    lemma_format_u64_props(256);
    let ok_gc = SpecJson::Object(seq![(
        K_MAX_OUTPUT_TOKENS@,
        SpecJson::Number(spec_format_u64(256)),
    )]);
    let req_entries = seq![
        (K_CONTENTS@, SpecJson::Array(Seq::empty())),
        (K_TOOLS@, bad_tools_val),
        (K_GENERATION_CONFIG@, ok_gc),
    ];
    assert(bad_tools[0] == bad_tool && !spec_tool_ok(bad_tool));
    assert(req_entries[1].0 == K_TOOLS@ && req_entries[1].1 == bad_tools_val);
    assert(spec_obj_lookup(req_entries, K_CONTENTS@).is_some()
        && spec_obj_lookup(req_entries, K_GENERATION_CONFIG@).is_some()) by {
        reveal_with_fuel(spec_obj_lookup, 4);
    };
    assert(!spec_tool_ok(bad_tools[0]));
    assert(!spec_top_entry_ok(
        K_TOOLS@, bad_tools_val, supports_xhigh, service_tier, safety_settings,
    )) by {
        assert(K_TOOLS@ != K_CONTENTS@ && K_TOOLS@ != K_SYSTEM_INSTRUCTION@);
        if spec_top_entry_ok(
            K_TOOLS@, bad_tools_val, supports_xhigh, service_tier, safety_settings,
        ) {
            match bad_tools_val {
                SpecJson::Array(inner) => {
                    assert(inner == bad_tools);
                    assert(inner[0] == bad_tools[0]);
                    assert(spec_tool_ok(inner[0]));
                }
                _ => {}
            }
        }
    };
    assert(!spec_top_entry_ok(
        req_entries[1].0, req_entries[1].1, supports_xhigh, service_tier, safety_settings,
    ));
    assert(!spec_allowed_gemini_for_route_policy(
        supports_xhigh, service_tier, safety_settings, SpecJson::Object(req_entries),
    ));

    // Unstripped sessionId and forbidden fileData/cachedContent/model.
    let sid = seq![b's', b'e', b's', b's', b'i', b'o', b'n', b'I', b'd'];
    assert(!spec_top_entry_ok(
        sid, SpecJson::Str(Seq::empty()), supports_xhigh, service_tier, safety_settings,
    ));
    let fd = seq![b'f', b'i', b'l', b'e', b'D', b'a', b't', b'a'];
    assert(!spec_part_entry_ok(fd, SpecJson::Object(Seq::empty())));
    let cc = seq![b'c', b'a', b'c', b'h', b'e', b'd', b'C', b'o', b'n', b't', b'e', b'n', b't'];
    assert(!spec_top_entry_ok(
        cc, SpecJson::Str(Seq::empty()), supports_xhigh, service_tier, safety_settings,
    ));
    assert(V_MODEL@.len() == 5);
    assert(V_MODEL@[0] != K_TOOLS@[0]) by {
        reveal(V_MODEL);
        reveal(K_TOOLS);
    };
    assert(!spec_top_entry_ok(
        V_MODEL@, SpecJson::Str(Seq::empty()), supports_xhigh, service_tier, safety_settings,
    ));

    // xhigh rejected when !supports_xhigh; over-cap maxOutputTokens rejected.
    assert(!spec_thinking_config_entry_ok(
        K_THINKING_LEVEL@, SpecJson::Str(V_XHIGH@), 1024, false,
    ));
    lemma_format_u64_props(65_537);
    let over_gc = SpecJson::Object(seq![(
        K_MAX_OUTPUT_TOKENS@,
        SpecJson::Number(spec_format_u64(65_537)),
    )]);
    assert(!spec_generation_config_ok(over_gc, supports_xhigh));

    // Non-local $ref, $dynamicRef, $recursiveRef, $vocabulary, non-local $id,
    // and unpinned $schema rejected.
    let remote_uri = seq![b'h', b't', b't', b'p', b':', b'/', b'/', b'x'];
    assert(!spec_schema_entry_key_ok(K_SCHEMA_REF@, SpecJson::Str(remote_uri)));
    assert(!spec_schema_entry_key_ok(K_SCHEMA_REF@, SpecJson::Str(seq![b'#'])));
    assert(!spec_schema_entry_key_ok(K_SCHEMA_DYNAMIC_REF@, SpecJson::Str(seq![b'#', b'/'])));
    assert(!spec_schema_entry_key_ok(K_SCHEMA_RECURSIVE_REF@, SpecJson::Str(seq![b'#', b'/'])));
    assert(!spec_schema_entry_key_ok(K_SCHEMA_VOCABULARY@, SpecJson::Object(Seq::empty())));
    assert(!spec_schema_entry_key_ok(K_SCHEMA_ID@, SpecJson::Str(remote_uri)));
    assert(!spec_schema_entry_key_ok(K_SCHEMA_META@, SpecJson::Str(remote_uri)));

    // In-band top-level `error` object is rejected as a valid response/SSE value.
    let err_resp = SpecJson::Object(seq![(RK_ERROR@, SpecJson::Object(Seq::empty()))]);
    assert(spec_resp_has_error(err_resp));
    assert(!spec_valid_resp_json(err_resp));
    assert(!spec_valid_sse_val(err_resp));

    // Second HTTP status line is rejected by post-commit SSE predicate.
    assert(RESP_INTERNAL_502@.subrange(0, 8) =~= VERSION_HTTP11@) by {
        reveal(RESP_INTERNAL_502);
    };
    assert(spec_starts_with_http(RESP_INTERNAL_502@));
    if spec_is_sse_stream_bytes(RESP_INTERNAL_502@) {
        lemma_sse_stream_no_http(RESP_INTERNAL_502@);
    }
    assert(!spec_is_sse_stream_bytes(RESP_INTERNAL_502@));
    assert(!spec_chunk_emit_ok(true, true, true, RESP_INTERNAL_502@));
}

} // verus!
