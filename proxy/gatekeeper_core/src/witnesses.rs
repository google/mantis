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

//! Positive and negative non-vacuity `proof fn` witnesses for PR 1a specs.
//!
//! All items in this module are pure ghost proofs and are erased during
//! `cargo build`. Wildcard imports with `#[allow(unused_imports)]` keep plain
//! `cargo build` and `clippy` clean without `#[cfg(verus_keep_ghost)]`.

#[allow(unused_imports)]
use super::framing::*;
#[allow(unused_imports)]
use super::ledger::*;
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

} // verus!
