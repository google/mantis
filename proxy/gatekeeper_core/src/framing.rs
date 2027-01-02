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

//! Verified strict HTTP/1.1 request-head framing and pre-decode route matching.
//!
//! Zero guest headers are retained or returned in [`ParsedHead`].

// Wildcard import avoids naming ghost-only `spec_*` items directly, so plain
// `cargo build` (with ghost erasure) succeeds without `#[cfg(verus_keep_ghost)]`.
use super::specs::*;
use vstd::prelude::*;

verus! {

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ParsedHead {
    Forward {
        route_id: u16,
        protocol: Protocol,
        op: RouteOp,
        content_length: u64,
    },
    CountTokens {
        protocol: Protocol,
        content_length: u64,
    },
}

#[derive(Copy, Clone)]
struct HeaderSpan {
    start: usize,
    colon: usize,
    #[allow(dead_code)]
    end: usize,
}

#[derive(Copy, Clone)]
enum MatchedTarget {
    Forward { route_id: u16, op: RouteOp },
    CountTokens,
}

// ---- Framing specification predicates ----

pub open spec fn spec_trimmed_span(
    head: Seq<u8>,
    start: int,
    end: int,
    vs: int,
    ve: int,
) -> bool {
    start <= vs
        && vs <= ve
        && ve <= end
        && (forall|i: int| start <= i < vs ==> spec_is_ows(head[i]))
        && (forall|i: int| ve <= i < end ==> spec_is_ows(head[i]))
        && (vs < ve ==> !spec_is_ows(head[vs]) && !spec_is_ows(head[ve - 1]))
}

pub open spec fn spec_header_line_valid(head: Seq<u8>, start: int, colon: int, end: int) -> bool {
    0 <= start
        && start < colon
        && colon <= end
        && end + 2 <= head.len()
        && head[colon] == b':'
        && head[end] == b'\r'
        && head[end + 1] == b'\n'
        && (forall|i: int| start <= i < colon ==> spec_is_tchar(head[i]))
        && (forall|i: int| colon + 1 <= i < end ==> spec_is_field_byte(head[i]))
        && !spec_is_forbidden_header_name(head.subrange(start, colon))
}

pub open spec fn spec_valid_host_line(head: Seq<u8>, span: (int, int, int)) -> bool {
    spec_eq_ignore_ascii_case(head.subrange(span.0, span.1), HDR_HOST@)
        && exists|vs: int, ve: int|
            #[trigger] spec_trimmed_span(head, span.1 + 1, span.2, vs, ve)
                && vs < ve
                && forall|i: int| vs <= i < ve ==> !spec_is_ows(head[i])
}

pub open spec fn spec_valid_cl_bytes(s: Seq<u8>, val: u64) -> bool {
    s.len() >= 1
        && (forall|i: int| 0 <= i < s.len() ==> spec_is_ascii_digit(s[i]))
        && (s.len() == 1 || s[0] != b'0')
        && spec_decimal_value(s) == val as nat
        && val <= MAX_BODY_BYTES as u64
}

pub open spec fn spec_valid_cl_line(head: Seq<u8>, span: (int, int, int), val: u64) -> bool {
    spec_eq_ignore_ascii_case(head.subrange(span.0, span.1), HDR_CONTENT_LENGTH@)
        && exists|vs: int, ve: int|
            #[trigger] spec_trimmed_span(head, span.1 + 1, span.2, vs, ve)
                && spec_valid_cl_bytes(head.subrange(vs, ve), val)
}

pub open spec fn spec_headers_partition(
    head: Seq<u8>,
    first: int,
    limit: int,
    lines: Seq<(int, int, int)>,
) -> bool {
    lines.len() <= MAX_HEADERS_COUNT
        && (if lines.len() == 0 {
            first == limit
        } else {
            lines[0].0 == first && lines[lines.len() - 1].2 + 2 == limit
        })
        && (forall|k: int|
            0 <= k < lines.len() ==> #[trigger] spec_header_line_valid(
                head,
                lines[k].0,
                lines[k].1,
                lines[k].2,
            ))
        && (forall|k: int|
            0 <= k < lines.len() - 1 ==> (#[trigger] lines[k]).2 + 2 == lines[k + 1].0)
        && (forall|i: int, j: int|
            0 <= i < j < lines.len() ==> !spec_eq_ignore_ascii_case(
                #[trigger] head.subrange(lines[i].0, lines[i].1),
                #[trigger] head.subrange(lines[j].0, lines[j].1),
            ))
}

pub open spec fn spec_request_line_valid(
    head: Seq<u8>,
    sp1: int,
    sp2: int,
    req_end: int,
) -> bool {
    0 < sp1
        && sp1 + 1 < sp2
        && sp2 + 1 <= req_end
        && req_end + 4 <= head.len()
        && head[sp1] == b' '
        && head[sp2] == b' '
        && head[req_end] == b'\r'
        && head[req_end + 1] == b'\n'
        && (forall|i: int|
            0 <= i < req_end && i != sp1 && i != sp2 ==> spec_is_vchar(head[i]))
        && head.subrange(0, sp1) == METHOD_POST@
        && head.subrange(sp2 + 1, req_end) == VERSION_HTTP11@
}

pub open spec fn spec_parsed_content_length(parsed: ParsedHead) -> u64 {
    match parsed {
        ParsedHead::Forward { content_length, .. } => content_length,
        ParsedHead::CountTokens { content_length, .. } => content_length,
    }
}

pub open spec fn spec_parsed_target_matches(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    target: Seq<u8>,
    model: Seq<u8>,
    parsed: ParsedHead,
) -> bool {
    match parsed {
        ParsedHead::Forward { route_id, protocol, op, .. } =>
            protocol == Protocol::Gemini
                && spec_valid_gemini_target(target, model, Some(op))
                && spec_entries_have_route(entries, route_id, protocol, model, op),
        ParsedHead::CountTokens { protocol, .. } =>
            protocol == Protocol::Gemini
                && spec_valid_gemini_target(target, model, None)
                && spec_entries_have_model(entries, protocol, model),
    }
}

pub open spec fn spec_valid_parsed_head_witness(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    head: Seq<u8>,
    parsed: ParsedHead,
    sp1: int,
    sp2: int,
    req_end: int,
    model: Seq<u8>,
    lines: Seq<(int, int, int)>,
) -> bool {
    let cl = spec_parsed_content_length(parsed);
    let target = head.subrange(sp1 + 1, sp2);
    head.len() <= MAX_HEADER_BYTES
        && spec_ends_with_crlf_crlf(head)
        && spec_no_bare_cr_or_lf(head)
        && spec_request_line_valid(head, sp1, sp2, req_end)
        && spec_parsed_target_matches(entries, target, model, parsed)
        && spec_target_no_traversal(target)
        && cl <= MAX_BODY_BYTES as u64
        && spec_headers_partition(head, req_end + 2, head.len() - 2, lines)
        && (exists|h: int| 0 <= h < lines.len() && spec_valid_host_line(head, #[trigger] lines[h]))
        && (exists|c: int|
            0 <= c < lines.len() && spec_valid_cl_line(head, #[trigger] lines[c], cl))
}

pub open spec fn spec_valid_parsed_head_for_entries(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    head: Seq<u8>,
    parsed: ParsedHead,
) -> bool {
    exists|sp1: int, sp2: int, req_end: int, model: Seq<u8>, lines: Seq<(int, int, int)>|
        #[trigger] spec_valid_parsed_head_witness(
            entries, head, parsed, sp1, sp2, req_end, model, lines,
        )
}

pub open spec fn spec_valid_parsed_head(
    routes: Seq<RouteSpec>,
    head: Seq<u8>,
    parsed: ParsedHead,
) -> bool {
    spec_valid_parsed_head_for_entries(spec_route_entries(routes), head, parsed)
}

spec fn spec_spans_view(spans: Seq<HeaderSpan>) -> Seq<(int, int, int)> {
    Seq::new(spans.len(), |i: int| (
        spans[i].start as int,
        spans[i].colon as int,
        spans[i].end as int,
    ))
}

// ---- Proof lemmas ----

pub proof fn lemma_valid_target_no_traversal(
    target: Seq<u8>,
    model: Seq<u8>,
    op: Option<RouteOp>,
)
    requires
        spec_valid_gemini_target(target, model, op),
    ensures
        spec_target_no_traversal(target),
{
    let suffix = spec_gemini_suffix(op);
    let prefix = if target == PREFIX_V1BETA@ + model + suffix {
        PREFIX_V1BETA@
    } else {
        PREFIX_V1BETA1@
    };
    let pl = prefix.len() as int;
    let ml = model.len() as int;
    let sl = suffix.len() as int;
    assert(target == prefix + model + suffix);
    assert(target.len() == pl + ml + sl);

    assert forall|i: int| 0 <= i < target.len() implies target[i] != b'%' && target[i] != b'\\' by {
        if i < pl {
            assert(target[i] == prefix[i]);
        } else if i < pl + ml {
            assert(target[i] == model[i - pl]);
        } else {
            assert(target[i] == suffix[i - pl - ml]);
        }
    };

    assert forall|i: int| 0 <= i < target.len() - 1 implies !(
        #[trigger] target[i] == b'.' && target[i + 1] == b'.'
    ) by {
        if i < pl {
            assert(target[i] == prefix[i]);
            assert(prefix[i] != b'.');
        } else if i + 1 < pl + ml {
            let k = i - pl;
            assert(target[i] == model[k]);
            assert(target[i + 1] == model[k + 1]);
        } else if i == pl + ml - 1 {
            assert(target[i + 1] == suffix[0]);
            assert(suffix[0] == b':');
        } else {
            assert(target[i] == suffix[i - pl - ml]);
            assert(suffix[i - pl - ml] != b'.');
        }
    };

    assert forall|i: int| 0 <= i < target.len() - 1 implies !(
        #[trigger] target[i] == b'/' && target[i + 1] == b'/'
    ) by {
        if i + 1 < pl {
            assert(target[i] == prefix[i] && target[i + 1] == prefix[i + 1]);
        } else if i == pl - 1 {
            assert(target[i + 1] == model[0]);
            assert(model[0] != b'/');
        } else if i < pl + ml {
            assert(target[i] == model[i - pl]);
        } else {
            assert(target[i] == suffix[i - pl - ml]);
        }
    };

    assert forall|i: int| 0 <= i < target.len() - 1 implies !(
        #[trigger] target[i] == b'?' && spec_ascii_lower(target[i + 1]) == b'k'
    ) by {
        if i < pl {
            assert(target[i] == prefix[i]);
        } else if i < pl + ml {
            assert(target[i] == model[i - pl]);
        } else {
            let k = i - pl - ml;
            assert(target[i] == suffix[k] && target[i + 1] == suffix[k + 1]);
        }
    };

    assert forall|i: int| 0 <= i < target.len() - 9 implies !(
        #[trigger] target[i] == b'/'
            && target[i + 1] == b'p'
            && target[i + 2] == b'r'
            && target[i + 3] == b'o'
            && target[i + 4] == b'j'
            && target[i + 5] == b'e'
            && target[i + 6] == b'c'
            && target[i + 7] == b't'
            && target[i + 8] == b's'
            && target[i + 9] == b'/'
    ) by {
        if i + 9 < pl {
            assert(target[i] == prefix[i]
                && target[i + 1] == prefix[i + 1]
                && target[i + 2] == prefix[i + 2]);
        } else if i + 9 < pl + ml {
            assert(target[i + 9] == model[i + 9 - pl]);
            assert(target[i + 9] != b'/');
        } else {
            assert(target[i + 9] == suffix[i + 9 - pl - ml]);
            assert(target[i + 9] != b'/');
        }
    };
}

// ---- Verified byte & header helpers ----

fn reject(reason: RejectReason) -> (res: Reject)
    ensures
        res.reason == reason,
        res.wf(),
{
    Reject { reason, key_path: Vec::new() }
}

#[allow(clippy::manual_range_contains)]
fn ascii_lower(b: u8) -> (res: u8)
    ensures
        res == spec_ascii_lower(b),
{
    if b >= b'A' && b <= b'Z' {
        b + 32
    } else {
        b
    }
}

fn is_ows(b: u8) -> (res: bool)
    ensures
        res == spec_is_ows(b),
{
    b == b' ' || b == b'\t'
}

#[allow(clippy::manual_range_contains)]
fn is_vchar(b: u8) -> (res: bool)
    ensures
        res == spec_is_vchar(b),
{
    b >= 0x21 && b <= 0x7e
}

#[allow(clippy::manual_range_contains)]
fn is_field_byte(b: u8) -> (res: bool)
    ensures
        res == spec_is_field_byte(b),
{
    (b >= 0x20 && b <= 0x7e) || b == b'\t'
}

fn is_tchar(b: u8) -> (res: bool)
    ensures
        res == spec_is_tchar(b),
{
    is_ascii_alnum(b)
        || b == b'!' || b == b'#' || b == b'$' || b == b'%' || b == b'&'
        || b == b'\'' || b == b'*' || b == b'+' || b == b'-' || b == b'.'
        || b == b'^' || b == b'_' || b == b'`' || b == b'|' || b == b'~'
}

#[verifier::loop_isolation(false)]
fn range_eq_icase_array<const N: usize>(
    buf: &[u8],
    start: usize,
    end: usize,
    pat: &[u8; N],
) -> (res: bool)
    requires
        start <= end,
        end <= buf@.len(),
    ensures
        res == spec_eq_ignore_ascii_case(buf@.subrange(start as int, end as int), pat@),
{
    let len = end - start;
    if len != N {
        return false;
    }
    let mut i: usize = 0;
    while i < N
        invariant
            i <= N,
            len == N,
            len == end - start,
            forall|k: int|
                0 <= k < i ==> spec_ascii_lower(buf@[start as int + k])
                    == spec_ascii_lower(pat@[k]),
        decreases N - i,
    {
        if ascii_lower(buf[start + i]) != ascii_lower(pat[i]) {
            assert(spec_ascii_lower(buf@.subrange(start as int, end as int)[i as int])
                != spec_ascii_lower(pat@[i as int]));
            return false;
        }
        i += 1;
    }
    true
}

#[verifier::loop_isolation(false)]
fn ranges_eq_icase(
    buf: &[u8],
    a_start: usize,
    a_end: usize,
    b_start: usize,
    b_end: usize,
) -> (res: bool)
    requires
        a_start <= a_end,
        a_end <= buf@.len(),
        b_start <= b_end,
        b_end <= buf@.len(),
    ensures
        res == spec_eq_ignore_ascii_case(
            buf@.subrange(a_start as int, a_end as int),
            buf@.subrange(b_start as int, b_end as int),
        ),
{
    let len = a_end - a_start;
    if len != b_end - b_start {
        return false;
    }
    let mut i: usize = 0;
    while i < len
        invariant
            i <= len,
            len == a_end - a_start,
            len == b_end - b_start,
            forall|k: int|
                0 <= k < i ==> spec_ascii_lower(buf@.subrange(a_start as int, a_end as int)[k])
                    == spec_ascii_lower(buf@.subrange(b_start as int, b_end as int)[k]),
        decreases len - i,
    {
        if ascii_lower(buf[a_start + i]) != ascii_lower(buf[b_start + i]) {
            assert(spec_ascii_lower(buf@.subrange(a_start as int, a_end as int)[i as int])
                != spec_ascii_lower(buf@.subrange(b_start as int, b_end as int)[i as int]));
            return false;
        }
        i += 1;
    }
    true
}

fn is_forbidden_header(buf: &[u8], start: usize, end: usize) -> (res: bool)
    requires
        start <= end,
        end <= buf@.len(),
    ensures
        res == spec_is_forbidden_header_name(buf@.subrange(start as int, end as int)),
{
    range_eq_icase_array(buf, start, end, &HDR_TRANSFER_ENCODING)
        || range_eq_icase_array(buf, start, end, &HDR_CONTENT_ENCODING)
        || range_eq_icase_array(buf, start, end, &HDR_UPGRADE)
        || range_eq_icase_array(buf, start, end, &HDR_EXPECT)
}

#[verifier::loop_isolation(false)]
fn check_strict_crlf(head: &[u8]) -> (res: bool)
    ensures
        res == spec_no_bare_cr_or_lf(head@),
{
    let n = head.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == head@.len(),
            forall|k: int|
                0 <= k < i ==> (
                    (#[trigger] head@[k] == b'\r' ==> k + 1 < n && head@[k + 1] == b'\n')
                        && (head@[k] == b'\n' ==> k > 0 && head@[k - 1] == b'\r')
                ),
        decreases n - i,
    {
        let b = head[i];
        if b == b'\r' && (i + 1 >= n || head[i + 1] != b'\n') {
            return false;
        }
        if b == b'\n' && (i == 0 || head[i - 1] != b'\r') {
            return false;
        }
        i += 1;
    }
    true
}

#[verifier::loop_isolation(false)]
fn find_crlf(head: &[u8], start: usize, limit: usize) -> (res: usize)
    requires
        start <= limit,
        limit + 2 <= head@.len(),
        spec_no_bare_cr_or_lf(head@),
        start == 0 || head@[start as int - 1] == b'\n',
        head@[limit as int] == b'\r',
    ensures
        start <= res <= limit,
        head@[res as int] == b'\r',
        head@[res as int + 1] == b'\n',
        forall|k: int| start <= k < res ==> head@[k] != b'\r' && head@[k] != b'\n',
{
    let mut i = start;
    while i < limit && head[i] != b'\r'
        invariant
            start <= i <= limit,
            forall|k: int| start <= k < i ==> head@[k] != b'\r',
        decreases limit - i,
    {
        i += 1;
    }
    proof {
        assert forall|k: int| start <= k < i implies head@[k] != b'\n' by {
            if head@[k] == b'\n' {
                assert(k > 0 && head@[k - 1] == b'\r');
            }
        };
    }
    i
}

#[verifier::loop_isolation(false)]
fn trim_ows(head: &[u8], start: usize, end: usize) -> (res: (usize, usize))
    requires
        start <= end,
        end <= head@.len(),
    ensures
        start <= res.0 <= res.1 <= end,
        spec_trimmed_span(head@, start as int, end as int, res.0 as int, res.1 as int),
{
    let mut vs = start;
    while vs < end && is_ows(head[vs])
        invariant
            start <= vs <= end,
            forall|k: int| start <= k < vs ==> spec_is_ows(head@[k]),
        decreases end - vs,
    {
        vs += 1;
    }
    let mut ve = end;
    while ve > vs && is_ows(head[ve - 1])
        invariant
            vs <= ve <= end,
            forall|k: int| ve <= k < end ==> spec_is_ows(head@[k]),
        decreases ve - vs,
    {
        ve -= 1;
    }
    (vs, ve)
}

#[verifier::loop_isolation(false)]
fn parse_content_length(head: &[u8], vs: usize, ve: usize) -> (res: Result<u64, RejectReason>)
    requires
        vs <= ve,
        ve <= head@.len(),
    ensures
        match res {
            Ok(v) => v <= MAX_BODY_BYTES as u64
                && spec_valid_cl_bytes(head@.subrange(vs as int, ve as int), v),
            Err(r) => spec_is_strike(r),
        },
{
    if vs == ve {
        return Err(RejectReason::BadContentLength);
    }
    let mut i = vs;
    while i < ve
        invariant
            vs <= i <= ve,
            forall|k: int| vs <= k < i ==> spec_is_ascii_digit(head@[k]),
        decreases ve - i,
    {
        if !is_ascii_digit(head[i]) {
            return Err(RejectReason::BadContentLength);
        }
        i += 1;
    }
    if ve - vs > 1 && head[vs] == b'0' {
        return Err(RejectReason::BadContentLength);
    }
    let max_body = MAX_BODY_BYTES as u64;
    let mut acc: u64 = 0;
    let mut j = vs;
    while j < ve
        invariant
            vs <= j <= ve,
            acc <= max_body,
            acc as nat == spec_decimal_value(head@.subrange(vs as int, j as int)),
        decreases ve - j,
    {
        let d = (head[j] - b'0') as u64;
        let next = acc * 10 + d;
        if next > max_body {
            return Err(RejectReason::BodyTooLarge);
        }
        proof {
            let prev = head@.subrange(vs as int, j as int);
            let cur = head@.subrange(vs as int, j as int + 1);
            assert(cur.subrange(0, cur.len() - 1) =~= prev);
            assert(cur[cur.len() - 1] == head@[j as int]);
        }
        acc = next;
        j += 1;
    }
    Ok(acc)
}

#[verifier::loop_isolation(false)]
fn parse_request_line(head: &[u8], req_end: usize) -> (res: Result<(usize, usize), RejectReason>)
    requires
        req_end + 4 <= head@.len(),
        head@[req_end as int] == b'\r',
        head@[req_end as int + 1] == b'\n',
    ensures
        match res {
            Ok((sp1, sp2)) => 0 < sp1
                && sp1 + 1 < sp2
                && sp2 + 1 <= req_end
                && spec_request_line_valid(head@, sp1 as int, sp2 as int, req_end as int),
            Err(r) => spec_is_strike(r),
        },
{
    if req_end == 0 {
        return Err(RejectReason::MalformedHttp);
    }
    let mut first_sp: Option<usize> = None;
    let mut second_sp: Option<usize> = None;
    let mut i: usize = 0;
    while i < req_end
        invariant
            i <= req_end,
            match first_sp {
                None => second_sp.is_none()
                    && forall|k: int| 0 <= k < i ==> spec_is_vchar(head@[k]),
                Some(s1) => s1 < i && head@[s1 as int] == b' ' && match second_sp {
                    None => forall|k: int| 0 <= k < i && k != s1 ==> spec_is_vchar(head@[k]),
                    Some(s2) => s1 < s2 && s2 < i && head@[s2 as int] == b' '
                        && forall|k: int|
                            0 <= k < i && k != s1 && k != s2 ==> spec_is_vchar(head@[k]),
                },
            },
        decreases req_end - i,
    {
        let b = head[i];
        if b == b' ' {
            match (first_sp, second_sp) {
                (None, _) => {
                    first_sp = Some(i);
                }
                (Some(_), None) => {
                    second_sp = Some(i);
                }
                (Some(_), Some(_)) => {
                    return Err(RejectReason::MalformedHttp);
                }
            }
        } else if !is_vchar(b) {
            return Err(RejectReason::MalformedHttp);
        }
        i += 1;
    }
    let (sp1, sp2) = match (first_sp, second_sp) {
        (Some(s1), Some(s2)) => (s1, s2),
        _ => return Err(RejectReason::MalformedHttp),
    };
    if sp1 == 0 || sp2 <= sp1 + 1 || sp2 + 1 >= req_end {
        return Err(RejectReason::MalformedHttp);
    }
    let mut m: usize = 0;
    while m < sp1
        invariant
            m <= sp1,
        decreases sp1 - m,
    {
        if !is_tchar(head[m]) {
            return Err(RejectReason::MalformedHttp);
        }
        m += 1;
    }
    if !range_eq_array(head, 0, sp1, &METHOD_POST) {
        return Err(RejectReason::BadMethod);
    }
    if !range_eq_array(head, sp2 + 1, req_end, &VERSION_HTTP11) {
        return Err(RejectReason::BadVersion);
    }
    Ok((sp1, sp2))
}

proof fn lemma_subrange_split3(s: Seq<u8>, a: int, b: int, c: int, d: int)
    requires
        0 <= a <= b <= c <= d <= s.len(),
    ensures
        s.subrange(a, d) == s.subrange(a, b) + s.subrange(b, c) + s.subrange(c, d),
{
    assert(s.subrange(a, d) =~= s.subrange(a, b) + s.subrange(b, c) + s.subrange(c, d));
}

proof fn lemma_valid_model_syntax_nonempty(m: Seq<u8>)
    requires
        spec_is_valid_model_syntax(m),
    ensures
        m.len() >= 1,
{
}

proof fn lemma_gemini_target_from_parts(
    head: Seq<u8>,
    t_start: int,
    m_start: int,
    m_end: int,
    t_end: int,
    op_opt: Option<RouteOp>,
)
    requires
        0 <= t_start <= m_start <= m_end <= t_end <= head.len(),
        head.subrange(t_start, m_start) == PREFIX_V1BETA@
            || head.subrange(t_start, m_start) == PREFIX_V1BETA1@,
        head.subrange(m_end, t_end) == spec_gemini_suffix(op_opt),
        spec_is_valid_model_syntax(head.subrange(m_start, m_end)),
    ensures
        spec_valid_gemini_target(
            head.subrange(t_start, t_end),
            head.subrange(m_start, m_end),
            op_opt,
        ),
        spec_target_no_traversal(head.subrange(t_start, t_end)),
{
    hide(spec_is_valid_model_syntax);
    hide(spec_target_no_traversal);
    hide(spec_gemini_suffix);
    lemma_subrange_split3(head, t_start, m_start, m_end, t_end);
    let target = head.subrange(t_start, t_end);
    let model = head.subrange(m_start, m_end);
    assert(spec_valid_gemini_target(target, model, op_opt));
    lemma_valid_target_no_traversal(target, model, op_opt);
}

#[verifier::loop_isolation(false)]
fn lookup_gemini_route(
    cfg: &GateConfig,
    head: &[u8],
    m_start: usize,
    m_end: usize,
    op_opt: Option<RouteOp>,
) -> (res: Result<MatchedTarget, RejectReason>)
    requires
        cfg.wf(),
        m_start < m_end,
        m_end <= head@.len(),
    ensures
        match res {
            Ok(matched) => {
                let model = head@.subrange(m_start as int, m_end as int);
                let entries = spec_route_entries(cfg.spec_routes());
                spec_is_valid_model(model)
                    && match matched {
                        MatchedTarget::Forward { route_id, op } =>
                            op_opt == Some(op)
                                && spec_entries_have_route(
                                    entries, route_id, Protocol::Gemini, model, op,
                                ),
                        MatchedTarget::CountTokens =>
                            op_opt.is_none()
                                && spec_entries_have_model(entries, Protocol::Gemini, model),
                    }
            },
            Err(r) => spec_is_strike(r),
        },
{
    hide(spec_is_valid_model);
    let routes = cfg.routes();
    let n = routes.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == routes@.len(),
        decreases n - i,
    {
        let r = &routes[i];
        if protocol_eq(r.protocol, Protocol::Gemini)
            && range_eq_slice(head, m_start, m_end, r.model.as_slice())
        {
            match op_opt {
                Some(op) => {
                    if route_op_eq(r.op, op) {
                        proof {
                            let entries = spec_route_entries(cfg.spec_routes());
                            assert(spec_route_entry_wf(entries[i as int]));
                            assert(entries[i as int].0 == r.route_id);
                            assert(entries[i as int].1 == Protocol::Gemini);
                            assert(entries[i as int].2 == head@.subrange(m_start as int, m_end as int));
                            assert(entries[i as int].3 == op);
                        }
                        return Ok(MatchedTarget::Forward { route_id: r.route_id, op });
                    }
                }
                None => {
                    proof {
                        let entries = spec_route_entries(cfg.spec_routes());
                        assert(spec_route_entry_wf(entries[i as int]));
                        assert(entries[i as int].1 == Protocol::Gemini);
                        assert(entries[i as int].2 == head@.subrange(m_start as int, m_end as int));
                    }
                    return Ok(MatchedTarget::CountTokens);
                }
            }
        }
        i += 1;
    }
    Err(RejectReason::DisallowedModel)
}

fn match_gemini_target(
    cfg: &GateConfig,
    head: &[u8],
    t_start: usize,
    t_end: usize,
) -> (res: Result<(MatchedTarget, usize, usize), RejectReason>)
    requires
        cfg.wf(),
        t_start < t_end,
        t_end <= head@.len(),
    ensures
        match res {
            Ok((matched, m_start, m_end)) => {
                let target = head@.subrange(t_start as int, t_end as int);
                let model = head@.subrange(m_start as int, m_end as int);
                let entries = spec_route_entries(cfg.spec_routes());
                t_start <= m_start
                    && m_start < m_end
                    && m_end <= t_end
                    && spec_is_valid_model(model)
                    && spec_target_no_traversal(target)
                    && match matched {
                        MatchedTarget::Forward { route_id, op } =>
                            spec_valid_gemini_target(target, model, Some(op))
                                && spec_entries_have_route(
                                    entries, route_id, Protocol::Gemini, model, op,
                                ),
                        MatchedTarget::CountTokens =>
                            spec_valid_gemini_target(target, model, None)
                                && spec_entries_have_model(entries, Protocol::Gemini, model),
                    }
            },
            Err(r) => spec_is_strike(r),
        },
{
    hide(spec_target_no_traversal);
    hide(spec_has_dot_dot);
    hide(spec_is_valid_model_syntax);
    hide(spec_is_valid_model);
    hide(spec_valid_gemini_target);
    hide(spec_gate_config_entries_wf);
    hide(spec_route_entries);
    hide(spec_entries_have_route);
    hide(spec_entries_have_model);
    let t_len = t_end - t_start;
    let p_len: usize = if t_len >= 15 && range_eq_array(head, t_start, t_start + 15, &PREFIX_V1BETA)
    {
        15
    } else if t_len >= 34 && range_eq_array(head, t_start, t_start + 34, &PREFIX_V1BETA1) {
        34
    } else {
        return Err(RejectReason::BadPath);
    };
    let m_start = t_start + p_len;
    let rem = t_end - m_start;
    let (op_opt, s_len): (Option<RouteOp>, usize) =
        if rem >= 30 && range_eq_array(head, t_end - 30, t_end, &SUFFIX_STREAM) {
            (Some(RouteOp::StreamGenerateContent), 30)
        } else if rem >= 16 && range_eq_array(head, t_end - 16, t_end, &SUFFIX_GENERATE) {
            (Some(RouteOp::GenerateContent), 16)
        } else if rem >= 12 && range_eq_array(head, t_end - 12, t_end, &SUFFIX_COUNT) {
            (None, 12)
        } else {
            return Err(RejectReason::BadPath);
        };
    let m_end = t_end - s_len;
    if !is_valid_model_syntax_range(head, m_start, m_end) {
        return Err(RejectReason::BadPath);
    }
    proof {
        lemma_valid_model_syntax_nonempty(head@.subrange(m_start as int, m_end as int));
        lemma_gemini_target_from_parts(
            head@,
            t_start as int,
            m_start as int,
            m_end as int,
            t_end as int,
            op_opt,
        );
    }
    match lookup_gemini_route(cfg, head, m_start, m_end, op_opt) {
        Ok(matched) => Ok((matched, m_start, m_end)),
        Err(reason) => Err(reason),
    }
}

proof fn lemma_headers_partition_empty(head: Seq<u8>, first: int, spans: Seq<HeaderSpan>)
    requires
        spans.len() == 0,
    ensures
        spec_headers_partition(head, first, first, spec_spans_view(spans)),
{
}

proof fn lemma_headers_partition_span_bounds(
    head: Seq<u8>,
    first: int,
    pos: int,
    spans: Seq<HeaderSpan>,
    d: int,
)
    requires
        spec_headers_partition(head, first, pos, spec_spans_view(spans)),
        0 <= d < spans.len(),
    ensures
        spans[d].start < spans[d].colon,
        spans[d].colon <= spans[d].end,
        spans[d].end + 2 <= head.len(),
{
    hide(spec_eq_ignore_ascii_case);
    hide(spec_is_forbidden_header_name);
    let lines = spec_spans_view(spans);
    assert(spec_header_line_valid(head, lines[d].0, lines[d].1, lines[d].2));
}

proof fn lemma_headers_partition_push(
    head: Seq<u8>,
    first: int,
    pos: int,
    spans: Seq<HeaderSpan>,
    new_span: HeaderSpan,
)
    requires
        spec_headers_partition(head, first, pos, spec_spans_view(spans)),
        spans.len() < MAX_HEADERS_COUNT,
        new_span.start == pos,
        spec_header_line_valid(
            head,
            new_span.start as int,
            new_span.colon as int,
            new_span.end as int,
        ),
        forall|k: int|
            0 <= k < spans.len() ==> !spec_eq_ignore_ascii_case(
                #[trigger] head.subrange(spans[k].start as int, spans[k].colon as int),
                head.subrange(new_span.start as int, new_span.colon as int),
            ),
    ensures
        spec_headers_partition(
            head,
            first,
            new_span.end as int + 2,
            spec_spans_view(spans.push(new_span)),
        ),
        spec_spans_view(spans.push(new_span)).len() == spec_spans_view(spans).len() + 1,
        spec_spans_view(spans.push(new_span))[spec_spans_view(spans).len() as int] == (
            new_span.start as int,
            new_span.colon as int,
            new_span.end as int,
        ),
        forall|k: int|
            0 <= k < spec_spans_view(spans).len() ==>
                #[trigger] spec_spans_view(spans.push(new_span))[k] == spec_spans_view(spans)[k],
{
    hide(spec_header_line_valid);
    hide(spec_eq_ignore_ascii_case);
    hide(spec_is_forbidden_header_name);
    let old_lines = spec_spans_view(spans);
    let new_lines = spec_spans_view(spans.push(new_span));
    let n = old_lines.len() as int;
    assert(new_lines.len() == n + 1);
    assert forall|k: int| 0 <= k < n implies #[trigger] new_lines[k] == old_lines[k] by {};
    assert(new_lines[n] == (new_span.start as int, new_span.colon as int, new_span.end as int));
    assert forall|i: int, j: int| 0 <= i < j < new_lines.len() implies
        !spec_eq_ignore_ascii_case(
            #[trigger] head.subrange(new_lines[i].0, new_lines[i].1),
            #[trigger] head.subrange(new_lines[j].0, new_lines[j].1),
        ) by {
        if j < n {
            assert(new_lines[i] == old_lines[i] && new_lines[j] == old_lines[j]);
        } else {
            assert(j == n);
            assert(new_lines[i] == (spans[i].start as int, spans[i].colon as int, spans[i].end as int));
        }
    };
}

/// Parses and validates a complete HTTP/1.1 request head.
///
/// `head` MUST include the terminating `\r\n\r\n` and be `<= MAX_HEADER_BYTES`.
/// Zero guest headers are returned or forwarded.
#[verifier::loop_isolation(false)]
pub fn parse_request_head(cfg: &GateConfig, head: &[u8]) -> (res: Result<ParsedHead, Reject>)
    requires
        cfg.wf(),
    ensures
        match res {
            Ok(parsed) => spec_valid_parsed_head(cfg.spec_routes(), head@, parsed)
                && spec_parsed_content_length(parsed) <= MAX_BODY_BYTES as u64,
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    hide(spec_target_no_traversal);
    hide(spec_no_bare_cr_or_lf);
    hide(spec_has_dot_dot);
    hide(spec_is_valid_model);
    hide(spec_is_valid_model_syntax);
    hide(spec_valid_gemini_target);
    hide(spec_gate_config_entries_wf);
    hide(spec_route_entries);
    hide(spec_entries_have_route);
    hide(spec_entries_have_model);
    hide(spec_request_line_valid);
    hide(spec_eq_ignore_ascii_case);
    hide(spec_is_forbidden_header_name);
    hide(spec_trimmed_span);
    hide(spec_valid_cl_bytes);
    hide(spec_headers_partition);
    hide(spec_header_line_valid);
    hide(spec_valid_host_line);
    hide(spec_valid_cl_line);
    hide(spec_spans_view);
    let n = head.len();
    if n > MAX_HEADER_BYTES {
        return Err(reject(RejectReason::HeaderTooLarge));
    }
    if n < 4
        || head[n - 4] != b'\r'
        || head[n - 3] != b'\n'
        || head[n - 2] != b'\r'
        || head[n - 1] != b'\n'
    {
        return Err(reject(RejectReason::MalformedHttp));
    }
    if !check_strict_crlf(head) {
        return Err(reject(RejectReason::MalformedHttp));
    }

    let req_end = find_crlf(head, 0, n - 4);
    let (sp1, sp2) = match parse_request_line(head, req_end) {
        Ok(pair) => pair,
        Err(reason) => return Err(reject(reason)),
    };
    let (matched, m_start, m_end) = match match_gemini_target(cfg, head, sp1 + 1, sp2) {
        Ok(info) => info,
        Err(reason) => return Err(reject(reason)),
    };

    let first = req_end + 2;
    let limit = n - 2;
    let mut pos = first;
    let mut seen: Vec<HeaderSpan> = Vec::new();
    proof {
        lemma_headers_partition_empty(head@, first as int, seen@);
    }
    let mut saw_host = false;
    let mut content_length: Option<u64> = None;

    while pos < limit
        invariant
            first <= pos <= limit,
            limit == n - 2,
            head@[pos as int - 1] == b'\n',
            spec_headers_partition(head@, first as int, pos as int, spec_spans_view(seen@)),
            saw_host ==> exists|h: int|
                0 <= h < spec_spans_view(seen@).len()
                    && spec_valid_host_line(head@, #[trigger] spec_spans_view(seen@)[h]),
            match content_length {
                None => true,
                Some(cl) => cl <= MAX_BODY_BYTES as u64
                    && exists|c: int|
                        0 <= c < spec_spans_view(seen@).len()
                            && spec_valid_cl_line(head@, #[trigger] spec_spans_view(seen@)[c], cl),
            },
        decreases limit - pos,
    {
        // Because `pos < n - 2`, `head[n - 4] == '\r'`, `head[n - 3] == '\n'`,
        // and `head[pos - 1] == '\n'`, `pos` cannot equal `n - 3`, so `pos <= n - 4`.
        assert(pos <= n - 4);
        let line_end = find_crlf(head, pos, n - 4);
        if line_end == pos {
            return Err(reject(RejectReason::MalformedHttp));
        }
        if seen.len() >= MAX_HEADERS_COUNT {
            return Err(reject(RejectReason::HeaderTooLarge));
        }
        if is_ows(head[pos]) {
            return Err(reject(RejectReason::MalformedHttp));
        }

        let mut colon = pos;
        while colon < line_end && head[colon] != b':'
            invariant
                pos <= colon <= line_end,
                forall|k: int| pos <= k < colon ==> spec_is_tchar(head@[k]),
            decreases line_end - colon,
        {
            if !is_tchar(head[colon]) {
                return Err(reject(RejectReason::MalformedHttp));
            }
            colon += 1;
        }
        if colon == line_end || colon == pos {
            return Err(reject(RejectReason::MalformedHttp));
        }

        if is_forbidden_header(head, pos, colon) {
            return Err(reject(RejectReason::ForbiddenHeader));
        }

        let mut d: usize = 0;
        let seen_len = seen.len();
        while d < seen_len
            invariant
                d <= seen_len,
                seen_len == seen@.len(),
                forall|k: int|
                    0 <= k < d ==> !spec_eq_ignore_ascii_case(
                        #[trigger] head@.subrange(seen@[k].start as int, seen@[k].colon as int),
                        head@.subrange(pos as int, colon as int),
                    ),
            decreases seen_len - d,
        {
            let prev = seen[d];
            proof {
                lemma_headers_partition_span_bounds(
                    head@,
                    first as int,
                    pos as int,
                    seen@,
                    d as int,
                );
            }
            if ranges_eq_icase(head, prev.start, prev.colon, pos, colon) {
                return Err(reject(RejectReason::DuplicateHeader));
            }
            d += 1;
        }

        let mut v = colon + 1;
        while v < line_end
            invariant
                colon + 1 <= v <= line_end,
                forall|k: int| colon + 1 <= k < v ==> spec_is_field_byte(head@[k]),
            decreases line_end - v,
        {
            if !is_field_byte(head[v]) {
                return Err(reject(RejectReason::MalformedHttp));
            }
            v += 1;
        }

        let (vs, ve) = trim_ows(head, colon + 1, line_end);
        let is_host = range_eq_icase_array(head, pos, colon, &HDR_HOST);
        let is_cl = range_eq_icase_array(head, pos, colon, &HDR_CONTENT_LENGTH);
        if is_host {
            if vs == ve {
                return Err(reject(RejectReason::MissingHost));
            }
            let mut hv = vs;
            while hv < ve
                invariant
                    vs <= hv <= ve,
                    forall|k: int| vs <= k < hv ==> !spec_is_ows(head@[k]),
                decreases ve - hv,
            {
                if is_ows(head[hv]) {
                    return Err(reject(RejectReason::MalformedHttp));
                }
                hv += 1;
            }
            saw_host = true;
        } else if is_cl {
            match parse_content_length(head, vs, ve) {
                Ok(cl) => {
                    content_length = Some(cl);
                }
                Err(reason) => return Err(reject(reason)),
            }
        }

        let new_span = HeaderSpan { start: pos, colon, end: line_end };
        proof {
            let old_lines = spec_spans_view(seen@);
            let new_lines = spec_spans_view(seen@.push(new_span));
            let idx = old_lines.len() as int;
            assert(spec_header_line_valid(head@, pos as int, colon as int, line_end as int)) by {
                reveal(spec_header_line_valid);
            };
            lemma_headers_partition_push(head@, first as int, pos as int, seen@, new_span);
            if is_host {
                assert(spec_valid_host_line(head@, new_lines[idx])) by {
                    reveal(spec_valid_host_line);
                    assert(spec_trimmed_span(
                        head@,
                        new_lines[idx].1 + 1,
                        new_lines[idx].2,
                        vs as int,
                        ve as int,
                    ));
                };
            } else if saw_host {
                let h = choose|h: int|
                    0 <= h < old_lines.len() && spec_valid_host_line(head@, #[trigger] old_lines[h]);
                assert(new_lines[h] == old_lines[h]);
                assert(spec_valid_host_line(head@, new_lines[h]));
            }
            if !is_host && is_cl {
                if let Some(cl) = content_length {
                    assert(spec_valid_cl_line(head@, new_lines[idx], cl)) by {
                        reveal(spec_valid_cl_line);
                        assert(spec_trimmed_span(
                            head@,
                            new_lines[idx].1 + 1,
                            new_lines[idx].2,
                            vs as int,
                            ve as int,
                        ));
                    };
                }
            } else if let Some(cl) = content_length {
                let c = choose|c: int|
                    0 <= c < old_lines.len()
                        && spec_valid_cl_line(head@, #[trigger] old_lines[c], cl);
                assert(new_lines[c] == old_lines[c]);
                assert(spec_valid_cl_line(head@, new_lines[c], cl));
            }
        }
        seen.push(new_span);
        pos = line_end + 2;
    }

    if !saw_host {
        return Err(reject(RejectReason::MissingHost));
    }
    let cl = match content_length {
        Some(v) => v,
        None => return Err(reject(RejectReason::BadContentLength)),
    };

    let parsed = match matched {
        MatchedTarget::Forward { route_id, op } => ParsedHead::Forward {
            route_id,
            protocol: Protocol::Gemini,
            op,
            content_length: cl,
        },
        MatchedTarget::CountTokens => ParsedHead::CountTokens {
            protocol: Protocol::Gemini,
            content_length: cl,
        },
    };
    proof {
        let model = head@.subrange(m_start as int, m_end as int);
        let lines = spec_spans_view(seen@);
        assert(spec_valid_parsed_head_witness(
            spec_route_entries(cfg.spec_routes()),
            head@,
            parsed,
            sp1 as int,
            sp2 as int,
            req_end as int,
            model,
            lines,
        ));
    }
    let _ = (m_start, m_end);
    Ok(parsed)
}

} // verus!
