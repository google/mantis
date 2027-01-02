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

//! Shared constants, configuration types, and trusted specification predicates.
//!
//! This module is part of the human-reviewed specification TCB; keep all
//! definitions small, explicit, and free of hidden defaults.
//!
//! # Trusted specification TCB inventory
//!
//! Reviewing `specs.rs` alone is not sufficient: the human-reviewed TCB spans
//! the public `spec fn` definitions and `pub fn` `requires`/`ensures` contracts
//! across the following modules (plus any codec modules added later):
//!
//! - `specs.rs`: shared constants; `spec_is_strike`, `Reject::wf`;
//!   ASCII/model/key-path/config predicates (`spec_is_ascii_digit`,
//!   `spec_is_ascii_alpha`, `spec_is_ascii_alnum`, `spec_ascii_lower`,
//!   `spec_eq_ignore_ascii_case`, `spec_is_model_char`, `spec_has_dot_dot`,
//!   `spec_is_valid_model_syntax`, `spec_is_valid_model`,
//!   `spec_is_key_path_char`, `spec_is_plain_key_path`,
//!   `spec_is_sanitized_key_path`, `spec_sanitize_key_path`,
//!   `spec_input_token_cap_wf`, `spec_route_entry_wf`,
//!   `spec_gate_config_entries_wf`, `spec_route_entries`, `spec_route_wf`,
//!   `spec_gate_config_wf`, `spec_entries_have_route`,
//!   `spec_entries_have_model`); HTTP/target/decimal predicates (`spec_is_ows`,
//!   `spec_is_vchar`, `spec_is_field_byte`, `spec_is_tchar`,
//!   `spec_is_forbidden_header_name`, `spec_ends_with_crlf_crlf`,
//!   `spec_no_bare_cr_or_lf`, `spec_target_no_traversal` [redundant corollary
//!   of `spec_valid_gemini_target`, proved by
//!   `framing::lemma_valid_target_no_traversal`], `spec_gemini_suffix`,
//!   `spec_valid_gemini_target`, `spec_decimal_value`); accounting predicates
//!   (`spec_min_u64`, `spec_max_u64`, `spec_max_settle_tokens`,
//!   `spec_ceil_div_ppm`, `spec_usage_in_bounds`, `spec_complete_charge`,
//!   `spec_incomplete_charge`); and `GateConfig::{spec_routes,
//!   spec_input_token_cap, wf}`. Note that the lower section of `specs.rs`
//!   (`GateConfig::new`/accessors, `sanitize_key_path`, and ASCII/byte helpers)
//!   is verified executable code, not trusted specification.
//! - `framing.rs`: `spec_trimmed_span`, `spec_header_line_valid`,
//!   `spec_valid_host_line`, `spec_valid_cl_bytes`, `spec_valid_cl_line`,
//!   `spec_headers_partition`, `spec_request_line_valid`,
//!   `spec_parsed_content_length`, `spec_parsed_target_matches`,
//!   `spec_valid_parsed_head_witness`, `spec_valid_parsed_head_for_entries`,
//!   `spec_valid_parsed_head`, and `parse_request_head`'s contract.
//! - `ledger.rs`: `spec_ledger_config_wf`, `spec_tripwire_rank`,
//!   `spec_arm_step`, `spec_reject_tripwire_step`, `spec_clamp_req_out`,
//!   `spec_reserve_decision`, `spec_sum_leases`, `spec_latches_kept`,
//!   `spec_monotonic_step`, `spec_slots_kept_except`, `spec_slots_kept`,
//!   `spec_deny_pause_ok`, `BudgetLedger::spec_public_invariants`,
//!   `BudgetLedger::wf`, `BudgetLedger`'s `pub closed spec fn` state observers
//!   (`spec_cfg`, `spec_seq`, `spec_next_req_id`, `spec_settled_charged`,
//!   `spec_observed_tokens`, `spec_observed_prompt_tokens`,
//!   `spec_observed_output_tokens`, `spec_observed_reasoning_tokens`,
//!   `spec_observed_cached_tokens`, `spec_estimated_debit_tokens`,
//!   `spec_reserved`, `spec_reserved_calls`, `spec_active_body_bytes`,
//!   `spec_in_flight`, `spec_llm_calls`, `spec_attempts`, `spec_tool_calls`,
//!   `spec_refusals`, `spec_unmetered_disconnects`, `spec_strikes`,
//!   `spec_non_strike_count`, `spec_non_strike_aborted`, `spec_tripwire`,
//!   `spec_pause_trigger`, `spec_auth_failed`, `spec_is_final`,
//!   `spec_has_slot`, `spec_has_unreserved_slot`, `spec_has_lease`,
//!   `spec_lease_info`), and the
//!   `requires`/`ensures` contracts on `BudgetLedger`'s `pub fn` methods.
//!
//! `witnesses.rs` provides concrete positive/negative non-vacuity examples (not
//! arbitrary-history proofs); multi-step monotonicity and `req_id` non-reuse
//! follow by composing `ledger::spec_monotonic_step` via
//! `ledger::lemma_monotonic_step_transitive` and
//! `ledger::lemma_retired_req_id_never_reused`.

// Explicit `[b'...']` arrays avoid `ByteStr` spec-indexing differences in Verus.
#![allow(clippy::byte_char_slices)]

use vstd::prelude::*;

verus! {

// ---- Shared protocol and resource constants ----

pub const MAX_HEADER_BYTES: usize = 16_384;
pub const MAX_HEADERS_COUNT: usize = 64;
pub const MAX_BODY_BYTES: usize = 16_777_216;
pub const MAX_APPROVED_BODY_BYTES: usize = 18_874_368;
pub const MAX_IN_FLIGHT: usize = 8;
pub const MAX_STREAMS: usize = 16;
pub const MAX_JSON_DEPTH: usize = 64;
pub const MAX_JSON_TOKENS: usize = 200_000;
pub const MAX_OBJECT_KEYS: usize = 1_024;
pub const MAX_KEY_BYTES: usize = 1_024;
pub const MAX_INLINE_DATA_B64_BYTES: usize = 4_194_304;
pub const MAX_INLINE_IMAGES: usize = 16;
pub const MAX_THOUGHT_SIGNATURE_BYTES: usize = 1_048_576;
pub const MAX_SSE_EVENT_BYTES: usize = 2_097_152;
pub const MAX_NONSTREAM_RESP_BYTES: usize = 8_388_608;
pub const MAX_FWD_CHUNK_BYTES: usize = 65_536;
pub const MAX_ROUTES: usize = 64;
pub const MAX_SEEN_TOOL_IDS: usize = 256;

pub const MAX_RETRY_AFTER_SECS: u32 = 300;
pub const TRIPWIRE_MAX_REJECTS: u32 = 5;

pub const MAX_ACTIVE_BODY_BYTES: u64 = 67_108_864;
pub const MAX_OUTPUT_TOKENS: u64 = 65_536;
pub const MIN_OUTPUT_TOKENS: u64 = 256;
pub const IMAGE_EST_TOKENS: u64 = 2_048;
pub const MAX_USAGE_FIELD_TOKENS: u64 = 1_000_000_000;
pub const MAX_CALL_LIMIT: u64 = 1_000_000;
pub const MAX_ATTEMPT_LIMIT: u64 = 1_000_064;
pub const MAX_TOKEN_LIMIT: u64 = 1_000_000_000_000;
pub const MAX_TIMEOUT_MS: u64 = 21_600_000;
pub const MAX_AUDIT_RECORDS: u64 = 10_000;
pub const MAX_AUDIT_BYTES: u64 = 16_777_216;
pub const HEADER_READ_TIMEOUT_MS: u64 = 10_000;
pub const REQUEST_READ_TIMEOUT_MS: u64 = 30_000;
pub const CACHE_DISCOUNT_SCALE: u64 = 1_000_000;

// ---- Fixed ASCII literals (explicit byte arrays for direct Verus indexing) ----

// "gemini-3.1-flash-lite-image"
pub const EXCLUDED_MODEL_BYTES: [u8; 27] = [
    b'g', b'e', b'm', b'i', b'n', b'i', b'-', b'3', b'.', b'1', b'-', b'f', b'l', b'a', b's',
    b'h', b'-', b'l', b'i', b't', b'e', b'-', b'i', b'm', b'a', b'g', b'e',
];
// "<invalid>"
pub const INVALID_KEY_PATH_BYTES: [u8; 9] = [
    b'<', b'i', b'n', b'v', b'a', b'l', b'i', b'd', b'>',
];
// "POST"
pub const METHOD_POST: [u8; 4] = [b'P', b'O', b'S', b'T'];
// "HTTP/1.1"
pub const VERSION_HTTP11: [u8; 8] = [b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1'];
// "/v1beta/models/"
pub const PREFIX_V1BETA: [u8; 15] = [
    b'/', b'v', b'1', b'b', b'e', b't', b'a', b'/', b'm', b'o', b'd', b'e', b'l', b's', b'/',
];
// "/v1beta1/publishers/google/models/"
pub const PREFIX_V1BETA1: [u8; 34] = [
    b'/', b'v', b'1', b'b', b'e', b't', b'a', b'1', b'/', b'p', b'u', b'b', b'l', b'i', b's',
    b'h', b'e', b'r', b's', b'/', b'g', b'o', b'o', b'g', b'l', b'e', b'/', b'm', b'o', b'd',
    b'e', b'l', b's', b'/',
];
// ":streamGenerateContent?alt=sse"
pub const SUFFIX_STREAM: [u8; 30] = [
    b':', b's', b't', b'r', b'e', b'a', b'm', b'G', b'e', b'n', b'e', b'r', b'a', b't', b'e',
    b'C', b'o', b'n', b't', b'e', b'n', b't', b'?', b'a', b'l', b't', b'=', b's', b's', b'e',
];
// ":generateContent"
pub const SUFFIX_GENERATE: [u8; 16] = [
    b':', b'g', b'e', b'n', b'e', b'r', b'a', b't', b'e', b'C', b'o', b'n', b't', b'e', b'n',
    b't',
];
// ":countTokens"
pub const SUFFIX_COUNT: [u8; 12] = [
    b':', b'c', b'o', b'u', b'n', b't', b'T', b'o', b'k', b'e', b'n', b's',
];
// "host"
pub const HDR_HOST: [u8; 4] = [b'h', b'o', b's', b't'];
// "content-length"
pub const HDR_CONTENT_LENGTH: [u8; 14] = [
    b'c', b'o', b'n', b't', b'e', b'n', b't', b'-', b'l', b'e', b'n', b'g', b't', b'h',
];
// "transfer-encoding"
pub const HDR_TRANSFER_ENCODING: [u8; 17] = [
    b't', b'r', b'a', b'n', b's', b'f', b'e', b'r', b'-', b'e', b'n', b'c', b'o', b'd', b'i',
    b'n', b'g',
];
// "content-encoding"
pub const HDR_CONTENT_ENCODING: [u8; 16] = [
    b'c', b'o', b'n', b't', b'e', b'n', b't', b'-', b'e', b'n', b'c', b'o', b'd', b'i', b'n',
    b'g',
];
// "upgrade"
pub const HDR_UPGRADE: [u8; 7] = [b'u', b'p', b'g', b'r', b'a', b'd', b'e'];
// "expect"
pub const HDR_EXPECT: [u8; 6] = [b'e', b'x', b'p', b'e', b'c', b't'];

// ---- Public configuration and rejection types ----

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Protocol {
    Gemini,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Gemini => "gemini",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum RouteOp {
    StreamGenerateContent,
    GenerateContent,
}

impl RouteOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            RouteOp::StreamGenerateContent => "stream_generate_content",
            RouteOp::GenerateContent => "generate_content",
        }
    }

    pub fn expected_ct_kind(&self) -> (res: u8)
        ensures
            match *self {
                RouteOp::StreamGenerateContent => res == 1,
                RouteOp::GenerateContent => res == 2,
            },
    {
        match self {
            RouteOp::StreamGenerateContent => 1,
            RouteOp::GenerateContent => 2,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ServiceTier {
    Flex,
    Priority,
    Standard,
}

impl ServiceTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            ServiceTier::Flex => "flex",
            ServiceTier::Priority => "priority",
            ServiceTier::Standard => "standard",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum HarmCategory {
    DangerousContent,
    HateSpeech,
    Harassment,
    SexuallyExplicit,
    CivicIntegrity,
}

impl HarmCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            HarmCategory::DangerousContent => "HARM_CATEGORY_DANGEROUS_CONTENT",
            HarmCategory::HateSpeech => "HARM_CATEGORY_HATE_SPEECH",
            HarmCategory::Harassment => "HARM_CATEGORY_HARASSMENT",
            HarmCategory::SexuallyExplicit => "HARM_CATEGORY_SEXUALLY_EXPLICIT",
            HarmCategory::CivicIntegrity => "HARM_CATEGORY_CIVIC_INTEGRITY",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum HarmThreshold {
    BlockNone,
    BlockOnlyHigh,
    BlockMediumAndAbove,
    BlockLowAndAbove,
    Off,
}

impl HarmThreshold {
    pub fn as_str(&self) -> &'static str {
        match self {
            HarmThreshold::BlockNone => "BLOCK_NONE",
            HarmThreshold::BlockOnlyHigh => "BLOCK_ONLY_HIGH",
            HarmThreshold::BlockMediumAndAbove => "BLOCK_MEDIUM_AND_ABOVE",
            HarmThreshold::BlockLowAndAbove => "BLOCK_LOW_AND_ABOVE",
            HarmThreshold::Off => "OFF",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct SafetySetting {
    pub category: HarmCategory,
    pub threshold: HarmThreshold,
}

pub struct RouteSpec {
    pub route_id: u16,
    pub protocol: Protocol,
    pub model: Vec<u8>,
    pub op: RouteOp,
    pub retryable_401: bool,
    pub supports_xhigh: bool,
    pub service_tier: Option<ServiceTier>,
    pub safety_settings: Vec<SafetySetting>,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ConfigError {
    EmptyRoutes,
    TooManyRoutes,
    DuplicateRouteId,
    DuplicateRouteKey,
    InvalidModel,
    TooManySafetySettings,
    InvalidLimit,
    InvalidCacheDiscount,
    InvalidTimeout,
}

impl ConfigError {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConfigError::EmptyRoutes => "empty_routes",
            ConfigError::TooManyRoutes => "too_many_routes",
            ConfigError::DuplicateRouteId => "duplicate_route_id",
            ConfigError::DuplicateRouteKey => "duplicate_route_key",
            ConfigError::InvalidModel => "invalid_model",
            ConfigError::TooManySafetySettings => "too_many_safety_settings",
            ConfigError::InvalidLimit => "invalid_limit",
            ConfigError::InvalidCacheDiscount => "invalid_cache_discount",
            ConfigError::InvalidTimeout => "invalid_timeout",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum RejectReason {
    BadMethod,
    BadVersion,
    BadPath,
    DisallowedModel,
    HeaderTooLarge,
    MalformedHttp,
    DuplicateHeader,
    ForbiddenHeader,
    MissingHost,
    BadContentLength,
    BodyTooLarge,
    MalformedJson,
    DuplicateJsonKey,
    JsonLimitExceeded,
    UnknownField,
    ForbiddenField,
    ForbiddenTool,
    ForbiddenSchemaRef,
    InvalidFieldValue,
    OutputTooLarge,
    InputTokenCap,
}

pub open spec fn spec_is_strike(reason: RejectReason) -> bool {
    match reason {
        RejectReason::InputTokenCap => false,
        _ => true,
    }
}

impl RejectReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            RejectReason::BadMethod => "bad_method",
            RejectReason::BadVersion => "bad_version",
            RejectReason::BadPath => "bad_path",
            RejectReason::DisallowedModel => "disallowed_model",
            RejectReason::HeaderTooLarge => "header_too_large",
            RejectReason::MalformedHttp => "malformed_http",
            RejectReason::DuplicateHeader => "duplicate_header",
            RejectReason::ForbiddenHeader => "forbidden_header",
            RejectReason::MissingHost => "missing_host",
            RejectReason::BadContentLength => "bad_content_length",
            RejectReason::BodyTooLarge => "body_too_large",
            RejectReason::MalformedJson => "malformed_json",
            RejectReason::DuplicateJsonKey => "duplicate_json_key",
            RejectReason::JsonLimitExceeded => "json_limit_exceeded",
            RejectReason::UnknownField => "unknown_field",
            RejectReason::ForbiddenField => "forbidden_field",
            RejectReason::ForbiddenTool => "forbidden_tool",
            RejectReason::ForbiddenSchemaRef => "forbidden_schema_ref",
            RejectReason::InvalidFieldValue => "invalid_field_value",
            RejectReason::OutputTooLarge => "output_too_large",
            RejectReason::InputTokenCap => "input_token_cap",
        }
    }

    #[allow(clippy::match_like_matches_macro)]
    pub fn is_strike(&self) -> (res: bool)
        ensures
            res == spec_is_strike(*self),
    {
        match self {
            RejectReason::InputTokenCap => false,
            _ => true,
        }
    }
}

pub struct Reject {
    pub reason: RejectReason,
    pub key_path: Vec<u8>,
}

impl Reject {
    pub open spec fn wf(&self) -> bool {
        spec_is_sanitized_key_path(self.key_path@)
    }
}

// ---- TCB specification predicates: ASCII, models, key paths, and config ----

pub open spec fn spec_is_ascii_digit(b: u8) -> bool {
    b'0' <= b && b <= b'9'
}

pub open spec fn spec_is_ascii_alpha(b: u8) -> bool {
    (b'A' <= b && b <= b'Z') || (b'a' <= b && b <= b'z')
}

pub open spec fn spec_is_ascii_alnum(b: u8) -> bool {
    spec_is_ascii_alpha(b) || spec_is_ascii_digit(b)
}

pub open spec fn spec_ascii_lower(b: u8) -> u8 {
    if b'A' <= b && b <= b'Z' {
        (b + 32) as u8
    } else {
        b
    }
}

pub open spec fn spec_eq_ignore_ascii_case(a: Seq<u8>, b: Seq<u8>) -> bool {
    a.len() == b.len()
        && forall|i: int| 0 <= i < a.len() ==> spec_ascii_lower(a[i]) == spec_ascii_lower(b[i])
}

pub open spec fn spec_is_model_char(b: u8) -> bool {
    spec_is_ascii_alnum(b) || b == b'.' || b == b'_' || b == b'-'
}

pub open spec fn spec_has_dot_dot(s: Seq<u8>) -> bool {
    exists|i: int| 0 <= i < s.len() - 1 && #[trigger] s[i] == b'.' && s[i + 1] == b'.'
}

pub open spec fn spec_is_valid_model_syntax(m: Seq<u8>) -> bool {
    1 <= m.len()
        && m.len() <= 128
        && spec_is_ascii_alnum(m[0])
        && (forall|i: int| 0 <= i < m.len() ==> spec_is_model_char(m[i]))
        && !spec_has_dot_dot(m)
}

pub open spec fn spec_is_valid_model(m: Seq<u8>) -> bool {
    spec_is_valid_model_syntax(m) && m != EXCLUDED_MODEL_BYTES@
}

pub open spec fn spec_is_key_path_char(b: u8) -> bool {
    spec_is_ascii_alnum(b) || b == b'_' || b == b'.' || b == b'[' || b == b']'
}

pub open spec fn spec_is_plain_key_path(s: Seq<u8>) -> bool {
    1 <= s.len()
        && s.len() <= 64
        && forall|i: int| 0 <= i < s.len() ==> spec_is_key_path_char(s[i])
}

pub open spec fn spec_is_sanitized_key_path(s: Seq<u8>) -> bool {
    s.len() == 0 || spec_is_plain_key_path(s) || s == INVALID_KEY_PATH_BYTES@
}

pub open spec fn spec_sanitize_key_path(raw: Seq<u8>) -> Seq<u8> {
    if raw.len() == 0 || spec_is_plain_key_path(raw) {
        raw
    } else {
        INVALID_KEY_PATH_BYTES@
    }
}

pub open spec fn spec_input_token_cap_wf(cap: Option<u64>) -> bool {
    match cap {
        None => true,
        Some(v) => 1 <= v && v <= MAX_TOKEN_LIMIT,
    }
}

pub open spec fn spec_route_entry_wf(entry: (u16, Protocol, Seq<u8>, RouteOp, nat)) -> bool {
    spec_is_valid_model(entry.2) && entry.4 <= 8
}

pub open spec fn spec_gate_config_entries_wf(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    input_token_cap: Option<u64>,
) -> bool {
    spec_input_token_cap_wf(input_token_cap)
        && 1 <= entries.len()
        && entries.len() <= MAX_ROUTES
        && (forall|i: int| 0 <= i < entries.len() ==> spec_route_entry_wf(#[trigger] entries[i]))
        && (forall|i: int, j: int|
            0 <= i < j < entries.len() ==> (#[trigger] entries[i]).0 != (#[trigger] entries[j]).0
                && !(entries[i].1 == entries[j].1
                    && entries[i].2 == entries[j].2
                    && entries[i].3 == entries[j].3))
}

pub open spec fn spec_route_entries(
    routes: Seq<RouteSpec>,
) -> Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)> {
    Seq::new(routes.len(), |i: int| (
        routes[i].route_id,
        routes[i].protocol,
        routes[i].model@,
        routes[i].op,
        routes[i].safety_settings@.len(),
    ))
}

pub open spec fn spec_route_wf(r: RouteSpec) -> bool {
    spec_is_valid_model(r.model@) && r.safety_settings@.len() <= 8
}

pub open spec fn spec_gate_config_wf(
    routes: Seq<RouteSpec>,
    input_token_cap: Option<u64>,
) -> bool {
    spec_gate_config_entries_wf(spec_route_entries(routes), input_token_cap)
}

pub open spec fn spec_entries_have_route(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    route_id: u16,
    protocol: Protocol,
    model: Seq<u8>,
    op: RouteOp,
) -> bool {
    exists|i: int|
        0 <= i < entries.len()
            && (#[trigger] entries[i]).0 == route_id
            && entries[i].1 == protocol
            && entries[i].2 == model
            && entries[i].3 == op
}

pub open spec fn spec_entries_have_model(
    entries: Seq<(u16, Protocol, Seq<u8>, RouteOp, nat)>,
    protocol: Protocol,
    model: Seq<u8>,
) -> bool {
    exists|i: int|
        0 <= i < entries.len()
            && (#[trigger] entries[i]).1 == protocol
            && entries[i].2 == model
}

// ---- TCB specification predicates: HTTP/1.1 framing & Gemini targets ----

pub open spec fn spec_is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

pub open spec fn spec_is_vchar(b: u8) -> bool {
    0x21 <= b && b <= 0x7e
}

pub open spec fn spec_is_field_byte(b: u8) -> bool {
    (0x20 <= b && b <= 0x7e) || b == b'\t'
}

/// RFC 9110 section 5.6.2 token character (`tchar`).
pub open spec fn spec_is_tchar(b: u8) -> bool {
    spec_is_ascii_alnum(b)
        || b == b'!' || b == b'#' || b == b'$' || b == b'%' || b == b'&'
        || b == b'\'' || b == b'*' || b == b'+' || b == b'-' || b == b'.'
        || b == b'^' || b == b'_' || b == b'`' || b == b'|' || b == b'~'
}

pub open spec fn spec_is_forbidden_header_name(name: Seq<u8>) -> bool {
    spec_eq_ignore_ascii_case(name, HDR_TRANSFER_ENCODING@)
        || spec_eq_ignore_ascii_case(name, HDR_CONTENT_ENCODING@)
        || spec_eq_ignore_ascii_case(name, HDR_UPGRADE@)
        || spec_eq_ignore_ascii_case(name, HDR_EXPECT@)
}

pub open spec fn spec_ends_with_crlf_crlf(s: Seq<u8>) -> bool {
    s.len() >= 4
        && s[s.len() - 4] == b'\r'
        && s[s.len() - 3] == b'\n'
        && s[s.len() - 2] == b'\r'
        && s[s.len() - 1] == b'\n'
}

pub open spec fn spec_no_bare_cr_or_lf(s: Seq<u8>) -> bool {
    forall|i: int|
        0 <= i < s.len() ==> (
            (#[trigger] s[i] == b'\r' ==> i + 1 < s.len() && s[i + 1] == b'\n')
                && (s[i] == b'\n' ==> i > 0 && s[i - 1] == b'\r')
        )
}

pub open spec fn spec_target_no_traversal(target: Seq<u8>) -> bool {
    !spec_has_dot_dot(target)
        && (forall|i: int| 0 <= i < target.len() ==> target[i] != b'%' && target[i] != b'\\')
        && (forall|i: int|
            0 <= i < target.len() - 1 ==> !(#[trigger] target[i] == b'/' && target[i + 1] == b'/'))
        && (forall|i: int|
            0 <= i < target.len() - 1 ==> !(
                #[trigger] target[i] == b'?' && spec_ascii_lower(target[i + 1]) == b'k'
            ))
        && (forall|i: int|
            0 <= i < target.len() - 9 ==> !(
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
            ))
}

pub open spec fn spec_gemini_suffix(op: Option<RouteOp>) -> Seq<u8> {
    match op {
        Some(RouteOp::StreamGenerateContent) => SUFFIX_STREAM@,
        Some(RouteOp::GenerateContent) => SUFFIX_GENERATE@,
        None => SUFFIX_COUNT@,
    }
}

/// `op == None` denotes `:countTokens`; `Some(op)` denotes a forwardable route.
pub open spec fn spec_valid_gemini_target(
    target: Seq<u8>,
    model: Seq<u8>,
    op: Option<RouteOp>,
) -> bool {
    spec_is_valid_model_syntax(model)
        && (target == PREFIX_V1BETA@ + model + spec_gemini_suffix(op)
            || target == PREFIX_V1BETA1@ + model + spec_gemini_suffix(op))
}

pub open spec fn spec_decimal_value(s: Seq<u8>) -> nat
    decreases s.len(),
{
    if s.len() == 0 {
        0
    } else {
        spec_decimal_value(s.subrange(0, s.len() - 1)) * 10
            + ((s[s.len() - 1] - b'0') as nat)
    }
}

// ---- TCB specification predicates: ledger charging arithmetic ----

pub open spec fn spec_min_u64(a: u64, b: u64) -> u64 {
    if a <= b { a } else { b }
}

pub open spec fn spec_max_u64(a: u64, b: u64) -> u64 {
    if a >= b { a } else { b }
}

pub open spec fn spec_max_settle_tokens() -> u64 {
    4_000_000_000u64
}

pub open spec fn spec_ceil_div_ppm(cached: u64, ppm: u64) -> int {
    ((cached as int) * (ppm as int) + (CACHE_DISCOUNT_SCALE as int) - 1)
        / (CACHE_DISCOUNT_SCALE as int)
}

pub open spec fn spec_usage_in_bounds(
    prompt: u64,
    output: u64,
    reasoning: u64,
    cached: u64,
    total: u64,
) -> bool {
    prompt <= 2 * MAX_USAGE_FIELD_TOKENS
        && output <= 2 * MAX_USAGE_FIELD_TOKENS
        && reasoning <= MAX_USAGE_FIELD_TOKENS
        && cached <= MAX_USAGE_FIELD_TOKENS
        && total <= 4 * MAX_USAGE_FIELD_TOKENS
}

pub open spec fn spec_complete_charge(
    prompt: u64,
    output: u64,
    cached_content: u64,
    total: u64,
    ppm: u64,
) -> int {
    let count = spec_max_u64(total, (prompt + output) as u64);
    let cached = spec_min_u64(cached_content, spec_min_u64(prompt, count));
    (count as int - cached as int) + spec_ceil_div_ppm(cached, ppm)
}

pub open spec fn spec_incomplete_charge(observed_total: u64, est: u64) -> u64 {
    spec_max_u64(spec_min_u64(observed_total, spec_max_settle_tokens()), est)
}

// ---- Verified ASCII / byte helpers and GateConfig ----

#[allow(clippy::manual_range_contains)]
pub(crate) fn is_ascii_digit(b: u8) -> (res: bool)
    ensures
        res == spec_is_ascii_digit(b),
{
    b >= b'0' && b <= b'9'
}

#[allow(clippy::manual_range_contains)]
pub(crate) fn is_ascii_alnum(b: u8) -> (res: bool)
    ensures
        res == spec_is_ascii_alnum(b),
{
    (b >= b'A' && b <= b'Z') || (b >= b'a' && b <= b'z') || (b >= b'0' && b <= b'9')
}

pub(crate) fn is_model_char(b: u8) -> (res: bool)
    ensures
        res == spec_is_model_char(b),
{
    is_ascii_alnum(b) || b == b'.' || b == b'_' || b == b'-'
}

fn is_key_path_char(b: u8) -> (res: bool)
    ensures
        res == spec_is_key_path_char(b),
{
    is_ascii_alnum(b) || b == b'_' || b == b'.' || b == b'[' || b == b']'
}

pub(crate) fn protocol_eq(a: Protocol, b: Protocol) -> (res: bool)
    ensures
        res == (a == b),
{
    match (a, b) {
        (Protocol::Gemini, Protocol::Gemini) => true,
    }
}

#[allow(clippy::match_like_matches_macro)]
pub(crate) fn route_op_eq(a: RouteOp, b: RouteOp) -> (res: bool)
    ensures
        res == (a == b),
{
    match (a, b) {
        (RouteOp::StreamGenerateContent, RouteOp::StreamGenerateContent) => true,
        (RouteOp::GenerateContent, RouteOp::GenerateContent) => true,
        _ => false,
    }
}

#[verifier::loop_isolation(false)]
pub(crate) fn range_eq_slice(buf: &[u8], start: usize, end: usize, other: &[u8]) -> (res: bool)
    requires
        start <= end,
        end <= buf@.len(),
    ensures
        res == (buf@.subrange(start as int, end as int) == other@),
{
    let len = end - start;
    if len != other.len() {
        return false;
    }
    let mut i: usize = 0;
    while i < len
        invariant
            i <= len,
            len == end - start,
            len == other@.len(),
            forall|k: int| 0 <= k < i ==> buf@[start as int + k] == other@[k],
        decreases len - i,
    {
        if buf[start + i] != other[i] {
            assert(buf@.subrange(start as int, end as int)[i as int] != other@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(buf@.subrange(start as int, end as int) =~= other@);
    true
}

#[verifier::loop_isolation(false)]
pub(crate) fn range_eq_array<const N: usize>(
    buf: &[u8],
    start: usize,
    end: usize,
    pat: &[u8; N],
) -> (res: bool)
    requires
        start <= end,
        end <= buf@.len(),
    ensures
        res == (buf@.subrange(start as int, end as int) == pat@),
{
    let len = end - start;
    if len != N {
        assert(buf@.subrange(start as int, end as int).len() != pat@.len());
        return false;
    }
    let mut i: usize = 0;
    while i < N
        invariant
            i <= N,
            len == N,
            len == end - start,
            forall|k: int| 0 <= k < i ==> buf@[start as int + k] == pat@[k],
        decreases N - i,
    {
        if buf[start + i] != pat[i] {
            assert(buf@.subrange(start as int, end as int)[i as int] != pat@[i as int]);
            return false;
        }
        i += 1;
    }
    assert(buf@.subrange(start as int, end as int) =~= pat@);
    true
}

#[verifier::loop_isolation(false)]
pub(crate) fn is_valid_model_syntax_range(buf: &[u8], start: usize, end: usize) -> (res: bool)
    requires
        start <= end,
        end <= buf@.len(),
    ensures
        res == spec_is_valid_model_syntax(buf@.subrange(start as int, end as int)),
{
    let len = end - start;
    if len == 0 || len > 128 {
        return false;
    }
    if !is_ascii_alnum(buf[start]) {
        return false;
    }
    let mut i: usize = 1;
    while i < len
        invariant
            1 <= i <= len,
            len == end - start,
            forall|k: int|
                0 <= k < i ==> spec_is_model_char(
                    #[trigger] buf@.subrange(start as int, end as int)[k],
                ),
            forall|k: int|
                0 <= k < i - 1 ==> !(
                    #[trigger] buf@.subrange(start as int, end as int)[k] == b'.'
                        && buf@.subrange(start as int, end as int)[k + 1] == b'.'
                ),
        decreases len - i,
    {
        let b = buf[start + i];
        if !is_model_char(b) {
            assert(!spec_is_model_char(buf@.subrange(start as int, end as int)[i as int]));
            return false;
        }
        if buf[start + i - 1] == b'.' && b == b'.' {
            proof {
                let sub = buf@.subrange(start as int, end as int);
                let idx = i as int - 1;
                assert(sub[idx] == b'.' && sub[idx + 1] == b'.');
            }
            return false;
        }
        i += 1;
    }
    true
}

fn is_valid_model_slice(model: &[u8]) -> (res: bool)
    ensures
        res == spec_is_valid_model(model@),
{
    assert(model@.subrange(0, model@.len() as int) =~= model@);
    if !is_valid_model_syntax_range(model, 0, model.len()) {
        return false;
    }
    !range_eq_array(model, 0, model.len(), &EXCLUDED_MODEL_BYTES)
}

pub struct GateConfig {
    routes: Vec<RouteSpec>,
    input_token_cap: Option<u64>,
}

impl GateConfig {
    pub closed spec fn spec_routes(&self) -> Seq<RouteSpec> {
        self.routes@
    }

    pub closed spec fn spec_input_token_cap(&self) -> Option<u64> {
        self.input_token_cap
    }

    pub open spec fn wf(&self) -> bool {
        spec_gate_config_wf(self.spec_routes(), self.spec_input_token_cap())
    }

    #[verifier::loop_isolation(false)]
    pub fn new(
        routes: Vec<RouteSpec>,
        input_token_cap: Option<u64>,
    ) -> (res: Result<GateConfig, ConfigError>)
        ensures
            match res {
                Ok(cfg) => cfg.wf()
                    && cfg.spec_routes() == routes@
                    && cfg.spec_input_token_cap() == input_token_cap,
                Err(_) => !spec_gate_config_wf(routes@, input_token_cap),
            },
    {
        if let Some(cap) = input_token_cap {
            if cap == 0 || cap > MAX_TOKEN_LIMIT {
                return Err(ConfigError::InvalidLimit);
            }
        }
        let n = routes.len();
        if n == 0 {
            return Err(ConfigError::EmptyRoutes);
        }
        if n > MAX_ROUTES {
            return Err(ConfigError::TooManyRoutes);
        }
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == routes@.len(),
                forall|a: int|
                    0 <= a < i ==> spec_route_entry_wf(#[trigger] spec_route_entries(routes@)[a]),
                forall|a: int, b: int|
                    0 <= a < b < i ==> (#[trigger] spec_route_entries(routes@)[a]).0
                        != (#[trigger] spec_route_entries(routes@)[b]).0
                        && !(spec_route_entries(routes@)[a].1 == spec_route_entries(routes@)[b].1
                            && spec_route_entries(routes@)[a].2 == spec_route_entries(routes@)[b].2
                            && spec_route_entries(routes@)[a].3
                                == spec_route_entries(routes@)[b].3),
            decreases n - i,
        {
            let ri = &routes[i];
            if !is_valid_model_slice(ri.model.as_slice()) {
                assert(!spec_route_entry_wf(spec_route_entries(routes@)[i as int]));
                return Err(ConfigError::InvalidModel);
            }
            if ri.safety_settings.len() > 8 {
                assert(!spec_route_entry_wf(spec_route_entries(routes@)[i as int]));
                return Err(ConfigError::TooManySafetySettings);
            }
            let mut j: usize = 0;
            while j < i
                invariant
                    j <= i,
                    forall|a: int|
                        0 <= a < j ==> (#[trigger] spec_route_entries(routes@)[a]).0
                            != spec_route_entries(routes@)[i as int].0
                            && !(spec_route_entries(routes@)[a].1
                                == spec_route_entries(routes@)[i as int].1
                                && spec_route_entries(routes@)[a].2
                                    == spec_route_entries(routes@)[i as int].2
                                && spec_route_entries(routes@)[a].3
                                    == spec_route_entries(routes@)[i as int].3),
                decreases i - j,
            {
                let rj = &routes[j];
                if rj.route_id == ri.route_id {
                    assert(spec_route_entries(routes@)[j as int].0
                        == spec_route_entries(routes@)[i as int].0);
                    return Err(ConfigError::DuplicateRouteId);
                }
                let rj_model = rj.model.as_slice();
                let ri_model = ri.model.as_slice();
                assert(rj_model@.subrange(0, rj_model@.len() as int) =~= rj_model@);
                if protocol_eq(rj.protocol, ri.protocol)
                    && route_op_eq(rj.op, ri.op)
                    && range_eq_slice(rj_model, 0, rj_model.len(), ri_model)
                {
                    assert(spec_route_entries(routes@)[j as int].1
                        == spec_route_entries(routes@)[i as int].1
                        && spec_route_entries(routes@)[j as int].2
                            == spec_route_entries(routes@)[i as int].2
                        && spec_route_entries(routes@)[j as int].3
                            == spec_route_entries(routes@)[i as int].3);
                    return Err(ConfigError::DuplicateRouteKey);
                }
                j += 1;
            }
            i += 1;
        }
        Ok(GateConfig { routes, input_token_cap })
    }

    pub fn routes(&self) -> (res: &[RouteSpec])
        ensures
            res@ == self.spec_routes(),
    {
        self.routes.as_slice()
    }

    #[verifier::loop_isolation(false)]
    pub fn find_route(&self, route_id: u16) -> (res: Option<&RouteSpec>)
        ensures
            match res {
                Some(r) => r.route_id == route_id
                    && exists|i: int|
                        0 <= i < self.spec_routes().len() && self.spec_routes()[i] == *r,
                None => forall|i: int|
                    0 <= i < self.spec_routes().len() ==> self.spec_routes()[i].route_id
                        != route_id,
            },
    {
        let n = self.routes.len();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == self.routes@.len(),
                forall|k: int| 0 <= k < i ==> self.routes@[k].route_id != route_id,
            decreases n - i,
        {
            if self.routes[i].route_id == route_id {
                return Some(&self.routes[i]);
            }
            i += 1;
        }
        None
    }

    pub fn input_token_cap(&self) -> (res: Option<u64>)
        ensures
            res == self.spec_input_token_cap(),
    {
        self.input_token_cap
    }
}

#[verifier::loop_isolation(false)]
pub fn sanitize_key_path(raw: &[u8]) -> (res: Vec<u8>)
    ensures
        res@ == spec_sanitize_key_path(raw@),
        spec_is_sanitized_key_path(res@),
{
    let n = raw.len();
    if n == 0 {
        let out: Vec<u8> = Vec::new();
        assert(out@ =~= raw@);
        return out;
    }
    let mut valid = n <= 64;
    let mut i: usize = 0;
    while valid && i < n
        invariant
            i <= n,
            n == raw@.len(),
            valid ==> n <= 64 && forall|k: int| 0 <= k < i ==> spec_is_key_path_char(raw@[k]),
            !valid ==> !spec_is_plain_key_path(raw@),
        decreases n - i,
    {
        if !is_key_path_char(raw[i]) {
            valid = false;
        }
        i += 1;
    }
    let mut out: Vec<u8> = Vec::new();
    if valid {
        let mut j: usize = 0;
        while j < n
            invariant
                j <= n,
                out@.len() == j,
                forall|k: int| 0 <= k < j ==> out@[k] == raw@[k],
            decreases n - j,
        {
            out.push(raw[j]);
            j += 1;
        }
        assert(out@ =~= raw@);
    } else {
        let mut j: usize = 0;
        while j < 9
            invariant
                j <= 9,
                out@.len() == j,
                forall|k: int| 0 <= k < j ==> out@[k] == INVALID_KEY_PATH_BYTES@[k],
            decreases 9 - j,
        {
            out.push(INVALID_KEY_PATH_BYTES[j]);
            j += 1;
        }
        assert(out@ =~= INVALID_KEY_PATH_BYTES@);
    }
    out
}

} // verus!
