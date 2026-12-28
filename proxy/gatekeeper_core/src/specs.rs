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
//! - PR 1b additions (`specs.rs` JSON/Gemini policy predicates, `json.rs`,
//!   `gemini.rs`, `response_sanitizer.rs`, and `gate.rs`, plus `pub ghost`
//!   types and `pub fn` contracts): see the `// ---- PR 1b TCB inventory ----`
//!   block below in this file.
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

// ---- PR 1b TCB inventory ----
//
// Extends the top-of-file trusted specification TCB inventory for the PR 1b
// codec slice (kept append-only here so the PR 1a header stays untouched).
// Together with the `pub fn` `requires`/`ensures` contracts in each module,
// these are all `pub ghost` types (21) and `pub spec fn`s (230: 197 open,
// 33 closed) introduced by PR 1b:
//
// - `specs.rs` (PR 1b section below; 1 `pub ghost` type, 86 `pub open spec fn`,
//   plus PR 1b depth/literal `pub const`s):
//   `SpecJson`; JSON/UTF-8/number/parser predicates (`spec_is_json_ws`,
//   `spec_skip_ws`, `spec_is_utf8_cont`, `spec_utf8_char_len`,
//   `spec_valid_utf8_from`, `spec_valid_utf8`, `spec_is_unicode_scalar`,
//   `spec_encode_utf8`, `spec_hex_val`, `spec_hex4`, `spec_parse_string_step`,
//   `spec_parse_string_body`, `spec_scan_digits`, `spec_parse_number_end`,
//   `spec_is_valid_number`, `spec_is_canon_uint`, `spec_parse_u64_lexeme`,
//   `spec_parse_i64_lexeme`, `spec_format_nat`, `spec_format_u64`,
//   `spec_format_i64`, `spec_unique_keys`, `spec_obj_lookup`,
//   `spec_parse_value`, `spec_parse_array_items`, `spec_parse_object_entries`,
//   `spec_parse`, `spec_json_wf`, `spec_json_tokens`,
//   `spec_array_items_tokens`, `spec_object_entries_tokens`); Gemini policy,
//   schema, and estimator predicates (`spec_is_base64_byte`, `spec_is_base64`,
//   `spec_is_valid_thought_signature`, `spec_is_allowed_inline_mime`,
//   `spec_is_mime_char`, `spec_sanitize_mime`, `spec_is_pinned_schema_uri`,
//   `spec_schema_entry_key_ok`, `spec_schema_safe`, `spec_service_tier_bytes`,
//   `spec_harm_category_bytes`, `spec_harm_threshold_bytes`,
//   `spec_safety_setting_json`, `spec_safety_settings_json`, `spec_is_str`,
//   `spec_is_nonempty_str`, `spec_is_object`, `spec_is_number`, `spec_is_bool`,
//   `spec_inline_data_entry_ok`, `spec_inline_data_ok`,
//   `spec_fn_call_entry_ok`, `spec_fn_call_ok`, `spec_fn_resp_part_ok`,
//   `spec_fn_resp_entry_ok`, `spec_fn_resp_ok`, `spec_part_entry_ok`,
//   `spec_part_ok`, `spec_content_entry_ok`, `spec_content_ok`,
//   `spec_system_instruction_ok`, `spec_fn_decl_entry_ok`, `spec_fn_decl_ok`,
//   `spec_tool_ok`, `spec_fn_calling_config_entry_ok`,
//   `spec_fn_calling_config_ok`, `spec_tool_config_ok`,
//   `spec_thinking_config_entry_ok`, `spec_thinking_config_ok`,
//   `spec_gen_cfg_entry_ok`, `spec_generation_config_ok`,
//   `spec_count_part_images`, `spec_count_parts_images`,
//   `spec_count_content_images`, `spec_count_contents_images`,
//   `spec_count_request_images`, `spec_top_entry_ok`,
//   `spec_allowed_gemini_for_route_policy`, `spec_allowed_gemini_for_route`,
//   `spec_gemini_max_output_tokens`, `spec_has_route_id`, `allowed_for_route`,
//   `allowed`, `spec_clamp_thinking_budget`, `spec_est_input_tokens`).
// - `json.rs` (14 `pub open spec fn`, plus `parse_json`, `emit_json`,
//   `parse_u64_lexeme`, `parse_i64_lexeme` contracts; on the request side, the
//   `spec_emit_*`/`spec_escape_*` helpers are proof-internal strengthening
//   conjuncts because `gate::spec_approved_ok` checks policy directly on
//   `spec_parse(body)`): `spec_json_view_fuel`,
//   `spec_json_seq_view`, `spec_json_entries_view`, `spec_json_view`,
//   `spec_exec_unique_keys_prefix`, `spec_exec_json_wf`, `spec_no_raw_ctrl`,
//   `spec_hex_digit`, `spec_escape_byte`, `spec_escape_str_from`,
//   `spec_emit_string`, `spec_emit_json`, `spec_emit_array_items`,
//   `spec_emit_object_entries`.
// - `gemini.rs` (19 `pub ghost` types, 42 `pub open spec fn`, proof-internal
//   for the request-policy guarantee: `gate::spec_approved_ok` keeps the
//   `exists ast` conjunct for strengthening, while asserting
//   `allowed_for_route`, `allowed` (implied by `allowed_for_route`), and
//   `spec_gemini_max_output_tokens` directly on `spec_parse(body)` without
//   relying on `spec_to_json` or `spec_emit_gemini`): ghost types (`SpecRole`, `SpecInlineMime`,
//   `SpecInlineData`, `SpecFnCall`, `SpecFnResp`, `SpecPartData`, `SpecPart`,
//   `SpecContent`, `SpecSchemaKind`, `SpecFnDecl`, `SpecTool`,
//   `SpecFnCallingMode`, `SpecFnCallingConfig`, `SpecToolConfig`,
//   `SpecThinkingLevel`, `SpecThinkingConfig`, `SpecRespMime`, `SpecGenConfig`,
//   `SpecGeminiRequest`); spec fns (`spec_push_opt`, `spec_opt_str`,
//   `spec_opt_num`, `spec_role_bytes`, `spec_inline_mime_bytes`,
//   `spec_mode_bytes`, `spec_thinking_level_bytes`, `spec_resp_mime_bytes`,
//   `spec_inline_data_to_json`, `spec_fn_call_to_json`,
//   `spec_fn_resp_parts_seq`, `spec_fn_resp_parts_to_json`,
//   `spec_fn_resp_to_json`, `spec_part_to_json`, `spec_parts_to_json`,
//   `spec_content_to_json`, `spec_contents_to_json`, `spec_fn_decl_to_json`,
//   `spec_fn_decls_to_json`, `spec_tool_to_json`, `spec_tools_to_json`,
//   `spec_str_seq_items`, `spec_str_seq_to_json`,
//   `spec_fn_calling_to_json`, `spec_tool_config_to_json`,
//   `spec_thinking_to_json`, `spec_gen_cfg_to_json`, `spec_to_json`,
//   `spec_emit_gemini`, `spec_ast_inline_wf`, `spec_ast_part_wf`,
//   `spec_ast_content_wf`, `spec_ast_schema_wf`, `spec_ast_fn_decl_wf`,
//   `spec_ast_tool_wf`, `spec_ast_tool_config_wf`, `spec_ast_part_images`,
//   `spec_ast_parts_images`, `spec_ast_contents_images`,
//   `spec_ast_total_images`, `spec_gemini_prepared_wf`, `spec_gemini_wf`).
// - `gate.rs` (3 `pub open spec fn`, 11 `pub closed spec fn`, plus
//   `prepare_request`, `finalize_request`, `gate`, and accessor contracts):
//   `spec_approved_ok`, `spec_est_input_bound`; `PreparedRequest` closed
//   (`spec_route_id`, `spec_est_input`, `spec_req_out`, `spec_kept_images`,
//   `spec_stripped_inline_data`, `wf`); `ApprovedRequest` open (`wf`) and
//   closed (`spec_route_id`, `spec_protocol`, `spec_op`, `spec_eff_out`,
//   `spec_body`).
// - `response_sanitizer.rs` (1 `pub ghost` type, 52 `pub open spec fn`,
//   22 `pub closed spec fn`, plus static-response `pub const`s, formatter
//   contracts, and `ResponseSanitizer`'s `pub fn` contracts): `SpecSseEvent`;
//   free open spec fns (`spec_expected_ct_kind`, `spec_starts_with_http`,
//   `spec_is_sse_stream_bytes`
//   [opaque], `spec_is_sse_head_plus_stream`, `spec_retry_after_429`,
//   `spec_retry_after_503`, `spec_is_static_error_http`,
//   `spec_is_static_error_emit`, `spec_ends_with_sse_err`,
//   `spec_chunk_emit_ok`, `spec_hwm_tuple_wf`, `spec_hwm_tuple_ge`,
//   `spec_hwm_merge`, `spec_usage_from_hwm`, `spec_is_refusal_finish_reason`,
//   `spec_settle_outcome`, `spec_is_json_safe_ascii`,
//   `spec_parse_usage_field`, `spec_usage_entry`, `spec_parse_usage_metadata`,
//   `spec_resp_has_error`, `spec_resp_usage`, `spec_resp_prompt_blocked`,
//   `spec_resp_finish_reason`, `spec_resp_is_terminal`, `spec_resp_is_refusal`,
//   `spec_valid_resp_json`, `spec_valid_sse_val`, `spec_is_valid_json_200`,
//   `spec_find_lf`, `spec_sse_line_matches_field`, `spec_sse_event_line_ok`,
//   `spec_extract_sse_data_from`, `spec_extract_sse_data`,
//   `spec_sse_feed_byte`, `spec_sse_feed_bytes`, `spec_sse_event_value`,
//   `spec_sse_events_values`, `spec_sse_frame_of`, `spec_sse_frames_of`,
//   `spec_all_valid_sse_vals`, `spec_is_valid_sse_frames`,
//   `spec_is_valid_sse_frames_plus_err`, `spec_sse_emit_for_vals`,
//   `spec_fold_resp_hwm`, `spec_any_resp_metered`, `spec_any_resp_terminal`,
//   `spec_fold_terminal_usage`, `spec_any_resp_refusal`, `spec_sse_chunk_ok`);
//   `ResponseSanitizer` open (`spec_observed_total`, `spec_outcome`) and closed
//   (`spec_op`, `spec_retryable_401`,
//   `spec_is_retry`, `spec_headers_committed`, `spec_http_status`,
//   `spec_saw_error`, `spec_refusal`, `spec_tool_calls`, `spec_hwm`,
//   `spec_free`, `spec_pre_200`, `spec_is_await_head`, `spec_is_streaming_sse`,
//   `spec_is_buffering_json`, `spec_is_done`, `spec_saw_usage`,
//   `spec_saw_terminal_usage`, `spec_saw_terminal`, `spec_clean_end`,
//   `spec_buf`, `spec_sse_state`, `wf`).
// - `witnesses.rs`: adds no `pub ghost` types or `pub spec fn`s (only
//   positive/negative non-vacuity `pub proof fn` witnesses).

// ---- PR 1b TCB: Fixed ASCII literals for Gemini policy & JSON schema ----

/// Remaining JSON container depth for `tools[].functionDeclarations[].parameters*`
/// (`MAX_JSON_DEPTH - 5`).
pub const SCHEMA_TOOL_REM_DEPTH: usize = 59;
/// Remaining JSON container depth for `generationConfig.response*Schema`
/// (`MAX_JSON_DEPTH - 2`).
pub const SCHEMA_RESP_REM_DEPTH: usize = 62;
/// Remaining JSON container depth for `contents[].parts[]` (`MAX_JSON_DEPTH - 4`).
pub const PART_CONTENTS_REM_DEPTH: usize = 60;
/// Remaining JSON container depth for `systemInstruction.parts[]` (`MAX_JSON_DEPTH - 3`).
pub const PART_SYS_REM_DEPTH: usize = 61;

// "contents"
#[verifier::opaque]
pub const K_CONTENTS: [u8; 8] = [b'c', b'o', b'n', b't', b'e', b'n', b't', b's'];
// "systemInstruction"
#[verifier::opaque]
pub const K_SYSTEM_INSTRUCTION: [u8; 17] = [
    b's', b'y', b's', b't', b'e', b'm', b'I', b'n', b's', b't', b'r', b'u', b'c', b't', b'i', b'o',
    b'n',
];
// "tools"
#[verifier::opaque]
pub const K_TOOLS: [u8; 5] = [b't', b'o', b'o', b'l', b's'];
// "toolConfig"
#[verifier::opaque]
pub const K_TOOL_CONFIG: [u8; 10] = [b't', b'o', b'o', b'l', b'C', b'o', b'n', b'f', b'i', b'g'];
// "generationConfig"
#[verifier::opaque]
pub const K_GENERATION_CONFIG: [u8; 16] = [
    b'g', b'e', b'n', b'e', b'r', b'a', b't', b'i', b'o', b'n', b'C', b'o', b'n', b'f', b'i', b'g',
];
// "safetySettings"
#[verifier::opaque]
pub const K_SAFETY_SETTINGS: [u8; 14] = [
    b's', b'a', b'f', b'e', b't', b'y', b'S', b'e', b't', b't', b'i', b'n', b'g', b's',
];
// "serviceTier"
#[verifier::opaque]
pub const K_SERVICE_TIER: [u8; 11] = [
    b's', b'e', b'r', b'v', b'i', b'c', b'e', b'T', b'i', b'e', b'r',
];
// "role"
#[verifier::opaque]
pub const K_ROLE: [u8; 4] = [b'r', b'o', b'l', b'e'];
// "parts"
#[verifier::opaque]
pub const K_PARTS: [u8; 5] = [b'p', b'a', b'r', b't', b's'];
// "text"
#[verifier::opaque]
pub const K_TEXT: [u8; 4] = [b't', b'e', b'x', b't'];
// "thought"
#[verifier::opaque]
pub const K_THOUGHT: [u8; 7] = [b't', b'h', b'o', b'u', b'g', b'h', b't'];
// "thoughtSignature"
#[verifier::opaque]
pub const K_THOUGHT_SIGNATURE: [u8; 16] = [
    b't', b'h', b'o', b'u', b'g', b'h', b't', b'S', b'i', b'g', b'n', b'a', b't', b'u', b'r', b'e',
];
// "functionCall"
#[verifier::opaque]
pub const K_FUNCTION_CALL: [u8; 12] = [
    b'f', b'u', b'n', b'c', b't', b'i', b'o', b'n', b'C', b'a', b'l', b'l',
];
// "functionResponse"
#[verifier::opaque]
pub const K_FUNCTION_RESPONSE: [u8; 16] = [
    b'f', b'u', b'n', b'c', b't', b'i', b'o', b'n', b'R', b'e', b's', b'p', b'o', b'n', b's', b'e',
];
// "inlineData"
#[verifier::opaque]
pub const K_INLINE_DATA: [u8; 10] = [b'i', b'n', b'l', b'i', b'n', b'e', b'D', b'a', b't', b'a'];
// "id"
#[verifier::opaque]
pub const K_ID: [u8; 2] = [b'i', b'd'];
// "name"
#[verifier::opaque]
pub const K_NAME: [u8; 4] = [b'n', b'a', b'm', b'e'];
// "args"
#[verifier::opaque]
pub const K_ARGS: [u8; 4] = [b'a', b'r', b'g', b's'];
// "response"
#[verifier::opaque]
pub const K_RESPONSE: [u8; 8] = [b'r', b'e', b's', b'p', b'o', b'n', b's', b'e'];
// "mimeType"
#[verifier::opaque]
pub const K_MIME_TYPE: [u8; 8] = [b'm', b'i', b'm', b'e', b'T', b'y', b'p', b'e'];
// "data"
#[verifier::opaque]
pub const K_DATA: [u8; 4] = [b'd', b'a', b't', b'a'];
// "functionDeclarations"
#[verifier::opaque]
pub const K_FUNCTION_DECLARATIONS: [u8; 20] = [
    b'f', b'u', b'n', b'c', b't', b'i', b'o', b'n', b'D', b'e', b'c', b'l', b'a', b'r', b'a', b't',
    b'i', b'o', b'n', b's',
];
// "description"
#[verifier::opaque]
pub const K_DESCRIPTION: [u8; 11] = [
    b'd', b'e', b's', b'c', b'r', b'i', b'p', b't', b'i', b'o', b'n',
];
// "parameters"
#[verifier::opaque]
pub const K_PARAMETERS: [u8; 10] = [b'p', b'a', b'r', b'a', b'm', b'e', b't', b'e', b'r', b's'];
// "parametersJsonSchema"
#[verifier::opaque]
pub const K_PARAMETERS_JSON_SCHEMA: [u8; 20] = [
    b'p', b'a', b'r', b'a', b'm', b'e', b't', b'e', b'r', b's', b'J', b's', b'o', b'n', b'S', b'c',
    b'h', b'e', b'm', b'a',
];
// "functionCallingConfig"
#[verifier::opaque]
pub const K_FUNCTION_CALLING_CONFIG: [u8; 21] = [
    b'f', b'u', b'n', b'c', b't', b'i', b'o', b'n', b'C', b'a', b'l', b'l', b'i', b'n', b'g', b'C',
    b'o', b'n', b'f', b'i', b'g',
];
// "mode"
#[verifier::opaque]
pub const K_MODE: [u8; 4] = [b'm', b'o', b'd', b'e'];
// "allowedFunctionNames"
#[verifier::opaque]
pub const K_ALLOWED_FUNCTION_NAMES: [u8; 20] = [
    b'a', b'l', b'l', b'o', b'w', b'e', b'd', b'F', b'u', b'n', b'c', b't', b'i', b'o', b'n', b'N',
    b'a', b'm', b'e', b's',
];
// "temperature"
#[verifier::opaque]
pub const K_TEMPERATURE: [u8; 11] = [
    b't', b'e', b'm', b'p', b'e', b'r', b'a', b't', b'u', b'r', b'e',
];
// "topP"
#[verifier::opaque]
pub const K_TOP_P: [u8; 4] = [b't', b'o', b'p', b'P'];
// "topK"
#[verifier::opaque]
pub const K_TOP_K: [u8; 4] = [b't', b'o', b'p', b'K'];
// "presencePenalty"
#[verifier::opaque]
pub const K_PRESENCE_PENALTY: [u8; 15] = [
    b'p', b'r', b'e', b's', b'e', b'n', b'c', b'e', b'P', b'e', b'n', b'a', b'l', b't', b'y',
];
// "frequencyPenalty"
#[verifier::opaque]
pub const K_FREQUENCY_PENALTY: [u8; 16] = [
    b'f', b'r', b'e', b'q', b'u', b'e', b'n', b'c', b'y', b'P', b'e', b'n', b'a', b'l', b't', b'y',
];
// "candidateCount"
#[verifier::opaque]
pub const K_CANDIDATE_COUNT: [u8; 14] = [
    b'c', b'a', b'n', b'd', b'i', b'd', b'a', b't', b'e', b'C', b'o', b'u', b'n', b't',
];
// "maxOutputTokens"
#[verifier::opaque]
pub const K_MAX_OUTPUT_TOKENS: [u8; 15] = [
    b'm', b'a', b'x', b'O', b'u', b't', b'p', b'u', b't', b'T', b'o', b'k', b'e', b'n', b's',
];
// "stopSequences"
#[verifier::opaque]
pub const K_STOP_SEQUENCES: [u8; 13] = [
    b's', b't', b'o', b'p', b'S', b'e', b'q', b'u', b'e', b'n', b'c', b'e', b's',
];
// "seed"
#[verifier::opaque]
pub const K_SEED: [u8; 4] = [b's', b'e', b'e', b'd'];
// "responseMimeType"
#[verifier::opaque]
pub const K_RESPONSE_MIME_TYPE: [u8; 16] = [
    b'r', b'e', b's', b'p', b'o', b'n', b's', b'e', b'M', b'i', b'm', b'e', b'T', b'y', b'p', b'e',
];
// "responseModalities"
#[verifier::opaque]
pub const K_RESPONSE_MODALITIES: [u8; 18] = [
    b'r', b'e', b's', b'p', b'o', b'n', b's', b'e', b'M', b'o', b'd', b'a', b'l', b'i', b't', b'i',
    b'e', b's',
];
// "responseSchema"
#[verifier::opaque]
pub const K_RESPONSE_SCHEMA: [u8; 14] = [
    b'r', b'e', b's', b'p', b'o', b'n', b's', b'e', b'S', b'c', b'h', b'e', b'm', b'a',
];
// "responseJsonSchema"
#[verifier::opaque]
pub const K_RESPONSE_JSON_SCHEMA: [u8; 18] = [
    b'r', b'e', b's', b'p', b'o', b'n', b's', b'e', b'J', b's', b'o', b'n', b'S', b'c', b'h', b'e',
    b'm', b'a',
];
// "thinkingConfig"
#[verifier::opaque]
pub const K_THINKING_CONFIG: [u8; 14] = [
    b't', b'h', b'i', b'n', b'k', b'i', b'n', b'g', b'C', b'o', b'n', b'f', b'i', b'g',
];
// "includeThoughts"
#[verifier::opaque]
pub const K_INCLUDE_THOUGHTS: [u8; 15] = [
    b'i', b'n', b'c', b'l', b'u', b'd', b'e', b'T', b'h', b'o', b'u', b'g', b'h', b't', b's',
];
// "thinkingBudget"
#[verifier::opaque]
pub const K_THINKING_BUDGET: [u8; 14] = [
    b't', b'h', b'i', b'n', b'k', b'i', b'n', b'g', b'B', b'u', b'd', b'g', b'e', b't',
];
// "thinkingLevel"
#[verifier::opaque]
pub const K_THINKING_LEVEL: [u8; 13] = [
    b't', b'h', b'i', b'n', b'k', b'i', b'n', b'g', b'L', b'e', b'v', b'e', b'l',
];
// "category"
#[verifier::opaque]
pub const K_CATEGORY: [u8; 8] = [b'c', b'a', b't', b'e', b'g', b'o', b'r', b'y'];
// "threshold"
#[verifier::opaque]
pub const K_THRESHOLD: [u8; 9] = [b't', b'h', b'r', b'e', b's', b'h', b'o', b'l', b'd'];
// "$ref"
#[verifier::opaque]
pub const K_SCHEMA_REF: [u8; 4] = [b'$', b'r', b'e', b'f'];
// "$dynamicRef"
#[verifier::opaque]
pub const K_SCHEMA_DYNAMIC_REF: [u8; 11] = [
    b'$', b'd', b'y', b'n', b'a', b'm', b'i', b'c', b'R', b'e', b'f',
];
// "$recursiveRef"
#[verifier::opaque]
pub const K_SCHEMA_RECURSIVE_REF: [u8; 13] = [
    b'$', b'r', b'e', b'c', b'u', b'r', b's', b'i', b'v', b'e', b'R', b'e', b'f',
];
// "$vocabulary"
#[verifier::opaque]
pub const K_SCHEMA_VOCABULARY: [u8; 11] = [
    b'$', b'v', b'o', b'c', b'a', b'b', b'u', b'l', b'a', b'r', b'y',
];
// "$id"
#[verifier::opaque]
pub const K_SCHEMA_ID: [u8; 3] = [b'$', b'i', b'd'];
// "$schema"
#[verifier::opaque]
pub const K_SCHEMA_META: [u8; 7] = [b'$', b's', b'c', b'h', b'e', b'm', b'a'];
// "https://json-schema.org/draft/2020-12/schema"
#[verifier::opaque]
pub const SCHEMA_2020_12: [u8; 44] = [
    b'h', b't', b't', b'p', b's', b':', b'/', b'/', b'j', b's', b'o', b'n', b'-', b's', b'c', b'h',
    b'e', b'm', b'a', b'.', b'o', b'r', b'g', b'/', b'd', b'r', b'a', b'f', b't', b'/', b'2', b'0',
    b'2', b'0', b'-', b'1', b'2', b'/', b's', b'c', b'h', b'e', b'm', b'a',
];
// "https://json-schema.org/draft/2019-09/schema"
#[verifier::opaque]
pub const SCHEMA_2019_09: [u8; 44] = [
    b'h', b't', b't', b'p', b's', b':', b'/', b'/', b'j', b's', b'o', b'n', b'-', b's', b'c', b'h',
    b'e', b'm', b'a', b'.', b'o', b'r', b'g', b'/', b'd', b'r', b'a', b'f', b't', b'/', b'2', b'0',
    b'1', b'9', b'-', b'0', b'9', b'/', b's', b'c', b'h', b'e', b'm', b'a',
];
// "http://json-schema.org/draft-07/schema#"
#[verifier::opaque]
pub const SCHEMA_DRAFT_07_HTTP: [u8; 39] = [
    b'h', b't', b't', b'p', b':', b'/', b'/', b'j', b's', b'o', b'n', b'-', b's', b'c', b'h', b'e',
    b'm', b'a', b'.', b'o', b'r', b'g', b'/', b'd', b'r', b'a', b'f', b't', b'-', b'0', b'7', b'/',
    b's', b'c', b'h', b'e', b'm', b'a', b'#',
];
// "https://json-schema.org/draft-07/schema#"
#[verifier::opaque]
pub const SCHEMA_DRAFT_07_HTTPS: [u8; 40] = [
    b'h', b't', b't', b'p', b's', b':', b'/', b'/', b'j', b's', b'o', b'n', b'-', b's', b'c', b'h',
    b'e', b'm', b'a', b'.', b'o', b'r', b'g', b'/', b'd', b'r', b'a', b'f', b't', b'-', b'0', b'7',
    b'/', b's', b'c', b'h', b'e', b'm', b'a', b'#',
];
// "http://json-schema.org/draft-04/schema#"
#[verifier::opaque]
pub const SCHEMA_DRAFT_04_HTTP: [u8; 39] = [
    b'h', b't', b't', b'p', b':', b'/', b'/', b'j', b's', b'o', b'n', b'-', b's', b'c', b'h', b'e',
    b'm', b'a', b'.', b'o', b'r', b'g', b'/', b'd', b'r', b'a', b'f', b't', b'-', b'0', b'4', b'/',
    b's', b'c', b'h', b'e', b'm', b'a', b'#',
];
// "https://json-schema.org/draft-04/schema#"
#[verifier::opaque]
pub const SCHEMA_DRAFT_04_HTTPS: [u8; 40] = [
    b'h', b't', b't', b'p', b's', b':', b'/', b'/', b'j', b's', b'o', b'n', b'-', b's', b'c', b'h',
    b'e', b'm', b'a', b'.', b'o', b'r', b'g', b'/', b'd', b'r', b'a', b'f', b't', b'-', b'0', b'4',
    b'/', b's', b'c', b'h', b'e', b'm', b'a', b'#',
];
// "user"
#[verifier::opaque]
pub const V_USER: [u8; 4] = [b'u', b's', b'e', b'r'];
// "model"
#[verifier::opaque]
pub const V_MODEL: [u8; 5] = [b'm', b'o', b'd', b'e', b'l'];
// "system"
#[verifier::opaque]
pub const V_SYSTEM: [u8; 6] = [b's', b'y', b's', b't', b'e', b'm'];
// "AUTO"
#[verifier::opaque]
pub const V_MODE_AUTO: [u8; 4] = [b'A', b'U', b'T', b'O'];
// "ANY"
#[verifier::opaque]
pub const V_MODE_ANY: [u8; 3] = [b'A', b'N', b'Y'];
// "NONE"
#[verifier::opaque]
pub const V_MODE_NONE: [u8; 4] = [b'N', b'O', b'N', b'E'];
// "VALIDATED"
#[verifier::opaque]
pub const V_MODE_VALIDATED: [u8; 9] = [b'V', b'A', b'L', b'I', b'D', b'A', b'T', b'E', b'D'];
// "minimal"
#[verifier::opaque]
pub const V_MINIMAL: [u8; 7] = [b'm', b'i', b'n', b'i', b'm', b'a', b'l'];
// "low"
#[verifier::opaque]
pub const V_LOW: [u8; 3] = [b'l', b'o', b'w'];
// "medium"
#[verifier::opaque]
pub const V_MEDIUM: [u8; 6] = [b'm', b'e', b'd', b'i', b'u', b'm'];
// "high"
#[verifier::opaque]
pub const V_HIGH: [u8; 4] = [b'h', b'i', b'g', b'h'];
// "xhigh"
#[verifier::opaque]
pub const V_XHIGH: [u8; 5] = [b'x', b'h', b'i', b'g', b'h'];
// "TEXT"
#[verifier::opaque]
pub const V_TEXT: [u8; 4] = [b'T', b'E', b'X', b'T'];
// "image/png"
#[verifier::opaque]
pub const MIME_IMAGE_PNG: [u8; 9] = [b'i', b'm', b'a', b'g', b'e', b'/', b'p', b'n', b'g'];
// "image/jpeg"
#[verifier::opaque]
pub const MIME_IMAGE_JPEG: [u8; 10] = [b'i', b'm', b'a', b'g', b'e', b'/', b'j', b'p', b'e', b'g'];
// "image/webp"
#[verifier::opaque]
pub const MIME_IMAGE_WEBP: [u8; 10] = [b'i', b'm', b'a', b'g', b'e', b'/', b'w', b'e', b'b', b'p'];
// "text/plain"
#[verifier::opaque]
pub const MIME_TEXT_PLAIN: [u8; 10] = [b't', b'e', b'x', b't', b'/', b'p', b'l', b'a', b'i', b'n'];
// "application/json"
#[verifier::opaque]
pub const MIME_APP_JSON: [u8; 16] = [
    b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n',
];
// "unsupported"
#[verifier::opaque]
pub const V_UNSUPPORTED: [u8; 11] = [
    b'u', b'n', b's', b'u', b'p', b'p', b'o', b'r', b't', b'e', b'd',
];
// "skip_thought_signature_validator"
#[verifier::opaque]
pub const V_SKIP_THOUGHT_SIG: [u8; 32] = [
    b's', b'k', b'i', b'p', b'_', b't', b'h', b'o', b'u', b'g', b'h', b't', b'_', b's', b'i', b'g',
    b'n', b'a', b't', b'u', b'r', b'e', b'_', b'v', b'a', b'l', b'i', b'd', b'a', b't', b'o', b'r',
];
// "flex"
#[verifier::opaque]
pub const V_TIER_FLEX: [u8; 4] = [b'f', b'l', b'e', b'x'];
// "priority"
#[verifier::opaque]
pub const V_TIER_PRIORITY: [u8; 8] = [b'p', b'r', b'i', b'o', b'r', b'i', b't', b'y'];
// "standard"
#[verifier::opaque]
pub const V_TIER_STANDARD: [u8; 8] = [b's', b't', b'a', b'n', b'd', b'a', b'r', b'd'];
// "HARM_CATEGORY_DANGEROUS_CONTENT"
#[verifier::opaque]
pub const V_HARM_DANGEROUS: [u8; 31] = [
    b'H', b'A', b'R', b'M', b'_', b'C', b'A', b'T', b'E', b'G', b'O', b'R', b'Y', b'_', b'D', b'A',
    b'N', b'G', b'E', b'R', b'O', b'U', b'S', b'_', b'C', b'O', b'N', b'T', b'E', b'N', b'T',
];
// "HARM_CATEGORY_HATE_SPEECH"
#[verifier::opaque]
pub const V_HARM_HATE: [u8; 25] = [
    b'H', b'A', b'R', b'M', b'_', b'C', b'A', b'T', b'E', b'G', b'O', b'R', b'Y', b'_', b'H', b'A',
    b'T', b'E', b'_', b'S', b'P', b'E', b'E', b'C', b'H',
];
// "HARM_CATEGORY_HARASSMENT"
#[verifier::opaque]
pub const V_HARM_HARASSMENT: [u8; 24] = [
    b'H', b'A', b'R', b'M', b'_', b'C', b'A', b'T', b'E', b'G', b'O', b'R', b'Y', b'_', b'H', b'A',
    b'R', b'A', b'S', b'S', b'M', b'E', b'N', b'T',
];
// "HARM_CATEGORY_SEXUALLY_EXPLICIT"
#[verifier::opaque]
pub const V_HARM_SEXUALLY_EXPLICIT: [u8; 31] = [
    b'H', b'A', b'R', b'M', b'_', b'C', b'A', b'T', b'E', b'G', b'O', b'R', b'Y', b'_', b'S', b'E',
    b'X', b'U', b'A', b'L', b'L', b'Y', b'_', b'E', b'X', b'P', b'L', b'I', b'C', b'I', b'T',
];
// "HARM_CATEGORY_CIVIC_INTEGRITY"
#[verifier::opaque]
pub const V_HARM_CIVIC: [u8; 29] = [
    b'H', b'A', b'R', b'M', b'_', b'C', b'A', b'T', b'E', b'G', b'O', b'R', b'Y', b'_', b'C', b'I',
    b'V', b'I', b'C', b'_', b'I', b'N', b'T', b'E', b'G', b'R', b'I', b'T', b'Y',
];
// "BLOCK_NONE"
#[verifier::opaque]
pub const V_THRESH_BLOCK_NONE: [u8; 10] = [
    b'B', b'L', b'O', b'C', b'K', b'_', b'N', b'O', b'N', b'E',
];
// "BLOCK_ONLY_HIGH"
#[verifier::opaque]
pub const V_THRESH_BLOCK_ONLY_HIGH: [u8; 15] = [
    b'B', b'L', b'O', b'C', b'K', b'_', b'O', b'N', b'L', b'Y', b'_', b'H', b'I', b'G', b'H',
];
// "BLOCK_MEDIUM_AND_ABOVE"
#[verifier::opaque]
pub const V_THRESH_BLOCK_MEDIUM: [u8; 22] = [
    b'B', b'L', b'O', b'C', b'K', b'_', b'M', b'E', b'D', b'I', b'U', b'M', b'_', b'A', b'N', b'D',
    b'_', b'A', b'B', b'O', b'V', b'E',
];
// "BLOCK_LOW_AND_ABOVE"
#[verifier::opaque]
pub const V_THRESH_BLOCK_LOW: [u8; 19] = [
    b'B', b'L', b'O', b'C', b'K', b'_', b'L', b'O', b'W', b'_', b'A', b'N', b'D', b'_', b'A', b'B',
    b'O', b'V', b'E',
];
// "OFF"
#[verifier::opaque]
pub const V_THRESH_OFF: [u8; 3] = [b'O', b'F', b'F'];

// ---- PR 1b TCB: Ghost JSON model, UTF-8, and strict RFC 8259 `spec_parse` ----

/// Pure ghost representation of a parsed JSON value.
/// Kept free of `impl` blocks so ghost erasure leaves no dangling `impl`.
pub ghost enum SpecJson {
    Null,
    Bool(bool),
    Number(Seq<u8>),
    Str(Seq<u8>),
    Array(Seq<SpecJson>),
    Object(Seq<(Seq<u8>, SpecJson)>),
}

pub open spec fn spec_is_json_ws(b: u8) -> bool {
    b == 0x20 || b == 0x09 || b == 0x0a || b == 0x0d
}

pub open spec fn spec_skip_ws(s: Seq<u8>, pos: int) -> int
    decreases s.len() - pos,
{
    if 0 <= pos && pos < s.len() && spec_is_json_ws(s[pos]) {
        spec_skip_ws(s, pos + 1)
    } else {
        pos
    }
}

pub open spec fn spec_is_utf8_cont(b: u8) -> bool {
    0x80 <= b && b <= 0xbf
}

/// Exact RFC 3629 UTF-8 scalar byte length (1..=4) at `s[pos]`, or 0 if invalid.
/// Rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF), and > U+10FFFF.
pub open spec fn spec_utf8_char_len(s: Seq<u8>, pos: int) -> int {
    if pos < 0 || pos >= s.len() {
        0
    } else {
        let b0 = s[pos];
        if b0 <= 0x7f {
            1
        } else if 0xc2 <= b0 && b0 <= 0xdf {
            if pos + 1 < s.len() && spec_is_utf8_cont(s[pos + 1]) { 2 } else { 0 }
        } else if b0 == 0xe0 {
            if pos + 2 < s.len()
                && 0xa0 <= s[pos + 1] && s[pos + 1] <= 0xbf
                && spec_is_utf8_cont(s[pos + 2])
            { 3 } else { 0 }
        } else if (0xe1 <= b0 && b0 <= 0xec) || (0xee <= b0 && b0 <= 0xef) {
            if pos + 2 < s.len()
                && spec_is_utf8_cont(s[pos + 1])
                && spec_is_utf8_cont(s[pos + 2])
            { 3 } else { 0 }
        } else if b0 == 0xed {
            if pos + 2 < s.len()
                && 0x80 <= s[pos + 1] && s[pos + 1] <= 0x9f
                && spec_is_utf8_cont(s[pos + 2])
            { 3 } else { 0 }
        } else if b0 == 0xf0 {
            if pos + 3 < s.len()
                && 0x90 <= s[pos + 1] && s[pos + 1] <= 0xbf
                && spec_is_utf8_cont(s[pos + 2])
                && spec_is_utf8_cont(s[pos + 3])
            { 4 } else { 0 }
        } else if 0xf1 <= b0 && b0 <= 0xf3 {
            if pos + 3 < s.len()
                && spec_is_utf8_cont(s[pos + 1])
                && spec_is_utf8_cont(s[pos + 2])
                && spec_is_utf8_cont(s[pos + 3])
            { 4 } else { 0 }
        } else if b0 == 0xf4 {
            if pos + 3 < s.len()
                && 0x80 <= s[pos + 1] && s[pos + 1] <= 0x8f
                && spec_is_utf8_cont(s[pos + 2])
                && spec_is_utf8_cont(s[pos + 3])
            { 4 } else { 0 }
        } else {
            0
        }
    }
}

pub open spec fn spec_valid_utf8_from(s: Seq<u8>, pos: int) -> bool
    decreases s.len() - pos,
{
    if pos == s.len() {
        true
    } else if pos < 0 || pos > s.len() {
        false
    } else {
        let n = spec_utf8_char_len(s, pos);
        n >= 1 && spec_valid_utf8_from(s, pos + n)
    }
}

pub open spec fn spec_valid_utf8(s: Seq<u8>) -> bool {
    spec_valid_utf8_from(s, 0)
}

pub open spec fn spec_is_unicode_scalar(cp: u32) -> bool {
    cp <= 0x10ffff && !(0xd800 <= cp && cp <= 0xdfff)
}

pub open spec fn spec_encode_utf8(cp: u32) -> Seq<u8> {
    if cp <= 0x7f {
        seq![cp as u8]
    } else if cp <= 0x7ff {
        seq![(0xc0 + cp / 64) as u8, (0x80 + cp % 64) as u8]
    } else if cp <= 0xffff {
        seq![
            (0xe0 + cp / 4096) as u8,
            (0x80 + (cp / 64) % 64) as u8,
            (0x80 + cp % 64) as u8,
        ]
    } else {
        seq![
            (0xf0 + cp / 262144) as u8,
            (0x80 + (cp / 4096) % 64) as u8,
            (0x80 + (cp / 64) % 64) as u8,
            (0x80 + cp % 64) as u8,
        ]
    }
}

pub open spec fn spec_hex_val(b: u8) -> Option<u32> {
    if b'0' <= b && b <= b'9' {
        Some((b - b'0') as u32)
    } else if b'a' <= b && b <= b'f' {
        Some((b - b'a' + 10) as u32)
    } else if b'A' <= b && b <= b'F' {
        Some((b - b'A' + 10) as u32)
    } else {
        None
    }
}

pub open spec fn spec_hex4(s: Seq<u8>, pos: int) -> Option<u32> {
    if pos < 0 || pos + 4 > s.len() {
        None
    } else {
        match (
            spec_hex_val(s[pos]),
            spec_hex_val(s[pos + 1]),
            spec_hex_val(s[pos + 2]),
            spec_hex_val(s[pos + 3]),
        ) {
            (Some(d0), Some(d1), Some(d2), Some(d3)) =>
                Some((d0 * 4096 + d1 * 256 + d2 * 16 + d3) as u32),
            _ => None,
        }
    }
}

/// Parses one non-closing JSON string character or escape sequence at `s[pos]`.
pub open spec fn spec_parse_string_step(s: Seq<u8>, pos: int) -> Option<(Seq<u8>, int)> {
    if pos < 0 || pos >= s.len() {
        None
    } else {
        let b = s[pos];
        if b < 0x20 || b == b'"' {
            None
        } else if b == b'\\' {
            if pos + 1 >= s.len() {
                None
            } else {
                let e = s[pos + 1];
                if e == b'"' {
                    Some((seq![b'"'], pos + 2))
                } else if e == b'\\' {
                    Some((seq![b'\\'], pos + 2))
                } else if e == b'/' {
                    Some((seq![b'/'], pos + 2))
                } else if e == b'b' {
                    Some((seq![0x08u8], pos + 2))
                } else if e == b'f' {
                    Some((seq![0x0cu8], pos + 2))
                } else if e == b'n' {
                    Some((seq![0x0au8], pos + 2))
                } else if e == b'r' {
                    Some((seq![0x0du8], pos + 2))
                } else if e == b't' {
                    Some((seq![0x09u8], pos + 2))
                } else if e == b'u' {
                    match spec_hex4(s, pos + 2) {
                        None => None,
                        Some(u1) => {
                            if 0xd800 <= u1 && u1 <= 0xdbff {
                                if pos + 8 <= s.len()
                                    && s[pos + 6] == b'\\'
                                    && s[pos + 7] == b'u'
                                {
                                    match spec_hex4(s, pos + 8) {
                                        Some(u2) => {
                                            if 0xdc00 <= u2 && u2 <= 0xdfff {
                                                let cp = (0x10000
                                                    + (u1 - 0xd800) * 1024
                                                    + (u2 - 0xdc00)) as u32;
                                                Some((spec_encode_utf8(cp), pos + 12))
                                            } else {
                                                None
                                            }
                                        }
                                        None => None,
                                    }
                                } else {
                                    None
                                }
                            } else if 0xdc00 <= u1 && u1 <= 0xdfff {
                                None
                            } else {
                                Some((spec_encode_utf8(u1), pos + 6))
                            }
                        }
                    }
                } else {
                    None
                }
            }
        } else {
            let n = spec_utf8_char_len(s, pos);
            if n >= 1 {
                Some((s.subrange(pos, pos + n), pos + n))
            } else {
                None
            }
        }
    }
}

/// Parses a JSON string body after the opening `"` through its closing `"`.
pub open spec fn spec_parse_string_body(s: Seq<u8>, pos: int) -> Option<(Seq<u8>, int)>
    decreases s.len() - pos,
{
    if pos < 0 || pos >= s.len() {
        None
    } else if s[pos] == b'"' {
        Some((Seq::empty(), pos + 1))
    } else {
        match spec_parse_string_step(s, pos) {
            Some((chunk, next)) => {
                if next > pos && next <= s.len() {
                    match spec_parse_string_body(s, next) {
                        Some((rest, end)) => Some((chunk + rest, end)),
                        None => None,
                    }
                } else {
                    None
                }
            }
            None => None,
        }
    }
}

pub open spec fn spec_scan_digits(s: Seq<u8>, pos: int) -> int
    decreases s.len() - pos,
{
    if 0 <= pos && pos < s.len() && spec_is_ascii_digit(s[pos]) {
        spec_scan_digits(s, pos + 1)
    } else {
        pos
    }
}

/// Parses an RFC 8259 section 6 number starting at `s[pos]`, returning its end index.
pub open spec fn spec_parse_number_end(s: Seq<u8>, pos: int) -> Option<int> {
    if pos < 0 || pos >= s.len() {
        None
    } else {
        let p0 = if s[pos] == b'-' { pos + 1 } else { pos };
        if p0 >= s.len() {
            None
        } else {
            let p1_opt = if s[p0] == b'0' {
                Some(p0 + 1)
            } else if b'1' <= s[p0] && s[p0] <= b'9' {
                Some(spec_scan_digits(s, p0 + 1))
            } else {
                None
            };
            match p1_opt {
                None => None,
                Some(p1) => {
                    let p2_opt = if p1 < s.len() && s[p1] == b'.' {
                        let q = spec_scan_digits(s, p1 + 1);
                        if q <= p1 + 1 { None } else { Some(q) }
                    } else {
                        Some(p1)
                    };
                    match p2_opt {
                        None => None,
                        Some(p2) => {
                            if p2 < s.len() && (s[p2] == b'e' || s[p2] == b'E') {
                                let r = if p2 + 1 < s.len()
                                    && (s[p2 + 1] == b'+' || s[p2 + 1] == b'-')
                                {
                                    p2 + 2
                                } else {
                                    p2 + 1
                                };
                                let q = spec_scan_digits(s, r);
                                if q <= r { None } else { Some(q) }
                            } else {
                                Some(p2)
                            }
                        }
                    }
                }
            }
        }
    }
}

pub open spec fn spec_is_valid_number(lex: Seq<u8>) -> bool {
    lex.len() >= 1 && spec_parse_number_end(lex, 0) == Some(lex.len() as int)
}

pub open spec fn spec_is_canon_uint(s: Seq<u8>) -> bool {
    s.len() >= 1
        && (s.len() == 1 || s[0] != b'0')
        && forall|i: int| 0 <= i < s.len() ==> spec_is_ascii_digit(s[i])
}

pub open spec fn spec_parse_u64_lexeme(lex: Seq<u8>) -> Option<u64> {
    if spec_is_canon_uint(lex) && spec_decimal_value(lex) <= u64::MAX as nat {
        Some(spec_decimal_value(lex) as u64)
    } else {
        None
    }
}

pub open spec fn spec_parse_i64_lexeme(lex: Seq<u8>) -> Option<i64> {
    if lex.len() >= 1 && lex[0] == b'-' {
        let rest = lex.subrange(1, lex.len() as int);
        if spec_is_canon_uint(rest) && spec_decimal_value(rest) <= 9_223_372_036_854_775_808nat {
            Some((-(spec_decimal_value(rest) as int)) as i64)
        } else {
            None
        }
    } else if spec_is_canon_uint(lex) && spec_decimal_value(lex) <= 9_223_372_036_854_775_807nat {
        Some(spec_decimal_value(lex) as i64)
    } else {
        None
    }
}

pub open spec fn spec_format_nat(n: nat) -> Seq<u8>
    decreases n,
{
    if n < 10 {
        seq![(b'0' + n) as u8]
    } else {
        spec_format_nat(n / 10).push((b'0' + (n % 10)) as u8)
    }
}

pub open spec fn spec_format_u64(v: u64) -> Seq<u8> {
    spec_format_nat(v as nat)
}

pub open spec fn spec_format_i64(v: i64) -> Seq<u8> {
    if v < 0 {
        seq![b'-'] + spec_format_nat((-(v as int)) as nat)
    } else {
        spec_format_nat(v as nat)
    }
}

pub open spec fn spec_unique_keys(entries: Seq<(Seq<u8>, SpecJson)>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < entries.len() ==> (#[trigger] entries[i]).0 != (#[trigger] entries[j]).0
}

pub open spec fn spec_obj_lookup(
    entries: Seq<(Seq<u8>, SpecJson)>,
    key: Seq<u8>,
) -> Option<SpecJson>
    decreases entries.len(),
{
    if entries.len() == 0 {
        None
    } else if entries[entries.len() - 1].0 == key {
        Some(entries[entries.len() - 1].1)
    } else {
        spec_obj_lookup(entries.subrange(0, entries.len() - 1), key)
    }
}

pub open spec fn spec_parse_value(
    s: Seq<u8>,
    pos: int,
    depth: nat,
    tokens: nat,
) -> Option<(SpecJson, int, nat)>
    decreases s.len() - pos, 0nat,
{
    let p = spec_skip_ws(s, pos);
    if pos < 0 || p < pos || p >= s.len() {
        None
    } else if s[p] == b'n' {
        if p + 4 <= s.len() && s[p + 1] == b'u' && s[p + 2] == b'l' && s[p + 3] == b'l' {
            Some((SpecJson::Null, p + 4, tokens))
        } else {
            None
        }
    } else if s[p] == b't' {
        if p + 4 <= s.len() && s[p + 1] == b'r' && s[p + 2] == b'u' && s[p + 3] == b'e' {
            Some((SpecJson::Bool(true), p + 4, tokens))
        } else {
            None
        }
    } else if s[p] == b'f' {
        if p + 5 <= s.len()
            && s[p + 1] == b'a'
            && s[p + 2] == b'l'
            && s[p + 3] == b's'
            && s[p + 4] == b'e'
        {
            Some((SpecJson::Bool(false), p + 5, tokens))
        } else {
            None
        }
    } else if s[p] == b'"' {
        match spec_parse_string_body(s, p + 1) {
            Some((bytes, end)) => Some((SpecJson::Str(bytes), end, tokens)),
            None => None,
        }
    } else if s[p] == b'[' {
        if depth >= MAX_JSON_DEPTH || tokens >= MAX_JSON_TOKENS {
            None
        } else {
            let t1 = tokens + 1;
            let p1 = spec_skip_ws(s, p + 1);
            if p1 < p + 1 || p1 >= s.len() {
                None
            } else if s[p1] == b']' {
                if t1 >= MAX_JSON_TOKENS {
                    None
                } else {
                    Some((SpecJson::Array(Seq::empty()), p1 + 1, t1 + 1))
                }
            } else {
                match spec_parse_array_items(s, p1, depth + 1, t1) {
                    Some((elems, end, t_end)) => Some((SpecJson::Array(elems), end, t_end)),
                    None => None,
                }
            }
        }
    } else if s[p] == b'{' {
        if depth >= MAX_JSON_DEPTH || tokens >= MAX_JSON_TOKENS {
            None
        } else {
            let t1 = tokens + 1;
            let p1 = spec_skip_ws(s, p + 1);
            if p1 < p + 1 || p1 >= s.len() {
                None
            } else if s[p1] == b'}' {
                if t1 >= MAX_JSON_TOKENS {
                    None
                } else {
                    Some((SpecJson::Object(Seq::empty()), p1 + 1, t1 + 1))
                }
            } else {
                match spec_parse_object_entries(s, p1, depth + 1, t1) {
                    Some((entries, end, t_end)) => {
                        if entries.len() <= MAX_OBJECT_KEYS && spec_unique_keys(entries) {
                            Some((SpecJson::Object(entries), end, t_end))
                        } else {
                            None
                        }
                    }
                    None => None,
                }
            }
        }
    } else {
        match spec_parse_number_end(s, p) {
            Some(end) => {
                if end > p && end <= s.len() {
                    Some((SpecJson::Number(s.subrange(p, end)), end, tokens))
                } else {
                    None
                }
            }
            None => None,
        }
    }
}

pub open spec fn spec_parse_array_items(
    s: Seq<u8>,
    pos: int,
    depth: nat,
    tokens: nat,
) -> Option<(Seq<SpecJson>, int, nat)>
    decreases s.len() - pos, 1nat,
{
    if pos < 0 || pos >= s.len() {
        None
    } else {
        match spec_parse_value(s, pos, depth, tokens) {
            Some((elem, p1, t1)) => {
                if p1 <= pos || p1 > s.len() {
                    None
                } else {
                    let p2 = spec_skip_ws(s, p1);
                    if p2 < p1 || p2 >= s.len() || t1 >= MAX_JSON_TOKENS {
                        None
                    } else if s[p2] == b']' {
                        Some((seq![elem], p2 + 1, t1 + 1))
                    } else if s[p2] == b',' {
                        if p2 + 1 >= s.len() {
                            None
                        } else {
                            match spec_parse_array_items(s, p2 + 1, depth, t1 + 1) {
                                Some((rest, end, t_end)) => Some((seq![elem] + rest, end, t_end)),
                                None => None,
                            }
                        }
                    } else {
                        None
                    }
                }
            }
            None => None,
        }
    }
}

pub open spec fn spec_parse_object_entries(
    s: Seq<u8>,
    pos: int,
    depth: nat,
    tokens: nat,
) -> Option<(Seq<(Seq<u8>, SpecJson)>, int, nat)>
    decreases s.len() - pos, 1nat,
{
    let pk = spec_skip_ws(s, pos);
    if pos < 0 || pk < pos || pk >= s.len() || s[pk] != b'"' {
        None
    } else {
        match spec_parse_string_body(s, pk + 1) {
            Some((key, p1)) => {
                if p1 <= pk + 1 || p1 > s.len() || key.len() > MAX_KEY_BYTES {
                    None
                } else {
                    let pc = spec_skip_ws(s, p1);
                    if pc < p1 || pc >= s.len() || s[pc] != b':' || tokens >= MAX_JSON_TOKENS {
                        None
                    } else if pc + 1 >= s.len() {
                        None
                    } else {
                        match spec_parse_value(s, pc + 1, depth, tokens + 1) {
                            Some((val, p2, t2)) => {
                                if p2 <= pc + 1 || p2 > s.len() {
                                    None
                                } else {
                                    let p3 = spec_skip_ws(s, p2);
                                    if p3 < p2 || p3 >= s.len() || t2 >= MAX_JSON_TOKENS {
                                        None
                                    } else if s[p3] == b'}' {
                                        Some((seq![(key, val)], p3 + 1, t2 + 1))
                                    } else if s[p3] == b',' {
                                        if p3 + 1 >= s.len() {
                                            None
                                        } else {
                                            match spec_parse_object_entries(
                                                s, p3 + 1, depth, t2 + 1,
                                            ) {
                                                Some((rest, end, t_end)) =>
                                                    Some((seq![(key, val)] + rest, end, t_end)),
                                                None => None,
                                            }
                                        }
                                    } else {
                                        None
                                    }
                                }
                            }
                            None => None,
                        }
                    }
                }
            }
            None => None,
        }
    }
}

/// Strict, bounded RFC 8259 JSON parser specification (no trailing bytes,
/// unique keys after unescaping, valid UTF-8, no lone surrogates/raw controls).
pub open spec fn spec_parse(s: Seq<u8>) -> Option<SpecJson> {
    match spec_parse_value(s, 0, 0, 0) {
        Some((v, end, _tokens)) => {
            if spec_skip_ws(s, end) == s.len() {
                Some(v)
            } else {
                None
            }
        }
        None => None,
    }
}

pub open spec fn spec_json_wf(v: SpecJson, rem_depth: nat) -> bool
    decreases rem_depth,
{
    match v {
        SpecJson::Null => true,
        SpecJson::Bool(_) => true,
        SpecJson::Number(lex) => spec_is_valid_number(lex),
        SpecJson::Str(s) => spec_valid_utf8(s),
        SpecJson::Array(elems) => rem_depth >= 1 && forall|i: int|
            0 <= i < elems.len() ==> spec_json_wf(#[trigger] elems[i], (rem_depth - 1) as nat),
        SpecJson::Object(entries) => rem_depth >= 1
            && entries.len() <= MAX_OBJECT_KEYS
            && spec_unique_keys(entries)
            && forall|i: int|
                0 <= i < entries.len() ==> (#[trigger] entries[i]).0.len() <= MAX_KEY_BYTES
                    && spec_valid_utf8(entries[i].0)
                    && spec_json_wf(entries[i].1, (rem_depth - 1) as nat),
    }
}

pub open spec fn spec_json_tokens(v: SpecJson, rem_depth: nat) -> nat
    decreases rem_depth, 0nat, 0int,
{
    match v {
        SpecJson::Array(elems) => {
            if rem_depth == 0 {
                0
            } else if elems.len() == 0 {
                2
            } else {
                1 + spec_array_items_tokens(elems, 0, (rem_depth - 1) as nat)
            }
        }
        SpecJson::Object(entries) => {
            if rem_depth == 0 {
                0
            } else if entries.len() == 0 {
                2
            } else {
                1 + spec_object_entries_tokens(entries, 0, (rem_depth - 1) as nat)
            }
        }
        _ => 0,
    }
}

pub open spec fn spec_array_items_tokens(
    elems: Seq<SpecJson>,
    i: int,
    rem_depth: nat,
) -> nat
    decreases rem_depth, 1nat, elems.len() - i,
{
    if 0 <= i && i < elems.len() {
        spec_json_tokens(elems[i], rem_depth)
            + 1
            + if i + 1 < elems.len() {
                spec_array_items_tokens(elems, i + 1, rem_depth)
            } else {
                0
            }
    } else {
        0
    }
}

pub open spec fn spec_object_entries_tokens(
    entries: Seq<(Seq<u8>, SpecJson)>,
    i: int,
    rem_depth: nat,
) -> nat
    decreases rem_depth, 1nat, entries.len() - i,
{
    if 0 <= i && i < entries.len() {
        1
            + spec_json_tokens(entries[i].1, rem_depth)
            + 1
            + if i + 1 < entries.len() {
                spec_object_entries_tokens(entries, i + 1, rem_depth)
            } else {
                0
            }
    } else {
        0
    }
}

// ---- PR 1b TCB: Gemini request policy (`allowed` and `allowed_for_route`) ----

pub open spec fn spec_is_base64_byte(b: u8) -> bool {
    spec_is_ascii_alnum(b) || b == b'+' || b == b'/' || b == b'='
}

pub open spec fn spec_is_base64(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> spec_is_base64_byte(s[i])
}

pub open spec fn spec_is_valid_thought_signature(s: Seq<u8>) -> bool {
    s.len() <= MAX_THOUGHT_SIGNATURE_BYTES
        && (s == V_SKIP_THOUGHT_SIG@ || spec_is_base64(s))
}

pub open spec fn spec_is_allowed_inline_mime(s: Seq<u8>) -> bool {
    s == MIME_IMAGE_PNG@ || s == MIME_IMAGE_JPEG@ || s == MIME_IMAGE_WEBP@
}

pub open spec fn spec_is_mime_char(b: u8) -> bool {
    (b'a' <= b && b <= b'z')
        || spec_is_ascii_digit(b)
        || b == b'.' || b == b'+' || b == b'/' || b == b'-'
}

pub open spec fn spec_sanitize_mime(raw: Seq<u8>) -> Seq<u8> {
    if 1 <= raw.len()
        && raw.len() <= 64
        && (forall|i: int| 0 <= i < raw.len() ==> spec_is_mime_char(raw[i]))
    {
        raw
    } else {
        V_UNSUPPORTED@
    }
}

pub open spec fn spec_is_pinned_schema_uri(s: Seq<u8>) -> bool {
    s == SCHEMA_2020_12@
        || s == SCHEMA_2019_09@
        || s == SCHEMA_DRAFT_07_HTTP@
        || s == SCHEMA_DRAFT_07_HTTPS@
        || s == SCHEMA_DRAFT_04_HTTP@
        || s == SCHEMA_DRAFT_04_HTTPS@
}

pub open spec fn spec_schema_entry_key_ok(k: Seq<u8>, v: SpecJson) -> bool {
    if k == K_SCHEMA_REF@ {
        match v {
            SpecJson::Str(s) => s.len() >= 2 && s[0] == b'#' && s[1] == b'/',
            _ => false,
        }
    } else if k == K_SCHEMA_DYNAMIC_REF@
        || k == K_SCHEMA_RECURSIVE_REF@
        || k == K_SCHEMA_VOCABULARY@
    {
        false
    } else if k == K_SCHEMA_ID@ {
        match v {
            SpecJson::Str(s) => s.len() >= 1 && s[0] == b'#',
            _ => false,
        }
    } else if k == K_SCHEMA_META@ {
        match v {
            SpecJson::Str(s) => spec_is_pinned_schema_uri(s),
            _ => false,
        }
    } else {
        true
    }
}

/// Fail-closed recursive JSON Schema check across every nested object and array.
pub open spec fn spec_schema_safe(v: SpecJson, rem_depth: nat) -> bool
    decreases rem_depth,
{
    match v {
        SpecJson::Array(elems) => rem_depth >= 1 && forall|i: int|
            0 <= i < elems.len() ==> spec_schema_safe(#[trigger] elems[i], (rem_depth - 1) as nat),
        SpecJson::Object(entries) => rem_depth >= 1 && forall|i: int|
            0 <= i < entries.len() ==> spec_schema_entry_key_ok(
                (#[trigger] entries[i]).0,
                entries[i].1,
            ) && spec_schema_safe(entries[i].1, (rem_depth - 1) as nat),
        _ => true,
    }
}

pub open spec fn spec_service_tier_bytes(t: ServiceTier) -> Seq<u8> {
    match t {
        ServiceTier::Flex => V_TIER_FLEX@,
        ServiceTier::Priority => V_TIER_PRIORITY@,
        ServiceTier::Standard => V_TIER_STANDARD@,
    }
}

pub open spec fn spec_harm_category_bytes(c: HarmCategory) -> Seq<u8> {
    match c {
        HarmCategory::DangerousContent => V_HARM_DANGEROUS@,
        HarmCategory::HateSpeech => V_HARM_HATE@,
        HarmCategory::Harassment => V_HARM_HARASSMENT@,
        HarmCategory::SexuallyExplicit => V_HARM_SEXUALLY_EXPLICIT@,
        HarmCategory::CivicIntegrity => V_HARM_CIVIC@,
    }
}

pub open spec fn spec_harm_threshold_bytes(t: HarmThreshold) -> Seq<u8> {
    match t {
        HarmThreshold::BlockNone => V_THRESH_BLOCK_NONE@,
        HarmThreshold::BlockOnlyHigh => V_THRESH_BLOCK_ONLY_HIGH@,
        HarmThreshold::BlockMediumAndAbove => V_THRESH_BLOCK_MEDIUM@,
        HarmThreshold::BlockLowAndAbove => V_THRESH_BLOCK_LOW@,
        HarmThreshold::Off => V_THRESH_OFF@,
    }
}

pub open spec fn spec_safety_setting_json(s: SafetySetting) -> SpecJson {
    SpecJson::Object(seq![
        (K_CATEGORY@, SpecJson::Str(spec_harm_category_bytes(s.category))),
        (K_THRESHOLD@, SpecJson::Str(spec_harm_threshold_bytes(s.threshold))),
    ])
}

pub open spec fn spec_safety_settings_json(ss: Seq<SafetySetting>) -> SpecJson {
    SpecJson::Array(Seq::new(ss.len(), |i: int| spec_safety_setting_json(ss[i])))
}

pub open spec fn spec_is_str(v: SpecJson) -> bool {
    match v {
        SpecJson::Str(_) => true,
        _ => false,
    }
}

pub open spec fn spec_is_nonempty_str(v: SpecJson) -> bool {
    match v {
        SpecJson::Str(s) => s.len() >= 1,
        _ => false,
    }
}

pub open spec fn spec_is_object(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(_) => true,
        _ => false,
    }
}

pub open spec fn spec_is_number(v: SpecJson) -> bool {
    match v {
        SpecJson::Number(_) => true,
        _ => false,
    }
}

pub open spec fn spec_is_bool(v: SpecJson) -> bool {
    match v {
        SpecJson::Bool(_) => true,
        _ => false,
    }
}

pub open spec fn spec_inline_data_entry_ok(k: Seq<u8>, v: SpecJson) -> bool {
    if k == K_MIME_TYPE@ {
        match v {
            SpecJson::Str(m) => spec_is_allowed_inline_mime(m),
            _ => false,
        }
    } else if k == K_DATA@ {
        match v {
            SpecJson::Str(d) => d.len() <= MAX_INLINE_DATA_B64_BYTES && spec_is_base64(d),
            _ => false,
        }
    } else {
        false
    }
}

pub open spec fn spec_inline_data_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) =>
            (forall|i: int| 0 <= i < entries.len() ==> spec_inline_data_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1,
            ))
                && spec_obj_lookup(entries, K_MIME_TYPE@).is_some()
                && spec_obj_lookup(entries, K_DATA@).is_some(),
        _ => false,
    }
}

pub open spec fn spec_fn_call_entry_ok(k: Seq<u8>, v: SpecJson) -> bool {
    if k == K_ID@ {
        spec_is_str(v)
    } else if k == K_NAME@ {
        spec_is_nonempty_str(v)
    } else if k == K_ARGS@ {
        spec_is_object(v)
    } else {
        false
    }
}

pub open spec fn spec_fn_call_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) =>
            (forall|i: int| 0 <= i < entries.len() ==> spec_fn_call_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1,
            ))
                && spec_obj_lookup(entries, K_NAME@).is_some(),
        _ => false,
    }
}

pub open spec fn spec_fn_resp_part_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) =>
            entries.len() == 1
                && entries[0].0 == K_INLINE_DATA@
                && spec_inline_data_ok(entries[0].1),
        _ => false,
    }
}

pub open spec fn spec_fn_resp_entry_ok(k: Seq<u8>, v: SpecJson) -> bool {
    if k == K_ID@ {
        spec_is_str(v)
    } else if k == K_NAME@ {
        spec_is_nonempty_str(v)
    } else if k == K_RESPONSE@ {
        spec_is_object(v)
    } else if k == K_PARTS@ {
        match v {
            SpecJson::Array(ps) => ps.len() >= 1 && forall|j: int|
                0 <= j < ps.len() ==> spec_fn_resp_part_ok(#[trigger] ps[j]),
            _ => false,
        }
    } else {
        false
    }
}

pub open spec fn spec_fn_resp_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) =>
            (forall|i: int| 0 <= i < entries.len() ==> spec_fn_resp_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1,
            ))
                && spec_obj_lookup(entries, K_NAME@).is_some()
                && spec_obj_lookup(entries, K_RESPONSE@).is_some(),
        _ => false,
    }
}

pub open spec fn spec_part_entry_ok(k: Seq<u8>, v: SpecJson) -> bool {
    if k == K_TEXT@ {
        spec_is_str(v)
    } else if k == K_THOUGHT@ {
        spec_is_bool(v)
    } else if k == K_THOUGHT_SIGNATURE@ {
        match v {
            SpecJson::Str(s) => spec_is_valid_thought_signature(s),
            _ => false,
        }
    } else if k == K_FUNCTION_CALL@ {
        spec_fn_call_ok(v)
    } else if k == K_FUNCTION_RESPONSE@ {
        spec_fn_resp_ok(v)
    } else if k == K_INLINE_DATA@ {
        spec_inline_data_ok(v)
    } else {
        false
    }
}

pub open spec fn spec_part_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) => {
            let n_data =
                (if spec_obj_lookup(entries, K_TEXT@).is_some() { 1int } else { 0int })
                + (if spec_obj_lookup(entries, K_FUNCTION_CALL@).is_some() { 1int } else { 0int })
                + (if spec_obj_lookup(entries, K_FUNCTION_RESPONSE@).is_some() { 1int } else { 0int })
                + (if spec_obj_lookup(entries, K_INLINE_DATA@).is_some() { 1int } else { 0int });
            (forall|i: int| 0 <= i < entries.len() ==> spec_part_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1,
            ))
                && n_data <= 1
                && (n_data == 1 || spec_obj_lookup(entries, K_THOUGHT_SIGNATURE@).is_some())
        }
        _ => false,
    }
}

pub open spec fn spec_content_entry_ok(k: Seq<u8>, v: SpecJson, allow_system: bool) -> bool {
    if k == K_ROLE@ {
        match v {
            SpecJson::Str(r) =>
                r == V_USER@ || r == V_MODEL@ || (allow_system && r == V_SYSTEM@),
            _ => false,
        }
    } else if k == K_PARTS@ {
        match v {
            SpecJson::Array(ps) => forall|j: int|
                0 <= j < ps.len() ==> spec_part_ok(#[trigger] ps[j]),
            _ => false,
        }
    } else {
        false
    }
}

pub open spec fn spec_content_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) =>
            (forall|i: int| 0 <= i < entries.len() ==> spec_content_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1, false,
            ))
                && spec_obj_lookup(entries, K_ROLE@).is_some()
                && spec_obj_lookup(entries, K_PARTS@).is_some(),
        _ => false,
    }
}

pub open spec fn spec_system_instruction_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) =>
            (forall|i: int| 0 <= i < entries.len() ==> spec_content_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1, true,
            ))
                && spec_obj_lookup(entries, K_PARTS@).is_some(),
        _ => false,
    }
}

pub open spec fn spec_fn_decl_entry_ok(k: Seq<u8>, v: SpecJson) -> bool {
    if k == K_NAME@ {
        spec_is_nonempty_str(v)
    } else if k == K_DESCRIPTION@ {
        spec_is_str(v)
    } else if k == K_PARAMETERS@ || k == K_PARAMETERS_JSON_SCHEMA@ {
        spec_is_object(v) && spec_schema_safe(v, SCHEMA_TOOL_REM_DEPTH as nat)
    } else {
        false
    }
}

pub open spec fn spec_fn_decl_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) =>
            (forall|i: int| 0 <= i < entries.len() ==> spec_fn_decl_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1,
            ))
                && spec_obj_lookup(entries, K_NAME@).is_some()
                && !(spec_obj_lookup(entries, K_PARAMETERS@).is_some()
                    && spec_obj_lookup(entries, K_PARAMETERS_JSON_SCHEMA@).is_some()),
        _ => false,
    }
}

pub open spec fn spec_tool_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) =>
            entries.len() == 1
                && entries[0].0 == K_FUNCTION_DECLARATIONS@
                && match entries[0].1 {
                    SpecJson::Array(ds) => forall|j: int|
                        0 <= j < ds.len() ==> spec_fn_decl_ok(#[trigger] ds[j]),
                    _ => false,
                },
        _ => false,
    }
}

pub open spec fn spec_fn_calling_config_entry_ok(k: Seq<u8>, v: SpecJson) -> bool {
    if k == K_MODE@ {
        match v {
            SpecJson::Str(m) =>
                m == V_MODE_AUTO@
                    || m == V_MODE_ANY@
                    || m == V_MODE_NONE@
                    || m == V_MODE_VALIDATED@,
            _ => false,
        }
    } else if k == K_ALLOWED_FUNCTION_NAMES@ {
        match v {
            SpecJson::Array(ns) => forall|j: int|
                0 <= j < ns.len() ==> spec_is_nonempty_str(#[trigger] ns[j]),
            _ => false,
        }
    } else {
        false
    }
}

pub open spec fn spec_fn_calling_config_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) => forall|i: int|
            0 <= i < entries.len() ==> spec_fn_calling_config_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1,
            ),
        _ => false,
    }
}

pub open spec fn spec_tool_config_ok(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) => forall|i: int|
            0 <= i < entries.len() ==> (#[trigger] entries[i]).0 == K_FUNCTION_CALLING_CONFIG@
                && spec_fn_calling_config_ok(entries[i].1),
        _ => false,
    }
}

pub open spec fn spec_thinking_config_entry_ok(
    k: Seq<u8>,
    v: SpecJson,
    max_out: u64,
    supports_xhigh: bool,
) -> bool {
    if k == K_INCLUDE_THOUGHTS@ {
        spec_is_bool(v)
    } else if k == K_THINKING_BUDGET@ {
        match v {
            SpecJson::Number(lex) => match spec_parse_i64_lexeme(lex) {
                Some(tb) => tb == -1 || (0 <= tb && (tb as int) < (max_out as int)),
                None => false,
            },
            _ => false,
        }
    } else if k == K_THINKING_LEVEL@ {
        match v {
            SpecJson::Str(s) =>
                s == V_MINIMAL@
                    || s == V_LOW@
                    || s == V_MEDIUM@
                    || s == V_HIGH@
                    || (supports_xhigh && s == V_XHIGH@),
            _ => false,
        }
    } else {
        false
    }
}

pub open spec fn spec_thinking_config_ok(
    v: SpecJson,
    max_out: u64,
    supports_xhigh: bool,
) -> bool {
    match v {
        SpecJson::Object(entries) => forall|i: int|
            0 <= i < entries.len() ==> spec_thinking_config_entry_ok(
                (#[trigger] entries[i]).0, entries[i].1, max_out, supports_xhigh,
            ),
        _ => false,
    }
}

pub open spec fn spec_gen_cfg_entry_ok(
    k: Seq<u8>,
    v: SpecJson,
    max_out: u64,
    supports_xhigh: bool,
) -> bool {
    if k == K_TEMPERATURE@
        || k == K_TOP_P@
        || k == K_TOP_K@
        || k == K_PRESENCE_PENALTY@
        || k == K_FREQUENCY_PENALTY@
    {
        spec_is_number(v)
    } else if k == K_CANDIDATE_COUNT@ {
        match v {
            SpecJson::Number(lex) => spec_parse_u64_lexeme(lex) == Some(1u64),
            _ => false,
        }
    } else if k == K_MAX_OUTPUT_TOKENS@ {
        match v {
            SpecJson::Number(lex) => spec_parse_u64_lexeme(lex) == Some(max_out),
            _ => false,
        }
    } else if k == K_STOP_SEQUENCES@ {
        match v {
            SpecJson::Array(ss) => forall|j: int|
                0 <= j < ss.len() ==> spec_is_str(#[trigger] ss[j]),
            _ => false,
        }
    } else if k == K_SEED@ {
        match v {
            SpecJson::Number(lex) => spec_parse_i64_lexeme(lex).is_some(),
            _ => false,
        }
    } else if k == K_RESPONSE_MIME_TYPE@ {
        match v {
            SpecJson::Str(s) => s == MIME_TEXT_PLAIN@ || s == MIME_APP_JSON@,
            _ => false,
        }
    } else if k == K_RESPONSE_MODALITIES@ {
        match v {
            SpecJson::Array(ms) => ms.len() == 1 && ms[0] == SpecJson::Str(V_TEXT@),
            _ => false,
        }
    } else if k == K_RESPONSE_SCHEMA@ || k == K_RESPONSE_JSON_SCHEMA@ {
        spec_is_object(v) && spec_schema_safe(v, SCHEMA_RESP_REM_DEPTH as nat)
    } else if k == K_THINKING_CONFIG@ {
        spec_thinking_config_ok(v, max_out, supports_xhigh)
    } else {
        false
    }
}

pub open spec fn spec_generation_config_ok(v: SpecJson, supports_xhigh: bool) -> bool {
    match v {
        SpecJson::Object(entries) =>
            !(spec_obj_lookup(entries, K_RESPONSE_SCHEMA@).is_some()
                && spec_obj_lookup(entries, K_RESPONSE_JSON_SCHEMA@).is_some())
                && match spec_obj_lookup(entries, K_MAX_OUTPUT_TOKENS@) {
                    Some(SpecJson::Number(lex)) => match spec_parse_u64_lexeme(lex) {
                        Some(max_out) =>
                            1 <= max_out
                                && max_out <= MAX_OUTPUT_TOKENS
                                && forall|i: int|
                                    0 <= i < entries.len() ==> spec_gen_cfg_entry_ok(
                                        (#[trigger] entries[i]).0,
                                        entries[i].1,
                                        max_out,
                                        supports_xhigh,
                                    ),
                        None => false,
                    },
                    _ => false,
                },
        _ => false,
    }
}

pub open spec fn spec_count_part_images(v: SpecJson) -> nat {
    match v {
        SpecJson::Object(entries) => {
            let direct: nat = if spec_obj_lookup(entries, K_INLINE_DATA@).is_some() { 1 } else { 0 };
            let nested: nat = match spec_obj_lookup(entries, K_FUNCTION_RESPONSE@) {
                Some(SpecJson::Object(fe)) => match spec_obj_lookup(fe, K_PARTS@) {
                    Some(SpecJson::Array(ps)) => ps.len(),
                    _ => 0,
                },
                _ => 0,
            };
            direct + nested
        }
        _ => 0,
    }
}

pub open spec fn spec_count_parts_images(parts: Seq<SpecJson>) -> nat
    decreases parts.len(),
{
    if parts.len() == 0 {
        0
    } else {
        spec_count_parts_images(parts.subrange(0, parts.len() - 1))
            + spec_count_part_images(parts[parts.len() - 1])
    }
}

pub open spec fn spec_count_content_images(v: SpecJson) -> nat {
    match v {
        SpecJson::Object(entries) => match spec_obj_lookup(entries, K_PARTS@) {
            Some(SpecJson::Array(ps)) => spec_count_parts_images(ps),
            _ => 0,
        },
        _ => 0,
    }
}

pub open spec fn spec_count_contents_images(contents: Seq<SpecJson>) -> nat
    decreases contents.len(),
{
    if contents.len() == 0 {
        0
    } else {
        spec_count_contents_images(contents.subrange(0, contents.len() - 1))
            + spec_count_content_images(contents[contents.len() - 1])
    }
}

pub open spec fn spec_count_request_images(entries: Seq<(Seq<u8>, SpecJson)>) -> nat {
    let c_imgs: nat = match spec_obj_lookup(entries, K_CONTENTS@) {
        Some(SpecJson::Array(cs)) => spec_count_contents_images(cs),
        _ => 0,
    };
    let s_imgs: nat = match spec_obj_lookup(entries, K_SYSTEM_INSTRUCTION@) {
        Some(si) => spec_count_content_images(si),
        _ => 0,
    };
    c_imgs + s_imgs
}

pub open spec fn spec_top_entry_ok(
    k: Seq<u8>,
    v: SpecJson,
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: Seq<SafetySetting>,
) -> bool {
    if k == K_CONTENTS@ {
        match v {
            SpecJson::Array(cs) => forall|j: int|
                0 <= j < cs.len() ==> spec_content_ok(#[trigger] cs[j]),
            _ => false,
        }
    } else if k == K_SYSTEM_INSTRUCTION@ {
        spec_system_instruction_ok(v)
    } else if k == K_TOOLS@ {
        match v {
            SpecJson::Array(ts) => forall|j: int|
                0 <= j < ts.len() ==> spec_tool_ok(#[trigger] ts[j]),
            _ => false,
        }
    } else if k == K_TOOL_CONFIG@ {
        spec_tool_config_ok(v)
    } else if k == K_GENERATION_CONFIG@ {
        spec_generation_config_ok(v, supports_xhigh)
    } else if k == K_SAFETY_SETTINGS@ {
        safety_settings.len() > 0 && v == spec_safety_settings_json(safety_settings)
    } else if k == K_SERVICE_TIER@ {
        match service_tier {
            Some(t) => v == SpecJson::Str(spec_service_tier_bytes(t)),
            None => false,
        }
    } else {
        false
    }
}

pub open spec fn spec_allowed_gemini_for_route_policy(
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: Seq<SafetySetting>,
    v: SpecJson,
) -> bool {
    safety_settings.len() <= 8
        && spec_json_wf(v, MAX_JSON_DEPTH as nat)
        && match v {
            SpecJson::Object(entries) =>
                (forall|i: int| 0 <= i < entries.len() ==> spec_top_entry_ok(
                    (#[trigger] entries[i]).0,
                    entries[i].1,
                    supports_xhigh,
                    service_tier,
                    safety_settings,
                ))
                    && spec_obj_lookup(entries, K_CONTENTS@).is_some()
                    && spec_obj_lookup(entries, K_GENERATION_CONFIG@).is_some()
                    && spec_obj_lookup(entries, K_SERVICE_TIER@) == match service_tier {
                        Some(t) => Some(SpecJson::Str(spec_service_tier_bytes(t))),
                        None => None,
                    }
                    && spec_obj_lookup(entries, K_SAFETY_SETTINGS@) == if safety_settings.len() == 0 {
                        None
                    } else {
                        Some(spec_safety_settings_json(safety_settings))
                    }
                    && spec_count_request_images(entries) <= MAX_INLINE_IMAGES,
            _ => false,
        }
}

pub open spec fn spec_allowed_gemini_for_route(route: RouteSpec, v: SpecJson) -> bool {
    route.protocol == Protocol::Gemini
        && spec_allowed_gemini_for_route_policy(
            route.supports_xhigh,
            route.service_tier,
            route.safety_settings@,
            v,
        )
}

/// Extracts `generationConfig.maxOutputTokens` directly from a parsed JSON
/// request body, without depending on `gemini::spec_to_json`.
pub open spec fn spec_gemini_max_output_tokens(v: SpecJson) -> Option<u64> {
    match v {
        SpecJson::Object(entries) => match spec_obj_lookup(entries, K_GENERATION_CONFIG@) {
            Some(SpecJson::Object(ge)) => match spec_obj_lookup(ge, K_MAX_OUTPUT_TOKENS@) {
                Some(SpecJson::Number(lex)) => spec_parse_u64_lexeme(lex),
                _ => None,
            },
            _ => None,
        },
        _ => None,
    }
}

pub open spec fn spec_has_route_id(
    routes: Seq<RouteSpec>,
    route_id: u16,
    protocol: Protocol,
    op: RouteOp,
) -> bool {
    exists|i: int|
        0 <= i < routes.len()
            && (#[trigger] routes[i]).route_id == route_id
            && routes[i].protocol == protocol
            && routes[i].op == op
}

pub open spec fn allowed_for_route(
    protocol: Protocol,
    cfg: GateConfig,
    route_id: u16,
    v: SpecJson,
) -> bool {
    exists|i: int|
        0 <= i < cfg.spec_routes().len()
            && (#[trigger] cfg.spec_routes()[i]).route_id == route_id
            && cfg.spec_routes()[i].protocol == protocol
            && spec_allowed_gemini_for_route(cfg.spec_routes()[i], v)
}

pub open spec fn allowed(protocol: Protocol, cfg: GateConfig, v: SpecJson) -> bool {
    exists|i: int|
        0 <= i < cfg.spec_routes().len()
            && (#[trigger] cfg.spec_routes()[i]).protocol == protocol
            && spec_allowed_gemini_for_route(cfg.spec_routes()[i], v)
}

pub open spec fn spec_clamp_thinking_budget(tb: Option<i64>, eff_out: u64) -> Option<i64> {
    match tb {
        None => None,
        Some(v) => {
            if v < 0 {
                Some(v)
            } else if (v as u64) >= eff_out {
                if eff_out <= 1 {
                    None
                } else {
                    Some((eff_out - 1) as i64)
                }
            } else {
                Some(v)
            }
        }
    }
}

pub open spec fn spec_est_input_tokens(
    body_len: nat,
    sum_inline_b64: nat,
    sum_placeholders: nat,
    kept_images: nat,
) -> nat {
    let base: nat = if body_len >= sum_inline_b64 {
        (body_len - sum_inline_b64) as nat
    } else {
        0
    };
    let non_image = base + sum_placeholders;
    (non_image + 2) / 3 + kept_images * (IMAGE_EST_TOKENS as nat)
}

} // verus!
