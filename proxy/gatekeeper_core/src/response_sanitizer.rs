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

//! Verified upstream response sanitizer, SSE framer, and static HTTP error
//! formatter for `mantis-gatekeeper`.
//!
//! Enforces:
//! - SSE event buffer `<= MAX_SSE_EVENT_BYTES` (2 MiB); non-streaming JSON
//!   buffer `<= MAX_NONSTREAM_RESP_BYTES` (8 MiB).
//! - Pre-commit errors (out-of-range status, `201..=299`, non-2xx status,
//!   wrong `ct_kind` proved against `spec_op()`, malformed/oversized body,
//!   non-`message` SSE `event:`, or in-band top-level `"error"`) emit a closed
//!   static HTTP error response (0 upstream bytes). Non-error `200` JSON
//!   objects are re-serialized without a field allowlist.
//! - SSE `200` headers are committed only on the first valid `data:` event;
//!   once committed, earlier valid re-serialized `data:` events (including
//!   earlier events in the same chunk) may already be emitted, and any later
//!   error appends the fixed in-band `SSE_ERR_EVENT` (`data: ...\n\n`) without
//!   forwarding raw upstream error bytes or emitting a second HTTP status line.
//! - Per-field high-water-mark `usageMetadata` (exact `spec_hwm_merge`, never
//!   summed; `cachedContentTokenCount` alone does not establish `saw_usage`;
//!   `Complete` requires metered usage on or after the terminal event via
//!   `saw_terminal_usage`; malformed/over-cap `usageMetadata` still merges
//!   valid non-cached integer fields, clamped to `MAX_USAGE_FIELD_TOKENS`,
//!   before failing as `Incomplete`), terminal/refusal detection, and bounded
//!   `functionCall.id` deduplication.
//!
//! **Deliberate contract exception (`functionCall.id` dedup bound):** in
//! addition to the `MAX_SEEN_TOOL_IDS` (256) entry cap, IDs longer than
//! `MAX_KEY_BYTES` (1,024 bytes) are neither stored nor deduplicated, capping
//! per-response dedup storage at `256 * 1,024 = 256 KiB`. Repeated IDs longer
//! than `MAX_KEY_BYTES` are counted on every occurrence even when fewer than
//! `MAX_SEEN_TOOL_IDS` distinct IDs have been seen.

// Explicit `[b'...']` arrays avoid `ByteStr` spec-indexing differences in Verus.
#![allow(clippy::byte_char_slices)]
// Explicit `match` on `Result`/`Option` avoids `Try`/`From` desugaring in Verus.
#![allow(clippy::question_mark)]

// Wildcard imports avoid naming ghost-only items directly under plain `cargo build`.
use super::json::*;
use super::ledger::*;
use super::specs::*;
use vstd::prelude::*;

verus! {

pub const RETRY_AFTER_ABSENT: u32 = u32::MAX;

// ---- Fixed ASCII literals & closed static HTTP/SSE responses ----

// "error"
#[verifier::opaque]
pub const RK_ERROR: [u8; 5] = [b'e', b'r', b'r', b'o', b'r'];
// "usageMetadata"
#[verifier::opaque]
pub const RK_USAGE_METADATA: [u8; 13] = [
    b'u', b's', b'a', b'g', b'e', b'M', b'e', b't', b'a', b'd', b'a', b't', b'a',
];
// "candidates"
#[verifier::opaque]
pub const RK_CANDIDATES: [u8; 10] = [b'c', b'a', b'n', b'd', b'i', b'd', b'a', b't', b'e', b's'];
// "promptFeedback"
#[verifier::opaque]
pub const RK_PROMPT_FEEDBACK: [u8; 14] = [
    b'p', b'r', b'o', b'm', b'p', b't', b'F', b'e', b'e', b'd', b'b', b'a', b'c', b'k',
];
// "blockReason"
#[verifier::opaque]
pub const RK_BLOCK_REASON: [u8; 11] = [
    b'b', b'l', b'o', b'c', b'k', b'R', b'e', b'a', b's', b'o', b'n',
];
// "finishReason"
#[verifier::opaque]
pub const RK_FINISH_REASON: [u8; 12] = [
    b'f', b'i', b'n', b'i', b's', b'h', b'R', b'e', b'a', b's', b'o', b'n',
];
// "content"
#[verifier::opaque]
const RK_CONTENT: [u8; 7] = [b'c', b'o', b'n', b't', b'e', b'n', b't'];
// "promptTokenCount"
#[verifier::opaque]
pub const RK_PROMPT_TOKENS: [u8; 16] = [
    b'p', b'r', b'o', b'm', b'p', b't', b'T', b'o', b'k', b'e', b'n', b'C', b'o', b'u', b'n', b't',
];
// "toolUsePromptTokenCount"
#[verifier::opaque]
pub const RK_TOOL_USE_PROMPT_TOKENS: [u8; 23] = [
    b't', b'o', b'o', b'l', b'U', b's', b'e', b'P', b'r', b'o', b'm', b'p', b't', b'T', b'o', b'k',
    b'e', b'n', b'C', b'o', b'u', b'n', b't',
];
// "candidatesTokenCount"
#[verifier::opaque]
pub const RK_CANDIDATES_TOKENS: [u8; 20] = [
    b'c', b'a', b'n', b'd', b'i', b'd', b'a', b't', b'e', b's', b'T', b'o', b'k', b'e', b'n', b'C',
    b'o', b'u', b'n', b't',
];
// "thoughtsTokenCount"
#[verifier::opaque]
pub const RK_THOUGHTS_TOKENS: [u8; 18] = [
    b't', b'h', b'o', b'u', b'g', b'h', b't', b's', b'T', b'o', b'k', b'e', b'n', b'C', b'o', b'u',
    b'n', b't',
];
// "cachedContentTokenCount"
#[verifier::opaque]
pub const RK_CACHED_TOKENS: [u8; 23] = [
    b'c', b'a', b'c', b'h', b'e', b'd', b'C', b'o', b'n', b't', b'e', b'n', b't', b'T', b'o', b'k',
    b'e', b'n', b'C', b'o', b'u', b'n', b't',
];
// "totalTokenCount"
#[verifier::opaque]
pub const RK_TOTAL_TOKENS: [u8; 15] = [
    b't', b'o', b't', b'a', b'l', b'T', b'o', b'k', b'e', b'n', b'C', b'o', b'u', b'n', b't',
];
// "FINISH_REASON_UNSPECIFIED"
#[verifier::opaque]
pub const V_FINISH_UNSPECIFIED: [u8; 25] = [
    b'F', b'I', b'N', b'I', b'S', b'H', b'_', b'R', b'E', b'A', b'S', b'O', b'N', b'_', b'U', b'N',
    b'S', b'P', b'E', b'C', b'I', b'F', b'I', b'E', b'D',
];
// "BLOCK_REASON_UNSPECIFIED"
#[verifier::opaque]
pub const V_BLOCK_UNSPECIFIED: [u8; 24] = [
    b'B', b'L', b'O', b'C', b'K', b'_', b'R', b'E', b'A', b'S', b'O', b'N', b'_', b'U', b'N', b'S',
    b'P', b'E', b'C', b'I', b'F', b'I', b'E', b'D',
];
// "SAFETY"
#[verifier::opaque]
pub const FR_SAFETY: [u8; 6] = [b'S', b'A', b'F', b'E', b'T', b'Y'];
// "RECITATION"
#[verifier::opaque]
pub const FR_RECITATION: [u8; 10] = [b'R', b'E', b'C', b'I', b'T', b'A', b'T', b'I', b'O', b'N'];
// "BLOCKLIST"
#[verifier::opaque]
pub const FR_BLOCKLIST: [u8; 9] = [b'B', b'L', b'O', b'C', b'K', b'L', b'I', b'S', b'T'];
// "PROHIBITED_CONTENT"
#[verifier::opaque]
pub const FR_PROHIBITED_CONTENT: [u8; 18] = [
    b'P', b'R', b'O', b'H', b'I', b'B', b'I', b'T', b'E', b'D', b'_', b'C', b'O', b'N', b'T', b'E',
    b'N', b'T',
];
// "SPII"
#[verifier::opaque]
pub const FR_SPII: [u8; 4] = [b'S', b'P', b'I', b'I'];
// "IMAGE_SAFETY"
#[verifier::opaque]
pub const FR_IMAGE_SAFETY: [u8; 12] = [
    b'I', b'M', b'A', b'G', b'E', b'_', b'S', b'A', b'F', b'E', b'T', b'Y',
];
// "IMAGE_PROHIBITED_CONTENT"
#[verifier::opaque]
pub const FR_IMAGE_PROHIBITED_CONTENT: [u8; 24] = [
    b'I', b'M', b'A', b'G', b'E', b'_', b'P', b'R', b'O', b'H', b'I', b'B', b'I', b'T', b'E', b'D',
    b'_', b'C', b'O', b'N', b'T', b'E', b'N', b'T',
];
// "IMAGE_RECITATION"
#[verifier::opaque]
pub const FR_IMAGE_RECITATION: [u8; 16] = [
    b'I', b'M', b'A', b'G', b'E', b'_', b'R', b'E', b'C', b'I', b'T', b'A', b'T', b'I', b'O', b'N',
];
// "event"
#[verifier::opaque]
pub const SSE_EVENT: [u8; 5] = [b'e', b'v', b'e', b'n', b't'];
// "message"
#[verifier::opaque]
pub const SSE_MESSAGE: [u8; 7] = [b'm', b'e', b's', b's', b'a', b'g', b'e'];
// "retry"
#[verifier::opaque]
pub const SSE_RETRY: [u8; 5] = [b'r', b'e', b't', b'r', b'y'];
// "data: "
#[verifier::opaque]
pub const SSE_DATA_PREFIX: [u8; 6] = [b'd', b'a', b't', b'a', b':', b' '];
// "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
#[verifier::opaque]
pub const SSE_200_HEAD: [u8; 71] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'2', b'0', b'0', b' ', b'O', b'K',
    b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':',
    b' ', b't', b'e', b'x', b't', b'/', b'e', b'v', b'e', b'n', b't', b'-', b's', b't', b'r', b'e',
    b'a', b'm', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':',
    b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n',
];
// "data: {\"error\":{\"code\":502,\"status\":\"BAD_GATEWAY\",\"message\":\"upstream stream error\"}}\n\n"
#[verifier::opaque]
pub const SSE_ERR_EVENT: [u8; 87] = [
    b'd', b'a', b't', b'a', b':', b' ', b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{',
    b'"', b'c', b'o', b'd', b'e', b'"', b':', b'5', b'0', b'2', b',', b'"', b's', b't', b'a', b't',
    b'u', b's', b'"', b':', b'"', b'B', b'A', b'D', b'_', b'G', b'A', b'T', b'E', b'W', b'A', b'Y',
    b'"', b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'u', b'p', b's',
    b't', b'r', b'e', b'a', b'm', b' ', b's', b't', b'r', b'e', b'a', b'm', b' ', b'e', b'r', b'r',
    b'o', b'r', b'"', b'}', b'}', b'\n', b'\n',
];
// "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: "
#[verifier::opaque]
pub const HTTP_400_HEAD_PREFIX: [u8; 74] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'4', b'0', b'0', b' ', b'B', b'a', b'd',
    b' ', b'R', b'e', b'q', b'u', b'e', b's', b't', b'\r', b'\n', b'C', b'o', b'n', b't', b'e',
    b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a',
    b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n', b'C', b'o', b'n', b't',
    b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ',
];
// "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
#[verifier::opaque]
pub const HTTP_200_JSON_HEAD_PREFIX: [u8; 65] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'2', b'0', b'0', b' ', b'O', b'K',
    b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':',
    b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o',
    b'n', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g',
    b't', b'h', b':', b' ',
];
// "\r\nConnection: close\r\n\r\n"
#[verifier::opaque]
pub const HTTP_CONN_CLOSE_END: [u8; 23] = [
    b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':', b' ', b'c',
    b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n',
];
// "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"reason\":\""
#[verifier::opaque]
pub const REJ_400_P1: [u8; 59] = [
    b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"',
    b':', b'4', b'0', b'0', b',', b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':', b'"', b'I',
    b'N', b'V', b'A', b'L', b'I', b'D', b'_', b'A', b'R', b'G', b'U', b'M', b'E', b'N', b'T', b'"',
    b',', b'"', b'r', b'e', b'a', b's', b'o', b'n', b'"', b':', b'"',
];
// "\",\"path\":\""
#[verifier::opaque]
pub const REJ_400_P2: [u8; 10] = [b'"', b',', b'"', b'p', b'a', b't', b'h', b'"', b':', b'"'];
// "\",\"message\":\"request rejected by proxy policy\"}}"
#[verifier::opaque]
pub const REJ_400_P3: [u8; 48] = [
    b'"', b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'r', b'e', b'q',
    b'u', b'e', b's', b't', b' ', b'r', b'e', b'j', b'e', b'c', b't', b'e', b'd', b' ', b'b', b'y',
    b' ', b'p', b'r', b'o', b'x', b'y', b' ', b'p', b'o', b'l', b'i', b'c', b'y', b'"', b'}', b'}',
];
// "HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 88\r\nConnection: close\r\n\r\n{\"error\":{\"code\":501,\"status\":\"UNIMPLEMENTED\",\"message\":\"countTokens is not supported\"}}"
#[verifier::opaque]
pub const RESP_COUNT_TOKENS_501: [u8; 191] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'5', b'0', b'1', b' ', b'N', b'o', b't',
    b' ', b'I', b'm', b'p', b'l', b'e', b'm', b'e', b'n', b't', b'e', b'd', b'\r', b'\n', b'C',
    b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p',
    b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n',
    b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ',
    b'8', b'8', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':',
    b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"', b'e', b'r', b'r',
    b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'5', b'0', b'1', b',',
    b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':', b'"', b'U', b'N', b'I', b'M', b'P', b'L',
    b'E', b'M', b'E', b'N', b'T', b'E', b'D', b'"', b',', b'"', b'm', b'e', b's', b's', b'a', b'g',
    b'e', b'"', b':', b'"', b'c', b'o', b'u', b'n', b't', b'T', b'o', b'k', b'e', b'n', b's', b' ',
    b'i', b's', b' ', b'n', b'o', b't', b' ', b's', b'u', b'p', b'p', b'o', b'r', b't', b'e', b'd',
    b'"', b'}', b'}',
];
// "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: 94\r\nConnection: close\r\n\r\n{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"proxy capacity or budget busy\"}}"
#[verifier::opaque]
pub const RESP_BUSY_429: [u8; 199] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'4', b'2', b'9', b' ', b'T', b'o', b'o',
    b' ', b'M', b'a', b'n', b'y', b' ', b'R', b'e', b'q', b'u', b'e', b's', b't', b's', b'\r',
    b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ',
    b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n',
    b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't',
    b'h', b':', b' ', b'9', b'4', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i',
    b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"',
    b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'4',
    b'2', b'9', b',', b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':', b'"', b'R', b'E', b'S',
    b'O', b'U', b'R', b'C', b'E', b'_', b'E', b'X', b'H', b'A', b'U', b'S', b'T', b'E', b'D', b'"',
    b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'p', b'r', b'o', b'x',
    b'y', b' ', b'c', b'a', b'p', b'a', b'c', b'i', b't', b'y', b' ', b'o', b'r', b' ', b'b', b'u',
    b'd', b'g', b'e', b't', b' ', b'b', b'u', b's', b'y', b'"', b'}', b'}',
];
// "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 86\r\nConnection: close\r\n\r\n{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"proxy admission closed\"}}"
#[verifier::opaque]
pub const RESP_CLOSED_403: [u8; 183] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'4', b'0', b'3', b' ', b'F', b'o', b'r',
    b'b', b'i', b'd', b'd', b'e', b'n', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't',
    b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i',
    b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n',
    b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ', b'8', b'6', b'\r', b'\n', b'C',
    b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e',
    b'\r', b'\n', b'\r', b'\n', b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"',
    b'c', b'o', b'd', b'e', b'"', b':', b'4', b'0', b'3', b',', b'"', b's', b't', b'a', b't', b'u',
    b's', b'"', b':', b'"', b'P', b'E', b'R', b'M', b'I', b'S', b'S', b'I', b'O', b'N', b'_', b'D',
    b'E', b'N', b'I', b'E', b'D', b'"', b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"',
    b':', b'"', b'p', b'r', b'o', b'x', b'y', b' ', b'a', b'd', b'm', b'i', b's', b's', b'i', b'o',
    b'n', b' ', b'c', b'l', b'o', b's', b'e', b'd', b'"', b'}', b'}',
];
// "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: 88\r\nConnection: close\r\n\r\n{\"error\":{\"code\":502,\"status\":\"BAD_GATEWAY\",\"message\":\"upstream authentication failed\"}}"
#[verifier::opaque]
pub const RESP_AUTH_FAIL_502: [u8; 187] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'5', b'0', b'2', b' ', b'B', b'a', b'd',
    b' ', b'G', b'a', b't', b'e', b'w', b'a', b'y', b'\r', b'\n', b'C', b'o', b'n', b't', b'e',
    b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a',
    b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n', b'C', b'o', b'n', b't',
    b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ', b'8', b'8', b'\r',
    b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':', b' ', b'c', b'l',
    b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"',
    b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'5', b'0', b'2', b',', b'"', b's', b't',
    b'a', b't', b'u', b's', b'"', b':', b'"', b'B', b'A', b'D', b'_', b'G', b'A', b'T', b'E', b'W',
    b'A', b'Y', b'"', b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'u',
    b'p', b's', b't', b'r', b'e', b'a', b'm', b' ', b'a', b'u', b't', b'h', b'e', b'n', b't', b'i',
    b'c', b'a', b't', b'i', b'o', b'n', b' ', b'f', b'a', b'i', b'l', b'e', b'd', b'"', b'}', b'}',
];
// "HTTP/1.1 502 Bad Gateway\r\nContent-Type: application/json\r\nContent-Length: 72\r\nConnection: close\r\n\r\n{\"error\":{\"code\":502,\"status\":\"BAD_GATEWAY\",\"message\":\"upstream error\"}}"
#[verifier::opaque]
pub const RESP_INTERNAL_502: [u8; 171] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'5', b'0', b'2', b' ', b'B', b'a', b'd',
    b' ', b'G', b'a', b't', b'e', b'w', b'a', b'y', b'\r', b'\n', b'C', b'o', b'n', b't', b'e',
    b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a',
    b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n', b'C', b'o', b'n', b't',
    b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ', b'7', b'2', b'\r',
    b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':', b' ', b'c', b'l',
    b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"',
    b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'5', b'0', b'2', b',', b'"', b's', b't',
    b'a', b't', b'u', b's', b'"', b':', b'"', b'B', b'A', b'D', b'_', b'G', b'A', b'T', b'E', b'W',
    b'A', b'Y', b'"', b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'u',
    b'p', b's', b't', b'r', b'e', b'a', b'm', b' ', b'e', b'r', b'r', b'o', b'r', b'"', b'}', b'}',
];
// "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 88\r\nConnection: close\r\n\r\n{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"message\":\"upstream rejected request\"}}"
#[verifier::opaque]
pub const RESP_UPSTREAM_400: [u8; 187] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'4', b'0', b'0', b' ', b'B', b'a', b'd',
    b' ', b'R', b'e', b'q', b'u', b'e', b's', b't', b'\r', b'\n', b'C', b'o', b'n', b't', b'e',
    b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a',
    b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n', b'C', b'o', b'n', b't',
    b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ', b'8', b'8', b'\r',
    b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':', b' ', b'c', b'l',
    b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"',
    b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'4', b'0', b'0', b',', b'"', b's', b't',
    b'a', b't', b'u', b's', b'"', b':', b'"', b'I', b'N', b'V', b'A', b'L', b'I', b'D', b'_', b'A',
    b'R', b'G', b'U', b'M', b'E', b'N', b'T', b'"', b',', b'"', b'm', b'e', b's', b's', b'a', b'g',
    b'e', b'"', b':', b'"', b'u', b'p', b's', b't', b'r', b'e', b'a', b'm', b' ', b'r', b'e', b'j',
    b'e', b'c', b't', b'e', b'd', b' ', b'r', b'e', b'q', b'u', b'e', b's', b't', b'"', b'}', b'}',
];
// "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 90\r\nConnection: close\r\n\r\n{\"error\":{\"code\":403,\"status\":\"PERMISSION_DENIED\",\"message\":\"upstream permission denied\"}}"
#[verifier::opaque]
pub const RESP_UPSTREAM_403: [u8; 187] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'4', b'0', b'3', b' ', b'F', b'o', b'r',
    b'b', b'i', b'd', b'd', b'e', b'n', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't',
    b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i',
    b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n',
    b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ', b'9', b'0', b'\r', b'\n', b'C',
    b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e',
    b'\r', b'\n', b'\r', b'\n', b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"',
    b'c', b'o', b'd', b'e', b'"', b':', b'4', b'0', b'3', b',', b'"', b's', b't', b'a', b't', b'u',
    b's', b'"', b':', b'"', b'P', b'E', b'R', b'M', b'I', b'S', b'S', b'I', b'O', b'N', b'_', b'D',
    b'E', b'N', b'I', b'E', b'D', b'"', b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"',
    b':', b'"', b'u', b'p', b's', b't', b'r', b'e', b'a', b'm', b' ', b'p', b'e', b'r', b'm', b'i',
    b's', b's', b'i', b'o', b'n', b' ', b'd', b'e', b'n', b'i', b'e', b'd', b'"', b'}', b'}',
];
// "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 83\r\nConnection: close\r\n\r\n{\"error\":{\"code\":404,\"status\":\"NOT_FOUND\",\"message\":\"upstream resource not found\"}}"
#[verifier::opaque]
pub const RESP_UPSTREAM_404: [u8; 180] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'4', b'0', b'4', b' ', b'N', b'o', b't',
    b' ', b'F', b'o', b'u', b'n', b'd', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't',
    b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i',
    b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n',
    b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ', b'8', b'3', b'\r', b'\n', b'C',
    b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e',
    b'\r', b'\n', b'\r', b'\n', b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"',
    b'c', b'o', b'd', b'e', b'"', b':', b'4', b'0', b'4', b',', b'"', b's', b't', b'a', b't', b'u',
    b's', b'"', b':', b'"', b'N', b'O', b'T', b'_', b'F', b'O', b'U', b'N', b'D', b'"', b',', b'"',
    b'm', b'e', b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'u', b'p', b's', b't', b'r', b'e',
    b'a', b'm', b' ', b'r', b'e', b's', b'o', b'u', b'r', b'c', b'e', b' ', b'n', b'o', b't', b' ',
    b'f', b'o', b'u', b'n', b'd', b'"', b'}', b'}',
];
// "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: 86\r\nConnection: close\r\n\r\n{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"upstream rate limited\"}}"
#[verifier::opaque]
pub const RESP_UPSTREAM_429: [u8; 191] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'4', b'2', b'9', b' ', b'T', b'o', b'o',
    b' ', b'M', b'a', b'n', b'y', b' ', b'R', b'e', b'q', b'u', b'e', b's', b't', b's', b'\r',
    b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ',
    b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n',
    b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't',
    b'h', b':', b' ', b'8', b'6', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i',
    b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"',
    b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'4',
    b'2', b'9', b',', b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':', b'"', b'R', b'E', b'S',
    b'O', b'U', b'R', b'C', b'E', b'_', b'E', b'X', b'H', b'A', b'U', b'S', b'T', b'E', b'D', b'"',
    b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'u', b'p', b's', b't',
    b'r', b'e', b'a', b'm', b' ', b'r', b'a', b't', b'e', b' ', b'l', b'i', b'm', b'i', b't', b'e',
    b'd', b'"', b'}', b'}',
];
// "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: 78\r\nConnection: close\r\n\r\n{\"error\":{\"code\":500,\"status\":\"INTERNAL\",\"message\":\"upstream internal error\"}}"
#[verifier::opaque]
pub const RESP_UPSTREAM_500: [u8; 187] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'5', b'0', b'0', b' ', b'I', b'n', b't',
    b'e', b'r', b'n', b'a', b'l', b' ', b'S', b'e', b'r', b'v', b'e', b'r', b' ', b'E', b'r', b'r',
    b'o', b'r', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p',
    b'e', b':', b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j',
    b's', b'o', b'n', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e',
    b'n', b'g', b't', b'h', b':', b' ', b'7', b'8', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e',
    b'c', b't', b'i', b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r',
    b'\n', b'{', b'"', b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd',
    b'e', b'"', b':', b'5', b'0', b'0', b',', b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':',
    b'"', b'I', b'N', b'T', b'E', b'R', b'N', b'A', b'L', b'"', b',', b'"', b'm', b'e', b's', b's',
    b'a', b'g', b'e', b'"', b':', b'"', b'u', b'p', b's', b't', b'r', b'e', b'a', b'm', b' ', b'i',
    b'n', b't', b'e', b'r', b'n', b'a', b'l', b' ', b'e', b'r', b'r', b'o', b'r', b'"', b'}', b'}',
];
// "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 78\r\nConnection: close\r\n\r\n{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"upstream unavailable\"}}"
#[verifier::opaque]
pub const RESP_UPSTREAM_503: [u8; 185] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'5', b'0', b'3', b' ', b'S', b'e', b'r',
    b'v', b'i', b'c', b'e', b' ', b'U', b'n', b'a', b'v', b'a', b'i', b'l', b'a', b'b', b'l', b'e',
    b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':',
    b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o',
    b'n', b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g',
    b't', b'h', b':', b' ', b'7', b'8', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't',
    b'i', b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{',
    b'"', b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':',
    b'5', b'0', b'3', b',', b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':', b'"', b'U', b'N',
    b'A', b'V', b'A', b'I', b'L', b'A', b'B', b'L', b'E', b'"', b',', b'"', b'm', b'e', b's', b's',
    b'a', b'g', b'e', b'"', b':', b'"', b'u', b'p', b's', b't', b'r', b'e', b'a', b'm', b' ', b'u',
    b'n', b'a', b'v', b'a', b'i', b'l', b'a', b'b', b'l', b'e', b'"', b'}', b'}',
];
// "HTTP/1.1 504 Gateway Timeout\r\nContent-Type: application/json\r\nContent-Length: 80\r\nConnection: close\r\n\r\n{\"error\":{\"code\":504,\"status\":\"DEADLINE_EXCEEDED\",\"message\":\"upstream timeout\"}}"
#[verifier::opaque]
pub const RESP_UPSTREAM_504: [u8; 183] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'5', b'0', b'4', b' ', b'G', b'a', b't',
    b'e', b'w', b'a', b'y', b' ', b'T', b'i', b'm', b'e', b'o', b'u', b't', b'\r', b'\n', b'C',
    b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ', b'a', b'p', b'p',
    b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n', b'\r', b'\n',
    b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't', b'h', b':', b' ',
    b'8', b'0', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i', b'o', b'n', b':',
    b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"', b'e', b'r', b'r',
    b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'5', b'0', b'4', b',',
    b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':', b'"', b'D', b'E', b'A', b'D', b'L', b'I',
    b'N', b'E', b'_', b'E', b'X', b'C', b'E', b'E', b'D', b'E', b'D', b'"', b',', b'"', b'm', b'e',
    b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'u', b'p', b's', b't', b'r', b'e', b'a', b'm',
    b' ', b't', b'i', b'm', b'e', b'o', b'u', b't', b'"', b'}', b'}',
];
// "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nRetry-After: "
#[verifier::opaque]
pub const RESP_429_RA_PREFIX: [u8; 77] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'4', b'2', b'9', b' ', b'T', b'o', b'o',
    b' ', b'M', b'a', b'n', b'y', b' ', b'R', b'e', b'q', b'u', b'e', b's', b't', b's', b'\r',
    b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':', b' ',
    b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o', b'n',
    b'\r', b'\n', b'R', b'e', b't', b'r', b'y', b'-', b'A', b'f', b't', b'e', b'r', b':', b' ',
];
// "\r\nContent-Length: 86\r\nConnection: close\r\n\r\n{\"error\":{\"code\":429,\"status\":\"RESOURCE_EXHAUSTED\",\"message\":\"upstream rate limited\"}}"
#[verifier::opaque]
pub const RESP_429_RA_TAIL: [u8; 129] = [
    b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't',
    b'h', b':', b' ', b'8', b'6', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i',
    b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"',
    b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'4',
    b'2', b'9', b',', b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':', b'"', b'R', b'E', b'S',
    b'O', b'U', b'R', b'C', b'E', b'_', b'E', b'X', b'H', b'A', b'U', b'S', b'T', b'E', b'D', b'"',
    b',', b'"', b'm', b'e', b's', b's', b'a', b'g', b'e', b'"', b':', b'"', b'u', b'p', b's', b't',
    b'r', b'e', b'a', b'm', b' ', b'r', b'a', b't', b'e', b' ', b'l', b'i', b'm', b'i', b't', b'e',
    b'd', b'"', b'}', b'}',
];
// "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: "
#[verifier::opaque]
pub const RESP_503_RA_PREFIX: [u8; 79] = [
    b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b'5', b'0', b'3', b' ', b'S', b'e', b'r',
    b'v', b'i', b'c', b'e', b' ', b'U', b'n', b'a', b'v', b'a', b'i', b'l', b'a', b'b', b'l', b'e',
    b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'T', b'y', b'p', b'e', b':',
    b' ', b'a', b'p', b'p', b'l', b'i', b'c', b'a', b't', b'i', b'o', b'n', b'/', b'j', b's', b'o',
    b'n', b'\r', b'\n', b'R', b'e', b't', b'r', b'y', b'-', b'A', b'f', b't', b'e', b'r', b':',
    b' ',
];
// "\r\nContent-Length: 78\r\nConnection: close\r\n\r\n{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"upstream unavailable\"}}"
#[verifier::opaque]
pub const RESP_503_RA_TAIL: [u8; 121] = [
    b'\r', b'\n', b'C', b'o', b'n', b't', b'e', b'n', b't', b'-', b'L', b'e', b'n', b'g', b't',
    b'h', b':', b' ', b'7', b'8', b'\r', b'\n', b'C', b'o', b'n', b'n', b'e', b'c', b't', b'i',
    b'o', b'n', b':', b' ', b'c', b'l', b'o', b's', b'e', b'\r', b'\n', b'\r', b'\n', b'{', b'"',
    b'e', b'r', b'r', b'o', b'r', b'"', b':', b'{', b'"', b'c', b'o', b'd', b'e', b'"', b':', b'5',
    b'0', b'3', b',', b'"', b's', b't', b'a', b't', b'u', b's', b'"', b':', b'"', b'U', b'N', b'A',
    b'V', b'A', b'I', b'L', b'A', b'B', b'L', b'E', b'"', b',', b'"', b'm', b'e', b's', b's', b'a',
    b'g', b'e', b'"', b':', b'"', b'u', b'p', b's', b't', b'r', b'e', b'a', b'm', b' ', b'u', b'n',
    b'a', b'v', b'a', b'i', b'l', b'a', b'b', b'l', b'e', b'"', b'}', b'}',
];
// "bad_method"
#[verifier::opaque]
const RSN_BAD_METHOD: [u8; 10] = [b'b', b'a', b'd', b'_', b'm', b'e', b't', b'h', b'o', b'd'];
// "bad_version"
#[verifier::opaque]
const RSN_BAD_VERSION: [u8; 11] = [
    b'b', b'a', b'd', b'_', b'v', b'e', b'r', b's', b'i', b'o', b'n',
];
// "bad_path"
#[verifier::opaque]
const RSN_BAD_PATH: [u8; 8] = [b'b', b'a', b'd', b'_', b'p', b'a', b't', b'h'];
// "disallowed_model"
#[verifier::opaque]
const RSN_DISALLOWED_MODEL: [u8; 16] = [
    b'd', b'i', b's', b'a', b'l', b'l', b'o', b'w', b'e', b'd', b'_', b'm', b'o', b'd', b'e', b'l',
];
// "header_too_large"
#[verifier::opaque]
const RSN_HEADER_TOO_LARGE: [u8; 16] = [
    b'h', b'e', b'a', b'd', b'e', b'r', b'_', b't', b'o', b'o', b'_', b'l', b'a', b'r', b'g', b'e',
];
// "malformed_http"
#[verifier::opaque]
const RSN_MALFORMED_HTTP: [u8; 14] = [
    b'm', b'a', b'l', b'f', b'o', b'r', b'm', b'e', b'd', b'_', b'h', b't', b't', b'p',
];
// "duplicate_header"
#[verifier::opaque]
const RSN_DUPLICATE_HEADER: [u8; 16] = [
    b'd', b'u', b'p', b'l', b'i', b'c', b'a', b't', b'e', b'_', b'h', b'e', b'a', b'd', b'e', b'r',
];
// "forbidden_header"
#[verifier::opaque]
const RSN_FORBIDDEN_HEADER: [u8; 16] = [
    b'f', b'o', b'r', b'b', b'i', b'd', b'd', b'e', b'n', b'_', b'h', b'e', b'a', b'd', b'e', b'r',
];
// "missing_host"
#[verifier::opaque]
const RSN_MISSING_HOST: [u8; 12] = [
    b'm', b'i', b's', b's', b'i', b'n', b'g', b'_', b'h', b'o', b's', b't',
];
// "bad_content_length"
#[verifier::opaque]
const RSN_BAD_CONTENT_LENGTH: [u8; 18] = [
    b'b', b'a', b'd', b'_', b'c', b'o', b'n', b't', b'e', b'n', b't', b'_', b'l', b'e', b'n', b'g',
    b't', b'h',
];
// "body_too_large"
#[verifier::opaque]
const RSN_BODY_TOO_LARGE: [u8; 14] = [
    b'b', b'o', b'd', b'y', b'_', b't', b'o', b'o', b'_', b'l', b'a', b'r', b'g', b'e',
];
// "malformed_json"
#[verifier::opaque]
const RSN_MALFORMED_JSON: [u8; 14] = [
    b'm', b'a', b'l', b'f', b'o', b'r', b'm', b'e', b'd', b'_', b'j', b's', b'o', b'n',
];
// "duplicate_json_key"
#[verifier::opaque]
const RSN_DUPLICATE_JSON_KEY: [u8; 18] = [
    b'd', b'u', b'p', b'l', b'i', b'c', b'a', b't', b'e', b'_', b'j', b's', b'o', b'n', b'_', b'k',
    b'e', b'y',
];
// "json_limit_exceeded"
#[verifier::opaque]
const RSN_JSON_LIMIT_EXCEEDED: [u8; 19] = [
    b'j', b's', b'o', b'n', b'_', b'l', b'i', b'm', b'i', b't', b'_', b'e', b'x', b'c', b'e', b'e',
    b'd', b'e', b'd',
];
// "unknown_field"
#[verifier::opaque]
const RSN_UNKNOWN_FIELD: [u8; 13] = [
    b'u', b'n', b'k', b'n', b'o', b'w', b'n', b'_', b'f', b'i', b'e', b'l', b'd',
];
// "forbidden_field"
#[verifier::opaque]
const RSN_FORBIDDEN_FIELD: [u8; 15] = [
    b'f', b'o', b'r', b'b', b'i', b'd', b'd', b'e', b'n', b'_', b'f', b'i', b'e', b'l', b'd',
];
// "forbidden_tool"
#[verifier::opaque]
const RSN_FORBIDDEN_TOOL: [u8; 14] = [
    b'f', b'o', b'r', b'b', b'i', b'd', b'd', b'e', b'n', b'_', b't', b'o', b'o', b'l',
];
// "forbidden_schema_ref"
#[verifier::opaque]
const RSN_FORBIDDEN_SCHEMA_REF: [u8; 20] = [
    b'f', b'o', b'r', b'b', b'i', b'd', b'd', b'e', b'n', b'_', b's', b'c', b'h', b'e', b'm', b'a',
    b'_', b'r', b'e', b'f',
];
// "invalid_field_value"
#[verifier::opaque]
const RSN_INVALID_FIELD_VALUE: [u8; 19] = [
    b'i', b'n', b'v', b'a', b'l', b'i', b'd', b'_', b'f', b'i', b'e', b'l', b'd', b'_', b'v', b'a',
    b'l', b'u', b'e',
];
// "output_too_large"
#[verifier::opaque]
const RSN_OUTPUT_TOO_LARGE: [u8; 16] = [
    b'o', b'u', b't', b'p', b'u', b't', b'_', b't', b'o', b'o', b'_', b'l', b'a', b'r', b'g', b'e',
];
// "input_token_cap"
#[verifier::opaque]
const RSN_INPUT_TOKEN_CAP: [u8; 15] = [
    b'i', b'n', b'p', b'u', b't', b'_', b't', b'o', b'k', b'e', b'n', b'_', b'c', b'a', b'p',
];

// ---- Public types ----

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum FwdErrCode {
    PreSendAuthFail,
    Timeout,
    Transport,
    Deadline,
    Internal,
}

impl FwdErrCode {
    pub fn from_u8(v: u8) -> (res: Option<FwdErrCode>)
        ensures
            res == match v {
                1 => Some(FwdErrCode::PreSendAuthFail),
                2 => Some(FwdErrCode::Timeout),
                3 => Some(FwdErrCode::Transport),
                4 => Some(FwdErrCode::Deadline),
                5 => Some(FwdErrCode::Internal),
                _ => None,
            },
    {
        match v {
            1 => Some(FwdErrCode::PreSendAuthFail),
            2 => Some(FwdErrCode::Timeout),
            3 => Some(FwdErrCode::Transport),
            4 => Some(FwdErrCode::Deadline),
            5 => Some(FwdErrCode::Internal),
            _ => None,
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SanitizerAction {
    Continue,
    Retry401,
    Done,
}

pub struct SanitizerStep {
    pub emit: Vec<u8>,
    pub action: SanitizerAction,
    pub latch_auth_fail: bool,
}

#[derive(Copy, Clone)]
enum Phase {
    AwaitHead,
    AwaitRetryEnd,
    StreamingSse,
    BufferingJson,
    Done,
}

#[derive(Copy, Clone)]
struct UsageHwm {
    prompt: u64,
    tool_use_prompt: u64,
    candidates: u64,
    thoughts: u64,
    cached: u64,
    total: u64,
}

// ---- Public specification predicates ----

pub open spec fn spec_starts_with_http(s: Seq<u8>) -> bool {
    s.len() >= 8 && s.subrange(0, 8) == VERSION_HTTP11@
}

/// Spec mirror of `RouteOp::expected_ct_kind`.
pub open spec fn spec_expected_ct_kind(op: RouteOp) -> u8 {
    match op {
        RouteOp::StreamGenerateContent => 1,
        RouteOp::GenerateContent => 2,
    }
}

/// Every non-empty line in `s` begins with `data: `, there are no `\r` bytes,
/// and any non-empty `s` ends with `\n`. Rules out any HTTP status line or
/// injected `id:`/`event:`/`retry:` SSE field anywhere in `s`.
/// Kept opaque so its `s[i]` / `s[i +- k]` quantifier cannot trigger a
/// matching loop inside caller loop invariants; unfold via the SSE lemmas.
#[verifier::opaque]
pub open spec fn spec_is_sse_stream_bytes(s: Seq<u8>) -> bool {
    (forall|i: int| 0 <= i < s.len() ==> s[i] != b'\r')
        && (s.len() > 0 ==> s[s.len() - 1] == b'\n')
        && (forall|i: int|
            0 <= i < s.len()
                && (i == 0 || s[i - 1] == b'\n')
                && #[trigger] s[i] != b'\n'
                ==> i + 6 <= s.len()
                    && s[i] == b'd'
                    && s[i + 1] == b'a'
                    && s[i + 2] == b't'
                    && s[i + 3] == b'a'
                    && s[i + 4] == b':'
                    && s[i + 5] == b' ')
}

pub open spec fn spec_is_sse_head_plus_stream(s: Seq<u8>) -> bool {
    s.len() >= SSE_200_HEAD@.len()
        && s.subrange(0, SSE_200_HEAD@.len() as int) == SSE_200_HEAD@
        && spec_is_sse_stream_bytes(s.subrange(SSE_200_HEAD@.len() as int, s.len() as int))
}

pub open spec fn spec_retry_after_429(ra: u32) -> Seq<u8> {
    RESP_429_RA_PREFIX@ + spec_format_nat(ra as nat) + RESP_429_RA_TAIL@
}

pub open spec fn spec_retry_after_503(ra: u32) -> Seq<u8> {
    RESP_503_RA_PREFIX@ + spec_format_nat(ra as nat) + RESP_503_RA_TAIL@
}

/// Closed set of static upstream error HTTP responses (0 upstream bytes; only
/// `Retry-After` in `0..=300` varies on `429`/`503`).
pub open spec fn spec_is_static_error_http(s: Seq<u8>) -> bool {
    s == RESP_UPSTREAM_400@
        || s == RESP_AUTH_FAIL_502@
        || s == RESP_UPSTREAM_403@
        || s == RESP_UPSTREAM_404@
        || s == RESP_UPSTREAM_429@
        || s == RESP_UPSTREAM_500@
        || s == RESP_UPSTREAM_503@
        || s == RESP_UPSTREAM_504@
        || s == RESP_INTERNAL_502@
        || (exists|ra: u32|
            ra <= MAX_RETRY_AFTER_SECS && s == #[trigger] spec_retry_after_429(ra))
        || (exists|ra: u32|
            ra <= MAX_RETRY_AFTER_SECS && s == #[trigger] spec_retry_after_503(ra))
}

pub open spec fn spec_is_static_error_emit(s: Seq<u8>) -> bool {
    s.len() == 0 || s == SSE_ERR_EVENT@ || spec_is_static_error_http(s)
}

pub open spec fn spec_ends_with_sse_err(s: Seq<u8>) -> bool {
    s.len() >= SSE_ERR_EVENT@.len()
        && s.subrange(s.len() - SSE_ERR_EVENT@.len(), s.len() as int) == SSE_ERR_EVENT@
}

pub open spec fn spec_chunk_emit_ok(
    was_committed: bool,
    now_committed: bool,
    saw_error: bool,
    emit: Seq<u8>,
) -> bool {
    let hl = SSE_200_HEAD@.len() as int;
    if was_committed {
        spec_is_sse_stream_bytes(emit)
            && !spec_starts_with_http(emit)
            && if saw_error {
                emit.len() == 0
                    || (spec_ends_with_sse_err(emit) && spec_is_valid_sse_frames_plus_err(emit))
            } else {
                spec_is_valid_sse_frames(emit)
            }
    } else if !now_committed {
        emit.len() == 0
    } else if saw_error {
        emit == RESP_INTERNAL_502@
            || (spec_is_sse_head_plus_stream(emit)
                && spec_ends_with_sse_err(emit)
                && spec_is_valid_sse_frames_plus_err(emit.subrange(hl, emit.len() as int)))
    } else {
        spec_is_sse_head_plus_stream(emit)
            && emit.len() > hl
            && spec_is_valid_sse_frames(emit.subrange(hl, emit.len() as int))
    }
}

pub open spec fn spec_hwm_tuple_wf(h: (u64, u64, u64, u64, u64, u64)) -> bool {
    h.0 <= MAX_USAGE_FIELD_TOKENS
        && h.1 <= MAX_USAGE_FIELD_TOKENS
        && h.2 <= MAX_USAGE_FIELD_TOKENS
        && h.3 <= MAX_USAGE_FIELD_TOKENS
        && h.4 <= MAX_USAGE_FIELD_TOKENS
        && h.5 <= MAX_USAGE_FIELD_TOKENS
}

pub open spec fn spec_hwm_tuple_ge(
    cur: (u64, u64, u64, u64, u64, u64),
    prev: (u64, u64, u64, u64, u64, u64),
) -> bool {
    cur.0 >= prev.0
        && cur.1 >= prev.1
        && cur.2 >= prev.2
        && cur.3 >= prev.3
        && cur.4 >= prev.4
        && cur.5 >= prev.5
}

pub open spec fn spec_hwm_merge(
    prev: (u64, u64, u64, u64, u64, u64),
    obs: (u64, u64, u64, u64, u64, u64),
) -> (u64, u64, u64, u64, u64, u64) {
    (
        spec_max_u64(prev.0, obs.0),
        spec_max_u64(prev.1, obs.1),
        spec_max_u64(prev.2, obs.2),
        spec_max_u64(prev.3, obs.3),
        spec_max_u64(prev.4, obs.4),
        spec_max_u64(prev.5, obs.5),
    )
}

pub open spec fn spec_usage_from_hwm(h: (u64, u64, u64, u64, u64, u64)) -> ObservedUsage {
    let prompt = (h.0 + h.1) as u64;
    let output = (h.2 + h.3) as u64;
    let reasoning = h.3;
    let count = spec_max_u64(h.5, (prompt + output) as u64);
    let cached = spec_min_u64(h.4, spec_min_u64(prompt, count));
    ObservedUsage {
        prompt_tokens: prompt,
        output_tokens: output,
        reasoning_tokens: reasoning,
        cached_tokens: cached,
        total_tokens: count,
    }
}

pub open spec fn spec_is_refusal_finish_reason(s: Seq<u8>) -> bool {
    s == FR_SAFETY@
        || s == FR_RECITATION@
        || s == FR_BLOCKLIST@
        || s == FR_PROHIBITED_CONTENT@
        || s == FR_SPII@
        || s == FR_IMAGE_SAFETY@
        || s == FR_IMAGE_PROHIBITED_CONTENT@
        || s == FR_IMAGE_RECITATION@
}

pub open spec fn spec_settle_outcome(
    pre_stream_zero: bool,
    clean_end: bool,
    saw_terminal: bool,
    saw_terminal_usage: bool,
    saw_error: bool,
    hwm: (u64, u64, u64, u64, u64, u64),
    tool_calls: u32,
    refusal: bool,
) -> SettleOutcome {
    let usage = spec_usage_from_hwm(hwm);
    if pre_stream_zero {
        SettleOutcome::PreStreamZero
    } else if clean_end && saw_terminal && saw_terminal_usage && !saw_error {
        SettleOutcome::Complete { usage, tool_calls, refusal }
    } else {
        SettleOutcome::Incomplete {
            observed_total: usage.total_tokens,
            tool_calls,
            refusal,
        }
    }
}

pub open spec fn spec_is_json_safe_ascii(s: Seq<u8>) -> bool {
    forall|i: int| 0 <= i < s.len() ==> 0x20 <= s[i] && s[i] <= 0x7e && s[i] != b'"' && s[i] != b'\\'
}

// ---- Parsed response metering, terminal/error, and SSE framing specs ----

pub open spec fn spec_parse_usage_field(v: SpecJson) -> Option<u64> {
    match v {
        SpecJson::Number(lex) => match spec_parse_u64_lexeme(lex) {
            Some(n) => if n <= MAX_USAGE_FIELD_TOKENS { Some(n) } else { None },
            None => None,
        },
        _ => None,
    }
}

/// Looks up one optional `usageMetadata` integer field: `Some((0, false))` when
/// absent, `Some((n, true))` when valid, or `None` when malformed/out of range.
pub open spec fn spec_usage_entry(
    entries: Seq<(Seq<u8>, SpecJson)>,
    key: Seq<u8>,
) -> Option<(u64, bool)> {
    match spec_obj_lookup(entries, key) {
        None => Some((0u64, false)),
        Some(v) => match spec_parse_usage_field(v) {
            Some(n) => Some((n, true)),
            None => None,
        },
    }
}

/// Parses `usageMetadata` into `(prompt, tool_use_prompt, candidates, thoughts,
/// cached, total)` and whether at least one non-cache metered field is present.
/// `cachedContentTokenCount` is still merged into the HWM tuple, but does NOT
/// alone establish `saw_usage` because cached tokens are a subset rather than
/// independent evidence of total usage.
pub open spec fn spec_parse_usage_metadata(
    v: SpecJson,
) -> Option<((u64, u64, u64, u64, u64, u64), bool)> {
    match v {
        SpecJson::Object(entries) => match (
            spec_usage_entry(entries, RK_PROMPT_TOKENS@),
            spec_usage_entry(entries, RK_TOOL_USE_PROMPT_TOKENS@),
            spec_usage_entry(entries, RK_CANDIDATES_TOKENS@),
            spec_usage_entry(entries, RK_THOUGHTS_TOKENS@),
            spec_usage_entry(entries, RK_CACHED_TOKENS@),
            spec_usage_entry(entries, RK_TOTAL_TOKENS@),
        ) {
            (
                Some((p, hp)),
                Some((tup, htup)),
                Some((cand, hcand)),
                Some((th, hth)),
                Some((cached, _hcached)),
                Some((total, htotal)),
            ) => Some(((p, tup, cand, th, cached, total), hp || htup || hcand || hth || htotal)),
            _ => None,
        },
        _ => None,
    }
}

pub open spec fn spec_resp_has_error(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) => spec_obj_lookup(entries, RK_ERROR@).is_some(),
        _ => false,
    }
}

/// Extracts `(obs_hwm, saw_metered)` from a parsed top-level response object.
/// Returns `None` if `v` is not an object or its `usageMetadata` is malformed.
pub open spec fn spec_resp_usage(
    v: SpecJson,
) -> Option<((u64, u64, u64, u64, u64, u64), bool)> {
    match v {
        SpecJson::Object(entries) => match spec_obj_lookup(entries, RK_USAGE_METADATA@) {
            None => Some(((0u64, 0u64, 0u64, 0u64, 0u64, 0u64), false)),
            Some(um) => spec_parse_usage_metadata(um),
        },
        _ => None,
    }
}

pub open spec fn spec_resp_prompt_blocked(v: SpecJson) -> bool {
    match v {
        SpecJson::Object(entries) => match spec_obj_lookup(entries, RK_PROMPT_FEEDBACK@) {
            Some(SpecJson::Object(pf)) => match spec_obj_lookup(pf, RK_BLOCK_REASON@) {
                Some(SpecJson::Str(br)) => br.len() > 0 && br != V_BLOCK_UNSPECIFIED@,
                _ => false,
            },
            _ => false,
        },
        _ => false,
    }
}

pub open spec fn spec_resp_finish_reason(v: SpecJson) -> Option<Seq<u8>> {
    match v {
        SpecJson::Object(entries) => match spec_obj_lookup(entries, RK_CANDIDATES@) {
            Some(SpecJson::Array(cands)) => if cands.len() > 0 {
                match cands[0] {
                    SpecJson::Object(c0) => match spec_obj_lookup(c0, RK_FINISH_REASON@) {
                        Some(SpecJson::Str(fr)) =>
                            if fr.len() > 0 && fr != V_FINISH_UNSPECIFIED@ {
                                Some(fr)
                            } else {
                                None
                            },
                        _ => None,
                    },
                    _ => None,
                }
            } else {
                None
            },
            _ => None,
        },
        _ => None,
    }
}

pub open spec fn spec_resp_is_terminal(v: SpecJson) -> bool {
    spec_resp_prompt_blocked(v) || spec_resp_finish_reason(v).is_some()
}

pub open spec fn spec_resp_is_refusal(v: SpecJson) -> bool {
    spec_resp_prompt_blocked(v)
        || match spec_resp_finish_reason(v) {
            Some(fr) => spec_is_refusal_finish_reason(fr),
            None => false,
        }
}

pub open spec fn spec_valid_resp_json(v: SpecJson) -> bool {
    spec_is_object(v) && !spec_resp_has_error(v) && spec_resp_usage(v).is_some()
}

pub open spec fn spec_valid_sse_val(v: SpecJson) -> bool {
    spec_valid_resp_json(v)
        && spec_json_wf(v, MAX_JSON_DEPTH as nat)
        && spec_emit_json(v, MAX_JSON_DEPTH as nat).len() <= MAX_SSE_EVENT_BYTES
        && spec_parse(spec_emit_json(v, MAX_JSON_DEPTH as nat)) == Some(v)
}

pub open spec fn spec_is_valid_json_200(emit: Seq<u8>, v: SpecJson) -> bool {
    let compact = spec_emit_json(v, MAX_JSON_DEPTH as nat);
    spec_valid_resp_json(v)
        && spec_json_wf(v, MAX_JSON_DEPTH as nat)
        && compact.len() <= MAX_NONSTREAM_RESP_BYTES
        && spec_parse(compact) == Some(v)
        && emit == HTTP_200_JSON_HEAD_PREFIX@
            + spec_format_nat(compact.len())
            + HTTP_CONN_CLOSE_END@
            + compact
}

/// Pure ghost result of extracting `data:` lines from one `\n`-normalized SSE
/// event buffer. Kept free of `impl` blocks for plain-build ghost erasure.
pub ghost enum SpecSseEvent {
    NoData,
    Data(Seq<u8>),
    Malformed,
}

pub open spec fn spec_find_lf(buf: Seq<u8>, pos: int) -> int
    decreases buf.len() - pos,
{
    if 0 <= pos && pos < buf.len() && buf[pos] != b'\n' {
        spec_find_lf(buf, pos + 1)
    } else {
        pos
    }
}

pub open spec fn spec_sse_line_matches_field(
    buf: Seq<u8>,
    start: int,
    end: int,
    field: Seq<u8>,
) -> bool {
    let len = end - start;
    let fl = field.len() as int;
    if len == fl {
        buf.subrange(start, end) == field
    } else if len > fl {
        buf.subrange(start, start + fl) == field && buf[start + fl] == b':'
    } else {
        false
    }
}

/// Accepts an SSE `event` line only when its OWS-trimmed value is empty or
/// `message` (rejecting e.g. `event: error` as malformed).
pub open spec fn spec_sse_event_line_ok(buf: Seq<u8>, start: int, end: int) -> bool {
    spec_sse_line_matches_field(buf, start, end, SSE_EVENT@)
        && (end - start == 5
            || (exists|vs: int, ve: int|
                start + 6 <= vs <= ve <= end
                    && (forall|i: int| start + 6 <= i < vs ==> buf[i] == b' ' || buf[i] == b'\t')
                    && (forall|i: int| ve <= i < end ==> buf[i] == b' ' || buf[i] == b'\t')
                    && (vs == ve || #[trigger] buf.subrange(vs, ve) == SSE_MESSAGE@)))
}

pub open spec fn spec_extract_sse_data_from(
    buf: Seq<u8>,
    pos: int,
    has_data: bool,
    acc: Seq<u8>,
) -> SpecSseEvent
    decreases buf.len() - pos,
{
    if pos < 0 || pos >= buf.len() {
        if has_data {
            SpecSseEvent::Data(acc)
        } else {
            SpecSseEvent::NoData
        }
    } else {
        let end = spec_find_lf(buf, pos);
        if end < pos || end > buf.len() {
            SpecSseEvent::Malformed
        } else {
            let next_pos = if end < buf.len() { end + 1 } else { buf.len() as int };
            let len = end - pos;
            if len == 0 {
                spec_extract_sse_data_from(buf, next_pos, has_data, acc)
            } else if buf[pos] == b':'
                || spec_sse_line_matches_field(buf, pos, end, K_ID@)
                || spec_sse_event_line_ok(buf, pos, end)
                || spec_sse_line_matches_field(buf, pos, end, SSE_RETRY@)
            {
                spec_extract_sse_data_from(buf, next_pos, has_data, acc)
            } else if len == 4 && buf.subrange(pos, end) == K_DATA@ {
                let next_acc = if has_data { acc.push(b'\n') } else { acc };
                spec_extract_sse_data_from(buf, next_pos, true, next_acc)
            } else if len > 4 && buf.subrange(pos, pos + 4) == K_DATA@ && buf[pos + 4] == b':' {
                let vs = if pos + 5 < end && buf[pos + 5] == b' ' { pos + 6 } else { pos + 5 };
                let base = if has_data { acc.push(b'\n') } else { acc };
                spec_extract_sse_data_from(buf, next_pos, true, base + buf.subrange(vs, end))
            } else {
                SpecSseEvent::Malformed
            }
        }
    }
}

pub open spec fn spec_extract_sse_data(buf: Seq<u8>) -> SpecSseEvent {
    spec_extract_sse_data_from(buf, 0, false, Seq::empty())
}

/// Pure ghost SSE event-framing step over one incoming byte. Returns `None` on
/// event-buffer overflow (`> MAX_SSE_EVENT_BYTES`), or
/// `Some((next_buf, next_line_len, next_pending_cr, dispatched_event))`.
pub open spec fn spec_sse_feed_byte(
    buf: Seq<u8>,
    line_len: nat,
    pending_cr: bool,
    b: u8,
) -> Option<(Seq<u8>, nat, bool, Option<Seq<u8>>)> {
    if pending_cr && b == b'\n' {
        Some((buf, line_len, false, None))
    } else if b == b'\r' || b == b'\n' {
        let next_cr = b == b'\r';
        if line_len == 0 {
            if buf.len() > 0 {
                Some((Seq::empty(), 0nat, next_cr, Some(buf)))
            } else {
                Some((buf, 0nat, next_cr, None))
            }
        } else if buf.len() >= MAX_SSE_EVENT_BYTES {
            None
        } else {
            Some((buf.push(b'\n'), 0nat, next_cr, None))
        }
    } else if buf.len() >= MAX_SSE_EVENT_BYTES {
        None
    } else {
        Some((buf.push(b), line_len + 1, false, None))
    }
}

/// Folds `spec_sse_feed_byte` over `bytes` starting from `(buf0, ll0, cr0)`.
pub open spec fn spec_sse_feed_bytes(
    buf0: Seq<u8>,
    ll0: nat,
    cr0: bool,
    bytes: Seq<u8>,
) -> Option<(Seq<u8>, nat, bool, Seq<Seq<u8>>)>
    decreases bytes.len(),
{
    if bytes.len() == 0 {
        Some((buf0, ll0, cr0, Seq::empty()))
    } else {
        let last = bytes.len() - 1;
        match spec_sse_feed_bytes(buf0, ll0, cr0, bytes.subrange(0, last)) {
            None => None,
            Some((buf, ll, cr, evs)) => match spec_sse_feed_byte(buf, ll, cr, bytes[last]) {
                None => None,
                Some((nb, nll, ncr, None)) => Some((nb, nll, ncr, evs)),
                Some((nb, nll, ncr, Some(ev))) => Some((nb, nll, ncr, evs.push(ev))),
            },
        }
    }
}

/// Evaluates one completed `\n`-normalized SSE event: `Some(None)` when it has
/// no `data:` lines, `Some(Some(v))` when its extracted `data:` parses to a
/// validated non-error SSE response object, or `None` otherwise.
pub open spec fn spec_sse_event_value(ev: Seq<u8>) -> Option<Option<SpecJson>> {
    match spec_extract_sse_data(ev) {
        SpecSseEvent::NoData => Some(None),
        SpecSseEvent::Malformed => None,
        SpecSseEvent::Data(d) => match spec_parse(d) {
            Some(v) => if spec_valid_sse_val(v) { Some(Some(v)) } else { None },
            None => None,
        },
    }
}

pub open spec fn spec_sse_events_values(evs: Seq<Seq<u8>>) -> Option<Seq<SpecJson>>
    decreases evs.len(),
{
    if evs.len() == 0 {
        Some(Seq::empty())
    } else {
        let last = evs.len() - 1;
        match spec_sse_events_values(evs.subrange(0, last)) {
            None => None,
            Some(vals) => match spec_sse_event_value(evs[last]) {
                None => None,
                Some(None) => Some(vals),
                Some(Some(v)) => Some(vals.push(v)),
            },
        }
    }
}

pub open spec fn spec_sse_frame_of(v: SpecJson) -> Seq<u8> {
    SSE_DATA_PREFIX@ + spec_emit_json(v, MAX_JSON_DEPTH as nat) + seq![b'\n', b'\n']
}

pub open spec fn spec_sse_frames_of(vals: Seq<SpecJson>) -> Seq<u8>
    decreases vals.len(),
{
    if vals.len() == 0 {
        Seq::empty()
    } else {
        let last = vals.len() - 1;
        spec_sse_frames_of(vals.subrange(0, last)) + spec_sse_frame_of(vals[last])
    }
}

pub open spec fn spec_all_valid_sse_vals(vals: Seq<SpecJson>) -> bool {
    forall|k: int| 0 <= k < vals.len() ==> spec_valid_sse_val(#[trigger] vals[k])
}

pub open spec fn spec_is_valid_sse_frames(s: Seq<u8>) -> bool {
    exists|vals: Seq<SpecJson>|
        spec_all_valid_sse_vals(vals) && s == #[trigger] spec_sse_frames_of(vals)
}

pub open spec fn spec_is_valid_sse_frames_plus_err(s: Seq<u8>) -> bool {
    exists|vals: Seq<SpecJson>|
        spec_all_valid_sse_vals(vals)
            && s == (#[trigger] spec_sse_frames_of(vals)) + SSE_ERR_EVENT@
}

pub open spec fn spec_sse_emit_for_vals(
    was_committed: bool,
    now_committed: bool,
    saw_error: bool,
    emit: Seq<u8>,
    vals: Seq<SpecJson>,
) -> bool {
    let frames = spec_sse_frames_of(vals);
    if !saw_error {
        if was_committed {
            now_committed && emit == frames
        } else if vals.len() == 0 {
            !now_committed && emit.len() == 0
        } else {
            now_committed && emit == SSE_200_HEAD@ + frames
        }
    } else {
        now_committed && if was_committed {
            emit == frames + SSE_ERR_EVENT@
        } else if vals.len() == 0 {
            emit == RESP_INTERNAL_502@
        } else {
            emit == SSE_200_HEAD@ + frames + SSE_ERR_EVENT@
        }
    }
}

pub open spec fn spec_fold_resp_hwm(
    base: (u64, u64, u64, u64, u64, u64),
    vals: Seq<SpecJson>,
) -> (u64, u64, u64, u64, u64, u64)
    decreases vals.len(),
{
    if vals.len() == 0 {
        base
    } else {
        let last = vals.len() - 1;
        let prev = spec_fold_resp_hwm(base, vals.subrange(0, last));
        match spec_resp_usage(vals[last]) {
            Some((obs, _)) => spec_hwm_merge(prev, obs),
            None => prev,
        }
    }
}

pub open spec fn spec_any_resp_metered(vals: Seq<SpecJson>) -> bool {
    exists|k: int| 0 <= k < vals.len() && match spec_resp_usage(#[trigger] vals[k]) {
        Some((_, metered)) => metered,
        None => false,
    }
}

pub open spec fn spec_any_resp_terminal(vals: Seq<SpecJson>) -> bool {
    exists|k: int| 0 <= k < vals.len() && spec_resp_is_terminal(#[trigger] vals[k])
}

/// Folds whether metered `usageMetadata` has been observed on or after the
/// terminal event (starting from `(base_term, base_terminal_usage)`).
pub open spec fn spec_fold_terminal_usage(
    base_term: bool,
    base_terminal_usage: bool,
    vals: Seq<SpecJson>,
) -> bool
    decreases vals.len(),
{
    if vals.len() == 0 {
        base_terminal_usage
    } else {
        let last = vals.len() - 1;
        let init = vals.subrange(0, last);
        let prev_tu = spec_fold_terminal_usage(base_term, base_terminal_usage, init);
        let now_term = base_term
            || spec_any_resp_terminal(init)
            || spec_resp_is_terminal(vals[last]);
        let metered = match spec_resp_usage(vals[last]) {
            Some((_, m)) => m,
            None => false,
        };
        prev_tu || (now_term && metered)
    }
}

pub open spec fn spec_any_resp_refusal(vals: Seq<SpecJson>) -> bool {
    exists|k: int| 0 <= k < vals.len() && spec_resp_is_refusal(#[trigger] vals[k])
}

// ---- Proof lemmas ----

pub proof fn lemma_sse_stream_empty()
    ensures
        spec_is_sse_stream_bytes(Seq::<u8>::empty()),
        !spec_starts_with_http(Seq::<u8>::empty()),
        spec_is_valid_sse_frames(Seq::<u8>::empty()),
{
    reveal(spec_is_sse_stream_bytes);
    let empty_vals = Seq::<SpecJson>::empty();
    assert(spec_all_valid_sse_vals(empty_vals));
    assert(spec_sse_frames_of(empty_vals) == Seq::<u8>::empty());
}

pub proof fn lemma_sse_stream_no_http(s: Seq<u8>)
    requires
        spec_is_sse_stream_bytes(s),
    ensures
        !spec_starts_with_http(s),
{
    reveal(spec_is_sse_stream_bytes);
    if spec_starts_with_http(s) {
        assert(s.subrange(0, 8)[0] == b'H');
        assert(s[0] == b'H');
        assert(false);
    }
}

pub proof fn lemma_sse_data_frame_ok(payload: Seq<u8>)
    requires
        spec_no_raw_ctrl(payload),
    ensures
        spec_is_sse_stream_bytes(SSE_DATA_PREFIX@ + payload + seq![b'\n', b'\n']),
{
    reveal(spec_is_sse_stream_bytes);
    reveal(SSE_DATA_PREFIX);
    let f = SSE_DATA_PREFIX@ + payload + seq![b'\n', b'\n'];
    let pl = payload.len() as int;
    assert forall|i: int| 0 <= i < f.len() implies f[i] != b'\r' by {
        if 6 <= i && i < 6 + pl {
            assert(f[i] == payload[i - 6]);
        }
    };
    assert forall|i: int|
        0 <= i < f.len() && (i == 0 || f[i - 1] == b'\n') && #[trigger] f[i] != b'\n'
    implies
        i + 6 <= f.len()
            && f[i] == b'd'
            && f[i + 1] == b'a'
            && f[i + 2] == b't'
            && f[i + 3] == b'a'
            && f[i + 4] == b':'
            && f[i + 5] == b' '
    by {
        if i > 0 {
            if i - 1 < 6 {
                assert(SSE_DATA_PREFIX@[i - 1] != b'\n');
            } else if i - 1 < 6 + pl {
                assert(payload[i - 1 - 6] >= 0x20);
            } else {
                assert(i == 6 + pl + 1 && f[i] == b'\n');
            }
            assert(false);
        }
    };
}

#[verifier::spinoff_prover]
pub proof fn lemma_sse_err_event_ok()
    ensures
        spec_is_sse_stream_bytes(SSE_ERR_EVENT@),
        !spec_starts_with_http(SSE_ERR_EVENT@),
{
    let payload = SSE_ERR_EVENT@.subrange(6, 85);
    assert(spec_no_raw_ctrl(payload)
        && SSE_ERR_EVENT@ == SSE_DATA_PREFIX@ + payload + seq![b'\n', b'\n'])
    by {
        reveal(SSE_ERR_EVENT);
        reveal(SSE_DATA_PREFIX);
        assert(SSE_ERR_EVENT@.len() == 87 && SSE_DATA_PREFIX@.len() == 6);
        assert forall|i: int| 0 <= i < payload.len() implies payload[i] >= 0x20 by {
            assert(payload[i] == SSE_ERR_EVENT@[i + 6]);
        };
        assert(SSE_ERR_EVENT@ =~= SSE_DATA_PREFIX@ + payload + seq![b'\n', b'\n']);
    };
    lemma_sse_data_frame_ok(payload);
    lemma_sse_stream_no_http(SSE_ERR_EVENT@);
}

proof fn lemma_sse_stream_concat(a: Seq<u8>, b: Seq<u8>)
    requires
        spec_is_sse_stream_bytes(a),
        spec_is_sse_stream_bytes(b),
    ensures
        spec_is_sse_stream_bytes(a + b),
{
    reveal(spec_is_sse_stream_bytes);
    let c = a + b;
    let al = a.len() as int;
    assert forall|i: int| 0 <= i < c.len() implies c[i] != b'\r' by {
        if i < al {
            assert(c[i] == a[i]);
        } else {
            assert(c[i] == b[i - al]);
        }
    };
    assert forall|i: int|
        0 <= i < c.len() && (i == 0 || c[i - 1] == b'\n') && #[trigger] c[i] != b'\n'
    implies
        i + 6 <= c.len()
            && c[i] == b'd'
            && c[i + 1] == b'a'
            && c[i + 2] == b't'
            && c[i + 3] == b'a'
            && c[i + 4] == b':'
            && c[i + 5] == b' '
    by {
        if i < al {
            assert(a[i] != b'\n');
        } else {
            let j = i - al;
            assert(b[j] != b'\n');
            assert(j == 0 || b[j - 1] == b'\n');
        }
    };
}

proof fn lemma_sse_head_plus_append(a: Seq<u8>, frame: Seq<u8>)
    requires
        spec_is_sse_head_plus_stream(a),
        spec_is_sse_stream_bytes(frame),
    ensures
        spec_is_sse_head_plus_stream(a + frame),
{
    let hl = SSE_200_HEAD@.len() as int;
    let tail = a.subrange(hl, a.len() as int);
    let c = a + frame;
    assert(c.subrange(0, hl) =~= a.subrange(0, hl));
    assert(c.subrange(hl, c.len() as int) =~= tail + frame);
    lemma_sse_stream_concat(tail, frame);
}

proof fn lemma_sse_empty_state(base: (u64, u64, u64, u64, u64, u64))
    ensures
        spec_sse_events_values(Seq::<Seq<u8>>::empty()) == Some(Seq::<SpecJson>::empty()),
        spec_all_valid_sse_vals(Seq::<SpecJson>::empty()),
        spec_sse_frames_of(Seq::<SpecJson>::empty()) == Seq::<u8>::empty(),
        spec_is_valid_sse_frames(Seq::<u8>::empty()),
        spec_sse_emit_for_vals(true, true, false, Seq::<u8>::empty(), Seq::<SpecJson>::empty()),
        spec_sse_emit_for_vals(false, false, false, Seq::<u8>::empty(), Seq::<SpecJson>::empty()),
        spec_fold_resp_hwm(base, Seq::<SpecJson>::empty()) == base,
        !spec_any_resp_metered(Seq::<SpecJson>::empty()),
        !spec_any_resp_terminal(Seq::<SpecJson>::empty()),
        !spec_any_resp_refusal(Seq::<SpecJson>::empty()),
{
    assert(spec_sse_frames_of(Seq::<SpecJson>::empty()) == Seq::<u8>::empty());
}

proof fn lemma_sse_feed_bytes_empty(s0: (Seq<u8>, nat, bool), chunk: Seq<u8>)
    ensures
        spec_sse_feed_bytes(s0.0, s0.1, s0.2, chunk.subrange(0, 0))
            == Some((s0.0, s0.1, s0.2, Seq::<Seq<u8>>::empty())),
{
    assert(chunk.subrange(0, 0).len() == 0);
}

proof fn lemma_sse_feed_bytes_step_none(
    s0: (Seq<u8>, nat, bool),
    chunk: Seq<u8>,
    k: int,
    buf: Seq<u8>,
    ll: nat,
    cr: bool,
    evs: Seq<Seq<u8>>,
    nb: Seq<u8>,
    nll: nat,
    ncr: bool,
)
    requires
        0 <= k < chunk.len(),
        spec_sse_feed_bytes(s0.0, s0.1, s0.2, chunk.subrange(0, k)) == Some((buf, ll, cr, evs)),
        spec_sse_feed_byte(buf, ll, cr, chunk[k]) == Some((nb, nll, ncr, None)),
    ensures
        spec_sse_feed_bytes(s0.0, s0.1, s0.2, chunk.subrange(0, k + 1))
            == Some((nb, nll, ncr, evs)),
{
    hide(spec_sse_feed_byte);
    let next_prefix = chunk.subrange(0, k + 1);
    assert(next_prefix.subrange(0, k) =~= chunk.subrange(0, k));
    assert(next_prefix[k] == chunk[k]);
}

proof fn lemma_sse_feed_bytes_step_some(
    s0: (Seq<u8>, nat, bool),
    chunk: Seq<u8>,
    k: int,
    buf: Seq<u8>,
    ll: nat,
    cr: bool,
    evs: Seq<Seq<u8>>,
    ncr: bool,
    ev: Seq<u8>,
)
    requires
        0 <= k < chunk.len(),
        spec_sse_feed_bytes(s0.0, s0.1, s0.2, chunk.subrange(0, k)) == Some((buf, ll, cr, evs)),
        spec_sse_feed_byte(buf, ll, cr, chunk[k])
            == Some((Seq::<u8>::empty(), 0nat, ncr, Some(ev))),
    ensures
        spec_sse_feed_bytes(s0.0, s0.1, s0.2, chunk.subrange(0, k + 1))
            == Some((Seq::<u8>::empty(), 0nat, ncr, evs.push(ev))),
{
    hide(spec_sse_feed_byte);
    let next_prefix = chunk.subrange(0, k + 1);
    assert(next_prefix.subrange(0, k) =~= chunk.subrange(0, k));
    assert(next_prefix[k] == chunk[k]);
}

proof fn lemma_sse_emit_append(
    was_committed: bool,
    prev_committed: bool,
    prev_emit: Seq<u8>,
    next_emit: Seq<u8>,
    vals: Seq<SpecJson>,
    sv: SpecJson,
)
    requires
        prev_committed == (was_committed || vals.len() > 0),
        spec_sse_emit_for_vals(was_committed, prev_committed, false, prev_emit, vals),
        spec_sse_frames_of(vals.push(sv)) == spec_sse_frames_of(vals) + spec_sse_frame_of(sv),
        spec_sse_frames_of(vals.push(sv)).len() >= 8,
        spec_is_valid_sse_frames(spec_sse_frames_of(vals.push(sv))),
        was_committed ==> next_emit == prev_emit + spec_sse_frame_of(sv),
        !was_committed && prev_committed ==> next_emit == prev_emit + spec_sse_frame_of(sv),
        !was_committed && !prev_committed ==> next_emit == SSE_200_HEAD@ + spec_sse_frame_of(sv),
    ensures
        spec_sse_emit_for_vals(was_committed, true, false, next_emit, vals.push(sv)),
        was_committed ==> spec_is_valid_sse_frames(next_emit),
        !was_committed ==> next_emit.len() > SSE_200_HEAD@.len()
            && spec_is_valid_sse_frames(
                next_emit.subrange(SSE_200_HEAD@.len() as int, next_emit.len() as int),
            ),
{
    hide(spec_sse_frame_of);
    hide(spec_sse_frames_of);
    hide(spec_is_valid_sse_frames);
    let nf = spec_sse_frames_of(vals.push(sv));
    if !was_committed {
        if !prev_committed {
            assert(spec_sse_frames_of(vals) == Seq::<u8>::empty()) by {
                reveal(spec_sse_frames_of);
            };
            assert(nf =~= spec_sse_frame_of(sv));
        } else {
            assert(next_emit =~= SSE_200_HEAD@ + nf);
        }
        let hl = SSE_200_HEAD@.len() as int;
        assert(next_emit.subrange(hl, next_emit.len() as int) =~= nf);
    }
}

proof fn lemma_view_obj_64(v: JsonValue)
    requires
        spec_exec_json_wf(v, MAX_JSON_DEPTH as nat),
    ensures
        match v {
            JsonValue::Object(es) =>
                spec_json_view(v) == SpecJson::Object(spec_json_entries_view(es@, 63))
                    && spec_exec_unique_keys_prefix(es@, es@.len() as int)
                    && (forall|i: int| 0 <= i < es@.len()
                        ==> spec_exec_json_wf((#[trigger] es@[i]).value, 63)),
            _ => match spec_json_view(v) {
                SpecJson::Object(_) => false,
                _ => true,
            },
        },
{
}

proof fn lemma_view_arr_63(v: JsonValue)
    requires
        spec_exec_json_wf(v, 63),
    ensures
        match v {
            JsonValue::Array(cs) =>
                spec_json_view_fuel(v, 63) == SpecJson::Array(spec_json_seq_view(cs@, 62))
                    && (forall|i: int| 0 <= i < cs@.len()
                        ==> spec_exec_json_wf(#[trigger] cs@[i], 62)),
            _ => match spec_json_view_fuel(v, 63) {
                SpecJson::Array(_) => false,
                _ => true,
            },
        },
{
}

proof fn lemma_sse_push_nodata(evs: Seq<Seq<u8>>, ev: Seq<u8>, vals: Seq<SpecJson>)
    requires
        spec_sse_events_values(evs) == Some(vals),
        spec_extract_sse_data(ev) == SpecSseEvent::NoData,
    ensures
        spec_sse_events_values(evs.push(ev)) == Some(vals),
{
    let next_evs = evs.push(ev);
    assert(next_evs.subrange(0, next_evs.len() - 1) =~= evs);
}

proof fn lemma_sse_push_terminal_usage(
    base_term: bool,
    base_tu: bool,
    vals: Seq<SpecJson>,
    v: SpecJson,
)
    ensures
        spec_fold_terminal_usage(base_term, base_tu, vals.push(v))
            == (spec_fold_terminal_usage(base_term, base_tu, vals)
                || ((base_term || spec_any_resp_terminal(vals) || spec_resp_is_terminal(v))
                    && match spec_resp_usage(v) {
                        Some((_, m)) => m,
                        None => false,
                    })),
{
    let nv = vals.push(v);
    assert(nv.subrange(0, nv.len() - 1) =~= vals);
}

proof fn lemma_sse_push_val(
    base: (u64, u64, u64, u64, u64, u64),
    evs: Seq<Seq<u8>>,
    ev: Seq<u8>,
    vals: Seq<SpecJson>,
    v: SpecJson,
)
    requires
        spec_sse_events_values(evs) == Some(vals),
        spec_all_valid_sse_vals(vals),
        spec_sse_event_value(ev) == Some(Some(v)),
        spec_valid_sse_val(v),
    ensures
        spec_sse_events_values(evs.push(ev)) == Some(vals.push(v)),
        spec_all_valid_sse_vals(vals.push(v)),
        spec_sse_frames_of(vals.push(v)) == spec_sse_frames_of(vals) + spec_sse_frame_of(v),
        spec_sse_frames_of(vals.push(v)).len() >= 8,
        spec_is_valid_sse_frames(spec_sse_frames_of(vals.push(v))),
        match spec_resp_usage(v) {
            Some((obs, metered)) =>
                spec_fold_resp_hwm(base, vals.push(v))
                    == spec_hwm_merge(spec_fold_resp_hwm(base, vals), obs)
                    && spec_any_resp_metered(vals.push(v))
                        == (spec_any_resp_metered(vals) || metered),
            None => false,
        },
        spec_any_resp_terminal(vals.push(v))
            == (spec_any_resp_terminal(vals) || spec_resp_is_terminal(v)),
        spec_any_resp_refusal(vals.push(v))
            == (spec_any_resp_refusal(vals) || spec_resp_is_refusal(v)),
{
    hide(spec_parse);
    hide(spec_emit_json);
    hide(spec_extract_sse_data);
    hide(spec_parse_usage_metadata);
    hide(spec_resp_prompt_blocked);
    hide(spec_resp_finish_reason);
    let next_evs = evs.push(ev);
    let next_vals = vals.push(v);
    let n = vals.len() as int;
    assert(SSE_DATA_PREFIX@.len() == 6);
    assert(next_evs.subrange(0, next_evs.len() - 1) =~= evs);
    assert(next_vals.subrange(0, next_vals.len() - 1) =~= vals);
    assert(next_vals[n] == v);
    assert forall|k: int| 0 <= k < next_vals.len() implies
        spec_valid_sse_val(#[trigger] next_vals[k])
    by {
        if k < n {
            assert(next_vals[k] == vals[k]);
        }
    };
    if spec_any_resp_metered(vals) {
        let j = choose|j: int| 0 <= j < vals.len() && match spec_resp_usage(#[trigger] vals[j]) {
            Some((_, m)) => m,
            None => false,
        };
        assert(next_vals[j] == vals[j]);
    }
    if spec_any_resp_metered(next_vals) {
        let j = choose|j: int|
            0 <= j < next_vals.len() && match spec_resp_usage(#[trigger] next_vals[j]) {
                Some((_, m)) => m,
                None => false,
            };
        if j < n {
            assert(vals[j] == next_vals[j]);
        }
    }
    if spec_any_resp_terminal(vals) {
        let j = choose|j: int| 0 <= j < vals.len() && spec_resp_is_terminal(#[trigger] vals[j]);
        assert(next_vals[j] == vals[j]);
    }
    if spec_any_resp_terminal(next_vals) {
        let j = choose|j: int|
            0 <= j < next_vals.len() && spec_resp_is_terminal(#[trigger] next_vals[j]);
        if j < n {
            assert(vals[j] == next_vals[j]);
        }
    }
    if spec_any_resp_refusal(vals) {
        let j = choose|j: int| 0 <= j < vals.len() && spec_resp_is_refusal(#[trigger] vals[j]);
        assert(next_vals[j] == vals[j]);
    }
    if spec_any_resp_refusal(next_vals) {
        let j = choose|j: int|
            0 <= j < next_vals.len() && spec_resp_is_refusal(#[trigger] next_vals[j]);
        if j < n {
            assert(vals[j] == next_vals[j]);
        }
    }
}

pub proof fn lemma_usage_from_hwm_bounds(h: (u64, u64, u64, u64, u64, u64))
    requires
        spec_hwm_tuple_wf(h),
    ensures
        ({
            let u = spec_usage_from_hwm(h);
            spec_usage_in_bounds(
                u.prompt_tokens,
                u.output_tokens,
                u.reasoning_tokens,
                u.cached_tokens,
                u.total_tokens,
            )
                && u.cached_tokens <= u.prompt_tokens
                && u.prompt_tokens <= u.total_tokens
        }),
{
}

// ---- Static response formatters ----

fn reject_reason_bytes(reason: RejectReason) -> (res: &'static [u8])
    ensures
        spec_is_json_safe_ascii(res@),
{
    match reason {
        RejectReason::BadMethod => {
            proof { assert(spec_is_json_safe_ascii(RSN_BAD_METHOD@)) by { reveal(RSN_BAD_METHOD); }; }
            &RSN_BAD_METHOD
        }
        RejectReason::BadVersion => {
            proof { assert(spec_is_json_safe_ascii(RSN_BAD_VERSION@)) by { reveal(RSN_BAD_VERSION); }; }
            &RSN_BAD_VERSION
        }
        RejectReason::BadPath => {
            proof { assert(spec_is_json_safe_ascii(RSN_BAD_PATH@)) by { reveal(RSN_BAD_PATH); }; }
            &RSN_BAD_PATH
        }
        RejectReason::DisallowedModel => {
            proof { assert(spec_is_json_safe_ascii(RSN_DISALLOWED_MODEL@)) by { reveal(RSN_DISALLOWED_MODEL); }; }
            &RSN_DISALLOWED_MODEL
        }
        RejectReason::HeaderTooLarge => {
            proof { assert(spec_is_json_safe_ascii(RSN_HEADER_TOO_LARGE@)) by { reveal(RSN_HEADER_TOO_LARGE); }; }
            &RSN_HEADER_TOO_LARGE
        }
        RejectReason::MalformedHttp => {
            proof { assert(spec_is_json_safe_ascii(RSN_MALFORMED_HTTP@)) by { reveal(RSN_MALFORMED_HTTP); }; }
            &RSN_MALFORMED_HTTP
        }
        RejectReason::DuplicateHeader => {
            proof { assert(spec_is_json_safe_ascii(RSN_DUPLICATE_HEADER@)) by { reveal(RSN_DUPLICATE_HEADER); }; }
            &RSN_DUPLICATE_HEADER
        }
        RejectReason::ForbiddenHeader => {
            proof { assert(spec_is_json_safe_ascii(RSN_FORBIDDEN_HEADER@)) by { reveal(RSN_FORBIDDEN_HEADER); }; }
            &RSN_FORBIDDEN_HEADER
        }
        RejectReason::MissingHost => {
            proof { assert(spec_is_json_safe_ascii(RSN_MISSING_HOST@)) by { reveal(RSN_MISSING_HOST); }; }
            &RSN_MISSING_HOST
        }
        RejectReason::BadContentLength => {
            proof { assert(spec_is_json_safe_ascii(RSN_BAD_CONTENT_LENGTH@)) by { reveal(RSN_BAD_CONTENT_LENGTH); }; }
            &RSN_BAD_CONTENT_LENGTH
        }
        RejectReason::BodyTooLarge => {
            proof { assert(spec_is_json_safe_ascii(RSN_BODY_TOO_LARGE@)) by { reveal(RSN_BODY_TOO_LARGE); }; }
            &RSN_BODY_TOO_LARGE
        }
        RejectReason::MalformedJson => {
            proof { assert(spec_is_json_safe_ascii(RSN_MALFORMED_JSON@)) by { reveal(RSN_MALFORMED_JSON); }; }
            &RSN_MALFORMED_JSON
        }
        RejectReason::DuplicateJsonKey => {
            proof { assert(spec_is_json_safe_ascii(RSN_DUPLICATE_JSON_KEY@)) by { reveal(RSN_DUPLICATE_JSON_KEY); }; }
            &RSN_DUPLICATE_JSON_KEY
        }
        RejectReason::JsonLimitExceeded => {
            proof { assert(spec_is_json_safe_ascii(RSN_JSON_LIMIT_EXCEEDED@)) by { reveal(RSN_JSON_LIMIT_EXCEEDED); }; }
            &RSN_JSON_LIMIT_EXCEEDED
        }
        RejectReason::UnknownField => {
            proof { assert(spec_is_json_safe_ascii(RSN_UNKNOWN_FIELD@)) by { reveal(RSN_UNKNOWN_FIELD); }; }
            &RSN_UNKNOWN_FIELD
        }
        RejectReason::ForbiddenField => {
            proof { assert(spec_is_json_safe_ascii(RSN_FORBIDDEN_FIELD@)) by { reveal(RSN_FORBIDDEN_FIELD); }; }
            &RSN_FORBIDDEN_FIELD
        }
        RejectReason::ForbiddenTool => {
            proof { assert(spec_is_json_safe_ascii(RSN_FORBIDDEN_TOOL@)) by { reveal(RSN_FORBIDDEN_TOOL); }; }
            &RSN_FORBIDDEN_TOOL
        }
        RejectReason::ForbiddenSchemaRef => {
            proof { assert(spec_is_json_safe_ascii(RSN_FORBIDDEN_SCHEMA_REF@)) by { reveal(RSN_FORBIDDEN_SCHEMA_REF); }; }
            &RSN_FORBIDDEN_SCHEMA_REF
        }
        RejectReason::InvalidFieldValue => {
            proof { assert(spec_is_json_safe_ascii(RSN_INVALID_FIELD_VALUE@)) by { reveal(RSN_INVALID_FIELD_VALUE); }; }
            &RSN_INVALID_FIELD_VALUE
        }
        RejectReason::OutputTooLarge => {
            proof { assert(spec_is_json_safe_ascii(RSN_OUTPUT_TOO_LARGE@)) by { reveal(RSN_OUTPUT_TOO_LARGE); }; }
            &RSN_OUTPUT_TOO_LARGE
        }
        RejectReason::InputTokenCap => {
            proof { assert(spec_is_json_safe_ascii(RSN_INPUT_TOKEN_CAP@)) by { reveal(RSN_INPUT_TOKEN_CAP); }; }
            &RSN_INPUT_TOKEN_CAP
        }
    }
}

/// Formats a gatekeeper policy-rejection HTTP `400` response.
/// Re-sanitizes `reject.key_path` defensively so unverified callers cannot
/// inject quotes, backslashes, or control characters.
pub fn format_reject_400(reject: &Reject) -> (res: Vec<u8>)
    ensures
        spec_starts_with_http(res@),
        spec_is_json_safe_ascii(spec_sanitize_key_path(reject.key_path@)),
        exists|rsn: Seq<u8>, body: Seq<u8>|
            (#[trigger] spec_is_json_safe_ascii(rsn))
                && (#[trigger] spec_no_raw_ctrl(body))
                && body == REJ_400_P1@
                    + rsn
                    + REJ_400_P2@
                    + spec_sanitize_key_path(reject.key_path@)
                    + REJ_400_P3@
                && res@ == HTTP_400_HEAD_PREFIX@
                    + spec_format_nat(body.len())
                    + HTTP_CONN_CLOSE_END@
                    + body,
{
    let rsn = reject_reason_bytes(reject.reason);
    let path = sanitize_key_path(reject.key_path.as_slice());
    let mut body = copy_array(&REJ_400_P1);
    push_slice(&mut body, rsn);
    push_array(&mut body, &REJ_400_P2);
    push_slice(&mut body, path.as_slice());
    push_array(&mut body, &REJ_400_P3);
    let mut out = copy_array(&HTTP_400_HEAD_PREFIX);
    push_u64_digits(&mut out, body.len() as u64);
    push_array(&mut out, &HTTP_CONN_CLOSE_END);
    push_slice(&mut out, body.as_slice());
    proof {
        assert(spec_no_raw_ctrl(REJ_400_P1@)) by { reveal(REJ_400_P1); };
        assert(spec_no_raw_ctrl(REJ_400_P2@)) by { reveal(REJ_400_P2); };
        assert(spec_no_raw_ctrl(REJ_400_P3@)) by { reveal(REJ_400_P3); };
        assert(spec_is_json_safe_ascii(rsn@));
        assert(spec_is_json_safe_ascii(path@));
        lemma_no_raw_ctrl_concat(REJ_400_P1@, rsn@);
        lemma_no_raw_ctrl_concat(REJ_400_P1@ + rsn@, REJ_400_P2@);
        lemma_no_raw_ctrl_concat(REJ_400_P1@ + rsn@ + REJ_400_P2@, path@);
        lemma_no_raw_ctrl_concat(REJ_400_P1@ + rsn@ + REJ_400_P2@ + path@, REJ_400_P3@);
        assert(spec_no_raw_ctrl(body@));
        assert(out@.subrange(0, 8) =~= VERSION_HTTP11@) by {
            reveal(HTTP_400_HEAD_PREFIX);
        };
    }
    out
}

pub fn format_count_tokens_501() -> (res: &'static [u8])
    ensures
        res@ == RESP_COUNT_TOKENS_501@,
{
    &RESP_COUNT_TOKENS_501
}

pub fn format_busy_429() -> (res: &'static [u8])
    ensures
        res@ == RESP_BUSY_429@,
{
    &RESP_BUSY_429
}

pub fn format_closed_403() -> (res: &'static [u8])
    ensures
        res@ == RESP_CLOSED_403@,
{
    &RESP_CLOSED_403
}

pub fn format_auth_fail_502() -> (res: &'static [u8])
    ensures
        res@ == RESP_AUTH_FAIL_502@,
{
    &RESP_AUTH_FAIL_502
}

pub fn format_internal_502() -> (res: &'static [u8])
    ensures
        res@ == RESP_INTERNAL_502@,
{
    &RESP_INTERNAL_502
}

fn format_upstream_error(status: u16, retry_after: u32) -> (res: (u16, Vec<u8>))
    requires
        retry_after == RETRY_AFTER_ABSENT || retry_after <= MAX_RETRY_AFTER_SECS,
    ensures
        spec_is_static_error_http(res.1@),
{
    if status == 400 {
        (400, copy_array(&RESP_UPSTREAM_400))
    } else if status == 401 {
        (502, copy_array(&RESP_AUTH_FAIL_502))
    } else if status == 403 {
        (403, copy_array(&RESP_UPSTREAM_403))
    } else if status == 404 {
        (404, copy_array(&RESP_UPSTREAM_404))
    } else if status == 429 {
        if retry_after == RETRY_AFTER_ABSENT {
            (429, copy_array(&RESP_UPSTREAM_429))
        } else {
            let mut out = copy_array(&RESP_429_RA_PREFIX);
            push_u64_digits(&mut out, retry_after as u64);
            push_array(&mut out, &RESP_429_RA_TAIL);
            assert(out@ == spec_retry_after_429(retry_after));
            (429, out)
        }
    } else if status == 500 {
        (500, copy_array(&RESP_UPSTREAM_500))
    } else if status == 503 {
        if retry_after == RETRY_AFTER_ABSENT {
            (503, copy_array(&RESP_UPSTREAM_503))
        } else {
            let mut out = copy_array(&RESP_503_RA_PREFIX);
            push_u64_digits(&mut out, retry_after as u64);
            push_array(&mut out, &RESP_503_RA_TAIL);
            assert(out@ == spec_retry_after_503(retry_after));
            (503, out)
        }
    } else if status == 504 {
        (504, copy_array(&RESP_UPSTREAM_504))
    } else {
        (502, copy_array(&RESP_INTERNAL_502))
    }
}

// ---- Usage HWM, terminal/refusal, tool-call counting, and SSE line parser ----

spec fn spec_hwm_of(h: UsageHwm) -> (u64, u64, u64, u64, u64, u64) {
    (h.prompt, h.tool_use_prompt, h.candidates, h.thoughts, h.cached, h.total)
}

fn max_u64(a: u64, b: u64) -> (res: u64)
    ensures
        res == spec_max_u64(a, b),
{
    if a >= b { a } else { b }
}

fn min_u64(a: u64, b: u64) -> (res: u64)
    ensures
        res == spec_min_u64(a, b),
{
    if a <= b { a } else { b }
}

#[allow(clippy::implicit_saturating_add)]
fn sat_inc_u32(a: u32) -> (res: u32)
    ensures
        res >= a,
{
    if a < u32::MAX { a + 1 } else { u32::MAX }
}

#[allow(clippy::let_and_return)]
fn lookup_entry_wf<'a, const N: usize>(
    entries: &'a [JsonEntry],
    key: &[u8; N],
    rem: usize,
) -> (res: Option<&'a JsonValue>)
    requires
        spec_exec_unique_keys_prefix(entries@, entries@.len() as int),
        forall|i: int| 0 <= i < entries@.len()
            ==> spec_exec_json_wf((#[trigger] entries@[i]).value, rem as nat),
    ensures
        match res {
            Some(v) => spec_exec_json_wf(*v, rem as nat)
                && spec_obj_lookup(spec_json_entries_view(entries@, rem as nat), key@)
                    == Some(spec_json_view_fuel(*v, rem as nat)),
            None => spec_obj_lookup(spec_json_entries_view(entries@, rem as nat), key@).is_none(),
        },
{
    let _ = rem;
    let res = find_entry_array(entries, key);
    proof {
        let sv = spec_json_entries_view(entries@, rem as nat);
        match res {
            Some(v) => {
                let idx = choose|i: int|
                    0 <= i < entries@.len()
                        && (#[trigger] entries@[i]).key@ == key@
                        && entries@[i].value == *v;
                assert forall|i: int, j: int| 0 <= i < j < sv.len() implies
                    (#[trigger] sv[i]).0 != (#[trigger] sv[j]).0
                by {
                    assert(entries@[i].key@ != entries@[j].key@);
                };
                assert(sv[idx].0 == key@);
                assert(sv[idx].1 == spec_json_view_fuel(*v, rem as nat));
                lemma_obj_lookup_unique_at(sv, idx, key@);
            }
            None => {
                assert forall|i: int| 0 <= i < sv.len() implies (#[trigger] sv[i]).0 != key@ by {
                    assert(entries@[i].key@ != key@);
                };
                lemma_obj_lookup_none(sv, key@);
            }
        }
    }
    res
}

#[allow(clippy::manual_filter)]
fn parse_usage_field(v: &JsonValue) -> (res: Option<u64>)
    ensures
        res == spec_parse_usage_field(spec_json_view_fuel(*v, 62)),
        match res {
            Some(n) => n <= MAX_USAGE_FIELD_TOKENS,
            None => true,
        },
{
    match v {
        JsonValue::Number(lex) => match parse_u64_lexeme(lex.as_slice()) {
            Some(n) => if n <= MAX_USAGE_FIELD_TOKENS { Some(n) } else { None },
            None => None,
        },
        _ => None,
    }
}

#[allow(clippy::manual_map)]
fn merge_usage_field<const N: usize>(
    entries: &[JsonEntry],
    key: &[u8; N],
    cur: u64,
) -> (res: Option<(u64, bool)>)
    requires
        cur <= MAX_USAGE_FIELD_TOKENS,
        spec_exec_unique_keys_prefix(entries@, entries@.len() as int),
        forall|i: int| 0 <= i < entries@.len()
            ==> spec_exec_json_wf((#[trigger] entries@[i]).value, 62),
    ensures
        match spec_usage_entry(spec_json_entries_view(entries@, 62), key@) {
            None => res.is_none(),
            Some((obs, present)) => obs <= MAX_USAGE_FIELD_TOKENS
                && res == Some((spec_max_u64(cur, obs), present)),
        },
{
    match lookup_entry_wf(entries, key, 62) {
        None => Some((cur, false)),
        Some(v) => match parse_usage_field(v) {
            Some(x) => Some((max_u64(cur, x), true)),
            None => None,
        },
    }
}

/// Validates and merges a `usageMetadata` JSON value into a copy of `prev`
/// using exact per-field high-water marks (`spec_hwm_merge`, never summed).
/// `cachedContentTokenCount` updates the cached HWM but does not alone set
/// `saw_metered`. Returns `None` iff `spec_parse_usage_metadata` is `None`.
fn merge_usage_metadata(prev: UsageHwm, val: &JsonValue) -> (res: Option<(UsageHwm, bool)>)
    requires
        spec_hwm_tuple_wf(spec_hwm_of(prev)),
        spec_exec_json_wf(*val, 63),
    ensures
        match spec_parse_usage_metadata(spec_json_view_fuel(*val, 63)) {
            None => res.is_none(),
            Some((obs, saw_metered)) => match res {
                Some((next, m)) => m == saw_metered
                    && spec_hwm_of(next) == spec_hwm_merge(spec_hwm_of(prev), obs)
                    && spec_hwm_tuple_wf(spec_hwm_of(next))
                    && spec_hwm_tuple_ge(spec_hwm_of(next), spec_hwm_of(prev)),
                None => false,
            },
        },
{
    let entries = match val {
        JsonValue::Object(es) => es.as_slice(),
        _ => return None,
    };
    let (prompt, hp) = match merge_usage_field(entries, &RK_PROMPT_TOKENS, prev.prompt) {
        Some(r) => r,
        None => return None,
    };
    let (tool_use_prompt, htup) =
        match merge_usage_field(entries, &RK_TOOL_USE_PROMPT_TOKENS, prev.tool_use_prompt) {
            Some(r) => r,
            None => return None,
        };
    let (candidates, hcand) =
        match merge_usage_field(entries, &RK_CANDIDATES_TOKENS, prev.candidates) {
            Some(r) => r,
            None => return None,
        };
    let (thoughts, hth) = match merge_usage_field(entries, &RK_THOUGHTS_TOKENS, prev.thoughts) {
        Some(r) => r,
        None => return None,
    };
    let (cached, _hcached) = match merge_usage_field(entries, &RK_CACHED_TOKENS, prev.cached) {
        Some(r) => r,
        None => return None,
    };
    let (total, htotal) = match merge_usage_field(entries, &RK_TOTAL_TOKENS, prev.total) {
        Some(r) => r,
        None => return None,
    };
    let next = UsageHwm { prompt, tool_use_prompt, candidates, thoughts, cached, total };
    let saw_metered = hp || htup || hcand || hth || htotal;
    Some((next, saw_metered))
}

spec fn spec_salvage_usage_field(v: SpecJson) -> u64 {
    match v {
        SpecJson::Number(lex) => match spec_parse_u64_lexeme(lex) {
            Some(n) => if n <= MAX_USAGE_FIELD_TOKENS { n } else { MAX_USAGE_FIELD_TOKENS },
            None => if spec_is_canon_uint(lex) { MAX_USAGE_FIELD_TOKENS } else { 0u64 },
        },
        _ => 0u64,
    }
}

spec fn spec_salvage_usage_entry(entries: Seq<(Seq<u8>, SpecJson)>, key: Seq<u8>) -> u64 {
    match spec_obj_lookup(entries, key) {
        Some(v) => spec_salvage_usage_field(v),
        None => 0u64,
    }
}

spec fn spec_salvage_usage_metadata(v: SpecJson) -> (u64, u64, u64, u64, u64, u64) {
    match v {
        SpecJson::Object(entries) => (
            spec_salvage_usage_entry(entries, RK_PROMPT_TOKENS@),
            spec_salvage_usage_entry(entries, RK_TOOL_USE_PROMPT_TOKENS@),
            spec_salvage_usage_entry(entries, RK_CANDIDATES_TOKENS@),
            spec_salvage_usage_entry(entries, RK_THOUGHTS_TOKENS@),
            0u64,
            spec_salvage_usage_entry(entries, RK_TOTAL_TOKENS@),
        ),
        _ => (0u64, 0u64, 0u64, 0u64, 0u64, 0u64),
    }
}

#[verifier::loop_isolation(false)]
fn is_canon_uint(lex: &[u8]) -> (res: bool)
    ensures
        res == spec_is_canon_uint(lex@),
{
    let n = lex.len();
    if n == 0 || (n > 1 && lex[0] == b'0') {
        return false;
    }
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == lex@.len(),
            forall|k: int| 0 <= k < i ==> spec_is_ascii_digit(lex@[k]),
        decreases n - i,
    {
        if !is_ascii_digit(lex[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn salvage_usage_field<const N: usize>(
    entries: &[JsonEntry],
    key: &[u8; N],
    cur: u64,
) -> (res: u64)
    requires
        cur <= MAX_USAGE_FIELD_TOKENS,
        spec_exec_unique_keys_prefix(entries@, entries@.len() as int),
        forall|i: int| 0 <= i < entries@.len()
            ==> spec_exec_json_wf((#[trigger] entries@[i]).value, 62),
    ensures
        cur <= res <= MAX_USAGE_FIELD_TOKENS,
        res == spec_max_u64(
            cur,
            spec_salvage_usage_entry(spec_json_entries_view(entries@, 62), key@),
        ),
{
    let obs = match lookup_entry_wf(entries, key, 62) {
        Some(JsonValue::Number(lex)) => match parse_u64_lexeme(lex.as_slice()) {
            Some(n) => if n <= MAX_USAGE_FIELD_TOKENS { n } else { MAX_USAGE_FIELD_TOKENS },
            None => if is_canon_uint(lex.as_slice()) { MAX_USAGE_FIELD_TOKENS } else { 0u64 },
        },
        _ => 0u64,
    };
    max_u64(cur, obs)
}

/// On malformed or over-cap `usageMetadata`, merges valid non-cached unsigned
/// integer fields (clamping values `> MAX_USAGE_FIELD_TOKENS`, including
/// canonical integers overflowing `u64`, to `MAX_USAGE_FIELD_TOKENS`) into
/// `prev` while leaving `cached` unchanged, so `Incomplete` settlement does
/// not discard observed usage back to `0`.
fn salvage_usage_metadata(prev: UsageHwm, val: &JsonValue) -> (res: UsageHwm)
    requires
        spec_hwm_tuple_wf(spec_hwm_of(prev)),
        spec_exec_json_wf(*val, 63),
    ensures
        spec_hwm_tuple_wf(spec_hwm_of(res)),
        spec_hwm_tuple_ge(spec_hwm_of(res), spec_hwm_of(prev)),
        res.cached == prev.cached,
        spec_hwm_of(res) == spec_hwm_merge(
            spec_hwm_of(prev),
            spec_salvage_usage_metadata(spec_json_view_fuel(*val, 63)),
        ),
{
    let entries = match val {
        JsonValue::Object(es) => es.as_slice(),
        _ => return prev,
    };
    let prompt = salvage_usage_field(entries, &RK_PROMPT_TOKENS, prev.prompt);
    let tool_use_prompt =
        salvage_usage_field(entries, &RK_TOOL_USE_PROMPT_TOKENS, prev.tool_use_prompt);
    let candidates = salvage_usage_field(entries, &RK_CANDIDATES_TOKENS, prev.candidates);
    let thoughts = salvage_usage_field(entries, &RK_THOUGHTS_TOKENS, prev.thoughts);
    let total = salvage_usage_field(entries, &RK_TOTAL_TOKENS, prev.total);
    UsageHwm { prompt, tool_use_prompt, candidates, thoughts, cached: prev.cached, total }
}

fn is_refusal_finish_reason(s: &[u8]) -> (res: bool)
    ensures
        res == spec_is_refusal_finish_reason(s@),
{
    slice_eq_array(s, &FR_SAFETY)
        || slice_eq_array(s, &FR_RECITATION)
        || slice_eq_array(s, &FR_BLOCKLIST)
        || slice_eq_array(s, &FR_PROHIBITED_CONTENT)
        || slice_eq_array(s, &FR_SPII)
        || slice_eq_array(s, &FR_IMAGE_SAFETY)
        || slice_eq_array(s, &FR_IMAGE_PROHIBITED_CONTENT)
        || slice_eq_array(s, &FR_IMAGE_RECITATION)
}

fn check_prompt_blocked(pf_val: &JsonValue) -> (res: bool)
    requires
        spec_exec_json_wf(*pf_val, 63),
    ensures
        res == match spec_json_view_fuel(*pf_val, 63) {
            SpecJson::Object(pf) => match spec_obj_lookup(pf, RK_BLOCK_REASON@) {
                Some(SpecJson::Str(br)) => br.len() > 0 && br != V_BLOCK_UNSPECIFIED@,
                _ => false,
            },
            _ => false,
        },
{
    proof { reveal_with_fuel(spec_json_view_fuel, 2); }
    if let JsonValue::Object(pf) = pf_val {
        if let Some(JsonValue::Str(br)) = lookup_entry_wf(pf.as_slice(), &RK_BLOCK_REASON, 62) {
            let bl = br.len();
            return bl > 0 && !slice_eq_array(br.as_slice(), &V_BLOCK_UNSPECIFIED);
        }
    }
    false
}

fn check_finish_reason(cands: &[JsonValue]) -> (res: (bool, bool))
    requires
        forall|i: int| 0 <= i < cands@.len() ==> spec_exec_json_wf(#[trigger] cands@[i], 62),
    ensures
        ({
            let sc = spec_json_seq_view(cands@, 62);
            let fr_opt = if sc.len() > 0 {
                match sc[0] {
                    SpecJson::Object(c0) => match spec_obj_lookup(c0, RK_FINISH_REASON@) {
                        Some(SpecJson::Str(fr)) =>
                            if fr.len() > 0 && fr != V_FINISH_UNSPECIFIED@ {
                                Some(fr)
                            } else {
                                None
                            },
                        _ => None,
                    },
                    _ => None,
                }
            } else {
                None
            };
            res.0 == fr_opt.is_some()
                && res.1 == match fr_opt {
                    Some(fr) => spec_is_refusal_finish_reason(fr),
                    None => false,
                }
        }),
{
    proof {
        reveal_with_fuel(spec_json_view_fuel, 3);
        reveal_with_fuel(spec_json_seq_view, 2);
    }
    let cn = cands.len();
    if cn > 0 {
        if let JsonValue::Object(c0) = &cands[0] {
            if let Some(JsonValue::Str(fr)) = lookup_entry_wf(c0.as_slice(), &RK_FINISH_REASON, 61)
            {
                let fl = fr.len();
                if fl > 0 && !slice_eq_array(fr.as_slice(), &V_FINISH_UNSPECIFIED) {
                    return (true, is_refusal_finish_reason(fr.as_slice()));
                }
            }
        }
    }
    (false, false)
}

#[verifier::loop_isolation(false)]
fn contains_id(seen: &[Vec<u8>], id: &[u8]) -> bool {
    let n = seen.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == seen@.len(),
        decreases n - i,
    {
        if slice_eq(seen[i].as_slice(), id) {
            return true;
        }
        i += 1;
    }
    false
}

spec fn spec_seen_ids_wf(seen: Seq<Vec<u8>>) -> bool {
    seen.len() <= MAX_SEEN_TOOL_IDS
        && forall|i: int| 0 <= i < seen.len() ==> (#[trigger] seen[i])@.len() <= MAX_KEY_BYTES
}

/// Counts a `functionCall` block with non-empty `name`, deduplicating by
/// non-empty `id` up to `MAX_SEEN_TOOL_IDS` (256).
///
/// Deliberate contract exception to bound memory at
/// `MAX_SEEN_TOOL_IDS * MAX_KEY_BYTES` (256 KiB): IDs longer than
/// `MAX_KEY_BYTES` (1,024 bytes) are neither stored nor deduplicated, so
/// repeated long IDs are counted on every occurrence even before the 256-entry
/// table is full (just like IDs arriving after the table cap is reached).
fn record_function_call(
    fc_entries: &[JsonEntry],
    seen: &mut Vec<Vec<u8>>,
    tool_calls: u32,
) -> (res: u32)
    requires
        spec_seen_ids_wf(old(seen)@),
    ensures
        spec_seen_ids_wf(final(seen)@),
        res >= tool_calls,
{
    let has_name = match find_entry_array(fc_entries, &K_NAME) {
        Some(JsonValue::Str(name)) => {
            let nl = name.len();
            nl > 0
        }
        _ => false,
    };
    if !has_name {
        return tool_calls;
    }
    if let Some(JsonValue::Str(id)) = find_entry_array(fc_entries, &K_ID) {
        let il = id.len();
        if il > 0 {
            if il <= MAX_KEY_BYTES && contains_id(seen.as_slice(), id.as_slice()) {
                return tool_calls;
            }
            if seen.len() < MAX_SEEN_TOOL_IDS && il <= MAX_KEY_BYTES {
                seen.push(copy_slice(id.as_slice()));
            }
        }
    }
    sat_inc_u32(tool_calls)
}

#[verifier::loop_isolation(false)]
fn count_candidate_tool_calls(
    cands: &[JsonValue],
    seen: &mut Vec<Vec<u8>>,
    start_calls: u32,
) -> (res: u32)
    requires
        spec_seen_ids_wf(old(seen)@),
    ensures
        spec_seen_ids_wf(final(seen)@),
        res >= start_calls,
{
    let mut calls = start_calls;
    let cn = cands.len();
    let mut ci: usize = 0;
    while ci < cn
        invariant
            ci <= cn,
            cn == cands@.len(),
            spec_seen_ids_wf(seen@),
            calls >= start_calls,
        decreases cn - ci,
    {
        if let JsonValue::Object(ce) = &cands[ci] {
            if let Some(JsonValue::Object(content)) = find_entry_array(ce.as_slice(), &RK_CONTENT) {
                if let Some(JsonValue::Array(parts)) =
                    find_entry_array(content.as_slice(), &K_PARTS)
                {
                    let pn = parts.len();
                    let mut pi: usize = 0;
                    while pi < pn
                        invariant
                            pi <= pn,
                            pn == parts@.len(),
                            spec_seen_ids_wf(seen@),
                            calls >= start_calls,
                        decreases pn - pi,
                    {
                        if let JsonValue::Object(pe) = &parts[pi] {
                            if let Some(JsonValue::Object(fc)) =
                                find_entry_array(pe.as_slice(), &K_FUNCTION_CALL)
                            {
                                calls = record_function_call(fc.as_slice(), seen, calls);
                            }
                        }
                        pi += 1;
                    }
                }
            }
        }
        ci += 1;
    }
    calls
}

enum SseEventData {
    NoData,
    Data(Vec<u8>),
    Malformed,
}

fn sse_line_matches_field<const N: usize>(
    buf: &[u8],
    start: usize,
    end: usize,
    field: &[u8; N],
) -> (res: bool)
    requires
        start <= end <= buf@.len(),
    ensures
        res == spec_sse_line_matches_field(buf@, start as int, end as int, field@),
{
    let len = end - start;
    if len == N {
        range_eq_array(buf, start, end, field)
    } else if len > N {
        range_eq_array(buf, start, start + N, field) && buf[start + N] == b':'
    } else {
        false
    }
}

#[allow(clippy::needless_bool)]
#[verifier::loop_isolation(false)]
fn sse_event_line_ok(buf: &[u8], start: usize, end: usize) -> (res: bool)
    requires
        start <= end <= buf@.len(),
    ensures
        res == spec_sse_event_line_ok(buf@, start as int, end as int),
{
    if !sse_line_matches_field(buf, start, end, &SSE_EVENT) {
        return false;
    }
    if end - start == 5 {
        return true;
    }
    let mut vs = start + 6;
    while vs < end && (buf[vs] == b' ' || buf[vs] == b'\t')
        invariant
            start + 6 <= vs <= end,
            forall|i: int| start as int + 6 <= i < vs as int ==> buf@[i] == b' ' || buf@[i] == b'\t',
        decreases end - vs,
    {
        vs += 1;
    }
    let mut ve = end;
    while ve > vs && (buf[ve - 1] == b' ' || buf[ve - 1] == b'\t')
        invariant
            vs <= ve <= end,
            forall|i: int| ve as int <= i < end as int ==> buf@[i] == b' ' || buf@[i] == b'\t',
        decreases ve - vs,
    {
        ve -= 1;
    }
    if vs == ve || range_eq_array(buf, vs, ve, &SSE_MESSAGE) {
        proof {
            assert(buf@.subrange(vs as int, ve as int).len() == (ve - vs) as nat);
        }
        true
    } else {
        proof {
            if spec_sse_event_line_ok(buf@, start as int, end as int) {
                let (a, b) = choose|a: int, b: int|
                    start as int + 6 <= a <= b <= end as int
                        && (forall|i: int| start as int + 6 <= i < a
                            ==> buf@[i] == b' ' || buf@[i] == b'\t')
                        && (forall|i: int| b <= i < end as int
                            ==> buf@[i] == b' ' || buf@[i] == b'\t')
                        && (a == b || #[trigger] buf@.subrange(a, b) == SSE_MESSAGE@);
                assert(buf@[vs as int] != b' ' && buf@[vs as int] != b'\t');
                assert(buf@[ve as int - 1] != b' ' && buf@[ve as int - 1] != b'\t');
                assert(a <= vs as int && ve as int <= b);
                assert(a < b);
                assert(SSE_MESSAGE@.len() == 7 && SSE_MESSAGE@[0] == b'm' && SSE_MESSAGE@[6] == b'e')
                    by { reveal(SSE_MESSAGE); };
                assert(buf@[a] == buf@.subrange(a, b)[0]);
                assert(buf@[b - 1] == buf@.subrange(a, b)[6]);
                assert(a == vs as int && b == ve as int);
            }
        }
        false
    }
}

/// Extracts `data:` payload lines from a `\n`-normalized SSE event buffer.
/// Drops `:` comments, `id`/`retry` fields, and `event` lines whose trimmed
/// value is empty or `message`; rejects other `event:` values (e.g. `error`)
/// and unknown fields.
#[verifier::loop_isolation(false)]
fn extract_sse_data(buf: &[u8]) -> (res: SseEventData)
    ensures
        match res {
            SseEventData::NoData => spec_extract_sse_data(buf@) == SpecSseEvent::NoData,
            SseEventData::Data(d) => spec_extract_sse_data(buf@) == SpecSseEvent::Data(d@),
            SseEventData::Malformed => spec_extract_sse_data(buf@) == SpecSseEvent::Malformed,
        },
{
    let n = buf.len();
    let mut pos: usize = 0;
    let mut has_data = false;
    let mut data: Vec<u8> = Vec::new();
    proof { assert(data@ =~= Seq::<u8>::empty()); }
    while pos < n
        invariant
            pos <= n,
            n == buf@.len(),
            spec_extract_sse_data_from(buf@, pos as int, has_data, data@)
                == spec_extract_sse_data(buf@),
        decreases n - pos,
    {
        let mut end = pos;
        while end < n && buf[end] != b'\n'
            invariant
                pos <= end <= n,
                spec_find_lf(buf@, end as int) == spec_find_lf(buf@, pos as int),
            decreases n - end,
        {
            end += 1;
        }
        proof { assert(spec_find_lf(buf@, pos as int) == end as int); }
        let len = end - pos;
        if len > 0 {
            if buf[pos] == b':'
                || sse_line_matches_field(buf, pos, end, &K_ID)
                || sse_event_line_ok(buf, pos, end)
                || sse_line_matches_field(buf, pos, end, &SSE_RETRY)
            {
                // Drop comment, id/retry, and empty/message event SSE fields.
            } else if len == 4 && range_eq_array(buf, pos, end, &K_DATA) {
                if has_data {
                    data.push(b'\n');
                }
                has_data = true;
            } else if len > 4 && range_eq_array(buf, pos, pos + 4, &K_DATA) && buf[pos + 4] == b':'
            {
                let mut vs = pos + 5;
                if vs < end && buf[vs] == b' ' {
                    vs += 1;
                }
                if has_data {
                    data.push(b'\n');
                }
                push_range(&mut data, buf, vs, end);
                has_data = true;
            } else {
                return SseEventData::Malformed;
            }
        }
        pos = if end < n { end + 1 } else { n };
    }
    if has_data {
        SseEventData::Data(data)
    } else {
        SseEventData::NoData
    }
}

fn empty_done_step() -> (step: SanitizerStep)
    ensures
        step.emit@ == Seq::<u8>::empty(),
        spec_is_sse_stream_bytes(step.emit@),
        !spec_starts_with_http(step.emit@),
        spec_is_valid_sse_frames(step.emit@),
        spec_is_static_error_emit(step.emit@),
        step.action == SanitizerAction::Done,
        !step.latch_auth_fail,
{
    let emit: Vec<u8> = Vec::new();
    proof {
        assert(emit@ =~= Seq::<u8>::empty());
        lemma_sse_stream_empty();
    }
    SanitizerStep { emit, action: SanitizerAction::Done, latch_auth_fail: false }
}

fn append_sse_frame(emit: &mut Vec<u8>, compact: &[u8], was_committed: bool)
    requires
        spec_no_raw_ctrl(compact@),
        was_committed ==> spec_is_sse_stream_bytes(old(emit)@),
        !was_committed ==> spec_is_sse_head_plus_stream(old(emit)@),
    ensures
        final(emit)@ == old(emit)@ + (SSE_DATA_PREFIX@ + compact@ + seq![b'\n', b'\n']),
        was_committed ==> spec_is_sse_stream_bytes(final(emit)@),
        !was_committed ==> spec_is_sse_head_plus_stream(final(emit)@),
{
    let _ = was_committed;
    let ghost frame = SSE_DATA_PREFIX@ + compact@ + seq![b'\n', b'\n'];
    push_array(emit, &SSE_DATA_PREFIX);
    push_slice(emit, compact);
    emit.push(b'\n');
    emit.push(b'\n');
    proof {
        assert(emit@ =~= old(emit)@ + frame);
        lemma_sse_data_frame_ok(compact@);
        if was_committed {
            lemma_sse_stream_concat(old(emit)@, frame);
        } else {
            lemma_sse_head_plus_append(old(emit)@, frame);
        }
    }
}

fn commit_and_append_sse_frame(
    emit: &mut Vec<u8>,
    compact: &[u8],
    was_committed: bool,
    already_committed: bool,
)
    requires
        spec_no_raw_ctrl(compact@),
        was_committed ==> already_committed && spec_is_sse_stream_bytes(old(emit)@),
        !was_committed && !already_committed ==> old(emit)@.len() == 0,
        !was_committed && already_committed ==> spec_is_sse_head_plus_stream(old(emit)@),
    ensures
        ({
            let frame = SSE_DATA_PREFIX@ + compact@ + seq![b'\n', b'\n'];
            (was_committed ==> spec_is_sse_stream_bytes(final(emit)@)
                && final(emit)@ == old(emit)@ + frame)
                && (!was_committed ==> spec_is_sse_head_plus_stream(final(emit)@)
                    && if already_committed {
                        final(emit)@ == old(emit)@ + frame
                    } else {
                        final(emit)@ == SSE_200_HEAD@ + frame
                    })
        }),
{
    if !already_committed {
        *emit = copy_array(&SSE_200_HEAD);
        proof {
            let hl = SSE_200_HEAD@.len() as int;
            assert(emit@.subrange(0, hl) =~= SSE_200_HEAD@);
            assert(emit@.subrange(hl, hl) =~= Seq::<u8>::empty());
            lemma_sse_stream_empty();
        }
    }
    append_sse_frame(emit, compact, was_committed);
}

fn append_sse_err(emit: &mut Vec<u8>, was_committed: bool)
    requires
        was_committed ==> spec_is_sse_stream_bytes(old(emit)@),
        !was_committed ==> spec_is_sse_head_plus_stream(old(emit)@),
    ensures
        final(emit)@ == old(emit)@ + SSE_ERR_EVENT@,
        was_committed ==> spec_is_sse_stream_bytes(final(emit)@) && !spec_starts_with_http(final(emit)@),
        !was_committed ==> spec_is_sse_head_plus_stream(final(emit)@),
        spec_ends_with_sse_err(final(emit)@),
{
    let _ = was_committed;
    push_array(emit, &SSE_ERR_EVENT);
    proof {
        lemma_sse_err_event_ok();
        if was_committed {
            lemma_sse_stream_concat(old(emit)@, SSE_ERR_EVENT@);
            lemma_sse_stream_no_http(emit@);
        } else {
            lemma_sse_head_plus_append(old(emit)@, SSE_ERR_EVENT@);
        }
        assert(emit@.subrange(emit@.len() - SSE_ERR_EVENT@.len(), emit@.len() as int)
            =~= SSE_ERR_EVENT@);
    }
}

fn inspect_resp_usage_and_error(
    entries: &[JsonEntry],
    prev_hwm: UsageHwm,
) -> (res: (UsageHwm, bool, bool))
    requires
        spec_hwm_tuple_wf(spec_hwm_of(prev_hwm)),
        spec_exec_unique_keys_prefix(entries@, entries@.len() as int),
        forall|i: int| 0 <= i < entries@.len()
            ==> spec_exec_json_wf((#[trigger] entries@[i]).value, 63),
    ensures
        spec_hwm_tuple_wf(spec_hwm_of(res.0)),
        spec_hwm_tuple_ge(spec_hwm_of(res.0), spec_hwm_of(prev_hwm)),
        ({
            let ev = spec_json_entries_view(entries@, 63);
            let sv = SpecJson::Object(ev);
            (match spec_resp_usage(sv) {
                Some((obs, metered)) =>
                    spec_hwm_of(res.0) == spec_hwm_merge(spec_hwm_of(prev_hwm), obs)
                        && res.1 == metered,
                None => res.0.cached == prev_hwm.cached
                    && !res.1
                    && !res.2
                    && match spec_obj_lookup(ev, RK_USAGE_METADATA@) {
                        Some(um) => spec_hwm_of(res.0) == spec_hwm_merge(
                            spec_hwm_of(prev_hwm),
                            spec_salvage_usage_metadata(um),
                        ),
                        None => false,
                    },
            })
                && res.2 == spec_valid_resp_json(sv)
                && (spec_resp_has_error(sv) ==> !res.2)
        }),
{
    let mut hwm = prev_hwm;
    let mut metered = false;
    // Update HWM usage first (including valid/clamped non-cached fields on
    // malformed usageMetadata) so a failing response does not undercount
    // observed_total on Incomplete exit.
    if let Some(um) = lookup_entry_wf(entries, &RK_USAGE_METADATA, 63) {
        match merge_usage_metadata(hwm, um) {
            Some((next_hwm, saw_metered)) => {
                hwm = next_hwm;
                metered = saw_metered;
            }
            None => {
                let partial = salvage_usage_metadata(prev_hwm, um);
                return (partial, false, false);
            }
        }
    }
    let ok = lookup_entry_wf(entries, &RK_ERROR, 63).is_none();
    (hwm, metered, ok)
}

#[allow(clippy::collapsible_match)]
fn inspect_resp_terminal_and_tools(
    entries: &[JsonEntry],
    prev_term: bool,
    prev_ref: bool,
    seen: &mut Vec<Vec<u8>>,
    prev_calls: u32,
) -> (res: (bool, bool, u32))
    requires
        spec_seen_ids_wf(old(seen)@),
        spec_exec_unique_keys_prefix(entries@, entries@.len() as int),
        forall|i: int| 0 <= i < entries@.len()
            ==> spec_exec_json_wf((#[trigger] entries@[i]).value, 63),
    ensures
        spec_seen_ids_wf(final(seen)@),
        res.2 >= prev_calls,
        ({
            let sv = SpecJson::Object(spec_json_entries_view(entries@, 63));
            res.0 == (prev_term || spec_resp_is_terminal(sv))
                && res.1 == (prev_ref || spec_resp_is_refusal(sv))
        }),
{
    let mut saw_terminal = prev_term;
    let mut refusal = prev_ref;
    let mut tool_calls = prev_calls;
    if let Some(pf_val) = lookup_entry_wf(entries, &RK_PROMPT_FEEDBACK, 63) {
        if check_prompt_blocked(pf_val) {
            saw_terminal = true;
            refusal = true;
        }
    }
    if let Some(cv) = lookup_entry_wf(entries, &RK_CANDIDATES, 63) {
        proof {
            lemma_view_arr_63(*cv);
        }
        if let JsonValue::Array(cands) = cv {
            let (is_term, is_ref) = check_finish_reason(cands.as_slice());
            if is_term {
                saw_terminal = true;
                if is_ref {
                    refusal = true;
                }
            }
            tool_calls = count_candidate_tool_calls(cands.as_slice(), seen, tool_calls);
        }
    }
    (saw_terminal, refusal, tool_calls)
}

struct InspectState {
    hwm: UsageHwm,
    saw_usage: bool,
    saw_terminal_usage: bool,
    saw_terminal: bool,
    refusal: bool,
    tool_calls: u32,
}

fn inspect_resp_value(
    val: &JsonValue,
    prev: InspectState,
    seen: &mut Vec<Vec<u8>>,
) -> (res: (InspectState, bool))
    requires
        spec_hwm_tuple_wf(spec_hwm_of(prev.hwm)),
        spec_seen_ids_wf(old(seen)@),
        spec_exec_json_wf(*val, MAX_JSON_DEPTH as nat),
    ensures
        spec_hwm_tuple_wf(spec_hwm_of(res.0.hwm)),
        spec_hwm_tuple_ge(spec_hwm_of(res.0.hwm), spec_hwm_of(prev.hwm)),
        spec_seen_ids_wf(final(seen)@),
        prev.refusal ==> res.0.refusal,
        res.0.tool_calls >= prev.tool_calls,
        res.1 == spec_valid_resp_json(spec_json_view(*val)),
        spec_resp_has_error(spec_json_view(*val)) ==> !res.1,
        match spec_resp_usage(spec_json_view(*val)) {
            Some((obs, metered)) =>
                spec_hwm_of(res.0.hwm) == spec_hwm_merge(spec_hwm_of(prev.hwm), obs)
                    && res.0.saw_usage == (prev.saw_usage || metered)
                    && (res.1 ==> res.0.saw_terminal_usage
                        == (prev.saw_terminal_usage || (res.0.saw_terminal && metered))),
            None => res.0.hwm.cached == prev.hwm.cached
                && res.0.saw_usage == prev.saw_usage
                && !res.1,
        },
        !res.1 ==> res.0.saw_terminal == prev.saw_terminal
            && res.0.saw_terminal_usage == prev.saw_terminal_usage
            && res.0.refusal == prev.refusal,
        res.1 ==> res.0.saw_terminal
            == (prev.saw_terminal || spec_resp_is_terminal(spec_json_view(*val)))
            && res.0.refusal == (prev.refusal || spec_resp_is_refusal(spec_json_view(*val))),
{
    proof {
        lemma_view_obj_64(*val);
    }
    let entries = match val {
        JsonValue::Object(es) => es.as_slice(),
        _ => return (prev, false),
    };
    let (next_hwm, metered, ok) = inspect_resp_usage_and_error(entries, prev.hwm);
    let next_usage = prev.saw_usage || metered;
    if !ok {
        return (
            InspectState {
                hwm: next_hwm,
                saw_usage: next_usage,
                saw_terminal_usage: prev.saw_terminal_usage,
                saw_terminal: prev.saw_terminal,
                refusal: prev.refusal,
                tool_calls: prev.tool_calls,
            },
            false,
        );
    }
    let (next_term, next_ref, next_calls) = inspect_resp_terminal_and_tools(
        entries,
        prev.saw_terminal,
        prev.refusal,
        seen,
        prev.tool_calls,
    );
    let next_tu = prev.saw_terminal_usage || (next_term && metered);
    (
        InspectState {
            hwm: next_hwm,
            saw_usage: next_usage,
            saw_terminal_usage: next_tu,
            saw_terminal: next_term,
            refusal: next_ref,
            tool_calls: next_calls,
        },
        true,
    )
}

// ---- `ResponseSanitizer` state machine ----

pub struct ResponseSanitizer {
    op: RouteOp,
    retryable_401: bool,
    is_retry: bool,
    phase: Phase,
    headers_committed: bool,
    http_status: u16,
    buf: Vec<u8>,
    line_len: usize,
    pending_cr: bool,
    hwm: UsageHwm,
    saw_usage: bool,
    saw_terminal_usage: bool,
    saw_terminal: bool,
    saw_error: bool,
    clean_end: bool,
    pre_stream_zero: bool,
    refusal: bool,
    tool_calls: u32,
    seen_tool_ids: Vec<Vec<u8>>,
}

impl ResponseSanitizer {
    pub closed spec fn spec_op(&self) -> RouteOp {
        self.op
    }

    pub closed spec fn spec_retryable_401(&self) -> bool {
        self.retryable_401
    }

    pub closed spec fn spec_is_retry(&self) -> bool {
        self.is_retry
    }

    pub closed spec fn spec_headers_committed(&self) -> bool {
        self.headers_committed
    }

    pub closed spec fn spec_http_status(&self) -> u16 {
        self.http_status
    }

    pub closed spec fn spec_saw_error(&self) -> bool {
        self.saw_error
    }

    pub closed spec fn spec_refusal(&self) -> bool {
        self.refusal
    }

    pub closed spec fn spec_tool_calls(&self) -> u32 {
        self.tool_calls
    }

    pub closed spec fn spec_hwm(&self) -> (u64, u64, u64, u64, u64, u64) {
        spec_hwm_of(self.hwm)
    }

    pub closed spec fn spec_free(&self) -> bool {
        self.pre_stream_zero
    }

    pub closed spec fn spec_pre_200(&self) -> bool {
        match self.phase {
            Phase::AwaitHead | Phase::AwaitRetryEnd => true,
            _ => false,
        }
    }

    pub closed spec fn spec_is_await_head(&self) -> bool {
        self.phase == Phase::AwaitHead
    }

    pub closed spec fn spec_is_streaming_sse(&self) -> bool {
        self.phase == Phase::StreamingSse
    }

    pub closed spec fn spec_is_buffering_json(&self) -> bool {
        self.phase == Phase::BufferingJson
    }

    pub closed spec fn spec_is_done(&self) -> bool {
        self.phase == Phase::Done
    }

    pub closed spec fn spec_saw_usage(&self) -> bool {
        self.saw_usage
    }

    pub closed spec fn spec_saw_terminal_usage(&self) -> bool {
        self.saw_terminal_usage
    }

    pub closed spec fn spec_saw_terminal(&self) -> bool {
        self.saw_terminal
    }

    pub closed spec fn spec_clean_end(&self) -> bool {
        self.clean_end
    }

    pub closed spec fn spec_buf(&self) -> Seq<u8> {
        self.buf@
    }

    pub closed spec fn spec_sse_state(&self) -> (Seq<u8>, nat, bool) {
        (self.buf@, self.line_len as nat, self.pending_cr)
    }

    pub open spec fn spec_observed_total(&self) -> u64 {
        spec_usage_from_hwm(self.spec_hwm()).total_tokens
    }

    pub open spec fn spec_outcome(&self) -> SettleOutcome {
        spec_settle_outcome(
            self.spec_free(),
            self.spec_clean_end(),
            self.spec_saw_terminal(),
            self.spec_saw_terminal_usage(),
            self.spec_saw_error(),
            self.spec_hwm(),
            self.spec_tool_calls(),
            self.spec_refusal(),
        )
    }

    pub closed spec fn wf(&self) -> bool {
        spec_hwm_tuple_wf(spec_hwm_of(self.hwm))
            && spec_seen_ids_wf(self.seen_tool_ids@)
            && self.line_len <= self.buf@.len()
            && (match self.phase {
                Phase::AwaitHead => self.buf@.len() == 0
                    && !self.pending_cr
                    && !self.headers_committed
                    && !self.saw_error,
                Phase::AwaitRetryEnd =>
                    self.buf@.len() == 0 && !self.headers_committed && !self.saw_error,
                Phase::StreamingSse =>
                    self.buf@.len() <= MAX_SSE_EVENT_BYTES && !self.saw_error,
                Phase::BufferingJson =>
                    self.buf@.len() <= MAX_NONSTREAM_RESP_BYTES
                        && !self.headers_committed
                        && !self.saw_error,
                Phase::Done => self.buf@.len() == 0,
            })
            && (self.clean_end ==> match self.phase { Phase::Done => true, _ => false }
                && !self.saw_error
                && !self.pre_stream_zero)
            && (self.saw_terminal_usage ==> self.saw_terminal && self.saw_usage)
            && (self.pre_stream_zero ==> match self.phase {
                Phase::AwaitRetryEnd | Phase::Done => true,
                _ => false,
            })
    }

    pub fn new(op: RouteOp, retryable_401: bool, is_retry: bool) -> (res: ResponseSanitizer)
        ensures
            res.wf(),
            res.spec_op() == op,
            res.spec_retryable_401() == retryable_401,
            res.spec_is_retry() == is_retry,
            !res.spec_headers_committed(),
            res.spec_http_status() == 0,
            !res.spec_free(),
            res.spec_pre_200(),
            res.spec_is_await_head(),
            !res.spec_is_streaming_sse(),
            !res.spec_is_buffering_json(),
            !res.spec_is_done(),
            !res.spec_saw_usage(),
            !res.spec_saw_terminal_usage(),
            !res.spec_saw_terminal(),
            !res.spec_saw_error(),
            !res.spec_clean_end(),
            res.spec_buf().len() == 0,
            res.spec_hwm() == (0u64, 0u64, 0u64, 0u64, 0u64, 0u64),
            res.spec_observed_total() == 0,
            res.spec_tool_calls() == 0,
            !res.spec_refusal(),
    {
        ResponseSanitizer {
            op,
            retryable_401,
            is_retry,
            phase: Phase::AwaitHead,
            headers_committed: false,
            http_status: 0,
            buf: Vec::new(),
            line_len: 0,
            pending_cr: false,
            hwm: UsageHwm {
                prompt: 0,
                tool_use_prompt: 0,
                candidates: 0,
                thoughts: 0,
                cached: 0,
                total: 0,
            },
            saw_usage: false,
            saw_terminal_usage: false,
            saw_terminal: false,
            saw_error: false,
            clean_end: false,
            pre_stream_zero: false,
            refusal: false,
            tool_calls: 0,
            seen_tool_ids: Vec::new(),
        }
    }

    fn clear_buf(&mut self)
        ensures
            final(self).buf@.len() == 0,
            final(self).line_len == 0,
            !final(self).pending_cr,
            final(self).op == old(self).op,
            final(self).retryable_401 == old(self).retryable_401,
            final(self).is_retry == old(self).is_retry,
            final(self).phase == old(self).phase,
            final(self).headers_committed == old(self).headers_committed,
            final(self).http_status == old(self).http_status,
            final(self).hwm == old(self).hwm,
            final(self).saw_usage == old(self).saw_usage,
            final(self).saw_terminal_usage == old(self).saw_terminal_usage,
            final(self).saw_terminal == old(self).saw_terminal,
            final(self).saw_error == old(self).saw_error,
            final(self).clean_end == old(self).clean_end,
            final(self).pre_stream_zero == old(self).pre_stream_zero,
            final(self).refusal == old(self).refusal,
            final(self).tool_calls == old(self).tool_calls,
            final(self).seen_tool_ids@ == old(self).seen_tool_ids@,
    {
        self.buf = Vec::new();
        self.line_len = 0;
        self.pending_cr = false;
    }

    #[allow(clippy::match_like_matches_macro)]
    fn fail_with_code(&mut self, code: FwdErrCode) -> (step: SanitizerStep)
        requires
            old(self).wf(),
            match old(self).phase { Phase::Done => false, _ => true },
        ensures
            final(self).wf(),
            final(self).phase == Phase::Done,
            final(self).headers_committed,
            final(self).saw_error,
            !final(self).clean_end,
            final(self).pre_stream_zero == (code == FwdErrCode::PreSendAuthFail && old(self).spec_pre_200()),
            final(self).op == old(self).op,
            final(self).retryable_401 == old(self).retryable_401,
            final(self).is_retry == old(self).is_retry,
            final(self).hwm == old(self).hwm,
            final(self).saw_usage == old(self).saw_usage,
            final(self).saw_terminal_usage == old(self).saw_terminal_usage,
            final(self).saw_terminal == old(self).saw_terminal,
            final(self).refusal == old(self).refusal,
            final(self).tool_calls == old(self).tool_calls,
            step.action == SanitizerAction::Done,
            spec_is_static_error_emit(step.emit@),
            old(self).headers_committed ==> step.emit@ == SSE_ERR_EVENT@
                && spec_is_sse_stream_bytes(step.emit@)
                && !spec_starts_with_http(step.emit@),
            !old(self).headers_committed && code == FwdErrCode::Internal
                ==> step.emit@ == RESP_INTERNAL_502@,
            step.latch_auth_fail == (code == FwdErrCode::PreSendAuthFail),
    {
        let pre_200 = match self.phase {
            Phase::AwaitHead | Phase::AwaitRetryEnd => true,
            _ => false,
        };
        let is_auth = match code {
            FwdErrCode::PreSendAuthFail => true,
            _ => false,
        };
        self.clear_buf();
        self.phase = Phase::Done;
        self.saw_error = true;
        self.clean_end = false;
        self.pre_stream_zero = is_auth && pre_200;
        let emit = if self.headers_committed {
            proof { lemma_sse_err_event_ok(); }
            copy_array(&SSE_ERR_EVENT)
        } else {
            self.headers_committed = true;
            match code {
                FwdErrCode::PreSendAuthFail => {
                    self.http_status = 502;
                    copy_array(&RESP_AUTH_FAIL_502)
                }
                FwdErrCode::Timeout | FwdErrCode::Deadline => {
                    self.http_status = 504;
                    copy_array(&RESP_UPSTREAM_504)
                }
                FwdErrCode::Transport | FwdErrCode::Internal => {
                    self.http_status = 502;
                    copy_array(&RESP_INTERNAL_502)
                }
            }
        };
        SanitizerStep { emit, action: SanitizerAction::Done, latch_auth_fail: is_auth }
    }

    #[allow(clippy::manual_ok_err)]
    #[verifier::spinoff_prover]
    fn inspect_and_emit_value(&mut self, val: &JsonValue, max_bytes: usize) -> (res: Option<Vec<u8>>)
        requires
            spec_hwm_tuple_wf(spec_hwm_of(old(self).hwm)),
            spec_seen_ids_wf(old(self).seen_tool_ids@),
            spec_exec_json_wf(*val, MAX_JSON_DEPTH as nat),
        ensures
            spec_hwm_tuple_wf(spec_hwm_of(final(self).hwm)),
            spec_hwm_tuple_ge(spec_hwm_of(final(self).hwm), spec_hwm_of(old(self).hwm)),
            spec_seen_ids_wf(final(self).seen_tool_ids@),
            old(self).refusal ==> final(self).refusal,
            final(self).tool_calls >= old(self).tool_calls,
            final(self).op == old(self).op,
            final(self).retryable_401 == old(self).retryable_401,
            final(self).is_retry == old(self).is_retry,
            final(self).phase == old(self).phase,
            final(self).headers_committed == old(self).headers_committed,
            final(self).http_status == old(self).http_status,
            final(self).buf@ == old(self).buf@,
            final(self).line_len == old(self).line_len,
            final(self).pending_cr == old(self).pending_cr,
            final(self).saw_error == old(self).saw_error,
            final(self).clean_end == old(self).clean_end,
            final(self).pre_stream_zero == old(self).pre_stream_zero,
            match spec_resp_usage(spec_json_view(*val)) {
                Some((obs, metered)) =>
                    spec_hwm_of(final(self).hwm) == spec_hwm_merge(spec_hwm_of(old(self).hwm), obs)
                        && final(self).saw_usage == (old(self).saw_usage || metered)
                        && (spec_valid_resp_json(spec_json_view(*val)) ==>
                            final(self).saw_terminal_usage
                                == (old(self).saw_terminal_usage
                                    || (final(self).saw_terminal && metered))),
                None => final(self).hwm.cached == old(self).hwm.cached
                    && final(self).saw_usage == old(self).saw_usage
                    && res.is_none(),
            },
            spec_resp_has_error(spec_json_view(*val)) ==> res.is_none(),
            !spec_valid_resp_json(spec_json_view(*val)) ==> res.is_none()
                && final(self).saw_terminal == old(self).saw_terminal
                && final(self).saw_terminal_usage == old(self).saw_terminal_usage
                && final(self).refusal == old(self).refusal,
            spec_valid_resp_json(spec_json_view(*val)) ==>
                final(self).saw_terminal
                    == (old(self).saw_terminal || spec_resp_is_terminal(spec_json_view(*val)))
                    && final(self).refusal
                        == (old(self).refusal || spec_resp_is_refusal(spec_json_view(*val))),
            match res {
                Some(compact) => spec_valid_resp_json(spec_json_view(*val))
                    && spec_json_wf(spec_json_view(*val), MAX_JSON_DEPTH as nat)
                    && compact@.len() <= max_bytes
                    && spec_no_raw_ctrl(compact@)
                    && compact@ == spec_emit_json(spec_json_view(*val), MAX_JSON_DEPTH as nat)
                    && spec_parse(compact@) == Some(spec_json_view(*val)),
                None => true,
            },
    {
        let prev = InspectState {
            hwm: self.hwm,
            saw_usage: self.saw_usage,
            saw_terminal_usage: self.saw_terminal_usage,
            saw_terminal: self.saw_terminal,
            refusal: self.refusal,
            tool_calls: self.tool_calls,
        };
        let (next, ok) = inspect_resp_value(val, prev, &mut self.seen_tool_ids);
        self.hwm = next.hwm;
        self.saw_usage = next.saw_usage;
        self.saw_terminal_usage = next.saw_terminal_usage;
        self.saw_terminal = next.saw_terminal;
        self.refusal = next.refusal;
        self.tool_calls = next.tool_calls;
        if !ok {
            None
        } else {
            match emit_json(val, max_bytes) {
                Ok(compact) => Some(compact),
                Err(_) => None,
            }
        }
    }

    fn fail_sse_chunk(&mut self, emit: Vec<u8>, was_committed: bool) -> (step: SanitizerStep)
        requires
            old(self).wf(),
            old(self).phase == Phase::StreamingSse,
            was_committed ==> old(self).headers_committed
                && spec_is_sse_stream_bytes(emit@)
                && spec_is_valid_sse_frames(emit@),
            !was_committed && !old(self).headers_committed ==> emit@.len() == 0,
            !was_committed && old(self).headers_committed ==> spec_is_sse_head_plus_stream(emit@)
                && spec_is_valid_sse_frames(
                    emit@.subrange(SSE_200_HEAD@.len() as int, emit@.len() as int),
                ),
        ensures
            final(self).wf(),
            final(self).phase == Phase::Done,
            final(self).headers_committed,
            final(self).saw_error,
            !final(self).clean_end,
            final(self).pre_stream_zero == old(self).pre_stream_zero,
            final(self).hwm == old(self).hwm,
            final(self).saw_usage == old(self).saw_usage,
            final(self).saw_terminal_usage == old(self).saw_terminal_usage,
            final(self).saw_terminal == old(self).saw_terminal,
            final(self).refusal == old(self).refusal,
            final(self).tool_calls == old(self).tool_calls,
            step.action == SanitizerAction::Done,
            !step.latch_auth_fail,
            old(self).headers_committed ==> step.emit@ == emit@ + SSE_ERR_EVENT@,
            !old(self).headers_committed ==> step.emit@ == RESP_INTERNAL_502@,
            spec_chunk_emit_ok(was_committed, final(self).headers_committed, final(self).saw_error, step.emit@),
    {
        self.clear_buf();
        self.phase = Phase::Done;
        self.saw_error = true;
        self.clean_end = false;
        let ghost orig_emit = emit@;
        let mut out = emit;
        if self.headers_committed {
            append_sse_err(&mut out, was_committed);
            proof {
                if was_committed {
                    let vals = choose|vals: Seq<SpecJson>|
                        spec_all_valid_sse_vals(vals)
                            && orig_emit == #[trigger] spec_sse_frames_of(vals);
                    assert(out@ == spec_sse_frames_of(vals) + SSE_ERR_EVENT@);
                } else {
                    let hl = SSE_200_HEAD@.len() as int;
                    let tail = orig_emit.subrange(hl, orig_emit.len() as int);
                    let vals = choose|vals: Seq<SpecJson>|
                        spec_all_valid_sse_vals(vals)
                            && tail == #[trigger] spec_sse_frames_of(vals);
                    assert(out@.subrange(hl, out@.len() as int)
                        =~= spec_sse_frames_of(vals) + SSE_ERR_EVENT@);
                }
            }
        } else {
            self.headers_committed = true;
            self.http_status = 502;
            out = copy_array(&RESP_INTERNAL_502);
        }
        SanitizerStep { emit: out, action: SanitizerAction::Done, latch_auth_fail: false }
    }

    fn feed_sse_byte(&mut self, b: u8) -> (res: Option<bool>)
        requires
            old(self).wf(),
            old(self).phase == Phase::StreamingSse,
        ensures
            final(self).wf(),
            final(self).phase == Phase::StreamingSse,
            final(self).headers_committed == old(self).headers_committed,
            final(self).hwm == old(self).hwm,
            final(self).saw_usage == old(self).saw_usage,
            final(self).saw_terminal_usage == old(self).saw_terminal_usage,
            final(self).saw_terminal == old(self).saw_terminal,
            final(self).refusal == old(self).refusal,
            final(self).tool_calls == old(self).tool_calls,
            match res {
                None => true,
                Some(false) => spec_sse_feed_byte(
                    old(self).buf@,
                    old(self).line_len as nat,
                    old(self).pending_cr,
                    b,
                ) == Some((final(self).buf@, final(self).line_len as nat, final(self).pending_cr, None)),
                Some(true) => final(self).buf@ == old(self).buf@
                    && spec_sse_feed_byte(
                        old(self).buf@,
                        old(self).line_len as nat,
                        old(self).pending_cr,
                        b,
                    ) == Some((
                        Seq::<u8>::empty(),
                        0nat,
                        final(self).pending_cr,
                        Some(old(self).buf@),
                    )),
            },
    {
        if self.pending_cr {
            self.pending_cr = false;
            if b == b'\n' {
                return Some(false);
            }
        }
        if b == b'\r' || b == b'\n' {
            let next_cr = b == b'\r';
            if self.line_len == 0 {
                self.pending_cr = next_cr;
                let bl = self.buf.len();
                Some(bl > 0)
            } else {
                if self.buf.len() >= MAX_SSE_EVENT_BYTES {
                    return None;
                }
                self.buf.push(b'\n');
                self.line_len = 0;
                self.pending_cr = next_cr;
                Some(false)
            }
        } else {
            if self.buf.len() >= MAX_SSE_EVENT_BYTES {
                return None;
            }
            self.buf.push(b);
            self.line_len += 1;
            Some(false)
        }
    }

    fn dispatch_sse_data(
        &mut self,
        data: &[u8],
        emit: &mut Vec<u8>,
        was_committed: bool,
    ) -> (ok: bool)
        requires
            old(self).wf(),
            old(self).phase == Phase::StreamingSse,
            was_committed ==> old(self).headers_committed && spec_is_sse_stream_bytes(old(emit)@),
            !was_committed && !old(self).headers_committed ==> old(emit)@.len() == 0,
            !was_committed && old(self).headers_committed
                ==> spec_is_sse_head_plus_stream(old(emit)@),
        ensures
            final(self).wf(),
            final(self).phase == Phase::StreamingSse,
            final(self).buf@ == old(self).buf@,
            final(self).line_len == old(self).line_len,
            final(self).pending_cr == old(self).pending_cr,
            spec_hwm_tuple_ge(spec_hwm_of(final(self).hwm), spec_hwm_of(old(self).hwm)),
            old(self).refusal ==> final(self).refusal,
            final(self).tool_calls >= old(self).tool_calls,
            !ok ==> final(self).headers_committed == old(self).headers_committed
                && final(emit)@ == old(emit)@,
            ok ==> match spec_parse(data@) {
                Some(sv) => spec_valid_sse_val(sv)
                    && final(self).headers_committed
                    && (was_committed ==> spec_is_sse_stream_bytes(final(emit)@)
                        && final(emit)@ == old(emit)@ + spec_sse_frame_of(sv))
                    && (!was_committed ==> spec_is_sse_head_plus_stream(final(emit)@)
                        && if old(self).headers_committed {
                            final(emit)@ == old(emit)@ + spec_sse_frame_of(sv)
                        } else {
                            final(emit)@ == SSE_200_HEAD@ + spec_sse_frame_of(sv)
                        })
                    && (match spec_resp_usage(sv) {
                        Some((obs, metered)) => spec_hwm_of(final(self).hwm)
                            == spec_hwm_merge(spec_hwm_of(old(self).hwm), obs)
                            && final(self).saw_usage == (old(self).saw_usage || metered)
                            && final(self).saw_terminal_usage
                                == (old(self).saw_terminal_usage
                                    || (final(self).saw_terminal && metered)),
                        None => false,
                    })
                    && final(self).saw_terminal
                        == (old(self).saw_terminal || spec_resp_is_terminal(sv))
                    && final(self).refusal
                        == (old(self).refusal || spec_resp_is_refusal(sv)),
                None => false,
            },
    {
        let val = match parse_json(data) {
            Ok(v) => v,
            Err(_) => return false,
        };
        let compact = match self.inspect_and_emit_value(&val, MAX_SSE_EVENT_BYTES) {
            Some(c) => c,
            None => return false,
        };
        let already = self.headers_committed;
        commit_and_append_sse_frame(emit, compact.as_slice(), was_committed, already);
        self.headers_committed = true;
        self.http_status = 200;
        true
    }

    fn dispatch_sse_event(&mut self, emit: &mut Vec<u8>, was_committed: bool) -> (ok: bool)
        requires
            old(self).wf(),
            old(self).phase == Phase::StreamingSse,
            was_committed ==> old(self).headers_committed && spec_is_sse_stream_bytes(old(emit)@),
            !was_committed && !old(self).headers_committed ==> old(emit)@.len() == 0,
            !was_committed && old(self).headers_committed
                ==> spec_is_sse_head_plus_stream(old(emit)@),
        ensures
            final(self).wf(),
            final(self).phase == Phase::StreamingSse,
            final(self).buf@ == Seq::<u8>::empty(),
            final(self).line_len == 0,
            final(self).pending_cr == old(self).pending_cr,
            spec_hwm_tuple_ge(spec_hwm_of(final(self).hwm), spec_hwm_of(old(self).hwm)),
            old(self).refusal ==> final(self).refusal,
            final(self).tool_calls >= old(self).tool_calls,
            !ok ==> final(self).headers_committed == old(self).headers_committed
                && final(emit)@ == old(emit)@,
            ok ==> match spec_sse_event_value(old(self).buf@) {
                Some(None) => spec_extract_sse_data(old(self).buf@) == SpecSseEvent::NoData
                    && final(self).headers_committed == old(self).headers_committed
                    && final(emit)@ == old(emit)@
                    && final(self).hwm == old(self).hwm
                    && final(self).saw_usage == old(self).saw_usage
                    && final(self).saw_terminal_usage == old(self).saw_terminal_usage
                    && final(self).saw_terminal == old(self).saw_terminal
                    && final(self).refusal == old(self).refusal,
                Some(Some(sv)) => spec_valid_sse_val(sv)
                    && final(self).headers_committed
                    && (was_committed ==> spec_is_sse_stream_bytes(final(emit)@)
                        && final(emit)@ == old(emit)@ + spec_sse_frame_of(sv))
                    && (!was_committed ==> spec_is_sse_head_plus_stream(final(emit)@)
                        && if old(self).headers_committed {
                            final(emit)@ == old(emit)@ + spec_sse_frame_of(sv)
                        } else {
                            final(emit)@ == SSE_200_HEAD@ + spec_sse_frame_of(sv)
                        })
                    && (match spec_resp_usage(sv) {
                        Some((obs, metered)) => spec_hwm_of(final(self).hwm)
                            == spec_hwm_merge(spec_hwm_of(old(self).hwm), obs)
                            && final(self).saw_usage == (old(self).saw_usage || metered)
                            && final(self).saw_terminal_usage
                                == (old(self).saw_terminal_usage
                                    || (final(self).saw_terminal && metered)),
                        None => false,
                    })
                    && final(self).saw_terminal
                        == (old(self).saw_terminal || spec_resp_is_terminal(sv))
                    && final(self).refusal
                        == (old(self).refusal || spec_resp_is_refusal(sv)),
                None => false,
            },
    {
        let extracted = extract_sse_data(self.buf.as_slice());
        self.buf = Vec::new();
        self.line_len = 0;
        proof { assert(self.buf@ =~= Seq::<u8>::empty()); }
        match extracted {
            SseEventData::NoData => true,
            SseEventData::Malformed => false,
            SseEventData::Data(data) => {
                self.dispatch_sse_data(data.as_slice(), emit, was_committed)
            }
        }
    }

    #[allow(clippy::let_and_return)]
    #[verifier::spinoff_prover]
    fn on_sse_chunk(&mut self, chunk: &[u8]) -> (step: SanitizerStep)
        requires
            old(self).wf(),
            old(self).phase == Phase::StreamingSse,
        ensures
            final(self).wf(),
            final(self).phase == Phase::StreamingSse || final(self).phase == Phase::Done,
            final(self).saw_error == (final(self).phase == Phase::Done),
            final(self).pre_stream_zero == old(self).pre_stream_zero,
            final(self).clean_end == old(self).clean_end,
            old(self).headers_committed ==> final(self).headers_committed,
            spec_hwm_tuple_ge(spec_hwm_of(final(self).hwm), spec_hwm_of(old(self).hwm)),
            old(self).refusal ==> final(self).refusal,
            final(self).tool_calls >= old(self).tool_calls,
            step.action == if final(self).phase == Phase::Done {
                SanitizerAction::Done
            } else {
                SanitizerAction::Continue
            },
            !step.latch_auth_fail,
            spec_chunk_emit_ok(
                old(self).headers_committed,
                final(self).headers_committed,
                final(self).saw_error,
                step.emit@,
            ),
            spec_sse_chunk_ok(*old(self), *final(self), chunk@, step.emit@),
    {
        let was_committed = self.headers_committed;
        let ghost mut seen_evs: Seq<Seq<u8>> = Seq::empty();
        let ghost mut emitted_vals: Seq<SpecJson> = Seq::empty();
        let mut emit: Vec<u8> = Vec::new();
        proof {
            lemma_sse_loop_init(*self, chunk@, emit@);
        }
        let n = chunk.len();
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == chunk@.len(),
                old(self).wf(),
                old(self).phase == Phase::StreamingSse,
                was_committed == old(self).headers_committed,
                self.wf(),
                self.phase == Phase::StreamingSse,
                spec_sse_loop_inv(
                    *old(self),
                    *self,
                    chunk@,
                    i as int,
                    emit@,
                    seen_evs,
                    emitted_vals,
                ),
            decreases n - i,
        {
            let ghost k = i as int;
            let ghost pre = *self;
            let ghost prev_emit = emit@;
            proof {
                lemma_sse_loop_emit_pre(
                    *old(self),
                    pre,
                    chunk@,
                    k,
                    prev_emit,
                    seen_evs,
                    emitted_vals,
                );
            }
            let b = chunk[i];
            let ok = match self.feed_sse_byte(b) {
                None => false,
                Some(false) => {
                    proof {
                        lemma_sse_loop_step_none(
                            *old(self),
                            pre,
                            *self,
                            chunk@,
                            k,
                            emit@,
                            seen_evs,
                            emitted_vals,
                        );
                    }
                    true
                }
                Some(true) => {
                    let ghost mid = *self;
                    let dok = self.dispatch_sse_event(&mut emit, was_committed);
                    proof {
                        if dok {
                            emitted_vals = lemma_sse_loop_step_some(
                                *old(self),
                                pre,
                                mid,
                                *self,
                                chunk@,
                                k,
                                prev_emit,
                                emit@,
                                seen_evs,
                                emitted_vals,
                            );
                            seen_evs = seen_evs.push(pre.buf@);
                        }
                    }
                    dok
                }
            };
            if !ok {
                let step = self.fail_sse_chunk(emit, was_committed);
                proof {
                    lemma_sse_loop_fail(
                        *old(self),
                        pre,
                        *self,
                        chunk@,
                        k,
                        prev_emit,
                        step.emit@,
                        seen_evs,
                        emitted_vals,
                    );
                }
                return step;
            }
            i += 1;
        }
        proof {
            lemma_sse_loop_clean(*old(self), *self, chunk@, emit@, seen_evs, emitted_vals);
        }
        SanitizerStep { emit, action: SanitizerAction::Continue, latch_auth_fail: false }
    }

    #[allow(clippy::manual_range_contains)]
    pub fn on_head(&mut self, status: u16, ct_kind: u8, retry_after: u32) -> (step: SanitizerStep)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).spec_op() == old(self).spec_op(),
            final(self).spec_retryable_401() == old(self).spec_retryable_401(),
            final(self).spec_is_retry() == old(self).spec_is_retry(),
            old(self).spec_headers_committed() ==> final(self).spec_headers_committed()
                && spec_is_sse_stream_bytes(step.emit@)
                && !spec_starts_with_http(step.emit@),
            spec_hwm_tuple_ge(final(self).spec_hwm(), old(self).spec_hwm()),
            final(self).spec_observed_total() >= old(self).spec_observed_total(),
            old(self).spec_refusal() ==> final(self).spec_refusal(),
            final(self).spec_tool_calls() >= old(self).spec_tool_calls(),
            spec_is_static_error_emit(step.emit@),
            final(self).spec_free() ==> (old(self).spec_is_done() && old(self).spec_free())
                || (old(self).spec_is_await_head()
                    && 100 <= status <= 599
                    && !(200 <= status <= 299)
                    && ct_kind <= 2
                    && (retry_after == RETRY_AFTER_ABSENT || retry_after <= MAX_RETRY_AFTER_SECS)),
            old(self).spec_is_await_head()
                && (status < 100 || status > 599 || (200 <= status <= 299))
                ==> !final(self).spec_free(),
            !final(self).spec_is_await_head(),
            final(self).spec_pre_200() ==> old(self).spec_is_await_head()
                && status == 401
                && step.action == SanitizerAction::Retry401,
            old(self).spec_saw_error() ==> final(self).spec_saw_error(),
            final(self).spec_hwm() == old(self).spec_hwm(),
            final(self).spec_saw_usage() == old(self).spec_saw_usage(),
            final(self).spec_saw_terminal_usage() == old(self).spec_saw_terminal_usage(),
            final(self).spec_saw_terminal() == old(self).spec_saw_terminal(),
            final(self).spec_clean_end() == old(self).spec_clean_end(),
            final(self).spec_refusal() == old(self).spec_refusal(),
            final(self).spec_buf().len() == 0,
            final(self).spec_is_streaming_sse() ==> old(self).spec_is_await_head()
                && status == 200
                && old(self).spec_op() == RouteOp::StreamGenerateContent
                && ct_kind == spec_expected_ct_kind(old(self).spec_op()),
            final(self).spec_is_buffering_json() ==> old(self).spec_is_await_head()
                && status == 200
                && old(self).spec_op() == RouteOp::GenerateContent
                && ct_kind == spec_expected_ct_kind(old(self).spec_op()),
            old(self).spec_is_await_head()
                && status == 200
                && ct_kind != spec_expected_ct_kind(old(self).spec_op())
                ==> final(self).spec_saw_error()
                    && final(self).spec_is_done()
                    && step.action == SanitizerAction::Done,
            old(self).spec_is_await_head() && final(self).spec_is_streaming_sse()
                ==> final(self).spec_sse_state() == (Seq::<u8>::empty(), 0nat, false),
            step.action == SanitizerAction::Continue
                <==> (final(self).spec_is_streaming_sse() || final(self).spec_is_buffering_json()),
            step.action == SanitizerAction::Retry401 ==> old(self).spec_is_await_head()
                && status == 401
                && final(self).spec_retryable_401()
                && !final(self).spec_is_retry()
                && step.emit@.len() == 0
                && !step.latch_auth_fail,
            step.latch_auth_fail == (old(self).spec_is_await_head()
                && status == 401
                && ct_kind <= 2
                && (retry_after == RETRY_AFTER_ABSENT || retry_after <= MAX_RETRY_AFTER_SECS)
                && (!old(self).spec_retryable_401() || old(self).spec_is_retry())),
    {
        match self.phase {
            Phase::Done => empty_done_step(),
            Phase::AwaitRetryEnd | Phase::StreamingSse | Phase::BufferingJson => {
                self.fail_with_code(FwdErrCode::Internal)
            }
            Phase::AwaitHead => {
                if status < 100
                    || status > 599
                    || (status > 200 && status <= 299)
                    || ct_kind > 2
                    || (retry_after != RETRY_AFTER_ABSENT && retry_after > MAX_RETRY_AFTER_SECS)
                {
                    return self.fail_with_code(FwdErrCode::Internal);
                }
                if status == 401 {
                    if self.retryable_401 && !self.is_retry {
                        self.phase = Phase::AwaitRetryEnd;
                        self.http_status = 401;
                        self.pre_stream_zero = true;
                        return SanitizerStep {
                            emit: Vec::new(),
                            action: SanitizerAction::Retry401,
                            latch_auth_fail: false,
                        };
                    }
                    self.phase = Phase::Done;
                    self.headers_committed = true;
                    self.http_status = 502;
                    self.pre_stream_zero = true;
                    return SanitizerStep {
                        emit: copy_array(&RESP_AUTH_FAIL_502),
                        action: SanitizerAction::Done,
                        latch_auth_fail: true,
                    };
                }
                if status == 200 {
                    if ct_kind == self.op.expected_ct_kind() {
                        self.phase = match self.op {
                            RouteOp::StreamGenerateContent => Phase::StreamingSse,
                            RouteOp::GenerateContent => Phase::BufferingJson,
                        };
                        proof { assert(self.buf@ =~= Seq::<u8>::empty()); }
                        return SanitizerStep {
                            emit: Vec::new(),
                            action: SanitizerAction::Continue,
                            latch_auth_fail: false,
                        };
                    }
                    // 200 with wrong ct_kind -> static 502, Incomplete.
                    return self.fail_with_code(FwdErrCode::Internal);
                }
                let (mapped, emit) = format_upstream_error(status, retry_after);
                self.phase = Phase::Done;
                self.headers_committed = true;
                self.http_status = mapped;
                self.pre_stream_zero = true;
                SanitizerStep { emit, action: SanitizerAction::Done, latch_auth_fail: false }
            }
        }
    }

    pub fn on_chunk(&mut self, chunk: &[u8]) -> (step: SanitizerStep)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).spec_headers_committed() ==> final(self).spec_headers_committed()
                && spec_is_sse_stream_bytes(step.emit@)
                && !spec_starts_with_http(step.emit@),
            spec_hwm_tuple_ge(final(self).spec_hwm(), old(self).spec_hwm()),
            final(self).spec_observed_total() >= old(self).spec_observed_total(),
            old(self).spec_refusal() ==> final(self).spec_refusal(),
            final(self).spec_tool_calls() >= old(self).spec_tool_calls(),
            final(self).spec_free() == (if old(self).spec_pre_200() {
                false
            } else {
                old(self).spec_free()
            }),
            !final(self).spec_is_await_head(),
            !final(self).spec_pre_200(),
            old(self).spec_pre_200() ==> final(self).spec_saw_error()
                && final(self).spec_is_done()
                && step.emit@ == RESP_INTERNAL_502@,
            old(self).spec_saw_error() ==> final(self).spec_saw_error(),
            final(self).spec_saw_error() ==> final(self).spec_is_done(),
            step.action == if final(self).spec_is_done() {
                SanitizerAction::Done
            } else {
                SanitizerAction::Continue
            },
            !step.latch_auth_fail,
            final(self).spec_clean_end() == old(self).spec_clean_end(),
            spec_chunk_emit_ok(
                old(self).spec_headers_committed(),
                final(self).spec_headers_committed(),
                final(self).spec_saw_error(),
                step.emit@,
            ),
            old(self).spec_is_streaming_sse()
                ==> spec_sse_chunk_ok(*old(self), *final(self), chunk@, step.emit@),
            !old(self).spec_is_streaming_sse() ==> final(self).spec_hwm() == old(self).spec_hwm()
                && final(self).spec_saw_usage() == old(self).spec_saw_usage()
                && final(self).spec_saw_terminal_usage() == old(self).spec_saw_terminal_usage()
                && final(self).spec_saw_terminal() == old(self).spec_saw_terminal()
                && final(self).spec_refusal() == old(self).spec_refusal(),
            old(self).spec_is_buffering_json() ==> (
                if old(self).spec_buf().len() + chunk@.len() > MAX_NONSTREAM_RESP_BYTES {
                    final(self).spec_saw_error() && step.emit@ == RESP_INTERNAL_502@
                } else {
                    !final(self).spec_saw_error()
                        && final(self).spec_is_buffering_json()
                        && final(self).spec_buf() == old(self).spec_buf() + chunk@
                        && step.emit@.len() == 0
                }
            ),
    {
        match self.phase {
            Phase::Done => empty_done_step(),
            Phase::AwaitHead | Phase::AwaitRetryEnd => self.fail_with_code(FwdErrCode::Internal),
            Phase::StreamingSse => self.on_sse_chunk(chunk),
            Phase::BufferingJson => {
                if chunk.len() > MAX_NONSTREAM_RESP_BYTES - self.buf.len() {
                    return self.fail_with_code(FwdErrCode::Internal);
                }
                push_slice(&mut self.buf, chunk);
                SanitizerStep {
                    emit: Vec::new(),
                    action: SanitizerAction::Continue,
                    latch_auth_fail: false,
                }
            }
        }
    }

    pub fn on_end(&mut self) -> (step: SanitizerStep)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            old(self).spec_headers_committed() ==> final(self).spec_headers_committed()
                && spec_is_sse_stream_bytes(step.emit@)
                && !spec_starts_with_http(step.emit@),
            spec_hwm_tuple_ge(final(self).spec_hwm(), old(self).spec_hwm()),
            final(self).spec_observed_total() >= old(self).spec_observed_total(),
            old(self).spec_refusal() ==> final(self).spec_refusal(),
            final(self).spec_tool_calls() >= old(self).spec_tool_calls(),
            final(self).spec_free() == old(self).spec_free(),
            !final(self).spec_pre_200(),
            !final(self).spec_is_await_head(),
            final(self).spec_is_done(),
            old(self).spec_saw_error() ==> final(self).spec_saw_error(),
            step.action == SanitizerAction::Done,
            !step.latch_auth_fail,
            final(self).spec_saw_error() ==> spec_is_static_error_emit(step.emit@)
                && !final(self).spec_clean_end(),
            final(self).spec_clean_end() ==> old(self).spec_clean_end()
                || old(self).spec_is_streaming_sse()
                || old(self).spec_is_buffering_json(),
            !old(self).spec_is_buffering_json() ==> spec_is_static_error_emit(step.emit@)
                && final(self).spec_hwm() == old(self).spec_hwm()
                && final(self).spec_saw_usage() == old(self).spec_saw_usage()
                && final(self).spec_saw_terminal_usage() == old(self).spec_saw_terminal_usage()
                && final(self).spec_saw_terminal() == old(self).spec_saw_terminal()
                && final(self).spec_refusal() == old(self).spec_refusal(),
            old(self).spec_is_streaming_sse() ==> (
                if old(self).spec_buf().len() == 0 && old(self).spec_headers_committed() {
                    !final(self).spec_saw_error() && final(self).spec_clean_end() && step.emit@.len() == 0
                } else {
                    final(self).spec_saw_error()
                        && !final(self).spec_clean_end()
                        && spec_is_static_error_emit(step.emit@)
                }
            ),
            old(self).spec_is_buffering_json() ==> (
                if final(self).spec_saw_error() {
                    !final(self).spec_clean_end() && step.emit@ == RESP_INTERNAL_502@
                } else {
                    final(self).spec_clean_end() && match spec_parse(old(self).spec_buf()) {
                        Some(v) => spec_is_valid_json_200(step.emit@, v)
                            && final(self).spec_saw_terminal()
                                == (old(self).spec_saw_terminal() || spec_resp_is_terminal(v))
                            && final(self).spec_refusal()
                                == (old(self).spec_refusal() || spec_resp_is_refusal(v))
                            && match spec_resp_usage(v) {
                                Some((obs, metered)) =>
                                    final(self).spec_hwm() == spec_hwm_merge(old(self).spec_hwm(), obs)
                                        && final(self).spec_saw_usage()
                                            == (old(self).spec_saw_usage() || metered)
                                        && final(self).spec_saw_terminal_usage()
                                            == (old(self).spec_saw_terminal_usage()
                                                || (final(self).spec_saw_terminal() && metered)),
                                None => false,
                            },
                        None => false,
                    }
                }
            ),
    {
        match self.phase {
            Phase::Done => empty_done_step(),
            Phase::AwaitRetryEnd => {
                self.phase = Phase::Done;
                empty_done_step()
            }
            Phase::AwaitHead => self.fail_with_code(FwdErrCode::Internal),
            Phase::StreamingSse => {
                let bl = self.buf.len();
                if bl > 0 || !self.headers_committed {
                    return self.fail_with_code(FwdErrCode::Internal);
                }
                self.clear_buf();
                self.phase = Phase::Done;
                self.clean_end = true;
                empty_done_step()
            }
            Phase::BufferingJson => {
                let parsed = parse_json(self.buf.as_slice());
                self.clear_buf();
                match parsed {
                    Err(_) => self.fail_with_code(FwdErrCode::Internal),
                    Ok(val) => match self
                        .inspect_and_emit_value(&val, MAX_NONSTREAM_RESP_BYTES)
                    {
                        None => self.fail_with_code(FwdErrCode::Internal),
                        Some(compact) => {
                            let mut out = copy_array(&HTTP_200_JSON_HEAD_PREFIX);
                            push_u64_digits(&mut out, compact.len() as u64);
                            push_array(&mut out, &HTTP_CONN_CLOSE_END);
                            push_slice(&mut out, compact.as_slice());
                            self.phase = Phase::Done;
                            self.headers_committed = true;
                            self.http_status = 200;
                            self.clean_end = true;
                            SanitizerStep {
                                emit: out,
                                action: SanitizerAction::Done,
                                latch_auth_fail: false,
                            }
                        }
                    },
                }
            }
        }
    }

    pub fn on_err(&mut self, code: FwdErrCode) -> (step: SanitizerStep)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            final(self).spec_free() == (if old(self).spec_pre_200() {
                code == FwdErrCode::PreSendAuthFail
            } else {
                old(self).spec_free()
            }),
            !final(self).spec_pre_200(),
            !final(self).spec_is_await_head(),
            final(self).spec_is_done(),
            old(self).spec_saw_error() ==> final(self).spec_saw_error(),
            !old(self).spec_is_done() ==> final(self).spec_saw_error(),
            old(self).spec_headers_committed() ==> final(self).spec_headers_committed()
                && spec_is_sse_stream_bytes(step.emit@)
                && !spec_starts_with_http(step.emit@),
            final(self).spec_hwm() == old(self).spec_hwm(),
            final(self).spec_saw_usage() == old(self).spec_saw_usage(),
            final(self).spec_saw_terminal_usage() == old(self).spec_saw_terminal_usage(),
            final(self).spec_saw_terminal() == old(self).spec_saw_terminal(),
            final(self).spec_clean_end() == old(self).spec_clean_end(),
            final(self).spec_refusal() == old(self).spec_refusal(),
            spec_hwm_tuple_ge(final(self).spec_hwm(), old(self).spec_hwm()),
            final(self).spec_observed_total() >= old(self).spec_observed_total(),
            old(self).spec_refusal() ==> final(self).spec_refusal(),
            final(self).spec_tool_calls() >= old(self).spec_tool_calls(),
            step.action == SanitizerAction::Done,
            step.latch_auth_fail == (!old(self).spec_is_done() && code == FwdErrCode::PreSendAuthFail),
            spec_is_static_error_emit(step.emit@),
    {
        match self.phase {
            Phase::Done => empty_done_step(),
            _ => self.fail_with_code(code),
        }
    }

    pub fn http_status(&self) -> (res: u16)
        ensures
            res == self.spec_http_status(),
    {
        self.http_status
    }

    pub fn headers_committed(&self) -> (res: bool)
        ensures
            res == self.spec_headers_committed(),
    {
        self.headers_committed
    }

    pub fn outcome(&self) -> (res: SettleOutcome)
        requires
            self.wf(),
        ensures
            res == self.spec_outcome(),
            (res == SettleOutcome::PreStreamZero) == self.spec_free(),
            match res {
                SettleOutcome::Complete { usage, .. } => !self.spec_free()
                    && self.spec_clean_end()
                    && self.spec_saw_terminal()
                    && self.spec_saw_usage()
                    && self.spec_saw_terminal_usage()
                    && !self.spec_saw_error()
                    && usage == spec_usage_from_hwm(self.spec_hwm())
                    && spec_usage_in_bounds(
                        usage.prompt_tokens,
                        usage.output_tokens,
                        usage.reasoning_tokens,
                        usage.cached_tokens,
                        usage.total_tokens,
                    ),
                SettleOutcome::Incomplete { observed_total, .. } => !self.spec_free()
                    && observed_total == self.spec_observed_total()
                    && observed_total <= 4 * MAX_USAGE_FIELD_TOKENS,
                SettleOutcome::PreStreamZero => self.spec_free(),
            },
    {
        let h = self.hwm;
        let prompt = h.prompt + h.tool_use_prompt;
        let output = h.candidates + h.thoughts;
        let reasoning = h.thoughts;
        let count = max_u64(h.total, prompt + output);
        let cached = min_u64(h.cached, min_u64(prompt, count));
        let usage = ObservedUsage {
            prompt_tokens: prompt,
            output_tokens: output,
            reasoning_tokens: reasoning,
            cached_tokens: cached,
            total_tokens: count,
        };
        proof { lemma_usage_from_hwm_bounds(spec_hwm_of(h)); }
        if self.pre_stream_zero {
            SettleOutcome::PreStreamZero
        } else if self.clean_end && self.saw_terminal && self.saw_terminal_usage && !self.saw_error {
            SettleOutcome::Complete {
                usage,
                tool_calls: self.tool_calls,
                refusal: self.refusal,
            }
        } else {
            SettleOutcome::Incomplete {
                observed_total: usage.total_tokens,
                tool_calls: self.tool_calls,
                refusal: self.refusal,
            }
        }
    }
}

/// Connects an SSE `on_chunk` transition directly to the completed
/// `\n`-normalized events framed from `prev.spec_sse_state()` and `chunk`.
/// On success, every completed event is valid and non-error, `emit` is their
/// exact canonical SSE serialization, and HWM/usage/terminal/refusal match the
/// exact fold. On error, this states prefix safety (not maximal progress):
/// `emit` contains only the canonical frames of some valid strict prefix
/// `chunk[0..k]` (`k < chunk.len()`, without requiring byte `k` itself to
/// fail), followed by `SSE_ERR_EVENT` (or static `RESP_INTERNAL_502` if
/// nothing was committed yet), and `next.spec_hwm()` is bounded below by that
/// prefix's fold (unlike the exact fold on success; a parsed failing event's
/// valid `usageMetadata`, or valid/clamped non-cached integer fields when
/// malformed, is additionally merged in `inspect_and_emit_value`).
pub open spec fn spec_sse_chunk_ok(
    prev: ResponseSanitizer,
    next: ResponseSanitizer,
    chunk: Seq<u8>,
    emit: Seq<u8>,
) -> bool {
    let s0 = prev.spec_sse_state();
    if !next.spec_saw_error() {
        next.spec_is_streaming_sse()
            && match spec_sse_feed_bytes(s0.0, s0.1, s0.2, chunk) {
                Some((nb, nll, ncr, evs)) => (nb, nll, ncr) == next.spec_sse_state()
                    && match spec_sse_events_values(evs) {
                        Some(vals) => spec_all_valid_sse_vals(vals)
                            && spec_sse_emit_for_vals(
                                prev.spec_headers_committed(),
                                next.spec_headers_committed(),
                                false,
                                emit,
                                vals,
                            )
                            && next.spec_hwm() == spec_fold_resp_hwm(prev.spec_hwm(), vals)
                            && next.spec_saw_usage()
                                == (prev.spec_saw_usage() || spec_any_resp_metered(vals))
                            && next.spec_saw_terminal_usage() == spec_fold_terminal_usage(
                                prev.spec_saw_terminal(),
                                prev.spec_saw_terminal_usage(),
                                vals,
                            )
                            && next.spec_saw_terminal()
                                == (prev.spec_saw_terminal() || spec_any_resp_terminal(vals))
                            && next.spec_refusal()
                                == (prev.spec_refusal() || spec_any_resp_refusal(vals)),
                        None => false,
                    },
                None => false,
            }
    } else {
        next.spec_is_done()
            && exists|k: int| 0 <= k < chunk.len()
                && match spec_sse_feed_bytes(s0.0, s0.1, s0.2, #[trigger] chunk.subrange(0, k)) {
                    Some((_, _, _, evs)) => match spec_sse_events_values(evs) {
                        Some(vals) => spec_all_valid_sse_vals(vals)
                            && spec_sse_emit_for_vals(
                                prev.spec_headers_committed(),
                                next.spec_headers_committed(),
                                true,
                                emit,
                                vals,
                            )
                            && spec_hwm_tuple_ge(
                                next.spec_hwm(),
                                spec_fold_resp_hwm(prev.spec_hwm(), vals),
                            ),
                        None => false,
                    },
                    None => false,
                }
    }
}

proof fn lemma_sse_chunk_fail_ok(
    prev: ResponseSanitizer,
    next: ResponseSanitizer,
    chunk: Seq<u8>,
    k: int,
    buf: Seq<u8>,
    ll: nat,
    cr: bool,
    evs: Seq<Seq<u8>>,
    vals: Seq<SpecJson>,
    pre_committed: bool,
    pre_emit: Seq<u8>,
    emit: Seq<u8>,
)
    requires
        0 <= k < chunk.len(),
        next.spec_saw_error(),
        next.spec_is_done(),
        next.spec_headers_committed(),
        spec_sse_feed_bytes(
            prev.spec_sse_state().0,
            prev.spec_sse_state().1,
            prev.spec_sse_state().2,
            chunk.subrange(0, k),
        ) == Some((buf, ll, cr, evs)),
        spec_sse_events_values(evs) == Some(vals),
        spec_all_valid_sse_vals(vals),
        spec_sse_emit_for_vals(prev.spec_headers_committed(), pre_committed, false, pre_emit, vals),
        pre_committed ==> emit == pre_emit + SSE_ERR_EVENT@,
        !pre_committed ==> emit == RESP_INTERNAL_502@,
        spec_hwm_tuple_ge(next.spec_hwm(), spec_fold_resp_hwm(prev.spec_hwm(), vals)),
    ensures
        spec_sse_chunk_ok(prev, next, chunk, emit),
{
    hide(spec_sse_feed_bytes);
    hide(spec_sse_events_values);
    hide(spec_sse_frames_of);
    hide(spec_all_valid_sse_vals);
    hide(spec_fold_resp_hwm);
    hide(spec_hwm_tuple_ge);
    assert(spec_sse_emit_for_vals(
        prev.spec_headers_committed(),
        next.spec_headers_committed(),
        true,
        emit,
        vals,
    ));
}

proof fn lemma_sse_chunk_clean_ok(
    prev: ResponseSanitizer,
    next: ResponseSanitizer,
    chunk: Seq<u8>,
    evs: Seq<Seq<u8>>,
    vals: Seq<SpecJson>,
    emit: Seq<u8>,
)
    requires
        !next.spec_saw_error(),
        next.spec_is_streaming_sse(),
        spec_sse_feed_bytes(
            prev.spec_sse_state().0,
            prev.spec_sse_state().1,
            prev.spec_sse_state().2,
            chunk.subrange(0, chunk.len() as int),
        ) == Some((next.spec_sse_state().0, next.spec_sse_state().1, next.spec_sse_state().2, evs)),
        spec_sse_events_values(evs) == Some(vals),
        spec_all_valid_sse_vals(vals),
        spec_sse_emit_for_vals(
            prev.spec_headers_committed(),
            next.spec_headers_committed(),
            false,
            emit,
            vals,
        ),
        prev.spec_headers_committed() ==> next.spec_headers_committed()
            && spec_is_sse_stream_bytes(emit)
            && spec_is_valid_sse_frames(emit),
        !prev.spec_headers_committed() && !next.spec_headers_committed() ==> emit.len() == 0,
        !prev.spec_headers_committed() && next.spec_headers_committed()
            ==> spec_is_sse_head_plus_stream(emit)
                && emit.len() > SSE_200_HEAD@.len()
                && spec_is_valid_sse_frames(
                    emit.subrange(SSE_200_HEAD@.len() as int, emit.len() as int),
                ),
        next.spec_hwm() == spec_fold_resp_hwm(prev.spec_hwm(), vals),
        next.spec_saw_usage() == (prev.spec_saw_usage() || spec_any_resp_metered(vals)),
        next.spec_saw_terminal_usage() == spec_fold_terminal_usage(
            prev.spec_saw_terminal(),
            prev.spec_saw_terminal_usage(),
            vals,
        ),
        next.spec_saw_terminal() == (prev.spec_saw_terminal() || spec_any_resp_terminal(vals)),
        next.spec_refusal() == (prev.spec_refusal() || spec_any_resp_refusal(vals)),
    ensures
        spec_chunk_emit_ok(
            prev.spec_headers_committed(),
            next.spec_headers_committed(),
            false,
            emit,
        ),
        spec_sse_chunk_ok(prev, next, chunk, emit),
{
    hide(spec_sse_feed_bytes);
    hide(spec_sse_events_values);
    hide(spec_sse_frames_of);
    hide(spec_sse_emit_for_vals);
    hide(spec_all_valid_sse_vals);
    hide(spec_fold_resp_hwm);
    hide(spec_any_resp_metered);
    hide(spec_fold_terminal_usage);
    hide(spec_any_resp_terminal);
    hide(spec_any_resp_refusal);
    hide(spec_is_valid_sse_frames);
    hide(spec_is_valid_sse_frames_plus_err);
    hide(spec_is_sse_head_plus_stream);
    assert(chunk.subrange(0, chunk.len() as int) =~= chunk);
    if prev.spec_headers_committed() {
        lemma_sse_stream_no_http(emit);
    }
}

#[verifier::opaque]
spec fn spec_sse_loop_inv(
    prev: ResponseSanitizer,
    cur: ResponseSanitizer,
    chunk: Seq<u8>,
    i: int,
    emit: Seq<u8>,
    evs: Seq<Seq<u8>>,
    vals: Seq<SpecJson>,
) -> bool {
    let was_committed = prev.headers_committed;
    let s0 = prev.spec_sse_state();
    let hwm0 = spec_hwm_of(prev.hwm);
    spec_sse_feed_bytes(s0.0, s0.1, s0.2, chunk.subrange(0, i))
        == Some((cur.buf@, cur.line_len as nat, cur.pending_cr, evs))
        && spec_sse_events_values(evs) == Some(vals)
        && spec_all_valid_sse_vals(vals)
        && cur.headers_committed == (was_committed || vals.len() > 0)
        && spec_sse_emit_for_vals(was_committed, cur.headers_committed, false, emit, vals)
        && (was_committed ==> cur.headers_committed
            && spec_is_sse_stream_bytes(emit)
            && spec_is_valid_sse_frames(emit))
        && (!was_committed && !cur.headers_committed ==> emit.len() == 0)
        && (!was_committed && cur.headers_committed ==> spec_is_sse_head_plus_stream(emit)
            && emit.len() > SSE_200_HEAD@.len()
            && spec_is_valid_sse_frames(
                emit.subrange(SSE_200_HEAD@.len() as int, emit.len() as int),
            ))
        && spec_hwm_of(cur.hwm) == spec_fold_resp_hwm(hwm0, vals)
        && cur.saw_usage == (prev.saw_usage || spec_any_resp_metered(vals))
        && cur.saw_terminal_usage
            == spec_fold_terminal_usage(prev.saw_terminal, prev.saw_terminal_usage, vals)
        && cur.saw_terminal == (prev.saw_terminal || spec_any_resp_terminal(vals))
        && cur.refusal == (prev.refusal || spec_any_resp_refusal(vals))
        && spec_hwm_tuple_ge(spec_hwm_of(cur.hwm), hwm0)
        && (prev.refusal ==> cur.refusal)
        && cur.tool_calls >= prev.tool_calls
}

proof fn lemma_sse_loop_init(prev: ResponseSanitizer, chunk: Seq<u8>, emit: Seq<u8>)
    requires
        emit.len() == 0,
    ensures
        spec_sse_loop_inv(
            prev,
            prev,
            chunk,
            0,
            emit,
            Seq::<Seq<u8>>::empty(),
            Seq::<SpecJson>::empty(),
        ),
{
    reveal(spec_sse_loop_inv);
    assert(emit =~= Seq::<u8>::empty());
    lemma_sse_stream_empty();
    lemma_sse_empty_state(spec_hwm_of(prev.hwm));
    lemma_sse_feed_bytes_empty(prev.spec_sse_state(), chunk);
}

proof fn lemma_sse_loop_emit_pre(
    prev: ResponseSanitizer,
    cur: ResponseSanitizer,
    chunk: Seq<u8>,
    i: int,
    emit: Seq<u8>,
    evs: Seq<Seq<u8>>,
    vals: Seq<SpecJson>,
)
    requires
        spec_sse_loop_inv(prev, cur, chunk, i, emit, evs, vals),
    ensures
        prev.headers_committed ==> cur.headers_committed
            && spec_is_sse_stream_bytes(emit)
            && spec_is_valid_sse_frames(emit),
        !prev.headers_committed && !cur.headers_committed ==> emit.len() == 0,
        !prev.headers_committed && cur.headers_committed ==> spec_is_sse_head_plus_stream(emit)
            && spec_is_valid_sse_frames(
                emit.subrange(SSE_200_HEAD@.len() as int, emit.len() as int),
            ),
{
    reveal(spec_sse_loop_inv);
}

proof fn lemma_sse_loop_step_none(
    prev: ResponseSanitizer,
    pre: ResponseSanitizer,
    post: ResponseSanitizer,
    chunk: Seq<u8>,
    k: int,
    emit: Seq<u8>,
    evs: Seq<Seq<u8>>,
    vals: Seq<SpecJson>,
)
    requires
        0 <= k < chunk.len(),
        spec_sse_loop_inv(prev, pre, chunk, k, emit, evs, vals),
        post.headers_committed == pre.headers_committed,
        post.hwm == pre.hwm,
        post.saw_usage == pre.saw_usage,
        post.saw_terminal_usage == pre.saw_terminal_usage,
        post.saw_terminal == pre.saw_terminal,
        post.refusal == pre.refusal,
        post.tool_calls == pre.tool_calls,
        spec_sse_feed_byte(pre.buf@, pre.line_len as nat, pre.pending_cr, chunk[k])
            == Some((post.buf@, post.line_len as nat, post.pending_cr, None)),
    ensures
        spec_sse_loop_inv(prev, post, chunk, k + 1, emit, evs, vals),
{
    reveal(spec_sse_loop_inv);
    lemma_sse_feed_bytes_step_none(
        prev.spec_sse_state(),
        chunk,
        k,
        pre.buf@,
        pre.line_len as nat,
        pre.pending_cr,
        evs,
        post.buf@,
        post.line_len as nat,
        post.pending_cr,
    );
}

proof fn lemma_sse_loop_step_some(
    prev: ResponseSanitizer,
    pre: ResponseSanitizer,
    mid: ResponseSanitizer,
    post: ResponseSanitizer,
    chunk: Seq<u8>,
    k: int,
    pre_emit: Seq<u8>,
    post_emit: Seq<u8>,
    evs: Seq<Seq<u8>>,
    vals: Seq<SpecJson>,
) -> (next_vals: Seq<SpecJson>)
    requires
        0 <= k < chunk.len(),
        spec_sse_loop_inv(prev, pre, chunk, k, pre_emit, evs, vals),
        mid.buf@ == pre.buf@,
        mid.headers_committed == pre.headers_committed,
        mid.hwm == pre.hwm,
        mid.saw_usage == pre.saw_usage,
        mid.saw_terminal_usage == pre.saw_terminal_usage,
        mid.saw_terminal == pre.saw_terminal,
        mid.refusal == pre.refusal,
        mid.tool_calls == pre.tool_calls,
        spec_sse_feed_byte(pre.buf@, pre.line_len as nat, pre.pending_cr, chunk[k])
            == Some((Seq::<u8>::empty(), 0nat, mid.pending_cr, Some(pre.buf@))),
        post.buf@ == Seq::<u8>::empty(),
        post.line_len == 0,
        post.pending_cr == mid.pending_cr,
        spec_hwm_tuple_ge(spec_hwm_of(post.hwm), spec_hwm_of(mid.hwm)),
        mid.refusal ==> post.refusal,
        post.tool_calls >= mid.tool_calls,
        match spec_sse_event_value(mid.buf@) {
            Some(None) => spec_extract_sse_data(mid.buf@) == SpecSseEvent::NoData
                && post.headers_committed == mid.headers_committed
                && post_emit == pre_emit
                && post.hwm == mid.hwm
                && post.saw_usage == mid.saw_usage
                && post.saw_terminal_usage == mid.saw_terminal_usage
                && post.saw_terminal == mid.saw_terminal
                && post.refusal == mid.refusal,
            Some(Some(sv)) => spec_valid_sse_val(sv)
                && post.headers_committed
                && (prev.headers_committed ==> spec_is_sse_stream_bytes(post_emit)
                    && post_emit == pre_emit + spec_sse_frame_of(sv))
                && (!prev.headers_committed ==> spec_is_sse_head_plus_stream(post_emit)
                    && if mid.headers_committed {
                        post_emit == pre_emit + spec_sse_frame_of(sv)
                    } else {
                        post_emit == SSE_200_HEAD@ + spec_sse_frame_of(sv)
                    })
                && (match spec_resp_usage(sv) {
                    Some((obs, metered)) => spec_hwm_of(post.hwm)
                        == spec_hwm_merge(spec_hwm_of(mid.hwm), obs)
                        && post.saw_usage == (mid.saw_usage || metered)
                        && post.saw_terminal_usage
                            == (mid.saw_terminal_usage || (post.saw_terminal && metered)),
                    None => false,
                })
                && post.saw_terminal == (mid.saw_terminal || spec_resp_is_terminal(sv))
                && post.refusal == (mid.refusal || spec_resp_is_refusal(sv)),
            None => false,
        },
    ensures
        spec_sse_loop_inv(prev, post, chunk, k + 1, post_emit, evs.push(pre.buf@), next_vals),
{
    reveal(spec_sse_loop_inv);
    let ev = pre.buf@;
    let nv = match spec_sse_event_value(ev) {
        Some(None) => {
            lemma_sse_push_nodata(evs, ev, vals);
            vals
        }
        Some(Some(sv)) => {
            lemma_sse_push_val(spec_hwm_of(prev.hwm), evs, ev, vals, sv);
            lemma_sse_push_terminal_usage(prev.saw_terminal, prev.saw_terminal_usage, vals, sv);
            lemma_sse_emit_append(
                prev.headers_committed,
                pre.headers_committed,
                pre_emit,
                post_emit,
                vals,
                sv,
            );
            vals.push(sv)
        }
        None => vals,
    };
    lemma_sse_feed_bytes_step_some(
        prev.spec_sse_state(),
        chunk,
        k,
        pre.buf@,
        pre.line_len as nat,
        pre.pending_cr,
        evs,
        post.pending_cr,
        ev,
    );
    nv
}

proof fn lemma_sse_loop_fail(
    prev: ResponseSanitizer,
    pre: ResponseSanitizer,
    post: ResponseSanitizer,
    chunk: Seq<u8>,
    k: int,
    pre_emit: Seq<u8>,
    emit: Seq<u8>,
    evs: Seq<Seq<u8>>,
    vals: Seq<SpecJson>,
)
    requires
        0 <= k < chunk.len(),
        spec_sse_loop_inv(prev, pre, chunk, k, pre_emit, evs, vals),
        post.saw_error,
        post.phase == Phase::Done,
        post.headers_committed,
        pre.headers_committed ==> emit == pre_emit + SSE_ERR_EVENT@,
        !pre.headers_committed ==> emit == RESP_INTERNAL_502@,
        spec_hwm_tuple_ge(spec_hwm_of(post.hwm), spec_hwm_of(pre.hwm)),
        pre.refusal ==> post.refusal,
        post.tool_calls >= pre.tool_calls,
    ensures
        spec_hwm_tuple_ge(spec_hwm_of(post.hwm), spec_hwm_of(prev.hwm)),
        prev.refusal ==> post.refusal,
        post.tool_calls >= prev.tool_calls,
        spec_sse_chunk_ok(prev, post, chunk, emit),
{
    reveal(spec_sse_loop_inv);
    lemma_sse_chunk_fail_ok(
        prev,
        post,
        chunk,
        k,
        pre.buf@,
        pre.line_len as nat,
        pre.pending_cr,
        evs,
        vals,
        pre.headers_committed,
        pre_emit,
        emit,
    );
}

proof fn lemma_sse_loop_clean(
    prev: ResponseSanitizer,
    cur: ResponseSanitizer,
    chunk: Seq<u8>,
    emit: Seq<u8>,
    evs: Seq<Seq<u8>>,
    vals: Seq<SpecJson>,
)
    requires
        spec_sse_loop_inv(prev, cur, chunk, chunk.len() as int, emit, evs, vals),
        !cur.saw_error,
        cur.phase == Phase::StreamingSse,
    ensures
        prev.headers_committed ==> cur.headers_committed,
        spec_hwm_tuple_ge(spec_hwm_of(cur.hwm), spec_hwm_of(prev.hwm)),
        prev.refusal ==> cur.refusal,
        cur.tool_calls >= prev.tool_calls,
        spec_chunk_emit_ok(prev.headers_committed, cur.headers_committed, false, emit),
        spec_sse_chunk_ok(prev, cur, chunk, emit),
{
    reveal(spec_sse_loop_inv);
    lemma_sse_chunk_clean_ok(prev, cur, chunk, evs, vals, emit);
}

} // verus!
