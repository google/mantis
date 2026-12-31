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

#![no_main]

use gatekeeper_core::ledger::SettleOutcome;
use gatekeeper_core::response_sanitizer::{
    FwdErrCode, ResponseSanitizer, SanitizerAction, RETRY_AFTER_ABSENT,
};
use gatekeeper_core::specs::{RouteOp, MAX_RETRY_AFTER_SECS, MAX_USAGE_FIELD_TOKENS};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let flags = data[0];
    let op = if flags & 1 == 0 {
        RouteOp::StreamGenerateContent
    } else {
        RouteOp::GenerateContent
    };
    let retryable = flags & 2 != 0;
    let is_retry = flags & 4 != 0;
    let mut san = ResponseSanitizer::new(op, retryable, is_retry);
    let mut pos = 1;
    let mut saw_committed = false;
    let mut first_allows_free: Option<bool> = None;

    while pos < data.len() {
        let tag = data[pos] % 4;
        pos += 1;
        let step = match tag {
            0 => {
                if data.len() - pos < 4 {
                    break;
                }
                let status = u16::from_be_bytes([data[pos], data[pos + 1]]);
                let ct_kind = data[pos + 2];
                let ra_byte = data[pos + 3];
                pos += 4;
                let ra = if ra_byte == 0xff {
                    RETRY_AFTER_ABSENT
                } else {
                    u32::from(ra_byte) * 2
                };
                let valid_head = (100..=599).contains(&status)
                    && ct_kind <= 2
                    && (ra == RETRY_AFTER_ABSENT || ra <= MAX_RETRY_AFTER_SECS);
                first_allows_free.get_or_insert(valid_head && !(200..=299).contains(&status));
                san.on_head(status, ct_kind, ra)
            }
            1 => {
                if pos >= data.len() {
                    break;
                }
                let take = usize::from(data[pos]).min(data.len() - pos - 1);
                pos += 1;
                let chunk = &data[pos..pos + take];
                pos += take;
                first_allows_free.get_or_insert(false);
                san.on_chunk(chunk)
            }
            2 => {
                first_allows_free.get_or_insert(false);
                san.on_end()
            }
            _ => {
                let code_byte = if pos < data.len() {
                    let b = data[pos];
                    pos += 1;
                    b
                } else {
                    5
                };
                let code = FwdErrCode::from_u8(code_byte).unwrap_or(FwdErrCode::Internal);
                first_allows_free.get_or_insert(code == FwdErrCode::PreSendAuthFail);
                san.on_err(code)
            }
        };
        if saw_committed {
            assert!(san.headers_committed());
            assert!(!step.emit.starts_with(b"HTTP/1.1"));
            assert!(!step.emit.contains(&b'\r'));
        }
        if step.action == SanitizerAction::Retry401 {
            assert!(retryable && !is_retry && step.emit.is_empty() && !step.latch_auth_fail);
        }
        saw_committed = san.headers_committed();
    }

    match san.outcome() {
        SettleOutcome::PreStreamZero => {
            assert_eq!(
                first_allows_free,
                Some(true),
                "PreStreamZero is only valid after a valid non-2xx HEAD or pre-send auth ERR"
            );
        }
        SettleOutcome::Complete { usage, .. } => {
            assert!(usage.prompt_tokens <= 2 * MAX_USAGE_FIELD_TOKENS);
            assert!(usage.output_tokens <= 2 * MAX_USAGE_FIELD_TOKENS);
            assert!(usage.reasoning_tokens <= MAX_USAGE_FIELD_TOKENS);
            assert!(usage.reasoning_tokens <= usage.output_tokens);
            assert!(usage.cached_tokens <= usage.prompt_tokens);
            assert!(usage.prompt_tokens <= usage.total_tokens);
            assert!(usage.total_tokens <= 4 * MAX_USAGE_FIELD_TOKENS);
        }
        SettleOutcome::Incomplete { observed_total, .. } => {
            assert!(observed_total <= 4 * MAX_USAGE_FIELD_TOKENS);
        }
    }
});
