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

//! Guest-side HTTP/1.1 request-head reading, routing, and static reject/deny
//! response emission for `mantis-gatekeeper`.

use std::io::{ErrorKind, Write};
use std::time::Instant;

use gatekeeper_core::framing::{parse_request_head, ParsedHead};
use gatekeeper_core::ledger::{AdmitDeny, ControlEvent, LedgerSnapshot, NonStrikeKind};
use gatekeeper_core::response_sanitizer::{
    format_auth_fail_502, format_busy_429, format_closed_403, format_count_tokens_501,
    format_internal_502, format_reject_400,
};
use gatekeeper_core::specs::{Reject, RejectReason, RouteOp, MAX_HEADER_BYTES};

use crate::fwd_proto::{next_io_slice, DeadlineIo};

use super::persistence::AuditRecord;
use super::state::{elapsed_ms, write_guest_best_effort, GatekeeperShared};

enum HeadRead {
    Ok { buf: Vec<u8>, head_end: usize },
    EmptyEof,
    TooLarge,
    Malformed,
    Stopped,
    RunDeadline,
}

fn find_crlf_crlf(buf: &[u8], from: usize) -> Option<usize> {
    if buf.len() < 4 || from > buf.len() - 4 {
        return None;
    }
    buf[from..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|off| from + off + 4)
}

fn read_request_head<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    header_deadline: Instant,
) -> HeadRead {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        if shared.is_stopping() {
            return HeadRead::Stopped;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return HeadRead::TooLarge;
        }
        let Some(slice) = next_io_slice(header_deadline) else {
            return if shared.deadline_expired() {
                HeadRead::RunDeadline
            } else {
                HeadRead::Malformed
            };
        };
        if guest.set_read_timeout(Some(slice)).is_err() {
            return HeadRead::Malformed;
        }
        let cap = chunk.len().min(MAX_HEADER_BYTES - buf.len());
        match guest.read(&mut chunk[..cap]) {
            Ok(0) => {
                if shared.is_stopping() {
                    return HeadRead::Stopped;
                }
                if shared.deadline_expired() {
                    return HeadRead::RunDeadline;
                }
                return if buf.is_empty() {
                    HeadRead::EmptyEof
                } else {
                    HeadRead::Malformed
                };
            }
            Ok(n) => {
                let prev_len = buf.len();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(head_end) = find_crlf_crlf(&buf, prev_len.saturating_sub(3)) {
                    return HeadRead::Ok { buf, head_end };
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if shared.is_stopping() {
                    return HeadRead::Stopped;
                }
                if Instant::now() >= header_deadline {
                    return if shared.deadline_expired() {
                        HeadRead::RunDeadline
                    } else {
                        HeadRead::Malformed
                    };
                }
            }
            Err(_) => {
                if shared.is_stopping() {
                    return HeadRead::Stopped;
                }
                if shared.deadline_expired() {
                    return HeadRead::RunDeadline;
                }
                return HeadRead::Malformed;
            }
        }
    }
}

#[derive(Copy, Clone, Default)]
pub(super) struct ReqMeta<'a> {
    pub(super) req_id: Option<u64>,
    pub(super) route_id: Option<u16>,
    pub(super) model: Option<&'a str>,
    pub(super) op: Option<&'static str>,
}

pub(super) fn respond_reject<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    reject: &Reject,
    meta: ReqMeta<'_>,
    accept_at: Instant,
) {
    let (was_strike, strikes) = shared.record_reject(reject.reason);
    let resp = format_reject_400(reject);
    let _ = write_guest_best_effort(guest, shared, &resp, shared.static_write_deadline());
    shared.audit.append(&AuditRecord {
        ts_ms: shared.now_ms(),
        event: "request_rejected",
        req_id: meta.req_id,
        route_id: meta.route_id,
        model: meta.model,
        op: meta.op,
        http_status: Some(400),
        outcome: "rejected",
        reject_reason: Some(reject.reason.as_str()),
        key_path: if reject.key_path.is_empty() {
            None
        } else {
            Some(reject.key_path.as_slice())
        },
        strike: was_strike,
        strikes,
        duration_ms: elapsed_ms(accept_at),
        ..AuditRecord::default()
    });
}

pub(super) fn respond_reject_reason<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    reason: RejectReason,
    meta: ReqMeta<'_>,
    accept_at: Instant,
) {
    let reject = Reject {
        reason,
        key_path: Vec::new(),
    };
    respond_reject(guest, shared, &reject, meta, accept_at);
}

pub(super) fn deny_response(
    deny: AdmitDeny,
) -> (u16, &'static str, &'static [u8], Option<NonStrikeKind>) {
    match deny {
        AdmitDeny::Busy => (429, "busy", format_busy_429(), Some(NonStrikeKind::Busy)),
        AdmitDeny::Disarmed => (
            403,
            "disarmed",
            format_closed_403(),
            Some(NonStrikeKind::Disarmed),
        ),
        AdmitDeny::Tripped | AdmitDeny::Paused { .. } => (
            403,
            "paused",
            format_closed_403(),
            Some(NonStrikeKind::BudgetPaused),
        ),
        AdmitDeny::AuthFailed => (502, "auth_failed", format_auth_fail_502(), None),
        AdmitDeny::InvalidSlot | AdmitDeny::RetryNotAllowed => {
            (502, "rejected", format_internal_502(), None)
        }
    }
}

pub(super) fn respond_admit_deny<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    deny: AdmitDeny,
    deny_snap: &LedgerSnapshot,
    meta: ReqMeta<'_>,
    accept_at: Instant,
) {
    if let AdmitDeny::Paused {
        trigger,
        newly_latched: true,
    } = deny
    {
        shared.handle_control_event(
            ControlEvent::Paused(trigger),
            Some(deny_snap),
            deny_snap.strikes,
        );
    }
    let (status, outcome, body, ns_kind) = deny_response(deny);
    // Skip recording a non-strike once shutdown has started (e.g. a newly
    // latched `PAUSED wall_clock` above) so it cannot emit a trailing
    // `ABORT non_strike_cap` after the terminal stop event.
    let strikes = match ns_kind {
        Some(kind) if !shared.is_stopping() => shared.record_non_strike(kind),
        _ => deny_snap.strikes,
    };
    let _ = write_guest_best_effort(guest, shared, body, shared.static_write_deadline());
    shared.audit.append(&AuditRecord {
        ts_ms: shared.now_ms(),
        event: "non_strike",
        req_id: meta.req_id,
        route_id: meta.route_id,
        model: meta.model,
        op: meta.op,
        http_status: Some(status),
        outcome,
        strikes,
        duration_ms: elapsed_ms(accept_at),
        ..AuditRecord::default()
    });
}

pub(super) struct RoutedHead<'a> {
    pub(super) head_buf: Vec<u8>,
    pub(super) head_end: usize,
    pub(super) route_id: u16,
    pub(super) op: RouteOp,
    pub(super) content_length: u64,
    pub(super) retryable_401: bool,
    pub(super) meta: ReqMeta<'a>,
}

pub(super) fn read_head_or_respond<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    header_deadline: Instant,
    accept_at: Instant,
) -> Option<(Vec<u8>, usize)> {
    match read_request_head(guest, shared, header_deadline) {
        HeadRead::Ok { buf, head_end } => Some((buf, head_end)),
        HeadRead::EmptyEof => {
            let strikes = shared.record_non_strike(NonStrikeKind::EmptyEof);
            shared.audit.append(&AuditRecord {
                ts_ms: shared.now_ms(),
                event: "non_strike",
                outcome: "empty_eof",
                strikes,
                duration_ms: elapsed_ms(accept_at),
                ..AuditRecord::default()
            });
            None
        }
        HeadRead::TooLarge => {
            respond_reject_reason(
                guest,
                shared,
                RejectReason::HeaderTooLarge,
                ReqMeta::default(),
                accept_at,
            );
            None
        }
        HeadRead::Malformed => {
            respond_reject_reason(
                guest,
                shared,
                RejectReason::MalformedHttp,
                ReqMeta::default(),
                accept_at,
            );
            None
        }
        HeadRead::Stopped => None,
        HeadRead::RunDeadline => {
            shared.handle_deadline(shared.now_ms());
            None
        }
    }
}

pub(super) fn parse_and_route_head<'a, S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &'a GatekeeperShared<W>,
    head_buf: Vec<u8>,
    head_end: usize,
    accept_at: Instant,
) -> Option<RoutedHead<'a>> {
    let leftover_len = head_buf.len() - head_end;
    let (route_id, op, content_length) =
        match parse_request_head(&shared.gate_config, &head_buf[..head_end]) {
            Ok(ParsedHead::CountTokens { content_length, .. }) => {
                if (leftover_len as u64) > content_length {
                    respond_reject_reason(
                        guest,
                        shared,
                        RejectReason::MalformedHttp,
                        ReqMeta::default(),
                        accept_at,
                    );
                    return None;
                }
                let strikes = shared.record_non_strike(NonStrikeKind::CountTokens);
                let _ = write_guest_best_effort(
                    guest,
                    shared,
                    format_count_tokens_501(),
                    shared.static_write_deadline(),
                );
                shared.audit.append(&AuditRecord {
                    ts_ms: shared.now_ms(),
                    event: "non_strike",
                    http_status: Some(501),
                    outcome: "count_tokens",
                    strikes,
                    duration_ms: elapsed_ms(accept_at),
                    ..AuditRecord::default()
                });
                return None;
            }
            Ok(ParsedHead::Forward {
                route_id,
                op,
                content_length,
                ..
            }) => (route_id, op, content_length),
            Err(r) => {
                respond_reject(guest, shared, &r, ReqMeta::default(), accept_at);
                return None;
            }
        };

    let Some(route) = shared.gate_config.find_route(route_id) else {
        let _ = write_guest_best_effort(
            guest,
            shared,
            format_internal_502(),
            shared.static_write_deadline(),
        );
        return None;
    };
    let model_str = std::str::from_utf8(&route.model).unwrap_or("");
    let meta = ReqMeta {
        req_id: None,
        route_id: Some(route_id),
        model: Some(model_str),
        op: Some(op.as_str()),
    };
    if (leftover_len as u64) > content_length {
        respond_reject_reason(guest, shared, RejectReason::MalformedHttp, meta, accept_at);
        return None;
    }
    Some(RoutedHead {
        head_buf,
        head_end,
        route_id,
        op,
        content_length,
        retryable_401: route.retryable_401,
        meta,
    })
}
