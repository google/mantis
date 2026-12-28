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

//! Per-connection request lifecycle (`Connection: close`): slot acquisition,
//! bounded body reading, request validation, reservation and pre-connect ledger
//! flush, dispatch handoff, and post-dispatch settlement/audit.

use std::io::{self, Write};
use std::time::{Duration, Instant};

use gatekeeper_core::gate::{finalize_request, prepare_request, ApprovedRequest, PreparedRequest};
use gatekeeper_core::ledger::SettleOutcome;
use gatekeeper_core::response_sanitizer::format_internal_502;
use gatekeeper_core::specs::{
    RejectReason, HEADER_READ_TIMEOUT_MS, MAX_USAGE_FIELD_TOKENS, REQUEST_READ_TIMEOUT_MS,
};

use crate::fwd_proto::{encode_request_header, read_exact_deadline, DeadlineIo, IoOutcome};

use super::dispatch::{
    dispatch_with_retry, BodyGuard, CompletedDispatch, DispatchParams, DispatchResult, SlotGuard,
};
use super::http::{
    deny_response, parse_and_route_head, read_head_or_respond, respond_admit_deny, respond_reject,
    respond_reject_reason, ReqMeta, RoutedHead,
};
use super::persistence::AuditRecord;
use super::runtime::lock_unpoisoned;
use super::state::{elapsed_ms, write_guest_best_effort, GatekeeperShared};

const MAX_SETTLE_TOTAL_TOKENS: u64 = 4 * MAX_USAGE_FIELD_TOKENS;

#[derive(Copy, Clone)]
struct SettledAuditCtx<'a> {
    meta: ReqMeta<'a>,
    est_tokens: u64,
    stripped_session_id: bool,
    stripped_inline_data: u32,
    accept_at: Instant,
}

impl<'a> SettledAuditCtx<'a> {
    fn record<W: Write>(
        &self,
        shared: &GatekeeperShared<W>,
        http_status: u16,
        outcome: &'static str,
        strikes: u32,
        attempts: u8,
    ) -> AuditRecord<'a> {
        AuditRecord {
            ts_ms: shared.now_ms(),
            event: "request_settled",
            req_id: self.meta.req_id,
            route_id: self.meta.route_id,
            model: self.meta.model,
            op: self.meta.op,
            http_status: Some(http_status),
            outcome,
            strikes,
            attempts,
            est_tokens: self.est_tokens,
            stripped_session_id: self.stripped_session_id,
            stripped_inline_data: self.stripped_inline_data,
            duration_ms: elapsed_ms(self.accept_at),
            ..AuditRecord::default()
        }
    }
}

fn fill_settled_audit(rec: &mut AuditRecord<'_>, outcome: SettleOutcome) {
    match outcome {
        SettleOutcome::PreStreamZero => {
            rec.outcome = "pre_stream_zero";
        }
        SettleOutcome::Complete {
            usage,
            tool_calls,
            refusal,
        } => {
            rec.tool_calls = tool_calls;
            rec.refusal = refusal;
            let in_bounds = usage.prompt_tokens <= 2 * MAX_USAGE_FIELD_TOKENS
                && usage.output_tokens <= 2 * MAX_USAGE_FIELD_TOKENS
                && usage.reasoning_tokens <= MAX_USAGE_FIELD_TOKENS
                && usage.cached_tokens <= MAX_USAGE_FIELD_TOKENS
                && usage.total_tokens <= MAX_SETTLE_TOTAL_TOKENS;
            if in_bounds {
                let count = usage
                    .total_tokens
                    .max(usage.prompt_tokens + usage.output_tokens);
                let cached = usage.cached_tokens.min(usage.prompt_tokens.min(count));
                rec.outcome = "complete";
                rec.prompt_tokens = usage.prompt_tokens;
                rec.output_tokens = usage.output_tokens;
                rec.reasoning_tokens = usage.reasoning_tokens;
                rec.cached_tokens = cached;
                rec.total_tokens = count;
            } else {
                rec.outcome = "incomplete";
                rec.total_tokens = MAX_SETTLE_TOTAL_TOKENS;
            }
        }
        SettleOutcome::Incomplete {
            observed_total,
            tool_calls,
            refusal,
        } => {
            rec.outcome = "incomplete";
            rec.total_tokens = observed_total.min(MAX_SETTLE_TOTAL_TOKENS);
            rec.tool_calls = tool_calls;
            rec.refusal = refusal;
        }
    }
}

fn read_and_prepare_body<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    head: RoutedHead<'_>,
    request_deadline: Instant,
    accept_at: Instant,
    slot_guard: &mut SlotGuard<'_, W>,
    body_guard: &mut BodyGuard<'_, W>,
) -> Option<PreparedRequest> {
    // 4. Read exact content_length bytes (30s absolute total deadline).
    let leftover_len = head.head_buf.len() - head.head_end;
    let cl_usize = head.content_length as usize;
    let mut body = vec![0u8; cl_usize];
    body[..leftover_len].copy_from_slice(&head.head_buf[head.head_end..]);
    drop(head.head_buf);
    if leftover_len < cl_usize {
        match read_exact_deadline(guest, &mut body[leftover_len..], request_deadline, || {
            shared.is_stopping()
        }) {
            IoOutcome::Ok => {}
            IoOutcome::Stopped => {
                drop(body);
                body_guard.disarm();
                slot_guard.release_unreserved();
                return None;
            }
            IoOutcome::TimedOut | IoOutcome::Err(_) => {
                drop(body);
                body_guard.disarm();
                slot_guard.release_unreserved();
                if shared.is_stopping() {
                    return None;
                }
                if shared.deadline_expired() {
                    shared.handle_deadline(shared.now_ms());
                    return None;
                }
                respond_reject_reason(
                    guest,
                    shared,
                    RejectReason::MalformedHttp,
                    head.meta,
                    accept_at,
                );
                return None;
            }
        }
    }

    // 5. Parse/validate request AST and drop raw body immediately.
    let prep_res = prepare_request(&shared.gate_config, head.route_id, &body);
    drop(body);
    match prep_res {
        Ok(p) => Some(p),
        Err(r) => {
            body_guard.disarm();
            slot_guard.release_unreserved();
            respond_reject(guest, shared, &r, head.meta, accept_at);
            None
        }
    }
}

struct ReserveCtx<'a> {
    req_id: u64,
    retryable_401: bool,
    meta: ReqMeta<'a>,
    accept_at: Instant,
}

fn rollback_and_respond_502<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    audit_ctx: &SettledAuditCtx<'_>,
    slot_guard: &mut SlotGuard<'_, W>,
    body_guard: &mut BodyGuard<'_, W>,
    flush_log_ctx: Option<&str>,
    outcome: &'static str,
) {
    body_guard.disarm();
    let (rb_ev, rb_snap) = slot_guard.rollback();
    match flush_log_ctx {
        Some(context) => shared.flush_best_effort(&rb_snap, context),
        None => {
            let _ = shared.ledger_writer.flush(&rb_snap);
        }
    }
    shared.handle_control_event(rb_ev, None, rb_snap.strikes);
    let _ = write_guest_best_effort(
        guest,
        shared,
        format_internal_502(),
        shared.static_write_deadline(),
    );
    shared
        .audit
        .append(&audit_ctx.record(shared, 502, outcome, rb_snap.strikes, 0));
}

fn reserve_and_finalize<'a, S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    rctx: ReserveCtx<'a>,
    prepared: PreparedRequest,
    slot_guard: &mut SlotGuard<'_, W>,
    body_guard: &mut BodyGuard<'_, W>,
) -> Option<(ApprovedRequest, SettledAuditCtx<'a>)> {
    let est_input = prepared.est_input();
    let req_out = prepared.req_out();
    let stripped_session_id = prepared.stripped_session_id();
    let stripped_inline_data = prepared.stripped_inline_data();

    if shared.is_stopping() {
        drop(prepared);
        body_guard.disarm();
        slot_guard.release_unreserved();
        return None;
    }

    // 6. Upgrade unreserved slot into an OpenLease.
    let (res_out, reserve_snap) = {
        let mut l = lock_unpoisoned(&shared.ledger);
        let res = l.reserve_call(rctx.req_id, est_input, req_out, shared.now_ms());
        let snap = l.snapshot();
        (res, snap)
    };
    let reservation = match res_out {
        Ok(r) => r,
        Err(deny) => {
            drop(prepared);
            body_guard.disarm();
            slot_guard.release_unreserved();
            respond_admit_deny(
                guest,
                shared,
                deny,
                &reserve_snap,
                rctx.meta,
                rctx.accept_at,
            );
            return None;
        }
    };
    slot_guard.mark_reserved_pre_attempt();

    // 7. Finalize canonical ApprovedRequest clamped to eff_out.
    let approved_req = match finalize_request(&shared.gate_config, prepared, reservation.eff_out) {
        Ok(a) => a,
        Err(r) => {
            body_guard.disarm();
            let (rb_ev, rb_snap) = slot_guard.rollback();
            shared.flush_best_effort(&rb_snap, "finalize-rollback");
            shared.handle_control_event(rb_ev, None, rb_snap.strikes);
            respond_reject(guest, shared, &r, rctx.meta, rctx.accept_at);
            return None;
        }
    };
    let audit_ctx = SettledAuditCtx {
        meta: rctx.meta,
        est_tokens: reservation.est,
        stripped_session_id,
        stripped_inline_data,
        accept_at: rctx.accept_at,
    };
    if encode_request_header(
        approved_req.route_id(),
        false,
        rctx.retryable_401,
        reservation.est,
        approved_req.body().len(),
    )
    .is_err()
    {
        drop(approved_req);
        rollback_and_respond_502(
            guest,
            shared,
            &audit_ctx,
            slot_guard,
            body_guard,
            Some("header-rollback"),
            "pre_stream_zero",
        );
        return None;
    }

    // 8. Flush ledger.json (with open_leases containing req_id) BEFORE connect(fwd_uds).
    if let Err(err) = shared.ledger_writer.flush(&reserve_snap) {
        eprintln!("mantis-gatekeeper: pre-connect ledger flush failed: {err}");
        drop(approved_req);
        rollback_and_respond_502(
            guest,
            shared,
            &audit_ctx,
            slot_guard,
            body_guard,
            None,
            "flush_fail_rollback",
        );
        return None;
    }

    Some((approved_req, audit_ctx))
}

fn settle_and_respond<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    audit_ctx: &SettledAuditCtx<'_>,
    done: CompletedDispatch,
    slot_guard: &mut SlotGuard<'_, W>,
    body_guard: &mut BodyGuard<'_, W>,
) {
    // 12. Settle under mutex, flush, emit ControlEvents outside mutex, audit.
    body_guard.disarm();
    let (sr, auth_ev, snap) = slot_guard.settle_with_auth(done.outcome, done.latch_auth_fail);
    shared.flush_best_effort(&snap, "post-settle");
    shared.handle_control_event(sr.event, None, snap.strikes);
    shared.handle_control_event(auth_ev, None, snap.strikes);

    let mut rec = audit_ctx.record(shared, done.http_status, "", snap.strikes, done.attempts);
    rec.charged_tokens = sr.charged_tokens;
    fill_settled_audit(&mut rec, done.outcome);
    shared.audit.append(&rec);

    // Write any terminal response/error bytes after settling and latching so a
    // slow guest cannot stall ledger flush or AUTH_FAIL/PAUSED emission, and a
    // follow-up request after receiving the response observes the settled state.
    if !done.pending_emit.is_empty() {
        let dl = if done.full_deadline {
            shared.run_deadline
        } else {
            shared.static_write_deadline()
        };
        let _ = write_guest_best_effort(guest, shared, &done.pending_emit, dl);
    }

    if shared.deadline_expired() {
        shared.handle_deadline(shared.now_ms());
    }
}

fn finish_dispatch<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    audit_ctx: &SettledAuditCtx<'_>,
    result: DispatchResult,
    slot_guard: &mut SlotGuard<'_, W>,
    body_guard: &mut BodyGuard<'_, W>,
) {
    match result {
        DispatchResult::StoppedBeforeAttempt { strikes, attempts } => {
            shared.audit.append(&audit_ctx.record(
                shared,
                403,
                "pre_stream_zero",
                strikes,
                attempts,
            ));
        }
        DispatchResult::DeniedBeforeAttempt {
            deny,
            strikes,
            attempts,
        } => {
            let (status, _outcome, resp, _ns) = deny_response(deny);
            let _ = write_guest_best_effort(guest, shared, resp, shared.static_write_deadline());
            shared.audit.append(&audit_ctx.record(
                shared,
                status,
                "pre_stream_zero",
                strikes,
                attempts,
            ));
        }
        DispatchResult::Completed(done) => {
            settle_and_respond(guest, shared, audit_ctx, done, slot_guard, body_guard);
        }
    }
}

/// Handles a single guest connection (`Connection: close`), generic over any
/// `DeadlineIo` (`Read + Write` + socket timeouts) for both guest and forwarder
/// streams so a future TCP+token listener can reuse it unchanged.
pub fn handle_connection<S, F, C, W>(shared: &GatekeeperShared<W>, guest: S, connect_fwd: C)
where
    S: DeadlineIo,
    F: DeadlineIo,
    C: FnMut() -> io::Result<F>,
    W: Write,
{
    handle_connection_with_hook(shared, guest, connect_fwd, || {});
}

pub(super) fn handle_connection_with_hook<S, F, C, W, H>(
    shared: &GatekeeperShared<W>,
    mut guest: S,
    mut connect_fwd: C,
    after_reserve_flush: H,
) where
    S: DeadlineIo,
    F: DeadlineIo,
    C: FnMut() -> io::Result<F>,
    W: Write,
    H: FnOnce(),
{
    let accept_at = Instant::now();
    let header_deadline = accept_at
        .checked_add(Duration::from_millis(HEADER_READ_TIMEOUT_MS))
        .unwrap_or(shared.run_deadline)
        .min(shared.run_deadline);
    let request_deadline = accept_at
        .checked_add(Duration::from_millis(REQUEST_READ_TIMEOUT_MS))
        .unwrap_or(shared.run_deadline)
        .min(shared.run_deadline);

    // 1. Read HTTP/1.1 request head (<= MAX_HEADER_BYTES, 10s absolute deadline).
    let Some((head_buf, head_end)) =
        read_head_or_respond(&mut guest, shared, header_deadline, accept_at)
    else {
        return;
    };

    // 2. Parse and validate HTTP/1.1 head (zero guest headers forwarded).
    let Some(mut head) = parse_and_route_head(&mut guest, shared, head_buf, head_end, accept_at)
    else {
        return;
    };
    if shared.is_stopping() {
        return;
    }

    // 3. Reserve in_flight + active_body_bytes BEFORE reading the body.
    let (acq_res, acq_snap) = {
        let mut l = lock_unpoisoned(&shared.ledger);
        let res = l.acquire_slot(head.content_length, shared.now_ms());
        let snap = l.snapshot();
        (res, snap)
    };
    let req_id = match acq_res {
        Ok(id) => id,
        Err(deny) => {
            respond_admit_deny(&mut guest, shared, deny, &acq_snap, head.meta, accept_at);
            return;
        }
    };
    head.meta.req_id = Some(req_id);
    let (op, retryable_401, meta) = (head.op, head.retryable_401, head.meta);

    // Declare guards before body/approved/fwd so unwind drops buffers and
    // closes fwd_uds before releasing/settling in the ledger.
    let mut slot_guard = SlotGuard::new(shared, req_id);
    let mut body_guard = BodyGuard::new(shared, req_id);

    let Some(prepared) = read_and_prepare_body(
        &mut guest,
        shared,
        head,
        request_deadline,
        accept_at,
        &mut slot_guard,
        &mut body_guard,
    ) else {
        return;
    };

    let rctx = ReserveCtx {
        req_id,
        retryable_401,
        meta,
        accept_at,
    };
    let Some((approved_req, audit_ctx)) = reserve_and_finalize(
        &mut guest,
        shared,
        rctx,
        prepared,
        &mut slot_guard,
        &mut body_guard,
    ) else {
        return;
    };

    // No-op in production; allows unit tests to deterministically exercise
    // state transitions between `reserve_call`/flush and attempt-0 `begin_attempt`.
    after_reserve_flush();

    let params = DispatchParams {
        req_id,
        op,
        retryable_401,
        expected_ct_kind: op.expected_ct_kind(),
        est: audit_ctx.est_tokens,
    };
    let result = dispatch_with_retry(
        shared,
        &mut guest,
        &mut connect_fwd,
        params,
        approved_req,
        &mut slot_guard,
        &mut body_guard,
    );
    finish_dispatch(
        &mut guest,
        shared,
        &audit_ctx,
        result,
        &mut slot_guard,
        &mut body_guard,
    );
}
