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

//! Ledger slot/body RAII guards and the `fwd_uds` dispatch/retry loop.
//!
//! Callers must declare [`SlotGuard`] and [`BodyGuard`] before passing request
//! buffers into [`dispatch_with_retry`] so unwind closes `fwd_uds` and drops
//! `ApprovedRequest` before releasing or settling in the ledger. `fwd_uds` is
//! always closed outside the `ledger` mutex, and this module never constructs
//! `SettleOutcome::PreStreamZero` (only `ResponseSanitizer::outcome` may).

use std::io::{self, Write};

use gatekeeper_core::gate::ApprovedRequest;
use gatekeeper_core::ledger::{
    AdmitDeny, ControlEvent, LedgerSnapshot, SettleOutcome, SettleResult,
};
use gatekeeper_core::response_sanitizer::{FwdErrCode, ResponseSanitizer, SanitizerAction};
use gatekeeper_core::specs::RouteOp;

use crate::fwd_proto::{
    encode_request_header, write_request, DeadlineIo, FwdFrame, FwdResponseReader,
};

use super::runtime::lock_unpoisoned;
use super::state::{write_guest_best_effort, GatekeeperShared};

fn empty_incomplete() -> SettleOutcome {
    SettleOutcome::Incomplete {
        observed_total: 0,
        tool_calls: 0,
        refusal: false,
    }
}

/// `Drop` guard releasing `active_body_bytes` independently of `in_flight`.
/// Declare before request body buffers so buffers drop before this guard runs.
pub(super) struct BodyGuard<'a, W: Write> {
    shared: &'a GatekeeperShared<W>,
    req_id: u64,
    released: bool,
}

impl<'a, W: Write> BodyGuard<'a, W> {
    pub(super) fn new(shared: &'a GatekeeperShared<W>, req_id: u64) -> Self {
        Self {
            shared,
            req_id,
            released: false,
        }
    }

    pub(super) fn release(&mut self) {
        if !self.released {
            self.released = true;
            lock_unpoisoned(&self.shared.ledger).release_body(self.req_id);
        }
    }

    pub(super) fn disarm(&mut self) {
        self.released = true;
    }
}

impl<W: Write> Drop for BodyGuard<'_, W> {
    fn drop(&mut self) {
        self.release();
    }
}

enum SlotState {
    Unreserved,
    ReservedPreAttempt,
    Dispatched {
        observed_total: u64,
        tool_calls: u32,
        refusal: bool,
    },
    Released,
}

/// `Drop` guard holding `in_flight` (and any `OpenLease`) until final release,
/// rollback, or settlement. Declare before `fwd_uds` so `fwd_uds` closes first.
pub(super) struct SlotGuard<'a, W: Write> {
    shared: &'a GatekeeperShared<W>,
    req_id: u64,
    state: SlotState,
}

impl<'a, W: Write> SlotGuard<'a, W> {
    pub(super) fn new(shared: &'a GatekeeperShared<W>, req_id: u64) -> Self {
        Self {
            shared,
            req_id,
            state: SlotState::Unreserved,
        }
    }

    pub(super) fn mark_reserved_pre_attempt(&mut self) {
        self.state = SlotState::ReservedPreAttempt;
    }

    fn mark_dispatched(&mut self) {
        self.state = SlotState::Dispatched {
            observed_total: 0,
            tool_calls: 0,
            refusal: false,
        };
    }

    fn update_fallback(&mut self, outcome: SettleOutcome) {
        if let SlotState::Dispatched {
            observed_total,
            tool_calls,
            refusal,
        } = &mut self.state
        {
            match outcome {
                SettleOutcome::Incomplete {
                    observed_total: obs,
                    tool_calls: tc,
                    refusal: r,
                } => {
                    *observed_total = (*observed_total).max(obs);
                    *tool_calls = (*tool_calls).max(tc);
                    *refusal |= r;
                }
                SettleOutcome::Complete {
                    usage,
                    tool_calls: tc,
                    refusal: r,
                } => {
                    let sum = usage.prompt_tokens.saturating_add(usage.output_tokens);
                    *observed_total = (*observed_total).max(usage.total_tokens.max(sum));
                    *tool_calls = (*tool_calls).max(tc);
                    *refusal |= r;
                }
                SettleOutcome::PreStreamZero => {}
            }
        }
    }

    pub(super) fn release_unreserved(&mut self) {
        self.state = SlotState::Released;
        lock_unpoisoned(&self.shared.ledger).release_unreserved(self.req_id);
    }

    pub(super) fn rollback(&mut self) -> (ControlEvent, LedgerSnapshot) {
        self.state = SlotState::Released;
        let mut l = lock_unpoisoned(&self.shared.ledger);
        let mut ev = ControlEvent::None;
        if !l.rollback_reservation(self.req_id) {
            let sr = l.settle(self.req_id, empty_incomplete());
            ev = sr.event;
        }
        (ev, l.snapshot())
    }

    pub(super) fn settle_with_auth(
        &mut self,
        outcome: SettleOutcome,
        latch_auth_fail: bool,
    ) -> (SettleResult, ControlEvent, LedgerSnapshot) {
        self.state = SlotState::Released;
        let mut l = lock_unpoisoned(&self.shared.ledger);
        let sr = l.settle(self.req_id, outcome);
        let auth_ev = if latch_auth_fail {
            l.latch_auth_failed()
        } else {
            ControlEvent::None
        };
        (sr, auth_ev, l.snapshot())
    }
}

impl<W: Write> Drop for SlotGuard<'_, W> {
    fn drop(&mut self) {
        match self.state {
            SlotState::Released => {}
            SlotState::Unreserved => {
                lock_unpoisoned(&self.shared.ledger).release_unreserved(self.req_id);
            }
            SlotState::ReservedPreAttempt => {
                let (ev, snap) = self.rollback();
                self.shared.flush_best_effort(&snap, "drop-rollback");
                self.shared.handle_control_event(ev, None, snap.strikes);
            }
            SlotState::Dispatched {
                observed_total,
                tool_calls,
                refusal,
            } => {
                let (sr, _, snap) = self.settle_with_auth(
                    SettleOutcome::Incomplete {
                        observed_total,
                        tool_calls,
                        refusal,
                    },
                    false,
                );
                self.shared.flush_best_effort(&snap, "drop-settle");
                self.shared
                    .handle_control_event(sr.event, None, snap.strikes);
            }
        }
    }
}

#[derive(Copy, Clone)]
pub(super) struct DispatchParams {
    pub(super) req_id: u64,
    pub(super) op: RouteOp,
    pub(super) retryable_401: bool,
    pub(super) expected_ct_kind: u8,
    pub(super) est: u64,
}

pub(super) struct CompletedDispatch {
    pub(super) attempts: u8,
    pub(super) outcome: SettleOutcome,
    pub(super) http_status: u16,
    pub(super) latch_auth_fail: bool,
    pub(super) pending_emit: Vec<u8>,
    pub(super) full_deadline: bool,
}

pub(super) enum DispatchResult {
    StoppedBeforeAttempt {
        strikes: u32,
        attempts: u8,
    },
    DeniedBeforeAttempt {
        deny: AdmitDeny,
        strikes: u32,
        attempts: u8,
    },
    Completed(CompletedDispatch),
}

struct AttemptCtx<'a, 'g, W: Write> {
    shared: &'g GatekeeperShared<W>,
    params: DispatchParams,
    is_retry: bool,
    approved: &'a mut Option<ApprovedRequest>,
    slot_guard: &'a mut SlotGuard<'g, W>,
    body_guard: &'a mut BodyGuard<'g, W>,
    latch_auth_fail: &'a mut bool,
}

impl<W: Write> AttemptCtx<'_, '_, W> {
    fn release_approved(&mut self) {
        *self.approved = None;
        self.body_guard.release();
    }

    fn record_sanitizer_err(
        &mut self,
        sanitizer: &mut ResponseSanitizer,
        code: FwdErrCode,
    ) -> Vec<u8> {
        let step = sanitizer.on_err(code);
        *self.latch_auth_fail |= step.latch_auth_fail;
        step.emit
    }

    fn finish_err(
        &mut self,
        sanitizer: &mut ResponseSanitizer,
        code: FwdErrCode,
    ) -> AttemptOutcome {
        let pending_emit = self.record_sanitizer_err(sanitizer, code);
        AttemptOutcome::Finished {
            outcome: sanitizer.outcome(),
            http_status: sanitizer.http_status(),
            pending_emit,
            full_deadline: false,
        }
    }
}

enum AttemptOutcome {
    Retry(SettleOutcome),
    Finished {
        outcome: SettleOutcome,
        http_status: u16,
        pending_emit: Vec<u8>,
        full_deadline: bool,
    },
}

enum StreamEnd {
    Retry,
    Done {
        pending_emit: Vec<u8>,
        full_deadline: bool,
    },
}

fn release_before_attempt<W: Write>(
    slot_guard: &mut SlotGuard<'_, W>,
    is_retry: bool,
    retry_outcome: Option<SettleOutcome>,
) -> (ControlEvent, LedgerSnapshot) {
    if !is_retry {
        slot_guard.rollback()
    } else {
        let outcome = retry_outcome.unwrap_or_else(empty_incomplete);
        let (sr, _, snap) = slot_guard.settle_with_auth(outcome, false);
        (sr.event, snap)
    }
}

fn handle_retry_401_tail<F: DeadlineIo, W: Write>(
    ctx: &mut AttemptCtx<'_, '_, W>,
    fwd: &mut F,
    reader: &mut FwdResponseReader,
    sanitizer: &mut ResponseSanitizer,
) -> StreamEnd {
    if ctx.is_retry || !ctx.params.retryable_401 {
        ctx.release_approved();
        let pending_emit = ctx.record_sanitizer_err(sanitizer, FwdErrCode::Internal);
        return StreamEnd::Done {
            pending_emit,
            full_deadline: false,
        };
    }
    let shared = ctx.shared;
    let err_code = match reader.read_frame(
        fwd,
        ctx.params.expected_ct_kind,
        shared.run_deadline,
        || shared.is_stopping(),
    ) {
        Ok(FwdFrame::End) => {
            let _ = sanitizer.on_end();
            return StreamEnd::Retry;
        }
        Ok(FwdFrame::Err(code)) => code,
        Ok(_) => FwdErrCode::Internal,
        Err(err) => err.to_fwd_err_code(shared.deadline_expired()),
    };
    ctx.release_approved();
    if err_code == FwdErrCode::PreSendAuthFail {
        *ctx.latch_auth_fail = true;
    }
    let pending_emit = ctx.record_sanitizer_err(sanitizer, err_code);
    StreamEnd::Done {
        pending_emit,
        full_deadline: false,
    }
}

fn handle_head_frame<S: DeadlineIo, F: DeadlineIo, W: Write>(
    ctx: &mut AttemptCtx<'_, '_, W>,
    guest: &mut S,
    fwd: &mut F,
    reader: &mut FwdResponseReader,
    sanitizer: &mut ResponseSanitizer,
    head: (u16, u8, u32),
) -> Option<StreamEnd> {
    let (status, ct_kind, retry_after) = head;
    let step = sanitizer.on_head(status, ct_kind, retry_after);
    *ctx.latch_auth_fail |= step.latch_auth_fail;
    if status == 401 && (!ctx.params.retryable_401 || ctx.is_retry) {
        *ctx.latch_auth_fail = true;
    }
    if ctx.is_retry || step.action != SanitizerAction::Retry401 {
        ctx.release_approved();
    }
    match step.action {
        SanitizerAction::Continue => {
            if !write_guest_best_effort(guest, ctx.shared, &step.emit, ctx.shared.run_deadline) {
                let _ = sanitizer.on_err(FwdErrCode::Transport);
                return Some(StreamEnd::Done {
                    pending_emit: Vec::new(),
                    full_deadline: false,
                });
            }
            None
        }
        SanitizerAction::Retry401 => Some(handle_retry_401_tail(ctx, fwd, reader, sanitizer)),
        SanitizerAction::Done => Some(StreamEnd::Done {
            pending_emit: step.emit,
            full_deadline: false,
        }),
    }
}

fn stream_fwd_response<S: DeadlineIo, F: DeadlineIo, W: Write>(
    ctx: &mut AttemptCtx<'_, '_, W>,
    guest: &mut S,
    fwd: &mut F,
    sanitizer: &mut ResponseSanitizer,
) -> StreamEnd {
    let mut reader = FwdResponseReader::new();
    let shared = ctx.shared;
    loop {
        match reader.read_frame(
            fwd,
            ctx.params.expected_ct_kind,
            shared.run_deadline,
            || shared.is_stopping(),
        ) {
            Ok(FwdFrame::Head {
                status,
                ct_kind,
                retry_after,
            }) => {
                if let Some(end) = handle_head_frame(
                    ctx,
                    guest,
                    fwd,
                    &mut reader,
                    sanitizer,
                    (status, ct_kind, retry_after),
                ) {
                    return end;
                }
            }
            Ok(FwdFrame::Chunk(chunk)) => {
                let step = sanitizer.on_chunk(&chunk);
                *ctx.latch_auth_fail |= step.latch_auth_fail;
                ctx.slot_guard.update_fallback(sanitizer.outcome());
                if step.action != SanitizerAction::Continue {
                    return StreamEnd::Done {
                        pending_emit: step.emit,
                        full_deadline: false,
                    };
                }
                if !write_guest_best_effort(guest, shared, &step.emit, shared.run_deadline) {
                    let _ = sanitizer.on_err(FwdErrCode::Transport);
                    return StreamEnd::Done {
                        pending_emit: Vec::new(),
                        full_deadline: false,
                    };
                }
            }
            Ok(FwdFrame::End) => {
                let step = sanitizer.on_end();
                *ctx.latch_auth_fail |= step.latch_auth_fail;
                ctx.slot_guard.update_fallback(sanitizer.outcome());
                return StreamEnd::Done {
                    pending_emit: step.emit,
                    full_deadline: true,
                };
            }
            Ok(FwdFrame::Err(code)) => {
                ctx.release_approved();
                if code == FwdErrCode::PreSendAuthFail {
                    *ctx.latch_auth_fail = true;
                }
                let pending_emit = ctx.record_sanitizer_err(sanitizer, code);
                return StreamEnd::Done {
                    pending_emit,
                    full_deadline: false,
                };
            }
            Err(err) => {
                ctx.release_approved();
                let code = err.to_fwd_err_code(shared.deadline_expired());
                let pending_emit = ctx.record_sanitizer_err(sanitizer, code);
                return StreamEnd::Done {
                    pending_emit,
                    full_deadline: false,
                };
            }
        }
    }
}

fn run_single_attempt<S, F, C, W>(
    ctx: &mut AttemptCtx<'_, '_, W>,
    guest: &mut S,
    connect_fwd: &mut C,
) -> AttemptOutcome
where
    S: DeadlineIo,
    F: DeadlineIo,
    C: FnMut() -> io::Result<F>,
    W: Write,
{
    // 10. Connect fwd_uds and send 16-byte header + approved.body().
    // Keep the write half open (no shutdown(Write)) until END/ERR/cancel/STOP.
    let mut sanitizer =
        ResponseSanitizer::new(ctx.params.op, ctx.params.retryable_401, ctx.is_retry);
    let Some(req_ref) = ctx.approved.as_ref() else {
        ctx.body_guard.release();
        return ctx.finish_err(&mut sanitizer, FwdErrCode::Internal);
    };
    let hdr = match encode_request_header(
        req_ref.route_id(),
        ctx.is_retry,
        ctx.params.retryable_401,
        ctx.params.est,
        req_ref.body().len(),
    ) {
        Ok(h) => h,
        Err(_) => {
            ctx.release_approved();
            return ctx.finish_err(&mut sanitizer, FwdErrCode::Internal);
        }
    };

    let mut fwd = match connect_fwd() {
        Ok(s) => s,
        Err(_) => {
            ctx.release_approved();
            let code = if ctx.shared.deadline_expired() {
                FwdErrCode::Deadline
            } else {
                FwdErrCode::Transport
            };
            return ctx.finish_err(&mut sanitizer, code);
        }
    };

    let shared = ctx.shared;
    if let Err(err) = write_request(&mut fwd, &hdr, req_ref.body(), shared.run_deadline, || {
        shared.is_stopping()
    }) {
        drop(fwd);
        ctx.release_approved();
        let code = err.to_fwd_err_code(shared.deadline_expired());
        return ctx.finish_err(&mut sanitizer, code);
    }

    // 11. Read fwd_uds response frames and feed ResponseSanitizer.
    let end = stream_fwd_response(ctx, guest, &mut fwd, &mut sanitizer);

    // Close fwd_uds OUTSIDE the ledger mutex.
    drop(fwd);

    match end {
        StreamEnd::Retry => AttemptOutcome::Retry(sanitizer.outcome()),
        StreamEnd::Done {
            pending_emit,
            full_deadline,
        } => {
            ctx.release_approved();
            AttemptOutcome::Finished {
                outcome: sanitizer.outcome(),
                http_status: sanitizer.http_status(),
                pending_emit,
                full_deadline,
            }
        }
    }
}

/// Executes steps 9-11: initial forwarder attempt plus at most one retry on a
/// retryable `401`. Always drops `approved_req` before returning.
pub(super) fn dispatch_with_retry<'g, S, F, C, W>(
    shared: &'g GatekeeperShared<W>,
    guest: &mut S,
    connect_fwd: &mut C,
    params: DispatchParams,
    approved_req: ApprovedRequest,
    slot_guard: &mut SlotGuard<'g, W>,
    body_guard: &mut BodyGuard<'g, W>,
) -> DispatchResult
where
    S: DeadlineIo,
    F: DeadlineIo,
    C: FnMut() -> io::Result<F>,
    W: Write,
{
    let mut approved = Some(approved_req);
    let mut attempts_made: u8 = 0;
    let mut retry_outcome: Option<SettleOutcome> = None;
    let mut latch_auth_fail = false;

    for attempt_idx in 0..2u8 {
        let is_retry = attempt_idx == 1;

        if shared.is_stopping() {
            drop(approved);
            body_guard.disarm();
            let (ev, snap) = release_before_attempt(slot_guard, is_retry, retry_outcome);
            shared.flush_best_effort(&snap, "stop-before-attempt");
            shared.handle_control_event(ev, None, snap.strikes);
            return DispatchResult::StoppedBeforeAttempt {
                strikes: snap.strikes,
                attempts: attempts_made,
            };
        }

        // 9. Debit attempts right before connect(fwd_uds).
        let (att_res, att_snap) = {
            let mut l = lock_unpoisoned(&shared.ledger);
            let res = l.begin_attempt(
                params.req_id,
                is_retry,
                params.retryable_401,
                shared.now_ms(),
            );
            let snap = l.snapshot();
            (res, snap)
        };
        match att_res {
            Ok(n) => {
                attempts_made = n;
                slot_guard.mark_dispatched();
            }
            Err(deny) => {
                drop(approved);
                body_guard.disarm();
                let (ev, snap) = release_before_attempt(slot_guard, is_retry, retry_outcome);
                shared.flush_best_effort(&snap, "begin-attempt-deny");
                if let AdmitDeny::Paused {
                    trigger,
                    newly_latched: true,
                } = deny
                {
                    shared.handle_control_event(
                        ControlEvent::Paused(trigger),
                        None,
                        att_snap.strikes,
                    );
                }
                shared.handle_control_event(ev, None, snap.strikes);
                return DispatchResult::DeniedBeforeAttempt {
                    deny,
                    strikes: snap.strikes,
                    attempts: attempts_made,
                };
            }
        }

        let mut ctx = AttemptCtx {
            shared,
            params,
            is_retry,
            approved: &mut approved,
            slot_guard,
            body_guard,
            latch_auth_fail: &mut latch_auth_fail,
        };
        match run_single_attempt(&mut ctx, guest, connect_fwd) {
            AttemptOutcome::Retry(outcome) => {
                retry_outcome = Some(outcome);
            }
            AttemptOutcome::Finished {
                outcome,
                http_status,
                pending_emit,
                full_deadline,
            } => {
                drop(approved);
                return DispatchResult::Completed(CompletedDispatch {
                    attempts: attempts_made,
                    outcome,
                    http_status,
                    latch_auth_fail,
                    pending_emit,
                    full_deadline,
                });
            }
        }
    }

    drop(approved);
    DispatchResult::Completed(CompletedDispatch {
        attempts: attempts_made,
        outcome: empty_incomplete(),
        http_status: 502,
        latch_auth_fail,
        pending_emit: Vec::new(),
        full_deadline: false,
    })
}
