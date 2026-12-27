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

//! Verified budget ledger, reservation/settlement state machine, and tripwire.
//!
//! Tracks `in_flight` slots (held until final settlement or pre-send release)
//! separately from `active_body_bytes` (released as soon as the last request
//! body copy drops). All arithmetic uses `u128` intermediates and invariants
//! bounding every token/call counter strictly below `u64::MAX` (and `< 2^53`);
//! `seq` and `non_strike_count` saturate at `u64::MAX`, and `next_req_id` stops
//! at `u64::MAX` (`acquire_slot` returns `AdmitDeny::Busy`).
//!
//! Every public `&mut self` method proves
//! `spec_monotonic_step(old(self), final(self))`
//! (including `spec_latches_kept`, `spec_next_req_id` high-water monotonicity,
//! cumulative counter monotonicity, and non-reuse of retired `req_id`s). These
//! are single-step transition contracts that compose across arbitrary histories
//! via `lemma_monotonic_step_transitive` and `lemma_retired_req_id_never_reused`
//! (whereas `witnesses.rs` contains concrete non-vacuity examples only).

// Wildcard import avoids naming ghost-only `spec_*` items directly, so plain
// `cargo build` (with ghost erasure) succeeds without `#[cfg(verus_keep_ghost)]`.
use super::specs::*;
use vstd::prelude::*;

verus! {

const MAX_SETTLE_TOTAL_TOKENS: u64 = 4_000_000_000;
const MAX_TRIPWIRE_REJECTS: u32 = 100;
const MAX_NON_STRIKE_CAP: u64 = 10_000_000;

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum TripwireState {
    Disarmed,
    Armed,
    Tripped,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum PauseTrigger {
    TokenBudget,
    LlmCallsLimit,
    AttemptLimit,
    WallClock,
}

impl PauseTrigger {
    pub fn as_str(&self) -> &'static str {
        match self {
            PauseTrigger::TokenBudget => "token_budget",
            PauseTrigger::LlmCallsLimit => "llm_calls_limit",
            PauseTrigger::AttemptLimit => "attempt_limit",
            PauseTrigger::WallClock => "wall_clock",
        }
    }
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum NonStrikeKind {
    EmptyEof,
    CountTokens,
    Busy,
    BudgetPaused,
    InputTokenCap,
    Disarmed,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ControlEvent {
    None,
    Armed,
    Paused(PauseTrigger),
    AuthFail,
    Tripwire,
    AbortNonStrikeCap,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum AdmitDeny {
    Disarmed,
    Tripped,
    AuthFailed,
    Busy,
    Paused { trigger: PauseTrigger, newly_latched: bool },
    InvalidSlot,
    RetryNotAllowed,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct LedgerConfig {
    pub guest_token_limit: u64,
    pub guest_call_limit: u64,
    pub guest_attempt_limit: u64,
    pub cache_discount_ppm: u64,
    pub deadline_ms: u64,
    pub tripwire_max_rejects: u32,
    pub non_strike_cap: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub req_id: u64,
    pub eff_out: u64,
    pub est: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct OpenLease {
    pub req_id: u64,
    pub est: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct ObservedUsage {
    pub prompt_tokens: u64,
    pub output_tokens: u64,
    pub reasoning_tokens: u64,
    pub cached_tokens: u64,
    pub total_tokens: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum SettleOutcome {
    PreStreamZero,
    Complete { usage: ObservedUsage, tool_calls: u32, refusal: bool },
    Incomplete { observed_total: u64, tool_calls: u32, refusal: bool },
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct SettleResult {
    pub settled: bool,
    pub charged_tokens: u64,
    pub event: ControlEvent,
}

pub struct LedgerSnapshot {
    pub seq: u64,
    pub settled_charged: u64,
    pub observed_tokens: u64,
    pub observed_prompt_tokens: u64,
    pub observed_output_tokens: u64,
    pub observed_reasoning_tokens: u64,
    pub observed_cached_tokens: u64,
    pub estimated_debit_tokens: u64,
    pub llm_calls: u64,
    pub attempts: u64,
    pub tool_calls: u64,
    pub refusals: u64,
    pub unmetered_disconnects: u64,
    pub strikes: u32,
    pub non_strike_count: u64,
    pub pause_trigger: Option<PauseTrigger>,
    pub tripwire_killed: bool,
    pub auth_failed: bool,
    pub open_leases: Vec<OpenLease>,
    pub in_flight: u64,
    pub is_final: bool,
}

#[derive(Copy, Clone)]
struct Slot {
    req_id: u64,
    body_bytes: u64,
    reserved: bool,
    est: u64,
    attempts_used: u8,
}

// ---- Public ledger specification functions ----

pub open spec fn spec_ledger_config_wf(cfg: LedgerConfig) -> bool {
    1 <= cfg.guest_token_limit
        && cfg.guest_token_limit <= MAX_TOKEN_LIMIT
        && 1 <= cfg.guest_call_limit
        && cfg.guest_call_limit <= MAX_CALL_LIMIT
        && cfg.guest_call_limit <= cfg.guest_attempt_limit
        && cfg.guest_attempt_limit <= MAX_ATTEMPT_LIMIT
        && cfg.cache_discount_ppm <= CACHE_DISCOUNT_SCALE
        && 1 <= cfg.deadline_ms
        && cfg.deadline_ms <= MAX_TIMEOUT_MS
        && 1 <= cfg.tripwire_max_rejects
        && cfg.tripwire_max_rejects <= 100
        && 1 <= cfg.non_strike_cap
        && cfg.non_strike_cap <= 10_000_000
}

pub open spec fn spec_tripwire_rank(state: TripwireState) -> nat {
    match state {
        TripwireState::Disarmed => 0,
        TripwireState::Armed => 1,
        TripwireState::Tripped => 2,
    }
}

pub open spec fn spec_arm_step(state: TripwireState) -> (TripwireState, ControlEvent) {
    match state {
        TripwireState::Disarmed => (TripwireState::Armed, ControlEvent::Armed),
        TripwireState::Armed => (TripwireState::Armed, ControlEvent::None),
        TripwireState::Tripped => (TripwireState::Tripped, ControlEvent::None),
    }
}

pub open spec fn spec_reject_tripwire_step(
    state: TripwireState,
    strikes: u32,
    max_rejects: u32,
    reason: RejectReason,
) -> (TripwireState, u32) {
    if !spec_is_strike(reason) {
        (state, strikes)
    } else {
        match state {
            TripwireState::Disarmed => (TripwireState::Disarmed, strikes),
            TripwireState::Tripped => (TripwireState::Tripped, strikes),
            TripwireState::Armed => {
                let next = (strikes + 1) as u32;
                if next >= max_rejects {
                    (TripwireState::Tripped, next)
                } else {
                    (TripwireState::Armed, next)
                }
            }
        }
    }
}

pub open spec fn spec_clamp_req_out(req_out: u64) -> u64 {
    if req_out == 0 || req_out > MAX_OUTPUT_TOKENS {
        MAX_OUTPUT_TOKENS
    } else {
        req_out
    }
}

/// Pure specification of the reservation decision for a valid unreserved slot.
///
/// Caps `est_input <= MAX_USAGE_FIELD_TOKENS` (`1_000_000_000`) and adds
/// `eff_out` in `1..=MAX_OUTPUT_TOKENS` (`65_536`), so `Ok(r)` guarantees
/// `1 <= r.est <= MAX_USAGE_FIELD_TOKENS + MAX_OUTPUT_TOKENS` (strictly below
/// `MAX_SETTLE_TOTAL_TOKENS = 4_000_000_000`). The `fwd_uds` wire protocol
/// separately caps the total `est_tokens` at `1..=MAX_USAGE_FIELD_TOKENS`;
/// see `BudgetLedger::reserve_call`.
pub open spec fn spec_reserve_decision(
    cfg: LedgerConfig,
    tripwire: TripwireState,
    auth_failed: bool,
    pause_trigger: Option<PauseTrigger>,
    closed: bool,
    settled_charged: u64,
    reserved: u64,
    llm_calls: u64,
    reserved_calls: u64,
    attempts: u64,
    req_id: u64,
    est_input: u64,
    req_out: u64,
    now_ms: u64,
) -> Result<Reservation, AdmitDeny> {
    match tripwire {
        TripwireState::Disarmed => Err(AdmitDeny::Disarmed),
        TripwireState::Tripped => Err(AdmitDeny::Tripped),
        TripwireState::Armed => {
            if auth_failed {
                Err(AdmitDeny::AuthFailed)
            } else if let Some(t) = pause_trigger {
                Err(AdmitDeny::Paused { trigger: t, newly_latched: false })
            } else if now_ms >= cfg.deadline_ms {
                Err(AdmitDeny::Paused { trigger: PauseTrigger::WallClock, newly_latched: true })
            } else if closed {
                Err(AdmitDeny::Busy)
            } else if attempts >= cfg.guest_attempt_limit {
                Err(AdmitDeny::Paused { trigger: PauseTrigger::AttemptLimit, newly_latched: true })
            } else if (llm_calls as int) + (reserved_calls as int) >= cfg.guest_call_limit as int {
                if reserved_calls > 0 {
                    Err(AdmitDeny::Busy)
                } else {
                    Err(AdmitDeny::Paused {
                        trigger: PauseTrigger::LlmCallsLimit,
                        newly_latched: true,
                    })
                }
            } else if est_input > MAX_USAGE_FIELD_TOKENS {
                Err(AdmitDeny::Paused { trigger: PauseTrigger::TokenBudget, newly_latched: true })
            } else {
                let used = (settled_charged as int) + (reserved as int);
                let rem: int = if used >= cfg.guest_token_limit as int {
                    0
                } else {
                    (cfg.guest_token_limit as int) - used
                };
                let clamped = spec_clamp_req_out(req_out);
                if rem >= (est_input as int) + (clamped as int) {
                    Ok(Reservation {
                        req_id,
                        eff_out: clamped,
                        est: (est_input + clamped) as u64,
                    })
                } else if reserved > 0 {
                    Err(AdmitDeny::Busy)
                } else if rem >= (est_input as int) + (MIN_OUTPUT_TOKENS as int) {
                    Ok(Reservation {
                        req_id,
                        eff_out: (rem - est_input as int) as u64,
                        est: rem as u64,
                    })
                } else {
                    Err(AdmitDeny::Paused {
                        trigger: PauseTrigger::TokenBudget,
                        newly_latched: true,
                    })
                }
            }
        }
    }
}

pub open spec fn spec_sum_leases(leases: Seq<OpenLease>) -> int
    decreases leases.len(),
{
    if leases.len() == 0 {
        0
    } else {
        spec_sum_leases(leases.subrange(0, leases.len() - 1))
            + (leases[leases.len() - 1].est as int)
    }
}

// ---- Internal slot sequence specs and lemmas ----

spec fn spec_slot_wf(s: Slot, next_req_id: u64) -> bool {
    1 <= s.req_id
        && s.req_id < next_req_id
        && s.body_bytes <= MAX_BODY_BYTES as u64
        && (if s.reserved {
            1 <= s.est
                && s.est <= MAX_USAGE_FIELD_TOKENS + MAX_OUTPUT_TOKENS
                && s.attempts_used <= 2
        } else {
            s.est == 0 && s.attempts_used == 0
        })
}

spec fn spec_slots_distinct(slots: Seq<Slot>) -> bool {
    forall|i: int, j: int|
        0 <= i < j < slots.len() ==> (#[trigger] slots[i]).req_id != (#[trigger] slots[j]).req_id
}

spec fn spec_sum_body(slots: Seq<Slot>) -> int
    decreases slots.len(),
{
    if slots.len() == 0 {
        0
    } else {
        spec_sum_body(slots.subrange(0, slots.len() - 1))
            + (slots[slots.len() - 1].body_bytes as int)
    }
}

spec fn spec_sum_reserved(slots: Seq<Slot>) -> int
    decreases slots.len(),
{
    if slots.len() == 0 {
        0
    } else {
        spec_sum_reserved(slots.subrange(0, slots.len() - 1))
            + (if slots[slots.len() - 1].reserved {
                slots[slots.len() - 1].est as int
            } else {
                0
            })
    }
}

spec fn spec_count_reserved(slots: Seq<Slot>) -> int
    decreases slots.len(),
{
    if slots.len() == 0 {
        0
    } else {
        spec_count_reserved(slots.subrange(0, slots.len() - 1))
            + (if slots[slots.len() - 1].reserved { 1int } else { 0int })
    }
}

spec fn spec_slot_res_est(s: Slot) -> int {
    if s.reserved { s.est as int } else { 0 }
}

spec fn spec_slot_res_cnt(s: Slot) -> int {
    if s.reserved { 1 } else { 0 }
}

#[verifier::opaque]
spec fn spec_slots_lease_info(slots: Seq<Slot>, req_id: u64) -> Option<(u64, u8)> {
    if exists|i: int| 0 <= i < slots.len() && slots[i].req_id == req_id && slots[i].reserved {
        let i = choose|i: int|
            0 <= i < slots.len() && slots[i].req_id == req_id && slots[i].reserved;
        Some((slots[i].est, slots[i].attempts_used))
    } else {
        None
    }
}

proof fn lemma_slots_lease_info_at(slots: Seq<Slot>, idx: int)
    requires
        spec_slots_distinct(slots),
        0 <= idx < slots.len(),
    ensures
        spec_slots_lease_info(slots, slots[idx].req_id) == if slots[idx].reserved {
            Some((slots[idx].est, slots[idx].attempts_used))
        } else {
            None
        },
{
    reveal(spec_slots_lease_info);
    let req_id = slots[idx].req_id;
    if slots[idx].reserved {
        assert(exists|i: int|
            0 <= i < slots.len() && slots[i].req_id == req_id && slots[i].reserved);
        let i = choose|i: int|
            0 <= i < slots.len() && slots[i].req_id == req_id && slots[i].reserved;
        if i < idx {
            assert(slots[i].req_id != slots[idx].req_id);
        } else if idx < i {
            assert(slots[idx].req_id != slots[i].req_id);
        }
        assert(i == idx);
    } else {
        assert forall|i: int| 0 <= i < slots.len()
            implies !(slots[i].req_id == req_id && slots[i].reserved) by {
            if i < idx {
                assert(slots[i].req_id != slots[idx].req_id);
            } else if idx < i {
                assert(slots[idx].req_id != slots[i].req_id);
            }
        };
    }
}

proof fn lemma_slots_lease_info_none(slots: Seq<Slot>, req_id: u64)
    requires
        forall|k: int| 0 <= k < slots.len() ==> !(slots[k].req_id == req_id && slots[k].reserved),
    ensures
        spec_slots_lease_info(slots, req_id).is_none(),
{
    reveal(spec_slots_lease_info);
}

proof fn lemma_slots_lease_info_spec(slots: Seq<Slot>, req_id: u64)
    ensures
        match spec_slots_lease_info(slots, req_id) {
            Some((est, att)) => exists|i: int|
                0 <= i < slots.len()
                    && slots[i].req_id == req_id
                    && slots[i].reserved
                    && slots[i].est == est
                    && slots[i].attempts_used == att,
            None => !exists|i: int|
                0 <= i < slots.len() && slots[i].req_id == req_id && slots[i].reserved,
        },
{
    reveal(spec_slots_lease_info);
}

proof fn lemma_sums_push(slots: Seq<Slot>, s: Slot)
    ensures
        spec_sum_body(slots.push(s)) == spec_sum_body(slots) + s.body_bytes as int,
        spec_sum_reserved(slots.push(s)) == spec_sum_reserved(slots) + spec_slot_res_est(s),
        spec_count_reserved(slots.push(s)) == spec_count_reserved(slots) + spec_slot_res_cnt(s),
{
    let p = slots.push(s);
    assert(p.subrange(0, p.len() - 1) =~= slots);
}

proof fn lemma_sums_nonneg(slots: Seq<Slot>)
    ensures
        spec_sum_body(slots) >= 0,
        spec_sum_reserved(slots) >= 0,
        0 <= spec_count_reserved(slots) <= slots.len() as int,
    decreases slots.len(),
{
    if slots.len() > 0 {
        lemma_sums_nonneg(slots.subrange(0, slots.len() - 1));
    }
}

proof fn lemma_sums_prefix_step(slots: Seq<Slot>, j: int)
    requires
        0 <= j < slots.len(),
    ensures
        spec_sum_body(slots.subrange(0, j + 1))
            == spec_sum_body(slots.subrange(0, j)) + slots[j].body_bytes as int,
        spec_sum_reserved(slots.subrange(0, j + 1))
            == spec_sum_reserved(slots.subrange(0, j)) + spec_slot_res_est(slots[j]),
        spec_count_reserved(slots.subrange(0, j + 1))
            == spec_count_reserved(slots.subrange(0, j)) + spec_slot_res_cnt(slots[j]),
{
    let cur = slots.subrange(0, j + 1);
    assert(cur.subrange(0, cur.len() - 1) =~= slots.subrange(0, j));
    assert(cur[cur.len() - 1] == slots[j]);
}

spec fn spec_lease_in_prefix(slots: Seq<Slot>, limit: int, lease: OpenLease) -> bool {
    exists|j: int|
        0 <= j < limit
            && (#[trigger] slots[j]).reserved
            && slots[j].req_id == lease.req_id
            && slots[j].est == lease.est
}

#[verifier::opaque]
spec fn spec_leases_sound(slots: Seq<Slot>, limit: int, leases: Seq<OpenLease>) -> bool {
    forall|k: int| 0 <= k < leases.len()
        ==> spec_lease_in_prefix(slots, limit, #[trigger] leases[k])
}

#[verifier::opaque]
spec fn spec_leases_complete(slots: Seq<Slot>, limit: int, leases: Seq<OpenLease>) -> bool {
    forall|j: int| 0 <= j < limit && (#[trigger] slots[j]).reserved
        ==> exists|k: int| 0 <= k < leases.len()
            && (#[trigger] leases[k]).req_id == slots[j].req_id
}

proof fn lemma_leases_sound_step(slots: Seq<Slot>, i: int, leases: Seq<OpenLease>)
    requires
        spec_slots_distinct(slots),
        0 <= i < slots.len(),
        spec_leases_sound(slots, i, leases),
    ensures
        !slots[i].reserved ==> spec_leases_sound(slots, i + 1, leases),
        slots[i].reserved ==> {
            let lease = OpenLease { req_id: slots[i].req_id, est: slots[i].est };
            spec_leases_sound(slots, i + 1, leases.push(lease))
                && forall|k: int| 0 <= k < leases.len()
                    ==> (#[trigger] leases[k]).req_id != lease.req_id
        },
{
    reveal(spec_leases_sound);
    if slots[i].reserved {
        let lease = OpenLease { req_id: slots[i].req_id, est: slots[i].est };
        let pushed = leases.push(lease);
        assert forall|k: int| 0 <= k < leases.len()
            implies (#[trigger] leases[k]).req_id != lease.req_id by {
            assert(spec_lease_in_prefix(slots, i, leases[k]));
            let j = choose|j: int|
                0 <= j < i
                    && (#[trigger] slots[j]).reserved
                    && slots[j].req_id == leases[k].req_id
                    && slots[j].est == leases[k].est;
            assert(slots[j].req_id != slots[i].req_id);
        };
        assert forall|k: int| 0 <= k < pushed.len()
            implies spec_lease_in_prefix(slots, i + 1, #[trigger] pushed[k]) by {
            if k < leases.len() {
                assert(pushed[k] == leases[k]);
                assert(spec_lease_in_prefix(slots, i, leases[k]));
            } else {
                assert(slots[i].reserved);
            }
        };
    } else {
        assert forall|k: int| 0 <= k < leases.len()
            implies spec_lease_in_prefix(slots, i + 1, #[trigger] leases[k]) by {
            assert(spec_lease_in_prefix(slots, i, leases[k]));
        };
    }
}

proof fn lemma_leases_sound_at(slots: Seq<Slot>, leases: Seq<OpenLease>, k: int)
    requires
        spec_slots_distinct(slots),
        spec_leases_sound(slots, slots.len() as int, leases),
        0 <= k < leases.len(),
    ensures
        match spec_slots_lease_info(slots, leases[k].req_id) {
            Some((est, _)) => leases[k].est == est,
            None => false,
        },
{
    reveal(spec_leases_sound);
    assert(spec_lease_in_prefix(slots, slots.len() as int, leases[k]));
    let j = choose|j: int|
        0 <= j < slots.len()
            && (#[trigger] slots[j]).reserved
            && slots[j].req_id == leases[k].req_id
            && slots[j].est == leases[k].est;
    lemma_slots_lease_info_at(slots, j);
}

proof fn lemma_leases_complete_step(slots: Seq<Slot>, i: int, leases: Seq<OpenLease>)
    requires
        0 <= i < slots.len(),
        spec_leases_complete(slots, i, leases),
    ensures
        !slots[i].reserved ==> spec_leases_complete(slots, i + 1, leases),
        slots[i].reserved ==> spec_leases_complete(
            slots,
            i + 1,
            leases.push(OpenLease { req_id: slots[i].req_id, est: slots[i].est }),
        ),
{
    reveal(spec_leases_complete);
    if slots[i].reserved {
        let lease = OpenLease { req_id: slots[i].req_id, est: slots[i].est };
        let pushed = leases.push(lease);
        assert forall|j: int| 0 <= j < i + 1 && (#[trigger] slots[j]).reserved
            implies exists|k: int| 0 <= k < pushed.len()
                && (#[trigger] pushed[k]).req_id == slots[j].req_id by {
            if j < i {
                let k = choose|k: int| 0 <= k < leases.len()
                    && (#[trigger] leases[k]).req_id == slots[j].req_id;
                assert(pushed[k].req_id == slots[j].req_id);
            } else {
                assert(pushed[leases.len() as int].req_id == slots[j].req_id);
            }
        };
    }
}

proof fn lemma_sum_leases_push(leases: Seq<OpenLease>, lease: OpenLease)
    ensures
        spec_sum_leases(leases.push(lease)) == spec_sum_leases(leases) + lease.est as int,
{
    let p = leases.push(lease);
    assert(p.subrange(0, p.len() - 1) =~= leases);
}

pub proof fn lemma_ceil_div_ppm_bounds(cached: u64, ppm: u64)
    requires
        cached <= MAX_USAGE_FIELD_TOKENS,
        ppm <= CACHE_DISCOUNT_SCALE,
    ensures
        0 <= (cached as int) * (ppm as int),
        (cached as int) * (ppm as int) <= (cached as int) * 1_000_000,
        (cached as int) * (ppm as int) + 999_999 <= u128::MAX as int,
        0 <= spec_ceil_div_ppm(cached, ppm),
        spec_ceil_div_ppm(cached, ppm) <= cached as int,
{
    let c = cached as int;
    let p = ppm as int;
    assert(0 <= c * p && c * p <= c * 1_000_000) by (nonlinear_arith)
        requires
            0 <= c,
            0 <= p <= 1_000_000,
    ;
    assert(0 <= (c * p + 999_999) / 1_000_000 && (c * p + 999_999) / 1_000_000 <= c)
        by (nonlinear_arith)
        requires
            0 <= c,
            0 <= c * p <= c * 1_000_000,
    ;
}

// ---- Verified slot & arithmetic helpers ----

fn min_u64(a: u64, b: u64) -> (res: u64)
    ensures
        res == spec_min_u64(a, b),
{
    if a <= b { a } else { b }
}

fn max_u64(a: u64, b: u64) -> (res: u64)
    ensures
        res == spec_max_u64(a, b),
{
    if a >= b { a } else { b }
}

#[allow(clippy::manual_div_ceil)]
fn ceil_div_ppm(cached: u64, ppm: u64) -> (res: u64)
    requires
        cached <= MAX_USAGE_FIELD_TOKENS,
        ppm <= CACHE_DISCOUNT_SCALE,
    ensures
        res as int == spec_ceil_div_ppm(cached, ppm),
        res <= cached,
{
    proof {
        lemma_ceil_div_ppm_bounds(cached, ppm);
    }
    let scale = CACHE_DISCOUNT_SCALE as u128;
    let prod: u128 = (cached as u128) * (ppm as u128);
    let q: u128 = (prod + (scale - 1)) / scale;
    q as u64
}

#[verifier::loop_isolation(false)]
fn find_slot(slots: &[Slot], req_id: u64) -> (res: Option<usize>)
    ensures
        match res {
            Some(idx) => idx < slots@.len() && slots@[idx as int].req_id == req_id,
            None => forall|k: int| 0 <= k < slots@.len() ==> slots@[k].req_id != req_id,
        },
{
    let n = slots.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == slots@.len(),
            forall|k: int| 0 <= k < i ==> slots@[k].req_id != req_id,
        decreases n - i,
    {
        if slots[i].req_id == req_id {
            return Some(i);
        }
        i += 1;
    }
    None
}

#[verifier::loop_isolation(false)]
fn replace_slot_at(slots: &[Slot], idx: usize, new_slot: Slot) -> (out: Vec<Slot>)
    requires
        idx < slots@.len(),
        new_slot.req_id == slots@[idx as int].req_id,
    ensures
        out@.len() == slots@.len(),
        out@[idx as int] == new_slot,
        forall|k: int| 0 <= k < slots@.len() && k != idx ==> out@[k] == slots@[k],
        forall|k: int| 0 <= k < out@.len() ==> out@[k].req_id == slots@[k].req_id,
        spec_sum_body(out@)
            == spec_sum_body(slots@) - slots@[idx as int].body_bytes as int
                + new_slot.body_bytes as int,
        spec_sum_reserved(out@)
            == spec_sum_reserved(slots@) - spec_slot_res_est(slots@[idx as int])
                + spec_slot_res_est(new_slot),
        spec_count_reserved(out@)
            == spec_count_reserved(slots@) - spec_slot_res_cnt(slots@[idx as int])
                + spec_slot_res_cnt(new_slot),
        spec_sum_body(out@) >= 0,
        spec_sum_reserved(out@) >= 0,
        spec_count_reserved(out@) >= 0,
        spec_slots_distinct(slots@) ==> spec_slots_distinct(out@),
{
    let n = slots.len();
    let mut out: Vec<Slot> = Vec::new();
    let mut j: usize = 0;
    while j < n
        invariant
            j <= n,
            n == slots@.len(),
            out@.len() == j,
            forall|k: int| 0 <= k < j && k != idx ==> out@[k] == slots@[k],
            j > idx ==> out@[idx as int] == new_slot,
            if j <= idx {
                spec_sum_body(out@) == spec_sum_body(slots@.subrange(0, j as int))
                    && spec_sum_reserved(out@) == spec_sum_reserved(slots@.subrange(0, j as int))
                    && spec_count_reserved(out@) == spec_count_reserved(slots@.subrange(0, j as int))
            } else {
                spec_sum_body(out@)
                    == spec_sum_body(slots@.subrange(0, j as int))
                        - slots@[idx as int].body_bytes as int + new_slot.body_bytes as int
                    && spec_sum_reserved(out@)
                        == spec_sum_reserved(slots@.subrange(0, j as int))
                            - spec_slot_res_est(slots@[idx as int]) + spec_slot_res_est(new_slot)
                    && spec_count_reserved(out@)
                        == spec_count_reserved(slots@.subrange(0, j as int))
                            - spec_slot_res_cnt(slots@[idx as int]) + spec_slot_res_cnt(new_slot)
            },
        decreases n - j,
    {
        let item = if j == idx { new_slot } else { slots[j] };
        proof {
            lemma_sums_prefix_step(slots@, j as int);
            lemma_sums_push(out@, item);
        }
        out.push(item);
        j += 1;
    }
    proof {
        assert(slots@.subrange(0, n as int) =~= slots@);
        lemma_sums_nonneg(out@);
        if spec_slots_distinct(slots@) {
            assert forall|a: int, b: int| 0 <= a < b < out@.len() implies
                (#[trigger] out@[a]).req_id != (#[trigger] out@[b]).req_id by {
                assert(out@[a].req_id == slots@[a].req_id);
                assert(out@[b].req_id == slots@[b].req_id);
                assert(slots@[a].req_id != slots@[b].req_id);
            };
        }
    }
    out
}

#[verifier::loop_isolation(false)]
fn remove_slot_at(slots: &[Slot], idx: usize) -> (out: Vec<Slot>)
    requires
        idx < slots@.len(),
    ensures
        out@.len() == slots@.len() - 1,
        forall|k: int| 0 <= k < idx ==> out@[k] == slots@[k],
        forall|k: int| idx <= k < out@.len() ==> out@[k] == slots@[k + 1],
        spec_sum_body(out@) == spec_sum_body(slots@) - slots@[idx as int].body_bytes as int,
        spec_sum_reserved(out@) == spec_sum_reserved(slots@) - spec_slot_res_est(slots@[idx as int]),
        spec_count_reserved(out@)
            == spec_count_reserved(slots@) - spec_slot_res_cnt(slots@[idx as int]),
        spec_sum_body(out@) >= 0,
        spec_sum_reserved(out@) >= 0,
        spec_count_reserved(out@) >= 0,
        spec_slots_distinct(slots@) ==> spec_slots_distinct(out@)
            && forall|k: int| 0 <= k < out@.len() ==> out@[k].req_id != slots@[idx as int].req_id,
{
    let n = slots.len();
    let mut out: Vec<Slot> = Vec::new();
    let mut j: usize = 0;
    while j < n
        invariant
            j <= n,
            n == slots@.len(),
            if j <= idx {
                out@.len() == j
                    && (forall|k: int| 0 <= k < j ==> out@[k] == slots@[k])
                    && spec_sum_body(out@) == spec_sum_body(slots@.subrange(0, j as int))
                    && spec_sum_reserved(out@) == spec_sum_reserved(slots@.subrange(0, j as int))
                    && spec_count_reserved(out@) == spec_count_reserved(slots@.subrange(0, j as int))
            } else {
                out@.len() == j - 1
                    && (forall|k: int| 0 <= k < idx ==> out@[k] == slots@[k])
                    && (forall|k: int| idx <= k < j - 1 ==> out@[k] == slots@[k + 1])
                    && spec_sum_body(out@)
                        == spec_sum_body(slots@.subrange(0, j as int))
                            - slots@[idx as int].body_bytes as int
                    && spec_sum_reserved(out@)
                        == spec_sum_reserved(slots@.subrange(0, j as int))
                            - spec_slot_res_est(slots@[idx as int])
                    && spec_count_reserved(out@)
                        == spec_count_reserved(slots@.subrange(0, j as int))
                            - spec_slot_res_cnt(slots@[idx as int])
            },
        decreases n - j,
    {
        proof {
            lemma_sums_prefix_step(slots@, j as int);
        }
        if j != idx {
            let item = slots[j];
            proof {
                lemma_sums_push(out@, item);
            }
            out.push(item);
        }
        j += 1;
    }
    proof {
        assert(slots@.subrange(0, n as int) =~= slots@);
        lemma_sums_nonneg(out@);
        if spec_slots_distinct(slots@) {
            assert forall|a: int, b: int| 0 <= a < b < out@.len() implies
                (#[trigger] out@[a]).req_id != (#[trigger] out@[b]).req_id by {
                let sa = if a < idx { a } else { a + 1 };
                let sb = if b < idx { b } else { b + 1 };
                assert(out@[a] == slots@[sa] && out@[b] == slots@[sb]);
                assert(slots@[sa].req_id != slots@[sb].req_id);
            };
            assert forall|k: int| 0 <= k < out@.len() implies
                out@[k].req_id != slots@[idx as int].req_id by {
                let sk = if k < idx { k } else { k + 1 };
                assert(out@[k] == slots@[sk]);
                assert(slots@[sk].req_id != slots@[idx as int].req_id);
            };
        }
    }
    out
}

// ---- BudgetLedger ----

pub struct BudgetLedger {
    cfg: LedgerConfig,
    seq: u64,
    next_req_id: u64,
    settled_charged: u64,
    observed_tokens: u64,
    observed_prompt_tokens: u64,
    observed_output_tokens: u64,
    observed_reasoning_tokens: u64,
    observed_cached_tokens: u64,
    estimated_debit_tokens: u64,
    reserved: u64,
    reserved_calls: u64,
    active_body_bytes: u64,
    in_flight: u64,
    llm_calls: u64,
    attempts: u64,
    tool_calls: u64,
    refusals: u64,
    unmetered_disconnects: u64,
    strikes: u32,
    non_strike_count: u64,
    non_strike_aborted: bool,
    tripwire: TripwireState,
    pause_trigger: Option<PauseTrigger>,
    auth_failed: bool,
    is_final: bool,
    slots: Vec<Slot>,
}

impl BudgetLedger {
    pub closed spec fn spec_cfg(&self) -> LedgerConfig { self.cfg }
    pub closed spec fn spec_seq(&self) -> u64 { self.seq }
    pub closed spec fn spec_next_req_id(&self) -> u64 { self.next_req_id }
    pub closed spec fn spec_settled_charged(&self) -> u64 { self.settled_charged }
    pub closed spec fn spec_observed_tokens(&self) -> u64 { self.observed_tokens }
    pub closed spec fn spec_observed_prompt_tokens(&self) -> u64 { self.observed_prompt_tokens }
    pub closed spec fn spec_observed_output_tokens(&self) -> u64 { self.observed_output_tokens }
    pub closed spec fn spec_observed_reasoning_tokens(&self) -> u64 {
        self.observed_reasoning_tokens
    }
    pub closed spec fn spec_observed_cached_tokens(&self) -> u64 { self.observed_cached_tokens }
    pub closed spec fn spec_estimated_debit_tokens(&self) -> u64 { self.estimated_debit_tokens }
    pub closed spec fn spec_reserved(&self) -> u64 { self.reserved }
    pub closed spec fn spec_reserved_calls(&self) -> u64 { self.reserved_calls }
    pub closed spec fn spec_active_body_bytes(&self) -> u64 { self.active_body_bytes }
    pub closed spec fn spec_in_flight(&self) -> u64 { self.in_flight }
    pub closed spec fn spec_llm_calls(&self) -> u64 { self.llm_calls }
    pub closed spec fn spec_attempts(&self) -> u64 { self.attempts }
    pub closed spec fn spec_tool_calls(&self) -> u64 { self.tool_calls }
    pub closed spec fn spec_refusals(&self) -> u64 { self.refusals }
    pub closed spec fn spec_unmetered_disconnects(&self) -> u64 { self.unmetered_disconnects }
    pub closed spec fn spec_strikes(&self) -> u32 { self.strikes }
    pub closed spec fn spec_non_strike_count(&self) -> u64 { self.non_strike_count }
    pub closed spec fn spec_non_strike_aborted(&self) -> bool { self.non_strike_aborted }
    pub closed spec fn spec_tripwire(&self) -> TripwireState { self.tripwire }
    pub closed spec fn spec_pause_trigger(&self) -> Option<PauseTrigger> { self.pause_trigger }
    pub closed spec fn spec_auth_failed(&self) -> bool { self.auth_failed }
    pub closed spec fn spec_is_final(&self) -> bool { self.is_final }

    pub closed spec fn spec_has_slot(&self, req_id: u64) -> bool {
        exists|i: int| 0 <= i < self.slots@.len() && self.slots@[i].req_id == req_id
    }

    pub closed spec fn spec_has_unreserved_slot(&self, req_id: u64) -> bool {
        exists|i: int|
            0 <= i < self.slots@.len()
                && self.slots@[i].req_id == req_id
                && !self.slots@[i].reserved
    }

    pub closed spec fn spec_has_lease(&self, req_id: u64) -> bool {
        exists|i: int|
            0 <= i < self.slots@.len()
                && self.slots@[i].req_id == req_id
                && self.slots@[i].reserved
    }

    /// Returns `Some((est, attempts_used))` when `req_id` holds an active lease.
    pub closed spec fn spec_lease_info(&self, req_id: u64) -> Option<(u64, u8)> {
        spec_slots_lease_info(self.slots@, req_id)
    }

    pub open spec fn spec_public_invariants(&self) -> bool {
        spec_ledger_config_wf(self.spec_cfg())
            && self.spec_next_req_id() >= 1
            && (forall|id: u64|
                #[trigger] self.spec_has_slot(id) ==> 1 <= id && id < self.spec_next_req_id())
            && (forall|id: u64|
                #[trigger] self.spec_has_lease(id) ==> self.spec_has_slot(id))
            && (forall|id: u64|
                #[trigger] self.spec_has_unreserved_slot(id) ==> self.spec_has_slot(id))
            && (forall|id: u64| match #[trigger] self.spec_lease_info(id) {
                Some((est, att)) => self.spec_has_lease(id)
                    && 1 <= est
                    && est <= MAX_USAGE_FIELD_TOKENS + MAX_OUTPUT_TOKENS
                    && att <= 2,
                None => !self.spec_has_lease(id),
            })
            && self.spec_in_flight() <= MAX_IN_FLIGHT as u64
            && self.spec_active_body_bytes() <= MAX_ACTIVE_BODY_BYTES
            && self.spec_reserved() <= self.spec_cfg().guest_token_limit
            && self.spec_reserved_calls() <= self.spec_in_flight()
            && self.spec_attempts() <= self.spec_cfg().guest_attempt_limit
            && (self.spec_llm_calls() as int) + (self.spec_reserved_calls() as int)
                <= self.spec_cfg().guest_call_limit as int
            && (self.spec_settled_charged() >= self.spec_cfg().guest_token_limit
                ==> self.spec_pause_trigger().is_some())
            && (self.spec_tripwire() == TripwireState::Tripped
                <==> self.spec_strikes() >= self.spec_cfg().tripwire_max_rejects)
            && (self.spec_non_strike_aborted()
                <==> self.spec_non_strike_count() >= self.spec_cfg().non_strike_cap)
            && (self.spec_is_final()
                ==> self.spec_in_flight() == 0
                    && self.spec_reserved_calls() == 0
                    && self.spec_reserved() == 0
                    && self.spec_active_body_bytes() == 0)
    }

    pub closed spec fn wf(&self) -> bool {
        spec_ledger_config_wf(self.cfg)
            && self.next_req_id >= 1
            && self.slots@.len() <= MAX_IN_FLIGHT
            && self.in_flight as int == self.slots@.len() as int
            && spec_slots_distinct(self.slots@)
            && (forall|i: int|
                0 <= i < self.slots@.len() ==> spec_slot_wf(#[trigger] self.slots@[i], self.next_req_id))
            && self.active_body_bytes as int == spec_sum_body(self.slots@)
            && self.active_body_bytes <= MAX_ACTIVE_BODY_BYTES
            && self.reserved as int == spec_sum_reserved(self.slots@)
            && self.reserved <= self.cfg.guest_token_limit
            && self.reserved_calls as int == spec_count_reserved(self.slots@)
            && self.reserved_calls <= self.in_flight
            && (self.llm_calls as int) + (self.reserved_calls as int)
                <= self.cfg.guest_call_limit as int
            && self.attempts <= self.cfg.guest_attempt_limit
            && (self.observed_tokens as int) + (self.estimated_debit_tokens as int)
                <= (self.llm_calls as int) * 4_000_000_000
            && (self.settled_charged as int)
                <= (self.observed_tokens as int) + (self.estimated_debit_tokens as int)
            && self.observed_cached_tokens <= self.observed_prompt_tokens
            && self.observed_prompt_tokens <= self.observed_tokens
            && self.observed_output_tokens <= self.observed_tokens
            && (self.observed_reasoning_tokens as int) <= (self.llm_calls as int) * 1_000_000_000
            && (self.tool_calls as int) <= (self.llm_calls as int) * 4_294_967_295
            && self.refusals <= self.llm_calls
            && self.unmetered_disconnects <= self.llm_calls
            && self.strikes <= self.cfg.tripwire_max_rejects
            && (self.tripwire == TripwireState::Tripped
                <==> self.strikes >= self.cfg.tripwire_max_rejects)
            && (self.non_strike_aborted <==> self.non_strike_count >= self.cfg.non_strike_cap)
            && (self.settled_charged >= self.cfg.guest_token_limit ==> self.pause_trigger.is_some())
            && (self.is_final
                ==> self.in_flight == 0
                    && self.reserved_calls == 0
                    && self.reserved == 0
                    && self.active_body_bytes == 0)
    }

    pub proof fn lemma_wf_implies_public_invariants(&self)
        requires
            self.wf(),
        ensures
            self.spec_public_invariants(),
    {
        assert forall|id: u64| #[trigger] self.spec_has_slot(id)
            implies 1 <= id && id < self.spec_next_req_id() by {
            let i = choose|i: int| 0 <= i < self.slots@.len() && self.slots@[i].req_id == id;
            assert(spec_slot_wf(self.slots@[i], self.next_req_id));
        };
        assert forall|id: u64| #[trigger] self.spec_has_lease(id)
            implies self.spec_has_slot(id) by {
            let i = choose|i: int|
                0 <= i < self.slots@.len()
                    && self.slots@[i].req_id == id
                    && self.slots@[i].reserved;
            assert(self.slots@[i].req_id == id);
        };
        assert forall|id: u64| #[trigger] self.spec_has_unreserved_slot(id)
            implies self.spec_has_slot(id) by {
            let i = choose|i: int|
                0 <= i < self.slots@.len()
                    && self.slots@[i].req_id == id
                    && !self.slots@[i].reserved;
            assert(self.slots@[i].req_id == id);
        };
        assert forall|id: u64| match #[trigger] self.spec_lease_info(id) {
            Some((est, att)) => self.spec_has_lease(id)
                && 1 <= est
                && est <= MAX_USAGE_FIELD_TOKENS + MAX_OUTPUT_TOKENS
                && att <= 2,
            None => !self.spec_has_lease(id),
        } by {
            lemma_slots_lease_info_spec(self.slots@, id);
            if let Some((est, att)) = self.spec_lease_info(id) {
                let i = choose|i: int|
                    0 <= i < self.slots@.len()
                        && self.slots@[i].req_id == id
                        && self.slots@[i].reserved
                        && self.slots@[i].est == est
                        && self.slots@[i].attempts_used == att;
                assert(spec_slot_wf(self.slots@[i], self.next_req_id));
            }
        };
    }

    #[allow(clippy::implicit_saturating_add)]
    fn bump_seq(&mut self)
        ensures
            final(self).seq == if old(self).seq < u64::MAX { (old(self).seq + 1) as u64 } else { u64::MAX },
            final(self).cfg == old(self).cfg,
            final(self).next_req_id == old(self).next_req_id,
            final(self).settled_charged == old(self).settled_charged,
            final(self).observed_tokens == old(self).observed_tokens,
            final(self).observed_prompt_tokens == old(self).observed_prompt_tokens,
            final(self).observed_output_tokens == old(self).observed_output_tokens,
            final(self).observed_reasoning_tokens == old(self).observed_reasoning_tokens,
            final(self).observed_cached_tokens == old(self).observed_cached_tokens,
            final(self).estimated_debit_tokens == old(self).estimated_debit_tokens,
            final(self).reserved == old(self).reserved,
            final(self).reserved_calls == old(self).reserved_calls,
            final(self).active_body_bytes == old(self).active_body_bytes,
            final(self).in_flight == old(self).in_flight,
            final(self).llm_calls == old(self).llm_calls,
            final(self).attempts == old(self).attempts,
            final(self).tool_calls == old(self).tool_calls,
            final(self).refusals == old(self).refusals,
            final(self).unmetered_disconnects == old(self).unmetered_disconnects,
            final(self).strikes == old(self).strikes,
            final(self).non_strike_count == old(self).non_strike_count,
            final(self).non_strike_aborted == old(self).non_strike_aborted,
            final(self).tripwire == old(self).tripwire,
            final(self).pause_trigger == old(self).pause_trigger,
            final(self).auth_failed == old(self).auth_failed,
            final(self).is_final == old(self).is_final,
            final(self).slots == old(self).slots,
    {
        if self.seq < u64::MAX {
            self.seq += 1;
        }
    }

    pub fn new(cfg: LedgerConfig) -> (res: Result<BudgetLedger, ConfigError>)
        ensures
            match res {
                Ok(l) => l.wf()
                    && l.spec_cfg() == cfg
                    && l.spec_seq() == 0
                    && l.spec_next_req_id() == 1
                    && l.spec_tripwire() == TripwireState::Disarmed
                    && l.spec_settled_charged() == 0
                    && l.spec_reserved() == 0
                    && l.spec_in_flight() == 0
                    && l.spec_active_body_bytes() == 0
                    && l.spec_llm_calls() == 0
                    && l.spec_attempts() == 0
                    && l.spec_strikes() == 0
                    && !l.spec_non_strike_aborted()
                    && l.spec_pause_trigger().is_none()
                    && !l.spec_auth_failed()
                    && !l.spec_is_final(),
                Err(_) => !spec_ledger_config_wf(cfg),
            },
    {
        if cfg.cache_discount_ppm > CACHE_DISCOUNT_SCALE {
            return Err(ConfigError::InvalidCacheDiscount);
        }
        if cfg.deadline_ms == 0 || cfg.deadline_ms > MAX_TIMEOUT_MS {
            return Err(ConfigError::InvalidTimeout);
        }
        if cfg.guest_token_limit == 0
            || cfg.guest_token_limit > MAX_TOKEN_LIMIT
            || cfg.guest_call_limit == 0
            || cfg.guest_call_limit > MAX_CALL_LIMIT
            || cfg.guest_attempt_limit < cfg.guest_call_limit
            || cfg.guest_attempt_limit > MAX_ATTEMPT_LIMIT
            || cfg.tripwire_max_rejects == 0
            || cfg.tripwire_max_rejects > MAX_TRIPWIRE_REJECTS
            || cfg.non_strike_cap == 0
            || cfg.non_strike_cap > MAX_NON_STRIKE_CAP
        {
            return Err(ConfigError::InvalidLimit);
        }
        Ok(BudgetLedger {
            cfg,
            seq: 0,
            next_req_id: 1,
            settled_charged: 0,
            observed_tokens: 0,
            observed_prompt_tokens: 0,
            observed_output_tokens: 0,
            observed_reasoning_tokens: 0,
            observed_cached_tokens: 0,
            estimated_debit_tokens: 0,
            reserved: 0,
            reserved_calls: 0,
            active_body_bytes: 0,
            in_flight: 0,
            llm_calls: 0,
            attempts: 0,
            tool_calls: 0,
            refusals: 0,
            unmetered_disconnects: 0,
            strikes: 0,
            non_strike_count: 0,
            non_strike_aborted: false,
            tripwire: TripwireState::Disarmed,
            pause_trigger: None,
            auth_failed: false,
            is_final: false,
            slots: Vec::new(),
        })
    }

    pub fn arm(&mut self) -> (res: ControlEvent)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            spec_slots_kept(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            (final(self).spec_tripwire(), res) == spec_arm_step(old(self).spec_tripwire()),
            spec_tripwire_rank(final(self).spec_tripwire()) >= spec_tripwire_rank(old(self).spec_tripwire()),
            final(self).spec_seq() >= old(self).spec_seq(),
    {
        match self.tripwire {
            TripwireState::Disarmed => {
                self.tripwire = TripwireState::Armed;
                self.bump_seq();
                ControlEvent::Armed
            }
            TripwireState::Armed | TripwireState::Tripped => ControlEvent::None,
        }
    }

    pub fn tripwire_state(&self) -> (res: TripwireState)
        ensures
            res == self.spec_tripwire(),
    {
        self.tripwire
    }

    pub fn check_deadline(&mut self, now_ms: u64) -> (res: ControlEvent)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            spec_slots_kept(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_seq() >= old(self).spec_seq(),
            old(self).spec_pause_trigger().is_some()
                ==> final(self).spec_pause_trigger() == old(self).spec_pause_trigger()
                    && res == ControlEvent::None,
            now_ms >= old(self).spec_cfg().deadline_ms && old(self).spec_pause_trigger().is_none()
                ==> final(self).spec_pause_trigger() == Some(PauseTrigger::WallClock)
                    && res == ControlEvent::Paused(PauseTrigger::WallClock),
            now_ms < old(self).spec_cfg().deadline_ms
                ==> final(self).spec_pause_trigger() == old(self).spec_pause_trigger()
                    && res == ControlEvent::None,
    {
        if now_ms >= self.cfg.deadline_ms && self.pause_trigger.is_none() {
            self.pause_trigger = Some(PauseTrigger::WallClock);
            self.bump_seq();
            ControlEvent::Paused(PauseTrigger::WallClock)
        } else {
            ControlEvent::None
        }
    }

    pub fn latch_auth_failed(&mut self) -> (res: ControlEvent)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            spec_slots_kept(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_auth_failed(),
            final(self).spec_seq() >= old(self).spec_seq(),
            res == if old(self).spec_auth_failed() {
                ControlEvent::None
            } else {
                ControlEvent::AuthFail
            },
    {
        if !self.auth_failed {
            self.auth_failed = true;
            self.bump_seq();
            ControlEvent::AuthFail
        } else {
            ControlEvent::None
        }
    }

    #[allow(clippy::implicit_saturating_add)]
    pub fn record_non_strike(&mut self, kind: NonStrikeKind) -> (res: ControlEvent)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            spec_slots_kept(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_strikes() == old(self).spec_strikes(),
            final(self).spec_tripwire() == old(self).spec_tripwire(),
            final(self).spec_non_strike_count() == if old(self).spec_non_strike_count() < u64::MAX {
                (old(self).spec_non_strike_count() + 1) as u64
            } else {
                u64::MAX
            },
            final(self).spec_seq() >= old(self).spec_seq(),
            res == ControlEvent::None || res == ControlEvent::AbortNonStrikeCap,
            res == ControlEvent::AbortNonStrikeCap
                <==> (!old(self).spec_non_strike_aborted() && final(self).spec_non_strike_aborted()),
    {
        let _ = kind;
        if self.non_strike_count < u64::MAX {
            self.non_strike_count += 1;
        }
        if !self.non_strike_aborted && self.non_strike_count >= self.cfg.non_strike_cap {
            self.non_strike_aborted = true;
            self.bump_seq();
            ControlEvent::AbortNonStrikeCap
        } else {
            ControlEvent::None
        }
    }

    pub fn record_reject(&mut self, reason: RejectReason) -> (res: ControlEvent)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            spec_slots_kept(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            (final(self).spec_tripwire(), final(self).spec_strikes()) == spec_reject_tripwire_step(
                old(self).spec_tripwire(),
                old(self).spec_strikes(),
                old(self).spec_cfg().tripwire_max_rejects,
                reason,
            ),
            spec_tripwire_rank(final(self).spec_tripwire()) >= spec_tripwire_rank(old(self).spec_tripwire()),
            if !spec_is_strike(reason) || old(self).spec_tripwire() == TripwireState::Disarmed {
                final(self).spec_strikes() == old(self).spec_strikes()
                    && final(self).spec_non_strike_count() == (
                        if old(self).spec_non_strike_count() < u64::MAX {
                            (old(self).spec_non_strike_count() + 1) as u64
                        } else {
                            u64::MAX
                        }
                    )
                    && (res == ControlEvent::None || res == ControlEvent::AbortNonStrikeCap)
                    && (res == ControlEvent::AbortNonStrikeCap
                        <==> (!old(self).spec_non_strike_aborted()
                            && final(self).spec_non_strike_aborted()))
            } else {
                final(self).spec_non_strike_count() == old(self).spec_non_strike_count()
                    && (res == ControlEvent::None || res == ControlEvent::Tripwire)
            },
            final(self).spec_seq() >= old(self).spec_seq(),
            res == ControlEvent::Tripwire
                <==> (old(self).spec_tripwire() == TripwireState::Armed
                    && final(self).spec_tripwire() == TripwireState::Tripped),
    {
        if !reason.is_strike() {
            return self.record_non_strike(NonStrikeKind::InputTokenCap);
        }
        match self.tripwire {
            TripwireState::Disarmed => self.record_non_strike(NonStrikeKind::Disarmed),
            TripwireState::Tripped => ControlEvent::None,
            TripwireState::Armed => {
                self.strikes += 1;
                if self.strikes >= self.cfg.tripwire_max_rejects {
                    self.tripwire = TripwireState::Tripped;
                    self.bump_seq();
                    ControlEvent::Tripwire
                } else {
                    ControlEvent::None
                }
            }
        }
    }

    /// Reserves `in_flight` (+1) and `active_body_bytes` (+content_length) BEFORE body read.
    pub fn acquire_slot(&mut self, content_length: u64, now_ms: u64) -> (res: Result<u64, AdmitDeny>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            final(self).spec_seq() >= old(self).spec_seq(),
            final(self).spec_strikes() == old(self).spec_strikes(),
            final(self).spec_reserved() == old(self).spec_reserved(),
            final(self).spec_reserved_calls() == old(self).spec_reserved_calls(),
            final(self).spec_attempts() == old(self).spec_attempts(),
            match res {
                Ok(req_id) => old(self).spec_tripwire() == TripwireState::Armed
                    && !old(self).spec_auth_failed()
                    && old(self).spec_pause_trigger().is_none()
                    && now_ms < old(self).spec_cfg().deadline_ms
                    && !old(self).spec_is_final()
                    && !old(self).spec_non_strike_aborted()
                    && req_id == old(self).spec_next_req_id()
                    && final(self).spec_next_req_id() == old(self).spec_next_req_id() + 1
                    && !old(self).spec_has_slot(req_id)
                    && final(self).spec_has_unreserved_slot(req_id)
                    && final(self).spec_lease_info(req_id).is_none()
                    && spec_slots_kept_except(old(self), final(self), req_id)
                    && final(self).spec_in_flight() == old(self).spec_in_flight() + 1
                    && final(self).spec_active_body_bytes()
                        == old(self).spec_active_body_bytes() + content_length,
                Err(deny) => final(self).spec_next_req_id() == old(self).spec_next_req_id()
                    && spec_slots_kept(old(self), final(self))
                    && spec_deny_pause_ok(old(self), final(self), deny),
            },
    {
        match self.tripwire {
            TripwireState::Disarmed => return Err(AdmitDeny::Disarmed),
            TripwireState::Tripped => return Err(AdmitDeny::Tripped),
            TripwireState::Armed => {}
        }
        if self.auth_failed {
            return Err(AdmitDeny::AuthFailed);
        }
        if let Some(trigger) = self.pause_trigger {
            return Err(AdmitDeny::Paused { trigger, newly_latched: false });
        }
        if now_ms >= self.cfg.deadline_ms {
            self.pause_trigger = Some(PauseTrigger::WallClock);
            self.bump_seq();
            return Err(AdmitDeny::Paused {
                trigger: PauseTrigger::WallClock,
                newly_latched: true,
            });
        }
        if self.is_final || self.non_strike_aborted {
            return Err(AdmitDeny::Busy);
        }
        if content_length > MAX_BODY_BYTES as u64 {
            return Err(AdmitDeny::Busy);
        }
        if self.slots.len() >= MAX_IN_FLIGHT {
            return Err(AdmitDeny::Busy);
        }
        if (self.active_body_bytes as u128) + (content_length as u128)
            > MAX_ACTIVE_BODY_BYTES as u128
        {
            return Err(AdmitDeny::Busy);
        }
        if self.next_req_id == u64::MAX {
            return Err(AdmitDeny::Busy);
        }
        let req_id = self.next_req_id;
        let new_slot = Slot {
            req_id,
            body_bytes: content_length,
            reserved: false,
            est: 0,
            attempts_used: 0,
        };
        proof {
            lemma_sums_push(self.slots@, new_slot);
            assert forall|k: int| 0 <= k < self.slots@.len() implies
                self.slots@[k].req_id < req_id by {};
        }
        self.next_req_id += 1;
        self.slots.push(new_slot);
        self.in_flight += 1;
        self.active_body_bytes += content_length;
        proof {
            lemma_slots_kept_except_push(old(self), self, new_slot);
            lemma_slots_lease_info_at(self.slots@, old(self).slots@.len() as int);
            assert forall|id: u64| #[trigger] self.spec_has_slot(id)
                implies old(self).spec_has_slot(id) || id >= old(self).spec_next_req_id() by {
                if id != req_id {
                    assert(self.spec_has_slot(id) == old(self).spec_has_slot(id));
                }
            };
        }
        Ok(req_id)
    }

    /// Releases `active_body_bytes` for `req_id` while keeping `in_flight` held (idempotent).
    pub fn release_body(&mut self, req_id: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_in_flight() == old(self).spec_in_flight(),
            final(self).spec_reserved() == old(self).spec_reserved(),
            final(self).spec_reserved_calls() == old(self).spec_reserved_calls(),
            final(self).spec_active_body_bytes() <= old(self).spec_active_body_bytes(),
            final(self).spec_has_lease(req_id) == old(self).spec_has_lease(req_id),
            final(self).spec_lease_info(req_id) == old(self).spec_lease_info(req_id),
            spec_slots_kept_except(old(self), final(self), req_id),
    {
        let idx = match find_slot(self.slots.as_slice(), req_id) {
            Some(i) => i,
            None => return,
        };
        let s = self.slots[idx];
        if s.body_bytes == 0 {
            return;
        }
        let updated = Slot {
            req_id: s.req_id,
            body_bytes: 0,
            reserved: s.reserved,
            est: s.est,
            attempts_used: s.attempts_used,
        };
        let next_slots = replace_slot_at(self.slots.as_slice(), idx, updated);
        self.active_body_bytes -= s.body_bytes;
        self.slots = next_slots;
        proof {
            lemma_slots_kept_except_replace(old(self), self, idx as int, updated);
            lemma_slots_lease_info_at(old(self).slots@, idx as int);
            lemma_slots_lease_info_at(self.slots@, idx as int);
            assert forall|id: u64| #[trigger] self.spec_has_slot(id)
                implies old(self).spec_has_slot(id) by {
                let i = choose|i: int| 0 <= i < self.slots@.len() && self.slots@[i].req_id == id;
                assert(old(self).slots@[i].req_id == id);
            };
        }
    }

    /// Releases an unreserved slot (both `active_body_bytes` and `in_flight`; idempotent).
    pub fn release_unreserved(&mut self, req_id: u64)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_reserved() == old(self).spec_reserved(),
            final(self).spec_reserved_calls() == old(self).spec_reserved_calls(),
            final(self).spec_settled_charged() == old(self).spec_settled_charged(),
            final(self).spec_llm_calls() == old(self).spec_llm_calls(),
            old(self).spec_has_unreserved_slot(req_id)
                ==> final(self).spec_in_flight() == old(self).spec_in_flight() - 1
                    && !final(self).spec_has_slot(req_id)
                    && final(self).spec_lease_info(req_id).is_none()
                    && req_id < final(self).spec_next_req_id()
                    && spec_slots_kept_except(old(self), final(self), req_id),
            !old(self).spec_has_unreserved_slot(req_id)
                ==> spec_slots_kept(old(self), final(self)),
    {
        let idx = match find_slot(self.slots.as_slice(), req_id) {
            Some(i) => i,
            None => return,
        };
        let s = self.slots[idx];
        if s.reserved {
            return;
        }
        let next_slots = remove_slot_at(self.slots.as_slice(), idx);
        proof {
            lemma_sums_nonneg(next_slots@);
            assert forall|k: int| 0 <= k < next_slots@.len() implies
                spec_slot_wf(#[trigger] next_slots@[k], self.next_req_id) by {
                let sk = if k < idx { k } else { k + 1 };
                assert(next_slots@[k] == self.slots@[sk]);
            };
        }
        self.active_body_bytes -= s.body_bytes;
        self.in_flight -= 1;
        self.slots = next_slots;
        proof {
            assert(spec_slot_wf(old(self).slots@[idx as int], old(self).next_req_id));
            lemma_slots_kept_except_remove(old(self), self, idx as int);
            lemma_slots_lease_info_none(self.slots@, req_id);
            assert forall|id: u64| #[trigger] self.spec_has_slot(id)
                implies old(self).spec_has_slot(id) by {
                let i = choose|i: int| 0 <= i < self.slots@.len() && self.slots@[i].req_id == id;
                let si = if i < idx { i } else { i + 1 };
                assert(old(self).slots@[si].req_id == id);
            };
        }
    }

    /// Upgrades an unreserved slot into an `OpenLease` (adds `reserved` + `reserved_calls`).
    ///
    /// Bound note (`est_input` vs `fwd_uds` wire cap): this method rejects
    /// `est_input > MAX_USAGE_FIELD_TOKENS` (`1_000_000_000`) and adds `eff_out`
    /// in `1..=MAX_OUTPUT_TOKENS` (`65_536`), so `r.est` may reach
    /// `MAX_USAGE_FIELD_TOKENS + MAX_OUTPUT_TOKENS` (`1_000_065_536`, still
    /// `< MAX_SETTLE_TOTAL_TOKENS`). The `fwd_uds` wire header and
    /// `llm_forwarder.py` cap the *sum* `est_tokens` at
    /// `1..=MAX_USAGE_FIELD_TOKENS`: any caller with
    /// `est_input <= MAX_USAGE_FIELD_TOKENS - MAX_OUTPUT_TOKENS` (including the
    /// bounded v1 codec over `<= MAX_BODY_BYTES` bodies) satisfies
    /// `r.est <= MAX_USAGE_FIELD_TOKENS`, and
    /// `gatekeeper_transport::fwd_proto::encode_request_header` also enforces
    /// `1..=MAX_USAGE_FIELD_TOKENS` pre-send (rolling back before `connect`).
    pub fn reserve_call(
        &mut self,
        req_id: u64,
        est_input: u64,
        req_out: u64,
        now_ms: u64,
    ) -> (res: Result<Reservation, AdmitDeny>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_seq() >= old(self).spec_seq(),
            final(self).spec_in_flight() == old(self).spec_in_flight(),
            final(self).spec_active_body_bytes() == old(self).spec_active_body_bytes(),
            final(self).spec_settled_charged() == old(self).spec_settled_charged(),
            final(self).spec_llm_calls() == old(self).spec_llm_calls(),
            final(self).spec_attempts() == old(self).spec_attempts(),
            final(self).spec_strikes() == old(self).spec_strikes(),
            !old(self).spec_has_unreserved_slot(req_id) ==> res == Err(AdmitDeny::InvalidSlot),
            old(self).spec_has_unreserved_slot(req_id) ==> res == spec_reserve_decision(
                old(self).spec_cfg(),
                old(self).spec_tripwire(),
                old(self).spec_auth_failed(),
                old(self).spec_pause_trigger(),
                old(self).spec_is_final() || old(self).spec_non_strike_aborted(),
                old(self).spec_settled_charged(),
                old(self).spec_reserved(),
                old(self).spec_llm_calls(),
                old(self).spec_reserved_calls(),
                old(self).spec_attempts(),
                req_id,
                est_input,
                req_out,
                now_ms,
            ),
            match res {
                Ok(r) => old(self).spec_tripwire() == TripwireState::Armed
                    && !old(self).spec_auth_failed()
                    && old(self).spec_pause_trigger().is_none()
                    && 1 <= r.eff_out <= MAX_OUTPUT_TOKENS
                    && r.est as int == est_input as int + r.eff_out as int
                    && 1 <= r.est
                    && r.est as int <= (MAX_USAGE_FIELD_TOKENS as int) + (MAX_OUTPUT_TOKENS as int)
                    && (est_input as int
                        <= (MAX_USAGE_FIELD_TOKENS as int) - (MAX_OUTPUT_TOKENS as int)
                        ==> r.est <= MAX_USAGE_FIELD_TOKENS)
                    && (old(self).spec_settled_charged() as int)
                        + (old(self).spec_reserved() as int)
                        + (r.est as int)
                        <= old(self).spec_cfg().guest_token_limit as int
                    && final(self).spec_reserved() as int == old(self).spec_reserved() as int + r.est as int
                    && final(self).spec_reserved_calls() == old(self).spec_reserved_calls() + 1
                    && final(self).spec_has_lease(req_id)
                    && final(self).spec_lease_info(req_id) == Some((r.est, 0u8))
                    && spec_slots_kept_except(old(self), final(self), req_id),
                Err(deny) => spec_slots_kept(old(self), final(self))
                    && spec_deny_pause_ok(old(self), final(self), deny),
            },
    {
        let idx = match find_slot(self.slots.as_slice(), req_id) {
            Some(i) => i,
            None => return Err(AdmitDeny::InvalidSlot),
        };
        let s = self.slots[idx];
        if s.reserved {
            return Err(AdmitDeny::InvalidSlot);
        }
        match self.tripwire {
            TripwireState::Disarmed => return Err(AdmitDeny::Disarmed),
            TripwireState::Tripped => return Err(AdmitDeny::Tripped),
            TripwireState::Armed => {}
        }
        if self.auth_failed {
            return Err(AdmitDeny::AuthFailed);
        }
        if let Some(trigger) = self.pause_trigger {
            return Err(AdmitDeny::Paused { trigger, newly_latched: false });
        }
        if now_ms >= self.cfg.deadline_ms {
            self.pause_trigger = Some(PauseTrigger::WallClock);
            self.bump_seq();
            return Err(AdmitDeny::Paused {
                trigger: PauseTrigger::WallClock,
                newly_latched: true,
            });
        }
        if self.is_final || self.non_strike_aborted {
            return Err(AdmitDeny::Busy);
        }
        if self.attempts >= self.cfg.guest_attempt_limit {
            self.pause_trigger = Some(PauseTrigger::AttemptLimit);
            self.bump_seq();
            return Err(AdmitDeny::Paused {
                trigger: PauseTrigger::AttemptLimit,
                newly_latched: true,
            });
        }
        if (self.llm_calls as u128) + (self.reserved_calls as u128)
            >= self.cfg.guest_call_limit as u128
        {
            if self.reserved_calls > 0 {
                return Err(AdmitDeny::Busy);
            }
            self.pause_trigger = Some(PauseTrigger::LlmCallsLimit);
            self.bump_seq();
            return Err(AdmitDeny::Paused {
                trigger: PauseTrigger::LlmCallsLimit,
                newly_latched: true,
            });
        }
        if est_input > MAX_USAGE_FIELD_TOKENS {
            self.pause_trigger = Some(PauseTrigger::TokenBudget);
            self.bump_seq();
            return Err(AdmitDeny::Paused {
                trigger: PauseTrigger::TokenBudget,
                newly_latched: true,
            });
        }

        let used: u128 = (self.settled_charged as u128) + (self.reserved as u128);
        let limit: u128 = self.cfg.guest_token_limit as u128;
        let rem: u64 = if used >= limit { 0 } else { (limit - used) as u64 };
        let clamped_out: u64 = if req_out == 0 || req_out > MAX_OUTPUT_TOKENS {
            MAX_OUTPUT_TOKENS
        } else {
            req_out
        };
        let need_full: u128 = (est_input as u128) + (clamped_out as u128);
        let need_min: u128 = (est_input as u128) + (MIN_OUTPUT_TOKENS as u128);
        let (eff_out, est): (u64, u64) = if (rem as u128) >= need_full {
            (clamped_out, est_input + clamped_out)
        } else if self.reserved > 0 {
            return Err(AdmitDeny::Busy);
        } else if (rem as u128) >= need_min {
            (rem - est_input, rem)
        } else {
            self.pause_trigger = Some(PauseTrigger::TokenBudget);
            self.bump_seq();
            return Err(AdmitDeny::Paused {
                trigger: PauseTrigger::TokenBudget,
                newly_latched: true,
            });
        };

        let updated = Slot {
            req_id: s.req_id,
            body_bytes: s.body_bytes,
            reserved: true,
            est,
            attempts_used: 0,
        };
        let next_slots = replace_slot_at(self.slots.as_slice(), idx, updated);
        proof {
            lemma_sums_nonneg(next_slots@);
        }
        self.slots = next_slots;
        self.reserved += est;
        self.reserved_calls += 1;
        self.bump_seq();
        proof {
            lemma_slots_kept_except_replace(old(self), self, idx as int, updated);
            lemma_slots_lease_info_at(self.slots@, idx as int);
            assert forall|id: u64| #[trigger] self.spec_has_slot(id)
                implies old(self).spec_has_slot(id) by {
                let i = choose|i: int| 0 <= i < self.slots@.len() && self.slots@[i].req_id == id;
                assert(old(self).slots@[i].req_id == id);
            };
        }
        Ok(Reservation { req_id, eff_out, est })
    }

    /// Rolls back a reserved slot BEFORE `connect(fwd_uds)` (0 tok, 0 calls; releases body + slot).
    pub fn rollback_reservation(&mut self, req_id: u64) -> (res: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_seq() >= old(self).spec_seq(),
            final(self).spec_settled_charged() == old(self).spec_settled_charged(),
            final(self).spec_llm_calls() == old(self).spec_llm_calls(),
            final(self).spec_attempts() == old(self).spec_attempts(),
            spec_slots_kept_except(old(self), final(self), req_id),
            res <==> match old(self).spec_lease_info(req_id) {
                Some((_, att)) => att == 0,
                None => false,
            },
            res ==> old(self).spec_has_lease(req_id)
                && !final(self).spec_has_slot(req_id)
                && final(self).spec_lease_info(req_id).is_none()
                && req_id < final(self).spec_next_req_id()
                && final(self).spec_in_flight() == old(self).spec_in_flight() - 1
                && final(self).spec_reserved_calls() == old(self).spec_reserved_calls() - 1
                && final(self).spec_reserved() < old(self).spec_reserved()
                && match old(self).spec_lease_info(req_id) {
                    Some((est, att)) => att == 0
                        && final(self).spec_reserved() as int
                            == old(self).spec_reserved() as int - est as int,
                    None => false,
                },
            !res ==> spec_slots_kept(old(self), final(self)),
    {
        let idx = match find_slot(self.slots.as_slice(), req_id) {
            Some(i) => i,
            None => {
                proof {
                    lemma_slots_lease_info_none(self.slots@, req_id);
                }
                return false;
            }
        };
        let s = self.slots[idx];
        proof {
            lemma_slots_lease_info_at(self.slots@, idx as int);
        }
        if !s.reserved || s.attempts_used > 0 {
            return false;
        }
        let next_slots = remove_slot_at(self.slots.as_slice(), idx);
        proof {
            lemma_sums_nonneg(next_slots@);
            assert forall|k: int| 0 <= k < next_slots@.len() implies
                spec_slot_wf(#[trigger] next_slots@[k], self.next_req_id) by {
                let sk = if k < idx { k } else { k + 1 };
                assert(next_slots@[k] == self.slots@[sk]);
            };
        }
        self.reserved -= s.est;
        self.reserved_calls -= 1;
        self.active_body_bytes -= s.body_bytes;
        self.in_flight -= 1;
        self.slots = next_slots;
        self.bump_seq();
        proof {
            assert(spec_slot_wf(old(self).slots@[idx as int], old(self).next_req_id));
            lemma_slots_kept_except_remove(old(self), self, idx as int);
            lemma_slots_lease_info_none(self.slots@, req_id);
            assert forall|id: u64| #[trigger] self.spec_has_slot(id)
                implies old(self).spec_has_slot(id) by {
                let i = choose|i: int| 0 <= i < self.slots@.len() && self.slots@[i].req_id == id;
                let si = if i < idx { i } else { i + 1 };
                assert(old(self).slots@[si].req_id == id);
            };
        }
        true
    }

    /// Debits `attempts += 1` right before `connect(fwd_uds)` (at most 1 retry when `retryable_401`).
    pub fn begin_attempt(
        &mut self,
        req_id: u64,
        is_retry: bool,
        retryable_401: bool,
        now_ms: u64,
    ) -> (res: Result<u8, AdmitDeny>)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_seq() >= old(self).spec_seq(),
            final(self).spec_in_flight() == old(self).spec_in_flight(),
            final(self).spec_reserved() == old(self).spec_reserved(),
            final(self).spec_reserved_calls() == old(self).spec_reserved_calls(),
            final(self).spec_active_body_bytes() == old(self).spec_active_body_bytes(),
            match res {
                Ok(n) => old(self).spec_has_lease(req_id)
                    && old(self).spec_tripwire() == TripwireState::Armed
                    && !old(self).spec_auth_failed()
                    && old(self).spec_pause_trigger().is_none()
                    && now_ms < old(self).spec_cfg().deadline_ms
                    && !old(self).spec_is_final()
                    && !old(self).spec_non_strike_aborted()
                    && final(self).spec_attempts() == old(self).spec_attempts() + 1
                    && (if is_retry { retryable_401 && n == 2 } else { n == 1 })
                    && spec_slots_kept_except(old(self), final(self), req_id)
                    && match old(self).spec_lease_info(req_id) {
                        Some((est, prev_att)) =>
                            (if is_retry { prev_att == 1 } else { prev_att == 0 })
                                && final(self).spec_lease_info(req_id) == Some((est, n)),
                        None => false,
                    },
                Err(deny) => final(self).spec_attempts() == old(self).spec_attempts()
                    && spec_slots_kept(old(self), final(self))
                    && spec_deny_pause_ok(old(self), final(self), deny),
            },
    {
        let idx = match find_slot(self.slots.as_slice(), req_id) {
            Some(i) => i,
            None => return Err(AdmitDeny::InvalidSlot),
        };
        let s = self.slots[idx];
        if !s.reserved {
            return Err(AdmitDeny::InvalidSlot);
        }
        match self.tripwire {
            TripwireState::Disarmed => return Err(AdmitDeny::Disarmed),
            TripwireState::Tripped => return Err(AdmitDeny::Tripped),
            TripwireState::Armed => {}
        }
        if self.auth_failed {
            return Err(AdmitDeny::AuthFailed);
        }
        if let Some(trigger) = self.pause_trigger {
            return Err(AdmitDeny::Paused { trigger, newly_latched: false });
        }
        if now_ms >= self.cfg.deadline_ms {
            self.pause_trigger = Some(PauseTrigger::WallClock);
            self.bump_seq();
            return Err(AdmitDeny::Paused {
                trigger: PauseTrigger::WallClock,
                newly_latched: true,
            });
        }
        if self.is_final || self.non_strike_aborted {
            return Err(AdmitDeny::Busy);
        }
        if is_retry {
            if !retryable_401 || s.attempts_used != 1 {
                return Err(AdmitDeny::RetryNotAllowed);
            }
        } else if s.attempts_used != 0 {
            return Err(AdmitDeny::RetryNotAllowed);
        }
        if self.attempts >= self.cfg.guest_attempt_limit {
            self.pause_trigger = Some(PauseTrigger::AttemptLimit);
            self.bump_seq();
            return Err(AdmitDeny::Paused {
                trigger: PauseTrigger::AttemptLimit,
                newly_latched: true,
            });
        }
        let next_attempt = s.attempts_used + 1;
        let updated = Slot {
            req_id: s.req_id,
            body_bytes: s.body_bytes,
            reserved: true,
            est: s.est,
            attempts_used: next_attempt,
        };
        let next_slots = replace_slot_at(self.slots.as_slice(), idx, updated);
        self.slots = next_slots;
        self.attempts += 1;
        self.bump_seq();
        proof {
            lemma_slots_kept_except_replace(old(self), self, idx as int, updated);
            lemma_slots_lease_info_at(old(self).slots@, idx as int);
            lemma_slots_lease_info_at(self.slots@, idx as int);
            assert forall|id: u64| #[trigger] self.spec_has_slot(id)
                implies old(self).spec_has_slot(id) by {
                let i = choose|i: int| 0 <= i < self.slots@.len() && self.slots@[i].req_id == id;
                assert(old(self).slots@[i].req_id == id);
            };
        }
        Ok(next_attempt)
    }

    /// Settles a reserved slot at most once; releases `reserved`, `reserved_calls`, remaining body, and `in_flight`.
    pub fn settle(&mut self, req_id: u64, outcome: SettleOutcome) -> (res: SettleResult)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            final(self).spec_seq() >= old(self).spec_seq(),
            final(self).spec_settled_charged() >= old(self).spec_settled_charged(),
            final(self).spec_llm_calls() >= old(self).spec_llm_calls(),
            final(self).spec_attempts() == old(self).spec_attempts(),
            spec_slots_kept_except(old(self), final(self), req_id),
            final(self).spec_reserved() <= old(self).spec_reserved(),
            res.settled == old(self).spec_has_lease(req_id),
            !final(self).spec_has_lease(req_id),
            final(self).spec_lease_info(req_id).is_none(),
            !res.settled ==> res.charged_tokens == 0
                && res.event == ControlEvent::None
                && final(self).spec_settled_charged() == old(self).spec_settled_charged()
                && final(self).spec_llm_calls() == old(self).spec_llm_calls()
                && final(self).spec_pause_trigger() == old(self).spec_pause_trigger()
                && spec_slots_kept(old(self), final(self)),
            res.settled ==> !final(self).spec_has_slot(req_id)
                && req_id < final(self).spec_next_req_id()
                && final(self).spec_in_flight() == old(self).spec_in_flight() - 1
                && final(self).spec_reserved_calls() == old(self).spec_reserved_calls() - 1
                && final(self).spec_settled_charged() as int
                    == old(self).spec_settled_charged() as int + res.charged_tokens as int
                && (final(self).spec_settled_charged() >= final(self).spec_cfg().guest_token_limit
                    ==> final(self).spec_pause_trigger().is_some())
                && (if final(self).spec_settled_charged() >= old(self).spec_cfg().guest_token_limit
                    && old(self).spec_pause_trigger().is_none()
                {
                    final(self).spec_pause_trigger() == Some(PauseTrigger::TokenBudget)
                        && res.event == ControlEvent::Paused(PauseTrigger::TokenBudget)
                } else {
                    final(self).spec_pause_trigger() == old(self).spec_pause_trigger()
                        && res.event == ControlEvent::None
                })
                && match old(self).spec_lease_info(req_id) {
                    Some((est, _)) => final(self).spec_reserved() as int
                        == old(self).spec_reserved() as int - est as int
                        && match outcome {
                            SettleOutcome::PreStreamZero => res.charged_tokens == 0
                                && final(self).spec_llm_calls() == old(self).spec_llm_calls(),
                            SettleOutcome::Complete { usage, .. } =>
                                final(self).spec_llm_calls() == old(self).spec_llm_calls() + 1
                                    && (if spec_usage_in_bounds(
                                        usage.prompt_tokens,
                                        usage.output_tokens,
                                        usage.reasoning_tokens,
                                        usage.cached_tokens,
                                        usage.total_tokens,
                                    ) {
                                        res.charged_tokens as int == spec_complete_charge(
                                            usage.prompt_tokens,
                                            usage.output_tokens,
                                            usage.cached_tokens,
                                            usage.total_tokens,
                                            old(self).spec_cfg().cache_discount_ppm,
                                        )
                                    } else {
                                        res.charged_tokens == spec_max_settle_tokens()
                                            && final(self).spec_unmetered_disconnects()
                                                == old(self).spec_unmetered_disconnects() + 1
                                    }),
                            SettleOutcome::Incomplete { observed_total, .. } =>
                                final(self).spec_llm_calls() == old(self).spec_llm_calls() + 1
                                    && final(self).spec_unmetered_disconnects()
                                        == old(self).spec_unmetered_disconnects() + 1
                                    && res.charged_tokens
                                        == spec_incomplete_charge(observed_total, est),
                        },
                    None => false,
                },
    {
        let idx = match find_slot(self.slots.as_slice(), req_id) {
            Some(i) => i,
            None => {
                proof {
                    lemma_slots_lease_info_none(self.slots@, req_id);
                }
                return SettleResult {
                    settled: false,
                    charged_tokens: 0,
                    event: ControlEvent::None,
                };
            }
        };
        let s = self.slots[idx];
        proof {
            lemma_slots_lease_info_at(self.slots@, idx as int);
        }
        if !s.reserved {
            return SettleResult {
                settled: false,
                charged_tokens: 0,
                event: ControlEvent::None,
            };
        }
        let next_slots = remove_slot_at(self.slots.as_slice(), idx);
        proof {
            lemma_sums_nonneg(next_slots@);
            assert forall|k: int| 0 <= k < next_slots@.len() implies
                spec_slot_wf(#[trigger] next_slots@[k], self.next_req_id) by {
                let sk = if k < idx { k } else { k + 1 };
                assert(next_slots@[k] == self.slots@[sk]);
            };
        }
        self.reserved -= s.est;
        self.reserved_calls -= 1;
        self.active_body_bytes -= s.body_bytes;
        self.in_flight -= 1;
        self.slots = next_slots;

        let charged: u64 = match outcome {
            SettleOutcome::PreStreamZero => 0,
            SettleOutcome::Complete { usage, tool_calls, refusal } => {
                let in_bounds = usage.prompt_tokens <= 2 * MAX_USAGE_FIELD_TOKENS
                    && usage.output_tokens <= 2 * MAX_USAGE_FIELD_TOKENS
                    && usage.reasoning_tokens <= MAX_USAGE_FIELD_TOKENS
                    && usage.cached_tokens <= MAX_USAGE_FIELD_TOKENS
                    && usage.total_tokens <= MAX_SETTLE_TOTAL_TOKENS;
                if in_bounds {
                    let prompt = usage.prompt_tokens;
                    let output = usage.output_tokens;
                    let count = max_u64(usage.total_tokens, prompt + output);
                    let cached = min_u64(usage.cached_tokens, min_u64(prompt, count));
                    let uncached = count - cached;
                    let disc = ceil_div_ppm(cached, self.cfg.cache_discount_ppm);
                    let c = uncached + disc;
                    self.settled_charged += c;
                    self.observed_tokens += count;
                    self.observed_prompt_tokens += prompt;
                    self.observed_output_tokens += output;
                    self.observed_reasoning_tokens += usage.reasoning_tokens;
                    self.observed_cached_tokens += cached;
                    self.llm_calls += 1;
                    self.tool_calls += tool_calls as u64;
                    if refusal {
                        self.refusals += 1;
                    }
                    c
                } else {
                    let debit = max_u64(MAX_SETTLE_TOTAL_TOKENS, s.est);
                    self.settled_charged += debit;
                    self.estimated_debit_tokens += debit;
                    self.llm_calls += 1;
                    self.unmetered_disconnects += 1;
                    self.tool_calls += tool_calls as u64;
                    if refusal {
                        self.refusals += 1;
                    }
                    debit
                }
            }
            SettleOutcome::Incomplete { observed_total, tool_calls, refusal } => {
                let clamped_obs = min_u64(observed_total, MAX_SETTLE_TOTAL_TOKENS);
                let debit = max_u64(clamped_obs, s.est);
                self.settled_charged += debit;
                self.estimated_debit_tokens += debit;
                self.llm_calls += 1;
                self.unmetered_disconnects += 1;
                self.tool_calls += tool_calls as u64;
                if refusal {
                    self.refusals += 1;
                }
                debit
            }
        };

        let event = if self.settled_charged >= self.cfg.guest_token_limit
            && self.pause_trigger.is_none()
        {
            self.pause_trigger = Some(PauseTrigger::TokenBudget);
            ControlEvent::Paused(PauseTrigger::TokenBudget)
        } else {
            ControlEvent::None
        };
        self.bump_seq();
        proof {
            assert(spec_slot_wf(old(self).slots@[idx as int], old(self).next_req_id));
            lemma_slots_kept_except_remove(old(self), self, idx as int);
            lemma_slots_lease_info_none(self.slots@, req_id);
            assert forall|id: u64| #[trigger] self.spec_has_slot(id)
                implies old(self).spec_has_slot(id) by {
                let i = choose|i: int| 0 <= i < self.slots@.len() && self.slots@[i].req_id == id;
                let si = if i < idx { i } else { i + 1 };
                assert(old(self).slots@[si].req_id == id);
            };
        }
        SettleResult { settled: true, charged_tokens: charged, event }
    }

    /// Marks `is_final = true` and bumps `seq` iff `in_flight == 0` and `open_leases` is empty.
    pub fn finalize(&mut self) -> (res: bool)
        requires
            old(self).wf(),
        ensures
            final(self).wf(),
            spec_monotonic_step(old(self), final(self)),
            spec_slots_kept(old(self), final(self)),
            final(self).spec_next_req_id() == old(self).spec_next_req_id(),
            res == (old(self).spec_in_flight() == 0 && old(self).spec_reserved_calls() == 0),
            res ==> final(self).spec_is_final() && final(self).spec_seq() >= old(self).spec_seq(),
            !res ==> final(self).spec_is_final() == old(self).spec_is_final()
                && final(self).spec_seq() == old(self).spec_seq(),
    {
        if self.in_flight == 0 && self.reserved_calls == 0 {
            self.is_final = true;
            self.bump_seq();
            true
        } else {
            false
        }
    }

    #[verifier::loop_isolation(false)]
    #[allow(clippy::match_like_matches_macro)]
    pub fn snapshot(&self) -> (snap: LedgerSnapshot)
        requires
            self.wf(),
        ensures
            snap.seq == self.spec_seq(),
            snap.settled_charged == self.spec_settled_charged(),
            snap.observed_tokens == self.spec_observed_tokens(),
            snap.observed_prompt_tokens == self.spec_observed_prompt_tokens(),
            snap.observed_output_tokens == self.spec_observed_output_tokens(),
            snap.observed_reasoning_tokens == self.spec_observed_reasoning_tokens(),
            snap.observed_cached_tokens == self.spec_observed_cached_tokens(),
            snap.estimated_debit_tokens == self.spec_estimated_debit_tokens(),
            snap.observed_cached_tokens <= snap.observed_prompt_tokens,
            snap.observed_prompt_tokens <= snap.observed_tokens,
            snap.llm_calls == self.spec_llm_calls(),
            snap.attempts == self.spec_attempts(),
            snap.tool_calls == self.spec_tool_calls(),
            snap.refusals == self.spec_refusals(),
            snap.unmetered_disconnects == self.spec_unmetered_disconnects(),
            snap.strikes == self.spec_strikes(),
            snap.non_strike_count == self.spec_non_strike_count(),
            snap.pause_trigger == self.spec_pause_trigger(),
            snap.tripwire_killed == (self.spec_tripwire() == TripwireState::Tripped),
            snap.auth_failed == self.spec_auth_failed(),
            snap.in_flight == self.spec_in_flight(),
            snap.is_final == self.spec_is_final(),
            snap.open_leases@.len() == self.spec_reserved_calls() as int,
            spec_sum_leases(snap.open_leases@) == self.spec_reserved() as int,
            forall|a: int, b: int| 0 <= a < b < snap.open_leases@.len()
                ==> (#[trigger] snap.open_leases@[a]).req_id
                    != (#[trigger] snap.open_leases@[b]).req_id,
            forall|k: int| 0 <= k < snap.open_leases@.len() ==> {
                let l = #[trigger] snap.open_leases@[k];
                match self.spec_lease_info(l.req_id) {
                    Some((est, _)) => l.est == est,
                    None => false,
                }
            },
            forall|id: u64| #[trigger] self.spec_has_lease(id)
                ==> exists|k: int| 0 <= k < snap.open_leases@.len()
                    && (#[trigger] snap.open_leases@[k]).req_id == id,
            snap.is_final ==> snap.in_flight == 0 && snap.open_leases@.len() == 0,
    {
        let n = self.slots.len();
        let mut open_leases: Vec<OpenLease> = Vec::new();
        proof {
            assert(spec_leases_sound(self.slots@, 0, open_leases@)) by {
                reveal(spec_leases_sound);
            };
            assert(spec_leases_complete(self.slots@, 0, open_leases@)) by {
                reveal(spec_leases_complete);
            };
        }
        let mut i: usize = 0;
        while i < n
            invariant
                i <= n,
                n == self.slots@.len(),
                open_leases@.len() as int
                    == spec_count_reserved(self.slots@.subrange(0, i as int)),
                spec_sum_leases(open_leases@)
                    == spec_sum_reserved(self.slots@.subrange(0, i as int)),
                forall|a: int, b: int| 0 <= a < b < open_leases@.len()
                    ==> (#[trigger] open_leases@[a]).req_id != (#[trigger] open_leases@[b]).req_id,
                spec_leases_sound(self.slots@, i as int, open_leases@),
                spec_leases_complete(self.slots@, i as int, open_leases@),
            decreases n - i,
        {
            let s = self.slots[i];
            proof {
                lemma_sums_prefix_step(self.slots@, i as int);
                lemma_leases_sound_step(self.slots@, i as int, open_leases@);
                lemma_leases_complete_step(self.slots@, i as int, open_leases@);
            }
            if s.reserved {
                let lease = OpenLease { req_id: s.req_id, est: s.est };
                proof {
                    lemma_sum_leases_push(open_leases@, lease);
                }
                open_leases.push(lease);
            }
            i += 1;
        }
        proof {
            assert(self.slots@.subrange(0, n as int) =~= self.slots@);
            assert forall|k: int| 0 <= k < open_leases@.len() implies {
                let l = #[trigger] open_leases@[k];
                match self.spec_lease_info(l.req_id) {
                    Some((est, _)) => l.est == est,
                    None => false,
                }
            } by {
                lemma_leases_sound_at(self.slots@, open_leases@, k);
            };
            assert forall|id: u64| #[trigger] self.spec_has_lease(id)
                implies exists|k: int| 0 <= k < open_leases@.len()
                    && (#[trigger] open_leases@[k]).req_id == id by {
                reveal(spec_leases_complete);
                let j = choose|j: int|
                    0 <= j < n && self.slots@[j].req_id == id && self.slots@[j].reserved;
                assert(self.slots@[j].reserved);
            };
        }
        let tripwire_killed = match self.tripwire {
            TripwireState::Tripped => true,
            _ => false,
        };
        LedgerSnapshot {
            seq: self.seq,
            settled_charged: self.settled_charged,
            observed_tokens: self.observed_tokens,
            observed_prompt_tokens: self.observed_prompt_tokens,
            observed_output_tokens: self.observed_output_tokens,
            observed_reasoning_tokens: self.observed_reasoning_tokens,
            observed_cached_tokens: self.observed_cached_tokens,
            estimated_debit_tokens: self.estimated_debit_tokens,
            llm_calls: self.llm_calls,
            attempts: self.attempts,
            tool_calls: self.tool_calls,
            refusals: self.refusals,
            unmetered_disconnects: self.unmetered_disconnects,
            strikes: self.strikes,
            non_strike_count: self.non_strike_count,
            pause_trigger: self.pause_trigger,
            tripwire_killed,
            auth_failed: self.auth_failed,
            open_leases,
            in_flight: self.in_flight,
            is_final: self.is_final,
        }
    }

    pub fn active_body_bytes(&self) -> (res: u64)
        ensures
            res == self.spec_active_body_bytes(),
    {
        self.active_body_bytes
    }

    pub fn in_flight(&self) -> (res: u64)
        ensures
            res == self.spec_in_flight(),
    {
        self.in_flight
    }
}

/// Monotonic latch and config preservation across a `BudgetLedger` transition.
pub open spec fn spec_latches_kept(prev: &BudgetLedger, next: &BudgetLedger) -> bool {
    next.spec_cfg() == prev.spec_cfg()
        && spec_tripwire_rank(next.spec_tripwire()) >= spec_tripwire_rank(prev.spec_tripwire())
        && (prev.spec_pause_trigger().is_some()
            ==> next.spec_pause_trigger() == prev.spec_pause_trigger())
        && (prev.spec_auth_failed() ==> next.spec_auth_failed())
        && (prev.spec_non_strike_aborted() ==> next.spec_non_strike_aborted())
        && (prev.spec_is_final() ==> next.spec_is_final())
}

/// Monotonic transition frame: latches, `next_req_id` high-water mark, all
/// cumulative counters, and non-reuse of any `req_id` below `prev.spec_next_req_id()`.
pub open spec fn spec_monotonic_step(prev: &BudgetLedger, next: &BudgetLedger) -> bool {
    spec_latches_kept(prev, next)
        && next.spec_seq() >= prev.spec_seq()
        && next.spec_next_req_id() >= prev.spec_next_req_id()
        && next.spec_settled_charged() >= prev.spec_settled_charged()
        && next.spec_observed_tokens() >= prev.spec_observed_tokens()
        && next.spec_observed_prompt_tokens() >= prev.spec_observed_prompt_tokens()
        && next.spec_observed_output_tokens() >= prev.spec_observed_output_tokens()
        && next.spec_observed_reasoning_tokens() >= prev.spec_observed_reasoning_tokens()
        && next.spec_observed_cached_tokens() >= prev.spec_observed_cached_tokens()
        && next.spec_estimated_debit_tokens() >= prev.spec_estimated_debit_tokens()
        && next.spec_llm_calls() >= prev.spec_llm_calls()
        && next.spec_attempts() >= prev.spec_attempts()
        && next.spec_tool_calls() >= prev.spec_tool_calls()
        && next.spec_refusals() >= prev.spec_refusals()
        && next.spec_unmetered_disconnects() >= prev.spec_unmetered_disconnects()
        && next.spec_strikes() >= prev.spec_strikes()
        && next.spec_non_strike_count() >= prev.spec_non_strike_count()
        && (forall|id: u64|
            #[trigger] next.spec_has_slot(id)
                ==> prev.spec_has_slot(id) || id >= prev.spec_next_req_id())
}

/// Preserves slot and lease state for every `req_id` other than `except_id`.
pub open spec fn spec_slots_kept_except(
    prev: &BudgetLedger,
    next: &BudgetLedger,
    except_id: u64,
) -> bool {
    (forall|id: u64| id != except_id
        ==> (#[trigger] next.spec_has_slot(id) == prev.spec_has_slot(id)))
        && (forall|id: u64| id != except_id
            ==> (#[trigger] next.spec_has_unreserved_slot(id) == prev.spec_has_unreserved_slot(id)))
        && (forall|id: u64| id != except_id
            ==> (#[trigger] next.spec_has_lease(id) == prev.spec_has_lease(id)))
        && (forall|id: u64| id != except_id
            ==> (#[trigger] next.spec_lease_info(id) == prev.spec_lease_info(id)))
}

/// Preserves all active slots, leases, and their aggregate resource counters.
pub open spec fn spec_slots_kept(prev: &BudgetLedger, next: &BudgetLedger) -> bool {
    next.spec_in_flight() == prev.spec_in_flight()
        && next.spec_reserved() == prev.spec_reserved()
        && next.spec_reserved_calls() == prev.spec_reserved_calls()
        && next.spec_active_body_bytes() == prev.spec_active_body_bytes()
        && (forall|id: u64| #[trigger] next.spec_has_slot(id) == prev.spec_has_slot(id))
        && (forall|id: u64|
            #[trigger] next.spec_has_unreserved_slot(id) == prev.spec_has_unreserved_slot(id))
        && (forall|id: u64| #[trigger] next.spec_has_lease(id) == prev.spec_has_lease(id))
        && (forall|id: u64| #[trigger] next.spec_lease_info(id) == prev.spec_lease_info(id))
}

/// Ties an `AdmitDeny` return value to the `pause_trigger` latch transition.
pub open spec fn spec_deny_pause_ok(
    prev: &BudgetLedger,
    next: &BudgetLedger,
    deny: AdmitDeny,
) -> bool {
    match deny {
        AdmitDeny::Paused { trigger, newly_latched } =>
            next.spec_pause_trigger() == Some(trigger)
                && (if newly_latched {
                    prev.spec_pause_trigger().is_none()
                } else {
                    prev.spec_pause_trigger() == Some(trigger)
                }),
        _ => next.spec_pause_trigger() == prev.spec_pause_trigger(),
    }
}

proof fn lemma_slots_kept_except_push(prev: &BudgetLedger, next: &BudgetLedger, new_slot: Slot)
    requires
        spec_slots_distinct(prev.slots@),
        spec_slots_distinct(next.slots@),
        next.slots@ == prev.slots@.push(new_slot),
    ensures
        spec_slots_kept_except(prev, next, new_slot.req_id),
{
    let os = prev.slots@;
    let ns = next.slots@;
    let except_id = new_slot.req_id;
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_slot(id) == prev.spec_has_slot(id) by {
        if next.spec_has_slot(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id;
            assert(i < os.len() && os[i] == ns[i]);
        }
        if prev.spec_has_slot(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id;
            assert(ns[i] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_unreserved_slot(id) == prev.spec_has_unreserved_slot(id) by {
        if next.spec_has_unreserved_slot(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id && !ns[i].reserved;
            assert(i < os.len() && os[i] == ns[i]);
        }
        if prev.spec_has_unreserved_slot(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && !os[i].reserved;
            assert(ns[i] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_lease(id) == prev.spec_has_lease(id) by {
        if next.spec_has_lease(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id && ns[i].reserved;
            assert(i < os.len() && os[i] == ns[i]);
        }
        if prev.spec_has_lease(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved;
            assert(ns[i] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_lease_info(id) == prev.spec_lease_info(id) by {
        if exists|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved;
            lemma_slots_lease_info_at(os, i);
            lemma_slots_lease_info_at(ns, i);
        } else {
            lemma_slots_lease_info_none(os, id);
            assert forall|k: int| 0 <= k < ns.len()
                implies !(ns[k].req_id == id && ns[k].reserved) by {
                if k < os.len() {
                    assert(ns[k] == os[k]);
                }
            };
            lemma_slots_lease_info_none(ns, id);
        }
    };
}

proof fn lemma_slots_kept_except_replace(
    prev: &BudgetLedger,
    next: &BudgetLedger,
    idx: int,
    new_slot: Slot,
)
    requires
        spec_slots_distinct(prev.slots@),
        spec_slots_distinct(next.slots@),
        0 <= idx < prev.slots@.len(),
        new_slot.req_id == prev.slots@[idx].req_id,
        next.slots@.len() == prev.slots@.len(),
        next.slots@[idx] == new_slot,
        forall|k: int| 0 <= k < prev.slots@.len() && k != idx ==> next.slots@[k] == prev.slots@[k],
    ensures
        spec_slots_kept_except(prev, next, new_slot.req_id),
{
    let os = prev.slots@;
    let ns = next.slots@;
    let except_id = new_slot.req_id;
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_slot(id) == prev.spec_has_slot(id) by {
        if next.spec_has_slot(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id;
            assert(i != idx && os[i] == ns[i]);
        }
        if prev.spec_has_slot(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id;
            assert(i != idx && ns[i] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_unreserved_slot(id) == prev.spec_has_unreserved_slot(id) by {
        if next.spec_has_unreserved_slot(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id && !ns[i].reserved;
            assert(i != idx && os[i] == ns[i]);
        }
        if prev.spec_has_unreserved_slot(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && !os[i].reserved;
            assert(i != idx && ns[i] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_lease(id) == prev.spec_has_lease(id) by {
        if next.spec_has_lease(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id && ns[i].reserved;
            assert(i != idx && os[i] == ns[i]);
        }
        if prev.spec_has_lease(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved;
            assert(i != idx && ns[i] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_lease_info(id) == prev.spec_lease_info(id) by {
        if exists|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved;
            assert(i != idx && ns[i] == os[i]);
            lemma_slots_lease_info_at(os, i);
            lemma_slots_lease_info_at(ns, i);
        } else {
            lemma_slots_lease_info_none(os, id);
            assert forall|k: int| 0 <= k < ns.len()
                implies !(ns[k].req_id == id && ns[k].reserved) by {
                if k != idx {
                    assert(ns[k] == os[k]);
                }
            };
            lemma_slots_lease_info_none(ns, id);
        }
    };
}

proof fn lemma_slots_kept_except_remove(prev: &BudgetLedger, next: &BudgetLedger, idx: int)
    requires
        spec_slots_distinct(prev.slots@),
        spec_slots_distinct(next.slots@),
        0 <= idx < prev.slots@.len(),
        next.slots@.len() == prev.slots@.len() - 1,
        forall|k: int| 0 <= k < idx ==> next.slots@[k] == prev.slots@[k],
        forall|k: int| idx <= k < next.slots@.len() ==> next.slots@[k] == prev.slots@[k + 1],
    ensures
        spec_slots_kept_except(prev, next, prev.slots@[idx].req_id),
{
    let os = prev.slots@;
    let ns = next.slots@;
    let except_id = os[idx].req_id;
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_slot(id) == prev.spec_has_slot(id) by {
        if next.spec_has_slot(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id;
            let si = if i < idx { i } else { i + 1 };
            assert(os[si] == ns[i]);
        }
        if prev.spec_has_slot(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id;
            let ni = if i < idx { i } else { i - 1 };
            assert(ns[ni] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_unreserved_slot(id) == prev.spec_has_unreserved_slot(id) by {
        if next.spec_has_unreserved_slot(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id && !ns[i].reserved;
            let si = if i < idx { i } else { i + 1 };
            assert(os[si] == ns[i]);
        }
        if prev.spec_has_unreserved_slot(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && !os[i].reserved;
            let ni = if i < idx { i } else { i - 1 };
            assert(ns[ni] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_has_lease(id) == prev.spec_has_lease(id) by {
        if next.spec_has_lease(id) {
            let i = choose|i: int| 0 <= i < ns.len() && ns[i].req_id == id && ns[i].reserved;
            let si = if i < idx { i } else { i + 1 };
            assert(os[si] == ns[i]);
        }
        if prev.spec_has_lease(id) {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved;
            let ni = if i < idx { i } else { i - 1 };
            assert(ns[ni] == os[i]);
        }
    };
    assert forall|id: u64| id != except_id
        implies #[trigger] next.spec_lease_info(id) == prev.spec_lease_info(id) by {
        if exists|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved {
            let i = choose|i: int| 0 <= i < os.len() && os[i].req_id == id && os[i].reserved;
            let ni = if i < idx { i } else { i - 1 };
            assert(ns[ni] == os[i]);
            lemma_slots_lease_info_at(os, i);
            lemma_slots_lease_info_at(ns, ni);
        } else {
            lemma_slots_lease_info_none(os, id);
            assert forall|k: int| 0 <= k < ns.len()
                implies !(ns[k].req_id == id && ns[k].reserved) by {
                let sk = if k < idx { k } else { k + 1 };
                assert(ns[k] == os[sk]);
            };
            lemma_slots_lease_info_none(ns, id);
        }
    };
}

/// `spec_monotonic_step` is transitive, so single-step guarantees compose over
/// arbitrary finite transition histories.
pub proof fn lemma_monotonic_step_transitive(
    a: &BudgetLedger,
    b: &BudgetLedger,
    c: &BudgetLedger,
)
    requires
        spec_monotonic_step(a, b),
        spec_monotonic_step(b, c),
    ensures
        spec_monotonic_step(a, c),
{
    assert forall|id: u64| #[trigger] c.spec_has_slot(id)
        implies a.spec_has_slot(id) || id >= a.spec_next_req_id() by {
        if b.spec_has_slot(id) {
            assert(a.spec_has_slot(id) || id >= a.spec_next_req_id());
        }
    };
}

/// Once a `req_id` below `spec_next_req_id()` has no active slot (after
/// `settle`, `rollback_reservation`, or `release_unreserved`), it cannot hold a
/// slot or lease after any subsequent monotonic step.
pub proof fn lemma_retired_req_id_never_reused(
    prev: &BudgetLedger,
    next: &BudgetLedger,
    req_id: u64,
)
    requires
        next.wf(),
        spec_monotonic_step(prev, next),
        req_id < prev.spec_next_req_id(),
        !prev.spec_has_slot(req_id),
    ensures
        req_id < next.spec_next_req_id(),
        !next.spec_has_slot(req_id),
        !next.spec_has_lease(req_id),
{
    next.lemma_wf_implies_public_invariants();
    if next.spec_has_slot(req_id) {
        assert(prev.spec_has_slot(req_id) || req_id >= prev.spec_next_req_id());
    }
    if next.spec_has_lease(req_id) {
        assert(next.spec_has_slot(req_id));
    }
}

} // verus!
