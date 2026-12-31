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

//! Verified request gate: sole constructor of [`PreparedRequest`] and
//! [`ApprovedRequest`].
//!
//! Both [`finalize_request`] and [`gate`] prove the top-level gatekeeper
//! theorem: every returned `ApprovedRequest` parses under `specs::spec_parse`
//! back to `Some(v)` where `v == gemini::spec_to_json(ast)`, has
//! `1 <= body.len() <= MAX_APPROVED_BODY_BYTES`, is valid UTF-8, satisfies
//! `allowed_for_route` and `allowed`, and references an enabled route in
//! `cfg.routes()`.

// Explicit `match` on `Result`/`Option` avoids `Try`/`From` desugaring in Verus.
#![allow(clippy::question_mark)]

// Wildcard imports avoid naming ghost-only items directly under plain `cargo build`.
use super::gemini::*;
use super::json::*;
use super::specs::*;
use vstd::prelude::*;

verus! {

/// Validated, pre-reservation request with private fields.
/// Constructible only by [`prepare_request`].
pub struct PreparedRequest {
    route_id: u16,
    est_input: u64,
    req_out: u64,
    stripped_session_id: bool,
    stripped_inline_data: u32,
    ast: GeminiRequest,
}

impl PreparedRequest {
    pub closed spec fn spec_route_id(&self) -> u16 {
        self.route_id
    }

    pub closed spec fn spec_est_input(&self) -> u64 {
        self.est_input
    }

    pub closed spec fn spec_req_out(&self) -> u64 {
        self.req_out
    }

    pub closed spec fn spec_kept_images(&self) -> nat {
        spec_ast_total_images(spec_ast_view(self.ast))
    }

    pub closed spec fn spec_stripped_inline_data(&self) -> u32 {
        self.stripped_inline_data
    }

    pub closed spec fn wf(&self) -> bool {
        spec_gemini_prepared_wf(spec_ast_view(self.ast))
            && 1 <= self.req_out
            && self.req_out <= MAX_OUTPUT_TOKENS
            && self.req_out == self.ast.generation_config.max_output_tokens
            && self.est_input <= MAX_USAGE_FIELD_TOKENS - MAX_OUTPUT_TOKENS
    }

    pub fn route_id(&self) -> (res: u16)
        ensures
            res == self.spec_route_id(),
    {
        self.route_id
    }

    pub fn est_input(&self) -> (res: u64)
        ensures
            res == self.spec_est_input(),
    {
        self.est_input
    }

    pub fn req_out(&self) -> (res: u64)
        ensures
            res == self.spec_req_out(),
    {
        self.req_out
    }

    pub fn stripped_session_id(&self) -> bool {
        self.stripped_session_id
    }

    pub fn stripped_inline_data(&self) -> (res: u32)
        ensures
            res == self.spec_stripped_inline_data(),
    {
        self.stripped_inline_data
    }
}

/// Canonical, policy-approved outbound request with private fields.
/// Constructible only by [`finalize_request`] and [`gate`].
pub struct ApprovedRequest {
    route_id: u16,
    protocol: Protocol,
    op: RouteOp,
    eff_out: u64,
    body: Vec<u8>,
}

impl ApprovedRequest {
    pub closed spec fn spec_route_id(&self) -> u16 {
        self.route_id
    }

    pub closed spec fn spec_protocol(&self) -> Protocol {
        self.protocol
    }

    pub closed spec fn spec_op(&self) -> RouteOp {
        self.op
    }

    pub closed spec fn spec_eff_out(&self) -> u64 {
        self.eff_out
    }

    pub closed spec fn spec_body(&self) -> Seq<u8> {
        self.body@
    }

    pub open spec fn wf(&self) -> bool {
        1 <= self.spec_eff_out()
            && self.spec_eff_out() <= MAX_OUTPUT_TOKENS
            && 1 <= self.spec_body().len()
            && self.spec_body().len() <= MAX_APPROVED_BODY_BYTES
            && spec_valid_utf8(self.spec_body())
    }

    pub fn route_id(&self) -> (res: u16)
        ensures
            res == self.spec_route_id(),
    {
        self.route_id
    }

    pub fn protocol(&self) -> (res: Protocol)
        ensures
            res == self.spec_protocol(),
    {
        self.protocol
    }

    pub fn op(&self) -> (res: RouteOp)
        ensures
            res == self.spec_op(),
    {
        self.op
    }

    pub fn eff_out(&self) -> (res: u64)
        ensures
            res == self.spec_eff_out(),
    {
        self.eff_out
    }

    pub fn body(&self) -> (res: &[u8])
        ensures
            res@ == self.spec_body(),
    {
        self.body.as_slice()
    }
}

/// Top-level gatekeeper theorem predicate for an [`ApprovedRequest`].
pub open spec fn spec_approved_ok(
    cfg: GateConfig,
    route_id: u16,
    eff_out_cap: u64,
    a: ApprovedRequest,
) -> bool {
    a.wf()
        && spec_no_raw_ctrl(a.spec_body())
        && a.spec_route_id() == route_id
        && a.spec_eff_out() <= eff_out_cap
        && spec_has_route_id(cfg.spec_routes(), a.spec_route_id(), a.spec_protocol(), a.spec_op())
        && (exists|ast: SpecGeminiRequest|
            ast.generation_config.max_output_tokens == a.spec_eff_out()
                && a.spec_body() == spec_emit_gemini(ast)
                && spec_parse(a.spec_body()) == Some(#[trigger] spec_to_json(ast))
                && allowed_for_route(
                    a.spec_protocol(),
                    cfg,
                    a.spec_route_id(),
                    spec_to_json(ast),
                )
                && allowed(a.spec_protocol(), cfg, spec_to_json(ast)))
        && match spec_parse(a.spec_body()) {
            Some(v) => allowed_for_route(a.spec_protocol(), cfg, a.spec_route_id(), v)
                && allowed(a.spec_protocol(), cfg, v)
                && spec_gemini_max_output_tokens(v) == Some(a.spec_eff_out()),
            None => false,
        }
}

/// Binds `est_input` to `spec_est_input_tokens` for `body_len`, `kept_images`,
/// and `stripped_inline_data` under the structural `ParseStats` bounds proved
/// by `gemini::parse_gemini`. When neither kept nor stripped `inlineData` is
/// present, this pins `est_input` to exact `ceil(body_len / 3)`. When
/// `stripped_inline_data > 0`, it yields only
/// `est_input >= 7 + 2048 * kept_images` and no upper bound. Exact
/// per-`inlineData` byte-sum provenance against the raw input JSON is
/// runtime-tested rather than proved.
pub open spec fn spec_est_input_bound(
    body_len: nat,
    est_input: nat,
    kept_images: nat,
    stripped_inline_data: u32,
) -> bool {
    kept_images <= MAX_INLINE_IMAGES
        && exists|ib: nat, ph: nat|
            (stripped_inline_data == 0 ==> ph == 0
                && ib <= kept_images * (MAX_INLINE_DATA_B64_BYTES as nat))
                && (stripped_inline_data > 0 ==> ph >= 19)
                && est_input == #[trigger] spec_est_input_tokens(body_len, ib, ph, kept_images)
}

#[allow(clippy::manual_div_ceil, clippy::implicit_saturating_sub)]
fn compute_est_input(
    body_len: usize,
    sum_inline_b64: u64,
    sum_placeholders: u64,
    kept_images: usize,
) -> (res: u128)
    requires
        body_len <= MAX_BODY_BYTES,
        kept_images <= MAX_INLINE_IMAGES,
    ensures
        res as nat == spec_est_input_tokens(
            body_len as nat,
            sum_inline_b64 as nat,
            sum_placeholders as nat,
            kept_images as nat,
        ),
{
    let bl = body_len as u128;
    let ib = sum_inline_b64 as u128;
    let base: u128 = if bl >= ib { bl - ib } else { 0 };
    let non_image: u128 = base + (sum_placeholders as u128);
    (non_image + 2) / 3 + (kept_images as u128) * (IMAGE_EST_TOKENS as u128)
}

/// Parses and validates a guest request body for `route_id` prior to budget
/// reservation, stripping `sessionId`, guest `safetySettings`/`serviceTier`,
/// and disallowed/oversized/excess `inlineData`.
pub fn prepare_request(
    cfg: &GateConfig,
    route_id: u16,
    body: &[u8],
) -> (res: Result<PreparedRequest, Reject>)
    ensures
        match res {
            Ok(p) => p.wf()
                && p.spec_route_id() == route_id
                && 1 <= body@.len() <= MAX_BODY_BYTES
                && spec_parse(body@).is_some()
                && 1 <= p.spec_est_input() <= MAX_USAGE_FIELD_TOKENS - MAX_OUTPUT_TOKENS
                && spec_est_input_bound(
                    body@.len(),
                    p.spec_est_input() as nat,
                    p.spec_kept_images(),
                    p.spec_stripped_inline_data(),
                )
                && (exists|i: int|
                    0 <= i < cfg.spec_routes().len()
                        && (#[trigger] cfg.spec_routes()[i]).route_id == route_id)
                && match cfg.spec_input_token_cap() {
                    Some(cap) => p.spec_est_input() <= cap,
                    None => true,
                },
            Err(r) => r.wf()
                && (r.reason != RejectReason::InputTokenCap ==> spec_is_strike(r.reason))
                && (r.reason == RejectReason::InputTokenCap ==> spec_parse(body@).is_some()),
        },
{
    let route = match cfg.find_route(route_id) {
        Some(r) => r,
        None => return Err(make_reject(RejectReason::BadPath)),
    };
    if body.len() > MAX_BODY_BYTES {
        return Err(make_reject(RejectReason::BodyTooLarge));
    }
    let root = match parse_json(body) {
        Ok(v) => v,
        Err(r) => return Err(r),
    };
    let (ast, stats) = match route.protocol {
        Protocol::Gemini => match parse_gemini(root) {
            Ok(pair) => pair,
            Err(r) => return Err(r),
        },
    };
    let est_wide = compute_est_input(
        body.len(),
        stats.sum_inline_b64,
        stats.sum_placeholders,
        stats.kept_images,
    );
    proof {
        if body@.len() == 0 {
            assert(spec_skip_ws(body@, 0) == 0);
            assert(spec_parse_value(body@, 0, 0, 0).is_none());
        }
        assert(spec_est_input_bound(
            body@.len(),
            est_wide as nat,
            stats.kept_images as nat,
            stats.stripped_inline_data,
        ));
    }
    let max_est = MAX_USAGE_FIELD_TOKENS - MAX_OUTPUT_TOKENS;
    if est_wide > max_est as u128 {
        return Err(make_reject(RejectReason::InputTokenCap));
    }
    let est_input = est_wide as u64;
    if let Some(cap) = cfg.input_token_cap() {
        if est_input > cap {
            return Err(make_reject(RejectReason::InputTokenCap));
        }
    }
    let req_out = ast.generation_config.max_output_tokens;
    Ok(PreparedRequest {
        route_id,
        est_input,
        req_out,
        stripped_session_id: stats.stripped_session_id,
        stripped_inline_data: stats.stripped_inline_data,
        ast,
    })
}

/// Applies the reserved `eff_out` cap, clamps `thinkingBudget` and
/// `thinkingLevel`, injects host `safetySettings` and `serviceTier`, and emits
/// canonical compact UTF-8 JSON satisfying `spec_approved_ok`.
pub fn finalize_request(
    cfg: &GateConfig,
    prepared: PreparedRequest,
    eff_out: u64,
) -> (res: Result<ApprovedRequest, Reject>)
    requires
        prepared.wf(),
    ensures
        match res {
            Ok(a) => spec_approved_ok(*cfg, prepared.spec_route_id(), eff_out, a)
                && a.spec_eff_out() <= prepared.spec_req_out()
                && match cfg.spec_input_token_cap() {
                    Some(cap) => prepared.spec_est_input() <= cap,
                    None => true,
                },
            Err(r) => r.wf()
                && (r.reason != RejectReason::InputTokenCap ==> spec_is_strike(r.reason))
                && (r.reason == RejectReason::InputTokenCap ==> match cfg.spec_input_token_cap() {
                    Some(cap) => prepared.spec_est_input() > cap,
                    None => false,
                }),
        },
{
    let route_id = prepared.route_id;
    let route = match cfg.find_route(route_id) {
        Some(r) => r,
        None => return Err(make_reject(RejectReason::BadPath)),
    };
    if route.safety_settings.len() > 8 {
        return Err(make_reject(RejectReason::InvalidFieldValue));
    }
    if eff_out == 0 {
        return Err(make_reject_path(RejectReason::InvalidFieldValue, &K_MAX_OUTPUT_TOKENS));
    }
    if let Some(cap) = cfg.input_token_cap() {
        if prepared.est_input > cap {
            return Err(make_reject(RejectReason::InputTokenCap));
        }
    }
    let mut eff = if eff_out < prepared.req_out { eff_out } else { prepared.req_out };
    if eff > MAX_OUTPUT_TOKENS {
        eff = MAX_OUTPUT_TOKENS;
    }
    let ss = route.safety_settings.as_slice();
    let finalized = finalize_gemini(
        prepared.ast,
        eff,
        route.supports_xhigh,
        route.service_tier,
        ss,
    );
    let ghost sast = spec_ast_view(finalized);
    let body = match emit_gemini(
        finalized,
        MAX_APPROVED_BODY_BYTES,
        route.supports_xhigh,
        route.service_tier,
        ss,
    ) {
        Ok(b) => b,
        Err(r) => return Err(r),
    };
    let approved = ApprovedRequest {
        route_id,
        protocol: route.protocol,
        op: route.op,
        eff_out: eff,
        body,
    };
    proof {
        let idx = choose|i: int|
            0 <= i < cfg.spec_routes().len() && #[trigger] cfg.spec_routes()[i] == *route;
        assert(cfg.spec_routes()[idx].route_id == route_id);
        assert(cfg.spec_routes()[idx].protocol == Protocol::Gemini);
        assert(spec_allowed_gemini_for_route(cfg.spec_routes()[idx], spec_to_json(sast)));
        assert(allowed_for_route(approved.spec_protocol(), *cfg, route_id, spec_to_json(sast)));
        assert(allowed(approved.spec_protocol(), *cfg, spec_to_json(sast)));
        assert(spec_gemini_max_output_tokens(spec_to_json(sast)) == Some(eff));
    }
    Ok(approved)
}

/// One-shot verified gate combining [`prepare_request`] and [`finalize_request`].
pub fn gate(
    cfg: &GateConfig,
    route_id: u16,
    body: &[u8],
    eff_out_cap: u64,
) -> (res: Result<ApprovedRequest, Reject>)
    ensures
        match res {
            Ok(a) => spec_approved_ok(*cfg, route_id, eff_out_cap, a)
                && 1 <= body@.len() <= MAX_BODY_BYTES
                && spec_parse(body@).is_some(),
            Err(r) => r.wf()
                && (r.reason != RejectReason::InputTokenCap ==> spec_is_strike(r.reason)),
        },
{
    let prepared = match prepare_request(cfg, route_id, body) {
        Ok(p) => p,
        Err(r) => return Err(r),
    };
    finalize_request(cfg, prepared, eff_out_cap)
}

} // verus!
