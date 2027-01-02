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

//! Unit and security tests for `gatekeeper_core` (`specs`, `framing`, `ledger`).

use gatekeeper_core::framing::{parse_request_head, ParsedHead};
use gatekeeper_core::ledger::{
    AdmitDeny, BudgetLedger, ControlEvent, LedgerConfig, NonStrikeKind, ObservedUsage, OpenLease,
    PauseTrigger, SettleOutcome, TripwireState,
};
use gatekeeper_core::specs::{
    sanitize_key_path, ConfigError, GateConfig, HarmCategory, HarmThreshold, Protocol,
    RejectReason, RouteOp, RouteSpec, SafetySetting, ServiceTier, CACHE_DISCOUNT_SCALE,
    HEADER_READ_TIMEOUT_MS, IMAGE_EST_TOKENS, MAX_ACTIVE_BODY_BYTES, MAX_APPROVED_BODY_BYTES,
    MAX_ATTEMPT_LIMIT, MAX_AUDIT_BYTES, MAX_AUDIT_RECORDS, MAX_BODY_BYTES, MAX_CALL_LIMIT,
    MAX_FWD_CHUNK_BYTES, MAX_HEADERS_COUNT, MAX_HEADER_BYTES, MAX_INLINE_DATA_B64_BYTES,
    MAX_INLINE_IMAGES, MAX_IN_FLIGHT, MAX_JSON_DEPTH, MAX_JSON_TOKENS, MAX_KEY_BYTES,
    MAX_NONSTREAM_RESP_BYTES, MAX_OBJECT_KEYS, MAX_OUTPUT_TOKENS, MAX_RETRY_AFTER_SECS, MAX_ROUTES,
    MAX_SEEN_TOOL_IDS, MAX_SSE_EVENT_BYTES, MAX_STREAMS, MAX_THOUGHT_SIGNATURE_BYTES,
    MAX_TIMEOUT_MS, MAX_TOKEN_LIMIT, MAX_USAGE_FIELD_TOKENS, MIN_OUTPUT_TOKENS,
    REQUEST_READ_TIMEOUT_MS, TRIPWIRE_MAX_REJECTS,
};

fn make_route(route_id: u16, model: &[u8], op: RouteOp) -> RouteSpec {
    RouteSpec {
        route_id,
        protocol: Protocol::Gemini,
        model: model.to_vec(),
        op,
        retryable_401: true,
        supports_xhigh: true,
        service_tier: Some(ServiceTier::Flex),
        safety_settings: vec![SafetySetting {
            category: HarmCategory::DangerousContent,
            threshold: HarmThreshold::BlockNone,
        }],
    }
}

fn sample_gate_config() -> GateConfig {
    let routes = vec![
        make_route(0, b"gemini-4-hydrogen", RouteOp::StreamGenerateContent),
        make_route(1, b"gemini-4-hydrogen", RouteOp::GenerateContent),
        make_route(2, b"gemini-4-neon", RouteOp::StreamGenerateContent),
    ];
    match GateConfig::new(routes, Some(500_000)) {
        Ok(cfg) => cfg,
        Err(e) => panic!("unexpected config error: {}", e.as_str()),
    }
}

fn sample_ledger_config() -> LedgerConfig {
    LedgerConfig {
        guest_token_limit: 200_000,
        guest_call_limit: 10,
        guest_attempt_limit: 20,
        cache_discount_ppm: 100_000,
        deadline_ms: 60_000,
        tripwire_max_rejects: TRIPWIRE_MAX_REJECTS,
        non_strike_cap: 1_000,
    }
}

fn new_ledger(cfg: LedgerConfig) -> BudgetLedger {
    match BudgetLedger::new(cfg) {
        Ok(l) => l,
        Err(e) => panic!("unexpected ledger config error: {}", e.as_str()),
    }
}

fn expect_reject(cfg: &GateConfig, head: &[u8], expected: RejectReason) {
    match parse_request_head(cfg, head) {
        Ok(_) => panic!("expected reject {}, got Ok", expected.as_str()),
        Err(r) => {
            assert!(
                r.reason == expected,
                "expected {}, got {}",
                expected.as_str(),
                r.reason.as_str()
            );
            assert!(r.reason.is_strike());
            assert!(r.key_path.is_empty());
        }
    }
}

#[test]
fn constants_and_enum_strings_match_contract() {
    assert_eq!(MAX_HEADER_BYTES, 16_384);
    assert_eq!(MAX_HEADERS_COUNT, 64);
    assert_eq!(MAX_BODY_BYTES, 16_777_216);
    assert_eq!(MAX_APPROVED_BODY_BYTES, 18_874_368);
    assert_eq!(MAX_ACTIVE_BODY_BYTES, 67_108_864);
    assert_eq!(MAX_IN_FLIGHT, 8);
    assert_eq!(MAX_STREAMS, 16);
    assert_eq!(MAX_OUTPUT_TOKENS, 65_536);
    assert_eq!(MIN_OUTPUT_TOKENS, 256);
    assert_eq!(MAX_JSON_DEPTH, 64);
    assert_eq!(MAX_JSON_TOKENS, 200_000);
    assert_eq!(MAX_OBJECT_KEYS, 1_024);
    assert_eq!(MAX_KEY_BYTES, 1_024);
    assert_eq!(MAX_INLINE_DATA_B64_BYTES, 4_194_304);
    assert_eq!(MAX_INLINE_IMAGES, 16);
    assert_eq!(IMAGE_EST_TOKENS, 2_048);
    assert_eq!(MAX_THOUGHT_SIGNATURE_BYTES, 1_048_576);
    assert_eq!(MAX_SSE_EVENT_BYTES, 2_097_152);
    assert_eq!(MAX_NONSTREAM_RESP_BYTES, 8_388_608);
    assert_eq!(MAX_FWD_CHUNK_BYTES, 65_536);
    assert_eq!(MAX_RETRY_AFTER_SECS, 300);
    assert_eq!(MAX_USAGE_FIELD_TOKENS, 1_000_000_000);
    assert_eq!(MAX_CALL_LIMIT, 1_000_000);
    assert_eq!(MAX_ATTEMPT_LIMIT, 1_000_064);
    assert_eq!(MAX_TOKEN_LIMIT, 1_000_000_000_000);
    assert_eq!(MAX_TIMEOUT_MS, 21_600_000);
    assert_eq!(MAX_ROUTES, 64);
    assert_eq!(MAX_SEEN_TOOL_IDS, 256);
    assert_eq!(TRIPWIRE_MAX_REJECTS, 5);
    assert_eq!(MAX_AUDIT_RECORDS, 10_000);
    assert_eq!(MAX_AUDIT_BYTES, 16_777_216);
    assert_eq!(HEADER_READ_TIMEOUT_MS, 10_000);
    assert_eq!(REQUEST_READ_TIMEOUT_MS, 30_000);
    assert_eq!(CACHE_DISCOUNT_SCALE, 1_000_000);

    assert_eq!(Protocol::Gemini.as_str(), "gemini");
    assert_eq!(
        RouteOp::StreamGenerateContent.as_str(),
        "stream_generate_content"
    );
    assert_eq!(RouteOp::StreamGenerateContent.expected_ct_kind(), 1);
    assert_eq!(RouteOp::GenerateContent.as_str(), "generate_content");
    assert_eq!(RouteOp::GenerateContent.expected_ct_kind(), 2);
    assert_eq!(ServiceTier::Flex.as_str(), "flex");
    assert_eq!(ServiceTier::Priority.as_str(), "priority");
    assert_eq!(ServiceTier::Standard.as_str(), "standard");
    assert_eq!(
        HarmCategory::CivicIntegrity.as_str(),
        "HARM_CATEGORY_CIVIC_INTEGRITY"
    );
    assert_eq!(
        HarmThreshold::BlockMediumAndAbove.as_str(),
        "BLOCK_MEDIUM_AND_ABOVE"
    );
    assert_eq!(PauseTrigger::TokenBudget.as_str(), "token_budget");
    assert_eq!(PauseTrigger::LlmCallsLimit.as_str(), "llm_calls_limit");
    assert_eq!(PauseTrigger::AttemptLimit.as_str(), "attempt_limit");
    assert_eq!(PauseTrigger::WallClock.as_str(), "wall_clock");

    assert!(!RejectReason::InputTokenCap.is_strike());
    assert_eq!(RejectReason::InputTokenCap.as_str(), "input_token_cap");
    assert!(RejectReason::ForbiddenTool.is_strike());
    assert!(RejectReason::BadMethod.is_strike());
}

#[test]
fn gate_config_validation_and_lookup() {
    assert!(matches!(
        GateConfig::new(vec![], None),
        Err(ConfigError::EmptyRoutes)
    ));
    let too_many: Vec<RouteSpec> = (0..=MAX_ROUTES)
        .map(|i| {
            let name = format!("m{i}");
            make_route(i as u16, name.as_bytes(), RouteOp::GenerateContent)
        })
        .collect();
    assert!(matches!(
        GateConfig::new(too_many, None),
        Err(ConfigError::TooManyRoutes)
    ));
    assert!(matches!(
        GateConfig::new(
            vec![
                make_route(0, b"gemini-4-hydrogen", RouteOp::GenerateContent),
                make_route(0, b"gemini-4-neon", RouteOp::GenerateContent),
            ],
            None,
        ),
        Err(ConfigError::DuplicateRouteId)
    ));
    assert!(matches!(
        GateConfig::new(
            vec![
                make_route(0, b"gemini-4-hydrogen", RouteOp::GenerateContent),
                make_route(1, b"gemini-4-hydrogen", RouteOp::GenerateContent),
            ],
            None,
        ),
        Err(ConfigError::DuplicateRouteKey)
    ));
    for bad in [
        &b""[..],
        b"-bad",
        b".bad",
        b"a..b",
        b"a/b",
        b"a%2fb",
        b"gemini-3.1-flash-lite-image",
    ] {
        assert!(matches!(
            GateConfig::new(vec![make_route(0, bad, RouteOp::GenerateContent)], None),
            Err(ConfigError::InvalidModel)
        ));
    }
    let long_model = vec![b'a'; 129];
    assert!(matches!(
        GateConfig::new(
            vec![make_route(0, &long_model, RouteOp::GenerateContent)],
            None
        ),
        Err(ConfigError::InvalidModel)
    ));
    let mut many_safety = make_route(0, b"gemini-4-hydrogen", RouteOp::GenerateContent);
    many_safety.safety_settings = vec![
        SafetySetting {
            category: HarmCategory::HateSpeech,
            threshold: HarmThreshold::Off,
        };
        9
    ];
    assert!(matches!(
        GateConfig::new(vec![many_safety], None),
        Err(ConfigError::TooManySafetySettings)
    ));
    assert!(matches!(
        GateConfig::new(
            vec![make_route(
                0,
                b"gemini-4-hydrogen",
                RouteOp::GenerateContent
            )],
            Some(0),
        ),
        Err(ConfigError::InvalidLimit)
    ));
    assert!(matches!(
        GateConfig::new(
            vec![make_route(
                0,
                b"gemini-4-hydrogen",
                RouteOp::GenerateContent
            )],
            Some(MAX_TOKEN_LIMIT + 1),
        ),
        Err(ConfigError::InvalidLimit)
    ));

    let cfg = sample_gate_config();
    assert_eq!(cfg.routes().len(), 3);
    assert_eq!(cfg.input_token_cap(), Some(500_000));
    assert!(cfg.find_route(1).is_some());
    assert!(cfg.find_route(99).is_none());
}

#[test]
fn sanitize_key_path_rules() {
    assert_eq!(sanitize_key_path(b""), b"");
    assert_eq!(
        sanitize_key_path(b"tools[0].function_declarations"),
        b"tools[0].function_declarations"
    );
    let max_ok = vec![b'A'; 64];
    assert_eq!(sanitize_key_path(&max_ok), max_ok);
    let too_long = vec![b'A'; 65];
    assert_eq!(sanitize_key_path(&too_long), b"<invalid>");
    assert_eq!(sanitize_key_path(b"tools[0]/bad"), b"<invalid>");
    assert_eq!(sanitize_key_path(b"a\"b"), b"<invalid>");
    assert_eq!(sanitize_key_path(b"a\nb"), b"<invalid>");
}

#[test]
fn framing_accepts_valid_gemini_routes_and_count_tokens() {
    let cfg = sample_gate_config();
    let stream_v1beta = b"POST /v1beta/models/gemini-4-hydrogen:streamGenerateContent?alt=sse HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nContent-Length: 42\r\nX-Goog-Api-Key: dummy\r\nConnection: close\r\n\r\n";
    assert!(matches!(
        parse_request_head(&cfg, stream_v1beta),
        Ok(ParsedHead::Forward {
            route_id: 0,
            protocol: Protocol::Gemini,
            op: RouteOp::StreamGenerateContent,
            content_length: 42,
        })
    ));

    let gen_v1beta1 = b"POST /v1beta1/publishers/google/models/gemini-4-hydrogen:generateContent HTTP/1.1\r\nhost: \t127.0.0.1\t \r\ncontent-length: 16777216\r\n\r\n";
    assert!(matches!(
        parse_request_head(&cfg, gen_v1beta1),
        Ok(ParsedHead::Forward {
            route_id: 1,
            protocol: Protocol::Gemini,
            op: RouteOp::GenerateContent,
            content_length: 16_777_216,
        })
    ));

    let probe_count = b"POST /v1beta1/publishers/google/models/gemini-4-hydrogen:countTokens HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nContent-Length: 2\r\nConnection: close\r\n\r\n";
    assert!(matches!(
        parse_request_head(&cfg, probe_count),
        Ok(ParsedHead::CountTokens {
            protocol: Protocol::Gemini,
            content_length: 2,
        })
    ));

    let zero_cl = b"POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
    assert!(matches!(
        parse_request_head(&cfg, zero_cl),
        Ok(ParsedHead::Forward {
            content_length: 0,
            ..
        })
    ));
}

#[test]
fn framing_rejects_bad_methods_versions_and_paths() {
    let cfg = sample_gate_config();
    expect_reject(
        &cfg,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        RejectReason::BadMethod,
    );
    expect_reject(
        &cfg,
        b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n",
        RejectReason::BadMethod,
    );
    expect_reject(
        &cfg,
        b"POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.0\r\nHost: h\r\nContent-Length: 2\r\n\r\n",
        RejectReason::BadVersion,
    );
    for bad_path in [
        "/v1/models/gemini-4-hydrogen:generateContent",
        "/v1beta1/projects/p/locations/global/publishers/google/models/gemini-4-hydrogen:generateContent",
        "//v1beta/models/gemini-4-hydrogen:generateContent",
        "/v1beta/models/..:generateContent",
        "/v1beta/models/a..b:generateContent",
        "/v1beta/models/a%2fb:generateContent",
        "/v1beta/models/a%2eb:generateContent",
        "/v1beta/models/a\\b:generateContent",
        "/v1beta/models/gemini-4-hydrogen:generateContent?key=abc",
        "/v1beta/models/gemini-4-hydrogen:streamGenerateContent",
        "/v1beta/models/gemini-4-hydrogen:streamGenerateContent?alt=sse&key=abc",
        "/v1beta/models/gemini-4-hydrogen:countTokens?alt=json",
        "/v1beta/models/:generateContent",
    ] {
        let req = format!("POST {bad_path} HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n");
        expect_reject(&cfg, req.as_bytes(), RejectReason::BadPath);
    }
    expect_reject(
        &cfg,
        b"POST /v1beta/models/gemini-4-argon:generateContent HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n",
        RejectReason::DisallowedModel,
    );
    expect_reject(
        &cfg,
        b"POST /v1beta/models/gemini-3.1-flash-lite-image:generateContent HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n",
        RejectReason::DisallowedModel,
    );
    // gemini-4-neon is enabled only for stream_generate_content.
    expect_reject(
        &cfg,
        b"POST /v1beta/models/gemini-4-neon:generateContent HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n",
        RejectReason::DisallowedModel,
    );
    expect_reject(
        &cfg,
        b"POST /v1beta/models/gemini-4-argon:countTokens HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n",
        RejectReason::DisallowedModel,
    );
}

#[test]
fn framing_rejects_smuggling_headers_and_limits() {
    let cfg = sample_gate_config();
    let base = "POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.1\r\n";

    // Bare LF, bare CR, missing terminator, embedded CRLFCRLF, obs-fold, WS before colon.
    expect_reject(
        &cfg,
        b"POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.1\nHost: h\r\nContent-Length: 2\r\n\r\n",
        RejectReason::MalformedHttp,
    );
    expect_reject(
        &cfg,
        b"POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.1\r\nHost: h\rX: 1\r\nContent-Length: 2\r\n\r\n",
        RejectReason::MalformedHttp,
    );
    expect_reject(
        &cfg,
        b"POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n",
        RejectReason::MalformedHttp,
    );
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\n\r\nContent-Length: 2\r\n\r\n").as_bytes(),
        RejectReason::MalformedHttp,
    );
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\n folded: 1\r\nContent-Length: 2\r\n\r\n").as_bytes(),
        RejectReason::MalformedHttp,
    );
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\nContent-Length : 2\r\n\r\n").as_bytes(),
        RejectReason::MalformedHttp,
    );
    expect_reject(
        &cfg,
        format!("{base}Host: a b\r\nContent-Length: 2\r\n\r\n").as_bytes(),
        RejectReason::MalformedHttp,
    );
    expect_reject(
        &cfg,
        b" POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\n",
        RejectReason::MalformedHttp,
    );

    // Host checks.
    expect_reject(
        &cfg,
        format!("{base}Content-Length: 2\r\n\r\n").as_bytes(),
        RejectReason::MissingHost,
    );
    expect_reject(
        &cfg,
        format!("{base}Host:   \r\nContent-Length: 2\r\n\r\n").as_bytes(),
        RejectReason::MissingHost,
    );

    // Duplicate headers (including equal and mixed-case Content-Length).
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\nContent-Length: 2\r\ncontent-length: 2\r\n\r\n").as_bytes(),
        RejectReason::DuplicateHeader,
    );
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\nHOST: h\r\nContent-Length: 2\r\n\r\n").as_bytes(),
        RejectReason::DuplicateHeader,
    );
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\nContent-Length: 2\r\nX-A: 1\r\nx-a: 2\r\n\r\n").as_bytes(),
        RejectReason::DuplicateHeader,
    );

    // Forbidden headers (TE, CE, Upgrade, Expect).
    for hdr in [
        "Transfer-Encoding: chunked",
        "content-encoding: gzip",
        "Upgrade: websocket",
        "EXPECT: 100-continue",
    ] {
        expect_reject(
            &cfg,
            format!("{base}Host: h\r\nContent-Length: 2\r\n{hdr}\r\n\r\n").as_bytes(),
            RejectReason::ForbiddenHeader,
        );
    }

    // Content-Length syntax and bounds.
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\n\r\n").as_bytes(),
        RejectReason::BadContentLength,
    );
    for bad_cl in ["", "2, 2", "-1", "+2", "02", "99999999999999999999abc"] {
        expect_reject(
            &cfg,
            format!("{base}Host: h\r\nContent-Length: {bad_cl}\r\n\r\n").as_bytes(),
            RejectReason::BadContentLength,
        );
    }
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\nContent-Length: 16777217\r\n\r\n").as_bytes(),
        RejectReason::BodyTooLarge,
    );
    expect_reject(
        &cfg,
        format!("{base}Host: h\r\nContent-Length: 999999999999999999999999\r\n\r\n").as_bytes(),
        RejectReason::BodyTooLarge,
    );

    // Oversized header bytes and > MAX_HEADERS_COUNT lines.
    let oversized = vec![b'X'; MAX_HEADER_BYTES + 1];
    expect_reject(&cfg, &oversized, RejectReason::HeaderTooLarge);

    let mut many_hdrs = format!("{base}Host: h\r\nContent-Length: 2\r\n");
    for i in 0..(MAX_HEADERS_COUNT - 1) {
        many_hdrs.push_str(&format!("X-H{i}: 1\r\n"));
    }
    many_hdrs.push_str("\r\n");
    expect_reject(&cfg, many_hdrs.as_bytes(), RejectReason::HeaderTooLarge);
}

#[test]
fn ledger_config_validation() {
    let mut bad = sample_ledger_config();
    bad.cache_discount_ppm = CACHE_DISCOUNT_SCALE + 1;
    assert!(matches!(
        BudgetLedger::new(bad),
        Err(ConfigError::InvalidCacheDiscount)
    ));

    let mut bad = sample_ledger_config();
    bad.deadline_ms = 0;
    assert!(matches!(
        BudgetLedger::new(bad),
        Err(ConfigError::InvalidTimeout)
    ));
    bad.deadline_ms = MAX_TIMEOUT_MS + 1;
    assert!(matches!(
        BudgetLedger::new(bad),
        Err(ConfigError::InvalidTimeout)
    ));

    let mut bad = sample_ledger_config();
    bad.guest_attempt_limit = bad.guest_call_limit - 1;
    assert!(matches!(
        BudgetLedger::new(bad),
        Err(ConfigError::InvalidLimit)
    ));

    let mut bad = sample_ledger_config();
    bad.tripwire_max_rejects = 101;
    assert!(matches!(
        BudgetLedger::new(bad),
        Err(ConfigError::InvalidLimit)
    ));

    let mut bad = sample_ledger_config();
    bad.non_strike_cap = 10_000_001;
    assert!(matches!(
        BudgetLedger::new(bad),
        Err(ConfigError::InvalidLimit)
    ));
}

#[test]
fn ledger_disarmed_blocks_dispatch_and_tripwire_is_monotonic() {
    let mut l = new_ledger(sample_ledger_config());
    assert!(l.tripwire_state() == TripwireState::Disarmed);
    assert!(l.acquire_slot(16, 0) == Err(AdmitDeny::Disarmed));
    assert!(l.record_reject(RejectReason::BadMethod) == ControlEvent::None);
    assert!(l.record_non_strike(NonStrikeKind::EmptyEof) == ControlEvent::None);
    assert_eq!(l.snapshot().strikes, 0);
    assert_eq!(l.snapshot().non_strike_count, 2);

    assert!(l.arm() == ControlEvent::Armed);
    assert!(l.arm() == ControlEvent::None);
    assert!(l.tripwire_state() == TripwireState::Armed);

    assert!(l.record_reject(RejectReason::InputTokenCap) == ControlEvent::None);
    assert_eq!(l.snapshot().strikes, 0);
    assert_eq!(l.snapshot().non_strike_count, 3);

    for _ in 0..4 {
        assert!(l.record_reject(RejectReason::ForbiddenTool) == ControlEvent::None);
    }
    assert_eq!(l.snapshot().strikes, 4);
    assert!(l.record_reject(RejectReason::BadPath) == ControlEvent::Tripwire);
    assert!(l.tripwire_state() == TripwireState::Tripped);
    assert!(l.snapshot().tripwire_killed);
    assert!(l.record_reject(RejectReason::BadPath) == ControlEvent::None);
    assert!(l.arm() == ControlEvent::None);
    assert!(l.acquire_slot(16, 0) == Err(AdmitDeny::Tripped));
}

#[test]
fn ledger_separate_in_flight_and_active_body_bytes_lifetimes() {
    let mut l = new_ledger(sample_ledger_config());
    assert!(l.arm() == ControlEvent::Armed);
    let body_16m = MAX_BODY_BYTES as u64;
    let mut ids = Vec::new();
    for _ in 0..4 {
        match l.acquire_slot(body_16m, 10) {
            Ok(id) => ids.push(id),
            Err(_) => panic!("expected slot"),
        }
    }
    assert_eq!(l.in_flight(), 4);
    assert_eq!(l.active_body_bytes(), MAX_ACTIVE_BODY_BYTES);
    // 5th 16 MiB body rejected as Busy while 4 bodies are still held.
    assert!(l.acquire_slot(body_16m, 10) == Err(AdmitDeny::Busy));

    // Releasing body bytes keeps in_flight held and is idempotent.
    l.release_body(ids[0]);
    l.release_body(ids[0]);
    assert_eq!(l.in_flight(), 4);
    assert_eq!(l.active_body_bytes(), 3 * body_16m);

    // Release remaining bodies and fill up to MAX_IN_FLIGHT = 8.
    for &id in &ids[1..] {
        l.release_body(id);
    }
    for _ in 0..4 {
        match l.acquire_slot(body_16m, 10) {
            Ok(id) => ids.push(id),
            Err(_) => panic!("expected slot after body release"),
        }
    }
    assert_eq!(l.in_flight(), 8);
    // 9th slot rejected even with 0 body bytes.
    assert!(l.acquire_slot(0, 10) == Err(AdmitDeny::Busy));

    for id in ids {
        l.release_unreserved(id);
        l.release_unreserved(id);
    }
    assert_eq!(l.in_flight(), 0);
    assert_eq!(l.active_body_bytes(), 0);
}

#[test]
fn ledger_reservation_429_vs_403_and_eff_out_clamping() {
    let mut cfg = sample_ledger_config();
    cfg.guest_token_limit = 100_000;
    let mut l = new_ledger(cfg);
    assert!(l.arm() == ControlEvent::Armed);

    // req_out = 0 and req_out > 65_536 both clamp to MAX_OUTPUT_TOKENS.
    let s1 = l.acquire_slot(100, 1).ok().unwrap();
    let r1 = l.reserve_call(s1, 1_000, 999_999, 1).ok().unwrap();
    assert_eq!(r1.eff_out, MAX_OUTPUT_TOKENS);
    assert_eq!(r1.est, 66_536);

    // While s1 holds reserved > 0, s2 wanting more than rem gets Busy (429), no pause.
    let s2 = l.acquire_slot(100, 1).ok().unwrap();
    assert!(l.reserve_call(s2, 1_000, 0, 1) == Err(AdmitDeny::Busy));
    assert!(l.snapshot().pause_trigger.is_none());

    // release_unreserved must NOT drop a reserved lease.
    l.release_unreserved(s1);
    assert_eq!(l.in_flight(), 2);

    // Settle s1 to 98_000 charged so rem = 2_000.
    assert!(l.begin_attempt(s1, false, true, 2) == Ok(1));
    let sr = l.settle(
        s1,
        SettleOutcome::Complete {
            usage: ObservedUsage {
                prompt_tokens: 90_000,
                output_tokens: 8_000,
                reasoning_tokens: 1_000,
                cached_tokens: 0,
                total_tokens: 98_000,
            },
            tool_calls: 2,
            refusal: false,
        },
    );
    assert!(sr.settled && sr.charged_tokens == 98_000 && sr.event == ControlEvent::None);

    // Partial clamp: rem = 2_000 >= 1_000 + 256 => eff_out = 1_000.
    let r2 = l.reserve_call(s2, 1_000, 65_536, 3).ok().unwrap();
    assert_eq!(r2.eff_out, 1_000);
    assert_eq!(r2.est, 2_000);
    assert!(l.rollback_reservation(s2));
    assert!(!l.rollback_reservation(s2));

    // Below MIN_OUTPUT_TOKENS with reserved == 0 latches TokenBudget (403).
    let s3 = l.acquire_slot(100, 4).ok().unwrap();
    assert!(
        l.reserve_call(s3, 1_745, 65_536, 4)
            == Err(AdmitDeny::Paused {
                trigger: PauseTrigger::TokenBudget,
                newly_latched: true,
            })
    );
    assert!(
        l.reserve_call(s3, 1, 256, 4)
            == Err(AdmitDeny::Paused {
                trigger: PauseTrigger::TokenBudget,
                newly_latched: false,
            })
    );
    l.release_unreserved(s3);
    assert!(l.finalize());
    assert!(l.snapshot().is_final);
}

#[test]
fn ledger_settlement_discount_incomplete_retry_and_at_most_once() {
    let mut l = new_ledger(sample_ledger_config());
    assert!(l.arm() == ControlEvent::Armed);

    // Retry handshake: 1 initial + at most 1 retry when retryable_401.
    let s1 = l.acquire_slot(50, 1).ok().unwrap();
    let r1 = l.reserve_call(s1, 10_000, 4_000, 1).ok().unwrap();
    assert!(
        l.snapshot().open_leases
            == vec![OpenLease {
                req_id: s1,
                est: r1.est
            }]
    );
    assert!(l.begin_attempt(s1, true, true, 1) == Err(AdmitDeny::RetryNotAllowed));
    assert!(l.begin_attempt(s1, false, true, 1) == Ok(1));
    // Cannot roll back once an attempt has begun.
    assert!(!l.rollback_reservation(s1));
    assert!(l.begin_attempt(s1, false, true, 1) == Err(AdmitDeny::RetryNotAllowed));
    assert!(l.begin_attempt(s1, true, false, 1) == Err(AdmitDeny::RetryNotAllowed));
    assert!(l.begin_attempt(s1, true, true, 1) == Ok(2));
    assert!(l.begin_attempt(s1, true, true, 1) == Err(AdmitDeny::RetryNotAllowed));
    assert!(!l.finalize());

    // Complete with cache discount + ceil_div: 18_000 total, 10_001 cached @ 100_000 ppm
    // => uncached 7_999 + ceil(1_000.1) = 7_999 + 1_001 = 9_000.
    let sr1 = l.settle(
        s1,
        SettleOutcome::Complete {
            usage: ObservedUsage {
                prompt_tokens: 15_000,
                output_tokens: 3_000,
                reasoning_tokens: 1_200,
                cached_tokens: 10_001,
                total_tokens: 18_000,
            },
            tool_calls: 3,
            refusal: true,
        },
    );
    assert!(sr1.settled && sr1.charged_tokens == 9_000);
    // Second settle is a no-op.
    let sr1_dup = l.settle(s1, SettleOutcome::PreStreamZero);
    assert!(!sr1_dup.settled && sr1_dup.charged_tokens == 0);

    // PreStreamZero charges 0 tokens and 0 llm_calls.
    let s2 = l.acquire_slot(10, 2).ok().unwrap();
    assert!(l.reserve_call(s2, 100, 256, 2).is_ok());
    assert!(l.begin_attempt(s2, false, false, 2) == Ok(1));
    let sr2 = l.settle(s2, SettleOutcome::PreStreamZero);
    assert!(sr2.settled && sr2.charged_tokens == 0);
    assert_eq!(l.snapshot().llm_calls, 1);

    // Incomplete debits max(observed_total, est) at weight 1.0.
    let s3 = l.acquire_slot(10, 3).ok().unwrap();
    assert!(l.reserve_call(s3, 1_000, 3_000, 3).is_ok());
    let sr3 = l.settle(
        s3,
        SettleOutcome::Incomplete {
            observed_total: 500,
            tool_calls: 1,
            refusal: false,
        },
    );
    assert!(sr3.settled && sr3.charged_tokens == 4_000);
    let snap = l.snapshot();
    assert_eq!(snap.settled_charged, 13_000);
    assert_eq!(snap.observed_tokens, 18_000);
    assert_eq!(snap.estimated_debit_tokens, 4_000);
    assert_eq!(snap.llm_calls, 2);
    assert_eq!(snap.attempts, 3);
    assert_eq!(snap.tool_calls, 4);
    assert_eq!(snap.refusals, 1);
    assert_eq!(snap.unmetered_disconnects, 1);

    // Out-of-bounds Complete downgrades to Incomplete(4e9) and latches TokenBudget.
    let s4 = l.acquire_slot(10, 4).ok().unwrap();
    assert!(l.reserve_call(s4, 100, 256, 4).is_ok());
    let sr4 = l.settle(
        s4,
        SettleOutcome::Complete {
            usage: ObservedUsage {
                prompt_tokens: u64::MAX,
                output_tokens: 0,
                reasoning_tokens: 0,
                cached_tokens: 0,
                total_tokens: 0,
            },
            tool_calls: 0,
            refusal: false,
        },
    );
    assert!(sr4.settled);
    assert_eq!(sr4.charged_tokens, 4 * MAX_USAGE_FIELD_TOKENS);
    assert!(sr4.event == ControlEvent::Paused(PauseTrigger::TokenBudget));
    assert_eq!(l.snapshot().unmetered_disconnects, 2);
}

#[test]
fn ledger_call_attempt_deadline_auth_and_non_strike_caps() {
    let mut cfg = sample_ledger_config();
    cfg.guest_call_limit = 1;
    cfg.guest_attempt_limit = 2;
    let mut l = new_ledger(cfg);
    assert!(l.arm() == ControlEvent::Armed);

    let s1 = l.acquire_slot(1, 0).ok().unwrap();
    assert!(l.reserve_call(s1, 10, 256, 0).is_ok());
    let s2 = l.acquire_slot(1, 0).ok().unwrap();
    // reserved_calls > 0 => Busy (429), not LlmCallsLimit.
    assert!(l.reserve_call(s2, 10, 256, 0) == Err(AdmitDeny::Busy));
    assert!(l.begin_attempt(s1, false, false, 0) == Ok(1));
    let _ = l.settle(
        s1,
        SettleOutcome::Incomplete {
            observed_total: 10,
            tool_calls: 0,
            refusal: false,
        },
    );
    // Now llm_calls == 1, reserved_calls == 0 => LlmCallsLimit.
    assert!(
        l.reserve_call(s2, 10, 256, 0)
            == Err(AdmitDeny::Paused {
                trigger: PauseTrigger::LlmCallsLimit,
                newly_latched: true,
            })
    );
    // Existing pause_trigger is never overwritten by deadline.
    assert!(l.check_deadline(60_000) == ControlEvent::None);
    l.release_unreserved(s2);

    // Attempt limit.
    let mut cfg2 = sample_ledger_config();
    cfg2.guest_call_limit = 1;
    cfg2.guest_attempt_limit = 1;
    let mut l2 = new_ledger(cfg2);
    assert!(l2.arm() == ControlEvent::Armed);
    let a1 = l2.acquire_slot(1, 0).ok().unwrap();
    assert!(l2.reserve_call(a1, 10, 256, 0).is_ok());
    assert!(l2.begin_attempt(a1, false, true, 0) == Ok(1));
    assert!(
        l2.begin_attempt(a1, true, true, 0)
            == Err(AdmitDeny::Paused {
                trigger: PauseTrigger::AttemptLimit,
                newly_latched: true,
            })
    );
    let _ = l2.settle(a1, SettleOutcome::PreStreamZero);

    // Auth fail latches once and blocks admission.
    let mut l3 = new_ledger(sample_ledger_config());
    assert!(l3.arm() == ControlEvent::Armed);
    assert!(l3.latch_auth_failed() == ControlEvent::AuthFail);
    assert!(l3.latch_auth_failed() == ControlEvent::None);
    assert!(l3.acquire_slot(1, 0) == Err(AdmitDeny::AuthFailed));

    // Deadline and non-strike cap.
    let mut cfg4 = sample_ledger_config();
    cfg4.non_strike_cap = 2;
    let mut l4 = new_ledger(cfg4);
    assert!(l4.arm() == ControlEvent::Armed);
    assert!(l4.check_deadline(59_999) == ControlEvent::None);
    assert!(l4.check_deadline(60_000) == ControlEvent::Paused(PauseTrigger::WallClock));
    assert!(l4.record_non_strike(NonStrikeKind::CountTokens) == ControlEvent::None);
    assert!(l4.record_non_strike(NonStrikeKind::Busy) == ControlEvent::AbortNonStrikeCap);
    assert!(l4.record_non_strike(NonStrikeKind::EmptyEof) == ControlEvent::None);
    assert_eq!(l4.snapshot().strikes, 0);

    // Huge est_input > MAX_USAGE_FIELD_TOKENS latches TokenBudget.
    let mut l5 = new_ledger(sample_ledger_config());
    assert!(l5.arm() == ControlEvent::Armed);
    let h1 = l5.acquire_slot(1, 0).ok().unwrap();
    assert!(
        l5.reserve_call(h1, MAX_USAGE_FIELD_TOKENS + 1, 256, 0)
            == Err(AdmitDeny::Paused {
                trigger: PauseTrigger::TokenBudget,
                newly_latched: true,
            })
    );
    l5.release_unreserved(h1);
}

#[test]
fn ledger_est_input_wire_boundary_req_id_non_reuse_and_latch_monotonicity() {
    // est_input <= MAX_USAGE_FIELD_TOKENS - MAX_OUTPUT_TOKENS keeps total est
    // within the 1e9 fwd_uds wire cap; est_input == MAX_USAGE_FIELD_TOKENS is
    // accepted by the ledger up to MAX_USAGE_FIELD_TOKENS + MAX_OUTPUT_TOKENS
    // (transport/forwarder enforce the 1e9 wire cap on the sum).
    let mut big_cfg = sample_ledger_config();
    big_cfg.guest_token_limit = MAX_TOKEN_LIMIT;
    let mut l = new_ledger(big_cfg);
    assert!(l.arm() == ControlEvent::Armed);

    let r1 = l.acquire_slot(16, 0).ok().unwrap();
    let res1 = l
        .reserve_call(
            r1,
            MAX_USAGE_FIELD_TOKENS - MAX_OUTPUT_TOKENS,
            MAX_OUTPUT_TOKENS,
            0,
        )
        .ok()
        .unwrap();
    assert_eq!(res1.eff_out, MAX_OUTPUT_TOKENS);
    assert_eq!(res1.est, MAX_USAGE_FIELD_TOKENS);
    assert!(l.rollback_reservation(r1));

    let r2 = l.acquire_slot(16, 0).ok().unwrap();
    let res2 = l
        .reserve_call(r2, MAX_USAGE_FIELD_TOKENS, MAX_OUTPUT_TOKENS, 0)
        .ok()
        .unwrap();
    assert_eq!(res2.eff_out, MAX_OUTPUT_TOKENS);
    assert_eq!(res2.est, MAX_USAGE_FIELD_TOKENS + MAX_OUTPUT_TOKENS);
    assert!(l.settle(r2, SettleOutcome::PreStreamZero).settled);

    let r3 = l.acquire_slot(16, 0).ok().unwrap();
    l.release_unreserved(r3);

    // Strictly increasing req_ids; retired IDs are never reused or re-settled.
    let r4 = l.acquire_slot(16, 0).ok().unwrap();
    assert!(r1 < r2 && r2 < r3 && r3 < r4);
    for retired in [r1, r2, r3] {
        let again = l.settle(retired, SettleOutcome::PreStreamZero);
        assert!(!again.settled);
        assert_eq!(again.charged_tokens, 0);
        assert!(!l.rollback_reservation(retired));
    }
    assert!(
        l.reserve_call(r4, MAX_USAGE_FIELD_TOKENS + 1, 1, 0)
            == Err(AdmitDeny::Paused {
                trigger: PauseTrigger::TokenBudget,
                newly_latched: true,
            })
    );
    l.release_unreserved(r4);

    // Latches and cumulative counters stay preserved across every mutating
    // cleanup and terminal operation (including settling past the token limit).
    let mut latch_cfg = sample_ledger_config();
    latch_cfg.guest_token_limit = 1_000;
    latch_cfg.tripwire_max_rejects = 1;
    let mut m = new_ledger(latch_cfg);
    assert!(m.arm() == ControlEvent::Armed);

    let s_unres = m.acquire_slot(10, 0).ok().unwrap();
    let s_rb = m.acquire_slot(10, 0).ok().unwrap();
    let s_settle = m.acquire_slot(10, 0).ok().unwrap();
    assert!(m.reserve_call(s_rb, 10, 10, 0).is_ok());
    assert!(m.reserve_call(s_settle, 10, 10, 0).is_ok());
    assert!(m.begin_attempt(s_settle, false, true, 0) == Ok(1));

    assert!(
        m.check_deadline(latch_cfg.deadline_ms) == ControlEvent::Paused(PauseTrigger::WallClock)
    );
    assert!(m.latch_auth_failed() == ControlEvent::AuthFail);
    assert!(m.record_reject(RejectReason::MalformedHttp) == ControlEvent::Tripwire);

    assert!(m.acquire_slot(1, 0) == Err(AdmitDeny::Tripped));
    assert!(m.reserve_call(s_unres, 1, 1, 0) == Err(AdmitDeny::Tripped));
    assert!(m.begin_attempt(s_settle, true, true, 0) == Err(AdmitDeny::Tripped));
    m.release_body(s_settle);
    m.release_unreserved(s_unres);
    assert!(m.rollback_reservation(s_rb));

    let sr = m.settle(
        s_settle,
        SettleOutcome::Incomplete {
            observed_total: 5_000,
            tool_calls: 1,
            refusal: false,
        },
    );
    assert!(sr.settled);
    assert_eq!(sr.charged_tokens, 5_000);
    // Original WallClock pause trigger is not overwritten by TokenBudget.
    assert!(sr.event == ControlEvent::None);
    assert!(m.finalize());
    assert!(m.arm() == ControlEvent::None);
    m.release_body(s_settle);
    m.release_unreserved(s_unres);
    assert!(!m.rollback_reservation(s_rb));
    assert!(!m.settle(s_settle, SettleOutcome::PreStreamZero).settled);

    let snap = m.snapshot();
    assert!(m.tripwire_state() == TripwireState::Tripped);
    assert!(snap.tripwire_killed);
    assert!(snap.auth_failed);
    assert!(snap.pause_trigger == Some(PauseTrigger::WallClock));
    assert!(snap.is_final);
    assert_eq!(snap.in_flight, 0);
    assert_eq!(snap.settled_charged, 5_000);
    assert_eq!(snap.llm_calls, 1);
    assert_eq!(snap.attempts, 1);
    assert_eq!(snap.tool_calls, 1);
    assert_eq!(snap.strikes, 1);
}
