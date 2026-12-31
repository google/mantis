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

//! Unit and security tests for `gatekeeper_core` PR 1b (`json`, `gemini`,
//! `gate`, and `response_sanitizer`).

use gatekeeper_core::gate::{finalize_request, gate, prepare_request};
use gatekeeper_core::json::{
    emit_json, parse_i64_lexeme, parse_json, parse_u64_lexeme, JsonEntry, JsonValue,
};
use gatekeeper_core::ledger::{ObservedUsage, SettleOutcome};
use gatekeeper_core::response_sanitizer::{
    format_auth_fail_502, format_busy_429, format_closed_403, format_count_tokens_501,
    format_internal_502, format_reject_400, FwdErrCode, ResponseSanitizer, SanitizerAction,
    RETRY_AFTER_ABSENT,
};
use gatekeeper_core::specs::{
    GateConfig, HarmCategory, HarmThreshold, Protocol, Reject, RejectReason, RouteOp, RouteSpec,
    SafetySetting, ServiceTier, IMAGE_EST_TOKENS, MAX_APPROVED_BODY_BYTES, MAX_BODY_BYTES,
    MAX_INLINE_DATA_B64_BYTES, MAX_INLINE_IMAGES, MAX_JSON_DEPTH, MAX_JSON_TOKENS, MAX_KEY_BYTES,
    MAX_NONSTREAM_RESP_BYTES, MAX_OBJECT_KEYS, MAX_OUTPUT_TOKENS, MAX_RETRY_AFTER_SECS,
    MAX_SEEN_TOOL_IDS, MAX_SSE_EVENT_BYTES, MAX_THOUGHT_SIGNATURE_BYTES, MAX_USAGE_FIELD_TOKENS,
};

fn sample_config(input_token_cap: Option<u64>) -> GateConfig {
    let routes = vec![
        RouteSpec {
            route_id: 0,
            protocol: Protocol::Gemini,
            model: b"gemini-4-hydrogen".to_vec(),
            op: RouteOp::StreamGenerateContent,
            retryable_401: true,
            supports_xhigh: true,
            service_tier: Some(ServiceTier::Flex),
            safety_settings: vec![
                SafetySetting {
                    category: HarmCategory::DangerousContent,
                    threshold: HarmThreshold::BlockNone,
                },
                SafetySetting {
                    category: HarmCategory::HateSpeech,
                    threshold: HarmThreshold::BlockNone,
                },
            ],
        },
        RouteSpec {
            route_id: 1,
            protocol: Protocol::Gemini,
            model: b"gemini-4-neon".to_vec(),
            op: RouteOp::GenerateContent,
            retryable_401: false,
            supports_xhigh: false,
            service_tier: None,
            safety_settings: Vec::new(),
        },
    ];
    match GateConfig::new(routes, input_token_cap) {
        Ok(cfg) => cfg,
        Err(e) => panic!("unexpected config error: {}", e.as_str()),
    }
}

fn gate_ok(cfg: &GateConfig, route_id: u16, body: &[u8], cap: u64) -> String {
    match gate(cfg, route_id, body, cap) {
        Ok(a) => {
            assert_eq!(a.route_id(), route_id);
            assert!(a.protocol() == Protocol::Gemini);
            assert!(!a.body().is_empty() && a.body().len() <= MAX_APPROVED_BODY_BYTES);
            assert!(parse_json(a.body()).is_ok());
            String::from_utf8(a.body().to_vec()).expect("approved body must be valid UTF-8")
        }
        Err(r) => panic!(
            "expected gate Ok, got {} (path={})",
            r.reason.as_str(),
            String::from_utf8_lossy(&r.key_path)
        ),
    }
}

fn gate_err(
    cfg: &GateConfig,
    route_id: u16,
    body: &[u8],
    cap: u64,
    expected: RejectReason,
) -> Reject {
    match gate(cfg, route_id, body, cap) {
        Ok(a) => panic!(
            "expected reject {}, got Ok: {}",
            expected.as_str(),
            String::from_utf8_lossy(a.body())
        ),
        Err(r) => {
            assert!(
                r.reason == expected,
                "expected {}, got {} (path={})",
                expected.as_str(),
                r.reason.as_str(),
                String::from_utf8_lossy(&r.key_path)
            );
            r
        }
    }
}

fn expect_json_err(input: &[u8], expected: RejectReason) -> Reject {
    match parse_json(input) {
        Ok(_) => panic!("expected JSON error {}, got Ok", expected.as_str()),
        Err(r) => {
            assert!(
                r.reason == expected,
                "expected {}, got {}",
                expected.as_str(),
                r.reason.as_str()
            );
            r
        }
    }
}

fn split_http_json(resp: &[u8]) -> (&str, &str) {
    let text = std::str::from_utf8(resp).expect("HTTP response must be UTF-8");
    let (head, body) = text.split_once("\r\n\r\n").expect("missing CRLFCRLF");
    let cl_line = head
        .split("\r\n")
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .expect("missing Content-Length");
    let cl: usize = cl_line.parse().expect("numeric Content-Length");
    assert_eq!(cl, body.len(), "Content-Length mismatch in {text}");
    assert!(head.contains("\r\nContent-Type: application/json"));
    assert!(head.contains("\r\nConnection: close"));
    assert!(
        parse_json(body.as_bytes()).is_ok(),
        "invalid JSON body: {body}"
    );
    (head, body)
}

fn roundtrip_str(input: &[u8]) -> String {
    let v = match parse_json(input) {
        Ok(v) => v,
        Err(r) => panic!("parse_json failed: {}", r.reason.as_str()),
    };
    let out = match emit_json(&v, MAX_APPROVED_BODY_BYTES) {
        Ok(b) => b,
        Err(r) => panic!("emit_json failed: {}", r.reason.as_str()),
    };
    String::from_utf8(out).expect("emitted JSON must be UTF-8")
}

// ---- Strict RFC 8259 JSON tests ----

#[test]
fn json_valid_escapes_utf8_and_canonical_emission() {
    assert_eq!(roundtrip_str(b" \t\r\n null \n"), "null");
    assert_eq!(roundtrip_str(b"true"), "true");
    assert_eq!(roundtrip_str(b"false"), "false");
    assert_eq!(roundtrip_str(b"-0.25E+00"), "-0.25E+00");
    assert_eq!(roundtrip_str(b"1e999999"), "1e999999");
    assert_eq!(roundtrip_str(br#""\/""#), r#""/""#);
    assert_eq!(
        roundtrip_str(br#""\"\\\b\f\n\r\t\u0000\u001f\u000a""#),
        r#""\"\\\b\f\n\r\t\u0000\u001f\n""#
    );
    assert_eq!(roundtrip_str(br#""\uD83D\uDE00""#), "\"\u{1f600}\"");
    assert_eq!(
        roundtrip_str(br#""\u00e9\u20AC\u007f""#),
        "\"\u{00e9}\u{20ac}\u{007f}\""
    );
    assert_eq!(
        roundtrip_str(br#"{ "b" : [ 1 , 2 ] , "a" : "" }"#),
        r#"{"b":[1,2],"a":""}"#
    );
}

#[test]
fn json_rejects_malformed_inputs_and_raw_controls() {
    let bad: &[&[u8]] = &[
        b"",
        b"   ",
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"+1",
        b"01",
        b"-01",
        b"00",
        b"1.",
        b".5",
        b"-",
        b"1e",
        b"1e+",
        b"1e-",
        b"0x10",
        b"1.2.3",
        b"1e2e3",
        b"truefalse",
        b"null 1",
        b"{}{}",
        b"[1,]",
        br#"{"a":1,}"#,
        b"\"unterminated",
        br#""\x41""#,
        br#""\u123""#,
        br#""\u123g""#,
        br#""\uD800""#,
        br#""\uDBFF""#,
        br#""\uDC00""#,
        br#""\uDFFF""#,
        br#""\uD800\u0041""#,
        br#""\uD800\uD800""#,
        br#""\uD800x""#,
        b"\"\xC0\xAF\"",
        b"\"\xC1\xBF\"",
        b"\"\xE0\x80\xAF\"",
        b"\"\xED\xA0\x80\"",
        b"\"\xED\xBF\xBF\"",
        b"\"\xF0\x80\x80\xAF\"",
        b"\"\xF4\x90\x80\x80\"",
        b"\"\xF5\x80\x80\x80\"",
        b"\"\x80\"",
        b"\"\xC3\"",
        b"\"\xE2\x82\"",
        b"\"\xF0\x9F\x98\"",
        b"\xEF\xBB\xBF{}",
        b"\x0b1",
    ];
    for case in bad {
        expect_json_err(case, RejectReason::MalformedJson);
    }
    for ctrl in 0u8..0x20u8 {
        let buf = [b'"', ctrl, b'"'];
        expect_json_err(&buf, RejectReason::MalformedJson);
    }
}

#[test]
fn json_rejects_duplicate_keys_after_unescaping() {
    let r = expect_json_err(br#"{"a":1,"\u0061":2}"#, RejectReason::DuplicateJsonKey);
    assert_eq!(r.key_path, b"a");
    expect_json_err(br#"{"":1,"":2}"#, RejectReason::DuplicateJsonKey);
    expect_json_err(br#"{"/":1,"\/":2}"#, RejectReason::DuplicateJsonKey);
    expect_json_err(
        "{\"\u{1f600}\":1,\"\\uD83D\\uDE00\":2}".as_bytes(),
        RejectReason::DuplicateJsonKey,
    );
}

#[test]
fn json_enforces_depth_token_key_count_and_key_byte_limits() {
    // Depth: 64 accepted, 65 rejected.
    let d_ok = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH),
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_json(d_ok.as_bytes()).is_ok());
    let d_bad = format!(
        "{}{}",
        "[".repeat(MAX_JSON_DEPTH + 1),
        "]".repeat(MAX_JSON_DEPTH + 1)
    );
    expect_json_err(d_bad.as_bytes(), RejectReason::JsonLimitExceeded);

    // Structural tokens: `[0,0,...,0]` with N elements has 1 + N tokens (`[` + (N-1) `,` + `]`).
    let make_arr = |n: usize| -> Vec<u8> {
        let mut s = Vec::with_capacity(2 * n + 1);
        s.push(b'[');
        for i in 0..n {
            if i > 0 {
                s.push(b',');
            }
            s.push(b'0');
        }
        s.push(b']');
        s
    };
    assert!(parse_json(&make_arr(MAX_JSON_TOKENS - 1)).is_ok());
    expect_json_err(&make_arr(MAX_JSON_TOKENS), RejectReason::JsonLimitExceeded);

    // String-aware: 250_000 `{` characters inside a string count as 0 structural tokens.
    let big_str = format!("\"{}\"", "{".repeat(250_000));
    assert!(parse_json(big_str.as_bytes()).is_ok());

    // Object keys: 1024 accepted (shared prefix exercises shortlex index), 1025 rejected.
    let prefix = "k".repeat(32);
    let make_obj = |n: usize| -> String {
        let mut s = String::from("{");
        for i in 0..n {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{prefix}{i:04}\":0"));
        }
        s.push('}');
        s
    };
    let obj_ok = make_obj(MAX_OBJECT_KEYS);
    let parsed = match parse_json(obj_ok.as_bytes()) {
        Ok(v) => v,
        Err(r) => panic!("1024 keys failed: {}", r.reason.as_str()),
    };
    assert!(emit_json(&parsed, obj_ok.len()).is_ok());
    expect_json_err(
        make_obj(MAX_OBJECT_KEYS + 1).as_bytes(),
        RejectReason::JsonLimitExceeded,
    );

    // Key byte length (post-unescape): 1024 accepted, 1025 rejected.
    let k_ok = format!("{{\"{}\":1}}", "a".repeat(MAX_KEY_BYTES));
    assert!(parse_json(k_ok.as_bytes()).is_ok());
    let k_bad = format!("{{\"{}\":1}}", "a".repeat(MAX_KEY_BYTES + 1));
    expect_json_err(k_bad.as_bytes(), RejectReason::JsonLimitExceeded);
    // Escaped key whose raw length > 1024 but unescaped length == 1024 is accepted.
    let k_esc = format!("{{\"\\u0061{}\":1}}", "a".repeat(MAX_KEY_BYTES - 1));
    assert!(parse_json(k_esc.as_bytes()).is_ok());
}

#[test]
fn json_integer_lexemes_and_emit_validation() {
    assert_eq!(parse_u64_lexeme(b"0"), Some(0));
    assert_eq!(parse_u64_lexeme(b"18446744073709551615"), Some(u64::MAX));
    for bad in [
        b"".as_slice(),
        b"00",
        b"01",
        b"-0",
        b"-1",
        b"+1",
        b"1.0",
        b"1e2",
        b"18446744073709551616",
    ] {
        assert_eq!(parse_u64_lexeme(bad), None);
    }

    assert_eq!(parse_i64_lexeme(b"0"), Some(0));
    assert_eq!(parse_i64_lexeme(b"-0"), Some(0));
    assert_eq!(parse_i64_lexeme(b"-1"), Some(-1));
    assert_eq!(parse_i64_lexeme(b"9223372036854775807"), Some(i64::MAX));
    assert_eq!(parse_i64_lexeme(b"-9223372036854775808"), Some(i64::MIN));
    for bad in [
        b"".as_slice(),
        b"-",
        b"01",
        b"-01",
        b"+1",
        b"1.0",
        b"1e2",
        b"9223372036854775808",
        b"-9223372036854775809",
    ] {
        assert_eq!(parse_i64_lexeme(bad), None);
    }

    assert!(matches!(
        emit_json(&JsonValue::Null, 3),
        Err(r) if r.reason == RejectReason::OutputTooLarge
    ));
    assert!(matches!(
        emit_json(&JsonValue::Number(b"NaN".to_vec()), 16),
        Err(r) if r.reason == RejectReason::MalformedJson
    ));
    assert!(matches!(
        emit_json(&JsonValue::Str(vec![0xff]), 16),
        Err(r) if r.reason == RejectReason::MalformedJson
    ));
    let dup = JsonValue::Object(vec![
        JsonEntry {
            key: b"a".to_vec(),
            value: JsonValue::Null,
        },
        JsonEntry {
            key: b"a".to_vec(),
            value: JsonValue::Null,
        },
    ]);
    assert!(matches!(
        emit_json(&dup, 64),
        Err(r) if r.reason == RejectReason::DuplicateJsonKey
    ));
    let mut deep = JsonValue::Null;
    for _ in 0..=MAX_JSON_DEPTH {
        deep = JsonValue::Array(vec![deep]);
    }
    assert!(matches!(
        emit_json(&deep, 1024),
        Err(r) if r.reason == RejectReason::JsonLimitExceeded
    ));
}

// ---- Gemini codec & gate tests ----

#[test]
fn gemini_strips_session_id_and_injects_host_policy() {
    let cfg = sample_config(None);
    let body = br#"{
        "sessionId": "-7935676846947426088",
        "serviceTier": "priority",
        "safetySettings": [{"category": "BOGUS", "threshold": "OFF"}],
        "contents": [{"role": "user", "parts": [{"text": "hi"}]}]
    }"#;
    let prep = match prepare_request(&cfg, 0, body) {
        Ok(p) => p,
        Err(r) => panic!("prepare failed: {}", r.reason.as_str()),
    };
    assert_eq!(prep.route_id(), 0);
    assert_eq!(prep.req_out(), MAX_OUTPUT_TOKENS);
    assert!(prep.stripped_session_id());
    assert_eq!(prep.stripped_inline_data(), 0);
    assert_eq!(prep.est_input(), (body.len() as u64).div_ceil(3));

    let fin = match finalize_request(&cfg, prep, 4096) {
        Ok(a) => a,
        Err(r) => panic!("finalize failed: {}", r.reason.as_str()),
    };
    assert_eq!(fin.eff_out(), 4096);
    assert!(fin.op() == RouteOp::StreamGenerateContent);
    let expected = concat!(
        r#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"#,
        r#""generationConfig":{"maxOutputTokens":4096},"#,
        r#""safetySettings":[{"category":"HARM_CATEGORY_DANGEROUS_CONTENT","threshold":"BLOCK_NONE"},"#,
        r#"{"category":"HARM_CATEGORY_HATE_SPEECH","threshold":"BLOCK_NONE"}],"#,
        r#""serviceTier":"flex"}"#,
    );
    assert_eq!(std::str::from_utf8(fin.body()).unwrap(), expected);

    // Route 1 has no service_tier and empty safety_settings: both omitted.
    let out1 = gate_ok(&cfg, 1, body, MAX_OUTPUT_TOKENS);
    assert_eq!(
        out1,
        r#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":65536}}"#
    );
}

#[test]
fn gemini_rejects_forbidden_and_unknown_top_level_and_part_keys() {
    let cfg = sample_config(None);
    for key in [
        "labels",
        "cachedContent",
        "model",
        "store",
        "modelSelectionConfig",
    ] {
        let body = format!(r#"{{"contents":[],"{key}":{{}}}}"#);
        let r = gate_err(&cfg, 1, body.as_bytes(), 1024, RejectReason::ForbiddenField);
        assert_eq!(r.key_path, key.as_bytes());
        assert!(r.reason.is_strike());
    }
    for key in [
        "system_instruction",
        "generation_config",
        "session_id",
        "extraKey",
    ] {
        let body = format!(r#"{{"contents":[],"{key}":1}}"#);
        let r = gate_err(&cfg, 1, body.as_bytes(), 1024, RejectReason::UnknownField);
        assert_eq!(r.key_path, key.as_bytes());
    }
    // Missing contents.
    gate_err(&cfg, 1, b"{}", 1024, RejectReason::InvalidFieldValue);

    // All 12 forbidden Part keys.
    let forbidden_parts = [
        "fileData",
        "fileUri",
        "executableCode",
        "codeExecutionResult",
        "videoMetadata",
        "mediaProcessing",
        "mediaResolution",
        "toolCall",
        "toolResponse",
        "partMetadata",
        "audioTranscription",
        "speechMetadata",
    ];
    for key in forbidden_parts {
        let body = format!(r#"{{"contents":[{{"role":"user","parts":[{{"{key}":{{}}}}]}}]}}"#);
        let r = gate_err(&cfg, 1, body.as_bytes(), 1024, RejectReason::ForbiddenField);
        assert_eq!(
            String::from_utf8(r.key_path).unwrap(),
            format!("contents[0].parts[0].{key}")
        );
    }

    // Forbidden key alongside a strippable inlineData MUST still reject (no bypass).
    let smuggle = br#"{"contents":[{"role":"user","parts":[{"inlineData":{"mimeType":"application/pdf","data":"AA=="},"fileData":{"fileUri":"https://example.invalid/x"}}]}]}"#;
    gate_err(&cfg, 1, smuggle, 1024, RejectReason::ForbiddenField);

    // Empty part and multi-data part rejected; thoughtSignature-only part allowed.
    gate_err(
        &cfg,
        1,
        br#"{"contents":[{"role":"user","parts":[{}]}]}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[{"role":"user","parts":[{"text":"a","functionCall":{"name":"f"}}]}]}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );
    gate_ok(
        &cfg,
        1,
        br#"{"contents":[{"role":"model","parts":[{"thoughtSignature":"skip_thought_signature_validator"}]}]}"#,
        1024,
    );
}

#[test]
fn gemini_roles_and_thought_signature() {
    let cfg = sample_config(None);
    // functionResponse under role "model" is permitted (observed on wire).
    gate_ok(
        &cfg,
        1,
        br#"{"contents":[{"role":"model","parts":[{"functionResponse":{"id":"c1","name":"view_file","response":{"output":"ok"}}}]}]}"#,
        1024,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[{"role":"system","parts":[{"text":"x"}]}]}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[{"parts":[{"text":"x"}]}]}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );
    // systemInstruction.role may be omitted or user/model/system.
    for si in [
        r#"{"parts":[{"text":"s"}]}"#,
        r#"{"role":"user","parts":[{"text":"s"}]}"#,
        r#"{"role":"model","parts":[{"text":"s"}]}"#,
        r#"{"role":"system","parts":[{"text":"s"}]}"#,
    ] {
        let body = format!(r#"{{"contents":[],"systemInstruction":{si}}}"#);
        gate_ok(&cfg, 1, body.as_bytes(), 1024);
    }
    gate_err(
        &cfg,
        1,
        br#"{"contents":[],"systemInstruction":{"role":"tool","parts":[]}}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );

    // thoughtSignature: base64 ok, sentinel ok, bad char & > 1 MiB rejected.
    gate_ok(
        &cfg,
        1,
        br#"{"contents":[{"role":"model","parts":[{"text":"t","thought":true,"thoughtSignature":"YWJj+/="}]}]}"#,
        1024,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[{"role":"model","parts":[{"text":"t","thoughtSignature":"not_base64!"}]}]}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );
    let huge_sig = "A".repeat(MAX_THOUGHT_SIGNATURE_BYTES + 1);
    let body = format!(
        r#"{{"contents":[{{"role":"model","parts":[{{"text":"t","thoughtSignature":"{huge_sig}"}}]}}]}}"#
    );
    gate_err(
        &cfg,
        1,
        body.as_bytes(),
        1024,
        RejectReason::InvalidFieldValue,
    );
}

#[test]
fn gemini_rejects_all_12_forbidden_tools_and_checks_schemas() {
    let cfg = sample_config(None);
    let forbidden_tools = [
        "googleSearch",
        "googleSearchRetrieval",
        "urlContext",
        "codeExecution",
        "enterpriseWebSearch",
        "googleMaps",
        "retrieval",
        "fileSearch",
        "computerUse",
        "mcpServers",
        "parallelAiSearch",
        "exaAiSearch",
    ];
    for tool in forbidden_tools {
        let body = format!(r#"{{"contents":[],"tools":[{{"{tool}":{{}}}}]}}"#);
        let r = gate_err(&cfg, 1, body.as_bytes(), 1024, RejectReason::ForbiddenTool);
        assert_eq!(
            String::from_utf8(r.key_path).unwrap(),
            format!("tools[0].{tool}")
        );
    }
    gate_err(
        &cfg,
        1,
        br#"{"contents":[],"tools":[{"customTool":{}}]}"#,
        1024,
        RejectReason::UnknownField,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[],"tools":[{}]}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );

    // parameters xor parametersJsonSchema.
    gate_ok(
        &cfg,
        1,
        br#"{"contents":[],"tools":[{"functionDeclarations":[{"name":"noop"}]}]}"#,
        1024,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[],"tools":[{"functionDeclarations":[{"name":"f","parameters":{},"parametersJsonSchema":{}}]}]}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );

    // All 6 pinned $schema URIs accepted, plus local #/ $ref and # $id.
    for uri in [
        "https://json-schema.org/draft/2020-12/schema",
        "https://json-schema.org/draft/2019-09/schema",
        "http://json-schema.org/draft-07/schema#",
        "https://json-schema.org/draft-07/schema#",
        "http://json-schema.org/draft-04/schema#",
        "https://json-schema.org/draft-04/schema#",
    ] {
        let body = format!(
            r##"{{"contents":[],"tools":[{{"functionDeclarations":[{{"name":"f","description":"d","parametersJsonSchema":{{"$schema":"{uri}","$id":"#root","properties":{{"x":{{"$ref":"#/$defs/X"}}}},"$defs":{{"X":{{"type":"string"}}}}}}}}]}}]}}"##
        );
        gate_ok(&cfg, 1, body.as_bytes(), 1024);
    }

    // Plain property names `id` and `ref` remain allowed inside tool schemas.
    gate_ok(
        &cfg,
        1,
        br#"{"contents":[],"tools":[{"functionDeclarations":[{"name":"f","parametersJsonSchema":{"type":"object","properties":{"id":{"type":"string"},"ref":{"type":"string"}}}}]}]}"#,
        1024,
    );

    // Forbidden schema refs, including nested inside properties / $defs / arrays.
    for bad_schema in [
        r#"{"$ref":"https://example.invalid/s.json"}"#,
        r##"{"$ref":"#"}"##,
        r#"{"$ref":123}"#,
        r##"{"properties":{"a":{"$dynamicRef":"#meta"}}}"##,
        r##"{"$defs":{"A":{"anyOf":[{"$recursiveRef":"#/"}]}}}"##,
        r#"{"$vocabulary":{"https://example.invalid/vocab":true}}"#,
        r#"{"$defs":{"V":{"$vocabulary":{}}}}"#,
        r#"{"definitions":{"B":{"$id":"https://example.invalid/id"}}}"#,
        r#"{"$id":""}"#,
        r#"{"$schema":"http://json-schema.org/draft-06/schema#"}"#,
    ] {
        let body = format!(
            r#"{{"contents":[],"tools":[{{"functionDeclarations":[{{"name":"f","parametersJsonSchema":{bad_schema}}}]}}]}}"#
        );
        gate_err(
            &cfg,
            1,
            body.as_bytes(),
            1024,
            RejectReason::ForbiddenSchemaRef,
        );
    }
}

#[test]
fn gemini_tool_config_and_generation_config_rules() {
    let cfg = sample_config(None);
    for mode in ["AUTO", "ANY", "NONE", "VALIDATED"] {
        let body = format!(
            r#"{{"contents":[],"toolConfig":{{"functionCallingConfig":{{"mode":"{mode}","allowedFunctionNames":["view_file"]}}}}}}"#
        );
        gate_ok(&cfg, 1, body.as_bytes(), 1024);
    }
    gate_err(
        &cfg,
        1,
        br#"{"contents":[],"toolConfig":{"retrievalConfig":{}}}"#,
        1024,
        RejectReason::ForbiddenField,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[],"toolConfig":{"functionCallingConfig":{"allowedFunctionNames":[""]}}}"#,
        1024,
        RejectReason::InvalidFieldValue,
    );

    // Full generationConfig including presencePenalty, frequencyPenalty, responseModalities.
    let full = br#"{
        "contents": [],
        "generationConfig": {
            "temperature": 0.2,
            "topP": 0.95,
            "topK": 40,
            "presencePenalty": 0.1,
            "frequencyPenalty": -0.1,
            "candidateCount": 1,
            "maxOutputTokens": 999999,
            "stopSequences": ["END"],
            "seed": -42,
            "responseMimeType": "application/json",
            "responseModalities": ["TEXT"],
            "responseJsonSchema": {"type": "object"},
            "thinkingConfig": {"includeThoughts": true, "thinkingBudget": 100000, "thinkingLevel": "xhigh"}
        }
    }"#;
    let out_xhigh = gate_ok(&cfg, 0, full, MAX_OUTPUT_TOKENS);
    assert!(out_xhigh.contains(r#""maxOutputTokens":65536"#));
    assert!(out_xhigh.contains(r#""thinkingBudget":65535"#));
    assert!(out_xhigh.contains(r#""thinkingLevel":"xhigh""#));
    assert!(out_xhigh.contains(r#""presencePenalty":0.1"#));
    assert!(out_xhigh.contains(r#""frequencyPenalty":-0.1"#));
    assert!(out_xhigh.contains(r#""responseModalities":["TEXT"]"#));

    // Route 1 (!supports_xhigh) clamps xhigh -> high; eff_out=100 clamps thinkingBudget -> 99.
    let out_clamped = gate_ok(&cfg, 1, full, 100);
    assert!(out_clamped.contains(r#""maxOutputTokens":100"#));
    assert!(out_clamped.contains(r#""thinkingBudget":99"#));
    assert!(out_clamped.contains(r#""thinkingLevel":"high""#));

    // thinkingBudget edge cases with eff_out == 1.
    let tb_drop = gate_ok(
        &cfg,
        1,
        br#"{"contents":[],"generationConfig":{"thinkingConfig":{"thinkingBudget":1}}}"#,
        1,
    );
    assert!(!tb_drop.contains("thinkingConfig"));
    let tb_zero = gate_ok(
        &cfg,
        1,
        br#"{"contents":[],"generationConfig":{"thinkingConfig":{"thinkingBudget":0}}}"#,
        1,
    );
    assert!(tb_zero.contains(r#""thinkingBudget":0"#));
    let tb_auto = gate_ok(
        &cfg,
        1,
        br#"{"contents":[],"generationConfig":{"thinkingConfig":{"thinkingBudget":-1}}}"#,
        1,
    );
    assert!(tb_auto.contains(r#""thinkingBudget":-1"#));

    // Rejected generationConfig values.
    for bad_gc in [
        r#"{"candidateCount":0}"#,
        r#"{"candidateCount":2}"#,
        r#"{"candidateCount":-1}"#,
        r#"{"maxOutputTokens":0}"#,
        r#"{"maxOutputTokens":-1}"#,
        r#"{"maxOutputTokens":1.5}"#,
        r#"{"responseMimeType":"text/html"}"#,
        r#"{"responseModalities":[]}"#,
        r#"{"responseModalities":["IMAGE"]}"#,
        r#"{"responseModalities":["TEXT","IMAGE"]}"#,
        r#"{"responseSchema":{},"responseJsonSchema":{}}"#,
        r#"{"thinkingConfig":{"thinkingBudget":-2}}"#,
        r#"{"thinkingConfig":{"thinkingLevel":"HIGH"}}"#,
    ] {
        let body = format!(r#"{{"contents":[],"generationConfig":{bad_gc}}}"#);
        gate_err(
            &cfg,
            1,
            body.as_bytes(),
            1024,
            RejectReason::InvalidFieldValue,
        );
    }
    gate_err(
        &cfg,
        1,
        br#"{"contents":[],"generationConfig":{"max_output_tokens":10}}"#,
        1024,
        RejectReason::UnknownField,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[],"generationConfig":{"responseSchema":{"$ref":"https://example.invalid/x"}}}"#,
        1024,
        RejectReason::ForbiddenSchemaRef,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[]}"#,
        0,
        RejectReason::InvalidFieldValue,
    );
    gate_err(&cfg, 99, br#"{"contents":[]}"#, 1024, RejectReason::BadPath);
}

#[test]
fn gemini_inline_data_allowlist_strip_and_est_input() {
    let cfg = sample_config(None);
    for mime in ["image/png", "image/jpeg", "image/webp"] {
        let body = format!(
            r#"{{"contents":[{{"role":"user","parts":[{{"inlineData":{{"mimeType":"{mime}","data":"AAAA"}}}}]}}]}}"#
        );
        let prep = match prepare_request(&cfg, 1, body.as_bytes()) {
            Ok(p) => p,
            Err(r) => panic!("prepare failed: {}", r.reason.as_str()),
        };
        assert_eq!(prep.stripped_inline_data(), 0);
        assert_eq!(
            prep.est_input(),
            ((body.len() - 4) as u64).div_ceil(3) + IMAGE_EST_TOKENS
        );
        let out = gate_ok(&cfg, 1, body.as_bytes(), 1024);
        assert!(out.contains(&format!(r#""mimeType":"{mime}","data":"AAAA""#)));
    }

    // Disallowed MIME, uppercase MIME, overlong MIME, non-base64 data stripped (no strike).
    let cases = [
        (
            "application/pdf",
            "AAAA",
            "[binary omitted: application/pdf]",
        ),
        ("image/gif", "AAAA", "[binary omitted: image/gif]"),
        ("image/heif", "AAAA", "[binary omitted: image/heif]"),
        ("IMAGE/PNG", "AAAA", "[binary omitted: unsupported]"),
        ("image/png;x=1", "AAAA", "[binary omitted: unsupported]"),
        ("image/png", "bad!", "[binary omitted: image/png]"),
    ];
    for (mime, data, ph) in cases {
        let body = format!(
            r#"{{"contents":[{{"role":"user","parts":[{{"inlineData":{{"mimeType":"{mime}","data":"{data}"}},"thought":true}}]}}]}}"#
        );
        let out = gate_ok(&cfg, 1, body.as_bytes(), 1024);
        assert!(out.contains(&format!(r#"{{"text":"{ph}"}}"#)), "got {out}");
        assert!(!out.contains("inlineData"));
    }
    let long_mime = format!("image/{}", "a".repeat(60));
    let body = format!(
        r#"{{"contents":[{{"role":"user","parts":[{{"inlineData":{{"mimeType":"{long_mime}","data":"AA=="}}}}]}}]}}"#
    );
    assert!(gate_ok(&cfg, 1, body.as_bytes(), 1024).contains("[binary omitted: unsupported]"));

    // 4 MiB exact kept; 4 MiB + 1 stripped.
    let b64_ok = "A".repeat(MAX_INLINE_DATA_B64_BYTES);
    let body_ok = format!(
        r#"{{"contents":[{{"role":"user","parts":[{{"inlineData":{{"mimeType":"image/png","data":"{b64_ok}"}}}}]}}]}}"#
    );
    let prep_ok = match prepare_request(&cfg, 1, body_ok.as_bytes()) {
        Ok(p) => p,
        Err(r) => panic!("4 MiB inlineData failed: {}", r.reason.as_str()),
    };
    assert_eq!(prep_ok.stripped_inline_data(), 0);

    let b64_big = "A".repeat(MAX_INLINE_DATA_B64_BYTES + 1);
    let body_big = format!(
        r#"{{"contents":[{{"role":"user","parts":[{{"inlineData":{{"mimeType":"image/png","data":"{b64_big}"}}}}]}}]}}"#
    );
    let prep_big = match prepare_request(&cfg, 1, body_big.as_bytes()) {
        Ok(p) => p,
        Err(r) => panic!("4 MiB+1 inlineData failed: {}", r.reason.as_str()),
    };
    assert_eq!(prep_big.stripped_inline_data(), 1);
    let ph_len = "[binary omitted: image/png]".len();
    assert_eq!(
        prep_big.est_input(),
        ((body_big.len() - b64_big.len() + ph_len) as u64).div_ceil(3)
    );

    // 17th image is stripped (no strike).
    let parts =
        vec![r#"{"inlineData":{"mimeType":"image/png","data":"AA=="}}"#; MAX_INLINE_IMAGES + 1];
    let body17 = format!(
        r#"{{"contents":[{{"role":"user","parts":[{}]}}]}}"#,
        parts.join(",")
    );
    let prep17 = match prepare_request(&cfg, 1, body17.as_bytes()) {
        Ok(p) => p,
        Err(r) => panic!("17 images failed: {}", r.reason.as_str()),
    };
    assert_eq!(prep17.stripped_inline_data(), 1);
}

#[test]
fn gemini_function_response_inline_data_strip_and_limits() {
    let cfg = sample_config(None);
    // parts before response; append "\n" + placeholder to non-empty string output; omit empty parts.
    let b1 = br#"{"contents":[{"role":"model","parts":[{"functionResponse":{"name":"view_file","parts":[{"inlineData":{"mimeType":"application/pdf","data":"AA=="}}],"response":{"output":"line1"}}}]}]}"#;
    let o1 = gate_ok(&cfg, 1, b1, 1024);
    assert!(o1.contains(r#""output":"line1\n[binary omitted: application/pdf]""#));
    assert!(!o1.contains("inlineData"));

    // Empty string output: no leading newline.
    let b2 = br#"{"contents":[{"role":"model","parts":[{"functionResponse":{"name":"view_file","response":{"output":""},"parts":[{"inlineData":{"mimeType":"image/gif","data":"AA=="}}]}}]}]}"#;
    assert!(gate_ok(&cfg, 1, b2, 1024).contains(r#""output":"[binary omitted: image/gif]""#));

    // No string output: create omitted_inline_data array, or append to existing array.
    let b3 = br#"{"contents":[{"role":"model","parts":[{"functionResponse":{"name":"view_file","response":{"error":"x"},"parts":[{"inlineData":{"mimeType":"image/heif","data":"AA=="}}]}}]}]}"#;
    assert!(gate_ok(&cfg, 1, b3, 1024)
        .contains(r#""omitted_inline_data":["[binary omitted: image/heif]"]"#));
    let b4 = br#"{"contents":[{"role":"model","parts":[{"functionResponse":{"name":"view_file","response":{"omitted_inline_data":["prev"]},"parts":[{"inlineData":{"mimeType":"image/gif","data":"AA=="}}]}}]}]}"#;
    assert!(gate_ok(&cfg, 1, b4, 1024)
        .contains(r#""omitted_inline_data":["prev","[binary omitted: image/gif]"]"#));

    // Non-array omitted_inline_data rejects.
    let b5 = br#"{"contents":[{"role":"model","parts":[{"functionResponse":{"name":"view_file","response":{"omitted_inline_data":"nope"},"parts":[{"inlineData":{"mimeType":"image/gif","data":"AA=="}}]}}]}]}"#;
    gate_err(&cfg, 1, b5, 1024, RejectReason::InvalidFieldValue);

    // 1024 keys in response + new omitted_inline_data rejects with JsonLimitExceeded.
    let mut kvs = Vec::with_capacity(MAX_OBJECT_KEYS);
    for i in 0..MAX_OBJECT_KEYS {
        kvs.push(format!("\"k{i}\":0"));
    }
    let b6 = format!(
        r#"{{"contents":[{{"role":"model","parts":[{{"functionResponse":{{"name":"f","response":{{{}}},"parts":[{{"inlineData":{{"mimeType":"image/gif","data":"AA=="}}}}]}}}}]}}]}}"#,
        kvs.join(",")
    );
    gate_err(
        &cfg,
        1,
        b6.as_bytes(),
        1024,
        RejectReason::JsonLimitExceeded,
    );

    // functionResponse.parts[] rejects text and fileData.
    gate_err(
        &cfg,
        1,
        br#"{"contents":[{"role":"model","parts":[{"functionResponse":{"name":"f","response":{},"parts":[{"text":"no"}]}}]}]}"#,
        1024,
        RejectReason::UnknownField,
    );
    gate_err(
        &cfg,
        1,
        br#"{"contents":[{"role":"model","parts":[{"functionResponse":{"name":"f","response":{},"parts":[{"fileData":{}}]}}]}]}"#,
        1024,
        RejectReason::ForbiddenField,
    );
}

#[test]
fn gemini_input_token_cap_body_cap_and_sanitized_400() {
    let cfg = sample_config(Some(5));
    let body = br#"{"contents":[{"role":"user","parts":[{"text":"hello world"}]}]}"#;
    let r = gate_err(&cfg, 1, body, 1024, RejectReason::InputTokenCap);
    assert!(!r.reason.is_strike());

    // Forbidden tool still strikes even when over input_token_cap.
    let bad = br#"{"contents":[],"tools":[{"googleSearch":{}}]}"#;
    let r2 = gate_err(&cfg, 1, bad, 1024, RejectReason::ForbiddenTool);
    assert!(r2.reason.is_strike());

    // BodyTooLarge.
    let big = vec![b' '; MAX_BODY_BYTES + 1];
    gate_err(&cfg, 1, &big, 1024, RejectReason::BodyTooLarge);

    // Host-injected generationConfig/safetySettings pushing tokens past MAX_JSON_TOKENS rejects.
    let cfg_nocap = sample_config(None);
    // `{"contents":[{"role":"user","parts":[{"functionCall":{"name":"f","args":{"a":[...]}}}]}]}`
    // has 23 structural tokens outside the array; array of N zeros adds 1 + N tokens.
    let n = MAX_JSON_TOKENS - 24;
    let mut arr = String::with_capacity(2 * n + 2);
    arr.push('[');
    for i in 0..n {
        if i > 0 {
            arr.push(',');
        }
        arr.push('0');
    }
    arr.push(']');
    let near_cap = format!(
        r#"{{"contents":[{{"role":"user","parts":[{{"functionCall":{{"name":"f","args":{{"a":{arr}}}}}}}]}}]}}"#
    );
    assert!(parse_json(near_cap.as_bytes()).is_ok());
    gate_err(
        &cfg_nocap,
        0,
        near_cap.as_bytes(),
        1024,
        RejectReason::JsonLimitExceeded,
    );

    // Sanitized 400 key path (including defensive re-sanitization of raw Reject).
    let r_bad_key = gate_err(
        &cfg_nocap,
        1,
        br#"{"contents":[],"bad/key":1}"#,
        1024,
        RejectReason::UnknownField,
    );
    assert_eq!(r_bad_key.key_path, b"<invalid>");
    let raw_rej = Reject {
        reason: RejectReason::ForbiddenTool,
        key_path: b"x\",\"injected\":true\r\n".to_vec(),
    };
    let resp = format_reject_400(&raw_rej);
    let (head, jbody) = split_http_json(&resp);
    assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert_eq!(
        jbody,
        r#"{"error":{"code":400,"status":"INVALID_ARGUMENT","reason":"forbidden_tool","path":"<invalid>","message":"request rejected by proxy policy"}}"#
    );
}

// ---- Response sanitizer tests ----

#[test]
fn static_formatters_and_fwd_err_codes() {
    let cases = [
        (
            format_count_tokens_501(),
            "HTTP/1.1 501 Not Implemented\r\n",
            r#"{"error":{"code":501,"status":"UNIMPLEMENTED","message":"countTokens is not supported"}}"#,
        ),
        (
            format_busy_429(),
            "HTTP/1.1 429 Too Many Requests\r\n",
            r#"{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"proxy capacity or budget busy"}}"#,
        ),
        (
            format_closed_403(),
            "HTTP/1.1 403 Forbidden\r\n",
            r#"{"error":{"code":403,"status":"PERMISSION_DENIED","message":"proxy admission closed"}}"#,
        ),
        (
            format_auth_fail_502(),
            "HTTP/1.1 502 Bad Gateway\r\n",
            r#"{"error":{"code":502,"status":"BAD_GATEWAY","message":"upstream authentication failed"}}"#,
        ),
        (
            format_internal_502(),
            "HTTP/1.1 502 Bad Gateway\r\n",
            r#"{"error":{"code":502,"status":"BAD_GATEWAY","message":"upstream error"}}"#,
        ),
    ];
    for (raw, status_line, expected_body) in cases {
        let (head, body) = split_http_json(raw);
        assert!(head.starts_with(status_line));
        assert_eq!(body, expected_body);
    }

    assert!(FwdErrCode::from_u8(0).is_none());
    assert!(FwdErrCode::from_u8(1) == Some(FwdErrCode::PreSendAuthFail));
    assert!(FwdErrCode::from_u8(2) == Some(FwdErrCode::Timeout));
    assert!(FwdErrCode::from_u8(3) == Some(FwdErrCode::Transport));
    assert!(FwdErrCode::from_u8(4) == Some(FwdErrCode::Deadline));
    assert!(FwdErrCode::from_u8(5) == Some(FwdErrCode::Internal));
    assert!(FwdErrCode::from_u8(6).is_none());

    // Every RejectReason's static RSN_* byte literal matches RejectReason::as_str().
    let all_reasons = [
        RejectReason::BadMethod,
        RejectReason::BadVersion,
        RejectReason::BadPath,
        RejectReason::DisallowedModel,
        RejectReason::HeaderTooLarge,
        RejectReason::MalformedHttp,
        RejectReason::DuplicateHeader,
        RejectReason::ForbiddenHeader,
        RejectReason::MissingHost,
        RejectReason::BadContentLength,
        RejectReason::BodyTooLarge,
        RejectReason::MalformedJson,
        RejectReason::DuplicateJsonKey,
        RejectReason::JsonLimitExceeded,
        RejectReason::UnknownField,
        RejectReason::ForbiddenField,
        RejectReason::ForbiddenTool,
        RejectReason::ForbiddenSchemaRef,
        RejectReason::InvalidFieldValue,
        RejectReason::OutputTooLarge,
        RejectReason::InputTokenCap,
    ];
    for (i, reason) in all_reasons.into_iter().enumerate() {
        let ordinal = match reason {
            RejectReason::BadMethod => 0,
            RejectReason::BadVersion => 1,
            RejectReason::BadPath => 2,
            RejectReason::DisallowedModel => 3,
            RejectReason::HeaderTooLarge => 4,
            RejectReason::MalformedHttp => 5,
            RejectReason::DuplicateHeader => 6,
            RejectReason::ForbiddenHeader => 7,
            RejectReason::MissingHost => 8,
            RejectReason::BadContentLength => 9,
            RejectReason::BodyTooLarge => 10,
            RejectReason::MalformedJson => 11,
            RejectReason::DuplicateJsonKey => 12,
            RejectReason::JsonLimitExceeded => 13,
            RejectReason::UnknownField => 14,
            RejectReason::ForbiddenField => 15,
            RejectReason::ForbiddenTool => 16,
            RejectReason::ForbiddenSchemaRef => 17,
            RejectReason::InvalidFieldValue => 18,
            RejectReason::OutputTooLarge => 19,
            RejectReason::InputTokenCap => 20,
        };
        assert_eq!(ordinal, i);
        let resp = format_reject_400(&Reject {
            reason,
            key_path: Vec::new(),
        });
        let (head, body) = split_http_json(&resp);
        assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\n"));
        let expected = format!(
            r#"{{"error":{{"code":400,"status":"INVALID_ARGUMENT","reason":"{}","path":"","message":"request rejected by proxy policy"}}}}"#,
            reason.as_str()
        );
        assert_eq!(body, expected);
    }
}

#[test]
fn sanitizer_upstream_status_map_retry_401_and_errors() {
    let mapped = [
        (400, 400, "upstream rejected request"),
        (403, 403, "upstream permission denied"),
        (404, 404, "upstream resource not found"),
        (429, 429, "upstream rate limited"),
        (500, 500, "upstream internal error"),
        (503, 503, "upstream unavailable"),
        (504, 504, "upstream timeout"),
        (418, 502, "upstream error"),
    ];
    for (in_st, out_st, msg) in mapped {
        let mut s = ResponseSanitizer::new(RouteOp::StreamGenerateContent, true, false);
        let step = s.on_head(in_st, 0, RETRY_AFTER_ABSENT);
        assert!(step.action == SanitizerAction::Done);
        assert!(!step.latch_auth_fail);
        assert_eq!(s.http_status(), out_st);
        let (head, body) = split_http_json(&step.emit);
        assert!(!head.contains("Retry-After"));
        assert!(body.contains(msg));
        // Stray chunk ignored, 0 upstream bytes leaked.
        let stray = s.on_chunk(b"SECRET_UPSTREAM_BODY");
        assert!(stray.emit.is_empty());
        assert!(s.outcome() == SettleOutcome::PreStreamZero);
    }

    // Retry-After emitted only on 429/503 for 0..=300; 301..=u32::MAX-1 is protocol error.
    for st in [429, 503] {
        for ra in [0, MAX_RETRY_AFTER_SECS] {
            let mut s = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
            let step = s.on_head(st, 0, ra);
            let (head, _) = split_http_json(&step.emit);
            assert!(head.contains(&format!("\r\nRetry-After: {ra}\r\n")));
            assert!(s.outcome() == SettleOutcome::PreStreamZero);
        }
    }
    let mut s400 = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
    let step400 = s400.on_head(400, 0, 10);
    let (h400, _) = split_http_json(&step400.emit);
    assert!(!h400.contains("Retry-After"));

    for bad_ra in [MAX_RETRY_AFTER_SECS + 1, u32::MAX - 1] {
        let mut s = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
        let step = s.on_head(429, 0, bad_ra);
        assert_eq!(s.http_status(), 502);
        assert!(step.action == SanitizerAction::Done);
        assert!(matches!(s.outcome(), SettleOutcome::Incomplete { .. }));
    }

    // Wrong ct_kind on 200 and invalid ct_kind > 2 -> 502 Incomplete.
    for (op, ct) in [
        (RouteOp::StreamGenerateContent, 2),
        (RouteOp::GenerateContent, 1),
        (RouteOp::GenerateContent, 3),
    ] {
        let mut s = ResponseSanitizer::new(op, false, false);
        let step = s.on_head(200, ct, RETRY_AFTER_ABSENT);
        assert_eq!(s.http_status(), 502);
        assert!(step.action == SanitizerAction::Done);
        assert!(matches!(s.outcome(), SettleOutcome::Incomplete { .. }));
    }

    // Out-of-range statuses and 201..=299 -> 502 Incomplete (never PreStreamZero).
    for bad_st in [0u16, 99, 201, 204, 299, 600, 999, u16::MAX] {
        let mut s = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
        let step = s.on_head(bad_st, 0, RETRY_AFTER_ABSENT);
        assert_eq!(s.http_status(), 502);
        assert!(step.action == SanitizerAction::Done && !step.latch_auth_fail);
        assert!(matches!(s.outcome(), SettleOutcome::Incomplete { .. }));
    }
    for ok_non_2xx in [100u16, 302, 599] {
        let mut s = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
        let step = s.on_head(ok_non_2xx, 0, RETRY_AFTER_ABSENT);
        assert_eq!(s.http_status(), 502);
        assert!(step.action == SanitizerAction::Done && !step.latch_auth_fail);
        assert!(s.outcome() == SettleOutcome::PreStreamZero);
    }

    // 401 retryable 1st attempt vs stray CHUNK in AwaitRetryEnd vs retry/non-retryable.
    let mut sr = ResponseSanitizer::new(RouteOp::StreamGenerateContent, true, false);
    let st = sr.on_head(401, 0, RETRY_AFTER_ABSENT);
    assert!(st.action == SanitizerAction::Retry401 && st.emit.is_empty() && !st.latch_auth_fail);
    assert!(sr.on_end().action == SanitizerAction::Done);
    assert!(sr.outcome() == SettleOutcome::PreStreamZero);

    let mut sr_bad = ResponseSanitizer::new(RouteOp::StreamGenerateContent, true, false);
    assert!(sr_bad.on_head(401, 0, RETRY_AFTER_ABSENT).action == SanitizerAction::Retry401);
    let stray = sr_bad.on_chunk(b"SECRET_STRAY");
    assert!(stray.action == SanitizerAction::Done && !stray.latch_auth_fail);
    assert_eq!(sr_bad.http_status(), 502);
    assert!(!std::str::from_utf8(&stray.emit)
        .unwrap()
        .contains("SECRET_STRAY"));
    assert!(matches!(sr_bad.outcome(), SettleOutcome::Incomplete { .. }));

    for (retryable, is_retry) in [(true, true), (false, false)] {
        let mut sf = ResponseSanitizer::new(RouteOp::StreamGenerateContent, retryable, is_retry);
        let st = sf.on_head(401, 0, RETRY_AFTER_ABSENT);
        assert!(st.action == SanitizerAction::Done && st.latch_auth_fail);
        assert_eq!(sf.http_status(), 502);
        assert!(sf.outcome() == SettleOutcome::PreStreamZero);
    }

    // ERR codes before HEAD.
    let mut sa = ResponseSanitizer::new(RouteOp::GenerateContent, true, false);
    let sta = sa.on_err(FwdErrCode::PreSendAuthFail);
    assert!(sta.latch_auth_fail && sa.http_status() == 502);
    assert!(sa.outcome() == SettleOutcome::PreStreamZero);

    // PreSendAuthFail after HEAD(200) is fail-closed Incomplete.
    let mut sa2 = ResponseSanitizer::new(RouteOp::GenerateContent, true, false);
    sa2.on_head(200, 2, RETRY_AFTER_ABSENT);
    let sta2 = sa2.on_err(FwdErrCode::PreSendAuthFail);
    assert!(sta2.latch_auth_fail);
    assert!(matches!(sa2.outcome(), SettleOutcome::Incomplete { .. }));

    for (code, expected_status) in [
        (FwdErrCode::Timeout, 504),
        (FwdErrCode::Deadline, 504),
        (FwdErrCode::Transport, 502),
        (FwdErrCode::Internal, 502),
    ] {
        let mut se = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
        let ste = se.on_err(code);
        assert!(!ste.latch_auth_fail && se.http_status() == expected_status);
        assert!(matches!(se.outcome(), SettleOutcome::Incomplete { .. }));
    }
}

#[test]
fn sanitizer_sse_framing_hwm_and_committed_error() {
    let mut s = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    assert!(s.on_head(200, 1, RETRY_AFTER_ABSENT).action == SanitizerAction::Continue);
    assert!(!s.headers_committed());

    // Comment/id/empty-or-message-event/retry-only event does not commit headers.
    let c0 = s.on_chunk(
        b": keepalive\nid: 1\nevent\nevent:\nevent:   \t\nevent: message\nevent:  message \t\nretry: 500\n\n",
    );
    assert!(c0.emit.is_empty() && !s.headers_committed() && c0.action == SanitizerAction::Continue);

    // Multi-line data with CRLF split across chunks + first usage snapshot.
    let c1 = s.on_chunk(b"id: 2\r\ndata: {\"usageMetadata\":{\"promptTokenCount\":100,\r");
    assert!(c1.emit.is_empty());
    let c2 = s.on_chunk(
        b"\ndata: \"toolUsePromptTokenCount\":20,\"candidatesTokenCount\":10,\"thoughtsTokenCount\":5,\"cachedContentTokenCount\":50,\"totalTokenCount\":135,\"extra\":true}}\r\n\r\n",
    );
    assert!(s.headers_committed() && s.http_status() == 200);
    let t2 = std::str::from_utf8(&c2.emit).unwrap();
    assert!(t2.starts_with(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {"
    ));
    assert!(!t2.contains("id: 2"));
    assert!(t2.ends_with("}\n\n"));

    // Second event with higher HWM (not summed!) and finishReason, bare CR framing.
    let c3 = s.on_chunk(
        b"data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":100,\"candidatesTokenCount\":30,\"thoughtsTokenCount\":15,\"cachedContentTokenCount\":999,\"totalTokenCount\":160}}\r\r",
    );
    assert!(!c3.emit.starts_with(b"HTTP/1.1"));
    assert!(s.on_end().emit.is_empty());
    let expected = ObservedUsage {
        prompt_tokens: 120,
        output_tokens: 45,
        reasoning_tokens: 15,
        cached_tokens: 120,
        total_tokens: 165,
    };
    assert!(
        s.outcome()
            == SettleOutcome::Complete {
                usage: expected,
                tool_calls: 0,
                refusal: false,
            }
    );

    // Valid event followed by in-band error in the SAME chunk: no 2nd HTTP status, 0 error leak.
    let mut se = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    se.on_head(200, 1, RETRY_AFTER_ABSENT);
    let step = se.on_chunk(
        b"data: {\"usageMetadata\":{\"totalTokenCount\":40}}\n\ndata: {\"error\":{\"message\":\"LEAK_ME\"},\"usageMetadata\":{\"totalTokenCount\":90}}\n\n",
    );
    assert!(step.action == SanitizerAction::Done);
    let out = std::str::from_utf8(&step.emit).unwrap();
    assert_eq!(out.matches("HTTP/1.1").count(), 1);
    assert!(!out.contains("LEAK_ME"));
    assert!(out.ends_with(
        "data: {\"error\":{\"code\":502,\"status\":\"BAD_GATEWAY\",\"message\":\"upstream stream error\"}}\n\n"
    ));
    assert!(
        se.outcome()
            == SettleOutcome::Incomplete {
                observed_total: 90,
                tool_calls: 0,
                refusal: false,
            }
    );

    // Uncommitted error, unknown SSE field, empty stream END, and trailing partial event.
    let mut su = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    su.on_head(200, 1, RETRY_AFTER_ABSENT);
    let stu = su.on_chunk(b"<html>bad</html>\n\n");
    assert_eq!(su.http_status(), 502);
    assert!(!std::str::from_utf8(&stu.emit).unwrap().contains("html"));

    let mut sempty = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    sempty.on_head(200, 1, RETRY_AFTER_ABSENT);
    let ste = sempty.on_end();
    assert_eq!(sempty.http_status(), 502);
    split_http_json(&ste.emit);
    assert!(matches!(sempty.outcome(), SettleOutcome::Incomplete { .. }));

    let mut spart = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    spart.on_head(200, 1, RETRY_AFTER_ABSENT);
    spart.on_chunk(b"data: {}\n\ndata: {\"partial\":");
    let stp = spart.on_end();
    assert!(!stp.emit.starts_with(b"HTTP/1.1"));
    assert!(stp.emit.starts_with(b"data: {\"error\":"));
    assert!(matches!(spart.outcome(), SettleOutcome::Incomplete { .. }));

    // Non-empty, non-`message` SSE `event:` lines (e.g. `event: error`) fail closed.
    for bad_ev in [
        b"event: error\ndata: {\"code\":500,\"message\":\"LEAK_ME\"}\n\n".as_slice(),
        b"event:error\ndata: {}\n\n",
        b"event:  error \ndata: {}\n\n",
        b"event: ping\n\n",
    ] {
        let mut sev = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
        sev.on_head(200, 1, RETRY_AFTER_ABSENT);
        let st = sev.on_chunk(bad_ev);
        assert!(st.action == SanitizerAction::Done && !st.latch_auth_fail);
        assert_eq!(sev.http_status(), 502);
        assert!(!std::str::from_utf8(&st.emit).unwrap().contains("LEAK_ME"));
        assert!(matches!(sev.outcome(), SettleOutcome::Incomplete { .. }));
    }
    let mut sev_c = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    sev_c.on_head(200, 1, RETRY_AFTER_ABSENT);
    let st_c = sev_c.on_chunk(
        b"event: message\ndata: {}\n\nevent: error\ndata: {\"code\":500,\"message\":\"LEAK_ME\"}\n\n",
    );
    assert!(st_c.action == SanitizerAction::Done);
    let out_c = std::str::from_utf8(&st_c.emit).unwrap();
    assert_eq!(out_c.matches("HTTP/1.1").count(), 1);
    assert!(!out_c.contains("LEAK_ME"));
    assert!(out_c.ends_with(
        "data: {\"error\":{\"code\":502,\"status\":\"BAD_GATEWAY\",\"message\":\"upstream stream error\"}}\n\n"
    ));
    assert!(matches!(sev_c.outcome(), SettleOutcome::Incomplete { .. }));
}

#[test]
fn sanitizer_size_caps_refusals_usage_errors_and_tool_dedup() {
    // SSE event buffer: exact MAX_SSE_EVENT_BYTES (including line's `\n`) ok; +1 rejected.
    let overhead = "data: {\"t\":\"\"}\n".len();
    let ok_ev = format!(
        "data: {{\"t\":\"{}\"}}\n\n",
        "a".repeat(MAX_SSE_EVENT_BYTES - overhead)
    );
    let mut s_ok = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    s_ok.on_head(200, 1, RETRY_AFTER_ABSENT);
    assert!(s_ok.on_chunk(ok_ev.as_bytes()).action == SanitizerAction::Continue);

    let bad_ev = format!(
        "data: {{\"t\":\"{}\"}}\n\n",
        "a".repeat(MAX_SSE_EVENT_BYTES - overhead + 1)
    );
    let mut s_bad = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    s_bad.on_head(200, 1, RETRY_AFTER_ABSENT);
    let sb = s_bad.on_chunk(bad_ev.as_bytes());
    assert!(sb.action == SanitizerAction::Done && s_bad.http_status() == 502);

    // Non-streaming JSON: exact MAX_NONSTREAM_RESP_BYTES ok; +1 rejected.
    let ns_prefix =
        r#"{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"totalTokenCount":7},"t":""#;
    let ns_suffix = r#""}"#;
    let pad = MAX_NONSTREAM_RESP_BYTES - ns_prefix.len() - ns_suffix.len();
    let mut ns_ok = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
    ns_ok.on_head(200, 2, RETRY_AFTER_ABSENT);
    assert!(ns_ok.on_chunk(ns_prefix.as_bytes()).action == SanitizerAction::Continue);
    assert!(ns_ok.on_chunk(&vec![b'a'; pad]).action == SanitizerAction::Continue);
    assert!(ns_ok.on_chunk(ns_suffix.as_bytes()).action == SanitizerAction::Continue);
    let ns_end = ns_ok.on_end();
    assert_eq!(ns_ok.http_status(), 200);
    assert!(ns_end.emit.starts_with(b"HTTP/1.1 200 OK\r\n"));
    assert!(matches!(ns_ok.outcome(), SettleOutcome::Complete { .. }));

    let mut ns_bad = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
    ns_bad.on_head(200, 2, RETRY_AFTER_ABSENT);
    assert!(
        ns_bad
            .on_chunk(&vec![b' '; MAX_NONSTREAM_RESP_BYTES + 1])
            .action
            == SanitizerAction::Done
    );
    assert_eq!(ns_bad.http_status(), 502);

    // Malformed usageMetadata (negative, float, > MAX_USAGE_FIELD_TOKENS) -> 502 Incomplete.
    let over = MAX_USAGE_FIELD_TOKENS + 1;
    for bad_um in [
        r#"{"promptTokenCount":-1}"#.to_string(),
        r#"{"promptTokenCount":1.5}"#.to_string(),
        format!(r#"{{"totalTokenCount":{over}}}"#),
        r#""not_an_object""#.to_string(),
    ] {
        let mut s = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
        s.on_head(200, 2, RETRY_AFTER_ABSENT);
        s.on_chunk(format!(r#"{{"usageMetadata":{bad_um}}}"#).as_bytes());
        s.on_end();
        assert_eq!(s.http_status(), 502);
        assert!(matches!(s.outcome(), SettleOutcome::Incomplete { .. }));
    }

    // Empty usageMetadata {} and FINISH_REASON_UNSPECIFIED do not complete.
    for body in [
        br#"{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{}}"#.as_slice(),
        br#"{"candidates":[{"finishReason":"FINISH_REASON_UNSPECIFIED"}],"usageMetadata":{"totalTokenCount":1}}"#,
        br#"{"promptFeedback":{"blockReason":"BLOCK_REASON_UNSPECIFIED"},"usageMetadata":{"totalTokenCount":1}}"#,
    ] {
        let mut s = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
        s.on_head(200, 2, RETRY_AFTER_ABSENT);
        s.on_chunk(body);
        s.on_end();
        assert_eq!(s.http_status(), 200);
        assert!(matches!(s.outcome(), SettleOutcome::Incomplete { refusal: false, .. }));
    }

    // All 8 refusal finishReasons + promptFeedback.blockReason.
    for fr in [
        "SAFETY",
        "RECITATION",
        "BLOCKLIST",
        "PROHIBITED_CONTENT",
        "SPII",
        "IMAGE_SAFETY",
        "IMAGE_PROHIBITED_CONTENT",
        "IMAGE_RECITATION",
    ] {
        let mut s = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
        s.on_head(200, 2, RETRY_AFTER_ABSENT);
        s.on_chunk(
            format!(r#"{{"candidates":[{{"finishReason":"{fr}"}}],"usageMetadata":{{"totalTokenCount":1}}}}"#)
                .as_bytes(),
        );
        s.on_end();
        assert!(matches!(
            s.outcome(),
            SettleOutcome::Complete { refusal: true, .. }
        ));
    }
    let mut spf = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
    spf.on_head(200, 2, RETRY_AFTER_ABSENT);
    spf.on_chunk(
        br#"{"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"totalTokenCount":1}}"#,
    );
    spf.on_end();
    assert!(matches!(
        spf.outcome(),
        SettleOutcome::Complete { refusal: true, .. }
    ));

    // Tool call counting: skip partialArgs without name, dedup up to 256, count beyond 256.
    let mut st = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    st.on_head(200, 1, RETRY_AFTER_ABSENT);
    for i in 0..MAX_SEEN_TOOL_IDS {
        let ev = format!(
            "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"functionCall\":{{\"id\":\"id{i}\",\"name\":\"f\"}}}}]}}}}]}}\n\n"
        );
        st.on_chunk(ev.as_bytes());
    }
    // Duplicate of id0 (skipped), partialArgs without name (skipped), id256 twice (both counted),
    // no-id call (counted), and id > MAX_KEY_BYTES twice (both counted).
    let long_id = "z".repeat(MAX_KEY_BYTES + 1);
    let extra = format!(
        "data: {{\"candidates\":[{{\"finishReason\":\"STOP\",\"content\":{{\"parts\":[\
         {{\"functionCall\":{{\"id\":\"id0\",\"name\":\"f\"}}}},\
         {{\"functionCall\":{{\"id\":\"p\",\"partialArgs\":[]}}}},\
         {{\"functionCall\":{{\"id\":\"id256\",\"name\":\"f\"}}}},\
         {{\"functionCall\":{{\"id\":\"id256\",\"name\":\"f\"}}}},\
         {{\"functionCall\":{{\"name\":\"f\"}}}},\
         {{\"functionCall\":{{\"id\":\"{long_id}\",\"name\":\"f\"}}}},\
         {{\"functionCall\":{{\"id\":\"{long_id}\",\"name\":\"f\"}}}}\
         ]}}}}],\"usageMetadata\":{{\"totalTokenCount\":10}}}}\n\n"
    );
    st.on_chunk(extra.as_bytes());
    st.on_end();
    assert!(matches!(
        st.outcome(),
        SettleOutcome::Complete { tool_calls, .. } if tool_calls == (MAX_SEEN_TOOL_IDS as u32) + 5
    ));

    // Repeated ID > MAX_KEY_BYTES is counted on every occurrence even against an
    // empty dedup table (while an ID of exact length MAX_KEY_BYTES is deduped).
    let mut sl = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    sl.on_head(200, 1, RETRY_AFTER_ABSENT);
    let long_ev = format!(
        "data: {{\"candidates\":[{{\"content\":{{\"parts\":[{{\"functionCall\":{{\"id\":\"{long_id}\",\"name\":\"f\"}}}}]}}}}]}}\n\n"
    );
    sl.on_chunk(long_ev.as_bytes());
    sl.on_chunk(long_ev.as_bytes());
    assert!(matches!(
        sl.outcome(),
        SettleOutcome::Incomplete { tool_calls: 2, .. }
    ));
    let exact_id = "y".repeat(MAX_KEY_BYTES);
    let exact_ev = format!(
        "data: {{\"candidates\":[{{\"finishReason\":\"STOP\",\"content\":{{\"parts\":[\
         {{\"functionCall\":{{\"id\":\"{exact_id}\",\"name\":\"f\"}}}},\
         {{\"functionCall\":{{\"id\":\"{exact_id}\",\"name\":\"f\"}}}}\
         ]}}}}],\"usageMetadata\":{{\"totalTokenCount\":5}}}}\n\n"
    );
    sl.on_chunk(exact_ev.as_bytes());
    sl.on_end();
    assert!(matches!(
        sl.outcome(),
        SettleOutcome::Complete { tool_calls: 3, .. }
    ));
}

#[test]
fn sanitizer_cache_only_usage_does_not_complete() {
    // Non-streaming terminal response with only cachedContentTokenCount -> Incomplete.
    let mut ns = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
    ns.on_head(200, 2, RETRY_AFTER_ABSENT);
    ns.on_chunk(
        br#"{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"cachedContentTokenCount":50}}"#,
    );
    ns.on_end();
    assert_eq!(ns.http_status(), 200);
    assert!(matches!(
        ns.outcome(),
        SettleOutcome::Incomplete {
            observed_total: 0,
            tool_calls: 0,
            refusal: false,
        }
    ));

    // SSE terminal event with only cachedContentTokenCount -> Incomplete.
    let mut sse = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    sse.on_head(200, 1, RETRY_AFTER_ABSENT);
    sse.on_chunk(
        b"data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"cachedContentTokenCount\":50}}\n\n",
    );
    sse.on_end();
    assert_eq!(sse.http_status(), 200);
    assert!(matches!(
        sse.outcome(),
        SettleOutcome::Incomplete {
            observed_total: 0,
            tool_calls: 0,
            refusal: false,
        }
    ));

    // SSE cache-only event followed by a later metered event retains cached HWM and completes.
    let mut sse_ok = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    sse_ok.on_head(200, 1, RETRY_AFTER_ABSENT);
    sse_ok.on_chunk(b"data: {\"usageMetadata\":{\"cachedContentTokenCount\":50}}\n\n");
    sse_ok.on_chunk(
        b"data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":100,\"totalTokenCount\":120}}\n\n",
    );
    sse_ok.on_end();
    assert_eq!(sse_ok.http_status(), 200);
    assert!(matches!(
        sse_ok.outcome(),
        SettleOutcome::Complete {
            usage: ObservedUsage {
                prompt_tokens: 100,
                output_tokens: 0,
                reasoning_tokens: 0,
                cached_tokens: 50,
                total_tokens: 120,
            },
            tool_calls: 0,
            refusal: false,
        }
    ));
}

#[test]
fn sanitizer_terminal_usage_and_partial_usage_salvage() {
    // Malformed/over-cap usageMetadata still salvages valid non-cached integer
    // fields (clamping values > MAX_USAGE_FIELD_TOKENS, including > u64::MAX).
    let over = MAX_USAGE_FIELD_TOKENS + 1;
    let cases = [
        (
            r#"{"promptTokenCount":900000,"cachedContentTokenCount":null}"#.to_string(),
            900_000u64,
        ),
        (
            format!(r#"{{"totalTokenCount":{over}}}"#),
            MAX_USAGE_FIELD_TOKENS,
        ),
        (
            r#"{"totalTokenCount":99999999999999999999999}"#.to_string(),
            MAX_USAGE_FIELD_TOKENS,
        ),
        (
            r#"{"promptTokenCount":-1,"candidatesTokenCount":42,"thoughtsTokenCount":8}"#
                .to_string(),
            50,
        ),
        (
            r#"{"promptTokenCount":100,"cachedContentTokenCount":9999999999}"#.to_string(),
            100,
        ),
    ];
    for (um, expected_total) in &cases {
        let mut ns = ResponseSanitizer::new(RouteOp::GenerateContent, false, false);
        ns.on_head(200, 2, RETRY_AFTER_ABSENT);
        ns.on_chunk(format!(r#"{{"usageMetadata":{um}}}"#).as_bytes());
        ns.on_end();
        assert_eq!(ns.http_status(), 502);
        assert!(
            ns.outcome()
                == SettleOutcome::Incomplete {
                    observed_total: *expected_total,
                    tool_calls: 0,
                    refusal: false,
                }
        );

        let mut sse = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
        sse.on_head(200, 1, RETRY_AFTER_ABSENT);
        let st = sse.on_chunk(format!("data: {{\"usageMetadata\":{um}}}\n\n").as_bytes());
        assert!(st.action == SanitizerAction::Done && !st.latch_auth_fail);
        assert_eq!(sse.http_status(), 502);
        assert!(
            sse.outcome()
                == SettleOutcome::Incomplete {
                    observed_total: *expected_total,
                    tool_calls: 0,
                    refusal: false,
                }
        );
    }

    // Early prompt-only usage followed by STOP without metered usage -> Incomplete.
    for stop_ev in [
        b"data: {\"candidates\":[{\"finishReason\":\"STOP\"}]}\n\n".as_slice(),
        b"data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"cachedContentTokenCount\":50}}\n\n",
    ] {
        let mut s = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
        s.on_head(200, 1, RETRY_AFTER_ABSENT);
        assert!(
            s.on_chunk(b"data: {\"usageMetadata\":{\"promptTokenCount\":1000}}\n\n")
                .action
                == SanitizerAction::Continue
        );
        assert!(s.on_chunk(stop_ev).action == SanitizerAction::Continue);
        assert!(s.on_end().emit.is_empty());
        assert!(
            s.outcome()
                == SettleOutcome::Incomplete {
                    observed_total: 1_000,
                    tool_calls: 0,
                    refusal: false,
                }
        );
    }

    // STOP followed by trailing metered usageMetadata -> Complete.
    let mut late = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    late.on_head(200, 1, RETRY_AFTER_ABSENT);
    late.on_chunk(b"data: {\"candidates\":[{\"finishReason\":\"STOP\"}]}\n\n");
    late.on_chunk(
        b"data: {\"usageMetadata\":{\"promptTokenCount\":1000,\"candidatesTokenCount\":200,\"totalTokenCount\":1200}}\n\n",
    );
    assert!(late.on_end().emit.is_empty());
    assert!(matches!(
        late.outcome(),
        SettleOutcome::Complete { usage, .. } if usage.total_tokens == 1_200
    ));

    // SSE promptFeedback.blockReason + 0-token metered usageMetadata still completes.
    let mut blk = ResponseSanitizer::new(RouteOp::StreamGenerateContent, false, false);
    blk.on_head(200, 1, RETRY_AFTER_ABSENT);
    blk.on_chunk(
        b"data: {\"promptFeedback\":{\"blockReason\":\"SAFETY\"},\"usageMetadata\":{\"promptTokenCount\":0}}\n\n",
    );
    assert!(blk.on_end().emit.is_empty());
    assert!(matches!(
        blk.outcome(),
        SettleOutcome::Complete { usage, refusal: true, .. } if usage.total_tokens == 0
    ));
}

#[test]
fn gemini_wire_shape_golden_requests() {
    let cfg = sample_config(None);
    let tools = r#"[{"functionDeclarations":[{"description":"Read a file.","name":"view_file","parametersJsonSchema":{"$schema":"https://json-schema.org/draft/2020-12/schema","additionalProperties":false,"properties":{"path":{"type":"string"}},"required":["path"],"type":"object"}}]}]"#;
    let sys = r#"{"role":"user","parts":[{"text":"You are a security auditor."}]}"#;

    // (a) Initial turn envelope (sessionId stripped, host safetySettings/serviceTier injected).
    let initial = format!(
        r#"{{"contents":[{{"role":"user","parts":[{{"text":"Audit the repository."}}]}}],"generationConfig":{{"maxOutputTokens":65535,"thinkingConfig":{{"includeThoughts":true,"thinkingLevel":"xhigh"}}}},"serviceTier":"flex","sessionId":"-7935676846947426088","systemInstruction":{sys},"toolConfig":{{"functionCallingConfig":{{"mode":"AUTO"}}}},"tools":{tools}}}"#
    );
    let prep_init = match prepare_request(&cfg, 0, initial.as_bytes()) {
        Ok(p) => p,
        Err(r) => panic!("initial turn rejected: {}", r.reason.as_str()),
    };
    assert!(prep_init.stripped_session_id());
    assert_eq!(prep_init.stripped_inline_data(), 0);
    assert_eq!(prep_init.req_out(), 65_535);
    let out_init = gate_ok(&cfg, 0, initial.as_bytes(), MAX_OUTPUT_TOKENS);
    assert!(!out_init.contains("sessionId"));
    assert!(out_init.contains(r#""maxOutputTokens":65535"#));
    assert!(out_init.contains(r#""includeThoughts":true"#));
    assert!(out_init.contains(r#""thinkingLevel":"xhigh""#));
    assert!(out_init.contains(r#""mode":"AUTO""#));
    assert!(out_init.contains(r#""parametersJsonSchema""#));
    assert!(out_init.contains(r#""HARM_CATEGORY_DANGEROUS_CONTENT""#));
    assert!(out_init.contains(r#""HARM_CATEGORY_HATE_SPEECH""#));
    assert!(out_init.contains(r#""serviceTier":"flex""#));

    // (b) Multi-turn tool step with thought, functionCall + thoughtSignature,
    // role:"model" functionResponse.parts[].inlineData (PNG), and text + thoughtSignature.
    let tool_step = format!(
        r#"{{"contents":[{{"role":"user","parts":[{{"text":"Inspect screenshot.png."}}]}},{{"role":"model","parts":[{{"text":"Reading file.","thought":true}},{{"functionCall":{{"args":{{"path":"screenshot.png"}},"id":"call_1","name":"view_file"}},"thoughtSignature":"YWJjZGVm"}}]}},{{"role":"model","parts":[{{"functionResponse":{{"id":"call_1","name":"view_file","parts":[{{"inlineData":{{"data":"AAAA","mimeType":"image/png"}}}}],"response":{{"output":"ok"}}}}}}]}},{{"role":"model","parts":[{{"text":"Looks clean.","thoughtSignature":"skip_thought_signature_validator"}}]}},{{"role":"user","parts":[{{"text":"Continue."}}]}}],"generationConfig":{{"maxOutputTokens":65535,"thinkingConfig":{{"includeThoughts":true,"thinkingLevel":"xhigh"}}}},"sessionId":"-7935676846947426088","systemInstruction":{sys},"toolConfig":{{"functionCallingConfig":{{"mode":"AUTO"}}}},"tools":{tools}}}"#
    );
    let prep_tool = match prepare_request(&cfg, 0, tool_step.as_bytes()) {
        Ok(p) => p,
        Err(r) => panic!("tool step rejected: {}", r.reason.as_str()),
    };
    assert!(prep_tool.stripped_session_id());
    assert_eq!(prep_tool.stripped_inline_data(), 0);
    let out_tool = gate_ok(&cfg, 0, tool_step.as_bytes(), MAX_OUTPUT_TOKENS);
    assert!(!out_tool.contains("sessionId"));
    assert!(out_tool.contains(r#""thought":true"#));
    assert!(out_tool.contains(r#""thoughtSignature":"YWJjZGVm""#));
    assert!(out_tool.contains(r#""thoughtSignature":"skip_thought_signature_validator""#));
    assert!(out_tool.contains(r#""functionResponse""#));
    assert!(out_tool.contains(r#""mimeType":"image/png""#));
    assert!(out_tool.contains(r#""data":"AAAA""#));

    // (c) Compaction envelope (maxOutputTokens 16384, toolConfig omitted).
    let compaction = format!(
        r#"{{"contents":[{{"role":"user","parts":[{{"text":"Summarize progress."}}]}}],"generationConfig":{{"maxOutputTokens":16384,"thinkingConfig":{{"includeThoughts":true,"thinkingLevel":"xhigh"}}}},"sessionId":"-7935676846947426088","systemInstruction":{sys},"tools":{tools}}}"#
    );
    let out_compact = gate_ok(&cfg, 0, compaction.as_bytes(), MAX_OUTPUT_TOKENS);
    assert!(!out_compact.contains("sessionId"));
    assert!(!out_compact.contains("toolConfig"));
    assert!(out_compact.contains(r#""maxOutputTokens":16384"#));
    assert!(out_compact.contains(r#""thinkingLevel":"xhigh""#));
    assert!(out_compact.contains(r#""view_file""#));
}

#[test]
fn gemini_rejects_snake_case_aliases_at_every_envelope_level() {
    let cfg = sample_config(None);
    let base_contents = r#"[{"role":"user","parts":[{"text":"hi"}]}]"#;
    let mut cases = Vec::new();

    for k in [
        "system_instruction",
        "generation_config",
        "session_id",
        "safety_settings",
        "service_tier",
        "cached_content",
        "tool_config",
        "model_selection_config",
    ] {
        cases.push(format!(r#"{{"contents":{base_contents},"{k}":{{}}}}"#));
    }
    for k in [
        "inline_data",
        "file_data",
        "file_uri",
        "thought_signature",
        "function_call",
        "function_response",
        "executable_code",
        "code_execution_result",
    ] {
        cases.push(format!(
            r#"{{"contents":[{{"role":"user","parts":[{{"{k}":{{}}}}]}}]}}"#
        ));
    }
    for k in ["inline_data", "file_data"] {
        cases.push(format!(
            r#"{{"contents":[{{"role":"model","parts":[{{"functionResponse":{{"name":"f","response":{{}},"parts":[{{"{k}":{{}}}}]}}}}]}}]}}"#
        ));
    }
    for k in ["mime_type", "display_name"] {
        cases.push(format!(
            r#"{{"contents":[{{"role":"user","parts":[{{"inlineData":{{"mimeType":"image/png","data":"AAAA","{k}":"x"}}}}]}}]}}"#
        ));
    }
    for k in [
        "function_declarations",
        "google_search",
        "url_context",
        "code_execution",
        "mcp_servers",
    ] {
        cases.push(format!(
            r#"{{"contents":{base_contents},"tools":[{{"{k}":{{}}}}]}}"#
        ));
    }
    cases.push(format!(
        r#"{{"contents":{base_contents},"tools":[{{"functionDeclarations":[{{"name":"f","parameters_json_schema":{{}}}}]}}]}}"#
    ));
    for k in ["function_calling_config", "retrieval_config"] {
        cases.push(format!(
            r#"{{"contents":{base_contents},"toolConfig":{{"{k}":{{}}}}}}"#
        ));
    }
    cases.push(format!(
        r#"{{"contents":{base_contents},"toolConfig":{{"functionCallingConfig":{{"mode":"AUTO","allowed_function_names":[]}}}}}}"#
    ));
    for k in [
        "max_output_tokens",
        "top_p",
        "top_k",
        "presence_penalty",
        "frequency_penalty",
        "candidate_count",
        "stop_sequences",
        "response_mime_type",
        "response_modalities",
        "response_schema",
        "response_json_schema",
        "thinking_config",
    ] {
        cases.push(format!(
            r#"{{"contents":{base_contents},"generationConfig":{{"{k}":1}}}}"#
        ));
    }
    for k in ["include_thoughts", "thinking_budget", "thinking_level"] {
        cases.push(format!(
            r#"{{"contents":{base_contents},"generationConfig":{{"thinkingConfig":{{"{k}":true}}}}}}"#
        ));
    }

    for body in cases {
        let r = gate_err(
            &cfg,
            0,
            body.as_bytes(),
            MAX_OUTPUT_TOKENS,
            RejectReason::UnknownField,
        );
        assert!(r.reason.is_strike());
    }
}
