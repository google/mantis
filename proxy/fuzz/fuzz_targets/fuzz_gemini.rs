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

use gatekeeper_core::gate::{finalize_request, gate, prepare_request};
use gatekeeper_core::json::{parse_json, parse_u64_lexeme, JsonEntry, JsonValue};
use gatekeeper_core::response_sanitizer::format_reject_400;
use gatekeeper_core::specs::{
    GateConfig, HarmCategory, HarmThreshold, Protocol, RouteOp, RouteSpec, SafetySetting,
    ServiceTier, MAX_APPROVED_BODY_BYTES, MAX_BODY_BYTES, MAX_OUTPUT_TOKENS,
};
use libfuzzer_sys::fuzz_target;

fn fuzz_config() -> GateConfig {
    let routes = vec![
        RouteSpec {
            route_id: 0,
            protocol: Protocol::Gemini,
            model: b"gemini-4-hydrogen".to_vec(),
            op: RouteOp::StreamGenerateContent,
            retryable_401: true,
            supports_xhigh: true,
            service_tier: Some(ServiceTier::Flex),
            safety_settings: vec![SafetySetting {
                category: HarmCategory::DangerousContent,
                threshold: HarmThreshold::BlockNone,
            }],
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
    match GateConfig::new(routes, None) {
        Ok(cfg) => cfg,
        Err(e) => panic!("invalid fuzz config: {}", e.as_str()),
    }
}

const ALLOWED_TOP_KEYS: &[&[u8]] = &[
    b"contents",
    b"systemInstruction",
    b"tools",
    b"toolConfig",
    b"generationConfig",
    b"safetySettings",
    b"serviceTier",
];

fn find_key<'a>(entries: &'a [JsonEntry], key: &[u8]) -> Option<&'a JsonValue> {
    entries
        .iter()
        .find(|e| e.key.as_slice() == key)
        .map(|e| &e.value)
}

fn assert_approved_policy(out: &[u8], route_id: u16, eff_out: u64) {
    let Ok(JsonValue::Object(entries)) = parse_json(out) else {
        panic!("approved body did not parse as a JSON object");
    };
    for entry in &entries {
        assert!(
            ALLOWED_TOP_KEYS.contains(&entry.key.as_slice()),
            "unexpected top-level key in approved body: {:?}",
            String::from_utf8_lossy(&entry.key)
        );
    }
    if let Some(tools) = find_key(&entries, b"tools") {
        let JsonValue::Array(items) = tools else {
            panic!("approved tools is not an array");
        };
        for item in items {
            let JsonValue::Object(te) = item else {
                panic!("approved tools[] element is not an object");
            };
            assert_eq!(te.len(), 1, "tools[] must have only functionDeclarations");
            assert_eq!(te[0].key.as_slice(), b"functionDeclarations");
        }
    }
    match route_id {
        0 => {
            assert!(matches!(
                find_key(&entries, b"serviceTier"),
                Some(JsonValue::Str(s)) if s.as_slice() == b"flex"
            ));
            let Some(JsonValue::Array(ss)) = find_key(&entries, b"safetySettings") else {
                panic!("route 0 missing host safetySettings");
            };
            assert_eq!(ss.len(), 1);
            let JsonValue::Object(se) = &ss[0] else {
                panic!("route 0 safetySettings[0] is not an object");
            };
            assert_eq!(se.len(), 2);
            assert!(matches!(
                find_key(se, b"category"),
                Some(JsonValue::Str(s)) if s.as_slice() == b"HARM_CATEGORY_DANGEROUS_CONTENT"
            ));
            assert!(matches!(
                find_key(se, b"threshold"),
                Some(JsonValue::Str(s)) if s.as_slice() == b"BLOCK_NONE"
            ));
        }
        1 => {
            assert!(find_key(&entries, b"serviceTier").is_none());
            assert!(find_key(&entries, b"safetySettings").is_none());
        }
        _ => unreachable!(),
    }
    let Some(JsonValue::Object(gc)) = find_key(&entries, b"generationConfig") else {
        panic!("approved body missing generationConfig");
    };
    let Some(JsonValue::Number(mot)) = find_key(gc, b"maxOutputTokens") else {
        panic!("approved generationConfig missing maxOutputTokens");
    };
    assert_eq!(parse_u64_lexeme(mot), Some(eff_out));
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 3 {
        return;
    }
    let route_id = u16::from(data[0] % 3);
    let eff_cap = u64::from(u16::from_be_bytes([data[1], data[2]]));
    let body = &data[3..];
    let cfg = fuzz_config();

    match gate(&cfg, route_id, body, eff_cap) {
        Ok(approved) => {
            assert!(body.len() <= MAX_BODY_BYTES);
            assert!(approved.route_id() == route_id && route_id <= 1);
            assert!(approved.protocol() == Protocol::Gemini);
            assert!((1..=MAX_OUTPUT_TOKENS).contains(&approved.eff_out()));
            assert!(approved.eff_out() <= eff_cap);
            let out = approved.body();
            assert!(!out.is_empty() && out.len() <= MAX_APPROVED_BODY_BYTES);
            assert!(std::str::from_utf8(out).is_ok());
            assert_approved_policy(out, route_id, approved.eff_out());

            // Two-step prepare + finalize matches one-shot gate.
            let prep = match prepare_request(&cfg, route_id, body) {
                Ok(p) => p,
                Err(r) => panic!("prepare_request diverged: {}", r.reason.as_str()),
            };
            let fin = match finalize_request(&cfg, prep, eff_cap) {
                Ok(a) => a,
                Err(r) => panic!("finalize_request diverged: {}", r.reason.as_str()),
            };
            assert_eq!(fin.body(), out);

            // Re-gating an already-approved body within MAX_BODY_BYTES is idempotent.
            if out.len() <= MAX_BODY_BYTES {
                let again = match gate(&cfg, route_id, out, eff_cap) {
                    Ok(a) => a,
                    Err(r) => panic!("re-gate rejected approved body: {}", r.reason.as_str()),
                };
                assert_eq!(again.body(), out);
            }
        }
        Err(r) => {
            let resp = format_reject_400(&r);
            assert!(resp.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
        }
    }
});
