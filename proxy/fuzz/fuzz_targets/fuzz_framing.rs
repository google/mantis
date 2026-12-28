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

use gatekeeper_core::framing::{parse_request_head, ParsedHead};
use gatekeeper_core::response_sanitizer::format_reject_400;
use gatekeeper_core::specs::{
    GateConfig, Protocol, RouteOp, RouteSpec, MAX_BODY_BYTES, MAX_HEADER_BYTES,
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
            service_tier: None,
            safety_settings: Vec::new(),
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

fuzz_target!(|data: &[u8]| {
    let cfg = fuzz_config();
    match parse_request_head(&cfg, data) {
        Ok(ParsedHead::Forward {
            route_id,
            protocol,
            content_length,
            ..
        }) => {
            assert!(data.len() <= MAX_HEADER_BYTES);
            assert!(data.ends_with(b"\r\n\r\n"));
            assert!(route_id == 0 || route_id == 1);
            assert!(protocol == Protocol::Gemini);
            assert!(content_length <= MAX_BODY_BYTES as u64);
        }
        Ok(ParsedHead::CountTokens {
            protocol,
            content_length,
        }) => {
            assert!(data.len() <= MAX_HEADER_BYTES);
            assert!(protocol == Protocol::Gemini);
            assert!(content_length <= MAX_BODY_BYTES as u64);
        }
        Err(r) => {
            assert!(r.reason.is_strike());
            let resp = format_reject_400(&r);
            assert!(resp.starts_with(b"HTTP/1.1 400 Bad Request\r\n"));
        }
    }
});
