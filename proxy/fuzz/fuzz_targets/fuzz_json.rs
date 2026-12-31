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

use gatekeeper_core::json::{emit_json, parse_i64_lexeme, parse_json, parse_u64_lexeme, JsonValue};
use gatekeeper_core::specs::{RejectReason, MAX_APPROVED_BODY_BYTES};
use libfuzzer_sys::fuzz_target;
use serde::de::IgnoredAny;

const SERDE_PRIVATE_NUMBER_KEY: &[u8] = b"$serde_json::private::Number";

fn has_serde_private_number_key(v: &JsonValue) -> bool {
    match v {
        JsonValue::Array(xs) => xs.iter().any(has_serde_private_number_key),
        JsonValue::Object(xs) => xs.iter().any(|e| {
            e.key.as_slice() == SERDE_PRIVATE_NUMBER_KEY || has_serde_private_number_key(&e.value)
        }),
        _ => false,
    }
}

fn json_eq(a: &JsonValue, b: &JsonValue) -> bool {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => true,
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x == y,
        (JsonValue::Number(x), JsonValue::Number(y)) => x == y,
        (JsonValue::Str(x), JsonValue::Str(y)) => x == y,
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys.iter()).all(|(x, y)| json_eq(x, y))
        }
        (JsonValue::Object(xs), JsonValue::Object(ys)) => {
            xs.len() == ys.len()
                && xs
                    .iter()
                    .zip(ys.iter())
                    .all(|(x, y)| x.key == y.key && json_eq(&x.value, &y.value))
        }
        _ => false,
    }
}

fuzz_target!(|data: &[u8]| {
    let _ = parse_u64_lexeme(data);
    let _ = parse_i64_lexeme(data);
    if data.len() > MAX_APPROVED_BODY_BYTES {
        return;
    }
    match parse_json(data) {
        Ok(val) => {
            // Canonical compact emission never expands past the input byte length.
            let emitted = match emit_json(&val, data.len()) {
                Ok(b) => b,
                Err(r) => panic!("emit_json failed on parsed JSON: {}", r.reason.as_str()),
            };
            assert!(std::str::from_utf8(data).is_ok());
            assert!(std::str::from_utf8(&emitted).is_ok());
            assert!(emitted.iter().all(|&b| b >= 0x20));
            let reparsed = match parse_json(&emitted) {
                Ok(v) => v,
                Err(r) => panic!("reparse failed on emitted JSON: {}", r.reason.as_str()),
            };
            assert!(json_eq(&val, &reparsed));
            // Soundness cross-check: use IgnoredAny unconditionally because
            // serde_json::Value with arbitrary_precision treats a leading
            // `$serde_json::private::Number` key specially; also check Value
            // whenever that key is absent so serde_json validates UTF-8 and
            // UTF-16 surrogates (which SliceRead::ignore_str skips).
            assert!(serde_json::from_slice::<IgnoredAny>(data).is_ok());
            assert!(serde_json::from_slice::<IgnoredAny>(&emitted).is_ok());
            if !has_serde_private_number_key(&val) {
                assert!(serde_json::from_slice::<serde_json::Value>(data).is_ok());
                assert!(serde_json::from_slice::<serde_json::Value>(&emitted).is_ok());
            }
        }
        Err(r) => {
            // Reverse completeness check: use Value (not IgnoredAny) so
            // serde_json enforces full UTF-8 and surrogate validation; its
            // `$serde_json::private::Number` rule only narrows acceptance and
            // cannot produce a false positive on invalid JSON.
            if serde_json::from_slice::<serde_json::Value>(data).is_ok() {
                assert!(
                    matches!(
                        r.reason,
                        RejectReason::DuplicateJsonKey | RejectReason::JsonLimitExceeded
                    ),
                    "rejected serde_json-valid JSON with {}",
                    r.reason.as_str()
                );
            }
        }
    }
});
