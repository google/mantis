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

//! Differential tests comparing `gatekeeper_core::json` against `serde_json`
//! (with `arbitrary_precision`, kept strictly inside the excluded `fuzz` crate).

use gatekeeper_core::json::{emit_json, parse_json, JsonValue};
use gatekeeper_core::specs::RejectReason;
use serde::de::IgnoredAny;
use serde_json::{Number, Value};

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

fn values_match(ours: &JsonValue, theirs: &Value) -> bool {
    match (ours, theirs) {
        (JsonValue::Null, Value::Null) => true,
        (JsonValue::Bool(a), Value::Bool(b)) => a == b,
        (JsonValue::Number(a), Value::Number(b)) => {
            // serde_json::Number may normalize exponents even under
            // arbitrary_precision (e.g. `1e0` -> `1e+0`), so parse our
            // validated lexeme through serde_json::Number (no float conversion)
            // and verify exact lexeme preservation separately via `json_eq`.
            serde_json::from_slice::<Number>(a).ok().as_ref() == Some(b)
        }
        (JsonValue::Str(a), Value::String(b)) => a.as_slice() == b.as_bytes(),
        (JsonValue::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| values_match(x, y))
        }
        (JsonValue::Object(a), Value::Object(b)) => {
            a.len() == b.len()
                && a.iter().all(|entry| {
                    let Ok(k) = std::str::from_utf8(&entry.key) else {
                        return false;
                    };
                    b.get(k).is_some_and(|tv| values_match(&entry.value, tv))
                })
        }
        _ => false,
    }
}

fn assert_both_accept(input: &[u8]) {
    let ours = match parse_json(input) {
        Ok(v) => v,
        Err(r) => panic!(
            "gatekeeper_core rejected valid JSON {:?}: {}",
            String::from_utf8_lossy(input),
            r.reason.as_str()
        ),
    };
    assert!(std::str::from_utf8(input).is_ok());
    serde_json::from_slice::<IgnoredAny>(input).expect("serde_json should accept");
    let emitted = match emit_json(&ours, input.len()) {
        Ok(b) => b,
        Err(r) => panic!("emit_json failed: {}", r.reason.as_str()),
    };
    let reparsed = match parse_json(&emitted) {
        Ok(v) => v,
        Err(r) => panic!("reparse failed: {}", r.reason.as_str()),
    };
    assert!(
        json_eq(&ours, &reparsed),
        "exact round-trip mismatch (including number lexemes) on {:?}",
        String::from_utf8_lossy(input)
    );
    serde_json::from_slice::<IgnoredAny>(&emitted).expect("serde_json should accept emitted JSON");
    // serde_json::Value with arbitrary_precision reserves a leading
    // `$serde_json::private::Number` key; skip only the Value comparison when
    // that key is present while keeping IgnoredAny and exact round-trip above.
    if !has_serde_private_number_key(&ours) {
        let theirs: Value = serde_json::from_slice(input).expect("serde_json should accept");
        assert!(
            values_match(&ours, &theirs),
            "value mismatch on {:?}",
            String::from_utf8_lossy(input)
        );
        let theirs_emitted: Value =
            serde_json::from_slice(&emitted).expect("serde_json should accept emitted JSON");
        assert!(values_match(&reparsed, &theirs));
        assert!(values_match(&reparsed, &theirs_emitted));
    }
}

#[test]
fn valid_rfc8259_corpus_matches_serde_json() {
    let cases: &[&[u8]] = &[
        b"null",
        b"true",
        b"false",
        b" \t\r\n 0 \r\n\t ",
        b"-0",
        b"0.0",
        b"-0.0001",
        b"42",
        b"-9223372036854775808",
        b"18446744073709551615",
        b"1e0",
        b"1E+00",
        b"1.25e-10",
        b"1e999999",
        b"9999999999999999999999999999999999999999",
        br#""""#,
        br#""hello \"world\" \\ \/ \b \f \n \r \t""#,
        br#""\u0000\u0001\u0008\u0009\u000a\u000c\u000d\u001f\u0020\u007f""#,
        br#""\u00e9\u20AC\uD83D\uDE00\uDBFF\uDFFF\uD800\uDC00""#,
        "\"caf\u{00e9} \u{20ac} \u{1f600} \u{10ffff} \u{007f}\"".as_bytes(),
        b"[]",
        b"{}",
        br#"{"": [1, true, null, {"nested": "ok"}]}"#,
        br#"{"a":1,"b":2,"c":{"\u0064":"{}[],:"}}"#,
        br#"{"$serde_json::private::Number":"not-a-num"}"#,
        br#"{"$serde_json::private::Number":1}"#,
        br#"{"$serde_json::private::Number":"1"}"#,
        br#"{"\u0024serde_json::private::Number":1}"#,
    ];
    for case in cases {
        assert_both_accept(case);
    }

    // Independently verify that emitted and reparsed number lexemes preserve
    // the exact original bytes (signed zero, uppercase/unsigned exponents, huge).
    let verbatim_numbers: &[&[u8]] = &[
        b"-0",
        b"-0e0",
        b"0.0",
        b"-0.0001",
        b"42",
        b"-9223372036854775808",
        b"18446744073709551615",
        b"1e0",
        b"1E0",
        b"1E+00",
        b"1.25e-10",
        b"1e999999",
        b"9999999999999999999999999999999999999999",
    ];
    for &num in verbatim_numbers {
        assert_both_accept(num);
        let parsed = match parse_json(num) {
            Ok(v) => v,
            Err(r) => panic!("parse_json rejected number: {}", r.reason.as_str()),
        };
        assert!(matches!(&parsed, JsonValue::Number(lex) if lex.as_slice() == num));
        let emitted = match emit_json(&parsed, num.len()) {
            Ok(b) => b,
            Err(r) => panic!("emit_json failed on number: {}", r.reason.as_str()),
        };
        assert_eq!(emitted.as_slice(), num);
        assert!(matches!(
            parse_json(&emitted),
            Ok(JsonValue::Number(lex)) if lex.as_slice() == num
        ));
    }
}

#[test]
fn invalid_rfc8259_corpus_rejected_by_both() {
    let cases: &[&[u8]] = &[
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
        b"1 2",
        b"[1,]",
        br#"{"a":1,}"#,
        br#"{a:1}"#,
        b"'str'",
        b"\"unterminated",
        br#""\x41""#,
        br#""\a""#,
        br#""\u123""#,
        br#""\u123g""#,
        br#""\uD800""#,
        br#""\uDC00""#,
        br#""\uD800\u0041""#,
        br#""\uD800\uD800""#,
        b"\"\x00\"",
        b"\"\x1f\"",
        b"\"\n\"",
        b"\"\xC0\xAF\"",
        b"\"\xE0\x80\xAF\"",
        b"\"\xED\xA0\x80\"",
        b"\"\xF0\x80\x80\xAF\"",
        b"\"\xF4\x90\x80\x80\"",
        b"\"\x80\"",
        b"\"\xC3\"",
        b"\xEF\xBB\xBF{}",
        b"\x0b1",
        b"\x0c1",
    ];
    for case in cases {
        assert!(
            parse_json(case).is_err(),
            "gatekeeper_core accepted invalid JSON {:?}",
            case
        );
        assert!(
            serde_json::from_slice::<Value>(case).is_err(),
            "serde_json accepted invalid JSON {:?}",
            case
        );
    }
}

#[test]
fn stricter_than_serde_json_on_duplicate_keys_and_bounds() {
    let dup_cases: &[&[u8]] = &[
        br#"{"a":1,"a":2}"#,
        br#"{"a":1,"\u0061":2}"#,
        br#"{"":1,"":2}"#,
        "{\"\u{1f600}\":1,\"\\uD83D\\uDE00\":2}".as_bytes(),
        br#"{"/":1,"\/":2}"#,
    ];
    for case in dup_cases {
        assert!(serde_json::from_slice::<Value>(case).is_ok());
        match parse_json(case) {
            Err(r) => assert!(r.reason == RejectReason::DuplicateJsonKey),
            Ok(_) => panic!("expected DuplicateJsonKey"),
        }
    }

    // Depth 64 matches serde_json; depth 65 is rejected by gatekeeper_core.
    let d64 = format!("{}{}", "[".repeat(64), "]".repeat(64));
    assert_both_accept(d64.as_bytes());
    let d65 = format!("{}{}", "[".repeat(65), "]".repeat(65));
    assert!(serde_json::from_slice::<Value>(d65.as_bytes()).is_ok());
    match parse_json(d65.as_bytes()) {
        Err(r) => assert!(r.reason == RejectReason::JsonLimitExceeded),
        Ok(_) => panic!("expected JsonLimitExceeded at depth 65"),
    }
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
}

fn gen_string(rng: &mut Rng, out: &mut String, max_chars: usize) {
    out.push('"');
    let len = (rng.next() as usize) % (max_chars + 1);
    for _ in 0..len {
        match rng.next() % 10 {
            0 => out.push_str(r#"\""#),
            1 => out.push_str(r"\\"),
            2 => out.push_str(r"\/"),
            3 => out.push_str(r"\n"),
            4 => {
                let b = (rng.next() % 0x20) as u8;
                out.push_str(&format!(r"\u00{b:02x}"));
            }
            5 => out.push_str(r"\uD83D\uDE00"),
            6 => out.push('\u{00e9}'),
            7 => out.push('\u{4e2d}'),
            8 => out.push_str("{}[],:"),
            _ => {
                let ch = (b'a' + (rng.next() % 26) as u8) as char;
                out.push(ch);
            }
        }
    }
    out.push('"');
}

fn gen_value(rng: &mut Rng, out: &mut String, depth: usize) {
    if rng.next() % 4 == 1 {
        out.push(' ');
    }
    let choices = if depth >= 6 { 5 } else { 7 };
    match rng.next() % choices {
        0 => out.push_str("null"),
        1 => out.push_str(if rng.next() & 1 == 0 { "true" } else { "false" }),
        2 => {
            if rng.next() & 1 == 0 {
                out.push('-');
            }
            let n = rng.next() % 10_000;
            out.push_str(&n.to_string());
            if rng.next() % 3 == 1 {
                out.push_str(&format!(".{:02}", rng.next() % 100));
            }
            if rng.next() % 4 == 1 {
                out.push_str(&format!("e+{}", rng.next() % 20));
            }
        }
        3 | 4 => gen_string(rng, out, 12),
        5 => {
            out.push('[');
            let n = (rng.next() % 5) as usize;
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                gen_value(rng, out, depth + 1);
            }
            out.push(']');
        }
        _ => {
            out.push('{');
            let n = (rng.next() % 6) as usize;
            for i in 0..n {
                if i > 0 {
                    out.push(',');
                }
                // Distinct key prefix; occasionally escape 'k' as \u006b.
                if rng.next() & 1 == 0 {
                    out.push_str(&format!(r#""\u006b{i}":"#));
                } else {
                    out.push_str(&format!(r#""k{i}":"#));
                }
                gen_value(rng, out, depth + 1);
            }
            out.push('}');
        }
    }
}

#[test]
fn deterministic_generated_and_mutated_differential() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..250 {
        let mut s = String::new();
        gen_value(&mut rng, &mut s, 0);
        assert_both_accept(s.as_bytes());

        // Single-byte mutation: whenever gatekeeper_core accepts, serde_json
        // must also accept and agree on the decoded value; whenever
        // gatekeeper_core rejects an input accepted by serde_json::Value (used
        // for full UTF-8 and surrogate validation), the reason must be a
        // duplicate key or a resource limit.
        let mut mutated = s.into_bytes();
        if !mutated.is_empty() {
            let idx = (rng.next() as usize) % mutated.len();
            mutated[idx] = (rng.next() & 0xff) as u8;
            match parse_json(&mutated) {
                Ok(_) => assert_both_accept(&mutated),
                Err(r) => {
                    if serde_json::from_slice::<Value>(&mutated).is_ok() {
                        assert!(
                            matches!(
                                r.reason,
                                RejectReason::DuplicateJsonKey | RejectReason::JsonLimitExceeded
                            ),
                            "rejected serde_json-valid mutation {:?} with {}",
                            String::from_utf8_lossy(&mutated),
                            r.reason.as_str()
                        );
                    }
                }
            }
        }
    }
}
