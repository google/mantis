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

//! Strict CLI and `0600` JSON configuration loader for `mantis-gatekeeper`.
//!
//! Uses `gatekeeper_core::json::parse_json` (no `serde`), rejects unknown or
//! missing keys, and validates all numeric and identifier bounds before
//! constructing `GateConfig` and `LedgerConfig`.

use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use gatekeeper_core::json::{parse_json, parse_u64_lexeme, JsonEntry, JsonValue};
use gatekeeper_core::ledger::{BudgetLedger, LedgerConfig};
use gatekeeper_core::specs::{
    GateConfig, HarmCategory, HarmThreshold, Protocol, RouteOp, RouteSpec, SafetySetting,
    ServiceTier, CACHE_DISCOUNT_SCALE, MAX_ATTEMPT_LIMIT, MAX_CALL_LIMIT, MAX_ROUTES,
    MAX_TIMEOUT_MS, MAX_TOKEN_LIMIT,
};

pub const CONFIG_VERSION: u64 = 1;
pub const MAX_CONFIG_BYTES: usize = 262_144;
const MAX_SAFETY_SETTINGS: usize = 8;
const MAX_TRIPWIRE_REJECTS: u64 = 100;
const MAX_NON_STRIKE_CAP: u64 = 10_000_000;
const EXCLUDED_MODEL: &[u8] = b"gemini-3.1-flash-lite-image";

/// Validated startup configuration (contains no credentials, URLs, or project IDs).
pub struct TransportConfig {
    pub run_id: String,
    pub attempt_id: String,
    pub guest_uds: PathBuf,
    pub fwd_uds: PathBuf,
    pub ledger_path: PathBuf,
    pub audit_path: PathBuf,
    pub timeout_ms: u64,
    pub gate_config: GateConfig,
    pub ledger_config: LedgerConfig,
}

/// Returns `true` when `name` matches `ledger.*.tmp`.
pub fn is_stale_ledger_tmp_name(name: &OsStr) -> bool {
    let b = name.as_bytes();
    b.len() >= b"ledger..tmp".len() && b.starts_with(b"ledger.") && b.ends_with(b".tmp")
}

/// Parses arguments after `argv[0]`. Accepts strictly `--config <path>`.
pub fn parse_cli_args<I, S>(args: I) -> Result<PathBuf, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let mut iter = args.into_iter();
    let Some(flag) = iter.next() else {
        return Err("usage: mantis-gatekeeper --config <path>".to_string());
    };
    if flag.as_ref() != OsStr::new("--config") {
        return Err("usage: mantis-gatekeeper --config <path>".to_string());
    }
    let Some(raw_path) = iter.next() else {
        return Err("missing value for --config".to_string());
    };
    if iter.next().is_some() {
        return Err(
            "unexpected extra argument; usage: mantis-gatekeeper --config <path>".to_string(),
        );
    }
    let path_os = raw_path.as_ref();
    if path_os.is_empty() || path_os.as_bytes().contains(&0) {
        return Err("config path must be non-empty and contain no NUL byte".to_string());
    }
    Ok(PathBuf::from(path_os))
}

fn open_readonly_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    // Apply O_NOFOLLOW | O_NONBLOCK where the exact kernel ABI bits are known
    // (no `libc` crate). Note Linux arm64 defines O_NOFOLLOW as 0o100000, not
    // x86_64's 0o400000. All platforms also verify symlink_metadata + (dev, ino).
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o400_000 | 0o4_000);
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0o100_000 | 0o4_000);
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x0100 | 0x0004);
    }
    opts.open(path)
}

/// Loads and validates a regular, non-symlink, owner-only config file (`<= 262_144` B).
pub fn load_config(path: &Path) -> Result<TransportConfig, String> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| format!("cannot stat config: {e}"))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err("config path must be a regular non-symlink file".to_string());
    }
    if lmeta.permissions().mode() & 0o077 != 0 {
        return Err(
            "config file must not be accessible to group or others (expected 0600)".to_string(),
        );
    }
    if lmeta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(format!("config file exceeds {MAX_CONFIG_BYTES} bytes"));
    }

    let file = open_readonly_nofollow(path).map_err(|e| format!("cannot open config: {e}"))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("cannot fstat config: {e}"))?;
    if !fmeta.file_type().is_file() || fmeta.dev() != lmeta.dev() || fmeta.ino() != lmeta.ino() {
        return Err("config file changed during open or is not a regular file".to_string());
    }
    if fmeta.permissions().mode() & 0o077 != 0 {
        return Err(
            "config file must not be accessible to group or others (expected 0600)".to_string(),
        );
    }
    if fmeta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(format!("config file exceeds {MAX_CONFIG_BYTES} bytes"));
    }

    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    file.take((MAX_CONFIG_BYTES as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read config: {e}"))?;
    if buf.len() > MAX_CONFIG_BYTES {
        return Err(format!("config file exceeds {MAX_CONFIG_BYTES} bytes"));
    }
    parse_config_bytes(&buf)
}

fn is_valid_ident(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 128
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_attempt_id(bytes: &[u8]) -> bool {
    bytes.len() == 16
        && bytes
            .iter()
            .all(|&b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn set_once<T>(slot: &mut Option<T>, val: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate key '{name}'"));
    }
    *slot = Some(val);
    Ok(())
}

fn expect_u64(val: &JsonValue, name: &str) -> Result<u64, String> {
    match val {
        JsonValue::Number(lex) => {
            parse_u64_lexeme(lex).ok_or_else(|| format!("'{name}' must be an unsigned integer"))
        }
        _ => Err(format!("'{name}' must be an unsigned integer")),
    }
}

fn expect_u64_range(val: &JsonValue, name: &str, min: u64, max: u64) -> Result<u64, String> {
    let v = expect_u64(val, name)?;
    if !(min..=max).contains(&v) {
        return Err(format!("{name} out of range"));
    }
    Ok(v)
}

fn expect_bool(val: &JsonValue, name: &str) -> Result<bool, String> {
    match val {
        JsonValue::Bool(b) => Ok(*b),
        _ => Err(format!("'{name}' must be a boolean")),
    }
}

fn expect_str<'a>(val: &'a JsonValue, name: &str) -> Result<&'a str, String> {
    match val {
        JsonValue::Str(bytes) => {
            std::str::from_utf8(bytes).map_err(|_| format!("'{name}' must be valid UTF-8"))
        }
        _ => Err(format!("'{name}' must be a string")),
    }
}

fn expect_path(val: &JsonValue, name: &str) -> Result<PathBuf, String> {
    let s = expect_str(val, name)?;
    if s.is_empty() || s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(format!(
            "'{name}' must be a non-empty path without NUL/CR/LF"
        ));
    }
    let path = PathBuf::from(s);
    if !path.is_absolute() {
        return Err(format!("'{name}' must be an absolute path"));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(format!("'{name}' must not contain '..' components"));
    }
    if path.file_name().is_none() || path.parent().is_none() {
        return Err(format!(
            "'{name}' must name a file inside a parent directory"
        ));
    }
    Ok(path)
}

fn expect_object<'a>(val: &'a JsonValue, name: &str) -> Result<&'a [JsonEntry], String> {
    match val {
        JsonValue::Object(entries) => Ok(entries.as_slice()),
        _ => Err(format!("'{name}' must be a JSON object")),
    }
}

fn parse_safety_setting(val: &JsonValue) -> Result<SafetySetting, String> {
    let entries = expect_object(val, "safety_settings[]")?;
    let mut category: Option<HarmCategory> = None;
    let mut threshold: Option<HarmThreshold> = None;
    for entry in entries {
        match entry.key.as_slice() {
            b"category" => {
                let c = match expect_str(&entry.value, "safety_settings[].category")? {
                    "HARM_CATEGORY_DANGEROUS_CONTENT" => HarmCategory::DangerousContent,
                    "HARM_CATEGORY_HATE_SPEECH" => HarmCategory::HateSpeech,
                    "HARM_CATEGORY_HARASSMENT" => HarmCategory::Harassment,
                    "HARM_CATEGORY_SEXUALLY_EXPLICIT" => HarmCategory::SexuallyExplicit,
                    "HARM_CATEGORY_CIVIC_INTEGRITY" => HarmCategory::CivicIntegrity,
                    _ => return Err("unsupported safety_settings[].category".to_string()),
                };
                set_once(&mut category, c, "safety_settings[].category")?;
            }
            b"threshold" => {
                let t = match expect_str(&entry.value, "safety_settings[].threshold")? {
                    "BLOCK_NONE" => HarmThreshold::BlockNone,
                    "BLOCK_ONLY_HIGH" => HarmThreshold::BlockOnlyHigh,
                    "BLOCK_MEDIUM_AND_ABOVE" => HarmThreshold::BlockMediumAndAbove,
                    "BLOCK_LOW_AND_ABOVE" => HarmThreshold::BlockLowAndAbove,
                    "OFF" => HarmThreshold::Off,
                    _ => return Err("unsupported safety_settings[].threshold".to_string()),
                };
                set_once(&mut threshold, t, "safety_settings[].threshold")?;
            }
            _ => return Err("unknown key in safety_settings[]".to_string()),
        }
    }
    Ok(SafetySetting {
        category: category.ok_or_else(|| "missing safety_settings[].category".to_string())?,
        threshold: threshold.ok_or_else(|| "missing safety_settings[].threshold".to_string())?,
    })
}

fn parse_route(val: &JsonValue) -> Result<RouteSpec, String> {
    let entries = expect_object(val, "routes[]")?;
    let mut route_id: Option<u16> = None;
    let mut protocol: Option<Protocol> = None;
    let mut model: Option<Vec<u8>> = None;
    let mut op: Option<RouteOp> = None;
    let mut retryable_401: Option<bool> = None;
    let mut supports_xhigh: Option<bool> = None;
    let mut service_tier: Option<Option<ServiceTier>> = None;
    let mut safety_settings: Option<Vec<SafetySetting>> = None;

    for entry in entries {
        match entry.key.as_slice() {
            b"route_id" => {
                let raw = expect_u64(&entry.value, "routes[].route_id")?;
                let id = u16::try_from(raw)
                    .map_err(|_| "routes[].route_id must fit in u16".to_string())?;
                set_once(&mut route_id, id, "routes[].route_id")?;
            }
            b"protocol" => {
                let p = match expect_str(&entry.value, "routes[].protocol")? {
                    "gemini" => Protocol::Gemini,
                    _ => return Err("unsupported routes[].protocol".to_string()),
                };
                set_once(&mut protocol, p, "routes[].protocol")?;
            }
            b"model" => {
                let m = expect_str(&entry.value, "routes[].model")?;
                if !is_valid_ident(m.as_bytes())
                    || m.contains("..")
                    || m.as_bytes() == EXCLUDED_MODEL
                {
                    return Err("invalid routes[].model".to_string());
                }
                set_once(&mut model, m.as_bytes().to_vec(), "routes[].model")?;
            }
            b"op" => {
                let parsed_op = match expect_str(&entry.value, "routes[].op")? {
                    "stream_generate_content" => RouteOp::StreamGenerateContent,
                    "generate_content" => RouteOp::GenerateContent,
                    _ => return Err("unsupported routes[].op".to_string()),
                };
                set_once(&mut op, parsed_op, "routes[].op")?;
            }
            b"retryable_401" => {
                let v = expect_bool(&entry.value, "routes[].retryable_401")?;
                set_once(&mut retryable_401, v, "routes[].retryable_401")?;
            }
            b"supports_xhigh" => {
                let v = expect_bool(&entry.value, "routes[].supports_xhigh")?;
                set_once(&mut supports_xhigh, v, "routes[].supports_xhigh")?;
            }
            b"service_tier" => {
                let tier = match &entry.value {
                    JsonValue::Null => None,
                    other => match expect_str(other, "routes[].service_tier")? {
                        "flex" => Some(ServiceTier::Flex),
                        "priority" => Some(ServiceTier::Priority),
                        "standard" => Some(ServiceTier::Standard),
                        _ => return Err("unsupported routes[].service_tier".to_string()),
                    },
                };
                set_once(&mut service_tier, tier, "routes[].service_tier")?;
            }
            b"safety_settings" => {
                let JsonValue::Array(items) = &entry.value else {
                    return Err("'routes[].safety_settings' must be an array".to_string());
                };
                if items.len() > MAX_SAFETY_SETTINGS {
                    return Err(format!(
                        "routes[].safety_settings exceeds {MAX_SAFETY_SETTINGS} entries"
                    ));
                }
                let mut parsed = Vec::with_capacity(items.len());
                for item in items {
                    parsed.push(parse_safety_setting(item)?);
                }
                set_once(&mut safety_settings, parsed, "routes[].safety_settings")?;
            }
            _ => return Err("unknown key in routes[]".to_string()),
        }
    }

    Ok(RouteSpec {
        route_id: route_id.ok_or_else(|| "missing routes[].route_id".to_string())?,
        protocol: protocol.ok_or_else(|| "missing routes[].protocol".to_string())?,
        model: model.ok_or_else(|| "missing routes[].model".to_string())?,
        op: op.ok_or_else(|| "missing routes[].op".to_string())?,
        retryable_401: retryable_401.ok_or_else(|| "missing routes[].retryable_401".to_string())?,
        supports_xhigh: supports_xhigh
            .ok_or_else(|| "missing routes[].supports_xhigh".to_string())?,
        service_tier: service_tier.ok_or_else(|| "missing routes[].service_tier".to_string())?,
        safety_settings: safety_settings
            .ok_or_else(|| "missing routes[].safety_settings".to_string())?,
    })
}

fn parse_routes(val: &JsonValue) -> Result<Vec<RouteSpec>, String> {
    let JsonValue::Array(items) = val else {
        return Err("'routes' must be an array".to_string());
    };
    if items.is_empty() || items.len() > MAX_ROUTES {
        return Err(format!("routes must contain 1..={MAX_ROUTES} entries"));
    }
    let mut parsed = Vec::with_capacity(items.len());
    for item in items {
        parsed.push(parse_route(item)?);
    }
    Ok(parsed)
}

fn validate_config_paths(named: [(&str, &Path); 4]) -> Result<(), String> {
    for i in 0..named.len() {
        for j in (i + 1)..named.len() {
            if named[i].1 == named[j].1 {
                return Err(
                    "guest_uds, fwd_uds, ledger_path, and audit_path must be distinct".to_string(),
                );
            }
        }
    }
    for (name, p) in named {
        if p.file_name().is_some_and(is_stale_ledger_tmp_name) {
            return Err(format!("'{name}' must not match ledger.*.tmp"));
        }
    }
    Ok(())
}

fn require_field<T>(slot: Option<T>, name: &str) -> Result<T, String> {
    slot.ok_or_else(|| format!("missing {name}"))
}

#[derive(Default)]
struct RawConfig {
    config_version: Option<u64>,
    run_id: Option<String>,
    attempt_id: Option<String>,
    guest_uds: Option<PathBuf>,
    fwd_uds: Option<PathBuf>,
    ledger_path: Option<PathBuf>,
    audit_path: Option<PathBuf>,
    guest_token_limit: Option<u64>,
    guest_call_limit: Option<u64>,
    guest_attempt_limit: Option<u64>,
    cache_discount_ppm: Option<u64>,
    input_token_cap: Option<Option<u64>>,
    timeout_ms: Option<u64>,
    tripwire_max_rejects: Option<u32>,
    non_strike_cap: Option<u64>,
    routes: Option<Vec<RouteSpec>>,
}

impl RawConfig {
    fn apply_entry(&mut self, entry: &JsonEntry) -> Result<(), String> {
        let val = &entry.value;
        match entry.key.as_slice() {
            b"config_version" => {
                let v = expect_u64(val, "config_version")?;
                if v != CONFIG_VERSION {
                    return Err(format!("unsupported config_version: {v}"));
                }
                set_once(&mut self.config_version, v, "config_version")
            }
            b"run_id" => {
                let s = expect_str(val, "run_id")?;
                if !is_valid_ident(s.as_bytes()) {
                    return Err("invalid run_id".to_string());
                }
                set_once(&mut self.run_id, s.to_string(), "run_id")
            }
            b"attempt_id" => {
                let s = expect_str(val, "attempt_id")?;
                if !is_valid_attempt_id(s.as_bytes()) {
                    return Err("invalid attempt_id (expected 16 lowercase hex chars)".to_string());
                }
                set_once(&mut self.attempt_id, s.to_string(), "attempt_id")
            }
            b"guest_uds" => set_once(
                &mut self.guest_uds,
                expect_path(val, "guest_uds")?,
                "guest_uds",
            ),
            b"fwd_uds" => set_once(&mut self.fwd_uds, expect_path(val, "fwd_uds")?, "fwd_uds"),
            b"ledger_path" => set_once(
                &mut self.ledger_path,
                expect_path(val, "ledger_path")?,
                "ledger_path",
            ),
            b"audit_path" => set_once(
                &mut self.audit_path,
                expect_path(val, "audit_path")?,
                "audit_path",
            ),
            b"guest_token_limit" => {
                let v = expect_u64_range(val, "guest_token_limit", 1, MAX_TOKEN_LIMIT)?;
                set_once(&mut self.guest_token_limit, v, "guest_token_limit")
            }
            b"guest_call_limit" => {
                let v = expect_u64_range(val, "guest_call_limit", 1, MAX_CALL_LIMIT)?;
                set_once(&mut self.guest_call_limit, v, "guest_call_limit")
            }
            b"guest_attempt_limit" => {
                let v = expect_u64_range(val, "guest_attempt_limit", 1, MAX_ATTEMPT_LIMIT)?;
                set_once(&mut self.guest_attempt_limit, v, "guest_attempt_limit")
            }
            b"cache_discount_ppm" => {
                let v = expect_u64_range(val, "cache_discount_ppm", 0, CACHE_DISCOUNT_SCALE)?;
                set_once(&mut self.cache_discount_ppm, v, "cache_discount_ppm")
            }
            b"input_token_cap" => {
                let cap = match val {
                    JsonValue::Null => None,
                    other => Some(expect_u64_range(
                        other,
                        "input_token_cap",
                        1,
                        MAX_TOKEN_LIMIT,
                    )?),
                };
                set_once(&mut self.input_token_cap, cap, "input_token_cap")
            }
            b"timeout_ms" => {
                let v = expect_u64_range(val, "timeout_ms", 1, MAX_TIMEOUT_MS)?;
                set_once(&mut self.timeout_ms, v, "timeout_ms")
            }
            b"tripwire_max_rejects" => {
                let v = expect_u64_range(val, "tripwire_max_rejects", 1, MAX_TRIPWIRE_REJECTS)?;
                set_once(
                    &mut self.tripwire_max_rejects,
                    v as u32,
                    "tripwire_max_rejects",
                )
            }
            b"non_strike_cap" => {
                let v = expect_u64_range(val, "non_strike_cap", 1, MAX_NON_STRIKE_CAP)?;
                set_once(&mut self.non_strike_cap, v, "non_strike_cap")
            }
            b"routes" => set_once(&mut self.routes, parse_routes(val)?, "routes"),
            _ => Err("unknown top-level config key".to_string()),
        }
    }

    fn build(self) -> Result<TransportConfig, String> {
        let _ = require_field(self.config_version, "config_version")?;
        let run_id = require_field(self.run_id, "run_id")?;
        let attempt_id = require_field(self.attempt_id, "attempt_id")?;
        let guest_uds = require_field(self.guest_uds, "guest_uds")?;
        let fwd_uds = require_field(self.fwd_uds, "fwd_uds")?;
        let ledger_path = require_field(self.ledger_path, "ledger_path")?;
        let audit_path = require_field(self.audit_path, "audit_path")?;
        let guest_token_limit = require_field(self.guest_token_limit, "guest_token_limit")?;
        let guest_call_limit = require_field(self.guest_call_limit, "guest_call_limit")?;
        let guest_attempt_limit = require_field(self.guest_attempt_limit, "guest_attempt_limit")?;
        let cache_discount_ppm = require_field(self.cache_discount_ppm, "cache_discount_ppm")?;
        let input_token_cap = require_field(self.input_token_cap, "input_token_cap")?;
        let timeout_ms = require_field(self.timeout_ms, "timeout_ms")?;
        let tripwire_max_rejects =
            require_field(self.tripwire_max_rejects, "tripwire_max_rejects")?;
        let non_strike_cap = require_field(self.non_strike_cap, "non_strike_cap")?;
        let routes = require_field(self.routes, "routes")?;

        if guest_attempt_limit < guest_call_limit {
            return Err("guest_attempt_limit must be >= guest_call_limit".to_string());
        }
        validate_config_paths([
            ("guest_uds", &guest_uds),
            ("fwd_uds", &fwd_uds),
            ("ledger_path", &ledger_path),
            ("audit_path", &audit_path),
        ])?;

        let gate_config = GateConfig::new(routes, input_token_cap)
            .map_err(|e| format!("invalid gate config: {}", e.as_str()))?;
        let ledger_config = LedgerConfig {
            guest_token_limit,
            guest_call_limit,
            guest_attempt_limit,
            cache_discount_ppm,
            deadline_ms: timeout_ms,
            tripwire_max_rejects,
            non_strike_cap,
        };
        let _ = BudgetLedger::new(ledger_config)
            .map_err(|e| format!("invalid ledger config: {}", e.as_str()))?;

        Ok(TransportConfig {
            run_id,
            attempt_id,
            guest_uds,
            fwd_uds,
            ledger_path,
            audit_path,
            timeout_ms,
            gate_config,
            ledger_config,
        })
    }
}

/// Parses and validates raw UTF-8 JSON config bytes.
pub fn parse_config_bytes(bytes: &[u8]) -> Result<TransportConfig, String> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(format!("config exceeds {MAX_CONFIG_BYTES} bytes"));
    }
    let root = parse_json(bytes).map_err(|r| format!("invalid JSON: {}", r.reason.as_str()))?;
    let entries = expect_object(&root, "config")?;
    let mut raw = RawConfig::default();
    for entry in entries {
        raw.apply_entry(entry)?;
    }
    raw.build()
}
