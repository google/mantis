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

//! Zero-dependency, pure-`std` stdio multiplexer, isolation probe, `/proc`
//! UID scanner, and tar-free `/out` exporter for Mantis sandboxed harness
//! execution.

#![forbid(unsafe_code)]

pub mod export_out;
pub mod mux;
pub mod probe;
pub mod scan_uid;

use std::ffi::OsStr;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_ABORT: i32 = 2;
pub const EXIT_UID_LIVE: i32 = 10;
pub const EXIT_PROBE_EGRESS: i32 = 11;
pub const EXIT_PROBE_LIVENESS: i32 = 12;
pub const EXIT_PROBE_REJECT: i32 = 13;

static STDERR_WRITTEN: AtomicUsize = AtomicUsize::new(0);

/// Writes a short diagnostic to stderr, bounded by [`mux::STDERR_CAP_BYTES`]
/// across the lifetime of the process.
pub fn write_stderr_capped(msg: &[u8]) {
    if msg.is_empty() {
        return;
    }
    let mut allowed = 0usize;
    let mut cur = STDERR_WRITTEN.load(Ordering::Relaxed);
    while cur < mux::STDERR_CAP_BYTES {
        let take = msg.len().min(mux::STDERR_CAP_BYTES - cur);
        match STDERR_WRITTEN.compare_exchange_weak(
            cur,
            cur + take,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => {
                allowed = take;
                break;
            }
            Err(actual) => cur = actual,
        }
    }
    if allowed == 0 {
        return;
    }
    let mut err = io::stderr().lock();
    let _ = err.write_all(&msg[..allowed]);
    let _ = err.flush();
}

/// Writes a single newline-terminated error message to stderr (capped).
pub fn write_stderr_line(msg: &str) {
    let mut buf = Vec::with_capacity(msg.len() + 1);
    buf.extend_from_slice(msg.as_bytes());
    buf.push(b'\n');
    write_stderr_capped(&buf);
}

/// Parsed `mantis-bridge` CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Guest { port: u16, write_timeout_ms: u64 },
    Host { uds: PathBuf, write_timeout_ms: u64 },
    Probe { port: u16, model: String },
    ScanUid { uid: u32 },
    ExportOut { dir: PathBuf },
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn parse_port(raw: &OsStr) -> Result<u16, String> {
    let s = raw
        .to_str()
        .ok_or_else(|| "invalid --port: not valid UTF-8".to_string())?;
    if !is_ascii_digits(s) {
        return Err("invalid --port: expected integer in 1..=65535".to_string());
    }
    let port = s
        .parse::<u16>()
        .map_err(|_| "invalid --port: expected integer in 1..=65535".to_string())?;
    if port == 0 {
        return Err("invalid --port: must be in 1..=65535".to_string());
    }
    Ok(port)
}

fn parse_write_timeout_ms(raw: &OsStr) -> Result<u64, String> {
    let s = raw
        .to_str()
        .ok_or_else(|| "invalid --write-timeout-ms: not valid UTF-8".to_string())?;
    if !is_ascii_digits(s) {
        return Err("invalid --write-timeout-ms: expected positive integer".to_string());
    }
    let ms = s
        .parse::<u64>()
        .map_err(|_| "invalid --write-timeout-ms: integer overflow".to_string())?;
    if ms == 0 {
        return Err("invalid --write-timeout-ms: must be >= 1".to_string());
    }
    Ok(ms)
}

fn parse_uid(raw: &OsStr) -> Result<u32, String> {
    let s = raw
        .to_str()
        .ok_or_else(|| "invalid uid: not valid UTF-8".to_string())?;
    if !is_ascii_digits(s) {
        return Err("invalid uid: expected unsigned decimal integer".to_string());
    }
    s.parse::<u32>()
        .map_err(|_| "invalid uid: integer overflow".to_string())
}

/// Strictly parses `mantis-bridge` CLI arguments (excluding `argv[0]`).
pub fn parse_args<I, S>(args: I) -> Result<CliCommand, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let items: Vec<S> = args.into_iter().collect();
    let Some(first) = items.first() else {
        return Err(
            "missing subcommand (expected guest, host, probe, scan-uid, or export-out)".to_string(),
        );
    };
    let sub = first
        .as_ref()
        .to_str()
        .ok_or_else(|| "unknown subcommand".to_string())?;
    let rest = &items[1..];

    match sub {
        "guest" => {
            let mut port: Option<u16> = None;
            let mut write_timeout_ms: Option<u64> = None;
            let mut idx = 0;
            while idx < rest.len() {
                let flag = rest[idx]
                    .as_ref()
                    .to_str()
                    .ok_or_else(|| "unknown argument for guest".to_string())?;
                match flag {
                    "--port" => {
                        if port.is_some() {
                            return Err("duplicate --port".to_string());
                        }
                        let val = rest
                            .get(idx + 1)
                            .ok_or_else(|| "missing value for --port".to_string())?;
                        port = Some(parse_port(val.as_ref())?);
                        idx += 2;
                    }
                    "--write-timeout-ms" => {
                        if write_timeout_ms.is_some() {
                            return Err("duplicate --write-timeout-ms".to_string());
                        }
                        let val = rest
                            .get(idx + 1)
                            .ok_or_else(|| "missing value for --write-timeout-ms".to_string())?;
                        write_timeout_ms = Some(parse_write_timeout_ms(val.as_ref())?);
                        idx += 2;
                    }
                    _ => return Err(format!("unknown argument for guest: {flag}")),
                }
            }
            let port = port.ok_or_else(|| "guest requires --port".to_string())?;
            Ok(CliCommand::Guest {
                port,
                write_timeout_ms: write_timeout_ms.unwrap_or(mux::PIPE_WRITE_TIMEOUT_MS),
            })
        }
        "host" => {
            let mut uds: Option<PathBuf> = None;
            let mut write_timeout_ms: Option<u64> = None;
            let mut idx = 0;
            while idx < rest.len() {
                let flag = rest[idx]
                    .as_ref()
                    .to_str()
                    .ok_or_else(|| "unknown argument for host".to_string())?;
                match flag {
                    "--uds" => {
                        if uds.is_some() {
                            return Err("duplicate --uds".to_string());
                        }
                        let val = rest
                            .get(idx + 1)
                            .ok_or_else(|| "missing value for --uds".to_string())?
                            .as_ref();
                        let bytes = val.as_bytes();
                        if bytes.is_empty() || bytes.contains(&0) {
                            return Err("invalid --uds path".to_string());
                        }
                        uds = Some(PathBuf::from(val));
                        idx += 2;
                    }
                    "--write-timeout-ms" => {
                        if write_timeout_ms.is_some() {
                            return Err("duplicate --write-timeout-ms".to_string());
                        }
                        let val = rest
                            .get(idx + 1)
                            .ok_or_else(|| "missing value for --write-timeout-ms".to_string())?;
                        write_timeout_ms = Some(parse_write_timeout_ms(val.as_ref())?);
                        idx += 2;
                    }
                    _ => return Err(format!("unknown argument for host: {flag}")),
                }
            }
            let uds = uds.ok_or_else(|| "host requires --uds".to_string())?;
            Ok(CliCommand::Host {
                uds,
                write_timeout_ms: write_timeout_ms.unwrap_or(mux::PIPE_WRITE_TIMEOUT_MS),
            })
        }
        "probe" => {
            let mut port: Option<u16> = None;
            let mut model: Option<String> = None;
            let mut idx = 0;
            while idx < rest.len() {
                let flag = rest[idx]
                    .as_ref()
                    .to_str()
                    .ok_or_else(|| "unknown argument for probe".to_string())?;
                match flag {
                    "--port" => {
                        if port.is_some() {
                            return Err("duplicate --port".to_string());
                        }
                        let val = rest
                            .get(idx + 1)
                            .ok_or_else(|| "missing value for --port".to_string())?;
                        port = Some(parse_port(val.as_ref())?);
                        idx += 2;
                    }
                    "--model" => {
                        if model.is_some() {
                            return Err("duplicate --model".to_string());
                        }
                        let val = rest
                            .get(idx + 1)
                            .ok_or_else(|| "missing value for --model".to_string())?
                            .as_ref()
                            .to_str()
                            .ok_or_else(|| "invalid --model: not valid UTF-8".to_string())?;
                        if !probe::is_valid_model(val) {
                            return Err("invalid --model format".to_string());
                        }
                        model = Some(val.to_string());
                        idx += 2;
                    }
                    _ => return Err(format!("unknown argument for probe: {flag}")),
                }
            }
            let port = port.ok_or_else(|| "probe requires --port".to_string())?;
            let model = model.ok_or_else(|| "probe requires --model".to_string())?;
            Ok(CliCommand::Probe { port, model })
        }
        "scan-uid" => {
            if rest.len() != 1 {
                return Err("scan-uid requires exactly one <uid> argument".to_string());
            }
            let uid = parse_uid(rest[0].as_ref())?;
            Ok(CliCommand::ScanUid { uid })
        }
        "export-out" => {
            if rest.len() != 1 {
                return Err("export-out requires exactly one <dir> argument".to_string());
            }
            let val = rest[0].as_ref();
            let bytes = val.as_bytes();
            if bytes.is_empty()
                || !bytes.starts_with(b"/")
                || (bytes.len() > 1 && bytes.ends_with(b"/"))
                || bytes.contains(&0)
            {
                return Err(
                    "invalid export-out path: expected absolute path without trailing slash or NUL"
                        .to_string(),
                );
            }
            Ok(CliCommand::ExportOut {
                dir: PathBuf::from(val),
            })
        }
        _ => Err(format!("unknown subcommand: {sub}")),
    }
}
