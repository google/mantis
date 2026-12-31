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

//! Serialized atomic `ledger.json` persistence, stale temp-file cleanup, and
//! bounded metadata-only `proxy_audit.jsonl` logging.

use std::fmt::Write as FmtWrite;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use gatekeeper_core::ledger::LedgerSnapshot;
use gatekeeper_core::specs::{sanitize_key_path, MAX_AUDIT_BYTES, MAX_AUDIT_RECORDS};

use crate::config::is_stale_ledger_tmp_name;

use super::runtime::lock_unpoisoned;

const LEDGER_VERSION: u64 = 1;

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_opt_str(out: &mut String, val: Option<&str>) {
    match val {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    }
}

fn push_opt_u64(out: &mut String, val: Option<u64>) {
    match val {
        Some(v) => {
            let _ = write!(out, "{v}");
        }
        None => out.push_str("null"),
    }
}

/// Serializes a `LedgerSnapshot` into the exact 25-key `ledger.json` schema.
pub fn serialize_ledger_json(
    run_id: &str,
    attempt_id: &str,
    snap: &LedgerSnapshot,
    dropped_audit_records: u64,
) -> Vec<u8> {
    let mut out = String::with_capacity(512);
    let _ = write!(out, "{{\"ledger_version\":{LEDGER_VERSION},\"run_id\":");
    push_json_str(&mut out, run_id);
    out.push_str(",\"attempt_id\":");
    push_json_str(&mut out, attempt_id);
    let _ = write!(
        out,
        ",\"seq\":{},\"settled_charged\":{},\"observed_tokens\":{},\
         \"observed_prompt_tokens\":{},\"observed_output_tokens\":{},\
         \"observed_reasoning_tokens\":{},\"observed_cached_tokens\":{},\
         \"estimated_debit_tokens\":{},\"llm_calls\":{},\"attempts\":{},\
         \"tool_calls\":{},\"refusals\":{},\"unmetered_disconnects\":{},\
         \"dropped_audit_records\":{},\"strikes\":{},\"non_strike_count\":{},\
         \"pause_trigger\":",
        snap.seq,
        snap.settled_charged,
        snap.observed_tokens,
        snap.observed_prompt_tokens,
        snap.observed_output_tokens,
        snap.observed_reasoning_tokens,
        snap.observed_cached_tokens,
        snap.estimated_debit_tokens,
        snap.llm_calls,
        snap.attempts,
        snap.tool_calls,
        snap.refusals,
        snap.unmetered_disconnects,
        dropped_audit_records,
        snap.strikes,
        snap.non_strike_count,
    );
    let trigger = match snap.pause_trigger {
        Some(t) => t.as_str(),
        None => "",
    };
    push_json_str(&mut out, trigger);
    let _ = write!(
        out,
        ",\"tripwire_killed\":{},\"auth_failed\":{},\"open_leases\":[",
        snap.tripwire_killed, snap.auth_failed
    );
    for (idx, lease) in snap.open_leases.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{{\"req_id\":{},\"est\":{}}}", lease.req_id, lease.est);
    }
    let _ = writeln!(
        out,
        "],\"in_flight\":{},\"final\":{}}}",
        snap.in_flight, snap.is_final
    );
    out.into_bytes()
}

/// Removes stale `ledger.*.tmp` files in an owner-only (`0700`), non-symlink
/// `dir`, failing closed on any symlink or non-regular entry.
pub fn cleanup_stale_ledger_tmps(dir: &Path) -> io::Result<()> {
    let dir_meta = fs::symlink_metadata(dir)?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "ledger cleanup directory must be a non-symlink directory",
        ));
    }
    if dir_meta.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "ledger cleanup directory must be owner-only (0700)",
        ));
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !is_stale_ledger_tmp_name(&entry.file_name()) {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "stale ledger.*.tmp entry is a symlink",
            ));
        }
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidInput,
                "stale ledger.*.tmp entry is not a regular file",
            ));
        }
        fs::remove_file(&path)?;
    }
    Ok(())
}

pub(super) fn require_private_dir(path: &Path, label: &str) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(path).map_err(|e| format!("cannot stat {label} parent dir: {e}"))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(format!("{label} parent must be a non-symlink directory"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("{label} parent dir must be owner-only (0700)"));
    }
    Ok(())
}

struct LedgerWriteState {
    last_written_seq: Option<u64>,
    last_written_final: bool,
}

/// Serialized, monotonic, atomic `0600` writer for `ledger.json`.
pub struct LedgerWriter {
    path: PathBuf,
    dir: PathBuf,
    run_id: String,
    attempt_id: String,
    pid: u32,
    dropped_audit: Arc<AtomicU64>,
    state: Mutex<LedgerWriteState>,
}

impl LedgerWriter {
    pub fn new(
        path: PathBuf,
        run_id: String,
        attempt_id: String,
        dropped_audit: Arc<AtomicU64>,
    ) -> io::Result<Self> {
        let dir = path
            .parent()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "ledger_path has no parent"))?
            .to_path_buf();
        Ok(Self {
            path,
            dir,
            run_id,
            attempt_id,
            pid: std::process::id(),
            dropped_audit,
            state: Mutex::new(LedgerWriteState {
                last_written_seq: None,
                last_written_final: false,
            }),
        })
    }

    /// Atomically writes `snap` via `ledger.<pid>.<seq>.tmp` + `rename`.
    /// Skips snapshots with `seq <= last_written_seq` (except a first `final`
    /// snapshot if `seq` saturated at `u64::MAX`).
    pub fn flush(&self, snap: &LedgerSnapshot) -> io::Result<()> {
        let mut state = lock_unpoisoned(&self.state);
        if state.last_written_final && !snap.is_final {
            return Ok(());
        }
        if let Some(last) = state.last_written_seq {
            if snap.seq <= last && !(snap.is_final && !state.last_written_final) {
                return Ok(());
            }
        }

        match fs::symlink_metadata(&self.path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(io::Error::new(
                        ErrorKind::InvalidInput,
                        "ledger_path is a symlink or non-regular file",
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let dropped = self.dropped_audit.load(Ordering::Acquire);
        let bytes = serialize_ledger_json(&self.run_id, &self.attempt_id, snap, dropped);
        let tmp_path = self
            .dir
            .join(format!("ledger.{}.{}.tmp", self.pid, snap.seq));

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;

        let write_res = (|| -> io::Result<()> {
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&tmp_path, &self.path)
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        state.last_written_seq = Some(snap.seq);
        if snap.is_final {
            state.last_written_final = true;
        }
        Ok(())
    }
}

/// Metadata-only entry for `proxy_audit.jsonl` (never contains raw payloads).
#[derive(Default)]
pub struct AuditRecord<'a> {
    pub ts_ms: u64,
    pub event: &'static str,
    pub req_id: Option<u64>,
    pub route_id: Option<u16>,
    pub model: Option<&'a str>,
    pub op: Option<&'static str>,
    pub http_status: Option<u16>,
    pub outcome: &'static str,
    pub reject_reason: Option<&'static str>,
    pub key_path: Option<&'a [u8]>,
    pub strike: bool,
    pub strikes: u32,
    pub attempts: u8,
    pub est_tokens: u64,
    pub charged_tokens: u64,
    pub prompt_tokens: u64,
    pub output_tokens: u64,
    pub reasoning_tokens: u64,
    pub cached_tokens: u64,
    pub total_tokens: u64,
    pub tool_calls: u32,
    pub refusal: bool,
    pub stripped_session_id: bool,
    pub stripped_inline_data: u32,
    pub duration_ms: u64,
}

fn serialize_audit_line(seq: u64, rec: &AuditRecord<'_>) -> Vec<u8> {
    let mut out = String::with_capacity(384);
    let _ = write!(out, "{{\"seq\":{seq},\"ts_ms\":{},\"event\":", rec.ts_ms);
    push_json_str(&mut out, rec.event);
    out.push_str(",\"req_id\":");
    push_opt_u64(&mut out, rec.req_id);
    out.push_str(",\"route_id\":");
    push_opt_u64(&mut out, rec.route_id.map(u64::from));
    out.push_str(",\"model\":");
    push_opt_str(&mut out, rec.model);
    out.push_str(",\"op\":");
    push_opt_str(&mut out, rec.op);
    out.push_str(",\"http_status\":");
    push_opt_u64(&mut out, rec.http_status.map(u64::from));
    out.push_str(",\"outcome\":");
    push_json_str(&mut out, rec.outcome);
    out.push_str(",\"reject_reason\":");
    push_opt_str(&mut out, rec.reject_reason);
    out.push_str(",\"key_path\":");
    match rec.key_path {
        Some(raw) if !raw.is_empty() => {
            let clean = sanitize_key_path(raw);
            let s = std::str::from_utf8(&clean).unwrap_or("<invalid>");
            push_json_str(&mut out, s);
        }
        _ => out.push_str("null"),
    }
    let _ = writeln!(
        out,
        ",\"strike\":{},\"strikes\":{},\"attempts\":{},\"est_tokens\":{},\
         \"charged_tokens\":{},\"prompt_tokens\":{},\"output_tokens\":{},\
         \"reasoning_tokens\":{},\"cached_tokens\":{},\"total_tokens\":{},\
         \"tool_calls\":{},\"refusal\":{},\"stripped_session_id\":{},\
         \"stripped_inline_data\":{},\"duration_ms\":{}}}",
        rec.strike,
        rec.strikes,
        rec.attempts,
        rec.est_tokens,
        rec.charged_tokens,
        rec.prompt_tokens,
        rec.output_tokens,
        rec.reasoning_tokens,
        rec.cached_tokens,
        rec.total_tokens,
        rec.tool_calls,
        rec.refusal,
        rec.stripped_session_id,
        rec.stripped_inline_data,
        rec.duration_ms,
    );
    out.into_bytes()
}

struct AuditState {
    file: File,
    records: u64,
    bytes: u64,
    failed: bool,
}

/// Bounded `0600` (`O_CREAT | O_EXCL`) writer for `proxy_audit.jsonl`.
pub struct AuditWriter {
    state: Mutex<AuditState>,
    dropped: Arc<AtomicU64>,
}

impl AuditWriter {
    pub fn create_new(path: &Path, dropped: Arc<AtomicU64>) -> io::Result<Self> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        Ok(Self {
            state: Mutex::new(AuditState {
                file,
                records: 0,
                bytes: 0,
                failed: false,
            }),
            dropped,
        })
    }

    pub fn append(&self, rec: &AuditRecord<'_>) {
        let mut state = lock_unpoisoned(&self.state);
        if state.failed || state.records >= MAX_AUDIT_RECORDS {
            self.dropped.fetch_add(1, Ordering::AcqRel);
            return;
        }
        let next_seq = state.records + 1;
        let line = serialize_audit_line(next_seq, rec);
        let line_len = line.len() as u64;
        if state.bytes.saturating_add(line_len) > MAX_AUDIT_BYTES {
            self.dropped.fetch_add(1, Ordering::AcqRel);
            return;
        }
        if state.file.write_all(&line).is_err() {
            state.failed = true;
            self.dropped.fetch_add(1, Ordering::AcqRel);
            return;
        }
        state.records = next_seq;
        state.bytes += line_len;
    }
}
