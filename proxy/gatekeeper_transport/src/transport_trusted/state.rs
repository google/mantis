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

//! Shared runtime state coordinating the verified `BudgetLedger`, persistence
//! writers, control-line emitter, shutdown registry, and worker queue.
//!
//! No two mutexes are ever held simultaneously: ledger transitions release
//! `ledger` before flushing `ledger.json`, emitting control lines, or writing
//! audit records.

use std::fs;
use std::io::{self, ErrorKind, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gatekeeper_core::ledger::{
    BudgetLedger, ControlEvent, LedgerSnapshot, NonStrikeKind, PauseTrigger,
};
use gatekeeper_core::specs::{GateConfig, RejectReason, RouteSpec};

use crate::config::TransportConfig;
use crate::fwd_proto::{write_all_deadline, DeadlineIo, IoOutcome};

use super::control::ControlEmitter;
use super::persistence::{
    cleanup_stale_ledger_tmps, require_private_dir, AuditRecord, AuditWriter, LedgerWriter,
};
use super::runtime::{
    lock_unpoisoned, AcceptWake, RegisteredUnixStream, ShutdownRegistry, WorkQueue,
};

const STATIC_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) fn elapsed_ms(since: Instant) -> u64 {
    u64::try_from(since.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(super) fn write_guest_best_effort<S: DeadlineIo, W: Write>(
    guest: &mut S,
    shared: &GatekeeperShared<W>,
    bytes: &[u8],
    deadline: Instant,
) -> bool {
    if bytes.is_empty() {
        return true;
    }
    matches!(
        write_all_deadline(guest, bytes, deadline, || shared.is_stopping()),
        IoOutcome::Ok
    )
}

/// Shared runtime state passed to the generic per-connection handler.
pub struct GatekeeperShared<W: Write> {
    pub(super) gate_config: GateConfig,
    fwd_uds: PathBuf,
    timeout_ms: u64,
    start: Instant,
    pub(super) run_deadline: Instant,
    pub(super) ledger: Mutex<BudgetLedger>,
    pub(super) ledger_writer: LedgerWriter,
    pub(super) audit: AuditWriter,
    pub(super) control: ControlEmitter<W>,
    pub(super) shutdown: Arc<ShutdownRegistry>,
    pub(super) queue: WorkQueue,
    pub(super) accept_wake: AcceptWake,
    pub(super) arm_requested: AtomicBool,
}

impl<W: Write> GatekeeperShared<W> {
    /// Creates shared state and opens `proxy_audit.jsonl` (`create_new`, `0600`).
    pub fn new(cfg: &TransportConfig, start: Instant, stdout: W) -> Result<Self, String> {
        let run_deadline = start
            .checked_add(Duration::from_millis(cfg.timeout_ms))
            .ok_or_else(|| "timeout_ms overflows monotonic clock".to_string())?;
        let ledger = BudgetLedger::new(cfg.ledger_config)
            .map_err(|e| format!("invalid ledger config: {}", e.as_str()))?;

        let ledger_dir = cfg
            .ledger_path
            .parent()
            .ok_or_else(|| "ledger_path has no parent".to_string())?;
        require_private_dir(ledger_dir, "ledger_path")?;
        let audit_dir = cfg
            .audit_path
            .parent()
            .ok_or_else(|| "audit_path has no parent".to_string())?;
        require_private_dir(audit_dir, "audit_path")?;
        match fs::symlink_metadata(&cfg.ledger_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err("ledger_path must not be a symlink or non-regular file".to_string());
            }
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(format!("cannot stat ledger_path: {e}")),
        }
        cleanup_stale_ledger_tmps(ledger_dir)
            .map_err(|e| format!("stale ledger temp cleanup failed: {e}"))?;

        let dropped = Arc::new(AtomicU64::new(0));
        let audit = AuditWriter::create_new(&cfg.audit_path, Arc::clone(&dropped))
            .map_err(|e| format!("cannot create proxy_audit.jsonl: {e}"))?;
        let ledger_writer = LedgerWriter::new(
            cfg.ledger_path.clone(),
            cfg.run_id.clone(),
            cfg.attempt_id.clone(),
            dropped,
        )
        .map_err(|e| format!("cannot initialize ledger writer: {e}"))?;

        let routes = cfg
            .gate_config
            .routes()
            .iter()
            .map(|r| RouteSpec {
                route_id: r.route_id,
                protocol: r.protocol,
                model: r.model.clone(),
                op: r.op,
                retryable_401: r.retryable_401,
                supports_xhigh: r.supports_xhigh,
                service_tier: r.service_tier,
                safety_settings: r.safety_settings.clone(),
            })
            .collect();
        let gate_config = GateConfig::new(routes, cfg.gate_config.input_token_cap())
            .map_err(|e| format!("invalid gate config: {}", e.as_str()))?;

        Ok(Self {
            gate_config,
            fwd_uds: cfg.fwd_uds.clone(),
            timeout_ms: cfg.timeout_ms,
            start,
            run_deadline,
            ledger: Mutex::new(ledger),
            ledger_writer,
            audit,
            control: ControlEmitter::new(stdout),
            shutdown: Arc::new(ShutdownRegistry::new()),
            queue: WorkQueue::new(),
            accept_wake: AcceptWake::new(),
            arm_requested: AtomicBool::new(false),
        })
    }

    pub fn now_ms(&self) -> u64 {
        elapsed_ms(self.start)
    }

    pub fn is_stopping(&self) -> bool {
        self.shutdown.is_stopping()
    }

    pub fn deadline_expired(&self) -> bool {
        Instant::now() >= self.run_deadline
    }

    pub fn snapshot(&self) -> LedgerSnapshot {
        lock_unpoisoned(&self.ledger).snapshot()
    }

    pub fn active_body_bytes(&self) -> u64 {
        lock_unpoisoned(&self.ledger).active_body_bytes()
    }

    pub fn in_flight(&self) -> u64 {
        lock_unpoisoned(&self.ledger).in_flight()
    }

    /// Transitions `Disarmed -> Armed` if not already stopping.
    pub fn arm(&self) {
        if self.is_stopping() {
            return;
        }
        let (ev, snap) = {
            let mut l = lock_unpoisoned(&self.ledger);
            let ev = l.arm();
            let snap = l.snapshot();
            (ev, snap)
        };
        if ev != ControlEvent::None {
            self.handle_control_event(ev, Some(&snap), snap.strikes);
        }
    }

    pub fn trigger_stop(&self) {
        self.shutdown.stop();
        self.queue.close();
        self.accept_wake.notify();
    }

    pub(super) fn static_write_deadline(&self) -> Instant {
        Instant::now()
            .checked_add(STATIC_WRITE_TIMEOUT)
            .unwrap_or(self.run_deadline)
            .min(self.run_deadline)
    }

    pub(super) fn flush_best_effort(&self, snap: &LedgerSnapshot, context: &str) {
        if let Err(err) = self.ledger_writer.flush(snap) {
            eprintln!("mantis-gatekeeper: {context} ledger flush failed: {err}");
        }
    }

    pub(super) fn handle_control_event(
        &self,
        ev: ControlEvent,
        snap_to_flush: Option<&LedgerSnapshot>,
        strikes: u32,
    ) {
        let (outcome, must_stop) = match ev {
            ControlEvent::None => return,
            ControlEvent::Armed => ("armed", false),
            ControlEvent::Paused(PauseTrigger::WallClock) => ("paused", true),
            ControlEvent::Paused(_) => ("paused", false),
            ControlEvent::AuthFail => ("auth_failed", false),
            ControlEvent::Tripwire => ("tripwire", true),
            ControlEvent::AbortNonStrikeCap => ("abort_non_strike_cap", true),
        };
        if must_stop {
            self.trigger_stop();
        }
        if let Some(snap) = snap_to_flush {
            self.flush_best_effort(snap, outcome);
        }
        self.control.emit_event(ev);
        self.audit.append(&AuditRecord {
            ts_ms: self.now_ms(),
            event: "state",
            outcome,
            strikes,
            ..AuditRecord::default()
        });
    }

    pub(super) fn handle_deadline(&self, now_ms: u64) {
        let (ev, snap) = {
            let mut l = lock_unpoisoned(&self.ledger);
            let ev = l.check_deadline(now_ms.max(self.timeout_ms));
            let snap = l.snapshot();
            (ev, snap)
        };
        self.handle_control_event(ev, Some(&snap), snap.strikes);
        self.trigger_stop();
    }

    pub(super) fn record_non_strike(&self, kind: NonStrikeKind) -> u32 {
        let (ev, snap) = {
            let mut l = lock_unpoisoned(&self.ledger);
            let ev = l.record_non_strike(kind);
            let snap = l.snapshot();
            (ev, snap)
        };
        if ev != ControlEvent::None {
            self.handle_control_event(ev, Some(&snap), snap.strikes);
        }
        snap.strikes
    }

    pub(super) fn record_reject(&self, reason: RejectReason) -> (bool, u32) {
        let (was_strike, ev, snap) = {
            let mut l = lock_unpoisoned(&self.ledger);
            let prev = l.snapshot().strikes;
            let ev = l.record_reject(reason);
            let snap = l.snapshot();
            (snap.strikes > prev, ev, snap)
        };
        if ev != ControlEvent::None {
            self.handle_control_event(ev, Some(&snap), snap.strikes);
        }
        (was_strike, snap.strikes)
    }

    /// Connects to `fwd_uds` and registers the socket for `STOP` shutdown.
    ///
    /// Note: `UnixStream::connect` precedes `ShutdownRegistry::register`, and
    /// `std` offers no connect timeout in safe Rust without external crates.
    /// Because `MAX_IN_FLIGHT` (8) is far below the forwarder's listener
    /// backlog, blocking is unlikely; if a non-accepting forwarder ever stalls
    /// `connect` across `STOP`, `ShutdownRegistry` cannot interrupt it and
    /// shutdown relies on the parent runner's 10-second post-`STOP` `SIGKILL`
    /// fallback, which treats the run as `ledger_incomplete` and recovers from
    /// the pre-connect `open_leases` already flushed to `ledger.json`.
    pub(super) fn connect_fwd_uds(&self) -> io::Result<RegisteredUnixStream> {
        if self.is_stopping() {
            return Err(io::Error::new(ErrorKind::ConnectionAborted, "stopping"));
        }
        let stream = UnixStream::connect(&self.fwd_uds)?;
        stream.set_nonblocking(false)?;
        match self.shutdown.register(stream)? {
            Some(reg) => Ok(reg),
            None => Err(io::Error::new(ErrorKind::ConnectionAborted, "stopping")),
        }
    }
}
