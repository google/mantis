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

//! Trusted OS I/O, worker pool, serialized ledger/audit writers, and control
//! loop for `mantis-gatekeeper`.
//!
//! Lock discipline: no two mutexes are ever held simultaneously. `fwd_uds` is
//! always closed outside `ledger`, settlement happens synchronously under
//! `ledger`, and `ledger.json` flushes and control-line emissions happen
//! outside `ledger`.

mod connection;
mod control;
mod dispatch;
mod http;
mod persistence;
mod runtime;
mod state;

use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use gatekeeper_core::ledger::NonStrikeKind;
use gatekeeper_core::response_sanitizer::format_busy_429;
use gatekeeper_core::specs::MAX_STREAMS;

use crate::config::TransportConfig;
use crate::{EXIT_OK, EXIT_RUNTIME_ERROR, EXIT_STARTUP_ERROR};

pub use self::connection::handle_connection;
pub use self::persistence::{
    cleanup_stale_ledger_tmps, serialize_ledger_json, AuditRecord, AuditWriter, LedgerWriter,
};
pub use self::runtime::{RegisteredUnixStream, ShutdownRegistry};
pub use self::state::GatekeeperShared;

use self::control::{read_control_line, ControlRead};
use self::persistence::require_private_dir;
use self::runtime::{lock_unpoisoned, BusyGuard, EnqueueResult, UdsUnlinkGuard};
use self::state::write_guest_best_effort;

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const OVERFLOW_WRITE_TIMEOUT: Duration = Duration::from_millis(50);

/// Triggers immediate shutdown if a worker thread unwinds on panic, so the
/// accept loop never continues with a degraded or empty worker pool.
struct WorkerPanicGuard<'a, W: Write> {
    shared: &'a GatekeeperShared<W>,
    armed: bool,
}

impl<W: Write> WorkerPanicGuard<'_, W> {
    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<W: Write> Drop for WorkerPanicGuard<'_, W> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.trigger_stop();
        }
    }
}

fn spawn_stdin_reader<R, W>(
    shared: Arc<GatekeeperShared<W>>,
    mut stdin: R,
) -> io::Result<JoinHandle<()>>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    thread::Builder::new()
        .name("gk-stdin".to_string())
        .spawn(move || loop {
            if shared.is_stopping() {
                break;
            }
            match read_control_line(&mut stdin) {
                ControlRead::Line(line) if line == b"ARM" => {
                    if !shared.is_stopping() {
                        shared.arm_requested.store(true, Ordering::Release);
                        shared.accept_wake.notify();
                    }
                }
                ControlRead::Line(line) if line == b"STOP" => {
                    shared.trigger_stop();
                    break;
                }
                ControlRead::Eof => {
                    shared.trigger_stop();
                    break;
                }
                ControlRead::Line(_) => {
                    eprintln!("mantis-gatekeeper: unrecognized control line; stopping");
                    shared.trigger_stop();
                    break;
                }
                ControlRead::Invalid(reason) => {
                    eprintln!("mantis-gatekeeper: {reason}; stopping");
                    shared.trigger_stop();
                    break;
                }
            }
        })
}

fn reject_pool_overflow<W: Write>(shared: &GatekeeperShared<W>, mut stream: RegisteredUnixStream) {
    let dl = Instant::now()
        .checked_add(OVERFLOW_WRITE_TIMEOUT)
        .unwrap_or(shared.run_deadline)
        .min(shared.run_deadline);
    let _ = write_guest_best_effort(&mut stream, shared, format_busy_429(), dl);
    drop(stream);
    let strikes = shared.record_non_strike(NonStrikeKind::Busy);
    shared.audit.append(&AuditRecord {
        ts_ms: shared.now_ms(),
        event: "non_strike",
        http_status: Some(429),
        outcome: "busy",
        strikes,
        ..AuditRecord::default()
    });
}

fn join_workers(workers: Vec<JoinHandle<()>>) -> bool {
    let mut panicked = false;
    for handle in workers {
        if handle.join().is_err() {
            panicked = true;
        }
    }
    panicked
}

fn validate_guest_uds(guest_uds: &Path) -> Result<(), String> {
    let Some(guest_dir) = guest_uds.parent() else {
        return Err("guest_uds has no parent directory".to_string());
    };
    require_private_dir(guest_dir, "guest_uds")?;
    match fs::symlink_metadata(guest_uds) {
        Ok(_) => Err("guest_uds already exists".to_string()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("cannot stat guest_uds: {e}")),
    }
}

fn bind_guest_listener(guest_uds: &Path) -> Result<(UnixListener, UdsUnlinkGuard), String> {
    let listener =
        UnixListener::bind(guest_uds).map_err(|err| format!("cannot bind guest_uds: {err}"))?;
    let unlink_guard = UdsUnlinkGuard {
        path: guest_uds.to_path_buf(),
    };
    match fs::symlink_metadata(guest_uds) {
        Ok(meta) if meta.file_type().is_socket() => {}
        _ => return Err("bound guest_uds is not a socket".to_string()),
    }
    fs::set_permissions(guest_uds, fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("cannot chmod guest_uds 0600: {err}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("cannot set guest_uds nonblocking: {err}"))?;
    Ok((listener, unlink_guard))
}

fn spawn_workers<W>(shared: &Arc<GatekeeperShared<W>>) -> Result<Vec<JoinHandle<()>>, ()>
where
    W: Write + Send + 'static,
{
    let mut workers = Vec::with_capacity(MAX_STREAMS);
    for idx in 0..MAX_STREAMS {
        let worker_shared = Arc::clone(shared);
        match thread::Builder::new()
            .name(format!("gk-worker-{idx}"))
            .spawn(move || {
                let mut panic_guard = WorkerPanicGuard {
                    shared: &worker_shared,
                    armed: true,
                };
                while let Some(guest) = worker_shared.queue.pop() {
                    let _busy = BusyGuard {
                        queue: &worker_shared.queue,
                    };
                    handle_connection(&worker_shared, guest, || worker_shared.connect_fwd_uds());
                }
                panic_guard.disarm();
            }) {
            Ok(handle) => workers.push(handle),
            Err(err) => {
                eprintln!("mantis-gatekeeper: failed to spawn worker {idx}: {err}");
                shared.trigger_stop();
                let _ = join_workers(workers);
                return Err(());
            }
        }
    }
    Ok(workers)
}

fn wait_accept_poll<W: Write>(shared: &GatekeeperShared<W>) {
    let rem = shared
        .run_deadline
        .saturating_duration_since(Instant::now());
    shared.accept_wake.wait_for(rem.min(ACCEPT_POLL_INTERVAL));
}

fn run_accept_loop<W: Write>(shared: &GatekeeperShared<W>, listener: &UnixListener) {
    // Non-blocking accept loop with bounded poll and immediate wakeup on ARM/STOP.
    'accept: loop {
        if shared.is_stopping() {
            break;
        }
        let now = Instant::now();
        if now >= shared.run_deadline {
            shared.handle_deadline(shared.now_ms());
            break;
        }
        if shared.arm_requested.swap(false, Ordering::AcqRel) {
            shared.arm();
        }

        for _ in 0..MAX_STREAMS {
            if shared.is_stopping() {
                break 'accept;
            }
            match listener.accept() {
                Ok((stream, _addr)) => {
                    if stream.set_nonblocking(false).is_err() {
                        continue;
                    }
                    let reg = match shared.shutdown.register(stream) {
                        Ok(Some(r)) => r,
                        Ok(None) => break 'accept,
                        Err(err) => {
                            eprintln!("mantis-gatekeeper: socket register failed: {err}");
                            continue;
                        }
                    };
                    match shared.queue.try_enqueue(reg) {
                        EnqueueResult::Queued => {}
                        EnqueueResult::Full(overflow) => reject_pool_overflow(shared, overflow),
                        EnqueueResult::Closed => break 'accept,
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    wait_accept_poll(shared);
                    break;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    eprintln!("mantis-gatekeeper: accept error: {err}");
                    wait_accept_poll(shared);
                    break;
                }
            }
        }
    }
}

fn finalize_and_stop<W: Write>(shared: &GatekeeperShared<W>, worker_panicked: bool) -> u8 {
    let (finalized, snap) = {
        let mut l = lock_unpoisoned(&shared.ledger);
        let ok = l.finalize();
        let snap = l.snapshot();
        (ok, snap)
    };
    if !finalized || !snap.is_final || snap.in_flight != 0 || !snap.open_leases.is_empty() {
        eprintln!("mantis-gatekeeper: ledger failed to finalize cleanly");
        shared.flush_best_effort(&snap, "incomplete-final");
        shared.control.close();
        return EXIT_RUNTIME_ERROR;
    }

    // Record the stopped audit event before the final ledger flush so
    // `dropped_audit_records` in the final ledger.json includes it.
    if !worker_panicked {
        shared.audit.append(&AuditRecord {
            ts_ms: shared.now_ms(),
            event: "state",
            outcome: "stopped",
            strikes: snap.strikes,
            ..AuditRecord::default()
        });
    }

    if let Err(err) = shared.ledger_writer.flush(&snap) {
        eprintln!("mantis-gatekeeper: final ledger flush failed: {err}");
        shared.control.close();
        return EXIT_RUNTIME_ERROR;
    }
    if worker_panicked {
        eprintln!("mantis-gatekeeper: worker thread panicked");
        shared.control.close();
        return EXIT_RUNTIME_ERROR;
    }
    if let Err(err) = shared.control.emit_stopped() {
        eprintln!("mantis-gatekeeper: failed to write STOPPED: {err}");
        return EXIT_RUNTIME_ERROR;
    }
    EXIT_OK
}

/// Runs the `mantis-gatekeeper` server loop and returns its exit code (`0`, `1`, or `2`).
pub fn run_gatekeeper<R, W>(cfg: TransportConfig, start: Instant, stdin: R, stdout: W) -> u8
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    if let Err(msg) = validate_guest_uds(&cfg.guest_uds) {
        eprintln!("mantis-gatekeeper: {msg}");
        return EXIT_STARTUP_ERROR;
    }

    let shared = match GatekeeperShared::new(&cfg, start, stdout) {
        Ok(s) => Arc::new(s),
        Err(msg) => {
            eprintln!("mantis-gatekeeper: {msg}");
            return EXIT_STARTUP_ERROR;
        }
    };

    let (listener, _unlink_guard) = match bind_guest_listener(&cfg.guest_uds) {
        Ok(pair) => pair,
        Err(msg) => {
            eprintln!("mantis-gatekeeper: {msg}");
            return EXIT_STARTUP_ERROR;
        }
    };

    let Ok(workers) = spawn_workers(&shared) else {
        return EXIT_STARTUP_ERROR;
    };

    // Detached stdin reader: intentionally never joined on shutdown so a
    // blocked stdin read cannot stall STOP/deadline/TRIPWIRE exit.
    if let Err(err) = spawn_stdin_reader(Arc::clone(&shared), stdin) {
        eprintln!("mantis-gatekeeper: failed to spawn stdin reader: {err}");
        shared.trigger_stop();
        let _ = join_workers(workers);
        return EXIT_STARTUP_ERROR;
    }

    if let Err(err) = shared.control.emit_ready() {
        eprintln!("mantis-gatekeeper: failed to write READY: {err}");
        shared.trigger_stop();
        let _ = join_workers(workers);
        shared.control.close();
        return EXIT_STARTUP_ERROR;
    }

    run_accept_loop(&shared, &listener);

    shared.trigger_stop();
    drop(listener);
    // If a worker is stuck in an unregistered `UnixStream::connect` (see
    // `GatekeeperShared::connect_fwd_uds`), `STOPPED` is never emitted and the
    // parent runner's 10-second `SIGKILL` timeout triggers `ledger_incomplete`
    // recovery.
    let worker_panicked = join_workers(workers);

    finalize_and_stop(&shared, worker_panicked)
}

#[cfg(test)]
mod tests {
    use super::connection::handle_connection_with_hook;
    use super::http::{respond_admit_deny, ReqMeta};
    use super::*;
    use std::fs::DirBuilder;
    use std::io::Cursor;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::sync::atomic::AtomicU64;
    use std::sync::Mutex;

    use gatekeeper_core::ledger::{
        AdmitDeny, ControlEvent, LedgerConfig, PauseTrigger, SettleOutcome,
    };
    use gatekeeper_core::specs::{GateConfig, Protocol, RouteOp, RouteSpec};

    use crate::fwd_proto::NoTimeoutStream;

    static UNIT_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct UnitTempDir(PathBuf);

    impl UnitTempDir {
        fn new() -> Self {
            let id = UNIT_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("gkt-unit-{}-{id}", std::process::id()));
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            builder.create(&path).expect("create unit temp dir");
            Self(path)
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct MemBuf {
        input: Cursor<Vec<u8>>,
        output: Arc<Mutex<Vec<u8>>>,
    }

    impl Read for MemBuf {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.input.read(buf)
        }
    }

    impl Write for MemBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.output.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn unit_cfg(
        dir: &Path,
        call_limit: u64,
        attempt_limit: u64,
        non_strike_cap: u64,
    ) -> TransportConfig {
        let gate_config = GateConfig::new(
            vec![RouteSpec {
                route_id: 0,
                protocol: Protocol::Gemini,
                model: b"gemini-4-hydrogen".to_vec(),
                op: RouteOp::GenerateContent,
                retryable_401: true,
                supports_xhigh: true,
                service_tier: None,
                safety_settings: Vec::new(),
            }],
            None,
        )
        .ok()
        .expect("valid gate config");
        let ledger_config = LedgerConfig {
            guest_token_limit: 100_000,
            guest_call_limit: call_limit,
            guest_attempt_limit: attempt_limit,
            cache_discount_ppm: 100_000,
            deadline_ms: 60_000,
            tripwire_max_rejects: 5,
            non_strike_cap,
        };
        TransportConfig {
            run_id: "run-unit-1".to_string(),
            attempt_id: "0123456789abcdef".to_string(),
            guest_uds: dir.join("g.sock"),
            fwd_uds: dir.join("f.sock"),
            ledger_path: dir.join("ledger.json"),
            audit_path: dir.join("proxy_audit.jsonl"),
            timeout_ms: 60_000,
            gate_config,
            ledger_config,
        }
    }

    fn minimal_post() -> Vec<u8> {
        let body = br#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":256}}"#;
        let mut req = format!(
            "POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(body);
        req
    }

    #[test]
    fn begin_attempt_zero_denial_rolls_back_without_dispatch() {
        // 1. Attempt limit exhausted between reserve_call/flush and begin_attempt.
        let tmp1 = UnitTempDir::new();
        let cfg1 = unit_cfg(&tmp1.0, 2, 2, 100);
        let ctrl1 = Arc::new(Mutex::new(Vec::new()));
        let shared1 = GatekeeperShared::new(
            &cfg1,
            Instant::now(),
            MemBuf {
                input: Cursor::new(Vec::new()),
                output: Arc::clone(&ctrl1),
            },
        )
        .unwrap();
        shared1.arm();

        let out1 = Arc::new(Mutex::new(Vec::new()));
        let guest1 = NoTimeoutStream(MemBuf {
            input: Cursor::new(minimal_post()),
            output: Arc::clone(&out1),
        });
        handle_connection_with_hook(
            &shared1,
            guest1,
            || -> io::Result<NoTimeoutStream<Cursor<Vec<u8>>>> {
                panic!("denied attempt 0 must never connect upstream");
            },
            || {
                let mut l = lock_unpoisoned(&shared1.ledger);
                let s2 = l.acquire_slot(1, 0).ok().unwrap();
                assert!(l.reserve_call(s2, 10, 10, 0).is_ok());
                assert!(l.begin_attempt(s2, false, true, 0) == Ok(1));
                assert!(l.begin_attempt(s2, true, true, 0) == Ok(2));
                assert!(l.settle(s2, SettleOutcome::PreStreamZero).settled);
            },
        );
        let resp1 = String::from_utf8(out1.lock().unwrap().clone()).unwrap();
        assert!(resp1.starts_with("HTTP/1.1 403 "));
        assert_eq!(
            String::from_utf8(ctrl1.lock().unwrap().clone()).unwrap(),
            "ARMED\nPAUSED attempt_limit\n"
        );
        let snap1 = shared1.snapshot();
        assert!(snap1.pause_trigger == Some(PauseTrigger::AttemptLimit));
        assert_eq!(snap1.attempts, 2);
        assert_eq!(snap1.llm_calls, 0);
        assert_eq!(snap1.settled_charged, 0);
        assert!(snap1.open_leases.is_empty());
        assert_eq!(shared1.in_flight(), 0);
        assert_eq!(shared1.active_body_bytes(), 0);

        // 2. auth_failed latched between reserve_call/flush and begin_attempt.
        let tmp2 = UnitTempDir::new();
        let cfg2 = unit_cfg(&tmp2.0, 2, 2, 100);
        let shared2 = GatekeeperShared::new(&cfg2, Instant::now(), Vec::<u8>::new()).unwrap();
        shared2.arm();

        let out2 = Arc::new(Mutex::new(Vec::new()));
        let guest2 = NoTimeoutStream(MemBuf {
            input: Cursor::new(minimal_post()),
            output: Arc::clone(&out2),
        });
        handle_connection_with_hook(
            &shared2,
            guest2,
            || -> io::Result<NoTimeoutStream<Cursor<Vec<u8>>>> {
                panic!("auth-failed attempt 0 must never connect upstream");
            },
            || {
                let mut l = lock_unpoisoned(&shared2.ledger);
                assert!(l.latch_auth_failed() == ControlEvent::AuthFail);
            },
        );
        let resp2 = String::from_utf8(out2.lock().unwrap().clone()).unwrap();
        assert!(resp2.starts_with("HTTP/1.1 502 "));
        let snap2 = shared2.snapshot();
        assert!(snap2.auth_failed);
        assert_eq!(snap2.attempts, 0);
        assert_eq!(snap2.llm_calls, 0);
        assert_eq!(snap2.settled_charged, 0);
        assert!(snap2.open_leases.is_empty());
        assert_eq!(shared2.in_flight(), 0);
        assert_eq!(shared2.active_body_bytes(), 0);
    }

    #[test]
    fn wall_clock_deny_skips_non_strike_and_worker_panic_guard_stops() {
        let tmp1 = UnitTempDir::new();
        let cfg1 = unit_cfg(&tmp1.0, 2, 2, 1);
        let ctrl1 = Arc::new(Mutex::new(Vec::new()));
        let shared1 = GatekeeperShared::new(
            &cfg1,
            Instant::now(),
            MemBuf {
                input: Cursor::new(Vec::new()),
                output: Arc::clone(&ctrl1),
            },
        )
        .unwrap();
        let snap = shared1.snapshot();
        let mut guest = NoTimeoutStream(MemBuf {
            input: Cursor::new(Vec::new()),
            output: Arc::new(Mutex::new(Vec::new())),
        });
        respond_admit_deny(
            &mut guest,
            &shared1,
            AdmitDeny::Paused {
                trigger: PauseTrigger::WallClock,
                newly_latched: true,
            },
            &snap,
            ReqMeta::default(),
            Instant::now(),
        );
        assert!(shared1.is_stopping());
        assert_eq!(shared1.snapshot().non_strike_count, 0);
        assert_eq!(
            String::from_utf8(ctrl1.lock().unwrap().clone()).unwrap(),
            "PAUSED wall_clock\n"
        );

        let tmp2 = UnitTempDir::new();
        let cfg2 = unit_cfg(&tmp2.0, 2, 2, 10);
        let shared2 = GatekeeperShared::new(&cfg2, Instant::now(), Vec::<u8>::new()).unwrap();
        {
            let mut guard = WorkerPanicGuard {
                shared: &shared2,
                armed: true,
            };
            guard.disarm();
        }
        assert!(!shared2.is_stopping());

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = WorkerPanicGuard {
                shared: &shared2,
                armed: true,
            };
            panic!("simulated worker panic");
        }));
        assert!(unwound.is_err());
        assert!(shared2.is_stopping());
    }
}
