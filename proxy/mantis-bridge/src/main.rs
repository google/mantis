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

#![forbid(unsafe_code)]

use std::env;
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::process::ExitCode;
use std::time::Duration;

use mantis_bridge::{
    export_out,
    mux::{self, MuxConfig, WatchdogAction},
    parse_args, probe, scan_uid, write_stderr_capped, write_stderr_line, CliCommand, EXIT_ABORT,
    EXIT_ERROR, EXIT_OK, EXIT_UID_LIVE,
};

fn exit_code(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code).unwrap_or(1))
}

fn run() -> i32 {
    let cmd = match parse_args(env::args_os().skip(1)) {
        Ok(c) => c,
        Err(msg) => {
            write_stderr_line(&format!("mantis-bridge: {msg}"));
            return EXIT_ERROR;
        }
    };

    match cmd {
        CliCommand::Guest {
            port,
            write_timeout_ms,
        } => {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let listener = match TcpListener::bind(addr) {
                Ok(l) => l,
                Err(err) => {
                    write_stderr_line(&format!("mantis-bridge guest: bind {addr} failed: {err}"));
                    return EXIT_ERROR;
                }
            };
            // Signal readiness strictly on stderr; stdout carries binary mux frames only.
            write_stderr_capped(b"BRIDGE_READY\n");
            let config = MuxConfig {
                write_timeout: Duration::from_millis(write_timeout_ms),
                watchdog_action: WatchdogAction::ExitProcess,
                ..MuxConfig::default()
            };
            let stdin = io::stdin().lock();
            let stdout = io::stdout();
            match mux::run_guest_with_io(listener, stdin, stdout, config) {
                Ok(()) => EXIT_OK,
                Err(err) => {
                    write_stderr_line(&format!("mantis-bridge guest: {err}"));
                    EXIT_ABORT
                }
            }
        }
        CliCommand::Host {
            uds,
            write_timeout_ms,
        } => {
            if let Err(msg) = mux::validate_uds_path(&uds) {
                write_stderr_line(&format!("mantis-bridge host: {msg}"));
                return EXIT_ERROR;
            }
            let config = MuxConfig {
                write_timeout: Duration::from_millis(write_timeout_ms),
                watchdog_action: WatchdogAction::ExitProcess,
                ..MuxConfig::default()
            };
            let stdin = io::stdin().lock();
            let stdout = io::stdout();
            match mux::run_host_with_io(uds, stdin, stdout, config) {
                Ok(()) => EXIT_OK,
                Err(err) => {
                    write_stderr_line(&format!("mantis-bridge host: {err}"));
                    EXIT_ABORT
                }
            }
        }
        CliCommand::Probe { port, model } => {
            let mut out = io::stdout().lock();
            match probe::run_probe(port, &model) {
                Ok(()) => {
                    if out.write_all(b"PROBE_OK\n").is_err() || out.flush().is_err() {
                        write_stderr_line("mantis-bridge probe: failed to write stdout");
                        return EXIT_ERROR;
                    }
                    EXIT_OK
                }
                Err(failure) => {
                    let line = format!("PROBE_FAIL {}\n", failure.stage());
                    let _ = out.write_all(line.as_bytes());
                    let _ = out.flush();
                    write_stderr_line(&format!("mantis-bridge probe: {}", failure.detail()));
                    failure.exit_code()
                }
            }
        }
        CliCommand::ScanUid { uid } => match scan_uid::scan_uid(uid) {
            Ok(pids) => {
                if pids.is_empty() {
                    return EXIT_OK;
                }
                let mut out = io::stdout().lock();
                for pid in pids {
                    if writeln!(out, "{pid}").is_err() {
                        write_stderr_line("mantis-bridge scan-uid: failed to write stdout");
                        return EXIT_ERROR;
                    }
                }
                if out.flush().is_err() {
                    write_stderr_line("mantis-bridge scan-uid: failed to flush stdout");
                    return EXIT_ERROR;
                }
                EXIT_UID_LIVE
            }
            Err(msg) => {
                write_stderr_line(&format!("mantis-bridge scan-uid: {msg}"));
                EXIT_ERROR
            }
        },
        CliCommand::ExportOut { dir } => {
            let out = io::BufWriter::with_capacity(65_536, io::stdout().lock());
            match export_out::export_out(&dir, out) {
                Ok(_) => EXIT_OK,
                Err(msg) => {
                    write_stderr_line(&format!("mantis-bridge export-out: {msg}"));
                    EXIT_ERROR
                }
            }
        }
    }
}

fn main() -> ExitCode {
    exit_code(run())
}
