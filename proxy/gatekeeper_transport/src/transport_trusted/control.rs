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

//! Line-oriented `stdin`/`stdout` control protocol for `mantis-gatekeeper`.
//!
//! Emits each latched lifecycle event at most once on `stdout` and reads
//! bounded, newline-terminated commands from `stdin`.

use std::io::{self, ErrorKind, Read, Write};
use std::sync::Mutex;

use gatekeeper_core::ledger::ControlEvent;

use super::runtime::lock_unpoisoned;

const MAX_CONTROL_LINE_BYTES: usize = 256;

struct ControlState<W> {
    writer: Option<W>,
    armed: bool,
    paused: bool,
    auth_fail: bool,
    tripwire: bool,
    abort_non_strike: bool,
    stopped: bool,
}

pub(super) struct ControlEmitter<W> {
    state: Mutex<ControlState<W>>,
}

impl<W: Write> ControlEmitter<W> {
    pub(super) fn new(writer: W) -> Self {
        Self {
            state: Mutex::new(ControlState {
                writer: Some(writer),
                armed: false,
                paused: false,
                auth_fail: false,
                tripwire: false,
                abort_non_strike: false,
                stopped: false,
            }),
        }
    }

    fn write_line(writer: &mut Option<W>, line: &[u8]) -> io::Result<()> {
        let Some(w) = writer.as_mut() else {
            return Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "control output closed",
            ));
        };
        w.write_all(line)?;
        w.flush()
    }

    pub(super) fn emit_ready(&self) -> io::Result<()> {
        let mut st = lock_unpoisoned(&self.state);
        Self::write_line(&mut st.writer, b"READY\n")
    }

    pub(super) fn emit_event(&self, ev: ControlEvent) {
        let mut st = lock_unpoisoned(&self.state);
        if st.stopped {
            return;
        }
        let line: Option<String> = match ev {
            ControlEvent::None => None,
            ControlEvent::Armed if !st.armed => {
                st.armed = true;
                Some("ARMED\n".to_string())
            }
            ControlEvent::Paused(trigger) if !st.paused => {
                st.paused = true;
                Some(format!("PAUSED {}\n", trigger.as_str()))
            }
            ControlEvent::AuthFail if !st.auth_fail => {
                st.auth_fail = true;
                Some("AUTH_FAIL\n".to_string())
            }
            ControlEvent::Tripwire if !st.tripwire => {
                st.tripwire = true;
                Some("TRIPWIRE\n".to_string())
            }
            ControlEvent::AbortNonStrikeCap if !st.abort_non_strike => {
                st.abort_non_strike = true;
                Some("ABORT non_strike_cap\n".to_string())
            }
            _ => None,
        };
        if let Some(text) = line {
            if let Err(err) = Self::write_line(&mut st.writer, text.as_bytes()) {
                eprintln!("mantis-gatekeeper: control write failed: {err}");
            }
        }
    }

    pub(super) fn emit_stopped(&self) -> io::Result<()> {
        let mut st = lock_unpoisoned(&self.state);
        if st.stopped {
            return Ok(());
        }
        st.stopped = true;
        let res = Self::write_line(&mut st.writer, b"STOPPED\n");
        let _ = st.writer.take();
        res
    }

    pub(super) fn close(&self) {
        let mut st = lock_unpoisoned(&self.state);
        st.stopped = true;
        let _ = st.writer.take();
    }
}

pub(super) enum ControlRead {
    Line(Vec<u8>),
    Eof,
    Invalid(&'static str),
}

pub(super) fn read_control_line<R: Read>(reader: &mut R) -> ControlRead {
    let mut line = Vec::with_capacity(16);
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => {
                return if line.is_empty() {
                    ControlRead::Eof
                } else {
                    ControlRead::Invalid("unterminated control line before EOF")
                };
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    return ControlRead::Line(line);
                }
                if line.len() >= MAX_CONTROL_LINE_BYTES {
                    return ControlRead::Invalid("control line exceeds maximum length");
                }
                line.push(byte[0]);
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return ControlRead::Invalid("stdin read error"),
        }
    }
}
