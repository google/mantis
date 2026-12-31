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

//! Strictly half-duplex big-endian `fwd_uds` framing and deadline-bounded I/O.
//!
//! Request: 16-byte `!BHBQI` header + `body_len` bytes (write half stays open
//! until `END`, `ERR`, cancel, or `STOP`).
//! Response grammar: `(HEAD CHUNK* (END | ERR)) | ERR`, with `tag` and `len`
//! validated before any heap allocation.

use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use gatekeeper_core::response_sanitizer::{FwdErrCode, RETRY_AFTER_ABSENT};
use gatekeeper_core::specs::{
    MAX_APPROVED_BODY_BYTES, MAX_FWD_CHUNK_BYTES, MAX_RETRY_AFTER_SECS, MAX_USAGE_FIELD_TOKENS,
};

pub const FWD_VERSION: u8 = 1;
pub const FLAG_IS_RETRY: u8 = 0x01;
pub const TAG_HEAD: u8 = 1;
pub const TAG_CHUNK: u8 = 2;
pub const TAG_END: u8 = 3;
pub const TAG_ERR: u8 = 4;
pub const CT_OTHER: u8 = 0;
pub const CT_SSE: u8 = 1;
pub const CT_JSON: u8 = 2;
pub const REQ_HEADER_LEN: usize = 16;
pub const FRAME_HEADER_LEN: usize = 5;
pub const HEAD_PAYLOAD_LEN: u32 = 7;
pub const ERR_PAYLOAD_LEN: u32 = 1;
pub const MAX_EST_TOKENS: u64 = MAX_USAGE_FIELD_TOKENS;

/// Upper bound on a single blocking socket wait so `is_stopping()` is polled
/// promptly even if a platform does not immediately wake on `shutdown(Both)`.
pub const MAX_IO_POLL_SLICE: Duration = Duration::from_millis(250);

/// Stream abstraction (`Read + Write` plus socket timeout setters) used by
/// `gatekeeper_transport` so UDS (v1) and future TCP+token listeners share the
/// same connection handler.
pub trait DeadlineIo: Read + Write {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&mut self, dur: Option<Duration>) -> io::Result<()>;
}

impl DeadlineIo for UnixStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_read_timeout(self, dur)
    }

    fn set_write_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        UnixStream::set_write_timeout(self, dur)
    }
}

impl DeadlineIo for TcpStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }

    fn set_write_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, dur)
    }
}

/// Adapter wrapping any non-blocking/in-memory `Read + Write` stream with
/// no-op timeout setters.
pub struct NoTimeoutStream<S>(pub S);

impl<S: Read> Read for NoTimeoutStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl<S: Write> Write for NoTimeoutStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl<S: Read + Write> DeadlineIo for NoTimeoutStream<S> {
    fn set_read_timeout(&mut self, _dur: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn set_write_timeout(&mut self, _dur: Option<Duration>) -> io::Result<()> {
        Ok(())
    }
}

/// Computes the next non-zero socket timeout slice up to `deadline`, or `None`
/// if `deadline` has already expired.
pub fn next_io_slice(deadline: Instant) -> Option<Duration> {
    let rem = deadline.checked_duration_since(Instant::now())?;
    if rem.is_zero() {
        return None;
    }
    Some(rem.min(MAX_IO_POLL_SLICE).max(Duration::from_micros(1)))
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum IoOutcome {
    Ok,
    TimedOut,
    Stopped,
    Err(ErrorKind),
}

/// Reads exactly `buf.len()` bytes before `deadline`, recomputing the socket
/// read timeout from the absolute remaining time on every call.
pub fn read_exact_deadline<S, F>(
    stream: &mut S,
    mut buf: &mut [u8],
    deadline: Instant,
    is_stopping: F,
) -> IoOutcome
where
    S: DeadlineIo,
    F: Fn() -> bool,
{
    while !buf.is_empty() {
        if is_stopping() {
            return IoOutcome::Stopped;
        }
        let Some(slice) = next_io_slice(deadline) else {
            return IoOutcome::TimedOut;
        };
        if let Err(err) = stream.set_read_timeout(Some(slice)) {
            return IoOutcome::Err(err.kind());
        }
        match stream.read(buf) {
            Ok(0) => {
                if is_stopping() {
                    return IoOutcome::Stopped;
                }
                return IoOutcome::Err(ErrorKind::UnexpectedEof);
            }
            Ok(n) => {
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if is_stopping() {
                    return IoOutcome::Stopped;
                }
                if Instant::now() >= deadline {
                    return IoOutcome::TimedOut;
                }
            }
            Err(err) => {
                if is_stopping() {
                    return IoOutcome::Stopped;
                }
                return IoOutcome::Err(err.kind());
            }
        }
    }
    IoOutcome::Ok
}

/// Writes all of `buf` and flushes before `deadline`, recomputing the socket
/// write timeout from the absolute remaining time on every call.
pub fn write_all_deadline<S, F>(
    stream: &mut S,
    mut buf: &[u8],
    deadline: Instant,
    is_stopping: F,
) -> IoOutcome
where
    S: DeadlineIo,
    F: Fn() -> bool,
{
    while !buf.is_empty() {
        if is_stopping() {
            return IoOutcome::Stopped;
        }
        let Some(slice) = next_io_slice(deadline) else {
            return IoOutcome::TimedOut;
        };
        if let Err(err) = stream.set_write_timeout(Some(slice)) {
            return IoOutcome::Err(err.kind());
        }
        match stream.write(buf) {
            Ok(0) => {
                if is_stopping() {
                    return IoOutcome::Stopped;
                }
                return IoOutcome::Err(ErrorKind::WriteZero);
            }
            Ok(n) => {
                buf = &buf[n..];
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if is_stopping() {
                    return IoOutcome::Stopped;
                }
                if Instant::now() >= deadline {
                    return IoOutcome::TimedOut;
                }
            }
            Err(err) => {
                if is_stopping() {
                    return IoOutcome::Stopped;
                }
                return IoOutcome::Err(err.kind());
            }
        }
    }
    loop {
        if is_stopping() {
            return IoOutcome::Stopped;
        }
        let Some(slice) = next_io_slice(deadline) else {
            return IoOutcome::TimedOut;
        };
        if let Err(err) = stream.set_write_timeout(Some(slice)) {
            return IoOutcome::Err(err.kind());
        }
        match stream.flush() {
            Ok(()) => return IoOutcome::Ok,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                if Instant::now() >= deadline {
                    return IoOutcome::TimedOut;
                }
            }
            Err(err) => {
                if is_stopping() {
                    return IoOutcome::Stopped;
                }
                return IoOutcome::Err(err.kind());
            }
        }
    }
}

/// Decoded `fwd_uds` response frame.
#[derive(Clone, PartialEq, Eq)]
pub enum FwdFrame {
    Head {
        status: u16,
        ct_kind: u8,
        retry_after: u32,
    },
    Chunk(Vec<u8>),
    End,
    Err(FwdErrCode),
}

/// Error while encoding, sending, or decoding a `fwd_uds` frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FwdProtoError {
    Timeout,
    Stopped,
    Transport(ErrorKind),
    Protocol(&'static str),
}

impl FwdProtoError {
    pub fn to_fwd_err_code(&self, deadline_expired: bool) -> FwdErrCode {
        match self {
            FwdProtoError::Timeout => {
                if deadline_expired {
                    FwdErrCode::Deadline
                } else {
                    FwdErrCode::Timeout
                }
            }
            FwdProtoError::Stopped => {
                if deadline_expired {
                    FwdErrCode::Deadline
                } else {
                    FwdErrCode::Transport
                }
            }
            FwdProtoError::Transport(_) => {
                if deadline_expired {
                    FwdErrCode::Deadline
                } else {
                    FwdErrCode::Transport
                }
            }
            FwdProtoError::Protocol(_) => FwdErrCode::Internal,
        }
    }
}

fn map_io(outcome: IoOutcome) -> Result<(), FwdProtoError> {
    match outcome {
        IoOutcome::Ok => Ok(()),
        IoOutcome::TimedOut => Err(FwdProtoError::Timeout),
        IoOutcome::Stopped => Err(FwdProtoError::Stopped),
        IoOutcome::Err(kind) => Err(FwdProtoError::Transport(kind)),
    }
}

/// Validates and encodes the 16-byte big-endian `fwd_uds` request header.
pub fn encode_request_header(
    route_id: u16,
    is_retry: bool,
    retryable_401: bool,
    est_tokens: u64,
    body_len: usize,
) -> Result<[u8; REQ_HEADER_LEN], FwdProtoError> {
    if is_retry && !retryable_401 {
        return Err(FwdProtoError::Protocol("is_retry on non-retryable route"));
    }
    if !(1..=MAX_EST_TOKENS).contains(&est_tokens) {
        return Err(FwdProtoError::Protocol("est_tokens out of range"));
    }
    if !(1..=MAX_APPROVED_BODY_BYTES).contains(&body_len) {
        return Err(FwdProtoError::Protocol("body_len out of range"));
    }
    let mut hdr = [0u8; REQ_HEADER_LEN];
    hdr[0] = FWD_VERSION;
    hdr[1..3].copy_from_slice(&route_id.to_be_bytes());
    hdr[3] = if is_retry { FLAG_IS_RETRY } else { 0 };
    hdr[4..12].copy_from_slice(&est_tokens.to_be_bytes());
    hdr[12..16].copy_from_slice(&(body_len as u32).to_be_bytes());
    Ok(hdr)
}

/// Sends a `fwd_uds` request header and body verbatim. Never calls
/// `shutdown(Write)` so the forwarder can detect cancellation via `read(1)`.
pub fn write_request<S, F>(
    stream: &mut S,
    header: &[u8; REQ_HEADER_LEN],
    body: &[u8],
    deadline: Instant,
    is_stopping: F,
) -> Result<(), FwdProtoError>
where
    S: DeadlineIo,
    F: Fn() -> bool,
{
    let declared = u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if declared != body.len() {
        return Err(FwdProtoError::Protocol("header body_len mismatch"));
    }
    map_io(write_all_deadline(stream, header, deadline, &is_stopping))?;
    map_io(write_all_deadline(stream, body, deadline, &is_stopping))
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum ReaderState {
    Init,
    AfterHead { allow_chunks: bool },
    Done,
}

/// Stateful decoder enforcing `(HEAD CHUNK* (END | ERR)) | ERR` and checking
/// `tag`, grammar, and `len` before allocating any payload buffer.
pub struct FwdResponseReader {
    state: ReaderState,
}

impl Default for FwdResponseReader {
    fn default() -> Self {
        Self::new()
    }
}

impl FwdResponseReader {
    pub fn new() -> Self {
        Self {
            state: ReaderState::Init,
        }
    }

    pub fn read_frame<S, F>(
        &mut self,
        stream: &mut S,
        expected_ct_kind: u8,
        deadline: Instant,
        is_stopping: F,
    ) -> Result<FwdFrame, FwdProtoError>
    where
        S: DeadlineIo,
        F: Fn() -> bool,
    {
        let res = self.read_frame_inner(stream, expected_ct_kind, deadline, is_stopping);
        if res.is_err() {
            self.state = ReaderState::Done;
        }
        res
    }

    fn read_frame_inner<S, F>(
        &mut self,
        stream: &mut S,
        expected_ct_kind: u8,
        deadline: Instant,
        is_stopping: F,
    ) -> Result<FwdFrame, FwdProtoError>
    where
        S: DeadlineIo,
        F: Fn() -> bool,
    {
        if self.state == ReaderState::Done {
            return Err(FwdProtoError::Protocol("read after terminal frame"));
        }
        let mut hdr = [0u8; FRAME_HEADER_LEN];
        map_io(read_exact_deadline(
            stream,
            &mut hdr,
            deadline,
            &is_stopping,
        ))?;
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);

        match tag {
            TAG_HEAD => {
                if self.state != ReaderState::Init {
                    return Err(FwdProtoError::Protocol("duplicate HEAD frame"));
                }
                if len != HEAD_PAYLOAD_LEN {
                    return Err(FwdProtoError::Protocol("invalid HEAD length"));
                }
                let mut payload = [0u8; HEAD_PAYLOAD_LEN as usize];
                map_io(read_exact_deadline(
                    stream,
                    &mut payload,
                    deadline,
                    &is_stopping,
                ))?;
                let status = u16::from_be_bytes([payload[0], payload[1]]);
                let ct_kind = payload[2];
                let retry_after =
                    u32::from_be_bytes([payload[3], payload[4], payload[5], payload[6]]);
                if !(100..=599).contains(&status) {
                    return Err(FwdProtoError::Protocol("invalid HEAD status"));
                }
                if ct_kind > CT_JSON {
                    return Err(FwdProtoError::Protocol("invalid HEAD ct_kind"));
                }
                if retry_after > MAX_RETRY_AFTER_SECS && retry_after != RETRY_AFTER_ABSENT {
                    return Err(FwdProtoError::Protocol("invalid HEAD retry_after"));
                }
                self.state = ReaderState::AfterHead {
                    allow_chunks: status == 200 && ct_kind == expected_ct_kind,
                };
                Ok(FwdFrame::Head {
                    status,
                    ct_kind,
                    retry_after,
                })
            }
            TAG_CHUNK => {
                if self.state != (ReaderState::AfterHead { allow_chunks: true }) {
                    return Err(FwdProtoError::Protocol("unexpected CHUNK frame"));
                }
                let len_usize = len as usize;
                if !(1..=MAX_FWD_CHUNK_BYTES).contains(&len_usize) {
                    return Err(FwdProtoError::Protocol("invalid CHUNK length"));
                }
                let mut payload = vec![0u8; len_usize];
                map_io(read_exact_deadline(
                    stream,
                    &mut payload,
                    deadline,
                    &is_stopping,
                ))?;
                Ok(FwdFrame::Chunk(payload))
            }
            TAG_END => {
                if !matches!(self.state, ReaderState::AfterHead { .. }) {
                    return Err(FwdProtoError::Protocol("END before HEAD"));
                }
                if len != 0 {
                    return Err(FwdProtoError::Protocol("invalid END length"));
                }
                self.state = ReaderState::Done;
                Ok(FwdFrame::End)
            }
            TAG_ERR => {
                if len != ERR_PAYLOAD_LEN {
                    return Err(FwdProtoError::Protocol("invalid ERR length"));
                }
                let mut payload = [0u8; 1];
                map_io(read_exact_deadline(
                    stream,
                    &mut payload,
                    deadline,
                    &is_stopping,
                ))?;
                let code = FwdErrCode::from_u8(payload[0])
                    .ok_or(FwdProtoError::Protocol("unknown ERR code"))?;
                self.state = ReaderState::Done;
                Ok(FwdFrame::Err(code))
            }
            _ => Err(FwdProtoError::Protocol("unknown frame tag")),
        }
    }
}
