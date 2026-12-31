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

//! Wire constants, configuration, error types, and 9-byte big-endian (`!IBI`)
//! frame encoding/decoding for the `mantis-bridge` 4-frame stdio multiplexer.

use std::fmt;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

pub const HEADER_LEN: usize = 9;
pub const FRAME_OPEN: u8 = 1;
pub const FRAME_DATA: u8 = 2;
pub const FRAME_FIN: u8 = 3;
pub const FRAME_RST: u8 = 4;

pub const DEFAULT_GUEST_PORT: u16 = 18080;
pub const MAX_FRAME_BYTES: usize = 65_536;
pub const MAX_STREAMS: usize = 16;
pub const MAX_STREAM_QUEUE_BYTES: usize = 1_048_576;
pub const MAX_STREAM_QUEUE_FRAMES: usize = 256;
pub const MAX_WRITER_QUEUE_FRAMES: usize = 512;
pub const MAX_CONTROL_FRAMES: u64 = 65_536;
pub const DISCARD_MAX_BYTES: usize = 16_777_216;
pub const DISCARD_TIMEOUT_MS: u64 = 5_000;
pub const ENQUEUE_TIMEOUT_MS: u64 = 1_000;
pub const PIPE_WRITE_TIMEOUT_MS: u64 = 30_000;
pub const WATCHDOG_POLL_MS: u64 = 250;
pub const STDERR_CAP_BYTES: usize = 65_536;

/// Frame type tag for the 4-frame mux protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    Open,
    Data,
    Fin,
    Rst,
}

impl FrameKind {
    pub fn as_u8(self) -> u8 {
        match self {
            Self::Open => FRAME_OPEN,
            Self::Data => FRAME_DATA,
            Self::Fin => FRAME_FIN,
            Self::Rst => FRAME_RST,
        }
    }

    pub fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            FRAME_OPEN => Some(Self::Open),
            FRAME_DATA => Some(Self::Data),
            FRAME_FIN => Some(Self::Fin),
            FRAME_RST => Some(Self::Rst),
            _ => None,
        }
    }

    pub fn is_control(self) -> bool {
        !matches!(self, Self::Data)
    }
}

/// A single validated mux frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub stream_id: u32,
    pub kind: FrameKind,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn open(stream_id: u32) -> Self {
        Self {
            stream_id,
            kind: FrameKind::Open,
            payload: Vec::new(),
        }
    }

    pub fn data(stream_id: u32, payload: Vec<u8>) -> Self {
        Self {
            stream_id,
            kind: FrameKind::Data,
            payload,
        }
    }

    pub fn fin(stream_id: u32) -> Self {
        Self {
            stream_id,
            kind: FrameKind::Fin,
            payload: Vec::new(),
        }
    }

    pub fn rst(stream_id: u32) -> Self {
        Self {
            stream_id,
            kind: FrameKind::Rst,
            payload: Vec::new(),
        }
    }
}

/// Fatal mux error (maps to exit code `2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MuxError {
    Protocol(&'static str),
    WriterFull,
    ControlLimit,
    Aborted(&'static str),
    Io(String),
}

impl fmt::Display for MuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Self::WriterFull => write!(f, "pipe writer queue full while sending RST"),
            Self::ControlLimit => write!(f, "control frame limit exceeded"),
            Self::Aborted(msg) => write!(f, "aborted: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for MuxError {}

/// Action executed when the watchdog observes a fatal stall or background abort.
#[derive(Clone, Debug)]
pub enum WatchdogAction {
    /// Terminate the process immediately with exit code `2`.
    ExitProcess,
    /// Latch a flag instead of exiting (for in-process tests).
    Notify(Arc<AtomicBool>),
}

/// Tunable mux limits; defaults match the pinned protocol constants.
#[derive(Clone, Debug)]
pub struct MuxConfig {
    pub max_streams: usize,
    pub max_stream_queue_bytes: usize,
    pub max_stream_queue_frames: usize,
    pub max_writer_queue_frames: usize,
    pub max_control_frames: u64,
    pub discard_max_bytes: usize,
    pub discard_timeout: Duration,
    pub enqueue_timeout: Duration,
    pub write_timeout: Duration,
    pub watchdog_poll: Duration,
    pub watchdog_action: WatchdogAction,
}

impl Default for MuxConfig {
    fn default() -> Self {
        Self {
            max_streams: MAX_STREAMS,
            max_stream_queue_bytes: MAX_STREAM_QUEUE_BYTES,
            max_stream_queue_frames: MAX_STREAM_QUEUE_FRAMES,
            max_writer_queue_frames: MAX_WRITER_QUEUE_FRAMES,
            max_control_frames: MAX_CONTROL_FRAMES,
            discard_max_bytes: DISCARD_MAX_BYTES,
            discard_timeout: Duration::from_millis(DISCARD_TIMEOUT_MS),
            enqueue_timeout: Duration::from_millis(ENQUEUE_TIMEOUT_MS),
            write_timeout: Duration::from_millis(PIPE_WRITE_TIMEOUT_MS),
            watchdog_poll: Duration::from_millis(WATCHDOG_POLL_MS),
            watchdog_action: WatchdogAction::ExitProcess,
        }
    }
}

/// Encodes the 9-byte big-endian frame header.
pub fn encode_header(stream_id: u32, frame_type: u8, len: u32) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..4].copy_from_slice(&stream_id.to_be_bytes());
    hdr[4] = frame_type;
    hdr[5..9].copy_from_slice(&len.to_be_bytes());
    hdr
}

/// Writes and flushes a single validated frame.
pub fn write_frame<W: Write>(writer: &mut W, frame: &Frame) -> io::Result<()> {
    let len = u32::try_from(frame.payload.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "frame payload overflows u32"))?;
    let hdr = encode_header(frame.stream_id, frame.kind.as_u8(), len);
    writer.write_all(&hdr)?;
    if !frame.payload.is_empty() {
        writer.write_all(&frame.payload)?;
    }
    writer.flush()
}

/// Reads and validates one frame from `reader`, returning `Ok(None)` only on a
/// clean EOF at a frame boundary.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Option<Frame>, MuxError> {
    let mut hdr = [0u8; HEADER_LEN];
    let mut filled = 0usize;
    while filled < HEADER_LEN {
        match reader.read(&mut hdr[filled..]) {
            Ok(0) => {
                if filled == 0 {
                    return Ok(None);
                }
                return Err(MuxError::Protocol("truncated frame header"));
            }
            Ok(n) => filled += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(MuxError::Io(err.to_string())),
        }
    }

    let stream_id = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let raw_type = hdr[4];
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]);

    if stream_id == 0 {
        return Err(MuxError::Protocol("stream_id must be non-zero"));
    }
    let kind = FrameKind::from_u8(raw_type).ok_or(MuxError::Protocol("unknown frame type"))?;
    let len_usize =
        usize::try_from(len).map_err(|_| MuxError::Protocol("frame length overflow"))?;
    match kind {
        FrameKind::Open | FrameKind::Fin | FrameKind::Rst => {
            if len != 0 {
                return Err(MuxError::Protocol("control frame must have zero length"));
            }
        }
        FrameKind::Data => {
            if len_usize == 0 || len_usize > MAX_FRAME_BYTES {
                return Err(MuxError::Protocol("invalid DATA frame length"));
            }
        }
    }

    let mut payload = vec![0u8; len_usize];
    let mut read_bytes = 0usize;
    while read_bytes < len_usize {
        match reader.read(&mut payload[read_bytes..]) {
            Ok(0) => return Err(MuxError::Protocol("truncated frame payload")),
            Ok(n) => read_bytes += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(MuxError::Io(err.to_string())),
        }
    }

    Ok(Some(Frame {
        stream_id,
        kind,
        payload,
    }))
}

/// Validates that `uds_path` exists, is not a symlink, and is a Unix socket.
pub fn validate_uds_path(uds_path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(uds_path)
        .map_err(|err| format!("UDS unavailable at {}: {err}", uds_path.display()))?;
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(format!(
            "UDS path must not be a symlink: {}",
            uds_path.display()
        ));
    }
    if !ft.is_socket() {
        return Err(format!("UDS path is not a socket: {}", uds_path.display()));
    }
    Ok(())
}
