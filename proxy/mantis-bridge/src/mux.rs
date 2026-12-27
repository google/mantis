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

//! 4-frame stdio multiplexer (`OPEN`/`DATA`/`FIN`/`RST`) for `mantis-bridge`.
//!
//! Wire header is fixed 9-byte big-endian (`!IBI`):
//! `stream_id: u32 | frame_type: u8 | len: u32`.
//!
//! Lock hierarchy (strictly acyclic; no lock is ever held across blocking I/O):
//! 1. `HostState` / `GuestState` mutex
//! 2. `StreamQueue` mutex (leaf)
//! 3. `WriterQueue` mutex (leaf)
//! 4. `WatchdogState` mutexes (leaf)

mod early_error;
mod frame;
mod guest;
mod host;
mod runtime;

pub use self::early_error::EarlyErrorResponseTracker;
pub use self::frame::{
    encode_header, read_frame, validate_uds_path, write_frame, Frame, FrameKind, MuxConfig,
    MuxError, WatchdogAction, DEFAULT_GUEST_PORT, DISCARD_MAX_BYTES, DISCARD_TIMEOUT_MS,
    ENQUEUE_TIMEOUT_MS, FRAME_DATA, FRAME_FIN, FRAME_OPEN, FRAME_RST, HEADER_LEN,
    MAX_CONTROL_FRAMES, MAX_FRAME_BYTES, MAX_STREAMS, MAX_STREAM_QUEUE_BYTES,
    MAX_STREAM_QUEUE_FRAMES, MAX_WRITER_QUEUE_FRAMES, PIPE_WRITE_TIMEOUT_MS, STDERR_CAP_BYTES,
    WATCHDOG_POLL_MS,
};
pub use self::guest::run_guest_with_io;
pub use self::host::{run_host_with_connector, run_host_with_io};

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{self, ErrorKind, Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicBool, AtomicU8};
    use std::sync::{Arc, Mutex};

    use super::host::{
        read_host_stream_to_writer, run_host_uds_reader, HostState, HostStream, HostStreamCtx,
    };
    use super::runtime::{
        lock_unpoisoned, StreamQueue, WatchdogState, WorkerPermits, WriterQueue, WIRE_OPEN,
    };
    use super::*;

    struct ResetAfterReader {
        chunks: VecDeque<Vec<u8>>,
    }

    impl Read for ResetAfterReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.chunks.pop_front() {
                Some(chunk) => {
                    let n = chunk.len().min(buf.len());
                    buf[..n].copy_from_slice(&chunk[..n]);
                    if n < chunk.len() {
                        self.chunks.push_front(chunk[n..].to_vec());
                    }
                    Ok(n)
                }
                None => Err(io::Error::from(ErrorKind::ConnectionReset)),
            }
        }
    }

    fn make_host_ctx() -> HostStreamCtx {
        let permits = WorkerPermits::new(2);
        let permit = Arc::new(permits.try_acquire().expect("permit"));
        HostStreamCtx {
            stream_id: 1,
            state: Arc::new(Mutex::new(HostState::new())),
            queue: Arc::new(StreamQueue::new(MAX_STREAM_QUEUE_BYTES, 16)),
            wire_state: Arc::new(AtomicU8::new(WIRE_OPEN)),
            cancelled: Arc::new(AtomicBool::new(false)),
            writer: Arc::new(WriterQueue::new(16, 64)),
            watchdog: Arc::new(WatchdogState::new(WatchdogAction::Notify(Arc::new(
                AtomicBool::new(false),
            )))),
            _permit: permit,
        }
    }

    #[test]
    fn connection_reset_maps_to_fin_only_for_complete_http_error() {
        let ok_429 =
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy";
        let r = ResetAfterReader {
            chunks: VecDeque::from([ok_429[..20].to_vec(), ok_429[20..].to_vec()]),
        };
        assert_eq!(read_host_stream_to_writer(r, &make_host_ctx()), Some(true));

        let partial_sse =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: {\"a\":1}\n\n";
        let r_sse = ResetAfterReader {
            chunks: VecDeque::from([partial_sse.to_vec()]),
        };
        assert_eq!(
            read_host_stream_to_writer(r_sse, &make_host_ctx()),
            Some(false)
        );

        let truncated_429 = b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 10\r\n\r\nbusy";
        let r_trunc = ResetAfterReader {
            chunks: VecDeque::from([truncated_429.to_vec()]),
        };
        assert_eq!(
            read_host_stream_to_writer(r_trunc, &make_host_ctx()),
            Some(false)
        );
    }

    #[test]
    fn uds_reader_keeps_entry_socket_until_stream_removal() {
        let (local, mut peer) = UnixStream::pair().unwrap();
        let ctrl = local.try_clone().unwrap();
        let ctx = make_host_ctx();
        let state = Arc::clone(&ctx.state);
        {
            let mut guard = lock_unpoisoned(&state);
            guard.last_opened_id = 1;
            guard.streams.insert(
                1,
                HostStream {
                    queue: Arc::clone(&ctx.queue),
                    wire_state: Arc::clone(&ctx.wire_state),
                    cancelled: Arc::clone(&ctx.cancelled),
                    socket: Some(ctrl),
                    local_fin: false,
                    remote_fin: false,
                    discarding: false,
                    discard_started_at: None,
                    discarded_bytes: 0,
                },
            );
        }
        peer.write_all(b"HTTP/1.1 429 Busy\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        peer.shutdown(Shutdown::Write).unwrap();

        run_host_uds_reader(local, ctx);
        let guard = lock_unpoisoned(&state);
        let entry = guard.streams.get(&1).expect("stream stays discarding");
        assert!(entry.discarding);
        assert!(entry.local_fin);
        assert!(entry.socket.is_some(), "socket must remain until removal");
    }
}
