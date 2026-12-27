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

//! Guest side of the stdio multiplexer: `127.0.0.1:<port>` <-> stdio.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::frame::{Frame, FrameKind, MuxConfig, MuxError, MAX_FRAME_BYTES, PIPE_WRITE_TIMEOUT_MS};
use super::runtime::{
    lock_unpoisoned, run_inbound_frame_loop, send_blocking_or_abort, spawn_pipe_writer,
    spawn_watchdog, spawn_worker, LocallyReset, PushResult, QueueItem, StreamQueue, WatchdogState,
    WorkerPermit, WorkerPermits, WriteSendError, WriterQueue, WIRE_OPEN, WRITER_DRAIN_WAIT,
};

const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);

struct GuestStream {
    queue: Arc<StreamQueue>,
    wire_state: Arc<AtomicU8>,
    cancelled: Arc<AtomicBool>,
    socket: TcpStream,
    local_fin: bool,
    remote_fin: bool,
}

struct GuestState {
    last_opened_id: u32,
    streams: HashMap<u32, GuestStream>,
    locally_reset: LocallyReset,
}

struct RemovedGuestStream {
    stream_id: u32,
    wire_state: Arc<AtomicU8>,
    socket: TcpStream,
    need_rst: bool,
}

impl GuestState {
    fn new() -> Self {
        Self {
            last_opened_id: 0,
            streams: HashMap::new(),
            locally_reset: LocallyReset::new(),
        }
    }

    fn take_for_local_reset(&mut self, stream_id: u32) -> Option<RemovedGuestStream> {
        let entry = self.streams.remove(&stream_id)?;
        if !entry.remote_fin {
            self.locally_reset.insert(stream_id);
        }
        let need_rst = !entry.remote_fin || !entry.local_fin;
        entry.cancelled.store(true, Ordering::Release);
        entry.queue.close();
        Some(RemovedGuestStream {
            stream_id,
            wire_state: entry.wire_state,
            socket: entry.socket,
            need_rst,
        })
    }
}

fn finish_guest_reset_blocking(
    removed: RemovedGuestStream,
    writer: &WriterQueue,
    watchdog: &WatchdogState,
) {
    let _ = removed.socket.shutdown(Shutdown::Both);
    if removed.need_rst {
        let _ = send_blocking_or_abort(
            writer,
            watchdog,
            Frame::rst(removed.stream_id),
            &removed.wire_state,
        );
    }
}

fn reset_guest_stream_blocking(
    state: &Mutex<GuestState>,
    stream_id: u32,
    writer: &WriterQueue,
    watchdog: &WatchdogState,
) {
    let removed = lock_unpoisoned(state).take_for_local_reset(stream_id);
    if let Some(rem) = removed {
        finish_guest_reset_blocking(rem, writer, watchdog);
    }
}

#[derive(Clone)]
struct GuestStreamCtx {
    stream_id: u32,
    state: Arc<Mutex<GuestState>>,
    queue: Arc<StreamQueue>,
    wire_state: Arc<AtomicU8>,
    cancelled: Arc<AtomicBool>,
    writer: Arc<WriterQueue>,
    watchdog: Arc<WatchdogState>,
    _permit: Arc<WorkerPermit>,
}

impl GuestStreamCtx {
    fn is_stopped(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.watchdog.shutdown.load(Ordering::Acquire)
    }
}

fn run_guest_tcp_reader(mut sock: TcpStream, ctx: GuestStreamCtx) {
    let mut buf = vec![0u8; MAX_FRAME_BYTES];
    let clean_eof = loop {
        if ctx.is_stopped() {
            return;
        }
        match sock.read(&mut buf) {
            Ok(0) => break true,
            Ok(n) => {
                if ctx.cancelled.load(Ordering::Acquire) {
                    return;
                }
                let frame = Frame::data(ctx.stream_id, buf[..n].to_vec());
                if !send_blocking_or_abort(&ctx.writer, &ctx.watchdog, frame, &ctx.wire_state) {
                    return;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break false,
        }
    };

    if ctx.is_stopped() {
        return;
    }
    if !clean_eof {
        reset_guest_stream_blocking(&ctx.state, ctx.stream_id, &ctx.writer, &ctx.watchdog);
        return;
    }

    if !send_blocking_or_abort(
        &ctx.writer,
        &ctx.watchdog,
        Frame::fin(ctx.stream_id),
        &ctx.wire_state,
    ) {
        return;
    }

    let mut guard = lock_unpoisoned(&ctx.state);
    let remove = match guard.streams.get_mut(&ctx.stream_id) {
        Some(entry) => {
            entry.local_fin = true;
            entry.remote_fin
        }
        None => false,
    };
    if remove {
        // Leave `queue` open so `tcp_writer` can finish draining already-queued
        // response bytes and its trailing `Fin`.
        guard.streams.remove(&ctx.stream_id);
    }
}

fn run_guest_tcp_writer(mut sock: TcpStream, ctx: GuestStreamCtx) {
    let _ = sock.set_write_timeout(Some(Duration::from_millis(PIPE_WRITE_TIMEOUT_MS)));
    while let Some(item) = ctx.queue.pop() {
        match item {
            QueueItem::Data(data) => {
                if sock.write_all(&data).is_err() {
                    if ctx.is_stopped() {
                        return;
                    }
                    reset_guest_stream_blocking(
                        &ctx.state,
                        ctx.stream_id,
                        &ctx.writer,
                        &ctx.watchdog,
                    );
                    return;
                }
            }
            QueueItem::Fin => {
                let _ = sock.shutdown(Shutdown::Write);
                return;
            }
        }
    }
}

/// Registers one accepted TCP socket, enqueues `OPEN`, and spawns its worker
/// pair. Returns `false` if the accept loop must stop (`OPEN` enqueue failed).
fn accept_guest_stream(
    sock: TcpStream,
    state: &Arc<Mutex<GuestState>>,
    permits: &WorkerPermits,
    writer: &Arc<WriterQueue>,
    watchdog: &Arc<WatchdogState>,
    config: &MuxConfig,
) -> bool {
    if sock.set_nonblocking(false).is_err() {
        return true;
    }
    let _ = sock.set_nodelay(true);
    let (read_sock, write_sock) = match (sock.try_clone(), sock.try_clone()) {
        (Ok(r), Ok(w)) => (r, w),
        _ => return true,
    };

    let allocated = {
        let mut guard = lock_unpoisoned(state);
        if guard.streams.len() >= config.max_streams {
            None
        } else if let (Some(next_id), Some(permit)) =
            (guard.last_opened_id.checked_add(1), permits.try_acquire())
        {
            guard.last_opened_id = next_id;
            let queue = Arc::new(StreamQueue::new(
                config.max_stream_queue_bytes,
                config.max_stream_queue_frames,
            ));
            let wire_state = Arc::new(AtomicU8::new(WIRE_OPEN));
            let cancelled = Arc::new(AtomicBool::new(false));
            guard.streams.insert(
                next_id,
                GuestStream {
                    queue: Arc::clone(&queue),
                    wire_state: Arc::clone(&wire_state),
                    cancelled: Arc::clone(&cancelled),
                    socket: sock,
                    local_fin: false,
                    remote_fin: false,
                },
            );
            Some((next_id, queue, wire_state, cancelled, Arc::new(permit)))
        } else {
            None
        }
    };

    let Some((stream_id, queue, wire_state, cancelled, permit)) = allocated else {
        return true;
    };

    // Enqueue OPEN before spawning stream threads so OPEN strictly precedes
    // any DATA/FIN/RST for this stream and stays monotonic across streams.
    if let Err(err) = writer.send_blocking(Frame::open(stream_id), &wire_state) {
        let removed = lock_unpoisoned(state).streams.remove(&stream_id);
        if let Some(entry) = removed {
            entry.cancelled.store(true, Ordering::Release);
            entry.queue.close();
            let _ = entry.socket.shutdown(Shutdown::Both);
        }
        if err == WriteSendError::ControlLimit {
            watchdog.record_abort("outbound control frame limit exceeded", true);
        }
        return false;
    }

    let reader_ctx = GuestStreamCtx {
        stream_id,
        state: Arc::clone(state),
        queue,
        wire_state,
        cancelled,
        writer: Arc::clone(writer),
        watchdog: Arc::clone(watchdog),
        _permit: permit,
    };
    let writer_ctx = reader_ctx.clone();
    if spawn_worker("mb-tcp-writer", move || {
        run_guest_tcp_writer(write_sock, writer_ctx);
    })
    .is_err()
    {
        reset_guest_stream_blocking(state, stream_id, writer, watchdog);
        return true;
    }

    if spawn_worker("mb-tcp-reader", move || {
        run_guest_tcp_reader(read_sock, reader_ctx);
    })
    .is_err()
    {
        reset_guest_stream_blocking(state, stream_id, writer, watchdog);
    }
    true
}

fn run_guest_accept_loop(
    listener: TcpListener,
    state: Arc<Mutex<GuestState>>,
    writer: Arc<WriterQueue>,
    watchdog: Arc<WatchdogState>,
    config: MuxConfig,
) {
    let permits = WorkerPermits::new(config.max_streams);
    loop {
        if watchdog.shutdown.load(Ordering::Acquire) {
            break;
        }
        let (sock, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => {
                // WouldBlock (non-blocking listener) or transient accept error
                // (e.g. EMFILE): wait briefly, waking immediately on shutdown.
                if !watchdog.wait_tick(ACCEPT_POLL_INTERVAL) {
                    break;
                }
                continue;
            }
        };
        if watchdog.shutdown.load(Ordering::Acquire) {
            break;
        }
        if !accept_guest_stream(sock, &state, &permits, &writer, &watchdog, &config) {
            break;
        }
    }
}

fn handle_guest_data(
    stream_id: u32,
    payload: Vec<u8>,
    state: &Mutex<GuestState>,
    writer: &WriterQueue,
) -> Result<(), MuxError> {
    let queue = {
        let guard = lock_unpoisoned(state);
        if stream_id > guard.last_opened_id {
            return Err(MuxError::Protocol("DATA for unopened stream"));
        }
        match guard.streams.get(&stream_id) {
            None => {
                if guard.locally_reset.contains(stream_id) {
                    return Ok(());
                }
                return Err(MuxError::Protocol("DATA for closed stream"));
            }
            Some(entry) => {
                if entry.remote_fin {
                    return Err(MuxError::Protocol("DATA after FIN"));
                }
                Arc::clone(&entry.queue)
            }
        }
    };
    // host->guest: immediate RST on full queue (no blocking wait).
    match queue.push_data(payload, None) {
        PushResult::Enqueued | PushResult::Closed | PushResult::Discarding => Ok(()),
        PushResult::Full => {
            let removed = lock_unpoisoned(state).take_for_local_reset(stream_id);
            if let Some(rem) = removed {
                let _ = rem.socket.shutdown(Shutdown::Both);
                if rem.need_rst {
                    writer
                        .try_send(Frame::rst(rem.stream_id), &rem.wire_state)
                        .map_err(WriteSendError::into_mux_error)?;
                }
            }
            Ok(())
        }
    }
}

fn handle_guest_fin(stream_id: u32, state: &Mutex<GuestState>) -> Result<(), MuxError> {
    let mut guard = lock_unpoisoned(state);
    if stream_id > guard.last_opened_id {
        return Err(MuxError::Protocol("FIN for unopened stream"));
    }
    let remove = match guard.streams.get_mut(&stream_id) {
        None => {
            if guard.locally_reset.remove(stream_id) {
                return Ok(());
            }
            return Err(MuxError::Protocol("FIN for closed stream"));
        }
        Some(entry) => {
            if entry.remote_fin {
                return Err(MuxError::Protocol("duplicate FIN"));
            }
            entry.remote_fin = true;
            entry.queue.push_fin();
            entry.local_fin
        }
    };
    if remove {
        // Keep `queue` open so `tcp_writer` drains buffered response + FIN.
        guard.streams.remove(&stream_id);
    }
    Ok(())
}

fn handle_guest_rst(stream_id: u32, state: &Mutex<GuestState>) -> Result<(), MuxError> {
    let removed = {
        let mut guard = lock_unpoisoned(state);
        if stream_id > guard.last_opened_id {
            return Err(MuxError::Protocol("RST for unopened stream"));
        }
        guard.locally_reset.remove(stream_id);
        guard.streams.remove(&stream_id).map(|entry| {
            entry.cancelled.store(true, Ordering::Release);
            if !entry.remote_fin {
                entry.queue.close();
            }
            (entry.socket, entry.remote_fin)
        })
    };
    if let Some((sock, remote_fin)) = removed {
        let how = if remote_fin {
            // Preserve already-queued response bytes (e.g. 429 + FIN)
            // while stopping further reads from the guest socket.
            Shutdown::Read
        } else {
            Shutdown::Both
        };
        let _ = sock.shutdown(how);
    }
    Ok(())
}

fn handle_guest_frame(
    frame: Frame,
    state: &Mutex<GuestState>,
    writer: &WriterQueue,
) -> Result<(), MuxError> {
    match frame.kind {
        FrameKind::Open => Err(MuxError::Protocol("unexpected OPEN frame from host")),
        FrameKind::Data => handle_guest_data(frame.stream_id, frame.payload, state, writer),
        FrameKind::Fin => handle_guest_fin(frame.stream_id, state),
        FrameKind::Rst => handle_guest_rst(frame.stream_id, state),
    }
}

/// Runs the `guest` mux loop connecting `listener` (`127.0.0.1:<port>`) to
/// `reader`/`writer` (stdio).
pub fn run_guest_with_io<R, W>(
    listener: TcpListener,
    mut reader: R,
    writer: W,
    config: MuxConfig,
) -> Result<(), MuxError>
where
    R: Read,
    W: Write + Send + 'static,
{
    listener
        .set_nonblocking(true)
        .map_err(|err| MuxError::Io(err.to_string()))?;
    let state = Arc::new(Mutex::new(GuestState::new()));
    let writer_q = Arc::new(WriterQueue::new(
        config.max_writer_queue_frames,
        config.max_control_frames,
    ));
    let watchdog = Arc::new(WatchdogState::new(config.watchdog_action.clone()));

    let writer_handle = spawn_pipe_writer(writer, Arc::clone(&writer_q), Arc::clone(&watchdog))
        .map_err(|err| MuxError::Io(err.to_string()))?;

    let wd_handle = spawn_watchdog(
        Arc::clone(&watchdog),
        config.write_timeout,
        config.watchdog_poll,
        || Ok(()),
    )
    .map_err(|err| {
        watchdog.begin_shutdown();
        writer_q.close(false);
        MuxError::Io(err.to_string())
    })?;

    let accept_state = Arc::clone(&state);
    let accept_writer = Arc::clone(&writer_q);
    let accept_watchdog = Arc::clone(&watchdog);
    let accept_cfg = config.clone();
    let accept_handle = spawn_worker("mb-accept", move || {
        run_guest_accept_loop(
            listener,
            accept_state,
            accept_writer,
            accept_watchdog,
            accept_cfg,
        );
    })
    .map_err(|err| {
        watchdog.begin_shutdown();
        writer_q.close(false);
        MuxError::Io(err.to_string())
    })?;

    let loop_res =
        run_inbound_frame_loop(&mut reader, &watchdog, config.max_control_frames, |frame| {
            handle_guest_frame(frame, &state, &writer_q)
        });

    watchdog.begin_shutdown();
    writer_q.close(loop_res.is_ok());
    let _ = accept_handle.join();

    let sockets: Vec<TcpStream> = {
        let mut guard = lock_unpoisoned(&state);
        guard
            .streams
            .drain()
            .map(|(_, entry)| {
                entry.cancelled.store(true, Ordering::Release);
                entry.queue.close();
                entry.socket
            })
            .collect()
    };
    for sock in sockets {
        let _ = sock.shutdown(Shutdown::Both);
    }

    if writer_q.wait_done(WRITER_DRAIN_WAIT) {
        let _ = writer_handle.join();
    }
    let _ = wd_handle.join();
    loop_res
}
