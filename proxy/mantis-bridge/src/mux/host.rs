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

//! Host side of the stdio multiplexer: stdio <-> Unix domain socket (`guest_uds`).

use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::early_error::EarlyErrorResponseTracker;
use super::frame::{Frame, FrameKind, MuxConfig, MuxError, MAX_FRAME_BYTES, PIPE_WRITE_TIMEOUT_MS};
use super::runtime::{
    lock_unpoisoned, run_inbound_frame_loop, send_blocking_or_abort, spawn_pipe_writer,
    spawn_watchdog, spawn_worker, LocallyReset, PushResult, QueueItem, StreamQueue, WatchdogState,
    WorkerPermit, WorkerPermits, WriteSendError, WriterQueue, WIRE_OPEN, WRITER_DRAIN_WAIT,
};

pub(super) struct HostStream {
    pub(super) queue: Arc<StreamQueue>,
    pub(super) wire_state: Arc<AtomicU8>,
    pub(super) cancelled: Arc<AtomicBool>,
    pub(super) socket: Option<UnixStream>,
    pub(super) local_fin: bool,
    pub(super) remote_fin: bool,
    pub(super) discarding: bool,
    pub(super) discard_started_at: Option<Instant>,
    pub(super) discarded_bytes: usize,
}

impl HostStream {
    /// Accounts `len` discarded bytes; returns `true` if the discard byte cap
    /// or timeout was exceeded.
    fn record_discarded(
        &mut self,
        now: Instant,
        len: usize,
        discard_max_bytes: usize,
        discard_timeout: Duration,
    ) -> bool {
        let timed_out = match self.discard_started_at {
            Some(started) => now.saturating_duration_since(started) >= discard_timeout,
            None => false,
        };
        let next = self.discarded_bytes.saturating_add(len);
        if timed_out || next > discard_max_bytes {
            true
        } else {
            self.discarded_bytes = next;
            false
        }
    }
}

pub(super) struct HostState {
    pub(super) last_opened_id: u32,
    pub(super) streams: HashMap<u32, HostStream>,
    locally_reset: LocallyReset,
}

impl HostState {
    pub(super) fn new() -> Self {
        Self {
            last_opened_id: 0,
            streams: HashMap::new(),
            locally_reset: LocallyReset::new(),
        }
    }

    fn take_for_local_reset(&mut self, stream_id: u32) -> Option<RemovedHostStream> {
        let entry = self.streams.remove(&stream_id)?;
        if !entry.remote_fin {
            self.locally_reset.insert(stream_id);
        }
        let need_rst = !entry.remote_fin || !entry.local_fin;
        entry.cancelled.store(true, Ordering::Release);
        entry.queue.close();
        Some(RemovedHostStream {
            stream_id,
            wire_state: entry.wire_state,
            socket: entry.socket,
            need_rst,
        })
    }

    fn take_expired_discarding(
        &mut self,
        now: Instant,
        discard_timeout: Duration,
    ) -> Vec<RemovedHostStream> {
        let expired_ids: Vec<u32> = self
            .streams
            .iter()
            .filter_map(|(&id, s)| {
                if !s.discarding {
                    return None;
                }
                let started = s.discard_started_at?;
                if now.saturating_duration_since(started) >= discard_timeout {
                    Some(id)
                } else {
                    None
                }
            })
            .collect();
        let mut removed = Vec::with_capacity(expired_ids.len());
        for id in expired_ids {
            if let Some(item) = self.take_for_local_reset(id) {
                removed.push(item);
            }
        }
        removed
    }
}

struct RemovedHostStream {
    stream_id: u32,
    wire_state: Arc<AtomicU8>,
    socket: Option<UnixStream>,
    need_rst: bool,
}

impl RemovedHostStream {
    fn shutdown_socket(self) -> (u32, Arc<AtomicU8>, bool) {
        if let Some(sock) = self.socket {
            let _ = sock.shutdown(Shutdown::Both);
        }
        (self.stream_id, self.wire_state, self.need_rst)
    }
}

fn finish_host_reset_try(
    removed: RemovedHostStream,
    writer: &WriterQueue,
) -> Result<(), WriteSendError> {
    let (id, wire_state, need_rst) = removed.shutdown_socket();
    if need_rst {
        writer.try_send(Frame::rst(id), &wire_state)?;
    }
    Ok(())
}

fn finish_host_reset_blocking(
    removed: RemovedHostStream,
    writer: &WriterQueue,
    watchdog: &WatchdogState,
) {
    let (id, wire_state, need_rst) = removed.shutdown_socket();
    if need_rst {
        let _ = send_blocking_or_abort(writer, watchdog, Frame::rst(id), &wire_state);
    }
}

fn expire_host_discarding(
    state: &Mutex<HostState>,
    writer: &WriterQueue,
    discard_timeout: Duration,
) -> Result<(), WriteSendError> {
    let removed = {
        let mut guard = lock_unpoisoned(state);
        guard.take_expired_discarding(Instant::now(), discard_timeout)
    };
    for item in removed {
        finish_host_reset_try(item, writer)?;
    }
    Ok(())
}

fn account_host_discarded(
    state: &Mutex<HostState>,
    stream_id: u32,
    len: usize,
    discard_max_bytes: usize,
    discard_timeout: Duration,
) -> Option<RemovedHostStream> {
    let now = Instant::now();
    let mut guard = lock_unpoisoned(state);
    let exceeded = match guard.streams.get_mut(&stream_id) {
        Some(entry) if entry.discarding => {
            entry.record_discarded(now, len, discard_max_bytes, discard_timeout)
        }
        _ => false,
    };
    if exceeded {
        guard.take_for_local_reset(stream_id)
    } else {
        None
    }
}

fn mark_host_discarding_on_write_close(state: &Mutex<HostState>, stream_id: u32) {
    let mut guard = lock_unpoisoned(state);
    if let Some(entry) = guard.streams.get_mut(&stream_id) {
        entry.discarding = true;
        entry.discard_started_at.get_or_insert_with(Instant::now);
        entry.queue.enter_discarding();
    }
}

#[derive(Clone)]
pub(super) struct HostStreamCtx {
    pub(super) stream_id: u32,
    pub(super) state: Arc<Mutex<HostState>>,
    pub(super) queue: Arc<StreamQueue>,
    pub(super) wire_state: Arc<AtomicU8>,
    pub(super) cancelled: Arc<AtomicBool>,
    pub(super) writer: Arc<WriterQueue>,
    pub(super) watchdog: Arc<WatchdogState>,
    pub(super) _permit: Arc<WorkerPermit>,
}

impl HostStreamCtx {
    fn is_stopped(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || self.watchdog.shutdown.load(Ordering::Acquire)
    }

    fn reset_blocking(&self) {
        let removed = lock_unpoisoned(&self.state).take_for_local_reset(self.stream_id);
        if let Some(item) = removed {
            finish_host_reset_blocking(item, &self.writer, &self.watchdog);
        }
    }
}

/// Streams bytes from `reader` into `ctx.writer`, returning:
/// - `None` if cancelled, shutting down, or the pipe writer failed;
/// - `Some(true)` on clean EOF, or `ConnectionReset` after a complete
///   `HTTP/1.1` `4xx`/`5xx` response with exact `Content-Length`;
/// - `Some(false)` on any other read error (caller emits `RST`).
pub(super) fn read_host_stream_to_writer<R: Read>(
    mut reader: R,
    ctx: &HostStreamCtx,
) -> Option<bool> {
    let mut buf = vec![0u8; MAX_FRAME_BYTES];
    let mut tracker = EarlyErrorResponseTracker::new();
    loop {
        if ctx.is_stopped() {
            return None;
        }
        match reader.read(&mut buf) {
            Ok(0) => return Some(true),
            Ok(n) => {
                if ctx.cancelled.load(Ordering::Acquire) {
                    return None;
                }
                tracker.feed(&buf[..n]);
                let frame = Frame::data(ctx.stream_id, buf[..n].to_vec());
                if !send_blocking_or_abort(&ctx.writer, &ctx.watchdog, frame, &ctx.wire_state) {
                    return None;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            // Some kernels surface ECONNRESET after draining a complete early
            // error response (e.g. 429) when the peer closed without reading
            // the request body. Never mask a truncated or 2xx/SSE reset as FIN.
            Err(err)
                if err.kind() == ErrorKind::ConnectionReset
                    && tracker.is_complete_error_response() =>
            {
                return Some(true);
            }
            Err(_) => return Some(false),
        }
    }
}

pub(super) fn run_host_uds_reader(mut sock: UnixStream, ctx: HostStreamCtx) {
    let Some(clean_eof) = read_host_stream_to_writer(&mut sock, &ctx) else {
        return;
    };
    if ctx.is_stopped() {
        return;
    }
    if !clean_eof {
        ctx.reset_blocking();
        return;
    }

    // Wake any blocked guest->host enqueue immediately by entering discarding
    // before enqueueing FIN. Keep `entry.socket` populated until the entry is
    // removed so expiry, RST, or shutdown can still call shutdown(Both).
    let entered_discarding = {
        let mut guard = lock_unpoisoned(&ctx.state);
        if let Some(entry) = guard.streams.get_mut(&ctx.stream_id) {
            if !entry.remote_fin {
                entry.discarding = true;
                entry.discard_started_at = Some(Instant::now());
                entry.queue.enter_discarding();
                true
            } else {
                false
            }
        } else {
            return;
        }
    };
    if entered_discarding {
        let _ = sock.shutdown(Shutdown::Write);
    }

    if !send_blocking_or_abort(
        &ctx.writer,
        &ctx.watchdog,
        Frame::fin(ctx.stream_id),
        &ctx.wire_state,
    ) {
        return;
    }

    let removed_sock = {
        let mut guard = lock_unpoisoned(&ctx.state);
        let remove = match guard.streams.get_mut(&ctx.stream_id) {
            Some(entry) => {
                entry.local_fin = true;
                if entry.remote_fin {
                    true
                } else {
                    entry.discarding = true;
                    entry.discard_started_at.get_or_insert_with(Instant::now);
                    false
                }
            }
            None => false,
        };
        if remove {
            guard.streams.remove(&ctx.stream_id).and_then(|entry| {
                entry.queue.close();
                entry.socket
            })
        } else {
            None
        }
    };
    if let Some(s) = removed_sock {
        let _ = s.shutdown(Shutdown::Both);
    }
}

fn pump_host_uds_writes(write_sock: &mut UnixStream, ctx: &HostStreamCtx) {
    while let Some(item) = ctx.queue.pop() {
        match item {
            QueueItem::Data(data) => {
                if let Err(err) = write_sock.write_all(&data) {
                    if ctx.is_stopped() {
                        return;
                    }
                    if matches!(
                        err.kind(),
                        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                    ) {
                        // Early-close (e.g. gatekeeper 429 without reading body):
                        // do NOT emit RST and do NOT shut down the read half.
                        let _ = write_sock.shutdown(Shutdown::Write);
                        mark_host_discarding_on_write_close(&ctx.state, ctx.stream_id);
                        return;
                    }
                    ctx.reset_blocking();
                    return;
                }
            }
            QueueItem::Fin => {
                let _ = write_sock.shutdown(Shutdown::Write);
                return;
            }
        }
    }
}

fn run_host_uds_worker<C>(connect: Arc<C>, ctx: HostStreamCtx)
where
    C: Fn() -> io::Result<UnixStream> + Send + Sync + 'static,
{
    if ctx.is_stopped() {
        return;
    }
    let mut write_sock = match connect() {
        Ok(s) => s,
        Err(_) => {
            if !ctx.is_stopped() {
                ctx.reset_blocking();
            }
            return;
        }
    };
    let _ = write_sock.set_write_timeout(Some(Duration::from_millis(PIPE_WRITE_TIMEOUT_MS)));

    let (read_sock, ctrl_sock) = match (write_sock.try_clone(), write_sock.try_clone()) {
        (Ok(r), Ok(c)) => (r, c),
        _ => {
            ctx.reset_blocking();
            return;
        }
    };

    {
        let mut guard = lock_unpoisoned(&ctx.state);
        match guard.streams.get_mut(&ctx.stream_id) {
            Some(entry)
                if !entry.cancelled.load(Ordering::Acquire)
                    && !ctx.watchdog.shutdown.load(Ordering::Acquire) =>
            {
                entry.socket = Some(ctrl_sock);
            }
            _ => return,
        }
    }

    let reader_ctx = ctx.clone();
    if spawn_worker("mb-uds-reader", move || {
        run_host_uds_reader(read_sock, reader_ctx);
    })
    .is_err()
    {
        ctx.reset_blocking();
        return;
    }

    pump_host_uds_writes(&mut write_sock, &ctx);
}

struct HostLoopCtx<'a, C> {
    connect: &'a Arc<C>,
    state: &'a Arc<Mutex<HostState>>,
    permits: &'a WorkerPermits,
    writer: &'a Arc<WriterQueue>,
    watchdog: &'a Arc<WatchdogState>,
    config: &'a MuxConfig,
}

fn handle_host_open<C>(stream_id: u32, hctx: &HostLoopCtx<'_, C>) -> Result<(), MuxError>
where
    C: Fn() -> io::Result<UnixStream> + Send + Sync + 'static,
{
    let config = hctx.config;
    let (expired, outcome) = {
        let mut guard = lock_unpoisoned(hctx.state);
        if stream_id <= guard.last_opened_id {
            return Err(MuxError::Protocol("non-monotonic or reused stream_id"));
        }
        guard.last_opened_id = stream_id;
        let expired = guard.take_expired_discarding(Instant::now(), config.discard_timeout);
        let permit = if guard.streams.len() < config.max_streams {
            hctx.permits.try_acquire()
        } else {
            None
        };
        if let Some(permit) = permit {
            let queue = Arc::new(StreamQueue::new(
                config.max_stream_queue_bytes,
                config.max_stream_queue_frames,
            ));
            let wire_state = Arc::new(AtomicU8::new(WIRE_OPEN));
            let cancelled = Arc::new(AtomicBool::new(false));
            guard.streams.insert(
                stream_id,
                HostStream {
                    queue: Arc::clone(&queue),
                    wire_state: Arc::clone(&wire_state),
                    cancelled: Arc::clone(&cancelled),
                    socket: None,
                    local_fin: false,
                    remote_fin: false,
                    discarding: false,
                    discard_started_at: None,
                    discarded_bytes: 0,
                },
            );
            (
                expired,
                Some((queue, wire_state, cancelled, Arc::new(permit))),
            )
        } else {
            guard.locally_reset.insert(stream_id);
            (expired, None)
        }
    };

    for item in expired {
        finish_host_reset_try(item, hctx.writer).map_err(WriteSendError::into_mux_error)?;
    }

    let Some((queue, wire_state, cancelled, permit)) = outcome else {
        let fresh_state = AtomicU8::new(WIRE_OPEN);
        return hctx
            .writer
            .try_send(Frame::rst(stream_id), &fresh_state)
            .map_err(WriteSendError::into_mux_error);
    };

    let ctx = HostStreamCtx {
        stream_id,
        state: Arc::clone(hctx.state),
        queue,
        wire_state,
        cancelled,
        writer: Arc::clone(hctx.writer),
        watchdog: Arc::clone(hctx.watchdog),
        _permit: permit,
    };
    let connect = Arc::clone(hctx.connect);
    if spawn_worker("mb-uds-writer", move || {
        run_host_uds_worker(connect, ctx);
    })
    .is_err()
    {
        let removed = lock_unpoisoned(hctx.state).take_for_local_reset(stream_id);
        if let Some(item) = removed {
            finish_host_reset_try(item, hctx.writer).map_err(WriteSendError::into_mux_error)?;
        }
    }
    Ok(())
}

fn handle_host_data(
    stream_id: u32,
    payload: Vec<u8>,
    state: &Mutex<HostState>,
    writer: &WriterQueue,
    config: &MuxConfig,
) -> Result<(), MuxError> {
    enum DataAction {
        Drop,
        Reset(RemovedHostStream),
        Enqueue(Arc<StreamQueue>),
    }
    let len = payload.len();
    let action = {
        let now = Instant::now();
        let mut guard = lock_unpoisoned(state);
        if stream_id > guard.last_opened_id {
            return Err(MuxError::Protocol("DATA for unopened stream"));
        }
        let mut exceeded = false;
        let res = match guard.streams.get_mut(&stream_id) {
            None => {
                if guard.locally_reset.contains(stream_id) {
                    DataAction::Drop
                } else {
                    return Err(MuxError::Protocol("DATA for closed stream"));
                }
            }
            Some(entry) => {
                if entry.remote_fin {
                    return Err(MuxError::Protocol("DATA after FIN"));
                }
                if entry.discarding {
                    exceeded = entry.record_discarded(
                        now,
                        len,
                        config.discard_max_bytes,
                        config.discard_timeout,
                    );
                    DataAction::Drop
                } else {
                    DataAction::Enqueue(Arc::clone(&entry.queue))
                }
            }
        };
        if exceeded {
            guard
                .take_for_local_reset(stream_id)
                .map_or(DataAction::Drop, DataAction::Reset)
        } else {
            res
        }
    };

    match action {
        DataAction::Drop => Ok(()),
        DataAction::Reset(rem) => {
            finish_host_reset_try(rem, writer).map_err(WriteSendError::into_mux_error)
        }
        DataAction::Enqueue(queue) => {
            match queue.push_data(payload, Some(config.enqueue_timeout)) {
                PushResult::Enqueued | PushResult::Closed => Ok(()),
                PushResult::Discarding => {
                    if let Some(rem) = account_host_discarded(
                        state,
                        stream_id,
                        len,
                        config.discard_max_bytes,
                        config.discard_timeout,
                    ) {
                        finish_host_reset_try(rem, writer)
                            .map_err(WriteSendError::into_mux_error)?;
                    }
                    Ok(())
                }
                PushResult::Full => {
                    let removed = lock_unpoisoned(state).take_for_local_reset(stream_id);
                    if let Some(rem) = removed {
                        finish_host_reset_try(rem, writer)
                            .map_err(WriteSendError::into_mux_error)?;
                    }
                    Ok(())
                }
            }
        }
    }
}

fn handle_host_fin(stream_id: u32, state: &Mutex<HostState>) -> Result<(), MuxError> {
    let removed_sock = {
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
                if entry.local_fin {
                    true
                } else {
                    entry.queue.push_fin();
                    false
                }
            }
        };
        if remove {
            guard.streams.remove(&stream_id).and_then(|entry| {
                entry.queue.close();
                entry.socket
            })
        } else {
            None
        }
    };
    if let Some(s) = removed_sock {
        let _ = s.shutdown(Shutdown::Both);
    }
    Ok(())
}

fn handle_host_rst(stream_id: u32, state: &Mutex<HostState>) -> Result<(), MuxError> {
    let sock = {
        let mut guard = lock_unpoisoned(state);
        if stream_id > guard.last_opened_id {
            return Err(MuxError::Protocol("RST for unopened stream"));
        }
        guard.locally_reset.remove(stream_id);
        if let Some(entry) = guard.streams.remove(&stream_id) {
            entry.cancelled.store(true, Ordering::Release);
            entry.queue.close();
            entry.socket
        } else {
            None
        }
    };
    if let Some(s) = sock {
        let _ = s.shutdown(Shutdown::Both);
    }
    Ok(())
}

fn handle_host_frame<C>(frame: Frame, hctx: &HostLoopCtx<'_, C>) -> Result<(), MuxError>
where
    C: Fn() -> io::Result<UnixStream> + Send + Sync + 'static,
{
    match frame.kind {
        FrameKind::Open => handle_host_open(frame.stream_id, hctx),
        FrameKind::Data => handle_host_data(
            frame.stream_id,
            frame.payload,
            hctx.state,
            hctx.writer,
            hctx.config,
        ),
        FrameKind::Fin => handle_host_fin(frame.stream_id, hctx.state),
        FrameKind::Rst => handle_host_rst(frame.stream_id, hctx.state),
    }
}

/// Runs the `host` mux loop connecting `reader`/`writer` (stdio) to `uds_path`.
pub fn run_host_with_io<R, W>(
    uds_path: PathBuf,
    reader: R,
    writer: W,
    config: MuxConfig,
) -> Result<(), MuxError>
where
    R: Read,
    W: Write + Send + 'static,
{
    run_host_with_connector(reader, writer, config, move || {
        UnixStream::connect(&uds_path)
    })
}

/// Runs the `host` mux loop using a caller-supplied `UnixStream` connector.
pub fn run_host_with_connector<R, W, C>(
    mut reader: R,
    writer: W,
    config: MuxConfig,
    connect: C,
) -> Result<(), MuxError>
where
    R: Read,
    W: Write + Send + 'static,
    C: Fn() -> io::Result<UnixStream> + Send + Sync + 'static,
{
    let connect = Arc::new(connect);
    let state = Arc::new(Mutex::new(HostState::new()));
    let permits = WorkerPermits::new(config.max_streams);
    let writer_q = Arc::new(WriterQueue::new(
        config.max_writer_queue_frames,
        config.max_control_frames,
    ));
    let watchdog = Arc::new(WatchdogState::new(config.watchdog_action.clone()));

    let writer_handle = spawn_pipe_writer(writer, Arc::clone(&writer_q), Arc::clone(&watchdog))
        .map_err(|err| MuxError::Io(err.to_string()))?;

    let wd_state = Arc::clone(&state);
    let wd_writer = Arc::clone(&writer_q);
    let discard_timeout = config.discard_timeout;
    let wd_handle = spawn_watchdog(
        Arc::clone(&watchdog),
        config.write_timeout,
        config.watchdog_poll,
        move || {
            expire_host_discarding(&wd_state, &wd_writer, discard_timeout).map_err(
                |err| match err {
                    WriteSendError::Full => {
                        "pipe writer queue full while expiring discarding stream"
                    }
                    WriteSendError::ControlLimit => "outbound control frame limit exceeded",
                    WriteSendError::Disconnected => "pipe writer closed",
                },
            )
        },
    )
    .map_err(|err| {
        watchdog.begin_shutdown();
        writer_q.close(false);
        MuxError::Io(err.to_string())
    })?;

    let hctx = HostLoopCtx {
        connect: &connect,
        state: &state,
        permits: &permits,
        writer: &writer_q,
        watchdog: &watchdog,
        config: &config,
    };
    let loop_res =
        run_inbound_frame_loop(&mut reader, &watchdog, config.max_control_frames, |frame| {
            handle_host_frame(frame, &hctx)
        });

    watchdog.begin_shutdown();
    let sockets: Vec<UnixStream> = {
        let mut guard = lock_unpoisoned(&state);
        guard
            .streams
            .drain()
            .filter_map(|(_, entry)| {
                entry.cancelled.store(true, Ordering::Release);
                entry.queue.close();
                entry.socket
            })
            .collect()
    };
    for sock in sockets {
        let _ = sock.shutdown(Shutdown::Both);
    }

    writer_q.close(loop_res.is_ok());
    if writer_q.wait_done(WRITER_DRAIN_WAIT) {
        let _ = writer_handle.join();
    }
    let _ = wd_handle.join();
    loop_res
}
