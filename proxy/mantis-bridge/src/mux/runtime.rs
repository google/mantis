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

//! Shared leaf concurrency, backpressure, pipe-writer, and watchdog primitives
//! for both `host` and `guest` sides of the stdio multiplexer.
//!
//! `StreamQueue`, `WriterQueue`, and `WatchdogState` mutexes are all leaf locks
//! (see the lock hierarchy in `mux.rs`) and are never held across blocking I/O.

use std::collections::{HashSet, VecDeque};
use std::io::{self, BufWriter, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::{write_stderr_line, EXIT_ABORT};

use super::frame::{
    read_frame, write_frame, Frame, FrameKind, MuxError, WatchdogAction, HEADER_LEN,
    MAX_FRAME_BYTES,
};

const LOCALLY_RESET_CAP: usize = 1024;
const WORKER_STACK_BYTES: usize = 512 * 1024;
pub(super) const WRITER_DRAIN_WAIT: Duration = Duration::from_millis(200);

pub(super) const WIRE_OPEN: u8 = 0;
const WIRE_FIN_SENT: u8 = 1;
const WIRE_RST_SENT: u8 = 2;

pub(super) fn lock_unpoisoned<T>(mu: &Mutex<T>) -> MutexGuard<'_, T> {
    mu.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait_unpoisoned<'a, T>(cv: &Condvar, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(guard).unwrap_or_else(|e| e.into_inner())
}

fn wait_timeout_unpoisoned<'a, T>(
    cv: &Condvar,
    guard: MutexGuard<'a, T>,
    dur: Duration,
) -> MutexGuard<'a, T> {
    cv.wait_timeout(guard, dur)
        .unwrap_or_else(|e| e.into_inner())
        .0
}

pub(super) fn spawn_worker<F>(name: &'static str, f: F) -> io::Result<thread::JoinHandle<()>>
where
    F: FnOnce() + Send + 'static,
{
    thread::Builder::new()
        .name(name.to_string())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(f)
}

/// Bounded FIFO set of stream IDs unilaterally reset/expired locally before
/// receiving the peer's `FIN` or `RST`, absorbing in-flight peer frames.
pub(super) struct LocallyReset {
    order: VecDeque<u32>,
    set: HashSet<u32>,
}

impl LocallyReset {
    pub(super) fn new() -> Self {
        Self {
            order: VecDeque::new(),
            set: HashSet::new(),
        }
    }

    pub(super) fn insert(&mut self, stream_id: u32) {
        if !self.set.insert(stream_id) {
            return;
        }
        if self.order.len() >= LOCALLY_RESET_CAP {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.order.push_back(stream_id);
    }

    pub(super) fn contains(&self, stream_id: u32) -> bool {
        self.set.contains(&stream_id)
    }

    pub(super) fn remove(&mut self, stream_id: u32) -> bool {
        if !self.set.remove(&stream_id) {
            return false;
        }
        if let Some(pos) = self.order.iter().position(|&id| id == stream_id) {
            self.order.remove(pos);
        }
        true
    }
}

pub(super) enum QueueItem {
    Data(Vec<u8>),
    Fin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PushResult {
    Enqueued,
    Discarding,
    Closed,
    Full,
}

struct StreamQueueInner {
    items: VecDeque<Vec<u8>>,
    bytes: usize,
    fin_pending: bool,
    fin_delivered: bool,
    discarding: bool,
    closed: bool,
}

/// Bounded per-stream queue (bytes + `DATA` frame count) with an out-of-band
/// trailing `FIN` flag so half-close never fails on a full queue.
pub(super) struct StreamQueue {
    max_bytes: usize,
    max_frames: usize,
    inner: Mutex<StreamQueueInner>,
    not_empty: Condvar,
    not_full: Condvar,
}

impl StreamQueue {
    pub(super) fn new(max_bytes: usize, max_frames: usize) -> Self {
        Self {
            max_bytes,
            max_frames,
            inner: Mutex::new(StreamQueueInner {
                items: VecDeque::new(),
                bytes: 0,
                fin_pending: false,
                fin_delivered: false,
                discarding: false,
                closed: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
        }
    }

    fn can_fit(&self, inner: &StreamQueueInner, len: usize) -> bool {
        inner.items.len() < self.max_frames && inner.bytes.saturating_add(len) <= self.max_bytes
    }

    pub(super) fn push_data(&self, data: Vec<u8>, timeout: Option<Duration>) -> PushResult {
        let len = data.len();
        let deadline = timeout.map(|t| Instant::now() + t);
        let mut inner = lock_unpoisoned(&self.inner);
        loop {
            if inner.closed {
                return PushResult::Closed;
            }
            if inner.discarding {
                return PushResult::Discarding;
            }
            if self.can_fit(&inner, len) {
                inner.bytes += len;
                inner.items.push_back(data);
                self.not_empty.notify_one();
                return PushResult::Enqueued;
            }
            let Some(dl) = deadline else {
                return PushResult::Full;
            };
            let remaining = dl.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return PushResult::Full;
            }
            inner = wait_timeout_unpoisoned(&self.not_full, inner, remaining);
        }
    }

    pub(super) fn push_fin(&self) {
        let mut inner = lock_unpoisoned(&self.inner);
        if !inner.closed && !inner.discarding {
            inner.fin_pending = true;
            self.not_empty.notify_one();
        }
    }

    pub(super) fn enter_discarding(&self) {
        let mut inner = lock_unpoisoned(&self.inner);
        inner.discarding = true;
        inner.items.clear();
        inner.bytes = 0;
        inner.fin_pending = false;
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }

    pub(super) fn close(&self) {
        let mut inner = lock_unpoisoned(&self.inner);
        inner.closed = true;
        inner.items.clear();
        inner.bytes = 0;
        inner.fin_pending = false;
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }

    pub(super) fn pop(&self) -> Option<QueueItem> {
        let mut inner = lock_unpoisoned(&self.inner);
        loop {
            if inner.closed || inner.discarding {
                return None;
            }
            if let Some(data) = inner.items.pop_front() {
                inner.bytes = inner.bytes.saturating_sub(data.len());
                self.not_full.notify_one();
                return Some(QueueItem::Data(data));
            }
            if inner.fin_pending && !inner.fin_delivered {
                inner.fin_delivered = true;
                return Some(QueueItem::Fin);
            }
            if inner.fin_delivered {
                return None;
            }
            inner = wait_unpoisoned(&self.not_empty, inner);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum WriteSendError {
    Full,
    Disconnected,
    ControlLimit,
}

impl WriteSendError {
    pub(super) fn into_mux_error(self) -> MuxError {
        match self {
            Self::Full => MuxError::WriterFull,
            Self::Disconnected => MuxError::Aborted("pipe writer closed"),
            Self::ControlLimit => MuxError::ControlLimit,
        }
    }
}

struct WriterQueueInner {
    items: VecDeque<Frame>,
    out_ctrl_count: u64,
    closed: bool,
    done: bool,
}

/// Bounded FIFO queue feeding the single serialized pipe writer.
///
/// Per-stream `wire_state` transitions are enforced under `inner`'s mutex so
/// `DATA` or `FIN` can never be emitted after `FIN`/`RST` even when a socket
/// reader races with a `RST` issued by the shared pipe reader.
pub(super) struct WriterQueue {
    max_frames: usize,
    max_control_frames: u64,
    inner: Mutex<WriterQueueInner>,
    not_empty: Condvar,
    not_full: Condvar,
    done_cv: Condvar,
}

impl WriterQueue {
    pub(super) fn new(max_frames: usize, max_control_frames: u64) -> Self {
        Self {
            max_frames,
            max_control_frames,
            inner: Mutex::new(WriterQueueInner {
                items: VecDeque::new(),
                out_ctrl_count: 0,
                closed: false,
                done: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            done_cv: Condvar::new(),
        }
    }

    fn is_suppressed(kind: FrameKind, state: u8) -> bool {
        match kind {
            FrameKind::Open | FrameKind::Data | FrameKind::Fin => state != WIRE_OPEN,
            FrameKind::Rst => state == WIRE_RST_SENT,
        }
    }

    fn commit(&self, inner: &mut WriterQueueInner, frame: Frame, wire_state: &AtomicU8) {
        if frame.kind.is_control() {
            inner.out_ctrl_count += 1;
        }
        match frame.kind {
            FrameKind::Fin => wire_state.store(WIRE_FIN_SENT, Ordering::Relaxed),
            FrameKind::Rst => wire_state.store(WIRE_RST_SENT, Ordering::Relaxed),
            FrameKind::Open | FrameKind::Data => {}
        }
        inner.items.push_back(frame);
        self.not_empty.notify_one();
    }

    /// Non-blocking enqueue used by the shared pipe reader and watchdog.
    pub(super) fn try_send(
        &self,
        frame: Frame,
        wire_state: &AtomicU8,
    ) -> Result<(), WriteSendError> {
        let mut inner = lock_unpoisoned(&self.inner);
        if inner.closed {
            return Err(WriteSendError::Disconnected);
        }
        if Self::is_suppressed(frame.kind, wire_state.load(Ordering::Relaxed)) {
            return Ok(());
        }
        if frame.kind.is_control() && inner.out_ctrl_count >= self.max_control_frames {
            return Err(WriteSendError::ControlLimit);
        }
        if inner.items.len() >= self.max_frames {
            return Err(WriteSendError::Full);
        }
        self.commit(&mut inner, frame, wire_state);
        Ok(())
    }

    /// Blocking enqueue used only by per-stream socket readers and `accept`.
    pub(super) fn send_blocking(
        &self,
        frame: Frame,
        wire_state: &AtomicU8,
    ) -> Result<(), WriteSendError> {
        let mut inner = lock_unpoisoned(&self.inner);
        loop {
            if inner.closed {
                return Err(WriteSendError::Disconnected);
            }
            if Self::is_suppressed(frame.kind, wire_state.load(Ordering::Relaxed)) {
                return Ok(());
            }
            if frame.kind.is_control() && inner.out_ctrl_count >= self.max_control_frames {
                return Err(WriteSendError::ControlLimit);
            }
            if inner.items.len() < self.max_frames {
                self.commit(&mut inner, frame, wire_state);
                return Ok(());
            }
            inner = wait_unpoisoned(&self.not_full, inner);
        }
    }

    fn pop(&self) -> Option<Frame> {
        let mut inner = lock_unpoisoned(&self.inner);
        loop {
            if let Some(frame) = inner.items.pop_front() {
                self.not_full.notify_one();
                return Some(frame);
            }
            if inner.closed {
                return None;
            }
            inner = wait_unpoisoned(&self.not_empty, inner);
        }
    }

    pub(super) fn close(&self, drain: bool) {
        let mut inner = lock_unpoisoned(&self.inner);
        inner.closed = true;
        if !drain {
            inner.items.clear();
        }
        self.not_empty.notify_all();
        self.not_full.notify_all();
    }

    fn mark_done(&self) {
        let mut inner = lock_unpoisoned(&self.inner);
        inner.closed = true;
        inner.done = true;
        inner.items.clear();
        self.not_empty.notify_all();
        self.not_full.notify_all();
        self.done_cv.notify_all();
    }

    pub(super) fn wait_done(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut inner = lock_unpoisoned(&self.inner);
        while !inner.done {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            inner = wait_timeout_unpoisoned(&self.done_cv, inner, remaining);
        }
        true
    }
}

pub(super) struct WatchdogState {
    epoch: Instant,
    in_write: AtomicBool,
    write_started_at: AtomicU64,
    pub(super) shutdown: AtomicBool,
    aborted: AtomicBool,
    abort_msg: Mutex<Option<&'static str>>,
    stop_mu: Mutex<bool>,
    stop_cv: Condvar,
    action: WatchdogAction,
}

impl WatchdogState {
    pub(super) fn new(action: WatchdogAction) -> Self {
        Self {
            epoch: Instant::now(),
            in_write: AtomicBool::new(false),
            write_started_at: AtomicU64::new(0),
            shutdown: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            abort_msg: Mutex::new(None),
            stop_mu: Mutex::new(false),
            stop_cv: Condvar::new(),
            action,
        }
    }

    fn now_ns(&self) -> u64 {
        let elapsed = Instant::now().saturating_duration_since(self.epoch);
        u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
    }

    fn is_write_stalled(&self, timeout: Duration) -> bool {
        if !self.in_write.load(Ordering::Acquire) {
            return false;
        }
        let start = self.write_started_at.load(Ordering::Acquire);
        let now = self.now_ns();
        let timeout_ns = u64::try_from(timeout.as_nanos()).unwrap_or(u64::MAX);
        if now.saturating_sub(start) <= timeout_ns {
            return false;
        }
        // Re-check to avoid false positives if this thread was preempted
        // after reading `start` while the write completed.
        self.in_write.load(Ordering::Acquire)
            && self.write_started_at.load(Ordering::Acquire) == start
    }

    pub(super) fn record_abort(&self, msg: &'static str, immediate: bool) {
        {
            let mut slot = lock_unpoisoned(&self.abort_msg);
            if slot.is_none() {
                *slot = Some(msg);
            }
        }
        self.aborted.store(true, Ordering::Release);
        if immediate {
            self.trigger_fatal(msg);
        }
    }

    pub(super) fn abort_reason(&self) -> Option<&'static str> {
        if !self.aborted.load(Ordering::Acquire) {
            return None;
        }
        Some(lock_unpoisoned(&self.abort_msg).unwrap_or("background abort"))
    }

    fn trigger_fatal(&self, msg: &'static str) {
        match &self.action {
            WatchdogAction::ExitProcess => {
                write_stderr_line(&format!("mantis-bridge: {msg}"));
                std::process::exit(EXIT_ABORT);
            }
            WatchdogAction::Notify(flag) => {
                flag.store(true, Ordering::Release);
            }
        }
    }

    pub(super) fn begin_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let mut stopped = lock_unpoisoned(&self.stop_mu);
        *stopped = true;
        self.stop_cv.notify_all();
    }

    pub(super) fn wait_tick(&self, interval: Duration) -> bool {
        let guard = lock_unpoisoned(&self.stop_mu);
        if *guard {
            return false;
        }
        let guard = wait_timeout_unpoisoned(&self.stop_cv, guard, interval);
        !*guard
    }
}

/// Enqueues `frame` via [`WriterQueue::send_blocking`], immediately triggering
/// a fatal watchdog abort if the outbound control-frame limit is exceeded.
pub(super) fn send_blocking_or_abort(
    writer: &WriterQueue,
    watchdog: &WatchdogState,
    frame: Frame,
    wire_state: &AtomicU8,
) -> bool {
    match writer.send_blocking(frame, wire_state) {
        Ok(()) => true,
        Err(WriteSendError::ControlLimit) => {
            watchdog.record_abort("outbound control frame limit exceeded", true);
            false
        }
        Err(_) => false,
    }
}

pub(super) fn spawn_pipe_writer<W: Write + Send + 'static>(
    writer: W,
    queue: Arc<WriterQueue>,
    watchdog: Arc<WatchdogState>,
) -> io::Result<thread::JoinHandle<()>> {
    spawn_worker("mb-pipe-writer", move || {
        let mut buf = BufWriter::with_capacity(HEADER_LEN + MAX_FRAME_BYTES, writer);
        while let Some(frame) = queue.pop() {
            let start = watchdog.now_ns();
            watchdog.write_started_at.store(start, Ordering::Release);
            watchdog.in_write.store(true, Ordering::Release);
            let res = write_frame(&mut buf, &frame);
            watchdog.in_write.store(false, Ordering::Release);
            if res.is_err() {
                if !watchdog.shutdown.load(Ordering::Acquire) {
                    watchdog.record_abort("pipe write failed", false);
                }
                break;
            }
        }
        queue.mark_done();
    })
}

pub(super) fn spawn_watchdog<F>(
    watchdog: Arc<WatchdogState>,
    write_timeout: Duration,
    poll_interval: Duration,
    mut on_tick: F,
) -> io::Result<thread::JoinHandle<()>>
where
    F: FnMut() -> Result<(), &'static str> + Send + 'static,
{
    let interval = if poll_interval.is_zero() {
        Duration::from_millis(1)
    } else {
        poll_interval
    };
    spawn_worker("mb-watchdog", move || {
        while watchdog.wait_tick(interval) {
            if watchdog.shutdown.load(Ordering::Acquire) {
                break;
            }
            if watchdog.is_write_stalled(write_timeout) {
                watchdog.record_abort("pipe write stalled past watchdog timeout", false);
                watchdog.trigger_fatal("pipe write stalled past watchdog timeout");
                break;
            }
            if let Some(msg) = watchdog.abort_reason() {
                watchdog.trigger_fatal(msg);
                break;
            }
            if let Err(msg) = on_tick() {
                if !watchdog.shutdown.load(Ordering::Acquire) {
                    watchdog.record_abort(msg, false);
                    watchdog.trigger_fatal(msg);
                }
                break;
            }
        }
    })
}

fn check_inbound_control(count: &mut u64, max_control_frames: u64) -> Result<(), MuxError> {
    if *count >= max_control_frames {
        return Err(MuxError::ControlLimit);
    }
    *count += 1;
    Ok(())
}

/// Reads inbound frames until clean EOF, error, or background watchdog abort,
/// enforcing `max_control_frames` before dispatching each frame to `on_frame`.
pub(super) fn run_inbound_frame_loop<R, F>(
    reader: &mut R,
    watchdog: &WatchdogState,
    max_control_frames: u64,
    mut on_frame: F,
) -> Result<(), MuxError>
where
    R: Read,
    F: FnMut(Frame) -> Result<(), MuxError>,
{
    let mut in_ctrl_count = 0u64;
    loop {
        if let Some(msg) = watchdog.abort_reason() {
            return Err(MuxError::Aborted(msg));
        }
        let Some(frame) = read_frame(reader)? else {
            break;
        };
        if frame.kind.is_control() {
            check_inbound_control(&mut in_ctrl_count, max_control_frames)?;
        }
        on_frame(frame)?;
    }
    if let Some(msg) = watchdog.abort_reason() {
        return Err(MuxError::Aborted(msg));
    }
    Ok(())
}

/// Lock-free counter bounding live stream worker pairs (including workers still
/// blocked in `connect` or draining after `RST`/dual-`FIN`).
pub(super) struct WorkerPermits {
    active: Arc<AtomicUsize>,
    limit: usize,
}

impl WorkerPermits {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            active: Arc::new(AtomicUsize::new(0)),
            limit,
        }
    }

    pub(super) fn try_acquire(&self) -> Option<WorkerPermit> {
        let mut cur = self.active.load(Ordering::Acquire);
        loop {
            if cur >= self.limit {
                return None;
            }
            match self.active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(WorkerPermit {
                        active: Arc::clone(&self.active),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

pub(super) struct WorkerPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}
