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

//! Shutdown socket registry, bounded worker queue, and accept-loop wakeup
//! primitives for `mantis-gatekeeper`.
//!
//! Each primitive guards its own state with a single mutex that is released
//! before dropping sockets or touching any other lock.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use gatekeeper_core::specs::MAX_STREAMS;

use crate::fwd_proto::DeadlineIo;

pub(super) fn lock_unpoisoned<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

struct ShutdownState {
    stopping: bool,
    next_id: u64,
    sockets: HashMap<u64, UnixStream>,
}

/// Mutex-guarded `{stopping, sockets}` registry holding `try_clone()` handles
/// of all active `guest_uds` and `fwd_uds` streams.
pub struct ShutdownRegistry {
    stopping_flag: AtomicBool,
    state: Mutex<ShutdownState>,
}

impl Default for ShutdownRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ShutdownRegistry {
    pub fn new() -> Self {
        Self {
            stopping_flag: AtomicBool::new(false),
            state: Mutex::new(ShutdownState {
                stopping: false,
                next_id: 1,
                sockets: HashMap::new(),
            }),
        }
    }

    pub fn is_stopping(&self) -> bool {
        self.stopping_flag.load(Ordering::Acquire)
    }

    /// Registers `stream` via `try_clone()`. Checks `stopping` under the mutex
    /// and immediately calls `shutdown(Both)` if already stopping.
    pub fn register(
        self: &Arc<Self>,
        stream: UnixStream,
    ) -> io::Result<Option<RegisteredUnixStream>> {
        let clone = stream.try_clone()?;
        let mut st = lock_unpoisoned(&self.state);
        if st.stopping {
            let _ = stream.shutdown(Shutdown::Both);
            return Ok(None);
        }
        let id = st.next_id;
        st.next_id = st.next_id.wrapping_add(1);
        while st.sockets.contains_key(&st.next_id) {
            st.next_id = st.next_id.wrapping_add(1);
        }
        st.sockets.insert(id, clone);
        drop(st);
        Ok(Some(RegisteredUnixStream {
            stream,
            registry: Arc::clone(self),
            id,
        }))
    }

    fn unregister(&self, id: u64) {
        let removed = {
            let mut st = lock_unpoisoned(&self.state);
            st.sockets.remove(&id)
        };
        drop(removed);
    }

    /// Sets `stopping = true` and calls `shutdown(Both)` on every active socket.
    pub fn stop(&self) {
        let sockets = {
            let mut st = lock_unpoisoned(&self.state);
            st.stopping = true;
            self.stopping_flag.store(true, Ordering::Release);
            std::mem::take(&mut st.sockets)
        };
        for (_, sock) in sockets {
            let _ = sock.shutdown(Shutdown::Both);
        }
    }
}

/// A `UnixStream` registered in [`ShutdownRegistry`]. Dropping shuts down both
/// halves and removes the cloned handle so the peer immediately observes EOF.
pub struct RegisteredUnixStream {
    stream: UnixStream,
    registry: Arc<ShutdownRegistry>,
    id: u64,
}

impl Read for RegisteredUnixStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.read(buf)
    }
}

impl Write for RegisteredUnixStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl DeadlineIo for RegisteredUnixStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.stream.set_read_timeout(dur)
    }

    fn set_write_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.stream.set_write_timeout(dur)
    }
}

impl Drop for RegisteredUnixStream {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(Shutdown::Both);
        self.registry.unregister(self.id);
    }
}

pub(super) struct UdsUnlinkGuard {
    pub(super) path: PathBuf,
}

impl Drop for UdsUnlinkGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if meta.file_type().is_socket() {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

struct WorkQueueState {
    closed: bool,
    busy: usize,
    items: VecDeque<RegisteredUnixStream>,
}

pub(super) struct WorkQueue {
    state: Mutex<WorkQueueState>,
    cv: Condvar,
}

pub(super) enum EnqueueResult {
    Queued,
    Full(RegisteredUnixStream),
    Closed,
}

impl WorkQueue {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(WorkQueueState {
                closed: false,
                busy: 0,
                items: VecDeque::with_capacity(MAX_STREAMS),
            }),
            cv: Condvar::new(),
        }
    }

    pub(super) fn try_enqueue(&self, stream: RegisteredUnixStream) -> EnqueueResult {
        let mut st = lock_unpoisoned(&self.state);
        if st.closed {
            drop(st);
            drop(stream);
            return EnqueueResult::Closed;
        }
        if st.busy + st.items.len() >= MAX_STREAMS {
            return EnqueueResult::Full(stream);
        }
        st.items.push_back(stream);
        self.cv.notify_one();
        EnqueueResult::Queued
    }

    pub(super) fn pop(&self) -> Option<RegisteredUnixStream> {
        let mut st = lock_unpoisoned(&self.state);
        loop {
            if st.closed {
                return None;
            }
            if let Some(item) = st.items.pop_front() {
                st.busy += 1;
                return Some(item);
            }
            st = self.cv.wait(st).unwrap_or_else(|err| err.into_inner());
        }
    }

    fn finish_one(&self) {
        let mut st = lock_unpoisoned(&self.state);
        st.busy = st.busy.saturating_sub(1);
    }

    pub(super) fn close(&self) {
        let drained = {
            let mut st = lock_unpoisoned(&self.state);
            st.closed = true;
            let items = std::mem::take(&mut st.items);
            self.cv.notify_all();
            items
        };
        drop(drained);
    }
}

pub(super) struct BusyGuard<'a> {
    pub(super) queue: &'a WorkQueue,
}

impl Drop for BusyGuard<'_> {
    fn drop(&mut self) {
        self.queue.finish_one();
    }
}

pub(super) struct AcceptWake {
    state: Mutex<bool>,
    cv: Condvar,
}

impl AcceptWake {
    pub(super) fn new() -> Self {
        Self {
            state: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    pub(super) fn notify(&self) {
        let mut notified = lock_unpoisoned(&self.state);
        *notified = true;
        self.cv.notify_all();
    }

    pub(super) fn wait_for(&self, dur: Duration) {
        if dur.is_zero() {
            return;
        }
        let mut notified = lock_unpoisoned(&self.state);
        if !*notified {
            let (guard, _) = self
                .cv
                .wait_timeout(notified, dur)
                .unwrap_or_else(|err| err.into_inner());
            notified = guard;
        }
        *notified = false;
    }
}
