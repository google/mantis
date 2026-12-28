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

//! Pure-`std` OS transport shell for `mantis-gatekeeper`.
//!
//! Wraps the Verus-verified `gatekeeper_core` crate with Unix-domain socket
//! I/O, bounded deadlines, serialized atomic `ledger.json` flushes, bounded
//! `proxy_audit.jsonl` logging, and the `stdin`/`stdout` control protocol.
//! Contains zero credentials, upstream URLs, or third-party dependencies.

#![forbid(unsafe_code)]

pub mod config;
pub mod fwd_proto;
pub mod transport_trusted;

/// Clean shutdown after `STOPPED\n` has been flushed to stdout.
pub const EXIT_OK: u8 = 0;
/// Startup, CLI argument, or configuration error (no `STOPPED`).
pub const EXIT_STARTUP_ERROR: u8 = 1;
/// Final `ledger.json` flush failure or fatal runtime error (no `STOPPED`).
pub const EXIT_RUNTIME_ERROR: u8 = 2;
