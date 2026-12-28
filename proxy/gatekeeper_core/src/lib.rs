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

//! Verus-verified policy core for `mantis-gatekeeper`.
//!
//! All executable and proof functions live inside `verus!` blocks with zero
//! `unsafe` code, zero runtime dependencies beyond `std` and the Verus ghost
//! crates, and all tests placed in `tests/`.

#![forbid(unsafe_code)]

pub mod framing;
pub mod gate;
pub mod gemini;
pub mod json;
pub mod ledger;
pub mod response_sanitizer;
pub mod specs;
pub mod witnesses;
