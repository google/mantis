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

//! Streaming tracker detecting complete `HTTP/1.1` `4xx`/`5xx` responses with
//! an exact `Content-Length` body on `guest_uds`.

const MAX_TRACKED_HEADER_BYTES: usize = 16_384;

#[derive(Debug)]
enum EarlyErrorState {
    ReadingHead(Vec<u8>),
    ReadingBody { expected: u64, received: u64 },
    Ineligible,
}

/// Tracks whether bytes read from `guest_uds` form a single complete `HTTP/1.1`
/// `4xx`/`5xx` response whose `Content-Length` body has been received in full.
///
/// Only such complete early-error responses may map a trailing `ConnectionReset`
/// to `FIN`; `2xx` (including close-delimited SSE), chunked, headerless,
/// truncated, or overlong responses remain ineligible and map to `RST`.
#[derive(Debug)]
pub struct EarlyErrorResponseTracker {
    state: EarlyErrorState,
}

impl Default for EarlyErrorResponseTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl EarlyErrorResponseTracker {
    pub fn new() -> Self {
        Self {
            state: EarlyErrorState::ReadingHead(Vec::new()),
        }
    }

    pub fn feed(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        match &mut self.state {
            EarlyErrorState::Ineligible => {}
            EarlyErrorState::ReadingHead(buf) => {
                let take = chunk
                    .len()
                    .min(MAX_TRACKED_HEADER_BYTES.saturating_sub(buf.len()));
                buf.extend_from_slice(&chunk[..take]);
                let rest_len = (chunk.len() - take) as u64;
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let body_in_buf = (buf.len() - (pos + 4)) as u64;
                    let received = body_in_buf.saturating_add(rest_len);
                    let next = match parse_early_error_content_length(&buf[..pos]) {
                        Some(expected) if received <= expected => {
                            EarlyErrorState::ReadingBody { expected, received }
                        }
                        _ => EarlyErrorState::Ineligible,
                    };
                    self.state = next;
                } else if buf.len() >= MAX_TRACKED_HEADER_BYTES {
                    self.state = EarlyErrorState::Ineligible;
                }
            }
            EarlyErrorState::ReadingBody { expected, received } => {
                match received.checked_add(chunk.len() as u64) {
                    Some(next) if next <= *expected => *received = next,
                    _ => self.state = EarlyErrorState::Ineligible,
                }
            }
        }
    }

    pub fn is_complete_error_response(&self) -> bool {
        matches!(
            self.state,
            EarlyErrorState::ReadingBody { expected, received } if received == expected
        )
    }
}

fn parse_early_error_content_length(head: &[u8]) -> Option<u64> {
    if !head.is_ascii() {
        return None;
    }
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    if status_line.contains('\r') || status_line.contains('\n') {
        return None;
    }
    let rest = status_line.strip_prefix("HTTP/1.1 ")?;
    let rest_bytes = rest.as_bytes();
    if rest_bytes.len() < 4 || rest_bytes[3] != b' ' {
        return None;
    }
    if !rest_bytes[..3].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let status: u16 = rest[..3].parse().ok()?;
    if !(400..=599).contains(&status) {
        return None;
    }

    let mut content_length: Option<u64> = None;
    for line in lines {
        if line.is_empty() || line.contains('\r') || line.contains('\n') {
            return None;
        }
        let (name, raw_val) = line.split_once(':')?;
        if name.is_empty() || name.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return None;
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return None;
            }
            let val = raw_val.trim_matches(|c| c == ' ' || c == '\t');
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            content_length = Some(val.parse::<u64>().ok()?);
        }
    }
    content_length
}
