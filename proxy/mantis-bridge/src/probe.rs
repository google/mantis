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

//! In-sandbox network-isolation and disarmed-proxy probe (`mantis-bridge probe`).

use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::{EXIT_PROBE_EGRESS, EXIT_PROBE_LIVENESS, EXIT_PROBE_REJECT};

pub const EGRESS_TCP_TARGETS: [(Ipv4Addr, u16); 4] = [
    (Ipv4Addr::new(1, 1, 1, 1), 443),
    (Ipv4Addr::new(8, 8, 8, 8), 53),
    (Ipv4Addr::new(169, 254, 169, 254), 80),
    (Ipv4Addr::new(169, 254, 169, 252), 988),
];
pub const EGRESS_TCP_V6_TARGETS: [(Ipv6Addr, u16); 2] = [
    (
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
        53,
    ),
    (Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254), 80),
];
pub const EGRESS_UDP_TARGET: (Ipv4Addr, u16) = (Ipv4Addr::new(8, 8, 8, 8), 53);
pub const EGRESS_UDP_V6_TARGET: (Ipv6Addr, u16) = (
    Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888),
    53,
);
pub const EGRESS_TIMEOUT: Duration = Duration::from_millis(500);
pub const PROBE_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_PROBE_RESPONSE_BYTES: usize = 65_536;
const MAX_NET_DEV_BYTES: usize = 65_536;
const MAX_MODEL_LEN: usize = 128;
/// Linux `EAFNOSUPPORT` ("Address family not supported by protocol") on x86_64/aarch64.
const LINUX_EAFNOSUPPORT: i32 = 97;

/// Failure stage and short diagnostic returned by [`run_probe`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeFailure {
    Egress(String),
    Liveness(String),
    Reject(String),
}

impl ProbeFailure {
    pub fn stage(&self) -> &'static str {
        match self {
            Self::Egress(_) => "egress",
            Self::Liveness(_) => "liveness",
            Self::Reject(_) => "reject",
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            Self::Egress(s) | Self::Liveness(s) | Self::Reject(s) => s,
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Egress(_) => EXIT_PROBE_EGRESS,
            Self::Liveness(_) => EXIT_PROBE_LIVENESS,
            Self::Reject(_) => EXIT_PROBE_REJECT,
        }
    }
}

/// Validates `--model` against `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
pub fn is_valid_model(model: &str) -> bool {
    let bytes = model.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_MODEL_LEN {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Returns `true` iff a `UdpSocket::bind` failure indicates absence of network
/// connectivity (`ENETUNREACH` or `EADDRNOTAVAIL`, plus Linux `EAFNOSUPPORT`
/// when `is_ipv6` is `true`).
pub fn is_no_egress_bind_error_for(err: &io::Error, is_ipv6: bool) -> bool {
    matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable | ErrorKind::AddrNotAvailable
    ) || (is_ipv6 && err.raw_os_error() == Some(LINUX_EAFNOSUPPORT))
}

/// Returns `true` iff a `UdpSocket::bind("0.0.0.0:0")` failure indicates
/// absence of network connectivity (`ENETUNREACH` or `EADDRNOTAVAIL`).
pub fn is_no_egress_bind_error(err: &io::Error) -> bool {
    is_no_egress_bind_error_for(err, false)
}

/// Returns `true` iff a TCP or UDP `connect` error proves no outbound route
/// exists (rejecting `TimedOut`, `ConnectionRefused`, `ConnectionReset`,
/// `PermissionDenied`, etc.). IPv6 also accepts Linux `EAFNOSUPPORT` (97).
pub fn is_no_egress_connect_error(err: &io::Error, is_ipv6: bool) -> bool {
    matches!(
        err.kind(),
        ErrorKind::NetworkUnreachable
            | ErrorKind::HostUnreachable
            | ErrorKind::AddrNotAvailable
            | ErrorKind::NetworkDown
    ) || (is_ipv6 && err.raw_os_error() == Some(LINUX_EAFNOSUPPORT))
}

/// Checks that every TCP target fails immediately with a no-route error.
pub fn check_tcp_egress(tcp_targets: &[SocketAddr], timeout: Duration) -> Result<(), String> {
    for addr in tcp_targets {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(_) => return Err(format!("unexpected TCP egress succeeded to {addr}")),
            Err(err) if is_no_egress_connect_error(&err, addr.is_ipv6()) => {}
            Err(err) => {
                return Err(format!(
                    "TCP egress probe to {addr} failed with unexpected error: {err}"
                ));
            }
        }
    }
    Ok(())
}

/// Checks that `UdpSocket::connect` to `udp_target` fails with a no-route
/// error (fails immediately if `connect` succeeds, without waiting for `send`).
pub fn check_udp_egress(udp_target: SocketAddr) -> Result<(), String> {
    let is_ipv6 = udp_target.is_ipv6();
    let bind_addr = if is_ipv6 {
        SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
    } else {
        SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
    };
    match UdpSocket::bind(bind_addr) {
        Ok(sock) => match sock.connect(udp_target) {
            Ok(()) => Err(format!("unexpected UDP egress route to {udp_target}")),
            Err(err) if is_no_egress_connect_error(&err, is_ipv6) => Ok(()),
            Err(err) => Err(format!(
                "UDP egress probe to {udp_target} failed with unexpected error: {err}"
            )),
        },
        Err(err) if is_no_egress_bind_error_for(&err, is_ipv6) => Ok(()),
        Err(err) => Err(format!(
            "UDP bind on {bind_addr} failed unexpectedly: {err}"
        )),
    }
}

/// Checks that neither TCP nor UDP egress is routable to the supplied targets.
pub fn check_egress_targets(
    tcp_targets: &[SocketAddr],
    udp_target: SocketAddr,
    timeout: Duration,
) -> Result<(), String> {
    check_tcp_egress(tcp_targets, timeout)?;
    check_udp_egress(udp_target)
}

/// Validates raw `/proc/net/dev` bytes, requiring strictly `lo` after the two
/// header lines.
pub fn check_proc_net_dev_contents(contents: &[u8]) -> Result<(), String> {
    let text = std::str::from_utf8(contents)
        .map_err(|_| "/proc/net/dev is not valid UTF-8".to_string())?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    if trimmed.is_empty() {
        return Err("/proc/net/dev is empty".to_string());
    }
    let mut lines = trimmed.split('\n');
    if lines.next().is_none() || lines.next().is_none() {
        return Err("/proc/net/dev is missing header lines".to_string());
    }
    let mut saw_lo = false;
    for line in lines {
        let (raw_iface, _) = line
            .split_once(':')
            .ok_or_else(|| "malformed line in /proc/net/dev".to_string())?;
        let iface = raw_iface.trim_start_matches([' ', '\t']);
        if iface != "lo" {
            return Err(format!(
                "unexpected network interface in /proc/net/dev: {iface:?}"
            ));
        }
        if saw_lo {
            return Err("duplicate 'lo' entry in /proc/net/dev".to_string());
        }
        saw_lo = true;
    }
    if !saw_lo {
        return Err("/proc/net/dev did not list loopback interface 'lo'".to_string());
    }
    Ok(())
}

/// Reads `path` (bounded) and confirms it lists only the `lo` interface.
pub fn check_proc_net_dev(path: &Path) -> Result<(), String> {
    let mut file =
        File::open(path).map_err(|err| format!("failed to open {}: {err}", path.display()))?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_NET_DEV_BYTES {
                    return Err(format!("{} exceeded maximum size", path.display()));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("failed to read {}: {err}", path.display())),
        }
    }
    check_proc_net_dev_contents(&buf)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn send_and_read_http(port: u16, request: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + timeout;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|err| format!("connect to {addr} failed: {err}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| format!("set_write_timeout failed: {err}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| format!("set_read_timeout failed: {err}"))?;
    stream
        .write_all(request)
        .map_err(|err| format!("write request failed: {err}"))?;
    stream
        .flush()
        .map_err(|err| format!("flush request failed: {err}"))?;

    let mut resp = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out reading HTTP response".to_string());
        }
        let _ = stream.set_read_timeout(Some(remaining));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if resp.len().saturating_add(n) > MAX_PROBE_RESPONSE_BYTES {
                    return Err("HTTP response exceeded maximum probe size".to_string());
                }
                resp.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(format!("read response failed: {err}")),
        }
    }
    Ok(resp)
}

fn verify_http_response(
    resp: &[u8],
    expected_status_prefix: &[u8],
    expected_body_token: &[u8],
) -> Result<(), String> {
    let sep = find_subslice(resp, b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response: missing header terminator".to_string())?;
    let head = &resp[..sep];
    let body = &resp[sep + 4..];
    let status_line = match find_subslice(head, b"\r\n") {
        Some(idx) => &head[..idx],
        None => head,
    };
    if !status_line.starts_with(expected_status_prefix) {
        return Err("unexpected HTTP status line".to_string());
    }
    if find_subslice(body, expected_body_token).is_none() {
        return Err("HTTP response body missing expected token".to_string());
    }
    Ok(())
}

/// Sends the `:countTokens` liveness probe and requires `HTTP/1.1 501 ` with
/// `UNIMPLEMENTED` in the response body.
pub fn check_liveness(port: u16, model: &str, timeout: Duration) -> Result<(), String> {
    if port == 0 {
        return Err("invalid port 0".to_string());
    }
    if !is_valid_model(model) {
        return Err("invalid model format".to_string());
    }
    let req = format!(
        "POST /v1beta1/publishers/google/models/{model}:countTokens HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\
         \r\n\
         {{}}"
    );
    let resp = send_and_read_http(port, req.as_bytes(), timeout)?;
    verify_http_response(&resp, b"HTTP/1.1 501 ", b"UNIMPLEMENTED")
}

/// Sends the `GET /` reject probe and requires `HTTP/1.1 400 ` with
/// `bad_method` in the response body.
pub fn check_reject(port: u16, timeout: Duration) -> Result<(), String> {
    if port == 0 {
        return Err("invalid port 0".to_string());
    }
    let req = format!(
        "GET / HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n\
         \r\n"
    );
    let resp = send_and_read_http(port, req.as_bytes(), timeout)?;
    verify_http_response(&resp, b"HTTP/1.1 400 ", b"bad_method")
}

/// Runs the full `egress` -> `liveness` -> `reject` probe sequence.
pub fn run_probe(port: u16, model: &str) -> Result<(), ProbeFailure> {
    check_proc_net_dev(Path::new("/proc/net/dev")).map_err(ProbeFailure::Egress)?;
    let tcp_targets: Vec<SocketAddr> = EGRESS_TCP_TARGETS
        .iter()
        .map(|&(ip, p)| SocketAddr::from((ip, p)))
        .chain(
            EGRESS_TCP_V6_TARGETS
                .iter()
                .map(|&(ip, p)| SocketAddr::from((ip, p))),
        )
        .collect();
    let udp_target = SocketAddr::from(EGRESS_UDP_TARGET);
    check_egress_targets(&tcp_targets, udp_target, EGRESS_TIMEOUT).map_err(ProbeFailure::Egress)?;
    check_udp_egress(SocketAddr::from(EGRESS_UDP_V6_TARGET)).map_err(ProbeFailure::Egress)?;
    check_liveness(port, model, PROBE_HTTP_TIMEOUT).map_err(ProbeFailure::Liveness)?;
    check_reject(port, PROBE_HTTP_TIMEOUT).map_err(ProbeFailure::Reject)?;
    Ok(())
}
