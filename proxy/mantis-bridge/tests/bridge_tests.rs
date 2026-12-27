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

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Cursor, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mantis_bridge::export_out::{
    export_out, export_out_with_limits, is_valid_guest_id, is_valid_poc_segment, ExportLimits,
    FLAG_EXEC, MAGIC as OUT_MAGIC, MAX_OUT_FILE_BYTES, MAX_OUT_MEMBERS, MAX_OUT_NAME_BYTES,
    MAX_OUT_STREAM_BYTES, MAX_OUT_STREAM_OVERHEAD_BYTES, MAX_OUT_TOTAL_BYTES, SKIP_DISALLOWED_NAME,
    SKIP_FIFO, SKIP_HARDLINK, SKIP_OUT_OF_LAYOUT, SKIP_SOCKET, SKIP_SYMLINK, TAG_END, TAG_FILE,
    TAG_SKIP,
};
use mantis_bridge::mux::{
    encode_header, read_frame, run_guest_with_io, run_host_with_connector, run_host_with_io,
    validate_uds_path, write_frame, EarlyErrorResponseTracker, Frame, FrameKind, MuxConfig,
    MuxError, WatchdogAction, DEFAULT_GUEST_PORT, DISCARD_MAX_BYTES, DISCARD_TIMEOUT_MS,
    ENQUEUE_TIMEOUT_MS, FRAME_DATA, FRAME_FIN, FRAME_OPEN, FRAME_RST, HEADER_LEN,
    MAX_CONTROL_FRAMES, MAX_FRAME_BYTES, MAX_STREAMS, MAX_STREAM_QUEUE_BYTES,
    MAX_STREAM_QUEUE_FRAMES, MAX_WRITER_QUEUE_FRAMES, PIPE_WRITE_TIMEOUT_MS, STDERR_CAP_BYTES,
};
use mantis_bridge::probe::{
    check_egress_targets, check_liveness, check_proc_net_dev, check_proc_net_dev_contents,
    check_reject, check_tcp_egress, check_udp_egress, is_no_egress_bind_error,
    is_no_egress_bind_error_for, is_no_egress_connect_error, is_valid_model, ProbeFailure,
    EGRESS_TCP_V6_TARGETS, EGRESS_UDP_V6_TARGET,
};
use mantis_bridge::scan_uid::{is_vanished_process_error, parse_proc_status, scan_uid_in};
use mantis_bridge::{
    parse_args, CliCommand, EXIT_ABORT, EXIT_ERROR, EXIT_OK, EXIT_PROBE_EGRESS,
    EXIT_PROBE_LIVENESS, EXIT_PROBE_REJECT, EXIT_UID_LIVE,
};

const TEST_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let mut urandom = File::open("/dev/urandom").expect("open /dev/urandom");
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        for _ in 0..16 {
            let mut nonce = [0u8; 8];
            urandom.read_exact(&mut nonce).expect("read /dev/urandom");
            let suffix = u64::from_le_bytes(nonce);
            let path = std::env::temp_dir().join(format!("mb-{tag}-{suffix:016x}"));
            match builder.create(&path) {
                Ok(()) => return Self { path },
                Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("failed to create exclusive temp dir: {err}"),
            }
        }
        panic!("exhausted attempts creating exclusive temp dir");
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct CleanupGuard<F: FnMut()>(F);

impl<F: FnMut()> Drop for CleanupGuard<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

struct CountLatch {
    count: Mutex<usize>,
    cv: Condvar,
}

impl CountLatch {
    fn new() -> Self {
        Self {
            count: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn inc(&self) {
        let mut g = self.count.lock().unwrap_or_else(|e| e.into_inner());
        *g += 1;
        self.cv.notify_all();
    }

    fn wait_for(&self, target: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.count.lock().unwrap_or_else(|e| e.into_inner());
        while *g < target {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            g = self
                .cv
                .wait_timeout(g, rem)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }
}

struct ReleaseFlag {
    released: Mutex<bool>,
    cv: Condvar,
}

impl ReleaseFlag {
    fn new() -> Self {
        Self {
            released: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn release(&self) {
        let mut g = self.released.lock().unwrap_or_else(|e| e.into_inner());
        *g = true;
        self.cv.notify_all();
    }

    fn wait_timeout(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.released.lock().unwrap_or_else(|e| e.into_inner());
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            g = self
                .cv
                .wait_timeout(g, rem)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }
}

struct BlockingGate {
    entered: Mutex<bool>,
    entered_cv: Condvar,
    released: Mutex<bool>,
    released_cv: Condvar,
}

impl BlockingGate {
    fn new() -> Self {
        Self {
            entered: Mutex::new(false),
            entered_cv: Condvar::new(),
            released: Mutex::new(false),
            released_cv: Condvar::new(),
        }
    }

    fn wait_entered(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut g = self.entered.lock().expect("lock entered");
        while !*g {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            g = self.entered_cv.wait_timeout(g, rem).expect("wait").0;
        }
        true
    }

    fn release(&self) {
        let mut g = self.released.lock().expect("lock released");
        *g = true;
        self.released_cv.notify_all();
    }
}

struct BlockingWriter {
    gate: Arc<BlockingGate>,
}

impl Write for BlockingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        {
            let mut e = self.gate.entered.lock().expect("lock entered");
            *e = true;
            self.gate.entered_cv.notify_all();
        }
        let deadline = Instant::now() + TEST_WAIT_TIMEOUT;
        let mut r = self.gate.released.lock().unwrap_or_else(|e| e.into_inner());
        while !*r {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(io::Error::from(ErrorKind::TimedOut));
            }
            r = self
                .gate
                .released_cv
                .wait_timeout(r, rem)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn http_429_response() -> Vec<u8> {
    let body = r#"{"error":{"code":429,"status":"RESOURCE_EXHAUSTED","message":"proxy capacity or budget busy"}}"#;
    format!(
        "HTTP/1.1 429 Too Many Requests\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
    .into_bytes()
}

fn http_200_response() -> Vec<u8> {
    let body = r#"{"ok":true}"#;
    format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    )
    .into_bytes()
}

fn read_http_head(sock: &mut UnixStream) -> (Vec<u8>, usize) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let n = sock.read(&mut tmp).expect("read head");
        assert!(n > 0, "unexpected EOF while reading HTTP header");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let body_already = buf.len() - (pos + 4);
            buf.truncate(pos);
            return (buf, body_already);
        }
        assert!(buf.len() <= 32_768, "header too large");
    }
}

fn parse_content_length(head: &[u8]) -> usize {
    let text = std::str::from_utf8(head).expect("utf8 head");
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                return v.trim().parse::<usize>().expect("valid content-length");
            }
        }
    }
    0
}

fn drain_exact(sock: &mut UnixStream, mut remaining: usize) {
    let mut buf = vec![0u8; MAX_FRAME_BYTES];
    while remaining > 0 {
        let want = remaining.min(buf.len());
        let n = sock.read(&mut buf[..want]).expect("read body");
        assert!(n > 0, "unexpected EOF draining body ({remaining} left)");
        remaining -= n;
    }
}

fn read_all_string(sock: &mut TcpStream) -> String {
    let mut out = Vec::new();
    sock.read_to_end(&mut out).expect("read response");
    String::from_utf8(out).expect("utf8 response")
}

fn read_frame_with_timeout(sock: &mut UnixStream, timeout: Duration) -> Option<Frame> {
    sock.set_read_timeout(Some(timeout))
        .expect("set read timeout");
    read_frame(sock).expect("read frame")
}

fn notify_config() -> (MuxConfig, Arc<AtomicBool>) {
    let flag = Arc::new(AtomicBool::new(false));
    let cfg = MuxConfig {
        watchdog_action: WatchdogAction::Notify(Arc::clone(&flag)),
        ..MuxConfig::default()
    };
    (cfg, flag)
}

#[test]
fn protocol_constants_match_contract() {
    assert_eq!(HEADER_LEN, 9);
    assert_eq!(FRAME_OPEN, 1);
    assert_eq!(FRAME_DATA, 2);
    assert_eq!(FRAME_FIN, 3);
    assert_eq!(FRAME_RST, 4);
    assert_eq!(DEFAULT_GUEST_PORT, 18080);
    assert_eq!(MAX_FRAME_BYTES, 65_536);
    assert_eq!(MAX_STREAMS, 16);
    assert_eq!(MAX_STREAM_QUEUE_BYTES, 1_048_576);
    assert_eq!(MAX_STREAM_QUEUE_FRAMES, 256);
    assert_eq!(MAX_WRITER_QUEUE_FRAMES, 512);
    assert_eq!(MAX_CONTROL_FRAMES, 65_536);
    assert_eq!(DISCARD_MAX_BYTES, 16_777_216);
    assert_eq!(DISCARD_TIMEOUT_MS, 5_000);
    assert_eq!(ENQUEUE_TIMEOUT_MS, 1_000);
    assert_eq!(PIPE_WRITE_TIMEOUT_MS, 30_000);
    assert_eq!(STDERR_CAP_BYTES, 65_536);
    assert_eq!(EXIT_OK, 0);
    assert_eq!(EXIT_ERROR, 1);
    assert_eq!(EXIT_ABORT, 2);
    assert_eq!(EXIT_UID_LIVE, 10);
    assert_eq!(EXIT_PROBE_EGRESS, 11);
    assert_eq!(EXIT_PROBE_LIVENESS, 12);
    assert_eq!(EXIT_PROBE_REJECT, 13);
}

#[test]
fn cli_parsing_valid_and_invalid() {
    assert_eq!(
        parse_args(["guest", "--port", "18080"]).unwrap(),
        CliCommand::Guest {
            port: 18080,
            write_timeout_ms: PIPE_WRITE_TIMEOUT_MS,
        }
    );
    assert_eq!(
        parse_args(["guest", "--port", "1", "--write-timeout-ms", "250"]).unwrap(),
        CliCommand::Guest {
            port: 1,
            write_timeout_ms: 250,
        }
    );
    assert_eq!(
        parse_args(["host", "--uds", "/tmp/guest.sock"]).unwrap(),
        CliCommand::Host {
            uds: PathBuf::from("/tmp/guest.sock"),
            write_timeout_ms: PIPE_WRITE_TIMEOUT_MS,
        }
    );
    assert_eq!(
        parse_args(["probe", "--port", "18080", "--model", "gemini-4-hydrogen"]).unwrap(),
        CliCommand::Probe {
            port: 18080,
            model: "gemini-4-hydrogen".to_string(),
        }
    );
    assert_eq!(
        parse_args(["scan-uid", "1000"]).unwrap(),
        CliCommand::ScanUid { uid: 1000 }
    );
    assert_eq!(
        parse_args(["export-out", "/out"]).unwrap(),
        CliCommand::ExportOut {
            dir: PathBuf::from("/out"),
        }
    );

    let bad: &[&[&str]] = &[
        &[],
        &["unknown"],
        &["guest"],
        &["guest", "--port", "0"],
        &["guest", "--port", "+80"],
        &["guest", "--port", "65536"],
        &["guest", "--port", "80", "--port", "81"],
        &["guest", "--port", "80", "--write-timeout-ms", "0"],
        &["guest", "--port", "80", "--extra"],
        &["host"],
        &["host", "--uds", ""],
        &["host", "--uds", "/tmp/a\0b"],
        &["probe", "--port", "80"],
        &["probe", "--port", "80", "--model", "-bad"],
        &["probe", "--port", "80", "--model", "a/b"],
        &["scan-uid"],
        &["scan-uid", "-1"],
        &["scan-uid", "+1000"],
        &["scan-uid", "1000", "2000"],
        &["export-out"],
        &["export-out", ""],
        &["export-out", "out"],
        &["export-out", "-out"],
        &["export-out", "/out/"],
        &["export-out", "/out\0x"],
        &["export-out", "/out", "/extra"],
    ];
    for argv in bad {
        assert!(parse_args(*argv).is_err(), "expected error for {argv:?}");
    }
}

#[test]
fn frame_codec_roundtrip_and_rejections() {
    let mut wire = Vec::new();
    let max_payload = vec![0xAB; MAX_FRAME_BYTES];
    write_frame(&mut wire, &Frame::open(1)).unwrap();
    write_frame(&mut wire, &Frame::data(1, max_payload.clone())).unwrap();
    write_frame(&mut wire, &Frame::fin(1)).unwrap();
    write_frame(&mut wire, &Frame::rst(2)).unwrap();

    let mut cur = Cursor::new(wire);
    assert_eq!(read_frame(&mut cur).unwrap(), Some(Frame::open(1)));
    assert_eq!(
        read_frame(&mut cur).unwrap(),
        Some(Frame::data(1, max_payload))
    );
    assert_eq!(read_frame(&mut cur).unwrap(), Some(Frame::fin(1)));
    assert_eq!(read_frame(&mut cur).unwrap(), Some(Frame::rst(2)));
    assert_eq!(read_frame(&mut cur).unwrap(), None);

    // Bad headers and truncations.
    let mut truncated_payload = encode_header(1, FRAME_DATA, 4).to_vec();
    truncated_payload.extend_from_slice(b"ab");
    let cases: Vec<Vec<u8>> = vec![
        vec![0, 0, 0, 1],                         // truncated header
        encode_header(0, FRAME_OPEN, 0).to_vec(), // stream_id == 0
        encode_header(1, 0, 0).to_vec(),          // unknown type 0
        encode_header(1, 5, 0).to_vec(),          // unknown type 5
        encode_header(1, FRAME_OPEN, 1).to_vec(), // OPEN len != 0
        encode_header(1, FRAME_FIN, 1).to_vec(),  // FIN len != 0
        encode_header(1, FRAME_RST, 1).to_vec(),  // RST len != 0
        encode_header(1, FRAME_DATA, 0).to_vec(), // DATA len == 0
        encode_header(1, FRAME_DATA, (MAX_FRAME_BYTES + 1) as u32).to_vec(), // > 64 KiB
        truncated_payload,
    ];
    for raw in cases {
        let mut c = Cursor::new(raw);
        assert!(matches!(read_frame(&mut c), Err(MuxError::Protocol(_))));
    }
}

#[test]
fn host_rejects_reused_id_unopened_data_and_data_after_fin() {
    let td = TempDir::new("proto");
    let sock_path = td.path().join("g.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut held = Vec::new();
        for conn in listener.incoming() {
            if stop_c.load(Ordering::Acquire) {
                break;
            }
            if let Ok(s) = conn {
                held.push(s);
            }
        }
    });

    // Reused stream_id (equal).
    let mut w = Vec::new();
    write_frame(&mut w, &Frame::open(2)).unwrap();
    write_frame(&mut w, &Frame::open(2)).unwrap();
    let (cfg, _) = notify_config();
    assert!(matches!(
        run_host_with_io(sock_path.clone(), Cursor::new(w), io::sink(), cfg),
        Err(MuxError::Protocol(_))
    ));

    // Non-monotonic stream_id (lower).
    let mut w = Vec::new();
    write_frame(&mut w, &Frame::open(5)).unwrap();
    write_frame(&mut w, &Frame::open(3)).unwrap();
    let (cfg, _) = notify_config();
    assert!(matches!(
        run_host_with_io(sock_path.clone(), Cursor::new(w), io::sink(), cfg),
        Err(MuxError::Protocol(_))
    ));

    // DATA on unopened stream.
    let mut w = Vec::new();
    write_frame(&mut w, &Frame::data(1, b"hi".to_vec())).unwrap();
    let (cfg, _) = notify_config();
    assert!(matches!(
        run_host_with_io(sock_path.clone(), Cursor::new(w), io::sink(), cfg),
        Err(MuxError::Protocol(_))
    ));

    // DATA after peer FIN.
    let mut w = Vec::new();
    write_frame(&mut w, &Frame::open(1)).unwrap();
    write_frame(&mut w, &Frame::fin(1)).unwrap();
    write_frame(&mut w, &Frame::data(1, b"late".to_vec())).unwrap();
    let (cfg, _) = notify_config();
    assert!(matches!(
        run_host_with_io(sock_path.clone(), Cursor::new(w), io::sink(), cfg),
        Err(MuxError::Protocol(_))
    ));

    // Inbound control frame limit.
    let mut w = Vec::new();
    write_frame(&mut w, &Frame::open(1)).unwrap();
    write_frame(&mut w, &Frame::rst(1)).unwrap();
    write_frame(&mut w, &Frame::open(2)).unwrap();
    let (mut cfg, _) = notify_config();
    cfg.max_control_frames = 2;
    assert_eq!(
        run_host_with_io(sock_path.clone(), Cursor::new(w), io::sink(), cfg),
        Err(MuxError::ControlLimit)
    );

    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    let _ = srv.join();
}

#[test]
fn guest_rejects_open_from_host() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut w = Vec::new();
    write_frame(&mut w, &Frame::open(1)).unwrap();
    let (cfg, _) = notify_config();
    assert!(matches!(
        run_guest_with_io(listener, Cursor::new(w), io::sink(), cfg),
        Err(MuxError::Protocol(_))
    ));
}

#[test]
fn host_dual_fin_closes_and_rejects_later_data() {
    let td = TempDir::new("dualfin");
    let sock_path = td.path().join("g.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"ping");
        s.write_all(b"pong").unwrap();
    });

    let (mut in_w, in_r) = UnixStream::pair().unwrap();
    let (out_w, mut out_r) = UnixStream::pair().unwrap();
    let (cfg, _) = notify_config();
    let host = thread::spawn(move || run_host_with_io(sock_path, in_r, out_w, cfg));

    write_frame(&mut in_w, &Frame::open(1)).unwrap();
    write_frame(&mut in_w, &Frame::data(1, b"ping".to_vec())).unwrap();
    write_frame(&mut in_w, &Frame::fin(1)).unwrap();

    let mut got = Vec::new();
    loop {
        let f = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
        assert_eq!(f.stream_id, 1);
        match f.kind {
            FrameKind::Data => got.extend_from_slice(&f.payload),
            FrameKind::Fin => break,
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    assert_eq!(got, b"pong");

    // Sending DATA on the now-closed stream aborts.
    write_frame(&mut in_w, &Frame::data(1, b"again".to_vec())).unwrap();
    assert!(matches!(host.join().unwrap(), Err(MuxError::Protocol(_))));
    srv.join().unwrap();
}

#[test]
fn mux_four_16mib_plus_fifth_16mib_gets_429() {
    const BODY_16M: usize = 16 * 1024 * 1024;
    let td = TempDir::new("4x16");
    assert_eq!(
        fs::symlink_metadata(td.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let sock_path = td.path().join("g.sock");
    let uds_listener = UnixListener::bind(&sock_path).unwrap();
    uds_listener.set_nonblocking(true).unwrap();

    let admitted = Arc::new(CountLatch::new());
    let release_four = Arc::new(ReleaseFlag::new());
    let conn_idx = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let srv_stop = Arc::clone(&stop);
    let srv_admitted = Arc::clone(&admitted);
    let srv_release = Arc::clone(&release_four);
    let srv_idx = Arc::clone(&conn_idx);
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !srv_stop.load(Ordering::Acquire) {
            let mut sock = match uds_listener.accept() {
                Ok((s, _)) => s,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => panic!("accept uds failed: {err}"),
            };
            sock.set_nonblocking(false).unwrap();
            sock.set_read_timeout(Some(TEST_WAIT_TIMEOUT)).unwrap();
            sock.set_write_timeout(Some(TEST_WAIT_TIMEOUT)).unwrap();
            let idx = srv_idx.fetch_add(1, Ordering::SeqCst);
            let adm = Arc::clone(&srv_admitted);
            let rel = Arc::clone(&srv_release);
            workers.push(thread::spawn(move || {
                let (head, already) = read_http_head(&mut sock);
                let cl = parse_content_length(&head);
                if idx < 4 {
                    // Signal admission without stalling body reads (avoids
                    // artificial head-of-line blocking before peers open).
                    adm.inc();
                    drain_exact(&mut sock, cl.saturating_sub(already));
                    assert!(
                        rel.wait_timeout(TEST_WAIT_TIMEOUT),
                        "timed out waiting to release stream {idx}"
                    );
                    sock.write_all(&http_200_response()).unwrap();
                } else {
                    // 5th stream: respond 429 and close immediately without reading body.
                    sock.write_all(&http_429_response()).unwrap();
                    let _ = sock.flush();
                }
            }));
        }
        for w in workers {
            w.join().unwrap();
        }
    });

    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let guest_addr = tcp_listener.local_addr().unwrap();
    let (g2h_w, g2h_r) = UnixStream::pair().unwrap();
    let (h2g_w, h2g_r) = UnixStream::pair().unwrap();
    let g2h_ctrl = g2h_w.try_clone().unwrap();
    let h2g_ctrl = h2g_w.try_clone().unwrap();
    let g2h_guard = g2h_ctrl.try_clone().unwrap();
    let h2g_guard = h2g_ctrl.try_clone().unwrap();
    let rel_guard = Arc::clone(&release_four);
    let stop_guard = Arc::clone(&stop);
    let _cleanup = CleanupGuard(move || {
        rel_guard.release();
        stop_guard.store(true, Ordering::Release);
        let _ = h2g_guard.shutdown(Shutdown::Both);
        let _ = g2h_guard.shutdown(Shutdown::Both);
    });

    let (g_cfg, g_flag) = notify_config();
    let (h_cfg, h_flag) = notify_config();
    let guest_t = thread::spawn(move || run_guest_with_io(tcp_listener, h2g_r, g2h_w, g_cfg));
    let host_sock = sock_path.clone();
    let host_t = thread::spawn(move || run_host_with_io(host_sock, g2h_r, h2g_w, h_cfg));

    let send_16m = |addr: SocketAddr| -> String {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(TEST_WAIT_TIMEOUT)).unwrap();
        c.set_write_timeout(Some(TEST_WAIT_TIMEOUT)).unwrap();
        let hdr = format!(
            "POST /v1beta1/test HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {BODY_16M}\r\nConnection: close\r\n\r\n"
        );
        c.write_all(hdr.as_bytes()).unwrap();
        let chunk = vec![b'a'; MAX_FRAME_BYTES];
        for _ in 0..(BODY_16M / MAX_FRAME_BYTES) {
            c.write_all(&chunk).unwrap();
        }
        let _ = c.shutdown(Shutdown::Write);
        read_all_string(&mut c)
    };

    let mut four = Vec::new();
    for _ in 0..4 {
        four.push(thread::spawn(move || send_16m(guest_addr)));
    }
    assert!(
        admitted.wait_for(4, Duration::from_secs(15)),
        "timed out waiting for 4 streams to be admitted"
    );

    let fifth_resp = send_16m(guest_addr);
    assert!(
        fifth_resp.starts_with("HTTP/1.1 429 "),
        "expected 429, got: {fifth_resp:?}"
    );
    assert!(fifth_resp.contains("RESOURCE_EXHAUSTED"));

    release_four.release();
    for t in four {
        let resp = t.join().unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 "), "got: {resp:?}");
    }

    let _ = h2g_ctrl.shutdown(Shutdown::Write);
    assert_eq!(guest_t.join().unwrap(), Ok(()));
    let _ = g2h_ctrl.shutdown(Shutdown::Write);
    assert_eq!(host_t.join().unwrap(), Ok(()));
    assert!(!g_flag.load(Ordering::Acquire));
    assert!(!h_flag.load(Ordering::Acquire));

    stop.store(true, Ordering::Release);
    srv.join().unwrap();
}

#[test]
fn mux_ninth_stream_gets_429_while_eight_held() {
    let td = TempDir::new("9th");
    let sock_path = td.path().join("g.sock");
    let uds_listener = UnixListener::bind(&sock_path).unwrap();
    uds_listener.set_nonblocking(true).unwrap();

    let eight_held = Arc::new(CountLatch::new());
    let release = Arc::new(ReleaseFlag::new());
    let idx = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let (s_stop, s_held, s_rel, s_idx) = (
        Arc::clone(&stop),
        Arc::clone(&eight_held),
        Arc::clone(&release),
        Arc::clone(&idx),
    );
    let srv = thread::spawn(move || {
        let mut workers = Vec::new();
        while !s_stop.load(Ordering::Acquire) {
            let mut sock = match uds_listener.accept() {
                Ok((s, _)) => s,
                Err(err) if err.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => panic!("accept uds failed: {err}"),
            };
            sock.set_nonblocking(false).unwrap();
            sock.set_read_timeout(Some(TEST_WAIT_TIMEOUT)).unwrap();
            sock.set_write_timeout(Some(TEST_WAIT_TIMEOUT)).unwrap();
            let n = s_idx.fetch_add(1, Ordering::SeqCst);
            let held = Arc::clone(&s_held);
            let r = Arc::clone(&s_rel);
            workers.push(thread::spawn(move || {
                let (head, already) = read_http_head(&mut sock);
                let cl = parse_content_length(&head);
                if n < 8 {
                    drain_exact(&mut sock, cl.saturating_sub(already));
                    held.inc();
                    assert!(
                        r.wait_timeout(TEST_WAIT_TIMEOUT),
                        "timed out waiting to release stream {n}"
                    );
                    sock.write_all(&http_200_response()).unwrap();
                } else {
                    sock.write_all(&http_429_response()).unwrap();
                }
            }));
        }
        for w in workers {
            w.join().unwrap();
        }
    });

    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let guest_addr = tcp_listener.local_addr().unwrap();
    let (g2h_w, g2h_r) = UnixStream::pair().unwrap();
    let (h2g_w, h2g_r) = UnixStream::pair().unwrap();
    let g2h_ctrl = g2h_w.try_clone().unwrap();
    let h2g_ctrl = h2g_w.try_clone().unwrap();
    let g2h_guard = g2h_ctrl.try_clone().unwrap();
    let h2g_guard = h2g_ctrl.try_clone().unwrap();
    let rel_guard = Arc::clone(&release);
    let stop_guard = Arc::clone(&stop);
    let _cleanup = CleanupGuard(move || {
        rel_guard.release();
        stop_guard.store(true, Ordering::Release);
        let _ = h2g_guard.shutdown(Shutdown::Both);
        let _ = g2h_guard.shutdown(Shutdown::Both);
    });

    let (g_cfg, _) = notify_config();
    let (h_cfg, _) = notify_config();
    let guest_t = thread::spawn(move || run_guest_with_io(tcp_listener, h2g_r, g2h_w, g_cfg));
    let host_sock = sock_path.clone();
    let host_t = thread::spawn(move || run_host_with_io(host_sock, g2h_r, h2g_w, h_cfg));

    let send_small = |addr: SocketAddr| -> String {
        let mut c = TcpStream::connect(addr).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let req = format!(
            "POST /v1beta1/test HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        c.write_all(req.as_bytes()).unwrap();
        let _ = c.shutdown(Shutdown::Write);
        read_all_string(&mut c)
    };

    let eight: Vec<_> = (0..8)
        .map(|_| thread::spawn(move || send_small(guest_addr)))
        .collect();
    assert!(
        eight_held.wait_for(8, Duration::from_secs(15)),
        "timed out waiting for 8 streams to be held"
    );

    let ninth = send_small(guest_addr);
    assert!(ninth.starts_with("HTTP/1.1 429 "));

    release.release();
    for t in eight {
        assert!(t.join().unwrap().starts_with("HTTP/1.1 200 "));
    }

    let _ = h2g_ctrl.shutdown(Shutdown::Write);
    assert_eq!(guest_t.join().unwrap(), Ok(()));
    let _ = g2h_ctrl.shutdown(Shutdown::Write);
    assert_eq!(host_t.join().unwrap(), Ok(()));

    stop.store(true, Ordering::Release);
    srv.join().unwrap();
}

#[test]
fn discarding_counts_toward_max_streams_and_expires_lazily_on_open_and_watchdog() {
    let td = TempDir::new("discard");
    let sock_path = td.path().join("g.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let s_stop = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        for conn in listener.incoming() {
            if s_stop.load(Ordering::Acquire) {
                break;
            }
            if let Ok(mut s) = conn {
                let _ = s.write_all(&http_429_response());
                // Close immediately without reading body.
            }
        }
    });

    // Part 1: lazy expiry on OPEN (long watchdog poll so only OPEN triggers expiry).
    let (mut in_w, in_r) = UnixStream::pair().unwrap();
    let (out_w, mut out_r) = UnixStream::pair().unwrap();
    let (mut cfg, _) = notify_config();
    cfg.max_streams = 2;
    cfg.discard_timeout = Duration::from_millis(400);
    cfg.watchdog_poll = Duration::from_secs(60);
    let sp = sock_path.clone();
    let host = thread::spawn(move || run_host_with_io(sp, in_r, out_w, cfg));

    write_frame(&mut in_w, &Frame::open(1)).unwrap();
    write_frame(&mut in_w, &Frame::open(2)).unwrap();
    let mut fins = 0;
    while fins < 2 {
        let f = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
        if f.kind == FrameKind::Fin {
            fins += 1;
        }
    }
    // Stream 3 arrives before expiry -> rejected with RST because 1 & 2 are discarding.
    write_frame(&mut in_w, &Frame::open(3)).unwrap();
    let f3 = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
    assert_eq!((f3.stream_id, f3.kind), (3, FrameKind::Rst));

    // Wait past discard_timeout; OPEN(4) lazily expires 1 & 2 and succeeds.
    thread::sleep(Duration::from_millis(480));
    write_frame(&mut in_w, &Frame::open(4)).unwrap();
    let mut saw_rst_1 = false;
    let mut saw_rst_2 = false;
    let mut saw_fin_4 = false;
    while !(saw_rst_1 && saw_rst_2 && saw_fin_4) {
        let f = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
        match (f.stream_id, f.kind) {
            (1, FrameKind::Rst) => saw_rst_1 = true,
            (2, FrameKind::Rst) => saw_rst_2 = true,
            (4, FrameKind::Fin) => saw_fin_4 = true,
            (4, FrameKind::Data) => {}
            other => panic!("unexpected frame: {other:?}"),
        }
    }
    drop(in_w);
    assert_eq!(host.join().unwrap(), Ok(()));

    // Part 2: expiry on watchdog tick with no subsequent OPEN.
    let (mut in_w, in_r) = UnixStream::pair().unwrap();
    let (out_w, mut out_r) = UnixStream::pair().unwrap();
    let (mut cfg, _) = notify_config();
    cfg.discard_timeout = Duration::from_millis(100);
    cfg.watchdog_poll = Duration::from_millis(25);
    let sp = sock_path.clone();
    let host = thread::spawn(move || run_host_with_io(sp, in_r, out_w, cfg));

    write_frame(&mut in_w, &Frame::open(1)).unwrap();
    let mut saw_fin = false;
    let mut saw_rst = false;
    while !saw_rst {
        let f = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
        assert_eq!(f.stream_id, 1);
        match f.kind {
            FrameKind::Data => {}
            FrameKind::Fin => saw_fin = true,
            FrameKind::Rst => saw_rst = true,
            FrameKind::Open => panic!("unexpected OPEN"),
        }
    }
    assert!(saw_fin, "FIN must precede discarding-expiry RST");
    drop(in_w);
    assert_eq!(host.join().unwrap(), Ok(()));

    // Part 3: discard_max_bytes allows exact cap and emits RST on cap + 1.
    let (mut in_w, in_r) = UnixStream::pair().unwrap();
    let (out_w, mut out_r) = UnixStream::pair().unwrap();
    let (mut cfg, _) = notify_config();
    cfg.discard_max_bytes = 1024;
    cfg.discard_timeout = Duration::from_secs(30);
    let sp = sock_path.clone();
    let host = thread::spawn(move || run_host_with_io(sp, in_r, out_w, cfg));

    write_frame(&mut in_w, &Frame::open(1)).unwrap();
    loop {
        let f = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
        if f.kind == FrameKind::Fin {
            break;
        }
    }
    write_frame(&mut in_w, &Frame::data(1, vec![b'x'; 1024])).unwrap();
    // OPEN(2) is processed strictly after DATA(1, 1024); seeing FIN(2) without
    // RST(1) confirms the exact discard_max_bytes boundary does not reset.
    write_frame(&mut in_w, &Frame::open(2)).unwrap();
    loop {
        let f = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
        assert_eq!(f.stream_id, 2, "unexpected frame before cap+1: {f:?}");
        if f.kind == FrameKind::Fin {
            break;
        }
    }
    write_frame(&mut in_w, &Frame::data(1, vec![b'x'; 1])).unwrap();
    let rst = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
    assert_eq!((rst.stream_id, rst.kind), (1, FrameKind::Rst));
    drop(in_w);
    assert_eq!(host.join().unwrap(), Ok(()));

    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    srv.join().unwrap();
}

#[test]
fn host_enqueue_timeout_and_guest_full_queue_emit_rst() {
    // Host: tiny stream queue, non-reading UDS -> RST after enqueue_timeout.
    let td = TempDir::new("qfull");
    let sock_path = td.path().join("g.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let release_srv = Arc::new(ReleaseFlag::new());
    let release_c = Arc::clone(&release_srv);
    let release_guard = Arc::clone(&release_srv);
    let _srv_guard = CleanupGuard(move || release_guard.release());
    let srv = thread::spawn(move || {
        let mut held = Vec::new();
        while !release_c.wait_timeout(Duration::from_millis(10)) {
            if let Ok((s, _)) = listener.accept() {
                held.push(s);
            }
        }
        drop(held);
    });
    let (mut in_w, in_r) = UnixStream::pair().unwrap();
    let (out_w, mut out_r) = UnixStream::pair().unwrap();
    let (mut cfg, _) = notify_config();
    cfg.max_stream_queue_bytes = 16;
    cfg.enqueue_timeout = Duration::from_millis(50);
    let host = thread::spawn(move || run_host_with_io(sock_path, in_r, out_w, cfg));

    write_frame(&mut in_w, &Frame::open(1)).unwrap();
    // 32-byte frame cannot fit in 16-byte queue -> times out after 50ms -> RST.
    write_frame(&mut in_w, &Frame::data(1, vec![b'z'; 32])).unwrap();
    let rst = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
    assert_eq!((rst.stream_id, rst.kind), (1, FrameKind::Rst));
    drop(in_w);
    assert_eq!(host.join().unwrap(), Ok(()));
    release_srv.release();
    srv.join().unwrap();

    // Guest: tiny stream queue -> immediate RST (no 1s wait).
    let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let (mut h2g_w, h2g_r) = UnixStream::pair().unwrap();
    let (g2h_w, mut g2h_r) = UnixStream::pair().unwrap();
    let (mut g_cfg, _) = notify_config();
    g_cfg.max_stream_queue_bytes = 16;
    let guest = thread::spawn(move || run_guest_with_io(tcp_listener, h2g_r, g2h_w, g_cfg));

    let _client = TcpStream::connect(addr).unwrap();
    let open = read_frame_with_timeout(&mut g2h_r, Duration::from_secs(5)).unwrap();
    assert_eq!((open.stream_id, open.kind), (1, FrameKind::Open));

    let started = Instant::now();
    write_frame(&mut h2g_w, &Frame::data(1, vec![b'z'; 32])).unwrap();
    let rst = read_frame_with_timeout(&mut g2h_r, Duration::from_secs(5)).unwrap();
    assert_eq!((rst.stream_id, rst.kind), (1, FrameKind::Rst));
    assert!(started.elapsed() < Duration::from_millis(500));

    drop(h2g_w);
    assert_eq!(guest.join().unwrap(), Ok(()));
}

#[test]
fn writer_full_on_rst_aborts_and_watchdog_detects_stall() {
    let td = TempDir::new("stall");
    let sock_path = td.path().join("g.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(BlockingGate::new());
    let gate2 = Arc::new(BlockingGate::new());
    let (g_stop, g_gate, g_gate2) = (Arc::clone(&stop), Arc::clone(&gate), Arc::clone(&gate2));
    let _cleanup = CleanupGuard(move || {
        g_gate.release();
        g_gate2.release();
        g_stop.store(true, Ordering::Release);
    });
    let s_stop = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        let mut held = Vec::new();
        while !s_stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                    let _ = s.write_all(b"hello");
                    held.push(s);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Writer queue full when sending RST -> Err(MuxError::WriterFull).
    let (mut in_w, in_r) = UnixStream::pair().unwrap();
    let (mut cfg, _) = notify_config();
    cfg.max_streams = 0;
    cfg.max_writer_queue_frames = 1;
    cfg.write_timeout = Duration::from_secs(30);
    let sp = sock_path.clone();
    let bw = BlockingWriter {
        gate: Arc::clone(&gate),
    };
    let host = thread::spawn(move || run_host_with_io(sp, in_r, bw, cfg));

    write_frame(&mut in_w, &Frame::open(1)).unwrap(); // popped into BlockingWriter
    assert!(gate.wait_entered(Duration::from_secs(5)));
    write_frame(&mut in_w, &Frame::open(2)).unwrap(); // fills 1-slot queue
    write_frame(&mut in_w, &Frame::open(3)).unwrap(); // try_send(RST) -> Full
    let res = host.join().unwrap();
    gate.release();
    assert_eq!(res, Err(MuxError::WriterFull));

    // Watchdog detects stalled pipe write in-process.
    let (mut in_w2, in_r2) = UnixStream::pair().unwrap();
    let (mut cfg2, stalled) = notify_config();
    cfg2.write_timeout = Duration::from_millis(60);
    cfg2.watchdog_poll = Duration::from_millis(15);
    let sp2 = sock_path.clone();
    let bw2 = BlockingWriter {
        gate: Arc::clone(&gate2),
    };
    let host2 = thread::spawn(move || run_host_with_io(sp2, in_r2, bw2, cfg2));
    write_frame(&mut in_w2, &Frame::open(1)).unwrap();
    assert!(gate2.wait_entered(Duration::from_secs(5)));
    let deadline = Instant::now() + Duration::from_secs(5);
    while !stalled.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(stalled.load(Ordering::Acquire), "watchdog did not fire");
    gate2.release();
    drop(in_w2);
    assert!(matches!(host2.join().unwrap(), Err(MuxError::Aborted(_))));

    stop.store(true, Ordering::Release);
    let _ = UnixStream::connect(&sock_path);
    srv.join().unwrap();
}

#[test]
fn host_bounds_live_workers_under_stalled_connect_and_rst_churn() {
    let entered = Arc::new(CountLatch::new());
    let release = Arc::new(ReleaseFlag::new());
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let total = Arc::new(AtomicUsize::new(0));

    let rel_guard = Arc::clone(&release);
    let _cleanup = CleanupGuard(move || rel_guard.release());

    let (mut in_w, in_r) = UnixStream::pair().unwrap();
    let (out_w, mut out_r) = UnixStream::pair().unwrap();
    let (mut cfg, _) = notify_config();
    cfg.max_streams = 2;

    let (c_ent, c_rel, c_act, c_peak, c_tot) = (
        Arc::clone(&entered),
        Arc::clone(&release),
        Arc::clone(&active),
        Arc::clone(&peak),
        Arc::clone(&total),
    );
    let host = thread::spawn(move || {
        run_host_with_connector(in_r, out_w, cfg, move || {
            let call_no = c_tot.fetch_add(1, Ordering::SeqCst);
            let cur = c_act.fetch_add(1, Ordering::SeqCst) + 1;
            let act_guard = Arc::clone(&c_act);
            let _dec = CleanupGuard(move || {
                act_guard.fetch_sub(1, Ordering::SeqCst);
            });
            c_peak.fetch_max(cur, Ordering::SeqCst);
            c_ent.inc();
            if call_no < 2 {
                let _ = c_rel.wait_timeout(Duration::from_secs(10));
            }
            let (client, mut server) = UnixStream::pair()?;
            let _ = server.write_all(&http_429_response());
            Ok(client)
        })
    });

    // Stall 2 workers inside connect, then immediately RST both to clear the stream map.
    write_frame(&mut in_w, &Frame::open(1)).unwrap();
    write_frame(&mut in_w, &Frame::open(2)).unwrap();
    assert!(
        entered.wait_for(2, Duration::from_secs(5)),
        "expected 2 stalled connect workers"
    );
    write_frame(&mut in_w, &Frame::rst(1)).unwrap();
    write_frame(&mut in_w, &Frame::rst(2)).unwrap();

    // Churn 10 more OPEN/RST pairs while the 2 workers remain stalled: all must
    // be rejected with RST without spawning any additional worker.
    for id in 3..=12 {
        write_frame(&mut in_w, &Frame::open(id)).unwrap();
        let f = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
        assert_eq!((f.stream_id, f.kind), (id, FrameKind::Rst));
        write_frame(&mut in_w, &Frame::rst(id)).unwrap();
    }
    assert_eq!(peak.load(Ordering::SeqCst), 2);
    assert_eq!(total.load(Ordering::SeqCst), 2);

    // Release stalled workers and verify a new OPEN succeeds once permits drop.
    release.release();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut next_id = 13u32;
    let mut succeeded = false;
    while Instant::now() < deadline {
        write_frame(&mut in_w, &Frame::open(next_id)).unwrap();
        let f = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
        assert_eq!(f.stream_id, next_id);
        if f.kind == FrameKind::Rst {
            next_id += 1;
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        assert_eq!(f.kind, FrameKind::Data);
        loop {
            let tail = read_frame_with_timeout(&mut out_r, Duration::from_secs(5)).unwrap();
            assert_eq!(tail.stream_id, next_id);
            if tail.kind == FrameKind::Fin {
                break;
            }
            assert_eq!(tail.kind, FrameKind::Data);
        }
        succeeded = true;
        break;
    }
    assert!(
        succeeded,
        "expected OPEN to succeed after stalled workers exited"
    );
    assert!(peak.load(Ordering::SeqCst) <= 2);

    drop(in_w);
    assert_eq!(host.join().unwrap(), Ok(()));
}

#[test]
fn early_error_response_tracker_only_accepts_complete_4xx_5xx() {
    let check = |chunks: &[&[u8]]| -> bool {
        let mut t = EarlyErrorResponseTracker::new();
        for ch in chunks {
            t.feed(ch);
        }
        t.is_complete_error_response()
    };

    let r429 = http_429_response();
    assert!(check(&[&r429[..17], &r429[17..]]));
    assert!(check(&[
        b"HTTP/1.1 400 Bad Request\r\nContent-Length: 2\r\n\r\n{}"
    ]));
    assert!(check(&[
        b"HTTP/1.1 501 Not Implemented\r\ncontent-length: 0\r\n\r\n"
    ]));

    // Rejected: 200 SSE, complete 200, 302, truncated 429, overlong 429,
    // missing/duplicate Content-Length, Transfer-Encoding, HTTP/1.0.
    assert!(!check(&[
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: hi\n\n"
    ]));
    assert!(!check(&[&http_200_response()]));
    assert!(!check(&[
        b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n"
    ]));
    assert!(!check(&[&r429[..r429.len() - 1]]));
    assert!(!check(&[&r429, b"x"]));
    assert!(!check(&[
        b"HTTP/1.1 429 Busy\r\nConnection: close\r\n\r\n{}"
    ]));
    assert!(!check(&[
        b"HTTP/1.1 429 Busy\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"
    ]));
    assert!(!check(&[
        b"HTTP/1.1 429 Busy\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"
    ]));
    assert!(!check(&[b"HTTP/1.0 429 Busy\r\nContent-Length: 0\r\n\r\n"]));
}

#[test]
fn guest_shuts_down_promptly_on_eof_without_incoming_connection() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (cfg, _) = notify_config();
    let started = Instant::now();
    assert_eq!(
        run_guest_with_io(listener, Cursor::new(Vec::<u8>::new()), io::sink(), cfg),
        Ok(())
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn binary_full_pipe_watchdog_exits_2_and_missing_uds_exits_1() {
    let bin = env!("CARGO_BIN_EXE_mantis-bridge");
    let td = TempDir::new("bin");

    // Missing, non-socket, and symlinked UDS are rejected; missing exits 1.
    let missing = td.path().join("missing.sock");
    assert!(validate_uds_path(&missing).is_err());
    let regular = td.path().join("not-a-sock");
    fs::write(&regular, b"x").unwrap();
    assert!(validate_uds_path(&regular).is_err());
    let status = Command::new(bin)
        .args(["host", "--uds"])
        .arg(&missing)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .status()
        .expect("spawn mantis-bridge");
    assert_eq!(status.code(), Some(EXIT_ERROR));

    // Full stdout pipe -> watchdog exits 2.
    let sock_path = td.path().join("g.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let sock_link = td.path().join("link.sock");
    std::os::unix::fs::symlink(&sock_path, &sock_link).unwrap();
    assert!(validate_uds_path(&sock_link).is_err());
    assert!(validate_uds_path(&sock_path).is_ok());
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let chunk = vec![b'p'; MAX_FRAME_BYTES];
        // Write up to 4 MiB to exceed OS pipe capacity (64 KiB..1 MiB).
        for _ in 0..64 {
            if s.write_all(&chunk).is_err() {
                break;
            }
        }
    });

    let mut child = Command::new(bin)
        .args(["host", "--uds"])
        .arg(&sock_path)
        .args(["--write-timeout-ms", "200"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn host");
    let mut child_in = child.stdin.take().unwrap();
    let _unread_stdout = child.stdout.take().unwrap();
    write_frame(&mut child_in, &Frame::open(1)).unwrap();

    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st.code();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("watchdog did not exit within 10s");
        }
        thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(code, Some(EXIT_ABORT));
    srv.join().unwrap();
}

#[test]
fn probe_model_egress_liveness_and_reject() {
    assert!(is_valid_model("gemini-4-hydrogen"));
    assert!(is_valid_model("a"));
    assert!(is_valid_model(&"a".repeat(128)));
    assert!(!is_valid_model(""));
    assert!(!is_valid_model(&"a".repeat(129)));
    assert!(!is_valid_model(".leading"));
    assert!(!is_valid_model("bad/slash"));
    assert!(!is_valid_model("bad:colon"));

    assert_eq!(ProbeFailure::Egress(String::new()).stage(), "egress");
    assert_eq!(ProbeFailure::Egress(String::new()).exit_code(), 11);
    assert_eq!(ProbeFailure::Liveness(String::new()).stage(), "liveness");
    assert_eq!(ProbeFailure::Liveness(String::new()).exit_code(), 12);
    assert_eq!(ProbeFailure::Reject(String::new()).stage(), "reject");
    assert_eq!(ProbeFailure::Reject(String::new()).exit_code(), 13);

    assert!(is_no_egress_bind_error(&io::Error::from(
        ErrorKind::NetworkUnreachable
    )));
    assert!(is_no_egress_bind_error(&io::Error::from(
        ErrorKind::AddrNotAvailable
    )));
    assert!(!is_no_egress_bind_error(&io::Error::from(
        ErrorKind::PermissionDenied
    )));
    let eafnosupport = io::Error::from_raw_os_error(97);
    assert!(!is_no_egress_bind_error_for(&eafnosupport, false));
    assert!(is_no_egress_bind_error_for(&eafnosupport, true));

    for kind in [
        ErrorKind::NetworkUnreachable,
        ErrorKind::HostUnreachable,
        ErrorKind::AddrNotAvailable,
        ErrorKind::NetworkDown,
    ] {
        let err = io::Error::from(kind);
        assert!(is_no_egress_connect_error(&err, false), "{kind:?}");
        assert!(is_no_egress_connect_error(&err, true), "{kind:?}");
    }
    assert!(!is_no_egress_connect_error(&eafnosupport, false));
    assert!(is_no_egress_connect_error(&eafnosupport, true));
    for kind in [
        ErrorKind::TimedOut,
        ErrorKind::ConnectionRefused,
        ErrorKind::ConnectionReset,
        ErrorKind::PermissionDenied,
        ErrorKind::Other,
    ] {
        let err = io::Error::from(kind);
        assert!(!is_no_egress_connect_error(&err, false), "{kind:?}");
        assert!(!is_no_egress_connect_error(&err, true), "{kind:?}");
    }

    assert_eq!(
        SocketAddr::from(EGRESS_TCP_V6_TARGETS[0]).to_string(),
        "[2001:4860:4860::8888]:53"
    );
    assert_eq!(
        SocketAddr::from(EGRESS_TCP_V6_TARGETS[1]).to_string(),
        "[fd00:ec2::254]:80"
    );
    assert_eq!(
        SocketAddr::from(EGRESS_UDP_V6_TARGET).to_string(),
        "[2001:4860:4860::8888]:53"
    );

    // /proc/net/dev must list strictly `lo` after the 2 header lines.
    let net_ok = b"Inter-|   Receive | Transmit\n face |bytes\n    lo: 0 0 0 0\n";
    assert!(check_proc_net_dev_contents(net_ok).is_ok());
    assert!(check_proc_net_dev_contents(b"h1\nh2\nlo: 0").is_ok());
    for bad in [
        b"".as_slice(),
        b"h1\n".as_slice(),
        b"h1\nh2\n".as_slice(),
        b"h1\nh2\n    lo: 0\n  eth0: 0\n".as_slice(),
        b"h1\nh2\n  eth0: 0\n".as_slice(),
        b"h1\nh2\n   lo0: 0\n".as_slice(),
        b"h1\nh2\n   lo : 0\n".as_slice(),
        b"h1\nh2\n    lo: 0\n    lo: 0\n".as_slice(),
        b"h1\nh2\n    lo: 0\n\n".as_slice(),
        b"h1\nh2\nmalformed\n".as_slice(),
        b"h1\nh2\n\xff: 0\n".as_slice(),
    ] {
        assert!(
            check_proc_net_dev_contents(bad).is_err(),
            "expected err for {bad:?}"
        );
    }
    let net_td = TempDir::new("netdev");
    let net_path = net_td.path().join("dev");
    fs::write(&net_path, net_ok).unwrap();
    assert!(check_proc_net_dev(&net_path).is_ok());
    assert!(check_proc_net_dev(&net_td.path().join("missing")).is_err());

    // Reachable loopback TCP (even refused after close) and UDP (even without
    // a listener, since connect finds a route) trigger egress failure.
    let tcp_l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let tcp_addr = tcp_l.local_addr().unwrap();
    let udp_s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let udp_addr = udp_s.local_addr().unwrap();
    assert!(check_tcp_egress(&[tcp_addr], Duration::from_millis(200)).is_err());
    assert!(check_egress_targets(&[], udp_addr, Duration::from_millis(200)).is_err());
    drop(udp_s);
    assert!(check_udp_egress(udp_addr).is_err());
    drop(tcp_l);
    assert!(check_tcp_egress(&[tcp_addr], Duration::from_millis(200)).is_err());
    assert!(check_tcp_egress(&[], Duration::from_millis(200)).is_ok());

    // Loopback HTTP server for liveness (501) and reject (400).
    let serve_once =
        |expected_prefix: &'static str, resp: &'static [u8]| -> (u16, thread::JoinHandle<()>) {
            let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = l.local_addr().unwrap().port();
            let handle = thread::spawn(move || {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut tmp).unwrap();
                    assert!(n > 0, "unexpected EOF reading probe request");
                    buf.extend_from_slice(&tmp[..n]);
                }
                let req = std::str::from_utf8(&buf).unwrap();
                assert!(req.starts_with(expected_prefix), "req={req:?}");
                assert!(req.contains(&format!("Host: 127.0.0.1:{port}\r\n")));
                assert!(req.contains("Connection: close\r\n"));
                s.write_all(resp).unwrap();
            });
            (port, handle)
        };

    let (p_ok, h1) = serve_once(
        "POST /v1beta1/publishers/google/models/gemini-4-hydrogen:countTokens HTTP/1.1\r\n",
        b"HTTP/1.1 501 Not Implemented\r\nConnection: close\r\n\r\n{\"error\":{\"status\":\"UNIMPLEMENTED\"}}",
    );
    assert!(check_liveness(p_ok, "gemini-4-hydrogen", Duration::from_secs(2)).is_ok());
    h1.join().unwrap();

    // Token only in header must be rejected.
    let (p_hdr_spoof, h2) = serve_once(
        "POST ",
        b"HTTP/1.1 501 Not Implemented\r\nX-Note: UNIMPLEMENTED\r\n\r\n{}",
    );
    assert!(check_liveness(p_hdr_spoof, "gemini-4-hydrogen", Duration::from_secs(2)).is_err());
    h2.join().unwrap();

    let (p_rej_ok, h3) = serve_once(
        "GET / HTTP/1.1\r\n",
        b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n{\"error\":{\"reason\":\"bad_method\"}}",
    );
    assert!(check_reject(p_rej_ok, Duration::from_secs(2)).is_ok());
    h3.join().unwrap();

    let (p_rej_bad, h4) = serve_once(
        "GET / HTTP/1.1\r\n",
        b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n{\"error\":{\"reason\":\"bad_method\"}}",
    );
    assert!(check_reject(p_rej_bad, Duration::from_secs(2)).is_err());
    h4.join().unwrap();
}

#[test]
fn scan_uid_checks_all_four_fields_skips_z_and_x_and_fails_closed() {
    assert!(is_vanished_process_error(&io::Error::from(
        ErrorKind::NotFound
    )));
    assert!(is_vanished_process_error(&io::Error::from_raw_os_error(3)));
    assert!(!is_vanished_process_error(&io::Error::from(
        ErrorKind::PermissionDenied
    )));

    let td = TempDir::new("proc");
    // Empty proc root (or only non-numeric / vanished entries) fails closed.
    assert!(scan_uid_in(td.path(), 1000).is_err());
    fs::create_dir(td.path().join("30")).unwrap();
    fs::create_dir(td.path().join("self")).unwrap();
    assert!(scan_uid_in(td.path(), 1000).is_err());

    let write_pid = |name: &str, body: &[u8]| {
        let dir = td.path().join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("status"), body).unwrap();
        let task_dir = dir.join("task").join(name);
        fs::create_dir_all(&task_dir).unwrap();
        fs::write(task_dir.join("status"), body).unwrap();
    };
    let write_task = |pid: &str, tid: &str, body: &[u8]| {
        let task_dir = td.path().join(pid).join("task").join(tid);
        fs::create_dir_all(&task_dir).unwrap();
        fs::write(task_dir.join("status"), body).unwrap();
    };

    let write_pid_no_task = |name: &str, body: &[u8]| {
        let dir = td.path().join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("status"), body).unwrap();
    };

    write_pid(
        "1",
        b"Name:\tsleep\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\nThreads:\t1\n",
    );
    // Vanished sibling task dir (no status) under a live non-matching leader is skipped.
    fs::create_dir(td.path().join("1").join("task").join("101")).unwrap();
    write_pid(
        "10",
        b"Name:\tr\nState:\tR (running)\nUid:\t1000\t0\t0\t0\nThreads:\t1\n",
    );
    write_pid(
        "11",
        b"Name:\te\nState:\tS (sleeping)\nUid:\t0\t1000\t0\t0\nThreads:\t1\n",
    );
    write_pid(
        "12",
        b"Name:\ts\nState:\tD (disk sleep)\nUid:\t0\t0\t1000\t0\nThreads:\t1\n",
    );
    write_pid(
        "13",
        b"Name:\t\xffbin\nState:\tT (stopped)\nUid:\t0\t0\t0\t1000\nThreads:\t1\n",
    );
    write_pid(
        "20",
        b"Name:\tz\nState:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t1\n",
    );
    write_pid(
        "21",
        b"Name:\tx\nState:\tX (dead)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t1\n",
    );
    // Zombie leader with a surviving live sibling thread (Threads: 2) is reported live.
    write_pid(
        "22",
        b"Name:\tzlead\nState:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t2\n",
    );
    write_task(
        "22",
        "23",
        b"Name:\tworker\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t2\n",
    );
    // uid 0 leader with a live uid 1000 sibling thread is reported live.
    write_pid(
        "24",
        b"Name:\troot\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\nThreads:\t2\n",
    );
    write_task(
        "24",
        "25",
        b"Name:\tsub\nState:\tR (running)\nUid:\t0\t1000\t0\t0\nThreads:\t2\n",
    );
    // gVisor-style exited leaders with missing task/: Threads: 1 (or 0 on X) is dead,
    // matching Threads: 2 is live, non-matching Threads: 2 is tolerated as dead.
    write_pid_no_task(
        "40",
        b"Name:\tz1\nState:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t1\n",
    );
    write_pid_no_task(
        "41",
        b"Name:\tz2\nState:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t2\n",
    );
    write_pid_no_task(
        "42",
        b"Name:\tx0\nState:\tX (dead)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t0\n",
    );
    write_pid_no_task(
        "43",
        b"Name:\tzroot\nState:\tZ (zombie)\nUid:\t0\t0\t0\t0\nThreads:\t2\n",
    );
    // Exited non-matching leader with Threads: 2 and listable task/ still catches a
    // live uid 1000 sibling thread.
    write_pid(
        "44",
        b"Name:\tzroot2\nState:\tZ (zombie)\nUid:\t0\t0\t0\t0\nThreads:\t2\n",
    );
    write_task(
        "44",
        "45",
        b"Name:\tsub\nState:\tS (sleeping)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t2\n",
    );

    assert_eq!(
        scan_uid_in(td.path(), 1000).unwrap(),
        vec![10, 11, 12, 13, 22, 24, 41, 44]
    );
    assert_eq!(scan_uid_in(td.path(), 2000).unwrap(), Vec::<u32>::new());

    // Missing task/ while a live non-matching /proc/<pid>/status exists fails closed.
    write_pid_no_task(
        "50",
        b"Name:\tlive\nState:\tS (sleeping)\nUid:\t0\t0\t0\t0\nThreads:\t1\n",
    );
    assert!(scan_uid_in(td.path(), 1000).is_err());
    fs::remove_dir_all(td.path().join("50")).unwrap();

    // Malformed task/<tid>/status under a live non-matching leader fails closed.
    write_task("1", "102", b"State:\tS\nUid:\t1000\nThreads:\t1\n");
    assert!(scan_uid_in(td.path(), 1000).is_err());
    fs::remove_dir_all(td.path().join("1").join("task").join("102")).unwrap();

    let parsed =
        parse_proc_status(b"State:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t2\n")
            .unwrap();
    assert_eq!(parsed.threads, 2);

    // Malformed / spoofed status files must fail closed.
    for bad in [
        b"".as_slice(),
        b"State:\tR\nThreads:\t1\n".as_slice(),
        b"Uid:\t1000\t1000\t1000\t1000\nThreads:\t1\n".as_slice(),
        b"State:\tR\nUid:\t0\t0\t0\t0\n".as_slice(),
        b"State:\t\nUid:\t0\t0\t0\t0\nThreads:\t1\n".as_slice(),
        b"State:\tZZ\nUid:\t0\t0\t0\t0\nThreads:\t1\n".as_slice(),
        b"State:\tR\nUid:\t1000\t1000\t1000\nThreads:\t1\n".as_slice(),
        b"State:\tR\nUid:\t1000\t1000\t1000\t1000\t0\nThreads:\t1\n".as_slice(),
        b"State:\tR\nUid:\t+1000\t0\t0\t0\nThreads:\t1\n".as_slice(),
        b"State:\tR\nUid:\t0\t0\t0\t0\nThreads:\t\n".as_slice(),
        b"State:\tR\nUid:\t0\t0\t0\t0\nThreads:\t+1\n".as_slice(),
        b"State:\tR\nUid:\t0\t0\t0\t0\nThreads:\t-1\n".as_slice(),
        b"State:\tR\nUid:\t0\t0\t0\t0\nThreads:\t1a\n".as_slice(),
        b"State:\tR\nUid:\t0\t0\t0\t0\nThreads:\t1\t2\n".as_slice(),
        b"State:\tR\nUid:\t0\t0\t0\t0\nThreads:\t4294967296\n".as_slice(),
        b"Name:\t\nState:\tZ\nState:\tR\nUid:\t1000\t1000\t1000\t1000\nThreads:\t1\n".as_slice(),
        b"Name:\t\nUid:\t0 0 0 0\nState:\tR\nUid:\t1000\t1000\t1000\t1000\nThreads:\t1\n"
            .as_slice(),
        b"Name:\t\nThreads:\t1\nState:\tZ\nUid:\t1000\t1000\t1000\t1000\nThreads:\t2\n".as_slice(),
    ] {
        assert!(parse_proc_status(bad).is_err(), "expected err for {bad:?}");
    }

    // Missing proc root must fail closed (never return empty).
    assert!(scan_uid_in(&td.path().join("nonexistent"), 1000).is_err());

    // Adding a malformed status file makes scan_uid_in return Err.
    write_pid("99", b"State:\tR\nUid:\t1000\t1000\nThreads:\t1\n");
    assert!(scan_uid_in(td.path(), 1000).is_err());
}

#[derive(Debug, PartialEq, Eq)]
enum DecodedOutRecord {
    File {
        flags: u8,
        path: String,
        data: Vec<u8>,
    },
    Skip {
        reason: u8,
        label: String,
    },
}

fn decode_out_stream(raw: &[u8]) -> (Vec<DecodedOutRecord>, u32, u64) {
    assert!(raw.len() >= OUT_MAGIC.len(), "short stream");
    assert_eq!(&raw[..OUT_MAGIC.len()], OUT_MAGIC);
    let mut off = OUT_MAGIC.len();
    let mut records = Vec::new();
    while off < raw.len() {
        let tag = raw[off];
        off += 1;
        match tag {
            TAG_END => {
                assert_eq!(
                    raw.len() - off,
                    12,
                    "unexpected trailing bytes or short end"
                );
                let count = u32::from_be_bytes(raw[off..off + 4].try_into().unwrap());
                let total = u64::from_be_bytes(raw[off + 4..off + 12].try_into().unwrap());
                return (records, count, total);
            }
            TAG_FILE => {
                let flags = raw[off];
                let plen = u16::from_be_bytes(raw[off + 1..off + 3].try_into().unwrap()) as usize;
                off += 3;
                let path = std::str::from_utf8(&raw[off..off + plen])
                    .unwrap()
                    .to_string();
                off += plen;
                let dlen = u32::from_be_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
                off += 4;
                let data = raw[off..off + dlen].to_vec();
                off += dlen;
                records.push(DecodedOutRecord::File { flags, path, data });
            }
            TAG_SKIP => {
                let reason = raw[off];
                let llen = u16::from_be_bytes(raw[off + 1..off + 3].try_into().unwrap()) as usize;
                off += 3;
                let label_bytes = &raw[off..off + llen];
                assert!(label_bytes.iter().all(|b| (0x20..=0x7E).contains(b)));
                let label = std::str::from_utf8(label_bytes).unwrap().to_string();
                off += llen;
                records.push(DecodedOutRecord::Skip { reason, label });
            }
            other => panic!("unexpected MOUT tag: {other}"),
        }
    }
    panic!("missing TAG_END");
}

#[test]
fn export_out_emits_sorted_files_and_skips_unsafe_entries() {
    assert_eq!(
        MAX_OUT_STREAM_BYTES,
        MAX_OUT_TOTAL_BYTES + MAX_OUT_STREAM_OVERHEAD_BYTES
    );
    assert!(is_valid_guest_id(b"finding_1-A"));
    assert!(!is_valid_guest_id(b""));
    assert!(!is_valid_guest_id(b"bad.id"));
    assert!(!is_valid_guest_id(&[b'a'; 65]));
    assert!(is_valid_poc_segment(b"__init__.py"));
    assert!(is_valid_poc_segment(b"poc-1.bin"));
    for bad in [
        b"".as_slice(),
        b".",
        b"..",
        b".git",
        b".env",
        b".vscode",
        b"-flag",
        b"a b",
        b"a\\b",
        b"a/b",
        b"a\nb",
        b"a\xffb",
    ] {
        assert!(!is_valid_poc_segment(bad), "expected invalid: {bad:?}");
    }
    assert!(!is_valid_poc_segment(&[b'a'; 256]));

    let td = TempDir::new("export-ok");
    let root = td.path().join("out");
    fs::create_dir(&root).unwrap();

    // Empty root emits header + TAG_END(0, 0).
    let mut empty_buf = Vec::new();
    let empty_sum = export_out(&root, &mut empty_buf).unwrap();
    assert_eq!(empty_buf.len(), 21);
    assert_eq!(empty_sum.record_count, 0);
    assert_eq!(decode_out_stream(&empty_buf), (Vec::new(), 0, 0));

    // Populate valid entries (exec bit on finding/patch must be cleared to 0).
    fs::create_dir(root.join("findings")).unwrap();
    let f1 = root.join("findings/f1.json");
    fs::write(&f1, b"{\"title\":\"ok\"}").unwrap();
    fs::set_permissions(&f1, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(root.join("findings/bad.id.json"), b"ignored").unwrap();
    fs::create_dir(root.join("findings/nested")).unwrap();
    fs::write(root.join("findings/nested/hidden.json"), b"{}").unwrap();

    fs::create_dir(root.join("patches")).unwrap();
    let p1 = root.join("patches/f1.diff");
    fs::write(&p1, b"--- a/x\n+++ b/x\n").unwrap();
    fs::set_permissions(&p1, fs::Permissions::from_mode(0o755)).unwrap();

    let poc = root.join("pocs/f1");
    fs::create_dir_all(poc.join("sub")).unwrap();
    fs::create_dir_all(root.join("pocs/empty")).unwrap();
    fs::create_dir_all(root.join("pocs/.bad_id")).unwrap();
    let run_sh = poc.join("run.sh");
    fs::write(&run_sh, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&run_sh, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(poc.join("sub/__init__.py"), b"").unwrap();
    fs::write(poc.join("sub/data.bin"), b"\x00\x01\xff").unwrap();

    // Unsafe entries inside pocs/f1: skipped without descending or opening.
    fs::create_dir_all(poc.join(".git/hooks")).unwrap();
    fs::write(poc.join(".git/config"), b"[core]\nfsmonitor = evil\n").unwrap();
    fs::create_dir(poc.join(".vscode")).unwrap();
    fs::write(poc.join(".vscode/tasks.json"), b"{}").unwrap();
    fs::write(poc.join(".env"), b"X=1\n").unwrap();
    fs::write(poc.join("-flag"), b"x").unwrap();
    fs::write(poc.join("has space.txt"), b"x").unwrap();
    fs::write(poc.join("a\\b"), b"x").unwrap();
    #[cfg(target_os = "linux")]
    fs::write(poc.join(OsStr::from_bytes(b"bad\x1b[31m\xff")), b"x").unwrap();
    fs::create_dir_all(poc.join("bare_git/objects")).unwrap();
    fs::create_dir_all(poc.join("bare_git/refs")).unwrap();
    fs::write(poc.join("bare_git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(poc.join("bare_git/config"), b"[core]\nfsmonitor = evil\n").unwrap();
    fs::write(poc.join("bare_git/objects/x"), b"x").unwrap();
    fs::write(poc.join("bare_git/refs/x"), b"x").unwrap();
    fs::create_dir(poc.join("linked_git")).unwrap();
    fs::write(poc.join("linked_git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(poc.join("linked_git/commondir"), b"../other\n").unwrap();

    let outside = td.path().join("outside.txt");
    fs::write(&outside, b"secret").unwrap();
    symlink(&outside, poc.join("link")).unwrap();
    fs::hard_link(&outside, poc.join("hard")).unwrap();
    let _sock = UnixListener::bind(poc.join("sock")).unwrap();
    let fifo_path = poc.join("fifo");
    let has_fifo = Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    // Out-of-layout dir and oversized sparse file (never opened or streamed).
    fs::create_dir(root.join("extra")).unwrap();
    fs::write(root.join("extra/ignored.txt"), b"x").unwrap();
    let big_ool = File::create(root.join("transcript.jsonl")).unwrap();
    big_ool.set_len(MAX_OUT_TOTAL_BYTES + 1024).unwrap();

    // Invoke the real mantis-bridge binary.
    let bin = env!("CARGO_BIN_EXE_mantis-bridge");
    let output = Command::new(bin)
        .args(["export-out", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(EXIT_OK),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());

    let (records, end_count, end_bytes) = decode_out_stream(&output.stdout);
    let mut expected = vec![
        DecodedOutRecord::Skip {
            reason: SKIP_OUT_OF_LAYOUT,
            label: "extra".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_OUT_OF_LAYOUT,
            label: "findings/bad.id.json".to_string(),
        },
        DecodedOutRecord::File {
            flags: 0,
            path: "findings/f1.json".to_string(),
            data: b"{\"title\":\"ok\"}".to_vec(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_OUT_OF_LAYOUT,
            label: "findings/nested".to_string(),
        },
        DecodedOutRecord::File {
            flags: 0,
            path: "patches/f1.diff".to_string(),
            data: b"--- a/x\n+++ b/x\n".to_vec(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_OUT_OF_LAYOUT,
            label: "pocs/.bad_id".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/-flag".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/.env".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/.git".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/.vscode".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/a\\b".to_string(),
        },
        #[cfg(target_os = "linux")]
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/bad?[31m?".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/bare_git".to_string(),
        },
    ];
    if has_fifo {
        expected.push(DecodedOutRecord::Skip {
            reason: SKIP_FIFO,
            label: "pocs/f1/fifo".to_string(),
        });
    }
    expected.extend([
        DecodedOutRecord::Skip {
            reason: SKIP_HARDLINK,
            label: "pocs/f1/hard".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/has space.txt".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_SYMLINK,
            label: "pocs/f1/link".to_string(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_DISALLOWED_NAME,
            label: "pocs/f1/linked_git".to_string(),
        },
        DecodedOutRecord::File {
            flags: FLAG_EXEC,
            path: "pocs/f1/run.sh".to_string(),
            data: b"#!/bin/sh\nexit 0\n".to_vec(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_SOCKET,
            label: "pocs/f1/sock".to_string(),
        },
        DecodedOutRecord::File {
            flags: 0,
            path: "pocs/f1/sub/__init__.py".to_string(),
            data: Vec::new(),
        },
        DecodedOutRecord::File {
            flags: 0,
            path: "pocs/f1/sub/data.bin".to_string(),
            data: b"\x00\x01\xff".to_vec(),
        },
        DecodedOutRecord::Skip {
            reason: SKIP_OUT_OF_LAYOUT,
            label: "transcript.jsonl".to_string(),
        },
    ]);
    assert_eq!(records, expected);
    assert_eq!(end_count, expected.len() as u32);
    assert_eq!(end_bytes, (14 + 16 + 17 + 3) as u64);
}

#[test]
fn export_out_rejects_bad_roots_and_enforces_caps() {
    let td = TempDir::new("export-caps");
    let real = td.path().join("real");
    fs::create_dir(&real).unwrap();
    let sym_root = td.path().join("sym");
    symlink(&real, &sym_root).unwrap();
    let file_root = td.path().join("file");
    fs::write(&file_root, b"x").unwrap();

    assert!(export_out(&td.path().join("missing"), Vec::new()).is_err());
    assert!(export_out(&sym_root, Vec::new()).is_err());
    let sym_slash = PathBuf::from(format!("{}/", sym_root.display()));
    assert!(export_out(&sym_slash, Vec::new()).is_err());
    assert!(export_out(&file_root, Vec::new()).is_err());

    let bin = env!("CARGO_BIN_EXE_mantis-bridge");
    let bad_cli = Command::new(bin)
        .args(["export-out", sym_root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_cli.status.code(), Some(EXIT_ERROR));

    // Real MAX_OUT_FILE_BYTES + 1 sparse file rejected before reading.
    let sparse_root = td.path().join("sparse");
    fs::create_dir_all(sparse_root.join("pocs/f1")).unwrap();
    let bomb = File::create(sparse_root.join("pocs/f1/bomb.bin")).unwrap();
    bomb.set_len(MAX_OUT_FILE_BYTES + 1).unwrap();
    assert!(export_out(&sparse_root, Vec::new()).is_err());

    // Member cap counts allowed directories and skipped entries.
    let mem_root = td.path().join("members");
    fs::create_dir(&mem_root).unwrap();
    for i in 0..=MAX_OUT_MEMBERS {
        symlink(&file_root, mem_root.join(format!("s{i}"))).unwrap();
    }
    assert!(export_out(&mem_root, Vec::new()).is_err());

    let dir_root = td.path().join("dirs");
    fs::create_dir_all(dir_root.join("pocs/f1/a/b")).unwrap();
    let lim_mem = ExportLimits {
        max_members: 3,
        ..ExportLimits::default()
    };
    assert!(export_out_with_limits(&dir_root, Vec::new(), lim_mem).is_err());

    // Depth cap (pocs=1, f1=2, a=3, b=4).
    let lim_depth = ExportLimits {
        max_dir_depth: 3,
        ..ExportLimits::default()
    };
    assert!(export_out_with_limits(&dir_root, Vec::new(), lim_depth).is_err());

    // Name-length cap (pocs/f1/ + 3 * 200 > MAX_OUT_NAME_BYTES).
    let long_root = td.path().join("long");
    let seg = "a".repeat(200);
    fs::create_dir_all(long_root.join("pocs/f1").join(&seg).join(&seg).join(&seg)).unwrap();
    const { assert!(3 * 200 > MAX_OUT_NAME_BYTES) };
    assert!(export_out(&long_root, Vec::new()).is_err());

    // Findings, total-bytes, and stream-bytes caps.
    let f_root = td.path().join("findings");
    fs::create_dir_all(f_root.join("findings")).unwrap();
    fs::write(f_root.join("findings/f1.json"), b"{\"a\":1}").unwrap();
    fs::write(f_root.join("findings/f2.json"), b"{\"a\":2}").unwrap();
    assert!(export_out_with_limits(
        &f_root,
        Vec::new(),
        ExportLimits {
            max_findings: 1,
            ..ExportLimits::default()
        },
    )
    .is_err());
    assert!(export_out_with_limits(
        &f_root,
        Vec::new(),
        ExportLimits {
            max_total_bytes: 13,
            ..ExportLimits::default()
        },
    )
    .is_err());
    assert!(export_out_with_limits(
        &f_root,
        Vec::new(),
        ExportLimits {
            max_stream_bytes: 40,
            ..ExportLimits::default()
        },
    )
    .is_err());
}
