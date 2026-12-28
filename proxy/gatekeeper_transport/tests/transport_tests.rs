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

//! Unit and integration tests for `gatekeeper_transport` (`mantis-gatekeeper`).

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, BufReader, Cursor, ErrorKind, Read, Write};
use std::os::unix::fs::{symlink, DirBuilderExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use gatekeeper_core::json::{parse_json, parse_u64_lexeme, JsonValue};
use gatekeeper_core::ledger::{LedgerSnapshot, OpenLease, PauseTrigger};
use gatekeeper_core::response_sanitizer::{FwdErrCode, RETRY_AFTER_ABSENT};
use gatekeeper_core::specs::{
    MAX_APPROVED_BODY_BYTES, MAX_AUDIT_RECORDS, MAX_BODY_BYTES, MAX_FWD_CHUNK_BYTES, MAX_IN_FLIGHT,
    MAX_RETRY_AFTER_SECS, MAX_STREAMS,
};
use gatekeeper_transport::config::{
    load_config, parse_cli_args, parse_config_bytes, TransportConfig, MAX_CONFIG_BYTES,
};
use gatekeeper_transport::fwd_proto::{
    encode_request_header, read_exact_deadline, write_request, FwdFrame, FwdProtoError,
    FwdResponseReader, IoOutcome, NoTimeoutStream, CT_JSON, CT_OTHER, CT_SSE, FLAG_IS_RETRY,
    FWD_VERSION, MAX_EST_TOKENS, REQ_HEADER_LEN, TAG_CHUNK, TAG_END, TAG_ERR, TAG_HEAD,
};
use gatekeeper_transport::transport_trusted::{
    cleanup_stale_ledger_tmps, handle_connection, run_gatekeeper, serialize_ledger_json,
    AuditRecord, AuditWriter, GatekeeperShared, LedgerWriter, ShutdownRegistry,
};
use gatekeeper_transport::{EXIT_OK, EXIT_RUNTIME_ERROR, EXIT_STARTUP_ERROR};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("gkt-{}-{id}", std::process::id()));
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder.create(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Gate {
    flag: Mutex<bool>,
    cv: Condvar,
}

impl Gate {
    fn new() -> Self {
        Self {
            flag: Mutex::new(false),
            cv: Condvar::new(),
        }
    }

    fn open(&self) {
        let mut g = self.flag.lock().unwrap();
        *g = true;
        self.cv.notify_all();
    }

    fn wait_timeout(&self, dur: Duration) -> bool {
        let g = self.flag.lock().unwrap();
        let (g, _) = self.cv.wait_timeout_while(g, dur, |v| !*v).unwrap();
        *g
    }
}

struct MemDuplex {
    input: Cursor<Vec<u8>>,
    output: Arc<Mutex<Vec<u8>>>,
}

impl Read for MemDuplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.input.read(buf)
    }
}

impl Write for MemDuplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn write_mode(path: &Path, bytes: &[u8], mode: u32) {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .expect("create file");
    f.write_all(bytes).expect("write file");
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod file");
}

fn sample_config_json(dir: &Path, timeout_ms: u64, non_strike_cap: u64) -> String {
    let d = dir.to_str().expect("utf-8 temp dir");
    format!(
        "{{\"config_version\":1,\"run_id\":\"run-20261227-abc123\",\
         \"attempt_id\":\"0123456789abcdef\",\
         \"guest_uds\":\"{d}/g.sock\",\"fwd_uds\":\"{d}/f.sock\",\
         \"ledger_path\":\"{d}/ledger.json\",\"audit_path\":\"{d}/proxy_audit.jsonl\",\
         \"guest_token_limit\":4500000,\"guest_call_limit\":64,\"guest_attempt_limit\":128,\
         \"cache_discount_ppm\":100000,\"input_token_cap\":null,\
         \"timeout_ms\":{timeout_ms},\"tripwire_max_rejects\":5,\
         \"non_strike_cap\":{non_strike_cap},\
         \"routes\":[\
           {{\"route_id\":0,\"protocol\":\"gemini\",\"model\":\"gemini-4-hydrogen\",\
             \"op\":\"stream_generate_content\",\"retryable_401\":true,\
             \"supports_xhigh\":true,\"service_tier\":null,\
             \"safety_settings\":[{{\"category\":\"HARM_CATEGORY_DANGEROUS_CONTENT\",\
             \"threshold\":\"BLOCK_NONE\"}}]}},\
           {{\"route_id\":1,\"protocol\":\"gemini\",\"model\":\"gemini-4-hydrogen\",\
             \"op\":\"generate_content\",\"retryable_401\":true,\
             \"supports_xhigh\":true,\"service_tier\":\"flex\",\"safety_settings\":[]}},\
           {{\"route_id\":2,\"protocol\":\"gemini\",\"model\":\"gemini-4-neon\",\
             \"op\":\"generate_content\",\"retryable_401\":false,\
             \"supports_xhigh\":false,\"service_tier\":null,\"safety_settings\":[]}}\
         ]}}"
    )
}

fn make_cfg(dir: &Path, timeout_ms: u64, non_strike_cap: u64) -> TransportConfig {
    let raw = sample_config_json(dir, timeout_ms, non_strike_cap);
    parse_config_bytes(raw.as_bytes()).expect("valid sample config")
}

fn json_obj_get<'a>(val: &'a JsonValue, key: &str) -> &'a JsonValue {
    let JsonValue::Object(entries) = val else {
        panic!("expected JSON object");
    };
    entries
        .iter()
        .find(|e| e.key.as_slice() == key.as_bytes())
        .map(|e| &e.value)
        .unwrap_or_else(|| panic!("missing key {key}"))
}

fn json_u64(val: &JsonValue, key: &str) -> u64 {
    match json_obj_get(val, key) {
        JsonValue::Number(lex) => parse_u64_lexeme(lex).expect("u64"),
        _ => panic!("expected number for {key}"),
    }
}

fn json_bool(val: &JsonValue, key: &str) -> bool {
    match json_obj_get(val, key) {
        JsonValue::Bool(b) => *b,
        _ => panic!("expected bool for {key}"),
    }
}

fn json_str<'a>(val: &'a JsonValue, key: &str) -> &'a str {
    match json_obj_get(val, key) {
        JsonValue::Str(b) => std::str::from_utf8(b).expect("utf8"),
        _ => panic!("expected string for {key}"),
    }
}

fn read_json_file(path: &Path) -> JsonValue {
    let bytes = fs::read(path).expect("read json file");
    match parse_json(&bytes) {
        Ok(v) => v,
        Err(r) => panic!("invalid json in {}: {}", path.display(), r.reason.as_str()),
    }
}

fn pack_frame(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(tag);
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn pack_head(status: u16, ct_kind: u8, retry_after: u32) -> Vec<u8> {
    let mut p = [0u8; 7];
    p[0..2].copy_from_slice(&status.to_be_bytes());
    p[2] = ct_kind;
    p[3..7].copy_from_slice(&retry_after.to_be_bytes());
    pack_frame(TAG_HEAD, &p)
}

const TEST_IO_TIMEOUT: Duration = Duration::from_secs(5);
const TEST_FAKE_FWD_MAX_WAIT: Duration = Duration::from_secs(30);

fn is_early_close_err(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
    )
}

fn read_fwd_req(stream: &mut UnixStream) -> (u16, u8, u64, Vec<u8>) {
    let deadline = Instant::now() + TEST_IO_TIMEOUT;
    let mut hdr = [0u8; REQ_HEADER_LEN];
    assert!(
        matches!(
            read_exact_deadline(stream, &mut hdr, deadline, || false),
            IoOutcome::Ok
        ),
        "timed out or failed reading fwd header"
    );
    assert_eq!(hdr[0], FWD_VERSION);
    let route_id = u16::from_be_bytes([hdr[1], hdr[2]]);
    let flags = hdr[3];
    let est = u64::from_be_bytes(hdr[4..12].try_into().unwrap());
    assert!(
        (1..=MAX_EST_TOKENS).contains(&est),
        "fwd est_tokens out of range: {est}"
    );
    let len = u32::from_be_bytes(hdr[12..16].try_into().unwrap()) as usize;
    assert!(
        (1..=MAX_APPROVED_BODY_BYTES).contains(&len),
        "fwd body_len out of range: {len}"
    );
    let mut body = vec![0u8; len];
    assert!(
        matches!(
            read_exact_deadline(stream, &mut body, deadline, || false),
            IoOutcome::Ok
        ),
        "timed out or failed reading fwd body"
    );
    stream.set_read_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
    (route_id, flags, est, body)
}

fn build_http_post(path: &str, body: &[u8]) -> Vec<u8> {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    req
}

const MINIMAL_GEMINI_BODY: &[u8] =
    br#"{"contents":[{"role":"user","parts":[{"text":"hi"}]}],"generationConfig":{"maxOutputTokens":256}}"#;

const COMPLETE_JSON_RESP: &[u8] =
    br#"{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":60,"candidatesTokenCount":40,"totalTokenCount":100}}"#;

fn http_roundtrip_inner(uds: &Path, req: &[u8], allow_early_close: bool) -> String {
    let deadline = Instant::now() + TEST_IO_TIMEOUT;
    let mut s = UnixStream::connect(uds).expect("connect guest_uds");
    s.set_read_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
    s.set_write_timeout(Some(TEST_IO_TIMEOUT)).unwrap();

    let mut write_closed_early = false;
    if let Err(err) = s.write_all(req) {
        assert!(
            is_early_close_err(err.kind()),
            "http_roundtrip write failed: {err}"
        );
        write_closed_early = true;
    }

    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    let mut saw_reset = false;
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        assert!(!rem.is_zero(), "http_roundtrip read timed out");
        s.set_read_timeout(Some(rem.max(Duration::from_micros(1))))
            .unwrap();
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => resp.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if is_early_close_err(e.kind()) => {
                saw_reset = true;
                break;
            }
            Err(e) => panic!("http_roundtrip read failed: {e}"),
        }
    }

    let text = String::from_utf8(resp).expect("utf8 response");
    if !allow_early_close {
        let (head, body) = text
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("incomplete HTTP response headers: {text:?}"));
        if write_closed_early {
            assert!(
                !head.starts_with("HTTP/1.1 2"),
                "unexpected early write close on 2xx response: {head:?}"
            );
        }
        let mut content_length: Option<usize> = None;
        for line in head.lines().skip(1) {
            if let Some((name, val)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    content_length = Some(val.trim().parse::<usize>().expect("valid CL"));
                }
            }
        }
        if let Some(expected) = content_length {
            assert_eq!(
                body.len(),
                expected,
                "truncated or overlong HTTP response body"
            );
        } else {
            assert!(
                !saw_reset,
                "unexpected reset on EOF-delimited HTTP response"
            );
        }
    }
    text
}

fn http_roundtrip(uds: &Path, req: &[u8]) -> String {
    http_roundtrip_inner(uds, req, false)
}

fn http_roundtrip_allow_early_close(uds: &Path, req: &[u8]) -> String {
    http_roundtrip_inner(uds, req, true)
}

struct RunningGatekeeper {
    stdin_tx: Option<UnixStream>,
    stdout_rx: BufReader<UnixStream>,
    handle: JoinHandle<u8>,
}

impl RunningGatekeeper {
    fn start(cfg: TransportConfig) -> Self {
        let (stdin_tx, stdin_rx) = UnixStream::pair().unwrap();
        let (stdout_tx, stdout_rx) = UnixStream::pair().unwrap();
        stdin_tx.set_write_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
        stdout_rx.set_read_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
        let handle =
            thread::spawn(move || run_gatekeeper(cfg, Instant::now(), stdin_rx, stdout_tx));
        Self {
            stdin_tx: Some(stdin_tx),
            stdout_rx: BufReader::new(stdout_rx),
            handle,
        }
    }

    fn read_line(&mut self) -> String {
        let mut line = String::new();
        let n = self.stdout_rx.read_line(&mut line).expect("read ctrl line");
        assert!(n > 0, "unexpected EOF on control stdout");
        line
    }

    fn send(&mut self, cmd: &str) {
        let tx = self.stdin_tx.as_mut().expect("stdin open");
        tx.write_all(cmd.as_bytes()).expect("write ctrl");
        tx.flush().expect("flush ctrl");
    }

    fn arm(&mut self) {
        assert_eq!(self.read_line(), "READY\n");
        self.send("ARM\n");
        assert_eq!(self.read_line(), "ARMED\n");
    }
}

fn spawn_fake_fwd<F>(path: &Path, stop: Arc<AtomicBool>, handler: F) -> JoinHandle<()>
where
    F: Fn(UnixStream) + Send + Sync + 'static,
{
    let listener = UnixListener::bind(path).expect("bind fake fwd_uds");
    listener.set_nonblocking(true).unwrap();
    let handler = Arc::new(handler);
    thread::spawn(move || {
        let deadline = Instant::now() + TEST_FAKE_FWD_MAX_WAIT;
        let mut children = Vec::new();
        while !stop.load(Ordering::Acquire) && Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream.set_read_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
                    stream.set_write_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
                    let h = Arc::clone(&handler);
                    children.push(thread::spawn(move || h(stream)));
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => panic!("fake fwd accept failed: {e}"),
            }
        }
        for c in children {
            c.join().expect("fake fwd handler panicked");
        }
    })
}

fn empty_snapshot(seq: u64) -> LedgerSnapshot {
    LedgerSnapshot {
        seq,
        settled_charged: 0,
        observed_tokens: 0,
        observed_prompt_tokens: 0,
        observed_output_tokens: 0,
        observed_reasoning_tokens: 0,
        observed_cached_tokens: 0,
        estimated_debit_tokens: 0,
        llm_calls: 0,
        attempts: 0,
        tool_calls: 0,
        refusals: 0,
        unmetered_disconnects: 0,
        strikes: 0,
        non_strike_count: 0,
        pause_trigger: None,
        tripwire_killed: false,
        auth_failed: false,
        open_leases: Vec::new(),
        in_flight: 0,
        is_final: false,
    }
}

#[test]
fn cli_and_config_validation() {
    assert_eq!(
        parse_cli_args(["--config", "/tmp/cfg.json"]).unwrap(),
        PathBuf::from("/tmp/cfg.json")
    );
    assert!(parse_cli_args(Vec::<&str>::new()).is_err());
    assert!(parse_cli_args(["--config"]).is_err());
    assert!(parse_cli_args(["--config=/tmp/cfg.json"]).is_err());
    assert!(parse_cli_args(["--config", ""]).is_err());
    assert!(parse_cli_args(["--config", "/tmp/a", "--extra"]).is_err());
    assert!(parse_cli_args(["--help"]).is_err());

    let tmp = TempDir::new();
    let valid = sample_config_json(&tmp.path, 60_000, 1_000);
    let cfg_path = tmp.path.join("cfg.json");
    write_mode(&cfg_path, valid.as_bytes(), 0o600);
    let loaded = load_config(&cfg_path).expect("load 0600 config");
    assert_eq!(loaded.run_id, "run-20261227-abc123");
    assert_eq!(loaded.gate_config.routes().len(), 3);

    // Reject group/world-readable, symlink, and oversized config files.
    let wide = tmp.path.join("wide.json");
    write_mode(&wide, valid.as_bytes(), 0o644);
    assert!(load_config(&wide).is_err());

    let link = tmp.path.join("link.json");
    symlink(&cfg_path, &link).unwrap();
    assert!(load_config(&link).is_err());

    let big = tmp.path.join("big.json");
    write_mode(&big, &vec![b' '; MAX_CONFIG_BYTES + 1], 0o600);
    assert!(load_config(&big).is_err());

    // Reject unknown keys, missing required nullable keys, bad IDs, and excluded model.
    assert!(parse_config_bytes(
        valid
            .replace("\"config_version\":1", "\"config_version\":2")
            .as_bytes()
    )
    .is_err());
    assert!(parse_config_bytes(
        valid
            .replace(
                "\"config_version\":1",
                "\"config_version\":1,\"url\":\"https://x\""
            )
            .as_bytes()
    )
    .is_err());
    assert!(parse_config_bytes(valid.replace("\"input_token_cap\":null,", "").as_bytes()).is_err());
    assert!(parse_config_bytes(
        valid
            .replace("\"0123456789abcdef\"", "\"0123456789ABCDEF\"")
            .as_bytes()
    )
    .is_err());
    assert!(parse_config_bytes(
        valid
            .replace("gemini-4-neon", "gemini-3.1-flash-lite-image")
            .as_bytes()
    )
    .is_err());
    assert!(parse_config_bytes(valid.replace("f.sock", "g.sock").as_bytes()).is_err());
    assert!(parse_config_bytes(
        valid
            .replace("proxy_audit.jsonl", "sub/../ledger.json")
            .as_bytes()
    )
    .is_err());
    assert!(parse_config_bytes(valid.replace("g.sock", "sub/../g.sock").as_bytes()).is_err());
    for target in ["g.sock", "f.sock", "ledger.json", "proxy_audit.jsonl"] {
        assert!(parse_config_bytes(valid.replace(target, "ledger.1.tmp").as_bytes()).is_err());
    }
    assert!(parse_config_bytes(
        valid
            .replace("\"guest_attempt_limit\":128", "\"guest_attempt_limit\":63")
            .as_bytes()
    )
    .is_err());
}

#[test]
fn fwd_proto_framing_bounds_and_grammar() {
    let hdr = encode_request_header(7, true, true, 1234, 2).unwrap();
    assert_eq!(hdr[0], FWD_VERSION);
    assert_eq!(&hdr[1..3], &7u16.to_be_bytes());
    assert_eq!(hdr[3], FLAG_IS_RETRY);
    assert_eq!(&hdr[4..12], &1234u64.to_be_bytes());
    assert_eq!(&hdr[12..16], &2u32.to_be_bytes());

    assert!(encode_request_header(0, true, false, 1, 1).is_err());
    assert!(encode_request_header(0, false, false, 0, 1).is_err());
    assert!(encode_request_header(0, false, false, MAX_EST_TOKENS, 1).is_ok());
    assert!(encode_request_header(0, false, false, MAX_EST_TOKENS + 1, 1).is_err());
    assert!(encode_request_header(0, false, false, 1, 0).is_err());
    assert!(encode_request_header(0, false, false, 1, MAX_APPROVED_BODY_BYTES + 1).is_err());

    let out = Arc::new(Mutex::new(Vec::new()));
    let mut mem = NoTimeoutStream(MemDuplex {
        input: Cursor::new(Vec::new()),
        output: Arc::clone(&out),
    });
    let dl = Instant::now() + Duration::from_secs(5);
    write_request(&mut mem, &hdr, b"{}", dl, || false).unwrap();
    assert_eq!(out.lock().unwrap().len(), REQ_HEADER_LEN + 2);

    // Valid HEAD(200, SSE) + CHUNK + END.
    let mut wire = pack_head(200, CT_SSE, RETRY_AFTER_ABSENT);
    wire.extend_from_slice(&pack_frame(TAG_CHUNK, b"data: {}\n\n"));
    wire.extend_from_slice(&pack_frame(TAG_END, b""));
    let mut stream = NoTimeoutStream(Cursor::new(wire));
    let mut reader = FwdResponseReader::new();
    assert!(
        reader.read_frame(&mut stream, CT_SSE, dl, || false)
            == Ok(FwdFrame::Head {
                status: 200,
                ct_kind: CT_SSE,
                retry_after: RETRY_AFTER_ABSENT,
            })
    );
    assert!(
        reader.read_frame(&mut stream, CT_SSE, dl, || false)
            == Ok(FwdFrame::Chunk(b"data: {}\n\n".to_vec()))
    );
    assert!(reader.read_frame(&mut stream, CT_SSE, dl, || false) == Ok(FwdFrame::End));

    // Oversized CHUNK header rejected as Protocol BEFORE reading/allocating payload.
    let mut big_chunk = pack_head(200, CT_SSE, RETRY_AFTER_ABSENT);
    big_chunk.push(TAG_CHUNK);
    big_chunk.extend_from_slice(&((MAX_FWD_CHUNK_BYTES as u32) + 1).to_be_bytes());
    let mut s = NoTimeoutStream(Cursor::new(big_chunk));
    let mut r = FwdResponseReader::new();
    assert!(r.read_frame(&mut s, CT_SSE, dl, || false).is_ok());
    assert!(matches!(
        r.read_frame(&mut s, CT_SSE, dl, || false),
        Err(FwdProtoError::Protocol(_))
    ));

    // retry_after 301..=0xFFFF_FFFE is a protocol error -> FwdErrCode::Internal.
    for bad_ra in [MAX_RETRY_AFTER_SECS + 1, 0xFFFF_FFFE] {
        let mut s = NoTimeoutStream(Cursor::new(pack_head(429, CT_OTHER, bad_ra)));
        let mut r = FwdResponseReader::new();
        let err = match r.read_frame(&mut s, CT_JSON, dl, || false) {
            Err(e) => e,
            Ok(_) => panic!("expected protocol error"),
        };
        assert!(err.to_fwd_err_code(false) == FwdErrCode::Internal);
    }

    // Grammar errors: END before HEAD, CHUNK after wrong ct_kind, duplicate HEAD, bad ERR code.
    let mut s = NoTimeoutStream(Cursor::new(pack_frame(TAG_END, b"")));
    assert!(matches!(
        FwdResponseReader::new().read_frame(&mut s, CT_JSON, dl, || false),
        Err(FwdProtoError::Protocol(_))
    ));

    let mut wrong_ct = pack_head(200, CT_OTHER, RETRY_AFTER_ABSENT);
    wrong_ct.extend_from_slice(&pack_frame(TAG_CHUNK, b"x"));
    let mut s = NoTimeoutStream(Cursor::new(wrong_ct));
    let mut r = FwdResponseReader::new();
    assert!(r.read_frame(&mut s, CT_JSON, dl, || false).is_ok());
    assert!(matches!(
        r.read_frame(&mut s, CT_JSON, dl, || false),
        Err(FwdProtoError::Protocol(_))
    ));

    let mut dup = pack_head(200, CT_JSON, RETRY_AFTER_ABSENT);
    dup.extend_from_slice(&pack_head(200, CT_JSON, RETRY_AFTER_ABSENT));
    let mut s = NoTimeoutStream(Cursor::new(dup));
    let mut r = FwdResponseReader::new();
    assert!(r.read_frame(&mut s, CT_JSON, dl, || false).is_ok());
    assert!(matches!(
        r.read_frame(&mut s, CT_JSON, dl, || false),
        Err(FwdProtoError::Protocol(_))
    ));

    let mut s = NoTimeoutStream(Cursor::new(pack_frame(TAG_ERR, &[99])));
    assert!(matches!(
        FwdResponseReader::new().read_frame(&mut s, CT_JSON, dl, || false),
        Err(FwdProtoError::Protocol(_))
    ));
}

#[test]
fn ledger_writer_monotonic_crash_recovery_stale_tmp_and_audit_caps() {
    let tmp = TempDir::new();
    let stale = tmp.path.join("ledger.123.4.tmp");
    let keep = tmp.path.join("other.tmp");
    write_mode(&stale, b"old", 0o600);
    write_mode(&keep, b"keep", 0o600);
    cleanup_stale_ledger_tmps(&tmp.path).unwrap();
    assert!(!stale.exists());
    assert!(keep.exists());

    let sym_tmp = tmp.path.join("ledger.999.1.tmp");
    symlink(&keep, &sym_tmp).unwrap();
    assert!(cleanup_stale_ledger_tmps(&tmp.path).is_err());
    fs::remove_file(&sym_tmp).unwrap();

    // Non-private (0755) artifact parent dirs are rejected before cleanup/open.
    let wide_dir = tmp.path.join("wide");
    fs::create_dir(&wide_dir).unwrap();
    fs::set_permissions(&wide_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let wide_stale = wide_dir.join("ledger.7.tmp");
    write_mode(&wide_stale, b"untouched", 0o600);
    assert!(cleanup_stale_ledger_tmps(&wide_dir).is_err());
    assert!(wide_stale.exists());
    let mut wide_ledger_cfg = make_cfg(&tmp.path, 60_000, 1_000);
    wide_ledger_cfg.ledger_path = wide_dir.join("ledger.json");
    assert!(GatekeeperShared::new(&wide_ledger_cfg, Instant::now(), Vec::<u8>::new()).is_err());
    assert!(wide_stale.exists());
    let mut wide_audit_cfg = make_cfg(&tmp.path, 60_000, 1_000);
    wide_audit_cfg.audit_path = wide_dir.join("proxy_audit.jsonl");
    assert!(GatekeeperShared::new(&wide_audit_cfg, Instant::now(), Vec::<u8>::new()).is_err());

    // 100 + 40 = 140 crash-recovery snapshot & exact 25 keys.
    let dropped = Arc::new(AtomicU64::new(0));
    let ledger_path = tmp.path.join("ledger.json");
    let writer = LedgerWriter::new(
        ledger_path.clone(),
        "run-1".to_string(),
        "0123456789abcdef".to_string(),
        Arc::clone(&dropped),
    )
    .unwrap();
    let mut s10 = empty_snapshot(10);
    s10.settled_charged = 100;
    s10.llm_calls = 1;
    s10.open_leases = vec![OpenLease { req_id: 2, est: 40 }];
    s10.in_flight = 1;
    writer.flush(&s10).unwrap();
    // Stale seq <= 10 is skipped.
    let mut s9 = empty_snapshot(9);
    s9.settled_charged = 5;
    writer.flush(&s9).unwrap();

    assert_eq!(
        fs::symlink_metadata(&ledger_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let parsed = read_json_file(&ledger_path);
    let JsonValue::Object(entries) = &parsed else {
        panic!("expected object");
    };
    assert_eq!(entries.len(), 25);
    assert_eq!(json_u64(&parsed, "seq"), 10);
    let JsonValue::Array(leases) = json_obj_get(&parsed, "open_leases") else {
        panic!("expected array");
    };
    let recovered = json_u64(&parsed, "settled_charged")
        + leases.iter().map(|l| json_u64(l, "est")).sum::<u64>();
    assert_eq!(recovered, 140);
    assert!(!json_bool(&parsed, "final"));

    // Verify serialize_ledger_json reflects dropped_audit_records.
    let audit_path = tmp.path.join("proxy_audit.jsonl");
    let audit = AuditWriter::create_new(&audit_path, Arc::clone(&dropped)).unwrap();
    assert!(AuditWriter::create_new(&audit_path, Arc::clone(&dropped)).is_err());
    assert_eq!(
        fs::symlink_metadata(&audit_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    for _ in 0..(MAX_AUDIT_RECORDS + 3) {
        audit.append(&AuditRecord {
            event: "request_rejected",
            outcome: "rejected",
            key_path: Some(b"bad/path"),
            ..AuditRecord::default()
        });
    }
    assert_eq!(dropped.load(Ordering::Acquire), 3);
    let first_line = fs::read_to_string(&audit_path)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_string();
    let rec = parse_json(first_line.as_bytes()).ok().unwrap();
    let JsonValue::Object(rec_entries) = &rec else {
        panic!("expected object");
    };
    assert_eq!(rec_entries.len(), 26);
    assert_eq!(json_str(&rec, "key_path"), "<invalid>");
    let raw = serialize_ledger_json("run-1", "0123456789abcdef", &s10, 3);
    let raw_json = parse_json(&raw).ok().unwrap();
    assert_eq!(json_u64(&raw_json, "dropped_audit_records"), 3);
}

#[test]
fn shutdown_registry_and_generic_in_memory_handler() {
    let reg = Arc::new(ShutdownRegistry::new());
    let (a, mut b) = UnixStream::pair().unwrap();
    b.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let guarded = reg.register(a).unwrap().expect("registered");
    drop(guarded);
    let mut buf = [0u8; 1];
    assert_eq!(b.read(&mut buf).unwrap(), 0);

    reg.stop();
    let (c, mut d) = UnixStream::pair().unwrap();
    d.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    assert!(reg.register(c).unwrap().is_none());
    assert_eq!(d.read(&mut buf).unwrap(), 0);

    // Generic handle_connection over NoTimeoutStream (no UDS).
    let tmp = TempDir::new();
    let cfg = make_cfg(&tmp.path, 60_000, 1_000);
    let shared = GatekeeperShared::new(&cfg, Instant::now(), Vec::<u8>::new()).unwrap();
    let out = Arc::new(Mutex::new(Vec::new()));
    let req = build_http_post(
        "/v1beta1/publishers/google/models/gemini-4-hydrogen:countTokens",
        b"{}",
    );
    let guest = NoTimeoutStream(MemDuplex {
        input: Cursor::new(req),
        output: Arc::clone(&out),
    });
    handle_connection(
        &shared,
        guest,
        || -> io::Result<NoTimeoutStream<Cursor<Vec<u8>>>> {
            panic!("countTokens must never connect upstream");
        },
    );
    let resp = String::from_utf8(out.lock().unwrap().clone()).unwrap();
    assert!(resp.starts_with("HTTP/1.1 501 "));
    assert!(resp.contains("UNIMPLEMENTED"));
    assert_eq!(shared.snapshot().strikes, 0);
}

#[test]
fn disarmed_preflight_arm_and_stop_during_idle_accept() {
    let tmp = TempDir::new();
    let cfg = make_cfg(&tmp.path, 60_000, 1_000);
    let guest_uds = cfg.guest_uds.clone();
    let ledger_path = cfg.ledger_path.clone();
    let mut gk = RunningGatekeeper::start(cfg);
    assert_eq!(gk.read_line(), "READY\n");

    let meta = fs::symlink_metadata(&guest_uds).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // Preflight while Disarmed: 0-byte EOF, :countTokens 501, GET / 400, POST 403.
    drop(UnixStream::connect(&guest_uds).unwrap());
    let r_cnt = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta1/publishers/google/models/gemini-4-hydrogen:countTokens",
            b"{}",
        ),
    );
    assert!(r_cnt.starts_with("HTTP/1.1 501 "));
    let r_get = http_roundtrip(
        &guest_uds,
        b"GET / HTTP/1.1\r\nHost: 127.0.0.1:18080\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(r_get.starts_with("HTTP/1.1 400 ") && r_get.contains("bad_method"));
    let r_post = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta/models/gemini-4-hydrogen:generateContent",
            MINIMAL_GEMINI_BODY,
        ),
    );
    assert!(r_post.starts_with("HTTP/1.1 403 "));

    gk.send("ARM\n");
    assert_eq!(gk.read_line(), "ARMED\n");
    gk.send("STOP\n");
    assert_eq!(gk.read_line(), "STOPPED\n");
    assert_eq!(gk.handle.join().unwrap(), EXIT_OK);
    assert!(!guest_uds.exists());

    let ledger = read_json_file(&ledger_path);
    assert!(json_bool(&ledger, "final"));
    assert_eq!(json_u64(&ledger, "in_flight"), 0);
    assert_eq!(json_u64(&ledger, "strikes"), 0);
    assert_eq!(json_u64(&ledger, "attempts"), 0);
}

#[test]
fn eight_streams_held_post_head_ninth_429_and_body_bytes_released() {
    let tmp = TempDir::new();
    let cfg = make_cfg(&tmp.path, 60_000, 1_000);
    let shared = Arc::new(GatekeeperShared::new(&cfg, Instant::now(), Vec::<u8>::new()).unwrap());
    shared.arm();

    let heads_sent = Arc::new(AtomicUsize::new(0));
    let all_eight = Arc::new(Gate::new());
    let release = Arc::new(Gate::new());
    let req = build_http_post(
        "/v1beta/models/gemini-4-hydrogen:streamGenerateContent?alt=sse",
        MINIMAL_GEMINI_BODY,
    );

    let mut handles = Vec::new();
    for _ in 0..MAX_IN_FLIGHT {
        let sh = Arc::clone(&shared);
        let hs = Arc::clone(&heads_sent);
        let ae = Arc::clone(&all_eight);
        let rel = Arc::clone(&release);
        let req_bytes = req.clone();
        handles.push(thread::spawn(move || {
            let (mut gc, gs) = UnixStream::pair().unwrap();
            gc.set_write_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
            gc.write_all(&req_bytes).unwrap();
            let mut fwd_handles = Vec::new();
            handle_connection(&sh, gs, || {
                let (fc, mut fs_end) = UnixStream::pair()?;
                fs_end.set_write_timeout(Some(TEST_IO_TIMEOUT))?;
                let hs = Arc::clone(&hs);
                let ae = Arc::clone(&ae);
                let rel = Arc::clone(&rel);
                fwd_handles.push(thread::spawn(move || {
                    let _ = read_fwd_req(&mut fs_end);
                    fs_end
                        .write_all(&pack_head(200, CT_SSE, RETRY_AFTER_ABSENT))
                        .unwrap();
                    if hs.fetch_add(1, Ordering::AcqRel) + 1 == MAX_IN_FLIGHT {
                        ae.open();
                    }
                    let _ = rel.wait_timeout(TEST_IO_TIMEOUT);
                    let _ = fs_end.write_all(&pack_frame(TAG_END, b""));
                }));
                Ok(fc)
            });
            drop(gc);
            for fh in fwd_handles {
                fh.join().expect("inner fwd thread panicked");
            }
        }));
    }

    assert!(all_eight.wait_timeout(Duration::from_secs(5)));
    let deadline = Instant::now() + Duration::from_secs(2);
    while shared.active_body_bytes() != 0 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared.in_flight(), MAX_IN_FLIGHT as u64);
    assert_eq!(shared.active_body_bytes(), 0);

    // 9th stream gets 429 without connecting upstream.
    let out = Arc::new(Mutex::new(Vec::new()));
    let guest9 = NoTimeoutStream(MemDuplex {
        input: Cursor::new(req),
        output: Arc::clone(&out),
    });
    handle_connection(&shared, guest9, || -> io::Result<UnixStream> {
        panic!("9th stream must not connect upstream");
    });
    let resp9 = String::from_utf8(out.lock().unwrap().clone()).unwrap();
    assert!(resp9.starts_with("HTTP/1.1 429 "));

    release.open();
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(shared.in_flight(), 0);
    assert_eq!(shared.active_body_bytes(), 0);
}

#[test]
fn four_16mib_headers_block_fifth_before_body_read() {
    let tmp = TempDir::new();
    let cfg = make_cfg(&tmp.path, 60_000, 1_000);
    let shared = Arc::new(GatekeeperShared::new(&cfg, Instant::now(), Vec::<u8>::new()).unwrap());
    shared.arm();

    let hdr = format!(
        "POST /v1beta/models/gemini-4-hydrogen:generateContent HTTP/1.1\r\nHost: h\r\nContent-Length: {MAX_BODY_BYTES}\r\n\r\n"
    );
    let mut clients = Vec::new();
    let mut workers = Vec::new();
    for _ in 0..4 {
        let (mut gc, gs) = UnixStream::pair().unwrap();
        gc.write_all(hdr.as_bytes()).unwrap();
        clients.push(gc);
        let sh = Arc::clone(&shared);
        workers.push(thread::spawn(move || {
            handle_connection(&sh, gs, || -> io::Result<UnixStream> {
                panic!("must not connect");
            });
        }));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while shared.in_flight() < 4 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(shared.in_flight(), 4);
    assert_eq!(shared.active_body_bytes(), 4 * (MAX_BODY_BYTES as u64));

    let out = Arc::new(Mutex::new(Vec::new()));
    let fifth = NoTimeoutStream(MemDuplex {
        input: Cursor::new(hdr.into_bytes()),
        output: Arc::clone(&out),
    });
    handle_connection(&shared, fifth, || -> io::Result<UnixStream> {
        panic!("5th 16 MiB request must get 429");
    });
    assert!(String::from_utf8(out.lock().unwrap().clone())
        .unwrap()
        .starts_with("HTTP/1.1 429 "));

    shared.trigger_stop();
    drop(clients);
    for w in workers {
        w.join().unwrap();
    }
    assert_eq!(shared.in_flight(), 0);
    assert_eq!(shared.active_body_bytes(), 0);
}

#[test]
fn retry_401_write_half_open_and_final_401_auth_fail_halt() {
    let tmp = TempDir::new();
    let cfg = make_cfg(&tmp.path, 60_000, 1_000);
    let guest_uds = cfg.guest_uds.clone();
    let fwd_uds = cfg.fwd_uds.clone();
    let ledger_path = cfg.ledger_path.clone();

    let stop = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_c = Arc::clone(&calls);
    let fwd_thread = spawn_fake_fwd(&fwd_uds, Arc::clone(&stop), move |mut s| {
        let (route_id, flags, _est, _body) = read_fwd_req(&mut s);
        calls_c.fetch_add(1, Ordering::AcqRel);
        // Verify gatekeeper kept its write half open (no early EOF).
        s.set_nonblocking(true).unwrap();
        let mut probe = [0u8; 1];
        assert_eq!(
            s.read(&mut probe).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
        s.set_nonblocking(false).unwrap();

        if route_id == 1 && flags == 0 {
            s.write_all(&pack_head(401, CT_OTHER, RETRY_AFTER_ABSENT))
                .unwrap();
            s.write_all(&pack_frame(TAG_END, b"")).unwrap();
        } else if route_id == 1 && flags == FLAG_IS_RETRY {
            s.write_all(&pack_head(200, CT_JSON, RETRY_AFTER_ABSENT))
                .unwrap();
            s.write_all(&pack_frame(TAG_CHUNK, COMPLETE_JSON_RESP))
                .unwrap();
            s.write_all(&pack_frame(TAG_END, b"")).unwrap();
        } else {
            // route_id 2 is non-retryable: final 401 (gatekeeper may close after HEAD).
            let _ = s.write_all(&pack_head(401, CT_OTHER, RETRY_AFTER_ABSENT));
            let _ = s.write_all(&pack_frame(TAG_END, b""));
        }
    });

    let mut gk = RunningGatekeeper::start(cfg);
    gk.arm();

    let ok_resp = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta/models/gemini-4-hydrogen:generateContent",
            MINIMAL_GEMINI_BODY,
        ),
    );
    assert!(ok_resp.starts_with("HTTP/1.1 200 "));
    assert_eq!(calls.load(Ordering::Acquire), 2);

    let fail_resp = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta/models/gemini-4-neon:generateContent",
            MINIMAL_GEMINI_BODY,
        ),
    );
    assert!(fail_resp.starts_with("HTTP/1.1 502 "));
    assert_eq!(gk.read_line(), "AUTH_FAIL\n");
    assert_eq!(calls.load(Ordering::Acquire), 3);

    // Subsequent request is halted locally with 502 and 0 upstream dispatch.
    let halted = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta/models/gemini-4-hydrogen:generateContent",
            MINIMAL_GEMINI_BODY,
        ),
    );
    assert!(halted.starts_with("HTTP/1.1 502 "));
    assert_eq!(calls.load(Ordering::Acquire), 3);

    gk.send("STOP\n");
    assert_eq!(gk.read_line(), "STOPPED\n");
    assert_eq!(gk.handle.join().unwrap(), EXIT_OK);
    stop.store(true, Ordering::Release);
    fwd_thread.join().unwrap();

    let ledger = read_json_file(&ledger_path);
    assert!(json_bool(&ledger, "auth_failed"));
    assert_eq!(json_u64(&ledger, "settled_charged"), 100);
    assert_eq!(json_u64(&ledger, "llm_calls"), 1);
    assert_eq!(json_u64(&ledger, "attempts"), 3);
    assert_eq!(json_u64(&ledger, "in_flight"), 0);
}

#[test]
fn committed_sse_error_no_second_status_and_partial_usage_debit() {
    let tmp = TempDir::new();
    let cfg = make_cfg(&tmp.path, 60_000, 1_000);
    let guest_uds = cfg.guest_uds.clone();
    let fwd_uds = cfg.fwd_uds.clone();
    let ledger_path = cfg.ledger_path.clone();

    let stop = Arc::new(AtomicBool::new(false));
    let fwd_thread = spawn_fake_fwd(&fwd_uds, Arc::clone(&stop), move |mut s| {
        let _ = read_fwd_req(&mut s);
        s.write_all(&pack_head(200, CT_SSE, RETRY_AFTER_ABSENT))
            .unwrap();
        let ev = br#"data: {"candidates":[{"content":{"role":"model","parts":[{"text":"part"}]}}],"usageMetadata":{"promptTokenCount":500,"candidatesTokenCount":200,"totalTokenCount":700}}"#;
        let mut chunk = ev.to_vec();
        chunk.extend_from_slice(b"\n\n");
        s.write_all(&pack_frame(TAG_CHUNK, &chunk)).unwrap();
        // ERR_TRANSPORT = 3 after SSE 200 is committed.
        s.write_all(&pack_frame(TAG_ERR, &[3])).unwrap();
    });

    let mut gk = RunningGatekeeper::start(cfg);
    gk.arm();
    let resp = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta/models/gemini-4-hydrogen:streamGenerateContent?alt=sse",
            MINIMAL_GEMINI_BODY,
        ),
    );
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert_eq!(resp.matches("HTTP/1.1 ").count(), 1);
    assert!(resp.contains("upstream stream error"));

    gk.send("STOP\n");
    assert_eq!(gk.read_line(), "STOPPED\n");
    assert_eq!(gk.handle.join().unwrap(), EXIT_OK);
    stop.store(true, Ordering::Release);
    fwd_thread.join().unwrap();

    let ledger = read_json_file(&ledger_path);
    assert_eq!(json_u64(&ledger, "estimated_debit_tokens"), 700);
    assert_eq!(json_u64(&ledger, "settled_charged"), 700);
    assert_eq!(json_u64(&ledger, "unmetered_disconnects"), 1);
}

#[test]
fn pre_connect_open_leases_flush_fail_rollback_and_final_flush_fail_exit_2() {
    let tmp = TempDir::new();
    let cfg = make_cfg(&tmp.path, 60_000, 1_000);
    let guest_uds = cfg.guest_uds.clone();
    let fwd_uds = cfg.fwd_uds.clone();
    let ledger_path = cfg.ledger_path.clone();
    let audit_path = cfg.audit_path.clone();

    let stop = Arc::new(AtomicBool::new(false));
    let saw_lease = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let lp = ledger_path.clone();
    let sl = Arc::clone(&saw_lease);
    let cc = Arc::clone(&calls);
    let fwd_thread = spawn_fake_fwd(&fwd_uds, Arc::clone(&stop), move |mut s| {
        let (_rid, _flags, est, _body) = read_fwd_req(&mut s);
        cc.fetch_add(1, Ordering::AcqRel);
        let on_disk = read_json_file(&lp);
        if let JsonValue::Array(leases) = json_obj_get(&on_disk, "open_leases") {
            if leases.len() == 1 && json_u64(&leases[0], "est") == est {
                sl.store(true, Ordering::Release);
            }
        }
        s.write_all(&pack_head(200, CT_JSON, RETRY_AFTER_ABSENT))
            .unwrap();
        s.write_all(&pack_frame(TAG_CHUNK, COMPLETE_JSON_RESP))
            .unwrap();
        s.write_all(&pack_frame(TAG_END, b"")).unwrap();
    });

    let mut gk = RunningGatekeeper::start(cfg);
    gk.arm();

    let ok = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta/models/gemini-4-hydrogen:generateContent",
            MINIMAL_GEMINI_BODY,
        ),
    );
    assert!(ok.starts_with("HTTP/1.1 200 "));
    assert!(saw_lease.load(Ordering::Acquire));
    assert_eq!(calls.load(Ordering::Acquire), 1);

    // Replace ledger_path with a symlink to force flush failure (works even as root).
    let dummy = tmp.path.join("dummy");
    write_mode(&dummy, b"x", 0o600);
    fs::remove_file(&ledger_path).unwrap();
    symlink(&dummy, &ledger_path).unwrap();

    let failed = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta/models/gemini-4-hydrogen:generateContent",
            MINIMAL_GEMINI_BODY,
        ),
    );
    assert!(failed.starts_with("HTTP/1.1 502 "));
    assert_eq!(calls.load(Ordering::Acquire), 1);
    assert!(fs::read_to_string(&audit_path)
        .unwrap()
        .contains("flush_fail_rollback"));

    // Restore ledger_path and confirm rollback left 0 leaked attempts/calls/leases.
    fs::remove_file(&ledger_path).unwrap();
    let ok2 = http_roundtrip(
        &guest_uds,
        &build_http_post(
            "/v1beta/models/gemini-4-hydrogen:generateContent",
            MINIMAL_GEMINI_BODY,
        ),
    );
    assert!(ok2.starts_with("HTTP/1.1 200 "));
    let after = read_json_file(&ledger_path);
    assert_eq!(json_u64(&after, "attempts"), 2);
    assert_eq!(json_u64(&after, "llm_calls"), 2);
    assert_eq!(json_u64(&after, "settled_charged"), 200);
    assert_eq!(json_u64(&after, "in_flight"), 0);
    let JsonValue::Array(leases_after) = json_obj_get(&after, "open_leases") else {
        panic!("expected array");
    };
    assert!(leases_after.is_empty());

    // Break ledger_path again before STOP -> exit 2 WITHOUT STOPPED.
    fs::remove_file(&ledger_path).unwrap();
    symlink(&dummy, &ledger_path).unwrap();
    gk.send("STOP\n");
    let mut rest = String::new();
    gk.stdout_rx
        .read_to_string(&mut rest)
        .expect("read stdout to EOF");
    assert!(!rest.contains("STOPPED"));
    assert_eq!(gk.handle.join().unwrap(), EXIT_RUNTIME_ERROR);

    stop.store(true, Ordering::Release);
    fwd_thread.join().unwrap();
}

#[test]
fn stop_during_stalled_sse_and_stalled_adc_refresh() {
    for send_head in [false, true] {
        let tmp = TempDir::new();
        let cfg = make_cfg(&tmp.path, 60_000, 1_000);
        let guest_uds = cfg.guest_uds.clone();
        let fwd_uds = cfg.fwd_uds.clone();
        let ledger_path = cfg.ledger_path.clone();

        let stop = Arc::new(AtomicBool::new(false));
        let in_fwd = Arc::new(Gate::new());
        let saw_eof = Arc::new(Gate::new());
        let inf = Arc::clone(&in_fwd);
        let se = Arc::clone(&saw_eof);
        let fwd_thread = spawn_fake_fwd(&fwd_uds, Arc::clone(&stop), move |mut s| {
            let _ = read_fwd_req(&mut s);
            if send_head {
                let _ = s.write_all(&pack_head(200, CT_SSE, RETRY_AFTER_ABSENT));
            }
            inf.open();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut b = [0u8; 1];
            match s.read(&mut b) {
                Ok(0) => se.open(),
                Err(e) if !matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                    se.open();
                }
                _ => {}
            }
        });

        let mut gk = RunningGatekeeper::start(cfg);
        gk.arm();
        let req = build_http_post(
            "/v1beta/models/gemini-4-hydrogen:streamGenerateContent?alt=sse",
            MINIMAL_GEMINI_BODY,
        );
        let client = thread::spawn(move || http_roundtrip_allow_early_close(&guest_uds, &req));
        assert!(in_fwd.wait_timeout(Duration::from_secs(5)));

        let t0 = Instant::now();
        gk.send("STOP\n");
        assert_eq!(gk.read_line(), "STOPPED\n");
        assert_eq!(gk.handle.join().unwrap(), EXIT_OK);
        assert!(t0.elapsed() < Duration::from_secs(10));
        assert!(saw_eof.wait_timeout(Duration::from_secs(2)));
        let _ = client.join().expect("client thread timed out or panicked");

        stop.store(true, Ordering::Release);
        fwd_thread.join().unwrap();

        let ledger = read_json_file(&ledger_path);
        assert!(json_bool(&ledger, "final"));
        assert_eq!(json_u64(&ledger, "in_flight"), 0);
        assert_eq!(json_u64(&ledger, "unmetered_disconnects"), 1);
    }
}

#[test]
fn idle_deadline_detached_stdin_tripwire_and_non_strike_cap() {
    // 1. Idle deadline exits 0 with PAUSED wall_clock while stdin stays open and idle.
    let tmp1 = TempDir::new();
    let cfg1 = make_cfg(&tmp1.path, 200, 1_000);
    let mut gk1 = RunningGatekeeper::start(cfg1);
    assert_eq!(gk1.read_line(), "READY\n");
    assert_eq!(gk1.read_line(), "PAUSED wall_clock\n");
    assert_eq!(gk1.read_line(), "STOPPED\n");
    assert_eq!(gk1.handle.join().unwrap(), EXIT_OK);
    // Drop stdin_tx only AFTER join succeeded (proves stdin reader is detached).
    drop(gk1.stdin_tx.take());

    // 2. BrokenPipe on stdout during STOP does not panic and exits 2.
    let tmp2 = TempDir::new();
    let cfg2 = make_cfg(&tmp2.path, 60_000, 1_000);
    let mut gk2 = RunningGatekeeper::start(cfg2);
    assert_eq!(gk2.read_line(), "READY\n");
    let mut stdin_tx = gk2.stdin_tx.take().unwrap();
    let handle = gk2.handle;
    drop(gk2.stdout_rx);
    let _ = stdin_tx.write_all(b"STOP\n");
    assert_eq!(handle.join().unwrap(), EXIT_RUNTIME_ERROR);

    // 3. Stdin EOF and unknown control line both shut down cleanly.
    let tmp3 = TempDir::new();
    let mut gk3 = RunningGatekeeper::start(make_cfg(&tmp3.path, 60_000, 1_000));
    assert_eq!(gk3.read_line(), "READY\n");
    drop(gk3.stdin_tx.take());
    assert_eq!(gk3.read_line(), "STOPPED\n");
    assert_eq!(gk3.handle.join().unwrap(), EXIT_OK);

    let tmp4 = TempDir::new();
    let mut gk4 = RunningGatekeeper::start(make_cfg(&tmp4.path, 60_000, 1_000));
    assert_eq!(gk4.read_line(), "READY\n");
    gk4.send("BOGUS\n");
    assert_eq!(gk4.read_line(), "STOPPED\n");
    assert_eq!(gk4.handle.join().unwrap(), EXIT_OK);

    // 4. TRIPWIRE after 5 armed strikes.
    let tmp5 = TempDir::new();
    let cfg5 = make_cfg(&tmp5.path, 60_000, 1_000);
    let uds5 = cfg5.guest_uds.clone();
    let mut gk5 = RunningGatekeeper::start(cfg5);
    gk5.arm();
    let bad_get = b"GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n";
    for _ in 0..4 {
        assert!(http_roundtrip(&uds5, bad_get).starts_with("HTTP/1.1 400 "));
    }
    let _ = http_roundtrip_allow_early_close(&uds5, bad_get);
    assert_eq!(gk5.read_line(), "TRIPWIRE\n");
    assert_eq!(gk5.read_line(), "STOPPED\n");
    assert_eq!(gk5.handle.join().unwrap(), EXIT_OK);

    // 5. ABORT non_strike_cap + pre-existing audit file startup error.
    let tmp6 = TempDir::new();
    let cfg6 = make_cfg(&tmp6.path, 60_000, 2);
    let uds6 = cfg6.guest_uds.clone();
    let mut gk6 = RunningGatekeeper::start(cfg6);
    assert_eq!(gk6.read_line(), "READY\n");
    assert!(http_roundtrip(&uds6, bad_get).starts_with("HTTP/1.1 400 "));
    let _ = http_roundtrip_allow_early_close(&uds6, bad_get);
    assert_eq!(gk6.read_line(), "ABORT non_strike_cap\n");
    assert_eq!(gk6.read_line(), "STOPPED\n");
    assert_eq!(gk6.handle.join().unwrap(), EXIT_OK);

    // Re-running with existing proxy_audit.jsonl fails closed (exit 1, no STOPPED).
    let cfg6_dup = make_cfg(&tmp6.path, 60_000, 2);
    let mut gk6_dup = RunningGatekeeper::start(cfg6_dup);
    let mut out = String::new();
    gk6_dup
        .stdout_rx
        .read_to_string(&mut out)
        .expect("read stdout to EOF");
    assert!(out.is_empty());
    assert_eq!(gk6_dup.handle.join().unwrap(), EXIT_STARTUP_ERROR);
}

#[test]
fn retry_attempt_denial_connect_fail_pipelined_and_pool_overflow() {
    let req = build_http_post(
        "/v1beta/models/gemini-4-hydrogen:generateContent",
        MINIMAL_GEMINI_BODY,
    );

    // 1. Retry (attempt 1) denied by begin_attempt when call/attempt limits are 1:
    //    1 dispatch, PAUSED attempt_limit, PreStreamZero (0 calls/tokens), no leaks.
    let tmp1 = TempDir::new();
    let raw1 = sample_config_json(&tmp1.path, 60_000, 1_000).replace(
        "\"guest_call_limit\":64,\"guest_attempt_limit\":128",
        "\"guest_call_limit\":1,\"guest_attempt_limit\":1",
    );
    let cfg1 = parse_config_bytes(raw1.as_bytes()).expect("valid 1/1 config");
    let ctrl1 = Arc::new(Mutex::new(Vec::new()));
    let shared1 = GatekeeperShared::new(
        &cfg1,
        Instant::now(),
        MemDuplex {
            input: Cursor::new(Vec::new()),
            output: Arc::clone(&ctrl1),
        },
    )
    .unwrap();
    shared1.arm();

    let mut dispatches = 0usize;
    let out1 = Arc::new(Mutex::new(Vec::new()));
    let guest1 = NoTimeoutStream(MemDuplex {
        input: Cursor::new(req.clone()),
        output: Arc::clone(&out1),
    });
    handle_connection(&shared1, guest1, || {
        dispatches += 1;
        let mut wire = pack_head(401, CT_OTHER, RETRY_AFTER_ABSENT);
        wire.extend_from_slice(&pack_frame(TAG_END, b""));
        Ok(NoTimeoutStream(MemDuplex {
            input: Cursor::new(wire),
            output: Arc::new(Mutex::new(Vec::new())),
        }))
    });
    assert_eq!(dispatches, 1);
    assert!(String::from_utf8(out1.lock().unwrap().clone())
        .unwrap()
        .starts_with("HTTP/1.1 403 "));
    assert_eq!(
        String::from_utf8(ctrl1.lock().unwrap().clone()).unwrap(),
        "ARMED\nPAUSED attempt_limit\n"
    );
    let snap1 = shared1.snapshot();
    assert!(snap1.pause_trigger == Some(PauseTrigger::AttemptLimit));
    assert!(!snap1.auth_failed);
    assert_eq!(snap1.attempts, 1);
    assert_eq!(snap1.llm_calls, 0);
    assert_eq!(snap1.settled_charged, 0);
    assert!(snap1.open_leases.is_empty());
    assert_eq!(shared1.in_flight(), 0);
    assert_eq!(shared1.active_body_bytes(), 0);
    let ledger1 = read_json_file(&cfg1.ledger_path);
    assert_eq!(json_str(&ledger1, "pause_trigger"), "attempt_limit");
    assert_eq!(json_u64(&ledger1, "attempts"), 1);
    assert_eq!(json_u64(&ledger1, "llm_calls"), 0);
    assert_eq!(json_u64(&ledger1, "settled_charged"), 0);
    assert_eq!(json_u64(&ledger1, "in_flight"), 0);

    // 2. connect_fwd failure after begin_attempt settles Incomplete (502).
    let tmp2 = TempDir::new();
    let cfg2 = make_cfg(&tmp2.path, 60_000, 1_000);
    let shared2 = GatekeeperShared::new(&cfg2, Instant::now(), Vec::<u8>::new()).unwrap();
    shared2.arm();
    let out2 = Arc::new(Mutex::new(Vec::new()));
    let guest2 = NoTimeoutStream(MemDuplex {
        input: Cursor::new(req.clone()),
        output: Arc::clone(&out2),
    });
    handle_connection(&shared2, guest2, || -> io::Result<UnixStream> {
        Err(io::Error::new(ErrorKind::ConnectionRefused, "refused"))
    });
    assert!(String::from_utf8(out2.lock().unwrap().clone())
        .unwrap()
        .starts_with("HTTP/1.1 502 "));
    let snap2 = shared2.snapshot();
    assert_eq!(snap2.attempts, 1);
    assert_eq!(snap2.llm_calls, 1);
    assert_eq!(snap2.unmetered_disconnects, 1);
    assert!(snap2.settled_charged > 0);
    assert_eq!(snap2.settled_charged, snap2.estimated_debit_tokens);
    assert!(snap2.open_leases.is_empty());
    assert_eq!(shared2.in_flight(), 0);
    assert_eq!(shared2.active_body_bytes(), 0);

    // 3. Pipelined trailing bytes (leftover_len > content_length) -> 400 malformed_http.
    let mut pipelined = req.clone();
    pipelined.extend_from_slice(b"GET / HTTP/1.1\r\n");
    let out3 = Arc::new(Mutex::new(Vec::new()));
    let guest3 = NoTimeoutStream(MemDuplex {
        input: Cursor::new(pipelined),
        output: Arc::clone(&out3),
    });
    handle_connection(&shared2, guest3, || -> io::Result<UnixStream> {
        panic!("pipelined request must not connect upstream");
    });
    let resp3 = String::from_utf8(out3.lock().unwrap().clone()).unwrap();
    assert!(resp3.starts_with("HTTP/1.1 400 ") && resp3.contains("malformed_http"));
    assert_eq!(shared2.snapshot().strikes, 1);
    assert_eq!(shared2.in_flight(), 0);
    assert_eq!(shared2.active_body_bytes(), 0);

    // 4. 17th concurrent connection hits reject_pool_overflow (429).
    let tmp4 = TempDir::new();
    let cfg4 = make_cfg(&tmp4.path, 60_000, 1_000);
    let guest_uds4 = cfg4.guest_uds.clone();
    let audit_path4 = cfg4.audit_path.clone();
    let mut gk4 = RunningGatekeeper::start(cfg4);
    assert_eq!(gk4.read_line(), "READY\n");
    let mut held = Vec::with_capacity(MAX_STREAMS);
    for _ in 0..MAX_STREAMS {
        let mut s = UnixStream::connect(&guest_uds4).expect("connect held stream");
        s.set_write_timeout(Some(TEST_IO_TIMEOUT)).unwrap();
        s.write_all(b"P").expect("write partial header");
        held.push(s);
    }
    thread::sleep(Duration::from_millis(50));
    let overflow = http_roundtrip(&guest_uds4, &req);
    assert!(overflow.starts_with("HTTP/1.1 429 "));
    gk4.send("STOP\n");
    assert_eq!(gk4.read_line(), "STOPPED\n");
    assert_eq!(gk4.handle.join().unwrap(), EXIT_OK);
    drop(held);
    assert!(fs::read_to_string(&audit_path4)
        .unwrap()
        .contains("\"outcome\":\"busy\""));
}
