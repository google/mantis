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

//! Fail-closed `/proc/<pid>/status` UID scanner (`mantis-bridge scan-uid`).

use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// POSIX/Linux `ESRCH` ("No such process") errno value.
const ESRCH: i32 = 3;
const MAX_STATUS_BYTES: usize = 65_536;

/// Parsed `State:`, `Uid:`, and `Threads:` fields from a single `/proc/<pid>/status` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStatus {
    pub state: u8,
    /// Real, effective, saved-set, and filesystem UIDs.
    pub uids: [u32; 4],
    /// Thread count in the thread group (`Threads:`).
    pub threads: u32,
}

impl ProcStatus {
    /// Returns `true` when the task state is zombie (`Z`) or dead (`X`).
    pub fn is_exited(&self) -> bool {
        self.state == b'Z' || self.state == b'X'
    }

    /// Returns `true` when `target_uid` appears in any of the four `Uid:` fields.
    pub fn matches_uid(&self, target_uid: u32) -> bool {
        self.uids.contains(&target_uid)
    }

    /// Returns `true` when the task is neither zombie (`Z`) nor dead (`X`)
    /// and `target_uid` appears in any of the four `Uid:` fields.
    pub fn is_live_for_uid(&self, target_uid: u32) -> bool {
        !self.is_exited() && self.matches_uid(target_uid)
    }
}

/// Returns `true` when an I/O error means the process exited mid-scan.
pub fn is_vanished_process_error(err: &io::Error) -> bool {
    err.kind() == ErrorKind::NotFound || err.raw_os_error() == Some(ESRCH)
}

fn is_hws(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn parse_state_value(raw: &[u8]) -> Result<u8, String> {
    let start = raw
        .iter()
        .position(|&b| !is_hws(b))
        .ok_or_else(|| "empty State: line".to_string())?;
    let trimmed = &raw[start..];
    let code = trimmed[0];
    if !code.is_ascii_alphabetic() {
        return Err("malformed State: code".to_string());
    }
    if trimmed.len() > 1 && !is_hws(trimmed[1]) {
        return Err("malformed State: trailing token".to_string());
    }
    Ok(code)
}

fn parse_uid_value(raw: &[u8]) -> Result<[u32; 4], String> {
    let mut uids = [0u32; 4];
    let mut count = 0usize;
    for field in raw.split(|&b| is_hws(b)).filter(|f| !f.is_empty()) {
        if count >= 4 {
            return Err("malformed Uid: line (expected 4 fields)".to_string());
        }
        if !field.iter().all(|b| b.is_ascii_digit()) {
            return Err("malformed Uid: non-decimal field".to_string());
        }
        let text =
            std::str::from_utf8(field).map_err(|_| "malformed Uid: non-UTF-8 field".to_string())?;
        uids[count] = text
            .parse::<u32>()
            .map_err(|_| "malformed Uid: integer overflow".to_string())?;
        count += 1;
    }
    if count != 4 {
        return Err("malformed Uid: line (expected 4 fields)".to_string());
    }
    Ok(uids)
}

fn parse_threads_value(raw: &[u8]) -> Result<u32, String> {
    let mut fields = raw.split(|&b| is_hws(b)).filter(|f| !f.is_empty());
    let field = fields
        .next()
        .ok_or_else(|| "empty Threads: line".to_string())?;
    if fields.next().is_some() {
        return Err("malformed Threads: line (expected 1 field)".to_string());
    }
    if !field.iter().all(|b| b.is_ascii_digit()) {
        return Err("malformed Threads: non-decimal field".to_string());
    }
    let text =
        std::str::from_utf8(field).map_err(|_| "malformed Threads: non-UTF-8 field".to_string())?;
    text.parse::<u32>()
        .map_err(|_| "malformed Threads: integer overflow".to_string())
}

/// Parses raw `/proc/<pid>/status` bytes.
///
/// Parses byte-wise so arbitrary non-UTF-8 bytes in `Name:` are ignored, while
/// rejecting missing, malformed, or duplicate `State:`/`Uid:`/`Threads:` lines
/// (blocking newline-injection spoofing via `prctl(PR_SET_NAME)`).
pub fn parse_proc_status(contents: &[u8]) -> Result<ProcStatus, String> {
    let mut state: Option<u8> = None;
    let mut uids: Option<[u32; 4]> = None;
    let mut threads: Option<u32> = None;

    for line in contents.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"State:") {
            if state.is_some() {
                return Err("duplicate State: line".to_string());
            }
            state = Some(parse_state_value(rest)?);
        } else if let Some(rest) = line.strip_prefix(b"Uid:") {
            if uids.is_some() {
                return Err("duplicate Uid: line".to_string());
            }
            uids = Some(parse_uid_value(rest)?);
        } else if let Some(rest) = line.strip_prefix(b"Threads:") {
            if threads.is_some() {
                return Err("duplicate Threads: line".to_string());
            }
            threads = Some(parse_threads_value(rest)?);
        }
    }

    let state = state.ok_or_else(|| "missing State: line".to_string())?;
    let uids = uids.ok_or_else(|| "missing Uid: line".to_string())?;
    let threads = threads.ok_or_else(|| "missing Threads: line".to_string())?;
    Ok(ProcStatus {
        state,
        uids,
        threads,
    })
}

fn read_status_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => return Ok(buf),
            Ok(n) => {
                if buf.len().saturating_add(n) > MAX_STATUS_BYTES {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "status file exceeded maximum size",
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

fn parse_numeric_entry(name_bytes: &[u8], kind: &str) -> Result<Option<u32>, String> {
    if name_bytes.is_empty() || !name_bytes.iter().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let name_str = std::str::from_utf8(name_bytes)
        .map_err(|_| format!("invalid numeric proc {kind} entry"))?;
    let id = name_str
        .parse::<u32>()
        .map_err(|_| format!("proc {kind} overflows u32: {name_str}"))?;
    Ok(Some(id))
}

fn exited_leader_is_live(status: &ProcStatus, target_uid: u32) -> bool {
    status.matches_uid(target_uid) && status.threads > 1
}

/// Re-reads `/proc/<pid>/status` after `task/` returned `NotFound`/`ESRCH`.
///
/// gVisor's procfs returns `ENOENT` when iterating `/proc/<pid>/task` once the
/// leader reaches `Z`/`X`, while `/proc/<pid>/status` remains readable until
/// the task is dead/reaped. If the process vanished, returns `Ok(None)`; if it
/// is now `Z`/`X`, applies the `Threads:` rule (`CAP_SETUID` is dropped in the
/// hardened container); if it is still live, fails closed.
fn recheck_after_task_vanished(
    status_path: &Path,
    pid: u32,
    target_uid: u32,
    task_err: &io::Error,
) -> Result<Option<bool>, String> {
    match read_status_bounded(status_path) {
        Ok(raw) => {
            let status = parse_proc_status(&raw)
                .map_err(|msg| format!("failed to parse status for pid {pid}: {msg}"))?;
            if status.is_exited() {
                return Ok(Some(exited_leader_is_live(&status, target_uid)));
            }
            Err(format!(
                "task dir unavailable while live pid {pid} status still exists: {task_err}"
            ))
        }
        Err(err) if is_vanished_process_error(&err) => Ok(None),
        Err(err) => Err(format!("failed to re-check status for pid {pid}: {err}")),
    }
}

/// Scans `/proc/<pid>/task/<tid>/status` for a PID whose leader does not match
/// `target_uid` (catching per-thread UIDs). Returns `Ok(Some(true))` if live,
/// `Ok(Some(false))` if no live task matched, or `Ok(None)` if the process
/// vanished mid-scan.
fn scan_pid_tasks(
    pid_dir: &Path,
    status_path: &Path,
    pid: u32,
    target_uid: u32,
) -> Result<Option<bool>, String> {
    let task_dir = pid_dir.join("task");
    let entries = match fs::read_dir(&task_dir) {
        Ok(entries) => entries,
        Err(err) if is_vanished_process_error(&err) => {
            return recheck_after_task_vanished(status_path, pid, target_uid, &err);
        }
        Err(err) => return Err(format!("failed to read task dir for pid {pid}: {err}")),
    };

    for entry_res in entries {
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) if is_vanished_process_error(&err) => {
                return recheck_after_task_vanished(status_path, pid, target_uid, &err);
            }
            Err(err) => return Err(format!("failed to iterate task dir for pid {pid}: {err}")),
        };
        let name = entry.file_name();
        let Some(tid) = parse_numeric_entry(name.as_bytes(), "TID")? else {
            continue;
        };
        let raw = match read_status_bounded(&entry.path().join("status")) {
            Ok(data) => data,
            Err(err) if is_vanished_process_error(&err) => continue,
            Err(err) => {
                return Err(format!(
                    "failed to read status for pid {pid} tid {tid}: {err}"
                ));
            }
        };
        let status = parse_proc_status(&raw)
            .map_err(|msg| format!("failed to parse status for pid {pid} tid {tid}: {msg}"))?;
        if status.is_live_for_uid(target_uid) {
            return Ok(Some(true));
        }
    }
    Ok(Some(false))
}

/// Scans numeric entries under `proc_root` and returns sorted live PIDs matching
/// `target_uid` in any of the four `Uid:` fields.
///
/// - Live leader (not `Z`/`X`) matching `target_uid`: reported live.
/// - Exited leader (`Z`/`X`) matching `target_uid`: reported live iff
///   `Threads > 1` (without requiring `/proc/<pid>/task` to be listable, since
///   gVisor returns `ENOENT` on a zombie leader's `task/` directory).
/// - Exited leader (`Z`/`X`) not matching `target_uid`: dead when
///   `Threads <= 1`; when `Threads > 1`, scans `task/` if listable and
///   tolerates `NotFound`/`ESRCH`.
/// - Live leader not matching `target_uid`: scans `/proc/<pid>/task/*/status`,
///   re-checking `/proc/<pid>/status` on `NotFound`/`ESRCH` (accepting vanished
///   or newly `Z`/`X` leaders via the `Threads:` rule, else failing closed).
///
/// Fails closed if zero numeric PIDs are parsed.
pub fn scan_uid_in(proc_root: &Path, target_uid: u32) -> Result<Vec<u32>, String> {
    let entries = fs::read_dir(proc_root)
        .map_err(|err| format!("failed to read {}: {err}", proc_root.display()))?;
    let mut live_pids = Vec::new();
    let mut parsed_pids = 0usize;

    for entry_res in entries {
        let entry = entry_res.map_err(|err| format!("failed to iterate proc dir: {err}"))?;
        let name = entry.file_name();
        let Some(pid) = parse_numeric_entry(name.as_bytes(), "PID")? else {
            continue;
        };

        let pid_dir = entry.path();
        let status_path = pid_dir.join("status");
        let raw = match read_status_bounded(&status_path) {
            Ok(data) => data,
            Err(err) if is_vanished_process_error(&err) => continue,
            Err(err) => return Err(format!("failed to read status for pid {pid}: {err}")),
        };
        let status = parse_proc_status(&raw)
            .map_err(|msg| format!("failed to parse status for pid {pid}: {msg}"))?;
        if status.is_exited() {
            if status.matches_uid(target_uid) {
                parsed_pids += 1;
                if status.threads > 1 {
                    live_pids.push(pid);
                }
                continue;
            }
            if status.threads <= 1 {
                parsed_pids += 1;
                continue;
            }
        } else if status.matches_uid(target_uid) {
            parsed_pids += 1;
            live_pids.push(pid);
            continue;
        }
        if let Some(task_live) = scan_pid_tasks(&pid_dir, &status_path, pid, target_uid)? {
            parsed_pids += 1;
            if task_live {
                live_pids.push(pid);
            }
        }
    }

    if parsed_pids == 0 {
        return Err(format!(
            "no numeric PIDs parsed under {}",
            proc_root.display()
        ));
    }

    live_pids.sort_unstable();
    Ok(live_pids)
}

/// Scans `/proc` for live processes matching `target_uid`.
pub fn scan_uid(target_uid: u32) -> Result<Vec<u32>, String> {
    scan_uid_in(Path::new("/proc"), target_uid)
}

#[cfg(test)]
mod tests {
    use super::scan_pid_tasks;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn scan_pid_tasks_applies_threads_rule_on_zombie_transition() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("mantis-scan-uid-{}-{nanos}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let status = dir.join("status");

        // Vanished status -> Ok(None).
        assert_eq!(scan_pid_tasks(&dir, &status, 77, 1000), Ok(None));

        // Transitioned to Z with matching UID: live iff Threads > 1.
        fs::write(
            &status,
            b"State:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t1\n",
        )
        .unwrap();
        assert_eq!(scan_pid_tasks(&dir, &status, 77, 1000), Ok(Some(false)));

        fs::write(
            &status,
            b"State:\tZ (zombie)\nUid:\t1000\t1000\t1000\t1000\nThreads:\t2\n",
        )
        .unwrap();
        assert_eq!(scan_pid_tasks(&dir, &status, 77, 1000), Ok(Some(true)));

        // Transitioned to Z with non-matching UID and Threads > 1 -> tolerated as dead.
        fs::write(
            &status,
            b"State:\tZ (zombie)\nUid:\t0\t0\t0\t0\nThreads:\t2\n",
        )
        .unwrap();
        assert_eq!(scan_pid_tasks(&dir, &status, 77, 1000), Ok(Some(false)));

        // Still live while task/ is missing -> fail closed.
        fs::write(
            &status,
            b"State:\tS (sleeping)\nUid:\t0\t0\t0\t0\nThreads:\t1\n",
        )
        .unwrap();
        assert!(scan_pid_tasks(&dir, &status, 77, 1000).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }
}
