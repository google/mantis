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

//! Fail-closed, tar-free `/out` bundle exporter (`mantis-bridge export-out`).
//!
//! Emits an uncompressed, big-endian, length-prefixed `MOUT0001` stream of
//! regular files and bounded skip records so the host never invokes the guest
//! image's `tar` binary or parses guest-produced tar/PAX headers:
//!
//! - Header: 8-byte magic `b"MOUT0001"`.
//! - `TAG_FILE` (`1`): `u8 flags` (`0` or `FLAG_EXEC = 1`, set only for
//!   `pocs/` files with `mode & 0o111 != 0`), `u16 path_len`, `path_bytes`
//!   (canonical relative ASCII path), `u32 data_len`, `data_bytes`.
//! - `TAG_SKIP` (`2`): `u8 reason_code`, `u16 label_len`, `label_bytes`
//!   (sanitized printable ASCII `0x20..=0x7E`, never opened or streamed).
//! - `TAG_END` (`0`): `u32 record_count` (`TAG_FILE` + `TAG_SKIP`),
//!   `u64 total_file_bytes` (sum of `TAG_FILE` `data_len`), followed by EOF.
//!
//! This runs inside the guest as `uid 1000` after `quiesce_uid`; the host
//! decoder still treats the entire byte stream as untrusted and re-enforces
//! every bound and path rule independently.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MAGIC: &[u8; 8] = b"MOUT0001";

pub const TAG_END: u8 = 0;
pub const TAG_FILE: u8 = 1;
pub const TAG_SKIP: u8 = 2;

pub const FLAG_EXEC: u8 = 1;

pub const SKIP_SYMLINK: u8 = 1;
pub const SKIP_HARDLINK: u8 = 2;
pub const SKIP_FIFO: u8 = 3;
pub const SKIP_CHRDEV: u8 = 4;
pub const SKIP_BLKDEV: u8 = 5;
pub const SKIP_SOCKET: u8 = 6;
pub const SKIP_OUT_OF_LAYOUT: u8 = 7;
pub const SKIP_DISALLOWED_NAME: u8 = 8;
pub const SKIP_UNSUPPORTED_TYPE: u8 = 9;

pub const MAX_OUT_MEMBERS: usize = 512;
pub const MAX_OUT_FINDINGS: usize = 200;
pub const MAX_OUT_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_OUT_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_OUT_NAME_BYTES: usize = 512;
pub const MAX_OUT_DIR_DEPTH: usize = 128;
pub const MAX_OUT_STREAM_OVERHEAD_BYTES: u64 = 512 * 1024;
pub const MAX_OUT_STREAM_BYTES: u64 = MAX_OUT_TOTAL_BYTES + MAX_OUT_STREAM_OVERHEAD_BYTES;

const _: () = assert!(
    (MAGIC.len() + MAX_OUT_MEMBERS * (8 + MAX_OUT_NAME_BYTES) + 13) as u64
        <= MAX_OUT_STREAM_OVERHEAD_BYTES
);

/// Resource caps enforced by [`export_out_with_limits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportLimits {
    pub max_members: usize,
    pub max_findings: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_name_bytes: usize,
    pub max_dir_depth: usize,
    pub max_stream_bytes: u64,
}

impl Default for ExportLimits {
    fn default() -> Self {
        Self {
            max_members: MAX_OUT_MEMBERS,
            max_findings: MAX_OUT_FINDINGS,
            max_file_bytes: MAX_OUT_FILE_BYTES,
            max_total_bytes: MAX_OUT_TOTAL_BYTES,
            max_name_bytes: MAX_OUT_NAME_BYTES,
            max_dir_depth: MAX_OUT_DIR_DEPTH,
            max_stream_bytes: MAX_OUT_STREAM_BYTES,
        }
    }
}

/// Summary returned after a complete `MOUT0001` stream has been flushed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExportSummary {
    pub scanned_entries: usize,
    pub record_count: u32,
    pub file_count: u32,
    pub skipped_count: u32,
    pub total_file_bytes: u64,
    pub stream_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirKind {
    Root,
    Findings,
    Patches,
    Pocs,
    PocTree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileClass {
    Finding,
    Patch,
    Poc,
    Skip(u8),
}

struct DirWork {
    path: PathBuf,
    rel: Vec<u8>,
    kind: DirKind,
    depth: usize,
    expected_ino: u64,
}

struct EntryWork {
    path: PathBuf,
    name: OsString,
    rel: Vec<u8>,
    parent_kind: DirKind,
    depth: usize,
}

enum WorkItem {
    Dir(DirWork),
    Entry(EntryWork),
}

struct BoundedWriter<W> {
    inner: W,
    written: u64,
    max_bytes: u64,
}

impl<W: Write> BoundedWriter<W> {
    fn new(inner: W, max_bytes: u64) -> Self {
        Self {
            inner,
            written: 0,
            max_bytes,
        }
    }

    fn write_bytes(&mut self, data: &[u8]) -> Result<(), String> {
        let len = u64::try_from(data.len()).map_err(|_| "stream length overflow".to_string())?;
        let next = self
            .written
            .checked_add(len)
            .ok_or_else(|| "stream length overflow".to_string())?;
        if next > self.max_bytes {
            return Err(format!(
                "output bundle stream exceeds {} bytes",
                self.max_bytes
            ));
        }
        self.inner
            .write_all(data)
            .map_err(|err| format!("failed to write output bundle stream: {err}"))?;
        self.written = next;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), String> {
        self.inner
            .flush()
            .map_err(|err| format!("failed to flush output bundle stream: {err}"))
    }
}

/// Returns true iff `raw` matches `^[A-Za-z0-9_-]{1,64}$`.
pub fn is_valid_guest_id(raw: &[u8]) -> bool {
    (1..=64).contains(&raw.len())
        && raw
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Returns true iff `raw` matches `^[A-Za-z0-9_][A-Za-z0-9._-]{0,254}$`.
///
/// Rejects `.`, `..`, all dotfiles/dotdirs (such as `.git`, `.env`, `.vscode`),
/// leading `-`, whitespace, separators, control bytes, and non-ASCII bytes.
pub fn is_valid_poc_segment(raw: &[u8]) -> bool {
    let Some((&first, rest)) = raw.split_first() else {
        return false;
    };
    raw.len() <= 255
        && (first.is_ascii_alphanumeric() || first == b'_')
        && rest
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Returns true iff `names` contains an embedded bare or linked Git directory
/// layout (case-insensitive `HEAD` with `objects` and `refs`, or `commondir`).
fn has_bare_git_layout(names: &[OsString]) -> bool {
    let mut has_head = false;
    let mut has_objects = false;
    let mut has_refs = false;
    let mut has_commondir = false;
    for name in names {
        let b = name.as_bytes();
        if b.eq_ignore_ascii_case(b"head") {
            has_head = true;
        } else if b.eq_ignore_ascii_case(b"objects") {
            has_objects = true;
        } else if b.eq_ignore_ascii_case(b"refs") {
            has_refs = true;
        } else if b.eq_ignore_ascii_case(b"commondir") {
            has_commondir = true;
        }
    }
    has_head && ((has_objects && has_refs) || has_commondir)
}

fn sanitize_label(raw: &[u8], max_len: usize) -> Vec<u8> {
    let cap = max_len.clamp(1, MAX_OUT_NAME_BYTES);
    if raw.is_empty() {
        return vec![b'?'];
    }
    raw.iter()
        .take(cap)
        .map(|&b| if (0x20..=0x7E).contains(&b) { b } else { b'?' })
        .collect()
}

fn label_for_err(raw: &[u8]) -> String {
    let bytes = sanitize_label(raw, 256);
    String::from_utf8(bytes).unwrap_or_else(|_| "?".to_string())
}

fn classify_dir(parent: DirKind, name: &[u8]) -> Result<DirKind, u8> {
    match parent {
        DirKind::Root => match name {
            b"findings" => Ok(DirKind::Findings),
            b"patches" => Ok(DirKind::Patches),
            b"pocs" => Ok(DirKind::Pocs),
            _ => Err(SKIP_OUT_OF_LAYOUT),
        },
        DirKind::Findings | DirKind::Patches => Err(SKIP_OUT_OF_LAYOUT),
        DirKind::Pocs => {
            if is_valid_guest_id(name) {
                Ok(DirKind::PocTree)
            } else {
                Err(SKIP_OUT_OF_LAYOUT)
            }
        }
        DirKind::PocTree => {
            if is_valid_poc_segment(name) {
                Ok(DirKind::PocTree)
            } else {
                Err(SKIP_DISALLOWED_NAME)
            }
        }
    }
}

fn classify_file(parent: DirKind, name: &[u8]) -> FileClass {
    match parent {
        DirKind::Root | DirKind::Pocs => FileClass::Skip(SKIP_OUT_OF_LAYOUT),
        DirKind::Findings => match name.strip_suffix(b".json") {
            Some(id) if is_valid_guest_id(id) => FileClass::Finding,
            _ => FileClass::Skip(SKIP_OUT_OF_LAYOUT),
        },
        DirKind::Patches => match name.strip_suffix(b".diff") {
            Some(id) if is_valid_guest_id(id) => FileClass::Patch,
            _ => FileClass::Skip(SKIP_OUT_OF_LAYOUT),
        },
        DirKind::PocTree => {
            if is_valid_poc_segment(name) {
                FileClass::Poc
            } else {
                FileClass::Skip(SKIP_DISALLOWED_NAME)
            }
        }
    }
}

fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    // Apply exact kernel ABI bits for O_NOFOLLOW | O_NONBLOCK | O_NOCTTY (no
    // `libc` crate). Linux arm64 defines O_NOFOLLOW as 0o100000, unlike
    // x86_64's 0o400000.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    opts.custom_flags(0o400_000 | 0o4_000 | 0o400);
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    opts.custom_flags(0o100_000 | 0o4_000 | 0o400);
    #[cfg(target_os = "macos")]
    opts.custom_flags(0x0100 | 0x0004 | 0x2_0000);
    #[cfg(not(any(
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64"),
        target_os = "macos"
    )))]
    compile_error!("unsupported target for O_NOFOLLOW | O_NONBLOCK in mantis-bridge export-out");
    opts.open(path)
}

fn read_exact_eof(file: &mut File, expected: usize, rel: &[u8]) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; expected];
    let mut got = 0usize;
    while got < expected {
        match file.read(&mut buf[got..]) {
            Ok(0) => {
                return Err(format!(
                    "file '{}' shrank during export",
                    label_for_err(rel)
                ));
            }
            Ok(n) => got += n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(format!("failed to read '{}': {err}", label_for_err(rel)));
            }
        }
    }
    let mut extra = [0u8; 1];
    loop {
        match file.read(&mut extra) {
            Ok(0) => return Ok(buf),
            Ok(_) => {
                return Err(format!("file '{}' grew during export", label_for_err(rel)));
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(format!(
                    "failed to verify EOF for '{}': {err}",
                    label_for_err(rel)
                ));
            }
        }
    }
}

fn write_skip<W: Write>(
    writer: &mut BoundedWriter<W>,
    reason: u8,
    rel: &[u8],
    max_name_bytes: usize,
) -> Result<(), String> {
    let label = sanitize_label(rel, max_name_bytes);
    let len = u16::try_from(label.len()).map_err(|_| "skip label length overflow".to_string())?;
    let mut hdr = [0u8; 4];
    hdr[0] = TAG_SKIP;
    hdr[1] = reason;
    hdr[2..4].copy_from_slice(&len.to_be_bytes());
    writer.write_bytes(&hdr)?;
    writer.write_bytes(&label)
}

fn write_file<W: Write>(
    writer: &mut BoundedWriter<W>,
    flags: u8,
    rel: &[u8],
    data: &[u8],
) -> Result<(), String> {
    let path_len = u16::try_from(rel.len()).map_err(|_| "file path length overflow".to_string())?;
    let data_len =
        u32::try_from(data.len()).map_err(|_| "file data length overflow".to_string())?;
    let mut hdr = [0u8; 4];
    hdr[0] = TAG_FILE;
    hdr[1] = flags;
    hdr[2..4].copy_from_slice(&path_len.to_be_bytes());
    writer.write_bytes(&hdr)?;
    writer.write_bytes(rel)?;
    writer.write_bytes(&data_len.to_be_bytes())?;
    writer.write_bytes(data)
}

/// Exports `root` as a `MOUT0001` stream using default [`ExportLimits`].
pub fn export_out<W: Write>(root: &Path, out: W) -> Result<ExportSummary, String> {
    export_out_with_limits(root, out, ExportLimits::default())
}

fn dir_label_for_err(rel: &[u8]) -> String {
    if rel.is_empty() {
        ".".to_string()
    } else {
        label_for_err(rel)
    }
}

fn special_file_skip_reason(ft: fs::FileType) -> Option<u8> {
    if ft.is_symlink() {
        Some(SKIP_SYMLINK)
    } else if ft.is_fifo() {
        Some(SKIP_FIFO)
    } else if ft.is_char_device() {
        Some(SKIP_CHRDEV)
    } else if ft.is_block_device() {
        Some(SKIP_BLKDEV)
    } else if ft.is_socket() {
        Some(SKIP_SOCKET)
    } else {
        None
    }
}

fn validate_limits_and_root(root: &Path, limits: &ExportLimits) -> Result<fs::Metadata, String> {
    if limits.max_name_bytes == 0 || limits.max_name_bytes > usize::from(u16::MAX) {
        return Err("invalid max_name_bytes".to_string());
    }
    if limits.max_file_bytes > u64::from(u32::MAX) {
        return Err("invalid max_file_bytes".to_string());
    }
    if u32::try_from(limits.max_members).is_err() {
        return Err("invalid max_members".to_string());
    }

    let root_bytes = root.as_os_str().as_bytes();
    if root_bytes.is_empty() || (root_bytes.len() > 1 && root_bytes.ends_with(b"/")) {
        return Err("export root must be non-empty and have no trailing slash".to_string());
    }
    let root_meta =
        fs::symlink_metadata(root).map_err(|err| format!("cannot stat export root: {err}"))?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err("export root must be a non-symlink directory".to_string());
    }
    Ok(root_meta)
}

struct Exporter<W> {
    writer: BoundedWriter<W>,
    limits: ExportLimits,
    root_dev: u64,
    scanned_entries: usize,
    finding_count: usize,
    file_count: u32,
    skipped_count: u32,
    total_file_bytes: u64,
}

impl<W: Write> Exporter<W> {
    fn new(out: W, limits: ExportLimits, root_dev: u64) -> Result<Self, String> {
        let mut writer = BoundedWriter::new(out, limits.max_stream_bytes);
        writer.write_bytes(MAGIC)?;
        Ok(Self {
            writer,
            limits,
            root_dev,
            scanned_entries: 0,
            finding_count: 0,
            file_count: 0,
            skipped_count: 0,
            total_file_bytes: 0,
        })
    }

    fn emit_skip(&mut self, reason: u8, rel: &[u8]) -> Result<(), String> {
        write_skip(&mut self.writer, reason, rel, self.limits.max_name_bytes)?;
        self.skipped_count += 1;
        Ok(())
    }

    /// Reads and counts directory entries, closing the `ReadDir` fd before
    /// returning so at most one directory descriptor is open at a time.
    fn read_dir_names(&mut self, path: &Path, rel: &[u8]) -> Result<Vec<OsString>, String> {
        let mut names = Vec::new();
        let rd = fs::read_dir(path)
            .map_err(|err| format!("cannot list directory '{}': {err}", dir_label_for_err(rel)))?;
        for entry_res in rd {
            let entry = entry_res.map_err(|err| {
                format!("cannot read directory '{}': {err}", dir_label_for_err(rel))
            })?;
            let name = entry.file_name();
            let nb = name.as_bytes();
            if nb.is_empty() || nb == b"." || nb == b".." {
                continue;
            }
            self.scanned_entries += 1;
            if self.scanned_entries > self.limits.max_members {
                return Err(format!(
                    "output directory exceeds {} members",
                    self.limits.max_members
                ));
            }
            names.push(name);
        }
        Ok(names)
    }

    fn visit_dir(&mut self, dir: DirWork, stack: &mut Vec<WorkItem>) -> Result<(), String> {
        let mut names = self.read_dir_names(&dir.path, &dir.rel)?;
        let post_meta = fs::symlink_metadata(&dir.path).map_err(|err| {
            format!(
                "cannot re-stat directory '{}': {err}",
                dir_label_for_err(&dir.rel)
            )
        })?;
        if post_meta.file_type().is_symlink()
            || !post_meta.file_type().is_dir()
            || post_meta.dev() != self.root_dev
            || post_meta.ino() != dir.expected_ino
        {
            return Err("directory changed during export".to_string());
        }
        if dir.kind == DirKind::PocTree && has_bare_git_layout(&names) {
            return self.emit_skip(SKIP_DISALLOWED_NAME, &dir.rel);
        }
        names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let next_depth = dir
            .depth
            .checked_add(1)
            .ok_or_else(|| "directory depth overflow".to_string())?;
        for name in names.into_iter().rev() {
            let nb = name.as_bytes();
            let mut child_rel =
                Vec::with_capacity(dir.rel.len() + usize::from(!dir.rel.is_empty()) + nb.len());
            if !dir.rel.is_empty() {
                child_rel.extend_from_slice(&dir.rel);
                child_rel.push(b'/');
            }
            child_rel.extend_from_slice(nb);
            let child_path = dir.path.join(&name);
            stack.push(WorkItem::Entry(EntryWork {
                path: child_path,
                name,
                rel: child_rel,
                parent_kind: dir.kind,
                depth: next_depth,
            }));
        }
        Ok(())
    }

    fn visit_entry(&mut self, entry: EntryWork, stack: &mut Vec<WorkItem>) -> Result<(), String> {
        let lmeta = fs::symlink_metadata(&entry.path)
            .map_err(|err| format!("cannot stat '{}': {err}", label_for_err(&entry.rel)))?;
        let ft = lmeta.file_type();
        if let Some(reason) = special_file_skip_reason(ft) {
            return self.emit_skip(reason, &entry.rel);
        }

        if ft.is_dir() {
            if lmeta.dev() != self.root_dev {
                return Err(format!(
                    "directory '{}' crosses filesystem boundary",
                    label_for_err(&entry.rel)
                ));
            }
            let child_kind = match classify_dir(entry.parent_kind, entry.name.as_bytes()) {
                Ok(k) => k,
                Err(reason) => return self.emit_skip(reason, &entry.rel),
            };
            if entry.rel.len() > self.limits.max_name_bytes {
                return Err(format!(
                    "directory path exceeds {} bytes",
                    self.limits.max_name_bytes
                ));
            }
            if entry.depth > self.limits.max_dir_depth {
                return Err(format!(
                    "directory path exceeds maximum depth ({})",
                    self.limits.max_dir_depth
                ));
            }
            stack.push(WorkItem::Dir(DirWork {
                path: entry.path,
                rel: entry.rel,
                kind: child_kind,
                depth: entry.depth,
                expected_ino: lmeta.ino(),
            }));
            return Ok(());
        }

        if !ft.is_file() {
            return self.emit_skip(SKIP_UNSUPPORTED_TYPE, &entry.rel);
        }
        self.export_regular_file(&entry, &lmeta)
    }

    fn export_regular_file(
        &mut self,
        entry: &EntryWork,
        lmeta: &fs::Metadata,
    ) -> Result<(), String> {
        let rel = entry.rel.as_slice();
        if lmeta.dev() != self.root_dev {
            return Err(format!(
                "file '{}' crosses filesystem boundary",
                label_for_err(rel)
            ));
        }
        if lmeta.nlink() == 0 {
            return Err(format!(
                "file '{}' changed during export",
                label_for_err(rel)
            ));
        }
        if lmeta.nlink() > 1 {
            return self.emit_skip(SKIP_HARDLINK, rel);
        }

        let class = match classify_file(entry.parent_kind, entry.name.as_bytes()) {
            FileClass::Skip(reason) => return self.emit_skip(reason, rel),
            other => other,
        };

        if rel.len() > self.limits.max_name_bytes {
            return Err(format!(
                "file path exceeds {} bytes",
                self.limits.max_name_bytes
            ));
        }
        if entry.depth > self.limits.max_dir_depth {
            return Err(format!(
                "file path exceeds maximum depth ({})",
                self.limits.max_dir_depth
            ));
        }
        if class == FileClass::Finding {
            if self.finding_count >= self.limits.max_findings {
                return Err(format!(
                    "output directory exceeds {} findings",
                    self.limits.max_findings
                ));
            }
            self.finding_count += 1;
        }

        let expected_u64 = lmeta.len();
        if expected_u64 > self.limits.max_file_bytes {
            return Err(format!(
                "file '{}' exceeds {} bytes",
                label_for_err(rel),
                self.limits.max_file_bytes
            ));
        }
        let next_total = self
            .total_file_bytes
            .checked_add(expected_u64)
            .ok_or_else(|| "total file bytes overflow".to_string())?;
        if next_total > self.limits.max_total_bytes {
            return Err(format!(
                "output bundle exceeds {} total bytes",
                self.limits.max_total_bytes
            ));
        }
        let expected = usize::try_from(expected_u64)
            .map_err(|_| "file size exceeds address space".to_string())?;

        let mut file = open_readonly_nofollow(&entry.path)
            .map_err(|err| format!("cannot open '{}': {err}", label_for_err(rel)))?;
        let fmeta = file
            .metadata()
            .map_err(|err| format!("cannot fstat '{}': {err}", label_for_err(rel)))?;
        if !fmeta.file_type().is_file()
            || fmeta.dev() != self.root_dev
            || fmeta.dev() != lmeta.dev()
            || fmeta.ino() != lmeta.ino()
            || fmeta.nlink() != 1
            || fmeta.len() != expected_u64
        {
            return Err(format!(
                "file '{}' changed during export",
                label_for_err(rel)
            ));
        }

        let data = read_exact_eof(&mut file, expected, rel)?;
        let flags = if class == FileClass::Poc && (fmeta.permissions().mode() & 0o111) != 0 {
            FLAG_EXEC
        } else {
            0
        };
        write_file(&mut self.writer, flags, rel, &data)?;
        self.file_count += 1;
        self.total_file_bytes = next_total;
        Ok(())
    }

    fn finish(mut self) -> Result<ExportSummary, String> {
        let record_count = self
            .file_count
            .checked_add(self.skipped_count)
            .ok_or_else(|| "record count overflow".to_string())?;
        let mut trailer = [0u8; 13];
        trailer[0] = TAG_END;
        trailer[1..5].copy_from_slice(&record_count.to_be_bytes());
        trailer[5..13].copy_from_slice(&self.total_file_bytes.to_be_bytes());
        self.writer.write_bytes(&trailer)?;
        self.writer.flush()?;

        Ok(ExportSummary {
            scanned_entries: self.scanned_entries,
            record_count,
            file_count: self.file_count,
            skipped_count: self.skipped_count,
            total_file_bytes: self.total_file_bytes,
            stream_bytes: self.writer.written,
        })
    }
}

/// Exports `root` as a deterministic, bounded `MOUT0001` stream into `out`.
pub fn export_out_with_limits<W: Write>(
    root: &Path,
    out: W,
    limits: ExportLimits,
) -> Result<ExportSummary, String> {
    let root_meta = validate_limits_and_root(root, &limits)?;
    let mut exporter = Exporter::new(out, limits, root_meta.dev())?;

    // Iterative pre-order DFS: zero recursion and at most one open ReadDir fd.
    let mut stack = vec![WorkItem::Dir(DirWork {
        path: root.to_path_buf(),
        rel: Vec::new(),
        kind: DirKind::Root,
        depth: 0,
        expected_ino: root_meta.ino(),
    })];

    while let Some(item) = stack.pop() {
        match item {
            WorkItem::Dir(dir) => exporter.visit_dir(dir, &mut stack)?,
            WorkItem::Entry(entry) => exporter.visit_entry(entry, &mut stack)?,
        }
    }

    exporter.finish()
}
