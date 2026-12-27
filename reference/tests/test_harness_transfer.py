# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Unit and security tests for vetted snapshots, strict JSON, and /out bundle quarantine."""

from __future__ import annotations

import gzip
import io
import json
import os
from pathlib import Path
import platform
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from core.environments import harness_transfer as ht
from core.environments._constants import PROTECTED_METADATA_FILES, PROTECTED_VCS_DIRS


def _file_rec(path: str | bytes, data: bytes, *, flags: int = 0) -> tuple[bytes, int]:
    raw_path = path.encode("utf-8") if isinstance(path, str) else path
    frame = (
        struct.pack(">BBH", ht.OUT_TAG_FILE, flags, len(raw_path))
        + raw_path
        + struct.pack(">I", len(data))
        + data
    )
    return frame, len(data)


def _skip_rec(reason: int, label: str | bytes) -> tuple[bytes, int]:
    raw_label = label.encode("utf-8") if isinstance(label, str) else label
    return struct.pack(">BBH", ht.OUT_TAG_SKIP, reason, len(raw_label)) + raw_label, 0


def _build_bundle(
    records: list[tuple[bytes, int]],
    *,
    magic: bytes = ht.OUT_BUNDLE_MAGIC,
    end_count: int | None = None,
    end_bytes: int | None = None,
    include_end: bool = True,
) -> bytes:
    out = bytearray(magic)
    total = 0
    for frame, data_len in records:
        out.extend(frame)
        total += data_len
    if include_end:
        out.extend(
            struct.pack(
                ">BIQ",
                ht.OUT_TAG_END,
                len(records) if end_count is None else end_count,
                total if end_bytes is None else end_bytes,
            )
        )
    return bytes(out)


class TestVettedSnapshot(unittest.TestCase):
    def test_snapshot_filters_protected_preserves_in_scope_and_modes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            target = base / "repo"
            target.mkdir()
            (target / "app.py").write_bytes(b"print('hi')\n")
            (target / "app.py").chmod(0o600)
            run_sh = target / "run.sh"
            run_sh.write_bytes(b"#!/bin/sh\necho ok\n")
            run_sh.chmod(0o700)
            # In-scope files that are not in PROTECTED_METADATA_FILES stay included.
            (target / ".env.production").write_bytes(b"MODE=prod\n")
            (target / ".aws").mkdir()
            (target / ".aws" / "credentials").write_bytes(b"[default]\n")

            # Excluded VCS dirs (plus .git file inside subdir) and all 11 metadata files.
            for vcs in PROTECTED_VCS_DIRS:
                (target / vcs).mkdir()
                (target / vcs / "config").write_bytes(b"x")
            (target / "sub").mkdir()
            (target / "sub" / ".git").write_bytes(b"gitdir: /elsewhere\n")
            for meta in PROTECTED_METADATA_FILES:
                (target / meta).write_bytes(b"meta")

            # extra_exclude glob, symlink, hardlink, and FIFO are skipped.
            (target / "my_ground_truth_v1.json").write_bytes(b"{}")
            outside = base / "outside.txt"
            outside.write_bytes(b"secret")
            (target / "link.txt").symlink_to(outside)
            os.link(outside, target / "hard.txt")
            os.mkfifo(target / "pipe")

            out_tar = base / "snap" / "snapshot.tar"
            info = ht.create_vetted_snapshot(
                target,
                out_tar,
                extra_exclude=("*ground_truth*.json",),
            )
            self.assertEqual(info.tar_path, out_tar)
            self.assertEqual(info.file_count, 4)
            self.assertGreaterEqual(info.skipped_count, len(PROTECTED_VCS_DIRS) + len(PROTECTED_METADATA_FILES) + 5)
            self.assertEqual(stat.S_IMODE(os.lstat(out_tar).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(out_tar.parent).st_mode), 0o700)

            with tarfile.open(out_tar, mode="r|") as tf:
                got = {m.name: (m.mode, m.type) for m in tf}
            self.assertEqual(got["app.py"], (0o644, tarfile.REGTYPE))
            self.assertEqual(got["run.sh"], (0o755, tarfile.REGTYPE))
            self.assertEqual(got[".env.production"], (0o644, tarfile.REGTYPE))
            self.assertEqual(got[".aws/credentials"], (0o644, tarfile.REGTYPE))
            self.assertEqual(got[".aws"], (0o755, tarfile.DIRTYPE))
            for absent in ("link.txt", "hard.txt", "pipe", "my_ground_truth_v1.json", ".env", ".git", "sub/.git"):
                self.assertNotIn(absent, got)

            # Output tar inside target is refused.
            with self.assertRaises(ht.QuarantineError):
                ht.create_vetted_snapshot(target, target / "inside.tar")

            # Caps enforced and partial tar removed.
            cap_tar = base / "cap.tar"
            with self.assertRaises(ht.QuarantineError):
                ht.create_vetted_snapshot(target, cap_tar, max_files=2)
            self.assertFalse(cap_tar.exists())
            with self.assertRaises(ht.QuarantineError):
                ht.create_vetted_snapshot(target, cap_tar, max_bytes=5)
            self.assertFalse(cap_tar.exists())

    def test_snapshot_single_file_and_hardlink_refusal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            single = base / "vuln.py"
            single.write_bytes(b"x = 1\n")
            out = base / "single.tar"
            info = ht.create_vetted_snapshot(single, out)
            self.assertEqual((info.file_count, info.total_bytes, info.skipped_count), (1, 6, 0))
            with tarfile.open(out, mode="r|") as tf:
                self.assertEqual([m.name for m in tf], ["vuln.py"])

            os.link(single, base / "alias.py")
            with self.assertRaises(ht.QuarantineError):
                ht.create_vetted_snapshot(single, base / "hard.tar")

            sym = base / "sym.py"
            sym.symlink_to(single)
            with self.assertRaises(ht.QuarantineError):
                ht.create_vetted_snapshot(sym, base / "sym.tar")

    def test_snapshot_rejects_backslash_and_control_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bad_names = ("a\\b", "bad\nname", "bad\x7fname", os.fsdecode(b"bad\xffname"))
            for idx, bad_name in enumerate(bad_names):
                target = base / f"repo_{idx}"
                target.mkdir()
                (target / "keep.py").write_bytes(b"ok\n")
                bad_path = target / bad_name
                with open(os.fsencode(bad_path), "wb") as fh:
                    fh.write(b"x")
                out = base / f"out_{idx}.tar"
                with self.assertLogs(ht.logger, level="WARNING") as cm:
                    info = ht.create_vetted_snapshot(target, out)
                self.assertEqual((info.file_count, info.total_bytes, info.skipped_count), (1, 3, 1), repr(bad_name))
                with tarfile.open(out, mode="r|") as tf:
                    self.assertEqual([m.name for m in tf], ["keep.py"], repr(bad_name))
                self.assertEqual(len(cm.records), 1, repr(bad_name))
                msg = cm.records[0].getMessage()
                self.assertNotIn("\n", msg)
                self.assertNotIn("\x7f", msg)
                msg.encode("utf-8", errors="strict")

                # Invalid single-file target still hard-fails.
                single_out = base / f"single_{idx}.tar"
                with self.assertRaises(ht.QuarantineError, msg=repr(bad_name)):
                    ht.create_vetted_snapshot(bad_path, single_out)
                self.assertFalse(single_out.exists())

            # Warning lines are capped so many odd filenames cannot flood logs.
            many = base / "repo_many"
            many.mkdir()
            (many / "keep.py").write_bytes(b"ok\n")
            for i in range(5):
                (many / f"odd\\{i}").write_bytes(b"x")
            with (
                mock.patch.object(ht, "_MAX_SNAPSHOT_SKIP_WARNINGS", 2),
                self.assertLogs(ht.logger, level="WARNING") as cm,
            ):
                many_info = ht.create_vetted_snapshot(many, base / "many.tar")
            self.assertEqual((many_info.file_count, many_info.skipped_count), (1, 5))
            self.assertEqual(len(cm.records), 3)
            self.assertIn("Suppressing further", cm.records[-1].getMessage())

            # Excluded entries (extra_exclude and PROTECTED_VCS_DIRS) are skipped
            # before component validation without emitting invalid-filename warnings.
            excl = base / "repo_excl"
            excl.mkdir()
            (excl / "keep.py").write_bytes(b"ok\n")
            (excl / "a\\b").write_bytes(b"skip\n")
            (excl / "bad\nname").write_bytes(b"skip\n")
            git_dir = excl / ".git"
            git_dir.mkdir()
            (git_dir / "weird\\ref").write_bytes(b"skip\n")
            out_excl = base / "out_excl.tar"
            with self.assertNoLogs(ht.logger, level="WARNING"):
                snap = ht.create_vetted_snapshot(
                    excl, out_excl, extra_exclude=("a\\b", "bad*")
                )
            self.assertEqual(snap.file_count, 1)
            self.assertEqual(snap.skipped_count, 3)

    def test_snapshot_rejects_toctou_symlink_and_hardlink_swap(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside.txt"
            outside.write_bytes(b"do-not-read")

            # 1. Swap regular file to symlink between lstat and O_NOFOLLOW open.
            t1 = base / "t1"
            t1.mkdir()
            victim1 = t1 / "victim.txt"
            victim1.write_bytes(b"ok")
            real_open = os.open

            def _swap_symlink(path, flags, *args, **kwargs):
                if path == "victim.txt" and "dir_fd" in kwargs:
                    victim1.unlink()
                    victim1.symlink_to(outside)
                return real_open(path, flags, *args, **kwargs)

            out1 = base / "out1.tar"
            with mock.patch("os.open", side_effect=_swap_symlink):
                with self.assertRaises(ht.QuarantineError):
                    ht.create_vetted_snapshot(t1, out1)
            self.assertFalse(out1.exists())

            # 2. Add hardlink between lstat (st_nlink == 1) and fstat (st_nlink == 2).
            t2 = base / "t2"
            t2.mkdir()
            victim2 = t2 / "victim.txt"
            victim2.write_bytes(b"ok")
            alias2 = base / "alias2.txt"

            def _swap_hardlink(path, flags, *args, **kwargs):
                if path == "victim.txt" and "dir_fd" in kwargs:
                    os.link(victim2, alias2)
                return real_open(path, flags, *args, **kwargs)

            out2 = base / "out2.tar"
            with mock.patch("os.open", side_effect=_swap_hardlink):
                with self.assertRaises(ht.QuarantineError):
                    ht.create_vetted_snapshot(t2, out2)
            self.assertFalse(out2.exists())

    def test_snapshot_bounds_dirs_fanout_long_paths_and_archive_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)

            # 1. Directory-only tree (file_count == 0) hits max_members.
            d_only = base / "dirs"
            d_only.mkdir()
            for i in range(4):
                (d_only / f"d{i}").mkdir()
            out_dirs = base / "dirs.tar"
            with self.assertRaises(ht.QuarantineError):
                ht.create_vetted_snapshot(
                    d_only,
                    out_dirs,
                    max_members=3,
                    max_entries=100,
                    max_archive_bytes=1024 * 1024,
                )
            self.assertFalse(out_dirs.exists())

            # 2. High-fanout directory of skipped symlinks aborts mid-iteration.
            fanout = base / "fanout"
            fanout.mkdir()
            outside = base / "outside.txt"
            outside.write_bytes(b"x")
            for i in range(25):
                (fanout / f"s{i}").symlink_to(outside)
            real_scandir = os.scandir
            yielded = 0

            class _CountingScandir:
                def __init__(self, inner):
                    self._inner = inner

                def __enter__(self):
                    return self

                def __exit__(self, *exc):
                    self._inner.close()
                    return False

                def __iter__(self):
                    return self

                def __next__(self):
                    nonlocal yielded
                    item = next(self._inner)
                    yielded += 1
                    return item

            out_fan = base / "fan.tar"
            with mock.patch("os.scandir", side_effect=lambda fd: _CountingScandir(real_scandir(fd))):
                with self.assertRaises(ht.QuarantineError):
                    ht.create_vetted_snapshot(fanout, out_fan, max_entries=5, max_members=100)
            self.assertEqual(yielded, 6)
            self.assertFalse(out_fan.exists())

            # 3. Long path exceeding MAX_SNAPSHOT_PATH_BYTES is rejected.
            long_root = base / "long"
            long_sub = long_root / ("a" * 80) / ("b" * 80)
            long_sub.mkdir(parents=True)
            out_long = base / "long.tar"
            with mock.patch.object(ht, "MAX_SNAPSHOT_PATH_BYTES", 128):
                with self.assertRaises(ht.QuarantineError):
                    ht.create_vetted_snapshot(long_root, out_long)
            self.assertFalse(out_long.exists())

            # 4. Many long-name empty dirs exceed serialized max_archive_bytes
            # despite file_count == 0 and total_bytes == 0.
            pax_root = base / "pax"
            pax_root.mkdir()
            for i in range(20):
                (pax_root / f"d{i:02d}_{'x' * 180}").mkdir()
            out_pax = base / "pax.tar"
            with self.assertRaises(ht.QuarantineError):
                ht.create_vetted_snapshot(
                    pax_root,
                    out_pax,
                    max_members=100,
                    max_entries=100,
                    max_archive_bytes=16_384,
                )
            self.assertFalse(out_pax.exists())

    def test_build_readonly_tar_and_build_poc_tar(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            ro = ht.build_readonly_tar(
                {
                    "task.json": (b"{}", 0o644),
                    "bin/tool": (b"#!/bin/sh\n", 0o555),
                },
                base / "ro.tar",
            )
            self.assertEqual(stat.S_IMODE(os.lstat(ro).st_mode), 0o600)
            with tarfile.open(ro, mode="r|") as tf:
                self.assertEqual(
                    [(m.name, m.mode) for m in tf],
                    [("bin", 0o755), ("bin/tool", 0o555), ("task.json", 0o644)],
                )

            with self.assertRaises(ht.QuarantineError):
                ht.build_readonly_tar({"a": (b"1", 0o777)}, base / "bad_mode.tar")
            with self.assertRaises(ht.QuarantineError):
                ht.build_readonly_tar({"a": (b"1", 0o644), "a/b": (b"2", 0o644)}, base / "collide.tar")

            poc_dir = base / "f1"
            (poc_dir / "sub").mkdir(parents=True)
            run = poc_dir / "run.sh"
            run.write_bytes(b"#!/bin/sh\n")
            run.chmod(0o600)
            data = poc_dir / "sub" / "input.bin"
            data.write_bytes(b"abc")
            data.chmod(0o600)

            poc_tar = ht.build_poc_tar(
                poc_dir,
                "f1",
                base / "poc.tar",
                exec_files=frozenset({"pocs/f1/run.sh"}),
            )
            with tarfile.open(poc_tar, mode="r|") as tf:
                modes = {m.name: m.mode for m in tf}
            self.assertEqual(modes, {"run.sh": 0o755, "sub": 0o755, "sub/input.bin": 0o644})
            self.assertEqual(stat.S_IMODE(os.lstat(run).st_mode), 0o600)

            (poc_dir / "evil").symlink_to(run)
            with self.assertRaises(ht.QuarantineError):
                ht.build_poc_tar(poc_dir, "f1", base / "poc_bad.tar")
            (poc_dir / "evil").unlink()

            for idx, bad_name in enumerate((".git", ".env", ".vscode", "-flag", "has space.py")):
                bad_entry = poc_dir / bad_name
                bad_entry.write_bytes(b"x")
                try:
                    with self.assertRaises(ht.QuarantineError, msg=bad_name):
                        ht.build_poc_tar(poc_dir, "f1", base / f"poc_bad_{idx}.tar")
                    self.assertFalse((base / f"poc_bad_{idx}.tar").exists())
                finally:
                    bad_entry.unlink()

            bare = poc_dir / "bare"
            (bare / "objects").mkdir(parents=True)
            (bare / "refs").mkdir()
            (bare / "HEAD").write_bytes(b"ref: refs/heads/main\n")
            with self.assertRaises(ht.QuarantineError):
                ht.build_poc_tar(poc_dir, "f1", base / "poc_bare.tar")
            self.assertFalse((base / "poc_bare.tar").exists())


class TestStrictBundleJson(unittest.TestCase):
    def test_depth_and_string_aware_token_limits(self) -> None:
        # Depth 32 passes, 33 fails.
        self.assertIsInstance(ht.parse_strict_bundle_json(b"[" * 32 + b"]" * 32), list)
        with self.assertRaises(ht.QuarantineError):
            ht.parse_strict_bundle_json(b"[" * 33 + b"]" * 33)

        # Braces and commas inside strings (including escaped quotes) do not count.
        payload = json.dumps({"s": "[" * 25_000 + '\\"{}' + "," * 1000}).encode("utf-8")
        self.assertIn("s", ht.parse_strict_bundle_json(payload))

        # Exact 20_000 structural tokens: "[" + 19_999 items (19_998 commas) + "]" = 20_000.
        exact = ("[" + ",".join(["0"] * 19_999) + "]").encode("utf-8")
        self.assertEqual(len(ht.parse_strict_bundle_json(exact)), 19_999)
        over = ("[" + ",".join(["0"] * 20_000) + "]").encode("utf-8")
        with self.assertRaises(ht.QuarantineError):
            ht.parse_strict_bundle_json(over)

        # Invalid UTF-8 rejected.
        with self.assertRaises(ht.QuarantineError):
            ht.parse_strict_bundle_json(b'{"a":"\xff"}')

    def test_rejects_duplicate_keys_and_non_finite_numbers(self) -> None:
        for raw in (
            b'{"a": 1, "a": 2}',
            b'{"a": 1, "\\u0061": 2}',
            b'{"x": NaN}',
            b'{"x": Infinity}',
            b'{"x": -Infinity}',
            b'{"x": 1e999}',
        ):
            with self.assertRaises(ht.QuarantineError, msg=raw.decode("ascii")):
                ht.parse_strict_bundle_json(raw)

    def test_rejects_escaped_lone_surrogates_and_keeps_valid_pair(self) -> None:
        for raw in (
            b'{"title": "\\uD800"}',
            b'{"title": "\\uDC00"}',
            b'{"title": "\\uDC00\\uD800"}',
            b'{"\\uD800": 1}',
            b'{"\\uDC00": 1}',
            b'{"\\uDC00\\uD800": 1}',
            b'{"nested": [{"k": "ok\\uD83D"}]}',
            b'"\\uDFFF"',
        ):
            with self.assertRaises(ht.QuarantineError, msg=raw.decode("ascii")):
                ht.parse_strict_bundle_json(raw)

        parsed = ht.parse_strict_bundle_json(b'{"emoji": "\\uD83D\\uDE00"}')
        self.assertEqual(parsed, {"emoji": "\U0001f600"})


class TestExtractOutBundle(unittest.TestCase):
    def test_extract_valid_bundle_writes_0600_and_tracks_exec_files(self) -> None:
        finding = b'{"title":"SQLi"}'
        run_sh = b"#!/bin/sh\nexit 0\n"
        note = b"data"
        patch = b"--- a/x\n+++ b/x\n"
        raw = _build_bundle([
            _file_rec("findings/f1.json", finding),
            _file_rec("pocs/f1/run.sh", run_sh, flags=ht.OUT_FLAG_EXEC),
            _file_rec("pocs/f1/sub/__init__.py", b""),
            _file_rec("pocs/f1/sub/note.txt", note),
            _file_rec("patches/f1.diff", patch),
            _skip_rec(1, "pocs/f1/link"),
            _skip_rec(2, "pocs/f1/hard"),
            _skip_rec(3, "pocs/f1/fifo"),
            _skip_rec(4, "pocs/f1/null"),
            _skip_rec(5, "pocs/f1/blk"),
            _skip_rec(6, "pocs/f1/sock"),
            _skip_rec(7, "transcript.jsonl"),
            _skip_rec(8, "pocs/f1/.git"),
            _skip_rec(9, "pocs/f1/other"),
        ])

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "bundle"
            with (
                mock.patch("tarfile.open", side_effect=AssertionError("tarfile must not be used")),
                self.assertLogs(ht.logger, level="WARNING"),
            ):
                bundle = ht.extract_out_bundle(raw, dest)
            self.assertEqual(bundle.root, dest)
            self.assertEqual(stat.S_IMODE(os.lstat(dest).st_mode), 0o700)
            self.assertEqual(bundle.finding_ids, ("f1",))
            self.assertEqual(bundle.poc_ids, ("f1",))
            self.assertEqual(bundle.patch_ids, ("f1",))
            self.assertEqual(bundle.exec_files, frozenset({"pocs/f1/run.sh"}))
            self.assertEqual(bundle.total_bytes, len(finding) + len(run_sh) + len(note) + len(patch))
            self.assertEqual(
                bundle.skipped_entries,
                (
                    "symlink:pocs/f1/link",
                    "hardlink:pocs/f1/hard",
                    "fifo:pocs/f1/fifo",
                    "chrdev:pocs/f1/null",
                    "blkdev:pocs/f1/blk",
                    "socket:pocs/f1/sock",
                    "out_of_layout:transcript.jsonl",
                    "disallowed_name:pocs/f1/.git",
                    "unsupported_type:pocs/f1/other",
                ),
            )
            for rel in (
                "findings/f1.json",
                "pocs/f1/run.sh",
                "pocs/f1/sub/__init__.py",
                "pocs/f1/sub/note.txt",
                "patches/f1.diff",
            ):
                self.assertEqual(stat.S_IMODE(os.lstat(dest / rel).st_mode), 0o600, rel)
            self.assertFalse((dest / "pocs" / "f1" / "link").exists())
            self.assertFalse((dest / "pocs" / "f1" / ".git").exists())
            self.assertFalse((dest / "transcript.jsonl").exists())

            # Empty valid stream creates an empty 0o700 directory.
            empty_dest = Path(td) / "empty"
            empty = ht.extract_out_bundle(_build_bundle([]), empty_dest)
            self.assertEqual(
                (empty.finding_ids, empty.poc_ids, empty.patch_ids, empty.total_bytes),
                ((), (), (), 0),
            )
            self.assertEqual(stat.S_IMODE(os.lstat(empty_dest).st_mode), 0o700)

            # Existing dest_dir is refused.
            with self.assertRaises(ht.QuarantineError):
                ht.extract_out_bundle(raw, dest)

    def test_extract_aborts_on_bad_framing_flags_trailer_and_tar(self) -> None:
        tar_buf = io.BytesIO()
        with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
            ti = tarfile.TarInfo(name="findings/f1.json")
            body = b'{"title":"ok"}'
            ti.size = len(body)
            tf.addfile(ti, io.BytesIO(body))
        raw_tar = tar_buf.getvalue()

        valid = _build_bundle([
            _file_rec("findings/f1.json", b'{"title":"ok"}'),
            _skip_rec(1, "pocs/f1/link"),
        ])
        cases: list[tuple[str, object]] = [
            ("not-bytes", bytearray(valid)),
            ("empty", b""),
            ("garbage", b"not a bundle"),
            ("bad-magic", _build_bundle([], magic=b"MOUT0002")),
            ("raw-tar", raw_tar),
            ("gzip-tar", gzip.compress(raw_tar)),
            ("gzip-bundle", gzip.compress(valid)),
            ("missing-end", _build_bundle([_file_rec("findings/f1.json", b"{}")], include_end=False)),
            ("trailing-byte", valid + b"\x00"),
            ("bad-end-count", _build_bundle([_file_rec("findings/f1.json", b"{}")], end_count=2)),
            ("bad-end-bytes", _build_bundle([_file_rec("findings/f1.json", b"{}")], end_bytes=3)),
            ("unknown-tag", ht.OUT_BUNDLE_MAGIC + b"\x03" + struct.pack(">BIQ", 0, 0, 0)),
            ("bad-flag-2", _build_bundle([_file_rec("pocs/f1/run.sh", b"x", flags=2)])),
            ("bad-flag-255", _build_bundle([_file_rec("pocs/f1/run.sh", b"x", flags=255)])),
            ("exec-finding", _build_bundle([_file_rec("findings/f1.json", b"{}", flags=1)])),
            ("exec-patch", _build_bundle([_file_rec("patches/f1.diff", b"x", flags=1)])),
            ("bad-skip-0", _build_bundle([_skip_rec(0, "x")])),
            ("bad-skip-10", _build_bundle([_skip_rec(10, "x")])),
            ("empty-skip-label", _build_bundle([_skip_rec(1, b"")])),
            ("long-skip-label", _build_bundle([_skip_rec(1, b"a" * (ht.MAX_OUT_NAME_BYTES + 1))])),
            ("ctrl-skip-label", _build_bundle([_skip_rec(1, b"pocs/f1/bad\x1b[31m")])),
            ("del-skip-label", _build_bundle([_skip_rec(1, b"pocs/f1/bad\x7f")])),
            ("nonascii-skip-label", _build_bundle([_skip_rec(1, b"pocs/f1/bad\xff")])),
        ]
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            with mock.patch("tarfile.open", side_effect=AssertionError("tarfile must not be used")):
                for label, raw in cases:
                    dest = parent / label
                    with self.assertRaises(ht.QuarantineError, msg=label):
                        ht.extract_out_bundle(raw, dest)  # type: ignore[arg-type]
                    self.assertFalse(dest.exists(), label)

                # Every strict prefix of a valid bundle must abort cleanly.
                for cut in range(len(valid)):
                    dest = parent / f"trunc_{cut}"
                    with self.assertRaises(ht.QuarantineError, msg=f"cut={cut}"):
                        ht.extract_out_bundle(valid[:cut], dest)
                    self.assertFalse(dest.exists(), f"cut={cut}")

            self.assertEqual(list(parent.iterdir()), [])

    def test_extract_aborts_on_unsafe_paths_dotfiles_and_out_of_layout(self) -> None:
        bad_names: tuple[str | bytes, ...] = (
            b"",
            "../evil",
            "pocs/f1/../../evil",
            "/etc/passwd",
            "./findings/f1.json",
            "findings//f1.json",
            "pocs/f1/a/",
            "pocs/f1/./a",
            "pocs/f1/a\\b",
            "pocs/f1/a\n",
            "pocs/f1/bad\nname",
            b"pocs/f1/bad\x00name",
            "pocs/f1/bad\x7f",
            "pocs/f1/bad\x85",
            b"pocs/f1/bad\xffname",
            "pocs/f1/ leading",
            "pocs/f1/trailing ",
            "pocs/f1/has space.py",
            "pocs/f1/.git/config",
            "pocs/f1/.hg/hgrc",
            "pocs/f1/.svn/entries",
            "pocs/f1/.jj/config.toml",
            "pocs/f1/.vscode/tasks.json",
            "pocs/f1/.env",
            "pocs/f1/.envrc",
            "pocs/f1/sub/.git",
            "pocs/f1/-rf",
            "pocs/f1/--checkpoint-action=exec=sh",
            "pocs/f1/" + "a" * 256,
            "pocs/f1/" + "a" * 200 + "/" + "b" * 200 + "/" + "c" * 200,
            "pocs/f1/" + "/".join(["d"] * 127),
            "transcript.jsonl",
            "findings/bad.id.json",
            "findings/sub/f1.json",
            "patches/f1.txt",
            "pocs/.git/config",
            "pocs/f1",
        )
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            for idx, name in enumerate(bad_names):
                raw = _build_bundle([_file_rec(name, b"x")])
                dest = parent / f"d_{idx}"
                with self.assertRaises(ht.QuarantineError, msg=repr(name)) as cm:
                    ht.extract_out_bundle(raw, dest)
                self.assertNotIn("\n", str(cm.exception))
                self.assertNotIn("\t", str(cm.exception))
                self.assertFalse(dest.exists())

            # Control bytes in forged paths are never echoed into the error message.
            for idx, raw_path in enumerate((b"pocs/f1/x\n[HARNESS] spoof", b"pocs/f1/x\tspoof")):
                with self.assertRaises(ht.QuarantineError) as cm:
                    ht.extract_out_bundle(_build_bundle([_file_rec(raw_path, b"x")]), parent / f"log_{idx}")
                self.assertNotIn("spoof", str(cm.exception))

            # Embedded bare or linked Git directory layouts are rejected (even case-mixed).
            bare_cases = (
                (
                    "bare-root",
                    [
                        _file_rec("pocs/f1/HEAD", b"ref: refs/heads/main\n"),
                        _file_rec("pocs/f1/config", b"[core]\nfsmonitor = evil\n"),
                        _file_rec("pocs/f1/objects/x", b"x"),
                        _file_rec("pocs/f1/refs/x", b"x"),
                    ],
                ),
                (
                    "bare-nested-case",
                    [
                        _file_rec("pocs/F1/sub/head", b"ref: refs/heads/main\n"),
                        _file_rec("pocs/f1/SUB/OBJECTS/x", b"x"),
                        _file_rec("pocs/f1/sub/Refs/x", b"x"),
                    ],
                ),
                (
                    "linked-commondir",
                    [
                        _file_rec("pocs/f1/HEAD", b"ref: refs/heads/main\n"),
                        _file_rec("pocs/f1/commondir", b"../other\n"),
                    ],
                ),
            )
            for label, recs in bare_cases:
                dest = parent / label
                with self.assertRaises(ht.QuarantineError, msg=label):
                    ht.extract_out_bundle(_build_bundle(recs), dest)
                self.assertFalse(dest.exists(), label)

            # No leftover .mantis-out-* staging dirs.
            self.assertEqual(list(parent.iterdir()), [])

    def test_extract_skips_malformed_finding_json_and_keeps_valid_sibling(self) -> None:
        good = b'{"title":"ok"}'
        marker = "RAW_GUEST_PAYLOAD_MARKER"
        bad_entries = (
            ("dupkey", f'{{"a":1,"a":2,"m":"{marker}"}}'.encode("utf-8")),
            ("broken", f"{{not json {marker}".encode("utf-8")),
            ("badutf8", b'{"a":"\xff"}'),
            ("nan", b'{"x":NaN}'),
            ("surr", b'{"x":"\\uD800"}'),
        )
        raw = _build_bundle([
            _file_rec("findings/good.json", good),
            *(_file_rec(f"findings/{fid}.json", body) for fid, body in bad_entries),
        ])
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            dest = parent / "bundle"
            with self.assertLogs(ht.logger, level="WARNING") as cm:
                bundle = ht.extract_out_bundle(raw, dest)
            self.assertEqual(bundle.finding_ids, ("good",))
            self.assertEqual(bundle.total_bytes, len(good))
            self.assertEqual((dest / "findings" / "good.json").read_bytes(), good)
            self.assertEqual(
                bundle.skipped_entries,
                tuple(f"invalid_finding_json:findings/{fid}.json" for fid, _ in bad_entries),
            )
            joined = "\n".join(r.getMessage() for r in cm.records)
            self.assertNotIn(marker, joined)
            for fid, _ in bad_entries:
                self.assertFalse((dest / "findings" / f"{fid}.json").exists(), fid)
                self.assertIn(f"findings/{fid}.json", joined)

            # Only a malformed finding -> empty bundle and no findings/ dir created.
            only_dest = parent / "only_bad"
            with self.assertLogs(ht.logger, level="WARNING"):
                only = ht.extract_out_bundle(_build_bundle([_file_rec("findings/bad.json", b"{")]), only_dest)
            self.assertEqual(only.finding_ids, ())
            self.assertEqual(only.total_bytes, 0)
            self.assertEqual(only.skipped_entries, ("invalid_finding_json:findings/bad.json",))
            self.assertFalse((only_dest / "findings").exists())

            # Oversized malformed finding still aborts on MAX_OUT_FILE_BYTES.
            with mock.patch.object(ht, "MAX_OUT_FILE_BYTES", 10):
                with self.assertRaises(ht.QuarantineError):
                    ht.extract_out_bundle(
                        _build_bundle([_file_rec("findings/big.json", b"{" + b"x" * 20)]),
                        parent / "big_bad",
                    )

            self.assertEqual({p.name for p in parent.iterdir()}, {"bundle", "only_bad"})

    def test_extract_aborts_on_duplicate_paths_and_collisions(self) -> None:
        good = b'{"title":"ok"}'
        cases = [
            ("dup-file", _build_bundle([_file_rec("findings/f1.json", good), _file_rec("findings/f1.json", good)])),
            ("bad-then-good", _build_bundle([_file_rec("findings/f1.json", b"{"), _file_rec("findings/f1.json", good)])),
            ("good-then-bad", _build_bundle([_file_rec("findings/f1.json", good), _file_rec("findings/f1.json", b"{")])),
            ("file-then-child", _build_bundle([_file_rec("pocs/f1/a", b"1"), _file_rec("pocs/f1/a/b", b"2")])),
            ("child-then-file", _build_bundle([_file_rec("pocs/f1/a/b", b"2"), _file_rec("pocs/f1/a", b"1")])),
        ]
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            for label, raw in cases:
                with self.assertRaises(ht.QuarantineError, msg=label):
                    ht.extract_out_bundle(raw, parent / label)
            self.assertEqual(list(parent.iterdir()), [])

    def test_extract_enforces_member_finding_file_total_and_stream_caps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            # Skipped records count toward MAX_OUT_MEMBERS.
            syms = [_skip_rec(1, f"extra_{i}") for i in range(ht.MAX_OUT_MEMBERS + 1)]
            with self.assertRaises(ht.QuarantineError):
                ht.extract_out_bundle(_build_bundle(syms), parent / "members")

            # Implicit ancestor directories also count toward MAX_OUT_MEMBERS (prevents dir fanout).
            deep = [
                _file_rec(f"pocs/f{i}/" + "/".join(f"d{j}" for j in range(60)) + "/x", b"")
                for i in range(10)
            ]
            with self.assertRaises(ht.QuarantineError):
                ht.extract_out_bundle(_build_bundle(deep), parent / "dir_fanout")

            # MAX_OUT_FINDINGS = 200 (counts malformed findings too).
            findings = [_file_rec(f"findings/f{i}.json", b"{}") for i in range(ht.MAX_OUT_FINDINGS + 1)]
            with self.assertRaises(ht.QuarantineError):
                ht.extract_out_bundle(_build_bundle(findings), parent / "findings")
            bad_findings = [_file_rec(f"findings/b{i}.json", b"{") for i in range(ht.MAX_OUT_FINDINGS)]
            bad_findings.append(_file_rec("findings/good.json", b"{}"))
            with self.assertLogs(ht.logger, level="WARNING"):
                with self.assertRaises(ht.QuarantineError):
                    ht.extract_out_bundle(_build_bundle(bad_findings), parent / "bad_findings")

            # MAX_OUT_FILE_BYTES, MAX_OUT_TOTAL_BYTES (incl. malformed findings), and MAX_OUT_STREAM_BYTES.
            with mock.patch.object(ht, "MAX_OUT_FILE_BYTES", 10):
                with self.assertRaises(ht.QuarantineError):
                    ht.extract_out_bundle(_build_bundle([_file_rec("pocs/f1/big", b"x" * 11)]), parent / "file")
            with mock.patch.object(ht, "MAX_OUT_TOTAL_BYTES", 10):
                raw = _build_bundle([_file_rec("pocs/f1/a", b"x" * 6), _file_rec("pocs/f1/b", b"y" * 5)])
                with self.assertRaises(ht.QuarantineError):
                    ht.extract_out_bundle(raw, parent / "total")
                raw_bad = _build_bundle([
                    _file_rec("findings/b.json", b"{" + b"x" * 5),
                    _file_rec("pocs/f1/b", b"y" * 5),
                ])
                with self.assertRaises(ht.QuarantineError):
                    ht.extract_out_bundle(raw_bad, parent / "total_bad_finding")
            with mock.patch.object(ht, "MAX_OUT_STREAM_BYTES", 20):
                with self.assertRaises(ht.QuarantineError):
                    ht.extract_out_bundle(_build_bundle([]), parent / "stream")
            self.assertEqual(list(parent.iterdir()), [])

    def test_extract_cleans_staging_dir_on_chmod_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            created: list[Path] = []

            def _fail_chmod(path: os.PathLike[str] | str, _mode: int) -> None:
                p = Path(path)
                self.assertTrue(p.is_dir())
                created.append(p)
                raise PermissionError("Operation not permitted")

            with mock.patch("os.chmod", side_effect=_fail_chmod):
                with self.assertRaisesRegex(
                    ht.QuarantineError, "Cannot create quarantine staging dir"
                ):
                    ht.extract_out_bundle(_build_bundle([]), parent / "out")
            self.assertEqual(len(created), 1)
            self.assertEqual(list(parent.iterdir()), [])

            # Non-OSError BaseException after mkdtemp also cleans up the staging dir.
            def _interrupt_chmod(path: os.PathLike[str] | str, _mode: int) -> None:
                p = Path(path)
                self.assertTrue(p.is_dir())
                created.append(p)
                raise KeyboardInterrupt()

            with mock.patch("os.chmod", side_effect=_interrupt_chmod):
                with self.assertRaises(KeyboardInterrupt):
                    ht.extract_out_bundle(_build_bundle([]), parent / "out")
            self.assertEqual(len(created), 2)
            self.assertEqual(list(parent.iterdir()), [])

    def test_roundtrip_with_built_mantis_bridge_export_out(self) -> None:
        target_dir = _REF_ROOT.parent / "proxy" / "target"
        paths = [target_dir / "release" / "mantis-bridge"]
        machine = platform.machine()
        if sys.platform == "linux" and machine in ("x86_64", "aarch64"):
            paths.append(target_dir / f"{machine}-unknown-linux-musl" / "release" / "mantis-bridge")
        candidates = [p for p in paths if p.is_file() and os.access(p, os.X_OK)]
        if not candidates:
            self.skipTest("mantis-bridge release binary not built")

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            src = base / "out"
            (src / "findings").mkdir(parents=True)
            (src / "findings" / "f1.json").write_bytes(b'{"title":"ok"}')
            (src / "findings" / "f1.json").chmod(0o755)
            (src / "findings" / "bad.json").write_bytes(b"{broken")
            (src / "patches").mkdir()
            (src / "patches" / "f1.diff").write_bytes(b"--- a/x\n+++ b/x\n")
            poc = src / "pocs" / "f1"
            (poc / "sub").mkdir(parents=True)
            (poc / "sub" / "__init__.py").write_bytes(b"")
            run_sh = poc / "run.sh"
            run_sh.write_bytes(b"#!/bin/sh\nexit 0\n")
            run_sh.chmod(0o755)
            (poc / ".git").mkdir()
            (poc / ".git" / "config").write_bytes(b"[core]\n")
            (poc / "bare_git" / "objects").mkdir(parents=True)
            (poc / "bare_git" / "refs").mkdir()
            (poc / "bare_git" / "HEAD").write_bytes(b"ref: refs/heads/main\n")
            (poc / "bare_git" / "objects" / "x").write_bytes(b"x")
            (poc / "bare_git" / "refs" / "x").write_bytes(b"x")
            (poc / ".env").write_bytes(b"A=1\n")
            (poc / "-flag").write_bytes(b"x")
            outside = base / "outside.txt"
            outside.write_bytes(b"nope")
            (poc / "link").symlink_to(outside)
            os.link(outside, poc / "hard")
            os.mkfifo(poc / "fifo")
            (src / "transcript.jsonl").write_bytes(b"{}\n")

            for idx, bridge in enumerate(candidates):
                proc = subprocess.run(
                    [str(bridge), "export-out", str(src)],
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{bridge}: {proc.stderr!r}")
                dest = base / f"dest_{idx}"
                with (
                    mock.patch("tarfile.open", side_effect=AssertionError("tarfile must not be used")),
                    self.assertLogs(ht.logger, level="WARNING"),
                ):
                    bundle = ht.extract_out_bundle(proc.stdout, dest)
                self.assertEqual(bundle.finding_ids, ("f1",))
                self.assertEqual(bundle.poc_ids, ("f1",))
                self.assertEqual(bundle.patch_ids, ("f1",))
                self.assertEqual(bundle.exec_files, frozenset({"pocs/f1/run.sh"}))
                self.assertEqual(stat.S_IMODE(os.lstat(dest / "pocs/f1/run.sh").st_mode), 0o600)
                self.assertEqual(
                    bundle.skipped_entries,
                    (
                        "invalid_finding_json:findings/bad.json",
                        "disallowed_name:pocs/f1/-flag",
                        "disallowed_name:pocs/f1/.env",
                        "disallowed_name:pocs/f1/.git",
                        "disallowed_name:pocs/f1/bare_git",
                        "fifo:pocs/f1/fifo",
                        "hardlink:pocs/f1/hard",
                        "symlink:pocs/f1/link",
                        "out_of_layout:transcript.jsonl",
                    ),
                )
                for absent in (".git", ".env", "-flag", "bare_git", "fifo", "hard", "link"):
                    self.assertFalse(os.path.lexists(dest / "pocs" / "f1" / absent), absent)


if __name__ == "__main__":
    unittest.main()
