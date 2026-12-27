#!/usr/bin/env python3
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

"""Static, token-aware proof-soundness and dependency audit for `proxy/`.

Stdlib-only (Python 3.11+). Works under `python3 -B -P`.

Usage:
    python3 proxy/scripts/audit_verus.py [--proxy-dir <path>]
        [--source-only | --metadata-json <path>]

Exit codes:
    0  All checks passed (prints `AUDIT_OK: <n> files checked`).
    1  One or more violations (prints `FAIL: <path>:<line>: <reason>` to stderr).
    2  Usage error, missing required file, malformed input, or cargo failure.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import Any, Optional, Sequence


def _ensure_audit_pkg() -> None:
    """Registers the sibling `_audit_verus` package without mutating `sys.path`.

    Works under `python3 -B -P` (`PYTHONSAFEPATH=1`) and when this script is
    loaded directly via `importlib.util.spec_from_file_location`.
    """
    pkg_name = "_audit_verus"
    pkg_dir = Path(__file__).resolve().parent / pkg_name
    init_path = pkg_dir / "__init__.py"
    existing = sys.modules.get(pkg_name)
    if existing is not None and getattr(existing, "__file__", None) == str(init_path):
        return
    for mod_name in [k for k in sys.modules if k.startswith(f"{pkg_name}.")]:
        del sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(
        pkg_name,
        init_path,
        submodule_search_locations=[str(pkg_dir)],
    )
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {pkg_name} from {init_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[pkg_name] = module
    spec.loader.exec_module(module)


_ensure_audit_pkg()

from _audit_verus import AuditInputError, Violation  # noqa: E402
from _audit_verus.lexer import LexError, Token, tokenize_rust  # noqa: E402
from _audit_verus.manifests import (  # noqa: E402
    ALLOWED_CORE_DEPS,
    ALLOWED_TRANSPORT_DEPS,
    ALLOWED_WORKSPACE_MEMBERS,
    REQUIRED_CORE_EDITION,
    audit_companion_manifest,
    audit_core_manifest,
    audit_workspace_manifest,
    load_toml,
)
from _audit_verus.metadata import (  # noqa: E402
    ALLOWED_VERUS_MACRO_CRATES,
    CRATES_IO_SOURCE,
    audit_metadata,
)
from _audit_verus.source_rules import (  # noqa: E402
    ALLOWED_DERIVE_TRAITS,
    ALLOWED_MACROS,
    ALLOWED_VERIFIER_ATTRS,
    FORBIDDEN_IDENTS,
    FORBIDDEN_MACROS,
    audit_core_rs_file,
    audit_forbid_only_file,
)

__all__ = [
    "ALLOWED_CORE_DEPS",
    "ALLOWED_DERIVE_TRAITS",
    "ALLOWED_MACROS",
    "ALLOWED_TRANSPORT_DEPS",
    "ALLOWED_VERIFIER_ATTRS",
    "ALLOWED_VERUS_MACRO_CRATES",
    "ALLOWED_WORKSPACE_MEMBERS",
    "CRATES_IO_SOURCE",
    "FORBIDDEN_IDENTS",
    "FORBIDDEN_MACROS",
    "REQUIRED_CORE_EDITION",
    "AuditInputError",
    "LexError",
    "Token",
    "Violation",
    "audit_proxy",
    "main",
    "tokenize_rust",
]


def _rel(proxy_dir: Path, path: Path) -> str:
    return path.relative_to(proxy_dir).as_posix()


def _load_cargo_metadata(proxy_dir: Path) -> dict[str, Any]:
    resolved_proxy = proxy_dir.resolve()
    manifest = resolved_proxy / "Cargo.toml"
    lockfile = resolved_proxy / "Cargo.lock"
    if manifest.is_symlink() or not manifest.is_file():
        raise AuditInputError(f"missing or symlinked workspace manifest: {manifest}")
    if lockfile.is_symlink() or not lockfile.is_file():
        raise AuditInputError(f"missing or symlinked lockfile: {lockfile}")
    env = os.environ.copy()
    env.pop("RUSTUP_TOOLCHAIN", None)
    try:
        proc = subprocess.run(
            [
                "cargo",
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--manifest-path",
                str(manifest),
            ],
            cwd=str(resolved_proxy),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise AuditInputError(f"failed to invoke cargo metadata: {exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().splitlines()
        msg = detail[-1] if detail else f"exit code {proc.returncode}"
        raise AuditInputError(f"cargo metadata --locked failed: {msg}")
    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise AuditInputError(f"invalid JSON from cargo metadata: {exc}") from exc


def _load_metadata_input(
    proxy_dir: Path, metadata_json: Optional[Path]
) -> tuple[Any, str]:
    if metadata_json is None:
        return _load_cargo_metadata(proxy_dir), "Cargo.lock"
    if not metadata_json.is_file():
        raise AuditInputError(f"missing metadata JSON file: {metadata_json}")
    try:
        meta_data = json.loads(metadata_json.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AuditInputError(f"cannot parse {metadata_json}: {exc}") from exc
    return meta_data, metadata_json.name


def _check_forbidden_paths(
    proxy_dir: Path, resolved_proxy: Path, core_src: Path
) -> list[Violation]:
    """Rejects `rust-toolchain`, `.cargo`, `build.rs`, and core binary entrypoints."""
    violations: list[Violation] = []
    legacy_tc = proxy_dir / "rust-toolchain"
    if legacy_tc.exists() or legacy_tc.is_symlink():
        violations.append(
            Violation(
                "rust-toolchain",
                1,
                "extensionless rust-toolchain is forbidden (use rust-toolchain.toml)",
            )
        )

    cargo_cfg_paths: list[tuple[Path, str]] = [(proxy_dir / ".cargo", ".cargo")]
    for crate_name in sorted(ALLOWED_WORKSPACE_MEMBERS):
        cargo_cfg_paths.append((proxy_dir / crate_name / ".cargo", f"{crate_name}/.cargo"))
    if resolved_proxy.parent != resolved_proxy:
        cargo_cfg_paths.insert(0, (resolved_proxy.parent / ".cargo", "../.cargo"))
    for cargo_cfg, cfg_label in cargo_cfg_paths:
        if cargo_cfg.exists() or cargo_cfg.is_symlink():
            violations.append(
                Violation(
                    cfg_label,
                    1,
                    ".cargo directory/file is forbidden (may override Cargo config)",
                )
            )

    root_build_rs = proxy_dir / "build.rs"
    if root_build_rs.exists() or root_build_rs.is_symlink():
        violations.append(Violation("build.rs", 1, "build.rs is forbidden in proxy root"))

    for crate_name in sorted(ALLOWED_WORKSPACE_MEMBERS):
        build_rs = proxy_dir / crate_name / "build.rs"
        if build_rs.exists() or build_rs.is_symlink():
            violations.append(
                Violation(_rel(proxy_dir, build_rs), 1, f"build.rs is forbidden in {crate_name}")
            )

    core_bin = core_src / "bin"
    if core_bin.exists() or core_bin.is_symlink():
        violations.append(
            Violation(_rel(proxy_dir, core_bin), 1, "src/bin is forbidden in gatekeeper_core")
        )
    core_main = core_src / "main.rs"
    if core_main.exists() or core_main.is_symlink():
        violations.append(
            Violation(_rel(proxy_dir, core_main), 1, "src/main.rs is forbidden in gatekeeper_core")
        )
    return violations


def _collect_core_rs_files(
    proxy_dir: Path, core_dir: Path, core_src: Path
) -> tuple[list[Path], list[Violation]]:
    """Walks `gatekeeper_core`, rejecting symlinked `src/` dirs and `*_trusted.rs`."""
    core_rs_files: list[Path] = []
    violations: list[Violation] = []
    for root, dirnames, filenames in os.walk(core_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()
        root_path = Path(root)
        in_src = root_path == core_src or core_src in root_path.parents
        for dname in dirnames:
            dpath = root_path / dname
            if in_src and dpath.is_symlink():
                violations.append(
                    Violation(
                        _rel(proxy_dir, dpath),
                        1,
                        "symlinked directory is forbidden in gatekeeper_core/src",
                    )
                )
        for fname in filenames:
            fpath = root_path / fname
            if fname.endswith("_trusted.rs"):
                violations.append(
                    Violation(
                        _rel(proxy_dir, fpath), 1, "*_trusted.rs is forbidden in gatekeeper_core"
                    )
                )
            if in_src and fname.endswith(".rs"):
                core_rs_files.append(fpath)
    return core_rs_files, violations


def _collect_companion_src_entrypoints(
    proxy_dir: Path, crate_dir: Path, crate_name: str
) -> tuple[set[Path], list[Violation]]:
    """Finds conventional crate-root entrypoints under a companion crate's `src/`."""
    crate_src = crate_dir / "src"
    entrypoints: set[Path] = set()
    violations: list[Violation] = []
    if crate_src.is_symlink():
        violations.append(
            Violation(
                _rel(proxy_dir, crate_src),
                1,
                f"symlinked src directory is forbidden in {crate_name}",
            )
        )
        return entrypoints, violations

    for entry in ("lib.rs", "main.rs"):
        ep = crate_src / entry
        if ep.exists() or ep.is_symlink():
            entrypoints.add(ep)
    bin_dir = crate_src / "bin"
    if bin_dir.is_symlink():
        violations.append(
            Violation(
                _rel(proxy_dir, bin_dir), 1, f"symlinked src/bin is forbidden in {crate_name}"
            )
        )
    elif bin_dir.is_dir():
        for child in sorted(bin_dir.iterdir()):
            if child.name.endswith(".rs") and (child.is_file() or child.is_symlink()):
                entrypoints.add(child)
            elif child.is_symlink():
                violations.append(
                    Violation(
                        _rel(proxy_dir, child),
                        1,
                        f"symlinked entry in {crate_name}/src/bin is forbidden",
                    )
                )
            elif child.is_dir():
                sub_main = child / "main.rs"
                if sub_main.exists() or sub_main.is_symlink():
                    entrypoints.add(sub_main)
    return entrypoints, violations


def _audit_companion_crate(
    proxy_dir: Path, crate_name: str, allowed_deps: frozenset[str]
) -> tuple[int, list[Violation]]:
    """Audits one companion crate's manifest and crate-root entrypoints."""
    crate_dir = proxy_dir / crate_name
    if crate_dir.is_symlink():
        return 0, [
            Violation(
                _rel(proxy_dir, crate_dir),
                1,
                f"symlinked companion crate directory is forbidden: {crate_name}",
            )
        ]

    files_checked = 0
    entrypoints, violations = _collect_companion_src_entrypoints(proxy_dir, crate_dir, crate_name)

    manifest = crate_dir / "Cargo.toml"
    if manifest.exists() or manifest.is_symlink():
        files_checked += 1
        declared, m_violations = audit_companion_manifest(
            crate_dir, crate_name, manifest, _rel(proxy_dir, manifest), allowed_deps
        )
        entrypoints.update(declared)
        violations.extend(m_violations)

    for ep in sorted(entrypoints):
        files_checked += 1
        violations.extend(audit_forbid_only_file(ep, _rel(proxy_dir, ep)))
    return files_checked, violations


def audit_proxy(
    proxy_dir: Path,
    *,
    source_only: bool = False,
    metadata_json: Optional[Path] = None,
) -> tuple[int, list[Violation]]:
    """Runs the configured audit and returns `(files_checked, violations)`."""
    if not proxy_dir.is_dir():
        raise AuditInputError(f"proxy directory does not exist: {proxy_dir}")
    resolved_proxy = proxy_dir.resolve()
    ws_manifest = proxy_dir / "Cargo.toml"
    core_dir = proxy_dir / "gatekeeper_core"
    core_manifest = core_dir / "Cargo.toml"
    core_src = core_dir / "src"
    core_lib = core_src / "lib.rs"
    if not ws_manifest.exists() and not ws_manifest.is_symlink():
        raise AuditInputError(f"missing required file: {ws_manifest}")
    if not core_manifest.exists() and not core_manifest.is_symlink():
        raise AuditInputError(f"missing required file: {core_manifest}")
    if not core_src.is_dir() or core_src.is_symlink():
        raise AuditInputError(f"missing required directory: {core_src}")
    if not core_lib.exists() and not core_lib.is_symlink():
        raise AuditInputError(f"missing required file: {core_lib}")

    files_checked = 0

    # 1. Forbidden rust-toolchain, .cargo config dirs/files, build.rs, src/bin, and *_trusted.rs.
    violations = _check_forbidden_paths(proxy_dir, resolved_proxy, core_src)
    core_rs_files, walk_violations = _collect_core_rs_files(proxy_dir, core_dir, core_src)
    violations.extend(walk_violations)

    # 2. Token-aware audit of every .rs file in gatekeeper_core/src/.
    for rs_path in sorted(core_rs_files):
        files_checked += 1
        violations.extend(
            audit_core_rs_file(
                rs_path,
                _rel(proxy_dir, rs_path),
                require_forbid_unsafe=(rs_path == core_lib),
            )
        )

    # 3. Cargo.toml and companion crate entrypoint checks.
    files_checked += 1
    ws_rel = _rel(proxy_dir, ws_manifest)
    ws_data, ws_raw = load_toml(ws_manifest, ws_rel)
    violations.extend(audit_workspace_manifest(ws_data, ws_raw, ws_rel))

    files_checked += 1
    violations.extend(audit_core_manifest(core_manifest, _rel(proxy_dir, core_manifest)))

    for crate_name, allowed_deps in (
        ("gatekeeper_transport", ALLOWED_TRANSPORT_DEPS),
        ("mantis-bridge", frozenset()),
    ):
        comp_checked, comp_violations = _audit_companion_crate(proxy_dir, crate_name, allowed_deps)
        files_checked += comp_checked
        violations.extend(comp_violations)

    # 4. Resolved dependency metadata closure check.
    if not source_only:
        meta_data, label = _load_metadata_input(proxy_dir, metadata_json)
        files_checked += 1
        violations.extend(audit_metadata(meta_data, label))

    return files_checked, violations


def main(argv: Optional[Sequence[str]] = None) -> int:
    default_proxy_dir = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Audit Verus proof sources and Cargo dependency closure."
    )
    parser.add_argument(
        "--proxy-dir",
        type=Path,
        default=default_proxy_dir,
        help="Path to the proxy/ workspace directory (default: %(default)s).",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--source-only",
        action="store_true",
        help="Run source and Cargo.toml checks only (skip cargo metadata).",
    )
    mode.add_argument(
        "--metadata-json",
        type=Path,
        default=None,
        help="Read pre-captured `cargo metadata --format-version 1` JSON from file.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    try:
        checked, violations = audit_proxy(
            args.proxy_dir,
            source_only=args.source_only,
            metadata_json=args.metadata_json,
        )
    except AuditInputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if violations:
        for v in violations:
            print(v.format(), file=sys.stderr)
        return 1

    print(f"AUDIT_OK: {checked} files checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
