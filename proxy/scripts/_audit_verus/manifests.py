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

"""`Cargo.toml` manifest and dependency-table checks for the `proxy/` workspace."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
import tomllib
from typing import Any, Optional

from . import AuditInputError, Violation

ALLOWED_CORE_DEPS: frozenset[str] = frozenset({
    "vstd",
    "verus_builtin",
    "verus_builtin_macros",
})
ALLOWED_TRANSPORT_DEPS: frozenset[str] = frozenset({"gatekeeper_core"})
ALLOWED_WORKSPACE_MEMBERS: frozenset[str] = frozenset({
    "gatekeeper_core",
    "gatekeeper_transport",
    "mantis-bridge",
})
REQUIRED_CORE_EDITION: str = "2021"

_FORBIDDEN_CORE_DEP_KEYS: tuple[str, ...] = (
    "path",
    "git",
    "registry",
    "registry-index",
    "workspace",
)
_FORBIDDEN_OVERRIDE_TABLES: tuple[str, ...] = ("patch", "replace")
_EXPECTED_CHECK_CFG: list[str] = ["cfg(verus_keep_ghost)"]


def _find_line(raw_text: str, needle: str) -> int:
    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        if needle in line:
            return lineno
    return 1


def load_toml(path: Path, rel_path: str) -> tuple[dict[str, Any], str]:
    """Loads a non-symlink TOML manifest, raising `AuditInputError` on failure."""
    if path.is_symlink():
        raise AuditInputError(f"symlinked manifest is forbidden: {rel_path}")
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise AuditInputError(f"cannot read {rel_path}: {exc}") from exc
    try:
        data = tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise AuditInputError(f"invalid TOML in {rel_path}: {exc}") from exc
    return data, raw


def _check_no_override_tables(
    data: dict[str, Any], raw: str, rel_path: str
) -> list[Violation]:
    violations: list[Violation] = []
    for key in _FORBIDDEN_OVERRIDE_TABLES:
        if key in data:
            violations.append(
                Violation(rel_path, _find_line(raw, f"[{key}"), f"[{key}] table is forbidden")
            )
    return violations


def _check_dep_table(
    data: dict[str, Any],
    raw: str,
    rel_path: str,
    allowed: frozenset[str],
    *,
    forbid_target_dev_deps: bool,
    forbid_dep_source_keys: bool = False,
) -> list[Violation]:
    violations: list[Violation] = []
    pkg = data.get("package")
    if isinstance(pkg, dict) and "build" in pkg and pkg["build"] is not False:
        violations.append(
            Violation(rel_path, _find_line(raw, "build"), "[package].build script is forbidden")
        )

    deps = data.get("dependencies")
    if deps is not None:
        if not isinstance(deps, dict):
            violations.append(Violation(rel_path, 1, "[dependencies] must be a table"))
        else:
            for name in sorted(deps):
                spec = deps[name]
                if name not in allowed:
                    violations.append(
                        Violation(
                            rel_path,
                            _find_line(raw, name),
                            f"disallowed dependency '{name}'",
                        )
                    )
                elif isinstance(spec, dict):
                    if spec.get("package", name) != name:
                        violations.append(
                            Violation(
                                rel_path,
                                _find_line(raw, name),
                                f"renamed dependency '{name}' -> '{spec.get('package')}' is forbidden",
                            )
                        )
                    if forbid_dep_source_keys:
                        for src_key in _FORBIDDEN_CORE_DEP_KEYS:
                            if src_key in spec:
                                violations.append(
                                    Violation(
                                        rel_path,
                                        _find_line(raw, name),
                                        f"dependency '{name}' must not specify '{src_key}' "
                                        "(crates.io only)",
                                    )
                                )
                elif not isinstance(spec, str):
                    violations.append(
                        Violation(
                            rel_path,
                            _find_line(raw, name),
                            f"invalid dependency specification for '{name}'",
                        )
                    )

    for key in ("build-dependencies", "build_dependencies"):
        if data.get(key):
            violations.append(
                Violation(rel_path, _find_line(raw, key), f"[{key}] must be empty")
            )

    targets = data.get("target")
    if isinstance(targets, dict):
        dep_keys = ("dependencies", "build-dependencies", "build_dependencies")
        if forbid_target_dev_deps:
            dep_keys = dep_keys + ("dev-dependencies", "dev_dependencies")
        for cfg_name in sorted(targets):
            tbl = targets[cfg_name]
            if not isinstance(tbl, dict):
                continue
            for key in dep_keys:
                if tbl.get(key):
                    violations.append(
                        Violation(
                            rel_path,
                            _find_line(raw, "[target"),
                            f"[target.{cfg_name}.{key}] must be empty",
                        )
                    )
    return violations


def audit_core_manifest(path: Path, rel_path: str) -> list[Violation]:
    """Audits `gatekeeper_core/Cargo.toml` edition, Verus metadata, deps, and lints."""
    data, raw = load_toml(path, rel_path)
    violations: list[Violation] = []

    pkg = data.get("package")
    if not isinstance(pkg, dict) or pkg.get("edition") != REQUIRED_CORE_EDITION:
        violations.append(
            Violation(
                rel_path,
                _find_line(raw, "edition"),
                f'[package] must set edition = "{REQUIRED_CORE_EDITION}"',
            )
        )
    meta = pkg.get("metadata") if isinstance(pkg, dict) else None
    verus_meta = meta.get("verus") if isinstance(meta, dict) else None
    if (
        not isinstance(verus_meta, dict)
        or set(verus_meta.keys()) != {"verify"}
        or verus_meta.get("verify") is not True
    ):
        violations.append(
            Violation(
                rel_path,
                _find_line(raw, "metadata.verus"),
                "[package.metadata.verus] must be exactly { verify = true }",
            )
        )

    if "lib" in data:
        lib_tbl = data["lib"]
        if not isinstance(lib_tbl, dict) or ("path" in lib_tbl and lib_tbl["path"] != "src/lib.rs"):
            violations.append(
                Violation(rel_path, _find_line(raw, "[lib]"), "[lib].path must be 'src/lib.rs'")
            )
    if "bin" in data:
        violations.append(
            Violation(
                rel_path,
                _find_line(raw, "[[bin]]"),
                "[[bin]] targets are forbidden in gatekeeper_core",
            )
        )
    for key in ("dev-dependencies", "dev_dependencies"):
        if key in data and (not isinstance(data[key], dict) or data[key]):
            violations.append(
                Violation(
                    rel_path, _find_line(raw, key), f"[{key}] must be empty in gatekeeper_core"
                )
            )

    violations.extend(_check_no_override_tables(data, raw, rel_path))
    violations.extend(
        _check_dep_table(
            data,
            raw,
            rel_path,
            ALLOWED_CORE_DEPS,
            forbid_target_dev_deps=True,
            forbid_dep_source_keys=True,
        )
    )

    lints = data.get("lints")
    rust_lints = lints.get("rust") if isinstance(lints, dict) else None
    if not isinstance(rust_lints, dict):
        violations.append(Violation(rel_path, 1, "missing [lints.rust] table"))
    else:
        uc = rust_lints.get("unsafe_code")
        uc_ok = uc == "forbid" or (isinstance(uc, dict) and uc.get("level") == "forbid")
        if not uc_ok:
            violations.append(
                Violation(
                    rel_path,
                    _find_line(raw, "lints.rust"),
                    "[lints.rust] must set unsafe_code = \"forbid\"",
                )
            )
        unexp = rust_lints.get("unexpected_cfgs")
        unexp_ok = (
            isinstance(unexp, dict)
            and unexp.get("level") == "warn"
            and unexp.get("check-cfg") == _EXPECTED_CHECK_CFG
        )
        if not unexp_ok:
            violations.append(
                Violation(
                    rel_path,
                    _find_line(raw, "lints.rust"),
                    "[lints.rust] must set unexpected_cfgs = "
                    "{ level = \"warn\", check-cfg = ['cfg(verus_keep_ghost)'] }",
                )
            )

    return violations


def audit_workspace_manifest(
    data: dict[str, Any], raw: str, rel_path: str
) -> list[Violation]:
    """Audits the virtual root `proxy/Cargo.toml` workspace manifest."""
    violations = _check_no_override_tables(data, raw, rel_path)
    if "package" in data:
        violations.append(
            Violation(
                rel_path,
                _find_line(raw, "[package]"),
                "root [package] is forbidden (proxy/Cargo.toml must be a virtual workspace)",
            )
        )
    ws = data.get("workspace")
    if not isinstance(ws, dict):
        violations.append(Violation(rel_path, 1, "missing [workspace] table"))
    else:
        members = ws.get("members")
        if (
            not isinstance(members, list)
            or not all(isinstance(m, str) for m in members)
            or "gatekeeper_core" not in members
            or not set(members).issubset(ALLOWED_WORKSPACE_MEMBERS)
        ):
            violations.append(
                Violation(
                    rel_path,
                    _find_line(raw, "members"),
                    "[workspace].members must include 'gatekeeper_core' and be a subset of "
                    f"{sorted(ALLOWED_WORKSPACE_MEMBERS)}",
                )
            )
        ws_meta = ws.get("metadata")
        if isinstance(ws_meta, dict) and "verus" in ws_meta:
            violations.append(
                Violation(
                    rel_path,
                    _find_line(raw, "metadata.verus"),
                    "[workspace.metadata.verus] is forbidden",
                )
            )
    profile = data.get("profile")
    release = profile.get("release") if isinstance(profile, dict) else None
    if not isinstance(release, dict) or release.get("overflow-checks") is not True:
        violations.append(
            Violation(
                rel_path,
                _find_line(raw, "profile.release"),
                "[profile.release] must set overflow-checks = true",
            )
        )
    if isinstance(release, dict) and "package" in release:
        violations.append(
            Violation(
                rel_path,
                _find_line(raw, "profile.release.package"),
                "[profile.release.package] overrides are forbidden",
            )
        )
    return violations


def _resolve_companion_entry(
    crate_dir: Path, raw_path: Any, manifest_rel: str, line: int, field_name: str
) -> tuple[Optional[Path], Optional[Violation]]:
    if not isinstance(raw_path, str) or not raw_path or "\\" in raw_path:
        return None, Violation(manifest_rel, line, f"{field_name} must be a relative .rs path")
    pp = PurePosixPath(raw_path)
    if pp.is_absolute() or ".." in pp.parts or not raw_path.endswith(".rs"):
        return None, Violation(
            manifest_rel, line, f"{field_name} '{raw_path}' must stay inside crate and end with .rs"
        )
    cur = crate_dir
    for part in pp.parts:
        cur = cur / part
        if cur.is_symlink():
            return None, Violation(
                manifest_rel, line, f"{field_name} '{raw_path}' must not traverse a symlink"
            )
    if not cur.is_file() or not cur.resolve().is_relative_to(crate_dir.resolve()):
        return None, Violation(
            manifest_rel, line, f"{field_name} '{raw_path}' does not resolve to a file inside crate"
        )
    return cur, None


def audit_companion_manifest(
    crate_dir: Path,
    crate_name: str,
    manifest: Path,
    manifest_rel: str,
    allowed_deps: frozenset[str],
) -> tuple[set[Path], list[Violation]]:
    """Audits a companion crate `Cargo.toml` and returns declared `(entrypoints, violations)`."""
    data, raw = load_toml(manifest, manifest_rel)
    entrypoints: set[Path] = set()
    violations = _check_no_override_tables(data, raw, manifest_rel)
    violations.extend(
        _check_dep_table(
            data, raw, manifest_rel, allowed_deps, forbid_target_dev_deps=False
        )
    )
    if crate_name == "gatekeeper_transport":
        deps = data.get("dependencies")
        core_spec = deps.get("gatekeeper_core") if isinstance(deps, dict) else None
        if not isinstance(core_spec, dict) or core_spec != {"path": "../gatekeeper_core"}:
            violations.append(
                Violation(
                    manifest_rel,
                    _find_line(raw, "gatekeeper_core"),
                    'gatekeeper_transport must declare gatekeeper_core = { path = "../gatekeeper_core" }',
                )
            )
    if "lib" in data:
        lib_tbl = data["lib"]
        if not isinstance(lib_tbl, dict):
            violations.append(
                Violation(manifest_rel, _find_line(raw, "[lib]"), "[lib] must be a table")
            )
        elif "path" in lib_tbl:
            ep, err = _resolve_companion_entry(
                crate_dir, lib_tbl["path"], manifest_rel, _find_line(raw, "[lib]"), "[lib].path"
            )
            if err is not None:
                violations.append(err)
            elif ep is not None:
                entrypoints.add(ep)
    if "bin" in data:
        bins = data["bin"]
        if not isinstance(bins, list):
            violations.append(
                Violation(
                    manifest_rel, _find_line(raw, "[[bin]]"), "[[bin]] must be an array of tables"
                )
            )
        else:
            for btbl in bins:
                if not isinstance(btbl, dict):
                    violations.append(
                        Violation(
                            manifest_rel,
                            _find_line(raw, "[[bin]]"),
                            "[[bin]] entry must be a table",
                        )
                    )
                elif "path" in btbl:
                    ep, err = _resolve_companion_entry(
                        crate_dir,
                        btbl["path"],
                        manifest_rel,
                        _find_line(raw, "[[bin]]"),
                        "[[bin]].path",
                    )
                    if err is not None:
                        violations.append(err)
                    elif ep is not None:
                        entrypoints.add(ep)
    return entrypoints, violations
