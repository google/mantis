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

"""Resolved `cargo metadata --format-version 1` dependency-closure checks."""

from __future__ import annotations

from collections import deque
from typing import Any, Optional

from . import AuditInputError, Violation
from .manifests import ALLOWED_CORE_DEPS, ALLOWED_WORKSPACE_MEMBERS

# Exact transitive proc-macro/custom-build closure of vstd =0.0.0-2026-12-20-0236
# verified via `cargo metadata --format-version 1 --locked`:
#   proc-macro:   verus_builtin_macros, verus_state_machines_macros
#   custom-build: proc-macro2, quote, verus_prettyplease, vstd
ALLOWED_VERUS_MACRO_CRATES: frozenset[str] = frozenset({
    "proc-macro2",
    "quote",
    "verus_builtin_macros",
    "verus_prettyplease",
    "verus_state_machines_macros",
    "vstd",
})

CRATES_IO_SOURCE: str = "registry+https://github.com/rust-lang/crates.io-index"
_RESTRICTED_TARGET_KINDS: frozenset[str] = frozenset({"proc-macro", "custom-build"})


def _parse_metadata_graph(
    metadata: Any, label: str
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], set[str]]:
    if not isinstance(metadata, dict):
        raise AuditInputError(f"{label}: metadata root must be a JSON object")
    packages_raw = metadata.get("packages")
    resolve = metadata.get("resolve")
    nodes_raw = resolve.get("nodes") if isinstance(resolve, dict) else None
    if not isinstance(packages_raw, list) or not isinstance(nodes_raw, list):
        raise AuditInputError(f"{label}: missing 'packages' or 'resolve.nodes'")

    packages = {
        pkg["id"]: pkg
        for pkg in packages_raw
        if isinstance(pkg, dict) and isinstance(pkg.get("id"), str)
    }
    nodes = {
        node["id"]: node
        for node in nodes_raw
        if isinstance(node, dict) and isinstance(node.get("id"), str)
    }

    ws_members_raw = metadata.get("workspace_members")
    if not isinstance(ws_members_raw, list) or not all(
        isinstance(m, str) for m in ws_members_raw
    ):
        raise AuditInputError(f"{label}: missing or invalid 'workspace_members' list")
    return packages, nodes, set(ws_members_raw)


def _check_sources_and_members(
    packages: dict[str, dict[str, Any]], ws_members: set[str], label: str
) -> tuple[set[str], list[Violation]]:
    violations: list[Violation] = []
    reported_bad_source: set[str] = set()
    for pkg_id in sorted(packages):
        if pkg_id in ws_members:
            continue
        pkg = packages[pkg_id]
        if pkg.get("source") != CRATES_IO_SOURCE:
            reported_bad_source.add(pkg_id)
            pkg_name = str(pkg.get("name", ""))
            violations.append(
                Violation(
                    label,
                    1,
                    f"non-crates.io package '{pkg_name}' "
                    f"(source={pkg.get('source')!r}) is forbidden",
                )
            )

    for member_id in sorted(ws_members):
        mpkg = packages.get(member_id)
        if mpkg is None:
            violations.append(Violation(label, 1, f"unresolved workspace member id '{member_id}'"))
            continue
        mname = mpkg.get("name")
        if not isinstance(mname, str) or mname not in ALLOWED_WORKSPACE_MEMBERS:
            violations.append(
                Violation(label, 1, f"disallowed workspace member '{mname}' in metadata")
            )
    return reported_bad_source, violations


def _iter_normal_build_deps(
    nodes: dict[str, dict[str, Any]],
    pkg_id: str,
    label: str,
    violations: list[Violation],
) -> Optional[list[str]]:
    node = nodes.get(pkg_id)
    if node is None:
        violations.append(Violation(label, 1, f"missing resolve node for '{pkg_id}'"))
        return None
    deps = node.get("deps")
    if not isinstance(deps, list):
        raise AuditInputError(f"{label}: resolve node '{pkg_id}' missing 'deps' list")
    out: list[str] = []
    for dep in deps:
        if not isinstance(dep, dict):
            continue
        dep_id = dep.get("pkg")
        if not isinstance(dep_id, str):
            continue
        dep_kinds = dep.get("dep_kinds")
        if not isinstance(dep_kinds, list) or not dep_kinds:
            # Fail closed when dep_kinds is omitted.
            include_edge = True
        else:
            include_edge = any(
                not isinstance(dk, dict) or dk.get("kind") in (None, "normal", "build")
                for dk in dep_kinds
            )
        if include_edge:
            out.append(dep_id)
    return out


def _check_package_targets(
    pkg: dict[str, Any],
    pkg_id: str,
    pkg_name: str,
    ws_members: set[str],
    label: str,
    violations: list[Violation],
) -> None:
    targets = pkg.get("targets")
    if not isinstance(targets, list):
        violations.append(Violation(label, 1, f"package '{pkg_name}' missing targets list"))
        return
    for target in targets:
        if not isinstance(target, dict):
            continue
        kinds = target.get("kind")
        if not isinstance(kinds, list):
            continue
        for kind in kinds:
            if kind in _RESTRICTED_TARGET_KINDS and (
                pkg_id in ws_members or pkg_name not in ALLOWED_VERUS_MACRO_CRATES
            ):
                tname = str(target.get("name", ""))
                violations.append(
                    Violation(
                        label,
                        1,
                        f"disallowed {kind} crate '{pkg_name}' (target '{tname}') "
                        "in workspace dependency closure",
                    )
                )


def _check_direct_dep_edge(
    pkg_id: str,
    pkg_name: str,
    dep_id: str,
    dep_pkg: Optional[dict[str, Any]],
    root_id: str,
    ws_members: set[str],
    label: str,
    violations: list[Violation],
) -> None:
    dep_name = dep_pkg.get("name") if dep_pkg is not None else None
    if pkg_id == root_id and dep_pkg is not None:
        if not isinstance(dep_name, str) or dep_name not in ALLOWED_CORE_DEPS:
            violations.append(
                Violation(
                    label,
                    1,
                    f"disallowed direct dependency '{dep_name}' of gatekeeper_core",
                )
            )
    elif pkg_id in ws_members and pkg_name == "gatekeeper_transport":
        if dep_name == "gatekeeper_core":
            if dep_id != root_id:
                violations.append(
                    Violation(
                        label,
                        1,
                        "gatekeeper_transport dependency 'gatekeeper_core' must "
                        f"resolve to workspace '{root_id}' (got '{dep_id}')",
                    )
                )
        else:
            violations.append(
                Violation(
                    label,
                    1,
                    f"disallowed direct dependency '{dep_name}' of gatekeeper_transport",
                )
            )
    elif pkg_id in ws_members and pkg_name == "mantis-bridge":
        violations.append(
            Violation(
                label,
                1,
                f"disallowed direct dependency '{dep_name}' of mantis-bridge",
            )
        )


def audit_metadata(metadata: Any, label: str) -> list[Violation]:
    """Audits package sources, workspace members, and normal/build dependency closures."""
    packages, nodes, ws_members = _parse_metadata_graph(metadata, label)
    candidates = [
        pkg_id
        for pkg_id, pkg in packages.items()
        if pkg.get("name") == "gatekeeper_core" and pkg_id in ws_members
    ]
    if len(candidates) != 1:
        return [
            Violation(
                label,
                1,
                f"expected exactly 1 gatekeeper_core package in metadata, found {len(candidates)}",
            )
        ]

    root_id = candidates[0]
    reported_bad_source, violations = _check_sources_and_members(packages, ws_members, label)

    # Walk gatekeeper_core's closure first (every dep != root_id must be crates.io),
    # then walk all remaining workspace members so companion crates cannot smuggle
    # proc-macro/custom-build targets or substitute a crates.io gatekeeper_core.
    visited: set[str] = set()
    starts = [(root_id, True)] + [(mid, False) for mid in sorted(ws_members - {root_id})]
    for start_id, is_core_walk in starts:
        queue: deque[str] = deque([start_id])
        while queue:
            pkg_id = queue.popleft()
            if pkg_id in visited:
                continue
            visited.add(pkg_id)

            pkg = packages.get(pkg_id)
            if pkg is None:
                violations.append(Violation(label, 1, f"unresolved package id '{pkg_id}'"))
                continue
            pkg_name = str(pkg.get("name", ""))
            must_be_crates_io = (pkg_id != root_id) if is_core_walk else (pkg_id not in ws_members)
            if (
                must_be_crates_io
                and pkg_id not in reported_bad_source
                and pkg.get("source") != CRATES_IO_SOURCE
            ):
                reported_bad_source.add(pkg_id)
                violations.append(
                    Violation(
                        label,
                        1,
                        f"non-crates.io package '{pkg_name}' "
                        f"(source={pkg.get('source')!r}) in workspace dependency closure",
                    )
                )
            _check_package_targets(pkg, pkg_id, pkg_name, ws_members, label, violations)

            dep_ids = _iter_normal_build_deps(nodes, pkg_id, label, violations)
            if dep_ids is None:
                continue
            for dep_id in dep_ids:
                _check_direct_dep_edge(
                    pkg_id, pkg_name, dep_id, packages.get(dep_id),
                    root_id, ws_members, label, violations,
                )
                if dep_id not in visited:
                    queue.append(dep_id)

    return violations
