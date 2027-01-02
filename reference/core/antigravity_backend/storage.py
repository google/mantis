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

"""Isolated, symlink-safe per-turn storage directories (INV-4)."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
import contextlib
import os
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any

from core.paths import (
    find_escaping_symlink_component,
    find_traversal_component,
    resolve_db_path,
    validate_data_path,
    workspace_dir,
)

_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9_-]+")


def _safe_slug(value: str, default: str) -> str:
    cleaned = _SAFE_SLUG_RE.sub("_", str(value or "")).strip("_")
    return cleaned[:32] or default


def _is_within(candidate_real: Path, root_real: Path) -> bool:
    try:
        candidate_real.relative_to(root_real)
        return True
    except ValueError:
        return False


def _forbidden_storage_roots(run_ctx: Any) -> list[Path]:
    roots: list[Path] = []
    try:
        default_home_agy = Path(os.path.realpath(str(Path.home() / ".gemini" / "antigravity")))
        roots.append(default_home_agy)
    except Exception:
        pass
    if run_ctx is not None:
        for attr in ("jail_dir", "path_root", "target_file"):
            raw = str(getattr(run_ctx, attr, "") or "").strip()
            if not raw:
                continue
            real = Path(os.path.realpath(raw))
            if real.is_file():
                if attr == "target_file":
                    continue
                real = real.parent
            if real not in roots:
                roots.append(real)
    return roots


def _select_safe_temp_parent(run_ctx: Any, forbidden: Sequence[Path]) -> Path:
    """Picks a symlink-safe existing directory outside all ``forbidden`` roots."""
    candidates: list[tuple[Path, bool]] = []
    # Prefer the OS temp directory so turns never leave scratch files inside
    # the Mantis checkout; fall back to the validated db_path parent and then
    # workspace_dir() when TMPDIR is itself inside the scan target.
    try:
        candidates.append((Path(tempfile.gettempdir()), False))
    except Exception:
        pass
    if run_ctx is not None:
        raw_db = str(getattr(run_ctx, "db_path", "") or "").strip()
        if raw_db:
            try:
                candidates.append((Path(resolve_db_path(raw_db)).parent, True))
            except Exception:
                pass
    try:
        candidates.append((workspace_dir(), True))
    except Exception:
        pass

    for cand, strict_leaf in candidates:
        if find_traversal_component(cand) is not None:
            continue
        if strict_leaf:
            validated, _err = validate_data_path(cand)
            if validated is None:
                continue
        elif find_escaping_symlink_component(cand) is not None:
            continue
        real = Path(os.path.realpath(str(cand)))
        if not real.is_dir() or not os.access(str(real), os.W_OK | os.X_OK):
            continue
        if any(_is_within(real, bad) for bad in forbidden):
            continue
        return real

    raise PermissionError(
        "Refusing to start Antigravity node: could not find a writable, "
        "symlink-safe temporary directory outside the target repository and "
        "~/.gemini/antigravity (INV-4)."
    )


@contextlib.contextmanager
def isolated_turn_dirs(run_ctx: Any, node_id: str) -> Iterator[tuple[str, str]]:
    """Creates private, absolute ``(app_data_dir, save_dir)`` for one node turn.

    Guaranteed to be mode 0700, outside the target checkout (``jail_dir``,
    ``path_root``, directory ``target_file``), and outside
    ``~/.gemini/antigravity``. Removed on exit.
    """
    forbidden = _forbidden_storage_roots(run_ctx)
    parent = _select_safe_temp_parent(run_ctx, forbidden)
    run_slug = _safe_slug(getattr(run_ctx, "run_id", "") if run_ctx is not None else "", "run")
    node_slug = _safe_slug(node_id, "node")
    root_raw = tempfile.mkdtemp(
        prefix=f"mantis-antigravity-{run_slug}-{node_slug}-",
        dir=str(parent),
    )
    root = Path(root_raw)
    try:
        os.chmod(str(root), 0o700)
        root_real = Path(os.path.realpath(str(root)))
        if os.path.islink(str(root)) or any(_is_within(root_real, bad) for bad in forbidden):
            raise PermissionError(
                f"Refusing unsafe Antigravity turn directory '{root_real}' (INV-4)."
            )
        app_data = root_real / "app_data"
        save_dir = root_real / "save"
        app_data.mkdir(mode=0o700, exist_ok=False)
        save_dir.mkdir(mode=0o700, exist_ok=False)
        yield str(app_data), str(save_dir)
    finally:
        if not os.path.islink(str(root)):
            shutil.rmtree(str(root), ignore_errors=True)
