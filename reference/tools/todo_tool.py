# Copyright 2027 Google LLC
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

"""Opt-in per-stage todo list tool backed by RunContext and SQLite.

Reads `current_run_context` instead of ADK's `ToolContext` so the same callable
works across ADK and non-ADK Python tool runners, and persists each stage's list
in `campaign_artifacts` (scoped by `run_id`, campaign/pass `resource`, and
stage) so it survives continuations, overflow restarts, and `--resume`.
"""

from collections.abc import Callable
import hashlib
import json
import os
import re
import sqlite3
import sys
from typing import Any, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from core.context import current_run_context
from core.database import read_artifact_record, record_artifact
from core.llm_gateway import SecretScrubber, strip_terminal_control, wrap_untrusted_content
from core.paths import resolve_db_path
from core.truncation import truncation_marker

TODO_ARTIFACT_PREFIX = "workspace/.structured/todo/"
TODO_ARTIFACT_TYPE = "todo"
MAX_TODO_ITEMS = 50
MAX_TODO_CONTENT_CHARS = 300

TodoAction = Literal["read", "write"]
TodoStatus = Literal["pending", "in_progress", "completed", "cancelled"]

_VALID_STATUSES = ("pending", "in_progress", "completed", "cancelled")
_SUMMARY_ORDER = ("completed", "in_progress", "pending", "cancelled")
_STATUS_MARKS = {
    "pending": " ",
    "in_progress": "~",
    "completed": "x",
    "cancelled": "-",
}
_SAFE_STAGE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
_LINEBREAK_RE = re.compile(r"[\r\n\t\x0b\x0c\x85\u2028\u2029]+")
_TODO_STORE_KEY = "_todo_lists"

_TODO_DOC = """Read or replace the current stage's todo list for multi-step work.

Optional; skip for 1-2 step tasks. Call in parallel with other tool calls so it
does not add an extra turn, and avoid a standalone call just to finish. Multiple
items may be `in_progress` at once when working in parallel.

`action="write"` replaces the whole list and returns a short count summary (at
most 50 items, 300 chars each; pass `[]` to clear). `action="read"` returns the
saved list, which persists across continuations, restarts, and `--resume`.

Args:
    action: `"read"` to view the saved list, or `"write"` to replace it.
    todos: Full replacement list of todo items when `action="write"`. Omit when
        `action="read"`.
"""


class TodoItem(BaseModel):
    """One step in a stage's todo list."""

    # Ignore extra fields (e.g. `id` or `priority`) emitted by models trained on
    # slightly wider todo-tool schemas.
    model_config = ConfigDict(extra="ignore")

    content: str = Field(description="Short description of the step (max 300 chars).")
    status: Literal["pending", "in_progress", "completed", "cancelled"] = Field(
        default="pending",
        description="Current step status.",
    )


def _stage_key(stage: Optional[str], ctx: Any) -> str:
    raw = stage if stage is not None else getattr(ctx, "active_node", "")
    name = str(raw or "").strip() or "default"
    if _SAFE_STAGE_RE.match(name):
        return name
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:12]
    return f"stage_{digest}"


def _campaign_resource(ctx: Any) -> str:
    return str(
        getattr(ctx, "artifact_resource", "")
        or getattr(ctx, "target_file", "")
        or ""
    )


def _artifact_path(stage_key: str) -> str:
    return f"{TODO_ARTIFACT_PREFIX}{stage_key}.json"


def _resolve_existing_db(ctx: Any) -> Optional[str]:
    raw_db = getattr(ctx, "db_path", "")
    if not raw_db:
        return None
    try:
        resolved = resolve_db_path(raw_db)
    except (PermissionError, ValueError):
        return None
    return resolved if os.path.isfile(resolved) else None


def _memory_store(ctx: Any) -> Optional[dict[Any, list[dict[str, str]]]]:
    node_ctx = getattr(ctx, "node_context", None)
    if not isinstance(node_ctx, dict):
        return None
    store = node_ctx.get(_TODO_STORE_KEY)
    if not isinstance(store, dict):
        store = {}
        node_ctx[_TODO_STORE_KEY] = store
    return store


def _normalize_content(raw_content: str) -> tuple[str, int]:
    # Strip controls and scrub credentials before collapsing newlines or slicing
    # so multi-line secrets and secrets crossing the 300-char boundary are caught.
    cleaned = strip_terminal_control(raw_content)
    cleaned = SecretScrubber.scrub(cleaned)
    cleaned = _LINEBREAK_RE.sub(" ", cleaned).strip()
    orig_len = len(cleaned)
    if orig_len > MAX_TODO_CONTENT_CHARS:
        cleaned = cleaned[:MAX_TODO_CONTENT_CHARS]
    return cleaned, orig_len


def _parse_item(raw: Any, idx: int) -> tuple[Optional[dict[str, str]], int, Optional[str]]:
    if isinstance(raw, str):
        raw_content: Any = raw
        raw_status: Any = "pending"
    elif isinstance(raw, BaseModel):
        dumped = raw.model_dump()
        raw_content = dumped.get("content")
        raw_status = dumped.get("status", "pending")
    elif isinstance(raw, dict):
        raw_content = raw.get("content")
        raw_status = raw.get("status", "pending")
    else:
        return (
            None,
            0,
            f"Error: todos[{idx}] must be an object with 'content' and optional 'status'.",
        )

    if not isinstance(raw_content, str):
        return None, 0, f"Error: todos[{idx}].content must be a non-empty string."
    content, orig_len = _normalize_content(raw_content)
    if not content:
        return None, 0, f"Error: todos[{idx}].content must be a non-empty string."

    if raw_status is None:
        status = "pending"
    elif isinstance(raw_status, str):
        status = raw_status.strip().lower()
    else:
        status = ""
    if status not in _VALID_STATUSES:
        allowed = ", ".join(_VALID_STATUSES)
        return None, 0, f"Error: todos[{idx}].status must be one of: {allowed}."

    return {"content": content, "status": status}, orig_len, None


def _load_from_db(ctx: Any, stage_key: str, run_id: str, resource: str) -> list[dict[str, str]]:
    if not run_id:
        return []
    resolved_db = _resolve_existing_db(ctx)
    if not resolved_db:
        return []
    try:
        rec = read_artifact_record(
            resolved_db,
            filepath=_artifact_path(stage_key),
            run_id=run_id,
            resource=resource,
        )
        if not rec:
            return []
        meta = json.loads(rec.get("metadata_json") or "{}")
        if not isinstance(meta, dict) or meta.get("imported"):
            return []
        # Require an exact resource and node match so a scoped campaign never
        # inherits a run-level row and a write_file overwrite cannot masquerade
        # as a saved todo artifact.
        if str(meta.get("resource") or "") != resource or meta.get("node") != stage_key:
            return []
        data = json.loads(rec.get("content") or "[]")
    except (sqlite3.Error, OSError, RuntimeError, ValueError, TypeError):
        return []
    if not isinstance(data, list):
        return []
    items: list[dict[str, str]] = []
    for idx, raw in enumerate(data[:MAX_TODO_ITEMS]):
        if not isinstance(raw, dict):
            continue
        item, _orig_len, err = _parse_item(raw, idx)
        if err is None and item is not None:
            items.append(item)
    return items


def _persist_to_db(
    ctx: Any,
    stage_key: str,
    run_id: str,
    resource: str,
    items: list[dict[str, str]],
) -> bool:
    # Skip persistence when there is no run_id: read_artifact_record treats an
    # empty run_id as unscoped across all runs.
    if not run_id:
        return True
    resolved_db = _resolve_existing_db(ctx)
    if not resolved_db:
        return True
    try:
        record_artifact(
            resolved_db,
            run_id,
            TODO_ARTIFACT_TYPE,
            _artifact_path(stage_key),
            json.dumps(items, ensure_ascii=False),
            metadata={
                "resource": resource,
                "node": stage_key,
                "snapshot_id": str(getattr(ctx, "snapshot_id", "") or ""),
            },
        )
        return True
    except (sqlite3.Error, OSError, RuntimeError, ValueError) as exc:
        print(
            f"[todo] {stage_key}: failed to persist todo list ({type(exc).__name__}).",
            file=sys.stderr,
        )
        return False


def _count_parts(items: list[dict[str, str]]) -> tuple[str, str]:
    total = len(items)
    noun = "todo" if total == 1 else "todos"
    counts = {status: 0 for status in _SUMMARY_ORDER}
    for item in items:
        counts[item["status"]] += 1
    breakdown = ", ".join(f"{counts[s]} {s}" for s in _SUMMARY_ORDER if counts[s])
    return f"{total} {noun}", breakdown


def _run_todo(
    action: Any = "read",
    todos: Any = None,
    *,
    stage: Optional[str] = None,
) -> str:
    ctx = current_run_context.get()
    if ctx is None:
        return "Error: No active execution context."

    if not isinstance(action, str):
        return "Error: action must be 'read' or 'write'."
    norm_action = action.strip().lower()
    if norm_action not in ("read", "write"):
        return "Error: action must be 'read' or 'write'."

    stage_key = _stage_key(stage, ctx)
    run_id = str(getattr(ctx, "run_id", "") or "")
    resource = _campaign_resource(ctx)
    # Tuple key avoids colliding with string keys (such as "continuations") that
    # callers inspect across RunContext.node_context values.
    cache_key = (run_id, resource, stage_key)
    store = _memory_store(ctx)

    if norm_action == "read":
        if todos is not None and (not isinstance(todos, list) or len(todos) > 0):
            return (
                "Error: 'todos' was provided with action='read'. Pass "
                "action='write' to replace the todo list, or omit 'todos' to read it."
            )
        if store is not None and cache_key in store:
            items = store[cache_key]
        else:
            items = _load_from_db(ctx, stage_key, run_id, resource)
            if store is not None:
                store[cache_key] = items
        if not items:
            return "Todo list is empty."
        label, breakdown = _count_parts(items)
        lines = [
            f"[{_STATUS_MARKS[item['status']]}] {idx}. {item['content']}"
            for idx, item in enumerate(items, 1)
        ]
        # Model-written after reading the target: fenced like get_plan.
        fenced = wrap_untrusted_content("\n".join(lines), filename="stage_todo")
        return f"Todo list ({label}: {breakdown}):\n{fenced}"

    if todos is None:
        return "Error: action='write' requires a 'todos' list (pass [] to clear)."
    if not isinstance(todos, list):
        return "Error: 'todos' must be a list of todo items."

    total_in = len(todos)
    normalized: list[dict[str, str]] = []
    clipped_orig_lens: list[int] = []
    for idx, raw in enumerate(todos[:MAX_TODO_ITEMS]):
        item, orig_len, err = _parse_item(raw, idx)
        if err is not None or item is None:
            return err or f"Error: invalid item at todos[{idx}]."
        if orig_len > MAX_TODO_CONTENT_CHARS:
            clipped_orig_lens.append(orig_len)
        normalized.append(item)

    if store is not None:
        store[cache_key] = normalized
    persisted = _persist_to_db(ctx, stage_key, run_id, resource, normalized)

    if not normalized:
        parts = ["Updated 0 todos (list cleared)."]
    else:
        label, breakdown = _count_parts(normalized)
        parts = [f"Updated {label} ({breakdown})."]

    if total_in > MAX_TODO_ITEMS:
        parts.append(
            truncation_marker(
                "todo list",
                MAX_TODO_ITEMS,
                total_in,
                unit="items",
                advice=(
                    "group related steps or keep remaining items in workspace/ "
                    f"notes and rewrite within {MAX_TODO_ITEMS} items."
                ),
            )
        )
    if clipped_orig_lens:
        n_clipped = len(clipped_orig_lens)
        parts.append(
            truncation_marker(
                f"todo item content across {n_clipped} item(s)",
                n_clipped * MAX_TODO_CONTENT_CHARS,
                sum(clipped_orig_lens),
                unit="chars",
                advice=f"keep each step concise (at most {MAX_TODO_CONTENT_CHARS} chars).",
            )
        )
    if not persisted:
        parts.append(
            "Warning: could not persist todo list to the database; "
            "kept in memory for this run."
        )
    return "\n".join(parts)


def make_todo_tool(stage: Optional[str] = None) -> Callable[..., str]:
    """Returns a `todo` callable bound to `stage` (or `RunContext.active_node`).

    Binding `stage` at graph-build time keeps concurrent stages sharing one
    `RunContext` isolated while producing an identical tool declaration for
    shared-prefix caching.
    """

    def todo(
        action: Literal["read", "write"] = "read",
        todos: Optional[list[TodoItem]] = None,
    ) -> str:
        return _run_todo(action=action, todos=todos, stage=stage)

    todo.__doc__ = _TODO_DOC
    return todo


todo = make_todo_tool()
