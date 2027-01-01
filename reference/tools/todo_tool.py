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

"""A minimal per-stage todo list the model can use to track its own steps."""

from typing import Any, Optional

from google.adk.tools.tool_context import ToolContext

_STATUSES = ("pending", "in_progress", "completed", "cancelled")
_MARKS = {"pending": "[ ]", "in_progress": "[~]", "completed": "[x]", "cancelled": "[-]"}
_MAX_ITEMS = 50
_MAX_CONTENT = 300


def _key(tool_context: ToolContext) -> str:
    # One list per agent per invocation, so a new stage starts empty.
    return f"temp:todo:{tool_context.agent_name}:{tool_context.invocation_id}"


def _render(items: list[dict]) -> str:
    if not items:
        return "Todo list is empty."
    lines = [f"{_MARKS[i['status']]} {n}. {i['content']}" for n, i in enumerate(items, 1)]
    done = sum(i["status"] in ("completed", "cancelled") for i in items)
    return f"Todo list ({done}/{len(items)} done):\n" + "\n".join(lines)


def todo(
    tool_context: ToolContext,
    action: str = "read",
    todos: Optional[list[dict[str, Any]]] = None,
) -> str:
    """Tracks your own step-by-step plan for the current task.

    At the start of a task, break it into explicit steps and save them with
    action="write". Work through the steps one at a time, marking the current
    step "in_progress" and finished steps "completed" (or "cancelled") by
    writing the full updated list. Use action="read" to see the list.

    Args:
        action: "read" to view the list, "write" to replace it.
        todos: For "write", the complete list. Each item is an object with
            "content" (short step description) and "status" (one of
            "pending", "in_progress", "completed", "cancelled").

    Returns:
        The current todo list.
    """
    key = _key(tool_context)
    action = (action or "read").strip().lower()
    if action == "read":
        return _render(tool_context.state.get(key) or [])
    if action != "write":
        return 'Error: action must be "read" or "write".'
    if not isinstance(todos, list):
        return 'Error: "write" needs todos as a list of {"content", "status"} objects.'
    items: list[dict] = []
    for n, raw in enumerate(todos[:_MAX_ITEMS], 1):
        if isinstance(raw, str):
            raw = {"content": raw}
        if not isinstance(raw, dict):
            return f"Error: item {n} must be an object with content and status."
        content = str(raw.get("content") or "").strip()[:_MAX_CONTENT]
        if not content:
            return f"Error: item {n} has no content."
        status = str(raw.get("status") or "pending").strip().lower()
        if status not in _STATUSES:
            return f"Error: item {n} status must be one of {', '.join(_STATUSES)}."
        items.append({"content": content, "status": status})
    tool_context.state[key] = items
    return _render(items)
