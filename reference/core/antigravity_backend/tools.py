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

"""Shared Python tool wrapper enforcing Mantis's ADK tool-guard callbacks."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
import contextlib
import dataclasses
import functools
import inspect
import types as std_types
import typing
from typing import Any, Optional

from core.context import current_run_context


def _callable_name(fn: Any) -> str:
    name = getattr(fn, "name", None) or getattr(fn, "__name__", None)
    if isinstance(name, str) and name:
        return name
    if isinstance(fn, functools.partial):
        return _callable_name(fn.func)
    return type(fn).__name__


def _is_async_callable(fn: Any) -> bool:
    if isinstance(fn, functools.partial):
        return _is_async_callable(fn.func)
    return inspect.iscoroutinefunction(fn) or (
        hasattr(fn, "__call__") and inspect.iscoroutinefunction(fn.__call__)
    )


def _unwrap_callable_target(fn: Any, *, require_call: bool = False) -> Any:
    target: Any = fn
    while isinstance(target, functools.partial):
        target = target.func
    if not inspect.isroutine(target) and (require_call or hasattr(target, "__call__")):
        target = getattr(target, "__call__")
    return target


def _resolved_signature_and_hints(
    fn: Callable[..., Any],
) -> tuple[Optional[inspect.Signature], dict[str, Any]]:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        sig = None
    target = _unwrap_callable_target(fn)
    hints: dict[str, Any] = {}
    try:
        hints = typing.get_type_hints(target, include_extras=True)
    except Exception:
        raw_ann = getattr(target, "__annotations__", None)
        if isinstance(raw_ann, dict):
            hints = dict(raw_ann)
    if sig is not None and hints:
        params = [
            p.replace(annotation=hints[p.name]) if p.name in hints else p
            for p in sig.parameters.values()
        ]
        ret = hints.get("return", sig.return_annotation)
        sig = sig.replace(parameters=params, return_annotation=ret)
        # Keep only annotations belonging to parameters still in sig (plus return).
        valid_keys = {p.name for p in params} | {"return"}
        hints = {k: v for k, v in hints.items() if k in valid_keys}
    return sig, hints


def _bind_call_args(
    sig: Optional[inspect.Signature],
    args: tuple[Any, ...],
    kwargs: dict[str, Any],
) -> dict[str, Any]:
    if sig is None:
        return dict(kwargs)
    try:
        bound = sig.bind_partial(*args, **kwargs)
        return dict(bound.arguments)
    except TypeError:
        return dict(kwargs)


def _resolve_tool_guard_callbacks(
    node_id: str,
    allowed_tools: Sequence[str],
    *,
    model: Any = None,
    before_tool_cb: Optional[Callable[..., Any]] = None,
    after_tool_cb: Optional[Callable[..., Any]] = None,
    on_tool_error_cb: Optional[Callable[..., Any]] = None,
) -> tuple[Callable[..., Any], Callable[..., Any], Callable[..., Any]]:
    from core.graph_loader import (
        _make_after_tool_guard_callback,
        _make_on_tool_error_callback,
        _make_prefix_group_before_tool_callback,
    )

    before_cb = before_tool_cb or _make_prefix_group_before_tool_callback(
        node_id, allowed_tools
    )
    after_cb = after_tool_cb or _make_after_tool_guard_callback(
        node_id, allowed_tools, model=model
    )
    error_cb = on_tool_error_cb or _make_on_tool_error_callback(node_id)
    return before_cb, after_cb, error_cb


@dataclasses.dataclass(frozen=True)
class _ToolCallGuard:
    """Shared before/after/error hook runner for sync and async tool wrappers."""

    tool_ref: Any
    sig: Optional[inspect.Signature]
    run_ctx: Any
    before_cb: Callable[..., Any]
    after_cb: Callable[..., Any]
    error_cb: Callable[..., Any]
    on_control_error: Optional[Callable[[BaseException], None]]

    @contextlib.contextmanager
    def bind_context(self) -> Iterator[None]:
        token = current_run_context.set(self.run_ctx) if self.run_ctx is not None else None
        try:
            yield
        finally:
            if token is not None:
                current_run_context.reset(token)

    def record_control_error(self, exc: BaseException) -> None:
        if self.on_control_error is not None:
            try:
                self.on_control_error(exc)
            except Exception:
                pass

    def before(
        self, args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> tuple[dict[str, Any], Any]:
        call_args = _bind_call_args(self.sig, args, kwargs)
        blocked = self.before_cb(tool=self.tool_ref, args=call_args, tool_context=None)
        return call_args, blocked

    def handle_exception(self, call_args: dict[str, Any], exc: Exception) -> Any:
        try:
            handled = self.error_cb(
                tool=self.tool_ref, args=call_args, tool_context=None, error=exc
            )
        except BaseException as re_exc:
            self.record_control_error(re_exc)
            raise
        if handled is None:
            raise exc
        return handled

    def apply_after(self, call_args: dict[str, Any], result: Any) -> Any:
        try:
            updated = self.after_cb(self.tool_ref, call_args, None, result)
        except BaseException as exc:
            self.record_control_error(exc)
            raise
        return result if updated is None else updated


def _build_async_tool_wrapper(
    fn: Callable[..., Any],
    wraps_target: Any,
    guard: _ToolCallGuard,
) -> Callable[..., Any]:
    @functools.wraps(wraps_target)
    async def _wrapped_async(*args: Any, **kwargs: Any) -> Any:
        with guard.bind_context():
            call_args, blocked = guard.before(args, kwargs)
            if blocked is not None:
                return blocked
            try:
                result = await fn(*args, **kwargs)
            except Exception as exc:
                return guard.handle_exception(call_args, exc)
            except BaseException as exc:
                guard.record_control_error(exc)
                raise
            return guard.apply_after(call_args, result)

    return _wrapped_async


def _build_sync_tool_wrapper(
    fn: Callable[..., Any],
    wraps_target: Any,
    guard: _ToolCallGuard,
) -> Callable[..., Any]:
    @functools.wraps(wraps_target)
    def _wrapped_sync(*args: Any, **kwargs: Any) -> Any:
        with guard.bind_context():
            call_args, blocked = guard.before(args, kwargs)
            if blocked is not None:
                return blocked
            try:
                result = fn(*args, **kwargs)
            except Exception as exc:
                return guard.handle_exception(call_args, exc)
            except BaseException as exc:
                guard.record_control_error(exc)
                raise
            return guard.apply_after(call_args, result)

    return _wrapped_sync


def wrap_mantis_tool(
    fn: Callable[..., Any],
    *,
    node_id: str,
    allowed_tools: Sequence[str],
    run_ctx: Any = None,
    model: Any = None,
    tool_name: Optional[str] = None,
    before_tool_cb: Optional[Callable[..., Any]] = None,
    after_tool_cb: Optional[Callable[..., Any]] = None,
    on_tool_error_cb: Optional[Callable[..., Any]] = None,
    on_control_error: Optional[Callable[[BaseException], None]] = None,
) -> Callable[..., Any]:
    """Wraps a Mantis Python tool callable with Mantis's ADK tool-guard callbacks.

    Preserves ``__name__``, ``__doc__``, ``__signature__``, and resolved type
    hints (including for modules using ``from __future__ import annotations``)
    so ``ToolRunner`` and ``FunctionDeclaration.from_callable_with_api_option``
    produce the same schema and argument coercion as the unwrapped function.
    """
    resolved_name = str(tool_name or _callable_name(fn))
    before_cb, after_cb, error_cb = _resolve_tool_guard_callbacks(
        node_id,
        allowed_tools,
        model=model,
        before_tool_cb=before_tool_cb,
        after_tool_cb=after_tool_cb,
        on_tool_error_cb=on_tool_error_cb,
    )
    sig, hints = _resolved_signature_and_hints(fn)
    wraps_target = _unwrap_callable_target(fn, require_call=True)
    guard = _ToolCallGuard(
        tool_ref=std_types.SimpleNamespace(name=resolved_name),
        sig=sig,
        run_ctx=run_ctx,
        before_cb=before_cb,
        after_cb=after_cb,
        error_cb=error_cb,
        on_control_error=on_control_error,
    )
    builder = _build_async_tool_wrapper if _is_async_callable(fn) else _build_sync_tool_wrapper
    wrapped = builder(fn, wraps_target, guard)

    wrapped.__name__ = resolved_name
    wrapped.__doc__ = getattr(fn, "__doc__", None) or getattr(wraps_target, "__doc__", None)
    if sig is not None:
        wrapped.__signature__ = sig  # type: ignore[attr-defined]
    if hints:
        wrapped.__annotations__ = dict(hints)
    return wrapped


def wrap_mantis_tools(
    tools: Sequence[Callable[..., Any]],
    *,
    node_id: str,
    allowed_tools: Sequence[str],
    run_ctx: Any = None,
    model: Any = None,
    on_control_error: Optional[Callable[[BaseException], None]] = None,
) -> list[Callable[..., Any]]:
    """Wraps a node's tool list, sharing one set of guard callbacks."""
    before_cb, after_cb, error_cb = _resolve_tool_guard_callbacks(
        node_id, allowed_tools, model=model
    )
    return [
        wrap_mantis_tool(
            fn,
            node_id=node_id,
            allowed_tools=allowed_tools,
            run_ctx=run_ctx,
            model=model,
            before_tool_cb=before_cb,
            after_tool_cb=after_cb,
            on_tool_error_cb=error_cb,
            on_control_error=on_control_error,
        )
        for fn in tools
    ]
