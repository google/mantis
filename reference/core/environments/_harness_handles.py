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

"""ADK-free harness error types, async subprocess helpers, and runtime handles.

Provides bounded async stream draining, tracked lifecycle subprocess execution,
the paired ``mantis-bridge`` proxy handle, and the capped, terminal-sanitized
guest harness run handle.
"""

from __future__ import annotations

import asyncio
import codecs
from dataclasses import dataclass
import math
import os
from pathlib import Path
import re
import stat
import time
from typing import Any, Awaitable, Callable, Iterable, Optional, Protocol

from core.llm_gateway import strip_terminal_control

from ._gvisor_policy import _safe_snippet

DEFAULT_GUEST_PORT: int = 18080
MAX_GUEST_LOG_BYTES: int = 4 * 1024 * 1024
STOP_GRACE_SECONDS: float = 10.0
QUIESCE_POLL_TIMEOUT_SECONDS: float = 10.0
BRIDGE_READY_TIMEOUT_SECONDS: float = 5.0
EXPORT_OUT_TIMEOUT_SECONDS: float = 30.0

_STDERR_CAP_BYTES: int = 65_536
_STREAM_CHUNK_BYTES: int = 65_536
_PROC_STOP_TIMEOUT_SECONDS: float = 5.0
_BRIDGE_PEER_EXIT_GRACE_SECONDS: float = 0.2
_INCOMPLETE_ESC_RE: re.Pattern[str] = re.compile(r"\x1b(?:\[[0-?]*[ -/]*|[ -/]+)?$")
_MAX_PENDING_ESC_CHARS: int = 64


class HarnessSandboxError(RuntimeError):
    """Base error for HarnessSandbox failures."""


class QuiesceError(HarnessSandboxError):
    """Raised when uid 1000 processes remain alive or scan-uid fails."""


@dataclass(frozen=True)
class HarnessExit:
    returncode: int
    timed_out: bool
    stop_requested: bool
    log_truncated: bool


class ProxyBridge(Protocol):
    @property
    def unexpected_exit(self) -> bool: ...
    def mark_expected_close(self) -> None: ...
    async def wait_closed(self) -> tuple[Optional[int], Optional[int]]: ...  # (exec_rc, host_rc)
    async def close(self) -> None: ...  # idempotent; marks expected, terminates & awaits both


class HarnessRunHandle(Protocol):
    async def request_stop(self) -> None: ...  # idempotent; closes stdin + SIGTERM via exec -u 1000:1000
    async def wait(self) -> HarnessExit: ...


def _validate_port(port: int) -> None:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise HarnessSandboxError(f"Invalid guest_port: {port!r}; expected 1..65535.")


def _validate_positive_timeout(timeout: float, name: str = "timeout") -> None:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise HarnessSandboxError(f"{name} must be a positive number.")
    if not math.isfinite(float(timeout)) or float(timeout) <= 0.0:
        raise HarnessSandboxError(f"{name} must be finite and > 0.")


def _validate_host_uds(host_uds: Path) -> Path:
    uds = Path(host_uds)
    try:
        uds_st = os.lstat(uds)
    except OSError as exc:
        raise HarnessSandboxError(
            f"Proxy host UDS unavailable at '{uds}': {exc.strerror or exc}."
        ) from None
    if stat.S_ISLNK(uds_st.st_mode) or not stat.S_ISSOCK(uds_st.st_mode):
        raise HarnessSandboxError(f"Proxy host UDS must be a non-symlink socket: '{uds}'.")
    return uds


def _write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise OSError("short write to guest log")
        written += n


async def _cancel_tasks(tasks: Iterable[asyncio.Task[Any]]) -> None:
    task_list = tuple(tasks)
    if not task_list:
        return
    for task in task_list:
        if not task.done():
            task.cancel()
    await asyncio.gather(*task_list, return_exceptions=True)


async def _await_or_cancel_task(task: asyncio.Task[Any], *, timeout: float) -> None:
    if task.done():
        await asyncio.gather(task, return_exceptions=True)
        return
    try:
        await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
    except (asyncio.TimeoutError, Exception):
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def _terminate_process(
    proc: asyncio.subprocess.Process,
    *,
    grace: float = _PROC_STOP_TIMEOUT_SECONDS,
) -> int:
    if proc.returncode is not None:
        return proc.returncode
    try:
        proc.terminate()
    except (ProcessLookupError, OSError):
        pass
    try:
        return await asyncio.wait_for(proc.wait(), timeout=grace)
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass
        return await proc.wait()


async def _drain_stream_capped(
    stream: Optional[asyncio.StreamReader],
    limit: int,
    *,
    ready_event: Optional[asyncio.Event] = None,
    out_buf: Optional[bytearray] = None,
) -> tuple[bytes, bool]:
    buf = out_buf if out_buf is not None else bytearray()
    if stream is None:
        return bytes(buf), False
    overflowed = False
    line_buf = bytearray()
    line_too_long = False
    while True:
        chunk = await stream.read(_STREAM_CHUNK_BYTES)
        if not chunk:
            break
        remaining = limit - len(buf)
        if remaining > 0:
            buf.extend(chunk[:remaining])
        if len(chunk) > remaining:
            overflowed = True
        if ready_event is not None and not ready_event.is_set():
            start = 0
            while True:
                nl = chunk.find(b"\n", start)
                if nl == -1:
                    seg = chunk[start:]
                    if not line_too_long and len(line_buf) + len(seg) <= 64:
                        line_buf.extend(seg)
                    else:
                        line_too_long = True
                        line_buf.clear()
                    break
                seg = chunk[start:nl]
                if not line_too_long and len(line_buf) + len(seg) <= 64:
                    line_buf.extend(seg)
                    if bytes(line_buf) == b"BRIDGE_READY":
                        ready_event.set()
                        break
                line_buf.clear()
                line_too_long = False
                start = nl + 1
    return bytes(buf), overflowed


async def _run_tracked_lifecycle_proc(
    argv: list[str],
    *,
    timeout: float,
    inflight_procs: set[asyncio.subprocess.Process],
    is_closing: Callable[[], bool],
    stdin_fd: Optional[int] = None,
    max_stdout: int = _STDERR_CAP_BYTES,
    max_stderr: int = _STDERR_CAP_BYTES,
) -> tuple[int, bytes, bytes, bool, bool]:
    stdin_arg: Any = stdin_fd if stdin_fd is not None else asyncio.subprocess.DEVNULL
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=stdin_arg,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        close_fds=True,
    )
    inflight_procs.add(proc)
    t_out = asyncio.create_task(_drain_stream_capped(proc.stdout, max_stdout))
    t_err = asyncio.create_task(_drain_stream_capped(proc.stderr, max_stderr))
    timed_out = False
    try:
        if is_closing():
            await _terminate_process(proc, grace=1.0)
            raise HarnessSandboxError("Sandbox is closing.")
        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            timed_out = True
            await _terminate_process(proc, grace=1.0)
        out_bytes, out_overflow = await t_out
        err_bytes, _ = await t_err
        rc = proc.returncode if proc.returncode is not None else -1
        return rc, out_bytes, err_bytes, timed_out, out_overflow
    except BaseException:
        if proc.returncode is None:
            try:
                proc.kill()
            except (ProcessLookupError, OSError):
                pass
            await proc.wait()
        await _cancel_tasks((t_out, t_err))
        raise
    finally:
        inflight_procs.discard(proc)


class _GvisorProxyBridge:
    """Manages the paired ``exec -i mantis-bridge guest`` and ``mantis-bridge host`` children."""

    def __init__(
        self,
        exec_proc: asyncio.subprocess.Process,
        host_proc: asyncio.subprocess.Process,
    ) -> None:
        self._exec_proc = exec_proc
        self._host_proc = host_proc
        self._expected_close = False
        self._unexpected_exit = False
        self._closed = False
        self._close_lock = asyncio.Lock()
        self._ready_event = asyncio.Event()
        self._early_exit_event = asyncio.Event()
        self._exec_stderr = bytearray()
        self._host_stderr = bytearray()
        self._exec_err_task = asyncio.create_task(
            _drain_stream_capped(
                exec_proc.stderr,
                _STDERR_CAP_BYTES,
                ready_event=self._ready_event,
                out_buf=self._exec_stderr,
            )
        )
        self._host_err_task = asyncio.create_task(
            _drain_stream_capped(
                host_proc.stderr,
                _STDERR_CAP_BYTES,
                out_buf=self._host_stderr,
            )
        )
        self._watch_task = asyncio.create_task(self._watch_children())

    async def _watch_children(self) -> None:
        t_exec = asyncio.create_task(self._exec_proc.wait())
        t_host = asyncio.create_task(self._host_proc.wait())
        try:
            _, pending = await asyncio.wait(
                {t_exec, t_host},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not self._expected_close:
                self._unexpected_exit = True
            self._early_exit_event.set()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        except asyncio.CancelledError:
            await _cancel_tasks((t_exec, t_host))
            raise

    async def wait_ready(self, timeout: float) -> None:
        if self._ready_event.is_set() and not self.unexpected_exit:
            return
        t_ready = asyncio.create_task(self._ready_event.wait())
        t_exit = asyncio.create_task(self._early_exit_event.wait())
        try:
            done, pending = await asyncio.wait(
                {t_ready, t_exit},
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            await _cancel_tasks(pending)
            if not done:
                raise HarnessSandboxError(
                    f"Timed out waiting {timeout}s for mantis-bridge BRIDGE_READY."
                )
            if t_exit in done and not self._ready_event.is_set():
                raise HarnessSandboxError(
                    "Proxy bridge exited before BRIDGE_READY "
                    f"(exec_rc={self._exec_proc.returncode}, host_rc={self._host_proc.returncode}, "
                    f"exec_err='{_safe_snippet(bytes(self._exec_stderr))}', "
                    f"host_err='{_safe_snippet(bytes(self._host_stderr))}')."
                )
            if self.unexpected_exit:
                raise HarnessSandboxError(
                    "Proxy bridge exited unexpectedly during startup "
                    f"(exec_rc={self._exec_proc.returncode}, host_rc={self._host_proc.returncode})."
                )
        except BaseException:
            await _cancel_tasks((t_ready, t_exit))
            raise

    @property
    def unexpected_exit(self) -> bool:
        if self._unexpected_exit:
            return True
        if not self._expected_close and (
            self._exec_proc.returncode is not None
            or self._host_proc.returncode is not None
        ):
            return True
        return False

    def mark_expected_close(self) -> None:
        if not self._expected_close and (
            self._exec_proc.returncode is not None
            or self._host_proc.returncode is not None
        ):
            self._unexpected_exit = True
        self._expected_close = True

    async def wait_closed(self) -> tuple[Optional[int], Optional[int]]:
        if (
            self._exec_proc.returncode is not None
            and self._host_proc.returncode is not None
        ):
            if not self._expected_close:
                self._unexpected_exit = True
            return (self._exec_proc.returncode, self._host_proc.returncode)
        t_exec = asyncio.create_task(self._exec_proc.wait())
        t_host = asyncio.create_task(self._host_proc.wait())
        try:
            _, pending = await asyncio.wait(
                {t_exec, t_host},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not self._expected_close:
                self._unexpected_exit = True
            if pending:
                # Briefly let the sibling exit on pipe EOF, then return so a
                # single hung child cannot stall callers until deadline
                # (close() terminates and reaps both children).
                _, still_pending = await asyncio.wait(
                    pending, timeout=_BRIDGE_PEER_EXIT_GRACE_SECONDS
                )
                await _cancel_tasks(still_pending)
        except BaseException:
            await _cancel_tasks((t_exec, t_host))
            raise
        return (self._exec_proc.returncode, self._host_proc.returncode)

    async def close(self) -> None:
        async with self._close_lock:
            self.mark_expected_close()
            if self._closed:
                return
            self._closed = True
            await asyncio.gather(
                _terminate_process(self._exec_proc),
                _terminate_process(self._host_proc),
                return_exceptions=True,
            )
            for task in (self._exec_err_task, self._host_err_task, self._watch_task):
                await _await_or_cancel_task(task, timeout=2.0)


class _GvisorHarnessRunHandle:
    """Handle for an in-guest ``uid 1000`` harness process with capped sanitized logging."""

    def __init__(
        self,
        *,
        send_sigterm: Callable[[], Awaitable[None]],
        proc: asyncio.subprocess.Process,
        log_fd: int,
        timeout: float,
        max_log_bytes: int = MAX_GUEST_LOG_BYTES,
        stop_grace_seconds: float = STOP_GRACE_SECONDS,
    ) -> None:
        self._send_sigterm = send_sigterm
        self._proc = proc
        self._log_fd = log_fd
        self._deadline = time.monotonic() + timeout
        self._max_log_bytes = max_log_bytes
        self._stop_grace_seconds = stop_grace_seconds
        self._stop_requested = False
        self._stop_sent = False
        self._stop_lock = asyncio.Lock()
        self._timed_out = False
        self._log_truncated = False
        self._result: Optional[HarnessExit] = None
        self._drain_task = asyncio.create_task(self._drain_log())

    async def _drain_log(self) -> None:
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        pending = ""
        written = 0
        cap_reached = False
        max_bytes = self._max_log_bytes

        def _emit(text: str) -> None:
            nonlocal written, cap_reached
            if not text:
                return
            cleaned = strip_terminal_control(text)
            if not cleaned:
                return
            encoded = cleaned.encode("utf-8")
            if cap_reached:
                self._log_truncated = True
                return
            remaining = max_bytes - written
            if len(encoded) > remaining:
                self._log_truncated = True
                cap_reached = True
                if remaining > 0:
                    prefix = encoded[:remaining].decode("utf-8", errors="ignore").encode("utf-8")
                    if prefix:
                        _write_all_fd(self._log_fd, prefix)
                        written += len(prefix)
                return
            _write_all_fd(self._log_fd, encoded)
            written += len(encoded)
            if written >= max_bytes:
                cap_reached = True

        try:
            stream = self._proc.stdout
            if stream is not None:
                while True:
                    chunk = await stream.read(_STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    if cap_reached and self._log_truncated:
                        continue
                    text = pending + decoder.decode(chunk, final=False)
                    pending = ""
                    match = _INCOMPLETE_ESC_RE.search(text)
                    if match is not None and (len(text) - match.start()) <= _MAX_PENDING_ESC_CHARS:
                        pending = text[match.start():]
                        text = text[:match.start()]
                    try:
                        _emit(text)
                    except OSError:
                        cap_reached = True
                        self._log_truncated = True
                tail = pending + decoder.decode(b"", final=True)
                if tail and not (cap_reached and self._log_truncated):
                    try:
                        _emit(tail)
                    except OSError:
                        self._log_truncated = True
        finally:
            try:
                os.close(self._log_fd)
            except OSError:
                pass

    async def _send_stop(self) -> None:
        async with self._stop_lock:
            if self._stop_sent:
                return
            self._stop_sent = True
            stdin = self._proc.stdin
            if stdin is not None and not stdin.is_closing():
                stdin.close()
                try:
                    await asyncio.wait_for(stdin.wait_closed(), timeout=2.0)
                except (asyncio.TimeoutError, OSError):
                    pass
            if self._proc.returncode is None:
                await self._send_sigterm()

    async def request_stop(self) -> None:
        self._stop_requested = True
        await self._send_stop()

    async def wait(self) -> HarnessExit:
        if self._result is not None:
            return self._result
        remaining = max(0.0, self._deadline - time.monotonic())
        if self._proc.returncode is None:
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=remaining)
            except asyncio.TimeoutError:
                self._timed_out = True
                await self._send_stop()
                try:
                    await asyncio.wait_for(self._proc.wait(), timeout=self._stop_grace_seconds)
                except asyncio.TimeoutError:
                    await _terminate_process(self._proc)
        await _await_or_cancel_task(self._drain_task, timeout=_PROC_STOP_TIMEOUT_SECONDS)
        rc = self._proc.returncode if self._proc.returncode is not None else -1
        self._result = HarnessExit(
            returncode=rc,
            timed_out=self._timed_out,
            stop_requested=self._stop_requested,
            log_truncated=self._log_truncated,
        )
        return self._result

    async def _force_close(self) -> None:
        stdin = self._proc.stdin
        if stdin is not None and not stdin.is_closing():
            stdin.close()
        await _terminate_process(self._proc)
        await _await_or_cancel_task(self._drain_task, timeout=_PROC_STOP_TIMEOUT_SECONDS)
