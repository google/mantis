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

"""Gatekeeper subprocess lifecycle, control protocol, and guest execution race.

Manages the uncredentialed ``mantis-gatekeeper`` child (spawned with an empty
environment), writes ``gatekeeper.json``, and coordinates ``ARM``, the
multi-signal guest execution wait, graceful stop, bridge close, and
``quiesce_uid(1000)``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

from core.environments.harness import (
    DEFAULT_GUEST_PORT,
    HarnessSandboxError,
    QuiesceError,
    STOP_GRACE_SECONDS,
)
from core.harness_runner.artifacts import _write_new_private_file
from core.harness_runner.contract import (
    CONTROL_WAIT_TIMEOUT_SECS,
    GATEKEEPER_CONFIG_VERSION,
    MAX_GATEKEEPER_CONFIG_BYTES,
    MAX_TIMEOUT_MS,
    RunState,
    STOP_WAIT_TIMEOUT_SECS,
    TRIPWIRE_MAX_REJECTS,
    VALID_PAUSE_TRIGGERS,
    build_guest_env,
    log_err,
)
from core.llm_gateway import strip_terminal_control

_MAX_STDERR_BYTES: int = 65_536
_MAX_CONTROL_LINE_BYTES: int = 1_024


class GatekeeperProcess:
    """Manages the uncredentialed ``mantis-gatekeeper`` child and control lines."""

    def __init__(self, proc: asyncio.subprocess.Process) -> None:
        self.proc = proc
        self.ready_event = asyncio.Event()
        self.armed_event = asyncio.Event()
        self.paused_event = asyncio.Event()
        self.auth_failed_event = asyncio.Event()
        self.tripwire_event = asyncio.Event()
        self.abort_event = asyncio.Event()
        self.stopped_event = asyncio.Event()
        self.pause_trigger: str = ""
        self.auth_failed: bool = False
        self.tripwire: bool = False
        self.abort_non_strike: bool = False
        self.saw_stopped: bool = False
        self.stop_timed_out: bool = False
        self.returncode: Optional[int] = None
        self._stderr_buf = bytearray()
        self._stdout_task = asyncio.create_task(self._drain_stdout())
        self._stderr_task = asyncio.create_task(self._drain_stderr())

    @classmethod
    async def spawn(cls, binary: Path, config_path: Path) -> "GatekeeperProcess":
        proc = await asyncio.create_subprocess_exec(
            os.fspath(binary),
            "--config",
            os.fspath(config_path),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env={},
            close_fds=True,
        )
        return cls(proc)

    @property
    def stderr_text(self) -> str:
        return strip_terminal_control(
            bytes(self._stderr_buf).decode("utf-8", errors="replace")
        )

    async def _drain_stdout(self) -> None:
        stream = self.proc.stdout
        if stream is None:
            return
        while True:
            try:
                raw = await stream.readline()
            except (asyncio.LimitOverrunError, ValueError, OSError):
                break
            if not raw:
                break
            if len(raw) > _MAX_CONTROL_LINE_BYTES or not raw.endswith(b"\n"):
                continue
            line = raw[:-1].decode("ascii", errors="replace")
            if line == "READY":
                self.ready_event.set()
            elif line == "ARMED":
                self.armed_event.set()
            elif line.startswith("PAUSED "):
                trig = line[len("PAUSED ") :]
                if trig in VALID_PAUSE_TRIGGERS:
                    if not self.pause_trigger:
                        self.pause_trigger = trig
                    self.paused_event.set()
            elif line == "AUTH_FAIL":
                self.auth_failed = True
                self.auth_failed_event.set()
            elif line == "TRIPWIRE":
                self.tripwire = True
                self.tripwire_event.set()
            elif line == "ABORT non_strike_cap":
                self.abort_non_strike = True
                self.abort_event.set()
            elif line == "STOPPED":
                self.saw_stopped = True
                self.stopped_event.set()

    async def _drain_stderr(self) -> None:
        stream = self.proc.stderr
        if stream is None:
            return
        while True:
            try:
                chunk = await stream.read(4096)
            except OSError:
                break
            if not chunk:
                break
            rem = _MAX_STDERR_BYTES - len(self._stderr_buf)
            if rem > 0:
                self._stderr_buf.extend(chunk[:rem])

    async def flush_stdout_drain(self, timeout: float = 0.5) -> None:
        if not self._stdout_task.done():
            with contextlib.suppress(TimeoutError, asyncio.CancelledError, Exception):
                await asyncio.wait_for(asyncio.shield(self._stdout_task), timeout=timeout)

    async def _wait_for_event_or_exit(self, event: asyncio.Event, timeout: float) -> bool:
        if event.is_set():
            return self.proc.returncode is None
        ev_task = asyncio.create_task(event.wait())
        exit_task = asyncio.create_task(self.proc.wait())
        try:
            await asyncio.wait(
                {ev_task, exit_task},
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if exit_task.done() and not event.is_set():
                await self.flush_stdout_drain(0.2)
            return event.is_set() and self.proc.returncode is None
        finally:
            for t in (ev_task, exit_task):
                if not t.done():
                    t.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await t

    async def wait_ready(self, timeout: float = CONTROL_WAIT_TIMEOUT_SECS) -> bool:
        return await self._wait_for_event_or_exit(self.ready_event, timeout)

    async def send_arm_and_wait(self, timeout: float = CONTROL_WAIT_TIMEOUT_SECS) -> bool:
        stdin = self.proc.stdin
        if stdin is None or self.proc.returncode is not None:
            return False
        try:
            stdin.write(b"ARM\n")
            await asyncio.wait_for(stdin.drain(), timeout=timeout)
        except (BrokenPipeError, ConnectionResetError, OSError, TimeoutError):
            return False
        return await self._wait_for_event_or_exit(self.armed_event, timeout)

    async def stop_and_wait(self, timeout: float = STOP_WAIT_TIMEOUT_SECS) -> int:
        if (
            self.returncode is not None
            and self._stdout_task.done()
            and self._stderr_task.done()
        ):
            return self.returncode
        stdin = self.proc.stdin
        if stdin is not None:
            if self.proc.returncode is None:
                with contextlib.suppress(
                    BrokenPipeError, ConnectionResetError, OSError, TimeoutError
                ):
                    stdin.write(b"STOP\n")
                    await asyncio.wait_for(stdin.drain(), timeout=min(2.0, timeout))
            with contextlib.suppress(BrokenPipeError, ConnectionResetError, OSError):
                stdin.close()
        if self.proc.returncode is None:
            try:
                await asyncio.wait_for(self.proc.wait(), timeout=timeout)
            except TimeoutError:
                self.stop_timed_out = True
                with contextlib.suppress(ProcessLookupError, OSError):
                    self.proc.kill()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self.proc.wait(), timeout=5.0)
        self.returncode = self.proc.returncode if self.proc.returncode is not None else -9
        for task in (self._stdout_task, self._stderr_task):
            if not task.done():
                try:
                    await asyncio.wait_for(task, timeout=1.0)
                except (TimeoutError, asyncio.CancelledError, Exception):
                    task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await task
        return self.returncode


async def cancel_tasks(tasks: Sequence[asyncio.Task[Any]]) -> None:
    for task in tasks:
        if not task.done():
            task.cancel()
    for task in tasks:
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task


def write_gatekeeper_config(
    *,
    config_path: Path,
    run_id: str,
    attempt_id: str,
    guest_uds: Path,
    fwd_uds: Path,
    ledger_path: Path,
    audit_path: Path,
    limits: Mapping[str, Any],
    cache_discount_ppm: int,
    input_token_cap: Optional[int],
    remaining_guest_seconds: float,
    gk_routes: Sequence[Mapping[str, Any]],
) -> None:
    """Serializes and writes the private ``0600`` ``gatekeeper.json`` file."""
    timeout_ms = max(1, min(MAX_TIMEOUT_MS, int(remaining_guest_seconds * 1000)))
    gk_config = {
        "config_version": GATEKEEPER_CONFIG_VERSION,
        "run_id": run_id,
        "attempt_id": attempt_id,
        "guest_uds": str(guest_uds),
        "fwd_uds": str(fwd_uds),
        "ledger_path": str(ledger_path),
        "audit_path": str(audit_path),
        "guest_token_limit": int(limits["guest_token_limit"]),
        "guest_call_limit": int(limits["guest_call_limit"]),
        "guest_attempt_limit": int(limits["guest_attempt_limit"]),
        "cache_discount_ppm": int(cache_discount_ppm),
        "input_token_cap": int(input_token_cap) if input_token_cap is not None else None,
        "timeout_ms": int(timeout_ms),
        "tripwire_max_rejects": TRIPWIRE_MAX_REJECTS,
        "non_strike_cap": int(limits["non_strike_cap"]),
        "routes": list(gk_routes),
    }
    gk_cfg_bytes = json.dumps(
        gk_config, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")
    if len(gk_cfg_bytes) > MAX_GATEKEEPER_CONFIG_BYTES:
        raise ValueError(
            f"gatekeeper.json exceeds {MAX_GATEKEEPER_CONFIG_BYTES} bytes."
        )
    _write_new_private_file(config_path, gk_cfg_bytes)


async def _graceful_stop_guest(
    state: RunState,
    *,
    gk: GatekeeperProcess,
    bridge: Any,
    handle: Any,
    guest_wait: asyncio.Task[Any],
    fwd_auth_event: asyncio.Event,
    deadline_done: bool,
) -> bool:
    """Requests cooperative guest stop on auth/pause/deadline; returns ``waited_grace``."""
    if gk.auth_failed or fwd_auth_event.is_set():
        state.auth_failed = True
    if deadline_done and not gk.pause_trigger and not state.host_pause_trigger:
        state.host_pause_trigger = "wall_clock"
    if bool(bridge.unexpected_exit):
        state.unexpected_bridge_loss = True
    bridge.mark_expected_close()

    waited_grace = False
    if not guest_wait.done():
        with contextlib.suppress(Exception):
            await handle.request_stop()
        waited_grace = True
        g_trip = asyncio.create_task(gk.tripwire_event.wait())
        g_abort = asyncio.create_task(gk.abort_event.wait())
        try:
            await asyncio.wait(
                {guest_wait, g_trip, g_abort},
                timeout=STOP_GRACE_SECONDS,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            await cancel_tasks([g_trip, g_abort])

    if gk.tripwire:
        state.tripwire_killed = True
        await state.close_sandbox()
    elif gk.abort_non_strike:
        state.abort_non_strike = True
        await state.close_sandbox()
    elif guest_wait.done() and not guest_wait.cancelled():
        with contextlib.suppress(Exception):
            state.guest_exit = guest_wait.result()
    return waited_grace


async def _race_guest_execution(
    state: RunState,
    *,
    gk: GatekeeperProcess,
    bridge: Any,
    handle: Any,
    guest_wait: asyncio.Task[Any],
    fwd_auth_event: asyncio.Event,
    guest_deadline: float,
    monotonic: Callable[[], float],
) -> bool:
    """Races guest exit against proxy/gatekeeper/deadline signals; returns ``waited_grace``."""
    bridge_wait = asyncio.create_task(bridge.wait_closed())
    gk_wait = asyncio.create_task(gk.proc.wait())
    t_trip = asyncio.create_task(gk.tripwire_event.wait())
    t_abort = asyncio.create_task(gk.abort_event.wait())
    t_gk_auth = asyncio.create_task(gk.auth_failed_event.wait())
    t_fwd_auth = asyncio.create_task(fwd_auth_event.wait())
    t_paused = asyncio.create_task(gk.paused_event.wait())
    t_deadline = asyncio.create_task(
        asyncio.sleep(max(0.0, guest_deadline - monotonic()))
    )
    aux_tasks = [
        bridge_wait,
        gk_wait,
        t_trip,
        t_abort,
        t_gk_auth,
        t_fwd_auth,
        t_paused,
        t_deadline,
    ]
    waited_grace = False
    try:
        await asyncio.wait(
            [guest_wait, *aux_tasks],
            return_when=asyncio.FIRST_COMPLETED,
        )
        # Let any concurrently queued gatekeeper control line settle.
        if gk_wait.done():
            await gk.flush_stdout_drain(0.5)
        else:
            await asyncio.sleep(0)

        if gk.tripwire:
            state.tripwire_killed = True
            bridge.mark_expected_close()
            await state.close_sandbox()
        elif gk.abort_non_strike:
            state.abort_non_strike = True
            bridge.mark_expected_close()
            await state.close_sandbox()
        elif (
            gk.auth_failed
            or fwd_auth_event.is_set()
            or gk.paused_event.is_set()
            or t_deadline.done()
        ):
            waited_grace = await _graceful_stop_guest(
                state,
                gk=gk,
                bridge=bridge,
                handle=handle,
                guest_wait=guest_wait,
                fwd_auth_event=fwd_auth_event,
                deadline_done=t_deadline.done(),
            )
        elif guest_wait.done():
            state.guest_exit = await guest_wait
            if state.guest_exit.timed_out:
                waited_grace = True
                if not state.host_pause_trigger:
                    state.host_pause_trigger = "wall_clock"
            if bool(bridge.unexpected_exit):
                state.unexpected_bridge_loss = True
            bridge.mark_expected_close()
        elif bridge_wait.done():
            state.unexpected_bridge_loss = True
            await state.close_sandbox()
        else:
            # Gatekeeper exited without TRIPWIRE/ABORT/PAUSED/AUTH_FAIL.
            state.gk_unexpected_exit = True
            bridge.mark_expected_close()
            await state.close_sandbox()
    except BaseException:
        if not guest_wait.done():
            await cancel_tasks([guest_wait])
        raise
    finally:
        await cancel_tasks(aux_tasks)
        if not guest_wait.done() and (state.sandbox_closed or state.sandbox_close_attempted):
            await cancel_tasks([guest_wait])
    return waited_grace


async def arm_and_run_guest(
    state: RunState,
    *,
    harness_cfg: Mapping[str, Any],
    guest_log_path: Path,
    guest_deadline: float,
    fwd_auth_event: asyncio.Event,
    monotonic: Callable[[], float],
) -> None:
    """Arms the gatekeeper, runs and supervises the guest, closes bridge, and quiesces."""
    gk: GatekeeperProcess = state.gk
    bridge = state.bridge
    sandbox = state.sandbox

    if not await gk.send_arm_and_wait():
        state.arm_failed = True
        log_err("mantis-gatekeeper failed to acknowledge ARM.")
        bridge.mark_expected_close()
        await state.close_sandbox()
        return

    guest_env = build_guest_env(harness_cfg["protocols"], DEFAULT_GUEST_PORT)
    guest_timeout = max(0.001, guest_deadline - monotonic())
    handle = await sandbox.run_harness(
        harness_cfg["command"],
        env=guest_env,
        cwd="/state",
        timeout=guest_timeout,
        log_path=guest_log_path,
    )

    guest_wait = asyncio.create_task(handle.wait())
    waited_grace = await _race_guest_execution(
        state,
        gk=gk,
        bridge=bridge,
        handle=handle,
        guest_wait=guest_wait,
        fwd_auth_event=fwd_auth_event,
        guest_deadline=guest_deadline,
        monotonic=monotonic,
    )

    try:
        # Close bridge before quiescing & stopping gatekeeper.
        with contextlib.suppress(Exception):
            await bridge.close()

        if (
            not state.sandbox_closed
            and not state.sandbox_close_attempted
            and not state.tripwire_killed
            and not state.abort_non_strike
            and not state.unexpected_bridge_loss
            and not state.gk_unexpected_exit
        ):
            try:
                await sandbox.quiesce_uid(
                    1000,
                    grace_seconds=0.0 if waited_grace else STOP_GRACE_SECONDS,
                )
            except (QuiesceError, HarnessSandboxError, OSError, RuntimeError) as exc:
                state.quiesce_failed = True
                log_err(f"Failed to quiesce uid 1000: {exc}")
                await state.close_sandbox()
    finally:
        if not guest_wait.done():
            await cancel_tasks([guest_wait])
