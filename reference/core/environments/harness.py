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

"""ADK-free ``HarnessSandbox`` protocol and ``GvisorHarnessSandbox`` backend."""

from __future__ import annotations

import asyncio
import contextvars
import math
import os
from pathlib import Path
import re
import tempfile
import time
from typing import Any, Callable, Mapping, Optional, Protocol, Sequence, TypeVar, runtime_checkable
import uuid

from core.llm_gateway import strip_terminal_control

from ._gvisor_policy import _safe_snippet
from ._harness_handles import (
    BRIDGE_READY_TIMEOUT_SECONDS,
    DEFAULT_GUEST_PORT,
    EXPORT_OUT_TIMEOUT_SECONDS,
    HarnessExit,
    HarnessRunHandle,
    HarnessSandboxError,
    MAX_GUEST_LOG_BYTES,
    ProxyBridge,
    QUIESCE_POLL_TIMEOUT_SECONDS,
    QuiesceError,
    STOP_GRACE_SECONDS,
    _GvisorHarnessRunHandle,
    _GvisorProxyBridge,
    _PROC_STOP_TIMEOUT_SECONDS,
    _STDERR_CAP_BYTES,
    _run_tracked_lifecycle_proc,
    _terminate_process,
    _validate_host_uds,
    _validate_port,
    _validate_positive_timeout,
)
from ._harness_startup import (
    _BYO_GUEST_CHECK_SCRIPT,
    _BYO_ROOT_CHECK_SCRIPT,
    _create_container,
    _inspect_created_container,
    _pack_guest_bridge_tar,
    _probe_rootless_podman_async,
    _resolve_container_tool,
    _run_byo_preflight_checks,
    _run_preflight_sync,
    _stage_tar_into_container,
    _start_container,
    _verify_rootless_cgroup_proc,
)
from ._subprocess import run_bounded_subprocess
from .gvisor_launch import (
    ALLOWED_GVISOR_RUNTIMES,
    GvisorLaunchError,
    ImageInfo,
    ProxyBinaries,
    build_control_exec_argv,
    build_hardened_create_argv,
    build_hardened_exec_argv,
    generate_owner_token,
    remove_container_if_owned,
    remove_container_verified,
    require_systemd_run,
    validate_hardened_resources,
    verify_rootless_podman_cgroup,
)
from .harness_transfer import MAX_OUT_STREAM_BYTES

_QUIESCE_POLL_INTERVAL_SECONDS: float = 0.2
_SCAN_UID_TIMEOUT_SECONDS: float = 5.0
_GUEST_BRIDGE_PATH: str = "/run/mantis/mantis-bridge"
_MODEL_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_T = TypeVar("_T")


@runtime_checkable
class HarnessSandbox(Protocol):
    async def preflight(self) -> str: ...  # returns pinned sha256:... image ID
    async def start(self) -> None: ...
    async def stage_tar(self, tar_path: Path, dest: str, *, readonly: bool) -> None: ...
    async def open_proxy_bridge(self, host_uds: Path, guest_port: int) -> ProxyBridge: ...
    async def run_probe(self, guest_port: int, model: str, *, timeout: float = 15.0) -> None: ...
    async def run_harness(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        cwd: str,
        timeout: float,
        log_path: Path,
    ) -> HarnessRunHandle: ...
    async def quiesce_uid(self, uid: int = 1000, *, grace_seconds: float = STOP_GRACE_SECONDS) -> None: ...
    async def export_out_bundle(self, guest_dir: str, *, max_bytes: int, timeout: float) -> bytes: ...
    async def kill_and_close(self) -> None: ...


class GvisorHarnessSandbox:
    """Hardened ``gvisor`` implementation of :class:`HarnessSandbox`."""

    def __init__(
        self,
        *,
        image: str,
        runtime: str = "runsc",
        container_tool: Optional[str] = None,
        memory: Optional[int] = None,
        cpus: Optional[float] = None,
        pids_limit: Optional[int] = None,
        repo_root: Optional[Path] = None,
    ) -> None:
        if not isinstance(image, str) or not image.strip() or "\x00" in image or image.startswith("-"):
            raise ValueError("image must be a non-empty reference without NUL or leading '-'.")
        norm_runtime = str(runtime or "").strip()
        if norm_runtime not in ALLOWED_GVISOR_RUNTIMES:
            raise ValueError(
                f"Invalid gVisor runtime '{runtime}'. Must be one of {sorted(ALLOWED_GVISOR_RUNTIMES)}."
            )
        self._resources = validate_hardened_resources(
            memory=memory,
            cpus=cpus,
            pids_limit=pids_limit,
        )
        self.image = image
        self.runtime = norm_runtime
        self.tool = _resolve_container_tool(container_tool, norm_runtime)
        self._repo_root = Path(repo_root) if repo_root is not None else None
        self.container_name = f"mantis-wh-{uuid.uuid4().hex[:12]}"
        self._owner_token = generate_owner_token()
        self._container_id: Optional[str] = None
        self._owner_verified = False

        self._image_info: Optional[ImageInfo] = None
        self._binaries: Optional[ProxyBinaries] = None
        self._rootless_podman: Optional[bool] = None
        self._start_called = False
        self._create_attempted = False
        self._started = False
        self._closing = False
        self._closed = False
        self._removed = False
        self._inflight_procs: set[asyncio.subprocess.Process] = set()
        self._inflight_tasks: set[asyncio.Task[Any]] = set()
        self._inflight_thread_futures: set[asyncio.Future[Any]] = set()
        self._bridge: Optional[_GvisorProxyBridge] = None
        self._bridge_opening = False
        self._run_handle: Optional[_GvisorHarnessRunHandle] = None
        self._run_started = False
        self._close_lock = asyncio.Lock()

    @property
    def image_id(self) -> Optional[str]:
        return self._image_info.image_id if self._image_info is not None else None

    @property
    def architecture(self) -> Optional[str]:
        return self._image_info.architecture if self._image_info is not None else None

    @property
    def gatekeeper_sha256(self) -> Optional[str]:
        return self._binaries.gatekeeper_sha256 if self._binaries is not None else None

    def _container_ref(self) -> str:
        if self._container_id is None:
            raise HarnessSandboxError("Sandbox has no verified container ID.")
        return self._container_id

    def _cleanup_container_sync(self) -> None:
        if self._container_id is not None and self._owner_verified:
            remove_container_verified(self.tool, self._container_id)
            return
        ref = self._container_id if self._container_id is not None else self.container_name
        remove_container_if_owned(self.tool, ref, owner_token=self._owner_token)

    def _require_started(self) -> tuple[ImageInfo, ProxyBinaries]:
        if self._closing or self._closed:
            raise HarnessSandboxError("Sandbox is closed.")
        if (
            not self._started
            or self._image_info is None
            or self._binaries is None
            or self._container_id is None
        ):
            raise HarnessSandboxError("Sandbox is not started.")
        return self._image_info, self._binaries

    async def _run_tracked_thread(self, fn: Callable[[], _T]) -> _T:
        loop = asyncio.get_running_loop()
        ctx = contextvars.copy_context()
        fut: asyncio.Future[_T] = loop.run_in_executor(None, ctx.run, fn)
        self._inflight_thread_futures.add(fut)

        def _on_done(done_fut: asyncio.Future[Any]) -> None:
            self._inflight_thread_futures.discard(done_fut)
            if not done_fut.cancelled():
                done_fut.exception()

        fut.add_done_callback(_on_done)
        # Shield so cancelling the caller never drops tracking before the
        # worker thread actually finishes; kill_and_close() awaits `fut`.
        return await asyncio.shield(fut)

    async def _run_lifecycle_proc(
        self,
        argv: list[str],
        *,
        timeout: float,
        stdin_fd: Optional[int] = None,
        max_stdout: int = _STDERR_CAP_BYTES,
        max_stderr: int = _STDERR_CAP_BYTES,
    ) -> tuple[int, bytes, bytes, bool, bool]:
        if self._closing or self._closed:
            raise HarnessSandboxError("Sandbox is closing.")
        return await _run_tracked_lifecycle_proc(
            argv,
            timeout=timeout,
            inflight_procs=self._inflight_procs,
            is_closing=lambda: self._closing,
            stdin_fd=stdin_fd,
            max_stdout=max_stdout,
            max_stderr=max_stderr,
        )

    async def preflight(self) -> str:
        if self._closing or self._closed:
            raise HarnessSandboxError("Sandbox is closed.")
        try:
            info, bins, rootless = await asyncio.to_thread(
                _run_preflight_sync,
                tool=self.tool,
                runtime=self.runtime,
                image=self.image,
                repo_root=self._repo_root,
            )
        except GvisorLaunchError as exc:
            raise HarnessSandboxError(str(exc)) from exc
        self._image_info = info
        self._binaries = bins
        self._rootless_podman = rootless
        return info.image_id

    async def start(self) -> None:
        if self._closing or self._closed:
            raise HarnessSandboxError("Sandbox is closed.")
        if self._started or self._create_attempted or self._start_called:
            raise HarnessSandboxError("Sandbox start() may only be called once.")
        if self._image_info is None or self._binaries is None:
            raise HarnessSandboxError("preflight() must succeed before start().")

        self._start_called = True
        task = asyncio.create_task(self._start_impl(self._image_info, self._binaries))
        self._inflight_tasks.add(task)
        try:
            await task
        finally:
            self._inflight_tasks.discard(task)

    async def _resolve_rootless_podman(self) -> bool:
        if self.tool != "podman":
            return False
        if self._rootless_podman is None:
            self._rootless_podman = await _probe_rootless_podman_async(
                self.tool, self._run_lifecycle_proc
            )
        if self._rootless_podman:
            try:
                require_systemd_run()
            except GvisorLaunchError as exc:
                raise HarnessSandboxError(str(exc)) from exc
        return self._rootless_podman

    async def _verify_rootless_cgroup(self, cid: str) -> None:
        await _verify_rootless_cgroup_proc(
            self.tool,
            cid,
            resources=self._resources,
            run_proc=self._run_lifecycle_proc,
            verify_fn=verify_rootless_podman_cgroup,
        )

    async def _start_impl(self, info: ImageInfo, bins: ProxyBinaries) -> None:
        rootless_podman = await self._resolve_rootless_podman()
        # Use workdir="/" (0755, immutable under --read-only) so uid 0 without
        # CAP_DAC_OVERRIDE can always chdir even if uid 1000 chmods /target.
        create_argv = build_hardened_create_argv(
            tool=self.tool,
            container_name=self.container_name,
            runtime=self.runtime,
            image_id=info.image_id,
            resources=self._resources,
            workdir="/",
            include_harness_mounts=True,
            owner_token=self._owner_token,
        )
        if self._closing:
            raise HarnessSandboxError("Sandbox is closing.")

        self._create_attempted = True
        try:
            cid = await _create_container(
                self.container_name, create_argv, self._run_lifecycle_proc
            )
            self._container_id = cid

            await _inspect_created_container(
                self.tool,
                cid,
                runtime=self.runtime,
                image_info=info,
                resources=self._resources,
                owner_token=self._owner_token,
                run_proc=self._run_lifecycle_proc,
            )
            self._owner_verified = True

            await _start_container(
                self.tool,
                cid,
                resources=self._resources,
                rootless_podman=rootless_podman,
                run_proc=self._run_lifecycle_proc,
            )
            if rootless_podman:
                await self._verify_rootless_cgroup(cid)

            await _run_byo_preflight_checks(self.tool, cid, self._run_lifecycle_proc)

            # Stage guest mantis-bridge as 0:0 0555 at /run/mantis/mantis-bridge.
            with tempfile.TemporaryDirectory(prefix="mantis-bridge-") as td:
                bridge_tar = Path(td) / "bridge.tar"
                await self._run_tracked_thread(
                    lambda: _pack_guest_bridge_tar(bins.guest_bridge, bridge_tar)
                )
                await _stage_tar_into_container(
                    tool=self.tool,
                    container_id=self._container_ref(),
                    tar_path=bridge_tar,
                    dest="/run/mantis",
                    readonly=True,
                    run_proc=self._run_lifecycle_proc,
                )

            self._started = True
        except BaseException:
            if not self._closing and not self._removed:
                try:
                    await self._run_tracked_thread(self._cleanup_container_sync)
                    self._removed = True
                except Exception:
                    # Leave _removed=False so kill_and_close() retries and surfaces failure.
                    pass
            raise

    async def stage_tar(self, tar_path: Path, dest: str, *, readonly: bool) -> None:
        self._require_started()
        await _stage_tar_into_container(
            tool=self.tool,
            container_id=self._container_ref(),
            tar_path=Path(tar_path),
            dest=dest,
            readonly=readonly,
            run_proc=self._run_lifecycle_proc,
        )

    async def open_proxy_bridge(self, host_uds: Path, guest_port: int) -> ProxyBridge:
        _, bins = self._require_started()
        if self._bridge is not None or self._bridge_opening:
            raise HarnessSandboxError("Proxy bridge is already open.")
        _validate_port(guest_port)
        uds = _validate_host_uds(host_uds)

        exec_argv = build_control_exec_argv(
            tool=self.tool,
            container_name=self._container_ref(),
            user="0:0",
            cmd=[_GUEST_BRIDGE_PATH, "guest", "--port", str(guest_port)],
            interactive=True,
            cwd="/",
            direct=True,
        )
        host_argv = [str(bins.host_bridge), "host", "--uds", str(uds)]

        self._bridge_opening = True
        exec_proc: Optional[asyncio.subprocess.Process] = None
        host_proc: Optional[asyncio.subprocess.Process] = None
        open_fds: list[int] = []
        try:
            try:
                g2h_r, g2h_w = os.pipe()
                open_fds.extend((g2h_r, g2h_w))
                h2g_r, h2g_w = os.pipe()
                open_fds.extend((h2g_r, h2g_w))

                exec_proc = await asyncio.create_subprocess_exec(
                    *exec_argv,
                    stdin=h2g_r,
                    stdout=g2h_w,
                    stderr=asyncio.subprocess.PIPE,
                    close_fds=True,
                )
                host_proc = await asyncio.create_subprocess_exec(
                    *host_argv,
                    stdin=g2h_r,
                    stdout=h2g_w,
                    stderr=asyncio.subprocess.PIPE,
                    env={},
                    close_fds=True,
                )
            finally:
                # Close all parent-owned pipe ends immediately so EOF propagates
                # cleanly when either child exits.
                for fd in open_fds:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
        except BaseException:
            self._bridge_opening = False
            for proc in (exec_proc, host_proc):
                if proc is not None:
                    await _terminate_process(proc, grace=1.0)
            raise

        bridge = _GvisorProxyBridge(exec_proc, host_proc)
        if self._closing or self._closed:
            self._bridge_opening = False
            await bridge.close()
            raise HarnessSandboxError("Sandbox is closing.")
        self._bridge = bridge
        self._bridge_opening = False
        try:
            await bridge.wait_ready(BRIDGE_READY_TIMEOUT_SECONDS)
        except BaseException:
            self._bridge = None
            await bridge.close()
            raise
        return bridge

    async def run_probe(self, guest_port: int, model: str, *, timeout: float = 15.0) -> None:
        self._require_started()
        _validate_port(guest_port)
        _validate_positive_timeout(timeout)
        if not isinstance(model, str) or not _MODEL_RE.fullmatch(model):
            raise HarnessSandboxError("Invalid probe model identifier.")

        argv = build_control_exec_argv(
            tool=self.tool,
            container_name=self._container_ref(),
            user="1000:1000",
            cmd=[_GUEST_BRIDGE_PATH, "probe", "--port", str(guest_port), "--model", model],
            cwd="/",
            direct=True,
        )
        res = await self._run_tracked_thread(
            lambda: run_bounded_subprocess(
                argv,
                timeout=timeout,
                max_stdout_bytes=4096,
                max_stderr_bytes=_STDERR_CAP_BYTES,
                kill_on_stdout_overflow=True,
            )
        )
        if (
            res.timed_out
            or res.stdout_overflowed
            or res.returncode != 0
            or res.stdout != b"PROBE_OK\n"
        ):
            raise HarnessSandboxError(
                f"Sandbox isolation probe failed (rc={res.returncode}, timed_out={res.timed_out}, "
                f"out='{_safe_snippet(res.stdout)}', err='{_safe_snippet(res.stderr)}')."
            )

    async def _send_uid_sigterm(self) -> None:
        if (
            self._closing
            or self._closed
            or not self._started
            or self._image_info is None
            or self._container_id is None
        ):
            return
        argv = build_control_exec_argv(
            tool=self.tool,
            container_name=self._container_id,
            user="1000:1000",
            cmd=["/bin/sh", "-c", "kill -TERM -1"],
            cwd="/",
        )
        try:
            await self._run_lifecycle_proc(argv, timeout=_PROC_STOP_TIMEOUT_SECONDS)
        except Exception:
            # quiesce_uid() is the authoritative fail-closed termination gate.
            pass

    async def run_harness(
        self,
        argv: Sequence[str],
        *,
        env: Mapping[str, str],
        cwd: str,
        timeout: float,
        log_path: Path,
    ) -> HarnessRunHandle:
        info, _ = self._require_started()
        if self._run_started or self._run_handle is not None:
            raise HarnessSandboxError("Harness process has already been started.")
        _validate_positive_timeout(timeout)
        try:
            exec_argv = build_hardened_exec_argv(
                tool=self.tool,
                container_name=self._container_ref(),
                user="1000:1000",
                seeded_env=info.seeded_env,
                cmd=argv,
                interactive=True,
                cwd=cwd,
                extra_env=env,
            )
        except GvisorLaunchError as exc:
            raise HarnessSandboxError(str(exc)) from exc

        try:
            log_fd = os.open(
                log_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o600,
            )
        except OSError as exc:
            raise HarnessSandboxError(
                f"Cannot create guest log '{log_path}': {exc.strerror or exc}."
            ) from None
        self._run_started = True
        try:
            os.fchmod(log_fd, 0o600)
            proc = await asyncio.create_subprocess_exec(
                *exec_argv,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                close_fds=True,
            )
        except BaseException:
            self._run_started = False
            try:
                os.close(log_fd)
            except OSError:
                pass
            try:
                os.unlink(log_path)
            except OSError:
                pass
            raise

        handle = _GvisorHarnessRunHandle(
            send_sigterm=self._send_uid_sigterm,
            proc=proc,
            log_fd=log_fd,
            timeout=float(timeout),
            max_log_bytes=MAX_GUEST_LOG_BYTES,
            stop_grace_seconds=STOP_GRACE_SECONDS,
        )
        if self._closing or self._closed:
            await handle._force_close()
            raise HarnessSandboxError("Sandbox is closing.")
        self._run_handle = handle
        return handle

    async def _scan_uid(self, uid: int) -> int:
        argv = build_control_exec_argv(
            tool=self.tool,
            container_name=self._container_ref(),
            user="0:0",
            cmd=[_GUEST_BRIDGE_PATH, "scan-uid", str(uid)],
            cwd="/",
            direct=True,
        )
        res = await self._run_tracked_thread(
            lambda: run_bounded_subprocess(
                argv,
                timeout=_SCAN_UID_TIMEOUT_SECONDS,
                max_stdout_bytes=_STDERR_CAP_BYTES,
                max_stderr_bytes=_STDERR_CAP_BYTES,
            )
        )
        if res.timed_out or res.returncode not in (0, 10):
            raise QuiesceError(
                f"scan-uid {uid} failed (rc={res.returncode}, timed_out={res.timed_out}, "
                f"err='{_safe_snippet(res.stderr)}')."
            )
        if res.returncode == 0 and (res.stdout != b"" or res.stdout_overflowed):
            raise QuiesceError(
                f"scan-uid {uid} returned rc=0 with unexpected stdout."
            )
        return res.returncode

    async def _poll_uid_absent(self, uid: int, deadline: float) -> bool:
        while True:
            rc = await self._scan_uid(uid)
            if rc == 0:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                return False
            await asyncio.sleep(min(_QUIESCE_POLL_INTERVAL_SECONDS, remaining))

    async def quiesce_uid(
        self,
        uid: int = 1000,
        *,
        grace_seconds: float = STOP_GRACE_SECONDS,
    ) -> None:
        self._require_started()
        if isinstance(uid, bool) or not isinstance(uid, int) or uid != 1000:
            raise QuiesceError("GvisorHarnessSandbox only supports quiescing uid 1000.")
        if (
            isinstance(grace_seconds, bool)
            or not isinstance(grace_seconds, (int, float))
            or not math.isfinite(float(grace_seconds))
            or float(grace_seconds) < 0.0
        ):
            raise QuiesceError("grace_seconds must be finite and >= 0.")

        if await self._poll_uid_absent(uid, time.monotonic() + float(grace_seconds)):
            return

        kill_argv = build_control_exec_argv(
            tool=self.tool,
            container_name=self._container_ref(),
            user="1000:1000",
            cmd=["/bin/sh", "-c", "kill -9 -1"],
            cwd="/",
        )
        # Never gate on kill's exit code (ESRCH or self-signal race); always re-poll.
        await self._run_tracked_thread(
            lambda: run_bounded_subprocess(
                kill_argv,
                timeout=_SCAN_UID_TIMEOUT_SECONDS,
                max_stdout_bytes=4096,
                max_stderr_bytes=_STDERR_CAP_BYTES,
            )
        )

        if not await self._poll_uid_absent(uid, time.monotonic() + QUIESCE_POLL_TIMEOUT_SECONDS):
            raise QuiesceError(
                f"uid {uid} processes remained alive after kill -9 -1."
            )

    async def export_out_bundle(
        self,
        guest_dir: str,
        *,
        max_bytes: int,
        timeout: float,
    ) -> bytes:
        self._require_started()
        if guest_dir != "/out":
            raise HarnessSandboxError(
                f"Disallowed export_out_bundle directory '{strip_terminal_control(str(guest_dir))}'; must be '/out'."
            )
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise HarnessSandboxError("max_bytes must be a positive integer.")
        _validate_positive_timeout(timeout)

        argv = build_control_exec_argv(
            tool=self.tool,
            container_name=self._container_ref(),
            user="1000:1000",
            cmd=[_GUEST_BRIDGE_PATH, "export-out", "/out"],
            cwd="/",
            direct=True,
        )
        res = await self._run_tracked_thread(
            lambda: run_bounded_subprocess(
                argv,
                timeout=timeout,
                max_stdout_bytes=max_bytes,
                max_stderr_bytes=_STDERR_CAP_BYTES,
                kill_on_stdout_overflow=True,
            )
        )
        if res.timed_out:
            raise HarnessSandboxError(f"Exporting /out bundle timed out after {timeout}s.")
        if res.stdout_overflowed:
            raise HarnessSandboxError(
                f"Exported /out bundle exceeded max_bytes ({max_bytes})."
            )
        if res.returncode != 0:
            raise HarnessSandboxError(
                f"Exporting /out bundle failed (rc={res.returncode}, err='{_safe_snippet(res.stderr)}')."
            )
        return res.stdout

    async def kill_and_close(self) -> None:
        async with self._close_lock:
            if self._closed and (not self._create_attempted or self._removed):
                return
            self._closing = True
            self._started = False

            current = asyncio.current_task()
            while True:
                procs = list(self._inflight_procs)
                tasks = [t for t in self._inflight_tasks if t is not current and not t.done()]
                if not procs and not tasks:
                    break
                for proc in procs:
                    if proc.returncode is None:
                        try:
                            proc.terminate()
                        except (ProcessLookupError, OSError):
                            pass
                for task in tasks:
                    task.cancel()
                if procs:
                    await asyncio.gather(
                        *(_terminate_process(p, grace=1.0) for p in procs),
                        return_exceptions=True,
                    )
                    for p in procs:
                        self._inflight_procs.discard(p)
                if tasks:
                    await asyncio.gather(*tasks, return_exceptions=True)

            while self._inflight_thread_futures:
                futs = list(self._inflight_thread_futures)
                await asyncio.gather(*futs, return_exceptions=True)
                for fut in futs:
                    if fut.done():
                        self._inflight_thread_futures.discard(fut)

            if self._bridge is not None:
                bridge = self._bridge
                self._bridge = None
                await bridge.close()

            if self._run_handle is not None:
                handle = self._run_handle
                self._run_handle = None
                await handle._force_close()

            if self._create_attempted and not self._removed:
                try:
                    await asyncio.to_thread(self._cleanup_container_sync)
                except GvisorLaunchError as exc:
                    raise HarnessSandboxError(str(exc)) from exc
                self._removed = True

            self._closed = True


__all__ = [
    "BRIDGE_READY_TIMEOUT_SECONDS",
    "DEFAULT_GUEST_PORT",
    "EXPORT_OUT_TIMEOUT_SECONDS",
    "GvisorHarnessSandbox",
    "HarnessExit",
    "HarnessRunHandle",
    "HarnessSandbox",
    "HarnessSandboxError",
    "MAX_GUEST_LOG_BYTES",
    "MAX_OUT_STREAM_BYTES",
    "ProxyBridge",
    "QUIESCE_POLL_TIMEOUT_SECONDS",
    "QuiesceError",
    "STOP_GRACE_SECONDS",
]
