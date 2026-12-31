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

import asyncio
import base64
import contextvars
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import threading
from typing import Any, Optional, Union, List
import uuid

from google.adk.environment import ExecutionResult
from core.llm_gateway import strip_terminal_control
from core.truncation import truncate_with_marker
from .base import (
    BaseEnvironment,
    MAX_GUEST_FILE_BYTES,
    _STDLIB_SUBPROCESS_RUN,
    format_bounded_output,
    format_posix_exports,
    run_bounded_subprocess,
)
from ._gvisor_policy import _safe_snippet
from .gvisor_launch import (
    ALLOWED_GVISOR_RUNTIMES,
    GVISOR_VERSION_CHECK_SH,
    GvisorLaunchError,
    HardenedResources,
    ImageInfo,
    MAX_CONTAINER_LIFETIME_SECONDS,
    PODMAN_CHOWN_SCRIPT,
    PROC_NET_DEV_LO_ONLY_SH,
    PROC_STATUS_CHECK_SH,
    build_control_exec_argv,
    build_hardened_create_argv,
    build_hardened_exec_argv,
    build_hardened_start_argv,
    generate_owner_token,
    inspect_and_validate_image,
    inspect_container,
    is_container_absent_error,
    parse_container_id,
    parse_container_pid,
    parse_podman_rootless,
    podman_rootless_probe_argv,
    probe_gvisor_runtime,
    probe_podman_rootless,
    proxy_clear_env_args,
    remove_container_if_owned,
    remove_container_verified,
    require_systemd_run,
    rootless_podman_scope_unit,
    runtime_probe_argv,
    validate_container_inspect,
    validate_hardened_resources,
    validate_proc_mounts,
    verify_rootless_podman_cgroup,
)
from .harness_transfer import GUEST_ID_RE
from .static_env import PROTECTED_VCS_DIRS, PROTECTED_METADATA_FILES

# Per-stream cap on what one execute() or apply_patch() hands back. Must stay
# >= 10_000 and the cut must be announced (core.truncation): the reproducer
# reads this trace for the reached-sink sentinel, and a silent cut before the
# sentinel reads as "the PoC never got there".
MAX_OUTPUT = 16000
_MAX_EXEC_CAPTURE_BYTES = MAX_OUTPUT * 4 + 4096
_HARDENED_REPLAY_ROOT_CHECK_SCRIPT = (
    "set -e; "
    + GVISOR_VERSION_CHECK_SH
    + PROC_STATUS_CHECK_SH
    + "cat /proc/mounts"
)
_HARDENED_REPLAY_INIT_SCRIPT = (
    "set -e; "
    + GVISOR_VERSION_CHECK_SH
    + PROC_STATUS_CHECK_SH
    + PROC_NET_DEV_LO_ONLY_SH
    + "mkdir -p /state/tmp || exit 1; "
    "test -w /target || exit 1; "
    "test -w /state || exit 1; "
    "test -w /out || exit 1"
)


def _is_missing_exec(rc: int, out: str) -> bool:
    return rc in (126, 127) or (rc == 125 and "executable file not found" in out.lower())


class GvisorEnvironment(BaseEnvironment):
    """OCI container sandbox executed under gVisor runtime (docker/podman --runtime=runsc).

    - ISOLATED FILESYSTEM: Target code is copied into a clean container workspace (/workspace).
    - NO HOST FS ACCESS: Container has no mounts to the host filesystem.
    - NETWORKLESS: --network=none guarantees strict network isolation.
    - STATEFUL PATCHING: State persists across execute() and apply_patch() calls within a file run.
    - ADK COMPLIANT: Implements execute(), read_file(), write_file(), initialize(), close().
    """

    def __init__(
        self,
        target_path: str = "",
        image: str = "mantis-sandbox:latest",
        runtime: str = "runsc",
        timeout_seconds: int = 30,
        container_tool: Optional[str] = None,
        workdir: Optional[str] = None,
        memory: Optional[int] = None,
        cpus: Optional[float] = None,
        pids_limit: Optional[int] = None,
        hardened: bool = False,
        snapshot_tar: Optional[Union[str, Path]] = None,
    ):
        super().__init__()
        norm_runtime = str(runtime or "").strip()
        if norm_runtime not in ALLOWED_GVISOR_RUNTIMES:
            raise ValueError(
                f"Invalid gVisor runtime '{runtime}'. Must be one of {sorted(ALLOWED_GVISOR_RUNTIMES)}."
            )
        self.target_path = os.path.abspath(target_path) if target_path else ""
        self.image = image
        self.runtime = norm_runtime
        self.timeout = timeout_seconds
        self.hardened = bool(hardened)
        if workdir is None:
            workdir = "/target" if self.hardened else "/workspace"
        self._workdir = Path(workdir)
        self.snapshot_tar: Optional[Path] = (
            Path(snapshot_tar) if snapshot_tar is not None else None
        )
        self._image_info: Optional[ImageInfo] = None

        if self.hardened:
            if self.snapshot_tar is None and self.target_path:
                raise ValueError(
                    "GvisorEnvironment(hardened=True) requires snapshot_tar when target_path is set."
                )
            self._hardened_resources: Optional[HardenedResources] = validate_hardened_resources(
                memory=memory,
                cpus=cpus,
                pids_limit=pids_limit,
            )
            self.memory: Optional[int] = self._hardened_resources.memory_mib
            self.cpus: Optional[float] = self._hardened_resources.cpus
            self.pids_limit: Optional[int] = self._hardened_resources.pids_limit
        else:
            if memory is not None or cpus is not None or pids_limit is not None:
                checked = validate_hardened_resources(
                    memory=memory,
                    cpus=cpus,
                    pids_limit=pids_limit,
                )
                self.memory = checked.memory_mib if memory is not None else None
                self.cpus = checked.cpus if cpus is not None else None
                self.pids_limit = checked.pids_limit if pids_limit is not None else None
            else:
                self.memory = None
                self.cpus = None
                self.pids_limit = None
            self._hardened_resources = None

        tool = container_tool
        if not tool:
            for candidate in ("docker", "podman"):
                if shutil.which(candidate) is not None:
                    tool = candidate
                    break
        elif tool not in ("docker", "podman"):
            raise ValueError(f"Invalid container_tool '{tool}'. Must be 'docker' or 'podman'.")

        if not tool or shutil.which(tool) is None:
            raise ValueError(
                f"sandbox type 'gvisor' requires 'docker' or 'podman' with '{runtime}' on PATH. "
                "Install a container engine with gVisor or set sandbox.type to 'static-only'."
            )
        self.tool = tool
        self.container_name = f"mantis-gv-{uuid.uuid4().hex[:12]}"
        self._owner_token: Optional[str] = generate_owner_token() if self.hardened else None
        self._container_id: Optional[str] = None
        self._owner_verified = False
        self._create_attempted = False
        self._created = False
        self._started = False
        self._closing = False
        self._cancel_event = threading.Event()
        self._init_proc_lock = threading.Lock()
        self._active_init_proc: Optional[subprocess.Popen[bytes]] = None
        self._init_future: Optional[asyncio.Future[None]] = None
        self._close_lock = asyncio.Lock()
        self._stage_error: Optional[Exception] = None
        self._lock = asyncio.Lock()

    @property
    def working_dir(self) -> Path:
        return self._workdir

    def _run_cmd(self, argv: list[str], stdin: Optional[str] = None, timeout: Optional[int] = None) -> tuple[int, str]:
        t = timeout or self.timeout
        run_kwargs: dict = {
            "capture_output": True,
            "text": True,
            "timeout": t,
        }
        if stdin is None:
            run_kwargs["stdin"] = subprocess.DEVNULL
        else:
            run_kwargs["input"] = stdin
        try:
            p = subprocess.run(argv, **run_kwargs)
            out = (p.stdout or "") + (p.stderr or "")
            return p.returncode, out
        except subprocess.TimeoutExpired:
            return -1, f"SANDBOX-TIMEOUT: command exceeded {t}s."
        except Exception as e:
            return -1, f"SANDBOX-ERROR: {e}"

    def _run_bounded_cmd(
        self,
        argv: list[str],
        stdin: Optional[str] = None,
        timeout: Optional[int] = None,
    ) -> tuple[int, str]:
        t = timeout or getattr(self, "timeout", 30)
        stdin_bytes = (
            stdin.encode("utf-8", errors="surrogateescape")
            if stdin is not None
            else None
        )
        try:
            res = run_bounded_subprocess(
                argv,
                timeout=t,
                max_stdout_bytes=_MAX_EXEC_CAPTURE_BYTES,
                max_stderr_bytes=_MAX_EXEC_CAPTURE_BYTES,
                stdin_bytes=stdin_bytes,
                mock_text=True,
            )
        except Exception as e:
            return -1, f"SANDBOX-ERROR: {e}"
        if res.timed_out:
            return -1, f"SANDBOX-TIMEOUT: command exceeded {t}s."
        out = res.stdout.decode("utf-8", errors="replace") + res.stderr.decode(
            "utf-8", errors="replace"
        )
        return res.returncode, out

    def _control_exec_argv(
        self,
        cmd: list[str],
        *,
        user: str = "1000:1000",
        interactive: bool = False,
        cwd: str = "/",
    ) -> list[str]:
        if getattr(self, "hardened", False):
            cid = getattr(self, "_container_id", None)
            if not cid:
                raise RuntimeError(
                    "Hardened gVisor container has no verified container ID."
                )
            return build_control_exec_argv(
                tool=self.tool,
                container_name=cid,
                user=user,
                cmd=cmd,
                interactive=interactive,
                cwd=cwd,
            )
        return self._exec_argv(cmd, interactive=interactive)

    def _exec_argv(self, cmd: list[str], *, interactive: bool = False) -> list[str]:
        if getattr(self, "hardened", False):
            info = getattr(self, "_image_info", None)
            if info is None:
                raise RuntimeError(
                    "Hardened gVisor container has no validated image environment."
                )
            cid = getattr(self, "_container_id", None)
            if not cid:
                raise RuntimeError(
                    "Hardened gVisor container has no verified container ID."
                )
            return build_hardened_exec_argv(
                tool=self.tool,
                container_name=cid,
                user="1000:1000",
                seeded_env=info.seeded_env,
                cmd=cmd,
                interactive=interactive,
            )
        if interactive:
            return [self.tool, "exec", "-i", self.container_name, *cmd]
        return [self.tool, "exec", self.container_name, *cmd]

    def _ensure_init_sync(self) -> tuple[threading.Event, threading.Lock]:
        cancel_event = getattr(self, "_cancel_event", None)
        if cancel_event is None:
            cancel_event = threading.Event()
            self._cancel_event = cancel_event
        proc_lock = getattr(self, "_init_proc_lock", None)
        if proc_lock is None:
            proc_lock = threading.Lock()
            self._init_proc_lock = proc_lock
        return cancel_event, proc_lock

    def _stream_tar_into(self, tar_path: Path, dest: str) -> None:
        argv = self._control_exec_argv(
            ["tar", "-xf", "-", "--no-same-owner", "-C", dest],
            interactive=True,
            cwd="/",
        )
        cancel_event, proc_lock = self._ensure_init_sync()
        if cancel_event.is_set() or getattr(self, "_closing", False):
            raise RuntimeError("gVisor environment closed during tar staging.")

        timeout = max(int(getattr(self, "timeout", 30) or 30), 120)
        try:
            fd = os.open(tar_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            raise RuntimeError(
                f"Cannot open tar archive '{tar_path}': {exc.strerror or exc}."
            ) from None
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise RuntimeError(f"Tar archive is not a regular file: '{tar_path}'.")
            os.set_blocking(fd, True)
            tar_fp = os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise

        with tar_fp:
            rc, _, err, timed_out, _ = self._run_cancellable_init_cmd(
                argv,
                cancel_event=cancel_event,
                proc_lock=proc_lock,
                timeout=timeout,
                stdin_file=tar_fp,
            )
        if timed_out:
            raise RuntimeError(
                f"Timed out staging tar into '{dest}' after {timeout}s."
            )
        if rc != 0:
            snippet = _safe_snippet(err, 512)
            raise RuntimeError(
                f"Failed to stage tar into '{dest}' (rc={rc}): {snippet}"
            )

    def _run_cancellable_init_cmd(
        self,
        argv: list[str],
        *,
        cancel_event: threading.Event,
        proc_lock: threading.Lock,
        timeout: float,
        max_bytes: int = 65536,
        stdin_file: Any = None,
    ) -> tuple[int, bytes, bytes, bool, bool]:
        """Runs a hardened startup/staging command, registering live Popen for close()."""
        if subprocess.run is not _STDLIB_SUBPROCESS_RUN:
            if cancel_event.is_set():
                raise RuntimeError("gVisor environment closed during startup.")
            if stdin_file is not None:
                try:
                    p = subprocess.run(
                        argv,
                        stdin=stdin_file,
                        capture_output=True,
                        timeout=timeout,
                        shell=False,
                    )
                except subprocess.TimeoutExpired:
                    return (-1, b"", b"", True, False)
                raw_out = p.stdout or b""
                raw_err = p.stderr or b""
                if isinstance(raw_out, str):
                    raw_out = raw_out.encode("utf-8")
                if isinstance(raw_err, str):
                    raw_err = raw_err.encode("utf-8")
                return (
                    p.returncode,
                    raw_out[:max_bytes],
                    raw_err[:max_bytes],
                    False,
                    len(raw_out) > max_bytes,
                )
            res = run_bounded_subprocess(
                argv,
                timeout=timeout,
                max_stdout_bytes=max_bytes,
                max_stderr_bytes=max_bytes,
                kill_on_stdout_overflow=True,
                mock_text=True,
            )
            return (
                res.returncode,
                res.stdout,
                res.stderr,
                res.timed_out,
                res.stdout_overflowed,
            )

        with proc_lock:
            if cancel_event.is_set():
                raise RuntimeError("gVisor environment closed during startup.")
            proc = subprocess.Popen(
                argv,
                stdin=stdin_file if stdin_file is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                close_fds=True,
            )
            self._active_init_proc = proc

        out_state: dict[str, Any] = {"buf": bytearray(), "overflow": False}
        err_state: dict[str, Any] = {"buf": bytearray(), "overflow": False}

        def _drain(pipe: Any, state: dict[str, Any]) -> None:
            try:
                while True:
                    chunk = pipe.read(16384)
                    if not chunk:
                        break
                    rem = max_bytes - len(state["buf"])
                    if rem > 0:
                        state["buf"].extend(chunk[:rem])
                    if len(chunk) > rem:
                        state["overflow"] = True
            finally:
                try:
                    pipe.close()
                except OSError:
                    pass

        t_out = threading.Thread(target=_drain, args=(proc.stdout, out_state), daemon=True)
        t_err = threading.Thread(target=_drain, args=(proc.stderr, err_state), daemon=True)
        t_out.start()
        t_err.start()
        timed_out = False
        try:
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    proc.kill()
                except OSError:
                    pass
                proc.wait()
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)
            rc = proc.returncode if proc.returncode is not None else -1
            return (
                rc,
                bytes(out_state["buf"]),
                bytes(err_state["buf"]),
                timed_out,
                bool(out_state["overflow"]),
            )
        finally:
            with proc_lock:
                if getattr(self, "_active_init_proc", None) is proc:
                    self._active_init_proc = None

    def _signal_active_init_proc(self, *, kill: bool) -> None:
        proc_lock = getattr(self, "_init_proc_lock", None)
        if proc_lock is None:
            return
        with proc_lock:
            proc = getattr(self, "_active_init_proc", None)
            if proc is not None and proc.poll() is None:
                try:
                    if kill:
                        proc.kill()
                    else:
                        proc.terminate()
                except OSError:
                    pass

    def _remove_container_verified(self) -> None:
        if getattr(self, "hardened", False):
            cid = getattr(self, "_container_id", None)
            owner_verified = bool(getattr(self, "_owner_verified", False))
            owner_token = getattr(self, "_owner_token", None)
            if cid is not None and owner_verified:
                remove_container_verified(self.tool, cid)
                return
            if owner_token is not None:
                remove_container_if_owned(
                    self.tool,
                    cid if cid is not None else self.container_name,
                    owner_token=owner_token,
                )
                return
            raise RuntimeError(
                f"Cannot safely remove hardened container '{self.container_name}' without ownership token."
            )
        rc, _ = self._run_cmd([self.tool, "rm", "-f", self.container_name])
        if rc != 0:
            irc, iout = self._run_cmd([self.tool, "container", "inspect", self.container_name])
            if not (irc != 0 and is_container_absent_error(iout or "")):
                raise RuntimeError(
                    f"Failed to verify removal of gVisor container '{self.container_name}' "
                    f"(rm rc={rc}, inspect rc={irc})."
                )

    def _check_startup_not_closed(self, cancel_event: threading.Event) -> None:
        if cancel_event.is_set() or getattr(self, "_closing", False):
            raise RuntimeError("gVisor environment closed during startup.")

    def _prepare_hardened_init(
        self,
        cancel_event: threading.Event,
        proc_lock: threading.Lock,
    ) -> tuple[Optional[Union[str, Path]], HardenedResources, str, ImageInfo, bool]:
        self._check_startup_not_closed(cancel_event)
        snapshot_tar = getattr(self, "snapshot_tar", None)
        target_path = getattr(self, "target_path", "")
        if snapshot_tar is None and target_path:
            raise ValueError(
                "GvisorEnvironment(hardened=True) requires snapshot_tar when target_path is set."
            )
        resources = getattr(self, "_hardened_resources", None)
        if resources is None:
            resources = validate_hardened_resources(
                memory=getattr(self, "memory", None),
                cpus=getattr(self, "cpus", None),
                pids_limit=getattr(self, "pids_limit", None),
            )
        owner_token = getattr(self, "_owner_token", None)
        if owner_token is None:
            owner_token = generate_owner_token()
            self._owner_token = owner_token
        probe_gvisor_runtime(self.tool, self.runtime, timeout=min(self.timeout, 10.0))
        self._check_startup_not_closed(cancel_event)
        info = getattr(self, "_image_info", None)
        if info is None:
            info = inspect_and_validate_image(self.tool, self.image)
            self._image_info = info

        self._check_startup_not_closed(cancel_event)
        rootless_podman = False
        if self.tool == "podman":
            prc, pout, _, ptimed, pover = self._run_cancellable_init_cmd(
                podman_rootless_probe_argv(self.tool),
                cancel_event=cancel_event,
                proc_lock=proc_lock,
                timeout=min(self.timeout, 10.0),
            )
            if ptimed or pover or prc != 0:
                raise RuntimeError(
                    f"Podman rootless probe failed "
                    f"(rc={prc}, timed_out={ptimed}, overflow={pover})."
                )
            rootless_podman = parse_podman_rootless(pout)
            if rootless_podman:
                require_systemd_run()
            self._check_startup_not_closed(cancel_event)
        return snapshot_tar, resources, owner_token, info, rootless_podman

    def _create_and_inspect_hardened(
        self,
        create_cmd: list[str],
        *,
        info: ImageInfo,
        resources: HardenedResources,
        owner_token: str,
        cancel_event: threading.Event,
        proc_lock: threading.Lock,
    ) -> str:
        rc, cout, cerr, timed_out, cover = self._run_cancellable_init_cmd(
            create_cmd,
            cancel_event=cancel_event,
            proc_lock=proc_lock,
            timeout=self.timeout,
        )
        if timed_out or cover or rc != 0:
            raise RuntimeError(
                f"Failed to create hardened gVisor container '{self.container_name}' "
                f"(rc={rc}, timed_out={timed_out}): {_safe_snippet(cerr, 512)}"
            )
        cid = parse_container_id(cout)
        self._container_id = cid

        self._check_startup_not_closed(cancel_event)
        inspect_obj = inspect_container(self.tool, cid)
        validate_container_inspect(
            inspect_obj,
            tool=self.tool,
            expected_runtime=self.runtime,
            image_info=info,
            expected_resources=resources,
            include_harness_mounts=False,
            expected_owner_token=owner_token,
            expected_container_id=cid,
        )
        self._owner_verified = True
        return cid

    def _start_and_verify_hardened(
        self,
        cid: str,
        *,
        resources: HardenedResources,
        rootless_podman: bool,
        cancel_event: threading.Event,
        proc_lock: threading.Lock,
    ) -> None:
        self._check_startup_not_closed(cancel_event)
        start_argv = build_hardened_start_argv(
            tool=self.tool,
            container_id=cid,
            resources=resources,
            rootless_podman=rootless_podman,
        )
        src, _, serr, stimed, _ = self._run_cancellable_init_cmd(
            start_argv,
            cancel_event=cancel_event,
            proc_lock=proc_lock,
            timeout=self.timeout,
        )
        if stimed or src != 0:
            raise RuntimeError(
                f"Failed to start hardened gVisor container '{cid}' "
                f"(rc={src}, timed_out={stimed}): {_safe_snippet(serr, 512)}"
            )

        if rootless_podman:
            self._check_startup_not_closed(cancel_event)
            prc, pout, _, ptimed, pover = self._run_cancellable_init_cmd(
                [self.tool, "container", "inspect", "--format", "{{.State.Pid}}", cid],
                cancel_event=cancel_event,
                proc_lock=proc_lock,
                timeout=min(self.timeout, 10.0),
            )
            if ptimed or pover or prc != 0:
                raise RuntimeError(
                    f"Failed to inspect State.Pid for rootless Podman container '{cid}' "
                    f"(rc={prc}, timed_out={ptimed}, overflow={pover})."
                )
            pid = parse_container_pid(pout)
            verify_rootless_podman_cgroup(
                pid,
                expected_unit=rootless_podman_scope_unit(cid),
                resources=resources,
            )

    def _run_hardened_post_start_checks(
        self,
        cid: str,
        *,
        cancel_event: threading.Event,
        proc_lock: threading.Lock,
    ) -> None:
        self._check_startup_not_closed(cancel_event)
        allow_chown = "1" if self.tool == "podman" else "0"
        root_check_argv = build_control_exec_argv(
            tool=self.tool,
            container_name=cid,
            user="0:0",
            cmd=["/bin/sh", "-c", _HARDENED_REPLAY_ROOT_CHECK_SCRIPT, "sh", allow_chown],
            cwd="/",
        )
        rrc, rout, rerr, rtimed, rover = self._run_cancellable_init_cmd(
            root_check_argv,
            cancel_event=cancel_event,
            proc_lock=proc_lock,
            timeout=self.timeout,
        )
        if rtimed or rover or rrc != 0:
            raise GvisorLaunchError(
                f"Failed hardened root/mount check in '{cid}' "
                f"(rc={rrc}, timed_out={rtimed}): {_safe_snippet(rerr, 512)}"
            )
        validate_proc_mounts(
            rout.decode("utf-8", errors="replace"),
            include_harness_mounts=False,
        )

        if self.tool == "podman":
            self._check_startup_not_closed(cancel_event)
            chown_argv = build_control_exec_argv(
                tool=self.tool,
                container_name=cid,
                user="0:0",
                cmd=["/bin/sh", "-c", PODMAN_CHOWN_SCRIPT],
                cwd="/",
            )
            crc, _, cerr, ctimed, _ = self._run_cancellable_init_cmd(
                chown_argv,
                cancel_event=cancel_event,
                proc_lock=proc_lock,
                timeout=self.timeout,
            )
            if ctimed or crc != 0:
                raise GvisorLaunchError(
                    f"Failed to chown Podman tmpfs mounts in '{cid}' "
                    f"(rc={crc}, timed_out={ctimed}): {_safe_snippet(cerr, 512)}"
                )

        self._check_startup_not_closed(cancel_event)
        mrc, _, merr, mtimed, mover = self._run_cancellable_init_cmd(
            self._control_exec_argv(
                ["/bin/sh", "-c", _HARDENED_REPLAY_INIT_SCRIPT, "sh", "0"],
                cwd="/",
            ),
            cancel_event=cancel_event,
            proc_lock=proc_lock,
            timeout=self.timeout,
        )
        if mtimed or mover or mrc != 0:
            raise GvisorLaunchError(
                f"Failed to initialize /state/tmp or verify guest isolation in '{cid}' "
                f"(rc={mrc}, timed_out={mtimed}): {_safe_snippet(merr, 512)}"
            )

    def _init_hardened(
        self,
        cancel_event: threading.Event,
        proc_lock: threading.Lock,
    ) -> None:
        snapshot_tar, resources, owner_token, info, rootless_podman = (
            self._prepare_hardened_init(cancel_event, proc_lock)
        )
        create_cmd = build_hardened_create_argv(
            tool=self.tool,
            container_name=self.container_name,
            runtime=self.runtime,
            image_id=info.image_id,
            resources=resources,
            workdir=str(self._workdir),
            include_harness_mounts=False,
            owner_token=owner_token,
        )
        self._create_attempted = True
        self._created = True
        try:
            cid = self._create_and_inspect_hardened(
                create_cmd,
                info=info,
                resources=resources,
                owner_token=owner_token,
                cancel_event=cancel_event,
                proc_lock=proc_lock,
            )
            self._start_and_verify_hardened(
                cid,
                resources=resources,
                rootless_podman=rootless_podman,
                cancel_event=cancel_event,
                proc_lock=proc_lock,
            )
            self._run_hardened_post_start_checks(
                cid,
                cancel_event=cancel_event,
                proc_lock=proc_lock,
            )
            self._check_startup_not_closed(cancel_event)
            if snapshot_tar is not None:
                self._stream_tar_into(Path(snapshot_tar), str(self._workdir))
            self._check_startup_not_closed(cancel_event)
        except Exception as e:
            self._stage_error = e
            if not cancel_event.is_set():
                try:
                    self._remove_container_verified()
                    self._create_attempted = False
                    self._created = False
                except Exception:
                    pass
            raise

    async def _ensure(self) -> None:
        fresh = False
        cancel_event, proc_lock = self._ensure_init_sync()

        async with self._lock:
            if getattr(self, "_closing", False) or cancel_event.is_set():
                raise RuntimeError("gVisor environment is closed.")
            if self._started:
                return
            stage_err = getattr(self, "_stage_error", None)
            if stage_err is not None:
                raise stage_err

            hardened = bool(getattr(self, "hardened", False))

            def _init():
                self._check_startup_not_closed(cancel_event)
                # 1. Create container with runsc runtime, no network, dropped capabilities, and strict resource ceilings
                mem = getattr(self, "memory", None)
                cpus = getattr(self, "cpus", None)
                pids = getattr(self, "pids_limit", None)
                create_cmd = [
                    self.tool, "create",
                    "--pull=never",
                    "--name", self.container_name,
                    f"--runtime={self.runtime}",
                    "--network=none",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                ]
                if self.tool == "podman":
                    create_cmd.append("--http-proxy=false")
                create_cmd.extend([
                    "--tmpfs=/tmp:rw,nosuid,nodev,size=512m",
                    f"--pids-limit={pids if pids is not None else 256}",
                    f"--memory={mem}m" if mem is not None else "--memory=4g",
                    f"--cpus={cpus if cpus is not None else 2.0}",
                    *proxy_clear_env_args(),
                    "-w", str(self._workdir),
                    self.image,
                    "sleep", str(MAX_CONTAINER_LIFETIME_SECONDS),
                ])
                rc, out = self._run_cmd(create_cmd)
                if rc != 0:
                    raise RuntimeError(f"Failed to create gVisor container '{self.container_name}': {out}")
                self._created = True

                try:
                    # 2. Start container
                    rc, out = self._run_cmd([self.tool, "start", self.container_name])
                    if rc != 0:
                        raise RuntimeError(f"Failed to start gVisor container '{self.container_name}': {out}")

                    # 3. Stage target file or directory using canonical fail-closed staging helper
                    if self.target_path and os.path.exists(self.target_path):
                        from .staging import stage_to_directory
                        with tempfile.TemporaryDirectory() as stage_dir:
                            count = stage_to_directory(self.target_path, stage_dir)
                            if count > 0:
                                rc, out = self._run_cmd([
                                    self.tool, "cp",
                                    f"{stage_dir}/.",
                                    f"{self.container_name}:{self._workdir}/",
                                ])
                                if rc != 0:
                                    raise RuntimeError(f"Failed to stage files into gVisor container: {out}")
                except Exception as e:
                    self._stage_error = e
                    self._run_cmd([self.tool, "rm", "-f", self.container_name])
                    self._created = False
                    raise

            fut = getattr(self, "_init_future", None)
            if fut is None:
                loop = asyncio.get_running_loop()
                ctx = contextvars.copy_context()
                init_fn = (
                    (lambda: self._init_hardened(cancel_event, proc_lock))
                    if hardened
                    else _init
                )
                fut = loop.run_in_executor(None, ctx.run, init_fn)

                def _consume_exc(done_fut: asyncio.Future[Any]) -> None:
                    if not done_fut.cancelled():
                        done_fut.exception()

                fut.add_done_callback(_consume_exc)
                self._init_future = fut

            try:
                await asyncio.shield(fut)
            except asyncio.CancelledError:
                # Keep _init_future tracked so close() (or a retry) awaits the
                # actual worker thread before removing or starting another.
                raise
            except BaseException:
                if getattr(self, "_init_future", None) is fut:
                    self._init_future = None
                raise
            else:
                if getattr(self, "_init_future", None) is fut:
                    self._init_future = None
            if getattr(self, "_closing", False) or cancel_event.is_set():
                raise RuntimeError("gVisor environment closed during startup.")
            self._started = True
            self.is_initialized = True
            fresh = True
        if fresh:
            # Staging is done: anything newer than this was made by the
            # campaign (see core.poc_scaffold). Outside the lock: write_file
            # re-enters _ensure.
            from core.poc_scaffold import mark_staged
            await mark_staged(self.write_file)

    async def initialize(self) -> None:
        await self._ensure()

    @staticmethod
    def _is_container_infra_error(returncode: int, stderr_text: str) -> bool:
        if returncode == 125:
            return True
        low = (stderr_text or "").lower()
        # Only the runtime's own wording: a bare "is not running" is also what a
        # guest command says about its own service.
        return bool(re.search(r"error response from daemon: container \S+ is not running", low)) or any(
            m in low
            for m in (
                "no such container",
                "cannot connect to the docker daemon",
                "cannot connect to podman",
                "container state improper",
            )
        )

    async def execute(self, command: str, *, timeout: Optional[float] = None) -> ExecutionResult:
        await self._ensure()
        t = int(timeout) if timeout is not None else self.timeout
        exec_env = self._consume_exec_env() if hasattr(self, "_consume_exec_env") else None
        effective_cmd = format_posix_exports(exec_env) + command if exec_env else command

        def _exec():
            try:
                res = run_bounded_subprocess(
                    self._exec_argv(["/bin/sh", "-c", effective_cmd]),
                    timeout=t,
                    max_stdout_bytes=_MAX_EXEC_CAPTURE_BYTES,
                    max_stderr_bytes=_MAX_EXEC_CAPTURE_BYTES,
                    mock_text=True,
                )
                stdout_formatted = format_bounded_output(
                    res.stdout, res.stdout_total_bytes, MAX_OUTPUT, what="sandbox stdout"
                )
                if res.timed_out:
                    return ExecutionResult(
                        stdout=stdout_formatted,
                        stderr=f"SANDBOX-TIMEOUT: command exceeded {t}s.",
                        exit_code=124,
                        timed_out=True,
                    )
                stderr_formatted = format_bounded_output(
                    res.stderr, res.stderr_total_bytes, MAX_OUTPUT, what="sandbox stderr"
                )
                if res.returncode != 0 and self._is_container_infra_error(res.returncode, stderr_formatted):
                    stderr_formatted = f"SANDBOX-ERROR: gVisor container execution failed: {stderr_formatted}"
                return ExecutionResult(
                    stdout=stdout_formatted,
                    stderr=stderr_formatted,
                    exit_code=res.returncode,
                    timed_out=False,
                )
            except Exception as e:
                return ExecutionResult(
                    stdout="",
                    stderr=f"SANDBOX-ERROR: {e}",
                    exit_code=1,
                    timed_out=False,
                )

        return await asyncio.to_thread(_exec)

    def _confine_to_workdir(self, candidate: Path, original: Union[Path, str]) -> Path:
        """Lexically normalizes candidate and requires it to stay inside the workdir."""
        norm = Path(os.path.normpath(str(candidate)))
        if norm != self._workdir and self._workdir not in norm.parents:
            raise PermissionError(
                f"Path '{original}' escapes the sandbox workspace '{self._workdir}'."
            )
        return norm

    def _resolve_guest_path(self, path: Union[Path, str]) -> Path:
        p = Path(path)
        if not p.is_absolute():
            return self._confine_to_workdir(self._workdir / p, path)
        try:
            if p == self._workdir or self._workdir in p.parents:
                return self._confine_to_workdir(p, path)
        except PermissionError:
            raise
        except Exception:
            pass
        if self.target_path:
            target_p = Path(self.target_path)
            if target_p.is_file():
                if p == target_p:
                    return self._confine_to_workdir(self._workdir / target_p.name, path)
                if target_p.parent in p.parents or p == target_p.parent:
                    try:
                        rel = p.relative_to(target_p.parent)
                        return self._confine_to_workdir(self._workdir / rel, path)
                    except ValueError:
                        pass
            elif target_p.is_dir():
                if target_p in p.parents or p == target_p:
                    try:
                        rel = p.relative_to(target_p)
                        return self._confine_to_workdir(self._workdir / rel, path)
                    except ValueError:
                        pass
        return self._confine_to_workdir(self._workdir / p.name, path)

    async def _read_started_container_file(self, path: Union[Path, str]) -> bytes:
        resolved_path = self._resolve_guest_path(path)

        def _read():
            res = run_bounded_subprocess(
                self._exec_argv(["cat", str(resolved_path)]),
                timeout=self.timeout,
                max_stdout_bytes=MAX_GUEST_FILE_BYTES,
                max_stderr_bytes=65536,
                kill_on_stdout_overflow=True,
                mock_text=False,
            )
            if res.timed_out:
                raise TimeoutError(f"Read timed out in gVisor container: {path}")
            if res.stdout_overflowed:
                raise ValueError(
                    f"File '{path}' exceeds maximum sandbox read size ({MAX_GUEST_FILE_BYTES} bytes)."
                )
            if res.returncode != 0:
                err_txt = res.stderr.decode("utf-8", errors="replace")
                if self._is_container_infra_error(res.returncode, err_txt):
                    raise RuntimeError(
                        f"gVisor container '{self.container_name}' unavailable while reading {path}: {err_txt}"
                    )
                raise FileNotFoundError(
                    f"File not found in gVisor container: {path} ({err_txt})"
                )
            return res.stdout

        return await asyncio.to_thread(_read)

    async def read_guest_file(self, path: Union[Path, str]) -> bytes:
        """Dynamic-plane sentinel/scaffold reader: never boots a container or touches host files."""
        if not getattr(self, "_started", False):
            raise FileNotFoundError(
                f"gVisor container not started; guest file unavailable: {path}"
            )
        return await self._read_started_container_file(path)

    async def read_file(self, path: Union[Path, str]) -> bytes:
        await self._ensure()
        return await self._read_started_container_file(path)

    async def write_file(self, path: Union[Path, str], content: Union[str, bytes]) -> None:
        await self._ensure()
        resolved_path = self._resolve_guest_path(path)
        parent_dir = str(resolved_path.parent)
        data = content.encode("utf-8") if isinstance(content, str) else content
        if len(data) > MAX_GUEST_FILE_BYTES:
            raise ValueError(
                f"File '{path}' ({len(data)} bytes) exceeds maximum sandbox write size ({MAX_GUEST_FILE_BYTES} bytes)."
            )

        def _write():
            mkdir_cmd = self._exec_argv(["mkdir", "-p", parent_dir])
            mk = subprocess.run(mkdir_cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=self.timeout)
            if getattr(self, "hardened", False) and mk.returncode != 0:
                raise RuntimeError(f"Failed to create parent directory in gVisor container: {parent_dir}")

            # SECURITY: Pass destination as positional argument to prevent shell quoting injection
            write_cmd = self._exec_argv(
                ["/bin/sh", "-c", 'cat > "$1"', "sh", str(resolved_path)],
                interactive=True,
            )
            p = subprocess.run(write_cmd, input=data, capture_output=True, timeout=self.timeout)
            if p.returncode != 0:
                raise RuntimeError(f"Failed to write file to gVisor container: {resolved_path} ({p.stderr.decode('utf-8', errors='replace')})")

        await asyncio.to_thread(_write)

    async def stage_poc_tar(self, tar_path: Union[str, Path], guest_id: str) -> None:
        """Stages a quarantined PoC tar into ``/out/pocs/<guest_id>`` as ``1000:1000``."""
        if not getattr(self, "hardened", False):
            raise RuntimeError("stage_poc_tar requires GvisorEnvironment(hardened=True).")
        if not isinstance(guest_id, str) or not GUEST_ID_RE.fullmatch(guest_id):
            raise ValueError(f"Invalid guest_id: {guest_id!r}.")
        await self._ensure()
        dest = f"/out/pocs/{guest_id}"
        src = Path(tar_path)

        def _stage() -> None:
            rc, out = self._run_cmd(self._control_exec_argv(["mkdir", "-p", dest], cwd="/"))
            if rc != 0:
                snippet = strip_terminal_control(out or "").strip()[:512]
                raise RuntimeError(
                    f"Failed to create PoC directory '{dest}' (rc={rc}): {snippet}"
                )
            self._stream_tar_into(src, dest)

        await asyncio.to_thread(_stage)

    async def list_files(self, directory: str = "") -> List[str]:
        await self._ensure()
        resolved_dir = str(self._resolve_guest_path(directory)) if directory else str(self._workdir)

        def _list():
            # The guest reports a missing directory itself (exit 44), like the
            # other backends; a host or runtime failure never looks like one.
            find_cmd = self._exec_argv([
                "/bin/sh", "-c",
                'if [ ! -d "$1" ]; then exit 44; fi; '
                'exec find "$1" -maxdepth 25 -not -path "*/.*" -type f',
                "sh", resolved_dir,
            ])
            rc, out = self._run_cmd(find_cmd)
            if rc == 44:
                raise FileNotFoundError(f"Directory not found in gVisor container: {directory}")
            if rc != 0:
                raise RuntimeError(f"Failed to list files in gVisor container: {out}")
            file_list = []
            for line in out.strip().splitlines():
                line = line.strip()
                if line:
                    rel = os.path.relpath(line, str(self._workdir))
                    file_list.append(rel)
            return sorted(file_list)

        return await asyncio.to_thread(_list)

    async def apply_patch(self, diff: str) -> str:
        await self._ensure()

        def _patch() -> Optional[str]:
            # Dry-run before applying each strip level so a partial -p1 failure
            # cannot leave mutated files behind for the -p0 retry. Always pass
            # -p0 (never omit -p) so patch(1) cannot match a basename elsewhere.
            last_rc, last_out = 1, ""
            for strip_flag in ("-p1", "-p0"):
                dry_rc, dry_out = self._run_bounded_cmd(
                    self._exec_argv(
                        ["patch", "--dry-run", "--batch", "--force", strip_flag],
                        interactive=True,
                    ),
                    stdin=diff,
                )
                if _is_missing_exec(dry_rc, dry_out):
                    return None  # no patch(1): the caller runs the python3 fallback
                if dry_rc == 0:
                    rc, out = self._run_bounded_cmd(
                        self._exec_argv(
                            ["patch", "--batch", "--force", strip_flag],
                            interactive=True,
                        ),
                        stdin=diff,
                    )
                    if _is_missing_exec(rc, out):
                        return None
                    return f"exit={rc}\n{truncate_with_marker(out, MAX_OUTPUT, what='patch output')}"
                last_rc, last_out = dry_rc, dry_out
            return f"exit={last_rc}\n{truncate_with_marker(last_out, MAX_OUTPUT, what='patch output')}"

        result = await asyncio.to_thread(_patch)
        if result is not None:
            return result

        # No patch(1) in the image (python:3-slim, distroless): apply with the
        # guest's python3 instead of failing the stage.
        from core.environments.patch_fallback import (
            PATCH_FILE_NAME, PATCH_SCRIPT_NAME, PYTHON_PATCH_SCRIPT, fallback_argv, unavailable_message,
        )
        await self.write_file(Path(PATCH_FILE_NAME), diff)
        await self.write_file(Path(PATCH_SCRIPT_NAME), PYTHON_PATCH_SCRIPT)

        def _fallback():
            # The container was created with -w <workdir>, so exec runs there.
            rc, out = self._run_bounded_cmd(self._exec_argv(list(fallback_argv(strip=1))))
            if _is_missing_exec(rc, out):
                return unavailable_message(self.image, out)
            if rc != 0:
                rc0, out0 = self._run_bounded_cmd(self._exec_argv(list(fallback_argv(strip=0))))
                if rc0 == 0:
                    return f"exit=0\n{truncate_with_marker(out0, MAX_OUTPUT, what='patch output')}"
            return f"exit={rc}\n{truncate_with_marker(out, MAX_OUTPUT, what='patch output')}"

        return await asyncio.to_thread(_fallback)

    async def preflight(self) -> None:
        def _check():
            if getattr(self, "hardened", False):
                probe_gvisor_runtime(self.tool, self.runtime, timeout=10.0)
                if probe_podman_rootless(self.tool, timeout=10.0):
                    require_systemd_run()
                self._image_info = inspect_and_validate_image(self.tool, self.image, timeout=10.0)
                return

            out = subprocess.run(
                runtime_probe_argv(self.tool, self.runtime),
                capture_output=True, text=True, timeout=10,
            )
            if out.returncode != 0:
                err_msg = (out.stderr or "").strip() or f"{self.tool} daemon not reachable"
                if self.tool == "podman":
                    raise RuntimeError(
                        f"podman cannot use runtime '{self.runtime}' ({err_msg}). "
                        "Install runsc on PATH, or set sandbox.type to 'static-only'."
                    )
                raise RuntimeError(
                    f"Could not connect to {self.tool} daemon ({err_msg}). "
                    f"Ensure {self.tool} is running, or set sandbox.type to 'static-only'."
                )

            if self.tool == "podman":
                runtimes = [out.stdout.strip()]
            else:
                try:
                    runtimes = json.loads(out.stdout or "{}")
                except json.JSONDecodeError:
                    runtimes = {}

            if self.runtime not in runtimes:
                raise RuntimeError(
                    f"'{self.runtime}' is not a registered {self.tool} runtime. "
                    f"Run `sudo runsc install -- --network=none && sudo systemctl restart {self.tool}`, "
                    "or set sandbox.type to 'microsandbox' or 'static-only'."
                )

            img_out = subprocess.run(
                [self.tool, "image", "inspect", self.image],
                capture_output=True, text=True, timeout=10,
            )
            if img_out.returncode != 0:
                raise RuntimeError(
                    f"sandbox image '{self.image}' not found in the local {self.tool} cache. "
                    f"Run ./install.sh to build it, or set sandbox.type to 'static-only'."
                )
        await asyncio.to_thread(_check)

    async def close(self) -> None:
        close_lock = getattr(self, "_close_lock", None)
        if close_lock is None:
            close_lock = asyncio.Lock()
            self._close_lock = close_lock
        async with close_lock:
            self._closing = True
            cancel_event = getattr(self, "_cancel_event", None)
            if cancel_event is not None:
                cancel_event.set()
            self._signal_active_init_proc(kill=False)

            fut = getattr(self, "_init_future", None)
            if fut is not None:
                if not fut.done():
                    try:
                        await asyncio.wait_for(asyncio.shield(fut), timeout=1.0)
                    except asyncio.TimeoutError:
                        self._signal_active_init_proc(kill=True)
                        await asyncio.gather(asyncio.shield(fut), return_exceptions=True)
                    except Exception:
                        pass
                else:
                    await asyncio.gather(asyncio.shield(fut), return_exceptions=True)
                self._init_future = None

            if (
                getattr(self, "_started", False)
                or getattr(self, "_created", False)
                or getattr(self, "_create_attempted", False)
            ):
                await asyncio.to_thread(self._remove_container_verified)
                self._create_attempted = False
                self._created = False
                self._started = False
                self.is_initialized = False
