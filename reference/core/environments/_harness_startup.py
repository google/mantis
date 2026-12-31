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

"""ADK-free startup phases, BYO image checks, and tar staging for ``harness``."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
from typing import Optional, Protocol

from core.llm_gateway import strip_terminal_control

from ._gvisor_policy import _safe_snippet
from ._harness_handles import (
    HarnessSandboxError,
    _STDERR_CAP_BYTES,
    _STREAM_CHUNK_BYTES,
)
from .gvisor_launch import (
    GVISOR_VERSION_CHECK_SH,
    GvisorLaunchError,
    HardenedResources,
    ImageInfo,
    PODMAN_CHOWN_SCRIPT,
    PROC_STATUS_CHECK_SH,
    ProxyBinaries,
    build_control_exec_argv,
    build_hardened_start_argv,
    inspect_and_validate_image,
    parse_container_id,
    parse_container_pid,
    parse_podman_rootless,
    parse_single_inspect_json,
    podman_rootless_probe_argv,
    probe_gvisor_runtime,
    probe_podman_rootless,
    require_systemd_run,
    resolve_proxy_binaries,
    rootless_podman_scope_unit,
    validate_container_inspect,
    validate_proc_mounts,
)
from .harness_transfer import build_readonly_tar

_MAX_INSPECT_BYTES: int = 4 * 1024 * 1024
_MAX_GUEST_BRIDGE_BYTES: int = 15 * 1024 * 1024
_LIFECYCLE_TIMEOUT_SECONDS: float = 30.0
_STAGE_TIMEOUT_SECONDS: float = 120.0
_ALLOWED_STAGE_DESTS: frozenset[str] = frozenset({"/target", "/in", "/run/mantis"})

_BYO_ROOT_CHECK_SCRIPT: str = (
    "set -e; "
    "test -x /bin/sleep || exit 1; "
    "test -x /bin/sh || exit 1; "
    "test -x /usr/bin/env || exit 1; "
    "command -v mkdir >/dev/null 2>&1 || exit 1; "
    "command -v cat >/dev/null 2>&1 || exit 1; "
    "command -v tar >/dev/null 2>&1 || exit 1; "
    "command -v kill >/dev/null 2>&1 || exit 1; "
    + GVISOR_VERSION_CHECK_SH
    + PROC_STATUS_CHECK_SH
    + "for d in /target /state /tmp /out /in /run/mantis; do test -d \"$d\" || exit 1; done; "
    "cat /proc/mounts"
)
_BYO_GUEST_CHECK_SCRIPT: str = (
    "set -e; "
    + PROC_STATUS_CHECK_SH
    + "mkdir -p /state/tmp || exit 1; "
    "test -w /target || exit 1; "
    "test -w /state || exit 1; "
    "test -w /out || exit 1; "
    "test -r /in || exit 1; "
    "test ! -w /in || exit 1; "
    "test -r /run/mantis || exit 1; "
    "test ! -w /run/mantis || exit 1; "
    "tar -cf /dev/null --format=pax -C /state/tmp . || exit 1; "
    "tar -cf - --format=pax -C /state/tmp . | tar -xf - --no-same-owner -C /state/tmp || exit 1"
)


class _LifecycleRunner(Protocol):
    async def __call__(
        self,
        argv: list[str],
        *,
        timeout: float,
        stdin_fd: Optional[int] = None,
        max_stdout: int = _STDERR_CAP_BYTES,
        max_stderr: int = _STDERR_CAP_BYTES,
    ) -> tuple[int, bytes, bytes, bool, bool]: ...


class _CgroupVerifier(Protocol):
    def __call__(
        self,
        pid: int,
        *,
        expected_unit: str,
        resources: HardenedResources,
    ) -> None: ...


def _resolve_container_tool(container_tool: Optional[str], norm_runtime: str) -> str:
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
            f"sandbox type 'gvisor' requires 'docker' or 'podman' with '{norm_runtime}' on PATH."
        )
    return tool


def _read_regular_nofollow_capped(path: Path, max_bytes: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise HarnessSandboxError(
            f"Cannot open guest bridge binary '{path}': {exc.strerror or exc}."
        ) from None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise HarnessSandboxError(f"Guest bridge binary is not a regular file: '{path}'.")
        if fst.st_size > max_bytes:
            raise HarnessSandboxError(
                f"Guest bridge binary exceeds {max_bytes} bytes ({fst.st_size})."
            )
        buf = bytearray()
        while True:
            chunk = os.read(fd, _STREAM_CHUNK_BYTES)
            if not chunk:
                break
            if len(buf) + len(chunk) > max_bytes:
                raise HarnessSandboxError(f"Guest bridge binary exceeds {max_bytes} bytes.")
            buf.extend(chunk)
        return bytes(buf)
    finally:
        os.close(fd)


def _pack_guest_bridge_tar(guest_bridge: Path, out_tar: Path) -> None:
    data = _read_regular_nofollow_capped(guest_bridge, _MAX_GUEST_BRIDGE_BYTES)
    build_readonly_tar({"mantis-bridge": (data, 0o555)}, out_tar)


def _run_preflight_sync(
    *,
    tool: str,
    runtime: str,
    image: str,
    repo_root: Optional[Path],
) -> tuple[ImageInfo, ProxyBinaries, bool]:
    probe_gvisor_runtime(tool, runtime)
    rootless = probe_podman_rootless(tool)
    if rootless:
        require_systemd_run()
    info = inspect_and_validate_image(tool, image)
    bins = resolve_proxy_binaries(info.architecture, repo_root=repo_root)
    return info, bins, rootless


async def _probe_rootless_podman_async(tool: str, run_proc: _LifecycleRunner) -> bool:
    prc, pout, _, ptimed, pover = await run_proc(
        podman_rootless_probe_argv(tool),
        timeout=_LIFECYCLE_TIMEOUT_SECONDS,
    )
    if ptimed or pover or prc != 0:
        raise HarnessSandboxError(
            f"Podman rootless probe failed (rc={prc}, timed_out={ptimed}, overflow={pover})."
        )
    try:
        return parse_podman_rootless(pout)
    except GvisorLaunchError as exc:
        raise HarnessSandboxError(str(exc)) from exc


async def _create_container(
    container_name: str,
    create_argv: list[str],
    run_proc: _LifecycleRunner,
) -> str:
    rc, cout, err, timed_out, cover = await run_proc(
        create_argv,
        timeout=_LIFECYCLE_TIMEOUT_SECONDS,
    )
    if timed_out or cover or rc != 0:
        raise HarnessSandboxError(
            f"Failed to create gVisor container '{container_name}' "
            f"(rc={rc}, timed_out={timed_out}, err='{_safe_snippet(err)}')."
        )
    try:
        return parse_container_id(cout)
    except GvisorLaunchError as exc:
        raise HarnessSandboxError(str(exc)) from exc


async def _inspect_created_container(
    tool: str,
    cid: str,
    *,
    runtime: str,
    image_info: ImageInfo,
    resources: HardenedResources,
    owner_token: str,
    run_proc: _LifecycleRunner,
) -> None:
    # Pre-start inspect by immutable container ID (never logged or echoed).
    irc, iout, _, itimed, iover = await run_proc(
        [tool, "container", "inspect", cid],
        timeout=_LIFECYCLE_TIMEOUT_SECONDS,
        max_stdout=_MAX_INSPECT_BYTES,
    )
    if itimed or iover or irc != 0:
        raise HarnessSandboxError(
            f"Pre-start container inspect failed for '{cid}' "
            f"(rc={irc}, timed_out={itimed}, overflow={iover})."
        )
    try:
        inspect_obj = parse_single_inspect_json(iout, label=f"{tool} container inspect")
        validate_container_inspect(
            inspect_obj,
            tool=tool,
            expected_runtime=runtime,
            image_info=image_info,
            expected_resources=resources,
            include_harness_mounts=True,
            expected_owner_token=owner_token,
            expected_container_id=cid,
        )
    except GvisorLaunchError as exc:
        raise HarnessSandboxError(str(exc)) from exc


async def _start_container(
    tool: str,
    cid: str,
    *,
    resources: HardenedResources,
    rootless_podman: bool,
    run_proc: _LifecycleRunner,
) -> None:
    try:
        start_argv = build_hardened_start_argv(
            tool=tool,
            container_id=cid,
            resources=resources,
            rootless_podman=rootless_podman,
        )
    except GvisorLaunchError as exc:
        raise HarnessSandboxError(str(exc)) from exc
    src, _, serr, stimed, _ = await run_proc(
        start_argv,
        timeout=_LIFECYCLE_TIMEOUT_SECONDS,
    )
    if stimed or src != 0:
        raise HarnessSandboxError(
            f"Failed to start gVisor container '{cid}' "
            f"(rc={src}, timed_out={stimed}, err='{_safe_snippet(serr)}')."
        )


async def _verify_rootless_cgroup_proc(
    tool: str,
    cid: str,
    *,
    resources: HardenedResources,
    run_proc: _LifecycleRunner,
    verify_fn: _CgroupVerifier,
) -> None:
    prc, pout, _, ptimed, pover = await run_proc(
        [tool, "container", "inspect", "--format", "{{.State.Pid}}", cid],
        timeout=_LIFECYCLE_TIMEOUT_SECONDS,
    )
    if ptimed or pover or prc != 0:
        raise HarnessSandboxError(
            f"Failed to inspect State.Pid for rootless Podman container '{cid}' "
            f"(rc={prc}, timed_out={ptimed}, overflow={pover})."
        )
    try:
        pid = parse_container_pid(pout)
        verify_fn(
            pid,
            expected_unit=rootless_podman_scope_unit(cid),
            resources=resources,
        )
    except GvisorLaunchError as exc:
        raise HarnessSandboxError(str(exc)) from exc


async def _run_byo_preflight_checks(
    tool: str,
    cid: str,
    run_proc: _LifecycleRunner,
) -> None:
    # Verify BYO utilities, gVisor kernel, uid 0 caps/NNP, and active
    # /proc/mounts BEFORE Podman chown or any uid 1000 exec/staging.
    allow_chown = "1" if tool == "podman" else "0"
    root_check_argv = build_control_exec_argv(
        tool=tool,
        container_name=cid,
        user="0:0",
        cmd=["/bin/sh", "-c", _BYO_ROOT_CHECK_SCRIPT, "sh", allow_chown],
        cwd="/",
    )
    rrc, rout, rerr, rtimed, rover = await run_proc(
        root_check_argv,
        timeout=_LIFECYCLE_TIMEOUT_SECONDS,
    )
    if rtimed or rover or rrc != 0:
        raise HarnessSandboxError(
            f"BYO image utility/mount preflight failed "
            f"(rc={rrc}, timed_out={rtimed}, err='{_safe_snippet(rerr)}')."
        )
    try:
        validate_proc_mounts(
            rout.decode("utf-8", errors="replace"),
            include_harness_mounts=True,
        )
    except GvisorLaunchError as exc:
        raise HarnessSandboxError(str(exc)) from exc

    if tool == "podman":
        chown_argv = build_control_exec_argv(
            tool=tool,
            container_name=cid,
            user="0:0",
            cmd=["/bin/sh", "-c", PODMAN_CHOWN_SCRIPT],
            cwd="/",
        )
        crc, _, cerr, ctimed, _ = await run_proc(
            chown_argv,
            timeout=_LIFECYCLE_TIMEOUT_SECONDS,
        )
        if ctimed or crc != 0:
            raise HarnessSandboxError(
                f"Failed to chown Podman tmpfs mounts in '{cid}' "
                f"(rc={crc}, timed_out={ctimed}, err='{_safe_snippet(cerr)}')."
            )

    guest_check_argv = build_control_exec_argv(
        tool=tool,
        container_name=cid,
        user="1000:1000",
        cmd=["/bin/sh", "-c", _BYO_GUEST_CHECK_SCRIPT, "sh", "0"],
        cwd="/",
    )
    grc, _, gerr, gtimed, _ = await run_proc(
        guest_check_argv,
        timeout=_LIFECYCLE_TIMEOUT_SECONDS,
    )
    if gtimed or grc != 0:
        raise HarnessSandboxError(
            f"BYO image uid 1000 / PAX tar preflight failed "
            f"(rc={grc}, timed_out={gtimed}, err='{_safe_snippet(gerr)}')."
        )


async def _stage_tar_into_container(
    *,
    tool: str,
    container_id: str,
    tar_path: Path,
    dest: str,
    readonly: bool,
    run_proc: _LifecycleRunner,
) -> None:
    if dest not in _ALLOWED_STAGE_DESTS:
        raise HarnessSandboxError(
            f"Disallowed stage_tar destination '{strip_terminal_control(str(dest))}'."
        )
    user = "0:0" if readonly else "1000:1000"
    argv = build_control_exec_argv(
        tool=tool,
        container_name=container_id,
        user=user,
        cmd=["tar", "-xf", "-", "--no-same-owner", "-C", dest],
        interactive=True,
        cwd="/",
    )
    try:
        tar_fd = os.open(tar_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise HarnessSandboxError(
            f"Cannot open tar archive '{tar_path}': {exc.strerror or exc}."
        ) from None
    try:
        if not stat.S_ISREG(os.fstat(tar_fd).st_mode):
            raise HarnessSandboxError(f"Tar archive is not a regular file: '{tar_path}'.")
        os.set_blocking(tar_fd, True)
        rc, _, err, timed_out, _ = await run_proc(
            argv,
            timeout=_STAGE_TIMEOUT_SECONDS,
            stdin_fd=tar_fd,
        )
    finally:
        try:
            os.close(tar_fd)
        except OSError:
            pass
    if timed_out or rc != 0:
        raise HarnessSandboxError(
            f"Failed to stage tar into '{dest}' "
            f"(rc={rc}, timed_out={timed_out}, err='{_safe_snippet(err)}')."
        )
