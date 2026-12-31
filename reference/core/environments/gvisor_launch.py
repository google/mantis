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

"""ADK-free hardened gVisor container launch, inspect, and binary-lookup helpers.

Shared by ``GvisorHarnessSandbox`` and hardened ``GvisorEnvironment`` replay
containers. This facade owns argv construction, proxy binary lookup, and
ownership-verified container removal, and re-exports policy, runtime-probing,
and inspect-validation helpers from its sibling ``_gvisor_*`` modules. Raw
``image inspect`` / ``container inspect`` JSON and environment variable values
are never logged or embedded in raised exceptions.
"""

from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path
import re
import stat
from typing import Any, Mapping, Optional, Sequence

from core.llm_gateway import strip_terminal_control
from core.paths import install_root

from ._gvisor_inspect import (
    inspect_and_validate_image,
    inspect_container,
    validate_container_inspect,
    validate_proc_mounts,
)
from ._gvisor_policy import (
    ALLOWED_GVISOR_RUNTIMES,
    ARCH_TO_MUSL_TRIPLE,
    CLEARED_PROXY_VARS,
    CONTROL_EXEC_ENV,
    DEFAULT_HARDENED_CPUS,
    DEFAULT_HARDENED_MEMORY_MIB,
    DEFAULT_HARDENED_PIDS_LIMIT,
    DUMMY_PROXY_API_KEY,
    GVISOR_VERSION_CHECK_SH,
    GvisorLaunchError,
    HARDENED_SHM_SIZE_BYTES,
    HardenedResources,
    ImageInfo,
    MAX_CONTAINER_LIFETIME_SECONDS,
    NO_PROXY_VALUE,
    OWNER_LABEL_KEY,
    PODMAN_CHOWN_SCRIPT,
    PROC_NET_DEV_LO_ONLY_SH,
    PROC_STATUS_CHECK_SH,
    ProxyBinaries,
    _CONTAINER_ID_RE,
    _ENV_KEY_RE,
    _IMAGE_ID_RE,
    _MAX_INSPECT_BYTES,
    _MAX_STDERR_BYTES,
    _NO_PROXY_KEYS,
    _cpu_quota_percent,
    _format_cpus,
    _owner_token_matches,
    _validate_container_name,
    _validate_owner_token,
    _validate_tool,
    filter_image_env,
    generate_owner_token,
    is_denied_cred_env_key,
    parse_container_id,
    parse_single_inspect_json,
    proxy_clear_env_args,
    validate_hardened_resources,
)
from ._gvisor_runtime import (
    parse_container_pid,
    parse_podman_rootless,
    podman_rootless_probe_argv,
    probe_gvisor_runtime,
    probe_podman_rootless,
    require_systemd_run,
    rootless_podman_scope_unit,
    runtime_probe_argv,
    verify_rootless_podman_cgroup,
)
from ._subprocess import run_bounded_subprocess

logger = logging.getLogger(__name__)

_ALLOWED_EXEC_USERS: frozenset[str] = frozenset({"0:0", "1000:1000"})
_LOOPBACK_PROXY_URL_RE: re.Pattern[str] = re.compile(r"^http://127\.0\.0\.1:([1-9][0-9]{0,4})$")
_EXTRA_ENV_LOOPBACK_URL_KEYS: frozenset[str] = frozenset({
    "MANTIS_PROXY_URL",
    "GOOGLE_GEMINI_BASE_URL",
})
# Strict v1 run_harness extra_env allowlist (future Anthropic/OpenAI adapter PRs
# will extend this list; replay never passes extra_env).
_EXTRA_ENV_EXACT_VALUES: dict[str, str] = {
    "MANTIS_TASK_FILE": "/in/task.json",
    "MANTIS_OUT_DIR": "/out",
    "GEMINI_API_KEY": DUMMY_PROXY_API_KEY,
    "NO_PROXY": NO_PROXY_VALUE,
    "no_proxy": NO_PROXY_VALUE,
}
_ABSENT_CONTAINER_RE: re.Pattern[str] = re.compile(
    r"\bno such (?:container|object)\b|\bno container with name or id\b",
    re.IGNORECASE,
)
_DAEMON_TRANSPORT_ERR_RE: re.Pattern[str] = re.compile(
    r"no such file or directory|cannot connect to (?:the docker daemon|podman)",
    re.IGNORECASE,
)
_HASH_CHUNK_BYTES: int = 65_536

_BASE_TMPFS_SPECS: tuple[str, ...] = (
    "/target:rw,nosuid,nodev,exec,size=1536m,uid=1000,gid=1000,mode=0755",
    "/state:rw,nosuid,nodev,exec,size=1024m,uid=1000,gid=1000,mode=0700",
    "/tmp:rw,nosuid,nodev,noexec,size=512m,uid=0,gid=0,mode=1777",
    "/out:rw,nosuid,nodev,exec,size=64m,uid=1000,gid=1000,mode=0700",
)
_HARNESS_TMPFS_SPECS: tuple[str, ...] = (
    "/in:rw,nosuid,nodev,noexec,size=128m,uid=0,gid=0,mode=0755",
    "/run/mantis:rw,nosuid,nodev,exec,size=16m,uid=0,gid=0,mode=0755",
)
# Podman 5.8 rejects uid=/gid= on --tmpfs, defaults to tmpcopyup, and leaves
# /dev/shm as read-only 9p under --read-only-tmpfs=false. Ownership of
# /target, /state, and /out is transferred to 1000:1000 once after start via
# PODMAN_CHOWN_SCRIPT using --cap-add=CHOWN (uid 0 only).
_PODMAN_BASE_TMPFS_SPECS: tuple[str, ...] = (
    "/target:rw,nosuid,nodev,exec,size=1536m,mode=0755,notmpcopyup",
    "/state:rw,nosuid,nodev,exec,size=1024m,mode=0700,notmpcopyup",
    "/tmp:rw,nosuid,nodev,noexec,size=512m,mode=1777,notmpcopyup",
    "/out:rw,nosuid,nodev,exec,size=64m,mode=0700,notmpcopyup",
)
_PODMAN_HARNESS_TMPFS_SPECS: tuple[str, ...] = (
    "/in:rw,nosuid,nodev,noexec,size=128m,mode=0755,notmpcopyup",
    "/run/mantis:rw,nosuid,nodev,exec,size=16m,mode=0755,notmpcopyup",
)
_PODMAN_SHM_TMPFS_SPEC: str = (
    "/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777,notmpcopyup"
)
_CLEARED_LD_EXEC_ARGS: tuple[str, ...] = (
    "-e", "LD_PRELOAD=",
    "-e", "LD_LIBRARY_PATH=",
    "-e", "LD_AUDIT=",
)


def is_container_absent_error(text: str) -> bool:
    """Returns ``True`` iff engine error text specifically reports a missing container.

    Rejects generic ``no such file or directory`` (missing daemon socket or
    binary), ``no such host``, ``no such process``, and daemon-connection errors.
    """
    if not text:
        return False
    if _DAEMON_TRANSPORT_ERR_RE.search(text) is not None:
        return False
    return _ABSENT_CONTAINER_RE.search(text) is not None


def _is_inspect_absent(stdout: bytes, stderr: bytes) -> bool:
    err_text = stderr.decode("utf-8", errors="replace")
    if err_text.strip():
        return is_container_absent_error(err_text)
    stripped_out = stdout.lstrip()
    if stripped_out.startswith((b"[", b"{")):
        return False
    return is_container_absent_error(stdout.decode("utf-8", errors="replace"))


def build_hardened_create_argv(
    *,
    tool: str,
    container_name: str,
    runtime: str,
    image_id: str,
    resources: HardenedResources,
    workdir: str,
    include_harness_mounts: bool,
    owner_token: Optional[str] = None,
) -> list[str]:
    """Builds the hardened ``<tool> create`` argv with pinned image and sized tmpfs mounts."""
    _validate_tool(tool)
    _validate_container_name(container_name)
    if runtime not in ALLOWED_GVISOR_RUNTIMES:
        raise GvisorLaunchError("Invalid gVisor runtime for hardened create.")
    if not isinstance(image_id, str) or not _IMAGE_ID_RE.fullmatch(image_id):
        raise GvisorLaunchError("Hardened create requires a pinned sha256:<64 hex> image_id.")
    if not isinstance(workdir, str) or not workdir.startswith("/") or "\x00" in workdir:
        raise GvisorLaunchError("Hardened create workdir must be an absolute path without NUL.")
    if owner_token is not None:
        _validate_owner_token(owner_token)
    checked = validate_hardened_resources(
        memory=resources.memory_mib,
        cpus=resources.cpus,
        pids_limit=resources.pids_limit,
    )

    argv = [
        tool, "create",
        "--pull=never",
        "--name", container_name,
        f"--runtime={runtime}",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
    ]
    if tool == "podman":
        argv.append("--cap-add=CHOWN")
    argv.extend([
        "--security-opt=no-new-privileges",
        "--ipc=private",
        "--init=false",
        "--user=0:0",
        "--no-healthcheck",
        "--log-driver=none",
    ])
    if owner_token is not None:
        argv.append(f"--label={OWNER_LABEL_KEY}={owner_token}")
    if tool == "podman":
        argv.extend([
            "--pid=private",
            "--uts=private",
            "--http-proxy=false",
            "--read-only-tmpfs=false",
        ])
        base_tmpfs = _PODMAN_BASE_TMPFS_SPECS
        harness_tmpfs = _PODMAN_HARNESS_TMPFS_SPECS
    else:
        base_tmpfs = _BASE_TMPFS_SPECS
        harness_tmpfs = _HARNESS_TMPFS_SPECS
    for spec in base_tmpfs:
        argv.append(f"--tmpfs={spec}")
    if include_harness_mounts:
        for spec in harness_tmpfs:
            argv.append(f"--tmpfs={spec}")
    if tool == "podman":
        argv.append(f"--tmpfs={_PODMAN_SHM_TMPFS_SPEC}")
    argv.extend([
        "--shm-size=64m",
        f"--memory={checked.memory_mib}m",
        f"--memory-swap={checked.memory_mib}m",
        f"--cpus={_format_cpus(checked.cpus)}",
        f"--pids-limit={checked.pids_limit}",
        *proxy_clear_env_args(),
        "-w", workdir,
        "--entrypoint=/bin/sleep",
        image_id,
        str(MAX_CONTAINER_LIFETIME_SECONDS),
    ])
    return argv


def build_hardened_start_argv(
    *,
    tool: str,
    container_id: str,
    resources: HardenedResources,
    rootless_podman: bool = False,
) -> list[str]:
    """Builds the hardened ``<tool> start`` argv.

    Podman receives ``--runtime-flag=network=none`` so ``runsc`` disables
    external networking and creates a loopback-only interface (instead of
    leaving ``127.0.0.1`` unavailable under ``network=sandbox``). Rootless
    Podman additionally requires ``systemd-run`` and wraps ``start`` (with
    ``--runtime-flag=ignore-cgroups``) in a per-container transient user scope
    whose effective cgroup v2 limits must be verified via
    :func:`verify_rootless_podman_cgroup` immediately after start.
    """
    _validate_tool(tool)
    if not isinstance(container_id, str) or not _CONTAINER_ID_RE.fullmatch(container_id):
        raise GvisorLaunchError("Hardened start requires a valid container ID.")
    if not isinstance(rootless_podman, bool):
        raise GvisorLaunchError("rootless_podman must be a bool.")
    checked = validate_hardened_resources(
        memory=resources.memory_mib,
        cpus=resources.cpus,
        pids_limit=resources.pids_limit,
    )
    if tool == "docker":
        if rootless_podman:
            raise GvisorLaunchError("rootless_podman is only valid when tool is 'podman'.")
        return ["docker", "start", container_id]

    podman_start = [
        "podman",
        "--runtime-flag=network=none",
    ]
    if not rootless_podman:
        return [*podman_start, "start", container_id]

    require_systemd_run()
    unit = rootless_podman_scope_unit(container_id)
    cpu_pct = _cpu_quota_percent(checked.cpus)
    return [
        "systemd-run",
        "--user",
        "--scope",
        "--collect",
        "--quiet",
        f"--unit={unit}",
        "-p",
        f"MemoryMax={checked.memory_mib}M",
        "-p",
        "MemorySwapMax=0",
        "-p",
        f"TasksMax={checked.pids_limit}",
        "-p",
        f"CPUQuota={cpu_pct}%",
        *podman_start,
        "--runtime-flag=ignore-cgroups",
        "start",
        container_id,
    ]


def _validate_exec_common(
    *,
    tool: str,
    container_name: str,
    user: str,
    cwd: Optional[str],
    cmd: Sequence[str],
    allow_none_cwd: bool,
) -> list[str]:
    _validate_tool(tool)
    _validate_container_name(container_name)
    if user not in _ALLOWED_EXEC_USERS:
        raise GvisorLaunchError("Hardened exec user must be '0:0' or '1000:1000'.")
    if not (allow_none_cwd and cwd is None) and (
        not isinstance(cwd, str) or not cwd.startswith("/") or "\x00" in cwd
    ):
        raise GvisorLaunchError("Hardened exec cwd must be an absolute path without NUL.")
    if not cmd:
        raise GvisorLaunchError("Hardened exec cmd must be non-empty.")
    cmd_list: list[str] = []
    for arg in cmd:
        if not isinstance(arg, str) or "\x00" in arg:
            raise GvisorLaunchError("Hardened exec cmd arguments must be strings without NUL.")
        cmd_list.append(arg)
    if not cmd_list[0] or cmd_list[0].startswith("-") or "=" in cmd_list[0]:
        raise GvisorLaunchError("Hardened exec executable must not be empty, start with '-', or contain '='.")
    return cmd_list


def _validate_extra_env_entry(key: Any, val: Any) -> None:
    """Enforces the strict v1 ``run_harness`` ``extra_env`` allowlist (never echoes values)."""
    if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
        raise GvisorLaunchError("Hardened exec extra_env contains an invalid key.")
    if not isinstance(val, str) or "\x00" in val:
        raise GvisorLaunchError(f"Hardened exec extra_env value for '{key}' is invalid.")
    if key in _EXTRA_ENV_LOOPBACK_URL_KEYS:
        match = _LOOPBACK_PROXY_URL_RE.fullmatch(val)
        if match is None or not (1 <= int(match.group(1)) <= 65535):
            raise GvisorLaunchError(
                f"Hardened exec extra_env '{key}' must be http://127.0.0.1:<port> (1..65535)."
            )
        return
    if key in _EXTRA_ENV_EXACT_VALUES:
        if val != _EXTRA_ENV_EXACT_VALUES[key]:
            raise GvisorLaunchError(
                f"Hardened exec extra_env has disallowed value for '{key}'."
            )
        return
    raise GvisorLaunchError(f"Hardened exec extra_env contains disallowed variable '{key}'.")


def build_hardened_exec_argv(
    *,
    tool: str,
    container_name: str,
    user: str,
    seeded_env: Mapping[str, str],
    cmd: Sequence[str],
    interactive: bool = False,
    cwd: Optional[str] = None,
    extra_env: Optional[Mapping[str, str]] = None,
) -> list[str]:
    """Builds a hardened ``<tool> exec`` argv (never ``-t``) using ``env -i``."""
    cmd_list = _validate_exec_common(
        tool=tool,
        container_name=container_name,
        user=user,
        cwd=cwd,
        cmd=cmd,
        allow_none_cwd=True,
    )

    merged: dict[str, str] = {}
    for key, val in seeded_env.items():
        if not isinstance(key, str) or not _ENV_KEY_RE.fullmatch(key):
            raise GvisorLaunchError("Hardened exec seeded_env contains an invalid key.")
        if not isinstance(val, str) or "\x00" in val:
            raise GvisorLaunchError(f"Hardened exec seeded_env value for '{key}' is invalid.")
        if is_denied_cred_env_key(key):
            raise GvisorLaunchError(
                f"Hardened exec seeded_env contains denied credential variable '{key}'."
            )
        if key.upper().endswith("_PROXY") and not (key in _NO_PROXY_KEYS and val == NO_PROXY_VALUE):
            raise GvisorLaunchError(
                f"Hardened exec seeded_env contains disallowed proxy variable '{key}'."
            )
        merged[key] = val

    if extra_env is not None:
        for key, val in extra_env.items():
            _validate_extra_env_entry(key, val)
            merged[key] = val

    argv = [tool, "exec"]
    if interactive:
        argv.append("-i")
    argv.extend(["-u", user])
    if cwd is not None:
        argv.extend(["-w", cwd])
    argv.append(container_name)
    argv.extend(["env", "-i"])
    for key in sorted(merged):
        argv.append(f"{key}={merged[key]}")
    argv.extend(cmd_list)
    return argv


def build_control_exec_argv(
    *,
    tool: str,
    container_name: str,
    user: str,
    cmd: Sequence[str],
    interactive: bool = False,
    cwd: str = "/",
    direct: bool = False,
) -> list[str]:
    """Builds a control ``<tool> exec`` argv isolated from image ``PATH``/``LD_*``.

    When ``direct=True`` (for the static-musl ``/run/mantis/mantis-bridge``),
    ``cmd[0]`` must be an absolute path and is invoked with no ``env`` wrapper.
    Otherwise clears ``LD_PRELOAD``, ``LD_LIBRARY_PATH``, and ``LD_AUDIT`` on
    ``exec`` and runs ``/usr/bin/env -i`` with ``CONTROL_EXEC_ENV``.
    """
    cmd_list = _validate_exec_common(
        tool=tool,
        container_name=container_name,
        user=user,
        cwd=cwd,
        cmd=cmd,
        allow_none_cwd=False,
    )
    if direct and not cmd_list[0].startswith("/"):
        raise GvisorLaunchError("Direct control exec requires an absolute executable path.")

    argv = [tool, "exec"]
    if interactive:
        argv.append("-i")
    argv.extend(["-u", user, "-w", cwd])
    if direct:
        argv.append(container_name)
        argv.extend(cmd_list)
        return argv

    argv.extend(_CLEARED_LD_EXEC_ARGS)
    argv.append(container_name)
    argv.extend(["/usr/bin/env", "-i"])
    for key in sorted(CONTROL_EXEC_ENV):
        argv.append(f"{key}={CONTROL_EXEC_ENV[key]}")
    argv.extend(cmd_list)
    return argv


def _validate_binary(path: Path, *, require_exec: bool, label: str) -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise GvisorLaunchError(f"Missing {label} binary at '{path}': {exc.strerror or exc}.") from None
    if stat.S_ISLNK(st.st_mode):
        raise GvisorLaunchError(f"Refusing symlinked {label} binary at '{path}'.")
    if not stat.S_ISREG(st.st_mode):
        raise GvisorLaunchError(f"Refusing non-regular {label} binary at '{path}'.")
    if require_exec and not os.access(path, os.X_OK):
        raise GvisorLaunchError(f"{label} binary is not executable: '{path}'.")


def _sha256_regular_nofollow(path: Path, *, label: str) -> str:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise GvisorLaunchError(f"Cannot open {label} binary at '{path}': {exc.strerror or exc}.") from None
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise GvisorLaunchError(f"Refusing non-regular {label} binary at '{path}'.")
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, _HASH_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def resolve_gatekeeper_binary(*, repo_root: Optional[Path] = None) -> tuple[Path, str]:
    """Resolves the native host ``mantis-gatekeeper`` binary and its SHA-256 digest."""
    root = Path(repo_root) if repo_root is not None else install_root().parent
    gatekeeper = root / "proxy" / "target" / "release" / "mantis-gatekeeper"
    _validate_binary(gatekeeper, require_exec=True, label="mantis-gatekeeper")
    sha = _sha256_regular_nofollow(gatekeeper, label="mantis-gatekeeper")
    return gatekeeper, sha


def resolve_proxy_binaries(
    architecture: str,
    *,
    repo_root: Optional[Path] = None,
) -> ProxyBinaries:
    """Resolves exact release paths for gatekeeper and host/guest ``mantis-bridge``.

    Anchored strictly to ``install_root().parent`` when ``repo_root`` is omitted
    (never ``MANTIS_HOME`` or ``$PATH``, and no fallback between native and musl).
    """
    if not isinstance(architecture, str) or architecture not in ARCH_TO_MUSL_TRIPLE:
        shown = strip_terminal_control(str(architecture))[:32]
        raise GvisorLaunchError(f"Unsupported container image architecture: '{shown}'.")
    triple = ARCH_TO_MUSL_TRIPLE[architecture]
    root = Path(repo_root) if repo_root is not None else install_root().parent

    gatekeeper, gatekeeper_sha = resolve_gatekeeper_binary(repo_root=root)
    host_bridge = root / "proxy" / "target" / "release" / "mantis-bridge"
    _validate_binary(host_bridge, require_exec=True, label="host mantis-bridge")
    guest_bridge = root / "proxy" / "target" / triple / "release" / "mantis-bridge"
    _validate_binary(guest_bridge, require_exec=False, label=f"guest mantis-bridge ({triple})")
    return ProxyBinaries(
        gatekeeper=gatekeeper,
        host_bridge=host_bridge,
        guest_bridge=guest_bridge,
        gatekeeper_sha256=gatekeeper_sha,
    )


def remove_container_verified(
    tool: str,
    container_name: str,
    *,
    timeout: float = 15.0,
    owner_token: Optional[str] = None,
) -> None:
    """Runs ``<tool> rm -f <name>`` and verifies container absence when ``rm -f`` fails.

    When ``owner_token`` is supplied, inspects first and removes by immutable ID
    only if ``Config.Labels[OWNER_LABEL_KEY]`` matches ``owner_token``.
    """
    if owner_token is not None:
        remove_container_if_owned(
            tool, container_name, owner_token=owner_token, timeout=timeout
        )
        return
    _validate_tool(tool)
    _validate_container_name(container_name)
    rm_res = run_bounded_subprocess(
        [tool, "rm", "-f", container_name],
        timeout=timeout,
        max_stdout_bytes=_MAX_STDERR_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
        mock_text=True,
    )
    if not rm_res.timed_out and rm_res.returncode == 0:
        return

    ins_res = run_bounded_subprocess(
        [tool, "container", "inspect", container_name],
        timeout=timeout,
        max_stdout_bytes=_MAX_STDERR_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
        mock_text=True,
    )
    if (
        not ins_res.timed_out
        and ins_res.returncode != 0
        and _is_inspect_absent(ins_res.stdout, ins_res.stderr)
    ):
        return

    raise GvisorLaunchError(
        f"Failed to verify removal of container '{container_name}' "
        f"(rm rc={rm_res.returncode}, inspect rc={ins_res.returncode})."
    )


def remove_container_if_owned(
    tool: str,
    container_name: str,
    *,
    owner_token: str,
    timeout: float = 15.0,
) -> bool:
    """Inspects ``container_name`` and removes its immutable ID iff owned by ``owner_token``.

    Returns ``True`` if an owned container was removed, ``False`` if the
    container is absent or belongs to a different owner (left untouched). Raises
    ``GvisorLaunchError`` when ownership or absence cannot be verified.
    """
    _validate_tool(tool)
    _validate_container_name(container_name)
    _validate_owner_token(owner_token)

    ins_res = run_bounded_subprocess(
        [tool, "container", "inspect", container_name],
        timeout=timeout,
        max_stdout_bytes=_MAX_INSPECT_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
        kill_on_stdout_overflow=True,
        mock_text=True,
    )
    if ins_res.timed_out or ins_res.stdout_overflowed:
        raise GvisorLaunchError(
            f"Could not verify ownership of container '{container_name}' (inspect timed out or overflowed)."
        )
    if ins_res.returncode != 0:
        if _is_inspect_absent(ins_res.stdout, ins_res.stderr):
            return False
        raise GvisorLaunchError(
            f"Could not verify ownership of container '{container_name}' (inspect rc={ins_res.returncode})."
        )

    obj = parse_single_inspect_json(ins_res.stdout, label=f"{tool} container inspect")
    got_id = obj.get("Id")
    if not isinstance(got_id, str) or not _CONTAINER_ID_RE.fullmatch(got_id):
        raise GvisorLaunchError(
            f"Could not verify immutable ID of container '{container_name}'; leaving untouched."
        )
    cfg = obj.get("Config")
    labels = cfg.get("Labels") if isinstance(cfg, Mapping) else None
    got_owner = labels.get(OWNER_LABEL_KEY) if isinstance(labels, Mapping) else None
    if not _owner_token_matches(got_owner, owner_token):
        logger.warning(
            "Refusing to remove container '%s': ownership label mismatch; leaving untouched.",
            container_name,
        )
        return False

    remove_container_verified(tool, got_id, timeout=timeout)
    return True


__all__ = [
    "ALLOWED_GVISOR_RUNTIMES",
    "ARCH_TO_MUSL_TRIPLE",
    "CLEARED_PROXY_VARS",
    "CONTROL_EXEC_ENV",
    "DEFAULT_HARDENED_CPUS",
    "DEFAULT_HARDENED_MEMORY_MIB",
    "DEFAULT_HARDENED_PIDS_LIMIT",
    "DUMMY_PROXY_API_KEY",
    "GVISOR_VERSION_CHECK_SH",
    "GvisorLaunchError",
    "HARDENED_SHM_SIZE_BYTES",
    "HardenedResources",
    "ImageInfo",
    "MAX_CONTAINER_LIFETIME_SECONDS",
    "NO_PROXY_VALUE",
    "OWNER_LABEL_KEY",
    "PODMAN_CHOWN_SCRIPT",
    "PROC_NET_DEV_LO_ONLY_SH",
    "PROC_STATUS_CHECK_SH",
    "ProxyBinaries",
    "build_control_exec_argv",
    "build_hardened_create_argv",
    "build_hardened_exec_argv",
    "build_hardened_start_argv",
    "filter_image_env",
    "generate_owner_token",
    "inspect_and_validate_image",
    "inspect_container",
    "is_container_absent_error",
    "is_denied_cred_env_key",
    "logger",
    "parse_container_id",
    "parse_container_pid",
    "parse_podman_rootless",
    "parse_single_inspect_json",
    "podman_rootless_probe_argv",
    "probe_gvisor_runtime",
    "probe_podman_rootless",
    "proxy_clear_env_args",
    "remove_container_if_owned",
    "remove_container_verified",
    "require_systemd_run",
    "resolve_gatekeeper_binary",
    "resolve_proxy_binaries",
    "rootless_podman_scope_unit",
    "runtime_probe_argv",
    "validate_container_inspect",
    "validate_hardened_resources",
    "validate_proc_mounts",
    "verify_rootless_podman_cgroup",
]
