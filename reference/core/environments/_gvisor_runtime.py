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

"""ADK-free gVisor runtime probing and rootless Podman cgroup v2 verification."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shutil
import stat
from typing import Any, Mapping, Sequence

from core.llm_gateway import strip_terminal_control

from ._gvisor_policy import (
    ALLOWED_GVISOR_RUNTIMES,
    GvisorLaunchError,
    HardenedResources,
    _CONTAINER_ID_RE,
    _MAX_STDERR_BYTES,
    _MIB,
    _cpu_quota_percent,
    _decode_ascii_text,
    _validate_tool,
    validate_hardened_resources,
)
from ._subprocess import run_bounded_subprocess

_PID_RE: re.Pattern[str] = re.compile(r"^[1-9][0-9]{0,10}$")
_UINT_RE: re.Pattern[str] = re.compile(r"^[0-9]+$")
_SCOPE_UNIT_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_MAX_CGROUP_FILE_BYTES: int = 8192

_DENIED_RUNTIME_BASENAMES: frozenset[str] = frozenset({
    "runc",
    "crun",
    "youki",
    "kata-runtime",
    "nvidia-container-runtime",
})
_DENIED_BOOL_RUNTIME_FLAGS: frozenset[str] = frozenset({
    "ignore-cgroups",
    "fsgofer-host-uds",
    "nvproxy",
    "nvproxy-docker",
    "TESTONLY-unsafe-nonroot",
})
_NONE_ONLY_RUNTIME_FLAGS: frozenset[str] = frozenset({"host-uds", "host-fifo"})
_ALLOWED_RUNSC_NETWORK_MODES: frozenset[str] = frozenset({"none", "sandbox"})


def runtime_probe_argv(tool: str, runtime: str = "runsc") -> list[str]:
    # podman's `info` lists no runtimes; it only resolves the one asked for.
    if tool == "podman":
        return [tool, f"--runtime={runtime}", "info", "--format", "{{.Host.OCIRuntime.Name}}"]
    return [tool, "info", "--format", "{{json .Runtimes}}"]


def _hardened_runtime_probe_argv(tool: str, runtime: str) -> list[str]:
    if tool == "podman":
        return [tool, f"--runtime={runtime}", "info", "--format", "{{json .Host.OCIRuntime}}"]
    return [
        tool,
        "info",
        "--format",
        '{"runtimes": {{json .Runtimes}}, "securityOptions": {{json .SecurityOptions}} }',
    ]


def _validate_runtime_path(raw_path: Any, *, tool: str, runtime: str) -> None:
    if raw_path is None or raw_path == "":
        return
    if not isinstance(raw_path, str):
        raise GvisorLaunchError(f"{tool} runtime '{runtime}' path must be a string.")
    base = os.path.basename(raw_path.rstrip("/")).lower()
    if base in _DENIED_RUNTIME_BASENAMES:
        raise GvisorLaunchError(
            f"{tool} runtime '{runtime}' points to non-gVisor binary '{base}'."
        )


def _validate_docker_runtime_args(raw_args: Any, *, runtime: str) -> None:
    if raw_args is None:
        return
    if not isinstance(raw_args, list) or not all(isinstance(a, str) for a in raw_args):
        raise GvisorLaunchError(f"docker runtime '{runtime}' runtimeArgs must be a list of strings.")
    i = 0
    while i < len(raw_args):
        arg = raw_args[i]
        if arg == "--":
            break
        if arg.startswith("--"):
            body = arg[2:]
        elif arg.startswith("-") and len(arg) > 1:
            body = arg[1:]
        else:
            i += 1
            continue
        if "=" in body:
            name, val = body.split("=", 1)
            has_eq = True
        else:
            name, val = body, ""
            has_eq = False

        if name in _DENIED_BOOL_RUNTIME_FLAGS:
            # Go `flag` accepts boolean values only via `=val`; `--flag false`
            # enables the flag and treats `false` as a positional argument.
            if not has_eq or val.lower() != "false":
                raise GvisorLaunchError(
                    f"docker runtime '{runtime}' sets disallowed runtimeArg '--{name}'."
                )
        elif name in _NONE_ONLY_RUNTIME_FLAGS or name in ("network", "network-proxy-path"):
            if not has_eq:
                if i + 1 >= len(raw_args):
                    raise GvisorLaunchError(
                        f"docker runtime '{runtime}' runtimeArg '--{name}' is missing a value."
                    )
                i += 1
                val = raw_args[i]
            norm = val.strip().lower()
            if name == "network" and norm not in _ALLOWED_RUNSC_NETWORK_MODES:
                raise GvisorLaunchError(
                    f"docker runtime '{runtime}' sets disallowed runtimeArg '--network'."
                )
            if name in _NONE_ONLY_RUNTIME_FLAGS and norm != "none":
                raise GvisorLaunchError(
                    f"docker runtime '{runtime}' sets disallowed runtimeArg '--{name}'."
                )
            if name == "network-proxy-path" and val != "":
                raise GvisorLaunchError(
                    f"docker runtime '{runtime}' sets disallowed runtimeArg '--network-proxy-path'."
                )
        i += 1


def _podman_oci_field(obj: Mapping[str, Any], lower: str, upper: str) -> Any:
    # Podman's OCIRuntimeInfo serializes lowercase JSON keys (`name`, `path`,
    # `version`) even though Go template fields are capitalized.
    has_l = lower in obj
    has_u = upper in obj
    if has_l and has_u and obj[lower] != obj[upper]:
        raise GvisorLaunchError(
            f"podman OCIRuntime contains conflicting '{lower}'/'{upper}' fields."
        )
    return obj[lower] if has_l else obj.get(upper)


def probe_gvisor_runtime(tool: str, runtime: str, *, timeout: float = 10.0) -> None:
    """Verifies that ``runtime`` is allowlisted, registered, and identifies as safe gVisor."""
    _validate_tool(tool)
    if runtime not in ALLOWED_GVISOR_RUNTIMES:
        raise GvisorLaunchError(
            f"Invalid gVisor runtime '{strip_terminal_control(str(runtime))}'."
        )
    res = run_bounded_subprocess(
        _hardened_runtime_probe_argv(tool, runtime),
        timeout=timeout,
        max_stdout_bytes=_MAX_STDERR_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
        kill_on_stdout_overflow=True,
        mock_text=True,
    )
    if res.timed_out:
        raise GvisorLaunchError(f"{tool} runtime probe timed out after {timeout}s.")
    if res.stdout_overflowed or res.returncode != 0:
        raise GvisorLaunchError(
            f"{tool} runtime probe failed for '{runtime}' (rc={res.returncode})."
        )
    text = res.stdout.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        raise GvisorLaunchError(f"{tool} runtime probe returned invalid JSON.") from None
    if not isinstance(parsed, Mapping):
        raise GvisorLaunchError(f"{tool} runtime probe returned a non-object payload.")

    if tool == "podman":
        rt_name = _podman_oci_field(parsed, "name", "Name")
        if not isinstance(rt_name, str) or rt_name.strip() != runtime:
            raise GvisorLaunchError(f"'{runtime}' is not a registered {tool} runtime.")
        _validate_runtime_path(
            _podman_oci_field(parsed, "path", "Path"), tool=tool, runtime=runtime
        )
        rt_ver = _podman_oci_field(parsed, "version", "Version")
        if not isinstance(rt_ver, str) or not rt_ver.lstrip().startswith("runsc"):
            raise GvisorLaunchError(
                f"podman runtime '{runtime}' Version does not identify as runsc."
            )
        return

    runtimes = parsed.get("runtimes")
    if not isinstance(runtimes, Mapping) or runtime not in runtimes:
        raise GvisorLaunchError(f"'{runtime}' is not a registered {tool} runtime.")
    entry = runtimes[runtime]
    if not isinstance(entry, Mapping):
        raise GvisorLaunchError(f"docker runtime '{runtime}' metadata must be an object.")
    _validate_runtime_path(entry.get("path"), tool=tool, runtime=runtime)
    _validate_docker_runtime_args(entry.get("runtimeArgs"), runtime=runtime)

    sec_opts = parsed.get("securityOptions")
    if sec_opts is not None:
        if not isinstance(sec_opts, list) or not all(isinstance(s, str) for s in sec_opts):
            raise GvisorLaunchError("docker SecurityOptions must be a list of strings or null.")
        for opt in sec_opts:
            norm = opt.strip().lower()
            if norm == "name=rootless" or norm.startswith("name=rootless,"):
                raise GvisorLaunchError(
                    "Rootless Docker is not supported for hardened gVisor because host "
                    "cgroup v2 limits are not verified; use rootful Docker or rootless "
                    "Podman with systemd-run."
                )


def podman_rootless_probe_argv(tool: str = "podman") -> list[str]:
    """Returns the argv probing whether Podman is running rootless."""
    if tool != "podman":
        raise GvisorLaunchError("podman_rootless_probe_argv requires tool='podman'.")
    return [tool, "info", "--format", "{{.Host.Security.Rootless}}"]


def parse_podman_rootless(raw: str | bytes) -> bool:
    """Parses ``podman info --format '{{.Host.Security.Rootless}}'`` fail-closed."""
    err = "Podman rootless probe returned invalid output; expected 'true' or 'false'."
    val = _decode_ascii_text(raw, err).strip()
    if val == "true":
        return True
    if val == "false":
        return False
    raise GvisorLaunchError(err)


def probe_podman_rootless(tool: str = "podman", *, timeout: float = 10.0) -> bool:
    """Returns ``True`` iff ``tool == 'podman'`` and Podman reports rootless mode."""
    _validate_tool(tool)
    if tool != "podman":
        return False
    res = run_bounded_subprocess(
        podman_rootless_probe_argv(tool),
        timeout=timeout,
        max_stdout_bytes=_MAX_STDERR_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
        kill_on_stdout_overflow=True,
        mock_text=True,
    )
    if res.timed_out:
        raise GvisorLaunchError(f"Podman rootless probe timed out after {timeout}s.")
    if res.stdout_overflowed or res.returncode != 0:
        raise GvisorLaunchError(
            f"Podman rootless probe failed (rc={res.returncode})."
        )
    return parse_podman_rootless(res.stdout)


def require_systemd_run() -> None:
    """Fails closed unless ``systemd-run`` is available on ``PATH``."""
    if shutil.which("systemd-run") is None:
        raise GvisorLaunchError(
            "Rootless Podman with gVisor requires 'systemd-run' on PATH to enforce "
            "host cgroup v2 limits; refusing to pass --runtime-flag=ignore-cgroups."
        )


def parse_container_pid(raw: str | bytes) -> int:
    """Parses a positive container ``State.Pid`` returned by ``container inspect``."""
    val = _decode_ascii_text(
        raw, "Container inspect did not return a valid State.Pid."
    ).strip()
    if not _PID_RE.fullmatch(val):
        raise GvisorLaunchError("Container inspect did not return a valid positive State.Pid.")
    return int(val)


def rootless_podman_scope_unit(container_id: str) -> str:
    """Returns the transient systemd user scope unit base name for ``container_id``."""
    if not isinstance(container_id, str) or not _CONTAINER_ID_RE.fullmatch(container_id):
        raise GvisorLaunchError("Invalid container ID for systemd scope unit.")
    return f"mantis-wh-{container_id[:16]}"


def _open_dir_nofollow(root: Path, parts: Sequence[str], *, label: str) -> int:
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        cur_fd = os.open(os.fspath(root), dir_flags)
    except OSError as exc:
        raise GvisorLaunchError(
            f"Cannot open {label} root without following symlinks: {exc.strerror or exc}."
        ) from None
    for part in parts:
        if not part or part in (".", "..") or "/" in part or "\x00" in part:
            os.close(cur_fd)
            raise GvisorLaunchError(f"Invalid path component in {label}.")
        try:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
        except OSError as exc:
            os.close(cur_fd)
            raise GvisorLaunchError(
                f"Cannot open {label} directory without following symlinks: {exc.strerror or exc}."
            ) from None
        os.close(cur_fd)
        cur_fd = next_fd
    return cur_fd


def _read_small_file_nofollow(
    dir_fd: int,
    name: str,
    *,
    label: str,
    max_bytes: int = _MAX_CGROUP_FILE_BYTES,
) -> str:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise GvisorLaunchError(
            f"Cannot read {label} without following symlinks: {exc.strerror or exc}."
        ) from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GvisorLaunchError(f"{label} is not a regular file.")
        buf = bytearray()
        while True:
            chunk = os.read(fd, max_bytes + 1 - len(buf))
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_bytes:
                raise GvisorLaunchError(f"{label} exceeded {max_bytes} bytes.")
    except OSError as exc:
        raise GvisorLaunchError(f"Failed reading {label}: {exc.strerror or exc}.") from None
    finally:
        os.close(fd)
    try:
        return bytes(buf).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise GvisorLaunchError(f"{label} is not valid UTF-8.") from None


def _parse_cgroup_uint(raw: str, *, label: str) -> int:
    val = raw.strip()
    if not _UINT_RE.fullmatch(val):
        raise GvisorLaunchError(f"Host cgroup {label} is not an unsigned integer.")
    return int(val)


def _read_cgroup_v2_scope_parts(pid: int, proc_root: Path, expected_leaf: str) -> list[str]:
    pid_fd = _open_dir_nofollow(proc_root, (str(pid),), label=f"/proc/{pid}")
    try:
        cgroup_text = _read_small_file_nofollow(pid_fd, "cgroup", label=f"/proc/{pid}/cgroup")
    finally:
        os.close(pid_fd)

    v2_lines = [line for line in cgroup_text.splitlines() if line.startswith("0::")]
    if len(v2_lines) != 1:
        raise GvisorLaunchError(
            f"/proc/{pid}/cgroup must contain exactly one cgroup v2 '0::' entry."
        )
    rel = v2_lines[0][3:]
    if not rel.startswith("/") or rel.endswith("/") or "\x00" in rel:
        raise GvisorLaunchError(f"/proc/{pid}/cgroup contains an invalid cgroup v2 path.")
    parts = rel[1:].split("/")
    if any(not part or part in (".", "..") for part in parts):
        raise GvisorLaunchError(f"/proc/{pid}/cgroup contains a disallowed path segment.")
    if parts[-1] != expected_leaf:
        raise GvisorLaunchError(
            f"Rootless Podman PID {pid} is not in expected host scope '{expected_leaf}'."
        )
    return parts


def verify_rootless_podman_cgroup(
    pid: int,
    *,
    expected_unit: str,
    resources: HardenedResources,
    proc_root: Path | str = Path("/proc"),
    cgroup_root: Path | str = Path("/sys/fs/cgroup"),
) -> None:
    """Verifies that ``pid`` lives in ``expected_unit.scope`` with exact cgroup v2 caps.

    Rejects missing/remote PIDs, ``..``/empty segments, and symlinks at every
    path component via ``dir_fd`` + ``O_NOFOLLOW``.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise GvisorLaunchError("Rootless Podman State.Pid must be a positive integer.")
    if (
        not isinstance(expected_unit, str)
        or not _SCOPE_UNIT_RE.fullmatch(expected_unit)
        or ".." in expected_unit
        or expected_unit.endswith(".scope")
    ):
        raise GvisorLaunchError("Invalid expected systemd scope unit name.")
    checked = validate_hardened_resources(
        memory=resources.memory_mib,
        cpus=resources.cpus,
        pids_limit=resources.pids_limit,
    )

    expected_leaf = f"{expected_unit}.scope"
    parts = _read_cgroup_v2_scope_parts(pid, Path(proc_root), expected_leaf)

    expected_mem = checked.memory_mib * _MIB
    expected_pct = _cpu_quota_percent(checked.cpus)
    scope_fd = _open_dir_nofollow(Path(cgroup_root), parts, label=f"cgroup scope {expected_leaf}")
    try:
        mem_max = _parse_cgroup_uint(
            _read_small_file_nofollow(scope_fd, "memory.max", label="memory.max"),
            label="memory.max",
        )
        swap_max = _parse_cgroup_uint(
            _read_small_file_nofollow(scope_fd, "memory.swap.max", label="memory.swap.max"),
            label="memory.swap.max",
        )
        pids_max = _parse_cgroup_uint(
            _read_small_file_nofollow(scope_fd, "pids.max", label="pids.max"),
            label="pids.max",
        )
        cpu_raw = _read_small_file_nofollow(scope_fd, "cpu.max", label="cpu.max")
    finally:
        os.close(scope_fd)

    if mem_max != expected_mem:
        raise GvisorLaunchError(
            f"Host cgroup memory.max mismatch: got {mem_max}, expected {expected_mem}."
        )
    if swap_max != 0:
        raise GvisorLaunchError(
            f"Host cgroup memory.swap.max mismatch: got {swap_max}, expected 0."
        )
    if pids_max != checked.pids_limit:
        raise GvisorLaunchError(
            f"Host cgroup pids.max mismatch: got {pids_max}, expected {checked.pids_limit}."
        )
    cpu_fields = cpu_raw.strip().split()
    if len(cpu_fields) != 2 or not all(_UINT_RE.fullmatch(tok) for tok in cpu_fields):
        raise GvisorLaunchError("Host cgroup cpu.max must be '<quota> <period>' integers.")
    quota = int(cpu_fields[0])
    period = int(cpu_fields[1])
    if quota <= 0 or period <= 0 or quota * 100 != expected_pct * period:
        raise GvisorLaunchError(
            f"Host cgroup cpu.max ({quota} {period}) does not match CPUQuota={expected_pct}%."
        )
