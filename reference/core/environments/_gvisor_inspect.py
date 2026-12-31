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

"""ADK-free image/container inspect and ``/proc/mounts`` validation for gVisor.

Raw ``image inspect`` / ``container inspect`` JSON and environment variable
values are never logged or embedded in raised exceptions.
"""

from __future__ import annotations

from typing import Any, Iterator, Mapping, Optional, Sequence

from core.llm_gateway import strip_terminal_control

from ._gvisor_policy import (
    ALLOWED_GVISOR_RUNTIMES,
    ARCH_TO_MUSL_TRIPLE,
    CLEARED_PROXY_VARS,
    GvisorLaunchError,
    HARDENED_SHM_SIZE_BYTES,
    HardenedResources,
    ImageInfo,
    MAX_CONTAINER_LIFETIME_SECONDS,
    NO_PROXY_VALUE,
    OWNER_LABEL_KEY,
    _BARE_HEX64_RE,
    _CONTAINER_ID_RE,
    _IMAGE_ID_RE,
    _MAX_INSPECT_BYTES,
    _MAX_STDERR_BYTES,
    _MIB,
    _NO_PROXY_KEYS,
    _owner_token_matches,
    _split_env_entry,
    _validate_container_name,
    _validate_owner_token,
    _validate_tool,
    filter_image_env,
    is_denied_cred_env_key,
    parse_single_inspect_json,
    validate_hardened_resources,
)
from ._subprocess import run_bounded_subprocess

_ENGINE_ALLOWED_ENV_KEYS: frozenset[str] = frozenset({"HOSTNAME", "container"})
_DENIED_SECURITY_OPTS: frozenset[str] = frozenset({
    "no-new-privileges=false",
    "no-new-privileges:false",
    "seccomp=unconfined",
    "seccomp:unconfined",
})
_PSEUDO_PROC_MOUNT_FSTYPES: frozenset[str] = frozenset({
    "proc", "sysfs", "dev", "devpts", "devtmpfs", "mqueue", "cgroup", "cgroup2",
})
_PSEUDO_PROC_MOUNT_ROOTS: tuple[str, ...] = ("/proc", "/sys", "/dev")
_ALLOWED_NON_PSEUDO_MOUNTS: frozenset[str] = frozenset({
    "/",
    "/etc/hosts",
    "/etc/hostname",
    "/etc/resolv.conf",
    "/run/.containerenv",
    "/.dockerenv",
})
_BASE_TMPFS_DESTS: frozenset[str] = frozenset({"/target", "/state", "/tmp", "/out"})
_HARNESS_TMPFS_DESTS: frozenset[str] = frozenset({"/in", "/run/mantis"})
_PODMAN_EXTRA_TMPFS_DESTS: frozenset[str] = frozenset({"/dev/shm"})
# gVisor omits `nodev` from /proc/mounts on both Docker and Podman
# (gVisor.dev/issue/3186); `nodev` is verified in HostConfig.Tmpfs at inspect
# time and CAP_MKNOD is dropped.
_BASE_PROC_MOUNT_OPTS: dict[str, frozenset[str]] = {
    "/target": frozenset({"rw", "nosuid"}),
    "/state": frozenset({"rw", "nosuid"}),
    "/tmp": frozenset({"rw", "nosuid", "noexec"}),
    "/out": frozenset({"rw", "nosuid"}),
    "/dev/shm": frozenset({"rw", "nosuid", "noexec"}),
}
_HARNESS_PROC_MOUNT_OPTS: dict[str, frozenset[str]] = {
    "/in": frozenset({"rw", "nosuid", "noexec"}),
    "/run/mantis": frozenset({"rw", "nosuid"}),
}


def _normalize_image_id(raw_id: Any, *, tool: str, label: str = "Image inspect Id") -> str:
    if not isinstance(raw_id, str):
        raise GvisorLaunchError(f"{label} is missing or not a string.")
    if _IMAGE_ID_RE.fullmatch(raw_id):
        return raw_id
    # Podman inspect omits the `sha256:` prefix on its 64-hex image Id.
    if tool == "podman" and _BARE_HEX64_RE.fullmatch(raw_id):
        return f"sha256:{raw_id}"
    raise GvisorLaunchError(f"{label} is not a pinned sha256 digest.")


def inspect_and_validate_image(tool: str, image: str, *, timeout: float = 10.0) -> ImageInfo:
    """Inspects a local image, rejects ``Volumes``/denied env, and returns pinned ``ImageInfo``."""
    _validate_tool(tool)
    if not isinstance(image, str) or not image.strip() or "\x00" in image or image.startswith("-"):
        raise GvisorLaunchError("Invalid image reference.")
    safe_image = strip_terminal_control(image)

    res = run_bounded_subprocess(
        [tool, "image", "inspect", image],
        timeout=timeout,
        max_stdout_bytes=_MAX_INSPECT_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
        kill_on_stdout_overflow=True,
        mock_text=True,
    )
    if res.timed_out:
        raise GvisorLaunchError(f"{tool} image inspect timed out for '{safe_image}'.")
    if res.stdout_overflowed:
        raise GvisorLaunchError(f"{tool} image inspect output exceeded size cap for '{safe_image}'.")
    if res.returncode != 0:
        raise GvisorLaunchError(
            f"{tool} image inspect failed for '{safe_image}' (rc={res.returncode})."
        )

    obj = parse_single_inspect_json(res.stdout, label=f"{tool} image inspect")
    image_id = _normalize_image_id(obj.get("Id"), tool=tool)

    arch = obj.get("Architecture")
    if not isinstance(arch, str) or arch not in ARCH_TO_MUSL_TRIPLE:
        shown_arch = strip_terminal_control(str(arch))[:32]
        raise GvisorLaunchError(f"Unsupported container image architecture: '{shown_arch}'.")

    cfg = obj.get("Config")
    if not isinstance(cfg, Mapping):
        raise GvisorLaunchError("Image inspect is missing a valid Config object.")

    volumes = cfg.get("Volumes")
    if volumes is not None and (not isinstance(volumes, Mapping) or len(volumes) > 0):
        raise GvisorLaunchError("Image declares Config.Volumes, which is forbidden.")

    raw_env_obj = cfg.get("Env")
    if raw_env_obj is None:
        raw_env_list: list[Any] = []
    elif isinstance(raw_env_obj, list):
        raw_env_list = raw_env_obj
    else:
        raise GvisorLaunchError("Image Config.Env must be a list or null.")

    seeded_env = filter_image_env(raw_env_list)
    raw_env = tuple(str(entry) for entry in raw_env_list)
    return ImageInfo(
        image_id=image_id,
        architecture=arch,
        raw_env=raw_env,
        seeded_env=seeded_env,
    )


def inspect_container(tool: str, container_name: str, *, timeout: float = 10.0) -> dict[str, Any]:
    """Runs ``<tool> container inspect <name>`` without ever logging raw output."""
    _validate_tool(tool)
    _validate_container_name(container_name)
    res = run_bounded_subprocess(
        [tool, "container", "inspect", container_name],
        timeout=timeout,
        max_stdout_bytes=_MAX_INSPECT_BYTES,
        max_stderr_bytes=_MAX_STDERR_BYTES,
        kill_on_stdout_overflow=True,
        mock_text=True,
    )
    if res.timed_out:
        raise GvisorLaunchError(f"{tool} container inspect timed out for '{container_name}'.")
    if res.stdout_overflowed:
        raise GvisorLaunchError(f"{tool} container inspect output exceeded size cap.")
    if res.returncode != 0:
        raise GvisorLaunchError(
            f"{tool} container inspect failed for '{container_name}' (rc={res.returncode})."
        )
    return parse_single_inspect_json(res.stdout, label=f"{tool} container inspect")


def _validate_mounts_list(mounts: Any, field_name: str) -> None:
    if mounts is None:
        return
    if not isinstance(mounts, list):
        raise GvisorLaunchError(f"Container {field_name} must be a list or null.")
    for item in mounts:
        if not isinstance(item, Mapping):
            raise GvisorLaunchError(f"Container {field_name} contains a malformed mount entry.")
        mtype = item.get("Type")
        if not isinstance(mtype, str) or not mtype.strip():
            raise GvisorLaunchError(f"Container {field_name} contains a mount without a Type.")
        norm_type = mtype.strip().lower()
        if norm_type != "tmpfs":
            safe_type = strip_terminal_control(norm_type)[:32]
            raise GvisorLaunchError(
                f"Container {field_name} contains forbidden mount type '{safe_type}'."
            )


def _iter_tmpfs_mounts(inspect_obj: Mapping[str, Any]) -> Iterator[tuple[str, Mapping[str, Any]]]:
    mounts = inspect_obj.get("Mounts")
    if not isinstance(mounts, list):
        return
    for item in mounts:
        if isinstance(item, Mapping):
            mtype = item.get("Type")
            dest = item.get("Destination")
            if isinstance(mtype, str) and mtype.strip().lower() == "tmpfs" and isinstance(dest, str):
                yield dest, item


def _collect_tmpfs_destinations(
    inspect_obj: Mapping[str, Any],
    host_cfg: Mapping[str, Any],
) -> set[str]:
    dests: set[str] = set()
    hc_tmpfs = host_cfg.get("Tmpfs")
    if hc_tmpfs is not None:
        if not isinstance(hc_tmpfs, Mapping):
            raise GvisorLaunchError("Container HostConfig.Tmpfs must be a mapping or null.")
        for key in hc_tmpfs:
            if not isinstance(key, str):
                raise GvisorLaunchError("Container HostConfig.Tmpfs keys must be strings.")
            dests.add(key)
    for dest, _ in _iter_tmpfs_mounts(inspect_obj):
        dests.add(dest)
    return dests


def _parse_tmpfs_option_tokens(raw_entries: Sequence[Any], *, label: str) -> set[str]:
    opts: set[str] = set()
    for entry in raw_entries:
        if not isinstance(entry, str):
            raise GvisorLaunchError(f"Container {label} must contain only string options.")
        for piece in entry.split(","):
            tok = piece.strip()
            if not tok or "\x00" in tok or any(ch.isspace() for ch in tok):
                raise GvisorLaunchError(
                    f"Container {label} contains an empty or malformed option."
                )
            opts.add(tok)
    return opts


def _check_tmpfs_option_set(opts: set[str], *, label: str, tool: str) -> None:
    if "dev" in opts:
        raise GvisorLaunchError(f"Container {label} must not enable 'dev'.")
    if "nodev" not in opts:
        raise GvisorLaunchError(f"Container {label} is missing required option 'nodev'.")
    # Podman omits `notmpcopyup` in inspect and appends `tmpcopyup` when
    # copy-up is enabled.
    if tool == "podman" and "tmpcopyup" in opts:
        raise GvisorLaunchError(f"Container {label} must not enable 'tmpcopyup'.")


def _validate_tmpfs_options(
    inspect_obj: Mapping[str, Any],
    host_cfg: Mapping[str, Any],
    *,
    expected_tmpfs: frozenset[str],
    tool: str,
) -> None:
    """Requires validated option evidence for every required tmpfs destination.

    Uses ``HostConfig.Tmpfs[dest]`` when present and falls back to
    ``Mounts[].Options`` (a list of option strings) otherwise, failing closed
    when option evidence is missing, empty, or malformed. Every present source
    must include ``nodev`` and must not contain ``dev`` or (on Podman)
    ``tmpcopyup``.
    """
    hc_tmpfs = host_cfg.get("Tmpfs")
    mounts_by_dest: dict[str, list[Mapping[str, Any]]] = {}
    for dest, item in _iter_tmpfs_mounts(inspect_obj):
        mounts_by_dest.setdefault(dest, []).append(item)

    for dest in sorted(expected_tmpfs):
        has_evidence = False
        if isinstance(hc_tmpfs, Mapping) and dest in hc_tmpfs:
            raw_opts = hc_tmpfs[dest]
            if not isinstance(raw_opts, str):
                raise GvisorLaunchError(
                    f"Container HostConfig.Tmpfs['{dest}'] must be an option string."
                )
            hc_label = f"HostConfig.Tmpfs['{dest}']"
            hc_opts = _parse_tmpfs_option_tokens((raw_opts,), label=hc_label)
            _check_tmpfs_option_set(hc_opts, label=hc_label, tool=tool)
            has_evidence = True

        has_hc = has_evidence
        for item in mounts_by_dest.get(dest, ()):
            raw_mount_opts = item.get("Options")
            if raw_mount_opts is None:
                if not has_hc:
                    raise GvisorLaunchError(
                        f"Container tmpfs mount '{dest}' is missing option evidence "
                        "in HostConfig.Tmpfs and Mounts[].Options."
                    )
                continue
            m_label = f"Mounts[].Options for '{dest}'"
            if not isinstance(raw_mount_opts, list):
                raise GvisorLaunchError(f"Container {m_label} must be a list of strings.")
            m_opts = _parse_tmpfs_option_tokens(raw_mount_opts, label=m_label)
            _check_tmpfs_option_set(m_opts, label=m_label, tool=tool)
            has_evidence = True

        if not has_evidence:
            raise GvisorLaunchError(
                f"Container tmpfs mount '{dest}' is missing option evidence."
            )


def _is_allowed_proc_mount(
    mnt: str,
    fstype: str,
    expected_tmpfs: Mapping[str, frozenset[str]],
) -> bool:
    if not mnt.startswith("/") or ".." in mnt.split("/"):
        return False
    if fstype == "tmpfs":
        return (
            mnt in expected_tmpfs
            or mnt in ("/dev", "/sys/fs/cgroup")
            or mnt.startswith("/proc/")
            or mnt.startswith("/sys/")
        )
    if fstype in _PSEUDO_PROC_MOUNT_FSTYPES:
        return any(
            mnt == root or mnt.startswith(f"{root}/")
            for root in _PSEUDO_PROC_MOUNT_ROOTS
        )
    return mnt in _ALLOWED_NON_PSEUDO_MOUNTS


def validate_proc_mounts(mounts_text: str, *, include_harness_mounts: bool) -> None:
    """Verifies ``/`` is ``ro``, allowlists every mount, and checks required ``tmpfs``."""
    expected = dict(_BASE_PROC_MOUNT_OPTS)
    if include_harness_mounts:
        expected.update(_HARNESS_PROC_MOUNT_OPTS)
    seen: dict[str, tuple[str, set[str]]] = {}
    for line in mounts_text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) < 4:
            raise GvisorLaunchError("Malformed line in /proc/mounts.")
        mnt, fstype, opts = parts[1], parts[2], set(parts[3].split(","))
        if not _is_allowed_proc_mount(mnt, fstype, expected):
            safe_mnt = strip_terminal_control(mnt)[:128]
            safe_fs = strip_terminal_control(fstype)[:32]
            raise GvisorLaunchError(
                f"Unexpected mount in /proc/mounts: '{safe_mnt}' (type '{safe_fs}')."
            )
        # Keep the last entry for a mount point to match Linux mount stacking.
        seen[mnt] = (fstype, opts)
    root_entry = seen.get("/")
    if root_entry is None:
        raise GvisorLaunchError("Missing root mount '/' in /proc/mounts.")
    if "ro" not in root_entry[1] or "rw" in root_entry[1]:
        raise GvisorLaunchError("Root mount '/' in /proc/mounts must be read-only ('ro').")
    for mnt, req_opts in sorted(expected.items()):
        entry = seen.get(mnt)
        if entry is None:
            raise GvisorLaunchError(f"Missing active tmpfs mount in /proc/mounts: '{mnt}'.")
        fstype, opts = entry
        if fstype != "tmpfs":
            safe_fs = strip_terminal_control(fstype)[:32]
            raise GvisorLaunchError(
                f"Mount '{mnt}' in /proc/mounts has type '{safe_fs}', expected 'tmpfs'."
            )
        missing = sorted(req_opts - opts)
        if missing:
            raise GvisorLaunchError(
                f"Mount '{mnt}' in /proc/mounts is missing required option(s): {missing}."
            )


def _normalize_cap(raw: Any, field_name: str) -> str:
    if not isinstance(raw, str):
        raise GvisorLaunchError(f"Container HostConfig.{field_name} must contain strings.")
    cap = raw.strip().upper()
    if cap.startswith("CAP_"):
        cap = cap[4:]
    if not cap:
        raise GvisorLaunchError(f"Container HostConfig.{field_name} contains an empty capability.")
    return cap


def _validate_inspect_identity_and_runtime(
    inspect_obj: Mapping[str, Any],
    host_cfg: Mapping[str, Any],
    cfg: Mapping[str, Any],
    *,
    tool: str,
    expected_runtime: str,
    image_info: ImageInfo,
    expected_owner_token: Optional[str],
    expected_container_id: Optional[str],
) -> None:
    if expected_container_id is not None:
        actual_id = inspect_obj.get("Id")
        if not isinstance(actual_id, str) or actual_id != expected_container_id:
            raise GvisorLaunchError("Container inspect Id does not match created container ID.")

    actual_image = _normalize_image_id(
        inspect_obj.get("Image"), tool=tool, label="Container inspect Image"
    )
    if actual_image != image_info.image_id:
        raise GvisorLaunchError("Container Image does not match pinned image ID.")

    if expected_owner_token is not None:
        labels = cfg.get("Labels")
        got_owner = labels.get(OWNER_LABEL_KEY) if isinstance(labels, Mapping) else None
        if not _owner_token_matches(got_owner, expected_owner_token):
            raise GvisorLaunchError("Container ownership label mismatch.")

    if tool == "podman":
        # Podman reports the OCI runtime in OCIRuntime and commonly sets
        # HostConfig.Runtime to "oci" (libpod's runtime class).
        oci_rt = inspect_obj.get("OCIRuntime")
        actual_runtime = (
            oci_rt if (oci_rt is not None and oci_rt != "") else host_cfg.get("Runtime")
        )
    else:
        actual_runtime = host_cfg.get("Runtime")

    if not isinstance(actual_runtime, str) or actual_runtime != expected_runtime:
        raise GvisorLaunchError("Container runtime does not match expected gVisor runtime.")


def _validate_inspect_privileges(
    host_cfg: Mapping[str, Any],
    cfg: Mapping[str, Any],
    *,
    tool: str,
) -> None:
    priv = host_cfg.get("Privileged")
    if priv is not None and priv is not False:
        raise GvisorLaunchError("Container HostConfig.Privileged must be false.")
    init = host_cfg.get("Init")
    if init is not None and init is not False:
        raise GvisorLaunchError("Container HostConfig.Init must be false.")
    for key in ("Devices", "DeviceRequests"):
        val = host_cfg.get(key)
        if val is not None and (not isinstance(val, list) or len(val) > 0):
            raise GvisorLaunchError(f"Container HostConfig.{key} must be empty.")
    for key in ("PidMode", "UTSMode"):
        mode = host_cfg.get(key)
        if mode is not None and (not isinstance(mode, str) or mode not in ("", "private")):
            raise GvisorLaunchError(f"Container HostConfig.{key} must be private.")
    ipc_mode = host_cfg.get("IpcMode")
    if ipc_mode is not None and (
        not isinstance(ipc_mode, str) or ipc_mode not in ("", "private", "none")
    ):
        raise GvisorLaunchError("Container HostConfig.IpcMode must be private or none.")
    if cfg.get("User") != "0:0":
        raise GvisorLaunchError("Container Config.User must be '0:0'.")

    cap_add = host_cfg.get("CapAdd")
    if cap_add is not None:
        if not isinstance(cap_add, list):
            raise GvisorLaunchError("Container HostConfig.CapAdd must be a list or null.")
        allowed_caps = {"CHOWN"} if tool == "podman" else set()
        for raw_cap in cap_add:
            cap = _normalize_cap(raw_cap, "CapAdd")
            if cap not in allowed_caps:
                raise GvisorLaunchError(
                    f"Container HostConfig.CapAdd contains disallowed capability '{strip_terminal_control(cap)[:32]}'."
                )

    cap_drop = host_cfg.get("CapDrop")
    if cap_drop is not None:
        if not isinstance(cap_drop, list):
            raise GvisorLaunchError("Container HostConfig.CapDrop must be a list or null.")
        if tool == "docker":
            dropped = {_normalize_cap(raw_cap, "CapDrop") for raw_cap in cap_drop}
            if "ALL" not in dropped:
                raise GvisorLaunchError("Container HostConfig.CapDrop must include 'ALL'.")

    sec_opt = host_cfg.get("SecurityOpt")
    if sec_opt is not None:
        if not isinstance(sec_opt, list) or not all(isinstance(s, str) for s in sec_opt):
            raise GvisorLaunchError("Container HostConfig.SecurityOpt must be a list of strings or null.")
        for raw_opt in sec_opt:
            norm = raw_opt.strip().lower()
            if norm in _DENIED_SECURITY_OPTS:
                raise GvisorLaunchError(
                    f"Container HostConfig.SecurityOpt contains disallowed option '{norm}'."
                )


def _require_int_field(mapping: Mapping[str, Any], key: str) -> int:
    val = mapping.get(key)
    if isinstance(val, bool) or not isinstance(val, int):
        raise GvisorLaunchError(f"Container HostConfig.{key} must be an integer.")
    return val


def _validate_inspect_resources(
    host_cfg: Mapping[str, Any],
    expected_resources: Optional[HardenedResources],
) -> None:
    mem_bytes = _require_int_field(host_cfg, "Memory")
    swap_bytes = _require_int_field(host_cfg, "MemorySwap")
    shm_bytes = _require_int_field(host_cfg, "ShmSize")
    pids_limit = _require_int_field(host_cfg, "PidsLimit")
    if shm_bytes != HARDENED_SHM_SIZE_BYTES:
        raise GvisorLaunchError("Container HostConfig.ShmSize does not match 64 MiB.")
    if expected_resources is not None:
        checked_res = validate_hardened_resources(
            memory=expected_resources.memory_mib,
            cpus=expected_resources.cpus,
            pids_limit=expected_resources.pids_limit,
        )
        expected_mem = checked_res.memory_mib * _MIB
        if mem_bytes != expected_mem:
            raise GvisorLaunchError("Container HostConfig.Memory does not match expected limit.")
        if swap_bytes != expected_mem:
            raise GvisorLaunchError("Container HostConfig.MemorySwap must equal expected Memory.")
        if pids_limit != checked_res.pids_limit:
            raise GvisorLaunchError("Container HostConfig.PidsLimit does not match expected limit.")
        return
    if mem_bytes <= 0:
        raise GvisorLaunchError("Container HostConfig.Memory must be positive.")
    if swap_bytes != mem_bytes:
        raise GvisorLaunchError("Container HostConfig.MemorySwap must equal Memory.")
    if pids_limit <= 0:
        raise GvisorLaunchError("Container HostConfig.PidsLimit must be positive.")


def _validate_inspect_mounts(
    inspect_obj: Mapping[str, Any],
    host_cfg: Mapping[str, Any],
    cfg: Mapping[str, Any],
    *,
    tool: str,
    include_harness_mounts: Optional[bool],
) -> None:
    volumes = cfg.get("Volumes")
    if volumes is not None and (not isinstance(volumes, Mapping) or len(volumes) > 0):
        raise GvisorLaunchError("Container declares Config.Volumes, which is forbidden.")

    binds = host_cfg.get("Binds")
    if binds is not None and (not isinstance(binds, list) or len(binds) > 0):
        raise GvisorLaunchError("Container HostConfig.Binds must be empty.")

    _validate_mounts_list(inspect_obj.get("Mounts"), "Mounts")
    _validate_mounts_list(host_cfg.get("Mounts"), "HostConfig.Mounts")

    actual_tmpfs = _collect_tmpfs_destinations(inspect_obj, host_cfg)
    expected_tmpfs = (
        _BASE_TMPFS_DESTS | _HARNESS_TMPFS_DESTS
        if include_harness_mounts
        else _BASE_TMPFS_DESTS
    )
    if tool == "podman":
        expected_tmpfs = expected_tmpfs | _PODMAN_EXTRA_TMPFS_DESTS
    allowed_tmpfs = (
        expected_tmpfs
        if include_harness_mounts is not None
        else expected_tmpfs | _HARNESS_TMPFS_DESTS
    )
    hc_mounts = host_cfg.get("Mounts")
    if isinstance(hc_mounts, list):
        for item in hc_mounts:
            dest = item.get("Target") if "Target" in item else item.get("Destination")
            if not isinstance(dest, str) or dest not in allowed_tmpfs:
                raise GvisorLaunchError(
                    "Container HostConfig.Mounts contains an unexpected tmpfs mount."
                )
            if item.get("TmpfsOptions") is not None:
                raise GvisorLaunchError(
                    f"Container HostConfig.Mounts for '{dest}' must not set TmpfsOptions."
                )
            raw_hc_m_opts = item.get("Options")
            if raw_hc_m_opts is not None:
                m_label = f"HostConfig.Mounts[].Options for '{dest}'"
                if not isinstance(raw_hc_m_opts, list):
                    raise GvisorLaunchError(f"Container {m_label} must be a list of strings.")
                _check_tmpfs_option_set(
                    _parse_tmpfs_option_tokens(raw_hc_m_opts, label=m_label),
                    label=m_label,
                    tool=tool,
                )
    missing_tmpfs = sorted(expected_tmpfs - actual_tmpfs)
    if missing_tmpfs:
        raise GvisorLaunchError(
            f"Container is missing required tmpfs mount(s): {missing_tmpfs}."
        )
    if include_harness_mounts is False:
        unexpected_tmpfs = sorted(actual_tmpfs & _HARNESS_TMPFS_DESTS)
        if unexpected_tmpfs:
            raise GvisorLaunchError(
                f"Replay container must not mount harness-only tmpfs: {unexpected_tmpfs}."
            )
    _validate_tmpfs_options(inspect_obj, host_cfg, expected_tmpfs=expected_tmpfs, tool=tool)


def _validate_inspect_command_and_healthcheck(cfg: Mapping[str, Any], *, tool: str) -> None:
    healthcheck = cfg.get("Healthcheck")
    if healthcheck is not None:
        if not isinstance(healthcheck, Mapping):
            raise GvisorLaunchError("Container Config.Healthcheck must be a mapping or null.")
        hc_test = healthcheck.get("Test")
        if hc_test is not None and (not isinstance(hc_test, list) or hc_test not in ([], ["NONE"])):
            raise GvisorLaunchError("Container Config.Healthcheck must be disabled.")

    entrypoint = cfg.get("Entrypoint")
    if tool == "podman" and isinstance(entrypoint, str):
        entrypoint = [entrypoint]
    if not isinstance(entrypoint, list) or entrypoint != ["/bin/sleep"]:
        raise GvisorLaunchError("Container Config.Entrypoint must be ['/bin/sleep'].")

    cmd = cfg.get("Cmd")
    expected_cmd = [str(MAX_CONTAINER_LIFETIME_SECONDS)]
    if not isinstance(cmd, list) or cmd != expected_cmd:
        raise GvisorLaunchError(f"Container Config.Cmd must be {expected_cmd!r}.")


def _validate_inspect_env(cfg: Mapping[str, Any], image_info: ImageInfo) -> None:
    env_obj = cfg.get("Env")
    if env_obj is None:
        env_list: list[Any] = []
    elif isinstance(env_obj, list):
        env_list = env_obj
    else:
        raise GvisorLaunchError("Container Config.Env must be a list or null.")

    allowed_overrides = {f"{var}=" for var in CLEARED_PROXY_VARS} | {
        f"NO_PROXY={NO_PROXY_VALUE}",
        f"no_proxy={NO_PROXY_VALUE}",
    }
    allowed_image_env = set(image_info.raw_env)

    for entry in env_list:
        key, val = _split_env_entry(entry, "Container Config.Env")
        if is_denied_cred_env_key(key):
            raise GvisorLaunchError(
                f"Container Config.Env contains denied credential variable '{key}'."
            )
        if key.upper().endswith("_PROXY"):
            if key in _NO_PROXY_KEYS:
                if val != NO_PROXY_VALUE:
                    raise GvisorLaunchError(
                        f"Container Config.Env has unexpected value for '{key}'."
                    )
            elif val != "":
                raise GvisorLaunchError(
                    f"Container Config.Env contains non-empty proxy variable '{key}'."
                )
        if (
            entry not in allowed_overrides
            and entry not in allowed_image_env
            and key not in _ENGINE_ALLOWED_ENV_KEYS
        ):
            raise GvisorLaunchError(
                f"Container Config.Env contains unexpected variable '{key}'."
            )


def validate_container_inspect(
    inspect_obj: Mapping[str, Any],
    *,
    tool: str,
    expected_runtime: str,
    image_info: ImageInfo,
    expected_resources: Optional[HardenedResources] = None,
    include_harness_mounts: Optional[bool] = None,
    expected_owner_token: Optional[str] = None,
    expected_container_id: Optional[str] = None,
) -> None:
    """Validates a pre-start container inspect object without logging or echoing it."""
    _validate_tool(tool)
    if expected_runtime not in ALLOWED_GVISOR_RUNTIMES:
        raise GvisorLaunchError("Expected runtime is not an allowed gVisor runtime.")
    if expected_owner_token is not None:
        _validate_owner_token(expected_owner_token)
    if expected_container_id is not None and (
        not isinstance(expected_container_id, str)
        or not _CONTAINER_ID_RE.fullmatch(expected_container_id)
    ):
        raise GvisorLaunchError("Expected container ID is invalid.")
    if not isinstance(inspect_obj, Mapping):
        raise GvisorLaunchError("Container inspect payload must be a mapping.")

    host_cfg = inspect_obj.get("HostConfig")
    if not isinstance(host_cfg, Mapping):
        raise GvisorLaunchError("Container inspect is missing HostConfig.")
    cfg = inspect_obj.get("Config")
    if not isinstance(cfg, Mapping):
        raise GvisorLaunchError("Container inspect is missing Config.")

    _validate_inspect_identity_and_runtime(
        inspect_obj,
        host_cfg,
        cfg,
        tool=tool,
        expected_runtime=expected_runtime,
        image_info=image_info,
        expected_owner_token=expected_owner_token,
        expected_container_id=expected_container_id,
    )
    if host_cfg.get("NetworkMode") != "none":
        raise GvisorLaunchError("Container HostConfig.NetworkMode must be 'none'.")
    if host_cfg.get("ReadonlyRootfs") is not True:
        raise GvisorLaunchError("Container HostConfig.ReadonlyRootfs must be true.")
    _validate_inspect_privileges(host_cfg, cfg, tool=tool)
    _validate_inspect_resources(host_cfg, expected_resources)
    _validate_inspect_mounts(
        inspect_obj,
        host_cfg,
        cfg,
        tool=tool,
        include_harness_mounts=include_harness_mounts,
    )
    _validate_inspect_command_and_healthcheck(cfg, tool=tool)
    _validate_inspect_env(cfg, image_info)
