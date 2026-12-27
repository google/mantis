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

"""ADK-free hardened gVisor policy constants, types, and shared validators.

Leaf module shared by the gVisor runtime, inspect, and launch modules. Raw
inspect JSON and environment variable values are never logged or embedded in
raised exceptions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from decimal import Decimal
import hmac
import json
import math
from pathlib import Path
import re
import secrets
from typing import Any, Optional, Sequence

from core.llm_gateway import strip_terminal_control

MAX_CONTAINER_LIFETIME_SECONDS: int = 6 * 3600
ALLOWED_GVISOR_RUNTIMES: frozenset[str] = frozenset({
    "runsc", "runsc-kvm", "runsc-systrap", "runsc-ptrace", "gvisor",
})
DEFAULT_HARDENED_MEMORY_MIB: int = 6144
DEFAULT_HARDENED_CPUS: float = 2.0
DEFAULT_HARDENED_PIDS_LIMIT: int = 512
NO_PROXY_VALUE: str = "127.0.0.1,localhost"
CLEARED_PROXY_VARS: tuple[str, ...] = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "ftp_proxy",
)
ARCH_TO_MUSL_TRIPLE: dict[str, str] = {
    "amd64": "x86_64-unknown-linux-musl",
    "arm64": "aarch64-unknown-linux-musl",
}
OWNER_LABEL_KEY: str = "io.mantis.sandbox.owner"
HARDENED_SHM_SIZE_BYTES: int = 64 * 1024 * 1024
DUMMY_PROXY_API_KEY: str = "mantis-proxy-unused"

_DEFAULT_PATH: str = "/usr/local/bin:/usr/bin:/bin"
_DEFAULT_LANG: str = "C.UTF-8"

CONTROL_EXEC_ENV: dict[str, str] = {
    "PATH": _DEFAULT_PATH,
    "HOME": "/",
    "TMPDIR": "/tmp",
    "LANG": _DEFAULT_LANG,
}

PODMAN_CHOWN_SCRIPT: str = (
    "set -e; "
    "command -v chown >/dev/null 2>&1 || exit 1; "
    "chown -h 1000:1000 /target /state /out || exit 1"
)
# Pure POSIX sh pre-guest checks (no `&&` under `set -e`).
GVISOR_VERSION_CHECK_SH: str = (
    "_mv=$(cat /proc/version) || exit 1; "
    'case "$_mv" in '
    '*-gvisor*|*"#1 SMP Sun Jan 10 15:06:54 PST 2016"*) ;; '
    '*) echo "not a gVisor kernel" >&2; exit 1 ;; '
    "esac; "
)
# Reads _allow_chown ("0" or "1") from $1 before `set --` replaces positional
# args. Intentionally does not check CapBnd (Podman 5.8 keeps CAP_CHOWN in
# uid 1000's CapBnd while CapInh/CapPrm/CapEff/CapAmb stay 0).
PROC_STATUS_CHECK_SH: str = (
    '_allow_chown="${1:-0}"; '
    '_ci=""; _cp=""; _ce=""; _ca=""; _nnp=""; '
    "set -f; "
    'while IFS= read -r _ln || [ -n "$_ln" ]; do '
    'case "$_ln" in '
    'CapInh:*) set -- $_ln; test "$#" -eq 2 || exit 1; test -z "$_ci" || exit 1; _ci="$2" ;; '
    'CapPrm:*) set -- $_ln; test "$#" -eq 2 || exit 1; test -z "$_cp" || exit 1; _cp="$2" ;; '
    'CapEff:*) set -- $_ln; test "$#" -eq 2 || exit 1; test -z "$_ce" || exit 1; _ce="$2" ;; '
    'CapAmb:*) set -- $_ln; test "$#" -eq 2 || exit 1; test -z "$_ca" || exit 1; _ca="$2" ;; '
    'NoNewPrivs:*) set -- $_ln; test "$#" -eq 2 || exit 1; test -z "$_nnp" || exit 1; _nnp="$2" ;; '
    "esac; "
    "done < /proc/self/status || exit 1; "
    "set +f; "
    'test "$_nnp" = "1" || { echo "unexpected NoNewPrivs=$_nnp" >&2; exit 1; }; '
    'test "$_ci" = "0000000000000000" || { echo "unexpected CapInh=$_ci" >&2; exit 1; }; '
    'test "$_ca" = "0000000000000000" || { echo "unexpected CapAmb=$_ca" >&2; exit 1; }; '
    'for _cv in "$_cp" "$_ce"; do '
    'case "$_allow_chown:$_cv" in '
    "0:0000000000000000|1:0000000000000000|1:0000000000000001) ;; "
    '*) echo "unexpected CapPrm=$_cp CapEff=$_ce" >&2; exit 1 ;; '
    "esac; "
    "done; "
)
PROC_NET_DEV_LO_ONLY_SH: str = (
    "_ni=0; _saw_lo=0; "
    'while IFS= read -r _ln || [ -n "$_ln" ]; do '
    "_ni=$((_ni + 1)); "
    'if [ "$_ni" -le 2 ]; then continue; fi; '
    'case "$_ln" in *:*) ;; *) echo "malformed /proc/net/dev" >&2; exit 1 ;; esac; '
    '_if="${_ln%%:*}"; '
    'while :; do case "$_if" in " "*) _if="${_if# }" ;; *) break ;; esac; done; '
    'test "$_if" = "lo" || { echo "unexpected net iface: $_if" >&2; exit 1; }; '
    'test "$_saw_lo" -eq 0 || { echo "duplicate lo in /proc/net/dev" >&2; exit 1; }; '
    "_saw_lo=1; "
    "done < /proc/net/dev || exit 1; "
    'test "$_ni" -ge 3 || { echo "missing /proc/net/dev entries" >&2; exit 1; }; '
    'test "$_saw_lo" -eq 1 || { echo "missing lo in /proc/net/dev" >&2; exit 1; }; '
)

_ALLOWED_TOOLS: frozenset[str] = frozenset({"docker", "podman"})
_DENIED_CRED_PREFIXES: tuple[str, ...] = (
    "GOOGLE_",
    "GEMINI_",
    "VERTEX",
    "ANTHROPIC_",
    "OPENAI_",
)
_DENIED_CRED_SUFFIXES: tuple[str, ...] = (
    "_API_KEY",
    "_TOKEN",
    "_SECRET",
    "_PASSWORD",
)
_NO_PROXY_KEYS: frozenset[str] = frozenset({"NO_PROXY", "no_proxy"})
_IMAGE_ID_RE: re.Pattern[str] = re.compile(r"^sha256:[0-9a-f]{64}$")
_BARE_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$")
_CONTAINER_ID_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{12,64}$")
_OWNER_TOKEN_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{32}$")
_ENV_KEY_RE: re.Pattern[str] = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_CONTAINER_NAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

_MAX_INSPECT_BYTES: int = 4 * 1024 * 1024
_MAX_STDERR_BYTES: int = 65_536
_MIB: int = 1024 * 1024
_INT64_MAX: int = (1 << 63) - 1
_NANO_CPUS_PER_CPU: int = 1_000_000_000
_MIN_OCI_CPUS: float = 1e-9
_MAX_OCI_CPUS: int = _INT64_MAX // _NANO_CPUS_PER_CPU


class GvisorLaunchError(RuntimeError):
    """Raised on failed preflight, inspect gate, or cleanup (never embeds raw inspect JSON)."""


@dataclass(frozen=True)
class ImageInfo:
    image_id: str          # pinned "sha256:<64 hex>"
    architecture: str      # "amd64" or "arm64"
    raw_env: tuple[str, ...] = field(repr=False)    # never logged; used only to compare & filter
    seeded_env: dict[str, str] = field(repr=False)  # filtered image ENV + PATH/LANG/HOME/TMPDIR/NO_PROXY/no_proxy


@dataclass(frozen=True)
class ProxyBinaries:
    gatekeeper: Path
    host_bridge: Path
    guest_bridge: Path
    gatekeeper_sha256: str


@dataclass(frozen=True)
class HardenedResources:
    memory_mib: int = DEFAULT_HARDENED_MEMORY_MIB
    cpus: float = DEFAULT_HARDENED_CPUS
    pids_limit: int = DEFAULT_HARDENED_PIDS_LIMIT


def _safe_snippet(raw: bytes, limit: int = 256) -> str:
    return strip_terminal_control(raw.decode("utf-8", errors="replace")).strip()[:limit]


def _decode_ascii_text(raw: str | bytes, error_message: str) -> str:
    if isinstance(raw, bytes):
        try:
            return raw.decode("ascii")
        except UnicodeDecodeError:
            raise GvisorLaunchError(error_message) from None
    if isinstance(raw, str):
        return raw
    raise GvisorLaunchError(error_message)


def _validate_tool(tool: str) -> None:
    if tool not in _ALLOWED_TOOLS:
        raise GvisorLaunchError(
            f"Invalid container tool '{strip_terminal_control(str(tool))}'; expected 'docker' or 'podman'."
        )


def _validate_container_name(container_name: str) -> None:
    if not isinstance(container_name, str) or not _CONTAINER_NAME_RE.fullmatch(container_name):
        raise GvisorLaunchError("Invalid container name.")


def _validate_owner_token(owner_token: str) -> None:
    if not isinstance(owner_token, str) or not _OWNER_TOKEN_RE.fullmatch(owner_token):
        raise GvisorLaunchError("Invalid container ownership token; expected 32 lowercase hex chars.")


def _owner_token_matches(got_owner: Any, expected: str) -> bool:
    # Guard isascii() first: hmac.compare_digest raises TypeError on non-ASCII str
    # (including lone surrogates decoded from untrusted container label JSON).
    return (
        isinstance(got_owner, str)
        and got_owner.isascii()
        and hmac.compare_digest(got_owner, expected)
    )


def generate_owner_token() -> str:
    """Returns a fresh 32-hex ownership token for ``OWNER_LABEL_KEY``."""
    return secrets.token_hex(16)


def parse_container_id(raw: str | bytes) -> str:
    """Parses the immutable hex container ID returned by ``<tool> create``."""
    err = "Container create did not return a valid container ID."
    cid = _decode_ascii_text(raw, err).strip()
    if not _CONTAINER_ID_RE.fullmatch(cid):
        raise GvisorLaunchError(err)
    return cid


def _format_cpus(cpus: float) -> str:
    """Formats a validated finite positive CPU count without scientific notation."""
    return format(Decimal(str(cpus)), "f")


def _cpu_quota_percent(cpus: float) -> int:
    return max(1, round(cpus * 100))


def validate_hardened_resources(
    *,
    memory: Optional[int] = None,
    cpus: Optional[float] = None,
    pids_limit: Optional[int] = None,
) -> HardenedResources:
    """Validates positive finite hardened container resources within signed 64-bit OCI limits."""
    if memory is None:
        mem_val = DEFAULT_HARDENED_MEMORY_MIB
    else:
        if isinstance(memory, bool) or not isinstance(memory, int):
            raise ValueError("memory must be an integer number of MiB.")
        if memory < 1:
            raise ValueError("memory must be a positive integer number of MiB (>= 1).")
        if memory > _INT64_MAX // _MIB:
            raise ValueError("memory exceeds the signed 64-bit OCI byte limit.")
        mem_val = memory

    if cpus is None:
        cpus_val = DEFAULT_HARDENED_CPUS
    else:
        if isinstance(cpus, bool) or not isinstance(cpus, (int, float)):
            raise ValueError("cpus must be a positive number.")
        try:
            cpus_val = float(cpus)
        except OverflowError:
            raise ValueError("cpus must be a finite positive number.") from None
        if not math.isfinite(cpus_val) or cpus_val <= 0.0:
            raise ValueError("cpus must be a finite positive number (> 0).")
        # Guard against sub-nanoCPU truncation to 0 (unlimited) and signed
        # 64-bit OCI NanoCPUs / CPUQuota overflow without imposing a workload cap.
        if cpus_val < _MIN_OCI_CPUS or cpus_val > _MAX_OCI_CPUS:
            raise ValueError(
                "cpus must fit as a positive signed 64-bit OCI NanoCPUs value."
            )

    if pids_limit is None:
        pids_val = DEFAULT_HARDENED_PIDS_LIMIT
    else:
        if isinstance(pids_limit, bool) or not isinstance(pids_limit, int):
            raise ValueError("pids_limit must be an integer.")
        if pids_limit < 1:
            raise ValueError("pids_limit must be a positive integer (>= 1).")
        if pids_limit > _INT64_MAX:
            raise ValueError("pids_limit exceeds the signed 64-bit OCI limit.")
        pids_val = pids_limit

    return HardenedResources(memory_mib=mem_val, cpus=cpus_val, pids_limit=pids_val)


def proxy_clear_env_args() -> list[str]:
    """Returns ``-e`` flags clearing proxy vars and pinning loopback ``NO_PROXY``."""
    args: list[str] = []
    for var in CLEARED_PROXY_VARS:
        args.extend(["-e", f"{var}="])
    args.extend([
        "-e", f"NO_PROXY={NO_PROXY_VALUE}",
        "-e", f"no_proxy={NO_PROXY_VALUE}",
    ])
    return args


def is_denied_cred_env_key(key: str) -> bool:
    """Returns ``True`` if ``key`` matches a denied credential prefix or suffix."""
    upper = key.upper()
    return upper.startswith(_DENIED_CRED_PREFIXES) or upper.endswith(_DENIED_CRED_SUFFIXES)


def _split_env_entry(entry: Any, source: str) -> tuple[str, str]:
    if not isinstance(entry, str) or "\x00" in entry or "=" not in entry:
        raise GvisorLaunchError(f"{source} contains a malformed environment entry.")
    key, val = entry.split("=", 1)
    if not _ENV_KEY_RE.fullmatch(key):
        raise GvisorLaunchError(f"{source} contains an invalid environment variable name.")
    return key, val


def filter_image_env(raw_env: Sequence[str]) -> dict[str, str]:
    """Filters ``image.Config.Env`` directly before seeding ``env -i``.

    Rejects denied credential keys (naming only the key, never the value),
    strips all ``*_PROXY`` variables case-insensitively, supplies default
    ``PATH`` and ``LANG``, and unconditionally overwrites ``HOME``, ``TMPDIR``,
    ``NO_PROXY``, and ``no_proxy``.
    """
    env: dict[str, str] = {}
    for entry in raw_env:
        key, val = _split_env_entry(entry, "Image Config.Env")
        if is_denied_cred_env_key(key):
            raise GvisorLaunchError(
                f"Image Config.Env contains denied credential variable '{key}'."
            )
        if key.upper().endswith("_PROXY"):
            continue
        env[key] = val

    if not env.get("PATH"):
        env["PATH"] = _DEFAULT_PATH
    if not env.get("LANG"):
        env["LANG"] = _DEFAULT_LANG
    env["HOME"] = "/state"
    env["TMPDIR"] = "/state/tmp"
    env["NO_PROXY"] = NO_PROXY_VALUE
    env["no_proxy"] = NO_PROXY_VALUE
    return env


def parse_single_inspect_json(raw: bytes, *, label: str) -> dict[str, Any]:
    """Parses a single-element ``inspect`` JSON array without retaining raw text on error."""
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise GvisorLaunchError(f"{label} returned invalid JSON.") from None
    if not isinstance(parsed, list) or len(parsed) != 1 or not isinstance(parsed[0], dict):
        raise GvisorLaunchError(f"{label} did not return a single JSON object.")
    return parsed[0]
