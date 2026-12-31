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

import abc
import os
from pathlib import Path
import re
import shlex
from typing import Dict, Optional, Union, List
from google.adk.environment import BaseEnvironment as AdkBaseEnvironment, ExecutionResult

from core.context import current_run_context
from core.truncation import truncate_with_marker, truncation_marker
from ._subprocess import (
    _STDLIB_SUBPROCESS_RUN,
    _STREAM_CHUNK_BYTES,
    BoundedSubprocessResult,
    run_bounded_subprocess,
)

MAX_GUEST_FILE_BYTES = int(
    os.environ.get("MANTIS_MAX_GUEST_FILE_BYTES", str(16 * 1024 * 1024))
)


def format_bounded_output(
    raw: bytes,
    total_bytes: int,
    limit_chars: int,
    *,
    what: str,
) -> str:
    """Decodes a byte-capped stream and emits the canonical truncation marker."""
    decoded = raw.decode("utf-8", errors="replace")
    if total_bytes <= len(raw):
        return truncate_with_marker(decoded, limit_chars, what=what)
    kept = decoded[:limit_chars]
    omitted_bytes = max(total_bytes - len(raw), 0)
    estimated_total = max(len(decoded) + omitted_bytes, len(kept) + 1)
    return kept + "\n" + truncation_marker(what, len(kept), estimated_total)


_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def format_posix_exports(env: Optional[Dict[str, str]]) -> str:
    """Formats validated environment bindings as a POSIX ``export ...; `` prefix."""
    if not env:
        return ""
    pairs = []
    for k, v in env.items():
        key = str(k or "").strip()
        if not _ENV_KEY_RE.match(key):
            continue
        val = str(v if v is not None else "").replace("\x00", "")
        pairs.append(f"{key}={shlex.quote(val)}")
    if not pairs:
        return ""
    return "export " + " ".join(pairs) + "; "


class BaseEnvironment(AdkBaseEnvironment):
    """Abstract base class extending ADK BaseEnvironment with patch management, lifecycle, and filesystem listing helpers."""

    def set_exec_env(self, env: Optional[Dict[str, str]]) -> None:
        """Queues one-shot environment variables for the next ``execute(command)`` call.

        Keeps ``execute(command)`` single-argument compatible across test stubs
        while exporting per-invocation variables (such as sentinel path/nonce)
        across the entire guest shell pipeline.
        """
        self._pending_exec_env = dict(env) if env else None

    def _consume_exec_env(self) -> Optional[Dict[str, str]]:
        env = getattr(self, "_pending_exec_env", None)
        self._pending_exec_env = None
        return env

    @abc.abstractmethod
    async def apply_patch(self, diff: str) -> str:
        """Applies a unified diff patch to the isolated sandbox filesystem."""
        pass

    @abc.abstractmethod
    async def preflight(self) -> None:
        """Validates prerequisites (e.g. image availability, KVM access, container runtime)."""
        pass

    @abc.abstractmethod
    async def list_files(self, directory: str = "") -> List[str]:
        """Lists file paths within the sandboxed filesystem under directory."""
        pass

    async def aclose(self) -> None:
        """Alias for close() to maintain backward compatibility with sandbox protocol."""
        await self.close()


class ProxyEnvironment(BaseEnvironment):
    """A proxy environment that routes all file and execution calls to the active RunContext sandbox.

    This allows compiling ADK Workflow and SkillToolset once while safely swapping the underlying
    sandboxed environment per target file during execution.
    """

    def __init__(self, default_workdir: Path = Path("/workspace")):
        super().__init__()
        self._default_workdir = default_workdir

    def _get_active_env(self) -> BaseEnvironment:
        ctx = current_run_context.get()
        if ctx is None or ctx.sandbox is None:
            raise RuntimeError("No active sandboxed execution context found in current_run_context.")
        return ctx.sandbox

    @property
    def working_dir(self) -> Path:
        ctx = current_run_context.get()
        if ctx is not None and ctx.sandbox is not None and hasattr(ctx.sandbox, "working_dir"):
            return ctx.sandbox.working_dir
        return self._default_workdir

    @property
    def is_initialized(self) -> bool:
        ctx = current_run_context.get()
        if ctx is not None and ctx.sandbox is not None and hasattr(ctx.sandbox, "is_initialized"):
            return bool(ctx.sandbox.is_initialized)
        return True

    @is_initialized.setter
    def is_initialized(self, value: bool) -> None:
        ctx = current_run_context.get()
        if ctx is not None and ctx.sandbox is not None and hasattr(ctx.sandbox, "is_initialized"):
            ctx.sandbox.is_initialized = value

    def set_exec_env(self, env: Optional[Dict[str, str]]) -> None:
        active = self._get_active_env()
        if hasattr(active, "set_exec_env"):
            active.set_exec_env(env)

    async def initialize(self) -> None:
        ctx = current_run_context.get()
        if ctx is not None and ctx.sandbox is not None and hasattr(ctx.sandbox, "initialize"):
            if not ctx.sandbox.is_initialized:
                await ctx.sandbox.initialize()

    async def close(self) -> None:
        # Close is handled per-task in the pipeline runner
        pass

    async def execute(self, command: str, *, timeout: Optional[float] = None) -> ExecutionResult:
        env = self._get_active_env()
        return await env.execute(command, timeout=timeout)

    async def read_file(self, path: Path) -> bytes:
        env = self._get_active_env()
        return await env.read_file(path)

    async def read_guest_file(self, path: Path) -> bytes:
        env = self._get_active_env()
        if getattr(type(env), "read_guest_file", None) is not None:
            return await env.read_guest_file(path)
        return await env.read_file(path)

    async def write_file(self, path: Path, content: Union[str, bytes]) -> None:
        env = self._get_active_env()
        await env.write_file(path, content)

    async def list_files(self, directory: str = "") -> List[str]:
        env = self._get_active_env()
        return await env.list_files(directory)

    async def apply_patch(self, diff: str) -> str:
        env = self._get_active_env()
        return await env.apply_patch(diff)

    async def preflight(self) -> None:
        env = self._get_active_env()
        await env.preflight()


_SHARED_PROXY_ENV: Optional[ProxyEnvironment] = None


def get_shared_proxy_environment() -> ProxyEnvironment:
    """Returns a singleton ProxyEnvironment instance for SkillToolset initialization."""
    global _SHARED_PROXY_ENV
    if _SHARED_PROXY_ENV is None:
        _SHARED_PROXY_ENV = ProxyEnvironment()
    return _SHARED_PROXY_ENV
