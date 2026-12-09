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

"""Floo sandbox environment: isolated code execution on Floo sandboxes.

Modeled on ``microsandbox_env.MicrosandboxEnvironment`` and
``remote_env.RemoteTargetEnvironment``: the vetted target checkout is staged
into an isolated guest under ``workdir``, dynamic execution, writes and
patching happen only in that guest, and the host checkout is never mutated
(INV-4).

The guest is a Floo sandbox created through the ``floo-sandbox`` Python SDK
(PyPI, verified against 0.2.0): ``App.lookup`` / ``Sandbox.create`` /
``Sandbox.exec`` / ``Sandbox.filesystem`` / ``Sandbox.terminate``. The SDK is
imported lazily so hosts without it installed can still use every other
sandbox type. Its calls are synchronous, so each one runs in a worker thread.

Credentials: the API key comes from ``sandbox.options.api_key`` or the
``FLOO_KEY`` environment variable, falling back to the SDK's own
``FLOO_API_KEY`` variable. ``FLOO_KEY`` is bridged to ``FLOO_API_KEY`` for
the SDK call only. An optional ``org_id`` option (or ``FLOO_ORG_ID``) names
the Floo org for a personal key.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
import posixpath
import shlex
from typing import List, Optional, Union

from google.adk.environment import ExecutionResult

from core.truncation import truncate_with_marker

from .base import BaseEnvironment, MAX_GUEST_FILE_BYTES, format_posix_exports

MAX_OUTPUT = 16000


class FlooEnvironment(BaseEnvironment):
    """Floo sandbox (isolated, optionally networkless). STATEFUL per file.

    - ISOLATED: commands run only inside a Floo sandbox; the target code is
      copied into the guest filesystem (``/workspace`` by default).
    - NETWORK: ``block_network=True`` by default, matching the networkless
      posture of the microsandbox tier.
    - STATEFUL PATCHING: a patch applied by ``apply_patch()`` is visible to
      later ``execute()`` calls in the same sandbox.
    """

    backend_name = "floo"

    def __init__(
        self,
        target_path: str = "",
        *,
        app_name: str = "mantis",
        api_key: Optional[str] = None,
        org_id: Optional[str] = None,
        workdir: str = "/workspace",
        timeout_seconds: float = 60.0,
        block_network: bool = True,
        **_: object,
    ):
        super().__init__()
        self.target_path = os.path.abspath(target_path) if target_path else ""
        raw_workdir = str(workdir or "/workspace").strip().replace("\\", "/")
        if not raw_workdir.startswith("/") or "\x00" in raw_workdir:
            raise ValueError(
                f"Floo sandbox 'workdir' must be an absolute POSIX path (got '{workdir}')."
            )
        self._workdir = Path(posixpath.normpath(raw_workdir))
        self.app_name = str(app_name or "mantis").strip() or "mantis"
        self.timeout = float(timeout_seconds)
        self.block_network = bool(block_network)
        # FLOO_KEY is the name Mantis documents for operators; FLOO_API_KEY
        # is the name the floo-sandbox SDK itself reads.
        self._api_key = (
            str(api_key).strip()
            if api_key and str(api_key).strip()
            else (os.environ.get("FLOO_KEY") or os.environ.get("FLOO_API_KEY") or "")
        )
        self._org_id = (
            str(org_id).strip()
            if org_id and str(org_id).strip()
            else (os.environ.get("FLOO_ORG_ID") or "")
        )
        self._sb = None
        self._lock = asyncio.Lock()
        self.is_initialized = False

    @property
    def working_dir(self) -> Path:
        return self._workdir

    def _sdk_env(self) -> None:
        """Bridges the resolved key into the variables the SDK reads."""
        if self._api_key:
            os.environ.setdefault("FLOO_API_KEY", self._api_key)
        if self._org_id:
            os.environ.setdefault("FLOO_ORG_ID", self._org_id)

    def _create_sync(self):
        try:
            import floo_sandbox as floo
        except ImportError as exc:
            raise RuntimeError(
                "Floo sandbox requires the 'floo-sandbox' package. "
                "Install it with 'pip install floo-sandbox'."
            ) from exc
        if not self._api_key and not os.environ.get("FLOO_API_KEY"):
            raise RuntimeError(
                "Floo sandbox requires an API key: set FLOO_KEY (or "
                "FLOO_API_KEY) or pass sandbox.options.api_key. "
                "See docs/floo_sandbox_setup.md."
            )
        self._sdk_env()
        app = floo.App.lookup(self.app_name, create_if_missing=True)
        sb = floo.Sandbox.create(
            app=app,
            image=floo.Image.debian_slim(),
            timeout=max(int(self.timeout), 300),
            block_network=self.block_network,
        )
        try:
            sb.filesystem.make_directory(str(self._workdir))
            if self.target_path and os.path.exists(self.target_path):
                from .staging import enforce_staging_budget, get_vetted_staging_files

                vetted = get_vetted_staging_files(self.target_path)
                enforce_staging_budget(vetted)
                for src_file, rel_file in vetted:
                    dest = f"{self._workdir}/{rel_file}"
                    parent = posixpath.dirname(dest)
                    if parent and parent != str(self._workdir):
                        sb.filesystem.make_directory(parent)
                    sb.filesystem.write_bytes(Path(src_file).read_bytes(), dest)
        except Exception:
            try:
                sb.terminate()
            except Exception:
                pass
            raise
        return sb

    async def _ensure(self):
        async with self._lock:
            if self._sb is None:
                self._sb = await asyncio.to_thread(self._create_sync)
                self.is_initialized = True
                fresh = True
            else:
                fresh = False
        if fresh:
            from core.poc_scaffold import mark_staged

            await mark_staged(self.write_file)
        return self._sb

    async def initialize(self) -> None:
        await self._ensure()

    def _exec_sync(self, sb, command: str, timeout: float) -> ExecutionResult:
        proc = sb.exec(
            "sh", "-c", command, timeout=int(timeout), workdir=str(self._workdir)
        )
        exit_code = proc.wait()
        stdout_text = proc.stdout.read() or ""
        stderr_text = proc.stderr.read() or ""
        if not isinstance(stdout_text, str):
            stdout_text = stdout_text.decode("utf-8", errors="replace")
        if not isinstance(stderr_text, str):
            stderr_text = stderr_text.decode("utf-8", errors="replace")
        return ExecutionResult(
            stdout=truncate_with_marker(stdout_text, MAX_OUTPUT, what="sandbox stdout"),
            stderr=truncate_with_marker(stderr_text, MAX_OUTPUT, what="sandbox stderr"),
            exit_code=int(exit_code),
            timed_out=False,
        )

    async def execute(
        self, command: str, *, timeout: Optional[float] = None
    ) -> ExecutionResult:
        t = float(timeout) if timeout is not None else float(self.timeout)
        exec_env = self._consume_exec_env() if hasattr(self, "_consume_exec_env") else None
        effective = format_posix_exports(exec_env) + command if exec_env else command
        try:
            sb = await self._ensure()
            return await asyncio.to_thread(self._exec_sync, sb, effective, t)
        except Exception as e:
            text = str(e).lower()
            timed_out = "timeout" in text or "timed out" in text or type(e).__name__.lower().endswith("timeouterror")
            prefix = "SANDBOX-TIMEOUT" if timed_out else "SANDBOX-ERROR"
            return ExecutionResult(
                stdout="",
                stderr=f"{prefix}: {type(e).__name__}: {e}",
                exit_code=124 if timed_out else 1,
                timed_out=timed_out,
            )

    def _confine(self, candidate: Path, original: Union[Path, str]) -> Path:
        norm = Path(os.path.normpath(str(candidate)))
        if norm != self._workdir and self._workdir not in norm.parents:
            raise PermissionError(
                f"Path '{original}' escapes the sandbox workspace '{self._workdir}'."
            )
        return norm

    def _resolve_guest_path(self, path: Union[Path, str]) -> Path:
        p = Path(path)
        if not p.is_absolute():
            return self._confine(self._workdir / p, path)
        if p == self._workdir or self._workdir in p.parents:
            return self._confine(p, path)
        if self.target_path:
            target_p = Path(self.target_path)
            base = target_p.parent if target_p.is_file() else target_p
            if p == target_p and target_p.is_file():
                return self._confine(self._workdir / target_p.name, path)
            if base in p.parents or p == base:
                try:
                    return self._confine(self._workdir / p.relative_to(base), path)
                except ValueError:
                    pass
        return self._confine(self._workdir / p.name, path)

    async def read_file(self, path: Union[Path, str]) -> bytes:
        sb = await self._ensure()
        resolved = str(self._resolve_guest_path(path))
        data = await asyncio.to_thread(sb.filesystem.read_bytes, resolved)
        data = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if len(data) > MAX_GUEST_FILE_BYTES:
            raise ValueError(
                f"File '{path}' exceeds maximum sandbox read size ({MAX_GUEST_FILE_BYTES} bytes)."
            )
        return data

    async def write_file(self, path: Union[Path, str], content: Union[str, bytes]) -> None:
        sb = await self._ensure()
        resolved = str(self._resolve_guest_path(path))
        data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        if len(data) > MAX_GUEST_FILE_BYTES:
            raise ValueError(
                f"Payload for '{path}' exceeds maximum sandbox write size ({MAX_GUEST_FILE_BYTES} bytes)."
            )
        await asyncio.to_thread(sb.filesystem.write_bytes, data, resolved)

    async def list_files(self, directory: str = "") -> List[str]:
        resolved_dir = str(self._resolve_guest_path(directory)) if directory else str(self._workdir)
        qdir = shlex.quote(resolved_dir)
        res = await self.execute(
            f"if [ ! -d {qdir} ]; then exit 44; fi; find {qdir} -maxdepth 25 -not -path '*/.*' -type f"
        )
        if res.exit_code == 44:
            raise FileNotFoundError(f"Directory not found in Floo sandbox: {directory}")
        if res.exit_code != 0:
            raise RuntimeError(f"Failed to list files in Floo sandbox: {res.stderr or res.stdout}")
        prefix = str(self._workdir).rstrip("/") + "/"
        out: List[str] = []
        for line in (res.stdout or "").splitlines():
            line = posixpath.normpath(line.strip())
            if line.startswith(prefix):
                out.append(line[len(prefix):])
        return sorted(out)

    async def apply_patch(self, diff: str) -> str:
        from core.environments.patch_fallback import (
            PATCH_FILE_NAME,
            PATCH_SCRIPT_NAME,
            PYTHON_PATCH_SCRIPT,
            fallback_command,
            unavailable_message,
        )

        try:
            await self.write_file(Path(PATCH_FILE_NAME), diff.encode("utf-8"))
            res = await self.execute(f"patch -p1 -i {PATCH_FILE_NAME} < /dev/null")
            output = f"exit={res.exit_code}\n{res.stdout}{res.stderr}"
            if res.exit_code == 127:
                await self.write_file(Path(PATCH_SCRIPT_NAME), PYTHON_PATCH_SCRIPT)
                fb = await self.execute(fallback_command(strip=1))
                fb_out = f"exit={fb.exit_code}\n{fb.stdout}{fb.stderr}"
                if fb.exit_code == 127:
                    return unavailable_message("floo sandbox", fb_out)
                if fb.exit_code != 0:
                    fb0 = await self.execute(fallback_command(strip=0))
                    if fb0.exit_code == 0:
                        return f"exit=0\n{fb0.stdout}{fb0.stderr}"
                return fb_out
            if res.exit_code != 0:
                res0 = await self.execute(f"patch -i {PATCH_FILE_NAME} < /dev/null")
                output0 = f"exit={res0.exit_code}\n{res0.stdout}{res0.stderr}"
                if res0.exit_code == 127:
                    return unavailable_message("floo sandbox", output0)
                return output0
            return output
        except Exception as e:
            return f"SANDBOX-ERROR: {type(e).__name__}: {e}"

    async def preflight(self) -> None:
        try:
            import floo_sandbox  # noqa: F401
        except ImportError as exc:
            raise RuntimeError(
                "Floo sandbox requires the 'floo-sandbox' package. "
                "Install it with 'pip install floo-sandbox'."
            ) from exc
        if not self._api_key and not os.environ.get("FLOO_API_KEY"):
            raise RuntimeError(
                "Floo sandbox requires an API key: set FLOO_KEY (or "
                "FLOO_API_KEY) or pass sandbox.options.api_key. "
                "See docs/floo_sandbox_setup.md."
            )

    async def close(self) -> None:
        if self._sb is not None:
            sb, self._sb = self._sb, None
            try:
                await asyncio.to_thread(sb.terminate)
            except Exception:
                pass
            self.is_initialized = False
