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

"""Unit and security tests for hardened gVisor launch, HarnessSandbox, and GvisorEnvironment."""

from __future__ import annotations

import asyncio
import copy
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from core.environments import gvisor_launch as gl
from core.environments import harness as hm
from core.environments.harness_transfer import build_readonly_tar

_PINNED_HEX = "a" * 64
_PINNED_ID = f"sha256:{_PINNED_HEX}"
_FAKE_CID = "b" * 64
_OTHER_CID = "c" * 64
_OWNER_TOKEN = "1" * 32
_OTHER_OWNER_TOKEN = "2" * 32
_DEFAULT_MEM_BYTES = gl.DEFAULT_HARDENED_MEMORY_MIB * 1024 * 1024


def _valid_proc_mounts(*, include_harness_mounts: bool = True) -> str:
    # Matches observed gVisor /proc/mounts, which omits `nodev` (gVisor.dev/issue/3186).
    lines = [
        "overlay / overlay ro,relatime 0 0",
        "none /target tmpfs rw,nosuid,size=1572864k,mode=0755 0 0",
        "none /state tmpfs rw,nosuid,size=1048576k,mode=0700 0 0",
        "none /tmp tmpfs rw,nosuid,noexec,size=524288k,mode=1777 0 0",
        "none /out tmpfs rw,nosuid,size=65536k,mode=0700 0 0",
        "none /dev/shm tmpfs rw,nosuid,noexec,size=65536k,mode=1777 0 0",
    ]
    if include_harness_mounts:
        lines.extend([
            "none /in tmpfs rw,nosuid,noexec,size=131072k,mode=0755 0 0",
            "none /run/mantis tmpfs rw,nosuid,size=16384k,mode=0755 0 0",
        ])
    return "\n".join(lines) + "\n"


def _make_fake_cgroup(
    root: Path,
    *,
    pid: int = 4242,
    unit: str | None = None,
    resources: gl.HardenedResources | None = None,
    rel_prefix: str = "user.slice/user-1000.slice/user@1000.service/app.slice",
) -> tuple[Path, Path, Path]:
    res = resources or gl.HardenedResources()
    scope_unit = unit or gl.rootless_podman_scope_unit(_FAKE_CID)
    proc_root = root / "proc"
    cgroup_root = root / "cgroup"
    pid_dir = proc_root / str(pid)
    pid_dir.mkdir(parents=True, exist_ok=True)
    rel = f"/{rel_prefix}/{scope_unit}.scope"
    (pid_dir / "cgroup").write_text(f"0::{rel}\n", encoding="utf-8")
    scope_dir = cgroup_root / rel.lstrip("/")
    scope_dir.mkdir(parents=True, exist_ok=True)
    pct = max(1, round(res.cpus * 100))
    (scope_dir / "memory.max").write_text(f"{res.memory_mib * 1024 * 1024}\n", encoding="utf-8")
    (scope_dir / "memory.swap.max").write_text("0\n", encoding="utf-8")
    (scope_dir / "pids.max").write_text(f"{res.pids_limit}\n", encoding="utf-8")
    (scope_dir / "cpu.max").write_text(f"{pct * 1000} 100000\n", encoding="utf-8")
    return proc_root, cgroup_root, scope_dir


def _fake_secret(prefix: str = "tok") -> str:
    return "".join([prefix, "_synth_", "9" * 24])


def _fake_proxy_url() -> str:
    cred = "".join(["proxyuser", ":", "proxypass", "0" * 12])
    return f"http://{cred}@198.51.100.10:3128"


def _make_proxy_repo(root: Path, *, arch: str = "amd64") -> tuple[Path, Path, Path]:
    rel = root / "proxy" / "target" / "release"
    rel.mkdir(parents=True, exist_ok=True)
    gk = rel / "mantis-gatekeeper"
    gk.write_bytes(b"fake-gatekeeper-binary")
    gk.chmod(0o755)
    hb = rel / "mantis-bridge"
    hb.write_bytes(b"fake-host-bridge")
    hb.chmod(0o755)
    triple = gl.ARCH_TO_MUSL_TRIPLE[arch]
    musl_dir = root / "proxy" / "target" / triple / "release"
    musl_dir.mkdir(parents=True, exist_ok=True)
    gb = musl_dir / "mantis-bridge"
    gb.write_bytes(b"fake-guest-bridge")
    gb.chmod(0o644)
    return gk, hb, gb


def _valid_runtime_info(
    tool: str = "docker",
    runtime: str = "runsc",
    *,
    path: str = "/usr/local/bin/runsc",
    runtime_args: list[str] | None = None,
    security_options: object = ("name=seccomp,profile=builtin",),
    version: str = "runsc version release-20261207.0\nspec: 1.2.1",
) -> str:
    if tool == "podman":
        return json.dumps({"name": runtime, "path": path, "version": version})
    entry: dict[str, object] = {"path": path}
    if runtime_args is not None:
        entry["runtimeArgs"] = runtime_args
    sec = list(security_options) if isinstance(security_options, tuple) else security_options
    return json.dumps({"runtimes": {runtime: entry}, "securityOptions": sec})


def _valid_image_inspect(
    *,
    image_id: str = _PINNED_ID,
    arch: str = "amd64",
    env: list[str] | None = None,
    volumes: object = None,
) -> dict:
    return {
        "Id": image_id,
        "Architecture": arch,
        "Config": {
            "Env": env if env is not None else ["PATH=/usr/local/go/bin:/usr/bin:/bin", "GOPATH=/go"],
            "Volumes": volumes,
        },
    }


def _valid_container_inspect(
    *,
    tool: str = "docker",
    runtime: str = "runsc",
    env: list[str] | None = None,
    container_id: str = _FAKE_CID,
    owner_token: str | None = _OWNER_TOKEN,
    include_harness_mounts: bool = True,
    resources: gl.HardenedResources | None = None,
) -> dict:
    res = resources or gl.HardenedResources()
    mem_bytes = res.memory_mib * 1024 * 1024
    tmpfs_dests = ["/target", "/state", "/tmp", "/out"]
    if include_harness_mounts:
        tmpfs_dests.extend(["/in", "/run/mantis"])
    if tool == "podman":
        tmpfs_dests.append("/dev/shm")
    base_env = [
        "PATH=/usr/local/go/bin:/usr/bin:/bin",
        "GOPATH=/go",
        "HOSTNAME=abc123",
        *(f"{v}=" for v in gl.CLEARED_PROXY_VARS),
        f"NO_PROXY={gl.NO_PROXY_VALUE}",
        f"no_proxy={gl.NO_PROXY_VALUE}",
    ]
    labels = {gl.OWNER_LABEL_KEY: owner_token} if owner_token is not None else {}
    obj: dict = {
        "Id": container_id,
        "Image": _PINNED_HEX if tool == "podman" else _PINNED_ID,
        "HostConfig": {
            "Runtime": "oci" if tool == "podman" else runtime,
            "NetworkMode": "none",
            "ReadonlyRootfs": True,
            "Memory": mem_bytes,
            "MemorySwap": mem_bytes,
            "ShmSize": gl.HARDENED_SHM_SIZE_BYTES,
            "PidsLimit": res.pids_limit,
            "Tmpfs": {d: "rw,nosuid,nodev" for d in tmpfs_dests},
            "Binds": None,
            "Mounts": [],
            "Privileged": False,
            "Init": False,
            "IpcMode": "private",
            "PidMode": "private" if tool == "podman" else "",
            "UTSMode": "private" if tool == "podman" else "",
            "Devices": [],
            "DeviceRequests": None,
            "CapAdd": [],
            "CapDrop": ["ALL"] if tool == "docker" else ["CAP_NET_RAW"],
            "SecurityOpt": ["no-new-privileges"],
        },
        "Mounts": [],
        "Config": {
            "User": "0:0",
            "Env": base_env if env is None else env,
            "Labels": labels,
            "Volumes": None,
            "Healthcheck": {"Test": ["NONE"]},
            "Entrypoint": "/bin/sleep" if tool == "podman" else ["/bin/sleep"],
            "Cmd": ["21600"],
        },
    }
    if tool == "podman":
        obj["OCIRuntime"] = runtime
        obj["Config"]["Env"] = [*obj["Config"]["Env"], "container=podman"]
    return obj


def _make_image_info(raw_env: tuple[str, ...] | None = None) -> gl.ImageInfo:
    env = raw_env if raw_env is not None else ("PATH=/usr/local/go/bin:/usr/bin:/bin", "GOPATH=/go")
    return gl.ImageInfo(
        image_id=_PINNED_ID,
        architecture="amd64",
        raw_env=env,
        seeded_env=gl.filter_image_env(env),
    )


class _FakeStreamReader:
    def __init__(self, chunks: list[bytes] | None = None, *, hold_eof: bool = False) -> None:
        self._queue: asyncio.Queue[bytes] = asyncio.Queue()
        for ch in chunks or ():
            self._queue.put_nowait(ch)
        if not hold_eof:
            self._queue.put_nowait(b"")
        self._eof = False

    def feed(self, data: bytes) -> None:
        self._queue.put_nowait(data)

    def feed_eof(self) -> None:
        self._queue.put_nowait(b"")

    async def read(self, _n: int = -1) -> bytes:
        if self._eof:
            return b""
        item = await self._queue.get()
        if not item:
            self._eof = True
        return item


class _FakeStdin:
    def __init__(self) -> None:
        self.closed = False

    def is_closing(self) -> bool:
        return self.closed

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class _FakeAsyncProc:
    def __init__(
        self,
        *,
        rc: int = 0,
        stdout_chunks: list[bytes] | None = None,
        stderr_chunks: list[bytes] | None = None,
        auto_exit: bool = True,
        hold_stderr_eof: bool = False,
        on_terminate=None,
    ) -> None:
        self._target_rc = rc
        self.returncode: int | None = rc if auto_exit else None
        self._done = asyncio.Event()
        if auto_exit:
            self._done.set()
        self.stdin = _FakeStdin()
        self.stdout = _FakeStreamReader(stdout_chunks)
        self.stderr = _FakeStreamReader(stderr_chunks, hold_eof=hold_stderr_eof)
        self.terminated = False
        self.killed = False
        self._on_terminate = on_terminate

    def finish(self, rc: int) -> None:
        if self.returncode is None:
            self.returncode = rc
        self.stderr.feed_eof()
        self._done.set()

    def terminate(self) -> None:
        self.terminated = True
        if self._on_terminate is not None:
            self._on_terminate(self)
        else:
            self.finish(-15)

    def kill(self) -> None:
        self.killed = True
        if self._on_terminate is not None:
            self._on_terminate(self)
        else:
            self.finish(-9)

    async def wait(self) -> int:
        await self._done.wait()
        assert self.returncode is not None
        return self.returncode


class TestAdkFreeBoundary(unittest.TestCase):
    def test_harness_modules_import_without_google_adk(self) -> None:
        script = (
            "import sys\n"
            f"sys.path.insert(0, {str(_REF_ROOT)!r})\n"
            "sys.modules['google.adk'] = None\n"
            "sys.modules['google.adk.environment'] = None\n"
            "import core.environments._subprocess\n"
            "import core.environments.gvisor_launch\n"
            "import core.environments.harness\n"
            "import core.environments.harness_transfer\n"
            "assert 'core.environments.base' not in sys.modules\n"
            "assert 'core.environments.gvisor_env' not in sys.modules\n"
        )
        proc = subprocess.run(
            [sys.executable, "-P", "-c", script],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_dockerfile_antigravity_is_minimal_and_uses_require_hashes(self) -> None:
        df = (_REF_ROOT / "sandbox" / "Dockerfile.antigravity").read_text(encoding="utf-8")
        self.assertIn("ARG BASE_IMAGE=mantis-sandbox:latest", df)
        self.assertIn("FROM ${BASE_IMAGE}", df)
        for pkg in ("git", "ripgrep", "patch", "tar"):
            self.assertIn(pkg, df)
        for mount in ("/target", "/state", "/out", "/in", "/run/mantis"):
            self.assertIn(mount, df)
        self.assertIn("/opt/mantis/venv", df)
        self.assertIn("requirements-antigravity.txt", df)
        self.assertIn("--require-hashes", df)
        self.assertIn("mantis", df)
        self.assertIn("1000", df)
        self.assertIn("repository root", df)
        self.assertIn("mantis-agy:local", df)
        self.assertNotIn("VOLUME ", df)
        self.assertNotIn("HEALTHCHECK ", df)


class TestGvisorLaunch(unittest.TestCase):
    def test_filter_image_env_rejects_denied_creds_without_leaking_values(self) -> None:
        secret = _fake_secret("cred")
        denied_keys = (
            "GOOGLE_APPLICATION_CREDENTIALS",
            "GEMINI_API_KEY",
            "VERTEX_PROJECT",
            "VERTEXAI_ENDPOINT",
            "ANTHROPIC_API_KEY",
            "anthropic_auth_token",
            "OPENAI_API_KEY",
            "openai_org_id",
            "CUSTOM_API_KEY",
            "SERVICE_TOKEN",
            "CLIENT_SECRET",
            "DB_PASSWORD",
        )
        for key in denied_keys:
            self.assertTrue(gl.is_denied_cred_env_key(key), key)
            with self.assertRaises(gl.GvisorLaunchError) as ctx:
                gl.filter_image_env([f"{key}={secret}"])
            self.assertIn(key, str(ctx.exception))
            self.assertNotIn(secret, str(ctx.exception))

        for allowed in ("PATH", "GOPATH", "GOMODCACHE", "CARGO_HOME", "RUSTUP_HOME", "JAVA_HOME", "GPG_KEY"):
            self.assertFalse(gl.is_denied_cred_env_key(allowed), allowed)

    def test_filter_image_env_strips_proxies_and_preserves_toolchain(self) -> None:
        proxy_url = _fake_proxy_url()
        raw = [
            "GOPATH=/go",
            "GOMODCACHE=/go/pkg/mod",
            "CARGO_HOME=/usr/local/cargo",
            "RUSTUP_HOME=/usr/local/rustup",
            "JAVA_HOME=/usr/lib/jvm/java-21",
            "PATH=/usr/local/go/bin:/usr/bin:/bin",
            "HOME=/root",
            "TMPDIR=/tmp",
            f"HTTP_PROXY={proxy_url}",
            f"https_proxy={proxy_url}",
            f"RSYNC_PROXY={proxy_url}",
            "NO_PROXY=*",
            "no_proxy=10.0.0.1",
        ]
        seeded = gl.filter_image_env(raw)
        self.assertEqual(seeded["GOPATH"], "/go")
        self.assertEqual(seeded["GOMODCACHE"], "/go/pkg/mod")
        self.assertEqual(seeded["CARGO_HOME"], "/usr/local/cargo")
        self.assertEqual(seeded["RUSTUP_HOME"], "/usr/local/rustup")
        self.assertEqual(seeded["JAVA_HOME"], "/usr/lib/jvm/java-21")
        self.assertEqual(seeded["PATH"], "/usr/local/go/bin:/usr/bin:/bin")
        self.assertEqual(seeded["LANG"], "C.UTF-8")
        self.assertEqual(seeded["HOME"], "/state")
        self.assertEqual(seeded["TMPDIR"], "/state/tmp")
        self.assertEqual(seeded["NO_PROXY"], gl.NO_PROXY_VALUE)
        self.assertEqual(seeded["no_proxy"], gl.NO_PROXY_VALUE)
        self.assertNotIn("HTTP_PROXY", seeded)
        self.assertNotIn("https_proxy", seeded)
        self.assertNotIn("RSYNC_PROXY", seeded)

        defaults = gl.filter_image_env([])
        self.assertEqual(defaults["PATH"], "/usr/local/bin:/usr/bin:/bin")
        self.assertEqual(defaults["LANG"], "C.UTF-8")

        info = gl.ImageInfo(
            image_id=_PINNED_ID,
            architecture="amd64",
            raw_env=tuple(raw),
            seeded_env=seeded,
        )
        self.assertNotIn(proxy_url, repr(info))
        self.assertNotIn("GOPATH", repr(info))

    def test_validate_hardened_resources_bounds(self) -> None:
        for removed in (
            "MIN_HARDENED_MEMORY_MIB",
            "MAX_HARDENED_MEMORY_MIB",
            "MAX_HARDENED_CPUS",
            "MIN_HARDENED_PIDS_LIMIT",
            "MAX_HARDENED_PIDS_LIMIT",
        ):
            self.assertFalse(hasattr(gl, removed), removed)

        int64_max = (1 << 63) - 1
        max_mem_mib = int64_max // (1024 * 1024)
        max_cpus = int64_max // 1_000_000_000

        self.assertEqual(gl.validate_hardened_resources(), gl.HardenedResources(6144, 2.0, 512))
        for mem, cpus, pids in (
            (1, 1e-9, 1),
            (512, 0.001, 16),
            (4096, 16, 64),
            (32768, 64, 8192),
            (max_mem_mib, max_cpus, int64_max),
        ):
            self.assertEqual(
                gl.validate_hardened_resources(memory=mem, cpus=cpus, pids_limit=pids),
                gl.HardenedResources(mem, float(cpus), pids),
            )

        for label, kwargs in (
            ("mem-0", {"memory": 0}),
            ("mem-neg", {"memory": -1}),
            ("mem-true", {"memory": True}),
            ("mem-false", {"memory": False}),
            ("mem-float", {"memory": 4096.5}),
            ("mem-over-i64", {"memory": max_mem_mib + 1}),
            ("mem-1e400", {"memory": 10**400}),
            ("mem-1e5000", {"memory": 10**5000}),
            ("mem-neg-1e5000", {"memory": -(10**5000)}),
            ("cpus-0", {"cpus": 0}),
            ("cpus-neg0", {"cpus": -0.0}),
            ("cpus-neg", {"cpus": -1.0}),
            ("cpus-sub-nano", {"cpus": 1e-10}),
            ("cpus-over-i64", {"cpus": max_cpus + 1}),
            ("cpus-1e308", {"cpus": 1e308}),
            ("cpus-1e400", {"cpus": 10**400}),
            ("cpus-1e5000", {"cpus": 10**5000}),
            ("cpus-nan", {"cpus": float("nan")}),
            ("cpus-inf", {"cpus": float("inf")}),
            ("cpus-ninf", {"cpus": float("-inf")}),
            ("cpus-true", {"cpus": True}),
            ("cpus-false", {"cpus": False}),
            ("pids-0", {"pids_limit": 0}),
            ("pids-neg", {"pids_limit": -1}),
            ("pids-float", {"pids_limit": 64.5}),
            ("pids-over-i64", {"pids_limit": int64_max + 1}),
            ("pids-1e400", {"pids_limit": 10**400}),
            ("pids-1e5000", {"pids_limit": 10**5000}),
            ("pids-true", {"pids_limit": True}),
            ("pids-false", {"pids_limit": False}),
        ):
            with self.assertRaises(ValueError, msg=label) as ctx:
                gl.validate_hardened_resources(**kwargs)  # type: ignore[arg-type]
            self.assertNotIn("int_max_str_digits", str(ctx.exception), label)

        # --cpus is emitted as plain decimal without scientific notation.
        for cpus, want_flag in (
            (1e-9, "--cpus=0.000000001"),
            (1e-5, "--cpus=0.00001"),
            (2.0, "--cpus=2.0"),
            (64, "--cpus=64.0"),
            (max_cpus, f"--cpus={max_cpus}.0"),
        ):
            argv = gl.build_hardened_create_argv(
                tool="docker",
                container_name="mantis-wh-cpu",
                runtime="runsc",
                image_id=_PINNED_ID,
                resources=gl.HardenedResources(cpus=float(cpus)),
                workdir="/",
                include_harness_mounts=True,
            )
            self.assertIn(want_flag, argv)

        # validate_container_inspect with expected_resources=None accepts any
        # positive Memory/PidsLimit (with MemorySwap == Memory) and rejects 0/-1.
        info = _make_image_info()
        for mem_mib, pids in ((512, 16), (32768, 8192)):
            ok = _valid_container_inspect(
                resources=gl.HardenedResources(memory_mib=mem_mib, cpus=64.0, pids_limit=pids)
            )
            gl.validate_container_inspect(ok, tool="docker", expected_runtime="runsc", image_info=info)
        for label, mem_b, swap_b, pids in (
            ("mem-0", 0, 0, 512),
            ("mem-neg", -1, -1, 512),
            ("swap-mismatch", 512 * 1024 * 1024, 1024 * 1024 * 1024, 512),
            ("pids-0", 512 * 1024 * 1024, 512 * 1024 * 1024, 0),
            ("pids-neg", 512 * 1024 * 1024, 512 * 1024 * 1024, -1),
        ):
            bad = _valid_container_inspect()
            bad["HostConfig"]["Memory"] = mem_b
            bad["HostConfig"]["MemorySwap"] = swap_b
            bad["HostConfig"]["PidsLimit"] = pids
            with self.assertRaises(gl.GvisorLaunchError, msg=label):
                gl.validate_container_inspect(bad, tool="docker", expected_runtime="runsc", image_info=info)

    def test_inspect_and_validate_image_unlogged_and_podman_id(self) -> None:
        secret = _fake_secret("img")
        # Podman bare 64-hex Id is normalized to sha256:<64 hex>.
        podman_payload = json.dumps([_valid_image_inspect(image_id=_PINNED_HEX, arch="arm64")])
        with mock.patch(
            "subprocess.run",
            return_value=mock.MagicMock(returncode=0, stdout=podman_payload, stderr=""),
        ):
            info = gl.inspect_and_validate_image("podman", "mantis-sandbox:latest")
        self.assertEqual(info.image_id, _PINNED_ID)
        self.assertEqual(info.architecture, "arm64")

        # Docker requires sha256: prefix.
        with mock.patch(
            "subprocess.run",
            return_value=mock.MagicMock(returncode=0, stdout=podman_payload, stderr=""),
        ):
            with self.assertRaises(gl.GvisorLaunchError):
                gl.inspect_and_validate_image("docker", "mantis-sandbox:latest")

        # Unsupported architecture fails closed.
        bad_arch = json.dumps([_valid_image_inspect(arch="s390x")])
        with mock.patch(
            "subprocess.run",
            return_value=mock.MagicMock(returncode=0, stdout=bad_arch, stderr=""),
        ):
            with self.assertRaises(gl.GvisorLaunchError):
                gl.inspect_and_validate_image("docker", "mantis-sandbox:latest")

        # Image Config.Volumes rejected.
        with_vol = json.dumps([_valid_image_inspect(volumes={"/data": {}})])
        with mock.patch(
            "subprocess.run",
            return_value=mock.MagicMock(returncode=0, stdout=with_vol, stderr=""),
        ):
            with self.assertRaises(gl.GvisorLaunchError):
                gl.inspect_and_validate_image("docker", "mantis-sandbox:latest")

        # Corrupt JSON does not leak raw inspect text in message or __cause__.
        with mock.patch(
            "subprocess.run",
            return_value=mock.MagicMock(returncode=0, stdout=f"{{broken {secret}", stderr=""),
        ):
            with self.assertRaises(gl.GvisorLaunchError) as ctx:
                gl.inspect_and_validate_image("docker", "mantis-sandbox:latest")
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIsNone(ctx.exception.__cause__)

    def test_probe_gvisor_runtime_identity_and_args(self) -> None:
        # Legacy runtime_probe_argv remains unchanged for configure.py / non-hardened callers.
        self.assertEqual(
            gl.runtime_probe_argv("docker", "runsc"),
            ["docker", "info", "--format", "{{json .Runtimes}}"],
        )
        self.assertEqual(
            gl.runtime_probe_argv("podman", "runsc"),
            ["podman", "--runtime=runsc", "info", "--format", "{{.Host.OCIRuntime.Name}}"],
        )

        def _probe(tool: str, payload: str, runtime: str = "runsc") -> list[str]:
            with mock.patch(
                "subprocess.run",
                return_value=mock.MagicMock(returncode=0, stdout=payload, stderr=""),
            ) as m:
                gl.probe_gvisor_runtime(tool, runtime)
            return list(m.call_args.args[0])

        # Docker accepted paths, args, and securityOptions.
        argv = _probe("docker", _valid_runtime_info("docker"))
        self.assertEqual(
            argv,
            [
                "docker",
                "info",
                "--format",
                '{"runtimes": {{json .Runtimes}}, "securityOptions": {{json .SecurityOptions}} }',
            ],
        )
        for path in ("/usr/local/bin/runsc", "/opt/bin/runsc-kvm", "/usr/bin/runsc-wrapper"):
            _probe("docker", _valid_runtime_info("docker", path=path))
        _probe("docker", _valid_runtime_info("docker", security_options=None))
        for ok_args in (
            [],
            ["--platform=kvm", "--overlay2", "--directfs"],
            ["--platform=systrap", "--network=none"],
            ["--platform=ptrace", "--network=sandbox"],
            ["--network", "sandbox", "--host-uds=none", "--host-fifo=none"],
            [
                "--ignore-cgroups=false",
                "--fsgofer-host-uds=false",
                "--nvproxy=false",
                "--nvproxy-docker=false",
                "--TESTONLY-unsafe-nonroot=false",
            ],
            ["--network-proxy-path="],
            ["--network-proxy-path", ""],
            ["--platform=kvm", "--", "--ignore-cgroups"],
        ):
            _probe("docker", _valid_runtime_info("docker", runtime_args=ok_args))

        # Docker rejected non-gVisor binary basenames.
        for bad_bin in ("runc", "crun", "youki", "kata-runtime", "nvidia-container-runtime"):
            with self.assertRaises(gl.GvisorLaunchError, msg=bad_bin):
                _probe("docker", _valid_runtime_info("docker", path=f"/usr/bin/{bad_bin}"))

        # Docker rejected dangerous runtimeArgs (incl. Go-flag `--flag false` and single-dash).
        for bad_args in (
            ["-ignore-cgroups"],
            ["--ignore-cgroups"],
            ["--ignore-cgroups=true"],
            ["--ignore-cgroups", "false"],
            ["--fsgofer-host-uds"],
            ["--fsgofer-host-uds=true"],
            ["--nvproxy"],
            ["--nvproxy-docker"],
            ["--TESTONLY-unsafe-nonroot"],
            ["-TESTONLY-unsafe-nonroot"],
            ["--TESTONLY-unsafe-nonroot=true"],
            ["--TESTONLY-unsafe-nonroot", "false"],
            ["--network=host"],
            ["--network", "host"],
            ["--network", "plugin"],
            ["--network="],
            ["--network"],
            ["--network", "--platform=kvm"],
            ["--host-uds=all"],
            ["-host-uds", "open"],
            ["--host-uds"],
            ["--host-fifo=open"],
            ["--network-proxy-path=/tmp/p"],
            ["--network-proxy-path", "/tmp/p"],
            ["--network-proxy-path", " "],
            ["--network-proxy-path"],
        ):
            with self.assertRaises(gl.GvisorLaunchError, msg=repr(bad_args)):
                _probe("docker", _valid_runtime_info("docker", runtime_args=bad_args))

        # Docker rootless and malformed payloads rejected.
        for bad_sec in (["name=rootless"], ["name=seccomp,profile=builtin", "name=rootless,foo=1"], "name=rootless"):
            with self.assertRaises(gl.GvisorLaunchError, msg=repr(bad_sec)):
                _probe("docker", _valid_runtime_info("docker", security_options=bad_sec))
        for bad_raw in (
            "{",
            "[]",
            '{"runtimes": {}}',
            '{"runtimes": {"runsc": "bad"}}',
            '{"runtimes": {"runsc": {"path": 123}}}',
            '{"runtimes": {"runsc": {"runtimeArgs": "--platform=kvm"}}}',
        ):
            with self.assertRaises(gl.GvisorLaunchError, msg=bad_raw):
                _probe("docker", bad_raw)

        # Podman accepts lowercase and capitalized OCIRuntime JSON keys.
        p_argv = _probe("podman", _valid_runtime_info("podman"))
        self.assertEqual(
            p_argv,
            ["podman", "--runtime=runsc", "info", "--format", "{{json .Host.OCIRuntime}}"],
        )
        _probe(
            "podman",
            json.dumps({
                "Name": "runsc",
                "Path": "/usr/local/bin/runsc-kvm",
                "Version": "runsc version release-20261207.0\nspec: 1.2.1",
            }),
        )
        for bad_pod in (
            json.dumps({"name": "runsc", "Name": "crun", "version": "runsc version 1"}),
            json.dumps({"name": "crun", "path": "/usr/local/bin/runsc", "version": "runsc version 1"}),
            json.dumps({"name": "runsc", "path": "/usr/local/bin/runsc", "version": "runc version 1.1.12"}),
            json.dumps({"name": "runsc", "path": "/usr/local/bin/runsc", "version": "crun version 1.14"}),
            json.dumps({"name": "runsc", "path": "/usr/local/bin/runsc", "version": ""}),
            json.dumps({"name": "runsc", "path": "/usr/bin/crun", "version": "runsc version 1"}),
            "runsc\n",
            "{bad",
        ):
            with self.assertRaises(gl.GvisorLaunchError, msg=bad_pod):
                _probe("podman", bad_pod)

    def test_validate_container_inspect_privileges_and_proc_mounts_allowlist(self) -> None:
        info = _make_image_info()

        # Allowed privilege/namespace/cap combinations.
        for ipc in (None, "", "private", "none"):
            ok = _valid_container_inspect(tool="docker")
            ok["HostConfig"]["IpcMode"] = ipc
            gl.validate_container_inspect(ok, tool="docker", expected_runtime="runsc", image_info=info)
        for ns_mode in (None, "", "private"):
            ok = _valid_container_inspect(tool="podman")
            ok["HostConfig"]["PidMode"] = ns_mode
            ok["HostConfig"]["UTSMode"] = ns_mode
            gl.validate_container_inspect(ok, tool="podman", expected_runtime="runsc", image_info=info)
        dock_none_drop = _valid_container_inspect(tool="docker")
        dock_none_drop["HostConfig"]["CapDrop"] = None
        dock_none_drop["HostConfig"]["Privileged"] = None
        dock_none_drop["HostConfig"]["Init"] = None
        dock_none_drop["HostConfig"]["Devices"] = None
        dock_none_drop["HostConfig"]["CapAdd"] = None
        dock_none_drop["HostConfig"]["SecurityOpt"] = None
        gl.validate_container_inspect(dock_none_drop, tool="docker", expected_runtime="runsc", image_info=info)
        for pod_caps in ([], ["CAP_CHOWN"], ["chown"], ["CHOWN"]):
            pod_ok = _valid_container_inspect(tool="podman")
            pod_ok["HostConfig"]["CapAdd"] = pod_caps
            pod_ok["HostConfig"]["CapDrop"] = ["CAP_NET_RAW"]
            gl.validate_container_inspect(pod_ok, tool="podman", expected_runtime="runsc", image_info=info)

        # Rejected privilege/namespace/cap/security-opt/user mutations.
        bad_hc: list[tuple[str, str, str, object]] = [
            ("docker", "priv-true", "Privileged", True),
            ("docker", "priv-zero", "Privileged", 0),
            ("docker", "init-true", "Init", True),
            ("docker", "init-zero", "Init", 0),
            ("docker", "devices", "Devices", [{"PathOnHost": "/dev/kvm"}]),
            ("docker", "devices-type", "Devices", {}),
            ("docker", "dev-req", "DeviceRequests", [{"Driver": "nvidia"}]),
            ("docker", "pid-host", "PidMode", "host"),
            ("podman", "pid-container", "PidMode", "container:abc"),
            ("docker", "uts-host", "UTSMode", "host"),
            ("docker", "ipc-host", "IpcMode", "host"),
            ("docker", "ipc-shareable", "IpcMode", "shareable"),
            ("docker", "cap-add-chown", "CapAdd", ["CHOWN"]),
            ("podman", "cap-add-net-admin", "CapAdd", ["CAP_CHOWN", "NET_ADMIN"]),
            ("podman", "cap-add-empty", "CapAdd", ["CAP_"]),
            ("docker", "cap-drop-no-all", "CapDrop", ["NET_RAW"]),
            ("docker", "cap-drop-empty", "CapDrop", []),
            ("podman", "cap-drop-type", "CapDrop", "ALL"),
            ("docker", "sec-nnp-eq", "SecurityOpt", ["no-new-privileges=false"]),
            ("docker", "sec-nnp-colon", "SecurityOpt", ["NO-NEW-PRIVILEGES:FALSE"]),
            ("podman", "sec-seccomp-eq", "SecurityOpt", ["seccomp=unconfined"]),
            ("podman", "sec-seccomp-colon", "SecurityOpt", ["seccomp:unconfined"]),
        ]
        for tool, label, key, val in bad_hc:
            obj = _valid_container_inspect(tool=tool)
            obj["HostConfig"][key] = val
            with self.assertRaises(gl.GvisorLaunchError, msg=label):
                gl.validate_container_inspect(obj, tool=tool, expected_runtime="runsc", image_info=info)

        for bad_user in (None, "1000:1000", "root", "0", ""):
            obj = _valid_container_inspect(tool="docker")
            if bad_user is None:
                del obj["Config"]["User"]
            else:
                obj["Config"]["User"] = bad_user
            with self.assertRaises(gl.GvisorLaunchError, msg=f"user-{bad_user!r}"):
                gl.validate_container_inspect(obj, tool="docker", expected_runtime="runsc", image_info=info)

        # Mounts allowlist (tmpfs only) and HostConfig.Mounts restrictions.
        for mtype in ("image", "overlay", "ramfs", "devpts", "npipe", "bind", "volume"):
            for where in ("Mounts", "HostConfig.Mounts"):
                obj = _valid_container_inspect(tool="docker")
                entry = {"Type": mtype, "Target": "/target", "Destination": "/target"}
                if where == "Mounts":
                    obj["Mounts"] = [entry]
                else:
                    obj["HostConfig"]["Mounts"] = [entry]
                with self.assertRaises(gl.GvisorLaunchError, msg=f"{where}-{mtype}"):
                    gl.validate_container_inspect(obj, tool="docker", expected_runtime="runsc", image_info=info)

        ok_hcm = _valid_container_inspect(tool="docker")
        ok_hcm["HostConfig"]["Mounts"] = [
            {"Type": "tmpfs", "Target": "/target", "Options": ["rw", "nosuid", "nodev"]}
        ]
        gl.validate_container_inspect(
            ok_hcm, tool="docker", expected_runtime="runsc", image_info=info, include_harness_mounts=True
        )
        for bad_hcm in (
            {"Type": "tmpfs", "Target": "/extra"},
            {"Type": "tmpfs", "Destination": "/run/secrets"},
            {"Type": "tmpfs"},
            {"Type": "tmpfs", "Target": "/target", "TmpfsOptions": {}},
            {"Type": "tmpfs", "Target": "/target", "Options": ["rw", "nosuid"]},
            {"Type": "tmpfs", "Target": "/target", "Options": "rw,nodev"},
        ):
            obj = _valid_container_inspect(tool="docker")
            obj["HostConfig"]["Mounts"] = [bad_hcm]
            with self.assertRaises(gl.GvisorLaunchError, msg=repr(bad_hcm)):
                gl.validate_container_inspect(
                    obj, tool="docker", expected_runtime="runsc", image_info=info, include_harness_mounts=True
                )
        replay_hcm = _valid_container_inspect(tool="docker", include_harness_mounts=False)
        replay_hcm["HostConfig"]["Mounts"] = [{"Type": "tmpfs", "Target": "/in"}]
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_container_inspect(
                replay_hcm, tool="docker", expected_runtime="runsc", image_info=info, include_harness_mounts=False
            )

        # Full observed live runsc release-20261207.0 + Podman 5.8 /proc/mounts + OCI masks.
        live_mounts = "\n".join([
            "none / 9p ro 0 0",
            "none /dev dev rw 0 0",
            "none /dev/pts devpts rw 0 0",
            "none /dev/mqueue mqueue rw,nosuid,nodev,noexec 0 0",
            "none /sys sysfs ro 0 0",
            "none /proc proc rw 0 0",
            "none /sys/fs/cgroup tmpfs ro,nosuid,noexec 0 0",
            *(
                f"none /sys/fs/cgroup/{sub} cgroup ro 0 0"
                for sub in ("cpu", "cpuacct", "cpuset", "devices", "job", "memory", "pids")
            ),
            "none /sys/fs/cgroup/unified cgroup2 ro 0 0",
            "none /proc/acpi tmpfs ro 0 0",
            "none /sys/firmware tmpfs ro 0 0",
            "none /etc/hosts 9p ro 0 0",
            "none /etc/hostname 9p ro 0 0",
            "none /etc/resolv.conf 9p ro 0 0",
            "none /run/.containerenv 9p ro 0 0",
            "none /.dockerenv 9p ro 0 0",
            "none /target tmpfs rw,nosuid,size=1572864k,mode=0755 0 0",
            "none /state tmpfs rw,nosuid,size=1048576k,mode=0700 0 0",
            "none /tmp tmpfs rw,nosuid,noexec,size=524288k,mode=1777 0 0",
            "none /out tmpfs rw,nosuid,size=65536k,mode=0700 0 0",
            "none /dev/shm tmpfs rw,nosuid,noexec,size=65536k,mode=1777 0 0",
            "none /in tmpfs rw,nosuid,noexec,size=131072k,mode=0755 0 0",
            "none /run/mantis tmpfs rw,nosuid,size=16384k,mode=0755 0 0",
        ]) + "\n"
        gl.validate_proc_mounts(live_mounts, include_harness_mounts=True)
        gl.validate_proc_mounts(
            live_mounts.replace("none /dev dev rw 0 0", "none /dev devtmpfs rw 0 0"),
            include_harness_mounts=True,
        )
        gl.validate_proc_mounts(
            live_mounts.replace("none /dev dev rw 0 0", "none /dev tmpfs rw,nosuid 0 0"),
            include_harness_mounts=True,
        )

        with self.assertRaises(gl.GvisorLaunchError) as ctx:
            gl.validate_proc_mounts(live_mounts + "none /run/secrets 9p ro 0 0\n", include_harness_mounts=True)
        self.assertIn("/run/secrets", str(ctx.exception))

        for label, bad_mounts, inc in (
            ("secrets-tmpfs", live_mounts + "none /run/secrets tmpfs rw 0 0\n", True),
            ("dev-extra-tmpfs", live_mounts + "none /dev/extra tmpfs rw 0 0\n", True),
            ("mnt-proc", live_mounts + "none /mnt proc rw 0 0\n", True),
            ("proc-dotdot", live_mounts + "none /proc/../etc tmpfs rw 0 0\n", True),
            ("missing-root", live_mounts.replace("none / 9p ro 0 0\n", ""), True),
            ("rw-root", live_mounts.replace("none / 9p ro 0 0", "none / 9p rw 0 0"), True),
            ("ro-rw-root", live_mounts.replace("none / 9p ro 0 0", "none / 9p ro,rw 0 0"), True),
            (
                "shm-no-nosuid",
                live_mounts.replace("/dev/shm tmpfs rw,nosuid,noexec,", "/dev/shm tmpfs rw,noexec,"),
                True,
            ),
            (
                "shm-no-noexec",
                live_mounts.replace("/dev/shm tmpfs rw,nosuid,noexec,", "/dev/shm tmpfs rw,nosuid,"),
                True,
            ),
            ("malformed", live_mounts + "none /proc\n", True),
            (
                "replay-in",
                _valid_proc_mounts(include_harness_mounts=False)
                + "none /in tmpfs rw,nosuid,noexec,size=131072k,mode=0755 0 0\n",
                False,
            ),
        ):
            with self.assertRaises(gl.GvisorLaunchError, msg=label):
                gl.validate_proc_mounts(bad_mounts, include_harness_mounts=inc)

        # Execute pure-POSIX in-guest shell checks under /bin/sh (and dash if installed).
        for snippet in (gl.GVISOR_VERSION_CHECK_SH, gl.PROC_STATUS_CHECK_SH, gl.PROC_NET_DEV_LO_ONLY_SH):
            self.assertNotIn("&&", snippet)
        shells = ["/bin/sh"]
        dash = shutil.which("dash")
        if dash and os.path.realpath(dash) != os.path.realpath("/bin/sh"):
            shells.append(dash)
        with tempfile.TemporaryDirectory() as td:
            fp = Path(td) / "probe"
            qfp = shlex.quote(str(fp))

            def _run_sh(shell: str, script: str, content: str, *args: str) -> int:
                fp.write_text(content, encoding="utf-8")
                return subprocess.run(
                    [shell, "-c", "set -e; " + script, "sh", *args],
                    capture_output=True,
                    text=True,
                    timeout=5,
                ).returncode

            ver_sh = gl.GVISOR_VERSION_CHECK_SH.replace("/proc/version", qfp)
            st_sh = gl.PROC_STATUS_CHECK_SH.replace("/proc/self/status", qfp)
            nd_sh = gl.PROC_NET_DEV_LO_ONLY_SH.replace("/proc/net/dev", qfp)
            z = "0000000000000000"
            one = "0000000000000001"
            two = "0000000000000002"

            def _status(*, ci=z, cp=z, ce=z, cb=one, ca=z, nnp="1", extra="") -> str:
                return (
                    f"Name:\tsh\nCapInh:\t{ci}\nCapPrm:\t{cp}\nCapEff:\t{ce}\n"
                    f"CapBnd:\t{cb}\nCapAmb:\t{ca}\nNoNewPrivs:\t{nnp}\n{extra}"
                )

            hdr = "Inter-|   Receive\n face |bytes packets\n"
            for shell in shells:
                for ok_ver in (
                    "Linux version 4.19.0-gvisor #1 SMP\n",
                    "Linux version 5.15.0-gvisor #1 SMP\n",
                    "Linux version 4.4.0 #1 SMP Sun Jan 10 15:06:54 PST 2016\n",
                ):
                    self.assertEqual(_run_sh(shell, ver_sh, ok_ver), 0, (shell, ok_ver))
                for bad_ver in ("Linux version 6.1.0-amd64 #1 SMP\n", ""):
                    self.assertNotEqual(_run_sh(shell, ver_sh, bad_ver), 0, (shell, bad_ver))

                self.assertEqual(_run_sh(shell, st_sh, _status(cb=one), "0"), 0, shell)
                self.assertEqual(_run_sh(shell, st_sh, _status(cp=one, ce=one), "1"), 0, shell)
                self.assertEqual(_run_sh(shell, st_sh, _status(cp=z, ce=z), "1"), 0, shell)
                for label, body, allow in (
                    ("eff1-no-allow", _status(ce=one), "0"),
                    ("prm1-no-allow", _status(cp=one), "0"),
                    ("eff2", _status(cp=two, ce=two), "1"),
                    ("inh1", _status(ci=one), "1"),
                    ("amb1", _status(ca=one), "1"),
                    ("nnp0", _status(nnp="0"), "0"),
                    ("missing-nnp", _status().replace("NoNewPrivs:\t1\n", ""), "0"),
                    ("dup-eff", _status(extra=f"CapEff:\t{z}\n"), "0"),
                    ("extra-field", _status(ce=f"{z} extra"), "0"),
                ):
                    self.assertNotEqual(_run_sh(shell, st_sh, body, allow), 0, (shell, label))

                self.assertEqual(_run_sh(shell, nd_sh, hdr + "    lo: 0 0\n"), 0, shell)
                self.assertEqual(_run_sh(shell, nd_sh, hdr + "    lo: 0 0"), 0, shell)
                for label, body in (
                    ("eth0", hdr + "    lo: 0 0\n  eth0: 0 0\n"),
                    ("empty", ""),
                    ("hdr-only", hdr),
                    ("dup-lo", hdr + "    lo: 0 0\n    lo: 0 0\n"),
                    ("lo0", hdr + "   lo0: 0 0\n"),
                    ("malformed", hdr + "    lo 0 0\n"),
                ):
                    self.assertNotEqual(_run_sh(shell, nd_sh, body), 0, (shell, label))

    def test_validate_container_inspect_rejects_runtime_mismatch(self) -> None:
        info = _make_image_info()
        gl.validate_container_inspect(
            _valid_container_inspect(tool="docker"),
            tool="docker",
            expected_runtime="runsc",
            image_info=info,
        )
        gl.validate_container_inspect(
            _valid_container_inspect(tool="podman"),
            tool="podman",
            expected_runtime="runsc",
            image_info=info,
        )

        # Podman accepts OCIRuntime="runsc" + HostConfig.Runtime="oci" and both
        # string and list Entrypoint; falls back to HostConfig.Runtime when
        # OCIRuntime is absent or empty.
        pod_list_ep = _valid_container_inspect(tool="podman")
        self.assertEqual(pod_list_ep["HostConfig"]["Runtime"], "oci")
        pod_list_ep["Config"]["Entrypoint"] = ["/bin/sleep"]
        gl.validate_container_inspect(
            pod_list_ep, tool="podman", expected_runtime="runsc", image_info=info
        )

        for empty_mode in ("absent", "empty"):
            pod_fallback = _valid_container_inspect(tool="podman")
            pod_fallback["HostConfig"]["Runtime"] = "runsc"
            if empty_mode == "absent":
                del pod_fallback["OCIRuntime"]
            else:
                pod_fallback["OCIRuntime"] = ""
            gl.validate_container_inspect(
                pod_fallback, tool="podman", expected_runtime="runsc", image_info=info
            )

        pod_empty_oci = _valid_container_inspect(tool="podman")
        pod_empty_oci["OCIRuntime"] = ""
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_container_inspect(
                pod_empty_oci, tool="podman", expected_runtime="runsc", image_info=info
            )

        # Docker mismatch.
        bad_docker = _valid_container_inspect(tool="docker", runtime="runc")
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_container_inspect(
                bad_docker, tool="docker", expected_runtime="runsc", image_info=info
            )

        # Podman OCIRuntime mismatch even if HostConfig.Runtime says runsc.
        bad_pod = _valid_container_inspect(tool="podman", runtime="runsc")
        bad_pod["HostConfig"]["Runtime"] = "runsc"
        bad_pod["OCIRuntime"] = "crun"
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_container_inspect(
                bad_pod, tool="podman", expected_runtime="runsc", image_info=info
            )

    def test_validate_container_inspect_rejects_volumes_mounts_healthcheck_entrypoint(self) -> None:
        info = _make_image_info()
        base = _valid_container_inspect()

        mutations = []
        m = copy.deepcopy(base)
        m["Config"]["Volumes"] = {"/var/data": {}}
        mutations.append(("volumes", m))

        m = copy.deepcopy(base)
        m["HostConfig"]["Binds"] = ["/host:/guest:ro"]
        mutations.append(("binds", m))

        for mtype in ("bind", "volume", "BIND"):
            m = copy.deepcopy(base)
            m["Mounts"].append({"Type": mtype, "Source": "/host", "Destination": "/guest"})
            mutations.append((f"mount-{mtype}", m))

        m = copy.deepcopy(base)
        m["Config"]["Entrypoint"] = "/bin/sleep"  # Docker requires list form
        mutations.append(("docker-str-entrypoint", m))

        m = copy.deepcopy(base)
        m["Config"]["Healthcheck"] = {"Test": ["CMD", "true"]}
        mutations.append(("healthcheck", m))

        m = copy.deepcopy(base)
        m["Config"]["Entrypoint"] = ["/bin/sh"]
        mutations.append(("entrypoint", m))

        m = copy.deepcopy(base)
        m["Config"]["Cmd"] = ["infinity"]
        mutations.append(("cmd", m))

        m = copy.deepcopy(base)
        m["HostConfig"]["NetworkMode"] = "bridge"
        mutations.append(("network", m))

        m = copy.deepcopy(base)
        m["HostConfig"]["ReadonlyRootfs"] = False
        mutations.append(("readonly", m))

        for label, obj in mutations:
            with self.assertRaises(gl.GvisorLaunchError, msg=label):
                gl.validate_container_inspect(
                    obj, tool="docker", expected_runtime="runsc", image_info=info
                )

        # Absent or empty Healthcheck.Test is allowed.
        for hc in (None, {}, {"Test": []}, {"Test": ["NONE"]}):
            ok = copy.deepcopy(base)
            ok["Config"]["Healthcheck"] = hc
            gl.validate_container_inspect(
                ok, tool="docker", expected_runtime="runsc", image_info=info
            )

    def test_validate_container_inspect_rejects_missing_isolation_and_mounts(self) -> None:
        info = _make_image_info()
        res = gl.HardenedResources(memory_mib=6144, cpus=2.0, pids_limit=512)
        base = _valid_container_inspect(
            tool="docker",
            include_harness_mounts=True,
            owner_token=_OWNER_TOKEN,
            container_id=_FAKE_CID,
            resources=res,
        )
        gl.validate_container_inspect(
            base,
            tool="docker",
            expected_runtime="runsc",
            image_info=info,
            expected_resources=res,
            include_harness_mounts=True,
            expected_owner_token=_OWNER_TOKEN,
            expected_container_id=_FAKE_CID,
        )

        # Union of HostConfig.Tmpfs and Mounts (Type=tmpfs with valid Options) is accepted.
        split = copy.deepcopy(base)
        del split["HostConfig"]["Tmpfs"]["/in"]
        split["Mounts"].append(
            {"Type": "tmpfs", "Destination": "/in", "Options": ["rw", "nosuid", "nodev", "noexec"]}
        )
        gl.validate_container_inspect(
            split,
            tool="docker",
            expected_runtime="runsc",
            image_info=info,
            expected_resources=res,
            include_harness_mounts=True,
        )

        # Missing required HostConfig isolation/resource fields fail closed.
        for field_name in ("NetworkMode", "ReadonlyRootfs", "Memory", "MemorySwap", "ShmSize", "PidsLimit"):
            bad = copy.deepcopy(base)
            del bad["HostConfig"][field_name]
            with self.assertRaises(gl.GvisorLaunchError, msg=f"missing-{field_name}"):
                gl.validate_container_inspect(
                    bad,
                    tool="docker",
                    expected_runtime="runsc",
                    image_info=info,
                    expected_resources=res,
                    include_harness_mounts=True,
                )

        # Wrong resource limits, image, container ID, owner label, or missing tmpfs.
        bad_cases: list[tuple[str, dict]] = []
        for label, key, val in (
            ("mem", "Memory", 8192 * 1024 * 1024),
            ("swap", "MemorySwap", _DEFAULT_MEM_BYTES * 2),
            ("shm", "ShmSize", 128 * 1024 * 1024),
            ("pids", "PidsLimit", 1024),
            ("pids-bool", "PidsLimit", True),
        ):
            b = copy.deepcopy(base)
            b["HostConfig"][key] = val
            bad_cases.append((label, b))

        b = copy.deepcopy(base)
        b["Image"] = "sha256:" + "f" * 64
        bad_cases.append(("image-mismatch", b))

        b = copy.deepcopy(base)
        del b["Image"]
        bad_cases.append(("image-missing", b))

        b = copy.deepcopy(base)
        b["Id"] = _OTHER_CID
        bad_cases.append(("cid-mismatch", b))

        b = copy.deepcopy(base)
        b["Config"]["Labels"] = {gl.OWNER_LABEL_KEY: _OTHER_OWNER_TOKEN}
        bad_cases.append(("owner-mismatch", b))

        b = copy.deepcopy(base)
        b["Config"]["Labels"] = {gl.OWNER_LABEL_KEY: "caf\u00e9"}
        bad_cases.append(("owner-non-ascii", b))

        b = copy.deepcopy(base)
        b["Config"]["Labels"] = None
        bad_cases.append(("owner-missing", b))

        for mnt in ("/target", "/state", "/tmp", "/out", "/in", "/run/mantis"):
            b = copy.deepcopy(base)
            del b["HostConfig"]["Tmpfs"][mnt]
            bad_cases.append((f"missing-tmpfs-{mnt}", b))

        for label, obj in bad_cases:
            with self.assertRaises(gl.GvisorLaunchError, msg=label):
                gl.validate_container_inspect(
                    obj,
                    tool="docker",
                    expected_runtime="runsc",
                    image_info=info,
                    expected_resources=res,
                    include_harness_mounts=True,
                    expected_owner_token=_OWNER_TOKEN,
                    expected_container_id=_FAKE_CID,
                )

        # Replay rejects harness-only tmpfs mounts.
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_container_inspect(
                base,
                tool="docker",
                expected_runtime="runsc",
                image_info=info,
                include_harness_mounts=False,
            )

        # Active /proc/mounts validation (nodev omitted by gVisor, mount stacking,
        # missing noexec/nosuid, and read-only 9p /dev/shm).
        gl.validate_proc_mounts(_valid_proc_mounts(include_harness_mounts=True), include_harness_mounts=True)
        gl.validate_proc_mounts(_valid_proc_mounts(include_harness_mounts=False), include_harness_mounts=False)
        gl.validate_proc_mounts(
            _valid_proc_mounts().replace("rw,nosuid,", "rw,nosuid,nodev,"),
            include_harness_mounts=True,
        )
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_proc_mounts(_valid_proc_mounts(include_harness_mounts=False), include_harness_mounts=True)
        no_noexec = _valid_proc_mounts().replace(
            "none /tmp tmpfs rw,nosuid,noexec,", "none /tmp tmpfs rw,nosuid,"
        )
        self.assertNotEqual(no_noexec, _valid_proc_mounts())
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_proc_mounts(no_noexec, include_harness_mounts=True)
        no_nosuid = _valid_proc_mounts().replace(
            "none /target tmpfs rw,nosuid,", "none /target tmpfs rw,"
        )
        self.assertNotEqual(no_nosuid, _valid_proc_mounts())
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_proc_mounts(no_nosuid, include_harness_mounts=True)
        ro_shm = _valid_proc_mounts() + "none /dev/shm 9p ro 0 0\n"
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_proc_mounts(ro_shm, include_harness_mounts=True)
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_proc_mounts(
                _valid_proc_mounts() + "overlay /out overlay rw,nosuid,nodev 0 0\n",
                include_harness_mounts=True,
            )

    def test_validate_container_inspect_tmpfs_options_and_podman_shm(self) -> None:
        info = _make_image_info()

        # Both Docker and Podman require `nodev` in HostConfig.Tmpfs[dest].
        for tool in ("docker", "podman"):
            obj = _valid_container_inspect(tool=tool, include_harness_mounts=True)
            obj["HostConfig"]["Tmpfs"]["/target"] = "rw,nosuid,exec,size=1536m"
            with self.assertRaises(gl.GvisorLaunchError, msg=f"{tool}-missing-nodev"):
                gl.validate_container_inspect(
                    obj, tool=tool, expected_runtime="runsc", image_info=info, include_harness_mounts=True
                )

            non_str = _valid_container_inspect(tool=tool, include_harness_mounts=True)
            non_str["HostConfig"]["Tmpfs"]["/tmp"] = ["rw", "nosuid", "nodev"]
            with self.assertRaises(gl.GvisorLaunchError, msg=f"{tool}-non-str-opts"):
                gl.validate_container_inspect(
                    non_str, tool=tool, expected_runtime="runsc", image_info=info, include_harness_mounts=True
                )

        # Podman accepts omitted or explicit `notmpcopyup`, and rejects `tmpcopyup`.
        pod_ok = _valid_container_inspect(tool="podman", include_harness_mounts=True)
        pod_ok["HostConfig"]["Tmpfs"]["/target"] = "rw,nosuid,nodev,exec,size=1536m,mode=0755,notmpcopyup"
        gl.validate_container_inspect(
            pod_ok, tool="podman", expected_runtime="runsc", image_info=info, include_harness_mounts=True
        )
        for dest in ("/target", "/state", "/tmp", "/out", "/in", "/run/mantis", "/dev/shm"):
            bad = _valid_container_inspect(tool="podman", include_harness_mounts=True)
            bad["HostConfig"]["Tmpfs"][dest] = "rw,nosuid,nodev,tmpcopyup"
            with self.assertRaises(gl.GvisorLaunchError, msg=f"tmpcopyup-{dest}"):
                gl.validate_container_inspect(
                    bad, tool="podman", expected_runtime="runsc", image_info=info, include_harness_mounts=True
                )
        both = _valid_container_inspect(tool="podman", include_harness_mounts=True)
        both["HostConfig"]["Tmpfs"]["/state"] = "rw,nosuid,nodev,notmpcopyup,tmpcopyup"
        with self.assertRaises(gl.GvisorLaunchError):
            gl.validate_container_inspect(
                both, tool="podman", expected_runtime="runsc", image_info=info, include_harness_mounts=True
            )

        # Podman requires /dev/shm in expected_tmpfs (harness and replay); Docker does not.
        for inc in (True, False):
            no_shm = _valid_container_inspect(tool="podman", include_harness_mounts=inc)
            del no_shm["HostConfig"]["Tmpfs"]["/dev/shm"]
            no_shm["Mounts"] = [m for m in no_shm["Mounts"] if m["Destination"] != "/dev/shm"]
            with self.assertRaises(gl.GvisorLaunchError, msg=f"podman-no-shm-{inc}"):
                gl.validate_container_inspect(
                    no_shm, tool="podman", expected_runtime="runsc", image_info=info, include_harness_mounts=inc
                )
            dock = _valid_container_inspect(tool="docker", include_harness_mounts=inc)
            self.assertNotIn("/dev/shm", dock["HostConfig"]["Tmpfs"])
            gl.validate_container_inspect(
                dock, tool="docker", expected_runtime="runsc", image_info=info, include_harness_mounts=inc
            )

        # Mounts-only fallback requires valid Mounts[].Options on every required dest.
        all_pod_dests = ("/target", "/state", "/tmp", "/out", "/in", "/run/mantis", "/dev/shm")
        pod_mounts_ok = _valid_container_inspect(tool="podman", include_harness_mounts=True)
        pod_mounts_ok["HostConfig"]["Tmpfs"] = None
        pod_mounts_ok["Mounts"] = [
            {"Type": "tmpfs", "Destination": d, "Options": ["rw", "nosuid", "nodev"]}
            for d in all_pod_dests
        ]
        gl.validate_container_inspect(
            pod_mounts_ok, tool="podman", expected_runtime="runsc", image_info=info, include_harness_mounts=True
        )

        # Comma-joined option strings in Mounts[].Options are parsed cleanly.
        pod_mounts_csv = copy.deepcopy(pod_mounts_ok)
        pod_mounts_csv["Mounts"][0]["Options"] = ["rw,nosuid,nodev,notmpcopyup"]
        gl.validate_container_inspect(
            pod_mounts_csv, tool="podman", expected_runtime="runsc", image_info=info, include_harness_mounts=True
        )

        # Missing options in both sources (null HostConfig.Tmpfs and absent/null/empty Options) fails closed.
        for mount_entry_extra in ({}, {"Options": None}, {"Options": []}):
            pod_no_opts = _valid_container_inspect(tool="podman", include_harness_mounts=True)
            pod_no_opts["HostConfig"]["Tmpfs"] = None
            pod_no_opts["Mounts"] = [
                {"Type": "tmpfs", "Destination": d, **mount_entry_extra}
                for d in all_pod_dests
            ]
            with self.assertRaises(gl.GvisorLaunchError, msg=f"no-opts-{mount_entry_extra!r}"):
                gl.validate_container_inspect(
                    pod_no_opts, tool="podman", expected_runtime="runsc", image_info=info, include_harness_mounts=True
                )

        # Single missing HostConfig.Tmpfs entry: fails without Mounts[].Options (or with
        # an ambiguous duplicate lacking Options), passes when Mounts[].Options is valid.
        for tool in ("docker", "podman"):
            one_missing = _valid_container_inspect(tool=tool, include_harness_mounts=True)
            del one_missing["HostConfig"]["Tmpfs"]["/in"]
            one_missing["Mounts"] = [{"Type": "tmpfs", "Destination": "/in"}]
            with self.assertRaises(gl.GvisorLaunchError, msg=f"{tool}-one-missing-no-opts"):
                gl.validate_container_inspect(
                    one_missing, tool=tool, expected_runtime="runsc", image_info=info, include_harness_mounts=True
                )
            one_missing["Mounts"] = [
                {"Type": "tmpfs", "Destination": "/in", "Options": ["rw", "nosuid", "nodev"]},
                {"Type": "tmpfs", "Destination": "/in"},
            ]
            with self.assertRaises(gl.GvisorLaunchError, msg=f"{tool}-one-missing-ambiguous-dup"):
                gl.validate_container_inspect(
                    one_missing, tool=tool, expected_runtime="runsc", image_info=info, include_harness_mounts=True
                )
            one_missing["Mounts"] = [
                {"Type": "tmpfs", "Destination": "/in", "Options": ["rw", "nosuid", "nodev"]},
            ]
            gl.validate_container_inspect(
                one_missing, tool=tool, expected_runtime="runsc", image_info=info, include_harness_mounts=True
            )

        # A Mounts entry without Options is allowed when HostConfig.Tmpfs supplies evidence.
        dock_with_mp = _valid_container_inspect(tool="docker", include_harness_mounts=True)
        dock_with_mp["Mounts"] = [{"Type": "tmpfs", "Destination": "/target"}]
        gl.validate_container_inspect(
            dock_with_mp, tool="docker", expected_runtime="runsc", image_info=info, include_harness_mounts=True
        )

        # Contradictory `dev` and malformed tokens rejected in either source.
        for tool in ("docker", "podman"):
            for bad_hc in ("rw,nosuid,nodev,dev", "rw,nosuid,dev", "", "rw,,nodev", "rw nodev"):
                obj = _valid_container_inspect(tool=tool, include_harness_mounts=True)
                obj["HostConfig"]["Tmpfs"]["/target"] = bad_hc
                with self.assertRaises(gl.GvisorLaunchError, msg=f"{tool}-hc-{bad_hc!r}"):
                    gl.validate_container_inspect(
                        obj, tool=tool, expected_runtime="runsc", image_info=info, include_harness_mounts=True
                    )
            for bad_m_opts in (
                ["rw", "nosuid"],
                ["rw", "nosuid", "nodev", "dev"],
                ["rw,nodev,dev"],
                [],
                "rw,nosuid,nodev",
                {"nodev": True},
                123,
                ["rw", "nodev", 1],
                ["rw", "nodev", ""],
                ["rw", "nodev", "   "],
                ["rw,nodev,"],
                ["rw nodev"],
                ["rw", "nodev\x00"],
            ):
                for keep_hc in (True, False):
                    obj = _valid_container_inspect(tool=tool, include_harness_mounts=True)
                    if not keep_hc:
                        del obj["HostConfig"]["Tmpfs"]["/target"]
                    obj["Mounts"] = [{"Type": "tmpfs", "Destination": "/target", "Options": bad_m_opts}]
                    with self.assertRaises(
                        gl.GvisorLaunchError, msg=f"{tool}-keep_hc={keep_hc}-m={bad_m_opts!r}"
                    ):
                        gl.validate_container_inspect(
                            obj, tool=tool, expected_runtime="runsc", image_info=info, include_harness_mounts=True
                        )

        # Podman `tmpcopyup` in Mounts[].Options is rejected both standalone and when
        # contradicting a clean HostConfig.Tmpfs entry.
        for keep_hc in (True, False):
            for bad_m_opts in (
                ["rw", "nosuid", "nodev", "tmpcopyup"],
                ["rw,nosuid,nodev,tmpcopyup"],
            ):
                obj = _valid_container_inspect(tool="podman", include_harness_mounts=True)
                if not keep_hc:
                    del obj["HostConfig"]["Tmpfs"]["/state"]
                obj["Mounts"] = [{"Type": "tmpfs", "Destination": "/state", "Options": bad_m_opts}]
                with self.assertRaises(gl.GvisorLaunchError, msg=f"pod-m-tmpcopyup-{keep_hc}-{bad_m_opts!r}"):
                    gl.validate_container_inspect(
                        obj, tool="podman", expected_runtime="runsc", image_info=info, include_harness_mounts=True
                    )

    def test_validate_container_inspect_rejects_proxy_and_unexpected_env_unlogged(self) -> None:
        proxy_url = _fake_proxy_url()
        secret = _fake_secret("env")
        # Include RSYNC_PROXY in image.Config.Env so only the non-empty *_PROXY
        # gate rejects it when still present in container Config.Env.
        info = _make_image_info((
            "PATH=/usr/local/go/bin:/usr/bin:/bin",
            "GOPATH=/go",
            f"HTTP_PROXY={proxy_url}",
            f"RSYNC_PROXY={proxy_url}",
        ))
        # Cleared HTTP_PROXY= passes.
        gl.validate_container_inspect(
            _valid_container_inspect(), tool="docker", expected_runtime="runsc", image_info=info
        )

        for bad_entry, needle in (
            (f"HTTP_PROXY={proxy_url}", proxy_url),
            (f"RSYNC_PROXY={proxy_url}", proxy_url),
            (f"NO_PROXY=*,{secret}", secret),
            (f"OPENAI_API_KEY={secret}", secret),
            (f"ANTHROPIC_API_KEY={secret}", secret),
            (f"INJECTED_VAR={secret}", secret),
            (f"GOPATH=/evil/{secret}", secret),
        ):
            obj = _valid_container_inspect()
            obj["Config"]["Env"].append(bad_entry)
            with self.assertRaises(gl.GvisorLaunchError, msg=bad_entry.split("=")[0]) as ctx:
                gl.validate_container_inspect(
                    obj, tool="docker", expected_runtime="runsc", image_info=info
                )
            self.assertNotIn(needle, str(ctx.exception))

    def test_build_hardened_create_and_exec_argv(self) -> None:
        res = gl.HardenedResources(memory_mib=6144, cpus=2.0, pids_limit=512)
        pod_argv = gl.build_hardened_create_argv(
            tool="podman",
            container_name="mantis-wh-1",
            runtime="runsc",
            image_id=_PINNED_ID,
            resources=res,
            workdir="/",
            include_harness_mounts=True,
            owner_token=_OWNER_TOKEN,
        )
        self.assertIn(f"--label={gl.OWNER_LABEL_KEY}={_OWNER_TOKEN}", pod_argv)
        self.assertEqual(pod_argv[pod_argv.index("--cap-drop=ALL") + 1], "--cap-add=CHOWN")
        for flag in (
            "--pull=never",
            "--runtime=runsc",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--cap-add=CHOWN",
            "--security-opt=no-new-privileges",
            "--ipc=private",
            "--init=false",
            "--pid=private",
            "--uts=private",
            "--user=0:0",
            "--no-healthcheck",
            "--log-driver=none",
            "--http-proxy=false",
            "--read-only-tmpfs=false",
            "--shm-size=64m",
            "--memory=6144m",
            "--memory-swap=6144m",
            "--cpus=2.0",
            "--pids-limit=512",
            "--tmpfs=/target:rw,nosuid,nodev,exec,size=1536m,mode=0755,notmpcopyup",
            "--tmpfs=/state:rw,nosuid,nodev,exec,size=1024m,mode=0700,notmpcopyup",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=512m,mode=1777,notmpcopyup",
            "--tmpfs=/out:rw,nosuid,nodev,exec,size=64m,mode=0700,notmpcopyup",
            "--tmpfs=/in:rw,nosuid,nodev,noexec,size=128m,mode=0755,notmpcopyup",
            "--tmpfs=/run/mantis:rw,nosuid,nodev,exec,size=16m,mode=0755,notmpcopyup",
            "--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777,notmpcopyup",
            "HTTP_PROXY=",
            "https_proxy=",
            f"NO_PROXY={gl.NO_PROXY_VALUE}",
            f"no_proxy={gl.NO_PROXY_VALUE}",
        ):
            self.assertIn(flag, pod_argv)
        self.assertFalse(any(a.startswith("--tmpfs=") and ("uid=" in a or "gid=" in a) for a in pod_argv))
        self.assertEqual(pod_argv[-3:], ["--entrypoint=/bin/sleep", _PINNED_ID, "21600"])

        pod_replay = gl.build_hardened_create_argv(
            tool="podman",
            container_name="mantis-gv-p1",
            runtime="runsc",
            image_id=_PINNED_ID,
            resources=res,
            workdir="/target",
            include_harness_mounts=False,
        )
        self.assertIn("--cap-add=CHOWN", pod_replay)
        self.assertIn("--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777,notmpcopyup", pod_replay)
        self.assertFalse(any(a.startswith("--tmpfs=/in:") for a in pod_replay))
        self.assertFalse(any(a.startswith("--tmpfs=/run/mantis:") for a in pod_replay))

        docker_harness = gl.build_hardened_create_argv(
            tool="docker",
            container_name="mantis-wh-d1",
            runtime="runsc",
            image_id=_PINNED_ID,
            resources=res,
            workdir="/",
            include_harness_mounts=True,
        )
        self.assertIn("--cap-drop=ALL", docker_harness)
        self.assertIn("--ipc=private", docker_harness)
        self.assertIn("--init=false", docker_harness)
        self.assertNotIn("--pid=private", docker_harness)
        self.assertNotIn("--uts=private", docker_harness)
        self.assertFalse(any(a.startswith("--cap-add") for a in docker_harness))
        for flag in (
            "--tmpfs=/target:rw,nosuid,nodev,exec,size=1536m,uid=1000,gid=1000,mode=0755",
            "--tmpfs=/state:rw,nosuid,nodev,exec,size=1024m,uid=1000,gid=1000,mode=0700",
            "--tmpfs=/tmp:rw,nosuid,nodev,noexec,size=512m,uid=0,gid=0,mode=1777",
            "--tmpfs=/out:rw,nosuid,nodev,exec,size=64m,uid=1000,gid=1000,mode=0700",
            "--tmpfs=/in:rw,nosuid,nodev,noexec,size=128m,uid=0,gid=0,mode=0755",
            "--tmpfs=/run/mantis:rw,nosuid,nodev,exec,size=16m,uid=0,gid=0,mode=0755",
        ):
            self.assertIn(flag, docker_harness)
        self.assertFalse(any("notmpcopyup" in a for a in docker_harness))
        self.assertFalse(any(a.startswith("--tmpfs=/dev/shm:") for a in docker_harness))

        docker_replay = gl.build_hardened_create_argv(
            tool="docker",
            container_name="mantis-gv-1",
            runtime="runsc",
            image_id=_PINNED_ID,
            resources=res,
            workdir="/target",
            include_harness_mounts=False,
        )
        self.assertNotIn("--http-proxy=false", docker_replay)
        self.assertNotIn("--read-only-tmpfs=false", docker_replay)
        self.assertIn("--ipc=private", docker_replay)
        self.assertIn("--init=false", docker_replay)
        self.assertNotIn("--pid=private", docker_replay)
        self.assertNotIn("--uts=private", docker_replay)
        self.assertFalse(any(a.startswith("--cap-add") for a in docker_replay))
        self.assertFalse(any(a.startswith("--tmpfs=/dev/shm:") for a in docker_replay))
        self.assertFalse(any(a.startswith("--tmpfs=/in:") for a in docker_replay))
        self.assertFalse(any(a.startswith("--tmpfs=/run/mantis:") for a in docker_replay))

        seeded = gl.filter_image_env(["GOPATH=/go"])
        exec_argv = gl.build_hardened_exec_argv(
            tool="docker",
            container_name="mantis-wh-1",
            user="1000:1000",
            seeded_env=seeded,
            cmd=["/opt/mantis/run-harness"],
            interactive=True,
            cwd="/state",
            extra_env={
                "MANTIS_PROXY_URL": "http://127.0.0.1:18080",
                "GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:18080",
                "GEMINI_API_KEY": "mantis-proxy-unused",
            },
        )
        self.assertNotIn("-t", exec_argv)
        self.assertEqual(exec_argv[:9], ["docker", "exec", "-i", "-u", "1000:1000", "-w", "/state", "mantis-wh-1", "env"])
        self.assertEqual(exec_argv[9], "-i")
        self.assertIn("GEMINI_API_KEY=mantis-proxy-unused", exec_argv)
        self.assertEqual(exec_argv[-1], "/opt/mantis/run-harness")

        with self.assertRaises(gl.GvisorLaunchError):
            gl.build_hardened_exec_argv(
                tool="docker",
                container_name="mantis-wh-1",
                user="1000:1000",
                seeded_env=seeded,
                cmd=["/bin/true"],
                extra_env={"HTTP_PROXY": "http://127.0.0.1:9999"},
            )

        # Control execs isolate from image PATH/LD_*, while BYO PATH stays allowed for run_harness.
        self.assertEqual(
            gl.filter_image_env(["PATH=/state/bin:/usr/bin:/bin"])["PATH"],
            "/state/bin:/usr/bin:/bin",
        )
        direct_argv = gl.build_control_exec_argv(
            tool="docker",
            container_name=_FAKE_CID,
            user="0:0",
            cmd=["/run/mantis/mantis-bridge", "scan-uid", "--uid", "1000"],
            direct=True,
        )
        self.assertEqual(
            direct_argv,
            [
                "docker", "exec", "-u", "0:0", "-w", "/", _FAKE_CID,
                "/run/mantis/mantis-bridge", "scan-uid", "--uid", "1000",
            ],
        )
        with self.assertRaises(gl.GvisorLaunchError):
            gl.build_control_exec_argv(
                tool="docker",
                container_name=_FAKE_CID,
                user="0:0",
                cmd=["mantis-bridge", "scan-uid"],
                direct=True,
            )
        ctrl_argv = gl.build_control_exec_argv(
            tool="podman",
            container_name=_FAKE_CID,
            user="1000:1000",
            cmd=["/bin/sh", "-c", "true"],
            interactive=True,
        )
        self.assertEqual(
            ctrl_argv,
            [
                "podman", "exec", "-i", "-u", "1000:1000", "-w", "/",
                "-e", "LD_PRELOAD=", "-e", "LD_LIBRARY_PATH=", "-e", "LD_AUDIT=",
                _FAKE_CID, "/usr/bin/env", "-i",
                "HOME=/", "LANG=C.UTF-8", "PATH=/usr/local/bin:/usr/bin:/bin", "TMPDIR=/tmp",
                "/bin/sh", "-c", "true",
            ],
        )

    def test_build_hardened_start_argv_and_rootless_probe(self) -> None:
        res = gl.HardenedResources(memory_mib=6144, cpus=2.0, pids_limit=512)
        self.assertNotIn("&&", gl.PODMAN_CHOWN_SCRIPT)
        self.assertIn("chown -h 1000:1000 /target /state /out", gl.PODMAN_CHOWN_SCRIPT)
        self.assertEqual(
            gl.build_hardened_start_argv(tool="docker", container_id=_FAKE_CID, resources=res),
            ["docker", "start", _FAKE_CID],
        )
        with self.assertRaises(gl.GvisorLaunchError):
            gl.build_hardened_start_argv(
                tool="docker", container_id=_FAKE_CID, resources=res, rootless_podman=True
            )
        with self.assertRaises(gl.GvisorLaunchError):
            gl.build_hardened_start_argv(tool="podman", container_id="not-a-cid", resources=res)

        # Rootful Podman passes --runtime-flag=network=none and does not need systemd-run.
        with mock.patch("shutil.which", return_value=None):
            self.assertEqual(
                gl.build_hardened_start_argv(
                    tool="podman", container_id=_FAKE_CID, resources=res, rootless_podman=False
                ),
                ["podman", "--runtime-flag=network=none", "start", _FAKE_CID],
            )
            with self.assertRaises(gl.GvisorLaunchError) as ctx:
                gl.build_hardened_start_argv(
                    tool="podman", container_id=_FAKE_CID, resources=res, rootless_podman=True
                )
            self.assertIn("systemd-run", str(ctx.exception))

        with mock.patch("shutil.which", return_value="/usr/bin/systemd-run"):
            self.assertEqual(
                gl.build_hardened_start_argv(
                    tool="podman", container_id=_FAKE_CID, resources=res, rootless_podman=True
                ),
                [
                    "systemd-run",
                    "--user",
                    "--scope",
                    "--collect",
                    "--quiet",
                    f"--unit=mantis-wh-{_FAKE_CID[:16]}",
                    "-p",
                    "MemoryMax=6144M",
                    "-p",
                    "MemorySwapMax=0",
                    "-p",
                    "TasksMax=512",
                    "-p",
                    "CPUQuota=200%",
                    "podman",
                    "--runtime-flag=network=none",
                    "--runtime-flag=ignore-cgroups",
                    "start",
                    _FAKE_CID,
                ],
            )
            max_cpus = ((1 << 63) - 1) // 1_000_000_000
            for cpus, want_quota in (
                (0.001, "CPUQuota=1%"),
                (1.5, "CPUQuota=150%"),
                (16.0, "CPUQuota=1600%"),
                (64.0, "CPUQuota=6400%"),
                (float(max_cpus), f"CPUQuota={max_cpus * 100}%"),
            ):
                argv = gl.build_hardened_start_argv(
                    tool="podman",
                    container_id=_FAKE_CID,
                    resources=gl.HardenedResources(cpus=cpus),
                    rootless_podman=True,
                )
                self.assertIn(want_quota, argv)

        # Rootless probe fails closed on invalid output, error rc, or timeout.
        with mock.patch("subprocess.run") as m:
            self.assertFalse(gl.probe_podman_rootless("docker"))
        self.assertEqual(m.call_count, 0)
        for out, want in (("true\n", True), ("false\n", False)):
            with mock.patch(
                "subprocess.run",
                return_value=mock.MagicMock(returncode=0, stdout=out, stderr=""),
            ) as m:
                self.assertIs(gl.probe_podman_rootless("podman"), want)
            self.assertEqual(
                m.call_args.args[0],
                ["podman", "info", "--format", "{{.Host.Security.Rootless}}"],
            )
        for bad in ("", "True", "1", "<no value>", "true false"):
            with mock.patch(
                "subprocess.run",
                return_value=mock.MagicMock(returncode=0, stdout=bad, stderr=""),
            ):
                with self.assertRaises(gl.GvisorLaunchError, msg=repr(bad)):
                    gl.probe_podman_rootless("podman")
        with self.assertRaises(gl.GvisorLaunchError):
            gl.parse_podman_rootless(b"\xff")
        with mock.patch(
            "subprocess.run",
            return_value=mock.MagicMock(returncode=125, stdout="false\n", stderr="err"),
        ):
            with self.assertRaises(gl.GvisorLaunchError):
                gl.probe_podman_rootless("podman")
        with mock.patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["podman"], timeout=10),
        ):
            with self.assertRaises(gl.GvisorLaunchError):
                gl.probe_podman_rootless("podman")

        self.assertEqual(gl.parse_container_pid(b"4242\n"), 4242)
        for bad_pid in (b"0", b"-1", b"", b"<no value>", b"12 34", b"0123", b"\xff"):
            with self.assertRaises(gl.GvisorLaunchError, msg=repr(bad_pid)):
                gl.parse_container_pid(bad_pid)

    def test_verify_rootless_podman_cgroup_pass_and_fail_closed(self) -> None:
        unit = gl.rootless_podman_scope_unit(_FAKE_CID)
        res = gl.HardenedResources(memory_mib=6144, cpus=2.0, pids_limit=512)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            proc_root, cg_root, scope_dir = _make_fake_cgroup(root, pid=4242, unit=unit, resources=res)
            gl.verify_rootless_podman_cgroup(
                4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
            )

            # Hybrid cgroup file with a single 0:: entry passes.
            rel = f"/user.slice/user-1000.slice/user@1000.service/app.slice/{unit}.scope"
            (proc_root / "4242" / "cgroup").write_text(
                f"1:name=systemd:/user.slice\n0::{rel}\n", encoding="utf-8"
            )
            gl.verify_rootless_podman_cgroup(
                4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
            )

            # Exact integer cross-multiply for fractional/min/max CPUs and custom period.
            for cpus, cpu_max in (
                (0.001, "1000 100000\n"),
                (1.5, "300000 200000\n"),
                (16.0, "1600000 100000\n"),
                (64.0, "6400000 100000\n"),
            ):
                (scope_dir / "cpu.max").write_text(cpu_max, encoding="utf-8")
                gl.verify_rootless_podman_cgroup(
                    4242,
                    expected_unit=unit,
                    resources=gl.HardenedResources(cpus=cpus),
                    proc_root=proc_root,
                    cgroup_root=cg_root,
                )
            (scope_dir / "cpu.max").write_text("200000 100000\n", encoding="utf-8")

            # Invalid PID / unit / missing local PID (e.g. remote Podman).
            for bad_pid in (0, -1, True, 99999):
                with self.assertRaises(gl.GvisorLaunchError, msg=repr(bad_pid)):
                    gl.verify_rootless_podman_cgroup(
                        bad_pid, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root  # type: ignore[arg-type]
                    )
            for bad_unit in ("", "../x", "a..b", f"{unit}.scope"):
                with self.assertRaises(gl.GvisorLaunchError, msg=repr(bad_unit)):
                    gl.verify_rootless_podman_cgroup(
                        4242, expected_unit=bad_unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                    )

            # Malformed /proc/<pid>/cgroup, wrong scope, and traversal paths.
            for bad_cg in (
                "",
                "1:memory:/user.slice\n",
                f"0::{rel}\n0::{rel}\n",
                "0::/user.slice/other.scope\n",
                f"0::/user.slice/evil-{unit}.scope\n",
                f"0::{rel} (deleted)\n",
                f"0::{rel}/\n",
                f"0::user.slice/{unit}.scope\n",
                f"0::/user.slice//{unit}.scope\n",
                f"0::/user.slice/./{unit}.scope\n",
                f"0::/user.slice/../user.slice/user-1000.slice/user@1000.service/app.slice/{unit}.scope\n",
            ):
                (proc_root / "4242" / "cgroup").write_text(bad_cg, encoding="utf-8")
                with self.assertRaises(gl.GvisorLaunchError, msg=repr(bad_cg)):
                    gl.verify_rootless_podman_cgroup(
                        4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                    )
            (proc_root / "4242" / "cgroup").write_text(f"0::{rel}\n", encoding="utf-8")

            # Missing files and mismatched values fail closed.
            defaults = {
                "memory.max": f"{_DEFAULT_MEM_BYTES}\n",
                "memory.swap.max": "0\n",
                "pids.max": "512\n",
                "cpu.max": "200000 100000\n",
            }
            for fname, orig in defaults.items():
                p = scope_dir / fname
                p.unlink()
                with self.assertRaises(gl.GvisorLaunchError, msg=f"missing-{fname}"):
                    gl.verify_rootless_podman_cgroup(
                        4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                    )
                p.write_text(orig, encoding="utf-8")

            bad_values = (
                ("memory.max", "max\n"),
                ("memory.max", f"{_DEFAULT_MEM_BYTES + 1}\n"),
                ("memory.max", "-1\n"),
                ("memory.swap.max", "1\n"),
                ("memory.swap.max", "max\n"),
                ("pids.max", "513\n"),
                ("pids.max", "max\n"),
                ("cpu.max", "max 100000\n"),
                ("cpu.max", "200001 100000\n"),
                ("cpu.max", "0 100000\n"),
                ("cpu.max", "200000 0\n"),
                ("cpu.max", "200000\n"),
                ("cpu.max", "200000 100000 extra\n"),
            )
            for fname, bad_val in bad_values:
                p = scope_dir / fname
                p.write_text(bad_val, encoding="utf-8")
                with self.assertRaises(gl.GvisorLaunchError, msg=f"{fname}={bad_val!r}"):
                    gl.verify_rootless_podman_cgroup(
                        4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                    )
                p.write_text(defaults[fname], encoding="utf-8")

            # Symlinks (intermediate dir, scope dir, leaf file, /proc/<pid>/cgroup) and FIFO rejected.
            (cg_root / "link.slice").symlink_to(scope_dir.parent)
            (proc_root / "4242" / "cgroup").write_text(f"0::/link.slice/{unit}.scope\n", encoding="utf-8")
            with self.assertRaises(gl.GvisorLaunchError):
                gl.verify_rootless_podman_cgroup(
                    4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                )

            (cg_root / "real.slice").mkdir()
            (cg_root / "real.slice" / f"{unit}.scope").symlink_to(scope_dir)
            (proc_root / "4242" / "cgroup").write_text(f"0::/real.slice/{unit}.scope\n", encoding="utf-8")
            with self.assertRaises(gl.GvisorLaunchError):
                gl.verify_rootless_podman_cgroup(
                    4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                )
            (proc_root / "4242" / "cgroup").write_text(f"0::{rel}\n", encoding="utf-8")

            ext_mem = root / "ext_mem"
            ext_mem.write_text(defaults["memory.max"], encoding="utf-8")
            (scope_dir / "memory.max").unlink()
            (scope_dir / "memory.max").symlink_to(ext_mem)
            with self.assertRaises(gl.GvisorLaunchError):
                gl.verify_rootless_podman_cgroup(
                    4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                )
            (scope_dir / "memory.max").unlink()
            os.mkfifo(scope_dir / "memory.max")
            with self.assertRaises(gl.GvisorLaunchError):
                gl.verify_rootless_podman_cgroup(
                    4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                )
            (scope_dir / "memory.max").unlink()
            (scope_dir / "memory.max").write_text(defaults["memory.max"], encoding="utf-8")

            ext_cg = root / "ext_cg"
            ext_cg.write_text(f"0::{rel}\n", encoding="utf-8")
            (proc_root / "4242" / "cgroup").unlink()
            (proc_root / "4242" / "cgroup").symlink_to(ext_cg)
            with self.assertRaises(gl.GvisorLaunchError):
                gl.verify_rootless_podman_cgroup(
                    4242, expected_unit=unit, resources=res, proc_root=proc_root, cgroup_root=cg_root
                )

    def test_build_hardened_exec_argv_enforces_extra_env_allowlist(self) -> None:
        seeded = gl.filter_image_env(["GOPATH=/go"])
        secret = _fake_secret("extra")
        allowed = {
            "MANTIS_PROXY_URL": "http://127.0.0.1:18080",
            "GOOGLE_GEMINI_BASE_URL": "http://127.0.0.1:65535",
            "MANTIS_TASK_FILE": "/in/task.json",
            "MANTIS_OUT_DIR": "/out",
            "GEMINI_API_KEY": "mantis-proxy-unused",
            "NO_PROXY": gl.NO_PROXY_VALUE,
            "no_proxy": gl.NO_PROXY_VALUE,
        }
        argv = gl.build_hardened_exec_argv(
            tool="docker",
            container_name=_FAKE_CID,
            user="1000:1000",
            seeded_env=seeded,
            cmd=["/opt/mantis/run-harness"],
            extra_env=allowed,
        )
        for k, v in allowed.items():
            self.assertIn(f"{k}={v}", argv)

        rejected = (
            ("GEMINI_API_KEY", secret),
            ("GOOGLE_APPLICATION_CREDENTIALS", f"/tmp/{secret}.json"),
            ("google_application_credentials", "/tmp/adc.json"),
            ("ANTHROPIC_API_KEY", "mantis-proxy-unused"),
            ("OPENAI_API_KEY", secret),
            ("CUSTOM_TOKEN", secret),
            ("MANTIS_PROXY_URL", "http://127.0.0.1:0"),
            ("MANTIS_PROXY_URL", "http://127.0.0.1:65536"),
            ("MANTIS_PROXY_URL", "http://127.0.0.1:18080/v1"),
            ("MANTIS_PROXY_URL", "https://127.0.0.1:18080"),
            ("GOOGLE_GEMINI_BASE_URL", "http://localhost:18080"),
            ("MANTIS_TASK_FILE", "/etc/passwd"),
            ("MANTIS_OUT_DIR", "/target"),
            ("NO_PROXY", "*"),
            ("PATH", "/target/bin"),
            ("LD_PRELOAD", "/target/evil.so"),
            ("HOME", "/tmp"),
            ("UNRELATED_HOST_VAR", secret),
        )
        for key, val in rejected:
            with self.assertRaises(gl.GvisorLaunchError, msg=key) as ctx:
                gl.build_hardened_exec_argv(
                    tool="docker",
                    container_name=_FAKE_CID,
                    user="1000:1000",
                    seeded_env=seeded,
                    cmd=["/bin/true"],
                    extra_env={key: val},
                )
            self.assertNotIn(secret, str(ctx.exception))

    def test_resolve_proxy_binaries_exact_paths_and_no_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            gk, hb, gb = _make_proxy_repo(root, arch="amd64")
            bins = gl.resolve_proxy_binaries("amd64", repo_root=root)
            self.assertEqual(bins.gatekeeper, gk)
            self.assertEqual(bins.host_bridge, hb)
            self.assertEqual(bins.guest_bridge, gb)
            self.assertEqual(
                bins.gatekeeper_sha256,
                hashlib.sha256(b"fake-gatekeeper-binary").hexdigest(),
            )

            # Architecture mismatch fails closed.
            with self.assertRaises(RuntimeError):
                gl.resolve_proxy_binaries("arm64", repo_root=root)
            with self.assertRaises(RuntimeError):
                gl.resolve_proxy_binaries("riscv64", repo_root=root)

            # Non-executable host bridge fails (no fallback to musl).
            hb.chmod(0o644)
            with self.assertRaises(gl.GvisorLaunchError):
                gl.resolve_proxy_binaries("amd64", repo_root=root)
            hb.unlink()
            with self.assertRaises(gl.GvisorLaunchError):
                gl.resolve_proxy_binaries("amd64", repo_root=root)

            # Symlinked host bridge fails.
            hb.symlink_to(gb)
            gb.chmod(0o755)
            with self.assertRaises(gl.GvisorLaunchError):
                gl.resolve_proxy_binaries("amd64", repo_root=root)

            # Default ignores MANTIS_HOME.
            with mock.patch.dict(os.environ, {"MANTIS_HOME": str(root)}):
                with mock.patch.object(gl, "install_root", return_value=root / "other" / "reference"):
                    with self.assertRaises(gl.GvisorLaunchError):
                        gl.resolve_gatekeeper_binary()

    def test_remove_container_verified(self) -> None:
        # rc == 0 succeeds without inspect.
        with mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout="", stderr="")) as m:
            gl.remove_container_verified("docker", "mantis-wh-1")
        self.assertEqual(m.call_count, 1)

        # rc != 0 with "No such container" inspect succeeds.
        with mock.patch(
            "subprocess.run",
            side_effect=[
                mock.MagicMock(returncode=1, stdout="", stderr="failed"),
                mock.MagicMock(returncode=1, stdout="", stderr="Error: No such container: mantis-wh-1"),
            ],
        ):
            gl.remove_container_verified("docker", "mantis-wh-1")

        # rc != 0 with non-zero inspect lacking absent-container wording (incl.
        # generic "no such file or directory" socket errors) fails closed.
        for err_msg in (
            "Cannot connect to daemon",
            "dial unix /var/run/docker.sock: connect: no such file or directory",
            "SANDBOX-ERROR: [Errno 2] No such file or directory: 'docker'",
            "Error: no such host",
        ):
            with mock.patch(
                "subprocess.run",
                side_effect=[
                    mock.MagicMock(returncode=1, stdout="", stderr="daemon down"),
                    mock.MagicMock(returncode=1, stdout="", stderr=err_msg),
                ],
            ):
                with self.assertRaises(gl.GvisorLaunchError, msg=err_msg):
                    gl.remove_container_verified("docker", "mantis-wh-1")

        # rc != 0 with container still present (inspect rc == 0) fails closed without leaking JSON.
        secret = _fake_secret("rm")
        with mock.patch(
            "subprocess.run",
            side_effect=[
                mock.MagicMock(returncode=1, stdout="", stderr="busy"),
                mock.MagicMock(returncode=0, stdout=f'[{{"Env":["X={secret}"]}}]', stderr=""),
            ],
        ):
            with self.assertRaises(gl.GvisorLaunchError) as ctx:
                gl.remove_container_verified("docker", "mantis-wh-1")
        self.assertNotIn(secret, str(ctx.exception))

    def test_remove_container_if_owned_conflict_and_missing_socket(self) -> None:
        # Foreign container (name conflict) is left untouched: zero rm -f calls.
        foreign = json.dumps([_valid_container_inspect(container_id=_OTHER_CID, owner_token=_OTHER_OWNER_TOKEN)])
        calls: list[list[str]] = []

        def _foreign_run(argv, **_kw):
            calls.append(list(argv))
            if argv[1:3] == ["container", "inspect"]:
                return mock.MagicMock(returncode=0, stdout=foreign, stderr="")
            return mock.MagicMock(returncode=0, stdout="", stderr="")

        with mock.patch("subprocess.run", side_effect=_foreign_run):
            removed = gl.remove_container_if_owned("docker", "mantis-wh-1", owner_token=_OWNER_TOKEN)
        self.assertFalse(removed)
        self.assertEqual(calls, [["docker", "container", "inspect", "mantis-wh-1"]])

        # Unlabeled container is also left untouched.
        unlabeled = json.dumps([_valid_container_inspect(container_id=_OTHER_CID, owner_token=None)])
        with mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout=unlabeled, stderr="")) as m:
            self.assertFalse(gl.remove_container_if_owned("docker", "mantis-wh-1", owner_token=_OWNER_TOKEN))
        self.assertEqual(m.call_count, 1)

        # Matching label removes by immutable container ID, not by name.
        owned = json.dumps([_valid_container_inspect(container_id=_FAKE_CID, owner_token=_OWNER_TOKEN)])
        calls.clear()

        def _owned_run(argv, **_kw):
            calls.append(list(argv))
            if argv[1:3] == ["container", "inspect"]:
                return mock.MagicMock(returncode=0, stdout=owned, stderr="")
            return mock.MagicMock(returncode=0, stdout="", stderr="")

        with mock.patch("subprocess.run", side_effect=_owned_run):
            self.assertTrue(gl.remove_container_if_owned("docker", "mantis-wh-1", owner_token=_OWNER_TOKEN))
        self.assertEqual(
            calls,
            [
                ["docker", "container", "inspect", "mantis-wh-1"],
                ["docker", "rm", "-f", _FAKE_CID],
            ],
        )

        # Absent container returns False; missing engine socket raises.
        with mock.patch(
            "subprocess.run",
            return_value=mock.MagicMock(returncode=125, stdout="[]\n", stderr="Error: no such container mantis-wh-1"),
        ):
            self.assertFalse(gl.remove_container_if_owned("podman", "mantis-wh-1", owner_token=_OWNER_TOKEN))

        with mock.patch(
            "subprocess.run",
            return_value=mock.MagicMock(
                returncode=1,
                stdout="",
                stderr="dial unix /run/podman/podman.sock: connect: no such file or directory",
            ),
        ):
            with self.assertRaises(gl.GvisorLaunchError):
                gl.remove_container_if_owned("podman", "mantis-wh-1", owner_token=_OWNER_TOKEN)

        # Non-ASCII / surrogate foreign owner label returns False without TypeError or rm.
        for bad_label in ("caf\u00e9", "\ud800"):
            payload = json.dumps([_valid_container_inspect(container_id=_OTHER_CID, owner_token=bad_label)])
            with mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout=payload, stderr="")) as m:
                self.assertFalse(gl.remove_container_if_owned("docker", "mantis-wh-1", owner_token=_OWNER_TOKEN))
            self.assertEqual(m.call_count, 1)


class TestGvisorHarnessSandbox(unittest.IsolatedAsyncioTestCase):
    def _new_sandbox(self, repo_root: Path, *, tool: str = "docker") -> hm.GvisorHarnessSandbox:
        with mock.patch("shutil.which", return_value=f"/usr/bin/{tool}"):
            sb = hm.GvisorHarnessSandbox(
                image="mantis-antigravity:latest",
                container_tool=tool,
                repo_root=repo_root,
            )
        self.assertIsInstance(sb, hm.HarnessSandbox)
        return sb

    async def _preflight(
        self,
        sb: hm.GvisorHarnessSandbox,
        *,
        rootless: bool = False,
        has_systemd_run: bool = True,
    ) -> str:
        def _fake_run(argv, **_kw):
            if "{{.Host.Security.Rootless}}" in argv:
                return mock.MagicMock(returncode=0, stdout="true\n" if rootless else "false\n", stderr="")
            if "info" in argv:
                out = _valid_runtime_info(sb.tool)
                return mock.MagicMock(returncode=0, stdout=out, stderr="")
            if argv[1:3] == ["image", "inspect"]:
                img_id = _PINNED_HEX if sb.tool == "podman" else _PINNED_ID
                return mock.MagicMock(
                    returncode=0, stdout=json.dumps([_valid_image_inspect(image_id=img_id)]), stderr=""
                )
            raise AssertionError(f"unexpected argv: {argv}")

        which_ret = "/usr/bin/systemd-run" if has_systemd_run else None
        with (
            mock.patch("subprocess.run", side_effect=_fake_run),
            mock.patch("shutil.which", return_value=which_ret),
        ):
            return await sb.preflight()

    async def test_start_checks_byo_utils_stages_bridge_and_cleans_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_proxy_repo(root)
            sb = self._new_sandbox(root)
            self.assertEqual(await self._preflight(sb), _PINNED_ID)
            self.assertEqual(sb.architecture, "amd64")
            self.assertIsNotNone(sb.gatekeeper_sha256)

            seen: list[list[str]] = []
            staged_tar_bytes = b""

            async def _fake_exec(*argv, **kwargs):
                nonlocal staged_tar_bytes
                cmd = list(argv)
                seen.append(cmd)
                if cmd[1] == "create":
                    return _FakeAsyncProc(rc=0, stdout_chunks=[f"{_FAKE_CID}\n".encode("ascii")])
                if cmd[1:3] == ["container", "inspect"]:
                    payload = json.dumps([
                        _valid_container_inspect(
                            container_id=_FAKE_CID,
                            owner_token=sb._owner_token,
                            include_harness_mounts=True,
                        )
                    ]).encode("utf-8")
                    return _FakeAsyncProc(rc=0, stdout_chunks=[payload])
                if "/run/mantis" in cmd and "tar" in cmd:
                    fd = kwargs["stdin"]
                    staged_tar_bytes = os.pread(fd, 65536, 0)
                    return _FakeAsyncProc(rc=0)
                if "0:0" in cmd and cmd[1] == "exec":
                    return _FakeAsyncProc(rc=0, stdout_chunks=[_valid_proc_mounts().encode("utf-8")])
                return _FakeAsyncProc(rc=0)

            with mock.patch("asyncio.create_subprocess_exec", side_effect=_fake_exec):
                await sb.start()

            self.assertNotIn("&&", hm._BYO_ROOT_CHECK_SCRIPT)
            self.assertNotIn("&&", hm._BYO_GUEST_CHECK_SCRIPT)
            self.assertEqual(seen[0][1], "create")
            self.assertIn(f"--label={gl.OWNER_LABEL_KEY}={sb._owner_token}", seen[0])
            self.assertEqual(seen[1], ["docker", "container", "inspect", _FAKE_CID])
            self.assertEqual(seen[2], ["docker", "start", _FAKE_CID])
            self.assertIn("0:0", seen[3])
            self.assertIn(_FAKE_CID, seen[3])
            self.assertIn("/usr/bin/env", seen[3])
            self.assertIn("LD_PRELOAD=", seen[3])
            self.assertNotIn("GOPATH=/go", seen[3])
            self.assertEqual(seen[3][-2:], ["sh", "0"])
            self.assertIn("1000:1000", seen[4])
            self.assertIn(_FAKE_CID, seen[4])
            self.assertEqual(seen[4][-2:], ["sh", "0"])
            self.assertIn("0:0", seen[5])
            self.assertIn(_FAKE_CID, seen[5])
            with tarfile.open(fileobj=io.BytesIO(staged_tar_bytes), mode="r|") as tf:
                members = [(m.name, m.mode, m.uid, m.gid) for m in tf]
            self.assertEqual(members, [("mantis-bridge", 0o555, 0, 0)])

            # Disallowed stage_tar destination is rejected.
            with self.assertRaises(hm.HarnessSandboxError):
                await sb.stage_tar(root / "nope.tar", "/etc", readonly=True)

            # Failing BYO preflight triggers verified rm -f by immutable ID and raises.
            sb2 = self._new_sandbox(root)
            await self._preflight(sb2)
            rm_calls: list[list[str]] = []

            async def _fail_byo(*argv, **_kwargs):
                cmd = list(argv)
                if cmd[1] == "create":
                    return _FakeAsyncProc(rc=0, stdout_chunks=[f"{_FAKE_CID}\n".encode("ascii")])
                if cmd[1:3] == ["container", "inspect"]:
                    return _FakeAsyncProc(
                        rc=0,
                        stdout_chunks=[json.dumps([
                            _valid_container_inspect(container_id=_FAKE_CID, owner_token=sb2._owner_token)
                        ]).encode("utf-8")],
                    )
                if "0:0" in cmd and cmd[1] == "exec":
                    return _FakeAsyncProc(rc=0, stdout_chunks=[_valid_proc_mounts().encode("utf-8")])
                if "1000:1000" in cmd:
                    return _FakeAsyncProc(rc=1, stderr_chunks=[b"tar: unrecognized option --format=pax"])
                return _FakeAsyncProc(rc=0)

            def _fake_rm(argv, **_kw):
                rm_calls.append(list(argv))
                return mock.MagicMock(returncode=0, stdout="", stderr="")

            with (
                mock.patch("asyncio.create_subprocess_exec", side_effect=_fail_byo),
                mock.patch("subprocess.run", side_effect=_fake_rm),
            ):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb2.start()
            self.assertEqual(rm_calls, [["docker", "rm", "-f", _FAKE_CID]])

            # Missing active /in mount in /proc/mounts fails start() and removes by ID.
            sb_mnt = self._new_sandbox(root)
            await self._preflight(sb_mnt)
            mnt_rm_calls: list[list[str]] = []

            async def _missing_mount(*argv, **_kwargs):
                cmd = list(argv)
                if cmd[1] == "create":
                    return _FakeAsyncProc(rc=0, stdout_chunks=[f"{_FAKE_CID}\n".encode("ascii")])
                if cmd[1:3] == ["container", "inspect"]:
                    return _FakeAsyncProc(
                        rc=0,
                        stdout_chunks=[json.dumps([
                            _valid_container_inspect(container_id=_FAKE_CID, owner_token=sb_mnt._owner_token)
                        ]).encode("utf-8")],
                    )
                if "0:0" in cmd and cmd[1] == "exec":
                    return _FakeAsyncProc(
                        rc=0,
                        stdout_chunks=[_valid_proc_mounts(include_harness_mounts=False).encode("utf-8")],
                    )
                return _FakeAsyncProc(rc=0)

            def _fake_mnt_rm(argv, **_kw):
                mnt_rm_calls.append(list(argv))
                return mock.MagicMock(returncode=0, stdout="", stderr="")

            with (
                mock.patch("asyncio.create_subprocess_exec", side_effect=_missing_mount),
                mock.patch("subprocess.run", side_effect=_fake_mnt_rm),
            ):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb_mnt.start()
            self.assertEqual(mnt_rm_calls, [["docker", "rm", "-f", _FAKE_CID]])

            # Create name conflict inspects by name and never deletes a foreign container.
            sb3 = self._new_sandbox(root)
            await self._preflight(sb3)
            conflict_calls: list[list[str]] = []

            async def _conflict_create(*_argv, **_kwargs):
                return _FakeAsyncProc(rc=125, stderr_chunks=[b"Conflict: name already in use"])

            def _foreign_inspect(argv, **_kw):
                conflict_calls.append(list(argv))
                payload = json.dumps([
                    _valid_container_inspect(container_id=_OTHER_CID, owner_token=_OTHER_OWNER_TOKEN)
                ])
                return mock.MagicMock(returncode=0, stdout=payload, stderr="")

            with (
                mock.patch("asyncio.create_subprocess_exec", side_effect=_conflict_create),
                mock.patch("subprocess.run", side_effect=_foreign_inspect),
            ):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb3.start()
                await sb3.kill_and_close()
            self.assertEqual(conflict_calls, [["docker", "container", "inspect", sb3.container_name]])

    async def test_start_podman_rootful_and_rootless_cgroup_and_chown(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_proxy_repo(root)
            proc_root, cg_root, scope_dir = _make_fake_cgroup(root, pid=4242)

            def _verify_in_tmp(pid: int, **kw):
                return gl.verify_rootless_podman_cgroup(
                    pid, proc_root=proc_root, cgroup_root=cg_root, **kw
                )

            def _make_fake_exec(
                sb: hm.GvisorHarnessSandbox,
                seen: list[list[str]],
                *,
                fail_chown: bool = False,
                mounts_text: str | None = None,
            ):
                async def _fake_exec(*argv, **_kwargs):
                    cmd = list(argv)
                    seen.append(cmd)
                    if cmd[0] == "podman" and cmd[1] == "create":
                        return _FakeAsyncProc(rc=0, stdout_chunks=[f"{_FAKE_CID}\n".encode("ascii")])
                    if "{{.State.Pid}}" in cmd:
                        return _FakeAsyncProc(rc=0, stdout_chunks=[b"4242\n"])
                    if cmd[:3] == ["podman", "container", "inspect"]:
                        payload = json.dumps([
                            _valid_container_inspect(
                                tool="podman",
                                container_id=_FAKE_CID,
                                owner_token=sb._owner_token,
                                include_harness_mounts=True,
                            )
                        ]).encode("utf-8")
                        return _FakeAsyncProc(rc=0, stdout_chunks=[payload])
                    if gl.PODMAN_CHOWN_SCRIPT in cmd:
                        return _FakeAsyncProc(rc=1 if fail_chown else 0, stderr_chunks=[b"no chown"] if fail_chown else [])
                    if hm._BYO_ROOT_CHECK_SCRIPT in cmd:
                        body = _valid_proc_mounts() if mounts_text is None else mounts_text
                        return _FakeAsyncProc(rc=0, stdout_chunks=[body.encode("utf-8")])
                    return _FakeAsyncProc(rc=0)

                return _fake_exec

            # Rootless preflight fails closed when systemd-run is missing.
            sb_nosd = self._new_sandbox(root, tool="podman")
            with self.assertRaises(hm.HarnessSandboxError) as ctx:
                await self._preflight(sb_nosd, rootless=True, has_systemd_run=False)
            self.assertIn("systemd-run", str(ctx.exception))

            # Rootful Podman: --runtime-flag=network=none, chown as 0:0 before uid 1000.
            sb_rf = self._new_sandbox(root, tool="podman")
            await self._preflight(sb_rf, rootless=False, has_systemd_run=False)
            seen_rf: list[list[str]] = []
            with (
                mock.patch("shutil.which", return_value=None),
                mock.patch("asyncio.create_subprocess_exec", side_effect=_make_fake_exec(sb_rf, seen_rf)),
            ):
                await sb_rf.start()
            self.assertEqual(seen_rf[0][:2], ["podman", "create"])
            self.assertIn("--cap-add=CHOWN", seen_rf[0])
            self.assertEqual(seen_rf[2], ["podman", "--runtime-flag=network=none", "start", _FAKE_CID])
            self.assertIn("0:0", seen_rf[3])
            self.assertIn(hm._BYO_ROOT_CHECK_SCRIPT, seen_rf[3])
            self.assertEqual(seen_rf[3][-2:], ["sh", "1"])
            self.assertIn("0:0", seen_rf[4])
            self.assertIn(gl.PODMAN_CHOWN_SCRIPT, seen_rf[4])
            self.assertIn("1000:1000", seen_rf[5])
            self.assertIn("/run/mantis", seen_rf[6])

            # Rootless Podman pass: systemd-run -> State.Pid -> cgroup verify -> root check -> chown -> guest -> stage.
            sb_rl = self._new_sandbox(root, tool="podman")
            await self._preflight(sb_rl, rootless=True, has_systemd_run=True)
            seen_rl: list[list[str]] = []
            with (
                mock.patch("shutil.which", return_value="/usr/bin/systemd-run"),
                mock.patch.object(hm, "verify_rootless_podman_cgroup", side_effect=_verify_in_tmp),
                mock.patch("asyncio.create_subprocess_exec", side_effect=_make_fake_exec(sb_rl, seen_rl)),
            ):
                await sb_rl.start()
            self.assertEqual(seen_rl[2][0], "systemd-run")
            self.assertIn(f"--unit=mantis-wh-{_FAKE_CID[:16]}", seen_rl[2])
            self.assertIn("--runtime-flag=network=none", seen_rl[2])
            self.assertIn("--runtime-flag=ignore-cgroups", seen_rl[2])
            self.assertEqual(
                seen_rl[3], ["podman", "container", "inspect", "--format", "{{.State.Pid}}", _FAKE_CID]
            )
            self.assertIn("0:0", seen_rl[4])
            self.assertIn(hm._BYO_ROOT_CHECK_SCRIPT, seen_rl[4])
            self.assertEqual(seen_rl[4][-2:], ["sh", "1"])
            self.assertIn("0:0", seen_rl[5])
            self.assertIn(gl.PODMAN_CHOWN_SCRIPT, seen_rl[5])
            self.assertIn("1000:1000", seen_rl[6])
            self.assertIn("/run/mantis", seen_rl[7])

            # Rootless Podman cgroup mismatch fails closed BEFORE chown/exec and removes by ID.
            (scope_dir / "memory.max").write_text("max\n", encoding="utf-8")
            sb_bad = self._new_sandbox(root, tool="podman")
            await self._preflight(sb_bad, rootless=True, has_systemd_run=True)
            seen_bad: list[list[str]] = []
            rm_calls: list[list[str]] = []

            def _fake_rm(argv, **_kw):
                rm_calls.append(list(argv))
                return mock.MagicMock(returncode=0, stdout="", stderr="")

            with (
                mock.patch("shutil.which", return_value="/usr/bin/systemd-run"),
                mock.patch.object(hm, "verify_rootless_podman_cgroup", side_effect=_verify_in_tmp),
                mock.patch("asyncio.create_subprocess_exec", side_effect=_make_fake_exec(sb_bad, seen_bad)),
                mock.patch("subprocess.run", side_effect=_fake_rm),
            ):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb_bad.start()
            self.assertFalse(any(c[:2] == ["podman", "exec"] for c in seen_bad))
            self.assertEqual(rm_calls, [["podman", "rm", "-f", _FAKE_CID]])
            (scope_dir / "memory.max").write_text(f"{_DEFAULT_MEM_BYTES}\n", encoding="utf-8")

            # Missing systemd-run at start() fails closed before create.
            sb_vanish = self._new_sandbox(root, tool="podman")
            await self._preflight(sb_vanish, rootless=True, has_systemd_run=True)
            with (
                mock.patch("shutil.which", return_value=None),
                mock.patch("asyncio.create_subprocess_exec") as m_exec,
            ):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb_vanish.start()
            self.assertEqual(m_exec.call_count, 0)

            # Unexpected /proc/mounts entry aborts BEFORE chown and removes by ID.
            sb_sec = self._new_sandbox(root, tool="podman")
            await self._preflight(sb_sec, rootless=False, has_systemd_run=False)
            seen_sec: list[list[str]] = []
            rm_calls.clear()
            with (
                mock.patch(
                    "asyncio.create_subprocess_exec",
                    side_effect=_make_fake_exec(
                        sb_sec,
                        seen_sec,
                        mounts_text=_valid_proc_mounts() + "none /run/secrets 9p ro 0 0\n",
                    ),
                ),
                mock.patch("subprocess.run", side_effect=_fake_rm),
            ):
                with self.assertRaises(hm.HarnessSandboxError) as ctx:
                    await sb_sec.start()
            self.assertIn("/run/secrets", str(ctx.exception))
            self.assertFalse(any(gl.PODMAN_CHOWN_SCRIPT in c for c in seen_sec))
            self.assertEqual(rm_calls, [["podman", "rm", "-f", _FAKE_CID]])

            # Failing chown aborts before any uid 1000 exec and removes by ID.
            sb_ch = self._new_sandbox(root, tool="podman")
            await self._preflight(sb_ch, rootless=False, has_systemd_run=False)
            seen_ch: list[list[str]] = []
            rm_calls.clear()
            with (
                mock.patch("asyncio.create_subprocess_exec", side_effect=_make_fake_exec(sb_ch, seen_ch, fail_chown=True)),
                mock.patch("subprocess.run", side_effect=_fake_rm),
            ):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb_ch.start()
            self.assertFalse(any("1000:1000" in c for c in seen_ch if gl.PODMAN_CHOWN_SCRIPT not in c))
            self.assertEqual(rm_calls, [["podman", "rm", "-f", _FAKE_CID]])

            # kill_and_close() cancels and awaits in-flight systemd-run start before rm -f.
            sb_cancel = self._new_sandbox(root, tool="podman")
            await self._preflight(sb_cancel, rootless=True, has_systemd_run=True)
            events: list[str] = []
            start_entered = asyncio.Event()
            loop = asyncio.get_running_loop()

            def _delayed_exit(proc: _FakeAsyncProc) -> None:
                def _done() -> None:
                    if proc.returncode is None:
                        events.append("systemd_run_exited")
                        proc.finish(-15)

                loop.call_later(0.05, _done)

            sd_proc = _FakeAsyncProc(auto_exit=False, on_terminate=_delayed_exit)
            base_exec = _make_fake_exec(sb_cancel, [])

            async def _cancel_exec(*argv, **kwargs):
                if argv[0] == "systemd-run":
                    events.append("systemd_run_started")
                    start_entered.set()
                    return sd_proc
                return await base_exec(*argv, **kwargs)

            def _record_rm(argv, **_kw):
                events.append(f"rm:{argv[0]}:{argv[-1]}")
                return mock.MagicMock(returncode=0, stdout="", stderr="")

            with (
                mock.patch("shutil.which", return_value="/usr/bin/systemd-run"),
                mock.patch("asyncio.create_subprocess_exec", side_effect=_cancel_exec),
                mock.patch("subprocess.run", side_effect=_record_rm),
            ):
                t = asyncio.create_task(sb_cancel.start())
                await start_entered.wait()
                await sb_cancel.kill_and_close()
                await asyncio.gather(t, return_exceptions=True)
            self.assertLess(events.index("systemd_run_exited"), events.index(f"rm:podman:{_FAKE_CID}"))

    async def test_open_proxy_bridge_closes_parent_pipe_fds_and_waits_ready(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_proxy_repo(root)
            sb = self._new_sandbox(root)
            await self._preflight(sb)
            sb._started = True
            sb._container_id = _FAKE_CID

            sock_path = root / "guest.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            created_fds: list[int] = []
            real_pipe = os.pipe
            spawn_calls: list[tuple[list[str], dict]] = []
            exec_proc = _FakeAsyncProc(
                auto_exit=False,
                stderr_chunks=[b"BRIDGE_", b"READY\n"],
                hold_stderr_eof=True,
            )
            host_proc = _FakeAsyncProc(auto_exit=False, hold_stderr_eof=True)

            def _track_pipe():
                r, w = real_pipe()
                created_fds.extend((r, w))
                return r, w

            async def _fake_spawn(*argv, **kwargs):
                spawn_calls.append((list(argv), dict(kwargs)))
                return exec_proc if len(spawn_calls) == 1 else host_proc

            bridge = None
            try:
                with (
                    mock.patch("os.pipe", side_effect=_track_pipe),
                    mock.patch("asyncio.create_subprocess_exec", side_effect=_fake_spawn),
                ):
                    bridge = await sb.open_proxy_bridge(sock_path, 18080)

                self.assertEqual(len(created_fds), 4)
                leaked: list[int] = []
                for fd in created_fds:
                    try:
                        os.fstat(fd)
                    except OSError as exc:
                        self.assertEqual(exc.errno, errno.EBADF)
                    else:
                        leaked.append(fd)
                for fd in leaked:
                    os.close(fd)
                self.assertEqual(leaked, [], f"parent leaked pipe fds: {leaked}")

                g2h_r, g2h_w, h2g_r, h2g_w = created_fds
                exec_argv, exec_kw = spawn_calls[0]
                host_argv, host_kw = spawn_calls[1]
                self.assertIn("-i", exec_argv)
                self.assertNotIn("-t", exec_argv)
                self.assertNotIn("env", exec_argv)
                self.assertNotIn("/usr/bin/env", exec_argv)
                self.assertEqual(exec_argv[exec_argv.index(_FAKE_CID) + 1], "/run/mantis/mantis-bridge")
                self.assertTrue(exec_kw["close_fds"])
                self.assertEqual(host_kw["env"], {})
                self.assertTrue(host_kw["close_fds"])
                self.assertEqual(host_argv[1:], ["host", "--uds", str(sock_path)])
                self.assertEqual(exec_kw["stdin"], h2g_r)
                self.assertEqual(exec_kw["stdout"], g2h_w)
                self.assertEqual(host_kw["stdin"], g2h_r)
                self.assertEqual(host_kw["stdout"], h2g_w)

                self.assertFalse(bridge.unexpected_exit)
                await bridge.close()
                await bridge.close()  # idempotent
                self.assertFalse(bridge.unexpected_exit)
                self.assertEqual(await bridge.wait_closed(), (-15, -15))
            finally:
                if bridge is not None:
                    await bridge.close()
                srv.close()

    async def test_open_proxy_bridge_latches_unexpected_exit_and_closes_fds_on_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_proxy_repo(root)
            sb = self._new_sandbox(root)
            await self._preflight(sb)
            sb._started = True
            sb._container_id = _FAKE_CID

            sock_path = root / "guest.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            created_fds: list[int] = []
            real_pipe = os.pipe

            def _track_pipe():
                r, w = real_pipe()
                created_fds.extend((r, w))
                return r, w

            first = _FakeAsyncProc(auto_exit=False, hold_stderr_eof=True)
            calls = 0

            async def _fail_second(*_argv, **_kwargs):
                nonlocal calls
                calls += 1
                if calls == 1:
                    return first
                raise OSError("spawn failed")

            try:
                with (
                    mock.patch("os.pipe", side_effect=_track_pipe),
                    mock.patch("asyncio.create_subprocess_exec", side_effect=_fail_second),
                ):
                    with self.assertRaises(OSError):
                        await sb.open_proxy_bridge(sock_path, 18080)
                self.assertTrue(first.terminated)
                for fd in created_fds:
                    with self.assertRaises(OSError):
                        os.fstat(fd)

                # Unexpected exit before mark_expected_close stays latched.
                ep = _FakeAsyncProc(auto_exit=False, stderr_chunks=[b"BRIDGE_READY\n"], hold_stderr_eof=True)
                hp = _FakeAsyncProc(auto_exit=False, hold_stderr_eof=True)
                with mock.patch("asyncio.create_subprocess_exec", side_effect=[ep, hp]):
                    bridge = await sb.open_proxy_bridge(sock_path, 18080)
                hp.finish(2)
                bridge.mark_expected_close()
                self.assertTrue(bridge.unexpected_exit)
                await bridge.close()
                self.assertTrue(bridge.unexpected_exit)

                # wait_closed() returns promptly when one peer exits while the sibling hangs.
                sb2 = self._new_sandbox(root)
                await self._preflight(sb2)
                sb2._started = True
                sb2._container_id = _FAKE_CID
                ep2 = _FakeAsyncProc(auto_exit=False, stderr_chunks=[b"BRIDGE_READY\n"], hold_stderr_eof=True)
                hp2 = _FakeAsyncProc(auto_exit=False, hold_stderr_eof=True)
                with mock.patch("asyncio.create_subprocess_exec", side_effect=[ep2, hp2]):
                    bridge2 = await sb2.open_proxy_bridge(sock_path, 18080)
                hp2.finish(2)
                self.assertEqual(await asyncio.wait_for(bridge2.wait_closed(), timeout=1.0), (None, 2))
                self.assertTrue(bridge2.unexpected_exit)
                await bridge2.close()
            finally:
                srv.close()

    async def test_run_probe_run_harness_log_and_export_out_bundle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_proxy_repo(root)
            sb = self._new_sandbox(root)
            await self._preflight(sb)
            sb._started = True
            sb._container_id = _FAKE_CID

            with mock.patch(
                "subprocess.run", return_value=mock.MagicMock(returncode=0, stdout=b"PROBE_OK\n", stderr=b"")
            ) as m_probe:
                await sb.run_probe(18080, "gemini-4-hydrogen")
            probe_argv = list(m_probe.call_args.args[0])
            self.assertNotIn("env", probe_argv)
            self.assertNotIn("/usr/bin/env", probe_argv)
            self.assertEqual(probe_argv[probe_argv.index(_FAKE_CID) + 1], "/run/mantis/mantis-bridge")
            with mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout=b"OTHER\n", stderr=b"")):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb.run_probe(18080, "gemini-4-hydrogen")
            with mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=11, stdout=b"PROBE_FAIL egress\n", stderr=b"")):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb.run_probe(18080, "gemini-4-hydrogen")

            # run_harness strips split ANSI escapes, enforces 0600 & O_EXCL, caps log, and supports request_stop.
            log_path = root / "guest.log"
            h_proc = _FakeAsyncProc(
                auto_exit=False,
                stdout_chunks=[b"hello \x1b[31", b"mworld\x1b[0m\n" + b"X" * 100],
            )
            term_calls: list[list[str]] = []
            harness_calls: list[list[str]] = []

            async def _fake_exec(*argv, **_kw):
                cmd = list(argv)
                if "kill -TERM -1" in cmd:
                    term_calls.append(cmd)
                    h_proc.finish(0)
                    return _FakeAsyncProc(rc=0)
                harness_calls.append(cmd)
                return h_proc

            with (
                mock.patch.object(hm, "MAX_GUEST_LOG_BYTES", 20),
                mock.patch("asyncio.create_subprocess_exec", side_effect=_fake_exec),
            ):
                handle = await sb.run_harness(
                    ["/opt/mantis/run-harness"],
                    env={"MANTIS_PROXY_URL": "http://127.0.0.1:18080"},
                    cwd="/state",
                    timeout=30.0,
                    log_path=log_path,
                )
                await handle.request_stop()
                await handle.request_stop()  # idempotent
                result = await handle.wait()

            self.assertTrue(h_proc.stdin.closed)
            self.assertEqual(len(harness_calls), 1)
            self.assertIn("GOPATH=/go", harness_calls[0])
            self.assertIn("HOME=/state", harness_calls[0])
            self.assertEqual(len(term_calls), 1)
            self.assertIn("1000:1000", term_calls[0])
            self.assertIn("/usr/bin/env", term_calls[0])
            self.assertIn("LD_PRELOAD=", term_calls[0])
            self.assertIn("HOME=/", term_calls[0])
            self.assertEqual(result, hm.HarnessExit(returncode=0, timed_out=False, stop_requested=True, log_truncated=True))
            self.assertEqual(stat.S_IMODE(os.lstat(log_path).st_mode), 0o600)
            written = log_path.read_bytes()
            self.assertEqual(written, b"hello world\nXXXXXXXX")

            # Second run_harness on the same sandbox is refused without overwriting handle.
            second_log = root / "second.log"
            with self.assertRaises(hm.HarnessSandboxError):
                await sb.run_harness(["/bin/true"], env={}, cwd="/state", timeout=5.0, log_path=second_log)
            self.assertFalse(second_log.exists())
            self.assertIs(sb._run_handle, handle)

            # Existing log_path refused (O_EXCL) on a fresh sandbox; spawn failure unlinks empty log.
            sb2 = self._new_sandbox(root)
            await self._preflight(sb2)
            sb2._started = True
            sb2._container_id = _FAKE_CID
            with self.assertRaises(hm.HarnessSandboxError):
                await sb2.run_harness(["/bin/true"], env={}, cwd="/state", timeout=5.0, log_path=log_path)

            retry_log = root / "retry.log"
            with mock.patch("asyncio.create_subprocess_exec", side_effect=OSError("spawn failed")):
                with self.assertRaises(OSError):
                    await sb2.run_harness(["/bin/true"], env={}, cwd="/state", timeout=5.0, log_path=retry_log)
            self.assertFalse(retry_log.exists())
            with mock.patch("asyncio.create_subprocess_exec", return_value=_FakeAsyncProc(rc=0)):
                retry_handle = await sb2.run_harness(["/bin/true"], env={}, cwd="/state", timeout=5.0, log_path=retry_log)
                self.assertEqual((await retry_handle.wait()).returncode, 0)

            # export_out_bundle rejects non-/out and overflow, and invokes mantis-bridge directly.
            with self.assertRaises(hm.HarnessSandboxError):
                await sb.export_out_bundle("/target", max_bytes=1024, timeout=5.0)
            with mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout=b"x" * 20, stderr=b"")):
                with self.assertRaises(hm.HarnessSandboxError):
                    await sb.export_out_bundle("/out", max_bytes=10, timeout=5.0)
            with mock.patch(
                "subprocess.run", return_value=mock.MagicMock(returncode=0, stdout=b"MOUT0001", stderr=b"")
            ) as m_export:
                self.assertEqual(await sb.export_out_bundle("/out", max_bytes=10, timeout=5.0), b"MOUT0001")
            export_argv = list(m_export.call_args.args[0])
            self.assertNotIn("tar", export_argv)
            self.assertNotIn("env", export_argv)
            self.assertNotIn("/usr/bin/env", export_argv)
            self.assertIn("1000:1000", export_argv)
            self.assertEqual(
                export_argv[export_argv.index(_FAKE_CID) + 1 :],
                ["/run/mantis/mantis-bridge", "export-out", "/out"],
            )

    async def test_quiesce_uid_clean_orphan_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_proxy_repo(root)
            sb = self._new_sandbox(root)
            await self._preflight(sb)
            sb._started = True
            sb._container_id = _FAKE_CID

            # Clean exit (rc == 0) skips kill -9 -1.
            calls: list[list[str]] = []

            def _clean(argv, **_kw):
                calls.append(list(argv))
                return mock.MagicMock(returncode=0, stdout=b"", stderr=b"")

            with mock.patch("subprocess.run", side_effect=_clean):
                await sb.quiesce_uid(1000, grace_seconds=0.0)
            self.assertEqual(len(calls), 1)
            self.assertIn("scan-uid", calls[0])
            self.assertNotIn("env", calls[0])
            self.assertNotIn("/usr/bin/env", calls[0])
            self.assertFalse(any("kill -9 -1" in c for c in calls))

            # Orphan (rc == 10) -> kill -9 -1 (rc=1 ignored) -> re-poll rc == 0.
            seq = iter([
                mock.MagicMock(returncode=10, stdout=b"42\n", stderr=b""),
                mock.MagicMock(returncode=1, stdout=b"", stderr=b"ESRCH"),
                mock.MagicMock(returncode=0, stdout=b"", stderr=b""),
            ])
            calls.clear()

            def _orphan(argv, **_kw):
                calls.append(list(argv))
                return next(seq)

            with mock.patch("subprocess.run", side_effect=_orphan):
                await sb.quiesce_uid(1000, grace_seconds=0.0)
            self.assertEqual(len(calls), 3)
            self.assertIn("kill -9 -1", calls[1])
            self.assertIn("1000:1000", calls[1])
            self.assertIn("/usr/bin/env", calls[1])
            self.assertIn("LD_PRELOAD=", calls[1])
            self.assertIn("HOME=/", calls[1])

            # scan-uid rc == 0 with non-empty stdout fails closed.
            with mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=0, stdout=b"42\n", stderr=b"")):
                with self.assertRaises(hm.QuiesceError):
                    await sb.quiesce_uid(1000, grace_seconds=0.0)

            # scan-uid rc == 1 fails closed (never confused with empty).
            with mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=1, stdout=b"", stderr=b"err")):
                with self.assertRaises(hm.QuiesceError):
                    await sb.quiesce_uid(1000, grace_seconds=0.0)

            # Persistent rc == 10 after kill -9 -1 fails closed.
            with (
                mock.patch.object(hm, "QUIESCE_POLL_TIMEOUT_SECONDS", 0.05),
                mock.patch.object(hm, "_QUIESCE_POLL_INTERVAL_SECONDS", 0.01),
                mock.patch("subprocess.run", return_value=mock.MagicMock(returncode=10, stdout=b"42\n", stderr=b"")),
            ):
                with self.assertRaises(hm.QuiesceError):
                    await sb.quiesce_uid(1000, grace_seconds=0.0)

            # Refuses uid != 1000 (e.g. uid 0).
            with self.assertRaises(hm.QuiesceError):
                await sb.quiesce_uid(0, grace_seconds=0.0)

    async def test_kill_and_close_awaits_inflight_create_and_thread_before_rm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _make_proxy_repo(root)
            sb = self._new_sandbox(root)
            await self._preflight(sb)

            events: list[str] = []
            create_started = asyncio.Event()
            loop = asyncio.get_running_loop()

            def _delayed_exit(proc: _FakeAsyncProc) -> None:
                def _complete() -> None:
                    if proc.returncode is None:
                        events.append("create_exited")
                        proc.finish(-15)

                loop.call_later(0.05, _complete)

            create_proc = _FakeAsyncProc(auto_exit=False, on_terminate=_delayed_exit)

            async def _fake_exec(*argv, **_kw):
                self.assertEqual(argv[1], "create")
                events.append("create_started")
                create_started.set()
                return create_proc

            def _fake_rm(argv, **_kw):
                if argv[1:3] == ["container", "inspect"]:
                    events.append("inspect_owner")
                    payload = json.dumps([
                        _valid_container_inspect(container_id=_FAKE_CID, owner_token=sb._owner_token)
                    ])
                    return mock.MagicMock(returncode=0, stdout=payload, stderr="")
                events.append(f"rm:{argv[1]}:{argv[-1]}")
                return mock.MagicMock(returncode=0, stdout="", stderr="")

            thread_started = threading.Event()
            release_thread = threading.Event()

            def _slow_worker() -> None:
                thread_started.set()
                release_thread.wait(timeout=2.0)
                events.append("thread_done")

            with (
                mock.patch("asyncio.create_subprocess_exec", side_effect=_fake_exec),
                mock.patch("subprocess.run", side_effect=_fake_rm),
            ):
                start_task = asyncio.create_task(sb.start())
                await create_started.wait()
                worker_task = asyncio.create_task(sb._run_tracked_thread(_slow_worker))
                await asyncio.to_thread(thread_started.wait, 2.0)
                loop.call_later(0.08, release_thread.set)

                await sb.kill_and_close()
                await sb.kill_and_close()  # idempotent: no second rm
                await asyncio.gather(start_task, worker_task, return_exceptions=True)

            self.assertIn("create_exited", events)
            self.assertIn("thread_done", events)
            self.assertEqual(events.count(f"rm:rm:{_FAKE_CID}"), 1)
            self.assertLess(events.index("create_exited"), events.index("inspect_owner"))
            self.assertLess(events.index("thread_done"), events.index("inspect_owner"))
            self.assertLess(events.index("inspect_owner"), events.index(f"rm:rm:{_FAKE_CID}"))


class TestGvisorEnvironmentHardening(unittest.IsolatedAsyncioTestCase):
    def test_build_environment_pops_pids_limit_for_non_gvisor(self) -> None:
        from core.environments import ENVIRONMENTS, build_environment

        received: dict = {}

        def _stub_ctor(target_path: str = "", **kwargs):
            received["target_path"] = target_path
            received["kwargs"] = kwargs
            return object()

        ENVIRONMENTS["stub_non_gvisor"] = _stub_ctor  # type: ignore[assignment]
        try:
            build_environment({"type": "stub_non_gvisor", "options": {"pids_limit": 512, "memory": 4096}})
        finally:
            del ENVIRONMENTS["stub_non_gvisor"]
        self.assertNotIn("pids_limit", received["kwargs"])
        self.assertEqual(received["kwargs"]["memory"], 4096)

        with mock.patch("core.environments.gvisor_env.shutil.which", return_value="/usr/bin/docker"):
            gv = build_environment({"type": "gvisor", "options": {"pids_limit": 512}})
        self.assertEqual(gv.pids_limit, 512)  # type: ignore[attr-defined]

    async def test_non_hardened_backcompat_and_podman_proxy_clearing(self) -> None:
        from core.environments.gvisor_env import GvisorEnvironment

        with mock.patch("shutil.which", return_value="/usr/bin/podman"):
            gv = GvisorEnvironment(container_tool="podman")

        calls: list[list[str]] = []

        def _fake_run(argv, **_kw):
            calls.append(list(argv))
            return mock.MagicMock(returncode=0, stdout="", stderr="")

        with mock.patch("subprocess.run", side_effect=_fake_run):
            await gv.initialize()
            await gv.execute("echo ok")

        create_argv = calls[0]
        self.assertEqual(create_argv[:2], ["podman", "create"])
        self.assertIn("--http-proxy=false", create_argv)
        self.assertIn("--pids-limit=256", create_argv)
        self.assertIn("--memory=4g", create_argv)
        self.assertIn("--cpus=2.0", create_argv)
        self.assertIn("HTTP_PROXY=", create_argv)
        self.assertIn(f"NO_PROXY={gl.NO_PROXY_VALUE}", create_argv)
        exec_argv = calls[-1]
        self.assertEqual(exec_argv, ["podman", "exec", gv.container_name, "/bin/sh", "-c", "echo ok"])

    async def test_hardened_lifecycle_uses_tar_not_cp_and_uid_1000(self) -> None:
        from core.environments.gvisor_env import GvisorEnvironment

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            snap = build_readonly_tar({"app.py": (b"print(1)\n", 0o644)}, root / "snap.tar")
            with mock.patch("shutil.which", return_value="/usr/bin/docker"):
                with self.assertRaises(ValueError):
                    GvisorEnvironment(target_path=str(root), container_tool="docker", hardened=True)
                self.assertEqual(GvisorEnvironment(container_tool="docker")._workdir, Path("/workspace"))
                gv = GvisorEnvironment(
                    target_path=str(root),
                    container_tool="docker",
                    hardened=True,
                    snapshot_tar=snap,
                )
                self.assertEqual(gv._workdir, Path("/target"))

            calls: list[list[str]] = []

            def _fake_run(argv, **kw):
                cmd = list(argv)
                calls.append(cmd)
                if cmd[1] == "info":
                    return mock.MagicMock(returncode=0, stdout=_valid_runtime_info("docker"), stderr="")
                if cmd[1:3] == ["image", "inspect"]:
                    return mock.MagicMock(returncode=0, stdout=json.dumps([_valid_image_inspect()]), stderr="")
                if cmd[1] == "create":
                    return mock.MagicMock(returncode=0, stdout=f"{_FAKE_CID}\n", stderr="")
                if cmd[1:3] == ["container", "inspect"]:
                    payload = json.dumps([
                        _valid_container_inspect(
                            container_id=_FAKE_CID,
                            owner_token=gv._owner_token,
                            include_harness_mounts=False,
                        )
                    ])
                    return mock.MagicMock(returncode=0, stdout=payload, stderr="")
                if "cat /proc/mounts" in " ".join(cmd):
                    return mock.MagicMock(
                        returncode=0,
                        stdout=_valid_proc_mounts(include_harness_mounts=False),
                        stderr="",
                    )
                if "find" in " ".join(cmd):
                    return mock.MagicMock(returncode=0, stdout="/target/app.py\n", stderr="")
                if kw.get("text"):
                    return mock.MagicMock(returncode=0, stdout="ok", stderr="")
                return mock.MagicMock(returncode=0, stdout=b"ok", stderr=b"")

            with mock.patch("subprocess.run", side_effect=_fake_run):
                await gv.initialize()
                await gv.execute("id")
                await gv.read_file(Path("app.py"))
                await gv.write_file(Path("note.txt"), "hi")
                self.assertEqual(await gv.list_files(), ["app.py"])
                await gv.apply_patch("--- a/app.py\n+++ b/app.py\n")

            self.assertFalse(any(c[1] == "cp" for c in calls))
            create_cmd = next(c for c in calls if c[1] == "create")
            self.assertIn("--read-only", create_cmd)
            self.assertFalse(any(a.startswith("--tmpfs=/in:") for a in create_cmd))
            exec_cmds = [c for c in calls if c[1] == "exec"]
            self.assertGreaterEqual(len(exec_cmds), 4)
            self.assertEqual(exec_cmds[0][exec_cmds[0].index("-u") + 1], "0:0")
            for cmd in exec_cmds[:3]:
                self.assertIn(_FAKE_CID, cmd)
                self.assertIn("/usr/bin/env", cmd)
                self.assertIn("LD_PRELOAD=", cmd)
                self.assertIn("HOME=/", cmd)
                self.assertNotIn("GOPATH=/go", cmd)
            for cmd in exec_cmds[1:]:
                self.assertIn(_FAKE_CID, cmd)
                self.assertIn("-u", cmd)
                self.assertEqual(cmd[cmd.index("-u") + 1], "1000:1000")
                self.assertFalse(any(a.startswith("MANTIS_PROXY_URL=") for a in cmd))
                self.assertFalse(any(a.startswith("GEMINI_API_KEY=") for a in cmd))
            for cmd in exec_cmds[3:]:
                self.assertIn("env", cmd)
                self.assertIn("HOME=/state", cmd)
                self.assertIn("GOPATH=/go", cmd)

    async def test_hardened_replay_cancellation_at_inspect_create_and_start(self) -> None:
        from core.environments.gvisor_env import GvisorEnvironment

        loop = asyncio.get_running_loop()
        for stage in ("image_inspect", "create", "start"):
            with mock.patch("shutil.which", return_value="/usr/bin/docker"):
                gv = GvisorEnvironment(container_tool="docker", workdir="/target", hardened=True)

            entered = threading.Event()
            release = threading.Event()
            events: list[str] = []

            def _fake_run(argv, _stage=stage, _gv=gv, _ent=entered, _rel=release, _ev=events, **_kw):
                cmd = list(argv)
                if cmd[1] == "info":
                    return mock.MagicMock(returncode=0, stdout=_valid_runtime_info("docker"), stderr="")
                if cmd[1:3] == ["image", "inspect"]:
                    _ev.append("image_inspect:begin")
                    if _stage == "image_inspect":
                        _ent.set()
                        _rel.wait(timeout=2.0)
                    _ev.append("image_inspect:end")
                    return mock.MagicMock(returncode=0, stdout=json.dumps([_valid_image_inspect()]), stderr="")
                if cmd[1] == "create":
                    _ev.append("create:begin")
                    if _stage == "create":
                        _ent.set()
                        _rel.wait(timeout=2.0)
                    _ev.append("create:end")
                    return mock.MagicMock(returncode=0, stdout=f"{_FAKE_CID}\n", stderr="")
                if cmd[1:3] == ["container", "inspect"]:
                    _ev.append(f"inspect:{cmd[-1]}")
                    payload = json.dumps([
                        _valid_container_inspect(
                            container_id=_FAKE_CID,
                            owner_token=_gv._owner_token,
                            include_harness_mounts=False,
                        )
                    ])
                    return mock.MagicMock(returncode=0, stdout=payload, stderr="")
                if cmd[1] == "start":
                    _ev.append("start:begin")
                    if _stage == "start":
                        _ent.set()
                        _rel.wait(timeout=2.0)
                    _ev.append("start:end")
                    return mock.MagicMock(returncode=0, stdout="", stderr="")
                if cmd[1:3] == ["rm", "-f"]:
                    _ev.append(f"rm:{cmd[-1]}")
                    return mock.MagicMock(returncode=0, stdout="", stderr="")
                raise AssertionError(f"unexpected post-cancel command in {_stage}: {cmd}")

            with mock.patch("subprocess.run", side_effect=_fake_run):
                init_task = asyncio.create_task(gv.initialize())
                self.assertTrue(await asyncio.to_thread(entered.wait, 2.0), stage)
                init_task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await init_task
                loop.call_later(0.05, release.set)
                await gv.close()

            self.assertFalse(gv._started, stage)
            self.assertFalse(gv._created, stage)
            if stage == "image_inspect":
                self.assertIn("image_inspect:end", events)
                self.assertNotIn("create:begin", events)
                self.assertFalse(any(e.startswith("rm:") for e in events))
            elif stage == "create":
                self.assertNotIn("start:begin", events)
                self.assertLess(events.index("create:end"), events.index(f"inspect:{_FAKE_CID}"))
                self.assertLess(events.index(f"inspect:{_FAKE_CID}"), events.index(f"rm:{_FAKE_CID}"))
            else:
                self.assertLess(events.index("start:end"), events.index(f"rm:{_FAKE_CID}"))

    async def test_hardened_podman_replay_rootless_cgroup_chown_and_cancel(self) -> None:
        from core.environments import gvisor_env as ge

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            snap = build_readonly_tar({"app.py": (b"print(1)\n", 0o644)}, root / "snap.tar")
            proc_root, cg_root, scope_dir = _make_fake_cgroup(root, pid=5151)

            def _verify_in_tmp(pid: int, **kw):
                return gl.verify_rootless_podman_cgroup(
                    pid, proc_root=proc_root, cgroup_root=cg_root, **kw
                )

            def _new_gv() -> ge.GvisorEnvironment:
                with mock.patch("shutil.which", return_value="/usr/bin/podman"):
                    return ge.GvisorEnvironment(
                        target_path=str(root),
                        container_tool="podman",
                        workdir="/target",
                        hardened=True,
                        snapshot_tar=snap,
                    )

            def _make_fake_run(
                gv: ge.GvisorEnvironment,
                calls: list[list[str]],
                *,
                rootless_out: str = "true\n",
                pid_out: str = "5151\n",
                start_hook=None,
            ):
                def _fake_run(argv, **kw):
                    cmd = list(argv)
                    calls.append(cmd)
                    if cmd[:3] == ["podman", "image", "inspect"]:
                        return mock.MagicMock(
                            returncode=0,
                            stdout=json.dumps([_valid_image_inspect(image_id=_PINNED_HEX)]),
                            stderr="",
                        )
                    if "{{.Host.Security.Rootless}}" in cmd:
                        return mock.MagicMock(returncode=0, stdout=rootless_out, stderr="")
                    if "info" in cmd:
                        return mock.MagicMock(returncode=0, stdout=_valid_runtime_info("podman"), stderr="")
                    if cmd[:2] == ["podman", "create"]:
                        return mock.MagicMock(returncode=0, stdout=f"{_FAKE_CID}\n", stderr="")
                    if "{{.State.Pid}}" in cmd:
                        return mock.MagicMock(returncode=0, stdout=pid_out, stderr="")
                    if cmd[:3] == ["podman", "container", "inspect"]:
                        payload = json.dumps([
                            _valid_container_inspect(
                                tool="podman",
                                container_id=_FAKE_CID,
                                owner_token=gv._owner_token,
                                include_harness_mounts=False,
                            )
                        ])
                        return mock.MagicMock(returncode=0, stdout=payload, stderr="")
                    if cmd[0] == "systemd-run" or (cmd[0] == "podman" and "start" in cmd):
                        if start_hook is not None:
                            start_hook()
                        return mock.MagicMock(returncode=0, stdout="", stderr="")
                    if "cat /proc/mounts" in " ".join(cmd):
                        return mock.MagicMock(
                            returncode=0,
                            stdout=_valid_proc_mounts(include_harness_mounts=False),
                            stderr="",
                        )
                    return mock.MagicMock(returncode=0, stdout="" if kw.get("text") else b"", stderr="")

                return _fake_run

            # Hardened preflight probes runtime + rootless + systemd-run + image.
            gv_pf = _new_gv()
            calls_pf: list[list[str]] = []
            with (
                mock.patch("shutil.which", return_value=None),
                mock.patch("subprocess.run", side_effect=_make_fake_run(gv_pf, calls_pf, rootless_out="true\n")),
            ):
                with self.assertRaises(gl.GvisorLaunchError) as ctx:
                    await gv_pf.preflight()
            self.assertIn("systemd-run", str(ctx.exception))
            self.assertTrue(any("{{json .Host.OCIRuntime}}" in c for c in calls_pf))
            self.assertTrue(any("{{.Host.Security.Rootless}}" in c for c in calls_pf))
            calls_pf.clear()
            with (
                mock.patch("shutil.which", return_value="/usr/bin/systemd-run"),
                mock.patch("subprocess.run", side_effect=_make_fake_run(gv_pf, calls_pf, rootless_out="true\n")),
            ):
                await gv_pf.preflight()
            self.assertIsNotNone(gv_pf._image_info)

            # Rootful Podman replay: --runtime-flag=network=none, root check -> chown -> uid 1000 & tar.
            gv_rf = _new_gv()
            calls_rf: list[list[str]] = []
            with (
                mock.patch("shutil.which", return_value=None),
                mock.patch("subprocess.run", side_effect=_make_fake_run(gv_rf, calls_rf, rootless_out="false\n")),
            ):
                await gv_rf.initialize()
            self.assertIn(["podman", "--runtime-flag=network=none", "start", _FAKE_CID], calls_rf)
            execs_rf = [c for c in calls_rf if c[:2] == ["podman", "exec"]]
            self.assertGreaterEqual(len(execs_rf), 4)
            self.assertEqual(execs_rf[0][execs_rf[0].index("-u") + 1], "0:0")
            self.assertIn("cat /proc/mounts", " ".join(execs_rf[0]))
            self.assertEqual(execs_rf[0][-2:], ["sh", "1"])
            self.assertEqual(execs_rf[1][execs_rf[1].index("-u") + 1], "0:0")
            self.assertIn(gl.PODMAN_CHOWN_SCRIPT, execs_rf[1])
            self.assertIn(ge._HARDENED_REPLAY_INIT_SCRIPT, execs_rf[2])
            self.assertEqual(execs_rf[2][-2:], ["sh", "0"])
            self.assertIn("tar", execs_rf[3])
            for cmd in execs_rf[2:]:
                self.assertEqual(cmd[cmd.index("-u") + 1], "1000:1000")

            # Rootless Podman replay pass: systemd-run -> State.Pid -> root check -> chown -> init -> tar.
            gv_rl = _new_gv()
            calls_rl: list[list[str]] = []
            with (
                mock.patch("shutil.which", return_value="/usr/bin/systemd-run"),
                mock.patch.object(ge, "verify_rootless_podman_cgroup", side_effect=_verify_in_tmp),
                mock.patch("subprocess.run", side_effect=_make_fake_run(gv_rl, calls_rl)),
            ):
                await gv_rl.initialize()
            start_idx = next(i for i, c in enumerate(calls_rl) if c[0] == "systemd-run")
            pid_idx = next(i for i, c in enumerate(calls_rl) if "{{.State.Pid}}" in c)
            root_idx = next(i for i, c in enumerate(calls_rl) if "cat /proc/mounts" in " ".join(c))
            chown_idx = next(i for i, c in enumerate(calls_rl) if gl.PODMAN_CHOWN_SCRIPT in c)
            init_idx = next(i for i, c in enumerate(calls_rl) if ge._HARDENED_REPLAY_INIT_SCRIPT in c)
            tar_idx = next(i for i, c in enumerate(calls_rl) if "tar" in c)
            self.assertLess(start_idx, pid_idx)
            self.assertLess(pid_idx, root_idx)
            self.assertLess(root_idx, chown_idx)
            self.assertLess(chown_idx, init_idx)
            self.assertLess(init_idx, tar_idx)
            execs_rl = [c for c in calls_rl if c[:2] == ["podman", "exec"]]
            self.assertEqual(execs_rl[0][execs_rl[0].index("-u") + 1], "0:0")
            self.assertEqual(execs_rl[1][execs_rl[1].index("-u") + 1], "0:0")
            for cmd in execs_rl[2:]:
                self.assertEqual(cmd[cmd.index("-u") + 1], "1000:1000")

            # Rootless cgroup mismatch and invalid State.Pid abort before chown and remove by ID.
            (scope_dir / "pids.max").write_text("1024\n", encoding="utf-8")
            for pid_out in ("5151\n", "0\n"):
                gv_bad = _new_gv()
                calls_bad: list[list[str]] = []
                with (
                    mock.patch("shutil.which", return_value="/usr/bin/systemd-run"),
                    mock.patch.object(ge, "verify_rootless_podman_cgroup", side_effect=_verify_in_tmp),
                    mock.patch("subprocess.run", side_effect=_make_fake_run(gv_bad, calls_bad, pid_out=pid_out)),
                ):
                    with self.assertRaises(gl.GvisorLaunchError, msg=repr(pid_out)):
                        await gv_bad.initialize()
                self.assertFalse(any(c[:2] == ["podman", "exec"] for c in calls_bad))
                self.assertIn(["podman", "rm", "-f", _FAKE_CID], calls_bad)
                self.assertFalse(gv_bad._created)
            (scope_dir / "pids.max").write_text("512\n", encoding="utf-8")

            # Missing systemd-run or invalid rootless probe fails closed before create.
            for rootless_out, which_ret in (("true\n", None), ("maybe\n", "/usr/bin/systemd-run")):
                gv_pre = _new_gv()
                calls_pre: list[list[str]] = []
                with (
                    mock.patch("shutil.which", return_value=which_ret),
                    mock.patch("subprocess.run", side_effect=_make_fake_run(gv_pre, calls_pre, rootless_out=rootless_out)),
                ):
                    with self.assertRaises(gl.GvisorLaunchError):
                        await gv_pre.initialize()
                self.assertFalse(any(c[:2] == ["podman", "create"] for c in calls_pre))

            # Cancellation during systemd-run start awaits exit before rm -f and skips chown.
            gv_c = _new_gv()
            calls_c: list[list[str]] = []
            entered = threading.Event()
            release = threading.Event()
            events: list[str] = []

            def _on_start() -> None:
                events.append("start:begin")
                entered.set()
                release.wait(timeout=2.0)
                events.append("start:end")

            inner_run = _make_fake_run(gv_c, calls_c, start_hook=_on_start)

            def _track_run(argv, **kw):
                if list(argv)[:3] == ["podman", "rm", "-f"]:
                    events.append(f"rm:{argv[-1]}")
                return inner_run(argv, **kw)

            loop = asyncio.get_running_loop()
            with (
                mock.patch("shutil.which", return_value="/usr/bin/systemd-run"),
                mock.patch("subprocess.run", side_effect=_track_run),
            ):
                task = asyncio.create_task(gv_c.initialize())
                self.assertTrue(await asyncio.to_thread(entered.wait, 2.0))
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
                loop.call_later(0.05, release.set)
                await gv_c.close()
            self.assertFalse(any(c[:2] == ["podman", "exec"] for c in calls_c))
            self.assertLess(events.index("start:end"), events.index(f"rm:{_FAKE_CID}"))

    async def test_apply_patch_dry_run_fallback_gate_and_cancellable_tar(self) -> None:
        from core.environments import gvisor_env as ge

        with mock.patch("shutil.which", return_value="/usr/bin/docker"):
            gv = ge.GvisorEnvironment(container_tool="docker", hardened=True)
        gv._started = True
        gv._container_id = _FAKE_CID
        gv._image_info = _make_image_info()
        gv.is_initialized = True

        async def _run_patch(responses: list[tuple[int, str]]) -> tuple[str, list[list[str]], int]:
            it = iter(responses)
            seen: list[list[str]] = []

            def _fake_run(argv, **_kw):
                cmd = list(argv)
                seen.append(cmd)
                if "patch" in cmd or "python3" in cmd:
                    rc, out = next(it)
                    return mock.MagicMock(returncode=rc, stdout=out, stderr="")
                return mock.MagicMock(returncode=0, stdout="", stderr="")

            with (
                mock.patch("subprocess.run", side_effect=_fake_run),
                mock.patch.object(ge, "run_bounded_subprocess", wraps=ge.run_bounded_subprocess) as spy,
            ):
                res = await gv.apply_patch("--- a/x\n+++ b/x\n")
            return res, seen, spy.call_count

        # -p1 dry-run fails -> -p0 dry-run passes -> -p0 apply runs (never real -p1).
        res, seen, bounded_n = await _run_patch([(1, "hunk fail"), (0, "ok"), (0, "applied")])
        self.assertEqual(res, "exit=0\napplied")
        self.assertEqual(bounded_n, 3)
        self.assertEqual(
            [c[c.index("patch"):] for c in seen],
            [
                ["patch", "--dry-run", "--batch", "--force", "-p1"],
                ["patch", "--dry-run", "--batch", "--force", "-p0"],
                ["patch", "--batch", "--force", "-p0"],
            ],
        )

        # Real -p1 failure after passing dry-run does not fall through to -p0.
        res, seen, _ = await _run_patch([(0, "ok"), (1, "apply fail")])
        self.assertEqual(res, "exit=1\napply fail")
        self.assertEqual(
            [c[c.index("patch"):] for c in seen],
            [
                ["patch", "--dry-run", "--batch", "--force", "-p1"],
                ["patch", "--batch", "--force", "-p1"],
            ],
        )

        # Spoofed "executable file not found" on rc 0/1/2 (and rc 125 without phrase) skip fallback.
        for rc, msg in (
            (0, "patching file executable file not found"),
            (1, "executable file not found"),
            (2, "executable file not found"),
            (125, "Error response from daemon: container paused"),
        ):
            res, seen, _ = await _run_patch([(rc, msg), (rc, msg), (0, "fallback-should-not-run")])
            self.assertTrue(res.startswith(f"exit={rc}\n"), (rc, res))
            self.assertFalse(any("python3" in c for c in seen), (rc, seen))

        # rc 125 with phrase, and rc 126/127, invoke the isolated python3 fallback.
        for rc, msg in (
            (125, "OCI runtime exec failed: executable file not found in $PATH"),
            (126, "permission denied"),
            (127, "not found"),
        ):
            res, seen, _ = await _run_patch([(rc, msg), (0, "fb-ok")])
            self.assertEqual(res, "exit=0\nfb-ok", rc)
            py_cmds = [c for c in seen if "python3" in c]
            self.assertEqual(len(py_cmds), 1, rc)
            self.assertIn("-I", py_cmds[0][py_cmds[0].index("python3"):])

        # _stream_tar_into registers _active_init_proc, drains stderr boundedly, and cancels on close().
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            snap = build_readonly_tar({"a.txt": (b"hi\n", 0o644)}, root / "snap.tar")
            with mock.patch("shutil.which", return_value="/usr/bin/docker"):
                gv_tar = ge.GvisorEnvironment(container_tool="docker", hardened=True)
            gv_tar._container_id = _FAKE_CID

            gv_tar._control_exec_argv = lambda *_a, **_kw: [  # type: ignore[method-assign]
                sys.executable, "-c", "import sys; sys.stderr.write('E' * 200000); sys.exit(1)",
            ]
            with self.assertRaises(RuntimeError) as ctx:
                await asyncio.wait_for(
                    asyncio.to_thread(gv_tar._stream_tar_into, snap, "/target"),
                    timeout=5.0,
                )
            self.assertLessEqual(str(ctx.exception).count("E"), 512)
            self.assertIsNone(gv_tar._active_init_proc)

            gv_tar._control_exec_argv = lambda *_a, **_kw: [  # type: ignore[method-assign]
                sys.executable, "-c", "import time; time.sleep(30)",
            ]
            loop = asyncio.get_running_loop()
            fut = loop.run_in_executor(None, gv_tar._stream_tar_into, snap, "/target")
            gv_tar._init_future = fut
            proc = None
            for _ in range(200):
                proc = gv_tar._active_init_proc
                if proc is not None or fut.done():
                    break
                await asyncio.sleep(0.01)
            self.assertIsNotNone(proc)
            await asyncio.wait_for(gv_tar.close(), timeout=5.0)
            with self.assertRaises(RuntimeError):
                await fut
            self.assertIsNotNone(proc.returncode)
            self.assertIsNone(gv_tar._active_init_proc)
            with self.assertRaises(RuntimeError):
                gv_tar._stream_tar_into(snap, "/target")

    async def test_stage_poc_tar_validates_id_and_targets_out_pocs(self) -> None:
        from core.environments.gvisor_env import GvisorEnvironment

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            poc_tar = build_readonly_tar({"run.sh": (b"#!/bin/sh\n", 0o555)}, root / "poc.tar")
            with mock.patch("shutil.which", return_value="/usr/bin/docker"):
                plain = GvisorEnvironment(container_tool="docker")
                with self.assertRaises(RuntimeError):
                    await plain.stage_poc_tar(poc_tar, "f1")

                gv = GvisorEnvironment(container_tool="docker", workdir="/target", hardened=True)
            gv._started = True
            gv._container_id = _FAKE_CID
            gv._image_info = _make_image_info()

            calls: list[list[str]] = []

            def _fake_run(argv, **_kw):
                calls.append(list(argv))
                return mock.MagicMock(returncode=0, stdout="", stderr="")

            with mock.patch("subprocess.run", side_effect=_fake_run):
                for bad_id in ("", "../target", "a/b", "f1.json", "a" * 65, "f1\n"):
                    with self.assertRaises(ValueError, msg=repr(bad_id)):
                        await gv.stage_poc_tar(poc_tar, bad_id)
                self.assertEqual(calls, [])

                await gv.stage_poc_tar(poc_tar, "finding_1-A")

            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][-3:], ["mkdir", "-p", "/out/pocs/finding_1-A"])
            self.assertEqual(calls[1][-6:], ["tar", "-xf", "-", "--no-same-owner", "-C", "/out/pocs/finding_1-A"])
            self.assertNotIn("/target", calls[1])

    async def test_close_verifies_removal_and_supports_new_instances(self) -> None:
        from core.environments.gvisor_env import GvisorEnvironment

        gv = GvisorEnvironment.__new__(GvisorEnvironment)
        gv.tool = "docker"
        gv.container_name = "mantis-gv-close"
        gv._started = True
        gv._created = True
        gv.is_initialized = True

        # rm fails, inspect says daemon error or missing socket -> raises and keeps _created.
        for err_msg in (
            "daemon unavailable",
            "dial unix /var/run/docker.sock: connect: no such file or directory",
        ):
            answers = iter([(1, "err"), (1, err_msg)])
            gv._run_cmd = lambda argv, _it=answers, **_kw: next(_it)  # type: ignore[method-assign]
            with self.assertRaises(RuntimeError, msg=err_msg):
                await gv.close()
            self.assertTrue(gv._created)

        # rm fails, inspect says "No such object" -> succeeds and clears state.
        answers2 = iter([(1, "err"), (1, "Error: No such container: mantis-gv-close")])
        gv._run_cmd = lambda argv, **_kw: next(answers2)  # type: ignore[method-assign]
        await gv.close()
        self.assertFalse(gv._created)
        self.assertFalse(gv._started)

    async def test_pipeline_campaign_aclose_failure_warns_without_aborting(self) -> None:
        import contextlib

        from core.environments.gvisor_env import GvisorEnvironment
        import main as mantis_main

        def _failing_gvisor(name: str) -> GvisorEnvironment:
            gv = GvisorEnvironment.__new__(GvisorEnvironment)
            gv.tool = "docker"
            gv.container_name = name
            gv._started = True
            gv._created = True
            gv.is_initialized = True
            answers = iter([(1, "removal already in progress"), (1, "daemon unavailable")])
            gv._run_cmd = lambda argv, _it=answers, **_kw: next(_it)  # type: ignore[method-assign]
            return gv

        class _CancellingSandbox:
            async def aclose(self) -> None:
                raise asyncio.CancelledError()

        class _Abort(BaseException):
            pass

        real_build = mantis_main.build_sandbox
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
            (repo / "b.py").write_text("y = 2\n", encoding="utf-8")
            env = {
                k: v
                for k, v in os.environ.items()
                if k not in ("MANTIS_MODEL", "MODEL_ID", "REASONING_EFFORT", "LLM_API_BASE")
            }
            env.update({
                "MANTIS_HOME": str(base / "home"),
                "VERTEXAI_PROJECT": "ci-offline-project",
                "GOOGLE_CLOUD_PROJECT": "ci-offline-project",
                "VERTEXAI_LOCATION": "global",
                "OPENAI_API_KEY": "dummy",
            })

            async def _run_case(db_name: str, exec_fn, make_campaign_sb, err: io.StringIO | None = None):
                calls = 0

                def _build(cfg, target):
                    nonlocal calls
                    calls += 1
                    if calls == 1:
                        # Preflight sandbox (never boots a container).
                        return real_build(cfg, target)
                    return make_campaign_sb(calls - 1)

                err = io.StringIO() if err is None else err
                with (
                    mock.patch.dict(os.environ, env, clear=True),
                    mock.patch.object(mantis_main, "build_sandbox", side_effect=_build),
                    mock.patch.object(mantis_main, "execute_sub_task", side_effect=exec_fn),
                    contextlib.redirect_stdout(io.StringIO()),
                    contextlib.redirect_stderr(err),
                ):
                    rc = await mantis_main.pipeline(
                        scan_target=str(repo),
                        workflow_path=str(_REF_ROOT / "workflow.json"),
                        db_override=str(base / db_name),
                        model_override="openai/m-base",
                        api_base_override="http://127.0.0.1:9",
                        sandbox_override="static-only",
                        scan_mode_override="file-by-file",
                        auto_configure=False,
                        load_local=False,
                        assume_yes=True,
                        enable_fork=False,
                    )
                return rc, err.getvalue()

            # 1. Failed non-hardened gVisor close warns and lets remaining campaigns finish.
            seen: list[str] = []
            created_gvs: list[GvisorEnvironment] = []

            async def _ok_exec(_runner, _ss, fp, _rid, **kw):
                seen.append(Path(fp).name)
                kw["budget_controller"].audit_code_reads += 1
                return False

            def _make_gv(idx: int) -> GvisorEnvironment:
                gv = _failing_gvisor(f"mantis-gv-leak-{idx}")
                created_gvs.append(gv)
                return gv

            rc, stderr = await _run_case("ok.db", _ok_exec, _make_gv)
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(sorted(seen), ["a.py", "b.py"])
            self.assertIn("[SANDBOX CLEANUP WARNING]", stderr)
            self.assertIn("mantis-gv-leak-1", stderr)
            self.assertIn("mantis-gv-leak-2", stderr)
            self.assertTrue(all(gv._created for gv in created_gvs))

            # 2. Cleanup failure does not mask return EXIT_AUTH.
            async def _auth_exec(*_args, **_kw):
                raise mantis_main.MantisAuthError("bad credentials")

            rc_auth, stderr_auth = await _run_case(
                "auth.db", _auth_exec, lambda _i: _failing_gvisor("mantis-gv-auth")
            )
            self.assertEqual(rc_auth, mantis_main.EXIT_AUTH, stderr_auth)
            self.assertIn("[SANDBOX CLEANUP WARNING]", stderr_auth)
            self.assertIn("mantis-gv-auth", stderr_auth)

            # 3. CancelledError raised by sandbox.aclose() is not swallowed.
            err_cancel = io.StringIO()
            with self.assertRaises(asyncio.CancelledError):
                await _run_case(
                    "cancel.db", _ok_exec, lambda _i: _CancellingSandbox(), err=err_cancel
                )
            self.assertNotIn("[SANDBOX CLEANUP WARNING]", err_cancel.getvalue())

            # 4. Cleanup failure does not mask an active BaseException from the campaign.
            async def _abort_exec(*_args, **_kw):
                raise _Abort("stop")

            err_abort = io.StringIO()
            with self.assertRaises(_Abort):
                await _run_case(
                    "abort.db",
                    _abort_exec,
                    lambda _i: _failing_gvisor("mantis-gv-abort"),
                    err=err_abort,
                )
            self.assertIn("[SANDBOX CLEANUP WARNING]", err_abort.getvalue())
            self.assertIn("mantis-gv-abort", err_abort.getvalue())


if __name__ == "__main__":
    unittest.main()
