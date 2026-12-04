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

"""The guest the reproducer runs PoCs in has no network and no host mounts.

The reproducer deliberately executes attacker payloads: command injection,
SSRF to attacker-chosen URLs, path traversal, deserialisation. Those are
only safe to run because the microVM is created with egress and ingress
denied and nothing from the host mounted in. This pins that creation call so
a refactor cannot quietly hand the guest a NAT uplink or a bind mount.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))


class _FakeFs:
    def __init__(self):
        self.dirs: list[str] = []

    async def mkdir(self, path):
        self.dirs.append(str(path))


class _FakeSandbox:
    def __init__(self):
        self.fs = _FakeFs()


class MicrosandboxCreationTest(unittest.TestCase):
    def _create_kwargs(self) -> dict:
        from core.environments import microsandbox_env as M

        env = M.MicrosandboxEnvironment.__new__(M.MicrosandboxEnvironment)
        env.target_path = ""
        env.image = "mantis-sandbox:latest"
        env.timeout = 30.0
        env.memory = None
        env.cpus = None
        env._workdir = Path("/workspace")
        env._sb = None
        env._name = None
        env._stage_error = None
        env.is_initialized = False

        seen: dict = {}

        async def fake_create(name, **kwargs):
            seen["name"] = name
            seen.update(kwargs)
            return _FakeSandbox()

        with mock.patch.object(M.MsbSandbox, "create", side_effect=fake_create):
            asyncio.run(env.initialize())
        return seen

    def test_the_guest_is_created_with_all_network_denied(self):
        from microsandbox.types import Action, Network

        kwargs = self._create_kwargs()
        self.assertIn("network", kwargs, "the sandbox is created without saying what network it gets")
        net = kwargs["network"]
        self.assertEqual(net, Network.none())
        self.assertEqual(net.policy.default_egress, Action.DENY)
        self.assertEqual(net.policy.default_ingress, Action.DENY)
        self.assertEqual(net.policy.rules, ())
        self.assertEqual(dict(net.ports), {}, "no port of the guest is published to the host")

    def test_the_guest_gets_no_host_mounts_or_environment(self):
        kwargs = self._create_kwargs()
        for key in ("volumes", "mounts", "env", "environment", "privileged"):
            self.assertNotIn(key, kwargs, f"{key!r} would reach into the host from the guest")
        self.assertEqual(kwargs.get("pull_policy"), __import__("microsandbox").PullPolicy.NEVER,
                         "a run must not fetch images; the operator pulls what the guest runs")
        self.assertTrue(str(kwargs["name"]).startswith("mantis-msb-"))

    def test_sizing_is_optional_and_bounded(self):
        from core.environments import microsandbox_env as M

        env = M.MicrosandboxEnvironment.__new__(M.MicrosandboxEnvironment)
        with mock.patch.object(M.os, "access", return_value=True):
            M.MicrosandboxEnvironment.__init__(env, target_path="", memory=4096, cpus=4)
        self.assertEqual((env.memory, env.cpus), (4096, 4))
        with mock.patch.object(M.os, "access", return_value=True):
            M.MicrosandboxEnvironment.__init__(env, target_path="", memory=10**9, cpus=10**3)
        self.assertEqual((env.memory, env.cpus), (16384, 16), "a workflow file cannot ask one VM for the host")
        with mock.patch.object(M.os, "access", return_value=True):
            M.MicrosandboxEnvironment.__init__(env, target_path="")
        self.assertEqual((env.memory, env.cpus), (None, None), "defaults stay the runtime's")
        env.memory, env.cpus = 2048, 2
        env._sb = None; env._name = None; env._stage_error = None; env.is_initialized = False
        env._workdir = Path("/workspace")
        seen: dict = {}

        async def fake_create(name, **kwargs):
            seen.update(kwargs)
            return _FakeSandbox()

        with mock.patch.object(M.MsbSandbox, "create", side_effect=fake_create):
            asyncio.run(env.initialize())
        self.assertEqual((seen.get("memory"), seen.get("cpus")), (2048, 2))
        self.assertEqual(seen["network"], __import__("microsandbox.types", fromlist=["Network"]).Network.none(),
                         "sizing never changes the network")

    def test_the_source_says_the_same_thing(self):
        """A second, independent witness: the literal call site. If someone
        routes creation through a helper the test above still holds; this one
        catches a network argument that is computed rather than written."""
        import inspect

        from core.environments import microsandbox_env as M

        src = inspect.getsource(M.MicrosandboxEnvironment._ensure)
        self.assertIn("network=Network.none()", src)


class MicrosandboxFailedSetupTest(unittest.TestCase):
    def test_a_guest_whose_workdir_cannot_be_made_is_not_recreated_or_lost(self):
        from core.environments import microsandbox_env as M

        env = M.MicrosandboxEnvironment.__new__(M.MicrosandboxEnvironment)
        env.target_path = ""
        env.image = "mantis-sandbox:latest"
        env.memory = env.cpus = None
        env._workdir = Path("/workspace")
        env._sb = env._name = env._stage_error = None
        env.is_initialized = False
        created = []

        async def fake_create(name, **kwargs):
            sb = _FakeSandbox()
            sb.fs.mkdir = mock.AsyncMock(side_effect=OSError("disk full"))
            created.append(sb)
            return sb

        with mock.patch.object(M.MsbSandbox, "create", side_effect=fake_create):
            for _ in range(3):
                with self.assertRaises(OSError):
                    asyncio.run(env.initialize())
        self.assertEqual(len(created), 1)
        self.assertIs(env._sb, created[0], "close() only removes a guest that is on self")


class BoundedGuestStreamTest(unittest.IsolatedAsyncioTestCase):
    """Host memory stays bounded even when a guest emits unbounded stdout or files."""

    def test_run_bounded_subprocess_caps_buffered_bytes_and_preserves_total(self):
        from core.environments.base import format_bounded_output, run_bounded_subprocess
        from core.truncation import TRUNCATION_MARKER_PREFIX

        res = run_bounded_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.write('A' * 300000)"],
            timeout=10.0,
            max_stdout_bytes=65536,
            max_stderr_bytes=4096,
        )
        self.assertEqual(res.returncode, 0)
        self.assertFalse(res.timed_out)
        self.assertTrue(res.stdout_overflowed)
        self.assertEqual(len(res.stdout), 65536)
        self.assertEqual(res.stdout_total_bytes, 300000)

        formatted = format_bounded_output(
            res.stdout, res.stdout_total_bytes, 16000, what="sandbox stdout"
        )
        self.assertTrue(formatted.startswith("A" * 16000 + "\n" + TRUNCATION_MARKER_PREFIX))
        self.assertIn("after 16000 of 300000 chars", formatted)

    def test_run_bounded_subprocess_kills_early_on_overflow_when_requested(self):
        from core.environments.base import run_bounded_subprocess

        res = run_bounded_subprocess(
            [
                sys.executable,
                "-c",
                "import sys\nwhile True:\n    sys.stdout.buffer.write(b'X' * 65536)\n",
            ],
            timeout=10.0,
            max_stdout_bytes=131072,
            max_stderr_bytes=4096,
            kill_on_stdout_overflow=True,
        )
        self.assertTrue(res.stdout_overflowed)
        self.assertEqual(len(res.stdout), 131072)

    async def test_gvisor_and_gce_read_file_reject_oversized_guest_files(self):
        import base64
        from core.environments import gce_env, gvisor_env

        with mock.patch("shutil.which", return_value="/usr/bin/docker"):
            gv = gvisor_env.GvisorEnvironment(container_tool="docker")
        gv._ensure = mock.AsyncMock(return_value=None)

        with mock.patch.object(gvisor_env, "MAX_GUEST_FILE_BYTES", 1024):
            with mock.patch(
                "subprocess.run",
                return_value=mock.MagicMock(returncode=0, stdout=b"Z" * 2048, stderr=b""),
            ):
                with self.assertRaises(ValueError) as ctx:
                    await gv.read_file("huge.bin")
        self.assertIn("exceeds maximum sandbox read size", str(ctx.exception))

        gce = gce_env.GceEnvironment(project="proj", gcloud_bin="/bin/true")
        gce._ensure = mock.AsyncMock(return_value=None)
        oversized_b64 = base64.b64encode(b"Y" * 2048)
        with (
            mock.patch.object(gce_env, "MAX_GUEST_FILE_BYTES", 1024),
            mock.patch.object(gce_env, "_MAX_B64_GUEST_FILE_BYTES", 1400),
            mock.patch(
                "subprocess.run",
                return_value=mock.MagicMock(returncode=0, stdout=oversized_b64, stderr=b""),
            ),
        ):
            with self.assertRaises(ValueError) as ctx2:
                await gce.read_file("huge.bin")
        self.assertIn("exceeds maximum sandbox read size", str(ctx2.exception))

    async def test_static_only_read_file_caps_bytes_read_from_disk(self):
        import tempfile
        from core.environments import static_env

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            small = root / "ok.txt"
            small.write_bytes(b"hello world")
            big = root / "huge.bin"
            big.write_bytes(b"B" * 4096)

            env = static_env.StaticOnlyEnvironment(target_path=str(root))
            with mock.patch.object(static_env, "MAX_STATIC_READ_BYTES", 1024):
                self.assertEqual(await env.read_file(Path("ok.txt")), b"hello world")
                with self.assertRaises(ValueError) as ctx:
                    await env.read_file(Path("huge.bin"))
            self.assertIn("exceeds maximum static read size", str(ctx.exception))


class StagingBudgetTest(unittest.IsolatedAsyncioTestCase):
    """Staging enforces file-count and cumulative-byte ceilings before copying."""

    async def test_staging_caps_enforce_file_count_and_cumulative_bytes(self):
        import tempfile
        from core.environments import microsandbox_env as M
        from core.environments import staging

        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            root.mkdir()
            for idx in range(4):
                (root / f"f{idx}.py").write_bytes(b"x" * 600)

            # Read-only enumeration remains available even when staging caps are lowered.
            with (
                mock.patch.object(staging, "MAX_STAGING_FILES", 2),
                mock.patch.object(staging, "MAX_STAGING_BYTES", 1000),
            ):
                self.assertEqual(len(staging.get_vetted_staging_files(root)), 4)

            dest = Path(td) / "staged"
            with mock.patch.object(staging, "MAX_STAGING_FILES", 3):
                with self.assertRaises(RuntimeError) as ctx_files:
                    staging.stage_to_directory(root, dest)
            self.assertIn("MANTIS_MAX_STAGING_FILES", str(ctx_files.exception))
            self.assertFalse(dest.exists())

            tar_out = Path(td) / "staged.tar.gz"
            with mock.patch.object(staging, "MAX_STAGING_BYTES", 1500):
                with self.assertRaises(RuntimeError) as ctx_bytes:
                    staging.create_vetted_tar_archive(root, tar_out)
            self.assertIn("MANTIS_MAX_STAGING_BYTES", str(ctx_bytes.exception))
            self.assertFalse(tar_out.exists())

            env = M.MicrosandboxEnvironment.__new__(M.MicrosandboxEnvironment)
            env.target_path = str(root)
            env.image = "mantis-sandbox:latest"
            env.timeout = 30.0
            env.memory = None
            env.cpus = None
            env._workdir = Path("/workspace")
            env._sb = None
            env._name = None
            env._stage_error = None
            env.is_initialized = False

            async def fake_create(name, **kwargs):
                return _FakeSandbox()

            with (
                mock.patch.object(M.MsbSandbox, "create", side_effect=fake_create),
                mock.patch.object(staging, "MAX_STAGING_BYTES", 1500),
            ):
                with self.assertRaises(RuntimeError) as ctx_msb:
                    await env.initialize()
            self.assertIn("MANTIS_MAX_STAGING_BYTES", str(ctx_msb.exception))


class StagingProtectedNamesTest(unittest.TestCase):
    def test_protected_names_are_matched_whatever_their_case(self):
        import os
        import tempfile

        from core.environments import staging

        with tempfile.TemporaryDirectory() as tmp:
            for rel in ("app.py", ".GIT/config", ".Npmrc", ".ENV", ".NetRC"):
                path = os.path.join(tmp, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as fh:
                    fh.write("x\n")
            staged = sorted(rel for _, rel in staging.get_vetted_staging_files(tmp))
        self.assertEqual(staged, ["app.py"])


class GceHardeningTest(unittest.IsolatedAsyncioTestCase):
    """GCE ssh calls isolate host stdin, disable agent forwarding, and probe PGA VIPs by IP."""

    async def test_gce_ssh_isolates_stdin_and_disables_forwarding(self):
        import subprocess
        from core.environments import gce_env

        gce = gce_env.GceEnvironment(project="proj", zone="us-central1-a", gcloud_bin="/bin/true")
        gce._ensure = mock.AsyncMock(return_value=None)

        # 1. _run_gcloud without stdin binds stdin=DEVNULL (never inheriting parent stdin)
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = mock.MagicMock(returncode=0, stdout="ok", stderr="")
            gce._run_gcloud(["compute", "instances", "list"])
            _, kwargs = mock_run.call_args
            self.assertEqual(kwargs.get("stdin"), subprocess.DEVNULL)
            self.assertNotIn("input", kwargs)

        # 2. list_files binds stdin=DEVNULL and passes SSH forwarding hardening flags
        with mock.patch("subprocess.run") as mock_list:
            mock_list.return_value = mock.MagicMock(returncode=0, stdout="/workspace/a.py\n", stderr="")
            files = await gce.list_files("")
            self.assertEqual(files, ["a.py"])
            argv, kwargs = mock_list.call_args
            self.assertEqual(kwargs.get("stdin"), subprocess.DEVNULL)
            self.assertIn("--ssh-flag=-oForwardAgent=no", argv[0])
            self.assertIn("--ssh-flag=-oClearAllForwardings=yes", argv[0])

        # 3. execute also carries SSH forwarding hardening flags
        with mock.patch("subprocess.run") as mock_exec:
            mock_exec.return_value = mock.MagicMock(returncode=0, stdout="hi\n", stderr="")
            await gce.execute("echo hi")
            argv_exec, _ = mock_exec.call_args
            self.assertIn("--ssh-flag=-oForwardAgent=no", argv_exec[0])
            self.assertIn("--ssh-flag=-oClearAllForwardings=yes", argv_exec[0])

    def test_gce_isolation_probe_checks_pga_vips_directly_by_ip(self):
        from core.environments.gce_env import ISOLATION_PROBE_SCRIPT

        compiled = compile(ISOLATION_PROBE_SCRIPT, "<probe>", "exec")
        self.assertIsNotNone(compiled)
        self.assertIn("199.36.153.8", ISOLATION_PROBE_SCRIPT)
        self.assertIn("199.36.153.4", ISOLATION_PROBE_SCRIPT)


class GceTransportErrorTest(unittest.TestCase):
    """Guest stderr is not an SSH failure unless ssh or gcloud itself failed."""

    def test_guest_stderr_is_not_a_transport_error(self):
        from core.environments.gce_env import GceEnvironment

        is_transport = GceEnvironment._is_gce_ssh_transport_error
        for err in ("User admin was not found", "recv: Connection reset by peer", "Connection timed out"):
            self.assertFalse(is_transport(1, err), err)
        self.assertTrue(is_transport(255, "ssh: connect to host 10.0.0.1 port 22: Connection refused"))
        self.assertTrue(is_transport(255, "kex_exchange_identification: Connection closed by remote host"))
        self.assertTrue(is_transport(1, "ERROR: (gcloud.compute.ssh) Instance not found"))


class GvisorHardeningTest(unittest.IsolatedAsyncioTestCase):
    """gVisor containers validate runtime, drop capabilities, block new privileges, and bound lifetime."""

    async def test_gvisor_list_files_reaches_deep_trees(self):
        import subprocess
        import tempfile
        from core.environments import gvisor_env

        with tempfile.TemporaryDirectory() as root:
            rel = "a/b/c/d/e/f/g/Deep.java"
            deep = Path(root, rel)
            deep.parent.mkdir(parents=True)
            deep.touch()
            with mock.patch("shutil.which", return_value="/usr/bin/docker"):
                gv = gvisor_env.GvisorEnvironment(container_tool="docker", workdir=root)

            def _on_host(argv):  # drop "docker exec <name>"
                p = subprocess.run(argv[3:], capture_output=True, text=True)
                return p.returncode, p.stdout

            with mock.patch.object(gv, "_ensure"), mock.patch.object(gv, "_run_cmd", _on_host):
                self.assertEqual(await gv.list_files(), [rel])

    async def test_gvisor_preflight_works_on_podman(self):
        from core.environments import gvisor_env

        with mock.patch("shutil.which", return_value="/usr/bin/podman"):
            gv = gvisor_env.GvisorEnvironment(container_tool="podman")

        def _podman(argv, **kwargs):  # as podman 6 answers
            if "{{json .Runtimes}}" in argv:
                return mock.MagicMock(returncode=125, stdout="", stderr="can't evaluate field Runtimes")
            out = "runsc\n" if "--runtime=runsc" in argv else ""
            return mock.MagicMock(returncode=0, stdout=out, stderr="")

        with mock.patch("subprocess.run", side_effect=_podman):
            await gv.preflight()

    async def test_gvisor_validates_runtime_and_hardens_container_create(self):
        import subprocess
        from core.environments import gvisor_env

        with mock.patch("shutil.which", return_value="/usr/bin/docker"):
            with self.assertRaises(ValueError):
                gvisor_env.GvisorEnvironment(runtime="runc", container_tool="docker")
            with self.assertRaises(ValueError):
                gvisor_env.GvisorEnvironment(runtime="crun", container_tool="docker")
            gv = gvisor_env.GvisorEnvironment(runtime="runsc", container_tool="docker")

        calls: list[tuple[list[str], dict]] = []

        def _fake_run(argv, **kwargs):
            calls.append((list(argv), dict(kwargs)))
            return mock.MagicMock(returncode=0, stdout="", stderr="")

        with mock.patch("subprocess.run", side_effect=_fake_run):
            await gv.initialize()

        create_argv, create_kwargs = calls[0]
        self.assertEqual(create_kwargs.get("stdin"), subprocess.DEVNULL)
        self.assertIn("--runtime=runsc", create_argv)
        self.assertIn("--network=none", create_argv)
        self.assertIn("--cap-drop=ALL", create_argv)
        self.assertIn("--security-opt=no-new-privileges", create_argv)
        self.assertIn("--tmpfs=/tmp:rw,nosuid,nodev,size=512m", create_argv)
        self.assertNotIn("infinity", create_argv)
        self.assertIn(str(gvisor_env.MAX_CONTAINER_LIFETIME_SECONDS), create_argv)


class MicrosandboxHardeningTest(unittest.IsolatedAsyncioTestCase):
    """Microsandbox bounds guest file I/O, hardens shell fallbacks, and verifies Network.none() before auto-promotion."""

    def _make_env(self, sb):
        from core.environments import microsandbox_env as M

        env = M.MicrosandboxEnvironment.__new__(M.MicrosandboxEnvironment)
        env.target_path = ""
        env.image = "mantis-sandbox:latest"
        env.timeout = 10.0
        env.memory = None
        env.cpus = None
        env._workdir = Path("/workspace")
        env._sb = sb
        env._name = "mantis-msb-test"
        env._stage_error = None
        env.is_initialized = True
        return env

    async def test_microsandbox_read_and_write_enforce_byte_caps_and_fail_closed_fallbacks(self):
        from core.environments import microsandbox_env as M

        class _StubFs:
            async def mkdir(self, _path):
                return None

            async def read(self, _path):
                return b"R" * 2048

            async def write(self, _path, _data):
                raise RuntimeError("fs.write unavailable")

        class _StubOut:
            def __init__(self, exit_code: int, stdout_text: str = "", stderr_text: str = ""):
                self.exit_code = exit_code
                self.stdout_text = stdout_text
                self.stderr_text = stderr_text

        class _StubSb:
            def __init__(self):
                self.fs = _StubFs()
                self.next_out = _StubOut(0, "")

            async def shell(self, _cmd, **_kwargs):
                return self.next_out

        sb = _StubSb()
        env = self._make_env(sb)

        # 1. Direct fs.read enforces MAX_GUEST_FILE_BYTES without falling back to shell cat
        with mock.patch.object(M, "MAX_GUEST_FILE_BYTES", 1024):
            with self.assertRaises(ValueError) as ctx_read:
                await env.read_file("huge.bin")
            self.assertIn("exceeds maximum sandbox read size", str(ctx_read.exception))

            # 2. write_file enforces MAX_GUEST_FILE_BYTES upfront
            with self.assertRaises(ValueError) as ctx_write:
                await env.write_file("huge.bin", b"W" * 2048)
            self.assertIn("exceeds maximum sandbox write size", str(ctx_write.exception))

        # 3. Shell fallback for read_file refuses symlinks and oversized files
        async def _fail_read(_path):
            raise RuntimeError("fs.read unavailable")

        sb.fs.read = _fail_read
        sb.next_out = _StubOut(2, "MSB_ERR:SYMLINK\n")
        with self.assertRaises(PermissionError):
            await env.read_file("escape_link")

        sb.next_out = _StubOut(4, "MSB_ERR:TOO_LARGE:99999\n")
        with mock.patch.object(M, "MAX_GUEST_FILE_BYTES", 1024):
            with self.assertRaises(ValueError):
                await env.read_file("too_big.bin")

        # 4. Shell fallback for write_file refuses symlinks and surfaces non-zero exit codes
        sb.next_out = _StubOut(2, "", "MSB_ERR:SYMLINK\n")
        with self.assertRaises(PermissionError):
            await env.write_file("link_out", b"payload")

        sb.next_out = _StubOut(1, "", "disk full")
        with self.assertRaises(RuntimeError) as ctx_fb_write:
            await env.write_file("out.txt", b"payload")
        self.assertIn("disk full", str(ctx_fb_write.exception))

    def test_configure_refuses_microsandbox_auto_promotion_when_network_none_is_permissive(self):
        from microsandbox.types import Action, Network
        from scripts import configure

        ok, _ = configure.verify_microsandbox_isolation_primitives()
        self.assertTrue(ok)

        bad_net = mock.MagicMock()
        bad_net.policy = mock.MagicMock(
            default_egress=Action.ALLOW,
            default_ingress=Action.DENY,
            rules=(),
        )
        bad_net.ports = {}

        with (
            mock.patch.object(Network, "none", return_value=bad_net),
            mock.patch.object(configure, "check_microsandbox_virtualization", return_value=(True, "KVM ok")),
            mock.patch.object(configure, "find_cached_microsandbox_image", return_value="mantis-sandbox:latest"),
            mock.patch("shutil.which", return_value=None),
        ):
            ok_bad, reason_bad = configure.verify_microsandbox_isolation_primitives()
            self.assertFalse(ok_bad)
            self.assertIn("Action.DENY", reason_bad)
            caps = configure.detect_capabilities()
            self.assertNotIn("microsandbox", caps["available_sandboxes"])
            self.assertEqual(caps["recommended_sandbox"], "static-only")


class TestInstallAndMsbExecutionPolicyDetection(unittest.TestCase):
    """Verifies install.sh and MicrosandboxEnvironment clearly diagnose OS-blocked msb binaries."""

    def _run_install_sandbox_block(
        self,
        msb_script: str,
        extra_bins: dict[str, str] | None = None,
    ) -> tuple[int, str, str, list[str]]:
        """Runs install.sh in a temporary copy with stub python/pip/msb under a hermetic PATH."""
        import os
        import shlex
        import shutil
        import subprocess
        import tempfile

        install_src = _REF_ROOT / "install.sh"
        dockerfile_src = _REF_ROOT / "sandbox" / "Dockerfile"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ref = root / "reference"
            ref.mkdir()
            (ref / "sandbox").mkdir()
            (ref / "sandbox" / "Dockerfile").write_text(
                dockerfile_src.read_text(encoding="utf-8"), encoding="utf-8"
            )
            (ref / "install.sh").write_text(install_src.read_text(encoding="utf-8"), encoding="utf-8")
            (ref / "install.sh").chmod(0o755)
            (ref / "requirements.txt").write_text("", encoding="utf-8")

            log_file = root / "msb_calls.log"
            bin_dir = ref / ".venv" / "bin"
            bin_dir.mkdir(parents=True)
            (bin_dir / "activate").write_text(f'PATH="{bin_dir}:$PATH"\nexport PATH\n', encoding="utf-8")
            (bin_dir / "pip").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (bin_dir / "pip").chmod(0o755)
            (bin_dir / "python").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
            (bin_dir / "python").chmod(0o755)
            quoted_log = shlex.quote(str(log_file))
            (bin_dir / "msb").write_text(
                f"#!/bin/sh\necho \"$*\" >> {quoted_log}\n{msb_script}\n",
                encoding="utf-8",
            )
            (bin_dir / "msb").chmod(0o755)

            fake_py = root / "fake_python.sh"
            fake_py.write_text(
                "#!/bin/sh\n"
                "case \"$1\" in\n"
                "  -c) exit 0 ;;\n"
                "  -m) exit 0 ;;\n"
                "  *) exit 0 ;;\n"
                "esac\n",
                encoding="utf-8",
            )
            fake_py.chmod(0o755)

            # Build a hermetic PATH symlinking only required POSIX utilities so host
            # container builders (docker/podman/buildah in /usr/bin) cannot run.
            hermetic_bin = root / "hermetic_bin"
            hermetic_bin.mkdir()
            for util in ("sh", "uname", "dirname", "grep", "mktemp", "rm", "cat", "head", "printf"):
                target = shutil.which(util, path="/usr/bin:/bin")
                if target:
                    os.symlink(target, hermetic_bin / util)
            for name, body in (extra_bins or {}).items():
                tool_path = hermetic_bin / name
                tool_path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                tool_path.chmod(0o755)

            tmp_work = root / "tmp"
            tmp_work.mkdir()
            proc = subprocess.run(
                ["/bin/sh", str(ref / "install.sh")],
                env={
                    "PATH": str(hermetic_bin),
                    "PYTHON": str(fake_py),
                    "TMPDIR": str(tmp_work),
                },
                capture_output=True,
                text=True,
            )
            calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.exists() else []
            return proc.returncode, proc.stdout, proc.stderr, calls

    def test_install_sh_detects_sigkill_137_without_mirror_retries_or_network_blame(self):
        rc, out, err, calls = self._run_install_sandbox_block("exit 137")
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(calls, ["image list"], "Must stop after first blocked msb probe without pulling mirrors")
        self.assertIn("blocked or killed by the OS (exit 137)", err)
        self.assertIn("NOT a network or registry error", err)
        self.assertNotIn("fix network/registry access", out + err)

    def test_install_sh_detects_permission_error_from_execv_wrapper(self):
        rc, out, err, calls = self._run_install_sandbox_block(
            "echo 'PermissionError: [Errno 1] Operation not permitted' >&2\nexit 1"
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(calls, ["image list"])
        self.assertIn("blocked or killed by the OS", err)
        self.assertNotIn("fix network/registry access", out + err)

    def test_install_sh_still_retries_mirrors_on_genuine_pull_failure(self):
        from scripts.configure import MICROSANDBOX_FALLBACK_IMAGES

        rc, out, err, calls = self._run_install_sandbox_block(
            'if [ "$1" = "image" ] && [ "$2" = "list" ]; then exit 0; fi\nexit 1'
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(
            calls,
            [
                "image list",
                f"image pull {MICROSANDBOX_FALLBACK_IMAGES[0]}",
                f"image pull {MICROSANDBOX_FALLBACK_IMAGES[1]}",
            ],
        )
        self.assertIn("fix network/registry access", out)
        self.assertNotIn("blocked or killed by the OS", err)

    def test_install_sh_does_not_blame_msb_when_container_builder_exits_137(self):
        # Docker build OOM (exit 137) must NOT be misclassified as an OS-blocked msb binary;
        # install.sh must still fall back to `msb image pull`.
        rc, out, err, calls = self._run_install_sandbox_block(
            'if [ "$1" = "image" ] && [ "$2" = "list" ]; then exit 0; fi\n'
            'if [ "$1" = "image" ] && [ "$2" = "pull" ]; then exit 0; fi\n'
            'exit 1',
            extra_bins={"docker": "exit 137"},
        )
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("blocked or killed by the OS", err)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], "image list")
        self.assertTrue(calls[1].startswith("image pull "), calls)
        self.assertIn("Building with docker failed (exit 137)", out)

    def test_install_sh_detects_msb_blocked_during_image_load_only(self):
        # When docker build/save succeed and `msb image load` is killed (exit 137),
        # install.sh must diagnose OS-blocked msb and skip mirror pulls.
        rc, out, err, calls = self._run_install_sandbox_block(
            'if [ "$1" = "image" ] && [ "$2" = "list" ]; then exit 0; fi\n'
            'if [ "$1" = "image" ] && [ "$2" = "load" ]; then exit 137; fi\n'
            'exit 0',
            extra_bins={"docker": "exit 0"},
        )
        self.assertEqual(rc, 0, out + err)
        self.assertIn("blocked or killed by the OS (exit 137)", err)
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0], "image list")
        self.assertTrue(calls[1].startswith("image load "), calls)

    def test_install_sh_ignores_blocked_phrase_on_exit_0_and_surfaces_nonzero_excerpt(self):
        # Exit 0 with matched text in output must not be misclassified as blocked.
        rc0, out0, err0, calls0 = self._run_install_sandbox_block(
            'echo "mantis-sandbox Permission denied" && exit 0'
        )
        self.assertEqual(rc0, 0, out0 + err0)
        self.assertEqual(calls0, ["image list"])
        self.assertNotIn("blocked or killed by the OS", err0)
        self.assertIn("already cached; skipping build", out0)

        # Non-zero non-blocked failure should surface a brief diagnostic excerpt on stderr.
        rc2, out2, err2, calls2 = self._run_install_sandbox_block(
            'echo "corrupt state db header" >&2\nexit 2'
        )
        self.assertEqual(rc2, 0, out2 + err2)
        self.assertEqual(calls2, ["image list"])
        self.assertNotIn("blocked or killed by the OS", err2)
        self.assertIn("failed to start (exit 2)", err2)
        self.assertIn("corrupt state db header", err2)

    def _make_bare_microsandbox_env(self):
        from core.environments import microsandbox_env as M

        env = M.MicrosandboxEnvironment.__new__(M.MicrosandboxEnvironment)
        env.target_path = ""
        env.image = "mantis-sandbox:latest"
        env.timeout = 30.0
        env.memory = None
        env.cpus = None
        env._workdir = Path("/workspace")
        env._sb = None
        env._name = None
        env._stage_error = None
        env.is_initialized = False
        return M, env

    def test_microsandbox_env_formats_os_execution_policy_errors(self):
        from core.environments.microsandbox_env import _format_msb_execution_error

        msg_perm = _format_msb_execution_error(PermissionError(1, "Operation not permitted"))
        self.assertIsNotNone(msg_perm)
        self.assertIn("blocked or killed by the host OS", msg_perm)

        msg_status_only = _format_msb_execution_error(RuntimeError("subprocess exited with status 137"))
        self.assertIsNotNone(msg_status_only)
        self.assertIn("--sandbox gce", msg_status_only)

        msg_rust_sig = _format_msb_execution_error(RuntimeError("process terminated by signal: 9"))
        self.assertIsNotNone(msg_rust_sig)
        self.assertIn("blocked or killed by the host OS", msg_rust_sig)

        self.assertIsNone(_format_msb_execution_error(RuntimeError("connection timed out")))
        self.assertIsNone(_format_msb_execution_error(RuntimeError("process exited with status 1")))
        self.assertIsNone(_format_msb_execution_error(RuntimeError("terminated by signal: 15")))

    def test_microsandbox_env_ensure_and_preflight_wrap_os_blocked_errors(self):
        import microsandbox

        M, env = self._make_bare_microsandbox_env()

        # _ensure(): OS-blocked create failure is wrapped into actionable RuntimeError
        with mock.patch.object(
            M.MsbSandbox,
            "create",
            side_effect=PermissionError(1, "Operation not permitted"),
        ):
            with self.assertRaises(RuntimeError) as cm_ensure:
                asyncio.run(env._ensure())
            self.assertIn("blocked or killed by the host OS", str(cm_ensure.exception))
            self.assertIsInstance(cm_ensure.exception.__cause__, PermissionError)

        # _ensure(): non-blocked error passes through unchanged
        with mock.patch.object(M.MsbSandbox, "create", side_effect=ValueError("bad image config")):
            with self.assertRaises(ValueError):
                asyncio.run(env._ensure())

        # preflight(): OS-blocked Image.get failure is wrapped into actionable RuntimeError
        with mock.patch.object(
            microsandbox.Image,
            "get",
            side_effect=RuntimeError("msb helper exited with status 137"),
        ):
            with self.assertRaises(RuntimeError) as cm_pre:
                asyncio.run(env.preflight())
            self.assertIn("blocked or killed by the host OS", str(cm_pre.exception))
            self.assertIn("--sandbox static-only", str(cm_pre.exception))

        # preflight(): non-blocked error passes through unchanged
        with mock.patch.object(microsandbox.Image, "get", side_effect=ValueError("unexpected schema")):
            with self.assertRaises(ValueError):
                asyncio.run(env.preflight())


class DotDotNamedPathsTest(unittest.TestCase):
    def test_names_that_only_start_with_two_dots_are_still_in_scope(self):
        import os
        import tempfile

        import main as mantis_main
        from core.environments import staging

        with tempfile.TemporaryDirectory() as tmp:
            repo = os.path.realpath(tmp)
            for rel in ("..lib/a.py", "ok.py"):
                path = os.path.join(repo, rel)
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as fh:
                    fh.write("x = 1\n")
            git = ["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com"]
            for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "c"]):
                subprocess.run(git + args, check=True, capture_output=True)
            found = sorted(os.path.relpath(f, repo) for f in mantis_main.discover_files(Path(repo), os.path.join(repo, "k.db")))
            staged = sorted(rel for _, rel in staging.get_vetted_staging_files(repo))
        self.assertEqual(found, ["..lib/a.py", "ok.py"])
        self.assertEqual(staged, ["..lib/a.py", "ok.py"])

    def test_a_windows_style_parent_escape_is_still_refused(self):
        import os
        import tempfile
        from unittest import mock

        import main as mantis_main
        from core.database import canonical_filepath

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(os.path.realpath(tmp))
            target = repo / "..lib" / "a.py"
            target.parent.mkdir()
            target.write_text("x = 1\n")
            self.assertTrue(mantis_main._is_safe_discovered_file(target, repo, repo))
            with mock.patch("main.os.path.relpath", return_value="..\\outside\\a.py"):
                self.assertFalse(mantis_main._is_safe_discovered_file(target, repo, repo))
            self.assertEqual(canonical_filepath(str(target), str(repo)), "..lib/a.py")


if __name__ == "__main__":
    unittest.main()
