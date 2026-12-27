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

"""Unit and security tests for `reference/core/llm_forwarder.py`."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import threading
import time
import types
from typing import AsyncIterator, Awaitable, Callable, Optional
import unittest
from unittest import mock
import zlib

import httpx

_REF_ROOT = str(Path(__file__).resolve().parent.parent)
if _REF_ROOT not in sys.path:
    sys.path.insert(0, _REF_ROOT)

from core import llm_forwarder as lf  # noqa: E402
from core import llm_forwarder_auth as lf_auth  # noqa: E402
from core.llm_forwarder import (  # noqa: E402
    CT_JSON,
    CT_OTHER,
    CT_SSE,
    ERR_DEADLINE,
    ERR_INTERNAL,
    ERR_PRE_SEND_AUTH_FAIL,
    ERR_TIMEOUT,
    ERR_TRANSPORT,
    FLAG_IS_RETRY,
    FWD_VERSION,
    MAX_APPROVED_BODY_BYTES,
    MAX_ERROR_BODY_READ_BYTES,
    MAX_ERROR_BODY_SNIPPET_BYTES,
    MAX_ERROR_LOG_BYTES,
    MAX_ERROR_LOG_ENTRIES,
    MAX_FWD_CHUNK_BYTES,
    MAX_IN_FLIGHT,
    MAX_RETRY_AFTER_SECS,
    RETRY_AFTER_ABSENT,
    TAG_CHUNK,
    TAG_END,
    TAG_ERR,
    TAG_HEAD,
    ForwardRoute,
    ForwarderConfigError,
    LlmForwarder,
    build_gemini_upstream_url,
    check_no_mtls_env,
)

_REQ_HDR = struct.Struct("!BHBQI")
_FRAME_HDR = struct.Struct("!BI")
_HEAD_PAYLOAD = struct.Struct("!HBI")
_MTLS_VARS = (
    "GOOGLE_API_USE_MTLS_ENDPOINT",
    "GOOGLE_API_USE_CLIENT_CERTIFICATE",
    "GOOGLE_API_CERTIFICATE_CONFIG",
)


def _fake_api_key(fill: str = "0") -> str:
    return "".join(["AI", "za", fill * 35])


def _fake_oauth_token(fill: str = "a") -> str:
    return "".join(["ya", "29.", fill * 30])


def _make_api_key_route(
    *,
    route_id: int = 0,
    op: lf.RouteOp = "generate_content",
    api_key: Optional[str] = None,
    headers: Optional[dict[str, str]] = None,
    read_timeout: float = 30.0,
) -> ForwardRoute:
    return ForwardRoute(
        route_id=route_id,
        model="gemini-4-hydrogen",
        op=op,
        url=build_gemini_upstream_url(
            backend="gemini_api",
            model="gemini-4-hydrogen",
            op=op,
        ),
        auth_kind="api_key",
        headers=headers or {},
        read_timeout=read_timeout,
        retryable_401=False,
        api_key=api_key if api_key is not None else _fake_api_key("1"),
    )


def _make_adc_route(
    *,
    route_id: int = 1,
    op: lf.RouteOp = "stream_generate_content",
    retryable_401: bool = True,
    headers: Optional[dict[str, str]] = None,
    read_timeout: float = 60.0,
) -> ForwardRoute:
    return ForwardRoute(
        route_id=route_id,
        model="gemini-4-hydrogen",
        op=op,
        url=build_gemini_upstream_url(
            backend="vertex_adc",
            model="gemini-4-hydrogen",
            op=op,
            project="ci-offline-project",
            location="global",
        ),
        auth_kind="vertex_adc",
        headers=headers or {},
        read_timeout=read_timeout,
        retryable_401=retryable_401,
    )


def _pack_req(
    *,
    version: int = FWD_VERSION,
    route_id: int = 0,
    flags: int = 0,
    est_tokens: int = 100,
    body: bytes = b"{}",
    body_len: Optional[int] = None,
) -> bytes:
    blen = len(body) if body_len is None else body_len
    return _REQ_HDR.pack(version, route_id, flags, est_tokens, blen) + body


async def _read_frame(
    reader: asyncio.StreamReader, *, allow_reset_eof: bool = False
) -> Optional[tuple[int, bytes]]:
    try:
        first = await reader.read(1)
    except ConnectionResetError:
        if allow_reset_eof:
            return None
        raise
    if first == b"":
        return None
    hdr = first + await reader.readexactly(_FRAME_HDR.size - 1)
    tag, length = _FRAME_HDR.unpack(hdr)
    payload = await reader.readexactly(length) if length else b""
    return tag, payload


async def _read_all_frames(reader: asyncio.StreamReader) -> list[tuple[int, bytes]]:
    frames: list[tuple[int, bytes]] = []
    while True:
        # On Linux AF_UNIX, closing with unread request bytes (e.g.
        # _reject_overflow or early header rejection) delivers the queued
        # terminal frame and then raises ECONNRESET instead of EOF on the next
        # read. Treat reset as EOF only after a terminal frame, before any
        # trailing byte is read.
        saw_terminal = bool(frames) and frames[-1][0] in (TAG_END, TAG_ERR)
        frame = await _read_frame(reader, allow_reset_eof=saw_terminal)
        if frame is None:
            return frames
        frames.append(frame)


async def _roundtrip(uds_path: Path, raw: bytes, timeout: float = 5.0) -> list[tuple[int, bytes]]:
    reader, writer = await asyncio.open_unix_connection(str(uds_path))
    try:
        writer.write(raw)
        await writer.drain()
        return await asyncio.wait_for(_read_all_frames(reader), timeout=timeout)
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


async def _wait_until(pred: Callable[[], bool], timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while not pred():
        if time.monotonic() >= deadline:
            raise AssertionError("timed out waiting for condition")
        await asyncio.sleep(0.01)


class _CallbackStream(httpx.AsyncByteStream):
    def __init__(
        self,
        gen_fn: Callable[[], AsyncIterator[bytes]],
        on_close: Optional[Callable[[], None]] = None,
        on_aclose: Optional[Callable[[], Awaitable[None]]] = None,
    ) -> None:
        self._gen_fn = gen_fn
        self._on_close = on_close
        self._on_aclose = on_aclose

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._gen_fn():
            yield chunk

    async def aclose(self) -> None:
        if self._on_close is not None:
            self._on_close()
        if self._on_aclose is not None:
            await self._on_aclose()


class TestLlmForwarderConfig(unittest.TestCase):
    def test_check_no_mtls_env(self) -> None:
        check_no_mtls_env({})
        check_no_mtls_env({
            "GOOGLE_API_USE_MTLS_ENDPOINT": "auto",
            "GOOGLE_API_USE_CLIENT_CERTIFICATE": "false",
            "GOOGLE_API_CERTIFICATE_CONFIG": "",
        })
        for bad in (
            {"GOOGLE_API_USE_MTLS_ENDPOINT": "always"},
            {"GOOGLE_API_USE_MTLS_ENDPOINT": " ALWAYS "},
            {"GOOGLE_API_USE_CLIENT_CERTIFICATE": "true"},
            {"GOOGLE_API_USE_CLIENT_CERTIFICATE": "True"},
            {"GOOGLE_API_CERTIFICATE_CONFIG": "/etc/example/cert.json"},
        ):
            with self.subTest(bad=bad), self.assertRaises(ForwarderConfigError):
                check_no_mtls_env(bad)

    def test_build_gemini_upstream_url(self) -> None:
        self.assertEqual(
            build_gemini_upstream_url(
                backend="vertex_adc",
                model="gemini-4-hydrogen",
                op="stream_generate_content",
                project="example-proj",
                location="global",
            ),
            "https://aiplatform.googleapis.com/v1beta1/projects/example-proj"
            "/locations/global/publishers/google/models/gemini-4-hydrogen"
            ":streamGenerateContent?alt=sse",
        )
        for rep in ("us", "eu"):
            self.assertEqual(
                build_gemini_upstream_url(
                    backend="vertex_adc",
                    model="gemini-4-neon",
                    op="generate_content",
                    project="example-proj",
                    location=rep,
                ),
                f"https://aiplatform.{rep}.rep.googleapis.com/v1beta1/projects/example-proj"
                f"/locations/{rep}/publishers/google/models/gemini-4-neon:generateContent",
            )
        self.assertEqual(
            build_gemini_upstream_url(
                backend="vertex_adc",
                model="gemini-4-hydrogen",
                op="generate_content",
                project="example-proj",
                location="us-central1",
            ),
            "https://us-central1-aiplatform.googleapis.com/v1beta1/projects/example-proj"
            "/locations/us-central1/publishers/google/models/gemini-4-hydrogen:generateContent",
        )
        self.assertEqual(
            build_gemini_upstream_url(
                backend="vertex_express",
                model="gemini-4-hydrogen",
                op="generate_content",
            ),
            "https://aiplatform.googleapis.com/v1beta1/publishers/google/models"
            "/gemini-4-hydrogen:generateContent",
        )
        self.assertEqual(
            build_gemini_upstream_url(
                backend="gemini_api",
                model="gemini-4-hydrogen",
                op="stream_generate_content",
            ),
            "https://generativelanguage.googleapis.com/v1beta/models"
            "/gemini-4-hydrogen:streamGenerateContent?alt=sse",
        )
        for kwargs in (
            dict(backend="gemini_api", model="gemini-3.1-flash-lite-image", op="generate_content"),
            dict(backend="gemini_api", model="a..b", op="generate_content"),
            dict(backend="gemini_api", model="a/b", op="generate_content"),
            dict(backend="gemini_api", model="gemini-4-hydrogen\n", op="generate_content"),
            dict(backend="vertex_adc", model="gemini-4-hydrogen", op="generate_content", project=None, location="global"),
            dict(backend="vertex_adc", model="gemini-4-hydrogen", op="generate_content", project="../x", location="global"),
            dict(backend="vertex_adc", model="gemini-4-hydrogen", op="generate_content", project="example-proj", location="us.evil"),
            dict(backend="gemini_api", model="gemini-4-hydrogen", op="count_tokens"),
            dict(backend="unknown", model="gemini-4-hydrogen", op="generate_content"),
        ):
            with self.subTest(kwargs=kwargs), self.assertRaises(ForwarderConfigError):
                build_gemini_upstream_url(**kwargs)  # type: ignore[arg-type]

    def test_forward_route_validation_and_repr(self) -> None:
        key = _fake_api_key("9")
        mutable_headers = {"X-Vertex-AI-LLM-Shared-Request-Type": "flex"}
        route = _make_api_key_route(api_key=key, headers=mutable_headers)
        self.assertNotIn(key, repr(route))
        mutable_headers["Authorization"] = "injected"
        self.assertNotIn("Authorization", route.headers)

        base_url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent"
        bad_cases = (
            dict(route_id=-1),
            dict(route_id=65536),
            dict(route_id=True),
            dict(url="http://example.invalid/v1"),
            dict(url=f"{base_url}?key=abc"),
            dict(url=f"{base_url}?alt=sse&KEY=abc"),
            dict(url=f"{base_url}?alt=sse;key=abc"),
            dict(url=f"{base_url}?a=1;%6bey=x"),
            dict(url=f"{base_url}?access_token=abc"),
            dict(url=f"{base_url}?alt=sse;%61ccess_token=abc"),
            dict(url="https://example.invalid:99999/v1"),
            dict(url="https://user:pass@example.invalid/v1"),
            dict(retryable_401=True),
            dict(api_key=None),
            dict(api_key=""),
            dict(auth_kind="vertex_adc", api_key=key, retryable_401=True),
            dict(read_timeout=0.0),
            dict(read_timeout=float("nan")),
            dict(headers={"Authorization": "Bearer x"}),
            dict(headers={"authorization ": "Bearer x"}),
            dict(headers={"X-Bad:Name": "1"}),
            dict(headers={"x-goog-api-key": "x"}),
            dict(headers={"Accept-Encoding": "gzip"}),
            dict(headers={"Content-Encoding": "gzip"}),
            dict(headers={"Connection": "close"}),
            dict(headers={"Upgrade": "h2c"}),
            dict(headers={"Expect": "100-continue"}),
            dict(headers={"TE": "trailers"}),
            dict(headers={"Cookie": "a=b"}),
            dict(headers={"X-Bad": "a\r\nb"}),
            dict(headers={"X-Bad": "a\x01b"}),
            dict(headers={"X-Bad": "a\x7fb"}),
            dict(headers={"X-Dup": "1", "x-dup": "2"}),
        )
        for override in bad_cases:
            kwargs = dict(
                route_id=0,
                model="gemini-4-hydrogen",
                op="generate_content",
                url=base_url,
                auth_kind="api_key",
                headers={},
                read_timeout=10.0,
                retryable_401=False,
                api_key=key,
            )
            kwargs.update(override)
            with self.subTest(override=list(override)), self.assertRaises(ForwarderConfigError):
                ForwardRoute(**kwargs)  # type: ignore[arg-type]

        with tempfile.TemporaryDirectory(prefix="mwh-") as tmp:
            p = Path(tmp)
            with self.assertRaises(ForwarderConfigError):
                LlmForwarder(
                    uds_path=p / "fwd.sock",
                    routes=[],
                    deadline_monotonic=time.monotonic() + 60,
                    error_log_path=p / "err.log",
                )
            with self.assertRaises(ForwarderConfigError):
                LlmForwarder(
                    uds_path=p / "fwd.sock",
                    routes=[_make_api_key_route(route_id=7), _make_adc_route(route_id=7)],
                    deadline_monotonic=time.monotonic() + 60,
                    error_log_path=p / "err.log",
                )
            with self.assertRaises(ForwarderConfigError):
                LlmForwarder(
                    uds_path=p / "fwd.sock",
                    routes=[_make_api_key_route()],
                    deadline_monotonic=time.monotonic() + 60,
                    error_log_path=p / "err.log",
                    verify=False,
                )

    def test_default_client_disables_trust_env_redirects_and_retries(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mwh-") as tmp:
            p = Path(tmp)
            fwd = LlmForwarder(
                uds_path=p / "fwd.sock",
                routes=[_make_api_key_route()],
                deadline_monotonic=time.monotonic() + 60,
                error_log_path=p / "err.log",
            )
            with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9"}, clear=False):
                client = fwd._build_client()
            try:
                self.assertFalse(client.trust_env)
                self.assertFalse(client.follow_redirects)
                self.assertEqual(client._mounts, {})
                self.assertEqual(
                    client.timeout,
                    httpx.Timeout(connect=15.0, write=30.0, read=600.0, pool=10.0),
                )
                self.assertEqual(client._transport._pool._retries, 0)
            finally:
                asyncio.run(client.aclose())

    def test_default_adc_provider_bounds_transport_timeout(self) -> None:
        seen_timeouts: list[object] = []
        seen_requests: list[object] = []
        closed_sessions: list[bool] = []
        expected_token = _fake_oauth_token("t")

        class _FakeSession:
            def close(self) -> None:
                closed_sessions.append(True)

        class _FakeRequest:
            def __init__(self) -> None:
                self.session = _FakeSession()

            def __call__(
                self,
                url: object,
                method: str = "GET",
                body: object = None,
                headers: object = None,
                timeout: object = None,
                **kwargs: object,
            ) -> object:
                seen_timeouts.append(timeout)
                return object()

        class _FakeCreds:
            token = expected_token
            expiry = None

            def refresh(self, req: Callable) -> None:
                seen_requests.append(req)
                url = "https://oauth2.example.invalid/token"
                req(url)
                for raw_timeout in (None, 120, 5, (3, None), float("inf"), 0):
                    req(url, timeout=raw_timeout)

        def _fake_default(*, scopes: object, request: object = None) -> tuple[object, None]:
            self.assertEqual(scopes, lf_auth._ADC_SCOPES)
            seen_requests.append(request)
            return _FakeCreds(), None

        fake_google = types.ModuleType("google")
        fake_auth = types.ModuleType("google.auth")
        fake_transport = types.ModuleType("google.auth.transport")
        fake_req_mod = types.ModuleType("google.auth.transport.requests")
        fake_auth.default = _fake_default  # type: ignore[attr-defined]
        fake_req_mod.Request = _FakeRequest  # type: ignore[attr-defined]
        fake_transport.requests = fake_req_mod  # type: ignore[attr-defined]
        fake_auth.transport = fake_transport  # type: ignore[attr-defined]
        fake_google.auth = fake_auth  # type: ignore[attr-defined]

        with mock.patch.dict(
            sys.modules,
            {
                "google": fake_google,
                "google.auth": fake_auth,
                "google.auth.transport": fake_transport,
                "google.auth.transport.requests": fake_req_mod,
            },
        ):
            tok, expiry = lf_auth._default_adc_provider()

        cap = lf_auth._ADC_REFRESH_TIMEOUT_SECS
        self.assertEqual(tok, expected_token)
        self.assertIsNone(expiry)
        self.assertEqual(len(seen_requests), 2)
        self.assertIs(seen_requests[0], seen_requests[1])
        self.assertEqual(seen_timeouts, [cap, cap, cap, 5.0, (3.0, cap), cap, cap])
        self.assertEqual(closed_sessions, [True])


class TestLlmForwarderProtocol(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="mwh-")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        os.chmod(self.tmp, 0o700)
        self.uds = self.tmp / "fwd.sock"
        self.err_log = self.tmp / "forwarder_errors.log"
        env_patch = mock.patch.dict(os.environ, {}, clear=False)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        for var in _MTLS_VARS:
            os.environ.pop(var, None)

    def _mock_factory(self, handler: Callable) -> Callable[[], httpx.AsyncClient]:
        def _make() -> httpx.AsyncClient:
            return httpx.AsyncClient(
                transport=httpx.MockTransport(handler),
                trust_env=False,
                follow_redirects=False,
            )

        return _make

    async def test_start_rejects_mtls_env_and_binds_0600(self) -> None:
        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_api_key_route()],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(lambda _r: httpx.Response(200)),
        )
        with mock.patch.dict(os.environ, {"GOOGLE_API_USE_MTLS_ENDPOINT": "always"}):
            with self.assertRaises(ForwarderConfigError):
                await fwd.start()
        self.assertFalse(self.uds.exists())

        await fwd.start()
        try:
            st = os.lstat(self.uds)
            self.assertTrue(stat.S_ISSOCK(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        finally:
            await fwd.close()
            await fwd.close()  # idempotent
        self.assertFalse(self.uds.exists())

    async def test_invalid_headers_rejected_before_body_read(self) -> None:
        calls = 0

        def handler(_req: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(200, headers={"content-type": "application/json"}, content=b"{}")

        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_api_key_route(route_id=0), _make_adc_route(route_id=1)],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(handler),
        )
        await fwd.start()
        try:
            bad_packets = (
                _pack_req(version=2),
                _pack_req(route_id=99),
                _pack_req(flags=0x02),
                _pack_req(route_id=0, flags=FLAG_IS_RETRY),  # api_key is not retryable_401
                _pack_req(est_tokens=0),
                _pack_req(est_tokens=1_000_000_001),
                _pack_req(est_tokens=1_000_065_536),
                _pack_req(body=b"", body_len=0),
                # Oversized body_len with 0 body bytes sent: must reject immediately without waiting.
                _pack_req(body=b"", body_len=MAX_APPROVED_BODY_BYTES + 1),
            )
            for pkt in bad_packets:
                frames = await _roundtrip(self.uds, pkt, timeout=1.0)
                self.assertEqual(frames, [(TAG_ERR, bytes([ERR_INTERNAL]))])

            # Truncated body also yields ERR_INTERNAL.
            reader, writer = await asyncio.open_unix_connection(str(self.uds))
            try:
                writer.write(_pack_req(body=b"{", body_len=10))
                await writer.drain()
                writer.write_eof()
                frames = await asyncio.wait_for(_read_all_frames(reader), timeout=2.0)
                self.assertEqual(frames, [(TAG_ERR, bytes([ERR_INTERNAL]))])
            finally:
                writer.close()
                with contextlib.suppress(Exception):
                    await writer.wait_closed()

            self.assertEqual(calls, 0)
            self.assertEqual(fwd.stats().dispatched_attempts, 0)
            self.assertEqual(fwd.stats().dispatched_est_tokens, 0)

            # Exact wire-cap boundary (1_000_000_000) is accepted.
            ok_frames = await _roundtrip(self.uds, _pack_req(est_tokens=1_000_000_000))
            self.assertEqual(
                ok_frames,
                [
                    (TAG_HEAD, _HEAD_PAYLOAD.pack(200, CT_JSON, RETRY_AFTER_ABSENT)),
                    (TAG_CHUNK, b"{}"),
                    (TAG_END, b""),
                ],
            )
            self.assertEqual(calls, 1)
            self.assertEqual(fwd.stats().dispatched_est_tokens, 1_000_000_000)
        finally:
            await fwd.close()

    async def test_streaming_no_coalesce_slicing_headers_and_otel_span(self) -> None:
        key = _fake_api_key("2")
        release_second = asyncio.Event()
        seen_req: list[httpx.Request] = []
        big = b"x" * (MAX_FWD_CHUNK_BYTES + 17)
        seen_spans: list[tuple[str, str]] = []

        @contextlib.contextmanager
        def fake_span(stage: str, model: str):
            seen_spans.append((stage, model))
            yield None

        async def gen() -> AsyncIterator[bytes]:
            yield b"data: 1\n\n"
            await release_second.wait()
            yield big

        def handler(req: httpx.Request) -> httpx.Response:
            seen_req.append(req)
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream; charset=utf-8"},
                stream=_CallbackStream(gen),
            )

        route = _make_api_key_route(
            route_id=0,
            op="stream_generate_content",
            api_key=key,
            headers={"X-Vertex-AI-LLM-Request-Type": "shared"},
            read_timeout=123.0,
        )
        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[route],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(handler),
        )
        with mock.patch.object(lf, "model_call_span", fake_span):
            await fwd.start()
            try:
                reader, writer = await asyncio.open_unix_connection(str(self.uds))
                try:
                    writer.write(_pack_req(route_id=0, est_tokens=456, body=b'{"contents":[]}'))
                    await writer.drain()
                    head = await asyncio.wait_for(_read_frame(reader), timeout=2.0)
                    self.assertEqual(
                        head,
                        (TAG_HEAD, _HEAD_PAYLOAD.pack(200, CT_SSE, RETRY_AFTER_ABSENT)),
                    )
                    # First small chunk arrives BEFORE second chunk is released (no coalescing).
                    first = await asyncio.wait_for(_read_frame(reader), timeout=2.0)
                    self.assertEqual(first, (TAG_CHUNK, b"data: 1\n\n"))
                    release_second.set()
                    rest = await asyncio.wait_for(_read_all_frames(reader), timeout=2.0)
                    self.assertEqual(
                        rest,
                        [
                            (TAG_CHUNK, big[:MAX_FWD_CHUNK_BYTES]),
                            (TAG_CHUNK, big[MAX_FWD_CHUNK_BYTES:]),
                            (TAG_END, b""),
                        ],
                    )
                finally:
                    writer.close()
                    with contextlib.suppress(Exception):
                        await writer.wait_closed()
            finally:
                await fwd.close()

        self.assertEqual(len(seen_req), 1)
        req = seen_req[0]
        self.assertEqual(req.content, b'{"contents":[]}')
        self.assertEqual(req.headers["content-type"], "application/json")
        self.assertEqual(req.headers["accept"], "text/event-stream")
        self.assertEqual(req.headers["accept-encoding"], "identity")
        self.assertEqual(req.headers["user-agent"], "mantis-forwarder/1")
        self.assertEqual(req.headers["x-goog-api-key"], key)
        self.assertEqual(req.headers["x-vertex-ai-llm-request-type"], "shared")
        self.assertEqual(req.extensions["timeout"]["read"], 123.0)
        self.assertEqual(seen_spans, [("sandboxed_harness", "gemini-4-hydrogen")])
        self.assertEqual(fwd.stats().dispatched_attempts, 1)
        self.assertEqual(fwd.stats().dispatched_est_tokens, 456)

    async def test_non_200_and_wrong_ct_emit_zero_chunks_and_clamp_retry_after(self) -> None:
        responses = iter([
            httpx.Response(200, headers={"content-type": "text/html"}, content=b"<html>leak</html>"),
            httpx.Response(429, headers={"content-type": "application/json", "retry-after": "999"}, content=b"secret"),
            httpx.Response(503, headers={"retry-after": "12"}, content=b"busy"),
            httpx.Response(429, headers={"retry-after": "Wed, 21 Oct 2026 07:28:00 GMT"}, content=b"x"),
            httpx.Response(500, headers={"retry-after": "10"}, content=b"err"),
            httpx.Response(302, headers={"location": "https://evil.invalid/"}, content=b"redir"),
        ])

        def handler(_req: httpx.Request) -> httpx.Response:
            return next(responses)

        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_api_key_route(op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(handler),
        )
        await fwd.start()
        try:
            expected = [
                (200, CT_OTHER, RETRY_AFTER_ABSENT),
                (429, CT_JSON, MAX_RETRY_AFTER_SECS),
                (503, CT_OTHER, 12),
                (429, CT_OTHER, RETRY_AFTER_ABSENT),
                (500, CT_OTHER, RETRY_AFTER_ABSENT),
                (302, CT_OTHER, RETRY_AFTER_ABSENT),
            ]
            for status, ct, ra in expected:
                frames = await _roundtrip(self.uds, _pack_req())
                self.assertEqual(
                    frames,
                    [
                        (TAG_HEAD, _HEAD_PAYLOAD.pack(status, ct, ra)),
                        (TAG_END, b""),
                    ],
                )
        finally:
            await fwd.close()

    async def test_double_checked_adc_refresh_on_concurrent_401(self) -> None:
        refresh_calls = 0
        lock = threading.Lock()
        first_refresh_entered = threading.Event()
        release_refresh = threading.Event()
        both_401 = asyncio.Event()
        seen_401 = 0
        seen_auth: list[str] = []
        notified = 0

        def adc_provider() -> tuple[str, Optional[float]]:
            nonlocal refresh_calls
            with lock:
                refresh_calls += 1
                n = refresh_calls
            if n == 2:
                first_refresh_entered.set()
                release_refresh.wait(timeout=5.0)
            return _fake_oauth_token(str(n)), time.time() + 3600

        async def handler(req: httpx.Request) -> httpx.Response:
            nonlocal seen_401
            seen_auth.append(req.headers["authorization"])
            if req.headers["authorization"].endswith("1" * 30):
                seen_401 += 1
                if seen_401 == 2:
                    both_401.set()
                await both_401.wait()
                return httpx.Response(401, content=b"expired")
            return httpx.Response(200, headers={"content-type": "application/json"}, content=b"{}")

        def on_auth_failed() -> None:
            nonlocal notified
            notified += 1

        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_adc_route(route_id=1, op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            on_auth_failed=on_auth_failed,
            client_factory=self._mock_factory(handler),
            adc_provider=adc_provider,
        )
        await fwd.start()
        try:
            t1 = asyncio.create_task(_roundtrip(self.uds, _pack_req(route_id=1)))
            t2 = asyncio.create_task(_roundtrip(self.uds, _pack_req(route_id=1)))
            await asyncio.to_thread(first_refresh_entered.wait, 5.0)
            await asyncio.sleep(0.05)
            release_refresh.set()
            r1, r2 = await asyncio.gather(t1, t2)
            expected_401 = [
                (TAG_HEAD, _HEAD_PAYLOAD.pack(401, CT_OTHER, RETRY_AFTER_ABSENT)),
                (TAG_END, b""),
            ]
            self.assertEqual(r1, expected_401)
            self.assertEqual(r2, expected_401)
            # 1 initial token fetch + 1 shared 401 refresh (second caller skipped).
            self.assertEqual(refresh_calls, 2)
            self.assertFalse(fwd.auth_failed)
            self.assertEqual(notified, 0)

            retry = await _roundtrip(self.uds, _pack_req(route_id=1, flags=FLAG_IS_RETRY))
            self.assertEqual(
                retry,
                [
                    (TAG_HEAD, _HEAD_PAYLOAD.pack(200, CT_JSON, RETRY_AFTER_ABSENT)),
                    (TAG_CHUNK, b"{}"),
                    (TAG_END, b""),
                ],
            )
            self.assertEqual(seen_auth[-1], f"Bearer {_fake_oauth_token('2')}")
        finally:
            await fwd.close()

    async def test_401_non_retryable_retry_and_refresh_failure_latch_auth_failed(self) -> None:
        # 1. Non-retryable api_key 401 latches once and survives callback error.
        cb_calls = 0

        def noisy_cb() -> None:
            nonlocal cb_calls
            cb_calls += 1
            raise RuntimeError("callback boom")

        fwd1 = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_api_key_route(route_id=0)],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            on_auth_failed=noisy_cb,
            client_factory=self._mock_factory(lambda _r: httpx.Response(401, content=b"denied")),
        )
        await fwd1.start()
        try:
            frames = await _roundtrip(self.uds, _pack_req(route_id=0))
            self.assertEqual(
                frames,
                [
                    (TAG_HEAD, _HEAD_PAYLOAD.pack(401, CT_OTHER, RETRY_AFTER_ABSENT)),
                    (TAG_END, b""),
                ],
            )
            self.assertTrue(fwd1.auth_failed)
            self.assertEqual(cb_calls, 1)
            after = await _roundtrip(self.uds, _pack_req(route_id=0))
            self.assertEqual(after, [(TAG_ERR, bytes([ERR_PRE_SEND_AUTH_FAIL]))])
            self.assertEqual(cb_calls, 1)
        finally:
            await fwd1.close()

        # 2. Retry 401 on ADC does NOT refresh and latches auth_failed.
        adc_calls = 0
        cb2 = 0

        def ok_adc() -> tuple[str, Optional[float]]:
            nonlocal adc_calls
            adc_calls += 1
            return _fake_oauth_token("x"), None

        fwd2 = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_adc_route(route_id=1, op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            on_auth_failed=lambda: None,
            client_factory=self._mock_factory(lambda _r: httpx.Response(401, content=b"still bad")),
            adc_provider=ok_adc,
        )
        await fwd2.start()
        try:
            frames = await _roundtrip(self.uds, _pack_req(route_id=1, flags=FLAG_IS_RETRY))
            self.assertEqual(
                frames,
                [
                    (TAG_HEAD, _HEAD_PAYLOAD.pack(401, CT_OTHER, RETRY_AFTER_ABSENT)),
                    (TAG_END, b""),
                ],
            )
            self.assertEqual(adc_calls, 1)
            self.assertTrue(fwd2.auth_failed)
        finally:
            await fwd2.close()

        # 3. Pre-send ADC failure emits ERR_PRE_SEND_AUTH_FAIL with 0 dispatched_attempts.
        def fail_adc() -> tuple[str, Optional[float]]:
            raise RuntimeError("secret-detail-must-not-leak")

        def count_cb() -> None:
            nonlocal cb2
            cb2 += 1

        fwd3 = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_adc_route(route_id=1, op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            on_auth_failed=count_cb,
            client_factory=self._mock_factory(lambda _r: httpx.Response(200)),
            adc_provider=fail_adc,
        )
        await fwd3.start()
        try:
            frames = await _roundtrip(self.uds, _pack_req(route_id=1))
            self.assertEqual(frames, [(TAG_ERR, bytes([ERR_PRE_SEND_AUTH_FAIL]))])
            self.assertTrue(fwd3.auth_failed)
            self.assertEqual(cb2, 1)
            self.assertEqual(fwd3.stats().dispatched_attempts, 0)
        finally:
            await fwd3.close()

        # 4. Failed refresh after retryable 401 emits ERR_PRE_SEND_AUTH_FAIL and latches.
        step = 0

        def fail_second_adc() -> tuple[str, Optional[float]]:
            nonlocal step
            step += 1
            if step == 1:
                return _fake_oauth_token("y"), None
            raise RuntimeError("refresh failed")

        fwd4 = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_adc_route(route_id=1, op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(lambda _r: httpx.Response(401, content=b"expired")),
            adc_provider=fail_second_adc,
        )
        await fwd4.start()
        try:
            frames = await _roundtrip(self.uds, _pack_req(route_id=1))
            self.assertEqual(frames, [(TAG_ERR, bytes([ERR_PRE_SEND_AUTH_FAIL]))])
            self.assertTrue(fwd4.auth_failed)
            self.assertEqual(fwd4.stats().dispatched_attempts, 1)
        finally:
            await fwd4.close()

    async def test_uds_eof_and_extra_byte_cancel_upstream(self) -> None:
        for mode in ("eof", "extra"):
            with self.subTest(mode=mode):
                started = asyncio.Event()
                closed = asyncio.Event()

                async def stall() -> AsyncIterator[bytes]:
                    started.set()
                    await asyncio.Event().wait()
                    yield b""  # pragma: no cover

                def handler(_req: httpx.Request) -> httpx.Response:
                    return httpx.Response(
                        200,
                        headers={"content-type": "text/event-stream"},
                        stream=_CallbackStream(stall, on_close=closed.set),
                    )

                fwd = LlmForwarder(
                    uds_path=self.uds,
                    routes=[_make_api_key_route(op="stream_generate_content")],
                    deadline_monotonic=time.monotonic() + 60,
                    error_log_path=self.err_log,
                    client_factory=self._mock_factory(handler),
                )
                await fwd.start()
                try:
                    reader, writer = await asyncio.open_unix_connection(str(self.uds))
                    try:
                        writer.write(_pack_req())
                        await writer.drain()
                        await asyncio.wait_for(started.wait(), timeout=2.0)
                        if mode == "eof":
                            writer.write_eof()
                        else:
                            writer.write(b"Z")
                            await writer.drain()
                        await asyncio.wait_for(closed.wait(), timeout=2.0)
                        # Socket closes promptly without hanging.
                        _ = await asyncio.wait_for(_read_all_frames(reader), timeout=2.0)
                    finally:
                        writer.close()
                        with contextlib.suppress(Exception):
                            await writer.wait_closed()
                finally:
                    await fwd.close()

    async def test_max_in_flight_cap_rejects_ninth_connection(self) -> None:
        entered = 0
        all_eight = asyncio.Event()
        release = asyncio.Event()

        async def handler(_req: httpx.Request) -> httpx.Response:
            nonlocal entered
            entered += 1
            if entered == MAX_IN_FLIGHT:
                all_eight.set()
            await release.wait()
            return httpx.Response(200, headers={"content-type": "application/json"}, content=b"{}")

        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_api_key_route()],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(handler),
        )
        await fwd.start()
        tasks: list[asyncio.Task] = []
        try:
            tasks = [
                asyncio.create_task(_roundtrip(self.uds, _pack_req()))
                for _ in range(MAX_IN_FLIGHT)
            ]
            await asyncio.wait_for(all_eight.wait(), timeout=3.0)
            ninth = await _roundtrip(self.uds, _pack_req(), timeout=1.0)
            self.assertEqual(ninth, [(TAG_ERR, bytes([ERR_INTERNAL]))])
            self.assertEqual(entered, MAX_IN_FLIGHT)
            release.set()
            results = await asyncio.gather(*tasks)
            for res in results:
                self.assertEqual(res[-1], (TAG_END, b""))
        finally:
            release.set()
            for t in tasks:
                if not t.done():
                    t.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            await fwd.close()

    async def test_timeout_transport_and_deadline_error_codes(self) -> None:
        mode = "timeout"

        async def handler(_req: httpx.Request) -> httpx.Response:
            if mode == "timeout":
                raise httpx.ReadTimeout("internal-timeout-detail")
            if mode == "transport":
                raise httpx.ConnectError("internal-connect-detail")
            await asyncio.Event().wait()
            return httpx.Response(200)  # pragma: no cover

        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_api_key_route()],
            deadline_monotonic=time.monotonic() + 0.5,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(handler),
        )
        await fwd.start()
        try:
            self.assertEqual(
                await _roundtrip(self.uds, _pack_req()),
                [(TAG_ERR, bytes([ERR_TIMEOUT]))],
            )
            mode = "transport"
            self.assertEqual(
                await _roundtrip(self.uds, _pack_req()),
                [(TAG_ERR, bytes([ERR_TRANSPORT]))],
            )
            mode = "stall"
            self.assertEqual(
                await _roundtrip(self.uds, _pack_req(), timeout=3.0),
                [(TAG_ERR, bytes([ERR_DEADLINE]))],
            )
        finally:
            await fwd.close()

    async def test_slow_aclose_completes_once_on_peer_close_and_releases_slot(self) -> None:
        for mode in ("non_200_long", "wrong_ct", "wrong_ct_early_eof"):
            with self.subTest(mode=mode):
                close_started = asyncio.Event()
                release_close = asyncio.Event()
                close_done = asyncio.Event()
                close_calls = 0
                close_completed = 0
                close_cancelled = 0

                async def gen() -> AsyncIterator[bytes]:
                    yield b"x" * (MAX_ERROR_BODY_READ_BYTES + 256)
                    yield b"y" * 256

                async def slow_aclose() -> None:
                    nonlocal close_calls, close_completed, close_cancelled
                    close_calls += 1
                    close_started.set()
                    try:
                        await release_close.wait()
                    except asyncio.CancelledError:
                        close_cancelled += 1
                        raise
                    else:
                        close_completed += 1
                    finally:
                        close_done.set()

                def handler(_req: httpx.Request) -> httpx.Response:
                    stream = _CallbackStream(gen, on_aclose=slow_aclose)
                    if mode == "non_200_long":
                        return httpx.Response(500, stream=stream)
                    return httpx.Response(
                        200, headers={"content-type": "text/html"}, stream=stream
                    )

                fwd = LlmForwarder(
                    uds_path=self.uds,
                    routes=[_make_api_key_route(op="generate_content")],
                    deadline_monotonic=time.monotonic() + 60,
                    error_log_path=self.err_log,
                    client_factory=self._mock_factory(handler),
                )
                await fwd.start()
                try:
                    reader, writer = await asyncio.open_unix_connection(str(self.uds))
                    try:
                        writer.write(_pack_req())
                        await writer.drain()
                        if mode != "non_200_long":
                            head = await asyncio.wait_for(_read_frame(reader), timeout=2.0)
                            self.assertEqual(
                                head,
                                (TAG_HEAD, _HEAD_PAYLOAD.pack(200, CT_OTHER, RETRY_AFTER_ABSENT)),
                            )
                        await asyncio.wait_for(close_started.wait(), timeout=2.0)
                        if mode == "wrong_ct_early_eof":
                            # Peer closes while aclose() is suspended; shielded
                            # cleanup must still finish without cancellation.
                            writer.close()
                            with contextlib.suppress(Exception):
                                await writer.wait_closed()
                            await asyncio.sleep(0.05)
                            self.assertEqual(close_cancelled, 0)
                            release_close.set()
                            await asyncio.wait_for(close_done.wait(), timeout=2.0)
                        else:
                            # END must not be emitted before slow aclose() finishes.
                            next_task = asyncio.create_task(_read_frame(reader))
                            try:
                                await asyncio.sleep(0.03)
                                self.assertFalse(next_task.done())
                                release_close.set()
                                first = await asyncio.wait_for(next_task, timeout=2.0)
                            finally:
                                if not next_task.done():
                                    next_task.cancel()
                                    with contextlib.suppress(asyncio.CancelledError, Exception):
                                        await next_task
                            if mode == "non_200_long":
                                self.assertEqual(
                                    first,
                                    (
                                        TAG_HEAD,
                                        _HEAD_PAYLOAD.pack(500, CT_OTHER, RETRY_AFTER_ABSENT),
                                    ),
                                )
                                end = await asyncio.wait_for(_read_frame(reader), timeout=2.0)
                            else:
                                end = first
                            self.assertEqual(end, (TAG_END, b""))
                            # Close immediately upon receiving END (without waiting for server EOF).
                            writer.close()
                            with contextlib.suppress(Exception):
                                await writer.wait_closed()
                    finally:
                        release_close.set()
                        writer.close()
                        with contextlib.suppress(Exception):
                            await writer.wait_closed()

                    await _wait_until(
                        lambda: fwd._in_flight == 0 and not fwd._cleanup_tasks, timeout=2.0
                    )
                    self.assertEqual(close_calls, 1)
                    self.assertEqual(close_completed, 1)
                    self.assertEqual(close_cancelled, 0)
                finally:
                    release_close.set()
                    await fwd.close()

    async def test_adc_refresh_shared_across_cancel_auth_latch_and_shutdown(self) -> None:
        # 1. First-client EOF during a blocked refresh does not start a second
        # concurrent refresh when a second client arrives.
        lock = threading.Lock()
        calls = 0
        active = 0
        max_active = 0
        entered1 = threading.Event()
        release1 = threading.Event()

        def provider1() -> tuple[str, Optional[float]]:
            nonlocal calls, active, max_active
            with lock:
                calls += 1
                active += 1
                max_active = max(max_active, active)
            try:
                entered1.set()
                release1.wait(timeout=5.0)
                return _fake_oauth_token("s"), time.time() + 3600
            finally:
                with lock:
                    active -= 1

        fwd1 = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_adc_route(route_id=1, op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(
                lambda _r: httpx.Response(
                    200, headers={"content-type": "application/json"}, content=b"{}"
                )
            ),
            adc_provider=provider1,
        )
        await fwd1.start()
        try:
            r1, w1 = await asyncio.open_unix_connection(str(self.uds))
            try:
                w1.write(_pack_req(route_id=1, est_tokens=111))
                await w1.drain()
                self.assertTrue(await asyncio.to_thread(entered1.wait, 5.0))
                w1.write_eof()
                self.assertEqual(await asyncio.wait_for(_read_all_frames(r1), timeout=2.0), [])
            finally:
                w1.close()
                with contextlib.suppress(Exception):
                    await w1.wait_closed()

            await _wait_until(lambda: fwd1._in_flight == 0, timeout=2.0)
            t2 = asyncio.create_task(
                _roundtrip(self.uds, _pack_req(route_id=1, est_tokens=222))
            )
            try:
                await _wait_until(lambda: fwd1._in_flight == 1, timeout=2.0)
                await asyncio.sleep(0.05)
                self.assertEqual(calls, 1)
                self.assertEqual(max_active, 1)
                self.assertFalse(fwd1.auth_failed)
                release1.set()
                frames2 = await asyncio.wait_for(t2, timeout=2.0)
            finally:
                release1.set()
                if not t2.done():
                    t2.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await t2
            self.assertEqual(
                frames2,
                [
                    (TAG_HEAD, _HEAD_PAYLOAD.pack(200, CT_JSON, RETRY_AFTER_ABSENT)),
                    (TAG_CHUNK, b"{}"),
                    (TAG_END, b""),
                ],
            )
            self.assertEqual(calls, 1)
            self.assertEqual(max_active, 1)
            self.assertEqual(fwd1.stats().dispatched_attempts, 1)
            self.assertEqual(fwd1.stats().dispatched_est_tokens, 222)
        finally:
            release1.set()
            await fwd1.close()

        # 2. Terminal auth failure on another route while ADC refresh is blocked
        # prevents dispatch and leaves dispatch stats untouched for the ADC call.
        entered2 = threading.Event()
        release2 = threading.Event()
        adc_upstream_calls = 0
        cb_calls = 0

        def provider2() -> tuple[str, Optional[float]]:
            entered2.set()
            release2.wait(timeout=5.0)
            return _fake_oauth_token("v"), time.time() + 3600

        def handler2(req: httpx.Request) -> httpx.Response:
            nonlocal adc_upstream_calls
            if "authorization" in req.headers:
                adc_upstream_calls += 1
                return httpx.Response(
                    200, headers={"content-type": "application/json"}, content=b"{}"
                )
            return httpx.Response(401, content=b"denied")

        def on_auth_failed() -> None:
            nonlocal cb_calls
            cb_calls += 1

        fwd2 = LlmForwarder(
            uds_path=self.uds,
            routes=[
                _make_api_key_route(route_id=0, op="generate_content"),
                _make_adc_route(route_id=1, op="generate_content"),
            ],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            on_auth_failed=on_auth_failed,
            client_factory=self._mock_factory(handler2),
            adc_provider=provider2,
        )
        await fwd2.start()
        try:
            adc_task = asyncio.create_task(
                _roundtrip(self.uds, _pack_req(route_id=1, est_tokens=777))
            )
            try:
                self.assertTrue(await asyncio.to_thread(entered2.wait, 5.0))
                key_frames = await _roundtrip(
                    self.uds, _pack_req(route_id=0, est_tokens=50)
                )
                self.assertEqual(
                    key_frames,
                    [
                        (TAG_HEAD, _HEAD_PAYLOAD.pack(401, CT_OTHER, RETRY_AFTER_ABSENT)),
                        (TAG_END, b""),
                    ],
                )
                self.assertTrue(fwd2.auth_failed)
                release2.set()
                adc_frames = await asyncio.wait_for(adc_task, timeout=2.0)
            finally:
                release2.set()
                if not adc_task.done():
                    adc_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await adc_task
            self.assertEqual(adc_frames, [(TAG_ERR, bytes([ERR_PRE_SEND_AUTH_FAIL]))])
            self.assertEqual(adc_upstream_calls, 0)
            self.assertEqual(fwd2.stats().dispatched_attempts, 1)
            self.assertEqual(fwd2.stats().dispatched_est_tokens, 50)
            self.assertEqual(cb_calls, 1)
        finally:
            release2.set()
            await fwd2.close()

        # 3. close() during a blocked ADC refresh returns promptly without
        # latching auth_failed, dispatching, or publishing the late token.
        entered3 = threading.Event()
        release3 = threading.Event()
        finished3 = threading.Event()

        def provider3() -> tuple[str, Optional[float]]:
            try:
                entered3.set()
                release3.wait(timeout=5.0)
                return _fake_oauth_token("z"), time.time() + 3600
            finally:
                finished3.set()

        fwd3 = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_adc_route(route_id=1, op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(lambda _r: httpx.Response(200)),
            adc_provider=provider3,
        )
        await fwd3.start()
        try:
            _r3, w3 = await asyncio.open_unix_connection(str(self.uds))
            try:
                w3.write(_pack_req(route_id=1, est_tokens=333))
                await w3.drain()
                self.assertTrue(await asyncio.to_thread(entered3.wait, 5.0))
                await asyncio.wait_for(fwd3.close(), timeout=1.0)
                self.assertIsNone(fwd3._adc_refresh_task)
                self.assertFalse(fwd3.auth_failed)
                self.assertEqual(fwd3.stats().dispatched_attempts, 0)
                self.assertFalse(self.uds.exists())
                release3.set()
                self.assertTrue(await asyncio.to_thread(finished3.wait, 5.0))
                await asyncio.sleep(0.02)
                self.assertIsNone(fwd3._adc_token)
                self.assertEqual(fwd3.stats().dispatched_attempts, 0)
            finally:
                w3.close()
                with contextlib.suppress(Exception):
                    await w3.wait_closed()
        finally:
            release3.set()
            await fwd3.close()

    async def test_terminal_401_latches_before_delayed_body_or_close_eof(self) -> None:
        cases = (
            ("api_key_body", 0, 0, "body"),
            ("api_key_close", 0, 0, "close"),
            ("adc_retry_body", 1, FLAG_IS_RETRY, "body"),
            ("adc_retry_close", 1, FLAG_IS_RETRY, "close"),
        )
        for label, route_id, flags, stage in cases:
            with self.subTest(case=label):
                blocked = asyncio.Event()
                release = asyncio.Event()
                upstream_calls = 0
                cb_calls = 0

                async def gen() -> AsyncIterator[bytes]:
                    if stage == "body":
                        blocked.set()
                        await release.wait()
                        yield b"denied"
                    else:
                        yield b"x" * (MAX_ERROR_BODY_READ_BYTES + 64)
                        yield b"y"

                async def slow_aclose() -> None:
                    if stage == "close":
                        blocked.set()
                        await release.wait()

                def handler(_req: httpx.Request) -> httpx.Response:
                    nonlocal upstream_calls
                    upstream_calls += 1
                    return httpx.Response(
                        401, stream=_CallbackStream(gen, on_aclose=slow_aclose)
                    )

                def on_auth_failed() -> None:
                    nonlocal cb_calls
                    cb_calls += 1

                fwd = LlmForwarder(
                    uds_path=self.uds,
                    routes=[
                        _make_api_key_route(route_id=0, op="generate_content"),
                        _make_adc_route(route_id=1, op="generate_content"),
                    ],
                    deadline_monotonic=time.monotonic() + 60,
                    error_log_path=self.err_log,
                    on_auth_failed=on_auth_failed,
                    client_factory=self._mock_factory(handler),
                    adc_provider=lambda: (_fake_oauth_token("k"), time.time() + 3600),
                )
                await fwd.start()
                try:
                    _reader, writer = await asyncio.open_unix_connection(str(self.uds))
                    try:
                        writer.write(_pack_req(route_id=route_id, flags=flags))
                        await writer.drain()
                        await asyncio.wait_for(blocked.wait(), timeout=2.0)
                        # Terminal 401 must already be latched before body/close finishes.
                        self.assertTrue(fwd.auth_failed)
                        self.assertEqual(cb_calls, 1)
                        # Cancel via peer EOF before releasing the delayed body/close.
                        writer.close()
                        with contextlib.suppress(Exception):
                            await writer.wait_closed()
                        await asyncio.sleep(0.03)
                        after = await _roundtrip(self.uds, _pack_req(route_id=1))
                        self.assertEqual(after, [(TAG_ERR, bytes([ERR_PRE_SEND_AUTH_FAIL]))])
                        self.assertEqual(upstream_calls, 1)
                        self.assertEqual(fwd.stats().dispatched_attempts, 1)
                        self.assertEqual(cb_calls, 1)
                    finally:
                        release.set()
                        writer.close()
                        with contextlib.suppress(Exception):
                            await writer.wait_closed()

                    await _wait_until(
                        lambda: fwd._in_flight == 0 and not fwd._cleanup_tasks, timeout=2.0
                    )
                    self.assertTrue(fwd.auth_failed)
                    self.assertEqual(cb_calls, 1)
                    self.assertEqual(upstream_calls, 1)
                    self.assertEqual(fwd.stats().dispatched_attempts, 1)
                finally:
                    release.set()
                    await fwd.close()

    async def test_error_log_scrubs_secrets_controls_caps_and_refuses_symlink(self) -> None:
        route_key = "".join(["custom", "-key-", "9876543210"])
        leaked_google_key = _fake_api_key("7")
        boundary_key = _fake_api_key("8")
        over_key = _fake_api_key("6")
        unclipped_payload = (
            f"\x1b[31mboom {leaked_google_key} {route_key}\x1b[0m"
        ).encode("utf-8")
        # ~1 KiB body (<= MAX_ERROR_BODY_READ_BYTES) with a key straddling byte 512.
        mid_payload = (
            b"p" * (MAX_ERROR_BODY_SNIPPET_BYTES - 11)
            + b" "
            + boundary_key.encode("utf-8")
            + b" "
            + (b"d" * 512)
        )
        # > 8 KiB body with a key straddling MAX_ERROR_BODY_READ_BYTES.
        oversized_payload = (
            b"q" * (MAX_ERROR_BODY_READ_BYTES - 11)
            + b" "
            + over_key.encode("utf-8")
        )
        responses = iter([
            httpx.Response(500, content=unclipped_payload),
            httpx.Response(500, content=mid_payload),
            httpx.Response(500, content=oversized_payload),
        ])

        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_api_key_route(api_key=route_key)],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(lambda _r: next(responses)),
        )
        await fwd.start()
        try:
            for _ in range(3):
                frames = await _roundtrip(self.uds, _pack_req())
                self.assertEqual(
                    frames,
                    [
                        (TAG_HEAD, _HEAD_PAYLOAD.pack(500, CT_OTHER, RETRY_AFTER_ABSENT)),
                        (TAG_END, b""),
                    ],
                )
        finally:
            await fwd.close()

        st = os.lstat(self.err_log)
        self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
        lines = self.err_log.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 3)
        entry = json.loads(lines[0])
        self.assertEqual(entry["route_id"], 0)
        self.assertEqual(entry["model"], "gemini-4-hydrogen")
        self.assertEqual(entry["status"], 500)
        self.assertNotIn(leaked_google_key, entry["body"])
        self.assertNotIn(route_key, entry["body"])
        self.assertNotIn("\x1b", entry["body"])
        self.assertIn("[REDACTED_GOOGLE_API_KEY]", entry["body"])
        self.assertIn("[REDACTED_CREDENTIAL]", entry["body"])
        self.assertLessEqual(len(entry["body"].encode("utf-8")), MAX_ERROR_BODY_SNIPPET_BYTES)

        # ~1 KiB response is redacted in full before capping output to 512 UTF-8 bytes.
        mid_entry = json.loads(lines[1])
        self.assertNotEqual(mid_entry["body"], "[OMITTED_TRUNCATED_BODY]")
        self.assertNotIn(boundary_key[:10], mid_entry["body"])
        self.assertEqual(
            mid_entry["body"],
            ("p" * (MAX_ERROR_BODY_SNIPPET_BYTES - 11)) + " [REDACTED_",
        )
        self.assertEqual(len(mid_entry["body"].encode("utf-8")), MAX_ERROR_BODY_SNIPPET_BYTES)

        # Clipped response (> 8 KiB) omits the body so no credential prefix leaks.
        clipped_entry = json.loads(lines[2])
        self.assertEqual(clipped_entry["body"], "[OMITTED_TRUNCATED_BODY]")
        self.assertNotIn(over_key[:10], clipped_entry["body"])

        # Entry cap (256) and byte cap (1 MiB).
        route = _make_api_key_route(api_key=route_key)
        for _ in range(MAX_ERROR_LOG_ENTRIES + 10):
            fwd._log_upstream_error(route, 502, b"x")
        self.assertEqual(fwd.stats().error_log_entries, MAX_ERROR_LOG_ENTRIES)
        self.assertLessEqual(self.err_log.stat().st_size, MAX_ERROR_LOG_BYTES)

        # Symlinked error_log_path must never be followed.
        victim = self.tmp / "victim.log"
        victim.write_text("original", encoding="utf-8")
        link = self.tmp / "symlink.log"
        os.symlink(victim, link)
        fwd_sym = LlmForwarder(
            uds_path=self.tmp / "fwd2.sock",
            routes=[route],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=link,
            client_factory=self._mock_factory(lambda _r: httpx.Response(500, content=b"nope")),
        )
        fwd_sym._log_upstream_error(route, 500, b"nope")
        self.assertEqual(victim.read_text(encoding="utf-8"), "original")
        self.assertEqual(fwd_sym.stats().error_log_entries, 0)

        # Pre-existing FIFO at error_log_path must not block (O_NONBLOCK).
        fifo = self.tmp / "fifo.log"
        os.mkfifo(fifo, 0o600)
        fwd_fifo = LlmForwarder(
            uds_path=self.tmp / "fwd3.sock",
            routes=[route],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=fifo,
            client_factory=self._mock_factory(lambda _r: httpx.Response(500, content=b"nope")),
        )
        fwd_fifo._log_upstream_error(route, 500, b"nope")
        self.assertEqual(fwd_fifo.stats().error_log_entries, 0)

    async def test_rejects_non_identity_content_encoding_without_decompressing(self) -> None:
        reads: list[str] = []
        seen_accept_encoding: list[str] = []

        def _bomb_stream(label: str) -> _CallbackStream:
            async def gen() -> AsyncIterator[bytes]:
                reads.append(label)
                yield b"\x1f\x8b\x08\x00not-read"

            return _CallbackStream(gen)

        async def _single_chunk(data: bytes) -> AsyncIterator[bytes]:
            yield data

        responses = iter([
            httpx.Response(
                200,
                headers={"content-type": "application/json", "content-encoding": "gzip"},
                stream=_bomb_stream("200-gzip"),
            ),
            httpx.Response(
                200,
                headers={"content-type": "application/json", "content-encoding": "gzip, gzip"},
                stream=_bomb_stream("200-stacked"),
            ),
            httpx.Response(
                200,
                headers=[
                    ("content-type", "application/json"),
                    ("content-encoding", "identity"),
                    ("content-encoding", "gzip"),
                ],
                stream=_bomb_stream("200-multi"),
            ),
            httpx.Response(
                500,
                headers={"content-type": "application/json", "content-encoding": "gzip"},
                stream=_bomb_stream("500-gzip"),
            ),
            httpx.Response(
                200,
                headers={"content-type": "application/json", "content-encoding": " IDENTITY "},
                stream=_CallbackStream(lambda: _single_chunk(b"{}")),
            ),
            httpx.Response(
                200,
                headers={"content-type": "application/json", "content-encoding": ""},
                content=b"{}",
            ),
            httpx.Response(
                401,
                headers={"content-type": "application/json", "content-encoding": "deflate"},
                stream=_bomb_stream("401-deflate"),
            ),
        ])

        def handler(req: httpx.Request) -> httpx.Response:
            seen_accept_encoding.append(req.headers.get("accept-encoding", ""))
            return next(responses)

        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_api_key_route(op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(handler),
        )
        with (
            mock.patch.object(
                zlib, "decompressobj", side_effect=AssertionError("must not decompress")
            ),
            mock.patch.object(
                httpx.Response,
                "_get_content_decoder",
                side_effect=AssertionError("must not invoke content decoder"),
            ),
        ):
            await fwd.start()
            try:
                for _ in range(3):
                    frames = await _roundtrip(self.uds, _pack_req())
                    self.assertEqual(frames, [(TAG_ERR, bytes([ERR_TRANSPORT]))])
                frames_500 = await _roundtrip(self.uds, _pack_req())
                self.assertEqual(
                    frames_500,
                    [
                        (TAG_HEAD, _HEAD_PAYLOAD.pack(500, CT_JSON, RETRY_AFTER_ABSENT)),
                        (TAG_END, b""),
                    ],
                )
                for _ in range(2):
                    frames_ok = await _roundtrip(self.uds, _pack_req())
                    self.assertEqual(
                        frames_ok,
                        [
                            (TAG_HEAD, _HEAD_PAYLOAD.pack(200, CT_JSON, RETRY_AFTER_ABSENT)),
                            (TAG_CHUNK, b"{}"),
                            (TAG_END, b""),
                        ],
                    )
                frames_401 = await _roundtrip(self.uds, _pack_req())
                self.assertEqual(
                    frames_401,
                    [
                        (TAG_HEAD, _HEAD_PAYLOAD.pack(401, CT_OTHER, RETRY_AFTER_ABSENT)),
                        (TAG_END, b""),
                    ],
                )
            finally:
                await fwd.close()

        self.assertEqual(reads, [])
        self.assertEqual(seen_accept_encoding, ["identity"] * 7)
        self.assertTrue(fwd.auth_failed)
        entries = [json.loads(ln) for ln in self.err_log.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(
            [(e["status"], e["body"]) for e in entries],
            [(500, "[OMITTED_TRUNCATED_BODY]"), (401, "[OMITTED_TRUNCATED_BODY]")],
        )

    async def test_error_log_redacts_rotated_attempt_adc_token(self) -> None:
        # Use tokens that do not match SecretScrubber's generic regexes so this
        # strictly exercises per-attempt credential redaction across rotation.
        old_tok = "".join(["tok-old-", "1111111111"])
        new_tok = "".join(["tok-new-", "2222222222"])
        gen = 0
        req1_started = asyncio.Event()
        release_req1 = asyncio.Event()
        seen = 0

        def adc_provider() -> tuple[str, Optional[float]]:
            nonlocal gen
            gen += 1
            return (old_tok if gen == 1 else new_tok), time.time() + 3600

        async def handler(req: httpx.Request) -> httpx.Response:
            nonlocal seen
            seen += 1
            if seen == 1:
                self.assertEqual(req.headers["authorization"], f"Bearer {old_tok}")
                req1_started.set()
                await release_req1.wait()
                return httpx.Response(
                    500, content=f"upstream rejected {old_tok} and {new_tok}".encode("utf-8")
                )
            return httpx.Response(401, content=b"expired")

        fwd = LlmForwarder(
            uds_path=self.uds,
            routes=[_make_adc_route(route_id=1, op="generate_content")],
            deadline_monotonic=time.monotonic() + 60,
            error_log_path=self.err_log,
            client_factory=self._mock_factory(handler),
            adc_provider=adc_provider,
        )
        await fwd.start()
        try:
            t1 = asyncio.create_task(_roundtrip(self.uds, _pack_req(route_id=1)))
            try:
                await asyncio.wait_for(req1_started.wait(), timeout=2.0)
                # Second request receives 401 and rotates fwd._adc_token to new_tok.
                r2 = await _roundtrip(self.uds, _pack_req(route_id=1))
                self.assertEqual(
                    r2,
                    [
                        (TAG_HEAD, _HEAD_PAYLOAD.pack(401, CT_OTHER, RETRY_AFTER_ABSENT)),
                        (TAG_END, b""),
                    ],
                )
                self.assertEqual(fwd._adc_token, new_tok)
                release_req1.set()
                r1 = await asyncio.wait_for(t1, timeout=2.0)
                self.assertEqual(
                    r1,
                    [
                        (TAG_HEAD, _HEAD_PAYLOAD.pack(500, CT_OTHER, RETRY_AFTER_ABSENT)),
                        (TAG_END, b""),
                    ],
                )
            finally:
                release_req1.set()
                if not t1.done():
                    t1.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await t1
        finally:
            await fwd.close()

        raw_log = self.err_log.read_text(encoding="utf-8")
        self.assertNotIn(old_tok, raw_log)
        self.assertNotIn(new_tok, raw_log)
        entries = [json.loads(line) for line in raw_log.splitlines()]
        self.assertEqual(len(entries), 2)
        self.assertEqual(
            entries[1]["body"],
            "upstream rejected [REDACTED_CREDENTIAL] and [REDACTED_CREDENTIAL]",
        )


if __name__ == "__main__":
    unittest.main()
