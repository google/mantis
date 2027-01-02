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

"""Host-side `fwd_uds` LLM forwarder for `mantis-gatekeeper`.

Speaks the strictly half-duplex binary `fwd_uds` framing protocol (one Unix
stream connection per upstream attempt, no second HTTP parser). Holds pinned
upstream URLs and credentials on the host side, forwards verified canonical
JSON bodies verbatim over HTTP/1.1 with zero retries, `trust_env=False`,
`follow_redirects=False`, and `Accept-Encoding: identity` (no transparent
response decompression), and never transmits raw exception strings or
non-200 upstream response bodies back over `fwd_uds`. Note that default ADC
token refresh (`_default_adc_provider` in `core.llm_forwarder_auth`) uses
`google.auth`'s default `requests.Session`, which honors host `requests`
environment variables (proxy/CA settings) and does not use `LlmForwarder`'s
`proxy`/`verify`.
"""

from __future__ import annotations

import asyncio
import contextlib
import math
import os
from pathlib import Path
import stat
import time
from typing import Any, Awaitable, Callable, Optional, Sequence

import httpx

from core.config import _STREAM_CLOSE_TIMEOUT_SECONDS
from core.llm_forwarder_auth import AdcTokenCache, ForwarderClosedError
from core.llm_forwarder_config import (
    OP_INFO,
    AuthKind,
    ForwardRoute,
    ForwarderConfigError,
    ForwarderStats,
    RouteOp,
    build_gemini_upstream_url,
    build_request_headers,
    check_no_mtls_env,
)
from core.llm_forwarder_protocol import (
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
    HEAD_PAYLOAD,
    MAX_APPROVED_BODY_BYTES,
    MAX_ERROR_BODY_READ_BYTES,
    MAX_ERROR_BODY_SNIPPET_BYTES,
    MAX_ERROR_LOG_BYTES,
    MAX_ERROR_LOG_ENTRIES,
    MAX_EST_TOKENS,
    MAX_FWD_CHUNK_BYTES,
    MAX_IN_FLIGHT,
    MAX_RETRY_AFTER_SECS,
    REQ_HDR,
    RETRY_AFTER_ABSENT,
    TAG_CHUNK,
    TAG_END,
    TAG_ERR,
    TAG_HEAD,
    UpstreamErrorLog,
    aiter_raw_body,
    close_stream_cm,
    close_writer,
    consume_task_exception,
    is_identity_content_encoding,
    parse_ct_kind,
    parse_retry_after,
    read_error_snippet,
    send_err_best_effort,
    send_frame,
)
from core.otel_export import model_call_span

__all__ = [
    "AuthKind",
    "CT_JSON",
    "CT_OTHER",
    "CT_SSE",
    "ERR_DEADLINE",
    "ERR_INTERNAL",
    "ERR_PRE_SEND_AUTH_FAIL",
    "ERR_TIMEOUT",
    "ERR_TRANSPORT",
    "FLAG_IS_RETRY",
    "FWD_VERSION",
    "ForwardRoute",
    "ForwarderConfigError",
    "ForwarderStats",
    "LlmForwarder",
    "MAX_APPROVED_BODY_BYTES",
    "MAX_ERROR_BODY_READ_BYTES",
    "MAX_ERROR_BODY_SNIPPET_BYTES",
    "MAX_ERROR_LOG_BYTES",
    "MAX_ERROR_LOG_ENTRIES",
    "MAX_FWD_CHUNK_BYTES",
    "MAX_IN_FLIGHT",
    "MAX_RETRY_AFTER_SECS",
    "RETRY_AFTER_ABSENT",
    "RouteOp",
    "TAG_CHUNK",
    "TAG_END",
    "TAG_ERR",
    "TAG_HEAD",
    "build_gemini_upstream_url",
    "check_no_mtls_env",
]


class LlmForwarder:
    """Async Unix-socket forwarder serving pinned `ForwardRoute` entries."""

    def __init__(
        self,
        *,
        uds_path: Path,
        routes: Sequence[ForwardRoute],
        deadline_monotonic: float,
        error_log_path: Path,
        on_auth_failed: Optional[Callable[[], None]] = None,
        proxy: Optional[str] = None,
        verify: bool | str = True,
        client_factory: Optional[Callable[[], httpx.AsyncClient]] = None,
        adc_provider: Optional[Callable[[], tuple[str, Optional[float]]]] = None,
    ) -> None:
        if not routes:
            raise ForwarderConfigError("routes must be non-empty")
        route_map: dict[int, ForwardRoute] = {}
        for route in routes:
            if not isinstance(route, ForwardRoute):
                raise ForwarderConfigError("every route must be a ForwardRoute")
            if route.route_id in route_map:
                raise ForwarderConfigError(f"duplicate route_id: {route.route_id}")
            route_map[route.route_id] = route
        if (
            isinstance(deadline_monotonic, bool)
            or not isinstance(deadline_monotonic, (int, float))
            or not math.isfinite(deadline_monotonic)
        ):
            raise ForwarderConfigError("deadline_monotonic must be a finite number")
        if verify is False:
            raise ForwarderConfigError("verify=False is not supported")
        if isinstance(verify, str) and not verify:
            raise ForwarderConfigError("verify path must not be empty")

        self._uds_path = Path(uds_path)
        self._routes = route_map
        self._deadline_monotonic = float(deadline_monotonic)
        self._error_log = UpstreamErrorLog(error_log_path)
        self._on_auth_failed = on_auth_failed
        self._proxy = proxy
        self._verify = verify
        self._client_factory = client_factory
        self._adc = AdcTokenCache(adc_provider)

        self._in_flight = 0
        self._tasks: set[asyncio.Task[None]] = set()
        self._cleanup_tasks: set[asyncio.Task[None]] = set()
        self._dispatched_attempts = 0
        self._dispatched_est_tokens = 0
        self._auth_failed = False

        self._server: Optional[asyncio.AbstractServer] = None
        self._client: Optional[httpx.AsyncClient] = None
        self._bound_uds = False
        self._closed = False

    @property
    def auth_failed(self) -> bool:
        return self._auth_failed

    @property
    def _adc_token(self) -> Optional[str]:
        return self._adc.token

    @property
    def _adc_refresh_task(self) -> Optional[asyncio.Task[None]]:
        return self._adc.refresh_task

    def stats(self) -> ForwarderStats:
        return ForwarderStats(
            dispatched_attempts=self._dispatched_attempts,
            dispatched_est_tokens=self._dispatched_est_tokens,
            auth_failed=self._auth_failed,
            error_log_entries=self._error_log.entries,
        )

    def _build_client(self) -> httpx.AsyncClient:
        if self._client_factory is not None:
            return self._client_factory()
        return httpx.AsyncClient(
            trust_env=False,
            follow_redirects=False,
            proxy=self._proxy,
            verify=self._verify,
            timeout=httpx.Timeout(connect=15.0, write=30.0, read=600.0, pool=10.0),
        )

    def _loop_deadline(self) -> float:
        loop = asyncio.get_running_loop()
        return loop.time() + max(0.0, self._deadline_monotonic - time.monotonic())

    def _latch_auth_failed(self) -> None:
        if self._auth_failed:
            return
        self._auth_failed = True
        self._adc.mark_auth_failed()
        cb = self._on_auth_failed
        if cb is not None:
            try:
                cb()
            except Exception:
                pass

    def _log_upstream_error(
        self,
        route: ForwardRoute,
        status: int,
        snippet: bytes,
        *,
        attempt_secret: Optional[str] = None,
        clipped: bool = False,
    ) -> None:
        self._error_log.record(
            route_id=route.route_id,
            model=route.model,
            status=status,
            snippet=snippet,
            candidate_secrets=(attempt_secret, route.api_key, self._adc.token),
            clipped=clipped,
        )

    def _unlink_uds_if_socket(self) -> None:
        with contextlib.suppress(OSError):
            if stat.S_ISSOCK(os.lstat(self._uds_path).st_mode):
                self._uds_path.unlink(missing_ok=True)

    async def start(self) -> None:
        """Calls check_no_mtls_env(), binds uds_path (chmod 0o600), starts serving."""
        check_no_mtls_env()
        if self._closed:
            raise RuntimeError("forwarder is already closed")
        if self._server is not None:
            raise RuntimeError("forwarder is already started")
        try:
            os.lstat(self._uds_path)
        except FileNotFoundError:
            pass
        else:
            raise ForwarderConfigError(f"uds_path already exists: {self._uds_path}")

        client = self._build_client()
        self._client = client
        server: Optional[asyncio.AbstractServer] = None
        bound = False
        try:
            server = await asyncio.start_unix_server(
                self._on_client,
                path=str(self._uds_path),
                limit=MAX_FWD_CHUNK_BYTES,
            )
            bound = True
            st = os.lstat(self._uds_path)
            if not stat.S_ISSOCK(st.st_mode):
                raise ForwarderConfigError("bound uds_path is not a Unix socket")
            os.chmod(self._uds_path, 0o600)
        except BaseException:
            self._client = None
            if server is not None:
                server.close()
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(
                        server.wait_closed(), timeout=_STREAM_CLOSE_TIMEOUT_SECONDS
                    )
            if bound:
                self._unlink_uds_if_socket()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    client.aclose(), timeout=_STREAM_CLOSE_TIMEOUT_SECONDS
                )
            raise
        self._server = server
        self._bound_uds = True

    async def close(self) -> None:
        """Idempotent: stops server, cancels in-flight tasks, closes client (5s cap), unlinks uds_path."""
        self._closed = True
        self._adc.mark_closed()
        server, self._server = self._server, None
        if server is not None:
            server.close()
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        refresh_task = self._adc.detach_and_cancel()
        if tasks:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=_STREAM_CLOSE_TIMEOUT_SECONDS,
                )
        if refresh_task is not None:
            if not refresh_task.done():
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await asyncio.wait_for(
                        refresh_task, timeout=_STREAM_CLOSE_TIMEOUT_SECONDS
                    )
            else:
                consume_task_exception(refresh_task)
        cleanup = list(self._cleanup_tasks)
        if cleanup:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    asyncio.gather(*cleanup, return_exceptions=True),
                    timeout=_STREAM_CLOSE_TIMEOUT_SECONDS,
                )
        if server is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    server.wait_closed(), timeout=_STREAM_CLOSE_TIMEOUT_SECONDS
                )
        client, self._client = self._client, None
        if client is not None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    client.aclose(), timeout=_STREAM_CLOSE_TIMEOUT_SECONDS
                )
        if self._bound_uds:
            self._bound_uds = False
            self._unlink_uds_if_socket()

    def _track_task(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _on_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self._closed or self._in_flight >= MAX_IN_FLIGHT:
            self._track_task(self._reject_overflow(writer))
            return
        self._in_flight += 1
        self._track_task(self._handle_client(reader, writer))

    async def _reject_overflow(self, writer: asyncio.StreamWriter) -> None:
        try:
            await send_err_best_effort(writer, ERR_INTERNAL)
        finally:
            await close_writer(writer)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        watch_task: Optional[asyncio.Task[bytes]] = None
        work_task: Optional[asyncio.Task[None]] = None
        try:
            if time.monotonic() >= self._deadline_monotonic:
                await send_err_best_effort(writer, ERR_DEADLINE)
                return
            loop_deadline = self._loop_deadline()
            try:
                async with asyncio.timeout_at(loop_deadline):
                    raw_hdr = await reader.readexactly(REQ_HDR.size)
                    version, route_id, flags, est_tokens, body_len = REQ_HDR.unpack(raw_hdr)
                    route = self._routes.get(route_id)
                    is_retry = bool(flags & FLAG_IS_RETRY)
                    if (
                        version != FWD_VERSION
                        or route is None
                        or (flags & ~FLAG_IS_RETRY) != 0
                        or (is_retry and not route.retryable_401)
                        or not (1 <= est_tokens <= MAX_EST_TOKENS)
                        or not (1 <= body_len <= MAX_APPROVED_BODY_BYTES)
                    ):
                        raise ValueError("invalid fwd_uds request header")
                    body = await reader.readexactly(body_len)
            except TimeoutError:
                await send_err_best_effort(writer, ERR_DEADLINE)
                return
            except (asyncio.IncompleteReadError, ValueError, OSError):
                await send_err_best_effort(writer, ERR_INTERNAL)
                return

            # Monitor gatekeeper's write half: EOF (b"") or any trailing byte
            # cancels the upstream attempt immediately.
            watch_task = asyncio.create_task(reader.read(1))
            await asyncio.sleep(0)
            if watch_task.done():
                consume_task_exception(watch_task)
                return

            work_task = asyncio.create_task(
                self._run_attempt(route, is_retry, est_tokens, body, writer, loop_deadline)
            )
            del body
            done, _ = await asyncio.wait(
                {work_task, watch_task}, return_when=asyncio.FIRST_COMPLETED
            )
            if watch_task in done and not work_task.done():
                consume_task_exception(watch_task)
                work_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await work_task
                return
            if not watch_task.done():
                watch_task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await watch_task
            else:
                consume_task_exception(watch_task)
            consume_task_exception(work_task)
        finally:
            try:
                for pending in (watch_task, work_task):
                    if pending is not None and not pending.done():
                        pending.cancel()
                for pending in (watch_task, work_task):
                    if pending is not None:
                        if not pending.done():
                            with contextlib.suppress(asyncio.CancelledError, Exception):
                                await pending
                        else:
                            consume_task_exception(pending)
                await close_writer(writer)
            finally:
                self._in_flight -= 1

    def _on_cleanup_done(self, task: asyncio.Task[None]) -> None:
        self._cleanup_tasks.discard(task)
        consume_task_exception(task)

    def _start_stream_close(self, stream_cm: Any) -> asyncio.Task[None]:
        task = asyncio.create_task(close_stream_cm(stream_cm))
        self._cleanup_tasks.add(task)
        task.add_done_callback(self._on_cleanup_done)
        return task

    def _pre_dispatch_error(
        self,
        client: Optional[httpx.AsyncClient],
        dl: Optional[asyncio.Timeout] = None,
    ) -> Optional[int]:
        if client is None or self._closed or self._client is not client:
            return ERR_INTERNAL
        if self._auth_failed:
            return ERR_PRE_SEND_AUTH_FAIL
        if (dl is not None and dl.expired()) or time.monotonic() >= self._deadline_monotonic:
            return ERR_DEADLINE
        return None

    def _resolve_adc_failure(self, client: httpx.AsyncClient, dl: asyncio.Timeout) -> int:
        stop_err = self._pre_dispatch_error(client, dl)
        if stop_err is not None:
            return stop_err
        self._latch_auth_failed()
        return ERR_PRE_SEND_AUTH_FAIL

    async def _acquire_attempt_auth(
        self,
        route: ForwardRoute,
        client: httpx.AsyncClient,
        dl: asyncio.Timeout,
    ) -> tuple[Optional[tuple[str, str, str, int]], Optional[int]]:
        """Returns `((auth_name, auth_value, secret, used_gen), None)` or `(None, err_code)`."""
        if route.auth_kind == "vertex_adc":
            try:
                token, used_gen = await self._adc.get_token()
            except ForwarderClosedError:
                return None, ERR_INTERNAL
            except Exception:
                if dl.expired():
                    raise
                return None, self._resolve_adc_failure(client, dl)
            return ("Authorization", f"Bearer {token}", token, used_gen), None
        assert route.api_key is not None
        return ("x-goog-api-key", route.api_key, route.api_key, 0), None

    async def _record_error_response(
        self,
        route: ForwardRoute,
        resp: httpx.Response,
        status: int,
        attempt_secret: Optional[str],
        dl: asyncio.Timeout,
    ) -> None:
        snippet = b""
        clipped = False
        try:
            snippet, clipped = await read_error_snippet(resp)
        except Exception:
            if dl.expired():
                raise
            clipped = True
        self._log_upstream_error(
            route,
            status,
            snippet,
            attempt_secret=attempt_secret,
            clipped=clipped,
        )

    async def _handle_401_response(
        self,
        *,
        client: httpx.AsyncClient,
        route: ForwardRoute,
        is_retry: bool,
        used_gen: int,
        attempt_secret: Optional[str],
        resp: httpx.Response,
        writer: asyncio.StreamWriter,
        dl: asyncio.Timeout,
        close_stream_once: Callable[[], Awaitable[None]],
    ) -> Optional[int]:
        """Handles a 401 up to (not including) `TAG_END`; returns `err_code` on abort."""
        # Latch a terminal 401 synchronously before awaiting the
        # error body or stream close so peer EOF or cancellation
        # cannot drop the auth failure.
        if not route.retryable_401 or is_retry:
            self._latch_auth_failed()
        await self._record_error_response(route, resp, 401, attempt_secret, dl)
        await close_stream_once()
        if route.retryable_401 and not is_retry:
            try:
                await self._adc.refresh_after_401(used_gen)
            except ForwarderClosedError:
                return ERR_INTERNAL
            except Exception:
                if dl.expired():
                    raise
                return self._resolve_adc_failure(client, dl)
            stop_err = self._pre_dispatch_error(client, dl)
            if stop_err is not None:
                return stop_err
        await send_frame(
            writer,
            TAG_HEAD,
            HEAD_PAYLOAD.pack(401, CT_OTHER, RETRY_AFTER_ABSENT),
        )
        return None

    async def _handle_response(
        self,
        *,
        client: httpx.AsyncClient,
        route: ForwardRoute,
        is_retry: bool,
        expected_ct: int,
        used_gen: int,
        attempt_secret: Optional[str],
        resp: httpx.Response,
        writer: asyncio.StreamWriter,
        dl: asyncio.Timeout,
        close_stream_once: Callable[[], Awaitable[None]],
    ) -> Optional[int]:
        """Forwards an upstream response up to `TAG_END`; returns `err_code` on abort."""
        status = int(resp.status_code)
        if not (100 <= status <= 599):
            return ERR_INTERNAL
        if status == 401:
            return await self._handle_401_response(
                client=client,
                route=route,
                is_retry=is_retry,
                used_gen=used_gen,
                attempt_secret=attempt_secret,
                resp=resp,
                writer=writer,
                dl=dl,
                close_stream_once=close_stream_once,
            )

        ct_kind = parse_ct_kind(resp.headers.get("content-type"))
        if status != 200:
            retry_after = parse_retry_after(status, resp.headers.get("retry-after"))
            await self._record_error_response(route, resp, status, attempt_secret, dl)
            await close_stream_once()
            await send_frame(
                writer,
                TAG_HEAD,
                HEAD_PAYLOAD.pack(status, ct_kind, retry_after),
            )
            return None

        if not is_identity_content_encoding(resp.headers):
            return ERR_TRANSPORT
        await send_frame(
            writer,
            TAG_HEAD,
            HEAD_PAYLOAD.pack(200, ct_kind, RETRY_AFTER_ABSENT),
        )
        if ct_kind == expected_ct:
            async for chunk in aiter_raw_body(resp):
                if not chunk:
                    continue
                for offset in range(0, len(chunk), MAX_FWD_CHUNK_BYTES):
                    await send_frame(
                        writer,
                        TAG_CHUNK,
                        chunk[offset : offset + MAX_FWD_CHUNK_BYTES],
                    )
        await close_stream_once()
        return None

    async def _run_attempt(
        self,
        route: ForwardRoute,
        is_retry: bool,
        est_tokens: int,
        body: bytes,
        writer: asyncio.StreamWriter,
        loop_deadline: float,
    ) -> None:
        client = self._client
        early_err = self._pre_dispatch_error(client)
        if early_err is not None or client is None:
            await send_err_best_effort(writer, early_err or ERR_INTERNAL)
            return

        terminal_sent = False
        err_code: Optional[int] = None
        stream_cm: Any = None
        entered = False
        close_task: Optional[asyncio.Task[None]] = None
        dl: Optional[asyncio.Timeout] = None

        async def _close_stream_once() -> None:
            nonlocal entered, close_task
            if entered and stream_cm is not None:
                entered = False
                close_task = self._start_stream_close(stream_cm)
            if close_task is not None and not close_task.done():
                await asyncio.shield(close_task)

        try:
            async with asyncio.timeout_at(loop_deadline) as dl:
                auth, err_code = await self._acquire_attempt_auth(route, client, dl)
                if auth is None:
                    return
                auth_name, auth_value, attempt_secret, used_gen = auth

                # Recheck closing/auth/deadline immediately after credential
                # acquisition, before incrementing dispatch stats or sending.
                stop_err = self._pre_dispatch_error(client, dl)
                if stop_err is not None:
                    err_code = stop_err
                    return

                _, accept, expected_ct = OP_INFO[route.op]
                headers = build_request_headers(route, accept, auth_name, auth_value)
                req_timeout = httpx.Timeout(
                    connect=15.0, write=30.0, read=float(route.read_timeout), pool=10.0
                )

                self._dispatched_attempts += 1
                self._dispatched_est_tokens += est_tokens

                with model_call_span("sandboxed_harness", route.model):
                    stream_cm = client.stream(
                        "POST",
                        route.url,
                        content=body,
                        headers=headers,
                        timeout=req_timeout,
                        follow_redirects=False,
                    )
                    resp = await stream_cm.__aenter__()
                    entered = True
                    del body
                    err_code = await self._handle_response(
                        client=client,
                        route=route,
                        is_retry=is_retry,
                        expected_ct=expected_ct,
                        used_gen=used_gen,
                        attempt_secret=attempt_secret,
                        resp=resp,
                        writer=writer,
                        dl=dl,
                        close_stream_once=_close_stream_once,
                    )
                    if err_code is not None:
                        return
                    # Mark terminal before sending TAG_END so a drain failure
                    # cannot append a trailing TAG_ERR after TAG_END.
                    terminal_sent = True
                    await send_frame(writer, TAG_END, b"")
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            err_code = ERR_DEADLINE if (dl is not None and dl.expired()) else ERR_TIMEOUT
        except httpx.TimeoutException:
            err_code = ERR_TIMEOUT
        except (httpx.HTTPError, OSError):
            err_code = ERR_TRANSPORT
        except Exception:
            err_code = ERR_INTERNAL
        finally:
            await _close_stream_once()
            if err_code is not None and not terminal_sent:
                await send_err_best_effort(writer, err_code)
