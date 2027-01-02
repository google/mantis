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

"""Bounded ADC credential refresh and single-flight token cache for `LlmForwarder`."""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import math
import time
from typing import Any, Callable, Optional

from core.llm_forwarder_config import has_ctl
from core.llm_forwarder_protocol import consume_task_exception

_ADC_SCOPES = ("https://www.googleapis.com/auth/cloud-platform",)
_ADC_REFRESH_SKEW_SECS = 30.0
_ADC_REFRESH_TIMEOUT_SECS = 30.0
_ADC_REFRESH_WAIT_TIMEOUT_SECS = 60.0


class ForwarderClosedError(RuntimeError):
    """Internal sentinel raised when an ADC refresh observes forwarder shutdown."""


def _clamp_adc_timeout_value(value: Any) -> float:
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value > 0
    ):
        return min(float(value), _ADC_REFRESH_TIMEOUT_SECS)
    return _ADC_REFRESH_TIMEOUT_SECS


def _clamp_adc_timeout(timeout: Any) -> float | tuple[float, float]:
    if isinstance(timeout, tuple) and len(timeout) == 2:
        return (
            _clamp_adc_timeout_value(timeout[0]),
            _clamp_adc_timeout_value(timeout[1]),
        )
    return _clamp_adc_timeout_value(timeout)


def _default_adc_provider() -> tuple[str, Optional[float]]:
    """Refreshes Application Default Credentials via `google.auth`.

    Uses `google.auth.transport.requests.Request()`'s default
    `requests.Session` (honoring host `requests` environment variables so
    proxied hosts continue to work), unlike `LlmForwarder._build_client()`,
    which creates an HTTP/1.1 `httpx.AsyncClient` with `trust_env=False`.
    """
    import google.auth
    import google.auth.transport.requests

    class _BoundedRequest(google.auth.transport.requests.Request):
        """Caps each individual blocking ADC HTTP call's timeout.

        This bounds a single transport request, not the whole worker-thread
        lifetime; discovery and refresh may issue multiple calls and outlive
        _ADC_REFRESH_WAIT_TIMEOUT_SECS.
        """

        def __call__(
            self,
            url: Any,
            method: str = "GET",
            body: Any = None,
            headers: Any = None,
            timeout: Any = _ADC_REFRESH_TIMEOUT_SECS,
            **kwargs: Any,
        ) -> Any:
            return super().__call__(
                url,
                method=method,
                body=body,
                headers=headers,
                timeout=_clamp_adc_timeout(timeout),
                **kwargs,
            )

    request = _BoundedRequest()
    try:
        creds, _ = google.auth.default(scopes=_ADC_SCOPES, request=request)
        creds.refresh(request)
    finally:
        session = getattr(request, "session", None)
        if session is not None:
            with contextlib.suppress(Exception):
                session.close()
    token = getattr(creds, "token", None)
    if not isinstance(token, str) or not token:
        raise RuntimeError("ADC refresh returned an empty token")
    expiry = getattr(creds, "expiry", None)
    expiry_epoch: Optional[float] = None
    if isinstance(expiry, datetime.datetime):
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=datetime.timezone.utc)
        expiry_epoch = expiry.timestamp()
    return token, expiry_epoch


class AdcTokenCache:
    """Single-flight, generation-tracked ADC token cache for one `LlmForwarder`."""

    def __init__(
        self,
        provider: Optional[Callable[[], tuple[str, Optional[float]]]] = None,
    ) -> None:
        self._provider = provider
        self._lock = asyncio.Lock()
        self._refresh_task: Optional[asyncio.Task[None]] = None
        self._token: Optional[str] = None
        self._expiry: Optional[float] = None
        self._gen = 0
        self._closed = False
        self._auth_failed = False

    @property
    def token(self) -> Optional[str]:
        return self._token

    @property
    def refresh_task(self) -> Optional[asyncio.Task[None]]:
        return self._refresh_task

    def mark_auth_failed(self) -> None:
        self._auth_failed = True

    def mark_closed(self) -> None:
        self._closed = True

    def detach_and_cancel(self) -> Optional[asyncio.Task[None]]:
        """Detaches and cancels any in-flight refresh task for shutdown."""
        # Cancelling the refresh task detaches asyncio waiters promptly; an
        # already-running worker thread cannot be killed in Python.
        # _ADC_REFRESH_TIMEOUT_SECS caps each individual transport call rather
        # than the whole worker-thread lifetime (discovery/refresh may make
        # multiple calls and outlive _ADC_REFRESH_WAIT_TIMEOUT_SECS);
        # self._closed blocks publishing its result or launching another refresh.
        task, self._refresh_task = self._refresh_task, None
        if task is not None and not task.done():
            task.cancel()
        return task

    def _token_is_fresh(self) -> bool:
        return self._token is not None and (
            self._expiry is None
            or time.time() + _ADC_REFRESH_SKEW_SECS < self._expiry
        )

    def _on_refresh_done(self, task: asyncio.Task[None]) -> None:
        if self._refresh_task is task:
            self._refresh_task = None
        consume_task_exception(task)

    async def _run_refresh(self) -> None:
        provider = self._provider or _default_adc_provider
        token, expiry = await asyncio.to_thread(provider)
        if not isinstance(token, str) or not token or has_ctl(token):
            raise RuntimeError("invalid ADC token")
        if expiry is not None and (
            isinstance(expiry, bool)
            or not isinstance(expiry, (int, float))
            or not math.isfinite(expiry)
        ):
            raise RuntimeError("invalid ADC expiry")
        if self._closed or self._auth_failed:
            return
        self._token = token
        self._expiry = float(expiry) if expiry is not None else None
        self._gen += 1

    async def _refresh_locked(self) -> None:
        if self._closed:
            raise ForwarderClosedError()
        if self._auth_failed:
            raise RuntimeError("authentication already failed")
        # Share one in-flight refresh task across waiters and shield it from
        # individual waiter cancellation/timeout so cancelling a client never
        # spawns a second concurrent blocking provider call.
        task = self._refresh_task
        if task is None or task.done():
            task = asyncio.create_task(self._run_refresh())
            self._refresh_task = task
            task.add_done_callback(self._on_refresh_done)
        await asyncio.wait_for(
            asyncio.shield(task), timeout=_ADC_REFRESH_WAIT_TIMEOUT_SECS
        )
        if self._closed:
            raise ForwarderClosedError()
        if self._auth_failed:
            raise RuntimeError("authentication already failed")

    async def get_token(self) -> tuple[str, int]:
        if self._token_is_fresh() and self._token is not None:
            return self._token, self._gen
        async with self._lock:
            if self._token_is_fresh() and self._token is not None:
                return self._token, self._gen
            await self._refresh_locked()
            if self._token is None:
                raise RuntimeError("ADC refresh produced no token")
            return self._token, self._gen

    async def refresh_after_401(self, used_gen: int) -> None:
        if self._gen > used_gen and self._token is not None:
            return
        async with self._lock:
            if self._gen > used_gen and self._token is not None:
                return
            await self._refresh_locked()
