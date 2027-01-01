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

"""Regression tests for the mid-stream error circuit breaker and recovery nudge."""

from __future__ import annotations

import asyncio
import contextlib
import datetime
import io
import json
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import httpx
import litellm
import openai
from google.adk.models.llm_request import LlmRequest
from google.adk.models.llm_response import LlmResponse
from google.genai import types
from litellm.exceptions import (
    APIConnectionError,
    InternalServerError,
    MidStreamFallbackError,
    RateLimitError,
    ServiceUnavailableError,
    Timeout as LiteLLMTimeout,
)
from litellm.litellm_core_utils import streaming_handler
from litellm.litellm_core_utils.litellm_logging import Logging

_REF_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REF_ROOT))

import core.config as C  # noqa: E402


class _FakeHttp503(Exception):
    status_code = 503


class _FakeRemoteProtocolError(Exception):
    pass


_FakeRemoteProtocolError.__name__ = "RemoteProtocolError"


class StreamErrorCircuitKeyTest(unittest.TestCase):
    def test_deterministic_parser_error_normalizes_chunk_count(self):
        err1 = C.MantisStreamInterruptedError(
            "Stream from 'openai/glimmer_1_5' failed after 4443 chunk(s) were already delivered "
            "(OpenAIException - Incomplete ATEM tool call)"
        )
        err2 = C.MantisStreamInterruptedError(
            "Stream from 'openai/glimmer_1_5' failed after 4180 chunk(s) were already delivered "
            "(OpenAIException - Incomplete ATEM tool call)"
        )
        key1 = C._stream_interrupted_circuit_key(err1)
        key2 = C._stream_interrupted_circuit_key(err2)
        self.assertIsNotNone(key1)
        self.assertEqual(key1, key2)
        self.assertIn("Incomplete ATEM tool call", key1)

    def test_chunk_count_500_does_not_suppress_circuit_key(self):
        err = C.MantisStreamInterruptedError(
            "Stream from 'openai/glimmer_1_5' failed after 500 chunk(s) were already delivered "
            "(OpenAIException - Incomplete ATEM tool call)"
        )
        self.assertIsNotNone(C._stream_interrupted_circuit_key(err))

    def test_transient_messages_and_wrapped_exceptions_return_none(self):
        for msg in (
            "Stream failed after 1 chunk(s) (insufficient memory: 9.2 GiB free)",
            "Stream failed after 1 chunk(s) (Read timeout waiting for chunk)",
            "Stream failed after 1 chunk(s) (Connection reset by peer)",
            "Stream failed after 1 chunk(s) (peer closed connection without sending complete message body)",
            "Stream failed after 1 chunk(s) (incomplete chunked read)",
            "Stream failed after 1 chunk(s) (server disconnected)",
        ):
            self.assertIsNone(C._stream_interrupted_circuit_key(C.MantisStreamInterruptedError(msg)), msg)
        self.assertIsNone(
            C._stream_interrupted_circuit_key(
                C.MantisStreamInterruptedError("Stream failed after 12 chunk(s)", original_exception=_FakeHttp503("busy"))
            )
        )
        self.assertIsNone(
            C._stream_interrupted_circuit_key(
                C.MantisStreamInterruptedError(
                    "Stream failed after 12 chunk(s)",
                    original_exception=_FakeRemoteProtocolError("dropped"),
                )
            )
        )
        self.assertIsNone(
            C._stream_interrupted_circuit_key(
                C.MantisStreamInterruptedError("Stream failed after 12 chunk(s)", original_exception=ConnectionResetError())
            )
        )
        self.assertIsNone(C._stream_interrupted_circuit_key(RuntimeError("Incomplete ATEM tool call")))


class RepeatedStreamErrorRetryLoopTest(unittest.TestCase):
    def test_fails_fast_after_cap_even_when_chunk_counts_vary(self):
        errs = [
            C.MantisStreamInterruptedError(
                f"Stream from 'openai/glimmer_1_5' failed after {n} chunk(s) (Incomplete ATEM tool call)"
            )
            for n in (4443, 4180, 4512, 4399)
        ]
        llm = C.ResilientLiteLlm(model="openai/glimmer_1_5")
        req = SimpleNamespace(config=None, tools_dict={}, contents=[], model="openai/glimmer_1_5")
        calls = 0

        async def _fake_super(self_arg, wire_req, stream=False):
            nonlocal calls
            err = errs[calls]
            calls += 1
            raise err
            yield  # pragma: no cover

        async def _run():
            with (
                mock.patch.object(C.LiteLlm, "generate_content_async", _fake_super),
                mock.patch.object(C.asyncio, "sleep", mock.AsyncMock()),
                mock.patch.dict("os.environ", {"MANTIS_LLM_REPEATED_STREAM_ERROR_MAX_ATTEMPTS": "3"}),
            ):
                async for _ in llm.generate_content_async(req, stream=True):
                    pass

        with self.assertRaises(C.MantisStreamInterruptedError):
            asyncio.run(_run())
        self.assertEqual(calls, 3)
        self.assertEqual(req.contents, [])

    def test_nudges_with_sanitized_error_and_recovers_without_backoff(self):
        fake_key = _synthetic_google_api_key()
        inner = APIConnectionError(
            message=(
                f"APIConnectionError: OpenAIException - report_findings arg 'report' "
                f"must be object \x1b[31m{fake_key}\x1b[0m " + ("z" * 600)
            ),
            llm_provider="openai",
            model="model",
        )
        msfe = MidStreamFallbackError(
            message=str(inner),
            model="model",
            llm_provider="openai",
            original_exception=inner,
        )
        err = _wrap_stream_error(msfe, chunks=3549)
        orig_msg = types.Content(role="user", parts=[types.Part.from_text(text="scan foo.py")])
        req = LlmRequest(model="openai/model", contents=[orig_msg])
        llm = C.ResilientLiteLlm(model="openai/model")
        seen_contents: list[list[object]] = []
        sleep_mock = mock.AsyncMock()
        stderr = io.StringIO()

        async def _fake_super(self_arg, wire_req, stream=False):
            seen_contents.append(list(wire_req.contents))
            if len(seen_contents) == 1:
                yield _ok_response("partial", partial=True)
                raise err
            yield _ok_response("recovered")

        async def _run():
            out = []
            with (
                mock.patch.object(C.LiteLlm, "generate_content_async", _fake_super),
                mock.patch.object(C.asyncio, "sleep", sleep_mock),
                mock.patch.dict("os.environ", {"MANTIS_LLM_REPEATED_STREAM_ERROR_MAX_ATTEMPTS": "3"}),
                contextlib.redirect_stderr(stderr),
            ):
                async for resp in llm.generate_content_async(req, stream=True):
                    out.append(resp)
            return out

        out = asyncio.run(_run())
        self.assertEqual(len(seen_contents), 2)
        self.assertEqual(out[-1].content.parts[0].text, "recovered")
        self.assertEqual(sleep_mock.await_count, 0)
        self.assertEqual(req.contents, [orig_msg])
        self.assertEqual(len(seen_contents[1]), 2)
        self.assertIs(seen_contents[1][0], orig_msg)

        nudge = seen_contents[1][1]
        self.assertEqual(nudge.role, "user")
        nudge_text = nudge.parts[0].text
        self.assertIn("report_findings arg 'report' must be object", nudge_text)
        self.assertIn("[REDACTED_GOOGLE_API_KEY]", nudge_text)
        self.assertNotIn(fake_key, nudge_text)
        self.assertNotIn("\x1b", nudge_text)
        self.assertNotIn("litellm.MidStreamFallbackError:", nudge_text)
        self.assertNotIn("litellm.APIConnectionError:", nudge_text)
        detail_line = nudge_text.splitlines()[0].split("Reported error: ", 1)[1]
        self.assertLessEqual(len(detail_line), C._STREAM_ERROR_NUDGE_MAX_CHARS)
        self.assertTrue(detail_line.endswith("..."))

        log_text = stderr.getvalue()
        self.assertIn("[LLM RETRY]", log_text)
        self.assertNotIn(fake_key, log_text)

    def test_caps_total_non_transient_errors_across_shifting_messages_and_transient_gap(self):
        transient = _wrap_stream_error(
            MidStreamFallbackError(
                message="busy",
                model="model",
                llm_provider="openai",
                original_exception=ServiceUnavailableError(
                    message="busy", llm_provider="openai", model="model"
                ),
            ),
            chunks=5,
        )
        errs = [
            _wrap_stream_error(_make_msfe_api_conn("field 'report' expected object"), chunks=100),
            transient,
            _wrap_stream_error(_make_msfe_api_conn("field 'line_numbers' expected integer"), chunks=120),
            _wrap_stream_error(_make_msfe_api_conn("field 'severity' invalid enum"), chunks=140),
        ]
        orig_msg = types.Content(role="user", parts=[types.Part.from_text(text="scan")])
        req = LlmRequest(model="openai/model", contents=[orig_msg])
        llm = C.ResilientLiteLlm(model="openai/model")
        seen_contents: list[list[object]] = []
        sleep_mock = mock.AsyncMock()

        async def _fake_super(self_arg, wire_req, stream=False):
            idx = len(seen_contents)
            seen_contents.append(list(wire_req.contents))
            raise errs[idx]
            yield  # pragma: no cover

        async def _run():
            with (
                mock.patch.object(C.LiteLlm, "generate_content_async", _fake_super),
                mock.patch.object(C.asyncio, "sleep", sleep_mock),
                mock.patch.dict("os.environ", {"MANTIS_LLM_REPEATED_STREAM_ERROR_MAX_ATTEMPTS": "3"}),
            ):
                async for _ in llm.generate_content_async(req, stream=True):
                    pass

        with self.assertRaises(C.MantisStreamInterruptedError) as cm:
            asyncio.run(_run())
        self.assertIs(cm.exception, errs[3])
        self.assertEqual([len(c) for c in seen_contents], [1, 2, 2, 3])
        self.assertEqual(sleep_mock.await_count, 1)
        self.assertIn("field 'report' expected object", seen_contents[3][1].parts[0].text)
        self.assertIn("field 'line_numbers' expected integer", seen_contents[3][2].parts[0].text)

    def test_repeated_identical_error_uses_short_repeat_nudge_once(self):
        errs = [
            _wrap_stream_error(_make_msfe_api_conn("invalid tool args"), chunks=n)
            for n in (10, 20, 30, 40)
        ]
        req = LlmRequest(
            model="openai/model",
            contents=[types.Content(role="user", parts=[types.Part.from_text(text="scan")])],
        )
        llm = C.ResilientLiteLlm(model="openai/model")
        seen_contents: list[list[object]] = []
        sleep_mock = mock.AsyncMock()

        async def _fake_super(self_arg, wire_req, stream=False):
            idx = len(seen_contents)
            seen_contents.append(list(wire_req.contents))
            raise errs[idx]
            yield  # pragma: no cover

        async def _run():
            with (
                mock.patch.object(C.LiteLlm, "generate_content_async", _fake_super),
                mock.patch.object(C.asyncio, "sleep", sleep_mock),
                mock.patch.dict("os.environ", {"MANTIS_LLM_REPEATED_STREAM_ERROR_MAX_ATTEMPTS": "4"}),
            ):
                async for _ in llm.generate_content_async(req, stream=True):
                    pass

        with self.assertRaises(C.MantisStreamInterruptedError):
            asyncio.run(_run())
        # Attempt 2 gets full detail, attempt 3 gets repeat nudge, attempt 4
        # avoids duplicating the repeat nudge and falls back to backoff sleep.
        self.assertEqual([len(c) for c in seen_contents], [1, 2, 3, 3])
        self.assertIn("invalid tool args", seen_contents[1][1].parts[0].text)
        self.assertEqual(seen_contents[2][2].parts[0].text, C._STREAM_ERROR_REPEAT_NUDGE)
        self.assertEqual(sleep_mock.await_count, 1)

    def test_skips_nudge_after_final_response_yielded(self):
        err = _wrap_stream_error(_make_msfe_api_conn("invalid tool args"), chunks=10)
        req = LlmRequest(
            model="openai/model",
            contents=[types.Content(role="user", parts=[types.Part.from_text(text="scan")])],
        )
        llm = C.ResilientLiteLlm(model="openai/model")
        seen_contents: list[list[object]] = []
        sleep_mock = mock.AsyncMock()

        async def _fake_super(self_arg, wire_req, stream=False):
            idx = len(seen_contents)
            seen_contents.append(list(wire_req.contents))
            if idx == 0:
                yield _ok_response("final-part", partial=False)
                raise err
            if idx == 1:
                raise err
            yield _ok_response("done")

        async def _run():
            with (
                mock.patch.object(C.LiteLlm, "generate_content_async", _fake_super),
                mock.patch.object(C.asyncio, "sleep", sleep_mock),
                mock.patch.dict("os.environ", {"MANTIS_LLM_REPEATED_STREAM_ERROR_MAX_ATTEMPTS": "3"}),
            ):
                async for _ in llm.generate_content_async(req, stream=True):
                    pass

        asyncio.run(_run())
        self.assertEqual([len(c) for c in seen_contents], [1, 1, 2])
        self.assertEqual(sleep_mock.await_count, 1)
        # First actual nudge carries the full error, not the repeat reminder.
        self.assertIn("invalid tool args", seen_contents[2][1].parts[0].text)

    def test_cap_one_and_expired_patience_raise_without_retry(self):
        err = _wrap_stream_error(_make_msfe_api_conn("invalid tool args"), chunks=10)
        for env, time_values in (
            ({"MANTIS_LLM_REPEATED_STREAM_ERROR_MAX_ATTEMPTS": "1"}, None),
            (
                {
                    "MANTIS_LLM_REPEATED_STREAM_ERROR_MAX_ATTEMPTS": "3",
                    "MANTIS_LLM_MAX_PATIENCE_SECONDS": "10",
                },
                [100.0, 115.0],
            ),
        ):
            llm = C.ResilientLiteLlm(model="openai/model")
            req = LlmRequest(model="openai/model", contents=[])
            calls = 0
            sleep_mock = mock.AsyncMock()

            async def _fake_super(self_arg, wire_req, stream=False):
                nonlocal calls
                calls += 1
                raise err
                yield  # pragma: no cover

            async def _run():
                with contextlib.ExitStack() as stack:
                    stack.enter_context(
                        mock.patch.object(C.LiteLlm, "generate_content_async", _fake_super)
                    )
                    stack.enter_context(mock.patch.object(C.asyncio, "sleep", sleep_mock))
                    stack.enter_context(mock.patch.dict("os.environ", env))
                    if time_values is not None:
                        stack.enter_context(
                            mock.patch.object(C.time, "time", side_effect=list(time_values))
                        )
                    async for _ in llm.generate_content_async(req, stream=True):
                        pass

            with self.assertRaises(C.MantisStreamInterruptedError):
                asyncio.run(_run())
            self.assertEqual(calls, 1)
            self.assertEqual(sleep_mock.await_count, 0)

    def test_secret_crossing_truncation_boundary_is_redacted(self):
        fake_key = _synthetic_google_api_key()
        err = _wrap_stream_error(
            APIConnectionError(
                message=("x" * 490) + " " + fake_key,
                llm_provider="openai",
                model="model",
            )
        )
        detail = C._format_stream_error_detail(err)
        self.assertLessEqual(len(detail), C._STREAM_ERROR_NUDGE_MAX_CHARS)
        self.assertNotIn(fake_key, detail)
        self.assertNotIn(fake_key[:6], detail)

    def test_with_stream_error_nudge_handles_missing_contents(self):
        req = SimpleNamespace(contents=None)
        out, nudged = C._with_stream_error_nudge(req, "bad arg")
        self.assertIs(out, req)
        self.assertFalse(nudged)


def _synthetic_google_api_key() -> str:
    return "".join(["AI", "za", "0" * 35])


def _ok_response(text: str, *, partial: bool = False) -> LlmResponse:
    return LlmResponse(
        content=types.Content(role="model", parts=[types.Part.from_text(text=text)]),
        finish_reason=types.FinishReason.STOP,
        partial=partial,
    )


def _make_msfe_api_conn(message: str) -> MidStreamFallbackError:
    inner = APIConnectionError(
        message=f"APIConnectionError: OpenAIException - {message}",
        llm_provider="openai",
        model="model",
    )
    return MidStreamFallbackError(
        message=str(inner),
        model="model",
        llm_provider="openai",
        original_exception=inner,
    )


def _wrap_stream_error(exc: Exception, *, chunks: int = 12) -> C.MantisStreamInterruptedError:
    wrapped = C.MantisStreamInterruptedError(
        f"Stream from 'openai/model' failed after {chunks} chunk(s) were already delivered "
        f"({type(exc).__name__}: {exc}).",
        chunks_yielded=chunks,
        original_exception=exc,
    )
    wrapped.__cause__ = exc
    return wrapped


class _StringStatus500(Exception):
    status_code = "500"


class _APIConnectionErrorSubclass(APIConnectionError):
    pass


class LiteLLMWrapperCircuitKeyTest(unittest.TestCase):
    def test_bare_litellm_api_connection_error_returns_circuit_key(self):
        exc = APIConnectionError(
            message="APIConnectionError: OpenAIException - report_findings arg type violation",
            llm_provider="openai",
            model="model",
        )
        self.assertEqual(exc.status_code, 500)
        self.assertIsNone(getattr(exc, "response", None))
        self.assertIsNotNone(C._stream_interrupted_circuit_key(_wrap_stream_error(exc)))

    def test_midstream_fallback_wrapping_api_connection_error_returns_circuit_key(self):
        msfe = _make_msfe_api_conn("report_findings arg type violation")
        self.assertEqual(msfe.status_code, 500)
        self.assertEqual(msfe.response.status_code, 500)
        self.assertIsNotNone(C._stream_interrupted_circuit_key(_wrap_stream_error(msfe)))

        explicit_resp = httpx.Response(
            status_code=500,
            request=httpx.Request("POST", "https://openai.com/v1/"),
        )
        msfe_explicit = MidStreamFallbackError(
            message=str(msfe.original_exception),
            model="model",
            llm_provider="openai",
            original_exception=msfe.original_exception,
            response=explicit_resp,
        )
        self.assertIsNotNone(C._stream_interrupted_circuit_key(_wrap_stream_error(msfe_explicit)))

    def test_midstream_fallback_wrapping_statusless_exception_returns_circuit_key(self):
        msfe = MidStreamFallbackError(
            message="Incomplete ATEM tool call",
            model="model",
            llm_provider="openai",
            original_exception=RuntimeError("Incomplete ATEM tool call"),
        )
        self.assertEqual(msfe.status_code, 503)
        self.assertEqual(msfe.response.status_code, 503)
        self.assertIsNotNone(C._stream_interrupted_circuit_key(_wrap_stream_error(msfe)))

    def test_rebuilt_midstream_fallback_sharing_original_exception_returns_circuit_key(self):
        inner_msfe = _make_msfe_api_conn("report_findings arg type violation")
        try:
            try:
                raise inner_msfe
            except MidStreamFallbackError as caught:
                raise MidStreamFallbackError(
                    message=str(caught.original_exception),
                    model="model",
                    llm_provider="openai",
                    original_exception=caught.original_exception,
                )
        except MidStreamFallbackError as outer_msfe:
            self.assertIsNotNone(
                C._stream_interrupted_circuit_key(_wrap_stream_error(outer_msfe))
            )

    def test_midstream_fallback_transient_and_failsafe_cases_return_none(self):
        cases = [
            (
                "no_original",
                MidStreamFallbackError(
                    message="dropped", model="model", llm_provider="openai", original_exception=None
                ),
            ),
            (
                "internal_server_error",
                MidStreamFallbackError(
                    message="boom",
                    model="model",
                    llm_provider="openai",
                    original_exception=InternalServerError(
                        message="boom", llm_provider="openai", model="model"
                    ),
                ),
            ),
            (
                "rate_limit",
                MidStreamFallbackError(
                    message="slow down",
                    model="model",
                    llm_provider="openai",
                    original_exception=RateLimitError(
                        message="slow down", llm_provider="openai", model="model"
                    ),
                ),
            ),
            (
                "service_unavailable",
                MidStreamFallbackError(
                    message="busy",
                    model="model",
                    llm_provider="openai",
                    original_exception=ServiceUnavailableError(
                        message="busy", llm_provider="openai", model="model"
                    ),
                ),
            ),
            (
                "timeout",
                MidStreamFallbackError(
                    message="slow",
                    model="model",
                    llm_provider="openai",
                    original_exception=LiteLLMTimeout(
                        message="slow", model="model", llm_provider="openai"
                    ),
                ),
            ),
            (
                "string_status_500",
                MidStreamFallbackError(
                    message="boom",
                    model="model",
                    llm_provider="openai",
                    original_exception=_StringStatus500("boom"),
                ),
            ),
        ]
        for label, msfe in cases:
            with self.subTest(label=label):
                self.assertIsNone(C._stream_interrupted_circuit_key(_wrap_stream_error(msfe)))

        for resp_code in (429, 503):
            inner = APIConnectionError(message="bad", llm_provider="openai", model="model")
            msfe = MidStreamFallbackError(
                message="bad",
                model="model",
                llm_provider="openai",
                original_exception=inner,
                response=httpx.Response(
                    status_code=resp_code,
                    request=httpx.Request("POST", "https://openai.com/v1/"),
                ),
            )
            with self.subTest(mismatched_response=resp_code):
                self.assertIsNone(C._stream_interrupted_circuit_key(_wrap_stream_error(msfe)))

        # Self-cycle, 2-cycle, and non-Exception BaseException all fail safe to None.
        # Avoid str() on cyclic MidStreamFallbackError instances because LiteLLM's
        # __str__ recurses into original_exception.
        self_cycle = _make_msfe_api_conn("loop")
        self_cycle.original_exception = self_cycle
        self.assertIsNone(
            C._stream_interrupted_circuit_key(
                C.MantisStreamInterruptedError(
                    "Stream failed after 12 chunk(s) (loop)",
                    chunks_yielded=12,
                    original_exception=self_cycle,
                )
            )
        )

        cycle_a = _make_msfe_api_conn("loop-a")
        cycle_b = _make_msfe_api_conn("loop-b")
        cycle_a.original_exception = cycle_b
        cycle_b.original_exception = cycle_a
        self.assertIsNone(
            C._stream_interrupted_circuit_key(
                C.MantisStreamInterruptedError(
                    "Stream failed after 12 chunk(s) (loop)",
                    chunks_yielded=12,
                    original_exception=cycle_a,
                )
            )
        )

        cancelled = MidStreamFallbackError(
            message="cancelled", model="model", llm_provider="openai", original_exception=None
        )
        cancelled.original_exception = asyncio.CancelledError()
        self.assertIsNone(C._stream_interrupted_circuit_key(_wrap_stream_error(cancelled)))

    def test_api_connection_error_honors_transient_response_code_and_subclass(self):
        for code in (408, 429, 500, 502, 503, 504, 529):
            exc = APIConnectionError(message="err", llm_provider="openai", model="model")
            exc.response = httpx.Response(status_code=code)
            with self.subTest(response_status=code):
                self.assertIsNone(C._stream_interrupted_circuit_key(_wrap_stream_error(exc)))

        ok_resp = APIConnectionError(message="bad arg", llm_provider="openai", model="model")
        ok_resp.response = httpx.Response(status_code=200)
        self.assertIsNotNone(C._stream_interrupted_circuit_key(_wrap_stream_error(ok_resp)))

        for status_code, body_code in ((500, 500), (500, 429), (None, 500)):
            exc = APIConnectionError(message="err", llm_provider="openai", model="model")
            exc.status_code = status_code
            exc.code = body_code
            with self.subTest(status_code=status_code, body_code=body_code):
                self.assertIsNone(C._stream_interrupted_circuit_key(_wrap_stream_error(exc)))

        sub = _APIConnectionErrorSubclass(message="err", llm_provider="openai", model="model")
        self.assertIsNone(C._stream_interrupted_circuit_key(_wrap_stream_error(sub)))

    def test_litellm_acompletion_post_200_sse_error_chains(self):
        chunk1 = json.dumps(
            {
                "id": "c1",
                "object": "chat.completion.chunk",
                "created": 1,
                "model": "model",
                "choices": [
                    {
                        "index": 0,
                        "delta": {"role": "assistant", "content": "hi"},
                        "finish_reason": None,
                    }
                ],
            }
        )

        async def _capture(body: bytes) -> Exception:
            http_client = httpx.AsyncClient(
                transport=httpx.MockTransport(
                    lambda _req: httpx.Response(
                        200,
                        headers={"content-type": "text/event-stream"},
                        content=body,
                    )
                )
            )
            try:
                client = openai.AsyncOpenAI(
                    api_key="test",
                    base_url="http://mock.local/v1",
                    http_client=http_client,
                )
                with mock.patch.object(litellm, "suppress_debug_info", True):
                    stream = await litellm.acompletion(
                        model="openai/model",
                        messages=[{"role": "user", "content": "x"}],
                        stream=True,
                        client=client,
                    )
                    it = stream.__aiter__()
                    await anext(it)
                    try:
                        while True:
                            await anext(it)
                    except StopAsyncIteration as exc:
                        raise AssertionError("expected stream error") from exc
                    except Exception as exc:
                        return exc
            finally:
                await http_client.aclose()

        async def _run():
            cases = [
                (
                    "no_code",
                    {"message": "report_findings arg must be object", "type": "invalid_request_error"},
                    True,
                ),
                (
                    "code_400",
                    {
                        "message": "report_findings arg must be object",
                        "type": "invalid_request_error",
                        "code": 400,
                    },
                    True,
                ),
                (
                    "code_500",
                    {"message": "upstream failure", "type": "server_error", "code": 500},
                    False,
                ),
            ]
            for label, err_obj, expect_key in cases:
                body = f"data: {chunk1}\n\ndata: {json.dumps({'error': err_obj})}\n\n".encode()
                exc = await _capture(body)
                self.assertIsInstance(exc, MidStreamFallbackError, label)
                key = C._stream_interrupted_circuit_key(_wrap_stream_error(exc, chunks=1))
                if expect_key:
                    self.assertIsNotNone(key, label)
                else:
                    self.assertIsNone(key, label)

            # Clean EOF without finish_reason stays transient.
            eof_exc = await _capture(f"data: {chunk1}\n\n".encode())
            self.assertIsInstance(eof_exc, MidStreamFallbackError)
            self.assertIsNone(C._stream_interrupted_circuit_key(_wrap_stream_error(eof_exc, chunks=1)))

            # Empty httpx.ReadError stays transient via __context__.
            async def _failing_gen():
                raise httpx.ReadError("")
                yield  # pragma: no cover

            log = Logging(
                model="model",
                messages=[],
                stream=True,
                call_type="acompletion",
                start_time=datetime.datetime.now(),
                litellm_call_id="test-read-err",
                function_id="test",
            )
            wrapper = streaming_handler.CustomStreamWrapper(
                completion_stream=_failing_gen(),
                model="model",
                custom_llm_provider="openai",
                logging_obj=log,
            )
            wrapper.sent_first_chunk = True
            with mock.patch.object(litellm, "suppress_debug_info", True):
                with self.assertRaises(MidStreamFallbackError) as cm:
                    await anext(wrapper)
            self.assertIsNone(
                C._stream_interrupted_circuit_key(_wrap_stream_error(cm.exception, chunks=1))
            )

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
