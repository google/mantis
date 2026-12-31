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

"""Regression tests for the repeated mid-stream error circuit breaker."""

from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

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


class _FakeHttp500(Exception):
    status_code = 500


class _FakeAPIConnectionError(Exception):
    status_code = 500

    def __init__(self, message: str = "", response=None):
        super().__init__(message)
        self.response = response


_FakeAPIConnectionError.__name__ = "APIConnectionError"


class _FakeMidStreamFallbackError(Exception):
    status_code = 500

    def __init__(self, message: str = "", response=None):
        super().__init__(message)
        self.response = response


_FakeMidStreamFallbackError.__name__ = "MidStreamFallbackError"


class _FakeResponse:
    def __init__(self, status_code: int):
        self.status_code = status_code


class Synthetic500WrapperCircuitKeyTest(unittest.TestCase):
    def test_synthetic_500_wrapper_returns_circuit_key(self):
        for exc in (
            _FakeAPIConnectionError("Tool 'report_findings' arguments violate 'type'"),
            _FakeMidStreamFallbackError("wrapped sse error", response=_FakeResponse(200)),
        ):
            err = C.MantisStreamInterruptedError(
                "Stream from 'openai/model' failed after 3549 chunk(s) (OpenAIException - invalid tool args)",
                original_exception=exc,
            )
            key = C._stream_interrupted_circuit_key(err)
            self.assertIsNotNone(key, type(exc).__name__)
            self.assertIn("after <N> chunk(s)", key)

    def test_wrapper_with_real_http_500_response_returns_none(self):
        err = C.MantisStreamInterruptedError(
            "Stream failed after 12 chunk(s)",
            original_exception=_FakeAPIConnectionError("server error", response=_FakeResponse(500)),
        )
        self.assertIsNone(C._stream_interrupted_circuit_key(err))

    def test_real_internal_server_error_500_returns_none(self):
        err = C.MantisStreamInterruptedError(
            "Stream failed after 12 chunk(s)",
            original_exception=_FakeHttp500("upstream 500"),
        )
        self.assertIsNone(C._stream_interrupted_circuit_key(err))


if __name__ == "__main__":
    unittest.main()
