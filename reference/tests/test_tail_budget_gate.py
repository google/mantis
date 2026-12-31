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

"""Unit and security tests for charged_tokens, TailBudgetGate, and tail slicing."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any, Optional
import unittest
from unittest import mock

_REF_ROOT = str(Path(__file__).resolve().parent.parent)
if _REF_ROOT not in sys.path:
    sys.path.insert(0, _REF_ROOT)

import core.config as cfg_mod
from core.config import (
    ResilientLiteLLMClient,
    ResilientLiteLlm,
    TailBudgetGate,
    current_tail_budget_gate,
    is_retryable_llm_error,
    use_tail_budget_gate,
)
import litellm
from google.adk.models import LlmRequest, LlmResponse
from google.adk.models.lite_llm import LiteLlm
from google.genai import types

from core.budget import (
    BudgetConfig,
    BudgetController,
    BudgetExceededError,
    CampaignBudgetScope,
    parse_duration_seconds,
)
from core.context import RunContext, current_run_context
import core.graph_loader as gl
from core.graph_loader import (
    TAIL_LLM_STAGE_IDS,
    TAIL_NODE_IDS,
    WorkflowSpec,
    load_workflow_from_json,
    slice_tail_workflow,
    validate_workflow_topology,
)

_FAST_RETRY_ENV = {
    "MANTIS_LLM_RETRY_INITIAL_DELAY": "0.001",
    "MANTIS_LLM_RETRY_MAX_DELAY": "0.002",
    "MANTIS_LLM_MIN_OFFSET": "0.0",
    "MANTIS_LLM_RETRY_BACKOFF": "1.0",
    "MANTIS_LLM_MAX_PATIENCE_SECONDS": "30.0",
}
_MESSAGES = [{"role": "user", "content": "hi"}]


class _Transient429(Exception):
    status_code = 429


class _FakeAsyncStream:
    def __init__(self, chunks: list[Any]) -> None:
        self._chunks = list(chunks)
        self._idx = 0

    def __aiter__(self) -> "_FakeAsyncStream":
        return self

    async def __anext__(self) -> Any:
        if self._idx >= len(self._chunks):
            raise StopAsyncIteration
        item = self._chunks[self._idx]
        self._idx += 1
        return item


class TestChargedTokens(unittest.TestCase):
    def test_controller_zero_count_positive_charged(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=1000), run_id="r1")
        ctrl.record_tokens(
            0,
            cached_count=0,
            prompt_count=10,
            output_count=5,
            reasoning_count=2,
            llm_calls=3,
            charged_tokens=400,
        )
        self.assertEqual(ctrl.accumulated_tokens, 400)
        self.assertEqual(ctrl.fresh_tokens, 0)
        self.assertEqual(ctrl.cached_tokens, 0)
        self.assertEqual(ctrl.prompt_tokens, 10)
        self.assertEqual(ctrl.output_tokens, 5)
        self.assertEqual(ctrl.reasoning_tokens, 2)
        self.assertEqual(ctrl.llm_calls, 3)

        # Negative/zero count with zero/negative charged_tokens does not charge.
        ctrl.record_tokens(0, charged_tokens=-50, llm_calls=0)
        self.assertEqual(ctrl.accumulated_tokens, 400)

        # Crossing max_tokens with count=0 triggers BudgetExceededError.
        with self.assertRaises(BudgetExceededError) as cm:
            ctrl.record_tokens(0, cached_count=0, charged_tokens=600, llm_calls=1)
        self.assertEqual(cm.exception.trigger, "token_budget")
        self.assertTrue(ctrl.is_paused)

    def test_controller_uncached_charged_floor(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000, cache_discount=0.1), run_id="r1")
        ctrl.record_tokens(100, cached_count=0, charged_tokens=250)
        self.assertEqual(ctrl.fresh_tokens, 100)
        self.assertEqual(ctrl.accumulated_tokens, 250)

        # Cached branch applies max(effective, charged) in both directions.
        ctrl.record_tokens(1000, cached_count=800, charged_tokens=500)
        self.assertEqual(ctrl.cached_tokens, 800)
        self.assertEqual(ctrl.fresh_tokens, 300)
        self.assertEqual(ctrl.accumulated_tokens, 750)

        ctrl.record_tokens(1000, cached_count=800, charged_tokens=100)
        self.assertEqual(ctrl.accumulated_tokens, 750 + 280)

        # Negative count with positive charged_tokens clamps fresh_tokens delta to 0.
        ctrl.record_tokens(-20, cached_count=0, charged_tokens=15)
        self.assertEqual(ctrl.fresh_tokens, 500)
        self.assertEqual(ctrl.accumulated_tokens, 1045)

    def test_scope_zero_count_positive_charged_mirrors_parent(self) -> None:
        parent = BudgetController(BudgetConfig(max_tokens=1000), run_id="r1")
        scope = CampaignBudgetScope(parent, max_tokens=500)
        scope.record_tokens(0, cached_count=0, charged_tokens=300, llm_calls=2)
        self.assertEqual(scope.accumulated_tokens, 300)
        self.assertEqual(parent.accumulated_tokens, 300)
        self.assertEqual(scope.fresh_tokens, 0)
        self.assertEqual(parent.fresh_tokens, 0)
        self.assertEqual(scope.llm_calls, 2)
        self.assertEqual(parent.llm_calls, 2)
        self.assertEqual(parent.campaign_llm_calls, 0)

        with self.assertRaises(BudgetExceededError) as cm:
            scope.record_tokens(0, cached_count=0, charged_tokens=200, llm_calls=1)
        self.assertEqual(cm.exception.trigger, "campaign_tokens")
        self.assertEqual(parent.accumulated_tokens, 500)

    def test_scope_cached_and_uncached_charged_floor(self) -> None:
        parent = BudgetController(BudgetConfig(max_tokens=10_000, cache_discount=0.1), run_id="r1")
        scope = CampaignBudgetScope(parent)
        scope.record_tokens(1000, cached_count=800, charged_tokens=600)
        self.assertEqual(scope.accumulated_tokens, 600)
        self.assertEqual(parent.accumulated_tokens, 600)
        self.assertEqual(scope.fresh_tokens, 200)
        self.assertEqual(parent.fresh_tokens, 200)
        self.assertEqual(scope.cached_tokens, 800)
        self.assertEqual(parent.cached_tokens, 800)

        scope.record_tokens(100, cached_count=0, charged_tokens=250)
        self.assertEqual(scope.accumulated_tokens, 850)
        self.assertEqual(parent.accumulated_tokens, 850)
        self.assertEqual(scope.fresh_tokens, 300)
        self.assertEqual(parent.fresh_tokens, 300)

    def test_format_pause_banner_max_time_cap_seconds(self) -> None:
        ctrl = BudgetController(
            BudgetConfig(max_wall_clock_seconds=3600, max_tokens=1_000_000), run_id="r1"
        )
        self.assertIn("--max-time 24h ", ctrl.format_pause_banner("wall_clock"))
        self.assertIn(
            "--max-time 6h ",
            ctrl.format_pause_banner("wall_clock", max_time_cap_seconds=21600),
        )
        self.assertIn(
            "--max-time 30m ",
            ctrl.format_pause_banner("wall_clock", max_time_cap_seconds=1800),
        )
        self.assertIn(
            "--max-time 21599s ",
            ctrl.format_pause_banner("wall_clock", max_time_cap_seconds=21599),
        )
        self.assertIn(
            "--max-time 24h ",
            ctrl.format_pause_banner("wall_clock", max_time_cap_seconds=172800),
        )
        for token, expected in (("6h", 21600.0), ("30m", 1800.0), ("21599s", 21599.0)):
            self.assertEqual(parse_duration_seconds(token), expected)

        unlim = BudgetController(
            BudgetConfig(max_wall_clock_seconds=0, max_tokens=1_000_000), run_id="r2"
        )
        self.assertIn("--max-time unlimited ", unlim.format_pause_banner("token_budget"))
        self.assertIn(
            "--max-time 6h ",
            unlim.format_pause_banner("token_budget", max_time_cap_seconds=21600),
        )
        scope = CampaignBudgetScope(ctrl)
        self.assertIn(
            "--max-time 6h ",
            scope.format_pause_banner("wall_clock", max_time_cap_seconds=21600),
        )


class TestTailBudgetGate(unittest.TestCase):
    def test_before_call_enforces_call_limit_and_max_with_controller(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        ctrl.llm_calls = 4
        gate = TailBudgetGate(
            controller=ctrl,
            guest_calls=4,
            guest_attempts=4,
            max_llm_calls=6,
            max_attempts=10,
            deadline_monotonic=time.monotonic() + 60.0,
            run_id="r1",
        )
        self.assertTrue(gate.has_remaining())
        gate.before_call()
        self.assertEqual(gate.tail_calls, 1)
        # Controller jumping ahead must also be respected.
        ctrl.llm_calls = 6
        self.assertFalse(gate.has_remaining())
        with self.assertRaises(BudgetExceededError) as cm:
            gate.before_call()
        self.assertEqual(cm.exception.trigger, "llm_calls_limit")
        self.assertEqual(cm.exception.run_id, "r1")
        self.assertFalse(is_retryable_llm_error(cm.exception))
        self.assertEqual(gate.tail_calls, 1)

    def test_before_attempt_enforces_attempt_limit_and_clamps_kwargs(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        ctrl.llm_calls = 1
        gate = TailBudgetGate(
            controller=ctrl,
            guest_calls=1,
            guest_attempts=5,
            max_llm_calls=2,
            max_attempts=6,
            deadline_monotonic=100.0,
            run_id="r1",
        )
        orig = {"timeout": 600, "stream_timeout": 300, "max_retries": 4, "num_retries": 3, "x": 1}
        with mock.patch.object(cfg_mod.time, "monotonic", return_value=87.5):
            gate.before_call()  # 1 call left: tail_calls=1, ctrl.llm_calls still 1 < 2
            out = gate.before_attempt(orig)
            self.assertEqual(out["timeout"], 12.5)
            self.assertEqual(out["stream_timeout"], 12.5)
            self.assertEqual(out["max_retries"], 0)
            self.assertEqual(out["num_retries"], 0)
            self.assertEqual(out["x"], 1)
            # Original dict must not be mutated.
            self.assertEqual(orig["timeout"], 600)
            self.assertEqual(orig["max_retries"], 4)
            self.assertEqual(orig["num_retries"], 3)
            self.assertEqual(gate.tail_attempts, 1)
            self.assertEqual(gate.total_attempts, 6)
            self.assertFalse(gate.has_remaining())

            with self.assertRaises(BudgetExceededError) as cm:
                gate.before_attempt(orig)
            self.assertEqual(cm.exception.trigger, "attempt_limit")
            self.assertEqual(gate.tail_attempts, 1)

    def test_deadline_and_controller_call_limit_and_thread_safety(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        expired = TailBudgetGate(
            controller=ctrl,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=10.0,
            run_id="r1",
        )
        with mock.patch.object(cfg_mod.time, "monotonic", return_value=10.0):
            self.assertFalse(expired.has_remaining())
            with self.assertRaises(BudgetExceededError) as c1:
                expired.before_call()
            self.assertEqual(c1.exception.trigger, "wall_clock")
            with self.assertRaises(BudgetExceededError) as c2:
                expired.before_attempt({})
            self.assertEqual(c2.exception.trigger, "wall_clock")
        self.assertTrue(ctrl.is_paused)
        self.assertEqual(ctrl.pause_trigger, "wall_clock")

        ctrl_calls = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        ctrl_calls.llm_calls = 5
        calls_gate = TailBudgetGate(
            controller=ctrl_calls,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=10.0,
            run_id="r1",
        )
        with mock.patch.object(cfg_mod.time, "monotonic", return_value=5.0):
            with self.assertRaises(BudgetExceededError) as c3:
                calls_gate.before_attempt({})
            self.assertEqual(c3.exception.trigger, "llm_calls_limit")
        self.assertTrue(ctrl_calls.is_paused)
        self.assertEqual(ctrl_calls.pause_trigger, "llm_calls_limit")

        # Concurrent before_attempt calls must never exceed max_attempts.
        ctrl2 = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r2")
        shared = TailBudgetGate(
            controller=ctrl2,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=100,
            max_attempts=7,
            deadline_monotonic=time.monotonic() + 60.0,
            run_id="r2",
        )
        ok_count = 0
        lock = threading.Lock()

        def worker() -> None:
            nonlocal ok_count
            try:
                shared.before_attempt({"timeout": 5})
            except BudgetExceededError:
                return
            with lock:
                ok_count += 1

        threads = [threading.Thread(target=worker) for _ in range(20)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(ok_count, 7)
        self.assertEqual(shared.total_attempts, 7)

        # ContextVar resets cleanly even on exception.
        self.assertIsNone(current_tail_budget_gate.get())
        with use_tail_budget_gate(shared) as active:
            self.assertIs(active, shared)
            self.assertIs(current_tail_budget_gate.get(), shared)
        self.assertIsNone(current_tail_budget_gate.get())

    def test_campaign_budget_scope_parent_totals_respected(self) -> None:
        deadline = time.monotonic() + 60.0
        # Parent already exhausted run-level tokens (e.g. from --resume).
        parent_tok = BudgetController(
            BudgetConfig(max_tokens=1000), run_id="r1", initial_tokens=1000
        )
        scope_tok = CampaignBudgetScope(parent_tok)
        gate_tok = TailBudgetGate(
            controller=scope_tok,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=deadline,
            run_id="r1",
        )
        self.assertFalse(gate_tok.has_remaining())

        # Parent already exhausted cumulative llm_calls while scope starts at 0.
        parent_calls = BudgetController(BudgetConfig(max_tokens=1000), run_id="r2")
        parent_calls.llm_calls = 5
        scope_calls = CampaignBudgetScope(parent_calls)
        gate_calls = TailBudgetGate(
            controller=scope_calls,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=deadline,
            run_id="r2",
        )
        self.assertFalse(gate_calls.has_remaining())
        with self.assertRaises(BudgetExceededError) as c1:
            gate_calls.before_call()
        self.assertEqual(c1.exception.trigger, "llm_calls_limit")
        with self.assertRaises(BudgetExceededError) as c2:
            gate_calls.before_attempt({})
        self.assertEqual(c2.exception.trigger, "llm_calls_limit")

        # Scope-local campaign_max_tokens is also respected.
        parent_ok = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r3")
        scope_cap = CampaignBudgetScope(parent_ok, max_tokens=100)
        scope_cap.accumulated_tokens = 100
        gate_cap = TailBudgetGate(
            controller=scope_cap,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=deadline,
            run_id="r3",
        )
        self.assertFalse(gate_cap.has_remaining())

        # Non-numeric mock _parent attributes do not false-positive or crash.
        gate_mock = TailBudgetGate(
            controller=mock.MagicMock(llm_calls=1),
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=deadline,
        )
        self.assertTrue(gate_mock.has_remaining())

    def test_before_call_and_attempt_enforce_pause_and_token_ceilings_and_latch(self) -> None:
        deadline = time.monotonic() + 60.0
        # Token ceiling blocks before_call and before_attempt without consuming counters.
        ctrl_tok = BudgetController(BudgetConfig(max_tokens=100), run_id="r1", initial_tokens=100)
        gate_tok = TailBudgetGate(
            controller=ctrl_tok,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=deadline,
            run_id="r1",
        )
        with self.assertRaises(BudgetExceededError) as c1:
            gate_tok.before_call()
        self.assertEqual(c1.exception.trigger, "token_budget")
        self.assertTrue(ctrl_tok.is_paused)
        self.assertEqual(ctrl_tok.pause_trigger, "token_budget")
        self.assertEqual(gate_tok.tail_calls, 0)

        ctrl_tok2 = BudgetController(BudgetConfig(max_tokens=100), run_id="r1", initial_tokens=100)
        gate_tok2 = TailBudgetGate(
            controller=ctrl_tok2,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=deadline,
            run_id="r1",
        )
        with self.assertRaises(BudgetExceededError) as c2:
            gate_tok2.before_attempt({})
        self.assertEqual(c2.exception.trigger, "token_budget")
        self.assertEqual(gate_tok2.tail_attempts, 0)

        # Prior non-empty pause_trigger is preserved when deadline subsequently fires.
        ctrl_prior = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r2")
        ctrl_prior.is_paused = True
        ctrl_prior.pause_trigger = "attempt_limit"
        gate_prior = TailBudgetGate(
            controller=ctrl_prior,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=10.0,
            run_id="r2",
        )
        with mock.patch.object(cfg_mod.time, "monotonic", return_value=5.0):
            with self.assertRaises(BudgetExceededError) as c3:
                gate_prior.before_call()
            self.assertEqual(c3.exception.trigger, "attempt_limit")
        with mock.patch.object(cfg_mod.time, "monotonic", return_value=11.0):
            with self.assertRaises(BudgetExceededError):
                gate_prior.before_attempt({})
        self.assertEqual(ctrl_prior.pause_trigger, "attempt_limit")

        # CampaignBudgetScope campaign_tokens latches scope only, never parent.
        parent = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r3")
        scope = CampaignBudgetScope(parent, max_tokens=50)
        scope.accumulated_tokens = 50
        gate_scope = TailBudgetGate(
            controller=scope,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=5,
            deadline_monotonic=deadline,
            run_id="r3",
        )
        with self.assertRaises(BudgetExceededError) as c4:
            gate_scope.before_call()
        self.assertEqual(c4.exception.trigger, "campaign_tokens")
        self.assertTrue(scope.is_paused)
        self.assertEqual(scope.pause_trigger, "campaign_tokens")
        self.assertFalse(parent.is_paused)
        self.assertEqual(parent.pause_trigger, "")


class TestTailBudgetGateHooks(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.client = ResilientLiteLLMClient()
        env_patch = mock.patch.dict(os.environ, _FAST_RETRY_ENV)
        env_patch.start()
        self.addCleanup(env_patch.stop)

    async def test_acompletion_blocks_retry_past_attempt_limit_and_forces_zero_retries(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        gate = TailBudgetGate(
            controller=ctrl,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=1,
            deadline_monotonic=time.monotonic() + 10.0,
            run_id="r1",
        )
        seen: list[dict[str, Any]] = []

        async def fake_acompletion(**kw: Any) -> Any:
            seen.append(kw)
            if len(seen) == 1:
                raise _Transient429("rate limited")
            return SimpleNamespace(choices=[])

        with (
            use_tail_budget_gate(gate),
            mock.patch.object(litellm, "acompletion", fake_acompletion),
            mock.patch.object(cfg_mod.asyncio, "sleep", new_callable=mock.AsyncMock) as sleep_mock,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(BudgetExceededError) as cm:
                await self.client.acompletion(
                    model="m",
                    messages=_MESSAGES,
                    timeout=900,
                    max_retries=5,
                    num_retries=5,
                )
        self.assertEqual(cm.exception.trigger, "attempt_limit")
        sleep_mock.assert_not_awaited()
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["max_retries"], 0)
        self.assertEqual(seen[0]["num_retries"], 0)
        self.assertGreater(seen[0]["timeout"], 0.0)
        self.assertLessEqual(seen[0]["timeout"], 10.0)
        self.assertEqual(gate.tail_attempts, 1)

    async def test_async_stream_clamps_attempt_timeout_and_blocks_retry(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        gate = TailBudgetGate(
            controller=ctrl,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=1,
            deadline_monotonic=time.monotonic() + 8.0,
            run_id="r1",
        )
        seen: list[dict[str, Any]] = []
        timeouts: list[Optional[float]] = []
        real_timeout = asyncio.timeout

        def spy_timeout(delay: Optional[float]) -> Any:
            timeouts.append(delay)
            return real_timeout(delay)

        async def fake_acompletion(**kw: Any) -> Any:
            seen.append(kw)
            return _FakeAsyncStream(["chunk1"])

        with (
            use_tail_budget_gate(gate),
            mock.patch.object(litellm, "acompletion", fake_acompletion),
            mock.patch.object(cfg_mod.asyncio, "timeout", side_effect=spy_timeout),
        ):
            stream = await self.client.acompletion(
                model="m",
                messages=_MESSAGES,
                stream=True,
                timeout=600,
                stream_timeout=600,
                max_retries=2,
                num_retries=2,
            )
            chunks = [c async for c in stream]
            self.assertEqual(chunks, ["chunk1"])
            # Second stream attempt exceeds max_attempts=1 before calling litellm.
            stream2 = await self.client.acompletion(model="m", messages=_MESSAGES, stream=True)
            with self.assertRaises(BudgetExceededError) as cm:
                _ = [c async for c in stream2]
        self.assertEqual(cm.exception.trigger, "attempt_limit")
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0]["max_retries"], 0)
        self.assertEqual(seen[0]["num_retries"], 0)
        self.assertLessEqual(seen[0]["timeout"], 8.0)
        self.assertLessEqual(seen[0]["stream_timeout"], 8.0)
        self.assertTrue(timeouts)
        assert timeouts[0] is not None
        self.assertLessEqual(timeouts[0], seen[0]["timeout"])
        for t in timeouts:
            self.assertIsNotNone(t)
            assert t is not None
            self.assertLessEqual(t, 8.0)

    async def test_async_stream_continuation_reraises_budget_exceeded(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        gate = TailBudgetGate(
            controller=ctrl,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=1,
            deadline_monotonic=time.monotonic() + 30.0,
            run_id="r1",
        )
        cont_chunk = SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(
                        content="part1",
                        provider_specific_fields={
                            cfg_mod.CONTINUATION_TOKEN_FIELD: "tok-next",
                            cfg_mod.CONTINUATION_RAW_FINISH_FIELD: cfg_mod.CONTINUATION_FINISH_REASON,
                        },
                    ),
                    finish_reason="stop",
                )
            ],
            usage=None,
        )
        seen: list[dict[str, Any]] = []

        async def fake_acompletion(**kw: Any) -> Any:
            seen.append(kw)
            return _FakeAsyncStream([cont_chunk])

        yielded: list[Any] = []
        with (
            use_tail_budget_gate(gate),
            mock.patch.object(litellm, "acompletion", fake_acompletion),
            mock.patch.object(cfg_mod, "continuation_allowed", return_value=(True, "")),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            stream = await self.client.acompletion(model="m", messages=_MESSAGES, stream=True)
            with self.assertRaises(BudgetExceededError) as cm:
                async for chunk in stream:
                    yielded.append(chunk)
        self.assertEqual(cm.exception.trigger, "attempt_limit")
        self.assertEqual(len(yielded), 1)
        self.assertEqual(len(seen), 1)
        self.assertEqual(gate.tail_attempts, 1)

    async def test_aborted_continuation_charges_accumulated_usage_once(self) -> None:
        # Streaming path: segment 1 usage (200) exceeds max_tokens (100), yet original
        # attempt_limit trigger is preserved and secondary BudgetExceededError is suppressed.
        ctrl = BudgetController(BudgetConfig(max_tokens=100, cache_discount=0.5), run_id="r1")
        gate = TailBudgetGate(
            controller=ctrl,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=1,
            deadline_monotonic=time.monotonic() + 30.0,
            run_id="r1",
        )
        seg_usage = SimpleNamespace(
            prompt_tokens=120,
            completion_tokens=80,
            total_tokens=200,
            prompt_tokens_details={"cached_tokens": 40},
            completion_tokens_details={"reasoning_tokens": 25},
        )
        cont_chunk = SimpleNamespace(
            choices=[
                SimpleNamespace(
                    delta=SimpleNamespace(
                        content="part1",
                        provider_specific_fields={
                            cfg_mod.CONTINUATION_TOKEN_FIELD: "tok-next",
                            cfg_mod.CONTINUATION_RAW_FINISH_FIELD: cfg_mod.CONTINUATION_FINISH_REASON,
                        },
                    ),
                    finish_reason="stop",
                )
            ],
            usage=seg_usage,
        )

        async def fake_stream(**_kw: Any) -> Any:
            return _FakeAsyncStream([cont_chunk])

        rc = RunContext(jail_dir="/tmp", db_path="", run_id="r1", budget_controller=ctrl)
        tok = current_run_context.set(rc)
        try:
            with (
                use_tail_budget_gate(gate),
                mock.patch.object(litellm, "acompletion", fake_stream),
                mock.patch.object(cfg_mod, "continuation_allowed", return_value=(True, "")),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                stream = await self.client.acompletion(model="m", messages=_MESSAGES, stream=True)
                with self.assertRaises(BudgetExceededError) as cm:
                    _ = [c async for c in stream]
        finally:
            current_run_context.reset(tok)
        self.assertEqual(cm.exception.trigger, "attempt_limit")
        self.assertEqual(ctrl.pause_trigger, "attempt_limit")
        self.assertEqual(ctrl.accumulated_tokens, 180)  # 160 fresh + 40 * 0.5 cached
        self.assertEqual(ctrl.prompt_tokens, 120)
        self.assertEqual(ctrl.output_tokens, 80)
        self.assertEqual(ctrl.reasoning_tokens, 25)
        self.assertEqual(ctrl.llm_calls, 1)

        # Non-streaming _continue_turn path: charges segment 1 once and preserves attempt_limit.
        ctrl2 = BudgetController(BudgetConfig(max_tokens=100), run_id="r2")
        gate2 = TailBudgetGate(
            controller=ctrl2,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=1,
            deadline_monotonic=time.monotonic() + 30.0,
            run_id="r2",
        )
        cont_resp = SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content="part1",
                        provider_specific_fields={
                            cfg_mod.CONTINUATION_TOKEN_FIELD: "tok-next",
                            cfg_mod.CONTINUATION_RAW_FINISH_FIELD: cfg_mod.CONTINUATION_FINISH_REASON,
                        },
                    ),
                    finish_reason="stop",
                )
            ],
            usage=SimpleNamespace(prompt_tokens=90, completion_tokens=60, total_tokens=150),
        )

        async def fake_nonstream(**_kw: Any) -> Any:
            return cont_resp

        rc2 = RunContext(jail_dir="/tmp", db_path="", run_id="r2", budget_controller=ctrl2)
        tok2 = current_run_context.set(rc2)
        try:
            with (
                use_tail_budget_gate(gate2),
                mock.patch.object(litellm, "acompletion", fake_nonstream),
                mock.patch.object(cfg_mod, "continuation_allowed", return_value=(True, "")),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(BudgetExceededError) as cm2:
                    await self.client.acompletion(model="m", messages=_MESSAGES, stream=False)
        finally:
            current_run_context.reset(tok2)
        self.assertEqual(cm2.exception.trigger, "attempt_limit")
        self.assertEqual(ctrl2.pause_trigger, "attempt_limit")
        self.assertEqual(ctrl2.accumulated_tokens, 150)
        self.assertEqual(ctrl2.llm_calls, 1)

    def test_retry_backoff_skips_sleep_when_exhausted_and_caps_sync_delay(self) -> None:
        slow_env = {
            "MANTIS_LLM_RETRY_INITIAL_DELAY": "10.0",
            "MANTIS_LLM_RETRY_MAX_DELAY": "60.0",
            "MANTIS_LLM_MIN_OFFSET": "5.0",
            "MANTIS_LLM_RETRY_BACKOFF": "2.0",
            "MANTIS_LLM_MAX_PATIENCE_SECONDS": "3600.0",
        }
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        gate_one = TailBudgetGate(
            controller=ctrl,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=1,
            deadline_monotonic=100.0,
            run_id="r1",
        )
        with (
            mock.patch.dict(os.environ, slow_env),
            use_tail_budget_gate(gate_one),
            mock.patch.object(cfg_mod.time, "monotonic", return_value=50.0),
            mock.patch.object(cfg_mod.time, "sleep") as sleep_one,
            mock.patch.object(
                litellm, "completion", side_effect=[_Transient429("busy"), "ok"]
            ),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(BudgetExceededError) as cm:
                self.client.completion(model="m", messages=_MESSAGES)
        self.assertEqual(cm.exception.trigger, "attempt_limit")
        sleep_one.assert_not_called()
        self.assertEqual(gate_one.tail_attempts, 1)

        # Remaining 0.25s (< 1.0s floor in compute_full_jitter_delay) must cap sleep.
        ctrl_two = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        gate_two = TailBudgetGate(
            controller=ctrl_two,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=2,
            deadline_monotonic=100.0,
            run_id="r1",
        )
        with (
            mock.patch.dict(os.environ, slow_env),
            use_tail_budget_gate(gate_two),
            mock.patch.object(cfg_mod.time, "monotonic", return_value=99.75),
            mock.patch.object(cfg_mod.time, "sleep") as sleep_two,
            mock.patch.object(
                litellm, "completion", side_effect=[_Transient429("busy"), "ok"]
            ),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            self.assertEqual(self.client.completion(model="m", messages=_MESSAGES), "ok")
        sleep_two.assert_called_once()
        self.assertLessEqual(sleep_two.call_args.args[0], 0.25)

    def test_sync_completion_and_sync_stream_hooks(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        gate = TailBudgetGate(
            controller=ctrl,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=2,
            deadline_monotonic=time.monotonic() + 12.0,
            run_id="r1",
        )
        seen: list[dict[str, Any]] = []

        def fake_completion(**kw: Any) -> Any:
            seen.append(kw)
            if kw.get("stream"):
                return iter(["s1", "s2"])
            return "ok"

        with (
            use_tail_budget_gate(gate),
            mock.patch.object(litellm, "completion", fake_completion),
        ):
            self.assertEqual(
                self.client.completion(
                    model="m", messages=_MESSAGES, timeout=500, max_retries=3, num_retries=3
                ),
                "ok",
            )
            self.assertEqual(
                list(
                    self.client.completion(
                        model="m",
                        messages=_MESSAGES,
                        stream=True,
                        timeout=500,
                        max_retries=3,
                        num_retries=3,
                    )
                ),
                ["s1", "s2"],
            )
            with self.assertRaises(BudgetExceededError):
                self.client.completion(model="m", messages=_MESSAGES)
            with self.assertRaises(BudgetExceededError):
                list(self.client.completion(model="m", messages=_MESSAGES, stream=True))

        self.assertEqual(len(seen), 2)
        for kw in seen:
            self.assertEqual(kw["max_retries"], 0)
            self.assertEqual(kw["num_retries"], 0)
            self.assertLessEqual(kw["timeout"], 12.0)

        # Sync stream checks deadline before pulling subsequent chunks.
        ctrl_dl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r-dl")
        gate_dl = TailBudgetGate(
            controller=ctrl_dl,
            guest_calls=0,
            guest_attempts=0,
            max_llm_calls=5,
            max_attempts=2,
            deadline_monotonic=10.0,
            run_id="r-dl",
        )
        closed = False
        pulled = 0

        class _ClosableStream:
            def __iter__(self) -> "_ClosableStream":
                return self

            def __next__(self) -> str:
                nonlocal pulled
                pulled += 1
                return f"c{pulled}"

            def close(self) -> None:
                nonlocal closed
                closed = True

        with (
            use_tail_budget_gate(gate_dl),
            mock.patch.object(cfg_mod.time, "monotonic", side_effect=[5.0, 10.0]),
            mock.patch.object(litellm, "completion", return_value=_ClosableStream()),
        ):
            gen = self.client.completion(model="m", messages=_MESSAGES, stream=True)
            self.assertEqual(next(gen), "c1")
            with self.assertRaises(BudgetExceededError) as cm_dl:
                next(gen)
        self.assertEqual(cm_dl.exception.trigger, "wall_clock")
        self.assertEqual(ctrl_dl.pause_trigger, "wall_clock")
        self.assertEqual(pulled, 1)
        self.assertTrue(closed)

    async def test_generate_content_async_one_call_left_then_blocked(self) -> None:
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        ctrl.llm_calls = 9
        gate = TailBudgetGate(
            controller=ctrl,
            guest_calls=9,
            guest_attempts=9,
            max_llm_calls=10,
            max_attempts=12,
            deadline_monotonic=time.monotonic() + 30.0,
            run_id="r1",
        )
        upstream_calls = 0

        async def fake_acompletion(**kw: Any) -> Any:
            nonlocal upstream_calls
            upstream_calls += 1
            return SimpleNamespace(choices=[])

        async def fake_super(self_llm: Any, llm_request: Any, stream: bool = False) -> Any:
            await self_llm.llm_client.acompletion(
                model="m", messages=_MESSAGES, max_retries=2, num_retries=2
            )
            yield LlmResponse(
                content=types.Content(role="model", parts=[types.Part.from_text(text="ok")]),
                finish_reason=types.FinishReason.STOP,
            )

        req = LlmRequest(
            model="openai/gpt-5",
            contents=[types.Content(role="user", parts=[types.Part.from_text(text="review")])],
            config=types.GenerateContentConfig(system_instruction="Review."),
        )
        llm = ResilientLiteLlm(model="openai/gpt-5")
        with (
            use_tail_budget_gate(gate),
            mock.patch.object(litellm, "acompletion", fake_acompletion),
            mock.patch.object(LiteLlm, "generate_content_async", fake_super),
        ):
            resps = [r async for r in llm.generate_content_async(req, stream=False)]
            self.assertEqual(len(resps), 1)
            self.assertEqual(gate.tail_calls, 1)
            self.assertEqual(gate.tail_attempts, 1)
            # Second call is blocked even before ctrl.llm_calls is incremented.
            with self.assertRaises(BudgetExceededError) as cm:
                _ = [r async for r in llm.generate_content_async(req, stream=False)]
        self.assertEqual(cm.exception.trigger, "llm_calls_limit")
        self.assertEqual(upstream_calls, 1)
        self.assertEqual(gate.tail_calls, 1)


class TestTailWorkflowAndHandoff(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix="mantis-pr3-tail-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.raw_wf = json.loads(
            (Path(_REF_ROOT) / "workflow.json").read_text(encoding="utf-8")
        )

    def test_slice_tail_workflow_and_adk_load(self) -> None:
        self.assertEqual(
            TAIL_NODE_IDS,
            ("reviewer", "reviewer_classifier", "critic", "critic_classifier", "calibrator"),
        )
        self.assertEqual(TAIL_LLM_STAGE_IDS, frozenset({"reviewer", "critic", "calibrator"}))

        sliced = slice_tail_workflow(self.raw_wf, include_reporter=False)
        self.assertEqual([n["id"] for n in sliced["nodes"]], list(TAIL_NODE_IDS))
        by_id = {n["id"]: n for n in sliced["nodes"]}
        for nid in ("reviewer", "critic", "calibrator"):
            self.assertIsNone(by_id[nid]["fork_from"])
        for nid in ("reviewer_classifier", "critic_classifier"):
            self.assertNotIn("fork_from", by_id[nid])
        self.assertEqual(by_id["reviewer"]["prefix_group"], "audit_stem")
        self.assertEqual(by_id["critic"]["prefix_group"], "audit_stem")
        self.assertEqual(by_id["critic_classifier"]["routes"], ["viable"])
        self.assertEqual(
            sliced["edges"],
            [
                {"from": "START", "to": "reviewer"},
                {"from": "reviewer", "to": "reviewer_classifier"},
                {"from": "reviewer_classifier", "to": "critic", "on": "confirmed"},
                {"from": "reviewer_classifier", "to": "calibrator", "on": "__DEFAULT__"},
                {"from": "critic", "to": "critic_classifier"},
                {"from": "critic_classifier", "to": "calibrator", "on": "viable"},
                {"from": "critic_classifier", "to": "calibrator", "on": "__DEFAULT__"},
            ],
        )
        # Original workflow is untouched (deep copy).
        orig_reviewer = next(n for n in self.raw_wf["nodes"] if n["id"] == "reviewer")
        self.assertEqual(orig_reviewer["fork_from"], "explorer")

        spec = WorkflowSpec.model_validate(sliced)
        errors, warnings = validate_workflow_topology(spec, strict_synthesis=True)
        self.assertEqual(errors, [])
        self.assertEqual(warnings, [])

        wf_path = Path(self.tmp) / "tail.json"
        wf_path.write_text(json.dumps(sliced), encoding="utf-8")
        wf, _cfg = load_workflow_from_json(str(wf_path), load_local=False)
        self.assertIsNotNone(wf)

        # include_reporter=True adds reporter and skips reflector.
        with_rep = slice_tail_workflow(self.raw_wf, include_reporter=True)
        self.assertEqual([n["id"] for n in with_rep["nodes"]], [*TAIL_NODE_IDS, "reporter"])
        self.assertEqual(with_rep["edges"][-1], {"from": "calibrator", "to": "reporter"})
        rep_spec = WorkflowSpec.model_validate(with_rep)
        self.assertEqual(validate_workflow_topology(rep_spec, strict_synthesis=True), ([], []))

    def test_slice_tail_missing_nodes_and_duplicate_edges_still_rejected(self) -> None:
        for drop_id in TAIL_NODE_IDS:
            bad = dict(self.raw_wf)
            bad["nodes"] = [n for n in self.raw_wf["nodes"] if n["id"] != drop_id]
            with self.assertRaises(ValueError):
                slice_tail_workflow(bad)

        no_rep = dict(self.raw_wf)
        no_rep["nodes"] = [n for n in self.raw_wf["nodes"] if n["id"] != "reporter"]
        with self.assertRaises(ValueError):
            slice_tail_workflow(no_rep, include_reporter=True)

        # Duplicate DEFAULT_ROUTE or duplicate named route to same target still fails.
        for dup_edge in (
            {"from": "critic_classifier", "to": "calibrator", "on": "__DEFAULT__"},
            {"from": "critic_classifier", "to": "calibrator", "on": "viable"},
            {"from": "reviewer", "to": "reviewer_classifier"},
        ):
            dup_wf = slice_tail_workflow(self.raw_wf)
            dup_wf["edges"].append(dup_edge)
            spec = WorkflowSpec.model_validate(dup_wf)
            errs, _ = validate_workflow_topology(spec, strict_synthesis=False)
            self.assertTrue(any("Duplicate edge" in e for e in errs), dup_edge)
            p = Path(self.tmp) / "dup.json"
            p.write_text(json.dumps(dup_wf), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_workflow_from_json(str(p), load_local=False)

    async def test_write_handoff_reraises_budget_exceeded(self) -> None:
        class _RaisingLlm:
            model = "openai/gpt-5"

            def __init__(self, exc: Exception) -> None:
                self._exc = exc

            async def generate_content_async(self, request: Any, stream: bool = False) -> Any:
                raise self._exc
                yield  # pragma: no cover

        req = LlmRequest(
            model="openai/gpt-5",
            contents=[types.Content(role="user", parts=[types.Part.from_text(text="hi")])],
            config=types.GenerateContentConfig(system_instruction="sys"),
        )
        ctrl = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r1")
        rc = RunContext(jail_dir=self.tmp, db_path="", run_id="r1", budget_controller=ctrl)
        tok = current_run_context.set(rc)
        try:
            with self.assertRaises(BudgetExceededError):
                await gl._write_handoff(
                    "reviewer",
                    _RaisingLlm(BudgetExceededError("attempt_limit", 5, 5, "r1")),
                    req,
                    limit_tokens=100_000,
                )
        finally:
            current_run_context.reset(tok)
        self.assertTrue(ctrl.is_paused)
        self.assertEqual(ctrl.pause_trigger, "attempt_limit")

        with contextlib.redirect_stderr(io.StringIO()):
            text, usage = await gl._write_handoff(
                "reviewer", _RaisingLlm(RuntimeError("boom")), req, limit_tokens=100_000
            )
        self.assertEqual((text, usage), ("", None))

    async def test_context_ceiling_callback_reraises_budget_exceeded_on_record_tokens(self) -> None:
        class _UsageLlm:
            model = "openai/gpt-5"

            async def generate_content_async(self, request: Any, stream: bool = False) -> Any:
                yield SimpleNamespace(
                    content=types.Content(
                        role="model", parts=[types.Part.from_text(text="handoff summary")]
                    ),
                    usage_metadata=SimpleNamespace(
                        total_token_count=100,
                        cached_content_token_count=0,
                        prompt_token_count=80,
                        candidates_token_count=20,
                        thoughts_token_count=0,
                    ),
                )

        ctrl = BudgetController(BudgetConfig(max_tokens=50), run_id="r1")
        rc = RunContext(jail_dir=self.tmp, db_path="", run_id="r1", budget_controller=ctrl)
        req = LlmRequest(
            model="openai/gpt-5",
            contents=[
                types.Content(role="user", parts=[types.Part.from_text(text="x" * 300)]),
                types.Content(role="model", parts=[types.Part.from_text(text="progress")]),
            ],
            config=types.GenerateContentConfig(system_instruction="sys"),
        )
        cb = gl._make_node_context_ceiling_before_model_callback(
            "reviewer",
            model="openai/gpt-5",
            llm_factory=_UsageLlm,
            max_continuations=2,
        )
        tok = current_run_context.set(rc)
        try:
            with (
                mock.patch.object(cfg_mod, "resolve_context_limit", return_value=100),
                mock.patch.object(cfg_mod, "resolve_input_token_cap", return_value=None),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(BudgetExceededError) as cm:
                    await cb(callback_context=None, llm_request=req)
        finally:
            current_run_context.reset(tok)
        self.assertEqual(cm.exception.trigger, "token_budget")
        self.assertTrue(ctrl.is_paused)
        self.assertEqual(ctrl.pause_trigger, "token_budget")

        # CampaignBudgetScope keeps campaign_tokens isolated and persists non-empty handoff.
        from core.database import init_db

        db_path = os.path.join(self.tmp, "handoff.db")
        init_db(db_path)
        parent = BudgetController(BudgetConfig(max_tokens=10_000), run_id="r2")
        scope = CampaignBudgetScope(parent, max_tokens=50)
        rc2 = RunContext(jail_dir=self.tmp, db_path=db_path, run_id="r2", budget_controller=scope)
        tok2 = current_run_context.set(rc2)
        try:
            with (
                mock.patch.object(cfg_mod, "resolve_context_limit", return_value=100),
                mock.patch.object(cfg_mod, "resolve_input_token_cap", return_value=None),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                with self.assertRaises(BudgetExceededError) as cm2:
                    await cb(callback_context=None, llm_request=req)
            stored_text, stored_num = gl._stored_handoff("reviewer")
        finally:
            current_run_context.reset(tok2)
        self.assertEqual(cm2.exception.trigger, "campaign_tokens")
        self.assertTrue(scope.is_paused)
        self.assertEqual(scope.pause_trigger, "campaign_tokens")
        self.assertFalse(parent.is_paused)
        self.assertEqual(parent.pause_trigger, "")
        self.assertEqual((stored_text, stored_num), ("handoff summary", 1))


if __name__ == "__main__":
    unittest.main()
