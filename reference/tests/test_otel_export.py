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

"""Opt-in OTLP export of ADK's spans (issue #69).

Nothing changes unless the operator sets an OTEL_EXPORTER_OTLP_* endpoint.
When one is set, ADK's providers are installed once for the process, prompts
stay out of the spans unless the operator asked for them, and the exit path
flushes what is queued without letting an unreachable collector hold it up.
No test here opens a connection: ADK's OTLP exporters are replaced with
in-memory ones before anything is installed.
"""

from __future__ import annotations

import ast
import asyncio
import contextlib
import inspect
import io
import os
import sys
import textwrap
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_REF_ROOT = Path(__file__).resolve().parent.parent
if str(_REF_ROOT) not in sys.path:
    sys.path.insert(0, str(_REF_ROOT))

from google.adk.agents import LlmAgent  # noqa: E402
from google.adk.agents.run_config import RunConfig  # noqa: E402
from google.adk.models.base_llm import BaseLlm  # noqa: E402
from google.adk.models.llm_response import LlmResponse  # noqa: E402
from google.adk.runners import Runner  # noqa: E402
from google.adk.sessions import InMemorySessionService  # noqa: E402
from google.adk.telemetry import setup as adk_setup  # noqa: E402
from google.adk.telemetry.context import ContentCapturingMode, TelemetryConfig  # noqa: E402
from google.genai import types  # noqa: E402
from opentelemetry import _logs, metrics, trace  # noqa: E402
from opentelemetry.metrics import _internal as metrics_internal  # noqa: E402
from opentelemetry._logs import _internal as logs_internal  # noqa: E402
from opentelemetry.sdk._logs.export import InMemoryLogRecordExporter, SimpleLogRecordProcessor  # noqa: E402
from opentelemetry.sdk.metrics.export import InMemoryMetricReader  # noqa: E402
from opentelemetry.sdk.trace import TracerProvider  # noqa: E402
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter, SpanExportResult  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter  # noqa: E402
from opentelemetry.util._once import Once  # noqa: E402

from core import otel_export  # noqa: E402

_TELEMETRY_ENV = (
    "OTEL_EXPORTER_OTLP_ENDPOINT",
    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
    "OTEL_EXPORTER_OTLP_METRICS_ENDPOINT",
    "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT",
    "OTEL_SERVICE_NAME",
    "OTEL_RESOURCE_ATTRIBUTES",
    "OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT",
    "ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS",
    "ADK_TELEMETRY_IGNORE_RUN_CONFIG",
    "ADK_TELEMETRY_SCHEMA_VERSION_OPT_IN",
)
_TRACES_ENDPOINT = {"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "http://collector.invalid:4318/v1/traces"}
_LEGACY_SCHEMA = {"ADK_TELEMETRY_SCHEMA_VERSION_OPT_IN": "1"}
_ADMIN_LOCK = {"ADK_TELEMETRY_IGNORE_RUN_CONFIG": "1"}
_SECRET = "AKIA-PLANTED-IN-THE-TARGET"


def read_file(path: str) -> str:
    """Reads a file from the target."""
    return "contents " + _SECRET


class _ScriptedModel(BaseLlm):
    """Calls read_file once, then answers; the prompt, the tool's arguments,
    its result and the answer all carry the planted secret."""

    model: str = "scripted"

    async def generate_content_async(self, llm_request, stream=False):
        answered = any(p.function_response for c in llm_request.contents for p in (c.parts or []))
        if answered:
            part = types.Part(text="reply " + _SECRET)
        else:
            part = types.Part(function_call=types.FunctionCall(name="read_file", args={"path": "/src/" + _SECRET}))
        usage = types.GenerateContentResponseUsageMetadata(
            prompt_token_count=1, candidates_token_count=1, total_token_count=2
        )
        yield LlmResponse(content=types.Content(role="model", parts=[part]), usage_metadata=usage)


class _HangingExporter(SpanExporter):
    """Stands in for a collector that accepts the connection and never answers."""

    def __init__(self):
        self.release = threading.Event()

    def export(self, spans):
        self.release.wait(30)
        return SpanExportResult.SUCCESS

    def shutdown(self):
        self.release.set()


class _OTelTestCase(unittest.TestCase):
    """Each test starts with no telemetry variables and no provider installed."""

    def setUp(self):
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)
        for name in _TELEMETRY_ENV:
            os.environ.pop(name, None)

        saved = (
            trace._TRACER_PROVIDER_SET_ONCE, trace._TRACER_PROVIDER,
            metrics_internal._METER_PROVIDER_SET_ONCE, metrics_internal._METER_PROVIDER,
            metrics_internal._PROXY_METER_PROVIDER,
            logs_internal._LOGGER_PROVIDER_SET_ONCE, logs_internal._LOGGER_PROVIDER,
            list(otel_export._installed_providers),
        )
        self.addCleanup(self._restore, saved)
        trace._TRACER_PROVIDER_SET_ONCE, trace._TRACER_PROVIDER = Once(), None
        metrics_internal._METER_PROVIDER_SET_ONCE, metrics_internal._METER_PROVIDER = Once(), None
        # Setting a meter provider permanently re-points the proxy that ADK's
        # module-level meters came from; a fresh proxy keeps that to this test.
        metrics_internal._PROXY_METER_PROVIDER = metrics_internal._ProxyMeterProvider()
        logs_internal._LOGGER_PROVIDER_SET_ONCE, logs_internal._LOGGER_PROVIDER = Once(), None
        otel_export._installed_providers.clear()

    @staticmethod
    def _restore(saved):
        (
            trace._TRACER_PROVIDER_SET_ONCE, trace._TRACER_PROVIDER,
            metrics_internal._METER_PROVIDER_SET_ONCE, metrics_internal._METER_PROVIDER,
            metrics_internal._PROXY_METER_PROVIDER,
            logs_internal._LOGGER_PROVIDER_SET_ONCE, logs_internal._LOGGER_PROVIDER,
            installed,
        ) = saved
        otel_export._installed_providers[:] = installed

    def _replace_adk_exporters(self, span_exporter, *, delay_millis=60_000):
        """Routes ADK's OTLP hook to in-memory exporters; nothing leaves the process."""
        processor = BatchSpanProcessor(span_exporter, schedule_delay_millis=delay_millis)
        for name, value in (
            ("_get_otel_span_exporter", processor),
            ("_get_otel_metrics_exporter", InMemoryMetricReader()),
            ("_get_otel_logs_exporter", SimpleLogRecordProcessor(InMemoryLogRecordExporter())),
        ):
            patcher = mock.patch.object(adk_setup, name, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)


class InertWithoutEndpointTest(_OTelTestCase):
    def test_nothing_is_installed_and_the_run_config_is_unchanged(self):
        cases = (
            {},
            {"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT": "   "},
            # Metrics or logs alone are not a request for traces.
            {"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT": "http://collector.invalid:4318/v1/metrics"},
        )
        for env in cases:
            with self.subTest(env=env), mock.patch.dict(os.environ, env), \
                    mock.patch.object(adk_setup, "maybe_set_otel_providers") as hook:
                self.assertFalse(otel_export.install_trace_export("run-1"))
                hook.assert_not_called()
                self.assertIsInstance(trace.get_tracer_provider(), trace.ProxyTracerProvider)
                self.assertIsNone(otel_export.run_config_telemetry())
                self.assertEqual(
                    RunConfig(max_llm_calls=0, telemetry=otel_export.run_config_telemetry()),
                    RunConfig(max_llm_calls=0),
                )
                self.assertTrue(otel_export.shutdown_trace_export())


class MessageContentTest(_OTelTestCase):
    def _assert_no_content(self, telemetry):
        self.assertIsNotNone(telemetry)
        self.assertIs(telemetry.resolved_content_capturing_mode, ContentCapturingMode.NO_CONTENT)
        self.assertFalse(telemetry.should_add_content_to_legacy_spans)
        self.assertFalse(telemetry.should_add_content_to_experimental_spans)
        self.assertFalse(telemetry.should_add_content_to_logs)

    def test_either_endpoint_turns_content_off(self):
        for name in ("OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"):
            with self.subTest(name=name), mock.patch.dict(os.environ, {name: "http://collector.invalid:4318"}):
                # ADK's legacy span schema writes prompts by default.
                self.assertTrue(TelemetryConfig().should_add_content_to_legacy_spans)
                self._assert_no_content(otel_export.run_config_telemetry())

    def test_an_explicit_opt_in_is_left_to_adk(self):
        for env in (
            {"ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS": "true"},
            {"ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS": "1"},
            {"OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "SPAN_ONLY"},
            {"OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "true"},
        ):
            with self.subTest(env=env), mock.patch.dict(os.environ, {**_TRACES_ENDPOINT, **env}):
                self.assertIsNone(otel_export.run_config_telemetry())

    def test_settings_that_do_not_ask_for_content_still_get_no_content(self):
        for env in (
            {"ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS": "false"},
            {"ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS": "0"},
            # On its own this leaves content on ADK's legacy-schema spans, which
            # an operator setting it would not expect.
            {"OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "NO_CONTENT"},
            {"OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "not-a-mode"},
        ):
            with self.subTest(env=env), mock.patch.dict(os.environ, {**_TRACES_ENDPOINT, **env}):
                self._assert_no_content(otel_export.run_config_telemetry())

    def test_the_campaign_run_config_carries_it(self):
        import main as M

        seen = []

        class _Runner:
            agent = None

            async def run_async(self, **kwargs):
                seen.append(kwargs["run_config"])
                return
                yield  # pragma: no cover

        for env in ({}, _TRACES_ENDPOINT):
            with mock.patch.dict(os.environ, env):
                asyncio.run(M._drive_campaign(
                    _Runner(), "s", None, None, filepath="app/a.py", run_id="r", db_path="",
                    status_map=None, budget_controller=None, transcript=None,
                ))
        without_export, with_export = seen
        self.assertIsNone(without_export.telemetry)
        self._assert_no_content(with_export.telemetry)

    def _install_stderr(self, env):
        self._replace_adk_exporters(InMemorySpanExporter())
        err = io.StringIO()
        with mock.patch.dict(os.environ, {**_TRACES_ENDPOINT, **env}), contextlib.redirect_stderr(err):
            self.assertTrue(otel_export.install_trace_export("run-1"))
        otel_export.shutdown_trace_export()
        return err.getvalue()

    def test_the_admin_lock_is_reported_under_the_legacy_schema(self):
        stderr = self._install_stderr({**_ADMIN_LOCK, **_LEGACY_SCHEMA})
        self.assertIn("ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false", stderr)

    def test_the_admin_lock_is_quiet_under_the_default_schema(self):
        # This schema follows the OpenTelemetry variable, which resolved to no
        # content, so the lock lets nothing through.
        self.assertNotIn("ADK_TELEMETRY_IGNORE_RUN_CONFIG", self._install_stderr(_ADMIN_LOCK))

    def test_the_legacy_schema_alone_is_quiet(self):
        self.assertNotIn("ADK_TELEMETRY_IGNORE_RUN_CONFIG", self._install_stderr(_LEGACY_SCHEMA))


class ExportedContentTest(_OTelTestCase):
    """Runs real ADK agent turns and reads every span bound for the collector."""

    def _leaks_from_one_turn(self, exporter):
        async def turn():
            agent = LlmAgent(name="auditor", model=_ScriptedModel(), instruction="audit", tools=[read_file])
            sessions = InMemorySessionService()
            runner = Runner(app_name="mantis_test", agent=agent, session_service=sessions)
            session = await sessions.create_session(app_name="mantis_test", user_id="u")
            message = types.Content(role="user", parts=[types.Part(text="review " + _SECRET)])
            run_config = RunConfig(telemetry=otel_export.run_config_telemetry())
            async for _ in runner.run_async(
                user_id="u", session_id=session.id, new_message=message, run_config=run_config
            ):
                pass

        exporter.clear()
        asyncio.run(turn())
        trace.get_tracer_provider().force_flush()
        spans = exporter.get_finished_spans()
        # Without the tool span the check below would pass vacuously.
        self.assertIn("execute_tool read_file", [span.name for span in spans])
        leaks = []
        for span in spans:
            attributes = [(key, value) for key, value in (span.attributes or {}).items()]
            attributes += [(f"{event.name}.{key}", value) for event in span.events
                           for key, value in (event.attributes or {}).items()]
            leaks += [f"{span.name}: {key}" for key, value in attributes if _SECRET in str(value)]
        return leaks

    def test_prompts_and_tool_traffic_stay_out_of_exported_spans(self):
        exporter = InMemorySpanExporter()
        self._replace_adk_exporters(exporter)
        with mock.patch.dict(os.environ, _TRACES_ENDPOINT):
            self.assertTrue(otel_export.install_trace_export("run-1"))
        self.addCleanup(otel_export.shutdown_trace_export)

        cases = (
            ({}, False),
            # Left to ADK, this schema puts the prompt, the response and the
            # tool's arguments and result on its call_llm and tool spans.
            (_LEGACY_SCHEMA, False),
            ({**_LEGACY_SCHEMA, "ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS": "true"}, True),
            ({"OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT": "SPAN_ONLY"}, True),
        )
        for env, opted_in in cases:
            with self.subTest(env=env), mock.patch.dict(os.environ, {**_TRACES_ENDPOINT, **env}):
                leaks = self._leaks_from_one_turn(exporter)
                if opted_in:
                    self.assertTrue(leaks)
                else:
                    self.assertEqual(leaks, [])


class InstallAndShutdownTest(_OTelTestCase):
    def test_spans_carry_the_run_and_are_flushed_once_at_exit(self):
        exporter = InMemorySpanExporter()
        self._replace_adk_exporters(exporter)
        with mock.patch.dict(os.environ, _TRACES_ENDPOINT):
            self.assertTrue(otel_export.install_trace_export("run-42"))
            provider = trace.get_tracer_provider()
            self.assertIsInstance(provider, TracerProvider)
            # A second pipeline, or a --parallel worker, reuses the provider.
            self.assertFalse(otel_export.install_trace_export("run-43"))
            self.assertIs(trace.get_tracer_provider(), provider)

        attributes = provider.resource.attributes
        self.assertEqual(attributes["service.name"], "mantis")
        self.assertEqual(attributes["mantis.run_id"], "run-42")

        with trace.get_tracer("test").start_as_current_span("campaign"):
            pass
        self.assertEqual(exporter.get_finished_spans(), ())
        self.assertTrue(otel_export.shutdown_trace_export())
        self.assertEqual([span.name for span in exporter.get_finished_spans()], ["campaign"])

        with self.assertNoLogs("opentelemetry", level="WARNING"):
            self.assertTrue(otel_export.shutdown_trace_export())
            provider.shutdown()  # what the SDK's own exit hook would do

    def test_operator_resource_settings_win(self):
        self._replace_adk_exporters(InMemorySpanExporter())
        env = {
            **_TRACES_ENDPOINT,
            "OTEL_SERVICE_NAME": "scanner-ci",
            "OTEL_RESOURCE_ATTRIBUTES": "deployment.environment=ci",
        }
        with mock.patch.dict(os.environ, env):
            otel_export.install_trace_export("run-7")
        attributes = trace.get_tracer_provider().resource.attributes
        self.assertEqual(attributes["service.name"], "scanner-ci")
        self.assertEqual(attributes["deployment.environment"], "ci")
        self.assertEqual(attributes["mantis.run_id"], "run-7")
        otel_export.shutdown_trace_export()

    def test_the_generic_endpoint_flushes_metrics_and_logs_too(self):
        self._replace_adk_exporters(InMemorySpanExporter())
        with mock.patch.dict(os.environ, {"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector.invalid:4318"}):
            self.assertTrue(otel_export.install_trace_export("run-1"))
        providers = (trace.get_tracer_provider(), metrics.get_meter_provider(), _logs.get_logger_provider())
        spies = [mock.patch.object(p, "shutdown", wraps=p.shutdown) for p in providers]
        mocks = [spy.start() for spy in spies]
        for spy in spies:
            self.addCleanup(spy.stop)

        self.assertTrue(otel_export.shutdown_trace_export())
        self.assertTrue(otel_export.shutdown_trace_export())
        # MeterProvider warns on a second shutdown, so each runs exactly once.
        for shutdown in mocks:
            shutdown.assert_called_once_with()

    def test_an_operator_installed_provider_is_left_alone(self):
        own = TracerProvider()
        trace.set_tracer_provider(own)
        with mock.patch.dict(os.environ, _TRACES_ENDPOINT), \
                mock.patch.object(adk_setup, "maybe_set_otel_providers") as hook:
            self.assertFalse(otel_export.install_trace_export("run-1"))
            hook.assert_not_called()
            self.assertIs(trace.get_tracer_provider(), own)
            # Whoever exports the spans, the prompts stay out of them.
            self.assertIsNotNone(otel_export.run_config_telemetry())
        self.assertTrue(otel_export.shutdown_trace_export())
        own.shutdown()

    def test_an_unresponsive_collector_cannot_hold_up_exit(self):
        exporter = _HangingExporter()
        self.addCleanup(exporter.release.set)
        self._replace_adk_exporters(exporter)
        with mock.patch.dict(os.environ, _TRACES_ENDPOINT):
            otel_export.install_trace_export("run-1")
        provider = trace.get_tracer_provider()
        with trace.get_tracer("test").start_as_current_span("campaign"):
            pass

        err = io.StringIO()
        started = time.monotonic()
        with contextlib.redirect_stderr(err):
            self.assertFalse(otel_export.shutdown_trace_export(timeout_seconds=0.2))
        self.assertLess(time.monotonic() - started, 5)
        self.assertIn("did not finish within 0.2s", err.getvalue())

        # The SDK's exit hook runs the same shutdown again; it must return at
        # once rather than wait on the hung export a second time.
        started = time.monotonic()
        provider.shutdown()
        self.assertLess(time.monotonic() - started, 1)


class WiringTest(unittest.TestCase):
    def test_pipeline_installs_export_before_building_the_runner(self):
        import main as M

        tree = ast.parse(textwrap.dedent(inspect.getsource(M.pipeline)))
        installs, runners = [], []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                if name == "install_trace_export":
                    installs.append(node)
                elif name == "Runner":
                    runners.append(node.lineno)
        self.assertEqual(len(installs), 1, "pipeline() no longer installs the trace export hook")
        self.assertEqual([a.id for a in installs[0].args if isinstance(a, ast.Name)], ["run_id"])
        self.assertLess(installs[0].lineno, min(runners),
                        "the first Runner is built before a provider exists for its spans")

    def test_launch_flushes_after_the_spend_report_however_the_run_ends(self):
        from scripts import launch

        for outcome, expected_code in ((0, 0), (KeyboardInterrupt(), 130)):
            order = []
            run_launch = mock.Mock(side_effect=outcome) if isinstance(outcome, BaseException) \
                else mock.Mock(return_value=outcome)
            with self.subTest(outcome=outcome), \
                    mock.patch.object(sys, "argv", ["launch.py", "repo"]), \
                    mock.patch.dict(os.environ, {"MANTIS_INVOCATION_DIR": ""}), \
                    mock.patch.object(launch, "run_launch", run_launch), \
                    mock.patch("main.write_spend_report", lambda *a: order.append("spend")), \
                    mock.patch.object(otel_export, "shutdown_trace_export", lambda: order.append("otel")), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(launch.main(), expected_code)
            self.assertEqual(order, ["spend", "otel"])


class ModelCallSpanTest(_OTelTestCase):
  """Direct model calls (planner/consolidator/graph_loader) emit spans."""

  def _install(self) -> InMemorySpanExporter:
    exporter = InMemorySpanExporter()
    self._replace_adk_exporters(exporter, delay_millis=10)
    with mock.patch.dict(os.environ, _TRACES_ENDPOINT):
      self.assertTrue(otel_export.install_trace_export('run-1'))
    return exporter

  def _flush(self, exporter: InMemorySpanExporter):
    otel_export.shutdown_trace_export()
    return exporter.get_finished_spans()

  def test_usage_recorded_without_content(self) -> None:
    exporter = self._install()
    usage = types.GenerateContentResponseUsageMetadata(
        prompt_token_count=11,
        candidates_token_count=7,
        thoughts_token_count=3,
        cached_content_token_count=5,
    )
    with mock.patch.dict(os.environ, _TRACES_ENDPOINT):
      with otel_export.model_call_span(
          stage='planner', model='test-model'
      ) as recorder:
        recorder.record_usage(usage)
    spans = self._flush(exporter)
    self.assertEqual(len(spans), 1)
    span = spans[0]
    self.assertEqual(span.name, 'generate_content test-model')
    attrs = dict(span.attributes or {})
    self.assertEqual(attrs.get('gen_ai.operation.name'), 'generate_content')
    self.assertEqual(attrs.get('gen_ai.request.model'), 'test-model')
    self.assertEqual(attrs.get('mantis.stage'), 'planner')
    self.assertEqual(attrs.get('gen_ai.usage.input_tokens'), 11)
    # candidates_token_count only: thoughts are already included upstream.
    self.assertEqual(attrs.get('gen_ai.usage.output_tokens'), 7)
    self.assertEqual(attrs.get('gen_ai.usage.reasoning_tokens'), 3)
    self.assertEqual(attrs.get('gen_ai.usage.cache_read_input_tokens'), 5)
    for key, value in attrs.items():
      self.assertNotIn(_SECRET, str(value), key)
      self.assertNotIn('prompt', key)
      self.assertNotIn('content', key.replace('cache_read_input_tokens', ''))

  def test_exception_marks_error_and_reraises(self) -> None:
    exporter = self._install()
    with mock.patch.dict(os.environ, _TRACES_ENDPOINT):
      with self.assertRaises(ValueError):
        with otel_export.model_call_span(stage='consolidator', model='m'):
          raise ValueError('boom-secret-detail')
    spans = self._flush(exporter)
    self.assertEqual(len(spans), 1)
    span = spans[0]
    self.assertEqual(span.status.status_code.name, 'ERROR')
    attrs = dict(span.attributes or {})
    self.assertEqual(attrs.get('error.type'), 'ValueError')
    for value in attrs.values():
      self.assertNotIn('boom-secret-detail', str(value))

  def test_cancelled_ends_without_error(self) -> None:
    exporter = self._install()
    with mock.patch.dict(os.environ, _TRACES_ENDPOINT):
      with self.assertRaises(asyncio.CancelledError):
        with otel_export.model_call_span(stage='calibrator', model='m'):
          raise asyncio.CancelledError()
    spans = self._flush(exporter)
    self.assertEqual(len(spans), 1)
    self.assertNotEqual(spans[0].status.status_code.name, 'ERROR')

  def test_noop_when_export_off(self) -> None:
    # setUp popped the endpoint vars: span is a no-op recorder.
    self.assertFalse(otel_export.trace_export_requested())
    with otel_export.model_call_span(stage='handoff', model='m') as recorder:
      recorder.record_usage(types.GenerateContentResponseUsageMetadata(prompt_token_count=1))
      recorder.record_usage(object())


if __name__ == "__main__":
    unittest.main()
