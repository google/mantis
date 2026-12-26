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

"""Opt-in export of ADK's OpenTelemetry spans to an OTLP collector.

ADK already opens spans for agent, LLM and tool calls, but Mantis builds its
own Runner and never installs a tracer provider, so those spans go to the
OpenTelemetry no-op provider. This module installs ADK's own providers only
when the operator points Mantis at a collector through the standard
OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT variable.
With neither set, every function here returns without importing OpenTelemetry
or opening a connection, and the RunConfig is exactly what it was before.

Prompts and responses carry target source code, candidate findings and
sometimes secrets, so while export is on, message content stays out of spans
unless the operator has explicitly asked ADK to capture it.
"""

from __future__ import annotations

import asyncio
import contextlib

import os
import sys
import threading
import time
from typing import Any, Iterator

_ENDPOINT_VARS = ("OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")

SERVICE_NAME = "mantis"
RUN_ID_ATTRIBUTE = "mantis.run_id"

# Bound on the flush at exit. A reachable collector answers in well under a
# second; an unreachable one would otherwise hold the process for the batch
# processor's 30s join on top of the exporter's own request timeout.
SHUTDOWN_TIMEOUT_SECONDS = 5.0

# Providers this module installed, flushed and cleared by shutdown_trace_export.
# The OpenTelemetry globals are set-once per process, so the --parallel workers
# and any later campaign all report through the provider installed first.
_installed_providers: list[Any] = []


def trace_export_requested() -> bool:
    """Whether the operator set an OTLP endpoint that carries traces."""
    return any(os.environ.get(name, "").strip() for name in _ENDPOINT_VARS)


def _content_opted_in() -> bool:
    """Whether the operator explicitly asked ADK to put message content in telemetry.

    ADK reads two variables. ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS governs the
    spans of its legacy telemetry schema (ADK_TELEMETRY_SCHEMA_VERSION_OPT_IN=1)
    and defaults to on, so only an explicit, non-false value counts as asking
    for content. OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT governs the
    default schema and defaults to no content; ADK's own TelemetryConfig parses
    it below, so that its legacy "true" spelling and invalid values are read
    exactly as ADK reads them.
    """
    from google.adk.telemetry.context import (
        ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS,
        ContentCapturingMode,
        TelemetryConfig,
    )

    legacy = os.environ.get(ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS, "").strip().lower()
    if legacy and legacy not in ("0", "false"):
        return True
    return TelemetryConfig().resolved_content_capturing_mode is not ContentCapturingMode.NO_CONTENT


def run_config_telemetry() -> Any:
    """The `telemetry` value for a campaign's RunConfig.

    None, ADK's own default, unless trace export is on. While it is on, returns
    a config that keeps prompts, responses, tool arguments and tool results out
    of every span and log record. ADK's default schema already leaves them out,
    but its legacy schema writes them onto its spans unless told otherwise, and
    this config covers both. An operator who opted in to content gets None back,
    so ADK's own reading of their variables decides. Setting only
    OTEL_INSTRUMENTATION_GENAI_CAPTURE_MESSAGE_CONTENT to NO_CONTENT is not
    enough to turn content off on the legacy spans, which is why that case
    still gets the explicit config.
    """
    if not trace_export_requested() or _content_opted_in():
        return None
    from google.adk.telemetry.context import ContentCapturingMode, TelemetryConfig

    return TelemetryConfig(capture_message_content=ContentCapturingMode.NO_CONTENT)


def install_trace_export(run_id: str) -> bool:
    """Installs ADK's OTLP providers when export is requested.

    Returns True when this call installed at least one provider. The resource
    names the service "mantis" and carries the run ID, so traces line up with
    spend.json and the campaign_spend rows; OTEL_SERVICE_NAME and
    OTEL_RESOURCE_ATTRIBUTES still take precedence.
    """
    if not trace_export_requested():
        return False

    from google.adk.telemetry._schema_version import SCHEMA_VERSION_LEGACY, resolve_schema_version
    from google.adk.telemetry.setup import maybe_set_otel_providers
    from opentelemetry import _logs, metrics, trace
    from opentelemetry.sdk.resources import OTELResourceDetector, Resource

    # A provider that is already set, whether this module installed it on an
    # earlier call or the operator did before Mantis ran (opentelemetry-
    # instrument, a wrapper script), stays in place. ADK would only warn and
    # keep it, so the existing pipeline is left alone entirely.
    if not isinstance(trace.get_tracer_provider(), trace.ProxyTracerProvider):
        return False

    getters = (trace.get_tracer_provider, metrics.get_meter_provider, _logs.get_logger_provider)
    before = [get() for get in getters]
    resource = Resource.create({"service.name": SERVICE_NAME, RUN_ID_ATTRIBUTE: run_id}).merge(
        OTELResourceDetector().detect()
    )
    maybe_set_otel_providers(otel_resource=resource)
    # The generic endpoint also gets ADK a meter and a logger provider. Each
    # one that changed is recorded so all of them are flushed at exit; when the
    # exporter package is missing ADK installs nothing and nothing is recorded.
    for get, previous in zip(getters, before):
        current = get()
        if current is not previous:
            _installed_providers.append(current)

    telemetry = run_config_telemetry()
    # ADK_TELEMETRY_IGNORE_RUN_CONFIG makes ADK read only its environment. Under
    # the legacy span schema that turns content back on, since
    # ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS defaults to on; the default schema
    # follows the OpenTelemetry variable, which already resolved to no content.
    if (
        telemetry is not None
        and telemetry.should_add_content_to_legacy_spans
        and resolve_schema_version() == SCHEMA_VERSION_LEGACY
    ):
        print(
            "Warning: ADK_TELEMETRY_IGNORE_RUN_CONFIG is set, so ADK ignores the request to "
            "keep message content out of exported spans. Set "
            "ADK_CAPTURE_MESSAGE_CONTENT_IN_SPANS=false to keep target code out of them.",
            file=sys.stderr,
        )
    return bool(_installed_providers)


def _shutdown_provider(provider: Any) -> None:
    try:
        provider.shutdown()
    except Exception as exc:
        print(f"Warning: OpenTelemetry shutdown failed: {exc}", file=sys.stderr)


def shutdown_trace_export(timeout_seconds: float = SHUTDOWN_TIMEOUT_SECONDS) -> bool:
    """Flushes and shuts down the providers install_trace_export installed.

    Shutting a provider down exports what its batch processor still holds, but
    the SDK waits up to 30 seconds for that, so each shutdown runs on a daemon
    thread and the exit path waits at most `timeout_seconds` in total. A
    shutdown that outlives the bound is abandoned with a one-line warning; the
    SDK's own exit hook then finds its processors already shut down and returns
    at once. Calling this again, or with nothing installed, does nothing.
    Returns False only when the bound was hit.
    """
    providers = list(_installed_providers)
    _installed_providers.clear()
    if not providers:
        return True
    deadline = time.monotonic() + timeout_seconds
    threads = [
        threading.Thread(target=_shutdown_provider, args=(provider,), name="mantis-otel-shutdown", daemon=True)
        for provider in providers
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(max(0.0, deadline - time.monotonic()))
    if any(thread.is_alive() for thread in threads):
        print(
            f"Warning: OpenTelemetry export did not finish within {timeout_seconds:g}s; "
            "spans not yet sent to the collector were dropped.",
            file=sys.stderr,
        )
        return False
    return True


class _ModelCallSpanRecorder:
    """Records token-usage attributes on a model-call span.

    A recorder wrapping `None` is a no-op (export off); recording never raises
    into the caller's model-call path.
    """

    __slots__ = ("_span",)

    def __init__(self, span: Any) -> None:
        self._span = span

    def record_usage(self, usage: Any) -> None:
        """Sets `gen_ai.usage.*` attributes from a response usage object."""
        span = self._span
        if span is None or usage is None:
            return
        try:
            for attr, field in (
                ("gen_ai.usage.input_tokens", "prompt_token_count"),
                ("gen_ai.usage.output_tokens", "candidates_token_count"),
                ("gen_ai.usage.reasoning.output_tokens", "thoughts_token_count"),
                ("gen_ai.usage.cache_read.input_tokens",
                 "cached_content_token_count"),
            ):
                value = getattr(usage, field, None)
                if value is not None:
                    span.set_attribute(attr, int(value))
        except Exception:  # Telemetry must never break the model call.
            pass


@contextlib.contextmanager
def model_call_span(
    stage: str, model: str
) -> Iterator[_ModelCallSpanRecorder]:
    """Span for one direct `generate_content_async` call (issue #91).

    Stages: `planner`, `replanner`, `consolidator`, `handoff`, `calibrator`.
    Emits a `generate_content {model}` span carrying only `gen_ai.*` usage
    attributes and `mantis.stage` — never prompt/response content. Output
    tokens come from `candidates_token_count` alone (on LiteLLM that count
    already includes reasoning tokens). A raised exception marks the span
    ERROR with `error.type` and re-raises; cancellation ends the span without
    an error status. Exception recording and status-on-exception stay off so
    the raw exception message and stacktrace never land in the span. When
    trace export is not requested (or OpenTelemetry is unavailable) the
    yielded recorder is a no-op.
    """
    if not trace_export_requested():
        yield _ModelCallSpanRecorder(None)
        return
    try:
        from opentelemetry import trace
        from opentelemetry.trace import Status, StatusCode
    except ImportError:
        yield _ModelCallSpanRecorder(None)
        return
    tracer = trace.get_tracer(SERVICE_NAME)
    with tracer.start_as_current_span(
        f"generate_content {model}",
        record_exception=False,
        set_status_on_exception=False,
    ) as span:
        span.set_attribute("gen_ai.operation.name", "generate_content")
        span.set_attribute("gen_ai.request.model", model)
        span.set_attribute("mantis.stage", stage)
        try:
            yield _ModelCallSpanRecorder(span)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            span.set_attribute("error.type", type(exc).__name__)
            span.set_status(Status(StatusCode.ERROR))
            raise
