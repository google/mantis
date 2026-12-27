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

"""Route validation, pinned Gemini/Vertex URLs, and mTLS checks for `LlmForwarder`."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import os
import re
from types import MappingProxyType
from typing import Literal, Mapping, Optional
import urllib.parse

from core.llm_forwarder_protocol import CT_JSON, CT_SSE

AuthKind = Literal["vertex_adc", "api_key"]
RouteOp = Literal["stream_generate_content", "generate_content"]

OP_INFO: dict[str, tuple[str, str, int]] = {
    "stream_generate_content": (":streamGenerateContent?alt=sse", "text/event-stream", CT_SSE),
    "generate_content": (":generateContent", "application/json", CT_JSON),
}

_USER_AGENT = "mantis-forwarder/1"
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_EXCLUDED_MODELS = frozenset({"gemini-3.1-flash-lite-image"})
_PROJECT_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_LOCATION_RE = re.compile(r"^[a-z][a-z0-9-]{0,62}[a-z0-9]\Z")
_FORBIDDEN_QUERY_PARAMS = frozenset({"key", "access_token"})
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_FORBIDDEN_ROUTE_HEADERS = frozenset({
    "authorization",
    "x-goog-api-key",
    "x-api-key",
    "proxy-authorization",
    "host",
    "content-length",
    "content-encoding",
    "accept-encoding",
    "transfer-encoding",
    "connection",
    "upgrade",
    "expect",
    "te",
    "cookie",
})
_MANAGED_HEADERS = frozenset({"content-type", "accept", "accept-encoding", "user-agent"})


class ForwarderConfigError(ValueError):
    """Raised on invalid route config or unsupported mTLS/ECP environment."""


def has_ctl(value: str) -> bool:
    """Returns True if `value` contains any ASCII control character (C0 or DEL)."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_model(model: str) -> None:
    if (
        not isinstance(model, str)
        or not _MODEL_RE.match(model)
        or ".." in model
        or model in _EXCLUDED_MODELS
    ):
        raise ForwarderConfigError(f"invalid model name: {model!r}")


def _validate_url(url: str) -> None:
    if not isinstance(url, str) or not url.startswith("https://") or has_ctl(url):
        raise ForwarderConfigError("route url must start with https:// and contain no control chars")
    if any(ch.isspace() for ch in url):
        raise ForwarderConfigError("route url must not contain whitespace")
    try:
        parts = urllib.parse.urlsplit(url)
        _ = parts.port
    except ValueError as exc:
        raise ForwarderConfigError("malformed route url") from exc
    if parts.scheme != "https" or not parts.hostname:
        raise ForwarderConfigError("route url must be a valid https:// URL with a host")
    if parts.username is not None or parts.password is not None or parts.fragment:
        raise ForwarderConfigError("route url must not contain userinfo or a fragment")
    if any(
        urllib.parse.unquote_plus(seg.split("=", 1)[0]).lower() in _FORBIDDEN_QUERY_PARAMS
        for seg in re.split(r"[&;]", parts.query)
        if seg
    ):
        raise ForwarderConfigError(
            "route url must not contain a key or access_token query parameter"
        )


@dataclass(frozen=True)
class ForwardRoute:
    route_id: int
    model: str
    op: RouteOp
    url: str  # full pinned https:// URL incl. :streamGenerateContent?alt=sse or :generateContent
    auth_kind: AuthKind
    headers: Mapping[str, str]  # host-only static headers (e.g. X-Vertex-AI-LLM-*); never auth
    read_timeout: float  # seconds (> 0)
    retryable_401: bool  # MUST be True only when auth_kind == "vertex_adc"
    api_key: Optional[str] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if (
            isinstance(self.route_id, bool)
            or not isinstance(self.route_id, int)
            or not (0 <= self.route_id <= 65535)
        ):
            raise ForwarderConfigError("route_id must be an int in 0..=65535")
        _validate_model(self.model)
        if self.op not in OP_INFO:
            raise ForwarderConfigError(f"unsupported route op: {self.op!r}")
        _validate_url(self.url)
        if self.auth_kind not in ("vertex_adc", "api_key"):
            raise ForwarderConfigError(f"unsupported auth_kind: {self.auth_kind!r}")
        if not isinstance(self.retryable_401, bool):
            raise ForwarderConfigError("retryable_401 must be a bool")
        if self.retryable_401 and self.auth_kind != "vertex_adc":
            raise ForwarderConfigError("retryable_401 may be True only when auth_kind == 'vertex_adc'")
        if self.auth_kind == "api_key":
            if not isinstance(self.api_key, str) or not self.api_key or has_ctl(self.api_key):
                raise ForwarderConfigError("api_key is required for auth_kind == 'api_key'")
        elif self.api_key is not None:
            raise ForwarderConfigError("api_key must be None for auth_kind == 'vertex_adc'")
        if (
            isinstance(self.read_timeout, bool)
            or not isinstance(self.read_timeout, (int, float))
            or not math.isfinite(self.read_timeout)
            or self.read_timeout <= 0
        ):
            raise ForwarderConfigError("read_timeout must be a finite positive number")
        if not isinstance(self.headers, Mapping):
            raise ForwarderConfigError("headers must be a mapping")
        copied: dict[str, str] = {}
        seen_lower: set[str] = set()
        for k, v in self.headers.items():
            if not isinstance(k, str) or not k or not isinstance(v, str):
                raise ForwarderConfigError("route headers must map non-empty str to str")
            if has_ctl(k) or has_ctl(v):
                raise ForwarderConfigError("route headers must not contain control chars")
            if not _HEADER_NAME_RE.match(k):
                raise ForwarderConfigError(f"invalid static route header name: {k!r}")
            kl = k.lower()
            if kl in _FORBIDDEN_ROUTE_HEADERS:
                raise ForwarderConfigError(f"forbidden static route header: {k!r}")
            if kl in seen_lower:
                raise ForwarderConfigError(f"duplicate static route header: {k!r}")
            seen_lower.add(kl)
            copied[k] = v
        object.__setattr__(self, "headers", MappingProxyType(copied))


@dataclass(frozen=True)
class ForwarderStats:
    dispatched_attempts: int
    dispatched_est_tokens: int
    auth_failed: bool
    error_log_entries: int


def check_no_mtls_env(env: Optional[Mapping[str, str]] = None) -> None:
    """Raises ForwarderConfigError on GOOGLE_API_USE_MTLS_ENDPOINT=always,
    GOOGLE_API_USE_CLIENT_CERTIFICATE=true, or non-empty GOOGLE_API_CERTIFICATE_CONFIG."""
    src = os.environ if env is None else env
    if (src.get("GOOGLE_API_USE_MTLS_ENDPOINT") or "").strip().lower() == "always":
        raise ForwarderConfigError("GOOGLE_API_USE_MTLS_ENDPOINT=always is not supported")
    if (src.get("GOOGLE_API_USE_CLIENT_CERTIFICATE") or "").strip().lower() == "true":
        raise ForwarderConfigError("GOOGLE_API_USE_CLIENT_CERTIFICATE=true is not supported")
    if src.get("GOOGLE_API_CERTIFICATE_CONFIG"):
        raise ForwarderConfigError("GOOGLE_API_CERTIFICATE_CONFIG is not supported")


def build_gemini_upstream_url(
    *,
    backend: Literal["vertex_adc", "vertex_express", "gemini_api"],
    model: str,
    op: RouteOp,
    project: Optional[str] = None,
    location: Optional[str] = None,
) -> str:
    """Builds the exact pinned https:// URL for Gemini/Vertex backends."""
    _validate_model(model)
    info = OP_INFO.get(op)
    if info is None:
        raise ForwarderConfigError(f"unsupported route op: {op!r}")
    suffix = info[0]
    if backend == "vertex_adc":
        if not isinstance(project, str) or not _PROJECT_RE.match(project):
            raise ForwarderConfigError("invalid or missing Vertex project")
        if not isinstance(location, str) or not _LOCATION_RE.match(location):
            raise ForwarderConfigError("invalid or missing Vertex location")
        if location == "global":
            host = "aiplatform.googleapis.com"
        elif location in ("us", "eu"):
            host = f"aiplatform.{location}.rep.googleapis.com"
        else:
            host = f"{location}-aiplatform.googleapis.com"
        return (
            f"https://{host}/v1beta1/projects/{project}/locations/{location}"
            f"/publishers/google/models/{model}{suffix}"
        )
    if backend == "vertex_express":
        return f"https://aiplatform.googleapis.com/v1beta1/publishers/google/models/{model}{suffix}"
    if backend == "gemini_api":
        return f"https://generativelanguage.googleapis.com/v1beta/models/{model}{suffix}"
    raise ForwarderConfigError(f"unsupported backend: {backend!r}")


def build_request_headers(
    route: ForwardRoute, accept: str, auth_name: str, auth_value: str
) -> dict[str, str]:
    """Builds outbound HTTP/1.1 headers, overriding managed headers and adding auth."""
    headers = {
        k: v
        for k, v in route.headers.items()
        if k.lower() not in _MANAGED_HEADERS
    }
    headers["Content-Type"] = "application/json"
    headers["Accept"] = accept
    headers["Accept-Encoding"] = "identity"
    headers["User-Agent"] = _USER_AGENT
    headers[auth_name] = auth_value
    return headers
