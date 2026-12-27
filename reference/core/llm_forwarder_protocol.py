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

"""Wire framing, response-header parsing, stream I/O, and error log for `fwd_uds`."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from pathlib import Path
import stat
import struct
from typing import Any, AsyncIterator, Iterable, Optional

import httpx

from core.config import _STREAM_CLOSE_TIMEOUT_SECONDS
from core.llm_gateway import SecretScrubber, strip_terminal_control

FWD_VERSION: int = 1
FLAG_IS_RETRY: int = 0x01
TAG_HEAD: int = 1
TAG_CHUNK: int = 2
TAG_END: int = 3
TAG_ERR: int = 4
CT_OTHER: int = 0
CT_SSE: int = 1
CT_JSON: int = 2
RETRY_AFTER_ABSENT: int = 0xFFFF_FFFF
MAX_RETRY_AFTER_SECS: int = 300
ERR_PRE_SEND_AUTH_FAIL: int = 1
ERR_TIMEOUT: int = 2
ERR_TRANSPORT: int = 3
ERR_DEADLINE: int = 4
ERR_INTERNAL: int = 5
MAX_APPROVED_BODY_BYTES: int = 18 * 1024 * 1024
MAX_FWD_CHUNK_BYTES: int = 64 * 1024
MAX_IN_FLIGHT: int = 8
MAX_ERROR_LOG_ENTRIES: int = 256
MAX_ERROR_LOG_BYTES: int = 1024 * 1024
MAX_ERROR_BODY_SNIPPET_BYTES: int = 512
MAX_ERROR_BODY_READ_BYTES: int = 8192

MAX_EST_TOKENS = 1_000_000_000
REQ_HDR = struct.Struct("!BHBQI")
HEAD_PAYLOAD = struct.Struct("!HBI")
_FRAME_HDR = struct.Struct("!BI")
_ERR_PAYLOAD = struct.Struct("!B")
_OMITTED_TRUNCATED_BODY = "[OMITTED_TRUNCATED_BODY]"


def is_identity_content_encoding(headers: httpx.Headers) -> bool:
    """Returns True iff every non-empty Content-Encoding header is `identity`."""
    for raw in headers.get_list("content-encoding"):
        stripped = raw.strip()
        if not stripped:
            continue
        if not stripped.isascii() or stripped.lower() != "identity":
            return False
    return True


def parse_ct_kind(value: Optional[str]) -> int:
    """Maps an HTTP Content-Type header to a `fwd_uds` `CT_*` tag."""
    if not value:
        return CT_OTHER
    media = value.split(";", 1)[0].strip()
    if not media.isascii():
        return CT_OTHER
    lowered = media.lower()
    if lowered == "text/event-stream":
        return CT_SSE
    if lowered == "application/json":
        return CT_JSON
    return CT_OTHER


def parse_retry_after(status: int, value: Optional[str]) -> int:
    """Parses and clamps integer `Retry-After` seconds for 429/503 responses."""
    if status not in (429, 503) or not value:
        return RETRY_AFTER_ABSENT
    raw = value.strip()
    if not raw or not (raw.isascii() and raw.isdigit()):
        return RETRY_AFTER_ABSENT
    stripped = raw.lstrip("0") or "0"
    if len(stripped) > 3:
        return MAX_RETRY_AFTER_SECS
    return min(int(stripped), MAX_RETRY_AFTER_SECS)


async def send_frame(writer: asyncio.StreamWriter, tag: int, payload: bytes) -> None:
    writer.write(_FRAME_HDR.pack(tag, len(payload)) + payload)
    await writer.drain()


async def send_err_best_effort(writer: asyncio.StreamWriter, code: int) -> None:
    with contextlib.suppress(Exception):
        await asyncio.wait_for(
            send_frame(writer, TAG_ERR, _ERR_PAYLOAD.pack(code)),
            timeout=_STREAM_CLOSE_TIMEOUT_SECONDS,
        )


async def close_writer(writer: asyncio.StreamWriter) -> None:
    with contextlib.suppress(Exception):
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), timeout=_STREAM_CLOSE_TIMEOUT_SECONDS)


async def close_stream_cm(stream_cm: Any) -> None:
    with contextlib.suppress(Exception):
        await asyncio.wait_for(
            stream_cm.__aexit__(None, None, None),
            timeout=_STREAM_CLOSE_TIMEOUT_SECONDS,
        )


async def aiter_raw_body(resp: httpx.Response) -> AsyncIterator[bytes]:
    """Yields raw response chunks without invoking httpx content decoders.

    Uses `aiter_raw(chunk_size=None)` so `httpx`'s `ByteChunker` neither
    coalesces small SSE events up to 64 KiB nor makes an extra `BytesIO` copy
    (`httpcore` already caps each raw HTTP/1.1 read at 64 KiB). Pre-loaded
    responses (e.g. `httpx.Response(content=...)` from `MockTransport`) have
    `is_stream_consumed=True` and yield their already-buffered `resp.content`.
    """
    if resp.is_stream_consumed:
        data = resp.content
        if data:
            yield data
        return
    async for chunk in resp.aiter_raw(chunk_size=None):
        yield chunk


async def read_error_snippet(resp: httpx.Response) -> tuple[bytes, bool]:
    """Reads an entire non-200 body if <= MAX_ERROR_BODY_READ_BYTES.

    Returns `(b"", True)` immediately once the body exceeds the read cap so a
    credential straddling the boundary is never truncated before redaction;
    callers redact the full buffer before capping output to
    `MAX_ERROR_BODY_SNIPPET_BYTES`.
    """
    if not is_identity_content_encoding(resp.headers):
        return b"", True
    buf = bytearray()
    async with asyncio.timeout(_STREAM_CLOSE_TIMEOUT_SECONDS):
        async for chunk in aiter_raw_body(resp):
            if not chunk:
                continue
            if len(buf) + len(chunk) > MAX_ERROR_BODY_READ_BYTES:
                return b"", True
            buf.extend(chunk)
    return bytes(buf), False


def consume_task_exception(task: asyncio.Task[Any]) -> None:
    if task.done() and not task.cancelled():
        with contextlib.suppress(BaseException):
            task.exception()


class UpstreamErrorLog:
    """Bounded, credential-scrubbed, `O_NOFOLLOW` JSONL writer for upstream errors."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)
        self._entries = 0
        self._bytes = 0

    @property
    def entries(self) -> int:
        return self._entries

    def record(
        self,
        *,
        route_id: int,
        model: str,
        status: int,
        snippet: bytes,
        candidate_secrets: Iterable[Optional[str]],
        clipped: bool = False,
    ) -> None:
        if self._entries >= MAX_ERROR_LOG_ENTRIES:
            return
        secrets = sorted(
            {s for s in candidate_secrets if s},
            key=len,
            reverse=True,
        )
        # Redact the full unclipped snippet (including the credential actually
        # sent on this attempt) before applying the output byte cap.
        raw_text = "" if clipped else snippet.decode("utf-8", errors="replace")
        for secret in secrets:
            raw_text = raw_text.replace(secret, "[REDACTED_CREDENTIAL]")
        scrubbed = strip_terminal_control(SecretScrubber.scrub(raw_text))
        for secret in secrets:
            scrubbed = scrubbed.replace(secret, "[REDACTED_CREDENTIAL]")
        if clipped:
            body = _OMITTED_TRUNCATED_BODY
        else:
            body = (
                scrubbed.encode("utf-8")[:MAX_ERROR_BODY_SNIPPET_BYTES]
                .decode("utf-8", errors="ignore")
            )
        record = {
            "route_id": route_id,
            "model": model,
            "status": status,
            "body": body,
        }
        line = (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode("utf-8")
        if self._bytes + len(line) > MAX_ERROR_LOG_BYTES:
            return
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            fd = os.open(self._path, flags, 0o600)
        except OSError:
            return
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return
            if stat.S_IMODE(st.st_mode) & 0o177:
                os.fchmod(fd, 0o600)
            if st.st_size + len(line) > MAX_ERROR_LOG_BYTES:
                self._bytes = max(self._bytes, st.st_size)
                return
            view = memoryview(line)
            written = 0
            while written < len(line):
                n = os.write(fd, view[written:])
                if n <= 0:
                    return
                written += n
            self._entries += 1
            self._bytes = max(self._bytes, st.st_size) + len(line)
        except OSError:
            return
        finally:
            with contextlib.suppress(OSError):
                os.close(fd)
