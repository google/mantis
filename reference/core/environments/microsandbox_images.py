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

# Kept free of google-adk and microsandbox imports at module level: configure.py
# loads this before the runtime packages are installed.

import asyncio
import re
from pathlib import Path
from typing import Optional

_PINNED_SANDBOX_BASE_RE = re.compile(
    r"^FROM\s+(python:[0-9][A-Za-z0-9_.-]+@sha256:[0-9a-f]{64})\s*$",
    re.MULTILINE,
)


def _load_microsandbox_fallback_images() -> tuple[str, ...]:
    dockerfile = Path(__file__).resolve().parent.parent.parent / "sandbox" / "Dockerfile"
    try:
        text = dockerfile.read_text(encoding="utf-8")
    except OSError:
        return ()
    m = _PINNED_SANDBOX_BASE_RE.search(text)
    if not m:
        return ()
    base_ref = m.group(1)
    return (
        f"mirror.gcr.io/library/{base_ref}",
        f"docker.io/library/{base_ref}",
    )


MICROSANDBOX_DEFAULT_IMAGE = "mantis-sandbox:latest"
MICROSANDBOX_FALLBACK_IMAGES = _load_microsandbox_fallback_images()

_cached_default_image: Optional[str] = None


def clear_cached_microsandbox_image_cache() -> None:
    """Clears the memoized default microsandbox image probe result (for tests)."""
    global _cached_default_image
    _cached_default_image = None


def find_cached_microsandbox_image(preferred: str = "") -> Optional[str]:
    """Returns the first locally cached guest image usable by the microsandbox tier.

    The runtime boots with PullPolicy.NEVER, so an image missing from the local
    cache means every reproducer campaign fails at first execute. Checks the
    operator's configured image first, then the install.sh-built image, then
    the pinned fallback base images. Memoizes a non-None default probe result
    (`preferred=""`) per process to avoid repeated thread/loop/SQLite probes.
    """
    global _cached_default_image
    pref = str(preferred or "").strip()
    if not pref and _cached_default_image is not None:
        return _cached_default_image

    candidates: list[str] = []
    if pref:
        candidates.append(pref)
    candidates.append(MICROSANDBOX_DEFAULT_IMAGE)
    candidates.extend(MICROSANDBOX_FALLBACK_IMAGES)

    async def _probe() -> Optional[str]:
        from microsandbox import Image, ImageNotFoundError

        for cand in candidates:
            try:
                await Image.get(cand)
                return cand
            except ImageNotFoundError:
                continue
            except Exception:
                # Cache DB unavailable (locked/permissions): treat as no image
                # rather than crashing configuration.
                return None
        return None

    try:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop and loop.is_running():
            import concurrent.futures

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
                result = executor.submit(asyncio.run, _probe()).result()
        else:
            result = asyncio.run(_probe())
    except Exception:
        return None
    if not pref and result:
        _cached_default_image = result
    return result
