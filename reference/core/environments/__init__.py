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

from __future__ import annotations

import collections.abc
import importlib
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .base import BaseEnvironment, ProxyEnvironment, get_shared_proxy_environment
    from .gce_env import GceEnvironment
    from .gvisor_env import GvisorEnvironment
    from .microsandbox_env import MicrosandboxEnvironment
    from .remote_env import RemoteTargetEnvironment
    from .static_env import StaticOnlyEnvironment

_ENVIRONMENT_SPECS: dict[str, tuple[str, str]] = {
    "static-only": (".static_env", "StaticOnlyEnvironment"),
    "static": (".static_env", "StaticOnlyEnvironment"),
    "gvisor": (".gvisor_env", "GvisorEnvironment"),
    "microsandbox": (".microsandbox_env", "MicrosandboxEnvironment"),
    "gce": (".gce_env", "GceEnvironment"),
    "remote": (".remote_env", "RemoteTargetEnvironment"),
}

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "BaseEnvironment": (".base", "BaseEnvironment"),
    "ProxyEnvironment": (".base", "ProxyEnvironment"),
    "get_shared_proxy_environment": (".base", "get_shared_proxy_environment"),
    "MicrosandboxEnvironment": (".microsandbox_env", "MicrosandboxEnvironment"),
    "GvisorEnvironment": (".gvisor_env", "GvisorEnvironment"),
    "StaticOnlyEnvironment": (".static_env", "StaticOnlyEnvironment"),
    "GceEnvironment": (".gce_env", "GceEnvironment"),
    "RemoteTargetEnvironment": (".remote_env", "RemoteTargetEnvironment"),
}


class _LazyEnvironmentsMapping(collections.abc.MutableMapping[str, type]):
    """Mutable mapping of sandbox type names to lazily imported backend classes."""

    def __init__(self, specs: dict[str, tuple[str, str]]) -> None:
        self._specs: dict[str, tuple[str, str] | None] = dict(specs)
        self._cache: dict[str, type] = {}

    def __getitem__(self, key: str) -> type:
        if key in self._cache:
            return self._cache[key]
        spec = self._specs.get(key)
        if spec is None:
            raise KeyError(key)
        mod_name, attr_name = spec
        mod = importlib.import_module(mod_name, __name__)
        cls = getattr(mod, attr_name)
        self._cache[key] = cls
        return cls

    def __setitem__(self, key: str, value: type) -> None:
        self._specs.setdefault(key, None)
        self._cache[key] = value

    def __delitem__(self, key: str) -> None:
        if key not in self._specs and key not in self._cache:
            raise KeyError(key)
        self._specs.pop(key, None)
        self._cache.pop(key, None)

    def __iter__(self):
        return iter(self._specs)

    def __len__(self) -> int:
        return len(self._specs)

    def __contains__(self, key: object) -> bool:
        return key in self._specs

    def __repr__(self) -> str:
        return f"{type(self).__name__}({list(self._specs)!r})"


ENVIRONMENTS: collections.abc.MutableMapping[str, type] = _LazyEnvironmentsMapping(_ENVIRONMENT_SPECS)


def __getattr__(name: str):
    spec = _LAZY_EXPORTS.get(name)
    if spec is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod_name, attr_name = spec
    mod = importlib.import_module(mod_name, __name__)
    val = getattr(mod, attr_name)
    globals()[name] = val
    return val


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))


def build_environment(cfg: dict, target_path: str = "") -> "BaseEnvironment":
    """Builds an ADK BaseEnvironment instance according to configuration."""
    kind = cfg.get("type", "static-only")
    if kind not in ENVIRONMENTS:
        raise ValueError(
            f"Unknown sandbox type '{kind}'. Available: {sorted(ENVIRONMENTS)}"
        )
    kwargs = dict(cfg.get("options", {}))
    for k, v in cfg.items():
        if k not in ("type", "options") and v is not None:
            kwargs[k] = v
    if kind != "gce":
        # `configure.py --project/--zone/--subnet` stores these for any sandbox type.
        for k in ("project", "zone", "subnet"):
            kwargs.pop(k, None)
    if kind != "gvisor":
        kwargs.pop("pids_limit", None)
    if kind == "microsandbox" and not str(kwargs.get("image") or "").strip():
        try:
            from .microsandbox_env import find_cached_microsandbox_image

            cached = find_cached_microsandbox_image()
            if cached:
                kwargs["image"] = cached
        except Exception:
            pass
    return ENVIRONMENTS[kind](target_path, **kwargs)


__all__ = [
    "BaseEnvironment",
    "ProxyEnvironment",
    "MicrosandboxEnvironment",
    "GvisorEnvironment",
    "StaticOnlyEnvironment",
    "GceEnvironment",
    "RemoteTargetEnvironment",
    "ENVIRONMENTS",
    "build_environment",
    "get_shared_proxy_environment",
]
