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

"""Internal modules and shared result types for `proxy/scripts/audit_verus.py`."""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["AuditInputError", "Violation"]


@dataclass(frozen=True)
class Violation:
    path: str
    line: int
    reason: str

    def format(self) -> str:
        return f"FAIL: {self.path}:{self.line}: {self.reason}"


class AuditInputError(RuntimeError):
    """Raised on missing required files, malformed TOML/JSON, or cargo errors."""
