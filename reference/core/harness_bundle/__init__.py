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

"""Host-side import, diff validation, and isolated replay for guest bundles.

Implements the strict 8-field allowlist import (``insert_only=True``,
``TIER_INTENT`` claim filtering, egress scrubbing, citation checks) and
zero-LLM-token S1/S2 replay (``match-ADK-with-label``) with atomic source-status
guards and fresh, artifact-free ``RunContext`` instances (``db_path=""``,
``run_id=""``).
"""

from __future__ import annotations

from core.harness_bundle.diff import validate_patch_diff_headers
from core.harness_bundle.importer import import_bundle
from core.harness_bundle.models import (
    ALLOWED_FINDING_FIELDS,
    BundleImportReport,
    BundleValidationError,
    EVIDENCE_ORIGIN_GUEST_POC,
    ImportedFinding,
    ReplayRecord,
    S1_ALLOWED_FROM_STATUSES,
    write_bundle_import_report,
)
from core.harness_bundle.replay import is_clean_replay_result, replay_bundle

__all__ = [
    "ALLOWED_FINDING_FIELDS",
    "BundleImportReport",
    "BundleValidationError",
    "EVIDENCE_ORIGIN_GUEST_POC",
    "ImportedFinding",
    "ReplayRecord",
    "S1_ALLOWED_FROM_STATUSES",
    "import_bundle",
    "is_clean_replay_result",
    "replay_bundle",
    "validate_patch_diff_headers",
    "write_bundle_import_report",
]
