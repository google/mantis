#!/bin/sh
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

# Entrypoint for the sandboxed Antigravity SDK guest adapter (contract v1).
# Installed at /opt/mantis/run-harness (0:0, 0555) and invoked as uid 1000.
set -eu

exec /opt/mantis/venv/bin/python -I /opt/mantis/guest_runner.py
