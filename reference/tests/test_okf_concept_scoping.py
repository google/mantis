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

"""OKF concept-id scoping regression tests.

record_okf_concept must store explicit concept ids verbatim: a regression
qualified every resourced concept with "@<resource>", mutating direct CRUD
ids and shattering bundle export layout on the "/" in the resource. The
qualification exists to stop same-run multi-file sweeps from evicting each
other's frontmatter-less repo documents under UNIQUE(run_id, concept_id),
and lives at the artifact layer where that collision is minted.
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

_REF_ROOT = str(Path(__file__).resolve().parent.parent)
if _REF_ROOT not in sys.path:
    sys.path.insert(0, _REF_ROOT)

from core.database import (
    export_okf_bundle,
    import_okf_bundle,
    init_db,
    read_okf_concepts,
    record_artifact,
    record_okf_concept,
)


class ExplicitIdStabilityTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mantis_okf_scope_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(os.path.realpath(self._tmp.name))
        self.db = str(self.tmp / "test.db")
        init_db(self.db)

    def test_direct_crud_keeps_explicit_id(self):
        record_okf_concept(
            self.db,
            "run-1",
            {
                "concept_id": "entities/auth",
                "type": "Component Entity",
                "title": "Auth Entity",
                "resource": "src/auth.py",
            },
        )
        rows = read_okf_concepts(self.db, run_id="run-1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["concept_id"], "entities/auth")

    def test_bundle_roundtrip_preserves_id_and_layout(self):
        record_okf_concept(
            self.db,
            "run-1",
            {
                "concept_id": "entities/crypto_vault",
                "type": "Component Entity",
                "title": "Crypto Vault",
                "resource": "src/vault.py",
                "body_markdown": "# Crypto Vault\n",
            },
        )
        bundle = self.tmp / "bundle"
        export_okf_bundle(self.db, str(bundle), run_id="run-1")
        entities = sorted(os.listdir(bundle / "entities"))
        self.assertTrue(
            any(f.startswith("crypto_vault-") and f.endswith(".md") for f in entities),
            entities,
        )
        dst = str(self.tmp / "dst.db")
        init_db(dst)
        self.assertGreater(import_okf_bundle(dst, str(bundle), run_id="run-2"), 0)
        rows = read_okf_concepts(dst, resource="src/vault.py", run_id="run-2")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["title"], "Crypto Vault")
        # Import derives its own id from the bundle filename; the regression
        # pin is that no "@<resource>" qualification leaks into it.
        self.assertNotIn("@", rows[0]["concept_id"])

    def test_a_bundle_round_trip_keeps_ids_and_file_names(self):
        ids = ["Auth Model!", "entities/vault", "workspace/kb/auth.md"]
        for cid in ids:
            record_okf_concept(self.db, "run-0", {"concept_id": cid, "type": "Component Entity",
                                                  "title": "T", "body_markdown": "b"})
        names = []
        for i in range(3):
            bundle = self.tmp / f"bundle-{i}"
            exported = export_okf_bundle(self.db, str(bundle), run_id=f"run-{i}")
            names.append(sorted(os.path.relpath(p, bundle) for p in exported))
            import_okf_bundle(self.db, str(bundle), run_id=f"run-{i + 1}")
            self.assertEqual(sorted(c["concept_id"] for c in read_okf_concepts(self.db, run_id=f"run-{i + 1}")), ids)
        self.assertEqual(names[0], names[1])
        self.assertEqual(names[0], names[2])

    def test_an_id_that_does_not_match_the_file_name_is_ignored(self):
        bundle = self.tmp / "bundle"
        bundle.mkdir()
        (bundle / "note.md").write_text("---\nid: entities/vault\ntitle: T\n---\nb\n", encoding="utf-8")
        import_okf_bundle(self.db, str(bundle), run_id="imp")
        self.assertEqual([c["concept_id"] for c in read_okf_concepts(self.db, run_id="imp")], ["note.md"])


class SweepEvictionProtectionTest(unittest.TestCase):
    """The relocated qualification still prevents same-run row eviction."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mantis_okf_sweep_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(os.path.realpath(self._tmp.name))
        self.db = str(self.tmp / "test.db")
        init_db(self.db)

    def test_single_file_scoped_threat_models_coexist(self):
        for name in ("a.py", "b.py"):
            (self.tmp / name).write_text("x = 1\n")
        # The pipeline records resources jail-relative with the jail as cwd;
        # absolute paths canonicalize to empty and bypass file scoping.
        old_cwd = os.getcwd()
        os.chdir(self.tmp)
        try:
            for scanned in ("a.py", "b.py"):
                record_artifact(
                    self.db,
                    "run-1",
                    "threat_model",
                    "workspace/kb/THREAT_MODEL.md",
                    "# Threat Model\n\nSame default id for every file.\n",
                    metadata={"resource": scanned},
                )
        finally:
            os.chdir(old_cwd)
        rows = read_okf_concepts(self.db, run_id="run-1", include_repo_wide=True)
        ids = sorted(r["concept_id"] for r in rows)
        self.assertEqual(len(rows), 2, ids)
        self.assertTrue(all("@" in i for i in ids), ids)


if __name__ == "__main__":
    unittest.main()
