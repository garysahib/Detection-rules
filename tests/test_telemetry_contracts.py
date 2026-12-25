import tempfile
import unittest
from pathlib import Path

import yaml

from scripts.validate_telemetry_contracts import (
    ROOT, OCSF_LOCK, validate_adapter, validate_fixture_manifest
)


class TelemetryContractTests(unittest.TestCase):
    def setUp(self):
        self.lock = yaml.safe_load(OCSF_LOCK.read_text(encoding="utf-8"))
        self.manifest = yaml.safe_load(
            (ROOT / "tests/fixtures/falcon/manifest.yaml").read_text(encoding="utf-8")
        )

    def write_manifest(self, manifest):
        handle = tempfile.NamedTemporaryFile(
            mode="w", suffix=".yaml", dir=ROOT, delete=False, encoding="utf-8"
        )
        yaml.safe_dump(manifest, handle)
        handle.close()
        self.addCleanup(Path(handle.name).unlink, missing_ok=True)
        return Path(handle.name)

    def test_synthetic_ocsf_fixture_manifest_passes(self):
        validate_fixture_manifest(ROOT / "tests/fixtures/falcon/manifest.yaml", self.lock)

    def test_adapter_template_obeys_minimum_contract(self):
        validate_adapter(ROOT / "sources/_template/adapter.yaml")

    def test_unknown_ocsf_version_is_rejected(self):
        self.manifest["contract"]["version"] = "99.0.0"
        with self.assertRaisesRegex(ValueError, "not pinned"):
            validate_fixture_manifest(self.write_manifest(self.manifest), self.lock)

    def test_fixture_path_traversal_is_rejected(self):
        self.manifest["fixture"]["path"] = "../README.md"
        with self.assertRaisesRegex(ValueError, "escapes"):
            validate_fixture_manifest(self.write_manifest(self.manifest), self.lock)

    def test_sanitized_fixture_requires_redaction_evidence(self):
        self.manifest["fixture"]["kind"] = "sanitized-production"
        with self.assertRaisesRegex(ValueError, "redaction and evidence_reference"):
            validate_fixture_manifest(self.write_manifest(self.manifest), self.lock)

    def test_fixture_schema_version_must_match_manifest(self):
        self.manifest["contract"]["version"] = "1.1.0"
        self.manifest["fixture"]["path"] = "tests/fixtures/falcon/manifest.yaml"
        with self.assertRaisesRegex(ValueError, "metadata.version"):
            validate_fixture_manifest(self.write_manifest(self.manifest), self.lock)


if __name__ == "__main__":
    unittest.main()
