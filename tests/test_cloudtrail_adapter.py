import json
import unittest

import yaml

from scripts.validate_telemetry_contracts import ROOT, OCSF_LOCK, validate_adapter, validate_fixture_manifest


class CloudTrailAdapterTests(unittest.TestCase):
    def test_adapter_manifest_obeys_source_contract(self):
        validate_adapter(ROOT / "sources/aws-cloudtrail/adapter.yaml")

    def test_cloudtrail_fixture_manifest_passes(self):
        lock = yaml.safe_load(OCSF_LOCK.read_text(encoding="utf-8"))
        validate_fixture_manifest(ROOT / "tests/fixtures/aws-cloudtrail/manifest.yaml", lock)

    def test_raw_and_normalized_fixtures_preserve_event_identity_and_operation(self):
        raw = json.loads((ROOT / "tests/fixtures/aws-cloudtrail/cloudtrail-management-event.json").read_text())
        normalized = json.loads((ROOT / "tests/fixtures/aws-cloudtrail/ocsf-api-activity.json").read_text())
        self.assertEqual(raw["eventID"], normalized["metadata"]["uid"])
        self.assertEqual(raw["eventName"], normalized["api"]["operation"])
        self.assertEqual(raw["eventSource"], normalized["api"]["service"]["name"])
        self.assertEqual(raw["sourceIPAddress"], normalized["src_endpoint"]["ip"])
        self.assertEqual(raw["userIdentity"]["principalId"], normalized["actor"]["user"]["uid"])
        self.assertEqual(raw["requestParameters"], normalized["unmapped"]["cloudtrail"]["requestParameters"])
        self.assertEqual(normalized["class_uid"], 6003)


if __name__ == "__main__":
    unittest.main()
