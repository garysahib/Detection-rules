import json
import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/aws-cloudtrail/ocsf-cloudtrail-stop-logging.json"
MANIFEST = ROOT / "tests/fixtures/aws-cloudtrail/manifest-stop-logging.yaml"
RULE = ROOT / "cloud/aws/cloudtrail/cloudtrail_logging_disabled_or_trail_deleted.yml"


class CloudTrailDetectionTests(unittest.TestCase):
    def test_synthetic_fixture_matches_detection_prerequisites(self):
        event = json.loads(FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(6003, event["class_uid"])
        self.assertEqual("cloudtrail.amazonaws.com", event["api"]["service"]["name"])
        self.assertEqual("StopLogging", event["api"]["operation"])
        self.assertEqual("1.1.0", event["metadata"]["version"])

    def test_manifest_labels_fixture_and_contract(self):
        manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
        self.assertEqual("synthetic", manifest["fixture"]["kind"])
        self.assertEqual("ocsf", manifest["contract"]["type"])
        self.assertEqual(6003, manifest["contract"]["ocsf_class_uid"])

    def test_rule_is_scoped_to_cloudtrail_logging_controls(self):
        rule = yaml.safe_load(RULE.read_text(encoding="utf-8"))
        selection = rule["detection"]
        self.assertEqual(6003, selection["selection_class"]["class_uid"])
        self.assertEqual("cloudtrail.amazonaws.com", selection["selection_service"]["api.service.name"])
        self.assertEqual(["StopLogging", "DeleteTrail"], selection["selection_operation"]["api.operation"])


if __name__ == "__main__":
    unittest.main()
