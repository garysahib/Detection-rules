import json
import unittest
from scripts.validate_ocsf_contract import FIXTURE, validate


class OcsfContractTests(unittest.TestCase):
    def setUp(self):
        self.event = json.loads(FIXTURE.read_text(encoding="utf-8"))

    def test_synthetic_process_activity_fixture_passes(self):
        validate(self.event)

    def test_rejects_unknown_schema_version(self):
        self.event["metadata"]["version"] = "latest"
        with self.assertRaisesRegex(ValueError, "metadata.version"):
            validate(self.event)

    def test_rejects_inconsistent_type_uid(self):
        self.event["type_uid"] = 999999
        with self.assertRaisesRegex(ValueError, "type_uid"):
            validate(self.event)

    def test_rejects_missing_process_name(self):
        del self.event["process"]["name"]
        with self.assertRaisesRegex(ValueError, "process.name"):
            validate(self.event)


if __name__ == "__main__":
    unittest.main()
