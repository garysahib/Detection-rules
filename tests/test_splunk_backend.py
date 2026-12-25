import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


class SplunkBackendTests(unittest.TestCase):
    def test_ocsf_to_cim_mapping_contract(self):
        path = ROOT / "splunk/cim/ocsf-process-activity.yaml"
        mapping = yaml.safe_load(path.read_text(encoding="utf-8"))
        self.assertEqual(mapping["source_contract"]["name"], "OCSF")
        self.assertEqual(mapping["source_contract"]["version"], "1.1.0")
        self.assertEqual(mapping["source_contract"]["class_uid"], 1007)
        self.assertEqual(mapping["target"]["platform"], "Splunk")
        self.assertEqual(mapping["target"]["model"], "CIM")
        fields = {item["source"]: item["target"] for item in mapping["field_mappings"]}
        self.assertEqual(fields["process.name"], "process_name")
        self.assertEqual(fields["process.cmd_line"], "process")
        self.assertEqual(fields["time"], "_time")
        self.assertTrue(mapping["preservation"]["retain_raw_event"])
        self.assertTrue(mapping["preservation"]["retain_unmapped_fields"])

    def test_spl_example_has_explicit_detection_identity_and_predicate(self):
        path = ROOT / "splunk/spl/suspicious_powershell_encoded_command.spl"
        query = path.read_text(encoding="utf-8").lower()
        self.assertIn("datamodel=processes", query)
        self.assertIn('process_name="powershell.exe"', query)
        self.assertIn("encodedcommand", query)
        self.assertIn("source_rule_id", query)

    def test_backend_docs_do_not_claim_automatic_deployment(self):
        docs = (ROOT / "splunk/README.md").read_text(encoding="utf-8").lower()
        self.assertIn("not a production-ready scheduled alert", docs)
        self.assertIn("no automatic deployment", docs)


if __name__ == "__main__":
    unittest.main()
