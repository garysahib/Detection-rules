"""Guardrails for the initial Falcon normalization contract and sample rule."""
import json
import pathlib
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]


class FalconContractTests(unittest.TestCase):
    def test_pipeline_is_valid_and_non_destructive(self):
        pipeline = json.loads((ROOT / "pipelines/elastic/crowdstrike-falcon-normalize-v1.json").read_text())
        processors = pipeline["processors"]
        self.assertTrue(any("script" in p for p in processors))
        self.assertTrue(any("date" in p for p in processors))
        self.assertFalse(any("drop" in p for p in processors))
        script = next(p["script"]["source"] for p in processors if "script" in p)
        for expected in ("ComputerName", "CommandLine", "SHA256String", "event.severity"):
            self.assertIn(expected, script)

    def test_fixture_contains_expected_classic_envelope(self):
        fixture = json.loads((ROOT / "tests/fixtures/falcon/detection-summary-event.json").read_text())
        self.assertEqual(fixture["crowdstrike"]["metadata"]["eventType"], "DetectionSummaryEvent")
        event = fixture["crowdstrike"]["event"]
        self.assertIn("CommandLine", event)
        self.assertIn("ComputerName", event)

    def test_sample_sigma_rule_declares_process_creation_requirements(self):
        rule = yaml.safe_load((ROOT / "endpoint/windows/process_creation/suspicious_powershell_encoded_command.yml").read_text())
        self.assertEqual(rule["logsource"], {"category": "process_creation", "product": "windows"})
        self.assertEqual(rule["detection"]["condition"], "selection_image and selection_encoded")
        self.assertIn("process.command_line|contains", rule["detection"]["selection_encoded"])


if __name__ == "__main__":
    unittest.main()
