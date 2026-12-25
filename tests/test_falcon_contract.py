"""Guardrails for the OCSF-to-ECS Falcon telemetry contract."""
import json
import pathlib
import unittest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]


class FalconContractTests(unittest.TestCase):
    def test_pipeline_is_valid_and_non_destructive(self):
        pipeline = json.loads((ROOT / "pipelines/elastic/ocsf-to-ecs-normalize-v1.json").read_text())
        processors = pipeline["processors"]
        self.assertTrue(any("script" in p for p in processors))
        self.assertFalse(any("drop" in p for p in processors))
        script = next(p["script"]["source"] for p in processors if "script" in p)
        for expected in ("class_uid == 1007", "cmd_line", "command_line", "device.hostname", "parent_process"):
            self.assertIn(expected, script)

    def test_fixture_is_ocsf_process_activity_launch(self):
        fixture = json.loads((ROOT / "tests/fixtures/falcon/ocsf-process-activity-launch.json").read_text())
        self.assertEqual(fixture["class_uid"], 1007)
        self.assertEqual(fixture["category_uid"], 1)
        self.assertEqual(fixture["activity_id"], 1)
        self.assertEqual(fixture["type_uid"], 100701)
        self.assertEqual(fixture["process"]["name"], "powershell.exe")
        self.assertIn("-EncodedCommand", fixture["process"]["cmd_line"])
        self.assertIn("metadata", fixture)

    def test_sample_sigma_rule_declares_ecs_process_creation_requirements(self):
        rule = yaml.safe_load((ROOT / "endpoint/windows/process_creation/suspicious_powershell_encoded_command.yml").read_text())
        self.assertEqual(rule["logsource"], {"category": "process_creation", "product": "windows"})
        self.assertEqual(rule["detection"]["condition"], "selection_image and selection_encoded")
        self.assertIn("process.command_line|contains", rule["detection"]["selection_encoded"])


if __name__ == "__main__":
    unittest.main()
