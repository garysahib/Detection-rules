import json
import pathlib
import unittest

import yaml

from scripts.run_behavioral_detection import run_detector, load_jsonl

ROOT = pathlib.Path(__file__).resolve().parents[1]


class CommandFrequencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = yaml.safe_load((ROOT / "behavioral/detectors/endpoint/linux/command_frequency/detector.yaml").read_text())
        cls.training = load_jsonl(ROOT / "tests/behavioral/fixtures/command-frequency-training.jsonl")
        cls.evaluation = load_jsonl(ROOT / "tests/behavioral/fixtures/command-frequency-evaluation.jsonl")

    def test_new_command_and_watchlist_emit_without_raw_arguments(self):
        findings = run_detector(self.detector, self.training, self.evaluation)
        signals = {(item["entity"]["executable"], item["signal"]) for item in findings}
        self.assertIn(("nmap", "new_command"), signals)
        self.assertIn(("nc", "watchlist_match"), signals)
        self.assertTrue(all("command_line" not in json.dumps(item) for item in findings))
        self.assertTrue(all("4444" not in json.dumps(item) for item in findings))

    def test_cold_start_suppresses_new_command_but_not_watchlist(self):
        findings = run_detector(self.detector, self.training[:5], self.evaluation)
        signals = {item["signal"] for item in findings}
        self.assertNotIn("new_command", signals)
        self.assertIn("watchlist_match", signals)

    def test_training_data_does_not_include_evaluation_events(self):
        findings = run_detector(self.detector, self.training, self.evaluation)
        nmap = [item for item in findings if item["entity"]["executable"] == "nmap"]
        self.assertEqual(1, len(nmap))
        self.assertEqual(0, nmap[0]["evidence"]["baseline_count"])

    def test_invalid_event_fails_closed(self):
        with self.assertRaises(ValueError):
            run_detector(self.detector, [{}], self.evaluation)


if __name__ == "__main__":
    unittest.main()
