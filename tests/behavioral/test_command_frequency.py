import json
import pathlib
import unittest

import jsonschema
import yaml

from scripts.run_behavioral_detection import run_detector, load_jsonl

ROOT = pathlib.Path(__file__).resolve().parents[2]


class CommandFrequencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = yaml.safe_load((ROOT / "behavioral/detectors/endpoint/linux/command_frequency/detector.yaml").read_text())
        cls.training = load_jsonl(ROOT / "tests/behavioral/fixtures/command-frequency-training.jsonl")
        cls.evaluation = load_jsonl(ROOT / "tests/behavioral/fixtures/command-frequency-evaluation.jsonl")
        cls.finding_schema = json.loads((ROOT / "behavioral/schemas/finding.schema.json").read_text())
        cls.detector_schema = json.loads((ROOT / "behavioral/schemas/detector.schema.json").read_text())

    def test_detector_definition_matches_schema(self):
        jsonschema.validate(self.detector, self.detector_schema)

    def test_new_command_and_watchlist_emit_without_raw_arguments(self):
        findings = run_detector(self.detector, self.training, self.evaluation)
        signals = {(item["entity"]["executable"], item["signal"]) for item in findings}
        self.assertIn(("nmap", "new_command"), signals)
        self.assertIn(("nc", "watchlist_match"), signals)
        for finding in findings:
            jsonschema.validate(finding, self.finding_schema)
            self.assertNotIn("command_line", json.dumps(finding))
            self.assertNotIn("4444", json.dumps(finding))

    def test_frequency_spike_uses_training_share_and_minimum_count(self):
        training = []
        for index in range(30):
            name = "grep" if index == 0 else "ls"
            training.append({
                "@timestamp": f"2026-12-01T10:{index:02d}:00Z",
                "user": {"name": "bob"}, "host": {"name": "linux-02"},
                "process": {"name": name}
            })
        evaluation = [{
            "@timestamp": f"2026-12-25T11:{index:02d}:00Z",
            "user": {"name": "bob"}, "host": {"name": "linux-02"},
            "process": {"name": "grep"}
        } for index in range(30)]
        findings = run_detector(self.detector, training, evaluation)
        spike = [item for item in findings if item["signal"] == "frequency_spike"]
        self.assertEqual(1, len(spike))
        self.assertEqual("grep", spike[0]["entity"]["executable"])
        self.assertEqual(30, spike[0]["evidence"]["evaluation_count"])
        self.assertEqual("2026-12-25T11:00:00Z", spike[0]["window"]["start"])
        self.assertEqual("2026-12-25T12:00:00Z", spike[0]["window"]["end"])

    def test_separate_windows_do_not_combine_to_meet_minimum_count(self):
        training = []
        for index in range(30):
            training.append({
                "@timestamp": f"2026-12-01T10:{index:02d}:00Z",
                "user": {"name": "bob"}, "host": {"name": "linux-02"},
                "process": {"name": "grep" if index == 0 else "ls"}
            })
        evaluation = [{
            "@timestamp": f"2026-12-25T11:{index:02d}:00Z",
            "user": {"name": "bob"}, "host": {"name": "linux-02"},
            "process": {"name": "grep"}
        } for index in range(30)]
        evaluation.extend([{
            "@timestamp": f"2026-12-25T12:{index:02d}:00Z",
            "user": {"name": "bob"}, "host": {"name": "linux-02"},
            "process": {"name": "grep"}
        } for index in range(30)])
        findings = run_detector(self.detector, training, evaluation)
        spikes = [item for item in findings if item["signal"] == "frequency_spike"]
        self.assertEqual(2, len(spikes))
        self.assertTrue(all(item["evidence"]["evaluation_count"] == 30 for item in spikes))
        self.assertNotEqual(spikes[0]["window"]["start"], spikes[1]["window"]["start"])

    def test_duplicate_event_ids_are_counted_once(self):
        training = []
        for index in range(30):
            training.append({
                "@timestamp": f"2026-12-01T10:{index:02d}:00Z",
                "event": {"id": f"train-{index}"},
                "user": {"name": "bob"}, "host": {"name": "linux-02"},
                "process": {"name": "grep" if index == 0 else "ls"}
            })
        evaluation = [{
            "@timestamp": "2026-12-25T11:01:00Z",
            "event": {"id": "same-event"},
            "user": {"name": "bob"}, "host": {"name": "linux-02"},
            "process": {"name": "grep"}
        } for _ in range(40)]
        findings = run_detector(self.detector, training, evaluation)
        self.assertFalse(any(item["signal"] == "frequency_spike" for item in findings))

    def test_conflicting_duplicate_event_id_fails_closed(self):
        event = {
            "@timestamp": "2026-12-25T11:01:00Z",
            "event": {"id": "collision"},
            "user": {"name": "bob"}, "host": {"name": "linux-02"},
            "process": {"name": "grep"}
        }
        conflicting = dict(event)
        conflicting["process"] = {"name": "bash"}
        with self.assertRaisesRegex(ValueError, "conflicting records share event.id"):
            run_detector(self.detector, [event, conflicting], self.evaluation)

    def test_cold_start_suppresses_new_command_but_not_watchlist(self):
        findings = run_detector(self.detector, self.training[:5], self.evaluation)
        signals = {item["signal"] for item in findings}
        self.assertNotIn("new_command", signals)
        self.assertIn("watchlist_match", signals)

    def test_evaluation_does_not_update_training_baseline(self):
        findings = run_detector(self.detector, self.training, self.evaluation)
        nmap = [item for item in findings if item["entity"]["executable"] == "nmap"]
        self.assertEqual(1, len(nmap))
        self.assertEqual(0, nmap[0]["evidence"]["baseline_count"])

    def test_invalid_event_fails_closed(self):
        with self.assertRaises(ValueError):
            run_detector(self.detector, [{}], self.evaluation)


if __name__ == "__main__":
    unittest.main()
