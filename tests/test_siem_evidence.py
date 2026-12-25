import json
import pathlib
import tempfile
import unittest

from scripts.validate_siem_evidence import validate_evidence

EVENT_DIGEST = "a" * 64
QUERY_DIGEST = "b" * 64


def evidence_document():
    return {
        "schema_version": "1.0",
        "adapter": {"id": "example-adapter", "version": "0.1.0"},
        "siem": {"product": "Example SIEM", "version": "1.2.3"},
        "environment": {"type": "isolated-lab", "label": "local-test"},
        "executed_at": "2026-12-25T12:00:00Z",
        "detections": [{
            "id": "3b85e3d1-1d70-4b7c-a20d-9b5aab8f1f31",
            "cases": [
                {"case_id": "powershell-encoded-positive", "observed_match": True,
                 "event_sha256": EVENT_DIGEST, "query_sha256": QUERY_DIGEST,
                 "execution_reference": "run-001"},
                {"case_id": "powershell-benign-negative", "observed_match": False,
                 "event_sha256": EVENT_DIGEST, "query_sha256": QUERY_DIGEST,
                 "execution_reference": "run-002"}
            ]
        }]
    }


class SiemEvidenceTests(unittest.TestCase):
    def validate_document(self, document):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "evidence.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            return validate_evidence(path)

    def test_valid_complete_evidence(self):
        self.assertEqual([], self.validate_document(evidence_document()))

    def test_rejects_wrong_detection_outcome(self):
        document = evidence_document()
        document["detections"][0]["cases"][0]["observed_match"] = False
        self.assertTrue(any("expected match=True" in error for error in self.validate_document(document)))

    def test_rejects_missing_negative_case(self):
        document = evidence_document()
        document["detections"][0]["cases"].pop()
        self.assertTrue(any("missing case results" in error for error in self.validate_document(document)))

    def test_rejects_duplicate_case(self):
        document = evidence_document()
        document["detections"][0]["cases"].append(document["detections"][0]["cases"][0].copy())
        self.assertTrue(any("duplicate case result" in error for error in self.validate_document(document)))

    def test_rejects_raw_event_fields(self):
        document = evidence_document()
        document["raw_event"] = {"command_line": "must-not-be-in-evidence"}
        self.assertTrue(any("Additional properties" in error for error in self.validate_document(document)))


if __name__ == "__main__":
    unittest.main()
