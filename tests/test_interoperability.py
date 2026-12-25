import unittest

from scripts.validate_interoperability import detect_encoded_powershell, validate


class InteroperabilityTests(unittest.TestCase):
    def test_source_backend_matrix_and_projections(self):
        self.assertEqual(validate(), (2, 2, 4))

    def test_positive_process_event_matches_detection(self):
        event = {"process": {"name": "powershell.exe", "cmd_line": "powershell.exe -EncodedCommand AAA"}}
        self.assertTrue(detect_encoded_powershell(event))

    def test_negative_process_event_does_not_match_detection(self):
        event = {"process": {"name": "powershell.exe", "cmd_line": "powershell.exe -NoProfile"}}
        self.assertFalse(detect_encoded_powershell(event))

    def test_non_powershell_encoded_argument_does_not_match_detection(self):
        event = {"process": {"name": "cmd.exe", "cmd_line": "cmd.exe -EncodedCommand AAA"}}
        self.assertFalse(detect_encoded_powershell(event))

    def test_cloud_api_activity_is_not_misclassified_as_process_detection(self):
        event = {"class_uid": 6003, "api": {"operation": "GetBucketPolicy"}}
        self.assertFalse(detect_encoded_powershell(event))


if __name__ == "__main__":
    unittest.main()
