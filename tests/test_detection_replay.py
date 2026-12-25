import unittest

from scripts.run_detection_tests import run_cases


class DetectionReplayTests(unittest.TestCase):
    def test_all_positive_and_negative_replay_cases(self):
        self.assertEqual([], run_cases())


if __name__ == "__main__":
    unittest.main()
