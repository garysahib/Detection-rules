import unittest
from scripts.validate_pipeline_policy import main


class PipelinePolicyTests(unittest.TestCase):
    def test_enterprise_policy_invariants(self):
        self.assertEqual(main(), 0)


if __name__ == "__main__":
    unittest.main()
