import unittest

from scripts.validate_detection_catalog import validate


class DetectionCatalogTests(unittest.TestCase):
    def test_repository_catalog_is_consistent(self):
        self.assertEqual([], validate())


if __name__ == "__main__":
    unittest.main()
