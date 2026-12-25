import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


class BackendConformanceManifestTests(unittest.TestCase):
    def test_manifest_is_explicit_and_references_existing_rules(self):
        manifest = yaml.safe_load((ROOT / "backends/compatibility.yaml").read_text())
        self.assertEqual("1.0", manifest["compatibility_version"])
        self.assertTrue(manifest["policy"]["runtime_validation_required"])
        self.assertGreaterEqual(len(manifest["detections"]), 1)
        for detection in manifest["detections"]:
            rule = (ROOT / detection["rule"]).resolve()
            self.assertTrue(rule.is_relative_to(ROOT))
            self.assertTrue(rule.is_file())
            for backend, config in detection["backends"].items():
                self.assertEqual(backend, config["target"])
                self.assertIn(config["status"], {"supported", "partial", "not-tested", "unsupported"})
                self.assertIn(config["runtime_validation"], {"validated", "not-tested"})

    def test_catalog_and_manifest_rule_ids_agree(self):
        catalog = yaml.safe_load((ROOT / "catalog/detections.yaml").read_text())
        manifest = yaml.safe_load((ROOT / "backends/compatibility.yaml").read_text())
        ids = {item["path"]: item["id"] for item in catalog["detections"]}
        for item in manifest["detections"]:
            self.assertEqual(ids[item["rule"]], item["id"])


if __name__ == "__main__":
    unittest.main()
