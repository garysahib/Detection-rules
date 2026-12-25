import pathlib
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]


class BackendConformanceManifestTests(unittest.TestCase):
    def test_toolchain_is_pinned(self):
        manifest = yaml.safe_load((ROOT / "backends/conformance.yaml").read_text())
        requirements = (ROOT / "requirements-backend-ci.txt").read_text()
        self.assertIn(f"sigma-cli=={manifest['toolchain']['sigma_cli']}", requirements)
        self.assertIn(f"pysigma-backend-elasticsearch=={manifest['toolchain']['elasticsearch_backend']}", requirements)
        self.assertIn(f"pysigma-backend-splunk=={manifest['toolchain']['splunk_backend']}", requirements)

    def test_each_target_declares_fields_and_compatibility(self):
        manifest = yaml.safe_load((ROOT / "backends/conformance.yaml").read_text())
        for detection in manifest["detections"]:
            self.assertTrue(detection["source_fields"])
            for target in detection["targets"].values():
                self.assertTrue(target["required_query_terms"])
                self.assertIn(target["compatibility"], {"supported", "partial", "not-tested", "unsupported"})


if __name__ == "__main__":
    unittest.main()
