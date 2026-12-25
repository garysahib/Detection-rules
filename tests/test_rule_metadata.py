import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("validator", ROOT / "scripts/validate_rule_metadata.py")
validator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(validator)

class RuleMetadataTests(unittest.TestCase):
    def test_accepts_complete_rule(self):
        rule = {
            "title": "Example detection", "id": "123e4567-e89b-12d3-a456-426614174000",
            "status": "experimental", "description": "Test only", "level": "medium",
            "logsource": {"product": "windows"}, "detection": {"selection": {"x": "y"}, "condition": "selection"},
            "author": "Detection Engineering", "date": "2026/12/25", "modified": "2026/12/25",
            "references": [], "tags": ["attack.execution"], "falsepositives": ["Test fixture"]
        }
        self.assertEqual([], validator.validate(pathlib.Path("example.yml"), rule))

    def test_rejects_missing_fields_and_bad_id(self):
        issues = validator.validate(pathlib.Path("bad.yml"), {"title": "Bad", "id": "not-a-uuid"})
        self.assertTrue(any("valid UUID" in issue for issue in issues))
        self.assertTrue(any("missing required field" in issue for issue in issues))

    def test_rejects_invalid_status_and_level(self):
        rule = {"title":"x","id":"123e4567-e89b-12d3-a456-426614174000","status":"ready",
                "description":"x","level":"urgent","logsource":{"product":"windows"},
                "detection":{"condition":"selection"}}
        issues = validator.validate(pathlib.Path("bad.yml"), rule)
        self.assertTrue(any("status must" in issue for issue in issues))
        self.assertTrue(any("level must" in issue for issue in issues))

if __name__ == "__main__":
    unittest.main()
