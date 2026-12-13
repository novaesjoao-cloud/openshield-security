
import unittest
import tempfile
import json
from pathlib import Path

from openshield import scan_config, generate_report


class TestPrivacy(unittest.TestCase):

    def scan(self, content):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.env"
            path.write_text(content, encoding="utf-8")
            return scan_config(path)

    def test_sensitive_field_detection(self):
        findings = self.scan("API_KEY=fake_test_value")
        self.assertEqual(len(findings), 1)

    def test_secret_value_not_exposed(self):
        secret = "fictional_test_secret"
        findings = self.scan(f"SECRET_KEY={secret}")
        report = json.dumps(generate_report(findings))

        self.assertNotIn(secret, report)

    def test_empty_sensitive_field(self):
        findings = self.scan("API_KEY=")
        self.assertEqual(findings, [])

    def test_commented_sensitive_field(self):
        findings = self.scan("# PASSWORD=fake_password")
        self.assertEqual(findings, [])

    def test_multiple_sensitive_fields(self):
        findings = self.scan(
            "API_KEY=fake_key\n"
            "PASSWORD=fake_password\n"
        )
        self.assertEqual(len(findings), 2)

    def test_json_privacy(self):
        findings = self.scan(
            "ACCESS_TOKEN=fictional_token"
        )
        report = generate_report(findings)

        self.assertEqual(report["total_findings"], 1)
        self.assertNotIn(
            "fictional_token",
            json.dumps(report)
        )


if __name__ == "__main__":
    unittest.main()
