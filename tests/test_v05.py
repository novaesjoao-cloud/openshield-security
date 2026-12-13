import json
import tempfile
import unittest
from pathlib import Path

from openshield import (
    generate_report,
    generate_sarif,
    main,
    scan_config_detailed,
    summarize,
)


class TestV05(unittest.TestCase):
    def scan(self, content):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.env"
            path.write_text(content, encoding="utf-8")
            return scan_config_detailed(path)

    def test_severity_and_rule_id(self):
        findings = self.scan("DEBUG=True")
        self.assertEqual(findings[0].rule_id, "OS001")
        self.assertEqual(findings[0].severity, "high")

    def test_cors_wildcard_rule(self):
        findings = self.scan("CORS_ALLOW_ALL_ORIGINS=True")
        self.assertEqual([f.rule_id for f in findings], ["OS008"])

    def test_weak_credential_is_critical(self):
        findings = self.scan("DATABASE_PASSWORD=admin")
        self.assertEqual(findings[0].severity, "critical")

    def test_placeholder_secret_ignored(self):
        self.assertEqual(self.scan("API_KEY=<your-key>"), [])
        self.assertEqual(self.scan("API_KEY=${API_KEY}"), [])
        self.assertEqual(self.scan("API_KEY="), [])

    def test_export_prefix_and_inline_comment(self):
        findings = self.scan("export DEBUG=true # local only")
        self.assertEqual(len(findings), 1)

    def test_sensitive_value_never_in_report(self):
        findings = self.scan("SECRET_KEY=super-secret-value-123")
        self.assertNotIn("super-secret-value-123",
                         json.dumps(generate_report(findings)))

    def test_summary_counts(self):
        findings = self.scan("DEBUG=True\nAPP_ENV=dev\nSECURE_HSTS_SECONDS=0")
        summary = summarize(findings)
        self.assertEqual(summary["high"], 1)
        self.assertEqual(summary["medium"], 1)
        self.assertEqual(summary["low"], 1)

    def test_sarif_shape(self):
        sarif = generate_sarif(self.scan("DEBUG=True"))
        run = sarif["runs"][0]
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(run["results"][0]["ruleId"], "OS001")
        self.assertEqual(run["results"][0]["level"], "error")

    def test_fail_on_threshold(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.env"
            path.write_text("APP_ENV=development\n", encoding="utf-8")
            self.assertEqual(main([str(path), "--fail-on", "high"]), 0)
            self.assertEqual(main([str(path), "--fail-on", "medium"]), 1)

    def test_directory_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, ".env").write_text("DEBUG=True\n", encoding="utf-8")
            Path(folder, "notes.txt").write_text("DEBUG=True\n", encoding="utf-8")
            self.assertEqual(main([folder, "--format", "json"]), 1)

    def test_clean_file_exit_zero(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "a.env"
            path.write_text("DEBUG=False\nAPP_ENV=production\n", encoding="utf-8")
            self.assertEqual(main([str(path)]), 0)


if __name__ == "__main__":
    unittest.main()
