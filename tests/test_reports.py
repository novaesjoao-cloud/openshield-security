
import unittest
import json

from openshield import generate_report, VERSION


class TestReports(unittest.TestCase):

    def test_empty_report(self):
        report = generate_report([])
        self.assertEqual(report["total_findings"], 0)
        self.assertEqual(report["findings"], [])

    def test_report_metadata(self):
        report = generate_report([])
        self.assertEqual(report["tool"], "OpenShield")
        self.assertEqual(report["version"], VERSION)

    def test_report_findings(self):
        findings = [
            (1, "DEBUG", "Disable debug mode."),
            (2, "SSL_VERIFY", "Enable SSL verification.")
        ]

        report = generate_report(findings)

        self.assertEqual(report["total_findings"], 2)
        self.assertEqual(report["findings"][0]["line"], 1)
        self.assertEqual(report["findings"][0]["rule"], "DEBUG")

    def test_json_serialization(self):
        report = generate_report([
            (1, "DEBUG", "Disable debug mode.")
        ])

        encoded = json.dumps(report)
        decoded = json.loads(encoded)

        self.assertEqual(decoded, report)


if __name__ == "__main__":
    unittest.main()
