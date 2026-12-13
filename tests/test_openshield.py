
import unittest
import tempfile
from pathlib import Path

from openshield import scan_config


class TestOpenShield(unittest.TestCase):

    def scan(self, content):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test.env"
            path.write_text(content, encoding="utf-8")
            return scan_config(path)

    def test_debug_enabled(self):
        findings = self.scan("DEBUG=True")
        self.assertEqual(len(findings), 1)

    def test_secure_configuration(self):
        findings = self.scan(
            "DEBUG=False\n"
            "APP_ENV=production\n"
            "SSL_VERIFY=True\n"
        )
        self.assertEqual(len(findings), 0)

    def test_insecure_cookies(self):
        findings = self.scan(
            "SESSION_COOKIE_SECURE=False"
        )
        self.assertEqual(len(findings), 1)

    def test_multiple_issues(self):
        findings = self.scan(
            "DEBUG=True\nSSL_VERIFY=False"
        )
        self.assertEqual(len(findings), 2)

    def test_empty_file(self):
        self.assertEqual(self.scan(""), [])

    def test_comments(self):
        self.assertEqual(self.scan("# DEBUG=True"), [])

    def test_wildcard_hosts(self):
        findings = self.scan("ALLOWED_HOSTS=*")
        self.assertEqual(len(findings), 1)


if __name__ == "__main__":
    unittest.main()
