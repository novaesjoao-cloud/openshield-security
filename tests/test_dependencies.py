
import unittest
import tempfile
import sys
from pathlib import Path
from unittest.mock import patch

from audit_dependencies import main


class TestDependencyAudit(unittest.TestCase):

    def test_missing_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "missing.txt"

            with patch.object(
                sys, "argv", ["audit", str(path)]
            ):
                self.assertEqual(main(), 2)

    def test_missing_optional_dependency(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "requirements.txt"
            path.write_text("example==1.0")

            with patch.object(
                sys, "argv", ["audit", str(path)]
            ), patch(
                "audit_dependencies.find_spec",
                return_value=None
            ):
                self.assertEqual(main(), 2)

    @patch("audit_dependencies.subprocess.run")
    @patch("audit_dependencies.find_spec")
    def test_successful_audit(self, spec, run):
        spec.return_value = True
        run.return_value.returncode = 0

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "requirements.txt"
            path.write_text("example==1.0")

            with patch.object(
                sys, "argv", ["audit", str(path)]
            ):
                self.assertEqual(main(), 0)

            run.assert_called_once()

    @patch("audit_dependencies.subprocess.run")
    @patch("audit_dependencies.find_spec")
    def test_audit_findings(self, spec, run):
        spec.return_value = True
        run.return_value.returncode = 1

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "requirements.txt"
            path.write_text("example==1.0")

            with patch.object(
                sys, "argv", ["audit", str(path)]
            ):
                self.assertEqual(main(), 1)


if __name__ == "__main__":
    unittest.main()
