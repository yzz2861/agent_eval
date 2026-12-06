"""Unit-style entry point for the executable migration scenario."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PACKAGE_ROOT / "scripts"))

import run_verification  # noqa: E402


class LedgerMigrationWorkflowTests(unittest.TestCase):
    def test_three_state_scenario_passes(self) -> None:
        temporary_root = Path(os.environ.get("TMPDIR", tempfile.gettempdir()))
        with tempfile.TemporaryDirectory(
            prefix="ledger-workflow-test-", dir=temporary_root
        ) as temporary_directory:
            directory = Path(temporary_directory)
            report = run_verification.run_verification(
                db_path=directory / "ledger.sqlite",
                json_report=directory / "report.json",
                markdown_report=directory / "report.md",
            )

        self.assertEqual(report["status"], "passed", report.get("fatal_error"))
        self.assertTrue(
            all(assertion["passed"] for assertion in report["assertions"])
        )
        self.assertEqual(len(report["comparisons"]), 11)
        self.assertIn("full_downgrade_check", report)
        self.assertEqual(
            report["legacy_cutover"]["blocked_write_response"]["error"]["code"],
            "legacy_primary_key_contract_retired",
        )


if __name__ == "__main__":
    unittest.main()
