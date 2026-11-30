import sys
import unittest
from os import path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import (
    BatchMigration,
    CVSS3,
    CVSS4,
    CVSSMigrationError,
    MetricCorrespondence,
    demo_batch_migration,
    explain_batch_migration,
)


class TestMigration(unittest.TestCase):
    def setUp(self):
        self.correspondences = [
            ("AV", "AV"),
            ("AC", "AC"),
            ("PR", "PR"),
            ("UI", "UI", {"N": "N", "R": "P"}),
            ("C", "VC", {"H": "H", "L": "L", "N": "N"}),
            ("I", "VI", {"H": "H", "L": "L", "N": "N"}),
            ("A", "VA", {"H": "H", "L": "L", "N": "N"}),
        ]

    def test_same_numeric_score_is_not_comparable(self):
        item = demo_batch_migration()["items"][0]
        self.assertEqual(item["id"], "same-score-not-comparable")
        self.assertEqual(item["source"]["score"], 7.1)
        self.assertEqual(item["target"]["score"], 7.1)
        self.assertEqual(item["score_comparison"]["raw_delta"], 0.0)
        self.assertFalse(item["score_comparison"]["comparable"])
        self.assertIsNone(item["risk_change"])
        self.assertIn("numerically identical", " ".join(item["explanations"]))

    def test_metric_change_without_approval_crossing(self):
        report = demo_batch_migration(approval_line=7.0)
        item = report["items"][1]
        self.assertEqual(item["id"], "metric-change-no-approval-crossing")
        self.assertEqual([change["source_metric"] for change in item["metric_changes"]], ["UI"])
        self.assertFalse(item["conclusion"]["source_approval_required"])
        self.assertFalse(item["conclusion"]["target_approval_required"])
        self.assertFalse(item["conclusion"]["approval_crossed"])
        self.assertEqual(report["summary"]["approval_unchanged_with_metric_changes"], 1)

    def test_approval_crossing_is_detected(self):
        report = explain_batch_migration(
            {"x": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"},
            {"x": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N")},
            self.correspondences,
            approval_line=7.0,
        )
        item = report["items"][0]
        self.assertFalse(item["conclusion"]["source_approval_required"])
        self.assertTrue(item["conclusion"]["target_approval_required"])
        self.assertTrue(item["conclusion"]["approval_crossed"])

    def test_only_explicit_correspondences_are_compared(self):
        report = explain_batch_migration(
            {"x": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
            {"x": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")},
            [("C", "VC")],
        )
        item = report["items"][0]
        self.assertEqual(len(item["metric_comparisons"]), 1)
        self.assertEqual(item["metric_comparisons"][0]["source_metric"], "C")
        self.assertTrue(item["metric_comparisons"][0]["comparable"])
        lost = {entry["metric"]: entry for entry in item["lost_semantics"]}
        unmapped_target = {entry["metric"]: entry for entry in item["unmapped_target_metrics"]}
        self.assertEqual(lost["UI"]["reason"], "no_explicit_correspondence")
        self.assertEqual(unmapped_target["UI"]["reason"], "no_explicit_correspondence")
        self.assertNotIn("UI", [entry["metric"] for entry in item["added_metrics"]])
        self.assertNotIn("UI", [entry["source_metric"] for entry in item["metric_comparisons"]])

    def test_value_mapping_is_required_when_code_sets_differ(self):
        report = explain_batch_migration(
            {"x": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:N"},
            {"x": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")},
            [("UI", "UI")],
        )
        comparison = report["items"][0]["metric_comparisons"][0]
        self.assertFalse(comparison["comparable"])
        self.assertIsNone(comparison["changed"])
        self.assertEqual(comparison["value_mapping"], "explicit_value_mapping_required")

    def test_added_and_removed_schema_metrics_are_tracked(self):
        report = explain_batch_migration(
            {"x": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N/RL:O"},
            {"x": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:U")},
            [("AV", "AV")],
        )
        item = report["items"][0]
        lost = {entry["metric"]: entry for entry in item["lost_semantics"]}
        added = {entry["metric"]: entry for entry in item["added_metrics"]}
        removed = {entry["metric"]: entry for entry in item["removed_metrics"]}
        self.assertEqual(lost["RL"]["reason"], "removed_in_target_version")
        self.assertEqual(added["AT"]["reason"], "new_in_target_version")
        self.assertEqual(removed["RL"]["reason"], "removed_in_target_version")
        self.assertTrue(lost["S"]["semantics_changed"])
        self.assertIn("AT", report["schema_delta"]["added_metrics"])
        self.assertIn("RL", report["schema_delta"]["removed_metrics"])
        self.assertIn("S", report["schema_delta"]["semantics_changed_metrics"])

    def test_explicit_value_equivalence_is_honored(self):
        report = explain_batch_migration(
            {"x": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:N"},
            {"x": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")},
            [MetricCorrespondence("UI", "UI", values={"N": "N", "R": "P"})],
        )
        comparison = report["items"][0]["metric_comparisons"][0]
        self.assertTrue(comparison["comparable"])
        self.assertFalse(comparison["changed"])

    def test_correspondences_are_required(self):
        with self.assertRaises(CVSSMigrationError):
            explain_batch_migration({}, {}, None)

    def test_duplicate_correspondence_is_rejected(self):
        with self.assertRaises(CVSSMigrationError):
            explain_batch_migration({}, {}, [("C", "VC"), ("C", "VI")])

    def test_missing_reports_are_reported_not_crashed(self):
        report = explain_batch_migration(
            {"old-only": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"},
            {},
            [],
        )
        self.assertEqual(report["items"][0]["status"], "missing_target")
        self.assertEqual(report["summary"]["missing_target"], 1)

    def test_reusable_explainer(self):
        migration = BatchMigration(self.correspondences, approval_line=7.0)
        report = migration.explain(
            {"x": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"},
            {"x": ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N")},
        )
        self.assertEqual(report["items"][0]["conclusion"]["approval_crossed"], False)

    def test_report_accepts_cvss_objects(self):
        report = explain_batch_migration(
            {"x": CVSS3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")},
            {"x": CVSS4("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N")},
            [],
        )
        self.assertEqual(report["items"][0]["source"]["version"], "3.1")
        self.assertEqual(report["items"][0]["target"]["version"], "4.0")


if __name__ == "__main__":
    unittest.main()
