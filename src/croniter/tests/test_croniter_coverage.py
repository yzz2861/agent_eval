#!/usr/bin/env python
"""Tests for bounded coverage-responsibility validation.

The two headline scenarios from the task are exercised explicitly:

* a source rule using the month-end 'L' marker that covers only the last day
  of each month and leaves the late-month hand-over gap visible;
* a source rule crossing the America/New_York fall-back, where the repeated
  01:30 wall time yields two distinct instants that must each carry local
  and UTC evidence.
"""

import json
import unittest
from datetime import datetime, timezone as utc_timezone
from zoneinfo import ZoneInfo

import croniter
from croniter import coverage as coverage_module
from croniter.coverage import (
    AMBIGUOUS,
    COVERED,
    UNCOVERED,
    CoverageBoundsError,
    CoverageChecker,
    CoverageError,
    CoverageRule,
    CoverageReport,
    SourceRule,
    check_coverage,
    find_first_uncovered,
    first_uncovered_at,
)

SHANGHAI = ZoneInfo("Asia/Shanghai")
NEW_YORK = ZoneInfo("America/New_York")
UTC = utc_timezone.utc


def shanghai_dt(year, month, day, hour=0, minute=0):
    return datetime(year, month, day, hour, minute, tzinfo=SHANGHAI)


def new_york_dt(year, month, day, hour=0, minute=0):
    return datetime(year, month, day, hour, minute, tzinfo=NEW_YORK)


class MonthEndRuleCoverageTest(unittest.TestCase):
    """One rule covers only the last day of each month."""

    def setUp(self):
        self.kwargs = dict(
            baseline_expr="0 0 * * *",
            sources=[
                SourceRule("month_end_crew", "0 0 L * *", priority=1),
                SourceRule("early_month_crew", "0 0 1-27 * *", priority=10),
            ],
            start=shanghai_dt(2026, 1, 1),
            end=shanghai_dt(2026, 4, 1),
            tz="Asia/Shanghai",
        )
        self.report = check_coverage(**self.kwargs)

    def test_window_counts(self):
        # Jan(31) + Feb(28) + Mar(31) = 90 daily baseline occurrences.
        self.assertIsInstance(self.report, CoverageReport)
        self.assertEqual(self.report.total, 90)
        self.assertEqual(self.report.covered_count, 84)
        self.assertEqual(self.report.ambiguous_count, 0)
        self.assertEqual(self.report.uncovered_count, 6)
        self.assertTrue(self.report.unambiguous)
        self.assertFalse(self.report.clean)
        self.assertFalse(self.report.fully_covered)

    def test_month_end_rule_covers_only_last_days(self):
        month_end_findings = [
            finding
            for finding in self.report.findings
            if any(candidate.rule.name == "month_end_crew" for candidate in finding.candidates)
        ]
        self.assertEqual(
            [finding.evidence.wall for finding in month_end_findings],
            [
                "2026-01-31T00:00:00",
                "2026-02-28T00:00:00",
                "2026-03-31T00:00:00",
            ],
        )
        evidence_by_wall = {finding.evidence.wall: finding for finding in month_end_findings}
        expected_utc = {
            "2026-01-31T00:00:00": "2026-01-30T16:00:00Z",
            "2026-02-28T00:00:00": "2026-02-27T16:00:00Z",
            "2026-03-31T00:00:00": "2026-03-30T16:00:00Z",
        }
        for wall, expected_utc_value in expected_utc.items():
            finding = evidence_by_wall[wall]
            self.assertEqual(finding.status, COVERED)
            self.assertEqual(finding.owner, "month_end_crew")
            self.assertEqual(finding.priority, 1)
            self.assertTrue(finding.local.startswith(wall))
            self.assertTrue(finding.local.endswith("+08:00"))
            self.assertEqual(finding.utc, expected_utc_value)
            # The source occurrence evidence must name the same UTC instant.
            self.assertEqual(finding.candidates[0].evidence.utc, finding.utc)

    def test_first_uncovered_is_the_late_month_handover_gap(self):
        first = self.report.first_uncovered
        self.assertIsNotNone(first)
        self.assertEqual(first.index, 28)
        self.assertEqual(first.status, UNCOVERED)
        self.assertIsNone(first.owner)
        self.assertEqual(first.local, "2026-01-28T00:00:00+08:00")
        self.assertEqual(first.utc, "2026-01-27T16:00:00Z")
        self.assertEqual(
            [finding.evidence.wall for finding in self.report.uncovered_findings],
            [
                "2026-01-28T00:00:00",
                "2026-01-29T00:00:00",
                "2026-01-30T00:00:00",
                "2026-03-28T00:00:00",
                "2026-03-29T00:00:00",
                "2026-03-30T00:00:00",
            ],
        )
        # Module-level helpers return the same first uncovered point.
        helper_finding = find_first_uncovered(**self.kwargs)
        self.assertIsNotNone(helper_finding)
        self.assertEqual(helper_finding.utc, first.utc)
        self.assertEqual(first_uncovered_at(**self.kwargs), first.at)

    def test_report_dict_and_text_carry_evidence(self):
        payload = json.loads(self.report.to_json())
        self.assertEqual(payload["baseline_expr"], "0 0 * * *")
        self.assertEqual(payload["timezone"], "Asia/Shanghai")
        self.assertEqual(payload["summary"]["first_uncovered_index"], 28)
        jan31 = next(
            item for item in payload["findings"] if item["wall_local"] == "2026-01-31T00:00:00"
        )
        self.assertEqual(jan31["utc"], "2026-01-30T16:00:00Z")
        self.assertEqual(jan31["owner"], "month_end_crew")
        text = self.report.render_text()
        self.assertIn("Cron coverage responsibility report", text)
        self.assertIn("First uncovered: #28", text)
        self.assertIn("2026-01-27T16:00:00Z", text)
        self.assertIn("month_end_crew", text)
        self.assertEqual(str(self.report), text)


class DstFallbackEvidenceTest(unittest.TestCase):
    """A rule crossing the fall-back must keep both repeated instants."""

    def check(self, sources):
        return check_coverage(
            "30 1 * * *",
            sources,
            start=new_york_dt(2025, 11, 2, 0, 0),
            end=new_york_dt(2025, 11, 3, 0, 0),
            tz="America/New_York",
        )

    def test_fallback_double_occurrence_has_local_and_utc_evidence(self):
        report = self.check([SourceRule("fallback_watch", "30 1 * * *", priority=1)])
        self.assertEqual(report.total, 2)
        self.assertEqual(
            [finding.local for finding in report.findings],
            [
                "2025-11-02T01:30:00-04:00",
                "2025-11-02T01:30:00-05:00",
            ],
        )
        self.assertEqual(
            [finding.utc for finding in report.findings],
            [
                "2025-11-02T05:30:00Z",
                "2025-11-02T06:30:00Z",
            ],
        )
        self.assertEqual([finding.evidence.fold for finding in report.findings], [0, 1])
        self.assertEqual(len({finding.evidence.timestamp for finding in report.findings}), 2)
        for finding in report.findings:
            self.assertEqual(finding.status, COVERED)
            self.assertEqual(finding.owner, "fallback_watch")
            self.assertEqual(len(finding.candidates), 1)
            self.assertEqual(finding.candidates[0].evidence.local, finding.local)
            self.assertEqual(finding.candidates[0].evidence.utc, finding.utc)

        text = report.render_text()
        self.assertIn("2025-11-02T05:30:00Z", text)
        self.assertIn("2025-11-02T06:30:00Z", text)
        self.assertIn("2025-11-02T01:30:00-04:00", text)
        self.assertIn("2025-11-02T01:30:00-05:00", text)

        payload = json.loads(report.to_json())
        self.assertEqual(
            [item["utc"] for item in payload["findings"]],
            ["2025-11-02T05:30:00Z", "2025-11-02T06:30:00Z"],
        )

    def test_equal_priority_tie_on_both_folds_is_ambiguous(self):
        report = self.check(
            [
                SourceRule("watch_a", "30 1 * * *", priority=1),
                SourceRule("watch_b", "30 1 * * *", priority=1),
            ]
        )
        self.assertEqual(report.ambiguous_count, 2)
        self.assertIsNone(report.first_uncovered)
        first_ambiguous = report.first_ambiguous
        self.assertIsNotNone(first_ambiguous)
        self.assertEqual(first_ambiguous.index, 1)
        self.assertEqual(first_ambiguous.tied_rules, ["watch_a", "watch_b"])
        self.assertEqual(first_ambiguous.status, AMBIGUOUS)
        self.assertEqual(report.summary()["first_ambiguous_index"], 1)
        # Both fold instants keep their distinct UTC evidence in the tie report.
        self.assertEqual(
            [finding.utc for finding in report.ambiguous_findings],
            ["2025-11-02T05:30:00Z", "2025-11-02T06:30:00Z"],
        )


class PriorityAndAmbiguityTest(unittest.TestCase):
    def setUp(self):
        self.kwargs = dict(
            baseline_expr="0 0 * * *",
            sources=[
                SourceRule("rule_a", "0 0 1-3 * *", priority=1),
                SourceRule("rule_b", "0 0 2-4 * *", priority=1),
            ],
            start=shanghai_dt(2026, 3, 1),
            end=shanghai_dt(2026, 3, 6),
            tz="Asia/Shanghai",
        )

    def test_equal_priority_overlap_reports_ambiguity(self):
        report = check_coverage(**self.kwargs)
        by_day = {finding.evidence.wall[8:10]: finding for finding in report.findings}
        self.assertEqual(by_day["01"].status, COVERED)
        self.assertEqual(by_day["01"].owner, "rule_a")
        self.assertEqual(by_day["02"].status, AMBIGUOUS)
        self.assertEqual(by_day["02"].tied_rules, ["rule_a", "rule_b"])
        self.assertEqual(by_day["03"].status, AMBIGUOUS)
        self.assertEqual(by_day["03"].tied_rules, ["rule_a", "rule_b"])
        self.assertEqual(by_day["04"].status, COVERED)
        self.assertEqual(by_day["04"].owner, "rule_b")
        self.assertEqual(by_day["05"].status, UNCOVERED)
        self.assertEqual(report.first_ambiguous.index, 2)
        self.assertEqual(report.first_uncovered.index, 5)
        self.assertEqual(report.first_issue.index, 2)

    def test_distinct_priorities_resolve_to_one_owner(self):
        kwargs = dict(self.kwargs)
        kwargs["sources"] = [
            SourceRule("primary", "0 0 2 * *", priority=1),
            SourceRule("backup", "0 0 2 * *", priority=10),
        ]
        report = check_coverage(**kwargs)
        march_second = report.findings[1]
        self.assertEqual(march_second.status, COVERED)
        self.assertEqual(march_second.owner, "primary")

        reversed_report = check_coverage(**{**kwargs, "priority_direction": "max"})
        self.assertEqual(reversed_report.findings[1].owner, "backup")


class FirstUncoveredAndBoundingTest(unittest.TestCase):
    def test_first_uncovered_point(self):
        sources = [
            SourceRule("first_day", "0 0 1 * *", priority=1),
            SourceRule("fourth_day", "0 0 4 * *", priority=1),
        ]
        report = check_coverage(
            "0 0 * * *",
            sources,
            start=datetime(2026, 5, 1, tzinfo=UTC),
            end=datetime(2026, 5, 6, tzinfo=UTC),
            tz="UTC",
        )
        self.assertEqual(report.first_uncovered.local, "2026-05-02T00:00:00+00:00")
        self.assertEqual(report.first_uncovered.utc, "2026-05-02T00:00:00Z")
        finding = find_first_uncovered(
            "0 0 * * *",
            sources,
            datetime(2026, 5, 1, tzinfo=UTC),
            datetime(2026, 5, 6, tzinfo=UTC),
            tz="UTC",
        )
        self.assertEqual(finding.index, 2)
        self.assertEqual(
            first_uncovered_at(
                "0 0 * * *",
                [SourceRule("first_day", "0 0 1 * *")],
                datetime(2026, 5, 1, tzinfo=UTC),
                datetime(2026, 5, 6, tzinfo=UTC),
                tz="UTC",
            ),
            datetime(2026, 5, 2, 0, 0, tzinfo=UTC),
        )

    def test_scan_requires_a_bound(self):
        with self.assertRaises(CoverageBoundsError):
            check_coverage("0 0 * * *", [SourceRule("a", "0 0 * * *")])

    def test_reversed_window_rejected(self):
        with self.assertRaises(CoverageBoundsError):
            check_coverage(
                "0 0 * * *",
                [SourceRule("a", "0 0 * * *")],
                start=datetime(2026, 1, 3, tzinfo=UTC),
                end=datetime(2026, 1, 1, tzinfo=UTC),
                tz="UTC",
            )

    def test_limit_provides_bound(self):
        report = check_coverage(
            "0 0 * * *",
            [],
            start=datetime(2026, 1, 1, tzinfo=UTC),
            limit=3,
            tz="UTC",
        )
        self.assertEqual(report.limit, 3)
        self.assertEqual(
            [finding.evidence.wall for finding in report.findings],
            [
                "2026-01-01T00:00:00",
                "2026-01-02T00:00:00",
                "2026-01-03T00:00:00",
            ],
        )
        self.assertEqual(report.first_uncovered.index, 1)

    def test_max_occurrences_cap_is_enforced(self):
        with self.assertRaises(CoverageBoundsError):
            check_coverage(
                "* * * * *",
                [],
                start=datetime(2026, 1, 1, tzinfo=UTC),
                end=datetime(2026, 1, 2, tzinfo=UTC),
                tz="UTC",
                max_occurrences=100,
            )

    def test_empty_sources_make_every_point_uncovered(self):
        report = check_coverage(
            "0 0 * * *",
            [],
            start=datetime(2026, 1, 1, tzinfo=UTC),
            end=datetime(2026, 1, 2, tzinfo=UTC),
            tz="UTC",
        )
        self.assertEqual(report.total, 1)
        self.assertEqual(report.findings[0].status, UNCOVERED)
        self.assertEqual(report.first_uncovered.utc, "2026-01-01T00:00:00Z")

    def test_duplicate_rule_names_rejected(self):
        with self.assertRaises(CoverageError):
            CoverageChecker(
                "0 0 * * *",
                [SourceRule("same", "0 0 1 * *"), SourceRule("same", "0 0 2 * *")],
                tz="UTC",
            )

    def test_source_spec_shapes_are_accepted(self):
        report = check_coverage(
            "0 0 1 * *",
            [
                "0 0 1 * *",
                {"name": "dict_rule", "expr": "0 0 1 * *", "priority": 2},
                ("tuple_rule", "0 0 1 * *", 3),
            ],
            start=datetime(2026, 1, 1, tzinfo=UTC),
            end=datetime(2026, 1, 2, tzinfo=UTC),
            tz="UTC",
        )
        finding = report.findings[0]
        self.assertEqual(finding.status, COVERED)
        self.assertEqual(finding.owner, "dict_rule")
        self.assertEqual(
            sorted(candidate.rule.name for candidate in finding.candidates),
            ["dict_rule", "source-1", "tuple_rule"],
        )

    def test_invalid_cron_expression_raises_croniter_error(self):
        from croniter import CroniterBadCronError

        with self.assertRaises(CroniterBadCronError):
            check_coverage(
                "not a cron expression",
                [SourceRule("a", "0 0 * * *")],
                start=datetime(2026, 1, 1, tzinfo=UTC),
                end=datetime(2026, 1, 2, tzinfo=UTC),
                tz="UTC",
            )


class CrossTimezoneInstantMatchingTest(unittest.TestCase):
    def test_source_in_utc_covers_shanghai_midnight(self):
        report = check_coverage(
            "0 0 * * *",
            [SourceRule("utc_sixteen", "0 16 * * *", tz="UTC")],
            start=shanghai_dt(2026, 6, 1),
            end=shanghai_dt(2026, 6, 3),
            tz="Asia/Shanghai",
        )
        self.assertEqual(report.total, 2)
        self.assertTrue(report.clean)
        self.assertEqual(report.findings[0].utc, "2026-05-31T16:00:00Z")
        self.assertEqual(report.findings[0].owner, "utc_sixteen")
        self.assertEqual(report.findings[1].utc, "2026-06-01T16:00:00Z")
        self.assertEqual(report.findings[1].owner, "utc_sixteen")
        # The source evidence is rendered in its own declared timezone.
        self.assertEqual(
            report.findings[0].candidates[0].evidence.local,
            "2026-05-31T16:00:00+00:00",
        )


class CheckerAndPackageApiTest(unittest.TestCase):
    def test_checker_can_be_reused_across_windows(self):
        checker = CoverageChecker("0 0 * * *", [SourceRule("daily", "0 0 * * *")], tz="UTC")
        first = checker.check(datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 3, tzinfo=UTC))
        self.assertEqual(first.total, 2)
        self.assertTrue(first.clean)
        second = checker.check(start=datetime(2026, 2, 1, tzinfo=UTC), limit=2)
        self.assertEqual(second.total, 2)
        self.assertEqual(
            [finding.evidence.wall for finding in second.findings],
            ["2026-02-01T00:00:00", "2026-02-02T00:00:00"],
        )

    def test_package_and_alias_exports(self):
        self.assertIs(croniter.check_coverage, coverage_module.check_coverage)
        from croniter.coverage_check import CoverageValidator, check_coverage as alias_check
        from croniter.responsibility import DutyRule

        self.assertIs(alias_check, coverage_module.check_coverage)
        self.assertIs(CoverageValidator, CoverageChecker)
        self.assertIs(DutyRule, SourceRule)
        self.assertTrue(issubclass(CoverageBoundsError, CoverageError))
        self.assertTrue(issubclass(CoverageError, Exception))

    def test_unknown_timezone_raises_coverage_error(self):
        with self.assertRaises(CoverageError):
            check_coverage(
                "0 0 * * *",
                [SourceRule("a", "0 0 * * *")],
                start=datetime(2026, 1, 1, tzinfo=UTC),
                end=datetime(2026, 1, 2, tzinfo=UTC),
                tz="Not/AZone",
            )


class AliasAndCompatibilityTest(unittest.TestCase):
    """Keyword aliases and report collection properties stay usable."""

    def test_keyword_aliases_and_report_properties(self):
        report = check_coverage(
            "0 0 * * *",
            [CoverageRule("rule", "0 0 1 * *", priority=1)],
            start_time=datetime(2026, 5, 1, tzinfo=UTC),
            end_time=datetime(2026, 5, 3, tzinfo=UTC),
            timezone="UTC",
        )
        self.assertEqual(report.total, 2)
        self.assertEqual(len(report.covered), 1)
        self.assertEqual(len(report.uncovered), 1)
        self.assertEqual(report.assignments, report.findings)
        self.assertIs(report.first_uncovered_point, report.first_uncovered)
        self.assertEqual(report.first_uncovered_at, datetime(2026, 5, 2, tzinfo=UTC))

    def test_window_tuple_and_dict_cron_key(self):
        checker = CoverageChecker(
            "0 0 * * *",
            [{"name": "dict_rule", "cron": "0 0 * * *"}],
            timezone="UTC",
        )
        report = checker.check(
            window=(datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 2, tzinfo=UTC))
        )
        self.assertEqual(report.total, 1)
        self.assertEqual(report.findings[0].owner, "dict_rule")

    def test_unknown_keywords_are_rejected(self):
        with self.assertRaises(TypeError):
            check_coverage("0 0 * * *", [], tz="UTC", bogus=1)


if __name__ == "__main__":
    unittest.main()
