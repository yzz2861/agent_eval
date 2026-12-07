#!/usr/bin/env python

import unittest
from datetime import datetime
from zoneinfo import ZoneInfo

from croniter import (
    INVALID_CANDIDATE,
    INSUFFICIENT_EVIDENCE,
    REFUTED,
    AuditEvidence,
    CompleteGap,
    CronCandidate,
    audit_cron_candidates,
    croniter_range,
    search_field_combinations,
)
from croniter.tests import base


class CroniterEvidenceTest(base.TestCase):
    def setUp(self):
        self.timezone = ZoneInfo("America/New_York")
        self.known_start = datetime(2026, 10, 25, 1, 30, tzinfo=self.timezone)
        self.horizon = datetime(2027, 1, 31, 23, 59, tzinfo=self.timezone)
        self.complete_gaps = (
            CompleteGap(
                datetime(2026, 11, 8, 0, 0, tzinfo=self.timezone),
                datetime(2026, 11, 9, 0, 0, tzinfo=self.timezone),
            ),
            CompleteGap(
                datetime(2026, 12, 15, 0, 0, tzinfo=self.timezone),
                datetime(2026, 12, 16, 0, 0, tzinfo=self.timezone),
            ),
        )
        self.evidence = AuditEvidence(self.known_start, self.complete_gaps)
        self.candidates = (
            CronCandidate("30 1 * * 0"),
            CronCandidate("30 1 15 * 0", day_or=True),
            CronCandidate("30 1 15 * 0", day_or=False),
            CronCandidate("30 1 * * L0"),
            CronCandidate("30 1 15 * *"),
        )

    def test_dst_repeated_wall_clock_is_two_occurrences(self):
        occurrences = tuple(
            croniter_range(
                datetime(2026, 10, 25, 1, 30, tzinfo=self.timezone),
                datetime(2026, 11, 2, 0, 0, tzinfo=self.timezone),
                "30 1 * * 0",
                exclude_ends=True,
            )
        )

        self.assertEqual(
            occurrences,
            (
                datetime(2026, 11, 1, 1, 30, tzinfo=self.timezone, fold=0),
                datetime(2026, 11, 1, 1, 30, tzinfo=self.timezone, fold=1),
            ),
        )
        self.assertEqual(
            [occurrence.utcoffset() for occurrence in occurrences],
            [self.timezone.utcoffset(occurrences[0]), self.timezone.utcoffset(occurrences[1])],
        )
        self.assertNotEqual(occurrences[0].utcoffset(), occurrences[1].utcoffset())

    def test_complete_gaps_separate_refuted_and_surviving_rules(self):
        report = audit_cron_candidates(
            self.evidence,
            self.candidates,
            self.horizon,
            observation_horizon=datetime(2026, 11, 2, 0, 0, tzinfo=self.timezone),
        )

        statuses = {result.candidate.label: result.status for result in report.results}
        self.assertEqual(
            statuses,
            {
                "30 1 * * 0 (OR)": REFUTED,
                "30 1 15 * 0 (OR)": REFUTED,
                "30 1 15 * 0 (AND)": INSUFFICIENT_EVIDENCE,
                "30 1 * * L0 (OR)": INSUFFICIENT_EVIDENCE,
                "30 1 15 * * (OR)": REFUTED,
            },
        )

        survivors = report.surviving_results
        self.assertEqual(len(survivors), 2)
        self.assertEqual(
            [result.candidate.expression for result in survivors],
            ["30 1 15 * 0", "30 1 * * L0"],
        )
        self.assertEqual(
            [result.earliest_future for result in survivors],
            [
                datetime(2026, 11, 15, 1, 30, tzinfo=self.timezone),
                datetime(2026, 11, 29, 1, 30, tzinfo=self.timezone),
            ],
        )
        self.assertNotEqual(
            survivors[0].earliest_future,
            survivors[1].earliest_future,
        )
        self.assertEqual(
            survivors[1].sample_occurrences,
            (
                datetime(2026, 10, 25, 1, 30, tzinfo=self.timezone, fold=0),
            ),
        )

        refuted_and = next(
            result
            for result in report.results
            if result.candidate.expression == "30 1 15 * 0" and result.candidate.day_or
        )
        self.assertEqual(len(refuted_and.occurrences_in_gaps), 2)

    def test_report_retains_two_distinct_survivors_and_limited_search_scope(self):
        observation_horizon = datetime(2026, 11, 2, 0, 0, tzinfo=self.timezone)
        report = audit_cron_candidates(
            self.evidence,
            self.candidates,
            self.horizon,
            observation_horizon=observation_horizon,
        )
        text = report.as_text()

        self.assertIn("Search exhaustive: no", text)
        self.assertIn(
            "Observation horizon: 2026-11-02T00:00:00-05:00",
            text,
        )
        self.assertIn("30 1 15 * 0 (AND): insufficient_evidence", text)
        self.assertIn("30 1 * * L0 (OR): insufficient_evidence", text)
        self.assertIn(
            "earliest future: 2026-11-15T01:30:00-05:00",
            text,
        )
        self.assertIn(
            "earliest future: 2026-11-29T01:30:00-05:00",
            text,
        )
        self.assertIn("refuted by occurrence: 2026-11-08T01:30:00-05:00", text)
        self.assertIn("refuted by occurrence: 2026-12-15T01:30:00-05:00", text)

    def test_report_keeps_dst_repeated_occurrences_for_surviving_rule(self):
        evidence = AuditEvidence(
            datetime(2026, 10, 25, 1, 30, tzinfo=self.timezone),
        )
        report = audit_cron_candidates(
            evidence,
            (CronCandidate("30 1 * * 0"),),
            self.horizon,
            observation_horizon=datetime(2026, 11, 2, 0, 0, tzinfo=self.timezone),
        )

        self.assertEqual(report.surviving_results[0].status, INSUFFICIENT_EVIDENCE)
        self.assertEqual(
            report.surviving_results[0].sample_occurrences,
            (
                datetime(2026, 10, 25, 1, 30, tzinfo=self.timezone, fold=0),
                datetime(2026, 11, 1, 1, 30, tzinfo=self.timezone, fold=0),
                datetime(2026, 11, 1, 1, 30, tzinfo=self.timezone, fold=1),
            ),
        )
        self.assertIn("2026-11-01T01:30:00-04:00", report.as_text())
        self.assertIn("2026-11-01T01:30:00-05:00", report.as_text())

    def test_invalid_expression_is_distinct_from_unknown_rule(self):
        report = audit_cron_candidates(
            self.evidence,
            (CronCandidate("not a cron expression"),),
            self.horizon,
        )

        self.assertEqual(report.results[0].status, INVALID_CANDIDATE)
        self.assertIsNotNone(report.results[0].error)
        self.assertEqual(report.surviving_results, ())

    def test_observation_horizon_cannot_split_a_complete_gap(self):
        with self.assertRaises(ValueError):
            audit_cron_candidates(
                self.evidence,
                self.candidates,
                self.horizon,
                observation_horizon=datetime(
                    2026, 11, 8, 12, 0, tzinfo=self.timezone
                ),
            )

    def test_field_combination_search_is_limited_and_marks_truncation(self):
        report = search_field_combinations(
            self.evidence,
            minute_hour_options=("30 1",),
            day_options=(
                "8",
                "13",
                "15",
            ),
            month_options=("*",),
            weekday_options=("0",),
            horizon=self.horizon,
            combinations=("dom", "dow", "dom_or_dow", "dom_and_dow", "last_dow"),
            limit=4,
        )

        self.assertFalse(report.search_exhaustive)
        self.assertTrue(report.truncated)
        self.assertEqual(len(report.results), 4)
        self.assertEqual(
            report.field_combinations,
            ("dom", "dow", "dom_or_dow", "dom_and_dow", "last_dow"),
        )


if __name__ == "__main__":
    unittest.main()
