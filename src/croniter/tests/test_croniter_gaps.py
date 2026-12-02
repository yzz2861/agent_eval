#!/usr/bin/env python

import unittest
from datetime import datetime, timedelta

from croniter import (
    CroniterExpansionLimitError,
    croniter_boundaries,
    croniter_coverage_gaps,
)
from croniter.tests import base


class CroniterCoverageGapTest(base.TestCase):
    def test_cross_month_gap_can_be_traced_from_both_sides(self):
        sites = {
            "north": "0 0 * 12 *",
            "south": "0 0 15 1 *",
        }
        gaps = croniter_coverage_gaps(
            sites,
            datetime(2026, 12, 1),
            datetime(2027, 1, 31),
            max_gap=timedelta(hours=36),
        )
        cross_month = [gap for gap in gaps if gap.start.month == 12 and gap.end.month == 1]
        self.assertEqual(len(cross_month), 1)
        gap = cross_month[0]
        self.assertEqual(gap.start, datetime(2026, 12, 31))
        self.assertEqual(gap.end, datetime(2027, 1, 15))
        self.assertEqual(gap.duration, timedelta(hours=360))
        self.assertIs(gap.before, gap["before"])
        self.assertEqual(gap.before.sources, ("north",))
        self.assertEqual(gap.after.sources, ("south",))
        self.assertEqual(gap.before.expression, "0 0 * 12 *")
        self.assertEqual(gap.after.expression, "0 0 15 1 *")
        self.assertEqual(gap.previous_source, "north")
        self.assertEqual(gap.next_source, "south")

    def test_coincident_boundaries_are_merged_and_endpoints_count(self):
        boundaries = croniter_boundaries(
            [("north", "0 0 * * *"), ("south", "0 0 * * *")],
            datetime(2026, 12, 1, 6),
            datetime(2026, 12, 2, 18),
        )
        self.assertEqual(
            [boundary.time for boundary in boundaries],
            [
                datetime(2026, 12, 1, 6),
                datetime(2026, 12, 2),
                datetime(2026, 12, 2, 18),
            ],
        )
        self.assertEqual(boundaries[0].sources, ())
        self.assertEqual(boundaries[1].sources, ("north", "south"))
        self.assertEqual(boundaries[1].expressions, ("0 0 * * *",))
        self.assertEqual(boundaries[2].sources, ())

    def test_endpoint_gaps_have_no_source_on_the_open_side(self):
        gaps = croniter_coverage_gaps(
            {"only": "0 0 1 * *"},
            datetime(2026, 12, 2),
            datetime(2027, 1, 1),
        )
        self.assertEqual(len(gaps), 1)
        self.assertIsNone(gaps[0].before_source)
        self.assertEqual(gaps[0].after_source, "only")

    def test_threshold_filters_regular_coverage(self):
        gaps = croniter_coverage_gaps(
            {"north": "0 0 * * *", "south": "0 0 * * *"},
            datetime(2026, 12, 1),
            datetime(2027, 1, 1),
            max_gap_hours=36,
        )
        self.assertEqual(gaps, [])

    def test_sparse_expression_expansion_is_bounded(self):
        with self.assertRaises(CroniterExpansionLimitError):
            croniter_coverage_gaps(
                {"dense": "* * * * * *"},
                datetime(2026, 12, 1),
                datetime(2026, 12, 1, 0, 0, 5),
                max_expansions=3,
            )

    def test_sparse_expression_without_matches_returns_endpoint_gap(self):
        gaps = croniter_coverage_gaps(
            {"leap-day": "0 0 29 2 *"},
            datetime(2026, 3, 1),
            datetime(2026, 4, 1),
            max_years_between_matches=1,
        )
        self.assertEqual(len(gaps), 1)
        self.assertEqual(gaps[0].start, datetime(2026, 3, 1))
        self.assertEqual(gaps[0].end, datetime(2026, 4, 1))
        self.assertIsNone(gaps[0].before_source)
        self.assertIsNone(gaps[0].after_source)


if __name__ == "__main__":
    unittest.main()
