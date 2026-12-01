#!/usr/bin/env python

import unittest
import zoneinfo
from datetime import datetime, timezone

from croniter import croniter, croniter_intersect, croniter_intersection
from croniter.tests import base


class CroniterIntersectionTest(base.TestCase):
    def test_forward_intersection_deduplicates_overlapping_candidates(self):
        start = datetime(2024, 1, 1, 0, 0)
        stop = datetime(2024, 1, 1, 12, 0)
        result = list(croniter_intersection(start, stop, "0 * * * *", "0 */2 * * *"))
        self.assertEqual(
            result,
            [datetime(2024, 1, 1, hour) for hour in (0, 2, 4, 6, 8, 10, 12)],
        )

    def test_reverse_intersection_is_mirror_image(self):
        start = datetime(2024, 1, 1, 0, 0)
        stop = datetime(2024, 1, 1, 12, 0)
        forward = list(croniter_intersection(start, stop, "0 * * * *", "0 */2 * * *"))
        reverse = list(croniter_intersection(stop, start, "0 * * * *", "0 */2 * * *"))
        self.assertEqual(forward, list(reversed(reverse)))

    def test_boundary_inclusion_is_independent_per_end(self):
        start = datetime(2024, 1, 1, 0, 0)
        stop = datetime(2024, 1, 1, 0, 10)
        common = ("*/5 * * * *", "*/5 * * * *")

        inclusive = list(croniter_intersection(start, stop, *common))
        self.assertEqual(
            inclusive,
            [datetime(2024, 1, 1, 0, minute) for minute in (0, 5, 10)],
        )

        exclusive = list(croniter_intersection(start, stop, *common, exclude_ends=True))
        self.assertEqual(exclusive, [datetime(2024, 1, 1, 0, 5)])

        start_only = list(croniter_intersection(start, stop, *common, include_stop=False))
        self.assertEqual(
            start_only,
            [datetime(2024, 1, 1, 0, minute) for minute in (0, 5)],
        )

        stop_only = list(croniter_intersection(start, stop, *common, include_start=False))
        self.assertEqual(
            stop_only,
            [datetime(2024, 1, 1, 0, minute) for minute in (5, 10)],
        )

    def test_no_intersection_ends_at_the_finite_boundary(self):
        start = datetime(2024, 1, 1, 0, 0)
        stop = datetime(2024, 1, 1, 12, 0)
        result = list(croniter_intersection(start, stop, "0 0 * * *", "0 12 * * *"))
        self.assertEqual(result, [])

    def test_accepts_two_preconfigured_streams(self):
        start = datetime(2024, 1, 1, 0, 0)
        stop = datetime(2024, 1, 1, 2, 0)
        result = list(
            croniter_intersection(
                croniter("0 * * * *", start),
                croniter("0 * * * *", start),
                start,
                stop,
            )
        )
        self.assertEqual(
            result,
            [datetime(2024, 1, 1, hour) for hour in (0, 1, 2)],
        )

    def test_intersect_alias(self):
        start = datetime(2024, 1, 1, 0, 0)
        stop = datetime(2024, 1, 1, 1, 0)
        self.assertEqual(
            list(croniter_intersect(start, stop, "0 * * * *", "0 * * * *")),
            [datetime(2024, 1, 1, 0), datetime(2024, 1, 1, 1)],
        )

    def test_float_result_type(self):
        start = datetime(2024, 1, 1, 0, 0)
        stop = datetime(2024, 1, 1, 1, 0)
        result = list(croniter_intersection(start, stop, "0 * * * *", "0 * * * *", ret_type=float))
        epoch = datetime(1970, 1, 1)
        self.assertEqual(
            result,
            [(start - epoch).total_seconds(), (stop - epoch).total_seconds()],
        )


class CroniterIntersectionDSTTest(base.TestCase):
    def setUp(self):
        self.tz = zoneinfo.ZoneInfo("America/New_York")
        self.utc = timezone.utc
        self.start = datetime(2021, 11, 7, 0, 0, tzinfo=self.tz)
        self.stop = datetime(2021, 11, 7, 3, 0, tzinfo=self.tz)
        self.local_expr = "30 1 * * *"

    def _intersection(self, utc_expr):
        return list(
            croniter_intersection(
                self.start,
                self.stop,
                utc_expr,
                self.local_expr,
                tz_a=self.utc,
                tz_b=self.tz,
            )
        )

    def test_fold_only_matches_the_utc_instant_named_by_the_utc_expression(self):
        first = self._intersection("30 5 * * *")
        self.assertEqual(len(first), 1)
        self.assertEqual(
            first[0].astimezone(self.utc),
            datetime(2021, 11, 7, 5, 30, tzinfo=self.utc),
        )
        self.assertEqual(first[0].fold, 0)

        second = self._intersection("30 6 * * *")
        self.assertEqual(len(second), 1)
        self.assertEqual(
            second[0].astimezone(self.utc), datetime(2021, 11, 7, 6, 30, tzinfo=self.utc)
        )
        self.assertEqual(second[0].fold, 1)

    def test_both_same_named_instants_are_distinct_when_utc_matches_both(self):
        result = self._intersection("*/30 * * * *")
        self.assertEqual(len(result), 2)
        self.assertEqual(
            [value.astimezone(self.utc) for value in result],
            [
                datetime(2021, 11, 7, 5, 30, tzinfo=self.utc),
                datetime(2021, 11, 7, 6, 30, tzinfo=self.utc),
            ],
        )
        self.assertEqual([value.fold for value in result], [0, 1])

    def test_reverse_search_finds_both_fall_back_instants(self):
        result = list(
            croniter_intersection(
                self.stop,
                self.start,
                self.local_expr,
                "*/30 * * * *",
                tz_a=self.tz,
                tz_b=self.utc,
            )
        )
        self.assertEqual(len(result), 2)
        self.assertEqual(
            [value.astimezone(self.utc) for value in result],
            [
                datetime(2021, 11, 7, 6, 30, tzinfo=self.utc),
                datetime(2021, 11, 7, 5, 30, tzinfo=self.utc),
            ],
        )

    def test_reverse_search_includes_ambiguous_start(self):
        start = datetime(2021, 11, 7, 2, 0, tzinfo=self.tz)
        stop = datetime(2021, 11, 7, 1, 30, tzinfo=self.tz, fold=0)
        result = list(croniter_intersection(start, stop, self.local_expr, self.local_expr))
        self.assertEqual(len(result), 2)
        self.assertEqual([value.fold for value in result], [1, 0])
        self.assertEqual(
            [value.astimezone(self.utc) for value in result],
            [
                datetime(2021, 11, 7, 6, 30, tzinfo=self.utc),
                datetime(2021, 11, 7, 5, 30, tzinfo=self.utc),
            ],
        )

    def test_direction_uses_utc_order_for_equal_local_wall_times(self):
        start = datetime(2021, 11, 7, 1, 30, tzinfo=self.tz, fold=1)
        stop = datetime(2021, 11, 7, 1, 30, tzinfo=self.tz, fold=0)
        result = list(croniter_intersection(start, stop, self.local_expr, self.local_expr))
        self.assertEqual([value.fold for value in result], [1, 0])
        self.assertEqual(
            [value.astimezone(self.utc) for value in result],
            [
                datetime(2021, 11, 7, 6, 30, tzinfo=self.utc),
                datetime(2021, 11, 7, 5, 30, tzinfo=self.utc),
            ],
        )


if __name__ == "__main__":
    unittest.main()
