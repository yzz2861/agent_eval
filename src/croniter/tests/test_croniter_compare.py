#!/usr/bin/env python

import unittest
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from croniter import croniter, croniter_compare
from croniter.tests import base


class CroniterCompareTest(base.TestCase):
    def assert_only_on_side(self, expression, when, expected_side, opposite):
        itr = croniter(expression, when + timedelta(seconds=1))
        self.assertEqual(itr.get_prev(datetime), when)
        self.assertFalse(croniter.match(opposite, when))
        self.assertIsNotNone(expected_side)

    def test_sunday_seven_and_zero_are_equivalent(self):
        result = croniter_compare(
            "0 0 * * 7", "0 0 * * 0", start_year=2024, end_year=2024, tz=timezone.utc
        )
        self.assertIsNone(result.left_only)
        self.assertIsNone(result.right_only)

    def test_sunday_range_boundary(self):
        result = croniter_compare(
            "0 0 * * 6-7",
            "0 0 * * 6",
            start_year=2024,
            end_year=2024,
            tz=timezone.utc,
        )
        self.assertEqual(result.left_only, datetime(2024, 1, 7, tzinfo=timezone.utc))
        self.assertEqual(result.left_field, "day_of_week")
        self.assertIsNone(result.right_only)
        self.assert_only_on_side(
            "0 0 * * 6-7", result.left_only, result.left_field, "0 0 * * 6"
        )

    def test_leap_february_direction(self):
        result = croniter_compare(
            "0 0 29 2 *",
            "0 0 28 2 *",
            start_year=2023,
            end_year=2024,
            tz=timezone.utc,
        )
        self.assertEqual(result.left_only, datetime(2024, 2, 29, tzinfo=timezone.utc))
        self.assertEqual(result.right_only, datetime(2023, 2, 28, tzinfo=timezone.utc))
        self.assertEqual(result.left_field, "day_of_month")
        self.assertEqual(result.right_field, "day_of_month")
        self.assert_only_on_side(
            "0 0 29 2 *", result.left_only, result.left_field, "0 0 28 2 *"
        )
        self.assert_only_on_side(
            "0 0 28 2 *", result.right_only, result.right_field, "0 0 29 2 *"
        )

    def test_day_or_semantics_are_per_side(self):
        result = croniter_compare(
            "0 0 1 * 3",
            "0 0 1 * 3",
            start_year=2024,
            end_year=2024,
            tz=timezone.utc,
            left_day_or=True,
            right_day_or=False,
        )
        self.assertEqual(result.left_only, datetime(2024, 1, 1, tzinfo=timezone.utc))
        self.assertEqual(result.left_field, "day_of_month")
        self.assertIsNone(result.right_only)

    def test_window_uses_requested_timezone(self):
        result = croniter_compare(
            "0 0 1 * *",
            "0 0 2 * *",
            start_year=2024,
            end_year=2024,
            tz=ZoneInfo("Asia/Shanghai"),
        )
        self.assertEqual(
            result.left_only,
            datetime(2024, 1, 1, tzinfo=ZoneInfo("Asia/Shanghai")),
        )
        self.assertEqual(
            result.left_only.utcoffset(),
            timedelta(hours=8),
        )

    def test_result_is_tuple_like_and_named(self):
        result = croniter_compare(
            "0 0 29 2 *", "0 0 28 2 *", start_year=2023, end_year=2024, tz="UTC"
        )
        left, right = result
        self.assertEqual(left, result.left_only)
        self.assertEqual(right, result.right_only)
        self.assertEqual(result["left_field"], result.left_field)
        self.assertEqual(left[1], "day_of_month")
        self.assertEqual(
            croniter.compare(
                "0 0 29 2 *",
                "0 0 28 2 *",
                start_year=2023,
                end_year=2024,
                tz="UTC",
            ),
            result,
        )


if __name__ == "__main__":
    unittest.main()
