#!/usr/bin/env python
import unittest
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from croniter import (
    CroniterLookupBoundError,
    count_occurrences,
    croniter,
    locate,
)
from croniter.tests import base


class CroniterLocateTest(base.TestCase):
    def test_locate_does_not_move_the_iterator_cursor(self):
        iterator = croniter("0 0 * * *", datetime(2026, 1, 1))
        cursor = iterator.get_current()

        report = iterator.locate(datetime(2026, 1, 3), start=datetime(2026, 1, 1))

        self.assertEqual(iterator.get_current(), cursor)
        self.assertEqual(report.index, 3)
        self.assertTrue(report.matched)

    def test_preview_with_start_time_does_not_move_the_cursor(self):
        iterator = croniter("0 0 * * *", datetime(2026, 1, 1))
        cursor = iterator.get_current()
        preview = iterator.get_next(
            datetime, start_time=datetime(2026, 2, 1), update_current=False
        )

        self.assertEqual(preview, datetime(2026, 2, 2))
        self.assertEqual(iterator.get_current(), cursor)
        self.assertEqual(iterator.get_next(datetime), datetime(2026, 1, 2))

    def test_dst_fold_instants_have_distinct_batches(self):
        tz = ZoneInfo("Europe/Berlin")
        anchor = datetime(2025, 10, 25, 2, 30, tzinfo=tz)
        first = datetime(2025, 10, 26, 0, 30, tzinfo=timezone.utc)
        second = datetime(2025, 10, 26, 1, 30, tzinfo=timezone.utc)

        one = locate("30 2 * * *", first, tz=tz, previous=anchor)
        two = locate("30 2 * * *", second, tz=tz, previous=anchor)

        self.assertEqual(one.occurrence.isoformat(), "2025-10-26T02:30:00+02:00")
        self.assertEqual(two.occurrence.isoformat(), "2025-10-26T02:30:00+01:00")
        self.assertEqual((one.distance, two.distance), (1, 2))
        self.assertNotEqual(one.index, two.index)

    def test_nearest_missed_occurrence_is_reported(self):
        report = locate(
            "0 0 * * *",
            datetime(2026, 1, 10, 0, 2),
            start=datetime(2026, 1, 1),
        )

        self.assertFalse(report.matched)
        self.assertEqual(report.missed_occurrence, datetime(2026, 1, 10))
        self.assertEqual(report.next, datetime(2026, 1, 11))
        self.assertEqual(report.index, 10)

    def test_bound_error_explains_the_upper_bound(self):
        with self.assertRaises(CroniterLookupBoundError) as ctx:
            locate("0 0 31 2 *", datetime(2026, 3, 1), max_years=2)

        self.assertEqual(ctx.exception.upper_bound, datetime(2028, 3, 1))
        self.assertEqual(ctx.exception.max_years_between_matches, 2)
        self.assertIn("upper bound", str(ctx.exception))

    def test_count_between_follows_interval_flags(self):
        start = datetime(2026, 1, 1)
        end = datetime(2026, 1, 10)

        self.assertEqual(count_occurrences("0 0 * * *", start, end), 9)
        self.assertEqual(
            count_occurrences("0 0 * * *", start, end, include_start=True), 10
        )
        self.assertEqual(
            count_occurrences("0 0 * * *", start, end, include_end=False), 8
        )


if __name__ == "__main__":
    unittest.main()
