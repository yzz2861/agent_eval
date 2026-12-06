import datetime

from dateutil.tz import gettz

from croniter import CroniterIntersection, croniter, croniter_intersection

from .base import TestCase


class TestCroniterIntersection(TestCase):
    def test_match_daily_vs_monday(self):
        result = croniter_intersection(
            "30 9 * * *",
            "30 9 * * 1",
            datetime.datetime(2026, 12, 8),  # a Tuesday
            day_or=False,
        )
        self.assertEqual(result.status, CroniterIntersection.MATCH)
        self.assertTrue(result.is_match)
        self.assertTrue(result.is_certain)
        self.assertEqual(result.match, datetime.datetime(2026, 12, 14, 9, 30))
        self.assertEqual(result.certain_until, result.match)

    def test_no_match_within_window(self):
        # both fire daily but never at the same minute
        result = croniter_intersection(
            "30 9 * * *",
            "31 9 * * *",
            datetime.datetime(2026, 12, 8),
            end_time=datetime.datetime(2026, 12, 22),
        )
        self.assertEqual(result.status, CroniterIntersection.NO_MATCH)
        self.assertFalse(result.is_match)
        self.assertTrue(result.is_certain)
        self.assertIsNone(result.match)
        self.assertEqual(result.certain_until, datetime.datetime(2026, 12, 22))

    def test_no_match_when_one_schedule_ends(self):
        # expr_b only fires in 2026; no end_time given, certainty is unbounded
        result = croniter_intersection(
            "0 30 9 * * * 2026",
            "0 0 9 * * * 2026",
            datetime.datetime(2026, 12, 8),
            second_at_beginning=True,
        )
        self.assertEqual(result.status, CroniterIntersection.NO_MATCH)
        self.assertIsNone(result.certain_until)

    def test_budget_exhausted_and_resume(self):
        start = datetime.datetime(2026, 12, 8)
        end = datetime.datetime(2026, 12, 22)
        full = croniter_intersection(
            "30 9 * * *", "30 9 * * 1", start, end_time=end, day_or=False
        )
        self.assertEqual(full.status, CroniterIntersection.MATCH)

        limited = croniter_intersection(
            "30 9 * * *", "30 9 * * 1", start, end_time=end, day_or=False,
            max_iterations=4,
        )
        self.assertEqual(limited.status, CroniterIntersection.BUDGET_EXHAUSTED)
        self.assertFalse(limited.is_certain)
        self.assertEqual(limited.iterations, 4)
        self.assertLess(limited.certain_until, full.match)

        # brute force: no shared fire time at or before certain_until
        fires_a = croniter("30 9 * * *", start, ret_type=datetime.datetime)
        fires_b = croniter("30 9 * * 1", start, ret_type=datetime.datetime, day_or=False)
        set_b = set()
        for _ in range(30):
            set_b.add(fires_b.get_next(datetime.datetime))
        for _ in range(30):
            fire_a = fires_a.get_next(datetime.datetime)
            if fire_a > limited.certain_until:
                break
            self.assertNotIn(fire_a, set_b)

        # resuming from certain_until finds the same match
        resumed = croniter_intersection(
            "30 9 * * *", "30 9 * * 1", limited.certain_until,
            end_time=end, day_or=False,
        )
        self.assertEqual(resumed.status, CroniterIntersection.MATCH)
        self.assertEqual(resumed.match, full.match)

    def test_second_and_year_fields(self):
        result = croniter_intersection(
            "30 0 9 8-21 12 * 2026",
            "30 0 9 15-21 12 1 2026",
            datetime.datetime(2026, 12, 8),
            end_time=datetime.datetime(2026, 12, 22),
            day_or=False,
            second_at_beginning=True,
        )
        self.assertEqual(result.status, CroniterIntersection.MATCH)
        self.assertEqual(result.match, datetime.datetime(2026, 12, 21, 9, 0, 30))

    def test_aware_datetimes_and_tzinfo(self):
        tz_sh = gettz("Asia/Shanghai")
        tz_ny = gettz("America/New_York")
        start = datetime.datetime(2026, 12, 8, tzinfo=tz_sh)
        end = datetime.datetime(2026, 12, 22, tzinfo=tz_sh)
        result = croniter_intersection(
            "30 9 * * *", "30 9 * * 1", start, end_time=end, day_or=False
        )
        self.assertEqual(result.status, CroniterIntersection.MATCH)
        self.assertEqual(result.match.utcoffset(), datetime.timedelta(hours=8))

        # the same instants expressed in another timezone follow that
        # timezone's wall clock: 09:30 in New York, not in Shanghai
        result_ny = croniter_intersection(
            "30 9 * * *",
            "30 9 * * 1",
            start.astimezone(tz_ny),
            end_time=end.astimezone(tz_ny),
            day_or=False,
        )
        self.assertEqual(result_ny.status, CroniterIntersection.MATCH)
        self.assertEqual(
            result_ny.match.replace(tzinfo=None), datetime.datetime(2026, 12, 14, 9, 30)
        )
        self.assertEqual(result_ny.match.utcoffset(), datetime.timedelta(hours=-5))

        # naive start localized through the tzinfo parameter
        result_tz = croniter_intersection(
            "30 9 * * *",
            "30 9 * * 1",
            datetime.datetime(2026, 12, 8),
            end_time=datetime.datetime(2026, 12, 22),
            day_or=False,
            tzinfo=tz_sh,
        )
        self.assertEqual(result_tz.match, result.match)

    def test_float_timestamps(self):
        start = datetime.datetime(2026, 12, 8, tzinfo=datetime.timezone.utc).timestamp()
        end = datetime.datetime(2026, 12, 22, tzinfo=datetime.timezone.utc).timestamp()
        result = croniter_intersection(
            "30 9 * * *", "30 9 * * 1", start, end_time=end, day_or=False
        )
        self.assertEqual(result.status, CroniterIntersection.MATCH)
        self.assertEqual(
            result.match, datetime.datetime(2026, 12, 14, 9, 30, tzinfo=datetime.timezone.utc)
        )

    def test_invalid_arguments(self):
        start = datetime.datetime(2026, 12, 8)
        with self.assertRaises(ValueError):
            croniter_intersection("30 9 * * *", "31 9 * * *", start, max_iterations=0)
        with self.assertRaises(TypeError):
            croniter_intersection("30 9 * * *", "31 9 * * *", start, max_iterations=1.5)
        with self.assertRaises(TypeError):
            croniter_intersection("30 9 * * *", "31 9 * * *", start, max_iterations=True)
        with self.assertRaises(ValueError):
            croniter_intersection(
                "30 9 * * *", "31 9 * * *", start, end_time=start
            )
