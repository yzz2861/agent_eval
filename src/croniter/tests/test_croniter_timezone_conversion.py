import datetime
import unittest
import zoneinfo

from croniter import (
    CroniterBadDateError,
    CroniterUnsupportedSyntaxError,
    croniter,
    translate_cron_timezone,
)
from croniter.tests import base


UTC = datetime.timezone.utc


def collect(expression, timezone, window_start, window_end):
    search_start = window_start.astimezone(timezone) - datetime.timedelta(microseconds=1)
    iterator = croniter(expression, search_start, ret_type=datetime.datetime)
    events = []
    while True:
        try:
            event = iterator.get_next(datetime.datetime).astimezone(UTC)
        except CroniterBadDateError:
            return events
        if event > window_end:
            return events
        events.append(event)


def collect_rules(expressions, window_start, window_end):
    events = set()
    for expression in expressions:
        events.update(collect(expression, UTC, window_start, window_end))
    return sorted(events)


class CroniterTimezoneConversionTest(base.TestCase):
    def test_daily_rule_segments_across_dst(self):
        source_tz = zoneinfo.ZoneInfo("America/New_York")
        start = datetime.datetime(2024, 1, 1, tzinfo=UTC)
        end = datetime.datetime(2024, 4, 30, 23, 59, tzinfo=UTC)

        result = translate_cron_timezone("30 1 * * *", source_tz, start, end)

        self.assertTrue(result.requires_segmentation)
        self.assertEqual(result.rule, None)
        self.assertEqual(
            result.conflicting_dates,
            (
                datetime.datetime(2024, 3, 10, 6, 30, tzinfo=UTC),
                datetime.datetime(2024, 3, 11, 5, 30, tzinfo=UTC),
            ),
        )
        self.assertEqual(
            result.segments[0].expressions,
            ("30 6 1-31 1 *", "30 6 1-29 2 *", "30 6 1-10 3 *"),
        )
        self.assertEqual(
            result.segments[1].expressions,
            ("30 5 11-31 3 *", "30 5 1-30 4 *"),
        )
        expected = collect("30 1 * * *", source_tz, start, end)
        actual = collect_rules(
            [expression for segment in result.segments for expression in segment.expressions],
            start,
            end,
        )
        self.assertEqual(actual, expected)

    def test_nth_weekday_rule_without_dst_change_remains_single_rule(self):
        source_tz = zoneinfo.ZoneInfo("Asia/Tokyo")
        start = datetime.datetime(2024, 1, 1, tzinfo=UTC)
        end = datetime.datetime(2024, 12, 31, 23, 59, tzinfo=UTC)

        result = translate_cron_timezone("0 9 * * mon#1", source_tz, start, end)

        self.assertFalse(result.requires_segmentation)
        self.assertEqual(result.rule, "0 0 * 1,2,3,4,5,6,7,8,9,10,11,12 mon#1")
        expected = collect("0 9 * * mon#1", source_tz, start, end)
        actual = collect_rules([result.rule], start, end)
        self.assertEqual(actual, expected)

    def test_nth_weekday_dst_and_calendar_shift_gives_counterexample(self):
        source_tz = zoneinfo.ZoneInfo("Pacific/Auckland")
        start = datetime.datetime(2024, 2, 1, tzinfo=UTC)
        end = datetime.datetime(2024, 7, 31, 23, 59, tzinfo=UTC)

        result = translate_cron_timezone("0 0 * * mon#1", source_tz, start, end)

        self.assertTrue(result.requires_segmentation)
        self.assertIs(result.conflicting_dates, result.segment_boundary)
        self.assertEqual(
            result.conflicting_dates,
            (
                datetime.datetime(2024, 3, 3, 11, tzinfo=UTC),
                datetime.datetime(2024, 3, 31, 11, tzinfo=UTC),
            ),
        )
        self.assertEqual(result.segments[1].expressions, ("0 11 * 3 sun#5",))
        expected = collect("0 0 * * mon#1", source_tz, start, end)
        actual = collect_rules(
            [expression for segment in result.segments for expression in segment.expressions],
            start,
            end,
        )
        self.assertEqual(actual, expected)

    def test_nth_weekday_across_years_avoids_duplicate_month_matches(self):
        source_tz = zoneinfo.ZoneInfo("Asia/Tokyo")
        start = datetime.datetime(2024, 1, 1, tzinfo=UTC)
        end = datetime.datetime(2025, 1, 31, 23, 59, tzinfo=UTC)

        result = translate_cron_timezone("0 9 * * mon#1", source_tz, start, end)

        self.assertFalse(result.requires_segmentation)
        self.assertIsNone(result.rule)
        self.assertEqual(
            result.segments[0].expressions,
            (
                "0 0 * 1,2,3,4,5,6,7,8,9,10,11,12 mon#1 0 2024",
                "0 0 * 1 mon#1 0 2025",
            ),
        )
        expected = collect("0 9 * * mon#1", source_tz, start, end)
        actual = collect_rules(result.segments[0].expressions, start, end)
        self.assertEqual(actual, expected)

    def test_daily_across_years_uses_year_bounded_seven_field_rules(self):
        source_tz = zoneinfo.ZoneInfo("America/New_York")
        start = datetime.datetime(2024, 12, 31, tzinfo=UTC)
        end = datetime.datetime(2025, 1, 2, 23, 59, tzinfo=UTC)

        result = translate_cron_timezone("0 0 * * *", source_tz, start, end)
        expressions = [
            expression
            for segment in result.segments
            for expression in segment.expressions
        ]

        self.assertEqual(
            expressions,
            [
                "0 5 31-31 12 * 0 2024",
                "0 5 1-2 1 * 0 2025",
            ],
        )
        expected = collect("0 0 * * *", source_tz, start, end)
        actual = collect_rules(expressions, start, end)
        self.assertEqual(actual, expected)

    def test_rejects_undeclared_cron_subset(self):
        start = datetime.datetime(2024, 1, 1, tzinfo=UTC)
        end = datetime.datetime(2024, 1, 31, tzinfo=UTC)
        with self.assertRaises(CroniterUnsupportedSyntaxError):
            translate_cron_timezone("0 0 * * mon,wed", UTC, start, end)
        with self.assertRaises(CroniterUnsupportedSyntaxError):
            translate_cron_timezone("0 */6 * * *", UTC, start, end)
        with self.assertRaises(CroniterUnsupportedSyntaxError):
            translate_cron_timezone("0 0 * * * 0", UTC, start, end)
        with self.assertRaises(CroniterUnsupportedSyntaxError):
            translate_cron_timezone("0 0 * * 1#1,2#1", UTC, start, end)

    def test_croniter_classmethod_matches_module_entrypoint(self):
        start = datetime.datetime(2024, 1, 1, tzinfo=UTC)
        end = datetime.datetime(2024, 12, 31, 23, 59, tzinfo=UTC)
        source_tz = zoneinfo.ZoneInfo("Asia/Tokyo")

        result = croniter.translate_to_timezone("0 9 * * mon#1", source_tz, start, end)

        self.assertEqual(result.rule, "0 0 * 1,2,3,4,5,6,7,8,9,10,11,12 mon#1")

    def test_window_includes_triggers_on_both_bounds(self):
        start = datetime.datetime(2024, 1, 1, 6, 30, tzinfo=UTC)
        end = datetime.datetime(2024, 1, 2, 6, 30, tzinfo=UTC)

        result = translate_cron_timezone(
            "30 1 * * *",
            zoneinfo.ZoneInfo("America/New_York"),
            start,
            end,
        )

        self.assertEqual(
            result.segments[0].start,
            datetime.datetime(2024, 1, 1, 6, 30, tzinfo=UTC),
        )
        self.assertEqual(
            result.segments[0].end,
            datetime.datetime(2024, 1, 2, 6, 30, tzinfo=UTC),
        )


if __name__ == "__main__":
    unittest.main()
