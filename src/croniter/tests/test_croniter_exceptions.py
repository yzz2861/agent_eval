#!/usr/bin/env python

import unittest
from datetime import date, datetime, timezone
from zoneinfo import ZoneInfo

from croniter import (
    CroniterExceptionLayer,
    ExcludeDayRule,
    IncludeTimeRule,
    croniter,
)
from croniter.tests import base


TZ = ZoneInfo("Asia/Shanghai")


def at(year, month, day, hour=0, minute=0, tz=TZ):
    return datetime(year, month, day, hour, minute, tzinfo=tz)


class CroniterExceptionLayerTest(base.TestCase):
    def test_get_next_and_prev_skip_local_holiday(self):
        layer = CroniterExceptionLayer(
            "0 8 * * *", at(2026, 9, 30, 8), tzinfo=TZ, ret_type=datetime
        )
        layer.add_exclusion("2026-10-01", rule_id="holiday", priority=100)

        self.assertEqual(layer.get_next(datetime), at(2026, 10, 2, 8))
        self.assertEqual(layer.get_current(datetime), at(2026, 10, 2, 8))
        self.assertEqual(layer.get_prev(datetime), at(2026, 9, 30, 8))

        layer.set_current(at(2026, 9, 30, 8))
        self.assertEqual(
            layer.get_next(datetime, update_current=False), at(2026, 10, 2, 8)
        )
        self.assertEqual(layer.get_current(datetime), at(2026, 9, 30, 8))

    def test_shutdown_and_makeup_on_the_same_day(self):
        layer = CroniterExceptionLayer(
            "0 8,12,17 * * *", at(2026, 9, 30), tzinfo=TZ, ret_type=datetime
        )
        layer.add_exclusion("2026-10-01", rule_id="shutdown-line", priority=100)
        layer.add_inclusion(
            ["2026-10-01 09:00", "2026-10-01 14:00"],
            rule_id="makeup-shift",
            priority=200,
        )

        entries = layer.manifest(at(2026, 9, 30), at(2026, 10, 2))
        self.assertEqual(len(entries), 5)
        self.assertEqual(
            [entry.time for entry in entries],
            [
                at(2026, 9, 30, 8),
                at(2026, 9, 30, 12),
                at(2026, 9, 30, 17),
                at(2026, 10, 1, 9),
                at(2026, 10, 1, 14),
            ],
        )
        self.assertEqual(
            [entry.rule_id for entry in entries],
            ["base-cron"] * 3 + ["makeup-shift"] * 2,
        )
        self.assertEqual([entry.local_date for entry in entries[-2:]], [date(2026, 10, 1)] * 2)
        self.assertIn("makeup-shift", str(entries[3]))
        self.assertIn("priority=200", str(entries[3]))

    def test_explicit_priority_can_restore_shutdown(self):
        layer = CroniterExceptionLayer(
            "0 9 * * *", at(2026, 9, 30, 9), tzinfo=TZ, ret_type=datetime
        )
        layer.add_exclusion("2026-10-01", rule_id="maintenance", priority=300)
        layer.add_inclusion(
            "2026-10-01 09:00", rule_id="makeup-shift", priority=200
        )

        result = list(layer.iter_range(at(2026, 9, 30), at(2026, 10, 2, 23)))
        self.assertEqual(result, [at(2026, 9, 30, 9), at(2026, 10, 2, 9)])

        override = CroniterExceptionLayer(
            "0 9 * * *", at(2026, 9, 30, 9), tzinfo=TZ, ret_type=datetime
        )
        override.add_exclusion("2026-10-01", rule_id="maintenance", priority=200)
        override.add_inclusion(
            "2026-10-01 09:00", rule_id="makeup-shift", priority=300
        )

        entries = override.manifest(at(2026, 9, 30), at(2026, 10, 2, 23))
        self.assertEqual(
            [entry.time for entry in entries],
            [at(2026, 9, 30, 9), at(2026, 10, 1, 9), at(2026, 10, 2, 9)],
        )
        self.assertEqual(entries[1].rule_id, "makeup-shift")
        self.assertEqual(entries[1].priority, 300)

    def test_equal_priority_prefers_inclusion_over_exclusion(self):
        layer = CroniterExceptionLayer(
            "0 9 * * *", at(2026, 9, 30, 9), tzinfo=TZ, ret_type=datetime
        )
        layer.add_exclusion("2026-10-01", rule_id="shutdown", priority=100)
        layer.add_inclusion("2026-10-01 09:00", rule_id="makeup", priority=100)

        entries = layer.manifest(at(2026, 9, 30), at(2026, 10, 2, 23))
        self.assertEqual(
            [entry.time for entry in entries],
            [at(2026, 9, 30, 9), at(2026, 10, 1, 9), at(2026, 10, 2, 9)],
        )
        self.assertEqual(entries[1].rule_id, "makeup")

    def test_interval_does_not_repeat_the_same_instant(self):
        layer = CroniterExceptionLayer(
            "0 9 * * *", at(2026, 9, 30), tzinfo=TZ, ret_type=datetime
        )
        layer.add_inclusion(
            ["2026-09-30 09:00", "2026-10-01 09:00", "2026-10-02 09:00"],
            rule_id="makeup-shift",
            priority=200,
        )

        forward = list(layer.iter_range(at(2026, 9, 30), at(2026, 10, 2, 23)))
        self.assertEqual(
            forward, [at(2026, 9, 30, 9), at(2026, 10, 1, 9), at(2026, 10, 2, 9)]
        )

        reverse = list(layer.iter_range(at(2026, 10, 2, 23), at(2026, 9, 30)))
        reverse.reverse()
        self.assertEqual(reverse, forward)

        entries = layer.manifest(at(2026, 9, 30), at(2026, 10, 2, 23))
        self.assertEqual(len(entries), 3)
        self.assertEqual([entry.rule_id for entry in entries], ["makeup-shift"] * 3)

    def test_range_endpoints_and_reverse_order(self):
        layer = CroniterExceptionLayer(
            "0 8 * * *", at(2026, 9, 30, 8), tzinfo=TZ, ret_type=datetime
        )
        layer.add_exclusion("2026-10-01", rule_id="holiday")

        self.assertEqual(
            list(layer.iter_range(at(2026, 9, 30, 8), at(2026, 10, 2, 8))),
            [at(2026, 9, 30, 8), at(2026, 10, 2, 8)],
        )
        self.assertEqual(
            list(
                layer.iter_range(
                    at(2026, 9, 30, 8), at(2026, 10, 2, 8), exclude_ends=True
                )
            ),
            [],
        )
        self.assertEqual(
            list(layer.iter_range(at(2026, 10, 2, 8), at(2026, 9, 30, 8))),
            [at(2026, 10, 2, 8), at(2026, 9, 30, 8)],
        )

    def test_local_day_is_used_instead_of_utc_day(self):
        layer = CroniterExceptionLayer(
            "30 0 * * *", at(2026, 9, 30, 0, 30), tzinfo=TZ, ret_type=datetime
        )
        layer.add_exclusion("2026-10-01", rule_id="holiday")

        entries = layer.manifest(at(2026, 9, 30, 0, 30), at(2026, 10, 2, 0, 30))
        self.assertEqual(
            [entry.time for entry in entries],
            [at(2026, 9, 30, 0, 30), at(2026, 10, 2, 0, 30)],
        )
        self.assertEqual(entries[0].local_date, date(2026, 9, 30))
        self.assertEqual(entries[1].local_date, date(2026, 10, 2))

    def test_dst_day_is_stepped_by_calendar_day(self):
        tz = ZoneInfo("America/New_York")

        spring = CroniterExceptionLayer(
            "0 0 * * *", at(2024, 3, 9, tz=tz), tzinfo=tz, ret_type=datetime
        )
        spring.add_exclusion("2024-03-10", rule_id="shutdown")
        self.assertEqual(spring.get_next(datetime), at(2024, 3, 11, tz=tz))
        spring.set_current(at(2024, 3, 11, tz=tz))
        self.assertEqual(spring.get_prev(datetime), at(2024, 3, 9, tz=tz))

        fall = CroniterExceptionLayer(
            "0 0 * * *", at(2024, 11, 2, tz=tz), tzinfo=tz, ret_type=datetime
        )
        fall.add_exclusion("2024-11-03", rule_id="shutdown")
        self.assertEqual(fall.get_next(datetime), at(2024, 11, 4, tz=tz))
        fall.set_current(at(2024, 11, 4, tz=tz))
        self.assertEqual(fall.get_prev(datetime), at(2024, 11, 2, tz=tz))

        spring_day = (
            at(2024, 3, 11, tz=tz).astimezone(timezone.utc)
            - at(2024, 3, 10, tz=tz).astimezone(timezone.utc)
        )
        fall_day = (
            at(2024, 11, 4, tz=tz).astimezone(timezone.utc)
            - at(2024, 11, 3, tz=tz).astimezone(timezone.utc)
        )
        self.assertEqual(spring_day.total_seconds(), 23 * 3600)
        self.assertEqual(fall_day.total_seconds(), 25 * 3600)

    def test_get_next_prev_keep_croniter_semantics(self):
        start = at(2026, 9, 30, 10)
        layer = CroniterExceptionLayer(
            "*/5 * * * *", start, tzinfo=TZ, ret_type=datetime
        )
        plain = croniter("*/5 * * * *", start, ret_type=datetime)

        self.assertEqual(layer.get_next(datetime), plain.get_next(datetime))
        self.assertEqual(layer.get_next(datetime), plain.get_next(datetime))
        self.assertEqual(
            layer.get_next(datetime, start_time=at(2026, 9, 30, 10, 20)),
            at(2026, 9, 30, 10, 25),
        )
        self.assertEqual(layer.get_prev(datetime), at(2026, 9, 30, 10, 20))

        layer.set_current(at(2026, 9, 30, 10))
        iterator = layer.all_next(datetime)
        self.assertEqual(
            [next(iterator) for _ in range(3)],
            [at(2026, 9, 30, 10, 5), at(2026, 9, 30, 10, 10), at(2026, 9, 30, 10, 15)],
        )

    def test_naive_mode_matches_croniter(self):
        start = datetime(2026, 9, 30, 9)
        layer = CroniterExceptionLayer("0 9 * * *", start, ret_type=datetime)
        plain = croniter("0 9 * * *", start, ret_type=datetime)
        self.assertEqual(layer.get_next(datetime), plain.get_next(datetime))

        layer.add_exclusion(date(2026, 10, 1), rule_id="holiday")
        self.assertEqual(layer.get_next(datetime), datetime(2026, 10, 2, 9))

    def test_default_return_type_is_timestamp_and_lines_are_printable(self):
        layer = CroniterExceptionLayer(
            "0 9 * * *", at(2026, 9, 30, 9), tzinfo=TZ
        )
        layer.add_exclusion("2026-10-01", rule_id="shutdown")

        nxt = layer.get_next()
        self.assertIsInstance(nxt, float)
        self.assertEqual(nxt, at(2026, 10, 2, 9).timestamp())

        layer.set_current(at(2026, 9, 30, 9))
        self.assertEqual(
            layer.manifest_lines(at(2026, 9, 30, 9), at(2026, 10, 2, 9)),
            [
                "2026-09-30T09:00:00+08:00 | base | base-cron (priority=0)",
                "2026-10-02T09:00:00+08:00 | base | base-cron (priority=0)",
            ],
        )

    def test_rule_objects_and_priority_validation(self):
        layer = CroniterExceptionLayer(
            "0 9 * * *", at(2026, 9, 30), tzinfo=TZ, ret_type=datetime
        )
        layer.add_rule(
            ExcludeDayRule(("2026-10-01",), rule_id="holiday", priority=100)
        )
        layer.add_rule(
            IncludeTimeRule(("2026-10-01 10:00",), rule_id="makeup", priority=200)
        )

        entries = layer.manifest(at(2026, 9, 30), at(2026, 10, 2, 23))
        self.assertEqual(
            [entry.time for entry in entries],
            [at(2026, 9, 30, 9), at(2026, 10, 1, 10), at(2026, 10, 2, 9)],
        )
        self.assertEqual(entries[1].rule_id, "makeup")

        with self.assertRaises(TypeError):
            layer.add_exclusion("2026-10-02", priority=True)
        with self.assertRaises(TypeError):
            layer.add_inclusion("2026-10-02 09:00", rule_id=None)

    def test_all_next_stops_quietly_when_year_limit_is_explicit(self):
        layer = CroniterExceptionLayer(
            "0 0 31 2 *",
            at(2026, 1, 1),
            tzinfo=TZ,
            ret_type=datetime,
            max_years_between_matches=1,
        )
        self.assertEqual(list(layer.all_next(datetime)), [])


if __name__ == "__main__":
    unittest.main()
