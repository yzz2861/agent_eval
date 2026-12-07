#!/usr/bin/env python

import unittest
import zoneinfo
from datetime import datetime, timedelta, timezone

from croniter import (
    TimezoneSchedule,
    croniter,
    croniter_range,
    croniter_range_timezones,
)
from croniter.tests import base


UTC = timezone.utc


class CroniterDateLineTest(base.TestCase):
    def test_missing_date_is_skipped_not_shifted_to_midnight(self):
        """Apia moved across the date line, skipping 2011-12-30 entirely.

        A daily 00:20 schedule has no fire time on the missing date.  It must
        resume at 00:20 on 2011-12-31, not manufacture the 00:00 date boundary.
        """
        tz = zoneinfo.ZoneInfo("Pacific/Apia")
        iterator = croniter("20 0 * * *", datetime(2011, 12, 28, 0, 20, tzinfo=tz))
        forward = [iterator.get_next(datetime) for _ in range(3)]
        self.assertEqual(
            [value.isoformat() for value in forward],
            [
                "2011-12-29T00:20:00-10:00",
                "2011-12-31T00:20:00+14:00",
                "2012-01-01T00:20:00+14:00",
            ],
        )
        self.assertNotIn("2011-12-31T00:00:00+14:00", [v.isoformat() for v in forward])

        backward = [iterator.get_prev(datetime) for _ in range(3)]
        self.assertEqual(
            backward,
            [forward[1], forward[0], datetime(2011, 12, 28, 0, 20, tzinfo=tz)],
        )
        self.assertEqual(
            [value.astimezone(UTC) for value in backward],
            [value.astimezone(UTC) for value in (forward[1], forward[0])]
            + [datetime(2011, 12, 28, 0, 20, tzinfo=tz).astimezone(UTC)],
        )

    def test_match_rejects_missing_wall_clock_and_boundary(self):
        tz = zoneinfo.ZoneInfo("Pacific/Apia")
        self.assertFalse(croniter.match("20 0 * * *", datetime(2011, 12, 30, 0, 20, tzinfo=tz)))
        self.assertFalse(croniter.match("20 0 * * *", datetime(2011, 12, 31, 0, 0, tzinfo=tz)))
        self.assertTrue(croniter.match("20 0 * * *", datetime(2011, 12, 31, 0, 20, tzinfo=tz)))

    def test_range_forward_and_reverse_agree(self):
        tz = zoneinfo.ZoneInfo("Pacific/Apia")
        forward = [
            value.isoformat()
            for value in croniter_range(
                datetime(2011, 12, 27, tzinfo=tz), datetime(2012, 1, 2, tzinfo=tz), "20 0 * * *"
            )
        ]
        reverse = [
            value.isoformat()
            for value in croniter_range(
                datetime(2012, 1, 2, tzinfo=tz), datetime(2011, 12, 27, tzinfo=tz), "20 0 * * *"
            )
        ]
        self.assertEqual(
            forward,
            [
                "2011-12-27T00:20:00-10:00",
                "2011-12-28T00:20:00-10:00",
                "2011-12-29T00:20:00-10:00",
                "2011-12-31T00:20:00+14:00",
                "2012-01-01T00:20:00+14:00",
            ],
        )
        self.assertEqual(reverse, list(reversed(forward)))


class TimezoneScheduleTest(base.TestCase):
    def test_explicit_two_segment_date_line_schedule(self):
        old = timezone(timedelta(hours=-10), "OLD")
        new = timezone(timedelta(hours=14), "NEW")
        change = datetime(2011, 12, 30, 10, 0, tzinfo=UTC)
        start = datetime(2011, 12, 28, 0, 20, tzinfo=old)
        schedule = TimezoneSchedule("20 0 * * *", start, [(change, new)])

        forward = [schedule.get_next(datetime) for _ in range(3)]
        self.assertEqual(
            [(value.isoformat(), value.astimezone(UTC).isoformat()) for value in forward],
            [
                ("2011-12-29T00:20:00-10:00", "2011-12-29T10:20:00+00:00"),
                ("2011-12-31T00:20:00+14:00", "2011-12-30T10:20:00+00:00"),
                ("2012-01-01T00:20:00+14:00", "2011-12-31T10:20:00+00:00"),
            ],
        )
        backward = [schedule.get_prev(datetime) for _ in range(3)]
        self.assertEqual(backward, [forward[1], forward[0], start])
        self.assertEqual(
            [value.astimezone(UTC) for value in backward],
            [value.astimezone(UTC) for value in (forward[1], forward[0], start)],
        )
        self.assertEqual(schedule.segment_for(forward[0]).index, 0)
        self.assertEqual(schedule.segment_for(forward[1]).index, 1)
        self.assertTrue(schedule.match(forward[0]))
        self.assertTrue(schedule.match(forward[1]))
        self.assertFalse(schedule.match(datetime(2011, 12, 31, 0, 0, tzinfo=new)))

    def test_duplicate_local_clock_is_two_utc_instants(self):
        old = timezone(timedelta(hours=2), "OLD")
        new = timezone(timedelta(hours=1), "NEW")
        change = datetime(2024, 1, 1, 0, 20, tzinfo=UTC)
        start = datetime(2023, 12, 31, 23, 20, tzinfo=old)
        schedule = TimezoneSchedule("20 * * * *", start, [(change, new)])

        forward = [schedule.get_next(datetime) for _ in range(3)]
        self.assertEqual(
            [(value.isoformat(), value.astimezone(UTC).isoformat()) for value in forward],
            [
                ("2024-01-01T00:20:00+02:00", "2023-12-31T22:20:00+00:00"),
                ("2024-01-01T01:20:00+02:00", "2023-12-31T23:20:00+00:00"),
                ("2024-01-01T01:20:00+01:00", "2024-01-01T00:20:00+00:00"),
            ],
        )
        backward = [schedule.get_prev(datetime) for _ in range(3)]
        self.assertEqual(backward, [forward[1], forward[0], start])

    def test_missing_local_clock_is_not_emitted(self):
        old = timezone(timedelta(hours=1), "OLD")
        new = timezone(timedelta(hours=2), "NEW")
        change = datetime(2024, 1, 1, 0, 20, tzinfo=UTC)
        start = datetime(2023, 12, 31, 23, 20, tzinfo=old)
        schedule = TimezoneSchedule("20 * * * *", start, [(change, new)])

        forward = [schedule.get_next(datetime) for _ in range(3)]
        self.assertEqual(
            [value.isoformat() for value in forward],
            [
                "2024-01-01T00:20:00+01:00",
                "2024-01-01T02:20:00+02:00",
                "2024-01-01T03:20:00+02:00",
            ],
        )
        backward = [schedule.get_prev(datetime) for _ in range(3)]
        self.assertEqual(backward, [forward[1], forward[0], start])

    def test_range_helper_uses_both_segments(self):
        old = timezone(timedelta(hours=-10), "OLD")
        new = timezone(timedelta(hours=14), "NEW")
        change = datetime(2011, 12, 30, 10, 0, tzinfo=UTC)
        values = [
            value.isoformat()
            for value in croniter_range_timezones(
                datetime(2011, 12, 27, tzinfo=old),
                datetime(2012, 1, 2, tzinfo=new),
                "20 0 * * *",
                [(change, new)],
            )
        ]
        self.assertEqual(
            values,
            [
                "2011-12-27T00:20:00-10:00",
                "2011-12-28T00:20:00-10:00",
                "2011-12-29T00:20:00-10:00",
                "2011-12-31T00:20:00+14:00",
                "2012-01-01T00:20:00+14:00",
            ],
        )

    def test_existing_match_and_range_accept_transitions(self):
        old = timezone(timedelta(hours=-10), "OLD")
        new = timezone(timedelta(hours=14), "NEW")
        change = datetime(2011, 12, 30, 10, 0, tzinfo=UTC)
        transitions = [(change, new)]
        self.assertTrue(
            croniter.match(
                "20 0 * * *",
                datetime(2011, 12, 29, 0, 20, tzinfo=old),
                transitions=transitions,
            )
        )
        self.assertTrue(
            croniter.match(
                "20 0 * * *",
                datetime(2011, 12, 31, 0, 20, tzinfo=new),
                transitions=transitions,
            )
        )
        self.assertFalse(
            croniter.match(
                "20 0 * * *",
                datetime(2011, 12, 31, 0, 0, tzinfo=new),
                transitions=transitions,
            )
        )
        values = [
            value.isoformat()
            for value in croniter_range(
                datetime(2011, 12, 27, tzinfo=old),
                datetime(2012, 1, 2, tzinfo=new),
                "20 0 * * *",
                transitions=transitions,
            )
        ]
        self.assertEqual(
            values,
            [
                "2011-12-27T00:20:00-10:00",
                "2011-12-28T00:20:00-10:00",
                "2011-12-29T00:20:00-10:00",
                "2011-12-31T00:20:00+14:00",
                "2012-01-01T00:20:00+14:00",
            ],
        )


if __name__ == "__main__":
    unittest.main()
