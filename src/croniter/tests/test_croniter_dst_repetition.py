#!/usr/bin/env python
"""
All related DST croniter tests are isolated here.
"""
# -*- coding: utf-8 -*-

import os
import time
import unittest
from datetime import datetime
from zoneinfo import ZoneInfo

from croniter import cron_m, croniter
from croniter.tests import base

ORIG_OVERFLOW32B_MODE = cron_m.OVERFLOW32B_MODE


class CroniterDST138Test(base.TestCase):
    """
    See https://github.com/kiorky/croniter/issues/138.
    """

    _tz = "UTC"

    def setUp(self):
        self._time = os.environ.setdefault("TZ", "")
        self.base = datetime(2024, 1, 25, 4, 46)
        self.iter = croniter("*/5 * * * *", self.base)
        self.results = [
            datetime(2024, 1, 25, 4, 50),
            datetime(2024, 1, 25, 4, 55),
            datetime(2024, 1, 25, 5, 0),
        ]
        self.tzname, self.timezone = time.tzname, time.timezone

    def tearDown(self):
        cron_m.OVERFLOW32B_MODE = ORIG_OVERFLOW32B_MODE
        if not self._time:
            del os.environ["TZ"]
        else:
            os.environ["TZ"] = self._time
        time.tzset()

    def test_issue_138_dt_to_ts_32b(self):
        """
        test local tz, forcing 32b mode.
        """
        self._test(m32b=True)

    def test_issue_138_dt_to_ts_n(self):
        """
        test local tz, forcing non 32b mode.
        """
        self._test(m32b=False)

    def _test(self, tz="UTC", m32b=True):
        cron_m.OVERFLOW32B_MODE = m32b
        os.environ["TZ"] = tz
        time.tzset()
        res = [self.iter.get_next(datetime) for i in range(3)]
        self.assertEqual(res, self.results)


class CroniterDST138TestLocal(CroniterDST138Test):
    _tz = "UTC-8"


class CroniterDSTPreviewCursorTest(base.TestCase):
    """Prefetched fall-back occurrences must survive a cursor restore."""

    def test_prefetch_does_not_acknowledge_second_repeated_local_time(self):
        tz = ZoneInfo("Europe/Berlin")
        start = datetime(2025, 10, 26, 1, 0, tzinfo=tz)
        it = croniter("30 2 * * *", start)

        first = it.get_next(datetime)
        self.assertEqual(first.isoformat(), "2025-10-26T02:30:00+02:00")
        acknowledged = it.get_current()

        previewed = []
        lookahead = first
        for _ in range(10):
            lookahead = it.get_next(
                datetime, start_time=lookahead, update_current=False
            )
            previewed.append(lookahead)

        self.assertEqual(
            [value.isoformat() for value in previewed[:3]],
            [
                "2025-10-26T02:30:00+01:00",
                "2025-10-27T02:30:00+01:00",
                "2025-10-28T02:30:00+01:00",
            ],
        )
        # Only ``first`` was acknowledged.  Looking ahead must not move the
        # cursor to any of the ten prefetched occurrences.
        self.assertEqual(it.get_current(), acknowledged)

        # Simulate a restart that only persisted the acknowledged cursor.
        it.set_current(datetime.fromtimestamp(acknowledged, tz=tz))
        resumed = it.get_next(datetime)
        self.assertEqual(resumed.isoformat(), previewed[0].isoformat())
        self.assertEqual(resumed.timestamp(), previewed[0].timestamp())

    def test_prev_preview_from_start_keeps_cursor(self):
        tz = ZoneInfo("Europe/Berlin")
        start = datetime(2025, 10, 26, 1, 0, tzinfo=tz)
        it = croniter("30 2 * * *", start)
        cursor = it.get_current()

        previous = []
        lookbehind = start
        for _ in range(3):
            lookbehind = it.get_prev(
                datetime, start_time=lookbehind, update_current=False
            )
            previous.append(lookbehind.isoformat())

        self.assertEqual(
            previous,
            [
                "2025-10-25T02:30:00+02:00",
                "2025-10-24T02:30:00+02:00",
                "2025-10-23T02:30:00+02:00",
            ],
        )
        self.assertEqual(it.get_current(), cursor)

        # A preview calculated from a different instant must not leak into the
        # next acknowledged read either.
        later = datetime(2025, 10, 27, 0, 0, tzinfo=tz)
        self.assertEqual(
            it.get_prev(datetime, start_time=later, update_current=False).isoformat(),
            "2025-10-26T02:30:00+01:00",
        )
        self.assertEqual(it.get_current(), cursor)
        self.assertEqual(
            it.get_next(datetime).isoformat(), "2025-10-26T02:30:00+02:00"
        )


if __name__ == "__main__":
    unittest.main()
