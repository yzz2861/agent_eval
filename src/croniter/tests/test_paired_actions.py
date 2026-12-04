#!/usr/bin/env python
"""
Tests for the paired source-trigger / before-after action iterator.

The call center snapshot scenario: actions fire a fixed real duration
(40 minutes) before and after every cron trigger.  On the DST fall-back
day the same local trigger time occurs twice; both paired action sets
must remain exactly 40 real minutes from their own actual trigger, and
window lookups must attribute every action to its source trigger.
"""
# -*- coding: utf-8 -*-

from datetime import datetime, timedelta, timezone
from itertools import islice
from zoneinfo import ZoneInfo

from croniter import AFTER, BEFORE, PairedActionIterator, iter_paired
from croniter.tests import base

NYC = ZoneInfo("America/New_York")
UTC = timezone.utc

FOLD_DAY = datetime(2024, 11, 3, 0, 0, tzinfo=NYC)
OFFSET = timedelta(minutes=40)


def utc(dt):
    return dt.astimezone(UTC)


class PairedActionFoldDayTest(base.TestCase):
    """2024-11-03 in America/New_York repeats 01:30 local (EDT then EST)."""

    def setUp(self):
        self.pairs = list(islice(iter_paired("30 1 * * *", FOLD_DAY), 2))

    def test_two_same_named_local_triggers(self):
        first, second = self.pairs
        for pair in (first, second):
            self.assertEqual(
                (pair.trigger.year, pair.trigger.month, pair.trigger.day),
                (2024, 11, 3),
            )
            self.assertEqual((pair.trigger.hour, pair.trigger.minute), (1, 30))
        # Same wall-clock name, different real instants one hour apart.
        self.assertNotEqual(utc(first.trigger), utc(second.trigger))
        self.assertEqual(utc(second.trigger) - utc(first.trigger), timedelta(hours=1))
        self.assertEqual(
            [utc(p.trigger) for p in self.pairs],
            [datetime(2024, 11, 3, 5, 30, tzinfo=UTC), datetime(2024, 11, 3, 6, 30, tzinfo=UTC)],
        )

    def test_each_pair_is_real_40_minutes_from_its_trigger(self):
        for pair in self.pairs:
            self.assertEqual(utc(pair.trigger) - utc(pair.before.fire_at), OFFSET)
            self.assertEqual(utc(pair.after.fire_at) - utc(pair.trigger), OFFSET)
            self.assertEqual(pair.before.offset, -OFFSET)
            self.assertEqual(pair.after.offset, OFFSET)
            self.assertIs(pair.before.trigger, pair.trigger)
            self.assertIs(pair.after.trigger, pair.trigger)

    def test_offsets_follow_real_duration_not_local_minutes(self):
        first, second = self.pairs
        # First trigger (01:30 EDT): 40 real minutes earlier is 00:50 EDT.
        self.assertEqual(
            utc(first.before.fire_at), datetime(2024, 11, 3, 4, 50, tzinfo=UTC)
        )
        self.assertEqual((first.before.fire_at.hour, first.before.fire_at.minute), (0, 50))
        # Second trigger (01:30 EST): 40 real minutes earlier is 01:50 EDT,
        # not 00:50 local -- naive local-minute subtraction would be wrong.
        self.assertEqual(
            utc(second.before.fire_at), datetime(2024, 11, 3, 5, 50, tzinfo=UTC)
        )
        self.assertEqual((second.before.fire_at.hour, second.before.fire_at.minute), (1, 50))
        self.assertEqual(second.before.fire_at.utcoffset(), timedelta(hours=-4))
        # After the second trigger, 40 real minutes lands on 02:10 EST.
        self.assertEqual(
            utc(second.after.fire_at), datetime(2024, 11, 3, 7, 10, tzinfo=UTC)
        )
        self.assertEqual((second.after.fire_at.hour, second.after.fire_at.minute), (2, 10))


class PairedActionWindowTest(base.TestCase):
    def test_window_lookup_recovers_source_trigger(self):
        actions = PairedActionIterator.actions_in_window(
            "30 1 * * *",
            datetime(2024, 11, 3, 5, 40, tzinfo=UTC),
            datetime(2024, 11, 3, 6, 0, tzinfo=UTC),
            tz=NYC,
        )
        self.assertEqual(len(actions), 1)
        action = actions[0]
        self.assertEqual(action.kind, BEFORE)
        self.assertEqual(utc(action.fire_at), datetime(2024, 11, 3, 5, 50, tzinfo=UTC))
        # The source trigger is the *second* 01:30 (the EST one at 06:30 UTC).
        self.assertEqual(utc(action.trigger), datetime(2024, 11, 3, 6, 30, tzinfo=UTC))
        self.assertEqual(action.sequence, 2)

    def test_window_spans_both_duplicated_triggers(self):
        actions = PairedActionIterator.actions_in_window(
            "30 1 * * *",
            datetime(2024, 11, 3, 4, 0, tzinfo=UTC),
            datetime(2024, 11, 3, 8, 0, tzinfo=UTC),
            tz=NYC,
        )
        befores = [a for a in actions if a.kind == BEFORE]
        afters = [a for a in actions if a.kind == AFTER]
        self.assertEqual(len(befores), 2)
        self.assertEqual(len(afters), 2)
        # Both duplicated triggers keep their own actions, 40 real minutes away.
        for action in actions:
            expected = utc(action.trigger) + action.offset
            self.assertEqual(utc(action.fire_at), expected)
        self.assertEqual(
            {utc(a.trigger) for a in befores},
            {datetime(2024, 11, 3, 5, 30, tzinfo=UTC), datetime(2024, 11, 3, 6, 30, tzinfo=UTC)},
        )
        self.assertEqual(sorted(a.sequence for a in actions), [1, 1, 2, 2])

    def test_colliding_actions_keep_their_own_sources(self):
        # On the fold day, "0,20 1 * * *" triggers at 01:00/01:20 EDT and
        # again at 01:00/01:20 EST.  The after-action of the 01:00 EDT
        # trigger (05:40 UTC) collides with the before-action of the 01:20
        # EST trigger (06:20 UTC - 40 min = 05:40 UTC).
        actions = PairedActionIterator.actions_in_window(
            "0,20 1 * * *",
            datetime(2024, 11, 3, 5, 40, tzinfo=UTC),
            datetime(2024, 11, 3, 5, 40, tzinfo=UTC),
            tz=NYC,
        )
        self.assertEqual(len(actions), 2)
        by_kind = {a.kind: a for a in actions}
        self.assertEqual(set(by_kind), {BEFORE, AFTER})
        self.assertEqual(utc(by_kind[AFTER].trigger), datetime(2024, 11, 3, 5, 0, tzinfo=UTC))
        self.assertEqual(utc(by_kind[BEFORE].trigger), datetime(2024, 11, 3, 6, 20, tzinfo=UTC))
        self.assertNotEqual(by_kind[AFTER].sequence, by_kind[BEFORE].sequence)
        for action in actions:
            self.assertEqual(utc(action.fire_at), utc(action.trigger) + action.offset)


if __name__ == "__main__":
    import unittest

    unittest.main()
