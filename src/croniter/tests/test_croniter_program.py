from datetime import datetime, time, timedelta, timezone
from zoneinfo import ZoneInfo

import pytz

from croniter import (
    AnchorPolicy,
    ProgramDayError,
    compare_program_day_firsts,
    croniter,
    first_program_day_event,
    program_day_anchor,
)
from croniter.tests import base


class CroniterProgramDayTest(base.TestCase):
    def test_fold_anchor_chooses_absolute_first_of_repeated_local_time(self):
        warsaw = ZoneInfo("Europe/Warsaw")

        earliest = program_day_anchor(
            datetime(2024, 10, 27).date(),
            warsaw,
            start_time=time(2, 0),
            policy=AnchorPolicy.EARLIEST,
        )
        latest = program_day_anchor(
            datetime(2024, 10, 27).date(),
            warsaw,
            start_time=time(2, 0),
            policy=AnchorPolicy.LATEST,
        )

        self.assertEqual(earliest.kind, "fold")
        self.assertEqual(
            earliest.start.isoformat(), "2024-10-27T02:00:00+02:00"
        )
        self.assertEqual(latest.start.isoformat(), "2024-10-27T02:00:00+01:00")
        self.assertLess(
            earliest.start.astimezone(timezone.utc),
            latest.start.astimezone(timezone.utc),
        )

        result = compare_program_day_firsts(
            "0 2 * * *",
            datetime(2024, 10, 27).date(),
            warsaw,
            start_time=time(2, 0),
            policy=AnchorPolicy.EARLIEST,
        )
        self.assertEqual(
            result.absolute_first.isoformat(), "2024-10-27T02:00:00+02:00"
        )
        self.assertEqual(
            result.local_first.isoformat(), "2024-10-27T02:00:00+02:00"
        )
        self.assertEqual(
            result.difference,
            timedelta(0),
        )
        self.assertEqual(len(result.events), 2)

    def test_fold_anchor_pytz_uses_the_same_forward_and_reverse_boundary(self):
        warsaw = pytz.timezone("Europe/Warsaw")

        result = first_program_day_event(
            "0 2 * * *",
            datetime(2024, 10, 27).date(),
            warsaw,
            start_time=time(2, 0),
            policy=AnchorPolicy.LATEST,
        )

        self.assertEqual(result.anchor.kind, "fold")
        self.assertEqual(
            result.anchor.start.isoformat(), "2024-10-27T02:00:00+01:00"
        )
        self.assertEqual(result.events, ())
        self.assertIsNone(result.absolute_first)

    def test_fold_anchor_policy_moves_the_program_day_ledger_instant(self):
        warsaw = ZoneInfo("Europe/Warsaw")
        day = datetime(2024, 10, 27).date()

        earliest = first_program_day_event(
            "0 2 * * *",
            day,
            warsaw,
            start_time=time(2, 0),
            policy=AnchorPolicy.EARLIEST,
        )
        latest = first_program_day_event(
            "0 2 * * *",
            day,
            warsaw,
            start_time=time(2, 0),
            policy=AnchorPolicy.LATEST,
        )

        self.assertEqual(
            earliest.anchor.start.astimezone(timezone.utc),
            datetime(2024, 10, 27, 0, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(
            latest.anchor.start.astimezone(timezone.utc),
            datetime(2024, 10, 27, 1, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(len(earliest.events), 2)
        self.assertEqual(latest.events, ())

    def test_reverse_lookup_uses_the_mediated_anchor(self):
        warsaw = ZoneInfo("Europe/Warsaw")
        anchor = program_day_anchor(
            datetime(2024, 10, 27).date(),
            warsaw,
            start_time=time(2, 0),
            policy=AnchorPolicy.LATEST,
        )

        previous = croniter("0 2 * * *", anchor.start).get_prev(datetime)

        self.assertEqual(previous.isoformat(), "2024-10-27T02:00:00+02:00")
        self.assertLess(
            previous.astimezone(timezone.utc),
            anchor.start.astimezone(timezone.utc),
        )

    def test_gap_anchor_is_mediated_without_inventing_a_cron_fire_time(self):
        new_york = ZoneInfo("America/New_York")

        earliest = program_day_anchor(
            datetime(2024, 3, 10).date(),
            new_york,
            start_time=time(2, 30),
            policy=AnchorPolicy.EARLIEST,
        )
        latest = program_day_anchor(
            datetime(2024, 3, 10).date(),
            new_york,
            start_time=time(2, 30),
            policy=AnchorPolicy.LATEST,
        )

        self.assertEqual(earliest.kind, "gap")
        self.assertEqual(
            earliest.start.isoformat(), "2024-03-10T02:30:00-04:00"
        )
        self.assertEqual(
            latest.start.isoformat(), "2024-03-10T02:30:00-05:00"
        )

        result = compare_program_day_firsts(
            "30 2 * * *",
            datetime(2024, 3, 10).date(),
            new_york,
            start_time=time(0, 0),
        )
        self.assertEqual(result.anchor.kind, "normal")
        self.assertEqual(
            result.local_first.isoformat(), "2024-03-10T03:00:00-04:00"
        )
        self.assertEqual(
            result.absolute_first.isoformat(), "2024-03-10T03:00:00-04:00"
        )
        self.assertEqual(len(result.events), 1)

    def test_gap_anchor_pytz_accepts_unlocalized_zone_input(self):
        new_york = pytz.timezone("America/New_York")

        earliest = program_day_anchor(
            datetime(2024, 3, 10).date(),
            new_york,
            start_time=time(2, 30),
            policy=AnchorPolicy.EARLIEST,
        )
        latest = program_day_anchor(
            datetime(2024, 3, 10).date(),
            new_york,
            start_time=time(2, 30),
            policy=AnchorPolicy.LATEST,
        )

        self.assertEqual(
            earliest.start.isoformat(), "2024-03-10T02:30:00-04:00"
        )
        self.assertEqual(
            latest.start.isoformat(), "2024-03-10T02:30:00-05:00"
        )

    def test_gap_anchor_window_skips_the_missing_wall_clock_slot(self):
        new_york = ZoneInfo("America/New_York")

        result = first_program_day_event(
            "30 2 * * *",
            datetime(2024, 3, 10).date(),
            new_york,
            start_time=time(2, 30),
        )

        self.assertEqual(result.anchor.kind, "gap")
        self.assertEqual(
            result.local_first.isoformat(), "2024-03-10T03:00:00-04:00"
        )
        self.assertEqual(
            result.absolute_first.isoformat(), "2024-03-10T03:00:00-04:00"
        )
        self.assertEqual(
            [event.strftime("%H:%M") for event in result.events], ["03:00"]
        )

    def test_cross_midnight_program_day_keeps_input_timezone(self):
        new_york = ZoneInfo("America/New_York")
        day = datetime(2024, 1, 2).date()

        result = first_program_day_event(
            "0 23 2 * *",
            day,
            new_york,
            start_time=time(5, 0),
        )

        self.assertEqual(
            result.anchor.start.isoformat(), "2024-01-02T05:00:00-05:00"
        )
        self.assertEqual(
            result.anchor.end.isoformat(), "2024-01-03T05:00:00-05:00"
        )
        self.assertEqual(
            result.absolute_first.isoformat(), "2024-01-02T23:00:00-05:00"
        )
        self.assertEqual(
            result.local_first.isoformat(), "2024-01-02T23:00:00-05:00"
        )
        self.assertEqual(len(result.events), 1)
        self.assertTrue(result.matches)

    def test_custom_duration_uses_a_fixed_absolute_length(self):
        new_york = ZoneInfo("America/New_York")

        anchor = program_day_anchor(
            datetime(2024, 3, 10).date(),
            new_york,
            start_time=time(2, 30),
            duration=timedelta(hours=12),
        )

        self.assertEqual(anchor.kind, "gap")
        self.assertEqual(
            anchor.start.isoformat(), "2024-03-10T02:30:00-04:00"
        )
        self.assertEqual(
            anchor.end.isoformat(), "2024-03-10T14:30:00-04:00"
        )

    def test_same_local_time_belongs_to_different_accounts_under_fixed_offset(self):
        new_york = ZoneInfo("America/New_York")
        fixed_minus_five = timezone(timedelta(hours=-5))
        day = datetime(2024, 11, 3).date()
        local_wall_time = datetime(2024, 11, 3, 1, 30, tzinfo=new_york)
        fixed_wall_time = local_wall_time.replace(tzinfo=fixed_minus_five)

        dst_result = first_program_day_event("30 1 * * *", day, new_york)
        fixed_result = first_program_day_event("30 1 * * *", day, fixed_minus_five)

        self.assertEqual(
            dst_result.absolute_first.isoformat(), "2024-11-03T01:30:00-04:00"
        )
        self.assertEqual(
            fixed_result.absolute_first.isoformat(), "2024-11-03T01:30:00-05:00"
        )
        self.assertEqual(
            dst_result.absolute_first.astimezone(timezone.utc),
            datetime(2024, 11, 3, 5, 30, tzinfo=timezone.utc),
        )
        self.assertEqual(
            fixed_result.absolute_first.astimezone(timezone.utc),
            datetime(2024, 11, 3, 6, 30, tzinfo=timezone.utc),
        )
        self.assertEqual(
            local_wall_time.replace(tzinfo=None),
            fixed_wall_time.replace(tzinfo=None),
        )

    def test_naive_datetime_is_rejected(self):
        with self.assertRaisesRegex(ProgramDayError, "tzinfo must not be None"):
            program_day_anchor(
                datetime(2024, 1, 1).date(),
                None,
            )

    def test_anchor_policy_accepts_its_string_value(self):
        anchor = program_day_anchor(
            datetime(2024, 10, 27).date(),
            ZoneInfo("Europe/Warsaw"),
            start_time=time(2, 0),
            policy="latest",
        )

        self.assertEqual(anchor.start.isoformat(), "2024-10-27T02:00:00+01:00")
