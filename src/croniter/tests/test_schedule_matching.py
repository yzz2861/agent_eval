from datetime import datetime
from zoneinfo import ZoneInfo

from croniter import (
    CronSchedule,
    OccurrencePair,
    UnpairedOccurrence,
    pair_sampling_and_calibration,
)
from croniter.tests import base


class ScheduleMatchingTest(base.TestCase):
    def setUp(self):
        self.new_york = ZoneInfo("America/New_York")
        self.los_angeles = ZoneInfo("America/Los_Angeles")
        self.sampling = CronSchedule("0 9 * * 1", self.new_york)
        self.calibration = CronSchedule("0 8 * * 2", self.los_angeles)

    def test_dst_month_pairs_same_ordinal_and_looks_up_both_ways(self):
        pairing = pair_sampling_and_calibration(
            self.sampling,
            self.calibration,
            (2026, 3),
            month_timezone=self.new_york,
        )

        self.assertEqual(len(pairing.months), 1)
        month = pairing.months[0]
        self.assertEqual(len(month.sample_occurrences), 5)
        self.assertEqual(len(month.calibration_occurrences), 5)
        self.assertEqual([pair.ordinal for pair in month.pairs], [1, 2, 3, 4, 5])
        self.assertEqual(month.unpaired, ())

        second_pair = month.pairs[1]
        self.assertIsInstance(second_pair, OccurrencePair)
        self.assertEqual(
            second_pair.sample.when.isoformat(),
            "2026-03-09T09:00:00-04:00",
        )
        self.assertEqual(
            second_pair.calibration.when.isoformat(),
            "2026-03-10T08:00:00-07:00",
        )
        self.assertIs(month.lookup_occurrence(second_pair.sample.when), second_pair)
        self.assertIs(month.lookup_occurrence(second_pair.calibration.when), second_pair)
        self.assertIs(month.lookup_ordinal(2), second_pair)
        self.assertIs(pairing.lookup_ordinal((2026, 3), 2), second_pair)
        self.assertIs(pairing.lookup_occurrence(second_pair.sample.when), second_pair)
        self.assertIs(pairing.lookup_occurrence(second_pair.calibration.when), second_pair)

    def test_month_span_reports_explicit_unpaired_fourth_sample(self):
        calibration = CronSchedule("0 8 * * 1#1,1#2,1#3", self.los_angeles)
        pairing = pair_sampling_and_calibration(
            self.sampling,
            calibration,
            (2026, 3),
            (2026, 4),
            month_timezone=self.new_york,
        )

        self.assertEqual([month.month for month in pairing.months], [(2026, 3), (2026, 4)])
        april = pairing.months[1]
        self.assertEqual(len(april.sample_occurrences), 4)
        self.assertEqual(len(april.calibration_occurrences), 3)
        self.assertEqual([pair.ordinal for pair in april.pairs], [1, 2, 3])
        self.assertEqual(len(april.unpaired), 1)

        unpaired = april.unpaired[0]
        self.assertIsInstance(unpaired, UnpairedOccurrence)
        self.assertEqual(unpaired.side, "sample")
        self.assertEqual(unpaired.occurrence.ordinal, 4)
        self.assertEqual(
            unpaired.occurrence.when.isoformat(),
            "2026-04-27T09:00:00-04:00",
        )
        self.assertIs(april.lookup_occurrence(unpaired.occurrence.when), unpaired)
        self.assertIs(april.lookup_ordinal(4), unpaired)
        self.assertIs(pairing.lookup_ordinal((2026, 4), 4), unpaired)
        self.assertIs(pairing.lookup_occurrence(unpaired.occurrence.when), unpaired)
        self.assertEqual(pairing.pairs, pairing.months[0].pairs + april.pairs)

    def test_hot_zone_window_filters_occurrences_before_pairing(self):
        window = (
            datetime(2026, 3, 16, 8, tzinfo=self.new_york),
            datetime(2026, 3, 17, 10, tzinfo=self.new_york),
        )
        pairing = pair_sampling_and_calibration(
            self.sampling,
            self.calibration,
            (2026, 3),
            month_timezone=self.new_york,
            hot_zone_window=window,
        )

        month = pairing.months[0]
        self.assertEqual(
            [occurrence.ordinal for occurrence in month.sample_occurrences],
            [3],
        )
        self.assertEqual(month.calibration_occurrences, ())
        self.assertEqual(month.pairs, ())
        self.assertEqual(len(month.unpaired), 1)
        self.assertEqual(month.unpaired[0].side, "sample")
        self.assertEqual(
            month.unpaired[0].reason,
            "no calibration occurrence with the same monthly ordinal inside the hot-zone window",
        )
        with self.assertRaises(KeyError):
            month.lookup_occurrence(
                datetime(2026, 3, 2, 9, tzinfo=self.new_york),
            )

    def test_month_timezone_must_be_explicit_for_different_timezones(self):
        with self.assertRaisesRegex(
            ValueError,
            "month_timezone is required when the two schedules use different timezones",
        ):
            pair_sampling_and_calibration(
                self.sampling,
                self.calibration,
                (2026, 3),
            )

    def test_same_timezone_defines_month_without_explicit_argument(self):
        calibration = CronSchedule("0 8 * * 1#1,1#2,1#3,1#4,1#5", self.new_york)
        pairing = pair_sampling_and_calibration(
            self.sampling,
            calibration,
            (2026, 3),
        )

        self.assertIs(pairing.month_timezone, self.new_york)
        self.assertEqual(len(pairing.months[0].pairs), 5)
        self.assertEqual(pairing.months[0].unpaired, ())

    def test_extra_calibration_is_reported_as_unpaired(self):
        sampling = CronSchedule("0 9 * * 1#1,1#2,1#3", self.new_york)
        calibration = CronSchedule("0 8 * * 1#1,1#2,1#3,1#4", self.new_york)
        pairing = pair_sampling_and_calibration(sampling, calibration, (2026, 4))

        unpaired = pairing.months[0].unpaired[0]
        self.assertEqual(unpaired.side, "calibration")
        self.assertEqual(unpaired.occurrence.ordinal, 4)
        self.assertIs(pairing.lookup_occurrence(unpaired.occurrence.when), unpaired)

    def test_naive_hot_zone_window_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "timezone-aware"):
            pair_sampling_and_calibration(
                self.sampling,
                self.calibration,
                (2026, 3),
                month_timezone=self.new_york,
                hot_zone_window=(
                    datetime(2026, 3, 10),
                    datetime(2026, 3, 31),
                ),
            )


if __name__ == "__main__":
    base.unittest.main()
