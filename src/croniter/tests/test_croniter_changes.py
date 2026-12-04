#!/usr/bin/env python

import json
import unittest
from datetime import datetime, timedelta, timezone

from croniter import (
    ChangeManifest,
    CroniterBadCronError,
    CroniterBadDateError,
    CroniterError,
    PublishedTrigger,
    change_manifest,
    croniter,
    croniter_change_manifest,
)
from croniter.tests import base


# 2026-12-07 is a Monday and 2026-12-13 is the following Sunday.
MONDAY_09 = datetime(2026, 12, 7, 9, 0)
SUNDAY_09 = datetime(2026, 12, 13, 9, 0)
DAILY_09_WEEK = [datetime(2026, 12, day, 9, 0) for day in range(7, 14)]
WEEKDAY_09 = DAILY_09_WEEK[:5]
WEEKEND_09 = DAILY_09_WEEK[5:]
TZ8 = timezone(timedelta(hours=8))


class CroniterChangeManifestTest(base.TestCase):
    def test_effective_trigger_is_retained_and_traceable_to_label(self):
        # The rollout instant is exactly the first printed trigger.  A naive
        # croniter seeded at that instant advances past it, so the manifest must
        # use inclusive window matching to keep the printed label.
        self.assertNotEqual(
            croniter("0 9 * * 1-5", MONDAY_09).get_next(datetime),
            MONDAY_09,
        )

        manifest = croniter_change_manifest("0 9 * * 1-5", DAILY_09_WEEK, MONDAY_09)

        self.assertIsInstance(manifest, ChangeManifest)
        self.assertEqual(manifest.retained_times, WEEKDAY_09)
        self.assertEqual(manifest.removed_times, WEEKEND_09)
        self.assertEqual(manifest.added, [])
        self.assertEqual(manifest.retained_count, 5)
        self.assertEqual(manifest.removed_count, 2)
        self.assertEqual(manifest.added_count, 0)

        # The retained entry at the effective instant is the exact original
        # printed identity object, not a recomputed datetime.
        self.assertIs(manifest.retained[0], DAILY_09_WEEK[0])
        self.assertEqual(manifest.retained[0], MONDAY_09)
        self.assertIn(MONDAY_09, manifest.retained_times)
        self.assertNotIn(MONDAY_09, manifest.removed_times)

        # The kept alias exposes the same bucket.
        self.assertEqual(manifest.kept, manifest.retained)
        self.assertIs(manifest.kept[0], DAILY_09_WEEK[0])
        self.assertEqual(manifest.kept_times, manifest.retained_times)

    def test_added_moments_are_listed_separately(self):
        window_end = datetime(2026, 12, 13, 23, 59)
        manifest = croniter_change_manifest(
            "0 9,18 * * *",
            DAILY_09_WEEK,
            MONDAY_09,
            window_start=MONDAY_09,
            window_end=window_end,
        )

        expected_evenings = [datetime(2026, 12, day, 18, 0) for day in range(7, 14)]
        self.assertEqual(manifest.added, expected_evenings)
        self.assertEqual(manifest.retained_times, DAILY_09_WEEK)
        self.assertEqual(manifest.removed, [])
        # Original label objects survive in the retained bucket.
        self.assertIs(manifest.retained[3], DAILY_09_WEEK[3])

    def test_added_and_removed_in_same_manifest(self):
        published = list(WEEKDAY_09)
        manifest = croniter_change_manifest(
            "0 10 * * 1-5",
            published,
            MONDAY_09,
            window_start=MONDAY_09,
            window_end=datetime(2026, 12, 11, 23, 59),
        )

        self.assertEqual(manifest.retained, [])
        self.assertEqual(manifest.removed, published)
        self.assertIs(manifest.removed[0], published[0])
        self.assertEqual(
            manifest.added,
            [datetime(2026, 12, day, 10, 0) for day in range(7, 12)],
        )

    def test_window_endpoints_are_inclusive(self):
        manifest = croniter_change_manifest(
            "0 9 * * *",
            DAILY_09_WEEK,
            window=(MONDAY_09, SUNDAY_09),
        )
        self.assertEqual(manifest.retained_times, DAILY_09_WEEK)
        self.assertEqual(manifest.added, [])
        self.assertEqual(manifest.removed, [])
        self.assertEqual(manifest.window_start, MONDAY_09)
        self.assertEqual(manifest.window_end, SUNDAY_09)

    def test_window_filters_published_identities(self):
        published = [datetime(2026, 12, 1, 9, 0), *DAILY_09_WEEK, datetime(2026, 12, 20, 9, 0)]
        manifest = croniter_change_manifest(
            "0 9 * * *",
            published,
            window_start=MONDAY_09,
            window_end=SUNDAY_09,
        )
        self.assertEqual(len(manifest.published), 7)
        self.assertEqual(manifest.retained_times, DAILY_09_WEEK)
        self.assertEqual(manifest.removed, [])

    def test_horizon_anchors_forward_window_at_effective(self):
        manifest = croniter_change_manifest(
            "0 9 * * *", DAILY_09_WEEK, MONDAY_09, horizon=timedelta(days=7)
        )
        self.assertEqual(manifest.window_start, MONDAY_09)
        self.assertEqual(manifest.window_end, datetime(2026, 12, 14, 9, 0))
        # Inclusive endpoints give eight daily firings in the generated window;
        # the extra Monday endpoint has no printed label and is added.
        self.assertEqual(len(manifest.new_times), 8)
        self.assertEqual(manifest.added, [datetime(2026, 12, 14, 9, 0)])
        self.assertEqual(manifest.retained_times, DAILY_09_WEEK)

        with self.assertRaises(CroniterError):
            croniter_change_manifest("0 9 * * *", DAILY_09_WEEK, horizon=timedelta(days=1))

    def test_published_trigger_labels_are_traceable(self):
        labels = [
            PublishedTrigger(at=instant, label=f"SETTLE-{instant.day:02d}")
            for instant in DAILY_09_WEEK
        ]
        manifest = croniter_change_manifest("0 9 * * 1-5", labels, MONDAY_09)

        self.assertIs(manifest.retained[0], labels[0])
        self.assertEqual(manifest.retained[0].label, "SETTLE-07")
        self.assertEqual(manifest.retained[-1].label, "SETTLE-11")
        self.assertEqual([item.label for item in manifest.removed], ["SETTLE-12", "SETTLE-13"])
        self.assertEqual(manifest.removed_times, WEEKEND_09)

    def test_mapping_and_object_identities(self):
        class PrintedRow:
            def __init__(self, at, batch_id):
                self.at = at
                self.batch_id = batch_id

        published = [
            {"at": MONDAY_09, "label": "MAP-1"},
            PrintedRow(datetime(2026, 12, 8, 9, 0), "OBJ-2"),
        ]
        manifest = croniter_change_manifest(
            "0 9 * * *",
            published,
            window_start=MONDAY_09,
            window_end=datetime(2026, 12, 8, 9, 0),
        )
        self.assertEqual(manifest.retained_count, 2)
        serialized = manifest.to_dict()
        self.assertEqual(serialized["retained"][0]["label"], "MAP-1")
        self.assertEqual(serialized["retained"][1]["label"], "OBJ-2")
        # The manifest is JSON-serializable.
        json.dumps(serialized, ensure_ascii=False)

    def test_previous_cron_expression_as_published_rule(self):
        manifest = croniter_change_manifest(
            "0 9 * * 1-5", "0 9 * * *", MONDAY_09, window_end=SUNDAY_09
        )
        self.assertEqual(manifest.retained_times, WEEKDAY_09)
        self.assertEqual(manifest.removed_times, WEEKEND_09)
        self.assertEqual(manifest.added, [])

    def test_aware_datetimes_preserve_boundary_identity(self):
        aware_week = [instant.replace(tzinfo=TZ8) for instant in DAILY_09_WEEK]
        effective = MONDAY_09.replace(tzinfo=TZ8)
        manifest = croniter_change_manifest("0 9 * * 1-5", aware_week, effective)

        self.assertIs(manifest.retained[0], aware_week[0])
        self.assertEqual(manifest.retained_times[0], effective)
        self.assertEqual(
            manifest.removed_times,
            [instant.replace(tzinfo=TZ8) for instant in WEEKEND_09],
        )

    def test_render_and_dict_shape(self):
        manifest = croniter_change_manifest("0 9 * * 1-5", DAILY_09_WEEK, MONDAY_09)
        text = manifest.render()
        self.assertEqual(text, str(manifest))
        self.assertIn("Cron change manifest", text)
        self.assertIn("Retained labels (5)", text)
        self.assertIn("Added moments (0)", text)
        self.assertIn("Published but removed (2)", text)
        self.assertIn("2026-12-12 09:00:00", text)
        self.assertIn("2026-12-07 09:00:00", text)

        data = manifest.to_dict()
        self.assertEqual(data["expression"], "0 9 * * 1-5")
        self.assertEqual(data["effective_at"], "2026-12-07 09:00:00")
        self.assertEqual(len(data["retained"]), 5)
        self.assertIsNone(data["retained"][0]["label"])
        self.assertEqual(data["removed"][0]["at"], "2026-12-12 09:00:00")

    def test_public_alias_is_same_function(self):
        self.assertIs(change_manifest, croniter_change_manifest)
        self.assertIs(croniter_change_manifest, change_manifest)

    def test_validation_errors(self):
        with self.assertRaises(CroniterBadCronError):
            croniter_change_manifest("", DAILY_09_WEEK)
        with self.assertRaises(CroniterBadCronError):
            croniter_change_manifest("not a cron expression", DAILY_09_WEEK)
        with self.assertRaises(CroniterBadCronError):
            croniter_change_manifest("0 9 * * *", "definitely-not-a-cron-or-date")
        with self.assertRaises(CroniterError):
            croniter_change_manifest("0 9 * * *", object())
        with self.assertRaises(CroniterBadDateError):
            croniter_change_manifest("0 9 * * *", "0 9 * * *")
        with self.assertRaises(CroniterError):
            croniter_change_manifest(
                "0 9 * * *",
                DAILY_09_WEEK,
                window_start=SUNDAY_09,
                window_end=MONDAY_09,
            )
        with self.assertRaises(CroniterBadDateError):
            croniter_change_manifest("0 9 * * *", [PublishedTrigger(at="not-a-valid-instant")])


if __name__ == "__main__":
    unittest.main()
