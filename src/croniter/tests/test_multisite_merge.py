#!/usr/bin/env python
"""
Tests for multi-site cron confluence into ordered UTC batches.

The billing scenario pins down the tricky requirements:

* several sites keep their own cron/timezone/iteration configuration;
* occurrences from all sites are merged into UTC-ordered batches;
* a batch at a collision instant lists every site and its local identifier;
* forward/reverse cursors and identifier lookup work;
* DST fall-back produces two distinguishable local records for one city,
  while another city's record at the same UTC instant joins the batch.
"""

import json
import unittest
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytz

from croniter import (
    CroniterError,
    MultiSiteMerger,
    SiteConfig,
    merge_sites,
)
from croniter.merge import CronBatchMerger, merge_crons
from croniter.multisite import (
    OccurrenceNotFoundError,
    UnknownSiteError,
    build_occurrence_id,
    collision_map,
    parse_occurrence_id,
)
from croniter.multi_site import SiteConfig as SiteConfigUnderscore
from croniter.tests import base

UTC = timezone.utc


def utc(text):
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


# Canonical cross-region billing layout around the 2024-11-03 US fall-back.
#
# * newyork  : "30 1 * * *" America/New_York  -> two 01:30 records (05:30Z / 06:30Z)
# * shanghai : "30 13 * * *" Asia/Shanghai    -> 13:30 +08:00 == 05:30Z
# * tokyo    : "30 15 * * *" Asia/Tokyo       -> 15:30 +09:00 == 06:30Z
# * utc_clock: "30 5 * * *" UTC              -> 05:30Z
CANONICAL_SITES = [
    {"site_id": "newyork", "cron": "30 1 * * *", "timezone": "America/New_York"},
    ("shanghai", "30 13 * * *", "Asia/Shanghai"),
    ["tokyo", "30 15 * * *", "Asia/Tokyo"],
    {"site_id": "utc_clock", "cron": "30 5 * * *", "timezone": "UTC"},
]

WINDOW_START = utc("2024-11-02T00:00:00+00:00")
WINDOW_END = utc("2024-11-05T00:00:00+00:00")
FOLD_EARLIER_UTC = utc("2024-11-03T05:30:00+00:00")  # 01:30 EDT (-04:00)
FOLD_LATER_UTC = utc("2024-11-03T06:30:00+00:00")  # 01:30 EST (-05:00)


class IdentifierTest(base.TestCase):
    def test_identifier_roundtrip_and_offset_disambiguates_folds(self):
        earlier = datetime(2024, 11, 3, 1, 30, tzinfo=ZoneInfo("America/New_York"), fold=0)
        later = earlier.replace(fold=1)
        id_earlier = build_occurrence_id("newyork", earlier)
        id_later = build_occurrence_id("newyork", later)
        self.assertEqual(id_earlier, "newyork|2024-11-03T01:30:00-04:00")
        self.assertEqual(id_later, "newyork|2024-11-03T01:30:00-05:00")
        self.assertNotEqual(id_earlier, id_later)

        ref_earlier = parse_occurrence_id(id_earlier)
        ref_later = parse_occurrence_id(id_later)
        self.assertEqual(ref_earlier.site_id, "newyork")
        self.assertEqual(ref_earlier.target_utc(), FOLD_EARLIER_UTC)
        self.assertEqual(ref_later.target_utc(), FOLD_LATER_UTC)

    def test_tolerant_identifier_styles(self):
        ref = parse_occurrence_id("newyork:2024-11-03T01:30:00-05:00#fold=1")
        self.assertEqual(ref.site_id, "newyork")
        self.assertEqual(ref.fold, 1)
        self.assertEqual(ref.target_utc(), FOLD_LATER_UTC)

        ref_tuple = parse_occurrence_id(("shanghai", utc("2024-11-03T05:30:00+00:00")))
        self.assertEqual(ref_tuple.site_id, "shanghai")
        self.assertEqual(ref_tuple.target_utc(), FOLD_EARLIER_UTC)

    def test_unparseable_identifier(self):
        with self.assertRaises(OccurrenceNotFoundError):
            parse_occurrence_id("no datetime here")


class DstConfluenceTest(base.TestCase):
    def make_merger(self, use_pytz=False):
        sites = [dict(spec) if isinstance(spec, dict) else list(spec) for spec in CANONICAL_SITES]
        if use_pytz:
            sites[0] = {
                "site_id": "newyork",
                "cron": "30 1 * * *",
                "timezone": pytz.timezone("America/New_York"),
            }
        merger = MultiSiteMerger(sites, name="crosszone-billing")
        merger.validate()
        return merger

    def test_window_batches_are_ordered_utc_and_list_all_sites(self):
        merger = self.make_merger()
        batches = merger.batches_between(WINDOW_START, WINDOW_END)
        observed = [(batch.utc_dt.isoformat(), batch.site_ids) for batch in batches]
        expected = [
            ("2024-11-02T05:30:00+00:00", ["newyork", "shanghai", "utc_clock"]),
            ("2024-11-02T06:30:00+00:00", ["tokyo"]),
            ("2024-11-03T05:30:00+00:00", ["newyork", "shanghai", "utc_clock"]),
            ("2024-11-03T06:30:00+00:00", ["newyork", "tokyo"]),
            ("2024-11-04T05:30:00+00:00", ["shanghai", "utc_clock"]),
            ("2024-11-04T06:30:00+00:00", ["newyork", "tokyo"]),
        ]
        self.assertEqual(observed, expected)
        self.assertTrue(
            all(
                batches[index].utc_dt <= batches[index + 1].utc_dt
                for index in range(len(batches) - 1)
            )
        )

    def test_dst_fold_records_distinguishable_and_cross_city_merge(self):
        for use_pytz in (False, True):
            with self.subTest(use_pytz=use_pytz):
                merger = self.make_merger(use_pytz=use_pytz)

                earlier_batch = merger.batch_at(FOLD_EARLIER_UTC)
                later_batch = merger.batch_at(FOLD_LATER_UTC)
                self.assertIsNotNone(earlier_batch)
                self.assertIsNotNone(later_batch)

                ny_earlier = earlier_batch.get("newyork")
                ny_later = later_batch.get("newyork")
                self.assertIsNotNone(ny_earlier)
                self.assertIsNotNone(ny_later)

                # Same local wall clock, two absolute instants, two ids.
                self.assertEqual(
                    ny_earlier.local_dt.replace(tzinfo=None),
                    ny_later.local_dt.replace(tzinfo=None),
                    datetime(2024, 11, 3, 1, 30),
                )
                self.assertNotEqual(ny_earlier.occurrence_id, ny_later.occurrence_id)
                self.assertTrue(ny_earlier.occurrence_id.endswith("-04:00"))
                self.assertTrue(ny_later.occurrence_id.endswith("-05:00"))
                self.assertEqual(ny_earlier.utc_dt, FOLD_EARLIER_UTC)
                self.assertEqual(ny_later.utc_dt, FOLD_LATER_UTC)

                # Another city at the same UTC instant joins that exact batch.
                self.assertEqual(earlier_batch.site_ids, ["newyork", "shanghai", "utc_clock"])
                self.assertEqual(later_batch.site_ids, ["newyork", "tokyo"])
                self.assertEqual(earlier_batch.get("shanghai").utc_dt, FOLD_EARLIER_UTC)
                self.assertEqual(later_batch.get("tokyo").utc_dt, FOLD_LATER_UTC)
                self.assertTrue(earlier_batch.is_collision)
                self.assertTrue(later_batch.is_collision)

    def test_collision_report_is_json_serializable(self):
        merger = self.make_merger()
        report = merger.report(
            FOLD_EARLIER_UTC - timedelta(minutes=1),
            FOLD_LATER_UTC + timedelta(minutes=1),
        )
        payload = json.dumps(report, ensure_ascii=False)
        self.assertIn("newyork|2024-11-03T01:30:00-04:00", payload)
        self.assertIn("newyork|2024-11-03T01:30:00-05:00", payload)
        collisions = merger.collisions_between(WINDOW_START, WINDOW_END)
        collision_keys = {batch.utc_dt for batch in collisions}
        self.assertIn(FOLD_EARLIER_UTC, collision_keys)
        self.assertIn(FOLD_LATER_UTC, collision_keys)
        self.assertNotIn(utc("2024-11-02T06:30:00+00:00"), collision_keys)


class ForwardReverseQueryTest(base.TestCase):
    def setUp(self):
        self.merger = MultiSiteMerger(CANONICAL_SITES)

    def test_forward_cursor_is_strict_ordered_and_count_limited(self):
        batches = self.merger.next_batches(utc("2024-11-03T00:00:00+00:00"), count=4)
        self.assertEqual(
            [batch.utc_dt for batch in batches],
            [
                FOLD_EARLIER_UTC,
                FOLD_LATER_UTC,
                utc("2024-11-04T05:30:00+00:00"),
                utc("2024-11-04T06:30:00+00:00"),
            ],
        )

    def test_forward_cursor_is_strict_at_exact_fire_including_second_fold(self):
        # Anchoring exactly on the earlier fold must skip to the later fold,
        # never re-emit the same UTC batch.
        batch = self.merger.next_batch(FOLD_EARLIER_UTC)
        self.assertEqual(batch.utc_dt, FOLD_LATER_UTC)
        self.assertEqual(batch.site_ids, ["newyork", "tokyo"])

    def test_until_bound_is_inclusive(self):
        batches = self.merger.next_batches(
            utc("2024-11-03T00:00:00+00:00"),
            until=FOLD_LATER_UTC,
        )
        self.assertEqual([b.utc_dt for b in batches], [FOLD_EARLIER_UTC, FOLD_LATER_UTC])

    def test_reverse_cursor_descending_and_mirrors_forward_folds(self):
        batches = self.merger.prev_batches(utc("2024-11-04T12:00:00+00:00"), count=6)
        instants = [batch.utc_dt for batch in batches]
        self.assertEqual(instants, sorted(instants, reverse=True))
        nov3 = [batch for batch in batches if batch.utc_dt.date().isoformat() == "2024-11-03"]
        self.assertEqual([b.utc_dt for b in nov3], [FOLD_LATER_UTC, FOLD_EARLIER_UTC])
        self.assertTrue(nov3[0].get("newyork").occurrence_id.endswith("-05:00"))
        self.assertTrue(nov3[1].get("newyork").occurrence_id.endswith("-04:00"))

    def test_reverse_cursor_strict_at_exact_fire(self):
        batch = self.merger.prev_batch(FOLD_LATER_UTC)
        self.assertEqual(batch.utc_dt, FOLD_EARLIER_UTC)
        self.assertEqual(batch.site_ids, ["newyork", "shanghai", "utc_clock"])

    def test_since_bound_is_inclusive(self):
        batches = self.merger.prev_batches(
            utc("2024-11-04T00:00:00+00:00"),
            since=utc("2024-11-03T00:00:00+00:00"),
        )
        self.assertEqual([b.utc_dt for b in batches], [FOLD_LATER_UTC, FOLD_EARLIER_UTC])

    def test_batch_at_miss_returns_none(self):
        self.assertIsNone(self.merger.batch_at(utc("2024-11-03T03:00:00+00:00")))


class IdentifierLookupTest(base.TestCase):
    def setUp(self):
        self.merger = MultiSiteMerger(CANONICAL_SITES)
        self.earlier = self.merger.batch_at(FOLD_EARLIER_UTC)
        self.later = self.merger.batch_at(FOLD_LATER_UTC)

    def test_locate_by_emitted_identifier_returns_whole_batch(self):
        ny_earlier_id = self.earlier.get("newyork").occurrence_id
        ny_later_id = self.later.get("newyork").occurrence_id

        located = self.merger.locate(ny_earlier_id)
        self.assertEqual(located.site_id, "newyork")
        self.assertEqual(located.occurrence_id, ny_earlier_id)
        self.assertEqual(located.batch.utc_dt, FOLD_EARLIER_UTC)
        self.assertEqual(located.batch.site_ids, ["newyork", "shanghai", "utc_clock"])

        located_later = self.merger.locate(ny_later_id)
        self.assertEqual(located_later.batch.utc_dt, FOLD_LATER_UTC)
        self.assertEqual(located_later.batch.site_ids, ["newyork", "tokyo"])

        batch = self.merger.locate_batch(self.earlier.get("shanghai").occurrence_id)
        self.assertEqual(batch.utc_dt, FOLD_EARLIER_UTC)
        self.assertIn("newyork", batch.site_ids)

    def test_locate_handles_hand_written_offset_identifier(self):
        located = self.merger.locate("newyork|2024-11-03T01:30:00-05:00")
        self.assertEqual(located.batch.utc_dt, FOLD_LATER_UTC)
        self.assertEqual(located.batch.site_ids, ["newyork", "tokyo"])

    def test_locate_unknown_site_raises(self):
        with self.assertRaises(UnknownSiteError):
            self.merger.locate("ghost|2024-11-03T01:30:00-05:00")

    def test_locate_identifier_without_fire_raises(self):
        with self.assertRaises(OccurrenceNotFoundError):
            self.merger.locate("newyork|2024-11-03T01:30:00+02:00")


class PerSiteConfigurationTest(base.TestCase):
    def test_sites_keep_independent_cron_rules(self):
        merger = MultiSiteMerger(
            [
                SiteConfig("midnight", "0 0 * * *", "UTC"),
                SiteConfig("noon", "0 12 * * *", "UTC"),
            ]
        )
        batches = merger.batches_between(
            utc("2024-01-01T00:00:00+00:00"), utc("2024-01-02T00:00:00+00:00")
        )
        self.assertEqual(
            [(b.utc_dt.strftime("%H:%M"), b.site_ids) for b in batches],
            [("00:00", ["midnight"]), ("12:00", ["noon"]), ("00:00", ["midnight"])],
        )

    def test_custom_iterator_factory_per_site(self):
        from croniter import croniter

        def factory(anchor):
            return croniter("*/10 * * * *", anchor)

        merger = MultiSiteMerger(
            [
                SiteConfig("custom", "* * * * *", factory=factory),
            ]
        )
        batches = merger.next_batches(utc("2024-01-01T00:00:00+00:00"), count=3)
        self.assertEqual(
            [b.utc_dt.strftime("%H:%M") for b in batches], ["00:10", "00:20", "00:30"]
        )

    def test_invalid_cron_fails_validation(self):
        merger = MultiSiteMerger([SiteConfig("bad", "this is not a cron")])
        with self.assertRaises(CroniterError):
            merger.validate()

    def test_spec_shapes_and_package_aliases(self):
        self.assertIs(SiteConfigUnderscore, SiteConfig)
        merger = MultiSiteMerger(
            [
                "0 0 * * *",  # bare cron -> auto id, UTC
                ("tuple-site", "30 * * * *"),
                ["list-site", "0 0 * * *", "UTC"],
                {"id": "dict-site", "expression": "0 12 * * *", "tz": "UTC"},
                SiteConfig("config-site", "0 6 * * *", "UTC"),
            ]
        )
        self.assertEqual(
            merger.site_ids,
            ["site-1", "tuple-site", "list-site", "dict-site", "config-site"],
        )
        self.assertIs(CronBatchMerger, MultiSiteMerger)
        batches = merger.batches_between(
            utc("2024-01-01T00:00:00+00:00"), utc("2024-01-01T13:00:00+00:00")
        )
        instants = {b.utc_dt.strftime("%H:%M"): b.site_ids for b in batches}
        self.assertEqual(instants["00:00"], ["site-1", "list-site"])
        self.assertEqual(instants["12:00"], ["dict-site"])
        self.assertEqual(instants["06:00"], ["config-site"])


class BackfillTest(base.TestCase):
    def test_late_site_backfill_uses_original_rules_and_merges(self):
        # London's 2024 fall-back is 2024-10-27 (last Sunday of October):
        # 01:30 BST == 00:30Z and 01:30 GMT (fold 1) == 01:30Z.
        merger = MultiSiteMerger(
            [
                ("ny", "30 1 * * *", "America/New_York"),
                ("utc_half", "30 0 * * *", "UTC"),  # 00:30Z collides with London BST fold
            ]
        )
        start = utc("2024-10-26T00:00:00+00:00")
        end = utc("2024-10-29T00:00:00+00:00")

        batches = merger.backfill(
            start,
            end,
            site=("london", "30 1 * * *", "Europe/London"),
        )
        london_batches = [b for b in batches if "london" in b.site_ids]
        fold_day = [b for b in london_batches if b.utc_dt.date().isoformat() == "2024-10-27"]
        self.assertEqual(
            [b.utc_dt for b in fold_day],
            [
                utc("2024-10-27T00:30:00+00:00"),
                utc("2024-10-27T01:30:00+00:00"),
            ],
        )
        london_ids = [b.get("london").occurrence_id for b in fold_day]
        self.assertNotEqual(london_ids[0], london_ids[1])
        self.assertTrue(london_ids[0].endswith("+01:00"))
        self.assertTrue(london_ids[1].endswith("+00:00"))

        # The earlier London fold collides with the UTC 00:30 site.
        self.assertEqual(fold_day[0].site_ids, ["utc_half", "london"])
        self.assertEqual(fold_day[1].site_ids, ["london"])

        # Identifier lookup through the backfilled merger reaches the batch.
        located = merger.locate(london_ids[1])
        self.assertEqual(located.batch.utc_dt, utc("2024-10-27T01:30:00+00:00"))

        # Backfilling an already-registered site recomputes with its own rules.
        ny_only = merger.backfill(start, end, site_id="ny")
        self.assertTrue(any("ny" in b.site_ids for b in ny_only))

    def test_backfill_rejects_conflicting_arguments(self):
        merger = MultiSiteMerger([("a", "0 * * * *", "UTC")])
        with self.assertRaises(ValueError):
            merger.backfill(
                utc("2024-01-01T00:00:00+00:00"),
                utc("2024-01-02T00:00:00+00:00"),
                site=("b", "0 * * * *", "UTC"),
                site_id="a",
            )


class FunctionalApiTest(base.TestCase):
    def test_merge_sites_window_and_collision_map(self):
        sites = [
            {"site_id": "a", "cron": "0 * * * *", "timezone": "UTC"},
            {"site_id": "b", "cron": "0 * * * *", "timezone": "UTC"},
            {"site_id": "c", "cron": "30 * * * *", "timezone": "UTC"},
        ]
        batches = merge_sites(
            sites,
            utc("2024-01-01T00:00:00+00:00"),
            utc("2024-01-01T02:00:00+00:00"),
        )
        self.assertEqual(
            [(b.utc_dt.strftime("%H:%M"), b.site_ids) for b in batches],
            [
                ("00:00", ["a", "b"]),
                ("00:30", ["c"]),
                ("01:00", ["a", "b"]),
                ("01:30", ["c"]),
                ("02:00", ["a", "b"]),
            ],
        )
        cmap = collision_map(
            sites, utc("2024-01-01T00:00:00+00:00"), utc("2024-01-01T02:00:00+00:00")
        )
        self.assertEqual(cmap["2024-01-01T00:00:00+00:00"], ["a", "b"])
        self.assertEqual(cmap["2024-01-01T01:00:00+00:00"], ["a", "b"])

    def test_merge_crons_alias_and_forward_default(self):
        batches = merge_crons(
            [("x", "*/15 * * * *", "UTC"), ("y", "*/15 * * * *", "UTC")],
            utc("2024-06-01T00:00:00+00:00"),
            utc("2024-06-01T01:00:00+00:00"),
        )
        self.assertEqual(len(batches), 5)
        self.assertTrue(all(b.is_collision for b in batches))

        forward = merge_crons([("x", "0 * * * *", "UTC")], count=2)
        self.assertEqual(len(forward), 2)

    def test_high_frequency_heap_merge_and_reverse(self):
        merger = MultiSiteMerger(
            [
                ("a", "* * * * *", "UTC"),
                ("b", "* * * * *", "UTC"),
            ]
        )
        forward = merger.next_batches(utc("2024-01-01T00:00:00+00:00"), count=5)
        self.assertEqual(
            [b.utc_dt.strftime("%M") for b in forward], ["01", "02", "03", "04", "05"]
        )
        self.assertTrue(all(b.site_ids == ["a", "b"] for b in forward))
        reverse = merger.prev_batches(utc("2024-01-01T00:05:00+00:00"), count=3)
        self.assertEqual([b.utc_dt.strftime("%M") for b in reverse], ["04", "03", "02"])


if __name__ == "__main__":
    unittest.main()
