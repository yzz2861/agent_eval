"""Tests for the service-oriented cron change preview.

The three acceptance trials from the task are pinned down here:

* a February monthly-clearing move from the last working day to the day
  before (the report must locate the affected old time);
* a local DST fall-back repeated hour (``2026-11-01 01:30`` in
  ``America/New_York``) with readable DST markers;
* deletion of the second in-period entry (``1st/15th`` monthly schedule
  reduced to the 1st), which must surface the removed old time and a count
  mismatch.
"""

import contextlib
import io
import json
import unittest
from datetime import datetime
from zoneinfo import ZoneInfo

import croniter
from croniter.change_preview import (
    ADDED,
    DST_GAP_HOUR,
    DST_REPEATED_HOUR,
    MOVED,
    REMOVED,
    UNCHANGED,
    ChangePreviewRequest,
    ChangePreviewService,
    canonical_acceptance_checks,
    canonical_scenarios,
    main,
    month_period,
    preview_change,
    run_canonical_demo,
    wall_dst_status,
)
from croniter.tests import base

SCENARIO_IDS = ("february", "dst", "deleted")


class ChangePreviewTrialTest(base.TestCase):
    """The three canonical trials must locate the affected old times."""

    def _report(self, scenario_id: str):
        requests = canonical_scenarios()
        request = requests[SCENARIO_IDS.index(scenario_id)]
        return ChangePreviewService().preview(request)

    def _assert_all_checks_pass(self, scenario_id: str, report) -> None:
        checks = canonical_acceptance_checks(scenario_id, report)
        failures = [f"{name}: {detail}" for name, ok, detail in checks if not ok]
        self.assertEqual(failures, [], msg="; ".join(failures))

    def test_february_move_locates_affected_old_time(self):
        report = self._report("february")
        period = report.periods[0]

        self.assertEqual(period.key, "2026-02")
        self.assertEqual(period.timezone, "Asia/Shanghai")
        self.assertEqual((period.old_count, period.new_count), (1, 1))
        self.assertFalse(period.count_mismatch)

        pair = period.pairs[0]
        self.assertEqual(pair.ordinal, 1)
        self.assertEqual(pair.status, MOVED)
        # 2026-02-28 is a Saturday, so the last working day of February is
        # Friday 2026-02-27; the new rule lands on Thursday 2026-02-26.
        self.assertEqual(pair.old.wall, datetime(2026, 2, 27, 18, 0))
        self.assertEqual(pair.old.local.isoformat(), "2026-02-27T18:00:00+08:00")
        self.assertEqual(pair.old.wall.weekday(), 4)
        self.assertEqual(pair.new.local.isoformat(), "2026-02-26T18:00:00+08:00")
        self.assertEqual(pair.delta_seconds, -86_400)
        self.assertEqual(pair.delta_text, "提前 1 天")

        text = report.render_text()
        self.assertIn("2026-02-27 18:00:00", text)
        self.assertIn("2026-02-26 18:00:00", text)
        self.assertIn("[移动]", text)
        self.assertIn("提前 1 天", text)

        affected = report.affected_old_entries()
        self.assertEqual(len(affected), 1)
        self.assertEqual(affected[0]["period"], "2026-02")
        self.assertEqual(affected[0]["ordinal"], 1)
        self.assertEqual(affected[0]["old_local_iso"], "2026-02-27T18:00:00+08:00")
        self.assertIn(MOVED, affected[0]["reasons"])

        self._assert_all_checks_pass("february", report)

    def test_dst_repeated_hour_is_flagged_with_both_instances(self):
        report = self._report("dst")
        period = report.periods[0]

        # Daily 01:30 across November plus the extra fall-back instance on
        # 2026-11-01 yields 31 fires per side.
        self.assertEqual(period.key, "2026-11")
        self.assertEqual((period.old_count, period.new_count), (31, 31))
        self.assertFalse(period.count_mismatch)

        conflicts = [
            conflict for conflict in period.dst_conflicts if conflict.kind == DST_REPEATED_HOUR
        ]
        self.assertEqual(len(conflicts), 1)
        conflict = conflicts[0]
        self.assertEqual(conflict.wall_local, "2026-11-01 01:30:00")
        self.assertEqual(
            [occurrence.utc.isoformat() for occurrence in conflict.occurrences],
            ["2026-11-01T05:30:00+00:00", "2026-11-01T06:30:00+00:00"],
        )
        self.assertEqual(
            [(occurrence.offset, occurrence.fold) for occurrence in conflict.occurrences],
            [("-04:00", 0), ("-05:00", 1)],
        )
        self.assertEqual(
            [pair.ordinal for pair in period.pairs if "dst_repeated_hour" in pair.flags],
            [1, 2],
        )

        text = report.render_text()
        self.assertIn("[DST重复小时]", text)
        self.assertIn("2026-11-01T01:30:00-04:00", text)
        self.assertIn("2026-11-01T01:30:00-05:00", text)
        self.assertIn("2026-11-01 01:30:00 -04:00 EDT", text)
        self.assertIn("2026-11-01 01:30:00 -05:00 EST", text)

        affected = report.affected_old_entries()
        self.assertEqual([entry["ordinal"] for entry in affected], [1, 2])
        self.assertTrue(all(DST_REPEATED_HOUR in entry["reasons"] for entry in affected))

        self._assert_all_checks_pass("dst", report)

    def test_second_in_period_entry_removed_locates_old_time(self):
        report = self._report("deleted")
        period = report.periods[0]

        self.assertEqual(period.key, "2026-02")
        self.assertTrue(period.count_mismatch)
        self.assertEqual((period.old_count, period.new_count), (2, 1))
        self.assertEqual(period.count_delta, -1)
        self.assertEqual([pair.status for pair in period.pairs], [UNCHANGED, REMOVED])

        kept = period.pairs[0]
        self.assertEqual(kept.old.local.isoformat(), "2026-02-01T10:00:00+08:00")
        self.assertEqual(kept.new.local.isoformat(), "2026-02-01T10:00:00+08:00")

        removed = period.pairs[1]
        self.assertEqual(removed.ordinal, 2)
        self.assertIsNone(removed.new)
        self.assertEqual(removed.old.wall, datetime(2026, 2, 15, 10, 0))
        self.assertEqual(removed.old.local.isoformat(), "2026-02-15T10:00:00+08:00")
        self.assertEqual(removed.old.utc.isoformat(), "2026-02-15T02:00:00+00:00")

        text = report.render_text()
        self.assertIn("[撤掉]", text)
        self.assertIn("[次数不匹配]", text)
        self.assertIn("2026-02-15 10:00:00", text)
        self.assertIn("新-旧=-1", text)

        affected = report.affected_old_entries()
        self.assertEqual(len(affected), 1)
        self.assertEqual(affected[0]["ordinal"], 2)
        self.assertEqual(affected[0]["old_local_iso"], "2026-02-15T10:00:00+08:00")
        self.assertEqual(affected[0]["reasons"], [REMOVED])

        self._assert_all_checks_pass("deleted", report)

    def test_canonical_demo_collects_all_fifteen_checks(self):
        reports, checks = run_canonical_demo("all")
        self.assertEqual(len(reports), 3)
        self.assertEqual(len(checks), 15)
        failed = [name for name, ok, _detail in checks if not ok]
        self.assertEqual(failed, [])


class PairingAndModelTest(base.TestCase):
    def test_new_second_entry_is_marked_added(self):
        request = ChangePreviewRequest(
            title="追加第二条",
            old_cron="0 10 1 * *",
            new_cron="0 10 1,15 * *",
            timezone="Asia/Shanghai",
            periods=[month_period(2026, 2, "Asia/Shanghai")],
        )
        report = ChangePreviewService().preview(request)
        period = report.periods[0]

        self.assertEqual([pair.status for pair in period.pairs], [UNCHANGED, ADDED])
        added = period.pairs[1]
        self.assertIsNone(added.old)
        self.assertEqual(added.new.local.isoformat(), "2026-02-15T10:00:00+08:00")
        self.assertTrue(period.count_mismatch)
        self.assertIn("[追加]", report.render_text())

    def test_multiple_periods_are_grouped_by_caller_key(self):
        periods = [
            month_period(2026, 1, "Asia/Shanghai", key="settle-2026-01"),
            month_period(2026, 2, "Asia/Shanghai", key="settle-2026-02"),
        ]
        report = preview_change(
            "0 0 1 * *",
            "0 0 1 * *",
            periods,
            title="同计划多周期",
            timezone="Asia/Shanghai",
        )
        self.assertEqual(
            [period.key for period in report.periods], ["settle-2026-01", "settle-2026-02"]
        )
        for period in report.periods:
            self.assertEqual(period.old_count, 1)
            self.assertEqual(period.new_count, 1)
            self.assertEqual(period.pairs[0].status, UNCHANGED)
        self.assertEqual(report.summary().unchanged, 2)

    def test_multiple_cron_entries_per_side_merge_and_renumber(self):
        request = ChangePreviewRequest(
            old_cron=["0 9 1 * *", "0 18 15 * *"],
            new_cron=["0 9 1 * *", "0 18 15 * *"],
            timezone="Asia/Shanghai",
            periods=[month_period(2026, 2, "Asia/Shanghai")],
        )
        report = ChangePreviewService().preview(request)
        period = report.periods[0]
        self.assertEqual(period.old_count, 2)
        self.assertEqual(
            [pair.old.wall for pair in period.pairs],
            [datetime(2026, 2, 1, 9, 0), datetime(2026, 2, 15, 18, 0)],
        )
        self.assertEqual([pair.ordinal for pair in period.pairs], [1, 2])

    def test_report_serializes_to_json(self):
        report = ChangePreviewService().preview(
            ChangePreviewRequest(
                old_cron="0 18 * * l5",
                new_cron="0 18 26 2 *",
                timezone="Asia/Shanghai",
                periods=[month_period(2026, 2, "Asia/Shanghai")],
            )
        )
        data = json.loads(report.to_json())
        self.assertEqual(data["title"], report.title)
        self.assertEqual(data["timezone"], "Asia/Shanghai")
        pair_data = data["periods"][0]["pairs"][0]
        self.assertEqual(pair_data["status"], MOVED)
        self.assertEqual(pair_data["old"]["wall_local"], "2026-02-27 18:00:00")
        self.assertEqual(data["summary"]["moved"], 1)
        self.assertEqual(data["affected_old_entries"][0]["ordinal"], 1)

    def test_invalid_cron_and_empty_periods_raise(self):
        with self.assertRaises(ValueError):
            ChangePreviewService().preview(
                ChangePreviewRequest(
                    old_cron="not a cron",
                    new_cron="0 10 * * *",
                    periods=[month_period(2026, 2)],
                )
            )
        with self.assertRaises(ValueError):
            ChangePreviewService().preview(
                ChangePreviewRequest(
                    old_cron="0 10 * * *",
                    new_cron="0 10 * * *",
                    periods=[],
                )
            )

    def test_wall_dst_status_classifies_repeat_gap_and_normal(self):
        new_york = ZoneInfo("America/New_York")
        self.assertEqual(
            wall_dst_status(datetime(2026, 11, 1, 1, 30), new_york)[0],
            DST_REPEATED_HOUR,
        )
        self.assertEqual(
            wall_dst_status(datetime(2026, 3, 8, 2, 30), new_york)[0],
            DST_GAP_HOUR,
        )
        self.assertIsNone(
            wall_dst_status(datetime(2026, 2, 1, 10, 0), ZoneInfo("Asia/Shanghai"))[0]
        )

    def test_package_exports_service_api(self):
        self.assertIs(croniter.ChangePreviewService, ChangePreviewService)
        self.assertIs(croniter.ChangePreviewReport, croniter.ChangePreviewReport)
        self.assertTrue(croniter.croniter is croniter.cron_m.croniter)


class CliTest(base.TestCase):
    def test_demo_cli_february_prints_report_and_passes_checks(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = main(["demo", "--scenario", "february"])
        text = output.getvalue()
        self.assertEqual(exit_code, 0)
        self.assertIn("2026-02-27 18:00:00", text)
        self.assertIn("全部 5 项验收检查通过", text)

    def test_demo_cli_json_is_a_report_array(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = main(["demo", "--scenario", "deleted", "--json"])
        self.assertEqual(exit_code, 0)
        data = json.loads(output.getvalue())
        self.assertIsInstance(data, list)
        self.assertEqual(len(data), 1)
        self.assertTrue(data[0]["periods"][0]["count_mismatch"])

    def test_preview_cli_accepts_comma_list_cron(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exit_code = main(
                [
                    "preview",
                    "--old",
                    "0 10 1,15 * *",
                    "--new",
                    "0 10 1 * *",
                    "--tz",
                    "Asia/Shanghai",
                    "--month",
                    "2026-02",
                    "--json",
                ]
            )
        self.assertEqual(exit_code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["periods"][0]["old_count"], 2)
        self.assertEqual(report["periods"][0]["pairs"][1]["status"], REMOVED)


if __name__ == "__main__":
    unittest.main()
