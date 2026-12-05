#!/usr/bin/env python
"""Acceptance tests for the bounded offline schedule review entry point.

The scenarios mirror the night-shift handover acceptance input:

* tasks spanning local midnight keep their full maximum runtime;
* the DST fall-back repeated local wall clock yields two raw croniter
  instances with distinct absolute start/end instants;
* load drops happen at each instance's real end instant and the
  half-open [start, end) semantics decide who is involved at first overload.
"""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from croniter.schedule_review import (
    ConfigError,
    TaskSpec,
    main,
    parse_duration,
    review_config,
    review_schedule,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
EXAMPLE_CONFIG = REPO_ROOT / "examples" / "schedule_review" / "night_shift.json"


class DurationParsingTest(unittest.TestCase):
    def test_unit_and_compound_forms(self):
        self.assertEqual(parse_duration(30), 30.0)
        self.assertEqual(parse_duration(1.5), 1.5)
        self.assertEqual(parse_duration("90s"), 90)
        self.assertEqual(parse_duration("30m"), 1800)
        self.assertEqual(parse_duration("2h"), 7200)
        self.assertEqual(parse_duration("1d"), 86400)
        self.assertEqual(parse_duration("1h30m"), 5400)
        self.assertEqual(parse_duration("2 h 15 min 30 s"), 8130)
        self.assertEqual(parse_duration("PT1H30M"), 5400)
        self.assertEqual(parse_duration("P1D"), 86400)

    def test_invalid_durations(self):
        for bad in ("0m", "-5m", "not-a-duration", "", True):
            with self.assertRaises(ConfigError):
                parse_duration(bad)


class DSTRepeatedLocalTimeTest(unittest.TestCase):
    """2026-11-01 America/New_York fall-back: 01:30 happens twice."""

    def setUp(self):
        self.config = {
            "timezone": "America/New_York",
            "window": {
                "start": "2026-11-01T00:00:00-04:00",
                "end": "2026-11-01T05:00:00-05:00",
            },
            "capacity": 10,
            "tasks": [
                {
                    "id": "dst_pair",
                    "cron": "30 1 * * *",
                    "max_runtime": "90m",
                    "timezone": "America/New_York",
                }
            ],
        }
        self.report = review_config(self.config)
        self.instances = [i for i in self.report.instances if i.task_id == "dst_pair"]

    def test_two_raw_instances_with_distinct_absolute_times(self):
        self.assertEqual(len(self.instances), 2)
        by_start = {i.started_at_utc: i for i in self.instances}
        first = by_start["2026-11-01T05:30:00Z"]
        second = by_start["2026-11-01T06:30:00Z"]

        self.assertEqual(first.scheduled_local, "2026-11-01T01:30:00-04:00")
        self.assertEqual(first.fold, 0)
        self.assertEqual(first.utc_offset_seconds, -14400)
        self.assertEqual(second.scheduled_local, "2026-11-01T01:30:00-05:00")
        self.assertEqual(second.fold, 1)
        self.assertEqual(second.utc_offset_seconds, -18000)

        # Ends are fire_utc + real elapsed duration on the absolute timeline.
        self.assertEqual(first.ended_at_utc, "2026-11-01T07:00:00Z")
        self.assertEqual(second.ended_at_utc, "2026-11-01T08:00:00Z")
        # Rendered back in the task zone, the first end is 02:00 EST; a naive
        # wall-clock addition would wrongly produce 03:00-05:00.
        self.assertEqual(first.ended_at_local, "2026-11-01T02:00:00-05:00")
        self.assertEqual(second.ended_at_local, "2026-11-01T03:00:00-05:00")
        self.assertTrue(first.dst_repeated)
        self.assertTrue(second.dst_repeated)

    def test_load_drops_at_each_real_end_instant(self):
        points = {p.at_utc: p.concurrency for p in self.report.load_timeline}
        self.assertEqual(points["2026-11-01T05:30:00Z"], 1)
        self.assertEqual(points["2026-11-01T06:30:00Z"], 2)
        # First instance releases exactly at 07:00Z (not at the shared 03:30 wall).
        self.assertEqual(points["2026-11-01T07:00:00Z"], 1)
        # Second instance releases exactly at 08:00Z.
        self.assertEqual(points["2026-11-01T08:00:00Z"], 0)
        self.assertEqual(self.report.peak_concurrency, 2)

    def test_report_json_is_round_trip_serializable(self):
        data = json.loads(self.report.to_json())
        self.assertEqual(data["schema"], "croniter.schedule_review/v1")
        self.assertEqual(len(data["instances"]), 2)
        self.assertIn("夏令时", self.report.to_text())


class CrossMidnightTest(unittest.TestCase):
    def test_long_runtime_crosses_local_midnight_and_stays_running(self):
        config = {
            "timezone": "Asia/Shanghai",
            "window": {
                "start": "2026-12-05T22:00:00+08:00",
                "end": "2026-12-06T02:00:00+08:00",
            },
            "capacity": 5,
            "tasks": [
                {
                    "id": "night",
                    "cron": "0 23 * * *",
                    "max_runtime": "240m",
                    "timezone": "Asia/Shanghai",
                }
            ],
        }
        report = review_config(config)
        self.assertEqual(len(report.instances), 1)
        instance = report.instances[0]
        self.assertEqual(instance.started_at_utc, "2026-12-05T15:00:00Z")
        self.assertEqual(instance.ended_at_utc, "2026-12-05T19:00:00Z")
        self.assertTrue(instance.crosses_midnight)
        self.assertEqual(instance.cutoff_status, "running")
        self.assertEqual(len(report.still_running), 1)
        item = report.still_running[0]
        self.assertEqual(item.seconds_beyond_cutoff, 3600.0)
        self.assertIn("crosses_midnight", instance.reason_codes)
        self.assertIn("跨越零点", item.reason)
        self.assertIn("实际结束瞬间", item.reason)

    def test_end_exactly_at_cutoff_is_released(self):
        config = {
            "timezone": "Asia/Shanghai",
            "window": {
                "start": "2026-12-05T22:00:00+08:00",
                "end": "2026-12-06T03:00:00+08:00",
            },
            "capacity": 5,
            "tasks": [
                {
                    "id": "night",
                    "cron": "0 23 * * *",
                    "max_runtime": "240m",
                    "timezone": "Asia/Shanghai",
                }
            ],
        }
        report = review_config(config)
        self.assertEqual(report.instances[0].cutoff_status, "finished")
        self.assertEqual(report.still_running, [])

    def test_instance_started_before_window_counts_at_start(self):
        config = {
            "timezone": "Asia/Shanghai",
            "window": {
                "start": "2026-12-05T23:00:00+08:00",
                "end": "2026-12-06T00:30:00+08:00",
            },
            "capacity": 5,
            "tasks": [
                {
                    "id": "early",
                    "cron": "0 22 * * *",
                    "max_runtime": "180m",
                    "timezone": "Asia/Shanghai",
                }
            ],
        }
        report = review_config(config)
        self.assertEqual(report.load_timeline[0].at_utc, "2026-12-05T15:00:00Z")
        self.assertEqual(report.load_timeline[0].concurrency, 1)
        self.assertEqual(len(report.still_running), 1)
        self.assertEqual(report.still_running[0].seconds_beyond_cutoff, 1800.0)


class BoundaryAndOverloadTest(unittest.TestCase):
    def test_end_instant_drop_excludes_ending_instance_from_overload(self):
        config = {
            "timezone": "UTC",
            "window": {
                "start": "2026-01-01T00:00:00Z",
                "end": "2026-01-01T02:00:00Z",
            },
            "capacity": 1,
            "tasks": [
                {"id": "A", "cron": "0 0 * * *", "max_runtime": "60m"},
                {"id": "B", "cron": "0 1 * * *", "max_runtime": "60m"},
                {"id": "C", "cron": "0 1 * * *", "max_runtime": "60m"},
            ],
        }
        report = review_config(config)
        self.assertTrue(report.overloaded)
        overload = report.first_overload
        self.assertEqual(overload.at_utc, "2026-01-01T01:00:00Z")
        self.assertEqual(overload.concurrency, 2)
        self.assertEqual(
            set(overload.involved_instance_ids),
            {"B@20260101T010000Z", "C@20260101T010000Z"},
        )
        self.assertNotIn("A@20260101T000000Z", overload.involved_instance_ids)
        point = next(p for p in report.load_timeline if p.at_utc == "2026-01-01T01:00:00Z")
        self.assertEqual(point.concurrency, 2)
        self.assertEqual(point.net_change, 1)

    def test_overload_at_window_start_uses_initial_load(self):
        config = {
            "timezone": "UTC",
            "window": {"start": "2026-01-01T00:30:00Z", "end": "2026-01-01T02:00:00Z"},
            "capacity": 0,
            "tasks": [{"id": "A", "cron": "0 0 * * *", "max_runtime": "120m"}],
        }
        report = review_config(config)
        self.assertEqual(report.first_overload.at_utc, "2026-01-01T00:30:00Z")
        self.assertEqual(report.first_overload.concurrency, 1)

    def test_no_overload_when_peak_equals_capacity(self):
        config = {
            "timezone": "UTC",
            "window": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T02:00:00Z"},
            "capacity": 1,
            "tasks": [
                {"id": "A", "cron": "0 0 * * *", "max_runtime": "60m"},
                {"id": "B", "cron": "0 1 * * *", "max_runtime": "60m"},
            ],
        }
        report = review_config(config)
        self.assertFalse(report.overloaded)
        self.assertIsNone(report.first_overload)
        self.assertEqual(report.peak_concurrency, 1)

    def test_missing_capacity_reports_peak_only(self):
        report = review_schedule(
            [TaskSpec(id="A", cron="* * * * *", max_runtime_seconds=30)],
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:03:00Z",
        )
        self.assertIsNone(report.capacity)
        self.assertIsNone(report.first_overload)
        self.assertGreaterEqual(report.peak_concurrency, 1)
        self.assertTrue(any("capacity" in w for w in report.warnings))


class ExampleFixtureTest(unittest.TestCase):
    def test_shipped_night_shift_fixture(self):
        config = json.loads(EXAMPLE_CONFIG.read_text(encoding="utf-8"))
        report = review_config(config)
        self.assertTrue(report.overloaded)
        self.assertEqual(report.first_overload.at_utc, "2026-11-01T06:00:00Z")
        self.assertEqual(
            report.first_overload.involved_instance_ids,
            [
                "ny_early_batch@20261101T050000Z",
                "ny_dst_repeat@20261101T053000Z",
                "ny_early_batch@20261101T060000Z",
            ],
        )
        repeated = [i for i in report.instances if i.dst_repeated]
        self.assertEqual(len(repeated), 4)
        self.assertEqual(
            [s.instance.instance_id for s in report.still_running],
            ["sh_night_handover@20261101T150000Z"],
        )
        text = report.to_text()
        self.assertIn("首次超额", text)
        self.assertIn("仍在运行", text)
        self.assertIn("夏令时", text)

    def test_config_aliases_are_accepted(self):
        config = {
            "tz": "UTC",
            "start": "2026-01-01T00:00:00Z",
            "end": "2026-01-01T01:00:00Z",
            "max_concurrency": 2,
            "jobs": [{"task_id": "j1", "expression": "0 * * * *", "max_duration": "30m"}],
        }
        report = review_config(config)
        self.assertEqual(report.capacity, 2)
        self.assertEqual(report.task_count, 1)
        self.assertEqual(report.instances[0].task_id, "j1")
        self.assertEqual(report.instances[0].max_runtime_seconds, 1800)

    def test_invalid_config_raises(self):
        with self.assertRaises(ConfigError):
            review_config({"window": {"start": "2026-01-01T00:00:00Z"}})
        with self.assertRaises(ConfigError):
            review_config(
                {
                    "window": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T01:00:00Z"},
                    "tasks": [{"id": "x", "cron": "not a cron", "max_runtime": "1m"}],
                }
            )


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.config_path = self.tmp_path / "config.json"
        self.config_path.write_text(
            json.dumps(
                {
                    "timezone": "UTC",
                    "window": {"start": "2026-01-01T00:00:00Z", "end": "2026-01-01T02:00:00Z"},
                    "capacity": 1,
                    "tasks": [
                        {"id": "A", "cron": "0 0 * * *", "max_runtime": "60m"},
                        {"id": "B", "cron": "0 1 * * *", "max_runtime": "60m"},
                        {"id": "C", "cron": "0 1 * * *", "max_runtime": "60m"},
                    ],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_main_json_to_stdout_and_output_file(self):
        output_path = self.tmp_path / "report.json"
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(self.config_path), "--output", str(output_path)])
        self.assertEqual(rc, 0)
        report = json.loads(buf.getvalue())
        self.assertTrue(report["overloaded"])
        self.assertTrue(output_path.exists())
        self.assertEqual(
            json.loads(output_path.read_text(encoding="utf-8"))["schema"], report["schema"]
        )

    def test_main_text_and_fail_on_overload(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(self.config_path), "--format", "text"])
        self.assertEqual(rc, 0)
        self.assertIn("首次超额", buf.getvalue())

        with redirect_stdout(io.StringIO()):
            rc = main([str(self.config_path), "--fail-on-overload"])
        self.assertEqual(rc, 3)

    def test_main_stdin(self):
        buf = io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(self.config_path.read_text(encoding="utf-8"))):
            with redirect_stdout(buf):
                rc = main(["-"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["overloaded"])

    def test_main_missing_file_returns_error_code(self):
        stderr = io.StringIO()
        with mock.patch("sys.stderr", stderr):
            rc = main([str(self.tmp_path / "missing.json")])
        self.assertEqual(rc, 2)
        self.assertIn("error", stderr.getvalue())


class SubprocessEntryTest(unittest.TestCase):
    def _run(self, command):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT / "src") + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            command,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_python_module_entry(self):
        result = self._run([sys.executable, "-m", "croniter.schedule_review", str(EXAMPLE_CONFIG)])
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["first_overload"]["at_utc"], "2026-11-01T06:00:00Z")

    def test_repository_root_wrapper(self):
        result = self._run(
            [sys.executable, str(REPO_ROOT / "schedule_review.py"), str(EXAMPLE_CONFIG)]
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["overloaded"])


if __name__ == "__main__":
    unittest.main()
