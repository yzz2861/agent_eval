import contextlib
import io
import json
import unittest
import unittest.mock
from pathlib import Path

from huey.api import MemoryHuey
from huey.event_report import (
    STATUS_COMPLETED,
    STATUS_COMPLETED_GAP,
    STATUS_FAILED_EXHAUSTED,
    STATUS_RETRY_PENDING,
    STATUS_TERMINAL_MISSING,
    STATUS_TERMINATED,
    TextEventRecorder,
    load_paths,
    main,
    parse_event_line,
    parse_text,
    render_csv,
    render_json,
    render_table,
    render_text,
    report_from_text,
    assemble,
)


REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_DIR = REPO_ROOT / "examples" / "event_report" / "events"


def line(ts, task_id, signal, consumer="consumer-a", queue="course_export",
         extra=""):
    base = (
        "%s consumer=%s queue=%s task_id=%s task=course_export.jobs.demo "
        "signal=%s" % (ts, consumer, queue, task_id, signal))
    if extra:
        base += " " + extra
    return base


class TestEventParser(unittest.TestCase):
    def test_canonical_line_fields(self):
        event = parse_event_line(
            line("2026-12-03T09:00:00.123+00:00", "t-1", "executing",
                 extra="attempt=1 retries=3"),
            seq=1, source="x.log", line_no=1)
        self.assertEqual(event.signal, "executing")
        self.assertEqual(event.task_id, "t-1")
        self.assertEqual(event.queue, "course_export")
        self.assertEqual(event.consumer, "consumer-a")
        self.assertEqual(event.attempt, 1)
        self.assertEqual(event.retries, 3)
        self.assertIsNotNone(event.ts)

    def test_json_line(self):
        payload = {
            "timestamp": 1764738000.0,
            "worker": "consumer-z",
            "queue_name": "course_export",
            "task_id": "t-json",
            "event": "complete",
        }
        event = parse_event_line(json.dumps(payload))
        self.assertEqual(event.signal, "complete")
        self.assertEqual(event.task_id, "t-json")
        self.assertEqual(event.consumer, "consumer-z")
        self.assertEqual(event.queue, "course_export")
        self.assertAlmostEqual(event.ts, 1764738000.0)

    def test_epoch_millis_and_naive_timestamp(self):
        event = parse_event_line("1764738000123 consumer=c queue=q "
                                 "task_id=t signal=enqueued")
        self.assertAlmostEqual(event.ts, 1764738000.123, places=3)
        event2 = parse_event_line("2026-12-03 09:00:00 consumer=c queue=q "
                                 "task_id=t signal=complete")
        self.assertIsNotNone(event2.ts)

    def test_quoted_error_with_spaces(self):
        event = parse_event_line(
            '2026-12-03T09:00:00+00:00 consumer=c queue=q task_id=t '
            'signal=error error="ExportError(\'render 503\')"')
        self.assertEqual(event.signal, "error")
        self.assertIn("render 503", event.error)
        self.assertIn("ExportError", event.error)

    def test_signal_aliases(self):
        self.assertEqual(
            parse_event_line("2026-12-03T09:00:00+00:00 task_id=t "
                             "signal=cancelled").signal, "canceled")
        self.assertEqual(
            parse_event_line("2026-12-03T09:00:00+00:00 task_id=t "
                             "signal=retry-scheduled").signal, "scheduled")
        self.assertEqual(
            parse_event_line("2026-12-03T09:00:00+00:00 task_id=t "
                             "signal=rate_limited").signal, "rate-limited")

    def test_noise_lines_are_unparsed(self):
        events, unparsed = parse_text(
            "2026-12-03T09:00:00+00:00 [INFO] huey.consumer: "
            "Huey consumer started with 4 workers, PID 8123\n"
            "Traceback (most recent call last):\n"
            "course_export.errors.RenderError: boom\n"
            "\n"
            "# a comment\n")
        self.assertEqual(events, [])
        self.assertEqual(len(unparsed), 3)

    def test_success_log_inferred_complete(self):
        event = parse_event_line(
            "2026-12-03 09:02:02,100 [INFO] huey "
            "course_export.jobs.export_art: export-course-art-007 "
            "executed in 0.041s")
        self.assertEqual(event.signal, "complete")
        self.assertTrue(event.signal_inferred)
        self.assertEqual(event.evidence, "consumer_success_log")
        self.assertEqual(event.task_id, "export-course-art-007")

    def test_chinese_key_value_format(self):
        event = parse_event_line(
            "2026-12-03T09:00:00+00:00 消费者=worker-9 队列=课程导出 "
            "任务ID=cn-1 信号=重试 尝试=2 重试次数=1")
        self.assertEqual(event.signal, "retrying")
        self.assertFalse(event.signal_inferred)
        self.assertEqual(event.task_id, "cn-1")
        self.assertEqual(event.consumer, "worker-9")
        self.assertEqual(event.queue, "课程导出")
        self.assertEqual(event.attempt, 2)
        self.assertEqual(event.retries, 1)

    def test_chinese_free_text_signal(self):
        event = parse_event_line(
            "2026-12-03 09:10:00 [INFO] worker-3 课程导出任务 cn-2 "
            "状态：执行中")
        self.assertEqual(event.signal, "executing")
        self.assertTrue(event.signal_inferred)
        self.assertEqual(event.evidence, "chinese_log_text")

    def test_chinese_success_format(self):
        report = report_from_text("\n".join([
            "2026-12-03T09:19:59+00:00 消费者=worker-2 队列=课程导出 "
            "任务ID=cn-gap 信号=入队",
            "2026-12-03T09:20:01+00:00 消费者=worker-2 队列=课程导出 "
            "任务ID=cn-gap 信号=开始执行 尝试=1",
            "2026-12-03T09:20:02+00:00 消费者=worker-2 队列=课程导出 "
            "任务ID=cn-gap 信号=执行成功",
        ]))
        task = report.get("cn-gap")
        self.assertEqual(task.status, STATUS_COMPLETED)
        self.assertEqual(task.business_outcome, "success")
        self.assertEqual(task.queue, "课程导出")
        self.assertEqual(task.attempts, 1)


class TestAssemblyClassification(unittest.TestCase):
    def test_happy_path_completed(self):
        report = report_from_text("\n".join([
            line("2026-12-03T09:00:01+00:00", "t-ok", "enqueued"),
            line("2026-12-03T09:00:02+00:00", "t-ok", "executing",
                 extra="attempt=1"),
            line("2026-12-03T09:00:03+00:00", "t-ok", "complete"),
        ]))
        task = report.get("t-ok")
        self.assertEqual(task.status, STATUS_COMPLETED)
        self.assertEqual(task.status_label, "已完成")
        self.assertEqual(task.business_outcome, "success")
        self.assertEqual(task.attempts, 1)
        self.assertEqual(task.queue, "course_export")
        self.assertEqual(task.consumers, ["consumer-a"])
        self.assertFalse(task.will_auto_retry)
        self.assertTrue(task.no_followup)
        self.assertEqual(task.missing, [])
        self.assertEqual(task.timeline,
                         ["enqueued", "executing", "complete"])

    def test_retry_pending_after_delayed_schedule(self):
        report = report_from_text("\n".join([
            line("2026-12-03T09:01:00+00:00", "t-retry", "enqueued",
                 extra="retries=2"),
            line("2026-12-03T09:01:01+00:00", "t-retry", "executing",
                 extra="attempt=1 retries=2"),
            line("2026-12-03T09:01:02+00:00", "t-retry", "error",
                 extra="retries=2 error=\"ExportError('503')\""),
            line("2026-12-03T09:01:02.500+00:00", "t-retry", "retrying",
                 extra="retries=2"),
            line("2026-12-03T09:01:03+00:00", "t-retry", "scheduled",
                 extra="retries=1"),
        ]))
        task = report.get("t-retry")
        self.assertEqual(task.status, STATUS_RETRY_PENDING)
        self.assertTrue(task.will_auto_retry)
        self.assertFalse(task.no_followup)
        self.assertEqual(task.attempts, 1)
        self.assertEqual(task.attempt_records[0].end_signal, "error")
        self.assertTrue(task.attempt_records[0].retried)
        self.assertIn("scheduled", task.row_note())

    def test_partially_shuffled_retry_then_success(self):
        # Deliberately written out of lifecycle order; timestamps restore it.
        text = "\n".join([
            line("2026-12-03T09:00:06+00:00", "t-shuffle", "complete"),
            line("2026-12-03T09:00:01+00:00", "t-shuffle", "enqueued"),
            line("2026-12-03T09:00:05+00:00", "t-shuffle", "executing",
                 consumer="consumer-b", extra="attempt=2"),
            line("2026-12-03T09:00:03+00:00", "t-shuffle", "error",
                 extra="error=\"boom\""),
            line("2026-12-03T09:00:02+00:00", "t-shuffle", "executing",
                 extra="attempt=1"),
            line("2026-12-03T09:00:03.500+00:00", "t-shuffle", "retrying"),
            line("2026-12-03T09:00:04+00:00", "t-shuffle", "enqueued",
                 consumer="consumer-b"),
        ])
        report = report_from_text(text)
        task = report.get("t-shuffle")
        self.assertEqual(task.timeline, [
            "enqueued", "executing", "error", "retrying", "enqueued",
            "executing", "complete"])
        self.assertEqual(task.status, STATUS_COMPLETED)
        self.assertEqual(task.attempts, 2)
        self.assertTrue(task.out_of_order)
        self.assertIn("consumer-a", task.consumers)
        self.assertIn("consumer-b", task.consumers)
        self.assertIn("2 次", task.row_note())

    def test_retries_exhausted_is_no_followup(self):
        rows = []
        ts = 0
        for attempt in range(1, 4):
            ts += 1
            rows.append(line("2026-12-03T09:02:%02d+00:00" % ts, "t-dead",
                             "enqueued" if attempt > 1 else "enqueued",
                             extra="retries=%d" % (3 - attempt)))
            ts += 1
            rows.append(line("2026-12-03T09:02:%02d+00:00" % ts, "t-dead",
                             "executing", extra="attempt=%d" % attempt))
            ts += 1
            retries_left = 3 - attempt
            rows.append(line("2026-12-03T09:02:%02d+00:00" % ts, "t-dead",
                             "error",
                             extra="retries=%d error=\"fatal\"" % retries_left))
            if attempt < 3:
                ts += 1
                rows.append(line("2026-12-03T09:02:%02d+00:00" % ts,
                                 "t-dead", "retrying",
                                 extra="retries=%d" % retries_left))
        report = report_from_text("\n".join(rows))
        task = report.get("t-dead")
        self.assertEqual(task.status, STATUS_FAILED_EXHAUSTED)
        self.assertTrue(task.no_followup)
        self.assertFalse(task.will_auto_retry)
        self.assertEqual(task.attempts, 3)
        self.assertEqual(task.attempt_records[-1].end_signal, "error")
        self.assertFalse(task.attempt_records[-1].retried)

    def test_revoked_is_terminated_without_executing_gap(self):
        report = report_from_text("\n".join([
            line("2026-12-03T09:03:00+00:00", "t-rev", "enqueued"),
            line("2026-12-03T09:03:01+00:00", "t-rev", "revoked"),
        ]))
        task = report.get("t-rev")
        self.assertEqual(task.status, STATUS_TERMINATED)
        self.assertEqual(task.business_outcome, "skipped")
        self.assertTrue(task.no_followup)
        self.assertEqual(task.attempts, 0)
        self.assertNotIn("executing", task.missing_tokens())

    def test_missing_start_signal_completed_is_not_failure(self):
        # The deliberate omission: no enqueued line, but the job finished.
        report = report_from_text("\n".join([
            line("2026-12-03T09:04:01+00:00", "t-miss-start", "executing",
                 consumer="consumer-c", extra="attempt=1"),
            line("2026-12-03T09:04:02+00:00", "t-miss-start", "complete",
                 consumer="consumer-c"),
        ]))
        task = report.get("t-miss-start")
        self.assertEqual(task.status, STATUS_COMPLETED_GAP)
        self.assertEqual(task.business_outcome, "success")
        self.assertNotEqual(task.status, STATUS_FAILED_EXHAUSTED)
        self.assertIn("enqueued", task.missing_tokens())
        start_gap = [m for m in task.missing if m.signal == "enqueued"][0]
        self.assertEqual(start_gap.kind, "start")
        self.assertEqual(task.queue, "course_export")

    def test_missing_complete_with_success_log_is_not_failure(self):
        report = report_from_text("\n".join([
            line("2026-12-03T09:05:01+00:00", "t-miss-done", "executing",
                 consumer="consumer-c", extra="attempt=1"),
            "2026-12-03T09:05:02.041+00:00 [INFO] huey "
            "course_export.jobs.export_art: t-miss-done executed in 0.041s",
        ]))
        task = report.get("t-miss-done")
        self.assertEqual(task.status, STATUS_COMPLETED_GAP)
        self.assertEqual(task.business_outcome, "success")
        self.assertIn("complete", task.missing_tokens())
        terminal_gap = [m for m in task.missing
                        if m.signal == "complete"][0]
        self.assertEqual(terminal_gap.kind, "terminal")
        self.assertTrue(any(e.signal_inferred for e in task.events))

    def test_executing_without_terminal_is_gap_not_failure(self):
        report = report_from_text("\n".join([
            line("2026-12-03T09:06:00+00:00", "t-open", "enqueued"),
            line("2026-12-03T09:06:01+00:00", "t-open", "executing",
                 extra="attempt=1"),
        ]))
        task = report.get("t-open")
        self.assertEqual(task.status, STATUS_TERMINAL_MISSING)
        self.assertEqual(task.business_outcome, "unknown")
        self.assertFalse(task.no_followup)
        self.assertTrue(any(m.kind == "terminal" for m in task.missing))

    def test_multi_source_merge(self):
        events_a, _ = parse_text(
            line("2026-12-03T09:07:00+00:00", "t-multi", "enqueued",
                 consumer="consumer-a") + "\n" +
            line("2026-12-03T09:07:01+00:00", "t-multi", "executing",
                 consumer="consumer-a"))
        events_b, _ = parse_text(
            line("2026-12-03T09:07:02+00:00", "t-multi", "complete",
                 consumer="consumer-b"))
        report = assemble(events_a + events_b, sources=["a.log", "b.log"])
        task = report.get("t-multi")
        self.assertEqual(task.consumers, ["consumer-a", "consumer-b"])
        self.assertEqual(task.status, STATUS_COMPLETED)

    def test_unidentified_line_does_not_crash(self):
        report = report_from_text(
            "2026-12-03T09:08:00+00:00 queue=course_export signal=complete\n")
        self.assertEqual(len(report.tasks), 1)
        self.assertTrue(report.tasks[0].task_id.startswith("~unidentified#"))


class TestRendering(unittest.TestCase):
    def setUp(self):
        self.report = report_from_text("\n".join([
            line("2026-12-03T09:04:01+00:00", "t-gap", "executing",
                 consumer="consumer-c", extra="attempt=1"),
            line("2026-12-03T09:04:02+00:00", "t-gap", "complete",
                 consumer="consumer-c"),
        ]))

    def test_text_report_highlights_owed_item(self):
        text = render_text(self.report)
        self.assertIn("Huey 消费者事件装配报告", text)
        self.assertIn("欠信号明细", text)
        self.assertIn("t-gap", text)
        self.assertIn("enqueued", text)
        self.assertIn("已完成·欠信号", text)

    def test_table_has_chinese_headers(self):
        table = render_table(self.report)
        self.assertIn("任务ID", table)
        self.assertIn("欠记录信号", table)
        self.assertIn("enqueued[起始]", table)

    def test_json_and_csv(self):
        payload = json.loads(render_json(self.report))
        self.assertEqual(payload["summary"]["tasks"], 1)
        self.assertEqual(payload["tasks"][0]["task_id"], "t-gap")
        csv_text = render_csv(self.report)
        rows = list(__import__("csv").reader(io.StringIO(csv_text)))
        self.assertEqual(rows[0][0], "task_id")
        self.assertIn("t-gap", rows[1])
        self.assertIn("completed_gap", csv_text)


@unittest.skipUnless(FIXTURE_DIR.is_dir(), "bundled fixture directory missing")
class TestBundledFixtureDataset(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = load_paths([str(FIXTURE_DIR)])

    def test_overall_counts(self):
        summary = self.report.summary()
        self.assertEqual(summary["tasks"], 9)
        self.assertEqual(summary["will_auto_retry"], 1)
        self.assertEqual(summary["no_followup"], 7)
        self.assertGreaterEqual(summary["unparsed_lines"], 5)
        self.assertGreater(summary["out_of_order_pairs"], 0)

    def test_geography_missing_start_is_success(self):
        task = self.report.get("export-course-geography-006")
        self.assertIsNotNone(task)
        self.assertEqual(task.status, STATUS_COMPLETED_GAP)
        self.assertEqual(task.business_outcome, "success")
        self.assertIn("enqueued", task.missing_tokens())
        self.assertEqual(task.attempts, 1)
        self.assertEqual(task.queue, "course_export")

    def test_art_missing_complete_is_success(self):
        task = self.report.get("export-course-art-007")
        self.assertIsNotNone(task)
        self.assertEqual(task.status, STATUS_COMPLETED_GAP)
        self.assertEqual(task.business_outcome, "success")
        self.assertIn("complete", task.missing_tokens())
        self.assertTrue(any(e.evidence == "consumer_success_log"
                            for e in task.events))

    def test_biology_still_auto_retry(self):
        task = self.report.get("export-course-biology-004")
        self.assertEqual(task.status, STATUS_RETRY_PENDING)
        self.assertTrue(task.will_auto_retry)
        self.assertEqual(task.attempts, 1)
        self.assertEqual(task.last_signal, "scheduled")

    def test_chemistry_exhausted_no_followup(self):
        task = self.report.get("export-course-chemistry-003")
        self.assertEqual(task.status, STATUS_FAILED_EXHAUSTED)
        self.assertTrue(task.no_followup)
        self.assertFalse(task.will_auto_retry)
        self.assertEqual(task.attempts, 3)
        self.assertEqual(task.last_signal, "error")

    def test_history_revoked(self):
        task = self.report.get("export-course-history-005")
        self.assertEqual(task.status, STATUS_TERMINATED)
        self.assertTrue(task.no_followup)
        self.assertEqual(task.attempts, 0)

    def test_music_terminal_missing(self):
        task = self.report.get("export-course-music-008")
        self.assertEqual(task.status, STATUS_TERMINAL_MISSING)
        self.assertTrue(any(m.kind == "terminal" for m in task.missing))
        self.assertFalse(task.no_followup)

    def test_retry_then_success_tasks(self):
        physics = self.report.get("export-course-physics-002")
        self.assertEqual(physics.status, STATUS_COMPLETED)
        self.assertEqual(physics.attempts, 3)
        self.assertEqual(set(physics.consumers), {
            "api-node-1", "consumer-a", "consumer-b", "consumer-c"})
        english = self.report.get("export-course-english-009")
        self.assertEqual(english.status, STATUS_COMPLETED)
        self.assertEqual(english.attempts, 2)
        self.assertTrue(english.out_of_order)

    def test_math_clean_completed(self):
        task = self.report.get("export-course-math-001")
        self.assertEqual(task.status, STATUS_COMPLETED)
        self.assertEqual(task.missing, [])
        self.assertEqual(task.attempts, 1)

    def test_text_report_renders_all_scenarios(self):
        text = render_text(self.report)
        for task_id in (
                "export-course-biology-004",
                "export-course-chemistry-003",
                "export-course-geography-006",
                "export-course-art-007"):
            self.assertIn(task_id, text)
        self.assertIn("可自动重试", text)
        self.assertIn("欠信号明细", text)


class TestRecorderRoundTrip(unittest.TestCase):
    def test_live_huey_signals_become_report(self):
        huey = MemoryHuey(name="course_export")
        buffer = io.StringIO()
        recorder = TextEventRecorder(stream=buffer,
                                     consumer="consumer-roundtrip")
        recorder.connect(huey)

        calls = {"n": 0}

        @huey.task(retries=1)
        def flaky_course_export():
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("render worker 503")
            return "exported"

        flaky_course_export(id="roundtrip-001")
        first = huey.dequeue()
        self.assertIsNotNone(first)
        huey.execute(first)  # fails -> retrying -> re-enqueued
        second = huey.dequeue()
        self.assertIsNotNone(second)
        huey.execute(second)  # succeeds -> complete

        event_text = buffer.getvalue()
        for token in ("signal=enqueued", "signal=executing", "signal=error",
                      "signal=retrying", "signal=complete",
                      "queue=course_export", "consumer=consumer-roundtrip"):
            self.assertIn(token, event_text)

        report = report_from_text(event_text, source="recorder")
        task = report.get("roundtrip-001")
        self.assertIsNotNone(task)
        self.assertEqual(task.status, STATUS_COMPLETED)
        self.assertEqual(task.attempts, 2)
        self.assertEqual(task.queue, "course_export")
        self.assertIn("consumer-roundtrip", task.consumers)
        self.assertEqual(calls["n"], 2)


class TestCli(unittest.TestCase):
    def test_json_cli_on_fixture_directory(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = main([str(FIXTURE_DIR), "--format", "json"])
        self.assertEqual(rc, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["summary"]["tasks"], 9)

    def test_csv_cli(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = main([str(FIXTURE_DIR), "-f", "csv"])
        self.assertEqual(rc, 0)
        self.assertIn("task_id,", stdout.getvalue())
        self.assertIn("export-course-art-007", stdout.getvalue())

    def test_stdin_text(self):
        event = line("2026-12-03T09:00:00+00:00", "stdin-1", "complete")
        stdin = io.StringIO(event + "\n")
        stdout = io.StringIO()
        with unittest.mock.patch("sys.stdin", stdin), \
                contextlib.redirect_stdout(stdout):
            rc = main([])
        self.assertEqual(rc, 0)
        self.assertIn("stdin-1", stdout.getvalue())
        self.assertIn("已完成", stdout.getvalue())

    def test_missing_path_returns_error_code(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = main(["/nonexistent/event-log-xyz"])
        self.assertEqual(rc, 2)
        self.assertIn("no such event path", stderr.getvalue())

    def test_help(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), \
                self.assertRaises(SystemExit) as caught:
            main(["--help"])
        self.assertEqual(caught.exception.code, 0)


__all__ = [
    "TestEventParser",
    "TestAssemblyClassification",
    "TestRendering",
    "TestBundledFixtureDataset",
    "TestRecorderRoundTrip",
    "TestCli",
]
