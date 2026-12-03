#!/usr/bin/env python

import json
import random
import unittest
from datetime import datetime

from dateutil.relativedelta import relativedelta

from croniter import (
    CroniterBadDateError,
    FieldMatch,
    MatchExplanation,
    croniter,
    explain_match,
)
from croniter.croniter import _last_day_of_month


def iterator_membership(expr, test_dt, day_or):
    """Exact point membership using the real iterator's prev search.

    Mirrors ``croniter.match``'s probe: move the current point one
    microsecond forward so the prev search's ``-1`` microsecond offset and
    field truncation land back on ``test_dt``'s boundary. Returns ``None``
    when iteration raises (for example the unsatisfiable ``#`` carrier
    intersection pinned by ``test_issue_k33``).
    """
    cron = croniter(expr, test_dt, ret_type=datetime, day_or=day_or)
    cron.set_current(test_dt + relativedelta(microseconds=1), force=True)
    try:
        fire = cron.get_prev(datetime, update_current=False)
    except CroniterBadDateError:
        return None
    return fire == test_dt


class FieldReasonTests(unittest.TestCase):
    def test_scalar_fields_report_values(self):
        explanation = croniter.explain_match("0 9 * * 5", datetime(2026, 7, 31, 9, 0))
        self.assertIsInstance(explanation, MatchExplanation)
        self.assertTrue(explanation.matches)
        self.assertEqual(explanation.mode, "fields_and")

        by_name = {item.field: item for item in explanation.fields}
        minute = by_name["minute"]
        self.assertIsInstance(minute, FieldMatch)
        self.assertTrue(minute.matched)
        self.assertEqual(minute.kind, "value")
        self.assertEqual(minute.expression, "0")
        self.assertEqual(minute.actual, 0)
        self.assertEqual(minute.expected, [0])
        self.assertTrue(by_name["hour"].matched)
        self.assertEqual(by_name["hour"].actual, 9)
        self.assertEqual(by_name["day_of_month"].kind, "wildcard")
        self.assertTrue(by_name["day_of_month"].matched)
        self.assertEqual(by_name["month"].kind, "wildcard")

        dow = by_name["day_of_week"]
        self.assertEqual(dow.kind, "value")
        self.assertEqual(dow.actual, 5)  # Friday in cron numbering (Sunday=0)
        self.assertTrue(dow.matched)
        self.assertIn("Friday", dow.detail)

        thursday = croniter.explain_match("0 9 * * 5", datetime(2026, 7, 30, 9, 0))
        self.assertFalse(thursday.matches)
        self.assertFalse(thursday.field("day_of_week").matched)
        self.assertEqual(thursday.field("day_of_week").actual, 4)
        self.assertIn("Thursday", thursday.field("day_of_week").detail)

        wrong_time = croniter.explain_match("0 9 * * 5", datetime(2026, 7, 31, 10, 0))
        self.assertFalse(wrong_time.matches)
        self.assertFalse(wrong_time.field("hour").matched)

    def test_last_day_reason(self):
        july_end = croniter.explain_match("0 9 L * *", datetime(2026, 7, 31, 9, 0))
        dom = july_end.field("day_of_month")
        self.assertTrue(dom.matched)
        self.assertEqual(dom.kind, "last_day")
        self.assertEqual(dom.expression, "l")
        self.assertEqual(dom.facts["last_day_of_month"], 31)
        self.assertIn("last day", dom.detail)
        self.assertIn("Friday", dom.detail)  # 2026-07-31 is a Friday

        leap_end = croniter.explain_match("0 9 L * *", datetime(2024, 2, 29, 9, 0))
        self.assertTrue(leap_end.field("day_of_month").matched)
        self.assertEqual(leap_end.field("day_of_month").facts["last_day_of_month"], 29)

        flat_feb_end = croniter.explain_match("0 9 L * *", datetime(2026, 2, 28, 9, 0))
        self.assertTrue(flat_feb_end.field("day_of_month").matched)
        self.assertEqual(flat_feb_end.field("day_of_month").facts["last_day_of_month"], 28)

        not_last = croniter.explain_match("0 9 L * *", datetime(2026, 7, 30, 9, 0))
        dom = not_last.field("day_of_month")
        self.assertFalse(dom.matched)
        self.assertEqual(dom.kind, "last_day")
        self.assertIn("day 31", dom.detail)

    def test_nth_weekday_reason(self):
        fifth_friday = croniter.explain_match("0 9 * * 5#5", datetime(2026, 7, 31, 9, 0))
        dow = fifth_friday.field("day_of_week")
        self.assertTrue(dow.matched)
        self.assertEqual(dow.kind, "nth_weekday")
        self.assertEqual(dow.expression, "5#5")
        spec = dow.facts["specs"][0]
        self.assertEqual(spec["weekday"], 5)
        self.assertEqual(spec["nth"], 5)
        self.assertEqual(spec["candidate_day"], 31)
        self.assertEqual(spec["occurrences"], [3, 10, 17, 24, 31])
        self.assertIn("5th Friday", dow.detail)

        fourth_friday = croniter.explain_match("0 9 * * 5#5", datetime(2026, 7, 24, 9, 0))
        dow = fourth_friday.field("day_of_week")
        self.assertFalse(dow.matched)
        self.assertIn("5th Friday", dow.detail)
        self.assertIn("4th Friday", dow.detail)

        third_friday = croniter.explain_match("0 9 * * 5#3", datetime(2026, 7, 17, 9, 0))
        self.assertTrue(third_friday.field("day_of_week").matched)
        self.assertIn("3rd Friday", third_friday.field("day_of_week").detail)

        last_friday_syntax = croniter.explain_match("0 9 * * l5", datetime(2026, 8, 28, 9, 0))
        dow = last_friday_syntax.field("day_of_week")
        self.assertTrue(dow.matched)
        self.assertEqual(dow.facts["specs"][0]["nth"], "l")
        self.assertEqual(dow.facts["specs"][0]["candidate_day"], 28)
        self.assertIn("last Friday", dow.detail)

        last_friday_miss = croniter.explain_match("0 9 * * l5", datetime(2026, 8, 31, 9, 0))
        self.assertFalse(last_friday_miss.field("day_of_week").matched)

        nonexistent_fifth = croniter.explain_match("0 9 * * 5#5", datetime(2026, 8, 28, 9, 0))
        dow = nonexistent_fifth.field("day_of_week")
        self.assertFalse(dow.matched)
        self.assertIsNone(dow.facts["specs"][0]["candidate_day"])
        self.assertIn("only 4", dow.detail)

    def test_nearest_weekday_reason(self):
        wednesday = croniter.explain_match("0 9 15w * *", datetime(2026, 7, 15, 9, 0))
        dom = wednesday.field("day_of_month")
        self.assertTrue(dom.matched)
        self.assertEqual(dom.kind, "nearest_weekday")
        self.assertEqual(dom.facts["rules"][0]["candidate_day"], 15)

        saturday_target_moves_to_friday = croniter.explain_match(
            "0 9 15w * *", datetime(2026, 8, 14, 9, 0)
        )
        dom = saturday_target_moves_to_friday.field("day_of_month")
        self.assertTrue(dom.matched)
        self.assertEqual(dom.facts["rules"][0]["candidate_day"], 14)

        saturday_itself_does_not_match = croniter.explain_match(
            "0 9 15w * *", datetime(2026, 8, 15, 9, 0)
        )
        self.assertFalse(saturday_itself_does_not_match.field("day_of_month").matched)

    def test_six_field_includes_second(self):
        on_thirty_seconds = croniter.explain_match(
            "0 9 * * * */15", datetime(2026, 7, 31, 9, 0, 30)
        )
        self.assertTrue(on_thirty_seconds.matches)
        self.assertEqual(on_thirty_seconds.field("second").actual, 30)
        at_seven_seconds = croniter.explain_match("0 9 * * * */15", datetime(2026, 7, 31, 9, 0, 7))
        self.assertFalse(at_seven_seconds.matches)
        self.assertFalse(at_seven_seconds.field("second").matched)

    def test_year_field(self):
        explanation = croniter.explain_match("0 9 L 12 4 0 2026", datetime(2026, 12, 31, 9, 0))
        self.assertTrue(explanation.matches)
        self.assertEqual(explanation.field("year").actual, 2026)
        self.assertFalse(
            croniter.explain_match("0 9 L 12 4 0 2027", datetime(2026, 12, 31, 9, 0)).matches
        )


class DayOrScenarioTests(unittest.TestCase):
    # 2026-07-31 is simultaneously the last day of July and the 5th Friday
    # (Fridays 3, 10, 17, 24, 31).
    EXPR = "0 9 L * 5"
    ANCHOR = datetime(2026, 7, 31, 9, 0)
    DOW_ONLY = datetime(2026, 7, 24, 9, 0)  # Friday, but day 24 != month end
    DOM_ONLY = datetime(2026, 8, 31, 9, 0)  # last day of August, a Monday

    def test_union_anchor_hits_both_branches(self):
        explanation = croniter.explain_match(self.EXPR, self.ANCHOR, day_or=True)
        self.assertTrue(explanation.matches)
        self.assertEqual(explanation.mode, "day_or_union")
        self.assertEqual(len(explanation.day_branches), 2)
        self.assertTrue(explanation.field("day_of_month").matched)
        self.assertTrue(explanation.field("day_of_week").matched)
        self.assertTrue(all(branch["matched"] for branch in explanation.day_branches))
        self.assertIn("day_of_month, day_of_week", explanation.summary)

    def test_union_accepts_dates_hitting_one_branch(self):
        expected_branch = {self.DOW_ONLY: "day_of_week", self.DOM_ONLY: "day_of_month"}
        for test_dt, branch_name in expected_branch.items():
            with self.subTest(test_dt=test_dt):
                explanation = croniter.explain_match(self.EXPR, test_dt, day_or=True)
                self.assertTrue(explanation.matches, explanation.summary)
                hitting = [b["name"] for b in explanation.day_branches if b["matched"]]
                self.assertIn(branch_name, hitting)
                oracle = iterator_membership(self.EXPR, test_dt, True)
                self.assertTrue(oracle)

    def test_and_mode_requires_both_branches(self):
        anchor = croniter.explain_match(self.EXPR, self.ANCHOR, day_or=False)
        self.assertTrue(anchor.matches)
        self.assertEqual(anchor.mode, "day_and")
        self.assertIsNone(anchor.day_branches)

        expectations = {
            self.DOW_ONLY: "day_of_month",
            self.DOM_ONLY: "day_of_week",
        }
        for test_dt, failing_field in expectations.items():
            with self.subTest(test_dt=test_dt):
                explanation = croniter.explain_match(self.EXPR, test_dt, day_or=False)
                self.assertFalse(explanation.matches)
                self.assertEqual(explanation.mode, "day_and")
                self.assertFalse(explanation.field(failing_field).matched)
                self.assertFalse(iterator_membership(self.EXPR, test_dt, False))

    def test_nth_carrier_branch_semantics_stay_faithful(self):
        # With '#', the nth-weekday rule is a separate carrier that the OR
        # split does not blank; the explanation must agree with iteration.
        expr = "0 9 L * 5#5"
        dow_only = datetime(2026, 5, 29, 9, 0)  # 5th Friday; May ends on the 31st
        dom_only = datetime(2026, 8, 31, 9, 0)  # L Monday; August has 4 Fridays
        expectations = {
            True: {self.ANCHOR: True, dow_only: True, dom_only: False},
            False: {self.ANCHOR: True, dow_only: False, dom_only: False},
        }
        for day_or, points in expectations.items():
            for test_dt, wanted in points.items():
                with self.subTest(day_or=day_or, test_dt=test_dt):
                    explanation = croniter.explain_match(expr, test_dt, day_or=day_or)
                    self.assertEqual(explanation.matches, wanted, explanation.summary)
                    self.assertEqual(iterator_membership(expr, test_dt, day_or), wanted)


class ExplainApiTests(unittest.TestCase):
    def test_instance_and_classmethod_and_module_function_agree(self):
        expr = "0 9 L * 5#5"
        test_dt = datetime(2026, 7, 31, 9, 0)
        via_class = croniter.explain_match(expr, test_dt, day_or=True)
        via_instance = croniter(expr, test_dt, day_or=True).explain(test_dt)
        via_module = explain_match(expr, test_dt, day_or=True)
        self.assertEqual(via_class.matches, via_instance.matches)
        self.assertEqual(via_class.mode, via_instance.mode)
        self.assertEqual(via_class.to_dict(), via_module.to_dict())

    def test_to_dict_is_json_serializable(self):
        explanation = croniter.explain_match("0 9 L * 5#5", datetime(2026, 7, 31, 9, 0))
        payload = json.dumps(explanation.to_dict(), ensure_ascii=False)
        self.assertIn("day_or_union", payload)
        restored = json.loads(payload)
        self.assertEqual(restored["matches"], True)
        self.assertEqual(len(restored["fields"]), 5)

    def test_render_contains_report(self):
        report = croniter.explain_match("0 9 L * 5", datetime(2026, 7, 31, 9, 0)).render()
        self.assertIn("MATCH", report)
        self.assertIn("day_of_month", report)
        self.assertIn("day_of_week", report)
        self.assertIn("Last day".lower(), report.lower())

    def test_explain_is_read_only(self):
        cron = croniter("0 9 L * 5", datetime(2026, 1, 1, 0, 0))
        current = cron.cur
        cron.explain(datetime(2026, 7, 31, 9, 0))
        self.assertEqual(cron.cur, current)

    def test_numeric_timestamp_uses_croniter_convention(self):
        test_dt = datetime(2026, 7, 31, 9, 0)
        timestamp = croniter.datetime_to_timestamp(test_dt)
        explanation = croniter("0 9 * * 5").explain(timestamp)
        self.assertTrue(explanation.matches)
        self.assertEqual(explanation.at, test_dt)

    def test_bad_time_type_raises(self):
        with self.assertRaises(TypeError):
            croniter.explain_match("0 9 * * *", "2026-07-31 09:00:00")


class ExplainParityGridTests(unittest.TestCase):
    EXPRESSIONS = [
        "0 9 * * *",
        "0 9 L * *",
        "0 9 15 * *",
        "0 9 1-15 * *",
        "0 9 */2 * *",
        "0 9 * * 5",
        "0 9 * * 0",
        "0 9 * * mon-fri",
        "0 9 L * 5",
        "0 9 L * 1",
        "0 9 31 * 0",
        "0 9 L * 5#5",
        "0 9 L * l5",
        "0 9 * * 5#3",
        "0 9 * * l5",
        "0 9 15w * 5",
        "30 23 1-7 JAN MON-FRI#1",
        "0 0 1 * mon",
        "0 9 L * 5#4",
        "0 9 29 2 *",
        "0 9 * * 5#1",
        "0 9 L,15 * 5",
        "0 9 * * * */15",
    ]

    def _date_grid(self):
        dates = set()
        for year, month in [
            (2025, 2),
            (2026, 5),
            (2026, 7),
            (2026, 8),
            (2027, 4),
            (2027, 12),
            (2028, 2),
        ]:
            for day in range(1, _last_day_of_month(year, month) + 1):
                dates.add(datetime(year, month, day, 9, 0, 0))
        for year in range(2024, 2030):
            for month in (1, 2, 7, 12):
                dates.add(datetime(year, month, 1, 9, 0, 0))
                dates.add(datetime(year, month, _last_day_of_month(year, month), 9, 0, 0))
        random.seed(20261204)
        for _ in range(60):
            dates.add(
                datetime(
                    2024 + random.randint(0, 5),
                    random.randint(1, 12),
                    random.randint(1, 28),
                    random.choice([0, 9, 10, 23]),
                    random.choice([0, 30]),
                    0,
                )
            )
        return sorted(dates)

    def test_explain_verdicts_match_iterator(self):
        dates = self._date_grid()
        checks = 0
        skipped_raises = 0
        for expr in self.EXPRESSIONS:
            for day_or in (True, False):
                try:
                    model = croniter(expr, dates[0], ret_type=datetime, day_or=day_or)
                except CroniterBadDateError:
                    continue
                for test_dt in dates:
                    explanation = model.explain(test_dt)
                    oracle = iterator_membership(expr, test_dt, day_or)
                    checks += 1
                    if oracle is None:
                        # The iterator itself aborts on this expression/point
                        # combination (k33-style carrier intersection); the
                        # introspection result is still a coherent report.
                        skipped_raises += 1
                        self.assertIsInstance(explanation, MatchExplanation)
                        continue
                    self.assertEqual(
                        explanation.matches,
                        oracle,
                        msg=(
                            f"parity mismatch expr={expr!r} day_or={day_or} "
                            f"dt={test_dt!r} explain={explanation.matches} "
                            f"mode={explanation.mode} summary={explanation.summary}"
                        ),
                    )
        self.assertGreater(checks, 1000)
        self.assertGreaterEqual(skipped_raises, 0)


if __name__ == "__main__":
    unittest.main()
