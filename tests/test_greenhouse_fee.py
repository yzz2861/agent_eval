from __future__ import annotations

import unittest

from pypika import Case, Field

from greenhouse_fee import (
    GREENHOUSE_SAMPLES,
    GreenhouseFeeInterface,
    ValueSet,
    analyze_case,
    boundary_samples,
    verify_with_sqlite,
)
from greenhouse_fee.values import Bound, Interval


def _when_by_ordinal(analysis, ordinal):
    for when in analysis.whens:
        if when.ordinal == ordinal:
            return when
    raise AssertionError("no WHEN #%s" % ordinal)


class ValueSetTests(unittest.TestCase):
    def test_touching_open_and_closed_intervals_merge(self):
        left = ValueSet((Interval(Bound(0, True), Bound(1, False)),))
        right = ValueSet((Interval(Bound(1, True), Bound(2, True)),))
        self.assertEqual("[0, 2]", (left | right).format())

    def test_touching_open_and_open_intervals_stay_split(self):
        left = ValueSet((Interval(Bound(0, True), Bound(1, False)),))
        right = ValueSet((Interval(Bound(1, False), Bound(2, True)),))
        self.assertEqual("[0, 1) ∪ (1, 2]", (left | right).format())

    def test_numeric_complement_preserves_null(self):
        point = ValueSet.point(5)
        complement = point.complement()
        self.assertEqual("(-inf, 5) ∪ (5, +inf) ∪ {NULL}", complement.format())
        self.assertFalse(complement.contains(5))
        self.assertTrue(complement.contains(4))
        self.assertTrue(complement.contains(None))

    def test_difference_removes_only_the_null_element(self):
        universe = ValueSet.universe()
        without_null = universe.difference(ValueSet.null_only())
        self.assertFalse(without_null.has_null)
        self.assertTrue(without_null.contains(0))


class CaseAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.interface = GreenhouseFeeInterface()

    def test_demo_builder_is_preserved_and_masks_zero_tier(self):
        case = self.interface.build_case()
        before_sql = case.get_sql()
        before_branch_count = len(case._cases)

        analysis = analyze_case(case)

        self.assertTrue(analysis.builder_preserved)
        self.assertEqual(before_sql, case.get_sql())
        self.assertEqual(before_branch_count, len(case._cases))
        self.assertTrue(analysis.original_sql.startswith("CASE WHEN"))

        zero_tier = _when_by_ordinal(analysis, 4)
        self.assertTrue(zero_tier.fully_masked)
        self.assertTrue(zero_tier.intended.contains(0))
        self.assertTrue(zero_tier.intended.contains(3))
        self.assertTrue(zero_tier.reachable.is_empty)
        self.assertIn(3, zero_tier.uncovered_sources)

        self.assertEqual("{NULL}", analysis.uncovered.format())
        self.assertEqual("{NULL}", analysis.else_reachable.format())

    def test_null_checks_are_total_and_drive_branch_selection(self):
        diff = Field("temp_diff")
        case = (
            Case()
            .when(diff.isnull(), "missing")
            .when(diff >= 10, "high")
            .when(diff.isnotnull(), "present")
            .else_("other")
        )

        analysis = analyze_case(case)
        self.assertEqual("temp_diff", analysis.field)
        self.assertFalse(_when_by_ordinal(analysis, 1).unknown)
        self.assertFalse(_when_by_ordinal(analysis, 2).unknown)
        self.assertFalse(_when_by_ordinal(analysis, 3).unknown)
        self.assertTrue(analysis.uncovered.is_empty)

        samples = [None, -1, 5, 10, 12]
        verification = verify_with_sqlite(case, samples)
        self.assertTrue(verification.all_certain_match)
        actual = {row.sample: row.sqlite_result for row in verification.rows}
        self.assertEqual("missing", actual[None])
        self.assertEqual("present", actual[-1])
        self.assertEqual("present", actual[5])
        self.assertEqual("high", actual[10])

    def test_gap_falls_through_to_else_or_null(self):
        diff = Field("temp_diff")
        case = Case().when(diff >= 5, "high").when(diff < 0, "low")
        analysis = analyze_case(case)

        self.assertEqual("[0, 5) ∪ {NULL}", analysis.uncovered.format())
        self.assertEqual(analysis.uncovered.format(), analysis.else_reachable.format())

        verification = verify_with_sqlite(case, [2, 5, -1, None])
        self.assertTrue(verification.all_certain_match)
        actual = {row.sample: row.sqlite_result for row in verification.rows}
        self.assertIsNone(actual[2])
        self.assertEqual("high", actual[5])
        self.assertEqual("low", actual[-1])

    def test_between_is_analyzed_as_an_closed_band(self):
        diff = Field("temp_diff")
        case = Case().when(diff[0:10], "band").else_("outside")
        analysis = analyze_case(case)
        band = _when_by_ordinal(analysis, 1)
        self.assertEqual("[0, 10]", band.intended.format())
        self.assertEqual("(-inf, 0) ∪ (10, +inf) ∪ {NULL}", analysis.uncovered.format())

    def test_or_and_not_follow_three_valued_logic(self):
        diff = Field("temp_diff")
        case = (
            Case()
            .when((diff >= 10) | (diff < 0), "edge")
            .when(~(diff >= 0), "cold")
            .else_("mid")
        )
        analysis = analyze_case(case)
        edge = _when_by_ordinal(analysis, 1)
        cold = _when_by_ordinal(analysis, 2)

        self.assertEqual("(-inf, 0) ∪ [10, +inf)", edge.intended.format())
        self.assertTrue(cold.fully_masked)
        self.assertEqual("[0, 10) ∪ {NULL}", analysis.uncovered.format())

        verification = verify_with_sqlite(case, [-1, 0, 5, 10, None])
        self.assertTrue(verification.all_certain_match)
        actual = {row.sample: row.sqlite_result for row in verification.rows}
        self.assertEqual("edge", actual[-1])
        self.assertEqual("mid", actual[0])
        self.assertEqual("mid", actual[5])
        self.assertEqual("edge", actual[10])
        self.assertEqual("mid", actual[None])

    def test_unsupported_condition_becomes_an_unknown_region(self):
        diff = Field("temp_diff")
        case = Case().when(diff.like("5%"), "five").else_("other")
        analysis = analyze_case(case)
        when = _when_by_ordinal(analysis, 1)
        self.assertFalse(when.supported)
        self.assertTrue(when.intended.is_empty)
        self.assertEqual("(-inf, +inf) ∪ {NULL}", when.unknown.format())
        self.assertTrue(when.unknown_reasons)

        verification = verify_with_sqlite(case, [5, 50, None])
        self.assertEqual(3, verification.unresolved)
        self.assertTrue(verification.all_certain_match)

    def test_auto_samples_probe_both_sides_of_each_boundary(self):
        case = self.interface.build_case()
        samples = boundary_samples(case, delta=0.5)
        for boundary in (0.0, 2.0, 5.0):
            self.assertIn(boundary - 0.5, samples)
            self.assertIn(boundary, samples)
            self.assertIn(boundary + 0.5, samples)
        self.assertIn(None, samples)

    def test_supplied_samples_never_return_the_masked_zero_tier(self):
        case = self.interface.build_case()
        verification = verify_with_sqlite(case, GREENHOUSE_SAMPLES)
        self.assertTrue(verification.all_certain_match)
        self.assertEqual(0, verification.mismatches)
        actual = {row.sample: row.sqlite_result for row in verification.rows}
        self.assertEqual("unbilled", actual[None])
        self.assertEqual("negative", actual[-0.5])
        self.assertEqual("low", actual[0.0])
        self.assertEqual("mid", actual[2.0])
        self.assertEqual("high", actual[5.0])
        self.assertNotIn("zero", actual.values())


if __name__ == "__main__":
    unittest.main()
