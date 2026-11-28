#!/usr/bin/env python3
"""Tests for bounded time calibration."""

import decimal
import json
import unittest

from dfdatetime import clock_calibration
from dfdatetime import posix_time
from dfdatetime import time_calibration


class TimeIntervalTest(unittest.TestCase):
    """Tests for the time interval."""

    def testInitialize(self):
        """Tests the initialization function."""
        interval = time_calibration.TimeInterval(10, 20)
        self.assertEqual(interval.start, decimal.Decimal(10))
        self.assertEqual(interval.end, decimal.Decimal(20))
        self.assertEqual(interval.earliest, decimal.Decimal(10))
        self.assertEqual(interval.latest, decimal.Decimal(20))
        self.assertEqual(interval.lower_bound, decimal.Decimal(10))
        self.assertEqual(interval.upper_bound, decimal.Decimal(20))
        self.assertEqual(interval.duration, decimal.Decimal(10))
        self.assertTrue(interval)
        self.assertEqual(interval[0], decimal.Decimal(10))
        self.assertEqual(interval[1], decimal.Decimal(20))
        self.assertEqual(tuple(interval), (decimal.Decimal(10), decimal.Decimal(20)))
        self.assertEqual(interval.ToTuple(), (decimal.Decimal(10), decimal.Decimal(20)))

        with self.assertRaises(ValueError):
            time_calibration.TimeInterval(20, 10)

    def testContains(self):
        """Tests the Contains function."""
        interval = time_calibration.TimeInterval(10, 20)
        self.assertTrue(interval.Contains(10))
        self.assertTrue(interval.Contains(20))
        self.assertFalse(interval.Contains(9))
        self.assertTrue(interval.Contains(9, uncertainty=1))
        self.assertTrue(15 in interval)

    def testIntersection(self):
        """Tests the Intersection function."""
        interval = time_calibration.TimeInterval(10, 20)
        self.assertEqual(
            interval.Intersection(time_calibration.TimeInterval(15, 25)),
            time_calibration.TimeInterval(15, 20),
        )
        self.assertIsNone(interval.Intersection(time_calibration.TimeInterval(21, 25)))
        self.assertTrue(interval.Intersects(time_calibration.TimeInterval(20, 25)))

    def testWiden(self):
        """Tests the Widen function."""
        interval = time_calibration.TimeInterval(10, 20)
        self.assertEqual(interval.Widen(5), time_calibration.TimeInterval(5, 25))
        with self.assertRaises(ValueError):
            interval.Widen(-1)


class RecordTest(unittest.TestCase):
    """Tests for source clock records and anchors."""

    def testInitializeRecord(self):
        """Tests the record initialization function."""
        record = time_calibration.Record(
            100,
            identifier="record-1",
            uncertainty=2,
            source_uncertainty=1,
            metadata={"tool": "continuity"},
        )
        self.assertEqual(record.identifier, "record-1")
        self.assertEqual(record.source_time, decimal.Decimal(100))
        self.assertEqual(record.uncertainty, decimal.Decimal(2))
        self.assertEqual(record.source_uncertainty, decimal.Decimal(1))
        self.assertFalse(record.is_anchor)
        self.assertEqual(record.metadata, {"tool": "continuity"})

        with self.assertRaises(ValueError):
            time_calibration.Record(100, uncertainty=-1)
        with self.assertRaises(ValueError):
            time_calibration.Record(100, source_uncertainty=-1)

    def testInitializeAnchor(self):
        """Tests the anchor initialization function."""
        anchor = time_calibration.Anchor(100, 200, uncertainty=3, identifier="anchor-1")
        self.assertTrue(anchor.is_anchor)
        self.assertEqual(anchor.true_time, decimal.Decimal(200))
        self.assertEqual(
            anchor.GetTrueTimeInterval(),
            time_calibration.TimeInterval(197, 203),
        )

        record = time_calibration.Record(100, true_time=200)
        self.assertTrue(record.is_anchor)

        with self.assertRaises(ValueError):
            time_calibration.Record(100, is_anchor=True)

    def testDictCoercion(self):
        """Tests dictionary coercion through the calibration interface."""
        calibration = time_calibration.BoundedClockCalibration(
            records=[
                {"id": "record-1", "source": 500},
                {"id": "record-2", "source": 600, "true": 700, "is_anchor": False},
            ],
            anchors=[{"id": "anchor-1", "source": 0, "true": 100}],
        )
        self.assertEqual(len(calibration.records), 2)
        self.assertEqual(calibration.records[1].true_time, decimal.Decimal(700))
        self.assertFalse(calibration.records[1].is_anchor)
        self.assertEqual(len(calibration.anchors), 1)


class SourceClockModelTest(unittest.TestCase):
    """Tests for the bounded source clock model."""

    def testInitialize(self):
        """Tests the initialization function."""
        model = time_calibration.SourceClockModel(
            rate=1, rate_bounds=(0.9, 1.1), offset=0, offset_bounds=(-10, 10)
        )
        self.assertEqual(model.rate_min, decimal.Decimal("0.9"))
        self.assertEqual(model.rate_max, decimal.Decimal("1.1"))
        self.assertEqual(model.offset_min, decimal.Decimal(-10))
        self.assertEqual(model.offset_max, decimal.Decimal(10))
        self.assertTrue(model.IsFeasible())

        with self.assertRaises(ValueError):
            time_calibration.SourceClockModel(rate_bounds=(2, 1))
        with self.assertRaises(ValueError):
            time_calibration.SourceClockModel(offset_bounds=(2, 1))

    def testFromTolerances(self):
        """Tests the FromTolerances class method."""
        model = time_calibration.SourceClockModel.FromTolerances(
            rate=1,
            rate_tolerance=decimal.Decimal("0.01"),
            offset=100,
            offset_tolerance=5,
        )
        self.assertEqual(model.rate_min, decimal.Decimal("0.99"))
        self.assertEqual(model.rate_max, decimal.Decimal("1.01"))
        self.assertEqual(model.offset_min, decimal.Decimal(95))
        self.assertEqual(model.offset_max, decimal.Decimal(105))

    def testFromPartsPerMillion(self):
        """Tests the FromPartsPerMillion class method."""
        model = time_calibration.SourceClockModel.FromPartsPerMillion(rate=2, ppm=50)
        self.assertEqual(model.rate_min, decimal.Decimal("1.9999"))
        self.assertEqual(model.rate_max, decimal.Decimal("2.0001"))

    def testGetFeasibleInterval(self):
        """Tests the GetFeasibleInterval function."""
        model = time_calibration.SourceClockModel.FromBounds(
            rate_bounds=(1, 1), offset_bounds=(100, 100)
        )
        interval = model.GetFeasibleInterval(500, uncertainty=2)
        self.assertEqual(interval, time_calibration.TimeInterval(598, 602))
        self.assertEqual(
            model.GetInterval(500), time_calibration.TimeInterval(600, 600)
        )
        self.assertEqual(
            model.GetInterval(posix_time.PosixTime(timestamp=500)),
            time_calibration.TimeInterval(600, 600),
        )

    def testGetFeasibleIntervalWithAnchor(self):
        """Tests the GetFeasibleInterval function with an anchor."""
        model = time_calibration.SourceClockModel.FromBounds(
            rate_bounds=("0.9", "1.1"), offset_bounds=(-10, 10)
        )
        anchor = time_calibration.Anchor(1000, 1000)

        rate_interval = model.WithAnchors([anchor]).GetRateInterval()
        self.assertEqual(rate_interval, time_calibration.TimeInterval("0.99", "1.01"))

        interval = model.GetFeasibleInterval(2000, anchors=[anchor])
        self.assertEqual(interval, time_calibration.TimeInterval(1990, 2010))


class BoundedClockCalibrationTest(unittest.TestCase):
    """Tests for bounded clock calibration."""

    def _CreateCalibration(self):
        """Creates a calibration with two anchors and one record."""
        return time_calibration.BoundedClockCalibration(
            clock_model=time_calibration.SourceClockModel.FromBounds(
                rate_bounds=(0, 2), offset_bounds=(-1000000, 1000000)
            ),
            records=[time_calibration.Record(500, identifier="record-500")],
            anchors=[
                time_calibration.Anchor(0, 100, identifier="anchor-0"),
                time_calibration.Anchor(1000, 1100, identifier="anchor-1000"),
            ],
        )

    def testCalibration(self):
        """Tests calibrating two anchors and outputting record intervals."""
        calibration = self._CreateCalibration()
        self.assertEqual(len(calibration.anchors), 2)
        self.assertFalse(calibration.conflicts)

        intervals = calibration.GetFeasibleIntervals()
        self.assertEqual(
            intervals["record-500"], time_calibration.TimeInterval(600, 600)
        )
        self.assertEqual(
            calibration.GetFeasibleInterval(250),
            time_calibration.TimeInterval(350, 350),
        )

        self.assertEqual(
            calibration.Calibrate().GetRateInterval(),
            time_calibration.TimeInterval(1, 1),
        )

    def testPositionalRecordsAndAnchors(self):
        """Tests positional records and anchors."""
        calibration = time_calibration.BoundedClockCalibration(
            [time_calibration.Record(500, identifier="record-500")],
            [time_calibration.Anchor(0, 100, identifier="anchor-0")],
        )
        self.assertEqual(len(calibration.records), 1)
        self.assertEqual(len(calibration.anchors), 1)

    def testAddConflictingAnchor(self):
        """Tests adding an anchor that negates the model."""
        calibration = self._CreateCalibration()
        evaluation = calibration.AddAnchor(
            time_calibration.Anchor(2000, 2500, identifier="anchor-2000")
        )
        self.assertFalse(evaluation)
        self.assertTrue(evaluation.conflict)
        self.assertEqual(evaluation.conflict.direction, "later")
        self.assertEqual(evaluation.conflict.gap, decimal.Decimal(400))
        self.assertEqual(
            [record.identifier for record in evaluation.conflict.record_group],
            ["anchor-0", "anchor-1000", "anchor-2000"],
        )
        self.assertEqual(len(calibration.rejected_anchors), 1)
        self.assertEqual(len(calibration.conflicts), 1)

        self.assertEqual(
            calibration.GetFeasibleInterval(2000),
            time_calibration.TimeInterval(2100, 2100),
        )

    def testFindMinimalConflictGroup(self):
        """Tests finding a minimum conflict group."""
        calibration = self._CreateCalibration()
        conflict = calibration.FindMinimalConflictGroup(
            time_calibration.Anchor(2000, 2500, identifier="anchor-2000")
        )
        self.assertTrue(conflict)
        self.assertEqual(len(conflict.record_group), 3)
        self.assertEqual(len(conflict), 3)
        self.assertEqual(conflict.record_ids[-1], "anchor-2000")
        self.assertEqual(
            [record.identifier for record in conflict],
            ["anchor-0", "anchor-1000", "anchor-2000"],
        )
        self.assertEqual(conflict.record_group[-1].identifier, "anchor-2000")
        self.assertIn(
            "ANCHOR_PROVENANCE",
            [
                recommendation.evidence_type
                for recommendation in conflict.recommendations
            ],
        )

    def testFindMinimumAlternatives(self):
        """Tests multiple minimum conflict groups."""
        calibration = time_calibration.BoundedClockCalibration(
            clock_model=time_calibration.SourceClockModel.FromBounds(
                rate_bounds=("0.99", "1.01"),
                offset_bounds=(-1000000, 1000000),
            ),
            anchors=[
                time_calibration.Anchor(0, 100, identifier="anchor-0"),
                time_calibration.Anchor(1000, 1100, identifier="anchor-1000"),
            ],
        )
        evaluation = calibration.AddAnchor(
            time_calibration.Anchor(2000, 2500, identifier="anchor-2000")
        )
        self.assertFalse(evaluation)

        groups = [evaluation.conflict.record_group]
        groups.extend(evaluation.conflict.alternatives)
        group_identifiers = [
            [record.identifier for record in group] for group in groups
        ]
        self.assertIn(["anchor-0", "anchor-2000"], group_identifiers)
        self.assertIn(["anchor-1000", "anchor-2000"], group_identifiers)
        self.assertTrue(all(len(group) == 2 for group in group_identifiers))

    def testNoConflict(self):
        """Tests an anchor that is compatible with the model."""
        calibration = self._CreateCalibration()
        evaluation = calibration.AddAnchor(
            time_calibration.Anchor(2000, 2100, identifier="anchor-2000")
        )
        self.assertTrue(evaluation)
        self.assertIsNone(evaluation.conflict)
        self.assertEqual(len(calibration.anchors), 3)

    def testConflictSearchLimit(self):
        """Tests that conflict detection is limited to toy data."""
        calibration = time_calibration.BoundedClockCalibration(
            clock_model=time_calibration.SourceClockModel.FromBounds(
                rate_bounds=(0, 2), offset_bounds=(-1000000, 1000000)
            ),
            anchors=[
                time_calibration.Anchor(
                    index * 100, 100 + index * 100, identifier=f"anchor-{index:d}"
                )
                for index in range(4)
            ],
            max_conflict_records=3,
        )
        with self.assertRaises(time_calibration.ConflictSearchLimitError):
            calibration.AddAnchor(
                time_calibration.Anchor(2000, 2500, identifier="anchor-bad")
            )


class CalibrationReportTest(unittest.TestCase):
    """Tests for the calibration report."""

    def _CreateReport(self):
        """Creates a report with a conflict."""
        calibration = time_calibration.BoundedClockCalibration(
            records=[time_calibration.Record(500, identifier="record-500")],
            anchors=[
                time_calibration.Anchor(0, 100, identifier="anchor-0"),
                time_calibration.Anchor(1000, 1100, identifier="anchor-1000"),
            ],
        )
        calibration.AddAnchor(
            time_calibration.Anchor(2000, 2500, identifier="anchor-2000")
        )
        return calibration.CreateReport()

    def testToDict(self):
        """Tests the ToDict function."""
        report = self._CreateReport()
        report_dict = report.ToDict()

        self.assertEqual(report_dict["schema"], "dfdatetime.time_calibration.report/v1")
        self.assertEqual(
            report_dict["accepted_anchor_ids"], ["anchor-0", "anchor-1000"]
        )
        self.assertEqual(report_dict["rejected_anchor_ids"], ["anchor-2000"])
        self.assertEqual(len(report_dict["conflicts"]), 1)
        self.assertEqual(
            report_dict["conflicts"][0]["record_ids"],
            ["anchor-0", "anchor-1000", "anchor-2000"],
        )
        self.assertIn(
            "minimum conflicting record group", report_dict["conflicts"][0]["summary"]
        )
        self.assertTrue(report_dict["evidence_recommendations"])
        self.assertEqual(
            report_dict["scope"]["conflict_detection"],
            "exhaustive toy-data search only",
        )

        record_entries = {
            entry["identifier"]: entry for entry in report_dict["records"]
        }
        self.assertEqual(
            record_entries["record-500"]["feasible_interval"],
            {"start": "600", "end": "600"},
        )
        self.assertEqual(record_entries["record-500"]["feasible_start"], "600")
        self.assertEqual(record_entries["record-500"]["feasible_end"], "600")
        self.assertEqual(
            record_entries["anchor-2000"]["status"], "conflicts_with_model"
        )

    def testToJSON(self):
        """Tests the ToJSON function."""
        report = self._CreateReport()
        json_report = json.loads(report.ToJSON())
        self.assertEqual(json_report["schema"], "dfdatetime.time_calibration.report/v1")

    def testToText(self):
        """Tests the ToText function."""
        report_text = self._CreateReport().ToText()
        self.assertIn("Minimum conflicting record group", report_text)
        self.assertIn("SOURCE_RECORD_INTEGRITY", report_text)
        self.assertIn("toy data", report_text)

    def testBuildCalibrationReport(self):
        """Tests the BuildCalibrationReport function."""
        report = time_calibration.BuildCalibrationReport(
            records=[time_calibration.Record(500, identifier="record-500")],
            anchors=[
                time_calibration.Anchor(0, 100, identifier="anchor-0"),
                time_calibration.Anchor(1000, 1100, identifier="anchor-1000"),
            ],
            new_anchor=time_calibration.Anchor(2000, 2500, identifier="anchor-2000"),
        )
        self.assertEqual(len(report.ToDict()["conflicts"]), 1)


class CompatibilityTest(unittest.TestCase):
    """Tests for compatibility names."""

    def testAliases(self):
        """Tests the module and class aliases."""
        self.assertIs(
            time_calibration.BoundedCalibration,
            time_calibration.BoundedClockCalibration,
        )
        self.assertIs(time_calibration.ClockModel, time_calibration.SourceClockModel)
        self.assertIs(
            clock_calibration.BoundedClockCalibration,
            time_calibration.BoundedClockCalibration,
        )

    def testCalibrateRecords(self):
        """Tests the CalibrateRecords function."""
        intervals = time_calibration.CalibrateRecords(
            records=[time_calibration.Record(500, identifier="record-500")],
            anchors=[
                time_calibration.Anchor(0, 100),
                time_calibration.Anchor(1000, 1100),
            ],
        )
        self.assertEqual(
            intervals["record-500"], time_calibration.TimeInterval(600, 600)
        )


if __name__ == "__main__":
    unittest.main()
