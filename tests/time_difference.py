#!/usr/bin/env python3
"""Tests for the time difference evidence interface."""

import decimal
import fractions
import itertools
import unittest

from dfdatetime import definitions
from dfdatetime import posix_time
from dfdatetime import semantic_time
from dfdatetime import time_difference


def _GetEncodingOffsets(resolution, precision_mode="centered"):
    """Determines the encoding interval offsets for testing.

    Args:
      resolution (fractions.Fraction): encoding resolution in seconds.
      precision_mode (Optional[str]): encoding interval mode.

    Returns:
      tuple[fractions.Fraction, fractions.Fraction]: lower and upper offset.
    """
    if precision_mode == time_difference.PRECISION_MODE_BUCKET:
        return fractions.Fraction(0), resolution
    return -resolution / 2, resolution / 2


def _GetExpectedRange(
    first_timestamp,
    second_timestamp,
    first_resolution,
    second_resolution,
    first_error,
    second_error,
    first_shared_error,
    second_shared_error,
    same_shared_group,
    precision_mode="centered",
):
    """Determines an expected difference range by enumerating corners.

    Args:
      first_timestamp (fractions.Fraction): first reported timestamp.
      second_timestamp (fractions.Fraction): second reported timestamp.
      first_resolution (fractions.Fraction): first encoding resolution.
      second_resolution (fractions.Fraction): second encoding resolution.
      first_error (fractions.Fraction): first independent error bound.
      second_error (fractions.Fraction): second independent error bound.
      first_shared_error (fractions.Fraction): first shared error bound.
      second_shared_error (fractions.Fraction): second shared error bound.
      same_shared_group (bool): True if both values share a clock group.
      precision_mode (Optional[str]): encoding interval mode.

    Returns:
      tuple[fractions.Fraction, fractions.Fraction]: minimum and maximum
          difference.
    """
    first_lower_encoding, first_upper_encoding = _GetEncodingOffsets(
        first_resolution, precision_mode
    )
    second_lower_encoding, second_upper_encoding = _GetEncodingOffsets(
        second_resolution, precision_mode
    )

    first_offsets = [
        first_lower_encoding - first_error,
        first_lower_encoding + first_error,
        first_upper_encoding - first_error,
        first_upper_encoding + first_error,
    ]
    second_offsets = [
        second_lower_encoding - second_error,
        second_lower_encoding + second_error,
        second_upper_encoding - second_error,
        second_upper_encoding + second_error,
    ]

    differences = []
    if same_shared_group:
        for shared_offset in (-first_shared_error, 0, first_shared_error):
            for first_offset in first_offsets:
                for second_offset in second_offsets:
                    first_actual = first_timestamp + first_offset + shared_offset
                    second_actual = second_timestamp + second_offset + shared_offset
                    differences.append(second_actual - first_actual)
    else:
        for first_shared_offset in (-first_shared_error, 0, first_shared_error):
            for second_shared_offset in (-second_shared_error, 0, second_shared_error):
                for first_offset in first_offsets:
                    for second_offset in second_offsets:
                        first_actual = (
                            first_timestamp + first_offset + first_shared_offset
                        )
                        second_actual = (
                            second_timestamp + second_offset + second_shared_offset
                        )
                        differences.append(second_actual - first_actual)

    return min(differences), max(differences)


class SharedClockErrorTest(unittest.TestCase):
    """Tests for the shared clock error group."""

    def testInitialize(self):
        """Tests the __init__ function."""
        shared_error = time_difference.SharedClockError(
            "device", fractions.Fraction(1, 4)
        )
        self.assertEqual(shared_error.identifier, "device")
        self.assertEqual(shared_error.error, fractions.Fraction(1, 4))

        with self.assertRaises(TypeError):
            time_difference.SharedClockError([], fractions.Fraction(1, 4))

        with self.assertRaises(ValueError):
            time_difference.SharedClockError("device", fractions.Fraction(-1, 4))

    def testEquality(self):
        """Tests equality and hashing by group identifier."""
        first = time_difference.SharedClockError("device", fractions.Fraction(1, 4))
        second = time_difference.SharedClockError("device", fractions.Fraction(1, 2))
        third = time_difference.SharedClockError("other", fractions.Fraction(1, 4))

        self.assertEqual(first, second)
        self.assertNotEqual(first, third)
        self.assertEqual(hash(first), hash(second))


class TimeDifferenceValueTest(unittest.TestCase):
    """Tests for time difference values."""

    def testPrecisionResolution(self):
        """Tests that encoding precisions are preserved exactly."""
        value = time_difference.TimeDifferenceValue(
            posix_time.PosixTime(
                timestamp=0, precision=definitions.PRECISION_1_MILLISECOND
            )
        )
        self.assertEqual(value.resolution, fractions.Fraction(1, 1000))
        self.assertEqual(value.encoding_lower_error, fractions.Fraction(-1, 2000))
        self.assertEqual(value.encoding_upper_error, fractions.Fraction(1, 2000))

        value = time_difference.TimeDifferenceValue(
            posix_time.PosixTime(
                timestamp=0, precision=definitions.PRECISION_10_NANOSECONDS
            )
        )
        self.assertEqual(value.resolution, fractions.Fraction(1, 100000000))

        value = time_difference.TimeDifferenceValue(
            posix_time.PosixTime(timestamp=0, precision=definitions.PRECISION_2_SECONDS)
        )
        self.assertEqual(value.resolution, fractions.Fraction(2))

    def testEncodingModes(self):
        """Tests centered and bucket encoding intervals."""
        value = time_difference.TimeDifferenceValue(
            fractions.Fraction(10),
            precision=fractions.Fraction(2),
            precision_mode=time_difference.PRECISION_MODE_CENTERED,
        )
        self.assertEqual(
            value.GetInterval(), (fractions.Fraction(9), fractions.Fraction(11))
        )

        value = time_difference.TimeDifferenceValue(
            fractions.Fraction(10),
            precision=fractions.Fraction(2),
            precision_mode=time_difference.PRECISION_MODE_BUCKET,
        )
        self.assertEqual(
            value.GetInterval(), (fractions.Fraction(10), fractions.Fraction(12))
        )

    def testExplicitEncodingError(self):
        """Tests an explicit encoding error override."""
        value = time_difference.TimeDifferenceValue(
            fractions.Fraction(10),
            precision=definitions.PRECISION_1_SECOND,
            encoding_error=fractions.Fraction(1, 4),
        )
        self.assertEqual(
            value.GetInterval(), (fractions.Fraction(39, 4), fractions.Fraction(41, 4))
        )

    def testSharedErrorWithoutGroup(self):
        """Tests that a shared error without a group behaves independently."""
        value = time_difference.TimeDifferenceValue(
            fractions.Fraction(10), shared_error=fractions.Fraction(1, 3)
        )
        self.assertEqual(value.independent_error, fractions.Fraction(1, 3))
        self.assertIsNone(value.shared_error_group)

    def testUnboundedSharedError(self):
        """Tests an unbounded shared error on a single value."""
        value = time_difference.TimeDifferenceValue(
            fractions.Fraction(10),
            shared_error_group=time_difference.SharedClockError(
                "device", time_difference.UNBOUNDED
            ),
        )
        self.assertTrue(value.is_unbounded)
        self.assertFalse(value.is_locally_unbounded)
        self.assertEqual(value.GetInterval(), (None, None))


class TimeDifferenceRangeTest(unittest.TestCase):
    """Tests for time difference ranges."""

    def testInitialize(self):
        """Tests the __init__ function."""
        difference_range = time_difference.TimeDifferenceRange(
            lower=fractions.Fraction(-1, 2), upper=fractions.Fraction(3, 2)
        )
        self.assertTrue(difference_range.is_finite)
        self.assertEqual(difference_range.width, fractions.Fraction(2))
        self.assertEqual(
            difference_range, (fractions.Fraction(-1, 2), fractions.Fraction(3, 2))
        )
        self.assertIn(fractions.Fraction(0), difference_range)
        self.assertNotIn(fractions.Fraction(2), difference_range)

    def testNonFiniteRanges(self):
        """Tests unknown, not set and unbounded ranges."""
        unknown = time_difference.TimeDifferenceRange(is_unknown=True)
        self.assertFalse(unknown.is_finite)
        self.assertIsNone(unknown.width)

        not_set = time_difference.TimeDifferenceRange(is_not_set=True)
        self.assertFalse(not_set.is_finite)

        unbounded = time_difference.TimeDifferenceRange(is_unbounded=True)
        self.assertTrue(unbounded.is_infinite)
        self.assertIsNone(unbounded.lower)


class TimeDifferenceEvidenceTest(unittest.TestCase):
    """Tests for time difference evidence."""

    def testSameAndDifferentSharedErrorGroups(self):
        """Tests that shared clock error is not counted twice."""
        first = fractions.Fraction(100)
        second = fractions.Fraction(101)

        same_group = time_difference.TimeDifferenceEvidence(
            first,
            second,
            first_shared_error_group=time_difference.SharedClockError(
                "device", fractions.Fraction(1, 2)
            ),
            second_shared_error_group=time_difference.SharedClockError(
                "device", fractions.Fraction(1, 2)
            ),
        )
        self.assertTrue(same_group.shared_error_cancelled)
        self.assertEqual(
            same_group.difference_range, (fractions.Fraction(1), fractions.Fraction(1))
        )
        self.assertEqual(
            same_group.ordering, time_difference.TimeDifferenceOrdering.AFTER
        )

        different_groups = time_difference.TimeDifferenceEvidence(
            first,
            second,
            first_shared_error_group=time_difference.SharedClockError(
                "first-device", fractions.Fraction(1, 2)
            ),
            second_shared_error_group=time_difference.SharedClockError(
                "second-device", fractions.Fraction(1, 2)
            ),
        )
        self.assertFalse(different_groups.shared_error_cancelled)
        self.assertEqual(
            different_groups.difference_range,
            (fractions.Fraction(0), fractions.Fraction(2)),
        )
        self.assertEqual(
            different_groups.ordering,
            time_difference.TimeDifferenceOrdering.INDETERMINATE,
        )
        self.assertEqual(
            different_groups.detailed_ordering,
            time_difference.TimeDifferenceOrdering.NOT_BEFORE,
        )

    def testIndependentErrors(self):
        """Tests independent error propagation with a shared group."""
        evidence = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(10),
            fractions.Fraction(11),
            first_independent_error=fractions.Fraction(1, 4),
            second_independent_error=fractions.Fraction(1, 3),
            shared_error_group="device",
            shared_error=fractions.Fraction(100),
        )
        self.assertEqual(
            evidence.difference_range,
            (fractions.Fraction(5, 12), fractions.Fraction(19, 12)),
        )

    def testNegativeDifferenceAndTouchingBounds(self):
        """Tests negative differences and boundaries that touch zero."""
        negative = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(1),
            fractions.Fraction(0),
            first_precision=1,
            second_precision=1,
        )
        self.assertEqual(
            negative.difference_range, (fractions.Fraction(-2), fractions.Fraction(0))
        )
        self.assertEqual(
            negative.ordering, time_difference.TimeDifferenceOrdering.INDETERMINATE
        )
        self.assertEqual(
            negative.detailed_ordering, time_difference.TimeDifferenceOrdering.NOT_AFTER
        )

        touching = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(0),
            fractions.Fraction(1),
            first_precision=1,
            second_precision=1,
        )
        self.assertEqual(
            touching.difference_range, (fractions.Fraction(0), fractions.Fraction(2))
        )
        self.assertEqual(
            touching.ordering, time_difference.TimeDifferenceOrdering.INDETERMINATE
        )
        self.assertEqual(
            touching.detailed_ordering,
            time_difference.TimeDifferenceOrdering.NOT_BEFORE,
        )

        simultaneous = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(0), fractions.Fraction(0)
        )
        self.assertEqual(
            simultaneous.difference_range,
            (fractions.Fraction(0), fractions.Fraction(0)),
        )
        self.assertEqual(
            simultaneous.ordering, time_difference.TimeDifferenceOrdering.SIMULTANEOUS
        )

        strictly_after = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(0),
            fractions.Fraction(2),
            first_precision=1,
            second_precision=1,
        )
        self.assertEqual(
            strictly_after.difference_range,
            (fractions.Fraction(1), fractions.Fraction(3)),
        )
        self.assertEqual(
            strictly_after.ordering, time_difference.TimeDifferenceOrdering.AFTER
        )

        strictly_before = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(2),
            fractions.Fraction(0),
            first_precision=1,
            second_precision=1,
        )
        self.assertEqual(
            strictly_before.difference_range,
            (fractions.Fraction(-3), fractions.Fraction(-1)),
        )
        self.assertEqual(
            strictly_before.ordering, time_difference.TimeDifferenceOrdering.BEFORE
        )

    def testNeitherFloatNorBinaryDecimalArithmetic(self):
        """Tests that Decimal timestamps are subtracted exactly."""
        evidence = time_difference.TimeDifferenceEvidence(
            decimal.Decimal("0.1"), decimal.Decimal("0.3")
        )
        self.assertIsInstance(evidence.lower_bound, fractions.Fraction)
        self.assertIsInstance(evidence.upper_bound, fractions.Fraction)
        self.assertEqual(
            evidence.difference_range,
            (fractions.Fraction(1, 5), fractions.Fraction(1, 5)),
        )

    def testDifferentPrecisions(self):
        """Tests that different encoding precisions widen the range correctly."""
        evidence = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(0),
            fractions.Fraction(0),
            first_precision=1,
            second_precision=fractions.Fraction(1, 1000),
        )
        self.assertEqual(
            evidence.difference_range,
            (fractions.Fraction(-1001, 2000), fractions.Fraction(1001, 2000)),
        )

    def testUnboundedSharedError(self):
        """Tests unbounded shared errors for same and different groups."""
        same_group = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(10),
            fractions.Fraction(11),
            shared_error_group=time_difference.SharedClockError(
                "device", time_difference.UNBOUNDED
            ),
        )
        self.assertFalse(same_group.is_unbounded)
        self.assertEqual(
            same_group.difference_range, (fractions.Fraction(1), fractions.Fraction(1))
        )

        different_groups = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(10),
            fractions.Fraction(11),
            first_shared_error_group=time_difference.SharedClockError(
                "first", time_difference.UNBOUNDED
            ),
            second_shared_error_group=time_difference.SharedClockError(
                "second", fractions.Fraction(1)
            ),
        )
        self.assertTrue(different_groups.is_unbounded)
        self.assertEqual(
            different_groups.ordering,
            time_difference.TimeDifferenceOrdering.INDETERMINATE,
        )

    def testUnboundedIndependentError(self):
        """Tests an unbounded independent error."""
        evidence = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(10),
            fractions.Fraction(11),
            first_independent_error=time_difference.UNBOUNDED,
            shared_error_group="device",
            shared_error=fractions.Fraction(1),
        )
        self.assertTrue(evidence.is_unbounded)
        self.assertIsNone(evidence.lower_bound)
        self.assertEqual(
            evidence.ordering, time_difference.TimeDifferenceOrdering.INDETERMINATE
        )

    def testWitnesses(self):
        """Tests that witnesses realize both extrema."""
        evidence = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(100),
            fractions.Fraction(101),
            first_independent_error=fractions.Fraction(1, 4),
            second_independent_error=fractions.Fraction(1, 3),
            first_shared_error_group=time_difference.SharedClockError(
                "first-device", fractions.Fraction(1, 2)
            ),
            second_shared_error_group=time_difference.SharedClockError(
                "second-device", fractions.Fraction(1, 3)
            ),
            first_precision=fractions.Fraction(1, 10),
            second_precision=fractions.Fraction(1, 5),
        )

        witnesses = evidence.GetExtremeAssignments()
        for key in ("lower", "upper"):
            witness = witnesses[key]
            first = witness["first"]
            second = witness["second"]
            first_actual = (
                first["reported_timestamp"]
                + first["encoding_offset"]
                + first["independent_offset"]
                + first["shared_clock_offset"]
            )
            second_actual = (
                second["reported_timestamp"]
                + second["encoding_offset"]
                + second["independent_offset"]
                + second["shared_clock_offset"]
            )
            self.assertEqual(first["actual_timestamp"], first_actual)
            self.assertEqual(second["actual_timestamp"], second_actual)
            self.assertEqual(witness["difference"], second_actual - first_actual)

        self.assertEqual(witnesses["lower"]["difference"], evidence.lower_bound)
        self.assertEqual(witnesses["upper"]["difference"], evidence.upper_bound)

    def testOverrideTimeDifferenceValue(self):
        """Tests adding a shared group to pre-built operands."""
        first = time_difference.TimeDifferenceValue(fractions.Fraction(10))
        second = time_difference.TimeDifferenceValue(fractions.Fraction(11))
        evidence = time_difference.TimeDifferenceEvidence(
            first,
            second,
            shared_error_group=time_difference.SharedClockError(
                "device", fractions.Fraction(1, 2)
            ),
        )
        self.assertTrue(evidence.shared_error_cancelled)
        self.assertEqual(
            evidence.difference_range, (fractions.Fraction(1), fractions.Fraction(1))
        )

    def testCopyToDict(self):
        """Tests copying evidence to a dictionary."""
        evidence = time_difference.TimeDifferenceEvidence(
            fractions.Fraction(1, 3), fractions.Fraction(1, 2)
        )
        evidence_dict = evidence.CopyToDict()
        self.assertEqual(evidence_dict["difference_range"]["lower"], "1/6")
        self.assertEqual(evidence_dict["difference_range"]["upper"], "1/6")
        self.assertEqual(evidence_dict["ordering"], "after")

    def testAliasesAndHelperFunctions(self):
        """Tests aliases and helper functions."""
        evidence = time_difference.GetTimeDifferenceEvidence(
            fractions.Fraction(1), fractions.Fraction(2)
        )
        self.assertIsInstance(evidence, time_difference.TimeDifferenceEvidence)

        evidence = time_difference.CalculateTimeDifference(
            fractions.Fraction(1), fractions.Fraction(2)
        )
        self.assertIsInstance(evidence, time_difference.TimeDifferenceEvidence)

        self.assertIs(
            time_difference.TimeDifference, time_difference.TimeDifferenceEvidence
        )
        self.assertEqual(
            evidence.difference, (fractions.Fraction(1), fractions.Fraction(1))
        )
        self.assertEqual(evidence.ordering, "after")

    def testDateTimeValuesInterface(self):
        """Tests the DateTimeValues interface methods."""
        first = posix_time.PosixTime(
            timestamp=10, precision=definitions.PRECISION_1_SECOND
        )
        second = posix_time.PosixTime(
            timestamp=11, precision=definitions.PRECISION_1_SECOND
        )

        evidence = first.GetTimeDifference(second)
        self.assertIsInstance(evidence, time_difference.TimeDifferenceEvidence)
        self.assertEqual(
            evidence.difference_range, (fractions.Fraction(0), fractions.Fraction(2))
        )

        evidence = first.GetTimeDifferenceEvidence(second)
        self.assertIsInstance(evidence, time_difference.TimeDifferenceEvidence)


class SemanticTimeDifferenceTest(unittest.TestCase):
    """Tests for semantic time propagation."""

    def testUnknown(self):
        """Tests an unknown timestamp."""
        evidence = time_difference.TimeDifferenceEvidence(
            posix_time.PosixTime(), posix_time.PosixTime(timestamp=0)
        )
        self.assertTrue(evidence.is_unknown)
        self.assertIsNone(evidence.lower_bound)
        self.assertEqual(
            evidence.ordering, time_difference.TimeDifferenceOrdering.UNKNOWN
        )

    def testInvalidAndOtherSemanticTimes(self):
        """Tests invalid and unclassified semantic times."""
        evidence = time_difference.TimeDifferenceEvidence(
            semantic_time.InvalidTime(), semantic_time.InvalidTime()
        )
        self.assertTrue(evidence.is_unknown)

        evidence = time_difference.TimeDifferenceEvidence(
            semantic_time.SemanticTime("Yesterday"), posix_time.PosixTime(timestamp=0)
        )
        self.assertTrue(evidence.is_unknown)

    def testNotSet(self):
        """Tests a not set timestamp."""
        evidence = time_difference.TimeDifferenceEvidence(
            semantic_time.NotSet(), posix_time.PosixTime(timestamp=0)
        )
        self.assertTrue(evidence.is_not_set)
        self.assertIsNone(evidence.lower_bound)
        self.assertEqual(
            evidence.ordering, time_difference.TimeDifferenceOrdering.NOT_SET
        )

        evidence = time_difference.TimeDifferenceEvidence(
            semantic_time.SemanticTime("Not set"),
            posix_time.PosixTime(timestamp=0),
        )
        self.assertTrue(evidence.is_not_set)

    def testNever(self):
        """Tests never semantics."""
        finite = posix_time.PosixTime(timestamp=0)

        evidence = time_difference.TimeDifferenceEvidence(semantic_time.Never(), finite)
        self.assertTrue(evidence.difference_range.is_infinite)
        self.assertEqual(evidence.difference_range.infinite_direction, -1)
        self.assertEqual(
            evidence.ordering, time_difference.TimeDifferenceOrdering.BEFORE
        )

        evidence = time_difference.TimeDifferenceEvidence(finite, semantic_time.Never())
        self.assertEqual(evidence.difference_range.infinite_direction, 1)
        self.assertEqual(
            evidence.ordering, time_difference.TimeDifferenceOrdering.AFTER
        )

        evidence = time_difference.TimeDifferenceEvidence(
            semantic_time.Never(), semantic_time.Never()
        )
        self.assertEqual(
            evidence.difference_range, (fractions.Fraction(0), fractions.Fraction(0))
        )
        self.assertEqual(
            evidence.ordering, time_difference.TimeDifferenceOrdering.SIMULTANEOUS
        )


class ExhaustiveTimeDifferenceTest(unittest.TestCase):
    """Exhaustive small-domain tests with exact rational values."""

    def _CheckCase(
        self,
        first_timestamp,
        second_timestamp,
        first_resolution,
        second_resolution,
        first_error,
        second_error,
        shared_error,
        same_shared_group,
        precision_mode,
    ):
        """Checks a single exhaustive case.

        Args:
          first_timestamp (fractions.Fraction): first reported timestamp.
          second_timestamp (fractions.Fraction): second reported timestamp.
          first_resolution (fractions.Fraction): first encoding resolution.
          second_resolution (fractions.Fraction): second encoding resolution.
          first_error (fractions.Fraction): first independent error bound.
          second_error (fractions.Fraction): second independent error bound.
          shared_error (fractions.Fraction): shared error bound.
          same_shared_group (bool): True if both values share a clock group.
          precision_mode (str): encoding interval mode.
        """
        first_group = time_difference.SharedClockError("first", shared_error)
        second_group = time_difference.SharedClockError("second", shared_error)
        if same_shared_group:
            second_group = time_difference.SharedClockError("first", shared_error)

        first_value = time_difference.TimeDifferenceValue(
            first_timestamp,
            independent_error=first_error,
            shared_error_group=first_group,
            precision=first_resolution,
            precision_mode=precision_mode,
        )
        second_value = time_difference.TimeDifferenceValue(
            second_timestamp,
            independent_error=second_error,
            shared_error_group=second_group,
            precision=second_resolution,
            precision_mode=precision_mode,
        )
        evidence = time_difference.TimeDifferenceEvidence(first_value, second_value)

        expected_lower, expected_upper = _GetExpectedRange(
            first_timestamp,
            second_timestamp,
            first_resolution,
            second_resolution,
            first_error,
            second_error,
            shared_error,
            shared_error,
            same_shared_group,
            precision_mode,
        )

        self.assertEqual(evidence.difference_range, (expected_lower, expected_upper))
        self.assertEqual(evidence.lower_bound, expected_lower)
        self.assertEqual(evidence.upper_bound, expected_upper)
        self.assertEqual(evidence.witnesses["lower"]["difference"], expected_lower)
        self.assertEqual(evidence.witnesses["upper"]["difference"], expected_upper)
        self.assertEqual(evidence.shared_error_cancelled, same_shared_group)

        if same_shared_group:
            self.assertEqual(
                evidence.witnesses["lower"]["first"]["shared_clock_offset"], 0
            )
            self.assertEqual(
                evidence.witnesses["lower"]["second"]["shared_clock_offset"], 0
            )

    def testSameAndDifferentSharedGroups(self):
        """Tests same and different shared groups over a small rational domain."""
        timestamps = [fractions.Fraction(-2), fractions.Fraction(-1), 0, 1, 2]
        resolutions = [
            fractions.Fraction(1, 2),
            fractions.Fraction(1),
            fractions.Fraction(2),
        ]
        independent_errors = [0, fractions.Fraction(1, 4), fractions.Fraction(1, 2)]
        shared_errors = [0, fractions.Fraction(1, 3), fractions.Fraction(1)]

        for (
            first_timestamp,
            second_timestamp,
            first_resolution,
            second_resolution,
            first_error,
            second_error,
            shared_error,
            same_shared_group,
            precision_mode,
        ) in itertools.product(
            timestamps,
            timestamps,
            resolutions,
            resolutions,
            independent_errors,
            independent_errors,
            shared_errors,
            (True, False),
            (
                time_difference.PRECISION_MODE_CENTERED,
                time_difference.PRECISION_MODE_BUCKET,
            ),
        ):
            self._CheckCase(
                first_timestamp,
                second_timestamp,
                first_resolution,
                second_resolution,
                first_error,
                second_error,
                shared_error,
                same_shared_group,
                precision_mode,
            )


if __name__ == "__main__":
    unittest.main()
