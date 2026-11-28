"""Bounded calibration of exported time records.

This module provides a small, explicit interface for reasoning about a series of
source clock readings that are calibrated using a limited number of independently
observed anchors.  The clock model is affine and bounded:

    true_time = offset + rate * source_time

where ``rate`` and ``offset`` are intervals rather than point estimates.  Anchors
tighten those intervals.  Each source reading is then reported as a closed interval
of feasible true times.

Conflict detection deliberately uses exhaustive search and is intended for toy or
small teaching data sets only.  A hard record limit prevents it from being used as
the primary analysis path for a production timeline.
"""

import datetime
import decimal
import itertools
import json

_FEASIBILITY_TOLERANCE = decimal.Decimal("1e-12")

_DEFAULT_MAX_CONFLICT_RECORDS = 12

_DEFAULT_OFFSET_LIMIT = decimal.Decimal("1e18")


class CalibrationError(Exception):
    """Base error for bounded clock calibration."""


class ConflictSearchLimitError(CalibrationError):
    """Raised when conflict detection is attempted on too many records."""


def _ToDecimal(value, name="value"):
    """Converts a value to a decimal.

    Args:
      value (int|float|str|datetime.datetime|decimal.Decimal|DateTimeValues): value
          to convert.
      name (Optional[str]): name of the value used in error messages.

    Returns:
      decimal.Decimal: converted value.

    Raises:
      ValueError: if the value cannot be converted.
    """
    if isinstance(value, decimal.Decimal):
        return value

    if isinstance(value, bool):
        raise ValueError(f"Invalid {name:s}: {value!r}")

    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.timezone.utc)
        return decimal.Decimal(str(value.timestamp()))

    normalized_timestamp_getter = getattr(value, "_GetNormalizedTimestamp", None)
    if normalized_timestamp_getter is not None:
        normalized_timestamp = normalized_timestamp_getter()
        if normalized_timestamp is None:
            raise ValueError(f"Invalid {name:s}: date time value has no timestamp")
        return _ToDecimal(normalized_timestamp, name=name)

    try:
        return decimal.Decimal(str(value))
    except (decimal.InvalidOperation, TypeError, ValueError) as exception:
        raise ValueError(f"Invalid {name:s}: {value!r}") from exception


def _ToISO8601(value):
    """Converts a POSIX timestamp to an ISO 8601 string.

    Args:
      value (decimal.Decimal): timestamp in seconds since January 1, 1970 UTC.

    Returns:
      str: ISO 8601 date and time string, or None if the value cannot be converted.
    """
    try:
        date_time = datetime.datetime.fromtimestamp(
            float(value), tz=datetime.timezone.utc
        )
    except (OverflowError, OSError, ValueError):
        return None

    return date_time.isoformat()


class TimeInterval:
    """Closed interval of feasible time values.

    Attributes:
      end (decimal.Decimal): latest feasible time value.
      start (decimal.Decimal): earliest feasible time value.
    """

    def __init__(self, start, end):
        """Initializes a time interval.

        Args:
          start (int|float|str|decimal.Decimal): earliest feasible time value.
          end (int|float|str|decimal.Decimal): latest feasible time value.

        Raises:
          ValueError: if the interval is invalid.
        """
        start = _ToDecimal(start, name="start")
        end = _ToDecimal(end, name="end")
        if end < start:
            raise ValueError(f"Invalid interval: end {end!s} before start {start!s}")

        self.end = end
        self.start = start

    def __bool__(self):
        """Determines if the interval is non-empty.

        Returns:
          bool: True if the interval contains at least one time value.
        """
        return self.end >= self.start

    def __contains__(self, value):
        """Determines if a value is contained in the interval.

        Args:
          value (int|float|str|decimal.Decimal): value to check.

        Returns:
          bool: True if the value is contained in the interval.
        """
        return self.Contains(value)

    def __eq__(self, other):
        """Determines if the interval is equal to another interval.

        Args:
          other (object): interval to compare against.

        Returns:
          bool: True if the intervals are equal.
        """
        if not isinstance(other, TimeInterval):
            return False

        return self.start == other.start and self.end == other.end

    def __hash__(self):
        """Calculates a hash of the interval.

        Returns:
          int: hash of the interval.
        """
        return hash((self.start, self.end))

    def __getitem__(self, index):
        """Retrieves an interval boundary by index.

        Args:
          index (int): index 0 for the start and 1 for the end.

        Returns:
          decimal.Decimal: interval boundary.
        """
        return (self.start, self.end)[index]

    def __iter__(self):
        """Iterates over the interval boundaries.

        Yields:
          decimal.Decimal: start and end of the interval.
        """
        yield self.start
        yield self.end

    def __len__(self):
        """Returns the number of boundaries in the interval.

        Returns:
          int: number of boundaries, which is 2.
        """
        return 2

    def __repr__(self):
        """Returns a string representation of the interval.

        Returns:
          str: string representation of the interval.
        """
        return f"TimeInterval(start={self.start!s}, end={self.end!s})"

    @property
    def duration(self):
        """decimal.Decimal: duration of the interval in seconds."""
        return self.end - self.start

    @property
    def earliest(self):
        """decimal.Decimal: earliest feasible time value."""
        return self.start

    @property
    def latest(self):
        """decimal.Decimal: latest feasible time value."""
        return self.end

    @property
    def lower_bound(self):
        """decimal.Decimal: lower bound of the interval."""
        return self.start

    @property
    def lower(self):
        """decimal.Decimal: lower bound of the interval."""
        return self.start

    @property
    def upper_bound(self):
        """decimal.Decimal: upper bound of the interval."""
        return self.end

    @property
    def upper(self):
        """decimal.Decimal: upper bound of the interval."""
        return self.end

    def Contains(self, value, uncertainty=0):
        """Determines if a value is contained in the interval.

        Args:
          value (int|float|str|decimal.Decimal): value to check.
          uncertainty (Optional[int|float|str|decimal.Decimal]): additional
              symmetric uncertainty around the value.

        Returns:
          bool: True if the value, widened by the uncertainty, overlaps the
              interval.
        """
        value = _ToDecimal(value, name="value")
        uncertainty = _ToDecimal(uncertainty, name="uncertainty")
        if uncertainty < 0:
            raise ValueError(f"Invalid uncertainty: {uncertainty!s}")

        return self.start <= value + uncertainty and value - uncertainty <= self.end

    def Intersection(self, other):
        """Calculates the intersection with another interval.

        Args:
          other (TimeInterval): interval to intersect with.

        Returns:
          TimeInterval: intersection or None if the intervals do not overlap.
        """
        if not isinstance(other, TimeInterval):
            raise ValueError("Other not an instance of TimeInterval")

        start = max(self.start, other.start)
        end = min(self.end, other.end)
        if end < start:
            return None

        return TimeInterval(start, end)

    def Intersects(self, other):
        """Determines if the interval overlaps another interval.

        Args:
          other (TimeInterval): interval to compare against.

        Returns:
          bool: True if the intervals overlap.
        """
        return self.Intersection(other) is not None

    def ToDict(self):
        """Converts the interval to a JSON-serializable dictionary.

        Returns:
          dict[str, str]: dictionary representation of the interval.
        """
        return {"start": str(self.start), "end": str(self.end)}

    def ToTuple(self):
        """Converts the interval to a tuple.

        Returns:
          tuple[decimal.Decimal, decimal.Decimal]: start and end of the interval.
        """
        return (self.start, self.end)

    def Widen(self, amount):
        """Widens the interval symmetrically.

        Args:
          amount (int|float|str|decimal.Decimal): amount to widen by.

        Returns:
          TimeInterval: widened interval.

        Raises:
          ValueError: if the amount is negative.
        """
        amount = _ToDecimal(amount, name="amount")
        if amount < 0:
            raise ValueError(f"Invalid amount: {amount!s}")

        return TimeInterval(self.start - amount, self.end + amount)


class Record:
    """Source clock record exported by a continuity tool.

    Attributes:
      identifier (str): record identifier or None if not set.
      is_anchor (bool): True if the record has an independently observed time.
      metadata (dict): additional record metadata.
      source_time (decimal.Decimal): source clock reading.
      source_uncertainty (decimal.Decimal): symmetric uncertainty in the source
          clock reading.
      true_time (decimal.Decimal): independently observed true time or None if
          not available.
      uncertainty (decimal.Decimal): symmetric uncertainty around the true time.
    """

    def __init__(
        self,
        source_time,
        identifier=None,
        uncertainty=0,
        source_uncertainty=0,
        true_time=None,
        is_anchor=None,
        metadata=None,
    ):
        """Initializes a source clock record.

        Args:
          source_time (int|float|str|decimal.Decimal): source clock reading.
          identifier (Optional[str]): record identifier.
          uncertainty (Optional[int|float|str|decimal.Decimal]): symmetric
              uncertainty around the true time.
          source_uncertainty (Optional[int|float|str|decimal.Decimal]): symmetric
              uncertainty in the source clock reading.
          true_time (Optional[int|float|str|decimal.Decimal]): independently
              observed true time.
          is_anchor (Optional[bool]): True if the record is an anchor. If not set,
              a record with a true time is treated as an anchor.
          metadata (Optional[dict]): additional record metadata.

        Raises:
          ValueError: if a value is invalid.
        """
        self.identifier = str(identifier) if identifier is not None else None
        self.metadata = dict(metadata or {})
        self.source_time = _ToDecimal(source_time, name="source_time")
        self.source_uncertainty = _ToDecimal(
            source_uncertainty, name="source_uncertainty"
        )
        self.true_time = (
            None if true_time is None else _ToDecimal(true_time, name="true_time")
        )
        self.uncertainty = _ToDecimal(uncertainty, name="uncertainty")

        if self.source_uncertainty < 0:
            raise ValueError(f"Invalid source uncertainty: {self.source_uncertainty!s}")
        if self.uncertainty < 0:
            raise ValueError(f"Invalid uncertainty: {self.uncertainty!s}")

        if is_anchor is None:
            is_anchor = self.true_time is not None
        self.is_anchor = bool(is_anchor)

        if self.is_anchor and self.true_time is None:
            raise ValueError("Anchor record requires a true time")

    def __repr__(self):
        """Returns a string representation of the record.

        Returns:
          str: string representation of the record.
        """
        return (
            f"Record(identifier={self.identifier!r}, "
            f"source_time={self.source_time!s}, true_time={self.true_time!s})"
        )

    def GetTrueTimeInterval(self):
        """Retrieves the independently observed true time interval.

        Returns:
          TimeInterval: true time interval or None if no true time is set.
        """
        if self.true_time is None:
            return None

        return TimeInterval(
            self.true_time - self.uncertainty, self.true_time + self.uncertainty
        )

    def ToDict(self):
        """Converts the record to a JSON-serializable dictionary.

        Returns:
          dict: dictionary representation of the record.
        """
        result = {
            "identifier": self.identifier,
            "is_anchor": self.is_anchor,
            "source_time": str(self.source_time),
            "source_uncertainty": str(self.source_uncertainty),
            "uncertainty": str(self.uncertainty),
        }
        if self.true_time is not None:
            result["true_time"] = str(self.true_time)
        return result


class Anchor(Record):
    """Independently observed source clock anchor."""

    def __init__(
        self,
        source_time,
        true_time,
        uncertainty=0,
        identifier=None,
        source_uncertainty=0,
        metadata=None,
    ):
        """Initializes an anchor.

        Args:
          source_time (int|float|str|decimal.Decimal): source clock reading.
          true_time (int|float|str|decimal.Decimal): independently observed true
              time at the source clock reading.
          uncertainty (Optional[int|float|str|decimal.Decimal]): symmetric
              uncertainty around the true time.
          identifier (Optional[str]): anchor identifier.
          source_uncertainty (Optional[int|float|str|decimal.Decimal]): symmetric
              uncertainty in the source clock reading.
          metadata (Optional[dict]): additional anchor metadata.
        """
        super().__init__(
            source_time,
            identifier=identifier,
            uncertainty=uncertainty,
            source_uncertainty=source_uncertainty,
            true_time=true_time,
            is_anchor=True,
            metadata=metadata,
        )


def _CoerceRecord(value, default_anchor=False):
    """Coerces a value to a record.

    Args:
      value (Record|dict|tuple|list|int|float|str|decimal.Decimal): value to
          coerce.
      default_anchor (Optional[bool]): True if a tuple or dictionary without an
          explicit anchor flag should be treated as an anchor.

    Returns:
      Record: record.

    Raises:
      ValueError: if the value cannot be coerced.
    """
    if isinstance(value, Record):
        return value

    if isinstance(value, dict):
        identifier = value.get("identifier", value.get("id", value.get("name")))
        source_time = value.get(
            "source_time",
            value.get(
                "source",
                value.get("timestamp", value.get("clock_time", value.get("raw_time"))),
            ),
        )
        if source_time is None:
            raise ValueError("Record dictionary requires a source time")

        true_time = value.get(
            "true_time",
            value.get(
                "true",
                value.get(
                    "anchor_time",
                    value.get("reference_time", value.get("observed_time")),
                ),
            ),
        )
        uncertainty = value.get(
            "uncertainty", value.get("tolerance", value.get("accuracy", 0))
        )
        source_uncertainty = value.get(
            "source_uncertainty", value.get("source_tolerance", 0)
        )
        is_anchor = value.get("is_anchor")
        if is_anchor is None:
            is_anchor = true_time is not None or default_anchor

        metadata = value.get("metadata")

        if is_anchor:
            if true_time is None:
                raise ValueError("Anchor dictionary requires a true time")
            return Anchor(
                source_time,
                true_time,
                uncertainty=uncertainty,
                identifier=identifier,
                source_uncertainty=source_uncertainty,
                metadata=metadata,
            )

        return Record(
            source_time,
            identifier=identifier,
            uncertainty=uncertainty,
            source_uncertainty=source_uncertainty,
            true_time=true_time,
            is_anchor=False,
            metadata=metadata,
        )

    if isinstance(value, (tuple, list)):
        if not value:
            raise ValueError("Empty record tuple")

        if len(value) >= 2 and default_anchor:
            return Anchor(
                value[0],
                value[1],
                uncertainty=value[2] if len(value) > 2 else 0,
                identifier=value[3] if len(value) > 3 else None,
            )

        return Record(value[0])

    try:
        return Record(value)
    except ValueError as exception:
        raise ValueError(f"Invalid record: {value!r}") from exception


class SourceClockModel:
    """Bounded affine source clock model.

    The model is: ``true_time = offset + rate * source_time``.  Both parameters
    are bounded.  Additional linear constraints can be supplied, as is done for
    anchors.

    Attributes:
      offset_max (decimal.Decimal): maximum offset.
      offset_min (decimal.Decimal): minimum offset.
      rate_max (decimal.Decimal): maximum rate.
      rate_min (decimal.Decimal): minimum rate.
    """

    def __init__(
        self, rate=1, rate_bounds=None, offset=0, offset_bounds=None, constraints=None
    ):
        """Initializes a bounded source clock model.

        Args:
          rate (Optional[int|float|str|decimal.Decimal]): nominal rate.
          rate_bounds (Optional[tuple]): minimum and maximum rate. If not set the
              rate is fixed to the nominal value.
          offset (Optional[int|float|str|decimal.Decimal]): nominal offset.
          offset_bounds (Optional[tuple]): minimum and maximum offset. If not set
              the offset is fixed to the nominal value.
          constraints (Optional[tuple]): additional constraints as tuples of
              (rate coefficient, offset coefficient, upper bound).

        Raises:
          ValueError: if the model is invalid.
        """
        rate = _ToDecimal(rate, name="rate")
        offset = _ToDecimal(offset, name="offset")

        if rate_bounds is None:
            rate_bounds = (rate, rate)
        if offset_bounds is None:
            offset_bounds = (offset, offset)

        self.rate_min = _ToDecimal(rate_bounds[0], name="rate_min")
        self.rate_max = _ToDecimal(rate_bounds[1], name="rate_max")
        self.offset_min = _ToDecimal(offset_bounds[0], name="offset_min")
        self.offset_max = _ToDecimal(offset_bounds[1], name="offset_max")

        if self.rate_max < self.rate_min:
            raise ValueError("Invalid rate bounds")
        if self.offset_max < self.offset_min:
            raise ValueError("Invalid offset bounds")

        self._constraints = []
        for constraint in constraints or ():
            if len(constraint) != 3:
                raise ValueError("Invalid clock model constraint")
            self._constraints.append(
                tuple(_ToDecimal(item, name="constraint") for item in constraint)
            )

    def __repr__(self):
        """Returns a string representation of the model.

        Returns:
          str: string representation of the model.
        """
        return (
            f"SourceClockModel(rate_bounds=({self.rate_min!s}, {self.rate_max!s}), "
            f"offset_bounds=({self.offset_min!s}, {self.offset_max!s}))"
        )

    @classmethod
    def FromBounds(cls, rate_bounds, offset_bounds):
        """Creates a model from explicit parameter bounds.

        Args:
          rate_bounds (tuple): minimum and maximum rate.
          offset_bounds (tuple): minimum and maximum offset.

        Returns:
          SourceClockModel: clock model.
        """
        return cls(rate_bounds=rate_bounds, offset_bounds=offset_bounds)

    @classmethod
    def FromTolerances(cls, rate=1, rate_tolerance=0, offset=0, offset_tolerance=0):
        """Creates a model from symmetric parameter tolerances.

        Args:
          rate (Optional[int|float|str|decimal.Decimal]): nominal rate.
          rate_tolerance (Optional[int|float|str|decimal.Decimal]): symmetric
              tolerance around the nominal rate.
          offset (Optional[int|float|str|decimal.Decimal]): nominal offset.
          offset_tolerance (Optional[int|float|str|decimal.Decimal]): symmetric
              tolerance around the nominal offset.

        Returns:
          SourceClockModel: clock model.

        Raises:
          ValueError: if a tolerance is negative.
        """
        rate = _ToDecimal(rate, name="rate")
        offset = _ToDecimal(offset, name="offset")
        rate_tolerance = _ToDecimal(rate_tolerance, name="rate_tolerance")
        offset_tolerance = _ToDecimal(offset_tolerance, name="offset_tolerance")

        if rate_tolerance < 0:
            raise ValueError("Invalid rate tolerance")
        if offset_tolerance < 0:
            raise ValueError("Invalid offset tolerance")

        return cls(
            rate_bounds=(
                rate - rate_tolerance,
                rate + rate_tolerance,
            ),
            offset_bounds=(
                offset - offset_tolerance,
                offset + offset_tolerance,
            ),
        )

    @classmethod
    def FromPartsPerMillion(cls, rate=1, ppm=0, offset=0, offset_tolerance=0):
        """Creates a model from a parts-per-million rate tolerance.

        Args:
          rate (Optional[int|float|str|decimal.Decimal]): nominal rate.
          ppm (Optional[int|float|str|decimal.Decimal]): symmetric rate tolerance
              in parts per million of the nominal rate.
          offset (Optional[int|float|str|decimal.Decimal]): nominal offset.
          offset_tolerance (Optional[int|float|str|decimal.Decimal]): symmetric
              tolerance around the nominal offset.

        Returns:
          SourceClockModel: clock model.
        """
        rate = _ToDecimal(rate, name="rate")
        ppm = _ToDecimal(ppm, name="ppm")
        if ppm < 0:
            raise ValueError("Invalid ppm")

        return cls.FromTolerances(
            rate=rate,
            rate_tolerance=abs(rate) * ppm / decimal.Decimal(1000000),
            offset=offset,
            offset_tolerance=offset_tolerance,
        )

    def _GetBoxConstraints(self):
        """Retrieves the parameter box as linear constraints.

        Returns:
          list[tuple]: constraints as (rate coefficient, offset coefficient,
              upper bound).
        """
        return [
            (decimal.Decimal(1), decimal.Decimal(0), self.rate_max),
            (decimal.Decimal(-1), decimal.Decimal(0), -self.rate_min),
            (decimal.Decimal(0), decimal.Decimal(1), self.offset_max),
            (decimal.Decimal(0), decimal.Decimal(-1), -self.offset_min),
        ]

    def _GetConstraints(self, anchors=None):
        """Retrieves all linear constraints of the model.

        Args:
          anchors (Optional[iterable[Anchor]]): anchors to add as constraints.

        Returns:
          list[tuple]: constraints as (rate coefficient, offset coefficient,
              upper bound).
        """
        constraints = self._GetBoxConstraints()
        constraints.extend(self._constraints)

        for anchor in anchors or ():
            lower = anchor.true_time - anchor.uncertainty
            upper = anchor.true_time + anchor.uncertainty
            source_uncertainty = getattr(anchor, "source_uncertainty", 0)
            rate_uncertainty = max(abs(self.rate_min), abs(self.rate_max)) * (
                source_uncertainty
            )
            upper += rate_uncertainty
            lower -= rate_uncertainty
            constraints.append((anchor.source_time, decimal.Decimal(1), upper))
            constraints.append((-anchor.source_time, decimal.Decimal(-1), -lower))

        return constraints

    @staticmethod
    def _IsFeasibleVertex(rate, offset, constraints):
        """Determines if a parameter pair satisfies all constraints.

        Args:
          rate (decimal.Decimal): rate parameter.
          offset (decimal.Decimal): offset parameter.
          constraints (list[tuple]): linear constraints.

        Returns:
          bool: True if the parameter pair is feasible.
        """
        for rate_coefficient, offset_coefficient, upper_bound in constraints:
            value = rate_coefficient * rate + offset_coefficient * offset
            tolerance = _FEASIBILITY_TOLERANCE * max(
                decimal.Decimal(1), abs(value), abs(upper_bound)
            )
            if value > upper_bound + tolerance:
                return False

        return True

    def _GetVertices(self, constraints):
        """Calculates the vertices of the feasible parameter region.

        Args:
          constraints (list[tuple]): linear constraints.

        Returns:
          list[tuple]: feasible vertices as (rate, offset) pairs. An empty list
              means the constraints are inconsistent.
        """
        candidates = []

        for rate in (self.rate_min, self.rate_max):
            for offset in (self.offset_min, self.offset_max):
                candidates.append((rate, offset))

        number_of_constraints = len(constraints)
        for first_index in range(number_of_constraints):
            first_rate, first_offset, first_upper = constraints[first_index]
            for second_index in range(first_index + 1, number_of_constraints):
                second_rate, second_offset, second_upper = constraints[second_index]

                determinant = first_rate * second_offset - second_rate * first_offset
                if determinant == 0:
                    continue

                rate = (
                    first_upper * second_offset - second_upper * first_offset
                ) / determinant
                offset = (
                    first_rate * second_upper - second_rate * first_upper
                ) / determinant
                candidates.append((rate, offset))

        vertices = {
            (rate, offset)
            for rate, offset in candidates
            if self._IsFeasibleVertex(rate, offset, constraints)
        }
        return list(vertices)

    def GetFeasibleInterval(
        self, source_time, uncertainty=0, source_uncertainty=0, anchors=None
    ):
        """Calculates the feasible true time interval for a source reading.

        Args:
          source_time (Record|int|float|str|decimal.Decimal): source clock reading
              or source record.
          uncertainty (Optional[int|float|str|decimal.Decimal]): additional
              symmetric uncertainty in the true time.
          source_uncertainty (Optional[int|float|str|decimal.Decimal]): symmetric
              uncertainty in the source reading.
          anchors (Optional[iterable[Anchor]]): additional anchors to constrain the
              model.

        Returns:
          TimeInterval: feasible true time interval or None if the model is
              inconsistent.
        """
        if isinstance(source_time, Record):
            record = source_time
            source_time = record.source_time
            if not uncertainty:
                uncertainty = record.uncertainty
            if not source_uncertainty:
                source_uncertainty = record.source_uncertainty

        source_time = _ToDecimal(source_time, name="source_time")
        uncertainty = _ToDecimal(uncertainty, name="uncertainty")
        source_uncertainty = _ToDecimal(source_uncertainty, name="source_uncertainty")
        if uncertainty < 0:
            raise ValueError(f"Invalid uncertainty: {uncertainty!s}")
        if source_uncertainty < 0:
            raise ValueError(f"Invalid source uncertainty: {source_uncertainty!s}")

        constraints = self._GetConstraints(anchors=anchors)
        vertices = self._GetVertices(constraints)
        if not vertices:
            return None

        values = []
        for candidate_source in (
            source_time - source_uncertainty,
            source_time + source_uncertainty,
        ):
            for rate, offset in vertices:
                values.append(offset + rate * candidate_source)

        return TimeInterval(min(values) - uncertainty, max(values) + uncertainty)

    def GetFeasibleRange(self, rate_coefficient, offset_coefficient):
        """Calculates the range of a linear parameter combination.

        Args:
          rate_coefficient (int|float|str|decimal.Decimal): coefficient of rate.
          offset_coefficient (int|float|str|decimal.Decimal): coefficient of
              offset.

        Returns:
          TimeInterval: feasible range or None if the model is inconsistent.
        """
        rate_coefficient = _ToDecimal(rate_coefficient, name="rate_coefficient")
        offset_coefficient = _ToDecimal(offset_coefficient, name="offset_coefficient")

        constraints = self._GetConstraints()
        vertices = self._GetVertices(constraints)
        if not vertices:
            return None

        values = [
            rate_coefficient * rate + offset_coefficient * offset
            for rate, offset in vertices
        ]
        return TimeInterval(min(values), max(values))

    def GetOffsetInterval(self):
        """Calculates the feasible offset interval.

        Returns:
          TimeInterval: feasible offset interval or None if the model is
              inconsistent.
        """
        return self.GetFeasibleRange(0, 1)

    def GetRateInterval(self):
        """Calculates the feasible rate interval.

        Returns:
          TimeInterval: feasible rate interval or None if the model is
              inconsistent.
        """
        return self.GetFeasibleRange(1, 0)

    def IsFeasible(self, anchors=None):
        """Determines if the model constraints are consistent.

        Args:
          anchors (Optional[iterable[Anchor]]): additional anchors to constrain the
              model.

        Returns:
          bool: True if at least one parameter pair satisfies the constraints.
        """
        constraints = self._GetConstraints(anchors=anchors)
        return bool(self._GetVertices(constraints))

    def GetInterval(self, source_time, uncertainty=0, source_uncertainty=0):
        """Alias for GetFeasibleInterval without additional anchor constraints.

        Args:
          source_time (Record|int|float|str|decimal.Decimal): source clock reading
              or source record.
          uncertainty (Optional[int|float|str|decimal.Decimal]): additional
              symmetric uncertainty in the true time.
          source_uncertainty (Optional[int|float|str|decimal.Decimal]): symmetric
              uncertainty in the source reading.

        Returns:
          TimeInterval: feasible true time interval or None if the model is
              inconsistent.
        """
        return self.GetFeasibleInterval(
            source_time,
            uncertainty=uncertainty,
            source_uncertainty=source_uncertainty,
        )

    def ToDict(self):
        """Converts the model to a JSON-serializable dictionary.

        Returns:
          dict: dictionary representation of the model.
        """
        rate_interval = self.GetRateInterval()
        offset_interval = self.GetOffsetInterval()
        return {
            "formula": "true_time = offset + rate * source_time",
            "rate_bounds": None if rate_interval is None else rate_interval.ToDict(),
            "offset_bounds": (
                None if offset_interval is None else offset_interval.ToDict()
            ),
            "is_feasible": rate_interval is not None,
        }

    def WithAnchors(self, anchors):
        """Creates a model constrained by additional anchors.

        Args:
          anchors (iterable[Anchor]): anchors to add.

        Returns:
          SourceClockModel: constrained model.
        """
        constraints = list(self._constraints)
        for anchor in anchors or ():
            lower = anchor.true_time - anchor.uncertainty
            upper = anchor.true_time + anchor.uncertainty
            source_uncertainty = getattr(anchor, "source_uncertainty", 0)
            rate_uncertainty = max(abs(self.rate_min), abs(self.rate_max)) * (
                source_uncertainty
            )
            upper += rate_uncertainty
            lower -= rate_uncertainty
            constraints.append((anchor.source_time, decimal.Decimal(1), upper))
            constraints.append((-anchor.source_time, decimal.Decimal(-1), -lower))

        return SourceClockModel(
            rate_bounds=(self.rate_min, self.rate_max),
            offset_bounds=(self.offset_min, self.offset_max),
            constraints=constraints,
        )


class EvidenceRecommendation:
    """Typed recommendation for additional time evidence.

    Attributes:
      description (str): human-readable description of the evidence needed.
      evidence_type (str): stable evidence category identifier.
      record_ids (tuple[str]): identifiers of records related to the evidence.
    """

    def __init__(self, evidence_type, description, record_ids=None):
        """Initializes an evidence recommendation.

        Args:
          evidence_type (str): stable evidence category identifier.
          description (str): human-readable description of the evidence needed.
          record_ids (Optional[iterable[str]]): identifiers of related records.
        """
        self.evidence_type = evidence_type
        self.description = description
        self.record_ids = tuple(record_ids or ())

    def __repr__(self):
        """Returns a string representation of the recommendation.

        Returns:
          str: string representation of the recommendation.
        """
        return f"EvidenceRecommendation({self.evidence_type!r})"

    def ToDict(self):
        """Converts the recommendation to a JSON-serializable dictionary.

        Returns:
          dict: dictionary representation of the recommendation.
        """
        return {
            "evidence_type": self.evidence_type,
            "record_ids": list(self.record_ids),
            "description": self.description,
        }


class ConflictResult:
    """Result of a minimum conflict record group search.

    Attributes:
      alternatives (tuple[tuple[Record]]): other minimum-size conflicting groups.
      direction (str): whether the new anchor is earlier, later or otherwise
          inconsistent with the model.
      gap (decimal.Decimal): distance from the new anchor observation to the
          accepted model interval.
      has_conflict (bool): True if the new anchor conflicts with the model.
      new_anchor (Anchor): new anchor being evaluated.
      predicted_interval (TimeInterval): interval predicted before adding the new
          anchor.
      record_group (tuple[Record]): first minimum-size conflicting record group.
      recommendations (tuple[EvidenceRecommendation]): evidence recommendations.
    """

    def __init__(
        self,
        new_anchor,
        has_conflict,
        predicted_interval=None,
        record_group=None,
        alternatives=None,
        direction="none",
        gap=0,
        recommendations=None,
    ):
        """Initializes a conflict result.

        Args:
          new_anchor (Anchor): new anchor being evaluated.
          has_conflict (bool): True if the new anchor conflicts with the model.
          predicted_interval (Optional[TimeInterval]): interval predicted before
              adding the new anchor.
          record_group (Optional[iterable[Record]]): first minimum-size
              conflicting record group.
          alternatives (Optional[iterable[iterable[Record]]]): other
              minimum-size conflicting groups.
          direction (Optional[str]): direction of the conflict.
          gap (Optional[int|float|str|decimal.Decimal]): distance from the new
              anchor observation to the predicted interval.
          recommendations (Optional[iterable[EvidenceRecommendation]]): evidence
              recommendations.
        """
        self.alternatives = tuple(tuple(group) for group in alternatives or ())
        self.direction = direction
        self.gap = _ToDecimal(gap, name="gap")
        self.has_conflict = bool(has_conflict)
        self.new_anchor = new_anchor
        self.predicted_interval = predicted_interval
        self.record_group = tuple(record_group or ())
        self.recommendations = tuple(recommendations or ())

    def __bool__(self):
        """Determines if a conflict was found.

        Returns:
          bool: True if the new anchor conflicts with the model.
        """
        return self.has_conflict

    def __getitem__(self, index):
        """Retrieves a conflicting record by index.

        Args:
          index (int): index into the minimum conflicting record group.

        Returns:
          Record: conflicting record.
        """
        return self.record_group[index]

    def __iter__(self):
        """Iterates over the minimum conflicting record group.

        Yields:
          Record: conflicting record.
        """
        yield from self.record_group

    def __len__(self):
        """Returns the number of records in the minimum conflict group.

        Returns:
          int: number of records in the minimum conflict group.
        """
        return len(self.record_group)

    def __repr__(self):
        """Returns a string representation of the result.

        Returns:
          str: string representation of the result.
        """
        return (
            f"ConflictResult(has_conflict={self.has_conflict}, "
            f"record_group={[record.identifier for record in self.record_group]!r})"
        )

    @property
    def records(self):
        """tuple[Record]: minimum conflicting record group."""
        return self.record_group

    @property
    def record_ids(self):
        """tuple[str]: identifiers of the minimum conflicting record group."""
        return tuple(record.identifier for record in self.record_group)

    def ToDict(self):
        """Converts the result to a JSON-serializable dictionary.

        Returns:
          dict: dictionary representation of the result.
        """

        def _RecordGroupToDict(group):
            """Converts a record group to a dictionary.

            Args:
              group (tuple[Record]): record group.

            Returns:
              list[dict]: list of record dictionaries.
            """
            return [
                {
                    "identifier": record.identifier,
                    "role": (
                        "new_anchor"
                        if record is self.new_anchor
                        else ("anchor" if record.is_anchor else "record")
                    ),
                    "source_time": str(record.source_time),
                    "true_time": str(record.true_time),
                    "uncertainty": str(record.uncertainty),
                }
                for record in group
            ]

        group_ids = [record.identifier for record in self.record_group]
        predicted_text = (
            "none"
            if self.predicted_interval is None
            else (
                f"[{self.predicted_interval.start!s}, "
                f"{self.predicted_interval.end!s}]"
            )
        )
        result = {
            "has_conflict": self.has_conflict,
            "new_anchor": self.new_anchor.ToDict(),
            "predicted_interval": (
                None
                if self.predicted_interval is None
                else self.predicted_interval.ToDict()
            ),
            "direction": self.direction,
            "gap": str(self.gap),
            "summary": (
                "No conflict"
                if not self.has_conflict
                else (
                    f"New anchor {self.new_anchor.identifier or '<unnamed>'} "
                    f"is {self.direction} than the prior model interval "
                    f"{predicted_text} by {self.gap!s} seconds; minimum "
                    f"conflicting record group: "
                    f"{', '.join(identifier or '<unnamed>' for identifier in group_ids)}"
                )
            ),
            "record_group": _RecordGroupToDict(self.record_group),
            "record_ids": group_ids,
            "alternatives": [_RecordGroupToDict(group) for group in self.alternatives],
            "alternative_record_ids": [
                [record.identifier for record in group] for group in self.alternatives
            ],
            "recommendations": [
                recommendation.ToDict() for recommendation in self.recommendations
            ],
        }
        return result


class AnchorEvaluation:
    """Result of evaluating a new anchor.

    Attributes:
      accepted (bool): True if the anchor was accepted into the calibration.
      anchor (Anchor): anchor that was evaluated.
      conflict (ConflictResult): conflict result or None if accepted.
      predicted_interval (TimeInterval): interval predicted before adding the
          anchor.
    """

    def __init__(self, anchor, accepted, predicted_interval=None, conflict=None):
        """Initializes an anchor evaluation.

        Args:
          anchor (Anchor): anchor that was evaluated.
          accepted (bool): True if the anchor was accepted.
          predicted_interval (Optional[TimeInterval]): interval predicted before
              adding the anchor.
          conflict (Optional[ConflictResult]): conflict result if rejected.
        """
        self.accepted = bool(accepted)
        self.anchor = anchor
        self.conflict = conflict
        self.predicted_interval = predicted_interval

    def __bool__(self):
        """Determines if the anchor was accepted.

        Returns:
          bool: True if the anchor was accepted.
        """
        return self.accepted

    @property
    def is_accepted(self):
        """bool: True if the anchor was accepted."""
        return self.accepted

    def __repr__(self):
        """Returns a string representation of the evaluation.

        Returns:
          str: string representation of the evaluation.
        """
        return (
            f"AnchorEvaluation(anchor={self.anchor.identifier!r}, "
            f"accepted={self.accepted})"
        )

    def ToDict(self):
        """Converts the evaluation to a JSON-serializable dictionary.

        Returns:
          dict: dictionary representation of the evaluation.
        """
        return {
            "accepted": self.accepted,
            "anchor": self.anchor.ToDict(),
            "predicted_interval": (
                None
                if self.predicted_interval is None
                else self.predicted_interval.ToDict()
            ),
            "conflict": None if self.conflict is None else self.conflict.ToDict(),
        }


class BoundedClockCalibration:
    """Bounded calibration of source clock records using anchors.

    Attributes:
      anchors (tuple[Anchor]): accepted anchors.
      conflicts (tuple[ConflictResult]): conflicts found while adding anchors.
      records (tuple[Record]): source clock records, excluding anchors.
      rejected_anchors (tuple[Anchor]): anchors rejected as conflicting.
    """

    def __init__(
        self,
        clock_model=None,
        records=None,
        anchors=None,
        max_conflict_records=_DEFAULT_MAX_CONFLICT_RECORDS,
    ):
        """Initializes a bounded clock calibration.

        Args:
          clock_model (Optional[SourceClockModel]): prior source clock model. If
              not set a broad positive-rate model is used.
          records (Optional[iterable]): source clock records.
          anchors (Optional[iterable]): independently observed anchors.
          max_conflict_records (Optional[int]): maximum number of records on which
              exact conflict detection is allowed. This keeps conflict detection
              scoped to toy data.

        Raises:
          ValueError: if an argument is invalid.
        """
        if clock_model is not None and not isinstance(clock_model, SourceClockModel):
            if records is None:
                records = clock_model
                clock_model = None
            else:
                anchors = records
                records = clock_model
                clock_model = None

        if clock_model is None:
            clock_model = SourceClockModel.FromBounds(
                rate_bounds=(0, 2),
                offset_bounds=(-_DEFAULT_OFFSET_LIMIT, _DEFAULT_OFFSET_LIMIT),
            )
        elif not isinstance(clock_model, SourceClockModel):
            raise ValueError("clock_model not an instance of SourceClockModel")

        if max_conflict_records < 1:
            raise ValueError("Invalid max_conflict_records")

        self._clock_model = clock_model
        self._max_conflict_records = int(max_conflict_records)
        self._records = []
        self._anchors = []
        self._rejected_anchors = []
        self._conflicts = []

        for record in records or ():
            self.AddRecord(record)
        for anchor in anchors or ():
            self.AddAnchor(anchor)

    @property
    def anchors(self):
        """tuple[Anchor]: accepted anchors."""
        return tuple(self._anchors)

    @property
    def clock_model(self):
        """SourceClockModel: prior source clock model."""
        return self._clock_model

    @property
    def conflicts(self):
        """tuple[ConflictResult]: conflicts found while adding anchors."""
        return tuple(self._conflicts)

    @property
    def max_conflict_records(self):
        """int: maximum number of records allowed for conflict detection."""
        return self._max_conflict_records

    @property
    def records(self):
        """tuple[Record]: source clock records, excluding anchors."""
        return tuple(self._records)

    @property
    def rejected_anchors(self):
        """tuple[Anchor]: anchors rejected as conflicting."""
        return tuple(self._rejected_anchors)

    def AddAnchor(self, anchor):
        """Evaluates and adds an anchor if it is compatible with the model.

        Args:
          anchor (Anchor|dict|tuple): anchor to add.

        Returns:
          AnchorEvaluation: evaluation of the anchor. A rejected anchor is not
              added to the accepted anchors but its conflict is retained.
        """
        anchor = _CoerceRecord(anchor, default_anchor=True)
        if not anchor.is_anchor or anchor.true_time is None:
            raise ValueError("Anchor requires a true time")

        current_model = self.GetCalibratedModel()
        predicted_interval = current_model.GetFeasibleInterval(anchor.source_time)
        candidate_model = current_model.WithAnchors([anchor])

        if candidate_model.IsFeasible():
            self._anchors.append(anchor)
            return AnchorEvaluation(anchor, True, predicted_interval=predicted_interval)

        conflict = self.FindMinimalConflictGroup(anchor)
        self._rejected_anchors.append(anchor)
        self._conflicts.append(conflict)
        return AnchorEvaluation(
            anchor, False, predicted_interval=predicted_interval, conflict=conflict
        )

    def AddRecord(self, record):
        """Adds a source clock record.

        Args:
          record (Record|dict|tuple|int|float|str|decimal.Decimal): record to add.

        Returns:
          Record|AnchorEvaluation: added record, or anchor evaluation if the record
              is an anchor.
        """
        record = _CoerceRecord(record)
        if record.is_anchor:
            return self.AddAnchor(record)

        self._records.append(record)
        return record

    def AddRecords(self, records):
        """Adds multiple source clock records.

        Args:
          records (iterable): records to add.

        Returns:
          list: added records or anchor evaluations.
        """
        return [self.AddRecord(record) for record in records or ()]

    def EvaluateAnchor(self, anchor):
        """Evaluates an anchor without adding it.

        Args:
          anchor (Anchor|dict|tuple): anchor to evaluate.

        Returns:
          AnchorEvaluation: evaluation of the anchor.
        """
        anchor = _CoerceRecord(anchor, default_anchor=True)
        if not anchor.is_anchor or anchor.true_time is None:
            raise ValueError("Anchor requires a true time")

        current_model = self.GetCalibratedModel()
        predicted_interval = current_model.GetFeasibleInterval(anchor.source_time)
        candidate_model = current_model.WithAnchors([anchor])
        if candidate_model.IsFeasible():
            return AnchorEvaluation(anchor, True, predicted_interval=predicted_interval)

        conflict = self.FindMinimalConflictGroup(anchor)
        return AnchorEvaluation(
            anchor, False, predicted_interval=predicted_interval, conflict=conflict
        )

    def FindMinimalConflictGroup(self, new_anchor, records=None):
        """Finds a minimum-size record group that conflicts with an anchor.

        The search uses the prior clock model and subsets of the supplied records.
        It is exhaustive and is therefore limited to small toy data sets.

        Args:
          new_anchor (Anchor|dict|tuple): anchor to test.
          records (Optional[iterable]): records to consider. If not set accepted
              anchors are used.

        Returns:
          ConflictResult: conflict result. If the new anchor is compatible the
              result has no conflict and an empty record group.

        Raises:
          ConflictSearchLimitError: if the number of records exceeds the
              configured toy-data limit.
        """
        new_anchor = _CoerceRecord(new_anchor, default_anchor=True)
        if not new_anchor.is_anchor or new_anchor.true_time is None:
            raise ValueError("Anchor requires a true time")

        current_model = self.GetCalibratedModel()
        predicted_interval = current_model.GetFeasibleInterval(new_anchor.source_time)

        if current_model.WithAnchors([new_anchor]).IsFeasible():
            return ConflictResult(
                new_anchor,
                False,
                predicted_interval=predicted_interval,
                gap=0,
                direction="none",
            )

        if records is None:
            candidate_records = list(self._anchors)
            candidate_records.extend(
                record for record in self._records if record.true_time is not None
            )
        else:
            candidate_records = [
                _CoerceRecord(record, default_anchor=True) for record in records
            ]

        candidate_records = [
            record
            for record in candidate_records
            if record is not new_anchor and record.true_time is not None
        ]

        if len(candidate_records) > self._max_conflict_records:
            raise ConflictSearchLimitError(
                "Conflict detection is limited to "
                f"{self._max_conflict_records:d} records; got "
                f"{len(candidate_records):d}. Use toy data only."
            )

        record_groups = []
        for group_size in range(len(candidate_records) + 1):
            for group in itertools.combinations(candidate_records, group_size):
                model = self._clock_model.WithAnchors(list(group) + [new_anchor])
                if not model.IsFeasible():
                    record_groups.append(tuple(group) + (new_anchor,))

            if record_groups:
                break

        if not record_groups:
            record_groups.append(tuple(candidate_records) + (new_anchor,))

        record_group = record_groups[0]
        alternatives = tuple(record_groups[1:])
        direction, gap = self._GetConflictDirection(predicted_interval, new_anchor)
        recommendations = self._CreateEvidenceRecommendations(
            new_anchor, record_group, gap, direction
        )

        return ConflictResult(
            new_anchor,
            True,
            predicted_interval=predicted_interval,
            record_group=record_group,
            alternatives=alternatives,
            direction=direction,
            gap=gap,
            recommendations=recommendations,
        )

    def FindConflictGroup(self, new_anchor, records=None):
        """Alias for FindMinimalConflictGroup."""
        return self.FindMinimalConflictGroup(new_anchor, records=records)

    def FindMinimalConflictRecords(self, new_anchor, records=None):
        """Alias for FindMinimalConflictGroup."""
        return self.FindMinimalConflictGroup(new_anchor, records=records)

    @staticmethod
    def _GetConflictDirection(predicted_interval, new_anchor):
        """Determines the direction and size of a conflict.

        Args:
          predicted_interval (TimeInterval): interval predicted before adding the
              new anchor.
          new_anchor (Anchor): new anchor.

        Returns:
          tuple[str, decimal.Decimal]: direction and gap.
        """
        if predicted_interval is None:
            return "model_infeasible", decimal.Decimal(0)

        observed_lower = new_anchor.true_time - new_anchor.uncertainty
        observed_upper = new_anchor.true_time + new_anchor.uncertainty
        if observed_lower > predicted_interval.end:
            return "later", observed_lower - predicted_interval.end
        if observed_upper < predicted_interval.start:
            return "earlier", predicted_interval.start - observed_upper
        return "inconsistent", decimal.Decimal(0)

    def _CreateEvidenceRecommendations(self, new_anchor, record_group, gap, direction):
        """Creates evidence recommendations for a conflict.

        Args:
          new_anchor (Anchor): new anchor.
          record_group (tuple[Record]): conflicting record group.
          gap (decimal.Decimal): distance to the predicted interval.
          direction (str): direction of the conflict.

        Returns:
          tuple[EvidenceRecommendation]: evidence recommendations.
        """
        group_ids = [record.identifier or "<unnamed>" for record in record_group]
        old_records = [record for record in record_group if record is not new_anchor]
        old_ids = [record.identifier or "<unnamed>" for record in old_records]

        recommendations = [
            EvidenceRecommendation(
                "ANCHOR_PROVENANCE",
                "Verify the source, epoch, time zone, and chain of custody for "
                f"anchor(s) {', '.join(group_ids)}. A mis-associated anchor is "
                "the most direct explanation of a bounded-model conflict.",
                group_ids,
            ),
            EvidenceRecommendation(
                "ANCHOR_PRECISION",
                "Provide a traceable uncertainty statement for the new anchor "
                f"{new_anchor.identifier or '<unnamed>'}; the current allowance is "
                f"+/-{new_anchor.uncertainty!s} seconds and the observed gap is "
                f"{gap!s} seconds.",
                [new_anchor.identifier or "<unnamed>"],
            ),
        ]

        if old_records:
            source_values = [record.source_time for record in old_records]
            source_values.append(new_anchor.source_time)
            lower = min(source_values)
            upper = max(source_values)
            recommendations.append(
                EvidenceRecommendation(
                    "ADDITIONAL_BRACKETING_ANCHOR",
                    "Obtain an independent anchor with source reading between "
                    f"{lower!s} and {upper!s}, preferably near the midpoint, so the "
                    "rate and offset can be separated without extrapolation.",
                    old_ids,
                )
            )

        if len(old_records) >= 2 or direction in ("earlier", "later"):
            recommendations.append(
                EvidenceRecommendation(
                    "CLOCK_DRIFT_SPECIFICATION",
                    "Supply oscillator specifications, temperature or uptime logs, "
                    "or vendor drift bounds to justify or tighten the source clock "
                    "rate interval.",
                    old_ids,
                )
            )

        if self._records:
            nearest = sorted(
                self._records,
                key=lambda record: abs(record.source_time - new_anchor.source_time),
            )[:3]
            nearest_ids = [record.identifier or "<unnamed>" for record in nearest]
            recommendations.append(
                EvidenceRecommendation(
                    "SOURCE_RECORD_INTEGRITY",
                    "Preserve and verify the exported continuity records nearest the "
                    "new anchor, including the tool version and export settings, to "
                    "rule out parsing, rounding, or ordering errors.",
                    nearest_ids,
                )
            )

        return tuple(recommendations)

    def GetCalibratedModel(self):
        """Retrieves the clock model constrained by accepted anchors.

        Returns:
          SourceClockModel: calibrated clock model.
        """
        return self._clock_model.WithAnchors(self._anchors)

    def Calibrate(self):
        """Calculates and returns the calibrated clock model.

        Returns:
          SourceClockModel: calibrated clock model.
        """
        return self.GetCalibratedModel()

    def GetFeasibleInterval(self, record, uncertainty=None, source_uncertainty=None):
        """Calculates the feasible true time interval for a record.

        Args:
          record (Record|int|float|str|decimal.Decimal): record or source reading.
          uncertainty (Optional[int|float|str|decimal.Decimal]): overrides the
              record true-time uncertainty if set.
          source_uncertainty (Optional[int|float|str|decimal.Decimal]): overrides
              the record source uncertainty if set.

        Returns:
          TimeInterval: feasible true time interval or None if the model is
              inconsistent.
        """
        if isinstance(record, Record):
            if uncertainty is None:
                uncertainty = record.uncertainty
            if source_uncertainty is None:
                source_uncertainty = record.source_uncertainty
            record = record.source_time

        return self.GetCalibratedModel().GetFeasibleInterval(
            record,
            uncertainty=uncertainty or 0,
            source_uncertainty=source_uncertainty or 0,
        )

    def GetFeasibleIntervals(self, records=None, include_anchors=False):
        """Calculates feasible true time intervals for records.

        Args:
          records (Optional[iterable]): records to use. If not set the source clock
              records are used.
          include_anchors (Optional[bool]): True to also include accepted anchors.

        Returns:
          dict[str, TimeInterval]: feasible intervals keyed by record identifier.
              Intervals are None if the calibrated model is inconsistent.
        """
        if records is None:
            selected_records = list(self._records)
            if include_anchors:
                selected_records.extend(self._anchors)
        else:
            selected_records = [_CoerceRecord(record) for record in records]

        model = self.GetCalibratedModel()
        intervals = {}
        for index, record in enumerate(selected_records):
            identifier = record.identifier or f"record-{index:d}"
            if identifier in intervals:
                suffix = 2
                while f"{identifier:s}#{suffix:d}" in intervals:
                    suffix += 1
                identifier = f"{identifier:s}#{suffix:d}"

            intervals[identifier] = model.GetFeasibleInterval(record)

        return intervals

    def GetIntervals(self, records=None, include_anchors=False):
        """Alias for GetFeasibleIntervals."""
        return self.GetFeasibleIntervals(
            records=records, include_anchors=include_anchors
        )

    def CreateReport(self, records=None, include_iso8601=True):
        """Creates a calibration report.

        Args:
          records (Optional[iterable]): records to include. If not set the source
              clock records are used.
          include_iso8601 (Optional[bool]): True to include ISO 8601 renderings of
              feasible interval boundaries.

        Returns:
          CalibrationReport: calibration report.
        """
        return CalibrationReport(self, records=records, include_iso8601=include_iso8601)


class CalibrationReport:
    """Human- and machine-readable bounded calibration report."""

    def __init__(self, calibration, records=None, include_iso8601=True):
        """Initializes a calibration report.

        Args:
          calibration (BoundedClockCalibration): calibration to report on.
          records (Optional[iterable]): records to include. If not set the source
              clock records are used.
          include_iso8601 (Optional[bool]): True to include ISO 8601 renderings of
              feasible interval boundaries.

        Raises:
          ValueError: if calibration is invalid.
        """
        if not isinstance(calibration, BoundedClockCalibration):
            raise ValueError("calibration not an instance of BoundedClockCalibration")

        self._calibration = calibration
        self._include_iso8601 = bool(include_iso8601)
        if records is None:
            self._records = list(calibration.records)
        else:
            self._records = [_CoerceRecord(record) for record in records]

    def _GetRecordEntries(self):
        """Retrieves per-record report entries.

        Returns:
          list[dict]: per-record report entries.
        """
        model = self._calibration.GetCalibratedModel()
        entries = []

        all_records = list(self._records)
        all_records.extend(self._calibration.anchors)
        all_records.extend(self._calibration.rejected_anchors)

        for index, record in enumerate(all_records):
            identifier = record.identifier or f"record-{index:d}"
            model_interval = model.GetFeasibleInterval(
                record.source_time, source_uncertainty=record.source_uncertainty
            )
            if record in self._calibration.anchors:
                feasible_interval = model_interval
            else:
                feasible_interval = model.GetFeasibleInterval(record)

            status = "feasible"
            if model_interval is None:
                status = "model_infeasible"
            elif record.true_time is not None and not model_interval.Contains(
                record.true_time, record.uncertainty
            ):
                status = "conflicts_with_model"

            entry = {
                "identifier": identifier,
                "role": (
                    "anchor"
                    if record in self._calibration.anchors
                    else (
                        "rejected_anchor"
                        if record in self._calibration.rejected_anchors
                        else "record"
                    )
                ),
                "source_time": str(record.source_time),
                "source_uncertainty": str(record.source_uncertainty),
                "uncertainty": str(record.uncertainty),
                "status": status,
                "feasible_interval": (
                    None if feasible_interval is None else feasible_interval.ToDict()
                ),
                "model_interval": (
                    None if model_interval is None else model_interval.ToDict()
                ),
            }
            if feasible_interval is not None:
                entry["feasible_start"] = str(feasible_interval.start)
                entry["feasible_end"] = str(feasible_interval.end)
            if record.true_time is not None:
                entry["true_time"] = str(record.true_time)

            if self._include_iso8601 and feasible_interval is not None:
                entry["feasible_start_iso8601"] = _ToISO8601(feasible_interval.start)
                entry["feasible_end_iso8601"] = _ToISO8601(feasible_interval.end)

            entries.append(entry)

        return entries

    def ToDict(self):
        """Converts the report to a JSON-serializable dictionary.

        Returns:
          dict: dictionary representation of the report.
        """
        model = self._calibration.GetCalibratedModel()
        conflicts = self._calibration.conflicts

        recommendations = []
        seen_recommendations = set()
        for conflict in conflicts:
            for recommendation in conflict.recommendations:
                key = (recommendation.evidence_type, recommendation.description)
                if key not in seen_recommendations:
                    seen_recommendations.add(key)
                    recommendations.append(recommendation.ToDict())

        report = {
            "schema": "dfdatetime.time_calibration.report/v1",
            "assumptions": [
                "true_time = offset + rate * source_time",
                "offset and rate are bounded intervals",
                "anchor uncertainties are closed intervals",
                "record feasible intervals are closed and include source and "
                "true-time uncertainty",
                "ISO 8601 renderings assume true time is expressed as seconds "
                "since January 1, 1970 UTC",
            ],
            "clock_model": model.ToDict(),
            "records": self._GetRecordEntries(),
            "accepted_anchor_ids": [
                anchor.identifier or "<unnamed>" for anchor in self._calibration.anchors
            ],
            "rejected_anchor_ids": [
                anchor.identifier or "<unnamed>"
                for anchor in self._calibration.rejected_anchors
            ],
            "conflicts": [conflict.ToDict() for conflict in conflicts],
            "evidence_recommendations": recommendations,
            "scope": {
                "conflict_detection": "exhaustive toy-data search only",
                "max_conflict_records": self._calibration.max_conflict_records,
                "warning": "This report states feasible intervals under explicit "
                "model assumptions; it is not a finding of fact.",
            },
        }
        return report

    def ToJSON(self, indent=2):
        """Converts the report to JSON.

        Args:
          indent (Optional[int]): JSON indentation level.

        Returns:
          str: JSON representation of the report.
        """
        return json.dumps(
            self.ToDict(), ensure_ascii=False, indent=indent, sort_keys=True
        )

    def ToText(self):
        """Converts the report to a human-readable text report.

        Returns:
          str: text representation of the report.
        """
        report = self.ToDict()
        model = report["clock_model"]
        lines = [
            "dfDateTime bounded clock calibration report",
            "============================================",
            "",
            "Model: true_time = offset + rate * source_time",
        ]

        rate_bounds = model["rate_bounds"]
        offset_bounds = model["offset_bounds"]
        if rate_bounds is None or offset_bounds is None:
            lines.append("Model status: inconsistent")
        else:
            lines.append(
                f"Rate interval: [{rate_bounds['start']}, {rate_bounds['end']}]"
            )
            lines.append(
                f"Offset interval: [{offset_bounds['start']}, {offset_bounds['end']}]"
            )

        lines.extend(
            [
                "",
                f"Accepted anchors: {len(report['accepted_anchor_ids'])}",
                f"Rejected anchors: {len(report['rejected_anchor_ids'])}",
                "",
                "Records and feasible true time intervals",
                "-----------------------------------------",
            ]
        )

        for entry in report["records"]:
            interval = entry["feasible_interval"]
            if interval is None:
                interval_text = "none (model inconsistent)"
            else:
                interval_text = f"[{interval['start']}, {interval['end']}]"

            lines.append(
                f"{entry['identifier']} ({entry['role']}): source "
                f"{entry['source_time']} -> {interval_text}; {entry['status']}"
            )

        if not report["records"]:
            lines.append("(no records selected)")

        lines.extend(["", "Conflicts", "---------"])
        if not report["conflicts"]:
            lines.append("(none)")
        else:
            for conflict in report["conflicts"]:
                new_anchor = conflict["new_anchor"]
                predicted = conflict["predicted_interval"]
                predicted_text = (
                    "none"
                    if predicted is None
                    else f"[{predicted['start']}, {predicted['end']}]"
                )
                group_ids = [
                    record["identifier"] for record in conflict["record_group"]
                ]
                lines.append(
                    f"New anchor {new_anchor['identifier']} observed "
                    f"{new_anchor['true_time']} +/- {new_anchor['uncertainty']} "
                    f"at source {new_anchor['source_time']}."
                )
                lines.append(f"  Prior model predicted: {predicted_text}")
                lines.append(
                    f"  Direction: {conflict['direction']}; gap: "
                    f"{conflict['gap']} seconds"
                )
                lines.append(
                    "  Minimum conflicting record group: " + ", ".join(group_ids)
                )
                if conflict["alternatives"]:
                    alternative_text = "; ".join(
                        ", ".join(record["identifier"] for record in group)
                        for group in conflict["alternatives"]
                    )
                    lines.append(f"  Alternative minimum groups: {alternative_text}")

        lines.extend(["", "Evidence to consider", "--------------------"])
        if not report["evidence_recommendations"]:
            lines.append("(none)")
        else:
            for recommendation in report["evidence_recommendations"]:
                targets = ", ".join(recommendation["record_ids"])
                target_text = f" [{targets}]" if targets else ""
                lines.append(
                    f"- ({recommendation['evidence_type']}){target_text} "
                    f"{recommendation['description']}"
                )

        lines.extend(
            [
                "",
                "Scope",
                "-----",
                "Conflict detection uses exhaustive search and is limited to toy "
                f"data sets of at most {report['scope']['max_conflict_records']} "
                "records.",
                report["scope"]["warning"],
            ]
        )

        return "\n".join(lines)

    def Write(self, path, as_json=False):
        """Writes the report to a file.

        Args:
          path (str): path of the file to write.
          as_json (Optional[bool]): True to write JSON instead of text.
        """
        content = self.ToJSON() if as_json else self.ToText()
        with open(path, "w", encoding="utf-8") as file_object:
            file_object.write(content)


def CalibrateRecords(
    records,
    anchors,
    clock_model=None,
    include_anchors=False,
    max_conflict_records=_DEFAULT_MAX_CONFLICT_RECORDS,
):
    """Calibrates records and returns their feasible true time intervals.

    Args:
      records (iterable): source clock records.
      anchors (iterable): independently observed anchors.
      clock_model (Optional[SourceClockModel]): prior source clock model.
      include_anchors (Optional[bool]): True to also return anchor intervals.
      max_conflict_records (Optional[int]): toy-data conflict search limit.

    Returns:
      dict[str, TimeInterval]: feasible intervals keyed by record identifier.
    """
    calibration = BoundedClockCalibration(
        clock_model=clock_model,
        records=records,
        anchors=anchors,
        max_conflict_records=max_conflict_records,
    )
    return calibration.GetFeasibleIntervals(include_anchors=include_anchors)


def BuildCalibrationReport(
    records,
    anchors,
    clock_model=None,
    new_anchor=None,
    include_iso8601=True,
    max_conflict_records=_DEFAULT_MAX_CONFLICT_RECORDS,
):
    """Builds a calibration report for records and anchors.

    Args:
      records (iterable): source clock records.
      anchors (iterable): independently observed anchors.
      clock_model (Optional[SourceClockModel]): prior source clock model.
      new_anchor (Optional[Anchor|dict|tuple]): anchor to evaluate after the
          initial calibration.
      include_iso8601 (Optional[bool]): True to include ISO 8601 renderings.
      max_conflict_records (Optional[int]): toy-data conflict search limit.

    Returns:
      CalibrationReport: calibration report.
    """
    calibration = BoundedClockCalibration(
        clock_model=clock_model,
        records=records,
        anchors=anchors,
        max_conflict_records=max_conflict_records,
    )
    if new_anchor is not None:
        calibration.AddAnchor(new_anchor)

    return calibration.CreateReport(include_iso8601=include_iso8601)


# Compatibility aliases for callers using shorter names.
BoundedCalibration = BoundedClockCalibration
ClockCalibration = BoundedClockCalibration
ClockModel = SourceClockModel
CreateReport = BuildCalibrationReport
FeasibleInterval = TimeInterval
MinimumConflictResult = ConflictResult


__all__ = [
    "Anchor",
    "AnchorEvaluation",
    "BoundedCalibration",
    "BoundedClockCalibration",
    "BuildCalibrationReport",
    "CalibrateRecords",
    "CalibrationError",
    "CalibrationReport",
    "ClockCalibration",
    "ClockModel",
    "ConflictResult",
    "ConflictSearchLimitError",
    "CreateReport",
    "EvidenceRecommendation",
    "FeasibleInterval",
    "MinimumConflictResult",
    "Record",
    "SourceClockModel",
    "TimeInterval",
]
