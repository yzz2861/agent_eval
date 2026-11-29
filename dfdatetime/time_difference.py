"""Time difference evidence with exact rational uncertainty propagation.

The evidence interface combines three properties of a date and time value:

* the encoding precision, which describes the quantization of the stored value;
* an independent error bound, which is specific to the value; and
* an optional shared clock error group, which describes a bias that is common
  to values of the same device or clock.

All arithmetic is performed with :class:`fractions.Fraction` values. Decimal
timestamps are converted exactly and are never converted to ``float`` before
subtraction.
"""

import decimal
import enum
import fractions
import math

from dfdatetime import definitions
from dfdatetime import interface
from dfdatetime import semantic_time


class _Unbounded:
    """Sentinel for an unbounded error or difference."""

    __slots__ = ()

    def __repr__(self):
        """Returns a string representation.

        Returns:
          str: string representation.
        """
        return "UNBOUNDED"


UNBOUNDED = _Unbounded()
"""Sentinel that represents an unbounded error or difference."""

UNBOUNDED_ERROR = UNBOUNDED
"""Alias of UNBOUNDED for use as an error bound."""


PRECISION_MODE_CENTERED = "centered"
PRECISION_MODE_BUCKET = "bucket"


class TimeDifferenceOrdering(str, enum.Enum):
    """Ordering conclusion for the difference between two date time values.

    The ordering describes the second value relative to the first value, where
    the difference is defined as ``second - first``.
    """

    AFTER = "after"
    BEFORE = "before"
    INDETERMINATE = "indeterminate"
    NOT_AFTER = "not_after"
    NOT_BEFORE = "not_before"
    NOT_SET = "not_set"
    SIMULTANEOUS = "simultaneous"
    UNKNOWN = "unknown"

    def __str__(self):
        """Returns the ordering value.

        Returns:
          str: ordering value.
        """
        return self.value


_PRECISION_RESOLUTIONS = {
    definitions.PRECISION_1_DAY: fractions.Fraction(definitions.SECONDS_PER_DAY),
    definitions.PRECISION_1_HOUR: fractions.Fraction(60 * 60),
    definitions.PRECISION_1_MINUTE: fractions.Fraction(60),
    definitions.PRECISION_1_SECOND: fractions.Fraction(1),
    definitions.PRECISION_2_SECONDS: fractions.Fraction(2),
    # Note that PRECISION_10_NANOSECONDS has the string value "10s" in
    # definitions. The interface _REMAINDER_MULTIPLIER uses it as 10
    # nanoseconds, so the evidence interface follows that existing semantics.
    definitions.PRECISION_10_NANOSECONDS: fractions.Fraction(
        1, definitions.NANOSECONDS_PER_SECOND // 10
    ),
    definitions.PRECISION_100_MILLISECONDS: fractions.Fraction(
        1, definitions.MILLISECONDS_PER_SECOND // 100
    ),
    definitions.PRECISION_10_MILLISECONDS: fractions.Fraction(
        1, definitions.MILLISECONDS_PER_SECOND // 10
    ),
    definitions.PRECISION_1_MILLISECOND: fractions.Fraction(
        1, definitions.MILLISECONDS_PER_SECOND
    ),
    definitions.PRECISION_100_MICROSECONDS: fractions.Fraction(
        1, definitions.MICROSECONDS_PER_SECOND // 100
    ),
    definitions.PRECISION_10_MICROSECONDS: fractions.Fraction(
        1, definitions.MICROSECONDS_PER_SECOND // 10
    ),
    definitions.PRECISION_1_MICROSECOND: fractions.Fraction(
        1, definitions.MICROSECONDS_PER_SECOND
    ),
    definitions.PRECISION_100_NANOSECONDS: fractions.Fraction(
        1, definitions.NANOSECONDS_PER_SECOND // 100
    ),
    "10ns": fractions.Fraction(1, definitions.NANOSECONDS_PER_SECOND // 10),
    definitions.PRECISION_1_NANOSECOND: fractions.Fraction(
        1, definitions.NANOSECONDS_PER_SECOND
    ),
}


def _CopyToFraction(value, name="value"):
    """Copies a scalar to an exact rational value.

    Args:
      value (int|float|decimal.Decimal|fractions.Fraction|str): value to copy.
      name (Optional[str]): name of the value for error reporting.

    Returns:
      fractions.Fraction|_Unbounded: exact rational value or UNBOUNDED.

    Raises:
      TypeError: if the value type is not supported.
      ValueError: if the value is not a number or represents NaN.
    """
    if value is UNBOUNDED:
        return UNBOUNDED

    if isinstance(value, fractions.Fraction):
        return value

    if isinstance(value, int) and not isinstance(value, bool):
        return fractions.Fraction(value)

    if isinstance(value, decimal.Decimal):
        if value.is_nan():
            raise ValueError(f"{name:s} cannot be NaN.")
        if value.is_infinite():
            return UNBOUNDED
        return fractions.Fraction(value)

    if isinstance(value, float):
        if math.isnan(value):
            raise ValueError(f"{name:s} cannot be NaN.")
        if math.isinf(value):
            return UNBOUNDED
        # Convert through the shortest decimal representation. The result is a
        # Fraction; no arithmetic is performed on floating-point values.
        return fractions.Fraction(str(value))

    if isinstance(value, str):
        string_value = value.strip().lower()
        if string_value in ("inf", "+inf", "infinity", "+infinity", "unbounded"):
            return UNBOUNDED
        try:
            return fractions.Fraction(value.strip())
        except (ValueError, ZeroDivisionError) as exception:
            raise ValueError(f"Unable to parse {name:s}: {value!s}.") from exception

    raise TypeError(f"Unsupported {name:s} type: {type(value)!s}.")


def _CopyToError(value, name="error"):
    """Copies a scalar to an exact non-negative error bound.

    Args:
      value (int|float|decimal.Decimal|fractions.Fraction|str): error bound,
          where None represents zero.
      name (Optional[str]): name of the value for error reporting.

    Returns:
      fractions.Fraction|_Unbounded: exact error bound or UNBOUNDED.

    Raises:
      ValueError: if the error bound is negative.
    """
    if value is None:
        return fractions.Fraction(0)

    error = _CopyToFraction(value, name=name)
    if error is UNBOUNDED:
        return UNBOUNDED

    if error < 0:
        raise ValueError(f"{name:s} cannot be negative.")

    return error


def _GetPrecisionResolution(precision):
    """Determines the resolution of a precision as an exact rational.

    Args:
      precision (str|int|decimal.Decimal|fractions.Fraction): precision of a
          date and time value, where a numeric value is interpreted as a
          number of seconds.

    Returns:
      fractions.Fraction|None: resolution in seconds or None if not set.

    Raises:
      ValueError: if the precision is unsupported or not positive.
    """
    if precision is None:
        return None

    resolution = _PRECISION_RESOLUTIONS.get(precision)
    if resolution is None and not isinstance(precision, str):
        value = _CopyToFraction(precision, name="precision")
        if value is UNBOUNDED or value <= 0:
            raise ValueError("Precision must be a positive finite value.")
        return value

    if resolution is None:
        raise ValueError(f"Unsupported precision: {precision!s}.")

    if resolution <= 0:
        raise ValueError("Precision must be a positive finite value.")

    return resolution


class SharedClockError:
    """Shared clock error group.

    Values with the same identifier have the same clock bias. That bias cancels
    exactly in a difference and is therefore not counted twice.

    Attributes:
      error (fractions.Fraction|_Unbounded): shared error bound in seconds.
      identifier (object): hashable group identifier.
    """

    def __init__(self, identifier, error=0):
        """Initializes a shared clock error group.

        Args:
          identifier (object): hashable group identifier.
          error (Optional[int|float|decimal.Decimal|fractions.Fraction|str]):
              shared error bound in seconds, where None represents zero.

        Raises:
          TypeError: if the identifier is not hashable.
          ValueError: if the error bound is negative.
        """
        if identifier is None:
            raise ValueError("Shared clock error identifier cannot be None.")

        try:
            hash(identifier)
        except TypeError as exception:
            raise TypeError("Shared clock error identifier must be hashable.") from (
                exception
            )

        self.identifier = identifier
        self.error = _CopyToError(error, name="shared error")

    def __eq__(self, other):
        """Determines if the shared clock error groups are equal.

        Args:
          other (object): object to compare against.

        Returns:
          bool: True if the group identifiers are equal.
        """
        if not isinstance(other, SharedClockError):
            return False
        return self.identifier == other.identifier

    def __hash__(self):
        """Returns a hash of the shared clock error group.

        Returns:
          int: hash of the group identifier.
        """
        return hash(self.identifier)

    def __repr__(self):
        """Returns a string representation.

        Returns:
          str: string representation.
        """
        return f"SharedClockError({self.identifier!r}, {self.error!r})"


class TimeDifferenceValue:
    """Date time value with encoding and error information for a difference.

    Attributes:
      date_time_values (dfdatetime.interface.DateTimeValues|None): original
          date time values, or None if a raw timestamp was used.
      independent_error (fractions.Fraction|_Unbounded): independent error in
          seconds.
      precision (object): precision of the value.
      precision_mode (str): encoding interval mode, either "centered" or
          "bucket".
      resolution (fractions.Fraction|None): encoding resolution in seconds.
      shared_error_group (SharedClockError|None): shared clock error group.
      timestamp (fractions.Fraction|None): normalized timestamp in seconds.
    """

    def __init__(
        self,
        date_time_values,
        independent_error=0,
        shared_error_group=None,
        shared_error=0,
        precision=None,
        encoding_error=None,
        precision_mode=PRECISION_MODE_CENTERED,
    ):
        """Initializes a time difference value.

        Args:
          date_time_values (dfdatetime.interface.DateTimeValues|int|float|
              decimal.Decimal|fractions.Fraction|str): date time values or a
              normalized timestamp in seconds.
          independent_error (Optional[int|float|decimal.Decimal|
              fractions.Fraction|str]): independent error bound in seconds.
          shared_error_group (Optional[SharedClockError|object]): shared clock
              error group or group identifier.
          shared_error (Optional[int|float|decimal.Decimal|fractions.Fraction|
              str]): shared error bound in seconds, used when shared_error_group
              is a group identifier.
          precision (Optional[str|int|decimal.Decimal|fractions.Fraction]):
              precision override. If not set, the precision of date_time_values
              is used.
          encoding_error (Optional[int|float|decimal.Decimal|fractions.Fraction|
              str|_Unbounded]): explicit symmetric encoding error bound in
              seconds. If not set, it is derived from the precision.
          precision_mode (Optional[str]): encoding interval mode, either
              "centered" or "bucket".

        Raises:
          TypeError: if date_time_values has an unsupported type.
          ValueError: if an error bound or precision is invalid.
        """
        self._date_time_values = None
        self._kind = "finite"
        self._timestamp = None

        if isinstance(date_time_values, TimeDifferenceValue):
            self._date_time_values = date_time_values.date_time_values
            self._kind = date_time_values.kind
            self._timestamp = date_time_values.timestamp
            precision = date_time_values.precision if precision is None else precision
            independent_error = (
                date_time_values.independent_error
                if independent_error == 0
                else independent_error
            )
            shared_error_group = (
                date_time_values.shared_error_group
                if shared_error_group is None
                else shared_error_group
            )
            encoding_error = (
                date_time_values.encoding_error
                if encoding_error is None
                else encoding_error
            )
            precision_mode = date_time_values.precision_mode

        elif isinstance(date_time_values, interface.DateTimeValues):
            self._date_time_values = date_time_values
            self._CopyFromDateTimeValues(date_time_values)
            if precision is None:
                precision = date_time_values.precision

        elif isinstance(
            date_time_values, (int, float, decimal.Decimal, fractions.Fraction, str)
        ):
            normalized_value = date_time_values
            if isinstance(normalized_value, str):
                semantic_string = normalized_value.strip().lower()
                if semantic_string == "not set":
                    self._kind = "not_set"
                    normalized_value = None
                elif semantic_string == "never":
                    self._kind = "never"
                    normalized_value = None
                elif semantic_string == "invalid":
                    self._kind = "unknown"
                    normalized_value = None

            if normalized_value is not None:
                timestamp = _CopyToFraction(normalized_value, name="timestamp")
                if timestamp is UNBOUNDED:
                    self._kind = "never"
                else:
                    self._timestamp = timestamp

        else:
            raise TypeError(
                f"Unsupported date time values type: {type(date_time_values)!s}."
            )

        self.precision = precision
        self.precision_mode = self._CopyPrecisionMode(precision_mode)

        self._resolution = _GetPrecisionResolution(precision)
        self._independent_error = _CopyToError(
            independent_error, name="independent error"
        )
        self._shared_error_group = self._CopySharedErrorGroup(
            shared_error_group, shared_error
        )

        if self._shared_error_group is None:
            # A shared error without a group cannot be correlated with another
            # value, so it behaves as an additional independent error bound.
            shared_error_value = _CopyToError(shared_error, name="shared error")
            if shared_error_value is UNBOUNDED:
                self._independent_error = UNBOUNDED
            elif self._independent_error is not UNBOUNDED:
                self._independent_error += shared_error_value

        if encoding_error is None:
            if self._resolution is None:
                self._encoding_lower_error = fractions.Fraction(0)
                self._encoding_upper_error = fractions.Fraction(0)
            elif self.precision_mode == PRECISION_MODE_BUCKET:
                self._encoding_lower_error = fractions.Fraction(0)
                self._encoding_upper_error = self._resolution
            else:
                self._encoding_lower_error = -self._resolution / 2
                self._encoding_upper_error = self._resolution / 2
        else:
            error = _CopyToError(encoding_error, name="encoding error")
            if error is UNBOUNDED:
                self._encoding_lower_error = error
            else:
                self._encoding_lower_error = -error
            self._encoding_upper_error = error

    @staticmethod
    def _CopyPrecisionMode(precision_mode):
        """Copies a precision mode to its canonical value.

        Args:
          precision_mode (str): precision mode.

        Returns:
          str: canonical precision mode.

        Raises:
          ValueError: if the precision mode is unsupported.
        """
        if precision_mode in (
            None,
            PRECISION_MODE_CENTERED,
            "half",
            "round",
            "rounded",
        ):
            return PRECISION_MODE_CENTERED
        if precision_mode in (
            PRECISION_MODE_BUCKET,
            "interval",
            "floor",
            "truncate",
            "truncated",
        ):
            return PRECISION_MODE_BUCKET
        raise ValueError(f"Unsupported precision mode: {precision_mode!s}.")

    @staticmethod
    def _CopySharedErrorGroup(shared_error_group, shared_error):
        """Copies shared error group information.

        Args:
          shared_error_group (SharedClockError|object|None): shared clock error
              group or group identifier.
          shared_error (int|float|decimal.Decimal|fractions.Fraction|str): shared
              error bound in seconds.

        Returns:
          SharedClockError|None: shared clock error group.
        """
        if shared_error_group is None:
            return None

        if isinstance(shared_error_group, SharedClockError):
            return shared_error_group

        return SharedClockError(shared_error_group, error=shared_error)

    def _CopyFromDateTimeValues(self, date_time_values):
        """Copies the normalized timestamp and semantic kind.

        Args:
          date_time_values (dfdatetime.interface.DateTimeValues): date time
              values to copy from.
        """
        if isinstance(date_time_values, semantic_time.NotSet):
            self._kind = "not_set"
            return

        if isinstance(date_time_values, semantic_time.Never):
            self._kind = "never"
            return

        if isinstance(date_time_values, semantic_time.SemanticTime):
            semantic_string = (date_time_values.string or "").strip().lower()
            if semantic_string == "not set":
                self._kind = "not_set"
                return
            if semantic_string == "never":
                self._kind = "never"
                return
            self._kind = "unknown"
            return

        normalized_timestamp = (
            date_time_values._GetNormalizedTimestamp()  # pylint: disable=protected-access
        )
        if normalized_timestamp is None:
            self._kind = "unknown"
            return

        timestamp = _CopyToFraction(normalized_timestamp, name="normalized timestamp")
        if timestamp is UNBOUNDED:
            self._kind = "never"
            return

        self._timestamp = timestamp

    @property
    def date_time_values(self):
        """dfdatetime.interface.DateTimeValues: original date time values."""
        return self._date_time_values

    @property
    def encoding_error(self):
        """fractions.Fraction|_Unbounded: maximum encoding error in seconds."""
        lower_error = self._encoding_lower_error
        upper_error = self._encoding_upper_error
        if lower_error is UNBOUNDED or upper_error is UNBOUNDED:
            return UNBOUNDED
        return max(abs(lower_error), abs(upper_error))

    @property
    def encoding_lower_error(self):
        """fractions.Fraction|_Unbounded: lower encoding error in seconds."""
        return self._encoding_lower_error

    @property
    def encoding_upper_error(self):
        """fractions.Fraction|_Unbounded: upper encoding error in seconds."""
        return self._encoding_upper_error

    @property
    def independent_error(self):
        """fractions.Fraction|_Unbounded: independent error in seconds."""
        return self._independent_error

    @property
    def is_finite(self):
        """bool: True if the value has a finite timestamp and finite errors."""
        if self._kind != "finite":
            return False
        return not self.is_unbounded

    @property
    def is_unbounded(self):
        """bool: True if the value has an unbounded uncertainty."""
        if self.is_locally_unbounded:
            return True
        return (
            self._shared_error_group is not None
            and self._shared_error_group.error is UNBOUNDED
        )

    @property
    def is_locally_unbounded(self):
        """bool: True if the value has an unbounded local uncertainty."""
        return (
            self._independent_error is UNBOUNDED
            or self._encoding_lower_error is UNBOUNDED
            or self._encoding_upper_error is UNBOUNDED
        )

    @property
    def kind(self):
        """str: value kind, such as "finite", "unknown" or "not_set"."""
        return self._kind

    @property
    def resolution(self):
        """fractions.Fraction|None: encoding resolution in seconds."""
        return self._resolution

    @property
    def shared_error(self):
        """fractions.Fraction|_Unbounded: shared error bound in seconds."""
        if self._shared_error_group is None:
            return fractions.Fraction(0)
        return self._shared_error_group.error

    @property
    def shared_error_group(self):
        """SharedClockError|None: shared clock error group."""
        return self._shared_error_group

    @property
    def timestamp(self):
        """fractions.Fraction|None: normalized timestamp in seconds."""
        return self._timestamp

    def GetInterval(self):
        """Determines the possible interval of the actual date and time value.

        Returns:
          tuple[fractions.Fraction|None, fractions.Fraction|None]: lower and
              upper bound, or (None, None) if the value is not finite.
        """
        if self._kind != "finite" or self.is_unbounded:
            return None, None

        lower_bound = self._timestamp + self._encoding_lower_error
        upper_bound = self._timestamp + self._encoding_upper_error

        if self._independent_error is not UNBOUNDED:
            lower_bound -= self._independent_error
            upper_bound += self._independent_error

        if self._shared_error_group is not None:
            shared_error = self._shared_error_group.error
            if shared_error is not UNBOUNDED:
                lower_bound -= shared_error
                upper_bound += shared_error

        return lower_bound, upper_bound


class TimeDifferenceRange:
    """Feasible range of a time difference.

    Attributes:
      infinite_direction (int): -1 for negative infinity, 1 for positive
          infinity and 0 for an unbounded or unknown range.
      is_infinite (bool): True if the range has an infinite endpoint.
      is_not_set (bool): True if a value was not set.
      is_unknown (bool): True if a value is unknown.
      is_unbounded (bool): True if the range is unbounded in both directions.
      lower (fractions.Fraction|None): lower bound or None.
      upper (fractions.Fraction|None): upper bound or None.
    """

    def __init__(
        self,
        lower=None,
        upper=None,
        is_unknown=False,
        is_not_set=False,
        is_unbounded=False,
        infinite_direction=0,
    ):
        """Initializes a time difference range.

        Args:
          lower (Optional[fractions.Fraction]): lower bound.
          upper (Optional[fractions.Fraction]): upper bound.
          is_unknown (Optional[bool]): True if a value is unknown.
          is_not_set (Optional[bool]): True if a value was not set.
          is_unbounded (Optional[bool]): True if the range is unbounded in both
              directions.
          infinite_direction (Optional[int]): -1 or 1 for a semi-infinite range.
        """
        self.lower = lower
        self.upper = upper
        self.is_unknown = is_unknown
        self.is_not_set = is_not_set
        self.is_unbounded = is_unbounded
        self.infinite_direction = infinite_direction

    @property
    def is_finite(self):
        """bool: True if both bounds are finite."""
        return (
            not self.is_unknown
            and not self.is_not_set
            and not self.is_unbounded
            and self.infinite_direction == 0
            and self.lower is not None
            and self.upper is not None
        )

    @property
    def is_infinite(self):
        """bool: True if the range has an infinite endpoint."""
        return self.is_unbounded or self.infinite_direction != 0

    @property
    def maximum(self):
        """fractions.Fraction|None: upper bound."""
        return self.upper

    @property
    def upper_bound(self):
        """fractions.Fraction|None: upper bound."""
        return self.upper

    @property
    def minimum(self):
        """fractions.Fraction|None: lower bound."""
        return self.lower

    @property
    def lower_bound(self):
        """fractions.Fraction|None: lower bound."""
        return self.lower

    @property
    def width(self):
        """fractions.Fraction|None: width of a finite range."""
        if not self.is_finite:
            return None
        return self.upper - self.lower

    def __contains__(self, value):
        """Determines if a value is contained in the range.

        Args:
          value (fractions.Fraction): value to check.

        Returns:
          bool: True if the value is contained in the range.
        """
        if not self.is_finite:
            return False
        return self.lower <= value <= self.upper

    def __eq__(self, other):
        """Determines if the range is equal to other.

        Args:
          other (object): object to compare against.

        Returns:
          bool: True if the ranges are equal.
        """
        if isinstance(other, (tuple, list)) and len(other) == 2:
            return self.lower == other[0] and self.upper == other[1]

        if not isinstance(other, TimeDifferenceRange):
            return False

        return (
            self.lower == other.lower
            and self.upper == other.upper
            and self.is_unknown == other.is_unknown
            and self.is_not_set == other.is_not_set
            and self.is_unbounded == other.is_unbounded
            and self.infinite_direction == other.infinite_direction
        )

    def __iter__(self):
        """Iterates over the lower and upper bound.

        Yields:
          fractions.Fraction|None: lower and upper bound.
        """
        yield self.lower
        yield self.upper

    def __getitem__(self, index):
        """Retrieves a bound by index.

        Args:
          index (int): index, where 0 is the lower bound and 1 the upper bound.

        Returns:
          fractions.Fraction|None: lower or upper bound.
        """
        return (self.lower, self.upper)[index]

    def __len__(self):
        """Returns the number of bounds.

        Returns:
          int: number of bounds, which is 2.
        """
        return 2

    def __repr__(self):
        """Returns a string representation.

        Returns:
          str: string representation.
        """
        if self.is_unknown:
            return "TimeDifferenceRange(unknown)"
        if self.is_not_set:
            return "TimeDifferenceRange(not_set)"
        if self.is_unbounded:
            return "TimeDifferenceRange(unbounded)"
        if self.infinite_direction < 0:
            return "TimeDifferenceRange(-infinity)"
        if self.infinite_direction > 0:
            return "TimeDifferenceRange(+infinity)"
        return f"TimeDifferenceRange({self.lower!r}, {self.upper!r})"


def _AreSameSharedErrorGroup(first, second):
    """Determines if two values share the same clock error group.

    Args:
      first (TimeDifferenceValue): first value.
      second (TimeDifferenceValue): second value.

    Returns:
      bool: True if both values belong to the same non-None group.
    """
    first_group = first.shared_error_group
    second_group = second.shared_error_group

    if first_group is None or second_group is None:
        return False

    return first_group.identifier == second_group.identifier


def _CopyWitness(
    value,
    encoding_error,
    independent_error,
    shared_error,
    sign,
):
    """Copies a concrete extremal assignment for a value.

    Args:
      value (TimeDifferenceValue): value to create a witness for.
      encoding_error (fractions.Fraction): encoding offset.
      independent_error (fractions.Fraction): independent error offset.
      shared_error (fractions.Fraction): shared error offset.
      sign (int): 1 for a positive offset or -1 for a negative offset.

    Returns:
      dict[str, object]: witness assignment.
    """
    actual_timestamp = (
        value.timestamp + encoding_error + independent_error + shared_error
    )
    return {
        "actual_timestamp": actual_timestamp,
        "encoding_offset": encoding_error,
        "independent_offset": independent_error,
        "precision": value.precision,
        "reported_timestamp": value.timestamp,
        "shared_clock_offset": shared_error,
        "shared_error_group": (
            None
            if value.shared_error_group is None
            else value.shared_error_group.identifier
        ),
        "sign": sign,
    }


class TimeDifferenceEvidence:
    """Evidence for the feasible difference between two date time values.

    The difference is defined as ``second - first``. Shared clock errors of the
    same group cancel exactly. Errors of different groups are independent and
    widen the difference range by both shared error bounds.

    Attributes:
      first (TimeDifferenceValue): first value.
      second (TimeDifferenceValue): second value.
    """

    def __init__(
        self,
        first,
        second,
        first_independent_error=0,
        second_independent_error=0,
        first_shared_error_group=None,
        second_shared_error_group=None,
        first_shared_error=0,
        second_shared_error=0,
        shared_error_group=None,
        shared_error=0,
        first_precision=None,
        second_precision=None,
        first_encoding_error=None,
        second_encoding_error=None,
        precision_mode=PRECISION_MODE_CENTERED,
        first_precision_mode=None,
        second_precision_mode=None,
        **kwargs,
    ):
        """Initializes time difference evidence.

        Args:
          first (TimeDifferenceValue|dfdatetime.interface.DateTimeValues|
              int|float|decimal.Decimal|fractions.Fraction|str|tuple|dict):
              first value.
          second (TimeDifferenceValue|dfdatetime.interface.DateTimeValues|
              int|float|decimal.Decimal|fractions.Fraction|str|tuple|dict):
              second value.
          first_independent_error (Optional[int|float|decimal.Decimal|
              fractions.Fraction|str]): independent error of the first value.
          second_independent_error (Optional[int|float|decimal.Decimal|
              fractions.Fraction|str]): independent error of the second value.
          first_shared_error_group (Optional[SharedClockError|object]): shared
              error group of the first value.
          second_shared_error_group (Optional[SharedClockError|object]): shared
              error group of the second value.
          first_shared_error (Optional[int|float|decimal.Decimal|
              fractions.Fraction|str]): shared error of the first value when its
              group is a plain identifier.
          second_shared_error (Optional[int|float|decimal.Decimal|
              fractions.Fraction|str]): shared error of the second value when its
              group is a plain identifier.
          shared_error_group (Optional[SharedClockError|object|tuple]): shared
              error group for both values. A 2-tuple sets the groups of the first
              and second value separately.
          shared_error (Optional[int|float|decimal.Decimal|fractions.Fraction|
              str]): shared error for both values.
          first_precision (Optional[str|int|decimal.Decimal|
              fractions.Fraction]): precision override of the first value.
          second_precision (Optional[str|int|decimal.Decimal|
              fractions.Fraction]): precision override of the second value.
          first_encoding_error (Optional[int|float|decimal.Decimal|
              fractions.Fraction|str|_Unbounded]): explicit encoding error of
              the first value.
          second_encoding_error (Optional[int|float|decimal.Decimal|
              fractions.Fraction|str|_Unbounded]): explicit encoding error of
              the second value.
          precision_mode (Optional[str]): encoding interval mode.
          first_precision_mode (Optional[str]): encoding interval mode of the
              first value, which overrides precision_mode.
          second_precision_mode (Optional[str]): encoding interval mode of the
              second value, which overrides precision_mode.
          kwargs (dict): additional aliases, such as first_error, second_error,
              error1 and error2.

        Raises:
          TypeError: if an argument type is unsupported.
          ValueError: if an error bound or precision is invalid.
        """
        first_independent_error = kwargs.pop(
            "first_error",
            kwargs.pop(
                "error1",
                kwargs.pop("independent_error_first", first_independent_error),
            ),
        )
        second_independent_error = kwargs.pop(
            "second_error",
            kwargs.pop(
                "error2",
                kwargs.pop("independent_error_second", second_independent_error),
            ),
        )

        independent_errors = kwargs.pop(
            "independent_errors", kwargs.pop("errors", None)
        )
        if independent_errors is not None:
            first_independent_error, second_independent_error = independent_errors

        shared_error_group = kwargs.pop(
            "shared_clock_error_group",
            kwargs.pop(
                "shared_error_groups",
                kwargs.pop("shared_group", kwargs.pop("group", shared_error_group)),
            ),
        )

        first_shared_error_group = kwargs.pop(
            "group1", kwargs.pop("first_group", first_shared_error_group)
        )
        second_shared_error_group = kwargs.pop(
            "group2", kwargs.pop("second_group", second_shared_error_group)
        )
        first_shared_error = kwargs.pop("shared_error1", first_shared_error)
        second_shared_error = kwargs.pop("shared_error2", second_shared_error)

        if shared_error_group is not None:
            if isinstance(shared_error_group, (tuple, list)):
                if len(shared_error_group) != 2:
                    raise ValueError(
                        "Shared error group tuple must contain 2 elements."
                    )
                if first_shared_error_group is None:
                    first_shared_error_group = shared_error_group[0]
                if second_shared_error_group is None:
                    second_shared_error_group = shared_error_group[1]
            else:
                if first_shared_error_group is None:
                    first_shared_error_group = shared_error_group
                if second_shared_error_group is None:
                    second_shared_error_group = shared_error_group

        if kwargs:
            unexpected = ", ".join(sorted(kwargs))
            raise TypeError(f"Unexpected keyword arguments: {unexpected:s}.")

        first_precision_mode = first_precision_mode or precision_mode
        second_precision_mode = second_precision_mode or precision_mode

        first = self._CreateTimeDifferenceValue(
            first,
            independent_error=first_independent_error,
            shared_error_group=first_shared_error_group,
            shared_error=first_shared_error,
            precision=first_precision,
            encoding_error=first_encoding_error,
            precision_mode=first_precision_mode,
        )
        second = self._CreateTimeDifferenceValue(
            second,
            independent_error=second_independent_error,
            shared_error_group=second_shared_error_group,
            shared_error=second_shared_error,
            precision=second_precision,
            encoding_error=second_encoding_error,
            precision_mode=second_precision_mode,
        )

        self.first = first
        self.second = second
        self._range = None
        self._witnesses = None
        self._Compute()

    @staticmethod
    def _CreateTimeDifferenceValue(
        value,
        independent_error=0,
        shared_error_group=None,
        shared_error=0,
        precision=None,
        encoding_error=None,
        precision_mode=PRECISION_MODE_CENTERED,
    ):
        """Creates a time difference value from a value or tuple or dict.

        Args:
          value (object): value to convert.
          independent_error (object): independent error bound.
          shared_error_group (object): shared clock error group.
          shared_error (object): shared error bound.
          precision (object): precision override.
          encoding_error (object): encoding error override.
          precision_mode (str): encoding interval mode.

        Returns:
          TimeDifferenceValue: time difference value.
        """
        if isinstance(value, TimeDifferenceValue):
            if value.kind != "finite":
                return value

            if (
                independent_error in (0, None)
                and shared_error_group is None
                and precision is None
                and encoding_error is None
                and precision_mode == PRECISION_MODE_CENTERED
            ):
                return value

            date_time_values = (
                value.timestamp
                if value.date_time_values is None
                else value.date_time_values
            )
            if independent_error in (0, None):
                independent_error = value.independent_error
            if shared_error_group is None:
                shared_error_group = value.shared_error_group
            if precision is None:
                precision = value.precision
            if encoding_error is None:
                if value.precision_mode == PRECISION_MODE_BUCKET:
                    encoding_error = None
                else:
                    encoding_error = value.encoding_error
            if precision_mode == PRECISION_MODE_CENTERED:
                precision_mode = value.precision_mode

            return TimeDifferenceValue(
                date_time_values,
                independent_error=independent_error,
                shared_error_group=shared_error_group,
                shared_error=shared_error,
                precision=precision,
                encoding_error=encoding_error,
                precision_mode=precision_mode,
            )

        if isinstance(value, dict):
            value_dict = dict(value)
            date_time_values = value_dict.pop(
                "date_time_values",
                value_dict.pop("value", value_dict.pop("timestamp", None)),
            )
            independent_error = value_dict.pop(
                "independent_error", value_dict.pop("error", independent_error)
            )
            shared_error_group = value_dict.pop(
                "shared_error_group", value_dict.pop("group", shared_error_group)
            )
            shared_error = value_dict.pop("shared_error", shared_error)
            precision = value_dict.pop("precision", precision)
            encoding_error = value_dict.pop("encoding_error", encoding_error)
            precision_mode = value_dict.pop("precision_mode", precision_mode)
            if value_dict:
                unexpected = ", ".join(sorted(value_dict))
                raise TypeError(f"Unexpected value keys: {unexpected:s}.")
            value = date_time_values

        elif isinstance(value, (tuple, list)):
            if not value:
                raise ValueError("Time difference value tuple cannot be empty.")
            date_time_values = value[0]
            if len(value) > 1:
                independent_error = value[1]
            if len(value) > 2:
                shared_error_group = value[2]
            if len(value) > 3:
                shared_error = value[3]
            if len(value) > 4:
                precision = value[4]
            if len(value) > 5:
                encoding_error = value[5]
            if len(value) > 6:
                raise ValueError(
                    "Time difference value tuple cannot contain more than 6 elements."
                )
            value = date_time_values

        return TimeDifferenceValue(
            value,
            independent_error=independent_error,
            shared_error_group=shared_error_group,
            shared_error=shared_error,
            precision=precision,
            encoding_error=encoding_error,
            precision_mode=precision_mode,
        )

    def _Compute(self):
        """Computes the difference range and witnesses."""
        if self.first.kind == "not_set" or self.second.kind == "not_set":
            self._range = TimeDifferenceRange(is_not_set=True)
            self._witnesses = None
            return

        if self.first.kind == "unknown" or self.second.kind == "unknown":
            self._range = TimeDifferenceRange(is_unknown=True)
            self._witnesses = None
            return

        if self.first.kind == "never" or self.second.kind == "never":
            if self.first.kind == "never" and self.second.kind == "never":
                self._range = TimeDifferenceRange(
                    lower=fractions.Fraction(0), upper=fractions.Fraction(0)
                )
            elif self.first.kind == "never":
                self._range = TimeDifferenceRange(infinite_direction=-1)
            else:
                self._range = TimeDifferenceRange(infinite_direction=1)
            self._witnesses = None
            return

        if self.first.is_locally_unbounded or self.second.is_locally_unbounded:
            self._range = TimeDifferenceRange(is_unbounded=True)
            self._witnesses = None
            return

        same_shared_group = _AreSameSharedErrorGroup(self.first, self.second)

        shared_error_first = self.first.shared_error
        shared_error_second = self.second.shared_error
        if same_shared_group:
            shared_error_first = fractions.Fraction(0)
            shared_error_second = fractions.Fraction(0)
        elif shared_error_first is UNBOUNDED or shared_error_second is UNBOUNDED:
            self._range = TimeDifferenceRange(is_unbounded=True)
            self._witnesses = None
            return

        first_lower_base = (
            self.first.timestamp
            + self.first.encoding_lower_error
            - self.first.independent_error
        )
        first_upper_base = (
            self.first.timestamp
            + self.first.encoding_upper_error
            + self.first.independent_error
        )
        second_lower_base = (
            self.second.timestamp
            + self.second.encoding_lower_error
            - self.second.independent_error
        )
        second_upper_base = (
            self.second.timestamp
            + self.second.encoding_upper_error
            + self.second.independent_error
        )

        shared_lower = -shared_error_second - shared_error_first
        shared_upper = shared_error_second + shared_error_first

        lower = second_lower_base - first_upper_base + shared_lower
        upper = second_upper_base - first_lower_base + shared_upper
        self._range = TimeDifferenceRange(lower=lower, upper=upper)

        first_shared_lower = -shared_error_first
        first_shared_upper = shared_error_first
        second_shared_lower = -shared_error_second
        second_shared_upper = shared_error_second

        lower_first = _CopyWitness(
            self.first,
            self.first.encoding_upper_error,
            self.first.independent_error,
            first_shared_upper,
            -1,
        )
        lower_second = _CopyWitness(
            self.second,
            self.second.encoding_lower_error,
            -self.second.independent_error,
            second_shared_lower,
            -1,
        )
        upper_first = _CopyWitness(
            self.first,
            self.first.encoding_lower_error,
            -self.first.independent_error,
            first_shared_lower,
            1,
        )
        upper_second = _CopyWitness(
            self.second,
            self.second.encoding_upper_error,
            self.second.independent_error,
            second_shared_upper,
            1,
        )

        self._witnesses = {
            "lower": {
                "difference": lower,
                "first": lower_first,
                "second": lower_second,
                "shared_error_cancelled": same_shared_group,
            },
            "upper": {
                "difference": upper,
                "first": upper_first,
                "second": upper_second,
                "shared_error_cancelled": same_shared_group,
            },
        }

    @property
    def can_be_negative(self):
        """bool|None: True if the difference can be negative."""
        if not self._range.is_finite:
            return None
        return self._range.lower < 0

    @property
    def can_be_positive(self):
        """bool|None: True if the difference can be positive."""
        if not self._range.is_finite:
            return None
        return self._range.upper > 0

    @property
    def can_be_zero(self):
        """bool|None: True if the difference can be zero."""
        if not self._range.is_finite:
            return None
        return self._range.lower <= 0 <= self._range.upper

    @property
    def difference_range(self):
        """TimeDifferenceRange: feasible difference range."""
        return self._range

    @property
    def difference(self):
        """tuple: lower and upper bound of the feasible difference."""
        return self._range.lower, self._range.upper

    @property
    def interval(self):
        """tuple: lower and upper bound of the feasible difference."""
        return self._range.lower, self._range.upper

    @property
    def first_before_second(self):
        """bool|None: True if the first value is strictly before the second."""
        if not self._range.is_finite:
            return None
        return self._range.lower > 0

    @property
    def first_is_before_second(self):
        """bool|None: True if the first value is strictly before the second."""
        return self.first_before_second

    @property
    def first_after_second(self):
        """bool|None: True if the first value is strictly after the second."""
        if not self._range.is_finite:
            return None
        return self._range.upper < 0

    @property
    def first_interval(self):
        """tuple: possible interval of the first actual date and time value."""
        return self.first.GetInterval()

    @property
    def first_is_after_second(self):
        """bool|None: True if the first value is strictly after the second."""
        return self.first_after_second

    @property
    def second_before_first(self):
        """bool|None: True if the second value is strictly before the first."""
        return self.first_after_second

    @property
    def second_is_before_first(self):
        """bool|None: True if the second value is strictly before the first."""
        return self.first_after_second

    @property
    def second_after_first(self):
        """bool|None: True if the second value is strictly after the first."""
        return self.first_before_second

    @property
    def second_is_after_first(self):
        """bool|None: True if the second value is strictly after the first."""
        return self.first_before_second

    @property
    def second_interval(self):
        """tuple: possible interval of the second actual date and time value."""
        return self.second.GetInterval()

    @property
    def is_not_set(self):
        """bool: True if one of the values is not set."""
        return self._range.is_not_set

    @property
    def is_infinite(self):
        """bool: True if the difference range has an infinite endpoint."""
        return self._range.is_infinite

    @property
    def is_unknown(self):
        """bool: True if one of the values is unknown."""
        return self._range.is_unknown

    @property
    def is_unbounded(self):
        """bool: True if the difference range is unbounded in both directions."""
        return self._range.is_unbounded

    @property
    def infinite_direction(self):
        """int: -1 or 1 for a semi-infinite range and 0 otherwise."""
        return self._range.infinite_direction

    @property
    def lower_bound(self):
        """fractions.Fraction|None: lower bound of the difference."""
        return self._range.lower

    @property
    def lower(self):
        """fractions.Fraction|None: lower bound of the difference."""
        return self._range.lower

    @property
    def maximum(self):
        """fractions.Fraction|None: upper bound of the difference."""
        return self._range.upper

    @property
    def minimum(self):
        """fractions.Fraction|None: lower bound of the difference."""
        return self._range.lower

    @property
    def ordering(self):
        """TimeDifferenceOrdering: strict ordering of second relative to first.

        A range that only touches zero has no strict ordering and is reported as
        INDETERMINATE. The finer one-sided relation is available as
        detailed_ordering.
        """
        if self._range.is_not_set:
            return TimeDifferenceOrdering.NOT_SET
        if self._range.is_unknown:
            return TimeDifferenceOrdering.UNKNOWN
        if self._range.is_unbounded:
            return TimeDifferenceOrdering.INDETERMINATE

        if self._range.infinite_direction > 0:
            return TimeDifferenceOrdering.AFTER
        if self._range.infinite_direction < 0:
            return TimeDifferenceOrdering.BEFORE

        if self._range.lower > 0:
            return TimeDifferenceOrdering.AFTER
        if self._range.upper < 0:
            return TimeDifferenceOrdering.BEFORE
        if self._range.lower == 0 and self._range.upper == 0:
            return TimeDifferenceOrdering.SIMULTANEOUS
        return TimeDifferenceOrdering.INDETERMINATE

    @property
    def detailed_ordering(self):
        """TimeDifferenceOrdering: detailed ordering including touching bounds."""
        if self._range.is_not_set:
            return TimeDifferenceOrdering.NOT_SET
        if self._range.is_unknown:
            return TimeDifferenceOrdering.UNKNOWN
        if self._range.is_unbounded:
            return TimeDifferenceOrdering.INDETERMINATE

        if self._range.infinite_direction > 0:
            return TimeDifferenceOrdering.AFTER
        if self._range.infinite_direction < 0:
            return TimeDifferenceOrdering.BEFORE

        if self._range.lower > 0:
            return TimeDifferenceOrdering.AFTER
        if self._range.upper < 0:
            return TimeDifferenceOrdering.BEFORE
        if self._range.lower == 0 and self._range.upper == 0:
            return TimeDifferenceOrdering.SIMULTANEOUS
        if self._range.lower == 0:
            return TimeDifferenceOrdering.NOT_BEFORE
        if self._range.upper == 0:
            return TimeDifferenceOrdering.NOT_AFTER
        return TimeDifferenceOrdering.INDETERMINATE

    @property
    def ordering_conclusion(self):
        """TimeDifferenceOrdering: detailed ordering conclusion."""
        return self.detailed_ordering

    @property
    def relation(self):
        """TimeDifferenceOrdering: alias of detailed_ordering."""
        return self.detailed_ordering

    @property
    def shared_error_cancelled(self):
        """bool: True if both values share one clock error group."""
        return _AreSameSharedErrorGroup(self.first, self.second)

    @property
    def upper_bound(self):
        """fractions.Fraction|None: upper bound of the difference."""
        return self._range.upper

    @property
    def upper(self):
        """fractions.Fraction|None: upper bound of the difference."""
        return self._range.upper

    @property
    def width(self):
        """fractions.Fraction|None: width of the difference range."""
        return self._range.width

    @property
    def witnesses(self):
        """dict[str, object]|None: concrete extremal assignments."""
        return self._witnesses

    def GetExtremeAssignments(self):
        """Retrieves concrete assignments that realize the extrema.

        Returns:
          dict[str, object]|None: assignments for the lower and upper bound, or
              None if no finite assignments exist.
        """
        return self._witnesses

    def GetDifferenceRange(self):
        """Retrieves the feasible difference range.

        Returns:
          TimeDifferenceRange: feasible difference range.
        """
        return self._range

    def GetOrdering(self):
        """Retrieves the strict ordering conclusion.

        Returns:
          TimeDifferenceOrdering: strict ordering conclusion.
        """
        return self.ordering

    def CopyToDict(self):
        """Copies the evidence to a serializable dictionary.

        Returns:
          dict[str, object]: serializable dictionary.
        """

        def _CopyValue(value):
            if value is None:
                return None
            if value is UNBOUNDED:
                return "unbounded"
            if isinstance(value, fractions.Fraction):
                return f"{value.numerator:d}/{value.denominator:d}"
            if not isinstance(value, (bool, int, float, str)):
                return str(value)
            return value

        def _CopyWitnessDict(witness):
            if witness is None:
                return None
            return {
                key: _CopyValue(value)
                for key, value in witness.items()
                if key != "first" and key != "second"
            } | {
                "first": {
                    key: _CopyValue(value)
                    for key, value in witness.get("first", {}).items()
                },
                "second": {
                    key: _CopyValue(value)
                    for key, value in witness.get("second", {}).items()
                },
            }

        return {
            "first": {
                "independent_error": _CopyValue(self.first.independent_error),
                "precision": _CopyValue(self.first.precision),
                "resolution": _CopyValue(self.first.resolution),
                "shared_error": _CopyValue(self.first.shared_error),
                "shared_error_group": (
                    None
                    if self.first.shared_error_group is None
                    else str(self.first.shared_error_group.identifier)
                ),
                "timestamp": _CopyValue(self.first.timestamp),
            },
            "second": {
                "independent_error": _CopyValue(self.second.independent_error),
                "precision": _CopyValue(self.second.precision),
                "resolution": _CopyValue(self.second.resolution),
                "shared_error": _CopyValue(self.second.shared_error),
                "shared_error_group": (
                    None
                    if self.second.shared_error_group is None
                    else str(self.second.shared_error_group.identifier)
                ),
                "timestamp": _CopyValue(self.second.timestamp),
            },
            "difference_range": {
                "lower": _CopyValue(self.lower_bound),
                "upper": _CopyValue(self.upper_bound),
                "is_unknown": self.is_unknown,
                "is_not_set": self.is_not_set,
                "is_unbounded": self.is_unbounded,
            },
            "ordering": self.ordering.value,
            "detailed_ordering": self.detailed_ordering.value,
            "shared_error_cancelled": self.shared_error_cancelled,
            "witnesses": (
                None
                if self._witnesses is None
                else {
                    "lower": _CopyWitnessDict(self._witnesses["lower"]),
                    "upper": _CopyWitnessDict(self._witnesses["upper"]),
                }
            ),
        }


def GetTimeDifferenceEvidence(first, second, **kwargs):
    """Creates time difference evidence.

    Args:
      first (object): first value.
      second (object): second value.
      kwargs (dict): arguments for TimeDifferenceEvidence.

    Returns:
      TimeDifferenceEvidence: time difference evidence.
    """
    return TimeDifferenceEvidence(first, second, **kwargs)


def CalculateTimeDifference(first, second, **kwargs):
    """Calculates time difference evidence.

    Args:
      first (object): first value.
      second (object): second value.
      kwargs (dict): arguments for TimeDifferenceEvidence.

    Returns:
      TimeDifferenceEvidence: time difference evidence.
    """
    return TimeDifferenceEvidence(first, second, **kwargs)


def CreateTimeDifferenceEvidence(first, second, **kwargs):
    """Creates time difference evidence.

    Args:
      first (object): first value.
      second (object): second value.
      kwargs (dict): arguments for TimeDifferenceEvidence.

    Returns:
      TimeDifferenceEvidence: time difference evidence.
    """
    return TimeDifferenceEvidence(first, second, **kwargs)


GetTimeDifference = GetTimeDifferenceEvidence


# Aliases to make the evidence interface discoverable under common names.
DateTimeDifference = TimeDifferenceEvidence
DifferenceRange = TimeDifferenceRange
SharedErrorGroup = SharedClockError
SharedError = SharedClockError
TimeDelta = TimeDifferenceEvidence
TimeDeltaEvidence = TimeDifferenceEvidence
TimeDifference = TimeDifferenceEvidence
TimeDifferenceInterval = TimeDifferenceRange
