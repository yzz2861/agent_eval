"""
Helpers for reading and writing interface statistics without losing the
difference between an absent metric, an explicit zero and an incomplete
value.

The pcap-ng specification defines statistics as optional options.  That
means that "isb_ifrecv = 15" without a matching "isb_ifdrop" is not the
same as "isb_ifdrop = 0": the first simply does not tell us anything
about drops.  The classes below keep that information available while
still exposing ordinary integer values to existing callers.
"""

import struct
from collections.abc import Mapping
from enum import Enum


class StatisticState(str, Enum):
    """State of a single statistic option."""

    MISSING = "missing"
    ABSENT = "missing"  # alias
    ZERO = "zero"
    INCOMPLETE = "incomplete"
    TRUNCATED = "incomplete"  # alias
    PRESENT = "present"

    def __str__(self):
        return self.value


# Convenient module-level aliases.  They are state descriptions, not values:
# explicit zero is represented by the integer 0 on a record.
MISSING = StatisticState.MISSING
NOT_PRESENT = StatisticState.MISSING
ABSENT = StatisticState.MISSING
INCOMPLETE = StatisticState.INCOMPLETE
TRUNCATED = StatisticState.INCOMPLETE
ZERO = StatisticState.ZERO
EXPLICIT_ZERO = StatisticState.ZERO
PRESENT = StatisticState.PRESENT
VALUE = StatisticState.PRESENT

STATISTIC_OPTIONS = (
    "isb_starttime",
    "isb_endtime",
    "isb_ifrecv",
    "isb_ifdrop",
    "isb_filteraccept",
    "isb_osdrop",
    "isb_usrdeliv",
)

COUNT_STATISTIC_OPTIONS = (
    "isb_ifrecv",
    "isb_ifdrop",
    "isb_filteraccept",
    "isb_osdrop",
    "isb_usrdeliv",
)


class OptionEntry(object):
    """One raw option as read from a stream.

    complete is false if the option header or its payload was cut off by
    the end of the stream.  data contains the bytes that were actually
    available (without padding), so an incomplete value can be written back
    without inventing bytes.
    """

    __slots__ = ("code", "data", "length", "complete", "error")

    def __init__(self, code, data, length=None, complete=True, error=None):
        self.code = code
        self.data = data
        self.length = len(data) if length is None else length
        self.complete = complete
        self.error = error

    @property
    def truncated(self):
        return not self.complete

    def __repr__(self):
        return "OptionEntry(code={!r}, length={!r}, complete={!r}, data={!r})".format(
            self.code, self.length, self.complete, self.data
        )


class IncompleteOptionValue(object):
    """Raw value of an option whose payload was absent or not fully written."""

    __slots__ = ("code", "raw", "expected_length", "reason")

    state = StatisticState.INCOMPLETE

    def __init__(self, code, raw, expected_length=None, reason=None):
        self.code = code
        self.raw = raw
        self.expected_length = expected_length
        self.reason = reason

    @property
    def value(self):
        return None

    @property
    def complete(self):
        return False

    @property
    def actual_length(self):
        return len(self.raw)

    def __eq__(self, other):
        if other is StatisticState.INCOMPLETE:
            return True
        if isinstance(other, IncompleteOptionValue):
            return self.code == other.code and self.raw == other.raw
        return NotImplemented

    def __hash__(self):
        return hash((self.code, self.raw))

    def __bytes__(self):
        return self.raw

    def __repr__(self):
        return (
            "IncompleteOptionValue(code={!r}, raw={!r}, expected_length={!r})".format(
                self.code, self.raw, self.expected_length
            )
        )


class StatisticRecord(object):
    """A statistic and the state in which it was found.

    value is an integer only for ZERO and PRESENT records.  It is
    None for MISSING and INCOMPLETE records; state is what
    distinguishes those two cases.  raw keeps the bytes read from the
    file (including a deliberately incomplete payload) for lossless writes.
    """

    __slots__ = (
        "name",
        "code",
        "state",
        "value",
        "raw",
        "expected_length",
        "actual_length",
        "reason",
    )

    def __init__(
        self,
        name,
        code,
        state,
        value=None,
        raw=None,
        expected_length=None,
        actual_length=None,
        reason=None,
    ):
        self.name = name
        self.code = code
        self.state = state
        self.value = value
        self.raw = raw
        self.expected_length = expected_length
        self.actual_length = actual_length
        self.reason = reason

    @property
    def complete(self):
        return self.state not in (
            StatisticState.MISSING,
            StatisticState.INCOMPLETE,
        )

    @property
    def status(self):
        return self.state

    @property
    def is_complete(self):
        return self.complete

    @property
    def present(self):
        return self.state != StatisticState.MISSING

    @property
    def is_present(self):
        return self.present

    @property
    def is_zero(self):
        return self.state == StatisticState.ZERO

    @property
    def is_missing(self):
        return self.state == StatisticState.MISSING

    @property
    def is_incomplete(self):
        return self.state == StatisticState.INCOMPLETE

    def as_tuple(self):
        """Return (state, value), convenient for small consumers."""

        return self.state, self.value

    def __iter__(self):
        return iter(self.as_tuple())

    def __eq__(self, other):
        if isinstance(other, StatisticRecord):
            return (
                self.name,
                self.state,
                self.value,
                self.raw,
            ) == (
                other.name,
                other.state,
                other.value,
                other.raw,
            )
        if isinstance(other, StatisticState):
            return self.state == other
        if other is None:
            return self.value is None
        return self.value == other

    def __hash__(self):
        return hash((self.name, self.state, self.value, self.raw))

    def __int__(self):
        if self.value is None:
            raise ValueError("statistic {!r} has no integer value".format(self.name))
        return self.value

    def __bool__(self):
        return self.value is not None and self.value != 0

    __nonzero__ = __bool__

    def __repr__(self):
        return (
            "StatisticRecord(name={!r}, state={!r}, value={!r}, "
            "expected_length={!r}, actual_length={!r})"
        ).format(
            self.name,
            self.state,
            self.value,
            self.expected_length,
            self.actual_length,
        )


class Statistics(Mapping):
    """Read-only mapping of statistic names to StatisticRecord."""

    __slots__ = ("_options", "_names")

    def __init__(self, options, names):
        self._options = options
        self._names = tuple(names)

    def __getitem__(self, name):
        if name not in self._names:
            raise KeyError(name)
        return self._options.get_statistic(name)

    def __iter__(self):
        return iter(self._names)

    def __len__(self):
        return len(self._names)

    def state(self, name):
        return self[name].state

    def value(self, name):
        return self[name].value

    def set(self, name, value, raw=None):
        """Set a statistic using a value or missing/incomplete state."""

        if name not in self._names:
            raise KeyError(name)
        self._options.set_statistic(name, value, raw=raw)

    def states(self):
        return {name: self[name].state for name in self._names}

    def values(self):
        return {name: self[name].value for name in self._names}

    def records(self):
        return {name: self[name] for name in self._names}

    def __repr__(self):
        return "Statistics({!r})".format(self.records())


def _padding(length, alignment=4):
    return (alignment - (length % alignment)) % alignment


def iter_option_entries(stream, endianness="="):
    """Yield options from stream one at a time, including a final
    incomplete entry when the option list is cut off.

    Only the current option is buffered, which makes this suitable for long
    statistics streams.  A truncated option is yielded before iteration
    stops; already yielded entries are never read again.
    """

    while True:
        header = stream.read(4)
        if not header:
            return

        if len(header) < 4:
            yield OptionEntry(
                None, header, length=None, complete=False, error="truncated header"
            )
            return

        code, length = struct.unpack(endianness + "HH", header)

        if code == 0:  # opt_endofopt
            return

        padded_length = length + _padding(length)
        payload = stream.read(padded_length)

        if len(payload) < padded_length:
            # Keep the bytes that really exist.  If the value itself was
            # complete and only padding is missing, the option still has a
            # usable value; mark that separately in error.
            value_complete = len(payload) >= length
            yield OptionEntry(
                code,
                payload[:length],
                length=length,
                complete=value_complete,
                error=None if value_complete else "truncated value",
            )
            return

        yield OptionEntry(code, payload[:length], length=length, complete=True)


def read_option_entries(stream, endianness="="):
    """Materialize iter_option_entries as a list."""

    return list(iter_option_entries(stream, endianness))


def get_statistic(options_or_block, name):
    """Return one StatisticRecord from an Options object or stats block."""

    target = getattr(options_or_block, "options", options_or_block)
    return target.get_statistic(name)


def statistic_state(options_or_block, name):
    """Return only the state for one statistic."""

    return get_statistic(options_or_block, name).state


def iter_statistics(options_or_block, names=None):
    """Yield StatisticRecords one at a time."""

    target = getattr(options_or_block, "options", options_or_block)
    return target.iter_statistics(names)
