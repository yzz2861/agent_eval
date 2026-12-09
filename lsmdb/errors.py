"""Exception hierarchy for lsmdb."""


class LSMDBError(Exception):
    """Base class for all lsmdb errors."""


class CorruptionError(LSMDBError):
    """On-disk data failed an integrity check (CRC, magic, footer)."""


class UnavailableDataError(CorruptionError):
    """A read cannot be proven against one or more unavailable segments.

    ``CorruptionError`` is the parent so existing callers that treat damaged
    on-disk data as corruption keep working.  The extra attributes describe
    exactly what could not be established:

    * ``key`` / ``lo`` / ``hi``: the requested point or half-open range.
    * ``ranges``: ``UnavailableRange`` objects that may contain the answer (or
      may contain a newer version / tombstone).
    * ``reason``: a human-readable explanation.
    """

    def __init__(self, message, key=None, lo=None, hi=None, ranges=None,
                 reason=None):
        super().__init__(message)
        self.key = key
        self.lo = lo
        self.hi = hi
        self.ranges = list(ranges or ())
        self.unavailable_ranges = self.ranges
        self.uncertain_ranges = self.ranges
        self.unavailable = self.ranges
        self.segments = self.ranges
        self.reason = reason


# Common spellings used by callers for the same fail-closed condition.
UnavailableError = UnavailableDataError
UncertainReadError = UnavailableDataError
UnprovenReadError = UnavailableDataError
SegmentUnavailableError = UnavailableDataError
DataUnavailableError = UnavailableDataError
IncompleteDataError = UnavailableDataError


class DatabaseLockedError(LSMDBError):
    """Another process already holds the directory lock."""


class ClosedError(LSMDBError):
    """Operation attempted on a closed database."""
