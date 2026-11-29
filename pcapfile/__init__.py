
class Error(Exception):
    pass


class InvalidEncoding(Error):
    pass


class UnknownMagicNumber(Error):
    pass


class InvalidHeader(Error):
    pass


# Optional wrapped-timestamp helpers are re-exported for convenience.  The
# normal Reader path does not depend on them and keeps raw pcap values intact.
from pcapfile.timeinterpret import (  # noqa: E402
    Anchor, CaptureWindow, Conflict, Constraint, InconsistentTimeModel,
    Interpretation, InterpretationResult, RawTimestamp, TimeInterpretation,
    TimeInterpretationError, TimeInterpretationResult, TimeInterpreter,
    TimeWindow, TimestampInterpreter, UnboundedTimeModel, WrapModel, WrapSpec,
    interpret, interpret_packets, interpret_savefile, interpret_time,
    interpret_timestamps, resolve, resolve_wraps, unwrap, unwrap_timestamps)


__all__ = [
    'Error', 'InvalidEncoding', 'UnknownMagicNumber', 'InvalidHeader',
    'Anchor', 'CaptureWindow', 'Conflict', 'Constraint',
    'InconsistentTimeModel', 'Interpretation', 'InterpretationResult',
    'RawTimestamp', 'TimeInterpretation', 'TimeInterpretationError',
    'TimeInterpretationResult', 'TimeInterpreter', 'TimeWindow',
    'TimestampInterpreter', 'UnboundedTimeModel', 'WrapModel', 'WrapSpec',
    'interpret', 'interpret_packets', 'interpret_savefile', 'interpret_time',
    'interpret_timestamps', 'resolve', 'resolve_wraps', 'unwrap',
    'unwrap_timestamps',
]
