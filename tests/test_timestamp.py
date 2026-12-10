import calendar
import tracemalloc
from dataclasses import dataclass
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from io import BytesIO

import pytest

import betterproto
from betterproto import (
    SIZE_DELIMITED,
    InvalidTimestampError,
    TimestampOutOfRangeError,
    _Timestamp,
)
from betterproto.lib.google.protobuf import Timestamp


@pytest.mark.parametrize(
    "dt",
    [
        datetime(2023, 10, 11, 9, 41, 12, tzinfo=timezone.utc),
        datetime.now(timezone.utc),
        # potential issue with floating point precision:
        datetime(2242, 12, 31, 23, 0, 0, 1, tzinfo=timezone.utc),
        # potential issue with negative timestamps:
        datetime(1969, 12, 31, 23, 0, 0, 1, tzinfo=timezone.utc),
    ],
)
def test_timestamp_to_datetime_and_back(dt: datetime):
    """
    Make sure converting a datetime to a protobuf timestamp message
    and then back again ends up with the same datetime.
    """
    assert _Timestamp.from_datetime(dt).to_datetime() == dt


@dataclass
class Record(betterproto.Message):
    """An archived record as the business code sees it."""

    seq: int = betterproto.int32_field(1)
    ts: datetime = betterproto.message_field(2)


@dataclass
class RawRecord(betterproto.Message):
    """The same archive record with the raw timestamp encoding exposed."""

    seq: int = betterproto.int32_field(1)
    ts: Timestamp = betterproto.message_field(2)


def inspect_and_renumber(data: bytes, seq: int) -> bytes:
    """Parse one archived record, change only its sequence number, re-encode."""
    record = Record().parse(data)
    record.seq = seq
    return bytes(record)


def test_unedited_timestamp_keeps_exact_nanos():
    # An inspection only renumbers the record 7 -> 8.
    out = inspect_and_renumber(
        bytes(RawRecord(seq=7, ts=Timestamp(seconds=1_700_000_000, nanos=123_456_789))),
        seq=8,
    )
    check = RawRecord().parse(out)
    assert check.seq == 8
    assert check.ts.seconds == 1_700_000_000
    # The original nanoseconds survive, not just the microsecond display value.
    assert check.ts.nanos == 123_456_789


def test_unedited_timestamp_microsecond_display_unchanged():
    record = Record().parse(
        bytes(RawRecord(seq=7, ts=Timestamp(seconds=1_700_000_000, nanos=123_456_789)))
    )
    # Business code keeps seeing a normal datetime with microsecond resolution.
    assert isinstance(record.ts, datetime)
    assert record.ts == datetime(2023, 11, 14, 22, 13, 20, 123456, tzinfo=timezone.utc)


def test_adjacent_nanos_stay_distinguishable_and_ordered():
    samples = [
        (1_700_000_000, 123_456_789),
        (1_700_000_000, 123_456_790),  # adjacent nanosecond
        (1_700_000_000, 999_999_999),  # just before a second boundary
        (1_700_000_001, 0),  # just after it
    ]
    merged = [
        RawRecord()
        .parse(inspect_and_renumber(bytes(RawRecord(seq=7, ts=Timestamp(*sample))), 8))
        .ts
        for sample in samples
    ]
    points = [(ts.seconds, ts.nanos) for ts in merged]
    # No two originally distinct records collapse onto the same point.
    assert len(set(points)) == len(samples)
    assert points == sorted(points)


def test_edited_timestamp_serializes_new_seconds_and_nanos():
    record = Record().parse(
        bytes(RawRecord(seq=7, ts=Timestamp(seconds=1_700_000_000, nanos=123_456_789)))
    )
    record.ts = datetime(2024, 1, 2, 3, 4, 5, 654321, tzinfo=timezone.utc)
    check = RawRecord().parse(bytes(record))
    assert check.ts.seconds == calendar.timegm((2024, 1, 2, 3, 4, 5, 0, 0, 0))
    assert check.ts.nanos == 654_321_000


def test_timestamp_edited_by_arithmetic_drops_remembered_nanos():
    record = Record().parse(
        bytes(RawRecord(seq=7, ts=Timestamp(seconds=1_700_000_000, nanos=123_456_789)))
    )
    record.ts = record.ts + timedelta(seconds=1)
    check = RawRecord().parse(bytes(record))
    assert check.ts.seconds == 1_700_000_001
    # The edit produces a plain datetime: microsecond resolution only.
    assert check.ts.nanos == 123_456_000


def test_epoch_with_submicrosecond_nanos_preserved():
    out = inspect_and_renumber(
        bytes(RawRecord(seq=7, ts=Timestamp(seconds=0, nanos=5))), seq=8
    )
    check = RawRecord().parse(out)
    assert check.ts.seconds == 0
    assert check.ts.nanos == 5


def test_to_json_keeps_exact_nanos():
    record = Record().parse(
        bytes(RawRecord(seq=7, ts=Timestamp(seconds=1_700_000_000, nanos=123_456_789)))
    )
    assert '"2023-11-14T22:13:20.123456789Z"' in record.to_json()


@pytest.mark.parametrize("nanos", [-1, 1_000_000_000, 2_000_000_000])
def test_nonexistent_time_rejected(nanos: int):
    # A nanosecond fraction outside [0, 999999999] cannot exist.
    with pytest.raises(InvalidTimestampError):
        Record().parse(bytes(RawRecord(seq=7, ts=Timestamp(seconds=0, nanos=nanos))))


@pytest.mark.parametrize(
    "seconds",
    [
        253_402_300_800,  # one second past 9999-12-31T23:59:59Z
        -62_135_596_801,  # one second before 0001-01-01T00:00:00Z
        2**40,
    ],
)
def test_out_of_range_time_rejected(seconds: int):
    with pytest.raises(TimestampOutOfRangeError):
        Record().parse(bytes(RawRecord(seq=7, ts=Timestamp(seconds=seconds, nanos=0))))


def test_invalid_timestamp_errors_are_distinguishable():
    assert issubclass(InvalidTimestampError, ValueError)
    assert issubclass(TimestampOutOfRangeError, ValueError)
    assert not issubclass(InvalidTimestampError, TimestampOutOfRangeError)
    assert not issubclass(TimestampOutOfRangeError, InvalidTimestampError)


@pytest.mark.parametrize(
    "seconds, nanos",
    [
        (-1, 999_999_999),  # 1969-12-31T23:59:59.999999999Z
        (-1, 1),  # last nanoseconds before the epoch
        (-2_208_988_800, 123_456_789),  # 1900-01-01, historical date
        (-62_135_596_800, 0),  # 0001-01-01T00:00:00Z, minimum legal value
    ],
)
def test_legal_negative_seconds_roundtrip(seconds: int, nanos: int):
    out = inspect_and_renumber(
        bytes(RawRecord(seq=7, ts=Timestamp(seconds=seconds, nanos=nanos))), seq=8
    )
    check = RawRecord().parse(out)
    # Valid values can be serialized again, bit for bit.
    assert check.ts.seconds == seconds
    assert check.ts.nanos == nanos


def mixed_timestamp(i: int):
    """Adjacent nanos, second boundaries and historical dates, mixed together."""
    kind = i % 4
    if kind == 0:
        return 1_700_000_000, 123_456_780 + (i % 10)  # adjacent nanoseconds
    if kind == 1:
        return 1_700_000_000, 999_999_999  # last nanosecond of a second
    if kind == 2:
        return 1_700_000_001, i % 1_000  # just after the boundary
    return -2_208_988_800 + i, 987_654_321  # historical dates (year 1900)


def test_streaming_conversion_preserves_nanos_within_heap_budget():
    count = 50_000
    heap_budget = 4 * 1024 * 1024

    # The archive and its index are built before anything is measured.
    archive = BytesIO()
    expected = []
    for i in range(count):
        seconds, nanos = mixed_timestamp(i)
        RawRecord(seq=7, ts=Timestamp(seconds=seconds, nanos=nanos)).dump(
            archive, delimit=SIZE_DELIMITED
        )
        expected.append((seconds, nanos))
    archive.seek(0)

    def convert(stream):
        # Records are delivered one at a time; no copy of the raw archive is
        # kept around to preserve the timestamps.
        while True:
            try:
                record = Record().load(stream, SIZE_DELIMITED)
            except EOFError:
                return
            record.seq = 8  # the inspection only renumbers the record
            yield bytes(record)

    tracemalloc.start()
    try:
        baseline, _ = tracemalloc.get_traced_memory()
        peak = baseline
        delivered = 0
        for delivered, payload in enumerate(convert(archive), start=1):
            # Only the time encoding of this record is checked, then the
            # record is released before the next one is delivered.
            check = RawRecord().parse(payload)
            assert check.seq == 8
            assert (check.ts.seconds, check.ts.nanos) == expected[delivered - 1]
            current, _ = tracemalloc.get_traced_memory()
            peak = max(peak, current)
    finally:
        tracemalloc.stop()

    assert delivered == count
    assert peak - baseline <= heap_budget
