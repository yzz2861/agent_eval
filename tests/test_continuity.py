import datetime

import pytest

import Evtx.Evtx as evtx
import Evtx.Continuity as continuity


def collect_records(buf):
    """
    parse all records from an evtx file buffer, in file order.

    Args:
      buf (bytes): the contents of an evtx file.

    Returns:
      list: the records of the file.
    """
    fh = evtx.FileHeader(buf, 0x0)
    return [record for chunk in fh.chunks() for record in chunk.records()]


def window_around(*timestamps):
    """
    build a trusted collection window covering the given timestamps.

    Args:
      timestamps: the datetimes the window must cover.

    Returns:
      TrustedWindow: a window covering the timestamps with one day of slack.
    """
    slack = datetime.timedelta(days=1)
    return continuity.TrustedWindow(
        start=min(timestamps) - slack,
        end=max(timestamps) + slack,
        source="test scenario declaration",
    )


def first_wide_pair(records, min_seconds=60.0):
    """
    find the first pair of consecutive records at least min_seconds apart.

    Args:
      records (list): the records to scan.
      min_seconds (float): the minimum gap width.

    Returns:
      tuple: the (left, right) records.
    """
    for left, right in zip(records, records[1:]):
        if (right.timestamp() - left.timestamp()).total_seconds() >= min_seconds:
            return left, right
    raise AssertionError("no sufficiently wide adjacent pair found")


def test_trusted_window_requires_ordered_bounds():
    """
    a trusted window whose end precedes its start is rejected.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    with pytest.raises(ValueError):
        continuity.TrustedWindow(start=now, end=now - datetime.timedelta(seconds=1))


def test_adjacent_pair_within_trusted_window_is_confirmed(security):
    """
    two legitimate adjacent records inside a declared trusted window
    yield a confirmed observation gap.

    Args:
      security (bytes): the security.evtx test file contents. pytest fixture.
    """
    records = collect_records(security)
    left, right = first_wide_pair(records)
    window = window_around(left.timestamp(), right.timestamp())

    assessment = continuity.assess_gap(left, right, trusted_window=window)

    assert assessment.verdict == continuity.GapVerdict.CONFIRMED_GAP
    assert assessment.left_record_num + 1 == assessment.right_record_num
    assert assessment.delta == right.timestamp() - left.timestamp()
    assert assessment.delta.total_seconds() >= 60.0


def test_same_pair_without_trusted_window_is_unknown(security):
    """
    the same pair of records, with the same time difference, cannot be
    confirmed when no trusted collection window is declared.

    Args:
      security (bytes): the security.evtx test file contents. pytest fixture.
    """
    records = collect_records(security)
    left, right = first_wide_pair(records)

    assessment = continuity.assess_gap(left, right)

    assert assessment.verdict == continuity.GapVerdict.UNKNOWN
    assert any("trusted collection window" in reason for reason in assessment.reasons)


def test_same_pair_outside_trusted_window_is_unknown(security):
    """
    the same time difference leads to a different conclusion when the
    scenario declaration does not cover the interval.

    Args:
      security (bytes): the security.evtx test file contents. pytest fixture.
    """
    records = collect_records(security)
    left, right = first_wide_pair(records)
    window = continuity.TrustedWindow(
        start=left.timestamp() - datetime.timedelta(days=1),
        end=left.timestamp(),
        source="test scenario declaration",
    )

    assessment = continuity.assess_gap(left, right, trusted_window=window)

    assert assessment.verdict == continuity.GapVerdict.UNKNOWN
    assert any("outside the trusted collection window" in reason for reason in assessment.reasons)


def test_non_adjacent_record_numbers_are_unknown(security):
    """
    even inside a trusted window, a gap between non-adjacent record
    numbers cannot be confirmed.

    Args:
      security (bytes): the security.evtx test file contents. pytest fixture.
    """
    records = collect_records(security)
    left, _, right = records[0], records[1], records[2]
    window = window_around(left.timestamp(), right.timestamp())

    assessment = continuity.assess_gap(left, right, trusted_window=window)

    assert assessment.verdict == continuity.GapVerdict.UNKNOWN
    assert any("not adjacent" in reason for reason in assessment.reasons)


def test_cross_chunk_adjacent_pair_is_confirmed(security):
    """
    adjacency across a chunk boundary is still provable when both chunk
    headers agree on the boundary record numbers.

    Args:
      security (bytes): the security.evtx test file contents. pytest fixture.
    """
    records = collect_records(security)
    pair = None
    for left, right in zip(records, records[1:]):
        if left._chunk is not right._chunk:
            pair = (left, right)
            break
    assert pair is not None
    left, right = pair
    window = window_around(left.timestamp(), right.timestamp())

    assessment = continuity.assess_gap(left, right, trusted_window=window)

    assert assessment.verdict == continuity.GapVerdict.CONFIRMED_GAP
    assert any("boundary" in reason for reason in assessment.reasons)


def test_corrupted_chunk_forces_unknown(security):
    """
    a single corrupted byte in the chunk data destroys the continuity
    evidence, so the gap falls back to unknown.

    Args:
      security (bytes): the security.evtx test file contents. pytest fixture.
    """
    mutated = bytearray(security)
    records = collect_records(bytes(mutated))
    left, right = records[0], records[1]
    # corrupt one byte of the second record's payload.
    mutated[right._offset + 0x20] ^= 0xFF
    mutated_records = collect_records(bytes(mutated))
    window = window_around(left.timestamp(), right.timestamp())

    assessment = continuity.assess_gap(mutated_records[0], mutated_records[1], trusted_window=window)

    assert assessment.verdict == continuity.GapVerdict.UNKNOWN
    assert any("checksum" in reason for reason in assessment.reasons)


def test_sequence_assessment_assigns_every_gap(security):
    """
    every consecutive pair receives a verdict, and the same time
    differences flip from unknown to confirmed once a scenario declares
    a trusted collection window.

    Args:
      security (bytes): the security.evtx test file contents. pytest fixture.
    """
    records = collect_records(security)
    full_window = window_around(records[0].timestamp(), records[-1].timestamp())

    without_window = list(continuity.assess_record_sequence(records))
    with_window = list(continuity.assess_record_sequence(records, trusted_window=full_window))

    assert len(without_window) == len(records) - 1
    assert len(with_window) == len(records) - 1
    assert all(a.verdict == continuity.GapVerdict.UNKNOWN for a in without_window)
    assert any(a.verdict == continuity.GapVerdict.CONFIRMED_GAP for a in with_window)
    # the assessed time differences are identical; only the evidence differs.
    assert [a.delta for a in without_window] == [a.delta for a in with_window]
