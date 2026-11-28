"""
Continuity evidence for offline EVTX analysis.

An auditor looking at two events often wants to know whether the time
between them is a real observation gap (the collector was running and
verifiably recorded nothing) or simply an unknown interval (the file
cannot prove what happened). Naive reports treat every blank between
events as "nothing happened", which overstates the evidence.

This module attaches continuity evidence to pairs of records. A gap is
only marked CONFIRMED_GAP when the record positions (adjacent record
numbers inside intact, checksummed chunks) and a scenario-declared
trusted collection window both vouch for it. Every other pair is
assigned to UNKNOWN, along with the reasons the gap cannot be proven.
"""

from __future__ import absolute_import

import enum
import datetime
import dataclasses


class GapVerdict(enum.Enum):
    """
    The conclusion an auditor may draw about the interval between
    two records.
    """

    #: record positions and the trusted collection window prove the
    #: collector observed nothing between the two records.
    CONFIRMED_GAP = "confirmed_gap"

    #: the file cannot prove what happened between the two records;
    #: the interval must be treated as unknown, not as "nothing happened".
    UNKNOWN = "unknown"


def _as_utc(timestamp):
    """
    @param timestamp: A datetime, naive datetimes are assumed to be UTC.
    @return An aware datetime in UTC.
    """
    if timestamp.tzinfo is None:
        return timestamp.replace(tzinfo=datetime.timezone.utc)
    return timestamp.astimezone(datetime.timezone.utc)


@dataclasses.dataclass(frozen=True)
class TrustedWindow:
    """
    A scenario declaration by the analyst: the interval during which the
    event collector is trusted to have been running and recording.

    Gaps outside a declared window can never be confirmed, because there
    is no basis to trust that silence means "nothing happened".
    """

    start: datetime.datetime
    end: datetime.datetime
    source: str = "scenario declaration"

    def __post_init__(self):
        object.__setattr__(self, "start", _as_utc(self.start))
        object.__setattr__(self, "end", _as_utc(self.end))
        if self.end < self.start:
            raise ValueError("trusted window end must not precede its start")

    def contains(self, timestamp):
        """
        @param timestamp: A datetime.
        @return True if the timestamp falls within this window (inclusive).
        """
        return self.start <= _as_utc(timestamp) <= self.end


@dataclasses.dataclass(frozen=True)
class GapAssessment:
    """
    The continuity verdict for the interval between two records,
    together with the evidence that supports it.
    """

    left_record_num: int
    right_record_num: int
    left_timestamp: datetime.datetime
    right_timestamp: datetime.datetime
    verdict: GapVerdict
    #: for CONFIRMED_GAP: the evidence that proves the gap.
    #: for UNKNOWN: the deficiencies that prevent proving it.
    reasons: tuple

    @property
    def delta(self):
        """
        @return The timedelta between the two record timestamps.
        """
        return self.right_timestamp - self.left_timestamp


def _check_record_positions(left, right, evidence, deficiencies):
    if right.record_num() == left.record_num() + 1:
        evidence.append(
            "record numbers %d and %d are adjacent: no record ID was ever issued between them"
            % (left.record_num(), right.record_num())
        )
    else:
        missing = right.record_num() - left.record_num() - 1
        deficiencies.append(
            "record numbers %d and %d are not adjacent: %d record ID(s) are unaccounted for"
            % (left.record_num(), right.record_num(), max(missing, 0))
        )


def _check_record_integrity(left, right, evidence, deficiencies):
    for record in (left, right):
        if record.verify():
            evidence.append("record %d passes structural verification (size fields agree)" % record.record_num())
        else:
            deficiencies.append("record %d fails structural verification (size fields disagree)" % record.record_num())


def _check_chunk_integrity(left, right, evidence, deficiencies):
    left_chunk = left._chunk
    right_chunk = right._chunk
    for record, chunk in ((left, left_chunk), (right, right_chunk)):
        if chunk is None:
            deficiencies.append("record %d is not associated with a chunk" % record.record_num())
            continue
        if chunk.verify():
            evidence.append(
                "chunk containing record %d passes header and data checksum verification" % record.record_num()
            )
        else:
            deficiencies.append("chunk containing record %d fails checksum verification" % record.record_num())
        first = chunk.log_first_record_number()
        last = chunk.log_last_record_number()
        if first <= record.record_num() <= last:
            evidence.append(
                "record %d lies within its chunk's declared log range [%d, %d]" % (record.record_num(), first, last)
            )
        else:
            deficiencies.append(
                "record %d lies outside its chunk's declared log range [%d, %d]" % (record.record_num(), first, last)
            )
    if left_chunk is not None and right_chunk is not None and left_chunk is not right_chunk:
        boundary_ok = (
            left.record_num() == left_chunk.log_last_record_number()
            and right.record_num() == right_chunk.log_first_record_number()
        )
        if boundary_ok:
            evidence.append(
                "records %d and %d sit exactly on the shared boundary of their chunks: "
                "no room for a missing record between chunks" % (left.record_num(), right.record_num())
            )
        else:
            deficiencies.append(
                "records %d and %d do not sit on the shared boundary of their chunks: "
                "records may be missing between chunks" % (left.record_num(), right.record_num())
            )


def _check_timestamps(left, right, evidence, deficiencies):
    if right.timestamp() >= left.timestamp():
        evidence.append(
            "timestamps are monotonic: %s <= %s" % (left.timestamp().isoformat(), right.timestamp().isoformat())
        )
    else:
        deficiencies.append(
            "timestamps are not monotonic: %s follows %s"
            % (right.timestamp().isoformat(), left.timestamp().isoformat())
        )


def _check_trusted_window(left, right, trusted_window, evidence, deficiencies):
    if trusted_window is None:
        deficiencies.append(
            "no trusted collection window declared: cannot confirm the collector " "was trustworthy during the interval"
        )
        return
    for record in (left, right):
        if trusted_window.contains(record.timestamp()):
            evidence.append(
                "record %d timestamp %s lies within the trusted collection window "
                "[%s, %s] (%s)"
                % (
                    record.record_num(),
                    record.timestamp().isoformat(),
                    trusted_window.start.isoformat(),
                    trusted_window.end.isoformat(),
                    trusted_window.source,
                )
            )
        else:
            deficiencies.append(
                "record %d timestamp %s lies outside the trusted collection window "
                "[%s, %s] (%s)"
                % (
                    record.record_num(),
                    record.timestamp().isoformat(),
                    trusted_window.start.isoformat(),
                    trusted_window.end.isoformat(),
                    trusted_window.source,
                )
            )


def assess_gap(left, right, trusted_window=None):
    """
    Assess whether the interval between two records is a confirmed
    observation gap or an unknown interval.

    A gap is CONFIRMED_GAP only when all of the following hold:
      - the record numbers are adjacent (no record ID was issued between them),
      - both records pass structural verification,
      - both records live in chunks that pass checksum verification and
        whose declared log ranges are consistent with the record positions,
      - the timestamps are monotonic,
      - both timestamps lie within a declared trusted collection window.

    Otherwise the interval is UNKNOWN and the deficiencies are reported.

    @type left: Evtx.Evtx.Record
    @type right: Evtx.Evtx.Record
    @type trusted_window: TrustedWindow or None
    @rtype GapAssessment
    """
    evidence = []
    deficiencies = []
    _check_record_positions(left, right, evidence, deficiencies)
    _check_record_integrity(left, right, evidence, deficiencies)
    _check_chunk_integrity(left, right, evidence, deficiencies)
    _check_timestamps(left, right, evidence, deficiencies)
    _check_trusted_window(left, right, trusted_window, evidence, deficiencies)

    if deficiencies:
        verdict = GapVerdict.UNKNOWN
        reasons = tuple(deficiencies)
    else:
        verdict = GapVerdict.CONFIRMED_GAP
        reasons = tuple(evidence)
    return GapAssessment(
        left_record_num=left.record_num(),
        right_record_num=right.record_num(),
        left_timestamp=left.timestamp(),
        right_timestamp=right.timestamp(),
        verdict=verdict,
        reasons=reasons,
    )


def assess_record_sequence(records, trusted_window=None):
    """
    Assess the gap between each consecutive pair of records.

    @type records: iterable of Evtx.Evtx.Record
    @type trusted_window: TrustedWindow or None
    @rtype generator of GapAssessment
    """
    previous = None
    for record in records:
        if previous is not None:
            yield assess_gap(previous, record, trusted_window=trusted_window)
        previous = record
