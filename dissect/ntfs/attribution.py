from __future__ import annotations

import csv
from dataclasses import dataclass
from typing import TYPE_CHECKING

from dissect.ntfs.c_ntfs import FILE_RECORD_SEGMENT_IN_USE, c_ntfs
from dissect.ntfs.exceptions import MftNotAvailableError
from dissect.ntfs.util import segment_reference

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import datetime
    from typing import TextIO

    from dissect.ntfs.mft import MftRecord
    from dissect.ntfs.ntfs import NTFS
    from dissect.ntfs.usnjrnl import UsnRecord

USN_REASON = c_ntfs.USN_REASON

# A record generation is uniquely identified by its segment number and sequence number.
# Segment numbers get reused after a record is freed, so the sequence number (the
# "generation") is required to tell events for different occupants of the same segment apart.
RecordKey = tuple[int, int]

ATTRIBUTION_FIELDS = [
    "segment",
    "sequence",
    "filename",
    "full_path",
    "extents",
    "event_count",
    "first_timestamp",
    "last_timestamp",
    "last_usn",
    "last_reason",
    "deleted",
    "deallocated_at",
]

UNATTRIBUTED_FIELDS = [
    "kind",
    "segment",
    "sequence",
    "filename",
    "event_count",
    "first_timestamp",
    "last_timestamp",
    "detail",
]


@dataclass
class Attribution:
    """The last trusted attribution of an unallocated MFT record.

    Represents one freed record generation (segment number + sequence number) for which
    journal events within the event window still prove where it belonged and, if a
    USN_REASON_FILE_DELETE event was seen, when it provably lost its allocation.
    """

    segment: int
    sequence: int
    filename: str | None
    full_path: str | None
    extents: tuple[tuple[int, int], ...]
    event_count: int
    first_timestamp: datetime
    last_timestamp: datetime
    last_usn: int
    last_reason: USN_REASON
    deleted: bool
    deallocated_at: datetime | None


@dataclass
class UnattributedEvidence:
    """Evidence that cannot (yet) be attributed to a record generation.

    Either an unallocated MFT record without any journal events inside the event window
    (kind unallocated_record), or journal events referencing a record generation that is
    no longer present in the MFT because the segment was reused (kind orphaned_event).
    """

    kind: str
    segment: int
    sequence: int
    filename: str | None
    event_count: int
    first_timestamp: datetime | None
    last_timestamp: datetime | None
    detail: str


class MftAttribution:
    """Correlate unallocated MFT records with USN journal events.

    Joins three sources on a volume:
    - the MFT, enumerating all record generations, allocated or not;
    - the extent allocation (dataruns) of those records;
    - the event enumeration of the UsnJrnl $J change journal.

    The event history window (start/end) is allowed to be narrower than the object
    positions: records whose events fall outside the window are not dropped, but reported
    as unattributed evidence instead. Reused record numbers are interpreted by generation,
    i.e. events are matched to records on both segment number and sequence number.

    Args:
        ntfs: An NTFS instance with an MFT and, optionally, a USN journal.
        start: Optional inclusive start of the event history window.
        end: Optional inclusive end of the event history window.
    """

    def __init__(self, ntfs: NTFS, start: datetime | None = None, end: datetime | None = None):
        if not ntfs.mft:
            raise MftNotAvailableError("Attribution requires an MFT")

        self.ntfs = ntfs
        self.start = start
        self.end = end

        self._records: dict[RecordKey, MftRecord] | None = None
        self._events: dict[RecordKey, list[UsnRecord]] | None = None

    def _build(self) -> None:
        records = {}
        for record in self.ntfs.mft.segments():
            records[(record.segment, record.header.SequenceNumber)] = record

        events: dict[RecordKey, list[UsnRecord]] = {}
        if self.ntfs.usnjrnl:
            for event in self.ntfs.usnjrnl.records():
                timestamp = event.timestamp
                if self.start is not None and timestamp < self.start:
                    continue
                if self.end is not None and timestamp > self.end:
                    continue

                reference = event.record.FileReferenceNumber
                key = (segment_reference(reference), reference.SequenceNumber)
                events.setdefault(key, []).append(event)

        for event_list in events.values():
            event_list.sort(key=lambda event: event.record.Usn)

        self._records = records
        self._events = events

    @property
    def records(self) -> dict[RecordKey, MftRecord]:
        """All record generations currently present in the MFT, keyed by segment and sequence number."""
        if self._records is None:
            self._build()
        return self._records

    @property
    def events(self) -> dict[RecordKey, list[UsnRecord]]:
        """Journal events within the event window, grouped by record generation."""
        if self._events is None:
            self._build()
        return self._events

    def attributions(self) -> Iterator[Attribution]:
        """Yield the last trusted attribution for every unallocated record with matching journal events.

        Rows are ordered by segment number.
        """
        for key in sorted(self.records):
            record = self.records[key]
            if record.header.Flags & FILE_RECORD_SEGMENT_IN_USE:
                continue

            events = self.events.get(key)
            if not events:
                continue

            delete_events = [event for event in events if event.record.Reason & USN_REASON.FILE_DELETE]
            deallocated_at = delete_events[-1].timestamp if delete_events else None

            yield Attribution(
                segment=key[0],
                sequence=key[1],
                filename=_safe_filename(record),
                full_path=_safe_full_path(record),
                extents=_safe_extents(record),
                event_count=len(events),
                first_timestamp=events[0].timestamp,
                last_timestamp=events[-1].timestamp,
                last_usn=events[-1].record.Usn,
                last_reason=events[-1].record.Reason,
                deleted=bool(delete_events),
                deallocated_at=deallocated_at,
            )

    def unattributed(self) -> Iterator[UnattributedEvidence]:
        """Yield evidence that cannot be attributed to a record generation.

        This covers unallocated records without journal events inside the event window, as well as
        journal events for record generations that are no longer present in the MFT. Rows are
        ordered by segment number.
        """
        rows = []

        for key, record in self.records.items():
            if record.header.Flags & FILE_RECORD_SEGMENT_IN_USE:
                continue
            if key in self.events:
                continue

            rows.append(
                UnattributedEvidence(
                    kind="unallocated_record",
                    segment=key[0],
                    sequence=key[1],
                    filename=_safe_filename(record),
                    event_count=0,
                    first_timestamp=None,
                    last_timestamp=None,
                    detail="no journal events for this record generation within the event window",
                )
            )

        for key, events in self.events.items():
            if key in self.records:
                continue

            rows.append(
                UnattributedEvidence(
                    kind="orphaned_event",
                    segment=key[0],
                    sequence=key[1],
                    filename=events[-1].filename,
                    event_count=len(events),
                    first_timestamp=events[0].timestamp,
                    last_timestamp=events[-1].timestamp,
                    detail="events reference a record generation that is no longer present in the MFT (segment reused)",
                )
            )

        yield from sorted(rows, key=lambda row: (row.segment, row.sequence))

    def export(self, attributions_fh: TextIO, unattributed_fh: TextIO) -> None:
        """Export both tables as CSV.

        Args:
            attributions_fh: A text file-like object to write the last trusted attribution table to.
            unattributed_fh: A text file-like object to write the unattributed evidence table to.
        """
        writer = csv.writer(attributions_fh)
        writer.writerow(ATTRIBUTION_FIELDS)
        for row in self.attributions():
            writer.writerow(
                [
                    row.segment,
                    row.sequence,
                    row.filename,
                    row.full_path,
                    _format_extents(row.extents),
                    row.event_count,
                    row.first_timestamp.isoformat(),
                    row.last_timestamp.isoformat(),
                    row.last_usn,
                    row.last_reason,
                    row.deleted,
                    row.deallocated_at.isoformat() if row.deallocated_at else "",
                ]
            )

        writer = csv.writer(unattributed_fh)
        writer.writerow(UNATTRIBUTED_FIELDS)
        for row in self.unattributed():
            writer.writerow(
                [
                    row.kind,
                    row.segment,
                    row.sequence,
                    row.filename,
                    row.event_count,
                    row.first_timestamp.isoformat() if row.first_timestamp else "",
                    row.last_timestamp.isoformat() if row.last_timestamp else "",
                    row.detail,
                ]
            )


def _safe_filename(record: MftRecord) -> str | None:
    try:
        return record.filename
    except Exception:
        return None


def _safe_full_path(record: MftRecord) -> str | None:
    try:
        return record.full_path()
    except Exception:
        return None


def _safe_extents(record: MftRecord) -> tuple[tuple[int, int], ...]:
    try:
        return tuple(record.dataruns())
    except Exception:
        return ()


def _format_extents(extents: tuple[tuple[int, int], ...]) -> str:
    return ";".join(f"{offset}+{length}" if offset is not None else f"sparse+{length}" for offset, length in extents)
