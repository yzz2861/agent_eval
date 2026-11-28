# https://docs.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-eventlogrecord
# https://github.com/libyal/libevt/blob/main/documentation/Windows%20Event%20Log%20(EVT)%20format.asciidoc
from __future__ import annotations

import io
import struct
from collections import namedtuple
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.exceptions import Error
from dissect.eventlog.recovery import EvidenceOwner, Gap, RecoveryEvidence, SegmentEvidence

EVENTLOGRECORD_SIZE = len(c_evt.EVENTLOGRECORD)

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.eventlog.recovery import OffsetRange

# Should be refactored to a NamedTuple, but this requires fix all typing in the project
Record = namedtuple(  # noqa: PYI024
    "Record",
    [
        "RecordNumber",
        "TimeGenerated",
        "TimeWritten",
        "EventID",
        "EventCode",
        "EventFacility",
        "EventCustomerFlag",
        "EventSeverity",
        "EventType",
        "EventCategory",
        "SourceName",
        "Computername",
        "UserSid",
        "Strings",
        "Data",
        "record",
    ],
)

BLOCK_SIZE = 4096
DIRTY_NEEDLE = b"\x28\x00\x00\x00" + (b"\x11" * 4) + (b"\x22" * 4) + (b"\x33" * 4) + (b"\x44" * 4)


class Evt(EvidenceOwner):
    """Windows Event files for WinOS up until Windows XP."""

    def __init__(self, fh: BinaryIO):
        self.fh = fh

        if not hasattr(fh, "size"):
            pos = fh.tell()
            fh.seek(0, io.SEEK_END)
            self.size = fh.tell()
            fh.seek(pos)
        else:
            self.size = fh.size

        self.header = c_evt.EVENTLOGHEADER(fh)

        if self.header.Signature != b"LfLe":
            raise Error("Invalid signature")

        self._post_header_offset = fh.tell()

        self.start_offset = self.header.StartOffset
        self.end_offset = self.header.EndOffset
        self.current_record_number = self.header.CurrentRecordNumber
        self.oldest_record_number = self.header.OldestRecordNumber
        self.flags = self.header.Flags
        self.count = 0
        self._evidence = RecoveryEvidence(file_size=self.size)

        # In the case of a "dirty" not-finalised file, the header might be outdated.
        # We can't trust header.StartOffset and header.EndOffset values, so we
        # need to look for end-of-file record
        if self._is_dirty():
            for offset in find_needle(fh, DIRTY_NEEDLE):
                fh.seek(offset)
                eof_record = c_evt.EVENTLOGEOF(fh)
                self._update_meta_from_eof_record(eof_record)
                break
            else:
                raise ValueError("Dirty evt file with no floating EOF record")

    def _is_dirty(self) -> bool:
        return self.header.Flags & c_evt.ELF_LOGFILE_HEADER_DIRTY == c_evt.ELF_LOGFILE_HEADER_DIRTY

    def _update_meta_from_eof_record(self, eof_record: c_evt.EVENTLOGEOF) -> None:
        self.start_offset = eof_record.BeginRecord
        self.end_offset = eof_record.EndRecord
        self.current_record_number = eof_record.CurrentRecordNumber
        self.oldest_record_number = eof_record.OldestRecordNumber

    @property
    def recovery(self) -> RecoveryEvidence:
        """Evidence collected during the most recent iteration."""
        return self._evidence

    @property
    def evidence(self) -> RecoveryEvidence:
        return self._evidence

    @property
    def interpretation_evidence(self) -> RecoveryEvidence:
        return self._evidence

    @property
    def iteration_evidence(self) -> RecoveryEvidence:
        return self._evidence

    @property
    def unknown_range(self) -> OffsetRange | None:
        return self._evidence.unknown_range

    @property
    def last_trusted_boundary(self) -> int | None:
        return self._evidence.last_trusted_boundary

    @property
    def first_recovery_position(self) -> int | None:
        return self._evidence.first_recovery_position

    def get_evidence(self) -> RecoveryEvidence:
        return self._evidence

    def get_recovery(self) -> RecoveryEvidence:
        return self._evidence

    def records(self, *args: Any, **kwargs: Any) -> Iterator[Record]:
        return iter(self)

    def read(self, *args: Any, **kwargs: Any) -> Iterator[Record]:
        return iter(self)

    def recover(self, *args: Any, **kwargs: Any) -> Iterator[Record]:
        return iter(self)

    def __iter__(self) -> Iterator[Record]:
        self._evidence = RecoveryEvidence(file_size=self.size)
        self.count = 0

        fh = self.fh
        fh.seek(self.start_offset)

        # allow only 2 reads from start_offset: initial and
        # another one in the case of metadata update
        read_from_start_limit = 2

        last_pos = -1
        gaps: list[Gap] = []
        last_good_end: int | None = None
        last_good_number: int | None = None
        first_record_offset: int | None = None
        last_record_offset: int | None = None
        first_record_number: int | None = None
        empty = False
        ended_cleanly = False

        def recover_from(position: int, error: str | None = None) -> bool:
            """Find the next trustworthy record and record the unknown range.

            Returns ``True`` when the file pointer was moved to a recovered
            record and ``False`` when no further record exists.
            """
            nonlocal last_good_end, last_good_number

            if gaps and gaps[-1].recovered and gaps[-1].end == position:
                # The previous recovery candidate turned out to be unparseable,
                # so it was not actually a recovered record.
                gaps.pop()

            gap_start = last_good_end if last_good_end is not None else position
            recovered, eof_boundary = self._find_next_record(position, last_good_number)
            if recovered is None:
                gap_end = eof_boundary if eof_boundary is not None else self.size
                gaps.append(
                    Gap(
                        gap_start,
                        gap_end,
                        recovered=False,
                        last_record_number=last_good_number,
                    )
                )
                self._evidence_error = error
                return False

            next_number = self._record_number_at(recovered)
            gaps.append(
                Gap(
                    gap_start,
                    recovered,
                    recovered=True,
                    last_record_number=last_good_number,
                    first_recovered_record_number=next_number,
                )
            )
            fh.seek(recovered)
            return True

        try:
            while True:
                pos = fh.tell()

                if pos == last_pos:
                    # break the loop if position is the same
                    # in 2 consecutive cycles
                    break

                if pos == self.start_offset:
                    read_from_start_limit -= 1

                if read_from_start_limit <= 0:
                    break

                if (self.size - pos) < EVENTLOGRECORD_SIZE:
                    # If the data available is less than a record header, the
                    # record area ended (or the log wrapped back to the header).
                    if gaps:
                        break

                    if self._post_header_offset == self.start_offset:
                        empty = self.count == 0
                        ended_cleanly = True
                        break

                    fh.seek(self._post_header_offset)
                    pos = fh.tell()

                try:
                    record = c_evt.EVENTLOGRECORD(fh)
                except Exception as exc:
                    # The record header itself is unreadable.  Search for the
                    # next plausible record boundary instead of silently
                    # pretending the log ended here.
                    if not recover_from(pos, str(exc)):
                        break
                    last_pos = -1
                    continue

                if is_eof_record(record):
                    # back up and re-read record as EOF record
                    fh.seek(pos)
                    eof_record = c_evt.EVENTLOGEOF(fh)

                    if eof_record.BeginRecord == self.start_offset and eof_record.EndRecord == self.end_offset:
                        # EOF record metadata matches the file header
                        # or EOF record found initially, nothing more to do
                        empty = self.count == 0
                        ended_cleanly = True
                        break
                    else:
                        # This EOF record does not match the known metadata
                        # Update the metadata and start re-reading records start_offset
                        self._update_meta_from_eof_record(eof_record)
                        gaps.clear()
                        last_good_end = None
                        last_good_number = None
                        fh.seek(self.start_offset)
                        continue

                if not self._valid_record(record, pos):
                    if not recover_from(pos, "invalid record header"):
                        break
                    last_pos = -1
                    continue

                next_pos = pos + record.Length

                buffer = fh
                if next_pos > self.size:
                    # if record is truncated (record length is below the file size),
                    # the log file might've been rotated. It means missing record data
                    # will start from the beginning of the file.
                    #
                    # Read first part of the record, jump back to the header
                    # and read the second part of the record.

                    part1_size = self.size - pos
                    part2_size = record.Length - part1_size

                    data_part1 = fh.read(part1_size)

                    fh.seek(self._post_header_offset)
                    data_part2 = fh.read(part2_size)

                    buffer = io.BytesIO(data_part1 + data_part2)
                    next_pos = self._post_header_offset + part2_size

                elif next_pos == self.size:
                    # jump back to after the header for the next record
                    next_pos = self._post_header_offset

                if record.UserSidOffset > self.header.MaxSize:
                    # UserSidOffset is the first offset after the record header,
                    # so if it is incorrect, skip the record
                    if not recover_from(pos, "invalid UserSidOffset"):
                        break
                    last_pos = -1
                    continue

                try:
                    parsed = parse_record(record, buffer)
                except Exception as exc:
                    if not recover_from(pos, str(exc)):
                        break
                    last_pos = -1
                    continue

                yield parsed
                if first_record_offset is None:
                    first_record_offset = pos
                last_record_offset = next_pos
                if first_record_number is None:
                    first_record_number = parsed.RecordNumber
                self.count += 1
                self._evidence.record_count += 1
                last_good_end = next_pos
                last_good_number = parsed.RecordNumber
                last_pos = pos
                fh.seek(next_pos)

        finally:
            self._finalize_evidence(
                gaps,
                last_good_end,
                empty=empty and self.count == 0 and not gaps and ended_cleanly,
                first_record_offset=first_record_offset,
                last_record_offset=last_record_offset,
                first_record_number=first_record_number,
                last_record_number=last_good_number,
            )

    @staticmethod
    def _valid_record(record: c_evt.EVENTLOGRECORD, pos: int) -> bool:
        """Validate enough of a record header to be confident it is a record."""
        length = record.Length
        if length < EVENTLOGRECORD_SIZE or length > 0x10000000 or length % 4:
            return False

        if record.RecordNumber == 0:
            return False

        if record.NumStrings > 4096:
            return False

        if record.StringOffset and not (EVENTLOGRECORD_SIZE <= record.StringOffset < length):
            return False

        if record.DataOffset and not (EVENTLOGRECORD_SIZE <= record.DataOffset <= length):
            return False

        if record.DataLength and record.DataLength > length - min(record.DataOffset, length):
            return False

        if record.UserSidLength:
            if record.UserSidOffset < EVENTLOGRECORD_SIZE:
                return False
            if record.UserSidOffset + record.UserSidLength > length:
                return False

        return True

    def _record_number_at(self, position: int) -> int | None:
        try:
            self.fh.seek(position)
            return c_evt.EVENTLOGRECORD(self.fh).RecordNumber
        except Exception:
            return None

    def _find_next_record(self, position: int, last_number: int | None) -> tuple[int | None, int | None]:
        """Scan for the next plausible EVT record header.

        EVT records have no magic value, so the record header fields (length,
        record number and offsets) are used to reject false positives in the
        corrupt area.
        """
        start = max(position + 4, self._post_header_offset)
        if start + EVENTLOGRECORD_SIZE > self.size:
            return None, None

        block_size = 1024 * 1024
        overlap = EVENTLOGRECORD_SIZE
        offset = start

        while offset < self.size:
            self.fh.seek(offset)
            data = self.fh.read(block_size + overlap)
            if len(data) < EVENTLOGRECORD_SIZE:
                break

            # EVT records are DWORD aligned.
            for relative in range(0, len(data) - EVENTLOGRECORD_SIZE + 1, 4):
                candidate = offset + relative
                if candidate + EVENTLOGRECORD_SIZE > self.size:
                    break

                try:
                    record = c_evt.EVENTLOGRECORD(io.BytesIO(data[relative : relative + EVENTLOGRECORD_SIZE]))
                except Exception:
                    continue

                if is_eof_record(record):
                    return None, candidate

                if not self._valid_record(record, candidate):
                    continue

                if last_number is not None and record.RecordNumber == last_number:
                    continue

                return candidate, None

            eof_offset = data.find(DIRTY_NEEDLE)
            if eof_offset != -1:
                return None, offset + eof_offset

            offset += block_size

        return None, None

    def _finalize_evidence(
        self,
        gaps: list[Gap],
        last_good_end: int | None,
        empty: bool = False,
        first_record_offset: int | None = None,
        last_record_offset: int | None = None,
        first_record_number: int | None = None,
        last_record_number: int | None = None,
    ) -> None:
        if self._evidence.complete:
            return

        self._evidence.gaps = gaps
        self._evidence.last_known_good = last_good_end if last_good_end is not None else self._post_header_offset
        kind = "unknown" if any(not gap.recovered for gap in gaps) else "records"
        if empty:
            kind = "empty"

        first_gap = gaps[0] if gaps else None
        segment = SegmentEvidence(
            start=self._post_header_offset,
            end=self.size,
            kind=kind,
            records=self.count,
            last_trusted_boundary=first_gap.start
            if first_gap is not None
            else (last_good_end if last_good_end is not None else self._post_header_offset),
            first_recovery_position=first_gap.first_recovery_position if first_gap is not None else None,
            unknown_range=first_gap.range if first_gap is not None else None,
            error=getattr(self, "_evidence_error", None),
            first_record_offset=first_record_offset,
            last_record_offset=last_record_offset,
            first_record_number=first_record_number,
            last_record_number=last_record_number,
        )
        self._evidence.segments.append(segment)
        self._evidence.complete = True


def find_needle(fh: BinaryIO, needle: bytes) -> Iterator[int]:
    needle_len = len(needle)
    overlap_len = needle_len - 1

    while True:
        offset = fh.tell()
        buf = fh.read(BLOCK_SIZE)
        if not buf:
            break

        p = buf.find(needle)
        if p != -1:
            yield offset + p

        fh.seek(offset + BLOCK_SIZE - overlap_len)


def parse_record(record: c_evt.EVENTLOGRECORD, buf: BinaryIO) -> Record:
    pos = buf.tell()

    source = c_evt.wchar[None](buf)
    computer = c_evt.wchar[None](buf)

    # pos value is a position after a record header has been read
    # but UserSidOffset, StringOffset and DataOffset are all relative
    # to the start of the record
    record_start = pos - EVENTLOGRECORD_SIZE

    sid = b""
    if record.UserSidLength > 0:
        buf.seek(record_start + record.UserSidOffset)
        sid = buf.read(record.UserSidLength)

    fields = []
    if record.StringOffset > 0:
        buf.seek(record_start + record.StringOffset)
        fields = [c_evt.wchar[None](buf) for _ in range(record.NumStrings)]

    data = b""
    if record.DataLength > 0:
        buf.seek(record_start + record.DataOffset)
        data = buf.read(record.DataLength)

    return Record(
        record.RecordNumber,
        datetime.fromtimestamp(record.TimeGenerated, tz=timezone.utc),
        datetime.fromtimestamp(record.TimeWritten, tz=timezone.utc),
        record.EventID,
        record.EventID & 0x0000FFFF,
        record.EventID & 0x0FFF0000,
        record.EventID & 0x20000000,
        record.EventID & 0xC0000000,
        record.EventType,
        record.EventCategory,
        source,
        computer,
        reprsid(sid),
        fields,
        data,
        record,
    )


def reprsid(s: bytes) -> str | None:
    if not s:
        return None

    try:
        r = "S-" + str(ord(s[0])) + "-" + str(ord(s[1])) + "-" + str(c_evt.uint48(s[2:8]))
        for i in range(8, len(s), 4):
            r += "-" + str(struct.unpack(">I", s[i : i + 4])[0])
    except Exception:
        return "S-?"
    return r


def is_eof_record(record: c_evt.EVENTLOGRECORD) -> bool:
    return (
        record.Length == len(c_evt.EVENTLOGEOF)
        and record.Reserved == 0x11111111  # _EVENTLOGEOF.One
        and record.TimeWritten == 0x44444444  # _EVENTLOGEOF.Four
    )


def is_header_record(record: c_evt.EVENTLOGRECORD) -> bool:
    # https://forensicswiki.xyz/page/Windows_Event_Log_(EVT)
    return record.Length == len(c_evt.EVENTLOGHEADER) == 0x30


def parse_chunk(chunk: bytes) -> Iterator[Record]:
    """Requires a chunk that starts with EVENTLOGRECORD header."""
    buffer = io.BytesIO(chunk)
    record = c_evt.EVENTLOGRECORD(buffer)
    if is_eof_record(record) or is_header_record(record):
        return
    yield parse_record(record, buffer)
