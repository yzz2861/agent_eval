# - http://download.microsoft.com/download/9/5/E/95EF66AF-9026-4BB0-A41D-A4F81802D92C/[MS-EVEN6].pdf
# - https://github.com/libyal/libevtx/blob/main/documentation/Windows%20XML%20Event%20Log%20(EVTX).asciidoc
from __future__ import annotations

import io
import logging
import os
from typing import TYPE_CHECKING, Any, BinaryIO

from dissect.eventlog.bxml import Bxml, BxmlSub, EvtxNameReader, parse_bxml
from dissect.eventlog.evtx.c_evtx import c_evtx
from dissect.eventlog.exceptions import MalformedElfChnkException
from dissect.eventlog.recovery import EvidenceOwner, Gap, OffsetRange, RecoveryEvidence, SegmentEvidence

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from dissect.eventlog.utils import KeyValueCollection

log = logging.getLogger(__name__)
log.setLevel(os.getenv("DISSECT_LOG_EVTX", "CRITICAL"))

CHUNK_SIZE = 0x10000
CHUNK_HEADER_SIZE = len(c_evtx.EVTX_CHUNK)
RECORD_HEADER_SIZE = 24
RECORD_MIN_SIZE = 28


class ElfChnk:
    def __init__(self, d: bytes, path: Path | None = None, offset: int = 0):
        self.path = path
        self.data = d
        self.offset = offset
        self.stream = io.BytesIO(d)
        self.header = c_evtx.EVTX_CHUNK(self.stream)

        if self.header.magic != b"ElfChnk\x00":
            if self.header.magic != b"\x00\x00\x00\x00\x00\x00\x00\x00":
                log.error("%s: Bad ElfChnk magic", self.path)

            raise MalformedElfChnkException("Bad ElfChnk magic")

        self.empty = self.header.free_space_offset == CHUNK_HEADER_SIZE
        self.inconsistent = False

        self.names = {}
        self.templates = {}
        self.data_offset = 0

        self.records = 0
        self.gaps: list[Gap] = []
        self.error: str | None = None
        self.enumerable = True
        self.first_record_offset: int | None = None
        self.last_record_offset: int | None = None
        self.first_record_number: int | None = None
        self.last_record_number: int | None = None
        self.last_trusted_offset = self.offset + CHUNK_HEADER_SIZE

    @property
    def evidence(self) -> SegmentEvidence:
        return self.segment_evidence()

    @property
    def recovery(self) -> SegmentEvidence:
        return self.segment_evidence()

    @property
    def unknown_range(self) -> OffsetRange | None:
        return self.segment_evidence().unknown_range

    @property
    def last_trusted_boundary(self) -> int | None:
        return self.segment_evidence().last_trusted_boundary

    @property
    def first_recovery_position(self) -> int | None:
        return self.segment_evidence().first_recovery_position

    def read(self, records: bool = True) -> Iterator[KeyValueCollection]:
        self.stream.seek(CHUNK_HEADER_SIZE)
        limit = self._record_limit()

        try:
            while True:
                offset = self.stream.tell()
                if offset >= limit:
                    break

                if offset + RECORD_HEADER_SIZE > CHUNK_SIZE:
                    self._mark_gap(offset, CHUNK_SIZE, error="truncated record header")
                    break

                if self.data[offset : offset + 4] != b"\x2a\x2a\x00\x00":
                    if self._is_padding(offset, limit):
                        local_last = self.last_trusted_offset - self.offset
                        if offset < limit and (self.records == 0 or offset > local_last):
                            self._mark_gap(offset, limit)
                        break
                    if not self._recover(offset, limit):
                        break
                    continue

                size, size_copy = self._record_sizes(offset)
                if size is None or size < RECORD_MIN_SIZE or size != size_copy or offset + size > CHUNK_SIZE:
                    if not self._recover(offset, limit, offset + 4):
                        break
                    continue

                try:
                    self.stream.seek(offset)
                    r = c_evtx.EVTX_RECORD(self.stream)
                    self.stream.seek(offset + size)
                    record_number = r.record_id

                    self.data_offset = offset + RECORD_HEADER_SIZE
                    bxml_data = io.BytesIO(r.data)
                    bxml = Bxml(bxml_stream=bxml_data, elf_chunk_stream=self.stream)
                    bxml.data_offset = self.data_offset
                    bxml.templates = self.templates
                    bxml.template = None
                    bxml.set_name_reader(EvtxNameReader(bxml))
                    rec = parse_bxml(bxml)

                    self._validate_record(rec)
                except Exception as exc:
                    log.warning("%s: unparseable EVTX record at offset %#x: %s", self.path, offset, exc)
                    self.error = str(exc)
                    self._discard_unsuccessful_recovery(offset)
                    if not self._recover(offset, limit, offset + size):
                        break
                    continue

                record_start = self.offset + offset
                record_end = self.offset + offset + size
                if self.first_record_offset is None:
                    self.first_record_offset = record_start
                self.last_record_offset = record_end
                self.last_trusted_offset = record_end
                if self.first_record_number is None:
                    self.first_record_number = record_number
                self.last_record_number = record_number
                self.records += 1
                yield rec
        except Exception as exc:
            self.error = str(exc)
            self.enumerable = False
            if not self.gaps:
                self._mark_gap(self.stream.tell(), limit)
            log.exception("%s: exception when processing chunk", self.path)

    @property
    def end_offset(self) -> int:
        return self.offset + len(self.data)

    @staticmethod
    def _validate_record(rec: KeyValueCollection) -> None:
        if (
            "TimeCreated_SystemTime" not in rec
            or (isinstance(rec["TimeCreated_SystemTime"], BxmlSub) and rec["TimeCreated_SystemTime"].get() is None)
            or rec["TimeCreated_SystemTime"] is None
        ):
            raise ValueError("Missing timestamp in record")

    def _record_limit(self) -> int:
        free_space = self.header.free_space_offset

        if free_space == CHUNK_HEADER_SIZE:
            # A header claiming an empty chunk with a real record directly after
            # the chunk header -- or with non-zero data where records could be --
            # is inconsistent.  Inspect it instead of silently treating the
            # chunk as empty.
            if self._looks_like_record(CHUNK_HEADER_SIZE):
                self.inconsistent = True
                return CHUNK_SIZE
            if not self._is_padding(CHUNK_HEADER_SIZE, CHUNK_SIZE):
                self.inconsistent = True
                return CHUNK_SIZE
            return CHUNK_HEADER_SIZE

        if CHUNK_HEADER_SIZE < free_space <= CHUNK_SIZE:
            if self.data[CHUNK_HEADER_SIZE : CHUNK_HEADER_SIZE + 4] == b"\x2a\x2a\x00\x00":
                first_size = self._record_sizes(CHUNK_HEADER_SIZE)[0]
                if first_size is not None and CHUNK_HEADER_SIZE + first_size > free_space:
                    # The free space offset is too small for the first record.
                    # The record data itself is still trustworthy, so keep
                    # reading and let the normal record validation decide.
                    self.inconsistent = True
                    return CHUNK_SIZE
            return free_space

        self.inconsistent = True
        return CHUNK_SIZE

    def _looks_like_record(self, offset: int) -> bool:
        if offset + RECORD_MIN_SIZE > CHUNK_SIZE or self.data[offset : offset + 4] != b"\x2a\x2a\x00\x00":
            return False
        size, size_copy = self._record_sizes(offset)
        return size is not None and size >= RECORD_MIN_SIZE and size == size_copy and offset + size <= CHUNK_SIZE

    def _record_sizes(self, offset: int) -> tuple[int | None, int | None]:
        if offset + RECORD_MIN_SIZE > CHUNK_SIZE:
            return None, None

        size = int.from_bytes(self.data[offset + 4 : offset + 8], "little")
        if size < RECORD_MIN_SIZE or offset + size > CHUNK_SIZE:
            return size, None

        size_copy = int.from_bytes(self.data[offset + size - 4 : offset + size], "little")
        return size, size_copy

    def _is_padding(self, offset: int, limit: int) -> bool:
        end = min(limit, CHUNK_SIZE)
        return not any(self.data[offset:end])

    def _recover(self, offset: int, limit: int, search_from: int | None = None) -> bool:
        gap_start = self.last_trusted_offset
        candidate = self._find_next_record(search_from if search_from is not None else offset + 1, limit)

        if candidate is None:
            self._mark_gap(offset, limit, gap_start=gap_start)
            return False

        gap = Gap(gap_start, self.offset + candidate, recovered=True)
        self.gaps.append(gap)
        self.stream.seek(candidate)
        return True

    def _discard_unsuccessful_recovery(self, offset: int) -> None:
        if self.gaps and self.gaps[-1].recovered and self.gaps[-1].end == self.offset + offset:
            self.gaps.pop()

    def _mark_gap(
        self,
        offset: int,
        limit: int,
        gap_start: int | None = None,
        error: str | None = None,
    ) -> None:
        start = gap_start if gap_start is not None else self.last_trusted_offset
        end = self.offset + min(limit, CHUNK_SIZE)
        if end <= start:
            end = self.offset + CHUNK_SIZE
        self.gaps.append(Gap(start, end, recovered=False))
        if error is not None:
            self.error = error
        self.enumerable = False
        self.stream.seek(min(limit, CHUNK_SIZE))

    def _find_next_record(self, start: int, limit: int) -> int | None:
        start = max(start, CHUNK_HEADER_SIZE)
        end = min(limit, CHUNK_SIZE)

        while start + RECORD_MIN_SIZE <= end:
            found = self.data.find(b"\x2a\x2a\x00\x00", start, end)
            if found == -1:
                return None

            size, size_copy = self._record_sizes(found)
            if size is not None and size >= RECORD_MIN_SIZE and size == size_copy and found + size <= end:
                return found

            start = found + 1

        return None

    def segment_evidence(self) -> SegmentEvidence:
        first_gap = self.gaps[0] if self.gaps else None
        unresolved = any(not gap.recovered for gap in self.gaps)

        if self.records == 0 and self.empty and not self.inconsistent and not self.gaps:
            kind = "empty"
        elif self.records == 0 or unresolved or (self.inconsistent and self.records == 0):
            kind = "unknown"
        else:
            kind = "records"

        return SegmentEvidence(
            start=self.offset + CHUNK_HEADER_SIZE,
            end=self.end_offset,
            kind=kind,
            records=self.records,
            last_trusted_boundary=first_gap.start if first_gap is not None else self.last_trusted_offset,
            first_recovery_position=first_gap.first_recovery_position if first_gap is not None else None,
            unknown_range=first_gap.range if first_gap is not None else None,
            error=self.error,
            first_record_offset=self.first_record_offset,
            last_record_offset=self.last_record_offset,
            first_record_number=self.first_record_number,
            last_record_number=self.last_record_number,
            gaps=self.gaps,
        )


class Evtx(EvidenceOwner):
    """Microsoft Event logs."""

    def __init__(self, fh: BinaryIO, path: Path | None = None):
        self.path = path
        self.fh = fh
        self.header = c_evtx.EVTX_HEADER(self.fh)
        self.size = getattr(fh, "size", None)
        if self.size is None:
            position = fh.tell()
            fh.seek(0, io.SEEK_END)
            self.size = fh.tell()
            fh.seek(position)
        self.count = 0
        self._evidence = RecoveryEvidence(file_size=self.size)

    @property
    def recovery(self) -> RecoveryEvidence:
        """Evidence collected during the most recent iteration."""
        return self._evidence

    @property
    def evidence(self) -> RecoveryEvidence:
        return self._evidence

    @property
    def iteration_evidence(self) -> RecoveryEvidence:
        return self._evidence

    @property
    def interpretation_evidence(self) -> RecoveryEvidence:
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

    def records(self, *args: Any, **kwargs: Any) -> Iterator[KeyValueCollection]:
        return iter(self)

    def read(self, *args: Any, **kwargs: Any) -> Iterator[KeyValueCollection]:
        return iter(self)

    def recover(self, *args: Any, **kwargs: Any) -> Iterator[KeyValueCollection]:
        return iter(self)

    def __iter__(self) -> Iterator[KeyValueCollection]:
        self._evidence = RecoveryEvidence(file_size=self.size)
        self.count = 0

        chunk_offset = self.header.header_block_size
        segments: list[SegmentEvidence] = []

        skip = self.header.header_block_size - len(c_evtx.EVTX_HEADER)
        if skip > 0:
            self.fh.read(skip)

        try:
            while True:
                chunk_start = chunk_offset
                chunk = self.fh.read(CHUNK_SIZE)
                if not chunk:
                    break

                if len(chunk) != CHUNK_SIZE:
                    if not any(chunk):
                        segments.append(
                            SegmentEvidence(
                                start=chunk_start,
                                end=chunk_start + len(chunk),
                                kind="empty",
                            )
                        )
                    else:
                        segments.append(
                            SegmentEvidence(
                                start=chunk_start,
                                end=chunk_start + len(chunk),
                                kind="truncated",
                                error="truncated chunk",
                                unknown_range=OffsetRange(chunk_start, chunk_start + len(chunk)),
                            )
                        )
                    break

                try:
                    c = ElfChnk(chunk, self.path, offset=chunk_start)
                except MalformedElfChnkException as exc:
                    if not any(chunk):
                        segments.append(
                            SegmentEvidence(
                                start=chunk_start,
                                end=chunk_start + CHUNK_SIZE,
                                kind="empty",
                            )
                        )
                    else:
                        segments.append(
                            SegmentEvidence(
                                start=chunk_start,
                                end=chunk_start + CHUNK_SIZE,
                                kind="unknown",
                                error=str(exc),
                                unknown_range=OffsetRange(chunk_start, chunk_start + CHUNK_SIZE),
                            )
                        )
                    chunk_offset += CHUNK_SIZE
                    continue

                for r in c.read():
                    yield r
                    self.count += 1

                segments.append(c.segment_evidence())
                chunk_offset += CHUNK_SIZE
        finally:
            if not segments:
                kind = "truncated" if self.header.num_chunks else "empty"
                segments.append(
                    SegmentEvidence(
                        start=self.header.header_block_size,
                        end=self.size,
                        kind=kind,
                    )
                )
            self._finalize_evidence(segments)

    def _finalize_evidence(self, segments: list[SegmentEvidence]) -> None:
        if self._evidence.complete:
            return

        gaps: list[Gap] = []
        for index, segment in enumerate(segments):
            if segment.last_trusted_boundary is None:
                segment.last_trusted_boundary = segment.start

            segment_gaps = list(segment.gaps)
            if not segment_gaps and segment.unknown_range is not None:
                segment_gaps = [
                    Gap(
                        segment.unknown_range.start,
                        segment.unknown_range.end,
                        recovered=segment.first_recovery_position is not None,
                    )
                ]

            for gap_index, gap in enumerate(segment_gaps):
                if not gap.recovered:
                    # Look for the first record in a later segment.  The bytes
                    # between the two are exactly the part of the log that we
                    # could not enumerate.
                    recovery = next(
                        (
                            later.first_record_offset
                            for later in segments[index + 1 :]
                            if later.first_record_offset is not None
                        ),
                        None,
                    )
                    if recovery is not None:
                        gap.end = recovery
                        gap.recovered = True
                        segment.first_recovery_position = recovery
                        if gap_index == 0:
                            segment.unknown_range = gap.range
                gaps.append(gap)

        self._evidence.segments = segments
        self._evidence.gaps = gaps
        self._evidence.record_count = self.count
        self._evidence.last_known_good = next(
            (segment.last_record_offset for segment in reversed(segments) if segment.last_record_offset is not None),
            segments[0].start if segments else None,
        )
        self._evidence.complete = True
