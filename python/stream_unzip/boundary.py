from dataclasses import dataclass
from enum import Enum
from struct import Struct
from typing import Any, Iterable, Iterator, List, Optional, Tuple


EOCD_SIGNATURE = b"PK\x05\x06"
CENTRAL_DIRECTORY_SIGNATURE = b"PK\x01\x02"
ZIP64_EOCD_SIGNATURE = b"PK\x06\x06"
ZIP64_EOCD_LOCATOR_SIGNATURE = b"PK\x06\x07"

DEFAULT_TAIL_BUFFER_SIZE = 128 * 1024
MIN_TAIL_BUFFER_SIZE = 22

_EOCD_STRUCT = Struct("<4sHHHHIIH")
_CENTRAL_DIRECTORY_LENGTHS_STRUCT = Struct("<HHH")
_ZIP64_EOCD_LOCATOR_STRUCT = Struct("<4sIQI")
_ZIP64_EOCD_STRUCT = Struct("<4sQHHIIQQQQ")


class ZipBoundaryStatus(str, Enum):
    COMPLETE = "complete"
    TRUNCATED = "truncated"
    INVALID = "invalid"
    NOT_FOUND = "not_found"


class ZipConsumptionStatus(str, Enum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    FAILED = "failed"


ENTRY_PENDING = "pending"
ENTRY_VERIFIED = "verified"
ENTRY_FAILED = "failed"


class ZipBoundaryError(Exception):
    pass


@dataclass(frozen=True)
class EocdCandidate:
    offset: int
    comment_length: int
    archive_end: int
    comment_complete: bool
    geometry_valid: bool
    score: int
    central_directory_offset: Optional[int]
    central_directory_size: Optional[int]
    total_entries: Optional[int]
    zip64: bool
    reason: Optional[str] = None


@dataclass(frozen=True)
class UnrecognizedZipTail:
    start_offset: int
    end_offset: int
    content: bytes
    reason: str
    candidate_offsets: Tuple[int, ...] = ()


@dataclass
class ZipBoundary:
    status: str
    archive_end: Optional[int] = None
    eocd_offset: Optional[int] = None
    comment_offset: Optional[int] = None
    comment_length: Optional[int] = None
    comment: bytes = b""
    trailing: bytes = b""
    trailing_offset: Optional[int] = None
    central_directory_offset: Optional[int] = None
    central_directory_size: Optional[int] = None
    total_entries: Optional[int] = None
    reason: Optional[str] = None
    candidates: Tuple[EocdCandidate, ...] = ()
    unrecognized_tail: Optional[UnrecognizedZipTail] = None


@dataclass
class VerifiedZipEntry:
    name: bytes
    size: Optional[int]
    bytes_read: int = 0
    status: str = ENTRY_PENDING
    error: Optional[str] = None


@dataclass
class ZipConsumptionReport:
    status: str
    boundary: ZipBoundary
    files: Tuple[VerifiedZipEntry, ...]
    error: Optional[str] = None

    @property
    def verified_files(self) -> Tuple[VerifiedZipEntry, ...]:
        return tuple(entry for entry in self.files if entry.status == ENTRY_VERIFIED)

    @property
    def archive_end(self) -> Optional[int]:
        return self.boundary.archive_end

    @property
    def trailing(self) -> bytes:
        return self.boundary.trailing

    @property
    def receipt(self) -> bytes:
        return self.boundary.trailing

    @property
    def unrecognized_tail(self) -> Optional[UnrecognizedZipTail]:
        return self.boundary.unrecognized_tail


class RollingTail:
    """Keep only the last bounded number of bytes from a one-pass source."""

    def __init__(self, max_bytes: int = DEFAULT_TAIL_BUFFER_SIZE) -> None:
        if not isinstance(max_bytes, int) or max_bytes < MIN_TAIL_BUFFER_SIZE:
            raise ValueError("max_bytes must be at least the EOCD header size")
        self.max_bytes = max_bytes
        self._data = bytearray()
        self.base_offset = 0
        self.total_bytes = 0

    @property
    def buffered_bytes(self) -> int:
        return len(self._data)

    def observe(self, chunk: bytes) -> None:
        if not isinstance(chunk, (bytes, bytearray, memoryview)):
            raise TypeError("ZIP input chunks must be bytes-like")

        chunk_length = len(chunk)
        self.total_bytes += chunk_length

        if chunk_length >= self.max_bytes:
            self._data = bytearray(chunk[-self.max_bytes :])
        else:
            overflow = len(self._data) + chunk_length - self.max_bytes
            if overflow > 0:
                del self._data[:overflow]
            self._data.extend(chunk)

        self.base_offset = self.total_bytes - len(self._data)

    def bytes(self) -> bytes:
        return bytes(self._data)


def _signature_positions(data: bytes, signature: bytes) -> Iterator[int]:
    position = 0
    while True:
        position = data.find(signature, position)
        if position < 0:
            return
        yield position
        position += 1


def _make_eocd_candidate(
    data: bytes,
    position: int,
    base_offset: int,
) -> Optional[EocdCandidate]:
    if position + _EOCD_STRUCT.size > len(data):
        return None

    (
        signature,
        _disk_number,
        _cd_start_disk,
        entries_on_disk,
        total_entries,
        central_directory_size,
        central_directory_offset,
        comment_length,
    ) = _EOCD_STRUCT.unpack(data[position : position + _EOCD_STRUCT.size])

    eocd_offset = base_offset + position
    end_index = position + _EOCD_STRUCT.size + comment_length
    comment_complete = end_index <= len(data)
    archive_end = base_offset + end_index
    zip64 = (
        central_directory_size == 0xFFFFFFFF
        or central_directory_offset == 0xFFFFFFFF
        or total_entries == 0xFFFF
        or entries_on_disk == 0xFFFF
    )

    score = 50 if comment_complete else 0
    geometry_valid = False
    reason: Optional[str] = None

    if zip64:
        locator_position = position - _ZIP64_EOCD_LOCATOR_STRUCT.size
        if (
            locator_position >= 0
            and data[locator_position : locator_position + 4]
            == ZIP64_EOCD_LOCATOR_SIGNATURE
        ):
            _locator_signature, _disk, zip64_eocd_offset, _total_disks = (
                _ZIP64_EOCD_LOCATOR_STRUCT.unpack(
                    data[
                        locator_position : locator_position
                        + _ZIP64_EOCD_LOCATOR_STRUCT.size
                    ]
                )
            )
            zip64_position = zip64_eocd_offset - base_offset
            if (
                0 <= zip64_position
                and zip64_position + _ZIP64_EOCD_STRUCT.size <= len(data)
                and data[zip64_position : zip64_position + 4] == ZIP64_EOCD_SIGNATURE
            ):
                (
                    _zip64_signature,
                    _record_size,
                    _version_made,
                    _version_needed,
                    _zip64_disk,
                    _zip64_cd_disk,
                    _zip64_entries_disk,
                    _zip64_total_entries,
                    zip64_cd_size,
                    zip64_cd_offset,
                ) = _ZIP64_EOCD_STRUCT.unpack(
                    data[zip64_position : zip64_position + _ZIP64_EOCD_STRUCT.size]
                )
                if zip64_cd_offset + zip64_cd_size == zip64_eocd_offset:
                    geometry_valid = True
                    score += 40
                    cd_index = zip64_cd_offset - base_offset
                    if (
                        0 <= cd_index <= len(data) - 4
                        and data[cd_index : cd_index + 4] == CENTRAL_DIRECTORY_SIGNATURE
                    ):
                        score += 10
                else:
                    reason = "zip64_central_directory_geometry_mismatch"
            else:
                geometry_valid = True
                score += 40
        else:
            reason = "zip64_eocd_locator_missing"
    elif central_directory_offset + central_directory_size == eocd_offset:
        geometry_valid = True
        score += 40
        cd_index = central_directory_offset - base_offset
        if (
            0 <= cd_index <= len(data) - 4
            and data[cd_index : cd_index + 4] == CENTRAL_DIRECTORY_SIGNATURE
        ):
            score += 10
    else:
        reason = "central_directory_geometry_mismatch"

    if not comment_complete and reason is None:
        reason = "eocd_comment_truncated"
    elif not geometry_valid and reason is None:
        reason = "eocd_geometry_invalid"

    return EocdCandidate(
        offset=eocd_offset,
        comment_length=comment_length,
        archive_end=archive_end,
        comment_complete=comment_complete,
        geometry_valid=geometry_valid,
        score=score,
        central_directory_offset=None if zip64 else central_directory_offset,
        central_directory_size=None if zip64 else central_directory_size,
        total_entries=total_entries,
        zip64=zip64,
        reason=reason,
    )


def _central_directory_end(data: bytes, base_offset: int) -> Optional[int]:
    for position in reversed(
        tuple(_signature_positions(data, CENTRAL_DIRECTORY_SIGNATURE))
    ):
        if position + 46 > len(data):
            continue
        name_length, extra_length, comment_length = (
            _CENTRAL_DIRECTORY_LENGTHS_STRUCT.unpack(
                data[position + 28 : position + 34]
            )
        )
        entry_end_index = position + 46 + name_length + extra_length + comment_length
        if entry_end_index <= len(data):
            return base_offset + entry_end_index
    return None


def parse_zip_boundary(
    data: bytes,
    *,
    base_offset: int = 0,
    total_size: Optional[int] = None,
    source_complete: bool = True,
) -> ZipBoundary:
    if total_size is None:
        total_size = base_offset + len(data)

    candidates: List[EocdCandidate] = []
    for position in _signature_positions(data, EOCD_SIGNATURE):
        candidate = _make_eocd_candidate(data, position, base_offset)
        if candidate is not None:
            candidates.append(candidate)
    candidate_tuple = tuple(candidates)

    valid_candidates = tuple(
        candidate
        for candidate in candidate_tuple
        if candidate.comment_complete and candidate.geometry_valid
    )

    if valid_candidates:
        chosen = max(
            valid_candidates,
            key=lambda candidate: (
                candidate.score,
                candidate.archive_end,
                candidate.offset,
            ),
        )
        position = chosen.offset - base_offset
        comment_start = position + _EOCD_STRUCT.size
        comment_end = comment_start + chosen.comment_length

        return ZipBoundary(
            status=ZipBoundaryStatus.COMPLETE.value,
            archive_end=chosen.archive_end,
            eocd_offset=chosen.offset,
            comment_offset=base_offset + comment_start,
            comment_length=chosen.comment_length,
            comment=bytes(data[comment_start:comment_end]),
            trailing=bytes(data[comment_end:]),
            trailing_offset=chosen.archive_end,
            central_directory_offset=chosen.central_directory_offset,
            central_directory_size=chosen.central_directory_size,
            total_entries=chosen.total_entries,
            candidates=candidate_tuple,
        )

    if candidates:
        best = max(
            candidates, key=lambda candidate: (candidate.score, candidate.offset)
        )
        tail_start = _central_directory_end(data, base_offset) or best.offset
        tail_index = tail_start - base_offset
        reason = best.reason or "unrecognized_eocd_tail"
        if not source_complete or not best.comment_complete:
            status = ZipBoundaryStatus.TRUNCATED.value
        else:
            status = ZipBoundaryStatus.INVALID.value

        unrecognized_tail = UnrecognizedZipTail(
            start_offset=tail_start,
            end_offset=total_size,
            content=bytes(data[tail_index:]),
            reason=reason,
            candidate_offsets=tuple(candidate.offset for candidate in candidates),
        )
        return ZipBoundary(
            status=status,
            eocd_offset=best.offset,
            comment_length=best.comment_length,
            reason=reason,
            candidates=candidate_tuple,
            unrecognized_tail=unrecognized_tail,
        )

    tail_start = _central_directory_end(data, base_offset) or base_offset
    tail_index = tail_start - base_offset
    reason = (
        "source_truncated_before_eocd"
        if not source_complete
        else "eocd_signature_not_found"
    )
    unrecognized_tail = UnrecognizedZipTail(
        start_offset=tail_start,
        end_offset=total_size,
        content=bytes(data[tail_index:]),
        reason=reason,
    )
    return ZipBoundary(
        status=(
            ZipBoundaryStatus.TRUNCATED.value
            if not source_complete
            else ZipBoundaryStatus.NOT_FOUND.value
        ),
        reason=reason,
        candidates=(),
        unrecognized_tail=unrecognized_tail,
    )


class ZipBoundaryTee:
    """Pass chunks through to a ZIP consumer while retaining a bounded tail."""

    def __init__(
        self,
        chunks: Iterable[bytes],
        *,
        max_tail_buffer_size: int = DEFAULT_TAIL_BUFFER_SIZE,
    ) -> None:
        self._chunks = iter(chunks)
        self.tail = RollingTail(max_tail_buffer_size)
        self.source_complete = False
        self._boundary: Optional[ZipBoundary] = None

    def __iter__(self) -> Iterator[bytes]:
        return self

    def __next__(self) -> bytes:
        try:
            chunk = next(self._chunks)
        except StopIteration:
            self.source_complete = True
            raise
        self.tail.observe(chunk)
        return chunk

    def finish(self) -> ZipBoundary:
        if self._boundary is None:
            self._boundary = parse_zip_boundary(
                self.tail.bytes(),
                base_offset=self.tail.base_offset,
                total_size=self.tail.total_bytes,
                source_complete=self.source_complete,
            )
        return self._boundary

    def remaining(self) -> bytes:
        return self.finish().trailing

    def remaining_chunks(self) -> Iterator[bytes]:
        boundary = self.finish()
        if boundary.trailing:
            yield boundary.trailing

    @property
    def total_bytes(self) -> int:
        return self.tail.total_bytes

    @property
    def buffered_bytes(self) -> int:
        return self.tail.buffered_bytes


def inspect_zip_boundary(
    chunks: Iterable[bytes],
    *,
    max_tail_buffer_size: int = DEFAULT_TAIL_BUFFER_SIZE,
) -> ZipBoundary:
    tee = ZipBoundaryTee(chunks, max_tail_buffer_size=max_tail_buffer_size)
    for _chunk in tee:
        pass
    return tee.finish()


def find_zip_boundary(
    chunks: Iterable[bytes],
    *,
    max_tail_buffer_size: int = DEFAULT_TAIL_BUFFER_SIZE,
) -> ZipBoundary:
    return inspect_zip_boundary(chunks, max_tail_buffer_size=max_tail_buffer_size)


def zip_archive_end_offset(
    chunks: Iterable[bytes],
    *,
    max_tail_buffer_size: int = DEFAULT_TAIL_BUFFER_SIZE,
) -> int:
    boundary = inspect_zip_boundary(
        chunks,
        max_tail_buffer_size=max_tail_buffer_size,
    )
    if boundary.archive_end is None:
        raise ZipBoundaryError(
            boundary.reason or "ZIP archive boundary was not verified"
        )
    return boundary.archive_end


class ZipArchiveConsumer:
    """Composable file consumer plus the verified outer-stream boundary."""

    def __init__(
        self,
        chunks: Iterable[bytes],
        *,
        max_tail_buffer_size: int = DEFAULT_TAIL_BUFFER_SIZE,
        chunk_size: int = 65536,
        **unzip_options: Any,
    ) -> None:
        self._tee = ZipBoundaryTee(chunks, max_tail_buffer_size=max_tail_buffer_size)
        self._chunk_size = chunk_size
        self._unzip_options = unzip_options
        self.files: List[VerifiedZipEntry] = []
        self.error: Optional[BaseException] = None
        self.report: Optional[ZipConsumptionReport] = None
        self._iteration_started = False

    @property
    def tee(self) -> ZipBoundaryTee:
        return self._tee

    @property
    def boundary(self) -> ZipBoundary:
        if self.report is not None:
            return self.report.boundary
        return self._tee.finish()

    @property
    def archive_end(self) -> Optional[int]:
        return self.boundary.archive_end

    @property
    def trailing(self) -> bytes:
        return self.boundary.trailing

    @property
    def receipt(self) -> bytes:
        return self.boundary.trailing

    def __iter__(self) -> Iterator[Tuple[bytes, int, Iterator[bytes]]]:
        if self._iteration_started:
            raise RuntimeError("ZipArchiveConsumer can only be iterated once")
        self._iteration_started = True
        return self._iterate()

    def _iterate(self) -> Iterator[Tuple[bytes, int, Iterator[bytes]]]:
        from . import stream_unzip

        zip_stream = stream_unzip(
            self._tee,
            chunk_size=self._chunk_size,
            **self._unzip_options,
        )

        try:
            for name, file_size, body in zip_stream:
                entry = VerifiedZipEntry(name=bytes(name), size=file_size)
                self.files.append(entry)
                yield name, file_size, self._track_body(body, entry)
        except BaseException as exc:
            self.error = exc
            raise
        finally:
            self.report = self._build_report()

    def _track_body(
        self,
        body: Iterator[bytes],
        entry: VerifiedZipEntry,
    ) -> Iterator[bytes]:
        try:
            for chunk in body:
                entry.bytes_read += len(chunk)
                yield chunk
            entry.status = ENTRY_VERIFIED
        except BaseException as exc:
            entry.status = ENTRY_FAILED
            entry.error = f"{type(exc).__name__}: {exc}"
            raise

    def _build_report(self) -> ZipConsumptionReport:
        boundary = self._tee.finish()
        if self.error is not None:
            status = (
                ZipConsumptionStatus.FAILED.value
                if not any(entry.status == ENTRY_VERIFIED for entry in self.files)
                else ZipConsumptionStatus.PARTIAL.value
            )
        elif boundary.status == ZipBoundaryStatus.COMPLETE.value and all(
            entry.status == ENTRY_VERIFIED for entry in self.files
        ):
            status = ZipConsumptionStatus.COMPLETE.value
        else:
            status = ZipConsumptionStatus.PARTIAL.value

        error = (
            None if self.error is None else f"{type(self.error).__name__}: {self.error}"
        )
        return ZipConsumptionReport(
            status=status,
            boundary=boundary,
            files=tuple(self.files),
            error=error,
        )


def consume_zip_archive(
    chunks: Iterable[bytes],
    *,
    max_tail_buffer_size: int = DEFAULT_TAIL_BUFFER_SIZE,
    chunk_size: int = 65536,
    **unzip_options: Any,
) -> ZipArchiveConsumer:
    return ZipArchiveConsumer(
        chunks,
        max_tail_buffer_size=max_tail_buffer_size,
        chunk_size=chunk_size,
        **unzip_options,
    )
