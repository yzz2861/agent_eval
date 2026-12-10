"""Reconcile metadata indexes with the metadata records physically stored in a file.

The MCAP summary contains derived ``MetadataIndex`` records.  Those records are useful
locators, but a corrupted or duplicated index must not be allowed to change the set or
order of metadata returned to a caller.  This module performs one forward pass over the
data section, reads each physical metadata record once, and compares the resulting
locations with every index entry.
"""

from __future__ import annotations

import io
import warnings
from dataclasses import dataclass, field
from typing import Dict, Iterator, List, Optional, Sequence, Set

from .data_stream import ReadDataStream
from .exceptions import EndOfFile, McapError, RecordLengthLimitExceeded
from .opcode import Opcode
from .records import Metadata, MetadataIndex
from .stream_reader import (
    _RECORD_PREFIX,
    _RECORD_PREFIX_SIZE,
    MAGIC_SIZE,
    read_magic,
)

METADATA_OPCODE = int(Opcode.METADATA)
DATA_END_OPCODE = int(Opcode.DATA_END)
FOOTER_OPCODE = int(Opcode.FOOTER)


class MetadataIndexWarning(UserWarning):
    """Warning emitted when a metadata index cannot be verified against data."""


@dataclass(frozen=True)
class RecordHeader:
    """The opcode and declared size of one top-level data-section record."""

    offset: int
    body_length: int
    total_length: int
    opcode: int


@dataclass(frozen=True)
class LocatedMetadata:
    """A metadata record together with its physical record location."""

    metadata: Metadata
    offset: int
    length: int

    @property
    def name(self) -> str:
        return self.metadata.name


@dataclass(frozen=True)
class MetadataIndexIssue:
    """One discrepancy between a metadata index and the physical data section."""

    index_position: int
    code: str
    message: str
    target_offset: int
    target_length: int
    index_name: str
    index: Optional[MetadataIndex] = None
    actual_offset: Optional[int] = None
    actual_length: Optional[int] = None
    actual_name: Optional[str] = None
    duplicate_index_position: Optional[int] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "index_position": self.index_position,
            "code": self.code,
            "message": self.message,
            "target_offset": self.target_offset,
            "target_length": self.target_length,
            "index_name": self.index_name,
            "actual_offset": self.actual_offset,
            "actual_length": self.actual_length,
            "actual_name": self.actual_name,
            "duplicate_index_position": self.duplicate_index_position,
        }


@dataclass
class MetadataRecoveryResult:
    """Physical metadata in data-section order plus index reconciliation diagnostics."""

    records: List[Metadata]
    located_records: List[LocatedMetadata]
    indexes: List[MetadataIndex]
    issues: List[MetadataIndexIssue] = field(default_factory=list)
    order: str = "data_section"

    @property
    def metadata(self) -> List[Metadata]:
        """Alias for :attr:`records`."""
        return self.records

    @property
    def errors(self) -> List[MetadataIndexIssue]:
        """Alias for :attr:`issues`."""
        return self.issues

    @property
    def bad_indexes(self) -> List[MetadataIndexIssue]:
        """Issues that belong to an entry in the summary's metadata index list."""
        return [issue for issue in self.issues if issue.index is not None]

    @property
    def unindexed_records(self) -> List[LocatedMetadata]:
        """Physical metadata records not referenced by any verified index target."""
        missing_offsets: Set[int] = {
            issue.actual_offset
            for issue in self.issues
            if issue.code == "metadata_index_missing"
            and issue.actual_offset is not None
        }
        return [
            located
            for located in self.located_records
            if located.offset in missing_offsets
        ]

    @property
    def is_valid(self) -> bool:
        return not self.issues

    def names(self) -> List[str]:
        return [record.name for record in self.records]

    def raise_for_issues(self) -> None:
        if self.issues:
            details = "; ".join(issue.message for issue in self.issues)
            raise McapError(f"invalid metadata index recovery: {details}")

    def __iter__(self) -> Iterator[Metadata]:
        return iter(self.records)

    def __len__(self) -> int:
        return len(self.records)


def iter_data_section_metadata(
    stream: io.IO[bytes],
    record_size_limit: Optional[int] = None,
    headers: Optional[Dict[int, RecordHeader]] = None,
) -> Iterator[LocatedMetadata]:
    """Yield top-level metadata records in physical file order.

    Each non-metadata record is skipped using only its nine-byte opcode/length prefix.
    Chunk bodies are therefore neither decompressed nor copied into memory.  A metadata
    record's body is parsed directly after its prefix has been read, so each metadata
    record is read once.
    """
    stream.seek(0, io.SEEK_SET)
    read_magic(ReadDataStream(stream))

    offset = MAGIC_SIZE
    while True:
        stream.seek(offset, io.SEEK_SET)
        prefix = stream.read(_RECORD_PREFIX_SIZE)
        if len(prefix) < _RECORD_PREFIX_SIZE:
            raise EndOfFile()

        opcode, body_length = _RECORD_PREFIX.unpack(prefix)
        total_length = body_length + _RECORD_PREFIX_SIZE
        header = RecordHeader(
            offset=offset,
            body_length=body_length,
            total_length=total_length,
            opcode=opcode,
        )
        if headers is not None:
            headers[offset] = header

        if opcode == DATA_END_OPCODE or opcode == FOOTER_OPCODE:
            return

        if opcode == METADATA_OPCODE:
            if record_size_limit is not None and body_length > record_size_limit:
                raise RecordLengthLimitExceeded(opcode, body_length, record_size_limit)
            metadata = Metadata.read(ReadDataStream(stream))
            yield LocatedMetadata(metadata=metadata, offset=offset, length=total_length)

        offset += total_length


def _issue(
    position: int,
    code: str,
    message: str,
    index: MetadataIndex,
    *,
    actual: Optional[LocatedMetadata] = None,
    header: Optional[RecordHeader] = None,
    duplicate_position: Optional[int] = None,
) -> MetadataIndexIssue:
    actual_offset = actual.offset if actual is not None else None
    actual_length = actual.length if actual is not None else None
    actual_name = actual.name if actual is not None else None
    if header is not None and actual_offset is None:
        actual_offset = header.offset
        actual_length = header.total_length
    return MetadataIndexIssue(
        index_position=position,
        code=code,
        message=message,
        target_offset=index.offset,
        target_length=index.length,
        index_name=index.name,
        index=index,
        actual_offset=actual_offset,
        actual_length=actual_length,
        actual_name=actual_name,
        duplicate_index_position=duplicate_position,
    )


def reconcile_metadata_indexes(
    indexes: Sequence[MetadataIndex],
    located_records: Sequence[LocatedMetadata],
    headers: Dict[int, RecordHeader],
) -> List[MetadataIndexIssue]:
    """Compare index entries with scanned physical records and return diagnostics."""
    by_offset = {located.offset: located for located in located_records}
    issues: List[MetadataIndexIssue] = []
    first_position_by_target: Dict[int, int] = {}
    referenced_offsets: Set[int] = set()

    for position, index in enumerate(indexes):
        header = headers.get(index.offset)
        actual = by_offset.get(index.offset)

        if header is None:
            issues.append(
                _issue(
                    position,
                    "index_target_not_found",
                    f"metadata index {position} names {index.name!r} at offset "
                    f"{index.offset}, but no top-level record starts there",
                    index,
                )
            )
            continue

        if header.opcode != METADATA_OPCODE:
            issues.append(
                _issue(
                    position,
                    "index_target_not_metadata",
                    f"metadata index {position} points to opcode 0x{header.opcode:02x} "
                    f"at offset {index.offset}, not a metadata record",
                    index,
                    header=header,
                )
            )
            continue

        if index.length != header.total_length:
            issues.append(
                _issue(
                    position,
                    "index_length_mismatch",
                    f"metadata index {position} declares length {index.length} at offset "
                    f"{index.offset}, but the record is {header.total_length} bytes long",
                    index,
                    actual=actual,
                    header=header,
                )
            )

        if actual is None:
            issues.append(
                _issue(
                    position,
                    "metadata_record_unreadable",
                    f"metadata index {position} points to a metadata header at offset "
                    f"{index.offset}, but its body could not be recovered",
                    index,
                    header=header,
                )
            )
        elif index.name != actual.name:
            issues.append(
                _issue(
                    position,
                    "index_name_mismatch",
                    f"metadata index {position} names {index.name!r}, but the record at "
                    f"offset {index.offset} is named {actual.name!r}",
                    index,
                    actual=actual,
                )
            )

        duplicate_position = first_position_by_target.get(index.offset)
        if duplicate_position is not None:
            issues.append(
                _issue(
                    position,
                    "duplicate_pointer",
                    f"metadata index {position} repeats the pointer used by index "
                    f"{duplicate_position} at offset {index.offset}; the physical metadata "
                    f"record is counted only once",
                    index,
                    actual=actual,
                    duplicate_position=duplicate_position,
                )
            )
        else:
            first_position_by_target[index.offset] = position

        referenced_offsets.add(index.offset)

    for located in located_records:
        if located.offset not in referenced_offsets:
            issues.append(
                MetadataIndexIssue(
                    index_position=-1,
                    code="metadata_index_missing",
                    message=f"physical metadata {located.name!r} at offset "
                    f"{located.offset} is not referenced by a metadata index",
                    target_offset=located.offset,
                    target_length=located.length,
                    index_name=located.name,
                    index=None,
                    actual_offset=located.offset,
                    actual_length=located.length,
                    actual_name=located.name,
                )
            )

    return issues


def build_metadata_recovery_result(
    stream: io.IO[bytes],
    indexes: Sequence[MetadataIndex],
    record_size_limit: Optional[int] = None,
) -> MetadataRecoveryResult:
    """Scan the data section once and reconcile all supplied metadata indexes."""
    headers: Dict[int, RecordHeader] = {}
    located_records = list(
        iter_data_section_metadata(
            stream,
            record_size_limit=record_size_limit,
            headers=headers,
        )
    )
    issues = reconcile_metadata_indexes(indexes, located_records, headers)
    return MetadataRecoveryResult(
        records=[located.metadata for located in located_records],
        located_records=located_records,
        indexes=list(indexes),
        issues=issues,
    )


def warn_about_metadata_index_issues(result: MetadataRecoveryResult) -> None:
    """Emit one warning per reconciled index problem."""
    for issue in result.issues:
        warnings.warn(issue.message, MetadataIndexWarning, stacklevel=2)
