from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from itertools import pairwise
from typing import TYPE_CHECKING, TypeAlias

if TYPE_CHECKING:
    from collections.abc import Iterable

    from dissect.etl.etl import Buffer


class RegionCategory(Enum):
    """Byte classifications used in a preservation account."""

    EVENT = "event"
    METADATA = "metadata"
    RESERVED = "reserved"
    UNKNOWN = "unknown"


RangeInput: TypeAlias = tuple[int, int]
EventFragmentInput: TypeAlias = tuple[str, int, int]


@dataclass(frozen=True, slots=True)
class ByteRange:
    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.end < self.start:
            raise ValueError("byte range must be a non-negative half-open range")

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass(frozen=True, slots=True)
class EventFragment(ByteRange):
    buffer_index: int
    event_id: str


@dataclass(frozen=True, slots=True)
class ByteRegion(ByteRange):
    category: RegionCategory
    event_id: str | None = None
    archive_volume: str | None = None


@dataclass(frozen=True, slots=True)
class EventEvidence:
    event_id: str
    fragments: tuple[EventFragment, ...]

    @property
    def byte_count(self) -> int:
        return sum(fragment.size for fragment in self.fragments)


class BufferByteAccount:
    """Canonical byte account for one physical ETL buffer."""

    def __init__(
        self,
        *,
        buffer_index: int,
        buffer_size: int,
        filled_size: int,
        metadata_size: int,
        events: Iterable[EventFragmentInput] = (),
        unknown_ranges: Iterable[RangeInput] = (),
        archive_volume: str | None = None,
    ):
        self.buffer_index = buffer_index
        self.buffer_size = buffer_size
        self.filled_size = filled_size
        self.metadata_size = metadata_size
        self.archive_volume = archive_volume
        self.events = self._parse_events(events)
        self.unknown_ranges = self._parse_ranges(unknown_ranges, RegionCategory.UNKNOWN)
        self.regions = self._build_regions()

    @property
    def byte_counts(self) -> dict[RegionCategory, int]:
        return {
            category: sum(region.size for region in self.regions if region.category == category)
            for category in RegionCategory
        }

    def _parse_events(self, events: Iterable[EventFragmentInput]) -> tuple[EventFragment, ...]:
        parsed = tuple(
            EventFragment(start=start, end=end, buffer_index=self.buffer_index, event_id=event_id)
            for event_id, start, end in events
        )
        parsed = tuple(sorted(parsed, key=lambda fragment: (fragment.start, fragment.end, fragment.event_id)))
        self._validate_ranges(parsed, RegionCategory.EVENT)
        return parsed

    def _parse_ranges(self, ranges: Iterable[RangeInput], category: RegionCategory) -> tuple[ByteRange, ...]:
        parsed = tuple(ByteRange(start=start, end=end) for start, end in ranges)
        parsed = tuple(sorted(parsed, key=lambda byte_range: (byte_range.start, byte_range.end)))
        self._validate_ranges(parsed, category)
        return parsed

    def _validate_ranges(self, ranges: Iterable[ByteRange], category: RegionCategory) -> None:
        previous_end = 0
        for byte_range in ranges:
            if byte_range.start < previous_end:
                raise ValueError(f"overlapping {category.value} byte ranges")
            limit = self.filled_size if category is RegionCategory.EVENT else self.buffer_size
            if byte_range.end > limit:
                boundary = "filled buffer data" if category is RegionCategory.EVENT else "buffer size"
                raise ValueError(f"{category.value} byte range extends beyond {boundary}")
            previous_end = byte_range.end

    def _build_regions(self) -> tuple[ByteRegion, ...]:
        if self.buffer_index < 0 or self.buffer_size < 0 or self.filled_size < 0 or self.metadata_size < 0:
            raise ValueError("invalid buffer size or metadata size")
        if self.filled_size > self.buffer_size or self.metadata_size > self.filled_size:
            raise ValueError("invalid buffer size or metadata size")

        metadata_end = min(self.metadata_size, self.filled_size)
        nominal_regions = self._nominal_regions(metadata_end)

        unknown = set(self.unknown_ranges)
        regions: list[ByteRegion] = []
        for region in nominal_regions:
            self._split_region(region, unknown, regions)

        self._append_unknown_regions(unknown, regions)
        regions.sort(key=lambda region: (region.start, region.end, region.category.value))
        regions = self._merge_adjacent_regions(regions)
        self._assert_complete(regions)
        return tuple(regions)

    def _nominal_regions(self, metadata_end: int) -> tuple[ByteRegion, ...]:
        regions: list[ByteRegion] = []
        if metadata_end:
            regions.append(ByteRegion(0, metadata_end, RegionCategory.METADATA))
        for event in self.events:
            if event.start < metadata_end:
                raise ValueError("event byte range overlaps partition metadata")
            regions.append(
                ByteRegion(event.start, event.end, RegionCategory.EVENT, event.event_id, self.archive_volume)
            )
        regions.sort(key=lambda region: region.start)

        cursor = 0
        complete: list[ByteRegion] = []
        for region in regions:
            if region.start > cursor:
                complete.append(ByteRegion(cursor, region.start, RegionCategory.RESERVED))
            complete.append(region)
            cursor = region.end
        if cursor < self.buffer_size:
            complete.append(ByteRegion(cursor, self.buffer_size, RegionCategory.RESERVED))
        return tuple(complete)

    def _split_region(self, region: ByteRegion, unknown: set[ByteRange], output: list[ByteRegion]) -> None:
        cursor = region.start
        for unknown_range in self.unknown_ranges:
            overlap_start = max(cursor, unknown_range.start)
            overlap_end = min(region.end, unknown_range.end)
            if overlap_start >= overlap_end:
                continue
            if overlap_start > cursor:
                output.append(
                    ByteRegion(cursor, overlap_start, region.category, region.event_id, region.archive_volume)
                )
            output.append(ByteRegion(overlap_start, overlap_end, RegionCategory.UNKNOWN))
            unknown.discard(unknown_range)
            cursor = overlap_end
        if cursor < region.end:
            output.append(ByteRegion(cursor, region.end, region.category, region.event_id, region.archive_volume))

    def _append_unknown_regions(self, unknown: set[ByteRange], regions: list[ByteRegion]) -> None:
        regions.extend(
            ByteRegion(unknown_range.start, unknown_range.end, RegionCategory.UNKNOWN) for unknown_range in unknown
        )

    def _assert_complete(self, regions: list[ByteRegion]) -> None:
        if not regions or regions[0].start != 0 or regions[-1].end != self.buffer_size:
            raise ValueError("byte regions do not cover the complete buffer")
        for left, right in pairwise(regions):
            if left.end != right.start:
                raise ValueError("byte regions contain a gap or overlap")

    @staticmethod
    def _merge_adjacent_regions(regions: list[ByteRegion]) -> list[ByteRegion]:
        merged: list[ByteRegion] = []
        for region in regions:
            if (
                merged
                and merged[-1].end == region.start
                and merged[-1].category is region.category
                and merged[-1].event_id == region.event_id
                and merged[-1].archive_volume == region.archive_volume
            ):
                previous = merged.pop()
                region = ByteRegion(
                    previous.start,
                    region.end,
                    region.category,
                    region.event_id,
                    region.archive_volume,
                )
            merged.append(region)
        return merged


def buffer_byte_account(
    buffer: Buffer,
    *,
    buffer_index: int,
    events: Iterable[EventFragmentInput] = (),
    unknown_ranges: Iterable[RangeInput] = (),
    archive_volume: str | None = None,
) -> BufferByteAccount:
    """Create a byte account from the parsed header information of a buffer."""
    header_size = len(buffer.etl.c_etl.BufferHeader)
    return BufferByteAccount(
        buffer_index=buffer_index,
        buffer_size=buffer.size,
        filled_size=buffer.filled_bytes,
        metadata_size=header_size,
        events=events,
        unknown_ranges=unknown_ranges,
        archive_volume=archive_volume,
    )


class EvidenceLedger:
    """Deduplicates physical event fragments across buffers and archive volumes."""

    def __init__(self) -> None:
        self._events: dict[str, dict[tuple[int, int, int], EventFragment]] = {}
        self._fragment_owners: dict[tuple[int, int, int], str] = {}
        self._buffers: dict[int, BufferByteAccount] = {}
        self._archive_buffers: dict[tuple[str | None, int], BufferByteAccount] = {}

    @property
    def buffer_accounts(self) -> tuple[BufferByteAccount, ...]:
        return tuple(self._buffers[index] for index in sorted(self._buffers))

    @property
    def events(self) -> tuple[EventEvidence, ...]:
        return tuple(
            EventEvidence(
                event_id=event_id,
                fragments=tuple(sorted(fragments.values(), key=lambda item: (item.buffer_index, item.start, item.end))),
            )
            for event_id, fragments in sorted(self._events.items())
        )

    @property
    def evidence_lower_bound(self) -> int:
        return sum(event.byte_count for event in self.events)

    def lower_bound(self) -> int:
        return self.evidence_lower_bound

    def register_buffer(self, account: BufferByteAccount) -> None:
        existing = self._buffers.get(account.buffer_index)
        archive_key = (account.archive_volume, account.buffer_index)
        archived = self._archive_buffers.get(archive_key)
        if archived is not None and archived.regions != account.regions:
            raise ValueError("conflicting byte account for archive volume and buffer index")
        if existing is not None and self._physical_regions(existing) != self._physical_regions(account):
            raise ValueError("conflicting byte account for buffer index")

        self._archive_buffers[archive_key] = account
        if existing is None:
            self._buffers[account.buffer_index] = account

        for region in account.regions:
            if region.category is RegionCategory.EVENT:
                self.register_fragment(
                    event_id=region.event_id,
                    buffer_index=account.buffer_index,
                    start=region.start,
                    end=region.end,
                )

    @staticmethod
    def _physical_regions(account: BufferByteAccount) -> tuple[tuple[int, int, RegionCategory, str | None], ...]:
        return tuple((region.start, region.end, region.category, region.event_id) for region in account.regions)

    def register_fragment(
        self,
        *,
        event_id: str,
        buffer_index: int,
        start: int,
        end: int,
    ) -> None:
        if buffer_index < 0 or start < 0 or end < start or not event_id:
            raise ValueError("invalid event fragment")
        fragment = EventFragment(start=start, end=end, buffer_index=buffer_index, event_id=event_id)
        physical_key = (buffer_index, start, end)
        owner = self._fragment_owners.get(physical_key)
        if owner is not None:
            if owner != event_id:
                raise ValueError("conflicting event fragments")
            return

        for existing in self._events.get(event_id, {}).values():
            if existing.buffer_index == buffer_index and existing.start < end and start < existing.end:
                raise ValueError("conflicting event fragments")

        self._fragment_owners[physical_key] = event_id
        self._events.setdefault(event_id, {})[physical_key] = fragment

    def byte_counts(self) -> dict[RegionCategory, int]:
        totals = dict.fromkeys(RegionCategory, 0)
        for account in self.buffer_accounts:
            for category, count in account.byte_counts.items():
                totals[category] += count
        return totals


ByteAccount = BufferByteAccount
Ledger = EvidenceLedger
