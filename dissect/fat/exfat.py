from __future__ import annotations

import logging
import os
import struct
from collections import OrderedDict, defaultdict
from dataclasses import dataclass
from itertools import groupby
from operator import itemgetter
from types import MappingProxyType
from typing import TYPE_CHECKING, BinaryIO

from dissect.util.stream import RangeStream, RunlistStream

from dissect.fat.c_exfat import (
    BITMAP_ENTRY,
    DIR_ENTRY_SIZE,
    EOC,
    FAT_ENTRY_SIZE,
    FILE_ENTRY,
    NO_VOLUME_LABEL_ENTRY,
    UPCASE_TABLE_ENTRY,
    VOLUME_LABEL_ENTRY,
    c_exfat,
)
from dissect.fat.exceptions import InvalidHeaderMagic

if TYPE_CHECKING:
    from collections.abc import ItemsView, Iterator, KeysView, Mapping, ValuesView

__all__ = [
    "ClusterClaim",
    "ClusterLookupResult",
    "ClusterOwnership",
    "ExFAT",
    "OwnershipConflict",
]

log = logging.getLogger(__name__)
log.setLevel(os.getenv("DISSECT_LOG_EXFAT", "CRITICAL"))


@dataclass(frozen=True)
class ClusterClaim:
    """A directory or file system record that claims a cluster range.

    A claim is evidence, not a conclusion. Multiple claims can be returned for the same cluster when records disagree.
    """

    kind: str
    start_cluster: int
    cluster_count: int
    path: str | None = None
    record_type: str | None = None
    entry_type: int | None = None
    in_use: bool = True
    data_length: int | None = None
    entry_offset: int | None = None
    entry_byte_offset: int | None = None
    stream_offset: int | None = None
    stream_byte_offset: int | None = None
    start_sector: int | None = None
    chain_source: str | None = None
    missing_clusters: tuple[int, ...] = ()
    truncated: bool = False

    @property
    def end_cluster(self) -> int:
        """Last cluster in this claim, inclusive."""
        return self.start_cluster + self.cluster_count - 1

    @property
    def sector(self) -> int | None:
        """Sector of the first claimed cluster."""
        return self.start_sector

    @property
    def source(self) -> str:
        """Human-readable source of the claim."""
        return self.path or self.kind

    @property
    def source_id(self) -> str:
        """Unambiguous source identifier, including the record kind."""
        return f"{self.kind}:{self.path}" if self.path else self.kind

    @property
    def deleted(self) -> bool:
        """Whether the source record is no longer in use."""
        return not self.in_use

    def contains(self, cluster: int) -> bool:
        """Return whether this claim covers ``cluster``."""
        return self.start_cluster <= cluster <= self.end_cluster


@dataclass(frozen=True)
class ClusterOwnership:
    """All ownership evidence for a single cluster."""

    cluster: int
    bitmap_allocated: bool | None
    claims: tuple[ClusterClaim, ...] = ()
    missing: bool = False
    bitmap_unknown: bool = False

    @property
    def allocated(self) -> bool | None:
        """Allocation state from the allocation bitmap, or ``None`` when unavailable."""
        return self.bitmap_allocated

    @property
    def owners(self) -> tuple[ClusterClaim, ...]:
        """Records that claim ownership of this cluster."""
        return self.claims

    @property
    def claim_count(self) -> int:
        return len(self.claims)

    @property
    def sources(self) -> tuple[str, ...]:
        """Unique, human-readable claim sources."""
        return tuple(sorted({claim.source for claim in self.claims}))

    @property
    def source_ids(self) -> tuple[str, ...]:
        """Unique, unambiguous claim source identifiers."""
        return tuple(sorted({claim.source_id for claim in self.claims}))

    @property
    def is_conflict(self) -> bool:
        """Whether more than one independent record claims this cluster."""
        return len(self.claims) > 1

    def __iter__(self) -> Iterator[ClusterClaim]:
        return iter(self.claims)

    def __len__(self) -> int:
        return len(self.claims)

    def __getitem__(self, index: int) -> ClusterClaim:
        return self.claims[index]


@dataclass(frozen=True)
class OwnershipConflict:
    """A contiguous range for which the same source set makes competing claims."""

    start_cluster: int
    end_cluster: int
    claims: tuple[ClusterClaim, ...]

    @property
    def cluster_count(self) -> int:
        return self.end_cluster - self.start_cluster + 1

    @property
    def sources(self) -> tuple[str, ...]:
        return tuple(sorted({claim.source for claim in self.claims}))

    @property
    def source_ids(self) -> tuple[str, ...]:
        return tuple(sorted({claim.source_id for claim in self.claims}))


@dataclass(frozen=True)
class ClusterLookupResult:
    """Read-only result of a cluster reverse lookup.

    ``complete`` is false when the query or a referenced range extends beyond the available evidence. Available
    clusters and claims are still returned in that case.
    """

    start_cluster: int
    end_cluster: int
    by_cluster: Mapping[int, ClusterOwnership]
    missing_clusters: tuple[int, ...]
    conflicts: tuple[OwnershipConflict, ...]
    bitmap_available: bool = True

    @property
    def clusters(self) -> Mapping[int, ClusterOwnership]:
        """Cluster evidence, keyed by cluster number."""
        return self.by_cluster

    @property
    def evidence(self) -> Mapping[int, ClusterOwnership]:
        return self.by_cluster

    @property
    def owners(self) -> tuple[ClusterClaim, ...]:
        """All unique claims intersecting the requested range."""
        return self.claims

    @property
    def bitmap(self) -> Mapping[int, bool | None]:
        """Allocation states for the queried clusters, keyed by cluster number."""
        return MappingProxyType({cluster: ownership.allocated for cluster, ownership in self.by_cluster.items()})

    @property
    def missing(self) -> tuple[int, ...]:
        return self.missing_clusters

    @property
    def complete(self) -> bool:
        return (
            self.bitmap_available
            and not self.missing_clusters
            and not self.incomplete_claims
            and all(not ownership.bitmap_unknown for ownership in self.by_cluster.values())
        )

    @property
    def partial(self) -> bool:
        return not self.complete

    @property
    def claims(self) -> tuple[ClusterClaim, ...]:
        """Unique claims intersecting the requested range."""
        claims = {
            (claim.source_id, claim.entry_offset, claim.start_cluster, claim.cluster_count): claim
            for claim in self._iter_claims()
        }
        return tuple(claims[key] for key in sorted(claims))

    @property
    def claim_count(self) -> int:
        return len(self.claims)

    @property
    def sources(self) -> tuple[str, ...]:
        return tuple(sorted({claim.source for claim in self.claims}))

    @property
    def source_ids(self) -> tuple[str, ...]:
        return tuple(sorted({claim.source_id for claim in self.claims}))

    @property
    def incomplete_claims(self) -> tuple[ClusterClaim, ...]:
        """Claims with unresolved or missing referenced clusters."""
        return tuple(claim for claim in self.claims if claim.truncated or claim.missing_clusters)

    @property
    def conflict_count(self) -> int:
        return len(self.conflicts)

    @property
    def conflicting_clusters(self) -> tuple[int, ...]:
        return tuple(cluster for cluster, ownership in self.by_cluster.items() if ownership.is_conflict)

    def _iter_claims(self) -> Iterator[ClusterClaim]:
        for ownership in self.by_cluster.values():
            yield from ownership.claims

    def for_cluster(self, cluster: int) -> ClusterOwnership:
        """Return evidence for ``cluster``, including an empty record when it was not queried."""
        return self.by_cluster.get(
            cluster,
            ClusterOwnership(cluster=cluster, bitmap_allocated=None, missing=True, bitmap_unknown=True),
        )

    def claims_for_cluster(self, cluster: int) -> tuple[ClusterClaim, ...]:
        return self.for_cluster(cluster).claims

    def sources_for_cluster(self, cluster: int) -> tuple[str, ...]:
        return self.for_cluster(cluster).sources

    def __getitem__(self, cluster: int) -> ClusterOwnership:
        return self.by_cluster[cluster]

    def __contains__(self, cluster: object) -> bool:
        return cluster in self.by_cluster

    def __iter__(self) -> Iterator[int]:
        return iter(self.by_cluster)

    def __len__(self) -> int:
        return len(self.by_cluster)

    def keys(self) -> KeysView[int]:
        return self.by_cluster.keys()

    def values(self) -> ValuesView[ClusterOwnership]:
        return self.by_cluster.values()

    def items(self) -> ItemsView[int, ClusterOwnership]:
        return self.by_cluster.items()

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serialisable representation suitable for a report or follow-up acquisition query."""
        return {
            "range": [self.start_cluster, self.end_cluster],
            "complete": self.complete,
            "partial": self.partial,
            "bitmap_available": self.bitmap_available,
            "claim_count": self.claim_count,
            "conflict_count": self.conflict_count,
            "missing_clusters": list(self.missing_clusters),
            "clusters": [
                {
                    "cluster": ownership.cluster,
                    "allocated": ownership.allocated,
                    "missing": ownership.missing,
                    "bitmap_unknown": ownership.bitmap_unknown,
                    "claim_count": ownership.claim_count,
                    "claims": [claim.source_id for claim in ownership.claims],
                }
                for ownership in self.by_cluster.values()
            ],
            "claims": [
                {
                    "kind": claim.kind,
                    "path": claim.path,
                    "record_type": claim.record_type,
                    "start_cluster": claim.start_cluster,
                    "end_cluster": claim.end_cluster,
                    "in_use": claim.in_use,
                    "entry_offset": claim.entry_offset,
                    "entry_byte_offset": claim.entry_byte_offset,
                    "stream_offset": claim.stream_offset,
                    "stream_byte_offset": claim.stream_byte_offset,
                }
                for claim in self.claims
            ],
            "sources": list(self.sources),
            "conflicts": [
                {
                    "start_cluster": conflict.start_cluster,
                    "end_cluster": conflict.end_cluster,
                    "sources": list(conflict.sources),
                    "claims": [
                        {
                            "source": claim.source_id,
                            "kind": claim.kind,
                            "path": claim.path,
                            "in_use": claim.in_use,
                            "entry_offset": claim.entry_offset,
                            "entry_byte_offset": claim.entry_byte_offset,
                            "stream_offset": claim.stream_offset,
                            "stream_byte_offset": claim.stream_byte_offset,
                        }
                        for claim in conflict.claims
                    ],
                }
                for conflict in self.conflicts
            ],
        }


class ExFAT:
    def __init__(self, fh: BinaryIO):
        self.filesystem = fh
        fh.seek(0)

        self.vbr = c_exfat.EXFAT_HEADER(fh.read(512))
        self.fs_name = self.vbr.fs_name
        if self.fs_name != b"EXFAT   ":
            raise InvalidHeaderMagic("Invalid exFAT header magic")

        # These get stored as exponents
        self.sector_size = 2**self.vbr.bytes_per_sector_exp
        self.cluster_size = self.sector_size * (2**self.vbr.sectors_per_cluster_exp)

        self.fat_sector = self.vbr.fat_sector  # Almost always sector 128 (absolute)
        self.fat_sector_count = self.vbr.fat_sector_count
        self.fat_size = self.fat_sector_count * self.sector_size
        self.fat = RangeStream(fh, (self.fat_sector * self.sector_size), self.fat_size)

        self.cluster_heap_sector = self.vbr.cluster_heap_sector
        self.cluster_count = self.vbr.cluster_heap_count
        self.root_dir_cluster = self.vbr.root_dir_cluster
        self.root_dir_sector = self.cluster_to_sector(self.root_dir_cluster)
        self.root_directory = RootDirectory(fh, self.root_dir_cluster, self)
        self.files = self.root_directory.dict  # maybe linked list to be able to traverse sub directories easier?

        self.alloc_bitmap = self.root_directory.bitmap_entry
        self.upcase_table = self.root_directory.upcase_entry
        self.volume_label = (
            self.root_directory.volume_entry.volume_label.strip("\x00") if self.root_directory.volume_entry else ""
        )

        self._image_size = self._get_image_size(fh)
        self._reverse_claims: tuple[ClusterClaim, ...] | None = None
        self._ownership_index_cache: Mapping[int, tuple[ClusterClaim, ...]] | None = None
        self._reverse_missing: frozenset[int] = frozenset()
        self._bitmap_allocations: Mapping[int, bool] = MappingProxyType({})
        self._bitmap_available = False

    def cluster_to_sector(self, cluster: int) -> int | None:
        """Returns the clusters' corresponding sector address.

        Args:
            cluster (int): cluster address

        Returns:
            int: corresponding sector address if available
        """
        sector = ((cluster - 2) * (2**self.vbr.sectors_per_cluster_exp)) + self.cluster_heap_sector
        return sector if sector > 0 else None

    def sector_to_cluster(self, sector: int) -> int | None:
        """Returns the sectors' corresponding cluster address.

        Args:
            sector (int): sector address

        Returns:
            int: corresponding cluster address if available
        """
        cluster = ((sector - self.cluster_to_sector(2)) // self.sector_size) + 2
        return cluster if cluster >= 2 else None

    def runlist(
        self, starting_cluster: int, not_fragmented: bool = True, size: int | None = None
    ) -> list[tuple[int, int]]:
        """Creates a RunlistStream compatible runlist from exFAT FAT structures, in sectors.

        Args:
            starting_cluster (int): First cluster of file, folder or location in question

        Returns:
            runlist: [(sector_offset, run_length_in_sectors)]
        """
        # If file is not fragmented clusters will not be present in the FAT
        cluster_chain = [starting_cluster] if not_fragmented else self.get_cluster_chain(starting_cluster)
        runlist = []
        sectors_per_cluster = 2**self.vbr.sectors_per_cluster_exp

        if not cluster_chain:
            return runlist

        # TODO Graceful way to construct a runlist of non-fragmented streams spanning multiple sectors
        if size:
            run = -(-size // self.cluster_size) * sectors_per_cluster
            runlist.append((self.cluster_to_sector(cluster_chain[0]), run))
        else:
            # This is a somewhat convoluted, but short way to group successive
            # clusters together.
            # As the cluster numbers in the cluster_chain are strictly
            # incrementing, a successive range of clusters will have the same
            # delta with respect to their position in the cluster_chain, which
            # is different from any other successive range, which is what is
            # used in the groupby().
            # Example: [(3, 1), (4, 1), (6, 1)] becomes [(3, 2), (6, 1)]
            for _, cluster_group in groupby(enumerate(cluster_chain), lambda i: i[0] - i[1]):
                run = list(map(itemgetter(1), cluster_group))
                start_cluster = run[0]
                run_len = len(run) * sectors_per_cluster
                runlist.append((self.cluster_to_sector(start_cluster), run_len))

        return runlist

    def get_cluster_chain(self, starting_cluster: int) -> list[int]:
        """Reads the on disk FAT to construct the cluster chain.

        Args:
            starting_cluster (int): cluster to look-up the chain from

        Returns:
            list: Chain of clusters. Including starting_cluster
        """
        chain = []
        seen = set()
        current = starting_cluster

        if current < 2:
            return chain

        while current != EOC and current >= 2 and current not in seen:
            if len(chain) > self.cluster_count + 2:
                break

            seen.add(current)
            self.fat.seek(current * FAT_ENTRY_SIZE)
            value = self.fat.read(FAT_ENTRY_SIZE)
            if len(value) != FAT_ENTRY_SIZE:
                break

            chain.append(current)
            current = struct.unpack("<L", value)[0]

        return chain

    @staticmethod
    def _get_image_size(fh: BinaryIO) -> int | None:
        try:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(0)
        except (OSError, ValueError):
            return None

        return size

    def _fat_chain_limited(self, starting_cluster: int, limit: int) -> list[int]:
        chain = []
        seen = set()
        current = starting_cluster

        while len(chain) < limit and current >= 2 and current != EOC and current not in seen:
            if current >= self.cluster_count + 2:
                break

            seen.add(current)
            chain.append(current)

            try:
                self.fat.seek(current * FAT_ENTRY_SIZE)
                value = self.fat.read(FAT_ENTRY_SIZE)
            except (OSError, ValueError):
                break

            if len(value) != FAT_ENTRY_SIZE:
                break

            current = struct.unpack("<L", value)[0]

        return chain

    def _cluster_available(self, cluster: int) -> bool:
        if cluster < 2 or cluster >= self.cluster_count + 2:
            return False

        sector = self.cluster_to_sector(cluster)
        if sector is None or sector < 0:
            return False

        return self._image_size is None or (sector + 1) * self.sector_size <= self._image_size

    def _read_cluster(self, cluster: int) -> tuple[bytes, bool]:
        if not self._cluster_available(cluster):
            return b"", False

        sector = self.cluster_to_sector(cluster)
        offset = (sector or 0) * self.sector_size
        try:
            self.filesystem.seek(offset)
            data = self.filesystem.read(self.cluster_size)
        except (OSError, ValueError):
            return b"", False

        if len(data) != self.cluster_size:
            return data.ljust(self.cluster_size, b"\x00"), False

        return data, True

    def _extent_clusters(self, start_cluster: int, length: int, fragmented: bool) -> tuple[list[int], bool]:
        if length <= 0:
            return [], False

        cluster_count = -(-length // self.cluster_size)
        truncated = False
        if cluster_count > self.cluster_count + 2:
            cluster_count = self.cluster_count + 2
            truncated = True

        if fragmented:
            clusters = self._fat_chain_limited(start_cluster, cluster_count)
            if len(clusters) < cluster_count:
                truncated = True
        else:
            clusters = list(range(start_cluster, start_cluster + cluster_count))

        return clusters, truncated

    @staticmethod
    def _group_clusters(clusters: list[int]) -> Iterator[tuple[int, int]]:
        if not clusters:
            return

        run_start = clusters[0]
        previous = clusters[0]
        for cluster in clusters[1:]:
            if cluster == previous + 1:
                previous = cluster
                continue

            yield run_start, previous - run_start + 1
            run_start = previous = cluster

        yield run_start, previous - run_start + 1

    def _extent_claims(
        self,
        start_cluster: int,
        length: int,
        *,
        kind: str,
        path: str | None,
        record_type: str,
        fragmented: bool = False,
        entry_type: int | None = None,
        in_use: bool = True,
        entry_offset: int | None = None,
        entry_byte_offset: int | None = None,
        stream_offset: int | None = None,
        stream_byte_offset: int | None = None,
        missing: set[int],
    ) -> list[ClusterClaim]:
        clusters, truncated = self._extent_clusters(start_cluster, length, fragmented)
        if not clusters:
            return []

        unavailable = {cluster for cluster in clusters if not self._cluster_available(cluster)}
        missing.update(unavailable)

        claims = []
        for run_start, run_count in self._group_clusters(clusters):
            run_clusters = range(run_start, run_start + run_count)
            claims.append(
                ClusterClaim(
                    kind=kind,
                    start_cluster=run_start,
                    cluster_count=run_count,
                    path=path,
                    record_type=record_type,
                    entry_type=entry_type,
                    in_use=in_use,
                    data_length=length,
                    entry_offset=entry_offset,
                    entry_byte_offset=entry_byte_offset,
                    stream_offset=stream_offset,
                    stream_byte_offset=stream_byte_offset,
                    start_sector=self.cluster_to_sector(run_start) if run_start >= 2 else None,
                    chain_source="fat" if fragmented else "contiguous",
                    missing_clusters=tuple(cluster for cluster in run_clusters if cluster in unavailable),
                    truncated=truncated,
                )
            )

        return claims

    def _read_extent(self, start_cluster: int, length: int, fragmented: bool = False) -> tuple[bytes, bool]:
        clusters, truncated = self._extent_clusters(start_cluster, length, fragmented)
        data = bytearray()
        available = False

        for cluster in clusters:
            chunk, readable = self._read_cluster(cluster)
            data.extend(chunk)
            available = available or readable

        return bytes(data[:length]), available and not truncated

    def _directory_clusters(self, start_cluster: int, length: int, fragmented: bool) -> list[int]:
        return self._extent_clusters(start_cluster, length, fragmented)[0]

    def _read_directory(self, start_cluster: int, length: int, fragmented: bool) -> tuple[bytes, list[int], set[int]]:
        clusters = self._directory_clusters(start_cluster, length, fragmented)
        data = bytearray()
        missing = set()

        for cluster in clusters:
            chunk, readable = self._read_cluster(cluster)
            if not readable:
                missing.add(cluster)
            data.extend(chunk)

        return bytes(data[:length]), clusters, missing

    def _directory_byte_offset(self, clusters: list[int], offset: int) -> int | None:
        if not clusters or offset < 0:
            return None

        cluster_index, in_cluster = divmod(offset, self.cluster_size)
        if cluster_index >= len(clusters):
            return None

        cluster = clusters[cluster_index]
        if not self._cluster_available(cluster):
            return None

        sector = self.cluster_to_sector(cluster)
        if sector is None:
            return None

        return sector * self.sector_size + in_cluster

    @staticmethod
    def _find_system_entry(data: bytes, entry_type: int) -> int | None:
        for offset in range(0, len(data) - DIR_ENTRY_SIZE + 1, DIR_ENTRY_SIZE):
            if data[offset] == entry_type:
                return offset

        return None

    @staticmethod
    def _construct_evidence_filename(entries: list[bytes]) -> str:
        if not entries:
            return ""

        parts = []
        for raw in entries:
            entry = c_exfat.FILENAME_DIRECTORY_ENTRY(raw)
            parts.append(entry.filename)

        return "".join(parts).split("\x00", 1)[0]

    def _scan_directory(
        self,
        data: bytes,
        clusters: list[int],
        base_offset: int,
        path: str,
        visited: set[int],
        claims: list[ClusterClaim],
        missing: set[int],
    ) -> None:
        offset = 0
        while offset + DIR_ENTRY_SIZE <= len(data):
            entry_type = data[offset]
            if entry_type == 0x00:
                break

            if entry_type not in (0x85, 0x05):
                offset += DIR_ENTRY_SIZE
                continue

            subentry_count = data[offset + 1]
            if not 2 <= subentry_count <= 32 or offset + (subentry_count + 1) * DIR_ENTRY_SIZE > len(data):
                offset += DIR_ENTRY_SIZE
                continue

            metadata = c_exfat.FILE_DIRECTORY_ENTRY(data[offset : offset + DIR_ENTRY_SIZE])
            secondary = [
                data[offset + i * DIR_ENTRY_SIZE : offset + (i + 1) * DIR_ENTRY_SIZE]
                for i in range(1, subentry_count + 1)
            ]

            stream_raw = next((raw for raw in secondary if raw[0] in (0xC0, 0x40)), None)
            filename_raw = [raw for raw in secondary if raw[0] in (0xC1, 0x41)]
            if stream_raw is None:
                offset += (subentry_count + 1) * DIR_ENTRY_SIZE
                continue

            stream = c_exfat.STREAM_DIRECTORY_ENTRY(stream_raw)
            in_use = bool(entry_type & 0x80)
            name = self._construct_evidence_filename(filename_raw)
            if not name:
                name = f"<unnamed@{base_offset + offset}>"

            child_path = f"/{name}" if path == "/" else f"{path}/{name}"
            is_directory = bool(metadata.attributes.directory)
            kind = "directory" if is_directory else "file"
            entry_offset = base_offset + offset
            entry_byte_offset = self._directory_byte_offset(clusters, entry_offset)
            stream_offset = base_offset + offset + secondary.index(stream_raw) * DIR_ENTRY_SIZE + DIR_ENTRY_SIZE

            claims.extend(
                self._extent_claims(
                    stream.location,
                    stream.data_length,
                    kind=kind,
                    path=child_path,
                    record_type="stream_directory_entry",
                    fragmented=not stream.flags.not_fragmented,
                    entry_type=entry_type,
                    in_use=in_use,
                    entry_offset=entry_offset,
                    entry_byte_offset=entry_byte_offset,
                    stream_offset=stream_offset,
                    stream_byte_offset=self._directory_byte_offset(clusters, stream_offset),
                    missing=missing,
                )
            )

            if is_directory and in_use and stream.location not in visited and stream.data_length:
                visited.add(stream.location)
                child_data, child_clusters, child_missing = self._read_directory(
                    stream.location,
                    stream.data_length,
                    not stream.flags.not_fragmented,
                )
                missing.update(child_missing)
                self._scan_directory(
                    child_data,
                    child_clusters,
                    0,
                    child_path,
                    visited,
                    claims,
                    missing,
                )

            offset += (subentry_count + 1) * DIR_ENTRY_SIZE

    def _ensure_ownership_index(self) -> None:
        if self._reverse_claims is not None:
            return

        claims: list[ClusterClaim] = []
        missing: set[int] = set()

        root_length = self.root_directory.size or self.cluster_size
        root_clusters = self._directory_clusters(self.root_dir_cluster, root_length, True)
        root_data, root_clusters, root_missing = self._read_directory(
            self.root_dir_cluster,
            root_length,
            True,
        )
        missing.update(root_missing)

        claims.extend(
            self._extent_claims(
                self.root_dir_cluster,
                root_length,
                kind="root_directory",
                path="/",
                record_type="root_directory",
                fragmented=True,
                missing=missing,
            )
        )

        if self.alloc_bitmap and self.alloc_bitmap.bitmap_length:
            bitmap_start = self.alloc_bitmap.bitmap_start_cluster
            bitmap_length = self.alloc_bitmap.bitmap_length
            bitmap_entry_offset = self._find_system_entry(root_data, BITMAP_ENTRY)
            claims.extend(
                self._extent_claims(
                    bitmap_start,
                    bitmap_length,
                    kind="allocation_bitmap",
                    path=None,
                    record_type="allocation_bitmap_entry",
                    entry_type=BITMAP_ENTRY,
                    entry_offset=bitmap_entry_offset,
                    entry_byte_offset=self._directory_byte_offset(root_clusters, bitmap_entry_offset)
                    if bitmap_entry_offset is not None
                    else None,
                    missing=missing,
                )
            )

            bitmap_data, complete = self._read_extent(bitmap_start, bitmap_length)
            self._bitmap_available = bool(bitmap_data) and complete
            allocations = {}
            for cluster in range(2, self.cluster_count + 2):
                bit_index = cluster - 2
                byte_index, bit_offset = divmod(bit_index, 8)
                if byte_index >= len(bitmap_data):
                    break
                allocations[cluster] = bool(bitmap_data[byte_index] & (1 << bit_offset))
            self._bitmap_allocations = MappingProxyType(allocations)

        if self.upcase_table and self.upcase_table.upcase_length:
            upcase_entry_offset = self._find_system_entry(root_data, UPCASE_TABLE_ENTRY)
            claims.extend(
                self._extent_claims(
                    self.upcase_table.upcase_start_cluster,
                    self.upcase_table.upcase_length,
                    kind="upcase_table",
                    path=None,
                    record_type="upcase_table_entry",
                    entry_type=UPCASE_TABLE_ENTRY,
                    entry_offset=upcase_entry_offset,
                    entry_byte_offset=self._directory_byte_offset(root_clusters, upcase_entry_offset)
                    if upcase_entry_offset is not None
                    else None,
                    missing=missing,
                )
            )

        self._scan_directory(
            root_data,
            root_clusters,
            0,
            "/",
            {self.root_dir_cluster},
            claims,
            missing,
        )

        index: dict[int, list[ClusterClaim]] = defaultdict(list)
        for claim in claims:
            first = max(2, claim.start_cluster)
            last = claim.end_cluster
            for cluster in range(first, last + 1):
                index[cluster].append(claim)

        deduplicated = {}
        for cluster, cluster_claims in index.items():
            unique = {
                (
                    claim.source_id,
                    claim.entry_offset,
                    claim.start_cluster,
                    claim.cluster_count,
                    claim.in_use,
                ): claim
                for claim in cluster_claims
            }
            deduplicated[cluster] = tuple(unique[key] for key in sorted(unique))

        self._ownership_index_cache = MappingProxyType(deduplicated)
        self._reverse_claims = tuple(claims)
        self._reverse_missing = frozenset(missing)

    @property
    def ownership_index(self) -> Mapping[int, tuple[ClusterClaim, ...]]:
        """Read-only cluster to ownership-claim index."""
        self._ensure_ownership_index()
        return self._ownership_index_cache or MappingProxyType({})

    @property
    def cluster_index(self) -> Mapping[int, tuple[ClusterClaim, ...]]:
        return self.ownership_index

    @property
    def claim_index(self) -> Mapping[int, tuple[ClusterClaim, ...]]:
        return self.ownership_index

    def reverse_lookup(
        self,
        start_cluster: int | range | tuple[int, int],
        end_cluster: int | None = None,
    ) -> ClusterLookupResult:
        """Return ownership evidence for a cluster or inclusive cluster range.

        Missing bitmap or referenced data does not abort the query. Existing evidence is returned and the missing
        clusters are listed on the result.
        """
        if isinstance(start_cluster, range):
            if start_cluster.step != 1:
                raise ValueError("Only contiguous cluster ranges are supported")
            end_cluster = start_cluster.stop - 1
            start_cluster = start_cluster.start
        elif isinstance(start_cluster, tuple):
            start_cluster, end_cluster = start_cluster

        if end_cluster is None:
            end_cluster = start_cluster
        if start_cluster < 0 or end_cluster < start_cluster:
            raise ValueError("Invalid cluster range")

        self._ensure_ownership_index()
        index = self._ownership_index_cache or {}
        by_cluster = {}
        missing = set()

        for cluster in range(start_cluster, end_cluster + 1):
            claims = index.get(cluster, ())
            bitmap_allocated = self._bitmap_allocations.get(cluster)
            bitmap_unknown = bitmap_allocated is None
            cluster_missing = (
                cluster < 2
                or cluster >= self.cluster_count + 2
                or cluster in self._reverse_missing
                or not self._cluster_available(cluster)
            )
            if cluster_missing:
                missing.add(cluster)

            by_cluster[cluster] = ClusterOwnership(
                cluster=cluster,
                bitmap_allocated=bitmap_allocated,
                claims=claims,
                missing=cluster_missing,
                bitmap_unknown=bitmap_unknown,
            )

        conflicts = self._find_conflicts(by_cluster)
        return ClusterLookupResult(
            start_cluster=start_cluster,
            end_cluster=end_cluster,
            by_cluster=MappingProxyType(by_cluster),
            missing_clusters=tuple(sorted(missing)),
            conflicts=conflicts,
            bitmap_available=self._bitmap_available,
        )

    @staticmethod
    def _find_conflicts(by_cluster: Mapping[int, ClusterOwnership]) -> tuple[OwnershipConflict, ...]:
        conflicts = []
        current_key = None
        current_start = None
        current_end = None
        current_claims: tuple[ClusterClaim, ...] = ()

        for cluster in sorted(by_cluster):
            ownership = by_cluster[cluster]
            if not ownership.is_conflict:
                if current_key is not None:
                    conflicts.append(OwnershipConflict(current_start, current_end, current_claims))
                    current_key = None
                continue

            key = tuple(
                (
                    claim.source_id,
                    claim.entry_offset,
                    claim.start_cluster,
                    claim.cluster_count,
                    claim.in_use,
                )
                for claim in ownership.claims
            )
            if current_key == key and current_end is not None and cluster == current_end + 1:
                current_end = cluster
            else:
                if current_key is not None:
                    conflicts.append(OwnershipConflict(current_start, current_end, current_claims))
                current_key = key
                current_start = cluster
                current_end = cluster
                current_claims = ownership.claims

        if current_key is not None:
            conflicts.append(OwnershipConflict(current_start, current_end, current_claims))

        return tuple(conflicts)

    def lookup_clusters(
        self,
        start_cluster: int | range | tuple[int, int],
        end_cluster: int | None = None,
    ) -> ClusterLookupResult:
        return self.reverse_lookup(start_cluster, end_cluster)

    def lookup_range(self, start: int, end: int) -> ClusterLookupResult:
        return self.reverse_lookup(start, end)

    def lookup_cluster(self, cluster: int) -> ClusterOwnership:
        return self.reverse_lookup(cluster).for_cluster(cluster)

    def cluster_owners(self, cluster: int) -> tuple[ClusterClaim, ...]:
        """Return records that claim ``cluster``."""
        return self.lookup_cluster(cluster).claims

    lookup = reverse_lookup
    reverse_lookup_cluster = lookup_cluster
    get_cluster_evidence = lookup_cluster
    get_cluster_ownership = lookup_cluster
    cluster_evidence = lookup_cluster
    ownership_for_cluster = lookup_cluster
    trace_cluster = lookup_cluster
    get_cluster_owners = cluster_owners
    get_cluster_claims = cluster_owners
    owners_of = cluster_owners
    owners_of_cluster = cluster_owners
    claims_for_cluster = cluster_owners
    cluster_claims = cluster_owners

    @staticmethod
    def _utc_timezone(timezone: int) -> dict[str, str | int]:
        """Converts a Microsoft exFAT timezone byte to its UTC timezone equivalent.

        Args:
            timezone (int): exFAT timezone byte

        Returns:
            dict: UTC name (str), UTC offset in minutes (int)
        """
        #    utc_bool -64 32 16 : 8 4 2 1
        #              ^ sign
        TIMEZONE_MINUTE_INCREMENT = 15
        utc_enabled = timezone >> 7
        signed = (timezone >> 6) & 0x11  # Check if the second bit is set

        if utc_enabled:
            if signed:
                utc_minute_offset = ((timezone & 0x3F) - 64) * TIMEZONE_MINUTE_INCREMENT
            else:
                utc_minute_offset = (timezone & 0x7F) * TIMEZONE_MINUTE_INCREMENT

            hours, minutes = divmod(utc_minute_offset, 60)
            utc_name = f"UTC{hours:+03}:{minutes:02}"

            return {"name": utc_name, "offset": utc_minute_offset}

        return {"name": "localtime", "offset": 0}


class RootDirectory:
    def __init__(self, fh: BinaryIO, location: int, exfat: ExFAT):
        self.exfat = exfat
        self.location = location
        self.size = 0
        self.root_dir = None
        self.volume_entry = None
        self.upcase_entry = None
        self.bitmap_entry = None
        self.dict = OrderedDict()
        self._parse_root_dir(fh)

    def _parse_root_dir(self, fh: BinaryIO) -> None:
        """Parses the passed fh to construct the Root directory object."""
        # Root dir is always present in FAT so we pass False to traverse the FAT table
        # thus root dir is per definition fragmented
        runlist = self.exfat.runlist(self.location, False)
        size = 0  # in bytes

        # Calculate size of rootdir from runlist since rootdir has no size attribute
        for run in runlist:
            size += run[1] * self.exfat.sector_size

        self.size = size
        self.root_dir = RunlistStream(fh, runlist, self.size, self.exfat.sector_size)
        self.dict = self._create_root_dir(self.root_dir)

    def _parse_subdir(self, entry: c_exfat.FILE) -> OrderedDict:
        """Parses the given sub directory file directory entry for containing files.

        Args:
            entry (FILE): Directory FILE entry

        Returns:
            OrderedDict: Containing files in sub directory
        """
        folder_location = entry.stream.location
        folder_size = entry.stream.data_length  # in bytes
        folder_runlist = self.exfat.runlist(folder_location, not_fragmented=entry.stream.flags.not_fragmented)

        fh = RunlistStream(self.exfat.filesystem, folder_runlist, folder_size, self.exfat.sector_size)
        return self._parse_file_entries(fh)

    @staticmethod
    def _construct_filename(fn_entries: list[c_exfat.FILENAME_DIRECTORY_ENTRY], is_dir: bool = False) -> str:
        """Assembles the filename from given file name directory entries.

        Args:
            fn_entries (list): A list of exFAT file name directory entries

        Returns:
            str: Name of file or folder stripped from trailing null values
        """
        filename = []
        if len(fn_entries) == 1:
            filename = fn_entries[0].filename.strip("\x00")
        else:
            for fn_entry in fn_entries:
                filename.append(fn_entry.filename)

            filename = "".join(filename).strip("\x00")

        return filename if not is_dir else filename + "/"

    def _parse_file_entries(self, fh: BinaryIO) -> OrderedDict:
        """Finds and parses file entries in a given file handle (file like object).

        Args:
            fh (Stream object): Any stream object

        Returns:
            OrderedDict: Found and parsed file directory entries
        """
        entries = OrderedDict()

        while fh.tell() < fh.size:
            raw = fh.read(DIR_ENTRY_SIZE)
            if len(raw) != DIR_ENTRY_SIZE:
                break

            entry = c_exfat.FILE_DIRECTORY_ENTRY(raw)

            if entry.entry_type == FILE_ENTRY:  # Or entry.entry_type == 0x05:
                # Entry is a file so we reuse it
                metadata = entry
                if not 2 <= metadata.subentry_count <= 32:
                    continue

                # -1 because the metadata entry includes the stream dir entry in its count
                fnentry_count = metadata.subentry_count - 1

                stream_raw = fh.read(DIR_ENTRY_SIZE)
                if len(stream_raw) != DIR_ENTRY_SIZE:
                    break
                stream = c_exfat.STREAM_DIRECTORY_ENTRY(stream_raw)

                fn_entries = []
                for _ in range(fnentry_count):
                    fn_raw = fh.read(DIR_ENTRY_SIZE)
                    if len(fn_raw) != DIR_ENTRY_SIZE:
                        break
                    fn_entries.append(c_exfat.FILENAME_DIRECTORY_ENTRY(fn_raw))

                file_ = c_exfat.FILE(metadata=metadata, stream=stream, fn_entries=fn_entries)
                if file_.metadata.attributes.directory:
                    # A directory will have its own file entry as its first element and an ordered dict
                    # of file entry contained in it which can be accessed by their corresponding keys
                    filename = self._construct_filename(file_.fn_entries)
                    entries[filename] = (file_, self._parse_subdir(file_))
                else:
                    filename = self._construct_filename(file_.fn_entries)
                    entries[filename] = (file_, None)
            elif entry.entry_type == 0x00:
                break
            else:
                self._non_file_entries(entry)

        return entries

    def _non_file_entries(self, entry: c_exfat.FILE_DIRECTORY_ENTRY) -> None:
        if entry.entry_type == VOLUME_LABEL_ENTRY or entry.entry_type == NO_VOLUME_LABEL_ENTRY:
            self.volume_entry = c_exfat.VOLUME_DIRECTORY_ENTRY(entry.dumps())
        elif entry.entry_type == BITMAP_ENTRY:
            self.bitmap_entry = c_exfat.BITMAP_DIRECTORY_ENTRY(entry.dumps())
        elif entry.entry_type == UPCASE_TABLE_ENTRY:
            self.upcase_entry = c_exfat.UPCASE_DIRECTORY_ENTRY(entry.dumps())

    def _create_root_dir(self, root_dir: BinaryIO) -> OrderedDict:
        """Since exFAT does not have a dedicated root directory entry
        one has to be constructed form available parameters during filesystem parsing.

        This is ballpark so no real forensic conclusions should be based on the information of the root entry
        """
        metadata = c_exfat.FILE_DIRECTORY_ENTRY(
            entry_type=0x85, subentry_count=2, attributes=c_exfat.ATTRIBUTES(directory=0b1)
        )

        stream = c_exfat.STREAM_DIRECTORY_ENTRY(
            entry_type=0xC0,
            flags=c_exfat.FILE_FLAGS(allocation_possible=0b0, not_fragmented=0b0),
            filename_length=1,
            location=self.location,
            data_length=self.size,
        )

        fn_entries = [
            c_exfat.FILENAME_DIRECTORY_ENTRY(
                entry_type=0xC1, flags=0x00, filename="/\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            )
        ]

        root_entry = OrderedDict()
        root_entry["/"] = (
            c_exfat.FILE(metadata=metadata, stream=stream, fn_entries=fn_entries),
            self._parse_file_entries(root_dir),
        )

        return root_entry
