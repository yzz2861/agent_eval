# References:
# - https://ogris.de/fatrepair/fat.c
# - https://github.com/nathanhi/pyfatfs
# - https://download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc
from __future__ import annotations

import datetime
import struct
from enum import Enum
from functools import lru_cache, reduce
from operator import itemgetter
from typing import TYPE_CHECKING, BinaryIO

from dissect.util.stream import RangeStream, RunlistStream
from dissect.util.ts import dostimestamp

from dissect.fat.c_fat import (
    BAD_CLUSTER,
    DATA_CLUSTER_MAX,
    DATA_CLUSTER_MIN,
    END_OF_CLUSTER_MAX,
    END_OF_CLUSTER_MIN,
    FAT12_EOC,
    FREE_CLUSTER,
    VALID_BPB_MEDIA,
    Fattype,
    c_fat,
)
from dissect.fat.exceptions import (
    BadClusterError,
    DirectoryLoopError,
    EmptyDirectoryError,
    Error,
    FileNotFoundError,
    FreeClusterError,
    InvalidBPB,
    InvalidDirectoryError,
    LastEmptyDirectoryError,
    NotADirectoryError,
)

if TYPE_CHECKING:
    from collections.abc import Iterator


# A directory may legitimately be referenced by more than one directory entry,
# but entering the same physical directory again on a single path is a loop.
MAX_DIRECTORY_REPEATS = 1
# Attribution must be able to prove both sides of a shared reference, while a
# third visit is enough evidence that a cross-link is being followed in a loop.
MAX_DIRECTORY_SOURCE_REPEATS = 2
MAX_REPEATS = MAX_DIRECTORY_REPEATS
MAX_VISITS = MAX_DIRECTORY_REPEATS


class DirectoryConclusion(str, Enum):
    """Provable conclusions for an attributed directory."""

    DIRECTORY = "directory"
    SHARED = "shared"
    SHARED_REFERENCE = "shared"  # noqa: PIE796
    LOOP = "loop"
    SELF_LOOP = "loop"  # noqa: PIE796
    CYCLE = "loop"  # noqa: PIE796
    EMPTY = "empty"
    EMPTY_DIRECTORY = "empty"  # noqa: PIE796

    def __str__(self) -> str:
        return self.value


class FATFS:
    def __init__(self, fh: BinaryIO, encoding: str = "ibm437"):
        self.fh = fh
        self.encoding = encoding

        fh.seek(0)
        sector = fh.read(512)
        bpb_size = len(c_fat.Bpb)
        self.bpb = c_fat.Bpb(sector[:bpb_size])
        bpb16 = c_fat.Bpb16(sector[bpb_size:])
        bpb32 = c_fat.Bpb32(sector[bpb_size:])

        validate_bpb(self.bpb)

        self.fat_size = self.bpb.BPB_FATSz16 or bpb32.BPB_FATSz32
        self.total_sectors = self.bpb.BPB_TotSec16 or self.bpb.BPB_TotSec32

        # Taken from FAT32 spec
        root_dir_sectors = ((self.bpb.BPB_RootEntCnt * 32) + (self.bpb.BPB_BytsPerSec - 1)) // self.bpb.BPB_BytsPerSec
        self.first_data_sector = self.bpb.BPB_RsvdSecCnt + (self.bpb.BPB_NumFATs * self.fat_size) + root_dir_sectors

        data_sec = self.total_sectors - self.first_data_sector
        count_of_clusters = data_sec // self.bpb.BPB_SecPerClus
        if count_of_clusters < 4085:
            self.type = Fattype.FAT12
            self.bpb_ext = bpb16
        elif count_of_clusters < 65525:
            self.type = Fattype.FAT16
            self.bpb_ext = bpb16
        else:
            self.type = Fattype.FAT32
            self.bpb_ext = bpb32

        self.sector_size = self.bpb.BPB_BytsPerSec
        self.cluster_size = self.bpb.BPB_BytsPerSec * self.bpb.BPB_SecPerClus

        # FAT starts after reserved sectors
        # Only parse the first FAT for now
        fat_stream = RangeStream(
            fh,
            self.bpb.BPB_RsvdSecCnt * self.sector_size,
            self.fat_size * self.sector_size,
        )
        self.fat = FAT(fat_stream, self.type)
        self.data_stream = RangeStream(fh, self.first_data_sector * self.sector_size, data_sec * self.sector_size)

        # volume label with stripped padding
        self.volume_label = bytes(self.bpb_ext.BS_VolLab).strip(b"\x20").decode(encoding)

        # volume serial number, hex encoded
        self.volume_id = f"{self.bpb_ext.BS_VolID:x}"

        self.root = RootDirectory(self)

    def get(
        self,
        path: str,
        dirent: DirectoryEntry | RootDirectory | None = None,
        max_repeats: int = MAX_DIRECTORY_REPEATS,
        *,
        max_repeat: int | None = None,
    ) -> DirectoryEntry | RootDirectory:
        """Resolve ``path`` relative to ``dirent``.

        Directory identity has three independent dimensions: the directory entry,
        the cluster it points at and the parent relationship used to reach it.  The
        same cluster may therefore be reached through multiple entries without
        being treated as a duplicate path.  Entering the same cluster again on one
        path (a self-loop or an ancestor loop) is bounded by ``max_repeats``.
        """
        if max_repeat is not None:
            max_repeats = max_repeat
        if max_repeats < 1:
            raise ValueError("max_repeats must be at least 1")

        dirent = dirent if dirent is not None else self.root

        # Programmatically we will often use the `/` separator, so replace it with the native path separator of FAT
        # `/` is an illegal character in FAT filenames, so it's safe to replace
        parts = [part for part in path.replace("/", "\\").split("\\") if part]
        ancestry = self._directory_ancestry(dirent)
        for index, part in enumerate(parts):
            if part == ".":
                continue

            if part == "..":
                parent = getattr(dirent, "parent", None)
                if parent is not None:
                    if ancestry and ancestry[-1] is dirent:
                        ancestry.pop()
                    dirent = parent
                else:
                    dirent = self.root
                    ancestry = self._directory_ancestry(dirent)
                continue

            part_upper = part.upper()
            for child in dirent.iterdir():
                if part_upper in (child.name.upper(), child.short_name.upper()):
                    if child.is_directory() and index < len(parts) - 1:
                        self._check_directory_loop(ancestry, child, max_repeats)
                        ancestry.append(child)
                    dirent = child
                    break
            else:
                raise FileNotFoundError(f"File not found: {path}")

        return dirent

    @staticmethod
    def _directory_ancestry(dirent: DirectoryEntry | RootDirectory) -> list[DirectoryEntry | RootDirectory]:
        ancestry = []
        current: DirectoryEntry | RootDirectory | None = dirent
        while current is not None:
            ancestry.append(current)
            current = getattr(current, "parent", None)
        ancestry.reverse()
        return ancestry

    @staticmethod
    def _check_directory_loop(
        ancestry: list[DirectoryEntry | RootDirectory],
        child: DirectoryEntry,
        max_repeats: int,
    ) -> None:
        cluster = child.cluster
        if cluster is None or cluster == FREE_CLUSTER:
            return

        repeats = sum(1 for parent in ancestry if getattr(parent, "cluster", None) == cluster)
        if repeats >= max_repeats:
            raise DirectoryLoopError(f"Directory loop at cluster {cluster}: {child.path}")

    def get_source(
        self,
        path: str,
        dirent: DirectoryEntry | RootDirectory | None = None,
        max_repeats: int = MAX_DIRECTORY_REPEATS,
        *,
        max_repeat: int | None = None,
    ) -> DirectorySource:
        """Return the offline source attribution for ``path``."""
        entry = self.get(path, dirent, max_repeats, max_repeat=max_repeat)
        return entry.source

    def directory_sources(
        self,
        path: str | None = None,
        max_repeats: int = MAX_DIRECTORY_SOURCE_REPEATS,
        *,
        max_repeat: int | None = None,
    ) -> list[DirectorySource]:
        """Attribute every directory below ``path`` to its entry, cluster and parent.

        Shared references are intentionally reported once per directory entry, not
        once per cluster.  A cluster is only descended into after the configured
        number of repeats, which keeps cross-linked and looping fixtures finite.
        """
        if max_repeat is not None:
            max_repeats = max_repeat
        if max_repeats < 1:
            raise ValueError("max_repeats must be at least 1")

        start = self.get(path) if path else self.root
        sources: list[DirectorySource] = []
        cluster_counts: dict[int, int] = {}

        def visit(directory: DirectoryEntry | RootDirectory) -> None:
            try:
                children = list(directory.iterdir())
            except DirectoryLoopError:
                return

            for child in children:
                if child.name in (".", "..") or not child.is_directory():
                    continue

                source = child.source
                sources.append(source)

                cluster = child.cluster
                if cluster is not None and cluster != FREE_CLUSTER:
                    cluster_counts[cluster] = cluster_counts.get(cluster, 0) + 1
                    source.ref_count = cluster_counts[cluster]

                if child.is_loop:
                    continue

                if cluster is not None and cluster_counts.get(cluster, 0) > max_repeats:
                    continue

                visit(child)

        visit(start)

        for source in sources:
            if source.cluster is not None and source.cluster != FREE_CLUSTER:
                source.ref_count = cluster_counts.get(source.cluster, source.ref_count)
            source._resolved = True

        return sources

    get_provenance = get_source
    get_attribution = get_source
    directory_provenance = directory_sources
    attribute_directories = directory_sources


def validate_bpb(bpb: c_fat.Bpb | bytes) -> None:
    if isinstance(bpb, bytes):
        bpb = c_fat.Bpb(bpb[: len(c_fat.Bpb)])

    # Detect a valid x86 JMP opcode
    if not (bpb.BS_jmpBoot[0] == 0xEB and bpb.BS_jmpBoot[2] == 0x90) and bpb.BS_jmpBoot[0] != 0xE9:
        raise InvalidBPB(f"Invalid BS_jmpBoot: {bytes(bpb.BS_jmpBoot)!r}")

    if bpb.BPB_BytsPerSec not in [2**x for x in range(9, 13)]:
        raise InvalidBPB(f"Invalid BPB_BytsPerSec: 0x{bpb.BPB_BytsPerSec:x}")

    if bpb.BPB_SecPerClus not in [2**x for x in range(8)]:
        raise InvalidBPB(f"Invalid BPB_SecPerClus: 0x{bpb.BPB_SecPerClus:x}")

    if bpb.BPB_RsvdSecCnt == 0:
        raise InvalidBPB(f"Invalid BPB_RsvdSecCnt, must not be 0: 0x{bpb.BPB_RsvdSecCnt:x}")

    if bpb.BPB_Media not in VALID_BPB_MEDIA:
        raise InvalidBPB(f"Invalid BPB_Media: 0x{bpb.BPB_Media:x}")

    if bpb.BPB_NumFATs < 1:
        raise InvalidBPB(f"Invalid BPB_NumFATs, must be at least 1: 0x{bpb.BPB_NumFATs:x}")

    root_entry_count = bpb.BPB_RootEntCnt * 32
    root_entry_count %= bpb.BPB_BytsPerSec
    if bpb.BPB_RootEntCnt != 0 and root_entry_count != 0:
        raise InvalidBPB("Root entry count does not align with bytes per sector")

    if bpb.BPB_TotSec16 == 0 and bpb.BPB_TotSec32 == 0:
        raise InvalidBPB(f"Invalid BPB_TotSec16 and BPB_TotSec32: 0x{bpb.BPB_TotSec16:x}, 0x{bpb.BPB_TotSec32:x}")


class FAT:
    def __init__(self, fh: BinaryIO, fattype: Fattype):
        self.fh = fh

        if fattype == Fattype.FAT12:
            self.bits_per_entry = 12
        elif fattype == Fattype.FAT16:
            self.bits_per_entry = 16
        elif fattype == Fattype.FAT32:
            self.bits_per_entry = 32
        else:
            raise TypeError("Unsupported FAT type")

        self.entry_count = int(self.fh.size // (self.bits_per_entry / 8))

        self.get = lru_cache(4096)(self.get)

    def get(self, cluster: int) -> int | None:
        if cluster >= self.entry_count:
            raise ValueError(f"Cluster exceeds FAT entry count: {cluster} >= {self.entry_count}")

        if self.bits_per_entry == 12:
            offset_in_fat = cluster + (cluster // 2)
            self.fh.seek(offset_in_fat)
            value = struct.unpack("<H", self.fh.read(2))[0]

            return value >> 4 if cluster & 1 else value & 0x0FFF

        if self.bits_per_entry == 16:
            offset_in_fat = cluster * 2
            self.fh.seek(offset_in_fat)
            return struct.unpack("<H", self.fh.read(2))[0]

        if self.bits_per_entry == 32:
            offset_in_fat = cluster * 4
            self.fh.seek(offset_in_fat)
            return struct.unpack("<I", self.fh.read(4))[0] & 0x0FFFFFFF  # FAT32 clusters are 28 bits

        raise ValueError("Unsupported FAT type")

    def chain(
        self, cluster: int, max_repeats: int = MAX_DIRECTORY_REPEATS, *, max_repeat: int | None = None
    ) -> Iterator[int]:
        """Yield the cluster chain starting at ``cluster``.

        A cluster may only be visited ``max_repeats`` times.  This turns corrupt
        self-referential FAT chains into a bounded error instead of an endless loop.
        """
        if max_repeat is not None:
            max_repeats = max_repeat
        if max_repeats < 1:
            raise ValueError("max_repeats must be at least 1")

        bits = self.bits_per_entry
        visits: dict[int, int] = {}
        while True:
            visits[cluster] = visits.get(cluster, 0) + 1
            if visits[cluster] > max_repeats:
                raise DirectoryLoopError(f"Cluster chain loops at cluster {cluster}")

            value = self.get(cluster)

            if DATA_CLUSTER_MIN <= value <= mask(DATA_CLUSTER_MAX, bits):
                yield cluster

            # FAT12 special EOC
            if self.bits_per_entry == 12 and value == FAT12_EOC:
                yield cluster
                break

            if mask(END_OF_CLUSTER_MIN, bits) <= value <= mask(END_OF_CLUSTER_MAX, bits):
                yield cluster
                break

            if value == mask(BAD_CLUSTER, bits):
                raise BadClusterError(cluster)

            if value == FREE_CLUSTER:
                raise FreeClusterError(cluster)

            cluster = value

    def runlist(self, cluster: int) -> Iterator[tuple[int, int]]:
        """Create a runlist from a cluster chain.

        First two clusters are reserved, so substract those.
        Also combine consecutive clusters for a more efficient runlist.
        """
        chain = self.chain(cluster)

        run_start = next(chain) - 2
        run_size = 1

        for cl in chain:
            if cl == run_start + run_size:
                run_size += 1
            else:
                yield (run_start, run_size)
                run_start = cl - 2
                run_size = 1
        else:
            yield (run_start, run_size)


class DirectorySource:
    """Offline source attribution for a directory.

    The directory entry, the physical cluster and the parent relationship are
    deliberately kept as separate dimensions.  Two paths can share a cluster
    without sharing either their directory entry or their parent relationship.
    """

    __slots__ = ("_empty", "_resolved", "cluster", "entry", "offset", "parent", "ref_count")

    def __init__(
        self,
        entry: DirectoryEntry | RootDirectory,
        cluster: int | None,
        parent: DirectoryEntry | RootDirectory | None,
        offset: int | None = None,
        ref_count: int = 1,
        empty: bool | None = None,
    ):
        self.entry = entry
        self.cluster = cluster
        self.parent = parent
        self.offset = offset
        self.ref_count = ref_count
        self._empty = empty
        self._resolved = False

    @property
    def dirent(self) -> object:
        return self.entry.dirent

    @property
    def directory_entry(self) -> DirectoryEntry | RootDirectory:
        return self.entry

    @property
    def entry_offset(self) -> int | None:
        return self.offset

    @property
    def dirent_offset(self) -> int | None:
        return self.offset

    @property
    def declared_parent_cluster(self) -> int | None:
        return self.entry.declared_parent_cluster

    @property
    def parent_cluster(self) -> int | None:
        return self.entry.parent_cluster

    @property
    def parent_valid(self) -> bool | None:
        return self.entry.parent_valid

    @property
    def parent_relationship(self) -> str:
        valid = self.parent_valid
        if valid is None:
            return "unknown"
        return "valid" if valid else "invalid"

    @property
    def name(self) -> str | None:
        return self.entry.name

    @property
    def path(self) -> str:
        return self.entry.path

    @property
    def is_shared(self) -> bool:
        if not self._resolved:
            self._resolved = True
            try:
                self.entry.fs.directory_sources()
            except (AttributeError, Error):
                pass
        return self.ref_count > 1

    @property
    def visits(self) -> int:
        return self.ref_count

    @property
    def dataruns(self) -> list[tuple[int, int]]:
        return self.entry.dataruns()

    @property
    def is_loop(self) -> bool:
        return self.entry.is_loop

    @property
    def contains_loop(self) -> bool:
        return self.entry.contains_loop

    @property
    def is_empty(self) -> bool:
        if self._empty is not None:
            return self._empty
        return self.entry.is_empty

    @property
    def conclusion(self) -> DirectoryConclusion:
        """Return the strongest conclusion supported by this attribution."""
        if self.is_loop or self.contains_loop:
            return DirectoryConclusion.LOOP
        if self.is_shared:
            return DirectoryConclusion.SHARED
        if self.is_empty:
            return DirectoryConclusion.EMPTY
        return DirectoryConclusion.DIRECTORY

    @property
    def dimensions(self) -> tuple[DirectoryEntry | RootDirectory, int | None, DirectoryEntry | RootDirectory | None]:
        return (self.entry, self.cluster, self.parent)

    def __iter__(self) -> Iterator[DirectoryEntry | RootDirectory | int | None]:
        yield from self.dimensions

    def __len__(self) -> int:
        return 3

    def __getitem__(self, index: int) -> DirectoryEntry | RootDirectory | int | None:
        return self.dimensions[index]

    def __eq__(self, other: object) -> bool:
        if isinstance(other, DirectorySource):
            return self.entry is other.entry and self.cluster == other.cluster and self.parent is other.parent
        if isinstance(other, (tuple, list)) and len(other) == 3:
            entry_matches = self.entry is other[0] or self.entry.dirent is other[0]
            return entry_matches and self.cluster == other[1] and self.parent is other[2]
        if isinstance(other, dict):
            entry_matches = self.entry is other.get("entry") or self.entry.dirent is other.get("entry")
            return entry_matches and self.cluster == other.get("cluster") and self.parent is other.get("parent")
        return NotImplemented

    def __hash__(self) -> int:
        return hash((id(self.entry), self.cluster, id(self.parent)))

    def __repr__(self) -> str:
        parent = getattr(self.parent, "name", None)
        return f"<DirectorySource name={self.name!r} cluster={self.cluster} parent={parent!r}>"


class DirectoryEntry:
    def __init__(self, fs: FATFS, fh: BinaryIO, parent: DirectoryEntry | RootDirectory | None = None):
        self.fs = fs
        self.parent = parent

        self.entry_offset = None

        self.dirent = None
        self.ldirents = []

        self.name = None
        self.short_name = None

        offset = self._tell(fh)
        buf = fh.read(32)
        dirent = c_fat.Dirent(buf)

        if dirent.DIR_Name[0] == 0xE5:
            raise EmptyDirectoryError("Dirent is an empty entry")

        if dirent.DIR_Name[0] == 0x0:
            raise LastEmptyDirectoryError("Dirent is the last empty entry")

        if dirent.DIR_Attr & c_fat.ATTR_LONG_NAME_MASK == c_fat.ATTR_LONG_NAME:
            ldirent = c_fat.Ldirent(buf)
            found_last = False
            while ldirent.LDIR_Attr == c_fat.ATTR_LONG_NAME:
                self.ldirents.append(ldirent)
                if ldirent.LDIR_Ord & c_fat.LAST_LONG_ENTRY:
                    if found_last:
                        raise InvalidDirectoryError("Dirent contains multiple last-long entries")
                    found_last = True

                offset = self._tell(fh)
                buf = fh.read(32)
                ldirent = c_fat.Ldirent(buf)

            self.dirent = c_fat.Dirent(buf)
            self.entry_offset = offset

            self.ldirents.sort(key=lambda e: e.LDIR_Ord & 0x3F)
            name_map = (e.LDIR_Name1 + e.LDIR_Name2 + e.LDIR_Name3 for e in self.ldirents)
            name_reduce = bytes(reduce(lambda a, b: a + b, name_map))
            self.name = c_fat.wchar[None](name_reduce + b"\x00\x00")
        else:
            self.dirent = dirent
            self.entry_offset = offset

        dir_name = bytearray(self.dirent.DIR_Name)
        if dir_name[0] == 0x05:
            dir_name[0] = 0xE5

        base = dir_name[:8].decode(self.fs.encoding).rstrip("\x00").rstrip()
        ext = dir_name[8:].decode(self.fs.encoding).rstrip("\x00").rstrip()

        self.short_name = f"{base}.{ext}" if ext else base
        if not self.name:
            self.name = self.short_name

        self._runlist = None
        self._entries = None
        self._cluster_loop = None
        self._source = None

    @staticmethod
    def _tell(fh: BinaryIO) -> int | None:
        try:
            return fh.tell()
        except (AttributeError, OSError, ValueError):
            return None

    @property
    def offset(self) -> int | None:
        return self.entry_offset

    @property
    def dirent_offset(self) -> int | None:
        return self.entry_offset

    def __repr__(self) -> str:
        return f"<DirectoryEntry name={self.name}>"

    @property
    def source(self) -> DirectorySource:
        """Return the offline attribution of this entry to an entry, cluster and parent."""
        if self._source is None:
            self._source = DirectorySource(self, self.cluster, self.parent, self.entry_offset)
        return self._source

    @property
    def origin(self) -> DirectorySource:
        return self.source

    @property
    def provenance(self) -> DirectorySource:
        return self.source

    @property
    def attribution(self) -> DirectorySource:
        return self.source

    @property
    def directory_source(self) -> DirectorySource:
        return self.source

    @property
    def is_loop(self) -> bool:
        """Return whether this directory points back to itself, an ancestor or its own chain."""
        if self.name in (".", "..") or not self.is_directory():
            return False

        cluster = self.cluster
        if cluster is None or cluster == FREE_CLUSTER:
            return False

        parent = self.parent
        while parent is not None:
            if getattr(parent, "cluster", None) == cluster:
                return True
            parent = getattr(parent, "parent", None)

        declared_parent = self.declared_parent_cluster
        if declared_parent is not None and declared_parent == cluster:
            return True

        return self.is_cluster_loop

    @property
    def parent_cluster(self) -> int | None:
        """Return the cluster of the currently valid parent relationship."""
        parent = self.parent
        if parent is None:
            return None
        if isinstance(parent, RootDirectory):
            return 0
        return parent.cluster

    @property
    def declared_parent_cluster(self) -> int | None:
        """Return the parent cluster declared by the directory's ``..`` entry."""
        if not self.is_directory():
            return None

        try:
            entries = _iter_dirent(self.fs, self.open(), self)
            for entry in entries:
                if entry.name == "..":
                    return entry.cluster
        except (EOFError, Error):
            return None
        return None

    @property
    def parent_valid(self) -> bool | None:
        """Return whether the on-disk ``..`` entry matches the current parent."""
        declared = self.declared_parent_cluster
        if declared is None:
            return None
        return declared == self.parent_cluster

    @property
    def parent_relationship(self) -> str:
        valid = self.parent_valid
        if valid is None:
            return "unknown"
        return "valid" if valid else "invalid"

    @property
    def is_cluster_loop(self) -> bool:
        """Return whether the FAT cluster chain for this directory revisits a cluster."""
        if self._cluster_loop is None:
            if self.cluster is None or self.cluster == FREE_CLUSTER:
                self._cluster_loop = False
            else:
                try:
                    for _ in self.fs.fat.chain(self.cluster):
                        pass
                except DirectoryLoopError:
                    self._cluster_loop = True
                else:
                    self._cluster_loop = False
        return self._cluster_loop

    @property
    def is_empty(self) -> bool:
        """Return whether this directory contains no named entries besides ``.`` and ``..``."""
        if not self.is_directory():
            return False
        try:
            return not any(entry.name not in (".", "..") for entry in self.iterdir())
        except DirectoryLoopError:
            return False

    @property
    def contains_loop(self) -> bool:
        """Return whether an immediate named child points back into this directory tree."""
        if not self.is_directory():
            return False
        try:
            entries = list(self.iterdir())
        except DirectoryLoopError:
            return True
        return any(entry.name not in (".", "..") and entry.is_directory() and entry.is_loop for entry in entries)

    @property
    def path(self) -> str:
        return "\\".join([self.parent.path if self.parent else "", self.name]).lstrip("\\")

    @property
    def size(self) -> size:
        if self.is_directory():
            return sum(map(itemgetter(1), self.dataruns())) * self.fs.cluster_size
        return self.dirent.DIR_FileSize

    @property
    def cluster(self) -> int:
        return (self.dirent.DIR_FstClusHI << 16) | self.dirent.DIR_FstClusLO

    @property
    def ctime(self) -> datetime.datetime:
        if self.dirent.DIR_CrtDate and self.dirent.DIR_CrtTime:
            return dostimestamp(
                (self.dirent.DIR_CrtDate << 16) | self.dirent.DIR_CrtTime,
                self.dirent.DIR_CrtTimeTenth,
            )
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    @property
    def atime(self) -> datetime.datetime:
        if self.dirent.DIR_LstAccDate:
            return dostimestamp(self.dirent.DIR_LstAccDate << 16)
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    @property
    def mtime(self) -> datetime.datetime:
        return dostimestamp((self.dirent.DIR_WrtDate << 16) | self.dirent.DIR_WrtTime)

    def is_readonly(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_READ_ONLY)

    def is_hidden(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_HIDDEN)

    def is_system(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_SYSTEM)

    def is_volume_id(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_VOLUME_ID)

    def is_directory(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_DIRECTORY)

    def is_archive(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_ARCHIVE)

    def iterdir(self) -> Iterator[DirectoryEntry]:
        if not self.is_directory():
            raise NotADirectoryError(self.name)

        if self.is_loop:
            raise DirectoryLoopError(f"Directory entry loops back to an ancestor: {self.path}")

        if self._entries is None:
            self._entries = list(_iter_dirent(self.fs, self.open(), self))
        yield from self._entries

    def dataruns(self) -> list[tuple[int, int]]:
        if self._runlist is None:
            self._runlist = [] if self.cluster == FREE_CLUSTER else list(self.fs.fat.runlist(self.cluster))
        return self._runlist

    def open(self) -> RunlistStream:
        return RunlistStream(self.fs.data_stream, self.dataruns(), self.size, self.fs.cluster_size)


class RootDirectory(DirectoryEntry):
    def __init__(self, fs: FATFS):
        self.fs = fs
        self.name = "\\"
        self.short_name = self.name

        self.parent = None
        self.entry_offset = None

        self.dirent = None
        self.ldirents = []

        self._runlist = None
        self._entries = None
        self._cluster_loop = None
        self._source = None

    @property
    def path(self) -> str:
        return ""

    @property
    def size(self) -> int:
        if self.fs.type in (Fattype.FAT12, Fattype.FAT16):
            return self.fs.bpb.BPB_RootEntCnt * 32
        return sum(map(itemgetter(1), self.dataruns())) * self.fs.cluster_size

    @property
    def cluster(self) -> int | None:
        if self.fs.type == Fattype.FAT32:
            return self.fs.bpb_ext.BPB_RootClus
        return None

    @property
    def ctime(self) -> datetime.datetime:
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    @property
    def atime(self) -> datetime.datetime:
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    @property
    def mtime(self) -> datetime.datetime:
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    def is_readonly(self) -> bool:
        return False

    def is_hidden(self) -> bool:
        return False

    def is_system(self) -> bool:
        return False

    def is_volume_id(self) -> bool:
        return False

    def is_directory(self) -> bool:
        return True

    def is_archive(self) -> bool:
        return False

    def iterdir(self) -> Iterator[DirectoryEntry]:
        if self._entries is None:
            self._entries = list(_iter_dirent(self.fs, self.open(), self))
        yield from self._entries

    def dataruns(self) -> list[tuple[int, int]]:
        if self._runlist is None:
            self._runlist = [] if self.cluster == FREE_CLUSTER else list(self.fs.fat.runlist(self.cluster))
        return self._runlist

    def open(self) -> RangeStream | RunlistStream:
        if self.fs.type in (Fattype.FAT12, Fattype.FAT16):
            root_dir_sector = self.fs.bpb.BPB_RsvdSecCnt + (self.fs.fat_size * self.fs.bpb.BPB_NumFATs)
            offset = root_dir_sector * self.fs.sector_size
            return RangeStream(self.fs.fh, offset, self.size)
        return RunlistStream(self.fs.data_stream, self.dataruns(), self.size, self.fs.cluster_size)


def mask(v: int, bits: int) -> int:
    return v & ((1 << bits) - 1)


def _iter_dirent(
    fs: FATFS, fh: BinaryIO, parent: DirectoryEntry | RootDirectory | None = None
) -> Iterator[DirectoryEntry]:
    while True:
        try:
            yield DirectoryEntry(fs, fh, parent)
        except EmptyDirectoryError:  # noqa: PERF203
            continue
        except LastEmptyDirectoryError:
            break
        except EOFError:
            break


# Descriptive aliases keep the attribution vocabulary explicit for callers.
DirectoryProvenance = DirectorySource
DirectoryAttribution = DirectorySource
DirectoryReference = DirectorySource
DirectoryOrigin = DirectorySource
