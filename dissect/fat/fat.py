# References:
# - https://ogris.de/fatrepair/fat.c
# - https://github.com/nathanhi/pyfatfs
# - https://download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc
from __future__ import annotations

import datetime
import struct
from dataclasses import dataclass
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
    FSINFO_LEAD_SIGNATURE,
    FSINFO_STRUCT_SIGNATURE,
    FSINFO_TRAILING_SIGNATURE,
    FSINFO_UNKNOWN_VALUE,
    VALID_BPB_MEDIA,
    Fattype,
    c_fat,
)
from dissect.fat.exceptions import (
    BadClusterError,
    EmptyDirectoryError,
    FileNotFoundError,
    FreeClusterError,
    InvalidBPB,
    InvalidDirectoryError,
    LastEmptyDirectoryError,
    NotADirectoryError,
)

if TYPE_CHECKING:
    from collections.abc import Iterator


class FSInfoReadState(Enum):
    MISSING = "missing"
    PARTIAL = "partial"
    FULL = "full"


@dataclass(frozen=True)
class FSInfoVerification:
    sector: int
    read_state: FSInfoReadState
    lead_signature: int | None
    structure_signature: int | None
    trailing_signature: int | None
    signature_valid: bool
    free_count_hint: int | None
    free_count_hint_unknown: bool
    next_free_cluster_hint: int | None
    next_free_cluster_hint_unknown: bool


@dataclass(frozen=True)
class FreeClusterVerification:
    """Read-only FAT32 free-cluster verification result."""

    fsinfo: FSInfoVerification
    cluster_count: int
    readable_fat_entries: int
    reserved_cluster_count: int
    unreadable_reserved_clusters: int
    confirmed_free_clusters: int
    allocated_clusters: int
    bad_clusters: int
    unreadable_fat_entries: int
    unknown_free_clusters: int
    unreadable_fat_ranges: tuple[tuple[int, int], ...]
    confirmed_free_bytes: int
    maximum_free_clusters: int
    maximum_free_bytes: int
    free_count_hint_consistent: bool | None
    evidence_note: str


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
            align=self.sector_size,
        )
        self.fat = FAT(fat_stream, self.type)
        self.data_stream = RangeStream(fh, self.first_data_sector * self.sector_size, data_sec * self.sector_size)

        # volume label with stripped padding
        self.volume_label = bytes(self.bpb_ext.BS_VolLab).strip(b"\x20").decode(encoding)

        # volume serial number, hex encoded
        self.volume_id = f"{self.bpb_ext.BS_VolID:x}"

        self.root = RootDirectory(self)

    def verify_free_clusters(self) -> FreeClusterVerification:
        """Verify FAT32 free-cluster information without treating acquisition gaps as empty."""
        if self.type != Fattype.FAT32:
            raise TypeError("Free cluster verification is only available for FAT32")

        fsinfo = self._verify_fsinfo()
        cluster_count = self.data_stream.size // self.cluster_size
        entries_per_sector = self.sector_size // 4
        fat_sector_count = (cluster_count + DATA_CLUSTER_MIN + entries_per_sector - 1) // entries_per_sector

        readable_fat_entries = 0
        reserved_cluster_count = 0
        unreadable_reserved_clusters = 0
        confirmed_free_clusters = 0
        allocated_clusters = 0
        bad_clusters = 0
        unreadable_fat_entries = 0
        unknown_free_clusters = 0
        unreadable_ranges: list[tuple[int, int]] = []

        for fat_sector in range(fat_sector_count):
            first_entry = fat_sector * entries_per_sector
            last_entry = min(cluster_count + DATA_CLUSTER_MIN, first_entry + entries_per_sector)

            try:
                self.fat.fh.seek(fat_sector * self.sector_size)
                sector_data = self.fat.fh.read(self.sector_size)
            except OSError:
                sector_data = b""

            readable_entries = min(len(sector_data) // 4, last_entry - first_entry)
            for entry_index in range(readable_entries):
                cluster = first_entry + entry_index
                value = struct.unpack_from("<I", sector_data, entry_index * 4)[0] & 0x0FFFFFFF
                readable_fat_entries += 1

                if cluster < DATA_CLUSTER_MIN:
                    reserved_cluster_count += 1
                elif value == FREE_CLUSTER:
                    confirmed_free_clusters += 1
                elif value == BAD_CLUSTER:
                    bad_clusters += 1
                else:
                    allocated_clusters += 1

            unread_start = first_entry + readable_entries
            if unread_start < last_entry:
                unreadable_fat_entries += last_entry - unread_start
                if unread_start < DATA_CLUSTER_MIN:
                    unreadable_reserved_clusters += min(last_entry, DATA_CLUSTER_MIN) - unread_start
                if last_entry > DATA_CLUSTER_MIN:
                    unknown_free_clusters += last_entry - max(unread_start, DATA_CLUSTER_MIN)
                if unreadable_ranges and unreadable_ranges[-1][1] == unread_start:
                    range_start, _ = unreadable_ranges[-1]
                    unreadable_ranges[-1] = (range_start, last_entry)
                else:
                    unreadable_ranges.append((unread_start, last_entry))

        maximum_free_clusters = confirmed_free_clusters + unknown_free_clusters
        free_count_hint_consistent: bool | None = None
        if (
            fsinfo.read_state == FSInfoReadState.FULL
            and fsinfo.free_count_hint is not None
            and not fsinfo.free_count_hint_unknown
        ):
            free_count_hint_consistent = confirmed_free_clusters <= fsinfo.free_count_hint <= maximum_free_clusters

        evidence_note = self._free_cluster_evidence_note(
            fsinfo,
            unreadable_fat_entries,
            unknown_free_clusters,
            free_count_hint_consistent,
        )

        return FreeClusterVerification(
            fsinfo=fsinfo,
            cluster_count=cluster_count,
            readable_fat_entries=readable_fat_entries,
            reserved_cluster_count=reserved_cluster_count,
            unreadable_reserved_clusters=unreadable_reserved_clusters,
            confirmed_free_clusters=confirmed_free_clusters,
            allocated_clusters=allocated_clusters,
            bad_clusters=bad_clusters,
            unreadable_fat_entries=unreadable_fat_entries,
            unknown_free_clusters=unknown_free_clusters,
            unreadable_fat_ranges=tuple(unreadable_ranges),
            confirmed_free_bytes=confirmed_free_clusters * self.cluster_size,
            maximum_free_clusters=maximum_free_clusters,
            maximum_free_bytes=maximum_free_clusters * self.cluster_size,
            free_count_hint_consistent=free_count_hint_consistent,
            evidence_note=evidence_note,
        )

    def _verify_fsinfo(self) -> FSInfoVerification:
        """Read and validate the FSInfo sector and preserve raw hint values."""
        sector = self.bpb_ext.BPB_FSInfo

        try:
            self.fh.seek(sector * self.sector_size)
            sector_data = self.fh.read(self.sector_size)
        except OSError:
            sector_data = b""

        def uint32(offset: int) -> int | None:
            if len(sector_data) < offset + 4:
                return None
            return struct.unpack_from("<I", sector_data, offset)[0]

        lead_signature = uint32(0)
        structure_signature = uint32(488)
        trailing_signature = None
        if len(sector_data) >= 512:
            trailing_signature = struct.unpack_from("<H", sector_data, 510)[0]
        free_count_hint = uint32(492)
        next_free_cluster_hint = uint32(496)
        signature_valid = (
            lead_signature == FSINFO_LEAD_SIGNATURE
            and structure_signature == FSINFO_STRUCT_SIGNATURE
            and trailing_signature == FSINFO_TRAILING_SIGNATURE
        )

        return FSInfoVerification(
            sector=sector,
            read_state=(
                FSInfoReadState.MISSING
                if not sector_data
                else FSInfoReadState.FULL
                if len(sector_data) >= 512
                else FSInfoReadState.PARTIAL
            ),
            lead_signature=lead_signature,
            structure_signature=structure_signature,
            trailing_signature=trailing_signature,
            signature_valid=signature_valid,
            free_count_hint=free_count_hint,
            free_count_hint_unknown=free_count_hint == FSINFO_UNKNOWN_VALUE,
            next_free_cluster_hint=next_free_cluster_hint,
            next_free_cluster_hint_unknown=next_free_cluster_hint == FSINFO_UNKNOWN_VALUE,
        )

    @staticmethod
    def _free_cluster_evidence_note(
        fsinfo: FSInfoVerification,
        unreadable_fat_entries: int,
        unknown_free_clusters: int,
        free_count_hint_consistent: bool | None,
    ) -> str:
        reasons = []
        if fsinfo.read_state == FSInfoReadState.MISSING:
            reasons.append("the FSInfo sector was not acquired")
        elif fsinfo.read_state == FSInfoReadState.PARTIAL:
            reasons.append("the FSInfo sector was only partially acquired")
        elif not fsinfo.signature_valid:
            reasons.append("the FSInfo signature is invalid")

        if fsinfo.free_count_hint_unknown:
            reasons.append("the FSInfo free-cluster count is explicitly unknown")
        elif free_count_hint_consistent is False:
            reasons.append("the FSInfo free-cluster hint is outside the verified bounds")

        if unreadable_fat_entries:
            reasons.append(
                f"{unreadable_fat_entries} FAT entries ({unknown_free_clusters} data clusters) were not acquired"
            )

        if not reasons:
            return "All FAT entries were read and the FSInfo free-cluster hint is verified."

        return (
            "; ".join(reasons)
            + "; unreadable FAT entries cannot be presumed empty, so their clusters remain in the upper bound and "
            + "must not be skipped during residual evidence search."
        )

    def get(self, path: str, dirent: DirectoryEntry | RootDirectory | None = None) -> DirectoryEntry | RootDirectory:
        dirent = dirent or self.root

        # Programmatically we will often use the `/` separator, so replace it with the native path separator of FAT
        # `/` is an illegal character in FAT filenames, so it's safe to replace
        parts = path.replace("/", "\\").split("\\")
        for part in parts:
            if not part:
                continue

            if dirent is self.root and part in (".", ".."):
                continue

            part_upper = part.upper()
            for child in dirent.iterdir():
                if part_upper in (child.name.upper(), child.short_name.upper()):
                    dirent = child
                    break
            else:
                raise FileNotFoundError(f"File not found: {path}")

        return dirent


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

    def chain(self, cluster: int) -> Iterator[int]:
        bits = self.bits_per_entry
        while True:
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


class DirectoryEntry:
    def __init__(self, fs: FATFS, fh: BinaryIO, parent: DirectoryEntry | RootDirectory | None = None):
        self.fs = fs
        self.parent = parent

        self.dirent = None
        self.ldirents = []

        self.name = None
        self.short_name = None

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

                buf = fh.read(32)
                ldirent = c_fat.Ldirent(buf)

            self.dirent = c_fat.Dirent(buf)

            self.ldirents.sort(key=lambda e: e.LDIR_Ord & 0x3F)
            name_map = (e.LDIR_Name1 + e.LDIR_Name2 + e.LDIR_Name3 for e in self.ldirents)
            name_reduce = bytes(reduce(lambda a, b: a + b, name_map))
            self.name = c_fat.wchar[None](name_reduce + b"\x00\x00")
        else:
            self.dirent = dirent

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

    def __repr__(self) -> str:
        return f"<DirectoryEntry name={self.name}>"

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

        if not self._entries:
            entries = []
            for entry in _iter_dirent(self.fs, self.open(), self):
                yield entry
                entries.append(entry)

            self._entries = entries
        else:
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

        self._runlist = None
        self._entries = None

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
        if not self._entries:
            entries = []
            for entry in _iter_dirent(self.fs, self.open(), self):
                yield entry
                entries.append(entry)

            self._entries = entries
        else:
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
