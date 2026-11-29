from __future__ import annotations

import struct
from typing import BinaryIO

import pytest

from dissect.fat import fat
from dissect.fat.c_fat import (
    BAD_CLUSTER,
    FSINFO_LEAD_SIGNATURE,
    FSINFO_STRUCT_SIGNATURE,
    FSINFO_TRAILING_SIGNATURE,
    FSINFO_UNKNOWN_VALUE,
    Fattype,
)


class SparseImage:
    def __init__(self, sector_size: int, size: int):
        self.sector_size = sector_size
        self.size = size
        self.blocks: dict[int, bytes] = {}
        self.position = 0

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 1:
            offset += self.position
        elif whence == 2:
            offset += self.size
        self.position = offset
        return self.position

    def tell(self) -> int:
        return self.position

    def read(self, size: int = -1) -> bytes:
        if size == -1:
            size = self.size - self.position

        result = bytearray()
        remaining = size
        while remaining and self.position < self.size:
            sector_index, sector_offset = divmod(self.position, self.sector_size)
            take = min(remaining, self.sector_size - sector_offset)
            block = self.blocks.get(sector_index)
            if block is None:
                return bytes(result)
            result.extend(block[sector_offset : sector_offset + take])
            self.position += take
            remaining -= take
        return bytes(result)


class PartialSectorReader:
    def __init__(self, image: SparseImage, missing_sectors: set[int]):
        self.image = image
        self.missing_sectors = missing_sectors

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.image.seek(offset, whence)

    def tell(self) -> int:
        return self.image.tell()

    def read(self, size: int = -1) -> bytes:
        if size == -1:
            size = self.image.size - self.image.position

        result = bytearray()
        remaining = size
        while remaining and self.image.position < self.image.size:
            sector_index, sector_offset = divmod(self.image.position, self.image.sector_size)
            if sector_index in self.missing_sectors:
                return bytes(result)

            take = min(remaining, self.image.sector_size - sector_offset)
            result.extend(self.image.read(take))
            remaining -= take
        return bytes(result)


class PartialFSInfoReader(PartialSectorReader):
    def read(self, size: int = -1) -> bytes:
        if self.image.position == self.image.sector_size:
            return self.image.read(128)
        return super().read(size)


class PartialFATReader(PartialSectorReader):
    def read(self, size: int = -1) -> bytes:
        fat_sector_offset = 32 * self.image.sector_size
        if self.image.position == fat_sector_offset:
            return self.image.read(self.image.sector_size // 2)
        return super().read(size)


def build_fat32_verification_image() -> SparseImage:
    sector_size = 4096
    sectors_per_cluster = 1
    reserved_sectors = 32
    fat_count = 2
    fat_sectors = 64
    cluster_count = 65525
    data_sectors = cluster_count * sectors_per_cluster
    total_sectors = reserved_sectors + fat_count * fat_sectors + data_sectors
    image = SparseImage(sector_size, total_sectors * sector_size)

    boot_sector = struct.pack(
        "<3s8sHBHBHHBHHHII",
        bytes([0xEB, 0x58, 0x90]),
        b"MSWIN4.1",
        sector_size,
        sectors_per_cluster,
        reserved_sectors,
        fat_count,
        0,
        0,
        0xF8,
        0,
        63,
        255,
        0,
        total_sectors,
    )
    boot_sector += struct.pack(
        "<IHHIHH12sBBBI11s8sH",
        fat_sectors,
        0,
        0,
        2,
        1,
        6,
        bytes(12),
        0x80,
        0,
        0x29,
        0x4368DBB7,
        b"LABFAT32   ",
        b"FAT32   ",
        0xAA55,
    )
    image.blocks[0] = boot_sector.ljust(sector_size, b"\0")

    fsinfo = bytearray(512)
    struct.pack_into("<I", fsinfo, 0, FSINFO_LEAD_SIGNATURE)
    struct.pack_into("<I", fsinfo, 488, FSINFO_STRUCT_SIGNATURE + 1)
    struct.pack_into("<I", fsinfo, 492, 0)
    struct.pack_into("<I", fsinfo, 496, 3)
    struct.pack_into("<H", fsinfo, 510, FSINFO_TRAILING_SIGNATURE)
    image.blocks[1] = bytes(fsinfo)

    fat_sector = bytearray(sector_size)
    struct.pack_into("<I", fat_sector, 0, 0x0FFFFFF8)
    struct.pack_into("<I", fat_sector, 4, 0x0FFFFFFF)
    struct.pack_into("<I", fat_sector, 8, BAD_CLUSTER)
    struct.pack_into("<I", fat_sector, 12, 0)
    for entry in range(4, 1024):
        struct.pack_into("<I", fat_sector, entry * 4, 0x0FFFFFFF)
    image.blocks[reserved_sectors] = bytes(fat_sector)

    for entry in range(1024, cluster_count + 2):
        sector_index = reserved_sectors + entry // 1024
        block = bytearray(image.blocks.get(sector_index, bytes(sector_size)))
        struct.pack_into("<I", block, (entry % 1024) * 4, 0x0FFFFFFF)
        image.blocks[sector_index] = bytes(block)

    return image


def open_partial_fat32() -> BinaryIO:
    image = build_fat32_verification_image()
    missing_fat_sector = 32 + 1
    return PartialSectorReader(image, {missing_fat_sector})


def test_fat32_free_cluster_verification_handles_stale_hint_and_gap() -> None:
    fs = fat.FATFS(open_partial_fat32())
    result = fs.verify_free_clusters()

    assert result.fsinfo.sector == 1
    assert result.fsinfo.read_state == fat.FSInfoReadState.FULL
    assert result.fsinfo.lead_signature == FSINFO_LEAD_SIGNATURE
    assert result.fsinfo.structure_signature == FSINFO_STRUCT_SIGNATURE + 1
    assert result.fsinfo.trailing_signature == FSINFO_TRAILING_SIGNATURE
    assert not result.fsinfo.signature_valid
    assert result.fsinfo.free_count_hint == 0
    assert not result.fsinfo.free_count_hint_unknown
    assert result.fsinfo.next_free_cluster_hint == 3
    assert not result.fsinfo.next_free_cluster_hint_unknown
    assert result.free_count_hint_consistent is False

    assert result.cluster_count == 65525
    assert result.readable_fat_entries == 64503
    assert result.reserved_cluster_count == 2
    assert result.unreadable_reserved_clusters == 0
    assert result.confirmed_free_clusters == 1
    assert result.confirmed_free_bytes == 4096
    assert result.allocated_clusters == 64499
    assert result.bad_clusters == 1
    assert result.unreadable_fat_entries == 1024
    assert result.unknown_free_clusters == 1024
    assert result.unreadable_fat_ranges == ((1024, 2048),)
    assert result.maximum_free_clusters == 1025
    assert result.maximum_free_bytes == 4_198_400
    assert "FSInfo signature is invalid" in result.evidence_note
    assert "outside the verified bounds" in result.evidence_note
    assert "1024 FAT entries (1024 data clusters) were not acquired" in result.evidence_note
    assert "must not be skipped" in result.evidence_note


def test_fat32_fsinfo_unknown_hint_is_distinct_from_real_zero() -> None:
    image = build_fat32_verification_image()
    fsinfo = bytearray(image.blocks[1])
    struct.pack_into("<I", fsinfo, 488, FSINFO_STRUCT_SIGNATURE)
    struct.pack_into("<I", fsinfo, 492, FSINFO_UNKNOWN_VALUE)
    struct.pack_into("<I", fsinfo, 496, 0)
    image.blocks[1] = bytes(fsinfo)

    fs = fat.FATFS(PartialSectorReader(image, {33}))
    result = fs.verify_free_clusters()

    assert result.fsinfo.signature_valid
    assert result.fsinfo.free_count_hint == FSINFO_UNKNOWN_VALUE
    assert result.fsinfo.free_count_hint_unknown
    assert result.fsinfo.next_free_cluster_hint == 0
    assert not result.fsinfo.next_free_cluster_hint_unknown
    assert result.confirmed_free_clusters == 1
    assert result.maximum_free_clusters == 1025
    assert result.free_count_hint_consistent is None
    assert "explicitly unknown" in result.evidence_note


def test_fat32_partial_fsinfo_keeps_hint_distinct_from_zero() -> None:
    image = build_fat32_verification_image()
    fsinfo = bytearray(image.blocks[1])
    struct.pack_into("<I", fsinfo, 488, FSINFO_STRUCT_SIGNATURE)
    struct.pack_into("<I", fsinfo, 492, FSINFO_UNKNOWN_VALUE)
    image.blocks[1] = bytes(fsinfo)

    fs = fat.FATFS(PartialFSInfoReader(image, {33}))
    result = fs.verify_free_clusters()

    assert result.fsinfo.read_state == fat.FSInfoReadState.PARTIAL
    assert result.fsinfo.free_count_hint is None
    assert not result.fsinfo.free_count_hint_unknown
    assert result.confirmed_free_clusters == 1
    assert result.maximum_free_clusters == 1025
    assert "only partially acquired" in result.evidence_note


def test_fat32_missing_first_fat_sector_records_reserved_gap_separately() -> None:
    fs = fat.FATFS(PartialSectorReader(build_fat32_verification_image(), {32}))
    result = fs.verify_free_clusters()

    assert result.reserved_cluster_count == 0
    assert result.unreadable_reserved_clusters == 2
    assert result.unreadable_fat_entries == 1024
    assert result.unknown_free_clusters == 1022
    assert result.confirmed_free_clusters == 0
    assert result.maximum_free_clusters == 1022
    assert result.unreadable_fat_ranges == ((0, 1024),)


def test_fat32_partial_fat_sector_does_not_presume_missing_entries_are_zero() -> None:
    fs = fat.FATFS(PartialFATReader(build_fat32_verification_image(), set()))
    result = fs.verify_free_clusters()

    assert result.readable_fat_entries == 65015
    assert result.reserved_cluster_count == 2
    assert result.unreadable_reserved_clusters == 0
    assert result.unreadable_fat_entries == 512
    assert result.unknown_free_clusters == 512
    assert result.confirmed_free_clusters == 1
    assert result.maximum_free_clusters == 513
    assert result.unreadable_fat_ranges == ((512, 1024),)


def test_free_cluster_verification_requires_fat32() -> None:
    fs = object.__new__(fat.FATFS)
    fs.type = Fattype.FAT12

    with pytest.raises(TypeError, match="only available for FAT32"):
        fat.FATFS.verify_free_clusters(fs)
