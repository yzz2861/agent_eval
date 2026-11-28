from __future__ import annotations

import struct
from io import BytesIO
from typing import Any, BinaryIO

from dissect.fat.c_exfat import EOC, c_exfat
from dissect.fat.exfat import ExFAT

SECTOR_SIZE = 512
CLUSTER_HEAP_SECTOR = 2
CLUSTER_COUNT = 20
ROOT_CLUSTER = 2
BITMAP_CLUSTER = 4
UPCASE_CLUSTER = 5


def _entry(struct_type: Any, **kwargs: Any) -> bytes:
    return struct_type(**kwargs).dumps().ljust(SECTOR_SIZE // 16, b"\x00")


def _file_entries(
    name: str,
    cluster: int,
    length: int = SECTOR_SIZE,
    entry_type: int = 0x85,
    directory: bool = False,
) -> bytes:
    in_use = entry_type == 0x85
    return b"".join(
        [
            _entry(
                c_exfat.FILE_DIRECTORY_ENTRY,
                entry_type=entry_type,
                subentry_count=2,
                attributes=c_exfat.ATTRIBUTES(directory=int(directory)),
            ),
            _entry(
                c_exfat.STREAM_DIRECTORY_ENTRY,
                entry_type=0xC0 if in_use else 0x40,
                flags=c_exfat.FILE_FLAGS(not_fragmented=1),
                filename_length=len(name),
                location=cluster,
                data_length=length,
                valid_data_length=length,
            ),
            _entry(
                c_exfat.FILENAME_DIRECTORY_ENTRY,
                entry_type=0xC1 if in_use else 0x41,
                filename=name,
            ),
        ]
    )


def _image(
    *files: bytes,
    allocated: tuple[int, ...] = (2, 3, 4, 5, 6, 7, 8, 9, 10),
    truncate: int | None = None,
) -> BinaryIO:
    image = bytearray((CLUSTER_HEAP_SECTOR + CLUSTER_COUNT) * SECTOR_SIZE)
    image[:SECTOR_SIZE] = c_exfat.EXFAT_HEADER(
        fs_name=b"EXFAT   ",
        volume_sector_count=CLUSTER_HEAP_SECTOR + CLUSTER_COUNT,
        fat_sector=1,
        fat_sector_count=1,
        cluster_heap_sector=CLUSTER_HEAP_SECTOR,
        cluster_heap_count=CLUSTER_COUNT,
        root_dir_cluster=ROOT_CLUSTER,
        bytes_per_sector_exp=9,
        sectors_per_cluster_exp=0,
        number_of_fats=1,
        drive_select=0x80,
        boot_signature=0xAA55,
    ).dumps()
    struct.pack_into("<I", image, SECTOR_SIZE + ROOT_CLUSTER * 4, EOC)

    root = bytearray(SECTOR_SIZE)
    offset = 0
    for entry in (
        _entry(
            c_exfat.BITMAP_DIRECTORY_ENTRY,
            entry_type=0x81,
            bitmap_start_cluster=BITMAP_CLUSTER,
            bitmap_length=3,
        ),
        _entry(
            c_exfat.UPCASE_DIRECTORY_ENTRY,
            entry_type=0x82,
            upcase_start_cluster=UPCASE_CLUSTER,
            upcase_length=2,
        ),
    ):
        root[offset : offset + 32] = entry
        offset += 32

    for file_entries in files:
        root[offset : offset + len(file_entries)] = file_entries
        offset += len(file_entries)

    image[ROOT_CLUSTER * SECTOR_SIZE : (ROOT_CLUSTER + 1) * SECTOR_SIZE] = root

    bitmap = bytearray(3)
    for cluster in allocated:
        bit_index = cluster - 2
        bitmap[bit_index // 8] |= 1 << (bit_index % 8)
    image[BITMAP_CLUSTER * SECTOR_SIZE : BITMAP_CLUSTER * SECTOR_SIZE + len(bitmap)] = bitmap

    return BytesIO(bytes(image[:truncate] if truncate is not None else image))


def test_reverse_lookup_reports_both_conflicting_sources() -> None:
    exfat = ExFAT(_image(_file_entries("a.bin", 6), _file_entries("b.bin", 6)))

    result = exfat.reverse_lookup(6)

    assert result.complete
    assert result[6].allocated
    assert result.sources == ("/a.bin", "/b.bin")
    assert result.claim_count == 2
    assert result.conflict_count == 1
    assert result.conflicts[0].start_cluster == 6
    assert result.conflicts[0].sources == ("/a.bin", "/b.bin")

    owners = exfat.lookup_cluster(6)
    assert len(owners) == 2
    assert {claim.path for claim in owners} == {"/a.bin", "/b.bin"}

    report = result.to_dict()
    assert report["sources"] == ["/a.bin", "/b.bin"]
    assert report["conflicts"][0]["sources"] == ["/a.bin", "/b.bin"]


def test_reverse_lookup_traverses_directories_and_deleted_claims() -> None:
    subdirectory = _file_entries("dir", 7, directory=True)
    child = _file_entries("child.bin", 8)
    deleted = _file_entries("old.bin", 8, entry_type=0x05)
    fh = _image(subdirectory, deleted, _file_entries("keep.bin", 9))

    exfat = ExFAT(fh)
    image = fh.getvalue()
    start = 7 * SECTOR_SIZE
    image = image[:start] + child + image[start + len(child) :]
    exfat = ExFAT(BytesIO(image))

    result = exfat.reverse_lookup(8)

    assert result.sources == ("/dir/child.bin", "/old.bin")
    assert {claim.in_use for claim in result.claims} == {True, False}


def test_bitmap_mismatch_is_visible_without_suppressing_claims() -> None:
    exfat = ExFAT(
        _image(
            _file_entries("a.bin", 6),
            _file_entries("b.bin", 6),
            allocated=(2, 3, 4, 5),
        )
    )

    result = exfat.reverse_lookup(6)

    assert result[6].allocated is False
    assert result.sources == ("/a.bin", "/b.bin")
    assert result.conflict_count == 1


def test_reverse_lookup_returns_partial_evidence_for_missing_cluster() -> None:
    image = 21 * SECTOR_SIZE + 100
    exfat = ExFAT(_image(_file_entries("tail.bin", 21), allocated=(2, 3, 4, 5, 21), truncate=image))

    result = exfat.reverse_lookup(21)

    assert result.partial
    assert result.missing == (21,)
    assert result.sources == ("/tail.bin",)
    assert result.claims[0].missing_clusters == (21,)


def test_reverse_lookup_returns_partial_evidence_for_missing_directory() -> None:
    exfat = ExFAT(_image(_file_entries("lost", 100, directory=True)))

    result = exfat.reverse_lookup(100)

    assert result.partial
    assert result.missing == (100,)
    assert result.sources == ("/lost",)
