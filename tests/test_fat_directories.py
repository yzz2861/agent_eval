from __future__ import annotations

import io
import struct

import pytest

from dissect.fat.exceptions import DirectoryLoopError
from dissect.fat.fat import FATFS

SECTOR_SIZE = 512
TOTAL_SECTORS = 5000
FAT_SIZE = 20
ROOT_ENTRIES = 64
ROOT_SECTORS = (ROOT_ENTRIES * 32 + SECTOR_SIZE - 1) // SECTOR_SIZE
DATA_OFFSET = (1 + FAT_SIZE + ROOT_SECTORS) * SECTOR_SIZE


def _entry(name: str, cluster: int, attr: int = 0x10, size: int = 0) -> bytes:
    entry = bytearray(32)
    if name == ".":
        entry[0:11] = b".          "
    elif name == "..":
        entry[0:11] = b"..         "
    else:
        base, _, extension = name.partition(".")
        entry[0:8] = base.ljust(8).encode()[:8]
        entry[8:11] = extension.ljust(3).encode()[:3]

    entry[11] = attr
    struct.pack_into("<H", entry, 26, cluster)
    struct.pack_into("<I", entry, 28, size)
    return bytes(entry)


def _cluster_offset(cluster: int) -> int:
    return DATA_OFFSET + (cluster - 2) * SECTOR_SIZE


def _fat16_image() -> io.BytesIO:
    image = bytearray(TOTAL_SECTORS * SECTOR_SIZE)

    image[0:3] = b"\xeb\x3c\x90"
    image[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", image, 11, SECTOR_SIZE)
    image[13] = 1
    struct.pack_into("<H", image, 14, 1)
    image[16] = 1
    struct.pack_into("<H", image, 17, ROOT_ENTRIES)
    image[21] = 0xF8
    struct.pack_into("<H", image, 22, FAT_SIZE)
    struct.pack_into("<I", image, 32, TOTAL_SECTORS)
    image[36] = 0x80
    image[38] = 0x29
    image[43:54] = b"TESTVOL    "
    image[54:62] = b"FAT16   "

    struct.pack_into("<HH", image, SECTOR_SIZE, 0xFFF8, 0xFFFF)
    for cluster in (2, 3, 4, 5, 7, 8, 10, 11, 12, 13, 14):
        struct.pack_into("<H", image, SECTOR_SIZE + cluster * 2, 0xFFFF)
    struct.pack_into("<H", image, SECTOR_SIZE + 6 * 2, 6)
    struct.pack_into("<H", image, SECTOR_SIZE + 9 * 2, 9)

    root_offset = (1 + FAT_SIZE) * SECTOR_SIZE
    root_entries = [
        _entry("SHARE1", 5),
        _entry("SHARE2", 5),
        _entry("LOOP", 6),
        _entry("EMPTY", 7),
        _entry("CHAIN", 9),
        _entry("NAMED", 10),
        _entry("LEFT", 12),
        _entry("RIGHT", 14),
    ]
    for index, entry in enumerate(root_entries):
        start = root_offset + index * 32
        image[start : start + 32] = entry

    shared = _cluster_offset(5)
    image[shared : shared + 32] = _entry(".", 5)
    image[shared + 32 : shared + 64] = _entry("..", 0)
    image[shared + 64 : shared + 96] = _entry("IN.TXT", 8, attr=0x20, size=3)
    image[shared + 96 : shared + 128] = _entry("NEST", 11)
    image[_cluster_offset(8) : _cluster_offset(8) + 3] = b"abc"

    loop = _cluster_offset(6)
    image[loop : loop + 32] = _entry(".", 6)
    image[loop + 32 : loop + 64] = _entry("..", 0)
    image[loop + 64 : loop + 96] = _entry("SELF", 6)

    empty = _cluster_offset(7)
    image[empty : empty + 32] = _entry(".", 7)
    image[empty + 32 : empty + 64] = _entry("..", 0)

    named = _cluster_offset(10)
    image[named : named + 32] = _entry(".", 10)
    image[named + 32 : named + 64] = _entry("..", 0)
    image[named + 64 : named + 96] = _entry("SELF", 10)

    nest = _cluster_offset(11)
    image[nest : nest + 32] = _entry(".", 11)
    image[nest + 32 : nest + 64] = _entry("..", 5)

    left = _cluster_offset(12)
    image[left : left + 32] = _entry(".", 12)
    image[left + 32 : left + 64] = _entry("..", 0)
    image[left + 64 : left + 96] = _entry("SHAREDX", 13)

    shared_x = _cluster_offset(13)
    image[shared_x : shared_x + 32] = _entry(".", 13)
    image[shared_x + 32 : shared_x + 64] = _entry("..", 12)

    right = _cluster_offset(14)
    image[right : right + 32] = _entry(".", 14)
    image[right + 32 : right + 64] = _entry("..", 0)
    image[right + 64 : right + 96] = _entry("SHAREDX", 13)

    return io.BytesIO(bytes(image))


@pytest.fixture
def directory_fs() -> FATFS:
    return FATFS(_fat16_image())


def test_shared_reference_is_not_a_duplicate_path(directory_fs: FATFS) -> None:
    first = directory_fs.get("SHARE1")
    second = directory_fs.get("SHARE2")

    assert first is not second
    assert first.cluster == second.cluster == 5
    assert first.path == "SHARE1"
    assert second.path == "SHARE2"
    assert first.parent is directory_fs.root
    assert second.parent is directory_fs.root

    assert first.source.entry is first
    assert first.source.cluster == 5
    assert first.source.parent is directory_fs.root
    assert first.parent_relationship == "valid"
    assert first.source.parent_relationship == "valid"
    assert first.source != second.source
    assert list(first.source) == [first, 5, directory_fs.root]

    assert directory_fs.get("SHARE1/IN.TXT").path == "SHARE1\\IN.TXT"
    assert directory_fs.get("SHARE2/IN.TXT").path == "SHARE2\\IN.TXT"

    sources = {source.path: source for source in directory_fs.directory_sources()}
    assert sources["SHARE1"].is_shared
    assert sources["SHARE2"].is_shared
    assert sources["SHARE1"].conclusion == sources["SHARE2"].conclusion == "shared"
    assert sources["SHARE1\\NEST"].cluster == sources["SHARE2\\NEST"].cluster == 11


def test_self_loop_is_bounded(directory_fs: FATFS) -> None:
    loop = directory_fs.get("LOOP")
    assert loop.is_loop
    assert loop.source.conclusion == "loop"

    with pytest.raises(DirectoryLoopError):
        list(loop.iterdir())

    with pytest.raises(DirectoryLoopError):
        directory_fs.get("LOOP/SELF")

    named = directory_fs.get("NAMED/SELF")
    assert named.cluster == 10
    assert named.parent_relationship == "invalid"
    with pytest.raises(DirectoryLoopError):
        list(named.iterdir())

    assert directory_fs.get("NAMED/SELF", max_repeats=2).cluster == 10


def test_empty_directory_is_finite(directory_fs: FATFS) -> None:
    empty = directory_fs.get("EMPTY")

    assert not empty.is_loop
    assert [entry.name for entry in empty.iterdir()] == [".", ".."]
    assert empty.is_empty
    assert empty.parent_valid is True
    assert empty.source.conclusion == "empty"
    assert not empty.source.is_shared


def test_shared_reference_keeps_the_declared_parent(directory_fs: FATFS) -> None:
    left = directory_fs.get_source("LEFT/SHAREDX")
    right = directory_fs.get_source("RIGHT/SHAREDX")

    assert left.cluster == right.cluster == 13
    assert left.parent is not right.parent
    assert left.parent_relationship == "valid"
    assert right.parent_relationship == "invalid"

    sources = {source.path: source for source in directory_fs.directory_sources()}
    assert sources["LEFT\\SHAREDX"].conclusion == sources["RIGHT\\SHAREDX"].conclusion == "shared"


def test_dot_entries_follow_the_parent_relationship(directory_fs: FATFS) -> None:
    share = directory_fs.get("SHARE1")

    assert directory_fs.get("SHARE1/.") is share
    assert directory_fs.get("SHARE1/..") is directory_fs.root
    assert directory_fs.get("SHARE1/../SHARE2") is directory_fs.get("SHARE2")
    assert directory_fs.get("SHARE1/../SHARE1/IN.TXT").path == "SHARE1\\IN.TXT"


def test_cluster_chain_cycle_is_bounded(directory_fs: FATFS) -> None:
    with pytest.raises(DirectoryLoopError):
        list(directory_fs.fat.chain(9))

    with pytest.raises(DirectoryLoopError):
        list(directory_fs.get("CHAIN").iterdir())
