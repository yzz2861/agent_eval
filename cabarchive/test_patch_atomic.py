#!/usr/bin/env python
# -*- coding: utf-8 -*-

import struct

import pytest

from cabarchive import CabArchive, CabFile, CabPatchCache, CorruptionError
from cabarchive.parser import CabArchiveParser
from cabarchive.utils import FMT_CFHEADER, FMT_CFFILE

MIB = 1024 * 1024
LARGE_BODY = b"0123456789abcdef" * (8 * MIB // 16)


def list_cffile_entries(data: bytes):
    header = struct.unpack_from(FMT_CFHEADER, data, 0)
    nr_files = header[6]
    offset = header[2]
    entries = []
    for _ in range(nr_files):
        size, data_offset, folder_index, _date, _time, _attrs = struct.unpack_from(
            FMT_CFFILE, data, offset
        )
        name_start = offset + struct.calcsize(FMT_CFFILE)
        nul_offset = data.index(b"\0", name_start)
        name = data[name_start:nul_offset].decode("utf-8")
        entries.append(
            {
                "name": name,
                "offset": offset,
                "size": size,
                "data_offset": data_offset,
                "folder_index": folder_index,
                "next_offset": nul_offset + 1,
            }
        )
        offset = nul_offset + 1
    return entries


def make_base_library() -> CabArchive:
    archive = CabArchive()
    for index in range(127):
        archive[f"normal-{index:03d}"] = CabFile(f"normal-body-{index:03d}".encode())
    archive["zzz-target"] = CabFile(b"old-target")
    assert len(archive) == 128
    return archive


def build_atomic_patch(corrupt_last_size: bool = False) -> bytes:
    patch = CabArchive()
    patch["patch-add-a"] = CabFile(b"addition-a")
    patch["patch-add-b"] = CabFile(b"addition-b")
    patch["zzz-target"] = CabFile(b"patch-replacement")
    data = bytearray(patch.save())
    if corrupt_last_size:
        last = list_cffile_entries(bytes(data))[-1]
        struct.pack_into("<I", data, last["offset"], last["size"] + 1024)
    return bytes(data)


def build_repaired_patch() -> bytes:
    patch = CabArchive()
    patch["patch-add-a"] = CabFile(b"addition-a")
    patch["patch-add-b"] = CabFile(b"addition-b")
    patch["zzz-target"] = CabFile(b"new-target")
    return patch.save()


def build_large_patch(corrupt_tail_table: bool = False) -> bytes:
    patch = CabArchive()
    for index in range(8):
        patch[f"small-{index:02d}"] = CabFile(bytes([index]) * 64)
    patch["large-body.bin"] = CabFile(LARGE_BODY)
    patch["tail-small.txt"] = CabFile(b"tail")
    data = bytearray(patch.save())
    if corrupt_tail_table:
        last = list_cffile_entries(bytes(data))[-1]
        struct.pack_into("<H", data, last["offset"] + 8, 0xFFFF)
    return bytes(data)


class CountedCabFile(CabFile):
    body_accesses = 0

    def __init__(self, buf: bytes):
        super().__init__(buf)
        self._counted_buf = buf

    @property
    def buf(self):
        type(self).body_accesses += 1
        return self._counted_buf

    @buf.setter
    def buf(self, value):
        self._counted_buf = value


def make_counted_base_library() -> CabArchive:
    archive = CabArchive()
    for index in range(127):
        archive[f"normal-{index:03d}"] = CountedCabFile(
            f"normal-body-{index:03d}".encode()
        )
    archive["zzz-target"] = CountedCabFile(b"old-target")
    assert len(archive) == 128
    return archive


def test_failed_parse_does_not_publish_partial_patch():
    warmed = CabArchive(make_base_library().save())
    old_view = warmed.snapshot()
    old_target = warmed["zzz-target"]
    bad_patch = build_atomic_patch(corrupt_last_size=True)

    with pytest.raises(CorruptionError):
        warmed.parse(bad_patch)

    assert len(warmed) == 128
    assert len(old_view) == 128
    assert "patch-add-a" not in warmed
    assert "patch-add-b" not in warmed
    assert warmed["zzz-target"].buf == b"old-target"
    assert old_target.buf == b"old-target"
    assert old_view.read("zzz-target") == b"old-target"

    warmed.parse(build_repaired_patch())

    assert len(warmed) == 130
    assert warmed["patch-add-a"].buf == b"addition-a"
    assert warmed["patch-add-b"].buf == b"addition-b"
    assert warmed["zzz-target"].buf == b"new-target"
    assert old_target.buf == b"old-target"
    assert old_view.read("zzz-target") == b"old-target"
    new_view = warmed.snapshot()
    assert new_view.read("zzz-target") == b"new-target"


def test_patch_cache_commits_additions_and_replacements_together():
    cache = CabPatchCache(make_base_library())
    old_view = cache.snapshot()
    bad_patch = build_atomic_patch(corrupt_last_size=True)

    with pytest.raises(CorruptionError):
        cache.apply(bad_patch)

    assert cache.view is old_view
    assert cache.view.generation == 0
    assert len(cache.view) == 128

    new_view = cache.apply(build_repaired_patch())

    assert cache.view is new_view
    assert new_view.generation == 1
    assert len(new_view) == 130
    assert new_view.read("patch-add-a") == b"addition-a"
    assert new_view.read("patch-add-b") == b"addition-b"
    assert new_view.read("zzz-target") == b"new-target"
    assert old_view.generation == 0
    assert old_view.read("zzz-target") == b"old-target"
    assert "patch-add-a" not in old_view


def test_corrupt_tail_member_table_stops_before_large_body():
    bad_patch = build_large_patch(corrupt_tail_table=True)
    parser = CabArchiveParser(CabArchive())

    with pytest.raises(CorruptionError):
        parser.parse(bad_patch)

    assert parser.stats["cfdata_blocks"] == 0
    assert parser.stats["cfdata_header_bytes"] == 0
    assert parser.stats["cfdata_payload_bytes"] <= 4 * MIB // 1024
    assert parser.stats["cfdata_payload_bytes"] == 0


def test_failed_large_commit_does_not_reread_base_bodies():
    base = make_counted_base_library()
    cache = CabPatchCache(base)
    CountedCabFile.body_accesses = 0
    bad_patch = build_large_patch(corrupt_tail_table=True)

    with pytest.raises(CorruptionError):
        cache.apply(bad_patch)

    assert CountedCabFile.body_accesses == 0
    assert cache.view.generation == 0
    assert cache.view.read("zzz-target") == b"old-target"


def test_large_patch_metadata_first_parse_preserves_contents():
    patch = CabArchive(build_large_patch(corrupt_tail_table=False))

    assert len(patch) == 10
    assert patch["large-body.bin"].buf == LARGE_BODY
    for index in range(8):
        assert patch[f"small-{index:02d}"].buf == bytes([index]) * 64
    assert patch["tail-small.txt"].buf == b"tail"
    expected_payload = len(LARGE_BODY) + 8 * 64 + len(b"tail")
    assert patch.parse_stats["cfdata_payload_bytes"] == expected_payload
