from __future__ import annotations

import io
import struct

import pytest

from dissect.fat import (
    FATFS,
    ChainState,
    CircularChainError,
    ReconciliationStatus,
)

SECTOR_SIZE = 512
EOC16 = 0xFFFF
EOC32 = 0x0FFFFFFF


def _fat16_bpb(total_sectors: int, fat_sectors: int) -> bytearray:
    bpb = bytearray(36)
    bpb[0:3] = b"\xeb\x3c\x90"
    bpb[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bpb, 11, SECTOR_SIZE)
    bpb[13] = 1  # sectors per cluster
    struct.pack_into("<H", bpb, 14, 1)  # reserved sectors
    bpb[16] = 2  # number of FATs
    struct.pack_into("<H", bpb, 17, 16)  # root entries
    struct.pack_into("<H", bpb, 19, total_sectors)
    bpb[21] = 0xF8
    struct.pack_into("<H", bpb, 22, fat_sectors)
    return bpb


def _file_dirent(file_size: int, start_cluster: int = 2) -> bytes:
    dirent = bytearray(32)
    dirent[0:11] = b"BIG     BIN"
    dirent[11] = 0x20
    struct.pack_into("<H", dirent, 20, 0)
    struct.pack_into("<H", dirent, 26, start_cluster)
    struct.pack_into("<I", dirent, 28, file_size)
    return bytes(dirent)


def _fat16_image(
    fat0: dict[int, int],
    fat1: dict[int, int],
    *,
    file_size: int = 2560,
    truncate: int | None = None,
) -> io.BytesIO:
    fat_sectors = 20
    root_dir_sectors = 1
    total_clusters = 4100
    first_data_sector = 1 + 2 * fat_sectors + root_dir_sectors
    total_sectors = first_data_sector + total_clusters
    image = bytearray(total_sectors * SECTOR_SIZE)

    image[0:36] = _fat16_bpb(total_sectors, fat_sectors)
    bpb16 = bytearray(26)
    bpb16[0] = 0x80
    bpb16[2] = 0x29
    struct.pack_into("<I", bpb16, 3, 0x12345678)
    bpb16[7:18] = b"LABFAT16   "
    bpb16[18:26] = b"FAT16   "
    image[36:62] = bpb16

    for index, entries in enumerate((fat0, fat1)):
        base = (1 + index * fat_sectors) * SECTOR_SIZE
        for cluster, value in entries.items():
            struct.pack_into("<H", image, base + cluster * 2, value)

    root_dir = (1 + 2 * fat_sectors) * SECTOR_SIZE
    image[root_dir : root_dir + 32] = _file_dirent(file_size)

    if truncate is not None:
        image = image[:truncate]
    return io.BytesIO(bytes(image))


def _fat32_image(
    fat0: dict[int, int],
    fat1: dict[int, int],
    *,
    ext_flags: int,
    file_size: int = 2560,
) -> io.BytesIO:
    reserved_sectors = 32
    fat_sectors = 1
    first_data_sector = reserved_sectors + 2 * fat_sectors
    total_clusters = 65525
    total_sectors = first_data_sector + total_clusters
    image = bytearray(first_data_sector * SECTOR_SIZE)

    bpb = bytearray(36)
    bpb[0:3] = b"\xeb\x3c\x90"
    bpb[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bpb, 11, SECTOR_SIZE)
    bpb[13] = 1
    struct.pack_into("<H", bpb, 14, reserved_sectors)
    bpb[16] = 2
    struct.pack_into("<H", bpb, 17, 0)
    struct.pack_into("<H", bpb, 19, 0)
    bpb[21] = 0xF8
    struct.pack_into("<H", bpb, 22, 0)
    struct.pack_into("<I", bpb, 32, total_sectors)
    image[0:36] = bpb

    bpb32 = bytearray(54)
    struct.pack_into("<I", bpb32, 0, fat_sectors)
    struct.pack_into("<H", bpb32, 4, ext_flags)
    struct.pack_into("<I", bpb32, 8, 2)
    struct.pack_into("<H", bpb32, 12, 1)
    struct.pack_into("<H", bpb32, 14, 6)
    bpb32[28] = 0x80
    bpb32[30] = 0x29
    struct.pack_into("<I", bpb32, 31, 0x87654321)
    bpb32[35:46] = b"LABFAT32   "
    bpb32[46:54] = b"FAT32   "
    image[36 : 36 + len(bpb32)] = bpb32

    for index, entries in enumerate((fat0, fat1)):
        base = (reserved_sectors + index * fat_sectors) * SECTOR_SIZE
        for cluster, value in entries.items():
            struct.pack_into("<I", image, base + cluster * 4, value)

    return io.BytesIO(bytes(image))


def _diverging_chains() -> tuple[dict[int, int], dict[int, int]]:
    return (
        {2: 3, 3: 4, 4: 5, 5: 6, 6: EOC16},
        {2: 3, 3: 7, 7: 8, 8: 9, 9: EOC16},
    )


def test_mirrored_copies_conflict_without_splicing() -> None:
    fs = FATFS(_fat16_image(*_diverging_chains()))
    result = fs.get("BIG.BIN").reconcile()

    assert result.status is ReconciliationStatus.CONFLICT
    assert result.selected is None
    assert result.selected_chain is None
    assert result.common_prefix == (2, 3)
    assert not result.content_confirmed
    assert not result.spliced
    assert [evidence.walk.clusters for evidence in result.evidence] == [
        (2, 3, 4, 5, 6),
        (2, 3, 7, 8, 9),
    ]


def test_short_chain_cannot_cover_declared_size() -> None:
    fs = FATFS(_fat16_image({2: 3, 3: 4, 4: 5, 5: 6, 6: EOC16}, {2: 3, 3: EOC16}))
    result = fs.get("BIG.BIN").reconcile()

    assert result.status is ReconciliationStatus.SINGLE_VALID
    assert result.selected_fat == 0
    assert result.selected_chain == (2, 3, 4, 5, 6)
    assert result.common_prefix == (2, 3)
    assert result.evidence[1].short
    assert not result.evidence[1].usable
    assert result.content_confirmed


def test_looping_chain_is_rejected_but_prefix_is_kept() -> None:
    fs = FATFS(_fat16_image({2: 3, 3: 4, 4: 5, 5: 6, 6: EOC16}, {2: 3, 3: 4, 4: 3}))
    result = fs.get("BIG.BIN").reconcile()

    assert result.status is ReconciliationStatus.SINGLE_VALID
    assert result.selected_fat == 0
    assert result.selected_chain == (2, 3, 4, 5, 6)
    assert result.common_prefix == (2, 3, 4)
    assert result.evidence[1].walk.state is ChainState.LOOP
    assert result.evidence[1].walk.next_cluster == 3
    assert not result.evidence[1].usable

    with pytest.raises(CircularChainError):
        list(fs.fats[1].chain(2))


def test_missing_fat_page_stops_at_the_unreadable_entry() -> None:
    fat1_base = (1 + 20) * SECTOR_SIZE
    fs = FATFS(
        _fat16_image(
            {2: 3, 3: 4, 4: 5, 5: 6, 6: EOC16},
            {2: 3, 3: 4},
            truncate=fat1_base + 8,
        )
    )
    result = fs.reconcile_chain(2, 2560)

    assert result.status is ReconciliationStatus.SINGLE_VALID
    assert result.selected_fat == 0
    assert result.selected_chain == (2, 3, 4, 5, 6)
    assert result.common_prefix == (2, 3, 4)
    assert result.evidence[1].walk.state is ChainState.MISSING
    assert not result.evidence[1].usable


def test_common_prefix_confirms_content_only_when_declared_size_fits() -> None:
    fat0, fat1 = _diverging_chains()

    fits = FATFS(_fat16_image(fat0, fat1, file_size=1024)).reconcile_chain(2, 1024)
    assert fits.status is ReconciliationStatus.CONFLICT
    assert fits.selected is None
    assert fits.common_prefix == (2, 3)
    assert fits.prefix_covers_size
    assert fits.content_confirmed
    assert fits.prefix_confirms_content
    assert fits.confirmed_content_clusters == (2, 3)

    does_not_fit = FATFS(_fat16_image(fat0, fat1, file_size=2560)).reconcile_chain(2, 2560)
    assert does_not_fit.status is ReconciliationStatus.CONFLICT
    assert not does_not_fit.prefix_covers_size
    assert not does_not_fit.content_confirmed
    assert not does_not_fit.prefix_confirms_content


def test_fat32_active_fat_declaration_selects_one_copy() -> None:
    fat0 = {2: 3, 3: 4, 4: 5, 5: 6, 6: EOC32}
    fat1 = {2: 3, 3: 7, 7: 8, 8: 9, 9: EOC32}

    fs = FATFS(_fat32_image(fat0, fat1, ext_flags=0x81))
    result = fs.reconcile_chain(2, 2560)

    assert fs.declared_active_fat == 1
    assert fs.fat is fs.fats[1]
    assert result.status is ReconciliationStatus.ACTIVE_FAT
    assert result.selected_fat == 1
    assert result.selected_chain == (2, 3, 7, 8, 9)
    assert result.common_prefix == (2, 3)

    fs0 = FATFS(_fat32_image(fat0, fat1, ext_flags=0x80))
    result0 = fs0.reconcile_chain(2, 2560)
    assert result0.status is ReconciliationStatus.ACTIVE_FAT
    assert result0.selected_chain == (2, 3, 4, 5, 6)


def test_invalid_active_fat_does_not_fall_back_to_stale_mirror() -> None:
    fat0 = {2: 3, 3: 4, 4: 5, 5: 6, 6: EOC32}
    fat1 = {2: 3, 3: EOC32}

    fs = FATFS(_fat32_image(fat0, fat1, ext_flags=0x81))
    result = fs.reconcile_chain(2, 2560)

    assert result.status is ReconciliationStatus.UNRESOLVED
    assert result.selected is None
    assert result.common_prefix == (2, 3)
    assert "refusing to substitute" in result.reason


def test_common_prefix_never_includes_a_divergent_link() -> None:
    fs = FATFS(_fat16_image(*_diverging_chains()))
    result = fs.get("BIG.BIN").reconcile()

    for evidence in result.evidence:
        assert evidence.walk.clusters[: len(result.common_prefix)] == result.common_prefix

    assert result.common_prefix not in {evidence.walk.clusters for evidence in result.evidence}
