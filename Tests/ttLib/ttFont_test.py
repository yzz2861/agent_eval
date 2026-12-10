import copy
import os
import pickle
import tracemalloc
from pathlib import Path

import pytest

from fontTools.fontBuilder import FontBuilder
from fontTools.ttLib import TTFont, TTLibError
from fontTools.ttLib.tables._g_l_y_f import Glyph


FONT_SIZE = 32 * 1024 * 1024


def _build_font(path, family_name, size=None):
    path = Path(path)
    temporary_path = path.with_name(path.name + ".tmp")

    builder = FontBuilder(1000)
    builder.setupGlyphOrder([".notdef"])
    builder.setupCharacterMap({65: ".notdef"})
    glyph = Glyph()
    glyph.numberOfContours = 0
    builder.setupGlyf({".notdef": glyph})
    builder.setupHorizontalMetrics({".notdef": (500, 0)})
    builder.setupHorizontalHeader()
    builder.setupNameTable({"familyName": family_name})
    builder.setupOS2()
    builder.setupPost()
    builder.save(temporary_path)

    if size is not None:
        with temporary_path.open("ab") as file:
            file.truncate(size)

    os.replace(temporary_path, path)


def test_lazy_copy_preserves_replaced_font_version(tmp_path):
    font_path = tmp_path / "font.ttf"
    _build_font(font_path, "Old Family", FONT_SIZE)

    font = TTFont(font_path, lazy=True)
    assert font["head"].unitsPerEm == 1000
    assert not font.isLoaded("name")

    tracemalloc.start()
    try:
        snapshot_before = tracemalloc.take_snapshot()
        copied_font = copy.deepcopy(font)
        snapshot_after = tracemalloc.take_snapshot()
    finally:
        tracemalloc.stop()

    heap_increase = sum(
        statistic.size_diff
        for statistic in snapshot_after.compare_to(snapshot_before, "filename")
    )
    assert heap_increase < 2 * 1024 * 1024

    old_inode = os.fstat(font.reader.file.fileno()).st_ino
    copied_inode = os.fstat(copied_font.reader.file.fileno()).st_ino
    assert copied_inode == old_inode
    assert copied_font.reader.file is not font.reader.file

    serialized_font = pickle.dumps(font)
    _build_font(font_path, "New Family")

    assert font_path.stat().st_ino != old_inode
    assert font_path.stat().st_size < FONT_SIZE
    assert font["name"].getDebugName(1) == "Old Family"
    assert copied_font["name"].getDebugName(1) == "Old Family"

    reopened_font = TTFont(font_path, lazy=True)
    assert reopened_font["name"].getDebugName(1) == "New Family"

    with pytest.raises(TTLibError, match="changed since it was opened"):
        pickle.loads(serialized_font)


def test_lazy_pickle_accepts_unchanged_font(tmp_path):
    font_path = tmp_path / "font.ttf"
    _build_font(font_path, "Same Family")

    font = TTFont(font_path, lazy=True)
    restored_font = pickle.loads(pickle.dumps(font))

    assert restored_font["name"].getDebugName(1) == "Same Family"
