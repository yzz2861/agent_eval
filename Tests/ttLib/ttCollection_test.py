import os
import struct
import tracemalloc
from io import BytesIO
from itertools import count
from pathlib import Path

import pytest

import fontTools.ttLib.ttCollection as ttCollectionModule
from fontTools.misc.textTools import deHexStr
from fontTools.ttLib import (
    TTCMemberError,
    TTCSharedTableError,
    TTCollection,
    TTCollectionReader,
    TTCTableError,
    TTLibError,
    TTFont,
)
from fontTools.ttLib.sfnt import TTC_V1_1, TTC_V2_1, readTTCHeader, writeTTCHeader
from fontTools.ttLib.tables.D_S_I_G_ import table_D_S_I_G_

TTX_DATA_DIR = Path(__file__).parent.parent / "ttx" / "data"


def _write_ttc(sfnt_data, num_fonts):
    stream = BytesIO()
    offsets_offset = writeTTCHeader(stream, num_fonts)
    offsets = []
    for _ in range(num_fonts):
        offsets.append(stream.tell())
        stream.write(sfnt_data)
    stream.seek(offsets_offset)
    stream.write(struct.pack(">%dL" % num_fonts, *offsets))
    return stream.getvalue()


def _single_sfnt():
    ttc_path = TTX_DATA_DIR / "TestTTC.ttc"
    font = TTFont(ttc_path, fontNumber=0, lazy=True)
    stream = BytesIO()
    font.save(stream)
    font.close()
    return stream.getvalue()


@pytest.fixture(params=[None, True, False])
def lazy(request):
    return request.param


def test_lazy_open_path(lazy):
    ttc_path = TTX_DATA_DIR / "TestTTC.ttc"
    with TTCollection(ttc_path, lazy=lazy) as collection:
        assert len(collection) == 2
        assert collection[0]["maxp"].numGlyphs == 6
        assert collection[1]["maxp"].numGlyphs == 6


def test_lazy_open_file(lazy):
    with (TTX_DATA_DIR / "TestTTC.ttc").open("rb") as file:
        collection = TTCollection(file, lazy=lazy)
        assert len(collection) == 2
        assert collection[0]["maxp"].numGlyphs == 6
        assert collection[1]["maxp"].numGlyphs == 6


def test_collection_reader_inventory_preserves_bad_member_indices():
    data = (TTX_DATA_DIR / "TestTTC.ttc").read_bytes()
    truncated = data[:260]

    with TTCollectionReader(BytesIO(truncated)) as reader:
        inventory = reader.inventory()

    assert len(inventory) == 2
    assert [member.index for member in inventory] == [0, 1]
    assert inventory[0].errorOffset == len(truncated)
    assert inventory[1].offset == readTTCHeader(BytesIO(data)).offsetTable[1]
    assert inventory[1].errorOffset == len(truncated)
    assert all(isinstance(member.error, TTCMemberError) for member in inventory)


def test_collection_reader_distinguishes_missing_shared_tables():
    data = (TTX_DATA_DIR / "TestTTC.ttc").read_bytes()

    with TTCollectionReader(BytesIO(data[:628])) as reader:
        members = reader.inventory()

    assert len(members) == 2
    assert members[0].tableTags[0:2] == ("DSIG", "OS/2")
    assert members[0].missingTables[0] == "cmap"
    assert members[0].missingTableOffsets[0] == 628
    assert members[0].errorOffset == 628
    assert isinstance(members[0].error, TTCSharedTableError)
    assert isinstance(members[1].error, TTCTableError)

    with pytest.raises(TTCTableError, match="cmap"):
        reader.openFont(0)


def test_collection_reader_can_skip_table_validation():
    data = (TTX_DATA_DIR / "TestTTC.ttc").read_bytes()

    with TTCollectionReader(BytesIO(data[:628]), validateTables=False) as reader:
        assert all(member.ok for member in reader)
        assert reader[0].tableTags[0:2] == ("DSIG", "OS/2")


def test_collection_reader_opens_and_exports_healthy_member(tmp_path):
    data = (TTX_DATA_DIR / "TestTTC.ttc").read_bytes()

    with TTCollectionReader(BytesIO(data)) as reader:
        with reader.openFont(0) as font:
            assert font["maxp"].numGlyphs == 6

        output = BytesIO()
        reader.exportFont(0, output)
        exported = output.getvalue()

        export_path = tmp_path / "member.ttf"
        reader.exportFont(1, export_path)

    with TTFont(BytesIO(exported)) as exported_font:
        assert exported_font["maxp"].numGlyphs == 6
    with TTFont(export_path) as exported_font:
        assert exported_font["maxp"].numGlyphs == 6


def test_collection_reader_supports_extended_and_legacy_member_lists():
    ttc_path = TTX_DATA_DIR / "TestTTCv2.ttc"

    with TTCollectionReader(ttc_path) as reader:
        assert [member.index for member in reader] == [0, 1]
        with reader.openFont(0) as font:
            assert font["maxp"].numGlyphs == 6

    with TTCollectionReader(ttc_path, useLegacyFonts=True) as reader:
        assert [member.index for member in reader] == [0, 1]
        with reader.openFont(1) as font:
            assert font["maxp"].numGlyphs == 6


def test_collection_reader_does_not_decode_other_members():
    data = _write_ttc(_single_sfnt(), 150)
    stream = BytesIO(data)

    created_fonts = []
    original_init = ttCollectionModule.TTFont.__init__

    def tracking_init(self, *args, **kwargs):
        created_fonts.append(kwargs["fontNumber"])
        return original_init(self, *args, **kwargs)

    ttCollectionModule.TTFont.__init__ = tracking_init
    try:
        with TTCollectionReader(stream) as reader:
            assert len(reader) == 150
            assert all(member.ok for member in reader)
            assert created_fonts == []

            tracemalloc.start()
            try:
                current_before, peak_before = tracemalloc.get_traced_memory()
                with reader.openFont(73) as font:
                    assert font["maxp"].numGlyphs == 3
                current_after, peak_after = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
    finally:
        ttCollectionModule.TTFont.__init__ = original_init

    assert created_fonts == [73]
    assert (peak_after - peak_before) < 2 * 1024 * 1024
    assert current_after >= current_before


def test_collection_reader_exports_member_without_decoding_tables():
    data = _write_ttc(_single_sfnt(), 150)

    created_fonts = []
    original_init = ttCollectionModule.TTFont.__init__

    def tracking_init(self, *args, **kwargs):
        created_fonts.append(kwargs["fontNumber"])
        return original_init(self, *args, **kwargs)

    ttCollectionModule.TTFont.__init__ = tracking_init
    try:
        with TTCollectionReader(BytesIO(data)) as reader:
            output = BytesIO()
            tracemalloc.start()
            try:
                current_before, peak_before = tracemalloc.get_traced_memory()
                reader.exportFont(73, output)
                current_after, peak_after = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
    finally:
        ttCollectionModule.TTFont.__init__ = original_init

    with TTFont(BytesIO(output.getvalue())) as font:
        assert font["maxp"].numGlyphs == 3
    assert created_fonts == []
    assert (peak_after - peak_before) < 2 * 1024 * 1024
    assert current_after >= current_before


def test_collection_reader_inventory_is_bounded_for_150_members():
    data = _write_ttc(_single_sfnt(), 150)

    tracemalloc.start()
    try:
        current_before, peak_before = tracemalloc.get_traced_memory()
        with TTCollectionReader(BytesIO(data)) as reader:
            current_after, peak_after = tracemalloc.get_traced_memory()
            assert len(reader) == 150
            assert reader[149].index == 149
    finally:
        tracemalloc.stop()

    assert (peak_after - peak_before) < 2 * 1024 * 1024
    assert current_after >= current_before


def test_collection_reader_truncated_member_directory_keeps_later_indices():
    data = _write_ttc(_single_sfnt(), 150)
    reader = TTCollectionReader(BytesIO(data))
    target_offset = reader[74].offset
    reader.close()

    with TTCollectionReader(BytesIO(data[: target_offset + 8])) as reader:
        assert len(reader) == 150
        assert reader[73].ok
        assert isinstance(reader[74].error, TTCMemberError)
        assert reader[74].errorOffset == target_offset + 8
        assert all(not member.ok for member in reader.inventory()[74:])

        output = BytesIO()
        reader.exportFont(73, output)

    with TTFont(BytesIO(output.getvalue())) as font:
        assert font["maxp"].numGlyphs == 3


def test_strict_ttcollection_still_fails_on_bad_collection():
    data = (TTX_DATA_DIR / "TestTTC.ttc").read_bytes()

    with pytest.raises(TTLibError):
        TTCollection(BytesIO(data[:260]), lazy=True)


@pytest.mark.parametrize(
    "with_dsig, expected_version, expected_header_size",
    [(False, TTC_V1_1, 24), (True, TTC_V2_1, 36)],
)
def test_extended_ttc_roundtrip(
    lazy, with_dsig, expected_version, expected_header_size
):
    ttc_path = TTX_DATA_DIR / "TestTTC.ttc"
    with TTCollection(ttc_path, lazy=False) as source:
        legacy = source.fonts[0]
        extended = source.fonts[1]
        legacy["head"].fontRevision = 1.25
        extended["head"].fontRevision = 2.5

        collection = TTCollection()
        collection.legacyFonts = [legacy]
        collection.fonts = [extended]
        if with_dsig:
            collection.dsig = table_D_S_I_G_("DSIG")
            collection.dsig.ulVersion = 1
            collection.dsig.usNumSigs = 0
            collection.dsig.usFlag = 0
            collection.dsig.signatureRecords = []

        buf = BytesIO()
        collection.save(buf)
        data = buf.getvalue()

    header = readTTCHeader(BytesIO(data))
    assert header.Version == expected_version
    assert header.numFonts == 1
    assert header.numFonts2 == 1
    assert header.offsetTable[0] == expected_header_size
    assert header.offsetTable2[0] > header.offsetTable[0]

    with TTCollection(BytesIO(data), lazy=lazy) as collection:
        assert len(collection.fonts) == 1
        assert len(collection.legacyFonts) == 1
        assert collection.fonts[0]["head"].fontRevision == 2.5
        assert collection.legacyFonts[0]["head"].fontRevision == 1.25
        assert (getattr(collection, "dsig", None) is not None) == with_dsig

    with TTFont(BytesIO(data), fontNumber=0, lazy=lazy) as font:
        assert font["head"].fontRevision == 2.5


def test_save_ttc_v2_dsig(lazy):
    # save() should write a V2 TTC if there's a TTCollection.dsig
    ttc_path = TTX_DATA_DIR / "TestTTC.ttc"
    ttc = TTCollection(ttc_path, lazy=lazy)
    ttc.dsig = table_D_S_I_G_("DSIG")

    # Make a minimal valid DSIG with no signature records
    ttc.dsig.ulVersion = 1
    ttc.dsig.usNumSigs = 0
    ttc.dsig.usFlag = 0
    ttc.dsig.signatureRecords = []

    buf = BytesIO()
    ttc.save(buf)
    ttc.close()
    buf.seek(0)
    data = buf.read(32)
    assert data == deHexStr(
        "74 74 63 66"  # ttfc
        "00 02 00 00"  # ttc version 2
        "00 00 00 02"  # number of fonts
        "00 00 00 20"  # font 0 offset
        "00 00 09 40"  # font 1 offset
        "44 53 49 47"  # ulDsigTag
        "00 00 00 08"  # ulDsigLength
        "00 00 0A 3C"  # ulDsigOffset
    )

    # Last 8 bytes of the file should contain the DSIG table
    buf.seek(-8, 2)
    data = buf.read(8)
    assert data == deHexStr(
        "00 00 00 01"  # DSIG table version
        "00 00 00 00"  # numSignatures, flags
    )

    # Read the collection again and check for DSIG
    buf.seek(0)
    with TTCollection(buf, lazy=lazy) as collection:
        assert len(collection) == 2
        assert collection[0]["maxp"].numGlyphs == 6
        assert collection[1]["maxp"].numGlyphs == 6
        assert isinstance(collection.dsig, table_D_S_I_G_)
        collection.dsig.decompile(collection.dsig.data, None)
        assert collection.dsig.ulVersion == 1
        assert collection.dsig.usNumSigs == 0
        assert collection.dsig.usFlag == 0


def test_save_ttc_v2_dsig_none(lazy):
    # save() should write a V2 TTC if there's a TTCollection.dsig == None
    ttc_path = TTX_DATA_DIR / "TestTTC.ttc"
    ttc = TTCollection(ttc_path, lazy=lazy)
    ttc.dsig = None

    buf = BytesIO()
    ttc.save(buf)
    ttc.close()
    buf.seek(0)
    data = buf.read(32)
    assert data == deHexStr(
        "74 74 63 66"  # ttfc
        "00 02 00 00"  # ttc version 2
        "00 00 00 02"  # number of fonts
        "00 00 00 20"  # font 0 offset
        "00 00 09 40"  # font 1 offset
        "00 00 00 00"  # ulDsigTag
        "00 00 00 00"  # ulDsigLength
        "00 00 00 00"  # ulDsigOffset
    )

    # Last 8 bytes of the file should be identical to the original
    buf.seek(-8, 2)
    data = buf.read(8)
    assert data == deHexStr("00 00 04 88 00 00 00 01")

    # Read the collection again and check for DSIG
    buf.seek(0)
    with TTCollection(buf, lazy=lazy) as collection:
        assert len(collection) == 2
        assert collection[0]["maxp"].numGlyphs == 6
        assert collection[1]["maxp"].numGlyphs == 6
        assert hasattr(collection, "dsig")
        assert collection.dsig is None


def test_save_ttc_v2_dsig_invalid(lazy):
    # save() should raise if there's a TTCollection.dsig that can't be compiled
    ttc_path = TTX_DATA_DIR / "TestTTC.ttc"
    ttc = TTCollection(ttc_path, lazy=lazy)
    ttc.dsig = table_D_S_I_G_("DSIG")

    # The required fields in the DSIG are not set, so compilation will fail
    with pytest.raises(KeyError):
        buf = BytesIO()
        ttc.save(buf)


def test_roundtrip_ttc_dsig(lazy):
    # The DSIG should persist when not explicitly decompiling it
    ttc_path = TTX_DATA_DIR / "TestTTCv2.ttc"
    with TTCollection(ttc_path, lazy=lazy) as collection:
        assert len(collection) == 2
        assert collection[0]["maxp"].numGlyphs == 6
        assert collection[1]["maxp"].numGlyphs == 6
        assert hasattr(collection, "dsig")
        buf = BytesIO()
        collection.save(buf)
    buf.seek(0)
    data = buf.read(32)
    assert data == deHexStr(
        "74 74 63 66"  # ttfc
        "00 02 00 00"  # ttc version 2
        "00 00 00 02"  # number of fonts
        "00 00 00 20"  # font 0 offset
        "00 00 09 3C"  # font 1 offset
        "44 53 49 47"  # ulDsigTag
        "00 00 00 08"  # ulDsigLength
        "00 00 0A 38"  # ulDsigOffset
    )

    # Last 8 bytes of the file should contain the DSIG table
    buf.seek(-8, 2)
    data = buf.read(8)
    assert data == deHexStr(
        "00 00 00 01"  # DSIG table version
        "00 00 00 00"  # numSignatures, flags
    )


def test_save_ttc_deterministic_across_clock_tick(monkeypatch):
    # With recalcTimestamp on (the default), each font restamps its 'head' from
    # timestampNow(); save() must pin a single timestamp across the collection so
    # the 'head' tables stay byte-identical and shared. Otherwise a wall-clock
    # tick between the two fonts' head.compile() calls gives them different
    # 'modified' values, defeating table sharing and adding a whole head table
    # (a non-deterministic, flaky file size). See
    # https://github.com/fonttools/fonttools/issues/4110
    import fontTools.ttLib.tables._h_e_a_d as head_mod

    ttc_path = TTX_DATA_DIR / "TestTTCv2.ttc"

    def save_bytes(clock):
        monkeypatch.setattr(head_mod, "timestampNow", clock)
        ttc = TTCollection(ttc_path, lazy=False)
        buf = BytesIO()
        ttc.save(buf)
        ttc.close()
        return buf.getvalue()

    steady = save_bytes(lambda: 1000)  # clock never advances
    ticks = count(1)
    ticking = save_bytes(lambda: next(ticks) * 86400)  # advances on every call

    # A clock tick must not change the output: the shared 'head' is written once.
    assert len(ticking) == len(steady)
    with TTCollection(BytesIO(ticking), lazy=False) as ttc:
        assert ttc[0]["head"].modified == ttc[1]["head"].modified


def test_roundtrip_ttc_dsig_decompile(lazy):
    # The DSIG should persist when decompiling it
    ttc_path = TTX_DATA_DIR / "TestTTCv2.ttc"
    with TTCollection(ttc_path, lazy=lazy) as collection:
        assert len(collection) == 2
        assert collection[0]["maxp"].numGlyphs == 6
        assert collection[1]["maxp"].numGlyphs == 6
        assert hasattr(collection, "dsig")
        collection.dsig.decompile(collection.dsig.data, None)
        buf = BytesIO()
        collection.save(buf)
    buf.seek(0)
    data = buf.read(32)
    assert data == deHexStr(
        "74 74 63 66"  # ttfc
        "00 02 00 00"  # ttc version 2
        "00 00 00 02"  # number of fonts
        "00 00 00 20"  # font 0 offset
        "00 00 09 3C"  # font 1 offset
        "44 53 49 47"  # ulDsigTag
        "00 00 00 08"  # ulDsigLength
        "00 00 0A 38"  # ulDsigOffset
    )

    # Last 8 bytes of the file should contain the DSIG table
    buf.seek(-8, 2)
    data = buf.read(8)
    assert data == deHexStr(
        "00 00 00 01"  # DSIG table version
        "00 00 00 00"  # numSignatures, flags
    )
