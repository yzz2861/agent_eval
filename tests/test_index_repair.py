import hashlib
import io
import struct

import pytest

import shapefile


def _write_points(path, n=800):
    with shapefile.Writer(path) as writer:
        writer.field("id", "N", 10)
        for i in range(n):
            writer.point(i, i * 2)
            writer.record(i)


def _duplicate_shx_entry(path, index):
    """Make shx entry ``index`` byte-for-byte identical to its predecessor."""
    shx_path = path.with_suffix(".shx")
    raw = bytearray(shx_path.read_bytes())
    previous_start = 100 + (index - 1) * 8
    entry_start = 100 + index * 8
    raw[entry_start : entry_start + 8] = raw[previous_start : previous_start + 8]
    shx_path.write_bytes(raw)


def _hash_triplet(path):
    return {
        ext: hashlib.sha256(path.with_suffix(ext).read_bytes()).hexdigest()
        for ext in (".shp", ".shx", ".dbf")
    }


class _CountingStream(io.RawIOBase):
    def __init__(self, stream):
        self._stream = stream
        self.bytes_read = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def seek(self, offset, whence=0):
        return self._stream.seek(offset, whence)

    def tell(self):
        return self._stream.tell()

    def read(self, size=-1):
        data = self._stream.read(size)
        self.bytes_read += len(data)
        return data


def test_duplicate_shx_offset_repairs_by_original_index(tmp_path):
    path = tmp_path / "points"
    _write_points(path)
    _duplicate_shx_entry(path, 400)
    original_hashes = _hash_triplet(path)

    with shapefile.Reader(path) as reader:
        with pytest.raises(shapefile.CorruptShxShapeRecord):
            reader.shape(400)

    with shapefile.Reader(path, repair=True) as reader:
        assert len(reader) == 800
        assert reader.index_repaired
        assert reader.bad_regions == []
        for i in (399, 400, 401):
            shape = reader.shape(i)
            assert shape.oid == i
            assert shape.points == [(float(i), float(i * 2))]
            record = reader.record(i)
            assert record.oid == i
            assert record[0] == i
            assert reader.shapeRecord(i).record[0] == i
        assert len(reader.shapeRecords()) == 800

    assert _hash_triplet(path) == original_hashes


def test_validation_then_explicit_repair(tmp_path):
    path = tmp_path / "points"
    _write_points(path, n=20)
    _duplicate_shx_entry(path, 10)

    with shapefile.Reader(path) as reader:
        assert reader.validate_index() is False
        result = reader.repair_index()
        assert result.repaired
        assert reader.shape(10).points == [(10.0, 20.0)]
        assert reader.record(10)[0] == 10


def test_unverifiable_shp_region_is_reported_and_keeps_record_pairing(tmp_path):
    path = tmp_path / "points"
    _write_points(path, n=10)
    _duplicate_shx_entry(path, 4)

    shp_path = path.with_suffix(".shp")
    raw = bytearray(shp_path.read_bytes())
    # Offset of original record 6, read it before corrupting the shx.
    shx = path.with_suffix(".shx").read_bytes()
    offset_6 = 2 * struct.unpack(">i", shx[100 + 6 * 8 : 104 + 6 * 8])[0]
    raw[offset_6 + 4 : offset_6 + 8] = struct.pack(">i", 0)
    shp_path.write_bytes(raw)

    with shapefile.Reader(path, repair=True) as reader:
        assert reader.bad_regions == [shapefile.BadRegion(6, 9)]
        assert reader.shape(5) is not None
        for i in range(6, 10):
            assert reader.shape(i) is None
        records = reader.shapeRecords()
        assert len(records) == 10
        for i in range(6, 10):
            assert records[i].shape is None
            assert records[i].record[0] == i


def test_adjacent_random_reads_scan_less_than_1_2_times_file_size(tmp_path):
    path = tmp_path / "points"
    _write_points(path)
    _duplicate_shx_entry(path, 400)
    file_size = path.with_suffix(".shp").stat().st_size

    shp = _CountingStream(path.with_suffix(".shp").open("rb"))
    shx = path.with_suffix(".shx").open("rb")
    dbf = path.with_suffix(".dbf").open("rb")
    with shapefile.Reader(shp=shp, shx=shx, dbf=dbf, repair=True) as reader:
        for i in range(380, 420):
            reader.shape(i)
        assert shp.bytes_read <= 1.2 * file_size
