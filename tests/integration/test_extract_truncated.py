import os
import sys
import tracemalloc

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

import pycdlib


def _make_truncated_iso(tmpdir):
    big_source = tmpdir.join('big-source')
    with open(str(big_source), 'wb') as outfp:
        for unused in range(4):
            outfp.write(b'A' * (1024 * 1024))

    data_source = tmpdir.join('data-source')
    with open(str(data_source), 'wb') as outfp:
        outfp.write(b'B' * (128 * 1024))

    iso_path = tmpdir.join('truncated.iso')
    iso = pycdlib.PyCdlib()
    iso.new(joliet=3)
    iso.add_file(str(big_source), '/BIG.;1', joliet_path='/big.bin')
    iso.add_file(str(data_source), '/DATA.BIN;1', joliet_path='/DATA.BIN')
    iso.write(str(iso_path))
    iso.close()

    full_size = os.path.getsize(str(iso_path))
    with open(str(iso_path), 'r+b') as outfp:
        outfp.truncate(full_size - 123)
    return iso_path


def test_extract_truncated_member_keeps_target_and_reports_sizes(tmpdir):
    iso_path = _make_truncated_iso(tmpdir)
    target = tmpdir.join('DATA.BIN')
    target.write_binary(b'already reviewed\n')

    iso = pycdlib.PyCdlib()
    iso.open(str(iso_path))

    iso_record = iso.get_record(iso_path='/DATA.BIN;1')
    joliet_record = iso.get_record(joliet_path='/DATA.BIN')
    assert iso_record.data_length == 131072
    assert joliet_record.data_length == 131072
    assert iso_record.inode is joliet_record.inode

    with pytest.raises(pycdlib.pycdlibexception.PyCdlibInvalidISO) as excinfo:
        iso.get_file_from_iso(str(target), iso_path='/DATA.BIN;1')

    message = str(excinfo.value)
    assert 'DATA.BIN' in message
    assert '131072' in message
    assert '130949' in message
    assert target.read_binary() == b'already reviewed\n'
    assert not [name for name in os.listdir(str(tmpdir))
                if name.startswith('.pycdlib-')]

    iso_out = tmpdir.join('big-iso.bin')
    joliet_out = tmpdir.join('big-joliet.bin')
    tracemalloc.start()
    try:
        iso.get_file_from_iso(str(iso_out), iso_path='/BIG.;1')
        iso.get_file_from_iso(str(joliet_out), joliet_path='/big.bin')
        unused_current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak <= 1024 * 1024
    assert os.path.getsize(str(iso_out)) == 4 * 1024 * 1024
    assert os.path.getsize(str(joliet_out)) == 4 * 1024 * 1024
    with open(str(iso_out), 'rb') as outfp:
        assert outfp.read(16) == b'A' * 16
    with open(str(joliet_out), 'rb') as outfp:
        assert outfp.read(16) == b'A' * 16

    iso.close()
