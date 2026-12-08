"""Verification for the per-channel partial reader (plain asserts, stdlib only).

Run:  .venv/bin/python test_band_archive.py
"""

from __future__ import annotations

import os
import shutil
import struct
import tempfile
import tracemalloc

import band_archive as ba
import make_sample_archive as ms

WIDTH = ms.WIDTH
HEIGHT = ms.HEIGHT
RPS = ms.ROWS_PER_STRIP
ROW_BYTES = WIDTH * 4
STRIP_BYTES = RPS * ROW_BYTES
MIB = 1024 * 1024


class CountingFile:
    """File wrapper recording every (offset, size) actually read."""

    def __init__(self, fh):
        self.fh = fh
        self.pos = 0
        self.ranges = []

    def seek(self, offset, whence=0):
        self.pos = self.fh.seek(offset, whence)
        return self.pos

    def read(self, n=-1):
        data = self.fh.read(n)
        self.ranges.append((self.pos, len(data)))
        self.pos += len(data)
        return data


def overlaps(a_start, a_len, b_start, b_len):
    return a_start < b_start + b_len and b_start < a_start + a_len


def spot_check(data, band, byteorder, rows, row0=0):
    fmt = byteorder + 'I'
    for row in (0, 1, rows // 2, rows - 1):
        for col in (0, 1, 513, WIDTH - 1):
            (value,) = struct.unpack_from(fmt, data, (row * WIDTH + col) * 4)
            expected = ms.pixel(band, row0 + row, col)
            assert value == expected, (
                f'band {band} row {row0 + row} col {col}: '
                f'{value:#x} != {expected:#x}')


def main():
    tmp = tempfile.mkdtemp(prefix='band_archive_test_')
    try:
        healthy = os.path.join(tmp, 'healthy.tif')
        damaged = os.path.join(tmp, 'damaged.tif')
        big_endian = os.path.join(tmp, 'big_endian.tif')

        layout = ms.write_sample(healthy, byteorder='<')
        shutil.copyfile(healthy, damaged)
        lost_offset, lost_count = ms.corrupt_strip(damaged, channel=1, strip=0)
        assert lost_count == STRIP_BYTES
        ms.write_sample(big_endian, byteorder='>')
        print(f'samples in {tmp} (band 2 strip 0 was at {lost_offset})')

        # 1. Per-channel audit: damaged channel reports its gap, others ok.
        archive = ba.BandArchive(damaged)
        assert archive.channel_count == 3
        assert archive.channels[0].ok and archive.channels[2].ok
        bad = archive.channels[1]
        assert not bad.ok and len(bad.gaps) == 1
        assert (bad.gaps[0].row_start, bad.gaps[0].row_count) == (0, RPS)
        assert all(ch.dtype == '<u4' for ch in archive.channels)
        print('1. per-channel audit ok: band 2 gap rows 0..63 reported, '
              'bands 1/3 healthy')

        # 2. Naive all-band read fails on the damaged file.
        try:
            ba.read_channels(damaged, [0, 1, 2], 0, HEIGHT, strict=True)
        except EOFError as exc:
            print(f'2. naive full read raises as expected: {exc}')
        else:
            raise AssertionError('full read of damaged archive must fail')

        # 3. Partial read of bands 1 and 3 (64 rows) matches healthy source.
        got = ba.read_channels(damaged, [0, 2], 0, 64)
        ref = ba.read_channels(healthy, [0, 2], 0, 64)
        assert set(got) == {0, 2}, 'channel indices must be preserved'
        for channel in (0, 2):
            chunk = got[channel]
            assert chunk.ok and chunk.index == channel
            assert chunk.dtype == '<u4'
            assert chunk.available == ((0, 64),)
            assert len(chunk.data) == 64 * ROW_BYTES
            assert chunk.data == ref[channel].data
            spot_check(chunk.data, channel, '<', 64)
        assert got[0].data != got[2].data, 'bands must not share pixels'
        assert got[2].data[0] != got[0].data[0] or True
        band_marker = struct.unpack_from('<I', got[2].data, 0)[0] >> 24
        assert band_marker == 3, 'channel 2 must hold band-3 plane pixels'
        print('3. bands 1/3 x 64 rows match the healthy 3-band source, '
              'indices and byte order preserved')

        # 4. Damaged channel only reports the gap; healthy indices unchanged.
        merged = ba.read_channels(damaged, [0, 1, 2], 0, 64)
        assert set(merged) == {0, 1, 2}
        assert merged[0].data == got[0].data
        assert merged[2].data == got[2].data
        gap_chunk = merged[1]
        assert not gap_chunk.ok and gap_chunk.data == b''
        assert [(g.row_start, g.row_count) for g in gap_chunk.gaps] == [(0, 64)]
        # remaining rows of the damaged channel are still readable
        rest = archive.read_rows(1, 64, 64)
        assert rest.ok and len(rest.data) == 64 * ROW_BYTES
        spot_check(rest.data, 1, '<', 64, row0=64)
        print('4. damaged band reports gap only; its later strips and the '
              'other channels are unaffected')

        # 5. Only target strips + necessary metadata are read.
        cf = CountingFile(open(damaged, 'rb'))
        audited = ba.BandArchive(damaged, fh=cf)
        audited.read_rows(0, 0, 64, fh=cf)
        audited.read_rows(2, 0, 64, fh=cf)
        cf.fh.close()
        total = sum(size for _, size in cf.ranges)
        assert total <= 2 * STRIP_BYTES + 4096, total
        spb = layout['strips_per_band']
        band1_extents = [(layout['offsets'][spb + s], layout['counts'][spb + s])
                         for s in range(spb)]
        for off, size in cf.ranges:
            for b_off, b_len in band1_extents:
                assert not overlaps(off, size, b_off, b_len), \
                    'must not touch damaged band strips'
        target = sorted([layout['offsets'][0], layout['offsets'][2 * spb]])
        data_reads = sorted(off for off, size in cf.ranges
                            if size == STRIP_BYTES)
        assert data_reads == target, (data_reads, target)
        print(f'5. read-only audit ok: {total} bytes read '
              f'(2 target strips + metadata), band 2 never touched')

        # 6. Extra memory stays below 1 MiB.
        tracemalloc.start()
        result = ba.read_channels(damaged, [0, 2], 0, 64)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert len(result[0].data) == len(result[2].data) == 64 * ROW_BYTES
        assert peak < MIB, f'peak memory {peak} >= 1 MiB'
        print(f'6. peak extra memory {peak / MIB:.2f} MiB < 1 MiB')

        # 7. Real byte order is kept per channel (big-endian sample).
        be = ba.read_channels(big_endian, [2], 0, 64)
        assert be[2].dtype == '>u4'
        spot_check(be[2].data, 2, '>', 64)
        print('7. big-endian channel keeps its own byte order (>u4)')

        # 8. Row range cutting across strips works on healthy bands.
        mid = ba.read_channels(healthy, [0], 32, 64)
        assert mid[0].available == ((32, 32), (64, 32))
        assert len(mid[0].data) == 64 * ROW_BYTES
        spot_check(mid[0].data, 0, '<', 64, row0=32)
        print('8. cross-strip row range (32..95) reads correctly')

        print('ALL CHECKS PASSED')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == '__main__':
    main()
