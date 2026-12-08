"""Build a 3-band planar-separated TIFF sample, and damage helpers.

The sample mimics the remote-sensing archive: one classic TIFF, three
colour planes stored separately (PlanarConfiguration = 2), 4 MiB of
raw uint32 pixels per band (1024 x 1024), 64 rows per strip.

Pixel values depend on band, row and column::

    value = ((band + 1) << 24) | (row * width + col)

so copying pixels across bands can never produce the correct output.
"""

from __future__ import annotations

import array
import os
import struct
import sys

WIDTH = 1024
HEIGHT = 1024
ROWS_PER_STRIP = 64
BANDS = 3
BITS = 32
BAND_BYTES = WIDTH * HEIGHT * (BITS // 8)  # 4 MiB per band

assert BAND_BYTES == 4 * 1024 * 1024


def pixel(band, row, col, width=WIDTH):
    """Expected uint32 value at (row, col) of one band."""
    return ((band + 1) << 24) | (row * width + col)


def _strip_bytes(band, row0, row1, byteorder, width=WIDTH):
    want_little = byteorder == '<'
    rows = []
    for row in range(row0, row1):
        base = ((band + 1) << 24) | (row * width)
        values = array.array('I', (base | col for col in range(width)))
        if want_little != (sys.byteorder == 'little'):
            values.byteswap()
        rows.append(values.tobytes())
    return b''.join(rows)


def write_sample(path, byteorder='<', width=WIDTH, height=HEIGHT,
                 rows_per_strip=ROWS_PER_STRIP, bands=BANDS):
    """Write a healthy 3-band planar-separated TIFF. Returns layout dict."""
    if height % rows_per_strip:
        raise ValueError('height must be a multiple of rows_per_strip')
    bo = byteorder
    strips_per_band = height // rows_per_strip
    strip_count = bands * strips_per_band
    row_bytes = width * (BITS // 8)
    strip_bytes = rows_per_strip * row_bytes

    n_entries = 11
    ifd_size = 2 + n_entries * 12 + 4
    p_bits = 8 + ifd_size
    p_sfmt = p_bits + 6
    p_offsets = p_sfmt + 6
    p_counts = p_offsets + strip_count * 4
    data_start = p_counts + strip_count * 4

    offsets = [data_start + i * strip_bytes for i in range(strip_count)]
    counts = [strip_bytes] * strip_count

    entries = [
        (256, 4, 1, width),                 # ImageWidth
        (257, 4, 1, height),                # ImageLength
        (258, 3, 3, p_bits),                # BitsPerSample -> array
        (259, 3, 1, 1),                     # Compression = none
        (262, 3, 1, 2),                     # PhotometricInterpretation = RGB
        (273, 4, strip_count, p_offsets),   # StripOffsets -> array
        (277, 3, 1, bands),                 # SamplesPerPixel
        (278, 4, 1, rows_per_strip),        # RowsPerStrip
        (279, 4, strip_count, p_counts),    # StripByteCounts -> array
        (284, 3, 1, 2),                     # PlanarConfiguration = separate
        (339, 3, 3, p_sfmt),                # SampleFormat -> array (uint)
    ]
    entries.sort()

    header = (b'II' if bo == '<' else b'MM') + struct.pack(bo + 'HI', 42, 8)
    ifd = struct.pack(bo + 'H', len(entries))
    for tag, type_id, count, value in entries:
        if type_id == 3 and count == 1:
            # inline SHORT: left-justified in the 4-byte value field
            packed = struct.pack(bo + 'H', value) + b'\x00\x00'
        else:
            packed = struct.pack(bo + 'I', value)
        ifd += struct.pack(bo + 'HHI', tag, type_id, count) + packed
    ifd += struct.pack(bo + 'I', 0)  # no further IFD
    arrays = struct.pack(bo + '3H', BITS, BITS, BITS)
    arrays += struct.pack(bo + '3H', 1, 1, 1)
    arrays += struct.pack(bo + f'{strip_count}I', *offsets)
    arrays += struct.pack(bo + f'{strip_count}I', *counts)

    with open(path, 'wb') as fh:
        fh.write(header)
        fh.write(ifd)
        fh.write(arrays)
        for band in range(bands):
            for strip in range(strips_per_band):
                fh.write(_strip_bytes(band, strip * rows_per_strip,
                                      (strip + 1) * rows_per_strip, bo,
                                      width))
    return {
        'byteorder': bo,
        'width': width,
        'height': height,
        'rows_per_strip': rows_per_strip,
        'bands': bands,
        'strips_per_band': strips_per_band,
        'offsets': offsets,
        'counts': counts,
        'offsets_table_pos': p_offsets,
    }


def corrupt_strip(path, channel, strip=0, bad_offset=0):
    """Simulate a missing segment: wipe one strip's offset in the IFD table.

    Returns the (offset, byte_count) the strip had before corruption.
    """
    with open(path, 'r+b') as fh:
        header = fh.read(8)
        bo = '<' if header[:2] == b'II' else '>'
        _, ifd_offset = struct.unpack(bo + 'HI', header[2:])
        fh.seek(ifd_offset)
        (n_entries,) = struct.unpack(bo + 'H', fh.read(2))
        entries = {}
        for _ in range(n_entries):
            raw = fh.read(12)
            tag, type_id, count, value = struct.unpack(bo + 'HHII', raw)
            entries[tag] = (type_id, count, value)
        height = entries[257][2]
        rps = entries[278][2]
        strips_per_band = -(-height // rps)
        _, count, table_pos = entries[273]
        _, _, counts_pos = entries[279]
        index = channel * strips_per_band + strip
        if index >= count:
            raise ValueError(f'strip index {index} outside table ({count})')
        fh.seek(table_pos + index * 4)
        (old_offset,) = struct.unpack(bo + 'I', fh.read(4))
        fh.seek(counts_pos + index * 4)
        (byte_count,) = struct.unpack(bo + 'I', fh.read(4))
        fh.seek(table_pos + index * 4)
        fh.write(struct.pack(bo + 'I', bad_offset))
    return old_offset, byte_count


if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else 'sample_3band.tif'
    bo = '>' if '--big-endian' in sys.argv else '<'
    layout = write_sample(out, byteorder=bo)
    size = os.path.getsize(out)
    print(f'wrote {out}: {size} bytes, {layout["bands"]} bands x '
          f'{layout["strips_per_band"]} strips, byteorder={bo!r}')
    if '--corrupt' in sys.argv:
        old = corrupt_strip(out, channel=1, strip=0)
        print(f'corrupted band 2 strip 0 (was offset={old[0]}, '
              f'bytes={old[1]})')
