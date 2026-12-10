"""Generate a BIFF8 workbook whose SST is split inside surrogate pairs."""
import struct

import xlwt
from xlwt.CompoundDoc import XlsDoc

from xlrd.book import unpack_SST_table


def _records(data):
    records = []
    pos = 0
    while pos + 4 <= len(data):
        rc, nbytes = struct.unpack_from('<HH', data, pos)
        end = pos + 4 + nbytes
        records.append((rc, data[pos + 4:end]))
        pos = end
    return records


def _string_parts(string):
    try:
        raw = string.encode('latin_1')
        return raw, 0, len(raw)
    except UnicodeEncodeError:
        raw = string.encode('utf-16_le')
        return raw, 1, len(raw) // 2


def _split_sst(strings, cuts):
    parts = [struct.pack('<ii', len(strings), len(strings))]
    ranges = []
    pos = 8
    for string in strings:
        raw, flags, nchars = _string_parts(string)
        header = struct.pack('<HB', nchars, flags)
        start = pos + len(header)
        end = start + len(raw)
        ranges.append((start, end, flags))
        parts.append(header)
        parts.append(raw)
        pos = end

    stream = b''.join(parts)
    pieces = []
    previous = 0
    prefix = b''
    for cut in sorted(set(c for c in cuts if 8 < c < len(stream))):
        pieces.append(prefix + stream[previous:cut])
        options = None
        for start, end, flags in ranges:
            if start <= cut < end:
                options = flags
                break
        prefix = bytes((options,)) if options is not None else b''
        previous = cut
    pieces.append(prefix + stream[previous:])
    return pieces


def generate_split_sst_workbook(path, short_count=10000, split_count=8):
    workbook = xlwt.Workbook()
    sheet = workbook.add_sheet('labels')
    cells = []
    for i in range(short_count):
        value = 'L%05d' % i
        rowx, colx = divmod(i, 10)
        sheet.write(rowx, colx, value)
        cells.append((rowx, colx, value))
    for i in range(split_count):
        value = u'\u8d27\u4f4d%02d\U0001F600\u5c3e' % i
        sheet.write(i, 10, value)
        cells.append((i, 10, value))

    records = _records(workbook.get_biff_data())
    sst_index = next(i for i, record in enumerate(records)
                     if record[0] == 0xFC)
    end_index = sst_index + 1
    while end_index < len(records) and records[end_index][0] == 0x3C:
        end_index += 1

    payloads = [records[sst_index][1]]
    payloads.extend(record[1] for record in records[sst_index + 1:end_index])
    nstrings = struct.unpack('<i', payloads[0][4:8])[0]
    strings, _unused_runs = unpack_SST_table(payloads, nstrings)

    offsets = []
    atom_starts = []
    pos = 8
    for string in strings:
        raw, flags, nchars = _string_parts(string)
        atom_starts.append(pos)
        offsets.append((pos + 3, raw, flags))
        pos += 3 + len(raw)

    cuts = []
    next_cut = 7008
    for start in atom_starts:
        if start >= next_cut:
            cuts.append(start)
            next_cut = start + 7008
    for start, raw, flags in offsets:
        if flags and b'\x3d\xd8' in raw:
            high = start + raw.find(b'\x3d\xd8')
            cuts.append(high + 2)
    pieces = _split_sst(strings, cuts)

    replacement = []
    replacement.append(struct.pack('<HH', 0xFC, len(pieces[0])) + pieces[0])
    for piece in pieces[1:]:
        replacement.append(struct.pack('<HH', 0x3C, len(piece)) + piece)
    replacement = b''.join(replacement)
    old_size = sum(4 + len(record[1])
                   for record in records[sst_index:end_index])
    delta = len(replacement) - old_size

    stream = []
    for index, (rc, payload) in enumerate(records):
        if index == sst_index:
            stream.append(replacement)
            continue
        if sst_index < index < end_index:
            continue
        if rc == 0x85:
            sheet_offset = struct.unpack('<i', payload[:4])[0]
            payload = struct.pack('<i', sheet_offset + delta) + payload[4:]
        stream.append(struct.pack('<HH', rc, len(payload)) + payload)

    XlsDoc().save(path, b''.join(stream))
    return cells
