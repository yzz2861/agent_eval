import gc
import struct

try:
    import tracemalloc
except ImportError:  # Python 2.7
    tracemalloc = None

import pytest

from dbfread import DBF, INCOMPLETE, scan_dbf


PHYS_LENGTH = 4
NAME_LENGTH = 12
FIELD_LENGTHS = [PHYS_LENGTH, NAME_LENGTH]
RECORD_LENGTH = 1 + sum(FIELD_LENGTHS)
HEADER_LENGTH = 32 + 32 * len(FIELD_LENGTHS) + 1
TAIL_PADDING = 5


def field_descriptor(name, length):
    return struct.pack(
        '<11scLBBHBBBB7sB',
        name.encode('ascii').ljust(11, b'\0'),
        b'C',
        0,
        length,
        0,
        0,
        0, 0, 0, 0,
        b'\0' * 7,
        0)


def header(num_records, header_length, record_length):
    return struct.pack(
        '<BBBBLHHHBBLLLBBH',
        0x03, 26, 12, 12,
        num_records,
        header_length,
        record_length,
        0, 0, 0, 0, 0, 0, 0, 0, 0)


def record_bytes(number, name, deleted=False):
    marker = b'*' if deleted else b' '
    physical = ('%04d' % number).encode('ascii').ljust(PHYS_LENGTH, b' ')
    value = name.encode('ascii').ljust(NAME_LENGTH, b' ')
    return marker + physical + value


def write_mixed_sample(path, padded):
    field_headers = b''.join([
        field_descriptor('PHYS', PHYS_LENGTH),
        field_descriptor('NAME', NAME_LENGTH),
    ])

    rows = [
        (1, 'alpha', False),
        (2, 'deleted', True),
        (3, 'gamma', False),
    ]

    with open(str(path), 'wb') as handle:
        handle.write(header(4, HEADER_LENGTH, RECORD_LENGTH))
        handle.write(field_headers)
        handle.write(b'\r')

        for number, name, deleted in rows:
            handle.write(record_bytes(number, name, deleted))
            if padded:
                handle.write(b'P' * TAIL_PADDING)

        # The fourth position has its marker and only the first half of
        # the 16 field bytes.
        complete_bad_record = record_bytes(4, 'half-bad')
        handle.write(b' ' + complete_bad_record[1:1 + RECORD_LENGTH - 1 - 8])


def expected_offsets(padded):
    stride = RECORD_LENGTH + (TAIL_PADDING if padded else 0)
    return [HEADER_LENGTH + index * stride for index in range(4)]


@pytest.mark.parametrize('padded,tail_padding', [
    (False, 0),
    (True, TAIL_PADDING),
])
def test_complete_rows_and_physical_numbers_match(tmp_path, padded,
                                                 tail_padding):
    path = tmp_path / ('padded.dbf' if padded else 'plain.dbf')
    write_mixed_sample(path, padded)

    table = DBF(str(path), ignorecase=False,
                tail_padding=tail_padding)
    scanner = table.scan()
    events = list(scanner)

    assert scanner.counts == {
        'active': 2,
        'deleted': 1,
        'incomplete': 1,
        'invalid_marker': 0,
    }
    assert scanner.total_positions == 4
    assert scanner.complete_count == 3

    complete_events = [event for event in events if event.complete]
    assert [(event.number, event.state, event.offset)
            for event in complete_events] == [
        (1, 'active', expected_offsets(padded)[0]),
        (2, 'deleted', expected_offsets(padded)[1]),
        (3, 'active', expected_offsets(padded)[2]),
    ]

    assert [event.data for event in complete_events] == [
        {'PHYS': '0001', 'NAME': 'alpha'},
        {'PHYS': '0002', 'NAME': 'deleted'},
        {'PHYS': '0003', 'NAME': 'gamma'},
    ]
    assert [event['PHYS'] for event in complete_events] == ['0001',
                                                           '0002', '0003']

    bad = events[-1]
    diagnostic = bad.diagnostic
    assert bad.state == INCOMPLETE
    assert bad.number == 4
    assert bad.offset == expected_offsets(padded)[3]
    assert diagnostic.code == INCOMPLETE
    assert diagnostic.record_number == 4
    assert diagnostic.physical_index == 3
    assert diagnostic.offset == expected_offsets(padded)[3]
    assert diagnostic.expected_length == RECORD_LENGTH
    assert diagnostic.received_length == 9
    assert diagnostic.missing_bytes == RECORD_LENGTH - 9
    assert diagnostic.message.startswith(
        'record ends before all formal')
    assert 'physical record 4' in diagnostic.message
    assert str(diagnostic.offset) in diagnostic.message
    assert table.diagnostics == [diagnostic]

    assert list(table.records) == [
        {'PHYS': '0001', 'NAME': 'alpha'},
        {'PHYS': '0003', 'NAME': 'gamma'},
    ]
    assert list(table.deleted) == [
        {'PHYS': '0002', 'NAME': 'deleted'},
    ]
    assert len(table) == 2
    assert len(table.deleted) == 1


def test_tail_padding_is_detected_without_explicit_value(tmp_path):
    path = tmp_path / 'auto_padded.dbf'
    write_mixed_sample(path, True)

    table = DBF(str(path), ignorecase=False)
    events = list(table.scan())

    assert table._detected_tail_padding == TAIL_PADDING
    assert [event.state for event in events] == [
        'active', 'deleted', 'active', INCOMPLETE,
    ]
    assert len(table) == 2
    assert len(table.deleted) == 1


@pytest.mark.parametrize('padded,tail_padding', [
    (False, 0),
    (True, TAIL_PADDING),
])
def test_header_count_27_matches_streamed_rows(tmp_path, padded,
                                              tail_padding):
    path = tmp_path / 'count27.dbf'
    field = field_descriptor('ID', 10)
    header_length = 32 + 32 + 1
    record_length = 11

    with open(str(path), 'wb') as handle:
        handle.write(header(27, header_length, record_length))
        handle.write(field)
        handle.write(b'\r')

        for number in range(1, 28):
            marker = b'*' if number == 2 else b' '
            handle.write(marker + ('R%09d' % number).encode('ascii'))
            if padded:
                handle.write(b'\0' * TAIL_PADDING)

        handle.write(b'\x1a')

    table = DBF(str(path), ignorecase=False,
                tail_padding=tail_padding)

    assert table.header.numrecords == 27
    assert len(table) == 26
    assert len(table.deleted) == 1
    assert [row['ID'] for row in table.records] == [
        'R%09d' % number for number in range(1, 28) if number != 2
    ]
    assert list(table.deleted) == [{'ID': 'R000000002'}]

    scanner = table.scan()
    events = list(scanner)
    assert len(events) == 27
    assert scanner.total_positions == 27
    assert scanner.active_count == 26
    assert scanner.deleted_count == 1


@pytest.mark.skipif(tracemalloc is None,
                    reason='tracemalloc is available on Python 3.4+')
def test_large_tail_stream_peak_is_below_96_kib(tmp_path):
    path = tmp_path / 'large_tail.dbf'
    record_positions = 8192
    field_length = 16
    header_length = 65
    record_length = 1 + field_length

    with open(str(path), 'wb') as handle:
        handle.write(header(record_positions, header_length,
                            record_length))
        handle.write(field_descriptor('ID', field_length))
        handle.write(b'\r')

        for number in range(1, record_positions):
            identifier = ('%016d' % number).encode('ascii')
            handle.write(b' ' + identifier)
            handle.write(b'\0' * TAIL_PADDING)

        last_identifier = ('%016d' % record_positions).encode('ascii')
        handle.write(b' ' + last_identifier[:field_length // 2])

    gc.collect()
    tracemalloc.start(25)
    try:
        scanner = scan_dbf(str(path), tail_padding=TAIL_PADDING,
                           ignorecase=False)
        delivered = 0

        for event in scanner:
            delivered += 1
            if event.complete:
                assert event.number == delivered
                assert event['ID'] == '%016d' % event.number
            else:
                assert event.number == record_positions
                assert event.state == INCOMPLETE

        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert delivered == record_positions
    assert scanner.active_count == record_positions - 1
    assert scanner.incomplete_count == 1
    assert peak <= 96 * 1024, 'peak Python heap was {} bytes'.format(peak)
