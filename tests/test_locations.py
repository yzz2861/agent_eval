import io

import pytest

import ijson
from ijson import utils
from ijson.backends import python
from tests.support.async_ import get_all as get_all_async


LOCATION_JSON = b'{\n  "emoji": "\xf0\x9f\x98\x80",\n  "escaped": "line\\nnext"\n}'


def _event(events, event_name, value):
    return next(
        event for event in events
        if event[0] == event_name and event[1] == value
    )


def _raw_bytes(document, location):
    return document[location.start_byte:location.end_byte]


def json_lexeme_matches_event(event_name, value, raw):
    if event_name == 'start_map':
        return raw == b'{'
    if event_name == 'end_map':
        return raw == b'}'
    if event_name == 'map_key':
        return raw == b'"' + value.encode('utf-8') + b'"'
    if event_name == 'string':
        return raw[0:1] == raw[-1:] == b'"'
    return raw == str(value).encode('utf-8')


def test_locations_cover_keys_values_and_end_markers():
    events = list(python.locations(io.BytesIO(LOCATION_JSON)))
    assert all(len(event) == 3 for event in events)

    for event_name, value, location in events:
        assert isinstance(location, python.Location)
        assert location.end_byte > location.start_byte
        assert json_lexeme_matches_event(
            event_name, value, _raw_bytes(LOCATION_JSON, location)
        )


def test_array_end_and_escaped_object_key_have_locations():
    document = b'{"line\\nbreak": [true]}'
    events = list(python.locations(io.BytesIO(document)))
    _, _, key_location = _event(events, 'map_key', 'line\nbreak')
    _, _, end_array_location = _event(events, 'end_array', None)

    assert document[key_location.start_byte:key_location.end_byte] == (
        b'"line\\nbreak"'
    )
    assert document[
        end_array_location.start_byte:end_array_location.end_byte
    ] == b']'


def test_utf8_locations_count_bytes_and_unicode_columns():
    events = list(python.locations(io.BytesIO(LOCATION_JSON)))
    _, _, location = _event(events, 'string', '😀')

    assert location.byte_span == (13, 19)
    assert _raw_bytes(LOCATION_JSON, location) == b'"\xf0\x9f\x98\x80"'
    assert (location.start_line, location.start_column) == (2, 12)
    assert (location.end_line, location.end_column) == (2, 15)


def test_escaped_and_real_newlines_consume_different_locations():
    events = list(python.locations(io.BytesIO(LOCATION_JSON)))
    _, _, escaped_location = _event(events, 'string', 'line\nnext')
    _, _, end_map_location = _event(events, 'end_map', None)

    escaped_start = LOCATION_JSON.index(b'"line')
    escaped_newline = LOCATION_JSON.index(b'\\n', escaped_start)
    assert _raw_bytes(LOCATION_JSON, escaped_location) == b'"line\\nnext"'
    assert escaped_location.start_line == escaped_location.end_line == 3
    assert LOCATION_JSON[escaped_newline:escaped_newline + 2] == b'\\n'

    real_newline = LOCATION_JSON.index(b'\n', escaped_location.end_byte)
    assert LOCATION_JSON[real_newline:real_newline + 1] == b'\n'
    assert end_map_location.start_line == 4
    assert end_map_location.start_column == 1


@pytest.mark.parametrize('buf_size', [1, 2, 3, 4, 7, 16, 64])
def test_locations_are_stable_across_chunk_sizes(buf_size):
    expected = list(python.locations(io.BytesIO(LOCATION_JSON), buf_size=64))
    actual = list(python.locations(io.BytesIO(LOCATION_JSON), buf_size=buf_size))
    assert actual == expected


def test_locations_accept_explicit_byte_iterables():
    chunks = (
        LOCATION_JSON[index:index + 3]
        for index in range(0, len(LOCATION_JSON), 3)
    )
    expected = list(python.locations(io.BytesIO(LOCATION_JSON)))
    assert list(python.locations(ijson.from_iter(chunks))) == expected


def test_crlf_split_across_chunks_counts_one_line():
    document = b'[1,\r\n2]'
    expected = list(python.locations(io.BytesIO(document), buf_size=64))
    actual = list(python.locations(io.BytesIO(document), buf_size=3))

    assert actual == expected
    assert actual[-1][2].start_line == 2


def test_locations_coro():
    events = utils.sendable_list()
    coro = python.locations_coro(events)
    for byte in LOCATION_JSON:
        coro.send(bytes([byte]))
    coro.close()

    assert events == list(python.locations(io.BytesIO(LOCATION_JSON)))


def test_locations_async():
    events = get_all_async(python.locations_async, LOCATION_JSON)
    assert events == list(python.locations(io.BytesIO(LOCATION_JSON)))


def test_basic_parse_locations_is_opt_in():
    default_event = next(python.basic_parse(io.BytesIO(LOCATION_JSON)))
    assert len(default_event) == 2

    located_event = next(python.basic_parse(
        io.BytesIO(LOCATION_JSON), with_locations=True
    ))
    assert len(located_event) == 3
    assert isinstance(located_event[2], python.Location)


def test_location_start_and_end_positions():
    _, _, location = _event(
        list(python.locations(io.BytesIO(LOCATION_JSON))),
        'map_key',
        'emoji',
    )

    assert location.start_position == (2, 3)
    assert location.end_position == (2, 10)
