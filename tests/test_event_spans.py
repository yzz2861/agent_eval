import io
import warnings
from decimal import Decimal

import pytest

import ijson
from ijson import common, spans
from ijson.backends import python as python_backend


SEGMENT_1 = rb'{"qc_id":"QC-001","score":12.5,"note":"\u6c49\u5b57\n\"x"}' + b'\n'
SEGMENT_2 = (
    b'{"qc_id":"QC-002","score":13.25,"place":"'
    + b'\xe6\xb1\x89\xe5\xad\x97'
    + b'"}\n'
    + b'{"qc_id":"QC-BAD","score":01}'
)
STREAM = SEGMENT_1 + SEGMENT_2
ESCAPE_POS = STREAM.index(rb'\u6c49')
HAN_POS = STREAM.index(b'\xe6\xb1\x89')
BAD_POS = STREAM.index(b'"score":01') + len(b'"score":')


class NonSeekableShardSource:
    def __init__(self, chunks):
        self._chunks = iter(chunks)
        self.read_count = 0
        self.seek_calls = 0

    def read(self, size=-1):
        if size == 0:
            return b''
        self.read_count += 1
        try:
            return next(self._chunks)
        except StopIteration:
            return b''

    def seek(self, *args, **kwargs):
        self.seek_calls += 1
        raise OSError('source is not seekable')


def shard_stream(max_piece=4):
    cuts = {
        0,
        len(STREAM),
        len(SEGMENT_1),
        ESCAPE_POS + 1,
        ESCAPE_POS + 3,
        HAN_POS + 1,
        HAN_POS + 2,
    }
    boundaries = sorted(cuts)
    chunks = []
    for left, right in zip(boundaries, boundaries[1:]):
        for pos in range(left, right, max_piece):
            end = min(pos + max_piece, right)
            chunks.append(STREAM[pos:end])
    return chunks


def collect_sharded_scenario(backend):
    if not backend.capabilities.multiple_values:
        pytest.skip('combined two-object/bad-token scenario needs multiple_values')
    source_table = spans.SourceTable([
        spans.SourceSegment('upload-part-1', SEGMENT_1),
        spans.SourceSegment('upload-part-2', SEGMENT_2),
    ])
    source = NonSeekableShardSource(shard_stream())
    events = []
    error = None
    try:
        for event in backend.basic_parse(
            source,
            event_spans=True,
            multiple_values=True,
            buf_size=3,
        ):
            events.append(event)
    except common.JSONError as exc:
        error = exc
    return source_table, source, events, error


def test_span_offsets_are_byte_accurate_across_shards(backend):
    _table, source, events, error = collect_sharded_scenario(backend)

    assert source.seek_calls == 0
    assert error is not None
    assert isinstance(error, common.JSONError)
    assert all(isinstance(event, spans.SpannedEvent) for event in events)

    numbers = [(event.value, event.span) for event in events if event.event == 'number']
    first_number = STREAM.index(b'12.5')
    assert (12.5, spans.Span(first_number, first_number + 4)) in numbers
    second_number_pos = STREAM.index(b'13.25')
    assert any(
        isinstance(value, Decimal)
        and span == spans.Span(second_number_pos, second_number_pos + 5)
        and STREAM[span.start:span.end] == b'13.25'
        for value, span in numbers
    )

    note = next(event for event in events if event.event == 'string' and event.value.startswith('\u6c49'))
    assert note.value == '\u6c49\u5b57\n"x'
    raw_note = STREAM[note.span.start:note.span.end]
    assert raw_note.startswith(b'"') and raw_note.endswith(b'"')
    assert rb'\u6c49' in raw_note

    han_escape = note.span.character(0)
    assert (han_escape.start, han_escape.end) == (ESCAPE_POS, ESCAPE_POS + 6)
    assert STREAM[han_escape.start:han_escape.end] == rb'\u6c49'

    place = next(event for event in events if event.event == 'string' and event.value == '\u6c49\u5b57')
    raw_place = STREAM[place.span.start:place.span.end]
    assert raw_place == b'"\xe6\xb1\x89\xe5\xad\x97"'
    han = place.span.character(0)
    assert (han.start, han.end) == (HAN_POS, HAN_POS + 3)
    assert STREAM[han.start:han.end].decode('utf-8') == '\u6c49'


def test_container_start_and_end_have_distinct_spans_and_source_lookup(backend):
    table, _source, events, error = collect_sharded_scenario(backend)
    assert error is not None

    containers = []
    starts = []
    for event in events:
        if event.event == 'start_map':
            starts.append(event.span.start)
        elif event.event == 'end_map':
            start = starts.pop()
            containers.append((start, event.span.end, event.span))

    assert len(containers) == 2
    first_start, first_end, first_end_span = containers[0]
    second_start, second_end, second_end_span = containers[1]

    assert first_start == 0
    assert STREAM[first_start:first_start + 1] == b'{'
    assert STREAM[first_end - 1:first_end] == b'}'
    assert first_end_span.start == first_end - 1

    first_start_location = table.resolve(first_start)
    first_end_location = table.resolve(first_end_span)
    assert first_start_location.source == 'upload-part-1'
    assert first_end_location.source == 'upload-part-1'
    assert first_end_location.offset == len(SEGMENT_1) - 2

    assert second_start == len(SEGMENT_1)
    assert STREAM[second_start:second_start + 1] == b'{'
    second_close = SEGMENT_2.index(b'}\n{"qc_id":"QC-BAD"') + 1
    assert second_end == len(SEGMENT_1) + second_close
    second_start_location = table.resolve(second_start)
    second_end_location = table.resolve(second_end_span)
    assert second_start_location.source == 'upload-part-2'
    assert second_end_location.source == 'upload-part-2'
    assert second_end_location.start == second_close - 1
    assert second_end_location.end == second_close

    first_object_range = table.resolve_span(spans.Span(first_start, first_end))
    second_object_range = table.resolve_span(spans.Span(second_start, second_end))
    assert first_object_range.source == 'upload-part-1'
    assert second_object_range.source == 'upload-part-2'


def test_bad_token_span_reverse_looks_up_source_segment(backend):
    table, _source, events, error = collect_sharded_scenario(backend)
    assert error is not None
    assert getattr(error, 'span', None) is not None
    assert error.span == spans.Span(BAD_POS, BAD_POS + 2, 'number')
    assert STREAM[error.span.start:error.span.end] == b'01'

    location = table.resolve(error.span)
    assert location.source == 'upload-part-2'
    assert location.start == BAD_POS - len(SEGMENT_1)
    assert location.end == BAD_POS - len(SEGMENT_1) + 2
    assert SEGMENT_2[location.start:location.end] == b'01'


@pytest.mark.parametrize('chunk_size', [1, 2, 3, 5, 8, 64])
def test_fixed_chunk_sizes_keep_spans_on_bytes(chunk_size):
    payload = b'{"a":"\\u4e2d\xe6\xb1\x89","n":12.50}'
    source = NonSeekableShardSource(
        [payload[i:i + chunk_size] for i in range(0, len(payload), chunk_size)]
    )
    events = list(ijson.basic_parse(source, event_spans=True))
    string_start = payload.index(b'"\\u4e2d')
    string_end = payload.index(b'",', string_start) + 1
    string_event = next(event for event in events if event.event == 'string')
    assert string_event.span == spans.Span(string_start, string_end)
    assert payload[string_event.span.start:string_event.span.end] == payload[string_start:string_end]
    number_event = next(event for event in events if event.event == 'number')
    assert payload[number_event.span.start:number_event.span.end] == b'12.50'


def test_parse_spans_include_prefix_and_same_byte_offsets():
    payload = b'{"item": ["\\u6c49", 12.5]}'
    events = list(ijson.parse(io.BytesIO(payload), event_spans=True))
    assert all(isinstance(event, spans.SpannedParseEvent) for event in events)
    item_string = next(
        event for event in events
        if event.prefix == 'item.item' and event.event == 'string'
    )
    assert item_string.value == '\u6c49'
    assert payload[item_string.span.start:item_string.span.end] == b'"\\u6c49"'
    end_array = next(event for event in events if event.event == 'end_array')
    assert payload[end_array.span.start:end_array.span.end] == b']'
    end_map = next(event for event in events if event.event == 'end_map')
    assert payload[end_map.span.start:end_map.span.end] == b'}'
    assert end_array.span.start < end_map.span.start


def test_span_entry_points_are_available_and_equivalent():
    payload = b'[1, {"a": "\\u6c49"}]'
    via_flag = list(ijson.basic_parse(io.BytesIO(payload), event_spans=True))
    via_function = list(ijson.basic_parse_spans(io.BytesIO(payload)))
    assert via_function == via_flag
    assert all(isinstance(event, spans.SpannedEvent) for event in via_function)
    parse_via_function = list(ijson.parse_spans(io.BytesIO(payload)))
    assert all(isinstance(event, spans.SpannedParseEvent) for event in parse_via_function)


def test_unsupported_backend_fails_at_initialization_without_reading():
    class TrackingSource:
        def __init__(self):
            self.reads = 0

        def read(self, size=-1):
            self.reads += 1
            return b'{}'

    backend = {
        '__name__': 'ijson.backends.fake_spanless',
        'basic_parse_basecoro': python_backend.basic_parse_basecoro,
    }
    common.enrich_backend(backend, event_spans=False)
    source = TrackingSource()
    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter('always')
        with pytest.raises(common.EventSpanUnsupported, match='event spans'):
            backend['basic_parse'](source, event_spans=True)
    assert source.reads == 0
    assert any('event span' in str(warning.message) for warning in recorded)


def test_capability_defaults_to_declared_support_for_enriched_backend():
    backend = {
        '__name__': 'ijson.backends.fake_supported',
        'basic_parse_basecoro': python_backend.basic_parse_basecoro,
    }
    common.enrich_backend(backend)
    assert backend['capabilities'].event_spans is True
    assert callable(backend['basic_parse_spans'])


def test_source_table_mapping_and_public_aliases():
    table = spans.SourceMap({'part-a': b'{"a":1}', 'part-b': b'{"b":2}'})
    assert table.total_length == 14
    location = table.resolve(7)
    assert location.source == 'part-b'
    assert location.offset == 0
    assert ijson.SourceMap is spans.SourceTable
    assert ijson.EventSpan is spans.Span
    assert ijson.SpanIndex is spans.SpanTracker
    assert callable(ijson.basic_parse_span)
    assert callable(ijson.parse_span)
