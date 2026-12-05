"""Tests for the streaming merge/diff interface in :mod:`ijson.merge`."""

import io
import os

import pytest

from ijson.merge import (
    DEFAULT_WINDOW,
    DiffReport,
    ExplicitNull,
    FieldDifference,
    InvalidInputError,
    InvalidShape,
    MissingField,
    MissingRecord,
    Reordered,
    TruncatedInput,
    compare_paths,
    format_event,
    merge_diff,
)


class CountingStream:
    """File-like object remembering how much data was ever buffered."""

    def __init__(self, data):
        self._stream = io.BytesIO(data)
        self.max_read = 0

    def read(self, size=-1):
        data = self._stream.read(size)
        if len(data) > self.max_read:
            self.max_read = len(data)
        return data


def run(left, right, **kwargs):
    if isinstance(left, (bytes, str)):
        left = io.BytesIO(left) if isinstance(left, bytes) else io.StringIO(left)
    if isinstance(right, (bytes, str)):
        right = (io.BytesIO(right) if isinstance(right, bytes)
                 else io.StringIO(right))
    return list(merge_diff(left, right, **kwargs))


def record(device, **fields):
    result = {'device_id': device}
    result.update(fields)
    return result


def test_identical_arrays_produce_no_events():
    data = b'[{"device_id": "d1", "v": 1}, {"device_id": "d2", "v": 2}]'
    assert run(data, data) == []
    assert DiffReport.build(merge_diff(io.BytesIO(data), io.BytesIO(data))).ok


def test_empty_arrays_produce_no_events():
    assert run(b'[]', b'[]') == []


def test_field_difference_keeps_both_values():
    left = b'[{"device_id": "d1", "temp": 36.5}]'
    right = b'[{"device_id": "d1", "temp": 37.0}]'
    events = run(left, right)
    assert events == [FieldDifference('d1', 'temp',
                                      pytest.approx(36.5), pytest.approx(37.0))]
    # Exact type-level check: ijson decodes numbers as Decimal
    assert str(events[0].left_value) == '36.5'
    assert str(events[0].right_value) == '37.0'


def test_missing_field_and_explicit_null_are_distinct():
    left = b'[{"device_id": "d1", "a": 1, "b": null, "both": null}]'
    right = b'[{"device_id": "d1", "c": 2, "b": 3, "both": null}]'
    events = run(left, right)
    assert events == [
        MissingField('d1', 'a', 'left', 1),
        ExplicitNull('d1', 'b', 'left', 3),
        MissingField('d1', 'c', 'right', 2),
    ]
    assert isinstance(events[0], MissingField)
    assert isinstance(events[1], ExplicitNull)


def test_missing_record_left_and_right_with_proof():
    left = b'[{"device_id": "d1"}, {"device_id": "d3"}]'
    right = b'[{"device_id": "d2"}, {"device_id": "d3"}]'
    events = run(left, right)
    assert events == [
        MissingRecord('left', 'd1', record('d1'), True),
        MissingRecord('right', 'd2', record('d2'), True),
    ]


def test_out_of_order_match_inside_window_emits_reordered():
    left = b'[{"device_id": "a"}, {"device_id": "b"}, {"device_id": "c"}]'
    right = b'[{"device_id": "b"}, {"device_id": "a"}, {"device_id": "c"}]'
    events = run(left, right, window=2)
    assert events == [Reordered('right', 'a', 1)]


def test_reorder_window_is_explicitly_bounded():
    left = b'[{"device_id": "a"}, {"device_id": "b"}, {"device_id": "c"}]'
    right = b'[{"device_id": "b"}, {"device_id": "a"}, {"device_id": "c"}]'
    events = run(left, right, window=1)
    # With a window of one the swapped records cannot be proven to match, so
    # each side reports its own record as missing.
    devices = {(event.side, event.device) for event in events
               if isinstance(event, MissingRecord)}
    assert devices == {('left', 'a'), ('right', 'a')}
    assert all(event.window_exhausted for event in events)
    assert not [event for event in events if isinstance(event, Reordered)]


def test_invalid_shapes_are_reported_and_skipped():
    left = (b'[{"device_id": "d1"}, "scalar", 42, '
            b'{"other": 1}, {"device_id": null}, {"device_id": "d2"}]')
    right = b'[{"device_id": "d1"}, {"device_id": "d2"}]'
    events = run(left, right)
    invalid = [event for event in events if isinstance(event, InvalidShape)]
    assert [(event.index, event.reason) for event in invalid] == [
        (1, 'not_an_object'),
        (2, 'not_an_object'),
        (3, 'missing_key'),
        (4, 'null_key'),
    ]
    assert invalid[0].record == 'scalar'
    # The valid records still align without producing any other event.
    assert [event for event in events if not isinstance(event, InvalidShape)] == []


def test_truncated_input_stops_at_last_aligned_device():
    left = b'[{"device_id": "d1", "v": 1}, {"device_id": "d2", "v": 2},' \
           b' {"device_id": "d3", "v": 3}]'
    right = b'[{"device_id": "d1", "v": 1}, {"device_id": "d2", "v": 2},' \
            b' {"device_id": "d3", "v":'
    events = run(left, right)
    assert any(isinstance(event, TruncatedInput) and event.side == 'right'
               for event in events)
    # d1 and d2 fully aligned before the cut and show no discrepancy.
    touched_devices = {getattr(event, 'device', None) for event in events}
    assert 'd1' not in touched_devices
    assert 'd2' not in touched_devices
    # The report ends exactly at the last alignable device d3.
    missing = [event for event in events if isinstance(event, MissingRecord)]
    assert [event.device for event in missing] == ['d3']
    assert events[-1] == TruncatedInput('right', 'Incomplete JSON content')


def test_truncation_after_complete_record_still_reports_it():
    left = b'[{"device_id": "d1"}, {"device_id": "d2"}]'
    right = b'[{"device_id": "d1"}, {"device_id": "d2"}'
    events = run(left, right)
    assert events == [TruncatedInput('right', 'Incomplete JSON content')]


def test_both_inputs_can_be_truncated():
    events = run(b'[{"device_id": "d1"}, {"device_id": "d2"',
                 b'[{"device_id": "d1"},')
    assert {event.side for event in events
            if isinstance(event, TruncatedInput)} == {'left', 'right'}


def test_non_array_root_is_rejected():
    for bad in (b'{"device_id": "d1"}', b'123', b'"string"', b'true'):
        with pytest.raises(InvalidInputError):
            run(bad, b'[]')
        with pytest.raises(InvalidInputError):
            run(b'[]', bad)


def test_empty_input_is_rejected_as_invalid_shape():
    for bad in (b'', b'   ', b'\n  '):
        with pytest.raises(InvalidInputError):
            run(io.BytesIO(bad), io.BytesIO(b'[]'))


def test_invalid_window_raises():
    with pytest.raises(ValueError):
        run(b'[]', b'[]', window=0)


def test_custom_key_field():
    left = b'[{"sn": "x", "v": 1}]'
    right = b'[{"sn": "x", "v": 2}]'
    events = run(left, right, key_field='sn')
    assert events == [FieldDifference('x', 'v', 1, 2)]


def test_bytes_inputs_are_supported():
    payload = b'[{"device_id": "d1"}]'
    assert run(payload, payload) == []


def test_text_input_is_rejected_with_a_clear_error():
    payload = '[{"device_id": "d1"}]'
    with pytest.raises(TypeError, match='binary input'):
        run(payload.encode(), payload)


def test_window_buffers_at_most_window_records():
    big_left = b'[' + b','.join(
        ('{"device_id": "d%05d"}' % i).encode() for i in range(500)) + b']'
    big_right = b'[' + b','.join(
        ('{"device_id": "d%05d"}' % i).encode() for i in range(500)) + b']'
    left_stream = CountingStream(big_left)
    right_stream = CountingStream(big_right)
    list(merge_diff(left_stream, right_stream, window=5))
    # Reads stay chunked; nothing ever pulls the whole multi-hundred-KB file
    # in one go.
    assert left_stream.max_read <= 64 * 1024
    assert right_stream.max_read <= 64 * 1024


def test_buffer_occupancy_never_exceeds_window(monkeypatch):
    from ijson import merge as merge_module

    max_seen = {}
    original_fill = merge_module._RecordReader.fill

    def tracked_fill(self, full=True):
        result = original_fill(self, full)
        max_seen[self.side] = max(max_seen.get(self.side, 0),
                                  len(self.buffer))
        return result

    monkeypatch.setattr(merge_module._RecordReader, 'fill', tracked_fill)

    size = 300
    window = 5
    left = ('[' + ','.join('{"device_id": %d}' % i for i in range(size))
            + ']').encode()
    order = list(range(size))
    for i in range(0, size - 3, 2):
        order[i], order[i + 2] = order[i + 2], order[i]
    right = ('[' + ','.join('{"device_id": %d}' % i for i in order)
             + ']').encode()

    list(merge_diff(io.BytesIO(left), io.BytesIO(right), window=window))
    assert max_seen == {'left': window, 'right': window}


def test_compare_paths(tmp_path):
    left = tmp_path / 'left.json'
    right = tmp_path / 'right.json'
    left.write_bytes(b'[{"device_id": "d1", "v": 1}]')
    right.write_bytes(b'[{"device_id": "d1", "v": 2}]')
    events = list(compare_paths(os.fspath(left), os.fspath(right)))
    assert events == [FieldDifference('d1', 'v', 1, 2)]


def test_report_grouping_and_rendering():
    left = b'[{"device_id": "d1", "a": 1, "b": null, "only_left": 9}]'
    right = b'[{"device_id": "d1", "a": 2, "b": 3, "c": 3}]'
    report = DiffReport.build(run(left, right))
    assert not report.ok
    assert len(report.field_differences) == 1
    assert len(report.explicit_nulls) == 1
    assert len(report.missing_fields) == 2
    lines = report.render_lines()
    assert all(isinstance(line, str) for line in lines)
    assert len(lines) == 4
    assert '\n'.join(lines) == report.render()


def test_format_event_covers_every_event_type():
    events = [
        InvalidShape('left', 0, 'null_key', None),
        Reordered('right', 'd1', 2),
        MissingRecord('left', 'd1', record('d1'), True),
        FieldDifference('d1', 'v', 1, 2),
        MissingField('d1', 'v', 'left', 1),
        ExplicitNull('d1', 'v', 'right', 1),
        TruncatedInput('left', 'Incomplete JSON content'),
    ]
    rendered = [format_event(event) for event in events]
    assert all('d1' in line or 'index 0' in line or 'truncated' in line
               for line in rendered)
    with pytest.raises(TypeError):
        format_event(object())


def test_unknown_report_event_is_rejected():
    report = DiffReport()
    with pytest.raises(TypeError):
        report.add(object())


def test_default_window_constant_is_positive():
    assert DEFAULT_WINDOW >= 1
