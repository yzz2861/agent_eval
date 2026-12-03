# -*- coding:utf-8 -*-
import io

import pytest

import ijson
from ijson import common


RS = b'\x1e'
FIRST_RECORD = b'{"id": 1, "ok": true}'
BAD_RECORD = b'{"id": 2, "name": "missing closing quote}'
LAST_RECORD = b'{"id": 3, "values": [1, 2, 3]}'


def single_byte_chunks(data):
    return [bytes([byte]) for byte in data]


class TestRecordSeparatorRecords:
    def test_recovers_after_bad_record_with_byte_sized_chunks(self):
        data = RS.join([FIRST_RECORD, BAD_RECORD, LAST_RECORD])
        errors = []

        values = list(
            ijson.records(
                single_byte_chunks(data),
                on_error=errors.append,
            )
        )

        assert values == [
            {'id': 1, 'ok': True},
            {'id': 3, 'values': [1, 2, 3]},
        ]
        assert len(errors) == 1
        assert errors[0].record_index == 1
        assert isinstance(errors[0].error, common.IncompleteJSONError)

    def test_record_results_reports_bad_record_index_and_keeps_later_value(self):
        data = RS.join([FIRST_RECORD, BAD_RECORD, LAST_RECORD])

        results = list(ijson.record_results(io.BytesIO(data), buf_size=1))

        assert len(results) == 3
        assert results[0].index == 0
        assert results[0].value == {'id': 1, 'ok': True}
        assert results[0].error is None
        assert results[1].index == 1
        assert results[1].value is None
        assert isinstance(results[1].error, common.IncompleteJSONError)
        assert results[2].index == 2
        assert results[2].value == {'id': 3, 'values': [1, 2, 3]}
        assert results[2].error is None

    def test_default_behavior_raises_record_error_with_index(self):
        data = RS.join([FIRST_RECORD, BAD_RECORD, LAST_RECORD])

        with pytest.raises(ijson.RecordError) as exc_info:
            list(ijson.records(io.BytesIO(data), buf_size=3))

        assert exc_info.value.record_index == 1
        assert isinstance(exc_info.value.__cause__, common.IncompleteJSONError)

    def test_escaped_separator_inside_string_remains_value(self):
        record = b'{"marker": "before\\u001eafter"}'
        data = FIRST_RECORD + RS + record + RS + LAST_RECORD

        values = list(ijson.record_results(io.BytesIO(data), buf_size=1))

        assert len(values) == 3
        assert values[1].value == {'marker': 'before\x1eafter'}

    def test_raw_separator_splits_even_when_string_is_broken_across_chunks(self):
        # The raw RS is outside the JSON string because the opening quote was
        # never closed; the escaped RS inside the following valid string must
        # not split that record.
        data = (
            b'{"broken": "raw' + RS + b'tail}' + RS +
            b'{"safe": "a\\u001eb"}'
        )

        results = list(ijson.record_results(single_byte_chunks(data)))

        assert [result.index for result in results] == [0, 1, 2]
        assert isinstance(results[0].error, common.JSONError)
        assert isinstance(results[1].error, common.JSONError)
        assert results[2].value == {'safe': 'a\x1eb'}

    def test_push_coroutine_recovers_and_reports_index(self):
        data = RS.join([FIRST_RECORD, BAD_RECORD, LAST_RECORD])
        sink = ijson.sendable_list()
        errors = []
        coroutine = ijson.records_coro(sink, on_error=errors.append)

        for index in range(0, len(data), 2):
            coroutine.send(data[index:index + 2])
        coroutine.close()

        assert [event.value for event in sink] == [
            {'id': 1, 'ok': True},
            {'id': 3, 'values': [1, 2, 3]},
        ]
        assert [error.record_index for error in errors] == [1]

    def test_push_results_coroutine_includes_bad_record(self):
        data = RS.join([FIRST_RECORD, BAD_RECORD, LAST_RECORD])
        sink = ijson.sendable_list()
        coroutine = ijson.record_results_coro(sink)

        for index in range(0, len(data), 1):
            coroutine.send(data[index:index + 1])
        coroutine.close()

        assert [event.index for event in sink] == [0, 1, 2]
        assert sink[1].value is None
        assert isinstance(sink[1].error, common.JSONError)

    @pytest.mark.parametrize('data', [
        RS,
        RS + RS,
        b'   ' + RS,
    ])
    def test_blank_separated_pieces_are_not_records(self, data):
        assert list(ijson.record_results(io.BytesIO(data))) == []

    def test_repeated_trailing_separators_do_not_create_records(self):
        data = FIRST_RECORD + RS + RS

        results = list(ijson.record_results(io.BytesIO(data)))

        assert len(results) == 1
        assert results[0].value == {'id': 1, 'ok': True}

    def test_leading_separator_does_not_change_record_index(self):
        data = RS + FIRST_RECORD + RS + BAD_RECORD + RS + LAST_RECORD

        results = list(ijson.record_results(io.BytesIO(data), buf_size=1))

        assert [result.index for result in results] == [0, 1, 2]
        assert isinstance(results[1].error, common.JSONError)

    def test_last_record_without_trailing_separator_is_produced(self):
        data = FIRST_RECORD + RS + LAST_RECORD

        values = list(ijson.records(io.BytesIO(data), buf_size=1))

        assert values == [
            {'id': 1, 'ok': True},
            {'id': 3, 'values': [1, 2, 3]},
        ]

    def test_bad_final_record_is_reported_before_stream_end(self):
        data = FIRST_RECORD + RS + BAD_RECORD

        results = list(ijson.record_results(io.BytesIO(data), buf_size=1))

        assert [result.index for result in results] == [0, 1]
        assert results[1].value is None
        assert isinstance(results[1].error, common.IncompleteJSONError)

    def test_recovers_from_stdlib_json_decode_error(self):
        bad_escape = b'{"name": "bad\\escape"}'
        data = FIRST_RECORD + RS + bad_escape + RS + LAST_RECORD

        results = list(ijson.record_results(io.BytesIO(data), buf_size=1))

        assert [result.index for result in results] == [0, 1, 2]
        assert results[0].value == {'id': 1, 'ok': True}
        assert results[1].value is None
        assert results[2].value == {'id': 3, 'values': [1, 2, 3]}

    def test_supports_scalar_and_nested_records(self):
        data = RS.join([b'null', b'123', b'"text"', b'[1, {"x": true}]'])

        assert list(ijson.records(io.BytesIO(data))) == [
            None,
            123,
            'text',
            [1, {'x': True}],
        ]

    def test_unknown_source_type_is_rejected(self):
        with pytest.raises(ValueError):
            list(ijson.records(object()))

    def test_iterable_must_yield_bytes_chunks(self):
        with pytest.raises(TypeError):
            list(ijson.records(iter([FIRST_RECORD.decode('utf-8')])))
