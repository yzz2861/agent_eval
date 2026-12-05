"""Tests for the ijson.typewatch runtime type observation interface"""

from decimal import Decimal
from io import BytesIO

import pytest

from ijson import IncompleteJSONError, JSONError
from ijson.typewatch import (
    MissingValue,
    TypeObserver,
    TypeWidening,
    observe,
)


DEVICES_JSON = b'''
{"devices": [
  {"id": 1, "firmware": 3, "serial": "a", "readings": [[1, 2], [3]]},
  {"id": 2, "firmware": 3.5, "readings": [[4.5]]},
  {"id": 3, "firmware": "4.0", "serial": "c", "readings": []}
]}
'''


def make_observer(backend, *patterns):
    observer = TypeObserver(backend=backend)
    for pattern in patterns:
        if isinstance(pattern, str):
            observer.declare(pattern)
        else:
            observer.declare(pattern[0], track_missing=pattern[1])
    return observer


def feed_and_close(observer, data, chunk_size=None):
    if chunk_size is None:
        observer.feed(data)
    else:
        for start in range(0, len(data), chunk_size):
            observer.feed(data[start:start + chunk_size])
    return observer.close()


def test_widening_carries_previous_candidates_and_location(backend):
    observer = make_observer(backend, 'devices.item.firmware')
    report = feed_and_close(observer, DEVICES_JSON)

    assert len(report.widenings) == 2
    first, second = report.widenings

    assert first.scope == 'devices.item.firmware'
    assert first.previous == frozenset({'integer'})
    assert first.incoming == 'decimal'
    assert first.candidates == frozenset({'number'})
    assert first.path == 'devices[1].firmware'
    assert isinstance(first.event_index, int)

    assert second.previous == frozenset({'number'})
    assert second.incoming == 'string'
    assert second.candidates == frozenset({'number', 'string'})
    assert second.path == 'devices[2].firmware'
    assert second.event_index > first.event_index

    scope_report = report.scopes[0]
    assert scope_report.candidates == frozenset({'number', 'string'})
    assert scope_report.observations == 3
    assert scope_report.widenings == report.widenings
    assert report.widened_scopes == ('devices.item.firmware',)


def test_decimal_first_also_merges_into_number(backend):
    report = feed_and_close(make_observer(backend, 'item'), b'[1.5, 2, 3]')
    assert report.widenings == (
        TypeWidening(
            scope='item',
            previous=frozenset({'decimal'}),
            incoming='integer',
            candidates=frozenset({'number'}),
            path='[1]',
            event_index=2,
        ),
    )
    assert report.scopes[0].observations == 3


def test_number_candidate_absorbs_later_numerics(backend):
    report = feed_and_close(make_observer(backend, 'item'), b'[1, 2.5, 3, 4.5]')
    assert len(report.widenings) == 1
    assert report.scopes[0].candidates == frozenset({'number'})


def test_nested_array_scope(backend):
    observer = make_observer(backend, 'devices.item.readings.item.item')
    report = feed_and_close(observer, DEVICES_JSON)
    assert report.scopes[0].observations == 4
    assert len(report.widenings) == 1
    widening = report.widenings[0]
    assert widening.previous == frozenset({'integer'})
    assert widening.incoming == 'decimal'
    assert widening.path == 'devices[1].readings[0][0]'


def test_repeated_fields_share_one_scope(backend):
    observer = make_observer(backend, 'a')
    report = feed_and_close(observer, b'{"a": 1, "a": "x", "a": 2}')
    assert report.scopes[0].observations == 3
    assert len(report.widenings) == 1
    widening = report.widenings[0]
    assert widening.previous == frozenset({'integer'})
    assert widening.incoming == 'string'
    assert widening.path == 'a'


def test_missing_values_are_recorded_per_record(backend):
    observer = make_observer(backend, ('devices.item.serial', True))
    report = feed_and_close(observer, DEVICES_JSON)
    assert report.missing == (
        MissingValue(scope='devices.item.serial', path='devices[1]', event_index=report.missing[0].event_index),
    )
    assert report.missing[0].path == 'devices[1]'
    # present values are still observed with their own types
    assert report.scopes[0].candidates == frozenset({'string'})
    assert report.scopes[0].observations == 2


def test_null_is_observed_not_missing(backend):
    observer = make_observer(backend, ('item.serial', True))
    report = feed_and_close(observer, b'[{"serial": null}, {}]')
    assert report.scopes[0].candidates == frozenset({'null'})
    assert len(report.missing) == 1
    assert report.missing[0].path == '[1]'


def test_track_missing_requires_a_map_key(backend):
    observer = TypeObserver(backend=backend)
    with pytest.raises(ValueError, match='map key'):
        observer.declare('devices.item', track_missing=True)
    with pytest.raises(ValueError, match='map key'):
        observer.declare('', track_missing=True)


def test_root_scope(backend):
    report = feed_and_close(make_observer(backend, ''), b'[1, 2]')
    assert report.scopes[0].candidates == frozenset({'array'})
    report = feed_and_close(make_observer(backend, ''), b'42')
    assert report.scopes[0].candidates == frozenset({'integer'})


def test_container_type_widening(backend):
    report = feed_and_close(make_observer(backend, 'item.meta'), b'[{"meta": {}}, {"meta": [1]}, {"meta": "x"}]')
    widenings = report.widenings
    assert [w.incoming for w in widenings] == ['array', 'string']
    assert widenings[0].previous == frozenset({'map'})
    assert widenings[0].path == '[1].meta'
    assert report.scopes[0].candidates == frozenset({'map', 'array', 'string'})


def test_truncated_decimal_produces_no_observation_until_closed(backend):
    observer = make_observer(backend, 'v')
    observer.feed(b'{"v": 3.')
    mid = observer.report()
    assert mid.scopes[0].observations == 0
    assert mid.scopes[0].candidates == frozenset()
    assert mid.widenings == ()
    observer.feed(b'5}')
    report = observer.close()
    assert report.scopes[0].observations == 1
    assert report.scopes[0].candidates == frozenset({'decimal'})


def test_truncated_close_raises_and_leaves_no_trace(backend):
    observer = make_observer(backend, 'v')
    observer.feed(b'{"v": 3.')
    with pytest.raises(JSONError):
        observer.close()
    report = observer.report()
    assert report.scopes[0].observations == 0
    assert report.scopes[0].candidates == frozenset()


def test_unclosed_document_raises_incomplete_json(backend):
    observer = make_observer(backend, 'v')
    observer.feed(b'{"v": 3')
    with pytest.raises(IncompleteJSONError):
        observer.close()


def test_short_reads_and_big_chunks_agree(backend):
    patterns = ['devices.item.firmware', 'devices.item.readings.item.item',
                ('devices.item.serial', True)]
    whole = feed_and_close(make_observer(backend, *patterns), DEVICES_JSON)
    bytewise = feed_and_close(make_observer(backend, *patterns), DEVICES_JSON, chunk_size=1)
    small = feed_and_close(make_observer(backend, *patterns), DEVICES_JSON, chunk_size=7)
    one_shot = observe(DEVICES_JSON, patterns, backend=backend)
    from_file = observe(BytesIO(DEVICES_JSON), patterns, backend=backend, buf_size=5)
    from_iterable = observe(
        [DEVICES_JSON[i:i + 3] for i in range(0, len(DEVICES_JSON), 3)],
        patterns, backend=backend)
    assert whole == bytewise == small == one_shot == from_file == from_iterable
    # and the shared conclusion is non-trivial
    assert whole.widened_scopes == (
        'devices.item.firmware', 'devices.item.readings.item.item')
    assert len(whole.missing) == 1


def test_retry_after_truncation_reaches_same_conclusion(backend):
    truncated = DEVICES_JSON[:DEVICES_JSON.index(b'3.5') + 2]
    assert truncated.endswith(b'3.')
    observer = make_observer(backend, 'devices.item.firmware')
    observer.feed(truncated)
    with pytest.raises(JSONError):
        observer.close()
    assert observer.report().scopes[0].candidates == frozenset({'integer'})
    # retrying with the full input on a fresh observer matches the bulk read
    retried = feed_and_close(
        make_observer(backend, 'devices.item.firmware'), DEVICES_JSON)
    assert retried == feed_and_close(
        make_observer(backend, 'devices.item.firmware'), DEVICES_JSON, chunk_size=1)


def test_observer_is_a_coro_target(backend):
    observer = make_observer(backend, 'devices.item.firmware')
    coro = backend.basic_parse_coro(observer)
    coro.send(DEVICES_JSON[:20])
    coro.send(DEVICES_JSON[20:])
    coro.close()
    observer.close()
    assert len(observer.widenings) == 2


def test_send_accepts_prefixed_events(backend):
    observer = make_observer(backend, 'devices.item.firmware')
    coro = backend.parse_coro(observer)
    coro.send(DEVICES_JSON)
    coro.close()
    observer.close()
    assert len(observer.widenings) == 2
    assert observer.widenings[0].path == 'devices[1].firmware'


def test_event_push_directly(backend):
    observer = make_observer(backend, 'item')
    for event, value in backend.basic_parse(b'[1, "x"]'):
        observer.event(event, value)
    report = observer.close()
    assert len(report.widenings) == 1
    assert report.widenings[0].path == '[1]'


def test_use_float_config(backend):
    observer = TypeObserver(backend=backend, use_float=True)
    observer.declare('item')
    report = feed_and_close(observer, b'[1.5]')
    assert report.scopes[0].candidates == frozenset({'decimal'})


def test_feed_after_close_raises(backend):
    observer = make_observer(backend, 'v')
    observer.feed(b'{"v": 1}')
    observer.close()
    with pytest.raises(RuntimeError, match='closed'):
        observer.feed(b'{}')
    with pytest.raises(RuntimeError, match='closed'):
        observer.declare('other')


def test_empty_chunks_are_ignored(backend):
    observer = make_observer(backend, 'v')
    observer.feed(b'')
    observer.feed(b'{"v": 1}')
    report = observer.close()
    assert report.scopes[0].candidates == frozenset({'integer'})
