"""Tests for interval selection (select=) in ijson.items."""

import io

import pytest

import ijson
from ijson.common import IntervalSelection, select_basecoro
from ijson.utils import sendable_list


def test_interval_selection_default_policy():
    selector = IntervalSelection()
    assert selector('records', 0) is True
    assert selector('records', 1) is True
    assert selector('records', 2) is False
    assert selector('records', 9999) is False
    assert selector('records', 10000) is True
    assert selector('records', 10001) is False
    assert selector('records', 20000) is True


def test_interval_selection_one_based_phase():
    selector = IntervalSelection(head=2, step=10000, offset=9999)
    assert [i for i in range(20000) if selector('rows', i)] == [0, 1, 9999, 19999]


@pytest.mark.parametrize('head,step,length,expected', [
    (2, 5, 15, [0, 1, 5, 10]),
    (2, 5, 6, [0, 1, 5]),
    (0, 3, 10, [0, 3, 6, 9]),
    (3, 2, 10, [0, 1, 2, 4, 6, 8]),
])
def test_items_with_interval_selection(adaptor, head, step, length, expected):
    json = ('[' + ','.join(str(i) for i in range(length)) + ']').encode()
    selector = IntervalSelection(head=head, step=step)
    assert adaptor.items(json, 'item', select=selector) == expected


def test_selection_counts_each_repeated_prefix_array_independently(adaptor):
    json = (
        b'{"groups":['
        b'{"rows":[0,1,2,3,4,5,6,7,8,9,10]},'
        b'{"rows":[100,101,102]}'
        b']}'
    )
    selector = IntervalSelection(head=2, step=5)
    result = adaptor.items(json, 'groups.item.rows.item', select=selector)
    # First rows array (11 elements): local indices 0,1,5,10.
    # Second rows array (3 elements, same prefix): local indices 0,1.
    assert result == [0, 1, 5, 10, 100, 101]


def test_selection_on_array_prefix_builds_sampled_array(adaptor):
    json = b'{"rows":[0,1,2,3,4,5,6,7,8,9,10]}'
    selector = IntervalSelection(head=2, step=5)
    assert adaptor.items(json, 'rows', select=selector) == [[0, 1, 5, 10]]


def test_custom_callable_selector(adaptor):
    json = b'[10,20,30,40]'
    assert adaptor.items(json, 'item', select=lambda prefix, index: index == 0) == [10]


def test_selector_can_target_specific_prefix(adaptor):
    json = b'{"keep":[1,2,3,4,5],"drop":[10,20,30,40,50]}'

    def selector(prefix, index):
        return prefix == 'keep' and index < 2

    assert adaptor.items(json, 'keep.item', select=selector) == [1, 2]
    assert adaptor.items(json, 'drop.item', select=selector) == []


def test_without_select_returns_everything(adaptor):
    json = b'[1,2,3,4,5]'
    assert adaptor.items(json, 'item') == [1, 2, 3, 4, 5]
    assert adaptor.items(json, 'item', select=None) == [1, 2, 3, 4, 5]


@pytest.mark.parametrize('bad_index', [2, 3, 7])
def test_syntax_error_in_skipped_element_still_raised(adaptor, bad_index):
    # The malformed fragment sits inside element bad_index of rows; with
    # head=2/step=5 only indices 0, 1, 5, 10, ... are constructed, so every
    # parametrized bad index is non-selected.
    elements = []
    for i in range(12):
        if i == bad_index:
            elements.append(b'{"i": %d, "broken": }' % i)
        else:
            elements.append(b'{"i": %d}' % i)
    json = b'{"rows":[' + b','.join(elements) + b']}'
    selector = IntervalSelection(head=2, step=5)
    with pytest.raises(ijson.JSONError):
        adaptor.items(json, 'rows.item', select=selector)


def test_syntax_error_raised_when_everything_skipped(adaptor):
    json = b'{"rows":[{"i":0},{"i":1,"broken":}]}'
    reject_all = lambda prefix, index: False
    with pytest.raises(ijson.JSONError):
        adaptor.items(json, 'rows.item', select=reject_all)


def test_syntax_error_in_selected_element_still_raised(adaptor):
    json = b'{"rows":[{"i":0},{"i":1,"broken":}]}'
    selector = IntervalSelection(head=2, step=5)
    with pytest.raises(ijson.JSONError):
        adaptor.items(json, 'rows.item', select=selector)


def test_selector_coroutine_tracks_array_instances_directly():
    events = list(ijson.parse(io.BytesIO(
        b'{"a":{"rows":[1,2,3,4,5]},"b":{"rows":[6,7,8]}}'
    )))
    sink = sendable_list()
    coro = select_basecoro(sink, IntervalSelection(head=2, step=3))
    for event in events:
        coro.send(event)
    coro.close()
    number_events = [value for prefix, event, value in sink
                     if event == 'number' and prefix.endswith('rows.item')]
    # a.rows keeps local indices 0,1,3 -> 1,2,4; b.rows keeps 0,1 -> 6,7
    assert number_events == [1, 2, 4, 6, 7]


def test_selection_preserves_nested_object_structure(adaptor):
    json = (
        b'{"records":['
        b'{"id":0,"tags":["a","b","c"],"meta":{"k":"v0"}},'
        b'{"id":1,"tags":["d"],"meta":{"k":"v1"}},'
        b'{"id":2,"tags":["e","f"],"meta":{"k":"v2"}},'
        b'{"id":10000,"tags":["g"],"meta":{"k":"v10000"}}'
        b']}'
    )
    selector = IntervalSelection(head=2, step=3)
    result = adaptor.items(json, 'records.item', select=selector)
    assert [row['id'] for row in result] == [0, 1, 10000]
    # Nested arrays are sampled by the same per-array policy: the three
    # tags of the first row keep only their first two elements.
    assert result[0] == {'id': 0, 'tags': ['a', 'b'], 'meta': {'k': 'v0'}}
    assert result[2]['meta'] == {'k': 'v10000'}


def test_top_level_items_dispatcher_with_select(backend):
    json = b'{"records":[{"id":0},{"id":1},{"id":2},{"id":10000}]}'
    selector = IntervalSelection(head=2, step=3)
    expected = [0, 1, 10000]

    assert [row['id'] for row in backend.items(json, 'records.item', select=selector)] == expected

    with io.BytesIO(json) as stream:
        assert [row['id'] for row in backend.items(stream, 'records.item', select=selector)] == expected

    events = list(backend.parse(json))
    assert [row['id'] for row in backend.items(events, 'records.item', select=selector)] == expected


def test_top_level_items_dispatcher_error_in_skipped(backend):
    json = b'{"records":[{"id":0},{"id":1},{"id":2,"broken":}]}'
    selector = IntervalSelection(head=2, step=10000)
    with pytest.raises(ijson.JSONError):
        list(backend.items(json, 'records.item', select=selector))


def test_selection_recurses_into_nested_arrays(adaptor):
    json = b'{"rows":[{"id":0,"items":[0,1,2,3,4,5,6,7,8,9,10,11]}]}'
    selector = IntervalSelection(head=2, step=5)
    result = adaptor.items(json, 'rows.item', select=selector)
    # The outer row is index 0 (selected); its nested items array keeps
    # local indices 0, 1, 5, 10.
    assert result == [{'id': 0, 'items': [0, 1, 5, 10]}]
