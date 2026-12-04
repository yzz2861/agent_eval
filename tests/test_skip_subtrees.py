"""Tests for the skip_subtrees option of parse/items/kvitems"""

import io
from decimal import Decimal

import pytest

import ijson
from ijson import common
from ijson.backends import python as python_backend

from .test_base import JSON, JSON_PARSE_EVENTS


PRICING_JSON = b'''{
  "id": 1,
  "pricing": [
    {"sku": "a", "price": 1.5},
    {"sku": "b", "price": 2.5}
  ],
  "name": "item"
}'''

PRICING_JSON_SKIPPED_EVENTS = [
    ('', 'start_map', None),
    ('', 'map_key', 'id'),
    ('id', 'number', 1),
    ('', 'map_key', 'name'),
    ('name', 'string', 'item'),
    ('', 'end_map', None),
]

# The same document with a missing separator inside the skipped array,
# and fixed again
PRICING_JSON_MISSING_SEPARATOR = b'{"pricing": [1 2], "name": "item"}'
PRICING_JSON_FIXED = b'{"pricing": [1, 2], "name": "item"}'


def test_parse_skip_subtrees(adaptor):
    events = adaptor.parse(PRICING_JSON, skip_subtrees=['pricing'])
    assert PRICING_JSON_SKIPPED_EVENTS == events


def test_parse_skip_subtrees_positions_preserved(adaptor):
    """Events outside skipped subtrees keep their original prefixes"""
    skipped_prefix = 'docs.item.meta'
    expected = [
        event for event in JSON_PARSE_EVENTS
        if not (
            event[0] == skipped_prefix or
            event[0].startswith(skipped_prefix + '.') or
            # the map_key introducing the skipped subtree is dropped too
            (event[0] == 'docs.item' and event[1] == 'map_key' and event[2] == 'meta')
        )
    ]
    events = adaptor.parse(JSON, skip_subtrees=[skipped_prefix])
    assert expected == events


def test_parse_skip_scalar(adaptor):
    events = adaptor.parse(PRICING_JSON, skip_subtrees=['id'])
    assert ('id', 'number', 1) not in events
    assert ('', 'map_key', 'id') not in events
    assert ('name', 'string', 'item') in events


def test_parse_skip_array_elements(adaptor):
    events = adaptor.parse(b'[{"a": 1}, {"b": 2}]', skip_subtrees=['item'])
    assert [
        ('', 'start_array', None),
        ('', 'end_array', None),
    ] == events


def test_parse_skip_multiple_subtrees(adaptor):
    events = adaptor.parse(PRICING_JSON, skip_subtrees=['id', 'pricing', 'name'])
    assert [
        ('', 'start_map', None),
        ('', 'end_map', None),
    ] == events


def test_parse_skip_unknown_prefix_is_a_noop(adaptor):
    events = adaptor.parse(PRICING_JSON, skip_subtrees=['nonexistent'])
    assert adaptor.parse(PRICING_JSON) == events


def test_parse_empty_skip_subtrees_is_a_noop(adaptor):
    assert adaptor.parse(PRICING_JSON) == adaptor.parse(PRICING_JSON, skip_subtrees=[])
    assert adaptor.parse(PRICING_JSON) == adaptor.parse(PRICING_JSON, skip_subtrees=None)


def test_items_skip_subtrees(adaptor):
    items = adaptor.items(PRICING_JSON, '', skip_subtrees=['pricing'])
    assert [{'id': 1, 'name': 'item'}] == items


def test_items_skip_nested_subtrees(adaptor):
    items = adaptor.items(PRICING_JSON, 'pricing.item', skip_subtrees=['pricing.item.sku'])
    assert [{'price': Decimal('1.5')}, {'price': Decimal('2.5')}] == items


def test_items_skipped_target_yields_nothing(adaptor):
    assert [] == adaptor.items(PRICING_JSON, 'pricing.item', skip_subtrees=['pricing'])


def test_kvitems_skip_subtrees(adaptor):
    kvitems = adaptor.kvitems(PRICING_JSON, '', skip_subtrees=['pricing'])
    assert [('id', 1), ('name', 'item')] == kvitems


def test_missing_separator_in_skipped_array(adaptor):
    """A structural error inside a skipped subtree is still reported"""
    with pytest.raises(common.JSONError):
        adaptor.parse(PRICING_JSON_MISSING_SEPARATOR, skip_subtrees=['pricing'])


def test_fixed_separator_yields_later_fields_at_original_position(adaptor):
    """Once the skipped array is fixed, fields after it keep their position"""
    events = adaptor.parse(PRICING_JSON_FIXED, skip_subtrees=['pricing'])
    assert [
        ('', 'start_map', None),
        ('', 'map_key', 'name'),
        ('name', 'string', 'item'),
        ('', 'end_map', None),
    ] == events
    assert ['item'] == adaptor.items(PRICING_JSON_FIXED, 'name', skip_subtrees=['pricing'])


def test_invalid_number_in_skipped_subtree(adaptor):
    """Syntax validation is fully retained inside skipped subtrees"""
    if not adaptor.backend.capabilities.invalid_leading_zeros_detection:
        return
    with pytest.raises(common.JSONError):
        adaptor.parse(b'{"pricing": [01], "name": "x"}', skip_subtrees=['pricing'])


def test_incomplete_skipped_subtree(adaptor):
    with pytest.raises(common.IncompleteJSONError):
        adaptor.parse(b'{"pricing": [1, 2', skip_subtrees=['pricing'])


def test_basic_parse_rejects_skip_subtrees(adaptor):
    """basic_parse has no prefix information, so it cannot skip subtrees"""
    with pytest.raises(ValueError):
        adaptor.basic_parse(PRICING_JSON, skip_subtrees=['pricing'])


def test_skip_subtrees_capability(backend):
    assert isinstance(backend.capabilities.skip_subtrees, bool)
    expected = backend.backend_name == 'python'
    assert expected == backend.capabilities.skip_subtrees


def _make_fake_native_backend(routines):
    """A backend dict with native routines but no skip_subtrees support"""
    backend = {
        '__name__': 'ijson.backends.fake',
        'basic_parse_basecoro': python_backend.basic_parse_basecoro,
    }
    backend.update(routines)
    common.enrich_backend(backend)
    assert not backend['capabilities'].skip_subtrees
    return backend


def test_native_routines_fall_back_to_generic_pipeline():
    """Backends without skip_subtrees support route calls using the option
    through the generic python pipeline built on their own coroutines"""
    native_calls = []

    def native_parse_gen(file_obj, **kwargs):
        native_calls.append(kwargs)
        return iter(())

    backend = _make_fake_native_backend({'parse_gen': native_parse_gen})

    # Without the option the native routine is used
    assert [] == list(backend['parse'](b'{"a": 1}'))
    assert 1 == len(native_calls)

    # With the option the generic pipeline takes over
    events = list(backend['parse'](b'{"a": [1, 2], "b": 3}', skip_subtrees=['a']))
    assert [
        ('', 'start_map', None),
        ('', 'map_key', 'b'),
        ('b', 'number', 3),
        ('', 'end_map', None),
    ] == events
    assert 1 == len(native_calls)


def test_native_basic_parse_rejects_skip_subtrees():
    def native_basic_parse_gen(file_obj, **kwargs):
        return iter(())

    backend = _make_fake_native_backend({'basic_parse_gen': native_basic_parse_gen})
    with pytest.raises(ValueError):
        backend['basic_parse'](b'[]', skip_subtrees=['a'])
    # ... but a false-y value is simply ignored
    assert [] == list(backend['basic_parse'](b'[]', skip_subtrees=None))
