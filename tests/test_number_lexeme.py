"""Tests for delivering number lexemes alongside converted values."""

import sys
from decimal import Decimal

import pytest

import ijson


JSON = (
    b'{"readings": ['
    b'{"value": 1.2300},'
    b'{"value": 1.2300e0},'
    b'{"value": 1.23E+0}'
    b'], "other": 2.5000}'
)


def test_items_deliver_lexeme_and_value_at_same_path(adaptor):
    pairs = adaptor.items(JSON, 'readings.item.value', number_lexeme=True)
    assert [pair.lexeme for pair in pairs] == ['1.2300', '1.2300e0', '1.23E+0']
    assert all(pair.value == Decimal('1.23') for pair in pairs)


def test_kvitems_support_paths_relative_to_prefix(adaptor):
    pairs = adaptor.kvitems(JSON, 'readings.item', number_lexeme='value')
    assert [key for key, _ in pairs] == ['value', 'value', 'value']
    assert [token.lexeme for _, token in pairs] == ['1.2300', '1.2300e0', '1.23E+0']
    assert all(token.value == Decimal('1.23') for _, token in pairs)


def test_parse_only_wraps_selected_numbers(adaptor):
    events = adaptor.parse(JSON, number_lexeme='readings.item.value')
    numbers = [(prefix, value) for prefix, event, value in events if event == 'number']
    assert numbers == [
        ('readings.item.value', ijson.NumberLexeme('1.2300', Decimal('1.2300'))),
        ('readings.item.value', ijson.NumberLexeme('1.2300e0', Decimal('1.2300'))),
        ('readings.item.value', ijson.NumberLexeme('1.23E+0', Decimal('1.23'))),
        ('other', Decimal('2.5000')),
    ]


def test_number_lexeme_is_tuple_and_mapping_like():
    token = ijson.NumberLexeme('1.2300', Decimal('1.2300'))
    lexeme, value = token
    assert (lexeme, value) == ('1.2300', Decimal('1.2300'))
    assert token['lexeme'] == '1.2300'
    assert token['value'] == Decimal('1.2300')
    assert token == {'lexeme': '1.2300', 'value': Decimal('1.2300')}


def test_very_large_exponent_uses_decimal_or_float_semantics(adaptor):
    json = b'{"big": {"huge": 1e400, "negative": -1e400}}'
    huge = adaptor.items(json, 'big.huge', number_lexeme=True)
    negative = adaptor.items(json, 'big.negative', number_lexeme=True)
    assert huge == [ijson.NumberLexeme('1e400', Decimal('1E+400'))]
    assert negative == [ijson.NumberLexeme('-1e400', Decimal('-1E+400'))]

    with pytest.raises(ijson.NumberConversionError, match="big.huge") as exc:
        adaptor.items(json, 'big.huge', number_lexeme=True, use_float=True)
    assert 'float overflow' in str(exc.value)


@pytest.mark.skipif(not hasattr(sys, 'get_int_max_str_digits'),
                    reason='no int max str digits limit')
def test_bad_integer_error_reports_json_path(adaptor):
    digits = b'1' * (sys.get_int_max_str_digits() + 1)
    json = b'{"deep": {"bad": ' + digits + b'}}'
    with pytest.raises(ValueError, match="deep.bad") as exc:
        adaptor.items(json, 'deep.bad', number_lexeme=True)
    assert isinstance(exc.value, ijson.NumberConversionError)
    assert 'integer string conversion' in str(exc.value)


@pytest.mark.parametrize('bad', [b'01', b'+1', b'1e', b'1.'])
def test_malformed_number_error_reports_json_path(adaptor, bad):
    json = b'{"deep": {"bad": ' + bad + b'}}'
    with pytest.raises(ijson.NumberConversionError, match="deep.bad") as exc:
        adaptor.parse(json, number_lexeme='deep.bad')
    assert exc.value.path == 'deep.bad'


def test_raw_numbers_are_available_from_basic_parse(adaptor):
    events = adaptor.basic_parse(b'[1.2300, 1e400]', raw_numbers=True)
    assert [value for event, value in events if event == 'number'] == ['1.2300', '1e400']


def test_iterable_event_pipelines_support_number_lexeme():
    json = b'{"a": {"b": 1.2300}, "c": 2}'
    parsed = ijson.parse(ijson.basic_parse(json), number_lexeme='a.b')
    numbers = [(prefix, value) for prefix, event, value in parsed if event == 'number']
    assert numbers == [
        ('a.b', ijson.NumberLexeme('1.2300', Decimal('1.2300'))),
        ('c', 2),
    ]
    assert list(ijson.items(ijson.parse(json), 'a.b', number_lexeme=True)) == [
        ijson.NumberLexeme('1.2300', Decimal('1.2300'))
    ]
    assert list(ijson.kvitems(ijson.parse(json), 'a', number_lexeme='b')) == [
        ('b', ijson.NumberLexeme('1.2300', Decimal('1.2300')))
    ]
