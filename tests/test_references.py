import json

import pytest

import ijson

from ijson.references import (
    BudgetExceeded,
    InvalidRecord,
    Location,
    ReferenceResolver,
    ResolvedRecord,
    UndefinedReference,
    resolve_references,
)


def run(doc, **kwargs):
    return list(resolve_references(json.dumps(doc).encode(), **kwargs))


class ChunkedReader:
    '''File-like source that returns the payload in fixed-size chunks.'''

    def __init__(self, data, chunk_size):
        self.data = data
        self.chunk_size = chunk_size
        self.position = 0

    def read(self, size=-1):
        if size == 0:
            return b''
        if self.position >= len(self.data):
            return b''
        step = self.chunk_size if size is None or size < 0 else min(self.chunk_size, size)
        end = self.position + step
        chunk = self.data[self.position:end]
        self.position = end
        return chunk


def resolved(results):
    return [result for result in results if isinstance(result, ResolvedRecord)]


def undefined(results):
    return [result for result in results if isinstance(result, UndefinedReference)]


def test_resolves_records_after_table():
    results = run({
        'units': {'T1': {'symbol': 'mV'}, 'T2': {'symbol': 'A'}},
        'records': [
            {'sample': 'a', 'unit_id': 'T1'},
            {'sample': 'b', 'unit_id': 'T2'},
        ],
    })
    assert all(isinstance(result, ResolvedRecord) for result in results)
    assert results[0].unit == {'symbol': 'mV'}
    assert results[1].unit == {'symbol': 'A'}
    assert results[0].record == {
        'sample': 'a', 'unit_id': 'T1', 'unit': {'symbol': 'mV'},
    }
    assert results[0].unit_table_path == '$.units'
    assert results[0].location.path == '$.records[0]'
    assert results[0].reference_location.path == '$.records[0].unit_id'
    assert results[0].reference_location.event_index > results[0].location.event_index


def test_table_entries_can_be_any_json_value():
    results = run({
        'units': {
            'T1': [1, {'nested': True}],
            'T2': None,
            'T3': 12.5,
        },
        'records': [
            {'unit_id': 'T1'}, {'unit_id': 'T2'}, {'unit_id': 'T3'},
        ],
    })
    assert [result.unit for result in results] == [
        [1, {'nested': True}], None, 12.5,
    ]


def test_nested_group_reuses_outer_table():
    results = run({
        'units': {'T1': 'mV'},
        'groups': [
            {'records': [{'unit_id': 'T1'}]},
        ],
    })
    assert len(results) == 1
    assert results[0].unit == 'mV'
    assert results[0].unit_table_path == '$.units'
    assert results[0].location.path == '$.groups[0].records[0]'


def test_sibling_groups_redefine_same_identifier_independently():
    results = run({
        'units': {'T1': 'root-mV'},
        'groups': [
            {
                'units': {'T1': 'group-0-V'},
                'records': [{'group': 0, 'unit_id': 'T1'}],
            },
            {
                'units': {'T1': 'group-1-uV'},
                'records': [{'group': 1, 'unit_id': 'T1'}],
            },
        ],
        'records': [{'group': 'root', 'unit_id': 'T1'}],
    })
    assert [result.unit for result in results] == [
        'group-0-V', 'group-1-uV', 'root-mV',
    ]
    assert [result.unit_table_path for result in results] == [
        '$.groups[0].units', '$.groups[1].units', '$.units',
    ]


def test_inherit_true_layers_nested_tables():
    results = run({
        'units': {'T1': 'root-1', 'T2': 'root-2'},
        'groups': [{
            'units': {'T1': 'child-1'},
            'records': [{'unit_id': 'T1'}, {'unit_id': 'T2'}],
        }],
    }, inherit=True)
    assert [result.unit for result in results] == ['child-1', 'root-2']
    assert [result.unit_table_path for result in results] == [
        '$.groups[0].units', '$.units',
    ]


def test_nested_table_replaces_by_default():
    results = run({
        'units': {'T1': 'root'},
        'groups': [{
            'units': {'T2': 'child'},
            'records': [{'unit_id': 'T1'}],
        }],
    })
    assert len(results) == 1
    assert isinstance(results[0], UndefinedReference)
    assert results[0].reason == 'not_in_table'
    assert results[0].table_path == '$.groups[0].units'


def test_undefined_reference_has_locatable_result():
    results = run({
        'units': {'T1': 'mV'},
        'records': [
            {'unit_id': 'T1'},
            {'unit_id': 'NO-SUCH-UNIT'},
        ],
    })
    problem = undefined(results)[0]
    assert problem.unit_id == 'NO-SUCH-UNIT'
    assert problem.reason == 'not_in_table'
    assert problem.location.path == '$.records[1]'
    assert problem.reference_location.path == '$.records[1].unit_id'
    assert problem.reference_location.prefix == 'records.item.unit_id'
    assert problem.table_path == '$.units'


def test_missing_reference_field_and_missing_table_are_distinct():
    problem = undefined(run({
        'units': {'T1': 'mV'},
        'records': [{'sample': 'a'}],
    }))[0]
    assert problem.reason == 'missing_ref_field'
    assert problem.reference_location is None
    assert problem.location.path == '$.records[0]'

    problem = undefined(run({
        'records': [{'unit_id': 'T1'}],
    }))[0]
    assert problem.reason == 'no_table'
    assert problem.table_path is None
    assert problem.reference_location.path == '$.records[0].unit_id'


def test_budget_exceeded_is_locatable_and_drops_definition():
    results = run({
        'units': {'A': 1, 'B': 2, 'C': 3},
        'records': [{'unit_id': 'C'}, {'unit_id': 'A'}],
    }, max_entries=2)
    problems = [result for result in results if isinstance(result, BudgetExceeded)]
    assert len(problems) == 1
    problem = problems[0]
    assert problem.table_path == '$.units'
    assert problem.key == 'C'
    assert problem.limit == 2
    assert problem.occupants == 2
    assert problem.location.path == '$.units.C'
    assert problem.location.prefix == 'units.C'
    assert problem.scope_path == '$'

    records = resolved(results)
    assert len(records) == 1
    assert records[0].unit_id == 'A'
    assert records[0].unit == 1
    assert undefined(results)[0].reason == 'not_in_table'


def test_budget_rejects_every_excess_entry_with_one_result_each():
    units = {'K%02d' % index: index for index in range(20)}
    records = [{'unit_id': key} for key in units]
    results = run({'units': units, 'records': records}, max_entries=4)
    problems = [result for result in results if isinstance(result, BudgetExceeded)]
    assert len(problems) == len(units) - 4
    assert len(resolved(results)) == 4
    assert len(undefined(results)) == len(units) - 4
    assert {problem.key for problem in problems} == set(units) - {'K00', 'K01', 'K02', 'K03'}


def test_duplicate_definition_replaces_without_budget_error():
    payload = b'{"units": {"A": 1, "B": 2, "A": 3}, "records": [{"unit_id": "A"}]}'
    results = list(resolve_references(payload, max_entries=2))
    assert all(not isinstance(result, BudgetExceeded) for result in results)
    assert results[0].unit == 3


def test_zero_budget_is_explicit():
    results = run({
        'units': {'A': 1},
        'records': [{'unit_id': 'A'}],
    }, max_entries=0)
    assert isinstance(results[0], BudgetExceeded)
    assert results[0].limit == 0
    assert results[0].occupants == 0
    assert undefined(results)[0].reason == 'not_in_table'


@pytest.mark.parametrize('bad', [-1, 1.5, '10', True])
def test_invalid_budget_values_are_rejected(bad):
    with pytest.raises((TypeError, ValueError)):
        ReferenceResolver(max_entries=bad)


def test_non_object_record_is_reported_then_stream_continues():
    results = run({
        'units': {'T1': 'mV'},
        'records': [42, {'unit_id': 'T1'}],
    })
    assert isinstance(results[0], InvalidRecord)
    assert results[0].location.path == '$.records[0]'
    assert isinstance(results[1], ResolvedRecord)
    assert results[1].location.path == '$.records[1]'


def test_units_and_records_keys_inside_definitions_or_records_are_data():
    results = run({
        'units': {
            'T1': {'nested': {'units': {'X': 1}, 'records': [{'x': 2}]}},
        },
        'records': [
            {
                'unit_id': 'T1',
                'meta': {'units': {'T1': 'wrong'}, 'records': [{'x': 3}]},
            },
        ],
        'groups': [{'records': [{'unit_id': 'T1'}]}],
    })
    first, second = resolved(results)
    assert first.unit == {'nested': {'units': {'X': 1}, 'records': [{'x': 2}]}}
    assert second.unit == first.unit
    assert second.unit_table_path == '$.units'


def test_configurable_field_names():
    results = run({
        'probe_units': {'P1': {'symbol': 'kPa'}},
        'rows': [{'probe': 'P1', 'reading': 7}],
    }, table_key='probe_units', records_key='rows', ref_key='probe',
       unit_key='resolved_unit')
    assert len(results) == 1
    assert results[0].record['resolved_unit'] == {'symbol': 'kPa'}
    assert results[0].unit_id == 'P1'


def test_unit_key_none_leaves_record_untouched():
    results = run({
        'units': {'T1': 'mV'},
        'records': [{'unit_id': 'T1'}],
    }, unit_key=None)
    assert results[0].record == {'unit_id': 'T1'}
    assert results[0].unit == 'mV'


def test_chunked_input_produces_identical_results():
    doc = {
        'units': {'T1': 'mV', 'T2': {'symbol': 'A'}},
        'records': [
            {'unit_id': 'T1'},
            {'unit_id': 'NOPE'},
            {'unit_id': 'T2'},
        ],
        'groups': [{
            'units': {'T1': 'uV'},
            'records': [{'unit_id': 'T1'}],
        }],
    }
    payload = json.dumps(doc).encode()
    expected = run(doc)
    for chunk_size in (1, 3, 7, 64):
        assert list(resolve_references(ChunkedReader(payload, chunk_size))) == expected


def test_truncated_input_raises_after_completed_records():
    payload = b'{"units": {"T1": "mV"}, "records": [{"unit_id": "T1"}, {"unit_id": "T1"}'
    results = resolve_references(payload)
    first = next(results)
    assert isinstance(first, ResolvedRecord)
    second = next(results)
    assert isinstance(second, ResolvedRecord)
    with pytest.raises(ijson.IncompleteJSONError):
        next(results)


def test_stream_order_follows_input_order():
    results = run({
        'units': {'A': 1},
        'groups': [{
            'units': {'A': 2, 'B': 3, 'C': 4},
            'records': [{'unit_id': 'A'}],
        }],
        'records': [{'unit_id': 'A'}],
    }, max_entries=2)
    kinds = [type(result).__name__ for result in results]
    assert kinds == [
        'BudgetExceeded', 'ResolvedRecord', 'ResolvedRecord',
    ]
