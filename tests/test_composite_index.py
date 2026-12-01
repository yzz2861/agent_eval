"""
Tests for explicit composite indexes and the query optimizer.

The domain scenario is a library of aircraft fault records queried by
aircraft model (equality prefix) and reporting time (one range field).
These tests verify result parity with the ordinary full scan, reduced
record access, and correctness under missing fields, mixed types and all
table mutation paths.
"""

import random

import pytest

from tinydb import TinyDB, where
from tinydb import Index as TopLevelIndex, create_index as create_index_fn
from tinydb.index import Index as IndexAlias
from tinydb.indexes import (
    UNCONSTRAINED,
    CompositeIndex,
    SortKey,
    create_index,
    plan_query,
)
import tinydb.table as table_module
from tinydb.storages import JSONStorage, MemoryStorage


BOUNDARY = 1000


def doc_ids(docs):
    return [doc.doc_id for doc in docs]


def run_index_and_scan(table, cond):
    """Run ``cond`` via the optimizer and via the forced scan.

    Returns ``(indexed_docs, scanned_docs, index_stats, scan_stats)``.
    """
    indexed = table.search(cond)
    index_stats = dict(table.last_search_stats)
    scanned = table.scan(cond)
    scan_stats = dict(table.last_search_stats)
    return indexed, scanned, index_stats, scan_stats


def build_fault_rows():
    rows = [
        {'aircraft': 'A320', 'time': 900, 'fault': 'hydraulic'},
        {'aircraft': 'A320', 'time': 950, 'fault': 'avionics'},
        {'aircraft': 'A320', 'time': 999, 'fault': 'engine'},
        {'aircraft': 'A320', 'time': BOUNDARY, 'fault': 'boundary-a'},
        {'aircraft': 'A320', 'time': BOUNDARY, 'fault': 'boundary-b'},
        {'aircraft': 'A320', 'time': 1001, 'fault': 'landing-gear'},
        {'aircraft': 'A320', 'time': 1050, 'fault': 'sensor'},
        {'aircraft': 'A320', 'time': 1100, 'fault': 'fuel'},
        {'aircraft': 'B737', 'time': 900, 'fault': 'b737-900'},
        {'aircraft': 'B737', 'time': BOUNDARY, 'fault': 'b737-boundary'},
        {'aircraft': 'C919', 'time': 1200, 'fault': 'c919-1200'},
    ]
    models = ['A320', 'B737', 'C919']
    for i in range(360):
        rows.append({
            'aircraft': models[i % 3],
            'time': 2000 + i,
            'fault': f'padding-{i}',
        })
    return rows


def make_db(storage_kind, tmp_path):
    if storage_kind == 'json':
        return TinyDB(tmp_path / 'faults.db', storage=JSONStorage)
    return TinyDB(storage=MemoryStorage)


@pytest.mark.parametrize('storage_kind', ['memory', 'json'])
def test_boundary_record_update_before_and_after(storage_kind, tmp_path):
    """The headline scenario: query around a range boundary before and
    after updating a boundary record; index and scan agree while the
    index visits fewer records.
    """
    db = make_db(storage_kind, tmp_path)
    table = db.table('fault_records')
    table.insert_multiple(build_fault_rows())

    index = table.create_index(['aircraft', 'time'], name='model_time')
    assert isinstance(index, CompositeIndex)
    assert index.field_names == ('aircraft', 'time')
    assert IndexAlias is CompositeIndex

    query = (where('aircraft') == 'A320') & (where('time') >= BOUNDARY)

    # --- query before the boundary update ---
    before_index, before_scan, before_stats, before_scan_stats = \
        run_index_and_scan(table, query)

    assert doc_ids(before_index) == doc_ids(before_scan)
    assert before_index == before_scan
    assert before_stats['mode'] == 'index'
    assert before_stats['index'] == 'model_time'
    assert before_stats['matched'] == len(before_index)
    assert before_stats['index_entries_visited'] == index.last_visited
    # The index accesses a strict subset of the records the scan visits.
    assert before_stats['index_entries_visited'] < len(table)
    assert before_stats['examined'] < before_scan_stats['examined'] == len(table)

    boundary_ids = [
        doc.doc_id for doc in table.all()
        if doc['aircraft'] == 'A320' and doc['time'] == BOUNDARY
    ]
    assert len(boundary_ids) == 2
    assert set(boundary_ids).issubset(set(doc_ids(before_index)))

    # Update a record sitting exactly on the range boundary, moving it
    # below the boundary.
    moved_id = boundary_ids[0]
    updated = table.update({'time': 100}, doc_ids=[moved_id])
    assert updated == [moved_id]

    # --- query after the boundary update ---
    after_index, after_scan, after_stats, after_scan_stats = \
        run_index_and_scan(table, query)

    assert doc_ids(after_index) == doc_ids(after_scan)
    assert after_index == after_scan
    assert moved_id not in doc_ids(after_index)
    assert before_stats['matched'] - after_stats['matched'] == 1
    assert after_stats['mode'] == 'index'
    assert after_stats['index_entries_visited'] < len(table)
    assert after_stats['examined'] < after_scan_stats['examined'] == len(table)
    # Cumulative and last-lookup counters are both available.
    assert index.accessed >= after_stats['index_entries_visited']
    assert index.last_accessed == after_stats['index_entries_visited']

    # The incremental index matches a full rebuild after the mutation.
    table.rebuild_index('model_time')
    rebuilt = table.search(query)
    assert doc_ids(rebuilt) == doc_ids(after_scan)

    db.close()


def test_boundary_update_into_range_and_prefix_change():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('faults')
    table.insert_multiple([
        {'aircraft': 'A320', 'time': 9, 'fault': 'below'},
        {'aircraft': 'A320', 'time': 10, 'fault': 'boundary'},
        {'aircraft': 'A320', 'time': 50, 'fault': 'inside'},
        {'aircraft': 'B737', 'time': 50, 'fault': 'other-model'},
    ])
    table.create_index(['aircraft', 'time'])

    range_query = (where('aircraft') == 'A320') & (where('time') >= 10)
    assert doc_ids(table.search(range_query)) == [2, 3]
    assert doc_ids(table.scan(range_query)) == [2, 3]

    # Move the record just below the boundary onto the boundary.
    table.update({'time': 10}, doc_ids=[1])
    assert doc_ids(table.search(range_query)) == [1, 2, 3]
    assert doc_ids(table.scan(range_query)) == [1, 2, 3]

    # Change the equality-prefix value of an in-range record.
    table.update({'aircraft': 'B737'}, doc_ids=[3])
    assert doc_ids(table.search(range_query)) == [1, 2]
    assert doc_ids(table.scan(range_query)) == [1, 2]

    b737_query = (where('aircraft') == 'B737') & (where('time') >= 10)
    assert doc_ids(table.search(b737_query)) == [3, 4]
    assert doc_ids(table.scan(b737_query)) == [3, 4]


def test_missing_fields_and_mixed_types():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('faults')
    table.insert_multiple([
        # A320: numeric range values (int and float mixed).
        {'aircraft': 'A320', 'time': 100},
        {'aircraft': 'A320', 'time': 101.5},
        {'aircraft': 'A320', 'time': 102},
        {'aircraft': 'A320', 'time': 200.5},
        {'aircraft': 'A320'},  # missing range field
        # B737: ISO string range values.
        {'aircraft': 'B737', 'time': '2024-01-01'},
        {'aircraft': 'B737', 'time': '2024-02-15'},
        {'aircraft': 'B737', 'time': '2024-12-31'},
        # Edge buckets: missing / None / differently-typed prefix values.
        {'aircraft': 'EDGE', 'time': None},
        {'aircraft': 'EDGE'},  # missing both prefix and range
        {'aircraft': None, 'time': 200},
        {'aircraft': 320, 'time': 300},  # numeric prefix (mixed types)
        {'time': 300},  # missing aircraft
        {'aircraft': 'WEIRD', 'time': ['not', 'scalar']},
        {},  # completely empty document
    ])
    index = table.create_index(['aircraft', 'time'])
    assert len(index) == len(table) == 15

    # SortKey provides a total order across unrelated value types.
    ordered = sorted([SortKey(v) for v in [1, 'x', None, 2.0, b'y', True, 'a']])
    ranks = [key.rank for key in ordered]
    assert ranks == sorted(ranks)

    queries = [
        where('aircraft') == 'A320',
        where('aircraft') == 'B737',
        where('aircraft') == 'EDGE',
        where('aircraft') == None,  # noqa: E711 - explicit None comparison
        where('aircraft') == 320,
        where('time') == 100,
        where('time') == 300,
        (where('aircraft') == 'A320') & (where('time') >= 100),
        (where('aircraft') == 'A320') & (where('time') > 100.5),
        (where('aircraft') == 'A320') & (where('time') < 200),
        (where('aircraft') == 'A320') & (where('time') <= 102),
        (where('aircraft') == 'B737') & (where('time') >= '2024-01-01'),
        (where('aircraft') == 'B737') & (where('time') < '2024-12-31'),
        where('aircraft').exists(),
    ]
    for cond in queries:
        indexed, scanned, index_stats, scan_stats = run_index_and_scan(
            table, cond
        )
        assert doc_ids(indexed) == doc_ids(scanned), cond
        assert indexed == scanned, cond
        if index_stats['mode'] == 'index':
            assert index_stats['matched'] == len(indexed)

    # Missing-field documents never match a range predicate.
    missing_range_q = (where('aircraft') == 'A320') & (where('time') >= 0)
    assert 5 not in doc_ids(table.search(missing_range_q))
    assert doc_ids(table.search(missing_range_q)) == [1, 2, 3, 4]


def test_update_paths_keep_index_consistent():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('t')
    table.insert_multiple([
        {'model': 'A', 'ts': 1, 'v': 1},
        {'model': 'A', 'ts': 2, 'v': 1},
        {'model': 'B', 'ts': 3, 'v': 1},
    ])
    index = table.create_index(['model', 'ts'])
    q = (where('model') == 'A') & (where('ts') >= 1)
    assert doc_ids(table.search(q)) == [1, 2]

    # Mapping update selected by query.
    table.update({'ts': 5}, where('model') == 'A')

    def parity(cond):
        indexed, scanned, _, _ = run_index_and_scan(table, cond)
        assert doc_ids(indexed) == doc_ids(scanned)
        return doc_ids(indexed)

    assert parity(q) == [1, 2]
    assert parity((where('model') == 'A') & (where('ts') == 5)) == [1, 2]
    assert parity((where('model') == 'A') & (where('ts') > 5)) == []
    assert parity(where('model') == 'A') == [1, 2]

    # Callable mutator selected by doc ids.
    table.update(lambda doc: doc.update({'ts': 2}), doc_ids=[1])
    q2 = (where('model') == 'A') & (where('ts') == 2)
    assert parity(q2) == [1]

    # update_multiple applies several conditional updates atomically.
    table.update_multiple([
        ({'ts': 10}, where('model') == 'A'),
        ({'model': 'A'}, where('ts') == 3),  # moves doc 3 from B to A
    ])
    q3 = (where('model') == 'A') & (where('ts') >= 10)
    assert parity(q3) == [1, 2]
    assert parity((where('model') == 'A') & (where('ts') == 3)) == [3]

    # Index bookkeeping matches a rebuild after all mutations.
    fresh = CompositeIndex('fresh', ['model', 'ts']).build(table._read_typed_table())
    assert set(index._doc_loc) == set(fresh._doc_loc)
    for doc_id, location in fresh._doc_loc.items():
        assert index._doc_loc[doc_id] == location


def test_delete_and_truncate_keep_index_consistent():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('t')
    table.insert_multiple([
        {'model': 'A', 'ts': i} for i in range(10)
    ] + [{'model': 'B', 'ts': i} for i in range(10)])
    index = table.create_index(['model', 'ts'])
    q = (where('model') == 'A') & (where('ts') >= 5)
    assert len(table.search(q)) == 5

    removed = table.remove(where('ts') >= 7)
    assert sorted(removed) == [8, 9, 10, 18, 19, 20]
    indexed, scanned, _, _ = run_index_and_scan(table, q)
    assert doc_ids(indexed) == doc_ids(scanned)
    assert doc_ids(table.search(q)) == [6, 7]  # ts 5, 6 (ids 6, 7)

    table.remove(doc_ids=[1, 2, 3])
    assert doc_ids(table.search(where('model') == 'A')) == [4, 5, 6, 7]

    table.truncate()
    assert len(table) == 0
    assert len(index) == 0
    assert table.search(where('model') == 'A') == []

    # Inserts after truncate work and are indexed.
    table.insert({'model': 'A', 'ts': 10})
    assert doc_ids(table.search(q)) == [1]
    assert index.describe()['documents'] == 1


def test_insert_multiple_with_documents_and_generator():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('t')
    table.create_index(['model', 'ts'])

    def documents():
        for i in range(5):
            yield {'model': 'A', 'ts': i}

    ids = table.insert_multiple(documents())
    assert ids == [1, 2, 3, 4, 5]

    # Explicit Document ids are respected and indexed.
    from tinydb.table import Document
    extra = table.insert_multiple([
        Document({'model': 'B', 'ts': 100}, doc_id=100),
        Document({'model': 'A', 'ts': 9}, doc_id=101),
    ])
    assert extra == [100, 101]

    q = (where('model') == 'A') & (where('ts') >= 3)
    indexed = table.search(q)
    scanned = table.scan(q)
    assert doc_ids(indexed) == doc_ids(scanned) == [4, 5, 101]


def test_optimizer_falls_back_for_custom_and_unsupported_queries():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('t')
    table.insert_multiple([
        {'model': 'A', 'ts': 1, 'note': 'alpha'},
        {'model': 'A', 'ts': 2, 'note': 'beta'},
        {'model': 'B', 'ts': 3, 'note': 'gamma'},
    ])
    table.create_index(['model', 'ts'])

    def custom_predicate(doc):
        return doc.get('note', '').startswith('al')

    unsupported = [
        where('note').test(lambda value: value.startswith('al')),
        where('note').matches(r'al.*'),
        where('note').search(r'be'),
        (where('model') == 'A') | (where('ts') == 3),
        ~(where('model') == 'B'),
        where('other') == 1,
        where('model') != 'A',
        where('model').exists(),
        custom_predicate,
    ]
    for cond in unsupported:
        docs = table.search(cond)
        stats = table.last_search_stats
        assert stats['mode'] == 'scan', cond
        assert stats['examined'] == len(table), cond
        # Results are still identical to a forced full scan.
        assert docs == table.scan(cond), cond

    # A query mixing an index predicate with a user test is not proven
    # equivalent to the index candidate path -> full scan fallback.
    mixed = (where('model') == 'A') & where('note').test(
        lambda value: value == 'alpha'
    )
    mixed_docs = table.search(mixed)
    assert table.last_search_stats['mode'] == 'scan'
    assert table.last_search_stats['examined'] == len(table)
    assert doc_ids(mixed_docs) == [1]
    assert doc_ids(table.scan(mixed)) == [1]


def test_planner_structure_and_index_selection():
    idx1 = CompositeIndex('model_ts', ['model', 'ts'])
    idx2 = CompositeIndex('code_ts', ['code', 'ts'])

    plan = plan_query(
        (where('model') == 'A') & (where('ts') >= 1), [idx1, idx2]
    )
    assert plan is not None and plan.index is idx1

    plan = plan_query(
        (where('code') == 'X') & (where('ts') <= 9), [idx1, idx2]
    )
    assert plan is not None and plan.index is idx2

    # Equality on the range field is a point lookup.
    plan = plan_query((where('model') == 'A') & (where('ts') == 5), [idx1])
    assert plan is not None
    assert ('==', SortKey(5)) in plan.range_bounds

    # Prefix-only equality uses the index without range bounds.
    plan = plan_query(where('model') == 'A', [idx1])
    assert plan is not None and plan.range_bounds == ()

    # Range without any prefix equality still plans (all prefix buckets).
    plan = plan_query(where('ts') > 0, [idx1])
    assert plan is not None and plan.prefix_keys == (UNCONSTRAINED,)

    assert plan_query(where('model').test(bool), [idx1]) is None
    assert plan_query((where('model') == 'A') | (where('ts') == 1), [idx1]) \
        is None
    assert plan_query(object(), [idx1]) is None


def test_index_api_styles_and_tinydb_forwarding():
    db = TinyDB(storage=MemoryStorage)
    # Forwarded to the default table via TinyDB.__getattr__.
    idx = db.create_index(['kind', 'ts'])
    assert idx.name == 'idx_kind__ts'
    db.insert({'kind': 'fault', 'ts': 1})
    default_query = where('kind') == 'fault'
    assert [d.doc_id for d in db.search(default_query)] == [1]
    assert db.last_search_stats['mode'] == 'index'
    assert db.last_search_stats['index'] == 'idx_kind__ts'

    table = db.table('named')
    # Name-first style and aliases.
    first = table.create_composite_index('by_kind_time', ['kind', 'ts'])
    assert first.name == 'by_kind_time'
    second = table.add_index(name='alias_idx', fields=['a', 'b'])
    assert second.name == 'alias_idx'
    third = table.index(['x', 'y'])
    assert third.name == 'idx_x__y'
    # Re-creating the same field list returns the same index.
    assert table.create_index(['x', 'y']) is third
    with pytest.raises(ValueError):
        table.create_index('by_kind_time', ['different', 'fields'])

    assert table.get_index('by_kind_time') is first
    assert table.get_index('missing') is None
    assert table.drop_index('alias_idx') is True
    assert table.drop_index('alias_idx') is False

    # Indexes can be declared through the table constructor kwargs.
    table2 = db.table('declared', indexes=[['model', 'time']])
    assert 'idx_model__time' in table2.indexes


def test_search_use_index_toggle_and_cache():
    db = TinyDB(storage=MemoryStorage)
    table = db.table('t')
    table.insert_multiple([{'m': 'A', 't': i} for i in range(20)])
    index = table.create_index(['m', 't'])
    q = (where('m') == 'A') & (where('t') >= 10)

    assert table.last_search_stats == {}
    docs = table.search(q)
    assert table.last_search_stats['mode'] == 'index'
    assert len(docs) == 10

    # Repeated identical search is served from the query cache.
    table.search(q)
    assert table.last_search_stats['mode'] == 'cache'

    # Forced scan bypasses the optimizer (and the query cache).
    table.clear_cache()
    table.search(q, use_index=False)
    assert table.last_search_stats['mode'] == 'scan'
    assert table.last_search_stats['examined'] == 20

    # A write invalidates the cache and the index stays correct.
    table.update({'t': 0}, doc_ids=[20])
    after = table.search(q)
    assert table.last_search_stats['mode'] == 'index'
    assert doc_ids(after) == list(range(11, 20))  # ids 11..19 (ts 10..18)
    assert doc_ids(table.scan(q)) == doc_ids(after)

    assert index.last_visited < 20


def test_randomized_parity_under_mutations():
    rng = random.Random(20261202)
    db = TinyDB(storage=MemoryStorage)
    table = db.table('fuzz')
    models = ['A', 'B', 'C']

    def random_doc():
        # All present range values are numeric so every range predicate is
        # comparable; missing fields are exercised by omitting keys.
        model = rng.choice(models + [None, 'MIX'])
        ts = rng.choice([
            rng.randint(0, 50),
            round(rng.uniform(0, 50), 2),
            rng.randint(0, 50),
        ])
        doc = {}
        if rng.random() > 0.1:
            doc['model'] = model
        if rng.random() > 0.1:
            doc['ts'] = ts
        doc['payload'] = rng.randint(0, 1000)
        return doc

    table.insert_multiple(random_doc() for _ in range(120))
    table.create_index(['model', 'ts'])

    safe_queries = [
        where('model') == 'A',
        where('model') == 'B',
        where('model') == 'C',
        where('model') == None,  # noqa: E711
        where('ts') == 1,
        (where('model') == 'A') & (where('ts') >= 0),
        (where('model') == 'A') & (where('ts') < 50),
        (where('model') == 'B') & (where('ts') >= 2),
        (where('model') == 'C') & (where('ts') <= 25),
        where('ts') > 10,
    ]
    for round_number in range(6):
        for cond in safe_queries:
            indexed = table.search(cond)
            scanned = table.scan(cond)
            assert doc_ids(indexed) == doc_ids(scanned), (
                round_number, cond, doc_ids(indexed), doc_ids(scanned)
            )

        # Mutate a random subset.
        all_ids = [doc.doc_id for doc in table.all()]
        for doc_id in rng.sample(all_ids, 12):
            choice = rng.randrange(4)
            if choice == 0:
                table.update({'ts': rng.randint(0, 60)}, doc_ids=[doc_id])
            elif choice == 1:
                table.update({'model': rng.choice(models)}, doc_ids=[doc_id])
            elif choice == 2:
                table.remove(doc_ids=[doc_id])
            else:
                table.update(lambda doc: doc.update({'payload': rng.randint(0, 9999)}),
                             doc_ids=[doc_id])
        for _ in range(10):
            table.insert(random_doc())

    # Final consistency check against a fresh index.
    fresh = CompositeIndex('fresh', ['model', 'ts']).build(
        table._read_typed_table()
    )
    assert sorted(table.indexes['idx_model__ts']._doc_loc) == sorted(fresh._doc_loc)
    for doc_id, location in fresh._doc_loc.items():
        assert table.indexes['idx_model__ts']._doc_loc[doc_id] == location


def test_public_alias_surface():
    # The same class is reachable through the package, table module and
    # the ``tinydb.index`` compatibility module.
    assert TopLevelIndex is CompositeIndex
    assert IndexAlias is CompositeIndex
    assert table_module.Index is CompositeIndex
    assert create_index is create_index_fn

    db = TinyDB(storage=MemoryStorage)
    table = db.table('t')
    table.insert_multiple([{'m': 'A', 't': i} for i in range(10)])

    # Module-level factory accepts the table as its first argument.
    index = create_index(table, ['m', 't'], name='factory_idx')
    assert index.name == 'factory_idx'
    assert table.get_index('factory_idx') is index

    q = (where('m') == 'A') & (where('t') >= 5)
    assert doc_ids(table.search(q)) == list(range(6, 11))
    assert table.last_search_stats['mode'] == 'index'

    # Stats expose the accessed-counter under several intuitive keys.
    stats = index.stats
    assert stats['entries_visited'] == stats['visited'] == stats['accessed'] \
        == stats['scanned']
    assert index.last_lookup['accessed'] == index.last_visited
    assert index.accessed == stats['entries_visited']
