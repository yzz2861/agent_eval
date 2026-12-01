import pytest

from tinydb import TinyDB, where
from tinydb.storages import JSONStorage, MemoryStorage
from tinydb.table import Table


def test_memory_commit_updates_multiple_tables():
    db = TinyDB(storage=MemoryStorage)
    params = db.table('machine_params')
    assembly = db.table('assembly')

    with db.transaction() as tx:
        param_id = params.insert({'name': 'spindle', 'rpm': 1200})
        tx.table('assembly').insert({
            'part': param_id,
            'parent': None,
        })

    assert params.get(where('name') == 'spindle')['rpm'] == 1200
    relation = assembly.get(where('part') == param_id)
    assert relation is not None
    assert relation.doc_id == 1
    assert db.tables() == {'machine_params', 'assembly'}


def test_storage_level_transaction_with_direct_tables():
    storage = MemoryStorage()
    params = Table(storage, 'machine_params')
    assembly = Table(storage, 'assembly')

    with storage.transaction():
        param_id = params.insert({'name': 'spindle'})
        assembly.insert({'part': param_id})

    assert params.get(where('name') == 'spindle') is not None
    assert assembly.get(where('part') == param_id) is not None


def test_database_storage_transaction_delegates_to_database():
    db = TinyDB(storage=MemoryStorage)

    with db.storage.transaction():
        db.table('machine_params').insert({'name': 'spindle'})
        db.table('assembly').insert({'part': 1})

    assert db.table('machine_params').all() == [{'name': 'spindle'}]
    assert db.table('assembly').all() == [{'part': 1}]


def test_transaction_rolls_back_both_tables():
    db = TinyDB(storage=MemoryStorage)
    params = db.table('machine_params')
    assembly = db.table('assembly')

    with pytest.raises(RuntimeError, match='abort'):
        with db.transaction() as tx:
            params.insert({'name': 'new'})
            tx.table('assembly').insert({'part': 1})
            raise RuntimeError('abort')

    assert params.all() == []
    assert assembly.all() == []
    assert db.tables() == set()


def test_transaction_invalidates_query_cache():
    db = TinyDB(storage=MemoryStorage)
    params = db.table('machine_params')
    params.insert({'name': 'spindle', 'state': 'old'})

    query = where('state') == 'old'
    assert params.search(query)[0].doc_id == 1
    assert query in params._query_cache

    with db.transaction():
        params.update({'state': 'new'}, where('name') == 'spindle')

    assert params.search(query) == []
    assert params.get(where('name') == 'spindle')['state'] == 'new'


def test_failed_commit_is_not_visible_after_reopen(tmp_path):
    path = tmp_path / 'maintenance.json'
    db = TinyDB(path, storage=JSONStorage)
    params = db.table('machine_params')
    assembly = db.table('assembly')
    params.insert({'name': 'base'})

    other = TinyDB(path, storage=JSONStorage)

    tx = db.begin()
    param_id = tx.table('machine_params').insert({'name': 'staged'})
    tx.table('assembly').insert({'part': param_id})

    real_write = db.storage.write
    calls = 0

    def failing_write(data):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise IOError('forced write failure')
        return real_write(data)

    db.storage.write = failing_write

    with pytest.raises(IOError, match='forced'):
        tx.commit()

    assert tx.active

    reopened = TinyDB(path, storage=JSONStorage)
    try:
        assert reopened.table('machine_params').all() == [{'name': 'base'}]
        assert reopened.table('assembly').all() == []
    finally:
        reopened.close()

    # Another instance commits while the transaction is waiting to retry.
    other_id = other.table('machine_params').insert({'name': 'concurrent'})
    assert other_id == 2

    db.storage.write = real_write
    tx.commit()

    params = db.table('machine_params')
    assembly = db.table('assembly')
    staged = params.get(where('name') == 'staged')
    assert staged.doc_id == 3
    relation = assembly.get(where('part') == staged.doc_id)
    assert relation is not None
    assert params.get(where('name') == 'concurrent').doc_id == 2

    db.close()
    other.close()

    reopened = TinyDB(path, storage=JSONStorage)
    try:
        names = {doc['name'] for doc in reopened.table('machine_params')}
        assert names == {'base', 'concurrent', 'staged'}
        relation = reopened.table('assembly').get(
            where('part') == staged.doc_id
        )
        assert relation is not None
    finally:
        reopened.close()


def test_memory_retry_rebases_without_losing_other_instance():
    storage = MemoryStorage()
    db1 = TinyDB(storage=storage)
    db2 = TinyDB(storage=storage)

    db1.table('machine_params').insert({'name': 'base'})

    tx = db1.begin()
    params = tx.table('machine_params')
    param_id = params.insert({'name': 'staged'})
    tx.table('assembly').insert({'part': param_id})

    real_write = storage.write
    calls = 0

    def failing_write(data):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise IOError('forced write failure')
        return real_write(data)

    storage.write = failing_write

    with pytest.raises(IOError, match='forced'):
        tx.commit()

    assert db2.table('machine_params').insert({'name': 'concurrent'}) == 2

    storage.write = real_write
    tx.commit()

    names = {doc['name'] for doc in db1.table('machine_params')}
    assert names == {'base', 'concurrent', 'staged'}

    relation = db1.table('assembly').get(where('part') == 3)
    assert relation is not None


def test_query_cache_sees_other_instance_commit(tmp_path):
    path = tmp_path / 'cache.json'
    db1 = TinyDB(path, storage=JSONStorage)
    db1.table('machine_params').insert({'name': 'spindle', 'state': 'old'})

    db2 = TinyDB(path, storage=JSONStorage)
    params = db2.table('machine_params')
    query = where('state') == 'old'
    assert params.search(query)[0].doc_id == 1
    assert query in params._query_cache

    with db1.transaction():
        db1.table('machine_params').update(
            {'state': 'new'}, where('name') == 'spindle'
        )

    assert params.search(query) == []
    assert params.get(where('name') == 'spindle')['state'] == 'new'

    db1.close()
    db2.close()
