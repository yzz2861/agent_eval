"""Test diskcache.pager diagnostic fanout scans."""

import json
import multiprocessing as mp
import os.path as op
import shutil
import sqlite3
import tempfile
import time

import pytest

import diskcache as dc


@pytest.fixture
def cache():
    with dc.FanoutCache(shards=4) as cache:
        yield cache
    shutil.rmtree(cache.directory, ignore_errors=True)


def _scan_all(cache, tag, limit=10, cursor=None):
    pages = []
    seen = []
    while True:
        page = cache.scan_page(tag, limit=limit, cursor=cursor)
        pages.append(page)
        seen.extend(record.key for record in page.records)
        cursor = page.cursor
        if page.done:
            return pages, seen


def test_epoch_increments_on_writes_only(cache):
    shard = cache._shards[cache._hash('a') % cache._count]
    baseline = shard.write_epoch()
    assert cache.set('a', 1, tag='t')
    assert shard.write_epoch() == baseline + 1
    assert cache.get('a') == 1
    assert shard.write_epoch() == baseline + 1
    cache.set('a', 2, tag='t')
    assert shard.write_epoch() == baseline + 2
    assert cache.delete('a')
    assert shard.write_epoch() == baseline + 3


def test_scan_page_ordering_and_size(cache):
    for number in range(37):
        cache.set('key-%03d' % number, number, tag='media')
    cache.set('other', 1, tag='other-tag')
    cache.set('untagged', 2)

    pages, keys = _scan_all(cache, 'media', limit=8)

    assert keys == sorted(keys)
    assert len(keys) == 37
    assert len(set(keys)) == 37
    assert [len(page.records) for page in pages[:-1]] == [8, 8, 8, 8]
    assert len(pages[-1].records) == 5
    assert all(page.shards for page in pages)


def test_scan_page_filters_tag_and_handles_none(cache):
    cache.set('a', 1, tag='one')
    cache.set('b', 2, tag='two')
    cache.set('c', 3)

    _pages_one, keys_one = _scan_all(cache, 'one')
    assert keys_one == ['a']

    _pages_none, keys_none = _scan_all(cache, None)
    assert keys_none == ['c']


def test_scan_empty_cache(cache):
    first = cache.scan_page('absent')
    assert first.records == []
    assert first.done
    assert first.revalidated == {}
    assert first.reset_shards == ()
    assert {
        status['state'] for status in first.shards.values()
    } == {'unknown'}

    second = cache.scan_page('absent', cursor=first.cursor)
    assert second.done
    assert {
        status['state'] for status in second.shards.values()
    } == {'stable'}


def test_cursor_resumes_without_duplicates(cache):
    for number in range(25):
        cache.set('key-%03d' % number, number, tag='media')

    first = cache.scan_page('media', limit=10)
    second = cache.scan_page('media', limit=10, cursor=first.cursor)
    third = cache.scan_page('media', limit=10, cursor=second.cursor)

    keys = [record.key for record in first.records]
    keys.extend(record.key for record in second.records)
    keys.extend(record.key for record in third.records)

    assert keys == sorted(set(keys))
    assert len(keys) == 25
    assert third.done

    # Resuming an exhausted cursor stays empty and reports stable shards.
    again = cache.scan_page('media', limit=10, cursor=third.cursor)
    assert again.records == []
    assert again.done
    assert {
        status['state'] for status in again.shards.values()
    } == {'stable'}


def test_cursor_is_json_serializable(cache):
    cache.set(b'blob-key', 1, tag='media')
    page = cache.scan_page('media', limit=10)
    payload = json.loads(page.cursor)
    assert payload['version'] == 1
    assert payload['tag'] == 'media'
    assert 'checkpoints' in payload
    assert 'baseline' in payload


def test_cursor_tag_mismatch_raises(cache):
    cache.set('a', 1, tag='one')
    page = cache.scan_page('one')
    with pytest.raises(ValueError):
        cache.scan_page('two', cursor=page.cursor)


def test_cursor_survives_reopen():
    directory = tempfile.mkdtemp()
    try:
        cache = dc.FanoutCache(directory, shards=4)
        for number in range(20):
            cache.set('key-%03d' % number, number, tag='media')

        first = cache.scan_page('media', limit=7)
        saved_cursor = first.cursor
        cache.close()

        reopened = dc.FanoutCache(directory, shards=4)
        second = reopened.scan_page(
            'media', limit=7, cursor=saved_cursor
        )
        assert [record.key for record in second.records] == [
            'key-%03d' % number for number in range(7, 14)
        ]
        reopened.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_revalidation_detects_changed_and_missing_keys(cache):
    for number in range(20):
        cache.set('key-%03d' % number, number, tag='media')

    first = cache.scan_page('media', limit=10)
    first_keys = [record.key for record in first.records]

    changed_key = first_keys[2]
    deleted_key = first_keys[6]
    cache.set(changed_key, 'new-value', tag='media')
    cache.delete(deleted_key)

    second = cache.scan_page('media', limit=10, cursor=first.cursor)

    assert second.revalidated[changed_key] == 'changed'
    assert second.revalidated[deleted_key] == 'missing'
    modified = {
        index: status['state']
        for index, status in second.shards.items()
        if status['state'] == 'modified'
    }
    assert modified
    assert cache.get(changed_key) == 'new-value'
    assert deleted_key not in cache


def test_clear_shard_reports_missing_keys(cache):
    for number in range(20):
        cache.set('key-%03d' % number, number, tag='media')

    first = cache.scan_page('media', limit=10)
    shard_index = first.records[0].shard
    old_keys = [
        record.key
        for record in first.records
        if record.shard == shard_index
    ]

    cache._shards[shard_index].clear(retry=True)
    second = cache.scan_page('media', limit=10, cursor=first.cursor)

    for key in old_keys:
        assert second.revalidated[key] == 'missing'


def test_recreated_shard_is_detected_as_reset():
    directory = tempfile.mkdtemp()
    try:
        cache = dc.FanoutCache(directory, shards=4)
        for number in range(20):
            cache.set('key-%03d' % number, number, tag='media')
        first = cache.scan_page('media', limit=10)
        cache.close()

        shutil.rmtree(op.join(directory, '001'))

        reopened = dc.FanoutCache(directory, shards=4)
        second = reopened.scan_page(
            'media', limit=10, cursor=first.cursor
        )
        assert 1 in second.reset_shards
        assert second.shards[1]['state'] == 'reset'
        reopened.close()
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def test_update_epoch_marks_pre_and_post_update(cache):
    for number in range(20):
        cache.set('key-%03d' % number, number, tag='media')

    baseline = cache.scan_epochs()
    first = cache.scan_page(
        'media', limit=5, update_epoch=baseline
    )
    assert {
        status['phase'] for status in first.shards.values()
    } == {'pre-update'}

    target_shard = cache._hash('fresh-000') % 4
    cache.set('fresh-000', 1, tag='media')

    # The baseline is embedded in the cursor and does not need repeating.
    second = cache.scan_page('media', limit=5, cursor=first.cursor)
    assert second.shards[target_shard]['phase'] == 'post-update'
    untouched = {
        index
        for index, status in second.shards.items()
        if status['phase'] == 'pre-update'
    }
    assert untouched == set(range(cache._count)) - {target_shard}


def test_mixed_key_types_match_sqlite_ordering(cache):
    keys = [
        b'blob-a',
        b'blob-b',
        'text-a',
        'text-b',
        7,
        3.5,
        ('composite', 1),
    ]
    for key in keys:
        cache.set(key, 1, tag='media')

    serialized = []
    for shard in cache._shards:
        rows = shard._sql(
            'SELECT key, raw FROM Cache WHERE tag IS ?'
            ' ORDER BY key ASC, raw ASC',
            ('media',),
        ).fetchall()
        for key, raw in rows:
            serialized.append((key, raw))

    con = sqlite3.connect(':memory:')
    con.execute('CREATE TABLE t (k, r INTEGER)')
    con.executemany('INSERT INTO t VALUES (?, ?)', serialized)
    expected_raw = con.execute(
        'SELECT k, r FROM t ORDER BY k ASC, r ASC'
    ).fetchall()
    expected = [
        cache._shards[0].disk.get(key, raw) for key, raw in expected_raw
    ]

    _pages, scanned = _scan_all(cache, 'media', limit=3)
    assert scanned == expected


def _concurrent_writer(directory):
    cache = dc.FanoutCache(directory, shards=4)
    for step in range(80):
        cache.set('stream-%04d' % step, step, tag='stream')
        if step >= 5:
            cache.delete('stream-%04d' % (step - 5))
        time.sleep(0.001)
    cache.close()


def test_scan_concurrent_with_background_process():
    directory = tempfile.mkdtemp()
    try:
        writer = mp.Process(target=_concurrent_writer, args=(directory,))
        writer.start()

        cache = dc.FanoutCache(directory, shards=4)
        cursor = None
        seen = []
        idle_rounds = 0

        while idle_rounds < 25:
            page = cache.scan_page('stream', limit=7, cursor=cursor)
            seen.extend(record.key for record in page.records)
            cursor = page.cursor
            if page.done:
                idle_rounds += 1
                time.sleep(0.01)
            else:
                idle_rounds = 0

        writer.join()
        cache.close()

        assert seen == sorted(seen)
        assert len(seen) == len(set(seen))
        assert seen  # The scan observed live data.
    finally:
        shutil.rmtree(directory, ignore_errors=True)
