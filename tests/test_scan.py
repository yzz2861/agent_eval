"""Test tolerant cache scanning and conditional quarantine."""

import os
import zlib

import pytest

import diskcache as dc


def corrupt_value(cache, key, data=b'not-zlib-data'):
    """Corrupt the stored value while preserving the key and row version."""
    db_key, raw = cache.disk.put(key)
    cache._sql(
        'UPDATE Cache SET value = ? WHERE key = ? AND raw = ?',
        (data, db_key, raw),
    )


def make_cache(directory, **kwargs):
    return dc.Cache(directory, disk=dc.JSONDisk, **kwargs)


def test_scan_strict_by_default(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['bad'] = 'bad'
    corrupt_value(cache, 'bad')
    cache['good'] = 'good'

    with pytest.raises(zlib.error):
        list(cache.scan())

    cache.close()


def test_scan_tolerant_continues_same_shard(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['a'] = 'alpha'
    cache['bad'] = 'bad'
    corrupt_value(cache, 'bad')
    cache['z'] = 'zeta'

    scan = cache.scan(ignore_errors=True)
    records = list(scan)

    assert [record.key for record in records] == ['a', 'bad', 'z']
    assert [record.status for record in records] == [
        dc.SCAN_OK,
        dc.SCAN_DECODE_ERROR,
        dc.SCAN_OK,
    ]
    assert [record.value for record in records] == ['alpha', None, 'zeta']
    assert [record.key for record in scan.decode_errors] == ['bad']
    assert not scan.missing
    assert not scan.replacements

    for key, value in scan.records:
        if key == 'a':
            assert value == 'alpha'

    cache.close()


def test_scan_reports_missing_backing_file(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory, disk_min_file_size=10)
    cache['a'] = 'alpha'
    cache['gone'] = 'x' * 100
    cache['z'] = 'zeta'

    with cache.get('gone', read=True) as reader:
        filename = reader.name

    os.remove(filename)

    scan = cache.scan(ignore_errors=True)
    records = list(scan)

    assert [record.status for record in records] == [
        dc.SCAN_OK,
        dc.SCAN_MISSING,
        dc.SCAN_OK,
    ]
    assert [record.key for record in scan.missing] == ['gone']
    assert [record.key for record in scan.decode_errors] == []
    assert [record.value for record in records] == ['alpha', None, 'zeta']

    cache.close()


def test_scan_old_file_format_does_not_stop_iteration(tmp_path):
    directory = str(tmp_path / 'cache')

    old = dc.Cache(directory, disk=dc.Disk)
    old['first'] = 'old'
    old['second'] = 'older'
    old['third'] = 'oldest'
    old.close()

    cache = make_cache(directory)
    scan = cache.scan(ignore_errors=True)
    records = list(scan)

    assert len(records) == 3
    assert all(record.status == dc.SCAN_DECODE_ERROR for record in records)
    assert len(scan.decode_errors) == 3

    cache.close()


def test_scan_quarantines_unchanged_bad_record(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['a'] = 'alpha'
    cache['bad'] = 'bad'
    corrupt_value(cache, 'bad')
    cache['z'] = 'zeta'

    scan = cache.scan(ignore_errors=True, quarantine=True)
    records = list(scan)

    assert [record.key for record in records] == ['a', 'bad', 'z']
    assert [record.key for record in scan.quarantined] == ['bad']
    assert scan.quarantine_rejected == []
    assert list(cache.iterkeys()) == ['a', 'z']
    assert cache.get('bad') is None

    cache.close()


def test_scan_paused_quarantine_rejected_by_replacement(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['a'] = 'alpha'
    cache['bad'] = 'bad'
    corrupt_value(cache, 'bad')
    cache['z'] = 'zeta'

    scan = cache.scan(ignore_errors=True, quarantine=True)
    yielded = []

    for record in scan:
        yielded.append(record.key)

        if record.key == 'bad' and record.status == dc.SCAN_DECODE_ERROR:
            other = make_cache(directory)
            other['bad'] = 'healed'
            other.close()

    assert yielded == ['a', 'bad', 'z']
    assert scan.quarantined == []
    assert [record.key for record in scan.quarantine_rejected] == ['bad']
    assert [record.key for record in scan.replacements] == ['bad']

    bad = scan.decode_errors[0]
    assert bad.quarantined is False
    assert bad.quarantine_rejected is True
    assert bad.replaced is True

    assert cache.get('bad') == 'healed'
    assert cache.get('a') == 'alpha'
    assert cache.get('z') == 'zeta'

    cache.close()


def test_scan_detects_replacement_before_yield(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['bad'] = 'bad'
    corrupt_value(cache, 'bad')

    original_fetch = cache.disk.fetch

    def racing_fetch(mode, filename, value, read):
        if value == b'not-zlib-data':
            other = make_cache(directory)
            other['bad'] = 'healed'
            other.close()
        return original_fetch(mode, filename, value, read)

    cache.disk.fetch = racing_fetch
    scan = cache.scan(ignore_errors=True)
    records = list(scan)

    assert len(records) == 1
    assert records[0].status == dc.SCAN_REPLACED
    assert records[0].value == 'healed'
    assert records[0].replaced is True
    assert [record.key for record in scan.replacements] == ['bad']
    assert cache.get('bad') == 'healed'

    cache.close()


def test_quarantine_requires_matching_version(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['key'] = 'old'

    scan = cache.scan(ignore_errors=True)
    record = next(scan)
    assert record.status == dc.SCAN_OK

    assert cache.quarantine(record) is True
    assert cache.get('key') is None
    assert record.quarantine() is True

    other = make_cache(directory)
    other['key'] = 'new'
    other.close()

    stale = record.version
    assert cache.quarantine(rowid=record.rowid, version=stale) is False
    assert cache.get('key') == 'new'

    cache.close()


def test_scan_record_quarantine_method(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['a'] = 'alpha'
    cache['bad'] = 'bad'
    corrupt_value(cache, 'bad')
    cache['z'] = 'zeta'

    scan = cache.scan(ignore_errors=True)
    records = list(scan)
    bad = next(record for record in records if record.key == 'bad')

    assert bad.quarantine() is True
    assert bad.quarantined is True
    assert cache.get('bad') is None
    assert cache.get('a') == 'alpha'
    assert cache.get('z') == 'zeta'

    cache.close()


def test_scan_record_quarantine_rejected_explicit(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['bad'] = 'bad'
    corrupt_value(cache, 'bad')

    scan = cache.scan(ignore_errors=True)
    bad = next(scan)
    assert bad.status == dc.SCAN_DECODE_ERROR

    other = make_cache(directory)
    other['bad'] = 'healed'
    other.close()

    assert bad.quarantine() is False
    assert bad.quarantined is False
    assert bad.quarantine_rejected is True
    assert bad.replaced is True
    assert cache.get('bad') == 'healed'

    cache.close()


def test_scan_quarantine_rejected_when_row_deleted(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory, disk_min_file_size=10)
    cache['gone'] = 'x' * 100

    with cache.get('gone', read=True) as reader:
        filename = reader.name

    os.remove(filename)

    scan = cache.scan(ignore_errors=True, quarantine=True)

    for record in scan:
        if record.key == 'gone':
            other = make_cache(directory, disk_min_file_size=10)
            other.delete('gone')
            other.close()

    assert [record.key for record in scan.missing] == ['gone']
    assert [record.key for record in scan.quarantine_rejected] == ['gone']
    assert scan.quarantined == []
    assert scan.replacements == []
    assert cache.get('gone') is None

    cache.close()


def test_quarantine_by_key(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)
    cache['key'] = 'old'

    scan = cache.scan(ignore_errors=True)
    record = next(scan)

    assert cache.quarantine('key', version=record.version) is True
    assert cache.get('key') is None
    assert cache.quarantine('absent') is False

    cache['other'] = 'value'
    assert cache.quarantine('other') is True

    with pytest.raises(ValueError):
        cache.quarantine()

    cache['both'] = 'both'
    record = next(cache.scan())
    assert cache.quarantine(
        record, version=record.version, rowid=record.rowid
    ) is True

    cache.close()


def test_scan_reverse(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)

    for key in 'abc':
        cache[key] = key

    forward = [record.key for record in cache.scan()]
    reverse = [record.key for record in cache.scan(reverse=True)]

    assert forward == ['a', 'b', 'c']
    assert reverse == ['c', 'b', 'a']

    cache.close()


def test_fanout_scan_continues_after_bad_shard(tmp_path):
    directory = str(tmp_path / 'fanout')
    fanout = dc.FanoutCache(directory, shards=4, disk=dc.JSONDisk)

    keys = list(range(20))

    for key in keys:
        fanout[key] = key

    bad = next(key for key in keys if fanout._hash(key) % 4 == 0)
    shard = fanout._shards[fanout._hash(bad) % 4]
    corrupt_value(shard, bad)

    scan = fanout.scan(ignore_errors=True)
    records = list(scan)

    assert len(records) == len(keys)
    assert {record.shard for record in records} == set(range(4))
    assert {record.key for record in records} == set(keys)
    assert [record.key for record in scan.decode_errors] == [bad]
    assert {record.value for record in records if record.ok} == {
        key for key in keys if key != bad
    }
    assert scan.records == records
    assert scan.misses == []
    assert scan.errors == scan.decode_errors
    assert scan.replaced == scan.replacements
    assert scan.quarantined == []
    assert scan.quarantine_rejected == []

    fanout.close()


def test_scan_empty_cache(tmp_path):
    directory = str(tmp_path / 'cache')
    cache = make_cache(directory)

    scan = cache.scan(ignore_errors=True)
    records = list(scan)

    assert records == []
    assert scan.missing == []
    assert scan.decode_errors == []
    assert scan.replacements == []

    cache.close()
