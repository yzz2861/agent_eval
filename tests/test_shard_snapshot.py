"""Tests for controllable per-shard statistics snapshots."""

import json
import multiprocessing as mp
import os
import shutil
import zlib

import pytest

import diskcache as dc
from diskcache.snapshot import STATUS_ACTIVE, STATUS_STOPPED


pytestmark = pytest.mark.filterwarnings('ignore::Warning')


def route(key, shards=4):
    """Mirror Disk.hash for string keys: adler32(utf8) mod shards."""
    return (zlib.adler32(key.encode('utf-8')) & 0xFFFFFFFF) % shards


@pytest.fixture
def cache(tmp_path):
    fanout = dc.FanoutCache(str(tmp_path / 'fanout'), shards=4, timeout=10)
    try:
        yield fanout
    finally:
        fanout.close()
        shutil.rmtree(str(tmp_path / 'fanout'), ignore_errors=True)


def test_start_read_stop_lifecycle(cache):
    hot = ['hot-a', 'hot-b', 'hot-c', 'hot-d']
    for key in hot:
        cache.set(key, key.upper())
    routes = {key: route(key, 4) for key in hot}

    base = cache.start_shard_snapshot()
    assert base.status == STATUS_ACTIVE
    assert base.stale is False
    assert len(base.segments) == 1
    assert base.segments[0].opened_by == 'start'
    assert base.totals('hits') == 0

    for key in hot:
        assert cache.get(key) == key.upper()
        assert cache.get(key) == key.upper()
    assert cache.get('missing-1') is None
    assert cache.get('missing-2', default='dflt') == 'dflt'

    snap = cache.read_shard_snapshot()
    assert snap.status == STATUS_ACTIVE
    expected_hits = {shard: 0 for shard in range(4)}
    expected_misses = {shard: 0 for shard in range(4)}
    for key in hot:
        expected_hits[routes[key]] += 2
    expected_misses[route('missing-1', 4)] += 1
    expected_misses[route('missing-2', 4)] += 1

    for row in snap.rows:
        assert row.delta['hits'] == expected_hits[row.shard]
        assert row.delta['misses'] == expected_misses[row.shard]
        assert row.delta['evictions'] == 0
        assert row.delta['writes'] == 0

    final = cache.stop_shard_snapshot()
    assert final.status == STATUS_STOPPED
    assert final.stale is False
    assert final.segments[0].closed_by == 'stop'
    assert final.segments[0].deltas is not None

    stale = cache.read_shard_snapshot()
    assert stale.status == STATUS_STOPPED
    assert stale.stale is True
    assert stale.rows == final.rows
    assert stale.to_dict() == cache.read_shard_snapshot().to_dict()
    assert all(shard.reset('statistics') == 0 for shard in cache._shards)


def test_snapshot_read_is_side_effect_free(cache):
    cache.set('k', 'v')
    cache.start_shard_snapshot()
    assert cache.get('k') == 'v'

    hits_before = [shard.reset('hits') for shard in cache._shards]
    for _ in range(5):
        cache.read_shard_snapshot()
    hits_after = [shard.reset('hits') for shard in cache._shards]
    assert hits_before == hits_after

    # Normal access semantics are unchanged by snapshot reads.
    assert cache.get('k') == 'v'
    assert cache.get('absent') is None

    cache.stop_shard_snapshot()
    assert cache.get('k') == 'v'


def test_snapshot_read_does_not_update_access_metadata(tmp_path):
    fanout = dc.FanoutCache(
        str(tmp_path / 'lfu'),
        shards=2,
        timeout=10,
        eviction_policy='least-frequently-used',
    )
    try:
        fanout.set('hot', 1)
        fanout.start_shard_snapshot()
        assert fanout.get('hot') == 1

        def access_counts():
            return [
                shard._sql(
                    'SELECT access_count FROM Cache WHERE key = ?',
                    ('hot',),
                ).fetchall()
                for shard in fanout._shards
            ]

        before = access_counts()
        for _ in range(4):
            fanout.read_shard_snapshot()
        assert access_counts() == before

        snap = fanout.read_shard_snapshot()
        assert sum(row.delta['hits'] for row in snap.rows) == 1
        fanout.stop_shard_snapshot()
    finally:
        fanout.close()


def test_reset_closes_segment_and_restarts_at_zero(cache):
    cache.set('a', 1)
    cache.set('b', 2)

    cache.start_shard_snapshot()
    cache.get('a')

    reset_snapshot = cache.reset_shard_snapshot()
    assert reset_snapshot.status == STATUS_ACTIVE
    assert reset_snapshot.reset_count == 1
    assert len(reset_snapshot.segments) == 2

    first_segment = reset_snapshot.segments[0]
    assert first_segment.closed_by == 'reset'
    assert first_segment.deltas is not None
    assert sum(delta['hits'] for delta in first_segment.deltas) == 1
    # Baseline subtracted the two pre-window writes.
    assert sum(delta['writes'] for delta in first_segment.deltas) == 0

    assert all(shard.reset('hits') == 0 for shard in cache._shards)
    assert all(shard.reset('writes') == 0 for shard in cache._shards)
    assert all(shard.reset('evictions') == 0 for shard in cache._shards)

    cache.get('a')  # key retained: still a hit in the zeroed segment

    final = cache.stop_shard_snapshot()
    second_segment = final.segments[1]
    assert second_segment.opened_by == 'reset'
    assert second_segment.closed_by == 'stop'
    assert second_segment.deltas is not None
    assert sum(delta['hits'] for delta in second_segment.deltas) == 1
    assert sum(delta['misses'] for delta in second_segment.deltas) == 0


def test_lifecycle_state_errors_and_restart(cache):
    manager = cache.shard_snapshots
    with pytest.raises(RuntimeError):
        cache.reset_shard_snapshot()
    with pytest.raises(RuntimeError):
        cache.stop_shard_snapshot()

    cache.start_shard_snapshot()
    assert manager.active is True
    with pytest.raises(RuntimeError):
        cache.start_shard_snapshot()
    cache.stop_shard_snapshot()
    assert manager.active is False
    assert manager.final_snapshot is not None

    restarted = cache.start_snapshot()
    assert restarted.status == STATUS_ACTIVE
    cache.stop_snapshot()


def test_context_manager_lifecycle(cache):
    with cache.shard_snapshots as manager:
        assert manager.active is True
        cache.set('ctx-key', 'ctx-value')
        snap = manager.read()
        assert snap.status == STATUS_ACTIVE
        assert snap.totals('writes') == 1

    assert manager.active is False
    assert manager.final_snapshot is not None
    stale = cache.read_snapshot()
    assert stale.stale is True
    assert stale.status == STATUS_STOPPED


def test_automatic_eviction_counter_attributed_per_shard(tmp_path):
    fanout = dc.FanoutCache(
        str(tmp_path / 'zero-limit'),
        shards=4,
        timeout=10,
        cull_limit=1,
        size_limit=0,
    )
    try:
        keys = ['ev-key-%d' % index for index in range(8)]
        fanout.start_shard_snapshot()
        for key in keys:
            fanout.set(key, 1)

        snap = fanout.read_shard_snapshot()
        expected = {shard: 0 for shard in range(4)}
        for key in keys:
            expected[route(key, 4)] += 1

        for row in snap.rows:
            assert row.delta['writes'] == expected[row.shard]
            assert row.delta['evictions'] == expected[row.shard]
        fanout.stop_shard_snapshot()
    finally:
        fanout.close()


def test_fifo_overflow_evictions_match_hand_ledger(tmp_path):
    shards = 4
    target = 3
    value_size = 40960
    capacity = 4
    extra_writes = 6
    write_count = capacity + extra_writes

    fanout = dc.FanoutCache(
        str(tmp_path / 'fifo'),
        shards=shards,
        timeout=10,
        cull_limit=1,
    )
    try:
        # Empty-shard volume is the fixed SQLite page overhead; calibrate
        # the per-shard limit so exactly the capacity file-sized items fit.
        overhead = fanout._shards[target].volume()
        limit = overhead + capacity * value_size + 1
        fanout._shards[target].reset('size_limit', limit)

        fill_keys = []
        probe = 0
        while len(fill_keys) < write_count:
            key = 'fill-key-%04d' % probe
            if route(key, shards) == target:
                fill_keys.append(key)
            probe += 1

        fanout.start_shard_snapshot()
        for key in fill_keys:
            fanout.set(key, b'x' * value_size)
        snap = fanout.read_shard_snapshot()

        target_row = snap.shard_row(target)
        assert target_row.delta['writes'] == write_count
        assert target_row.delta['evictions'] == extra_writes
        for shard in range(shards):
            if shard != target:
                assert snap.shard_row(shard).delta['evictions'] == 0

        surviving = list(fanout._shards[target])
        assert set(surviving) == set(fill_keys[-capacity:])

        final = fanout.stop_shard_snapshot()
        segment_deltas = final.segments[0].deltas
        assert sum(delta['evictions'] for delta in segment_deltas) == extra_writes
    finally:
        fanout.close()


def test_disabled_statistics_still_counts_structural_counters(cache):
    cache.start_shard_snapshot(enable_statistics=False)
    cache.set('plain', 'value')
    assert cache.get('plain') == 'value'
    assert cache.get('plain') == 'value'

    snap = cache.read_shard_snapshot()
    assert sum(row.delta['hits'] for row in snap.rows) == 0
    assert sum(row.delta['misses'] for row in snap.rows) == 0
    assert sum(row.delta['writes'] for row in snap.rows) == 1
    cache.stop_shard_snapshot()


def test_snapshot_serialization_csv_and_markdown(cache):
    cache.start_shard_snapshot()
    cache.set('k', 'v')
    cache.get('k')
    snap = cache.stop_shard_snapshot()

    data = snap.to_dict()
    json.dumps(data)
    assert data['status'] == 'stopped'
    assert data['totals']['writes'] == 1

    csv_text = snap.to_csv()
    assert 'session_id' in csv_text
    assert 'evictions' in csv_text
    assert 'hits' in csv_text

    markdown = snap.to_markdown()
    assert 'Shard statistics snapshot' in markdown
    assert 'evictions' in markdown
    assert 'Current per-shard readings' in markdown

    assert dc.FanoutCache.snapshot is dc.FanoutCache.read_shard_snapshot
    assert dc.FanoutCache.start_snapshot is dc.FanoutCache.start_shard_snapshot
    assert cache.shard_snapshots is cache._snapshot_manager


MP_HOT_KEYS = ['mp-hot-0', 'mp-hot-1', 'mp-hot-2']


def _mp_hit_worker(directory, shards, rounds, miss_key, queue):
    fanout = dc.FanoutCache(directory, shards=shards, timeout=10)
    try:
        for _ in range(rounds):
            for key in MP_HOT_KEYS:
                fanout.get(key, retry=True)
        fanout.get(miss_key, retry=True)
        queue.put(('ok', os.getpid()))
    except BaseException as exc:  # pragma: no cover - reported via queue
        queue.put(('error', repr(exc)))
    finally:
        fanout.close()


def test_two_processes_share_shard_snapshot(tmp_path):
    directory = str(tmp_path / 'mpfanout')
    shards = 4

    seeder = dc.FanoutCache(directory, shards=shards, timeout=10)
    for key in MP_HOT_KEYS:
        seeder.set(key, 'warm')
    seeder.close()

    controller = dc.FanoutCache(directory, shards=shards, timeout=10)
    try:
        controller.start_shard_snapshot()

        context = mp.get_context('spawn')
        queue = context.Queue()
        processes = [
            context.Process(
                target=_mp_hit_worker,
                args=(directory, shards, 3, 'mp-miss-a', queue),
            ),
            context.Process(
                target=_mp_hit_worker,
                args=(directory, shards, 2, 'mp-miss-b', queue),
            ),
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(90)

        assert all(not process.is_alive() for process in processes)
        results = [queue.get(timeout=10) for _ in processes]
        assert all(kind == 'ok' for kind, _pid in results), results

        snap = controller.read_shard_snapshot()
        expected_hits = {shard: 0 for shard in range(shards)}
        for key in MP_HOT_KEYS:
            expected_hits[route(key, shards)] += 5  # 3 rounds + 2 rounds
        expected_misses = {
            route('mp-miss-a', shards): 1,
            route('mp-miss-b', shards): 1,
        }
        for row in snap.rows:
            assert row.delta['hits'] == expected_hits[row.shard]
            assert row.delta['misses'] == expected_misses.get(row.shard, 0)

        final = controller.stop_shard_snapshot()
        total_hits = sum(
            delta['hits'] for delta in final.segments[0].deltas
        )
        assert total_hits == 15
    finally:
        controller.close()
