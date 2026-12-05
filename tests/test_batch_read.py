"""Tests for explicit consistent batch reads across DiskCache shards.

The flagship scenario reproduces the cost-service failure mode: three
shards each hold one published parameter piece.  During the first batch
attempt shard A publishes a new version, shard B stays locked by another
connection and shard C has its expired piece swept away.  The attempt is
presented per shard but delivers no business values; after healing, the
whole-batch retry returns the consistent bundle and every resource is
reclaimed.
"""

import sqlite3
import threading
import time
from pathlib import Path

import pytest

import diskcache as dc
from diskcache import batch as dcb


KEY_RATES = 'cost/published/rates'
KEY_LIMITS = 'cost/published/limits'
KEY_FEES = 'cost/published/fees'

PARAM_RATES_V1 = {'version': 1, 'rates': {'compute_cny_per_hour': 12.5}}
PARAM_RATES_V2 = {'version': 2, 'rates': {'compute_cny_per_hour': 18.0}}
PARAM_LIMITS = {'version': 1, 'limits': {'qps': 200, 'workers': 8}}
PARAM_FEES_V1 = {'version': 1, 'fee_table': 'x' * 40000}
PARAM_FEES_V2 = {'version': 2, 'fee_table': 'y' * 40000}

BATCH_THREAD_PREFIX = 'diskcache-batch'


class CountedConnection:
    """Transparent sqlite connection proxy counting close calls."""

    __slots__ = ('_connection', '_tracker')

    def __init__(self, connection, tracker):
        object.__setattr__(self, '_connection', connection)
        object.__setattr__(self, '_tracker', tracker)

    def execute(self, *args, **kwargs):
        return self._connection.execute(*args, **kwargs)

    def close(self):
        tracker = self._tracker
        with tracker.lock:
            tracker.closed += 1
            tracker.active -= 1
        return self._connection.close()

    def __getattr__(self, name):
        return getattr(self._connection, name)


class ConnectionTracker:
    """Patch sqlite3.connect to account for scenario connections."""

    def __init__(self):
        self.created = 0
        self.closed = 0
        self.active = 0
        self.lock = threading.Lock()
        self._original_connect = sqlite3.connect
        tracker = self

        def connect(*args, **kwargs):
            connection = tracker._original_connect(*args, **kwargs)
            with tracker.lock:
                tracker.created += 1
                tracker.active += 1
            return CountedConnection(connection, tracker)

        sqlite3.connect = connect

    def restore(self):
        sqlite3.connect = self._original_connect

    @property
    def balanced(self):
        return self.created == self.closed and self.active == 0


class ExclusiveLockHolder:
    """Hold an EXCLUSIVE SQLite lock on one shard from another thread."""

    def __init__(self, shard):
        self.shard = shard
        self.ready = threading.Event()
        self.release = threading.Event()
        self.error = None
        self.thread = threading.Thread(
            target=self._run, name='test-batch-lock-holder'
        )

    def start(self):
        self.thread.start()
        assert self.ready.wait(5), 'lock holder did not become ready'

    def _run(self):
        try:
            connection = self.shard._con
            connection.execute('BEGIN EXCLUSIVE')
            self.ready.set()
            if not self.release.wait(10):
                raise RuntimeError('lock holder release event timed out')
            connection.execute('ROLLBACK')
        except BaseException as exc:  # reported via error attribute
            self.error = exc
            self.ready.set()
        finally:
            try:
                self.shard.close()
            except Exception:
                pass

    def stop(self):
        self.release.set()
        self.thread.join(5)
        assert not self.thread.is_alive(), 'lock holder thread still alive'
        assert self.error is None, self.error


def make_shards(directory, count=3, timeout=0.25, journal_mode='delete'):
    return [
        dc.Cache(
            str(Path(directory) / ('shard-%03d' % index)),
            timeout=timeout,
            sqlite_journal_mode=journal_mode,
        )
        for index in range(count)
    ]


def wait_for_batch_threads(timeout=2.0):
    deadline = time.monotonic() + timeout
    alive = []
    while time.monotonic() < deadline:
        alive = [
            thread.name
            for thread in threading.enumerate()
            if thread.name.startswith(BATCH_THREAD_PREFIX)
        ]
        if not alive:
            return
        time.sleep(0.01)
    raise AssertionError('batch worker threads still alive: %r' % alive)


def describe_result(result):
    lines = [
        'attempt=%s status=%s delivered=%s timed_out=%s'
        % (result.attempt, result.status, result.delivered, result.timed_out)
    ]
    for item in result.shards:
        lines.append(
            '  shard=%d key=%r status=%s elapsed=%.3fs version=%r'
            % (item.shard, item.key, item.status, item.elapsed, item.version)
        )
    if result.reason:
        lines.append('  reason=%s' % result.reason)
    return ' | '.join(lines)


@pytest.fixture
def shards(tmp_path):
    cache_shards = make_shards(tmp_path)
    yield cache_shards
    for shard in cache_shards:
        shard.close()


def test_public_api_exports():
    assert dc.ConsistentBatchReader is dcb.ConsistentBatchReader
    assert dc.BatchPiece is dcb.BatchPiece
    assert dc.BatchReadResult is dcb.BatchReadResult
    assert dc.BatchNotDelivered is dcb.BatchNotDelivered
    assert dc.STATUS_LOCKED == 'locked'
    assert dc.BATCH_TIMEOUT == 'timeout'


def test_read_once_delivers_consistent_bundle(shards):
    shard_a, shard_b, shard_c = shards
    assert shard_a.set('alpha', {'version': 1})
    assert shard_b.set('beta', 42)
    assert shard_c.set('gamma', [1, 2, 3])

    with dcb.ConsistentBatchReader(shards, timeout=1.0) as reader:
        result = reader.read_once(
            [
                dcb.BatchPiece(0, 'alpha', name='rates'),
                (1, 'beta', 'limits'),
                (2, 'gamma'),
            ]
        )
        assert result.delivered is True
        assert result.status == dcb.BATCH_DELIVERED
        assert result.timed_out is False
        assert result.summary() == [
            (0, 'alpha', dcb.STATUS_OK),
            (1, 'beta', dcb.STATUS_OK),
            (2, 'gamma', dcb.STATUS_OK),
        ]
        assert result.values == {
            'rates': {'version': 1},
            'limits': 42,
            'gamma': [1, 2, 3],
        }
        assert result.get('rates') == {'version': 1}

        point = result.read_point
        assert len(point) == 3
        check = reader.verify_point(point)
        assert check.holds is True
        assert check.changes == ()

        shard_a.set('alpha', {'version': 2})
        changed = reader.verify_point(point)
        assert changed.holds is False
        assert len(changed.changes) == 1
        assert changed.changes[0]['shard'] == 0
        assert changed.changes[0]['change'] == 'updated'

    wait_for_batch_threads()


def test_missing_piece_retries_the_whole_batch(shards):
    shard_a, shard_b, _ = shards
    assert shard_a.set('config', {'ok': True})

    def heal(result, attempt):
        assert attempt == 1
        assert result.delivered is False
        assert result.status == dcb.BATCH_INCOMPLETE
        assert result.shard_result(1).status == dcb.STATUS_MISSING
        with pytest.raises(dcb.BatchNotDelivered):
            result.values
        shard_b.set('config', {'ok': True})

    with dcb.ConsistentBatchReader(shards, timeout=1.0) as reader:
        outcome = reader.read_consistent(
            [
                (0, 'config', 'config-a'),
                (1, 'config', 'config-b'),
            ],
            max_attempts=2,
            retry_delay=0.01,
            on_attempt=heal,
        )

    assert outcome.attempts == 2
    assert len(outcome.history) == 2
    assert outcome.history[0].delivered is False
    assert outcome.history[1].delivered is True
    assert outcome.values == {
        'config-a': {'ok': True},
        'config-b': {'ok': True},
    }

    observed = [
        (item.attempt, item.shard, item.status)
        for attempt_result in outcome.history
        for item in attempt_result.shards
    ]
    assert (1, 0, dcb.STATUS_OK) in observed
    assert (1, 1, dcb.STATUS_MISSING) in observed
    assert (2, 0, dcb.STATUS_OK) in observed
    assert (2, 1, dcb.STATUS_OK) in observed
    wait_for_batch_threads()


def test_timeout_presents_shards_without_business_values(tmp_path):
    cache_shards = make_shards(tmp_path)
    holder = None
    try:
        shard_a, shard_b, shard_c = cache_shards
        assert shard_a.set(KEY_RATES, PARAM_RATES_V1)
        assert shard_b.set(KEY_LIMITS, PARAM_LIMITS)
        assert shard_c.set(KEY_FEES, PARAM_FEES_V1)
        pieces = [
            dcb.BatchPiece(0, KEY_RATES, name='rates'),
            dcb.BatchPiece(1, KEY_LIMITS, name='limits'),
            dcb.BatchPiece(2, KEY_FEES, name='fees'),
        ]

        holder = ExclusiveLockHolder(shard_b)
        holder.start()

        with dcb.ConsistentBatchReader(cache_shards, timeout=0.2) as reader:
            before = reader.read_once(pieces)
            assert before.delivered is False
            assert before.status == dcb.BATCH_TIMEOUT
            assert before.timed_out is True
            assert before.summary() == [
                (0, KEY_RATES, dcb.STATUS_OK),
                (1, KEY_LIMITS, dcb.STATUS_LOCKED),
                (2, KEY_FEES, dcb.STATUS_OK),
            ]
            assert before.shard_result(0).value == PARAM_RATES_V1
            assert before.shard_result(2).value == PARAM_FEES_V1
            with pytest.raises(dcb.BatchNotDelivered):
                before.values
            assert before.get('rates', 'fallback') == 'fallback'
            locked = before.shard_result(1)
            assert locked.elapsed >= 0.15
            assert 'locked' in (locked.error or '')

        holder.stop()
        holder = None

        with dcb.ConsistentBatchReader(cache_shards, timeout=1.0) as reader:
            after = reader.read_once(pieces)
        assert after.delivered is True
        assert after.values['limits'] == PARAM_LIMITS
        wait_for_batch_threads()
    finally:
        if holder is not None:
            holder.stop()
        for shard in cache_shards:
            shard.close()


def test_expired_piece_is_reported_and_then_retried(shards):
    shard = shards[0]
    assert shard.set('ephemeral', {'v': 1}, expire=0.05)
    time.sleep(0.08)

    with dcb.ConsistentBatchReader(shards[:1], timeout=1.0) as reader:
        result = reader.read_once([(0, 'ephemeral', 'ephemeral')])
        assert result.delivered is False
        assert result.status == dcb.BATCH_INCOMPLETE
        assert result.shard_result(0).status == dcb.STATUS_EXPIRED
        with pytest.raises(dcb.BatchNotDelivered):
            result.values

        assert shard.expire() >= 1
        assert shard.set('ephemeral', {'v': 2})

        retried = reader.read_once([(0, 'ephemeral', 'ephemeral')])
        assert retried.delivered is True
        assert retried.values == {'ephemeral': {'v': 2}}
    wait_for_batch_threads()


def test_retry_exhaustion_keeps_per_shard_presentation(shards):
    with dcb.ConsistentBatchReader(shards, timeout=1.0) as reader:
        outcome = reader.read_consistent(
            [(0, 'absent', 'absent')], max_attempts=2
        )

    assert outcome.attempts == 2
    assert len(outcome.history) == 2
    assert outcome.delivered is False
    assert outcome.status == dcb.BATCH_INCOMPLETE
    assert all(
        attempt.shard_result(0).status == dcb.STATUS_MISSING
        for attempt in outcome.history
    )
    with pytest.raises(dcb.BatchNotDelivered):
        outcome.values
    wait_for_batch_threads()


def test_reader_validates_arguments(shards):
    with pytest.raises(ValueError):
        dcb.ConsistentBatchReader([])

    reader = dcb.ConsistentBatchReader(shards)
    with pytest.raises(ValueError):
        reader.read_once([dcb.BatchPiece(3, 'x')])
    with pytest.raises(ValueError):
        dcb.BatchPiece.coerce(('only-one',))

    reader.close()
    with pytest.raises(dcb.BatchReadError):
        reader.read_once([(0, 'x')])
    reader.close()  # idempotent


def test_fanout_batch_read_routes_pieces_to_distinct_shards(tmp_path):
    fanout = dc.FanoutCache(str(tmp_path / 'fanout'), shards=3, timeout=0.5)
    try:
        chosen = {}
        for number in range(5000):
            key = 'param-%d' % number
            index = fanout._hash(key) % fanout._count
            chosen.setdefault(index, key)
            if len(chosen) == 3:
                break
        assert sorted(chosen) == [0, 1, 2]

        keys_by_shard = [chosen[index] for index in range(3)]
        for index, key in enumerate(keys_by_shard):
            assert fanout.set(key, {'shard': index, 'value': key})

        result = fanout.batch_read(keys_by_shard, max_attempts=1, timeout=1.0)
        assert result.delivered is True
        assert [item.shard for item in result.shards] == [0, 1, 2]
        assert result.values == {
            key: {'shard': index, 'value': key}
            for index, key in enumerate(keys_by_shard)
        }
    finally:
        fanout.close()


def test_batch_result_diagnostics_and_deleted_point(shards):
    shard_a, shard_b, _ = shards
    assert shard_a.set('p0', {'v': 1})
    assert shard_b.set('p1', {'v': 2})

    with dcb.ConsistentBatchReader(shards, timeout=1.0) as reader:
        result = reader.read_once([(0, 'p0', 'a'), (1, 'p1', 'b')])
        assert result.delivered is True

        payload = result.as_dict()
        assert payload['delivered'] is True
        assert payload['status'] == dcb.BATCH_DELIVERED
        assert [item['shard'] for item in payload['shards']] == [0, 1]
        assert payload['shards'][0]['status'] == dcb.STATUS_OK
        assert payload['shards'][0]['value'] == {'v': 1}
        assert payload['read_point'] is not None
        assert repr(result).startswith('BatchReadResult')
        assert repr(result.shards[0]).startswith('ShardResult')
        assert repr(result.read_point).startswith('ReadPoint')
        assert repr(dcb.BatchPiece(0, 'k')).startswith('BatchPiece')

        point = result.read_point
        assert reader.verify_point(point).holds is True

        assert shard_a.delete('p0')
        check = reader.verify_point(point)
        assert check.holds is False
        assert check.changes[0]['change'] == 'deleted'
        assert check.changes[0]['actual'] is None
        assert repr(check).startswith('PointCheck')

        with pytest.raises(KeyError):
            result.shard_result(9)

    wait_for_batch_threads()


def test_consistent_batch_read_retry_scenario(tmp_path):
    """Three faults on three shards; compare before and after retry."""
    tracker = ConnectionTracker()
    cache_shards = []
    reader = None
    holder = None
    try:
        cache_shards = make_shards(tmp_path, count=3, timeout=0.25)
        shard_a, shard_b, shard_c = cache_shards

        assert shard_a.set(KEY_RATES, PARAM_RATES_V1)
        assert shard_b.set(KEY_LIMITS, PARAM_LIMITS)
        assert shard_c.set(KEY_FEES, PARAM_FEES_V1)

        pieces = [
            dcb.BatchPiece(0, KEY_RATES, name='rates'),
            dcb.BatchPiece(1, KEY_LIMITS, name='limits'),
            dcb.BatchPiece(2, KEY_FEES, name='fees'),
        ]
        expected_bundle_v1 = {
            'rates': PARAM_RATES_V1,
            'limits': PARAM_LIMITS,
            'fees': PARAM_FEES_V1,
        }
        expected_bundle_v2 = {
            'rates': PARAM_RATES_V2,
            'limits': PARAM_LIMITS,
            'fees': PARAM_FEES_V2,
        }

        captured_tokens = {}

        def inject(shard_index, key, token, attempt):
            captured_tokens[(attempt, shard_index)] = token
            if attempt != 1:
                return
            if shard_index == 0:
                # Shard A: publisher commits a new parameter version mid-read.
                shard_a.set(KEY_RATES, PARAM_RATES_V2)
                shard_a.close()
            elif shard_index == 2:
                # Shard C: expiry sweep marks and removes the stale piece.
                shard_c.touch(KEY_FEES, expire=0)
                assert shard_c.expire() == 1
                shard_c.close()

        def heal(result, attempt):
            assert attempt == 1
            assert result.delivered is False
            assert result.status == dcb.BATCH_TIMEOUT
            assert result.timed_out is True
            assert result.summary() == [
                (0, KEY_RATES, dcb.STATUS_CONFLICT),
                (1, KEY_LIMITS, dcb.STATUS_LOCKED),
                (2, KEY_FEES, dcb.STATUS_MISSING),
            ]
            print('')
            print('--- before retry (attempt %d) ---' % result.attempt)
            print(describe_result(result))

            # Per-shard presentation is complete; business bundle is withheld.
            with pytest.raises(dcb.BatchNotDelivered):
                result.values
            assert result.get('rates', 'WITHHELD') == 'WITHHELD'
            assert all(item.value is None for item in result.shards)

            before_a = result.shard_result(0)
            assert before_a.previous_version == captured_tokens[(1, 0)]
            assert before_a.version != before_a.previous_version

            before_b = result.shard_result(1)
            assert before_b.status == dcb.STATUS_LOCKED
            assert before_b.elapsed >= 0.15

            before_c = result.shard_result(2)
            assert before_c.status == dcb.STATUS_MISSING
            assert 'deleted' in (before_c.error or '')

            # Heal the environment: release shard B lock and republish C.
            holder.stop()
            assert not holder.thread.is_alive()
            assert shard_c.set(KEY_FEES, PARAM_FEES_V2)

        holder = ExclusiveLockHolder(shard_b)
        holder.start()

        reader = dcb.ConsistentBatchReader(cache_shards, timeout=0.25)
        outcome = reader.read_consistent(
            pieces,
            max_attempts=3,
            retry_delay=0.0,
            on_attempt=heal,
            on_shard=inject,
        )

        before = outcome.history[0]
        after = outcome.history[-1]
        print('')
        print('--- after retry (attempt %d) ---' % after.attempt)
        print(describe_result(after))

        # The whole item was retried once and converged on the new point.
        assert outcome.attempts == 2
        assert len(outcome.history) == 2
        assert after is outcome
        assert before.attempt == 1
        assert after.attempt == 2
        assert before.delivered is False
        assert after.delivered is True
        assert after.status == dcb.BATCH_DELIVERED
        assert after.timed_out is False
        assert all(item.ok for item in after.shards)
        assert after.values == expected_bundle_v2
        assert after.values != expected_bundle_v1

        # Retry converged on A published version and C republished piece.
        after_a = after.shard_result(0)
        assert after_a.version == before.shard_result(0).version
        assert captured_tokens[(2, 0)] == after_a.version
        assert after.shard_result(2).value == PARAM_FEES_V2

        # The retried common read point is valid and re-detectable.
        check = reader.verify_point(after.read_point)
        assert check.holds is True

        # --- Resource reclamation ---
        reader.close()
        reader = None
        wait_for_batch_threads()
        assert not holder.thread.is_alive()

        check_warnings = []
        for shard in cache_shards:
            check_warnings.extend(shard.check())
        assert check_warnings == []

        val_files = list(Path(shard_c.directory).rglob('*.val'))
        assert len(val_files) == 1
        assert b'y' * 40000 in val_files[0].read_bytes()
        assert not list(Path(shard_c.directory).rglob('*.tmp'))

        for shard in cache_shards:
            shard.close()
        cache_shards = []

        assert tracker.active == 0
        assert tracker.created == tracker.closed
        assert tracker.balanced
        print('')
        print(
            'resource accounting: connections created=%d closed=%d'
            % (tracker.created, tracker.closed)
        )
    finally:
        if reader is not None:
            reader.close()
        if holder is not None:
            holder.stop()
        for shard in cache_shards:
            shard.close()
        tracker.restore()
