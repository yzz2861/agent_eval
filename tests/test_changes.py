"""Tests for transactional cache change subscriptions."""

import multiprocessing
import shutil

import pytest

import diskcache as dc


@pytest.fixture
def cache():
    cache = dc.Cache()
    try:
        yield cache
    finally:
        cache.close()
        shutil.rmtree(cache.directory, ignore_errors=True)


def test_subscribe_specific_key(cache):
    subscription = cache.subscribe(key='watched')
    cache.set('watched', 1)
    cache.set('other', 2)

    batch = subscription.poll()
    assert batch.keys == ['watched']
    assert batch[0].seq == 1
    assert batch[0].action == 'set'
    assert batch.cursor == 1
    assert subscription.cursor == 1

    cache.set('other', 3)
    assert subscription.poll() == []


def test_subscribe_key_batch(cache):
    subscription = cache.subscribe(keys=['one', 'two'], batch_size=1)
    cache.set('one', 1)
    cache.set('two', 2)
    cache.set('three', 3)

    first = subscription.poll()
    second = subscription.poll()
    assert first.keys == ['one']
    assert second.keys == ['two']
    assert first.cursor == 1
    assert second.cursor == 2


def test_delete_event(cache):
    cache.set('gone', 1)
    cache.delete('gone')
    batch = cache.poll_changes(since=0)
    assert batch.keys == ['gone', 'gone']
    assert [event.action for event in batch] == ['set', 'delete']


def test_resume_after_reopen(cache):
    cache.set('alpha', 1)
    cache.set('beta', 2)
    checkpoint = cache.latest_seq
    directory = cache.directory
    cache.close()

    with dc.Cache(directory) as reopened:
        subscription = reopened.subscribe(since=checkpoint, key='alpha')
        reopened.set('beta', 3)
        reopened.set('alpha', 4)
        batch = subscription.poll()

    assert batch.keys == ['alpha']
    assert batch[0].seq > checkpoint
    assert batch.cursor == batch[0].seq


def test_rollback_produces_no_invalidation(cache):
    subscription = cache.subscribe()

    with cache.transact():
        cache.set('committed', 'yes')

    with pytest.raises(RuntimeError):
        with cache.transact():
            cache.set('rolled-back', 'no')
            raise RuntimeError('abort')

    batch = subscription.poll(timeout=1)
    assert batch.keys == ['committed']
    assert subscription.poll() == []
    assert 'rolled-back' not in cache


def test_short_history_requires_rescan(cache):
    cache.change_log_size = 2
    for number in range(5):
        cache.set('key-%d' % number, number)

    assert cache.latest_seq == 5
    assert cache.oldest_seq == 4
    assert cache.requires_rescan(1)

    with pytest.raises(dc.HistoryTooShort):
        cache.poll_changes(since=1)

    batch = cache.poll_changes(since=1, on_gap='rescan')
    assert batch.rescan_required
    assert batch == dc.RESCAN

    stale = cache.subscribe(since=0)
    assert stale.rescan_required
    with pytest.raises(dc.RescanRequired):
        stale.poll()

    clean = cache.subscribe(since=cache.oldest_seq - 1)
    assert clean.poll().keys == ['key-3', 'key-4']


def test_cross_process_commit_and_rollback():
    directory = dc.Cache().directory
    shutil.rmtree(directory, ignore_errors=True)
    ctx = multiprocessing.get_context('spawn')
    queue = ctx.Queue()

    try:
        with dc.Cache(directory) as cache:
            subscription = cache.subscribe()
            process = ctx.Process(
                target=_cross_process_writer,
                args=(directory, queue),
            )
            process.start()
            batch = subscription.poll(timeout=5)
            process.join(5)
            assert process.exitcode == 0

            assert batch.keys == ['committed']
            assert subscription.poll() == []
            assert queue.get(timeout=1) == 'done'
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _cross_process_writer(directory, queue):
    with dc.Cache(directory) as cache:
        with cache.transact():
            cache.set('committed', 1)

        try:
            with cache.transact():
                cache.set('rolled-back', 2)
                raise RuntimeError('abort')
        except RuntimeError:
            pass

    queue.put('done')
