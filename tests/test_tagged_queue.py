"""Tests for persistent tagged queues."""

import pickle
import shutil
import tempfile
import threading
import time

import pytest

import diskcache as dc


@pytest.fixture
def directory():
    path = tempfile.mkdtemp(prefix='tagged-queue-')
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def test_push_both_ends_and_reconstruct_tag_map(directory):
    queue = dc.TaggedDeque(directory=directory)

    back_sequence = queue.append('back-item', tag='batch-back')
    front_sequence = queue.appendleft('front-item', tag='batch-front')

    assert front_sequence < back_sequence
    assert queue.tag_index is True
    assert queue.sequences() == [front_sequence, back_sequence]
    assert queue.tag_map() == {
        front_sequence: 'batch-front',
        back_sequence: 'batch-back',
    }
    assert queue.item_map() == {
        front_sequence: ('front-item', 'batch-front'),
        back_sequence: ('back-item', 'batch-back'),
    }
    assert list(queue) == ['front-item', 'back-item']

    assert queue.pull() == dc.TaggedItem(
        front_sequence, 'front-item', 'batch-front'
    )
    assert queue.pull(side='back') == dc.TaggedItem(
        back_sequence, 'back-item', 'batch-back'
    )
    assert queue.pull() is None
    assert queue.pull(side='back', default='empty') == 'empty'

    queue.close()


def test_pull_removes_sequence_and_tag_together(directory):
    queue = dc.TaggedDeque(directory=directory)
    sequence = queue.append({'value': 1}, tag='batch-one')

    item = queue.pop_tagged()

    assert item == dc.TaggedItem(sequence, {'value': 1}, 'batch-one')
    assert queue.tag_map() == {}
    assert queue.cache.get(sequence, default=dc.ENOVAL) is dc.ENOVAL

    with pytest.raises(IndexError):
        queue.pop_tagged()

    queue.close()


def test_expire_persists_tag_association_and_reopen(directory):
    with dc.TaggedDeque(directory=directory) as queue:
        live_sequence = queue.append('live', tag='keep-batch')
        expired_sequence = queue.append(
            'expired', tag='expired-batch', expire=0.01
        )

        time.sleep(0.03)
        assert queue.expire() == 1
        assert queue.tag_map() == {live_sequence: 'keep-batch'}
        assert queue.get_tagged_item(live_sequence) == dc.TaggedItem(
            live_sequence, 'live', 'keep-batch'
        )
        with pytest.raises(KeyError):
            queue.get_tagged_item(expired_sequence)

    with dc.TaggedDeque(directory=directory) as reopened:
        assert reopened.sequences() == [live_sequence]
        assert reopened.tag_map() == {live_sequence: 'keep-batch'}
        assert reopened.item_map()[live_sequence] == (
            'live',
            'keep-batch',
        )


def test_remove_tag_preserves_sequence_gaps_and_reopen(directory):
    queue = dc.TaggedDeque(directory=directory)

    void_back = queue.append('void-back', tag='void-batch')
    keep_back = queue.append('keep-back', tag='keep-batch')
    void_front = queue.appendleft('void-front', tag='void-batch')
    keep_front = queue.appendleft('keep-front', tag='keep-other')

    assert queue.sequences() == [
        keep_front,
        void_front,
        void_back,
        keep_back,
    ]

    assert queue.remove_tag('void-batch') == 2
    assert queue.sequences() == [keep_front, keep_back]
    assert queue.tag_map() == {
        keep_front: 'keep-other',
        keep_back: 'keep-batch',
    }

    new_sequence = queue.append('new-back', tag='keep-batch')
    assert new_sequence == keep_back + 1
    assert new_sequence not in {void_front, void_back}

    queue.close()

    reopened = dc.TaggedDeque(directory=directory)
    assert reopened.sequences() == [keep_front, keep_back, new_sequence]
    assert reopened.tag_map() == {
        keep_front: 'keep-other',
        keep_back: 'keep-batch',
        new_sequence: 'keep-batch',
    }
    assert list(reopened) == ['keep-front', 'keep-back', 'new-back']
    reopened.close()


def test_tagged_index_and_public_aliases(directory):
    assert dc.TaggedQueue is not dc.TaggedDeque
    assert issubclass(dc.TaggedQueue, dc.TaggedDeque)
    assert dc.TagIndex is dc.TaggedIndex

    index = dc.TaggedIndex(directory=directory)
    sequence = index.push({'number': 7}, tag='index-batch')

    assert sequence in index
    assert index[sequence] == {'number': 7}
    assert list(index) == [sequence]
    assert index.tag_map() == {sequence: 'index-batch'}
    assert index.pull_tagged() == dc.TaggedItem(
        sequence, {'number': 7}, 'index-batch'
    )
    assert index.pull_tagged() is None
    index.close()

    reopened = dc.TaggedIndex(directory=directory)
    assert len(reopened) == 0
    reopened.close()


def test_pickle_preserves_directory_and_tags(directory):
    queue = dc.TaggedDeque(directory=directory, maxlen=10)
    queue.append('payload', tag='pickle-batch')

    restored = pickle.loads(pickle.dumps(queue))

    assert restored.directory == directory
    assert restored.maxlen == 10
    assert restored.tag_map() == queue.tag_map()
    restored.close()
    queue.close()


def test_invalid_side(directory):
    queue = dc.TaggedDeque(directory=directory)
    with pytest.raises(ValueError):
        queue.push('value', side='middle')
    queue.close()


def test_concurrent_cleanup_pull_expire_and_reopen(directory):
    queue = dc.TaggedDeque(directory=directory)
    expected = {}
    tags = ('batch-a', 'batch-b', 'batch-c', 'batch-d')

    for index in range(120):
        tag = tags[index % len(tags)]
        side = 'front' if index % 3 == 0 else 'back'
        sequence = queue.push(
            'item-%03d' % index, tag=tag, side=side
        )
        expected[sequence] = ('item-%03d' % index, tag)

    expired_sequence = queue.append(
        'expired-item', tag='batch-expired', expire=0.01
    )
    expected[expired_sequence] = ('expired-item', 'batch-expired')
    time.sleep(0.03)

    assert queue.expire() >= 1
    expected.pop(expired_sequence)

    errors = []
    pulled = []
    pulled_lock = threading.Lock()
    stop = threading.Event()

    def consumer():
        try:
            while not stop.is_set():
                side = 'front' if len(pulled) % 2 == 0 else 'back'
                item = queue.pull(side=side)
                if item is None:
                    time.sleep(0.001)
                    continue
                with pulled_lock:
                    pulled.append(item)
                    count = len(pulled)
                if count >= 30:
                    stop.set()
                    return
        except BaseException as exc:  # pragma: no cover - failure report
            errors.append(exc)

    def clean_batch(tag):
        try:
            while not stop.is_set():
                queue.remove_tag(tag)
                time.sleep(0.001)
        except BaseException as exc:  # pragma: no cover - failure report
            errors.append(exc)

    def expire_loop():
        try:
            while not stop.is_set():
                queue.expire()
                time.sleep(0.002)
        except BaseException as exc:  # pragma: no cover - failure report
            errors.append(exc)

    threads = [
        threading.Thread(target=consumer, name='consumer'),
        threading.Thread(target=clean_batch, args=('batch-a',), name='clean-a'),
        threading.Thread(target=clean_batch, args=('batch-b',), name='clean-b'),
        threading.Thread(target=expire_loop, name='expirer'),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)

    stop.set()
    for thread in threads:
        if thread.is_alive():
            thread.join(timeout=5)

    assert not errors, errors
    assert len(pulled) == 30

    pulled_sequences = set()
    for item in pulled:
        assert item.sequence in expected
        assert expected[item.sequence] == (item.value, item.tag)
        assert item.sequence not in pulled_sequences
        pulled_sequences.add(item.sequence)

    queue.remove_tag('batch-a')
    queue.remove_tag('batch-b')
    queue.expire()
    queue.close()

    reopened = dc.TaggedDeque(directory=directory)
    actual_items = reopened.item_map()
    removed_tags = {'batch-a', 'batch-b', 'batch-expired'}
    expected_remaining = {
        sequence: pair
        for sequence, pair in expected.items()
        if sequence not in pulled_sequences and pair[1] not in removed_tags
    }

    assert actual_items == expected_remaining
    assert reopened.tag_map() == {
        sequence: pair[1]
        for sequence, pair in expected_remaining.items()
    }
    assert [item.value for item in reopened.items()] == [
        expected[sequence][0]
        for sequence in sorted(expected_remaining)
    ]
    assert reopened.cache.check() == []
    reopened.close()


def test_tag_index_lifecycle_reverse_order_and_aliases(directory):
    queue = dc.TaggedDeque(directory=directory, tag_index=False)
    assert queue.tag_index is False
    assert queue.cache.tag_index == 0

    front_sequence = queue.push_left('front-item', tag='batch')
    back_sequence = queue.push_right('back-item', tag='batch')

    assert queue.sequences(reverse=True) == [back_sequence, front_sequence]
    assert [item.value for item in queue.tagged_items(reverse=True)] == [
        'back-item',
        'front-item',
    ]
    assert queue.tags() == ['batch']

    queue.create_tag_index()
    assert queue.tag_index is True
    assert queue.evict_tag('batch') == 2
    assert queue.clean_tag('missing-batch') == 0

    queue.drop_tag_index()
    assert queue.tag_index is False
    queue.close()

    reopened = dc.TaggedDeque(directory=directory, tag_index=True)
    assert reopened.tag_index is True
    assert reopened.tag_map() == {}
    reopened.close()
