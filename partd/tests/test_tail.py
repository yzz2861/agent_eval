import threading
from zlib import crc32

import pytest

from partd import Dict, File, TailIncomplete
from partd import tail


@pytest.fixture(params=[Dict, File])
def store(request, tmp_path):
    if request.param is File:
        return request.param(str(tmp_path / 'partd'))
    return request.param()


def _raw_data(store, key):
    if isinstance(store, File):
        with open(store.marked_filename(key), 'rb') as stream:
            return stream.read()
    return store.data[store._marked_key(key)]


def _set_raw_data(store, key, value):
    if isinstance(store, File):
        with open(store.marked_filename(key), 'wb') as stream:
            stream.write(value)
    else:
        store.data[store._marked_key(key)] = value


def _append_raw_data(store, key, value):
    _set_raw_data(store, key, _raw_data(store, key) + value)


def test_mark_roundtrip():
    marker = tail.pack_marker(b'hello')
    assert len(marker) == tail.MARKER_SIZE == 12
    length, checksum = tail.unpack_marker(marker)
    assert length == 5
    assert checksum == crc32(b'hello')
    assert tail.mark(b'hello') == marker + b'hello'
    assert tail.index_entry(b'hello') == b'\x05' + b'\x00' * 7


def test_tail_matches_sequential_read(store):
    payloads = [b'first', b'second', b'third']
    for payload in payloads:
        store.append_marked({'x': payload})

    fragments, positions = store.tail('x', count=3)
    assert fragments == payloads

    import io
    raw = _raw_data(store, 'x')
    with io.BytesIO(raw) as stream:
        sequential = [payload for _position, payload in
                      tail.iter_marked(stream)]
    assert sequential == payloads

    for position, payload in zip(positions, payloads):
        reread, next_position = store.read_fragment_at('x', position)
        assert reread == payload


def test_tail_returns_only_requested_count(store):
    for index in range(6):
        store.append_marked({'x': b'fragment-%d' % index})

    fragments, positions = store.tail('x', count=2)
    assert fragments == [b'fragment-4', b'fragment-5']
    assert len(positions) == 2

    one, one_positions = store.tail('x')
    assert one == [b'fragment-5']
    assert one_positions == positions[-1:]


def test_missing_partition_is_empty(store):
    assert store.tail('absent') == ([], [])


def test_incomplete_tail_reports_position(store):
    store.append_marked({'x': b'complete-one'})
    store.append_marked({'x': b'complete-two'})

    # Simulate a torn append: data bytes land before the index slot commits.
    partial = b'partial-payload'
    _append_raw_data(store, 'x', tail.mark(partial)[:7])

    with pytest.raises(TailIncomplete) as info:
        store.tail('x', count=1)

    error = info.value
    assert error.fragments == [b'complete-two']
    assert error.positions
    assert error.position == error.positions[-1] + (
        tail.MARKER_SIZE + len(b'complete-two')
    )
    assert error.written == 0
    assert error.expected == -1  # full leading marker not yet on disk

    # Asking for more confirmed history still returns every committed
    # fragment that precedes the in-flight one.
    with pytest.raises(TailIncomplete) as info_two:
        store.tail('x', count=2)
    assert info_two.value.fragments == [b'complete-one', b'complete-two']

    # Finish the data append but keep the index uncommitted: still reported
    # as in-flight, now with the full leading marker visible.
    _append_raw_data(store, 'x', tail.mark(partial)[7:])
    with pytest.raises(TailIncomplete) as info:
        store.tail('x', count=2)
    error = info.value
    assert error.expected == len(partial)
    assert error.written == len(partial)

    # Commit the index slot; the reported position now reads cleanly.
    if isinstance(store, File):
        with open(store.index_filename('x'), 'ab') as stream:
            stream.write(tail.index_entry(partial))
    else:
        index_key = store._index_key('x')
        store.data[index_key] = (
            store.data.get(index_key, b'') + tail.index_entry(partial)
        )

    payload, _next = store.read_fragment_at('x', error.position)
    assert payload == partial
    fragments, positions = store.tail('x', count=3)
    assert fragments == [b'complete-one', b'complete-two', partial]
    assert positions[-1] == error.position


def test_tail_of_large_partition_is_bounded(store):
    tracemalloc = pytest.importorskip('tracemalloc')
    chunk = b'a' * (1024 * 1024)
    # Sixty four one megabyte payloads keep roughly 64 MiB of history.  The
    # acceptance check only inspects the last two fragments.
    for _ in range(64):
        store.append_marked({'x': chunk})

    tracemalloc.start()
    fragments, positions = store.tail('x', count=2)
    before, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert fragments == [chunk, chunk]
    assert len(positions) == 2
    # Net new allocation covers the two returned fragments plus bounded
    # transient scan/index buffers; the transient part must stay below the
    # 512 KiB acceptance budget.
    assert peak - before - sum(map(len, fragments)) < 512 * 1024

    # Tail results must agree byte-for-byte with a sequential read of the
    # same two positions.
    for position, payload in zip(positions, fragments):
        reread, _next = store.read_fragment_at('x', position)
        assert reread == payload


def test_concurrent_appends_keep_last_two_clear(store):
    def writer(start, stop):
        for index in range(start, stop):
            store.append_marked({'x': b'payload-%04d' % index}, lock=True)

    threads = [
        threading.Thread(target=writer, args=(0, 50)),
        threading.Thread(target=writer, args=(50, 100)),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    fragments, positions = store.tail('x', count=2)
    assert len(fragments) == 2
    assert all(payload.startswith(b'payload-') for payload in fragments)
    for position, payload in zip(positions, fragments):
        reread, _next = store.read_fragment_at('x', position)
        assert reread == payload
    assert len(store.tail('x', count=100)[0]) == 100


def test_position_based_read_detects_corruption(store):
    store.append_marked({'x': b'abcdef'})
    _fragments, positions = store.tail('x')
    position = positions[0]

    raw = bytearray(_raw_data(store, 'x'))
    raw[position + tail.MARKER_SIZE] = ord(b'X')
    _set_raw_data(store, 'x', bytes(raw))

    with pytest.raises(ValueError):
        store.read_fragment_at('x', position)
