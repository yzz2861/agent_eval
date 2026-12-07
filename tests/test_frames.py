import io

import pytest

from ijson import common


FRAME_1 = b'{"id": 1, "ok": true}'
FRAME_2_TRUNCATED = b'{"id": 2,'
FRAME_3 = b'{"id": 3}'
FRAME_LENGTHS = [len(FRAME_1), len(FRAME_2_TRUNCATED), len(FRAME_3)]
STREAM = FRAME_1 + FRAME_2_TRUNCATED + FRAME_3


class TrackingReader:
    def __init__(self, data):
        self._data = io.BytesIO(data)
        self.read_sizes = []

    def read(self, size=-1):
        self.read_sizes.append(size)
        return self._data.read(size)

    @property
    def position(self):
        return self._data.tell()


def _cross_frame_chunks(data):
    """Chunks whose boundaries deliberately cross all three frame boundaries."""
    cuts = [0, 3, 7, 14, 19, len(data)]
    return [data[a:b] for a, b in zip(cuts, cuts[1:])]


def test_three_frames_cross_chunks_continue_after_truncated(backend):
    results = list(backend.frames(_cross_frame_chunks(STREAM), FRAME_LENGTHS))

    assert [1, 2, 3] == [r.frame_number for r in results]
    assert [True, False, True] == [r.committed for r in results]
    assert [{'id': 1, 'ok': True}] == results[0].values
    assert [] == results[1].values
    assert [{'id': 3}] == results[2].values

    # The malformed frame is reported with the cross-backend logical frame
    # number and the underlying parser exception.
    assert isinstance(results[1].error, common.FrameError)
    assert 2 == results[1].error.frame_number
    assert isinstance(results[1].error.underlying, common.IncompleteJSONError)
    assert 'invalid JSON frame' in str(results[1].error)


def test_frame_items_only_yields_committed_objects(backend):
    assert [{'id': 1, 'ok': True}, {'id': 3}] == list(
        backend.frame_items(_cross_frame_chunks(STREAM), FRAME_LENGTHS))

    assert [(1, {'id': 1, 'ok': True}), (3, {'id': 3})] == list(
        backend.frame_items(_cross_frame_chunks(STREAM), FRAME_LENGTHS,
                            with_frame_number=True))


def test_network_reader_stops_at_frame_boundaries(backend):
    reader = TrackingReader(STREAM)
    results = list(backend.frames(reader, FRAME_LENGTHS))

    assert len(STREAM) == reader.position
    # No read is issued past the last frame boundary and no read request is
    # larger than the remaining bytes of the current frame.
    assert sum(FRAME_LENGTHS) == reader.position
    assert [len(FRAME_1), len(FRAME_2_TRUNCATED), len(FRAME_3)] == reader.read_sizes
    assert [len(FRAME_1), len(FRAME_1) + len(FRAME_2_TRUNCATED), len(STREAM)] == [
        r.network_position for r in results]


def test_descriptor_frames_are_independent(backend):
    # The second frame's payload is shorter than its declared length.  The third
    # frame is still a separate caller frame and must parse successfully.
    specs = [
        (len(FRAME_1), FRAME_1),
        (len(FRAME_2_TRUNCATED) + 10, FRAME_2_TRUNCATED),
        (len(FRAME_3), FRAME_3),
    ]
    results = list(backend.frames(specs))

    assert [True, False, True] == [r.committed for r in results]
    assert [{'id': 1, 'ok': True}] == results[0].values
    assert [{'id': 3}] == results[2].values
    assert 'length' in results[1].error.reason


def test_large_frame_is_only_scanned(backend):
    payload = b'{"data": "' + b'x' * 100 + b'"}'
    result = list(backend.frames(
        io.BytesIO(payload), [len(payload)], max_buffer_size=10))[0]

    assert result.valid
    assert result.scanned
    assert not result.committed
    assert [] == result.values
    assert result.event_count > 0


def test_length_prefix_framing(backend):
    stream = b''.join(
        len(frame).to_bytes(4, 'big') + frame
        for frame in (FRAME_1, FRAME_2_TRUNCATED, FRAME_3))
    results = list(backend.frames(io.BytesIO(stream), length_prefix=4))

    assert [True, False, True] == [r.committed for r in results]
    assert [{'id': 1, 'ok': True}] == results[0].values
    assert [{'id': 3}] == results[2].values
