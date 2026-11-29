"""Tests for the ijson.integrity completeness receipts."""

import io

import pytest

import ijson
from ijson import IncompleteJSONError, JSONError
from ijson.integrity import (
    IncompleteScanError, ObjectBoundary, StopReason, items_with_receipt,
)


class ShortReadStream(object):
    """File-like object that never returns more than ``chunk`` bytes per
    read, forcing the parser to reassemble the document from many short
    reads."""

    def __init__(self, data, chunk=1):
        self._buffer = io.BytesIO(data)
        self._chunk = chunk

    def read(self, size=-1):
        if size is None or size < 0 or size > self._chunk:
            size = self._chunk
        return self._buffer.read(size)


class FailingStream(ShortReadStream):
    """Short-read stream that raises IOError after ``fail_after`` reads."""

    def __init__(self, data, fail_after, chunk=1):
        super(FailingStream, self).__init__(data, chunk)
        self._reads_left = fail_after

    def read(self, size=-1):
        if self._reads_left <= 0:
            raise IOError("simulated source failure")
        self._reads_left -= 1
        return super(FailingStream, self).read(size)


def scan(data, prefix, chunk=1, **kwargs):
    return items_with_receipt(ShortReadStream(data, chunk), prefix, **kwargs)


@pytest.mark.parametrize("chunk", [1, 3, 7])
def test_normal_completion(chunk):
    it, receipt = scan(
        b'{"rows": [{"id": 1}, {"id": 2}], "tail": true}', "rows.item", chunk
    )
    assert [{"id": 1}, {"id": 2}] == list(it)
    assert receipt.complete
    assert receipt.finished
    assert receipt.stop_reason is StopReason.COMPLETED
    assert receipt.error is None
    assert receipt.confirmed_count == 2
    assert receipt.confirmed_boundaries == [
        ObjectBoundary("rows.item", 0),
        ObjectBoundary("rows.item", 1),
    ]
    assert receipt.negatives_valid
    receipt.require_complete()  # does not raise
    description = receipt.describe()
    assert "are valid" in description
    assert "NOT valid" not in description


def test_normal_completion_proves_absence():
    it, receipt = scan(b'{"rows": [{"id": 1}]}', "missing.item")
    assert [] == list(it)
    assert receipt.complete
    # The scope was fully scanned, so the non-hit is proven.
    assert receipt.negatives_valid


def test_trailing_syntax_error():
    it, receipt = scan(b'[{"id": 1}, {"id": 2}, {"id": 3}, ]', "item")
    # Objects completed before the error are still emitted...
    assert [{"id": 1}, {"id": 2}, {"id": 3}] == list(it)
    # ...but the report is explicitly incomplete.
    assert not receipt.complete
    assert receipt.stop_reason is StopReason.PARSE_ERROR
    assert isinstance(receipt.error, JSONError)
    assert not isinstance(receipt.error, IncompleteJSONError)
    assert receipt.confirmed_count == 3
    # A fourth item cannot be ruled out: the non-hit is not proven.
    assert not receipt.negatives_valid
    with pytest.raises(IncompleteScanError):
        receipt.require_complete()
    assert "NOT valid" in receipt.describe()


def test_truncated_tail():
    it, receipt = scan(b'[{"id": 1}, {"id": 2}, {"id":', "item")
    assert [{"id": 1}, {"id": 2}] == list(it)
    assert not receipt.complete
    assert receipt.stop_reason is StopReason.PARSE_ERROR
    assert isinstance(receipt.error, IncompleteJSONError)
    assert receipt.confirmed_count == 2
    assert not receipt.negatives_valid


def test_caller_close():
    data = b"[" + b", ".join(b'{"id": %d}' % i for i in range(10)) + b"]"
    it, receipt = scan(data, "item")
    assert {"id": 0} == next(it)
    assert {"id": 1} == next(it)
    it.close()
    assert receipt.finished
    assert not receipt.complete
    assert receipt.stop_reason is StopReason.CLOSED_BY_CALLER
    assert receipt.error is None
    # Both emitted objects were fully built, so their boundaries stand...
    assert receipt.confirmed_count == 2
    # ...but nothing about the remaining eight objects is known.
    assert not receipt.negatives_valid
    with pytest.raises(IncompleteScanError):
        receipt.require_complete()


def test_close_before_start():
    it, receipt = scan(b'[{"id": 1}]', "item")
    it.close()
    # The scan never ran, so no stop reason was recorded and no negative
    # judgment is valid.
    assert not receipt.finished
    assert not receipt.complete
    assert not receipt.negatives_valid
    assert receipt.confirmed_count == 0


def test_source_error_is_recorded_and_reraised():
    it, receipt = items_with_receipt(
        FailingStream(b"[1, 2, 3]", fail_after=3), "item"
    )
    with pytest.raises(IOError):
        list(it)
    assert receipt.stop_reason is StopReason.SOURCE_ERROR
    assert isinstance(receipt.error, IOError)
    assert not receipt.complete
    assert not receipt.negatives_valid


def test_receipt_is_updated_live():
    it, receipt = scan(b'[{"id": 1}, {"id": 2}]', "item")
    assert not receipt.finished
    assert not receipt.complete
    assert not receipt.negatives_valid
    next(it)
    assert receipt.confirmed_count == 1
    assert not receipt.finished
    assert [{"id": 2}] == list(it)
    assert receipt.complete


def test_explicit_backend():
    it, receipt = items_with_receipt(
        ShortReadStream(b'{"a": [1, 2]}'),
        "a.item",
        backend=ijson.get_backend("python"),
    )
    assert [1, 2] == list(it)
    assert receipt.complete


def test_object_boundary_repr_and_equality():
    boundary = ObjectBoundary("item", 3)
    assert boundary == ObjectBoundary("item", 3)
    assert boundary != ObjectBoundary("item", 4)
    assert boundary != ObjectBoundary("other", 3)
    assert "item" in repr(boundary)
