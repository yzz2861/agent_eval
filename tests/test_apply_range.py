from __future__ import annotations

import datetime as dt
import io
import typing as t

import pytest

from werkzeug.datastructures import ETag
from werkzeug.datastructures.headers import Headers
from werkzeug.datastructures.range import IfRange
from werkzeug.datastructures.range import Range
from werkzeug.exceptions import RequestedRangeNotSatisfiable
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers.response import Response


def make_response(
    *,
    method: str = "GET",
    if_range: IfRange | None = None,
    range: Range | None = None,
    status: int = 200,
    length: int | None = -1,
    etag: ETag | None = None,
    last_modified: dt.datetime | None = None,
) -> Response:
    headers = Headers()

    if if_range is not None:
        headers["If-Range"] = if_range.to_header()

    if range is not None:
        headers["Range"] = range.to_header()

    request = EnvironBuilder(method=method, headers=headers).get_request()
    response = Response("0123456789", status=status)

    if length != -1:
        response.content_length = length

    response.etag = etag
    response.last_modified = last_modified
    response.apply_range(request)
    return response


def test_advertise() -> None:
    response = make_response()
    assert response.status_code == 200
    assert response.accept_ranges == "bytes"
    assert not response.content_range


five = Range("bytes", [(0, 5)])


def test_range() -> None:
    response = make_response(range=five)
    assert response.status_code == 206
    assert response.accept_ranges == "bytes"
    assert response.content_range.to_header() == "bytes 0-4/10"
    assert response.content_length == 5
    assert response.text == "01234"


def test_clamp_stop() -> None:
    response = make_response(range=Range("bytes", [(7, 101)]))
    assert response.content_range.to_header() == "bytes 7-9/10"
    assert response.content_length == 3


def test_clamp_suffix() -> None:
    response = make_response(range=Range("bytes", [(-100, None)]))
    assert response.content_range.to_header() == "bytes 0-9/10"
    assert response.content_length == 10


def test_start_too_large() -> None:
    with pytest.raises(RequestedRangeNotSatisfiable):
        make_response(range=Range("bytes", [(20, None)]))


def test_only_first() -> None:
    response = make_response(range=Range("bytes", [(0, 5), (5, 10)]))
    assert response.content_range.to_header() == "bytes 0-4/10"
    assert response.content_length == 5


def test_precondition_applied() -> None:
    response = make_response(range=five, status=304)
    assert response.status_code == 304


def test_post() -> None:
    response = make_response(method="POST", range=five)
    assert response.status_code == 200


def test_other_unit() -> None:
    response = make_response(range=Range("other", [(0, 5)]))
    assert response.status_code == 200


@pytest.mark.parametrize("length", [None, 0])
def test_no_length(length: int | None) -> None:
    response = make_response(range=five, length=length)
    assert response.status_code == 200


@pytest.mark.parametrize(
    ("etag", "expect"),
    [
        (ETag("a"), 206),
        (ETag("b"), 200),
        (ETag("a", weak=True), 200),
        (None, 200),
    ],
)
def test_if_range_etag(etag: ETag | None, expect: int) -> None:
    response = make_response(range=five, if_range=IfRange(etag="a"), etag=etag)
    assert response.status_code == expect


modified = dt.datetime(2026, 9, 26, 8, 15, tzinfo=dt.UTC)
before = modified - dt.timedelta(days=1)
after = modified + dt.timedelta(days=1)


@pytest.mark.parametrize(
    ("last_modified", "expect"),
    [
        (modified, 206),
        (before, 200),
        (after, 200),
        (None, 200),
    ],
)
def test_if_range_date(last_modified: dt.datetime | None, expect: int) -> None:
    response = make_response(
        range=five, if_range=IfRange(date=modified), last_modified=last_modified
    )
    assert response.status_code == expect


class FileDouble:
    """A seekable file stand-in that records ``seek`` and ``read`` calls so
    tests can see exactly where the stream was positioned and read.
    """

    def __init__(self, data: bytes) -> None:
        self._file = io.BytesIO(data)
        self.records: list[tuple[str, t.Any, ...]] = []

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = 0) -> int:
        self.records.append(("seek", offset, whence))
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def read(self, size: int = -1) -> bytes:
        self.records.append(("read", size))
        return self._file.read(size)

    def close(self) -> None:
        pass

    @property
    def seeks(self) -> list[int]:
        return [args[0] for name, *args in self.records if name == "seek"]

    @property
    def reads(self) -> list[int]:
        return [args[0] for name, *args in self.records if name == "read"]


def make_file_response(
    file: FileDouble,
    *,
    range: Range | None = None,
    if_range: IfRange | None = None,
    etag: ETag | None = None,
    buffer_size: int = 4,
) -> Response:
    headers = Headers()

    if range is not None:
        headers["Range"] = range.to_header()

    if if_range is not None:
        headers["If-Range"] = if_range.to_header()

    request = EnvironBuilder(method="GET", headers=headers).get_request()
    response = Response(
        request.wrap_file(file, buffer_size=buffer_size),
        direct_passthrough=True,
    )
    response.content_length = 10
    response.etag = etag
    response.apply_range(request)
    return response


def test_file_range_seeks_to_start() -> None:
    """206: a wrapped seekable file is positioned at the start of the range
    immediately, and only the range bytes are read.
    """
    file = FileDouble(b"0123456789")
    response = make_file_response(file, range=Range("bytes", [(4, 8)]))
    assert response.status_code == 206
    assert response.content_range.to_header() == "bytes 4-7/10"
    assert response.content_length == 4
    # The file was seeked directly to the range start when the range was
    # applied, before anything was read.
    assert file.records[0] == ("seek", 4, 0)
    assert b"".join(response.response) == b"4567"
    # Nothing was read and discarded from the beginning of the file.
    assert file.seeks == [4]
    # Reads are clamped to the range, never reading past its end.
    assert file.reads == [4]


def test_file_range_if_range_mismatch_sends_complete() -> None:
    """200: If-Range does not match, the range is not applied and the
    complete entity is read from the initial position.
    """
    file = FileDouble(b"0123456789")
    response = make_file_response(
        file,
        range=Range("bytes", [(4, 8)]),
        if_range=IfRange(etag="outdated"),
        etag=ETag("current"),
    )
    assert response.status_code == 200
    assert response.content_length == 10
    assert b"".join(response.response) == b"0123456789"
    # The file was never seeked away from its initial position.
    assert file.seeks == []
    assert file.reads == [4, 4, 4, 4]


def test_file_range_not_satisfiable() -> None:
    """416: the range cannot be satisfied, the file is not touched."""
    file = FileDouble(b"0123456789")

    with pytest.raises(RequestedRangeNotSatisfiable):
        make_file_response(file, range=Range("bytes", [(20, None)]))

    assert file.records == []


def test_file_range_retry_repositions() -> None:
    """A retry with the same file positions it absolutely, it does not
    depend on where a previous attempt left the stream.
    """
    file = FileDouble(b"0123456789")
    response = make_file_response(file, range=Range("bytes", [(4, 8)]))
    assert b"".join(response.response) == b"4567"
    # The previous attempt left the file at the end of the range.
    assert file.tell() == 8

    retry = make_file_response(file, range=Range("bytes", [(4, 8)]))
    assert b"".join(retry.response) == b"4567"
    assert file.seeks == [4, 4]


def test_file_wrapper_offset() -> None:
    """A non-zero initial offset positions the file when it is wrapped, and
    ranges are applied relative to that offset.
    """
    file = FileDouble(b"xx0123456789")
    request = EnvironBuilder(
        method="GET",
        headers=Headers({"Range": Range("bytes", [(4, 8)]).to_header()}),
    ).get_request()
    response = Response(
        request.wrap_file(file, buffer_size=4, offset=2),
        direct_passthrough=True,
    )
    response.content_length = 10
    response.apply_range(request)
    assert response.status_code == 206
    assert b"".join(response.response) == b"4567"
    # Wrapped at offset 2, then range start 4 is absolute position 6.
    assert file.seeks == [2, 6]
    assert file.reads == [4]
