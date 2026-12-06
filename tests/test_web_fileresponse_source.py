import asyncio
import tempfile
from collections.abc import Iterator
from typing import BinaryIO
from unittest import mock

import pytest

from aiohttp import hdrs
from aiohttp.http_writer import StreamWriter
from aiohttp.test_utils import make_mocked_request
from aiohttp.web_fileresponse import FileResponse, FileSource


@pytest.fixture
def temporary_file() -> Iterator[BinaryIO]:
    with tempfile.TemporaryFile("w+b") as fileobj:
        fileobj.write(b"0123456789abcdefghij")
        fileobj.flush()
        yield fileobj


async def test_borrows_have_independent_positions_and_close_last(
    temporary_file: BinaryIO,
) -> None:
    source = FileSource(temporary_file)

    reader_a = source.borrow()
    reader_b = source.borrow()
    try:
        reader_a.seek(0)
        reader_b.seek(10)
        assert reader_a.read(4) == b"0123"
        assert reader_b.read(4) == b"abcd"
        assert reader_a.tell() == 4
        assert reader_b.tell() == 14
    finally:
        reader_a.close()
    assert not source.closed

    reader_b.close()
    assert source.reader_count == 0
    with source.borrow(offset=2, count=3) as reader:
        assert reader.read() == b"234"
    source.close()
    assert source.closed
    assert source.close_count == 1


def _writer() -> tuple[StreamWriter, bytearray]:
    writer = mock.create_autospec(StreamWriter, spec_set=True, instance=True)
    data = bytearray()

    async def write(chunk: bytes) -> None:
        data.extend(chunk)

    writer.write = write  # type: ignore[method-assign]
    writer.drain = mock.AsyncMock()
    return writer, data


async def test_concurrent_response_ranges_share_one_open_file(
    temporary_file: BinaryIO,
) -> None:
    source = FileSource(temporary_file)
    writer_a, data_a = _writer()
    writer_b, data_b = _writer()
    request_a = make_mocked_request(
        "GET",
        "http://example.com/file",
        headers={hdrs.RANGE: "bytes=0-9"},
        writer=writer_a,
    )
    request_b = make_mocked_request(
        "GET",
        "http://example.com/file",
        headers={hdrs.RANGE: "bytes=10-19"},
        writer=writer_b,
    )

    with mock.patch("aiohttp.web_fileresponse.NOSENDFILE", True):
        await asyncio.gather(
            FileResponse(source).prepare(request_a),
            FileResponse(source).prepare(request_b),
        )

    assert bytes(data_a) == b"0123456789"
    assert bytes(data_b) == b"abcdefghij"
    source.close()


async def test_cancelled_reader_does_not_break_survivor(
    temporary_file: BinaryIO,
) -> None:
    source = FileSource(temporary_file)
    writer_a, _ = _writer()
    writer_b, data_b = _writer()
    blocked = asyncio.Event()

    async def blocking_write(chunk: bytes) -> None:
        await blocked.wait()

    writer_a.write = blocking_write  # type: ignore[method-assign]
    request_a = make_mocked_request(
        "GET",
        "http://example.com/file",
        headers={hdrs.RANGE: "bytes=0-9"},
        writer=writer_a,
    )
    request_b = make_mocked_request(
        "GET",
        "http://example.com/file",
        headers={hdrs.RANGE: "bytes=10-19"},
        writer=writer_b,
    )

    with mock.patch("aiohttp.web_fileresponse.NOSENDFILE", True):
        task_a = asyncio.create_task(FileResponse(source).prepare(request_a))
        await asyncio.sleep(0)
        task_b = asyncio.create_task(FileResponse(source).prepare(request_b))
        await task_b

        task_a.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task_a

    assert bytes(data_b) == b"abcdefghij"
    source.close()


async def test_sendfile_uses_the_same_requested_range(
    temporary_file: BinaryIO,
) -> None:
    source = FileSource(temporary_file)
    writer, _ = _writer()
    request = make_mocked_request(
        "GET",
        "http://example.com/file",
        headers={hdrs.RANGE: "bytes=5-12"},
        writer=writer,
    )

    with (
        mock.patch.object(
            request._loop, "sendfile", autospec=True, spec_set=True
        ) as sendfile,
        mock.patch("aiohttp.web_fileresponse.NOSENDFILE", False),
    ):
        await FileResponse(source=source).prepare(request)

    args = sendfile.call_args.args
    assert args[2] == 5
    assert args[3] == 8
    source.close()


async def test_owned_open_file_closes_after_prepare(
    temporary_file: BinaryIO,
) -> None:
    closed = []
    original_close = temporary_file.close

    def record_close() -> None:
        closed.append(None)
        original_close()

    temporary_file.close = record_close  # type: ignore[method-assign]
    writer, data = _writer()
    request = make_mocked_request("GET", "http://example.com/file", writer=writer)

    with mock.patch("aiohttp.web_fileresponse.NOSENDFILE", True):
        await FileResponse(temporary_file).prepare(request)
        await asyncio.sleep(0)

    assert bytes(data) == b"0123456789abcdefghij"
    assert closed == [None]
