from __future__ import annotations

import asyncio
import pathlib
from unittest import mock

import pytest

import aiohttp
from aiohttp import web
from aiohttp.client_exceptions import ClientPayloadError
from aiohttp.helpers import DEFAULT_CHUNK_SIZE
from aiohttp.streams import StreamReader
from aiohttp.test_utils import TestClient, TestServer

BLOCK_SIZE = 1024
BLOCK_COUNT = 6
BLOCKS = tuple(
    f"tile-{index:02d}-".encode()
    + bytes((index * 13 + offset) % 256 for offset in range(BLOCK_SIZE - 8))
    for index in range(BLOCK_COUNT)
)
TILE_BODY = b"".join(BLOCKS)
SMALL_IMAGE = b"\x89PNG\r\n\x1a\n" + b"small-micrograph-thumbnail"

BLOCK_ACKS_KEY = web.AppKey("block_acks", list[asyncio.Event])


def make_source() -> StreamReader:
    loop = asyncio.get_running_loop()
    return StreamReader(
        mock.Mock(_reading_paused=False),
        DEFAULT_CHUNK_SIZE,
        loop=loop,
    )


async def test_body_split_forwards_all_chunks_and_preserves_primary_eof() -> None:
    source = make_source()
    split = source.split_body(max_lag=10_000)
    primary_chunks: list[bytes] = []
    validator_chunks: list[bytes] = []

    async def read_primary() -> None:
        async for chunk in split.disk.iter_any():
            primary_chunks.append(chunk)
            await asyncio.sleep(0)

    async def read_validator() -> None:
        async for chunk in split.validator.iter_any():
            validator_chunks.append(chunk)
            await asyncio.sleep(0)

    primary_task = asyncio.create_task(read_primary())
    validator_task = asyncio.create_task(read_validator())
    payload = [b"alpha", b"beta", b"gamma"]

    async def feed() -> None:
        for chunk in payload:
            source.feed_data(chunk)
            await asyncio.sleep(0)
        source.feed_eof()

    feed_task = asyncio.create_task(feed())
    await asyncio.gather(feed_task, primary_task, validator_task)

    assert b"".join(primary_chunks) == b"alphabetagamma"
    assert b"".join(validator_chunks) == b"alphabetagamma"
    assert await source.readany() == b""
    assert await split.validator.readany() == b""
    await split.aclose()


async def test_body_split_evicts_only_lagging_validator() -> None:
    source = make_source()
    budget = 20
    split = source.split_body(max_lag=budget)
    unit_blocks = [bytes([65 + index]) * 16 for index in range(6)]
    disk_chunks: list[bytes] = []
    validator_chunks: list[bytes] = []
    third_read = [asyncio.Event() for _ in range(3)]

    async def write_disk() -> None:
        async for chunk in source.iter_any():
            disk_chunks.append(chunk)

    async def validate_three_blocks() -> None:
        for index in range(3):
            chunk = await split.validator.readany()
            validator_chunks.append(chunk)
            third_read[index].set()

    disk_task = asyncio.create_task(write_disk())
    validator_task = asyncio.create_task(validate_three_blocks())

    for index, block in enumerate(unit_blocks[:3]):
        source.feed_data(block)
        await asyncio.wait_for(third_read[index].wait(), timeout=1)

    await asyncio.wait_for(validator_task, timeout=1)

    for block in unit_blocks[3:]:
        source.feed_data(block)
        await asyncio.sleep(0.01)

    source.feed_eof()
    await asyncio.wait_for(disk_task, timeout=1)

    lag_error = await asyncio.wait_for(split.wait_for_lag_exceeded(), timeout=1)
    assert isinstance(lag_error, aiohttp.BodySplitLagExceeded)
    assert lag_error.budget_bytes == budget
    assert lag_error.lag_bytes > budget
    assert validator_chunks == unit_blocks[:3]
    assert b"".join(disk_chunks) == b"".join(unit_blocks)

    with pytest.raises(aiohttp.BodySplitLagExceeded):
        await split.validator.readany()

    assert source._on_chunk_received is None
    await split.aclose()


async def test_body_split_broadcasts_underlying_error_to_both_readers() -> None:
    source = make_source()
    split = source.split_body(max_lag=100)
    primary_errors: list[BaseException] = []
    validator_errors: list[BaseException] = []

    async def read_primary() -> None:
        try:
            await source.readany()
        except BaseException as exc:  # noqa: BLE001 - test propagation
            primary_errors.append(exc)

    async def read_validator() -> None:
        try:
            await split.validator.readany()
        except BaseException as exc:  # noqa: BLE001 - test propagation
            validator_errors.append(exc)

    primary_task = asyncio.create_task(read_primary())
    validator_task = asyncio.create_task(read_validator())
    await asyncio.sleep(0.02)

    error = ClientPayloadError("truncated micrograph tile")
    source.set_exception(error)
    await asyncio.gather(primary_task, validator_task)

    assert primary_errors == [error]
    assert validator_errors == [error]
    await split.aclose()


async def test_empty_body_split_reaches_eof() -> None:
    split = aiohttp.BodySplit(aiohttp.EMPTY_PAYLOAD, max_lag=16)
    assert await split.validator.readany() == b""
    await split.aclose()


async def tile_handler(request: web.Request) -> web.StreamResponse:
    block_acks = request.app[BLOCK_ACKS_KEY]
    response = web.StreamResponse(headers={"Content-Length": str(len(TILE_BODY))})
    await response.prepare(request)
    for index, block in enumerate(BLOCKS):
        await response.write(block)
        await block_acks[index].wait()
    return response


async def small_image_handler(request: web.Request) -> web.Response:
    return web.Response(body=SMALL_IMAGE, headers={"Content-Type": "image/png"})


async def test_micrograph_tile_split_then_reuses_connection(
    tmp_path: pathlib.Path,
) -> None:
    block_acks = [asyncio.Event() for _ in BLOCKS]
    app = web.Application()
    app[BLOCK_ACKS_KEY] = block_acks
    app.router.add_get("/tile", tile_handler)
    app.router.add_get("/small.png", small_image_handler)

    reuse_count = 0
    trace_config = aiohttp.TraceConfig()

    async def on_connection_reuse(
        session: aiohttp.ClientSession,
        context: object,
        params: object,
    ) -> None:
        nonlocal reuse_count
        reuse_count += 1

    trace_config._on_connection_reuseconn.append(on_connection_reuse)
    connector = aiohttp.TCPConnector(limit=1)
    tile_protocol: object | None = None
    small_protocol: object | None = None

    try:
        async with TestClient(
            TestServer(app),
            connector=connector,
            trace_configs=[trace_config],
        ) as client:
            async with client.get("/tile") as response:
                assert response.connection is not None
                tile_protocol = response.connection.protocol
                split = response.split_body(max_lag=1536)
                tile_path = tmp_path / "micrograph.tile"

                async def save_to_disk() -> bytes:
                    received_blocks = 0
                    with tile_path.open("wb") as output:
                        async for chunk in split.disk.iter_any():
                            output.write(chunk)
                            block_acks[received_blocks].set()
                            received_blocks += 1
                        output.flush()
                    return tile_path.read_bytes()

                async def validate_first_three_blocks() -> bytes:
                    chunks: list[bytes] = []
                    for _ in range(3):
                        chunk = await split.validator.readany()
                        assert chunk
                        chunks.append(chunk)
                    return b"".join(chunks)

                disk_task = asyncio.create_task(save_to_disk())
                validator_task = asyncio.create_task(validate_first_three_blocks())

                validator_prefix = await asyncio.wait_for(validator_task, timeout=5)
                disk_body = await asyncio.wait_for(disk_task, timeout=5)
                lag_error = await asyncio.wait_for(
                    split.wait_for_lag_exceeded(), timeout=5
                )
                await split.aclose()

                assert validator_prefix == b"".join(BLOCKS[:3])
                assert disk_body == TILE_BODY
                assert tile_path.read_bytes() == TILE_BODY
                assert lag_error.budget_bytes == 1536
                assert lag_error.lag_bytes > 1536
                assert split.lag_exceeded

            async with client.get("/small.png") as small_response:
                small_body = await small_response.read()
                assert small_response.connection is not None
                small_protocol = small_response.connection.protocol

            assert small_body == SMALL_IMAGE
            assert reuse_count == 1
            assert small_protocol is tile_protocol
    finally:
        await connector.close()
