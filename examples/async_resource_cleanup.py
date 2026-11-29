"""Benign examples for B114 (async resource cleanup).

Nothing in this file is executed by the test suite.  The functions only
exercise the static model: acquisition adapters, release adapters, shield
adapters, exception edges, and cleanup completion evidence.
"""
import asyncio

import anyio


class Resource:
    async def aclose(self):
        pass

    def close(self):
        pass


async def acquire():
    return Resource()


async def work():
    await asyncio.sleep(0)


async def audit():
    await asyncio.sleep(0)


async def unsafe_double_cancellation():
    connection = await acquire()
    try:
        await work()
    finally:
        await connection.aclose()  # B114: can be cancelled again


async def safe_nested_shield():
    connection = await acquire()
    try:
        await work()
    finally:
        await asyncio.shield(asyncio.shield(connection.aclose()))


async def safe_synchronous_release():
    connection = await acquire()
    try:
        await work()
    finally:
        connection.close()


async def unsafe_cancellation_handler():
    connection = await acquire()
    try:
        await work()
    except asyncio.CancelledError:
        await connection.aclose()  # B114: second cancellation
        raise
    connection.close()


async def unsafe_unknown_helper():
    connection = await acquire()
    try:
        await work()
    finally:
        await audit()  # B114: may suspend before the release below
        connection.close()


async def unsafe_missing_release():
    connection = await acquire()
    await work()  # B114: cancellation leaves connection live


async def safe_shielded_cleanup_scope():
    connection = await acquire()
    with anyio.CancelScope(shield=True):
        try:
            await work()
        finally:
            await connection.aclose()


async def safe_async_with_under_shield():
    with anyio.CancelScope(shield=True):
        async with acquire() as connection:
            await work()
