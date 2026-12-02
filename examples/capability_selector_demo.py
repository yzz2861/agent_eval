"""Demonstrate capability-aware leasing, cancellation, and safe cleanup."""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import aiosqlite  # noqa: E402
from aiosqlite.selector import Capability, ConnectionSelector  # noqa: E402

SYLLABLE_ORDER = {"ba": 0, "ka": 1, "ma": 2, "na": 3, "ta": 4}


def syllable_sort_key(text):
    parts = str(text).split("-")
    return ".".join(f"{SYLLABLE_ORDER.get(part, 99):02d}" for part in parts)


def int_sum(left, right):
    return int(left) + int(right)


async def fetchall(connection, sql, parameters=()):
    cursor = await connection.execute(sql, parameters)
    try:
        return await cursor.fetchall()
    finally:
        await cursor.close()


async def main():
    syllable_connection = await aiosqlite.connect(":memory:")
    aggregate_connection = await aiosqlite.connect(":memory:")

    await syllable_connection.create_function(
        "syllable_sort_key", 1, syllable_sort_key, deterministic=True
    )
    await aggregate_connection.create_function(
        "int_sum", 2, int_sum, deterministic=True
    )

    for connection in (syllable_connection, aggregate_connection):
        await connection.execute(
            "CREATE TABLE tags (id INTEGER PRIMARY KEY, syllable TEXT, weight INTEGER)"
        )
        await connection.executemany(
            "INSERT INTO tags (syllable, weight) VALUES (?, ?)",
            [("ma", 10), ("ba", 20), ("ka", 30)],
        )
        await connection.commit()

    selector = ConnectionSelector(
        capabilities={
            "syllable_sort": Capability(
                "syllable_sort",
                functions=("syllable_sort_key",),
                probe="SELECT syllable_sort_key(?)",
                parameters=("ba-ka",),
                expected="00.01",
            ),
            "int_aggregate": Capability(
                "int_aggregate",
                functions=("int_sum",),
                probe="SELECT int_sum(?, ?)",
                parameters=(40, 2),
                expected=42,
            ),
        }
    )
    selector.add(syllable_connection, name="acoustic-syllables")
    selector.add(aggregate_connection, name="integer-aggregate")

    holder = await selector.acquire("syllable_sort")
    await holder.fetchall("CREATE TEMP TABLE lease_scratch (value INTEGER)")
    holder.add_cleanup("DROP TABLE IF EXISTS lease_scratch")

    async def wait_for_syllable_lease():
        async with selector.lease("syllable_sort") as lease:
            return await lease.fetchall("SELECT 1")

    waiter = asyncio.create_task(wait_for_syllable_lease())
    await asyncio.sleep(0.05)
    waiter.cancel()
    try:
        await waiter
    except asyncio.CancelledError:
        print("cancelled waiter: no connection was taken or closed")

    await holder.release()
    scratch = await fetchall(
        syllable_connection,
        "SELECT name FROM sqlite_temp_master WHERE name = 'lease_scratch'",
    )
    print(f"lease cleanup removed scratch state on holder only: {scratch == []}")

    total = await selector.query_one(
        "int_aggregate",
        "SELECT int_sum(SUM(weight), ?) FROM tags",
        (7,),
    )
    print(f"integer aggregate result: {total[0]}")

    async with selector.lease("int_aggregate") as lease:
        print(f"selected connection: {lease.label}")
        print(f"selected capabilities: {sorted(lease.capabilities)}")

    ordered = await selector.query(
        "syllable_sort",
        "SELECT syllable, syllable_sort_key(syllable) AS key FROM tags ORDER BY key",
    )
    print(f"syllable sort still works: {[row[0] for row in ordered]}")

    print(f"verified pool: {selector.describe()}")
    await selector.close()


if __name__ == "__main__":
    asyncio.run(main())
