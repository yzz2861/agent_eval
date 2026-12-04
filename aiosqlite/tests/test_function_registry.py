# Copyright Amethyst Reese
# Licensed under the MIT license

"""
Tests for declarative window/aggregate function registration.

The headline scenario replaces a function definition while a cursor is
midway through batched reads.  It verifies that:

- the already-open cursor keeps returning the old version's results for
  its remaining rows;
- a cursor opened after the swap returns the new version's results;
- the caller's function classes are constructed and destroyed on the
  aiosqlite worker thread (never the event-loop/test thread);
- failures raised inside callbacks are reported with the function name.
"""

import sqlite3
import threading
import unittest
from typing import Any, List, Tuple
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite import FunctionInvocationError, FunctionSpec


def make_window_class(label: str, bonus: int, marker: str, events: List[Tuple]):
    """Build a cumulative window function recording its thread lifecycle."""

    class EarthquakeWindow:
        def __init__(self) -> None:
            self.total = 0
            events.append(
                (
                    "construct",
                    label,
                    threading.get_ident(),
                    threading.current_thread().name,
                )
            )

        def step(self, value: Any) -> None:
            if value is not None:
                self.total += int(value) + bonus

        def value(self) -> str:
            return f"{marker}:{self.total}"

        def inverse(self, value: Any) -> None:
            if value is not None:
                self.total -= int(value) + bonus

        def finalize(self) -> None:
            events.append(
                (
                    "finalize",
                    label,
                    threading.get_ident(),
                    threading.current_thread().name,
                )
            )

        def __del__(self) -> None:
            events.append(
                (
                    "destroy",
                    label,
                    threading.get_ident(),
                    threading.current_thread().name,
                )
            )

    EarthquakeWindow.__name__ = f"EarthquakeWindow_{label}"
    return EarthquakeWindow


class MaxMagnitudeAggregate:
    """Aggregate returning the maximum magnitude seen."""

    def __init__(self) -> None:
        self.maximum = None

    def step(self, value: Any) -> None:
        if value is not None and (self.maximum is None or value > self.maximum):
            self.maximum = value

    def finalize(self) -> Any:
        return self.maximum


class TestFunctionRegistration(IsolatedAsyncioTestCase):
    async def test_create_window_function_basic(self) -> None:
        class RunningSum:
            def __init__(self) -> None:
                self.total = 0

            def step(self, value: int) -> None:
                self.total += value

            def value(self) -> int:
                return self.total

            def inverse(self, value: int) -> None:
                self.total -= value

            def finalize(self) -> None: ...

        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table quakes (id integer, mag integer)")
            await db.executemany(
                "insert into quakes values (?, ?)", [(i, i) for i in range(5)]
            )
            await db.commit()
            await db.create_window_function("running_sum", 1, RunningSum)
            async with db.execute(
                "select id, running_sum(mag) over (order by id) from quakes order by id"
            ) as cursor:
                rows = await cursor.fetchall()
            self.assertEqual([row[1] for row in rows], [0, 1, 3, 6, 10])

    async def test_create_aggregate_basic(self) -> None:
        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table quakes (mag integer)")
            await db.executemany(
                "insert into quakes values (?)", [(i,) for i in range(1, 6)]
            )
            await db.commit()
            await db.create_aggregate("max_mag", 1, MaxMagnitudeAggregate)
            async with db.execute("select max_mag(mag) from quakes") as cursor:
                row = await cursor.fetchone()
            self.assertEqual(row[0], 5)

    async def test_two_sources_window_and_aggregate_on_one_connection(self) -> None:
        source_a = make_window_class("source_a", 0, "A", [])
        source_b = make_window_class("source_b", 10, "B", [])

        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table quakes (id integer, mag integer)")
            await db.executemany(
                "insert into quakes values (?, ?)", [(i, i) for i in range(4)]
            )
            await db.commit()
            await db.create_window_function("window_a", 1, source_a)
            await db.create_window_function("window_b", 1, source_b)
            await db.create_aggregate("quake_max", 1, MaxMagnitudeAggregate)

            sql = (
                "select id, "
                "window_a(mag) over (order by id rows between unbounded preceding and current row), "
                "window_b(mag) over (order by id rows between unbounded preceding and current row) "
                "from quakes order by id"
            )
            async with db.execute(sql) as cursor:
                rows = await cursor.fetchall()

            self.assertEqual(
                [(r[1], r[2]) for r in rows],
                [
                    ("A:0", "B:10"),
                    ("A:1", "B:21"),
                    ("A:3", "B:33"),
                    ("A:6", "B:46"),
                ],
            )

            async with db.execute("select quake_max(mag) from quakes") as cursor:
                self.assertEqual((await cursor.fetchone())[0], 3)

    async def test_replace_window_between_batches_pins_old_cursor(self) -> None:
        events: List[Tuple] = []
        version_one = make_window_class("v1", bonus=0, marker="V1", events=events)
        version_two = make_window_class("v2", bonus=1000, marker="V2", events=events)

        main_thread = threading.get_ident()
        async with aiosqlite.connect(":memory:", iter_chunk_size=4) as db:
            worker_thread = db._thread.ident
            self.assertNotEqual(worker_thread, main_thread)

            await db.execute("create table quakes (id integer, mag integer)")
            await db.executemany(
                "insert into quakes values (?, ?)", [(i, i) for i in range(12)]
            )
            await db.commit()

            await db.create_window_function("quake_cum", 1, version_one)

            sql = (
                "select id, quake_cum(mag) over "
                "(order by id rows between unbounded preceding and current row) "
                "from quakes order by id"
            )
            old_cursor = await db.execute(sql)
            first_batch = await old_cursor.fetchmany(4)
            self.assertEqual(
                [row[1] for row in first_batch],
                ["V1:0", "V1:1", "V1:3", "V1:6"],
            )

            # The replacement is wedged between batch reads.
            await db.create_window_function("quake_cum", 1, version_two)

            remaining = await old_cursor.fetchmany(100)
            self.assertEqual(
                [row[1] for row in remaining],
                [
                    "V1:10",
                    "V1:15",
                    "V1:21",
                    "V1:28",
                    "V1:36",
                    "V1:45",
                    "V1:55",
                    "V1:66",
                ],
            )
            await old_cursor.close()

            new_cursor = await db.execute(sql)
            new_rows = await new_cursor.fetchall()
            self.assertEqual(
                [row[1] for row in new_rows],
                [
                    "V2:1000",
                    "V2:2001",
                    "V2:3003",
                    "V2:4006",
                    "V2:5010",
                    "V2:6015",
                    "V2:7021",
                    "V2:8028",
                    "V2:9036",
                    "V2:10045",
                    "V2:11055",
                    "V2:12066",
                ],
            )
            await new_cursor.close()

        # Construction and destruction of both versions happened on the
        # worker thread that owns the sqlite connection.
        self.assertTrue(events, "expected thread lifecycle evidence")
        for phase, label, thread_id, thread_name in events:
            self.assertEqual(
                thread_id,
                worker_thread,
                f"{phase} of {label} ran on {thread_name!r} "
                f"(tid={thread_id}), expected worker tid={worker_thread}",
            )
            self.assertNotEqual(thread_id, main_thread)
        self.assertTrue(
            any(phase == "construct" and label == "v1" for phase, label, _, _ in events)
        )
        self.assertTrue(
            any(phase == "destroy" and label == "v1" for phase, label, _, _ in events)
        )
        self.assertTrue(
            any(phase == "construct" and label == "v2" for phase, label, _, _ in events)
        )
        self.assertTrue(
            any(phase == "destroy" and label == "v2" for phase, label, _, _ in events)
        )

    async def test_replace_aggregate_between_batches_pins_old_cursor(self) -> None:
        events: List[Tuple] = []

        class SumV1:
            def __init__(self) -> None:
                self.total = 0
                events.append(("construct", "agg_v1", threading.get_ident()))

            def step(self, value: Any) -> None:
                self.total += value or 0

            def finalize(self) -> int:
                events.append(("destroy", "agg_v1", threading.get_ident()))
                return self.total

        class SumV2:
            def __init__(self) -> None:
                self.total = 0
                events.append(("construct", "agg_v2", threading.get_ident()))

            def step(self, value: Any) -> None:
                self.total += (value or 0) + 10000

            def finalize(self) -> int:
                events.append(("destroy", "agg_v2", threading.get_ident()))
                return self.total

        async with aiosqlite.connect(":memory:") as db:
            worker_thread = db._thread.ident
            await db.execute("create table grouped (grp integer, x integer)")
            await db.executemany(
                "insert into grouped values (?, ?)",
                [(i % 6, i) for i in range(24)],
            )
            await db.commit()
            await db.create_aggregate("group_sum", 1, SumV1)

            sql = "select grp, group_sum(x) from grouped group by grp order by grp"
            cursor = await db.execute(sql)
            self.assertEqual(await cursor.fetchmany(2), [(0, 36), (1, 40)])

            await db.create_aggregate("group_sum", 1, SumV2)

            remaining = await cursor.fetchmany(100)
            self.assertEqual(
                remaining,
                [(2, 44), (3, 48), (4, 52), (5, 56)],
            )
            await cursor.close()

            new_cursor = await db.execute(sql)
            rows = await new_cursor.fetchall()
            self.assertEqual(
                rows,
                [
                    (0, 36 + 4 * 10000),
                    (1, 40 + 4 * 10000),
                    (2, 44 + 4 * 10000),
                    (3, 48 + 4 * 10000),
                    (4, 52 + 4 * 10000),
                    (5, 56 + 4 * 10000),
                ],
            )
            await new_cursor.close()

        for _phase, _label, thread_id in events:
            self.assertEqual(thread_id, worker_thread)

    async def test_handle_replace_and_registry_context(self) -> None:
        class V1:
            def __init__(self) -> None:
                self.total = 0

            def step(self, x: int) -> None:
                self.total += x

            def value(self) -> int:
                return self.total

            def inverse(self, x: int) -> None:
                self.total -= x

            def finalize(self) -> None: ...

        class V2(V1):
            def step(self, x: int) -> None:
                self.total += x + 7

        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table t (x integer)")
            await db.executemany("insert into t values (?)", [(i,) for i in range(3)])
            await db.commit()

            async with db.functions as registry:
                handle = await registry.register_window_function("hwin", 1, V1)
                self.assertEqual(handle.version, 1)
                async with db.execute(
                    "select hwin(x) over (order by x) from t order by x"
                ) as cursor:
                    self.assertEqual([r[0] for r in await cursor.fetchall()], [0, 1, 3])

                new_handle = await handle.replace(V2)
                self.assertEqual(new_handle.version, 2)
                async with db.execute(
                    "select hwin(x) over (order by x) from t order by x"
                ) as cursor:
                    rows = await cursor.fetchall()
                self.assertEqual([r[0] for r in rows], [7, 15, 24])

                await new_handle.unregister()
                with self.assertRaisesRegex(
                    sqlite3.OperationalError, "no such function: hwin"
                ):
                    async with db.execute("select hwin(1)") as cursor:
                        await cursor.fetchall()

    async def test_connect_with_declared_functions(self) -> None:
        class DeclaredWindow:
            def __init__(self) -> None:
                self.total = 0

            def step(self, x: int) -> None:
                self.total += x

            def value(self) -> int:
                return self.total

            def inverse(self, x: int) -> None:
                self.total -= x

            def finalize(self) -> None: ...

        specs = [
            FunctionSpec("window", "declared_win", 1, DeclaredWindow),
            (
                "aggregate",
                "declared_max",
                1,
                MaxMagnitudeAggregate,
            ),
        ]
        async with aiosqlite.connect(":memory:", functions=specs) as db:
            await db.execute("create table t (x integer)")
            await db.executemany("insert into t values (?)", [(i,) for i in range(4)])
            await db.commit()
            async with db.execute(
                "select declared_win(x) over (order by x) from t order by x"
            ) as cursor:
                rows = await cursor.fetchall()
            self.assertEqual(
                [r[0] for r in rows],
                [0, 1, 3, 6],
            )

            async with db.execute("select declared_max(x) from t") as cursor:
                self.assertEqual((await cursor.fetchone())[0], 3)

    async def test_decorator_and_overloaded_entry(self) -> None:
        async with aiosqlite.connect(":memory:") as db:

            @db.window_function("decorated_win", 1)
            class DecoratedWindow:
                def __init__(self) -> None:
                    self.total = 0

                def step(self, value: int) -> None:
                    self.total += value

                def value(self) -> int:
                    return self.total

                def inverse(self, value: int) -> None:
                    self.total -= value

                def finalize(self) -> None: ...

            @db.aggregate("decorated_max", 1)
            class DecoratedMax:
                def __init__(self) -> None:
                    self.maximum = None

                def step(self, value: int) -> None:
                    self.maximum = (
                        value if self.maximum is None else max(self.maximum, value)
                    )

                def finalize(self):
                    return self.maximum

            await db.execute("create table t (x integer)")
            await db.executemany("insert into t values (?)", [(i,) for i in range(4)])
            await db.commit()

            # Decorator declarations were queued at class definition time
            # and are live for the first query.
            async with db.execute(
                "select decorated_win(x) over (order by x) from t order by x"
            ) as cursor:
                self.assertEqual([r[0] for r in await cursor.fetchall()], [0, 1, 3, 6])
            async with db.execute("select decorated_max(x) from t") as cursor:
                self.assertEqual((await cursor.fetchone())[0], 3)

            # The same entry also supports the awaited registration form.

            class AwaitWindow(DecoratedWindow):
                def step(self, value: int) -> None:
                    self.total += value + 100

            handle = await db.window_function("awaited_win", 1, AwaitWindow)
            self.assertEqual(handle.version, 1)
            async with db.execute(
                "select awaited_win(x) over (order by x) from t order by x"
            ) as cursor:
                self.assertEqual(
                    [r[0] for r in await cursor.fetchall()],
                    [100, 201, 303, 406],
                )

    async def test_callback_exception_preserves_function_name(self) -> None:
        class BrokenWindow:
            def __init__(self) -> None: ...

            def step(self, value: Any) -> None:
                if value == 2:
                    raise ValueError("sensor fault in window")

            def value(self) -> int:
                return 0

            def inverse(self, value: Any) -> None: ...

            def finalize(self) -> None: ...

        class BrokenAggregate:
            def __init__(self) -> None: ...

            def step(self, value: Any) -> None:
                if value == 2:
                    raise RuntimeError("sensor fault in aggregate")

            def finalize(self) -> int:
                return 0

        def broken_plain(value: int) -> int:
            if value == 2:
                raise KeyError("sensor fault in plain")
            return value

        async with aiosqlite.connect(":memory:") as db:
            await db.execute("create table t (x integer)")
            await db.executemany("insert into t values (?)", [(i,) for i in range(5)])
            await db.commit()

            await db.create_window_function("quake_broken_window", 1, BrokenWindow)
            with self.assertRaises(FunctionInvocationError) as cm:
                async with db.execute(
                    "select x, quake_broken_window(x) over (order by x) from t order by x"
                ) as cursor:
                    await cursor.fetchall()
            self.assertIn("quake_broken_window", str(cm.exception))
            self.assertEqual(cm.exception.function_name, "quake_broken_window")
            self.assertIsInstance(cm.exception.__cause__, ValueError)
            self.assertIn("sensor fault in window", str(cm.exception.__cause__))

            await db.create_aggregate("quake_broken_agg", 1, BrokenAggregate)
            with self.assertRaisesRegex(
                sqlite3.OperationalError, "quake_broken_agg"
            ) as cm:
                async with db.execute("select quake_broken_agg(x) from t") as cursor:
                    await cursor.fetchall()
            self.assertIsInstance(cm.exception.__cause__, RuntimeError)

            await db.create_function("quake_broken_plain", 1, broken_plain)
            with self.assertRaisesRegex(
                sqlite3.OperationalError, "quake_broken_plain"
            ) as cm:
                async with db.execute(
                    "select quake_broken_plain(x) from t order by x"
                ) as cursor:
                    await cursor.fetchall()
            self.assertIsInstance(cm.exception.__cause__, KeyError)

    async def test_create_window_function_none_clears(self) -> None:
        class Window:
            def __init__(self) -> None:
                self.total = 0

            def step(self, x: int) -> None:
                self.total += x

            def value(self) -> int:
                return self.total

            def inverse(self, x: int) -> None:
                self.total -= x

            def finalize(self) -> None: ...

        async with aiosqlite.connect(":memory:") as db:
            await db.create_window_function("temporary_win", 1, Window)
            async with db.execute("select temporary_win(1) over ()") as cursor:
                self.assertEqual((await cursor.fetchone())[0], 1)
            await db.create_window_function("temporary_win", 1, None)
            with self.assertRaisesRegex(
                sqlite3.OperationalError, "no such function: temporary_win"
            ):
                await db.execute("select temporary_win(1) over ()")


if __name__ == "__main__":
    unittest.main()
