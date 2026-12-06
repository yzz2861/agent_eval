# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import sqlite3
import uuid
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Callable, Optional
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite import AdoptionLog, AdoptionRecord, TypePolicy


@dataclass(frozen=True)
class Quantity:
    value: float
    unit: str


class DimensionText(str):
    pass


def encode_quantity(value: Quantity) -> str:
    return f"{value.value:g} {value.unit}"


def decode_quantity(value: Any) -> Quantity:
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    number, unit = str(value).split(" ", 1)
    return Quantity(float(number), unit)


def encode_dimension_text(value: DimensionText) -> str:
    return str(value)


def decode_dimension_text(value: Any) -> DimensionText:
    if isinstance(value, bytes):
        value = value.decode("utf-8")
    return DimensionText(str(value))


def make_numeric_policy(
    recorder: Optional[Callable[[AdoptionRecord], None]] = None,
    *,
    name: str = "numeric-with-unit",
) -> TypePolicy:
    return TypePolicy.for_type(
        "dimension",
        name=name,
        encode=encode_quantity,
        decode=decode_quantity,
        python_types=(Quantity,),
        columns=("reading",),
        recorder=recorder,
    )


def make_text_policy(
    recorder: Optional[Callable[[AdoptionRecord], None]] = None,
    *,
    name: str = "raw-dimensional-string",
) -> TypePolicy:
    return TypePolicy.for_type(
        "dimension",
        name=name,
        encode=encode_dimension_text,
        decode=decode_dimension_text,
        python_types=(DimensionText,),
        columns=("reading",),
        recorder=recorder,
    )


class TypeAdapterPolicyTest(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        temporary_directory = TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.db = Path(temporary_directory.name) / "types.db"
        self.insert_sql = "insert into observations (id, reading) values (?, ?)"
        self.select_sql = "select id, reading from observations order by id"

    async def create_schema(self) -> None:
        async with aiosqlite.connect(self.db) as db:
            await db.execute(
                "create table observations ("
                "id integer primary key, reading dimension not null)"
            )
            await db.commit()

    async def test_interleaved_connections_record_effective_types(self) -> None:
        await self.create_schema()

        numeric_log = AdoptionLog()
        text_log = AdoptionLog()
        numeric_policy = make_numeric_policy(numeric_log.record)
        text_policy = make_text_policy(text_log.record)

        global_converters = dict(sqlite3.converters)
        global_adapters = dict(sqlite3.adapters)
        write_order: list[tuple[str, int]] = []
        numeric_turn = asyncio.Event()
        text_turn = asyncio.Event()

        async with (
            aiosqlite.connect(self.db, type_policy=numeric_policy) as numeric_db,
            aiosqlite.connect(self.db, type_policy=text_policy) as text_db,
        ):
            numeric_db.row_factory = aiosqlite.Row
            text_db.row_factory = aiosqlite.Row

            async def numeric_writer() -> None:
                rows = (
                    (1, Quantity(12.0, "m")),
                    (3, Quantity(3.0, "km")),
                )
                for row_id, measurement in rows:
                    await numeric_turn.wait()
                    numeric_turn.clear()
                    await numeric_db.execute(self.insert_sql, (row_id, measurement))
                    await numeric_db.commit()
                    write_order.append(("numeric", row_id))
                    text_turn.set()

            async def text_writer() -> None:
                rows = (
                    (2, DimensionText("12 m")),
                    (4, DimensionText("3 km")),
                )
                for row_id, measurement in rows:
                    await text_turn.wait()
                    text_turn.clear()
                    await text_db.execute(self.insert_sql, (row_id, measurement))
                    await text_db.commit()
                    write_order.append(("text", row_id))
                    numeric_turn.set()

            numeric_task = asyncio.create_task(numeric_writer())
            text_task = asyncio.create_task(text_writer())
            numeric_turn.set()
            await asyncio.gather(numeric_task, text_task)

            self.assertEqual(
                write_order,
                [
                    ("numeric", 1),
                    ("text", 2),
                    ("numeric", 3),
                    ("text", 4),
                ],
            )

            async def fetch_numeric():
                async with numeric_db.execute(self.select_sql) as cursor:
                    return await cursor.fetchall()

            async def fetch_text():
                async with text_db.execute(self.select_sql) as cursor:
                    return await cursor.fetchall()

            numeric_rows, text_rows = await asyncio.gather(
                fetch_numeric(), fetch_text()
            )

            numeric_selection = [
                (row["id"], row["reading"], type(row["reading"]).__name__)
                for row in numeric_rows
            ]
            text_selection = [
                (row["id"], row["reading"], type(row["reading"]).__name__)
                for row in text_rows
            ]

            self.assertEqual(
                numeric_selection,
                [
                    (1, Quantity(12.0, "m"), "Quantity"),
                    (2, Quantity(12.0, "m"), "Quantity"),
                    (3, Quantity(3.0, "km"), "Quantity"),
                    (4, Quantity(3.0, "km"), "Quantity"),
                ],
            )
            self.assertEqual(
                text_selection,
                [
                    (1, DimensionText("12 m"), "DimensionText"),
                    (2, DimensionText("12 m"), "DimensionText"),
                    (3, DimensionText("3 km"), "DimensionText"),
                    (4, DimensionText("3 km"), "DimensionText"),
                ],
            )

            numeric_reads = [
                record for record in numeric_log.records if record.phase == "read"
            ]
            text_reads = [
                record for record in text_log.records if record.phase == "read"
            ]
            self.assertEqual(len(numeric_reads), 4)
            self.assertEqual(len(text_reads), 4)
            self.assertEqual(
                {record.output_type for record in numeric_reads}, {"Quantity"}
            )
            self.assertEqual(
                {record.output_type for record in text_reads},
                {"DimensionText"},
            )
            self.assertTrue(
                all(
                    record.target == "reading" and record.type_name == "dimension"
                    for record in numeric_reads + text_reads
                )
            )

            numeric_writes = [
                record for record in numeric_log.records if record.phase == "write"
            ]
            text_writes = [
                record for record in text_log.records if record.phase == "write"
            ]
            self.assertEqual(
                [record.input_type for record in numeric_writes],
                ["Quantity", "Quantity"],
            )
            self.assertEqual(
                [record.output_type for record in numeric_writes], ["str", "str"]
            )
            self.assertEqual(
                [record.input_type for record in text_writes],
                ["DimensionText", "DimensionText"],
            )

            self.assertEqual(sqlite3.converters, global_converters)
            self.assertEqual(sqlite3.adapters, global_adapters)

            call_text = make_text_policy(name="call-text-override")
            async with numeric_db.execute(
                "select reading from observations where id = 1",
                type_policy=call_text,
            ) as cursor:
                row = await cursor.fetchone()
                assert row is not None
                self.assertEqual(cursor.type_policy.name, "call-text-override")
                self.assertIs(type(row["reading"]), DimensionText)
                self.assertEqual(row["reading"], DimensionText("12 m"))

            call_numeric = make_numeric_policy(name="call-numeric-override")
            async with text_db.execute(
                "select reading from observations where id = 2",
                type_policy=call_numeric,
            ) as cursor:
                row = await cursor.fetchone()
                assert row is not None
                self.assertEqual(cursor.type_policy.name, "call-numeric-override")
                self.assertIs(type(row["reading"]), Quantity)
                self.assertEqual(row["reading"], Quantity(12.0, "m"))

            call_text_write = TypePolicy(
                name="call-write-text",
                adapters={DimensionText: encode_dimension_text},
            )
            await numeric_db.execute(
                self.insert_sql,
                (5, DimensionText("9 m")),
                type_policy=call_text_write,
            )
            await numeric_db.commit()
            async with numeric_db.execute(
                "select reading from observations where id = 5"
            ) as cursor:
                row = await cursor.fetchone()
            assert row is not None
            self.assertIs(type(row["reading"]), Quantity)
            self.assertEqual(row["reading"], Quantity(9.0, "m"))

    async def test_cursor_execute_override_and_async_iteration(self) -> None:
        await self.create_schema()
        policy = make_numeric_policy()

        async with aiosqlite.connect(self.db, type_policy=policy) as db:
            await db.execute(self.insert_sql, (1, Quantity(12.0, "m")))
            await db.commit()

            cursor = await db.cursor()
            try:
                override = make_text_policy(name="cursor-call-text")
                await cursor.execute(
                    "select reading from observations order by id",
                    type_policy=override,
                )
                values = [row[0] async for row in cursor]
            finally:
                await cursor.close()

        self.assertEqual(values, [DimensionText("12 m")])
        self.assertIs(type(values[0]), DimensionText)

    async def test_execute_fetchall_mapping_and_executemany(self) -> None:
        await self.create_schema()
        policy = make_numeric_policy()

        async with aiosqlite.connect(self.db, type_policy=policy) as db:
            db.row_factory = aiosqlite.Row
            last_row_id = await db.execute_insert(
                "insert into observations (id, reading) " "values (:id, :reading)",
                {"id": 1, "reading": Quantity(2.0, "m")},
            )
            assert last_row_id is not None
            self.assertEqual(tuple(last_row_id), (1,))

            await db.executemany(
                self.insert_sql,
                [
                    (2, Quantity(3.0, "km")),
                    (3, Quantity(4.0, "cm")),
                ],
            )
            await db.commit()

            rows = list(
                await db.execute_fetchall(
                    "select reading from observations order by id"
                )
            )

        self.assertIsInstance(rows[0], aiosqlite.Row)
        self.assertEqual(rows[0]["reading"], Quantity(2.0, "m"))
        self.assertEqual(
            [tuple(row) for row in rows],
            [
                (Quantity(2.0, "m"),),
                (Quantity(3.0, "km"),),
                (Quantity(4.0, "cm"),),
            ],
        )

    async def test_legacy_global_converter_registration(self) -> None:
        type_name = f"legacy_dimension_{uuid.uuid4().hex}"

        class LegacyMeasurement:
            def __init__(self, value: str) -> None:
                self.value = value

        def convert_measurement(value: Any) -> LegacyMeasurement:
            if isinstance(value, bytes):
                value = value.decode("utf-8")
            return LegacyMeasurement(str(value))

        aiosqlite.register_converter(type_name, convert_measurement)

        async with aiosqlite.connect(
            self.db, detect_types=sqlite3.PARSE_DECLTYPES
        ) as db:
            await db.execute(
                "create table legacy_observations ("
                f"id integer primary key, reading {type_name})"
            )
            await db.execute(
                "insert into legacy_observations (id, reading) values (?, ?)",
                (1, "12m"),
            )
            await db.commit()

            async with db.execute(
                "select reading from legacy_observations where id = 1"
            ) as cursor:
                row = await cursor.fetchone()

        assert row is not None
        self.assertIsInstance(row[0], LegacyMeasurement)
        self.assertEqual(row[0].value, "12m")

    async def test_legacy_global_adapter_registration(self) -> None:
        class LegacyAdapterValue:
            def __init__(self, value: str) -> None:
                self.value = value

        def adapt_measurement(value: LegacyAdapterValue) -> str:
            return f"legacy-adapter:{value.value}"

        aiosqlite.register_adapter(LegacyAdapterValue, adapt_measurement)

        async with aiosqlite.connect(self.db) as db:
            await db.execute(
                "create table legacy_adapter (" "id integer primary key, reading text)"
            )
            await db.execute(
                "insert into legacy_adapter (id, reading) values (?, ?)",
                (1, LegacyAdapterValue("12m")),
            )
            await db.commit()

            async with db.execute(
                "select reading from legacy_adapter where id = 1"
            ) as cursor:
                row = await cursor.fetchone()

        assert row is not None
        self.assertEqual(row[0], "legacy-adapter:12m")
