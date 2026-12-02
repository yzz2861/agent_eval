# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import json
import shutil
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite import (
    CrossReference,
    CrossReferenceError,
    GroupBackup,
    GroupBackupError,
    GroupBackupFailed,
    SchemaSpec,
    backup_group,
    load_group_state,
    receive_snapshot,
    verify_snapshot,
)

OUTLINES = [
    (1, "序厅布展大纲", 1),
    (2, "青铜馆布展大纲", 2),
    (3, "书画馆布展大纲", 3),
]

IMAGES = [
    (1, "xu-ting.jpg", 1920, 1080),
    (2, "qing-tong.jpg", 1600, 1200),
    (3, "shu-hua.jpg", 1200, 800),
]

OUTLINE_COLUMNS = "id, title, asset_id"
IMAGE_COLUMNS = "id, file_name, width, height"

REFERENCE = CrossReference(
    name="outline_asset",
    source_schema="main",
    source_table="exhibition_outline",
    source_columns="asset_id",
    target_schema="assets",
    target_table="image_metadata",
    target_columns="id",
)

SPECS = [SchemaSpec("main"), SchemaSpec("assets")]


async def create_source(root: Path, *, orphan: bool = False) -> tuple[Path, Path]:
    """Create the exhibition source: main outline + ATTACHed assets metadata."""
    main_path = root / "main.db"
    assets_path = root / "assets.db"

    async with aiosqlite.connect(assets_path) as assets:
        await assets.execute(
            "CREATE TABLE image_metadata ("
            "id INTEGER PRIMARY KEY, file_name TEXT NOT NULL, "
            "width INTEGER, height INTEGER)"
        )
        await assets.executemany(
            "INSERT INTO image_metadata "
            "(id, file_name, width, height) VALUES (?, ?, ?, ?)",
            IMAGES,
        )
        await assets.execute("PRAGMA user_version = 7")
        await assets.commit()

    async with aiosqlite.connect(main_path) as main_db:
        await main_db.execute("ATTACH DATABASE ? AS assets", (str(assets_path),))
        await main_db.execute(
            "CREATE TABLE exhibition_outline ("
            "id INTEGER PRIMARY KEY, title TEXT NOT NULL, asset_id INTEGER)"
        )
        await main_db.executemany(
            "INSERT INTO exhibition_outline " "(id, title, asset_id) VALUES (?, ?, ?)",
            OUTLINES,
        )
        if orphan:
            await main_db.execute(
                "INSERT INTO exhibition_outline "
                "(id, title, asset_id) VALUES (?, ?, ?)",
                (99, "待核对大纲", 999),
            )
        await main_db.execute("PRAGMA user_version = 42")
        await main_db.commit()

    return main_path, assets_path


@asynccontextmanager
async def source_connection(main_path: Path, assets_path: Path):
    """Open a source connection with the assets schema ATTACHed."""
    source = await aiosqlite.connect(main_path)
    await source.execute("ATTACH DATABASE ? AS assets", (str(assets_path),))
    try:
        yield source
    finally:
        await source.close()


async def fetch_rows(path: Path, sql: str) -> list[tuple]:
    async with aiosqlite.connect(path) as db:
        cursor = await db.execute(sql)
        return await cursor.fetchall()


class TestGroupBackup(IsolatedAsyncioTestCase):
    async def test_group_snapshot_records_versions_and_verifies_replica(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            main_path, assets_path = await create_source(root)
            bundle = root / "audit-snapshot"

            async with source_connection(main_path, assets_path) as source:
                result = await backup_group(
                    source,
                    bundle,
                    SPECS,
                    references=[REFERENCE],
                    group_id="exhibition-archive-001",
                )

            self.assertEqual(result.state.status, "complete")
            self.assertIsNotNone(result.verification)
            self.assertTrue(result.verification.ok)
            self.assertEqual(
                {
                    (record.name, record.user_version)
                    for record in result.manifest.schemas
                },
                {("main", 42), ("assets", 7)},
            )
            self.assertEqual(
                {
                    (record.name, record.schema_version)
                    for record in result.manifest.schemas
                },
                {("main", 1), ("assets", 1)},
            )
            self.assertTrue((bundle / "main.db").is_file())
            self.assertTrue((bundle / "assets.db").is_file())

            manifest = json.loads((bundle / "manifest.json").read_text("utf-8"))
            self.assertEqual(manifest["format"], "aiosqlite.group-snapshot")
            self.assertEqual(manifest["format_version"], 1)
            self.assertEqual(manifest["group_id"], "exhibition-archive-001")
            self.assertEqual(manifest["verification"]["ok"], True)
            self.assertEqual(
                [ref["name"] for ref in manifest["references"]],
                ["outline_asset"],
            )

            state = load_group_state(bundle)
            self.assertIsNotNone(state)
            self.assertEqual(state.status, "complete")
            self.assertEqual(state.attempt, 1)

            # The audit side re-checks the received bundle using the
            # references recorded in its manifest.
            report = await verify_snapshot(bundle)
            self.assertTrue(report.ok, report.violations)

            received = receive_snapshot(bundle)
            async with received.connect() as replica:
                replica_outlines = await (
                    await replica.execute(
                        f"SELECT {OUTLINE_COLUMNS} "
                        "FROM main.exhibition_outline ORDER BY id"
                    )
                ).fetchall()
                replica_images = await (
                    await replica.execute(
                        f"SELECT {IMAGE_COLUMNS} "
                        "FROM assets.image_metadata ORDER BY id"
                    )
                ).fetchall()

            source_outlines = await fetch_rows(
                main_path,
                f"SELECT {OUTLINE_COLUMNS} FROM exhibition_outline ORDER BY id",
            )
            source_images = await fetch_rows(
                assets_path,
                f"SELECT {IMAGE_COLUMNS} FROM image_metadata ORDER BY id",
            )
            self.assertEqual(replica_outlines, source_outlines)
            self.assertEqual(replica_images, source_images)

    async def test_boundary_write_transaction_consistent_when_replica_received(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            main_path, assets_path = await create_source(root)
            bundle = root / "snapshot"
            boundary_schemas: list[tuple[str, ...]] = []

            async def boundary(context) -> None:
                # Export boundary: a writer inserts one atomic cross-database
                # pair (outline in main, image metadata in ATTACHed assets).
                boundary_schemas.append(tuple(spec.name for spec in context.schemas))
                writer = await aiosqlite.connect(main_path)
                try:
                    await writer.execute(
                        "ATTACH DATABASE ? AS assets", (str(assets_path),)
                    )
                    await writer.execute("PRAGMA busy_timeout = 5000")
                    await writer.execute("BEGIN IMMEDIATE")
                    await writer.execute(
                        "INSERT INTO exhibition_outline "
                        "(id, title, asset_id) VALUES (?, ?, ?)",
                        (4, "临展厅布展大纲", 4),
                    )
                    await writer.execute(
                        "INSERT INTO image_metadata "
                        "(id, file_name, width, height) VALUES (?, ?, ?, ?)",
                        (4, "lin-ting.jpg", 1024, 768),
                    )
                    await writer.commit()
                finally:
                    await writer.close()

            async with source_connection(main_path, assets_path) as source:
                result = await backup_group(
                    source,
                    bundle,
                    ["main", "assets"],
                    references=[REFERENCE],
                    group_id="boundary-001",
                    boundary=boundary,
                )

            self.assertEqual(boundary_schemas, [("main", "assets")])
            self.assertTrue(result.verification.ok)

            # The archive hands a copy of the bundle to audit; verify that
            # received copy exactly as the auditor would.
            received_dir = root / "audit-received"
            shutil.copytree(bundle, received_dir)

            report = await verify_snapshot(received_dir, references=[REFERENCE])
            self.assertTrue(report.ok, report.violations)

            received = receive_snapshot(received_dir)
            async with received.connect() as replica:
                outlines = await (
                    await replica.execute(
                        f"SELECT {OUTLINE_COLUMNS} "
                        "FROM main.exhibition_outline ORDER BY id"
                    )
                ).fetchall()
                images = await (
                    await replica.execute(
                        f"SELECT {IMAGE_COLUMNS} "
                        "FROM assets.image_metadata ORDER BY id"
                    )
                ).fetchall()
                joined = await (
                    await replica.execute(
                        "SELECT o.id, o.title, m.file_name "
                        "FROM main.exhibition_outline o "
                        "JOIN assets.image_metadata m ON o.asset_id = m.id "
                        "ORDER BY o.id"
                    )
                ).fetchall()

            self.assertIn((4, "临展厅布展大纲", 4), outlines)
            self.assertIn((4, "lin-ting.jpg", 1024, 768), images)
            self.assertEqual(len(joined), 4)
            self.assertIn((4, "临展厅布展大纲", "lin-ting.jpg"), joined)

            source_outlines = await fetch_rows(
                main_path,
                f"SELECT {OUTLINE_COLUMNS} FROM exhibition_outline ORDER BY id",
            )
            source_images = await fetch_rows(
                assets_path,
                f"SELECT {IMAGE_COLUMNS} FROM image_metadata ORDER BY id",
            )
            self.assertEqual(outlines, source_outlines)
            self.assertEqual(images, source_images)

    async def test_failed_group_leaves_state_and_next_success_recovers(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            main_path, assets_path = await create_source(root)
            bundle = root / "snapshot"

            async with source_connection(main_path, assets_path) as source:
                first = await backup_group(
                    source,
                    bundle,
                    SPECS,
                    references=[REFERENCE],
                    group_id="run-1",
                )
                self.assertEqual(first.state.status, "complete")
                self.assertEqual(
                    json.loads((bundle / "manifest.json").read_text("utf-8"))[
                        "group_id"
                    ],
                    "run-1",
                )

                # Failure midway through the set: main exports, the second
                # schema does not exist on the source connection.
                with self.assertRaises(GroupBackupError) as raises:
                    await backup_group(
                        source,
                        bundle,
                        [SchemaSpec("main"), SchemaSpec("archive")],
                        references=[REFERENCE],
                        group_id="run-2",
                    )
                self.assertIsInstance(raises.exception, GroupBackupFailed)

                failed_state = load_group_state(bundle)
                self.assertIsNotNone(failed_state)
                self.assertTrue(failed_state.is_failed)
                self.assertEqual(failed_state.status, "failed")
                self.assertEqual(failed_state.group_id, "run-2")
                self.assertEqual(failed_state.attempt, 2)
                self.assertEqual(failed_state.phase, "export")
                self.assertEqual(failed_state.failed_schema, "archive")
                self.assertEqual(failed_state.completed_schemas, ["main"])
                self.assertIn("unknown database", failed_state.error or "")
                self.assertIsNotNone(failed_state.staging)
                staging = Path(failed_state.staging)
                self.assertTrue(staging.is_dir())
                self.assertTrue((staging / "main.db").is_file())

                raw_state = json.loads((bundle / "group-state.json").read_text("utf-8"))
                self.assertEqual(raw_state["status"], "failed")
                self.assertEqual(raw_state["state"], "failed")
                self.assertEqual(raw_state["failed_schema"], "archive")

                # The previous complete manifest is still recognizable.
                self.assertTrue((bundle / "manifest.json").is_file())
                self.assertEqual(
                    json.loads((bundle / "manifest.json").read_text("utf-8"))[
                        "group_id"
                    ],
                    "run-1",
                )

                # The next successful run restores the full two-schema group.
                recovered = await backup_group(
                    source,
                    bundle,
                    SPECS,
                    references=[REFERENCE],
                    group_id="run-3",
                )

            self.assertEqual(recovered.state.status, "complete")
            self.assertEqual(recovered.state.attempt, 3)
            final_state = load_group_state(bundle)
            self.assertIsNotNone(final_state)
            self.assertTrue(final_state.is_complete)
            self.assertIsNone(final_state.failed_schema)
            final_raw = json.loads((bundle / "group-state.json").read_text("utf-8"))
            self.assertEqual(final_raw["status"], "complete")

            manifest = json.loads((bundle / "manifest.json").read_text("utf-8"))
            self.assertEqual(manifest["group_id"], "run-3")
            self.assertEqual(
                [schema["name"] for schema in manifest["schemas"]],
                ["main", "assets"],
            )
            report = await verify_snapshot(bundle, references=[REFERENCE])
            self.assertTrue(report.ok, report.violations)

    async def test_cross_reference_violation_marks_failed_then_recovers(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            main_path, assets_path = await create_source(root, orphan=True)
            bundle = root / "snapshot"

            async with source_connection(main_path, assets_path) as source:
                with self.assertRaises(CrossReferenceError) as raises:
                    await backup_group(
                        source,
                        bundle,
                        ["main", "assets"],
                        references=[REFERENCE],
                        group_id="orphan-1",
                    )

                report = raises.exception.report
                self.assertFalse(report.ok)
                self.assertEqual(report.checked_references, 1)
                self.assertEqual(len(report.violations), 1)
                violation = report.violations[0]
                self.assertEqual(violation.reference, "outline_asset")
                self.assertEqual(violation.orphan_count, 1)
                self.assertEqual(violation.samples, [[999]])

                failed_state = load_group_state(bundle)
                self.assertIsNotNone(failed_state)
                self.assertEqual(failed_state.status, "failed")
                self.assertEqual(failed_state.phase, "verify")

                # Repair the cross-database reference at the source.
                await source.execute(
                    "DELETE FROM exhibition_outline WHERE asset_id = 999"
                )
                await source.commit()

                result = await backup_group(
                    source,
                    bundle,
                    ["main", "assets"],
                    references=[REFERENCE],
                    group_id="orphan-2",
                )
                self.assertTrue(result.verification.ok)

            final_state = load_group_state(bundle)
            self.assertTrue(final_state.is_complete)
            recovered_report = await verify_snapshot(bundle, references=[REFERENCE])
            self.assertTrue(recovered_report.ok, recovered_report.violations)

    async def test_connection_method_and_group_backup_class_entry_points(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            main_path, assets_path = await create_source(root)

            method_bundle = root / "method-snapshot"
            async with source_connection(main_path, assets_path) as source:
                result = await source.backup_group(
                    method_bundle,
                    SPECS,
                    references=[REFERENCE],
                    group_id="method-1",
                )
            self.assertEqual(result.state.status, "complete")
            method_report = await verify_snapshot(method_bundle, references=[REFERENCE])
            self.assertTrue(method_report.ok, method_report.violations)

            class_bundle = root / "class-snapshot"
            async with source_connection(main_path, assets_path) as source:
                backup = GroupBackup(
                    source,
                    class_bundle,
                    ["main", "assets"],
                    references=[REFERENCE],
                    group_id="class-1",
                )
                result = await backup.run()
                awaited_result = await GroupBackup(
                    source,
                    root / "await-snapshot",
                    ["main", "assets"],
                    references=[REFERENCE],
                    group_id="await-1",
                )
            self.assertEqual(result.state.status, "complete")
            self.assertEqual(awaited_result.state.status, "complete")
            class_report = await verify_snapshot(class_bundle, references=[REFERENCE])
            self.assertTrue(class_report.ok, class_report.violations)
            await_report = await verify_snapshot(
                root / "await-snapshot", references=[REFERENCE]
            )
            self.assertTrue(await_report.ok, await_report.violations)

    async def test_concurrent_writer_during_export_keeps_group_consistent(self):
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            main_path, assets_path = await create_source(root)
            bundle = root / "race-snapshot"
            stop = asyncio.Event()
            next_id = 100

            async def writer_loop() -> None:
                nonlocal next_id
                while not stop.is_set():
                    row_id = next_id
                    next_id += 1
                    writer = await aiosqlite.connect(main_path)
                    try:
                        await writer.execute(
                            "ATTACH DATABASE ? AS assets", (str(assets_path),)
                        )
                        await writer.execute("PRAGMA busy_timeout = 10000")
                        await writer.execute("BEGIN IMMEDIATE")
                        await writer.execute(
                            "INSERT INTO exhibition_outline "
                            "(id, title, asset_id) VALUES (?, ?, ?)",
                            (row_id, f"竞态大纲 {row_id}", row_id),
                        )
                        await writer.execute(
                            "INSERT INTO image_metadata "
                            "(id, file_name, width, height) VALUES (?, ?, ?, ?)",
                            (row_id, f"race-{row_id}.jpg", 1, 1),
                        )
                        await writer.commit()
                    except Exception:
                        pass
                    finally:
                        await writer.close()

            writer_task = asyncio.create_task(writer_loop())
            await asyncio.sleep(0.05)
            try:
                async with source_connection(main_path, assets_path) as source:
                    result = await backup_group(
                        source,
                        bundle,
                        ["main", "assets"],
                        references=[REFERENCE],
                        group_id="race-1",
                    )
            finally:
                stop.set()
                await writer_task

            self.assertTrue(result.verification.ok)
            report = await verify_snapshot(bundle, references=[REFERENCE])
            self.assertTrue(report.ok, report.violations)

            async with receive_snapshot(bundle).connect() as replica:
                outline_count = await (
                    await replica.execute(
                        "SELECT COUNT(*) FROM main.exhibition_outline"
                    )
                ).fetchone()
                image_count = await (
                    await replica.execute("SELECT COUNT(*) FROM assets.image_metadata")
                ).fetchone()
                joined_count = await (
                    await replica.execute(
                        "SELECT COUNT(*) FROM main.exhibition_outline o "
                        "JOIN assets.image_metadata m ON o.asset_id = m.id"
                    )
                ).fetchone()
            self.assertEqual(outline_count[0], image_count[0])
            self.assertEqual(joined_count[0], outline_count[0])

    async def test_declaration_validation(self):
        with self.assertRaises(GroupBackupError):
            SchemaSpec(name="bad name")
        with self.assertRaises(GroupBackupError):
            SchemaSpec(name="main", filename="../escape.db")
        with self.assertRaises(GroupBackupError):
            CrossReference(
                name="mismatch",
                source_schema="main",
                source_table="t",
                source_columns=["a", "b"],
                target_schema="assets",
                target_table="u",
                target_columns="id",
            )
        with TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            main_path, assets_path = await create_source(root)
            async with source_connection(main_path, assets_path) as source:
                with self.assertRaises(GroupBackupError):
                    await backup_group(source, root / "empty", [])
                with self.assertRaises(GroupBackupError):
                    await backup_group(
                        source,
                        root / "dup",
                        [SchemaSpec("main"), SchemaSpec("main")],
                    )

    async def test_top_level_entry_aliases_are_callable(self):
        self.assertTrue(callable(backup_group))
        from aiosqlite import group_backup as group_backup_alias

        self.assertIs(group_backup_alias, backup_group)
        self.assertIs(aiosqlite.group_backup, aiosqlite.backup_group)
        self.assertIs(aiosqlite.GroupBackup, GroupBackup)
        self.assertTrue(callable(aiosqlite.verify_snapshot))


if __name__ == "__main__":
    unittest.main()
