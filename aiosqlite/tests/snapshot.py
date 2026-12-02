# Copyright Amethyst Reese
# Licensed under the MIT license

import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

import aiosqlite
from aiosqlite.snapshot import ReplayableQuery


class ReplayableQueryTest(IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp_dir = TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        root = Path(self.temp_dir.name)
        self.source_path = root / "source.sqlite"
        self.snapshot_path = root / "query.sqlite"

    async def _create_source(self, row_count=10):
        async with aiosqlite.connect(self.source_path) as db:
            await db.execute(
                "CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT)"
            )
            await db.executemany(
                "INSERT INTO records (value) VALUES (?)",
                [(f"original-{index}",) for index in range(1, row_count + 1)],
            )
            await db.commit()

    async def test_fetch_and_acknowledge_pages_independently(self):
        await self._create_source()

        async with aiosqlite.connect(self.source_path) as source:
            query = await ReplayableQuery.create(
                source,
                "SELECT id, value FROM records ORDER BY id",
                storage_path=self.snapshot_path,
                page_size=3,
            )

        try:
            self.assertEqual(await query.acknowledged_page(), 0)
            self.assertEqual(await query.total_pages(), 4)
            self.assertEqual(
                await query.fetch_page(),
                ((1, "original-1"), (2, "original-2"), (3, "original-3")),
            )
            self.assertEqual(await query.acknowledged_page(), 0)

            await query.acknowledge_page(1)
            self.assertEqual(await query.acknowledged_page(), 1)
            self.assertEqual(
                await query.fetch_page(),
                ((4, "original-4"), (5, "original-5"), (6, "original-6")),
            )

            with self.assertRaisesRegex(ValueError, "only the next page"):
                await query.acknowledge_page(3)
        finally:
            await query.close()

    async def test_reopens_after_acknowledged_page_and_ignores_new_rows(self):
        await self._create_source()

        async with aiosqlite.connect(self.source_path) as source:
            query = await ReplayableQuery.create(
                source,
                "SELECT id, value FROM records ORDER BY id",
                storage_path=self.snapshot_path,
                page_size=1,
            )

        try:
            for page in range(1, 6):
                self.assertEqual(len(await query.fetch_page(page)), 1)
                await query.acknowledge_page(page)
        finally:
            await query.close()

        async with aiosqlite.connect(self.source_path) as source:
            await source.execute(
                "INSERT INTO records (value) VALUES (?)", ("new-row",)
            )
            await source.commit()

        result = subprocess.run(
            [
                sys.executable,
                "-c",
                (
                    "import asyncio\n"
                    "import json\n"
                    "from aiosqlite.snapshot import ReplayableQuery\n"
                    "async def main():\n"
                    "    query = await ReplayableQuery.open("
                    f"{str(self.snapshot_path)!r})\n"
                    "    rows = []\n"
                    "    while True:\n"
                    "        page = await query.fetch_page()\n"
                    "        if not page:\n"
                    "            break\n"
                    "        rows.extend(page)\n"
                    "        next_page = await query.acknowledged_page() + 1\n"
                    "        await query.acknowledge_page(next_page)\n"
                    "    await query.close()\n"
                    "    print(json.dumps(rows))\n"
                    "asyncio.run(main())\n"
                ),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

        rows = json.loads(result.stdout)
        self.assertEqual(
            rows,
            [
                [index, f"original-{index}"]
                for index in range(6, 11)
            ],
        )

        reopened = await ReplayableQuery.open(self.snapshot_path)
        try:
            self.assertEqual(await reopened.acknowledged_page(), 10)
            self.assertEqual(await reopened.fetch_page(), ())
        finally:
            await reopened.release()

        self.assertFalse(self.snapshot_path.exists())

    async def test_release_removes_sqlite_sidecar_files(self):
        await self._create_source(row_count=1)

        async with aiosqlite.connect(self.source_path) as source:
            query = await ReplayableQuery.create(
                source,
                "SELECT id FROM records",
                storage_path=self.snapshot_path,
                page_size=10,
            )
            await query.release()

        self.assertFalse(self.snapshot_path.exists())
        wal_path = self.snapshot_path.with_name(
            self.snapshot_path.name + "-wal"
        )
        shm_path = self.snapshot_path.with_name(
            self.snapshot_path.name + "-shm"
        )
        self.assertFalse(wal_path.exists())
        self.assertFalse(shm_path.exists())

    async def test_empty_result_remains_replayable(self):
        await self._create_source()

        async with aiosqlite.connect(self.source_path) as source:
            query = await ReplayableQuery.create(
                source,
                "SELECT id, value FROM records WHERE id > ?",
                (10,),
                storage_path=self.snapshot_path,
                page_size=3,
            )

        try:
            self.assertEqual(await query.total_pages(), 0)
            self.assertEqual(await query.fetch_page(), ())
        finally:
            await query.close()

        reopened = await ReplayableQuery.open(self.snapshot_path)
        try:
            self.assertEqual(await reopened.fetch_page(), ())
        finally:
            await reopened.release()

    async def test_preserves_rows_when_source_uses_row_factory(self):
        await self._create_source()

        async with aiosqlite.connect(self.source_path) as source:
            source.row_factory = aiosqlite.Row
            query = await ReplayableQuery.create(
                source,
                "SELECT id, value FROM records ORDER BY id LIMIT 1",
                storage_path=self.snapshot_path,
                page_size=1,
            )

        try:
            self.assertEqual(
                await query.column_names(), ("id", "value")
            )
            self.assertEqual(
                await query.fetch_page(), ((1, "original-1"),)
            )
        finally:
            await query.release()

    async def test_operations_fail_after_close(self):
        await self._create_source(row_count=1)

        async with aiosqlite.connect(self.source_path) as source:
            query = await ReplayableQuery.create(
                source,
                "SELECT id FROM records",
                storage_path=self.snapshot_path,
                page_size=1,
            )
            await query.close()

        with self.assertRaisesRegex(ValueError, "closed"):
            await query.fetch_page()
        with self.assertRaisesRegex(ValueError, "closed"):
            await query.acknowledge_page(1)
