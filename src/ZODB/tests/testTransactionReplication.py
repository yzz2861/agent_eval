"""Acceptance tests for resumable ZODB transaction replication."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from persistent.mapping import PersistentMapping

from ZODB import DB
from ZODB.Connection import TransactionMetaData
from ZODB.FileStorage import FileStorage
from ZODB.FileStorage.FileStorage import FileIterator
from ZODB.replication import ReadMeter
from ZODB.replication import ReplicationCheckpoint
from ZODB.replication import TransactionContentConflict
from ZODB.replication import replicate_transactions
from ZODB.tests.StorageTestBase import zodb_pickle
from ZODB.utils import z64


def root_data(seq: int, value: str | None = None) -> bytes:
    mapping = PersistentMapping(
        {"seq": seq, "value": value if value is not None else f"value-{seq}"}
    )
    return zodb_pickle(mapping)


class RootLogWriter:
    def __init__(self, path: Path):
        self.path = path
        self.storage = FileStorage(str(path))
        self.previous = self.storage.lastTransaction()
        self.tids: list[bytes] = []

    def add(
        self,
        seq: int,
        *,
        tid: bytes | None = None,
        value: str | None = None,
    ) -> bytes:
        transaction = TransactionMetaData(description=f"seq-{seq}".encode())
        if tid is None:
            self.storage.tpc_begin(transaction)
        else:
            self.storage.tpc_begin(transaction, tid=tid)
        self.storage.store(
            z64, self.previous, root_data(seq, value), "", transaction
        )
        self.storage.tpc_vote(transaction)
        committed_tid = self.storage.tpc_finish(transaction)
        self.previous = committed_tid
        self.tids.append(committed_tid)
        return committed_tid

    def close(self) -> None:
        self.storage.close()


def read_log(path: Path) -> list[tuple]:
    iterator = FileIterator(str(path))
    try:
        rows = []
        for transaction in iterator:
            records = [
                (
                    record.oid,
                    record.tid,
                    record.data,
                    record.data_txn,
                )
                for record in transaction
            ]
            rows.append(
                (
                    transaction.tid,
                    transaction.status,
                    transaction.user,
                    transaction.description,
                    transaction.extension_bytes,
                    records,
                )
            )
        return rows
    finally:
        iterator.close()


def tid_list(path: Path) -> list[bytes]:
    return [row[0] for row in read_log(path)]


class InterruptedAtSegmentBoundary(Exception):
    pass


class TransactionReplicationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_idempotent_retry_and_tail_read_budget(self) -> None:
        source_path = self.root / "source.fs"
        target_path = self.root / "replica.fs"
        state_path = self.root / "replica.checkpoint.json"

        writer = RootLogWriter(source_path)
        expected_tids = [writer.add(index) for index in range(20)]
        writer.close()

        target = FileStorage(str(target_path))
        source = FileStorage(str(source_path))
        first = target.replicateTransactionsFrom(
            source,
            checkpoint_path=str(state_path),
            segment_size=7,
        )
        self.assertEqual(first.applied, 20)
        source.close()
        target.close()

        checkpoint = ReplicationCheckpoint.load(state_path)
        meter = ReadMeter()
        source = FileStorage(str(source_path))
        target = FileStorage(str(target_path))
        retry = replicate_transactions(
            source,
            target,
            checkpoint=checkpoint,
            meter=meter,
            segment_size=7,
        )
        self.assertEqual(retry.transactions_seen, 0)
        self.assertEqual(retry.applied, 0)
        self.assertEqual(retry.skipped, 0)
        self.assertEqual(meter.bytes_read, 0)
        source.close()
        target.close()

        writer = RootLogWriter(source_path)
        new_tid = writer.add(20)
        writer.close()

        checkpoint = ReplicationCheckpoint.load(state_path)
        meter = ReadMeter()
        source = FileStorage(str(source_path))
        target = FileStorage(str(target_path))
        tail = replicate_transactions(
            source,
            target,
            checkpoint=checkpoint,
            meter=meter,
            segment_size=7,
        )
        self.assertEqual(tail.applied, 1)
        self.assertLessEqual(meter.bytes_read, 256 * 1024)
        self.assertLess(meter.bytes_read, 8192)
        source.close()
        target.close()

        self.assertEqual(tid_list(target_path), expected_tids + [new_tid])
        self.assertEqual(read_log(source_path), read_log(target_path))

    def test_conflicting_same_tid_rejects_segment_and_keeps_reader_view(
        self,
    ) -> None:
        source_path = self.root / "source.fs"
        target_path = self.root / "replica.fs"
        state_path = self.root / "replica.checkpoint.json"

        source_writer = RootLogWriter(source_path)
        conflict_tid = source_writer.add(0, value="source-value")
        source_writer.add(1)
        source_writer.add(2)
        source_writer.close()

        target_writer = RootLogWriter(target_path)
        target_writer.add(0, tid=conflict_tid, value="different-value")
        target_writer.close()

        target = FileStorage(str(target_path))
        database = DB(target)
        reader = database.open()
        self.assertEqual(reader.root()["value"], "different-value")

        source = FileStorage(str(source_path))
        checkpoint = ReplicationCheckpoint(state_path)
        with self.assertRaises(TransactionContentConflict) as caught:
            replicate_transactions(
                source,
                target,
                checkpoint=checkpoint,
                segment_size=10,
            )

        self.assertEqual(caught.exception.tid, conflict_tid)
        self.assertEqual(reader.root()["value"], "different-value")
        self.assertEqual(tid_list(target_path), [conflict_tid])

        source.close()
        reader.close()
        database.close()

    def test_ten_thousand_history_crash_retry_and_one_tail_write(
        self,
    ) -> None:
        source_path = self.root / "source-10k.fs"
        target_path = self.root / "replica-10k.fs"
        state_path = self.root / "replica-10k.checkpoint.json"

        writer = RootLogWriter(source_path)
        expected_tids = [writer.add(index) for index in range(10_000)]
        writer.close()

        source = FileStorage(str(source_path))
        target = FileStorage(str(target_path))
        checkpoint = ReplicationCheckpoint(state_path)

        def interrupt_at_last_segment(progress) -> None:
            if progress.index == 5:
                raise InterruptedAtSegmentBoundary()

        with self.assertRaises(InterruptedAtSegmentBoundary):
            replicate_transactions(
                source,
                target,
                checkpoint=checkpoint,
                segment_size=2_000,
                on_segment=interrupt_at_last_segment,
            )
        source.close()
        target.close()

        checkpoint = ReplicationCheckpoint.load(state_path)
        self.assertEqual(checkpoint.confirmed_count, 8_000)
        self.assertEqual(checkpoint.last_tid, expected_tids[7_999])

        source = FileStorage(str(source_path))
        target = FileStorage(str(target_path))
        recovery = replicate_transactions(
            source,
            target,
            checkpoint=checkpoint,
            segment_size=2_000,
        )
        self.assertEqual(recovery.transactions_seen, 2_000)
        self.assertEqual(recovery.applied, 0)
        self.assertEqual(recovery.skipped, 2_000)
        source.close()
        target.close()

        target_tids = tid_list(target_path)
        self.assertEqual(len(target_tids), 10_000)
        self.assertEqual(len(set(target_tids)), 10_000)
        self.assertEqual(target_tids, expected_tids)
        self.assertEqual(read_log(source_path), read_log(target_path))

        meter = ReadMeter()
        checkpoint = ReplicationCheckpoint.load(state_path)
        source = FileStorage(str(source_path))
        target = FileStorage(str(target_path))
        no_add_retry = replicate_transactions(
            source,
            target,
            checkpoint=checkpoint,
            meter=meter,
        )
        self.assertEqual(no_add_retry.transactions_seen, 0)
        self.assertEqual(meter.bytes_read, 0)
        source.close()
        target.close()

        writer = RootLogWriter(source_path)
        new_tid = writer.add(10_000, value="tail-complete")
        writer.close()

        meter = ReadMeter()
        checkpoint = ReplicationCheckpoint.load(state_path)
        source = FileStorage(str(source_path))
        target = FileStorage(str(target_path))
        tail_write = replicate_transactions(
            source,
            target,
            checkpoint=checkpoint,
            meter=meter,
            segment_size=2_000,
        )
        self.assertEqual(tail_write.applied, 1)
        self.assertLessEqual(meter.bytes_read, 256 * 1024)
        self.assertLess(meter.bytes_read, 8192)
        source.close()
        target.close()

        final_tids = tid_list(target_path)
        self.assertEqual(len(final_tids), 10_001)
        self.assertEqual(len(set(final_tids)), 10_001)
        self.assertEqual(final_tids[:10_000], expected_tids)
        self.assertEqual(final_tids[-1], new_tid)
        self.assertEqual(read_log(source_path), read_log(target_path))

        database = DB(str(target_path))
        try:
            connection = database.open()
            root = connection.root()
            self.assertEqual(root["seq"], 10_000)
            self.assertEqual(root["value"], "tail-complete")
        finally:
            database.close()


if __name__ == "__main__":
    unittest.main()
