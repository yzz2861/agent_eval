import os
import shutil
import tempfile
import unittest

import transaction

import ZODB.blob
from ZODB import utils
from ZODB.blob import Blob
from ZODB.blob import PENDING_SUFFIX
from ZODB.DB import DB
from ZODB.FileStorage import FileStorage


class BlobRecoveryTests(unittest.TestCase):

    def setUp(self):
        self.tempdir = tempfile.mkdtemp(prefix='blob-recovery-')
        self.data_path = os.path.join(self.tempdir, 'Data.fs')
        self.blob_dir = os.path.join(self.tempdir, 'blobs')
        self.storage = None
        self.db = None

    def tearDown(self):
        if self.db is not None:
            self.db.close()
            self.db = None
        if self.storage is not None:
            self.storage.close()
            self.storage = None
        shutil.rmtree(self.tempdir)

    def _open(self):
        self.storage = FileStorage(self.data_path, blob_dir=self.blob_dir)
        self.db = DB(self.storage)
        return self.db.open().root()

    def _blob_files(self):
        result = []
        for oid, path in self.storage.fshelper.listOIDs():
            for name in os.listdir(path):
                if name.endswith(ZODB.blob.BLOB_SUFFIX):
                    result.append(os.path.join(path, name))
        return result

    def _make_orphans(self, count, pending=False):
        paths = []
        for i in range(count):
            oid = utils.p64(0x1000000 + i)
            tid = utils.p64(0x10000000 + i)
            if pending:
                path = self.storage.fshelper.getPendingBlobFilename(oid, tid)
            else:
                path = self.storage.fshelper.getBlobFilename(oid, tid)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, 'wb') as f:
                f.write(b'interrupted attachment' * 100)
            paths.append(path)
        return paths

    def _commit_attachments(self, count=128, size=32 * 1024):
        root = self._open()
        transaction.begin()
        for i in range(count):
            blob = Blob()
            with blob.open('w') as f:
                f.write(('%03d' % i).encode() * (size // 3)
                        + b'x' * (size % 3))
            root['a%d' % i] = blob
        transaction.commit()
        return root

    def test_committed_pending_is_promoted_and_history_is_kept(self):
        root = self._commit_attachments(count=1, size=100)
        oid = root['a0']._p_oid
        data, old_serial = self.storage.load(oid)
        old_path = self.storage.loadBlob(oid, old_serial)

        transaction.begin()
        with root['a0'].open('w') as f:
            f.write(b'new committed body')
        transaction.commit()
        data, new_serial = self.storage.load(oid)
        new_path = self.storage.fshelper.getBlobFilename(oid, new_serial)

        # Simulate a crash after the database commit but before the pending
        # file was renamed to its final name.
        os.rename(new_path, new_path + PENDING_SUFFIX)
        self.db.close()
        self.db = None
        self.storage.close()
        self.storage = None

        root = self._open()
        report = self.storage.blobRecoveryReport
        self.assertEqual([str(entry) for entry in report.promoted],
                         [new_path + PENDING_SUFFIX])
        self.assertTrue(os.path.exists(new_path))
        self.assertTrue(os.path.exists(old_path))

        with root['a0'].open('r') as f:
            self.assertEqual(f.read(), b'new committed body')
        data, previous_serial, serial = self.storage.loadBefore(
            oid, new_serial)
        self.assertEqual(previous_serial, old_serial)
        with open(old_path, 'rb') as f:
            self.assertEqual(f.read(), b'000' * 33 + b'x')

    def test_orphan_report_and_cleanup_keep_committed_revisions(self):
        self._commit_attachments()
        committed = self._blob_files()
        self.assertEqual(len(committed), 128)

        final_orphans = self._make_orphans(5)
        pending_orphans = self._make_orphans(5, pending=True)
        self.db.close()
        self.db = None
        self.storage.close()
        self.storage = None

        root = self._open()
        report = self.storage.blobRecoveryReport
        self.assertEqual(len(report.orphaned), 10)
        self.assertEqual(len(report.pending), 5)
        self.assertEqual(len(report.removed), 10)
        self.assertEqual(report.errors, [])
        self.assertEqual(sorted(self.storage.findOrphanedBlobs()), [])

        self.assertEqual(len(self._blob_files()), 128)
        for path in committed:
            self.assertTrue(os.path.exists(path), path)
        for path in final_orphans + pending_orphans:
            self.assertFalse(os.path.exists(path), path)
        with root['a127'].open('r') as f:
            self.assertEqual(f.read(), b'127' * (32 * 1024 // 3) + b'xx')

    def test_interrupted_cleanup_is_idempotent(self):
        root = self._commit_attachments()
        committed = self._blob_files()
        orphans = self._make_orphans(10)

        real_remove = ZODB.blob.remove_committed
        calls = []

        def interrupted_remove(path):
            real_remove(path)
            calls.append(path)
            if len(calls) == 2:
                raise KeyboardInterrupt()

        try:
            ZODB.blob.remove_committed = interrupted_remove
            for attempt in range(2):
                calls[:] = []
                with self.assertRaises(KeyboardInterrupt):
                    self.storage.recoverBlobs()
                self.assertTrue(all(os.path.exists(path)
                                    for path in committed))
        finally:
            ZODB.blob.remove_committed = real_remove

        removed = self.storage.recoverBlobs().removed
        self.assertEqual(len(removed), 6)
        self.assertEqual(self.storage.findOrphanedBlobs(), [])
        self.assertEqual(len(self._blob_files()), 128)
        self.assertTrue(all(os.path.exists(path) for path in committed))
        for path in orphans:
            self.assertFalse(os.path.exists(path), path)
        with root['a0'].open('r') as f:
            self.assertEqual(f.read(), b'000' * (32 * 1024 // 3) + b'xx')

    def test_normal_commit_only_touches_its_attachment(self):
        root = self._commit_attachments()
        before = {path: os.stat(path).st_mtime_ns
                  for path in self._blob_files()}
        oid = root['a0']._p_oid

        transaction.begin()
        with root['a0'].open('w') as f:
            f.write(b'one new revision')
        transaction.commit()

        after = {path: os.stat(path).st_mtime_ns
                 for path in self._blob_files()}
        self.assertEqual(len(set(after) - set(before)), 1)
        self.assertEqual(set(before) - set(after), set())
        oid_dir = os.path.dirname(
            self.storage.fshelper.getBlobFilename(oid, b'\0'))
        old_oid_paths = [path for path in before
                         if os.path.dirname(path) == oid_dir]
        for path in old_oid_paths:
            self.assertEqual(after[path], before[path])
        for path, mtime in before.items():
            if path not in old_oid_paths:
                self.assertEqual(after[path], mtime)


def test_suite():
    return unittest.defaultTestLoader.loadTestsFromTestCase(
        BlobRecoveryTests)
