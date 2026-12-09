##############################################################################
#
# Copyright (c) 2026 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
##############################################################################
import os
import tracemalloc
from io import BytesIO

import transaction
from persistent.mapping import PersistentMapping
from persistent.wref import WeakRef

import ZODB.FileStorage
from ZODB.ExportImport import WeakGhost
from ZODB.POSException import ExportError
from ZODB.tests.util import P
from ZODB.tests.util import TestCase
from ZODB.utils import p64
from ZODB.utils import u64


NODE_COUNT = 256
IMPORT_HEAP_LIMIT = 512 * 1024
END_MARKER = b'\377' * 16
WEAK_REF_MARKER = b'X\x01\x00\x00\x00w'


def _iter_archive(archive):
    archive.seek(4)
    while True:
        header = archive.read(16)
        if header == END_MARKER:
            break
        source_oid = header[:8]
        length = u64(header[8:16])
        data = archive.read(length)
        assert len(data) == length
        yield source_oid, data


def _replace_oid(data, old_oid, new_oid, weak_only):
    marker = WEAK_REF_MARKER if weak_only else b'C\x08' + old_oid
    start = data.find(marker)
    if weak_only and start < 0:
        raise AssertionError("Reference not found")
    position = data.find(b'C\x08' + old_oid, start if weak_only else 0)
    if position < 0:
        raise AssertionError("Reference OID not found")
    position += 2
    return data[:position] + new_oid + data[position + 8:]


def _damage_archive(archive, weak_reference):
    original_position = archive.tell()
    archive.seek(0)
    missing_oid = b'\377' * 8
    damaged = BytesIO()
    damaged.write(archive.read(4))

    archive.seek(4)
    while True:
        header = archive.read(16)
        if header == END_MARKER:
            damaged.write(header)
            break
        source_oid = header[:8]
        length = u64(header[8:16])
        data = archive.read(length)
        contains_reference = (WEAK_REF_MARKER if weak_reference
                              else b'C\x08' + p64(2)) in data
        if contains_reference:
            data = _replace_oid(
                data, p64(2), missing_oid, weak_reference)
        damaged.write(source_oid)
        damaged.write(p64(len(data)))
        damaged.write(data)

    archive.seek(original_position)
    damaged.seek(0)
    return damaged


class ExportImportTests(TestCase):

    def setUp(self):
        super().setUp()
        self.source_path = os.path.abspath("source.fs")
        self.target_path = os.path.abspath("target.fs")
        self.archive = self._make_archive()

    def tearDown(self):
        self.archive.close()
        super().tearDown()

    def test_cross_database_weak_reference_keeps_database_name(self):
        oid = p64(3)
        weak_ref = WeakGhost((oid, "other"))

        self.assertEqual(weak_ref.oid, oid)
        self.assertEqual(weak_ref.database_name, "other")
        self.assertIsNone(weak_ref.dm)

    def _make_archive(self):
        source_db = ZODB.DB(
            ZODB.FileStorage.FileStorage(self.source_path))
        connection = source_db.open()
        try:
            graph = PersistentMapping()
            nodes = [P(index) for index in range(NODE_COUNT)]
            for index, node in enumerate(nodes):
                graph[index] = node
                node.next = nodes[(index + 1) % NODE_COUNT]

            meter = nodes[0]
            graph['meter'] = meter
            graph['strong_route'] = PersistentMapping()
            graph['strong_route']['meter'] = meter
            graph['weak_route'] = PersistentMapping()
            graph['weak_route']['meter'] = WeakRef(meter)

            connection.root()['graph'] = graph
            transaction.commit()
            archive = connection.exportFile(graph._p_oid)
        finally:
            connection.close()
            source_db.close()
        archive.seek(0)
        return archive

    def _open_target(self):
        return ZODB.DB(ZODB.FileStorage.FileStorage(self.target_path))

    def _import_archive(self, db, archive):
        connection = db.open()
        try:
            archive.seek(0)
            imported = connection.importFile(archive)
            connection.root()['graph'] = imported
            transaction.commit()
            return imported
        finally:
            connection.close()

    def _read_imported_graph(self, db):
        connection = db.open()
        try:
            graph = connection.root()['graph']
            strong_meter = graph['strong_route']['meter']
            weak_meter = graph['weak_route']['meter']()
            self.assertIs(strong_meter, weak_meter)
            self.assertEqual(strong_meter.name, 0)
            for index in range(NODE_COUNT):
                self.assertEqual(graph[index].name, index)
                self.assertIs(graph[index].next, graph[(index + 1) %
                                                        NODE_COUNT])
            self.assertIs(graph['meter'], strong_meter)
        finally:
            connection.close()

    def test_import_preserves_shared_identity_and_weak_references(self):
        db = self._open_target()
        try:
            tracemalloc.start()
            tracemalloc.reset_peak()
            try:
                self._import_archive(db, self.archive)
                _, peak = tracemalloc.get_traced_memory()
            finally:
                tracemalloc.stop()
            self.assertLess(peak, IMPORT_HEAP_LIMIT)
            self._read_imported_graph(db)
        finally:
            db.close()

        reopened_db = self._open_target()
        try:
            self._read_imported_graph(reopened_db)
        finally:
            reopened_db.close()

    def test_missing_strong_reference_is_rejected_without_partial_import(self):
        marker_db = self._open_target()
        connection = marker_db.open()
        try:
            connection.root()['marker'] = 'original'
            transaction.commit()
        finally:
            connection.close()
            marker_db.close()

        db = self._open_target()
        archive = _damage_archive(self.archive, weak_reference=False)
        try:
            try:
                with self.assertRaises(ExportError) as captured:
                    self._import_archive(db, archive)
                self.assertIn("Missing strong reference",
                              str(captured.exception))
                self.assertIn("0x01", str(captured.exception))
                self.assertIn("0xffffffffffffffff",
                              str(captured.exception))
            finally:
                archive.close()
        finally:
            db.close()

        reopened_db = self._open_target()
        try:
            connection = reopened_db.open()
            try:
                self.assertEqual(connection.root()['marker'], 'original')
                with self.assertRaises(KeyError):
                    connection.root()['graph']
            finally:
                connection.close()
        finally:
            reopened_db.close()

        db = self._open_target()
        try:
            self._import_archive(db, self.archive)
            self._read_imported_graph(db)
            connection = db.open()
            try:
                self.assertEqual(connection.root()['marker'], 'original')
            finally:
                connection.close()
        finally:
            db.close()

    def test_dead_weak_reference_does_not_block_normal_objects(self):
        db = self._open_target()
        archive = _damage_archive(self.archive, weak_reference=True)
        try:
            self._import_archive(db, archive)
            connection = db.open()
            try:
                graph = connection.root()['graph']
                self.assertIsNone(graph['weak_route']['meter']())
                self.assertEqual(graph[0].name, 0)
                self.assertEqual(graph[NODE_COUNT - 1].name,
                                 NODE_COUNT - 1)
                self.assertIs(
                    graph['strong_route']['meter'], graph['meter'])
            finally:
                connection.close()
        finally:
            db.close()

        reopened_db = self._open_target()
        try:
            connection = reopened_db.open()
            try:
                graph = connection.root()['graph']
                self.assertIsNone(graph['weak_route']['meter']())
                self.assertEqual(graph[0].name, 0)
                self.assertIs(
                    graph['strong_route']['meter'], graph['meter'])
            finally:
                connection.close()
        finally:
            reopened_db.close()
