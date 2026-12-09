##############################################################################
#
# Copyright (c) 2001, 2002 Zope Foundation and Contributors.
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
"""Support for database export and import."""

import logging
import os
from io import BytesIO
from tempfile import TemporaryFile

from persistent.wref import WeakRef

from ZODB._compat import PersistentPickler
from ZODB._compat import Unpickler
from ZODB._compat import _protocol
from ZODB.blob import Blob
from ZODB.interfaces import IBlobStorage
from ZODB.POSException import ExportError
from ZODB.serialize import referencesf
from ZODB.utils import cp
from ZODB.utils import mktemp
from ZODB.utils import oid_repr
from ZODB.utils import p64
from ZODB.utils import u64


logger = logging.getLogger('ZODB.ExportImport')


class ExportImport:

    def exportFile(self, oid, f=None, bufsize=64 * 1024):
        if f is None:
            f = TemporaryFile(prefix="EXP")
        elif isinstance(f, str):
            f = open(f, 'w+b')
        f.write(b'ZEXP')
        oids = [oid]
        done_oids = {}
        load = self._storage.load
        supports_blobs = IBlobStorage.providedBy(self._storage)
        while oids:
            oid = oids.pop(0)
            if oid in done_oids:
                continue
            done_oids[oid] = True
            try:
                p, serial = load(oid)
            except:  # noqa: E722 do not use bare 'except'
                logger.debug("broken reference for oid %s", repr(oid),
                             exc_info=True)
            else:
                referencesf(p, oids)
                f.writelines([oid, p64(len(p)), p])

                if supports_blobs:
                    if not isinstance(self._reader.getGhost(p), Blob):
                        continue  # not a blob

                    blobfilename = self._storage.loadBlob(oid, serial)
                    f.write(blob_begin_marker)
                    f.write(p64(os.stat(blobfilename).st_size))
                    blobdata = open(blobfilename, "rb")
                    cp(blobdata, f, bufsize=bufsize)
                    blobdata.close()

        f.write(export_end_marker)
        return f

    def importFile(self, f, clue='', customImporters=None):
        # This is tricky, because we need to work in a transaction!

        if isinstance(f, str):
            with open(f, 'rb') as fp:
                return self.importFile(fp, clue=clue,
                                       customImporters=customImporters)

        magic = f.read(4)
        if magic != b'ZEXP':
            if customImporters and magic in customImporters:
                f.seek(0)
                return customImporters[magic](self, f, clue)
            raise ExportError("Invalid export header")

        self._checkExportFile(f)
        f.seek(4)

        t = self.transaction_manager.get()
        if clue:
            t.note(clue)

        return_oid_list = []
        self._import = f, return_oid_list
        self._register()
        t.savepoint(optimistic=True)
        # Return the root imported object.
        if return_oid_list:
            return self.get(return_oid_list[0])
        else:
            return None

    def _checkExportFile(self, f):
        exported_oids = set()
        f.seek(4)

        for source_oid, data in self._iterExportRecords(f):
            exported_oids.add(source_oid)
        if not exported_oids:
            raise ExportError("Empty export file")

        # Re-scan after all exported OIDs are known. This keeps only one
        # object pickle in memory at a time.
        f.seek(4)
        for source_oid, data in self._iterExportRecords(f):
            for referenced_oid in referencesf(data):
                if referenced_oid not in exported_oids:
                    raise ExportError(
                        "Missing strong reference from record %s to %s" %
                        (oid_repr(source_oid), oid_repr(referenced_oid)))

    def _iterExportRecords(self, f):
        while True:
            header = f.read(16)
            if header == export_end_marker:
                break
            if len(header) != 16:
                raise ExportError("Truncated export file")

            source_oid = header[:8]
            length = u64(header[8:16])
            data = f.read(length)
            if len(data) != length:
                raise ExportError("Truncated export file")

            yield source_oid, data

            if (b'blob' in data and
                    isinstance(self._reader.getGhost(data), Blob)):
                if f.read(len(blob_begin_marker)) != blob_begin_marker:
                    raise ValueError("No data for blob object")
                f.seek(u64(f.read(8)), os.SEEK_CUR)

    def _importDuringCommit(self, transaction, f, return_oid_list):
        """Import data during two-phase commit.

        Invoked by the transaction manager mid commit.
        Appends one item, the OID of the first object created,
        to return_oid_list.
        """
        oids = {}

        def persistent_load(reference):
            """Remap a persistent id to a new ID and create a ghost for it."""

            klass = None
            weak_reference = False
            database_name = None
            if isinstance(reference, list):
                if len(reference) == 1:
                    ooid = reference[0]
                    weak_reference = True
                else:
                    reference_type, args = reference
                    if reference_type != 'w':
                        raise ExportError(
                            "Unsupported export reference: %r" %
                            (reference,))
                    ooid = args[0]
                    if len(args) > 1:
                        database_name = args[1]
                    weak_reference = True
            else:
                ooid = reference
                if isinstance(ooid, tuple):
                    ooid, klass = ooid

            if not isinstance(ooid, bytes):
                assert isinstance(ooid, str)
                # this happens when all bytes in the oid are < 0x80
                ooid = ooid.encode('ascii')

            if ooid in oids:
                oid = oids[ooid]
            else:
                if klass is None:
                    oid = self._storage.new_oid()
                else:
                    oid = self._storage.new_oid(), klass
                oids[ooid] = oid

            if weak_reference:
                weak_oid = oid[0] if isinstance(oid, tuple) else oid
                if isinstance(database_name, str):
                    return WeakGhost((weak_oid, database_name))
                return WeakGhost(weak_oid)
            return Ghost(oid)

        while 1:
            header = f.read(16)
            if header == export_end_marker:
                break
            if len(header) != 16:
                raise ExportError("Truncated export file")

            # Extract header information
            ooid = header[:8]
            length = u64(header[8:16])
            data = f.read(length)

            if len(data) != length:
                raise ExportError("Truncated export file")

            if oids:
                oid = oids[ooid]
                if isinstance(oid, tuple):
                    oid = oid[0]
            else:
                oids[ooid] = oid = self._storage.new_oid()
                return_oid_list.append(oid)

            if (b'blob' in data and
                    isinstance(self._reader.getGhost(data), Blob)):
                # Blob support

                # Make sure we have a (redundant, overly) blob marker.
                if f.read(len(blob_begin_marker)) != blob_begin_marker:
                    raise ValueError("No data for blob object")

                # Copy the blob data to a temporary file
                # and remember the name
                blob_len = u64(f.read(8))
                blob_filename = mktemp(self._storage.temporaryDirectory())
                blob_file = open(blob_filename, "wb")
                cp(f, blob_file, blob_len)
                blob_file.close()
            else:
                blob_filename = None

            pfile = BytesIO(data)
            unpickler = Unpickler(pfile)
            unpickler.persistent_load = persistent_load

            newp = BytesIO()
            pickler = PersistentPickler(persistent_id, newp, _protocol)

            pickler.dump(unpickler.load())
            pickler.dump(unpickler.load())
            data = newp.getvalue()

            if blob_filename is not None:
                self._storage.storeBlob(oid, None, data, blob_filename,
                                        '', transaction)
            else:
                self._storage.store(oid, None, data, '', transaction)


export_end_marker = b'\377' * 16
blob_begin_marker = b'\000BLOBSTART'


class Ghost:
    __slots__ = ("oid",)

    def __init__(self, oid):
        self.oid = oid


class WeakGhost(WeakRef):
    __slots__ = ("oid", "database_name")
    _p_oid = WeakRef._p_oid

    def __init__(self, oid):
        if isinstance(oid, tuple):
            self.oid, self.database_name = oid
        else:
            self.oid = oid
            self.database_name = None
        self.dm = None


def persistent_id(obj):
    if isinstance(obj, WeakGhost):
        if obj.database_name is None:
            return ['w', (obj.oid,)]
        return ['w', (obj.oid, obj.database_name)]
    if isinstance(obj, Ghost):
        return obj.oid
