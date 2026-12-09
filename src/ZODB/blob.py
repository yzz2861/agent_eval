##############################################################################
#
# Copyright (c) 2005-2006 Zope Foundation and Contributors.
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
"""Blobs
"""

import binascii
import logging
import os
import re
import shutil
import stat
import sys
import tempfile
import weakref
from base64 import decodebytes
from io import BytesIO
from io import FileIO

import persistent
import zope.interface

import ZODB.interfaces
from ZODB import utils
from ZODB._compat import PersistentUnpickler
from ZODB._compat import ascii_bytes
from ZODB.interfaces import BlobError
from ZODB.POSException import POSKeyError
from ZODB.POSException import Unsupported


logger = logging.getLogger('ZODB.blob')

BLOB_SUFFIX = ".blob"
SAVEPOINT_SUFFIX = ".spb"
# Blob data is first written next to its final location with this suffix.
# It is only given its final, versioned name after the database transaction
# that refers to it has been committed.  The pending file itself is the
# journal entry used to recover an interrupted commit.
PENDING_SUFFIX = ".pending"

LAYOUT_MARKER = '.layout'
LAYOUTS = {}

valid_modes = 'r', 'w', 'r+', 'a', 'c'

# Threading issues:
# We want to support closing blob files when they are destroyed.
# This introduces a threading issue, since a blob file may be destroyed
# via GC in any thread.

# PyPy 2.5 doesn't properly call the cleanup function
# of a weakref when the weakref object dies at the same time
# as the object it refers to. In other words, this doesn't work:
#    self._ref = weakref.ref(self, lambda ref: ...)
# because the function never gets called
# (https://bitbucket.org/pypy/pypy/issue/2030).
# The Blob class used to use that pattern to clean up uncommitted
# files; now we use this module-level global (but still keep a
# reference in the Blob in case we need premature cleanup).
_blob_close_refs = []


@zope.interface.implementer(ZODB.interfaces.IBlob)
class Blob(persistent.Persistent):
    """A BLOB supports efficient handling of large data within ZODB."""

    _p_blob_uncommitted = None  # Filename of the uncommitted (dirty) data
    _p_blob_committed = None  # Filename of the committed data
    _p_blob_ref = None  # weakreference to self; also in _blob_close_refs

    readers = writers = None

    def __init__(self, data=None):
        # Raise exception if Blobs are getting subclassed
        # refer to ZODB-Bug No.127182 by Jim Fulton on 2007-07-20
        if (self.__class__ is not Blob):
            raise TypeError('Blobs do not support subclassing.')
        self.__setstate__()
        if data is not None:
            with self.open('w') as f:
                f.write(data)

    def __setstate__(self, state=None):
        # we use lists here because it will allow us to add and remove
        # atomically
        self.readers = []
        self.writers = []

    def __getstate__(self):
        return None

    def _p_deactivate(self):
        # Only ghostify if we are unopened.
        if self.readers or self.writers:
            return
        super()._p_deactivate()

    def _p_invalidate(self):
        # Force-close any open readers or writers,
        # XXX should we warn of this? Maybe?
        if self._p_changed is None:
            return
        for ref in (self.readers or []) + (self.writers or []):
            f = ref()
            if f is not None:
                f.close()

        if (self._p_blob_uncommitted):
            os.remove(self._p_blob_uncommitted)

        super()._p_invalidate()

    def opened(self):
        return bool(self.readers or self.writers)

    def closed(self, f):
        # We use try/except below because another thread might remove
        # the ref after we check it if the file is GCed.
        for file_refs in (self.readers, self.writers):
            for ref in file_refs:
                if ref() is f:
                    try:
                        file_refs.remove(ref)
                    except ValueError:
                        pass
                    return

    def open(self, mode="r"):
        if mode not in valid_modes:
            raise ValueError("invalid mode", mode)

        if mode == 'c':
            if (self._p_blob_uncommitted
                    or
                    not self._p_blob_committed
                    or
                    self._p_blob_committed.endswith(SAVEPOINT_SUFFIX)):
                raise BlobError('Uncommitted changes')
            return self._p_jar._storage.openCommittedBlobFile(
                self._p_oid, self._p_serial)

        if self.writers:
            raise BlobError("Already opened for writing.")

        if self.readers is None:
            self.readers = []

        if mode == 'r':
            result = None
            to_open = self._p_blob_uncommitted
            if not to_open:
                to_open = self._p_blob_committed
                if to_open:
                    result = self._p_jar._storage.openCommittedBlobFile(
                        self._p_oid, self._p_serial, self)
                else:
                    self._create_uncommitted_file()
                    to_open = self._p_blob_uncommitted
                    assert to_open

            if result is None:
                result = BlobFile(to_open, mode, self)

            def destroyed(ref, readers=self.readers):
                try:
                    readers.remove(ref)
                except ValueError:
                    pass

            self.readers.append(weakref.ref(result, destroyed))
        else:
            if self.readers:
                raise BlobError("Already opened for reading.")

            if mode == 'w':
                if self._p_blob_uncommitted is None:
                    self._create_uncommitted_file()
                result = BlobFile(self._p_blob_uncommitted, mode, self)
            else:  # 'r+' and 'a'
                if self._p_blob_uncommitted is None:
                    # Create a new working copy
                    self._create_uncommitted_file()
                    result = BlobFile(self._p_blob_uncommitted, mode, self)
                    if self._p_blob_committed:
                        with open(self._p_blob_committed, 'rb') as fp:
                            utils.cp(fp, result)
                        if mode == 'r+':
                            result.seek(0)
                else:
                    # Re-use existing working copy
                    result = BlobFile(self._p_blob_uncommitted, mode, self)

            def destroyed(ref, writers=self.writers):
                try:
                    writers.remove(ref)
                except ValueError:
                    pass

            self.writers.append(weakref.ref(result, destroyed))

            self._p_changed = True

        return result

    def committed(self):
        if (self._p_blob_uncommitted
                or
                not self._p_blob_committed
                or
                self._p_blob_committed.endswith(SAVEPOINT_SUFFIX)):
            raise BlobError('Uncommitted changes')

        result = self._p_blob_committed

        # We do this to make sure we have the file and to let the
        # storage know we're accessing the file.
        n = self._p_jar._storage.loadBlob(self._p_oid, self._p_serial)
        assert result == n, (result, n)

        return result

    def consumeFile(self, filename):
        """Will replace the current data of the blob with the file given under
        filename.
        """
        if self.writers:
            raise BlobError("Already opened for writing.")
        if self.readers:
            raise BlobError("Already opened for reading.")

        previous_uncommitted = bool(self._p_blob_uncommitted)
        if previous_uncommitted:
            # If we have uncommitted data, we move it aside for now
            # in case the consumption doesn't work.
            target = self._p_blob_uncommitted
            target_aside = target + ".aside"
            os.rename(target, target_aside)
        else:
            target = self._create_uncommitted_file()
            # We need to unlink the freshly created target again
            # to allow link() to do its job
            os.remove(target)

        try:
            rename_or_copy_blob(filename, target, chmod=False)
        except:  # noqa: E722 do not use bare 'except'
            # Recover from the failed consumption: First remove the file, it
            # might exist and mark the pointer to the uncommitted file.
            self._p_blob_uncommitted = None
            if os.path.exists(target):
                os.remove(target)

            # If there was a file moved aside, bring it back including the
            # pointer to the uncommitted file.
            if previous_uncommitted:
                os.rename(target_aside, target)
                self._p_blob_uncommitted = target

            # Re-raise the exception to make the application aware of it.
            raise
        else:
            if previous_uncommitted:
                # The relinking worked so we can remove the data that we had
                # set aside.
                os.remove(target_aside)

            # We changed the blob state and have to make sure we join the
            # transaction.
            self._p_changed = True

    # utility methods

    def _create_uncommitted_file(self):
        assert self._p_blob_uncommitted is None, (
            "Uncommitted file already exists.")
        if self._p_jar:
            tempdir = self._p_jar.db()._storage.temporaryDirectory()
        else:
            tempdir = tempfile.gettempdir()

        filename = utils.mktemp(dir=tempdir, prefix="BUC")
        self._p_blob_uncommitted = filename

        def cleanup(ref):
            if os.path.exists(filename):
                os.remove(filename)
            try:
                _blob_close_refs.remove(ref)
            except ValueError:
                pass
        self._p_blob_ref = weakref.ref(self, cleanup)
        _blob_close_refs.append(self._p_blob_ref)

        return filename

    def _uncommitted(self):
        # hand uncommitted data to connection, relinquishing responsibility
        # for it.
        filename = self._p_blob_uncommitted
        if filename is None and self._p_blob_committed is None:
            filename = self._create_uncommitted_file()
        try:
            _blob_close_refs.remove(self._p_blob_ref)
        except ValueError:
            pass
        self._p_blob_uncommitted = self._p_blob_ref = None
        return filename


class BlobFile(FileIO):
    """A BlobFile that holds a file handle to actual blob data.

    It is a file that can be used within a transaction boundary; a BlobFile is
    just a Python file object, we only override methods which cause a change to
    blob data in order to call methods on our 'parent' persistent blob object
    signifying that the change happened.

    """

    # XXX these files should be created in the same partition as
    # the storage later puts them to avoid copying them ...

    def __init__(self, name, mode, blob):
        super().__init__(name, mode + 'b')
        self.blob = blob

    def close(self):
        self.blob.closed(self)
        super().close()

    def __reduce__(self):
        # Python cannot pickle an open file with any pickle protocol
        # because of the underlying _io.BufferedReader/Writer object.
        # It's pointless to do that with a blob, so we make sure to
        # prohibit it.
        raise TypeError("Pickling a BlobFile is not allowed")


_pid = str(os.getpid())


def log(msg, level=logging.INFO, subsys=_pid, exc_info=False):
    message = f"({subsys}) {msg}"
    logger.log(level, message, exc_info=exc_info)


class FilesystemHelper:
    # Storages that implement IBlobStorage can choose to use this
    # helper class to generate and parse blob filenames.  This is not
    # a set-in-stone interface for all filesystem operations dealing
    # with blobs and storages needn't indirect through this if they
    # want to perform blob storage differently.

    def __init__(self, base_dir, layout_name='automatic'):
        self.base_dir = os.path.abspath(base_dir) + os.path.sep
        self.temp_dir = os.path.join(base_dir, 'tmp')

        if layout_name == 'automatic':
            layout_name = auto_layout_select(base_dir)
        if layout_name == 'lawn':
            log('The `lawn` blob directory layout is deprecated due to '
                'scalability issues on some file systems, please consider '
                'migrating to the `bushy` layout.', level=logging.WARN)
        self.layout_name = layout_name
        self.layout = LAYOUTS[layout_name]

    def create(self):
        if not os.path.exists(self.base_dir):
            os.makedirs(self.base_dir)
            log("Blob directory '%s' does not exist. "
                "Created new directory." % self.base_dir)
        if not os.path.exists(self.temp_dir):
            os.makedirs(self.temp_dir)
            log("Blob temporary directory '%s' does not exist. "
                "Created new directory." % self.temp_dir)

        layout_marker_path = os.path.join(self.base_dir, LAYOUT_MARKER)
        if not os.path.exists(layout_marker_path):
            with open(layout_marker_path, 'w') as layout_marker:
                layout_marker.write(self.layout_name)
        else:
            with open(layout_marker_path) as layout_marker:
                layout = layout_marker.read().strip()
            if layout != self.layout_name:
                raise ValueError(
                    "Directory layout `%s` selected for blob directory %s, but"
                    " marker found for layout `%s`" %
                    (self.layout_name, self.base_dir, layout))

    def isSecure(self, path):
        import warnings
        warnings.warn(
            "isSecure is deprecated. Permissions are no longer set by ZODB",
            DeprecationWarning, stacklevel=2)

    def checkSecure(self):
        import warnings
        warnings.warn(
            "checkSecure is deprecated. Permissions are no longer set by ZODB",
            DeprecationWarning, stacklevel=2)

    def getPathForOID(self, oid, create=False):
        """Given an OID, return the path on the filesystem where
        the blob data relating to that OID is stored.

        If the create flag is given, the path is also created if it didn't
        exist already.

        """
        # OIDs are numbers and sometimes passed around as integers. For our
        # computations we rely on the 64-bit packed string representation.
        if isinstance(oid, int):
            oid = utils.p64(oid)

        path = self.layout.oid_to_path(oid)
        path = os.path.join(self.base_dir, path)

        if create and not os.path.exists(path):
            try:
                os.makedirs(path)
            except OSError:
                # We might have lost a race.  If so, the directory
                # must exist now
                assert os.path.exists(path)
        return path

    def getOIDForPath(self, path):
        """Given a path, return an OID, if the path is a valid path for an
        OID. The inverse function to `getPathForOID`.

        Raises ValueError if the path is not valid for an OID.

        """
        path = path[len(self.base_dir):]
        return self.layout.path_to_oid(path)

    def createPathForOID(self, oid):
        """Given an OID, creates a directory on the filesystem where
        the blob data relating to that OID is stored, if it doesn't exist.
        """
        return self.getPathForOID(oid, create=True)

    def getBlobFilename(self, oid, tid):
        """Given an oid and a tid, return the full filename of the
        'committed' blob file related to that oid and tid.

        """
        # TIDs are numbers and sometimes passed around as integers. For our
        # computations we rely on the 64-bit packed string representation
        if isinstance(oid, int):
            oid = utils.p64(oid)
        if isinstance(tid, int):
            tid = utils.p64(tid)
        return os.path.join(self.base_dir,
                            self.layout.getBlobFilePath(oid, tid),
                            )

    def getPendingBlobFilename(self, oid, tid):
        """Return the filename used while a blob is waiting for its
        transaction to commit.
        """
        return self.getBlobFilename(oid, tid) + PENDING_SUFFIX

    def blob_mkstemp(self, oid, tid):
        """Given an oid and a tid, return a temporary file descriptor
        and a related filename.

        The file is guaranteed to exist on the same partition as committed
        data, which is important for being able to rename the file without a
        copy operation.  The directory in which the file will be placed, which
        is the return value of self.getPathForOID(oid), must exist before this
        method may be called successfully.

        """
        oidpath = self.getPathForOID(oid)
        fd, name = tempfile.mkstemp(suffix='.tmp',
                                    prefix=utils.tid_repr(tid),
                                    dir=oidpath)
        return fd, name

    def splitBlobFilename(self, filename):
        """Returns the oid and tid for a given blob filename.

        If the filename cannot be recognized as a blob filename, (None, None)
        is returned.

        """
        if not filename.endswith(BLOB_SUFFIX):
            return None, None
        path, filename = os.path.split(filename)
        oid = self.getOIDForPath(path)

        serial = filename[:-len(BLOB_SUFFIX)]
        serial = utils.repr_to_oid(serial)
        return oid, serial

    def splitPendingBlobFilename(self, filename):
        """Return the oid and tid for a pending blob filename.

        If the filename is not a pending blob filename, ``(None, None)`` is
        returned.
        """
        if not filename.endswith(PENDING_SUFFIX):
            return None, None
        return self.splitBlobFilename(filename[:-len(PENDING_SUFFIX)])

    def getOIDsForSerial(self, search_serial):
        """Return all oids related to a particular tid that exist in
        blob data.

        """
        oids = []
        for oid, oidpath in self.listOIDs():
            for filename in os.listdir(oidpath):
                blob_path = os.path.join(oidpath, filename)
                oid, serial = self.splitBlobFilename(blob_path)
                if search_serial == serial:
                    oids.append(oid)
        return oids

    def listOIDs(self):
        """Iterates over all paths under the base directory that contain blob
        files.
        """
        for path, dirs, files in os.walk(self.base_dir):
            # Make sure we traverse in a stable order. This is mainly to make
            # testing predictable.
            dirs.sort()
            files.sort()
            try:
                oid = self.getOIDForPath(path)
            except ValueError:
                continue
            yield oid, path


class NoBlobsFileSystemHelper:

    @property
    def temp_dir(self):
        raise TypeError("Blobs are not supported")

    getPathForOID = getBlobFilename = temp_dir


class BlobStorageError(Exception):
    """The blob storage encountered an invalid state."""


class OrphanedBlob(str):
    """A blob file that is not referenced by a committed transaction.

    Instances are strings, so they can be used anywhere a blob filename is
    expected, but they also expose the parsed ``oid`` and ``serial`` as well
    as the ``path`` and ``pending`` attributes.
    """

    def __new__(cls, path, oid=None, serial=None, pending=False):
        value = str(path)
        result = str.__new__(cls, value)
        result.path = value
        result.oid = oid
        result.serial = serial
        result.pending = bool(pending)
        return result

    def __reduce__(self):
        return (self.__class__, (self.path, self.oid, self.serial,
                                 self.pending))


class BlobRecoveryReport:
    """The result of inspecting or recovering the blob directory.

    ``committed`` contains final blob filenames that are referenced by a
    committed database record.  ``orphaned`` contains files that were not
    referenced by such a record when the directory was inspected.
    ``promoted`` contains pending files that were moved to their final name
    after finding their committed record.  ``removed`` contains paths that
    were deleted by recovery and ``errors`` contains any errors encountered
    while examining individual files.

    The report supports both attribute and mapping access.  The latter is
    handy for status displays and command line tools.
    """

    _aliases = {
        'uncommitted': 'orphaned',
        'leftovers': 'orphaned',
        'recovered': 'promoted',
        'cleaned': 'removed',
    }

    def __init__(self, committed=None, orphaned=None, pending=None,
                 promoted=None, removed=None, errors=None):
        self.committed = list(committed or ())
        self.orphaned = list(orphaned or ())
        self.pending = list(pending or ())
        self.promoted = list(promoted or ())
        self.removed = list(removed or ())
        self.errors = list(errors or ())

    @property
    def uncommitted(self):
        return self.orphaned

    @property
    def leftovers(self):
        return self.orphaned

    @property
    def recovered(self):
        return self.promoted

    @property
    def cleaned(self):
        return self.removed

    def __getitem__(self, name):
        name = self._aliases.get(name, name)
        if name not in ('committed', 'orphaned', 'pending', 'promoted',
                        'removed', 'errors'):
            raise KeyError(name)
        return getattr(self, name)

    def keys(self):
        return ('committed', 'orphaned', 'pending', 'promoted',
                'removed', 'errors')

    def items(self):
        return tuple((key, self[key]) for key in self.keys())

    def as_dict(self):
        return dict(self.items())

    def __len__(self):
        return len(self.orphaned) + len(self.pending) + len(self.promoted)

    def __repr__(self):
        return ('<BlobRecoveryReport committed={} orphaned={} pending={} '
                'promoted={} removed={} errors={}>'.format(
                    len(self.committed), len(self.orphaned),
                    len(self.pending), len(self.promoted),
                    len(self.removed), len(self.errors)))


def auto_layout_select(path):
    # A heuristic to look at a path and determine which directory layout to
    # use.
    layout_marker = os.path.join(path, LAYOUT_MARKER)
    if os.path.exists(layout_marker):
        with open(layout_marker) as fp:
            layout = fp.read().strip()
        log('Blob directory `%s` has layout marker set. '
            'Selected `%s` layout. ' % (path, layout), level=logging.DEBUG)
    elif not os.path.exists(path):
        log('Blob directory %s does not exist. '
            'Selected `bushy` layout. ' % path)
        layout = 'bushy'
    else:
        # look for a non-hidden file in the directory
        has_files = False
        for name in os.listdir(path):
            if not name.startswith('.'):
                has_files = True
                break
        if not has_files:
            log('Blob directory `%s` is unused and has no layout marker set. '
                'Selected `bushy` layout. ' % path)
            layout = 'bushy'
        else:
            log('Blob directory `%s` is used but has no layout marker set. '
                'Selected `lawn` layout. ' % path)
            layout = 'lawn'
    return layout


class BushyLayout:
    """A bushy directory layout for blob directories.

    Creates an 8-level directory structure (one level per byte) in
    big-endian order from the OID of an object.

    """

    blob_path_pattern = re.compile(
        r'(0x[0-9a-f]{1,2}\%s){7,7}0x[0-9a-f]{1,2}$' % os.path.sep)

    def oid_to_path(self, oid):
        # Create the bushy directory structure with the least significant byte
        # first
        oid_bytes = ascii_bytes(oid)
        hex_bytes = binascii.hexlify(oid_bytes)
        assert len(hex_bytes) == 16

        directories = [b'0x' + hex_bytes[x:x + 2]
                       for x in range(0, 16, 2)]

        if bytes is not str:  # py3
            sep_bytes = os.path.sep.encode('ascii')
            path_bytes = sep_bytes.join(directories)
            return path_bytes.decode('ascii')
        else:
            return os.path.sep.join(directories)

    def path_to_oid(self, path):
        if self.blob_path_pattern.match(path) is None:
            raise ValueError("Not a valid OID path: `%s`" % path)
        path = [ascii_bytes(x) for x in path.split(os.path.sep)]
        # Each path segment stores a byte in hex representation. Turn it into
        # an int and then get the character for our byte string.
        oid = b''.join(binascii.unhexlify(byte[2:]) for byte in path)
        return oid

    def getBlobFilePath(self, oid, tid):
        """Given an oid and a tid, return the full filename of the
        'committed' blob file related to that oid and tid.

        """
        oid_path = self.oid_to_path(oid)
        filename = f"{utils.tid_repr(tid)}{BLOB_SUFFIX}"
        return os.path.join(oid_path, filename)


LAYOUTS['bushy'] = BushyLayout()


class LawnLayout(BushyLayout):
    """A shallow directory layout for blob directories.

    Creates a single level of directories (one for each oid).

    """

    def oid_to_path(self, oid):
        return utils.oid_repr(oid)

    def path_to_oid(self, path):
        try:
            if path == '':
                # This is a special case where repr_to_oid converts '' to the
                # OID z64.
                raise TypeError()
            return utils.repr_to_oid(path)
        except (TypeError, binascii.Error):
            raise ValueError('Not a valid OID path: `%s`' % path)


LAYOUTS['lawn'] = LawnLayout()


class BlobStorageMixin:
    """A mix-in to help storages support blobs."""

    def _blob_init(self, blob_dir, layout='automatic'):
        # XXX Log warning if storage is ClientStorage
        self.fshelper = FilesystemHelper(blob_dir, layout)
        self.fshelper.create()
        self.dirty_oids = []
        self.blobRecoveryReport = BlobRecoveryReport()
        # A process may have died between writing a pending blob and
        # committing the transaction that refers to it.  If the record was
        # committed, finish the move.  Otherwise discard the pending file.
        # Stale final files created by older versions or by a crash between
        # the record commit and the pending-file rename are handled by the
        # same pass.
        self._blob_recover(cleanup=not self._blob_read_only())

    def _blob_init_no_blobs(self):
        self.fshelper = NoBlobsFileSystemHelper()
        self.dirty_oids = []
        self.blobRecoveryReport = BlobRecoveryReport()

    def _blob_read_only(self):
        try:
            return bool(self.isReadOnly())
        except AttributeError:
            return False

    def _blob_tpc_abort(self):
        """Blob cleanup to be called from subclass tpc_abort
        """
        while self.dirty_oids:
            oid, serial = self.dirty_oids.pop()
            pending = self.fshelper.getPendingBlobFilename(oid, serial)
            # The database commit can succeed before the client receives its
            # acknowledgement (or before the pending rename happens).  An
            # abort in that situation must not discard the committed blob.
            try:
                committed = self._blob_record_is_committed(oid, serial)
            except Exception:
                # We cannot prove that the transaction was aborted.  Leave
                # the pending file for the next recovery pass instead of
                # risking the loss of a blob whose record did commit.
                log("Could not determine commit state for blob %s/%s; "
                    "leaving pending file in place." %
                    (utils.oid_repr(oid), utils.tid_repr(serial)),
                    level=logging.ERROR, exc_info=True)
                continue
            if committed:
                self._blob_finish_pending(oid, serial)
                continue
            if os.path.exists(pending):
                remove_committed(pending)
                _fsync_dir(os.path.dirname(pending))

    def _blob_tpc_finish(self):
        """Finish pending blob writes from subclass tpc_finish

        The underlying storage has committed its transaction by the time
        this method is called.  Moving a pending file to its final name is
        idempotent: if a previous attempt was interrupted after the database
        commit, the next recovery pass completes the move instead of
        treating the file as garbage.
        """
        while self.dirty_oids:
            oid, serial = self.dirty_oids.pop()
            self._blob_finish_pending(oid, serial)

    def _blob_finish_pending(self, oid, serial):
        target = self.fshelper.getBlobFilename(oid, serial)
        pending = self.fshelper.getPendingBlobFilename(oid, serial)
        if os.path.exists(pending):
            if os.path.exists(target):
                # The transaction committed and the final file is already in
                # place.  A second store for the same tid leaves a duplicate
                # pending file, which is safe to discard.
                remove_committed(pending)
            else:
                rename_or_copy_blob(pending, target)
            _fsync_dir(os.path.dirname(target))
        elif not os.path.exists(target):
            log("Blob file for oid %s and tid %s disappeared before commit "
                "finished." % (utils.oid_repr(oid), utils.tid_repr(serial)),
                level=logging.ERROR)

    def _blob_record_is_committed(self, oid, serial):
        """Return whether an oid/serial identifies a committed blob record."""
        try:
            data = self.loadSerial(oid, serial)
        except (POSKeyError, KeyError):
            return False
        except Unsupported:
            # Storages without historical revisions can only tell us about
            # the current revision.  Older revisions cannot be needed for
            # historical access through such a storage.
            try:
                data, current_serial = self.load(oid)
            except (POSKeyError, KeyError):
                return False
            return (current_serial == serial
                    and bool(self.is_blob_record(data)))
        return bool(self.is_blob_record(data))

    def _blob_remove(self, path):
        if os.path.exists(path):
            remove_committed(path)
            _fsync_dir(os.path.dirname(path))

    def _blob_recover(self, cleanup=True, include_pending=True):
        """Inspect the blob directory and reconcile it with the database.

        Pending files whose transaction committed are moved to their final
        name.  Pending files whose transaction never committed and final
        files with no committed blob record are reported as orphaned and,
        when ``cleanup`` is true, removed.  Committed revisions, including
        historical revisions, are never removed.  The operation is
        idempotent and can be repeated after being interrupted at any point.
        """
        if cleanup and self._blob_read_only():
            cleanup = False
        report = BlobRecoveryReport()
        dirty = set(self.dirty_oids)

        for oid, oidpath in self.fshelper.listOIDs():
            try:
                names = sorted(os.listdir(oidpath))
            except OSError as exc:
                report.errors.append((oidpath, exc))
                continue

            for name in names:
                path = os.path.join(oidpath, name)
                if name.endswith(BLOB_SUFFIX + PENDING_SUFFIX):
                    pending = True
                    file_oid, serial = self.fshelper.splitPendingBlobFilename(
                        path)
                elif name.endswith(BLOB_SUFFIX):
                    pending = False
                    file_oid, serial = self.fshelper.splitBlobFilename(path)
                else:
                    continue

                if file_oid is None or serial is None:
                    continue
                if pending and not include_pending:
                    continue

                entry = OrphanedBlob(path, file_oid, serial, pending)
                try:
                    committed = self._blob_record_is_committed(
                        file_oid, serial)
                except Exception as exc:  # noqa: BLE001 keep scanning
                    report.errors.append((path, exc))
                    continue

                if committed:
                    if pending:
                        report.pending.append(entry)
                        if (file_oid, serial) in dirty:
                            # It belongs to the transaction in progress in
                            # this process; its tpc_finish will move it.
                            continue

                        target = self.fshelper.getBlobFilename(
                            file_oid, serial)
                        if cleanup:
                            try:
                                if os.path.exists(target):
                                    self._blob_remove(path)
                                    report.removed.append(entry)
                                else:
                                    rename_or_copy_blob(path, target)
                                    report.promoted.append(entry)
                                    report.committed.append(target)
                            except OSError as exc:
                                report.errors.append((path, exc))
                        else:
                            if os.path.exists(target):
                                report.committed.append(target)
                    else:
                        report.committed.append(path)
                    continue

                if (file_oid, serial) in dirty:
                    # Never remove a blob that this process is preparing to
                    # commit, even if its record is not visible yet.
                    if pending:
                        report.pending.append(entry)
                    continue
                report.orphaned.append(entry)
                if pending:
                    report.pending.append(entry)
                if cleanup:
                    try:
                        self._blob_remove(path)
                        report.removed.append(entry)
                    except OSError as exc:
                        report.errors.append((path, exc))

        self.blobRecoveryReport = report
        return report

    def recoverBlobs(self, cleanup=True, include_pending=True):
        """Reconcile the blob directory with the database.

        Returns a :class:`BlobRecoveryReport`.
        """
        return self._blob_recover(cleanup=cleanup,
                                  include_pending=include_pending)

    recover_blobs = recoverBlobs

    def findOrphanedBlobs(self, include_pending=True):
        """Return blob files that have no committed database record."""
        report = self._blob_recover(cleanup=False,
                                    include_pending=include_pending)
        return list(report.orphaned)

    listOrphanedBlobs = findOrphanedBlobs
    list_orphaned_blobs = findOrphanedBlobs
    listUncommittedBlobs = findOrphanedBlobs
    orphaned_blob_files = findOrphanedBlobs
    blob_orphans = findOrphanedBlobs

    def cleanupOrphanedBlobs(self, include_pending=True):
        """Remove blob files that have no committed database record."""
        report = self._blob_recover(cleanup=True,
                                    include_pending=include_pending)
        return list(report.removed)

    removeOrphanedBlobs = cleanupOrphanedBlobs
    cleanup_orphaned_blobs = cleanupOrphanedBlobs
    cleanup_orphaned_blob_files = cleanupOrphanedBlobs
    recover_blob_files = recoverBlobs

    @property
    def orphanedBlobs(self):
        return self.findOrphanedBlobs()

    def getBlobRecoveryReport(self):
        return self.blobRecoveryReport

    @property
    def blobRecovery(self):
        return self.blobRecoveryReport

    @property
    def lastBlobRecovery(self):
        return self.blobRecoveryReport

    @property
    def blob_recovery_report(self):
        return self.blobRecoveryReport

    def registerDB(self, db):
        self.__untransform_record_data = db.untransform_record_data
        try:
            m = super().registerDB
        except AttributeError:
            pass
        else:
            m(db)

    def __untransform_record_data(self, record):
        return record

    def is_blob_record(self, record):
        if record:
            return is_blob_record(self.__untransform_record_data(record))

    def copyTransactionsFrom(self, other):
        copyTransactionsFromTo(other, self)

    def loadBlob(self, oid, serial):
        """Return the filename where the blob file can be found.
        """
        filename = self.fshelper.getBlobFilename(oid, serial)
        if not os.path.exists(filename):
            # A commit may have completed after the database record became
            # durable but before the pending blob was renamed.  Finish that
            # move lazily so the first reader sees the committed pair.
            pending = self.fshelper.getPendingBlobFilename(oid, serial)
            if (os.path.exists(pending)
                    and self._blob_record_is_committed(oid, serial)):
                if self._blob_read_only():
                    return pending
                rename_or_copy_blob(pending, filename)
        if not os.path.exists(filename):
            raise POSKeyError("No blob file at %s" % filename, oid, serial)
        return filename

    def openCommittedBlobFile(self, oid, serial, blob=None):
        blob_filename = self.loadBlob(oid, serial)
        if blob is None:
            return open(blob_filename, 'rb')
        else:
            return BlobFile(blob_filename, 'r', blob)

    def restoreBlob(self, oid, serial, data, blobfilename, prev_txn,
                    transaction):
        """Write blob data already committed in a separate database
        """
        self.restore(oid, serial, data, '', prev_txn, transaction)
        self._blob_storeblob(oid, serial, blobfilename)

        return self._tid

    def _blob_storeblob(self, oid, serial, blobfilename):
        with self._lock:
            self.fshelper.getPathForOID(oid, create=True)
            targetname = self.fshelper.getBlobFilename(oid, serial)
            pendingname = targetname + PENDING_SUFFIX
            # Stage the data under the object's revision directory.  It is
            # renamed to targetname only after the transaction is durable.
            rename_or_copy_blob(blobfilename, pendingname, chmod=False)
            # Make the blob contents and its directory entry durable before
            # the database transaction becomes visible.
            _fsync_file(pendingname)
            _fsync_dir(os.path.dirname(pendingname))

            # if oid already in there, something is really hosed.
            # The underlying storage should have complained anyway
            self.dirty_oids.append((oid, serial))

    def storeBlob(self, oid, oldserial, data, blobfilename, version,
                  transaction):
        """Stores data that has a BLOB attached."""
        assert not version, "Versions aren't supported."
        self.store(oid, oldserial, data, '', transaction)
        self._blob_storeblob(oid, self._tid, blobfilename)

    def temporaryDirectory(self):
        return self.fshelper.temp_dir


@zope.interface.implementer(ZODB.interfaces.IBlobStorage)
class BlobStorage(BlobStorageMixin):
    """A wrapper/proxy storage to support blobs.
    """

    def __init__(self, base_directory, storage, layout='automatic'):
        assert not ZODB.interfaces.IBlobStorage.providedBy(storage)
        self.__storage = storage

        self._blob_init(base_directory, layout)
        try:
            supportsUndo = storage.supportsUndo
        except AttributeError:
            supportsUndo = False
        else:
            supportsUndo = supportsUndo()
        self.__supportsUndo = supportsUndo
        self._blobs_pack_is_in_progress = False

        if ZODB.interfaces.IStorageRestoreable.providedBy(storage):
            zope.interface.directlyProvides(
                self,
                ZODB.interfaces.IBlobStorageRestoreable,
                zope.interface.providedBy(storage))

    def __getattr__(self, name):
        return getattr(self.__storage, name)

    def __len__(self):
        return len(self.__storage)

    def __repr__(self):
        normal_storage = self.__storage
        return '<BlobStorage proxy for {!r} at {}>'.format(normal_storage,
                                                           hex(id(self)))

    def tpc_finish(self, *arg, **kw):
        # We need to override the base storage's tpc_finish instead of
        # providing a _finish method because methods found on the proxied
        # object aren't rebound to the proxy
        tid = self.__storage.tpc_finish(*arg, **kw)
        self._blob_tpc_finish()
        return tid

    def tpc_abort(self, *arg, **kw):
        # We need to override the base storage's abort instead of
        # providing an _abort method because methods found on the proxied
        # object aren't rebound to the proxy
        self.__storage.tpc_abort(*arg, **kw)
        self._blob_tpc_abort()

    def _packUndoing(self, packtime, referencesf):
        # Walk over all existing revisions of all blob files and check
        # if they are still needed by attempting to load the revision
        # of that object from the database.  This is maybe the slowest
        # possible way to do this, but it's safe.
        for oid, oid_path in self.fshelper.listOIDs():
            files = [name for name in os.listdir(oid_path)
                     if name.endswith(BLOB_SUFFIX)]
            for filename in files:
                filepath = os.path.join(oid_path, filename)
                whatever, serial = self.fshelper.splitBlobFilename(filepath)
                try:
                    self.loadSerial(oid, serial)
                except POSKeyError:
                    remove_committed(filepath)

            if not os.listdir(oid_path):
                shutil.rmtree(oid_path)

    def _packNonUndoing(self, packtime, referencesf):
        for oid, oid_path in self.fshelper.listOIDs():
            exists = True
            try:
                utils.load_current(self, oid)
            except (POSKeyError, KeyError):
                exists = False

            if exists:
                files = [name for name in os.listdir(oid_path)
                         if name.endswith(BLOB_SUFFIX)]
                files.sort()
                if not files:
                    continue
                latest = files[-1]  # depends on ever-increasing tids
                files.remove(latest)
                for f in files:
                    remove_committed(os.path.join(oid_path, f))
            else:
                remove_committed_dir(oid_path)
                continue

            if not os.listdir(oid_path):
                shutil.rmtree(oid_path)

    def pack(self, packtime, referencesf):
        """Remove all unused OID/TID combinations."""
        with self._lock:
            if self._blobs_pack_is_in_progress:
                raise BlobStorageError('Already packing')
            self._blobs_pack_is_in_progress = True

        try:
            # Pack the underlying storage, which will allow us to determine
            # which serials are current.
            unproxied = self.__storage
            result = unproxied.pack(packtime, referencesf)

            # Settle pending files and remove files left by an interrupted
            # transaction before deciding which committed revisions to keep.
            self._blob_recover(cleanup=True)

            # Perform a pack on the blob data.
            if self.__supportsUndo:
                self._packUndoing(packtime, referencesf)
            else:
                self._packNonUndoing(packtime, referencesf)
        finally:
            with self._lock:
                self._blobs_pack_is_in_progress = False

        return result

    def undo(self, serial_id, transaction):
        undo_serial, keys = self.__storage.undo(serial_id, transaction)
        # serial_id is the transaction id of the txn that we wish to undo.
        # "undo_serial" is the transaction id of txn in which the undo is
        # performed.  "keys" is the list of oids that are involved in the
        # undo transaction.

        # The serial_id is assumed to be given to us base-64 encoded
        # (belying the web UI legacy of the ZODB code :-()
        serial_id = decodebytes(serial_id + b'\n')

        with self._lock:
            # we get all the blob oids on the filesystem related to the
            # transaction we want to undo.
            for oid in self.fshelper.getOIDsForSerial(serial_id):
                # we want to find the serial id of the previous revision
                # of this blob object.
                load_result = self.loadBefore(oid, serial_id)

                if load_result is None:

                    # There was no previous revision of this blob
                    # object.  The blob was created in the transaction
                    # represented by serial_id.  We copy the blob data
                    # to a new file that references the undo
                    # transaction in case a user wishes to undo this
                    # undo. It would be nice if we had some way to
                    # link to old blobs.
                    orig_fn = self.fshelper.getBlobFilename(oid, serial_id)
                    new_fn = self.fshelper.getBlobFilename(oid, undo_serial)
                else:
                    # A previous revision of this blob existed before the
                    # transaction implied by "serial_id".  We copy the blob
                    # data to a new file that references the undo transaction
                    # in case a user wishes to undo this undo.
                    data, serial_before, serial_after = load_result
                    orig_fn = self.fshelper.getBlobFilename(oid, serial_before)
                    new_fn = self.fshelper.getBlobFilename(oid, undo_serial)
                with open(orig_fn, "rb") as orig:
                    with open(new_fn, "wb") as new:
                        utils.cp(orig, new)
                self.dirty_oids.append((oid, undo_serial))

        return undo_serial, keys

    def new_instance(self):
        """Implementation of IMVCCStorage.new_instance.

        This method causes all storage instances to be wrapped with
        a blob storage wrapper.
        """
        base_dir = self.fshelper.base_dir
        s = self.__storage.new_instance()
        res = BlobStorage(base_dir, s)
        return res


copied = logging.getLogger('ZODB.blob.copied').debug


def _fsync_file(path):
    """Best-effort fsync of an existing file."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _fsync_dir(path):
    """Best-effort fsync of a directory entry."""
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def rename_or_copy_blob(f1, f2, chmod=True):
    """Try to rename f1 to f2, fallback to copy.

    Under certain conditions a rename might not work, e.g. because the target
    directory is on a different partition. In this case we try to copy the
    data and remove the old file afterwards.

    """
    try:
        os.rename(f1, f2)
    except OSError:
        copied("Copied blob file %r to %r.", f1, f2)
        with open(f1, 'rb') as file1:
            with open(f2, 'wb') as file2:
                utils.cp(file1, file2)
        remove_committed(f1)

    if chmod:
        set_not_writable(f2)


if sys.platform == 'win32':
    # On Windows, you can't remove read-only files, so make the
    # file writable first.

    def remove_committed(filename):
        os.chmod(filename, stat.S_IWRITE)
        os.remove(filename)

    def remove_committed_dir(path):
        for (dirpath, dirnames, filenames) in os.walk(path):
            for filename in filenames:
                filename = os.path.join(dirpath, filename)
                remove_committed(filename)
        shutil.rmtree(path)

    link_or_copy = shutil.copy
else:
    remove_committed = os.remove
    remove_committed_dir = shutil.rmtree
    link_or_copy = os.link


def find_global_Blob(module, class_):
    if module == 'ZODB.blob' and class_ == 'Blob':
        return Blob


def is_blob_record(record):
    """Check whether a database record is a blob record.

    This is primarily intended to be used when copying data from one
    storage to another.

    """
    if record and (b'ZODB.blob' in record):
        unpickler = PersistentUnpickler(
            find_global_Blob, None, BytesIO(record))

        try:
            return unpickler.load() is Blob
        except (MemoryError, KeyboardInterrupt, SystemExit):
            raise
        except Exception:
            pass

    return False


def findOrphanedBlobs(storage, include_pending=True):
    """Return blob files in ``storage`` with no committed database record."""
    return storage.findOrphanedBlobs(include_pending=include_pending)


find_orphaned_blobs = findOrphanedBlobs


def cleanupOrphanedBlobs(storage, include_pending=True):
    """Remove orphaned blob files from ``storage``."""
    return storage.cleanupOrphanedBlobs(include_pending=include_pending)


cleanup_orphaned_blobs = cleanupOrphanedBlobs


def recoverBlobs(storage, cleanup=True, include_pending=True):
    """Recover pending blob files and optionally remove orphaned files."""
    return storage.recoverBlobs(cleanup=cleanup,
                                include_pending=include_pending)


recover_blobs = recoverBlobs


def copyTransactionsFromTo(source, destination):
    for trans in source.iterator():
        destination.tpc_begin(trans, trans.tid, trans.status)
        for record in trans:
            blobfilename = None
            if is_blob_record(record.data):
                try:
                    blobfilename = source.loadBlob(record.oid, record.tid)
                except POSKeyError:
                    pass
            if blobfilename is not None:
                fd, name = tempfile.mkstemp(
                    prefix='CTFT',
                    suffix='.tmp', dir=destination.fshelper.temp_dir)
                os.close(fd)
                with open(blobfilename, 'rb') as sf:
                    with open(name, 'wb') as df:
                        utils.cp(sf, df)
                destination.restoreBlob(record.oid, record.tid, record.data,
                                        name, record.data_txn, trans)
            else:
                destination.restore(record.oid, record.tid, record.data,
                                    '', record.data_txn, trans)

        destination.tpc_vote(trans)
        destination.tpc_finish(trans)


NO_WRITE = ~ (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
READ_PERMS = stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH


def set_not_writable(path):
    perms = stat.S_IMODE(os.lstat(path).st_mode)

    # Not writable:
    perms &= NO_WRITE

    # Read perms from folder:
    perms |= stat.S_IMODE(os.lstat(os.path.dirname(path)).st_mode) & READ_PERMS

    os.chmod(path, perms)
