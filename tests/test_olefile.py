"""
Tests for olefile
"""

from __future__ import print_function
import unittest

import os, sys
import io
import struct
from shutil import copy2

# Insert the olefile package relative to this test dir in the sys.path
# to make sure we test the right one, in case another olefile version
# is also installed in the main python path.
_thismodule_dir = os.path.normpath(os.path.abspath(os.path.dirname(__file__)))
# print('_thismodule_dir = %r' % _thismodule_dir)
_parent_dir = os.path.normpath(os.path.join(_thismodule_dir, '..'))
# print('_parent_dir = %r' % _thirdparty_dir)
if _parent_dir not in sys.path:
    sys.path.insert(0, _parent_dir)

import olefile


class Test_isOleFile(unittest.TestCase):
    'Tests for the isOleFile function'

    def setUp(self):
        self.non_ole_file = u"tests/images/flower.jpg"
        self.ole_file = u"tests/images/test-ole-file.doc"

    def test_isOleFile_str_path_false(self):
        'Test isOleFile with a unicode filename of a non-OLE file'
        is_ole = olefile.isOleFile(filename=self.non_ole_file)
        self.assertFalse(is_ole)

    def test_isOleFile_str_path_true(self):
        'Test isOleFile with a unicode filename of an OLE file'
        is_ole = olefile.isOleFile(filename=self.ole_file)
        self.assertTrue(is_ole)

    def test_isOleFile_bytes_path_false(self):
        'Test isOleFile with a bytes filename of a non-OLE file'
        is_ole = olefile.isOleFile(filename=self.non_ole_file.encode('latin_1'))
        self.assertFalse(is_ole)

    def test_isOleFile_bytes_path_true(self):
        'Test isOleFile with a bytes filename of an OLE file'
        is_ole = olefile.isOleFile(filename=self.ole_file.encode('latin_1'))
        self.assertTrue(is_ole)

    def test_isOleFile_bytes_string_false(self):
        'Test isOleFile with contents of a non-OLE file in a bytes string as filename parameter'
        with open(self.non_ole_file, 'rb') as f:
            data = f.read()
        assert (len(data) >= olefile.MINIMAL_OLEFILE_SIZE)
        is_ole = olefile.isOleFile(filename=data)
        self.assertFalse(is_ole)

    def test_isOleFile_small_bytes_string_false(self):
        'Test isOleFile with contents of a small non-OLE file (<1536b) in a bytes string as filename parameter'
        data = b" " * 100
        # In this case, we expect a FileNotFoundError exception, because isOleFile treats filename as a path
        # due to issue #142
        if sys.version_info[0] < 3:
            # On Python 2.x, this case raises an IOError exception:
            expected_exception = IOError
        else:
            # On Python 3.x, this case raises a FileNotFoundError exception:
            expected_exception = FileNotFoundError
        with self.assertRaises(expected_exception):
            is_ole = olefile.isOleFile(filename=data)

    def test_isOleFile_bytes_string_true(self):
        'Test isOleFile with contents of an OLE file in a bytes string as filename parameter'
        with open(self.ole_file, 'rb') as f:
            data = f.read()
        assert(len(data) >= olefile.MINIMAL_OLEFILE_SIZE)
        is_ole = olefile.isOleFile(filename=data)
        self.assertTrue(is_ole)

    def test_isOleFile_bytes_data_false(self):
        'Test isOleFile with contents of a non-OLE file in a bytes string as data parameter'
        with open(self.non_ole_file, 'rb') as f:
            data = f.read()
        is_ole = olefile.isOleFile(data=data)
        self.assertFalse(is_ole)

    def test_isOleFile_bytes_data_true(self):
        'Test isOleFile with contents of an OLE file in a bytes string as data parameter'
        with open(self.ole_file, 'rb') as f:
            data = f.read()
        is_ole = olefile.isOleFile(data=data)
        self.assertTrue(is_ole)

    def test_isOleFile_small_bytes_data_false(self):
        'Test isOleFile with contents of a small non-OLE file (<1536b) in a bytes string as data parameter'
        data = b" " * 100
        is_ole = olefile.isOleFile(data=data)
        self.assertFalse(is_ole)

    def test_isOleFile_small_bytes_ole_magic_data_false(self):
        'Test isOleFile with contents of a small non-OLE file (<1536b) starting with OLE magic in a bytes string as data parameter'
        with open(self.ole_file, 'rb') as f:
            data = f.read(100)
        is_ole = olefile.isOleFile(data=data)
        self.assertFalse(is_ole)

    def test_isOleFile_file_false(self):
        'Test isOleFile with a non-OLE file object as filename parameter'
        with open(self.non_ole_file, 'rb') as f:
            is_ole = olefile.isOleFile(filename=f)
        self.assertFalse(is_ole)

    def test_isOleFile_file_true(self):
        'Test isOleFile with an OLE file object as filename parameter'
        with open(self.ole_file, 'rb') as f:
            is_ole = olefile.isOleFile(filename=f)
        self.assertTrue(is_ole)


class TestOleFileIO(unittest.TestCase):
    'Tests for the OleFileIO class'

    def setUp(self):
        self.non_ole_file = u"tests/images/flower.jpg"
        self.ole_file = u"tests/images/test-ole-file.doc"

    def test_context_manager(self):
        with olefile.OleFileIO(self.ole_file) as ole:
            exists = ole.exists('worddocument')
            self.assertTrue(exists)

    def test_exists_worddocument(self):
        ole = olefile.OleFileIO(self.ole_file)
        exists = ole.exists('worddocument')
        self.assertTrue(exists)
        ole.close()

    def test_exists_no_vba_macros(self):
        ole = olefile.OleFileIO(self.ole_file)
        exists = ole.exists('macros/vba')
        self.assertFalse(exists)
        ole.close()

    def test_get_type(self):
        ole = olefile.OleFileIO(self.ole_file)
        doc_type = ole.get_type('worddocument')
        self.assertEqual(doc_type, olefile.STGTY_STREAM)
        ole.close()

    def test_get_size(self):
        ole = olefile.OleFileIO(self.ole_file)
        size = ole.get_size('worddocument')
        self.assertGreater(size, 0)
        ole.close()

    def test_get_rootentry_name(self):
        ole = olefile.OleFileIO(self.ole_file)
        root = ole.get_rootentry_name()
        self.assertEqual(root, "Root Entry")
        ole.close()

    def test_meta(self):
        ole = olefile.OleFileIO(self.ole_file)
        meta = ole.get_metadata()
        self.assertEqual(meta.author, b"Laurence Ipsum")
        self.assertEqual(meta.num_pages, 1)
        ole.close()

    def test_minifat_writing(self):
        ole_file_copy = "tests/images/test-ole-file-copy.doc"
        minifat_stream_name = "\x01compobj"
        if os.path.isfile(ole_file_copy):
            os.remove(ole_file_copy)
        copy2(self.ole_file, ole_file_copy)

        ole = olefile.OleFileIO(ole_file_copy, write_mode = True)
        stream = ole.openstream(minifat_stream_name)
        self.assertTrue(stream.size < ole.minisectorcutoff)
        str_read = stream.read()
        self.assertTrue(len(str_read) == stream.size)
        self.assertTrue(str_read != b'\x00' * stream.size)
        stream.close()
        ole.write_stream(minifat_stream_name, b'\x00' * stream.size)
        ole.close()

        ole = olefile.OleFileIO(ole_file_copy)
        stream = ole.openstream(minifat_stream_name)
        self.assertTrue(stream.size < ole.minisectorcutoff)
        str_read_replaced = stream.read()
        self.assertTrue(len(str_read_replaced) == stream.size)
        self.assertTrue(str_read_replaced != str_read)
        self.assertTrue(str_read_replaced == b'\x00' * len(str_read))
        stream.close()
        ole.close()
        os.remove(ole_file_copy)

    def test_write_sect_too_large(self):
        'Test write_sect with data larger than a sector'
        # read OLE file in memory to avoid writing to disk
        with open(self.ole_file, 'rb') as f:
            file_in_memory = io.BytesIO(f.read())
        with olefile.OleFileIO(file_in_memory, write_mode=True) as ole:
            size = ole.sector_size + 1
            # Attempt to overwrite last sector (ole.nb_sect - 1) with data too large
            # it should raise ValueError:
            with self.assertRaises(ValueError):
                ole.write_sect(ole.nb_sect - 1, b"x" * size)


class TestStreamRanges(unittest.TestCase):
    """Tests for the forensic stream-to-physical-fragment mapping."""

    def setUp(self):
        self.ole_file = u"tests/images/test-ole-file.doc"
        with open(self.ole_file, 'rb') as f:
            self.raw = bytearray(f.read())
        self.sector_size = 512
        # the test file stores its single FAT sector in file sector 37
        self.fat_offset = self.sector_size * 38
        # the directory starts in file sector 38; entry SID 1 ('1Table')
        # has a right-sibling pointer at byte 72 of its 128-byte slot,
        # pointing to SID 5 ('\x01CompObj')
        self.right_ptr_offset = self.sector_size * 39 + 128 + 72

    def _fat_pointer_offset(self, sector):
        return self.fat_offset + 4 * sector

    def test_fat_stream_ranges_are_read_and_match_openstream(self):
        with olefile.OleFileIO(io.BytesIO(bytes(self.raw))) as ole:
            stream_range = ole.get_stream_range('worddocument')
            self.assertTrue(stream_range.chain_complete)
            self.assertEqual(stream_range.declared_size, 4096)
            self.assertFalse(stream_range.is_minifat)
            self.assertEqual(
                stream_range.provenance_set(),
                {olefile.PROVENANCE_READ})
            self.assertEqual(stream_range.readable_size(), 4096)
            # every fragment resolves to an absolute in-file range
            for fragment in stream_range.fragments:
                self.assertTrue(fragment.is_readable())
                self.assertIsNotNone(fragment.file_offset)
            # the mapped ranges reconstruct exactly the stream content
            mapped = b''.join(
                bytes(self.raw)[f.file_offset:f.file_end]
                for f in stream_range.fragments)
            self.assertEqual(mapped, ole.openstream('worddocument').read())

    def test_minifat_stream_resolves_to_original_ranges(self):
        # a small stream stored in the MiniFAT must still be resolved all the
        # way to its absolute offsets inside the root mini stream
        with olefile.OleFileIO(io.BytesIO(bytes(self.raw))) as ole:
            stream_range = ole.get_stream_range('\x01compobj')
            self.assertTrue(stream_range.is_minifat)
            self.assertTrue(stream_range.chain_complete)
            self.assertEqual(stream_range.declared_size, 114)
            self.assertEqual(len(stream_range.fragments), 2)
            self.assertEqual(
                stream_range.provenance_set(),
                {olefile.PROVENANCE_READ})
            # both mini-sectors live in FAT sector 41 at file offset 21504
            self.assertEqual(stream_range.fragments[0].file_offset, 21504)
            self.assertEqual(stream_range.fragments[0].logical_size, 64)
            self.assertEqual(stream_range.fragments[1].file_offset, 21568)
            self.assertEqual(stream_range.fragments[1].logical_size, 50)
            mapped = b''.join(
                bytes(self.raw)[f.file_offset:f.file_end]
                for f in stream_range.fragments)
            self.assertEqual(mapped, ole.openstream('\x01compobj').read())

    def test_broken_chain_mixes_read_and_declared_fragments(self):
        # break the WordDocument chain after its first sector
        corrupted = bytearray(self.raw)
        corrupted[self._fat_pointer_offset(0):
                  self._fat_pointer_offset(0) + 4] = \
            struct.pack('<L', olefile.FREESECT)
        with olefile.OleFileIO(io.BytesIO(bytes(corrupted))) as ole:
            stream_range = ole.get_stream_range('worddocument')
            self.assertFalse(stream_range.chain_complete)
            # the first sector is still physically readable ...
            self.assertEqual(stream_range.fragments[0].provenance,
                             olefile.PROVENANCE_READ)
            # ... while every further declared sector can only be inferred
            for fragment in stream_range.fragments[1:]:
                self.assertEqual(fragment.provenance,
                                 olefile.PROVENANCE_DECLARED)
                self.assertIsNone(fragment.file_offset)
                self.assertIsNone(fragment.sector)
            self.assertEqual(stream_range.readable_size(), self.sector_size)

    def test_looping_chain_is_declared_and_terminates(self):
        # make the WordDocument chain loop on its first sector
        corrupted = bytearray(self.raw)
        corrupted[self._fat_pointer_offset(0):
                  self._fat_pointer_offset(0) + 4] = \
            struct.pack('<L', 0)
        with olefile.OleFileIO(io.BytesIO(bytes(corrupted))) as ole:
            chain, complete, reason = ole._walk_sector_chain(
                0, ole.fat, 8)
            self.assertFalse(complete)
            self.assertEqual(reason, 'loop')
            stream_range = ole.get_stream_range('worddocument')
            self.assertFalse(stream_range.chain_complete)
            # only the first sector is physically readable, the rest is
            # inferred from the directory declaration
            self.assertEqual(stream_range.fragments[0].provenance,
                             olefile.PROVENANCE_READ)
            for fragment in stream_range.fragments[1:]:
                self.assertEqual(fragment.provenance,
                                 olefile.PROVENANCE_DECLARED)

    def test_out_of_range_chain_is_declared(self):
        # point the first WordDocument sector to an index outside the FAT
        corrupted = bytearray(self.raw)
        with olefile.OleFileIO(io.BytesIO(bytes(self.raw))) as reference:
            fat_length = len(reference.fat)
        corrupted[self._fat_pointer_offset(0):
                  self._fat_pointer_offset(0) + 4] = \
            struct.pack('<L', fat_length)
        with olefile.OleFileIO(io.BytesIO(bytes(corrupted))) as ole:
            chain, complete, reason = ole._walk_sector_chain(
                0, ole.fat, 8)
            self.assertFalse(complete)
            self.assertEqual(reason, 'out_of_range')
            stream_range = ole.get_stream_range('worddocument')
            self.assertFalse(stream_range.chain_complete)
            self.assertEqual(stream_range.fragments[0].provenance,
                             olefile.PROVENANCE_READ)

    def test_orphan_directory_entry_is_directory_lost(self):
        # detach SID 5 from the red-black tree: the entry stays in the raw
        # directory stream but is no longer reachable from the storage tree
        corrupted = bytearray(self.raw)
        corrupted[self.right_ptr_offset:self.right_ptr_offset + 4] = \
            struct.pack('<L', olefile.NOSTREAM)
        with olefile.OleFileIO(io.BytesIO(bytes(corrupted))) as ole:
            self.assertFalse(ole.exists('\x01compobj'))
            orphans = ole._find_orphan_direntries()
            self.assertEqual([entry.sid for entry in orphans], [5])
            ranges = ole.get_stream_ranges()
            lost = [r for r in ranges if r.directory_lost]
            self.assertEqual(len(lost), 1)
            lost_range = lost[0]
            self.assertEqual(lost_range.sid, 5)
            self.assertIsNone(lost_range.stream_path)
            self.assertEqual(lost_range.provenance_set(),
                             {olefile.PROVENANCE_DIRECTORY_LOST})
            # even though physical offsets can be computed, they cannot be
            # trusted as reachable data because the directory entry is lost
            for fragment in lost_range.fragments:
                self.assertEqual(fragment.provenance,
                                 olefile.PROVENANCE_DIRECTORY_LOST)
            # orphan handling can be disabled
            self.assertEqual(
                [r for r in ole.get_stream_ranges(include_orphans=False)
                 if r.directory_lost], [])
            # reachable streams remain fully readable
            reachable = [r for r in ranges if not r.directory_lost]
            for stream_range in reachable:
                self.assertEqual(stream_range.provenance_set(),
                                 {olefile.PROVENANCE_READ})

    def test_orphan_empty_slot_is_skipped(self):
        # mark the detached SID 5 slot as an empty entry: orphan slots that are
        # not real streams must not appear in the physical mapping
        corrupted = bytearray(self.raw)
        corrupted[self.right_ptr_offset:self.right_ptr_offset + 4] = \
            struct.pack('<L', olefile.NOSTREAM)
        # entry type is at byte 66 of each 128-byte directory slot
        # SID 5 lives in the second directory sector (file sector 39), slot 1;
        # its entry type is at byte 66 of the 128-byte slot
        entry_type_offset = self.sector_size * 40 + 128 + 66
        corrupted[entry_type_offset] = olefile.STGTY_EMPTY
        with olefile.OleFileIO(io.BytesIO(bytes(corrupted))) as ole:
            self.assertEqual(ole._find_orphan_direntries(), [])
            self.assertEqual(
                [r for r in ole.get_stream_ranges() if r.directory_lost], [])


class FileHandleCloseTest(unittest.TestCase):
    """Test file handles are closed correctly."""

    def setUp(self):
        self.non_ole_file = "tests/images/flower.jpg"
        self.ole_file = "tests/images/test-ole-file.doc"

    def leaking_test_function(self):
        """Function that leaks an open OleFileIO."""
        ole = olefile.OleFileIO(self.ole_file)

    @unittest.skip('Cannot predict when __del__ is run, so cannot test that '
                   'it issues a warning')
    # requires python version 3.2 or higher
    def test_warning(self):
        """Test that warning is issued when ole file leaks open fp."""
        with self.assertWarns(olefile.OleFileIONotClosed):
            self.leaking_test_function()

    @unittest.skip('Cannot test attribute fp of OleFileIO instance that '
                   'failed to construct')
    def test_init_fail(self):
        """Test that file handle is closed if open() from __init__ fails."""
        ole = None
        try:
            ole = olefile.OleFileIO(self.non_ole_file)
            self.fail('Should have raised an exception')
        except Exception as exc:
            self.assertEqual(str(exc), 'not an OLE2 structured storage file')
            self.assertTrue(ole.fp.closed)   # ole is still None

    def test_context_manager(self):
        """Test that file handle is closed by context manager."""
        file_handle = None
        with olefile.OleFileIO(self.ole_file) as ole:
            file_handle = ole.fp
            self.assertFalse(file_handle.closed)
        self.assertTrue(file_handle.closed)

    def test_manual(self):
        """Test that simple manual close always closes self-created handle."""
        ole = olefile.OleFileIO(self.ole_file)
        self.assertFalse(ole.fp.closed)
        _ = ole.listdir()
        self.assertFalse(ole.fp.closed)
        ole.close()
        self.assertTrue(ole.fp.closed)

    # TODO: check if this test is still relevant
    # def test_fp_stays_open(self):
    #     """Test that fp is not automatically closed if provided by caller."""
    #     with open(self.ole_file, 'rb') as file_handle:
    #         self.assertFalse(file_handle.closed)
    #         with olefile.OleFileIO(file_handle) as ole:
    #             self.assertFalse(file_handle.closed)
    #             self.assertEqual(file_handle, ole.fp)
    #         # check that handle is still open, although ole is now closed
    #         self.assertFalse(file_handle.closed)
    #
    #         # do something with it
    #         file_handle.seek(0)
    #         self.assertTrue(olefile.isOleFile(file_handle))
    #
    #     # now should be closed
    #     self.assertTrue(file_handle.closed)


if __name__ == '__main__':
    unittest.main()
