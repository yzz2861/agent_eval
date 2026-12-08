import io
import os
import unittest

from elftools.common.exceptions import (
    ELFDebugLinkIncompleteError,
    ELFDebugLinkMismatchError,
)
from elftools.elf.debuglink import DebugLinkStatus, verify_debug_link
from elftools.elf.elffile import ELFFile


FIXTURES = os.path.join('test', 'testfiles_for_unittests')


class TestDebugLinkStates(unittest.TestCase):
    def setUp(self):
        with open(os.path.join(FIXTURES, 'debuglink.debug'), 'rb') as f:
            self.good = f.read()
        with open(os.path.join(FIXTURES, 'debug_info.so.elf'), 'rb') as f:
            self.other = f.read()

    def _elf(self, data):
        def loader(name):
            self.assertEqual(name, 'debuglink.debug')
            return io.BytesIO(data)
        stream = open(os.path.join(FIXTURES, 'debuglink'), 'rb')  # noqa: SIM115
        self.addCleanup(stream.close)
        return ELFFile(stream, stream_loader=loader)

    def test_partial_companion_is_incomplete(self):
        elf = self._elf(self.good[:900])
        with self.assertRaises(ELFDebugLinkIncompleteError) as ctx:
            elf.get_dwarf_info()
        self.assertEqual(ctx.exception.status, 'incomplete')
        self.assertTrue(ctx.exception.is_incomplete)
        self.assertFalse(ctx.exception.is_mismatch)

    def test_complete_wrong_companion_is_mismatch(self):
        elf = self._elf(self.other)
        with self.assertRaises(ELFDebugLinkMismatchError) as ctx:
            elf.get_dwarf_info()
        self.assertEqual(ctx.exception.status, 'mismatch')
        self.assertFalse(ctx.exception.is_incomplete)
        self.assertTrue(ctx.exception.is_mismatch)

    def test_local_symbols_survive_link_failure_and_retry(self):
        elf = self._elf(self.good[:900])
        with self.assertRaises(ELFDebugLinkIncompleteError):
            elf.get_dwarf_info()

        symbols = elf.get_section_by_name('.dynsym')
        self.assertIsNotNone(symbols)
        self.assertGreater(symbols.num_symbols(), 0)

        elf.stream_loader = lambda name: io.BytesIO(self.good)
        dwarf = elf.get_dwarf_info()
        self.assertEqual(len(list(dwarf.iter_CUs())), 1)

    def test_verification_consumes_source_once(self):
        class CountingStream(io.BytesIO):
            def __init__(self, data):
                super().__init__(data)
                self.bytes_read = 0

            def read(self, size=-1):
                data = super().read(size)
                self.bytes_read += len(data)
                return data

        source = CountingStream(self.good)
        result = verify_debug_link(source, 0x29b7c5f1)
        self.assertEqual(result.status, DebugLinkStatus.MATCH)
        self.assertEqual(source.bytes_read, len(self.good))


if __name__ == '__main__':
    unittest.main()
