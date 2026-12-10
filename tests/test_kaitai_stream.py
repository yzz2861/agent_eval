# ruff: noqa: PT009

from io import BytesIO
from unittest import TestCase

from kaitaistruct import KaitaiStream


class CountingIO(BytesIO):
    def __init__(self, data):
        super().__init__(data)
        self.reads = []
        self.writes = []

    def read(self, size=-1):
        self.reads.append(size)
        return super().read(size)

    def write(self, data):
        self.writes.append(bytes(data))
        return super().write(data)


class KaitaiStreamPeekTest(TestCase):
    @staticmethod
    def _write_be_field_without_preview():
        io = BytesIO(bytes(190 * 1024))
        stream = KaitaiStream(io)
        stream.write_bits_int_be(5, 0b10110)
        stream.write_bits_int_be(3, 0b011)
        stream.write_align_to_byte()
        return io.getvalue()[0]

    def test_peek_does_not_consume_read_bits(self):
        stream = KaitaiStream(BytesIO(bytes([0b10110011, 0b01010101])))

        self.assertEqual(stream.peek_bits_int_be(5), 0b10110)
        self.assertEqual(stream.read_bits_int_be(5), 0b10110)
        self.assertEqual(stream.read_bits_int_be(3), 0b011)

    def test_peek_does_not_commit_or_skip_be_bits(self):
        io = CountingIO(bytes(190 * 1024))
        stream = KaitaiStream(io)

        stream.write_bits_int_be(5, 0b10110)
        before = io.getvalue()

        preview = stream.peek_bits_int_be(8)

        self.assertEqual(preview, 0b10110000)
        self.assertEqual((stream.bits_left, stream.bits), (5, 0b10110))
        self.assertTrue(stream.bits_write_mode)
        self.assertEqual(io.tell(), 0)
        self.assertEqual(io.getvalue(), before)
        self.assertEqual(io.reads, [1])
        self.assertEqual(io.writes, [])

        stream.write_bits_int_be(3, 0b011)
        stream.write_align_to_byte()

        self.assertEqual(io.getvalue()[0], self._write_be_field_without_preview())

    def test_repeated_peek_uses_short_window_and_makes_no_writes(self):
        io = CountingIO(bytes(190 * 1024))
        stream = KaitaiStream(io)
        stream.write_bits_int_be(5, 0b10110)

        for _ in range(20):
            self.assertEqual(stream.peek_bits_int_be(8), 0b10110000)

        self.assertEqual(io.writes, [])
        self.assertEqual(len(io.reads), 20)
        self.assertEqual(sum(io.reads), 20)
        self.assertEqual((stream.bits_left, stream.bits), (5, 0b10110))

    def test_peek_restores_le_write_state(self):
        io = CountingIO(bytes(190 * 1024))
        stream = KaitaiStream(io)

        stream.write_bits_int_le(5, 0b10110)
        preview = stream.peek_bits_int_le(8)

        self.assertEqual(preview, 0b00010110)
        self.assertEqual((stream.bits_left, stream.bits), (5, 0b10110))
        self.assertTrue(stream.bits_write_mode)
        self.assertTrue(stream.bits_le)
        self.assertEqual(io.reads, [1])
        self.assertEqual(io.writes, [])

        stream.write_bits_int_le(3, 0b011)
        stream.write_align_to_byte()

        self.assertEqual(io.getvalue()[0], 0b01110110)
