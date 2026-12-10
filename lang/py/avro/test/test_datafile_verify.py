#!/usr/bin/env python3

##
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
# https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Block-level verification of Avro object container files.

A container file whose block length was written incorrectly (e.g. by a
power cut) still reads fine sequentially, because decoding is driven by the
item count. DataFileReader.verify_blocks() points out exactly which block's
declared byte range does not match its decoded content, and
DataFileReader.read_block_at() reads later, known-good blocks independently
via the offsets reported by the verification pass.
"""

import contextlib
import io
import os
import tempfile
import tracemalloc
import unittest

import avro.codecs
import avro.datafile
import avro.io
import avro.schema

STRING_SCHEMA = avro.schema.parse('"string"')


@contextlib.contextmanager
def writer(path, schema=None, codec=avro.datafile.NULL_CODEC, mode="wb"):
    with avro.datafile.DataFileWriter(open(path, mode), avro.io.DatumWriter(), schema, codec) as dfw:
        yield dfw


@contextlib.contextmanager
def reader(path, mode="rb"):
    with avro.datafile.DataFileReader(open(path, mode), avro.io.DatumReader()) as dfr:
        yield dfr


def encode_items(schema, items):
    buffer = io.BytesIO()
    encoder = avro.io.BinaryEncoder(buffer)
    datum_writer = avro.io.DatumWriter(schema)
    for item in items:
        datum_writer.write(item, encoder)
    return buffer.getvalue()


class TestDataFileVerify(unittest.TestCase):
    files = None

    def setUp(self):
        """Initialize tempfiles collection."""
        self.files = []

    def tempfile(self):
        """Generate a tempfile and register it for cleanup."""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".avro") as f:
            pass
        self.files.append(f.name)
        return f.name

    def tearDown(self):
        """Clean up temporary files."""
        for f in self.files:
            os.unlink(f)

    def write_inventory_file(self, path, first_block=("north", "south"), second_block=("east", "west")):
        """Write the two-block inventory file; return the first block's header offset."""
        with writer(path, STRING_SCHEMA) as dfw:
            for item in first_block:
                dfw.append(item)
            dfw.sync()
            for item in second_block:
                dfw.append(item)
        with reader(path) as dfr:
            return dfr.reader.tell()

    def shorten_first_block_length(self, path, blocks_start):
        """Rewrite the first block's declared length to a shorter value, as a
        power cut mid-flush could leave behind. Both the real length (12) and
        the shortened one (5) fit in a single varint byte, so no other offset
        moves."""
        with open(path, "rb") as f:
            data = bytearray(f.read())
        self.assertEqual(data[blocks_start], 4)  # count = 2 -> zig-zag 4
        self.assertEqual(data[blocks_start + 1], 24)  # length = 12 -> zig-zag 24
        data[blocks_start + 1] = 10  # length = 5 -> zig-zag 10
        with open(path, "wb") as f:
            f.write(data)

    def test_clean_file_verifies_ok(self):
        """A healthy file: every block's declared length is exactly consumed."""
        path = self.tempfile()
        blocks_start = self.write_inventory_file(path)
        with reader(path) as dfr:
            results = list(dfr.verify_blocks())
            self.assertEqual(len(results), 2)
            first, second = results
            self.assertEqual(first.status, avro.datafile.BlockStatus.OK)
            self.assertEqual(first.index, 0)
            self.assertEqual(first.header_offset, blocks_start)
            self.assertEqual(first.declared_length, 12)
            self.assertEqual(first.consumed_length, 12)
            self.assertEqual(first.item_count, 2)
            self.assertEqual(first.items_verified, 2)
            self.assertEqual(first.byte_range, (first.data_offset, first.data_offset + 12))
            self.assertEqual(second.status, avro.datafile.BlockStatus.OK)
            self.assertEqual(second.index, 1)
            # The offsets chain: block two starts right after block one's data
            # and its sync marker, and the file ends after block two's sync.
            self.assertEqual(first.next_block_offset, second.header_offset)
            self.assertEqual(second.header_offset, first.data_offset + 12 + avro.datafile.SYNC_SIZE)
            self.assertEqual(second.next_block_offset, dfr.file_length)

    def test_short_block_length_is_identified(self):
        """The power-cut file still reads 'north', 'south', ... sequentially,
        but verification points out the first block's byte range mismatch."""
        path = self.tempfile()
        blocks_start = self.write_inventory_file(path)
        self.shorten_first_block_length(path, blocks_start)

        # Sequential reading is count-driven, so both files read the same.
        with reader(path) as dfr:
            self.assertEqual(list(dfr), ["north", "south", "east", "west"])

        with reader(path) as dfr:
            results = list(dfr.verify_blocks())
            self.assertEqual(len(results), 2)
            first, second = results
            # The first block's declared byte range does not match its decode.
            self.assertEqual(first.status, avro.datafile.BlockStatus.LENGTH_MISMATCH)
            self.assertEqual(first.index, 0)
            self.assertEqual(first.header_offset, blocks_start)
            self.assertEqual(first.declared_length, 5)
            self.assertEqual(first.consumed_length, 12)
            self.assertEqual(first.byte_range, (first.data_offset, first.data_offset + 5))
            self.assertEqual(first.items_verified, 2)
            # The sync marker is still found after the decoded content, so the
            # following good block is located and verifies cleanly.
            self.assertEqual(first.next_block_offset, second.header_offset)
            self.assertEqual(second.status, avro.datafile.BlockStatus.OK)
            self.assertEqual(second.consumed_length, second.declared_length)

            # The later good block reads independently via the known offsets.
            self.assertEqual(dfr.read_block_at(first.next_block_offset), ["east", "west"])
            self.assertEqual(dfr.read_block_at(second.header_offset), ["east", "west"])
            # And the corrupt block's content is still readable on its own.
            self.assertEqual(dfr.read_block_at(first.header_offset), ["north", "south"])

    def test_truncated_last_item(self):
        """A final item that ends early is reported as truncated."""
        path = self.tempfile()
        with writer(path, STRING_SCHEMA) as dfw:
            dfw.flush()  # header only
            data = encode_items(STRING_SCHEMA, ["north", "south"])
            data += b"\x0aso"  # a third string of declared size 5, cut after 2 bytes
            dfw.encoder.write_long(3)
            dfw.encoder.write_long(len(data) + 3)  # declared size covers the missing bytes
            dfw.writer.write(data)
            # no sync marker: the file was cut before it was written
        with reader(path) as dfr:
            results = list(dfr.verify_blocks())
            self.assertEqual(len(results), 1)
            (result,) = results
            self.assertEqual(result.status, avro.datafile.BlockStatus.TRUNCATED)
            self.assertEqual(result.item_count, 3)
            self.assertEqual(result.items_verified, 2)
            self.assertIsNone(result.next_block_offset)

    def test_zero_byte_type_verifies_ok(self):
        """Zero-byte types (null): any item count consumes zero bytes exactly."""
        path = self.tempfile()
        with writer(path, avro.schema.parse('"null"')) as dfw:
            for _ in range(3):
                dfw.append(None)
        with reader(path) as dfr:
            results = list(dfr.verify_blocks(sample_items=2))
            self.assertEqual(len(results), 1)
            (result,) = results
            self.assertEqual(result.status, avro.datafile.BlockStatus.OK)
            self.assertEqual(result.declared_length, 0)
            self.assertEqual(result.consumed_length, 0)
            self.assertEqual(result.item_count, 3)
            self.assertEqual(result.items_verified, 3)
            self.assertEqual(result.byte_range, (result.data_offset, result.data_offset))
            self.assertEqual(result.samples, (None, None))
            self.assertEqual(dfr.read_block_at(result.header_offset), [None, None, None])

    def test_empty_and_header_only_files(self):
        """A header-only file has no blocks; a zero-item block verifies OK."""
        path = self.tempfile()
        with writer(path, STRING_SCHEMA) as dfw:
            dfw.flush()
        with reader(path) as dfr:
            self.assertEqual(list(dfr.verify_blocks()), [])

        path = self.tempfile()
        with writer(path, STRING_SCHEMA) as dfw:
            dfw.flush()
            dfw.encoder.write_long(0)
            dfw.encoder.write_long(0)
            dfw.writer.write(dfw.sync_marker)
        with reader(path) as dfr:
            results = list(dfr.verify_blocks())
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].status, avro.datafile.BlockStatus.OK)
            self.assertEqual(results[0].item_count, 0)
            self.assertEqual(results[0].items_verified, 0)

    def test_samples_are_decoded_in_order(self):
        """The first 64 items of a block are sampled in order."""
        path = self.tempfile()
        items = [f"item-{i:06d}" for i in range(100)]
        with writer(path, STRING_SCHEMA) as dfw:
            dfw.flush()
            data = encode_items(STRING_SCHEMA, items)
            dfw.encoder.write_long(len(items))
            dfw.encoder.write_long(len(data))
            dfw.writer.write(data)
            dfw.writer.write(dfw.sync_marker)
        with reader(path) as dfr:
            (result,) = list(dfr.verify_blocks(sample_items=64))
            self.assertEqual(result.status, avro.datafile.BlockStatus.OK)
            self.assertEqual(result.samples, tuple(items[:64]))
            self.assertEqual(result.items_verified, 100)
            # Sampling a block independently at a known offset agrees.
            self.assertEqual(dfr.read_block_at(result.header_offset, limit=64), items[:64])

    def test_large_uncompressed_block_verifies_with_bounded_memory(self):
        """An 8 MiB uncompressed block verifies without copying it to the heap,
        and its byte ranges can be re-checked after the full pass."""
        path = self.tempfile()
        item = "x" * 100
        count = (8 * 1024 * 1024) // len(item)  # ~8 MiB of string payloads
        with writer(path, STRING_SCHEMA) as dfw:
            dfw.flush()
            data = encode_items(STRING_SCHEMA, [item] * count)
            self.assertGreaterEqual(len(data), 8 * 1024 * 1024)
            dfw.encoder.write_long(count)
            dfw.encoder.write_long(len(data))
            dfw.writer.write(data)
            dfw.writer.write(dfw.sync_marker)

        with reader(path) as dfr:
            results = dfr.verify_blocks(sample_items=64)
            tracemalloc.start()
            first = next(results)
            _, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            # Verifying the first result never copied the 8 MiB block onto the
            # Python heap.
            self.assertLess(peak, 1024 * 1024)
            self.assertEqual(first.status, avro.datafile.BlockStatus.OK)
            self.assertEqual(first.item_count, count)
            self.assertEqual(first.items_verified, count)
            self.assertEqual(first.consumed_length, first.declared_length)
            self.assertEqual(len(first.samples), 64)
            self.assertEqual(first.samples, (item,) * 64)

            # The full check finishes at end of file and the reported byte
            # ranges can be re-verified independently and deterministically.
            self.assertEqual(list(results), [])
            self.assertEqual(first.next_block_offset, dfr.file_length)
            self.assertEqual(first.byte_range, (first.data_offset, first.data_offset + first.declared_length))
            (again,) = list(dfr.verify_blocks(sample_items=64))
            self.assertEqual(again.byte_range, first.byte_range)
            self.assertEqual(again.consumed_length, first.consumed_length)
            self.assertEqual(dfr.read_block_at(first.header_offset, limit=64), [item] * 64)

    def test_compressed_blocks_verify_ok(self):
        """Compressed blocks verify against their decompressed content."""
        for codec in ("deflate", "bzip2", "snappy", "zstandard"):
            if codec not in avro.codecs.KNOWN_CODECS:
                continue
            path = self.tempfile()
            with writer(path, STRING_SCHEMA, codec) as dfw:
                for item in ("north", "south"):
                    dfw.append(item)
            with reader(path) as dfr:
                (result,) = list(dfr.verify_blocks(sample_items=2))
                self.assertEqual(result.status, avro.datafile.BlockStatus.OK)
                self.assertEqual(result.consumed_length, 12)
                self.assertEqual(result.samples, ("north", "south"))
                self.assertEqual(dfr.read_block_at(result.header_offset), ["north", "south"])


if __name__ == "__main__":
    unittest.main()
