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

import contextlib
import itertools
import io
import os
import tempfile
import unittest

import avro.codecs
import avro.datafile
import avro.io
import avro.schema

CODECS_TO_VALIDATE = avro.codecs.KNOWN_CODECS.keys()
TEST_PAIRS = tuple(
    (avro.schema.parse(schema), datum)
    for schema, datum in (
        ('"null"', None),
        ('"boolean"', True),
        ('"string"', "adsfasdf09809dsf-=adsf"),
        ('"bytes"', b"12345abcd"),
        ('"int"', 1234),
        ('"long"', 1234),
        ('"float"', 1234.0),
        ('"double"', 1234.0),
        ('{"type": "fixed", "name": "Test", "size": 1}', b"B"),
        ('{"type": "enum", "name": "Test", "symbols": ["A", "B"]}', "B"),
        ('{"type": "array", "items": "long"}', [1, 3, 2]),
        ('{"type": "map", "values": "long"}', {"a": 1, "b": 3, "c": 2}),
        ('["string", "null", "long"]', None),
        (
            """\
   {"type": "record",
    "name": "Test",
    "fields": [{"name": "f", "type": "long"}]}
   """,
            {"f": 5},
        ),
        (
            """\
   {"type": "record",
    "name": "Lisp",
    "fields": [{"name": "value",
                "type": ["null", "string",
                         {"type": "record",
                          "name": "Cons",
                          "fields": [{"name": "car", "type": "Lisp"},
                                     {"name": "cdr", "type": "Lisp"}]}]}]}
   """,
            {"value": {"car": {"value": "head"}, "cdr": {"value": None}}},
        ),
    )
)


FAILURE_SCHEMA = avro.schema.parse(
    """
    {
      "type": "record",
      "name": "FailureBatch",
      "fields": [
        {"name": "id", "type": "long"},
        {
          "name": "payload",
          "type": {
            "type": "record",
            "name": "FailurePayload",
            "fields": [
              {"name": "prefix", "type": "string"},
              {"name": "bad", "type": "string"}
            ]
          }
        }
      ]
    }
    """
)


class _DirectWriteDatumWriter(avro.io.DatumWriter):
    """Encode directly so a failure can be injected after partial encoding."""

    def write(self, datum: object, encoder: avro.io.BinaryEncoder) -> None:
        self.write_data(self.writers_schema, datum, encoder)


class _UnreadablePayload(dict):
    def get(self, key: str, default: object = None) -> object:
        if key == "bad":
            raise OSError("local value is unreadable")
        return super().get(key, default)


class _FlakyPayload(dict):
    bad_accesses = 0

    def get(self, key: str, default: object = None) -> object:
        if key == "bad":
            self.bad_accesses += 1
            if self.bad_accesses == 1:
                raise OSError("local value is temporarily unreadable")
            return self["bad"]
        return super().get(key, default)


class _BlockBufferSpy(io.BytesIO):
    def __init__(self, initial: bytes = b"") -> None:
        super().__init__(initial)
        self.getvalue_count = 0
        self.bytes_written = 0
        self.truncate_sizes: list[int | None] = []

    def write(self, data: bytes | bytearray) -> int:
        self.bytes_written += len(data)
        return super().write(data)

    def getvalue(self) -> bytes:
        self.getvalue_count += 1
        return super().getvalue()

    def truncate(self, size: int | None = None) -> int:
        self.truncate_sizes.append(self.tell() if size is None else size)
        return super().truncate(size)


@contextlib.contextmanager
def writer(path, schema=None, codec=avro.datafile.NULL_CODEC, mode="wb"):
    with avro.datafile.DataFileWriter(open(path, mode), avro.io.DatumWriter(), schema, codec) as dfw:
        yield dfw


@contextlib.contextmanager
def reader(path, mode="rb"):
    with avro.datafile.DataFileReader(open(path, mode), avro.io.DatumReader()) as dfr:
        yield dfr


class TestDataFile(unittest.TestCase):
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

    def test_append(self):
        """A datafile can be written to, appended to, and read from."""
        for codec in CODECS_TO_VALIDATE:
            for schema, datum in TEST_PAIRS:
                # write data in binary to file once
                path = self.tempfile()
                with writer(path, schema, codec) as dfw:
                    dfw.append(datum)

                # open file, write, and close nine times
                for _ in range(9):
                    with writer(path, mode="ab+") as dfw:
                        dfw.append(datum)

                # read data in binary from file
                with reader(path) as dfr:
                    data = list(itertools.islice(dfr, 10))
                    self.assertRaises(StopIteration, next, dfr)
                self.assertEqual(len(data), 10)
                self.assertEqual(data, [datum] * 10)

    def test_round_trip(self):
        """A datafile can be written to and read from."""
        for codec in CODECS_TO_VALIDATE:
            for schema, datum in TEST_PAIRS:
                # write data in binary to file 10 times
                path = self.tempfile()
                with writer(path, schema, codec) as dfw:
                    for _ in range(10):
                        dfw.append(datum)

                # read data in binary from file
                with reader(path) as dfr:
                    data = list(itertools.islice(dfr, 10))
                    self.assertRaises(StopIteration, next, dfr)
                self.assertEqual(len(data), 10)
                self.assertEqual(data, [datum] * 10)

    def test_context_manager(self):
        """A datafile closes its buffer object when it exits a with block."""
        path = self.tempfile()
        for schema, _ in TEST_PAIRS:
            with writer(path, schema) as dfw:
                self.assertFalse(dfw.writer.closed)
            self.assertTrue(dfw.writer.closed)

            with reader(path) as dfr:
                self.assertFalse(dfr.reader.closed)
            self.assertTrue(dfr.reader.closed)

    def test_metadata(self):
        """Metadata can be written to a datafile, and read from it later."""
        path = self.tempfile()
        for schema, _ in TEST_PAIRS:
            with writer(path, schema) as dfw:
                dfw.set_meta("test.string", b"foo")
                dfw.set_meta("test.number", b"1")
            with reader(path) as dfr:
                self.assertEqual(b"foo", dfr.get_meta("test.string"))
                self.assertEqual(b"1", dfr.get_meta("test.number"))

    def test_empty_datafile(self):
        """A reader should not fail to read a file consisting of a single empty block."""
        path = self.tempfile()
        for schema, _ in TEST_PAIRS:
            with writer(path, schema) as dfw:
                dfw.flush()
                # Write an empty block
                dfw.encoder.write_long(0)
                dfw.encoder.write_long(0)
                dfw.writer.write(dfw.sync_marker)

            with reader(path) as dfr:
                self.assertRaises(StopIteration, next, dfr)

    def test_failed_nested_record_is_rolled_back_before_next_record(self):
        """A partially encoded record leaves no bytes or count in the block."""
        path = self.tempfile()
        good_record = {"id": 2, "payload": {"prefix": "ok", "bad": "good"}}

        with avro.datafile.DataFileWriter(open(path, "wb"), _DirectWriteDatumWriter(), FAILURE_SCHEMA) as dfw:
            failed_record = {"id": 1, "payload": _UnreadablePayload(prefix="abc")}
            with self.assertRaises(OSError):
                dfw.append(failed_record)

            self.assertEqual(dfw.block_count, 0)
            self.assertEqual(dfw.buffer_writer.tell(), 0)
            self.assertEqual(dfw.buffer_writer.getvalue(), b"")

            dfw.append(good_record)
            sync_position = dfw.sync()
            self.assertEqual(dfw.block_count, 0)

        with reader(path) as dfr:
            records = list(dfr)

        self.assertEqual(records, [good_record])
        self.assertEqual(sync_position, os.path.getsize(path))

    def test_retrying_a_failed_record_writes_it_exactly_once(self):
        """A rolled-back record can be retried without duplicating its bytes."""
        path = self.tempfile()
        payload = _FlakyPayload(prefix="before", bad="recovered")
        record = {"id": 7, "payload": payload}
        expected = {"id": 7, "payload": {"prefix": "before", "bad": "recovered"}}

        with avro.datafile.DataFileWriter(open(path, "wb"), _DirectWriteDatumWriter(), FAILURE_SCHEMA) as dfw:
            with self.assertRaises(OSError):
                dfw.append(record)

            self.assertEqual(payload.bad_accesses, 1)
            self.assertEqual(dfw.block_count, 0)
            dfw.append(record)
            self.assertEqual(payload.bad_accesses, 2)
            dfw.sync()

        with reader(path) as dfr:
            records = list(dfr)

        self.assertEqual(records, [expected])

    def test_repeated_failures_on_large_block_match_healthy_output(self):
        """Failed records roll back at their checkpoint without copying the block."""
        control_path = self.tempfile()
        failure_path = self.tempfile()
        prefix_records = [{"id": record_id, "payload": {"prefix": "p" * 128, "bad": "b" * 128}} for record_id in range(64)]
        final_record = {"id": 64, "payload": {"prefix": "final", "bad": "ok"}}
        expected_records = prefix_records + [final_record]

        with avro.datafile.DataFileWriter(open(control_path, "wb"), _DirectWriteDatumWriter(), FAILURE_SCHEMA) as dfw:
            for record in expected_records:
                dfw.append(record)
            control_sync_position = dfw.sync()

        with avro.datafile.DataFileWriter(open(failure_path, "wb"), _DirectWriteDatumWriter(), FAILURE_SCHEMA) as dfw:
            for record in prefix_records:
                dfw.append(record)

            prefix_size = dfw.buffer_writer.tell()
            prefix_count = dfw.block_count
            block_buffer = _BlockBufferSpy(dfw.buffer_writer.getvalue())
            block_buffer.seek(prefix_size)
            dfw._buffer_writer = block_buffer
            dfw._buffer_encoder = avro.io.BinaryEncoder(block_buffer)

            for failure_index in range(100):
                failed_record = {
                    "id": 1000 + failure_index,
                    "payload": _UnreadablePayload(prefix="x" * 32),
                }
                with self.assertRaises(OSError):
                    dfw.append(failed_record)

            self.assertGreaterEqual(prefix_size, 16 * 1024)
            self.assertEqual(dfw.block_count, prefix_count)
            self.assertEqual(block_buffer.tell(), prefix_size)
            self.assertEqual(block_buffer.getvalue_count, 0)
            self.assertEqual(block_buffer.truncate_sizes, [prefix_size] * 100)
            self.assertEqual(block_buffer.bytes_written, 100 * 35)

            dfw.append(final_record)
            failure_sync_position = dfw.sync()

        with reader(control_path) as dfr:
            control_records = list(dfr)
        with reader(failure_path) as dfr:
            failure_records = list(dfr)

        self.assertEqual(control_records, expected_records)
        self.assertEqual(failure_records, expected_records)
        self.assertEqual(control_sync_position, failure_sync_position)
        self.assertEqual(os.path.getsize(control_path), os.path.getsize(failure_path))
