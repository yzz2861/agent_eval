# Copyright (C) 2017  Borewit
# Copyright (C) 2019-2020  Philipp Wolfer
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.

"""Resource Interchange File Format (RIFF)."""

import struct
from struct import pack

from mutagen._iff import (
    IffChunk,
    IffContainerChunkMixin,
    IffFile,
    InvalidChunk,
    EmptyChunk,
)


RF64_SENTINEL = 0xFFFFFFFF
DS64_CHUNK_ID = u"ds64"


class RiffRF64Record(object):
    """Parsed 64-bit records from an RF64 ds64 chunk."""

    def __init__(self):
        self.riff_size = None
        self.data_size = None
        self.sample_count = None
        self.table_length = 0
        self.chunk_sizes = {}
        self.issues = []
        self.offset = None
        self.data_offset = None
        self.chunk_data_size = None

    def add_issue(self, code, message, **details):
        issue = {"code": code, "message": message}
        issue.update(details)
        self.issues.append(issue)


class RiffChunk(IffChunk):
    """Generic RIFF chunk"""

    @classmethod
    def parse_header(cls, header):
        return struct.unpack('<4sI', header)

    @classmethod
    def get_class(cls, id):
        if id in (u'LIST', u'RIFF'):
            return RiffListChunk
        if id == u'RF64':
            return RiffRF64Root
        else:
            return cls

    def write_new_header(self, id_, size):
        self._fileobj.write(pack('<4sI', id_, size))

    def write_size(self):
        self._fileobj.write(pack('<I', self.data_size))


class RiffListChunk(RiffChunk, IffContainerChunkMixin):
    """A RIFF chunk containing other chunks.
    This is either a 'LIST' or 'RIFF'
    """

    def parse_next_subchunk(self):
        return RiffChunk.parse(self._fileobj, self)

    def __init__(self, fileobj, id, data_size, parent_chunk):
        if id not in (u'RIFF', u'RF64', u'LIST'):
            raise InvalidChunk(
                'Expected RIFF, RF64 or LIST chunk, got %s' % id)

        RiffChunk.__init__(self, fileobj, id, data_size, parent_chunk)
        self.init_container()


class RiffFile(IffFile):
    """Representation of a RIFF file"""

    def __init__(self, fileobj):
        super().__init__(RiffChunk, fileobj)

        if self.root.id not in (u'RIFF', u'RF64'):
            raise InvalidChunk(
                "Root chunk must be a RIFF or RF64 chunk, got %s"
                % self.root.id)

        self.file_type = self.root.name


class RiffRF64Root(RiffListChunk):
    """Root chunk of an RF64/WAVE file using ds64 sizes."""

    DS64_READ_LIMIT = 64 * 1024

    def __init__(self, fileobj, id, data_size, parent_chunk):
        RiffListChunk.__init__(self, fileobj, id, data_size, parent_chunk)
        self.rf64 = RiffRF64Record()
        self._parse_ds64()

    def write_size(self):
        self._fileobj.write(pack('<I', RF64_SENTINEL))

    def parse_next_subchunk(self):
        chunk = RiffChunk.parse(self._fileobj, self)
        self._apply_extended_size(chunk)
        return chunk

    def _parse_ds64(self):
        record = self.rf64
        try:
            ds64 = RiffChunk.parse(self._fileobj, self)
        except (EmptyChunk, InvalidChunk) as exc:
            record.add_issue(
                "rf64_ds64_header_unreadable",
                "RF64 ds64 chunk header is not readable: %s" % exc,
                offset=12)
            return

        record.offset = ds64.offset
        record.data_offset = ds64.data_offset
        record.chunk_data_size = ds64.data_size

        if ds64.id != DS64_CHUNK_ID:
            record.add_issue(
                "rf64_ds64_missing",
                "RF64 root is not followed by a ds64 chunk",
                offset=ds64.offset, chunk_id=ds64.id)
            return

        read_size = min(ds64.data_size, self.DS64_READ_LIMIT)
        data = self._fileobj.read(read_size)
        field_specs = (
            ("riff_size", 0, "riffSize"),
            ("data_size", 8, "dataSize"),
            ("sample_count", 16, "sampleCount"),
        )
        for attribute, field_offset, field_name in field_specs:
            if len(data) >= field_offset + 8:
                setattr(record, attribute,
                        struct.unpack_from('<Q', data, field_offset)[0])
            else:
                record.add_issue(
                    "rf64_ds64_record_truncated",
                    "ds64 %s 64-bit record is missing or truncated"
                    % field_name,
                    field=field_name,
                    offset=ds64.data_offset + field_offset,
                    expected_bytes=field_offset + 8,
                    available_bytes=len(data))

        if len(data) >= 28:
            record.table_length = struct.unpack_from('<I', data, 24)[0]
        else:
            record.add_issue(
                "rf64_ds64_table_length_truncated",
                "ds64 chunk size table length is missing",
                field="tableLength",
                offset=ds64.data_offset + 24,
                expected_bytes=28,
                available_bytes=len(data))

        for index in range(record.table_length):
            entry_offset = 28 + index * 12
            if len(data) < entry_offset + 12:
                record.add_issue(
                    "rf64_ds64_table_entry_truncated",
                    "ds64 table entry %i is truncated" % index,
                    index=index, offset=ds64.data_offset + entry_offset)
                break
            chunk_id = data[entry_offset:entry_offset + 4].decode(
                'ascii', 'replace').rstrip()
            chunk_size = struct.unpack_from('<Q', data, entry_offset + 4)[0]
            record.chunk_sizes[chunk_id] = chunk_size

        if record.riff_size is not None:
            self.data_size = record.riff_size
            self._calculate_size()

    def _apply_extended_size(self, chunk):
        if chunk.data_size != RF64_SENTINEL:
            return

        extended_size = self.rf64.chunk_sizes.get(chunk.id)
        if chunk.id == u'data' and self.rf64.data_size is not None:
            extended_size = self.rf64.data_size
        if extended_size is None or extended_size == RF64_SENTINEL:
            return

        chunk.data_size = extended_size
        chunk._calculate_size()
