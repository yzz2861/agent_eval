# Copyright (C) 2017  Borewit
# Copyright (C) 2019-2020  Philipp Wolfer
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.

"""Microsoft WAVE/RIFF audio file/stream information and tags."""

import sys
import struct

from mutagen import StreamInfo, FileType

from mutagen.id3 import ID3
from mutagen._riff import RiffFile, RF64_SENTINEL
from mutagen._iff import error as _IffError, InvalidChunk
from mutagen.id3._util import ID3NoHeaderError, error as ID3Error
from mutagen._util import (
    convert_error,
    endswith,
    loadfile,
    reraise,
)

__all__ = [
    "WAVE",
    "Open",
    "delete",
    "WaveRangeReport",
    "WaveRangeIssue",
    "audit_wave",
    "inspect_wave",
]


class error(_IffError):
    """WAVE stream parsing errors."""


class _WaveFile(RiffFile):
    """Representation of a RIFF/WAVE file"""

    def __init__(self, fileobj):
        RiffFile.__init__(self, fileobj)

        if self.file_type != u'WAVE':
            raise error("Expected RIFF/WAVE.")

        # Normalize ID3v2-tag-chunk to lowercase
        if u'ID3' in self:
            self[u'ID3'].id = u'id3'


class WaveRangeIssue(dict):
    """A single container, range or metadata consistency problem."""

    def __init__(self, code, message, severity="error", **details):
        super(WaveRangeIssue, self).__init__(
            code=code, message=message, severity=severity, **details)

    @property
    def code(self):
        return self["code"]

    @property
    def message(self):
        return self["message"]

    @property
    def severity(self):
        return self["severity"]

    @property
    def details(self):
        return {
            key: value for key, value in self.items()
            if key not in ("code", "message", "severity")
        }

    def to_dict(self):
        return dict(self)

    def __repr__(self):
        return "<WaveRangeIssue %s>" % self.code


class WaveRangeReport(object):
    """Declared and physically available ranges for a WAVE/RF64 file."""

    def __init__(self):
        self.container = u"RIFF"
        self.file_size = 0
        self.root_offset = 0
        self.root_size = 0
        self.riff_size_known = True
        self.declared_riff_size = None
        self.data_offset = None
        self.data_chunk_size = None
        self.declared_data_size = None
        self.declared_sample_count = None
        self.block_align = 0
        self.sample_rate = 0
        self.bits_per_sample = 0
        self.available_data_bytes = 0
        self.available_frames = 0
        self.declared_frames = 0
        self.audio_start = None
        self.audio_end = None
        self.declared_audio_end = None
        self.missing_ranges = []
        self.issues = []
        self.tag_chunks = []

    @property
    def complete(self):
        return not any(issue.severity == "error" for issue in self.issues)

    @property
    def ok(self):
        return self.complete

    def add_issue(self, code, message, severity="error", **details):
        issue = WaveRangeIssue(code, message, severity, **details)
        self.issues.append(issue)
        return issue

    def add_missing_range(self, name, start, end, **details):
        item = {
            "name": name,
            "start": start,
            "end": end,
            "length": max(0, end - start),
        }
        item.update(details)
        self.missing_ranges.append(item)
        return item

    def as_dict(self):
        return {
            "container": self.container,
            "complete": self.complete,
            "ok": self.ok,
            "file_size": self.file_size,
            "declared_riff_size": self.declared_riff_size,
            "data_offset": self.data_offset,
            "declared_data_size": self.declared_data_size,
            "available_data_bytes": self.available_data_bytes,
            "declared_sample_count": self.declared_sample_count,
            "declared_frames": self.declared_frames,
            "available_frames": self.available_frames,
            "audio_range": [self.audio_start, self.audio_end],
            "declared_audio_range": [
                self.audio_start, self.declared_audio_end],
            "missing_ranges": self.missing_ranges,
            "issues": [issue.to_dict() for issue in self.issues],
            "tag_chunks": self.tag_chunks,
        }

    def __repr__(self):
        return "<WaveRangeReport %s frames=%s/%s issues=%i>" % (
            self.container, self.available_frames, self.declared_frames,
            len(self.issues))


class WaveStreamInfo(StreamInfo):
    """WaveStreamInfo()

    Microsoft WAVE file information.

    Information is parsed from the 'fmt' & 'data'chunk of the RIFF/WAVE file

    Attributes:
        length (`float`): audio length, in seconds
        bitrate (`int`): audio bitrate, in bits per second
        channels (`int`): The number of audio channels
        sample_rate (`int`): audio sample rate, in Hz
        bits_per_sample (`int`): The audio sample size
    """

    length = 0.0
    bitrate = 0
    channels = 0
    sample_rate = 0
    bits_per_sample = 0

    container = u"RIFF"

    SIZE = 16

    @convert_error(IOError, error)
    def __init__(self, fileobj, expected_frames=None, expected_bytes=None):
        """Raises error"""

        wave_file = _WaveFile(fileobj)
        try:
            format_chunk = wave_file[u'fmt']
        except KeyError as e:
            raise error(str(e))

        data = format_chunk.read()
        if len(data) < 16:
            raise InvalidChunk()

        # RIFF: http://soundfile.sapp.org/doc/WaveFormat/
        #  Python struct.unpack:
        #    https://docs.python.org/2/library/struct.html#byte-order-size-and-alignment
        info = struct.unpack('<HHLLHH', data[:self.SIZE])
        self.audio_format, self.channels, self.sample_rate, byte_rate, \
            block_align, self.bits_per_sample = info
        self.bitrate = self.channels * self.bits_per_sample * self.sample_rate

        self.range_report = WaveRangeReport()
        self._number_of_samples = 0
        self._build_range_report(wave_file, fileobj, block_align)

        report = self.range_report
        if expected_frames is not None and report.declared_frames != expected_frames:
            report.add_issue(
                "device_frame_count_conflict",
                "Device log frame count does not match the container declaration",
                expected_frames=expected_frames,
                declared_frames=report.declared_frames)
        if expected_bytes is not None and report.declared_data_size != expected_bytes:
            report.add_issue(
                "device_data_size_conflict",
                "Device log audio byte count does not match the container declaration",
                expected_bytes=expected_bytes,
                declared_data_size=report.declared_data_size)

        if self.sample_rate > 0:
            self.length = self._number_of_samples / self.sample_rate

    def _build_range_report(self, wave_file, fileobj, block_align):
        report = self.range_report
        root = wave_file.root
        record = getattr(root, "rf64", None)

        report.container = root.id if root.id in (u"RIFF", u"RF64") else u"RIFF"
        self.container = report.container
        report.root_offset = root.offset
        report.root_size = root.size
        report.block_align = block_align
        report.sample_rate = self.sample_rate
        report.bits_per_sample = self.bits_per_sample

        if record is not None:
            for issue in record.issues:
                details = {
                    key: value for key, value in issue.items()
                    if key not in ("code", "message")
                }
                report.add_issue(issue["code"], issue["message"], **details)
            if record.riff_size is not None:
                report.declared_riff_size = record.riff_size
            else:
                report.riff_size_known = False
                report.declared_riff_size = root.data_size
        else:
            report.declared_riff_size = root.data_size

        try:
            fileobj.seek(0, 2)
            report.file_size = fileobj.tell()
        except OSError:
            report.file_size = 0

        chunks = root.subchunks()
        for chunk in chunks:
            if chunk.id.lower() != u"id3":
                continue
            report.tag_chunks.append({
                "id": chunk.id,
                "offset": chunk.offset,
                "data_offset": chunk.data_offset,
                "size": chunk.size,
                "data_size": chunk.data_size,
            })
            if report.file_size and chunk.offset + chunk.size > report.file_size:
                report.add_issue(
                    "tag_chunk_truncated",
                    "ID3 chunk extends beyond the available file",
                    offset=chunk.offset, end=chunk.offset + chunk.size)

        try:
            data_chunk = wave_file[u'data']
        except KeyError:
            data_chunk = None
            report.add_issue(
                "data_chunk_missing", "No data chunk found",
                severity="warning")

        if data_chunk is None:
            return

        report.data_offset = data_chunk.data_offset
        report.data_chunk_size = data_chunk.size
        header_data_size = getattr(
            data_chunk, "header_data_size", data_chunk.data_size)

        if (report.container == u"RF64" and record is not None
                and record.data_size is not None):
            report.declared_data_size = record.data_size
            if (header_data_size != RF64_SENTINEL
                    and header_data_size != record.data_size):
                report.add_issue(
                    "rf64_data_size_conflict",
                    "RF64 ds64 dataSize conflicts with the data chunk header",
                    chunk_header_size=header_data_size,
                    ds64_data_size=record.data_size)
        elif header_data_size != RF64_SENTINEL:
            report.declared_data_size = header_data_size

        if report.declared_data_size is not None:
            available = report.file_size - report.data_offset
            report.available_data_bytes = max(
                0, min(report.declared_data_size, available))
        else:
            report.available_data_bytes = max(
                0, report.file_size - report.data_offset)

        if block_align > 0:
            report.available_frames = (
                report.available_data_bytes // block_align)
            self._number_of_samples = report.available_frames

        if record is not None and record.sample_count is not None:
            report.declared_sample_count = record.sample_count
            report.declared_frames = record.sample_count
        elif report.declared_data_size is not None and block_align > 0:
            report.declared_frames = (
                report.declared_data_size // block_align)

        report.audio_start = report.data_offset
        report.audio_end = (
            report.data_offset + report.available_data_bytes)
        if report.declared_data_size is not None:
            report.declared_audio_end = (
                report.data_offset + report.declared_data_size)
            missing_bytes = (
                report.declared_data_size - report.available_data_bytes)
            if missing_bytes > 0:
                start = report.data_offset + report.available_data_bytes
                end = report.declared_audio_end
                report.add_missing_range(
                    "data-audio", start, end,
                    available_bytes=report.available_data_bytes,
                    declared_bytes=report.declared_data_size)
                report.add_issue(
                    "audio_data_truncated",
                    "Audio data ends before its declared range",
                    start=start, end=end, length=missing_bytes)
            if block_align > 0:
                partial_bytes = report.available_data_bytes % block_align
                if partial_bytes:
                    report.add_issue(
                        "audio_partial_frame",
                        "The final PCM block is incomplete",
                        severity="warning",
                        offset=report.audio_end,
                        partial_bytes=partial_bytes,
                        block_align=block_align)

        if report.riff_size_known and report.declared_riff_size is not None:
            root_payload_end = root.data_offset + report.declared_riff_size
            if report.file_size and report.file_size < root_payload_end:
                missing = root_payload_end - report.file_size
                report.add_missing_range(
                    "riff-container", report.file_size, root_payload_end,
                    length=missing)
                report.add_issue(
                    "riff_range_truncated",
                    "The RIFF/RF64 container range is truncated",
                    start=report.file_size, end=root_payload_end,
                    length=missing)
            root_span_end = root.offset + root.size
            if report.file_size and report.file_size > root_span_end:
                report.add_issue(
                    "riff_trailing_bytes",
                    "Bytes exist after the declared container end",
                    severity="warning",
                    trailing_start=root_span_end,
                    trailing_length=report.file_size - root_span_end)

        if chunks:
            last_chunk = chunks[-1]
            required_riff_size = (
                last_chunk.offset + last_chunk.size - root.data_offset)
            if (report.riff_size_known
                    and report.declared_riff_size != required_riff_size):
                report.add_issue(
                    "riff_size_conflict",
                    "Declared container size does not match chunk spans",
                    declared_riff_size=report.declared_riff_size,
                    chunk_span_riff_size=required_riff_size,
                    last_chunk=last_chunk.id)

        if (report.container == u"RF64" and record is not None
                and record.sample_count is not None and block_align > 0
                and report.declared_data_size is not None):
            frames_from_data = report.declared_data_size // block_align
            if record.sample_count != frames_from_data:
                report.add_issue(
                    "rf64_sample_count_conflict",
                    "ds64 sampleCount conflicts with dataSize and block alignment",
                    declared_sample_count=record.sample_count,
                    frames_from_data_size=frames_from_data)

    def pprint(self):
        return u"%d channel %s @ %d bps, %s Hz, %.2f seconds" % (
            self.channels, self.container, self.bitrate,
            self.sample_rate, self.length)


class _WaveID3(ID3):
    """A Wave file with ID3v2 tags"""

    def _pre_load_header(self, fileobj):
        try:
            fileobj.seek(_WaveFile(fileobj)[u'id3'].data_offset)
        except (InvalidChunk, KeyError):
            raise ID3NoHeaderError("No ID3 chunk")

    @convert_error(IOError, error)
    @loadfile(writable=True)
    def save(self, filething, v1=1, v2_version=4, v23_sep='/', padding=None):
        """Save ID3v2 data to the Wave/RIFF file"""

        fileobj = filething.fileobj
        wave_file = _WaveFile(fileobj)

        if u'id3' not in wave_file:
            wave_file.insert_chunk(u'id3')

        chunk = wave_file[u'id3']

        try:
            data = self._prepare_data(
                fileobj, chunk.data_offset, chunk.data_size, v2_version,
                v23_sep, padding)
        except ID3Error as e:
            reraise(error, e, sys.exc_info()[2])

        chunk.resize(len(data))
        chunk.write(data)

    def delete(self, filething):
        """Completely removes the ID3 chunk from the RIFF/WAVE file"""

        delete(filething)
        self.clear()


@convert_error(IOError, error)
@loadfile(method=False, writable=True)
def delete(filething):
    """Completely removes the ID3 chunk from the RIFF/WAVE file"""

    try:
        _WaveFile(filething.fileobj).delete_chunk(u'id3')
    except KeyError:
        pass


class WAVE(FileType):
    """WAVE(filething)

    A Waveform Audio File Format
    (WAVE, or more commonly known as WAV due to its filename extension)

    Arguments:
        filething (filething)

    Attributes:
        tags (`mutagen.id3.ID3`)
        info (`WaveStreamInfo`)
    """

    _mimes = ["audio/wav", "audio/wave"]

    @staticmethod
    def score(filename, fileobj, header):
        filename = filename.lower()

        riff_wave = header.startswith(b"RIFF") and header[8:12] == b"WAVE"
        rf64_wave = (
            header.startswith(b"RF64") and header[8:12] == b"WAVE")
        wave_container = riff_wave or rf64_wave
        return (
            2 * wave_container
            + endswith(filename, b".wav")
            + endswith(filename, b".wave")
            + endswith(filename, b".rf64"))

    def add_tags(self):
        """Add an empty ID3 tag to the file."""
        if self.tags is None:
            self.tags = _WaveID3()
        else:
            raise error("an ID3 tag already exists")

    @convert_error(IOError, error)
    @loadfile()
    def load(self, filething, **kwargs):
        """Load stream and tag information from a file."""

        fileobj = filething.fileobj
        expected_frames = kwargs.pop("expected_frames", None)
        expected_bytes = kwargs.pop("expected_bytes", None)
        self.info = WaveStreamInfo(
            fileobj,
            expected_frames=expected_frames,
            expected_bytes=expected_bytes)
        fileobj.seek(0, 0)

        kwargs.setdefault("load_v1", False)
        try:
            self.tags = _WaveID3(fileobj, **kwargs)
        except ID3NoHeaderError:
            self.tags = None
        except ID3Error as e:
            raise error(e)
        else:
            self.tags.filename = self.filename


Open = WAVE


def audit_wave(filething, expected_frames=None, expected_bytes=None):
    """Open a RIFF/WAVE or RF64/WAVE file and return its range report.

    The report describes the container declaration, the frames and audio
    bytes that are physically available, existing ID3 chunks and every
    inconsistent or truncated range.
    """

    wave_file = WAVE(filething)
    report = wave_file.info.range_report

    if (expected_frames is not None
            and report.declared_frames != expected_frames):
        report.add_issue(
            "device_frame_count_conflict",
            "Device log frame count does not match the container declaration",
            expected_frames=expected_frames,
            declared_frames=report.declared_frames)
    if (expected_bytes is not None
            and report.declared_data_size != expected_bytes):
        report.add_issue(
            "device_data_size_conflict",
            "Device log audio byte count does not match the container declaration",
            expected_bytes=expected_bytes,
            declared_data_size=report.declared_data_size)

    return report


inspect_wave = audit_wave
