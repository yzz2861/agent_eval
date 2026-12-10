import os
from io import BytesIO
from struct import pack

import pytest

import mutagen
from mutagen.id3 import TIT2, ID3
from mutagen.wave import WAVE, audit_wave


SENTINEL = 0xFFFFFFFF
KI_BYTES = 1024
MI_BYTES = 1024 * KI_BYTES
GI_BYTES = 1024 * MI_BYTES
MAX_READ_BYTES = 64 * KI_BYTES


def riff_chunk(chunk_id, payload):
    padding = b"\0" if len(payload) % 2 else b""
    return chunk_id + pack("<I", len(payload)) + payload + padding


def format_chunk(channels=1, sample_rate=8000, bits_per_sample=16):
    block_align = channels * bits_per_sample // 8
    byte_rate = sample_rate * block_align
    return riff_chunk(
        b"fmt ",
        pack("<HHIIHH", 1, channels, sample_rate, byte_rate,
             block_align, bits_per_sample))


def make_id3(title="A", padding_size=64):
    tags = ID3()
    tags.add(TIT2(encoding=0, text=title))
    stream = BytesIO()
    tags.save(stream, v1=0, padding=lambda info: padding_size)
    return stream.getvalue()


class CountingFile:
    def __init__(self, path):
        self._file = open(path, "rb+")
        self.name = os.fspath(path)
        self.read_events = []
        self.write_events = []
        self.max_requested_read = 0

    def read(self, size=-1):
        position = self._file.tell()
        if size is None or size < 0:
            data = self._file.read()
            requested = len(data)
        else:
            data = self._file.read(size)
            requested = size
        self.read_events.append((position, len(data), requested))
        self.max_requested_read = max(self.max_requested_read, requested)
        return data

    def write(self, data):
        position = self._file.tell()
        written = self._file.write(data)
        self.write_events.append((position, len(data)))
        return written

    def seek(self, offset, whence=0):
        return self._file.seek(offset, whence)

    def tell(self):
        return self._file.tell()

    def flush(self):
        self._file.flush()

    def close(self):
        self._file.close()


def overlapping_bytes(events, start, end):
    return sum(
        length for position, length, *_ in events
        if position < end and position + length > start)


def build_riff(path, audio_size=640, tag_payload=b""):
    tag_chunk = riff_chunk(b"id3 ", tag_payload) if tag_payload else b""
    fmt = format_chunk()
    data_chunk = riff_chunk(b"data", b"\0" * audio_size)
    body = b"WAVE" + tag_chunk + fmt + data_chunk
    path.write_bytes(b"RIFF" + pack("<I", len(body)) + body)

    cursor = 12 + len(tag_chunk) + len(fmt)
    return {
        "data_offset": cursor + 8,
        "audio_size": audio_size,
        "file_size": 8 + len(body),
    }


def build_rf64(path, audio_size, tag_payload=b"", sample_count=None,
               riff_size=None):
    tag_chunk = riff_chunk(b"id3 ", tag_payload) if tag_payload else b""
    fmt = format_chunk()
    data_header = b"data" + pack("<I", SENTINEL)
    if sample_count is None:
        sample_count = audio_size // 2

    placeholder_ds64 = riff_chunk(
        b"ds64", pack("<QQQI", 0, audio_size, sample_count, 0))
    prefix_length = (
        8 + 4 + len(placeholder_ds64) + len(tag_chunk) + len(fmt)
        + len(data_header))
    file_size = prefix_length + audio_size
    declared_riff_size = (
        file_size - 8 if riff_size is None else riff_size)
    ds64 = riff_chunk(
        b"ds64",
        pack("<QQQI", declared_riff_size, audio_size, sample_count, 0))
    assert len(ds64) == len(placeholder_ds64)

    prefix = (
        b"RF64" + pack("<I", SENTINEL) + b"WAVE" + ds64
        + tag_chunk + fmt + data_header)
    with open(path, "wb") as fileobj:
        fileobj.write(prefix)
        if audio_size >= MI_BYTES:
            fileobj.truncate(len(prefix) + audio_size)
        else:
            fileobj.write(b"\0" * audio_size)

    return {
        "data_offset": len(prefix),
        "audio_size": audio_size,
        "file_size": len(prefix) + audio_size,
    }


def build_missing_sample_ds64(path):
    audio_size = 640
    tag_chunk = riff_chunk(b"id3 ", make_id3())
    fmt = format_chunk()
    data_header = b"data" + pack("<I", SENTINEL)

    placeholder_ds64 = riff_chunk(b"ds64", pack("<QQ", 0, audio_size))
    prefix_length = (
        8 + 4 + len(placeholder_ds64) + len(tag_chunk) + len(fmt)
        + len(data_header))
    riff_size = prefix_length + audio_size - 8
    ds64 = riff_chunk(b"ds64", pack("<QQ", riff_size, audio_size))
    prefix = (
        b"RF64" + pack("<I", SENTINEL) + b"WAVE" + ds64
        + tag_chunk + fmt + data_header)
    path.write_bytes(prefix + b"\0" * audio_size)
    return {"sample_field_offset": 20 + 16}


def test_score_accepts_riff_and_rf64():
    riff_header = b"RIFF" + pack("<I", 684) + b"WAVE"
    rf64_header = b"RF64" + pack("<I", SENTINEL) + b"WAVE"
    assert WAVE.score("sample.wav", None, riff_header) > 0
    assert WAVE.score("sample.wav", None, rf64_header) > 0
    assert WAVE.score("sample.rf64", None, rf64_header) > 0


def test_short_640_byte_recording_readback_and_equal_tag_rewrite(tmp_path):
    path = tmp_path / "short-640.wav"
    meta = build_riff(path, audio_size=640, tag_payload=make_id3("A"))

    meter = CountingFile(path)
    try:
        wave_file = WAVE(meter)
        report = wave_file.info.range_report

        assert wave_file.info.container == "RIFF"
        assert wave_file.info.sample_rate == 8000
        assert wave_file.info.channels == 1
        assert wave_file.info.bits_per_sample == 16
        assert wave_file.info._number_of_samples == 320
        assert wave_file.info.length == pytest.approx(0.04)
        assert wave_file.tags["TIT2"] == "A"
        assert report.complete
        assert meter.max_requested_read <= MAX_READ_BYTES
        assert overlapping_bytes(
            meter.read_events, meta["data_offset"],
            meta["data_offset"] + meta["audio_size"]) == 0

        meter.read_events.clear()
        meter.write_events.clear()
        meter.max_requested_read = 0
        wave_file.tags["TIT2"] = TIT2(encoding=0, text="B")
        wave_file.save(meter)

        assert meter.max_requested_read <= MAX_READ_BYTES
        assert overlapping_bytes(
            meter.read_events, meta["data_offset"],
            meta["data_offset"] + meta["audio_size"]) == 0
        assert overlapping_bytes(
            meter.write_events, meta["data_offset"],
            meta["data_offset"] + meta["audio_size"]) == 0
    finally:
        meter.close()

    reopened = WAVE(path)
    assert reopened.tags["TIT2"] == "B"
    assert reopened.info._number_of_samples == 320
    assert audit_wave(path).complete
    audio_start = meta["data_offset"]
    audio_end = audio_start + meta["audio_size"]
    assert path.read_bytes()[audio_start:audio_end] == b"\0" * 640


def test_rf64_sparse_recording_readback_and_equal_tag_rewrite(tmp_path):
    audio_size = (1 << 32) + 640
    path = tmp_path / "long-rf64.wav"
    meta = build_rf64(path, audio_size, tag_payload=make_id3("A"))

    detected = mutagen.File(path)
    assert isinstance(detected, WAVE)
    assert detected.info.container == "RF64"

    meter = CountingFile(path)
    try:
        wave_file = WAVE(meter)
        report = wave_file.info.range_report
        expected_frames = audio_size // 2

        assert report.container == "RF64"
        assert report.declared_frames == expected_frames
        assert report.available_frames == expected_frames
        assert report.declared_sample_count == expected_frames
        assert wave_file.info._number_of_samples == expected_frames
        assert wave_file.info.length == pytest.approx(
            expected_frames / 8000)
        assert wave_file.tags["TIT2"] == "A"
        assert report.complete
        assert meter.max_requested_read <= MAX_READ_BYTES
        assert overlapping_bytes(
            meter.read_events, report.audio_start,
            report.declared_audio_end) == 0

        meter.read_events.clear()
        meter.write_events.clear()
        meter.max_requested_read = 0
        wave_file.tags["TIT2"] = TIT2(encoding=0, text="B")
        wave_file.save(meter)

        assert meter.max_requested_read <= MAX_READ_BYTES
        assert overlapping_bytes(
            meter.read_events, report.audio_start,
            report.declared_audio_end) == 0
        assert overlapping_bytes(
            meter.write_events, report.audio_start,
            report.declared_audio_end) == 0
    finally:
        meter.close()

    reopened = WAVE(path)
    assert reopened.tags["TIT2"] == "B"
    assert reopened.info.range_report.complete
    assert path.stat().st_size == meta["file_size"]


def test_rf64_sparse_fixture_keeps_eight_allocated_blocks(tmp_path):
    path = tmp_path / "sparse-rf64.wav"
    audio_size = (1 << 32) + 640
    meta = build_rf64(path, audio_size)
    stat_result = path.stat()

    assert stat_result.st_size == meta["file_size"] > 4 * GI_BYTES
    assert stat_result.st_blocks == 8
    wave_file = WAVE(path)
    assert wave_file.info.container == "RF64"
    assert wave_file.info._number_of_samples == audio_size // 2


def test_missing_ds64_record_reports_exact_field_offset(tmp_path):
    path = tmp_path / "missing-ds64.wav"
    meta = build_missing_sample_ds64(path)
    report = audit_wave(path)

    truncated = next(
        issue for issue in report.issues
        if issue["code"] == "rf64_ds64_record_truncated")
    assert truncated["field"] == "sampleCount"
    assert truncated["offset"] == meta["sample_field_offset"]
    assert report.declared_frames == 320
    assert report.available_frames == 320
    assert not report.complete
    assert WAVE(path).info.sample_rate == 8000


def test_conflicting_ds64_sample_count_is_reported(tmp_path):
    path = tmp_path / "conflicting-sample-count.wav"
    build_rf64(path, 640, sample_count=123)
    report = audit_wave(path)

    conflict = next(
        issue for issue in report.issues
        if issue["code"] == "rf64_sample_count_conflict")
    assert conflict["declared_sample_count"] == 123
    assert conflict["frames_from_data_size"] == 320
    assert report.declared_frames == 123
    assert report.available_frames == 320
    assert not report.complete


def test_truncated_device_copy_reports_incomplete_audio_range(tmp_path):
    original = tmp_path / "original-rf64.wav"
    copied = tmp_path / "copied-rf64.wav"
    meta = build_rf64(original, audio_size=4096, tag_payload=make_id3())
    visible_audio = 1000
    copied.write_bytes(
        original.read_bytes()[:meta["data_offset"] + visible_audio])

    wave_file = WAVE(copied)
    report = wave_file.info.range_report

    assert wave_file.tags["TIT2"] == "A"
    assert report.declared_data_size == 4096
    assert report.available_data_bytes == visible_audio
    assert report.available_frames == visible_audio // 2
    assert report.declared_frames == 2048

    truncation = next(
        issue for issue in report.issues
        if issue["code"] == "audio_data_truncated")
    assert truncation["start"] == meta["data_offset"] + visible_audio
    assert truncation["end"] == meta["data_offset"] + 4096
    assert truncation["length"] == 3096
    assert any(
        item["name"] == "data-audio" and item["length"] == 3096
        for item in report.missing_ranges)
    assert not report.complete
