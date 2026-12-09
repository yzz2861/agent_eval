from __future__ import annotations

import base64
import csv
import hashlib
import json
import random
from io import StringIO
from pathlib import Path
from typing import BinaryIO
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import pytest

from wheel.record_inspect import inspect_wheel_record, inspect_zip_record
from wheel.wheelfile import WheelError, WheelFile

DIST_INFO = "test-1.0.dist-info"
RECORD_PATH = f"{DIST_INFO}/RECORD"
WHEEL_FILENAME = "test-1.0-py3-none-any.whl"
HEALTHY_NAME = "pkg/healthy.py"
COMMA_NAME = "pkg/name,with,comma.py"
QUOTE_COMMA_NAME = 'pkg/name,with,"quote".py'
BROKEN_NAME = "pkg/broken-member.py"
ATTACHMENT_NAME = "assets/unrequested-4MiB.bin"


def record_hash(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"sha256={encoded}"


def build_scenario_wheel(
    wheel_path: Path,
    *,
    healthy_size: int = 128,
    include_attachment: bool = False,
    complete_record: bool = False,
) -> dict[str, bytes]:
    healthy_data = bytes((index * 13 + 7) % 256 for index in range(healthy_size))
    comma_data = b"comma name member payload\n" * 20
    quote_comma_data = b"quote and comma member payload\n" * 20
    broken_data = b"broken record row member payload\n" * 20
    metadata_data = b"Metadata-Version: 2.4\nName: test\nVersion: 1.0\n"
    wheel_data = (
        b"Wheel-Version: 1.0\nGenerator: acceptance\n"
        b"Root-Is-Purelib: true\nTag: py3-none-any\n"
    )

    contents: dict[str, bytes] = {
        HEALTHY_NAME: healthy_data,
        COMMA_NAME: comma_data,
        QUOTE_COMMA_NAME: quote_comma_data,
        BROKEN_NAME: broken_data,
        f"{DIST_INFO}/METADATA": metadata_data,
        f"{DIST_INFO}/WHEEL": wheel_data,
    }

    if include_attachment:
        attachment_data = random.Random(130031).randbytes(4 * 1024 * 1024)
        contents[ATTACHMENT_NAME] = attachment_data

    members = list(contents.items())

    record_rows: list[tuple[str, str, int | None]] = [
        (HEALTHY_NAME, record_hash(healthy_data), len(healthy_data)),
        (COMMA_NAME, record_hash(comma_data), len(comma_data)),
        (QUOTE_COMMA_NAME, record_hash(quote_comma_data), len(quote_comma_data)),
        (
            BROKEN_NAME,
            record_hash(broken_data),
            len(broken_data) if complete_record else None,
        ),
        (f"{DIST_INFO}/METADATA", record_hash(metadata_data), len(metadata_data)),
        (f"{DIST_INFO}/WHEEL", record_hash(wheel_data), len(wheel_data)),
        (RECORD_PATH, "", None),
    ]

    record_buffer = StringIO(newline="")
    writer = csv.writer(
        record_buffer,
        delimiter=",",
        quotechar='"',
        lineterminator="\n",
    )
    for path, hash_value, size in record_rows:
        if size is None and path == BROKEN_NAME and not complete_record:
            writer.writerow((path, hash_value))
        elif path == RECORD_PATH:
            writer.writerow((path, "", ""))
        else:
            writer.writerow((path, hash_value, size))

    with ZipFile(wheel_path, "w", compression=ZIP_DEFLATED) as archive:
        for name, data in members:
            archive.writestr(name, data)
        archive.writestr(RECORD_PATH, record_buffer.getvalue())

    return contents


class RangeCountingFile:
    def __init__(self, path: Path) -> None:
        self._file: BinaryIO = open(path, "rb")
        self.reads: list[tuple[int, int]] = []

    def seekable(self) -> bool:
        return True

    def seek(self, offset: int, whence: int = 0) -> int:
        return self._file.seek(offset, whence)

    def tell(self) -> int:
        return self._file.tell()

    def read(self, size: int = -1) -> bytes:
        start = self._file.tell()
        data = self._file.read(size)
        self.reads.append((start, len(data)))
        return data

    def compressed_range_bytes(self, info: ZipInfo) -> int:
        data_offset = (
            info.header_offset
            + 30
            + len(info.filename.encode("utf-8"))
            + len(info.extra)
        )
        range_end = data_offset + info.compress_size
        return sum(
            max(
                0,
                min(read_start + read_length, range_end) - max(read_start, data_offset),
            )
            for read_start, read_length in self.reads
        )

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> RangeCountingFile:
        return self

    def __exit__(self, exc_type: object, exc: object, traceback: object) -> None:
        self.close()


def test_inspection_identifies_structure_and_still_identifies_bad_member(
    tmp_path: Path,
) -> None:
    wheel_path = tmp_path / WHEEL_FILENAME
    contents = build_scenario_wheel(wheel_path)

    report = inspect_wheel_record(wheel_path)

    assert report.record_path == RECORD_PATH
    assert report.dist_info_path == DIST_INFO
    assert report.ok is False

    broken_row = report.get_row(BROKEN_NAME)
    broken_issue = next(
        issue for issue in report.diagnostics if issue.code == "record-field-count"
    )

    assert broken_row.index == 3
    assert broken_row.location.row_index == 3
    assert broken_row.location.line_number == 4
    assert len(broken_row.fields) == 2
    assert broken_row.expected_size is None
    assert broken_row.hash_algorithm == "sha256"
    assert broken_row.hash_digest == hashlib.sha256(contents[BROKEN_NAME]).digest()
    assert broken_row.member.present is True
    assert broken_row.member.file_size == len(contents[BROKEN_NAME])
    assert broken_row.member.header_offset is not None
    assert broken_issue.row_index == 3
    assert broken_issue.line_number == 4
    assert broken_issue.path == BROKEN_NAME
    assert "expected 3 fields (path, hash, size)" in broken_issue.message
    assert "found 2" in broken_issue.message

    comma_row = report.get_row(COMMA_NAME)
    quote_row = report.get_row(QUOTE_COMMA_NAME)
    healthy_row = report.get_row(HEALTHY_NAME)

    assert comma_row.valid is True
    assert comma_row.path == COMMA_NAME
    assert comma_row.member.present is True
    assert comma_row.member.file_size == len(contents[COMMA_NAME])
    assert quote_row.valid is True
    assert quote_row.path == QUOTE_COMMA_NAME
    assert quote_row.member.present is True
    assert healthy_row.valid is True
    assert healthy_row.member.file_size == len(contents[HEALTHY_NAME])

    repeated_by_path = report.get_row(BROKEN_NAME)
    repeated_by_index = report.get_row(broken_row.index)
    assert repeated_by_path is broken_row
    assert repeated_by_index is broken_row
    assert repeated_by_path.location == broken_row.location

    with pytest.raises(WheelError) as exc_info:
        WheelFile(wheel_path)

    message = str(exc_info.value)
    assert "Invalid RECORD row at line 4" in message
    assert "expected 3 fields" in message
    assert BROKEN_NAME in message


def test_complete_record_with_quoted_comma_names_opens_and_verifies(
    tmp_path: Path,
) -> None:
    wheel_path = tmp_path / WHEEL_FILENAME
    contents = build_scenario_wheel(wheel_path, complete_record=True)

    with WheelFile(wheel_path) as wheel:
        assert wheel.read(HEALTHY_NAME) == contents[HEALTHY_NAME]
        assert wheel.read(COMMA_NAME) == contents[COMMA_NAME]
        assert wheel.read(QUOTE_COMMA_NAME) == contents[QUOTE_COMMA_NAME]


def test_acceptance_with_four_mib_attachment_is_lazy_and_location_stable(
    tmp_path: Path,
) -> None:
    wheel_path = tmp_path / WHEEL_FILENAME
    build_scenario_wheel(
        wheel_path,
        healthy_size=1024,
        include_attachment=True,
    )

    with RangeCountingFile(wheel_path) as counter, ZipFile(counter) as archive:
        report = inspect_zip_record(archive, wheel_path=wheel_path)
        attachment_info = archive.getinfo(ATTACHMENT_NAME)
        healthy_info = archive.getinfo(HEALTHY_NAME)

        assert counter.compressed_range_bytes(attachment_info) == 0

        healthy_row = report.get_row(HEALTHY_NAME)
        assert report.get_row(HEALTHY_NAME) is healthy_row

        broken_row = report.get_row(BROKEN_NAME)
        repeated_broken_row = report.get_row(broken_row.location.row_index)
        assert repeated_broken_row is broken_row
        assert repeated_broken_row.location == broken_row.location

        assert counter.compressed_range_bytes(attachment_info) == 0

        verification = report.verify_row(archive, healthy_row)
        assert verification.verified is True
        assert verification.status == "verified"
        assert verification.bytes_read == 1024
        assert verification.actual_size == 1024

        assert counter.compressed_range_bytes(attachment_info) == 0
        healthy_compressed_bytes = counter.compressed_range_bytes(healthy_info)
        assert healthy_compressed_bytes > 0
        assert healthy_compressed_bytes <= healthy_info.compress_size

        broken_verification = report.verify_row(archive, broken_row)
        assert broken_verification.verified is False
        assert broken_verification.status == "record-invalid"
        assert broken_verification.bytes_read == 0

        attachment_diagnostic = next(
            issue for issue in report.diagnostics if issue.path == ATTACHMENT_NAME
        )
        assert attachment_diagnostic.code == "record-unrecorded-member"
        assert attachment_diagnostic.severity == "warning"


def test_record_check_function_json_reports_failure(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from wheel._commands.record_check import record_check

    wheel_path = tmp_path / WHEEL_FILENAME
    build_scenario_wheel(wheel_path)

    exit_code = record_check(str(wheel_path), output_format="json")
    captured = capsys.readouterr()
    payload = json.loads(captured.out)

    assert exit_code == 1
    assert payload["ok"] is False
    assert payload["structure"] == "pep427-wheel-record-csv"
    assert any(
        diagnostic["code"] == "record-field-count"
        for diagnostic in payload["diagnostics"]
    )
