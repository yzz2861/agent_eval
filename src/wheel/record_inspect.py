from __future__ import annotations

import base64
import binascii
import csv
import hashlib
import io
import os
import zlib
from collections import Counter
from dataclasses import asdict, dataclass
from enum import StrEnum
from typing import Any, Literal, TypeAlias
from zipfile import BadZipFile, ZipFile, ZipInfo

from ._errors import WheelError

Severity: TypeAlias = Literal["error", "warning", "info"]
WheelPath: TypeAlias = str | os.PathLike[str]


class RecordIssueCode(StrEnum):
    FIELD_COUNT = "record-field-count"
    EMPTY_PATH = "record-empty-path"
    ENCODING = "record-encoding"
    CSV_PARSE = "record-csv-parse"
    INVALID_HASH = "record-invalid-hash"
    UNSUPPORTED_HASH_ALGORITHM = "record-unsupported-hash-algorithm"
    WEAK_HASH_ALGORITHM = "record-weak-hash-algorithm"
    INVALID_SIZE = "record-invalid-size"
    MEMBER_MISSING = "record-member-missing"
    SIZE_MISMATCH = "record-size-mismatch"
    DUPLICATE_PATH = "record-duplicate-path"
    UNRECORDED_MEMBER = "record-unrecorded-member"
    MISSING_RECORD = "record-missing"


class RecordFormatError(WheelError):
    """A RECORD document contains a structural or semantic error."""

    def __init__(
        self,
        message: str,
        issues: tuple[RecordIssue, ...] = (),
    ) -> None:
        super().__init__(message)
        self.issues = issues


@dataclass(frozen=True, slots=True)
class RecordLocation:
    """Stable source location of one logical RECORD row."""

    record_path: str
    row_index: int
    line_number: int
    start_line: int
    byte_offset: int
    end_offset: int


@dataclass(frozen=True, slots=True)
class RecordIssue:
    code: RecordIssueCode | str
    message: str
    severity: Severity = "error"
    row_index: int | None = None
    line_number: int | None = None
    path: str | None = None


@dataclass(frozen=True, slots=True)
class MemberIdentity:
    """Identity information taken from the ZIP central directory."""

    name: str
    present: bool
    is_dir: bool = False
    file_size: int | None = None
    compress_size: int | None = None
    crc: int | None = None
    compress_type: int | None = None
    header_offset: int | None = None


@dataclass(frozen=True, slots=True)
class RecordRowDiagnostic:
    index: int
    location: RecordLocation
    raw_record: str
    fields: tuple[str, ...]
    path: str
    hash_algorithm: str | None
    hash_digest: bytes | None
    expected_size: int | None
    member: MemberIdentity
    issues: tuple[RecordIssue, ...]

    @property
    def valid(self) -> bool:
        return not any(issue.severity == "error" for issue in self.issues)


@dataclass(frozen=True, slots=True)
class RowVerification:
    path: str
    verified: bool
    status: str
    message: str
    bytes_read: int = 0
    expected_size: int | None = None
    actual_size: int | None = None
    expected_hash: str | None = None
    actual_hash: str | None = None


@dataclass(slots=True)
class RecordInspection:
    wheel_path: str | None
    record_path: str
    dist_info_path: str
    rows: list[RecordRowDiagnostic]
    diagnostics: list[RecordIssue]
    members: list[MemberIdentity]

    @property
    def ok(self) -> bool:
        return not any(issue.severity == "error" for issue in self.diagnostics)

    @property
    def errors(self) -> list[RecordIssue]:
        return [issue for issue in self.diagnostics if issue.severity == "error"]

    def get_row(self, key: int | str) -> RecordRowDiagnostic:
        if isinstance(key, int):
            return self.rows[key]

        for row in self.rows:
            if row.path == key:
                return row

        raise KeyError(key)

    def verify_row(
        self,
        archive: ZipFile,
        key: int | str | RecordRowDiagnostic,
    ) -> RowVerification:
        row = key if isinstance(key, RecordRowDiagnostic) else self.get_row(key)
        return verify_record_row(archive, row)

    def to_dict(self) -> dict[str, Any]:
        return {
            "structure": "pep427-wheel-record-csv",
            "wheel_path": self.wheel_path,
            "record_path": self.record_path,
            "dist_info_path": self.dist_info_path,
            "ok": self.ok,
            "diagnostics": [_issue_dict(issue) for issue in self.diagnostics],
            "rows": [_row_dict(row) for row in self.rows],
            "members": [asdict(member) for member in self.members],
        }

    def render_text(self) -> str:
        warning_count = sum(issue.severity == "warning" for issue in self.diagnostics)
        info_count = sum(issue.severity == "info" for issue in self.diagnostics)
        lines = [
            "Wheel RECORD read-only inspection",
            f"  package: {self.wheel_path or '<open ZIP archive>'}",
            f"  structure: PEP 427 RECORD CSV in {self.dist_info_path}/",
            f"  record member: {self.record_path}",
            f"  result: {'OK' if self.ok else 'INVALID'} "
            f"({len(self.errors)} error(s), {warning_count} warning(s), "
            f"{info_count} info)",
        ]

        if self.diagnostics:
            lines.append("")
            lines.append("Diagnostics:")
            for issue in self.diagnostics:
                location = ""
                if issue.row_index is not None and issue.line_number is not None:
                    location = f" [row {issue.row_index + 1}, line {issue.line_number}]"
                lines.append(
                    f"  {issue.severity.upper()} {issue.code}{location}: "
                    f"{issue.message}"
                )

        lines.append("")
        lines.append("RECORD rows:")
        for row in self.rows:
            status = "VALID" if row.valid else "INVALID"
            member_status = "member present" if row.member.present else "member missing"
            expected_size = (
                str(row.expected_size) if row.expected_size is not None else "-"
            )
            lines.append(
                f"  {status} row {row.index + 1:02d} "
                f"line {row.location.line_number:03d}: {row.path!r} "
                f"[{member_status}; record size={expected_size}; "
                f"zip size={row.member.file_size if row.member.present else '-'}]"
            )

        return "\n".join(lines)


def _issue_dict(issue: RecordIssue) -> dict[str, Any]:
    return {
        "code": str(issue.code),
        "severity": issue.severity,
        "message": issue.message,
        "row_index": issue.row_index,
        "line_number": issue.line_number,
        "path": issue.path,
    }


def _row_dict(row: RecordRowDiagnostic) -> dict[str, Any]:
    result = asdict(row)
    result["hash_digest"] = (
        row.hash_digest.hex() if row.hash_digest is not None else None
    )
    result["issues"] = [_issue_dict(issue) for issue in row.issues]
    return result


def dist_info_path_from_record(record_path: str) -> str:
    if record_path.lower().endswith("/record"):
        return record_path[: -len("/record")]
    return record_path.rsplit("/", 1)[0]


def find_record_path(archive: ZipFile, dist_info_path: str | None = None) -> str:
    names = archive.namelist()

    if dist_info_path is not None:
        expected = dist_info_path.strip("/") + "/RECORD"
        if expected in names:
            return expected

        expected_lower = expected.lower()
        for name in names:
            if name.lower() == expected_lower:
                return name

    candidates = [name for name in names if name.lower().endswith(".dist-info/record")]
    if not candidates:
        location = dist_info_path or "*.dist-info"
        raise WheelError(f"Missing {location}/RECORD file")

    return candidates[0]


def _line_starts(record_data: bytes) -> list[int]:
    line_starts = [0]
    for offset, byte in enumerate(record_data):
        if byte == ord("\n"):
            line_starts.append(offset + 1)
    return line_starts


def _parse_hash_field(
    *,
    path: str,
    hash_field: str,
    row_index: int,
    line_number: int,
) -> tuple[str | None, bytes | None, tuple[RecordIssue, ...]]:
    issues: list[RecordIssue] = []

    if "=" not in hash_field:
        issues.append(
            RecordIssue(
                RecordIssueCode.INVALID_HASH,
                f"Invalid RECORD hash field at line {line_number}: "
                f"{hash_field!r} is not algorithm=digest",
                row_index=row_index,
                line_number=line_number,
                path=path,
            )
        )
        return None, None, tuple(issues)

    algorithm, encoded_digest = hash_field.split("=", 1)
    try:
        hashlib.new(algorithm)
    except ValueError:
        issues.append(
            RecordIssue(
                RecordIssueCode.UNSUPPORTED_HASH_ALGORITHM,
                f"Unsupported hash algorithm: {algorithm}",
                row_index=row_index,
                line_number=line_number,
                path=path,
            )
        )
        return None, None, tuple(issues)

    if algorithm.lower() in {"md5", "sha1"}:
        issues.append(
            RecordIssue(
                RecordIssueCode.WEAK_HASH_ALGORITHM,
                f"Weak hash algorithm ({algorithm}) is not permitted by PEP 427",
                row_index=row_index,
                line_number=line_number,
                path=path,
            )
        )
        return algorithm, None, tuple(issues)

    try:
        encoded = encoded_digest.encode("ascii")
        padding = b"=" * (-len(encoded) % 4)
        digest = base64.urlsafe_b64decode(encoded + padding)
    except (binascii.Error, ValueError, UnicodeEncodeError):
        issues.append(
            RecordIssue(
                RecordIssueCode.INVALID_HASH,
                f"Invalid {algorithm} digest at line {line_number} for {path!r}",
                row_index=row_index,
                line_number=line_number,
                path=path,
            )
        )
        return algorithm, None, tuple(issues)

    return algorithm, digest, tuple(issues)


def parse_record_bytes(
    record_data: bytes,
    record_path: str,
) -> tuple[list[RecordRowDiagnostic], list[RecordIssue]]:
    """Parse RECORD bytes without opening or verifying any ZIP members."""
    issues: list[RecordIssue] = []

    try:
        record_text = record_data.decode("utf-8")
    except UnicodeDecodeError as exc:
        issues.append(
            RecordIssue(
                RecordIssueCode.ENCODING,
                f"RECORD member {record_path!r} is not valid UTF-8: {exc}",
                path=record_path,
            )
        )
        return [], issues

    line_starts = _line_starts(record_data)
    reader = csv.reader(
        io.StringIO(record_text, newline=""),
        delimiter=",",
        quotechar='"',
    )
    rows: list[RecordRowDiagnostic] = []
    previous_end_line = 0

    try:
        for row_index, fields in enumerate(reader):
            end_line = reader.line_num
            start_line = previous_end_line + 1

            if start_line - 1 < len(line_starts):
                byte_offset = line_starts[start_line - 1]
            else:
                byte_offset = len(record_data)

            if end_line < len(line_starts):
                end_offset = line_starts[end_line]
            else:
                end_offset = len(record_data)

            raw_record = (
                record_data[byte_offset:end_offset]
                .decode("utf-8", errors="replace")
                .rstrip("\r\n")
            )
            location = RecordLocation(
                record_path=record_path,
                row_index=row_index,
                line_number=end_line,
                start_line=start_line,
                byte_offset=byte_offset,
                end_offset=end_offset,
            )

            row_issues: list[RecordIssue] = []
            path = fields[0] if fields else ""
            if not path:
                row_issues.append(
                    RecordIssue(
                        RecordIssueCode.EMPTY_PATH,
                        f"RECORD row {row_index + 1} at line {end_line} has an "
                        "empty path",
                        row_index=row_index,
                        line_number=end_line,
                    )
                )

            hash_algorithm: str | None = None
            hash_digest: bytes | None = None
            expected_size: int | None = None

            if len(fields) != 3:
                row_issues.append(
                    RecordIssue(
                        RecordIssueCode.FIELD_COUNT,
                        f"Invalid RECORD row at line {end_line} of {record_path}: "
                        "expected 3 fields (path, hash, size), found "
                        f"{len(fields)} in {raw_record!r}",
                        row_index=row_index,
                        line_number=end_line,
                        path=path or None,
                    )
                )
            hash_field = fields[1] if len(fields) >= 2 else ""
            size_field = fields[2] if len(fields) >= 3 else None

            if hash_field:
                hash_algorithm, hash_digest, hash_issues = _parse_hash_field(
                    path=path,
                    hash_field=hash_field,
                    row_index=row_index,
                    line_number=end_line,
                )
                row_issues.extend(hash_issues)

            if size_field is not None:
                if size_field == "":
                    if hash_field:
                        row_issues.append(
                            RecordIssue(
                                RecordIssueCode.INVALID_SIZE,
                                f"Missing size in RECORD row at line {end_line} "
                                f"for {path!r}",
                                row_index=row_index,
                                line_number=end_line,
                                path=path,
                            )
                        )
                else:
                    try:
                        expected_size = int(size_field, 10)
                        if expected_size < 0:
                            raise ValueError
                    except ValueError:
                        row_issues.append(
                            RecordIssue(
                                RecordIssueCode.INVALID_SIZE,
                                f"Invalid RECORD size {size_field!r} at line "
                                f"{end_line} for {path!r}",
                                row_index=row_index,
                                line_number=end_line,
                                path=path,
                            )
                        )

            member_placeholder = MemberIdentity(name=path, present=False)
            row = RecordRowDiagnostic(
                index=row_index,
                location=location,
                raw_record=raw_record,
                fields=tuple(fields),
                path=path,
                hash_algorithm=hash_algorithm,
                hash_digest=hash_digest,
                expected_size=expected_size,
                member=member_placeholder,
                issues=tuple(row_issues),
            )
            rows.append(row)
            issues.extend(row_issues)
            previous_end_line = end_line

    except csv.Error as exc:
        issues.append(
            RecordIssue(
                RecordIssueCode.CSV_PARSE,
                f"Could not parse RECORD CSV near line {reader.line_num}: {exc}",
                row_index=len(rows),
                line_number=reader.line_num,
                path=record_path,
            )
        )

    return rows, issues


def record_maps_from_bytes(
    record_data: bytes,
    record_path: str,
) -> tuple[dict[str, tuple[None, None] | tuple[str, bytes]], dict[str, int]]:
    """Build WheelFile maps from a complete, valid RECORD document."""
    rows, issues = parse_record_bytes(record_data, record_path)
    errors = [issue for issue in issues if issue.severity == "error"]
    if errors:
        raise RecordFormatError(errors[0].message, tuple(issues))

    file_hashes: dict[str, tuple[None, None] | tuple[str, bytes]] = {}
    file_sizes: dict[str, int] = {}
    for row in rows:
        if row.hash_algorithm is not None and row.hash_digest is not None:
            file_hashes[row.path] = (row.hash_algorithm, row.hash_digest)
        if row.expected_size is not None:
            file_sizes[row.path] = row.expected_size

    return file_hashes, file_sizes


def member_identity_from_info(info: ZipInfo) -> MemberIdentity:
    return MemberIdentity(
        name=info.filename,
        present=True,
        is_dir=info.is_dir(),
        file_size=info.file_size,
        compress_size=info.compress_size,
        crc=info.CRC,
        compress_type=info.compress_type,
        header_offset=info.header_offset,
    )


def inspect_zip_record(
    archive: ZipFile,
    *,
    record_path: str | None = None,
    wheel_path: WheelPath | None = None,
) -> RecordInspection:
    """Inspect a wheel's RECORD without extracting or reading member payloads."""
    if record_path is None:
        record_path = find_record_path(archive)

    record_data = archive.read(record_path)
    parsed_rows, diagnostics = parse_record_bytes(record_data, record_path)
    infos_by_name = {info.filename: info for info in archive.infolist()}
    members = [member_identity_from_info(info) for info in archive.infolist()]

    rows: list[RecordRowDiagnostic] = []
    recorded_paths: set[str] = set()

    for row in parsed_rows:
        row_issues = list(row.issues)
        member = MemberIdentity(name=row.path, present=False)

        if row.path:
            recorded_paths.add(row.path)
            info = infos_by_name.get(row.path)
            if info is None:
                issue = RecordIssue(
                    RecordIssueCode.MEMBER_MISSING,
                    f"RECORD row {row.index + 1} at line "
                    f"{row.location.line_number} points to missing ZIP member "
                    f"{row.path!r}",
                    row_index=row.index,
                    line_number=row.location.line_number,
                    path=row.path,
                )
                row_issues.append(issue)
                diagnostics.append(issue)
            else:
                member = member_identity_from_info(info)
                if (
                    row.expected_size is not None
                    and row.expected_size != info.file_size
                ):
                    issue = RecordIssue(
                        RecordIssueCode.SIZE_MISMATCH,
                        f"RECORD size {row.expected_size} does not match ZIP "
                        f"member size {info.file_size} for {row.path!r}",
                        row_index=row.index,
                        line_number=row.location.line_number,
                        path=row.path,
                    )
                    row_issues.append(issue)
                    diagnostics.append(issue)

        rows.append(
            RecordRowDiagnostic(
                index=row.index,
                location=row.location,
                raw_record=row.raw_record,
                fields=row.fields,
                path=row.path,
                hash_algorithm=row.hash_algorithm,
                hash_digest=row.hash_digest,
                expected_size=row.expected_size,
                member=member,
                issues=tuple(row_issues),
            )
        )

    for path, count in Counter(row.path for row in rows if row.path).items():
        if count > 1:
            diagnostics.append(
                RecordIssue(
                    RecordIssueCode.DUPLICATE_PATH,
                    f"RECORD contains {count} rows for {path!r}",
                    path=path,
                )
            )

    for member in members:
        if member.is_dir or not member.present or member.name in recorded_paths:
            continue

        if member.name == record_path or member.name.endswith((".jws", ".p7s")):
            severity: Severity = "info"
            message = (
                f"ZIP signature/RECORD companion {member.name!r} is not a "
                "regular RECORD payload entry"
            )
        else:
            severity = "warning"
            message = (
                f"ZIP member {member.name!r} is not listed in RECORD and is "
                "not covered by RECORD hash verification"
            )

        diagnostics.append(
            RecordIssue(
                RecordIssueCode.UNRECORDED_MEMBER,
                message,
                severity=severity,
                path=member.name,
            )
        )

    return RecordInspection(
        wheel_path=os.fspath(wheel_path) if wheel_path is not None else None,
        record_path=record_path,
        dist_info_path=dist_info_path_from_record(record_path),
        rows=rows,
        diagnostics=diagnostics,
        members=members,
    )


def inspect_wheel_record(wheel_path: WheelPath) -> RecordInspection:
    """Open a wheel read-only and return its RECORD diagnostic report."""
    with ZipFile(wheel_path, mode="r") as archive:
        return inspect_zip_record(archive, wheel_path=wheel_path)


inspect_record = inspect_wheel_record


def verify_record_row(
    archive: ZipFile,
    row: RecordRowDiagnostic,
) -> RowVerification:
    """Stream and verify one valid RECORD row without touching other members."""
    if any(issue.severity == "error" for issue in row.issues):
        return RowVerification(
            path=row.path,
            verified=False,
            status="record-invalid",
            message="The RECORD row is incomplete or invalid; its member was "
            "not verified as passing",
            expected_size=row.expected_size,
        )

    if not row.member.present:
        return RowVerification(
            path=row.path,
            verified=False,
            status="member-missing",
            message=f"ZIP member {row.path!r} does not exist",
            expected_size=row.expected_size,
        )

    if row.hash_algorithm is None or row.hash_digest is None:
        return RowVerification(
            path=row.path,
            verified=False,
            status="hash-not-recorded",
            message="The RECORD row has no hash to verify",
            expected_size=row.expected_size,
        )

    digest = hashlib.new(row.hash_algorithm)
    bytes_read = 0
    try:
        with archive.open(row.member.name) as member_file:
            while chunk := member_file.read(64 * 1024):
                digest.update(chunk)
                bytes_read += len(chunk)
    except (BadZipFile, zlib.error, OSError) as exc:
        return RowVerification(
            path=row.path,
            verified=False,
            status="read-error",
            message=str(exc),
            bytes_read=bytes_read,
            expected_size=row.expected_size,
            actual_size=bytes_read,
        )

    actual_digest = digest.digest()
    actual_encoded_hash = (
        base64.urlsafe_b64encode(actual_digest).rstrip(b"=").decode("ascii")
    )
    actual_hash = f"{row.hash_algorithm}={actual_encoded_hash}"
    hash_matches = actual_digest == row.hash_digest
    size_matches = row.expected_size is None or bytes_read == row.expected_size

    if not hash_matches:
        status = "hash-mismatch"
        message = f"Hash mismatch for {row.path!r}"
    elif not size_matches:
        status = "size-mismatch"
        message = (
            f"Size mismatch for {row.path!r}: expected {row.expected_size}, "
            f"read {bytes_read}"
        )
    else:
        status = "verified"
        message = f"Verified {row.path!r} against RECORD"

    return RowVerification(
        path=row.path,
        verified=hash_matches and size_matches,
        status=status,
        message=message,
        bytes_read=bytes_read,
        expected_size=row.expected_size,
        actual_size=bytes_read,
        expected_hash=f"{row.hash_algorithm}={_urlsafe_encode(row.hash_digest)}",
        actual_hash=actual_hash,
    )


def _urlsafe_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")
