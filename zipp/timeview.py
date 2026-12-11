"""Evidence-preserving views of ZIP entry timestamps.

ZipInfo.date_time is the MS-DOS date and time from the central directory.
It is a naive local wall-clock value with two-second resolution.  The
Extended Timestamp extra field (0x5455) can additionally carry a UTC Unix
modification time.

The two evidence sources are kept separate.  An absent or structurally
incomplete extended timestamp is represented as None; it is never replaced
by zero or by another entry's timestamp.
"""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import fnmatch
import json
import os
import struct
import zipfile
from collections.abc import Sequence
from typing import Any, Literal, cast

EXTENDED_TIMESTAMP_ID = 0x5455
_EXTRA_HEADER = struct.Struct("<HH")
_UINT32 = struct.Struct("<I")
_CODE_TICK = chr(96)

ExtendedStatus = Literal["valid", "incomplete"]
DateTimeTuple = tuple[int, int, int, int, int, int]


def code_span(value: Any) -> str:
    return f"{_CODE_TICK}{value}{_CODE_TICK}"


@dataclasses.dataclass(frozen=True)
class ExtraField:
    """One parsed ZIP extra-field header and payload."""

    field_id: int | None
    declared_size: int | None
    payload: bytes
    raw: bytes
    offset: int
    truncated: bool = False


@dataclasses.dataclass(frozen=True)
class ExtendedTimestamp:
    """Evidence from an 0x5455 Extended Timestamp extra field."""

    location: str
    raw_hex: str
    flags: int | None
    status: ExtendedStatus
    modified_unix: int | None = None
    accessed_unix: int | None = None
    created_unix: int | None = None
    issues: tuple[str, ...] = ()

    @property
    def modified_utc(self) -> dt.datetime | None:
        if self.modified_unix is None:
            return None
        return dt.datetime.fromtimestamp(self.modified_unix, dt.UTC)

    def as_dict(self) -> dict[str, Any]:
        modified_utc = self.modified_utc
        return {
            "location": self.location,
            "field_id": f"0x{EXTENDED_TIMESTAMP_ID:04x}",
            "raw_hex": self.raw_hex,
            "flags": self.flags,
            "status": self.status,
            "modified_unix": self.modified_unix,
            "modified_utc": modified_utc.isoformat() if modified_utc else None,
            "accessed_unix": self.accessed_unix,
            "created_unix": self.created_unix,
            "issues": list(self.issues),
        }


@dataclasses.dataclass(frozen=True)
class EntryTime:
    """The timestamp evidence and ordering keys for one ZIP member."""

    name: str
    index: int
    zip_date_time: DateTimeTuple
    zip_datetime: dt.datetime | None
    extra_field_ids: tuple[str, ...]
    extended: ExtendedTimestamp | None
    file_size: int
    is_directory: bool
    directory_body_bytes: int | None = None

    @property
    def zip_date_iso(self) -> str | None:
        return self.zip_datetime.isoformat() if self.zip_datetime else None

    @property
    def provable_extended(self) -> ExtendedTimestamp | None:
        if self.extended is None or self.extended.modified_unix is None:
            return None
        if "truncated_modified_timestamp" in self.extended.issues:
            return None
        return self.extended

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "central_index": self.index,
            "zip_date_time": list(self.zip_date_time),
            "zip_date_naive": self.zip_date_iso,
            "extra_field_ids": list(self.extra_field_ids),
            "extended_timestamp": (
                self.extended.as_dict() if self.extended is not None else None
            ),
            "file_size": self.file_size,
            "is_directory": self.is_directory,
            "directory_body_bytes_read": self.directory_body_bytes,
        }


@dataclasses.dataclass(frozen=True)
class UnifiedTime:
    """A single ordering instant derived from one reliable evidence source."""

    name: str
    epoch: int
    instant_utc: str
    basis: str


@dataclasses.dataclass(frozen=True)
class OrderConflict:
    """A pair whose relative order differs between the two evidence views."""

    first_in_zip_date: str
    second_in_zip_date: str
    first_in_extended: str
    second_in_extended: str


@dataclasses.dataclass(frozen=True)
class TimeView:
    """A selected set of entries with independently reproducible orders."""

    archive: str | None
    entries: tuple[EntryTime, ...]
    dos_timezone: dt.tzinfo | None = None

    def zip_date_order(self) -> list[EntryTime]:
        return sorted(
            self.entries,
            key=lambda entry: (entry.zip_date_time, entry.index, entry.name),
        )

    def extended_order(self) -> tuple[list[EntryTime], list[EntryTime]]:
        ordered = [
            entry for entry in self.entries if entry.provable_extended is not None
        ]
        ordered.sort(
            key=lambda entry: (
                entry.provable_extended.modified_unix,  # type: ignore[union-attr]
                entry.index,
                entry.name,
            )
        )
        unresolved = [
            entry for entry in self.entries if entry.provable_extended is None
        ]
        return ordered, unresolved

    def unified_order(self) -> list[UnifiedTime]:
        unified: list[UnifiedTime] = []
        for entry in self.entries:
            extended = entry.provable_extended
            if extended is not None and extended.modified_utc is not None:
                instant = extended.modified_utc
                basis = "extended-timestamp-0x5455-modified-utc"
            elif entry.zip_datetime is not None and self.dos_timezone is not None:
                instant = entry.zip_datetime.replace(
                    tzinfo=self.dos_timezone
                ).astimezone(dt.UTC)
                basis = (
                    "ms-dos-date-time-with-explicit-timezone-"
                    f"{_timezone_label(self.dos_timezone)}"
                )
            else:
                continue
            unified.append(
                UnifiedTime(
                    name=entry.name,
                    epoch=int(instant.timestamp()),
                    instant_utc=instant.isoformat(),
                    basis=basis,
                )
            )
        return sorted(unified, key=lambda item: (item.epoch, item.name))

    def zip_extended_conflicts(self) -> list[OrderConflict]:
        zip_rank = {
            entry.name: rank for rank, entry in enumerate(self.zip_date_order())
        }
        extended_ordered, _ = self.extended_order()
        extended_rank = {
            entry.name: rank for rank, entry in enumerate(extended_ordered)
        }
        conflicts: list[OrderConflict] = []
        for position, first in enumerate(extended_ordered):
            for second in extended_ordered[position + 1 :]:
                first_zip_before = zip_rank[first.name] < zip_rank[second.name]
                first_extended_before = (
                    extended_rank[first.name] < extended_rank[second.name]
                )
                if first_zip_before == first_extended_before:
                    continue
                if first_zip_before:
                    zip_first, zip_second = first.name, second.name
                else:
                    zip_first, zip_second = second.name, first.name
                if first_extended_before:
                    extended_first, extended_second = first.name, second.name
                else:
                    extended_first, extended_second = second.name, first.name
                conflicts.append(
                    OrderConflict(
                        first_in_zip_date=zip_first,
                        second_in_zip_date=zip_second,
                        first_in_extended=extended_first,
                        second_in_extended=extended_second,
                    )
                )
        return conflicts

    def as_dict(self) -> dict[str, Any]:
        extended_ordered, unresolved = self.extended_order()
        return {
            "archive": self.archive,
            "dos_timezone": _timezone_label(self.dos_timezone),
            "entries": [entry.as_dict() for entry in self.entries],
            "orders": {
                "zip_date": [entry.name for entry in self.zip_date_order()],
                "extended_timestamp": {
                    "basis": (
                        "complete 0x5455 flags bit 0; little-endian uint32 "
                        "Unix modification time in UTC"
                    ),
                    "ordered": [entry.name for entry in extended_ordered],
                    "unresolved": [entry.name for entry in unresolved],
                },
                "unified": [dataclasses.asdict(item) for item in self.unified_order()],
            },
            "zip_extended_conflicts": [
                dataclasses.asdict(conflict)
                for conflict in self.zip_extended_conflicts()
            ],
        }


def parse_extra_fields(extra: bytes) -> list[ExtraField]:
    """Parse all extra-field headers without interpreting vendor fields."""
    fields: list[ExtraField] = []
    offset = 0
    while offset < len(extra):
        if len(extra) - offset < _EXTRA_HEADER.size:
            fields.append(ExtraField(None, None, b"", extra[offset:], offset, True))
            break
        field_id, declared_size = _EXTRA_HEADER.unpack_from(extra, offset)
        payload_start = offset + _EXTRA_HEADER.size
        payload_end = payload_start + declared_size
        if payload_end > len(extra):
            fields.append(
                ExtraField(
                    field_id,
                    declared_size,
                    extra[payload_start:],
                    extra[offset:],
                    offset,
                    True,
                )
            )
            break
        fields.append(
            ExtraField(
                field_id,
                declared_size,
                extra[payload_start:payload_end],
                extra[offset:payload_end],
                offset,
            )
        )
        offset = payload_end
    return fields


def _parse_extended_time_values(
    payload: bytes, flags: int
) -> tuple[dict[str, int | None], list[str]]:
    values: dict[str, int | None] = {}
    issues: list[str] = []
    position = 1
    for name, bit in (
        ("modified", 0x01),
        ("accessed", 0x02),
        ("created", 0x04),
    ):
        if not flags & bit:
            continue
        if position + _UINT32.size > len(payload):
            issues.append(f"truncated_{name}_timestamp")
            values[name] = None
            break
        values[name] = _UINT32.unpack_from(payload, position)[0]
        position += _UINT32.size
    if position < len(payload):
        issues.append("unexpected_trailing_bytes_in_extended_timestamp")
    if flags & ~0x07:
        issues.append("reserved_extended_timestamp_flags_set")
    return values, issues


def parse_extended_timestamp(
    extra: bytes, *, location: str = "central-directory"
) -> ExtendedTimestamp | None:
    """Parse the first 0x5455 field in extra.

    A missing field returns None.  A present but unusable extension returns
    an ExtendedTimestamp with status incomplete and modified_unix=None.
    """
    matches = [
        field
        for field in parse_extra_fields(extra)
        if field.field_id == EXTENDED_TIMESTAMP_ID
    ]
    if not matches:
        return None
    field = matches[0]
    issues: list[str] = []
    if field.truncated:
        issues.append("extra_field_length_exceeds_available_bytes")
    payload = field.payload
    if not payload:
        issues.append("missing_flags_byte")
        return ExtendedTimestamp(
            location=location,
            raw_hex=field.raw.hex(),
            flags=None,
            status="incomplete",
            issues=tuple(issues),
        )

    flags = payload[0]
    if not flags & 0x01:
        issues.append("modification_time_flag_not_set")

    values, value_issues = _parse_extended_time_values(payload, flags)
    issues.extend(value_issues)

    modified_unix = values.get("modified")
    if modified_unix is None or "truncated_modified_timestamp" in issues:
        status: ExtendedStatus = "incomplete"
    else:
        status = "valid"
    return ExtendedTimestamp(
        location=location,
        raw_hex=field.raw.hex(),
        flags=flags,
        status=status,
        modified_unix=modified_unix,
        accessed_unix=values.get("accessed"),
        created_unix=values.get("created"),
        issues=tuple(issues),
    )


def _as_naive_datetime(date_time: DateTimeTuple) -> dt.datetime | None:
    try:
        return dt.datetime(*date_time)
    except (TypeError, ValueError, OverflowError):
        return None


def _timezone_label(timezone: dt.tzinfo | None) -> str | None:
    if timezone is None:
        return None
    if isinstance(timezone, dt.timezone):
        offset = timezone.utcoffset(None)
        if offset is None or offset == dt.timedelta(0):
            return "UTC"
        total_seconds = int(offset.total_seconds())
        sign = "+" if total_seconds >= 0 else "-"
        total_seconds = abs(total_seconds)
        hours, remainder = divmod(total_seconds, 3600)
        minutes = remainder // 60
        return f"UTC{sign}{hours:02d}:{minutes:02d}"
    return str(getattr(timezone, "key", timezone))


def _select_entry_names(
    zf: zipfile.ZipFile,
    names: Sequence[str] | None,
    patterns: Sequence[str] | None,
) -> list[str]:
    infos = zf.infolist()
    selected: list[str] = []
    if names:
        for name in names:
            zf.getinfo(name)
            if name not in selected:
                selected.append(name)
    if patterns:
        for info in infos:
            if any(fnmatch.fnmatchcase(info.filename, pattern) for pattern in patterns):
                if info.filename not in selected:
                    selected.append(info.filename)
    if not selected:
        selected = [info.filename for info in infos]
    return selected


def build_time_view(
    source: str | os.PathLike[str] | zipfile.ZipFile,
    names: Sequence[str] | None = None,
    *,
    patterns: Sequence[str] | None = None,
    dos_timezone: dt.tzinfo | None = None,
    verify_directories: bool = False,
) -> TimeView:
    """Build a timestamp view for selected ZIP members.

    Only central-directory metadata is read for the selected entries.  When
    verify_directories is true, an explicit read is performed for selected
    directory entries so their empty body is independently checked.
    """
    should_close = False
    archive_name: str | None
    if isinstance(source, (str, os.PathLike)):
        archive_name = os.fspath(source)
        zf = zipfile.ZipFile(archive_name)
        should_close = True
    elif isinstance(source, zipfile.ZipFile):
        zf = source
        archive_name = getattr(zf, "filename", None)
    else:
        raise TypeError("source must be a ZIP path or zipfile.ZipFile")

    try:
        selected_names = _select_entry_names(zf, names, patterns)
        central_index = {
            info.filename: index for index, info in enumerate(zf.infolist())
        }
        entries: list[EntryTime] = []
        for name in selected_names:
            info = zf.getinfo(name)
            date_time = cast(DateTimeTuple, tuple(info.date_time))
            directory_body_bytes: int | None = None
            if verify_directories and info.is_dir():
                with zf.open(info, mode="r") as stream:
                    directory_body_bytes = len(stream.read())
            entries.append(
                EntryTime(
                    name=name,
                    index=central_index.get(name, -1),
                    zip_date_time=date_time,
                    zip_datetime=_as_naive_datetime(date_time),
                    extra_field_ids=tuple(
                        f"0x{field.field_id:04x}"
                        for field in parse_extra_fields(info.extra)
                        if field.field_id is not None
                    ),
                    extended=parse_extended_timestamp(info.extra),
                    file_size=info.file_size,
                    is_directory=info.is_dir(),
                    directory_body_bytes=directory_body_bytes,
                )
            )
        return TimeView(archive_name, tuple(entries), dos_timezone)
    finally:
        if should_close:
            zf.close()


def render_json(view: TimeView) -> str:
    return json.dumps(view.as_dict(), ensure_ascii=False, indent=2) + "\n"


def _render_entry_details(entry: EntryTime) -> list[str]:
    lines = [
        "  ZIP date (original MS-DOS naive time): "
        f"{entry.zip_date_iso or entry.zip_date_time!r}"
    ]
    if entry.extended is None:
        lines.append("  Extended timestamp (0x5455): absent")
    else:
        extended = entry.extended
        utc = extended.modified_utc.isoformat() if extended.modified_utc else "null"
        lines.append(
            "  Extended timestamp (0x5455): "
            f"status={extended.status} flags={extended.flags} "
            f"modified_unix={extended.modified_unix!r} modified_utc={utc}"
        )
        if extended.issues:
            lines.append(f"    issues: {'; '.join(extended.issues)}")
    if entry.is_directory:
        body = (
            "not verified"
            if entry.directory_body_bytes is None
            else f"{entry.directory_body_bytes} bytes"
        )
        lines.append(f"  Directory body read: {body}")
    return lines


def _render_zip_date_order(view: TimeView) -> list[str]:
    zip_order = view.zip_date_order()
    return [
        "",
        "Order 1 - ZIP MS-DOS date tuple:",
        *(
            f"  {rank}. {entry.name} ({entry.zip_date_iso})"
            for rank, entry in enumerate(zip_order, start=1)
        ),
    ]


def _render_extended_order(view: TimeView) -> list[str]:
    extended_ordered, unresolved = view.extended_order()
    lines = [
        "",
        "Order 2 - provable 0x5455 extended modification time (UTC):",
    ]
    if extended_ordered:
        lines.extend(
            f"  {rank}. {entry.name} "
            f"({entry.provable_extended.modified_utc.isoformat()})"
            for rank, entry in enumerate(extended_ordered, start=1)
        )
    else:
        lines.append("  No selected entry has a complete extended modification time.")
    lines.extend(
        f"  unresolved: {entry.name} ({_unresolved_reason(entry)})"
        for entry in unresolved
    )
    return lines


def _unresolved_reason(entry: EntryTime) -> str:
    if entry.extended is None:
        return "no 0x5455 field"
    return "; ".join(entry.extended.issues) or entry.extended.status


def _render_unified_order(view: TimeView) -> list[str]:
    unified = view.unified_order()
    lines = ["", "Unified order - reliable evidence only:"]
    if unified:
        lines.extend(
            f"  {rank}. {item.name} ({item.instant_utc}; {item.basis})"
            for rank, item in enumerate(unified, start=1)
        )
    else:
        lines.append("  No common reliable conversion basis was supplied.")
    return lines


def _render_text_conflicts(view: TimeView) -> list[str]:
    conflicts = view.zip_extended_conflicts()
    lines = ["", "Conflicting ZIP-date and extended-time pairs:"]
    if conflicts:
        lines.extend(
            f"  - ZIP order: {conflict.first_in_zip_date} before "
            f"{conflict.second_in_zip_date}; extended order: "
            f"{conflict.first_in_extended} before "
            f"{conflict.second_in_extended}"
            for conflict in conflicts
        )
    else:
        lines.append("  None among entries with provable extended timestamps.")
    return lines


def render_text(view: TimeView) -> str:
    lines = [f"Time view: {view.archive or '<zipfile>'}"]
    timezone_label = _timezone_label(view.dos_timezone)
    if timezone_label:
        lines.append(f"DOS-to-unified conversion timezone: {timezone_label}")
    lines.append("")
    lines.append("Selected entries:")
    for entry in view.entries:
        lines.append(f"#{entry.index} {entry.name}")
        lines.extend(_render_entry_details(entry))
    lines.extend(_render_zip_date_order(view))
    lines.extend(_render_extended_order(view))
    lines.extend(_render_unified_order(view))
    lines.extend(_render_text_conflicts(view))
    return "\n".join(lines) + "\n"


def _markdown_cell(value: Any) -> str:
    return str(value).replace("|", r"\|").replace("\n", " ")


def render_markdown(view: TimeView) -> str:
    lines = [f"# ZIP time view: {code_span(view.archive or '<zipfile>')}", ""]
    if view.dos_timezone is not None:
        label = _timezone_label(view.dos_timezone)
        lines.append(f"DOS conversion timezone: {code_span(label)}")
        lines.append("")
    lines.append(
        "| Index | Entry | Original ZIP date | Proven extended time | "
        "Extension status | Evidence |"
    )
    lines.append("|---:|---|---|---|---|---|")
    for entry in view.entries:
        if entry.provable_extended is not None:
            extended = entry.provable_extended
            extended_value = (
                f"{extended.modified_utc.isoformat()} (unix {extended.modified_unix})"
            )
            status = "valid"
            evidence = f"flags={extended.flags}"
        elif entry.extended is not None:
            extended_value = "null"
            issues = "; ".join(entry.extended.issues) or "no time"
            status = f"incomplete: {issues}"
            evidence = f"raw={entry.extended.raw_hex}"
        else:
            extended_value = "absent"
            status = "no extended field"
            evidence = ", ".join(entry.extra_field_ids) or "none"
        cells = (
            entry.index,
            code_span(entry.name),
            entry.zip_date_iso or entry.zip_date_time,
            extended_value,
            status,
            evidence,
        )
        lines.append("| " + " | ".join(_markdown_cell(cell) for cell in cells) + " |")

    zip_order = view.zip_date_order()
    extended_ordered, unresolved = view.extended_order()
    unified = view.unified_order()
    conflicts = view.zip_extended_conflicts()
    lines.extend(["", "## Order 1: original ZIP MS-DOS date", ""])
    lines.extend(
        f"{rank}. {code_span(entry.name)} - {entry.zip_date_iso}"
        for rank, entry in enumerate(zip_order, start=1)
    )
    lines.extend(["", "## Order 2: provable extended timestamp (0x5455 UTC)", ""])
    lines.extend(
        f"{rank}. {code_span(entry.name)} - "
        f"{entry.provable_extended.modified_utc.isoformat()}"
        for rank, entry in enumerate(extended_ordered, start=1)
    )
    if unresolved:
        lines.extend(["", "Unresolved (not assigned epoch 0 or borrowed time):", ""])
        lines.extend(f"- {code_span(entry.name)}" for entry in unresolved)
    lines.extend(["", "## Unified order", ""])
    if unified:
        lines.extend(
            f"{rank}. {code_span(item.name)} - {item.instant_utc} "
            f"({code_span(item.basis)})"
            for rank, item in enumerate(unified, start=1)
        )
    else:
        lines.append("No common reliable conversion basis was supplied.")
    lines.extend(["", "## Conflicting order review", ""])
    if conflicts:
        lines.extend(
            f"- ZIP: {code_span(conflict.first_in_zip_date)} before "
            f"{code_span(conflict.second_in_zip_date)}; extended: "
            f"{code_span(conflict.first_in_extended)} before "
            f"{code_span(conflict.second_in_extended)}."
            for conflict in conflicts
        )
    else:
        lines.append("No conflict among entries with provable extended timestamps.")
    return "\n".join(lines) + "\n"


def _parse_timezone(value: str) -> dt.tzinfo:
    if value.lower() == "local":
        local_timezone = dt.datetime.now().astimezone().tzinfo
        if local_timezone is None:
            raise argparse.ArgumentTypeError("local timezone is unavailable")
        return local_timezone
    if value.upper() in {"UTC", "Z"}:
        return dt.UTC
    if len(value) == 6 and value[0] in "+-" and value[3] == ":":
        sign = 1 if value[0] == "+" else -1
        hours = int(value[1:3])
        minutes = int(value[4:6])
        return dt.timezone(
            dt.timedelta(hours=sign * hours, minutes=sign * minutes), name=value
        )
    if len(value) == 5 and value[0] in "+-" and value[1:].isdigit():
        sign = 1 if value[0] == "+" else -1
        hours = int(value[1:3])
        minutes = int(value[3:5])
        return dt.timezone(
            dt.timedelta(hours=sign * hours, minutes=sign * minutes), name=value
        )
    try:
        from zoneinfo import ZoneInfo

        return ZoneInfo(value)
    except Exception as exc:
        raise argparse.ArgumentTypeError(f"invalid timezone {value!r}: {exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m zipp.timeview",
        description="Show separate ZIP DOS and provable extended timestamp views.",
    )
    parser.add_argument("archive", help="Path to the ZIP archive")
    parser.add_argument(
        "--name",
        action="append",
        default=[],
        help="Exact entry name to inspect; may be repeated.",
    )
    parser.add_argument(
        "--pattern",
        action="append",
        default=[],
        help="fnmatch pattern for entry names; may be repeated.",
    )
    parser.add_argument(
        "--dos-timezone",
        type=_parse_timezone,
        default=None,
        help="Timezone used only when converting naive DOS times to unified UTC.",
    )
    parser.add_argument(
        "--verify-directory-body",
        action="store_true",
        help="Read selected directory entries and report their body byte count.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "markdown", "json"),
        default="text",
        help="Output format (default: text).",
    )
    args = parser.parse_args(argv)
    view = build_time_view(
        args.archive,
        names=args.name or None,
        patterns=args.pattern or None,
        dos_timezone=args.dos_timezone,
        verify_directories=args.verify_directory_body,
    )
    if args.format == "json":
        print(render_json(view), end="")
    elif args.format == "markdown":
        print(render_markdown(view), end="")
    else:
        print(render_text(view), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
