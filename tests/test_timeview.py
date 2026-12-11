import contextlib
import datetime as dt
import io
import json
import pathlib
import random
import struct
import tempfile
import unittest
import zipfile

from zipp.timeview import (
    build_time_view,
    main,
    parse_extended_timestamp,
    render_json,
    render_markdown,
    render_text,
)

UTC = dt.UTC
PLUS_EIGHT = dt.timezone(dt.timedelta(hours=8), name="+08:00")

FIRST_IMAGE = "camera/IMG_0001.JPG"
SECOND_IMAGE = "camera/IMG_0002.JPG"
CAMERA_DIRECTORY = "camera/"
TARGET_NAMES = [FIRST_IMAGE, SECOND_IMAGE, CAMERA_DIRECTORY]

FIRST_EXTENDED_EPOCH = int(dt.datetime(2026, 12, 11, 1, 0, 0, tzinfo=UTC).timestamp())
SECOND_EXTENDED_EPOCH = FIRST_EXTENDED_EPOCH + 3600
INCOMPLETE_EXTENDED_FIELD = struct.pack("<HHB", 0x5455, 1, 0x01)


def extended_field(epoch: int) -> bytes:
    return struct.pack("<HHBI", 0x5455, 5, 0x01, epoch)


def build_camera_archive() -> bytes:
    archive = io.BytesIO()
    random_source = random.Random(20261211)
    with zipfile.ZipFile(archive, mode="w", compression=zipfile.ZIP_STORED) as zf:
        first = zipfile.ZipInfo(FIRST_IMAGE, (2026, 12, 11, 10, 0, 0))
        first.extra = extended_field(FIRST_EXTENDED_EPOCH)
        zf.writestr(first, b"first-camera-image")

        second = zipfile.ZipInfo(SECOND_IMAGE, (2026, 12, 11, 9, 0, 0))
        second.extra = extended_field(SECOND_EXTENDED_EPOCH)
        zf.writestr(second, b"second-camera-image")

        directory = zipfile.ZipInfo(CAMERA_DIRECTORY, (2026, 12, 11, 8, 30, 0))
        directory.extra = INCOMPLETE_EXTENDED_FIELD
        zf.writestr(directory, b"")

        for index in range(96):
            member = zipfile.ZipInfo(
                f"bulk/large-{index:03d}.bin",
                (2025, 6, 1, 12, 0, 0),
            )
            zf.writestr(member, random_source.randbytes(64 * 1024))
    return archive.getvalue()


class CountingBytesIO(io.BytesIO):
    def __init__(self, data: bytes):
        super().__init__(data)
        self.read_calls = 0
        self.read_bytes = 0
        self.ranges: list[tuple[int, int]] = []

    def read(self, size: int | None = -1) -> bytes:
        start = self.tell()
        data = super().read(size)
        self.read_calls += 1
        self.read_bytes += len(data)
        self.ranges.append((start, start + len(data)))
        return data


class ExtendedTimestampParserTests(unittest.TestCase):
    def test_valid_extended_timestamp(self):
        parsed = parse_extended_timestamp(extended_field(1_700_000_000))
        assert parsed is not None
        self.assertEqual(parsed.status, "valid")
        self.assertEqual(parsed.flags, 1)
        self.assertEqual(parsed.modified_unix, 1_700_000_000)
        self.assertEqual(
            parsed.modified_utc,
            dt.datetime(2023, 11, 14, 22, 13, 20, tzinfo=UTC),
        )

    def test_incomplete_extended_timestamp_is_not_zero(self):
        parsed = parse_extended_timestamp(INCOMPLETE_EXTENDED_FIELD)
        assert parsed is not None
        self.assertEqual(parsed.status, "incomplete")
        self.assertEqual(parsed.flags, 1)
        self.assertIsNone(parsed.modified_unix)
        self.assertIn("truncated_modified_timestamp", parsed.issues)

    def test_flags_without_time_is_incomplete(self):
        parsed = parse_extended_timestamp(struct.pack("<HHB", 0x5455, 1, 0))
        assert parsed is not None
        self.assertEqual(parsed.status, "incomplete")
        self.assertIsNone(parsed.modified_unix)
        self.assertIn("modification_time_flag_not_set", parsed.issues)

    def test_missing_extended_field(self):
        self.assertIsNone(parse_extended_timestamp(b""))
        self.assertIsNone(parse_extended_timestamp(struct.pack("<HH", 0x000A, 0)))


class CameraTimeViewTests(unittest.TestCase):
    archive_bytes = build_camera_archive()

    def test_fixture_has_three_targets_and_96_large_members(self):
        with zipfile.ZipFile(io.BytesIO(self.archive_bytes)) as zf:
            infos = zf.infolist()
            self.assertEqual(len(infos), 99)
            self.assertEqual(
                sum(info.filename.startswith("bulk/") for info in infos), 96
            )
            self.assertEqual(zf.getinfo(CAMERA_DIRECTORY).file_size, 0)

    def test_separate_views_conflict_orders_and_empty_directory_body(self):
        tracking = CountingBytesIO(self.archive_bytes)
        with zipfile.ZipFile(tracking) as zf:
            bulk_ranges = []
            for info in zf.infolist():
                if info.filename.startswith("bulk/"):
                    local_header_size = (
                        30 + len(info.filename.encode("utf-8")) + len(info.extra)
                    )
                    data_start = info.header_offset + local_header_size
                    bulk_ranges.append((data_start, data_start + info.file_size))
            opened_names = []
            original_open = zf.open

            def tracking_open(*args, **kwargs):
                member = args[0] if args else kwargs.get("name")
                opened_names.append(getattr(member, "filename", member))
                return original_open(*args, **kwargs)

            zf.open = tracking_open
            tracking.read_calls = 0
            tracking.read_bytes = 0
            tracking.ranges.clear()
            view = build_time_view(
                zf,
                TARGET_NAMES,
                dos_timezone=PLUS_EIGHT,
                verify_directories=True,
            )

        for read_start, read_end in tracking.ranges:
            for bulk_start, bulk_end in bulk_ranges:
                self.assertFalse(
                    read_start < bulk_end and bulk_start < read_end,
                    "metadata inspection read a large member body: "
                    f"read={(read_start, read_end)} bulk={(bulk_start, bulk_end)}",
                )
        self.assertEqual(opened_names, [CAMERA_DIRECTORY])
        self.assertEqual(len(view.entries), 3)
        by_name = {entry.name: entry for entry in view.entries}
        first = by_name[FIRST_IMAGE]
        second = by_name[SECOND_IMAGE]
        directory = by_name[CAMERA_DIRECTORY]

        self.assertEqual(first.zip_date_time, (2026, 12, 11, 10, 0, 0))
        self.assertEqual(second.zip_date_time, (2026, 12, 11, 9, 0, 0))
        self.assertEqual(directory.zip_date_time, (2026, 12, 11, 8, 30, 0))
        self.assertEqual(first.extended.status, "valid")
        self.assertEqual(first.extended.modified_unix, FIRST_EXTENDED_EPOCH)
        self.assertEqual(second.extended.status, "valid")
        self.assertEqual(second.extended.modified_unix, SECOND_EXTENDED_EPOCH)
        self.assertEqual(directory.extended.status, "incomplete")
        self.assertIsNone(directory.extended.modified_unix)
        self.assertEqual(directory.directory_body_bytes, 0)
        self.assertTrue(directory.is_directory)

        zip_order = [entry.name for entry in view.zip_date_order()]
        self.assertEqual(zip_order, [CAMERA_DIRECTORY, SECOND_IMAGE, FIRST_IMAGE])
        extended_ordered, unresolved = view.extended_order()
        self.assertEqual(
            [entry.name for entry in extended_ordered],
            [FIRST_IMAGE, SECOND_IMAGE],
        )
        self.assertEqual([entry.name for entry in unresolved], [CAMERA_DIRECTORY])
        self.assertEqual(
            [item.name for item in view.unified_order()],
            [CAMERA_DIRECTORY, FIRST_IMAGE, SECOND_IMAGE],
        )

        conflicts = view.zip_extended_conflicts()
        self.assertEqual(len(conflicts), 1)
        conflict = conflicts[0]
        self.assertEqual(
            (conflict.first_in_zip_date, conflict.second_in_zip_date),
            (SECOND_IMAGE, FIRST_IMAGE),
        )
        self.assertEqual(
            (conflict.first_in_extended, conflict.second_in_extended),
            (FIRST_IMAGE, SECOND_IMAGE),
        )

        payload = json.loads(render_json(view))
        self.assertEqual(payload["orders"]["zip_date"], zip_order)
        self.assertEqual(
            payload["orders"]["extended_timestamp"]["ordered"],
            [FIRST_IMAGE, SECOND_IMAGE],
        )
        self.assertEqual(
            payload["orders"]["extended_timestamp"]["unresolved"],
            [CAMERA_DIRECTORY],
        )
        directory_payload = payload["entries"][2]
        self.assertIsNone(directory_payload["extended_timestamp"]["modified_unix"])
        self.assertEqual(
            directory_payload["extended_timestamp"]["status"], "incomplete"
        )
        self.assertEqual(directory_payload["directory_body_bytes_read"], 0)

        text_output = render_text(view)
        self.assertIn("Order 1 - ZIP MS-DOS date tuple", text_output)
        self.assertIn("truncated_modified_timestamp", text_output)
        self.assertIn("unresolved: camera/", text_output)
        markdown_output = render_markdown(view)
        self.assertIn("incomplete: truncated_modified_timestamp", markdown_output)

    def test_cli_json_only_queries_named_entries(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            archive_path = pathlib.Path(temporary_directory) / "camera.zip"
            archive_path.write_bytes(self.archive_bytes)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                return_code = main([
                    str(archive_path),
                    "--name",
                    FIRST_IMAGE,
                    "--name",
                    SECOND_IMAGE,
                    "--name",
                    CAMERA_DIRECTORY,
                    "--dos-timezone",
                    "+08:00",
                    "--verify-directory-body",
                    "--format",
                    "json",
                ])
            self.assertEqual(return_code, 0)
            payload = json.loads(output.getvalue())
            self.assertEqual(
                [entry["name"] for entry in payload["entries"]], TARGET_NAMES
            )
            self.assertEqual(payload["dos_timezone"], "UTC+08:00")
            self.assertEqual(
                payload["orders"]["zip_date"],
                [CAMERA_DIRECTORY, SECOND_IMAGE, FIRST_IMAGE],
            )
