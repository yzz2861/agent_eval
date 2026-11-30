import os
import tempfile
import unittest
from datetime import datetime
from datetime import timezone

import LnkParse3
from LnkParse3.time_evidence import SOURCE_CONTAINER
from LnkParse3.time_evidence import SOURCE_FILE_METADATA
from LnkParse3.time_evidence import SOURCE_TARGET


def _encode_filetime(dt):
    epoch = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return int((dt - epoch).total_seconds() * 10_000_000)


def _encode_dos_datetime(dt):
    date = ((dt.year - 1980) << 9) | (dt.month << 5) | dt.day
    time = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    return (time << 16) | date


# A real epoch: 2020-05-04 12:34:56 UTC, representable exactly in DOS time.
ITEM_MTIME = datetime(2020, 5, 4, 12, 34, 56, tzinfo=timezone.utc)
CREATION_TIME = datetime(2021, 1, 2, 3, 4, 6, tzinfo=timezone.utc)
WRITE_TIME = datetime(2021, 2, 3, 4, 5, 6, tzinfo=timezone.utc)


def build_sample(access_time=0):
    """Minimal LNK: header + one File entry shell item + terminal block.

    The header access time is zero (empty source field) while the shell
    item carries a real DOS timestamp.
    """
    header = b""
    header += (0x4C).to_bytes(4, "little")
    header += bytes.fromhex("0114020000000000c000000000000046")  # LinkCLSID
    header += (0x81).to_bytes(4, "little")  # HasTargetIDList | IsUnicode
    header += (0x20).to_bytes(4, "little")  # FILE_ATTRIBUTE_ARCHIVE
    header += _encode_filetime(CREATION_TIME).to_bytes(8, "little")
    header += access_time.to_bytes(8, "little")
    header += _encode_filetime(WRITE_TIME).to_bytes(8, "little")
    header += (0).to_bytes(4, "little")  # FileSize
    header += (0).to_bytes(4, "little")  # IconIndex
    header += (1).to_bytes(4, "little")  # ShowCommand
    header += (0).to_bytes(2, "little")  # HotKey
    header += b"\x00" * 10  # Reserved1..3

    shell_item = bytes([0x32, 0x00])  # File entry, ASCII strings
    shell_item += (1234).to_bytes(4, "little")  # FileSize
    shell_item += _encode_dos_datetime(ITEM_MTIME).to_bytes(4, "little")
    shell_item += (0x20).to_bytes(2, "little")  # FileAttributeFlags
    shell_item += b"file.txt\x00"  # PrimaryName
    item_id = (2 + len(shell_item)).to_bytes(2, "little") + shell_item
    id_list = item_id + b"\x00\x00"  # TerminalID
    targets = len(id_list).to_bytes(2, "little") + id_list

    return header + targets + b"\x00\x00\x00\x00"  # TerminalBlock


class TestTimeEvidence(unittest.TestCase):
    def test_provenance_of_each_source(self):
        lnk = LnkParse3.lnk_file(indata=build_sample())

        by_field = {entry.field: entry for entry in lnk.time_evidence()}

        self.assertEqual(by_field["header.creation_time"].source, SOURCE_TARGET)
        self.assertEqual(by_field["header.creation_time"].timestamp, CREATION_TIME)
        self.assertEqual(by_field["header.write_time"].source, SOURCE_TARGET)
        self.assertEqual(by_field["header.write_time"].timestamp, WRITE_TIME)

        # The empty source field stays empty -- no fabricated value.
        self.assertEqual(by_field["header.access_time"].source, SOURCE_TARGET)
        self.assertIsNone(by_field["header.access_time"].timestamp)

        # The real epoch recorded inside the container is parsed.
        item = by_field["target.items[0].modification_time"]
        self.assertEqual(item.source, SOURCE_CONTAINER)
        self.assertEqual(item.timestamp, ITEM_MTIME)

    def test_timeline_does_not_order_empty_fields(self):
        lnk = LnkParse3.lnk_file(indata=build_sample())

        timeline = lnk.timeline()

        event_fields = [entry.field for entry in timeline["events"]]
        undated_fields = [entry.field for entry in timeline["undated"]]

        # The null access time gets no position in the ordered events.
        self.assertNotIn("header.access_time", event_fields)
        self.assertIn("header.access_time", undated_fields)

        # Dated entries are sorted by their actual timestamps.
        self.assertEqual(
            event_fields,
            [
                "target.items[0].modification_time",
                "header.creation_time",
                "header.write_time",
            ],
        )

    def test_file_metadata_is_attached_at_read_time(self):
        with tempfile.NamedTemporaryFile(suffix=".lnk", delete=False) as tmp:
            tmp.write(build_sample())
            tmp_path = tmp.name
        self.addCleanup(os.unlink, tmp_path)

        with open(tmp_path, "rb") as fhandle:
            lnk = LnkParse3.lnk_file(fhandle=fhandle)

        metadata_fields = {
            entry.field for entry in lnk.time_evidence() if entry.source == SOURCE_FILE_METADATA
        }
        self.assertIn("file_metadata.modified_time", metadata_fields)
        self.assertIn("file_metadata.accessed_time", metadata_fields)
        self.assertIn("file_metadata.metadata_changed_time", metadata_fields)

        # Parsing from raw bytes attaches no filesystem metadata.
        lnk = LnkParse3.lnk_file(indata=build_sample())
        self.assertEqual(lnk.file_metadata, {})


if __name__ == "__main__":
    unittest.main()
