import struct
import unittest
import uuid

from LnkParse3.extra.metadata import Metadata


def guid(value):
    return uuid.UUID(value).bytes_le


def typed(value_type, value=b"", padding=b"\x00\x00"):
    return struct.pack("<H", value_type) + padding + value


def lpws(value):
    encoded = (value + "\x00").encode("utf-16le")
    padding = b"\x00" * (-len(encoded) % 4)
    return struct.pack("<I", len(value) + 1) + encoded + padding


def integer_value(value):
    return struct.pack("<i", value)


def vector_i4(values):
    return struct.pack("<I", len(values)) + b"".join(integer_value(value) for value in values)


def vector_lpws(values):
    return struct.pack("<I", len(values)) + b"".join(lpws(value) for value in values)


def integer_item(property_id, typed_value):
    body = b"\x00" + typed_value
    return struct.pack("<II", 8 + len(body), property_id) + body


def string_item(name, typed_value):
    name_bytes = (name + "\x00").encode("utf-16le")
    body = struct.pack("<I", len(name_bytes)) + b"\x00" + name_bytes + typed_value
    return struct.pack("<I", 4 + len(body)) + body


def storage(format_id, value_items):
    body = guid(format_id) + b"".join(value_items) + b"\x00" * 4
    return struct.pack("<II", 8 + len(body), 0x53505331) + body


def metadata(*storages):
    body = b"".join(storages) + b"\x00" * 4
    return Metadata(indata=struct.pack("<II", 8 + len(body), 0xA0000009) + body)


class TestPropertyStoreFidelity(unittest.TestCase):
    def test_duplicate_ids_are_located_by_format_and_occurrence(self):
        format_a = "11111111-2222-3333-4444-555566667777"
        format_b = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEFFFF0000"
        store = metadata(
            storage(
                format_a,
                [
                    integer_item(7, typed(0x0003, integer_value(11))),
                    integer_item(7, typed(0x001F, lpws("first"))),
                    integer_item(7, typed(0x0003, integer_value(22))),
                ],
            ),
            storage(
                format_b,
                [
                    integer_item(7, typed(0x0003, integer_value(99))),
                    integer_item(7, typed(0x001F, lpws("second"))),
                ],
            ),
        )

        entries = store.entries()
        assert len(entries) == 5
        assert [entry.key for entry in entries] == [
            (format_a, 7, 0),
            (format_a, 7, 1),
            (format_a, 7, 2),
            (format_b, 7, 0),
            (format_b, 7, 1),
        ]
        assert [entry["value"] for entry in entries] == [11, "first", 22, 99, "second"]
        assert [entry["value_type"] for entry in entries] == [
            "VT_I4",
            "VT_LPWSTR",
            "VT_I4",
            "VT_I4",
            "VT_LPWSTR",
        ]

        fidelity = store.as_fidelity_dict()
        assert len(fidelity) == 5
        assert fidelity[(format_b, 7, 1)]["value"] == "second"

        summary = store.as_dict()
        assert [len(item["serialized_property_values"]) for item in summary["property_store"]] == [
            3,
            2,
        ]

    def test_vectors_unknown_types_and_string_errors_are_item_scoped(self):
        format_id = "12345678-1234-5678-9ABC-DEF012345678"
        broken_string = typed(0x001F, struct.pack("<I", 2) + "AB".encode("utf-16le"))
        bad_padding = struct.pack("<I", 3) + "AB\x00".encode("utf-16le") + b"\xff\xff"
        bad_typed_padding = typed(0x0003, integer_value(5), padding=b"\xff\xff")
        store = metadata(
            storage(
                format_id,
                [
                    integer_item(1, typed(0x1003, vector_i4([1, 2, 3]))),
                    integer_item(2, typed(0x101F, vector_lpws(["a", "bc"]))),
                    integer_item(3, typed(0x7777, b"\xde\xad\xbe\xef")),
                    integer_item(4, broken_string),
                    integer_item(5, typed(0x001F, bad_padding)),
                    integer_item(6, bad_typed_padding),
                    integer_item(7, typed(0x0003, integer_value(42))),
                ],
            )
        )

        entries = store.entries()
        assert entries[0]["value"] == [1, 2, 3]
        assert entries[1]["value"] == ["a", "bc"]
        assert entries[2]["value"] == "deadbeef"
        assert entries[2].raw_value == b"\xde\xad\xbe\xef"
        assert entries[2].raw_range is not None
        assert "null terminated" in entries[3]["error"]
        assert "padding" in entries[4]["error"]
        assert "padding" in entries[5]["error"]
        assert entries[3]["value"] == "AB"
        assert entries[4]["value"] == "AB"
        assert entries[5]["value"] == 5
        assert entries[6]["value"] == 42
        assert "error" not in entries[6]

        # The legacy summary must still contain every duplicate, even when the
        # values cannot be interpreted by its narrower value model.
        summary = store.as_dict()
        assert len(summary["property_store"][0]["serialized_property_values"]) == 7


if __name__ == "__main__":
    unittest.main()
