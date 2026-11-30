import struct

import pytest

from dnfile import base, heapaudit, stream


STREAM_FORMAT = ("IMAGE_CLR_STREAM", ["I,Offset", "I,Size", "12s,Name"])


def make_heap(cls, data, name, declared_size=None):
    name_bytes = name + b"\x00" * (12 - len(name))
    struct_obj = base.StreamStruct(STREAM_FORMAT)
    struct_obj.__unpack__(
        struct.pack(
            "<II12s",
            0,
            len(data) if declared_size is None else declared_size,
            name_bytes,
        )
    )
    return cls(0, struct_obj, data)


def test_unterminated_string_keeps_last_visible_byte():
    heap = make_heap(stream.StringsHeap, b"Hello", b"#Strings")

    item = heap.get(0)
    assert item is not None
    assert item.raw_data == b"Hello"
    assert item.value == "Hello"
    assert item.terminated is False
    assert item.delimiter is None

    check = heap.check_index(0)
    assert check.status == "unterminated"
    assert check.visible is True
    assert check.fully_visible is False
    assert check.terminator_offset is None


def test_truncated_heap_is_distinct_from_unterminated_heap():
    heap = make_heap(stream.StringsHeap, b"\x00Foo", b"#Strings", declared_size=20)

    check = heap.check_index(1)
    assert check.status == "truncated"
    assert check.raw_data == b"Foo"
    assert check.declared_size == 20
    assert check.available_size == 4


def test_suffix_sharing_is_legal_and_located():
    heap = make_heap(stream.StringsHeap, b"\x00FooBar\x00Baz\x00", b"#Strings")

    check = heap.check_index(4)
    assert check.status == "tail_shared"
    assert check.value == "Bar"
    assert check.raw_data == b"Bar"
    assert check.shares_tail_with == 1
    assert check.terminator_offset == 7
    assert check.delimiter == b"\x00"


def test_string_index_past_heap_is_out_of_bounds():
    heap = make_heap(stream.StringsHeap, b"\x00Foo\x00", b"#Strings")

    with pytest.raises(IndexError):
        heap.get(5)

    check = heap.check_index(5)
    assert check.status == "out_of_bounds"
    assert check.visible is False
    assert check.raw_data == b""


def test_guid_index_base_is_one_and_zero_is_absent():
    heap = make_heap(stream.GuidHeap, bytes(range(16)), b"#GUID")

    assert heap.check_index(0).status == "absent"
    assert heap.check_index(1).status == "canonical"
    assert heap.check_index(2).status == "out_of_bounds"


def test_blob_payload_truncation_is_reported():
    heap = make_heap(stream.BlobHeap, b"\x05abc", b"#Blob", declared_size=20)

    check = heap.check_index(0)
    assert check.status == "truncated"
    assert check.raw_data == b"\x05abc"
    assert check.fully_visible is False


def test_valid_blob_does_not_consume_following_entries():
    heap = make_heap(stream.BlobHeap, b"\x03abc\x02de", b"#Blob")

    item = heap.get(0)
    assert item is not None
    assert item.raw_data == b"\x03abc"
    assert item.value_bytes() == b"abc"
    assert item.truncated is False

    item = heap.get(4)
    assert item is not None
    assert item.value_bytes() == b"de"


def test_user_string_zero_is_empty_not_a_missing_flag():
    heap = make_heap(stream.UserStringHeap, b"\x00\x05A\x00B\x00\x00", b"#US")

    assert heap.check_index(0).status == "empty"
    assert heap.check_index(1).status == "canonical"


class _RowStruct:
    TypeName_StringIndex = 4
    Signature_BlobIndex = 0

    def get_file_offset(self):
        return 0x20


class _Row:
    _struct_strings = {"TypeName_StringIndex": "TypeName"}
    _struct_blobs = {"Signature_BlobIndex": "Signature"}
    _str_offsz = 2
    _guid_offsz = 2
    _blob_offsz = 2
    _data = b"row-bytes"
    struct = _RowStruct()

    def __init__(self, strings):
        self.TypeName = strings.get(4)


def make_pe(strings_heap, row):
    class Table:
        name = "TypeDef"
        row_size = len(_Row._data)
        _table_data = _Row._data
        rows = [row]

    class MDTables:
        tables_list = [Table()]

    class Metadata:
        streams_list = [strings_heap]

    class Net:
        metadata = Metadata()
        mdtables = MDTables()
        strings = strings_heap
        guids = None
        blobs = None

    class PE:
        net = Net()

    return PE()


def test_audit_keeps_independent_findings_when_a_heap_is_missing():
    strings_heap = make_heap(stream.StringsHeap, b"\x00FooBar\x00", b"#Strings")

    result = heapaudit.audit_pe(make_pe(strings_heap, _Row(strings_heap)))

    assert len(result["references"]) == 1
    reference = result["references"][0]
    assert reference["status"] == "tail_shared"
    assert reference["parser_matches_segment"] is True
    assert reference["raw_row"] == _Row._data.hex()
    assert reference["delimiter"] == "00"
    assert any("#Blob heap unavailable" in error for error in result["errors"])


def test_audit_detects_parser_using_a_different_segment():
    strings_heap = make_heap(stream.StringsHeap, b"\x00FooBar\x00Baz\x00", b"#Strings")
    row = _Row(strings_heap)
    row.TypeName = strings_heap.get(8)

    result = heapaudit.audit_pe(make_pe(strings_heap, row))

    reference = result["references"][0]
    assert reference["raw_index"] == 4
    assert reference["status"] == "tail_shared"
    assert reference["parser_offset"] == 8
    assert reference["parser_matches_segment"] is False
