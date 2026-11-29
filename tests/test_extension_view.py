from __future__ import annotations

from unittest.mock import Mock

from dissect.etl.c_etl import c_etl
from dissect.etl.headers.event import (
    EventHeader,
    build_extension_view,
    export_extension_view,
    read_extension_view,
    verify_extension_view_bytes,
)
from dissect.etl.headers.headers import Marker


def extended_item(ext_type: int, data: bytes, size: int | None = None, reserved1: int = 0) -> bytes:
    item_size = size if size is not None else ((len(data) + 8 + 7) // 8) * 8
    item = c_etl.EventHeaderExtendedDataItemHeader(
        Size=item_size,
        ExtType=ext_type,
        Reserved1=reserved1,
        DataSize=len(data),
        Data=data,
    ).dumps()
    return item + b"\x00" * (item_size - len(item))


def create_event_header(payload: bytes, event_size: int | None = None) -> EventHeader:
    total_size = event_size if event_size is not None else 0x50 + len(payload)
    base_header = bytearray(
        c_etl.EventHeader(
            Size=total_size,
            Marker=0xC013,
            Flags=1,
            EventProperty=0,
            ThreadId=7,
            ProcessId=9,
            TimeDelta=11,
            ProviderId=b"\x01" * 16,
            Id=13,
            Version=0,
            Channel=0,
            Level=4,
            OpCode=0,
            Task=0,
            Keywords=0,
            ProcessorTime=0,
            ActivityId=b"\x02" * 16,
        ).dumps()
    )
    return EventHeader(Marker(0xC0130000 | total_size), memoryview(base_header + payload), Mock())


def create_event_bytes(payload: bytes, event_size: int | None = None) -> bytes:
    total_size = event_size if event_size is not None else 0x50 + len(payload)
    base_header = c_etl.EventHeader(
        Size=total_size,
        Marker=0xC013,
        Flags=1,
        EventProperty=0,
        ThreadId=7,
        ProcessId=9,
        TimeDelta=11,
        ProviderId=b"\x01" * 16,
        Id=13,
        Version=0,
        Channel=0,
        Level=4,
        OpCode=0,
        Task=0,
        Keywords=0,
        ProcessorTime=0,
        ActivityId=b"\x02" * 16,
    ).dumps()
    return bytes(base_header + payload)


def normal_payload() -> bytes:
    related_guid = b"\x10" * 16
    parent_guid = b"\x20" * 16
    return b"".join(
        [
            extended_item(3, b"\x00\x00\x00\x00"),
            extended_item(3, b"\x01\x00\x00\x00", reserved1=0x11),
            extended_item(0x2A, b"unknown-bytes", size=24),
            extended_item(3, b""),
            extended_item(1, related_guid),
            extended_item(4, b"\x03\x00\x00\x00\x04\x00\x00\x00" + parent_guid),
        ]
    )


def test_extension_view_preserves_order_padding_references_and_unknown_items() -> None:
    payload = normal_payload()
    event_bytes = create_event_bytes(payload)
    header = create_event_header(payload)

    view = build_extension_view(header)
    assert header.extension_view() == view

    assert [item["Order"] for item in view["Items"]] == [0, 1, 2, 3, 4, 5]
    assert [item["ExtTypeValue"] for item in view["Items"]] == [3, 3, 0x2A, 3, 1, 4]
    assert view["Items"][0]["Status"] == "collected"
    assert view["Items"][2]["Status"] == "unrecognized"
    assert view["Items"][2]["InterpretedData"] is None
    assert view["Items"][3]["Status"] == "empty"
    assert view["Items"][3]["InterpretedData"] == {"SessionId": None}
    assert len(view["AlignmentPadding"]) == 3
    assert view["AlignmentPadding"][0]["ParentItemIndex"] == 0
    assert view["AlignmentPadding"][0]["ByteSource"]["Hex"] == "00000000"

    references = [reference for item in view["Items"] for reference in item["References"]]
    assert [reference["Kind"] for reference in references] == ["related_activity_id", "parent_activity_id"]
    assert references[0]["ByteSource"]["EventOffset"] == 0x50 + 4 * 16 + 8
    assert references[1]["ByteSource"]["EventOffset"] == 0x50 + 6 * 16 + 8

    verify_extension_view_bytes(view, event_bytes)
    exported = header.export_extension_view()
    restored = read_extension_view(exported)
    verify_extension_view_bytes(restored, event_bytes)


def test_extension_view_marks_local_truncation_as_uncollected() -> None:
    payload = normal_payload()
    truncated_event_size = 0x50 + 5 * 16 + 16
    truncated_payload = payload[: truncated_event_size - 0x50]
    event_bytes = create_event_bytes(truncated_payload, event_size=truncated_event_size)
    header = create_event_header(truncated_payload, event_size=truncated_event_size)

    view = build_extension_view(header)

    assert [item["Status"] for item in view["Items"][:3]] == ["collected", "collected", "unrecognized"]
    assert view["Items"][3]["Status"] == "empty"
    truncated_item = view["Items"][5]
    assert truncated_item["Truncated"] is True
    assert truncated_item["Status"] == "uncollected"
    assert truncated_item["InterpretedData"] is None
    assert truncated_item["ExtTypeValue"] == 4
    assert truncated_item["ByteSource"]["Length"] == 8
    assert truncated_item["DataSource"]["Length"] == 0
    assert view["TrailingData"] == []

    exported = export_extension_view(header)
    restored = read_extension_view(exported)
    verify_extension_view_bytes(restored, event_bytes)
    assert restored["Items"][3]["Status"] == "empty"
    assert restored["Items"][2]["Status"] == "unrecognized"
    assert restored["Items"][5]["Status"] == "uncollected"


def test_partial_extension_header_is_retained_as_uncollected() -> None:
    payload = normal_payload() + b"\x10\x00\x01\x00"
    event_bytes = create_event_bytes(payload)
    header = create_event_header(payload)

    view = build_extension_view(header)

    partial_item = view["Items"][-1]
    assert partial_item["Category"] == "partial_header"
    assert partial_item["Status"] == "uncollected"
    verify_extension_view_bytes(view, event_bytes)
