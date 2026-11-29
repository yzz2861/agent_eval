from __future__ import annotations

import json
from collections.abc import Mapping
from enum import IntEnum
from struct import unpack_from
from typing import TYPE_CHECKING, Any
from uuid import UUID

from dissect.util.sid import read_sid

from dissect.etl.c_etl import c_etl
from dissect.etl.exceptions import ExtendedDataItemException
from dissect.etl.headers.headers import Header

if TYPE_CHECKING:
    from dissect.cstruct import CharArray


def read_uuid(data: bytes) -> UUID:
    uuid_data = c_etl.char[16](data)
    return UUID(bytes_le=uuid_data)


def read_instance_info(data: bytes) -> dict[str, Any]:
    instance_info = c_etl.EVENT_HEADER_EXT_TYPE_ITEM_INSTANCE(data)
    output_dict = instance_info.__values__
    parent_guid = read_uuid(output_dict.get("ParentGuid"))
    output_dict["ParentGuid"] = f"{parent_guid}"
    return output_dict


def read_stack_trace(data: bytes) -> dict[str, Any]:
    return c_etl.EVENT_HEADER_EXT_TYPE_STACK_TRACE32(data).__values__


def read_stack_trace64(data: bytes) -> dict[str, Any]:
    return c_etl.EVENT_HEADER_EXT_TYPE_STACK_TRACE64(data).__values__


def read_provider_traits(data: bytes) -> dict[str, Any]:
    provider_traits = c_etl.EVENT_HEADER_EXT_TYPE_PROVIDER_TRAIT(data)
    output_dict = provider_traits.__values__
    trait_offset = len(provider_traits)
    traits = []
    while trait_offset < provider_traits.TraitSize:
        trait = c_etl.TRAIT(data[trait_offset:])
        traits.append(trait.__values__)
        trait_offset += trait.TraitSize
    return {**output_dict, "Traits": traits}


class EventDescriptor:
    """An representation of the Event data in a event header."""

    __slots__ = [
        "channel",
        "id",
        "keywords",
        "level",
        "opcode",
        "task",
        "version",
    ]

    def __init__(self, header: Header):
        self.id = header.Id
        self.version = header.Version
        self.channel = header.Channel
        self.level = header.Level
        self.opcode = header.OpCode
        self.task = header.Task
        self.keywords = header.Keywords


class ExtType(IntEnum):
    RELATED_ACTIVITY_ID = 0x1
    SID = 0x2
    TS_ID = 0x3
    INSTANCE_INFO = 0x4
    STACK_TRACE32 = 0x5
    STACK_TRACE64 = 0x6
    PEBS_INDEX = 0x7
    PMC_COUNTERS = 0x8
    PSM_KEY = 0x9
    EVENT_KEY = 0xA
    EVENT_SCHEMA_TL = 0xB
    PROV_TRAITS = 0xC
    PROCESS_START_KEY = 0xD
    TYPE_MAX = 0xE
    UNKNOWN = 0x0


EXTENDED_DATA_READERS = {
    ExtType.RELATED_ACTIVITY_ID: lambda x: {"Guid": f"{read_uuid(x)}"},
    ExtType.SID: lambda x: {"Sid": read_sid(x)},
    ExtType.TS_ID: lambda x: {"SessionId": c_etl.uint32(x)},
    ExtType.INSTANCE_INFO: read_instance_info,
    ExtType.STACK_TRACE32: read_stack_trace,
    ExtType.STACK_TRACE64: read_stack_trace64,
    ExtType.PEBS_INDEX: lambda x: {"PebsIndex": c_etl.uint32(x)},
    ExtType.PMC_COUNTERS: lambda x: {"PmcCounters": c_etl.uint64[len(x) // 8](x)},
    ExtType.PSM_KEY: lambda x: {"PsmKey": c_etl.uint64(x)},
    ExtType.EVENT_KEY: lambda x: {"EventKey": c_etl.uint64(x)},
    ExtType.EVENT_SCHEMA_TL: lambda x: {"EventSchema": c_etl.char[len(x)](x)},
    ExtType.PROV_TRAITS: read_provider_traits,
    ExtType.PROCESS_START_KEY: lambda x: {"ProcessStartKey": c_etl.uint64(x)},
    ExtType.TYPE_MAX: lambda x: {"Max": c_etl.char[len(x)](x)},
}


class EventHeaderExtendedDataItem:
    """Loads an extended data item from payload."""

    __slots__ = [
        "data",
        "data_size",
        "ext_type",
        "linkage",
        "padding_size",
        "payload_offset",
        "raw_data",
        "raw_ext_type",
        "raw_item",
        "reserved1",
        "reserved2",
        "size",
    ]

    def __init__(self, payload: bytes):
        header = c_etl.EventHeaderExtendedDataItemHeader(payload)
        self.size = header.Size
        self.raw_ext_type = header.ExtType
        self.ext_type = self._extension_type(header.ExtType)
        self.reserved1 = header.Reserved1
        self.data_size = header.DataSize
        self.raw_data = header.Data
        self.data = (
            EMPTY_INTERPRETED_DATA.get(self.ext_type, {})
            if self.data_size == 0
            else self._read_extension_type(self.ext_type, header.Data)
        )
        self.raw_item = bytes(payload[: self.size])
        self.linkage = 0
        self.reserved2 = 0
        self.payload_offset = 0
        self.padding_size = self.size - 8 - self.data_size

        self.validate_header()

    def validate_header(self) -> None:
        if self.size < 8:
            raise ExtendedDataItemException("DataItem size smaller than 8 bytes.")

        if self.size % 8:
            raise ExtendedDataItemException("DataItem size not aligned with 8 bytes.")

        if self.data_size > self.size - 8:
            raise ExtendedDataItemException("Data size larger than DataItem size.")

    def _extension_type(self, item_type: int) -> ExtType:
        try:
            return ExtType(item_type)
        except ValueError:
            return ExtType.UNKNOWN

    def _read_extension_type(self, ext_type: ExtType, data: CharArray) -> dict[str, Any]:
        reader = EXTENDED_DATA_READERS.get(ext_type)
        return reader(data) if reader else {}

    def __getattr__(self, name: str) -> Any:
        try:
            return object.__getattribute__(self, name)
        except AttributeError:
            pass
        return self.data.get(name)

    def __repr__(self) -> str:
        return (
            f"<EventHeaderExtendedDataItem Size={self.size} Reserved1={self.reserved1} ExtType={self.ext_type} "
            f"Linkage={self.linkage} Reserved2={self.reserved2} DataSize={self.data_size}>"
        )


EXTENSION_VIEW_VERSION = 1
EXTENSION_CATEGORY_ITEM = "extension_item"
EXTENSION_CATEGORY_PADDING = "alignment_padding"
EXTENSION_CATEGORY_TRAILING_DATA = "trailing_data"
EXTENSION_CATEGORY_PARTIAL_HEADER = "partial_header"

STATUS_COLLECTED = "collected"
STATUS_EMPTY = "empty"
STATUS_UNRECOGNIZED = "unrecognized"
STATUS_UNCOLLECTED = "uncollected"
STATUS_INTERPRETATION_ERROR = "interpretation_error"

EMPTY_INTERPRETED_DATA = {
    ExtType.RELATED_ACTIVITY_ID: {"Guid": None},
    ExtType.SID: {"Sid": None},
    ExtType.TS_ID: {"SessionId": None},
    ExtType.INSTANCE_INFO: {"InstanceId": None, "ParentInstanceId": None, "ParentGuid": None},
    ExtType.STACK_TRACE32: {"MatchId": None, "Address": []},
    ExtType.STACK_TRACE64: {"MatchId": None, "Address": []},
    ExtType.PEBS_INDEX: {"PebsIndex": None},
    ExtType.PMC_COUNTERS: {"PmcCounters": []},
    ExtType.PSM_KEY: {"PsmKey": None},
    ExtType.EVENT_KEY: {"EventKey": None},
    ExtType.EVENT_SCHEMA_TL: {"EventSchema": ""},
    ExtType.PROV_TRAITS: {"TraitSize": None, "ProviderName": "", "Traits": []},
    ExtType.PROCESS_START_KEY: {"ProcessStartKey": None},
    ExtType.TYPE_MAX: {"Max": ""},
}


def _json_default(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, IntEnum):
        return int(value)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _make_byte_source(data: bytes, payload_offset: int, minimal_size: int, length: int) -> dict[str, Any]:
    return {
        "PayloadOffset": payload_offset,
        "EventOffset": minimal_size + payload_offset,
        "Length": length,
        "Hex": data.hex(),
    }


def _serializable_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, IntEnum):
        return int(value)
    if isinstance(value, Mapping):
        return {str(key): _serializable_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_serializable_value(item) for item in value]
    return value


def _extension_references(
    ext_type: ExtType,
    interpreted_data: dict[str, Any],
    data_offset: int,
    minimal_size: int,
    raw_data: bytes,
) -> list[dict[str, Any]]:
    reference_fields = {
        ExtType.RELATED_ACTIVITY_ID: ("Guid", "related_activity_id", 16),
        ExtType.INSTANCE_INFO: ("ParentGuid", "parent_activity_id", 16),
        ExtType.STACK_TRACE32: ("MatchId", "stack_match_id", 8),
        ExtType.STACK_TRACE64: ("MatchId", "stack_match_id", 8),
    }
    field = reference_fields.get(ext_type)
    if not field or field[0] not in interpreted_data:
        return []

    field_name, reference_kind, source_length = field
    source_data_offset = data_offset + (8 if ext_type == ExtType.INSTANCE_INFO else 0)
    source_byte_offset = 8 if ext_type == ExtType.INSTANCE_INFO else 0
    return [
        {
            "Field": field_name,
            "Kind": reference_kind,
            "Value": interpreted_data[field_name],
            "ByteSource": _make_byte_source(
                raw_data[source_byte_offset : source_byte_offset + source_length],
                source_data_offset,
                minimal_size,
                source_length,
            ),
        }
    ]


def _extension_view_item(
    item: EventHeaderExtendedDataItem,
    minimal_size: int,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    interpreted_data = None
    status = STATUS_UNRECOGNIZED
    interpretation_error = None
    recognized = item.ext_type in EXTENDED_DATA_READERS

    if recognized:
        try:
            interpreted_data = _serializable_value(item.data)
            status = STATUS_EMPTY if item.data_size == 0 else STATUS_COLLECTED
        except (EOFError, ExtendedDataItemException) as error:
            status = STATUS_INTERPRETATION_ERROR
            interpretation_error = str(error)

    data_source = _make_byte_source(
        bytes(item.raw_data),
        item.payload_offset + 8,
        minimal_size,
        item.data_size,
    )
    references = _extension_references(
        item.ext_type, item.data, item.payload_offset + 8, minimal_size, bytes(item.raw_data)
    )
    padding = None
    if item.padding_size:
        padding_offset = item.payload_offset + 8 + item.data_size
        padding = {
            "Category": EXTENSION_CATEGORY_PADDING,
            "ParentItemIndex": None,
            "ByteSource": _make_byte_source(
                item.raw_item[8 + item.data_size :],
                padding_offset,
                minimal_size,
                item.padding_size,
            ),
        }

    view_item = {
        "Category": EXTENSION_CATEGORY_ITEM,
        "ItemIndex": None,
        "ExtTypeValue": item.raw_ext_type,
        "ExtTypeName": item.ext_type.name,
        "Recognized": recognized,
        "Status": status,
        "InterpretationError": interpretation_error,
        "Order": None,
        "Reserved1": item.reserved1,
        "DeclaredSize": item.size,
        "DataSize": item.data_size,
        "InterpretedData": interpreted_data,
        "References": references,
        "ByteSource": _make_byte_source(item.raw_item, item.payload_offset, minimal_size, item.size),
        "DataSource": data_source,
        "AlignmentPadding": padding,
        "Truncated": False,
    }
    if padding:
        padding["ParentItemIndex"] = view_item["ItemIndex"]
    return view_item, padding


def build_extension_view(header: EventHeader) -> dict[str, Any]:
    """Build a lossless, JSON-serializable view of the event header extensions."""
    payload = bytes(header.payload)
    minimal_size = header.minimal_size
    items = []
    alignment_padding = []
    trailing_data = []
    payload_pos = 0

    while len(items) < 13 and payload_pos < len(payload):
        if len(payload) - payload_pos < 8:
            partial_data = payload[payload_pos:]
            items.append(
                {
                    "Category": EXTENSION_CATEGORY_PARTIAL_HEADER,
                    "ItemIndex": len(items),
                    "Order": len(items),
                    "Status": STATUS_UNCOLLECTED,
                    "Truncated": True,
                    "ByteSource": _make_byte_source(partial_data, payload_pos, minimal_size, len(partial_data)),
                    "InterpretedData": None,
                    "References": [],
                    "AlignmentPadding": None,
                }
            )
            payload_pos = len(payload)
            break

        declared_size, raw_ext_type, reserved1, declared_data_size = unpack_from("<4H", payload, payload_pos)
        if declared_size < 8 or declared_size % 8 or declared_data_size > declared_size - 8:
            break

        available_size = len(payload) - payload_pos
        if declared_size > available_size or declared_data_size > available_size - 8:
            available_data = payload[payload_pos + 8 :]
            recognized = raw_ext_type in EXTENDED_DATA_READERS
            ext_type_name = (
                ExtType(raw_ext_type).name if raw_ext_type in ExtType._value2member_map_ else ExtType.UNKNOWN.name
            )
            items.append(
                {
                    "Category": EXTENSION_CATEGORY_ITEM,
                    "ItemIndex": len(items),
                    "ExtTypeValue": raw_ext_type,
                    "ExtTypeName": ext_type_name,
                    "Recognized": recognized,
                    "Order": len(items),
                    "Reserved1": reserved1,
                    "DeclaredSize": declared_size,
                    "DataSize": declared_data_size,
                    "Status": STATUS_UNCOLLECTED,
                    "InterpretationError": None,
                    "InterpretedData": None,
                    "References": [],
                    "ByteSource": _make_byte_source(payload[payload_pos:], payload_pos, minimal_size, available_size),
                    "DataSource": _make_byte_source(available_data, payload_pos + 8, minimal_size, len(available_data)),
                    "AlignmentPadding": None,
                    "Truncated": True,
                }
            )
            payload_pos = len(payload)
            break

        try:
            item = EventHeaderExtendedDataItem(payload[payload_pos:])
        except (EOFError, ExtendedDataItemException):
            break

        item.raw_item = payload[payload_pos : payload_pos + item.size]
        item.payload_offset = payload_pos
        item.padding_size = item.size - 8 - item.data_size
        view_item, padding = _extension_view_item(item, minimal_size)
        view_item["ItemIndex"] = len(items)
        view_item["Order"] = len(items)
        if padding:
            padding["ParentItemIndex"] = view_item["ItemIndex"]
            alignment_padding.append(padding)
        items.append(view_item)
        payload_pos += item.size

    if payload_pos < len(payload):
        trailing_data.append(
            {
                "Category": EXTENSION_CATEGORY_TRAILING_DATA,
                "ByteSource": _make_byte_source(
                    payload[payload_pos:], payload_pos, minimal_size, len(payload) - payload_pos
                ),
            }
        )

    return {
        "FormatVersion": EXTENSION_VIEW_VERSION,
        "EventSize": header.size,
        "MinimalHeaderSize": minimal_size,
        "PayloadSize": len(payload),
        "Items": items,
        "AlignmentPadding": alignment_padding,
        "TrailingData": trailing_data,
    }


def export_extension_view(header: EventHeader) -> str:
    """Export the event header extension view as a JSON document."""
    return json.dumps(build_extension_view(header), default=_json_default, sort_keys=True)


def read_extension_view(document: str) -> dict[str, Any]:
    """Read an exported extension view and validate its envelope."""
    view = json.loads(document)
    if view.get("FormatVersion") != EXTENSION_VIEW_VERSION:
        raise ValueError("Unsupported extension view format version")
    if not isinstance(view.get("Items"), list):
        raise TypeError("Invalid extension view: Items must be a list")
    return view


def _iter_byte_sources(value: Any) -> list[dict[str, Any]]:
    sources = []
    if isinstance(value, dict):
        if {"EventOffset", "Length", "Hex"} <= value.keys():
            sources.append(value)
        for child in value.values():
            sources.extend(_iter_byte_sources(child))
    elif isinstance(value, list):
        for child in value:
            sources.extend(_iter_byte_sources(child))
    return sources


def verify_extension_view_bytes(view: dict[str, Any], event_bytes: bytes) -> None:
    """Verify every byte source in an extension view points to the supplied event bytes."""
    for source in _iter_byte_sources(view):
        offset = source["EventOffset"]
        length = source["Length"]
        end = offset + length
        if offset < 0 or length < 0 or end > len(event_bytes):
            raise ValueError("Extension byte source points outside the event")
        if event_bytes[offset:end].hex() != source["Hex"]:
            raise ValueError("Extension byte source does not match the event bytes")


class EventHeader(Header):
    @property
    def descriptor(self) -> EventDescriptor:
        """Event descriptor of the header."""
        return EventDescriptor(self.header)

    @property
    def header_extensions(self) -> list[EventHeaderExtendedDataItem]:
        """A list with all the extended data items for this Event."""
        return self._read_extensions()

    def extension_view(self) -> dict[str, Any]:
        """Return the lossless extension view for this event."""
        return build_extension_view(self)

    def export_extension_view(self) -> str:
        """Export the lossless extension view for this event as JSON."""
        return export_extension_view(self)

    @property
    def minimal_size(self) -> int:
        """Minimum header size."""
        return 0x50

    @property
    def _header_type(self) -> c_etl.EventHeader:
        """Type of header that will get parsed."""
        return c_etl.EventHeader

    def _read_extensions(self) -> list[EventHeaderExtendedDataItem]:
        """Read header extensions from the payload."""
        count = 0
        items = []
        payload_pos = 0
        payload_size = len(self.payload)

        while True:
            if count >= 13:
                break

            if payload_pos + 8 > payload_size:
                break

            try:
                header_extension = EventHeaderExtendedDataItem(self.payload[payload_pos:])
            except (EOFError, ExtendedDataItemException):
                break

            items.append(header_extension)

            count += 1
            payload_pos += header_extension.size

        return items

    @property
    def provider_id(self) -> UUID:
        """Provider that generated this event."""
        return UUID(bytes=self.header.ProviderId)

    @property
    def activity_id(self) -> UUID:
        """The ID associated with the activity in the event.

        At least, that is my assumption.
        """
        return UUID(bytes_le=self.header.ActivityId)

    @property
    def opcode(self) -> int:
        """The opcode used in this event."""
        return self.header.OpCode

    @property
    def thread_id(self) -> int:
        """The thread id that created this event."""
        return self.header.ThreadId

    @property
    def process_id(self) -> int:
        """The process id that created this event."""
        return self.header.ProcessId

    def additional_header_fields(self) -> dict[str, Any]:
        basic_information = {
            "ThreadId": self.thread_id,
            "ProcessId": self.process_id,
            "ActivityId": f"{self.activity_id}",
        }
        extensions = []
        for extension in self.header_extensions:
            extension_dict = {
                "ExtType": extension.ext_type,
            }
            extension_dict.update(extension.data)
            extensions.append(extension_dict)
        basic_information.update({"Extensions": extensions})
        return basic_information
