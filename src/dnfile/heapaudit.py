# -*- coding: utf-8 -*-
"""Static metadata heap visibility audit.

This module checks the bytes that dnfile can actually see in each metadata
heap against the raw index values stored in metadata rows.  It intentionally
keeps each heap and each row independent: a damaged or unavailable heap must
not suppress findings from heaps that are still readable.
"""

import dataclasses
import json
import os
from typing import Any, Dict, Iterable, List, Optional

from . import stream


HEAP_FIELDS = (
    ("_struct_strings", "#Strings"),
    ("_struct_guids", "#GUID"),
    ("_struct_blobs", "#Blob"),
)


@dataclasses.dataclass
class HeapReference:
    table: str
    row: int
    field: str
    attribute: str
    heap: str
    raw_index: Optional[int]
    index_width_bytes: Optional[int]
    index_base: Optional[int]
    status: str
    visible: bool
    fully_visible: bool
    row_file_offset: Optional[int]
    raw_row: bytes
    heap_offset: Optional[int] = None
    end: Optional[int] = None
    terminator_offset: Optional[int] = None
    delimiter: Optional[bytes] = None
    shares_tail_with: Optional[int] = None
    raw_data: bytes = b""
    value: Optional[str] = None
    rva: Optional[int] = None
    declared_size: Optional[int] = None
    available_size: Optional[int] = None
    parser_present: bool = False
    parser_offset: Optional[int] = None
    parser_raw_data: Optional[bytes] = None
    parser_value: Optional[str] = None
    parser_matches_segment: Optional[bool] = None
    detail: Optional[str] = None

    def to_dict(self) -> dict:
        result = dataclasses.asdict(self)
        result["raw_row"] = self.raw_row.hex()
        result["raw_data"] = self.raw_data.hex()
        result["delimiter"] = (
            None if self.delimiter is None else self.delimiter.hex()
        )
        result["parser_raw_data"] = (
            None if self.parser_raw_data is None else self.parser_raw_data.hex()
        )
        return result


def _heap_index(heap: Any, raw_index: Optional[int]) -> Any:
    if hasattr(heap, "check_index"):
        return heap.check_index(raw_index)

    # Generic streams do not have heap semantics.  Still report visibility.
    available = heap.available_size
    visible = isinstance(raw_index, int) and 0 <= raw_index < available
    status = "visible" if visible else "out_of_bounds"
    return stream.HeapIndexCheck(
        heap=heap.struct.Name.decode("utf-8", "replace"),
        index=raw_index,
        status=status,
        index_base=0,
        declared_size=heap.declared_size,
        available_size=available,
        visible=visible,
        fully_visible=visible,
    )


def _row_bytes(table: Any, row_index: int, row: Any) -> bytes:
    data = getattr(row, "_data", b"") if row is not None else b""
    if data:
        return data
    try:
        offset = table.row_size * row_index
        return table._table_data[offset:offset + table.row_size]
    except Exception:
        return b""


def _parser_info(row: Any, attribute: str, heap: Any) -> Dict[str, Any]:
    item = getattr(row, attribute, None)
    if item is None:
        return {"present": False}

    raw_data = getattr(item, "raw_data", None)
    if raw_data is None and hasattr(item, "value_bytes"):
        try:
            raw_data = item.value_bytes()
        except Exception:
            raw_data = None
    value = getattr(item, "value", None)
    if isinstance(value, bytes):
        value = None

    item_rva = getattr(item, "rva", None)
    offset = None
    if item_rva is not None and heap.rva is not None:
        offset = item_rva - heap.rva

    return {
        "present": True,
        "offset": offset,
        "raw_data": raw_data,
        "value": value,
    }


def _audit_reference(
    table: Any,
    row_index: int,
    row: Any,
    struct_field: str,
    attribute: str,
    heap_name: str,
    heap: Any,
    stack_field: str,
) -> HeapReference:
    raw_index = getattr(row.struct, struct_field, None) if row is not None else None
    row_file_offset = getattr(row.struct, "get_file_offset", lambda: None)() if row is not None else None
    width = {
        "_struct_strings": getattr(row, "_str_offsz", None) if row is not None else None,
        "_struct_guids": getattr(row, "_guid_offsz", None) if row is not None else None,
        "_struct_blobs": getattr(row, "_blob_offsz", None) if row is not None else None,
    }.get(stack_field)

    try:
        check = _heap_index(heap, raw_index)
    except Exception as e:
        return HeapReference(
            table=table.name,
            row=row_index + 1,
            field=struct_field,
            attribute=attribute,
            heap=heap_name,
            raw_index=raw_index,
            index_width_bytes=width,
            index_base=getattr(heap, "index_base", None),
            status="check_error",
            visible=False,
            fully_visible=False,
            row_file_offset=row_file_offset,
            raw_row=_row_bytes(table, row_index, row),
            detail=str(e),
        )

    parser = _parser_info(row, attribute, heap) if row is not None else {"present": False}
    parser_matches: Optional[bool] = None
    if parser.get("present"):
        parser_matches = (
            parser.get("offset") == check.offset
            and parser.get("raw_data") == check.raw_data
        )

    return HeapReference(
        table=table.name,
        row=row_index + 1,
        field=struct_field,
        attribute=attribute,
        heap=heap_name,
        raw_index=raw_index,
        index_width_bytes=width,
        index_base=check.index_base,
        status=check.status,
        visible=check.visible,
        fully_visible=check.fully_visible,
        row_file_offset=row_file_offset,
        raw_row=_row_bytes(table, row_index, row),
        heap_offset=check.offset,
        end=check.end,
        terminator_offset=check.terminator_offset,
        delimiter=check.delimiter,
        shares_tail_with=check.shares_tail_with,
        raw_data=check.raw_data,
        value=check.value,
        rva=check.rva,
        declared_size=check.declared_size,
        available_size=check.available_size,
        parser_present=bool(parser.get("present")),
        parser_offset=parser.get("offset"),
        parser_raw_data=parser.get("raw_data"),
        parser_value=parser.get("value"),
        parser_matches_segment=parser_matches,
        detail=check.detail,
    )


def _scan_string_heap(heap: Any, limit: int = 100000) -> Dict[str, Any]:
    data = heap.get_data_at_offset(0, heap.available_size)
    entries = 0
    delimiters = 0
    offset = 0
    unterminated_at = None
    while offset < len(data) and entries < limit:
        end = data.find(b"\x00", offset)
        if end == -1:
            unterminated_at = offset
            break
        entries += 1
        delimiters += 1
        offset = end + 1
    return {
        "canonical_entries": entries,
        "nul_delimiters": delimiters,
        "unterminated_at": unterminated_at,
        "scan_limit_reached": entries >= limit,
    }


def _summarize_stream(s: Any) -> Dict[str, Any]:
    name = s.struct.Name
    try:
        name_text = name.decode("utf-8")
    except UnicodeDecodeError:
        name_text = name.decode("utf-8", "replace")
    result = {
        "name": name_text,
        "class": s.__class__.__name__,
        "index_base": getattr(s, "index_base", None),
        "delimiter": (
            None
            if getattr(s, "delimiter", None) is None
            else getattr(s, "delimiter").hex()
        ),
    }
    try:
        result.update(s.get_visibility())
    except Exception as e:
        result["visibility_error"] = str(e)
    if isinstance(s, stream.StringsHeap):
        try:
            result["strings"] = _scan_string_heap(s)
        except Exception as e:
            result["scan_error"] = str(e)
    return result


def audit_pe(pe: Any, include_rows: bool = True) -> Dict[str, Any]:
    """Audit metadata heap visibility for a ``dnfile.dnPE`` object or path.

    Returns a JSON-serializable dictionary.  A failure in one stream or one
    row is recorded in that component's result and does not stop the audit of
    other heaps.
    """
    if isinstance(pe, (str, os.PathLike)):
        import dnfile
        pe = dnfile.dnPE(pe)

    result: Dict[str, Any] = {
        "heaps": [],
        "references": [],
        "errors": [],
    }

    net = getattr(pe, "net", None)
    metadata = getattr(net, "metadata", None) if net is not None else None
    if metadata is None:
        result["errors"].append("no .NET metadata")
        return result

    streams_list = getattr(metadata, "streams_list", [])
    for s in streams_list:
        try:
            result["heaps"].append(_summarize_stream(s))
        except Exception as e:
            result["errors"].append("heap summary failed: {}".format(e))

    if not include_rows:
        return result

    mdtables = getattr(net, "mdtables", None)
    if mdtables is None:
        result["errors"].append("no metadata tables")
        return result

    for table in getattr(mdtables, "tables_list", []):
        rows = getattr(table, "rows", [])
        for row_index in range(len(rows)):
            try:
                row = rows[row_index]
            except Exception as e:
                result["errors"].append(
                    "{}.row[{}] could not be loaded: {}".format(
                        table.name, row_index + 1, e
                    )
                )
                continue

            if row is None:
                continue

            for stack_field, heap_name in HEAP_FIELDS:
                mapping = getattr(row.__class__, stack_field, None) or {}
                for struct_field, attribute in mapping.items():
                    heap = {
                        "#Strings": getattr(net, "strings", None),
                        "#GUID": getattr(net, "guids", None),
                        "#Blob": getattr(net, "blobs", None),
                    }[heap_name]
                    if heap is None:
                        result["errors"].append(
                            "{}.row[{}].{}: {} heap unavailable".format(
                                table.name, row_index + 1, struct_field, heap_name
                            )
                        )
                        continue
                    try:
                        ref = _audit_reference(
                            table,
                            row_index,
                            row,
                            struct_field,
                            attribute,
                            heap_name,
                            heap,
                            stack_field,
                        )
                    except Exception as e:
                        result["errors"].append(
                            "{}.row[{}].{}: audit failed: {}".format(
                                table.name, row_index + 1, struct_field, e
                            )
                        )
                        continue
                    result["references"].append(ref.to_dict())

    return result


def audit_heaps(pe: Any, include_rows: bool = True) -> Dict[str, Any]:
    """Alias for :func:`audit_pe`."""
    return audit_pe(pe, include_rows=include_rows)


def audit_to_json(pe: Any, include_rows: bool = True, indent: Optional[int] = 2) -> str:
    """Convenience wrapper that returns the audit result as JSON text."""
    return json.dumps(audit_pe(pe, include_rows=include_rows), indent=indent, sort_keys=True)


def summarize(references: Iterable[Dict[str, Any]]) -> Dict[str, int]:
    """Count reference findings by heap and status."""
    counts: Dict[str, int] = {}
    for ref in references:
        key = "{}:{}".format(ref.get("heap"), ref.get("status"))
        counts[key] = counts.get(key, 0) + 1
    return counts
