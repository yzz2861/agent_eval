# -*- coding: utf-8 -*-
"""
.NET Streams

REFERENCES

    https://www.ntcore.com/files/dotnetformat.htm
    https://referencesource.microsoft.com/System.AddIn/System/Addin/MiniReflection/MetadataReader/Metadata.cs.html#123
    ECMA-335 6th Edition, June 2012, Section II.24.2.4 #US and #Blob heaps

Copyright (c) 2020-2024 MalwareFrank
"""

import dataclasses
import logging
import struct as _struct
from typing import Any, Dict, List, Tuple, Union, Optional, overload
from binascii import hexlify as _hexlify
from collections.abc import Sequence

from pefile import MAX_STRING_LENGTH, Structure

from . import base, errors, mdtable
from .utils import read_compressed_int

logger = logging.getLogger(__name__)


@dataclasses.dataclass
class HeapIndexCheck:
    """Result of statically checking one metadata heap index.

    The check describes the bytes that are actually visible in the stream
    that was read from the file.  It does not attempt to repair invalid data.

    status values used by the built-in heaps include:

    * ``canonical``: the index starts a new heap entry
    * ``tail_shared``: the index starts inside an existing string entry; this
      is legal suffix sharing, but is not a new entry
    * ``empty``: the index is the empty entry (for example #Strings[0])
    * ``out_of_bounds``: no byte exists at the index
    * ``truncated``: the entry starts in visible data but its payload or
      delimiter extends past the bytes available in the file
    * ``unterminated``: a string entry has no NUL delimiter in visible data
    * ``invalid_encoding``: the visible bytes are not valid for the heap
    * ``invalid_length``: a compressed integer or fixed-size item is invalid
    * ``absent``: index zero means "no entry" for this heap (for example #GUID)
    """

    heap: str
    index: Optional[int]
    status: str
    index_base: int
    declared_size: Optional[int]
    available_size: int
    visible: bool
    fully_visible: bool
    offset: Optional[int] = None
    end: Optional[int] = None
    delimiter: Optional[bytes] = None
    terminator_offset: Optional[int] = None
    shares_tail_with: Optional[int] = None
    raw_data: bytes = b""
    value: Optional[str] = None
    rva: Optional[int] = None
    detail: Optional[str] = None

    def to_dict(self) -> dict:
        result = dataclasses.asdict(self)
        result["raw_data"] = self.raw_data.hex()
        result["delimiter"] = (
            None if self.delimiter is None else self.delimiter.hex()
        )
        return result


class GenericStream(base.ClrStream):
    """
    A generic CLR Stream of unknown type.
    """
    pass


class HeapItemString(base.HeapItem):
    """
    A HeapItemString is a HeapItem with an encoding.  The .value member
    is the decoded string or None if there was a UnicodeDecodeError.

    A HeapItemString can be compared directly to a str.
    """
    encoding: Optional[str]
    index: Optional[int]
    offset: Optional[int]
    end: Optional[int]
    terminated: bool
    delimiter: Optional[bytes]

    def __init__(
        self,
        data: bytes,
        rva: Optional[int] = None,
        encoding="utf-8",
        index: Optional[int] = None,
        terminated: bool = True,
    ):
        super().__init__(data, rva=rva)
        self.encoding = encoding
        self.index = index
        self.offset = index
        self.terminated = terminated
        self.delimiter = b"\x00" if terminated else None
        self.end = None if index is None else index + len(data)
        try:
            self.value: Optional[str] = self.__data__.decode(encoding)
        except UnicodeDecodeError as e:
            self.value = None

    def __str__(self) -> str:
        return self.value or ""

    def __eq__(self, other):
        if isinstance(other, str):
            return self.value == other
        return super().__eq__(other)


class HeapItemBinary(base.HeapItem):
    """
    A HeapItemBinary is a HeapItem with an item_size.  The .item_size
    is the parsed compressed integer at the RVA in the binary heap.
    The .value is the bytes following the compressed integer.

    A HeapItemBinary can be compared directly to a bytes object.
    """
    item_size: base.CompressedInt
    index: Optional[int]
    declared_value_size: int
    visible_value_size: int
    truncated: bool

    def __init__(self, data: bytes, rva: Optional[int] = None, index: Optional[int] = None):
        self.rva = rva
        self.index = index
        # read compressed int, which has a max size of four bytes
        size = base.CompressedInt.read(data[:4], rva)
        if size is None:
            raise ValueError("invalid compressed int")
        self.item_size = size
        header_size = self.item_size.raw_size
        self.declared_value_size = int(self.item_size)
        available_value_size = max(0, len(data) - header_size)
        self.visible_value_size = min(self.declared_value_size, available_value_size)
        self.truncated = self.declared_value_size > self.visible_value_size
        base.HeapItem.__init__(self, data[:header_size + self.visible_value_size], rva)

        # read data
        self.value = self.__data__[header_size:header_size + self.declared_value_size]

    def value_bytes(self):
        return self.__data__[self.item_size.raw_size:]

    def __eq__(self, other):
        if isinstance(other, base.HeapItem):
            return base.HeapItem.__eq__(self, other)
        if isinstance(other, bytes):
            return self.value == other
        return False


class StringsHeap(base.ClrHeap):
    offset_size = 0
    heap_name = "#Strings"
    index_base = 0
    delimiter = b"\x00"

    def get_str(self, index, max_length=MAX_STRING_LENGTH, encoding="utf-8", as_bytes=False):
        """
        Given an index (offset), read a null-terminated UTF-8 (or given encoding) string.
        Returns None on error, or string, or bytes if as_bytes is True.
        """

        item = self.get(index, max_length, encoding)

        if item is None:
            return None

        if as_bytes:
            return item.value_bytes()

        return item.value

    def get(self, index, max_length=MAX_STRING_LENGTH, encoding="utf-8") -> Optional[HeapItemString]:
        """
        Given an index (offset), read a null-terminated UTF-8 (or given encoding) string.
        Returns a HeapItemString, or None on error.
        """
        if not self.__data__ or index is None or not max_length:
            return None

        if not isinstance(index, int) or isinstance(index, bool):
            raise IndexError("index must be an integer")

        if index < 0 or index >= len(self.__data__):
            raise IndexError("index out of range")

        offset = index
        end = self.__data__.find(b"\x00", offset)
        terminated = end != -1
        if not terminated:
            # A malformed entry may run to the end of the visible heap.  Keep
            # all remaining bytes instead of slicing with -1, which would
            # silently drop the final byte and return a different segment.
            end = len(self.__data__)
        if end - offset > max_length:
            return None

        item = HeapItemString(
            self.__data__[offset:end],
            rva=self.rva + offset,
            encoding=encoding,
            index=offset,
            terminated=terminated,
        )

        return item

    def check_index(self, index, max_length=MAX_STRING_LENGTH, encoding="utf-8") -> HeapIndexCheck:
        """Statically classify a #Strings index without losing raw evidence.

        This distinguishes a normal entry boundary, a legal suffix shared with
        an earlier string, and an out-of-bounds/torn entry.
        """
        data = self.__data__ or b""
        declared = getattr(self.struct, "Size", None)
        base_result: Dict[str, Any] = dict(
            heap=self.heap_name,
            index=index,
            index_base=self.index_base,
            declared_size=declared,
            available_size=len(data),
            visible=False,
            fully_visible=False,
            delimiter=None,
        )

        if not isinstance(index, int) or isinstance(index, bool):
            return HeapIndexCheck(status="invalid_index", **base_result)

        if index < 0 or index >= len(data):
            detail = "index does not address a visible heap byte"
            if declared is not None and len(data) < declared:
                detail += " (stream truncated: declared {}, available {})".format(
                    declared, len(data)
                )
            return HeapIndexCheck(
                status="out_of_bounds", detail=detail, **base_result
            )

        base_result["visible"] = True
        item = self.get(index, max_length=max_length, encoding=encoding)
        if item is None:
            return HeapIndexCheck(
                status="invalid_length",
                detail="entry exceeds max_length",
                **base_result,
            )

        raw = item.raw_data
        end = item.end
        terminator_offset = end if item.terminated else None

        if index == 0 and len(raw) == 0:
            status = "empty"
        elif index == 0 or data[index - 1] == 0:
            status = "canonical"
        else:
            status = "tail_shared"

        shares_tail_with = None
        if status == "tail_shared":
            # The enclosing entry starts just after the previous delimiter.
            shares_tail_with = data.rfind(b"\x00", 0, index) + 1

        detail = None
        if not item.terminated:
            if declared is not None and len(data) < declared:
                status = "truncated"
                detail = "no NUL before available EOF; declared {}, available {}".format(
                    declared, len(data)
                )
            else:
                status = "unterminated"
                detail = "no NUL delimiter before end of visible heap"

        if item.value is None and status not in ("truncated", "unterminated"):
            status = (
                "tail_shared_invalid_encoding"
                if shares_tail_with is not None
                else "invalid_encoding"
            )
            detail = "visible bytes are not valid {}".format(encoding)

        base_result["fully_visible"] = item.terminated
        base_result["delimiter"] = self.delimiter if item.terminated else None
        return HeapIndexCheck(
            status=status,
            offset=index,
            end=end,
            terminator_offset=terminator_offset,
            shares_tail_with=shares_tail_with,
            raw_data=raw,
            value=item.value,
            rva=item.rva,
            detail=detail,
            **base_result,
        )


class BinaryHeap(base.ClrHeap):
    heap_name = "#Blob"
    index_base = 0
    delimiter = None

    def get_with_size(self, index: int) -> Optional[Tuple[bytes, int]]:
        try:
            item = self.get(index)
        except IndexError:
            return None

        if item is None:
            return None

        return item.value_bytes(), item.raw_size

    def get_bytes(self, index: int) -> Optional[bytes]:
        try:
            item = self.get(index)
        except IndexError:
            return None

        if item is None:
            return None

        return item.value_bytes()

    def get(self, index: int) -> Optional[HeapItemBinary]:
        if self.__data__ is None:
            logger.warning("stream has no data")
            return None

        if not isinstance(index, int) or isinstance(index, bool) or index < 0:
            logger.warning("invalid heap index: %r", index)
            return None

        if index >= len(self.__data__):
            logger.warning("stream is too small: wanted: 0x%x found: 0x%x", index, len(self.__data__))
            return None

        offset = index

        try:
            item = HeapItemBinary(self.__data__[index:], rva=self.rva + offset, index=index)
        except ValueError as e:
            # possible invalid compressed int length, such as invalid leading flags.
            logger.warning(f"stream entry error - {e} @ RVA=0x{hex(self.rva + offset)}")
            return None

        return item

    def check_index(self, index) -> HeapIndexCheck:
        """Classify a binary-heap index using only visible stream bytes."""
        data = self.__data__ or b""
        declared = getattr(self.struct, "Size", None)
        base_result: Dict[str, Any] = dict(
            heap=self.heap_name,
            index=index,
            index_base=self.index_base,
            declared_size=declared,
            available_size=len(data),
            visible=False,
            fully_visible=False,
            delimiter=self.delimiter,
        )

        if not isinstance(index, int) or isinstance(index, bool) or index < 0:
            return HeapIndexCheck(status="invalid_index", **base_result)

        if index >= len(data):
            detail = "index does not address a visible heap byte"
            if declared is not None and len(data) < declared:
                detail += " (stream truncated: declared {}, available {})".format(
                    declared, len(data)
                )
            return HeapIndexCheck(
                status="out_of_bounds", detail=detail, **base_result
            )

        base_result["visible"] = True
        item = BinaryHeap.get(self, index)
        if item is None:
            return HeapIndexCheck(
                status="invalid_length",
                detail="invalid compressed integer",
                **base_result,
            )

        if item.truncated:
            status = "truncated"
            detail = "declared payload {} bytes, only {} visible".format(
                item.declared_value_size, item.visible_value_size
            )
        else:
            status = "canonical"
            detail = None

        base_result["fully_visible"] = not item.truncated
        return HeapIndexCheck(
            status=status,
            offset=index,
            end=index + item.raw_size,
            raw_data=item.raw_data,
            value=None,
            rva=item.rva,
            detail=detail,
            **base_result,
        )


class BlobHeap(BinaryHeap):
    heap_name = "#Blob"


class UserString(HeapItemBinary, HeapItemString):
    """
    The #US or UserStrings stream should contain UTF-16 strings.
    Each entry in the stream includes a byte indicating whether
    any Unicode characters require handling beyond that normally
    provided for 8-bit encoding sets.

    Reference ECMA-335, Partition II Section 24.2.4
    """

    flag: Optional[int] = None

    def __init__(self, data: Union[bytes, HeapItemBinary], rva: Optional[int] = None, encoding="utf-16", errors="strict"):
        self.encoding = encoding
        if isinstance(data, bytes):
            HeapItemBinary.__init__(self, data, rva=rva)
        elif isinstance(data, HeapItemBinary):
            HeapItemBinary.__init__(self, data.raw_data, rva=rva or data.rva)

        buf = self.__data__[self.item_size.raw_size:]
        if self.item_size % 2 == 1:
            # > This final byte holds the value 1 if and only if any UTF16
            # > character within the string has any bit set in its top byte,
            # > or its low byte is any of the following:
            # > 0x01–0x08, 0x0E–0x1F, 0x27, 0x2D, 0x7F.
            #
            # via ECMA-335 6th edition, II.24.2.4
            #
            # Trim this trailing flag, which is not part of the string.
            self.flag = buf[-1]
            str_buf = buf[:-1]
            if self.flag == 0x00:
                # > Otherwise, it holds 0.
                #
                # via ECMA-335 6th edition, II.24.2.4
                #
                # *should* be a normal UTF-16 string, but still not
                # make sense.
                pass
            elif self.flag == 0x01:
                # > The 1 signifies Unicode characters that require handling
                # > beyond that normally provided for 8-bit encoding sets.
                #
                # via ECMA-335 6th edition, II.24.2.4
                #
                # these strings are probably best interpreted as bytes.
                pass
            else:
                logger.warning(f"unexpected string flag value: 0x{self.flag:02x}")
        else:
            logger.warning("string missing trailing flag")
            str_buf = buf

        try:
            self.value = str_buf.decode(encoding, errors=errors)
        except UnicodeDecodeError as e:
            logger.warning(f"UserString decode error (rva:0x{self.rva:08x}): {e}")
            self.value = None

    def value_bytes(self):
        if self.flag is None:
            return self.__data__[self.item_size.raw_size:]
        return self.__data__[self.item_size.raw_size:-1]

    def __eq__(self, other):
        return HeapItemString.__eq__(self, other)


class UserStringHeap(BinaryHeap):
    heap_name = "#US"
    delimiter = None

    def get_bytes(self, index) -> Optional[bytes]:
        item = self.get(index)

        if item is None:
            return None

        return item.value_bytes()

    def get(self, index, encoding="utf-16", errors="strict") -> Optional[UserString]:
        bin_item = super().get(index)
        if bin_item is None:
            return None

        us_item = UserString(bin_item, encoding=encoding, errors=errors)

        return us_item

    def check_index(self, index, encoding="utf-16", errors="strict") -> HeapIndexCheck:
        check = super().check_index(index)
        if check.status not in ("canonical", "truncated"):
            return check

        if index == 0 and check.raw_data == b"\x00":
            check.status = "empty"
            check.detail = None
            return check

        item = self.get(index, encoding=encoding, errors=errors)
        if item is None:
            return check

        if item.item_size.raw_size and int(item.item_size) % 2 == 0:
            check.status = "missing_trailing_flag"
            check.detail = "#US entry length is even; no trailing flag byte"
        elif item.value is None:
            check.status = "invalid_encoding"
            check.detail = "visible bytes are not valid {}".format(encoding)
        check.value = item.value
        check.delimiter = None
        check.end = index + item.raw_size
        check.raw_data = item.raw_data
        return check


class HeapItemGuid(base.HeapItem):

    ITEM_SIZE = 128 // 8  # number of bytes in a guid

    def __init__(self, data: bytes, rva: Optional[int] = None):
        super().__init__(data, rva)

    @property
    def value(self):
        return self.__data__

    def __str__(self):
        data = self.__data__
        parts = _struct.unpack_from("<IHH", data)
        part3 = _hexlify(data[8:10])
        part4 = _hexlify(data[10:16])
        part3 = part3.decode("ascii")
        part4 = part4.decode("ascii")
        return f"{parts[0]:08x}-{parts[1]:04x}-{parts[2]:04x}-{part3}-{part4}"

    def __repr__(self):
        return f"HeapItemGuid(data={self.__data__},rva={self.rva})"


class GuidHeap(base.ClrHeap, Sequence):
    offset_size = 0
    heap_name = "#GUID"
    index_base = 1
    delimiter = None

    def get_str(self, index, as_bytes=False):
        item = self.get(index)

        if item is None:
            return None

        if as_bytes:
            return item.value_bytes()

        return str(item)

    def get(self, index: int) -> Optional[HeapItemGuid]:
        if not isinstance(index, int):
            raise IndexError(f"unexpected type: {type(index)}")

        # 1-based indexing
        if index < 1 or index > len(self):
            return None

        # offset into the GUID stream
        offset = (index - 1) * HeapItemGuid.ITEM_SIZE

        item = HeapItemGuid(self.__data__[offset:offset + HeapItemGuid.ITEM_SIZE], self.rva + offset)

        return item

    def check_index(self, index) -> HeapIndexCheck:
        """Classify a #GUID index.  This heap is 1-based; zero means absent."""
        data = self.__data__ or b""
        declared = getattr(self.struct, "Size", None)
        base_result: Dict[str, Any] = dict(
            heap=self.heap_name,
            index=index,
            index_base=self.index_base,
            declared_size=declared,
            available_size=len(data),
            visible=False,
            fully_visible=False,
            delimiter=None,
        )

        if not isinstance(index, int) or isinstance(index, bool):
            return HeapIndexCheck(status="invalid_index", **base_result)
        if index == 0:
            return HeapIndexCheck(
                status="absent",
                detail="GUID index zero means no GUID",
                **base_result,
            )
        if index < 0:
            return HeapIndexCheck(status="invalid_index", **base_result)

        start = (index - 1) * HeapItemGuid.ITEM_SIZE
        end = start + HeapItemGuid.ITEM_SIZE
        if start >= len(data):
            detail = "index does not address a visible heap byte"
            if declared is not None and len(data) < declared:
                detail += " (stream truncated: declared {}, available {})".format(
                    declared, len(data)
                )
            return HeapIndexCheck(
                status="out_of_bounds", detail=detail, **base_result
            )
        if end > len(data):
            return HeapIndexCheck(
                status="truncated",
                **dict(base_result, visible=True),
                offset=start,
                end=len(data),
                raw_data=data[start:],
                detail="GUID needs {} bytes, only {} visible".format(
                    HeapItemGuid.ITEM_SIZE, len(data) - start
                ),
            )

        item = self.get(index)
        base_result["visible"] = True
        base_result["fully_visible"] = True
        return HeapIndexCheck(
            status="canonical",
            offset=start,
            end=end,
            raw_data=item.raw_data if item is not None else data[start:end],
            rva=self.rva + start,
            **base_result,
        )

    def __len__(self) -> int:
        return len(self.__data__) // HeapItemGuid.ITEM_SIZE

    @overload
    def __getitem__(self, i: int) -> HeapItemGuid:
        ...

    @overload
    def __getitem__(self, i: slice) -> List[HeapItemGuid]:
        ...

    def __getitem__(self, i):
        if isinstance(i, int):
            if i < 0:
                # convert negative index into positive
                index0 = len(self) + i
            else:
                index0 = i
            item = self.get(index0 + 1)
            if item is None:
                raise IndexError(f"unexpected index: {i}")
            return item
        elif isinstance(i, slice):
            start, stop, step = i.indices(len(self))
            return [self[index] for index in range(start, stop, step)]
        raise IndexError(f"unexpected type '{type(i)}'")


class MDTablesStruct(Structure):
    Reserved_1: int
    MajorVersion: int
    MinorVersion: int
    HeapOffsetSizes: int
    Reserved_2: int
    MaskValid: int
    MaskSorted: int


class MetaDataTables(base.ClrStream):
    """Holds CLR (.NET) Metadata Tables.

    struct:     the stream list entry
    header:     IMAGE_CLR_METADATA_TABLES structure
    tables:     dict of tables where table number is key and value is CLRMetaDataTable object
    tables_list:            list of tables, in processing order
    strings_offset_size:    number of bytes
    guids_offset_size:      number of bytes
    blobs_offset_size:      number of bytes
    """

    _format = (
        "IMAGE_CLR_METADATA_TABLES",
        (
            "I,Reserved_1",
            "B,MajorVersion",
            "B,MinorVersion",
            "B,HeapOffsetSizes",
            "B,Reserved_2",
            "Q,MaskValid",
            "Q,MaskSorted",
        ),
    )

    header: Optional[MDTablesStruct]
    tables: Dict[Union[str, int], base.ClrMetaDataTable]
    tables_list: List[base.ClrMetaDataTable]
    strings_offset_size: int
    guids_offset_size: int
    blobs_offset_size: int

    # from https://www.ntcore.com/files/dotnetformat.htm
    # and https://referencesource.microsoft.com/System.AddIn/System/Addin/MiniReflection/MetadataReader/Metadata.cs.html#123
    Module:                 Optional[mdtable.Module]
    TypeRef:                Optional[mdtable.TypeRef]
    TypeDef:                Optional[mdtable.TypeDef]
    Field:                  Optional[mdtable.Field]
    MethodDef:              Optional[mdtable.MethodDef]
    Param:                  Optional[mdtable.Param]
    InterfaceImpl:          Optional[mdtable.InterfaceImpl]
    MemberRef:              Optional[mdtable.MemberRef]
    Constant:               Optional[mdtable.Constant]
    CustomAttribute:        Optional[mdtable.CustomAttribute]
    FieldMarshal:           Optional[mdtable.FieldMarshal]
    DeclSecurity:           Optional[mdtable.DeclSecurity]
    ClassLayout:            Optional[mdtable.ClassLayout]
    FieldLayout:            Optional[mdtable.FieldLayout]
    StandAloneSig:          Optional[mdtable.StandAloneSig]
    EventMap:               Optional[mdtable.EventMap]
    Event:                  Optional[mdtable.Event]
    PropertyMap:            Optional[mdtable.PropertyMap]
    Property:               Optional[mdtable.Property]
    MethodSemantics:        Optional[mdtable.MethodSemantics]
    MethodImpl:             Optional[mdtable.MethodImpl]
    ModuleRef:              Optional[mdtable.ModuleRef]
    TypeSpec:               Optional[mdtable.TypeSpec]
    ImplMap:                Optional[mdtable.ImplMap]
    FieldRva:               Optional[mdtable.FieldRva]
    Assembly:               Optional[mdtable.Assembly]
    AssemblyProcessor:      Optional[mdtable.AssemblyProcessor]
    AssemblyOS:             Optional[mdtable.AssemblyOS]
    AssemblyRef:            Optional[mdtable.AssemblyRef]
    AssemblyRefProcessor:   Optional[mdtable.AssemblyRefProcessor]
    AssemblyRefOS:          Optional[mdtable.AssemblyRefOS]
    File:                   Optional[mdtable.File]
    ExportedType:           Optional[mdtable.ExportedType]
    ManifestResource:       Optional[mdtable.ManifestResource]
    NestedClass:            Optional[mdtable.NestedClass]
    GenericParam:           Optional[mdtable.GenericParam]
    GenericParamConstraint: Optional[mdtable.GenericParamConstraint]
    Unused:                 Optional[mdtable.Unused]

    def __init__(self, metadata_rva: int, stream_struct: base.StreamStruct, stream_data: bytes):
        super().__init__(metadata_rva, stream_struct, stream_data)
        self.header = None
        self.tables = dict()
        self.tables_list = list()
        strings_offset_size = 0
        guids_offset_size = 0
        blobs_offset_size = 0
        self.Module: Optional[mdtable.Module] = None
        self.TypeRef: Optional[mdtable.TypeRef] = None
        self.TypeDef: Optional[mdtable.TypeDef] = None
        self.Field: Optional[mdtable.Field] = None
        self.MethodDef: Optional[mdtable.MethodDef] = None
        self.Param: Optional[mdtable.Param] = None
        self.InterfaceImpl: Optional[mdtable.InterfaceImpl] = None
        self.MemberRef: Optional[mdtable.MemberRef] = None
        self.Constant: Optional[mdtable.Constant] = None
        self.CustomAttribute: Optional[mdtable.CustomAttribute] = None
        self.FieldMarshal: Optional[mdtable.FieldMarshal] = None
        self.DeclSecurity: Optional[mdtable.DeclSecurity] = None
        self.ClassLayout: Optional[mdtable.ClassLayout] = None
        self.FieldLayout: Optional[mdtable.FieldLayout] = None
        self.StandAloneSig: Optional[mdtable.StandAloneSig] = None
        self.EventMap: Optional[mdtable.EventMap] = None
        self.Event: Optional[mdtable.Event] = None
        self.PropertyMap: Optional[mdtable.PropertyMap] = None
        self.Property: Optional[mdtable.Property] = None
        self.MethodSemantics: Optional[mdtable.MethodSemantics] = None
        self.MethodImpl: Optional[mdtable.MethodImpl] = None
        self.ModuleRef: Optional[mdtable.ModuleRef] = None
        self.TypeSpec: Optional[mdtable.TypeSpec] = None
        self.ImplMap: Optional[mdtable.ImplMap] = None
        self.FieldRva: Optional[mdtable.FieldRva] = None
        self.Assembly: Optional[mdtable.Assembly] = None
        self.AssemblyProcessor: Optional[mdtable.AssemblyProcessor] = None
        self.AssemblyOS: Optional[mdtable.AssemblyOS] = None
        self.AssemblyRef: Optional[mdtable.AssemblyRef] = None
        self.AssemblyRefProcessor: Optional[mdtable.AssemblyRefProcessor] = None
        self.AssemblyRefOS: Optional[mdtable.AssemblyRefOS] = None
        self.File: Optional[mdtable.File] = None
        self.ExportedType: Optional[mdtable.ExportedType] = None
        self.ManifestResource: Optional[mdtable.ManifestResource] = None
        self.NestedClass: Optional[mdtable.NestedClass] = None
        self.GenericParam: Optional[mdtable.GenericParam] = None
        self.GenericParamConstraint: Optional[mdtable.GenericParamConstraint] = None
        self.Unused: Optional[mdtable.Unused] = None

    def parse(self, streams: List[base.ClrStream], lazy_load=False):
        """
        this may raise an exception if the data cannot be parsed correctly.
        however, `self` may still be partially initialized with *some* data.
        """
        STRINGS_MASK = 0x01
        GUIDS_MASK = 0x02
        BLOBS_MASK = 0x04
        DELTA_ONLY_MASK = 0x20
        EXTRA_DATA_MASK = 0x40
        HAS_DELETE_MASK = 0x80
        MAX_TABLES = 64

        # we may be able to parse some data before reaching corruption.
        # so, we'll keep parsing all we can, which updates `self` in-place,
        # and then raise the first deferred exception captured here.
        deferred_exceptions = list()

        header_len = Structure(self.__class__._format).sizeof()
        if not self.__data__ or len(self.__data__) < header_len:
            logger.warning("unable to read .NET metadata tables")
            raise errors.dnFormatError("Unable to read .NET metadata tables")

        #### parse header
        header_struct = MDTablesStruct(self._format, file_offset=self.file_offset)
        header_struct.__unpack__(self.__data__)
        self.header = header_struct

        #### heaps offsets
        if header_struct.HeapOffsetSizes & STRINGS_MASK:
            strings_offset_size = 4
        else:
            strings_offset_size = 2
        if header_struct.HeapOffsetSizes & GUIDS_MASK:
            guids_offset_size = 4
        else:
            guids_offset_size = 2
        if header_struct.HeapOffsetSizes & BLOBS_MASK:
            blobs_offset_size = 4
        else:
            blobs_offset_size = 2
        self.strings_offset_size = strings_offset_size
        self.guids_offset_size = guids_offset_size
        self.blobs_offset_size = blobs_offset_size

        #### heaps
        strings_heap: Optional[StringsHeap] = None
        guid_heap: Optional[GuidHeap] = None
        blob_heap: Optional[BlobHeap] = None
        for s in streams:
            # Find the last instance of the strings, guid, and blob heaps.
            # If there are multiple instances of a type, dotnet runtime uses last.
            if isinstance(s, StringsHeap):
                strings_heap = s
            elif isinstance(s, GuidHeap):
                guid_heap = s
            elif isinstance(s, BlobHeap):
                blob_heap = s

        #### Parse tables rows list.
        #  It is a variable length array of dwords.  Each dword is
        #  the number of rows in a table.  They are ordered by table
        #  number, smallest first.  Only the tables needed/defined
        #  are listed, thus the variable length and need to parse
        #  the header's MaskValid member.
        cur_rva = self.rva + header_len
        table_rowcounts = []
        # read all row counts
        for i in range(MAX_TABLES):
            # if table bit is set
            if header_struct.MaskValid & 2 ** i != 0:
                # read the row count
                row_count = self.get_dword_at_rva(cur_rva)
                # sanity check
                if row_count > self.sizeof():
                    err_msg = (
                        f"metadata table {i} row_count {row_count} larger than stream size {self.sizeof()}"
                    )
                    logger.warning(err_msg)
                    deferred_exceptions.append(errors.dnFormatError(err_msg))
                table_rowcounts.append(row_count)
                # increment to next dword
                cur_rva += 4
            else:
                table_rowcounts.append(0)

        # consume an extra dword if the extra data bit is set
        if header_struct.HeapOffsetSizes & EXTRA_DATA_MASK == EXTRA_DATA_MASK:
            cur_rva += 4

        # initialize all tables
        for i in range(MAX_TABLES):
            # if table bit is set
            if header_struct.MaskValid & 2 ** i:
                is_sorted = header_struct.MaskSorted & 2 ** i != 0
                try:
                    table = mdtable.ClrMetaDataTableFactory.createTable(
                        i,
                        table_rowcounts,
                        is_sorted,
                        self.strings_offset_size,
                        self.guids_offset_size,
                        self.blobs_offset_size,
                        strings_heap,
                        guid_heap,
                        blob_heap,
                        self,
                        lazy_load,
                    )
                except errors.dnFormatError as e:
                    table = None
                    deferred_exceptions.append(e)
                    logger.warning(str(e))
                if not table:
                    logger.warning("invalid .NET metadata table list @ %d RVA: 0x%x", i, cur_rva)
                    # Everything up to this point has been saved in the object and is accessible,
                    # but more can be parsed, so we delay raising exception.

                    deferred_exceptions.append(errors.dnFormatError(
                        "Invalid .NET metadata table list @ {} rva:{}".format(
                            i, cur_rva
                        ))
                    )
                    continue
                # table number
                table.number = i
                # add to tables dict
                self.tables[i] = table
                # add to tables list
                self.tables_list.append(table)
                # set member, to allow reference by name
                if table.name:
                    setattr(self, table.name, table)

        if lazy_load:
            self._loaded = False
            stream_end_rva = self.rva + self.sizeof()

            def full_loader():
                # Called if a property is accessed that requires data from other tables.
                # This will be called multiple times while parsing tables.
                if not self._loaded:
                    self._loaded = True
                    # parse_rows is redundant for lazy loading
                    for table in self.tables_list:
                        table.parse(self.tables_list)

            # Setup lazy loading for all tables
            for table in self.tables_list:
                if table.row_size > 0 and table.num_rows > 0:
                    table.rva = cur_rva
                    table.file_offset = self.get_file_offset(table.rva)
                    # calculate the table size
                    table_size = table.row_size * table.num_rows
                    # sanity check: if table size is more than data in stream
                    if cur_rva + table_size > self.rva + self.sizeof():
                        # the table is too large
                        err_msg = f"Metadata table {table.name} with row_size {table.row_size} and num_rows {table.num_rows} is larger than stream size {self.sizeof()}"
                        deferred_exceptions.append(
                            errors.dnFormatError(err_msg)
                        )
                        logging.warning(err_msg)
                        available_size = max(0, stream_end_rva - cur_rva)
                        table_data = self.get_data_at_rva(cur_rva, available_size)
                        table.setup_lazy_load(cur_rva, table_data, full_loader)
                        break
                    table_data = self.get_data_at_rva(
                        cur_rva, table.row_size * table.num_rows
                    )
                    table.setup_lazy_load(cur_rva, table_data, full_loader)
                    cur_rva += table.row_size * table.num_rows
        else:
            #### parse each table
            # here, cur_rva points to start of table rows
            stream_end_rva = self.rva + self.sizeof()
            for table in self.tables_list:
                if table.row_size > 0 and table.num_rows > 0:
                    table.rva = cur_rva
                    table.file_offset = self.get_file_offset(cur_rva)
                    # calculate the table size
                    table_size = table.row_size * table.num_rows
                    # sanity check: if table size is more than data in stream
                    if cur_rva + table_size > self.rva + self.sizeof():
                        # the table is too large
                        err_msg = f"Metadata table {table.name} with row_size {table.row_size} and num_rows {table.num_rows} is larger than stream size {self.sizeof()}"
                        deferred_exceptions.append(
                            errors.dnFormatError(err_msg)
                        )
                        logging.warning(err_msg)
                        available_size = max(0, stream_end_rva - cur_rva)
                        table_data = self.get_data_at_rva(cur_rva, available_size)
                        table.parse_rows(cur_rva, table_data)
                        cur_rva += len(table_data)
                        break
                    table_data = self.get_data_at_rva(
                        cur_rva, table.row_size * table.num_rows
                    )
                    # parse structures (populates .struct for each row)
                    table.parse_rows(cur_rva, table_data)
                    # move to next set of rows
                    cur_rva += table.row_size * table.num_rows
            #### finalize parsing each table
            # For each row, de-references indexes in the .struct and populates row attributes.
            for table in self.tables_list:
                table.parse(self.tables_list)

        # raise warning/error
        if deferred_exceptions:
            raise deferred_exceptions[0]
