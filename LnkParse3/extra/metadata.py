from enum import IntEnum
from struct import error as StructError  # noqa: N812
from struct import unpack

from LnkParse3.extra.lnk_extra_base import LnkExtraBase
from LnkParse3.utils import parse_filetime
from LnkParse3.utils import parse_uuid


"""
------------------------------------------------------------------
|     0-7b     |     8-15b     |     16-23b     |     24-31b     |
------------------------------------------------------------------
|              <u_int32> BlockSize >= 0x0000000C                 |
------------------------------------------------------------------
|            <u_int32> BlockSignature == 0xA0000009              |
------------------------------------------------------------------
|                     <u_int32> StoreSize                        |
------------------------------------------------------------------
|       <vector<SerilaizedPropertyStorage>> PropertyStore        |
|                             ? B                                |
------------------------------------------------------------------
"""


class PropertyType(IntEnum):
    # fmt: off
    VT_EMPTY = 0x0000 #Type is undefined, and the minimum property set version is 0.
    VT_NULL = 0x0001 #Type is null, and the minimum property set version is 0.
    VT_I2 = 0x0002 #Type is 16-bit signed integer, and the minimum property set version is 0.
    VT_I4 = 0x0003 #Type is 32-bit signed integer, and the minimum property set version is 0.
    VT_R4 = 0x0004 #Type is 4-byte (single-precision) IEEE floating-point number, and the
                   #minimum property set version is 0.
    VT_R8 = 0x0005 #Type is 8-byte (double-precision) IEEE floating-point number, and the
                   #minimum property set version is 0.
    VT_CY = 0x0006 #Type is CURRENCY, and the minimum property set version is 0.
    VT_DATE = 0x0007 #Type is DATE, and the minimum property set version is 0.
    VT_BSTR = 0x0008 #Type is CodePageString, and the minimum property set version is 0.
    VT_ERROR = 0x000A #Type is HRESULT, and the minimum property set version is 0.
    VT_BOOL = 0x000B #Type is VARIANT_BOOL, and the minimum property set version is 0.
    VT_DECIMAL = 0x000E #Type is DECIMAL, and the minimum property set version is 0.
    VT_I1 = 0x0010 #Type is 1-byte signed integer, and the minimum property set version is 1.
    VT_UI1 = 0x0011 #Type is 1-byte unsigned integer, and the minimum property set version is 0.
    VT_UI2 = 0x0012 #Type is 2-byte unsigned integer, and the minimum property set version is 0.
    VT_UI4 = 0x0013 #Type is 4-byte unsigned integer, and the minimum property set version is 0.
    VT_I8 = 0x0014 #Type is 8-byte signed integer, and the minimum property set version is 0.
    VT_UI8 = 0x0015 #Type is 8-byte unsigned integer, and the minimum property set version is 0.
    VT_INT = 0x0016 #Type is 4-byte signed integer, and the minimum property set version is 1.
    VT_UINT = 0x0017 #Type is 4-byte unsigned integer, and the minimum property set version is 1.
    VT_LPSTR = 0x001E #Type is CodePageString, and the minimum property set version is 0.
    VT_LPWSTR = 0x001F #Type is UnicodeString, and the minimum property set version is 0.
    VT_FILETIME = 0x0040 #Type is FILETIME, and the minimum property set version is 0.
    VT_BLOB = 0x0041 #Type is binary large object (BLOB), and the minimum property set version is 0.
    VT_STREAM = 0x0042 #Type is Stream, and the minimum property set version is 0. VT_STREAM is not
                       #allowed in a simple property set.
    VT_STORAGE = 0x0043 #Type is Storage, and the minimum property set version is 0. VT_STORAGE is not
                        #allowed in a simple property set.
    VT_STREAMED_Object = 0x0044 #Type is Stream representing an Object in an application-specific manner, and the
                                #minimum property set version is 0. VT_STREAMED_Object is not allowed in a simple
                                #property set.
    VT_STORED_Object = 0x0045 #Type is Storage representing an Object in an application-specific manner, and the
                              #minimum property set version is 0. VT_STORED_Object is not allowed in a simple
                              #property set.
    VT_BLOB_Object = 0x0046 #Type is BLOB representing an object in an application-specific manner. The minimum
                            #property set version is 0.
    VT_CF = 0x0047 #Type is PropertyIdentifier, and the minimum property set version is 0.
    VT_CLSID = 0x0048 #Type is CLSID, and the minimum property set version is 0.
    VT_VERSIONED_STREAM = 0x0049 #Type is Stream with application-specific version GUID (VersionedStream). The
                                 #minimum property set version is 0. VT_VERSIONED_STREAM is not allowed in a
                                 #simple property set.

    VT_VECTOR_I2 = 0x1002 #Type is Vector of 16-bit signed integers, and the minimum property set version is 0.
    VT_VECTOR_I4 = 0x1003 #Type is Vector of 32-bit signed integers, and the minimum property set version is 0.
    VT_VECTOR_R4 = 0x1004 #Type is Vector of 4-byte (single-precision) IEEE floating-point numbers, and
                          #the minimum property set version is 0
    VT_VECTOR_R8 = 0x1005 #Type is Vector of 8-byte (double-precision) IEEE floating-point numbers, and
                          #the minimum property set version is 0.
    VT_VECTOR_CY = 0x1006 #Type is Vector of CURRENCY, and the minimum property set version is 0.
    VT_VECTOR_DATE = 0x1007 #Type is Vector of DATE, and the minimum property set version is 0.
    VT_VECTOR_BSTR = 0x1008 #Type is Vector of CodePageString, and the minimum property set version is 0.
    VT_VECTOR_ERROR = 0x100A #Type is Vector of HRESULT, and the minimum property set version is 0.
    VT_VECTOR_BOOL = 0x100B #Type is Vector of VARIANT_BOOL, and the minimum property set version is 0.
    VT_VECTOR_VARIANT = 0x100C #Type is Vector of variable-typed properties, and the minimum property set version is 0.
    VT_VECTOR_I1 = 0x1010 #Type is Vector of 1-byte signed integers and the minimum property set version is 1.
    VT_VECTOR_UI1 = 0x1011 #Type is Vector of 1-byte unsigned integers, and the minimum property set version is 0.
    VT_VECTOR_UI2 = 0x1012 #Type is Vector of 2-byte unsigned integers, and the minimum property set version is 0.
    VT_VECTOR_UI4 = 0x1013 #Type is Vector of 4-byte unsigned integers, and the minimum property set version is 0.
    VT_VECTOR_I8 = 0x1014 #Type is Vector of 8-byte signed integers, and the minimum property set version is 0.
    VT_VECTOR_UI8 = 0x1015 #Type is Vector of 8-byte unsigned integers and the minimum property set version is 0.
    VT_VECTOR_LPSTR = 0x101E #Type is Vector of CodePageString, and the minimum property set version is 0.
    VT_VECTOR_LPWSTR = 0x101F #Type is Vector of UnicodeString, and the minimum property set version is 0.
    VT_VECTOR_FILETIME = 0x1040 #Type is Vector of FILETIME, and the minimum property set version is 0.
    VT_VECTOR_CF = 0x1047 #Type is Vector of PropertyIdentifier, and the minimum property set version is 0.
    VT_VECTOR_CLSID = 0x1048 #Type is Vector of CLSID, and the minimum property set version is 0

    VT_ARRAY_I2 = 0x2002 #Type is Array of 16-bit signed integers, and the minimum property set version is 1.
    VT_ARRAY_I4 = 0x2003 #Type is Array of 32-bit signed integers, and the minimum property set version is 1.
    VT_ARRAY_R4 = 0x2004 #Type is Array of 4-byte (single-precision) IEEE floating-point numbers, and
                         #the minimum property set version is 1.
    VT_ARRAY_R8 = 0x2005 #Type is IEEE floating-point numbers, and the minimum property set version is 1.
    VT_ARRAY_CY = 0x2006 #Type is Array of CURRENCY, and the minimum property set version is 1.
    VT_ARRAY_DATE = 0x2007 #Type is Array of DATE, and the minimum property set version is 1.
    VT_ARRAY_BSTR = 0x2008 #Type is Array of CodePageString, and the minimum property set version is 1.
    VT_ARRAY_ERROR = 0x200A #Type is Array of HRESULT, and the minimum property set version is 1.
    VT_ARRAY_BOOL = 0x200B #Type is Array of VARIANT_BOOL, and the minimum property set version is 1.
    VT_ARRAY_VARIANT = 0x200C #Type is Array of variable-typed properties, and the minimum property set version is 1.
    VT_ARRAY_DECIMAL = 0x200E #Type is Array of DECIMAL, and the minimum property set version is 1.
    VT_ARRAY_I1 = 0x2010 #Type is Array of 1-byte signed integers, and the minimum property set version is 1.
    VT_ARRAY_UI1 = 0x2011 #Type is Array of 1-byte unsigned integers, and the minimum property set version is 1.
    VT_ARRAY_UI2 = 0x2012 #Type is Array of 2-byte unsigned integers, and the minimum property set version is 1.
    VT_ARRAY_UI4 = 0x2013 #Type is Array of 4-byte unsigned integers, and the minimum property set version is 1.
    VT_ARRAY_INT = 0x2016 #Type is Array of 4-byte signed integers, and the minimum property set version is 1.
    VT_ARRAY_UINT = 0x2017 #Type is Array of 4-byte unsigned integers, and the minimum property set version is 1
    # fmt: on


def _property_type_name(value_type):
    try:
        return PropertyType(value_type).name
    except ValueError:
        return "UNKNOWN_0x%04X" % value_type


def _is_known_property_type(value_type):
    if value_type is None:
        return False
    try:
        PropertyType(value_type)
    except ValueError:
        return False
    return True


class PropertyStoreEntry(dict):
    """A single PropertyStore value with a lossless location.

    The dictionary itself contains the stable, JSON-friendly fields.  Extra
    details (type number, byte range, ...) are available as attributes and
    through :meth:`as_detailed_dict`.
    """

    _ALIASES = {
        "id": "property_id",
        "property_name": "property_id",
        "type": "value_type",
        "declared_type": "value_type",
        "type_name": "value_type",
        "raw": "raw_value",
        "raw_hex": "raw_value",
        "raw_bytes": "raw_value",
    }

    def __init__(
        self,
        format_id,
        property_id,
        occurrence,
        value_type,
        value,
        type_id=None,
        raw_value=b"",
        raw_range=None,
        value_size=None,
        offset=None,
        index=None,
        error=None,
        known_type=True,
    ):
        fields = {
            "format_id": format_id,
            "property_id": property_id,
            "occurrence": occurrence,
            "value_type": value_type,
            "value": value,
        }
        if not known_type:
            fields["raw_value"] = raw_value.hex() if raw_value is not None else None
            fields["raw_range"] = list(raw_range) if raw_range else None
        if error:
            fields["error"] = error
        super().__init__(fields)

        self.type_id = type_id
        self.raw_value = raw_value
        self.raw_range = raw_range
        self.value_size = value_size
        self.offset = offset
        self.index = index
        self.error = error
        self.known_type = known_type
        self.format_id = format_id
        self.property_id = property_id
        self.occurrence = occurrence
        self.value_type = value_type
        self.value = value

    @property
    def key(self):
        return (self.format_id, self.property_id, self.occurrence)

    def location(self):
        return self.key

    def _canonical_key(self, key):
        key = self._ALIASES.get(key, key)
        if key == "type_id":
            return "value_type_id"
        return key

    def __getitem__(self, key):
        key = self._canonical_key(key)
        if key == "value_type_id":
            return self.type_id
        if key == "raw_range":
            if dict.__contains__(self, "raw_range"):
                return dict.__getitem__(self, "raw_range")
            return self.raw_range
        if key == "start":
            return self.raw_range[0] if self.raw_range else None
        if key == "end":
            return self.raw_range[1] if self.raw_range else None
        if key == "offset":
            return self.offset
        if key in ("index", "position", "item_index"):
            return self.index
        if key == "value_size":
            return self.value_size
        return dict.__getitem__(self, key)

    def get(self, key, default=None):
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key):
        try:
            self[key]
        except KeyError:
            return False
        return True

    def keys(self):
        return dict.keys(self)

    def items(self):
        return dict.items(self)

    def as_dict(self):
        return dict(self)

    def as_detailed_dict(self):
        return {
            "format_id": self.format_id,
            "property_id": self.property_id,
            "occurrence": self.occurrence,
            "type_id": self.type_id,
            "value_type": self.value_type,
            "value": self.value,
            "raw_value": self.raw_value.hex() if self.raw_value is not None else None,
            "raw_range": list(self.raw_range) if self.raw_range else None,
            "value_size": self.value_size,
            "offset": self.offset,
            "index": self.index,
            "error": self.error,
        }


class _ParsedValue:
    def __init__(self, value=None, consumed=0, raw_value=b"", errors=None):
        self.value = value
        self.consumed = consumed
        self.raw_value = raw_value
        self.errors = list(errors or [])


class PropertyStoreEntries(list):
    """An ordered list of entries that also supports composite-key lookup."""

    def _find(self, key):
        if not isinstance(key, tuple):
            return None
        for entry in self:
            if entry.key == key:
                return entry
        return None

    def __getitem__(self, key):
        if isinstance(key, (int, slice)):
            return list.__getitem__(self, key)
        entry = self._find(key)
        if entry is None:
            raise KeyError(key)
        return entry

    def get(self, key, default=None):
        entry = self._find(key)
        return entry if entry is not None else default

    def __contains__(self, key):
        if isinstance(key, tuple):
            return self._find(key) is not None
        return list.__contains__(self, key)

    def keys(self):
        return [entry.key for entry in self]

    def values(self):
        return list(self)

    def items(self):
        return [(entry.key, entry) for entry in self]


class TypedPropertyValue:
    """
    ------------------------------------------------------------------
    |     0-7b     |     8-15b     |     16-23b     |     24-31b     |
    ------------------------------------------------------------------
    |      <PropertyType> Type     |        Padding == 0x0000        |
    ------------------------------------------------------------------
    |                       <variable> Value                         |
    |                             ? B                                |
    ------------------------------------------------------------------
    """

    def __init__(self, raw, text_processor, offset=0):
        self._raw = raw
        self._text_processor = text_processor
        self.offset = offset
        self._parsed = None

    def __len__(self):
        return len(self._raw)

    def value_type(self):
        start, end = 0, 2
        return unpack("<H", self._raw[start:end])[0]

    def value_padding(self):
        start, end = 2, 4
        return unpack("<H", self._raw[start:end])[0]

    def type_name(self):
        if len(self._raw) < 2:
            return "UNKNOWN"
        return _property_type_name(self.value_type())

    @property
    def raw_range(self):
        parsed = self.parse()
        return (self.offset + 4, self.offset + 4 + parsed.consumed)

    def raw_value(self):
        return self.parse().raw_value

    def errors(self):
        return self.parse().errors

    def value(self):
        return self.parse().value

    def legacy_value(self):
        """Value used by the historical summary representation."""
        if len(self._raw) < 4 or self.value_padding() != 0:
            return None
        if self.value_type() == PropertyType.VT_I2:
            if len(self._raw) < 6:
                return None
            return unpack("<h", self._raw[4:6])[0]
        if self.value_type() == PropertyType.VT_LPWSTR:
            if len(self._raw) < 8:
                return None
            unicode_string_size = unpack("<I", self._raw[4:8])[0] * 2
            unicode_string = self._raw[8 : 8 + unicode_string_size]
            return self._text_processor.read_unicode_string(unicode_string)
        return None

    def parse(self):
        if self._parsed is not None:
            return self._parsed

        raw = self._raw or b""
        if len(raw) < 4:
            errors = ["truncated TypedPropertyValue header"]
            self._parsed = _ParsedValue(raw_value=raw, consumed=len(raw), errors=errors)
            return self._parsed

        value_type = unpack("<H", raw[0:2])[0]
        padding = unpack("<H", raw[2:4])[0]
        errors = []
        if padding != 0:
            errors.append("TypedPropertyValue padding must be zero: 0x%04X" % padding)

        data = raw[4:]
        try:
            parsed = self._parse_value(value_type, data)
        except (IndexError, OverflowError, StructError, ValueError) as e:
            parsed = _ParsedValue(raw_value=data, consumed=len(data), errors=[str(e)])

        parsed.errors = errors + parsed.errors
        if parsed.consumed > len(data):
            parsed.consumed = len(data)
        self._parsed = parsed
        return parsed

    def _parse_value(self, value_type, data):
        if (value_type & 0xF000) == 0x1000:
            parsed = self._parse_vector(value_type, data)
            return parsed

        try:
            scalar_type = PropertyType(value_type)
        except ValueError:
            return _ParsedValue(value=bytes(data), consumed=len(data), raw_value=data)

        return self._parse_scalar(scalar_type, data)

    def _parse_scalar(self, value_type, data):
        fixed_types = {
            PropertyType.VT_I2: ("<h", 2),
            PropertyType.VT_UI2: ("<H", 2),
            PropertyType.VT_I4: ("<i", 4),
            PropertyType.VT_UI4: ("<I", 4),
            PropertyType.VT_INT: ("<i", 4),
            PropertyType.VT_UINT: ("<I", 4),
            PropertyType.VT_R4: ("<f", 4),
            PropertyType.VT_R8: ("<d", 8),
            PropertyType.VT_DATE: ("<d", 8),
            PropertyType.VT_I8: ("<q", 8),
            PropertyType.VT_UI8: ("<Q", 8),
            PropertyType.VT_CY: ("<q", 8),
            PropertyType.VT_I1: ("<b", 1),
            PropertyType.VT_UI1: ("<B", 1),
            PropertyType.VT_BOOL: ("<H", 2),
            PropertyType.VT_ERROR: ("<i", 4),
        }

        if value_type in (PropertyType.VT_EMPTY, PropertyType.VT_NULL):
            return _ParsedValue(value=None, consumed=0)

        if value_type in fixed_types:
            fmt, size = fixed_types[value_type]
            if len(data) < size:
                return _ParsedValue(consumed=len(data), raw_value=data, errors=["truncated value"])
            value = unpack(fmt, data[:size])[0]
            if value_type == PropertyType.VT_BOOL:
                value = bool(value)
            return _ParsedValue(value=value, consumed=size, raw_value=data[:size])

        if value_type == PropertyType.VT_FILETIME:
            if len(data) < 8:
                return _ParsedValue(
                    consumed=len(data), raw_value=data, errors=["truncated FILETIME"]
                )
            return _ParsedValue(value=parse_filetime(data[:8]), consumed=8, raw_value=data[:8])

        if value_type == PropertyType.VT_CLSID:
            if len(data) < 16:
                return _ParsedValue(consumed=len(data), raw_value=data, errors=["truncated CLSID"])
            return _ParsedValue(value=parse_uuid(data[:16]), consumed=16, raw_value=data[:16])

        if value_type == PropertyType.VT_LPSTR:
            return self._parse_codepage_string(data)

        if value_type == PropertyType.VT_LPWSTR:
            return self._parse_unicode_string(data)

        if value_type == PropertyType.VT_BSTR:
            return self._parse_codepage_string(data)

        if value_type == PropertyType.VT_BLOB:
            return self._parse_blob(data, value_as_bytes=True)

        if value_type == PropertyType.VT_CF:
            return self._parse_blob(data, value_as_bytes=False)

        return _ParsedValue(value=bytes(data), consumed=len(data), raw_value=data)

    def _parse_codepage_string(self, data):
        if len(data) < 4:
            return _ParsedValue(
                consumed=len(data), raw_value=data, errors=["truncated string size"]
            )

        size = unpack("<I", data[:4])[0]
        payload_end = 4 + size
        payload = data[4 : min(payload_end, len(data))]
        errors = []
        if payload_end > len(data):
            errors.append("truncated CodePageString")
        if size == 0:
            errors.append("CodePageString has no terminator")
            value = ""
        else:
            if not payload or payload[-1] != 0:
                errors.append("CodePageString is not null terminated")
            value = self._text_processor.read_string(payload)

        padded_size = (size + 3) & ~3
        structure_end = 4 + padded_size
        consumed = min(structure_end, len(data))
        padding = data[payload_end:structure_end]
        if len(padding) < padded_size - size:
            errors.append("truncated CodePageString padding")
        elif any(padding):
            errors.append("CodePageString padding is not zero")

        return _ParsedValue(
            value=value,
            consumed=consumed,
            raw_value=data[:consumed],
            errors=errors,
        )

    def _parse_unicode_string(self, data):
        if len(data) < 4:
            return _ParsedValue(
                consumed=len(data), raw_value=data, errors=["truncated string size"]
            )

        size = unpack("<I", data[:4])[0]
        byte_size = size * 2
        payload_end = 4 + byte_size
        payload = data[4 : min(payload_end, len(data))]
        errors = []
        if payload_end > len(data):
            errors.append("truncated UnicodeString")
        if size == 0:
            errors.append("UnicodeString has no terminator")
            value = ""
        else:
            if len(payload) < 2 or payload[-2:] != b"\x00\x00":
                errors.append("UnicodeString is not null terminated")
            value = self._text_processor.read_unicode_string(payload)

        padded_size = (byte_size + 3) & ~3
        structure_end = 4 + padded_size
        consumed = min(structure_end, len(data))
        padding = data[payload_end:structure_end]
        if len(padding) < padded_size - byte_size:
            errors.append("truncated UnicodeString padding")
        elif any(padding):
            errors.append("UnicodeString padding is not zero")

        return _ParsedValue(
            value=value,
            consumed=consumed,
            raw_value=data[:consumed],
            errors=errors,
        )

    def _parse_blob(self, data, value_as_bytes):
        if len(data) < 4:
            return _ParsedValue(consumed=len(data), raw_value=data, errors=["truncated BLOB size"])

        size = unpack("<I", data[:4])[0]
        payload_end = 4 + size
        payload = data[4 : min(payload_end, len(data))]
        errors = []
        if payload_end > len(data):
            errors.append("truncated BLOB")

        padded_size = (size + 3) & ~3
        structure_end = 4 + padded_size
        consumed = min(structure_end, len(data))
        padding = data[payload_end:structure_end]
        if len(padding) < padded_size - size:
            errors.append("truncated BLOB padding")
        elif any(padding):
            errors.append("BLOB padding is not zero")

        value = bytes(payload) if value_as_bytes else bytes(data[:consumed])
        return _ParsedValue(
            value=value,
            consumed=consumed,
            raw_value=bytes(data[:consumed]),
            errors=errors,
        )

    def _parse_vector(self, value_type, data):
        base_type = value_type & 0x0FFF
        try:
            scalar_type = PropertyType(base_type)
            known_base = not (
                scalar_type.name.startswith("VT_VECTOR_")
                or scalar_type.name.startswith("VT_ARRAY_")
            )
        except ValueError:
            scalar_type = None
            known_base = False

        if len(data) < 4:
            return _ParsedValue(
                consumed=len(data), raw_value=data, errors=["truncated vector count"]
            )

        count = unpack("<I", data[:4])[0]
        if not known_base:
            return _ParsedValue(value=bytes(data[4:]), consumed=len(data), raw_value=data)

        values = []
        errors = []
        offset = 4
        available = len(data) - offset
        if count > available:
            errors.append("vector count exceeds available data")
            count = available
        for index in range(count):
            try:
                parsed = self._parse_vector_element(scalar_type, data, offset)
            except (IndexError, OverflowError, StructError, ValueError) as e:
                errors.append("vector element %d: %s" % (index, e))
                break

            errors.extend("vector element %d: %s" % (index, error) for error in parsed.errors)
            if parsed.consumed <= 0:
                errors.append("vector element %d has zero size" % index)
                break

            values.append(parsed.value)
            offset += parsed.consumed
            if offset >= len(data) and index + 1 < count:
                errors.append("truncated vector")
                break

        return _ParsedValue(
            value=values,
            consumed=min(offset, len(data)),
            raw_value=data[: min(offset, len(data))],
            errors=errors,
        )

    def _parse_vector_element(self, value_type, data, offset):
        element_data = data[offset:]
        if value_type == PropertyType.VT_LPSTR:
            return self._parse_codepage_string(element_data)
        if value_type == PropertyType.VT_LPWSTR:
            return self._parse_unicode_string(element_data)
        if value_type == PropertyType.VT_BSTR:
            return self._parse_codepage_string(element_data)
        if value_type == PropertyType.VT_BLOB:
            return self._parse_blob(element_data, value_as_bytes=True)
        if value_type == PropertyType.VT_CF:
            return self._parse_blob(element_data, value_as_bytes=False)
        return self._parse_scalar(value_type, element_data)

    def as_dict(self):
        parsed = self.parse()
        return {
            "value_type": _property_type_name(self.value_type()),
            "value": parsed.value,
            "raw_range": list(self.raw_range),
            "error": "; ".join(parsed.errors) if parsed.errors else None,
        }


class SerializedPropertyValueIntegerName:
    """
    ------------------------------------------------------------------
    |     0-7b     |     8-15b     |     16-23b     |     24-31b     |
    ------------------------------------------------------------------
    |                     <u_int32> Value Size                       |
    ------------------------------------------------------------------
    |                          <u_int32> ID                          |
    ------------------------------------------------------------------
    |   Reserved   |      <vector<TypedPropertyValue>> Value         |
    |                             ? B                                |
    ------------------------------------------------------------------
    """

    def __init__(self, raw, text_processor, offset=0):
        self._raw = raw
        self._text_processor = text_processor
        self.offset = offset

    def value_size(self):
        start, end = 0, 4
        return unpack("<I", self._raw[start:end])[0]

    def id(self):
        start, end = 4, 8
        return unpack("<I", self._raw[start:end])[0]

    def property_id(self):
        return self.id()

    def _value_offset(self):
        return 9

    def value(self):
        return TypedPropertyValue(
            self._raw[self._value_offset() :],
            self._text_processor,
            offset=self.offset + self._value_offset(),
        )

    def entry(self, format_id, occurrence, index=None):
        typed = self.value()
        type_id = typed.value_type() if len(typed) >= 2 else None
        type_name = _property_type_name(type_id) if type_id is not None else "UNKNOWN"
        known_type = _is_known_property_type(type_id)
        parsed = typed.parse()
        return PropertyStoreEntry(
            format_id=format_id,
            property_id=self.id(),
            occurrence=occurrence,
            value_type=type_name,
            value=_json_value(parsed.value),
            type_id=type_id,
            raw_value=parsed.raw_value,
            raw_range=typed.raw_range,
            value_size=self.value_size(),
            offset=self.offset,
            index=index,
            error="; ".join(parsed.errors) if parsed.errors else None,
            known_type=known_type,
        )

    def as_dict(self):
        typed = self.value()
        return {
            "value_size": self.value_size(),
            "id": self.id(),
            "value": typed.legacy_value(),
            "value_type": typed.type_name(),
        }


class SerializedPropertyValueStringName:
    """
    ------------------------------------------------------------------
    |     0-7b     |     8-15b     |     16-23b     |     24-31b     |
    ------------------------------------------------------------------
    |                     <u_int32> Value Size                       |
    ------------------------------------------------------------------
    |                      <u_int32> Name Size                       |
    ------------------------------------------------------------------
    |   Reserved   |                   <str> Name                    |
    |                             ? B                                |
    ------------------------------------------------------------------
    |       <vector<TypedPropertyValue>> Value (see MS-OLEPS)        |
    |                             ? B                                |
    ------------------------------------------------------------------
    """

    def __init__(self, raw, text_processor, offset=0):
        self._raw = raw
        self._text_processor = text_processor
        self.offset = offset

    def value_size(self):
        start, end = 0, 4
        return unpack("<I", self._raw[start:end])[0]

    def name_size(self):
        start, end = 4, 8
        return unpack("<I", self._raw[start:end])[0]

    def name(self):
        start, end = 9, self._value_offset()
        if end > len(self._raw):
            end = len(self._raw)
        if start >= end:
            return ""
        binary = self._raw[start:end]
        return self._text_processor.read_unicode_string(binary)

    def property_id(self):
        return self.name()

    def _value_offset(self):
        return 9 + int(self.name_size())

    def value(self):
        offset = min(self._value_offset(), len(self._raw))
        return TypedPropertyValue(
            self._raw[offset:], self._text_processor, offset=self.offset + offset
        )

    def entry(self, format_id, occurrence, index=None):
        typed = self.value()
        type_id = typed.value_type() if len(typed) >= 2 else None
        type_name = _property_type_name(type_id) if type_id is not None else "UNKNOWN"
        known_type = _is_known_property_type(type_id)
        parsed = typed.parse()
        return PropertyStoreEntry(
            format_id=format_id,
            property_id=self.name(),
            occurrence=occurrence,
            value_type=type_name,
            value=_json_value(parsed.value),
            type_id=type_id,
            raw_value=parsed.raw_value,
            raw_range=typed.raw_range,
            value_size=self.value_size(),
            offset=self.offset,
            index=index,
            error="; ".join(parsed.errors) if parsed.errors else None,
            known_type=known_type,
        )

    def as_dict(self):
        typed = self.value()
        return {
            "value_size": self.value_size(),
            "name_size": self.name_size(),
            "name": self.name(),
            "value": typed.legacy_value(),
            "value_type": typed.type_name(),
        }


class SerializedPropertyStorage:
    """
    ------------------------------------------------------------------
    |     0-7b     |     8-15b     |     16-23b     |     24-31b     |
    ------------------------------------------------------------------
    |                    <u_int32> StorageSize                       |
    ------------------------------------------------------------------
    |                    Version == 0x53505331                       |
    ------------------------------------------------------------------
    |                      <GUID> FormatID                           |
    |                            16 B                                |
    ------------------------------------------------------------------
    |   <vector<SerializedPropertyValue>> SerializedPropertyValues   |
    |                             ? B                                |
    ------------------------------------------------------------------
    """

    def __init__(self, raw, text_processor, offset=0):
        self._raw = raw
        self._text_processor = text_processor
        self.offset = offset

    def storage_size(self):
        start, end = 0, 4
        return unpack("<I", self._raw[start:end])[0]

    def version(self):
        start, end = 4, 8
        version = unpack("<I", self._raw[start:end])[0]
        return hex(version)

    def format_id(self):
        start, end = 8, 24
        binary = self._raw[start:end]
        if len(binary) < 16:
            return None
        return parse_uuid(binary)

    def serialized_property_values(self):
        start = 24
        result = []

        serialized_property_value_class = SerializedPropertyValueIntegerName
        if self.format_id() == "D5CDD505-2E9C-101B-9397-08002B2CF9AE":
            serialized_property_value_class = SerializedPropertyValueStringName

        bound = self._storage_bound()
        while start + 4 <= bound:
            value_size = unpack("<I", self._raw[start : start + 4])[0]
            if value_size == 0:
                break

            raw_value = self._raw[start : min(start + value_size, len(self._raw))]
            value = serialized_property_value_class(
                raw_value, self._text_processor, offset=self.offset + start
            )

            result.append(value)
            if value_size < 8 or start + value_size > bound:
                break
            start += value_size

        return result

    def _storage_bound(self):
        if len(self._raw) < 4:
            return len(self._raw)
        storage_size = self.storage_size()
        if 24 <= storage_size <= len(self._raw):
            return storage_size
        return len(self._raw)

    def entries(self, occurrence_counters=None):
        counters = occurrence_counters if occurrence_counters is not None else {}
        result = []
        format_id = self.format_id()
        for index, value in enumerate(self.serialized_property_values()):
            try:
                property_id = value.property_id()
            except (IndexError, StructError, ValueError):
                property_id = value.offset

            counter_key = (format_id, property_id)
            occurrence = counters.get(counter_key, 0)
            counters[counter_key] = occurrence + 1
            result.append(value.entry(format_id, occurrence, index=index))
        return PropertyStoreEntries(result)

    def property_entries(self, occurrence_counters=None):
        return self.entries(occurrence_counters=occurrence_counters)

    def fidelity_entries(self, occurrence_counters=None):
        return self.entries(occurrence_counters=occurrence_counters)

    def read_only_entries(self, occurrence_counters=None):
        return self.entries(occurrence_counters=occurrence_counters)

    def as_entries(self):
        return self.entries()

    def as_list(self):
        return self.as_entries()

    def as_detailed_entries(self):
        return [entry.as_detailed_dict() for entry in self.entries()]

    def as_fidelity_dict(self):
        return {entry.key: entry.as_detailed_dict() for entry in self.entries()}

    def fidelity_dict(self):
        return self.as_fidelity_dict()

    def as_property_dict(self):
        return self.as_fidelity_dict()

    def property_dict(self):
        return self.as_fidelity_dict()

    def as_dict(self, fidelity=False, include_fidelity=False, detailed=False, **kwargs):
        tmp = {
            "storage_size": self.storage_size(),
            "version": self.version(),
            "format_id": self.format_id(),
            "serialized_property_values": [v.as_dict() for v in self.serialized_property_values()],
        }
        if fidelity or include_fidelity or detailed or kwargs.get("include_entries"):
            tmp["entries"] = self.as_entries()
        return tmp


class Metadata(LnkExtraBase):
    def name(self):
        return "METADATA_PROPERTIES_BLOCK"

    def store_size(self):
        start, end = 4, 8
        return unpack("<I", self._raw[start:end])[0]

    def property_store(self):
        start = 8
        result = []

        while start + 4 <= len(self._raw):
            storage = SerializedPropertyStorage(
                self._raw[start:], self.text_processor, offset=start
            )
            storage_size = storage.storage_size()
            if storage_size == 0:
                break

            result.append(storage)
            if storage_size < 24 or start + storage_size > len(self._raw):
                break
            start += storage_size

        return result

    def entries(self):
        result = []
        occurrence_counters = {}
        for storage in self.property_store():
            result.extend(storage.entries(occurrence_counters=occurrence_counters))
        return PropertyStoreEntries(result)

    def property_entries(self):
        return self.entries()

    def fidelity_entries(self):
        return self.entries()

    def property_store_entries(self):
        return self.entries()

    def read_only_entries(self):
        return self.entries()

    def as_entries(self):
        return self.entries()

    def as_list(self):
        return self.as_entries()

    def as_detailed_entries(self):
        return [entry.as_detailed_dict() for entry in self.entries()]

    def as_fidelity_dict(self):
        return {entry.key: entry.as_detailed_dict() for entry in self.entries()}

    def property_store_dict(self):
        return self.as_fidelity_dict()

    def as_property_store_dict(self):
        return self.as_fidelity_dict()

    def property_store_as_dict(self):
        return self.as_fidelity_dict()

    def as_dict(self, fidelity=False, include_fidelity=False, detailed=False, **kwargs):
        tmp = super().as_dict()
        tmp["property_store"] = [storage.as_dict() for storage in self.property_store()]
        if fidelity or include_fidelity or detailed or kwargs.get("include_entries"):
            tmp["property_store_entries"] = self.as_entries()
        return tmp


def _json_value(value):
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value
