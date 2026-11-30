#!/usr/bin/env python3
#
# Offline module-name provenance for minidumps.
#
# A module can expose a name in several independent places:
#   * the module stream name (MINIDUMP_MODULE.ModuleNameRva)
#   * the CodeView/debug description (MINIDUMP_MODULE.CvRecord)
#   * a title injected by the surrounding module container
#     (MINIDUMP_MODULE.ModuleName or the IMAGE_DEBUG_MISC record)
#
# Those values are kept as separate claims.  Claims are never allowed to fill
# in each other's missing names; one material cannot silently speak for another.

import io
import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


class _SourceName(str):
	@property
	def value(self):
		return str(self)

	def __str__(self):
		return str.__str__(self)


class ModuleNameSource:
	MODULE_STREAM = _SourceName('module_stream')
	DEBUG_DESCRIPTION = _SourceName('debug_description')
	CONTAINER_TITLE = _SourceName('container_title')
	MODULE_STREAM_NAME = MODULE_STREAM
	DEBUG = DEBUG_DESCRIPTION
	CONTAINER = CONTAINER_TITLE
	CONTAINER_INJECTED_TITLE = CONTAINER_TITLE

	ALL = (MODULE_STREAM, DEBUG_DESCRIPTION, CONTAINER_TITLE)


MODULE_STREAM = ModuleNameSource.MODULE_STREAM
DEBUG_DESCRIPTION = ModuleNameSource.DEBUG_DESCRIPTION
CONTAINER_TITLE = ModuleNameSource.CONTAINER_TITLE
NAME_SOURCES = ModuleNameSource.ALL
SOURCE_MODULE_STREAM = MODULE_STREAM
SOURCE_DEBUG_DESCRIPTION = DEBUG_DESCRIPTION
SOURCE_CONTAINER_TITLE = CONTAINER_TITLE
MODULE_STREAM_NAME = MODULE_STREAM
CONTAINER_INJECTED_TITLE = CONTAINER_TITLE
NameSource = ModuleNameSource


_MATERIAL_ALIASES = {
	'module_stream': MODULE_STREAM,
	'module_stream_name': MODULE_STREAM,
	'stream': MODULE_STREAM,
	'stream_name': MODULE_STREAM,
	'module': MODULE_STREAM,
	'module_name': MODULE_STREAM,
	'module_list': MODULE_STREAM,
	'modulelist': MODULE_STREAM,
	'debug': DEBUG_DESCRIPTION,
	'debug_description': DEBUG_DESCRIPTION,
	'debug_name': DEBUG_DESCRIPTION,
	'debug_record': DEBUG_DESCRIPTION,
	'codeview': DEBUG_DESCRIPTION,
	'code_view': DEBUG_DESCRIPTION,
	'cv_record': DEBUG_DESCRIPTION,
	'cvrecord': DEBUG_DESCRIPTION,
	'pdb': DEBUG_DESCRIPTION,
	'pdb_name': DEBUG_DESCRIPTION,
	'pdb_path': DEBUG_DESCRIPTION,
	'container': CONTAINER_TITLE,
	'container_title': CONTAINER_TITLE,
	'container_name': CONTAINER_TITLE,
	'container_injected_title': CONTAINER_TITLE,
	'title': CONTAINER_TITLE,
	'misc': CONTAINER_TITLE,
	'misc_record': CONTAINER_TITLE,
	'misc_name': CONTAINER_TITLE,
	'misc_title': CONTAINER_TITLE,
	'image_name': CONTAINER_TITLE,
	'exename': CONTAINER_TITLE,
}


def normalize_material(value) -> Optional[str]:
	"""Map common spellings to one of the three material identifiers."""
	if value is None:
		return None
	if value in ModuleNameSource.ALL:
		return value
	key = str(value).strip().lower().replace('-', '_').replace(' ', '_')
	return _MATERIAL_ALIASES.get(key)


class _NameMap(dict):
	"""Dictionary with canonical material keys and alias-aware lookup."""

	def __getitem__(self, key):
		if not dict.__contains__(self, key):
			material = normalize_material(key)
			if material is not None:
				key = material
		return super().__getitem__(key)

	def get(self, key, default=None):
		try:
			return self[key]
		except KeyError:
			return default

	def __contains__(self, key):
		if super().__contains__(key):
			return True
		material = normalize_material(key)
		return material is not None and super().__contains__(material)


def _as_int(value) -> Optional[int]:
	if value is None or isinstance(value, bool):
		return None
	if isinstance(value, int):
		return value
	if isinstance(value, float):
		return int(value)
	if isinstance(value, str):
		try:
			return int(value.strip(), 0)
		except (TypeError, ValueError):
			return None
	try:
		return int(value)
	except (TypeError, ValueError):
		return None


def _first(mapping, names, default=None):
	if isinstance(mapping, Mapping):
		for name in names:
			if name in mapping and mapping[name] is not None:
				return mapping[name]
		return default
	for name in names:
		if hasattr(mapping, name):
			value = getattr(mapping, name)
			if value is not None:
				return value
	return default


def _basename(path: Optional[str]) -> Optional[str]:
	if not path:
		return path
	return path.replace('/', '\\').rsplit('\\', 1)[-1]


def _decode_text(data: bytes, unicode_hint: bool = False) -> Optional[str]:
	if data is None:
		return None
	text = None
	if unicode_hint:
		try:
			text = data.decode('utf-16-le')
		except (UnicodeDecodeError, TypeError):
			text = None
	if text is None:
		for encoding in ('utf-8', 'utf-16-le', 'latin-1'):
			try:
				text = data.decode(encoding)
				break
			except (UnicodeDecodeError, TypeError):
				continue
	if text is None:
		return None
	text = text.rstrip('\x00')
	return text or None


def _trim_nul(data: bytes, unicode_hint: bool = False) -> bytes:
	if not data:
		return data
	if unicode_hint:
		for idx in range(0, len(data) - 1, 2):
			if data[idx:idx + 2] == b'\x00\x00':
				return data[:idx]
		return data
	idx = data.find(b'\x00')
	return data[:idx] if idx >= 0 else data


@dataclass
class AddressRange:
	start: int
	end: int
	end_inclusive: bool = False
	name: Optional[str] = None
	raw: Any = field(default=None, repr=False, compare=False)

	@property
	def baseaddress(self) -> int:
		return self.start

	@property
	def base(self) -> int:
		return self.start

	@property
	def start_address(self) -> int:
		return self.start

	@property
	def endaddress(self) -> int:
		return self.end

	@property
	def end_address(self) -> int:
		return self.end

	@property
	def size(self) -> int:
		return max(0, self.end - self.start)

	@property
	def length(self) -> int:
		return self.size

	def contains(self, address: int) -> bool:
		if self.end_inclusive:
			return self.start <= address <= self.end
		return self.start <= address < self.end

	def overlaps(self, other: 'AddressRange') -> bool:
		if self.end_inclusive or other.end_inclusive:
			return self.start <= other.end and other.start <= self.end
		return self.start < other.end and other.start < self.end

	def relation_to(self, other: 'AddressRange') -> str:
		if self.start == other.start and self.end == other.end:
			return 'exact'
		if other.start <= self.start and self.end <= other.end:
			return 'within'
		if self.start <= other.start and other.end <= self.end:
			return 'contains'
		if self.overlaps(other):
			return 'overlap'
		return 'outside'

	def to_dict(self) -> Dict[str, Any]:
		return {
			'name': self.name,
			'start': self.start,
			'end': self.end,
			'baseaddress': self.start,
			'endaddress': self.end,
			'size': self.size,
			'end_inclusive': self.end_inclusive,
		}

	def __contains__(self, address) -> bool:
		return self.contains(int(address))


def _range_from_pair(first, second, name=None, end_inclusive=False):
	start = _as_int(first)
	second = _as_int(second)
	if start is None or second is None:
		return None
	# Accept both (start, end) and (base, size).  A genuine end address is
	# normally larger than the base; a size is normally much smaller.  The
	# heuristic keeps the common 64-bit module case (base 0x7ff..., size 0x4...)
	# unambiguous while preserving the ordinary (start, end) spelling.
	if second >= start and not (second < 0x100000 and start >= 0x1000000):
		end = second
	else:
		end = start + second
	return AddressRange(start, end, end_inclusive=end_inclusive, name=name)


def _range_from_value(value, name=None, end_inclusive=False) -> Optional[AddressRange]:
	if value is None:
		return None
	if isinstance(value, AddressRange):
		if name is not None and value.name is None:
			value.name = name
		return value
	if isinstance(value, int) and not isinstance(value, bool):
		return AddressRange(value, value + (0 if end_inclusive else 1),
			end_inclusive=end_inclusive, name=name, raw=value)
	if isinstance(value, (tuple, list)):
		if len(value) == 2:
			result = _range_from_pair(value[0], value[1], name, end_inclusive)
			if result is not None:
				result.raw = value
			return result
		if len(value) >= 3:
			start = _as_int(value[0])
			second = _as_int(value[1])
			third = _as_int(value[2])
			if start is not None and second is not None and third is not None:
				if third >= second and (third - second) == (second - start):
					end = third
				elif third >= start and second < start:
					end = third
				else:
					end = start + second
				return AddressRange(start, end, end_inclusive=end_inclusive, name=name, raw=value)
	for nested_key in ('range', 'address_range', 'module_range', 'memory_range'):
		nested = _first(value, (nested_key,))
		if nested is not None and nested is not value:
			nested_range = _range_from_value(nested, name=name, end_inclusive=end_inclusive)
			if nested_range is not None:
				nested_range.name = name or _first(value, ('name', 'module', 'module_name'))
				return nested_range
	start = _as_int(_first(value, (
		'start', 'start_address', 'start_virtual_address', 'baseaddress', 'base_address', 'base',
		'address', 'BaseOfImage', 'image_base', 'virtual_address')))
	end = _as_int(_first(value, (
		'end', 'endaddress', 'end_address', 'end_virtual_address',
		'end_address_exclusive', 'stop')))
	size = _as_int(_first(value, ('size', 'length', 'SizeOfImage', 'region_size', 'data_size')))
	if start is None:
		return None
	if end is None:
		if size is None:
			end = start + (0 if end_inclusive else 1)
		else:
			end = start + size
	return AddressRange(start, end, end_inclusive=end_inclusive,
		name=name or _first(value, ('name', 'module', 'module_name')), raw=value)


def normalize_address_ranges(values, end_inclusive: bool = False) -> List[AddressRange]:
	"""Normalise caller supplied address ranges.

	Accepts AddressRange objects, ``(base, size)``/``(start, end)`` pairs,
	dictionaries and objects exposing baseaddress/size/endaddress.  A mapping
	from a module name to a range is also accepted and its key is retained as the
	range label.
	"""
	if values is None:
		return []
	if isinstance(values, AddressRange):
		return [values]
	if isinstance(values, Mapping):
		if any(key in values for key in (
				'start', 'start_address', 'baseaddress', 'base_address', 'base',
				'address', 'end', 'endaddress', 'end_address', 'size')):
			rng = _range_from_value(values, end_inclusive=end_inclusive)
			return [rng] if rng is not None else []
		result = []
		for name, value in values.items():
			key_int = _as_int(name)
			value_int = _as_int(value)
			if key_int is not None and value_int is not None:
				rng = _range_from_pair(key_int, value_int, name=str(name), end_inclusive=end_inclusive)
			else:
				rng = _range_from_value(value, name=str(name), end_inclusive=end_inclusive)
			if rng is not None:
				result.append(rng)
		return result
	if isinstance(values, (str, bytes)):
		return []
	if isinstance(values, (tuple, list)):
		if len(values) == 2 and all(_as_int(item) is not None for item in values):
			rng = _range_from_pair(values[0], values[1], end_inclusive=end_inclusive)
			return [rng] if rng is not None else []
		result = []
		for value in values:
			rng = _range_from_value(value, end_inclusive=end_inclusive)
			if rng is not None:
				result.append(rng)
		return result
	rng = _range_from_value(values, end_inclusive=end_inclusive)
	return [rng] if rng is not None else []


def normalize_module_ranges(values, end_inclusive: bool = False) -> List[AddressRange]:
	"""Alias used by callers that call the supplied ranges module ranges."""
	return normalize_address_ranges(values, end_inclusive=end_inclusive)


@dataclass
class DebugRecord:
	signature: str = ''
	pdb_path: Optional[str] = None
	guid: Optional[str] = None
	age: Optional[int] = None
	timestamp: Optional[int] = None
	offset: Optional[int] = None
	raw: bytes = field(default=b'', repr=False)

	@property
	def description(self) -> Optional[str]:
		return self.pdb_path

	@property
	def debug_description(self) -> Optional[str]:
		return self.pdb_path

	@property
	def name(self) -> Optional[str]:
		return self.pdb_path

	@property
	def pdb_name(self) -> Optional[str]:
		return _basename(self.pdb_path)

	@property
	def identifier(self) -> Optional[str]:
		if self.guid and self.age is not None:
			return '%s%x' % (self.guid.replace('-', '').upper(), self.age)
		if self.timestamp is not None and self.age is not None:
			return '%08X%x' % (self.timestamp, self.age)
		return None

	def to_dict(self) -> Dict[str, Any]:
		return {
			'signature': self.signature,
			'pdb_path': self.pdb_path,
			'pdb_name': self.pdb_name,
			'description': self.pdb_path,
			'guid': self.guid,
			'age': self.age,
			'timestamp': self.timestamp,
			'offset': self.offset,
			'identifier': self.identifier,
			'raw': self.raw.hex() if self.raw else '',
		}

	@property
	def data(self) -> bytes:
		return self.raw

	@property
	def raw_data(self) -> bytes:
		return self.raw

	def __bytes__(self):
		return self.raw

	def __len__(self):
		return len(self.raw)

	def __getitem__(self, item):
		return self.raw[item]

	def startswith(self, prefix, *args):
		return self.raw.startswith(prefix, *args)


@dataclass
class MiscRecord:
	data_type: Optional[int] = None
	length: Optional[int] = None
	unicode: Optional[bool] = None
	title: Optional[str] = None
	raw: bytes = field(default=b'', repr=False)

	@property
	def description(self) -> Optional[str]:
		return self.title

	@property
	def name(self) -> Optional[str]:
		return self.title

	@property
	def container_title(self) -> Optional[str]:
		return self.title

	def to_dict(self) -> Dict[str, Any]:
		return {
			'data_type': self.data_type,
			'length': self.length,
			'unicode': self.unicode,
			'title': self.title,
			'name': self.title,
			'raw': self.raw.hex() if self.raw else '',
		}

	@property
	def data(self) -> bytes:
		return self.raw

	@property
	def raw_data(self) -> bytes:
		return self.raw

	def __bytes__(self):
		return self.raw

	def __len__(self):
		return len(self.raw)

	def __getitem__(self, item):
		return self.raw[item]

	def startswith(self, prefix, *args):
		return self.raw.startswith(prefix, *args)


def parse_cv_record_bytes(data: Optional[bytes]) -> Optional[DebugRecord]:
	if not data:
		return None
	data = bytes(data)
	record = DebugRecord(raw=data)
	signature = data[:4]
	if signature == b'RSDS' and len(data) >= 24:
		record.signature = 'RSDS'
		try:
			record.guid = str(uuid.UUID(bytes_le=data[4:20]))
		except (ValueError, TypeError):
			record.guid = data[4:20].hex()
		record.age = int.from_bytes(data[20:24], 'little')
		record.pdb_path = _decode_text(_trim_nul(data[24:]))
		return record
	if signature == b'NB10' and len(data) >= 16:
		record.signature = 'NB10'
		record.offset = int.from_bytes(data[4:8], 'little')
		record.timestamp = int.from_bytes(data[8:12], 'little')
		record.age = int.from_bytes(data[12:16], 'little')
		record.pdb_path = _decode_text(_trim_nul(data[16:]))
		return record
	if signature in (b'NB09', b'NB11') and len(data) > 4:
		record.signature = signature.decode('ascii', 'replace')
		record.pdb_path = _decode_text(_trim_nul(data[4:]))
		return record
	# Some producers put a MINIDUMP_STRING or a plain UTF-16 name here.
	if len(data) >= 4:
		string_len = int.from_bytes(data[:4], 'little')
		if 0 < string_len <= len(data) - 4 and string_len % 2 == 0:
			text = _decode_text(data[4:4 + string_len], unicode_hint=True)
			if text:
				record.signature = 'STRING'
				record.pdb_path = text
				return record
	text = _decode_text(_trim_nul(data, unicode_hint=data[1:2] == b'\x00'), unicode_hint=data[1:2] == b'\x00')
	if text and all(31 < ord(ch) or ch in '\t\r\n' for ch in text):
		record.pdb_path = text
	return record


def parse_misc_record_bytes(data: Optional[bytes]) -> Optional[MiscRecord]:
	if not data:
		return None
	data = bytes(data)
	record = MiscRecord(raw=data)
	if len(data) >= 12:
		record.data_type = int.from_bytes(data[0:4], 'little')
		record.length = int.from_bytes(data[4:8], 'little')
		record.unicode = bool(data[8])
		payload = data[12:]
		if record.length and 12 <= record.length <= len(data):
			payload = data[12:record.length]
		if record.data_type in (1, 0) or record.length:
			record.title = _decode_text(_trim_nul(payload, unicode_hint=record.unicode), unicode_hint=record.unicode)
			if record.title:
				return record
	# Fall back to a MINIDUMP_STRING-like or plain text payload.
	if len(data) >= 4:
		string_len = int.from_bytes(data[:4], 'little')
		if 0 < string_len <= len(data) - 4 and string_len % 2 == 0:
			record.title = _decode_text(data[4:4 + string_len], unicode_hint=True)
			record.data_type = record.data_type if record.data_type is not None else 0
			record.length = record.length if record.length is not None else len(data)
			if record.title:
				return record
	record.title = _decode_text(_trim_nul(data, unicode_hint=data[1:2] == b'\x00'), unicode_hint=data[1:2] == b'\x00')
	return record


parse_debug_record_bytes = parse_cv_record_bytes
parse_misc_record = parse_misc_record_bytes


def read_location_bytes(buff, location) -> Optional[bytes]:
	if location is None:
		return None
	size = _as_int(_first(location, ('DataSize', 'data_size', 'size')))
	rva = _as_int(_first(location, ('Rva', 'rva', 'offset')))
	if not size or rva is None:
		return None
	pos = buff.tell()
	try:
		buff.seek(rva, 0)
		return buff.read(size)
	finally:
		buff.seek(pos, 0)


async def aread_location_bytes(buff, location) -> Optional[bytes]:
	if location is None:
		return None
	size = _as_int(_first(location, ('DataSize', 'data_size', 'size')))
	rva = _as_int(_first(location, ('Rva', 'rva', 'offset')))
	if not size or rva is None:
		return None
	pos = buff.tell()
	try:
		await buff.seek(rva, 0)
		return await buff.read(size)
	finally:
		await buff.seek(pos, 0)


def _attach_debug_record(module, data: Optional[bytes]):
	record = parse_cv_record_bytes(data)
	if record is None:
		return
	module.cv_record = record
	module.cv_record_data = data
	module.raw_cv_record = data
	module.debug_record = record
	module.debug_description = record.pdb_path
	module.debug_identifier = record.identifier
	module.pdb_path = record.pdb_path
	module.pdb_name = record.pdb_name


def _attach_misc_record(module, data: Optional[bytes]):
	record = parse_misc_record_bytes(data)
	if record is None:
		return
	module.misc_record = record
	module.misc_record_data = data
	module.raw_misc_record = data
	module.misc_record_title = record.title
	if record.title:
		module.container_title = record.title


def parse_module_name_sources(module, mod, buff):
	"""Populate the independent name sources on a parsed MinidumpModule."""
	try:
		module.module_name_rva = _as_int(_first(mod, ('ModuleNameRva', 'module_name_rva')))
	except Exception:
		module.module_name_rva = None
	try:
		cv_location = _first(mod, ('CvRecord', 'cv_record', 'cv_record_location'))
		module.cv_record_location = cv_location
		_attach_debug_record(module, read_location_bytes(buff, cv_location))
	except Exception:
		pass
	try:
		misc_location = _first(mod, ('MiscRecord', 'misc_record', 'misc_record_location'))
		module.misc_record_location = misc_location
		_attach_misc_record(module, read_location_bytes(buff, misc_location))
	except Exception:
		pass
	# The writer stores a container-side title in MINIDUMP_MODULE.ModuleName.
	try:
		injected = _first(mod, ('ModuleName', 'module_name', 'container_title'))
		if injected:
			module.container_injected_title = injected
			if not getattr(module, 'container_title', None):
				module.container_title = injected
	except Exception:
		pass


async def aparse_module_name_sources(module, mod, buff):
	try:
		module.module_name_rva = _as_int(_first(mod, ('ModuleNameRva', 'module_name_rva')))
	except Exception:
		module.module_name_rva = None
	try:
		cv_location = _first(mod, ('CvRecord', 'cv_record', 'cv_record_location'))
		module.cv_record_location = cv_location
		_attach_debug_record(module, await aread_location_bytes(buff, cv_location))
	except Exception:
		pass
	try:
		misc_location = _first(mod, ('MiscRecord', 'misc_record', 'misc_record_location'))
		module.misc_record_location = misc_location
		_attach_misc_record(module, await aread_location_bytes(buff, misc_location))
	except Exception:
		pass
	try:
		injected = _first(mod, ('ModuleName', 'module_name', 'container_title'))
		if injected:
			module.container_injected_title = injected
			if not getattr(module, 'container_title', None):
				module.container_title = injected
	except Exception:
		pass


@dataclass
class ModuleNameClaim:
	material: str
	name: Optional[str]
	baseaddress: int = 0
	size: int = 0
	endaddress: int = 0
	module_index: Optional[int] = None
	range_relation: str = 'unverified'
	range_matches: List[int] = field(default_factory=list)
	range_ok: Optional[bool] = None
	verdict: str = 'unverified'
	details: Dict[str, Any] = field(default_factory=dict)

	@property
	def source(self) -> str:
		return self.material

	@property
	def kind(self) -> str:
		return self.material

	@property
	def value(self) -> Optional[str]:
		return self.name

	@property
	def start(self) -> int:
		return self.baseaddress

	@property
	def address(self) -> int:
		return self.baseaddress

	@property
	def base(self) -> int:
		return self.baseaddress

	@property
	def end(self) -> int:
		return self.endaddress

	@property
	def present(self) -> bool:
		return bool(self.name)

	@property
	def available(self) -> bool:
		return self.present

	@property
	def missing(self) -> bool:
		return not self.present

	@property
	def declared(self) -> bool:
		return self.range_ok is True

	@property
	def in_range(self) -> bool:
		return self.range_ok is True

	@property
	def range_matched(self) -> bool:
		return bool(self.range_matches)

	@property
	def range_status(self) -> str:
		return self.range_relation

	@property
	def status(self) -> str:
		return self.verdict

	@property
	def matched_range(self) -> bool:
		return self.range_matched

	@property
	def claim_id(self) -> str:
		return '%s:%s' % (self.module_index, self.material)

	def contains(self, address: int) -> bool:
		return self.baseaddress <= address < self.endaddress

	def to_dict(self) -> Dict[str, Any]:
		declared = [index for index in self.range_matches]
		return {
			'claim_id': self.claim_id,
			'material': self.material,
			'source': self.source,
			'kind': self.kind,
			'module_index': self.module_index,
			'baseaddress': self.baseaddress,
			'start': self.start,
			'size': self.size,
			'endaddress': self.endaddress,
			'end': self.end,
			'name': self.name,
			'value': self.value,
			'present': self.present,
			'available': self.available,
			'missing': self.missing,
			'range_relation': self.range_relation,
			'range_status': self.range_relation,
			'range_ok': self.range_ok,
			'declared': self.declared,
			'in_range': self.in_range,
			'range_matched': self.range_matched,
			'range_matches': declared,
			'verdict': self.verdict,
			'status': self.verdict,
			'details': _jsonable(self.details),
		}

	def __getitem__(self, item):
		return self.to_dict()[item]

	def get(self, item, default=None):
		return self.to_dict().get(item, default)

	def keys(self):
		return self.to_dict().keys()

	def items(self):
		return self.to_dict().items()


@dataclass
class ModuleNameRecord:
	module_index: int = 0
	baseaddress: int = 0
	size: int = 0
	endaddress: int = 0
	module_stream_name: Optional[str] = None
	debug_description: Optional[str] = None
	container_title: Optional[str] = None
	debug_record: Optional[DebugRecord] = None
	misc_record: Optional[MiscRecord] = None
	container_injected_title: Optional[str] = None
	raw: Any = field(default=None, repr=False, compare=False)
	claims: List[ModuleNameClaim] = field(default_factory=list)
	range_relation: str = 'unverified'
	range_matches: List[int] = field(default_factory=list)
	range_ok: Optional[bool] = None

	@property
	def index(self) -> int:
		return self.module_index

	@property
	def address(self) -> int:
		return self.baseaddress

	@property
	def name(self) -> Optional[str]:
		return self.module_stream_name

	@property
	def debug_name(self) -> Optional[str]:
		return self.debug_description

	@property
	def pdb_path(self) -> Optional[str]:
		return self.debug_record.pdb_path if self.debug_record else self.debug_description

	@property
	def pdb_name(self) -> Optional[str]:
		return self.debug_record.pdb_name if self.debug_record else _basename(self.debug_description)

	@property
	def debug_identifier(self) -> Optional[str]:
		return self.debug_record.identifier if self.debug_record else None

	@property
	def container_name(self) -> Optional[str]:
		return self.container_title

	@property
	def name_sources(self) -> Dict[str, Optional[str]]:
		return _NameMap({
			MODULE_STREAM: self.module_stream_name,
			DEBUG_DESCRIPTION: self.debug_description,
			CONTAINER_TITLE: self.container_title,
		})

	def contains(self, address: int) -> bool:
		return self.baseaddress <= address < self.endaddress

	def claim(self, material):
		material = normalize_material(material)
		for item in self.claims:
			if item.material == material:
				return item
		return None

	def claims_for(self, material):
		material = normalize_material(material)
		return [item for item in self.claims if item.material == material]

	def to_dict(self) -> Dict[str, Any]:
		return {
			'module_index': self.module_index,
			'index': self.index,
			'baseaddress': self.baseaddress,
			'start': self.baseaddress,
			'size': self.size,
			'endaddress': self.endaddress,
			'end': self.endaddress,
			'module_stream_name': self.module_stream_name,
			'name': self.name,
			'debug_description': self.debug_description,
			'debug_name': self.debug_name,
			'pdb_path': self.pdb_path,
			'pdb_name': self.pdb_name,
			'debug_identifier': self.debug_identifier,
			'container_title': self.container_title,
			'container_name': self.container_name,
			'container_injected_title': self.container_injected_title,
			'name_sources': self.name_sources,
			'claims': [claim.to_dict() for claim in self.claims],
			'range_relation': self.range_relation,
			'range_ok': self.range_ok,
			'range_matches': list(self.range_matches),
			'debug_record': self.debug_record.to_dict() if self.debug_record else None,
			'misc_record': self.misc_record.to_dict() if self.misc_record else None,
		}

	def __getitem__(self, item):
		return self.to_dict()[item]

	def get(self, item, default=None):
		return self.to_dict().get(item, default)


def _jsonable(value):
	if isinstance(value, DebugRecord):
		return value.to_dict()
	if isinstance(value, MiscRecord):
		return value.to_dict()
	if isinstance(value, AddressRange):
		return value.to_dict()
	if isinstance(value, bytes):
		return value.hex()
	if isinstance(value, Mapping):
		return {str(key): _jsonable(item) for key, item in value.items()}
	if isinstance(value, (list, tuple, set, frozenset)):
		return [_jsonable(item) for item in value]
	return value


def _name_for_material(obj, material: str, allow_generic_name: bool = False) -> Optional[str]:
	if isinstance(obj, Mapping):
		if material == MODULE_STREAM:
			return _first(obj, (
				'module_stream_name', 'stream_name', 'module_name', 'module',
				'ModuleName', 'name', 'value'))
		if material == DEBUG_DESCRIPTION:
			aliases = [
				'debug_description', 'debug_name', 'pdb_path', 'pdb_name',
				'cv_record_name', 'codeview_name', 'debug_file']
			if allow_generic_name:
				aliases.extend(('name', 'value', 'description'))
			value = _first(obj, aliases)
			if value is None:
				nested = _first(obj, ('debug', 'codeview'))
				if isinstance(nested, str):
					value = nested
			return value
		if material == CONTAINER_TITLE:
			aliases = [
				'container_title', 'container_name', 'container_injected_title',
				'misc_name', 'misc_title', 'image_name', 'exename', 'title']
			if allow_generic_name:
				aliases.extend(('name', 'value', 'description'))
			value = _first(obj, aliases)
			if value is None:
				nested = _first(obj, ('container', 'misc'))
				if isinstance(nested, str):
					value = nested
			return value
	else:
		if material == MODULE_STREAM:
			value = _first(obj, ('module_stream_name', 'name', 'module_name', 'ModuleName'))
		elif material == DEBUG_DESCRIPTION:
			value = _first(obj, ('debug_description', 'debug_name', 'pdb_path', 'pdb_name'))
			if value is None:
				record = _first(obj, ('debug_record', 'cv_record'))
				if isinstance(record, DebugRecord):
					value = record.pdb_path
		else:
			value = _first(obj, ('container_title', 'container_name', 'misc_record_title', 'container_injected_title'))
		if value is not None:
			return value
		if isinstance(obj, DebugRecord) and material == DEBUG_DESCRIPTION:
			return obj.pdb_path
		if isinstance(obj, MiscRecord) and material == CONTAINER_TITLE:
			return obj.title
	return None


def _extract_debug_record(obj, material: Optional[str] = None):
	if isinstance(obj, DebugRecord):
		return obj
	record = _first(obj, ('debug_record', 'cv_record', 'codeview', 'debug'))
	if isinstance(record, DebugRecord):
		return record
	if isinstance(record, (bytes, bytearray)):
		return parse_cv_record_bytes(bytes(record))
	for attr in ('cv_record_data', 'debug_record_data', 'cv_bytes', 'debug_bytes'):
		data = _first(obj, (attr,))
		if isinstance(data, (bytes, bytearray)):
			return parse_cv_record_bytes(bytes(data))
	if material == DEBUG_DESCRIPTION:
		for attr in ('raw', 'data', 'blob'):
			data = _first(obj, (attr,))
			if isinstance(data, (bytes, bytearray)):
				return parse_cv_record_bytes(bytes(data))
	return None


def _extract_misc_record(obj, material: Optional[str] = None):
	if isinstance(obj, MiscRecord):
		return obj
	record = _first(obj, ('misc_record', 'misc', 'container_record'))
	if isinstance(record, MiscRecord):
		return record
	if isinstance(record, (bytes, bytearray)):
		return parse_misc_record_bytes(bytes(record))
	for attr in ('misc_record_data', 'misc_bytes', 'container_record_data'):
		data = _first(obj, (attr,))
		if isinstance(data, (bytes, bytearray)):
			return parse_misc_record_bytes(bytes(data))
	if material == CONTAINER_TITLE:
		for attr in ('raw', 'data', 'blob'):
			data = _first(obj, (attr,))
			if isinstance(data, (bytes, bytearray)):
				return parse_misc_record_bytes(bytes(data))
	return None


def _extract_record(obj, index: int, material: Optional[str] = None) -> ModuleNameRecord:
	if isinstance(obj, ModuleNameRecord):
		record = obj
		record.module_index = index
		if material:
			name = _name_for_material(obj, material)
			record._add_claim(material, name, obj)
		return record
	base = _as_int(_first(obj, (
		'baseaddress', 'base_address', 'base', 'start', 'start_address', 'start_virtual_address',
		'address', 'BaseOfImage', 'image_base', 'virtual_address')))
	size = _as_int(_first(obj, ('size', 'SizeOfImage', 'length', 'region_size', 'DataSize')))
	end = _as_int(_first(obj, (
		'endaddress', 'end_address', 'end', 'end_virtual_address',
		'end_address_exclusive', 'stop')))
	if base is None:
		fallback_range = _range_from_value(obj)
		if fallback_range is not None:
			base = fallback_range.start
			size = fallback_range.size
			end = fallback_range.end
	if base is None:
		base = 0
	if end is None:
		end = base + (size or 0)
	if size is None:
		size = max(0, end - base)

	module_stream_name = _name_for_material(obj, MODULE_STREAM)
	debug_description = _name_for_material(obj, DEBUG_DESCRIPTION)
	container_title = _name_for_material(obj, CONTAINER_TITLE)
	debug_record = _extract_debug_record(obj, material)
	misc_record = _extract_misc_record(obj, material)
	if debug_description is None and debug_record is not None:
		debug_description = debug_record.pdb_path
	if container_title is None and misc_record is not None:
		container_title = misc_record.title
	if material == MODULE_STREAM:
		module_stream_name = _name_for_material(obj, MODULE_STREAM)
		debug_description = _first(obj, (
			'debug_description', 'debug_name', 'pdb_path', 'pdb_name'))
		container_title = _first(obj, (
			'container_title', 'container_name', 'container_injected_title',
			'misc_name', 'misc_title', 'image_name', 'exename'))
	elif material == DEBUG_DESCRIPTION:
		# A material-local 'name' is the debug name.  It must not leak into
		# the module-stream slot merely because both slots can be called name.
		module_stream_name = _first(obj, (
			'module_stream_name', 'stream_name', 'module_name', 'ModuleName'))
		debug_description = _name_for_material(obj, DEBUG_DESCRIPTION, allow_generic_name=True)
		container_title = _first(obj, (
			'container_title', 'container_name', 'container_injected_title',
			'misc_name', 'misc_title', 'image_name', 'exename'))
		if debug_description is None and debug_record is not None:
			debug_description = debug_record.pdb_path
	elif material == CONTAINER_TITLE:
		module_stream_name = _first(obj, (
			'module_stream_name', 'stream_name', 'module_name', 'ModuleName'))
		debug_description = _first(obj, (
			'debug_description', 'debug_name', 'pdb_path', 'pdb_name'))
		container_title = _name_for_material(obj, CONTAINER_TITLE, allow_generic_name=True)
		if container_title is None and misc_record is not None:
			container_title = misc_record.title

	injected = _first(obj, ('container_injected_title', 'ModuleName'))
	if injected is None and isinstance(obj, Mapping):
		injected = _first(obj, ('module_name',))
	if injected and container_title is None:
		container_title = injected

	record = ModuleNameRecord(
		module_index=index,
		baseaddress=base,
		size=size,
		endaddress=end,
		module_stream_name=module_stream_name,
		debug_description=debug_description,
		container_title=container_title,
		debug_record=debug_record,
		misc_record=misc_record,
		container_injected_title=injected,
		raw=obj,
	)
	if material:
		record._add_claim(material, _name_for_material(
			obj, material, allow_generic_name=(material != MODULE_STREAM)), obj)
	return record


def _add_claim(self, material, name, obj=None):
	material = normalize_material(material)
	if material is None:
		return None
	source_obj = obj if obj is not None else self.raw
	claim = ModuleNameClaim(
		material=material,
		name=name,
		baseaddress=self.baseaddress,
		size=self.size,
		endaddress=self.endaddress,
		module_index=self.module_index,
		details={},
	)
	claim.details['material'] = material
	claim.details['module_index'] = self.module_index
	if material == MODULE_STREAM:
		rva = _as_int(_first(source_obj, ('module_name_rva', 'ModuleNameRva')))
		if rva is not None:
			claim.details['module_name_rva'] = rva
			claim.details['module_stream_name_rva'] = rva
	if material == DEBUG_DESCRIPTION and self.debug_record is not None:
		claim.details['debug_record'] = self.debug_record.to_dict()
		location = _first(source_obj, ('cv_record_location', 'CvRecord'))
		rva = _as_int(_first(location, ('Rva', 'rva', 'offset')))
		if rva is not None:
			claim.details['cv_record_rva'] = rva
			claim.details['debug_record_rva'] = rva
	if material == CONTAINER_TITLE and self.misc_record is not None:
		claim.details['misc_record'] = self.misc_record.to_dict()
		location = _first(source_obj, ('misc_record_location', 'MiscRecord'))
		rva = _as_int(_first(location, ('Rva', 'rva', 'offset')))
		if rva is not None:
			claim.details['misc_record_rva'] = rva
			claim.details['container_record_rva'] = rva
	if self.container_injected_title:
		claim.details['container_injected_title'] = self.container_injected_title
	self.claims.append(claim)
	return claim


ModuleNameRecord._add_claim = _add_claim


def _finalize_record_claims(record: ModuleNameRecord, include_missing=True):
	if include_missing:
		for material in ModuleNameSource.ALL:
			if not any(claim.material == material for claim in record.claims):
				record._add_claim(material, record.name_sources.get(material))
	order = {material: index for index, material in enumerate(ModuleNameSource.ALL)}
	record.claims.sort(key=lambda claim: order.get(claim.material, len(order)))
	# Keep exactly one claim per material when the same record came from a
	# single module object; additional explicit claims for a material are kept
	# because they can represent duplicate declarations that must not collapse.


def _apply_ranges(records: List[ModuleNameRecord], ranges: List[AddressRange]):
	for record in records:
		record_range = AddressRange(record.baseaddress, record.endaddress)
		matches = []
		relations = []
		for index, candidate in enumerate(ranges):
			relation = record_range.relation_to(candidate)
			if relation == 'outside' and candidate.name and record.module_stream_name:
				candidate_name = _basename(str(candidate.name)) or ''
				record_name = _basename(str(record.module_stream_name)) or ''
				if candidate_name.lower() == record_name.lower():
					relation = 'named'
			if relation != 'outside':
				matches.append(index)
				relations.append(relation)
		if not ranges:
			record.range_relation = 'unverified'
			record.range_ok = None
		elif not relations:
			record.range_relation = 'outside'
			record.range_ok = False
		else:
			priority = ['exact', 'within', 'named', 'contains', 'overlap']
			record.range_relation = min(relations, key=lambda item: priority.index(item))
			record.range_ok = record.range_relation in ('exact', 'within', 'named')
		record.range_matches = matches
		for claim in record.claims:
			claim.range_relation = record.range_relation
			claim.range_matches = list(matches)
			claim.range_ok = record.range_ok
			if claim.present and record.range_ok is False:
				claim.verdict = 'range_mismatch'
			elif claim.present:
				claim.verdict = 'confirmed' if record.range_ok is True else 'unverified'
			else:
				claim.verdict = 'missing_name_range_mismatch' if record.range_ok is False else 'missing_name'


def _apply_named_overrides(records: List[ModuleNameRecord], overrides, material):
	if not overrides:
		return
	if not isinstance(overrides, Mapping):
		return
	material = normalize_material(material)
	if material is None:
		return
	for record in records:
		keys = [record.module_stream_name, _basename(record.module_stream_name),
			record.debug_description, _basename(record.debug_description),
			str(record.module_index)]
		value = None
		for key in keys:
			if key is None:
				continue
			if key in overrides:
				value = overrides[key]
				break
			lower = str(key).lower()
			for candidate, candidate_value in overrides.items():
				if str(candidate).lower() == lower:
					value = candidate_value
					break
			if value is not None:
				break
		if value is None:
			continue
		if material == DEBUG_DESCRIPTION:
			record.debug_description = value
		elif material == CONTAINER_TITLE:
			record.container_title = value
		else:
			record.module_stream_name = value
		existing = [claim for claim in record.claims if claim.material == material]
		if existing and existing[0].name is None:
			existing[0].name = value
		else:
			record._add_claim(material, value, record.raw)


def _iter_modules(source) -> List[Any]:
	if source is None:
		return []
	if isinstance(source, ModuleNameCrosswalk):
		return list(source.records)
	if isinstance(source, (str, bytes, bytearray)):
		return []
	if hasattr(source, 'modules') and not isinstance(source, Mapping):
		nested = getattr(source, 'modules')
		if nested is source:
			return []
		if nested is None:
			return []
		if hasattr(nested, 'modules'):
			return list(getattr(nested, 'modules') or [])
		if isinstance(nested, (list, tuple)):
			return list(nested)
	if isinstance(source, Mapping):
		for key in ('modules', 'module_list', 'records', 'entries'):
			if key in source and isinstance(source[key], (list, tuple)):
				return list(source[key])
		return []
	if isinstance(source, (list, tuple, set, frozenset)):
		return list(source)
	return [source]


def _material_bundles(source) -> Optional[Dict[str, List[Any]]]:
	if source is None:
		return None
	if isinstance(source, (list, tuple)):
		bundle = {}
		found = False
		for item in source:
			material = normalize_material(_first(item, ('material', 'source', 'kind', 'origin')))
			if material is None:
				return None
			found = True
			bundle.setdefault(material, []).append(item)
		return bundle if found else None
	if isinstance(source, Mapping):
		material = normalize_material(_first(source, ('material', 'source', 'kind', 'origin')))
		if material is not None:
			return {material: [source]}
		for key in ('claims', 'materials', 'name_claims', 'name_sources'):
			value = source.get(key)
			if isinstance(value, (list, tuple)):
				bundle = _material_bundles(value)
				if bundle is not None:
					return bundle
		bundle = {}
		found = False
		for key, value in source.items():
			material = normalize_material(key)
			if material is None:
				continue
			found = True
			if value is None:
				items = []
			elif isinstance(value, (list, tuple, set, frozenset)):
				items = list(value)
			else:
				items = [value]
			bundle.setdefault(material, []).extend(items)
		if found:
			return bundle
		return None
	if not isinstance(source, (list, tuple, str, bytes, bytearray)) and hasattr(source, '__dict__'):
		bundle = {}
		found = False
		for name in ('module_stream', 'module_stream_name', 'debug_description', 'container_title'):
			if hasattr(source, name):
				value = getattr(source, name)
				material = normalize_material(name)
				if material and isinstance(value, (list, tuple)):
					found = True
					bundle.setdefault(material, []).extend(value)
		if found:
			return bundle
	return None


def _build_from_bundles(bundles, ranges, include_missing=True, merge=True) -> List[ModuleNameRecord]:
	records = []
	by_range = {}
	for material in ModuleNameSource.ALL:
		for index, item in enumerate(bundles.get(material, [])):
			tmp = _extract_record(item, index, material)
			key = (tmp.baseaddress, tmp.endaddress)
			if merge and key in by_range:
				record = by_range[key]
				# Adopt a missing field only from its own material; never copy a
				# name from one material into another.
				if material == MODULE_STREAM and record.module_stream_name is None:
					record.module_stream_name = tmp.module_stream_name
				if material == DEBUG_DESCRIPTION:
					if record.debug_description is None:
						record.debug_description = tmp.debug_description
					if record.debug_record is None:
						record.debug_record = tmp.debug_record
				if material == CONTAINER_TITLE:
					if record.container_title is None:
						record.container_title = tmp.container_title
					if record.misc_record is None:
						record.misc_record = tmp.misc_record
				if record.container_injected_title is None:
					record.container_injected_title = tmp.container_injected_title
				for claim in tmp.claims:
					claim.module_index = record.module_index
					record.claims.append(claim)
			else:
				record = tmp
				record.module_index = len(records)
				records.append(record)
				by_range[key] = record
	for record in records:
		_finalize_record_claims(record, include_missing=include_missing)
	_apply_ranges(records, ranges)
	return records


class ModuleNameCrosswalk:
	"""Read-only cross-reference of module names and their source material."""

	def __init__(self, records=None, declared_ranges=None):
		self.records: List[ModuleNameRecord] = list(records or [])
		self.declared_ranges: List[AddressRange] = list(declared_ranges or [])
		self.claims: List[ModuleNameClaim] = []
		self._reindex()

	def _reindex(self):
		self.claims = []
		for record in self.records:
			self.claims.extend(record.claims)

	@property
	def modules(self):
		return self.records

	@property
	def entries(self):
		return self.claims

	@property
	def rows(self):
		return [claim.to_dict() for claim in self.claims]

	@property
	def name_sources(self):
		if len(self.records) == 1:
			return self.records[0].name_sources
		return {record.module_index: record.name_sources for record in self.records}

	@property
	def sources(self):
		return self.name_sources

	@property
	def ranges(self):
		return self.declared_ranges

	def __iter__(self):
		return iter(self.claims)

	def __len__(self):
		return len(self.claims)

	def __getitem__(self, item):
		if isinstance(item, slice):
			return self.claims[item]
		if isinstance(item, str):
			return self.to_dict()[item]
		return self.claims[item]

	def get(self, item, default=None):
		if isinstance(item, int):
			try:
				return self.claims[item]
			except IndexError:
				return default
		return self.to_dict().get(item, default)

	def records_at(self, address: int) -> List[ModuleNameRecord]:
		return [record for record in self.records if record.contains(address)]

	def claims_at(self, address: int) -> List[ModuleNameClaim]:
		result = []
		for record in self.records_at(address):
			result.extend(record.claims)
		return result

	def claims_for_address(self, address: int) -> List[ModuleNameClaim]:
		return self.claims_at(address)

	def names_at(self, address: int) -> Dict[str, Optional[str]]:
		records = self.records_at(address)
		if not records:
			return {}
		names = _NameMap({material: None for material in ModuleNameSource.ALL})
		seen = set()
		for record in records:
			for material, name in record.name_sources.items():
				if material in seen:
					continue
				names[material] = name
				seen.add(material)
		return names

	def all_names_at(self, address: int) -> Dict[str, List[Optional[str]]]:
		result = {material: [] for material in ModuleNameSource.ALL}
		for claim in self.claims_at(address):
			result.setdefault(claim.material, []).append(claim.name)
		return result

	def missing_at(self, address: int) -> List[str]:
		return [claim.material for claim in self.claims_at(address) if claim.missing]

	def missing_sources_at(self, address: int) -> set:
		return set(self.missing_at(address))

	def by_material(self, material) -> List[ModuleNameClaim]:
		material = normalize_material(material)
		return [claim for claim in self.claims if claim.material == material]

	def by_module(self, module_index: int) -> List[ModuleNameClaim]:
		return [claim for claim in self.claims if claim.module_index == module_index]

	def find_by_name(self, name: str, material=None) -> List[ModuleNameClaim]:
		needle = str(name).lower()
		material = normalize_material(material) if material is not None else None
		result = []
		for claim in self.claims:
			if material is not None and claim.material != material:
				continue
			if claim.name and str(claim.name).lower() == needle:
				result.append(claim)
		return result

	def find_by_basename(self, name: str) -> List[ModuleNameClaim]:
		needle = (_basename(str(name)) or '').lower()
		return [claim for claim in self.claims
			if claim.name and (_basename(claim.name) or '').lower() == needle]

	@property
	def conflicts(self) -> List[Dict[str, Any]]:
		result = []
		for record in self.records:
			for material in ModuleNameSource.ALL:
				values = [claim.name for claim in record.claims
					if claim.material == material and claim.name]
				if len(set(values)) > 1:
					result.append({
						'module_index': record.module_index,
						'material': material,
						'values': values,
						'baseaddress': record.baseaddress,
						'endaddress': record.endaddress,
					})
		return result

	@property
	def summary(self) -> Dict[str, Any]:
		by_material = {}
		for material in ModuleNameSource.ALL:
			claims = self.by_material(material)
			by_material[material] = {
				'claims': len(claims),
				'present': sum(1 for claim in claims if claim.present),
				'missing': sum(1 for claim in claims if claim.missing),
				'range_mismatch': sum(1 for claim in claims if claim.range_ok is False),
			}
		return {
			'modules': len(self.records),
			'claims': len(self.claims),
			'declared_ranges': len(self.declared_ranges),
			'by_material': by_material,
			'conflicts': len(self.conflicts),
		}

	def to_dict(self) -> Dict[str, Any]:
		by_material = {
			material: [claim.to_dict() for claim in self.by_material(material)]
			for material in ModuleNameSource.ALL
		}
		return {
			'records': [record.to_dict() for record in self.records],
			'modules': [record.to_dict() for record in self.records],
			'claims': [claim.to_dict() for claim in self.claims],
			'entries': [claim.to_dict() for claim in self.claims],
			'declared_ranges': [item.to_dict() for item in self.declared_ranges],
			'ranges': [item.to_dict() for item in self.declared_ranges],
			'summary': self.summary,
			'conflicts': self.conflicts,
			'by_material': by_material,
			'by_source': by_material,
		}

	def to_json(self, **kwargs):
		params = {'ensure_ascii': False, 'indent': 2}
		params.update(kwargs)
		return json.dumps(self.to_dict(), **params)

	def to_table(self) -> List[List[str]]:
		header = [
			'Material', 'Name', 'BaseAddress', 'Size', 'EndAddress',
			'Range', 'Verdict',
		]
		rows = [header]
		for claim in self.claims:
			rows.append([
				claim.material,
				'' if claim.name is None else str(claim.name),
				'0x%x' % claim.baseaddress,
				'0x%x' % claim.size,
				'0x%x' % claim.endaddress,
				claim.range_relation,
				claim.verdict,
			])
		return rows

	def __str__(self):
		lines = self.to_table()
		widths = [max(len(str(row[i])) for row in lines) for i in range(len(lines[0]))]
		out = []
		for row in lines:
			out.append('  '.join(str(value).ljust(widths[index]) for index, value in enumerate(row)))
		return '\n'.join(out)


def _build_generic(source, ranges, include_missing=True) -> List[ModuleNameRecord]:
	records = []
	for index, item in enumerate(_iter_modules(source)):
		record = _extract_record(item, index)
		_finalize_record_claims(record, include_missing=include_missing)
		records.append(record)
	_apply_ranges(records, ranges)
	return records


def build_module_name_crosswalk(source=None, module_ranges=None, *,
		module_stream=None, debug_description=None, container_title=None,
		container=None, debug=None, container_titles=None,
		debug_descriptions=None, material_inputs=None,
		include_missing=True, merge=True,
		end_inclusive=False):
	"""Build an offline name-source crosswalk.

	``source`` may be a MinidumpFile, a MinidumpModuleList, an iterable of
	modules/dicts, or a mapping from material name to material records.  The
	caller supplied ``module_ranges`` are normalised and each claim gets an
	independent ``range_relation``/``range_ok`` result.
	"""
	ranges = normalize_module_ranges(module_ranges, end_inclusive=end_inclusive)
	explicit = {}
	for key, value in (('module_stream', module_stream),
			('debug_description', debug_description),
			('container_title', container_title)):
		if value is not None:
			explicit[key] = list(value) if isinstance(value, (list, tuple, set, frozenset)) else [value]
	if debug is not None and debug is not debug_description:
		explicit.setdefault('debug_description', []).extend(
			list(debug) if isinstance(debug, (list, tuple, set, frozenset)) else [debug])
	if container is not None and container is not container_title:
		explicit.setdefault('container_title', []).extend(
			list(container) if isinstance(container, (list, tuple, set, frozenset)) else [container])
	if material_inputs:
		for key, value in material_inputs.items():
			material = normalize_material(key)
			if material:
				explicit.setdefault(material, []).extend(
					list(value) if isinstance(value, (list, tuple, set, frozenset)) else [value])

	bundles = _material_bundles(source)
	if bundles is not None:
		for key, value in explicit.items():
			bundles.setdefault(key, []).extend(value)
		records = _build_from_bundles(bundles, ranges, include_missing=include_missing, merge=merge)
	elif explicit:
		records = _build_from_bundles(explicit, ranges, include_missing=include_missing, merge=merge)
	else:
		records = _build_generic(source, ranges, include_missing=include_missing)
	_apply_named_overrides(records, debug_descriptions, DEBUG_DESCRIPTION)
	_apply_named_overrides(records, container_titles, CONTAINER_TITLE)
	_apply_ranges(records, ranges)
	return ModuleNameCrosswalk(records, ranges)


def build_name_source_crosswalk(*args, **kwargs):
	return build_module_name_crosswalk(*args, **kwargs)


def offline_module_name_crosswalk(*args, **kwargs):
	return build_module_name_crosswalk(*args, **kwargs)


def reconcile_module_names(*args, **kwargs):
	return build_module_name_crosswalk(*args, **kwargs)


def collect_module_name_claims(crosswalk_or_source, module_ranges=None, **kwargs):
	if isinstance(crosswalk_or_source, ModuleNameCrosswalk):
		return list(crosswalk_or_source.claims)
	return list(build_module_name_crosswalk(
		crosswalk_or_source, module_ranges, **kwargs).claims)


def resolve_module_names(crosswalk_or_source, address=None, module_ranges=None, **kwargs):
	if isinstance(crosswalk_or_source, ModuleNameCrosswalk):
		crosswalk = crosswalk_or_source
	else:
		crosswalk = build_module_name_crosswalk(
			crosswalk_or_source, module_ranges, **kwargs)
	if address is None:
		return crosswalk
	return crosswalk.claims_at(int(address))


def resolve_module_name_sources(address, source=None, module_ranges=None, **kwargs):
	"""Return every material-specific claim covering ``address``."""
	crosswalk = build_module_name_crosswalk(source, module_ranges, **kwargs)
	return crosswalk.claims_at(int(address))


resolve_offline_module_names = resolve_module_name_sources


def module_name_claims(source=None, module_ranges=None, **kwargs):
	return build_module_name_crosswalk(source, module_ranges, **kwargs)


def module_name_crosswalk(source=None, module_ranges=None, **kwargs):
	return build_module_name_crosswalk(source, module_ranges, **kwargs)


def module_name_sources(source=None, module_ranges=None, **kwargs):
	return build_module_name_crosswalk(source, module_ranges, **kwargs)


def build_offline_module_name_crosswalk(*args, **kwargs):
	return build_module_name_crosswalk(*args, **kwargs)


def offline_name_source_crosswalk(*args, **kwargs):
	return build_module_name_crosswalk(*args, **kwargs)


ModuleNameIndex = ModuleNameCrosswalk
NameSourceCrosswalk = ModuleNameCrosswalk
NameSourceClaim = ModuleNameClaim
NameSourceRecord = ModuleNameRecord
OfflineNameSourceIndex = ModuleNameCrosswalk
ModuleNameProvenance = ModuleNameCrosswalk
ModuleNameSourceTable = ModuleNameCrosswalk


def verify_module_ranges(crosswalk, module_ranges):
	ranges = normalize_module_ranges(module_ranges)
	if not isinstance(crosswalk, ModuleNameCrosswalk):
		crosswalk = build_module_name_crosswalk(crosswalk, ranges)
	else:
		crosswalk.declared_ranges = ranges
		_apply_ranges(crosswalk.records, ranges)
		crosswalk._reindex()
	return crosswalk


__all__ = [
	'AddressRange', 'DebugRecord', 'MiscRecord', 'ModuleNameClaim',
	'ModuleNameRecord', 'ModuleNameCrosswalk', 'ModuleNameSource',
	'ModuleNameIndex', 'NameSourceCrosswalk', 'NameSourceClaim',
	'NameSourceRecord', 'NameSource',
	'OfflineNameSourceIndex', 'ModuleNameProvenance', 'ModuleNameSourceTable',
	'MODULE_STREAM', 'DEBUG_DESCRIPTION', 'CONTAINER_TITLE', 'NAME_SOURCES',
	'SOURCE_MODULE_STREAM', 'SOURCE_DEBUG_DESCRIPTION', 'SOURCE_CONTAINER_TITLE',
	'MODULE_STREAM_NAME', 'CONTAINER_INJECTED_TITLE',
	'normalize_material', 'normalize_address_ranges', 'normalize_module_ranges',
	'parse_cv_record_bytes', 'parse_debug_record_bytes', 'parse_misc_record_bytes',
	'parse_misc_record', 'read_location_bytes', 'aread_location_bytes',
	'parse_module_name_sources', 'aparse_module_name_sources',
	'build_module_name_crosswalk', 'build_name_source_crosswalk',
	'offline_module_name_crosswalk', 'reconcile_module_names',
	'collect_module_name_claims', 'resolve_module_names', 'module_name_claims',
	'resolve_module_name_sources', 'resolve_offline_module_names',
	'module_name_crosswalk', 'module_name_sources',
	'build_offline_module_name_crosswalk', 'offline_name_source_crosswalk',
	'verify_module_ranges',
]
