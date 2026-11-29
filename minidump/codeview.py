#!/usr/bin/env python3

import struct
import uuid


CV_SIGNATURE_RSDS = 0x53445352
CV_SIGNATURE_NB10 = 0x3031424E
CV_SIGNATURE_NB09 = 0x3930424E

_CV_SIGNATURE_NAMES = {
	CV_SIGNATURE_RSDS: 'RSDS',
	CV_SIGNATURE_NB10: 'NB10',
	CV_SIGNATURE_NB09: 'NB09',
}


class CodeViewGUID(uuid.UUID):
	"""A UUID that also compares equal to its canonical string form."""

	def __eq__(self, other):
		if isinstance(other, str):
			try:
				other = uuid.UUID(other.strip('{}'))
			except (ValueError, AttributeError):
				return False
		elif isinstance(other, (bytes, bytearray)):
			if len(other) != 16:
				return False
			try:
				other = uuid.UUID(bytes_le=bytes(other))
			except ValueError:
				return False
		return uuid.UUID.__eq__(self, other)

	def __hash__(self):
		return uuid.UUID.__hash__(self)


class CodeViewRecord:
	"""Decoded CodeView debug record embedded in a minidump module.

	Supported record layouts are RSDS (PDB 7.0), NB10 and NB09 (PDB 2.0).
	Unknown or truncated records are retained instead of raising: a record
	that cannot prove identity must not be treated as a match.
	"""

	def __init__(self):
		self.cv_signature = None
		self.signature = None
		self.record_type = 'unknown'
		self.guid = None
		self.age = None
		self.timestamp = None
		self.signature_timestamp = None
		self.offset = None
		self.pdb_filename = None
		self.raw = b''
		self.declared_size = 0
		self.truncated = False
		self.parse_error = None

	@property
	def type(self):
		return self.record_type

	@property
	def signature_value(self):
		return self.cv_signature

	@property
	def pdb_guid(self):
		return self.guid

	@property
	def pdb_path(self):
		return self.pdb_filename

	@property
	def pdb_name(self):
		return self.pdb_basename

	@property
	def pdb_basename(self):
		if not self.pdb_filename:
			return None
		name = self.pdb_filename.replace('\\', '/')
		return name.rsplit('/', 1)[-1]

	@property
	def guid_str(self):
		if self.guid is None:
			return None
		return str(self.guid)

	@property
	def guid_string(self):
		return self.guid_str

	@property
	def has_identity(self):
		if self.record_type == 'RSDS':
			return self.guid is not None and self.age is not None
		if self.record_type in ('NB10', 'NB09'):
			return self.signature_timestamp is not None and self.age is not None
		return False

	def to_dict(self):
		return {
			'signature': self.signature,
			'record_type': self.record_type,
			'guid': self.guid_str,
			'age': self.age,
			'timestamp': self.timestamp,
			'pdb_filename': self.pdb_filename,
			'truncated': self.truncated,
			'parse_error': self.parse_error,
		}

	def __repr__(self):
		return 'CodeViewRecord(type=%r, guid=%r, age=%r, pdb=%r)' % (
			self.record_type, self.guid_str, self.age, self.pdb_filename
		)


def _decode_path(raw):
	if not raw:
		return None
	raw = raw.split(b'\x00', 1)[0]
	if not raw:
		return None
	for encoding in ('utf-8', 'cp1252', 'latin-1'):
		try:
			return raw.decode(encoding)
		except UnicodeDecodeError:
			continue
	return raw.decode('latin-1', errors='replace')


def _read_u32(raw, offset):
	if len(raw) < offset + 4:
		return None
	return struct.unpack_from('<I', raw, offset)[0]


def parse_codeview(data, declared_size=None):
	"""Parse one CodeView record from bytes.

	`declared_size` is the containing MINIDUMP_LOCATION_DESCRIPTOR size.
	It may be larger than `data` when the dump is truncated. Parsing is
	intentionally permissive so callers can report *why* a record cannot
	establish identity.
	"""
	rec = CodeViewRecord()
	if data is None:
		data = b''
	raw = bytes(data)
	if declared_size is None:
		declared_size = len(raw)
	rec.declared_size = declared_size

	if declared_size > len(raw):
		rec.truncated = True
		rec.parse_error = 'record is shorter than its declared size'

	if declared_size < len(raw):
		raw = raw[:declared_size]
	rec.raw = raw

	if len(raw) < 4:
		rec.truncated = True
		if rec.parse_error is None:
			rec.parse_error = 'record is shorter than the CodeView signature'
		return rec

	rec.cv_signature = struct.unpack_from('<I', raw, 0)[0]
	rec.signature = _CV_SIGNATURE_NAMES.get(rec.cv_signature)
	if rec.signature is None:
		try:
			rec.signature = raw[:4].decode('ascii')
		except UnicodeDecodeError:
			rec.signature = '0x%08x' % rec.cv_signature
		rec.parse_error = 'unsupported CodeView signature 0x%08x' % rec.cv_signature
		return rec

	rec.record_type = rec.signature

	if rec.record_type == 'RSDS':
		# DWORD signature, GUID (16 bytes, little-endian layout), DWORD age,
		# NUL-terminated PDB path.
		if len(raw) >= 20:
			try:
				rec.guid = CodeViewGUID(bytes_le=raw[4:20])
			except ValueError:
				rec.parse_error = 'invalid RSDS GUID'
		else:
			rec.truncated = True
			rec.parse_error = rec.parse_error or 'RSDS record is truncated before GUID'

		if len(raw) >= 24:
			rec.age = struct.unpack_from('<I', raw, 20)[0]
		else:
			rec.truncated = True
			rec.parse_error = rec.parse_error or 'RSDS record is truncated before age'

		if len(raw) > 24:
			rec.pdb_filename = _decode_path(raw[24:])
		else:
			rec.truncated = True
			rec.parse_error = rec.parse_error or 'RSDS record is truncated before PDB path'

	elif rec.record_type in ('NB10', 'NB09'):
		# DWORD signature, DWORD offset, DWORD signature/timestamp, DWORD age,
		# NUL-terminated PDB path.
		rec.offset = _read_u32(raw, 4)
		if len(raw) >= 12:
			rec.signature_timestamp = struct.unpack_from('<I', raw, 8)[0]
			rec.timestamp = rec.signature_timestamp
		else:
			rec.truncated = True
			rec.parse_error = rec.parse_error or '%s record is truncated before timestamp' % rec.record_type

		if len(raw) >= 16:
			rec.age = struct.unpack_from('<I', raw, 12)[0]
		else:
			rec.truncated = True
			rec.parse_error = rec.parse_error or '%s record is truncated before age' % rec.record_type

		if len(raw) > 16:
			rec.pdb_filename = _decode_path(raw[16:])
		else:
			rec.truncated = True
			rec.parse_error = rec.parse_error or '%s record is truncated before PDB path' % rec.record_type

	return rec


def parse_codeview_from_location(location, buff):
	"""Read a CvRecord location from an open minidump and parse it.

	Only the exact byte range advertised by the dump is read. No path is
	resolved, no symbol server is contacted, and no file outside `buff` is
	opened.
	"""
	if location is None or not hasattr(location, 'DataSize') or not hasattr(location, 'Rva'):
		return None
	if not location.DataSize:
		return None
	pos = buff.tell()
	try:
		buff.seek(location.Rva, 0)
		data = buff.read(location.DataSize)
	finally:
		buff.seek(pos, 0)
	return parse_codeview(data, declared_size=location.DataSize)


async def aparse_codeview_from_location(location, buff):
	if location is None or not hasattr(location, 'DataSize') or not hasattr(location, 'Rva'):
		return None
	if not location.DataSize:
		return None
	pos = buff.tell()
	try:
		await buff.seek(location.Rva, 0)
		data = await buff.read(location.DataSize)
	finally:
		await buff.seek(pos, 0)
	return parse_codeview(data, declared_size=location.DataSize)
