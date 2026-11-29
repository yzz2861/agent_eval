import builtins
import io
import struct
import uuid

import pytest

from minidump.codeview import (
	CodeViewRecord,
	parse_codeview,
)
from minidump.common_structs import MINIDUMP_LOCATION_DESCRIPTOR
from minidump.constants import MINIDUMP_STREAM_TYPE
from minidump.minidumpfile import MinidumpFile
from minidump.module_identity import (
	EXCLUDED,
	MATCH,
	UNDETERMINED,
	IdentityPolicy,
	LocalModuleCandidate,
	audit_module_identity,
	candidate_from_pe_bytes,
	candidate_from_pdb_bytes,
	verify_module_identity,
)
from minidump.streams.ModuleListStream import MINIDUMP_MODULE, MinidumpModule


GUID_NEW = uuid.UUID('00112233-4455-6677-8899-aabbccddeeff')
GUID_OLD = uuid.UUID('11112222-3333-4444-5555-666677778888')
GUID_OTHER = uuid.UUID('99990000-aaaa-bbbb-cccc-ddddeeeeffff')


def build_rsds(guid, age, pdb_path):
	guid = uuid.UUID(str(guid))
	return b'RSDS' + guid.bytes_le + struct.pack('<I', age) + pdb_path.encode('utf-8') + b'\x00'


def build_nb10(timestamp, age, pdb_path):
	return b'NB10' + struct.pack('<III', 0, timestamp, age) + pdb_path.encode('utf-8') + b'\x00'


def make_module(name=r'C:\Program Files\Contoso\app.dll', timestamp=0x65000000,
		size=0x12000, checksum=0xABC, codeview=None):
	module = MinidumpModule()
	module.name = name
	module.baseaddress = 0x7FF600000000
	module.size = size
	module.endaddress = module.baseaddress + size
	module.timestamp = timestamp
	module.checksum = checksum
	module.cv_record = parse_codeview(codeview) if codeview is not None else None
	module.codeview = module.cv_record
	module.codeview_record = module.cv_record
	return module


def candidate(name, guid=None, age=None, timestamp=None, image_size=None,
		checksum=None, codeview=None, path=None):
	return LocalModuleCandidate(
		name=name,
		path=path,
		guid=guid,
		age=age,
		timestamp=timestamp,
		image_size=image_size,
		checksum=checksum,
		codeview=codeview,
	)


def statuses(report):
	return [verdict.status for verdict in report.verdicts]


def test_parse_rsds_record():
	record = parse_codeview(build_rsds(GUID_NEW, 7, r'C:\build\app.pdb'))
	assert record.record_type == 'RSDS'
	assert record.signature == 'RSDS'
	assert record.guid == GUID_NEW
	assert record.guid == str(GUID_NEW)
	assert record.age == 7
	assert record.pdb_filename == r'C:\build\app.pdb'
	assert record.pdb_basename == 'app.pdb'
	assert record.has_identity is True
	assert record.truncated is False


def test_parse_nb10_and_nb09_records():
	nb10 = parse_codeview(build_nb10(0x64000000, 3, r'D:\sym\legacy.pdb'))
	assert nb10.record_type == 'NB10'
	assert nb10.guid is None
	assert nb10.signature_timestamp == 0x64000000
	assert nb10.age == 3
	assert nb10.has_identity is True

	nb09 = parse_codeview(b'NB09' + struct.pack('<III', 0, 0x63000000, 2) + b'old.pdb\x00')
	assert nb09.record_type == 'NB09'
	assert nb09.signature_timestamp == 0x63000000
	assert nb09.age == 2


def test_partial_and_unknown_records_are_retained():
	partial = parse_codeview(b'RSDS' + GUID_NEW.bytes_le)
	assert partial.record_type == 'RSDS'
	assert partial.guid == GUID_NEW
	assert partial.age is None
	assert partial.truncated is True
	assert partial.has_identity is False

	unknown = parse_codeview(b'MSTC' + b'\x00' * 12)
	assert unknown.record_type == 'unknown'
	assert unknown.signature == 'MSTC'
	assert unknown.has_identity is False
	assert 'unsupported' in unknown.parse_error

	empty = parse_codeview(b'')
	assert empty.truncated is True
	assert empty.has_identity is False


def test_module_parse_reads_codeview_from_bounded_location():
	record_bytes = build_rsds(GUID_NEW, 7, r'C:\build\app.pdb')
	name = r'C:\Program Files\Contoso\app.dll'
	name_bytes = struct.pack('<I', len(name.encode('utf-16-le'))) + name.encode('utf-16-le')
	buffer = io.BytesIO(b'\x00' * 0x300)
	buffer.seek(0x20)
	buffer.write(name_bytes)
	buffer.seek(0x100)
	buffer.write(record_bytes)
	buffer.seek(0)

	mod = MINIDUMP_MODULE()
	mod.BaseOfImage = 0x7FF600000000
	mod.SizeOfImage = 0x12000
	mod.CheckSum = 0xABC
	mod.TimeDateStamp = 0x65000000
	mod.ModuleNameRva = 0x20
	mod.VersionInfo = None
	mod.CvRecord = MINIDUMP_LOCATION_DESCRIPTOR()
	mod.CvRecord.DataSize = len(record_bytes)
	mod.CvRecord.Rva = 0x100
	mod.MiscRecord = MINIDUMP_LOCATION_DESCRIPTOR()
	mod.MiscRecord.DataSize = 0
	mod.MiscRecord.Rva = 0

	module = MinidumpModule.parse(mod, buffer)
	assert module.name == name
	assert module.cv_record is not None
	assert module.cv_record.guid == GUID_NEW
	assert module.cv_record.age == 7
	assert module.codeview is module.cv_record

	mod.CvRecord.DataSize = 0
	module_without_record = MinidumpModule.parse(mod, buffer)
	assert module_without_record.cv_record is None


def test_minidump_module_list_exposes_codeview_identity():
	record_bytes = build_rsds(GUID_NEW, 7, 'app.pdb')
	name = 'app.dll'.encode('utf-16-le')
	stream_rva = 0x100
	module_rva = stream_rva + 4
	name_rva = module_rva + 108
	record_rva = name_rva + 4 + len(name)
	data = bytearray(record_rva + len(record_bytes) + 16)
	data[0:4] = b'MDMP'
	struct.pack_into('<HHIIIII', data, 4, 0xA793, 0, 1, 32, 0, 0x65000000, 0)
	struct.pack_into('<III', data, 32, MINIDUMP_STREAM_TYPE.ModuleListStream.value,
		4 + 108, stream_rva)
	struct.pack_into('<I', data, stream_rva, 1)
	struct.pack_into('<QIIII', data, module_rva, 0x7FF600000000, 0x12000,
		0xABC, 0x65000000, name_rva)
	struct.pack_into('<II', data, module_rva + 76, len(record_bytes), record_rva)
	struct.pack_into('<I', data, name_rva, len(name))
	data[name_rva + 4:name_rva + 4 + len(name)] = name
	data[record_rva:record_rva + len(record_bytes)] = record_bytes

	parsed = MinidumpFile.parse_bytes(bytes(data))
	module = parsed.modules.modules[0]
	assert module.name == 'app.dll'
	assert module.cv_record.guid == GUID_NEW
	assert module.cv_record.age == 7


def test_same_named_old_and_new_builds():
	new_record = build_rsds(GUID_NEW, 7, r'C:\build\new\app.pdb')
	module = make_module(codeview=new_record)
	old = candidate('app.dll', guid=GUID_OLD, age=5, timestamp=0x64000000,
		image_size=0x12000, checksum=0xABC, codeview=build_rsds(GUID_OLD, 5, 'app.pdb'),
		path=r'C:\build\old\app.dll')
	new = candidate('app.dll', guid=GUID_NEW, age=7, timestamp=0x65000000,
		image_size=0x12000, checksum=0xABC, codeview=new_record,
		path=r'C:\build\new\app.dll')

	report = verify_module_identity(module, [old, new])
	assert statuses(report) == [EXCLUDED, MATCH]
	assert report.selected.candidate is new
	assert report.matches[0].candidate is new
	assert 'codeview.guid' in [c.field for c in report.excluded[0].decisive_mismatches]
	assert 'timestamp' in [c.field for c in report.excluded[0].decisive_mismatches]
	# Both candidates have the same module basename; the path hint did not save
	# the stale build from exclusion.
	assert [c.status for c in report.excluded[0].checks if c.field == 'name_hint'] == ['hint_equal']


def test_path_is_only_a_hint():
	record = build_rsds(GUID_NEW, 7, r'C:\build\app.pdb')
	module = make_module(codeview=record)
	renamed = candidate('totally-different.dll', guid=GUID_NEW, age=7,
		timestamp=0x65000000, image_size=0x12000, checksum=0xABC,
		codeview=record, path=r'C:\elsewhere\renamed.dll')

	report = verify_module_identity(module, renamed)
	assert report.verdicts[0].status == MATCH
	name_hint = [c for c in report.verdicts[0].checks if c.field == 'name_hint'][0]
	assert name_hint.status == 'hint_mismatch'
	assert name_hint.decisive is False


def test_missing_codeview_never_matches():
	module = make_module(codeview=None)
	lookalike = candidate('app.dll', guid=GUID_NEW, age=7, timestamp=0x65000000,
		image_size=0x12000, checksum=0xABC)

	report = verify_module_identity(module, lookalike)
	verdict = report.verdicts[0]
	assert verdict.status == UNDETERMINED
	assert 'codeview.guid' in verdict.missing_evidence
	assert 'codeview.age' in verdict.missing_evidence
	assert report.selected is None


def test_partial_candidate_record_and_missing_image_evidence():
	record = build_rsds(GUID_NEW, 7, r'C:\build\app.pdb')
	module = make_module(codeview=record)
	partial = candidate('app.pdb', guid=GUID_NEW, age=None, timestamp=0x65000000,
		image_size=0x12000, checksum=0xABC)
	pdb_only = candidate('app.pdb', guid=GUID_NEW, age=7)

	report = verify_module_identity(module, [partial, pdb_only])
	partial_verdict, pdb_verdict = report.verdicts
	assert partial_verdict.status == UNDETERMINED
	assert 'codeview.age' in partial_verdict.missing_evidence
	assert pdb_verdict.status == UNDETERMINED
	assert 'timestamp' in pdb_verdict.missing_evidence
	assert 'image_size' in pdb_verdict.missing_evidence
	assert report.missing_evidence()['app.pdb']


def test_partial_dump_record_cannot_match():
	partial_record = parse_codeview(b'RSDS' + GUID_NEW.bytes_le)
	module = make_module(codeview=None)
	module.cv_record = partial_record
	module.codeview = partial_record
	module.codeview_record = partial_record
	full = candidate('app.dll', guid=GUID_NEW, age=7, timestamp=0x65000000,
		image_size=0x12000, checksum=0xABC,
		codeview=build_rsds(GUID_NEW, 7, 'app.pdb'))

	verdict = verify_module_identity(module, full).verdicts[0]
	assert verdict.status == UNDETERMINED
	assert 'codeview.age' in verdict.missing_evidence


def test_ambiguous_multiple_matches():
	record = build_rsds(GUID_NEW, 7, r'C:\build\app.pdb')
	module = make_module(codeview=record)
	first = candidate('app.dll', guid=GUID_NEW, age=7, timestamp=0x65000000,
		image_size=0x12000, checksum=0xABC, codeview=record)
	second = candidate('copy-of-app.dll', guid=GUID_NEW, age=7, timestamp=0x65000000,
		image_size=0x12000, checksum=0xABC, codeview=record)

	report = verify_module_identity(module, [first, second])
	assert len(report.matches) == 2
	assert report.ambiguous is True
	assert report.selected is None


def test_nb10_module_matches_on_signature_timestamp_and_age():
	record = build_nb10(0x64000000, 3, r'D:\sym\legacy.pdb')
	module = make_module(timestamp=0x64000000, codeview=record)
	candidate_record = build_nb10(0x64000000, 3, r'D:\sym\legacy.pdb')
	good = candidate('app.dll', timestamp=0x64000000, image_size=0x12000,
		checksum=0xABC, codeview=candidate_record)

	verdict = verify_module_identity(module, good).verdicts[0]
	assert verdict.status == MATCH
	assert 'codeview.signature_timestamp' in verdict.matched_fields


def test_audit_accepts_module_list_and_candidates():
	record_new = build_rsds(GUID_NEW, 7, 'new.pdb')
	record_old = build_rsds(GUID_OLD, 5, 'old.pdb')
	new_module = make_module(name=r'C:\app\app.dll', timestamp=0x65000000,
		size=0x12000, checksum=0xABC, codeview=record_new)
	old_module = make_module(name=r'C:\old\app.dll', timestamp=0x64000000,
		size=0x11000, checksum=0xDEF, codeview=record_old)
	new_candidate = candidate('app.dll', guid=GUID_NEW, age=7, timestamp=0x65000000,
		image_size=0x12000, checksum=0xABC, codeview=record_new)
	old_candidate = candidate('app.dll', guid=GUID_OLD, age=5, timestamp=0x64000000,
		image_size=0x11000, checksum=0xDEF, codeview=record_old)

	class FakeModuleList:
		def __init__(self, modules):
			self.modules = modules

	audit = audit_module_identity(FakeModuleList([new_module, old_module]),
		[new_candidate, old_candidate])
	assert len(audit.reports) == 2
	assert [report.selected.candidate for report in audit.reports] == [new_candidate, old_candidate]


def test_verification_does_not_open_files(monkeypatch):
	record = build_rsds(GUID_NEW, 7, 'app.pdb')
	module = make_module(codeview=record)
	good = candidate('app.dll', guid=GUID_NEW, age=7, timestamp=0x65000000,
		image_size=0x12000, checksum=0xABC, codeview=record)

	def forbidden(*args, **kwargs):
		raise AssertionError('identity verification must not open files')

	monkeypatch.setattr(builtins, 'open', forbidden)
	report = verify_module_identity(module, good)
	assert report.verdicts[0].status == MATCH


def _build_pe_fixture(record):
	data = bytearray(0x400)
	data[0:2] = b'MZ'
	struct.pack_into('<I', data, 0x3C, 0x40)
	data[0x40:0x44] = b'PE\x00\x00'
	coff = 0x44
	struct.pack_into('<H', data, coff + 2, 1)          # NumberOfSections
	struct.pack_into('<I', data, coff + 8, 0x65000000) # TimeDateStamp
	struct.pack_into('<H', data, coff + 16, 0xE0)      # SizeOfOptionalHeader
	optional = coff + 20
	struct.pack_into('<H', data, optional, 0x10B)      # PE32
	struct.pack_into('<I', data, optional + 28, 0x10000000)  # ImageBase
	struct.pack_into('<I', data, optional + 56, 0x12000)     # SizeOfImage
	struct.pack_into('<I', data, optional + 64, 0xABC)       # CheckSum
	struct.pack_into('<I', data, optional + 92, 16)          # NumberOfRvaAndSizes
	data_dirs = optional + 96
	struct.pack_into('<II', data, data_dirs + 6 * 8, 0x1000, 28)  # Debug directory
	section = optional + 0xE0
	data[section:section + 8] = b'.rdata\x00\x00'
	struct.pack_into('<IIII', data, section + 8, 0x200, 0x1000, 0x200, 0x200)
	struct.pack_into('<IIHHIIII', data, 0x200, 0, 0, 0, 0, 2, len(record), 0x1040, 0x240)
	data[0x240:0x240 + len(record)] = record
	return bytes(data)


def test_explicit_pe_candidate_fixture():
	record = build_rsds(GUID_NEW, 7, r'C:\build\app.pdb')
	pe = _build_pe_fixture(record)
	loaded = candidate_from_pe_bytes(pe, name='app.dll', path=r'C:\local\app.dll')
	assert loaded.timestamp == 0x65000000
	assert loaded.image_size == 0x12000
	assert loaded.checksum == 0xABC
	assert loaded.guid == GUID_NEW
	assert loaded.age == 7
	assert loaded.artifact_kind == 'image'

	module = make_module(codeview=record)
	verdict = verify_module_identity(module, loaded).verdicts[0]
	assert verdict.status == MATCH


def test_explicit_path_candidate_is_opt_in(tmp_path):
	record = build_rsds(GUID_NEW, 7, r'C:\build\app.pdb')
	path = tmp_path / 'app.dll'
	path.write_bytes(_build_pe_fixture(record))
	module = make_module(codeview=record)

	report = verify_module_identity(module, str(path))
	assert report.verdicts[0].status == MATCH
	assert report.verdicts[0].candidate.path == str(path)


def _build_pdb_fixture(guid, age, signature=0x60000000):
	block_size = 0x200
	data = bytearray(5 * block_size)
	signature_bytes = b'Microsoft C/C++ MSF 7.00\r\n\x1aDS\x00\x00\x00'
	data[0:32] = signature_bytes
	# Superblock: block size, free map block, block count, directory bytes,
	# unknown, block map block.
	struct.pack_into('<IIIIII', data, 32, block_size, 0, 5, 16, 0, 2)
	# Directory block map at block 2 points at directory block 1.
	struct.pack_into('<I', data, 2 * block_size, 1)
	# Directory: two streams; stream 1 is the PDB info stream in block 3.
	struct.pack_into('<I', data, 1 * block_size, 2)
	struct.pack_into('<II', data, 1 * block_size + 4, 0, 28)
	struct.pack_into('<I', data, 1 * block_size + 12, 3)
	# PDB info stream: version, signature, age, GUID.
	struct.pack_into('<III', data, 3 * block_size, 20000404, signature, age)
	data[3 * block_size + 12:3 * block_size + 28] = uuid.UUID(str(guid)).bytes_le
	return bytes(data)


def test_explicit_pdb_candidate_and_policy_boundary():
	pdb = _build_pdb_fixture(GUID_NEW, 7)
	loaded = candidate_from_pdb_bytes(pdb, name='app.pdb', path=r'C:\local\app.pdb')
	assert loaded.guid == GUID_NEW
	assert loaded.age == 7
	assert loaded.artifact_kind == 'pdb'
	assert loaded.timestamp is None

	module = make_module(codeview=build_rsds(GUID_NEW, 7, r'C:\build\app.pdb'))
	strict = verify_module_identity(module, loaded).verdicts[0]
	assert strict.status == UNDETERMINED
	assert 'timestamp' in strict.missing_evidence
	assert 'image_size' in strict.missing_evidence

	symbols_only = verify_module_identity(module, loaded, IdentityPolicy.symbols_only()).verdicts[0]
	assert symbols_only.status == MATCH
	assert 'timestamp' in [c.field for c in symbols_only.supporting_missing]


def test_report_json_shape_contains_evidence():
	record = build_rsds(GUID_NEW, 7, 'app.pdb')
	module = make_module(codeview=record)
	old = candidate('app.dll', guid=GUID_OLD, age=5, timestamp=0x64000000,
		image_size=0x12000, checksum=0xABC)

	data = verify_module_identity(module, old).to_dict()
	assert data['module']['codeview']['guid'] == str(GUID_NEW)
	assert data['candidates'][0]['status'] == EXCLUDED
	assert 'codeview.guid' in data['candidates'][0]['decisive_mismatches']
	assert data['candidates'][0]['checks']
