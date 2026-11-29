#!/usr/bin/env python3

"""Conservative module identity checks for minidump modules.

The verifier never resolves a module name, searches a symbol path, downloads a
symbol, or opens a system module.  It compares only the dump's visible module
metadata with candidates supplied by the caller.  Full paths are hints; they
are never enough to establish identity.
"""

import os
import struct
import uuid

from minidump.codeview import CodeViewRecord, CodeViewGUID, parse_codeview, CV_SIGNATURE_RSDS


MATCH = 'match'
EXCLUDED = 'excluded'
UNDETERMINED = 'undetermined'

_MISSING_STATUSES = ('missing_dump', 'missing_candidate', 'missing_both', 'not_applicable')


class IdentityPolicy:
	"""Controls which corroborating fields must be present for a full match.

	CodeView GUID/age (or the NB10 signature timestamp/age pair) is always
	required.  A missing CodeView record can therefore never produce a match.
	The remaining flags control whether missing supporting fields keep a
	candidate in the undetermined state.  Any field that is present on both
	sides is compared, and a contradiction always excludes the candidate.
	"""

	def __init__(self, require_timestamp=True, require_image_size=True,
			require_checksum=False, require_version_info=False):
		self.require_timestamp = require_timestamp
		self.require_image_size = require_image_size
		self.require_checksum = require_checksum
		self.require_version_info = require_version_info

	@classmethod
	def strict(cls):
		return cls()

	@classmethod
	def symbols_only(cls):
		"""GUID/age-based matching for callers that only have a PDB header."""
		return cls(require_timestamp=False, require_image_size=False,
			require_checksum=False, require_version_info=False)

	def to_dict(self):
		return {
			'require_timestamp': self.require_timestamp,
			'require_image_size': self.require_image_size,
			'require_checksum': self.require_checksum,
			'require_version_info': self.require_version_info,
		}


class FieldComparison:
	def __init__(self, field, dump_value=None, candidate_value=None, status='not_compared',
			required_for_match=False, decisive=False, note=None, kind='identity'):
		self.field = field
		self.dump_value = dump_value
		self.candidate_value = candidate_value
		self.status = status
		self.required_for_match = required_for_match
		self.decisive = decisive
		self.note = note
		self.kind = kind

	@property
	def matched(self):
		return self.status in ('equal', 'hint_equal')

	@property
	def missing(self):
		return self.status in _MISSING_STATUSES

	@property
	def mismatch(self):
		return self.status in ('mismatch', 'hint_mismatch')

	def to_dict(self):
		return {
			'field': self.field,
			'dump_value': self.dump_value,
			'candidate_value': self.candidate_value,
			'status': self.status,
			'required_for_match': self.required_for_match,
			'decisive': self.decisive,
			'note': self.note,
			'kind': self.kind,
		}

	def __repr__(self):
		return 'FieldComparison(%r, status=%r)' % (self.field, self.status)


def _as_int(value):
	if value is None or isinstance(value, bool):
		return None
	if isinstance(value, int):
		return value
	if isinstance(value, str):
		try:
			return int(value, 0)
		except ValueError:
			return None
	try:
		return int(value)
	except (TypeError, ValueError):
		return None


def _as_guid(value):
	if value is None:
		return None
	if isinstance(value, uuid.UUID):
		return CodeViewGUID(str(value))
	if isinstance(value, (bytes, bytearray, memoryview)):
		if len(value) != 16:
			return None
		try:
			return CodeViewGUID(bytes_le=bytes(value))
		except ValueError:
			return None
	if isinstance(value, str):
		try:
			return CodeViewGUID(value.strip('{}'))
		except ValueError:
			return None
	return None


def _normalise_number(value, zero_is_missing=True):
	value = _as_int(value)
	if value is not None and zero_is_missing and value == 0:
		return None
	return value


def _normalise_guid(value):
	value = _as_guid(value)
	if value is not None and value.int == 0:
		return None
	return value


def _basename(value):
	if not value:
		return None
	return str(value).replace('\\', '/').rsplit('/', 1)[-1]


def _stem(value):
	name = _basename(value)
	if not name:
		return None
	return os.path.splitext(name)[0].casefold()


def _version_tuple(value):
	if value is None:
		return None
	if isinstance(value, dict):
		ms = value.get('dwFileVersionMS', value.get('file_version_ms'))
		ls = value.get('dwFileVersionLS', value.get('file_version_ls'))
	elif hasattr(value, 'dwFileVersionMS'):
		ms = getattr(value, 'dwFileVersionMS', None)
		ls = getattr(value, 'dwFileVersionLS', None)
	else:
		return None
	ms = _as_int(ms)
	ls = _as_int(ls)
	if ms is None and ls is None:
		return None
	if (ms or 0) == 0 and (ls or 0) == 0:
		return None
	return (ms or 0, ls or 0)


def _comparison(field, dump_value, candidate_value, required=False, decisive=True,
		note=None, kind='identity', dump_present=None, candidate_present=None):
	if dump_present is None:
		dump_present = dump_value is not None
	if candidate_present is None:
		candidate_present = candidate_value is not None
	if not dump_present and not candidate_present:
		status = 'missing_both'
	elif not dump_present:
		status = 'missing_dump'
	elif not candidate_present:
		status = 'missing_candidate'
	elif dump_value == candidate_value:
		status = 'equal'
	else:
		status = 'mismatch'
	return FieldComparison(field, dump_value, candidate_value, status,
		required_for_match=required, decisive=decisive, note=note, kind=kind)


def _hint_comparison(field, dump_value, candidate_value, note=None):
	if dump_value is None and candidate_value is None:
		status = 'missing_both'
	elif dump_value is None:
		status = 'missing_dump'
	elif candidate_value is None:
		status = 'missing_candidate'
	elif dump_value == candidate_value:
		status = 'hint_equal'
	else:
		status = 'hint_mismatch'
	return FieldComparison(field, dump_value, candidate_value, status,
		required_for_match=False, decisive=False, note=note, kind='hint')


def _coerce_codeview(value):
	if value is None:
		return None
	if isinstance(value, CodeViewRecord):
		return value
	if isinstance(value, (bytes, bytearray, memoryview)):
		return parse_codeview(bytes(value))
	if isinstance(value, dict):
		rec = CodeViewRecord()
		rec.record_type = value.get('record_type', value.get('type', 'unknown'))
		rec.signature = value.get('signature', rec.record_type)
		rec.cv_signature = value.get('cv_signature')
		rec.guid = _normalise_guid(value.get('guid'))
		rec.age = _as_int(value.get('age'))
		rec.timestamp = _as_int(value.get('timestamp', value.get('signature_timestamp')))
		rec.signature_timestamp = rec.timestamp
		rec.pdb_filename = value.get('pdb_filename', value.get('pdb_path'))
		return rec
	if hasattr(value, 'guid') or hasattr(value, 'age') or hasattr(value, 'pdb_filename'):
		rec = CodeViewRecord()
		rec.record_type = getattr(value, 'record_type', getattr(value, 'type', 'unknown'))
		rec.signature = getattr(value, 'signature', rec.record_type)
		rec.cv_signature = getattr(value, 'cv_signature', None)
		rec.guid = _normalise_guid(getattr(value, 'guid', None))
		rec.age = _as_int(getattr(value, 'age', None))
		rec.timestamp = _as_int(getattr(value, 'timestamp', getattr(value, 'signature_timestamp', None)))
		rec.signature_timestamp = _as_int(getattr(value, 'signature_timestamp', rec.timestamp))
		rec.pdb_filename = getattr(value, 'pdb_filename', getattr(value, 'pdb_path', None))
		return rec
	return None


class LocalModuleCandidate:
	"""Caller-supplied metadata for one local build or PDB.

	Constructing a candidate performs no I/O.  Callers that want to load a
	specific local PE/PDB can use `candidate_from_pe_file` or
	`candidate_from_pdb_file`; those helpers open only the exact path given.
	"""

	def __init__(self, name=None, path=None, module_name=None, timestamp=None,
			image_size=None, size=None, checksum=None, guid=None, age=None,
			codeview=None, cv_record=None, version_info=None, image_base=None,
			baseaddress=None, pdb_guid=None, pdb_age=None, pdb_path=None,
			artifact_kind=None, source=None, **extra):
		self.path = path
		self.name = name if name is not None else path
		self.module_name = module_name
		self.pdb_path = pdb_path
		self.timestamp = _as_int(timestamp)
		if image_size is None:
			image_size = size
		self.image_size = _as_int(image_size)
		self.checksum = _as_int(checksum)
		self._guid = _normalise_guid(guid if guid is not None else pdb_guid)
		self._age = _as_int(age if age is not None else pdb_age)
		self.cv_record = _coerce_codeview(codeview if codeview is not None else cv_record)
		self.codeview = self.cv_record
		self.version_info = version_info
		self.image_base = _as_int(image_base if image_base is not None else baseaddress)
		self.artifact_kind = artifact_kind
		self.source = source
		self.extra = extra

	@classmethod
	def from_dict(cls, value):
		value = dict(value)
		aliases = {
			'time_date_stamp': 'timestamp',
			'TimeDateStamp': 'timestamp',
			'image_size': 'image_size',
			'SizeOfImage': 'image_size',
			'size': 'size',
			'CheckSum': 'checksum',
			'baseaddress': 'baseaddress',
			'BaseOfImage': 'image_base',
			'VersionInfo': 'version_info',
			'CvRecord': 'cv_record',
			'pdb_guid': 'pdb_guid',
			'pdb_age': 'pdb_age',
			'pdb_path': 'pdb_path',
		}
		for source, target in aliases.items():
			if target not in value and source in value:
				value[target] = value.pop(source)
		if 'name' not in value and 'ModuleName' in value:
			value['name'] = value.pop('ModuleName')
		if 'path' not in value and 'filename' in value:
			value['path'] = value.pop('filename')
		return cls(**value)

	@property
	def guid(self):
		if self._guid is not None:
			return self._guid
		if self.cv_record is not None:
			return self.cv_record.guid
		return None

	@property
	def age(self):
		if self._age is not None:
			return self._age
		if self.cv_record is not None:
			return self.cv_record.age
		return None

	@property
	def signature_timestamp(self):
		if self.cv_record is not None:
			return self.cv_record.signature_timestamp
		return None

	@property
	def pdb_filename(self):
		if self.cv_record is not None:
			return self.cv_record.pdb_filename
		if self.pdb_path:
			return self.pdb_path
		if self.path and str(self.path).lower().endswith('.pdb'):
			return self.path
		return None

	@property
	def pdb_guid(self):
		return self.guid

	@property
	def pdb_age(self):
		return self.age

	@property
	def size(self):
		return self.image_size

	@property
	def baseaddress(self):
		return self.image_base

	@property
	def display_name(self):
		return self.module_name or self.name or self.path or '<candidate>'

	def to_dict(self):
		return {
			'name': self.display_name,
			'path': self.path,
			'timestamp': self.timestamp,
			'image_size': self.image_size,
			'checksum': self.checksum,
			'guid': str(self.guid) if self.guid is not None else None,
			'age': self.age,
			'codeview': self.cv_record.to_dict() if self.cv_record is not None else None,
			'artifact_kind': self.artifact_kind,
		}

	def __repr__(self):
		return 'LocalModuleCandidate(name=%r, guid=%r, age=%r)' % (
			self.display_name, str(self.guid) if self.guid is not None else None, self.age
		)


def coerce_candidate(value):
	if isinstance(value, LocalModuleCandidate):
		return value
	if isinstance(value, dict):
		return LocalModuleCandidate.from_dict(value)
	if isinstance(value, (str, os.PathLike)):
		return candidate_from_path(os.fspath(value))
	if value is None:
		raise TypeError('candidate cannot be None')

	def pick(*names):
		for name in names:
			if hasattr(value, name):
				return getattr(value, name)
		return None

	return LocalModuleCandidate(
		name=pick('name', 'ModuleName', 'module_name'),
		path=pick('path', 'filename', 'file_path', 'module_path'),
		pdb_path=pick('pdb_path'),
		module_name=pick('module_name'),
		timestamp=pick('timestamp', 'TimeDateStamp', 'time_date_stamp'),
		image_size=pick('image_size', 'size', 'SizeOfImage'),
		checksum=pick('checksum', 'CheckSum'),
		guid=pick('guid', 'pdb_guid', 'unique_id'),
		age=pick('age', 'pdb_age'),
		codeview=pick('cv_record', 'codeview', 'codeview_record', 'cv', 'CvRecord'),
		version_info=pick('versioninfo', 'version_info', 'VersionInfo'),
		image_base=pick('image_base', 'baseaddress', 'BaseOfImage'),
		artifact_kind=pick('artifact_kind'),
		source=pick('source'),
	)


def _module_cv(module):
	for attr in ('cv_record', 'codeview', 'codeview_record', 'cv', 'CodeView'):
		value = getattr(module, attr, None)
		if isinstance(value, CodeViewRecord):
			return value
		if isinstance(value, (bytes, bytearray, memoryview)):
			return parse_codeview(bytes(value))
	return None


def _module_name(module):
	return getattr(module, 'name', getattr(module, 'ModuleName', getattr(module, 'path', None)))


def _module_timestamp(module):
	return _as_int(getattr(module, 'timestamp', getattr(module, 'TimeDateStamp', None)))


def _module_size(module):
	return _as_int(getattr(module, 'size', getattr(module, 'image_size', getattr(module, 'SizeOfImage', None))))


def _module_checksum(module):
	return _as_int(getattr(module, 'checksum', getattr(module, 'CheckSum', None)))


def _module_version(module):
	return getattr(module, 'versioninfo', getattr(module, 'version_info', getattr(module, 'VersionInfo', None)))


def _module_image_base(module):
	return _as_int(getattr(module, 'baseaddress', getattr(module, 'image_base', getattr(module, 'BaseOfImage', None))))


class CandidateIdentityVerdict:
	def __init__(self, candidate, status, checks, reasons=None):
		self.candidate = candidate
		self.status = status
		self.checks = checks
		self.reasons = reasons or []

	@property
	def viable(self):
		return self.status != EXCLUDED

	@property
	def evidence(self):
		return self.checks

	@property
	def matched(self):
		return self.status == MATCH

	@property
	def excluded(self):
		return self.status == EXCLUDED

	@property
	def decisive_mismatches(self):
		return [c for c in self.checks if c.decisive and c.status == 'mismatch']

	@property
	def required_missing(self):
		return [c for c in self.checks if c.required_for_match and c.missing]

	@property
	def supporting_missing(self):
		# Only a field that exists in the dump but is absent from the
		# candidate is a candidate-side evidence gap worth flagging.  Fields
		# unavailable on both sides are not evidence for either build.
		return [c for c in self.checks if
			not c.required_for_match and c.status == 'missing_candidate' and c.kind == 'identity']

	@property
	def missing_evidence(self):
		"""Fields whose absence prevented a complete identity proof."""
		names = []
		for check in self.required_missing + self.supporting_missing:
			if check.field not in names:
				names.append(check.field)
		return names

	@property
	def missing_evidence_details(self):
		return self.required_missing + self.supporting_missing

	@property
	def matched_fields(self):
		return [c.field for c in self.checks if c.status == 'equal']

	def summary(self):
		if self.status == MATCH:
			if self.supporting_missing:
				return 'matched; missing supporting evidence: %s' % ', '.join(
					[c.field for c in self.supporting_missing])
			return 'matched on CodeView identity and all required fields'
		if self.status == EXCLUDED:
			fields = [c.field for c in self.decisive_mismatches]
			return 'excluded by contradictory evidence: %s' % ', '.join(fields)
		return 'cannot exclude; CodeView identity is not fully established'

	def to_dict(self):
		return {
			'candidate': self.candidate.to_dict(),
			'status': self.status,
			'viable': self.viable,
			'matched_fields': self.matched_fields,
			'decisive_mismatches': [c.field for c in self.decisive_mismatches],
			'missing_evidence': self.missing_evidence,
			'missing_supporting_evidence': [c.field for c in self.supporting_missing],
			'checks': [c.to_dict() for c in self.checks],
			'summary': self.summary(),
		}


def _format_value(value):
	if value is None:
		return '<missing>'
	if isinstance(value, uuid.UUID):
		return str(value)
	if isinstance(value, int):
		return '0x%x' % value
	return str(value)


def _format_check(check):
	mark = {
		'equal': '=',
		'mismatch': '!',
		'missing_dump': '?',
		'missing_candidate': '?',
		'missing_both': '-',
		'not_applicable': '-',
		'hint_equal': '~',
		'hint_mismatch': '~',
		'ignored': '.',
	}.get(check.status, '?')
	if check.status == 'equal':
		line = '    %s %-28s %s' % (mark, check.field, _format_value(check.dump_value))
	elif check.status == 'mismatch':
		line = '    %s %-28s %s != %s' % (
			mark, check.field, _format_value(check.dump_value), _format_value(check.candidate_value))
	elif check.status == 'hint_equal':
		line = '    %s %-28s %s (hint only)' % (mark, check.field, _format_value(check.dump_value))
	elif check.status == 'hint_mismatch':
		line = '    %s %-28s %s != %s (hint only; not disqualifying)' % (
			mark, check.field, _format_value(check.dump_value), _format_value(check.candidate_value))
	elif check.status == 'missing_both':
		line = '    %s %-28s unavailable on both sides' % (mark, check.field)
	elif check.status == 'missing_dump':
		line = '    %s %-28s missing in dump' % (mark, check.field)
	elif check.status == 'missing_candidate':
		line = '    %s %-28s missing in candidate' % (mark, check.field)
	elif check.status == 'ignored':
		line = '    %s %-28s ignored: %s' % (mark, check.field, check.note or 'not identity evidence')
	else:
		line = '    %s %-28s %s' % (mark, check.field, _format_value(check.dump_value))
	if check.required_for_match and check.status in ('equal', 'mismatch', 'missing_dump', 'missing_candidate'):
		line += ' [required]'
	if check.note and check.status not in ('ignored', 'hint_equal', 'hint_mismatch'):
		line += ' (%s)' % check.note
	return line


class ModuleIdentityReport:
	def __init__(self, module, verdicts, policy=None):
		self.module = module
		self.verdicts = verdicts
		self.policy = policy or IdentityPolicy()

	@property
	def matches(self):
		return [v for v in self.verdicts if v.status == MATCH]

	@property
	def candidates(self):
		return self.verdicts

	@property
	def excluded(self):
		return [v for v in self.verdicts if v.status == EXCLUDED]

	@property
	def undetermined(self):
		return [v for v in self.verdicts if v.status == UNDETERMINED]

	@property
	def viable(self):
		return [v for v in self.verdicts if v.viable]

	@property
	def ambiguous(self):
		return len(self.matches) > 1

	@property
	def selected(self):
		if len(self.matches) == 1:
			return self.matches[0]
		return None

	@property
	def selected_candidate(self):
		selected = self.selected
		return selected.candidate if selected is not None else None

	@property
	def status(self):
		if self.matches and self.undetermined:
			return 'partially_resolved'
		if self.matches:
			return 'matched'
		if self.undetermined:
			return 'unresolved'
		if self.verdicts:
			return 'excluded'
		return 'no_candidates'

	def missing_evidence(self):
		result = {}
		for index, verdict in enumerate(self.undetermined):
			key = verdict.candidate.display_name
			if key in result:
				key = '%s#%d' % (key, index)
			result[key] = verdict.missing_evidence
		return result

	def to_dict(self):
		cv = _module_cv(self.module)
		return {
			'module': {
				'name': _module_name(self.module),
				'timestamp': _module_timestamp(self.module),
				'image_size': _module_size(self.module),
				'checksum': _module_checksum(self.module),
				'codeview': cv.to_dict() if cv is not None else None,
			},
			'status': self.status,
			'ambiguous': self.ambiguous,
			'selected': self.selected.candidate.display_name if self.selected is not None else None,
			'candidates': [v.to_dict() for v in self.verdicts],
			'missing_evidence': self.missing_evidence(),
		}

	def format(self, verbose=False):
		cv = _module_cv(self.module)
		lines = []
		lines.append('Module: %s' % (_module_name(self.module) or '<unnamed>'))
		lines.append('  image: base=%s size=%s timestamp=%s checksum=%s' % (
			_format_value(_module_image_base(self.module)),
			_format_value(_module_size(self.module)),
			_format_value(_module_timestamp(self.module)),
			_format_value(_module_checksum(self.module)),
		))
		if cv is None:
			lines.append('  codeview: <missing>')
		else:
			lines.append('  codeview: type=%s guid=%s age=%s timestamp=%s pdb=%s%s' % (
				cv.record_type,
				cv.guid_str or '<missing>',
				cv.age if cv.age is not None else '<missing>',
				_format_value(cv.signature_timestamp),
				cv.pdb_filename or '<missing>',
				' (truncated: %s)' % cv.parse_error if cv.truncated else '',
			))
		if self.ambiguous:
			lines.append('  decision: ambiguous (%d complete matches)' % len(self.matches))
		elif self.selected is not None:
			lines.append('  decision: selected %s' % self.selected.candidate.display_name)
		elif not self.matches:
			lines.append('  decision: no complete identity match')

		for verdict in self.verdicts:
			lines.append('')
			lines.append('  [%s] %s' % (verdict.status.upper(), verdict.candidate.display_name))
			lines.append('    %s' % verdict.summary())
			for check in verdict.checks:
				if verbose or check.status not in ('missing_both', 'ignored'):
					lines.append(_format_check(check))
			if verdict.status == MATCH and verdict.supporting_missing:
				lines.append('    missing supporting evidence: %s' % ', '.join(
					[c.field for c in verdict.supporting_missing]))
			if verdict.status == UNDETERMINED and verdict.missing_evidence:
				lines.append('    cannot exclude; missing evidence: %s' % ', '.join(
					verdict.missing_evidence))
		return '\n'.join(lines)

	def __str__(self):
		return self.format()


def _verify_one(module, candidate, policy):
	checks = []
	dump_cv = _module_cv(module)
	cand_cv = candidate.cv_record
	cand_guid = candidate.guid
	cand_age = candidate.age
	dump_guid = dump_cv.guid if dump_cv is not None else None
	dump_age = dump_cv.age if dump_cv is not None else None

	# CodeView record type is useful context, but GUID/age or NB10
	# timestamp/age is the actual identity anchor.
	dump_type = dump_cv.record_type if dump_cv is not None else None
	cand_type = cand_cv.record_type if cand_cv is not None else None
	checks.append(_comparison(
		'codeview.record_type', dump_type, cand_type,
		required=False, decisive=False, kind='corroborating',
		note='record format is corroborating; not a substitute for identity fields'))

	if dump_type == 'RSDS':
		checks.append(_comparison(
			'codeview.guid', _normalise_guid(dump_guid), _normalise_guid(cand_guid),
			required=True, decisive=True))
		checks.append(_comparison(
			'codeview.age', dump_age, cand_age, required=True, decisive=True))
		anchor_fields = ('codeview.guid', 'codeview.age')
	elif dump_type in ('NB10', 'NB09'):
		dump_sig_ts = dump_cv.signature_timestamp if dump_cv is not None else None
		cand_sig_ts = cand_cv.signature_timestamp if cand_cv is not None else None
		if cand_sig_ts is None:
			# An NB10 record's signature is the image timestamp.  A caller may
			# supply that same value as a plain timestamp when describing the
			# candidate image.
			cand_sig_ts = _normalise_number(candidate.timestamp)
		checks.append(_comparison(
			'codeview.signature_timestamp', _normalise_number(dump_sig_ts), _normalise_number(cand_sig_ts),
			required=True, decisive=True,
			note='NB10/NB09 image timestamp embedded in CodeView' if cand_sig_ts is not None else None))
		checks.append(_comparison(
			'codeview.age', dump_age, cand_age, required=True, decisive=True))
		anchor_fields = ('codeview.signature_timestamp', 'codeview.age')
	else:
		# No usable record: keep the missing identity evidence explicit.  This
		# path can never become a match, even if every visible field agrees.
		checks.append(FieldComparison(
			'codeview.guid', None, _normalise_guid(cand_guid), 'missing_dump',
			required_for_match=True, decisive=True,
			note='dump has no usable CodeView GUID', kind='identity'))
		checks.append(FieldComparison(
			'codeview.age', None, cand_age, 'missing_dump',
			required_for_match=True, decisive=True,
			note='dump has no usable CodeView age', kind='identity'))
		anchor_fields = ('codeview.guid', 'codeview.age')

	dump_timestamp = _module_timestamp(module)
	cand_timestamp = candidate.timestamp
	checks.append(_comparison(
		'timestamp', _normalise_number(dump_timestamp), _normalise_number(cand_timestamp),
		required=policy.require_timestamp and _normalise_number(dump_timestamp) is not None,
		decisive=True, note='PE TimeDateStamp'))

	dump_size = _module_size(module)
	cand_size = candidate.image_size
	checks.append(_comparison(
		'image_size', _normalise_number(dump_size), _normalise_number(cand_size),
		required=policy.require_image_size and _normalise_number(dump_size) is not None,
		decisive=True, note='SizeOfImage'))

	dump_checksum = _module_checksum(module)
	checks.append(_comparison(
		'checksum', _normalise_number(dump_checksum), _normalise_number(candidate.checksum),
		required=policy.require_checksum and _normalise_number(dump_checksum) is not None,
		decisive=True, note='zero checksum is treated as unavailable'))

	dump_version = _version_tuple(_module_version(module))
	cand_version = _version_tuple(candidate.version_info)
	checks.append(_comparison(
		'version_info', dump_version, cand_version,
		required=policy.require_version_info and dump_version is not None,
		decisive=True, note='file version MS/LS'))

	dump_name_stem = _stem(_module_name(module))
	cand_name_stem = _stem(candidate.display_name)
	checks.append(_hint_comparison(
		'name_hint', dump_name_stem, cand_name_stem,
		note='path/basename only; same name never establishes identity'))

	dump_pdb = dump_cv.pdb_basename if dump_cv is not None else None
	cand_pdb = candidate.pdb_filename
	if cand_pdb:
		cand_pdb = _basename(cand_pdb)
	checks.append(_hint_comparison(
		'pdb_path_hint', dump_pdb, cand_pdb,
		note='PDB path is a clue; copied/renamed PDBs remain comparable'))

	dump_base = _module_image_base(module)
	if dump_base is not None or candidate.image_base is not None:
		checks.append(FieldComparison(
			'image_base', dump_base, candidate.image_base, 'ignored',
			required_for_match=False, decisive=False,
			note='base address changes with ASLR; it is not a build identity',
			kind='context'))

	decisive_mismatches = [c for c in checks if c.decisive and c.status == 'mismatch']
	required_missing = [c for c in checks if c.required_for_match and c.missing]
	anchor_checks = [c for c in checks if c.field in anchor_fields]
	anchor_ok = (
		len(anchor_checks) == len(anchor_fields) and
		all(c.status == 'equal' for c in anchor_checks)
	)

	if decisive_mismatches:
		status = EXCLUDED
	elif required_missing or not anchor_ok:
		status = UNDETERMINED
	else:
		status = MATCH

	return CandidateIdentityVerdict(candidate, status, checks)


def verify_module_identity(module, candidates, policy=None):
	"""Compare one dump module with caller-supplied local candidates.

	Returns a ModuleIdentityReport.  No candidate is loaded implicitly.
	"""
	if policy is None:
		policy = IdentityPolicy()
	if candidates is None:
		candidates = []
	elif isinstance(candidates, (LocalModuleCandidate, dict, str, os.PathLike)) or not hasattr(candidates, '__iter__'):
		candidates = [candidates]
	else:
		candidates = list(candidates)
	verdicts = [_verify_one(module, coerce_candidate(candidate), policy) for candidate in candidates]
	return ModuleIdentityReport(module, verdicts, policy)


check_module_identity = verify_module_identity
identify_module = verify_module_identity


class ModuleIdentityAudit:
	def __init__(self, reports, policy=None):
		self.reports = reports
		self.policy = policy or IdentityPolicy()

	@property
	def matched(self):
		return [r for r in self.reports if r.matches]

	@property
	def unresolved(self):
		return [r for r in self.reports if r.undetermined]

	def to_dict(self):
		return [r.to_dict() for r in self.reports]

	def format(self, verbose=False):
		return '\n\n'.join(r.format(verbose=verbose) for r in self.reports)

	def __str__(self):
		return self.format()


def audit_module_identity(modules, candidates, policy=None):
	if modules is None:
		modules = []
	elif hasattr(modules, 'modules') and not hasattr(modules, 'timestamp'):
		modules = modules.modules
	elif isinstance(modules, (LocalModuleCandidate, dict)) or not hasattr(modules, '__iter__'):
		modules = [modules]
	else:
		modules = list(modules)
	if policy is None:
		policy = IdentityPolicy()
	return ModuleIdentityAudit([verify_module_identity(m, candidates, policy) for m in modules], policy)


def candidate_from_pe_bytes(data, name=None, path=None, source=None):
	"""Build a candidate from explicitly supplied PE bytes.

	This parses the caller's buffer only.  It does not search the filesystem.
	"""
	data = bytes(data)
	if len(data) < 0x40 or data[:2] != b'MZ':
		raise ValueError('not a PE image: missing DOS header')
	pe_offset = struct.unpack_from('<I', data, 0x3c)[0]
	if pe_offset + 24 > len(data) or data[pe_offset:pe_offset + 4] != b'PE\x00\x00':
		raise ValueError('not a PE image: missing PE signature')
	coff = pe_offset + 4
	number_of_sections = struct.unpack_from('<H', data, coff + 2)[0]
	timestamp = struct.unpack_from('<I', data, coff + 8)[0]
	optional_size = struct.unpack_from('<H', data, coff + 16)[0]
	optional = coff + 20
	if optional + optional_size > len(data) or optional_size < 68:
		raise ValueError('not a PE image: truncated optional header')
	magic = struct.unpack_from('<H', data, optional)[0]
	if magic not in (0x10b, 0x20b):
		raise ValueError('unsupported PE optional header magic 0x%x' % magic)
	image_size = struct.unpack_from('<I', data, optional + 56)[0]
	checksum = struct.unpack_from('<I', data, optional + 64)[0]
	if magic == 0x10b:
		image_base = struct.unpack_from('<I', data, optional + 28)[0]
		number_of_rvas = struct.unpack_from('<I', data, optional + 92)[0]
		data_dirs = optional + 96
	else:
		image_base = struct.unpack_from('<Q', data, optional + 24)[0]
		number_of_rvas = struct.unpack_from('<I', data, optional + 108)[0]
		data_dirs = optional + 112

	sections = []
	section_table = optional + optional_size
	for index in range(number_of_sections):
		offset = section_table + index * 40
		if offset + 40 > len(data):
			break
		virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from('<IIII', data, offset + 8)
		sections.append((virtual_address, max(virtual_size, raw_size), raw_pointer, raw_size))

	def rva_to_offset(rva):
		for virtual_address, span, raw_pointer, raw_size in sections:
			if virtual_address <= rva < virtual_address + span:
				delta = rva - virtual_address
				if delta < raw_size:
					return raw_pointer + delta
		return None

	codeview = None
	if number_of_rvas > 6 and data_dirs + 7 * 8 <= len(data):
		debug_rva, debug_size = struct.unpack_from('<II', data, data_dirs + 6 * 8)
		debug_offset = rva_to_offset(debug_rva) if debug_rva else None
		if debug_offset is not None and debug_size >= 28:
			count = debug_size // 28
			for index in range(count):
				entry = debug_offset + index * 28
				if entry + 28 > len(data):
					break
				characteristics, entry_timestamp, major, minor, entry_type, data_size, raw_rva, raw_pointer = \
					struct.unpack_from('<IIHHIIII', data, entry)
				if entry_type != 2 or data_size == 0:
					continue
				pointer = raw_pointer
				if pointer == 0:
					pointer = rva_to_offset(raw_rva)
				if pointer is None or pointer + data_size > len(data):
					continue
				codeview = parse_codeview(data[pointer:pointer + data_size], declared_size=data_size)
				break

	return LocalModuleCandidate(
		name=name or path,
		path=path,
		timestamp=timestamp,
		image_size=image_size,
		checksum=checksum,
		codeview=codeview,
		image_base=image_base,
		artifact_kind='image',
		source=source or 'pe-bytes',
	)


def candidate_from_pe_file(path, name=None):
	"""Read exactly the PE file path supplied by the caller."""
	with open(path, 'rb') as handle:
		data = handle.read()
	return candidate_from_pe_bytes(data, name=name, path=path, source='pe-file')


def candidate_from_pdb_bytes(data, name=None, path=None, source=None):
	"""Read GUID/age from an explicitly supplied PDB 7.0 (MSF) buffer.

	A PDB does not carry the PE image timestamp or SizeOfImage.  Use the
	default strict policy for full module identity, or
	IdentityPolicy.symbols_only() when GUID/age is the intended criterion.
	"""
	data = bytes(data)
	if not data.startswith(b'Microsoft C/C++ MSF 7.00'):
		raise ValueError('not a PDB 7.0 (MSF) file')
	if len(data) < 56:
		raise ValueError('truncated PDB superblock')
	block_size, free_block_map, num_blocks, directory_bytes, unknown, block_map_addr = \
		struct.unpack_from('<IIIIII', data, 32)
	if block_size == 0 or block_size > len(data):
		raise ValueError('invalid PDB block size')
	if directory_bytes == 0:
		raise ValueError('empty PDB stream directory')
	num_directory_blocks = (directory_bytes + block_size - 1) // block_size
	block_map_offset = block_map_addr * block_size
	if block_map_offset + num_directory_blocks * 4 > len(data):
		raise ValueError('truncated PDB block map')
	directory_blocks = struct.unpack_from('<%dI' % num_directory_blocks, data, block_map_offset)
	directory = b''
	for block in directory_blocks:
		start = block * block_size
		end = start + block_size
		if end > len(data):
			raise ValueError('truncated PDB directory block')
		directory += data[start:end]
	directory = directory[:directory_bytes]
	if len(directory) < 4:
		raise ValueError('truncated PDB stream directory')
	num_streams = struct.unpack_from('<I', directory, 0)[0]
	if num_streams < 2:
		raise ValueError('PDB has no PDB info stream')
	size_offset = 4
	if size_offset + num_streams * 4 > len(directory):
		raise ValueError('truncated PDB stream sizes')
	stream_sizes = list(struct.unpack_from('<%dI' % num_streams, directory, size_offset))
	block_count_offset = size_offset + num_streams * 4
	stream_block_counts = []
	cursor = block_count_offset
	for stream_size in stream_sizes:
		count = (stream_size + block_size - 1) // block_size
		if cursor + count * 4 > len(directory):
			raise ValueError('truncated PDB stream block list')
		stream_block_counts.append(struct.unpack_from('<%dI' % count, directory, cursor))
		cursor += count * 4
	if stream_sizes[1] < 28:
		raise ValueError('truncated PDB info stream')
	info = b''
	for block in stream_block_counts[1]:
		start = block * block_size
		end = start + block_size
		if end > len(data):
			raise ValueError('truncated PDB info block')
		info += data[start:end]
	info = info[:stream_sizes[1]]
	version, signature, age = struct.unpack_from('<III', info, 0)
	guid = CodeViewGUID(bytes_le=info[12:28])
	rec = CodeViewRecord()
	rec.record_type = 'RSDS'
	rec.signature = 'RSDS'
	rec.cv_signature = CV_SIGNATURE_RSDS
	rec.guid = guid
	rec.age = age
	rec.pdb_filename = path or name
	return LocalModuleCandidate(
		name=name or path,
		path=path,
		codeview=rec,
		artifact_kind='pdb',
		source=source or 'pdb-bytes',
	)


def candidate_from_pdb_file(path, name=None):
	"""Read exactly the PDB file path supplied by the caller."""
	with open(path, 'rb') as handle:
		data = handle.read()
	return candidate_from_pdb_bytes(data, name=name, path=path, source='pdb-file')


def candidate_from_path(path, name=None):
	"""Load one explicitly supplied local PE or PDB path.

	This is the only convenience path that chooses a loader.  It never
	searches directories, symbol paths, or system module locations.
	"""
	path = os.fspath(path)
	if str(path).lower().endswith('.pdb'):
		return candidate_from_pdb_file(path, name=name)
	return candidate_from_pe_file(path, name=name)
