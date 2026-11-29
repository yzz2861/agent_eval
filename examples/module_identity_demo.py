#!/usr/bin/env python3
"""Short fixtures showing conservative module identity decisions."""

import struct
import os
import sys
import uuid

if __package__ in (None, ''):
	sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from minidump.codeview import parse_codeview
from minidump.module_identity import (
	IdentityPolicy,
	LocalModuleCandidate,
	verify_module_identity,
)
from minidump.streams.ModuleListStream import MinidumpModule


GUID_NEW = uuid.UUID('00112233-4455-6677-8899-aabbccddeeff')
GUID_OLD = uuid.UUID('11112222-3333-4444-5555-666677778888')


def rsds(guid, age, pdb_path):
	return parse_codeview(
		b'RSDS' + uuid.UUID(str(guid)).bytes_le + struct.pack('<I', age)
		+ pdb_path.encode('utf-8') + b'\x00'
	)


def module(name, timestamp, size, checksum, codeview):
	item = MinidumpModule()
	item.name = name
	item.timestamp = timestamp
	item.size = size
	item.checksum = checksum
	item.cv_record = codeview
	item.codeview = codeview
	item.codeview_record = codeview
	return item


def candidate(name, guid, age, timestamp=None, image_size=None, checksum=None, codeview=None):
	return LocalModuleCandidate(
		name=name,
		guid=guid,
		age=age,
		timestamp=timestamp,
		image_size=image_size,
		checksum=checksum,
		codeview=codeview,
	)


def show(title, report):
	print('=' * 78)
	print(title)
	print('=' * 78)
	print(report.format())
	print()


def main():
	new_cv = rsds(GUID_NEW, 7, r'C:\build\new\app.pdb')
	old_cv = rsds(GUID_OLD, 5, r'C:\build\old\app.pdb')
	app = module(r'C:\Program Files\Contoso\app.dll', 0x65000000, 0x12000, 0xABC, new_cv)

	new_build = candidate('app.dll', GUID_NEW, 7, 0x65000000, 0x12000, 0xABC, new_cv)
	old_build = candidate('app.dll', GUID_OLD, 5, 0x64000000, 0x12000, 0xABC, old_cv)
	pdb_only = candidate('app.pdb', GUID_NEW, 7, codeview=new_cv)

	show('Same name, old and new builds; full and PDB-only candidates',
		verify_module_identity(app, [old_build, new_build, pdb_only]))

	print('PDB-only candidate under symbols-only policy:')
	print(verify_module_identity(app, pdb_only, IdentityPolicy.symbols_only()).format())
	print()

	partial_dump = module(r'C:\Program Files\Contoso\app.dll', 0x65000000, 0x12000, 0xABC,
		parse_codeview(b'RSDS' + GUID_NEW.bytes_le))
	show('Truncated dump record: identity cannot be completed',
		verify_module_identity(partial_dump, new_build))

	second_copy = candidate('app-copy.dll', GUID_NEW, 7, 0x65000000, 0x12000, 0xABC, new_cv)
	show('Two complete candidates with the same identity are ambiguous',
		verify_module_identity(app, [new_build, second_copy]))

	no_record = module(r'C:\Program Files\Contoso\app.dll', 0x65000000, 0x12000, 0xABC, None)
	show('A matching name/time/size is not a match without CodeView identity',
		verify_module_identity(no_record, new_build))


if __name__ == '__main__':
	main()
