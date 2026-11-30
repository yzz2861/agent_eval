#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#
import io
from minidump.common_structs import *
from minidump.name_sources import (
	AddressRange,
	DebugRecord,
	MiscRecord,
	ModuleNameClaim,
	ModuleNameCrosswalk,
	ModuleNameRecord,
	ModuleNameSource,
	build_module_name_crosswalk,
	parse_module_name_sources,
	aparse_module_name_sources,
)

class MinidumpModule:
	def __init__(self):
		self.name = None
		self.module_name_rva = None
		self.baseaddress = None
		self.size = None
		self.endaddress = None

		self.versioninfo = None
		self.checksum = None
		self.timestamp = None

		# Independent name evidence.  These are deliberately not folded into
		# self.name: a missing module-stream name must not be replaced by a PDB
		# path or a container supplied title.
		self.debug_description = None
		self.debug_identifier = None
		self.pdb_path = None
		self.pdb_name = None
		self.debug_record = None
		self.cv_record = None
		self.cv_record_data = None
		self.raw_cv_record = None
		self.cv_record_location = None
		self.container_title = None
		self.container_injected_title = None
		self.misc_record = None
		self.misc_record_data = None
		self.raw_misc_record = None
		self.misc_record_title = None
		self.misc_record_location = None

	@property
	def module_stream_name(self):
		"""Name as declared by the module stream (ModuleNameRva)."""
		return self.name

	@module_stream_name.setter
	def module_stream_name(self, value):
		self.name = value

	@property
	def debug_name(self):
		return self.debug_description

	@debug_name.setter
	def debug_name(self, value):
		self.debug_description = value

	@property
	def container_name(self):
		return self.container_title

	@property
	def name_sources(self):
		return {
			'module_stream': self.name,
			'debug_description': self.debug_description,
			'container_title': self.container_title,
		}

	def name_source_claims(self, module_ranges = None):
		from minidump.name_sources import build_module_name_crosswalk
		return build_module_name_crosswalk([self], module_ranges).claims

	def name_claims(self, module_ranges = None):
		return self.name_source_claims(module_ranges)

	def to_name_source_dict(self):
		return {
			'module_stream_name': self.name,
			'debug_description': self.debug_description,
			'pdb_path': self.pdb_path,
			'pdb_name': self.pdb_name,
			'debug_identifier': self.debug_identifier,
			'container_title': self.container_title,
			'container_injected_title': self.container_injected_title,
			'baseaddress': self.baseaddress,
			'size': self.size,
			'endaddress': self.endaddress,
		}

	@staticmethod
	def parse(mod, buff):
		"""
		mod: MINIDUMP_MODULE
		buff: file handle
		"""
		mm = MinidumpModule()
		mm.baseaddress = mod.BaseOfImage
		mm.size = mod.SizeOfImage
		mm.checksum = mod.CheckSum
		mm.timestamp = mod.TimeDateStamp
		mm.module_name_rva = mod.ModuleNameRva
		if mod.ModuleNameRva:
			try:
				mm.name = MINIDUMP_STRING.get_from_rva(mod.ModuleNameRva, buff)
			except Exception:
				mm.name = None
		mm.versioninfo = mod.VersionInfo
		mm.endaddress = mm.baseaddress + mm.size
		parse_module_name_sources(mm, mod, buff)
		return mm

	@staticmethod
	async def aparse(mod, buff):
		"""
		mod: MINIDUMP_MODULE
		buff: file handle
		"""
		mm = MinidumpModule()
		mm.baseaddress = mod.BaseOfImage
		mm.size = mod.SizeOfImage
		mm.checksum = mod.CheckSum
		mm.timestamp = mod.TimeDateStamp
		mm.module_name_rva = mod.ModuleNameRva
		if mod.ModuleNameRva:
			try:
				mm.name = await MINIDUMP_STRING.aget_from_rva(mod.ModuleNameRva, buff)
			except Exception:
				mm.name = None
		mm.versioninfo = mod.VersionInfo
		mm.endaddress = mm.baseaddress + mm.size
		await aparse_module_name_sources(mm, mod, buff)
		return mm

	def inrange(self, memory_loc):
		return self.baseaddress <= memory_loc < self.endaddress

	@staticmethod
	def get_header():
		return [
			'Module name',
			'BaseAddress',
			'Size',
			'Endaddress',
			'Timestamp',
		]

	def to_row(self):
		return [
			str(self.name),
			'0x%08x' % self.baseaddress,
			hex(self.size),
			'0x%08x' % self.endaddress,
			'0x%08x' % self.timestamp,
		]


	def __str__(self):
		return 'Module name: %s BaseAddress: 0x%08x Size: 0x%x Endaddress: 0x%08x' % (self.name, self.baseaddress, self.size, self.endaddress)

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms646997(v=vs.85).aspx
class VS_FIXEDFILEINFO:
	def __init__(self):
		self.dwSignature = None
		self.dwStrucVersion = None
		self.dwFileVersionMS = None
		self.dwFileVersionLS = None
		self.dwProductVersionMS = None
		self.dwProductVersionLS = None
		self.dwFileFlagsMask = None
		self.dwFileFlags = None
		self.dwFileOS = None
		self.dwFileType = None
		self.dwFileSubtype = None
		self.dwFileDateMS = None
		self.dwFileDateLS = None

	def get_size(self):
		return 13*4

	def to_bytes(self):
		t = self.dwSignature.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwStrucVersion.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileVersionMS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileVersionLS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwProductVersionMS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwProductVersionLS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileFlagsMask.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileFlags.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileOS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileType.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileSubtype.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileDateMS.to_bytes(4, byteorder = 'little', signed = False)
		t += self.dwFileDateLS.to_bytes(4, byteorder = 'little', signed = False)
		return t

	@staticmethod
	def from_bytes(data):
		return VS_FIXEDFILEINFO.parse(io.BytesIO(data))

	@staticmethod
	def parse(buff):
		vf = VS_FIXEDFILEINFO()
		vf.dwSignature = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwStrucVersion = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileVersionMS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileVersionLS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwProductVersionMS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwProductVersionLS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileFlagsMask = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileFlags = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileOS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileType = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileSubtype = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileDateMS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		vf.dwFileDateLS = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		return vf

	def __str__(self):
		t = ''
		for k in self.__dict__:
			t += '%s : %s\r\n' % (k, str(self.__dict__[k]))
		return t

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680392(v=vs.85).aspx
class MINIDUMP_MODULE:
	def __init__(self):
		self.BaseOfImage = None
		self.SizeOfImage = None
		self.CheckSum = 0
		self.TimeDateStamp = None
		self.ModuleNameRva = None
		self.VersionInfo = None
		self.CvRecord = None
		self.MiscRecord = None
		self.Reserved0 = 0
		self.Reserved1 = 0

		#for writer
		self.ModuleName = None

	def get_size(self):
		return 8+4+4+4+4+8+8+VS_FIXEDFILEINFO().get_size() + 2 * MINIDUMP_LOCATION_DESCRIPTOR().get_size()

	def to_bytes(self):
		t = self.BaseOfImage.to_bytes(8, byteorder = 'little', signed = False)
		t += self.SizeOfImage.to_bytes(4, byteorder = 'little', signed = False)
		t += self.CheckSum.to_bytes(4, byteorder = 'little', signed = False)
		t += self.TimeDateStamp.to_bytes(4, byteorder = 'little', signed = False)
		t += self.ModuleNameRva.to_bytes(4, byteorder = 'little', signed = False)
		t += self.VersionInfo.to_bytes()
		t += self.CvRecord.to_bytes()
		t += self.MiscRecord.to_bytes()
		t += self.Reserved0.to_bytes(8, byteorder = 'little', signed = False)
		t += self.Reserved1.to_bytes(8, byteorder = 'little', signed = False)
		return t

	@staticmethod
	def parse(buff):
		mm = MINIDUMP_MODULE()
		mm.BaseOfImage = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		mm.SizeOfImage = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mm.CheckSum = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mm.TimeDateStamp = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mm.ModuleNameRva = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		mm.VersionInfo = VS_FIXEDFILEINFO.parse(buff)
		mm.CvRecord = MINIDUMP_LOCATION_DESCRIPTOR.parse(buff)
		mm.MiscRecord = MINIDUMP_LOCATION_DESCRIPTOR.parse(buff)
		mm.Reserved0 = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		mm.Reserved1 = int.from_bytes(buff.read(8), byteorder = 'little', signed = False)
		return mm

	def __str__(self):
		t = ''
		for k in self.__dict__:
			t += '%s : %s\r\n' % (k, str(self.__dict__[k]))
		return t

# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680391(v=vs.85).aspx
class MINIDUMP_MODULE_LIST:
	def __init__(self):
		self.NumberOfModules = None
		self.Modules = []

	def get_size(self):
		return 4 + len(self.Modules) * MINIDUMP_MODULE().get_size()

	def to_bytes(self):
		t = len(self.Modules).to_bytes(4, byteorder = 'little', signed = False)
		for module in self.Modules:
			t += module.to_bytes()
		return t

	@staticmethod
	def parse(buff):
		mml = MINIDUMP_MODULE_LIST()
		mml.NumberOfModules = int.from_bytes(buff.read(4), byteorder = 'little', signed = False)
		for _ in range(mml.NumberOfModules):
			mml.Modules.append(MINIDUMP_MODULE.parse(buff))

		return mml

class MinidumpModuleList:
	def __init__(self):
		self.modules = []

	@staticmethod
	def parse(dir, buff):
		t = MinidumpModuleList()
		buff.seek(dir.Location.Rva)
		chunk = io.BytesIO(buff.read(dir.Location.DataSize))
		mtl = MINIDUMP_MODULE_LIST.parse(chunk)
		for mod in mtl.Modules:
			t.modules.append(MinidumpModule.parse(mod, buff))
		return t

	@staticmethod
	async def aparse(dir, buff):
		t = MinidumpModuleList()
		await buff.seek(dir.Location.Rva)
		chunk_data = await buff.read(dir.Location.DataSize)
		chunk = io.BytesIO(chunk_data)
		mtl = MINIDUMP_MODULE_LIST.parse(chunk)
		for mod in mtl.Modules:
			x = await MinidumpModule.aparse(mod, buff)
			t.modules.append(x)
		return t

	def to_table(self):
		t = []
		t.append(MinidumpModule.get_header())
		for mod in self.modules:
			t.append(mod.to_row())
		return t

	def __str__(self):
		t  = '== ModuleList ==\n' + construct_table(self.to_table())
		return t

	def find_module(self, memory_loc):
		"""Return the first module whose declared range contains memory_loc."""
		for mod in self.modules:
			if mod.baseaddress is not None and mod.endaddress is not None and mod.inrange(memory_loc):
				return mod
		return None

	def modules_in_range(self, start, end = None):
		if end is None:
			end = start + 1
		return [mod for mod in self.modules
			if mod.baseaddress is not None and mod.endaddress is not None
			and mod.baseaddress < end and start < mod.endaddress]

	def find_modules_in_range(self, start, end = None):
		return self.modules_in_range(start, end)

	def find_by_name(self, name, material = None):
		"""Find modules by any independent name source.

		When material is omitted all three sources are searched.  A module is
		returned at most once.
		"""
		needle = str(name).lower()
		result = []
		for mod in self.modules:
			sources = [mod.name, mod.debug_description, mod.container_title]
			if material is not None:
				from minidump.name_sources import normalize_material
				material = normalize_material(material)
				if material == 'module_stream':
					sources = [mod.name]
				elif material == 'debug_description':
					sources = [mod.debug_description]
				elif material == 'container_title':
					sources = [mod.container_title]
			if any(value is not None and str(value).lower() == needle for value in sources):
				result.append(mod)
		return result

	def get_module_by_name(self, name, material = None):
		matches = self.find_by_name(name, material)
		return matches[0] if matches else None

	def name_sources(self, module_ranges = None):
		from minidump.name_sources import build_module_name_crosswalk
		return build_module_name_crosswalk(self, module_ranges)

	def get_name_source_crosswalk(self, module_ranges = None):
		return self.name_sources(module_ranges)

	def get_module_name_crosswalk(self, module_ranges = None):
		return self.name_sources(module_ranges)

	def name_crosswalk(self, module_ranges = None):
		return self.name_sources(module_ranges)

	def module_name_crosswalk(self, module_ranges = None):
		return self.name_sources(module_ranges)

	def to_name_source_table(self, module_ranges = None):
		return self.name_sources(module_ranges).to_table()
