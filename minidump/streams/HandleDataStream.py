#!/usr/bin/env python3
#
# Author:
#  Tamas Jos (@skelsec)
#
import io
import enum
import hashlib
from typing import List, Dict

from minidump.common_structs import *


MINIDUMP_HANDLE_DESCRIPTOR_V1_SIZE = 32
MINIDUMP_HANDLE_DESCRIPTOR_V2_SIZE = 40
MINIDUMP_HANDLE_DATA_STREAM_HEADER_SIZE = 16
MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE = 12
MAX_HANDLE_DESCRIPTORS = 1 << 20


class HandleDescriptorVersion(enum.Enum):
    Unknown = 0
    V1 = 1
    V2 = 2


class ObjectInfoChainStatus(enum.Enum):
    Empty = 0
    Ok = 1
    Cyclic = 2
    Dangling = 3
    Truncated = 4
    BudgetExhausted = 5
    Invalid = 6


class HandleIdentityBasis(enum.Enum):
    Unproven = 0
    Reference = 1
    ConsistentContent = 2


class SameNameStatus(enum.Enum):
    Single = 0
    Shared = 1
    Consistent = 2
    Coincidental = 3
    Unproven = 4


class HandleReadBudget:
    """Read-only accounting for object-information walks.

    The minidump format stores the object-information list as a chain of RVAs.
    A malformed or hostile dump can make that chain cyclic, point at missing
    bytes, or make many handles reference the same node.  Every physical read
    is charged against this budget so analysis can never run away.
    """

    def __init__(self, max_chain_nodes=128, max_total_nodes=262144,
                 max_total_bytes=64 * 1024 * 1024, max_node_bytes=16 * 1024,
                 max_string_bytes=64 * 1024, max_total_reads=524288):
        self.max_chain_nodes = max(1, int(max_chain_nodes))
        self.max_total_nodes = max(1, int(max_total_nodes))
        self.max_total_bytes = max(1, int(max_total_bytes))
        self.max_node_bytes = max(1, int(max_node_bytes))
        self.max_string_bytes = max(1, int(max_string_bytes))
        self.max_total_reads = max(1, int(max_total_reads))
        self.reset()

    def reset(self):
        self.nodes_read = 0
        self.read_attempts = 0
        self.bytes_read = 0
        self.duplicate_references = 0
        self.missing_links = 0
        self.cycles = 0
        self.truncated_nodes = 0
        self.budget_exhausted = 0
        self.strings_read = 0
        self.string_bytes_read = 0
        self.truncated_strings = 0

    def can_read_node(self, chain_length):
        return (chain_length < self.max_chain_nodes
                and self.nodes_read < self.max_total_nodes
                and self.read_attempts < self.max_total_reads
                and self.bytes_read < self.max_total_bytes)

    def snapshot(self):
        return {
            'nodes_read': self.nodes_read,
            'read_attempts': self.read_attempts,
            'bytes_read': self.bytes_read,
            'duplicate_references': self.duplicate_references,
            'missing_links': self.missing_links,
            'cycles': self.cycles,
            'truncated_nodes': self.truncated_nodes,
            'budget_exhausted': self.budget_exhausted,
            'strings_read': self.strings_read,
            'string_bytes_read': self.string_bytes_read,
            'truncated_strings': self.truncated_strings,
            'max_chain_nodes': self.max_chain_nodes,
            'max_total_nodes': self.max_total_nodes,
            'max_total_bytes': self.max_total_bytes,
            'max_node_bytes': self.max_node_bytes,
            'max_string_bytes': self.max_string_bytes,
            'max_total_reads': self.max_total_reads,
        }


class HandleEntry:
    """The raw handle descriptor record, before any RVA is dereferenced.

    Names are intentionally *not* stored here.  Keeping the raw entry separate
    from the resolved descriptor makes it explicit which values came from the
    dump and which were read through an RVA.
    """

    def __init__(self):
        self.Handle = None
        self.TypeNameRva = None
        self.ObjectNameRva = None
        self.Attributes = None
        self.GrantedAccess = None
        self.HandleCount = None
        self.PointerCount = None
        self.ObjectInfoRva = 0
        self.Reserved0 = 0
        self.descriptor_version = HandleDescriptorVersion.Unknown
        self.descriptor_size = None

    @staticmethod
    def from_raw(raw, version, descriptor_size=None):
        entry = HandleEntry()
        entry.Handle = raw.Handle
        entry.TypeNameRva = raw.TypeNameRva
        entry.ObjectNameRva = raw.ObjectNameRva
        entry.Attributes = raw.Attributes
        entry.GrantedAccess = raw.GrantedAccess
        entry.HandleCount = raw.HandleCount
        entry.PointerCount = raw.PointerCount
        if version == HandleDescriptorVersion.V2:
            entry.ObjectInfoRva = int(getattr(raw, 'ObjectInfoRva', 0) or 0)
            entry.Reserved0 = int(getattr(raw, 'Reserved0', 0) or 0)
        else:
            entry.ObjectInfoRva = 0
            entry.Reserved0 = 0
        entry.descriptor_version = version
        entry.descriptor_size = descriptor_size
        return entry

    def to_dict(self):
        return {
            'Handle': self.Handle,
            'TypeNameRva': self.TypeNameRva,
            'ObjectNameRva': self.ObjectNameRva,
            'Attributes': self.Attributes,
            'GrantedAccess': self.GrantedAccess,
            'HandleCount': self.HandleCount,
            'PointerCount': self.PointerCount,
            'ObjectInfoRva': self.ObjectInfoRva,
            'Reserved0': self.Reserved0,
            'descriptor_version': self.descriptor_version.name,
            'descriptor_size': self.descriptor_size,
        }


# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680372(v=vs.85).aspx
class MINIDUMP_HANDLE_DATA_STREAM:
    def __init__(self):
        self.SizeOfHeader: int = None
        self.SizeOfDescriptor: int = None
        self.NumberOfDescriptors: int = None
        self.Reserved: int = None

    @staticmethod
    def parse(buff):
        mhds = MINIDUMP_HANDLE_DATA_STREAM()
        mhds.SizeOfHeader = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhds.SizeOfDescriptor = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhds.NumberOfDescriptors = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhds.Reserved = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        return mhds

    def __str__(self):
        return ('SizeOfHeader %s SizeOfDescriptor %s NumberOfDescriptors %s Reserved %s'
                % (self.SizeOfHeader, self.SizeOfDescriptor, self.NumberOfDescriptors, self.Reserved))


# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680374(v=vs.85).aspx
class MINIDUMP_HANDLE_DESCRIPTOR:
    size = MINIDUMP_HANDLE_DESCRIPTOR_V1_SIZE

    def __init__(self):
        self.Handle: int = None
        self.TypeNameRva: int = None
        self.ObjectNameRva: int = None
        self.Attributes: int = None
        self.GrantedAccess: int = None
        self.HandleCount: int = None
        self.PointerCount: int = None

    @staticmethod
    def parse(buff):
        mhd = MINIDUMP_HANDLE_DESCRIPTOR()
        mhd.Handle = int.from_bytes(buff.read(8), byteorder='little', signed=False)
        mhd.TypeNameRva = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.ObjectNameRva = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.Attributes = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.GrantedAccess = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.HandleCount = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.PointerCount = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        return mhd


# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680373(v=vs.85).aspx
class MINIDUMP_HANDLE_DESCRIPTOR_2:
    size = MINIDUMP_HANDLE_DESCRIPTOR_V2_SIZE

    def __init__(self):
        self.Handle: int = None
        self.TypeNameRva: int = None
        self.ObjectNameRva: int = None
        self.Attributes: int = None
        self.GrantedAccess: int = None
        self.HandleCount: int = None
        self.PointerCount: int = None
        self.ObjectInfoRva: int = None
        self.Reserved0: int = None

    @staticmethod
    def parse(buff):
        mhd = MINIDUMP_HANDLE_DESCRIPTOR_2()
        mhd.Handle = int.from_bytes(buff.read(8), byteorder='little', signed=False)
        mhd.TypeNameRva = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.ObjectNameRva = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.Attributes = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.GrantedAccess = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.HandleCount = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.PointerCount = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.ObjectInfoRva = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhd.Reserved0 = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        return mhd


# https://msdn.microsoft.com/en-us/library/windows/desktop/ms680376(v=vs.85).aspx
class MINIDUMP_HANDLE_OBJECT_INFORMATION_TYPE(enum.Enum):
    MiniHandleObjectInformationNone = 0
    MiniThreadInformation1 = 1
    MiniMutantInformation1 = 2
    MiniMutantInformation2 = 3
    MiniProcessInformation1 = 4
    MiniProcessInformation2 = 5


class MINIDUMP_HANDLE_OBJECT_INFORMATION:
    def __init__(self):
        self.NextInfoRva: int = None
        self.InfoType: int = None
        self.SizeOfInfo: int = None
        self.info_bytes: bytes = None

    @staticmethod
    def parse(buff):
        mhoi = MINIDUMP_HANDLE_OBJECT_INFORMATION()
        mhoi.NextInfoRva = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhoi.InfoType = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhoi.SizeOfInfo = int.from_bytes(buff.read(4), byteorder='little', signed=False)
        mhoi.info_bytes = buff.read(mhoi.SizeOfInfo)
        return mhoi

    @staticmethod
    async def aparse(buff):
        mhoi = MINIDUMP_HANDLE_OBJECT_INFORMATION()
        t = await buff.read(4)
        mhoi.NextInfoRva = int.from_bytes(t, byteorder='little', signed=False)
        t = await buff.read(4)
        mhoi.InfoType = int.from_bytes(t, byteorder='little', signed=False)
        t = await buff.read(4)
        mhoi.SizeOfInfo = int.from_bytes(t, byteorder='little', signed=False)
        mhoi.info_bytes = await buff.read(mhoi.SizeOfInfo)
        return mhoi


class ObjectInfoNode:
    """One read-only object-information record (a single chain link)."""

    def __init__(self, rva, next_rva, info_type, size_of_info, info_bytes, truncated=False):
        self.rva = rva
        self.next_rva = next_rva or 0
        self.info_type = info_type
        self.size_of_info = size_of_info
        self.info_bytes = info_bytes or b''
        self.truncated = truncated

    def to_dict(self):
        return {
            'rva': self.rva,
            'next_rva': self.next_rva,
            'info_type': self.info_type,
            'size_of_info': self.size_of_info,
            'read_size': len(self.info_bytes),
            'truncated': self.truncated,
            'info_bytes': self.info_bytes.hex(),
        }

    def __str__(self):
        return ('rva=0x%08x next=0x%08x type=%s size=%s%s'
                % (self.rva or 0, self.next_rva or 0, self.info_type,
                   self.size_of_info, ' TRUNCATED' if self.truncated else ''))


class _ChainFailure:
    """Negative cache entry so a dangling link is charged at most once."""

    def __init__(self, status, rva):
        self.status = status
        self.rva = rva


class ObjectInfoChain:
    """The object-information chain referenced by one handle descriptor."""

    def __init__(self, start_rva=None):
        self.start_rva = start_rva or 0
        self.nodes: List[ObjectInfoNode] = []
        self.status = ObjectInfoChainStatus.Empty
        self.failure_rva = None
        self.fingerprint = None

    def finalize(self):
        if self.nodes:
            digest = hashlib.sha256()
            for node in self.nodes:
                digest.update(int(node.info_type or 0).to_bytes(4, 'little', signed=False))
                digest.update(len(node.info_bytes).to_bytes(4, 'little', signed=False))
                digest.update(node.info_bytes)
            self.fingerprint = digest.hexdigest()
            if self.status == ObjectInfoChainStatus.Empty:
                self.status = ObjectInfoChainStatus.Ok
        elif self.status == ObjectInfoChainStatus.Empty and self.start_rva:
            self.status = ObjectInfoChainStatus.Invalid
        return self

    @property
    def complete(self):
        return self.status == ObjectInfoChainStatus.Ok

    def to_dict(self):
        return {
            'start_rva': self.start_rva,
            'status': self.status.name,
            'failure_rva': self.failure_rva,
            'fingerprint': self.fingerprint,
            'nodes': [node.to_dict() for node in self.nodes],
        }

    def __str__(self):
        return ('start=0x%08x status=%s nodes=%d fingerprint=%s'
                % (self.start_rva or 0, self.status.name, len(self.nodes),
                   (self.fingerprint or '-')[:16]))


class MinidumpHandleObjectInformation:
    def __init__(self):
        self.NextInfo = None
        self.InfoType: int = None
        self.SizeOfInfo: int = None
        self.info_bytes: bytes = None
        self.rva = None

    @staticmethod
    def parse(mhoi):
        t = MinidumpHandleObjectInformation()
        t.InfoType = mhoi.InfoType
        t.SizeOfInfo = mhoi.SizeOfInfo
        t.info_bytes = mhoi.info_bytes
        return t

    @staticmethod
    def from_node(node):
        t = MinidumpHandleObjectInformation()
        t.NextInfo = node.next_rva
        t.InfoType = node.info_type
        t.SizeOfInfo = node.size_of_info
        t.info_bytes = node.info_bytes
        t.rva = node.rva
        return t

    def __str__(self):
        return self.info_bytes.hex()


def _get_buffer_size(buff):
    try:
        pos = buff.tell()
    except Exception:
        return None
    try:
        buff.seek(0, 2)
        size = buff.tell()
    except Exception:
        size = None
    finally:
        try:
            buff.seek(pos, 0)
        except Exception:
            pass
    return size


def _read_at(buff, rva, size):
    if rva is None or size is None or rva < 0 or size < 0:
        return None
    try:
        pos = buff.tell()
    except Exception:
        return None
    try:
        buff.seek(rva, 0)
        return buff.read(size)
    except Exception:
        return None
    finally:
        try:
            buff.seek(pos, 0)
        except Exception:
            pass


def _safe_read_minidump_string(rva, buff, file_size, budget):
    if not rva:
        return None
    header = _read_at(buff, rva, 4)
    if header is None or len(header) < 4:
        budget.truncated_strings += 1
        return '<STRING_UNREADABLE>'
    declared = int.from_bytes(header, byteorder='little', signed=False)
    limit = min(declared, budget.max_string_bytes)
    if file_size is not None:
        limit = min(limit, max(0, file_size - (rva + 4)))
    data = _read_at(buff, rva + 4, limit)
    if data is None:
        budget.truncated_strings += 1
        return '<STRING_UNREADABLE>'
    budget.strings_read += 1
    budget.string_bytes_read += len(data)
    if len(data) < declared:
        budget.truncated_strings += 1
    try:
        return data.decode('utf-16-le', errors='replace')
    except Exception:
        return '<STRING_DECODE_FAILED>'


def _read_object_info_node(rva, buff, budget, file_size):
    budget.read_attempts += 1
    if budget.bytes_read + MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE > budget.max_total_bytes:
        return None, ObjectInfoChainStatus.BudgetExhausted, rva
    header = _read_at(buff, rva, MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE)
    if header is None or len(header) < MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE:
        return None, ObjectInfoChainStatus.Dangling, rva

    next_rva = int.from_bytes(header[0:4], byteorder='little', signed=False)
    info_type = int.from_bytes(header[4:8], byteorder='little', signed=False)
    size_of_info = int.from_bytes(header[8:12], byteorder='little', signed=False)

    allowed = min(size_of_info, budget.max_node_bytes)
    truncated = allowed < size_of_info
    remaining_budget = budget.max_total_bytes - budget.bytes_read - MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE
    if allowed > remaining_budget:
        allowed = max(0, remaining_budget)
        truncated = True
    if file_size is not None:
        remaining_file = file_size - (rva + MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE)
        if remaining_file <= 0 and size_of_info > 0:
            return None, ObjectInfoChainStatus.Dangling, rva
        if allowed > remaining_file:
            allowed = max(0, remaining_file)
            truncated = True

    info_bytes = b''
    if allowed > 0:
        info_bytes = _read_at(buff, rva + MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE, allowed) or b''
        if len(info_bytes) < allowed:
            truncated = True
    if truncated:
        budget.truncated_nodes += 1

    budget.nodes_read += 1
    budget.bytes_read += MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE + len(info_bytes)
    node = ObjectInfoNode(rva, next_rva, info_type, size_of_info, info_bytes, truncated=truncated)
    return node, ObjectInfoChainStatus.Ok, None


def resolve_object_info_chain(start_rva, buff, cache, budget, file_size=None):
    chain = ObjectInfoChain(start_rva)
    if not start_rva:
        chain.status = ObjectInfoChainStatus.Empty
        return chain

    visited = set()
    rva = start_rva
    chain.status = ObjectInfoChainStatus.Ok
    while rva:
        if rva in visited:
            chain.status = ObjectInfoChainStatus.Cyclic
            chain.failure_rva = rva
            budget.cycles += 1
            break
        if len(chain.nodes) >= budget.max_chain_nodes:
            chain.status = ObjectInfoChainStatus.BudgetExhausted
            chain.failure_rva = rva
            budget.budget_exhausted += 1
            break
        visited.add(rva)

        node = cache.get(rva)
        if node is not None:
            budget.duplicate_references += 1
            if isinstance(node, _ChainFailure):
                chain.status = node.status
                chain.failure_rva = rva
                break
        else:
            if not budget.can_read_node(len(chain.nodes)):
                chain.status = ObjectInfoChainStatus.BudgetExhausted
                chain.failure_rva = rva
                budget.budget_exhausted += 1
                break
            node, status, failure_rva = _read_object_info_node(rva, buff, budget, file_size)
            if node is None:
                cache[rva] = _ChainFailure(status, failure_rva)
                chain.status = status
                chain.failure_rva = failure_rva
                if status == ObjectInfoChainStatus.Dangling:
                    budget.missing_links += 1
                elif status == ObjectInfoChainStatus.BudgetExhausted:
                    budget.budget_exhausted += 1
                break
            cache[rva] = node

        chain.nodes.append(node)
        if node.truncated and chain.status == ObjectInfoChainStatus.Ok:
            chain.status = ObjectInfoChainStatus.Truncated
        rva = node.next_rva

    return chain.finalize()


class MinidumpHandleDescriptor:
    def __init__(self):
        self.Handle: int = None
        self.TypeName: str = None
        self.ObjectName: str = None
        self.Attributes: int = None
        self.GrantedAccess: int = None
        self.HandleCount: int = None
        self.PointerCount: int = None
        self.ObjectInfoRva: int = 0
        self.ObjectInfos: List[MinidumpHandleObjectInformation] = []
        self.entry: HandleEntry = None
        self.version = HandleDescriptorVersion.Unknown
        self.descriptor_size = None
        self.object_info_chain: ObjectInfoChain = None

    @staticmethod
    def _coerce_version(raw, version):
        if version is None:
            if isinstance(raw, MINIDUMP_HANDLE_DESCRIPTOR_2):
                return HandleDescriptorVersion.V2
            return HandleDescriptorVersion.V1
        return version

    @staticmethod
    def parse(raw, buff, version=None, file_size=None, budget=None, cache=None, descriptor_size=None):
        mhd = MinidumpHandleDescriptor()
        version = MinidumpHandleDescriptor._coerce_version(raw, version)
        mhd.version = version
        mhd.descriptor_size = descriptor_size
        mhd.entry = HandleEntry.from_raw(raw, version, descriptor_size=descriptor_size)
        mhd.Handle = raw.Handle
        if budget is None:
            budget = HandleReadBudget()
        mhd.TypeName = _safe_read_minidump_string(raw.TypeNameRva, buff, file_size, budget)
        mhd.ObjectName = _safe_read_minidump_string(raw.ObjectNameRva, buff, file_size, budget)
        mhd.Attributes = raw.Attributes
        mhd.GrantedAccess = raw.GrantedAccess
        mhd.HandleCount = raw.HandleCount
        mhd.PointerCount = raw.PointerCount
        mhd.ObjectInfoRva = int(getattr(raw, 'ObjectInfoRva', 0) or 0)
        if version != HandleDescriptorVersion.V2:
            mhd.ObjectInfoRva = 0
        mhd.object_info_chain = ObjectInfoChain(mhd.ObjectInfoRva)
        if version == HandleDescriptorVersion.V2 and mhd.ObjectInfoRva:
            if cache is None:
                cache = {}
            mhd.object_info_chain = resolve_object_info_chain(
                mhd.ObjectInfoRva, buff, cache, budget, file_size)
            mhd.ObjectInfos = [MinidumpHandleObjectInformation.from_node(node)
                               for node in mhd.object_info_chain.nodes]
        return mhd

    @staticmethod
    def walk_objectinfo(mhd, start, buff, budget=None, cache=None, file_size=None):
        if budget is None:
            budget = HandleReadBudget()
        if cache is None:
            cache = {}
        if file_size is None:
            file_size = _get_buffer_size(buff)
        mhd.ObjectInfoRva = start
        mhd.object_info_chain = resolve_object_info_chain(start, buff, cache, budget, file_size)
        mhd.ObjectInfos = [MinidumpHandleObjectInformation.from_node(node)
                           for node in mhd.object_info_chain.nodes]
        return mhd.object_info_chain

    @staticmethod
    async def aparse(raw, buff, version=None, file_size=None, budget=None, cache=None, descriptor_size=None):
        mhd = MinidumpHandleDescriptor()
        version = MinidumpHandleDescriptor._coerce_version(raw, version)
        mhd.version = version
        mhd.descriptor_size = descriptor_size
        mhd.entry = HandleEntry.from_raw(raw, version, descriptor_size=descriptor_size)
        mhd.Handle = raw.Handle
        if budget is None:
            budget = HandleReadBudget()
        mhd.TypeName = await _asafe_read_minidump_string(raw.TypeNameRva, buff, file_size, budget)
        mhd.ObjectName = await _asafe_read_minidump_string(raw.ObjectNameRva, buff, file_size, budget)
        mhd.Attributes = raw.Attributes
        mhd.GrantedAccess = raw.GrantedAccess
        mhd.HandleCount = raw.HandleCount
        mhd.PointerCount = raw.PointerCount
        mhd.ObjectInfoRva = int(getattr(raw, 'ObjectInfoRva', 0) or 0)
        if version != HandleDescriptorVersion.V2:
            mhd.ObjectInfoRva = 0
        mhd.object_info_chain = ObjectInfoChain(mhd.ObjectInfoRva)
        if version == HandleDescriptorVersion.V2 and mhd.ObjectInfoRva:
            if cache is None:
                cache = {}
            mhd.object_info_chain = await aresolve_object_info_chain(
                mhd.ObjectInfoRva, buff, cache, budget, file_size)
            mhd.ObjectInfos = [MinidumpHandleObjectInformation.from_node(node)
                               for node in mhd.object_info_chain.nodes]
        return mhd

    @staticmethod
    async def awalk_objectinfo(mhd, start, buff, budget=None, cache=None, file_size=None):
        if budget is None:
            budget = HandleReadBudget()
        if cache is None:
            cache = {}
        if file_size is None:
            file_size = await _aget_buffer_size(buff)
        mhd.ObjectInfoRva = start
        mhd.object_info_chain = await aresolve_object_info_chain(start, buff, cache, budget, file_size)
        mhd.ObjectInfos = [MinidumpHandleObjectInformation.from_node(node)
                           for node in mhd.object_info_chain.nodes]
        return mhd.object_info_chain

    def __str__(self):
        t = '== MinidumpHandleDescriptor == \n'
        t += 'Handle 0x%08x ' % (self.Handle or 0)
        t += 'DescriptorVersion %s ' % self.version.name
        t += 'TypeName %s ' % self.TypeName
        t += 'ObjectName %s ' % self.ObjectName
        t += 'Attributes %s ' % self.Attributes
        t += 'GrantedAccess %s ' % self.GrantedAccess
        t += 'HandleCount %s ' % self.HandleCount
        t += 'PointerCount %s ' % self.PointerCount
        if self.version == HandleDescriptorVersion.V2:
            t += 'ObjectInfoRva 0x%08x ' % (self.ObjectInfoRva or 0)
            if self.object_info_chain is not None:
                t += 'ObjectInfoChain %s ' % self.object_info_chain.status.name
        for oi in self.ObjectInfos:
            t += str(oi)
        return t

    def to_dict(self):
        return {
            'handle': self.Handle,
            'type_name': self.TypeName,
            'object_name': self.ObjectName,
            'attributes': self.Attributes,
            'granted_access': self.GrantedAccess,
            'handle_count': self.HandleCount,
            'pointer_count': self.PointerCount,
            'object_info_rva': self.ObjectInfoRva or 0,
            'descriptor_version': self.version.name,
            'descriptor_size': self.descriptor_size,
            'entry': self.entry.to_dict() if self.entry else None,
            'object_info_chain': self.object_info_chain.to_dict() if self.object_info_chain else None,
        }


class HandleIdentity:
    """Resolved, read-only view of one handle entry's object identity."""

    def __init__(self, descriptor, index, basis, unproven_reason=None):
        self.descriptor = descriptor
        self.index = index
        self.handle = descriptor.Handle
        self.name = descriptor.ObjectName
        self.type_name = descriptor.TypeName
        self.descriptor_version = descriptor.version
        self.source_rva = descriptor.ObjectInfoRva or None
        self.chain = descriptor.object_info_chain
        self.basis = basis
        self.unproven_reason = unproven_reason
        self.group = None
        self.group_id = None

    @property
    def chain_status(self):
        return self.chain.status if self.chain is not None else ObjectInfoChainStatus.Empty

    @property
    def fingerprint(self):
        return self.chain.fingerprint if self.chain is not None else None

    @property
    def relationship(self):
        if self.group is None:
            return 'unproven'
        if self.group.basis == HandleIdentityBasis.Reference:
            return 'shared_reference' if len(self.group.identities) > 1 else 'reference'
        if self.group.basis == HandleIdentityBasis.ConsistentContent:
            return 'consistent_content'
        return 'unproven'

    @property
    def object_proven(self):
        return (self.group is not None
                and self.group.basis == HandleIdentityBasis.Reference
                and self.chain_status == ObjectInfoChainStatus.Ok
                and bool(self.chain and self.chain.nodes))

    def to_dict(self):
        return {
            'handle': self.handle,
            'name': self.name,
            'type_name': self.type_name,
            'descriptor_version': self.descriptor_version.name,
            'source_rva': self.source_rva,
            'chain_status': self.chain_status.name,
            'fingerprint': self.fingerprint,
            'basis': self.basis.name,
            'relationship': self.relationship,
            'group_id': self.group_id,
            'unproven_reason': self.unproven_reason,
        }


class HandleObjectGroup:
    def __init__(self, basis):
        self.group_id = None
        self.basis = basis
        self.source_rvas = []
        self.fingerprint = None
        self.identities: List[HandleIdentity] = []

    @property
    def handles(self):
        return [identity.handle for identity in self.identities]

    @property
    def names(self):
        return sorted({identity.name for identity in self.identities if identity.name is not None})

    @property
    def type_names(self):
        return sorted({identity.type_name for identity in self.identities if identity.type_name is not None})

    @property
    def is_shared(self):
        return len(self.identities) > 1

    @property
    def chain_status(self):
        return _worst_chain_status([identity.chain_status for identity in self.identities])

    @property
    def object_proven(self):
        return (self.basis == HandleIdentityBasis.Reference
                and self.chain_status == ObjectInfoChainStatus.Ok
                and any(identity.chain and identity.chain.nodes for identity in self.identities))

    def to_dict(self):
        return {
            'group_id': self.group_id,
            'basis': self.basis.name,
            'source_rvas': list(self.source_rvas),
            'fingerprint': self.fingerprint,
            'handles': self.handles,
            'names': self.names,
            'type_names': self.type_names,
            'chain_status': self.chain_status.name,
            'object_proven': self.object_proven,
            'is_shared': self.is_shared,
        }


class SameNameSummary:
    def __init__(self, name):
        self.name = name
        self.identities: List[HandleIdentity] = []
        self.groups: List[HandleObjectGroup] = []
        self.status = SameNameStatus.Single

    @property
    def handles(self):
        return [identity.handle for identity in self.identities]

    @property
    def group_ids(self):
        return [group.group_id for group in self.groups]

    def to_dict(self):
        return {
            'name': self.name,
            'status': self.status.name,
            'handles': self.handles,
            'group_ids': self.group_ids,
        }


class HandleIdentityReport:
    """Read-only identity/grouping report for a handle data stream."""

    def __init__(self, stream):
        self.stream = stream
        self.identities: List[HandleIdentity] = []
        self.groups: List[HandleObjectGroup] = []
        self.same_name: List[SameNameSummary] = []
        self.stats = {}

    @property
    def unproven(self):
        return [identity for identity in self.identities
                if identity.group is None or identity.group.basis == HandleIdentityBasis.Unproven]

    @property
    def shared_groups(self):
        return [group for group in self.groups
                if group.basis == HandleIdentityBasis.Reference and group.is_shared]

    @property
    def coincidental_names(self):
        return [summary for summary in self.same_name
                if summary.status == SameNameStatus.Coincidental]

    @property
    def incomplete_chains(self):
        return [identity for identity in self.identities
                if identity.chain_status not in (ObjectInfoChainStatus.Empty, ObjectInfoChainStatus.Ok)]

    def to_dict(self):
        return {
            'stats': self.stats,
            'identities': [identity.to_dict() for identity in self.identities],
            'groups': [group.to_dict() for group in self.groups],
            'same_name': [summary.to_dict() for summary in self.same_name],
            'unproven': [identity.to_dict() for identity in self.unproven],
        }

    def __str__(self):
        stats = self.stats or {}
        versions = stats.get('descriptor_versions', {})
        evidence = stats.get('read_evidence', {})
        t = '== Handle Object Identity ==\n'
        t += 'Descriptor versions: V1=%d V2=%d Unknown=%d\n' % (
            versions.get('V1', 0), versions.get('V2', 0), versions.get('Unknown', 0))
        t += ('Object-info reads: attempts=%d nodes=%d bytes=%d duplicate_references=%d '
              'missing_links=%d cycles=%d truncated_nodes=%d budget_exhausted=%d\n') % (
            evidence.get('read_attempts', 0), evidence.get('nodes_read', 0), evidence.get('bytes_read', 0),
            evidence.get('duplicate_references', 0), evidence.get('missing_links', 0),
            evidence.get('cycles', 0), evidence.get('truncated_nodes', 0),
            evidence.get('budget_exhausted', 0))

        t += 'Handle entries:\n'
        if not self.identities:
            t += '  (none)\n'
        for identity in self.identities:
            t += ('  [%d] handle=0x%08x %s name=%r type=%r source=%s chain=%s '
                  'relationship=%s group=%s') % (
                identity.index, identity.handle or 0, identity.descriptor_version.name,
                identity.name, identity.type_name,
                ('0x%08x' % identity.source_rva) if identity.source_rva else '-',
                identity.chain_status.name, identity.relationship, identity.group_id)
            if identity.unproven_reason:
                t += ' reason=%s' % identity.unproven_reason
            t += '\n'

        t += 'Object groups:\n'
        if not self.groups:
            t += '  (none)\n'
        for group in self.groups:
            source_text = ','.join('0x%08x' % rva for rva in group.source_rvas) or '-'
            t += ('  G%s basis=%s source=%s names=%s handles=%s chain=%s multi=%s\n') % (
                group.group_id, group.basis.name, source_text, group.names,
                [hex(handle or 0) for handle in group.handles],
                group.chain_status.name, group.is_shared)

        t += ('Same-name analysis (Shared=same reference source, Coincidental=distinct sources, '
              'Consistent=merged identical chain content, Unproven=no usable source):\n')
        if not self.same_name:
            t += '  (none)\n'
        for summary in self.same_name:
            t += ('  name=%r handles=%s groups=%s -> %s\n') % (
                summary.name, [hex(handle or 0) for handle in summary.handles],
                summary.group_ids, summary.status.name)

        t += 'Unproven kernel-object identity:\n'
        if not self.unproven:
            t += '  (none)\n'
        for identity in self.unproven:
            t += ('  handle=0x%08x name=%r version=%s reason=%s\n') % (
                identity.handle or 0, identity.name, identity.descriptor_version.name,
                identity.unproven_reason)

        t += 'Incomplete object-info chains:\n'
        if not self.incomplete_chains:
            t += '  (none)\n'
        for identity in self.incomplete_chains:
            chain = identity.chain
            t += ('  handle=0x%08x name=%r chain=%s failure=%s\n') % (
                identity.handle or 0, identity.name, identity.chain_status.name,
                ('0x%08x' % chain.failure_rva) if chain and chain.failure_rva else '-')
        return t


def _worst_chain_status(statuses):
    rank = {
        ObjectInfoChainStatus.Empty: 0,
        ObjectInfoChainStatus.Ok: 1,
        ObjectInfoChainStatus.Truncated: 2,
        ObjectInfoChainStatus.Invalid: 3,
        ObjectInfoChainStatus.Dangling: 4,
        ObjectInfoChainStatus.Cyclic: 5,
        ObjectInfoChainStatus.BudgetExhausted: 6,
    }
    worst = ObjectInfoChainStatus.Empty
    for status in statuses:
        if rank.get(status, 0) > rank.get(worst, 0):
            worst = status
    return worst


def _group_name_signature(group):
    pairs = {(identity.type_name, identity.name) for identity in group.identities}
    if len(pairs) == 1:
        return next(iter(pairs))
    return None


def _unproven_reason(descriptor):
    if descriptor.version == HandleDescriptorVersion.Unknown:
        return 'descriptor_version_unknown'
    if descriptor.version == HandleDescriptorVersion.V1:
        return 'descriptor_v1_has_no_object_info'
    if not descriptor.ObjectInfoRva:
        return 'object_info_rva_absent'
    chain = descriptor.object_info_chain
    if chain is None or chain.status == ObjectInfoChainStatus.Empty:
        return 'object_info_rva_absent'
    if chain.status == ObjectInfoChainStatus.BudgetExhausted:
        return 'object_info_read_budget_exhausted'
    if chain.status == ObjectInfoChainStatus.Dangling:
        return 'object_info_link_unreadable'
    if chain.status == ObjectInfoChainStatus.Cyclic:
        return 'object_info_link_cycle'
    if chain.status == ObjectInfoChainStatus.Truncated:
        return 'object_info_truncated'
    return 'object_info_unreadable'


def build_handle_identity_report(stream, merge_consistent=True):
    report = HandleIdentityReport(stream)
    budget = stream.budget if stream.budget is not None else HandleReadBudget()

    identities = []
    for index, descriptor in enumerate(stream.handles):
        chain = descriptor.object_info_chain
        if descriptor.version == HandleDescriptorVersion.V2 and descriptor.ObjectInfoRva and chain and chain.nodes:
            basis = HandleIdentityBasis.Reference
            reason = None
        else:
            basis = HandleIdentityBasis.Unproven
            reason = _unproven_reason(descriptor)
        identities.append(HandleIdentity(descriptor, index, basis, reason))

    groups = []
    by_source: Dict[int, List[HandleIdentity]] = {}
    for identity in identities:
        if identity.basis == HandleIdentityBasis.Reference:
            by_source.setdefault(identity.source_rva, []).append(identity)

    for source_rva, members in by_source.items():
        group = HandleObjectGroup(HandleIdentityBasis.Reference)
        group.source_rvas = [source_rva]
        group.fingerprint = members[0].fingerprint
        group.identities = list(members)
        groups.append(group)

    if merge_consistent and len(groups) > 1:
        buckets = {}
        for group in groups:
            signature = _group_name_signature(group)
            if group.fingerprint is None or signature is None:
                buckets[(None, id(group))] = [group]
            else:
                buckets.setdefault((group.fingerprint, signature), []).append(group)
        merged = []
        for key, grouped in buckets.items():
            if len(grouped) > 1:
                group = HandleObjectGroup(HandleIdentityBasis.ConsistentContent)
                group.fingerprint = grouped[0].fingerprint
                group.source_rvas = sorted({rva for item in grouped for rva in item.source_rvas})
                group.identities = [identity for item in grouped for identity in item.identities]
                merged.append(group)
            else:
                merged.extend(grouped)
        groups = merged

    for identity in identities:
        if identity.basis != HandleIdentityBasis.Reference:
            group = HandleObjectGroup(HandleIdentityBasis.Unproven)
            group.source_rvas = [identity.source_rva] if identity.source_rva else []
            group.fingerprint = identity.fingerprint
            group.identities = [identity]
            groups.append(group)

    for group_id, group in enumerate(groups, 1):
        group.group_id = group_id
        for identity in group.identities:
            identity.group = group
            identity.group_id = group_id

    by_name = {}
    for identity in identities:
        by_name.setdefault(identity.name, []).append(identity)
    for name, members in by_name.items():
        summary = SameNameSummary(name)
        summary.identities = list(members)
        seen = set()
        for identity in members:
            if identity.group is not None and identity.group.group_id not in seen:
                seen.add(identity.group.group_id)
                summary.groups.append(identity.group)
        summary.status = _same_name_status(summary)
        report.same_name.append(summary)

    report.identities = identities
    report.groups = groups
    report.stats = {
        'descriptor_versions': _descriptor_version_counts(stream),
        'read_evidence': budget.snapshot(),
        'declared_descriptors': stream.descriptor_count_declared,
        'parsed_descriptors': len(stream.handles),
        'truncated_descriptors': stream.truncated_descriptors,
        'parse_status': stream.parse_status,
    }
    return report


def _descriptor_version_counts(stream):
    counts = {'V1': 0, 'V2': 0, 'Unknown': 0}
    for descriptor in stream.handles:
        counts[descriptor.version.name] = counts.get(descriptor.version.name, 0) + 1
    return counts


def _same_name_status(summary):
    if len(summary.identities) == 1:
        return SameNameStatus.Single
    groups = summary.groups
    if any(group.basis == HandleIdentityBasis.Unproven for group in groups):
        return SameNameStatus.Unproven
    if len(groups) == 1:
        group = groups[0]
        if group.basis == HandleIdentityBasis.Reference and group.is_shared:
            return SameNameStatus.Shared
        if group.basis == HandleIdentityBasis.ConsistentContent:
            return SameNameStatus.Consistent
        return SameNameStatus.Single
    if all(group.basis == HandleIdentityBasis.Reference for group in groups):
        return SameNameStatus.Coincidental
    return SameNameStatus.Unproven


class MinidumpHandleDataStream:
    def __init__(self):
        self.header: MINIDUMP_HANDLE_DATA_STREAM = None
        self.handles: List[MinidumpHandleDescriptor] = []
        self.budget = HandleReadBudget()
        self.object_info_cache = {}
        self.descriptor_version = HandleDescriptorVersion.Unknown
        self.descriptor_count_declared = 0
        self.truncated_descriptors = 0
        self.parse_status = 'ok'

    @staticmethod
    def _descriptor_layout(header, available):
        size_of_descriptor = int(header.SizeOfDescriptor or 0)
        if size_of_descriptor == MINIDUMP_HANDLE_DESCRIPTOR_V1_SIZE:
            return HandleDescriptorVersion.V1, MINIDUMP_HANDLE_DESCRIPTOR_V1_SIZE
        if size_of_descriptor >= MINIDUMP_HANDLE_DESCRIPTOR_V2_SIZE:
            return HandleDescriptorVersion.V2, size_of_descriptor
        if size_of_descriptor == 0:
            if available >= MINIDUMP_HANDLE_DESCRIPTOR_V2_SIZE:
                return HandleDescriptorVersion.V2, MINIDUMP_HANDLE_DESCRIPTOR_V2_SIZE
            return HandleDescriptorVersion.V1, MINIDUMP_HANDLE_DESCRIPTOR_V1_SIZE
        if size_of_descriptor > MINIDUMP_HANDLE_DESCRIPTOR_V1_SIZE:
            return HandleDescriptorVersion.Unknown, size_of_descriptor
        return HandleDescriptorVersion.Unknown, max(1, size_of_descriptor)

    def _prepare_descriptors(self, raw, chunk):
        header_len = int(self.header.SizeOfHeader or MINIDUMP_HANDLE_DATA_STREAM_HEADER_SIZE)
        header_len = max(MINIDUMP_HANDLE_DATA_STREAM_HEADER_SIZE, header_len)
        if header_len > len(raw):
            header_len = len(raw)
        chunk.seek(header_len, 0)
        available = max(0, len(raw) - header_len)
        self.descriptor_version, stride = self._descriptor_layout(self.header, available)
        declared = int(self.header.NumberOfDescriptors or 0)
        self.descriptor_count_declared = declared
        count = declared
        max_by_stream = available // stride if stride else 0
        if count > max_by_stream:
            self.truncated_descriptors = count - max_by_stream
            count = max_by_stream
            self.parse_status = 'descriptor_count_truncated'
        if count > MAX_HANDLE_DESCRIPTORS:
            self.truncated_descriptors += count - MAX_HANDLE_DESCRIPTORS
            count = MAX_HANDLE_DESCRIPTORS
            self.parse_status = 'descriptor_count_capped'
        return count, stride

    def _parse_one_descriptor(self, record, buff, file_size):
        raw_reader = io.BytesIO(record)
        if self.descriptor_version == HandleDescriptorVersion.V1:
            raw = MINIDUMP_HANDLE_DESCRIPTOR.parse(raw_reader)
        else:
            raw = MINIDUMP_HANDLE_DESCRIPTOR_2.parse(raw_reader)
        return MinidumpHandleDescriptor.parse(
            raw, buff, version=self.descriptor_version, file_size=file_size,
            budget=self.budget, cache=self.object_info_cache,
            descriptor_size=len(record))

    @staticmethod
    def parse(dir, buff, budget=None):
        t = MinidumpHandleDataStream()
        t.budget = budget if budget is not None else HandleReadBudget()
        t.object_info_cache = {}
        file_size = _get_buffer_size(buff)
        rva = dir.Location.Rva
        data_size = dir.Location.DataSize or 0
        if file_size is not None:
            data_size = min(data_size, max(0, file_size - rva))
        raw = _read_at(buff, rva, data_size) or b''
        chunk = io.BytesIO(raw)
        t.header = MINIDUMP_HANDLE_DATA_STREAM.parse(chunk)
        count, stride = t._prepare_descriptors(raw, chunk)
        for _ in range(count):
            record = chunk.read(stride)
            if not record:
                break
            t.handles.append(t._parse_one_descriptor(record, buff, file_size))
        return t

    @staticmethod
    async def aparse(dir, buff, budget=None):
        t = MinidumpHandleDataStream()
        t.budget = budget if budget is not None else HandleReadBudget()
        t.object_info_cache = {}
        file_size = await _aget_buffer_size(buff)
        rva = dir.Location.Rva
        data_size = dir.Location.DataSize or 0
        if file_size is not None:
            data_size = min(data_size, max(0, file_size - rva))
        raw = await _aread_at(buff, rva, data_size) or b''
        chunk = io.BytesIO(raw)
        t.header = MINIDUMP_HANDLE_DATA_STREAM.parse(chunk)
        count, stride = t._prepare_descriptors(raw, chunk)
        for _ in range(count):
            record = chunk.read(stride)
            if not record:
                break
            t.handles.append(await t._aparse_one_descriptor(record, buff, file_size))
        return t

    async def _aparse_one_descriptor(self, record, buff, file_size):
        raw_reader = io.BytesIO(record)
        if self.descriptor_version == HandleDescriptorVersion.V1:
            raw = MINIDUMP_HANDLE_DESCRIPTOR.parse(raw_reader)
        else:
            raw = MINIDUMP_HANDLE_DESCRIPTOR_2.parse(raw_reader)
        return await MinidumpHandleDescriptor.aparse(
            raw, buff, version=self.descriptor_version, file_size=file_size,
            budget=self.budget, cache=self.object_info_cache,
            descriptor_size=len(record))

    def get_identity_report(self, merge_consistent=True):
        return build_handle_identity_report(self, merge_consistent=merge_consistent)

    def analyze_object_identity(self, **kwargs):
        return self.get_identity_report(**kwargs)

    def to_dict(self):
        return {
            'header': {
                'SizeOfHeader': self.header.SizeOfHeader if self.header else None,
                'SizeOfDescriptor': self.header.SizeOfDescriptor if self.header else None,
                'NumberOfDescriptors': self.header.NumberOfDescriptors if self.header else None,
                'Reserved': self.header.Reserved if self.header else None,
            },
            'descriptor_version': self.descriptor_version.name,
            'descriptor_count_declared': self.descriptor_count_declared,
            'truncated_descriptors': self.truncated_descriptors,
            'parse_status': self.parse_status,
            'handles': [handle.to_dict() for handle in self.handles],
        }

    def __str__(self):
        t = '== MinidumpHandleDataStream ==\n'
        if self.header is not None:
            t += str(self.header) + '\n'
        t += ('Parsed %d of %d descriptor(s), version=%s, status=%s\n'
              % (len(self.handles), self.descriptor_count_declared,
                 self.descriptor_version.name, self.parse_status))
        for handle in self.handles:
            t += str(handle) + '\n'
        try:
            t += str(self.get_identity_report())
        except Exception as exc:
            t += '== Handle Object Identity ==\n  analysis failed: %s\n' % exc
        return t


def inspect_handle_identity(target, **kwargs):
    """Read-only entry point for a MinidumpFile or a handle data stream."""
    stream = getattr(target, 'handles', target)
    if stream is None:
        return None
    if hasattr(stream, 'get_identity_report'):
        return stream.get_identity_report(**kwargs)
    return None


# ---------------------------------------------------------------------------
# Async read helpers (mirror the sync path so AMinidumpFile stays bounded).
# ---------------------------------------------------------------------------

async def _aget_buffer_size(buff):
    try:
        pos = buff.tell()
    except Exception:
        return None
    try:
        await buff.seek(0, 2)
        size = buff.tell()
    except Exception:
        size = None
    finally:
        try:
            await buff.seek(pos, 0)
        except Exception:
            pass
    return size


async def _aread_at(buff, rva, size):
    if rva is None or size is None or rva < 0 or size < 0:
        return None
    try:
        pos = buff.tell()
    except Exception:
        return None
    try:
        await buff.seek(rva, 0)
        return await buff.read(size)
    except Exception:
        return None
    finally:
        try:
            await buff.seek(pos, 0)
        except Exception:
            pass


async def _asafe_read_minidump_string(rva, buff, file_size, budget):
    if not rva:
        return None
    header = await _aread_at(buff, rva, 4)
    if header is None or len(header) < 4:
        budget.truncated_strings += 1
        return '<STRING_UNREADABLE>'
    declared = int.from_bytes(header, byteorder='little', signed=False)
    limit = min(declared, budget.max_string_bytes)
    if file_size is not None:
        limit = min(limit, max(0, file_size - (rva + 4)))
    data = await _aread_at(buff, rva + 4, limit)
    if data is None:
        budget.truncated_strings += 1
        return '<STRING_UNREADABLE>'
    budget.strings_read += 1
    budget.string_bytes_read += len(data)
    if len(data) < declared:
        budget.truncated_strings += 1
    try:
        return data.decode('utf-16-le', errors='replace')
    except Exception:
        return '<STRING_DECODE_FAILED>'


async def _aread_object_info_node(rva, buff, budget, file_size):
    budget.read_attempts += 1
    if budget.bytes_read + MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE > budget.max_total_bytes:
        return None, ObjectInfoChainStatus.BudgetExhausted, rva
    header = await _aread_at(buff, rva, MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE)
    if header is None or len(header) < MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE:
        return None, ObjectInfoChainStatus.Dangling, rva

    next_rva = int.from_bytes(header[0:4], byteorder='little', signed=False)
    info_type = int.from_bytes(header[4:8], byteorder='little', signed=False)
    size_of_info = int.from_bytes(header[8:12], byteorder='little', signed=False)

    allowed = min(size_of_info, budget.max_node_bytes)
    truncated = allowed < size_of_info
    remaining_budget = budget.max_total_bytes - budget.bytes_read - MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE
    if allowed > remaining_budget:
        allowed = max(0, remaining_budget)
        truncated = True
    if file_size is not None:
        remaining_file = file_size - (rva + MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE)
        if remaining_file <= 0 and size_of_info > 0:
            return None, ObjectInfoChainStatus.Dangling, rva
        if allowed > remaining_file:
            allowed = max(0, remaining_file)
            truncated = True

    info_bytes = b''
    if allowed > 0:
        info_bytes = await _aread_at(buff, rva + MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE, allowed) or b''
        if len(info_bytes) < allowed:
            truncated = True
    if truncated:
        budget.truncated_nodes += 1

    budget.nodes_read += 1
    budget.bytes_read += MINIDUMP_HANDLE_OBJECT_INFORMATION_SIZE + len(info_bytes)
    node = ObjectInfoNode(rva, next_rva, info_type, size_of_info, info_bytes, truncated=truncated)
    return node, ObjectInfoChainStatus.Ok, None


async def aresolve_object_info_chain(start_rva, buff, cache, budget, file_size=None):
    chain = ObjectInfoChain(start_rva)
    if not start_rva:
        chain.status = ObjectInfoChainStatus.Empty
        return chain

    visited = set()
    rva = start_rva
    chain.status = ObjectInfoChainStatus.Ok
    while rva:
        if rva in visited:
            chain.status = ObjectInfoChainStatus.Cyclic
            chain.failure_rva = rva
            budget.cycles += 1
            break
        if len(chain.nodes) >= budget.max_chain_nodes:
            chain.status = ObjectInfoChainStatus.BudgetExhausted
            chain.failure_rva = rva
            budget.budget_exhausted += 1
            break
        visited.add(rva)

        node = cache.get(rva)
        if node is not None:
            budget.duplicate_references += 1
            if isinstance(node, _ChainFailure):
                chain.status = node.status
                chain.failure_rva = rva
                break
        else:
            if not budget.can_read_node(len(chain.nodes)):
                chain.status = ObjectInfoChainStatus.BudgetExhausted
                chain.failure_rva = rva
                budget.budget_exhausted += 1
                break
            node, status, failure_rva = await _aread_object_info_node(rva, buff, budget, file_size)
            if node is None:
                cache[rva] = _ChainFailure(status, failure_rva)
                chain.status = status
                chain.failure_rva = failure_rva
                if status == ObjectInfoChainStatus.Dangling:
                    budget.missing_links += 1
                elif status == ObjectInfoChainStatus.BudgetExhausted:
                    budget.budget_exhausted += 1
                break
            cache[rva] = node

        chain.nodes.append(node)
        if node.truncated and chain.status == ObjectInfoChainStatus.Ok:
            chain.status = ObjectInfoChainStatus.Truncated
        rva = node.next_rva

    return chain.finalize()
