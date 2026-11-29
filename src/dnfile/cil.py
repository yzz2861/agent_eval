# -*- coding: utf-8 -*-
"""Read-only CIL method body and control-flow inspection.

This module deliberately does not load an assembly, resolve metadata tokens, or
execute IL.  It decodes a bounded CIL subset directly from method body bytes and
keeps enough provenance to map every instruction, branch edge, and exception
range back to its raw file offset.

The parser is fail-closed per method: malformed input produces a partial view
whose ``integrity_proven`` flag is false, while callers iterating metadata can
continue examining the remaining methods.
"""

import struct
from dataclasses import dataclass
from typing import Any, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from . import errors


# Method header flags (ECMA-335 II.25.4.2).
COR_ILMETHOD_TINY_FORMAT = 0x02
COR_ILMETHOD_FAT_FORMAT = 0x03
COR_ILMETHOD_FAT_MORE_SECTS = 0x08
COR_ILMETHOD_FAT_INIT_LOCALS = 0x10

# Exception section flags (ECMA-335 II.25.4.5).
COR_ILMETHOD_SECT_EH_TABLE = 0x01
COR_ILMETHOD_SECT_FAT_FORMAT = 0x40
COR_ILMETHOD_SECT_MORE_SECTS = 0x80

COR_ILEXCEPTION_CLAUSE_FILTER = 0x0001
COR_ILEXCEPTION_CLAUSE_FINALLY = 0x0002
COR_ILEXCEPTION_CLAUSE_FAULT = 0x0004
COR_ILEXCEPTION_CLAUSE_DUPLICATE = 0x0008


# Operand encodings.  The value is the operand width in bytes, except for the
# variable-width forms which are handled explicitly below.
OPERAND_NONE = "none"
OPERAND_SHORT_I = "short_i"
OPERAND_SHORT_VAR = "short_var"
OPERAND_VAR = "var"
OPERAND_I = "i"
OPERAND_I8 = "i8"
OPERAND_SHORT_R = "short_r"
OPERAND_R = "r"
OPERAND_BR_SHORT = "br_short"
OPERAND_BR = "br"
OPERAND_SWITCH = "switch"
OPERAND_TOKEN = "token"
OPERAND_STRING = "string"
OPERAND_SIG = "sig"
OPERAND_METHOD = "method"
OPERAND_FIELD = "field"
OPERAND_TYPE = "type"


FLOW_NEXT = "next"
FLOW_BRANCH = "branch"
FLOW_COND_BRANCH = "conditional_branch"
FLOW_SWITCH = "switch"
FLOW_LEAVE = "leave"
FLOW_RETURN = "return"
FLOW_THROW = "throw"
FLOW_ENDFINALLY = "endfinally"
FLOW_ENDFILTER = "endfilter"
FLOW_JMP = "jmp"
FLOW_PREFIX = "prefix"
FLOW_UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class CilOpcode:
    """Description of one CIL opcode.

    ``opcode`` is the on-wire value: the byte for one-byte opcodes and
    ``0xFE00 | second_byte`` for two-byte opcodes.
    """

    opcode: int
    name: str
    operand: str
    flow: str
    unsupported: bool = False

    @property
    def width(self) -> int:
        return 2 if self.opcode > 0xFF else 1

    @property
    def opcode_bytes(self) -> bytes:
        if self.opcode > 0xFF:
            return bytes((0xFE, self.opcode & 0xFF))
        return bytes((self.opcode,))


def _opcode(
    opcode: int,
    name: str,
    operand: str,
    flow: str = FLOW_NEXT,
    unsupported: bool = False,
) -> CilOpcode:
    return CilOpcode(opcode, name, operand, flow, unsupported)


_OPCODE_ROWS: List[CilOpcode] = [
    _opcode(0x00, "nop", OPERAND_NONE),
    _opcode(0x01, "break", OPERAND_NONE),
    _opcode(0x02, "ldarg.0", OPERAND_NONE),
    _opcode(0x03, "ldarg.1", OPERAND_NONE),
    _opcode(0x04, "ldarg.2", OPERAND_NONE),
    _opcode(0x05, "ldarg.3", OPERAND_NONE),
    _opcode(0x06, "ldloc.0", OPERAND_NONE),
    _opcode(0x07, "ldloc.1", OPERAND_NONE),
    _opcode(0x08, "ldloc.2", OPERAND_NONE),
    _opcode(0x09, "ldloc.3", OPERAND_NONE),
    _opcode(0x0A, "stloc.0", OPERAND_NONE),
    _opcode(0x0B, "stloc.1", OPERAND_NONE),
    _opcode(0x0C, "stloc.2", OPERAND_NONE),
    _opcode(0x0D, "stloc.3", OPERAND_NONE),
    _opcode(0x0E, "ldarg.s", OPERAND_SHORT_VAR),
    _opcode(0x0F, "ldarga.s", OPERAND_SHORT_VAR),
    _opcode(0x10, "starg.s", OPERAND_SHORT_VAR),
    _opcode(0x11, "ldloc.s", OPERAND_SHORT_VAR),
    _opcode(0x12, "ldloca.s", OPERAND_SHORT_VAR),
    _opcode(0x13, "stloc.s", OPERAND_SHORT_VAR),
    _opcode(0x14, "ldnull", OPERAND_NONE),
    _opcode(0x15, "ldc.i4.m1", OPERAND_NONE),
    _opcode(0x16, "ldc.i4.0", OPERAND_NONE),
    _opcode(0x17, "ldc.i4.1", OPERAND_NONE),
    _opcode(0x18, "ldc.i4.2", OPERAND_NONE),
    _opcode(0x19, "ldc.i4.3", OPERAND_NONE),
    _opcode(0x1A, "ldc.i4.4", OPERAND_NONE),
    _opcode(0x1B, "ldc.i4.5", OPERAND_NONE),
    _opcode(0x1C, "ldc.i4.6", OPERAND_NONE),
    _opcode(0x1D, "ldc.i4.7", OPERAND_NONE),
    _opcode(0x1E, "ldc.i4.8", OPERAND_NONE),
    _opcode(0x1F, "ldc.i4.s", OPERAND_SHORT_I),
    _opcode(0x20, "ldc.i4", OPERAND_I),
    _opcode(0x21, "ldc.i8", OPERAND_I8),
    _opcode(0x22, "ldc.r4", OPERAND_SHORT_R),
    _opcode(0x23, "ldc.r8", OPERAND_R),
    _opcode(0x25, "dup", OPERAND_NONE),
    _opcode(0x26, "pop", OPERAND_NONE),
    _opcode(0x27, "jmp", OPERAND_METHOD, FLOW_JMP, unsupported=True),
    _opcode(0x28, "call", OPERAND_METHOD),
    _opcode(0x29, "calli", OPERAND_SIG),
    _opcode(0x2A, "ret", OPERAND_NONE, FLOW_RETURN),
    _opcode(0x2B, "br.s", OPERAND_BR_SHORT, FLOW_BRANCH),
    _opcode(0x2C, "brfalse.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x2D, "brtrue.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x2E, "beq.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x2F, "bge.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x30, "bgt.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x31, "ble.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x32, "blt.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x33, "bne.un.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x34, "bge.un.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x35, "bgt.un.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x36, "ble.un.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x37, "blt.un.s", OPERAND_BR_SHORT, FLOW_COND_BRANCH),
    _opcode(0x38, "br", OPERAND_BR, FLOW_BRANCH),
    _opcode(0x39, "brfalse", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x3A, "brtrue", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x3B, "beq", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x3C, "bge", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x3D, "bgt", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x3E, "ble", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x3F, "blt", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x40, "bne.un", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x41, "bge.un", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x42, "bgt.un", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x43, "ble.un", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x44, "blt.un", OPERAND_BR, FLOW_COND_BRANCH),
    _opcode(0x45, "switch", OPERAND_SWITCH, FLOW_SWITCH),
    _opcode(0x46, "ldind.i1", OPERAND_NONE),
    _opcode(0x47, "ldind.u1", OPERAND_NONE),
    _opcode(0x48, "ldind.i2", OPERAND_NONE),
    _opcode(0x49, "ldind.u2", OPERAND_NONE),
    _opcode(0x4A, "ldind.i4", OPERAND_NONE),
    _opcode(0x4B, "ldind.u4", OPERAND_NONE),
    _opcode(0x4C, "ldind.i8", OPERAND_NONE),
    _opcode(0x4D, "ldind.i", OPERAND_NONE),
    _opcode(0x4E, "ldind.r4", OPERAND_NONE),
    _opcode(0x4F, "ldind.r8", OPERAND_NONE),
    _opcode(0x50, "ldind.ref", OPERAND_NONE),
    _opcode(0x51, "stind.ref", OPERAND_NONE),
    _opcode(0x52, "stind.i1", OPERAND_NONE),
    _opcode(0x53, "stind.i2", OPERAND_NONE),
    _opcode(0x54, "stind.i4", OPERAND_NONE),
    _opcode(0x55, "stind.i8", OPERAND_NONE),
    _opcode(0x56, "stind.r4", OPERAND_NONE),
    _opcode(0x57, "stind.r8", OPERAND_NONE),
    _opcode(0x58, "add", OPERAND_NONE),
    _opcode(0x59, "sub", OPERAND_NONE),
    _opcode(0x5A, "mul", OPERAND_NONE),
    _opcode(0x5B, "div", OPERAND_NONE),
    _opcode(0x5C, "div.un", OPERAND_NONE),
    _opcode(0x5D, "rem", OPERAND_NONE),
    _opcode(0x5E, "rem.un", OPERAND_NONE),
    _opcode(0x5F, "and", OPERAND_NONE),
    _opcode(0x60, "or", OPERAND_NONE),
    _opcode(0x61, "xor", OPERAND_NONE),
    _opcode(0x62, "shl", OPERAND_NONE),
    _opcode(0x63, "shr", OPERAND_NONE),
    _opcode(0x64, "shr.un", OPERAND_NONE),
    _opcode(0x65, "neg", OPERAND_NONE),
    _opcode(0x66, "not", OPERAND_NONE),
    _opcode(0x67, "conv.i1", OPERAND_NONE),
    _opcode(0x68, "conv.i2", OPERAND_NONE),
    _opcode(0x69, "conv.i4", OPERAND_NONE),
    _opcode(0x6A, "conv.i8", OPERAND_NONE),
    _opcode(0x6B, "conv.r4", OPERAND_NONE),
    _opcode(0x6C, "conv.r8", OPERAND_NONE),
    _opcode(0x6D, "conv.u4", OPERAND_NONE),
    _opcode(0x6E, "conv.u8", OPERAND_NONE),
    _opcode(0x6F, "callvirt", OPERAND_METHOD),
    _opcode(0x70, "cpobj", OPERAND_TYPE),
    _opcode(0x71, "ldobj", OPERAND_TYPE),
    _opcode(0x72, "ldstr", OPERAND_STRING),
    _opcode(0x73, "newobj", OPERAND_METHOD),
    _opcode(0x74, "castclass", OPERAND_TYPE),
    _opcode(0x75, "isinst", OPERAND_TYPE),
    _opcode(0x76, "conv.r.un", OPERAND_NONE),
    _opcode(0x79, "unbox", OPERAND_TYPE),
    _opcode(0x7A, "throw", OPERAND_NONE, FLOW_THROW),
    _opcode(0x7B, "ldfld", OPERAND_FIELD),
    _opcode(0x7C, "ldflda", OPERAND_FIELD),
    _opcode(0x7D, "stfld", OPERAND_FIELD),
    _opcode(0x7E, "ldsfld", OPERAND_FIELD),
    _opcode(0x7F, "ldsflda", OPERAND_FIELD),
    _opcode(0x80, "stsfld", OPERAND_FIELD),
    _opcode(0x81, "stobj", OPERAND_TYPE),
    _opcode(0x82, "conv.ovf.i1.un", OPERAND_NONE),
    _opcode(0x83, "conv.ovf.i2.un", OPERAND_NONE),
    _opcode(0x84, "conv.ovf.i4.un", OPERAND_NONE),
    _opcode(0x85, "conv.ovf.i8.un", OPERAND_NONE),
    _opcode(0x86, "conv.ovf.u1.un", OPERAND_NONE),
    _opcode(0x87, "conv.ovf.u2.un", OPERAND_NONE),
    _opcode(0x88, "conv.ovf.u4.un", OPERAND_NONE),
    _opcode(0x89, "conv.ovf.u8.un", OPERAND_NONE),
    _opcode(0x8A, "conv.ovf.i.un", OPERAND_NONE),
    _opcode(0x8B, "conv.ovf.u.un", OPERAND_NONE),
    _opcode(0x8C, "box", OPERAND_TYPE),
    _opcode(0x8D, "newarr", OPERAND_TYPE),
    _opcode(0x8E, "ldlen", OPERAND_NONE),
    _opcode(0x8F, "ldelema", OPERAND_TYPE),
    _opcode(0x90, "ldelem.i1", OPERAND_NONE),
    _opcode(0x91, "ldelem.u1", OPERAND_NONE),
    _opcode(0x92, "ldelem.i2", OPERAND_NONE),
    _opcode(0x93, "ldelem.u2", OPERAND_NONE),
    _opcode(0x94, "ldelem.i4", OPERAND_NONE),
    _opcode(0x95, "ldelem.u4", OPERAND_NONE),
    _opcode(0x96, "ldelem.i8", OPERAND_NONE),
    _opcode(0x97, "ldelem.i", OPERAND_NONE),
    _opcode(0x98, "ldelem.r4", OPERAND_NONE),
    _opcode(0x99, "ldelem.r8", OPERAND_NONE),
    _opcode(0x9A, "ldelem.ref", OPERAND_NONE),
    _opcode(0x9B, "stelem.i", OPERAND_NONE),
    _opcode(0x9C, "stelem.i1", OPERAND_NONE),
    _opcode(0x9D, "stelem.i2", OPERAND_NONE),
    _opcode(0x9E, "stelem.i4", OPERAND_NONE),
    _opcode(0x9F, "stelem.i8", OPERAND_NONE),
    _opcode(0xA0, "stelem.r4", OPERAND_NONE),
    _opcode(0xA1, "stelem.r8", OPERAND_NONE),
    _opcode(0xA2, "stelem.ref", OPERAND_NONE),
    _opcode(0xA3, "ldelem", OPERAND_TYPE),
    _opcode(0xA4, "stelem", OPERAND_TYPE),
    _opcode(0xA5, "unbox.any", OPERAND_TYPE),
    _opcode(0xB3, "conv.ovf.i1", OPERAND_NONE),
    _opcode(0xB4, "conv.ovf.u1", OPERAND_NONE),
    _opcode(0xB5, "conv.ovf.i2", OPERAND_NONE),
    _opcode(0xB6, "conv.ovf.u2", OPERAND_NONE),
    _opcode(0xB7, "conv.ovf.i4", OPERAND_NONE),
    _opcode(0xB8, "conv.ovf.u4", OPERAND_NONE),
    _opcode(0xB9, "conv.ovf.i8", OPERAND_NONE),
    _opcode(0xBA, "conv.ovf.u8", OPERAND_NONE),
    _opcode(0xC2, "refanyval", OPERAND_TYPE),
    _opcode(0xC3, "ckfinite", OPERAND_NONE),
    _opcode(0xC6, "mkrefany", OPERAND_TYPE),
    _opcode(0xD0, "ldtoken", OPERAND_TOKEN),
    _opcode(0xD1, "conv.u2", OPERAND_NONE),
    _opcode(0xD2, "conv.u1", OPERAND_NONE),
    _opcode(0xD3, "conv.i", OPERAND_NONE),
    _opcode(0xD4, "conv.ovf.i", OPERAND_NONE),
    _opcode(0xD5, "conv.ovf.u", OPERAND_NONE),
    _opcode(0xD6, "add.ovf", OPERAND_NONE),
    _opcode(0xD7, "add.ovf.un", OPERAND_NONE),
    _opcode(0xD8, "mul.ovf", OPERAND_NONE),
    _opcode(0xD9, "mul.ovf.un", OPERAND_NONE),
    _opcode(0xDA, "sub.ovf", OPERAND_NONE),
    _opcode(0xDB, "sub.ovf.un", OPERAND_NONE),
    _opcode(0xDC, "endfinally", OPERAND_NONE, FLOW_ENDFINALLY),
    _opcode(0xDD, "leave", OPERAND_BR, FLOW_LEAVE),
    _opcode(0xDE, "leave.s", OPERAND_BR_SHORT, FLOW_LEAVE),
    _opcode(0xDF, "stind.i", OPERAND_NONE),
    _opcode(0xE0, "conv.u", OPERAND_NONE),
    _opcode(0xFE00, "arglist", OPERAND_NONE),
    _opcode(0xFE01, "ceq", OPERAND_NONE),
    _opcode(0xFE02, "cgt", OPERAND_NONE),
    _opcode(0xFE03, "cgt.un", OPERAND_NONE),
    _opcode(0xFE04, "clt", OPERAND_NONE),
    _opcode(0xFE05, "clt.un", OPERAND_NONE),
    _opcode(0xFE06, "ldftn", OPERAND_METHOD),
    _opcode(0xFE07, "ldvirtftn", OPERAND_METHOD),
    _opcode(0xFE09, "ldarg", OPERAND_VAR),
    _opcode(0xFE0A, "ldarga", OPERAND_VAR),
    _opcode(0xFE0B, "starg", OPERAND_VAR),
    _opcode(0xFE0C, "ldloc", OPERAND_VAR),
    _opcode(0xFE0D, "ldloca", OPERAND_VAR),
    _opcode(0xFE0E, "stloc", OPERAND_VAR),
    _opcode(0xFE0F, "localloc", OPERAND_NONE),
    _opcode(0xFE11, "endfilter", OPERAND_NONE, FLOW_ENDFILTER),
    _opcode(0xFE12, "unaligned.", OPERAND_SHORT_VAR, FLOW_PREFIX),
    _opcode(0xFE13, "volatile.", OPERAND_NONE, FLOW_PREFIX),
    _opcode(0xFE14, "tail.", OPERAND_NONE, FLOW_PREFIX),
    _opcode(0xFE15, "initobj", OPERAND_TYPE),
    _opcode(0xFE16, "constrained.", OPERAND_TYPE, FLOW_PREFIX),
    _opcode(0xFE17, "cpblk", OPERAND_NONE),
    _opcode(0xFE18, "initblk", OPERAND_NONE),
    _opcode(0xFE19, "no.", OPERAND_SHORT_VAR, FLOW_PREFIX),
    _opcode(0xFE1A, "rethrow", OPERAND_NONE, FLOW_THROW),
    _opcode(0xFE1C, "sizeof", OPERAND_TYPE),
    _opcode(0xFE1D, "refanytype", OPERAND_NONE),
    _opcode(0xFE1E, "readonly.", OPERAND_NONE, FLOW_PREFIX),
]

OPCODES: Dict[int, CilOpcode] = {op.opcode: op for op in _OPCODE_ROWS}
OPCODES_BY_NAME: Dict[str, CilOpcode] = {op.name: op for op in _OPCODE_ROWS}


_BRANCH_OPERANDS = {OPERAND_BR_SHORT, OPERAND_BR}


@dataclass(frozen=True)
class CilMethodHeader:
    format: str
    header_size: int
    code_size: int
    max_stack: Optional[int] = None
    init_locals: bool = False
    local_var_sig_token: Optional[int] = None
    more_sections: bool = False
    raw_flags: int = 0

    @property
    def kind(self) -> str:
        return self.format

    @property
    def size(self) -> int:
        return self.header_size


@dataclass(frozen=True)
class CilInstruction:
    offset: int
    size: int
    opcode: int
    name: str
    operand: Any
    operand_size: int
    raw_offset: int
    rva: Optional[int]
    flow: str
    raw: bytes
    branch_targets: Tuple[int, ...] = ()
    unsupported: bool = False

    @property
    def next_offset(self) -> int:
        return self.offset + self.size

    @property
    def end_offset(self) -> int:
        return self.next_offset

    @property
    def opcode_bytes(self) -> bytes:
        return self.raw[:2] if self.opcode > 0xFF else self.raw[:1]

    @property
    def target_offset(self) -> Optional[int]:
        if len(self.branch_targets) == 1:
            return self.branch_targets[0]
        return None

    @property
    def targets(self) -> Tuple[int, ...]:
        return self.branch_targets

    @property
    def raw_end_offset(self) -> int:
        return self.raw_offset + self.size

    @property
    def il_offset(self) -> int:
        return self.offset

    @property
    def file_offset(self) -> int:
        return self.raw_offset

    @property
    def raw_bytes(self) -> bytes:
        return self.raw


@dataclass(frozen=True)
class CilEdge:
    source_offset: int
    target_offset: int
    kind: str
    source_raw_offset: int
    target_raw_offset: int
    source_instruction: Optional[int] = None
    opcode: Optional[str] = None
    conditional: bool = False

    @property
    def edge(self) -> Tuple[int, int]:
        return (self.source_offset, self.target_offset)

    def as_tuple(self) -> Tuple[int, int]:
        return self.edge

    def __iter__(self):
        return iter(self.edge)

    def __len__(self) -> int:
        return 2

    def __getitem__(self, index: int) -> int:
        return self.edge[index]

    @property
    def source(self) -> int:
        return self.source_offset

    @property
    def target(self) -> int:
        return self.target_offset

    @property
    def raw_source_offset(self) -> int:
        return self.source_raw_offset

    @property
    def raw_target_offset(self) -> int:
        return self.target_raw_offset

    @property
    def raw_offset(self) -> int:
        return self.source_raw_offset


@dataclass(frozen=True)
class CilExceptionRegion:
    index: int
    flags: int
    kind: str
    try_start: int
    try_end: int
    handler_start: int
    handler_end: int
    filter_start: Optional[int]
    filter_end: Optional[int]
    class_token: Optional[int]
    filter_offset: Optional[int]
    raw_offset: int
    raw_try_start: int
    raw_try_end: int
    raw_handler_start: int
    raw_handler_end: int
    raw_filter_start: Optional[int]
    raw_filter_end: Optional[int]

    @property
    def try_range(self) -> Tuple[int, int]:
        return (self.try_start, self.try_end)

    @property
    def handler_range(self) -> Tuple[int, int]:
        return (self.handler_start, self.handler_end)

    @property
    def filter_range(self) -> Optional[Tuple[int, int]]:
        if self.filter_start is None or self.filter_end is None:
            return None
        return (self.filter_start, self.filter_end)

    @property
    def handler_kind(self) -> str:
        return self.kind

    @property
    def clause_offset(self) -> int:
        return self.raw_offset

    @property
    def try_offset(self) -> int:
        return self.try_start

    @property
    def try_length(self) -> int:
        return self.try_end - self.try_start

    @property
    def handler_offset(self) -> int:
        return self.handler_start

    @property
    def handler_length(self) -> int:
        return self.handler_end - self.handler_start

    @property
    def il_offset(self) -> int:
        return self.raw_offset


@dataclass(frozen=True)
class CilViolation:
    kind: str
    message: str
    method_rid: Optional[int] = None
    source_offset: Optional[int] = None
    target_offset: Optional[int] = None
    raw_source_offset: Optional[int] = None
    raw_target_offset: Optional[int] = None
    edge: Optional[CilEdge] = None
    region_index: Optional[int] = None
    other_region_index: Optional[int] = None

    @property
    def raw_offset(self) -> Optional[int]:
        return self.raw_source_offset

    @property
    def source(self) -> Optional[int]:
        return self.source_offset

    @property
    def target(self) -> Optional[int]:
        return self.target_offset

    @property
    def edge_pair(self) -> Optional[Tuple[int, int]]:
        if self.edge is not None:
            return self.edge.edge
        if self.source_offset is not None and self.target_offset is not None:
            return (self.source_offset, self.target_offset)
        return None

    def to_dict(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "kind": self.kind,
            "message": self.message,
            "method_rid": self.method_rid,
            "source_offset": self.source_offset,
            "target_offset": self.target_offset,
            "raw_source_offset": self.raw_source_offset,
            "raw_target_offset": self.raw_target_offset,
            "region_index": self.region_index,
            "other_region_index": self.other_region_index,
        }
        if self.edge is not None:
            result["edge"] = {
                "source_offset": self.edge.source_offset,
                "target_offset": self.edge.target_offset,
                "kind": self.edge.kind,
                "raw_source_offset": self.edge.source_raw_offset,
                "raw_target_offset": self.edge.target_raw_offset,
            }
        else:
            result["edge"] = None
        return result


@dataclass(frozen=True)
class CilMethodExtent:
    """Raw byte interval for a MethodDef body, independent of parse success."""

    rva: int
    file_offset: int
    header_size: int
    code_start: int
    code_end: int
    body_start: int
    body_end: int

    @property
    def start(self) -> int:
        return self.body_start

    @property
    def end(self) -> int:
        return self.body_end

    @property
    def size(self) -> int:
        return self.body_end - self.body_start

    @property
    def code_range(self) -> Tuple[int, int]:
        return (self.code_start, self.code_end)

    @property
    def byte_range(self) -> Tuple[int, int]:
        return (self.body_start, self.body_end)


@dataclass(frozen=True)
class CilControlFlowView:
    method: Optional[Any]
    method_rid: Optional[int]
    method_token: Optional[int]
    rva: int
    file_offset: int
    extent: CilMethodExtent
    header: Optional[CilMethodHeader]
    instructions: Tuple[CilInstruction, ...]
    edges: Tuple[CilEdge, ...]
    exception_regions: Tuple[CilExceptionRegion, ...]
    violations: Tuple[CilViolation, ...]
    unsupported_instructions: Tuple[CilInstruction, ...]
    error: Optional[str] = None

    @property
    def integrity_proven(self) -> bool:
        return (
            self.error is None
            and not self.violations
            and not self.unsupported_instructions
        )

    @property
    def complete(self) -> bool:
        return self.integrity_proven

    @property
    def valid(self) -> bool:
        return self.integrity_proven

    @property
    def failure_reason(self) -> Optional[str]:
        if self.error is not None:
            return self.error
        if self.unsupported_instructions:
            return "unsupported_instruction:" + self.unsupported_instructions[0].name
        if self.violations:
            return self.violations[0].kind
        return None

    @property
    def code_start(self) -> int:
        return self.extent.code_start

    @property
    def code_end(self) -> int:
        return self.extent.code_end

    @property
    def body_start(self) -> int:
        return self.extent.body_start

    @property
    def body_end(self) -> int:
        return self.extent.body_end

    @property
    def byte_range(self) -> Tuple[int, int]:
        return self.extent.byte_range

    @property
    def code_range(self) -> Tuple[int, int]:
        return self.extent.code_range

    @property
    def branch_edges(self) -> Tuple[CilEdge, ...]:
        return tuple(edge for edge in self.edges if edge.kind != "fallthrough")

    @property
    def branches(self) -> Tuple[CilEdge, ...]:
        return self.branch_edges

    @property
    def problems(self) -> Tuple[CilViolation, ...]:
        return self.violations

    @property
    def issues(self) -> Tuple[CilViolation, ...]:
        return self.violations

    @property
    def eh_regions(self) -> Tuple[CilExceptionRegion, ...]:
        return self.exception_regions

    @property
    def clauses(self) -> Tuple[CilExceptionRegion, ...]:
        return self.exception_regions

    @property
    def first_violation(self) -> Optional[CilViolation]:
        return self.violations[0] if self.violations else None

    @property
    def minimal_violation(self) -> Optional[CilViolation]:
        return self.first_violation

    @property
    def minimal_edge(self) -> Optional[Tuple[int, int]]:
        violation = self.first_violation
        if violation is None:
            return None
        return violation.edge_pair

    @property
    def instruction_offsets(self) -> Tuple[int, ...]:
        return tuple(instruction.offset for instruction in self.instructions)

    def instruction_at(self, offset: int) -> Optional[CilInstruction]:
        for instruction in self.instructions:
            if instruction.offset == offset:
                return instruction
        return None

    @classmethod
    def from_bytes(cls, data: bytes, **kwargs: Any) -> "CilControlFlowView":
        return parse_method_body(data, **kwargs)

    @classmethod
    def from_method(
        cls, source: Any, method: Optional[Any] = None, **kwargs: Any
    ) -> "CilControlFlowView":
        return read_method_body(source, method, **kwargs)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method_rid": self.method_rid,
            "method_token": self.method_token,
            "rva": self.rva,
            "file_offset": self.file_offset,
            "body_range": self.byte_range,
            "code_range": self.code_range,
            "integrity_proven": self.integrity_proven,
            "error": self.error,
            "violations": [violation.to_dict() for violation in self.violations],
            "unsupported_instructions": [
                {
                    "offset": instruction.offset,
                    "name": instruction.name,
                    "raw_offset": instruction.raw_offset,
                }
                for instruction in self.unsupported_instructions
            ],
            "instructions": [
                {
                    "offset": instruction.offset,
                    "size": instruction.size,
                    "name": instruction.name,
                    "raw_offset": instruction.raw_offset,
                    "branch_targets": list(instruction.branch_targets),
                }
                for instruction in self.instructions
            ],
            "exception_regions": [
                {
                    "index": region.index,
                    "kind": region.kind,
                    "try_range": list(region.try_range),
                    "handler_range": list(region.handler_range),
                    "filter_range": list(region.filter_range)
                    if region.filter_range
                    else None,
                    "raw_offset": region.raw_offset,
                }
                for region in self.exception_regions
            ],
        }


MethodBodyView = CilControlFlowView
CilMethodBody = CilControlFlowView
CilControlFlow = CilControlFlowView
MethodBody = CilControlFlowView
MethodBodyHeader = CilMethodHeader
Instruction = CilInstruction
BranchEdge = CilEdge
ExceptionRegion = CilExceptionRegion
MethodBodyExtent = CilMethodExtent


@dataclass(frozen=True)
class CilMethodRecord:
    """A MethodDef row paired with its body extent/view.

    Records are returned even when a body cannot be decoded so callers retain
    the MethodDef-to-byte-range mapping and can isolate the failure.
    """

    method: Optional[Any]
    method_rid: Optional[int]
    method_token: Optional[int]
    rva: int
    file_offset: int
    extent: Optional[CilMethodExtent]
    view: Optional[CilControlFlowView]
    error: Optional[str] = None

    @property
    def has_body(self) -> bool:
        return self.extent is not None

    @property
    def body_start(self) -> Optional[int]:
        return self.extent.body_start if self.extent else None

    @property
    def body_end(self) -> Optional[int]:
        return self.extent.body_end if self.extent else None

    @property
    def byte_range(self) -> Optional[Tuple[int, int]]:
        return self.extent.byte_range if self.extent else None

    @property
    def integrity_proven(self) -> bool:
        return self.view is not None and self.view.integrity_proven

    @property
    def methoddef(self) -> Optional[Any]:
        return self.method

    @property
    def start(self) -> Optional[int]:
        return self.body_start

    @property
    def end(self) -> Optional[int]:
        return self.body_end

    def to_dict(self) -> Dict[str, Any]:
        return {
            "method_rid": self.method_rid,
            "method_token": self.method_token,
            "rva": self.rva,
            "file_offset": self.file_offset,
            "byte_range": list(self.byte_range) if self.byte_range else None,
            "integrity_proven": self.integrity_proven,
            "error": self.error,
            "view": self.view.to_dict() if self.view is not None else None,
        }


MethodBodyRecord = CilMethodRecord


class CilIntegrityError(errors.dnFormatError):
    """Raised by strict parsing when a method body cannot be proven complete."""

    def __init__(self, view: CilControlFlowView):
        self.view = view
        violation = view.first_violation
        if violation is not None:
            message = violation.message
        else:
            message = view.error or "CIL method body integrity could not be proven"
        super().__init__(message)


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _i8(data: bytes, offset: int) -> int:
    return struct.unpack_from("<b", data, offset)[0]


def _i32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<i", data, offset)[0]


def _align4(value: int) -> int:
    return (value + 3) & ~3


def _classify_clause(flags: int) -> Optional[str]:
    if flags & COR_ILEXCEPTION_CLAUSE_FILTER:
        return "filter"
    if flags & COR_ILEXCEPTION_CLAUSE_FINALLY:
        return "finally"
    if flags & COR_ILEXCEPTION_CLAUSE_FAULT:
        return "fault"
    return "catch"


def parse_method_body(
    data: bytes,
    *,
    method: Optional[Any] = None,
    method_rid: Optional[int] = None,
    method_token: Optional[int] = None,
    rva: int = 0,
    file_offset: int = 0,
    strict: bool = False,
) -> CilControlFlowView:
    """Parse one complete CIL method body from raw bytes.

    ``data`` starts at the method header (including a tiny or fat header).  It
    may contain trailing bytes; only the header's declared code size and EH
    sections are consumed.  ``file_offset`` is the raw offset of the header, so
    every reported absolute offset can be recovered without a PE object.
    """
    if (
        method_rid is None
        and method_token is not None
        and (method_token & 0xFF000000) == 0x06000000
    ):
        method_rid = method_token & 0x00FFFFFF
    if method_token is None and method_rid is not None:
        method_token = 0x06000000 | method_rid

    violations: List[CilViolation] = []
    instructions: List[CilInstruction] = []
    edges: List[CilEdge] = []
    regions: List[CilExceptionRegion] = []
    unsupported: List[CilInstruction] = []

    header: Optional[CilMethodHeader] = None
    header_size = 0
    code_size = 0
    raw_code_offset = file_offset
    body_end = file_offset
    error: Optional[str] = None

    def add_violation(
        kind: str,
        message: str,
        source_offset: Optional[int] = None,
        target_offset: Optional[int] = None,
        edge: Optional[CilEdge] = None,
        region_index: Optional[int] = None,
        other_region_index: Optional[int] = None,
    ) -> None:
        violations.append(
            CilViolation(
                kind=kind,
                message=message,
                method_rid=method_rid,
                source_offset=source_offset,
                target_offset=target_offset,
                raw_source_offset=(
                    None if source_offset is None else raw_code_offset + source_offset
                ),
                raw_target_offset=(
                    None if target_offset is None else raw_code_offset + target_offset
                ),
                edge=edge,
                region_index=region_index,
                other_region_index=other_region_index,
            )
        )

    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be bytes-like")
    data = bytes(data)

    if not data:
        error = "empty method body"
        add_violation("truncated_header", error, 0)
    else:
        first = data[0]
        format_bits = first & 0x03
        if format_bits == COR_ILMETHOD_TINY_FORMAT:
            header_size = 1
            code_size = first >> 2
            raw_code_offset = file_offset + header_size
            header = CilMethodHeader(
                format="tiny",
                header_size=header_size,
                code_size=code_size,
                max_stack=8,
                init_locals=False,
                raw_flags=first,
            )
            body_end = file_offset + header_size + code_size
            if body_end > file_offset + len(data):
                error = "truncated tiny method body"
                add_violation("truncated_code", error, 0)
        elif format_bits == COR_ILMETHOD_FAT_FORMAT:
            if len(data) < 12:
                error = "truncated fat method header"
                add_violation("truncated_header", error, 0)
            else:
                raw_flags = _u16(data, 0)
                header_size = ((raw_flags >> 12) & 0x0F) * 4
                max_stack = _u16(data, 2)
                code_size = _u32(data, 4)
                local_var_sig_token = _u32(data, 8)
                if header_size < 12:
                    error = "fat method header is smaller than 12 bytes"
                    add_violation("invalid_header", error, 0)
                    header_size = 12
                header = CilMethodHeader(
                    format="fat",
                    header_size=header_size,
                    code_size=code_size,
                    max_stack=max_stack,
                    init_locals=bool(raw_flags & COR_ILMETHOD_FAT_INIT_LOCALS),
                    local_var_sig_token=local_var_sig_token,
                    more_sections=bool(raw_flags & COR_ILMETHOD_FAT_MORE_SECTS),
                    raw_flags=raw_flags,
                )
                raw_code_offset = file_offset + header_size
                body_end = raw_code_offset + code_size
                if body_end > file_offset + len(data):
                    error = "truncated fat method body"
                    add_violation("truncated_code", error, 0)
        else:
            error = "unknown CIL method header format"
            add_violation("invalid_header", error, 0)

    if header is None:
        # Without a valid header there is no declared size; the observable
        # interval is the input supplied to this one method parse.
        body_end = max(body_end, file_offset + len(data))
        extent = CilMethodExtent(
            rva=rva,
            file_offset=file_offset,
            header_size=header_size,
            code_start=raw_code_offset,
            code_end=raw_code_offset,
            body_start=file_offset,
            body_end=max(
                file_offset, min(file_offset + len(data), body_end or file_offset)
            ),
        )
        view = CilControlFlowView(
            method=method,
            method_rid=method_rid,
            method_token=method_token,
            rva=rva,
            file_offset=file_offset,
            extent=extent,
            header=None,
            instructions=(),
            edges=(),
            exception_regions=(),
            violations=tuple(sorted(violations, key=_violation_sort_key)),
            unsupported_instructions=(),
            error=error,
        )
        if strict:
            raise CilIntegrityError(view)
        return view

    if code_size == 0:
        add_violation("empty_code", "method body declares no CIL instructions", 0, 0)

    # Decode only bytes actually present.  A declared code size that exceeds
    # the buffer remains visible in the extent and fails integrity proof.
    available_code_end = min(raw_code_offset + code_size, file_offset + len(data))
    code_bytes = data[raw_code_offset - file_offset : available_code_end - file_offset]
    decoded = _decode_instructions(
        code_bytes,
        raw_code_offset=raw_code_offset,
        rva=(rva + header_size if rva else None),
        add_violation=add_violation,
    )
    instructions.extend(decoded)
    unsupported.extend(
        instruction for instruction in decoded if instruction.unsupported
    )

    offsets = {instruction.offset for instruction in instructions}
    for instruction in instructions:
        next_offset = instruction.next_offset
        if instruction.flow == FLOW_NEXT:
            if next_offset >= code_size:
                add_violation(
                    "fallthrough_out_of_range",
                    "instruction falls through outside method code",
                    instruction.offset,
                    next_offset,
                )
            else:
                edge = _edge(instruction, next_offset, "fallthrough", raw_code_offset)
                edges.append(edge)
                _validate_target(edge, offsets, code_size, add_violation)
        elif instruction.flow in (
            FLOW_BRANCH,
            FLOW_COND_BRANCH,
            FLOW_LEAVE,
            FLOW_SWITCH,
        ):
            for target in instruction.branch_targets:
                edge = _edge(
                    instruction, target, _edge_kind(instruction), raw_code_offset
                )
                edges.append(edge)
                _validate_target(edge, offsets, code_size, add_violation)
            if instruction.flow in (FLOW_COND_BRANCH, FLOW_SWITCH):
                if next_offset >= code_size:
                    add_violation(
                        "fallthrough_out_of_range",
                        "conditional branch has no in-body fallthrough",
                        instruction.offset,
                        next_offset,
                    )
                else:
                    edge = _edge(
                        instruction, next_offset, "fallthrough", raw_code_offset
                    )
                    edges.append(edge)
                    _validate_target(edge, offsets, code_size, add_violation)
        elif instruction.flow == FLOW_JMP:
            # jmp is decoded so its boundary is known, but it is intentionally
            # outside the subset whose control flow can be proven in-method.
            pass

    # EH sections are laid out after the code, aligned to four bytes.
    if header.more_sections:
        section_pos = _align4(raw_code_offset + code_size) - file_offset
        while True:
            if section_pos + 4 > len(data):
                error = error or "truncated exception handling section header"
                add_violation("truncated_eh_section", error)
                break
            section_raw_offset = file_offset + section_pos
            kind = data[section_pos]
            data_size = data[section_pos + 1]
            if not (kind & COR_ILMETHOD_SECT_EH_TABLE):
                error = error or "unsupported exception handling section kind"
                add_violation(
                    "unsupported_eh_section",
                    error,
                    edge=CilEdge(0, 0, "eh", section_raw_offset, section_raw_offset),
                )
                break
            if kind & COR_ILMETHOD_SECT_FAT_FORMAT:
                clause_size = 24
                fat = True
            else:
                clause_size = 12
                fat = False
            section_end = section_pos + 4 + data_size
            if section_end > len(data):
                error = error or "truncated exception handling section"
                add_violation("truncated_eh_section", error)
                break
            if data_size % clause_size:
                add_violation(
                    "invalid_eh_section_size",
                    "exception handling section size is not a multiple of its clause size",
                    edge=CilEdge(0, 0, "eh", section_raw_offset, section_raw_offset),
                )
            clause_count = data_size // clause_size
            for clause_index in range(clause_count):
                clause_pos = section_pos + 4 + clause_index * clause_size
                region = _parse_eh_clause(
                    data,
                    clause_pos,
                    clause_index=len(regions),
                    fat=fat,
                    file_offset=file_offset,
                    raw_code_offset=raw_code_offset,
                )
                regions.append(region)
            body_end = max(body_end, file_offset + section_end)
            if not (kind & COR_ILMETHOD_SECT_MORE_SECTS):
                break
            section_pos = _align4(section_end) - file_offset

    if error is None and body_end > file_offset + len(data):
        error = "truncated method body"
        add_violation("truncated_body", error)

    # Clamp the extent to bytes that actually belong to this method.  On a
    # malformed/truncated body, this keeps the raw interval useful and bounded.
    if body_end < file_offset:
        body_end = file_offset
    body_end = min(body_end, file_offset + len(data))
    extent = CilMethodExtent(
        rva=rva,
        file_offset=file_offset,
        header_size=header_size,
        code_start=raw_code_offset,
        code_end=min(raw_code_offset + code_size, file_offset + len(data)),
        body_start=file_offset,
        body_end=body_end,
    )

    _validate_exception_regions(
        regions, instructions, offsets, code_size, raw_code_offset, add_violation
    )

    unique_violations: Dict[Tuple[Any, ...], CilViolation] = {}
    for violation in violations:
        key = (
            violation.kind,
            violation.source_offset,
            violation.target_offset,
            violation.region_index,
            violation.other_region_index,
        )
        unique_violations.setdefault(key, violation)
    ordered_violations = tuple(
        sorted(unique_violations.values(), key=_violation_sort_key)
    )
    ordered_edges = tuple(
        sorted(
            edges, key=lambda edge: (edge.source_offset, edge.target_offset, edge.kind)
        )
    )

    view = CilControlFlowView(
        method=method,
        method_rid=method_rid,
        method_token=method_token,
        rva=rva,
        file_offset=file_offset,
        extent=extent,
        header=header,
        instructions=tuple(instructions),
        edges=ordered_edges,
        exception_regions=tuple(regions),
        violations=ordered_violations,
        unsupported_instructions=tuple(unsupported),
        error=error,
    )
    if strict and not view.integrity_proven:
        raise CilIntegrityError(view)
    return view


analyze_method_body = parse_method_body
parse = parse_method_body
validate_method_body = parse_method_body
inspect_method_body = parse_method_body


def _decode_instructions(
    code: bytes,
    *,
    raw_code_offset: int,
    rva: Optional[int],
    add_violation: Any,
) -> List[CilInstruction]:
    instructions: List[CilInstruction] = []
    offset = 0
    while offset < len(code):
        start = offset
        first = code[offset]
        opcode_value = first
        opcode_size = 1
        if first == 0xFE:
            if offset + 1 >= len(code):
                add_violation(
                    "truncated_opcode", "truncated two-byte opcode", offset, offset
                )
                break
            opcode_value = 0xFE00 | code[offset + 1]
            opcode_size = 2
        opcode = OPCODES.get(opcode_value)
        if opcode is None:
            raw = code[offset : offset + opcode_size]
            instructions.append(
                CilInstruction(
                    offset=offset,
                    size=opcode_size,
                    opcode=opcode_value,
                    name="<unsupported>",
                    operand=None,
                    operand_size=0,
                    raw_offset=raw_code_offset + offset,
                    rva=(rva + offset if rva is not None else None),
                    flow=FLOW_UNSUPPORTED,
                    raw=raw,
                    unsupported=True,
                )
            )
            add_violation(
                "unsupported_instruction",
                "unsupported CIL opcode 0x%04x" % opcode_value,
                offset,
                offset,
            )
            break

        operand_size = _operand_size(opcode.operand, code, offset + opcode_size)
        if operand_size is None:
            add_violation(
                "truncated_instruction",
                "truncated operand for " + opcode.name,
                offset,
                offset,
            )
            break
        end = offset + opcode_size + operand_size
        if end > len(code):
            add_violation(
                "truncated_instruction",
                "truncated operand for " + opcode.name,
                offset,
                offset,
            )
            break

        operand_start = offset + opcode_size
        operand: Any
        branch_targets: Tuple[int, ...] = ()
        if opcode.operand == OPERAND_NONE:
            operand = None
        elif opcode.operand == OPERAND_SHORT_I:
            operand = _i8(code, operand_start)
        elif opcode.operand == OPERAND_SHORT_VAR:
            operand = code[operand_start]
        elif opcode.operand == OPERAND_VAR:
            operand = _u16(code, operand_start)
        elif opcode.operand == OPERAND_I:
            operand = _i32(code, operand_start)
        elif opcode.operand == OPERAND_I8:
            operand = struct.unpack_from("<q", code, operand_start)[0]
        elif opcode.operand == OPERAND_SHORT_R:
            operand = struct.unpack_from("<f", code, operand_start)[0]
        elif opcode.operand == OPERAND_R:
            operand = struct.unpack_from("<d", code, operand_start)[0]
        elif opcode.operand in _BRANCH_OPERANDS:
            delta = (
                _i8(code, operand_start)
                if opcode.operand == OPERAND_BR_SHORT
                else _i32(code, operand_start)
            )
            operand = delta
            branch_targets = (end + delta,)
        elif opcode.operand == OPERAND_SWITCH:
            count = _u32(code, operand_start)
            if count > (len(code) - (operand_start + 4)) // 4:
                add_violation(
                    "truncated_instruction", "truncated switch table", offset, offset
                )
                break
            deltas = [
                struct.unpack_from("<i", code, operand_start + 4 + index * 4)[0]
                for index in range(count)
            ]
            operand = tuple(deltas)
            branch_targets = tuple(end + delta for delta in deltas)
        else:
            operand = _u32(code, operand_start)

        raw = code[start:end]
        instruction = CilInstruction(
            offset=offset,
            size=end - offset,
            opcode=opcode.opcode,
            name=opcode.name,
            operand=operand,
            operand_size=operand_size,
            raw_offset=raw_code_offset + offset,
            rva=(rva + offset if rva is not None else None),
            flow=opcode.flow,
            raw=raw,
            branch_targets=branch_targets,
            unsupported=opcode.unsupported,
        )
        instructions.append(instruction)
        if opcode.unsupported:
            add_violation(
                "unsupported_instruction",
                "unsupported CIL instruction " + opcode.name,
                offset,
                offset,
            )
        offset = end

    return instructions


def _operand_size(operand_kind: str, code: bytes, operand_offset: int) -> Optional[int]:
    if operand_kind == OPERAND_NONE:
        return 0
    if operand_kind in (OPERAND_SHORT_I, OPERAND_SHORT_VAR, OPERAND_BR_SHORT):
        return 1
    if operand_kind in (OPERAND_VAR,):
        return 2
    if operand_kind in (
        OPERAND_I,
        OPERAND_SHORT_R,
        OPERAND_BR,
        OPERAND_STRING,
        OPERAND_SIG,
        OPERAND_METHOD,
        OPERAND_FIELD,
        OPERAND_TYPE,
        OPERAND_TOKEN,
    ):
        return 4
    if operand_kind == OPERAND_I8 or operand_kind == OPERAND_R:
        return 8
    if operand_kind == OPERAND_SWITCH:
        if operand_offset + 4 > len(code):
            return None
        count = _u32(code, operand_offset)
        if count > (len(code) - operand_offset - 4) // 4:
            return None
        return 4 + count * 4
    return None


def _edge_kind(instruction: CilInstruction) -> str:
    if instruction.flow == FLOW_LEAVE:
        return "leave"
    if instruction.flow == FLOW_SWITCH:
        return "switch"
    if instruction.flow == FLOW_COND_BRANCH:
        return "conditional"
    return "branch"


def _edge(
    instruction: CilInstruction, target: int, kind: str, raw_code_offset: int
) -> CilEdge:
    return CilEdge(
        source_offset=instruction.offset,
        target_offset=target,
        kind=kind,
        source_raw_offset=instruction.raw_offset,
        target_raw_offset=raw_code_offset + target,
        source_instruction=instruction.offset,
        opcode=instruction.name,
        conditional=kind in ("conditional", "switch"),
    )


def _validate_target(
    edge: CilEdge, offsets: Set[int], code_size: int, add_violation: Any
) -> None:
    target = edge.target_offset
    if target < 0 or target >= code_size:
        add_violation(
            "branch_out_of_range",
            "branch target 0x%x is outside code range [0, 0x%x)" % (target, code_size),
            edge.source_offset,
            target,
            edge=edge,
        )
        return
    if target not in offsets:
        add_violation(
            "branch_into_instruction",
            "branch target 0x%x is not an instruction boundary" % target,
            edge.source_offset,
            target,
            edge=edge,
        )


def _validate_branch_targets(
    instructions: Sequence[CilInstruction],
    offsets: Set[int],
    code_size: int,
    raw_code_offset: int,
    add_violation: Any,
) -> None:
    # Resolution and validation are performed while constructing edges.  This
    # pass intentionally remains separate so callers can use it on decoded
    # instruction lists too.
    for instruction in instructions:
        for target in instruction.branch_targets:
            edge = _edge(instruction, target, _edge_kind(instruction), raw_code_offset)
            _validate_target(edge, offsets, code_size, add_violation)


def _parse_eh_clause(
    data: bytes,
    clause_pos: int,
    *,
    clause_index: int,
    fat: bool,
    file_offset: int,
    raw_code_offset: int,
) -> CilExceptionRegion:
    if fat:
        flags = _u32(data, clause_pos)
        try_start = _u32(data, clause_pos + 4)
        try_length = _u32(data, clause_pos + 8)
        handler_start = _u32(data, clause_pos + 12)
        handler_length = _u32(data, clause_pos + 16)
        class_token_or_filter = _u32(data, clause_pos + 20)
    else:
        flags = _u16(data, clause_pos)
        try_start = _u16(data, clause_pos + 2)
        try_length = data[clause_pos + 4]
        handler_start = _u16(data, clause_pos + 5)
        handler_length = data[clause_pos + 7]
        class_token_or_filter = _u32(data, clause_pos + 8)

    kind = _classify_clause(flags)
    assert kind is not None
    try_end = try_start + try_length
    handler_end = handler_start + handler_length
    if kind == "filter":
        filter_start: Optional[int] = class_token_or_filter
        filter_end: Optional[int] = handler_start
        class_token: Optional[int] = None
    else:
        filter_start = None
        filter_end = None
        class_token = class_token_or_filter if kind == "catch" else None

    return CilExceptionRegion(
        index=clause_index,
        flags=flags,
        kind=kind,
        try_start=try_start,
        try_end=try_end,
        handler_start=handler_start,
        handler_end=handler_end,
        filter_start=filter_start,
        filter_end=filter_end,
        class_token=class_token,
        filter_offset=(class_token_or_filter if kind == "filter" else None),
        raw_offset=file_offset + clause_pos,
        raw_try_start=raw_code_offset + try_start,
        raw_try_end=raw_code_offset + try_end,
        raw_handler_start=raw_code_offset + handler_start,
        raw_handler_end=raw_code_offset + handler_end,
        raw_filter_start=(
            raw_code_offset + filter_start if filter_start is not None else None
        ),
        raw_filter_end=(
            raw_code_offset + filter_end if filter_end is not None else None
        ),
    )


def _range_valid(start: int, end: int, code_size: int) -> bool:
    return 0 <= start < end <= code_size


def _validate_exception_regions(
    regions: Sequence[CilExceptionRegion],
    instructions: Sequence[CilInstruction],
    offsets: Set[int],
    code_size: int,
    raw_code_offset: int,
    add_violation: Any,
) -> None:
    by_offset = {instruction.offset: instruction for instruction in instructions}
    for region in regions:
        kind_bits = region.flags & 0x07
        known_bits = (
            COR_ILEXCEPTION_CLAUSE_FILTER
            | COR_ILEXCEPTION_CLAUSE_FINALLY
            | COR_ILEXCEPTION_CLAUSE_FAULT
            | COR_ILEXCEPTION_CLAUSE_DUPLICATE
        )
        if (region.flags & ~known_bits) or kind_bits not in (0, 1, 2, 4):
            add_violation(
                "unsupported_eh_clause",
                "unsupported exception clause flags 0x%x" % region.flags,
                region.try_start,
                region.try_end,
                region_index=region.index,
            )
        if not _range_valid(region.try_start, region.try_end, code_size):
            add_violation(
                "invalid_try_range",
                "protected region is outside code or empty",
                region.try_start,
                region.try_end,
                region_index=region.index,
            )
        if not _range_valid(region.handler_start, region.handler_end, code_size):
            add_violation(
                "invalid_handler_range",
                "handler region is outside code or empty",
                region.handler_start,
                region.handler_end,
                region_index=region.index,
            )
        if region.try_start not in offsets:
            add_violation(
                "eh_boundary_not_instruction",
                "protected region start is not an instruction boundary",
                region.try_start,
                region.try_start,
                region_index=region.index,
            )
        if region.try_end != code_size and region.try_end not in offsets:
            add_violation(
                "eh_boundary_not_instruction",
                "protected region end is not an instruction boundary",
                region.try_end,
                region.try_end,
                region_index=region.index,
            )
        if region.handler_start not in offsets:
            add_violation(
                "eh_boundary_not_instruction",
                "handler region start is not an instruction boundary",
                region.handler_start,
                region.handler_start,
                region_index=region.index,
            )
        if region.handler_end != code_size and region.handler_end not in offsets:
            add_violation(
                "eh_boundary_not_instruction",
                "handler region end is not an instruction boundary",
                region.handler_end,
                region.handler_end,
                region_index=region.index,
            )
        if region.try_end > region.handler_start:
            add_violation(
                "try_handler_overlap",
                "protected region overlaps its own handler",
                region.try_start,
                region.handler_start,
                region_index=region.index,
            )
        if region.kind == "filter":
            assert region.filter_start is not None and region.filter_end is not None
            if (
                region.filter_start < region.try_end
                or region.filter_start >= region.filter_end
            ):
                add_violation(
                    "invalid_filter_range",
                    "filter must follow the protected region and precede its handler",
                    region.filter_start,
                    region.filter_end,
                    region_index=region.index,
                )
            if region.filter_start not in offsets:
                add_violation(
                    "eh_boundary_not_instruction",
                    "filter start is not an instruction boundary",
                    region.filter_start,
                    region.filter_start,
                    region_index=region.index,
                )
            final = _last_instruction_ending_at(instructions, region.filter_end)
            if final is None or final.name != "endfilter":
                add_violation(
                    "missing_endfilter",
                    "filter region does not end with endfilter",
                    region.filter_start,
                    region.filter_end,
                    region_index=region.index,
                )
        elif region.kind in ("finally", "fault"):
            final = _last_instruction_ending_at(instructions, region.handler_end)
            if final is None or final.name != "endfinally":
                add_violation(
                    "missing_endfinally",
                    region.kind + " region does not end with endfinally",
                    region.handler_start,
                    region.handler_end,
                    region_index=region.index,
                )

    # All structural EH intervals must be laminar (disjoint or strictly
    # nested).  A partial overlap is the signature of crossed handlers and is
    # rejected even when each individual range is otherwise in-bounds.
    intervals: List[Tuple[int, int, str, int]] = []
    for region in regions:
        intervals.append((region.try_start, region.try_end, "try", region.index))
        intervals.append(
            (region.handler_start, region.handler_end, "handler", region.index)
        )
        if region.filter_start is not None and region.filter_end is not None:
            intervals.append(
                (region.filter_start, region.filter_end, "filter", region.index)
            )
    for i, first in enumerate(intervals):
        for second in intervals[i + 1 :]:
            if first[3] == second[3]:
                # The three pieces of one clause are checked independently
                # above (try/handler must be ordered and filter has its own
                # position rule).
                continue
            exact_overlap = first[0] == second[0] and first[1] == second[1]
            shared_try = exact_overlap and first[2] == "try" and second[2] == "try"
            same_try_handlers = (
                first[2] == "handler"
                and second[2] == "handler"
                and regions[first[3]].try_range == regions[second[3]].try_range
            )
            overlapping_handlers_for_one_try = same_try_handlers and _overlaps(
                first[0], first[1], second[0], second[1]
            )
            if (
                (exact_overlap and not shared_try)
                or overlapping_handlers_for_one_try
                or _partial_overlap(first[0], first[1], second[0], second[1])
            ):
                kind = (
                    "handler_overlap"
                    if "handler" in (first[2], second[2])
                    else "eh_region_overlap"
                )
                add_violation(
                    kind,
                    "%s [0x%x,0x%x) partially overlaps %s [0x%x,0x%x)"
                    % (first[2], first[0], first[1], second[2], second[0], second[1]),
                    max(first[0], second[0]),
                    min(first[1], second[1]),
                    region_index=first[3],
                    other_region_index=second[3],
                )

    # A clause cannot straddle another clause's region boundary: its try,
    # filter, and handler must all be inside the same enclosing regions.  The
    # one exception is a run of clauses that intentionally share one try block
    # (for example multiple catch handlers).
    for region in regions:
        pieces = [("try", region.try_start, region.try_end)]
        if region.filter_start is not None and region.filter_end is not None:
            pieces.append(("filter", region.filter_start, region.filter_end))
        pieces.append(("handler", region.handler_start, region.handler_end))
        for other in regions:
            if other.index == region.index:
                continue
            other_pieces = [("try", other.try_start, other.try_end)]
            if other.filter_start is not None and other.filter_end is not None:
                other_pieces.append(("filter", other.filter_start, other.filter_end))
            other_pieces.append(("handler", other.handler_start, other.handler_end))
            for other_name, other_start, other_end in other_pieces:
                if other_name == "try" and (other.try_start, other.try_end) == (
                    region.try_start,
                    region.try_end,
                ):
                    continue
                contained = []
                for _, start, end in pieces:
                    contained.append(other_start <= start and end <= other_end)
                if any(contained) and not all(contained):
                    add_violation(
                        "eh_clause_crosses_region",
                        "clause %d straddles the boundary of %s for clause %d"
                        % (region.index, other_name, other.index),
                        max(other_start, region.try_start),
                        min(other_end, region.handler_end),
                        region_index=region.index,
                        other_region_index=other.index,
                    )
                    break

    # A handler may only be entered through EH dispatch.  Branches from a
    # different region into an instruction in a handler are not representable
    # safely in this read-only subset.
    for region in regions:
        handler = by_offset.get(region.handler_start)
        if handler is None:
            continue
        for source in instructions:
            if not (region.handler_start <= source.offset < region.handler_end):
                continue
            for target in source.branch_targets:
                if region.handler_start <= target < region.handler_end:
                    continue
                # Explicit external branches out of a handler are legal only
                # with leave; conditional/ordinary branches can escape the
                # handler and are rejected.
                if (
                    source.flow
                    not in (FLOW_LEAVE, FLOW_RETURN, FLOW_THROW, FLOW_ENDFINALLY)
                    and target not in offsets
                ):
                    add_violation(
                        "invalid_handler_edge",
                        "handler control flow leaves through a non-boundary target",
                        source.offset,
                        target,
                        region_index=region.index,
                    )


def _last_instruction_ending_at(
    instructions: Sequence[CilInstruction], offset: int
) -> Optional[CilInstruction]:
    for instruction in instructions:
        if instruction.next_offset == offset:
            return instruction
    return None


def _partial_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    if a_start == b_start or a_end == b_end:
        return False
    return (a_start < b_start < a_end < b_end) or (b_start < a_start < b_end < a_end)


def _overlaps(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def _violation_sort_key(violation: CilViolation) -> Tuple[Any, ...]:
    return (
        violation.source_offset if violation.source_offset is not None else -1,
        violation.target_offset if violation.target_offset is not None else -1,
        violation.kind,
        violation.region_index if violation.region_index is not None else -1,
        violation.other_region_index
        if violation.other_region_index is not None
        else -1,
    )


def _clr_data(source: Any) -> Any:
    if hasattr(source, "net"):
        return source.net
    return source


def _read_pe_bytes(pe: Any, rva: int, size: int) -> bytes:
    try:
        data = pe.get_data(rva, size)
    except Exception as exc:  # pefile raises different errors by version
        raise errors.dnFormatError(
            "unable to read method body at RVA 0x%x: %s" % (rva, exc)
        )
    return bytes(data or b"")


def _available_from_rva(pe: Any, rva: int) -> int:
    try:
        offset = pe.get_offset_from_rva(rva)
        raw = getattr(pe, "__data__", None)
        if raw is not None:
            return max(0, len(raw) - offset)
    except Exception:
        pass
    return 0x1000000


def _pe_body_bytes(pe: Any, rva: int) -> bytes:
    """Read a body without trusting its declared size for allocation."""
    first = _read_pe_bytes(pe, rva, 1)
    if not first:
        raise errors.dnFormatError("unable to read method header at RVA 0x%x" % rva)
    if (first[0] & 0x03) == COR_ILMETHOD_TINY_FORMAT:
        needed = 1 + (first[0] >> 2)
        return _read_pe_bytes(pe, rva, needed)
    header = _read_pe_bytes(pe, rva, 12)
    if len(header) < 12:
        return header
    raw_flags = _u16(header, 0)
    header_size = ((raw_flags >> 12) & 0x0F) * 4
    if header_size < 12:
        header_size = 12
    code_size = _u32(header, 4)
    needed = header_size + code_size
    # Read the code plus a section header.  EH section lengths are then used
    # to grow the read window only as far as the method actually declares.
    available = _available_from_rva(pe, rva)
    total = min(needed + 4, available)
    data = _read_pe_bytes(pe, rva, total)
    if not (raw_flags & COR_ILMETHOD_FAT_MORE_SECTS):
        return data

    section_pos = _align4(needed)
    while True:
        if section_pos + 4 > total:
            total = min(section_pos + 4, available)
            data = _read_pe_bytes(pe, rva, total)
            if section_pos + 4 > len(data):
                return data
        kind = data[section_pos]
        data_size = data[section_pos + 1]
        section_end = section_pos + 4 + data_size
        if section_end > total:
            total = min(section_end, available)
            data = _read_pe_bytes(pe, rva, total)
            if section_end > len(data):
                return data
        if not (kind & COR_ILMETHOD_SECT_MORE_SECTS):
            return data
        section_pos = _align4(section_end)


def read_method_body(
    source: Any,
    method: Optional[Any] = None,
    *,
    rid: Optional[int] = None,
    strict: bool = False,
) -> CilControlFlowView:
    """Read and analyze one MethodDef from a dnPE or ClrData object.

    The method may be supplied as a MethodDefRow or by its 1-based row id.
    No assembly is loaded and no IL is executed.
    """
    if isinstance(method, int):
        if (method & 0xFF000000) == 0x06000000:
            rid = method & 0x00FFFFFF
        else:
            rid = method
        method = None

    clr = _clr_data(source)
    pe = _source_pe(source)
    tables = getattr(clr, "mdtables", None)
    if tables is None or getattr(tables, "MethodDef", None) is None:
        raise errors.dnFormatError("no MethodDef table")
    table = tables.MethodDef
    if method is None:
        if rid is None:
            raise TypeError("method or rid is required")
        method = table.get_with_row_index(rid)
        if method is None:
            raise errors.dnFormatError("MethodDef row %d is unavailable" % rid)
    if rid is None:
        try:
            rid = table.rows.index(method) + 1
        except ValueError:
            rid = None
    token = 0x06000000 | rid if rid is not None else None

    rva = getattr(method, "Rva", 0) or 0
    if not rva:
        raise errors.dnFormatError("MethodDef has no body RVA")
    try:
        file_offset = pe.get_offset_from_rva(rva)
    except Exception as exc:
        raise errors.dnFormatError("unable to map method RVA 0x%x: %s" % (rva, exc))
    data = _pe_body_bytes(pe, rva)
    return parse_method_body(
        data,
        method=method,
        method_rid=rid,
        method_token=token,
        rva=rva,
        file_offset=file_offset,
        strict=strict,
    )


def _source_pe(source: Any) -> Any:
    clr = _clr_data(source)
    return (
        getattr(source, "_pe", None)
        or getattr(clr, "_pe", None)
        or getattr(source, "pe", None)
        or source
    )


def _failed_view(
    method: Optional[Any], rid: Optional[int], exc: Exception, source: Any = None
) -> CilMethodRecord:
    rva = getattr(method, "Rva", 0) or 0
    file_offset = 0
    if source is not None and rva:
        try:
            file_offset = _source_pe(source).get_offset_from_rva(rva)
        except Exception:
            file_offset = 0
    extent = None
    if rva:
        extent = CilMethodExtent(
            rva=rva,
            file_offset=file_offset,
            header_size=0,
            code_start=file_offset,
            code_end=file_offset,
            body_start=file_offset,
            body_end=file_offset,
        )
    return CilMethodRecord(
        method=method,
        method_rid=rid,
        method_token=(0x06000000 | rid if rid is not None else None),
        rva=rva,
        file_offset=file_offset,
        extent=extent,
        view=None,
        error=str(exc),
    )


def iter_method_records(
    source: Any, *, include_without_body: bool = True
) -> Iterator[CilMethodRecord]:
    """Yield one isolated record per MethodDef.

    A malformed body is represented by a record with ``error`` set; iteration
    never lets it prevent later methods from being examined.
    """
    clr = _clr_data(source)
    tables = getattr(clr, "mdtables", None)
    if tables is None or getattr(tables, "MethodDef", None) is None:
        return
    table = tables.MethodDef
    for index, method in enumerate(table.rows):
        rid = index + 1
        if method is None:
            if include_without_body:
                yield CilMethodRecord(
                    method=None,
                    method_rid=rid,
                    method_token=0x06000000 | rid,
                    rva=0,
                    file_offset=0,
                    extent=None,
                    view=None,
                    error="MethodDef row is unavailable",
                )
            continue
        if not (getattr(method, "Rva", 0) or 0):
            if include_without_body:
                yield CilMethodRecord(
                    method=method,
                    method_rid=rid,
                    method_token=0x06000000 | rid,
                    rva=0,
                    file_offset=0,
                    extent=None,
                    view=None,
                    error=None,
                )
            continue
        try:
            # read_method_body needs a source that exposes the CLR tables.
            view = read_method_body(source, method, rid=rid)
            yield CilMethodRecord(
                method=method,
                method_rid=rid,
                method_token=view.method_token,
                rva=view.rva,
                file_offset=view.file_offset,
                extent=view.extent,
                view=view,
                error=view.error,
            )
        except Exception as exc:
            yield _failed_view(method, rid, exc, source)


def iter_method_bodies(
    source: Any, *, only_valid: bool = False
) -> Iterator[CilControlFlowView]:
    """Yield decoded views, skipping MethodDefs that have no body."""
    for record in iter_method_records(source, include_without_body=False):
        if record.view is None:
            continue
        if only_valid and not record.view.integrity_proven:
            continue
        yield record.view


def method_body_map(source: Any) -> Dict[Any, CilControlFlowView]:
    """Map MethodDef row objects to views (invalid bodies included)."""
    result: Dict[Any, CilControlFlowView] = {}
    for record in iter_method_records(source, include_without_body=False):
        if record.method is not None and record.view is not None:
            result[record.method] = record.view
    return result


def method_extent_map(source: Any) -> Dict[Any, CilMethodExtent]:
    """Map MethodDef row objects to raw body byte intervals."""
    result: Dict[Any, CilMethodExtent] = {}
    for record in iter_method_records(source, include_without_body=False):
        if record.method is not None and record.extent is not None:
            result[record.method] = record.extent
    return result


def method_body_token_map(source: Any) -> Dict[int, CilControlFlowView]:
    """Map MethodDef tokens (0x06xxxxxx) to views."""
    result: Dict[int, CilControlFlowView] = {}
    for record in iter_method_records(source, include_without_body=False):
        if record.method_token is not None and record.view is not None:
            result[record.method_token] = record.view
    return result


def method_extent_token_map(source: Any) -> Dict[int, CilMethodExtent]:
    """Map MethodDef tokens (0x06xxxxxx) to raw body byte intervals."""
    result: Dict[int, CilMethodExtent] = {}
    for record in iter_method_records(source, include_without_body=False):
        if record.method_token is not None and record.extent is not None:
            result[record.method_token] = record.extent
    return result
