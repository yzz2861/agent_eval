import struct

import dnfile
import pytest
from dnfile import cil


def tiny(code):
    assert len(code) < 64
    return bytes([(len(code) << 2) | 0x02]) + bytes(code)


def fat(code, clauses=(), fat_clauses=False):
    header = struct.pack("<HHII", 0x300B if clauses else 0x3003, 8, len(code), 0)
    body = header + bytes(code)
    if not clauses:
        return body
    body += b"\x00" * ((-len(body)) % 4)
    if fat_clauses:
        section = bytearray([0x41, len(clauses) * 24, 0, 0])
        for clause in clauses:
            section += struct.pack("<IIIIII", *clause)
    else:
        section = bytearray([0x01, len(clauses) * 12, 0, 0])
        for (
            flags,
            try_offset,
            try_length,
            handler_offset,
            handler_length,
            token,
        ) in clauses:
            section += struct.pack(
                "<HHBHBI",
                flags,
                try_offset,
                try_length,
                handler_offset,
                handler_length,
                token,
            )
    return body + bytes(section)


def test_tiny_method_header_and_instruction_boundaries():
    view = dnfile.parse_method_body(
        tiny(b"\x00\x20\x05\x00\x00\x00\x2a"), file_offset=0x40
    )

    assert view.integrity_proven
    assert view.header is not None
    assert view.header.format == "tiny"
    assert view.header.code_size == 7
    assert view.body_start == 0x40
    assert view.body_end == 0x48
    assert view.code_start == 0x41
    assert [instruction.offset for instruction in view.instructions] == [0, 1, 6]
    assert [instruction.raw_offset for instruction in view.instructions] == [
        0x41,
        0x42,
        0x47,
    ]


def test_branch_into_instruction_middle_reports_minimal_edge_and_raw_offsets():
    # br.s at 0 jumps to IL offset 3, which is inside the five-byte ldc.i4 at 2.
    view = dnfile.parse_method_body(
        tiny(bytes([0x2B, 0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x2A])),
        method_rid=7,
        file_offset=0x100,
    )

    assert not view.integrity_proven
    assert view.first_violation is not None
    violation = view.first_violation
    assert violation.kind == "branch_into_instruction"
    assert violation.edge is not None
    assert violation.edge.edge == (0, 3)
    assert violation.raw_source_offset == 0x101
    assert violation.raw_target_offset == 0x104
    assert violation.edge.raw_source_offset == 0x101
    assert violation.edge.raw_target_offset == 0x104


def test_overlapping_handlers_report_minimal_overlap_and_raw_offsets():
    code = bytes([0x00] * 15 + [0x2A])
    clauses = [
        # (flags, tryOffset, tryLength, handlerOffset, handlerLength, token)
        (0, 0, 2, 4, 6, 0x01000000),
        (0, 2, 2, 8, 6, 0x01000000),
    ]
    view = dnfile.parse_method_body(fat(code, clauses), method_rid=8, file_offset=0x200)

    assert [region.handler_range for region in view.exception_regions] == [
        (4, 10),
        (8, 14),
    ]
    violation = view.first_violation
    assert violation is not None
    assert violation.kind == "handler_overlap"
    assert (violation.source_offset, violation.target_offset) == (8, 10)
    assert (violation.raw_source_offset, violation.raw_target_offset) == (
        0x200 + 12 + 8,
        0x200 + 12 + 10,
    )
    assert (violation.region_index, violation.other_region_index) == (0, 1)


def test_legal_multiple_exits_are_not_flattened_to_a_single_return():
    # brtrue.s branches to the second ret; fallthrough reaches the first ret.
    view = dnfile.parse_method_body(
        tiny(bytes([0x2D, 0x01, 0x2A, 0x2A])), file_offset=0x300
    )

    assert view.integrity_proven
    assert [instruction.name for instruction in view.instructions] == [
        "brtrue.s",
        "ret",
        "ret",
    ]
    assert [
        (edge.source_offset, edge.target_offset, edge.kind) for edge in view.edges
    ] == [
        (0, 2, "fallthrough"),
        (0, 3, "conditional"),
    ]


def test_unsupported_instruction_aborts_proof_without_throwing():
    view = dnfile.parse_method_body(
        tiny(bytes([0x27, 0x00, 0x00, 0x00, 0x01, 0x2A])), file_offset=0x400
    )

    assert not view.integrity_proven
    assert view.unsupported_instructions
    assert view.unsupported_instructions[0].name == "jmp"
    assert view.unsupported_instructions[0].raw_offset == 0x401


def test_unknown_opcode_is_an_explicit_unsupported_instruction():
    view = dnfile.parse_method_body(tiny(bytes([0x24, 0x2A])), file_offset=0x500)

    assert not view.integrity_proven
    assert view.first_violation is not None
    assert view.first_violation.kind == "unsupported_instruction"
    assert view.first_violation.raw_source_offset == 0x501
    assert view.unsupported_instructions[0].name == "<unsupported>"


def test_strict_parsing_raises_but_retains_evidence_on_the_error():
    with pytest.raises(dnfile.CilIntegrityError) as exc_info:
        dnfile.parse_method_body(
            tiny(bytes([0x2B, 0x01, 0x20, 0x00, 0x00, 0x00, 0x00, 0x2A])),
            file_offset=0x480,
            strict=True,
        )

    violation = exc_info.value.view.first_violation
    assert violation is not None
    assert violation.edge is not None
    assert violation.raw_target_offset == 0x484


def test_legal_finally_ends_with_endfinally():
    # try [0,4), finally handler [4,6), and a common return at 6.
    code = bytes(
        [
            0x00,
            0x00,
            0xDE,
            0x02,
            0x00,
            0xDC,
            0x2A,
        ]
    )
    view = dnfile.parse_method_body(
        fat(code, [(2, 0, 4, 4, 2, 0)]), method_rid=9, file_offset=0x600
    )

    assert view.integrity_proven
    assert view.exception_regions[0].kind == "finally"
    assert view.exception_regions[0].handler_range == (4, 6)


def test_filter_region_must_end_with_endfilter():
    code = bytes(
        [
            0x00,
            0x00,
            0xDE,
            0x08,
            0x00,
            0x16,
            0xFE,
            0x11,
            0x00,
            0x00,
            0xDE,
            0x00,
            0x00,
            0x2A,
        ]
    )
    good = fat(code, [(1, 0, 4, 8, 4, 4)])
    view = dnfile.parse_method_body(good, file_offset=0x700)
    assert view.integrity_proven
    assert view.exception_regions[0].filter_range == (4, 8)

    bad = bytearray(good)
    endfilter_offset = good.index(b"\xfe\x11")
    bad[endfilter_offset : endfilter_offset + 2] = b"\x00\x00"
    view = dnfile.parse_method_body(bytes(bad), file_offset=0x700)
    assert not view.integrity_proven
    assert any(violation.kind == "missing_endfilter" for violation in view.violations)


def test_nested_protected_region_and_handler_is_legal():
    code = bytes([0x00] * 23 + [0x2A])
    clauses = [
        (0, 0, 16, 16, 4, 0x01000000),
        (0, 2, 6, 8, 4, 0x01000000),
    ]
    view = dnfile.parse_method_body(fat(code, clauses), file_offset=0x800)

    assert view.integrity_proven
    assert [region.handler_range for region in view.exception_regions] == [
        (16, 20),
        (8, 12),
    ]


def test_multiple_catch_handlers_share_a_protected_region_legally():
    code = bytes([0x00] * 15 + [0x2A])
    clauses = [
        (0, 0, 8, 8, 4, 0x01000000),
        (0, 0, 8, 12, 4, 0x02000000),
    ]
    view = dnfile.parse_method_body(fat(code, clauses), file_offset=0x850)

    assert view.integrity_proven
    assert [region.try_range for region in view.exception_regions] == [(0, 8), (0, 8)]


def test_clause_cannot_straddle_an_enclosing_handler_boundary():
    code = bytes([0x00] * 23 + [0x2A])
    clauses = [
        (0, 0, 12, 12, 4, 0x01000000),
        (0, 12, 2, 16, 2, 0x01000000),
    ]
    view = dnfile.parse_method_body(fat(code, clauses), file_offset=0x880)

    assert not view.integrity_proven
    assert any(
        violation.kind == "eh_clause_crosses_region" for violation in view.violations
    )


def test_crossed_protected_region_is_rejected():
    code = bytes([0x00] * 23 + [0x2A])
    clauses = [
        (0, 0, 12, 12, 4, 0x01000000),
        (0, 10, 4, 16, 4, 0x01000000),
    ]
    view = dnfile.parse_method_body(fat(code, clauses), file_offset=0x900)

    assert not view.integrity_proven
    assert any(violation.kind == "eh_region_overlap" for violation in view.violations)


def test_exactly_overlapping_handlers_are_rejected():
    code = bytes([0x00] * 15 + [0x2A])
    clauses = [
        (0, 0, 2, 4, 6, 0x01000000),
        (0, 2, 2, 4, 6, 0x01000000),
    ]
    view = dnfile.parse_method_body(fat(code, clauses), file_offset=0xA00)

    assert not view.integrity_proven
    assert any(violation.kind == "handler_overlap" for violation in view.violations)


def test_handlers_for_one_try_must_be_disjoint():
    code = bytes([0x00] * 15 + [0x2A])
    clauses = [
        (0, 0, 4, 4, 6, 0x01000000),
        (0, 0, 4, 5, 2, 0x02000000),
    ]
    view = dnfile.parse_method_body(fat(code, clauses), file_offset=0xA80)

    assert not view.integrity_proven
    assert any(violation.kind == "handler_overlap" for violation in view.violations)


def test_one_bad_method_does_not_hide_later_methods_or_their_extents():
    bad_body = tiny(bytes([0x24, 0x2A]))
    good_body = tiny(bytes([0x2A]))
    image = bytearray(0x1200)
    image[0x1000 : 0x1000 + len(bad_body)] = bad_body
    image[0x1100 : 0x1100 + len(good_body)] = good_body

    class FakePE:
        def __init__(self, data):
            self.data = bytes(data)

        def get_data(self, rva, size):
            return self.data[rva : rva + size]

        def get_offset_from_rva(self, rva):
            return rva

    class Row:
        def __init__(self, rva, name):
            self.Rva = rva
            self.Name = name

    rows = [Row(0x1000, "bad"), Row(0x1100, "good")]

    class MethodTable:
        def __init__(self):
            self.rows = rows

        def get_with_row_index(self, rid):
            return self.rows[rid - 1]

    class Tables:
        def __init__(self):
            self.MethodDef = MethodTable()

    class Clr:
        def __init__(self):
            self.mdtables = Tables()
            self._pe = FakePE(image)

    records = list(cil.iter_method_records(Clr()))
    assert len(records) == 2
    assert records[0].view is not None and not records[0].integrity_proven
    assert records[0].byte_range == (0x1000, 0x1000 + len(bad_body))
    assert records[1].view is not None and records[1].integrity_proven
    assert records[1].byte_range == (0x1100, 0x1100 + len(good_body))
    assert records[1].method_token == 0x06000002
