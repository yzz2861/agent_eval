from __future__ import annotations

import pytest

from dissect.cstruct import cstruct
from tests.util import verify_compiled

ALIAS_CDEF = """
union Flags {
    struct {
        uint16 old_name:5;
        uint16 old_rest:11;
    } old_layout;
    struct {
        uint16 new_name:5;
        uint16 new_rest:11;
    } new_layout;
};

struct Event {
    uint8 tag;
    Flags flags;
    uint8 tail;
};
"""


BOUNDARY_CDEF = """
struct Boundary {
    uint8  first:8;
    uint8  second:4;
    uint8  third:4;
    uint16 fourth:12;
    uint16 fifth:4;
    uint8  tail;
};
"""


CONFLICT_CDEF = """
enum OldState : uint16 {
    OLD_OFF = 0,
    OLD_ON = 1
};

enum NewState : uint16 {
    NEW_OFF = 0,
    NEW_ON = 1
};

union FlagLayouts {
    struct {
        OldState old_state:2;
        uint16   old_rest:14;
    } old_layout;
    struct {
        NewState new_state:2;
        uint16   new_rest:14;
    } new_layout;
};

struct ConflictEvent {
    uint8 tag;
    FlagLayouts flags;
};
"""


def alias_data(endian: str) -> bytes:
    # ``old_name``/``new_name`` decode to 0b10101 in both byte orders.
    flags = b"\x15\x00" if endian == "<" else b"\xa8\x00"
    return b"\xaa" + flags + b"\xbb"


@pytest.mark.parametrize("endian", ["<", ">"])
def test_same_bitfield_aliases_share_one_physical_region(cs: cstruct, compiled: bool, endian: str) -> None:
    cs.endian = endian
    cs.load(ALIAS_CDEF, compiled=compiled)
    assert verify_compiled(cs.Event, compiled)

    field_map = cs.field_map("Event", alias_data(endian))
    old = field_map.get("flags.old_layout.old_name")
    new = field_map.get("flags.new_layout.new_name")

    assert old.value == new.value == 0b10101
    assert old.offset == new.offset == 1
    assert old.bit_start == new.bit_start
    assert old.bit_end == new.bit_end
    assert old.bits == new.bits == 5
    assert old.bit_offset == (0 if endian == "<" else 11)
    assert new.bit_offset == old.bit_offset

    regions = field_map.at(*old.span)
    assert len(regions) == 1
    region = regions[0]
    assert region.paths == ("flags.new_layout.new_name", "flags.old_layout.old_name")
    assert region.values == (0b10101, 0b10101)
    assert not region.has_conflicting_values

    # The two aliases must not be materialized as two physical entries.
    matching = [region for region in field_map.regions if region.span == old.span]
    assert len(matching) == 1
    assert field_map.aliases(old) == field_map.aliases("new_name")
    assert field_map.read(region) == alias_data(endian)[old.byte_start : old.byte_end]


@pytest.mark.parametrize("endian", ["<", ">"])
def test_field_map_is_identical_for_compiled_and_interpreted_paths(endian: str) -> None:
    maps = []
    for compiled in (True, False):
        cs = cstruct(endian=endian).load(ALIAS_CDEF, compiled=compiled)
        assert verify_compiled(cs.Event, compiled)
        maps.append(cs.field_map("Event", alias_data(endian)).to_dict())

    assert maps[0] == maps[1]


@pytest.mark.parametrize("endian", ["<", ">"])
def test_boundary_fixture_bit_offsets_and_values(cs: cstruct, compiled: bool, endian: str) -> None:
    cs.endian = endian
    cs.load(BOUNDARY_CDEF, compiled=compiled)
    assert verify_compiled(cs.Boundary, compiled)

    data = b"\xff\xab\x34\x12\x05"
    field_map = cs.Boundary.field_map(data)

    expected = {
        "<": {
            "first": (0, 8, 0xFF),
            "second": (8, 12, 0xB),
            "third": (12, 16, 0xA),
            "fourth": (16, 28, 0x234),
            "fifth": (28, 32, 0x1),
            "tail": (32, 40, 0x05),
        },
        ">": {
            "first": (0, 8, 0xFF),
            "second": (12, 16, 0xA),
            "third": (8, 12, 0xB),
            "fourth": (20, 32, 0x341),
            "fifth": (16, 20, 0x2),
            "tail": (32, 40, 0x05),
        },
    }[endian]

    for name, (start, end, value) in expected.items():
        location = field_map.get(name)
        assert (location.bit_start, location.bit_end) == (start, end)
        assert location.value == value

    # Every boundary has one and only one physical interpretation region.
    for location in field_map:
        if location.kind == "bitfield":
            assert len(field_map.at(*location.span)) == 1


def test_field_map_without_data_reports_declared_layout(cs: cstruct) -> None:
    cs.load(ALIAS_CDEF)
    field_map = cs.Event.field_map()

    old = field_map.get("flags.old_layout.old_name")
    new = field_map.get("flags.new_layout.new_name")
    assert old.value is None
    assert new.value is None
    assert old.span == new.span
    assert field_map.region(old).paths == ("flags.new_layout.new_name", "flags.old_layout.old_name")


def test_field_map_instance_entry(cs: cstruct, compiled: bool) -> None:
    cs.load(ALIAS_CDEF, compiled=compiled)
    data = alias_data("<")
    obj = cs.Event(data)

    assert obj.field_map().to_dict() == cs.field_map("Event", data).to_dict()


def test_conflicting_aliases_remain_one_physical_region(cs: cstruct) -> None:
    cs.load(CONFLICT_CDEF)
    field_map = cs.field_map("ConflictEvent", b"\x01\x01\x00")
    old = field_map.get("flags.old_layout.old_state")
    new = field_map.get("flags.new_layout.new_state")

    assert old.span == new.span
    region = field_map.region(old)
    assert region.paths == ("flags.new_layout.new_state", "flags.old_layout.old_state")
    assert region.has_conflicting_values
    assert len(field_map.at(*old.span)) == 1
