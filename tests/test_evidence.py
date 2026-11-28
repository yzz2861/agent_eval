from __future__ import annotations

import io
from typing import TYPE_CHECKING

import pytest

from dissect.cstruct import EvidenceStatus, read_evidence

if TYPE_CHECKING:
    from dissect.cstruct import cstruct

RING_DEFINITION = """
struct ring_sample {
    uint8 count;
    uint16 values[count];
    uint8 trailer;
};
"""


def _ring_data(cs: cstruct) -> bytes:
    return cs.ring_sample(count=3, values=[0x1111, 0x2222, 0x3333], trailer=0xAA).dumps()


def test_evidence_complete(cs: cstruct) -> None:
    cs.load(RING_DEFINITION)
    data = _ring_data(cs)

    result = cs.ring_sample.read_evidence(data)

    assert result.complete
    assert not result.truncated
    assert result.status is EvidenceStatus.COMPLETE
    assert result.last_verified == result.end == len(data)
    assert result.last_verified_element.path == "ring_sample.trailer"
    assert result.values == {"count": 3, "values": [0x1111, 0x2222, 0x3333], "trailer": 0xAA}
    assert result.value.count == 3
    assert result.value.values == [0x1111, 0x2222, 0x3333]


def test_evidence_truncated_prefix(cs: cstruct) -> None:
    """A controlled, back-solved sample must report the last verifiable value position."""
    cs.load(RING_DEFINITION)
    data = _ring_data(cs)

    result = cs.ring_sample.read_evidence(data[:4])

    # ``count`` and the first array element are complete. The next element starts in the
    # available data but needs the missing tail, while the rest is definitely undefined.
    assert result.truncated
    assert result.status is EvidenceStatus.UNKNOWN
    assert result.last_verified == 3
    assert result.last_verified_offset == 3
    assert result.last_verified_element.path == "ring_sample.values[0]"
    assert result.completed_names == ["ring_sample.count", "ring_sample.values[0]"]
    assert result.unknown_paths == ["ring_sample.values[1]"]
    assert result.undefined_paths == ["ring_sample.values[2]", "ring_sample.trailer"]
    assert result.completed_values == {"ring_sample.count": 3, "ring_sample.values[0]": 0x1111}
    assert [element.status for element in result.elements] == [
        EvidenceStatus.COMPLETE,
        EvidenceStatus.COMPLETE,
        EvidenceStatus.UNKNOWN,
        EvidenceStatus.UNDEFINED,
        EvidenceStatus.UNDEFINED,
    ]
    assert result.values == {"count": 3, "values": [0x1111]}
    assert result.value.count == 3
    assert result.value.values == [0x1111]
    assert result.tail_bytes == b"\x22"
    assert result.undefined_ranges == [(5, 8)]


def test_evidence_unknown_dependency(cs: cstruct) -> None:
    """An element whose size depends on a missing header field is unknown, not undefined."""
    cs.load(
        """
        struct dependent {
            uint8 count;
            uint8 length;
            uint16 values[length];
            uint32 trailer;
        };
        """
    )
    data = cs.dependent(count=1, length=1, values=[0x1234], trailer=0xDEADBEEF).dumps()

    result = cs.dependent.read_evidence(data[:1])

    assert result.last_verified == 1
    assert result.completed_names == ["dependent.count"]
    assert [element.path for element in result.undefined] == ["dependent.length"]
    assert "dependent.values" in result.unknown_paths
    assert "dependent.trailer" in result.unknown_paths
    assert result.values == {"count": 1}


def test_evidence_char_tail(cs: cstruct) -> None:
    cs.load("""
    struct tail {
        uint32 magic;
        char data[EOF];
    };
    struct fixed_tail {
        uint32 magic;
        char data[4];
    };
    """)
    data = cs.tail(magic=0x12345678, data=b"hello").dumps()

    assert cs.tail.read_evidence(data).complete
    assert cs.tail.read_evidence(data).value.data == b"hello"

    fixed_data = cs.fixed_tail(magic=0x12345678, data=b"test").dumps()
    result = cs.fixed_tail.read_evidence(fixed_data[:6])
    assert result.status is EvidenceStatus.UNKNOWN
    assert result.last_verified == 4
    assert result.completed_names == ["fixed_tail.magic"]
    assert result.unknown_paths == ["fixed_tail.data"]
    assert result.unknown[0].data == b"te"
    assert result.values == {"magic": 0x12345678, "data": b"te"}


def test_evidence_nested_and_bitfields(cs: cstruct) -> None:
    cs.load(
        """
        struct child {
            uint8 a;
            uint16 b;
        };
        struct parent {
            uint8 count;
            child items[count];
            uint16 tail;
        };
        struct bits {
            uint8 low : 3;
            uint8 high : 5;
            uint16 value;
        };
        """
    )
    data = cs.parent(count=2, items=[cs.child(a=1, b=2), cs.child(a=3, b=4)], tail=5).dumps()
    result = cs.parent.read_evidence(data[:5])

    assert result.last_verified == 4
    assert result.completed_names == ["parent.count", "parent.items[0]"]
    assert result.unknown_paths == ["parent.items[1]"]
    assert result.undefined_paths == ["parent.tail"]
    assert result.completed[1].value.b == 2

    bit_data = cs.bits(low=5, high=31, value=0xABCD).dumps()
    bit_result = cs.bits.read_evidence(bit_data[:2])
    assert bit_result.complete is False
    assert bit_result.last_verified == 1
    assert bit_result.completed_values == {"bits.low": 5, "bits.high": 31}
    assert bit_result.unknown_paths == ["bits.value"]


def test_evidence_aliases_and_stream_offset(cs: cstruct) -> None:
    cs.load(RING_DEFINITION)
    data = _ring_data(cs)
    stream = io.BytesIO(b"prefix" + data[:4])
    stream.seek(6)

    result = cs.ring_sample.read(stream, evidence=True)

    assert result.offset == 6
    assert result.last_verified == 9
    assert cs.ring_sample.evidence(data[:4]).last_verified == 3
    assert cs.ring_sample.read_with_evidence(data[:4]).last_verified == 3
    assert cs.ring_sample.read_partial(data[:4]).last_verified == 3
    assert cs.read_evidence("ring_sample", data[:4]).last_verified == 3
    assert cs.evidence("ring_sample", data[:4]).last_verified == 3
    assert read_evidence(cs.ring_sample, data[:4], offset=10).last_verified == 13


def test_normal_read_path_is_unchanged(cs: cstruct) -> None:
    cs.load(RING_DEFINITION)
    data = _ring_data(cs)

    assert cs.ring_sample(data).values == [0x1111, 0x2222, 0x3333]
    with pytest.raises(EOFError):
        cs.ring_sample(data[:4])
    with pytest.raises(EOFError):
        cs.ring_sample.read(data[:4])
