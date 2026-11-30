from __future__ import annotations

from io import BytesIO

import pytest

from dissect.cstruct import (
    EvidenceError,
    VersionClaim,
    collect_evidence,
    compare_layouts,
)
from dissect.cstruct.cstruct import cstruct


@pytest.fixture
def claims() -> list[VersionClaim]:
    cs = cstruct()
    cs.load(
        """
        struct record_v1 {
            uint32  magic;
            uint16  flags;
            uint16  legacy_tail;
        };

        struct record_v2 {
            uint32  magic;
            uint16  flags;
            uint32  extended_tail;
        };
        """
    )

    return [
        VersionClaim("v1", cs.record_v1, condition=lambda data: data[4:6] == b"\x01\x00"),
        VersionClaim("v2", cs.record_v2, condition=lambda data: data[4:6] == b"\x02\x00"),
    ]


def test_compare_layouts(claims: list[VersionClaim]) -> None:
    layout = compare_layouts(claims)

    assert layout.version_names == ("v1", "v2")
    assert [field._name for field in layout.shared_fields] == ["magic", "flags"]
    assert layout.shared_size == 6

    exclusive = {field.name: field.versions for field in layout.exclusive_fields}
    assert exclusive == {
        "legacy_tail": ("v1",),
        "extended_tail": ("v2",),
    }


def test_collect_evidence_identifies_single_version(claims: list[VersionClaim]) -> None:
    segment_v1 = b"\x37\x13\x00\x00" + b"\x01\x00" + b"\xab\xcd"

    report = collect_evidence(claims, segment_v1)

    assert report.identified is True
    assert report.identified_version == "v1"
    assert report.fields == {"magic": 0x1337, "flags": 1}
    assert report.values_for("v1") == {"magic": 0x1337, "flags": 1, "legacy_tail": 0xCDAB}
    assert report.values_for("v2") is None
    assert [field.name for field in report.exclusive("v1")] == ["legacy_tail"]
    assert report.unexplained_tail == b""
    assert report.missing_conditions == ()
    assert report.ambiguous is False


def test_collect_evidence_unknown_version_keeps_raw_tail(claims: list[VersionClaim]) -> None:
    # Two homemade segments with the same shared prefix but version-specific tails.
    # Neither carries a version marker the conditions recognize, so the layout version
    # must stay unknown instead of being read against the latest (v2) layout.
    segment_one = b"\x37\x13\x00\x00" + b"\x09\x00" + b"\xab\xcd"
    segment_two = b"\x38\x13\x00\x00" + b"\x09\x00" + b"\xab\xcd\xef\xbe"

    for segment in (segment_one, segment_two):
        report = collect_evidence(claims, segment)

        assert report.identified is False
        assert report.identified_version is None
        assert report.structure is None
        assert report.fields == {"magic": int.from_bytes(segment[:4], "little"), "flags": 9}
        # No version-specific field ever receives a fabricated value.
        assert "legacy_tail" not in report.fields
        assert "extended_tail" not in report.fields
        assert report.values_for("v1") is None
        assert report.values_for("v2") is None
        # The differing tails remain raw, uninterpreted evidence.
        assert report.unexplained_tail == segment[6:]
        assert report.data == segment
        assert {result.state for result in report.version_results} == {"rejected"}


def test_collect_evidence_accepts_stream_without_consuming_it(claims: list[VersionClaim]) -> None:
    stream = BytesIO(b"\x37\x13\x00\x00" + b"\x02\x00" + b"\x78\x56\x34\x12")

    report = collect_evidence(claims, stream)

    assert report.identified_version == "v2"
    assert report.values_for("v2") == {
        "magic": 0x1337,
        "flags": 2,
        "extended_tail": 0x12345678,
    }
    assert stream.tell() == 0


def test_collect_evidence_ambiguous_match_falls_back_to_shared(claims: list[VersionClaim]) -> None:
    ambiguous_claims = [
        VersionClaim("v1", claims[0].structure, condition=lambda data: True),
        VersionClaim("v2", claims[1].structure, condition=lambda data: True),
    ]
    segment = b"\x37\x13\x00\x00" + b"\x09\x00" + b"\xab\xcd"

    report = collect_evidence(ambiguous_claims, segment)

    assert report.ambiguous is True
    assert report.identified is False
    assert report.structure is None
    assert report.fields == {"magic": 0x1337, "flags": 9}
    assert report.unexplained_tail == b"\xab\xcd"


def test_collect_evidence_reports_missing_and_erroring_conditions(claims: list[VersionClaim]) -> None:
    def broken_condition(data: bytes) -> bool:
        raise RuntimeError("condition unavailable")

    broken_claims = [
        VersionClaim("v1", claims[0].structure, condition=None),
        VersionClaim("v2", claims[1].structure, condition=broken_condition),
    ]
    segment = b"\x37\x13\x00\x00" + b"\x09\x00" + b"\xab\xcd"

    report = collect_evidence(broken_claims, segment)

    assert report.identified is False
    assert report.missing_conditions == ("v1", "v2")
    states = {result.claim.name: result.state for result in report.version_results}
    assert states == {"v1": "unconditioned", "v2": "error"}
    error_result = next(result for result in report.version_results if result.claim.name == "v2")
    assert error_result.error == "condition unavailable"
    assert report.unexplained_tail == b"\xab\xcd"


def test_collect_evidence_failed_parse_falls_back_to_shared(claims: list[VersionClaim]) -> None:
    # v2 needs 10 bytes; give it only the 6-byte shared prefix. The condition still
    # matches, but parsing must not produce a half-read tail.
    short_segment = b"\x37\x13\x00\x00" + b"\x02\x00"

    report = collect_evidence(claims, short_segment)

    assert report.identified is False
    assert report.structure is None
    assert report.fields == {"magic": 0x1337, "flags": 2}
    assert report.unexplained_tail == b""
    states = {result.claim.name: result.state for result in report.version_results}
    assert states == {"v1": "rejected", "v2": "error"}


def test_collect_evidence_truncated_below_shared_prefix_raises(claims: list[VersionClaim]) -> None:
    # Even an unknown version needs the full shared prefix; shorter input cannot be read.
    with pytest.raises(Exception):  # noqa: PT011, B017
        collect_evidence(claims, b"\x00\x00")


def test_invalid_claims_raise() -> None:
    with pytest.raises(EvidenceError, match="At least one"):
        collect_evidence([], b"")

    cs = cstruct()
    cs.load("struct only { uint32 a; };")
    claim = VersionClaim("x", cs.only, condition=lambda data: True)
    with pytest.raises(EvidenceError, match="Duplicate version name"):
        collect_evidence([claim, VersionClaim("x", cs.only)], b"")


def test_shared_fields_require_matching_offsets() -> None:
    cs_a = cstruct()
    cs_a.load("struct a { uint32 x; uint32 y; };")
    cs_b = cstruct()
    cs_b.load("struct b { uint32 x; uint16 y; uint16 z; };")

    claims = [
        VersionClaim("a", cs_a.a, condition=lambda data: True),
        VersionClaim("b", cs_b.b, condition=lambda data: False),
    ]
    layout = compare_layouts(claims)

    assert [field._name for field in layout.shared_fields] == ["x"]
    assert layout.shared_size == 4
    assert {field.name: field.versions for field in layout.exclusive_fields} == {
        "y": ("a", "b"),
        "z": ("b",),
    }
