from __future__ import annotations

import pytest

from dissect.cstruct.exception import ValidationCycleError, ValidationError
from dissect.cstruct.validate import (
    ByteRange,
    ChecksumSpec,
    DerivedSpec,
    FieldSpec,
    Phase,
    ReadPlan,
    ReadKind,
    ReadPlanner,
    ResourceBudget,
)


def firmware_fields(declared_length: int) -> list[FieldSpec]:
    """Layout of a minimal firmware image: untrusted length, data, trailing checksum."""
    return [
        FieldSpec("length", 0, 4),
        FieldSpec("data", 4, declared_length),
        FieldSpec("checksum", 4 + declared_length, 4),
    ]


def firmware_checksum(declared_length: int) -> ChecksumSpec:
    return ChecksumSpec(
        name="fw",
        field="checksum",
        covers=ByteRange(4, declared_length),
        algorithm="crc32",
        references=("length",),
    )


def phase_by_name(plan: ReadPlan, name: str) -> Phase:
    return next(phase for phase in plan.phases if phase.name == name)


def test_untrusted_length_within_budget() -> None:
    declared_length = 16
    image_size = 4 + declared_length + 4
    planner = ReadPlanner(image_size, ResourceBudget(max_region_bytes=4096, max_total_bytes=8192))
    plan = planner.build(
        firmware_fields(declared_length),
        [firmware_checksum(declared_length)],
        [DerivedSpec("entry_count", ("data",))],
    )

    assert plan.status == "ok"
    assert plan.problems == ()
    assert [phase.name for phase in plan.phases] == ["layout", "checksum-values", "verify:fw", "consume"]
    assert all(phase.allowed for phase in plan.phases)

    # The untrusted length is a layout read: allowed first, but its value is not trusted.
    layout = phase_by_name(plan, "layout")
    assert [read.name for read in layout.reads] == ["length", "data", "checksum"]
    assert all(read.kind is ReadKind.LAYOUT for read in layout.reads)

    # The checksum value is read before any covered byte is consumed.
    values = phase_by_name(plan, "checksum-values")
    assert [read.name for read in values.reads] == ["checksum"]
    assert values.reads[0].kind is ReadKind.CHECKSUM
    assert values.reads[0].byte_range == ByteRange(20, 4)

    # Verification reads the covered range speculatively, gated on bounds and budget evidence.
    verify = phase_by_name(plan, "verify:fw")
    assert [read.byte_range for read in verify.reads] == [ByteRange(4, 16)]
    assert all(read.kind is ReadKind.COVERED for read in verify.reads)
    assert {evidence.id for evidence in verify.requires} == {"bounds:fw", "budget:fw", "value:fw"}
    assert verify.provides == ("verified:fw",)

    # Covered data and derived values are only usable once verified:fw holds.
    consume = phase_by_name(plan, "consume")
    assert [evidence.id for evidence in consume.requires] == ["verified:fw"]
    derived_reads = [read for read in consume.reads if read.kind is ReadKind.DERIVED]
    assert [read.name for read in derived_reads] == ["entry_count"]


def test_untrusted_length_exceeds_budget() -> None:
    declared_length = 0xFFFFFF00
    image_size = 64
    planner = ReadPlanner(image_size, ResourceBudget(max_region_bytes=4096, max_total_bytes=8192))
    plan = planner.build(firmware_fields(declared_length), [firmware_checksum(declared_length)])

    assert plan.status == "blocked"

    # The layout phase itself is allowed: the length field may be read, just not trusted.
    layout = phase_by_name(plan, "layout")
    assert not layout.allowed  # data/checksum offsets derived from the huge length fall outside the image
    length_evidence = next(e for e in layout.requires if e.id == "bounds:length")
    assert length_evidence.satisfied

    # The checksum value sits at an offset derived from the untrusted length: outside the image.
    values = phase_by_name(plan, "checksum-values")
    assert not values.allowed
    assert not values.requires[0].satisfied

    # The covered range may not be consumed: bounds and budget evidence do not hold.
    verify = phase_by_name(plan, "verify:fw")
    assert not verify.allowed
    unmet = {e.id for e in verify.requires if not e.satisfied}
    assert unmet == {"bounds:fw", "budget:fw", "value:fw"}

    # Consumption stays blocked behind the missing verified:fw evidence.
    consume = phase_by_name(plan, "consume")
    assert not consume.allowed

    assert any("budget:fw" in problem for problem in plan.problems)
    assert "UNMET" in plan.describe()


def test_checksum_value_never_in_excluded_range() -> None:
    # Header checksum covers the header including its own value field.
    fields = [
        FieldSpec("magic", 0, 4),
        FieldSpec("version", 4, 4),
        FieldSpec("checksum", 8, 4),
    ]
    spec = ChecksumSpec("hdr", field="checksum", covers=ByteRange(0, 12), algorithm="sum16")
    plan = ReadPlanner(image_size=12).build(fields, [spec])

    assert plan.status == "ok"

    # The checksum value bytes are carved out of every covered (deferred) read.
    covered = list(plan.iter_reads(ReadKind.COVERED))
    assert covered
    for read in covered:
        assert not read.byte_range.overlaps(ByteRange(8, 4))
    assert {read.byte_range for read in covered} == {ByteRange(0, 8)}

    # The value itself is scheduled as an early checksum read, before verification.
    values = phase_by_name(plan, "checksum-values")
    assert values.reads[0].byte_range == ByteRange(8, 4)
    verify = phase_by_name(plan, "verify:hdr")
    assert plan.phases.index(values) < plan.phases.index(verify)
    assert any("carved out" in note for note in verify.notes)


def test_cross_checksums_cannot_be_sorted() -> None:
    # Each checksum's coverage parameter (the other length field) lies inside the other
    # checksum's covered range, so neither may be verified first.
    fields = [
        FieldSpec("len_a", 0, 4),
        FieldSpec("cksum_a", 4, 4),
        FieldSpec("len_b", 8, 4),
        FieldSpec("cksum_b", 12, 4),
        FieldSpec("blob_a", 16, 8),
        FieldSpec("blob_b", 24, 8),
    ]
    checksums = [
        ChecksumSpec("a", field="cksum_a", covers=ByteRange(8, 16), references=("len_a",)),
        ChecksumSpec("b", field="cksum_b", covers=ByteRange(0, 8), references=("len_b",)),
    ]
    with pytest.raises(ValidationCycleError, match="cannot be topologically sorted"):
        ReadPlanner(image_size=32).build(fields, checksums)


def test_self_referential_coverage_is_a_cycle() -> None:
    fields = [FieldSpec("length", 0, 4), FieldSpec("checksum", 4, 4)]
    spec = ChecksumSpec("self", field="checksum", covers=ByteRange(0, 4), references=("length",))
    with pytest.raises(ValidationCycleError):
        ReadPlanner(image_size=8).build(fields, [spec])


def test_checksum_ordering_by_dependency() -> None:
    # inner's coverage parameter lives in outer's covered range: outer must verify first.
    fields = [
        FieldSpec("outer_len", 0, 4),
        FieldSpec("inner_len", 4, 4),
        FieldSpec("cksum_inner", 8, 4),
        FieldSpec("cksum_outer", 12, 4),
        FieldSpec("blob", 16, 16),
    ]
    checksums = [
        ChecksumSpec("inner", field="cksum_inner", covers=ByteRange(16, 16), references=("inner_len",)),
        ChecksumSpec("outer", field="cksum_outer", covers=ByteRange(4, 8)),
    ]
    plan = ReadPlanner(image_size=32).build(fields, checksums)

    assert plan.status == "ok"
    names = [phase.name for phase in plan.phases]
    assert names.index("verify:outer") < names.index("verify:inner")
    inner = phase_by_name(plan, "verify:inner")
    assert "verified:outer" in {evidence.id for evidence in inner.requires}


def test_unknown_references_rejected() -> None:
    with pytest.raises(ValidationError, match="unknown field"):
        ReadPlanner(image_size=8).build(
            [FieldSpec("checksum", 0, 4)],
            [ChecksumSpec("bad", field="missing", covers=ByteRange(0, 4))],
        )
    with pytest.raises(ValidationError, match="unknown field"):
        ReadPlanner(image_size=8).build(
            [FieldSpec("checksum", 0, 4)],
            [ChecksumSpec("bad", field="checksum", covers=ByteRange(0, 4), references=("nope",))],
        )
    with pytest.raises(ValidationError, match="unknown field"):
        ReadPlanner(image_size=8).build([FieldSpec("a", 0, 4)], [], [DerivedSpec("d", ("b",))])


def test_describe_lists_evidence_per_phase() -> None:
    plan = ReadPlanner(image_size=24).build(firmware_fields(16), [firmware_checksum(16)])
    text = plan.describe()
    assert "phase 0 'layout' [allowed]" in text
    assert "phase 3 'consume' [allowed]" in text
    assert "requires [ok ] verified:fw" in text
    assert "read checksum checksum [20,24)" in text
