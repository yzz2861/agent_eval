from __future__ import annotations

import io
from pathlib import Path

import pytest

from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.evtx.c_evtx import c_evtx
from dissect.eventlog.index import ARCH_EVT, ARCH_EVTX, OfflineIndex, detect_architecture

MERGED_NAME = "EvidApp"


def _data_path(filename: str) -> Path:
    return Path(__file__).parent.joinpath("_data", filename)


def _patched_evidence(tmp_path: Path, source_name: str, needle: str) -> Path:
    """Return a same-length binary patch so record sizes and offsets stay valid."""
    source = _data_path(source_name).read_bytes()
    assert len(MERGED_NAME) == len(needle)
    patched = source.replace(needle.encode("utf-16-le"), MERGED_NAME.encode("utf-16-le"))
    assert patched != source
    destination = tmp_path / source_name
    destination.write_bytes(patched)
    return destination


@pytest.fixture
def evidence_pair(tmp_path: Path) -> tuple[Path, Path]:
    evt_path = _patched_evidence(tmp_path, "TestLog.evt", "TestApp")
    evtx_path = _patched_evidence(tmp_path, "TestLogX.evtx", "Channel")
    return evt_path, evtx_path


def _build_index(paths: tuple[Path, Path], reverse: bool) -> OfflineIndex:
    index = OfflineIndex()
    ordered = reversed(paths) if reverse else paths
    for path in ordered:
        index.add_evidence(path)
    return index


@pytest.mark.parametrize("reverse", [False, True], ids=["evt_first", "evtx_first"])
def test_import_order_merges_display_name_but_keeps_provenance(
    evidence_pair: tuple[Path, Path], reverse: bool
) -> None:
    index = _build_index(evidence_pair, reverse)

    assert MERGED_NAME in index.display_names()
    variants = index.variants_for_display_name(MERGED_NAME)
    assert {variant.architecture_id for variant in variants} == {ARCH_EVT, ARCH_EVTX}
    assert {variant.display_name for variant in variants} == {MERGED_NAME}

    by_architecture = {variant.architecture_id: variant for variant in variants}
    evt_variant = by_architecture[ARCH_EVT]
    evtx_variant = by_architecture[ARCH_EVTX]

    # Same displayed name, different on-disk framing for the two architectures.
    assert evt_variant.raw_bytes != evtx_variant.raw_bytes
    assert evt_variant.value_type == "wchar"
    assert evtx_variant.value_type == "BXML_NAME"
    assert evt_variant.raw_bytes.endswith(b"\x00\x00")
    assert evtx_variant.raw_bytes[:8] != evt_variant.raw_bytes[:8]

    occurrences = index.occurrences_for_display_name(MERGED_NAME)
    assert len(occurrences) == 6
    assert {occurrence.architecture_id for occurrence in occurrences} == {ARCH_EVT, ARCH_EVTX}

    evidence_rows = {row["architecture_id"]: row for row in index.evidence()}
    assert set(evidence_rows) == {ARCH_EVT, ARCH_EVTX}
    for occurrence in occurrences:
        assert occurrence.evidence_id == evidence_rows[occurrence.architecture_id]["evidence_id"]

    index.close()


def test_reversed_import_is_identical_to_forward_import(evidence_pair: tuple[Path, Path]) -> None:
    forward = _build_index(evidence_pair, reverse=False)
    reversed_index = _build_index(evidence_pair, reverse=True)

    assert forward.display_names() == reversed_index.display_names()

    forward_occurrences = [
        (
            occurrence.architecture_id,
            occurrence.evidence_id,
            occurrence.record_identifier,
            occurrence.record_offset,
            occurrence.name_offset,
        )
        for occurrence in forward.occurrences_for_display_name(MERGED_NAME)
    ]
    reversed_occurrences = [
        (
            occurrence.architecture_id,
            occurrence.evidence_id,
            occurrence.record_identifier,
            occurrence.record_offset,
            occurrence.name_offset,
        )
        for occurrence in reversed_index.occurrences_for_display_name(MERGED_NAME)
    ]
    assert forward_occurrences == reversed_occurrences

    forward.close()
    reversed_index.close()


def test_physical_locations_read_back_the_indexed_raw_bytes(evidence_pair: tuple[Path, Path]) -> None:
    evt_path, evtx_path = evidence_pair
    index = OfflineIndex()
    evt_id = index.add_evidence(evt_path)
    evtx_id = index.add_evidence(evtx_path)
    raw_by_evidence = {evt_id: evt_path.read_bytes(), evtx_id: evtx_path.read_bytes()}

    for variant in index.variants_for_display_name(MERGED_NAME):
        occurrences = index.occurrences_for_variant(variant.variant_id)
        assert occurrences
        for occurrence in occurrences:
            physical = raw_by_evidence[occurrence.evidence_id][
                occurrence.name_offset : occurrence.name_offset + len(variant.raw_bytes)
            ]
            assert physical == variant.raw_bytes

    index.close()


def test_evt_one_name_maps_to_many_records(evidence_pair: tuple[Path, Path]) -> None:
    evt_path, _ = evidence_pair
    index = OfflineIndex()
    index.add_evidence(evt_path)

    variants = index.variants_for_display_name(MERGED_NAME)
    assert len(variants) == 1
    occurrences = index.occurrences_for_variant(variants[0].variant_id)
    assert [occurrence.record_identifier for occurrence in occurrences] == ["1", "2", "3", "4", "5"]
    assert len({occurrence.record_offset for occurrence in occurrences}) == 5
    index.close()


def test_dirty_evt_uses_resolved_header_and_valid_offsets() -> None:
    index = OfflineIndex()
    evidence_id = index.add_evidence(_data_path("TestLog-dirty.evt"))
    raw = _data_path("TestLog-dirty.evt").read_bytes()

    occurrences = [
        occurrence
        for occurrence in index.occurrences_for_display_name("TestApp")
        if occurrence.evidence_id == evidence_id and occurrence.name_kind == "source_name"
    ]
    assert [occurrence.record_identifier for occurrence in occurrences] == ["1", "2", "3", "4", "5"]
    for occurrence in occurrences:
        record = c_evt.EVENTLOGRECORD(io.BytesIO(raw[occurrence.record_offset:]))
        assert str(record.RecordNumber) == occurrence.record_identifier
        assert 0 <= occurrence.name_offset < len(raw)

    index.close()


def test_parsing_specification_and_architecture_identity_are_preserved(
    evidence_pair: tuple[Path, Path],
) -> None:
    evt_path, evtx_path = evidence_pair
    index = OfflineIndex()
    index.add_evidence(evt_path)
    index.add_evidence(evtx_path)

    evt_identity = index.architecture_identity(ARCH_EVT)
    evtx_identity = index.architecture_identity(ARCH_EVTX)
    assert evt_identity["parser"] == "dissect.eventlog.evt.Evt"
    assert evtx_identity["parser"] == "dissect.eventlog.evtx.Evtx"
    assert evt_identity["record_unit"] == "EVENTLOGRECORD"
    assert evtx_identity["record_unit"] == "EVTX_RECORD"
    assert evt_identity["parsing_spec"]["name_value_type"] == "wchar"
    assert evtx_identity["parsing_spec"]["name_value_type"] == "BXML_NAME"
    assert evt_identity["parsing_spec"]["record_number_field"] == "RecordNumber"
    assert evtx_identity["parsing_spec"]["record_number_field"] == "record_id"

    for variant in index.variants_for_display_name(MERGED_NAME):
        assert variant.parsing_spec["name_encoding"] == "utf-16-le"
        assert variant.parsing_spec["name_kind"] == variant.name_kind
        assert variant.parsing_spec["record_header"]

    index.close()


def test_detect_architecture(evidence_pair: tuple[Path, Path]) -> None:
    evt_path, evtx_path = evidence_pair
    with evt_path.open("rb") as evt_stream, evtx_path.open("rb") as evtx_stream:
        assert detect_architecture(evt_stream) == ARCH_EVT
        assert detect_architecture(evtx_stream) == ARCH_EVTX


def test_index_persists_to_disk(tmp_path: Path, evidence_pair: tuple[Path, Path]) -> None:
    database_path = tmp_path / "names.sqlite"
    with OfflineIndex(database_path) as index:
        index.add_evidence(evidence_pair[0])
        index.add_evidence(evidence_pair[1])

    reopened = OfflineIndex(database_path)
    assert MERGED_NAME in reopened.display_names()
    assert len(reopened.occurrences_for_display_name(MERGED_NAME)) == 6
    reopened.close()


def test_record_offsets_match_parser_record_headers(evidence_pair: tuple[Path, Path]) -> None:
    evt_path, evtx_path = evidence_pair
    evt_data = evt_path.read_bytes()
    evtx_data = evtx_path.read_bytes()

    index = OfflineIndex()
    index.add_evidence(evt_path)
    index.add_evidence(evtx_path)

    evt_offsets = {
        occurrence.record_identifier: occurrence.record_offset
        for occurrence in index.occurrences_for_display_name(MERGED_NAME)
        if occurrence.architecture_id == ARCH_EVT
    }
    for record_identifier, record_offset in evt_offsets.items():
        record = c_evt.EVENTLOGRECORD(io.BytesIO(evt_data[record_offset:]))
        assert str(record.RecordNumber) == record_identifier

    evtx_header = c_evtx.EVTX_HEADER(io.BytesIO(evtx_data))
    evtx_offsets = {
        occurrence.record_identifier: occurrence.record_offset
        for occurrence in index.occurrences_for_display_name(MERGED_NAME)
        if occurrence.architecture_id == ARCH_EVTX
    }
    for record_identifier, record_offset in evtx_offsets.items():
        chunk_offset = record_offset - evtx_header.header_block_size
        record = c_evtx.EVTX_RECORD(io.BytesIO(evtx_data[record_offset:]))
        assert record.signature == 0x2A2A
        assert str(record.record_id) == record_identifier
        assert chunk_offset >= 0

    index.close()
