"""Test the pypdf._retention module."""

from io import BytesIO
from itertools import pairwise

import pytest

from pypdf import PdfReader, PdfWriter, RetentionPlanner
from pypdf._retention import ObjectId
from pypdf.generic import (
    ArrayObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    TextStringObject,
)


def _shared_parent_pdf() -> bytes:
    """Two pages that share one indirect /Resources dictionary."""
    writer = PdfWriter()
    page1 = writer.add_blank_page(200, 200)
    page2 = writer.add_blank_page(200, 200)
    shared_resources = writer._add_object(
        DictionaryObject(
            {NameObject("/ProcSet"): ArrayObject([NameObject("/PDF"), NameObject("/Text")])}
        )
    )
    page1[NameObject("/Resources")] = shared_resources
    page2[NameObject("/Resources")] = shared_resources
    stream = BytesIO()
    writer.write(stream)
    return stream.getvalue()


def _cross_page_root_pdf() -> bytes:
    """Outline items hanging off the document root point across both pages."""
    writer = PdfWriter()
    writer.add_blank_page(200, 200)
    writer.add_blank_page(200, 200)
    writer.add_outline_item("Investigation A", 0)
    writer.add_outline_item("Investigation B", 1)
    writer._add_object(TextStringObject("unreferenced scratch object"))
    stream = BytesIO()
    writer.write(stream)
    return stream.getvalue()


def _reader(data: bytes) -> PdfReader:
    return PdfReader(BytesIO(data))


def _page_id(reader: PdfReader, page_index: int) -> ObjectId:
    reference = reader.pages[page_index].indirect_reference
    return ObjectId(reference.idnum, reference.generation)


def _shared_resources_id(reader: PdfReader) -> ObjectId:
    reference = reader.pages[0].raw_get("/Resources")
    assert isinstance(reference, IndirectObject)
    return ObjectId(reference.idnum, reference.generation)


def test_shared_parent_object_is_retained_with_single_entry():
    data = _shared_parent_pdf()
    reader = _reader(data)
    plan = RetentionPlanner(reader).keep_page(0).plan()

    shared = _shared_resources_id(reader)
    page1 = _page_id(reader, 0)
    page2 = _page_id(reader, 1)

    assert shared in plan.must_keep
    assert page1 in plan.must_keep
    assert page2 not in plan.must_keep
    assert page2 in plan.safely_releasable
    assert plan.is_retained(shared.idnum, shared.generation)
    assert not plan.is_retained(page2.idnum, page2.generation)

    shared_ranges = [r for r in plan.byte_ranges if ObjectId(r.idnum, r.generation) == shared]
    assert len(shared_ranges) == 1


def test_shared_parent_object_counted_once_for_two_entries():
    data = _shared_parent_pdf()
    reader = _reader(data)
    plan = RetentionPlanner(reader).keep_page(0).keep_page(1).plan()

    shared = _shared_resources_id(reader)
    assert shared in plan.must_keep
    assert _page_id(reader, 0) in plan.must_keep
    assert _page_id(reader, 1) in plan.must_keep

    shared_ranges = [r for r in plan.byte_ranges if ObjectId(r.idnum, r.generation) == shared]
    assert len(shared_ranges) == 1
    assert plan.retained_byte_count == sum(span.length for span in plan.merged_byte_ranges())


def test_parent_chain_is_safely_releasable():
    data = _shared_parent_pdf()
    reader = _reader(data)
    plan = RetentionPlanner(reader).keep_page(0).plan()

    catalog = reader.trailer["/Root"]
    catalog = reader.trailer.raw_get("/Root")
    assert ObjectId(catalog.idnum, catalog.generation) in plan.safely_releasable
    parent = reader.pages[0].raw_get("/Parent")
    assert ObjectId(parent.idnum, parent.generation) in plan.safely_releasable


def test_cross_page_root_closure_spans_pages():
    data = _cross_page_root_pdf()
    reader = _reader(data)
    plan = RetentionPlanner(reader).keep(reader.trailer["/Root"]).plan()

    page_ids = {_page_id(reader, 0), _page_id(reader, 1)}
    assert page_ids <= plan.must_keep

    catalog = reader.trailer["/Root"].get_object()
    root = reader.trailer.raw_get("/Root")
    assert ObjectId(root.idnum, root.generation) in plan.must_keep
    catalog = root.get_object()
    outlines = catalog.raw_get("/Outlines")
    assert ObjectId(outlines.idnum, outlines.generation) in plan.must_keep
    first_item = outlines.get_object().raw_get("/First")
    assert ObjectId(first_item.idnum, first_item.generation) in plan.must_keep

    releasable_text = [
        object_id
        for object_id in plan.safely_releasable
        if isinstance(
            reader.get_object(IndirectObject(object_id.idnum, object_id.generation, reader)),
            TextStringObject,
        )
    ]
    assert len(releasable_text) == 1

    # Every retained object of this uncompressed sample owns a byte range.
    assert len(plan.byte_ranges) == len(plan.must_keep)


@pytest.mark.parametrize("sample_builder", [_shared_parent_pdf, _cross_page_root_pdf])
def test_byte_ranges_reconcile_with_file_bytes(sample_builder):
    data = sample_builder()
    reader = _reader(data)
    plan = RetentionPlanner(reader).keep(reader.trailer.raw_get("/Root")).plan()

    for byte_range in plan.byte_ranges:
        assert reader.xref[byte_range.generation][byte_range.idnum] == byte_range.start
        header = f"{byte_range.idnum} {byte_range.generation} obj".encode()
        assert data[byte_range.start : byte_range.start + len(header)] == header
        assert data[byte_range.end - len(b"endobj") : byte_range.end] == b"endobj"
        assert byte_range.end <= len(data)

    spans = plan.merged_byte_ranges()
    for previous, current in pairwise(spans):
        assert previous.end <= current.start
    assert plan.retained_byte_count == sum(span.length for span in spans)


def test_manual_declaration_independently_adds_objects():
    data = _shared_parent_pdf()
    reader = _reader(data)
    shared = _shared_resources_id(reader)

    declared_only = RetentionPlanner(reader).declare(shared.idnum, shared.generation).plan()
    assert declared_only.must_keep == {shared}
    assert _page_id(reader, 0) in declared_only.safely_releasable

    page1 = _page_id(reader, 0)
    page2 = _page_id(reader, 1)
    combined = RetentionPlanner(reader).keep_page(0).declare(page2.idnum, page2.generation).plan()
    assert {page1, page2, shared} <= combined.must_keep


def test_keep_accepts_pages_and_indirect_objects():
    data = _shared_parent_pdf()
    reader = _reader(data)
    via_page = RetentionPlanner(reader).keep(reader.pages[0]).plan()
    via_reference = RetentionPlanner(reader).keep(reader.pages[0].indirect_reference).plan()
    assert via_page.must_keep == via_reference.must_keep
    assert via_page.byte_ranges == via_reference.byte_ranges


def test_planning_is_read_only_and_repeatable():
    data = _shared_parent_pdf()
    reader = _reader(data)
    planner = RetentionPlanner(reader).keep_page(0)
    first = planner.plan()
    second = planner.plan()
    assert first.must_keep == second.must_keep
    assert first.safely_releasable == second.safely_releasable
    assert first.byte_ranges == second.byte_ranges
    assert reader.stream.getvalue() == data
