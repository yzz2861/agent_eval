"""Tests for the read-only image usage and preservation evidence query."""

from io import BytesIO
from typing import Any

import pytest

from pypdf import PdfReader, PdfWriter
from pypdf._page import ImageFile
from pypdf.constants import ImageAttributes
from pypdf.constants import PageAttributes as PG
from pypdf.constants import Resources as RES
from pypdf.generic import (
    ArrayObject,
    DecodedStreamObject,
    DictionaryObject,
    IndirectObject,
    NameObject,
    NumberObject,
)


def _image(writer) -> IndirectObject:
    image = DecodedStreamObject()
    image.set_data(bytes([32, 64, 96, 128, 160, 192, 224, 255]))
    image[NameObject(ImageAttributes.TYPE)] = NameObject("/XObject")
    image[NameObject(ImageAttributes.SUBTYPE)] = NameObject("/Image")
    image[NameObject(ImageAttributes.WIDTH)] = NumberObject(4)
    image[NameObject(ImageAttributes.HEIGHT)] = NumberObject(2)
    image[NameObject(ImageAttributes.BITS_PER_COMPONENT)] = NumberObject(8)
    image[NameObject(ImageAttributes.COLOR_SPACE)] = NameObject("/DeviceGray")
    return writer._add_object(image)


def _resources(values: dict[str, Any]) -> DictionaryObject:
    xobjects = DictionaryObject()
    for name, reference in values.items():
        xobjects[NameObject(name)] = reference
    resources = DictionaryObject()
    resources[NameObject(RES.XOBJECT)] = xobjects
    return resources


def _set_content(writer, page, data: bytes) -> None:
    content = DecodedStreamObject()
    content.set_data(data)
    page[NameObject(PG.CONTENTS)] = writer._add_object(content)


def _form(writer, image: IndirectObject) -> IndirectObject:
    form = DecodedStreamObject()
    form.set_data(b"q 40 0 0 20 0 0 cm /Im0 Do Q")
    form[NameObject("/Type")] = NameObject("/XObject")
    form[NameObject("/Subtype")] = NameObject("/Form")
    form[NameObject("/BBox")] = ArrayObject([NumberObject(0), NumberObject(0), NumberObject(40), NumberObject(20)])
    form[NameObject("/Matrix")] = ArrayObject(
        [
            NumberObject(1),
            NumberObject(0),
            NumberObject(0),
            NumberObject(1),
            NumberObject(50),
            NumberObject(30),
        ]
    )
    form[NameObject(PG.RESOURCES)] = _resources({"/Im0": image})
    return writer._add_object(form)


def _document() -> PdfReader:
    writer = PdfWriter()
    image = _image(writer)

    first = writer.add_blank_page(width=200, height=100)
    first[NameObject(PG.RESOURCES)] = _resources({"/Im0": image})
    _set_content(
        writer,
        first,
        b"q 0 0 20 100 re W n 40 0 0 20 10 10 cm /Im0 Do Q q 40 0 0 20 10 10 cm /Im0 Do Q",
    )

    unreferenced = writer.add_blank_page(width=200, height=100)
    unreferenced[NameObject(PG.RESOURCES)] = _resources({"/Im0": image})
    _set_content(writer, unreferenced, b"q Q")

    nested = writer.add_blank_page(width=200, height=100)
    nested[NameObject(PG.RESOURCES)] = _resources({"/Fm0": _form(writer, image)})
    _set_content(writer, nested, b"/Fm0 Do")

    buffer = BytesIO()
    writer.write(buffer)
    buffer.seek(0)
    return PdfReader(buffer)


def test_each_page_reports_only_actual_image_usage():
    reader = _document()

    first = reader.pages[0].image_evidence
    assert len(first) == 2
    assert [occurrence.visible_bbox for occurrence in first] == [
        (10.0, 10.0, 20.0, 30.0),
        (10.0, 10.0, 50.0, 30.0),
    ]
    assert [occurrence.preservation_ratio for occurrence in first] == [0.25, 1.0]
    assert first.preserved_area == 800.0
    assert first.physical_preservation_ratio == pytest.approx(0.04)

    second = reader.pages[1].image_evidence
    assert len(second) == 0
    assert second.physical_preservation_ratio == 0.0
    assert len(second.unreferenced_images) == 1
    assert second.unreferenced_images[0].is_referenced is False

    third = reader.pages[2].image_evidence
    assert len(third) == 1
    occurrence = third[0]
    assert occurrence.form_path == ("/Fm0",)
    assert occurrence.resource_path == ("/Fm0", "/Im0")
    assert occurrence.visible_bbox == (50.0, 30.0, 90.0, 50.0)
    assert occurrence.preservation_ratio == 1.0


def test_shared_original_keeps_page_sets_and_overlap_reasons():
    report = _document().image_evidence

    assert len(report.images) == 1
    image = report.images[0]
    assert image.page_numbers == (0, 2)
    assert image.reuse_count == 3
    assert image.shared_original is True
    assert image.shared_page_sets == (("/Fm0/Im0", (2,)), ("/Im0", (0,)))
    assert image.common_page_numbers == ()
    assert image.intersection_reason is not None
    assert "page-set intersection" in image.intersection_reason

    assert len(image.overlaps) == 1
    overlap = image.overlaps[0]
    assert overlap.page_number == 0
    assert overlap.intersection_bbox == (10.0, 10.0, 20.0, 30.0)
    assert overlap.intersection_area == 200.0
    assert overlap.overlap_ratio == 1.0
    assert "same original raster" in overlap.reason

    assert image.total_visible_area == 1800.0
    assert image.net_visible_area == 1600.0
    assert image.storage_preservation_ratio == pytest.approx(1 / 3)


def test_document_report_lists_unreferenced_resources_separately():
    report = _document().image_evidence

    assert len(report.pages) == 3
    assert len(report.occurrences) == 3
    assert [resource.resource_path for resource in report.unreferenced_images] == [("/Im0",)]
    assert report.to_dict()["page_count"] == 3


def test_image_file_exposes_usage_view():
    reader = _document()

    top_level = ImageFile(page=reader.pages[0], image_key="/Im0")
    assert len(top_level.usages) == 3
    assert len(top_level.bboxes) == 3
    assert top_level.pages == (0, 2)
    assert len(top_level.local_usages) == 2
    assert top_level.local_pages == (0,)

    nested = ImageFile(page=reader.pages[2], image_key=("/Fm0", "/Im0"))
    assert len(nested.usages) == 3
    assert len(nested.local_usages) == 1
    assert nested.local_usages[0].visible_bbox == (50.0, 30.0, 90.0, 50.0)


def test_unconfirmed_path_never_returns_a_guessed_region():
    writer = PdfWriter()
    image = _image(writer)
    page = writer.add_blank_page(width=200, height=100)
    page[NameObject(PG.RESOURCES)] = _resources({"/Im0": image})
    _set_content(writer, page, b"q 0 0 20 20 re 2 0 0 2 0 0 cm W n /Im0 Do Q")

    buffer = BytesIO()
    writer.write(buffer)
    buffer.seek(0)
    occurrence = PdfReader(buffer).pages[0].image_evidence[0]

    assert occurrence.clip.status == "unknown"
    assert occurrence.visible_bbox is None
    assert occurrence.preservation_ratio is None
    assert occurrence.physical_preservation_ratio is None
    assert occurrence.warnings
