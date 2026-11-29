"""Tests for the static crop-safety audit."""

from io import BytesIO
from typing import Any

import pytest

from pypdf import CropVisibility, PdfReader, PdfWriter, verify_crop_safety
from pypdf.generic import (
    ArrayObject,
    ContentStream,
    DictionaryObject,
    NameObject,
    NumberObject,
    RectangleObject,
    StreamObject,
)


def _font(writer: PdfWriter) -> DictionaryObject:
    font = DictionaryObject(
        {
            NameObject("/Type"): NameObject("/Font"),
            NameObject("/Subtype"): NameObject("/Type1"),
            NameObject("/BaseFont"): NameObject("/Helvetica"),
        }
    )
    return writer._add_object(font)


def _content(writer: PdfWriter, data: bytes) -> ContentStream:
    stream = ContentStream(None, writer)
    stream.set_data(data)
    return stream


def _page_with_font(writer: PdfWriter, width: int = 300, height: int = 300) -> Any:
    page = writer.add_blank_page(width, height)
    page[NameObject("/Resources")] = DictionaryObject(
        {
            NameObject("/Font"): DictionaryObject({NameObject("/F1"): _font(writer)}),
            NameObject("/XObject"): DictionaryObject(),
        }
    )
    return page


def _add_text_page(
    writer: PdfWriter,
    texts: list[tuple[float, float, str]],
    *,
    crop: tuple[float, float, float, float] | None = None,
) -> None:
    page = _page_with_font(writer)
    if crop is not None:
        page[NameObject("/CropBox")] = RectangleObject(crop)
    parts = []
    for x, y, text in texts:
        parts.append(
            f"q 1 0 0 1 {x} {y} cm BT /F1 10 Tf 0 0 Td ({text}) Tj ET Q\n".encode()
        )
    page.replace_contents(_content(writer, b"".join(parts)))


def _add_form(
    writer: PdfWriter,
    data: bytes,
    bbox: tuple[float, float, float, float],
    *,
    matrix: tuple[float, float, float, float, float, float] | None = None,
    resources: DictionaryObject | None = None,
) -> object:
    stream = _content(writer, data)
    stream.update(
        {
            NameObject("/Type"): NameObject("/XObject"),
            NameObject("/Subtype"): NameObject("/Form"),
            NameObject("/BBox"): RectangleObject(bbox),
        }
    )
    if matrix is not None:
        stream[NameObject("/Matrix")] = ArrayObject(matrix)
    if resources is not None:
        stream[NameObject("/Resources")] = resources
    return writer._add_object(stream)


def test_clipped_text_is_reported_but_remains_in_file():
    writer = PdfWriter()
    _add_text_page(
        writer,
        [(10, 10, "SECRET"), (150, 10, "SECRET")],
        crop=(0, 0, 100, 100),
    )

    report = writer.pages[0].verify_crop_safety(["SECRET"])

    assert report.safe_for_external_release is False
    texts = [item for item in report.items if item.kind == "text"]
    assert len(texts) == 2
    assert [item.status for item in texts] == [CropVisibility.VISIBLE, CropVisibility.CLIPPED]
    assert all(item.sensitive for item in texts)
    assert all(item.present_in_file for item in texts)
    assert texts[0].bounds.left < report.visible_box.right
    assert texts[1].bounds.left > report.visible_box.right
    assert len(report.visible_sensitive_items) == 1
    assert len(report.clipped_sensitive_items) == 1
    assert "cropping is not deletion" in report.clipped_sensitive_items[0].release_blocked_reason
    assert report.items[0].present_in_file is True


def test_shared_form_is_walked_per_invocation_with_nested_transform():
    writer = PdfWriter()
    page = _page_with_font(writer)
    page[NameObject("/CropBox")] = RectangleObject([0, 0, 100, 100])

    inner = _add_form(
        writer,
        b"BT /F1 10 Tf 0 0 Td (SECRET) Tj ET",
        (0, 0, 50, 20),
    )
    outer = _add_form(
        writer,
        b"q 2 0 0 2 0 0 cm /Fm1 Do Q",
        (0, 0, 60, 40),
        matrix=(1, 0, 0, 1, 5, 0),
        resources=DictionaryObject(
            {NameObject("/XObject"): DictionaryObject({NameObject("/Fm1"): inner})}
        ),
    )
    page["/Resources"]["/XObject"][NameObject("/Fm0")] = outer
    page.replace_contents(
        _content(
            writer,
            b"q 1 0 0 1 10 10 cm /Fm0 Do Q\n"
            b"q 1 0 0 1 200 10 cm /Fm0 Do Q\n",
        )
    )

    report = page.verify_crop_safety(["SECRET"])

    texts = [item for item in report.items if item.kind == "text"]
    assert len(texts) == 2
    assert texts[0].object_path != texts[1].object_path
    assert "/Do[2]/XObject[Fm0]" in texts[0].object_path
    assert "/Do[6]/XObject[Fm0]" in texts[1].object_path
    assert "/XObject[Fm1]" in texts[0].object_path
    assert texts[0].status == CropVisibility.PARTIALLY_VISIBLE
    assert texts[1].status == CropVisibility.CLIPPED
    assert texts[1].bounds.left - texts[0].bounds.left == pytest.approx(190, abs=0.01)
    assert texts[0].bounds.top - texts[0].bounds.bottom == pytest.approx(
        texts[1].bounds.top - texts[1].bounds.bottom
    )

    outer_items = [item for item in report.items if item.kind == "form" and item.resource_name == "/Fm0"]
    assert len(outer_items) == 2
    assert outer_items[0].object_id == outer_items[1].object_id
    assert outer_items[0].object_path != outer_items[1].object_path
    assert outer_items[1].bounds.left - outer_items[0].bounds.left == pytest.approx(190, abs=0.01)

    object_report = page.verify_crop_safety(["/Fm0"])
    assert object_report.safe_for_external_release is False
    assert all(item.sensitive for item in object_report.items if "/XObject[Fm0]" in item.object_path)


def test_inherited_boxes_rotation_and_display_bounds():
    writer = PdfWriter()
    page = _page_with_font(writer, 200, 200)
    page[NameObject("/Resources")] = DictionaryObject(
        {NameObject("/Font"): DictionaryObject({NameObject("/F1"): _font(writer)})}
    )
    page[NameObject("/Contents")] = writer._add_object(
        _content(writer, b"BT /F1 10 Tf 0 0 Td (INHERIT) Tj ET")
    )
    del page[NameObject("/MediaBox")]

    pages_node = writer._root_object["/Pages"]
    pages_node[NameObject("/MediaBox")] = RectangleObject([0, 0, 200, 200])
    pages_node[NameObject("/CropBox")] = RectangleObject([0, 0, 50, 200])
    pages_node[NameObject("/Rotate")] = NumberObject(90)

    buffer = BytesIO()
    writer.write(buffer)
    buffer.seek(0)
    reader_page = PdfReader(buffer).pages[0]

    report = reader_page.verify_crop_safety(["INHERIT"])

    assert report.media_box.as_tuple() == (0.0, 0.0, 200.0, 200.0)
    assert report.crop_box.as_tuple() == (0.0, 0.0, 50.0, 200.0)
    assert report.visible_box.as_tuple() == (0.0, 0.0, 50.0, 200.0)
    assert report.rotation == 90

    item = report.items[0]
    assert item.status == CropVisibility.PARTIALLY_VISIBLE
    assert item.display_bounds is not None
    assert item.display_bounds.left == pytest.approx(item.bounds.bottom, abs=0.01)
    assert item.display_bounds.right == pytest.approx(item.bounds.top, abs=0.01)


def test_graphics_state_carries_across_content_stream_array():
    writer = PdfWriter()
    page = _page_with_font(writer)
    page[NameObject("/CropBox")] = RectangleObject([0, 0, 100, 100])
    first = _content(writer, b"q 1 0 0 1 50 0 cm")
    second = _content(writer, b"BT /F1 10 Tf 0 0 Td (SECRET) Tj ET Q")
    page[NameObject("/Contents")] = ArrayObject(
        [writer._add_object(first), writer._add_object(second)]
    )

    report = page.verify_crop_safety(["SECRET"])

    text = next(item for item in report.items if item.kind == "text")
    assert "/Contents[1]/Tj[" in text.object_path
    assert text.bounds.left > 45
    assert text.status == CropVisibility.PARTIALLY_VISIBLE


def test_tj_array_text_is_matched_as_one_item():
    writer = PdfWriter()
    page = _page_with_font(writer)
    page[NameObject("/CropBox")] = RectangleObject([0, 0, 100, 100])
    page.replace_contents(
        _content(
            writer,
            b"q 1 0 0 1 50 0 cm BT /F1 10 Tf 0 0 Td [(SE) -20 (CRET)] TJ ET Q",
        )
    )

    report = page.verify_crop_safety(["SECRET"])

    text = next(item for item in report.items if item.kind == "text")
    assert text.text == "SECRET"
    assert text.sensitive is True
    assert text.status == CropVisibility.PARTIALLY_VISIBLE


def test_missing_xobject_and_malformed_transform_stay_unknown():
    writer = PdfWriter()
    page = _page_with_font(writer)
    page[NameObject("/CropBox")] = RectangleObject([0, 0, 100, 100])
    page.replace_contents(
        _content(
            writer,
            b"/Missing Do\n"
            b"q 1 0 0 cm BT /F1 10 Tf 0 0 Td (UNKNOWN) Tj ET Q\n",
        )
    )

    report = page.verify_crop_safety(["UNKNOWN"])

    assert report.safe_for_external_release is False
    unknown = [item for item in report.items if item.status == CropVisibility.UNKNOWN]
    assert unknown
    assert any(item.kind == "unknown" for item in unknown)
    assert any(item.kind == "text" and item.text == "UNKNOWN" for item in unknown)
    assert any(item.may_be_visible is None for item in unknown)


def test_image_is_opaque_to_text_selectors_without_ocr():
    writer = PdfWriter()
    page = _page_with_font(writer)
    page[NameObject("/CropBox")] = RectangleObject([0, 0, 100, 100])
    image = StreamObject()
    image.set_data(b"")
    image.update(
        {
            NameObject("/Type"): NameObject("/XObject"),
            NameObject("/Subtype"): NameObject("/Image"),
            NameObject("/Width"): NumberObject(1),
            NameObject("/Height"): NumberObject(1),
            NameObject("/BitsPerComponent"): NumberObject(8),
            NameObject("/ColorSpace"): NameObject("/DeviceGray"),
        }
    )
    page["/Resources"]["/XObject"][NameObject("/Im0")] = writer._add_object(image)
    page.replace_contents(_content(writer, b"q 10 0 0 10 10 10 cm /Im0 Do Q\n"))

    report = page.verify_crop_safety(sensitive_text=["SECRET"])

    images = [item for item in report.items if item.kind == "image"]
    assert len(images) == 1
    assert images[0].opaque_to_text is True
    assert images[0].status == CropVisibility.VISIBLE
    assert report.safe_for_external_release is False
    assert "no OCR" in images[0].release_blocked_reason


def test_document_report_and_check_all():
    writer = PdfWriter()
    _add_text_page(writer, [(10, 10, "ONE")], crop=(0, 0, 100, 100))
    _add_text_page(writer, [(10, 10, "TWO")], crop=(0, 0, 100, 100))

    report = verify_crop_safety(writer, check_all=True)

    assert len(report.pages) == 2
    assert report.safe_for_external_release is False
    assert all(item.sensitive for item in report.items)
    assert all(page.safe_for_external_release is False for page in report.pages)
