import struct

import pefile


def _create_forensic_sample(
    virtual_size=0x1800, size_of_raw_data=0x1000, tail=b"TAIL" + b"\xEE" * 0x3FC
):
    """Build a small PE whose file and load views are both well-formed.

    The section has more BSS than raw data, so SizeOfImage (0x3000) is larger
    than both the physical PE region (0x1400) and the trailing data appended
    after it (0x400).  The mapped image is also larger than the physical image,
    which is the condition that misled the incident report.
    """

    dos_header = bytearray(64)
    dos_header[0:2] = b"MZ"
    dos_header[60:64] = struct.pack("<I", 64)

    file_header = (
        struct.pack("<H", 0x014C)
        + struct.pack("<H", 1)
        + struct.pack("<I", 0)
        + struct.pack("<I", 0)
        + struct.pack("<I", 0)
        + struct.pack("<H", 0xE0)
        + struct.pack("<H", 0x0102)
    )

    section_alignment = 0x1000
    pointer_to_raw_data = 0x400
    virtual_address = 0x1000
    size_of_image = virtual_address + max(virtual_size, size_of_raw_data)
    size_of_image = (size_of_image + section_alignment - 1) & ~(
        section_alignment - 1
    )

    optional_header = (
        struct.pack("<H", 0x010B)
        + struct.pack("<BB", 14, 0)
        + struct.pack("<I", size_of_raw_data)
        + struct.pack("<II", 0, 0)
        + struct.pack("<I", virtual_address)
        + struct.pack("<II", virtual_address, 0)
        + struct.pack("<I", 0x400000)
        + struct.pack("<II", section_alignment, 0x200)
        + struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)
        + struct.pack("<I", 0)
        + struct.pack("<I", size_of_image)
        + struct.pack("<I", 0x200)
        + struct.pack("<I", 0)
        + struct.pack("<H", 2)
        + struct.pack("<H", 0x8100)
        + struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
        + struct.pack("<II", 0, 16)
        + b"\x00" * 128
    )
    assert len(optional_header) == 0xE0

    section_header = (
        b".text\x00\x00\x00"
        + struct.pack("<I", virtual_size)
        + struct.pack("<I", virtual_address)
        + struct.pack("<I", size_of_raw_data)
        + struct.pack("<I", pointer_to_raw_data)
        + struct.pack("<IIHHI", 0, 0, 0, 0, 0x60000020)
    )

    headers = (
        bytes(dos_header)
        + b"PE\x00\x00"
        + file_header
        + optional_header
        + section_header
    )
    headers = headers.ljust(pointer_to_raw_data, b"\x00")
    section_data = b"\xCC" * size_of_raw_data
    return headers + section_data + tail


def test_forensic_intervals_separate_file_and_load_views():
    data = _create_forensic_sample()
    pe = pefile.PE(data=data)
    report = pe.get_forensic_intervals()

    assert report.file_size == len(data) == 0x1800
    assert (report.physical.start, report.physical.end) == (0, 0x1400)
    assert (report.mapped.start, report.mapped.end) == (0, 0x3000)
    assert report.mapped.content_end == 0x2800
    assert (report.trailing.start, report.trailing.end) == (0x1400, 0x1800)
    assert report.trailing.size == 0x400

    # Attribute, alias and plain-dict access describe the same report.
    assert report.tail.end == 0x1800
    assert report["tail"]["end"] == 0x1800
    assert report["physical_region"]["end"] == 0x1400

    # Existing file-view APIs agree with the physical boundary.
    assert pe.get_overlay() == data[0x1400:]
    assert len(pe.trim()) == 0x1400

    # Existing load-view APIs produce the declared content span, including BSS.
    image = pe.get_memory_mapped_image()
    assert len(image) == 0x2800
    assert image[0x1000:0x2000] == b"\xCC" * 0x1000
    assert image[0x2000:0x2800] == b"\x00" * 0x800


def test_forensic_intervals_trace_each_recommendation_to_fields():
    report = pefile.PE(data=_create_forensic_sample()).get_forensic_intervals()

    assert len(report.recommendations) == 3
    assert all(recommendation.source for recommendation in report.recommendations)

    physical_recommendation = report.recommendations[0]
    assert physical_recommendation.id == "preserve-physical-file-region"
    assert "SizeOfRawData" in " ".join(physical_recommendation.sources)

    load_recommendation = report.recommendations[1]
    assert load_recommendation.id == "report-load-span-separately"
    assert "SizeOfImage" in load_recommendation.source

    trailing_recommendation = report.recommendations[2]
    assert trailing_recommendation.id == "seal-trailing-bytes-separately"
    assert "len(PE.__data__)" in trailing_recommendation.source

    physical_section = next(
        segment
        for segment in report.physical.segments
        if segment.kind == "section"
    )
    assert "PointerToRawData" in physical_section.source
    assert "SizeOfRawData" in physical_section.source
    assert physical_section.zero_filled == 0x800

    mapped_section = next(
        segment for segment in report.mapped.segments if segment.kind == "section"
    )
    assert "VirtualAddress" in mapped_section.source
    assert "Misc_VirtualSize" in mapped_section.source


def test_forensic_intervals_no_trailing_segment():
    data = _create_forensic_sample(tail=b"")
    report = pefile.PE(data=data).get_forensic_intervals()

    assert report.file_size == 0x1400
    assert report.physical.end == report.file_size
    assert report.trailing.start == report.trailing.end == report.file_size
    assert report.trailing.size == 0
    assert report.trailing.has_data is False
    assert report.recommendations[-1].id == "no-trailing-bytes"


def test_forensic_intervals_report_is_human_readable():
    report = pefile.PE(data=_create_forensic_sample()).get_forensic_report()

    assert "Physical region (file view)" in report
    assert "Mapped region (rva view)" in report
    assert "Preservation recommendations" in report
    assert "OPTIONAL_HEADER.SizeOfImage" in report
    assert "seal-trailing-bytes-separately" not in report
