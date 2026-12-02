import pytest

from webob import Response
from webob.byterange import RangeAssembler as ByterangeRangeAssembler
from webob.range_assembler import RangeAssembler as ShimRangeAssembler
from webob.range_assembly import (
    AssemblyIncomplete,
    Fragment,
    LengthMismatch,
    MissingRange,
    OverlapConflict,
    RangeAssembler,
    VersionMismatch,
    assemble_responses,
    build_complete_body,
)

MANUAL = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09"


def make_206(start, last, total, body, etag="manual-v1", source=None):
    headers = {"Content-Range": f"bytes {start}-{last}/{total}"}
    if etag is not None:
        headers["ETag"] = etag if etag.startswith(('"', "W/")) else f'"{etag}"'
    response = Response(status=206, body=body, headers=headers)
    if source is not None:
        response.source = source
    return response


def test_two_intersecting_out_of_order_segments_really_reconstruct():
    # The manual is 10 bytes.  Segment A covers [0, 7) and segment B
    # covers [5, 10); they intersect on bytes 5-6 (``\x05\x06``).
    segment_a = MANUAL[0:7]
    segment_b = MANUAL[5:10]
    assert segment_a == b"\x00\x01\x02\x03\x04\x05\x06"
    assert segment_b == b"\x05\x06\x07\x08\x09"

    assembler = RangeAssembler(etag="manual-v1")
    # Delivered in reverse client order: the tail arrives first.
    assembler.add(
        make_206(5, 9, 10, segment_b, source="agent-tail"),
    )
    assembler.add(
        make_206(0, 6, 10, segment_a, source="agent-head"),
    )

    assert assembler.complete is True
    assert assembler.missing_intervals == []
    assert assembler.assemble() == MANUAL
    assert assembler.body == MANUAL


@pytest.mark.parametrize("first, second", [(0, 1), (1, 0)])
def test_intersecting_segments_reconstruct_in_either_order(first, second):
    spans = [(0, 7, MANUAL[0:7]), (5, 10, MANUAL[5:10])]
    assembler = RangeAssembler()
    for index in (first, second):
        start, stop, data = spans[index]
        assembler.add_fragment(start, stop, data, version="manual-v1")
    assert assembler.assemble() == MANUAL


def test_agreement_on_overlap_is_merged_without_conflict():
    assembler = RangeAssembler()
    assembler.add_fragment(0, 6, b"ABCDEF", version="v1")
    assembler.add_fragment(4, 10, b"EF GHIJ".replace(b" ", b""), version="v1")
    assert assembler.overlap_conflicts == []
    assert assembler.assemble() == b"ABCDEFGHIJ"


def test_missing_segment_list_is_queryable():
    assembler = RangeAssembler()
    assembler.add(make_206(0, 3, 10, MANUAL[0:4]))
    assembler.add(make_206(7, 9, 10, MANUAL[7:10]))

    gaps = assembler.missing_ranges
    assert gaps == [MissingRange(4, 7, 10)]
    assert isinstance(gaps[0], MissingRange)
    assert gaps[0].start == 4
    assert gaps[0].stop == 7
    assert gaps[0].length == 3
    assert tuple(gaps[0]) == (4, 7)
    assert gaps[0] == (4, 7)
    assert gaps[0].content_range_header() == "bytes 4-6/10"
    assert gaps[0].range_header() == "bytes=4-6"
    assert gaps[0].to_dict() == {
        "start": 4,
        "stop": 7,
        "length": 3,
        "total": 10,
    }
    assert assembler.missing_intervals == [(4, 7)]
    assert assembler.missing == gaps
    assert assembler.covered is False
    assert assembler.complete is False


def test_missing_list_reports_multiple_gaps_sorted():
    assembler = RangeAssembler(length=12)
    assembler.add_fragment(0, 2, b"ab", version="v1")
    assembler.add_fragment(5, 7, b"fg", version="v1")
    assembler.add_fragment(10, 12, b"kl", version="v1")
    assert assembler.missing_intervals == [(2, 5), (7, 10)]
    assert [str(gap) for gap in assembler.missing_ranges] == [
        "bytes 2-4/12",
        "bytes 7-9/12",
    ]


def test_incomplete_coverage_produces_no_body_and_raises():
    assembler = RangeAssembler()
    assembler.add(make_206(0, 3, 10, MANUAL[0:4]))

    report = assembler.report()
    assert report.complete is False
    assert report.body is None
    assert assembler.try_assemble() is None
    assert assembler.body is None
    with pytest.raises(AssemblyIncomplete) as exc_info:
        assembler.assemble()
    assert exc_info.value.report is report or exc_info.value.report.complete is False

    with pytest.raises(AssemblyIncomplete):
        build_complete_body(
            [make_206(0, 3, 10, MANUAL[0:4])],
        )


def test_wrong_version_fragment_is_quarantined_and_never_pollutes():
    assembler = RangeAssembler(etag="manual-v1")
    assembler.add(make_206(5, 9, 10, MANUAL[5:10], source="agent-tail"))
    assembler.add(make_206(0, 6, 10, MANUAL[0:7], source="agent-head"))
    assert assembler.assemble() == MANUAL

    # A small fragment from the revised ETag overlaps the same region but
    # carries different bytes; it must be routed to quarantine first.
    revised = make_206(
        3,
        6,
        10,
        b"XXXX",
        etag="manual-v2",
        source="revised-proxy",
    )
    returned = assembler.add(revised)

    assert returned.version == "manual-v2"
    assert len(assembler.foreign_fragments) == 1
    foreign = assembler.foreign_fragments[0]
    assert (foreign.start, foreign.stop, foreign.data) == (3, 7, b"XXXX")
    assert len(assembler.version_mismatches) == 1
    mismatch = assembler.version_mismatches[0]
    assert mismatch.expected_version == "manual-v1"
    assert mismatch.actual_version == "manual-v2"
    assert isinstance(mismatch, VersionMismatch)

    # The existing same-version data is untouched and still assembles.
    assert len(assembler.fragments) == 2
    assert assembler.overlap_conflicts == []
    assert assembler.complete is True
    assert assembler.assemble() == MANUAL
    report = assembler.report()
    assert report.complete is True
    assert report.body == MANUAL
    assert len(report.foreign_fragments) == 1
    assert len(report.version_mismatches) == 1


def test_overlapping_bytes_difference_is_explained():
    assembler = RangeAssembler()
    assembler.add_fragment(0, 5, b"ABCDE", version="v1", source="a")
    assembler.add_fragment(3, 8, b"XbcFG", version="v1", source="b")

    conflicts = assembler.overlap_conflicts
    assert len(conflicts) == 1
    conflict = conflicts[0]
    assert isinstance(conflict, OverlapConflict)
    assert conflict.code == "overlap_bytes_mismatch"
    assert (conflict.start, conflict.stop) == (3, 5)
    assert conflict.differing_offsets == (3, 4)
    assert conflict.differing_count == 2
    assert "differ" in conflict.message
    assert conflict.to_dict()["code"] == "overlap_bytes_mismatch"

    # The incoming conflicting fragment is rejected; the first data stays.
    assert len(assembler.fragments) == 1
    assert assembler.fragments[0].data == b"ABCDE"
    assert len(assembler.rejected) == 1
    assert assembler.complete is False
    assert assembler.ready is False
    assert assembler.body is None
    with pytest.raises(AssemblyIncomplete) as exc_info:
        assembler.assemble()
    report = exc_info.value.report
    assert report.overlap_conflicts == conflicts


def test_total_length_inconsistency_is_explained():
    assembler = RangeAssembler()
    assembler.add(make_206(0, 4, 10, b"ABCDE", etag="v1"))
    assembler.add(make_206(5, 9, 12, b"FGHIJ", etag="v1"))

    mismatches = assembler.length_mismatches
    assert len(mismatches) == 1
    mismatch = mismatches[0]
    assert isinstance(mismatch, LengthMismatch)
    assert mismatch.code == "total_length_mismatch"
    assert mismatch.declared_lengths == (10, 12)
    assert mismatch.authoritative_length == 10
    assert "total length inconsistency" in mismatch.message
    assert mismatch.to_dict()["declared_lengths"] == (10, 12)

    # Geometry is covered relative to the first total, but the disputed
    # length blocks producing a sendable body.
    assert assembler.missing_intervals == []
    assert assembler.complete is False
    assert assembler.body is None
    with pytest.raises(AssemblyIncomplete):
        assembler.assemble()


def test_explicit_target_version_routes_and_reports():
    assembler = RangeAssembler(version="manual-v1", length=10)
    good = make_206(0, 9, 10, MANUAL, etag='"manual-v1"')
    bad = make_206(0, 3, 4, b"bad!", etag="manual-v9")
    assert assembler.add(good).version == "manual-v1"
    assembler.add(bad)
    assert assembler.assemble() == MANUAL
    assert assembler.version_mismatches[0].actual_version == "manual-v9"


def test_etag_variants_normalize_to_same_version():
    assembler = RangeAssembler(etag="manual-v1")
    assembler.add(
        make_206(0, 4, 10, MANUAL[0:5], etag='"manual-v1"'),
    )
    assembler.add(
        make_206(5, 9, 10, MANUAL[5:10], etag='W/"manual-v1"'),
    )
    assert assembler.version_mismatches == []
    assert assembler.assemble() == MANUAL


def test_unbound_assembler_keeps_versions_separate():
    assembler = RangeAssembler()
    assembler.add(make_206(0, 4, 10, MANUAL[0:5], etag="v1"))
    assembler.add(make_206(5, 9, 10, MANUAL[5:10], etag="v1"))
    assembler.add(make_206(0, 2, 3, b"xyz", etag="v2"))

    assert assembler.target_version == "v1"
    assert assembler.assemble() == MANUAL
    v2 = assembler.for_version("v2")
    assert v2 is not None
    assert v2.fragments[0].data == b"xyz"
    assert assembler.assemble_version("v2") == b"xyz"
    assert set(assembler.versions) == {"v1", "v2"}
    assembler.select_version("v2")
    assert assembler.assemble() == b"xyz"


def test_assemble_responses_function_returns_report():
    responses = [
        make_206(5, 9, 10, MANUAL[5:10]),
        make_206(0, 6, 10, MANUAL[0:7]),
        make_206(3, 6, 10, b"XXXX", etag="manual-v2"),
    ]
    report = assemble_responses(responses, version="manual-v1")
    assert report.complete is True
    assert report.body == MANUAL
    assert len(report.version_mismatches) == 1
    assert report.to_dict()["complete"] is True


def test_to_response_builds_sendable_200():
    assembler = RangeAssembler(etag="manual-v1")
    assembler.add(make_206(0, 9, 10, MANUAL))
    response = assembler.to_response(content_type="text/plain")
    assert response.status_code == 200
    assert response.body == MANUAL
    assert response.headers["Content-Length"] == str(len(MANUAL))
    assert response.headers["ETag"] == '"manual-v1"'
    assert response.headers["Content-Type"] == "text/plain"


def test_to_response_refuses_when_incomplete():
    assembler = RangeAssembler()
    assembler.add(make_206(0, 3, 10, MANUAL[0:4]))
    with pytest.raises(AssemblyIncomplete):
        assembler.to_response()


def test_fragment_accepts_tuple_and_keyword_forms():
    assembler = RangeAssembler()
    assembler.add((0, 3, b"abc"), version="v1")
    assembler.add(start=3, stop=6, data=b"def", version="v1")
    fragment = Fragment(6, 10, b"ghij", version="v1")
    assembler.add(fragment)
    assert assembler.assemble() == b"abcdefghij"


def test_fragment_rejects_span_payload_length_mismatch():
    from webob.range_assembly import FragmentParseError

    with pytest.raises(FragmentParseError):
        Fragment(0, 5, b"shor")


def test_public_api_is_reexported_from_byterange_and_shim():
    assert ByterangeRangeAssembler is RangeAssembler
    assert ShimRangeAssembler is RangeAssembler
    from webob import byterange

    assert byterange.MissingRange is MissingRange
    assert byterange.OverlapConflict is OverlapConflict
    assert byterange.LengthMismatch is LengthMismatch


def test_adjacent_segments_have_no_gap():
    assembler = RangeAssembler(length=6)
    assembler.add_fragment(0, 3, b"abc", version="v1")
    assembler.add_fragment(3, 6, b"def", version="v1")
    assert assembler.missing_intervals == []
    assert assembler.assemble() == b"abcdef"


def test_unknown_total_still_reports_internal_gaps():
    assembler = RangeAssembler()
    assembler.add_fragment(0, 3, b"abc", version="v1")
    assembler.add_fragment(6, 9, b"ghi", version="v1")
    gaps = assembler.missing_ranges
    assert len(gaps) == 1
    assert (gaps[0].start, gaps[0].stop) == (3, 6)
    assert gaps[0].total is None
    assert str(gaps[0]) == "bytes 3-5/*"


def test_query_aliases_and_refill_headers():
    assembler = RangeAssembler()
    assembler.add(make_206(0, 3, 10, MANUAL[0:4]))
    assembler.add(make_206(7, 9, 10, MANUAL[7:10]))

    report = assembler.report()
    assert report.gaps == report.missing
    assert report.missing_ranges == report.missing
    assert report.content is None
    assert report.data is None
    assert assembler.missing_range_headers() == ["bytes=4-6"]
    assert report.missing_range_headers() == ["bytes=4-6"]

    complete = RangeAssembler()
    complete.add_range(0, 5, MANUAL[0:5], version="v1")
    complete.add_chunk((5, 10, MANUAL[5:10]), version="v1")
    assert complete.assemble() == MANUAL
    assert complete.report().content == MANUAL
