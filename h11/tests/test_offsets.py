import pytest

import h11
from h11._readers import chunk_header_re
from h11._state import CLIENT, ERROR, SERVER
from h11._util import RemoteProtocolError

from .._connection import NEED_DATA, PAUSED, Connection
from .._events import Data, EndOfMessage, Response
from .._offsets import (
    SEG_CHUNK_DATA,
    SEG_CHUNK_FOOTER,
    SEG_CHUNK_HEADER,
    SEG_RESPONSE_HEAD,
    SEG_TRAILER,
    ByteRange,
    OffsetParser,
    _segment_signature,
    merge_intervals,
)

CRLF = b"\r\n"
BLANK = b"\r\n\r\n"


def chunked_response(
    chunks, *, extensions=None, trailers=None, extra_headers=None, status=b"200 OK"
):
    raw = b"HTTP/1.1 " + status + CRLF
    headers = [(b"Transfer-Encoding", b"chunked")]
    if extra_headers:
        headers.extend(extra_headers)
    for name, value in headers:
        raw += name + b": " + value + CRLF
    raw += CRLF
    for index, payload in enumerate(chunks):
        extension = extensions[index] if extensions else None
        raw += ("%x" % len(payload)).encode("ascii")
        if extension:
            raw += extension
        raw += CRLF + payload + CRLF
    raw += b"0" + CRLF
    for name, value in trailers or []:
        raw += name + b": " + value + CRLF
    raw += CRLF
    return raw


def content_length_response(body, *, extra_headers=None, status=b"200 OK"):
    raw = b"HTTP/1.1 " + status + CRLF
    raw += b"Content-Length: " + str(len(body)).encode("ascii") + CRLF
    for name, value in extra_headers or []:
        raw += name + b": " + value + CRLF
    raw += CRLF + body
    return raw


RICH_CHUNKS = [b"abc", b"0123456789", b"Z"]
RICH_EXTENSIONS = [b";ext=alpha", b";foo=bar;baz=qux", None]
RICH_TRAILERS = [(b"X-Trailer-One", b"yes"), (b"X-Trailer-Two", b"2")]
RICH_RAW = chunked_response(
    RICH_CHUNKS,
    extensions=RICH_EXTENSIONS,
    trailers=RICH_TRAILERS,
    extra_headers=[(b"X-Sample", b"h11-offset")],
)


def run_parser(raw, plan=None):
    parser = OffsetParser()
    if plan is None:
        parser.feed(raw)
    elif isinstance(plan, int):
        parser.feed_chunks(raw, plan)
    else:
        for chunk in plan:
            parser.feed(chunk)
    return parser


def drain_events(conn):
    events = []
    while True:
        event = conn.next_event()
        if event in (NEED_DATA, PAUSED):
            break
        events.append(event)
    return events


def test_offset_recording_is_opt_in_and_default_unchanged():
    assert Connection(CLIENT).offset_trace is None
    assert Connection(CLIENT, record_offsets=True).offset_trace is not None

    conn = Connection(CLIENT)
    conn.receive_data(content_length_response(b"payload"))
    events = drain_events(conn)
    assert [type(event) for event in events] == [Response, Data, EndOfMessage]


def test_content_length_event_ranges_point_at_exact_bytes():
    body = b"hello-body"
    raw = content_length_response(body, extra_headers=[(b"X-Test", b"yes")])
    parser = run_parser(raw)
    trace = parser.trace

    assert [type(event) for event in parser.events] == [Response, Data, EndOfMessage]

    response_record, data_record, eom_record = trace.events
    head_end = raw.index(BLANK) + len(BLANK)
    assert response_record.event_type == "Response"
    assert response_record.range == ByteRange(0, head_end)
    assert response_record.range.slice(raw).endswith(b"X-Test: yes" + CRLF + CRLF)

    assert data_record.range == ByteRange(head_end, head_end + len(body))
    assert data_record.range.slice(raw) == body
    assert bytes(parser.events[1].data) == body

    assert eom_record.event_type == "EndOfMessage"
    assert eom_record.range == ByteRange(len(raw), len(raw))

    report = h11.verify_attribution(raw, trace, parser.events, strict=True)
    assert report.ok, report.problems


def test_zero_length_content_length_end_of_message_boundary():
    raw = b"HTTP/1.1 204 No Content" + CRLF + b"Content-Length: 0" + CRLF + CRLF
    parser = run_parser(raw)
    assert [type(event) for event in parser.events] == [Response, EndOfMessage]
    assert parser.trace.events[-1].range == ByteRange(len(raw), len(raw))
    assert h11.verify_attribution(raw, parser.trace, parser.events, strict=True).ok


def test_chunked_layouts_extensions_and_trailers_have_clear_ownership():
    parser = run_parser(RICH_RAW)
    trace = parser.trace

    assert [type(event) for event in parser.events] == [
        Response,
        Data,
        Data,
        Data,
        EndOfMessage,
    ]
    body = b"".join(
        bytes(event.data) for event in parser.events if isinstance(event, Data)
    )
    assert body == b"".join(RICH_CHUNKS)

    eom_event = parser.events[-1]
    assert isinstance(eom_event, EndOfMessage)
    trailer_headers = dict(eom_event.headers)
    assert trailer_headers[b"x-trailer-one"] == b"yes"
    assert trailer_headers[b"x-trailer-two"] == b"2"

    records_by_type = {}
    for record in trace.events:
        records_by_type.setdefault(record.event_type, []).append(record)

    head_end = RICH_RAW.index(BLANK) + len(BLANK)
    assert records_by_type["Response"][0].range == ByteRange(0, head_end)

    data_ranges = records_by_type["Data"]
    assert [record.range.slice(RICH_RAW) for record in data_ranges] == RICH_CHUNKS

    eom_record = records_by_type["EndOfMessage"][0]
    terminator_offset = RICH_RAW.index(b"0" + CRLF, head_end)
    assert eom_record.range == ByteRange(terminator_offset, len(RICH_RAW))
    assert eom_record.range.slice(RICH_RAW) == (
        b"0" + CRLF + b"X-Trailer-One: yes" + CRLF + b"X-Trailer-Two: 2" + CRLF + CRLF
    )

    frames = trace.chunk_frames()
    data_frames = [frame for frame in frames if not frame.terminator]
    terminator_frames = [frame for frame in frames if frame.terminator]
    assert [frame.index for frame in data_frames] == [0, 1, 2]
    assert len(terminator_frames) == 1

    for frame, payload, extension in zip(data_frames, RICH_CHUNKS, RICH_EXTENSIONS):
        assert frame.declared_size == len(payload)
        assert frame.data_bytes(RICH_RAW) == payload
        assert frame.footer_bytes(RICH_RAW) == CRLF
        header_bytes = frame.header.range.slice(RICH_RAW)
        assert chunk_header_re.fullmatch(header_bytes) is not None
        expected_header = (
            ("%x" % len(payload)).encode("ascii") + (extension or b"") + CRLF
        )
        assert header_bytes == expected_header
        assert RICH_RAW[frame.frame_range.start : frame.frame_range.end] == (
            header_bytes + payload + CRLF
        )

    terminator = terminator_frames[0]
    assert terminator.header.meta["chunk_size"] == 0
    assert (
        chunk_header_re.fullmatch(terminator.header.range.slice(RICH_RAW)) is not None
    )

    kinds = [segment.kind for segment in trace.segments]
    assert kinds[0] == SEG_RESPONSE_HEAD
    assert SEG_TRAILER in kinds
    assert (
        SEG_CHUNK_HEADER in kinds
        and SEG_CHUNK_DATA in kinds
        and SEG_CHUNK_FOOTER in kinds
    )
    assert h11.verify_attribution(RICH_RAW, trace, parser.events, strict=True).ok


def test_two_packetizations_produce_mergeable_identical_intervals():
    fine = run_parser(RICH_RAW, plan=1)
    coarse = run_parser(RICH_RAW, plan=7)
    boundary_plan = [
        RICH_RAW[:1],
        RICH_RAW[1:17],
        RICH_RAW[17:60],
        RICH_RAW[60:111],
        RICH_RAW[111:],
    ]
    split = run_parser(RICH_RAW, plan=boundary_plan)

    report = h11.compare_packetizations(RICH_RAW, [1, 7, boundary_plan])
    assert report.agree is True
    assert report.canonical_segments[0] == fine.trace.coalesced_segments()
    assert _segment_signature(report.canonical_segments[0]) == _segment_signature(
        coarse.trace.coalesced_segments()
    )
    assert _segment_signature(report.canonical_segments[0]) == _segment_signature(
        split.trace.coalesced_segments()
    )

    fine_data_count = len([event for event in fine.events if isinstance(event, Data)])
    assert fine_data_count == sum(len(chunk) for chunk in RICH_CHUNKS)
    assert h11.verify_attribution(RICH_RAW, fine.trace, fine.events, strict=True).ok
    assert h11.verify_attribution(RICH_RAW, coarse.trace, coarse.events, strict=True).ok
    assert h11.verify_attribution(RICH_RAW, split.trace, split.events, strict=True).ok

    def primary_ranges(parser):
        return [record.range for record in parser.trace.events]

    bulk = run_parser(RICH_RAW)
    expected_primary = primary_ranges(bulk)

    merged_from_two = merge_intervals(
        primary_ranges(fine) + primary_ranges(coarse), adjacent=True
    )
    assert merged_from_two == expected_primary

    merged_all_plans = merge_intervals(
        primary_ranges(fine) + primary_ranges(coarse) + primary_ranges(split),
        adjacent=True,
    )
    assert merged_all_plans == expected_primary

    data_intervals = []
    for parser in (fine, coarse, split):
        data_intervals.extend(parser.trace.ranges_for_type("Data"))
    merged_data = merge_intervals(data_intervals, adjacent=True)
    canonical_data = [
        segment.range
        for segment in bulk.trace.coalesced_segments()
        if segment.kind == SEG_CHUNK_DATA
    ]
    assert merged_data == canonical_data

    merged_traces = h11.merge_offset_traces([fine.trace, coarse.trace, split.trace])
    assert merged_traces == [ByteRange(0, len(RICH_RAW))]


def test_merge_intervals_union_semantics():
    assert merge_intervals([(10, 20), (0, 5), (3, 8)]) == [
        ByteRange(0, 8),
        ByteRange(10, 20),
    ]
    assert merge_intervals([ByteRange(0, 3), ByteRange(3, 6)]) == [ByteRange(0, 6)]
    assert merge_intervals([ByteRange(0, 3), ByteRange(3, 6)], adjacent=False) == [
        ByteRange(0, 3),
        ByteRange(3, 6),
    ]
    assert ByteRange(2, 4).slice(b"abcdef") == b"cd"
    with pytest.raises(ValueError):
        ByteRange(5, 4)


def test_error_on_bad_chunk_header_locates_last_good_footer_boundary():
    valid_tail = b"3;x=1" + CRLF + b"abc" + CRLF
    raw = (
        b"HTTP/1.1 200 OK"
        + CRLF
        + b"Transfer-Encoding: chunked"
        + CRLF
        + CRLF
        + valid_tail
        + b"zz"
        + CRLF
    )
    good_prefix_end = raw.index(valid_tail) + len(valid_tail)
    assert good_prefix_end == 59

    parser = OffsetParser()
    with pytest.raises(RemoteProtocolError) as exc_info:
        parser.feed(raw)

    error = exc_info.value
    assert error.offset_boundary == good_prefix_end
    assert error.offset_trace is parser.trace
    assert parser.trace.last_success_offset == good_prefix_end
    assert parser.trace.error is error
    assert parser.conn.their_state is ERROR

    assert raw[good_prefix_end : good_prefix_end + 4] == b"zz" + CRLF
    failing_segment = parser.trace.segments[-1]
    assert failing_segment.kind == SEG_CHUNK_HEADER
    assert failing_segment.range == ByteRange(good_prefix_end, good_prefix_end + 4)
    assert parser.trace.failed_segments[-1] is failing_segment


def test_error_on_bad_chunk_footer_stops_at_last_complete_data():
    chunk_part = b"3" + CRLF + b"abc"
    raw = (
        b"HTTP/1.1 200 OK"
        + CRLF
        + b"Transfer-Encoding: chunked"
        + CRLF
        + CRLF
        + chunk_part
        + b"XX"
    )
    data_end = raw.index(chunk_part) + len(chunk_part)
    assert data_end == 53

    parser = OffsetParser()
    with pytest.raises(RemoteProtocolError) as exc_info:
        parser.feed(raw)

    assert exc_info.value.offset_boundary == data_end
    assert parser.trace.last_success_offset == data_end
    last_segment = parser.trace.segments[-1]
    assert last_segment.kind == SEG_CHUNK_FOOTER
    assert last_segment.range == ByteRange(data_end, data_end + 2)
    assert parser.trace.segments[-2].kind == SEG_CHUNK_DATA
    assert parser.trace.segments[-2].range == ByteRange(data_end - 3, data_end)


def test_truncated_chunked_eof_reports_last_validated_boundary():
    prefix = (
        b"HTTP/1.1 200 OK"
        + CRLF
        + b"Transfer-Encoding: chunked"
        + CRLF
        + CRLF
        + b"3"
        + CRLF
        + b"ab"
    )
    parser = OffsetParser()
    produced = parser.feed(prefix)
    assert len(produced) == 2
    assert parser.trace.last_success_offset == len(prefix)

    with pytest.raises(RemoteProtocolError) as exc_info:
        parser.finish_eof()
    assert exc_info.value.offset_boundary == len(prefix)
    assert parser.trace.last_success_offset == len(prefix)


def test_offset_trace_matches_bytes_generated_by_h11_writer():
    server = Connection(SERVER)
    server.receive_data(
        b"GET /sample HTTP/1.1" + CRLF + b"Host: example.com" + CRLF + CRLF
    )
    request_events = drain_events(server)
    assert type(request_events[0]).__name__ == "Request"

    wire = b""
    wire += server.send(
        Response(
            status_code=200,
            headers=[
                (b"Transfer-Encoding", b"chunked"),
                (b"X-Generated", b"1"),
            ],
        )
    )
    wire += server.send(Data(data=b"hello"))
    wire += server.send(Data(data=b" world"))
    wire += server.send(EndOfMessage(headers=[(b"X-Trailer", b"ok")]))

    parser = run_parser(wire)
    assert [type(event) for event in parser.events] == [
        Response,
        Data,
        Data,
        EndOfMessage,
    ]
    body = b"".join(
        bytes(event.data) for event in parser.events if isinstance(event, Data)
    )
    assert body == b"hello world"
    assert dict(parser.events[-1].headers)[b"x-trailer"] == b"ok"
    report = h11.verify_attribution(wire, parser.trace, parser.events, strict=True)
    assert report.ok, report.problems


def test_largeish_sample_ranges_slice_retained_raw():
    body = bytes((index % 251 for index in range(2048)))
    raw = content_length_response(body, extra_headers=[(b"X-Sample-Window", b"2k")])
    assert len(raw) < 4096
    parser = run_parser(raw, plan=37)
    data_records = [
        record for record in parser.trace.events if record.event_type == "Data"
    ]
    assert b"".join(record.range.slice(raw) for record in data_records) == body
    assert h11.verify_attribution(raw, parser.trace, parser.events, strict=True).ok


def test_public_api_surface_is_exported():
    for name in [
        "Connection",
        "OffsetTrace",
        "OffsetParser",
        "EventOffset",
        "OffsetSegment",
        "ByteRange",
        "ChunkFrame",
        "AttributionReport",
        "OffsetAttributionError",
        "PacketizationReport",
        "parse_response_offsets",
        "merge_intervals",
        "merge_offset_traces",
        "compare_packetizations",
        "verify_attribution",
    ]:
        assert hasattr(h11, name), name

    raw = content_length_response(b"abc")
    head_end = raw.index(BLANK) + len(BLANK)
    trace = h11.parse_response_offsets(raw, chunk_size=2)
    data_ranges = trace.ranges_for_type("Data")
    assert merge_intervals(data_ranges) == [ByteRange(head_end, head_end + 3)]
    assert b"".join(span.slice(raw) for span in data_ranges) == b"abc"


def test_error_on_malformed_response_head_has_zero_boundary():
    raw = b"HTTP/1.1 ABC Weird Status" + CRLF + b"Content-Length: 0" + CRLF + CRLF
    parser = OffsetParser()
    with pytest.raises(RemoteProtocolError) as exc_info:
        parser.feed(raw)
    assert exc_info.value.offset_boundary == 0
    assert parser.trace.last_success_offset == 0
    assert parser.trace.segments[-1].kind == SEG_RESPONSE_HEAD
