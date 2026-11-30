import datetime
import os

import Evtx.Evtx as evtx
import Evtx.Views as e_views


class FakeChunk:
    def __init__(self, offset):
        self._offset = offset

    def offset(self):
        return self._offset


class FakeRecord:
    def __init__(self, record_num, timestamp, xml=None, chunk_offset=0x200, record_offset=None):
        self._record_num = record_num
        self._timestamp = timestamp
        self._xml = xml
        self._chunk = FakeChunk(chunk_offset)
        self._offset = record_offset if record_offset is not None else chunk_offset + record_num

    def record_num(self):
        return self._record_num

    def timestamp(self):
        return self._timestamp

    def offset(self):
        return self._offset

    def xml(self):
        if self._xml is None:
            raise ValueError("missing xml")
        return self._xml


class FakeFileHeader:
    def __init__(self, records):
        self._records = records

    def records(self):
        return iter(self._records)


def event_xml(event_record_id, system_time):
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        f'<EventRecordID>{event_record_id}</EventRecordID>'
        f'<TimeCreated SystemTime="{system_time}"></TimeCreated>'
        "</System>"
        "</Event>"
    )


def test_evidence_view_separates_time_axes_and_reports_gaps():
    packaging_one = datetime.datetime(2024, 1, 1, 10, 1, tzinfo=datetime.timezone.utc)
    packaging_two = datetime.datetime(2024, 1, 1, 10, 2, tzinfo=datetime.timezone.utc)
    records = [
        FakeRecord(10, packaging_one, event_xml(100, "2024-01-01T12:00:00+00:00")),
        FakeRecord(13, packaging_two, event_xml(100, "2024-01-01T11:00:00+00:00")),
    ]

    view = e_views.evtx_evidence_view(FakeFileHeader(records))

    assert view["records"][0]["original_time"] == "2024-01-01T12:00:00+00:00"
    assert view["records"][0]["packaging_time"] == "2024-01-01T10:01:00+00:00"
    assert view["records"][1]["original_time"] == "2024-01-01T11:00:00+00:00"
    assert view["records"][1]["packaging_time"] == "2024-01-01T10:02:00+00:00"
    assert view["records"][0]["receipt_ordering"]["provable"] is True
    assert view["records"][0]["original_ordering"]["provable"] is False
    assert view["missing_record_intervals"] == [
        {
            "after_record_number": 10,
            "before_record_number": 13,
            "missing_record_numbers": [11, 12],
            "axis": "receipt",
            "basis": "a non-unit increment between parsed record numbers proves missing receipt records",
        }
    ]


def test_evidence_view_duplicate_receipts_claim_order_on_receipt_axis():
    timestamp = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
    records = [
        FakeRecord(20, timestamp, event_xml(100, "2024-01-01T12:00:00+00:00")),
        FakeRecord(21, timestamp, event_xml(100, "2024-01-01T12:00:00+00:00")),
    ]

    view = e_views.evtx_evidence_view(FakeFileHeader(records))

    assert view["duplicate_event_receipts"] == [
        {
            "event_record_id": "100",
            "receipts": [
                {"receipt_index": 0, "record_number": 20},
                {"receipt_index": 1, "record_number": 21},
            ],
            "receipt_record_numbers": [20, 21],
            "ordering": {
                "axis": "receipt",
                "provable": True,
                "basis": "the receipt record numbers establish the order in which duplicate event bodies were received",
            },
        }
    ]


def test_evidence_view_keeps_unparseable_record_evidence():
    timestamp = datetime.datetime(2024, 1, 1, tzinfo=datetime.timezone.utc)
    view = e_views.evtx_evidence_view(FakeFileHeader([FakeRecord(30, timestamp)]))

    record = view["records"][0]
    assert record["original_time"] is None
    assert record["packaging_time"] == "2024-01-01T00:00:00+00:00"
    assert record["receipt_ordering"]["axis"] == "receipt"
    assert record["parse_errors"] == ["missing xml"]


def test_evidence_view_real_evtx_keeps_receipt_and_body_axes_separate(data_path):
    with evtx.Evtx(os.path.join(data_path, "system.evtx")) as log:
        view = e_views.evtx_evidence_view(log.get_file_header())

    assert len(view["records"]) == 1601
    first = view["records"][0]
    assert first["record_number"] == 12049
    assert first["event_record_id"] == "12049"
    assert first["original_time"] == "2012-03-14T04:17:43.354563+00:00"
    assert first["packaging_time"] == "2012-03-14T04:17:43.354563+00:00"
    assert first["receipt_ordering"]["axis"] == "receipt"
    assert first["original_ordering"]["axis"] == "original_event_time"
    assert view["axes"]["original_event_time"]["receipt_order_provable"] is False
    assert view["axes"]["receipt"]["order_provable"] is True
