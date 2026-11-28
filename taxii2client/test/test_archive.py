from taxii2client.archive import (
    SealedPageAssembler, _parse_timestamp, assemble_sealed_pages
)
from taxii2client.v20 import as_sealed_pages as as_sealed_pages_v20
from taxii2client.v21 import as_sealed_pages as as_sealed_pages_v21


class FakeResponse(dict):
    def __init__(self, payload, headers=None):
        super(FakeResponse, self).__init__(payload)
        self.headers = headers or {}
        self.request = type("Request", (), {
            "url": "https://example.test/objects/"
        })()

    def json(self):
        return dict(self)


def test_timestamp_parser_supports_stix_formats():
    assert _parse_timestamp("2020-01-01T00:00:00Z") is not None
    assert _parse_timestamp("2020-01-01T00:00:00.123Z") is not None
    parsed = _parse_timestamp("2020-01-01T08:00:00+08:00")
    assert parsed.hour == 0


def test_assembler_separates_three_evidence_groups():
    pages = [
        {"objects": [
            {"id": "indicator--1", "created": "2020-01-01T00:00:00Z"}
        ]},
        {"objects": [
            {"id": "indicator--2", "created": "2019-12-31T00:00:00Z"}
        ]},
    ]

    sealed_pages, review = assemble_sealed_pages(pages)

    assert len(sealed_pages) == 2
    assert sealed_pages[1].page_number == 2
    source_evidence = sealed_pages[1].source_time_evidence[0]
    receipt_evidence = sealed_pages[1].receipt_window_evidence
    seal_evidence = sealed_pages[1].seal_order_evidence[0]
    assert source_evidence.object_id == "indicator--2"
    assert source_evidence.timestamp_field == "created"
    assert receipt_evidence.page_number == 2
    assert seal_evidence.page_number == 2
    assert seal_evidence.sequence_number == 2
    assert [item.object_id for item in review.backfilled] == ["indicator--2"]
    assert review.late_objects == []


def test_assembler_uses_manifest_source_time_fields():
    sealed_pages, review = assemble_sealed_pages([{"objects": [
        {
            "id": "indicator--1",
            "date_added": "2020-01-02T00:00:00Z",
            "version": "2020-01-01T00:00:00Z",
        }
    ]}])
    evidence = sealed_pages[0].source_time_evidence[0]

    assert evidence.timestamp == "2020-01-02T00:00:00Z"
    assert evidence.timestamp_field == "date_added"
    assert evidence.object_version == "2020-01-01T00:00:00Z"
    assert review.adjustments == []


def test_assembler_detects_backfill_within_one_page():
    sealed_pages, review = assemble_sealed_pages([{"objects": [
        {"id": "indicator--1", "created": "2020-01-02T00:00:00Z"},
        {"id": "indicator--2", "created": "2020-01-01T00:00:00Z"},
    ]}])

    assert sealed_pages[0].seal_order_evidence[1].sequence_number == 2
    assert [item.object_id for item in review.backfilled] == ["indicator--2"]
    assert review.late_objects == []


def test_assembler_identifies_late_objects_on_later_pages():
    assembler = SealedPageAssembler()
    assembler.seal_page({"objects": [
        {"id": "indicator--1", "created": "2020-01-01T00:00:00Z"}
    ]})
    assembler.seal_page({"objects": [
        {
            "id": "indicator--2",
            "modified": "2020-01-02T00:00:00Z",
        }
    ]})
    review = assembler.review_order()

    assert review.backfilled == []
    assert [item.object_id for item in review.late_objects] == ["indicator--2"]
    assert review.as_dict() == {
        "backfilled": [],
        "late_objects": [{
            "object_id": "indicator--2",
            "object_version": "2020-01-02T00:00:00Z",
            "adjustment_type": "late_object",
            "source_timestamp": "2020-01-02T00:00:00Z",
            "timestamp_field": "modified",
            "page_number": 2,
            "object_index": 0,
        }],
    }


def test_assembler_separates_repeated_backfill_from_new_version():
    assembler = SealedPageAssembler()
    assembler.seal_page({"objects": [
        {
            "id": "indicator--1",
            "modified": "2020-01-01T00:00:00Z",
        }
    ]})
    assembler.seal_page({"objects": [
        {
            "id": "indicator--1",
            "modified": "2020-01-01T00:00:00Z",
        },
        {
            "id": "indicator--1",
            "modified": "2020-01-03T00:00:00Z",
        },
    ]})
    review = assembler.review_order()

    assert [item.object_version for item in review.backfilled] == [
        "2020-01-01T00:00:00Z"
    ]
    assert [item.object_version for item in review.late_objects] == [
        "2020-01-03T00:00:00Z"
    ]


def test_assembler_marks_earlier_new_version_as_backfill():
    assembler = SealedPageAssembler()
    assembler.seal_page({"objects": [
        {
            "id": "indicator--1",
            "modified": "2020-01-03T00:00:00Z",
        }
    ]})
    assembler.seal_page({"objects": [
        {
            "id": "indicator--1",
            "modified": "2020-01-02T00:00:00Z",
        }
    ]})
    review = assembler.review_order()

    assert [item.object_version for item in review.backfilled] == [
        "2020-01-02T00:00:00Z"
    ]
    assert review.late_objects == []


def test_v20_sealed_pages_preserve_receipt_window():
    pages = [
        FakeResponse(
            {"objects": [{"id": "indicator--1", "created": "2020-01-01Z"}]},
            headers={
                "Content-Range": "items 0-0/2",
                "Date": "Wed, 01 Jan 2020 00:00:00 GMT",
            }
        ),
        FakeResponse(
            {"objects": [{"id": "indicator--2", "created": "2019-12-31Z"}]},
            headers={
                "Content-Range": "items 1-1/2",
                "Date": "Wed, 01 Jan 2020 00:01:00 GMT",
            }
        ),
    ]

    def get_page(start, per_request, **kwargs):
        return pages[start // per_request]

    sealed_pages = list(as_sealed_pages_v20(
        get_page,
        per_request=1,
        added_after="2019-01-01T00:00:00Z",
    ))

    assert [page.page_number for page in sealed_pages] == [1, 2]
    assert sealed_pages[0].receipt_window_evidence.pagination == {
        "start": 0, "per_request": 1, "page_size": 1,
        "object_count": 1,
    }
    assert sealed_pages[1].receipt_window_evidence.pagination == {
        "start": 1, "per_request": 1, "page_size": 1,
        "object_count": 1,
    }
    assert sealed_pages[0].receipt_window_evidence.parameters == {
        "added_after": "2019-01-01T00:00:00Z"
    }
    assert sealed_pages[0].receipt_window_evidence.received_after == (
        "2019-01-01T00:00:00Z"
    )
    assert (
        sealed_pages[0].receipt_window_evidence.received_at.year == 2020
    )
    evidence = sealed_pages[1].source_time_evidence
    assert [item.object_id for item in evidence] == ["indicator--2"]
    assert [item.object_id for item in sealed_pages[1].review.backfilled] == [
        "indicator--2"
    ]


def test_v21_sealed_pages_preserve_cursor_and_review():
    pages = [
        {
            "more": True,
            "next": "cursor-1",
            "objects": [{"id": "indicator--1", "created": "2020-01-01Z"}],
        },
        {
            "more": False,
            "objects": [{"id": "indicator--2", "created": "2020-01-02Z"}],
        },
    ]
    calls = []

    def get_page(limit, next=""):
        calls.append({"limit": limit, "next": next})
        return pages[len(calls) - 1]

    sealed_pages = list(as_sealed_pages_v21(get_page, per_request=1))

    assert calls == [
        {"limit": 1, "next": ""},
        {"limit": 1, "next": "cursor-1"},
    ]
    assert sealed_pages[0].receipt_window_evidence.pagination == {
        "limit": 1, "more": True, "next": "cursor-1",
        "object_count": 1,
    }
    evidence = sealed_pages[1].source_time_evidence
    assert [item.object_id for item in evidence] == ["indicator--2"]
    late_objects = sealed_pages[1].review.late_objects
    assert [item.object_id for item in late_objects] == ["indicator--2"]
