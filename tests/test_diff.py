import pytest

from marshmallow import Schema, fields, post_load, pre_load


class SampleSchema(Schema):
    sample_id = fields.Str(data_key="sampleId", required=True)
    value = fields.Decimal(data_key="reading", places=2, as_string=True, required=True)


class MeasurementSchema(Schema):
    row_key = fields.Str(data_key="rowKey", required=True)
    observed_at = fields.DateTime(data_key="observedAt", required=True)
    amount = fields.Decimal(data_key="amount", places=2, as_string=True)
    samples = fields.List(fields.Nested(SampleSchema), data_key="sampleList")


def test_equivalent_timezone_and_decimal_payloads_are_equal():
    left = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T10:00:00+08:00",
        "amount": "1.2300",
        "sampleList": [
            {"sampleId": "a", "reading": "1.20"},
            {"sampleId": "b", "reading": "2.30"},
        ],
    }
    right = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T02:00:00Z",
        "amount": 1.23,
        "sampleList": [
            {"sampleId": "b", "reading": 2.3},
            {"sampleId": "a", "reading": 1.2},
        ],
    }

    report = MeasurementSchema().diff(left, right, list_keys={"sampleList": "sampleId"})

    assert report.equal
    assert report.differences == []
    assert not report


def test_single_changed_measurement_reports_both_original_fields():
    left = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T10:00:00+08:00",
        "amount": "1.2300",
        "sampleList": [
            {"sampleId": "a", "reading": "1.20"},
            {"sampleId": "b", "reading": "2.30"},
        ],
    }
    right = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T02:00:00Z",
        "amount": 1.23,
        "sampleList": [
            {"sampleId": "b", "reading": 2.35},
            {"sampleId": "a", "reading": 1.2},
        ],
    }

    report = MeasurementSchema().diff(left, right, list_keys={"samples": "sample_id"})

    assert not report.equal
    assert len(report.differences) == 1
    difference = report.differences[0]
    assert difference["path"] == "sampleList[sampleId='b'].reading"
    assert difference["left_path"] == "sampleList[1].reading"
    assert difference["right_path"] == "sampleList[0].reading"
    assert difference["left"]["value"] == "2.30"
    assert difference["right"]["value"] == "2.35"
    assert difference["left"]["source"] == difference["right"]["source"] == "input"


def test_missing_default_and_null_are_distinct_sources():
    class ItemSchema(Schema):
        name = fields.Str(required=True)
        note = fields.Str(data_key="noteText", allow_none=True)
        count = fields.Int(data_key="countVal", load_default=0)

    schema = ItemSchema()

    null_vs_missing = schema.diff(
        {"name": "x", "noteText": None}, {"name": "x"}
    ).differences[0]
    assert null_vs_missing["left_source"] == "null"
    assert null_vs_missing["right_source"] == "missing"

    explicit_vs_default = schema.diff(
        {"name": "x", "countVal": 0}, {"name": "x"}
    ).differences[0]
    assert explicit_vs_default["left_source"] == "input"
    assert explicit_vs_default["right_source"] == "default"
    assert (
        explicit_vs_default["left"]["value"]
        == explicit_vs_default["right"]["value"]
        == 0
    )

    missing_required = schema.diff(
        {"noteText": None, "countVal": 1},
        {"name": "x", "noteText": None, "countVal": 1},
    ).differences[0]
    assert missing_required["path"] == "name"
    assert missing_required["left_source"] == "missing"
    assert missing_required["right_source"] == "input"


def test_external_names_on_each_side_are_reported_from_the_original_payload():
    left = {
        "row_key": "row-1",
        "observed_at": "2026-12-02T02:00:00+00:00",
        "samples": [{"sample_id": "a", "value": "1.20"}],
    }
    right = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T10:00:00+08:00",
        "sampleList": [{"sampleId": "a", "reading": 1.3}],
    }

    report = MeasurementSchema().diff(left, right, list_keys={"samples": "sample_id"})
    difference = report.differences[0]

    assert difference["left_path"] == "samples[0].value"
    assert difference["right_path"] == "sampleList[0].reading"
    assert difference["left"]["raw"] == "1.20"
    assert difference["right"]["raw"] == 1.3


def test_hooks_run_once_per_payload():
    calls: list[str] = []

    class HookSchema(Schema):
        value = fields.Int()

        @pre_load
        def before_load(self, data, **kwargs):
            calls.append("pre")
            return data

        @post_load
        def after_load(self, data, **kwargs):
            calls.append("post")
            return data

    HookSchema().diff({"value": 1}, {"value": 2})

    assert calls == ["pre", "post", "pre", "post"]


def test_nested_list_requires_a_business_key():
    left = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T10:00:00+08:00",
        "sampleList": [{"sampleId": "a", "reading": "1.20"}],
    }
    right = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T02:00:00Z",
        "sampleList": [{"sampleId": "a", "reading": "1.20"}],
    }

    with pytest.raises(ValueError, match="business key"):
        MeasurementSchema().diff(left, right)


def test_duplicate_business_keys_are_rejected():
    left = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T10:00:00+08:00",
        "sampleList": [
            {"sampleId": "a", "reading": "1.20"},
            {"sampleId": "a", "reading": "2.30"},
        ],
    }
    right = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T02:00:00Z",
        "sampleList": [{"sampleId": "a", "reading": "1.20"}],
    }

    with pytest.raises(ValueError, match="Duplicate business key"):
        MeasurementSchema().diff(left, right, list_keys={"sampleList": "sampleId"})
