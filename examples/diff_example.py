"""Compare two collector payloads carrying the same measurement row."""

from marshmallow import Schema, fields


class SampleSchema(Schema):
    sample_id = fields.Str(data_key="sampleId", required=True)
    reading = fields.Decimal(
        data_key="reading", places=2, as_string=True, required=True
    )


class MeasurementSchema(Schema):
    row_key = fields.Str(data_key="rowKey", required=True)
    observed_at = fields.DateTime(data_key="observedAt", required=True)
    amount = fields.Decimal(data_key="amount", places=2, as_string=True)
    samples = fields.List(fields.Nested(SampleSchema), data_key="sampleList")


left = {
    "rowKey": "row-1",
    "observedAt": "2026-12-02T10:00:00+08:00",
    "amount": "1.2300",
    "sampleList": [
        {"sampleId": "a", "reading": "1.20"},
        {"sampleId": "b", "reading": "2.30"},
    ],
}

# Equivalent timezone and Decimal representations, but the list is reordered.
right = {
    "rowKey": "row-1",
    "observedAt": "2026-12-02T02:00:00Z",
    "amount": 1.23,
    "sampleList": [
        {"sampleId": "b", "reading": 2.3},
        {"sampleId": "a", "reading": 1.2},
    ],
}

schema = MeasurementSchema()
report = schema.diff(left, right, list_keys={"sampleList": "sampleId"})
print("equivalent:", report["equal"])

# Change only one measurement. Order is still different on the two sides.
right["sampleList"][0]["reading"] = 2.35
report = schema.diff(left, right, list_keys={"sampleList": "sampleId"})
for difference in report["differences"]:
    print(difference["path"])
    print("  left :", difference["left_path"], difference["left"]["source"])
    print("  right:", difference["right_path"], difference["right"]["source"])
