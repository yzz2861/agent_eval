Comparing API payloads
======================

`Schema.diff <marshmallow.Schema.diff>` compares two payloads using the
schema's field conversion rules. Values are compared after deserialization, so
equivalent aware datetimes (different UTC offsets) and equivalent decimals
(different scale or JSON number/string representation) are not reported as
changes.

Each reported field keeps both original external paths. A keyed nested list is
matched by a caller-selected business key, never by the list's current order.
This means reordering a list does not create a false change, and a real change
still points at the correct index on each side. Missing values, load defaults,
and explicit ``NULL`` values have distinct ``source`` values.

.. code-block:: python

    from marshmallow import Schema, fields


    class SampleSchema(Schema):
        sample_id = fields.Str(data_key="sampleId", required=True)
        reading = fields.Decimal(
            data_key="reading", places=2, as_string=True, required=True
        )


    class MeasurementSchema(Schema):
        row_key = fields.Str(data_key="rowKey", required=True)
        observed_at = fields.DateTime(data_key="observedAt", required=True)
        samples = fields.List(fields.Nested(SampleSchema), data_key="sampleList")


    left = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T10:00:00+08:00",
        "sampleList": [
            {"sampleId": "a", "reading": "1.20"},
            {"sampleId": "b", "reading": "2.30"},
        ],
    }
    right = {
        "rowKey": "row-1",
        "observedAt": "2026-12-02T02:00:00Z",
        "sampleList": [
            {"sampleId": "b", "reading": 2.35},
            {"sampleId": "a", "reading": 1.2},
        ],
    }

    report = MeasurementSchema().diff(
        left, right, list_keys={"sampleList": "sampleId"}
    )
    report["equal"]  # False
    report["differences"][0]["left_path"]  # 'sampleList[1].reading'
    report["differences"][0]["right_path"]  # 'sampleList[0].reading'

Payloads are loaded once per side. Schema ``pre_load`` / ``post_load`` hooks,
field processors, callable defaults, and validators therefore run once per
payload; the raw-input provenance walk does not deserialize again.

``list_keys`` accepts a mapping from field path to key field, a single key field
name applied to every nested list, a sequence of ``(path, key)`` pairs, or a
callable that receives a loaded list item. Nested lists without a configured
business key raise ``ValueError`` rather than falling back to list position.
