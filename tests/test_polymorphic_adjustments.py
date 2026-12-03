"""Polymorphic clearing-batch adjustments.

The clearing interface accepts mixed-version batches: legacy records carry
only a `discount` field, while voucher records are distinguished by a type
code and validate their voucher number and rate with completely different
rules. Each branch is declared as an explicit schema; a single dispatching
field routes load/dump per record and reports unknown or ambiguous records
at their original position in the nested list.
"""

from dataclasses import dataclass

import pytest

from marshmallow import Schema, fields, post_load, validate
from marshmallow.exceptions import ValidationError

VOUCHER_TYPE_CODE = "VOUCHER"


@dataclass
class LegacyAdjustment:
    discount: float


@dataclass
class VoucherAdjustment:
    type: str
    voucher_no: str
    rate: float


@dataclass
class ClearingBatch:
    batch_id: str
    adjustments: list


class LegacyAdjustmentSchema(Schema):
    """Legacy branch: only a discount ratio in the open interval (0, 1]."""

    discount = fields.Float(
        required=True,
        validate=validate.Range(min=0.0, max=1.0, min_inclusive=False),
    )

    @post_load
    def make_adjustment(self, data, **kwargs):
        return LegacyAdjustment(**data)


class VoucherAdjustmentSchema(Schema):
    """Voucher branch: type code plus voucher number and rate, each with
    its own validation rule."""

    type = fields.String(required=True, validate=validate.OneOf([VOUCHER_TYPE_CODE]))
    voucher_no = fields.String(
        required=True, validate=validate.Regexp(r"^[A-Z]{2}-\d{8}$")
    )
    rate = fields.Float(required=True, validate=validate.Range(min=0.0, max=0.5))

    @post_load
    def make_adjustment(self, data, **kwargs):
        return VoucherAdjustment(**data)


class AdjustmentField(fields.Field):
    """Dispatches each adjustment record to its branch schema.

    Load: a record hits the legacy branch when it carries a `discount`
    key and the voucher branch when its type code matches. Zero hits means
    an unknown record, more than one hit means an ambiguous record; both
    are reported at the record's position by the enclosing `List` field.
    Dump: the branch is selected by the record's class.
    """

    default_error_messages = {
        "invalid": "Not a valid adjustment record.",
        "unknown": "Unknown adjustment record.",
        "ambiguous": "Adjustment record matches multiple branches.",
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.branch_schemas = {
            "legacy": LegacyAdjustmentSchema(),
            "voucher": VoucherAdjustmentSchema(),
        }
        self.dump_schemas = {
            LegacyAdjustment: self.branch_schemas["legacy"],
            VoucherAdjustment: self.branch_schemas["voucher"],
        }

    @staticmethod
    def _match_branches(value):
        hits = []
        if "discount" in value:
            hits.append("legacy")
        if value.get("type") == VOUCHER_TYPE_CODE:
            hits.append("voucher")
        return hits

    def _deserialize(self, value, attr, data, **kwargs):
        if not isinstance(value, dict):
            raise self.make_error("invalid")
        hits = self._match_branches(value)
        if not hits:
            raise self.make_error("unknown")
        if len(hits) > 1:
            raise self.make_error("ambiguous")
        return self.branch_schemas[hits[0]].load(value)

    def _serialize(self, value, attr, obj, **kwargs):
        schema = self.dump_schemas.get(type(value))
        if schema is None:
            raise self.make_error("unknown")
        return schema.dump(value)


class ClearingBatchSchema(Schema):
    batch_id = fields.String(required=True)
    adjustments = fields.List(AdjustmentField(), required=True)

    @post_load
    def make_batch(self, data, **kwargs):
        return ClearingBatch(**data)


LEGACY_RECORD = {"discount": 0.85}
VOUCHER_RECORD = {"type": "VOUCHER", "voucher_no": "AB-12345678", "rate": 0.2}


@pytest.fixture
def schema():
    return ClearingBatchSchema()


class TestMixedBatchLoad:
    def test_each_record_dispatches_to_its_branch(self, schema):
        data = {
            "batch_id": "B-1",
            "adjustments": [LEGACY_RECORD, VOUCHER_RECORD],
        }

        batch = schema.load(data)

        assert batch.adjustments == [
            LegacyAdjustment(discount=0.85),
            VoucherAdjustment(type="VOUCHER", voucher_no="AB-12345678", rate=0.2),
        ]

    def test_unknown_record_located_at_its_index(self, schema):
        data = {
            "batch_id": "B-1",
            "adjustments": [LEGACY_RECORD, {"memo": "no branch"}, VOUCHER_RECORD],
        }

        with pytest.raises(ValidationError) as excinfo:
            schema.load(data)

        assert excinfo.value.messages == {
            "adjustments": {1: ["Unknown adjustment record."]}
        }

    def test_unknown_type_code_located_at_its_index(self, schema):
        record = {"type": "COUPON", "voucher_no": "AB-12345678", "rate": 0.2}
        data = {"batch_id": "B-1", "adjustments": [VOUCHER_RECORD, record]}

        with pytest.raises(ValidationError) as excinfo:
            schema.load(data)

        assert excinfo.value.messages == {
            "adjustments": {1: ["Unknown adjustment record."]}
        }

    def test_ambiguous_record_located_at_its_index(self, schema):
        ambiguous = {"discount": 0.9, **VOUCHER_RECORD}
        data = {"batch_id": "B-1", "adjustments": [ambiguous, LEGACY_RECORD]}

        with pytest.raises(ValidationError) as excinfo:
            schema.load(data)

        assert excinfo.value.messages == {
            "adjustments": {0: ["Adjustment record matches multiple branches."]}
        }

    def test_valid_records_survive_in_valid_data(self, schema):
        data = {
            "batch_id": "B-1",
            "adjustments": [LEGACY_RECORD, {"memo": "no branch"}],
        }

        with pytest.raises(ValidationError) as excinfo:
            schema.load(data)

        assert excinfo.value.valid_data["adjustments"] == [
            LegacyAdjustment(discount=0.85)
        ]


class TestBranchValidation:
    def test_voucher_number_and_rate_rules(self, schema):
        bad_voucher = {"type": "VOUCHER", "voucher_no": "not-a-voucher", "rate": 0.9}
        data = {"batch_id": "B-1", "adjustments": [LEGACY_RECORD, bad_voucher]}

        with pytest.raises(ValidationError) as excinfo:
            schema.load(data)

        messages = excinfo.value.messages["adjustments"][1]
        assert messages["voucher_no"] == ["String does not match expected pattern."]
        assert messages["rate"] == [
            "Must be greater than or equal to 0.0 and less than or equal to 0.5."
        ]

    def test_legacy_discount_rule(self, schema):
        data = {"batch_id": "B-1", "adjustments": [{"discount": 1.5}]}

        with pytest.raises(ValidationError) as excinfo:
            schema.load(data)

        assert excinfo.value.messages["adjustments"][0]["discount"] == [
            "Must be greater than 0.0 and less than or equal to 1.0."
        ]


class TestMixedBatchDump:
    def test_dump_dispatches_by_record_type(self, schema):
        batch = ClearingBatch(
            batch_id="B-2",
            adjustments=[
                VoucherAdjustment(type="VOUCHER", voucher_no="CD-87654321", rate=0.1),
                LegacyAdjustment(discount=0.5),
            ],
        )

        assert schema.dump(batch) == {
            "batch_id": "B-2",
            "adjustments": [
                {"type": "VOUCHER", "voucher_no": "CD-87654321", "rate": 0.1},
                {"discount": 0.5},
            ],
        }

    def test_mixed_batch_round_trip_keeps_each_shape(self, schema):
        data = {
            "batch_id": "B-3",
            "adjustments": [VOUCHER_RECORD, LEGACY_RECORD],
        }

        assert schema.dump(schema.load(data)) == data
