import pytest

from marshmallow import Schema, fields
from marshmallow.exceptions import ValidationError


class AddressSchema(Schema):
    city = fields.Str(required=True)
    legacy_route_code = fields.Historical()
    legacy_callback_token = fields.Historical()

    class Meta:
        version = 2

    def upgrade(self, data, *, from_version, to_version):
        if from_version == 1:
            # Deliberately rebuild the mapping. Historical fields must survive
            # even if a migration hook only copies the fields it knows about.
            upgraded = {}
            if "city_name" in data:
                upgraded["city"] = data["city_name"]
            return upgraded
        return data

    def downgrade(self, data, *, from_version, to_version):
        if to_version == 1:
            downgraded = {}
            if "city" in data:
                downgraded["city_name"] = data["city"]
            return downgraded
        return data


class OrderSchema(Schema):
    id = fields.Int(required=True)
    status = fields.Str(required=True)
    address = fields.Nested(AddressSchema)
    legacy_partner_note = fields.Historical()
    legacy_callback_id = fields.Historical()

    class Meta:
        version = 2

    def upgrade(self, data, *, from_version, to_version):
        if from_version == 1:
            upgraded = dict(data)
            if "state" in upgraded:
                upgraded["status"] = upgraded.pop("state")
            return upgraded
        return data

    def downgrade(self, data, *, from_version, to_version):
        if to_version == 1:
            downgraded = dict(data)
            if "status" in downgraded:
                downgraded["state"] = downgraded.pop("status")
            return downgraded
        return data


@pytest.fixture
def legacy_order():
    return {
        "id": 42,
        "state": "pending",
        "legacy_partner_note": "edited-by-old-system",
        "legacy_callback_id": "callback-1",
        "address": {
            "city_name": "Paris",
            "legacy_route_code": "route-9",
            "legacy_callback_token": "token-1",
        },
    }


def test_load_upgrades_and_dump_downgrades_with_history(legacy_order):
    schema = OrderSchema()

    loaded = schema.load(legacy_order, version=1)
    assert loaded == {
        "id": 42,
        "status": "pending",
        "legacy_partner_note": "edited-by-old-system",
        "legacy_callback_id": "callback-1",
        "address": {
            "city": "Paris",
            "legacy_route_code": "route-9",
            "legacy_callback_token": "token-1",
        },
    }

    # The current version edits one field. The old version keeps its own field.
    loaded["status"] = "shipped"
    dumped = schema.dump(loaded, version=1)

    assert dumped == {
        "id": 42,
        "state": "shipped",
        "legacy_partner_note": "edited-by-old-system",
        "legacy_callback_id": "callback-1",
        "address": {
            "city_name": "Paris",
            "legacy_route_code": "route-9",
            "legacy_callback_token": "token-1",
        },
    }


def test_current_version_dump_does_not_expose_historical_fields(legacy_order):
    schema = OrderSchema()
    loaded = schema.load(legacy_order, version=1)

    current = schema.dump(loaded)

    assert current["status"] == "pending"
    assert "legacy_partner_note" not in current
    assert "legacy_callback_id" not in current
    assert "legacy_route_code" not in current["address"]


def test_historical_fields_are_known_but_foreign_input_is_not(legacy_order):
    schema = OrderSchema()

    with pytest.raises(ValidationError) as exc_info:
        schema.load({**legacy_order, "not_a_legacy_field": "foreign"}, version=1)

    assert "not_a_legacy_field" in exc_info.value.messages


def test_versioned_partial_load(legacy_order):
    schema = OrderSchema()
    partial_legacy_order = dict(legacy_order)
    del partial_legacy_order["state"]

    loaded = schema.load(partial_legacy_order, version=1, partial=True)

    assert loaded["id"] == 42
    assert "status" not in loaded
    assert loaded["legacy_partner_note"] == "edited-by-old-system"
    assert loaded["address"]["city"] == "Paris"


def test_versioned_partial_propagates_to_nested(legacy_order):
    schema = OrderSchema()
    partial_legacy_order = dict(legacy_order)
    del partial_legacy_order["state"]
    partial_legacy_order["address"] = {
        "legacy_route_code": "route-9",
        "legacy_callback_token": "token-1",
    }

    loaded = schema.load(
        partial_legacy_order,
        version=1,
        partial=("status", "address.city"),
    )

    assert "status" not in loaded
    assert loaded["address"]["legacy_route_code"] == "route-9"
    assert "city" not in loaded["address"]


def test_constructor_version_is_used_as_default_entry(legacy_order):
    schema = OrderSchema(version=1)

    loaded = schema.load(legacy_order)
    loaded["status"] = "shipped"
    dumped = schema.dump(loaded)

    assert dumped["state"] == "shipped"
    assert dumped["legacy_callback_id"] == "callback-1"


def test_meta_historical_fields_declares_passthrough_fields():
    class ReceiptSchema(Schema):
        id = fields.Int()

        class Meta:
            version = 2
            historical_fields = ("legacy_a", "legacy_b")

    schema = ReceiptSchema(version=1)
    loaded = schema.load({"id": 1, "legacy_a": "a", "legacy_b": "b"})

    assert loaded == {"id": 1, "legacy_a": "a", "legacy_b": "b"}


def test_version_specific_hooks(legacy_order):
    class SpecificOrderSchema(OrderSchema):
        def upgrade_v1(self, data, **kwargs):
            upgraded = dict(data)
            upgraded["status"] = upgraded.pop("state")
            return upgraded

        def downgrade_v1(self, data, **kwargs):
            downgraded = dict(data)
            downgraded["state"] = downgraded.pop("status")
            return downgraded

    schema = SpecificOrderSchema()
    loaded = schema.load(legacy_order, version=1)
    loaded["status"] = "shipped"

    assert schema.dump(loaded, version=1)["state"] == "shipped"


def test_many_records(legacy_order):
    schema = OrderSchema(many=True)
    legacy_orders = [legacy_order, {**legacy_order, "id": 43}]

    loaded = schema.load(legacy_orders, version=1)
    assert [item["id"] for item in loaded] == [42, 43]

    assert schema.dump(loaded, version=1)[0]["address"]["city_name"] == "Paris"


def test_history_survives_in_place_mutating_hooks():
    class InPlaceSchema(Schema):
        new = fields.Str()
        legacy = fields.Historical()

        class Meta:
            version = 2

        def upgrade(self, data, **kwargs):
            data["new"] = data.pop("old")
            return data

        def downgrade(self, data, **kwargs):
            data["old"] = data.pop("new")
            return data

    schema = InPlaceSchema()
    loaded = schema.load({"old": "value", "legacy": "keep"}, version=1)
    assert loaded == {"new": "value", "legacy": "keep"}

    dumped = schema.dump(loaded, version=1)
    assert dumped == {"old": "value", "legacy": "keep"}


def test_historical_field_is_passthrough_without_versioning():
    class PassthroughSchema(Schema):
        value = fields.Str()
        legacy = fields.Historical()

    schema = PassthroughSchema()

    assert schema.load({"value": "x", "legacy": "keep"}) == {
        "value": "x",
        "legacy": "keep",
    }
    assert schema.dump({"value": "x", "legacy": "keep"}) == {
        "value": "x",
        "legacy": "keep",
    }
