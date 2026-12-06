import pytest

from marshmallow import (
    UNCHECKED,
    ErrorView,
    Schema,
    ValidationBudget,
    ValidationError,
    fields,
)


def test_budget_stops_after_last_subfield_and_reports_item():
    converted = []

    class Conversion(fields.Field):
        def _deserialize(self, value, attr, data, **kwargs):
            converted.append(value)
            return value.upper()

    class ReadingSchema(Schema):
        unit = Conversion()

    class StationSchema(Schema):
        readings = fields.List(fields.Nested(ReadingSchema))

    budget = ValidationBudget(3)
    data = {
        "readings": [
            {"unit": "celsius"},
            {"unit": "fahrenheit"},
            {"unit": "kelvin"},
            {"unit": "rankine"},
        ]
    }

    with pytest.raises(ValidationError) as excinfo:
        StationSchema().load(data, validation_budget=budget)

    error = excinfo.value
    assert converted == ["celsius", "fahrenheit", "kelvin"]
    assert budget.remaining == 0
    assert budget.last_index == 2
    assert budget.last_path == "readings.2.unit"
    assert error.unchecked.paths == ["readings.3.unit"]
    assert error.valid_data["readings"][3]["unit"] is UNCHECKED


def test_converter_can_charge_the_budget_once_per_subfield():
    seen = []

    class ChargingConversion(fields.Field):
        def _deserialize(self, value, attr, data, **kwargs):
            assert ValidationBudget.current().consume()
            seen.append(value)
            return value

    class Inner(Schema):
        value = ChargingConversion()

    class Outer(Schema):
        items = fields.List(fields.Nested(Inner))

    budget = ValidationBudget(2)
    view = Outer().validate(
        {"items": [{"value": 1}, {"value": 2}, {"value": 3}]},
        validation_budget=budget,
    )

    assert seen == [1, 2]
    assert isinstance(view, ErrorView)
    assert view.unchecked.paths == ["items.2.value"]
    assert view.status("items.1.value") == "unknown"
    assert view.status("items.2.value") == "unchecked"
    assert view.get("items.2.value") is UNCHECKED


def test_error_view_keeps_normal_dict_lookup_and_can_query_nested_errors():
    class ReadingSchema(Schema):
        value = fields.Integer()

    class StationSchema(Schema):
        readings = fields.List(fields.Nested(ReadingSchema))

    data = {"readings": [{"value": "bad"}, {"value": "also bad"}, {"value": 3}]}
    view = StationSchema().validate(data, validation_budget=2)

    assert isinstance(view, dict)
    assert view == {
        "readings": {
            0: {"value": ["Not a valid integer."]},
            1: {"value": ["Not a valid integer."]},
        }
    }
    assert view["readings"][0]["value"] == ["Not a valid integer."]
    assert view.errors_at("readings.0.value") == ["Not a valid integer."]
    assert view.status("readings.0.value") == "error"
    assert view.status("readings.2.value") == "unchecked"
    assert view.unchecked == {"readings.2.value"}


def test_single_item_contract_is_unchanged_when_budget_is_sufficient():
    class ReadingSchema(Schema):
        value = fields.Integer()

    class StationSchema(Schema):
        reading = fields.Nested(ReadingSchema)

    data = {"reading": {"value": 2}}
    assert StationSchema().load(data) == data
    assert StationSchema().load(data, validation_budget=1) == data
    assert type(StationSchema().validate(data, validation_budget=1)) is dict


def test_budget_is_call_scoped_and_integer_aliases_are_supported():
    class ReadingSchema(Schema):
        value = fields.Integer()

    class StationSchema(Schema):
        readings = fields.List(fields.Nested(ReadingSchema))

    data = {"readings": [{"value": 1}, {"value": 2}, {"value": 3}]}
    schema = StationSchema()

    with pytest.raises(ValidationError):
        schema.load(data, max_validations=1)

    assert schema.load(data) == data
    assert schema.load(data, max_conversions=3) == data
