import pytest

from marshmallow import Schema, fields
from marshmallow.exceptions import ValidationError


def derive_billing_area(currency, tax_rate, province):
    return f"{currency}:{tax_rate}:{province}"


class InvoiceSchema(Schema):
    class Meta:
        register = False

    currency = fields.Str()
    tax_rate = fields.Decimal(as_string=True)
    province = fields.Str()
    billing_area = fields.Derived(
        depends=("currency", "tax_rate", "province"),
        derive=derive_billing_area,
    )


class DataKeyInvoiceSchema(Schema):
    class Meta:
        register = False

    currency = fields.Str(data_key="currencyCode")
    tax_rate = fields.Str(data_key="taxRate")
    province = fields.Str()
    billing_area = fields.Derived(
        depends=("currency", "tax_rate", "province"),
        derive=derive_billing_area,
        data_key="billingArea",
    )


def invoice():
    return {
        "currency": "CNY",
        "tax_rate": "13",
        "province": "Beijing",
    }


def test_derived_field_is_computed_after_dependencies_are_deserialized():
    loaded = InvoiceSchema().load(invoice())

    assert loaded["billing_area"] == "CNY:13:Beijing"
    assert str(loaded["tax_rate"]) == "13"


def test_derived_field_accepts_legacy_direct_input_without_dependencies():
    loaded = InvoiceSchema().load({"billing_area": "legacy-area"})

    assert loaded["billing_area"] == "legacy-area"


def test_partial_update_reuses_previous_currency_and_recomputes():
    schema = InvoiceSchema()
    previous = schema.load(invoice())

    loaded = schema.load(
        {"province": "Shanghai"},
        partial=True,
        previous_data=previous,
    )

    assert loaded == {
        "province": "Shanghai",
        "billing_area": "CNY:13:Shanghai",
    }


def test_partial_update_reuses_last_loaded_state_without_explicit_previous():
    schema = InvoiceSchema()
    schema.load(invoice())

    first = schema.load({"province": "Shanghai"}, partial=True)
    second = schema.load({"province": "Guangdong"}, partial=True)

    assert first["billing_area"] == "CNY:13:Shanghai"
    assert second["billing_area"] == "CNY:13:Guangdong"


def test_partial_update_reports_insufficient_dependencies():
    with pytest.raises(ValidationError) as exc_info:
        InvoiceSchema().load({"province": "Shanghai"}, partial=True)

    message = exc_info.value.messages["billing_area"][0]
    assert "currency" in message
    assert "tax_rate" in message


def test_conflicting_direct_input_is_reported_on_input_key():
    schema = DataKeyInvoiceSchema()
    previous = schema.load(
        {
            "currencyCode": "CNY",
            "taxRate": "13",
            "province": "Beijing",
        }
    )

    with pytest.raises(ValidationError) as exc_info:
        schema.load(
            {"province": "Shanghai", "billingArea": previous["billing_area"]},
            partial=True,
            previous_data=previous,
        )

    assert "billingArea" in exc_info.value.messages
    assert "conflicts" in exc_info.value.messages["billingArea"][0]


def test_matching_direct_input_is_accepted():
    loaded = InvoiceSchema().load({**invoice(), "billing_area": "CNY:13:Beijing"})

    assert loaded["billing_area"] == "CNY:13:Beijing"


def test_recompute_on_dependency_collection_skips_unchanged_inputs():
    calls = []

    def derive(values):
        calls.append(values)
        return f"{values['currency']}:{values['province']}"

    class RecomputeSchema(Schema):
        class Meta:
            register = False

        currency = fields.Str()
        province = fields.Str()
        billing_area = fields.Derived(
            depends=("currency", "province"),
            derive=derive,
            recompute_on=("province",),
        )

    previous = RecomputeSchema().load({"currency": "CNY", "province": "Beijing"})
    loaded = RecomputeSchema().load(
        {"currency": "USD", "province": "Beijing"},
        previous_data=previous,
    )

    assert loaded["billing_area"] == "CNY:Beijing"
    assert len(calls) == 1


def test_derive_can_be_a_schema_method_and_mapping_argument():
    class MethodSchema(Schema):
        class Meta:
            register = False

        a = fields.Int()
        b = fields.Int()
        total = fields.Derived("add", depends_on=("a", "b"))
        product = fields.Derived(
            depends_on=("a", "b"), compute=lambda values: values["a"] * values["b"]
        )

        def add(self, a, b):
            return a + b

    loaded = MethodSchema().load({"a": 3, "b": 4})

    assert loaded["total"] == 7
    assert loaded["product"] == 12


def test_derived_field_can_be_computed_on_dump():
    dumped = InvoiceSchema().dump(invoice())

    assert dumped["billing_area"] == "CNY:13:Beijing"
