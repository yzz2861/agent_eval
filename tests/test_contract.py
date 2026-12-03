import json

from marshmallow import Schema, build_contract, fields


def test_input_and_output_contracts_use_effective_projection():
    class UserSchema(Schema):
        id = fields.Int(required=True)
        password = fields.Str(load_only=True)
        created_at = fields.Str(dump_only=True)

    schema = UserSchema()
    contracts = schema.contract()

    assert list(contracts.input.fields) == ["id", "password"]
    assert list(contracts.output.fields) == ["id", "created_at"]

    # Looking up an absent field still gives its exclusion explanation.
    assert "password" not in contracts.output.fields
    assert contracts.output.fields["password"].reason == "load_only"
    assert contracts.input.fields["created_at"].reason == "dump_only"
    assert contracts.output.why("password").present is False


def test_nested_only_and_load_only_are_reflected_in_both_projections():
    class ChildSchema(Schema):
        id = fields.Int()
        name = fields.Str()
        secret = fields.Str(load_only=True)
        server_value = fields.Str(dump_only=True)

    class ParentSchema(Schema):
        id = fields.Int()
        child = fields.Nested(ChildSchema, only=("id", "name", "secret"))

    contracts = ParentSchema().contract()
    child_input = contracts.input.fields["child"].nested
    child_output = contracts.output.fields["child"].nested

    assert list(child_input.fields) == ["id", "name", "secret"]
    assert list(child_output.fields) == ["id", "name"]
    assert child_output.fields["secret"].reason == "load_only"
    assert child_input.fields["server_value"].reason == "only"
    assert child_input.options["only"] == ["id", "name", "secret"]


def test_inherited_override_provenance_is_reported():
    class BaseSchema(Schema):
        token = fields.Str()
        note = fields.Str()

    class ChildSchema(BaseSchema):
        token = fields.Str(load_only=True)

    contract = ChildSchema().contract()
    token = contract.output.fields["token"]
    note = contract.output.fields["note"]

    assert token.reason == "load_only"
    assert token.provenance["declared_in"] == "ChildSchema"
    assert token.provenance["overrides"] == ["BaseSchema"]
    assert note.provenance["declared_in"] == "BaseSchema"
    assert note.provenance["source"] == "inherited"


def test_recursive_schema_uses_stable_refs_and_resolves():
    class NodeSchema(Schema):
        id = fields.Int()
        children = fields.List(fields.Nested(lambda: NodeSchema()))

    contracts = NodeSchema().contract()
    output = contracts.output
    children = output.fields["children"]
    ref = children.nested

    assert ref["$ref"] == "#/$defs/NodeSchema.output"
    assert contracts.resolve_ref(ref).ref == ref["$ref"]
    assert contracts.resolve_ref(ref)["schema"] == "NodeSchema"
    assert (
        json.loads(json.dumps(contracts))["output"]["fields"]["children"]["nested"][
            "$ref"
        ]
        == ref["$ref"]
    )


def test_same_child_class_can_have_two_nested_projections():
    class ItemSchema(Schema):
        id = fields.Int()
        name = fields.Str()
        secret = fields.Str(load_only=True)

    class EnvelopeSchema(Schema):
        item = fields.Nested(ItemSchema, only=("id",))
        detailed = fields.Nested(ItemSchema, only=("id", "name", "secret"))

    contracts = EnvelopeSchema().contract()
    item = contracts.input.fields["item"].nested
    detailed = contracts.input.fields["detailed"].nested

    assert list(item.fields) == ["id"]
    assert list(detailed.fields) == ["id", "name", "secret"]
    assert item.ref != detailed.ref
    assert "secret" in detailed.fields
    assert detailed.fields["secret"].reason == "included"


def test_meta_fields_exclusions_are_explained():
    class SelectiveSchema(Schema):
        first = fields.Str()
        second = fields.Str()
        third = fields.Str()

        class Meta:
            fields = ("first", "third")

    output = SelectiveSchema().contract("output")
    assert list(output.fields) == ["first", "third"]
    assert output.fields["second"].reason == "meta_fields"


def test_contract_accessor_aliases_and_builder_function():
    class SimpleSchema(Schema):
        name = fields.Str()

    schema = SimpleSchema()
    accessor = schema.contract
    assert accessor.load is accessor.input
    assert accessor.dump is accessor.output
    assert schema.contract("load").direction == "input"
    assert schema.input_contract.fields["name"].wire_name == "name"
    assert schema.output_contract.ref == "#/$defs/SimpleSchema.output"
    assert build_contract(schema, "dump") is not None
