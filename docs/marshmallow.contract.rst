Runtime contracts
=================

.. automodule:: marshmallow.contract
    :members: ContractNode, FieldContract, SchemaContracts, build_contract, build_contracts

Schema instances expose the same trees directly::

    contracts = schema.contract()
    input_tree = contracts.input
    output_tree = contracts.output

Each tree contains a ``fields`` mapping for fields that are part of that
projection.  Looking up a filtered field still returns its explanation, and
``tree.excluded`` contains all filtered fields::

    assert "password" not in contracts.output.fields
    contracts.output.fields["password"].reason == "load_only"
    contracts.output.excluded["password"].message

Nested schema definitions are expanded on first use.  Recursive references
are stable ``$ref`` strings collected in ``contracts.definitions`` (and
``contracts["$defs"]``)::

    ref = contracts.output.fields["children"].nested["$ref"]
    contracts.resolve_ref(ref)
