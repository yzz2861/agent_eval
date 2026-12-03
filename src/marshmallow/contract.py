"""Runtime API contracts for schema instances.

This module turns the effective load and dump projections of a bound
``Schema`` instance into two inspectable trees.  A contract answers the
question that class declarations cannot answer on their own: which wire
field is accepted by a request, which field is emitted in a response, and
why a field is missing from one of those projections.
"""

from __future__ import annotations

import hashlib
import typing
from collections.abc import Mapping

from marshmallow import fields as ma_fields

if typing.TYPE_CHECKING:
    from marshmallow.fields import Field
    from marshmallow.schema import Schema


INPUT = "input"
OUTPUT = "output"

_DIRECTION_ALIASES = {
    "in": INPUT,
    "input": INPUT,
    "load": INPUT,
    "request": INPUT,
    "out": OUTPUT,
    "output": OUTPUT,
    "dump": OUTPUT,
    "response": OUTPUT,
}


def normalize_direction(direction: str | None) -> str | None:
    """Return the canonical ``input``/``output`` direction."""
    if direction is None:
        return None
    try:
        return _DIRECTION_ALIASES[direction.lower()]
    except (AttributeError, KeyError) as error:
        raise ValueError(
            f"Unknown contract direction {direction!r}; expected input or output."
        ) from error


class FieldContract(dict):
    """A JSON-compatible description of one field in a contract projection.

    Entries are also available as attributes, e.g. ``field.reason``.
    """

    def __getattr__(self, name: str) -> typing.Any:
        try:
            return self[name]
        except KeyError as error:
            raise AttributeError(name) from error


class FieldMap(dict):
    """Mapping of the fields present in a projection.

    Iteration and membership describe only fields that are actually part of
    the wire contract.  Looking up a field that was filtered out returns its
    exclusion explanation, so both of these are useful::

        "secret" not in contract.output.fields
        contract.output.fields["secret"].reason

    Use ``contract.excluded`` when only the filtered fields are needed.
    """

    def __init__(
        self,
        present: Mapping[str, FieldContract],
        excluded: Mapping[str, FieldContract],
    ) -> None:
        super().__init__(present)
        self._excluded = excluded

    def __missing__(self, key: str) -> FieldContract:
        try:
            return self._excluded[key]
        except KeyError as error:
            raise KeyError(key) from error

    def get(self, key: str, default: typing.Any = None) -> FieldContract | typing.Any:
        try:
            return self[key]
        except KeyError:
            return default

    def explain(self, name: str) -> FieldContract:
        """Return the present or excluded decision for ``name``."""
        return self[name]

    def why(self, name: str) -> FieldContract:
        """Alias for `explain`."""
        return self.explain(name)


class ContractNode(dict):
    """One schema node in an input or output contract tree.

    The mapping form is JSON-compatible.  Convenience attributes such as
    ``node.fields``, ``node.excluded`` and ``node.ref`` are provided for
    inspection code.
    """

    def __getattr__(self, name: str) -> typing.Any:
        try:
            return self[name]
        except KeyError as error:
            raise AttributeError(name) from error

    def explain(self, name: str) -> FieldContract:
        """Return why ``name`` is present or absent in this projection."""
        return self.fields[name]

    def why(self, name: str) -> FieldContract:
        """Alias for `explain`."""
        return self.explain(name)

    def get_field(
        self, name: str, default: typing.Any = None
    ) -> FieldContract | typing.Any:
        """Return a field decision without raising for unknown fields."""
        return self.fields.get(name, default)

    @property
    def all_fields(self) -> dict[str, FieldContract]:
        """Both present and excluded fields, keyed by schema field name."""
        fields = dict(self.fields)
        fields.update(self.excluded)
        return fields

    @property
    def external_fields(self) -> dict[str, FieldContract]:
        """Present fields keyed by their wire name (``data_key`` or name)."""
        return {field.wire_name: field for field in self.fields.values()}

    @property
    def wire_fields(self) -> dict[str, FieldContract]:
        """Alias for `external_fields`."""
        return self.external_fields

    @property
    def properties(self) -> dict[str, FieldContract]:
        """Alias for `external_fields` for JSON Schema-style consumers."""
        return self.external_fields

    def by_wire_name(
        self, name: str, default: typing.Any = None
    ) -> FieldContract | typing.Any:
        """Look up a field by its external/wire name."""
        return self.external_fields.get(name, default)


class SchemaContracts(dict):
    """The pair of contract trees for a schema instance."""

    def __init__(
        self,
        input_contract: ContractNode,
        output_contract: ContractNode,
        definitions: Mapping[str, ContractNode],
        pointers: Mapping[str, ContractNode],
    ) -> None:
        definitions = dict(definitions)
        pointers = dict(pointers)
        super().__init__(
            input=input_contract,
            output=output_contract,
            definitions=definitions,
            **{"$defs": pointers},
        )

    @property
    def input(self) -> ContractNode:
        return self[INPUT]

    @property
    def output(self) -> ContractNode:
        return self[OUTPUT]

    @property
    def load(self) -> ContractNode:
        return self.input

    @property
    def dump(self) -> ContractNode:
        return self.output

    @property
    def request(self) -> ContractNode:
        return self.input

    @property
    def response(self) -> ContractNode:
        return self.output

    @property
    def definitions(self) -> dict[str, ContractNode]:
        return dict.__getitem__(self, "definitions")

    @property
    def pointers(self) -> dict[str, ContractNode]:
        return dict.__getitem__(self, "$defs")

    def resolve_ref(self, ref: str | Mapping[str, typing.Any]) -> ContractNode:
        """Resolve a ``$ref`` value against this contract's definitions."""
        if isinstance(ref, Mapping):
            ref = ref.get("$ref") or ref.get("ref") or ref.get("ref_name")
        if not ref:
            raise KeyError(ref)
        if ref.startswith("#/$defs/"):
            return self.pointers[ref]
        try:
            return self.definitions[ref]
        except KeyError:
            return self.pointers[f"#/$defs/{ref}"]

    def __getitem__(self, key: str) -> typing.Any:
        if isinstance(key, str) and key.lower() in _DIRECTION_ALIASES:
            key = _DIRECTION_ALIASES[key.lower()]
        return super().__getitem__(key)

    def get(self, key: str, default: typing.Any = None) -> typing.Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: object) -> bool:
        if isinstance(key, str) and key.lower() in _DIRECTION_ALIASES:
            key = _DIRECTION_ALIASES[key.lower()]
        return super().__contains__(key)


class SchemaContractAccessor(dict):
    """Dual callable/attribute facade returned by ``schema.contract``.

    It supports both styles::

        contracts = schema.contract()
        input_tree = schema.contract.input
        output_tree = schema.contract("output")
    """

    def __init__(self, schema: Schema) -> None:
        self._schema = schema
        self._contracts: SchemaContracts = build_contracts(schema)
        super().__init__(self._contracts)

    def __call__(self, direction: str | None = None) -> SchemaContracts | ContractNode:
        contracts = self._contracts
        canonical = normalize_direction(direction)
        if canonical is None:
            return contracts
        return contracts[canonical]

    def __getattr__(self, name: str) -> typing.Any:
        return getattr(self._contracts, name)

    def __getitem__(self, key: str) -> typing.Any:
        return self._contracts[key]

    def __iter__(self) -> typing.Iterator[str]:
        return iter(self._contracts)

    def __len__(self) -> int:
        return len(self._contracts)

    def __contains__(self, key: object) -> bool:
        return key in self._contracts

    def get(self, key: str, default: typing.Any = None) -> typing.Any:
        return self._contracts.get(key, default)

    def __repr__(self) -> str:
        return f"<contract accessor for {self._schema!r}>"


def build_contracts(schema: Schema) -> SchemaContracts:
    """Build both projections for a schema instance."""
    builder = _ContractBuilder()
    input_contract = builder.build(schema, INPUT)
    output_contract = builder.build(schema, OUTPUT)
    return SchemaContracts(
        input_contract,
        output_contract,
        builder.definitions,
        builder.pointers,
    )


def build_contract(schema: Schema, direction: str = INPUT) -> ContractNode:
    """Build one projection for a schema instance."""
    builder = _ContractBuilder()
    return builder.build(schema, normalize_direction(direction) or INPUT)


class _ContractBuilder:
    def __init__(self) -> None:
        self._refs: dict[tuple[typing.Any, ...], str] = {}
        self._ref_owners: dict[str, tuple[typing.Any, ...]] = {}
        self._nodes: dict[tuple[typing.Any, ...], ContractNode] = {}
        self._active: set[tuple[typing.Any, ...]] = set()

    @property
    def definitions(self) -> dict[str, ContractNode]:
        return {
            ref.removeprefix("#/$defs/"): node for ref, node in self.pointers.items()
        }

    @property
    def pointers(self) -> dict[str, ContractNode]:
        return {ref: self._nodes[key] for key, ref in self._refs.items()}

    def build(self, schema: Schema, direction: str) -> ContractNode:
        return self._build_node(schema, direction)

    def _projection_key(self, schema: Schema, direction: str) -> tuple[typing.Any, ...]:
        return (
            schema.__class__,
            direction,
            tuple(schema.fields),
            tuple(schema.load_fields),
            tuple(schema.dump_fields),
            tuple(sorted(schema.only)) if schema.only is not None else None,
            tuple(sorted(schema.exclude)),
            tuple(sorted(schema.load_only)),
            tuple(sorted(schema.dump_only)),
            tuple(schema.opts.fields),
            bool(schema.many),
            schema.unknown,
        )

    def _ref_for(self, key: tuple[typing.Any, ...], direction: str) -> str:
        existing = self._refs.get(key)
        if existing is not None:
            return existing
        schema_class = key[0]
        base = f"{schema_class.__name__}.{direction}"
        ref = f"#/$defs/{base}"
        if ref in self._ref_owners and self._ref_owners[ref] != key:
            signature = (
                f"{schema_class.__module__}|{schema_class.__qualname__}|{key[2:]!r}"
            )
            suffix = hashlib.sha256(signature.encode()).hexdigest()[:8]
            ref = f"#/$defs/{base}.{suffix}"
            counter = 2
            while ref in self._ref_owners and self._ref_owners[ref] != key:
                ref = f"#/$defs/{base}.{suffix}.{counter}"
                counter += 1
        self._refs[key] = ref
        self._ref_owners[ref] = key
        return ref

    def _ref_node(self, key: tuple[typing.Any, ...], direction: str) -> ContractNode:
        ref = self._ref_for(key, direction)
        return ContractNode(
            {
                "$ref": ref,
                "ref": ref,
                "ref_name": ref.removeprefix("#/$defs/"),
            }
        )

    def _build_node(self, schema: Schema, direction: str) -> ContractNode:
        key = self._projection_key(schema, direction)
        if key in self._active or key in self._nodes:
            return self._ref_node(key, direction)

        ref = self._ref_for(key, direction)
        options = _schema_options(schema)
        node = ContractNode(
            {
                "schema": schema.__class__.__name__,
                "schema_name": schema.__class__.__name__,
                "schema_qualname": schema.__class__.__qualname__,
                "schema_module": schema.__class__.__module__,
                "direction": direction,
                "projection": direction,
                "ref": ref,
                "ref_name": ref.removeprefix("#/$defs/"),
                "fields": FieldMap({}, {}),
                "excluded": {},
                "options": options,
                **options,
            }
        )
        self._nodes[key] = node
        self._active.add(key)
        try:
            present_fields = (
                schema.load_fields if direction == INPUT else schema.dump_fields
            )
            present = {
                name: self._field_contract(
                    schema, name, field, direction, present=True, reasons=["included"]
                )
                for name, field in present_fields.items()
            }
            excluded = {}
            for name, field in schema.declared_fields.items():
                if name in present:
                    continue
                reasons = _exclusion_reasons(schema, name, field, direction)
                excluded[name] = self._field_contract(
                    schema, name, field, direction, present=False, reasons=reasons
                )

            # Include names that were excluded before field selection (e.g. by
            # Meta.fields) and, defensively, names mentioned only in options.
            for name in _candidate_names(schema):
                if name in present or name in excluded:
                    continue
                field = schema.declared_fields.get(name)
                if field is None:
                    continue
                reasons = _exclusion_reasons(schema, name, field, direction)
                excluded[name] = self._field_contract(
                    schema, name, field, direction, present=False, reasons=reasons
                )
        finally:
            self._active.remove(key)

        node["fields"] = FieldMap(present, excluded)
        node["excluded"] = excluded
        return node

    def _field_contract(
        self,
        schema: Schema,
        name: str,
        field: Field,
        direction: str,
        *,
        present: bool,
        reasons: list[str],
    ) -> FieldContract:
        loadable = not field.dump_only
        dumpable = not field.load_only
        active_in = _active_projections(schema, name, field)
        reason = reasons[0] if reasons else "included"
        entry = FieldContract(
            {
                "name": name,
                "data_key": field.data_key,
                "wire_name": field.data_key or name,
                "attribute": field.attribute,
                "type": field.__class__.__name__,
                "field_class": f"{field.__class__.__module__}.{field.__class__.__qualname__}",
                "direction": direction,
                "projection": direction,
                "present": present,
                "included": present,
                "selected": present,
                "active_in": active_in,
                "only_in": active_in[0] if len(active_in) == 1 else None,
                "reason": reason,
                "code": reason,
                "reasons": list(reasons),
                "message": _reason_message(name, direction, reasons),
                "load": loadable,
                "dump": dumpable,
                "load_only": field.load_only,
                "dump_only": field.dump_only,
                "required": field.required,
                "allow_none": field.allow_none,
                "many": bool(getattr(field, "many", False)),
                "metadata": dict(field.metadata),
                "provenance": _field_provenance(schema, name, field),
            }
        )
        if present:
            children = self._nested_children(field, direction)
            if children:
                entry["children"] = children
                entry["nested"] = children[0]["schema"]
                entry["target"] = children[0]["schema"]
        return entry

    def _nested_children(
        self, field: Field, direction: str, role: str = "value"
    ) -> list[dict[str, typing.Any]]:
        children: list[dict[str, typing.Any]] = []
        if isinstance(field, ma_fields.Nested):
            target = self._build_node(field.schema, direction)
            child = {"role": role, "schema": target, "target": target}
            if isinstance(field, ma_fields.Pluck):
                child["pluck"] = field.field_name
                child["serialized_as"] = "scalar" if direction == OUTPUT else "object"
            children.append(child)
        elif isinstance(field, ma_fields.List):
            children.extend(self._nested_children(field.inner, direction, "item"))
        elif isinstance(field, ma_fields.Tuple):
            for index, item in enumerate(field.tuple_fields):
                children.extend(
                    self._nested_children(item, direction, f"item[{index}]")
                )
        elif isinstance(field, ma_fields.Mapping):
            if field.key_field is not None:
                children.extend(
                    self._nested_children(field.key_field, direction, "key")
                )
            if field.value_field is not None:
                children.extend(
                    self._nested_children(field.value_field, direction, "value")
                )
        return children


def _schema_options(schema: Schema) -> dict[str, typing.Any]:
    return {
        "only": _sorted_or_none(schema.only),
        "exclude": _sorted(schema.exclude),
        "load_only": _sorted(schema.load_only),
        "dump_only": _sorted(schema.dump_only),
        "fields": list(schema.opts.fields),
        "many": schema.many,
        "unknown": schema.unknown,
    }


def _sorted(values: typing.Iterable[str] | None) -> list[str]:
    return sorted(values) if values is not None else []


def _sorted_or_none(values: typing.Iterable[str] | None) -> list[str] | None:
    return sorted(values) if values is not None else None


def _candidate_names(schema: Schema) -> list[str]:
    names = list(schema.declared_fields)
    for option in (schema.opts.fields, schema.only, schema.exclude):
        if option is None:
            continue
        for name in option:
            if name not in names:
                names.append(name)
    return names


def _exclusion_reasons(
    schema: Schema, name: str, field: Field, direction: str
) -> list[str]:
    reasons: list[str] = []
    if schema.opts.fields and name not in schema.opts.fields:
        reasons.append("meta_fields")
    if schema.only is not None and name not in schema.only:
        reasons.append("only")
    if name in schema.exclude:
        reasons.append("exclude")
    if name not in schema.fields and not reasons:
        reasons.append("not_selected")
    if direction == INPUT and field.dump_only:
        reasons.append("dump_only")
    if direction == OUTPUT and field.load_only:
        reasons.append("load_only")
    if not reasons:
        reasons.append("not_selected")
    return reasons


def _active_projections(schema: Schema, name: str, field: Field) -> list[str]:
    if name not in schema.fields:
        return []
    active = []
    if not field.dump_only:
        active.append(INPUT)
    if not field.load_only:
        active.append(OUTPUT)
    return active


def _reason_message(name: str, direction: str, reasons: list[str]) -> str:
    projection = "input/request" if direction == INPUT else "output/response"
    if reasons == ["included"]:
        return f"Field {name!r} is included in the {projection} contract."
    if reasons[0] == "included":
        return f"Field {name!r} is included in the {projection} contract."
    messages = []
    for reason in reasons:
        if reason == "load_only":
            messages.append(
                f"Field {name!r} is load-only (write-only), so it is omitted "
                "from the output/response contract."
            )
        elif reason == "dump_only":
            messages.append(
                f"Field {name!r} is dump-only (read-only), so it is omitted "
                "from the input/request contract."
            )
        elif reason == "only":
            messages.append(
                f"Field {name!r} is not selected by the effective only option."
            )
        elif reason == "exclude":
            messages.append(f"Field {name!r} is removed by an exclude option.")
        elif reason == "meta_fields":
            messages.append(
                f"Field {name!r} is not listed by the schema's Meta.fields option."
            )
        else:
            messages.append(f"Field {name!r} is not selected for this projection.")
    return " ".join(messages)


def _field_provenance(schema: Schema, name: str, field: Field) -> dict[str, typing.Any]:
    schema_class = schema.__class__
    class_field = schema_class._declared_fields.get(name)  # noqa: SLF001
    declared_in = None
    if class_field is not None:
        for base in reversed(schema_class.__mro__):
            fields = base.__dict__.get("_declared_fields")
            if fields is not None and fields.get(name) is class_field:
                declared_in = base
                break

    overrides = []
    if declared_in is not None:
        seen_declaring = False
        for base in schema_class.__mro__:
            if base is declared_in:
                seen_declaring = True
                continue
            if not seen_declaring:
                continue
            fields = base.__dict__.get("_declared_fields")
            if fields is not None and fields.get(name) is not class_field:
                if name in fields and base.__name__ not in overrides:
                    overrides.append(base.__name__)

    if declared_in is None:
        declared_name = schema_class.__name__
        declared_qualname = schema_class.__qualname__
        declared_module = schema_class.__module__
        source = "declared"
    else:
        declared_name = declared_in.__name__
        declared_qualname = declared_in.__qualname__
        declared_module = declared_in.__module__
        source = "declared" if declared_in is schema_class else "inherited"

    load_only_source = _flag_source(
        effective=field.load_only,
        class_field=class_field,
        flag_name="load_only",
        in_schema_option=name in schema.load_only,
    )
    dump_only_source = _flag_source(
        effective=field.dump_only,
        class_field=class_field,
        flag_name="dump_only",
        in_schema_option=name in schema.dump_only,
    )
    return {
        "declared_in": declared_name,
        "declared_in_qualname": declared_qualname,
        "declared_in_module": declared_module,
        "effective_from": schema_class.__name__,
        "source": source,
        "inherited": source == "inherited",
        "overrides": overrides,
        "overridden": bool(overrides),
        "load_only_source": load_only_source,
        "dump_only_source": dump_only_source,
    }


def _flag_source(
    *,
    effective: bool,
    class_field: Field | None,
    flag_name: str,
    in_schema_option: bool,
) -> str | None:
    if not effective:
        return None
    if class_field is not None and getattr(class_field, flag_name, False):
        return "field"
    if in_schema_option:
        return "schema"
    return "field"
