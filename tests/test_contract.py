# SPDX-License-Identifier: MIT

"""Tests for attr.contract: explicit value-contract projection.

The scenarios mirror a rolling upgrade of two device-state versions that must
keep working as mutual queue deduplication keys:

- a custom case mapping reconciles differently-cased field names,
- same-named inherited fields keep their declaring origin,
- excluded fields never enter the key,
- every compatibility conflict is tagged with its comparison dimension.
"""

from __future__ import annotations

import json

import attr
import attr.contract as contract_module
import attr.value_contract as attr_value_contract
import attrs
import attrs.contract as attrs_contract_module
import attrs.value_contract as attrs_value_contract
import pytest

from attr.contract import (
    DEDUP_DIMENSIONS,
    DIMENSIONS,
    EQ,
    HASH,
    ORDER,
    CompatibilityReport,
    ContractConflict,
    ContractConflictError,
    ContractDefinitionError,
    DedupKeyQueue,
    KeyStrategy,
    UndeclaredKeyError,
    ValueContract,
    assert_compatible,
    can_share_dedup_key,
    casefold_key,
    check_compatibility,
    compare_contracts,
    declared_key,
    identity_key,
    lower_key,
    project_compare,
    project_equal,
    upper_key,
)
from attrs import define, field


def custom_case_map(name: str) -> str:
    """Custom case mapping: lower-case and drop underscores."""
    return name.lower().replace("_", "")


@define
class DeviceStateBase:
    device_id: str
    region: str
    status: str
    updated_at: str = field(eq=False)


@define
class DeviceStateV1(DeviceStateBase):
    """First rolled-out version: snake_case fields inherited from the base."""


@define
class DeviceStateV2:
    """Second version: case/separator-different names reconciled by the map."""

    DeviceID: str
    Region: str
    Status: str
    UpdatedAt: str = field(eq=False)


@define(order=True)
class RankBase:
    device_id: str
    rank: int


@define(order=True)
class RankV1(RankBase):
    """Inherits the same-named rank field."""


@define(order=True)
class RankV2(RankBase):
    """Same-named inherited field overridden with order disabled."""

    rank: int = field(order=False)


@define
class EqConflictOld:
    device_id: str
    trace: str


@define
class EqConflictNew:
    device_id: str
    trace: str = field(eq=False)


@define
class HashConflictOld:
    device_id: str
    fingerprint: str = field(hash=False)


@define
class HashConflictNew:
    device_id: str
    fingerprint: str


@define(order=True)
class OrderConflictOld:
    device_id: str
    priority: int


@define(order=True)
class OrderConflictNew:
    device_id: str
    priority: int = field(order=False)


@define
class KeyStrategyOld:
    code: str


@define
class KeyStrategyNew:
    code: str


def test_api_is_exported_from_both_namespaces():
    assert attrs_contract_module.ValueContract is ValueContract
    assert contract_module.ValueContract is ValueContract
    assert attrs.ValueContract is ValueContract
    assert attr.ValueContract is ValueContract
    assert attrs.compare_contracts is compare_contracts
    assert "contract" in attrs.__all__
    assert attrs_value_contract.ValueContract is ValueContract
    assert attr_value_contract.ValueContract is ValueContract
    assert set(DIMENSIONS) == {"eq", "hash", "order"}
    assert DEDUP_DIMENSIONS == (EQ, HASH)


def test_contract_lists_field_selection_and_key_strategy_per_dimension():
    @define
    class Listed:
        ident: str = field(eq=casefold_key)
        rank: int
        fingerprint: str = field(hash=False)
        volatile: str = field(eq=False)
        note: str

    contract = ValueContract(Listed)

    assert contract.field_names(EQ) == ("ident", "rank", "fingerprint", "note")
    assert contract.field_names(HASH) == ("ident", "rank", "note")
    assert contract.field_names(ORDER) == (
        "ident",
        "rank",
        "fingerprint",
        "note",
    )

    eq_entries = contract.eq
    assert eq_entries[0].name == "ident"
    assert eq_entries[0].key is casefold_key
    assert eq_entries[0].key_name == "casefold"
    assert eq_entries[1].key is None
    assert eq_entries[1].key_name is None

    # Hash mirrors the eq key strategy but honors hash=False selection.
    hash_entries = contract.hash
    assert hash_entries[0].key is casefold_key
    assert all(entry.name != "fingerprint" for entry in hash_entries)

    spec = contract.describe()
    assert set(spec["dimensions"]) == {EQ, HASH, ORDER}
    assert [entry["field"] for entry in spec["dimensions"][EQ]] == [
        "ident",
        "rank",
        "fingerprint",
        "note",
    ]
    assert spec["dimensions"][EQ][0]["key"] == "casefold"
    assert spec["dimensions"][HASH][0]["key"] == "casefold"
    json.dumps(spec["dimensions"])


def test_projection_applies_declared_keys_and_skips_excluded_fields():
    @define
    class Device:
        device_id: str = field(eq=casefold_key)
        label: str
        updated_at: str = field(eq=False)

    contract = ValueContract(Device)
    first = Device("DEV-1", "alpha", "t1")
    second = Device("dev-1", "alpha", "t2")

    assert contract.eq_key(first) == ("dev-1", "alpha")
    assert contract.eq_key(second) == ("dev-1", "alpha")
    assert contract(first) == contract.eq_key(first)
    assert contract.hash_key(first) == contract.hash_key(second)
    assert "updated_at" not in contract.field_names(EQ)
    assert hash(contract.hash_key(first)) == hash(contract.hash_key(second))


def test_bare_custom_key_function_is_rejected_for_lacking_compatibility():
    @define
    class BareKey:
        device_id: str = field(eq=lambda value: value.lower())

    with pytest.raises(UndeclaredKeyError) as exc_info:
        ValueContract(BareKey)
    assert exc_info.value.field == "device_id"
    assert exc_info.value.dimension == EQ
    assert "compat" in str(exc_info.value).lower()

    with pytest.raises(UndeclaredKeyError) as exc_info:
        ValueContract(DeviceStateV1, keys={"region": lambda value: value})
    assert exc_info.value.field == "region"

    # A KeyStrategy wrapper is the supported declaration vehicle.
    strategy = KeyStrategy(
        lambda value: value.lower(),
        name="manual-lower",
        compat={"normalization": "lower"},
    )
    contract = ValueContract(KeyStrategyOld, keys={"code": strategy})
    assert contract.eq[0].key is strategy
    assert contract.eq_key(KeyStrategyOld("Ab")) == ("ab",)

    # The decorator form produces a callable declared strategy.
    @declared_key(name="decorated-lower", compat={"normalization": "lower"})
    def decorated_lower(value: str) -> str:
        return value.lower()

    @define
    class Decorated:
        code: str = field(eq=decorated_lower)

    decorated_contract = ValueContract(Decorated)
    assert decorated_contract.eq[0].key is decorated_lower
    assert decorated_contract.eq_key(Decorated("Xy")) == ("xy",)


def test_case_mapping_inheritance_and_excluded_fields_align_versions():
    mapper = custom_case_map
    contract_v1 = ValueContract(
        DeviceStateV1,
        case_map=mapper,
        keys={"device_id": casefold_key},
    )
    contract_v2 = ValueContract(
        DeviceStateV2,
        case_map=mapper,
        keys={"DeviceID": casefold_key},
    )

    assert contract_v1.canonical_names(EQ) == ("deviceid", "region", "status")
    assert contract_v2.canonical_names(EQ) == ("deviceid", "region", "status")

    inherited_id = next(f for f in contract_v1.fields if f.name == "device_id")
    assert inherited_id.inherited is True
    assert inherited_id.origin is DeviceStateBase

    excluded = next(f for f in contract_v1.fields if f.name == "updated_at")
    assert excluded.selection(EQ).selected is False
    assert excluded.selection(HASH).selected is False
    assert excluded.selection(ORDER).selected is False

    report = compare_contracts(contract_v1, contract_v2)
    assert isinstance(report, CompatibilityReport)
    assert report.compatible, report.to_dict()

    v1 = DeviceStateV1(
        device_id="DEV-001", region="cn-east", status="online", updated_at="t1"
    )
    v2 = DeviceStateV2(
        DeviceID="dev-001", Region="cn-east", Status="online", UpdatedAt="t2"
    )

    assert report.key_for(v1, EQ) == ("dev-001", "cn-east", "online")
    assert report.key_for(v2, EQ) == ("dev-001", "cn-east", "online")

    queue = DedupKeyQueue.for_report(report)
    assert queue.add(v1) is True
    assert queue.add(v2) is False
    assert len(queue) == 1
    assert v2 in queue
    assert queue.keys()[0] == ("dev-001", "cn-east", "online")


def test_can_share_dedup_key_uses_eq_and_hash_only():
    assert (
        can_share_dedup_key(
            DeviceStateV1, DeviceStateV2, case_map=custom_case_map
        )
        is True
    )
    assert check_compatibility is compare_contracts

    report = assert_compatible(
        DeviceStateV1,
        DeviceStateV2,
        case_map=custom_case_map,
        dimensions=DEDUP_DIMENSIONS,
    )
    assert report.compatible


@pytest.mark.parametrize(
    ("left_cls", "right_cls", "dimension", "field_name", "kind"),
    [
        (EqConflictOld, EqConflictNew, EQ, "trace", "selection_mismatch"),
        (
            HashConflictOld,
            HashConflictNew,
            HASH,
            "fingerprint",
            "selection_mismatch",
        ),
        (
            OrderConflictOld,
            OrderConflictNew,
            ORDER,
            "priority",
            "selection_mismatch",
        ),
    ],
)
def test_conflicts_point_to_the_corresponding_dimension(
    left_cls, right_cls, dimension, field_name, kind
):
    report = compare_contracts(left_cls, right_cls, dimensions=(dimension,))
    assert not report.compatible
    assert len(report.conflicts) == 1
    conflict = report.conflicts[0]

    assert isinstance(conflict, ContractConflict)
    assert conflict.dimension == dimension
    assert conflict.field == field_name
    assert conflict.kind == kind
    assert f"[{dimension}]" in str(conflict)
    assert field_name in str(conflict)

    dimension_report = report.report_for(dimension)
    assert dimension_report is not None
    assert dimension_report.conflicts == (conflict,)
    assert report.to_dict()["dimensions"][dimension]["status"] == "conflict"

    with pytest.raises(ContractConflict) as exc_info:
        report.raise_if_conflicts()
    assert exc_info.value.dimension == dimension

    with pytest.raises(ContractConflictError) as aggregate_info:
        report.assert_compatible()
    assert aggregate_info.value.conflicts == (conflict,)
    assert aggregate_info.value.dimension == dimension


def test_same_named_inherited_override_conflict_reports_dimension_and_origin():
    report = compare_contracts(RankV1, RankV2, dimensions=(ORDER,))
    assert not report.compatible
    conflict = report.conflicts[0]

    assert conflict.dimension == ORDER
    assert conflict.field == "rank"
    assert conflict.kind == "selection_mismatch"
    assert conflict.left is not None
    assert conflict.right is not None
    assert conflict.left.origin_name == "RankBase"
    assert conflict.right.origin_name == "RankV2"
    assert "order" in str(conflict)
    assert "rank" in str(conflict)

    with pytest.raises(ContractConflictError) as exc_info:
        assert_compatible(RankV1, RankV2, dimensions=(ORDER,))
    assert exc_info.value.dimension == ORDER


def test_key_strategy_mismatch_is_tagged_on_eq_dimension():
    old_contract = ValueContract(KeyStrategyOld, keys={"code": lower_key})
    new_contract = ValueContract(KeyStrategyNew, keys={"code": upper_key})

    report = compare_contracts(old_contract, new_contract, dimensions=(EQ,))
    assert not report.compatible
    conflict = report.conflicts[0]
    assert conflict.dimension == EQ
    assert conflict.field == "code"
    assert conflict.kind == "key_strategy_mismatch"
    message = str(conflict)
    assert "lower" in message
    assert "upper" in message


def test_same_declared_strategy_across_versions_is_compatible():
    normalize = declared_key(
        name="device-code-normalize",
        compat={"normalization": "lower"},
    )
    old_strategy = normalize(lambda value: value.lower())
    new_strategy = normalize(lambda value: value.upper())

    old_contract = ValueContract(KeyStrategyOld, keys={"code": old_strategy})
    new_contract = ValueContract(KeyStrategyNew, keys={"code": new_strategy})

    report = compare_contracts(
        old_contract, new_contract, dimensions=(EQ, HASH)
    )
    assert report.compatible, report.to_dict()


def test_contract_exclude_removes_field_from_every_dimension():
    @define
    class Event:
        event_id: str
        payload: str
        sequence: int

    contract = ValueContract(Event, exclude={"sequence"})
    assert "sequence" not in contract.field_names(EQ)
    assert "sequence" not in contract.field_names(HASH)
    assert "sequence" not in contract.field_names(ORDER)

    first = Event("e1", "payload", 1)
    second = Event("e1", "payload", 2)
    assert contract.eq_key(first) == contract.eq_key(second)
    assert DedupKeyQueue.for_contract(contract).add(first) is True


def test_projected_equality_and_order_capabilities():
    @define(order=True)
    class Scored:
        score: int
        name: str

    contract = ValueContract(Scored)
    low = Scored(0, "a")
    mid = Scored(1, "a")
    high = Scored(2, "a")

    assert project_equal(contract, mid, contract, mid, EQ) is True
    assert project_compare(contract, low, contract, high, ORDER) == -1
    assert project_compare(contract, high, contract, low, ORDER) == 1
    assert (
        project_compare(contract, mid, contract, Scored(1, "b"), ORDER) == -1
    )


def test_contract_rejects_non_attrs_class_and_bad_dimension():
    with pytest.raises(ContractDefinitionError):
        ValueContract(dict)

    contract = ValueContract(DeviceStateV1)
    with pytest.raises(ContractDefinitionError):
        contract.project(None, "unknown")

    with pytest.raises(ContractDefinitionError):
        compare_contracts(DeviceStateV1, DeviceStateV2, dimensions=("nope",))


def test_case_mapping_collision_is_a_definition_error():
    @define
    class Colliding:
        DeviceID: str
        device_id: str

    with pytest.raises(ContractDefinitionError):
        ValueContract(Colliding, case_map=custom_case_map)


def test_identity_strategy_is_compatible_with_identity():
    assert identity_key.is_compatible_with(identity_key)
    assert not identity_key.is_compatible_with(casefold_key)
    report = compare_contracts(
        ValueContract(KeyStrategyOld),
        ValueContract(KeyStrategyNew),
        dimensions=(EQ,),
    )
    assert report.compatible
