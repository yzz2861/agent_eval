# SPDX-License-Identifier: MIT

"""Tests for the explicit attrs snapshot round-trip projection tool."""

from __future__ import annotations

import json
import sys
import typing

from pathlib import Path

import pytest


# Make the source checkout and the repository root importable when pytest is
# invoked directly from a fresh checkout (the project uses a src/ layout).
ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
for _path in (str(SRC), str(ROOT)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import attr  # noqa: E402
import device_log_snapshot as sample  # noqa: E402

from attr import (  # noqa: E402
    field,
    frozen,
)
from attr.snapshot import (  # noqa: E402
    EXPORT_METADATA_KEY,
    TYPE_TAG_KEY,
    SnapshotProjection,
    SnapshotProjectionError,
    SnapshotRestoreError,
    TypeRegistry,
    UnknownSnapshotType,
    _unwrap_type_alias,
    project_snapshot,
    register_snapshot_type,
    restore_snapshot,
)


EXPORT = {EXPORT_METADATA_KEY: True}


# Module-level types so string annotations resolve through module globals.


@frozen
class _UnionA:
    kind: str = field(metadata=EXPORT, default="a")


@frozen
class _UnionB:
    kind: str = field(metadata=EXPORT, default="b")


@frozen
class _UnionHolder:
    item: _UnionA | _UnionB = field(metadata=EXPORT)


@frozen
class _PayloadBatch:
    name: str = field(metadata=EXPORT)
    records: list[sample.RouterPayload] = field(metadata=EXPORT, factory=list)


class TestExportPolicy:
    def test_project_only_marked_fields(self) -> None:
        @frozen
        class Note:
            exported_value: int = field(metadata=EXPORT)
            plain_value: int = 2
            _private_value: str = "secret"

        projection = SnapshotProjection(emit_type_tag=False)
        note = Note(exported_value=1)

        assert projection.project(note) == {"exported_value": 1}

    def test_custom_metadata_key_and_predicate(self) -> None:
        @frozen
        class TwoFields:
            by_key: int = field(metadata={"my.export": True})
            by_canonical: int = field(metadata=EXPORT)

        by_key = SnapshotProjection(
            export_metadata_key="my.export", emit_type_tag=False
        )
        assert by_key.project(TwoFields(by_key=1, by_canonical=2)) == {
            "by_key": 1
        }

        by_predicate = SnapshotProjection(
            export_predicate=lambda attribute: (
                attribute.name == "by_canonical"
            ),
            emit_type_tag=False,
        )
        assert by_predicate.project(TwoFields(by_key=1, by_canonical=2)) == {
            "by_canonical": 2
        }


class TestRoundTripConstruction:
    def test_sample_full_round_trip_is_json_safe_and_equal(self) -> None:
        full = sample.RouterLogRecord(
            device_id="gw-full",
            sequence=11,
            level="info",
            routes=["route-1", "route-2"],
            tags=["edge", "uplink"],
            payload=sample.RouterPayload(
                route_count=3, uptime_seconds=42.0, peers=["p1"]
            ),
            ingest_token="tok-full-001",
        )

        snapshot = sample.PROJECTION.project(full)
        encoded = json.dumps(snapshot)
        assert isinstance(encoded, str)

        restored = sample.PROJECTION.restore(
            "router_log",
            json.loads(encoded),
            fills={"_ingest_token": full._ingest_token},
        )

        assert restored == full
        assert isinstance(restored, sample.RouterLogRecord)
        assert isinstance(restored.routes, tuple)
        assert restored.level == "INFO"
        assert type(restored.payload) is sample.RouterPayload
        assert restored.payload.peers == ["p1"]

    def test_converters_run_during_normal_construction(self) -> None:
        @frozen
        class Converted:
            name: str = field(metadata=EXPORT, converter=str.upper)
            items: tuple = field(metadata=EXPORT, converter=tuple)

        projection = SnapshotProjection(emit_type_tag=False)
        obj = projection.restore(
            Converted, {"name": "hello", "items": ["a", "b"]}
        )

        assert obj.name == "HELLO"
        assert obj.items == ("a", "b")
        assert isinstance(obj.items, tuple)

    def test_derived_takes_self_default_recomputed_when_mapping_omits_it(
        self,
    ) -> None:
        restored = sample.restore_shared("router_log", "tok")
        assert restored.display_name == "device-log:GW-001"

        with_value = sample.PROJECTION.restore(
            sample.RouterLogRecord,
            {**sample.SHARED_READABLE_MAPPING, "display_name": "explicit"},
            fills={"_ingest_token": "tok"},
        )
        assert with_value.display_name == "explicit"

    def test_nested_container_recursion(self) -> None:
        projection = SnapshotProjection(emit_type_tag=False)
        batch = _PayloadBatch(
            name="batch-1",
            records=[sample.RouterPayload(route_count=2, peers=["a"])],
        )

        data = projection.project(batch)
        assert data["records"] == [
            {
                "route_count": 2,
                "uptime_seconds": 0.0,
                "peers": ["a"],
            }
        ]

        restored = projection.restore(_PayloadBatch, data)
        assert restored == batch
        assert type(restored.records[0]) is sample.RouterPayload

    def test_extra_mapping_keys_are_ignored(self) -> None:
        @frozen
        class Simple:
            value: int = field(metadata=EXPORT)

        projection = SnapshotProjection(emit_type_tag=False)
        obj = projection.restore(
            Simple,
            {"value": 1, "unexpected": "ignored", TYPE_TAG_KEY: "whatever"},
        )
        assert obj.value == 1


class TestDiagnostics:
    def test_plan_reports_missing_private_and_kw_only(self) -> None:
        plan = sample.PROJECTION.plan(sample.RouterLogRecord, {})

        missing_names = [item.field.name for item in plan.missing_required]
        assert "device_id" in missing_names
        device = next(
            item
            for item in plan.missing_required
            if item.field.name == "device_id"
        )
        assert device.field.kw_only is False
        assert device.mapping_keys == ("device_id",)

        private = {item.field.name: item for item in plan.private_fields}
        assert "_ingest_token" in private
        requirement = private["_ingest_token"]
        assert requirement.required is True
        assert requirement.field.kw_only is True
        assert requirement.field.alias == "ingest_token"
        assert requirement.accepted_fill_keys == (
            "_ingest_token",
            "ingest_token",
        )

        assert plan.ok is False
        rendered = plan.render()
        assert "Missing required values" in rendered
        assert "Private fields needing caller input" in rendered

        with pytest.raises(SnapshotRestoreError) as excinfo:
            plan.build()
        error = excinfo.value
        assert error.plan is plan
        assert any(
            item.field.name == "device_id" for item in error.missing_required
        )
        assert any(
            item.field.name == "_ingest_token" for item in error.private_fields
        )

    def test_private_fill_accepts_field_name_or_alias(self) -> None:
        by_field_name = sample.PROJECTION.restore(
            sample.RouterLogRecord,
            sample.SHARED_READABLE_MAPPING,
            fills={"_ingest_token": "token-name"},
        )
        by_alias = sample.PROJECTION.restore(
            sample.RouterLogRecord,
            sample.SHARED_READABLE_MAPPING,
            fills={"ingest_token": "token-alias"},
        )

        assert by_field_name._ingest_token == "token-name"
        assert by_alias._ingest_token == "token-alias"

        with pytest.raises(SnapshotProjectionError):
            sample.PROJECTION.restore(
                sample.RouterLogRecord,
                sample.SHARED_READABLE_MAPPING,
                fills={"not_a_field": "x"},
            )

    def test_unknown_type_reference_is_reported(self) -> None:
        @frozen
        class Mystery:
            device_id: str = field(metadata=EXPORT)
            gadget: MysteryGadget = field(metadata=EXPORT)  # noqa: F821

        projection = SnapshotProjection(TypeRegistry(), emit_type_tag=False)
        plan = projection.plan(
            Mystery, {"device_id": "m-1", "gadget": {"id": "x"}}
        )

        assert len(plan.unknown_types) == 1
        issue = plan.unknown_types[0]
        assert issue.path == "gadget"
        assert "MysteryGadget" in str(issue.reference)

        with pytest.raises(SnapshotRestoreError):
            plan.build()

        # A caller-supplied value for the unresolved field resolves the issue.
        built = plan.build(fills={"gadget": object()})
        assert isinstance(built.gadget, object)

    def test_unknown_polymorphic_tag_is_reported_and_known_tag_dispatches(
        self,
    ) -> None:
        registry = TypeRegistry()
        registry.register(_UnionA, "union_a")
        registry.register(_UnionB, "union_b")
        projection = SnapshotProjection(registry)

        bad = projection.plan(_UnionHolder, {"item": {TYPE_TAG_KEY: "ghost"}})
        assert bad.unknown_types
        assert "ghost" in str(bad.unknown_types[0].reference)
        assert "union_a" in bad.unknown_types[0].known_aliases

        good = projection.plan(
            _UnionHolder,
            {"item": {TYPE_TAG_KEY: "union_b", "kind": "from-mapping"}},
        )
        assert good.unknown_types == ()
        holder = good.build()
        assert isinstance(holder.item, _UnionB)
        assert holder.item.kind == "from-mapping"

    def test_non_exported_required_public_field_is_missing(self) -> None:
        @frozen
        class RequiresFill:
            marked: int = field(metadata=EXPORT)
            unmarked_required: str

        projection = SnapshotProjection(emit_type_tag=False)
        plan = projection.plan(RequiresFill, {"marked": 1})

        assert any(
            item.field.name == "unmarked_required"
            for item in plan.missing_required
        )
        with pytest.raises(SnapshotRestoreError):
            plan.build()

        obj = plan.build(fills={"unmarked_required": "filled"})
        assert obj.unmarked_required == "filled"

    def test_unknown_target_alias_raises(self) -> None:
        projection = SnapshotProjection()
        with pytest.raises(UnknownSnapshotType):
            projection.plan("definitely_not_registered", {})
        with pytest.raises(TypeError):
            projection.registry.register(int)


class TestSiblingSample:
    def test_same_mapping_restores_independent_registered_defaults(
        self,
    ) -> None:
        mapping = dict(sample.SHARED_READABLE_MAPPING)

        router = sample.PROJECTION.restore(
            sample.RouterLogRecord, mapping, fills={"_ingest_token": "r-1"}
        )
        sensor = sample.PROJECTION.restore(
            sample.SensorLogRecord, mapping, fills={"_ingest_token": "s-1"}
        )

        assert isinstance(router, sample.RouterLogRecord)
        assert isinstance(sensor, sample.SensorLogRecord)

        # The same-named payload field resolves to each registered type.
        assert type(router.payload) is sample.RouterPayload
        assert type(sensor.payload) is sample.SensorPayload
        assert router.payload.route_count == 0
        assert sensor.payload.temperature_c == 21.5
        assert sensor.payload.humidity_pct == 50.0

        # Same-named scalar/list fields carry each subclass's own defaults.
        assert router.level == "INFO"
        assert sensor.level == "WARNING"
        assert router.tags == ["router"]
        assert sensor.tags == ["sensor"]

        # Derived default from the shared required field.
        assert router.display_name == "device-log:GW-001"
        assert sensor.display_name == "device-log:GW-001"

        # Mutable factories yield independent objects on every construction.
        router_again = sample.PROJECTION.restore(
            sample.RouterLogRecord, mapping, fills={"_ingest_token": "r-2"}
        )
        assert router.tags is not router_again.tags
        assert router.payload is not router_again.payload
        assert router.payload.peers is not router_again.payload.peers

        # Registry alias dispatch against the same mapping behaves identically.
        via_alias_router = sample.PROJECTION.restore(
            "router_log", mapping, fills={"_ingest_token": "r-3"}
        )
        via_alias_sensor = sample.PROJECTION.restore(
            "sensor_log", mapping, fills={"_ingest_token": "s-3"}
        )
        assert type(via_alias_router) is sample.RouterLogRecord
        assert type(via_alias_sensor) is sample.SensorLogRecord
        assert via_alias_router.payload.route_count == 0
        assert via_alias_sensor.payload.temperature_c == 21.5

    def test_frozen_instances_and_business_validation(self) -> None:
        router = sample.restore_shared("router_log", "tok")

        with pytest.raises(attr.exceptions.FrozenInstanceError):
            router.device_id = "other"  # type: ignore[misc]

        with pytest.raises(ValueError, match="non-empty device id"):
            sample.PROJECTION.restore(
                sample.RouterLogRecord,
                {"device_id": "   "},
                fills={"_ingest_token": "tok-bad"},
            )

        with pytest.raises(ValueError, match="level"):
            sample.PROJECTION.restore(
                sample.RouterLogRecord,
                {"device_id": "ok", "level": "NOPE"},
                fills={"_ingest_token": "tok-level"},
            )

    def test_post_init_business_rule_is_not_bypassed(self) -> None:
        @frozen
        class Range:
            low: int = field(metadata=EXPORT)
            high: int = field(metadata=EXPORT)

            def __attrs_post_init__(self) -> None:
                if self.low > self.high:
                    raise ValueError("low must be <= high")

        projection = SnapshotProjection(emit_type_tag=False)

        with pytest.raises(ValueError, match="low must be <= high"):
            projection.restore(Range, {"low": 5, "high": 2})

        obj = projection.restore(Range, {"low": 1, "high": 2})
        assert (obj.low, obj.high) == (1, 2)


class TestSchemaAndAliases:
    def test_schema_records_alias_kw_only_and_types(self) -> None:
        base_schema = {
            item.name: item
            for item in sample.PROJECTION.schema(sample.DeviceLogRecord)
        }

        token = base_schema["_ingest_token"]
        assert token.alias == "ingest_token"
        assert token.kw_only is True
        assert token.required is True
        assert token.init is True
        assert token.exported is False
        assert token.private is True

        device = base_schema["device_id"]
        assert device.kw_only is False
        assert device.exported is True
        assert device.type is str

        router_schema = {
            item.name: item
            for item in sample.PROJECTION.schema(sample.RouterLogRecord)
        }
        level_type = router_schema["level"].type
        assert typing.get_origin(level_type) is typing.Literal
        assert set(typing.get_args(level_type)) == set(sample._LOG_LEVELS)

        payload = router_schema["payload"]
        assert payload.has_factory is True

    @pytest.mark.skipif(
        not hasattr(typing, "TypeAliasType"),
        reason="PEP 695 TypeAliasType requires Python 3.12+",
    )
    def test_type_alias_type_unwrapping(self) -> None:
        alias = typing.TypeAliasType("CustomSnapshotId", int)
        assert _unwrap_type_alias(alias) is int

    def test_registry_registration_and_lookup(self) -> None:
        registry = TypeRegistry()
        registry.register(sample.RouterPayload, "rp")
        assert registry.resolve("rp") is sample.RouterPayload
        assert registry.resolve(sample.RouterPayload) is sample.RouterPayload
        assert registry.alias_for(sample.RouterPayload) == "rp"
        assert "rp" in registry.aliases()
        assert registry.resolve("missing") is None


class TestModuleLevelApi:
    def test_default_convenience_functions_round_trip(self) -> None:
        @frozen
        class DefaultSnapshot:
            value: int = field(metadata=EXPORT)

        register_snapshot_type(DefaultSnapshot, "test_default_snapshot_145")
        obj = DefaultSnapshot(value=42)

        data = project_snapshot(obj)
        assert data[TYPE_TAG_KEY] == "test_default_snapshot_145"

        restored = restore_snapshot("test_default_snapshot_145", data)
        assert restored == obj


class TestPackageIntegration:
    def test_attrs_shim_reexports_the_same_api(self) -> None:
        import attrs.snapshot as attrs_snapshot

        assert attrs_snapshot.SnapshotProjection is SnapshotProjection
        assert attrs_snapshot.EXPORT_METADATA_KEY == EXPORT_METADATA_KEY
        assert attrs_snapshot.TYPE_TAG_KEY == TYPE_TAG_KEY
        assert attrs_snapshot.restore_snapshot is restore_snapshot
        assert attrs_snapshot.TypeRegistry is TypeRegistry
