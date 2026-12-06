"""Tests for marshmallow.merge: explicit multi-source merge loading."""

import pytest

from marshmallow import Schema, ValidationError, fields, post_load, validates_schema
from marshmallow.merge import (
    DEEP,
    KEEP,
    OVERRIDE,
    REJECT,
    MergeLoader,
    MergeValidationError,
    merge_load,
)


class LocationSchema(Schema):
    building = fields.Str(metadata={"merge_strategy": KEEP})
    room = fields.Str()


class DeviceReportSchema(Schema):
    """Device report: common attributes plus on-site overrides."""

    serial = fields.Str(required=True)
    firmware = fields.Str(required=True, metadata={"merge_strategy": REJECT})
    location = fields.Nested(LocationSchema, metadata={"merge_strategy": DEEP})
    channels = fields.Int()
    metrics = fields.Dict(metadata={"merge_strategy": DEEP})

    # instrumentation for tests
    schema_validation_calls = None
    post_load_calls = None

    @validates_schema
    def check_contract(self, data, **kwargs):
        type(self).schema_validation_calls.append(dict(data))
        location = data.get("location") or {}
        building, room = location.get("building"), location.get("room")
        if building and room and not room.startswith(building + "-"):
            raise ValidationError(
                "room must be prefixed by building", field_name="location"
            )

    @post_load
    def make_report(self, data, **kwargs):
        type(self).post_load_calls += 1
        return data


@pytest.fixture(autouse=True)
def reset_counters():
    DeviceReportSchema.schema_validation_calls = []
    DeviceReportSchema.post_load_calls = 0


COMMON = {
    "serial": "SN-1",
    "firmware": "1.2.3",
    "location": {"building": "A", "room": "A-101"},
    "channels": 4,
    "metrics": {"temp": 21, "spec": {"rev": 1}},
}
SITE = {
    "firmware": "1.2.3",
    "location": {"room": "A-102"},
    "metrics": {"spec": {"rev": 2}, "humidity": 40},
}


class TestHappyPath:
    def test_merge_load_merges_by_strategy_and_keeps_provenance(self):
        loader = MergeLoader(DeviceReportSchema)
        result = loader.load({"common": COMMON, "site": SITE})

        assert result["serial"] == "SN-1"
        assert result["firmware"] == "1.2.3"
        # DEEP nested merge: building kept from common, room overridden by site
        assert result["location"] == {"building": "A", "room": "A-102"}
        # DEEP mapping merge
        assert result["metrics"] == {
            "temp": 21,
            "humidity": 40,
            "spec": {"rev": 2},
        }
        assert loader.provenance == {
            "serial": "common",
            "firmware": "common",
            "channels": "common",
            "location.building": "common",
            "location.room": "site",
            "metrics": "site",
        }

    def test_post_load_and_schema_validation_run_exactly_once_on_merged(self):
        merge_load(DeviceReportSchema, {"common": COMMON, "site": SITE})

        assert DeviceReportSchema.post_load_calls == 1
        assert len(DeviceReportSchema.schema_validation_calls) == 1
        seen = DeviceReportSchema.schema_validation_calls[0]
        # the schema-level validator saw the merged result, not the fragments
        assert seen["location"] == {"building": "A", "room": "A-102"}
        assert seen["serial"] == "SN-1"

    def test_strategy_override_via_loader_argument(self):
        loader = MergeLoader(
            DeviceReportSchema, strategies={"location.room": KEEP}
        )
        result = loader.load({"common": COMMON, "site": SITE})
        assert result["location"]["room"] == "A-101"
        assert loader.provenance["location.room"] == "common"

    def test_invalid_strategy_declaration_rejected(self):
        with pytest.raises(ValueError, match="Invalid merge strategy"):
            MergeLoader(DeviceReportSchema, strategies={"location.room": "bogus"})
        with pytest.raises(ValueError, match="Invalid default merge strategy"):
            MergeLoader(DeviceReportSchema, default_strategy="bogus")

    def test_empty_sources_rejected(self):
        with pytest.raises(ValueError, match="At least one source"):
            merge_load(DeviceReportSchema, {})


class TestPerSourceValidation:
    def test_source_field_error_locates_source_and_skips_post_load(self):
        bad_site = {**SITE, "channels": "not-an-int"}
        with pytest.raises(MergeValidationError) as excinfo:
            merge_load(DeviceReportSchema, {"common": COMMON, "site": bad_site})

        err = excinfo.value
        assert "site" in err.source_errors
        assert "channels" in err.source_errors["site"]
        # failure short-circuits: no schema validation, no post_load
        assert DeviceReportSchema.post_load_calls == 0
        assert DeviceReportSchema.schema_validation_calls == []

    def test_unknown_key_in_one_source_is_attributed_to_that_source(self):
        bad_site = {**SITE, "mystery": 1}
        with pytest.raises(MergeValidationError) as excinfo:
            merge_load(DeviceReportSchema, {"common": COMMON, "site": bad_site})
        assert "mystery" in excinfo.value.source_errors["site"]
        assert DeviceReportSchema.post_load_calls == 0


class TestConflicts:
    def test_reject_strategy_conflict_reports_sources_and_business_path(self):
        site = {**SITE, "firmware": "9.9.9"}
        with pytest.raises(MergeValidationError) as excinfo:
            merge_load(DeviceReportSchema, {"common": COMMON, "site": site})

        err = excinfo.value
        assert len(err.conflicts) == 1
        conflict = err.conflicts[0]
        assert conflict.path == "firmware"
        assert conflict.input_key == "firmware"
        assert conflict.sources == ("common", "site")
        assert "common" in err.messages["firmware"][0]
        assert "site" in err.messages["firmware"][0]
        assert DeviceReportSchema.post_load_calls == 0

    def test_reject_strategy_accepts_agreeing_sources(self):
        result = merge_load(DeviceReportSchema, {"common": COMMON, "site": SITE})
        assert result["firmware"] == "1.2.3"

    def test_same_name_data_key_with_divergent_strategies_conflicts(self):
        class AliasSchema(Schema):
            serial = fields.Str(
                data_key="id", load_only=True, metadata={"merge_strategy": KEEP}
            )
            device_id = fields.Str(
                data_key="id", load_only=True, metadata={"merge_strategy": OVERRIDE}
            )

        with pytest.raises(MergeValidationError) as excinfo:
            merge_load(AliasSchema, {"common": {"id": "X"}, "site": {"id": "Y"}})

        err = excinfo.value
        conflict = err.conflicts[0]
        assert conflict.input_key == "id"
        assert conflict.path == "serial"
        assert conflict.sources == ("common", "site")
        assert "serial" in err.messages["id"][0]
        assert "device_id" in err.messages["id"][0]

    def test_same_name_data_key_with_same_strategy_shares_value(self):
        class AliasSchema(Schema):
            serial = fields.Str(
                data_key="id", load_only=True, metadata={"merge_strategy": KEEP}
            )
            device_id = fields.Str(
                data_key="id", load_only=True, metadata={"merge_strategy": KEEP}
            )

        loader = MergeLoader(AliasSchema)
        result = loader.load({"common": {"id": "X"}, "site": {"id": "Y"}})
        assert result == {"serial": "X", "device_id": "X"}
        assert loader.provenance == {"serial": "common", "device_id": "common"}


class TestNestedOverride:
    def test_nested_default_strategy_overrides_whole_value(self):
        class OverrideReportSchema(Schema):
            serial = fields.Str(required=True)
            location = fields.Nested(LocationSchema)

        loader = MergeLoader(OverrideReportSchema)
        result = loader.load(
            {
                "common": {
                    "serial": "SN-1",
                    "location": {"building": "A", "room": "A-101"},
                },
                "site": {"location": {"room": "B-7"}},
            }
        )
        # the whole nested value is replaced by the site's fragment
        assert result["location"] == {"room": "B-7"}
        assert loader.provenance["location"] == "site"

    def test_deep_nested_conflict_locates_leaf_source(self):
        class StrictLocationSchema(Schema):
            building = fields.Str(metadata={"merge_strategy": REJECT})
            room = fields.Str()

        class StrictReportSchema(Schema):
            serial = fields.Str(required=True)
            location = fields.Nested(
                StrictLocationSchema, metadata={"merge_strategy": DEEP}
            )

        with pytest.raises(MergeValidationError) as excinfo:
            merge_load(
                StrictReportSchema,
                {
                    "common": {
                        "serial": "SN-1",
                        "location": {"building": "A", "room": "A-1"},
                    },
                    "site": {"location": {"building": "B"}},
                },
            )
        conflict = excinfo.value.conflicts[0]
        assert conflict.path == "location.building"
        assert conflict.sources == ("common", "site")


class TestMergedContractFailure:
    def test_schema_contract_failure_sees_merged_data_and_skips_post_load(self):
        # site override produces a merged document that breaks the contract
        site = {**SITE, "location": {"room": "B-9"}}
        with pytest.raises(MergeValidationError) as excinfo:
            merge_load(DeviceReportSchema, {"common": COMMON, "site": site})

        err = excinfo.value
        assert "location" in err.messages
        # schema-level validation ran exactly once, on the merged result
        assert len(DeviceReportSchema.schema_validation_calls) == 1
        assert DeviceReportSchema.schema_validation_calls[0]["location"] == {
            "building": "A",
            "room": "B-9",
        }
        # post_load never ran
        assert DeviceReportSchema.post_load_calls == 0

    def test_error_traces_back_to_origin_source(self):
        site = {**SITE, "location": {"room": "B-9"}}
        with pytest.raises(MergeValidationError) as excinfo:
            merge_load(DeviceReportSchema, {"common": COMMON, "site": site})

        err = excinfo.value
        # merged business paths resolve to the original input source
        assert err.source_for("location.room") == "site"
        assert err.source_for("location.building") == "common"
        assert err.source_for("firmware") == "common"
        assert err.source_for("nonexistent") is None
