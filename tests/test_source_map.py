"""Tests for pre_load source tracking (pass_sources) and SourceMap."""

import pytest

from marshmallow import EXCLUDE, Schema, SourceMap, ValidationError, fields, pre_load
from marshmallow.source_map import _ScopedSourceMap


class TestSourceMap:
    def test_record_and_lookup_keys_and_indices(self):
        sources = SourceMap()
        sources.record("floor", "address_line")
        sources.record(("units", 0, "area"), ("units", 0, "unit_area"))
        sources.record(1, 0)

        assert sources.sources_for("floor") == [("address_line",)]
        assert sources.sources_for(("units", 0, "area")) == [("units", 0, "unit_area")]
        assert sources.sources_for(1) == [(0,)]

    def test_lookup_accepts_list_paths(self):
        sources = SourceMap()
        sources.record(["a", "b"], ["c"])
        assert sources.sources_for(["a", "b"]) == [("c",)]
        assert sources.sources_for(("a", "b")) == [("c",)]

    def test_unknown_location_has_no_sources(self):
        assert SourceMap().sources_for("nope") == []

    def test_conflicting_sources_are_kept_side_by_side(self):
        sources = SourceMap()
        sources.record("area", "unit_area")
        sources.record("area", "unitArea")
        sources.record("area", "unit_area")  # duplicates are not stored twice

        assert sources.sources_for("area") == [("unit_area",), ("unitArea",)]

    def test_scoped_view_prefixes_paths(self):
        sources = SourceMap()
        scoped = sources.at(2)
        assert isinstance(scoped, _ScopedSourceMap)

        scoped.record("floor", "address_line")

        assert sources.sources_for((2, "floor")) == [(2, "address_line")]
        assert scoped.sources_for("floor") == [(2, "address_line")]
        assert sources.sources_for("floor") == []

    def test_scoped_view_can_be_scoped_again(self):
        sources = SourceMap()
        sources.at(1).at("units").record("area", "unit_area")
        assert sources.sources_for((1, "units", "area")) == [(1, "units", "unit_area")]

    def test_remap_errors_without_sources_returns_input(self):
        errors = {"floor": ["Not a valid integer."]}
        assert SourceMap().remap_errors(errors) is errors

    def test_remap_errors_to_original_locations(self):
        sources = SourceMap()
        sources.record((0, "floor"), (0, "address_line"))
        errors = {0: {"floor": ["Not a valid integer."], "room": ["Required."]}}

        assert sources.remap_errors(errors) == {
            0: {"address_line": ["Not a valid integer."], "room": ["Required."]}
        }

    def test_remap_errors_with_conflicting_sources_reports_each(self):
        sources = SourceMap()
        sources.record("area", "unit_area")
        sources.record("area", "unitArea")
        errors = {"area": ["Not a valid number."]}

        assert sources.remap_errors(errors) == {
            "unit_area": ["Not a valid number."],
            "unitArea": ["Not a valid number."],
        }

    def test_remap_errors_merges_shared_original_location(self):
        sources = SourceMap()
        sources.record("floor", "address_line")
        sources.record("room", "address_line")
        errors = {"floor": ["Bad floor."], "room": ["Bad room."]}

        assert sources.remap_errors(errors) == {
            "address_line": ["Bad floor.", "Bad room."]
        }

    def test_remap_errors_does_not_mutate_input(self):
        sources = SourceMap()
        sources.record("floor", "address_line")
        errors = {"floor": ["Bad floor."]}

        sources.remap_errors(errors)

        assert errors == {"floor": ["Bad floor."]}


class UnitSchema(Schema):
    """Nested "unit table" schema whose pre_load hook renames a key."""

    area = fields.Float()

    class Meta:
        unknown = EXCLUDE

    @pre_load(pass_sources=True)
    def rename_keys(self, data, sources, **kwargs):
        if "unit_area" in data:
            data["area"] = data.pop("unit_area")
            sources.record("area", "unit_area")
        return data


class HallSchema(Schema):
    """Exhibition hall schema whose pre_load hook splits an address line
    into floor and room."""

    floor = fields.Int()
    room = fields.Str()
    units = fields.Nested(UnitSchema, many=True)

    class Meta:
        unknown = EXCLUDE

    @pre_load(pass_sources=True)
    def split_address(self, data, sources, **kwargs):
        line = data.get("address_line")
        if line is None:
            return data
        sources.record("floor", "address_line")
        sources.record("room", "address_line")
        floor, sep, room = line.partition("-")
        if not sep:
            raise ValidationError(
                "Address line must look like '<floor>-<room>'.", "floor"
            )
        data["floor"] = floor
        data["room"] = room
        del data["address_line"]
        return data


class TestPreLoadSources:
    def test_valid_records_load_as_usual(self):
        payload = [
            {"address_line": "3-301", "units": [{"unit_area": 40.0}]},
            {"address_line": "5-502", "units": [{"unit_area": 12.5}]},
        ]

        assert HallSchema().load(payload, many=True) == [
            {"floor": 3, "room": "301", "units": [{"area": 40.0}]},
            {"floor": 5, "room": "502", "units": [{"area": 12.5}]},
        ]

    def test_batch_errors_point_back_to_original_locations(self):
        payload = [
            # split value error: "abc" is not a valid floor
            {"address_line": "abc-301", "units": []},
            # renamed key error: "big" is not a valid area
            {"address_line": "3-302", "units": [{"unit_area": "big"}]},
            # the pre_load hook itself raises
            {"address_line": "noseparator", "units": []},
            # valid record
            {"address_line": "5-501", "units": [{"unit_area": 40.0}]},
        ]

        with pytest.raises(ValidationError) as excinfo:
            HallSchema().load(payload, many=True)

        assert excinfo.value.messages == {
            0: {"address_line": ["Not a valid integer."]},
            1: {"units": {0: {"unit_area": ["Not a valid number."]}}},
            2: {"address_line": ["Address line must look like '<floor>-<room>'."]},
        }
        # the valid record is still deserialized
        assert excinfo.value.valid_data[3] == {
            "floor": 5,
            "room": "501",
            "units": [{"area": 40.0}],
        }

    def test_split_fields_share_original_location(self):
        class InnerSchema(Schema):
            floor = fields.Int()
            room = fields.Int()

            @pre_load(pass_sources=True)
            def split(self, data, sources, **kwargs):
                floor, _, room = data.pop("address_line").partition("-")
                data["floor"] = floor
                data["room"] = room
                sources.record("floor", "address_line")
                sources.record("room", "address_line")
                return data

        with pytest.raises(ValidationError) as excinfo:
            InnerSchema().load({"address_line": "x-y"})

        assert excinfo.value.messages == {
            "address_line": ["Not a valid integer.", "Not a valid integer."]
        }

    def test_conflicting_sources_report_against_every_original_key(self):
        class InnerSchema(Schema):
            area = fields.Float()

            class Meta:
                unknown = EXCLUDE

            @pre_load(pass_sources=True)
            def merge_keys(self, data, sources, **kwargs):
                for key in ("unit_area", "unitArea"):
                    if key in data:
                        data["area"] = data.pop(key)
                        sources.record("area", key)
                return data

        with pytest.raises(ValidationError) as excinfo:
            InnerSchema().load({"unit_area": "big", "unitArea": "big"})

        assert excinfo.value.messages == {
            "unit_area": ["Not a valid number."],
            "unitArea": ["Not a valid number."],
        }

    def test_single_load_uses_unscoped_sources(self):
        with pytest.raises(ValidationError) as excinfo:
            HallSchema().load({"address_line": "abc-301"})

        assert excinfo.value.messages == {"address_line": ["Not a valid integer."]}

    def test_pass_collection_hook_receives_unscoped_sources(self):
        class InnerSchema(Schema):
            floor = fields.Int()

            @pre_load(pass_collection=True, pass_sources=True)
            def split_all(self, data, sources, **kwargs):
                for index, item in enumerate(data):
                    item["floor"] = item.pop("address_line")
                    sources.record((index, "floor"), (index, "address_line"))
                return data

        with pytest.raises(ValidationError) as excinfo:
            InnerSchema().load(
                [{"address_line": "3"}, {"address_line": "abc"}], many=True
            )

        assert excinfo.value.messages == {1: {"address_line": ["Not a valid integer."]}}

    def test_nested_paths_can_be_recorded_explicitly(self):
        class InnerSchema(Schema):
            units = fields.Nested(UnitSchema, many=True)

            @pre_load(pass_sources=True)
            def flatten(self, data, sources, **kwargs):
                for index, unit in enumerate(data.get("units", [])):
                    if "unit_area" in unit:
                        unit["area"] = unit.pop("unit_area")
                        sources.record(
                            ("units", index, "area"), ("units", index, "unit_area")
                        )
                return data

        with pytest.raises(ValidationError) as excinfo:
            InnerSchema().load({"units": [{"unit_area": "big"}]})

        assert excinfo.value.messages == {
            "units": {0: {"unit_area": ["Not a valid number."]}}
        }

    def test_hook_error_in_collection_is_deferred_to_its_position(self):
        class InnerSchema(Schema):
            floor = fields.Int()

            @pre_load(pass_sources=True)
            def split(self, data, sources, **kwargs):
                line = data["address_line"]
                sources.record("floor", "address_line")
                if "-" not in line:
                    raise ValidationError("Bad address line.", "floor")
                data["floor"] = line.partition("-")[0]
                return data

        payload = [{"address_line": "3-301"}, {"address_line": "bad"}]
        with pytest.raises(ValidationError) as excinfo:
            InnerSchema().load(payload, many=True)

        assert 1 in excinfo.value.messages
        assert "Bad address line." in excinfo.value.messages[1]["address_line"]

    def test_validate_also_remaps_errors(self):
        errors = HallSchema().validate(
            [{"address_line": "abc-301", "units": []}], many=True
        )
        assert errors == {0: {"address_line": ["Not a valid integer."]}}

    def test_hooks_without_pass_sources_are_unaffected(self):
        class InnerSchema(Schema):
            floor = fields.Int()

            @pre_load
            def boom(self, data, **kwargs):
                raise ValidationError("nope", "floor")

        with pytest.raises(ValidationError) as excinfo:
            InnerSchema().load([{"floor": 1}, {"floor": 2}], many=True)

        # errors from hooks that do not opt in still abort the load
        assert excinfo.value.messages == {"floor": ["nope"]}
