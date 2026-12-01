"""Tests for the optional PATCH-style partial loading entry point."""

import copy

import pytest

from marshmallow import (
    CLEAR,
    DELETE,
    DELETE_OP,
    PatchSchema,
    PatchResult,
    RESET,
    RESET_OP,
    SET,
    validates_schema,
    ValidationError,
    fields,
    patch_load,
    post_load,
    pre_load,
    validates,
)

RECOMMENDED_COMMENT = "默认注释：请按 SOP 巡检"


class RuleRowSchema(PatchSchema):
    rule_id = fields.Str(required=True)
    enabled = fields.Bool()
    comment = fields.Str(load_default=RECOMMENDED_COMMENT, allow_none=True)

    @validates("rule_id")
    def _check_rule_id(self, value, **kwargs):
        if not value.startswith("R-"):
            raise ValidationError("rule_id must start with 'R-'.")


class LineRuleSchema(PatchSchema):
    line_code = fields.Str(required=True)
    owner = fields.Str(load_default="ops-default")
    comment = fields.Str(load_default=RECOMMENDED_COMMENT, allow_none=True)
    threshold = fields.Int(load_default=10)
    rules = fields.List(fields.Nested(RuleRowSchema))

    @pre_load
    def _strip_comment(self, data, **kwargs):
        if isinstance(data, dict) and isinstance(data.get("comment"), str):
            data = {**data, "comment": data["comment"].strip()}
        return data

    @validates_schema
    def _cross_field(self, data, **kwargs):
        if data.get("threshold", 0) <= 0 and data.get("owner"):
            raise ValidationError("threshold must be positive when owner is set.")

    @post_load
    def _mark_loaded(self, data, **kwargs):
        data["_loaded"] = True
        return data


@pytest.fixture
def original_config():
    return {
        "line_code": "L-1",
        "owner": "alice",
        "comment": "人工备注",
        "threshold": 12,
        "rules": [
            {"rule_id": "R-1", "enabled": True, "comment": "行备注一"},
            {"rule_id": "R-2", "enabled": False, "comment": "行备注二"},
        ],
    }


@pytest.fixture
def schema():
    return LineRuleSchema()


def test_missing_key_is_noop_and_never_backfills_default(schema, original_config):
    result = patch_load(schema, {"threshold": 20}, current=original_config)

    assert result.data["threshold"] == 20
    assert result.data["comment"] == "人工备注"
    assert result.data["owner"] == "alice"
    assert {"path": "threshold", "op": SET, "value": 20} in result.operations
    assert all(op["path"] != "comment" for op in result.operations)


def test_explicit_empty_string_clears_comment(schema, original_config):
    result = patch_load(schema, {"comment": "   "}, current=original_config)

    # pre_load strips whitespace, so the business value is an empty string
    assert result.data["comment"] == ""
    assert result.operations == [
        {"path": "comment", "op": CLEAR, "value": ""}
    ]


def test_not_provided_differs_from_cleared(schema, original_config):
    cleared = patch_load(schema, {"comment": ""}, current=original_config)
    untouched = patch_load(schema, {"owner": "bob"}, current=original_config)

    assert cleared.data["comment"] == ""
    assert untouched.data["comment"] == "人工备注"


def test_reset_restores_recommended_comment(schema, original_config):
    result = patch_load(schema, {"comment": RESET}, current=original_config)

    assert result.data["comment"] == RECOMMENDED_COMMENT
    assert result.operations == [
        {"path": "comment", "op": RESET_OP, "value": RECOMMENDED_COMMENT}
    ]


def test_delete_removes_key(schema, original_config):
    result = patch_load(schema, {"comment": DELETE}, current=original_config)

    assert "comment" not in result.data
    assert result.operations == [
        {"path": "comment", "op": DELETE_OP, "value": None}
    ]


def test_full_sequence_modify_clear_reset_and_delete(schema, original_config):
    config = copy.deepcopy(original_config)

    modified = patch_load(schema, {"comment": "新注释"}, current=config)
    assert modified.data["comment"] == "新注释"
    assert modified.operations[0]["op"] == SET

    cleared = patch_load(schema, {"comment": ""}, current=modified.data)
    assert cleared.data["comment"] == ""
    assert cleared.operations[0]["op"] == CLEAR

    reset = patch_load(schema, {"comment": RESET}, current=cleared.data)
    assert reset.data["comment"] == RECOMMENDED_COMMENT
    assert reset.operations[0]["op"] == RESET_OP

    deleted = patch_load(schema, {"comment": DELETE}, current=reset.data)
    assert "comment" not in deleted.data
    assert deleted.operations[0]["op"] == DELETE_OP

    # the prepared original config is never mutated by any call
    assert config == original_config


def test_explicit_invalid_value_keeps_field_validation(schema, original_config):
    with pytest.raises(ValidationError) as exc:
        patch_load(schema, {"threshold": "not-an-int"}, current=original_config)

    assert "threshold" in exc.value.messages
    assert original_config["threshold"] == 12


def test_field_custom_conversion_still_runs(schema, original_config):
    result = patch_load(
        schema, {"comment": "  带空格注释  "}, current=original_config
    )

    assert result.data["comment"] == "带空格注释"


def test_cross_field_validation_runs_on_merged_state(schema, original_config):
    with pytest.raises(ValidationError) as exc:
        patch_load(schema, {"threshold": 0}, current=original_config)

    assert "_schema" in exc.value.messages


def test_nested_list_locates_rows_by_explicit_key(schema, original_config):
    result = patch_load(
        schema,
        {"rules": [{"rule_id": "R-2", "comment": "更新第二行"}]},
        current=original_config,
        row_keys={"rules": "rule_id"},
    )

    assert result.data["rules"][0]["comment"] == "行备注一"
    assert result.data["rules"][1]["comment"] == "更新第二行"
    assert result.operations == [
        {"path": "rules.1.comment", "op": SET, "value": "更新第二行"}
    ]


def test_nested_list_duplicate_row_key_reports_submitted_index(schema, original_config):
    payload = {
        "rules": [
            {"rule_id": "R-1", "comment": "第一次"},
            {"rule_id": "R-1", "comment": "重复键"},
        ]
    }
    with pytest.raises(ValidationError) as exc:
        patch_load(
            schema, payload, current=original_config, row_keys={"rules": "rule_id"}
        )

    assert 1 in exc.value.messages["rules"]
    assert "rule_id" in exc.value.messages["rules"][1]
    assert 0 not in exc.value.messages["rules"]
    assert original_config["rules"][1]["comment"] == "行备注二"


def test_nested_list_missing_target_reports_submitted_index(schema, original_config):
    payload = {"rules": [{"rule_id": "R-404", "comment": "目标不存在"}]}
    with pytest.raises(ValidationError) as exc:
        patch_load(
            schema, payload, current=original_config, row_keys={"rules": "rule_id"}
        )

    assert 0 in exc.value.messages["rules"]
    assert "rule_id" in exc.value.messages["rules"][0]


def test_nested_list_field_error_uses_submitted_index(schema, original_config):
    payload = {"rules": [{"rule_id": "R-2", "enabled": "not-a-bool"}]}
    with pytest.raises(ValidationError) as exc:
        patch_load(
            schema, payload, current=original_config, row_keys={"rules": "rule_id"}
        )

    # index 0 in the payload, even though the row lives at position 1 in state
    assert exc.value.messages["rules"] == {0: {"enabled": ["Not a valid boolean."]}}


def test_nested_list_multiple_errors_merge_under_same_index(schema, original_config):
    payload = {
        "rules": [
            {
                "rule_id": "R-2",
                "enabled": "nope",
                "comment": 123,
            }
        ]
    }
    with pytest.raises(ValidationError) as exc:
        patch_load(
            schema, payload, current=original_config, row_keys={"rules": "rule_id"}
        )

    assert set(exc.value.messages["rules"][0]) == {"enabled", "comment"}


def test_nested_list_reset_and_delete_operations(schema, original_config):
    result = patch_load(
        schema,
        {
            "rules": [
                {"rule_id": "R-1", "comment": RESET},
                {"rule_id": "R-2", "comment": DELETE},
            ]
        },
        current=original_config,
        row_keys={"rules": "rule_id"},
    )

    assert result.data["rules"][0]["comment"] == RECOMMENDED_COMMENT
    assert "comment" not in result.data["rules"][1]
    assert {
        "path": "rules.0.comment",
        "op": RESET_OP,
        "value": RECOMMENDED_COMMENT,
    } in result.operations
    assert {"path": "rules.1.comment", "op": DELETE_OP, "value": None} in result.operations


def test_failed_patch_leaves_original_config_untouched(schema, original_config):
    snapshot = copy.deepcopy(original_config)

    with pytest.raises(ValidationError):
        patch_load(
            schema,
            {
                "comment": "最后一项",
                "threshold": -5,
                "rules": [
                    {"rule_id": "R-2", "comment": "会被回滚"},
                    {"rule_id": "R-999", "comment": "不存在的行"},
                ],
            },
            current=original_config,
            row_keys={"rules": "rule_id"},
        )

    assert original_config == snapshot


def test_legacy_load_behavior_is_unchanged():
    class LegacySchema(PatchSchema):
        name = fields.Str(required=True)
        note = fields.Str(load_default="default-note")

    with pytest.raises(ValidationError):
        LegacySchema().load({})

    loaded = LegacySchema().load({"name": "x"})
    assert loaded == {"name": "x", "note": "default-note"}


def test_partial_load_cannot_distinguish_patch_intents():
    class MiniSchema(PatchSchema):
        name = fields.Str(required=True)
        note = fields.Str(load_default="default-note")

    # Existing marshmallow behavior: partial relaxes required checks but skips the
    # missing field entirely; it cannot express clear/reset/delete at all.
    partial_loaded = MiniSchema().load({}, partial=True)
    assert partial_loaded == {}

    patched = patch_load(MiniSchema(), {}, current={"name": "kept"})
    assert patched.data == {"name": "kept"}
    assert patched.operations == []

    reset = patch_load(
        MiniSchema(), {"note": RESET}, current={"name": "kept", "note": "custom"}
    )
    assert reset.data == {"name": "kept", "note": "default-note"}


def test_unknown_field_raises_like_load(schema, original_config):
    with pytest.raises(ValidationError) as exc:
        patch_load(schema, {"bogus": 1}, current=original_config)

    assert "bogus" in exc.value.messages


def test_reset_without_load_default_is_an_error(schema, original_config):
    with pytest.raises(ValidationError) as exc:
        patch_load(schema, {"line_code": RESET}, current=original_config)

    assert "line_code" in exc.value.messages
    assert original_config["line_code"] == "L-1"


def test_non_mapping_payload_is_a_type_error(schema, original_config):
    with pytest.raises(ValidationError) as exc:
        patch_load(schema, ["not", "a", "mapping"], current=original_config)

    assert exc.value.messages == ["Invalid input type."]
    assert original_config == {
        "line_code": "L-1",
        "owner": "alice",
        "comment": "人工备注",
        "threshold": 12,
        "rules": [
            {"rule_id": "R-1", "enabled": True, "comment": "行备注一"},
            {"rule_id": "R-2", "enabled": False, "comment": "行备注二"},
        ],
    }


def test_public_api_is_exported():
    import marshmallow

    for name in (
        "patch_load",
        "PatchSchema",
        "PatchResult",
        "RESET",
        "DELETE",
        "SET",
        "CLEAR",
        "RESET_OP",
        "DELETE_OP",
    ):
        assert hasattr(marshmallow, name)
