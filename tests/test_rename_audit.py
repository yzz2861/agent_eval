# SPDX-License-Identifier: MIT

import json

from attrs import define, field, validators
from attrs.rename_audit import (
    CallSpec,
    Group,
    audit_call,
    compare_attrs_classes,
    main,
    render_text,
)


@define
class OldConfig:
    _host: str = field(alias="_host")
    _port: int = field(alias="_port", validator=validators.ge(1))
    _retries: int = 3


@define
class NewConfig:
    host: str = field(validator=validators.instance_of(str))
    port: int = field(validator=validators.ge(1))
    retries: int = 3


@define
class OldBase:
    _timeout: int = field(alias="_timeout")


@define
class OldInheritedConfig(OldBase):
    _host: str = field(alias="_host")
    _port: int = field(alias="_port")


@define
class NewBase:
    timeout: int


@define(kw_only=True)
class NewKeywordOnlyConfig(NewBase):
    host: str
    port: int


def _by_label(report):
    return {audit.label: audit for audit in report.audits}


def _witness(audit, role):
    return next(witness for witness in audit.witnesses if witness.role == role)


def test_flat_rename_distinguishes_binding_and_validation():
    report = compare_attrs_classes(
        OldConfig,
        NewConfig,
        calls=[
            CallSpec(args=("db.example", 5432, 2), label="positional"),
            CallSpec(
                kwargs={"_host": "db.example", "_port": 5432},
                label="renamed-keywords",
            ),
            CallSpec(
                kwargs={"_host": "db.example", "_port": 0},
                label="invalid-port",
            ),
        ],
        run_old_witness=False,
    )
    audits = _by_label(report)

    assert report.counts[Group.BINDABLE] == 1
    assert report.counts[Group.KEYWORD_RENAME] == 2

    positional = audits["positional"]
    assert positional.group == Group.BINDABLE
    assert positional.new_signature.bound is True
    witness = _witness(positional, "new_original")
    assert witness.signature_bound is True
    assert witness.success is True
    assert witness.phase == "completed"
    assert "NewConfig(host='db.example', port=5432, retries=2)" in (
        witness.instance_repr or ""
    )

    renamed = audits["renamed-keywords"]
    assert renamed.group == Group.KEYWORD_RENAME
    assert renamed.new_signature.bound is False
    assert {change.old: change.new for change in renamed.changes} == {
        "_host": "host",
        "_port": "port",
    }
    original = _witness(renamed, "new_original")
    assert original.signature_bound is False
    assert original.executed is False
    corrected = _witness(renamed, "new_corrected")
    assert corrected.signature_bound is True
    assert corrected.success is True
    assert corrected.code == "NewConfig(host='db.example', port=5432)"

    invalid = audits["invalid-port"]
    assert invalid.group == Group.KEYWORD_RENAME
    corrected_invalid = _witness(invalid, "new_corrected")
    assert corrected_invalid.signature_bound is True
    assert corrected_invalid.executed is True
    assert corrected_invalid.success is False
    assert corrected_invalid.phase == "validation"
    assert corrected_invalid.error_type == "ValueError"
    assert "must be >= 1" in (corrected_invalid.error_message or "")
    assert report.counts["new_validation_failures"] == 1


def test_inheritance_and_keyword_only_positional_failure():
    report = compare_attrs_classes(
        OldInheritedConfig,
        NewKeywordOnlyConfig,
        calls=[
            CallSpec(args=(10, "db.example", 5432), label="positional"),
            CallSpec(
                kwargs={
                    "_timeout": 10,
                    "_host": "db.example",
                    "_port": 5432,
                },
                label="old-keywords",
            ),
        ],
        run_old_witness=False,
    )
    audits = _by_label(report)

    positional = audits["positional"]
    assert positional.group == Group.KEYWORD_ONLY
    assert "keyword_only_parameter" in positional.tags
    assert "inherited_field" in positional.tags
    conversions = [
        change
        for change in positional.changes
        if change.kind == "convert_positional_to_keyword"
    ]
    assert [
        (change.index, change.old, change.new) for change in conversions
    ] == [
        (1, "_host", "host"),
        (2, "_port", "port"),
    ]
    assert all(change.keyword_only for change in conversions)
    corrected = _witness(positional, "new_corrected")
    assert corrected.signature_bound is True
    assert corrected.success is True
    assert (
        corrected.code
        == "NewKeywordOnlyConfig(10, host='db.example', port=5432)"
    )
    assert (
        corrected.instance_repr
        == "NewKeywordOnlyConfig(timeout=10, host='db.example', port=5432)"
    )

    keywords = audits["old-keywords"]
    assert keywords.group == Group.KEYWORD_RENAME
    assert "inherited_field" in keywords.tags
    inherited_change = next(
        change for change in keywords.changes if change.old == "_timeout"
    )
    assert inherited_change.new == "timeout"
    assert inherited_change.inherited is True
    assert _witness(keywords, "new_corrected").success is True


def test_explicit_rename_mapping_is_honored():
    @define
    class OldLegacy:
        _legacy_value: int = field(alias="_legacy_value")

    @define
    class NewCurrent:
        current_value: int

    report = compare_attrs_classes(
        OldLegacy,
        NewCurrent,
        calls=[CallSpec(kwargs={"_legacy_value": 7}, label="legacy")],
        renames={"_legacy_value": "current_value"},
        run_old_witness=False,
    )
    audit = report.audits[0]
    assert audit.group == Group.KEYWORD_RENAME
    assert audit.changes[0].new == "current_value"
    witness = _witness(audit, "new_corrected")
    assert witness.success is True
    assert "current_value=7" in (witness.instance_repr or "")


def test_generated_calls_provide_small_witnesses_without_corpus():
    report = compare_attrs_classes(
        OldConfig,
        NewConfig,
        run_witnesses=True,
        run_old_witness=False,
    )
    assert [audit.label for audit in report.audits] == [
        "generated:positional",
        "generated:all-keywords",
    ]
    assert all(
        audit.new_signature.bound or audit.changes for audit in report.audits
    )
    assert report.counts["new_runtime_success"] >= 1


def test_signature_only_mode_skips_execution():
    report = compare_attrs_classes(
        OldConfig,
        NewConfig,
        calls=[CallSpec(args=("db", 5432))],
        run_witnesses=False,
    )
    assert report.audits[0].witnesses == []
    assert report.audits[0].new_signature.bound is True


def test_dynamic_call_is_reported_as_unresolved():
    audit = audit_call(
        OldConfig,
        NewConfig,
        CallSpec(expression="OldConfig(*args, **kwargs)", dynamic=True),
        run_witnesses=False,
    )
    assert audit.group == Group.UNRESOLVED
    assert "dynamic_arguments" in audit.tags


def test_text_report_contains_all_required_buckets():
    report = compare_attrs_classes(
        OldConfig,
        NewConfig,
        calls=[
            CallSpec(args=("db", 5432), label="ok"),
            CallSpec(kwargs={"_host": "db", "_port": 0}, label="bad"),
        ],
        run_old_witness=False,
    )
    text = render_text(report)
    assert "[still_bindable] ok" in text
    assert "[keyword_rename_required] bad" in text
    assert "VALIDATION-FAIL" in text
    assert "new signature bindings:" in text


def test_cli_scans_source_and_emits_json(tmp_path, capsys):
    sample = tmp_path / "sample"
    sample.mkdir()
    (sample / "oldcfg.py").write_text(
        """
from attrs import define, field


@define
class OldConfig:
    _host: str = field(alias="_host")
    _port: int = field(alias="_port")
""",
        encoding="utf-8",
    )
    (sample / "newcfg.py").write_text(
        """
from attrs import define


@define
class NewConfig:
    host: str
    port: int
""",
        encoding="utf-8",
    )
    (sample / "use_calls.py").write_text(
        """
from oldcfg import OldConfig


OldConfig("localhost", 5432)
OldConfig(_host="localhost", _port=5432)
OldConfig(_host=config.HOST, _port=config.PORT)
""",
        encoding="utf-8",
    )

    result = main(
        [
            "--old",
            "oldcfg:OldConfig",
            "--new",
            "newcfg:NewConfig",
            "--scan",
            str(sample),
            "--python-path",
            str(sample),
            "--format",
            "json",
            "--no-old-witness",
        ]
    )
    assert result == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["scan_errors"] == []
    assert payload["counts"]["total_calls"] == 3
    assert payload["counts"]["still_bindable"] == 1
    assert payload["counts"]["keyword_rename_required"] == 2

    unresolved_expression_call = payload["calls"][2]
    corrected = next(
        witness
        for witness in unresolved_expression_call["witnesses"]
        if witness["role"] == "new_corrected"
    )
    assert corrected["signature_bound"] is True
    assert corrected["success"] is True
    assert "host='witness'" in corrected["code"]
    assert "port=1" in corrected["code"]


def test_cli_strict_fails_when_rename_work_remains(tmp_path, capsys):
    sample = tmp_path / "strict_sample"
    sample.mkdir()
    (sample / "old.py").write_text(
        """
from attrs import define, field


@define
class Old:
    _x: int = field(alias="_x")
""",
        encoding="utf-8",
    )
    (sample / "new.py").write_text(
        """
from attrs import define


@define
class New:
    x: int
""",
        encoding="utf-8",
    )
    (sample / "calls.py").write_text(
        "from old import Old\nOld(_x=1)\n", encoding="utf-8"
    )

    result = main(
        [
            "--old",
            "old:Old",
            "--new",
            "new:New",
            "--scan",
            str(sample),
            "--python-path",
            str(sample),
            "--format",
            "text",
            "--no-old-witness",
            "--strict",
        ]
    )
    assert result == 1
    output = capsys.readouterr().out
    assert "[keyword_rename_required]" in output
