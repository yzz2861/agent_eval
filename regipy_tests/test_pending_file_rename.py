from pathlib import Path

from regipy.plugins.system.pending_file_rename import (
    STATUS_DECLARED,
    STATUS_EXECUTED,
    STATUS_TARGET_OCCUPIED,
    STATUS_TARGET_REOCCUPIED,
    parse_pending_file_rename_declarations,
    reconcile_pending_file_renames,
)

DECLARED_AT = "2024-01-01T00:00:00+00:00"


def _declarations(values, declared_at=DECLARED_AT):
    return parse_pending_file_rename_declarations(
        values,
        value_name="PendingFileRenameOperations",
        key_path=r"\ControlSet001\Control\Session Manager",
        declared_at=declared_at,
    )


def _observation(path, state, observed_at, **extra):
    return {"path": path, "state": state, "observed_at": observed_at, **extra}


def test_declarations_are_not_execution_without_later_evidence():
    declarations = _declarations(
        [
            r"\??\C:\Temp\a.tmp",
            r"\??\C:\Windows\a.dll",
            r"\??\C:\Temp\delete.tmp",
            "",
        ]
    )

    result = reconcile_pending_file_renames(declarations)

    assert [item["execution_status"] for item in result["action_declarations"]] == [STATUS_DECLARED, STATUS_DECLARED]
    assert result["executed_operations"] == []
    assert result["summary"]["executed"] == 0
    assert result["action_declarations"][0]["source"] == r"C:\Temp\a.tmp"
    assert result["action_declarations"][0]["source_timestamp"] == DECLARED_AT
    assert result["source_timestamps"][0]["timestamp_source"] == "registry_key_header.last_modified"


def test_opposing_declarations_stay_separate_and_unexecuted():
    declarations = _declarations(
        [
            r"\??\C:\Temp\a",
            r"\??\C:\Temp\b",
            r"\??\C:\Temp\b",
            r"\??\C:\Temp\a",
        ]
    )

    result = reconcile_pending_file_renames(
        declarations,
        [
            _observation(r"C:\Temp\a", "present", "2024-01-02T00:00:00+00:00"),
            _observation(r"C:\Temp\b", "absent", "2024-01-02T00:00:00+00:00"),
        ],
    )

    assert len(result["action_declarations"]) == 2
    assert {item["source"] for item in result["action_declarations"]} == {r"C:\Temp\a", r"C:\Temp\b"}
    assert all(not item["executed"] for item in result["action_declarations"])
    assert any(conflict["kind"] == "opposing_declarations" for conflict in result["conflicts"])
    assert all(item["execution_status"] != STATUS_EXECUTED for item in result["action_declarations"])


def test_opposing_declarations_can_come_from_separate_values():
    first = parse_pending_file_rename_declarations(
        [r"\??\C:\Temp\a", r"\??\C:\Temp\b"],
        value_name="PendingFileRenameOperations",
        key_path=r"\ControlSet001\Control\Session Manager",
        declared_at=DECLARED_AT,
    )
    second = parse_pending_file_rename_declarations(
        [r"\??\C:\Temp\b", r"\??\C:\Temp\a"],
        value_name="PendingFileRenameOperations2",
        key_path=r"\ControlSet001\Control\Session Manager",
        declared_at=DECLARED_AT,
        start_index=len(first),
    )

    result = reconcile_pending_file_renames(first + second)

    assert [item["value_name"] for item in result["action_declarations"]] == [
        "PendingFileRenameOperations",
        "PendingFileRenameOperations2",
    ]
    assert result["conflicts"][0]["kind"] == "opposing_declarations"
    assert len(result["source_timestamps"]) == 2


def test_chain_is_preserved_and_confirmed_only_by_terminal_snapshot():
    declarations = _declarations(
        [
            r"\??\C:\Temp\stage1",
            r"\??\C:\Temp\stage2",
            r"\??\C:\Temp\stage2",
            r"\??\C:\Temp\final",
        ]
    )

    early = reconcile_pending_file_renames(
        declarations,
        [
            _observation(r"C:\Temp\stage1", "absent", "2023-12-31T00:00:00+00:00"),
            _observation(r"C:\Temp\stage2", "present", "2023-12-31T00:00:00+00:00"),
        ],
    )
    assert early["summary"]["executed"] == 0

    later = reconcile_pending_file_renames(
        declarations,
        [
            _observation(r"C:\Temp\stage1", "absent", "2024-01-02T00:00:00+00:00"),
            _observation(r"C:\Temp\stage2", "absent", "2024-01-02T00:00:00+00:00"),
            _observation(r"C:\Temp\final", "present", "2024-01-02T00:00:00+00:00"),
        ],
    )

    assert len(later["action_declarations"]) == 2
    assert all(item["execution_status"] == STATUS_EXECUTED for item in later["action_declarations"])
    assert later["rename_chains"][0]["paths"] == [r"C:\Temp\stage1", r"C:\Temp\stage2", r"C:\Temp\final"]
    assert later["rename_chains"][0]["executed"] is True


def test_reoccupied_target_is_not_called_executed():
    declarations = _declarations([r"\??\C:\Temp\payload", r"\??\C:\Windows\target.dll"])

    result = reconcile_pending_file_renames(
        declarations,
        [
            _observation(r"C:\Temp\payload", "absent", "2024-01-02T00:00:00+00:00"),
            _observation(r"C:\Windows\target.dll", "reoccupied", "2024-01-03T00:00:00+00:00"),
        ],
    )

    declaration = result["action_declarations"][0]
    assert declaration["execution_status"] == STATUS_TARGET_REOCCUPIED
    assert declaration["executed"] is False
    assert result["reoccupied_targets"]


def test_occupied_target_without_replace_flag_is_distinct():
    declarations = _declarations(
        [
            r"\??\C:\Temp\source",
            r"\??\C:\Temp\target",
            r"!\??\C:\Temp\replace-source",
            r"\??\C:\Temp\replace-target",
        ]
    )
    assert declarations[0]["replace_existing"] is False
    assert declarations[1]["replace_existing"] is True
    assert declarations[1]["source_raw"].startswith("!")

    result = reconcile_pending_file_renames(
        declarations,
        [
            _observation(r"C:\Temp\source", "present", "2024-01-02T00:00:00+00:00"),
            _observation(r"C:\Temp\target", "present", "2024-01-02T00:00:00+00:00"),
            _observation(r"C:\Temp\replace-source", "absent", "2024-01-02T00:00:00+00:00"),
            _observation(r"C:\Temp\replace-target", "present", "2024-01-02T00:00:00+00:00"),
        ],
    )

    assert result["action_declarations"][0]["execution_status"] == STATUS_TARGET_OCCUPIED
    assert result["action_declarations"][0]["executed"] is False
    assert result["action_declarations"][1]["execution_status"] == STATUS_EXECUTED
    assert result["action_declarations"][1]["executed"] is True


def test_reconciliation_never_renames_files(tmp_path: Path):
    source = tmp_path / "source.bin"
    destination = tmp_path / "destination.bin"
    source.write_text("evidence", encoding="utf-8")

    declarations = _declarations([str(source), str(destination)])
    result = reconcile_pending_file_renames(
        declarations,
        [_observation(str(source), "present", "2024-01-02T00:00:00+00:00")],
    )

    assert source.read_text(encoding="utf-8") == "evidence"
    assert not destination.exists()
    assert result["summary"]["executed"] == 0
