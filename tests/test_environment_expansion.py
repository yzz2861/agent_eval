import pytest

from Registry.EnvironmentExpansion import (
    DEFAULT_SOURCE_ORDER,
    EnvironmentExpansionBudgetExceeded,
    EnvironmentObservation,
    OfflineEnvironment,
    command_path_candidates,
    PROCESS_ENVIRONMENT,
    SYSTEM_ENVIRONMENT,
    USER_ENVIRONMENT,
)


def test_case_insensitive_alias_and_nested_expansion():
    environment = OfflineEnvironment(
        system={"SystemRoot": r"C:\Windows"},
        user={"tools": r"%SYSTEMROOT%\System32"},
        process={"app": r"%Tools%\cmd.exe"},
    )

    result = environment.expand(r"%app% --root %systemroot%")

    assert result.complete is True
    assert result.expanded_value == r"C:\Windows\System32\cmd.exe --root C:\Windows"
    assert [reference.name for reference in result.references] == [
        "app", "Tools", "SYSTEMROOT", "systemroot"]
    assert [reference.source for reference in result.references] == [
        PROCESS_ENVIRONMENT, USER_ENVIRONMENT, SYSTEM_ENVIRONMENT, SYSTEM_ENVIRONMENT
    ]
    assert result.source_order == DEFAULT_SOURCE_ORDER


def test_process_user_system_shadowing_preserves_all_observations():
    environment = OfflineEnvironment(
        system={"ROOT": r"C:\Windows", "ONLY_SYSTEM": "system"},
        user={"Root": r"D:\Profile"},
        process={"root": r"E:\Process"},
    )

    result = environment.expand(r"%ROOT%|%Only_System%")
    observations = {
        item.source: item
        for item in result.environment_observations
        if item.name.lower() == "root"
    }

    assert result.expanded_value == r"E:\Process|system"
    assert set(observations) == {PROCESS_ENVIRONMENT, USER_ENVIRONMENT, SYSTEM_ENVIRONMENT}
    assert result.references[0].source == PROCESS_ENVIRONMENT
    assert result.references[0].value == r"E:\Process"


def test_custom_source_order_is_explicit():
    environment = OfflineEnvironment(
        system={"ROOT": "system"},
        user={"ROOT": "user"},
        process={"ROOT": "process"},
        source_order=(SYSTEM_ENVIRONMENT, USER_ENVIRONMENT, PROCESS_ENVIRONMENT),
    )

    result = environment.expand("%ROOT%")

    assert result.expanded_value == "system"
    assert result.source_order == (SYSTEM_ENVIRONMENT, USER_ENVIRONMENT, PROCESS_ENVIRONMENT)


def test_undefined_variable_is_preserved():
    environment = OfflineEnvironment(process={"KNOWN": r"C:\Temp"})

    result = environment.expand(r"%KNOWN%\%MISSING%")

    assert result.complete is False
    assert result.expanded_value == r"C:\Temp\%MISSING%"
    assert result.unresolved_variables == ["MISSING"]
    assert result.references[1].undefined is True


def test_cycle_is_reported_and_terminates():
    environment = OfflineEnvironment(process={
        "A": "%B%-a",
        "b": "%C%-b",
        "C": "%a%-c",
    })

    result = environment.expand("%A%")

    assert result.complete is False
    assert result.cycle_variables == ["A", "B", "C"]
    assert result.expanded_value == "%a%-c-b-a"
    assert result.expansions_used == 3


def test_repeated_references_have_independent_cycle_frames():
    environment = OfflineEnvironment(process={"A": "x", "B": "%A%"})

    result = environment.expand("%B% %B%")

    assert result.complete is True
    assert result.cycle_variables == []
    assert result.expanded_value == "x x"


def test_expansion_budget_is_enforced():
    environment = OfflineEnvironment(
        process={"A": "%B%", "B": "%C%", "C": "done"},
        max_expansions=2,
    )

    result = environment.expand("%A%")

    assert result.budget_exceeded is True
    assert result.complete is False
    assert result.expansions_used == 2
    assert result.expanded_value == "%C%"
    with pytest.raises(EnvironmentExpansionBudgetExceeded) as exc_info:
        environment.expand("%A%", raise_on_budget=True)
    assert exc_info.value.args[0]["expansions_used"] == 2


def test_deep_recursion_is_controlled_by_explicit_budget():
    values = {"A0": "%A1%", "A1": "%A2%"}
    for index in range(2, 1000):
        values["A%s" % index] = "%%A%s%%" % (index + 1)
    environment = OfflineEnvironment(process=values, max_expansions=100)

    result = environment.expand("%A0%")

    assert result.budget_exceeded is True
    assert result.expansions_used == 100
    assert result.expanded_value == "%A100%"


def test_duplicate_observation_in_one_source_is_rejected():
    with pytest.raises(ValueError, match="Duplicate process environment variable"):
        OfflineEnvironment(process=[
            EnvironmentObservation("ROOT", "first", PROCESS_ENVIRONMENT),
            EnvironmentObservation("root", "second", PROCESS_ENVIRONMENT),
        ])


def test_source_order_must_contain_each_source_once():
    with pytest.raises(ValueError, match="source_order"):
        OfflineEnvironment(
            process={"ROOT": "process"},
            source_order=(PROCESS_ENVIRONMENT, PROCESS_ENVIRONMENT, SYSTEM_ENVIRONMENT),
        )


def test_evidence_is_attached_to_observation_and_reference():
    environment = OfflineEnvironment(process=[
        EnvironmentObservation("ROOT", r"C:\Windows", PROCESS_ENVIRONMENT, "process-snapshot:1")
    ])

    result = environment.expand(r"%ROOT%\System32")

    assert result.environment_observations[0].evidence == "process-snapshot:1"
    assert result.references[0].evidence == "process-snapshot:1"


def test_path_candidates_only_include_fully_resolved_evidence():
    command_line = (
        r'cmd.exe /c "C:\Program Files\tool.exe" arg '
        r'\\server\share\script.ps1 %MISSING%\a.exe'
    )

    assert command_path_candidates(command_line) == [
        "cmd.exe",
        r"C:\Program Files\tool.exe",
        r"\\server\share\script.ps1",
    ]


def test_forward_slash_switch_is_not_a_path_candidate():
    command_line = r'"C:\Windows\tool.exe" /target E:\shared\log.txt'

    assert command_path_candidates(command_line) == [
        r"C:\Windows\tool.exe",
        r"E:\shared\log.txt",
    ]


def test_unresolved_command_prefix_does_not_create_shell_candidate():
    command_line = r"%COMSPEC% /c C:\Windows\tool.exe"

    assert command_path_candidates(command_line) == [r"C:\Windows\tool.exe"]
