# -*- coding: utf-8 -*-
"""Tests for transitions.diagnostics and the binding-center scenario.

The tests encode the evaluation requirements:

* static reachability from the current (parallel) configuration;
* detection of missing exits and opaque-guard-only escapes;
* one concrete checkable path;
* executing that path through the original trigger entry;
* proof that graph analysis never invokes business callbacks.
"""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
EXAMPLES = os.path.join(ROOT, "examples")
if EXAMPLES not in sys.path:
    sys.path.insert(0, EXAMPLES)

from transitions import Machine  # noqa: E402
from transitions.diagnostics import (  # noqa: E402
    DiagnosticReport,
    GuardKind,
    StaticGuard,
    diagnose,
    find_path,
)

import binding_center_diagnostic as binding_demo  # noqa: E402
import binding_center_scenario as binding_scenario  # noqa: E402


class RecordingSpy(object):
    def __init__(self, result=True):
        self.calls = 0
        self.result = result

    def __call__(self, *args, **kwargs):
        self.calls += 1
        return self.result


def test_flat_machine_diagnosis_finds_dead_end_opaque_and_checkable_path():
    opaque_guard = RecordingSpy(result=False)
    after_callback = RecordingSpy()

    machine = Machine(
        states=[
            "ready",
            "maintenance",
            "electrical",
            {"name": "done", "final": True},
        ],
        initial="maintenance",
        transitions=[
            {"trigger": "inspect", "source": "maintenance", "dest": "electrical"},
            {"trigger": "exit_guarded", "source": "maintenance", "dest": "ready",
             "conditions": [opaque_guard]},
            {"trigger": "reset_ok", "source": "maintenance", "dest": "ready",
             "conditions": [StaticGuard(True, name="always_pass")]},
            {"trigger": "finish", "source": "ready", "dest": "done"},
            {"trigger": "self_check", "source": "electrical", "dest": None,
             "after": [after_callback]},
        ],
    )

    report = diagnose(machine, target="done")

    assert isinstance(report, DiagnosticReport)
    assert report.configuration == ("maintenance",)
    assert report.machine_name

    electrical = report.findings["electrical"]
    assert electrical.missing_exit is True
    assert electrical.state_changing_outgoing == []

    maintenance = report.findings["maintenance"]
    assert maintenance.opaque_only_escape is False
    assert maintenance.has_checkable_exit is True

    guarded_edge = next(edge for edge in report.edges if edge.trigger == "exit_guarded")
    assert guarded_edge.guards[0].kind is GuardKind.OPAQUE
    assert guarded_edge.has_opaque_guard is True

    constant_edge = next(edge for edge in report.edges if edge.trigger == "reset_ok")
    assert constant_edge.guards[0].kind is GuardKind.CONSTANT
    assert constant_edge.statically_available is True

    assert report.checkable_path is not None
    assert report.checkable_path.triggers == ("reset_ok", "finish")
    assert report.checkable_path.checkable is True

    assert report.topology_path is not None
    assert report.topology_path.triggers == ("exit_guarded", "finish")
    assert report.topology_path.opaque_guard_count == 1

    assert opaque_guard.calls == 0
    assert after_callback.calls == 0
    assert machine.state == "maintenance"

    path = find_path(machine, "done", checkable_only=True)
    assert path is not None
    assert path.triggers == ("reset_ok", "finish")

    serialized = json.dumps(report.to_dict(), ensure_ascii=False)
    assert "checkable_path" in serialized


def test_string_guard_is_opaque_to_analysis_but_runs_on_entry():
    class Model(object):
        def __init__(self):
            self.state = "a"
            self.guard_calls = 0

        def can_go(self):
            self.guard_calls += 1
            return True

    model = Model()
    machine = Machine(
        model=model,
        states=["a", "b"],
        initial="a",
        transitions=[
            {"trigger": "go", "source": "a", "dest": "b",
             "conditions": ["can_go"]},
        ],
    )

    report = diagnose(machine, target="b", model=model)
    assert model.guard_calls == 0
    assert model.state == "a"
    assert report.checkable_path is None
    assert report.topology_path.triggers == ("go",)
    assert report.topology_path.edges[0].guards[0].kind is GuardKind.OPAQUE

    assert model.trigger("go") is True
    assert model.guard_calls == 1
    assert model.state == "b"


def test_goal_already_satisfied_returns_empty_path():
    machine = Machine(states=["a", "b"], initial="b",
                      transitions=[{"trigger": "to_a", "source": "b", "dest": "a"}])
    report = diagnose(machine, target="b")
    assert report.checkable_path.is_empty()
    assert report.recommended.is_empty()


def test_diagnose_with_auto_edges_does_not_crash():
    machine = Machine(states=["a", "b"], initial="a",
                      transitions=[{"trigger": "go", "source": "a", "dest": "b"}])
    report = diagnose(machine, target="b", include_auto=True)
    triggers = {edge.trigger for edge in report.edges}
    assert "go" in triggers
    assert any(edge.auto for edge in report.edges)


def test_binding_center_bad_combo_is_reproduced_and_blocked():
    scenario = binding_scenario.build_binding_center()
    configuration = binding_scenario.drive_to_bad_combo(scenario)
    assert configuration == binding_scenario.BAD_CONFIGURATION
    assert scenario.model.state == sorted(binding_scenario.BAD_CONFIGURATION)

    blocked = binding_scenario.probe_blocked_intended_exits(scenario)
    assert blocked["exit_tool_result"] is False
    assert blocked["complete_rework_result"] is False
    assert blocked["configuration"] == binding_scenario.BAD_CONFIGURATION
    assert blocked["guard_counts"]["guard:返工已关闭(退出刀具检修)"] == 1
    assert blocked["guard_counts"]["guard:检修通道已恢复(完成返工)"] == 1


def test_binding_center_diagnosis_paths_and_zero_analysis_callbacks():
    scenario = binding_scenario.build_binding_center()
    binding_scenario.drive_to_bad_combo(scenario)
    binding_scenario.probe_blocked_intended_exits(scenario)

    scenario.log.reset()
    report = diagnose(
        scenario.machine,
        target=binding_scenario.GOAL_TARGETS,
        model=scenario.model,
    )

    assert scenario.log.total == 0
    assert scenario.configuration() == binding_scenario.BAD_CONFIGURATION

    findings = report.findings
    electrical = findings[binding_scenario.fq(
        binding_scenario.REGION_MAINTENANCE, binding_scenario.STATE_MAINT_ELECTRICAL)]
    assert electrical.missing_exit is True

    mechanical = findings[binding_scenario.fq(
        binding_scenario.REGION_MAINTENANCE, binding_scenario.STATE_MAINT_MECHANICAL)]
    assert mechanical.opaque_only_escape is True

    tool = findings[binding_scenario.fq(
        binding_scenario.REGION_MAINTENANCE, binding_scenario.STATE_MAINT_TOOL)]
    assert any(edge.has_opaque_guard for edge in tool.outgoing)
    assert any(edge.statically_available for edge in tool.outgoing)

    rework_doing = findings[binding_scenario.fq(
        binding_scenario.REGION_REWORK, binding_scenario.STATE_REWORK_DOING)]
    assert any(edge.has_opaque_guard for edge in rework_doing.outgoing)
    assert any(edge.statically_available for edge in rework_doing.outgoing)

    assert report.checkable_path is not None
    assert report.checkable_path.checkable is True
    assert report.checkable_path.triggers == binding_scenario.CHECKABLE_PATH_TRIGGERS
    assert all(not edge.has_opaque_guard for edge in report.checkable_path.edges)

    assert report.topology_path is not None
    assert report.topology_path.triggers == binding_scenario.TOPOLOGY_PATH_TRIGGERS
    assert report.topology_path.opaque_guard_count == 2

    active_states = {finding.state for finding in report.active_findings()}
    assert binding_scenario.fq(binding_scenario.REGION_MAINTENANCE,
                               binding_scenario.STATE_MAINT_TOOL) in active_states
    assert binding_scenario.fq(binding_scenario.REGION_REWORK,
                               binding_scenario.STATE_REWORK_DOING) in active_states

    json.dumps(report.to_dict(), ensure_ascii=False)


def test_binding_center_checkable_path_executes_via_original_entry():
    scenario = binding_scenario.build_binding_center()
    binding_scenario.drive_to_bad_combo(scenario)
    binding_scenario.probe_blocked_intended_exits(scenario)
    scenario.log.reset()

    report = diagnose(
        scenario.machine,
        target=binding_scenario.GOAL_TARGETS,
        model=scenario.model,
    )
    assert scenario.log.total == 0

    records = binding_scenario.execute_path(scenario, report.checkable_path.triggers)

    assert len(records) == 2
    assert [record["trigger"] for record in records] == list(
        binding_scenario.CHECKABLE_PATH_TRIGGERS)
    assert all(record["result"] is True for record in records)
    assert scenario.configuration() == binding_scenario.GOOD_CONFIGURATION
    assert scenario.log.total > 0
    assert scenario.log.counts["cb:machine.before_state_change"] == 2
    assert scenario.log.counts["cb:machine.after_state_change"] == 2


def test_binding_center_demo_main_checks_pass(capsys):
    exit_code = binding_demo.run()
    output = capsys.readouterr().out
    assert exit_code == 0
    assert "核对结果: 18 项通过, 0 项失败" in output
    assert "图分析过程从未触发任何业务回调（探针调用总数 = 0）" in output
    assert "培训应急退出检修" in output
    assert "培训完成返工" in output
    assert "检修电气" in output
    assert "missing_exit" not in output


if __name__ == "__main__":  # pragma: no cover
    sys.exit(pytest.main([__file__, "-v"]))
